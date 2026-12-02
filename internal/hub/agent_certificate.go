package hub

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/AdamWentworth/haven/internal/model"
	"github.com/AdamWentworth/haven/internal/storage"
	"github.com/AdamWentworth/haven/internal/trust"
)

func (server *AgentServer) renewCertificate(writer http.ResponseWriter, request *http.Request) {
	now := server.now().UTC()
	certificate, err := verifiedClientCertificate(request, now)
	if err != nil {
		server.writeError(writer, http.StatusUnauthorized, "client_certificate_required", "A valid enrolled device certificate is required.")
		return
	}
	deviceID, err := trust.DeviceIDFromCertificate(certificate)
	if err != nil || certificate.NotAfter.Sub(now) > trust.AgentCertificateRenewBefore {
		server.writeError(writer, http.StatusForbidden, "renewal_rejected", "The certificate is outside its renewal window or is not enrolled.")
		return
	}
	if !server.allow("renew:"+deviceID, 12, 5*time.Minute) {
		writer.Header().Set("Retry-After", "300")
		server.writeError(writer, http.StatusTooManyRequests, "rate_limited", "Too many certificate renewal attempts. Try again later.")
		return
	}
	var renewal model.CertificateRenewalRequest
	if err := decodeJSON(writer, request, 8<<10, &renewal); err != nil {
		server.writeError(writer, http.StatusBadRequest, "invalid_renewal", err.Error())
		return
	}
	server.replaceCertificate(writer, request, deviceID, renewal.CSRPEM, certificate, "", now)
}

func (server *AgentServer) recoverCertificate(writer http.ResponseWriter, request *http.Request) {
	if request.TLS == nil {
		server.writeError(writer, http.StatusForbidden, "recovery_rejected", "Certificate recovery requires HTTPS.")
		return
	}
	if !server.allow("recovery:"+remoteHost(request.RemoteAddr), 12, 5*time.Minute) {
		writer.Header().Set("Retry-After", "300")
		server.writeError(writer, http.StatusTooManyRequests, "rate_limited", "Too many certificate recovery attempts. Try again later.")
		return
	}
	var recovery model.CertificateRecoveryRequest
	if err := decodeJSON(writer, request, 8<<10, &recovery); err != nil {
		server.writeError(writer, http.StatusBadRequest, "invalid_recovery", err.Error())
		return
	}
	if recovery.DeviceID == "" || len(recovery.DeviceID) > 80 || !strings.HasPrefix(recovery.Token, "rec_") {
		server.writeError(writer, http.StatusForbidden, "recovery_rejected", "A valid one-time recovery token for this device is required.")
		return
	}
	server.replaceCertificate(writer, request, recovery.DeviceID, recovery.CSRPEM, nil, recovery.Token, server.now().UTC())
}

func (server *AgentServer) replaceCertificate(writer http.ResponseWriter, request *http.Request, deviceID, csrPEM string, current *x509.Certificate, recoveryToken string, now time.Time) {
	key, err := trust.VerifyAgentCSR([]byte(csrPEM))
	if err != nil {
		server.writeError(writer, http.StatusBadRequest, "invalid_certificate_request", "The agent certificate request is invalid.")
		return
	}
	if current != nil {
		if currentKey, ok := current.PublicKey.(*ecdsa.PublicKey); ok && currentKey.Equal(key) {
			server.writeError(writer, http.StatusBadRequest, "fresh_key_required", "Renewal requires a new device key.")
			return
		}
	}
	publicKey, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		server.internalError(writer, "encode agent public key", err)
		return
	}
	keyHash := sha256.Sum256(publicKey)
	issue := func() (storage.AgentCertificate, error) {
		pem, replacement, err := server.pki.IssueAgentCertificate(key, deviceID, now, trust.AgentCertificateLifetime)
		if err != nil {
			return storage.AgentCertificate{}, err
		}
		return storage.AgentCertificate{Serial: trust.CertificateSerial(replacement), PEM: pem, ExpiresAt: replacement.NotAfter}, nil
	}
	var certificate []byte
	if current != nil {
		certificate, err = server.store.PrepareAgentCertificate(request.Context(), deviceID, trust.CertificateSerial(current), keyHash[:], now, issue)
	} else {
		certificate, err = server.store.RecoverAgentCertificate(request.Context(), deviceID, trust.HashEnrollmentToken(recoveryToken), keyHash[:], now, issue)
	}
	switch {
	case errors.Is(err, storage.ErrUnknownDevice), errors.Is(err, storage.ErrAgentRecoveryInvalid):
		server.writeError(writer, http.StatusForbidden, "certificate_replacement_rejected", "The device is ineligible or the recovery token is invalid.")
		return
	case errors.Is(err, storage.ErrAgentCertificateConflict):
		server.writeError(writer, http.StatusConflict, "certificate_replacement_pending", "A replacement is already pending for another key.")
		return
	case err != nil:
		server.internalError(writer, "replace agent certificate", err)
		return
	}
	server.writeJSON(writer, http.StatusOK, model.CertificateRenewalResponse{CertificatePEM: string(certificate)})
}
