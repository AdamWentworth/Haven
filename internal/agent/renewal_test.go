package agent_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AdamWentworth/haven/internal/agent"
	"github.com/AdamWentworth/haven/internal/hub"
	"github.com/AdamWentworth/haven/internal/model"
	"github.com/AdamWentworth/haven/internal/storage"
	"github.com/AdamWentworth/haven/internal/trust"
)

func TestScheduledReportRekeysAndRetriesLostResponse(t *testing.T) {
	f := setupRenewal(t, 10*24*time.Hour)
	var lost lostCertificateResponse
	client := f.start(t, lost.intercept("/v1/certificate-renewal"))
	ctx := context.Background()
	snapshot := model.SecuritySnapshot{CollectedAt: time.Now().UTC()}
	if _, err := client.Report(ctx, snapshot); err != nil {
		t.Fatalf("a valid certificate should still report after a lost response: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.directory, trust.AgentIdentityFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lost response changed the active credential: %v", err)
	}
	client, err := agent.Load(f.directory)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Report(ctx, snapshot); err != nil {
		t.Fatalf("renew and report after restart: %v", err)
	}
	lost.verifyRetry(t)
	f.verifyReplacement(t, 3)
	if status, _ := f.post(t, "/v1/certificate-renewal", model.CertificateRenewalRequest{CSRPEM: string(f.identity.CSRPEM)}, true); status != http.StatusBadRequest {
		t.Fatalf("reusing the original key returned HTTP %d", status)
	}
	fresh, err := trust.GenerateAgentIdentity("Test replacement")
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := f.post(t, "/v1/certificate-renewal", model.CertificateRenewalRequest{CSRPEM: string(fresh.CSRPEM)}, true); status != http.StatusForbidden {
		t.Fatalf("retired certificate could renew: HTTP %d", status)
	}
}

func TestExpiredAgentRecoveryRequiresOwnerApproval(t *testing.T) {
	f := setupRenewal(t, -48*time.Hour)
	var lost lostCertificateResponse
	client := f.start(t, lost.intercept("/v1/certificate-recovery"))
	ctx := context.Background()
	snapshot := model.SecuritySnapshot{CollectedAt: time.Now().UTC()}
	if _, err := client.Report(ctx, snapshot); err == nil || !strings.Contains(err.Error(), "certificate expired") {
		t.Fatalf("an expired agent should request owner recovery, got %v", err)
	}
	fresh, err := trust.GenerateAgentIdentity("Test recovery")
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := f.post(t, "/v1/certificate-renewal", model.CertificateRenewalRequest{CSRPEM: string(fresh.CSRPEM)}, false); status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated renewal returned HTTP %d", status)
	}
	if status, _ := f.post(t, "/v1/certificate-renewal", model.CertificateRenewalRequest{CSRPEM: string(fresh.CSRPEM)}, true); status != 0 {
		t.Fatalf("expired certificate should fail the renewal TLS handshake, got HTTP %d", status)
	}
	if err := os.Remove(filepath.Join(f.directory, "client.key")); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	expiredToken := f.approve(t, now.Add(-2*time.Minute), time.Minute)
	if err := client.Recover(ctx, expiredToken); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("expired approval was accepted: %v", err)
	}
	superseded := f.approve(t, now, time.Minute)
	token := f.approve(t, now, 15*time.Minute)
	if err := client.Recover(ctx, superseded); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("superseded approval was accepted: %v", err)
	}
	recovery := model.CertificateRecoveryRequest{DeviceID: "different-test-device", Token: token, CSRPEM: string(fresh.CSRPEM)}
	if status, _ := f.post(t, "/v1/certificate-recovery", recovery, false); status != http.StatusForbidden {
		t.Fatalf("approval was accepted for a different device: HTTP %d", status)
	}
	if err := client.Recover(ctx, token); err == nil || !strings.Contains(err.Error(), "HTTP 503") {
		t.Fatalf("expected a failed response after issuance, got %v", err)
	}
	recovery.DeviceID = f.config.DeviceID
	if status, _ := f.post(t, "/v1/certificate-recovery", recovery, false); status != http.StatusConflict {
		t.Fatalf("used approval accepted a different key: HTTP %d", status)
	}
	client, err = agent.Load(f.directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Recover(ctx, token); err != nil {
		t.Fatalf("retry approved recovery after restart: %v", err)
	}
	lost.verifyRetry(t)
	if _, err := client.Report(ctx, snapshot); err != nil {
		t.Fatalf("report with recovered identity: %v", err)
	}
	f.verifyReplacement(t, 2)
	if status, _ := f.post(t, "/v1/certificate-recovery", recovery, false); status != http.StatusForbidden {
		t.Fatalf("approval still works after the replacement is activated: HTTP %d", status)
	}
	audit, err := f.store.ListAudit(ctx, 10)
	if err != nil || len(audit) < 2 || audit[1].Action != "device.certificate-recovery-authorized" {
		t.Fatalf("owner approval was not audited: %v", err)
	}
}

func TestRevocationBlocksApprovedRecoveryAndPendingCertificate(t *testing.T) {
	f := setupRenewal(t, -time.Hour)
	client := f.start(t, nil)
	token := f.approve(t, time.Now().UTC(), time.Minute)
	ctx := context.Background()
	if err := client.Recover(ctx, token); err != nil {
		t.Fatal(err)
	}
	if err := f.store.RevokeDevice(ctx, f.config.DeviceID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	fresh, err := trust.GenerateAgentIdentity("Test replacement")
	if err != nil {
		t.Fatal(err)
	}
	recovery := model.CertificateRecoveryRequest{DeviceID: f.config.DeviceID, Token: token, CSRPEM: string(fresh.CSRPEM)}
	if status, _ := f.post(t, "/v1/certificate-recovery", recovery, false); status != http.StatusForbidden {
		t.Fatalf("revoked device retained recovery permission: HTTP %d", status)
	}
	if _, err := client.Report(ctx, model.SecuritySnapshot{CollectedAt: time.Now().UTC()}); err == nil || !strings.Contains(err.Error(), "device_revoked") {
		t.Fatalf("revoked device used its pending certificate: %v", err)
	}
}

func TestEarlyRenewalAndRecoveryForValidDeviceAreDenied(t *testing.T) {
	f := setupRenewal(t, 15*24*time.Hour)
	f.start(t, nil)
	fresh, err := trust.GenerateAgentIdentity("Test replacement")
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := f.post(t, "/v1/certificate-renewal", model.CertificateRenewalRequest{CSRPEM: string(fresh.CSRPEM)}, true); status != http.StatusForbidden {
		t.Fatalf("premature renewal returned HTTP %d", status)
	}
	now := time.Now().UTC()
	_, hash, err := trust.NewAgentRecoveryToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.ApproveAgentRecovery(context.Background(), f.config.DeviceID, hash, now.Add(time.Minute), now); !errors.Is(err, storage.ErrAgentRecoveryInvalid) {
		t.Fatalf("owner recovery should be limited to expired devices: %v", err)
	}
}

type lostCertificateResponse struct {
	mu     sync.Mutex
	issued [][]byte
}

func (lost *lostCertificateResponse) intercept(path string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != path {
				next.ServeHTTP(w, r)
				return
			}
			result := httptest.NewRecorder()
			next.ServeHTTP(result, r)
			if result.Code == http.StatusOK {
				lost.mu.Lock()
				lost.issued = append(lost.issued, bytes.Clone(result.Body.Bytes()))
				first := len(lost.issued) == 1
				lost.mu.Unlock()
				if first {
					http.Error(w, "simulated response loss", http.StatusServiceUnavailable)
					return
				}
			}
			w.WriteHeader(result.Code)
			_, _ = w.Write(result.Body.Bytes())
		})
	}
}

func (lost *lostCertificateResponse) verifyRetry(t *testing.T) {
	t.Helper()
	lost.mu.Lock()
	defer lost.mu.Unlock()
	if len(lost.issued) != 2 || !bytes.Equal(lost.issued[0], lost.issued[1]) {
		t.Fatal("retry did not return the same pending certificate")
	}
}

type renewalFixture struct {
	directory      string
	store          *storage.Store
	pki            *trust.HubPKI
	config         agent.Config
	certificate    *x509.Certificate
	certificatePEM []byte
	identity       trust.AgentIdentity
}

func setupRenewal(t *testing.T, remaining time.Duration) *renewalFixture {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	directory := t.TempDir()
	store, err := storage.Open(ctx, filepath.Join(directory, "haven.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	pki, err := trust.EnsureHubPKI(filepath.Join(directory, "pki"), now.AddDate(0, -5, 0))
	if err != nil {
		t.Fatal(err)
	}
	config := agent.Config{DeviceID: "renewal-test-device", DisplayName: "Synthetic renewal agent", Sequence: 1}
	identity, err := trust.GenerateAgentIdentity(config.DisplayName)
	if err != nil {
		t.Fatal(err)
	}
	enrolledAt := now.Add(remaining - trust.AgentCertificateLifetime)
	certificatePEM, cert, err := pki.SignAgentCertificate(identity.CSRPEM, config.DeviceID, enrolledAt, trust.AgentCertificateLifetime)
	if err != nil {
		t.Fatal(err)
	}
	_, hash, err := trust.NewEnrollmentToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateEnrollmentToken(ctx, hash, config.DisplayName, enrolledAt.Add(time.Minute), enrolledAt); err != nil {
		t.Fatal(err)
	}
	if err := store.ConsumeEnrollmentToken(ctx, hash, storage.EnrollmentDevice{
		ID: config.DeviceID, DisplayName: config.DisplayName,
		CertificateSerial: trust.CertificateSerial(cert), CertificateExpiresAt: cert.NotAfter,
	}, enrolledAt); err != nil {
		t.Fatal(err)
	}
	if err := store.AcceptObservation(ctx, trust.CertificateSerial(cert), model.ObservationEnvelope{
		DeviceID: config.DeviceID, ObservationID: "prior-observation", Sequence: 1,
		Snapshot: model.SecuritySnapshot{CollectedAt: enrolledAt},
	}, enrolledAt); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveReportingExpectation(ctx, config.DeviceID, "intermittent", enrolledAt); err != nil {
		t.Fatal(err)
	}
	return &renewalFixture{
		directory: directory, store: store, pki: pki, config: config,
		certificate: cert, certificatePEM: certificatePEM, identity: identity,
	}
}

func (f *renewalFixture) start(t *testing.T, wrap func(http.Handler) http.Handler) *agent.Client {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := hub.NewAgentServer(f.store, f.pki, logger).Handler()
	if wrap != nil {
		handler = wrap(handler)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = trust.ServerTLSConfig(f.pki)
	server.StartTLS()
	t.Cleanup(server.Close)
	f.config.HubURL = server.URL
	configJSON, err := json.Marshal(f.config)
	if err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string][]byte{
		"config.json": configJSON, "ca.crt": f.pki.CACertificatePEM,
		"client.crt": f.certificatePEM, "client.key": f.identity.PrivateKeyPEM,
	} {
		if err := os.WriteFile(filepath.Join(f.directory, name), contents, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	client, err := agent.Load(f.directory)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func (f *renewalFixture) approve(t *testing.T, now time.Time, duration time.Duration) string {
	t.Helper()
	token, hash, err := trust.NewAgentRecoveryToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.ApproveAgentRecovery(context.Background(), f.config.DeviceID, hash, now.Add(duration), now); err != nil {
		t.Fatal(err)
	}
	return token
}

func (f *renewalFixture) post(t *testing.T, path string, payload any, useOldCertificate bool) (int, error) {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var certificatePEM, privateKeyPEM []byte
	if useOldCertificate {
		certificatePEM, privateKeyPEM = f.certificatePEM, f.identity.PrivateKeyPEM
	}
	config, err := trust.AgentTLSConfig(f.pki.CACertificatePEM, certificatePEM, privateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{TLSClientConfig: config}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	response, err := client.Post(f.config.HubURL+path, "application/json", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	return response.StatusCode, nil
}

func (f *renewalFixture) verifyReplacement(t *testing.T, expectedSequence int64) {
	t.Helper()
	ctx := context.Background()
	detail, err := f.store.DeviceDetail(ctx, f.config.DeviceID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if detail.Device.Status != "current" || detail.Device.ReportingExpectation != "intermittent" ||
		detail.Snapshot == nil || detail.Snapshot.Device.DeviceID != f.config.DeviceID ||
		detail.Device.CertificateExpiresAt == nil || time.Until(*detail.Device.CertificateExpiresAt) < 89*24*time.Hour {
		t.Fatalf("certificate replacement did not preserve the device and restore reporting: %+v", detail.Device)
	}
	reloaded, err := agent.Load(f.directory)
	if err != nil || reloaded.Config().Sequence != expectedSequence || reloaded.Config().DeviceID != f.config.DeviceID {
		t.Fatalf("certificate replacement did not keep sequence continuity: %v", err)
	}
	certificatePEM, privateKeyPEM, err := trust.ReadAgentKeyPair(f.directory)
	if err != nil {
		t.Fatal(err)
	}
	config, err := trust.AgentTLSConfig(f.pki.CACertificatePEM, certificatePEM, privateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(config.Certificates[0].Certificate[0])
	if err != nil || bytes.Equal(certificate.RawSubjectPublicKeyInfo, f.certificate.RawSubjectPublicKeyInfo) {
		t.Fatalf("replacement did not use a fresh key: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.directory, "client.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old key still exists after replacement: %v", err)
	}
	if err := f.store.AcceptObservation(ctx, trust.CertificateSerial(f.certificate),
		model.ObservationEnvelope{DeviceID: f.config.DeviceID, Sequence: expectedSequence + 1}, time.Now()); !errors.Is(err, storage.ErrUnknownDevice) {
		t.Fatalf("old certificate can still report after activation: %v", err)
	}
}
