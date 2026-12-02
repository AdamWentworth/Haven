package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/AdamWentworth/haven/internal/model"
	"github.com/AdamWentworth/haven/internal/trust"
)

func (client *Client) Recover(ctx context.Context, token string) error {
	if !strings.HasPrefix(token, "rec_") {
		return errors.New("a one-time device recovery token is required")
	}
	certificatePEM, err := trust.ReadAgentCertificate(client.directory)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(certificatePEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("read existing agent certificate: certificate PEM is invalid")
	}
	certificate, err := client.parseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	serverTLS, err := client.tlsConfig(nil, nil)
	if err != nil {
		return err
	}
	_, err = client.replaceCertificate(ctx, serverTLS, certificate, token)
	return err
}

func (client *Client) tlsConfig(certificatePEM, privateKeyPEM []byte) (*tls.Config, error) {
	caPEM, err := os.ReadFile(filepath.Join(client.directory, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("read agent CA certificate: %w", err)
	}
	return trust.AgentTLSConfig(caPEM, certificatePEM, privateKeyPEM)
}

func (client *Client) credentials() (*tls.Config, *x509.Certificate, error) {
	certificatePEM, privateKeyPEM, err := trust.ReadAgentKeyPair(client.directory)
	if err != nil {
		return nil, nil, err
	}
	config, err := client.tlsConfig(certificatePEM, privateKeyPEM)
	if err != nil {
		return nil, nil, err
	}
	if len(config.Certificates) == 0 {
		return nil, nil, errors.New("agent client certificate and private key are empty")
	}
	certificate, err := client.parseCertificate(config.Certificates[0].Certificate[0])
	return config, certificate, err
}

func (client *Client) parseCertificate(der []byte) (*x509.Certificate, error) {
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse agent certificate: %w", err)
	}
	id, err := trust.DeviceIDFromCertificate(certificate)
	if err != nil || id != client.config.DeviceID {
		return nil, errors.New("agent certificate does not match the configured device")
	}
	return certificate, nil
}

func (client *Client) replaceCertificate(ctx context.Context, requestTLS *tls.Config, current *x509.Certificate, recoveryToken string) (*tls.Config, error) {
	serial := trust.CertificateSerial(current)
	renewalName := "pending-renewal-" + serial + ".json"
	recoveryName := "pending-recovery-" + serial + ".json"
	pendingName := renewalName
	path := "/v1/certificate-renewal"
	if recoveryToken != "" {
		pendingName = recoveryName
		path = "/v1/certificate-recovery"
	}
	identity, err := client.pendingIdentity(pendingName)
	if err != nil {
		return nil, err
	}
	var payload any = model.CertificateRenewalRequest{CSRPEM: string(identity.CSRPEM)}
	if recoveryToken != "" {
		payload = model.CertificateRecoveryRequest{DeviceID: client.config.DeviceID, Token: recoveryToken, CSRPEM: string(identity.CSRPEM)}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, client.config.HubURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	transport := &http.Transport{TLSClientConfig: requestTLS}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{
		Transport: transport, Timeout: reportRequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := httpClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, responseError(response)
	}
	var renewal model.CertificateRenewalResponse
	if err := decodeResponse(response, &renewal); err != nil {
		return nil, err
	}
	replacementPEM := []byte(renewal.CertificatePEM)
	replacement, err := tls.X509KeyPair(replacementPEM, identity.PrivateKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("validate replacement certificate and key: %w", err)
	}
	leaf, err := x509.ParseCertificate(replacement.Certificate[0])
	if err != nil {
		return nil, err
	}
	id, err := trust.DeviceIDFromCertificate(leaf)
	if err != nil || id != client.config.DeviceID || (recoveryToken == "" && !leaf.NotAfter.After(current.NotAfter)) ||
		leaf.SerialNumber.Cmp(current.SerialNumber) == 0 || bytes.Equal(leaf.RawSubjectPublicKeyInfo, current.RawSubjectPublicKeyInfo) {
		return nil, errors.New("hub returned an invalid certificate replacement")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:     requestTLS.RootCAs,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, fmt.Errorf("verify replacement certificate: %w", err)
	}
	bundle := append(replacementPEM, identity.PrivateKeyPEM...)
	if err := writeStateFile(client.directory, trust.AgentIdentityFile, bundle, os.Rename); err != nil {
		return nil, fmt.Errorf("install replacement agent identity: %w", err)
	}
	for _, obsolete := range []string{renewalName, recoveryName, "client.crt", "client.key"} {
		_ = os.Remove(filepath.Join(client.directory, obsolete))
	}
	renewedTLS := requestTLS.Clone()
	renewedTLS.Certificates = []tls.Certificate{replacement}
	return renewedTLS, nil
}

// Write the candidate before sending its CSR. Publishing with a hard link lets
// overlapping runs load the same candidate without overwriting each other's key.
func (client *Client) pendingIdentity(name string) (trust.AgentIdentity, error) {
	path := filepath.Join(client.directory, name)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		identity, generateErr := trust.GenerateAgentIdentity(client.config.DisplayName)
		if generateErr != nil {
			return trust.AgentIdentity{}, generateErr
		}
		encoded, encodeErr := json.Marshal(identity)
		if encodeErr != nil {
			return trust.AgentIdentity{}, encodeErr
		}
		installErr := writeStateFile(client.directory, name, encoded, os.Link)
		if installErr == nil {
			return identity, nil
		}
		if !errors.Is(installErr, os.ErrExist) {
			return trust.AgentIdentity{}, fmt.Errorf("save pending agent identity: %w", installErr)
		}
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return trust.AgentIdentity{}, fmt.Errorf("read pending agent identity: %w", err)
	}
	var identity trust.AgentIdentity
	if err := json.Unmarshal(data, &identity); err != nil {
		return trust.AgentIdentity{}, fmt.Errorf("decode pending agent identity: %w", err)
	}
	return identity, nil
}
