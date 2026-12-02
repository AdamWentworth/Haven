package trust

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const AgentIdentityFile = "client-identity.pem"

// ReadAgentKeyPair prefers the atomically installed certificate and key bundle.
// Older installations keep the certificate and key in separate files.
func ReadAgentKeyPair(directory string) (certificate, privateKey []byte, err error) {
	certificate, bundled, err := readAgentCertificate(directory)
	if err != nil {
		return nil, nil, err
	}
	if bundled {
		return certificate, certificate, nil
	}
	privateKey, err = os.ReadFile(filepath.Join(directory, "client.key"))
	if err != nil {
		return nil, nil, fmt.Errorf("read agent private key: %w", err)
	}
	return certificate, privateKey, nil
}

func ReadAgentCertificate(directory string) ([]byte, error) {
	certificate, _, err := readAgentCertificate(directory)
	return certificate, err
}

func readAgentCertificate(directory string) ([]byte, bool, error) {
	bundle, err := os.ReadFile(filepath.Join(directory, AgentIdentityFile))
	if err == nil {
		return bundle, true, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, fmt.Errorf("read agent identity: %w", err)
	}
	certificate, err := os.ReadFile(filepath.Join(directory, "client.crt"))
	if err != nil {
		return nil, false, fmt.Errorf("read agent certificate: %w", err)
	}
	return certificate, false, nil
}
