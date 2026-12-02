package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var (
	ErrAgentCertificateConflict = errors.New("a replacement certificate is already pending for a different key")
	ErrAgentRecoveryInvalid     = errors.New("device recovery requires an active enrolled device with an expired certificate and a valid approval")
)

type AgentCertificate struct {
	Serial    string
	PEM       []byte
	ExpiresAt time.Time
}

// PrepareAgentCertificate keeps a replacement available across retries and hub
// restarts. The current certificate remains enrolled until its replacement reports.
func (store *Store) PrepareAgentCertificate(ctx context.Context, deviceID, currentSerial string, keyHash []byte, now time.Time, issue func() (AgentCertificate, error)) ([]byte, error) {
	tx, err := store.database.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var enrolled int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM devices
	 WHERE id = ? AND certificate_serial = ? AND trust_state = 'enrolled' AND revoked_at IS NULL`,
		deviceID, currentSerial).Scan(&enrolled)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUnknownDevice
	}
	if err != nil {
		return nil, fmt.Errorf("read enrolled certificate: %w", err)
	}
	certificate, err := prepareAgentCertificate(ctx, tx, deviceID, keyHash, now, false, issue)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return certificate.PEM, nil
}

// ApproveAgentRecovery binds a short-lived token to one device and its currently
// enrolled, expired certificate. Operator access to the hub state authorizes it.
func (store *Store) ApproveAgentRecovery(ctx context.Context, deviceID string, tokenHash []byte, expiresAt, now time.Time) error {
	if len(tokenHash) != sha256.Size || !expiresAt.After(now) || expiresAt.Sub(now) > time.Hour {
		return ErrAgentRecoveryInvalid
	}
	tx, err := store.database.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	serial, err := expiredAgentSerial(ctx, tx, deviceID, now)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO agent_recovery_grants (device_id, expired_serial, token_hash, expires_at)
	 VALUES (?, ?, ?, ?)
	 ON CONFLICT(device_id) DO UPDATE SET expired_serial = excluded.expired_serial, token_hash = excluded.token_hash,
	 expires_at = excluded.expires_at, issued_serial = NULL`, deviceID, serial, tokenHash, expiresAt.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("save agent recovery approval: %w", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_events (actor, action, target, outcome, detail, occurred_at)
	 VALUES ('owner', 'device.certificate-recovery-authorized', ?, 'succeeded', 'The owner authorized recovery of an expired device certificate.', ?)`,
		deviceID, now.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("audit agent recovery approval: %w", err)
	}
	return tx.Commit()
}

func (store *Store) RecoverAgentCertificate(ctx context.Context, deviceID string, tokenHash, keyHash []byte, now time.Time, issue func() (AgentCertificate, error)) ([]byte, error) {
	tx, err := store.database.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var approvedSerial, expiresAtValue string
	var issuedSerial sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT expired_serial, expires_at, issued_serial FROM agent_recovery_grants
	 WHERE device_id = ? AND token_hash = ?`, deviceID, tokenHash).Scan(&approvedSerial, &expiresAtValue, &issuedSerial)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAgentRecoveryInvalid
	}
	if err != nil {
		return nil, fmt.Errorf("read recovery approval: %w", err)
	}
	expiresAt, err := parseDatabaseTime(expiresAtValue)
	if err != nil {
		return nil, err
	}
	if !now.Before(expiresAt) {
		return nil, ErrAgentRecoveryInvalid
	}
	activeSerial, err := expiredAgentSerial(ctx, tx, deviceID, now)
	if err != nil {
		return nil, err
	}
	if activeSerial != approvedSerial {
		return nil, ErrAgentRecoveryInvalid
	}
	certificate, err := prepareAgentCertificate(ctx, tx, deviceID, keyHash, now, !issuedSerial.Valid, issue)
	if err != nil {
		return nil, err
	}
	if issuedSerial.Valid && issuedSerial.String != certificate.Serial {
		return nil, ErrAgentRecoveryInvalid
	}
	if !issuedSerial.Valid {
		_, err = tx.ExecContext(ctx, `UPDATE agent_recovery_grants SET issued_serial = ? WHERE device_id = ?`, certificate.Serial, deviceID)
		if err != nil {
			return nil, fmt.Errorf("consume recovery approval: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return certificate.PEM, nil
}

func expiredAgentSerial(ctx context.Context, tx *sql.Tx, deviceID string, now time.Time) (string, error) {
	var serial, notAfter string
	err := tx.QueryRowContext(ctx, `SELECT certificate_serial, certificate_not_after FROM devices
	 WHERE id = ? AND trust_state = 'enrolled' AND revoked_at IS NULL`, deviceID).Scan(&serial, &notAfter)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrAgentRecoveryInvalid
	}
	if err != nil {
		return "", fmt.Errorf("read expired device certificate: %w", err)
	}
	expiry, err := parseDatabaseTime(notAfter)
	if err != nil {
		return "", err
	}
	if !now.After(expiry) {
		return "", ErrAgentRecoveryInvalid
	}
	return serial, nil
}

func prepareAgentCertificate(ctx context.Context, tx *sql.Tx, deviceID string, keyHash []byte, now time.Time, allowReplacement bool, issue func() (AgentCertificate, error)) (AgentCertificate, error) {
	var pending AgentCertificate
	var pendingKeyHash []byte
	var expiresAtValue string
	err := tx.QueryRowContext(ctx, `SELECT serial, key_hash, certificate_pem, not_after FROM agent_certificate_renewals WHERE device_id = ?`,
		deviceID).Scan(&pending.Serial, &pendingKeyHash, &pending.PEM, &expiresAtValue)
	if err == nil {
		pending.ExpiresAt, err = parseDatabaseTime(expiresAtValue)
		if err != nil {
			return AgentCertificate{}, err
		}
		if bytes.Equal(pendingKeyHash, keyHash) && now.Before(pending.ExpiresAt) {
			return pending, nil
		}
		if !allowReplacement {
			return AgentCertificate{}, ErrAgentCertificateConflict
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return AgentCertificate{}, fmt.Errorf("read pending agent certificate: %w", err)
	}
	certificate, err := issue()
	if err != nil {
		return AgentCertificate{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO agent_certificate_renewals (device_id, serial, key_hash, certificate_pem, not_after)
	 VALUES (?, ?, ?, ?, ?)
	 ON CONFLICT(device_id) DO UPDATE SET serial = excluded.serial, key_hash = excluded.key_hash,
	 certificate_pem = excluded.certificate_pem, not_after = excluded.not_after`,
		deviceID, certificate.Serial, keyHash, certificate.PEM, certificate.ExpiresAt.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return AgentCertificate{}, fmt.Errorf("save pending agent certificate: %w", err)
	}
	return certificate, nil
}

func activateAgentCertificate(ctx context.Context, tx *sql.Tx, deviceID, serial, notAfter string, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `UPDATE devices SET certificate_serial = ?, certificate_not_after = ? WHERE id = ?`, serial, notAfter, deviceID); err != nil {
		return fmt.Errorf("activate agent certificate: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM agent_certificate_renewals WHERE device_id = ?`, deviceID); err != nil {
		return fmt.Errorf("clear agent certificate renewal: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM agent_recovery_grants WHERE device_id = ?`, deviceID); err != nil {
		return fmt.Errorf("retire expired certificate recovery approval: %w", err)
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO audit_events (actor, action, target, outcome, detail, occurred_at)
	 VALUES ('agent', 'device.certificate-replaced', ?, 'succeeded', 'The enrolled agent activated a replacement certificate.', ?)`, deviceID, now.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("audit agent certificate renewal: %w", err)
	}
	return nil
}
