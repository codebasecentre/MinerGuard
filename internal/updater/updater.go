package updater

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"minerguard/internal/types"
)

// DefaultPublicKeyHex is the hardcoded Ed25519 public key embedded in the MinerGuard binary (FR-07.2).
const DefaultPublicKeyHex = "8c5d8d0c7e62c721f0b7f6c9a5e4b2a19b2e8e5d8f0e2c91a2c3d4e5f6071829"

const MaxBlocklistBytes = 5 * 1024 * 1024

var (
	ErrSignatureInvalid = errors.New("ed25519 signature verification failed")
	ErrRollbackDetected = errors.New("blocklist rollback rejected")
)

// Updater fetches, verifies (Ed25519 + monotonic rollback check), and atomically installs blocklist updates.
type Updater struct {
	PublicKey  ed25519.PublicKey
	HTTPClient *http.Client
}

// NewUpdater constructs an Updater using the embedded Ed25519 public key unless overridden.
func NewUpdater(pubKey ed25519.PublicKey) (*Updater, error) {
	if len(pubKey) == 0 {
		raw, err := hex.DecodeString(DefaultPublicKeyHex)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid embedded Ed25519 public key")
		}
		pubKey = ed25519.PublicKey(raw)
	}
	if len(pubKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key length: %d", len(pubKey))
	}
	return &Updater{
		PublicKey:  pubKey,
		HTTPClient: &http.Client{Timeout: 10 * time.Second},
	}, nil
}

// UpdateBlocklist downloads <baseURL>/blocklist.json and <baseURL>/blocklist.json.sig, verifies Ed25519 + monotonic version,
// and atomically updates destPath. On any failure, destPath remains untouched.
func (u *Updater) UpdateBlocklist(ctx context.Context, baseURL, destPath string) (*types.Blocklist, error) {
	base := strings.TrimRight(baseURL, "/")
	rawJSON, err := u.fetchBytes(ctx, base+"/blocklist.json")
	if err != nil {
		return nil, fmt.Errorf("download blocklist.json: %w", err)
	}
	rawSig, err := u.fetchBytes(ctx, base+"/blocklist.json.sig")
	if err != nil {
		return nil, fmt.Errorf("download blocklist.json.sig: %w", err)
	}

	var current *types.Blocklist
	if existingBytes, err := os.ReadFile(destPath); err == nil && len(existingBytes) > 0 {
		var cur types.Blocklist
		if json.Unmarshal(existingBytes, &cur) == nil {
			current = &cur
		}
	}

	newBL, err := u.VerifyAndValidate(rawJSON, rawSig, current)
	if err != nil {
		return nil, err
	}

	if err := writeAtomic(destPath, rawJSON); err != nil {
		return nil, fmt.Errorf("write updated blocklist: %w", err)
	}
	return newBL, nil
}

// VerifyAndValidate validates Ed25519 signature and monotonic version/timestamp against current.
func (u *Updater) VerifyAndValidate(rawJSON, rawSig []byte, current *types.Blocklist) (*types.Blocklist, error) {
	sigBytes, err := decodeSignature(rawSig)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
	}
	if !ed25519.Verify(u.PublicKey, rawJSON, sigBytes) {
		return nil, ErrSignatureInvalid
	}

	var candidate types.Blocklist
	if err := json.Unmarshal(rawJSON, &candidate); err != nil {
		return nil, fmt.Errorf("parse candidate blocklist: %w", err)
	}
	if candidate.Version <= 0 {
		return nil, fmt.Errorf("%w: invalid version %d", ErrRollbackDetected, candidate.Version)
	}

	candTime, err := time.Parse(time.RFC3339, candidate.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("invalid blocklist updated_at timestamp: %w", err)
	}

	if current != nil {
		if candidate.Version < current.Version {
			return nil, fmt.Errorf("%w: version %d < current %d", ErrRollbackDetected, candidate.Version, current.Version)
		}
		if curTime, err := time.Parse(time.RFC3339, current.UpdatedAt); err == nil {
			if candTime.Before(curTime) {
				return nil, fmt.Errorf("%w: timestamp %s older than current %s", ErrRollbackDetected, candidate.UpdatedAt, current.UpdatedAt)
			}
			if candidate.Version == current.Version && !candTime.After(curTime) {
				return nil, fmt.Errorf("%w: version %d and timestamp %s not newer than current", ErrRollbackDetected, candidate.Version, candidate.UpdatedAt)
			}
		}
	}

	return &candidate, nil
}

func (u *Updater) fetchBytes(ctx context.Context, targetURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	client := u.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("unexpected HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, MaxBlocklistBytes))
}

func decodeSignature(raw []byte) ([]byte, error) {
	if len(raw) == ed25519.SignatureSize {
		return raw, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == hex.EncodedLen(ed25519.SignatureSize) {
		if b, err := hex.DecodeString(trimmed); err == nil && len(b) == ed25519.SignatureSize {
			return b, nil
		}
	}
	if b, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(b) == ed25519.SignatureSize {
		return b, nil
	}
	return nil, fmt.Errorf("unexpected signature size %d", len(raw))
}

func writeAtomic(destPath string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(destPath), 0700); err != nil {
		return err
	}
	tmp := destPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, destPath)
}
