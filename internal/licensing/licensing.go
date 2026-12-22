package licensing

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultGumroadEndpoint is the Gumroad License Verification API endpoint (FR-07.1).
	DefaultGumroadEndpoint = "https://api.gumroad.com/v2/licenses/verify"
	// OfflineGraceDuration grants 14 days of offline Pro operation after online validation.
	OfflineGraceDuration = 14 * 24 * time.Hour

	defaultAppHMACSeed = "minerguard-pro-license-v1.1-hmac-seed"
)

var (
	ErrLicenseInvalid   = errors.New("license verification failed")
	ErrGraceExpired     = errors.New("14-day offline license grace period expired")
	ErrTokenTampered    = errors.New("offline license token signature invalid")
	ErrMachineMismatch  = errors.New("offline license token bound to a different machine")
)

// GraceToken is the machine-bound, HMAC-SHA256-signed 14-day offline cache record.
type GraceToken struct {
	LicenseKeyHash     string `json:"license_key_hash"`
	MachineFingerprint string `json:"machine_fingerprint"`
	ValidatedAt        string `json:"validated_at"`
	ExpiresAt          string `json:"expires_at"`
	Signature          string `json:"signature"`
}

// GumroadResponse captures the relevant fields from POST /v2/licenses/verify.
type GumroadResponse struct {
	Success  bool   `json:"success"`
	Message  string `json:"message,omitempty"`
	Uses     int    `json:"uses,omitempty"`
	Purchase struct {
		Refunded          bool `json:"refunded"`
		Chargebacked      bool `json:"chargebacked"`
		SubscriptionEnded bool `json:"subscription_ended_at_present,omitempty"`
	} `json:"purchase,omitempty"`
}

// Client handles online Gumroad validation and 14-day machine-bound offline grace verification.
type Client struct {
	Endpoint   string
	ProductID  string
	TokenPath  string
	HTTPClient *http.Client
	hmacSecret string
	nowFunc    func() time.Time
}

// NewClient constructs a licensing Client with sensible defaults.
func NewClient(productID, tokenPath string) *Client {
	return &Client{
		Endpoint:   DefaultGumroadEndpoint,
		ProductID:  productID,
		TokenPath:  tokenPath,
		HTTPClient: &http.Client{Timeout: 8 * time.Second},
		hmacSecret: defaultAppHMACSeed,
		nowFunc:    time.Now,
	}
}

// MachineFingerprint computes a non-PII SHA-256 fingerprint from hostname + OS machine-id (FR-07.1).
func MachineFingerprint() string {
	host, _ := os.Hostname()
	mid := readOSMachineID()
	sum := sha256.Sum256([]byte(host + "|" + mid))
	return hex.EncodeToString(sum[:])
}

// VerifyOnline validates a license key against Gumroad and persists a 14-day offline grace token.
func (c *Client) VerifyOnline(ctx context.Context, licenseKey string) (*GraceToken, error) {
	key := strings.TrimSpace(licenseKey)
	if key == "" {
		return nil, fmt.Errorf("%w: empty license key", ErrLicenseInvalid)
	}

	form := url.Values{}
	if c.ProductID != "" {
		form.Set("product_id", c.ProductID)
	}
	form.Set("license_key", key)
	form.Set("increment_uses_count", "false")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 8 * time.Second}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gumroad request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, err
	}

	var gr GumroadResponse
	if err := json.Unmarshal(body, &gr); err != nil {
		return nil, fmt.Errorf("invalid gumroad response: %w", err)
	}
	if resp.StatusCode >= 400 || !gr.Success || gr.Purchase.Refunded || gr.Purchase.Chargebacked {
		msg := gr.Message
		if msg == "" {
			msg = "license rejected"
		}
		return nil, fmt.Errorf("%w: %s", ErrLicenseInvalid, msg)
	}

	fp := MachineFingerprint()
	tok := c.CreateSignedToken(key, fp, c.nowFunc().UTC())
	if c.TokenPath != "" {
		if err := SaveTokenAtomic(c.TokenPath, tok); err != nil {
			return nil, err
		}
	}
	return tok, nil
}

// CreateSignedToken builds an HMAC-SHA256-signed 14-day grace token bound to fingerprint.
func (c *Client) CreateSignedToken(licenseKey, fingerprint string, validatedAt time.Time) *GraceToken {
	keyHash := sha256.Sum256([]byte(strings.TrimSpace(licenseKey)))
	tok := &GraceToken{
		LicenseKeyHash:     hex.EncodeToString(keyHash[:]),
		MachineFingerprint: fingerprint,
		ValidatedAt:        validatedAt.UTC().Format(time.RFC3339),
		ExpiresAt:          validatedAt.UTC().Add(OfflineGraceDuration).Format(time.RFC3339),
	}
	tok.Signature = c.computeTokenHMAC(tok)
	return tok
}

// VerifyOffline checks the cached token's HMAC signature, machine fingerprint, and 14-day expiration.
func (c *Client) VerifyOffline(fingerprint string) (*GraceToken, error) {
	if c.TokenPath == "" {
		return nil, errors.New("no token path configured")
	}
	data, err := os.ReadFile(c.TokenPath)
	if err != nil {
		return nil, err
	}
	return c.VerifyTokenBytes(data, fingerprint)
}

// VerifyTokenBytes validates serialized GraceToken bytes against HMAC, machine fingerprint, and expiration.
func (c *Client) VerifyTokenBytes(data []byte, fingerprint string) (*GraceToken, error) {
	var tok GraceToken
	if err := json.Unmarshal(data, &tok); err != nil {
		return nil, fmt.Errorf("%w: malformed token", ErrTokenTampered)
	}
	if tok.Signature == "" || tok.MachineFingerprint == "" {
		return nil, fmt.Errorf("%w: missing fields", ErrTokenTampered)
	}

	expectedSig := c.computeTokenHMAC(&tok)
	gotBytes, err1 := hex.DecodeString(tok.Signature)
	expBytes, err2 := hex.DecodeString(expectedSig)
	if err1 != nil || err2 != nil || !hmac.Equal(gotBytes, expBytes) {
		return nil, ErrTokenTampered
	}

	if tok.MachineFingerprint != fingerprint {
		return nil, ErrMachineMismatch
	}

	expAt, err := time.Parse(time.RFC3339, tok.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid expiry timestamp", ErrTokenTampered)
	}
	if !c.nowFunc().UTC().Before(expAt) {
		return nil, ErrGraceExpired
	}

	return &tok, nil
}

func (c *Client) computeTokenHMAC(tok *GraceToken) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s",
		tok.LicenseKeyHash,
		tok.MachineFingerprint,
		tok.ValidatedAt,
		tok.ExpiresAt,
	)
	mac := hmac.New(sha256.New, []byte(c.hmacSecret+"|"+tok.MachineFingerprint))
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

// SaveTokenAtomic writes the grace token atomically with 0600 permissions.
func SaveTokenAtomic(path string, tok *GraceToken) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(tok, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, bytes.TrimSpace(data), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
