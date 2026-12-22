package licensing

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

// LIC-01 & LIC-02: Gumroad API verification (valid, 404, refunded/chargebacked) and 14-day offline grace token.
func TestLIC01_LIC02_GumroadAndOfflineGrace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		switch r.FormValue("license_key") {
		case "MG-VALID-KEY-2026":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":  true,
				"uses":     1,
				"purchase": map[string]any{"refunded": false, "chargebacked": false},
			})
		case "MG-REFUNDED-KEY":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":  true,
				"purchase": map[string]any{"refunded": true, "chargebacked": false},
			})
		case "MG-CHARGEBACK-KEY":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":  true,
				"purchase": map[string]any{"refunded": false, "chargebacked": true},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": false,
				"message": "That license does not exist",
			})
		}
	}))
	defer srv.Close()

	tokenPath := filepath.Join(t.TempDir(), "license.token")
	baseTime := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	client := NewClient("prod-123", tokenPath)
	client.Endpoint = srv.URL
	client.nowFunc = func() time.Time { return baseTime }

	// LIC-01: Invalid, refunded, and chargebacked keys denied.
	for _, badKey := range []string{"MG-BAD-KEY", "MG-REFUNDED-KEY", "MG-CHARGEBACK-KEY"} {
		if _, err := client.VerifyOnline(context.Background(), badKey); !errors.Is(err, ErrLicenseInvalid) {
			t.Fatalf("LIC-01 failed for %s: expected ErrLicenseInvalid, got %v", badKey, err)
		}
	}

	// LIC-01: Valid key activates Pro & caches grace token.
	tok, err := client.VerifyOnline(context.Background(), "MG-VALID-KEY-2026")
	if err != nil {
		t.Fatalf("LIC-01 VerifyOnline failed: %v", err)
	}
	fp := MachineFingerprint()
	if tok.MachineFingerprint != fp {
		t.Fatalf("expected machine fingerprint %s, got %s", fp, tok.MachineFingerprint)
	}

	// LIC-02: Day 13 offline succeeds.
	client.nowFunc = func() time.Time { return baseTime.Add(13 * 24 * time.Hour) }
	if _, err := client.VerifyOffline(fp); err != nil {
		t.Fatalf("LIC-02 failed: expected day 13 offline grace to pass, got %v", err)
	}

	// LIC-02: Different machine fingerprint rejected.
	if _, err := client.VerifyOffline("different-machine-fingerprint"); !errors.Is(err, ErrMachineMismatch) {
		t.Fatalf("LIC-02 failed: expected ErrMachineMismatch, got %v", err)
	}

	// LIC-02: Day 15 offline rejected (expired).
	client.nowFunc = func() time.Time { return baseTime.Add(15 * 24 * time.Hour) }
	if _, err := client.VerifyOffline(fp); !errors.Is(err, ErrGraceExpired) {
		t.Fatalf("LIC-02 failed: expected ErrGraceExpired on day 15, got %v", err)
	}

	// LIC-02: Tampered HMAC / payload rejected before expiration.
	client.nowFunc = func() time.Time { return baseTime.Add(2 * 24 * time.Hour) }
	tampered := *tok
	tampered.ExpiresAt = baseTime.Add(365 * 24 * time.Hour).Format(time.RFC3339)
	rawTampered, _ := json.Marshal(tampered)
	if _, err := client.VerifyTokenBytes(rawTampered, fp); !errors.Is(err, ErrTokenTampered) {
		t.Fatalf("LIC-02 failed: expected ErrTokenTampered on modified payload, got %v", err)
	}

	// Edge cases: empty key, malformed JSON token, missing offline token file.
	if _, err := client.VerifyOnline(context.Background(), "   "); !errors.Is(err, ErrLicenseInvalid) {
		t.Fatalf("expected ErrLicenseInvalid for blank key, got %v", err)
	}
	if _, err := client.VerifyTokenBytes([]byte(`{not-json`), fp); !errors.Is(err, ErrTokenTampered) {
		t.Fatalf("expected ErrTokenTampered for malformed JSON, got %v", err)
	}
	missingClient := NewClient("prod-123", filepath.Join(t.TempDir(), "missing.token"))
	if _, err := missingClient.VerifyOffline(fp); err == nil {
		t.Fatalf("expected error for missing offline token file")
	}
	if _, err := client.VerifyTokenBytes([]byte(`{"signature":"aa"}`), fp); !errors.Is(err, ErrTokenTampered) {
		t.Fatalf("expected ErrTokenTampered on missing fingerprint")
	}
	badExp := *tok
	badExp.ExpiresAt = "bad-time"
	badExp.Signature = client.computeTokenHMAC(&badExp)
	badExpRaw, _ := json.Marshal(badExp)
	if _, err := client.VerifyTokenBytes(badExpRaw, fp); !errors.Is(err, ErrTokenTampered) {
		t.Fatalf("expected ErrTokenTampered on bad expiry timestamp, got %v", err)
	}

	srvBadJSON := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("{invalid"))
	}))
	defer srvBadJSON.Close()
	cBad := NewClient("prod-123", tokenPath)
	cBad.Endpoint = srvBadJSON.URL
	if _, err := cBad.VerifyOnline(context.Background(), "KEY"); err == nil {
		t.Fatalf("expected error on invalid Gumroad JSON")
	}
}
