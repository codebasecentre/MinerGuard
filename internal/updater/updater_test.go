package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"minerguard/internal/types"
)

// UPD-01 & UPD-02: Ed25519 valid update, 1-byte tamper, wrong-key signature, and rollback rejection.
func TestUPD01_UPD02_Ed25519AndRollbackProtection(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, wrongPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	destDir := t.TempDir()
	destPath := filepath.Join(destDir, "blocklist.json")

	v2 := types.Blocklist{
		Version:   2,
		UpdatedAt: "2026-12-22T10:00:00Z",
		Domains:   []string{"supportxmr.com"},
		Ports:     []uint32{3333},
	}
	v2Raw, _ := json.Marshal(v2)
	if err := os.WriteFile(destPath, v2Raw, 0600); err != nil {
		t.Fatal(err)
	}

	v3 := types.Blocklist{
		Version:   3,
		UpdatedAt: "2026-12-22T12:00:00Z",
		Domains:   []string{"supportxmr.com", "nanopool.org"},
		Ports:     []uint32{3333, 14433},
	}
	v3Raw, _ := json.Marshal(v3)
	v3Sig := ed25519.Sign(priv, v3Raw)

	up, err := NewUpdater(pub)
	if err != nil {
		t.Fatal(err)
	}

	// UPD-02 (a): 1-byte modified blocklist.json rejected.
	tamperedRaw := append([]byte(nil), v3Raw...)
	tamperedRaw[len(tamperedRaw)-2] = '4'
	srvTampered := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/blocklist.json" {
			_, _ = w.Write(tamperedRaw)
			return
		}
		_, _ = w.Write([]byte(hex.EncodeToString(v3Sig)))
	}))
	defer srvTampered.Close()

	if _, err := up.UpdateBlocklist(context.Background(), srvTampered.URL, destPath); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("UPD-02(a) failed: expected ErrSignatureInvalid, got %v", err)
	}

	// UPD-02 (b): Signed with wrong Ed25519 private key rejected.
	wrongSig := ed25519.Sign(wrongPriv, v3Raw)
	srvWrongKey := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/blocklist.json" {
			_, _ = w.Write(v3Raw)
			return
		}
		_, _ = w.Write(wrongSig)
	}))
	defer srvWrongKey.Close()

	if _, err := up.UpdateBlocklist(context.Background(), srvWrongKey.URL, destPath); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("UPD-02(b) failed: expected ErrSignatureInvalid for wrong signing key, got %v", err)
	}

	// UPD-02 (c): Valid signature but lower version/updated_at (rollback) rejected.
	v1 := types.Blocklist{
		Version:   1,
		UpdatedAt: "2026-12-20T00:00:00Z",
		Domains:   []string{"oldpool.org"},
		Ports:     []uint32{3333},
	}
	v1Raw, _ := json.Marshal(v1)
	v1Sig := ed25519.Sign(priv, v1Raw)
	srvRollback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/blocklist.json" {
			_, _ = w.Write(v1Raw)
			return
		}
		_, _ = w.Write(v1Sig)
	}))
	defer srvRollback.Close()

	if _, err := up.UpdateBlocklist(context.Background(), srvRollback.URL, destPath); !errors.Is(err, ErrRollbackDetected) {
		t.Fatalf("UPD-02(c) failed: expected ErrRollbackDetected on version downgrade, got %v", err)
	}

	afterReject, _ := os.ReadFile(destPath)
	if string(afterReject) != string(v2Raw) {
		t.Fatalf("UPD-02 failed: previous valid blocklist was overwritten on failure")
	}

	// UPD-01: Valid signed v3 update succeeds and atomically updates blocklist.json.
	srvValid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/blocklist.json" {
			_, _ = w.Write(v3Raw)
			return
		}
		_, _ = w.Write([]byte(hex.EncodeToString(v3Sig)))
	}))
	defer srvValid.Close()

	got, err := up.UpdateBlocklist(context.Background(), srvValid.URL, destPath)
	if err != nil {
		t.Fatalf("UPD-01 failed: expected valid signed v3 update to succeed, got %v", err)
	}
	if got.Version != 3 || len(got.Domains) != 2 {
		t.Fatalf("UPD-01 failed: unexpected blocklist %+v", got)
	}

	// Additional edge cases: embedded public key constructor, invalid key length, base64 signature, same-version rollback.
	if defUp, err := NewUpdater(nil); err != nil || len(defUp.PublicKey) != ed25519.PublicKeySize {
		t.Fatalf("NewUpdater(nil) failed: err=%v", err)
	}
	if _, err := NewUpdater([]byte("short")); err == nil {
		t.Fatalf("expected error on invalid Ed25519 key length")
	}
	v4 := types.Blocklist{Version: 4, UpdatedAt: "2026-12-23T00:00:00Z", Domains: []string{"supportxmr.com"}}
	v4Raw, _ := json.Marshal(v4)
	v4Sig := ed25519.Sign(priv, v4Raw)
	b64Sig := []byte(base64.StdEncoding.EncodeToString(v4Sig))
	if bl, err := up.VerifyAndValidate(v4Raw, b64Sig, &v3); err != nil || bl.Version != 4 {
		t.Fatalf("base64 signature VerifyAndValidate failed: err=%v", err)
	}
	if _, err := up.VerifyAndValidate(v3Raw, v3Sig, &v3); !errors.Is(err, ErrRollbackDetected) {
		t.Fatalf("expected ErrRollbackDetected when version and timestamp are not newer, got %v", err)
	}

	// HTTP 404 download failures, bad signature format, invalid JSON, bad version/timestamp.
	srv404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv404.Close()
	if _, err := up.UpdateBlocklist(context.Background(), srv404.URL, destPath); err == nil {
		t.Fatalf("expected error on HTTP 404 blocklist download")
	}

	srvSig404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/blocklist.json" {
			_, _ = w.Write(v4Raw)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srvSig404.Close()
	if _, err := up.UpdateBlocklist(context.Background(), srvSig404.URL, destPath); err == nil {
		t.Fatalf("expected error on HTTP 404 signature download")
	}

	if _, err := up.VerifyAndValidate(v4Raw, []byte("bad-sig"), &v3); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid on malformed sig")
	}

	badVerRaw := []byte(`{"version":0,"updated_at":"2026-12-23T00:00:00Z"}`)
	if _, err := up.VerifyAndValidate(badVerRaw, ed25519.Sign(priv, badVerRaw), &v3); !errors.Is(err, ErrRollbackDetected) {
		t.Fatalf("expected ErrRollbackDetected for version 0")
	}
	badTimeRaw := []byte(`{"version":5,"updated_at":"not-a-timestamp"}`)
	if _, err := up.VerifyAndValidate(badTimeRaw, ed25519.Sign(priv, badTimeRaw), &v3); err == nil {
		t.Fatalf("expected error on invalid updated_at timestamp")
	}
	olderTimeRaw := []byte(`{"version":3,"updated_at":"2026-12-21T00:00:00Z"}`)
	if _, err := up.VerifyAndValidate(olderTimeRaw, ed25519.Sign(priv, olderTimeRaw), &v3); !errors.Is(err, ErrRollbackDetected) {
		t.Fatalf("expected ErrRollbackDetected for older timestamp")
	}
	badJSONRaw := []byte(`{not-json`)
	if _, err := up.VerifyAndValidate(badJSONRaw, ed25519.Sign(priv, badJSONRaw), &v3); err == nil {
		t.Fatalf("expected parse error for malformed blocklist JSON")
	}
	if _, err := up.UpdateBlocklist(context.Background(), "http://127.0.0.1:1", destPath); err == nil {
		t.Fatalf("expected connection error for closed port")
	}
}
