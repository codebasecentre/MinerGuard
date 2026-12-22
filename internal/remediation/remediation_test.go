package remediation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"minerguard/internal/scoring"
	"minerguard/internal/types"
)

// REM-01 & REM-02: Kill-safety denylist (AC-03) and masquerading binary non-protection.
func TestREM01_REM02_KillSafetyDenylistAndMasquerade(t *testing.T) {
	killCalled := false
	q, err := NewQuarantiner(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	q.terminateFn = func(int32, string) error {
		killCalled = true
		return nil
	}

	protectedCases := []struct {
		name    string
		pid     int32
		exePath string
		proc    string
	}{
		{"self_pid", int32(os.Getpid()), "", "minerguard"},
		{"parent_pid", int32(os.Getppid()), "", "parent"},
		{"pid_0", 0, "", "idle"},
		{"pid_1", 1, "/sbin/init", "init"},
	}
	for _, tc := range protectedCases {
		if err := q.KillOnly(tc.pid, tc.exePath, tc.proc); !errors.Is(err, ErrProtectedProcess) {
			t.Fatalf("REM-01 (%s): expected ErrProtectedProcess, got %v", tc.name, err)
		}
	}

	if runtime.GOOS == "windows" {
		if err := q.KillOnly(4, "", "System"); !errors.Is(err, ErrProtectedProcess) {
			t.Fatalf("REM-01 (win pid 4): expected ErrProtectedProcess, got %v", err)
		}
		sysRoot := os.Getenv("SystemRoot")
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		canonicalLsass := filepath.Join(sysRoot, "System32", "lsass.exe")
		if err := q.KillOnly(88888, canonicalLsass, "lsass.exe"); !errors.Is(err, ErrProtectedProcess) {
			t.Fatalf("REM-01 (System32 lsass.exe): expected ErrProtectedProcess, got %v", err)
		}
	}

	if killCalled {
		t.Fatalf("REM-01 failed: kill syscall must NEVER be invoked for protected PIDs")
	}

	// REM-02: Masquerading lsass.exe in C:\Users\Public\lsass.exe (or temp) MUST be allowed.
	fakeLsass := `C:\Users\Public\lsass.exe`
	if runtime.GOOS != "windows" {
		fakeLsass = "/tmp/lsass.exe"
	}
	if err := q.KillOnly(77777, fakeLsass, "lsass.exe"); err != nil {
		t.Fatalf("REM-02 failed: masquerading non-canonical binary must be remediable, got %v", err)
	}
}

// REM-03: Symlink attack prevention (O_NOFOLLOW / Windows reparse point).
func TestREM03_SymlinkAttackPrevention(t *testing.T) {
	tmpDir := t.TempDir()
	vaultDir := filepath.Join(tmpDir, "vault")
	sensitive := filepath.Join(tmpDir, "id_rsa_secret")
	if err := os.WriteFile(sensitive, []byte("SENSITIVE-KEY"), 0600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(tmpDir, "miner-link")

	q, err := NewQuarantiner(vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	q.terminateFn = func(int32, string) error { return nil }

	if symErr := os.Symlink(sensitive, linkPath); symErr == nil {
		_, err = q.QuarantineProcess(55555, linkPath, "miner-link", []string{"symlink test"}, 90)
		if err == nil {
			t.Fatalf("REM-03 failed: quarantine MUST reject symlink target")
		}
	} else {
		// On non-elevated Windows without Developer Mode, verify reparse-point / symlink rejection directly.
		if err := os.WriteFile(linkPath, []byte("dummy"), 0600); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "windows" {
			q.copySafeFn = func(src, vault string) (string, string, error) {
				return copySafeToVaultWithAttrs(src, vault, func(string) (uint32, error) {
					return 0x400, nil // windows.FILE_ATTRIBUTE_REPARSE_POINT
				})
			}
			_, err = q.QuarantineProcess(55555, linkPath, "miner-link", []string{"reparse test"}, 90)
			if err == nil || !strings.Contains(err.Error(), "symlink/reparse point") {
				t.Fatalf("REM-03 failed: expected reparse point rejection, got %v", err)
			}
		}
	}

	got, readErr := os.ReadFile(sensitive)
	if readErr != nil || string(got) != "SENSITIVE-KEY" {
		t.Fatalf("REM-03 failed: sensitive symlink target was altered or removed: %v", readErr)
	}
}

// REM-04: Cross-filesystem safe quarantine (EXDEV safe copy -> 0600 -> unlink -> atomic index).
func TestREM04_CrossFilesystemSafeQuarantine(t *testing.T) {
	srcDir := t.TempDir()
	vaultDir := filepath.Join(t.TempDir(), "vault")

	exeName := "mock-miner"
	if runtime.GOOS == "windows" {
		exeName += ".exe"
	}
	mockExe := filepath.Join(srcDir, exeName)

	helperSrc := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(helperSrc, []byte(`package main
import "time"
func main() { time.Sleep(30 * time.Second) }
`), 0600); err != nil {
		t.Fatal(err)
	}

	buildCmd := exec.Command("go", "build", "-o", mockExe, helperSrc)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build mock miner failed: %v\n%s", err, string(out))
	}

	rawBytes, err := os.ReadFile(mockExe)
	if err != nil {
		t.Fatal(err)
	}
	expectedSum := sha256.Sum256(rawBytes)
	expectedHex := hex.EncodeToString(expectedSum[:])

	cmd := exec.Command(mockExe)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start mock miner: %v", err)
	}
	pid := int32(cmd.Process.Pid)
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	time.Sleep(150 * time.Millisecond)

	q, err := NewQuarantiner(vaultDir)
	if err != nil {
		t.Fatal(err)
	}

	rec, err := q.QuarantineProcess(pid, mockExe, exeName, []string{"Mock miner test"}, 95)
	if err != nil {
		t.Fatalf("REM-04 QuarantineProcess failed: %v", err)
	}
	_ = cmd.Wait()

	if rec.SHA256 != expectedHex {
		t.Fatalf("expected SHA256 %s, got %s", expectedHex, rec.SHA256)
	}
	if _, err := os.Stat(mockExe); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected original mock miner %s to be unlinked, stat err=%v", mockExe, err)
	}

	info, err := os.Stat(rec.VaultPath)
	if err != nil {
		t.Fatalf("expected quarantined vault file at %s: %v", rec.VaultPath, err)
	}
	if runtime.GOOS != "windows" {
		if mode := info.Mode().Perm(); mode&0111 != 0 {
			t.Fatalf("quarantined binary must have no execute bits, got %o", mode)
		}
	}

	indexBytes, err := os.ReadFile(filepath.Join(vaultDir, "quarantine_index.json"))
	if err != nil {
		t.Fatalf("missing quarantine_index.json: %v", err)
	}
	var records []QuarantineRecord
	if err := json.Unmarshal(indexBytes, &records); err != nil || len(records) != 1 {
		t.Fatalf("invalid quarantine_index.json: err=%v len=%d", err, len(records))
	}
}

// REM-05, REM-06, REM-07: Allowlist SHA-256 bypass, Publisher signature check, and Path hardening.
func TestREM05_REM06_REM07_AllowlistChecks(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "tool.bin")
	content := []byte("miner-allowlist-test")
	if err := os.WriteFile(binPath, content, 0600); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(content)
	hexSum := hex.EncodeToString(h[:])

	// REM-05: SHA-256 bypasses scoring even with miner-like flags.
	alSHA := &types.Allowlist{Version: "1.1", SHA256: []string{hexSum}}
	snapMinerLike := types.ProcessSnapshot{
		PID:             500,
		Name:            "tool.bin",
		ExePath:         binPath,
		MatchedCLIFlags: []string{"--algo", "rx/0"},
	}
	allowed, _ := IsAllowlisted(&snapMinerLike, alSHA)
	if !allowed {
		t.Fatalf("REM-05 failed: expected SHA-256 allowlist match")
	}
	scored := scoring.ScoreProcess(scoring.ScoreInput{Snapshot: snapMinerLike, Allowlisted: allowed})
	if scored.RiskScore != 0 || scored.Severity != types.SeverityClean {
		t.Fatalf("REM-05 failed: allowlisted process must score 0/CLEAN, got %d/%s", scored.RiskScore, scored.Severity)
	}

	// REM-06: Publisher signature verification (valid vs tampered/unsigned).
	alPub := &types.Allowlist{Version: "1.1", Publishers: []string{"Microsoft Corporation", "Apple Inc."}}
	validPubSnap := types.ProcessSnapshot{PID: 501, Name: "trusted.exe", ExePath: `/usr/bin/trusted`}
	okValid, _ := IsAllowlistedWithVerifier(&validPubSnap, alPub, func(exe string, pubs []string) (bool, string) {
		return true, "Microsoft Corporation"
	})
	if !okValid {
		t.Fatalf("REM-06 failed: valid publisher signature must allowlist")
	}
	// Unsigned temp binary must fail real OS publisher verification.
	unsignedSnap := types.ProcessSnapshot{PID: 502, Name: "fake.exe", ExePath: binPath}
	if okUnsigned, _ := IsAllowlisted(&unsignedSnap, alPub); okUnsigned {
		t.Fatalf("REM-06 failed: unsigned binary must NOT pass publisher signature verification")
	}

	// REM-07: Relative ./ollama and temp /tmp/ollama rejected with warning; /usr/local/bin/ollama accepted.
	alPaths := &types.Allowlist{
		Version: "1.1",
		Paths:   []string{"./ollama", "/tmp/ollama", "/usr/local/bin/ollama"},
	}
	warns := ValidateAllowlist(alPaths)
	if len(warns) != 2 {
		t.Fatalf("REM-07 failed: expected 2 config warnings for ./ollama and /tmp/ollama, got %d (%v)", len(warns), warns)
	}
	if okTmp, _ := IsAllowlisted(&types.ProcessSnapshot{ExePath: "/tmp/ollama"}, alPaths); okTmp {
		t.Fatalf("REM-07 failed: /tmp/ollama must not be allowlisted")
	}
	if okRel, _ := IsAllowlisted(&types.ProcessSnapshot{ExePath: "./ollama"}, alPaths); okRel {
		t.Fatalf("REM-07 failed: ./ollama must not be allowlisted")
	}
	if okCanon, _ := IsAllowlisted(&types.ProcessSnapshot{ExePath: "/usr/local/bin/ollama"}, alPaths); !okCanon {
		t.Fatalf("REM-07 failed: canonical /usr/local/bin/ollama must be allowlisted")
	}
	if !strings.Contains(warns[0], "rejected") {
		t.Fatalf("REM-07 failed: unexpected warning text %q", warns[0])
	}

	// Verify real embedded-signed binary passes WinVerifyTrust if present on host.
	if runtime.GOOS == "windows" {
		signedCand := `C:\Program Files\Google\Chrome\Application\chrome.exe`
		if _, statErr := os.Stat(signedCand); statErr == nil {
			googlePub := &types.Allowlist{Version: "1.1", Publishers: []string{"Google"}}
			if okG, pubG := IsAllowlisted(&types.ProcessSnapshot{ExePath: signedCand}, googlePub); !okG {
				t.Fatalf("expected WinVerifyTrust to verify embedded signature on %s", signedCand)
			} else if !strings.Contains(strings.ToLower(pubG), "google") {
				t.Fatalf("unexpected signer note %q", pubG)
			}
			// Valid signed binary must NOT allowlist for an unrelated publisher name.
			otherPub := &types.Allowlist{Version: "1.1", Publishers: []string{"Unrelated Publisher Ltd."}}
			if okOther, _ := IsAllowlisted(&types.ProcessSnapshot{ExePath: signedCand}, otherPub); okOther {
				t.Fatalf("expected false when signer does not match allowed publishers")
			}
		}
		if okEmpty, _ := VerifyPublisherSignature("", []string{"Microsoft"}); okEmpty {
			t.Fatalf("expected false on empty path")
		}
		if okMissing, _ := VerifyPublisherSignature(filepath.Join(tmpDir, "missing.exe"), []string{"Microsoft"}); okMissing {
			t.Fatalf("expected false on missing file")
		}
	}

	// LoadAllowlist from explicit file, working directory, missing explicit file, and invalid JSON.
	alFile := filepath.Join(tmpDir, "allowlist.json")
	if err := os.WriteFile(alFile, []byte(`{"version":"1.1","paths":["/usr/local/bin/ollama"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	loadedAL, loadedPath, err := LoadAllowlist(alFile)
	if err != nil || loadedPath != alFile || len(loadedAL.Paths) != 1 {
		t.Fatalf("LoadAllowlist explicit failed: err=%v path=%s", err, loadedPath)
	}
	if _, _, err := LoadAllowlist(filepath.Join(tmpDir, "missing.json")); err == nil {
		t.Fatalf("expected error for missing explicit allowlist")
	}
	badAL := filepath.Join(tmpDir, "bad_allowlist.json")
	if err := os.WriteFile(badAL, []byte(`{not-json`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadAllowlist(badAL); err == nil {
		t.Fatalf("expected parse error for malformed allowlist.json")
	}
	if defAL, _, err := LoadAllowlist(""); err != nil || defAL == nil {
		t.Fatalf("LoadAllowlist default fallback failed: err=%v", err)
	}
	if _, err := DefaultConfigDir(); err != nil {
		t.Fatalf("DefaultConfigDir failed: %v", err)
	}
	if _, err := NewQuarantiner(""); err != nil {
		t.Fatalf("NewQuarantiner default vault failed: %v", err)
	}

	// QuarantineProcess error branches and appendIndexAtomic second record.
	qErr, _ := NewQuarantiner(filepath.Join(tmpDir, "errvault"))
	if _, err := qErr.QuarantineProcess(55556, "", "empty-exe", nil, 80); err == nil {
		t.Fatalf("expected error on empty exePath")
	}
	qErr.terminateFn = func(int32, string) error { return errors.New("term boom") }
	if _, err := qErr.QuarantineProcess(55556, binPath, "tool.bin", nil, 80); err == nil {
		t.Fatalf("expected terminate error propagation")
	}
	qErr.terminateFn = func(int32, string) error { return nil }
	qErr.copySafeFn = func(string, string) (string, string, error) { return "", "", errors.New("copy boom") }
	if _, err := qErr.QuarantineProcess(55556, binPath, "tool.bin", nil, 80); err == nil {
		t.Fatalf("expected copySafeFn error propagation")
	}
	qErr.copySafeFn = func(string, string) (string, string, error) { return "abc", filepath.Join(tmpDir, "abc.bin"), nil }
	qErr.removeFn = func(string) error { return errors.New("remove boom") }
	if _, err := qErr.QuarantineProcess(55556, binPath, "tool.bin", nil, 80); err == nil {
		t.Fatalf("expected removeFn error propagation")
	}
	if err := qErr.appendIndexAtomic(&QuarantineRecord{SHA256: "aaa", PID: 1}); err != nil {
		t.Fatalf("appendIndexAtomic 1st failed: %v", err)
	}
	if err := qErr.appendIndexAtomic(&QuarantineRecord{SHA256: "bbb", PID: 2}); err != nil {
		t.Fatalf("appendIndexAtomic 2nd failed: %v", err)
	}

	// Verify CheckKillSafety fails closed on critical Windows binary names with empty exePath,
	// and LoadAllowlist picks up allowlist.json from Cwd.
	if runtime.GOOS == "windows" {
		if err := CheckKillSafety(77777, "", "services.exe"); !errors.Is(err, ErrProtectedProcess) {
			t.Fatalf("expected ErrProtectedProcess for services.exe with empty path, got %v", err)
		}
	}
	cwdTestDir := t.TempDir()
	origWD, _ := os.Getwd()
	if err := os.Chdir(cwdTestDir); err == nil {
		defer func() { _ = os.Chdir(origWD) }()
		_ = os.WriteFile(filepath.Join(cwdTestDir, "allowlist.json"), []byte(`{"version":"1.1","paths":["/usr/bin/ffmpeg"]}`), 0600)
		if alCwd, pCwd, err := LoadAllowlist(""); err != nil || pCwd != "allowlist.json" || len(alCwd.Paths) != 1 {
			t.Fatalf("expected LoadAllowlist cwd discovery, err=%v path=%s", err, pCwd)
		}
	}
}
