package tests

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"minerguard/internal/network"
	"minerguard/internal/remediation"
	"minerguard/internal/scanner"
	"minerguard/internal/scoring"
	"minerguard/internal/types"
)

// TestAcceptanceCriteria_AC01_BenignHighCPU verifies AC-01: benign high-CPU / allowlisted process scores CLEAN (exit 0).
func TestAcceptanceCriteria_AC01_BenignHighCPU(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "ollama")
	data := []byte("mock-ollama-binary")
	if err := os.WriteFile(tmpFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)

	al := &types.Allowlist{
		Version: "1.1",
		SHA256:  []string{hex.EncodeToString(sum[:])},
	}

	snap := types.ProcessSnapshot{
		PID:        3001,
		Name:       "ollama",
		ExePath:    tmpFile,
		Cmdline:    tmpFile + " serve",
		CPUPercent: 94.0,
	}
	s := scanner.New()
	s.AnalyzeSnapshot(&snap, false)
	allowlisted, _ := remediation.IsAllowlisted(&snap, al)
	if !allowlisted {
		t.Fatalf("expected SHA-256 allowlist match")
	}

	scored := scoring.ScoreProcess(scoring.ScoreInput{
		Snapshot:    snap,
		Behavior:    types.BehavioralSignals{SustainedHighCPU: true},
		Allowlisted: allowlisted,
	})
	if scored.RiskScore > 29 || scored.Severity != types.SeverityClean {
		t.Fatalf("AC-01 failed: expected CLEAN (0-29), got %d/%s", scored.RiskScore, scored.Severity)
	}

	report := &types.ScanReport{
		SchemaVersion: types.SchemaVersion,
		Summary:       types.ScanSummary{ProcessesScanned: 1, Clean: 1},
	}
	if code := scoring.ExitCodeForReport(report); code != types.ExitClean {
		t.Fatalf("AC-01 failed: expected exit code 0, got %d", code)
	}
}

// TestAcceptanceCriteria_AC02_SimulatedMinersAndJSON verifies AC-02: CLI miner and zero-flag config.json miner score >= 60 (HIGH, exit 2).
func TestAcceptanceCriteria_AC02_SimulatedMinersAndJSON(t *testing.T) {
	bl, err := network.LoadBlocklist(filepath.Join("..", "configs", "blocklist.json"))
	if err != nil {
		t.Fatal(err)
	}
	det, err := network.NewDetector(bl, true, false)
	if err != nil {
		t.Fatal(err)
	}

	// Case A: CLI flags + pool connection.
	conn, ok := det.MatchConnection("198.51.100.42", 3333, "tcp")
	if !ok || !conn.IsPoolMatch {
		t.Fatalf("expected blocklist IP match in configs/blocklist.json")
	}

	s := scanner.New()
	cliMiner := types.ProcessSnapshot{
		PID:     4001,
		Name:    "xmrig",
		Cmdline: "xmrig --algo rx/0 --url=pool.supportxmr.com:3333",
	}
	s.AnalyzeSnapshot(&cliMiner, true)
	scoredA := scoring.ScoreProcess(scoring.ScoreInput{
		Snapshot:    cliMiner,
		Connections: []types.ConnectionFinding{conn},
	})
	if scoredA.RiskScore < 60 || scoredA.Severity != types.SeverityHigh {
		t.Fatalf("AC-02 Case A failed: expected >= 60 HIGH, got %d/%s", scoredA.RiskScore, scoredA.Severity)
	}

	// Case B: Zero-flag miner reading config.json with Monero wallet.
	tmpDir := t.TempDir()
	xmr := "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A"
	cfg := filepath.Join(tmpDir, "config.json")
	if err := os.WriteFile(cfg, []byte(`{"pools":[{"algo":"rx/0","url":"stratum+tcp://pool.supportxmr.com:3333","user":"`+xmr+`"}]}`), 0600); err != nil {
		t.Fatal(err)
	}

	zeroArgMiner := types.ProcessSnapshot{
		PID:        4002,
		Name:       "kworker",
		ExePath:    filepath.Join(tmpDir, "kworker"),
		Cwd:        tmpDir,
		Cmdline:    filepath.Join(tmpDir, "kworker"),
		CPUPercent: 88.0,
	}
	s.AnalyzeSnapshot(&zeroArgMiner, false)
	scoredB := scoring.ScoreProcess(scoring.ScoreInput{
		Snapshot: zeroArgMiner,
	})
	if scoredB.RiskScore < 60 || scoredB.Severity != types.SeverityHigh {
		t.Fatalf("AC-02 Case B failed: expected >= 60 HIGH, got %d/%s", scoredB.RiskScore, scoredB.Severity)
	}

	report := &types.ScanReport{
		SchemaVersion:       types.SchemaVersion,
		ScanID:              "mg-test",
		Timestamp:           "2026-12-22T18:00:00Z",
		Host:                types.HostInfo{Hostname: "test", OS: "linux", Arch: "amd64"},
		Warnings:            []string{},
		Summary:             types.ScanSummary{ProcessesScanned: 2, High: 2},
		ProcessFindings:     []types.ProcessFinding{scoredA, scoredB},
		PersistenceFindings: []types.PersistenceFinding{},
	}
	if code := scoring.ExitCodeForReport(report); code != types.ExitHigh {
		t.Fatalf("AC-02 failed: expected exit code 2, got %d", code)
	}

	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var roundTrip types.ScanReport
	if err := json.Unmarshal(raw, &roundTrip); err != nil || roundTrip.SchemaVersion != "1.1" {
		t.Fatalf("AC-02 JSON validation failed: err=%v schema=%s", err, roundTrip.SchemaVersion)
	}
}
