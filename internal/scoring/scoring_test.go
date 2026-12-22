package scoring

import (
	"encoding/json"
	"testing"

	"minerguard/internal/types"
)

// SCR-01: Exact indicator weights & 0-100 score cap.
func TestSCR01_ExactIndicatorWeightsAndCap(t *testing.T) {
	// Pool IP (+55) + CLI (+45) + XMR Wallet (+40) + Masquerade (+35) = 175 -> capped at 100 (HIGH, exit code 2).
	f := ScoreProcess(ScoreInput{
		Snapshot: types.ProcessSnapshot{
			PID:             14892,
			Name:            "kworker",
			ExePath:         "/dev/shm/.x/kworker",
			MatchedCLIFlags: []string{"--algo"},
			XMRWallets:      []string{"44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A"},
			Masquerading:    true,
		},
		Connections: []types.ConnectionFinding{
			{RemoteIP: "198.51.100.42", RemotePort: 3333, Protocol: "tcp", MatchedPool: "supportxmr.com", IsPoolMatch: true, IsPoolPort: true},
		},
	})
	if f.RiskScore != 100 || f.Severity != types.SeverityHigh {
		t.Fatalf("SCR-01 failed: expected 100/HIGH, got %d/%s", f.RiskScore, f.Severity)
	}
	report := &types.ScanReport{Summary: types.ScanSummary{High: 1}}
	if ExitCodeForReport(report) != types.ExitHigh {
		t.Fatalf("SCR-01 failed: expected exit code 2")
	}
}

// SCR-02: Unverified port alone vs pool IP (Jupyter port 8888 scores 30 MEDIUM, never HIGH).
func TestSCR02_UnverifiedPortVsPoolIP(t *testing.T) {
	jupyter := ScoreProcess(ScoreInput{
		Snapshot: types.ProcessSnapshot{PID: 500, Name: "jupyter-notebook"},
		Connections: []types.ConnectionFinding{
			{RemoteIP: "93.184.216.34", RemotePort: 8888, Protocol: "tcp", IsPoolPort: true},
		},
	})
	if jupyter.RiskScore != 30 || jupyter.Severity != types.SeverityMedium {
		t.Fatalf("SCR-02 failed: expected 30/MEDIUM, got %d/%s", jupyter.RiskScore, jupyter.Severity)
	}
}

// SCR-03: Classification boundary values 0, 29, 30, 59, 60, 100.
func TestSCR03_ClassificationBoundaries(t *testing.T) {
	cases := []struct {
		score    int
		wantSev  string
		wantExit int
	}{
		{0, types.SeverityClean, types.ExitClean},
		{29, types.SeverityClean, types.ExitClean},
		{30, types.SeverityMedium, types.ExitMedium},
		{59, types.SeverityMedium, types.ExitMedium},
		{60, types.SeverityHigh, types.ExitHigh},
		{100, types.SeverityHigh, types.ExitHigh},
	}
	for _, tc := range cases {
		sev := Classify(tc.score)
		if sev != tc.wantSev {
			t.Fatalf("SCR-03 failed for score %d: got %s, want %s", tc.score, sev, tc.wantSev)
		}
		rep := &types.ScanReport{}
		switch sev {
		case types.SeverityHigh:
			rep.Summary.High = 1
		case types.SeverityMedium:
			rep.Summary.Medium = 1
		default:
			rep.Summary.Clean = 1
		}
		if code := ExitCodeForReport(rep); code != tc.wantExit {
			t.Fatalf("SCR-03 exit code for %s: got %d, want %d", sev, code, tc.wantExit)
		}
	}
}

// SCR-04: Duplicate category deduplication (5 CLI flags -> +45 once; 2 XMR wallets -> +40 once).
func TestSCR04_DuplicateCategoryDeduplication(t *testing.T) {
	f := ScoreProcess(ScoreInput{
		Snapshot: types.ProcessSnapshot{
			PID:             600,
			Name:            "xmrig",
			MatchedCLIFlags: []string{"--algo", "rx/0", "--donate-level", "--url=", "--threads="},
			XMRWallets: []string{
				"44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A",
				"888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H",
			},
		},
	})
	if f.RiskScore != 85 {
		t.Fatalf("SCR-04 failed: expected 45 + 40 = 85, got %d", f.RiskScore)
	}
}

// SCN-09: ETH false-positive guard in scoring engine.
func TestSCN09_ETHFalsePositiveGuard(t *testing.T) {
	standalone := ScoreProcess(ScoreInput{
		Snapshot: types.ProcessSnapshot{
			PID:        1001,
			Name:       "git",
			Cmdline:    "git commit -m deploy 0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
			ETHWallets: []string{"0x742d35Cc6634C0532925a3b844Bc454e4438f44e"},
			CPUPercent: 5.0,
		},
	})
	if standalone.RiskScore != 0 || standalone.Severity != types.SeverityClean {
		t.Fatalf("SCN-09 failed: standalone ETH hex string must score 0/CLEAN, got %d/%s", standalone.RiskScore, standalone.Severity)
	}

	paired := ScoreProcess(ScoreInput{
		Snapshot: types.ProcessSnapshot{
			PID:             1002,
			Name:            "ethminer",
			MatchedCLIFlags: []string{"ethash"},
			ETHWallets:      []string{"0x742d35Cc6634C0532925a3b844Bc454e4438f44e"},
		},
	})
	if paired.RiskScore != 85 || paired.Severity != types.SeverityHigh {
		t.Fatalf("SCN-09 failed: ETH + --algo ethash must score 85/HIGH, got %d/%s", paired.RiskScore, paired.Severity)
	}
}

// SCR-05 & SCR-06: Benign high-CPU workload (AC-01) and simulated miner fixture (AC-02).
func TestSCR05_SCR06_AcceptanceScenariosAndJSON(t *testing.T) {
	// SCR-05 (AC-01): ffmpeg at 95% CPU with 0 network/CLI/masquerade -> 25 (CLEAN, exit 0).
	ffmpeg := ScoreProcess(ScoreInput{
		Snapshot: types.ProcessSnapshot{
			PID:        2002,
			Name:       "ffmpeg",
			ExePath:    "/usr/bin/ffmpeg",
			CPUPercent: 95.0,
		},
		Behavior: types.BehavioralSignals{SustainedHighCPU: true},
	})
	if ffmpeg.RiskScore != 25 || ffmpeg.Severity != types.SeverityClean {
		t.Fatalf("SCR-05 failed: expected 25/CLEAN, got %d/%s", ffmpeg.RiskScore, ffmpeg.Severity)
	}

	// SCR-06 (AC-02): /tmp/kworker --algo rx/0 --url=pool.supportxmr.com:3333 -> >=60 (HIGH, exit 2).
	miner := ScoreProcess(ScoreInput{
		Snapshot: types.ProcessSnapshot{
			PID:             14892,
			Name:            "kworker",
			ExePath:         "/tmp/kworker",
			Cmdline:         "/tmp/kworker --algo rx/0 --url=pool.supportxmr.com:3333",
			MatchedCLIFlags: []string{"--algo", "rx/0", "--url="},
			Masquerading:    true,
		},
		Connections: []types.ConnectionFinding{
			{RemoteIP: "198.51.100.42", RemotePort: 3333, Protocol: "tcp", MatchedPool: "supportxmr.com", IsPoolMatch: true, IsPoolPort: true},
		},
	})
	if miner.RiskScore < 60 || miner.Severity != types.SeverityHigh || len(miner.Reasons) < 3 {
		t.Fatalf("SCR-06 failed: expected >=60 HIGH with reasons, got %d/%s (%v)", miner.RiskScore, miner.Severity, miner.Reasons)
	}

	report := types.ScanReport{
		SchemaVersion:       types.SchemaVersion,
		ScanID:              "mg-20261222-181400",
		Timestamp:           "2026-12-22T18:14:00+05:00",
		Host:                types.HostInfo{Hostname: "dev-workstation", OS: "linux", Arch: "amd64", Elevated: false},
		DurationMs:          842,
		Warnings:            []string{},
		Summary:             types.ScanSummary{ProcessesScanned: 248, Clean: 247, High: 1},
		ProcessFindings:     []types.ProcessFinding{miner},
		PersistenceFindings: []types.PersistenceFinding{},
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil || decoded["schema_version"] != "1.1" {
		t.Fatalf("Section 4.1 JSON contract failed: %v", err)
	}

	// Cover BYOVD, Fileless, IdleEvasion, BTC wallet, DPI on pool port only, and ExitCodeForReport persistence checks.
	extra := ScoreProcess(ScoreInput{
		Snapshot: types.ProcessSnapshot{
			PID:           901,
			Name:          "kworker",
			CPUPercent:    75.0,
			FilelessOrDel: true,
			BTCWallets:    []string{"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"},
		},
		Connections: []types.ConnectionFinding{
			{RemoteIP: "93.184.216.34", RemotePort: 3333, Protocol: "tcp", IsPoolPort: true, DPIStratum: true},
		},
		Behavior: types.BehavioralSignals{
			IdleEvasion: true,
			BYOVDDriver: "WinRing0x64.sys",
		},
	})
	if extra.RiskScore != 100 || extra.Severity != types.SeverityHigh {
		t.Fatalf("expected capped 100/HIGH, got %d/%s", extra.RiskScore, extra.Severity)
	}
	if ExitCodeForReport(nil) != types.ExitError {
		t.Fatalf("expected ExitError for nil report")
	}
	if ExitCodeForReport(&types.ScanReport{PersistenceFindings: []types.PersistenceFinding{{Severity: types.SeverityHigh}}}) != types.ExitHigh {
		t.Fatalf("expected ExitHigh for HIGH persistence finding")
	}
	if ExitCodeForReport(&types.ScanReport{PersistenceFindings: []types.PersistenceFinding{{Severity: types.SeverityMedium}}}) != types.ExitMedium {
		t.Fatalf("expected ExitMedium for MEDIUM persistence finding")
	}
}
