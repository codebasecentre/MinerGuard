package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"minerguard/internal/types"
)

// CLI-01 & CLI-02: JSON schema v1.1 validation and zero ANSI escape sequences in --json mode.
func TestCLI01_CLI02_JSONSchemaAndZeroANSI(t *testing.T) {
	var stdout, stderr bytes.Buffer
	streams := ioStreams{
		in:  strings.NewReader(""),
		out: &stdout,
		err: &stderr,
	}

	code := runWithIO([]string{"--scan", "--json", "--offline", "--blocklist", "../../configs/blocklist.json"}, streams)
	if code == types.ExitError {
		t.Fatalf("CLI-01 failed with ExitError (%d): stderr=%s", code, stderr.String())
	}

	raw := stdout.String()
	// CLI-02: Zero ANSI escape sequences or spinner chars.
	if strings.Contains(raw, "\x1b[") || strings.Contains(raw, "\u001b[") {
		t.Fatalf("CLI-02 failed: ANSI escape code found in --json output")
	}

	var decoded map[string]any
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		t.Fatalf("CLI-01 invalid JSON: %v\nraw=%s", err, raw)
	}
	if decoded["schema_version"] != "1.1" {
		t.Fatalf("CLI-01 expected schema_version 1.1, got %v", decoded["schema_version"])
	}
	for _, key := range []string{"host", "warnings", "summary", "process_findings", "persistence_findings"} {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("CLI-01 missing Section 4.1 key %q", key)
		}
	}
}

// CLI-03: Confirmation prompt ("n\n" aborts) vs --yes (executes non-interactively).
func TestCLI03_ConfirmationPromptVsYes(t *testing.T) {
	finding := types.ProcessFinding{PID: 9999, Name: "mock-miner", RiskScore: 95, Severity: types.SeverityHigh}

	killCount := 0
	var outNo, errNo bytes.Buffer
	actionNo := applyRemediationWithAction(
		cliOptions{kill: true, yes: false},
		finding,
		ioStreams{in: strings.NewReader("n\n"), out: &outNo, err: &errNo},
		nil,
		func() error { killCount++; return nil },
	)
	if actionNo != "skipped_by_user" || killCount != 0 {
		t.Fatalf("CLI-03 failed: expected skipped_by_user and 0 kills on 'n', got action=%s kills=%d", actionNo, killCount)
	}

	var outYes, errYes bytes.Buffer
	actionYes := applyRemediationWithAction(
		cliOptions{kill: true, yes: true},
		finding,
		ioStreams{in: strings.NewReader(""), out: &outYes, err: &errYes},
		nil,
		func() error { killCount++; return nil },
	)
	if actionYes != "killed" || killCount != 1 {
		t.Fatalf("CLI-03 failed: expected killed and 1 kill with --yes, got action=%s kills=%d", actionYes, killCount)
	}
}
