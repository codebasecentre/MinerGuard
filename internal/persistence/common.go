package persistence

import (
	"fmt"
	"strings"

	"minerguard/internal/scanner"
	"minerguard/internal/types"
)

// AuditResult aggregates persistence findings, non-fatal warnings, and detected BYOVD kernel drivers.
type AuditResult struct {
	Findings           []types.PersistenceFinding
	Warnings           []string
	LoadedBYOVDDrivers []string
}

var suspiciousEntryPaths = []string{
	"/tmp/",
	"/dev/shm/",
	"/var/tmp/",
	"/run/user/",
	"/.cache/",
	`\temp\`,
	`%temp%\`,
	`\tmp\`,
	`\appdata\roaming\`,
	`%appdata%\`,
	`\appdata\local\temp\`,
	`\users\public\`,
	`\programdata\`,
}

// EvaluateEntry inspects a persistence command/entry string for miner flags, wallets, or suspicious paths.
func EvaluateEntry(mechanism, location, entry string) (types.PersistenceFinding, bool) {
	trimmed := strings.TrimSpace(entry)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return types.PersistenceFinding{}, false
	}

	flags := scanner.MatchCLIFlags(trimmed)
	xmr, btc, _ := scanner.MatchWallets(trimmed)

	lower := strings.ToLower(trimmed)
	suspiciousPath := ""
	for _, p := range suspiciousEntryPaths {
		if strings.Contains(lower, p) {
			suspiciousPath = strings.Trim(p, `/\`)
			break
		}
	}

	hasMinerIndicator := len(flags) > 0 || len(xmr) > 0 || len(btc) > 0 ||
		strings.Contains(lower, "xmrig") ||
		strings.Contains(lower, "nbminer") ||
		strings.Contains(lower, "t-rex") ||
		strings.Contains(lower, "lolminer") ||
		strings.Contains(lower, "gminer")

	hasConfigFlag := strings.Contains(lower, " -c ") || strings.Contains(lower, "--config")

	if !hasMinerIndicator && suspiciousPath == "" {
		return types.PersistenceFinding{}, false
	}

	var reasons []string
	if suspiciousPath != "" {
		reasons = append(reasons, fmt.Sprintf("Suspicious execution path (%s)", suspiciousPath))
	}
	if len(flags) > 0 {
		reasons = append(reasons, fmt.Sprintf("miner CLI flags (%s)", strings.Join(flags, ", ")))
	}
	if hasConfigFlag {
		reasons = append(reasons, "miner config flag")
	}
	if len(xmr) > 0 || len(btc) > 0 {
		reasons = append(reasons, "cryptocurrency wallet address")
	}

	severity := types.SeverityMedium
	if (hasMinerIndicator && suspiciousPath != "") || len(flags) >= 2 || len(xmr) > 0 || (suspiciousPath != "" && hasConfigFlag) {
		severity = types.SeverityHigh
	}

	return types.PersistenceFinding{
		Mechanism: mechanism,
		Location:  location,
		Entry:     trimmed,
		Severity:  severity,
		Reason:    strings.Join(reasons, "; "),
	}, true
}
