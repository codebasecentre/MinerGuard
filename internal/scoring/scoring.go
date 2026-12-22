package scoring

import (
	"fmt"
	"strings"

	"minerguard/internal/types"
)

// Weights defined in MG-SRS-1.1 Section 3.5.
const (
	WeightPoolIPOrDomain = 55
	WeightDPIStratum     = 10
	WeightPoolPortOnly   = 30
	WeightCLIOrConfig    = 45
	WeightWallet         = 40
	WeightMasquerade     = 35
	WeightFilelessOrDel  = 35
	WeightBYOVDHighCPU   = 30
	WeightHighCPUOrIdle  = 25
)

// ScoreInput encapsulates all signals for scoring a single process.
type ScoreInput struct {
	Snapshot       types.ProcessSnapshot
	Connections    []types.ConnectionFinding
	Behavior       types.BehavioralSignals
	Allowlisted    bool
	AllowlistNotes string
}

// ScoreProcess computes the capped 0-100 risk score, severity, and human-readable reasons per FR-05.
func ScoreProcess(in ScoreInput) types.ProcessFinding {
	snap := in.Snapshot
	conns := in.Connections
	if conns == nil {
		conns = []types.ConnectionFinding{}
	}

	finding := types.ProcessFinding{
		PID:         snap.PID,
		PPID:        snap.PPID,
		Name:        snap.Name,
		ExePath:     snap.ExePath,
		SHA256:      snap.SHA256,
		User:        snap.User,
		Cmdline:     snap.Cmdline,
		Connections: conns,
		Reasons:     []string{},
		ActionTaken: "none",
	}

	if in.Allowlisted {
		finding.RiskScore = 0
		finding.Severity = types.SeverityClean
		return finding
	}

	score := 0
	var reasons []string

	// 1. Network indicators: +55 for pool IP/domain (+10 DPI Stratum bonus), OR +30 for pool port only.
	hasPoolMatch := false
	hasPoolPortOnly := false
	hasDPIStratum := false
	for _, c := range conns {
		if c.IsPoolMatch {
			hasPoolMatch = true
			if c.DPIStratum {
				hasDPIStratum = true
			}
			reasons = appendUniqueReason(reasons, fmt.Sprintf("Outbound connection to known mining pool (%s:%d)", c.MatchedPool, c.RemotePort))
		} else if c.IsPoolPort {
			hasPoolPortOnly = true
			if c.DPIStratum {
				hasDPIStratum = true
			}
			reasons = appendUniqueReason(reasons, fmt.Sprintf("Outbound connection to suspicious mining pool port (%s:%d)", c.RemoteIP, c.RemotePort))
		}
	}

	if hasPoolMatch {
		score += WeightPoolIPOrDomain
		if hasDPIStratum {
			score += WeightDPIStratum
			reasons = appendUniqueReason(reasons, "Stratum JSON-RPC handshake confirmed via --dpi")
		}
	} else if hasPoolPortOnly {
		score += WeightPoolPortOnly
		if hasDPIStratum {
			score += WeightDPIStratum
			reasons = appendUniqueReason(reasons, "Stratum JSON-RPC handshake confirmed via --dpi")
		}
	}

	// 2. Miner CLI flag or config.json pool/algo match (+45 once per category).
	hasCLIOrConfig := len(snap.MatchedCLIFlags) > 0 || snap.ConfigMatch
	if hasCLIOrConfig {
		score += WeightCLIOrConfig
		if len(snap.MatchedCLIFlags) > 0 {
			reasons = appendUniqueReason(reasons, fmt.Sprintf("Miner CLI flags detected (%s)", strings.Join(snap.MatchedCLIFlags, ", ")))
		}
		if snap.ConfigMatch {
			for _, d := range snap.ConfigDetails {
				reasons = appendUniqueReason(reasons, d)
			}
		}
	}

	// 3. Masquerading (+35).
	if snap.Masquerading {
		score += WeightMasquerade
		if snap.MasqueradeNote != "" {
			reasons = appendUniqueReason(reasons, snap.MasqueradeNote)
		} else {
			reasons = appendUniqueReason(reasons, fmt.Sprintf("Masquerading system process name (%s) in non-canonical path", snap.Name))
		}
	}

	// 4. Fileless / deleted executable + high CPU or network (+35).
	if snap.FilelessOrDel {
		score += WeightFilelessOrDel
		if snap.FilelessNote != "" {
			reasons = appendUniqueReason(reasons, snap.FilelessNote)
		} else {
			reasons = appendUniqueReason(reasons, "Fileless or deleted executable running with high CPU or active network")
		}
	}

	// 5. Vulnerable BYOVD driver loaded + high-CPU process (+30).
	highCPUProcess := snap.CPUPercent > 50.0 || in.Behavior.SustainedHighCPU
	if in.Behavior.BYOVDDriver != "" && highCPUProcess {
		score += WeightBYOVDHighCPU
		reasons = appendUniqueReason(reasons, fmt.Sprintf("Vulnerable driver %s loaded alongside high-CPU process", in.Behavior.BYOVDDriver))
	}

	// 6. Sustained high CPU (> 70%) or idle-evasion behavior (+25).
	if in.Behavior.IdleEvasion {
		score += WeightHighCPUOrIdle
		reasons = appendUniqueReason(reasons, "Idle-evasion CPU throttling behavior detected")
	} else if in.Behavior.SustainedHighCPU || snap.CPUPercent > 70.0 {
		score += WeightHighCPUOrIdle
		reasons = appendUniqueReason(reasons, fmt.Sprintf("Sustained high CPU utilization (%.1f%%)", snap.CPUPercent))
	}

	// 7. Wallet regex match (+40). XMR/BTC always count; ETH requires >= 1 other indicator.
	hasSecondaryIndicator := hasPoolMatch ||
		hasPoolPortOnly ||
		hasCLIOrConfig ||
		snap.Masquerading ||
		snap.FilelessOrDel ||
		(in.Behavior.BYOVDDriver != "" && highCPUProcess) ||
		in.Behavior.IdleEvasion ||
		in.Behavior.SustainedHighCPU ||
		snap.CPUPercent > 70.0 ||
		len(snap.XMRWallets) > 0 ||
		len(snap.BTCWallets) > 0

	walletMatched := false
	if len(snap.XMRWallets) > 0 {
		walletMatched = true
		reasons = appendUniqueReason(reasons, fmt.Sprintf("Monero (XMR) wallet address detected (%d match(es))", len(snap.XMRWallets)))
	}
	if len(snap.BTCWallets) > 0 {
		walletMatched = true
		reasons = appendUniqueReason(reasons, fmt.Sprintf("Bitcoin (BTC) wallet address detected (%d match(es))", len(snap.BTCWallets)))
	}
	if len(snap.ETHWallets) > 0 && hasSecondaryIndicator {
		walletMatched = true
		reasons = appendUniqueReason(reasons, fmt.Sprintf("Ethereum (ETH) wallet address detected with corroborating indicator (%d match(es))", len(snap.ETHWallets)))
	}
	if walletMatched {
		score += WeightWallet
	}

	if score > 100 {
		score = 100
	}

	finding.RiskScore = score
	finding.Severity = Classify(score)
	finding.Reasons = reasons
	return finding
}

// Classify maps a 0-100 risk score to CLEAN, MEDIUM, or HIGH per FR-05.
func Classify(score int) string {
	switch {
	case score >= 60:
		return types.SeverityHigh
	case score >= 30:
		return types.SeverityMedium
	default:
		return types.SeverityClean
	}
}

// ExitCodeForReport computes the CLI exit code (0=CLEAN, 1=MEDIUM, 2=HIGH) from a ScanReport.
func ExitCodeForReport(report *types.ScanReport) int {
	if report == nil {
		return types.ExitError
	}
	if report.Summary.High > 0 {
		return types.ExitHigh
	}
	for _, pf := range report.PersistenceFindings {
		if pf.Severity == types.SeverityHigh {
			return types.ExitHigh
		}
	}
	if report.Summary.Medium > 0 {
		return types.ExitMedium
	}
	for _, pf := range report.PersistenceFindings {
		if pf.Severity == types.SeverityMedium {
			return types.ExitMedium
		}
	}
	return types.ExitClean
}

func appendUniqueReason(reasons []string, r string) []string {
	if r == "" {
		return reasons
	}
	for _, existing := range reasons {
		if existing == r {
			return reasons
		}
	}
	return append(reasons, r)
}
