//go:build dpi

package network

import (
	"testing"

	"minerguard/internal/scoring"
	"minerguard/internal/types"
)

// NET-06 (dpi build tag): Stratum JSON-RPC payload confirmation vs TLS ClientHello.
func TestNET06_StratumDPIMatchAndScoreBonus(t *testing.T) {
	stratumSubscribe := []byte(`{"id":1,"method":"mining.subscribe","params":["XMRig/6.21.0"]}`)
	stratumAuthorize := []byte(`{"id":2,"method":"mining.authorize","params":["44AFFq...","x"]}`)
	tlsClientHello := []byte{0x16, 0x03, 0x01, 0x00, 0x50, 0x01, 0x00, 0x00, 0x4c}

	if !MatchStratumPayload(stratumSubscribe) || !MatchStratumPayload(stratumAuthorize) {
		t.Fatalf("expected Stratum JSON-RPC payloads to match DPI inspector")
	}
	if MatchStratumPayload(tlsClientHello) {
		t.Fatalf("expected encrypted TLS ClientHello not to match plaintext Stratum DPI")
	}

	scored := scoring.ScoreProcess(scoring.ScoreInput{
		Snapshot: types.ProcessSnapshot{PID: 999, Name: "miner"},
		Connections: []types.ConnectionFinding{
			{
				RemoteIP:    "198.51.100.42",
				RemotePort:  3333,
				Protocol:    "tcp",
				MatchedPool: "supportxmr.com",
				IsPoolMatch: true,
				IsPoolPort:  true,
				DPIStratum:  true,
			},
		},
	})
	// +55 pool IP/domain + 10 DPI bonus = 65 (HIGH).
	if scored.RiskScore != 65 || scored.Severity != types.SeverityHigh {
		t.Fatalf("expected 65/HIGH with +10 DPI bonus, got %d/%s", scored.RiskScore, scored.Severity)
	}
}
