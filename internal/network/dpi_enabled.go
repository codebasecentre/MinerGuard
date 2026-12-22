//go:build dpi

package network

import (
	"context"
	"strings"

	"minerguard/internal/types"
)

var stratumRPCMethods = []string{
	"mining.subscribe",
	"mining.authorize",
	"mining.submit",
}

// MatchStratumPayload inspects an unencrypted payload buffer for JSON-RPC Stratum methods (FR-02.4).
func MatchStratumPayload(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}
	lower := strings.ToLower(string(payload))
	for _, m := range stratumRPCMethods {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func inspectStratumDPI(_ context.Context, targets []types.ConnectionFinding) (map[string]bool, string) {
	if len(targets) == 0 {
		return nil, ""
	}
	return nil, "DPI capture requires raw socket/libpcap privileges; verify elevated permissions when running --dpi."
}
