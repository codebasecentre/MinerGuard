//go:build !dpi

package network

import (
	"context"

	"minerguard/internal/types"
)

func inspectStratumDPI(_ context.Context, _ []types.ConnectionFinding) (map[string]bool, string) {
	return nil, "DPI requested (--dpi), but this static CGO_ENABLED=0 binary was built without the 'dpi' build tag; skipping deep packet inspection."
}
