//go:build darwin

package behavior

import "context"

func sampleNativeGPU(_ context.Context) float64 {
	return 0
}
