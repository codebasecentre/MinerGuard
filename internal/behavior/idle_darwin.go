//go:build darwin

package behavior

import "os/exec"

// GetUserIdleSeconds parses HIDIdleTime (nanoseconds) from `ioreg -c IOHIDSystem` (pure Go, zero CGO).
func GetUserIdleSeconds() (float64, bool, error) {
	out, err := exec.Command("ioreg", "-c", "IOHIDSystem").Output()
	if err != nil {
		return 0, false, ErrIdleUnsupported
	}
	return ParseIORegIdleOutput(string(out))
}
