//go:build linux

package behavior

import "os/exec"

// GetUserIdleSeconds queries systemd-logind or xprintidle on Linux, gracefully returning ErrIdleUnsupported on headless servers.
func GetUserIdleSeconds() (float64, bool, error) {
	return QueryLinuxIdleWith(exec.LookPath, func(name string, args ...string) ([]byte, error) {
		return exec.Command(name, args...).Output()
	})
}
