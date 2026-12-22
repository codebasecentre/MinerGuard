//go:build linux

package scanner

import "os"

// CheckMasquerading flags Linux sensitive system process names executing from suspicious or non-canonical paths (FR-01.5).
func CheckMasquerading(procName, exePath string) (bool, string) {
	home, _ := os.UserHomeDir()
	return CheckMasqueradingLinux(procName, exePath, home)
}
