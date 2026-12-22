//go:build windows

package scanner

import "os"

// CheckMasquerading flags Windows sensitive system binaries running outside canonical OS directories (FR-01.5).
func CheckMasquerading(procName, exePath string) (bool, string) {
	return CheckMasqueradingWindows(procName, exePath, os.Getenv("SystemRoot"))
}
