//go:build darwin

package scanner

// CheckMasquerading flags macOS sensitive system process names executing outside /System/ or /usr/ (FR-01.5).
func CheckMasquerading(procName, exePath string) (bool, string) {
	return CheckMasqueradingDarwin(procName, exePath)
}
