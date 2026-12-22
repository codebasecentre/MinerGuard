//go:build !linux

package scanner

// CheckFilelessOrDeleted is a Linux-specific check; non-Linux builds return false during live scanning.
func CheckFilelessOrDeleted(pid int32, exePath string, cpuPercent float64, hasActiveNetwork bool) (bool, string) {
	return false, ""
}
