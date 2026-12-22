//go:build linux

package scanner

import (
	"fmt"
	"os"
)

// CheckFilelessOrDeleted inspects /proc/<pid>/exe for /memfd:* or ' (deleted)' targets paired with high CPU or active outbound network (FR-01.6).
func CheckFilelessOrDeleted(pid int32, exePath string, cpuPercent float64, hasActiveNetwork bool) (bool, string) {
	target := exePath
	if pid > 0 {
		if link, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil && link != "" {
			target = link
		}
	}
	return EvaluateFilelessTarget(target, cpuPercent, hasActiveNetwork)
}
