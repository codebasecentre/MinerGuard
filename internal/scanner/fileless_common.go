package scanner

import (
	"fmt"
	"strings"
)

// EvaluateFilelessTarget checks whether a resolved executable target indicates memfd or deleted execution with high CPU or active network.
func EvaluateFilelessTarget(target string, cpuPercent float64, hasActiveNetwork bool) (bool, string) {
	if target == "" {
		return false, ""
	}
	isMemfd := strings.HasPrefix(target, "/memfd:") || strings.HasPrefix(target, "memfd:")
	isDeleted := strings.HasSuffix(target, " (deleted)")
	if (!isMemfd && !isDeleted) || (cpuPercent <= HighCPUHashThreshold && !hasActiveNetwork) {
		return false, ""
	}
	if isMemfd {
		return true, fmt.Sprintf("Fileless /memfd execution detected (%s)", target)
	}
	return true, fmt.Sprintf("Deleted executable running with high CPU or network (%s)", target)
}
