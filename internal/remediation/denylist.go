package remediation

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var (
	ErrDenylistedProcess = errors.New("operation blocked by mandatory kill-safety denylist")
	// ErrProtectedProcess aliases ErrDenylistedProcess for MG-UTP-1.1 REM-01 compatibility.
	ErrProtectedProcess = ErrDenylistedProcess
)

var windowsCriticalBinaries = map[string]bool{
	"csrss.exe":    true,
	"lsass.exe":    true,
	"smss.exe":     true,
	"wininit.exe":  true,
	"services.exe": true,
}

// CheckKillSafety enforces FR-06.2 before any kill or quarantine action.
func CheckKillSafety(pid int32, exePath, procName string, parentPIDs ...int32) error {
	if pid <= 0 {
		return fmt.Errorf("%w: cannot terminate PID %d", ErrDenylistedProcess, pid)
	}
	if pid == 1 {
		return fmt.Errorf("%w: cannot terminate PID 1 (init/systemd/launchd)", ErrDenylistedProcess)
	}
	if runtime.GOOS == "windows" && pid == 4 {
		return fmt.Errorf("%w: cannot terminate Windows PID 4 (System)", ErrDenylistedProcess)
	}

	selfPID := int32(os.Getpid())
	if pid == selfPID {
		return fmt.Errorf("%w: cannot terminate MinerGuard self PID %d", ErrDenylistedProcess, pid)
	}

	ppid := int32(os.Getppid())
	if ppid > 0 && pid == ppid {
		return fmt.Errorf("%w: cannot terminate parent process PID %d", ErrDenylistedProcess, pid)
	}
	for _, parent := range parentPIDs {
		if parent > 0 && pid == parent {
			return fmt.Errorf("%w: cannot terminate parent GUI PID %d", ErrDenylistedProcess, pid)
		}
	}

	if runtime.GOOS == "windows" {
		baseExe := strings.ToLower(filepath.Base(exePath))
		baseName := strings.ToLower(strings.TrimSpace(procName))
		if windowsCriticalBinaries[baseExe] || windowsCriticalBinaries[baseName] {
			if exePath == "" {
				return fmt.Errorf("%w: refusing critical OS process %s (unverified path)", ErrDenylistedProcess, baseName)
			}
			sysRoot := strings.ToLower(filepath.Clean(os.Getenv("SystemRoot")))
			if sysRoot == "" {
				sysRoot = `c:\windows`
			}
			canonical := filepath.Join(sysRoot, "system32", baseExe)
			if strings.EqualFold(filepath.Clean(exePath), canonical) {
				return fmt.Errorf("%w: refusing canonical Windows critical process %s", ErrDenylistedProcess, exePath)
			}
		}
	}

	return nil
}
