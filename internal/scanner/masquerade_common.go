package scanner

import (
	"fmt"
	"path/filepath"
	"strings"
)

var windowsSensitiveNames = map[string]bool{
	"svchost.exe":  true,
	"lsass.exe":    true,
	"csrss.exe":    true,
	"winlogon.exe": true,
	"explorer.exe": true,
	"services.exe": true,
}

var linuxSensitiveNames = map[string]bool{
	"kworker":     true,
	"ksoftirqd":   true,
	"systemd":     true,
	"sshd":        true,
	"cron":        true,
	"dbus-daemon": true,
}

var darwinSensitiveNames = map[string]bool{
	"launchd":      true,
	"kernel_task":  true,
	"mdworker":     true,
	"windowserver": true,
}

// CheckMasqueradingWindows evaluates Windows masquerading rules against canonical System32/SysWOW64 paths.
func CheckMasqueradingWindows(procName, exePath, sysRoot string) (bool, string) {
	if exePath == "" {
		return false, ""
	}
	base := strings.ToLower(winBaseName(exePath))
	if !windowsSensitiveNames[base] {
		nameBase := strings.ToLower(strings.TrimSpace(procName))
		if !windowsSensitiveNames[nameBase] {
			return false, ""
		}
		base = nameBase
	}

	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	cleanExe := strings.ToLower(strings.ReplaceAll(exePath, "/", `\`))
	cleanRoot := strings.ToLower(strings.TrimRight(strings.ReplaceAll(sysRoot, "/", `\`), `\`))
	sys32 := cleanRoot + `\system32\`
	sysWOW := cleanRoot + `\syswow64\`

	if strings.HasPrefix(cleanExe, sys32) || strings.HasPrefix(cleanExe, sysWOW) {
		return false, ""
	}
	if base == "explorer.exe" && cleanExe == cleanRoot+`\explorer.exe` {
		return false, ""
	}
	return true, fmt.Sprintf("Masquerading system process name (%s) executing from non-canonical path %s", base, exePath)
}

// CheckMasqueradingLinux evaluates Linux masquerading rules against suspicious and canonical directories.
func CheckMasqueradingLinux(procName, exePath, userHome string) (bool, string) {
	if exePath == "" {
		return false, ""
	}
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(exePath, `\`, "/")))
	procLower := strings.ToLower(strings.TrimSpace(procName))
	matchedName := ""
	switch {
	case linuxSensitiveNames[base]:
		matchedName = base
	case linuxSensitiveNames[procLower]:
		matchedName = procLower
	case strings.HasPrefix(procLower, "kworker") || strings.HasPrefix(base, "kworker"):
		matchedName = "kworker"
	case strings.HasPrefix(procLower, "ksoftirqd") || strings.HasPrefix(base, "ksoftirqd"):
		matchedName = "ksoftirqd"
	default:
		return false, ""
	}

	cleanExe := strings.ReplaceAll(exePath, `\`, "/")
	for _, prefix := range []string{"/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/"} {
		if strings.HasPrefix(cleanExe, prefix) {
			return true, fmt.Sprintf("Masquerading system process name (%s) in %s", matchedName, strings.TrimSuffix(prefix, "/"))
		}
	}
	if (userHome != "" && strings.HasPrefix(cleanExe, strings.TrimRight(userHome, "/")+"/.cache/")) ||
		strings.Contains(cleanExe, "/.cache/") ||
		strings.Contains(cleanExe, "/.local/tmp/") {
		return true, fmt.Sprintf("Masquerading system process name (%s) in user cache directory (%s)", matchedName, exePath)
	}

	for _, cp := range []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/libexec/"} {
		if strings.HasPrefix(cleanExe, cp) {
			return false, ""
		}
	}
	return true, fmt.Sprintf("Masquerading system process name (%s) in non-canonical path %s", matchedName, exePath)
}

// CheckMasqueradingDarwin evaluates macOS masquerading rules against /System/ and /usr/.
func CheckMasqueradingDarwin(procName, exePath string) (bool, string) {
	if exePath == "" {
		return false, ""
	}
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(exePath, `\`, "/")))
	procLower := strings.ToLower(strings.TrimSpace(procName))

	matched := ""
	if darwinSensitiveNames[base] {
		matched = filepath.Base(exePath)
	} else if darwinSensitiveNames[procLower] {
		matched = procName
	} else {
		return false, ""
	}

	cleanExe := strings.ReplaceAll(exePath, `\`, "/")
	if strings.HasPrefix(cleanExe, "/System/") || strings.HasPrefix(cleanExe, "/usr/") {
		return false, ""
	}
	return true, fmt.Sprintf("Masquerading system process name (%s) executing outside /System/ or /usr/: %s", matched, exePath)
}

func winBaseName(p string) string {
	norm := strings.ReplaceAll(p, `\`, "/")
	idx := strings.LastIndex(norm, "/")
	if idx >= 0 {
		return norm[idx+1:]
	}
	return norm
}
