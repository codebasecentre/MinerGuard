//go:build linux

package persistence

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"minerguard/internal/types"
)

// IsElevated checks if the process is running as UID 0 on Linux.
func IsElevated() bool {
	return os.Geteuid() == 0
}

// Audit runs Linux persistence checks: crontabs, systemd units, rc.local, ld.so.preload, and shell rc hooks (FR-04.2).
func Audit(ctx context.Context) (*AuditResult, error) {
	res := &AuditResult{
		Findings: []types.PersistenceFinding{},
		Warnings: []string{},
	}

	permDenied := false

	scanFile := func(mechanism, path string) {
		if ctx.Err() != nil {
			return
		}
		data, err := os.ReadFile(path)
		if err != nil {
			if errors.Is(err, os.ErrPermission) {
				permDenied = true
			}
			return
		}
		content := string(data)
		switch mechanism {
		case "cron":
			res.Findings = append(res.Findings, ParseCrontabContent(path, content)...)
		case "systemd":
			res.Findings = append(res.Findings, ParseSystemdUnitContent(path, content)...)
		case "ld_so_preload":
			res.Findings = append(res.Findings, ParseLDSOPreloadContent(path, content)...)
		case "shell_rc":
			res.Findings = append(res.Findings, ParseShellRCContent(path, content)...)
		default:
			res.Findings = append(res.Findings, parseLineEntries(mechanism, path, content)...)
		}
	}

	scanGlob := func(mechanism, pattern string) {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return
		}
		for _, m := range matches {
			info, err := os.Stat(m)
			if err != nil {
				if errors.Is(err, os.ErrPermission) {
					permDenied = true
				}
				continue
			}
			if !info.IsDir() {
				scanFile(mechanism, m)
			}
		}
	}

	scanFile("cron", "/etc/crontab")
	scanGlob("cron", "/etc/cron.d/*")
	scanGlob("cron", "/var/spool/cron/*")
	scanGlob("cron", "/var/spool/cron/crontabs/*")

	scanGlob("systemd", "/etc/systemd/system/*.service")
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		scanGlob("systemd", filepath.Join(home, ".config/systemd/user/*.service"))
		scanFile("shell_rc", filepath.Join(home, ".bashrc"))
		scanFile("shell_rc", filepath.Join(home, ".profile"))
		scanFile("shell_rc", filepath.Join(home, ".zshrc"))
	}

	scanFile("rc_local", "/etc/rc.local")
	scanFile("ld_so_preload", "/etc/ld.so.preload")

	if permDenied && !IsElevated() {
		res.Warnings = append(res.Warnings, "Unprivileged mode: some system cron or systemd units could not be inspected.")
	}

	return res, nil
}
