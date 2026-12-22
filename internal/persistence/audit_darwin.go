//go:build darwin

package persistence

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"minerguard/internal/types"
)

// IsElevated checks if the process is running as UID 0 on macOS.
func IsElevated() bool {
	return os.Geteuid() == 0
}

// Audit runs macOS LaunchAgent and LaunchDaemon .plist persistence checks (FR-04.3).
func Audit(ctx context.Context) (*AuditResult, error) {
	res := &AuditResult{
		Findings: []types.PersistenceFinding{},
		Warnings: []string{},
	}

	dirs := []string{
		"/Library/LaunchAgents",
		"/Library/LaunchDaemons",
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dirs = append(dirs, filepath.Join(home, "Library/LaunchAgents"))
	}

	permDenied := false
	for _, dir := range dirs {
		matches, err := filepath.Glob(filepath.Join(dir, "*.plist"))
		if err != nil {
			continue
		}
		for _, path := range matches {
			if ctx.Err() != nil {
				return res, ctx.Err()
			}
			data, err := os.ReadFile(path)
			if err != nil {
				if errors.Is(err, os.ErrPermission) {
					permDenied = true
				}
				continue
			}
			if f, ok := ParseLaunchdPlist(path, string(data)); ok {
				res.Findings = append(res.Findings, f)
			}
		}
	}

	if permDenied && !IsElevated() {
		res.Warnings = append(res.Warnings, "Unprivileged mode: some /Library/LaunchDaemons entries could not be inspected.")
	}

	return res, nil
}
