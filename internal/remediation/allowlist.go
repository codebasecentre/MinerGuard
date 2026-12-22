package remediation

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"minerguard/internal/scanner"
	"minerguard/internal/types"
)

// ValidateAllowlist checks allowlist.json entries for unsafe relative or temp paths and returns warnings (REM-07).
func ValidateAllowlist(al *types.Allowlist) []string {
	if al == nil {
		return nil
	}
	var warnings []string
	for _, p := range al.Paths {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		if !isSafeCanonicalPath(trimmed) {
			warnings = append(warnings, fmt.Sprintf("Allowlist path rejected (must be absolute and non-temporary): %s", trimmed))
		}
	}
	return warnings
}

// PublisherVerifier abstracts OS code-signing verification for deterministic unit testing (REM-06).
type PublisherVerifier func(exePath string, allowedPublishers []string) (bool, string)

// IsAllowlisted checks SHA-256, cryptographically verified publisher signatures, and safe canonical paths (FR-06.4).
func IsAllowlisted(snap *types.ProcessSnapshot, al *types.Allowlist) (bool, string) {
	return IsAllowlistedWithVerifier(snap, al, VerifyPublisherSignature)
}

// IsAllowlistedWithVerifier evaluates allowlist rules with an injectable publisher signature verifier.
func IsAllowlistedWithVerifier(snap *types.ProcessSnapshot, al *types.Allowlist, verifyPub PublisherVerifier) (bool, string) {
	if snap == nil || al == nil {
		return false, ""
	}

	// 1. SHA-256 bypass (compute lazily if allowlist contains hashes and snap lacks hash).
	if len(al.SHA256) > 0 && snap.ExePath != "" {
		if snap.SHA256 == "" {
			if sum, err := scanner.ComputeFileSHA256(snap.ExePath); err == nil {
				snap.SHA256 = sum
			}
		}
		if snap.SHA256 != "" {
			for _, h := range al.SHA256 {
				if strings.EqualFold(strings.TrimSpace(h), snap.SHA256) {
					return true, "SHA-256 allowlist match"
				}
			}
		}
	}

	// 2. Canonical path allowlist (rejects relative and temp/staging paths).
	if len(al.Paths) > 0 && snap.ExePath != "" && isSafeCanonicalPath(snap.ExePath) {
		cleanExe := filepath.Clean(snap.ExePath)
		for _, p := range al.Paths {
			p = strings.TrimSpace(p)
			if p == "" || !isSafeCanonicalPath(p) {
				continue
			}
			if runtime.GOOS == "windows" {
				if strings.EqualFold(cleanExe, filepath.Clean(p)) {
					return true, "Canonical path allowlist match"
				}
			} else if cleanExe == filepath.Clean(p) {
				return true, "Canonical path allowlist match"
			}
		}
	}

	// 3. Cryptographically signed publisher allowlist.
	if len(al.Publishers) > 0 && snap.ExePath != "" && verifyPub != nil {
		if ok, pub := verifyPub(snap.ExePath, al.Publishers); ok {
			return true, "Verified publisher signature (" + pub + ")"
		}
	}

	return false, ""
}

func isSafeCanonicalPath(p string) bool {
	if !filepath.IsAbs(p) && !strings.HasPrefix(p, "/") {
		return false
	}
	lower := strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	if strings.HasPrefix(lower, "./") || strings.HasPrefix(lower, "../") || strings.Contains(lower, "/../") {
		return false
	}
	tempMarkers := []string{
		"/tmp/", "/temp/", "/dev/shm/", "/var/tmp/", "/run/user/",
		"/appdata/local/temp/", "/users/public/",
	}
	for _, m := range tempMarkers {
		if strings.Contains(lower, m) {
			return false
		}
	}
	return true
}

// LoadAllowlist loads allowlist.json from explicitPath, working directory, or OS config dir per FR-06.4.
func LoadAllowlist(explicitPath string) (*types.Allowlist, string, error) {
	candidates := []string{}
	if explicitPath != "" {
		candidates = append(candidates, explicitPath)
	} else {
		candidates = append(candidates, "allowlist.json")
		if cfgDir, err := DefaultConfigDir(); err == nil && cfgDir != "" {
			candidates = append(candidates, filepath.Join(cfgDir, "allowlist.json"))
		}
	}

	for _, path := range candidates {
		data, err := os.ReadFile(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && explicitPath == "" {
				continue
			}
			return nil, "", err
		}
		var al types.Allowlist
		if err := json.Unmarshal(data, &al); err != nil {
			return nil, "", err
		}
		return &al, path, nil
	}
	return &types.Allowlist{Version: types.SchemaVersion}, "", nil
}

// DefaultConfigDir returns ~/.config/minerguard (Unix) or %APPDATA%\MinerGuard (Windows).
func DefaultConfigDir() (string, error) {
	if runtime.GOOS == "windows" {
		appData := os.Getenv("APPDATA")
		if appData == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			appData = filepath.Join(home, "AppData", "Roaming")
		}
		return filepath.Join(appData, "MinerGuard"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "minerguard"), nil
}

