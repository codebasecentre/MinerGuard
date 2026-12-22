//go:build darwin

package remediation

import (
	"os/exec"
	"strings"
)

// VerifyPublisherSignature verifies macOS code signatures using `codesign --verify --strict` (FR-06.4).
func VerifyPublisherSignature(exePath string, allowedPublishers []string) (bool, string) {
	if exePath == "" || len(allowedPublishers) == 0 {
		return false, ""
	}

	if err := exec.Command("codesign", "--verify", "--strict", exePath).Run(); err != nil {
		return false, ""
	}

	out, err := exec.Command("codesign", "-dv", "--verbose=4", exePath).CombinedOutput()
	if err != nil {
		return false, ""
	}

	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "Authority=") {
			auth := strings.TrimPrefix(line, "Authority=")
			authLower := strings.ToLower(auth)
			for _, pub := range allowedPublishers {
				pub = strings.TrimSpace(pub)
				if pub != "" && strings.Contains(authLower, strings.ToLower(pub)) {
					return true, strings.TrimSpace(auth)
				}
			}
		}
	}
	return false, ""
}
