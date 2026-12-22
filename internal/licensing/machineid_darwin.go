//go:build darwin

package licensing

import (
	"os/exec"
	"strings"
)

func readOSMachineID() string {
	out, err := exec.Command("ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "IOPlatformUUID") {
				parts := strings.Split(line, "=")
				if len(parts) == 2 {
					id := strings.Trim(strings.TrimSpace(parts[1]), `"`)
					if id != "" {
						return id
					}
				}
			}
		}
	}
	return "darwin-unknown-platform-uuid"
}
