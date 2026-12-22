//go:build linux

package licensing

import (
	"os"
	"strings"
)

func readOSMachineID() string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if data, err := os.ReadFile(p); err == nil {
			if id := strings.TrimSpace(string(data)); id != "" {
				return id
			}
		}
	}
	return "linux-unknown-machine-id"
}
