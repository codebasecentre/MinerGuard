package behavior

import (
	"strconv"
	"strings"
	"time"
)

// ParseIORegIdleOutput parses HIDIdleTime (nanoseconds) from `ioreg -c IOHIDSystem` output (BEH-03).
func ParseIORegIdleOutput(raw string) (float64, bool, error) {
	for _, line := range strings.Split(raw, "\n") {
		if strings.Contains(line, "HIDIdleTime") {
			parts := strings.Split(line, "=")
			if len(parts) < 2 {
				continue
			}
			valStr := strings.TrimSpace(parts[1])
			// Strip optional trailing punctuation/comments if any.
			if fields := strings.Fields(valStr); len(fields) > 0 {
				valStr = fields[0]
			}
			ns, err := strconv.ParseUint(valStr, 10, 64)
			if err == nil {
				return float64(ns) / 1e9, true, nil
			}
		}
	}
	return 0, false, ErrIdleUnsupported
}

// QueryLinuxIdleWith queries xprintidle or systemd-logind via injectable command hooks, returning ErrIdleUnsupported if absent (BEH-04).
func QueryLinuxIdleWith(lookPath func(string) (string, error), runCmd func(string, ...string) ([]byte, error)) (float64, bool, error) {
	if path, err := lookPath("xprintidle"); err == nil && path != "" {
		if out, err := runCmd(path); err == nil {
			if ms, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64); err == nil {
				return float64(ms) / 1000.0, true, nil
			}
		}
	}

	if path, err := lookPath("busctl"); err == nil && path != "" {
		out, err := runCmd(path, "get-property", "org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "IdleSinceHint")
		if err == nil {
			fields := strings.Fields(string(out))
			if len(fields) == 2 && fields[0] == "t" {
				if usec, err := strconv.ParseUint(fields[1], 10, 64); err == nil && usec > 0 {
					idleSince := time.UnixMicro(int64(usec))
					sec := time.Since(idleSince).Seconds()
					if sec >= 0 {
						return sec, true, nil
					}
				}
			}
		}
	}

	return 0, false, ErrIdleUnsupported
}
