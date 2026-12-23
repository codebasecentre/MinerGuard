//go:build linux

package behavior

import (
	"time"

	"github.com/godbus/dbus/v5"
)

// GetUserIdleSeconds queries systemd-logind over D-Bus without spawning external processes,
// gracefully returning ErrIdleUnsupported on headless servers.
func GetUserIdleSeconds() (float64, bool, error) {
	conn, err := dbus.SystemBus()
	if err != nil {
		return 0, false, ErrIdleUnsupported
	}
	defer conn.Close()

	obj := conn.Object("org.freedesktop.login1", "/org/freedesktop/login1")
	prop, err := obj.GetProperty("org.freedesktop.login1.Manager.IdleSinceHint")
	if err != nil {
		return 0, false, ErrIdleUnsupported
	}
	usec, ok := prop.Value().(uint64)
	if !ok || usec == 0 {
		return 0, false, ErrIdleUnsupported
	}

	idleSince := time.UnixMicro(int64(usec))
	sec := time.Since(idleSince).Seconds()
	if sec < 0 {
		return 0, false, ErrIdleUnsupported
	}
	return sec, true, nil
}
