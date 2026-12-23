//go:build linux

package alerting

import "github.com/godbus/dbus/v5"

func sendNativeNotification(title, body string) error {
	conn, err := dbus.SessionBus()
	if err != nil {
		// Headless/non-desktop servers lack a D-Bus session; degrade silently.
		return nil
	}
	defer conn.Close()

	obj := conn.Object("org.freedesktop.Notifications", "/org/freedesktop/Notifications")
	call := obj.Call(
		"org.freedesktop.Notifications.Notify",
		0,
		"MinerGuard",
		uint32(0),
		"security-high",
		title,
		body,
		[]string{},
		map[string]dbus.Variant{},
		int32(5000),
	)
	return call.Err
}
