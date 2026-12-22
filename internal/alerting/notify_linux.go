//go:build linux

package alerting

import "os/exec"

func sendNativeNotification(title, body string) error {
	if path, err := exec.LookPath("notify-send"); err == nil && path != "" {
		return exec.Command(path, "-u", "critical", title, body).Run()
	}
	return nil
}
