//go:build darwin

package alerting

import (
	"fmt"
	"os/exec"
	"strings"
)

func sendNativeNotification(title, body string) error {
	escTitle := strings.ReplaceAll(title, `"`, `\"`)
	escBody := strings.ReplaceAll(body, `"`, `\"`)
	script := fmt.Sprintf(`display notification "%s" with title "%s"`, escBody, escTitle)
	return exec.Command("osascript", "-e", script).Run()
}
