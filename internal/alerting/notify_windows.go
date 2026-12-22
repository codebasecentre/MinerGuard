//go:build windows

package alerting

import (
	"fmt"
	"os/exec"
	"strings"
)

func sendNativeNotification(title, body string) error {
	escTitle := strings.ReplaceAll(title, `'`, `''`)
	escBody := strings.ReplaceAll(body, `'`, `''`)
	script := fmt.Sprintf(`[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; $xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); $nodes = $xml.GetElementsByTagName('text'); $nodes[0].AppendChild($xml.CreateTextNode('%s')) | Out-Null; $nodes[1].AppendChild($xml.CreateTextNode('%s')) | Out-Null; $toast = [Windows.UI.Notifications.ToastNotification]::new($xml); [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('MinerGuard').Show($toast)`, escTitle, escBody)
	return exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script).Run()
}
