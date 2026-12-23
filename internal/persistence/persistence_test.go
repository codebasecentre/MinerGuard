package persistence

import (
	"context"
	"strings"
	"testing"

	"minerguard/internal/types"
)

// PER-01: Windows Registry Run/RunOnce evaluation.
func TestPER01_WindowsRegistryRun(t *testing.T) {
	entries := map[string]string{
		`HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\OneDrive`: `"C:\Program Files\Microsoft OneDrive\OneDrive.exe" /background`,
		`HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater`:  `%TEMP%\svchost.exe --algo rx/0`,
	}
	findings := EvaluateRegistryRunEntries(entries)
	if len(findings) != 1 {
		t.Fatalf("PER-01 failed: expected 1 malicious registry finding, got %d (%+v)", len(findings), findings)
	}
	if findings[0].Severity != types.SeverityHigh || findings[0].Mechanism != "registry_run" {
		t.Fatalf("PER-01 failed: expected HIGH registry_run finding, got %+v", findings[0])
	}
}

// PER-02: Windows Scheduled Tasks CSV parser.
func TestPER02_WindowsScheduledTasksCSV(t *testing.T) {
	csvFixture := `"HostName","TaskName","Next Run Time","Status","Logon Mode","Last Run Time","Last Result","Author","Task To Run","Start In"
"HOST","\\Microsoft\\Windows\\Defrag\\ScheduledDefrag","N/A","Ready","Interactive only","N/A","0","Microsoft","%windir%\\system32\\defrag.exe -c","N/A"
"HOST","\\SystemTelemetrySync","N/A","Ready","Interactive only","N/A","0","User","powershell.exe -WindowStyle Hidden -Command C:\\Users\\Public\\xmrig.exe --url=pool.supportxmr.com:3333","N/A"
`
	findings := ParseScheduledTasksCSV(csvFixture)
	if len(findings) != 1 {
		t.Fatalf("PER-02 failed: expected 1 malicious scheduled task, got %d (%+v)", len(findings), findings)
	}
	if findings[0].Mechanism != "scheduled_task" || findings[0].Location != `\\SystemTelemetrySync` {
		t.Fatalf("PER-02 failed: unexpected task metadata %+v", findings[0])
	}
}

// PER-03: Windows WMI & BYOVD drivers.
func TestPER03_WindowsWMIAndBYOVD(t *testing.T) {
	loaded, drvFindings := AuditLoadedDriverNames([]string{"ntoskrnl.exe", "WinRing0x64.sys", "RTCore64.sys"})
	if len(loaded) != 2 || len(drvFindings) != 2 {
		t.Fatalf("PER-03 failed: expected 2 BYOVD drivers flagged, got %v", loaded)
	}

	// Unprivileged WMI call appends warning instead of failing.
	wmiFindings, warns := ParseWMIConsumersJSON("", false)
	if len(wmiFindings) != 0 || len(warns) == 0 {
		t.Fatalf("PER-03 failed: expected unprivileged WMI warning, got findings=%v warns=%v", wmiFindings, warns)
	}

	// Elevated WMI CommandLineEventConsumer JSON.
	elevatedFindings, _ := ParseWMIConsumersJSON(`{"Name":"EvilConsumer","CommandLineTemplate":"/tmp/xmrig --algo rx/0"}`, true)
	if len(elevatedFindings) != 1 || elevatedFindings[0].Mechanism != "wmi_subscription" {
		t.Fatalf("PER-03 failed: expected WMI subscription finding, got %+v", elevatedFindings)
	}
}

// PER-04: Linux crontab & systemd unit parser.
func TestPER04_LinuxCrontabAndSystemd(t *testing.T) {
	cronContent := "# benign comment\n0 3 * * * /usr/bin/apt-get update\n@reboot /dev/shm/.x/kworker -c /dev/shm/.x/config.json\n"
	cronFindings := ParseCrontabContent("/var/spool/cron/crontabs/ubuntu", cronContent)
	if len(cronFindings) != 1 || cronFindings[0].Severity != types.SeverityHigh {
		t.Fatalf("PER-04 failed: expected 1 HIGH cron finding, got %+v", cronFindings)
	}

	unitContent := "[Unit]\nDescription=Worker\n[Service]\nExecStart=/tmp/.cache/xmrig --algo rx/0 --donate-level=1\n"
	unitFindings := ParseSystemdUnitContent("/etc/systemd/system/worker.service", unitContent)
	if len(unitFindings) != 1 || unitFindings[0].Mechanism != "systemd" {
		t.Fatalf("PER-04 failed: expected 1 systemd finding, got %+v", unitFindings)
	}
}

// PER-05: Linux shell hooks & /etc/ld.so.preload.
func TestPER05_LinuxShellHooksAndPreload(t *testing.T) {
	bashrc := "export PATH=$PATH:/usr/local/bin\nnohup /tmp/.hidden/miner --algo rx/0 >/dev/null 2>&1 &\n"
	shFindings := ParseShellRCContent("/home/dev/.bashrc", bashrc)
	if len(shFindings) != 1 || shFindings[0].Mechanism != "shell_rc" {
		t.Fatalf("PER-05 failed: expected 1 shell_rc finding, got %+v", shFindings)
	}

	preloadFindings := ParseLDSOPreloadContent("/etc/ld.so.preload", "# comment\n/dev/shm/libhide.so\n")
	if len(preloadFindings) != 1 || preloadFindings[0].Severity != types.SeverityHigh {
		t.Fatalf("PER-05 failed: expected 1 HIGH ld_so_preload finding, got %+v", preloadFindings)
	}
}

// PER-06: macOS .plist LaunchAgent / LaunchDaemon.
func TestPER06_MacOSPlistLaunchAgentAndDaemon(t *testing.T) {
	plistXML := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>Label</key><string>com.apple.update</string>
	<key>ProgramArguments</key>
	<array>
		<string>/tmp/xmrig</string>
		<string>--algo</string>
		<string>rx/0</string>
	</array>
	<key>RunAtLoad</key><true/>
</dict>
</plist>`

	agentFinding, ok := ParseLaunchdPlist("/Users/dev/Library/LaunchAgents/com.apple.update.plist", plistXML)
	if !ok || agentFinding.Mechanism != "launch_agent" || !strings.Contains(agentFinding.Entry, "/tmp/xmrig --algo rx/0") {
		t.Fatalf("PER-06 LaunchAgent failed: ok=%v finding=%+v", ok, agentFinding)
	}

	daemonFinding, ok := ParseLaunchdPlist("/Library/LaunchDaemons/com.apple.update.plist", plistXML)
	if !ok || daemonFinding.Mechanism != "launch_daemon" {
		t.Fatalf("PER-06 LaunchDaemon failed: ok=%v finding=%+v", ok, daemonFinding)
	}
}

func TestPersistence_LiveAuditAndEdgeCases(t *testing.T) {
	_ = IsElevated()
	res, err := Audit(context.Background())
	if err != nil || res == nil {
		t.Fatalf("live Audit failed: err=%v", err)
	}
	if got := ParseScheduledTasksCSV("bad-csv-header"); len(got) != 0 {
		t.Fatalf("expected empty findings on invalid CSV header")
	}
	if f, w := ParseWMIConsumersJSON(`[{"Name":"Miner","CommandLineTemplate":"xmrig --algo rx/0"}]`, true); len(f) != 1 || len(w) != 0 {
		t.Fatalf("expected WMI JSON array finding, got f=%+v w=%v", f, w)
	}
	if _, ok := EvaluateEntry("cron", "/etc/crontab", "# comment"); ok {
		t.Fatalf("expected comment line ignored")
	}
	if f, ok := EvaluateEntry("cron", "/etc/crontab", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa xmrig"); !ok || f.Severity != types.SeverityMedium {
		t.Fatalf("expected MEDIUM finding for miner+wallet without suspicious path, got ok=%v f=%+v", ok, f)
	}

	// Program key + KeepAlive in macOS plist.
	progPlist := `<plist><dict><key>Program</key><string>/tmp/lolminer</string><key>KeepAlive</key><true/></dict></plist>`
	if f, ok := ParseLaunchdPlist("/Users/dev/Library/LaunchAgents/bad.plist", progPlist); !ok || !strings.Contains(f.Reason, "RunAtLoad/KeepAlive") {
		t.Fatalf("expected KeepAlive plist finding, got ok=%v f=%+v", ok, f)
	}
	if _, ok := ParseLaunchdPlist("/Library/LaunchAgents/empty.plist", `<plist><dict></dict></plist>`); ok {
		t.Fatalf("expected empty plist ignored")
	}
	if f, w := ParseWMIConsumersJSON("", true); len(f) != 0 || len(w) != 0 {
		t.Fatalf("expected empty WMI result for empty JSON")
	}
	if drv, ok := MatchCandidateDriverService("RandomSvcName", `\SystemRoot\System32\drivers\WinRing0x64.sys`); !ok || drv != "WinRing0x64.sys" {
		t.Fatalf("expected MatchCandidateDriverService match for renamed service, got ok=%v drv=%s", ok, drv)
	}
	if drv, ok := MatchCandidateDriverService("WinRing0_1_2_0", ""); !ok || drv != "WinRing0.sys" {
		t.Fatalf("expected MatchCandidateDriverService stem match, got ok=%v drv=%s", ok, drv)
	}
	if _, ok := MatchCandidateDriverService("Tcpip", `\SystemRoot\System32\drivers\tcpip.sys`); ok {
		t.Fatalf("expected benign driver not to match")
	}
}
