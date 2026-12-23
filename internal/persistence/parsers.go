package persistence

import (
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"strings"

	"minerguard/internal/types"
)

var vulnerableBYOVDDriverNames = map[string]string{
	"winring0x64.sys": "WinRing0x64.sys",
	"winring0.sys":    "WinRing0.sys",
	"rtcore64.sys":    "RTCore64.sys",
}

// EvaluateRegistryRunEntries evaluates key-value pairs from HKCU/HKLM Run and RunOnce keys (PER-01).
func EvaluateRegistryRunEntries(entries map[string]string) []types.PersistenceFinding {
	var out []types.PersistenceFinding
	for loc, cmd := range entries {
		if f, ok := EvaluateEntry("registry_run", loc, cmd); ok {
			out = append(out, f)
		}
	}
	return out
}

// ParseScheduledTasksCSV parses `schtasks /query /fo CSV /v` output for suspicious Task To Run entries (PER-02).
func ParseScheduledTasksCSV(csvData string) []types.PersistenceFinding {
	r := csv.NewReader(strings.NewReader(csvData))
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return nil
	}

	nameIdx, cmdIdx := -1, -1
	for i, col := range header {
		norm := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(col, "\ufeff")))
		if norm == "taskname" || norm == "task name" {
			nameIdx = i
		} else if norm == "task to run" {
			cmdIdx = i
		}
	}
	if nameIdx == -1 || cmdIdx == -1 {
		return nil
	}

	var out []types.PersistenceFinding
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil || len(rec) <= nameIdx || len(rec) <= cmdIdx {
			continue
		}
		taskName := strings.TrimSpace(rec[nameIdx])
		taskCmd := strings.TrimSpace(rec[cmdIdx])
		if taskName == "" || strings.EqualFold(taskName, "TaskName") || taskCmd == "" || strings.EqualFold(taskCmd, "N/A") {
			continue
		}
		if f, ok := EvaluateEntry("scheduled_task", taskName, taskCmd); ok {
			out = append(out, f)
		}
	}
	return out
}

// MatchCandidateDriverService checks whether a Windows service name or ImagePath references a known BYOVD driver.
func MatchCandidateDriverService(svcName, imgPath string) (string, bool) {
	lowerSvc := strings.ToLower(svcName)
	for drvKey, canonical := range vulnerableBYOVDDriverNames {
		stem := strings.TrimSuffix(drvKey, ".sys")
		if strings.Contains(lowerSvc, stem) {
			return canonical, true
		}
	}
	lowerImg := strings.ToLower(imgPath)
	if lowerImg != "" {
		for drvKey, canonical := range vulnerableBYOVDDriverNames {
			if strings.Contains(lowerImg, drvKey) {
				return canonical, true
			}
		}
	}
	return "", false
}

// AuditLoadedDriverNames detects vulnerable BYOVD drivers from a list of loaded driver filenames (PER-03).
func AuditLoadedDriverNames(names []string) ([]string, []types.PersistenceFinding) {
	var loaded []string
	var findings []types.PersistenceFinding
	for _, drvName := range names {
		if canonical, match := vulnerableBYOVDDriverNames[strings.ToLower(strings.TrimSpace(drvName))]; match {
			loaded = append(loaded, canonical)
			findings = append(findings, types.PersistenceFinding{
				Mechanism: "kernel_driver",
				Location:  `HKLM\SYSTEM\CurrentControlSet\Services\` + strings.TrimSuffix(canonical, ".sys"),
				Entry:     canonical,
				Severity:  types.SeverityHigh,
				Reason:    fmt.Sprintf("Vulnerable BYOVD hardware-access driver (%s) loaded, commonly abused for RandomX MSR/ring0 mining", canonical),
			})
		}
	}
	return loaded, findings
}

// ParseWMIConsumersJSON parses WMI CommandLineEventConsumer JSON output or returns a warning when unprivileged (PER-03).
func ParseWMIConsumersJSON(raw string, elevated bool) ([]types.PersistenceFinding, []string) {
	if !elevated {
		return nil, []string{"Unprivileged mode: WMI Event Subscriptions (root\\subscription) could not be inspected."}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}

	type wmiConsumer struct {
		Name                string `json:"Name"`
		CommandLineTemplate string `json:"CommandLineTemplate"`
	}
	var consumers []wmiConsumer
	if strings.HasPrefix(trimmed, "[") {
		_ = json.Unmarshal([]byte(trimmed), &consumers)
	} else if strings.HasPrefix(trimmed, "{") {
		var single wmiConsumer
		if json.Unmarshal([]byte(trimmed), &single) == nil {
			consumers = append(consumers, single)
		}
	}

	var out []types.PersistenceFinding
	for _, c := range consumers {
		if f, ok := EvaluateEntry("wmi_subscription", `root\subscription:`+c.Name, c.CommandLineTemplate); ok {
			out = append(out, f)
		}
	}
	return out, nil
}

// ParseCrontabContent inspects crontab lines for miner persistence (PER-04).
func ParseCrontabContent(location, content string) []types.PersistenceFinding {
	return parseLineEntries("cron", location, content)
}

// ParseSystemdUnitContent inspects systemd .service files, focusing on ExecStart= and ExecStartPre= (PER-04).
func ParseSystemdUnitContent(location, content string) []types.PersistenceFinding {
	var out []types.PersistenceFinding
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "ExecStart=") || strings.HasPrefix(trimmed, "ExecStartPre=") {
			if f, ok := EvaluateEntry("systemd", location, trimmed); ok {
				out = append(out, f)
			}
		}
	}
	return out
}

// ParseShellRCContent inspects ~/.bashrc, ~/.profile, ~/.zshrc startup lines (PER-05).
func ParseShellRCContent(location, content string) []types.PersistenceFinding {
	return parseLineEntries("shell_rc", location, content)
}

// ParseLDSOPreloadContent inspects /etc/ld.so.preload entries (PER-05).
func ParseLDSOPreloadContent(location, content string) []types.PersistenceFinding {
	var out []types.PersistenceFinding
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		out = append(out, types.PersistenceFinding{
			Mechanism: "ld_so_preload",
			Location:  location,
			Entry:     trimmed,
			Severity:  types.SeverityHigh,
			Reason:    "Active /etc/ld.so.preload shared library hook (common rootkit/miner hiding mechanism)",
		})
	}
	return out
}

// ParseLaunchdPlist parses a macOS .plist LaunchAgent or LaunchDaemon definition (PER-06).
func ParseLaunchdPlist(location, content string) (types.PersistenceFinding, bool) {
	programArgs, runAtLoad, keepAlive := parsePlistSummary([]byte(content))
	if len(programArgs) == 0 {
		return types.PersistenceFinding{}, false
	}
	mechanism := "launch_agent"
	if strings.Contains(strings.ToLower(location), "launchdaemons") {
		mechanism = "launch_daemon"
	}
	entry := strings.Join(programArgs, " ")
	f, ok := EvaluateEntry(mechanism, location, entry)
	if !ok {
		return types.PersistenceFinding{}, false
	}
	if runAtLoad || keepAlive {
		f.Reason += " (RunAtLoad/KeepAlive enabled)"
	}
	return f, true
}

func parseLineEntries(mechanism, location, content string) []types.PersistenceFinding {
	var out []types.PersistenceFinding
	for _, line := range strings.Split(content, "\n") {
		if f, ok := EvaluateEntry(mechanism, location, line); ok {
			out = append(out, f)
		}
	}
	return out
}

func parsePlistSummary(data []byte) (programArgs []string, runAtLoad bool, keepAlive bool) {
	dec := xml.NewDecoder(strings.NewReader(string(data)))
	var currentKey string
	inArray := false

	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "key":
				var k string
				if dec.DecodeElement(&k, &t) == nil {
					currentKey = k
				}
			case "array":
				if currentKey == "ProgramArguments" {
					inArray = true
				}
			case "string":
				var s string
				if dec.DecodeElement(&s, &t) == nil {
					if currentKey == "Program" || (inArray && currentKey == "ProgramArguments") {
						programArgs = append(programArgs, s)
					}
				}
			case "true":
				if currentKey == "RunAtLoad" {
					runAtLoad = true
				} else if currentKey == "KeepAlive" {
					keepAlive = true
				}
			}
		case xml.EndElement:
			if t.Name.Local == "array" {
				inArray = false
			}
		}
	}
	return programArgs, runAtLoad, keepAlive
}
