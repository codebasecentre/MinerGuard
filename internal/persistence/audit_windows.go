//go:build windows

package persistence

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yusufpapurcu/wmi"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"minerguard/internal/types"
)

// IsElevated checks if the current Windows process token has elevated privileges.
func IsElevated() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}

// Audit runs Windows persistence checks: Run/RunOnce, Scheduled Tasks, WMI Event Subscriptions, and BYOVD drivers (FR-04.1).
func Audit(ctx context.Context) (*AuditResult, error) {
	res := &AuditResult{
		Findings: []types.PersistenceFinding{},
		Warnings: []string{},
	}

	auditRegistryRunKeys(res)
	auditScheduledTaskXMLs(ctx, res)
	auditWMISubscriptions(ctx, res)
	auditLoadedDrivers(res)

	return res, nil
}

func auditRegistryRunKeys(res *AuditResult) {
	targets := []struct {
		root registry.Key
		name string
		path string
	}{
		{registry.CURRENT_USER, "HKCU", `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`},
		{registry.CURRENT_USER, "HKCU", `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`},
		{registry.LOCAL_MACHINE, "HKLM", `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`},
		{registry.LOCAL_MACHINE, "HKLM", `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`},
		{registry.LOCAL_MACHINE, "HKLM", `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`},
	}

	entries := make(map[string]string)
	for _, t := range targets {
		k, err := registry.OpenKey(t.root, t.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, err := k.ReadValueNames(0)
		if err == nil {
			for _, name := range names {
				val, _, err := k.GetStringValue(name)
				if err != nil {
					continue
				}
				loc := fmt.Sprintf(`%s\%s\%s`, t.name, t.path, name)
				entries[loc] = val
			}
		}
		k.Close()
	}
	res.Findings = append(res.Findings, EvaluateRegistryRunEntries(entries)...)
}

type taskXML struct {
	Actions struct {
		Exec []struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
		} `xml:"Exec"`
	} `xml:"Actions"`
}

func auditScheduledTaskXMLs(ctx context.Context, res *AuditResult) {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	tasksRoot := filepath.Join(sysRoot, "System32", "Tasks")
	msBuiltIn := filepath.Join(tasksRoot, "Microsoft", "Windows")

	unreadable := 0
	_ = filepath.WalkDir(tasksRoot, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			unreadable++
			return nil
		}
		if d.IsDir() {
			if strings.EqualFold(path, msBuiltIn) {
				return filepath.SkipDir
			}
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			unreadable++
			return nil
		}
		var doc taskXML
		if err := xml.Unmarshal(data, &doc); err != nil {
			return nil
		}
		for _, ex := range doc.Actions.Exec {
			cmd := strings.TrimSpace(ex.Command + " " + ex.Arguments)
			if f, ok := EvaluateEntry("scheduled_task", path, cmd); ok {
				res.Findings = append(res.Findings, f)
			}
		}
		return nil
	})

	if unreadable > 0 && !IsElevated() {
		res.Warnings = append(res.Warnings, fmt.Sprintf("Unprivileged mode: %d protected Windows Scheduled Task definitions could not be inspected.", unreadable))
	}
}

type commandLineEventConsumer struct {
	Name                string
	CommandLineTemplate string
}

func auditWMISubscriptions(ctx context.Context, res *AuditResult) {
	if !IsElevated() {
		_, warns := ParseWMIConsumersJSON("", false)
		res.Warnings = append(res.Warnings, warns...)
		return
	}

	type wmiResult struct {
		consumers []commandLineEventConsumer
		err       error
	}
	ch := make(chan wmiResult, 1)
	go func() {
		var list []commandLineEventConsumer
		err := wmi.QueryNamespace("SELECT Name, CommandLineTemplate FROM CommandLineEventConsumer", &list, `root\subscription`)
		ch <- wmiResult{consumers: list, err: err}
	}()

	select {
	case <-ctx.Done():
		return
	case <-time.After(1500 * time.Millisecond):
		res.Warnings = append(res.Warnings, "WMI Event Subscription query timed out.")
		return
	case out := <-ch:
		if out.err != nil || len(out.consumers) == 0 {
			return
		}
		raw, err := json.Marshal(out.consumers)
		if err != nil {
			return
		}
		findings, warns := ParseWMIConsumersJSON(string(raw), true)
		res.Findings = append(res.Findings, findings...)
		res.Warnings = append(res.Warnings, warns...)
	}
}

func auditLoadedDrivers(res *AuditResult) {
	servicesKey, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services`, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("Driver registry enumeration limited: %v", err))
		return
	}
	defer servicesKey.Close()

	names, err := servicesKey.ReadSubKeyNames(0)
	if err != nil {
		return
	}

	type candidateSvc struct {
		svcName    string
		driverFile string
	}
	var candidates []candidateSvc
	for _, svcName := range names {
		matchedFile, ok := MatchCandidateDriverService(svcName, "")
		if !ok {
			sub, err := registry.OpenKey(servicesKey, svcName, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			imgPath, _, err := sub.GetStringValue("ImagePath")
			sub.Close()
			if err == nil {
				matchedFile, ok = MatchCandidateDriverService(svcName, imgPath)
			}
		}
		if ok {
			candidates = append(candidates, candidateSvc{svcName: svcName, driverFile: matchedFile})
		}
	}

	if len(candidates) == 0 {
		return
	}

	scm, err := mgr.Connect()
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("Service Control Manager unavailable for driver state check: %v", err))
		return
	}
	defer scm.Disconnect()

	var activeDriverNames []string
	for _, c := range candidates {
		s, err := scm.OpenService(c.svcName)
		if err != nil {
			continue
		}
		st, qErr := s.Query()
		s.Close()
		if qErr == nil && st.State == svc.Running {
			activeDriverNames = append(activeDriverNames, c.driverFile)
		}
	}

	loaded, findings := AuditLoadedDriverNames(activeDriverNames)
	res.LoadedBYOVDDrivers = append(res.LoadedBYOVDDrivers, loaded...)
	res.Findings = append(res.Findings, findings...)
}
