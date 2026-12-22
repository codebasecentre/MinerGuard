//go:build windows

package persistence

import (
	"context"
	"encoding/xml"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"minerguard/internal/types"
)

var (
	psapiDLL                 = windows.NewLazySystemDLL("psapi.dll")
	procEnumDeviceDrivers    = psapiDLL.NewProc("EnumDeviceDrivers")
	procGetDeviceDriverBaseW = psapiDLL.NewProc("GetDeviceDriverBaseNameW")
)

// IsElevated checks if the current Windows process token has elevated privileges.
func IsElevated() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()

	var elevation uint32
	var outLen uint32
	err := windows.GetTokenInformation(token, windows.TokenElevation, (*byte)(unsafe.Pointer(&elevation)), uint32(unsafe.Sizeof(elevation)), &outLen)
	if err != nil {
		return false
	}
	return elevation != 0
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

func auditWMISubscriptions(ctx context.Context, res *AuditResult) {
	if !IsElevated() {
		_, warns := ParseWMIConsumersJSON("", false)
		res.Warnings = append(res.Warnings, warns...)
		return
	}

	qCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	psScript := `Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue | Select-Object Name, CommandLineTemplate | ConvertTo-Json -Compress`
	cmd := exec.CommandContext(qCtx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", psScript)
	out, err := cmd.Output()
	if err != nil || len(strings.TrimSpace(string(out))) == 0 {
		return
	}

	findings, warns := ParseWMIConsumersJSON(string(out), true)
	res.Findings = append(res.Findings, findings...)
	res.Warnings = append(res.Warnings, warns...)
}

func auditLoadedDrivers(res *AuditResult) {
	if err := psapiDLL.Load(); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("Driver enumeration unavailable: %v", err))
		return
	}

	var needed uint32
	drivers := make([]uintptr, 1024)
	r1, _, err := procEnumDeviceDrivers.Call(
		uintptr(unsafe.Pointer(&drivers[0])),
		uintptr(len(drivers)*int(unsafe.Sizeof(drivers[0]))),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r1 == 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("Kernel driver enumeration limited: %v", err))
		return
	}

	count := int(needed) / int(unsafe.Sizeof(drivers[0]))
	if count > len(drivers) {
		drivers = make([]uintptr, count)
		r1, _, _ = procEnumDeviceDrivers.Call(
			uintptr(unsafe.Pointer(&drivers[0])),
			uintptr(needed),
			uintptr(unsafe.Pointer(&needed)),
		)
		if r1 == 0 {
			return
		}
	}

	var driverNames []string
	buf := make([]uint16, 260)
	for i := 0; i < count; i++ {
		if drivers[i] == 0 {
			continue
		}
		n, _, _ := procGetDeviceDriverBaseW.Call(
			drivers[i],
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
		)
		if n == 0 {
			continue
		}
		driverNames = append(driverNames, windows.UTF16ToString(buf[:n]))
	}

	loaded, findings := AuditLoadedDriverNames(driverNames)
	res.LoadedBYOVDDrivers = append(res.LoadedBYOVDDrivers, loaded...)
	res.Findings = append(res.Findings, findings...)
}
