package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"minerguard/internal/alerting"
	"minerguard/internal/behavior"
	"minerguard/internal/licensing"
	"minerguard/internal/network"
	"minerguard/internal/persistence"
	"minerguard/internal/remediation"
	"minerguard/internal/scanner"
	"minerguard/internal/scoring"
	"minerguard/internal/types"
	"minerguard/internal/updater"
)

type cliOptions struct {
	scan            bool
	kill            bool
	quarantine      bool
	jsonOutput      bool
	watch           bool
	interval        time.Duration
	minScore        int
	targetPID       int
	yes             bool
	offline         bool
	allowlistPath   string
	blocklistPath   string
	vaultDir        string
	parentPID       int
	dpi             bool
	webhookURL      string
	webhookFormat   string
	desktopNotify   bool
	verifyLicense   string
	gumroadProdID   string
	updateBlocklist string
}

func main() {
	os.Exit(run(os.Args[1:]))
}

type ioStreams struct {
	in  io.Reader
	out io.Writer
	err io.Writer
}

func defaultIO() ioStreams {
	return ioStreams{in: os.Stdin, out: os.Stdout, err: os.Stderr}
}

func run(args []string) int {
	return runWithIO(args, defaultIO())
}

func runWithIO(args []string, streams ioStreams) int {
	opts, err := parseFlags(args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return types.ExitClean
		}
		fmt.Fprintf(streams.err, "minerguard error: %v\n", err)
		return types.ExitError
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if opts.verifyLicense != "" {
		return handleLicenseVerify(ctx, opts, streams)
	}
	if opts.updateBlocklist != "" {
		return handleBlocklistUpdate(ctx, opts, streams)
	}

	bl := loadBlocklistWithFallback(opts.blocklistPath)
	al, _, err := remediation.LoadAllowlist(opts.allowlistPath)
	if err != nil {
		fmt.Fprintf(streams.err, "minerguard error: failed loading allowlist: %v\n", err)
		return types.ExitError
	}

	netDet, err := network.NewDetector(bl, opts.offline, opts.dpi)
	if err != nil {
		fmt.Fprintf(streams.err, "minerguard error: failed initializing network detector: %v\n", err)
		return types.ExitError
	}
	if !opts.offline {
		netDet.WarmDNSCache(ctx)
	}

	var parentPIDs []int32
	if opts.parentPID > 0 {
		parentPIDs = append(parentPIDs, int32(opts.parentPID))
	}
	quarantiner, err := remediation.NewQuarantiner(opts.vaultDir, parentPIDs...)
	if err != nil {
		fmt.Fprintf(streams.err, "minerguard error: failed initializing remediation vault: %v\n", err)
		return types.ExitError
	}

	if opts.watch {
		return runWatchLoop(ctx, opts, netDet, al, quarantiner, streams)
	}

	report, err := executeOnce(ctx, opts, netDet, al, quarantiner, nil, streams)
	if err != nil {
		fmt.Fprintf(streams.err, "minerguard scan error: %v\n", err)
		return types.ExitError
	}

	if err := renderReportTo(report, opts.jsonOutput, streams.out); err != nil {
		fmt.Fprintf(streams.err, "minerguard render error: %v\n", err)
		return types.ExitError
	}
	return scoring.ExitCodeForReport(report)
}

func parseFlags(args []string) (cliOptions, error) {
	var opts cliOptions
	fs := flag.NewFlagSet("minerguard", flag.ContinueOnError)
	fs.BoolVar(&opts.scan, "scan", false, "Run a single full system scan")
	fs.BoolVar(&opts.kill, "kill", false, "Terminate processes scoring >= --min-score")
	fs.BoolVar(&opts.quarantine, "quarantine", false, "Terminate and safely quarantine processes scoring >= --min-score")
	fs.BoolVar(&opts.jsonOutput, "json", false, "Emit machine-readable JSON output conforming to MG-SRS-1.1 Section 4.1")
	fs.BoolVar(&opts.watch, "watch", false, "Run continuous monitoring loop")
	fs.DurationVar(&opts.interval, "interval", 10*time.Second, "Polling interval for --watch mode")
	fs.IntVar(&opts.minScore, "min-score", 60, "Minimum risk score threshold for --kill or --quarantine")
	fs.IntVar(&opts.targetPID, "target-pid", 0, "Restrict --kill/--quarantine to a specific PID")
	fs.BoolVar(&opts.yes, "yes", false, "Skip interactive confirmation prompts for remediation")
	fs.BoolVar(&opts.offline, "offline", false, "Strict zero-network mode (disables forward DNS lookups and updates)")
	fs.StringVar(&opts.allowlistPath, "allowlist", "", "Path to allowlist.json")
	fs.StringVar(&opts.blocklistPath, "blocklist", "", "Path to blocklist.json")
	fs.StringVar(&opts.vaultDir, "vault", "", "Override quarantine vault directory")
	fs.IntVar(&opts.parentPID, "parent-pid", 0, "Optional parent GUI PID to enforce in kill-safety denylist")
	fs.BoolVar(&opts.dpi, "dpi", false, "Enable optional Stratum deep packet inspection (requires dpi build tag & elevation)")
	fs.StringVar(&opts.webhookURL, "webhook", "", "Webhook URL (Discord/Slack/Custom) for HIGH alerts in --watch mode")
	fs.StringVar(&opts.webhookFormat, "webhook-format", "custom", "Webhook payload format: custom, discord, or slack")
	fs.BoolVar(&opts.desktopNotify, "notify", false, "Enable native OS desktop notifications on HIGH alerts in --watch mode")
	fs.StringVar(&opts.verifyLicense, "verify-license", "", "Verify a Pro Gumroad license key and cache 14-day grace token")
	fs.StringVar(&opts.gumroadProdID, "product-id", "", "Gumroad product ID for --verify-license")
	fs.StringVar(&opts.updateBlocklist, "update-blocklist", "", "Base HTTPS URL for signed blocklist.json + blocklist.json.sig update")

	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	if opts.interval <= 0 {
		opts.interval = 10 * time.Second
	}
	if opts.minScore < 0 || opts.minScore > 100 {
		return opts, fmt.Errorf("--min-score must be between 0 and 100")
	}
	if !opts.scan && !opts.watch {
		opts.scan = true
	}
	return opts, nil
}

func handleLicenseVerify(ctx context.Context, opts cliOptions, streams ioStreams) int {
	cfgDir, _ := remediation.DefaultConfigDir()
	tokenPath := filepath.Join(cfgDir, "license.token")
	client := licensing.NewClient(opts.gumroadProdID, tokenPath)
	fp := licensing.MachineFingerprint()

	if opts.offline {
		tok, err := client.VerifyOffline(fp)
		if err != nil {
			fmt.Fprintf(streams.err, "offline license check failed: %v\n", err)
			return types.ExitError
		}
		if opts.jsonOutput {
			_ = json.NewEncoder(streams.out).Encode(tok)
		} else {
			fmt.Fprintf(streams.out, "Offline license valid until %s\n", tok.ExpiresAt)
		}
		return types.ExitClean
	}

	tok, err := client.VerifyOnline(ctx, opts.verifyLicense)
	if err != nil {
		fmt.Fprintf(streams.err, "license verification failed: %v\n", err)
		return types.ExitError
	}
	if opts.jsonOutput {
		_ = json.NewEncoder(streams.out).Encode(tok)
	} else {
		fmt.Fprintf(streams.out, "License verified. Offline grace valid until %s\n", tok.ExpiresAt)
	}
	return types.ExitClean
}

func handleBlocklistUpdate(ctx context.Context, opts cliOptions, streams ioStreams) int {
	if opts.offline {
		fmt.Fprintln(streams.err, "cannot update blocklist while --offline is set")
		return types.ExitError
	}
	dest := opts.blocklistPath
	if dest == "" {
		cfgDir, err := remediation.DefaultConfigDir()
		if err != nil {
			fmt.Fprintf(streams.err, "config dir error: %v\n", err)
			return types.ExitError
		}
		dest = filepath.Join(cfgDir, "blocklist.json")
	}
	up, err := updater.NewUpdater(nil)
	if err != nil {
		fmt.Fprintf(streams.err, "updater init error: %v\n", err)
		return types.ExitError
	}
	bl, err := up.UpdateBlocklist(ctx, opts.updateBlocklist, dest)
	if err != nil {
		fmt.Fprintf(streams.err, "blocklist update failed: %v\n", err)
		return types.ExitError
	}
	if opts.jsonOutput {
		_ = json.NewEncoder(streams.out).Encode(bl)
	} else {
		fmt.Fprintf(streams.out, "Blocklist updated to version %d (%s)\n", bl.Version, bl.UpdatedAt)
	}
	return types.ExitClean
}

func runWatchLoop(ctx context.Context, opts cliOptions, netDet *network.Detector, al *types.Allowlist, q *remediation.Quarantiner, streams ioStreams) int {
	behMon := behavior.NewMonitor(behavior.DefaultWindowDuration, behavior.DefaultSampleInterval)
	dispatcher := alerting.NewDispatcher(opts.webhookURL, alerting.WebhookFormat(opts.webhookFormat), opts.desktopNotify)

	scanTicker := time.NewTicker(opts.interval)
	sampleTicker := time.NewTicker(behMon.SampleInterval)
	defer scanTicker.Stop()
	defer sampleTicker.Stop()

	behMon.SampleOnce(ctx)
	lastExit := types.ExitClean

	runCycle := func() {
		report, err := executeOnce(ctx, opts, netDet, al, q, behMon, streams)
		if err != nil {
			fmt.Fprintf(streams.err, "watch scan error: %v\n", err)
			lastExit = types.ExitError
			return
		}
		_ = renderReportTo(report, opts.jsonOutput, streams.out)
		lastExit = scoring.ExitCodeForReport(report)
		if !opts.offline && report.Summary.High > 0 {
			if err := dispatcher.NotifyHighFindings(ctx, report); err != nil {
				fmt.Fprintf(streams.err, "alert dispatch error: %v\n", err)
			}
		} else if opts.desktopNotify && report.Summary.High > 0 {
			_ = alerting.NewDispatcher("", "", true).NotifyHighFindings(ctx, report)
		}
	}

	runCycle()

	for {
		select {
		case <-ctx.Done():
			return lastExit
		case <-sampleTicker.C:
			behMon.SampleOnce(ctx)
		case <-scanTicker.C:
			runCycle()
		}
	}
}

func executeOnce(ctx context.Context, opts cliOptions, netDet *network.Detector, al *types.Allowlist, q *remediation.Quarantiner, behMon *behavior.Monitor, streams ioStreams) (*types.ScanReport, error) {
	start := time.Now()
	warnings := []string{}
	warnings = append(warnings, remediation.ValidateAllowlist(al)...)

	sockRes, err := netDet.ScanSockets(ctx)
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, sockRes.Warnings...)

	procScanner := scanner.New()
	procRes, err := procScanner.ScanProcesses(sockRes.ActiveNetPIDs)
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, procRes.Warnings...)

	persRes, err := persistence.Audit(ctx)
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("Persistence audit incomplete: %v", err))
		persRes = &persistence.AuditResult{Findings: []types.PersistenceFinding{}}
	}
	warnings = append(warnings, persRes.Warnings...)

	byovdDriver := ""
	if len(persRes.LoadedBYOVDDrivers) > 0 {
		byovdDriver = persRes.LoadedBYOVDDrivers[0]
	}

	findings := make([]types.ProcessFinding, 0)
	cleanCount := 0
	mediumCount := 0
	highCount := 0

	for i := range procRes.Snapshots {
		snap := &procRes.Snapshots[i]
		allowlisted, _ := remediation.IsAllowlisted(snap, al)

		var behSig types.BehavioralSignals
		if behMon != nil {
			behSig = behMon.SignalsForPID(snap.PID)
		}
		behSig.BYOVDDriver = byovdDriver

		scored := scoring.ScoreProcess(scoring.ScoreInput{
			Snapshot:    *snap,
			Connections: sockRes.FindingsByPID[snap.PID],
			Behavior:    behSig,
			Allowlisted: allowlisted,
		})

		switch scored.Severity {
		case types.SeverityHigh:
			highCount++
		case types.SeverityMedium:
			mediumCount++
		default:
			cleanCount++
		}

		if scored.RiskScore >= 30 {
			shouldRemediate := (opts.quarantine || opts.kill) && scored.RiskScore >= opts.minScore
			if shouldRemediate && (opts.targetPID == 0 || int32(opts.targetPID) == scored.PID) {
				scored.ActionTaken = applyRemediation(opts, q, scored, streams)
			}
			findings = append(findings, scored)
		}
	}

	// If --target-pid was explicitly passed for an active process not in findings (e.g. score < 30), enforce safety check.
	if (opts.quarantine || opts.kill) && opts.targetPID > 0 {
		foundTarget := false
		for _, f := range findings {
			if f.PID == int32(opts.targetPID) {
				foundTarget = true
				break
			}
		}
		if !foundTarget {
			if err := remediation.CheckKillSafety(int32(opts.targetPID), "", ""); err != nil {
				warnings = append(warnings, err.Error())
			}
		}
	}

	hostname, _ := os.Hostname()
	persFindings := persRes.Findings
	if persFindings == nil {
		persFindings = []types.PersistenceFinding{}
	}

	report := &types.ScanReport{
		SchemaVersion: types.SchemaVersion,
		ScanID:        fmt.Sprintf("mg-%s", start.Format("20060102-150405")),
		Timestamp:     start.Format(time.RFC3339),
		Host: types.HostInfo{
			Hostname: hostname,
			OS:       runtime.GOOS,
			Arch:     runtime.GOARCH,
			Elevated: persistence.IsElevated(),
		},
		DurationMs: time.Since(start).Milliseconds(),
		Warnings:   warnings,
		Summary: types.ScanSummary{
			ProcessesScanned:  len(procRes.Snapshots),
			Clean:             cleanCount,
			Medium:            mediumCount,
			High:              highCount,
			PersistenceIssues: len(persFindings),
		},
		ProcessFindings:     findings,
		PersistenceFindings: persFindings,
	}
	return report, nil
}

func applyRemediation(opts cliOptions, q *remediation.Quarantiner, f types.ProcessFinding, streams ioStreams) string {
	return applyRemediationWithAction(opts, f, streams,
		func() error {
			_, err := q.QuarantineProcess(f.PID, f.ExePath, f.Name, f.Reasons, f.RiskScore)
			return err
		},
		func() error {
			return q.KillOnly(f.PID, f.ExePath, f.Name)
		},
	)
}

func applyRemediationWithAction(opts cliOptions, f types.ProcessFinding, streams ioStreams, quarantineFn, killFn func() error) string {
	actionLabel := "Kill"
	if opts.quarantine {
		actionLabel = "Quarantine"
	}

	if !opts.yes {
		if opts.jsonOutput {
			return "skipped_confirmation_required"
		}
		if !confirmPrompt(fmt.Sprintf("%s PID %d (%s, score=%d)? [y/N]: ", actionLabel, f.PID, f.Name, f.RiskScore), streams) {
			return "skipped_by_user"
		}
	}

	if opts.quarantine {
		if err := quarantineFn(); err != nil {
			if errors.Is(err, remediation.ErrDenylistedProcess) {
				return "blocked_denylist"
			}
			return "error: " + err.Error()
		}
		return "quarantined"
	}

	if err := killFn(); err != nil {
		if errors.Is(err, remediation.ErrDenylistedProcess) {
			return "blocked_denylist"
		}
		return "error: " + err.Error()
	}
	return "killed"
}

func confirmPrompt(prompt string, streams ioStreams) bool {
	fmt.Fprint(streams.err, prompt)
	reader := bufio.NewReader(streams.in)
	line, err := reader.ReadString('\n')
	if err != nil {
		return false
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes"
}

func renderReportTo(report *types.ScanReport, asJSON bool, out io.Writer) error {
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}

	fmt.Fprintf(out, "MinerGuard Scan %s (%s/%s, elevated=%v, duration=%dms)\n",
		report.ScanID, report.Host.OS, report.Host.Arch, report.Host.Elevated, report.DurationMs)
	fmt.Fprintf(out, "Summary: scanned=%d clean=%d medium=%d high=%d persistence_issues=%d\n",
		report.Summary.ProcessesScanned, report.Summary.Clean, report.Summary.Medium, report.Summary.High, report.Summary.PersistenceIssues)

	for _, w := range report.Warnings {
		fmt.Fprintf(out, "[WARN] %s\n", w)
	}

	if len(report.ProcessFindings) > 0 {
		fmt.Fprintln(out, "\nProcess Findings:")
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "PID\tNAME\tSCORE\tSEVERITY\tACTION\tEXE / REASONS")
		for _, pf := range report.ProcessFindings {
			fmt.Fprintf(tw, "%d\t%s\t%d\t%s\t%s\t%s (%s)\n",
				pf.PID, pf.Name, pf.RiskScore, pf.Severity, pf.ActionTaken, pf.ExePath, strings.Join(pf.Reasons, "; "))
		}
		_ = tw.Flush()
	}

	if len(report.PersistenceFindings) > 0 {
		fmt.Fprintln(out, "\nPersistence Findings:")
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "MECHANISM\tSEVERITY\tLOCATION\tREASON")
		for _, pf := range report.PersistenceFindings {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", pf.Mechanism, pf.Severity, pf.Location, pf.Reason)
		}
		_ = tw.Flush()
	}

	if len(report.ProcessFindings) == 0 && len(report.PersistenceFindings) == 0 {
		fmt.Fprintln(out, "Status: CLEAN - No cryptojacking processes or persistence mechanisms detected.")
	}
	return nil
}

func loadBlocklistWithFallback(explicitPath string) *types.Blocklist {
	candidates := []string{}
	if explicitPath != "" {
		candidates = append(candidates, explicitPath)
	}
	candidates = append(candidates, filepath.Join("configs", "blocklist.json"))
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "configs", "blocklist.json"))
	}
	if cfgDir, err := remediation.DefaultConfigDir(); err == nil && cfgDir != "" {
		candidates = append(candidates, filepath.Join(cfgDir, "blocklist.json"))
	}
	for _, path := range candidates {
		if bl, err := network.LoadBlocklist(path); err == nil {
			return bl
		}
	}
	return network.DefaultBlocklist()
}
