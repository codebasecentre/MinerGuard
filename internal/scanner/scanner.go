package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"unicode"

	"github.com/shirou/gopsutil/v4/process"
	"minerguard/internal/types"
)

const (
	// MaxConfigReadBytes caps config.json reads at 256 KB per FR-01.3.
	MaxConfigReadBytes = 256 * 1024
	// HighCPUHashThreshold triggers lazy SHA-256 computation and Cwd config.json lookup per FR-01.1/FR-01.3.
	HighCPUHashThreshold = 50.0
)

var (
	// Known miner CLI flags/substrings (case-insensitive) per FR-01.2.
	cliIndicators = []string{
		"--donate-level",
		"--algo",
		"rx/0",
		"randomx",
		"ethash",
		"kawpow",
		"--url=",
		"-o stratum",
		"stratum+tcp://",
		"stratum+ssl://",
		"--coin",
		"--rig-id",
		"--threads=",
		"cryptonight",
		"--randomx-1gb-pages",
	}

	// Config indicators per FR-01.3.
	configStratumPrefixes = []string{
		"stratum+tcp://",
		"stratum+ssl://",
		"stratum://",
		"stratum2+tcp://",
	}
	configKeywords = []string{
		`"donate-level"`,
		`"pools"`,
		`"algo"`,
	}

	// Wallet regexes per FR-01.4.
	xmrWalletRegex       = regexp.MustCompile(`(?i)\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b`)
	btcBase58WalletRegex = regexp.MustCompile(`\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b`)
	btcBech32WalletRegex = regexp.MustCompile(`\bbc1[ac-hj-np-z02-9]{11,71}\b`)
	ethWalletRegex       = regexp.MustCompile(`\b0x[a-fA-F0-9]{40}\b`)
)

// ProcessHandle abstracts OS process metadata lookups for deterministic unit testing (SCN-01, SCN-02).
type ProcessHandle interface {
	PID() int32
	Name() (string, error)
	PPID() (int32, error)
	Exe() (string, error)
	Cwd() (string, error)
	Username() (string, error)
	Cmdline() (string, error)
	CreateTime() (int64, error)
	CPUPercent() (float64, error)
}

// ProcessProvider enumerates OS process handles.
type ProcessProvider interface {
	List() ([]ProcessHandle, error)
}

type gopsutilHandle struct {
	p *process.Process
}

func (g gopsutilHandle) PID() int32                   { return g.p.Pid }
func (g gopsutilHandle) Name() (string, error)        { return g.p.Name() }
func (g gopsutilHandle) PPID() (int32, error)         { return g.p.Ppid() }
func (g gopsutilHandle) Exe() (string, error)         { return g.p.Exe() }
func (g gopsutilHandle) Cwd() (string, error)         { return g.p.Cwd() }
func (g gopsutilHandle) Username() (string, error)    { return g.p.Username() }
func (g gopsutilHandle) Cmdline() (string, error)     { return g.p.Cmdline() }
func (g gopsutilHandle) CreateTime() (int64, error)   { return g.p.CreateTime() }
func (g gopsutilHandle) CPUPercent() (float64, error) { return g.p.CPUPercent() }

type gopsutilProvider struct{}

func (gopsutilProvider) List() ([]ProcessHandle, error) {
	procs, err := process.Processes()
	if err != nil {
		return nil, err
	}
	out := make([]ProcessHandle, len(procs))
	for i, p := range procs {
		out[i] = gopsutilHandle{p: p}
	}
	return out, nil
}

// Scanner performs FR-01 process, CLI, config.json, wallet, masquerade, and fileless inspection.
type Scanner struct {
	provider ProcessProvider
	hashFunc func(string) (string, error)
}

// New returns a configured Scanner.
func New() *Scanner {
	return &Scanner{
		provider: gopsutilProvider{},
		hashFunc: ComputeFileSHA256,
	}
}

// NewWithProvider returns a Scanner wired with a custom ProcessProvider and optional hash function for testing.
func NewWithProvider(provider ProcessProvider, hashFunc func(string) (string, error)) *Scanner {
	if hashFunc == nil {
		hashFunc = ComputeFileSHA256
	}
	return &Scanner{
		provider: provider,
		hashFunc: hashFunc,
	}
}

// ScanResult holds enumerated process snapshots and non-fatal enumeration warnings.
type ScanResult struct {
	Snapshots []types.ProcessSnapshot
	Warnings  []string
}

// ScanProcesses enumerates all running OS processes and runs FR-01 static/heuristic checks.
// activeNetPIDs may be nil; when provided, Linux fileless/deleted detection considers active outbound connections.
func (s *Scanner) ScanProcesses(activeNetPIDs map[int32]bool) (*ScanResult, error) {
	if s.provider == nil {
		s.provider = gopsutilProvider{}
	}
	procs, err := s.provider.List()
	if err != nil {
		return nil, fmt.Errorf("enumerate processes: %w", err)
	}

	result := &ScanResult{
		Snapshots: make([]types.ProcessSnapshot, 0, len(procs)),
		Warnings:  []string{},
	}

	numCPU := float64(runtime.NumCPU())
	if numCPU < 1 {
		numCPU = 1
	}

	jobs := make(chan ProcessHandle, len(procs))
	for _, p := range procs {
		jobs <- p
	}
	close(jobs)

	workerCount := 16
	if len(procs) < workerCount {
		workerCount = len(procs)
	}
	if workerCount < 1 {
		workerCount = 1
	}

	var (
		mu                sync.Mutex
		wg                sync.WaitGroup
		accessDeniedCount int
	)

	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				snap, denied, ok := s.inspectProcess(p, numCPU, activeNetPIDs)
				mu.Lock()
				if denied {
					accessDeniedCount++
				}
				if ok {
					result.Snapshots = append(result.Snapshots, snap)
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	if accessDeniedCount > 0 {
		result.Warnings = append(result.Warnings, fmt.Sprintf("Unprivileged mode: skipped metadata for %d protected processes due to access permissions.", accessDeniedCount))
	}

	return result, nil
}

func (s *Scanner) inspectProcess(p ProcessHandle, numCPU float64, activeNetPIDs map[int32]bool) (types.ProcessSnapshot, bool, bool) {
	snap := types.ProcessSnapshot{
		PID: p.PID(),
	}

	name, err := p.Name()
	if err != nil {
		// Process likely exited mid-enumeration or is inaccessible.
		return snap, isAccessDenied(err), false
	}
	snap.Name = name

	denied := false
	if ppid, err := p.PPID(); err == nil {
		snap.PPID = ppid
	} else if isAccessDenied(err) {
		denied = true
	}

	if exe, err := p.Exe(); err == nil {
		snap.ExePath = exe
	} else if isAccessDenied(err) {
		denied = true
	}

	if user, err := p.Username(); err == nil {
		snap.User = user
	}
	if cmd, err := p.Cmdline(); err == nil {
		snap.Cmdline = cmd
	} else if isAccessDenied(err) {
		denied = true
	}
	if ct, err := p.CreateTime(); err == nil {
		snap.CreateTime = ct
	}
	if cpuPct, err := p.CPUPercent(); err == nil {
		if runtime.GOOS != "windows" && numCPU > 1 {
			cpuPct = cpuPct / numCPU
		}
		snap.CPUPercent = cpuPct
	}

	lowerCmd := strings.ToLower(snap.Cmdline)
	if snap.CPUPercent > HighCPUHashThreshold || strings.Contains(lowerCmd, "-c") || strings.Contains(lowerCmd, "--config") {
		if cwd, err := p.Cwd(); err == nil {
			snap.Cwd = cwd
		}
	}

	hasNet := false
	if activeNetPIDs != nil {
		hasNet = activeNetPIDs[snap.PID]
	}

	s.AnalyzeSnapshot(&snap, hasNet)
	return snap, denied, true
}

// AnalyzeSnapshot runs FR-01.2 through FR-01.6 heuristics on a ProcessSnapshot and computes SHA-256 lazily.
func (s *Scanner) AnalyzeSnapshot(snap *types.ProcessSnapshot, hasActiveNetwork bool) {
	snap.MatchedCLIFlags = MatchCLIFlags(snap.Cmdline)

	xmr, btc, eth := MatchWallets(snap.Cmdline)
	snap.XMRWallets = append(snap.XMRWallets, xmr...)
	snap.BTCWallets = append(snap.BTCWallets, btc...)
	snap.ETHWallets = append(snap.ETHWallets, eth...)

	cfgPaths := ExtractConfigPaths(snap.Cmdline, snap.Cwd, snap.ExePath, snap.CPUPercent)
	for _, cfgPath := range cfgPaths {
		cfgRes, err := InspectConfigFile(cfgPath)
		if err != nil {
			continue
		}
		if cfgRes.Matched {
			snap.ConfigMatch = true
			if snap.ConfigPath == "" {
				snap.ConfigPath = cfgPath
			}
			snap.ConfigDetails = append(snap.ConfigDetails, cfgRes.Reasons...)
		}
		snap.XMRWallets = appendUnique(snap.XMRWallets, cfgRes.XMRWallets...)
		snap.BTCWallets = appendUnique(snap.BTCWallets, cfgRes.BTCWallets...)
		snap.ETHWallets = appendUnique(snap.ETHWallets, cfgRes.ETHWallets...)
	}

	snap.Masquerading, snap.MasqueradeNote = CheckMasquerading(snap.Name, snap.ExePath)
	snap.FilelessOrDel, snap.FilelessNote = CheckFilelessOrDeleted(snap.PID, snap.ExePath, snap.CPUPercent, hasActiveNetwork)

	hasIndicator := len(snap.MatchedCLIFlags) > 0 ||
		snap.ConfigMatch ||
		len(snap.XMRWallets) > 0 ||
		len(snap.BTCWallets) > 0 ||
		len(snap.ETHWallets) > 0 ||
		snap.Masquerading ||
		snap.FilelessOrDel ||
		hasActiveNetwork

	if (hasIndicator || snap.CPUPercent > HighCPUHashThreshold) && snap.ExePath != "" && snap.SHA256 == "" && s.hashFunc != nil {
		if sum, err := s.hashFunc(snap.ExePath); err == nil {
			snap.SHA256 = sum
		}
	}
}

// MatchCLIFlags checks cmdline case-insensitively for known miner flags from FR-01.2.
func MatchCLIFlags(cmdline string) []string {
	if cmdline == "" {
		return nil
	}
	lower := strings.ToLower(cmdline)
	var matched []string
	for _, flag := range cliIndicators {
		if flag == "--url=" {
			if matchSuspiciousURLFlag(lower) {
				matched = append(matched, flag)
			}
			continue
		}
		if strings.Contains(lower, flag) {
			matched = append(matched, flag)
		}
	}
	return matched
}

func matchSuspiciousURLFlag(lowerCmd string) bool {
	idx := 0
	for {
		pos := strings.Index(lowerCmd[idx:], "--url=")
		if pos == -1 {
			return false
		}
		start := idx + pos + len("--url=")
		end := start
		for end < len(lowerCmd) && !unicode.IsSpace(rune(lowerCmd[end])) && lowerCmd[end] != '"' && lowerCmd[end] != '\'' {
			end++
		}
		val := lowerCmd[start:end]
		if !strings.HasPrefix(val, "http://") && !strings.HasPrefix(val, "https://") {
			return true
		}
		if strings.Contains(val, "stratum") || strings.Contains(val, "pool") || strings.Contains(val, "mine") ||
			strings.Contains(val, ":3333") || strings.Contains(val, ":4444") || strings.Contains(val, ":5555") ||
			strings.Contains(val, ":7777") || strings.Contains(val, ":14433") || strings.Contains(val, ":14444") {
			return true
		}
		idx = end
	}
}

// MatchWallets finds Monero, Bitcoin (Base58/Bech32), and Ethereum wallet addresses per FR-01.4.
func MatchWallets(text string) (xmr, btc, eth []string) {
	if text == "" {
		return nil, nil, nil
	}
	xmr = uniqueMatches(xmrWalletRegex.FindAllString(text, -1))
	btc = appendUnique(uniqueMatches(btcBase58WalletRegex.FindAllString(text, -1)), uniqueMatches(btcBech32WalletRegex.FindAllString(text, -1))...)
	eth = uniqueMatches(ethWalletRegex.FindAllString(text, -1))
	return xmr, btc, eth
}

// ConfigInspectionResult holds findings from parsing a candidate miner config.json file.
type ConfigInspectionResult struct {
	Matched    bool
	Reasons    []string
	XMRWallets []string
	BTCWallets []string
	ETHWallets []string
}

// InspectConfigFile reads up to 256 KB of a config file and checks for miner config fields and wallet addresses.
func InspectConfigFile(path string) (*ConfigInspectionResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, MaxConfigReadBytes))
	if err != nil {
		return nil, err
	}
	content := string(data)
	lower := strings.ToLower(content)

	res := &ConfigInspectionResult{}
	for _, prefix := range configStratumPrefixes {
		if strings.Contains(lower, prefix) {
			res.Matched = true
			res.Reasons = appendUnique(res.Reasons, fmt.Sprintf("config %s contains Stratum URL (%s)", filepath.Base(path), prefix))
		}
	}
	for _, kw := range configKeywords {
		if strings.Contains(lower, kw) {
			res.Matched = true
			res.Reasons = appendUnique(res.Reasons, fmt.Sprintf("config %s contains miner field %s", filepath.Base(path), kw))
		}
	}

	res.XMRWallets, res.BTCWallets, res.ETHWallets = MatchWallets(content)
	return res, nil
}

// ExtractConfigPaths identifies config paths from -c / --config= flags or Cwd/ExeDir config.json when CPU > 50%.
func ExtractConfigPaths(cmdline, cwd, exePath string, cpuPercent float64) []string {
	var paths []string
	tokens := splitCmdlineTokens(cmdline)
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		lower := strings.ToLower(tok)
		switch {
		case lower == "-c" || lower == "--config":
			if i+1 < len(tokens) && tokens[i+1] != "" {
				paths = append(paths, resolveCandidatePath(tokens[i+1], cwd, exePath))
				i++
			}
		case strings.HasPrefix(lower, "--config="):
			val := tok[len("--config="):]
			if val != "" {
				paths = append(paths, resolveCandidatePath(val, cwd, exePath))
			}
		case strings.HasPrefix(lower, "-c="):
			val := tok[len("-c="):]
			if val != "" {
				paths = append(paths, resolveCandidatePath(val, cwd, exePath))
			}
		}
	}

	if cpuPercent > HighCPUHashThreshold {
		if cwd != "" {
			paths = append(paths, filepath.Join(cwd, "config.json"))
		}
		if exePath != "" {
			exeDir := filepath.Dir(exePath)
			if exeDir != "" && exeDir != "." {
				paths = append(paths, filepath.Join(exeDir, "config.json"))
			}
		}
	}

	return uniqueMatches(paths)
}

func resolveCandidatePath(p, cwd, exePath string) string {
	p = strings.Trim(p, `"'`)
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	if cwd != "" {
		cand := filepath.Join(cwd, p)
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	if exePath != "" {
		cand := filepath.Join(filepath.Dir(exePath), p)
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	if cwd != "" {
		return filepath.Join(cwd, p)
	}
	return p
}

func splitCmdlineTokens(cmd string) []string {
	var tokens []string
	var cur strings.Builder
	var quote rune
	for _, r := range cmd {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote = r
		case unicode.IsSpace(r):
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

// ComputeFileSHA256 hashes a binary on disk without buffering the entire file in memory.
func ComputeFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isAccessDenied(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "access is denied") || strings.Contains(msg, "permission denied") || strings.Contains(msg, "operation not permitted")
}

func uniqueMatches(in []string) []string {
	return appendUnique(nil, in...)
}

func appendUnique(base []string, items ...string) []string {
	seen := make(map[string]struct{}, len(base)+len(items))
	for _, v := range base {
		seen[v] = struct{}{}
	}
	for _, v := range items {
		if v == "" {
			continue
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			base = append(base, v)
		}
	}
	return base
}
