package scanner

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"minerguard/internal/types"
)

type mockProc struct {
	pid     int32
	ppid    int32
	name    string
	nameErr error
	exe     string
	exeErr  error
	cwd     string
	user    string
	cmd     string
	cmdErr  error
	cpu     float64
}

func (m mockProc) PID() int32                   { return m.pid }
func (m mockProc) Name() (string, error)        { return m.name, m.nameErr }
func (m mockProc) PPID() (int32, error)         { return m.ppid, nil }
func (m mockProc) Exe() (string, error)         { return m.exe, m.exeErr }
func (m mockProc) Cwd() (string, error)         { return m.cwd, nil }
func (m mockProc) Username() (string, error)    { return m.user, nil }
func (m mockProc) Cmdline() (string, error)     { return m.cmd, m.cmdErr }
func (m mockProc) CreateTime() (int64, error)   { return 1700000000, nil }
func (m mockProc) CPUPercent() (float64, error) { return m.cpu, nil }

type mockProvider struct {
	list []ProcessHandle
}

func (m mockProvider) List() ([]ProcessHandle, error) { return m.list, nil }

// SCN-01: Graceful AccessDenied & exited PID.
func TestSCN01_GracefulAccessDeniedAndExitedPID(t *testing.T) {
	prov := mockProvider{
		list: []ProcessHandle{
			mockProc{pid: 101, name: "valid", exe: "/usr/bin/valid", cmd: "valid", cpu: 1.0},
			mockProc{pid: 102, nameErr: syscall.EACCES},
			mockProc{pid: 103, nameErr: syscall.ESRCH},
			mockProc{pid: 104, name: "partial", exeErr: os.ErrPermission, cmdErr: os.ErrPermission},
		},
	}
	s := NewWithProvider(prov, func(string) (string, error) { return "deadbeef", nil })
	res, err := s.ScanProcesses(nil)
	if err != nil {
		t.Fatalf("expected scan to complete without fatal error, got %v", err)
	}
	if len(res.Snapshots) != 2 {
		t.Fatalf("expected 2 surviving snapshots (valid + partial), got %d", len(res.Snapshots))
	}
	if len(res.Warnings) == 0 {
		t.Fatalf("expected warning when EACCES encountered")
	}
}

// SCN-02: Lazy SHA-256 hashing.
func TestSCN02_LazySHA256Hashing(t *testing.T) {
	var mu sync.Mutex
	hashed := make(map[string]int)
	hashStub := func(path string) (string, error) {
		mu.Lock()
		hashed[path]++
		mu.Unlock()
		return "sha256-" + filepath.Base(path), nil
	}

	prov := mockProvider{
		list: []ProcessHandle{
			mockProc{pid: 1, name: "idle", exe: "/bin/idle", cmd: "idle", cpu: 2.0},
			mockProc{pid: 2, name: "miner", exe: "/tmp/miner", cmd: "/tmp/miner --algo rx/0", cpu: 10.0},
			mockProc{pid: 3, name: "render", exe: "/bin/ffmpeg", cmd: "ffmpeg -i in.mp4 out.mp4", cpu: 65.0},
		},
	}
	s := NewWithProvider(prov, hashStub)
	res, err := s.ScanProcesses(nil)
	if err != nil {
		t.Fatal(err)
	}

	byPID := map[int32]types.ProcessSnapshot{}
	for _, snap := range res.Snapshots {
		byPID[snap.PID] = snap
	}
	if byPID[1].SHA256 != "" {
		t.Fatalf("SCN-02 failed: benign idle process should not be hashed, got %q", byPID[1].SHA256)
	}
	if byPID[2].SHA256 == "" || byPID[3].SHA256 == "" {
		t.Fatalf("SCN-02 failed: flagged and >50%% CPU processes must be hashed")
	}
	if hashed["/bin/idle"] != 0 {
		t.Fatalf("hashStub should not have been called for idle process")
	}
}

// SCN-03: CLI miner flag detection (case-insensitive).
func TestSCN03_CLIMinerFlagDetection(t *testing.T) {
	cases := []struct {
		name    string
		cmdline string
		wantMin int
	}{
		{
			name:    "case_insensitive_4_flags",
			cmdline: `/dev/shm/.x/kworker --ALGO rx/0 --Donate-Level=1 -o stratum+ssl://pool.supportxmr.com:14433 --randomx-1gb-pages`,
			wantMin: 4,
		},
		{
			name:    "stratum_tcp_coin_rig",
			cmdline: `miner.exe --url=stratum+tcp://xmr-eu1.nanopool.org:14444 --coin monero --rig-id worker1 --threads=8`,
			wantMin: 4,
		},
		{
			name:    "benign_ffmpeg",
			cmdline: `ffmpeg -i input.mp4 -c:v libx264 -threads 4 output.mp4`,
			wantMin: 0,
		},
		{
			name:    "benign_chrome_crashpad_url",
			cmdline: `chrome.exe --type=crashpad-handler --url=https://clients2.google.com/cr/report`,
			wantMin: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := MatchCLIFlags(tc.cmdline)
			if tc.wantMin == 0 && len(got) != 0 {
				t.Fatalf("expected 0 CLI matches for %q, got %v", tc.cmdline, got)
			}
			if tc.wantMin > 0 && len(got) < tc.wantMin {
				t.Fatalf("expected >= %d CLI matches for %q, got %d (%v)", tc.wantMin, tc.cmdline, len(got), got)
			}
		})
	}
}

// SCN-04 & SCN-05 & SCN-06: Explicit -c/--config, implicit Cwd config.json at 75% CPU, size cap & malformed JSON.
func TestSCN04_SCN05_SCN06_ConfigInspection(t *testing.T) {
	tmpDir := t.TempDir()
	validXMR := "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A"

	// SCN-04: Explicit -c /tmp/cfg.json
	explicitCfg := filepath.Join(tmpDir, "cfg.json")
	if err := os.WriteFile(explicitCfg, []byte(`{"donate-level":1,"pools":[{"url":"stratum+tcp://pool.supportxmr.com:3333","user":"`+validXMR+`"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	s := New()
	snapExplicit := types.ProcessSnapshot{
		PID:        100,
		Name:       "worker",
		Cmdline:    `worker -c "` + explicitCfg + `"`,
		CPUPercent: 10.0,
	}
	s.AnalyzeSnapshot(&snapExplicit, false)
	if !snapExplicit.ConfigMatch || len(snapExplicit.XMRWallets) != 1 {
		t.Fatalf("SCN-04 failed: expected explicit -c config and XMR wallet match")
	}

	// SCN-05: Zero-arg binary at 75% CPU with config.json in Cwd.
	cwdDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cwdDir, "config.json"), []byte(`{"pools":[{"algo":"rx/0","user":"`+validXMR+`"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	snapImplicit := types.ProcessSnapshot{
		PID:        101,
		Name:       "kworker",
		ExePath:    filepath.Join(cwdDir, "kworker"),
		Cwd:        cwdDir,
		Cmdline:    filepath.Join(cwdDir, "kworker"),
		CPUPercent: 75.0,
	}
	s.AnalyzeSnapshot(&snapImplicit, false)
	if !snapImplicit.ConfigMatch || len(snapImplicit.XMRWallets) != 1 {
		t.Fatalf("SCN-05 failed: expected implicit config.json discovery at 75%% CPU")
	}

	// SCN-06: 512 KB oversized file (>256 KB cap) and malformed/truncated JSON handled safely without OOM/panic.
	oversized := filepath.Join(tmpDir, "oversized.json")
	padding := strings.Repeat(" ", 512*1024)
	if err := os.WriteFile(oversized, []byte(padding+validXMR), 0600); err != nil {
		t.Fatal(err)
	}
	resOver, err := InspectConfigFile(oversized)
	if err != nil {
		t.Fatalf("SCN-06 oversized read failed: %v", err)
	}
	if len(resOver.XMRWallets) != 0 {
		t.Fatalf("SCN-06 failed: read exceeded 256 KB cap")
	}

	corrupt := filepath.Join(tmpDir, "corrupt.json")
	if err := os.WriteFile(corrupt, []byte(`{"donate-level": 1, "pools": [BROKEN_TRUNCATED`), 0600); err != nil {
		t.Fatal(err)
	}
	resCorrupt, err := InspectConfigFile(corrupt)
	if err != nil {
		t.Fatalf("SCN-06 corrupt JSON should not return fatal error: %v", err)
	}
	if !resCorrupt.Matched {
		t.Fatalf("SCN-06 expected partial miner indicators extracted from truncated config without panic")
	}
}

// SCN-07 & SCN-08 & SCN-09 (regex layer): Monero, BTC Base58/Bech32, and ETH matching.
func TestSCN07_SCN08_SCN09_WalletRegexes(t *testing.T) {
	// Valid 95-char standard (4...) and subaddress (8...) XMR vs 94-char invalid.
	validXMR4 := "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A"
	validXMR8 := "888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H"
	invalidXMR94 := validXMR4[:94]

	xmr, _, _ := MatchWallets(validXMR4 + " " + validXMR8 + " " + invalidXMR94)
	if len(xmr) != 2 {
		t.Fatalf("SCN-07 failed: expected 2 valid XMR matches (4... & 8...), got %d (%v)", len(xmr), xmr)
	}

	// BTC Base58 (1..., 3...) & Bech32 (bc1q...) vs invalid strings.
	btc1 := "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
	btc3 := "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"
	btcBc1 := "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
	_, btc, _ := MatchWallets(btc1 + " " + btc3 + " " + btcBc1 + " notawallet xyz123")
	if len(btc) != 3 {
		t.Fatalf("SCN-08 failed: expected 3 BTC matches, got %d (%v)", len(btc), btc)
	}

	// ETH hex pattern matched here; scoring package enforces SCN-09 secondary indicator guard.
	ethAddr := "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"
	_, _, eth := MatchWallets(ethAddr)
	if len(eth) != 1 || eth[0] != ethAddr {
		t.Fatalf("SCN-09 regex failed: expected ETH match, got %v", eth)
	}
}

// SCN-10: OS binary masquerading across Windows, Linux, and macOS rulesets.
func TestSCN10_MasqueradingAllPlatforms(t *testing.T) {
	cases := []struct {
		name string
		fn   func() (bool, string)
		want bool
	}{
		{"win_svchost_temp", func() (bool, string) {
			return CheckMasqueradingWindows("svchost.exe", `C:\Users\dev\AppData\Local\Temp\svchost.exe`, `C:\Windows`)
		}, true},
		{"win_svchost_system32", func() (bool, string) {
			return CheckMasqueradingWindows("svchost.exe", `C:\Windows\System32\svchost.exe`, `C:\Windows`)
		}, false},
		{"win_explorer_sysroot", func() (bool, string) {
			return CheckMasqueradingWindows("explorer.exe", `C:\Windows\explorer.exe`, `C:\Windows`)
		}, false},
		{"linux_kworker_dev_shm", func() (bool, string) {
			return CheckMasqueradingLinux("kworker", "/dev/shm/.x/kworker", "/home/dev")
		}, true},
		{"linux_sshd_canonical", func() (bool, string) {
			return CheckMasqueradingLinux("sshd", "/usr/sbin/sshd", "/home/dev")
		}, false},
		{"darwin_launchd_cache", func() (bool, string) {
			return CheckMasqueradingDarwin("launchd", "/Users/dev/.cache/launchd")
		}, true},
		{"darwin_mdworker_system", func() (bool, string) {
			return CheckMasqueradingDarwin("mdworker", "/System/Library/Frameworks/CoreServices.framework/mdworker")
		}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := tc.fn()
			if got != tc.want {
				t.Fatalf("%s: got %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

// SCN-11: Linux fileless & deleted binary detection.
func TestSCN11_FilelessAndDeletedBinary(t *testing.T) {
	if flagged, _ := EvaluateFilelessTarget("/memfd:xmrig (deleted)", 80.0, false); !flagged {
		t.Fatalf("expected /memfd at 80%% CPU to be flagged")
	}
	if flagged, _ := EvaluateFilelessTarget("/tmp/bin (deleted)", 80.0, false); !flagged {
		t.Fatalf("expected /tmp/bin (deleted) at 80%% CPU to be flagged")
	}
	if flagged, _ := EvaluateFilelessTarget("/tmp/bin (deleted)", 1.0, false); flagged {
		t.Fatalf("expected idle benign (deleted) binary at 1%% CPU & 0 sockets to be ignored")
	}
	if !isAccessDenied(errors.New("permission denied")) {
		t.Fatalf("expected permission denied to be classified as access denied")
	}
}

func TestScanner_LiveSmokeAndPathResolution(t *testing.T) {
	s := New()
	res, err := s.ScanProcesses(nil)
	if err != nil || len(res.Snapshots) == 0 {
		t.Fatalf("live ScanProcesses failed: err=%v count=%d", err, len(res.Snapshots))
	}

	tmpDir := t.TempDir()
	cfg := filepath.Join(tmpDir, "sub.json")
	if err := os.WriteFile(cfg, []byte(`{"algo":"rx/0"}`), 0600); err != nil {
		t.Fatal(err)
	}
	resolved := resolveCandidatePath("sub.json", tmpDir, "")
	if resolved != cfg {
		t.Fatalf("expected cwd resolution %s, got %s", cfg, resolved)
	}
	resolvedExe := resolveCandidatePath("sub.json", "", filepath.Join(tmpDir, "miner"))
	if resolvedExe != cfg {
		t.Fatalf("expected exeDir resolution %s, got %s", cfg, resolvedExe)
	}
	paths := ExtractConfigPaths(`miner --config=sub.json -c=other.json`, tmpDir, "", 10.0)
	if len(paths) != 2 {
		t.Fatalf("expected 2 extracted config paths, got %v", paths)
	}
	if _, err := ComputeFileSHA256(cfg); err != nil {
		t.Fatalf("ComputeFileSHA256 failed: %v", err)
	}
	if _, err := ComputeFileSHA256(filepath.Join(tmpDir, "missing")); err == nil {
		t.Fatalf("expected ComputeFileSHA256 error on missing file")
	}
}
