package remediation

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// QuarantineRecord stores metadata in quarantine_index.json per FR-06.3.
type QuarantineRecord struct {
	SHA256        string   `json:"sha256"`
	OriginalPath  string   `json:"original_path"`
	VaultPath     string   `json:"vault_path"`
	PID           int32    `json:"pid"`
	ProcessName   string   `json:"process_name"`
	RiskScore     int      `json:"risk_score"`
	Reasons       []string `json:"reasons"`
	QuarantinedAt string   `json:"quarantined_at"`
}

// Quarantiner safely terminates and isolates confirmed miner binaries into the quarantine vault.
type Quarantiner struct {
	VaultDir    string
	ParentPIDs  []int32
	terminateFn func(pid int32, exePath string) error
	copySafeFn  func(srcPath, vaultDir string) (string, string, error)
	removeFn    func(path string) error
	renameFn    func(oldpath, newpath string) error
}

// NewQuarantiner constructs a Quarantiner targeting the default OS vault directory unless overridden.
func NewQuarantiner(vaultDir string, parentPIDs ...int32) (*Quarantiner, error) {
	if vaultDir == "" {
		var err error
		vaultDir, err = DefaultVaultDir()
		if err != nil {
			return nil, err
		}
	}
	return &Quarantiner{
		VaultDir:    vaultDir,
		ParentPIDs:  parentPIDs,
		terminateFn: terminatePID,
		copySafeFn:  copySafeToVault,
		removeFn:    os.Remove,
		renameFn:    os.Rename,
	}, nil
}

// DefaultVaultDir returns ~/.minerguard/quarantine (Unix) or %LOCALAPPDATA%\MinerGuard\quarantine (Windows).
func DefaultVaultDir() (string, error) {
	if runtime.GOOS == "windows" {
		localApp := os.Getenv("LOCALAPPDATA")
		if localApp == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			localApp = filepath.Join(home, "AppData", "Local")
		}
		return filepath.Join(localApp, "MinerGuard", "quarantine"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".minerguard", "quarantine"), nil
}

// KillOnly enforces the kill-safety denylist and terminates the target PID without deleting files.
func (q *Quarantiner) KillOnly(pid int32, exePath, procName string) error {
	if err := CheckKillSafety(pid, exePath, procName, q.ParentPIDs...); err != nil {
		return err
	}
	term := q.terminateFn
	if term == nil {
		term = terminatePID
	}
	return term(pid, exePath)
}

// QuarantineProcess executes the full FR-06.3 cross-platform safe quarantine protocol.
func (q *Quarantiner) QuarantineProcess(pid int32, exePath, procName string, reasons []string, riskScore int) (*QuarantineRecord, error) {
	if err := CheckKillSafety(pid, exePath, procName, q.ParentPIDs...); err != nil {
		return nil, err
	}
	if exePath == "" {
		return nil, fmt.Errorf("cannot quarantine PID %d: empty executable path", pid)
	}

	term := q.terminateFn
	if term == nil {
		term = terminatePID
	}
	if err := term(pid, exePath); err != nil {
		return nil, fmt.Errorf("terminate PID %d: %w", pid, err)
	}

	if err := os.MkdirAll(q.VaultDir, 0700); err != nil {
		return nil, fmt.Errorf("create quarantine vault %s: %w", q.VaultDir, err)
	}

	copyFn := q.copySafeFn
	if copyFn == nil {
		copyFn = copySafeToVault
	}
	sum, vaultPath, err := copyFn(exePath, q.VaultDir)
	if err != nil {
		return nil, fmt.Errorf("vault copy failed: %w", err)
	}

	rmFn := q.removeFn
	if rmFn == nil {
		rmFn = os.Remove
	}
	if err := rmFn(exePath); err != nil {
		return nil, fmt.Errorf("unlink original %s: %w", exePath, err)
	}

	rec := &QuarantineRecord{
		SHA256:        sum,
		OriginalPath:  exePath,
		VaultPath:     vaultPath,
		PID:           pid,
		ProcessName:   procName,
		RiskScore:     riskScore,
		Reasons:       reasons,
		QuarantinedAt: time.Now().UTC().Format(time.RFC3339),
	}

	if err := q.appendIndexAtomic(rec); err != nil {
		return rec, fmt.Errorf("quarantined binary but failed updating index: %w", err)
	}
	return rec, nil
}

func (q *Quarantiner) appendIndexAtomic(rec *QuarantineRecord) error {
	indexPath := filepath.Join(q.VaultDir, "quarantine_index.json")
	var records []QuarantineRecord

	if existing, err := os.ReadFile(indexPath); err == nil && len(existing) > 0 {
		_ = json.Unmarshal(existing, &records)
	}
	records = append(records, *rec)

	payload, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}

	tmpFile := indexPath + ".tmp"
	f, err := os.OpenFile(tmpFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(payload); err != nil {
		f.Close()
		_ = os.Remove(tmpFile)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmpFile)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpFile)
		return err
	}
	return os.Rename(tmpFile, indexPath)
}
