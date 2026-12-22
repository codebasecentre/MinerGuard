package types

// SchemaVersion defines the Section 4.1 JSON report schema version.
const SchemaVersion = "1.1"

// Severity levels defined by FR-05.
const (
	SeverityClean  = "CLEAN"
	SeverityMedium = "MEDIUM"
	SeverityHigh   = "HIGH"
)

// Exit codes defined by FR-05 and Section 2.
const (
	ExitClean  = 0
	ExitMedium = 1
	ExitHigh   = 2
	ExitError  = 3
)

// ScanReport conforms strictly to MG-SRS-1.1 Section 4.1.
type ScanReport struct {
	SchemaVersion       string               `json:"schema_version"`
	ScanID              string               `json:"scan_id"`
	Timestamp           string               `json:"timestamp"`
	Host                HostInfo             `json:"host"`
	DurationMs          int64                `json:"duration_ms"`
	Warnings            []string             `json:"warnings"`
	Summary             ScanSummary          `json:"summary"`
	ProcessFindings     []ProcessFinding     `json:"process_findings"`
	PersistenceFindings []PersistenceFinding `json:"persistence_findings"`
}

// HostInfo captures target machine metadata and privilege state.
type HostInfo struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Elevated bool   `json:"elevated"`
}

// ScanSummary aggregates process and persistence classification counts.
type ScanSummary struct {
	ProcessesScanned  int `json:"processes_scanned"`
	Clean             int `json:"clean"`
	Medium            int `json:"medium"`
	High              int `json:"high"`
	PersistenceIssues int `json:"persistence_issues"`
}

// ConnectionFinding represents a flagged outbound network socket for a process.
type ConnectionFinding struct {
	RemoteIP    string `json:"remote_ip"`
	RemotePort  uint32 `json:"remote_port"`
	Protocol    string `json:"protocol"`
	MatchedPool string `json:"matched_pool,omitempty"`
	IsPoolPort  bool   `json:"-"`
	IsPoolMatch bool   `json:"-"`
	DPIStratum  bool   `json:"-"`
}

// ProcessFinding represents a scored process finding in the JSON output.
type ProcessFinding struct {
	PID         int32               `json:"pid"`
	PPID        int32               `json:"ppid"`
	Name        string              `json:"name"`
	ExePath     string              `json:"exe_path"`
	SHA256      string              `json:"sha256"`
	User        string              `json:"user"`
	Cmdline     string              `json:"cmdline"`
	RiskScore   int                 `json:"risk_score"`
	Severity    string              `json:"severity"`
	Reasons     []string            `json:"reasons"`
	Connections []ConnectionFinding `json:"connections"`
	ActionTaken string              `json:"action_taken"`
}

// PersistenceFinding represents an entry detected by FR-04 persistence auditing.
type PersistenceFinding struct {
	Mechanism string `json:"mechanism"`
	Location  string `json:"location"`
	Entry     string `json:"entry"`
	Severity  string `json:"severity"`
	Reason    string `json:"reason"`
}

// Allowlist conforms to MG-SRS-1.1 Section 4.2.
type Allowlist struct {
	Version    string   `json:"version"`
	SHA256     []string `json:"sha256"`
	Publishers []string `json:"publishers"`
	Paths      []string `json:"paths"`
}

// Blocklist represents the pool domain, IP/CIDR, and port list with monotonic version metadata.
type Blocklist struct {
	Version   int64    `json:"version"`
	UpdatedAt string   `json:"updated_at"`
	Domains   []string `json:"domains"`
	IPs       []string `json:"ips"`
	CIDRs     []string `json:"cidrs"`
	Ports     []uint32 `json:"ports"`
}

// ProcessSnapshot holds raw FR-01 enumeration data and detected static indicators.
type ProcessSnapshot struct {
	PID             int32
	PPID            int32
	Name            string
	ExePath         string
	Cwd             string
	User            string
	Cmdline         string
	CreateTime      int64
	CPUPercent      float64
	SHA256          string
	MatchedCLIFlags []string
	ConfigMatch     bool
	ConfigDetails   []string
	ConfigPath      string
	XMRWallets      []string
	BTCWallets      []string
	ETHWallets      []string
	Masquerading    bool
	MasqueradeNote  string
	FilelessOrDel   bool
	FilelessNote    string
}

// BehavioralSignals captures optional FR-03/FR-04 runtime signals for a process.
type BehavioralSignals struct {
	SustainedHighCPU bool
	IdleEvasion      bool
	BYOVDDriver      string
}
