export interface ConnectionFinding {
  remote_ip: string;
  remote_port: number;
  protocol: string;
  matched_pool?: string;
}

export interface ProcessFinding {
  pid: number;
  ppid: number;
  name: string;
  exe_path: string;
  sha256: string;
  user: string;
  cmdline: string;
  risk_score: number;
  severity: "CLEAN" | "MEDIUM" | "HIGH";
  reasons: string[];
  connections: ConnectionFinding[];
  action_taken: string;
}

export interface PersistenceFinding {
  mechanism: string;
  location: string;
  entry: string;
  severity: "CLEAN" | "MEDIUM" | "HIGH";
  reason: string;
}

export interface ScanReport {
  schema_version: string;
  scan_id: string;
  timestamp: string;
  host: {
    hostname: string;
    os: string;
    arch: string;
    elevated: boolean;
  };
  duration_ms: number;
  warnings: string[];
  summary: {
    processes_scanned: number;
    clean: number;
    medium: number;
    high: number;
    persistence_issues: number;
  };
  process_findings: ProcessFinding[];
  persistence_findings: PersistenceFinding[];
}

export interface QuarantineRecord {
  sha256: string;
  original_path: string;
  vault_path: string;
  pid: number;
  process_name: string;
  risk_score: number;
  reasons: string[];
  quarantined_at: string;
}
