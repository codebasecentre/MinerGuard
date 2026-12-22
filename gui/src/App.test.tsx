import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import App from "./App";
import { invoke } from "@tauri-apps/api/core";
import type { ScanReport } from "./types";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
}));

const sampleReport: ScanReport = {
  schema_version: "1.1",
  scan_id: "mg-20261222-181400",
  timestamp: "2026-12-22T18:14:00+05:00",
  host: {
    hostname: "dev-workstation",
    os: "linux",
    arch: "amd64",
    elevated: false,
  },
  duration_ms: 842,
  warnings: [],
  summary: {
    processes_scanned: 248,
    clean: 247,
    medium: 0,
    high: 1,
    persistence_issues: 1,
  },
  process_findings: [
    {
      pid: 14892,
      ppid: 1024,
      name: "kworker",
      exe_path: "/dev/shm/.x/kworker",
      sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      user: "ubuntu",
      cmdline: "/dev/shm/.x/kworker --algo rx/0 --url=pool.supportxmr.com:3333",
      risk_score: 100,
      severity: "HIGH",
      reasons: [
        "Miner CLI flags detected (--algo, --url=)",
        "Masquerading system process name (kworker) in /dev/shm",
      ],
      connections: [
        {
          remote_ip: "198.51.100.42",
          remote_port: 3333,
          protocol: "tcp",
          matched_pool: "supportxmr.com",
        },
      ],
      action_taken: "none",
    },
  ],
  persistence_findings: [
    {
      mechanism: "cron",
      location: "/var/spool/cron/crontabs/ubuntu",
      entry: "@reboot /dev/shm/.x/kworker -c /dev/shm/.x/config.json",
      severity: "HIGH",
      reason: "Suspicious execution path (/dev/shm) with miner config flag",
    },
  ],
};

// GUI-02: Pro Dashboard rendering & one-click Quarantine invocation.
describe("MinerGuard Pro Dashboard (GUI-02)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(invoke).mockImplementation(async (cmd: string) => {
      if (cmd === "run_scan") return sampleReport;
      if (cmd === "get_quarantine_vault") return [];
      if (cmd === "quarantine_process") {
        return {
          ...sampleReport,
          process_findings: [
            { ...sampleReport.process_findings[0], action_taken: "quarantined" },
          ],
        };
      }
      return {};
    });
  });

  it("renders Section 4.1 HIGH finding, reasons, persistence tab, and invokes quarantine on click", async () => {
    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("100 · HIGH")).toBeInTheDocument();
    });

    expect(
      screen.getByText("Miner CLI flags detected (--algo, --url=)")
    ).toBeInTheDocument();
    expect(
      screen.getByText("Masquerading system process name (kworker) in /dev/shm")
    ).toBeInTheDocument();

    const quarantineBtn = screen.getByRole("button", { name: /quarantine$/i });
    fireEvent.click(quarantineBtn);

    await waitFor(() => {
      expect(invoke).toHaveBeenCalledWith("quarantine_process", {
        pid: 14892,
        exePath: "/dev/shm/.x/kworker",
        offline: true,
      });
    });

    const persistenceTab = screen.getByRole("button", { name: /persistence audit/i });
    fireEvent.click(persistenceTab);
    expect(screen.getByText("/var/spool/cron/crontabs/ubuntu")).toBeInTheDocument();
  });
});
