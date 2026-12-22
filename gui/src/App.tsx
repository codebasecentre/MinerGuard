import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  ShieldAlert,
  ShieldCheck,
  RefreshCw,
  Trash2,
  Lock,
  WifiOff,
  Activity,
  KeyRound,
  AlertTriangle,
} from "lucide-react";
import type { QuarantineRecord, ScanReport } from "./types";

export default function App() {
  const [report, setReport] = useState<ScanReport | null>(null);
  const [vault, setVault] = useState<QuarantineRecord[]>([]);
  const [scanning, setScanning] = useState(false);
  const [offline, setOffline] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [licenseKey, setLicenseKey] = useState("");
  const [activeTab, setActiveTab] = useState<"findings" | "persistence" | "vault" | "pro">("findings");

  const formatInvokeError = (err: unknown): string => {
    const msg = String(err);
    if (msg.includes("reading 'invoke'") || msg.includes("__TAURI_INTERNALS__")) {
      return "Tauri desktop IPC is not available in a standard browser tab. Please open the native MinerGuard Pro desktop window (launched via 'npm run tauri dev').";
    }
    return msg;
  };

  const runScan = async () => {
    setScanning(true);
    setErrorMsg(null);
    try {
      const res = await invoke<ScanReport>("run_scan", {
        offline,
        allowlistPath: null,
      });
      setReport(res);
      setStatusMsg(`Scan ${res.scan_id} completed in ${res.duration_ms}ms`);
    } catch (err) {
      setErrorMsg(formatInvokeError(err));
    } finally {
      setScanning(false);
    }
  };

  const loadVault = async () => {
    try {
      const items = await invoke<QuarantineRecord[]>("get_quarantine_vault");
      setVault(items);
    } catch (err) {
      setErrorMsg(formatInvokeError(err));
    }
  };

  const handleQuarantine = async (pid: number, exePath: string) => {
    setErrorMsg(null);
    try {
      const res = await invoke<ScanReport>("quarantine_process", {
        pid,
        exePath,
        offline,
      });
      setReport(res);
      setStatusMsg(`Quarantine action executed for PID ${pid}`);
      await loadVault();
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleVerifyLicense = async () => {
    setErrorMsg(null);
    try {
      const res = await invoke<Record<string, string>>("verify_license", {
        licenseKey,
        productId: null,
        offline: false,
      });
      setStatusMsg(`Pro license valid until ${res.expires_at ?? "cached"}`);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  useEffect(() => {
    void runScan();
    void loadVault();
  }, []);

  const severityBadge = (sev: string) => {
    if (sev === "HIGH") {
      return "bg-rose-500/15 text-rose-300 border border-rose-500/40";
    }
    if (sev === "MEDIUM") {
      return "bg-amber-500/15 text-amber-300 border border-amber-500/40";
    }
    return "bg-emerald-500/15 text-emerald-300 border border-emerald-500/40";
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6">
      <header className="max-w-6xl mx-auto flex flex-wrap items-center justify-between gap-4 pb-6 border-b border-slate-800">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30">
            <ShieldCheck className="w-7 h-7 text-emerald-400" />
          </div>
          <div>
            <h1 className="text-xl font-semibold tracking-tight">MinerGuard Pro</h1>
            <p className="text-xs text-slate-400">
              Deterministic Cryptojacker Detection & Safe Quarantine Agent (v1.1)
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => setOffline((v) => !v)}
            className={`inline-flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-medium border transition ${
              offline
                ? "bg-sky-500/15 border-sky-500/40 text-sky-300"
                : "bg-slate-900 border-slate-700 text-slate-300"
            }`}
          >
            <WifiOff className="w-4 h-4" />
            {offline ? "Offline Strict Mode" : "Online DNS Mode"}
          </button>

          <button
            type="button"
            disabled={scanning}
            onClick={runScan}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white transition"
          >
            <RefreshCw className={`w-4 h-4 ${scanning ? "animate-spin" : ""}`} />
            {scanning ? "Scanning..." : "Run Scan"}
          </button>
        </div>
      </header>

      <main className="max-w-6xl mx-auto mt-6 space-y-6">
        {errorMsg && (
          <div className="p-3 rounded-lg bg-rose-950/60 border border-rose-500/40 text-rose-200 text-sm flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{errorMsg}</span>
          </div>
        )}
        {statusMsg && (
          <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 text-xs flex items-center justify-between">
            <span>{statusMsg}</span>
            {report && (
              <span className="text-slate-400">
                Host: {report.host.hostname} ({report.host.os}/{report.host.arch}) · Elevated:{" "}
                {report.host.elevated ? "Yes" : "No"}
              </span>
            )}
          </div>
        )}

        <section className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800">
            <div className="text-xs text-slate-400">Processes Scanned</div>
            <div className="text-2xl font-bold mt-1">{report?.summary.processes_scanned ?? 0}</div>
          </div>
          <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800">
            <div className="text-xs text-slate-400">High Risk Miners</div>
            <div className="text-2xl font-bold mt-1 text-rose-400">{report?.summary.high ?? 0}</div>
          </div>
          <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800">
            <div className="text-xs text-slate-400">Medium Suspicious</div>
            <div className="text-2xl font-bold mt-1 text-amber-400">{report?.summary.medium ?? 0}</div>
          </div>
          <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800">
            <div className="text-xs text-slate-400">Persistence Issues</div>
            <div className="text-2xl font-bold mt-1 text-sky-400">
              {report?.summary.persistence_issues ?? 0}
            </div>
          </div>
        </section>

        <nav className="flex gap-2 border-b border-slate-800 pb-2">
          {(
            [
              ["findings", "Process Findings", Activity],
              ["persistence", "Persistence Audit", ShieldAlert],
              ["vault", "Quarantine Vault", Lock],
              ["pro", "Pro License & Updates", KeyRound],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              type="button"
              onClick={() => setActiveTab(id)}
              className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg text-sm font-medium transition ${
                activeTab === id
                  ? "bg-slate-800 text-white"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <Icon className="w-4 h-4" />
              {label}
            </button>
          ))}
        </nav>

        {activeTab === "findings" && (
          <section className="rounded-xl bg-slate-900/60 border border-slate-800 overflow-hidden">
            {!report || report.process_findings.length === 0 ? (
              <div className="p-8 text-center text-slate-400 text-sm">
                No suspicious or confirmed cryptomining processes detected.
              </div>
            ) : (
              <table className="w-full text-left text-sm">
                <thead className="bg-slate-900 text-slate-400 text-xs uppercase">
                  <tr>
                    <th className="p-3">PID</th>
                    <th className="p-3">Process</th>
                    <th className="p-3">Score</th>
                    <th className="p-3">Reasons</th>
                    <th className="p-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {report.process_findings.map((pf) => (
                    <tr key={pf.pid} className="hover:bg-slate-900/40">
                      <td className="p-3 font-mono text-xs">{pf.pid}</td>
                      <td className="p-3">
                        <div className="font-medium">{pf.name}</div>
                        <div className="text-xs text-slate-500 truncate max-w-xs">{pf.exe_path}</div>
                      </td>
                      <td className="p-3">
                        <span className={`px-2 py-0.5 rounded-full text-xs font-medium ${severityBadge(pf.severity)}`}>
                          {pf.risk_score} · {pf.severity}
                        </span>
                      </td>
                      <td className="p-3 text-xs text-slate-300">
                        <ul className="list-disc list-inside space-y-0.5">
                          {pf.reasons.map((r, idx) => (
                            <li key={idx}>{r}</li>
                          ))}
                        </ul>
                      </td>
                      <td className="p-3 text-right">
                        {pf.action_taken === "quarantined" ? (
                          <span className="text-xs text-emerald-400 font-medium">Quarantined</span>
                        ) : (
                          <button
                            type="button"
                            onClick={() => handleQuarantine(pf.pid, pf.exe_path)}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-rose-600 hover:bg-rose-500 text-white transition"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                            Quarantine
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        )}

        {activeTab === "persistence" && (
          <section className="rounded-xl bg-slate-900/60 border border-slate-800 overflow-hidden">
            {!report || report.persistence_findings.length === 0 ? (
              <div className="p-8 text-center text-slate-400 text-sm">
                No suspicious persistence mechanisms or vulnerable BYOVD drivers detected.
              </div>
            ) : (
              <table className="w-full text-left text-sm">
                <thead className="bg-slate-900 text-slate-400 text-xs uppercase">
                  <tr>
                    <th className="p-3">Mechanism</th>
                    <th className="p-3">Severity</th>
                    <th className="p-3">Location</th>
                    <th className="p-3">Reason</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {report.persistence_findings.map((p, i) => (
                    <tr key={i}>
                      <td className="p-3 font-mono text-xs">{p.mechanism}</td>
                      <td className="p-3">
                        <span className={`px-2 py-0.5 rounded-full text-xs ${severityBadge(p.severity)}`}>
                          {p.severity}
                        </span>
                      </td>
                      <td className="p-3 text-xs text-slate-300">{p.location}</td>
                      <td className="p-3 text-xs text-slate-400">{p.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        )}

        {activeTab === "vault" && (
          <section className="rounded-xl bg-slate-900/60 border border-slate-800 p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-medium">Quarantined Binaries ({vault.length})</h2>
              <button
                type="button"
                onClick={loadVault}
                className="text-xs text-slate-400 hover:text-slate-200"
              >
                Refresh
              </button>
            </div>
            {vault.length === 0 ? (
              <p className="text-sm text-slate-400">Quarantine vault is empty.</p>
            ) : (
              <div className="space-y-2">
                {vault.map((rec, i) => (
                  <div
                    key={i}
                    className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs space-y-1"
                  >
                    <div className="flex justify-between">
                      <span className="font-medium text-slate-200">
                        {rec.process_name} (PID {rec.pid})
                      </span>
                      <span className="text-slate-500">{rec.quarantined_at}</span>
                    </div>
                    <div className="font-mono text-slate-400">SHA256: {rec.sha256}</div>
                    <div className="text-slate-500">Original: {rec.original_path}</div>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}

        {activeTab === "pro" && (
          <section className="rounded-xl bg-slate-900/60 border border-slate-800 p-5 space-y-4">
            <h2 className="text-sm font-medium">Gumroad Pro License Activation (14-Day Offline Grace)</h2>
            <div className="flex gap-2">
              <input
                type="text"
                value={licenseKey}
                onChange={(e) => setLicenseKey(e.target.value)}
                placeholder="Enter Gumroad License Key..."
                className="flex-1 px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm focus:outline-none focus:border-emerald-500"
              />
              <button
                type="button"
                onClick={handleVerifyLicense}
                className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-sm font-medium text-white"
              >
                Activate
              </button>
            </div>
          </section>
        )}

        {report && report.warnings.length > 0 && (
          <section className="p-3 rounded-xl bg-slate-900/40 border border-slate-800/80 text-xs text-slate-400 space-y-1">
            <div className="font-medium text-slate-300">Scan Warnings</div>
            {report.warnings.map((w, idx) => (
              <div key={idx}>• {w}</div>
            ))}
          </section>
        )}
      </main>
    </div>
  );
}
