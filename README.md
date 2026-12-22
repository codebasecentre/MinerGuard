# MinerGuard

**MinerGuard** is a lightweight, deterministic, cross-platform user-space security agent for detecting, alerting on, and safely neutralizing unauthorized cryptocurrency miners (cryptojackers) on Windows, Linux, and macOS.

Built with a static **`CGO_ENABLED=0` Go 1.22+ core engine** (zero runtime dependencies, zero LLM/AI heuristics, zero telemetry) paired with an optional **Tauri v2 + React + Tailwind CSS Pro Desktop App**.

---

## Key Features

- **Deterministic Core (`CGO_ENABLED=0`):** Event-loop detection engine immune to command-line prompt injection, with sub-3-second on-demand scans and low resource overhead.
- **Process, Config & Fileless Scanner (`internal/scanner`):**
  - Process enumeration with lazy SHA-256 hashing (computed only on flagged processes or `> 50%` CPU).
  - Case-insensitive miner CLI flag matching (`--algo`, `rx/0`, `randomx`, `ethash`, `kawpow`, `--donate-level`, `stratum+tcp://`, etc.).
  - `config.json` inspection (`-c` / `--config=` or automatic `Cwd`/exe directory lookup above 50% CPU, capped at 256 KB).
  - Monero (`XMR`), Bitcoin (`BTC` Base58 & Bech32), and Ethereum (`ETH` with secondary-indicator guard) wallet detection.
  - Cross-platform system-binary masquerading checks and Linux `/memfd:*` / ` (deleted)` fileless execution detection.
- **Network & Mining Pool Detection (`internal/network`):**
  - Outbound `ESTABLISHED` / `SYN_SENT` socket-to-PID mapping.
  - Mining pool port flagging (`3333`, `4444`, `5555`, `7777`, `8888`, `9999`, `14433`, `14444`, `45700`), curated IP/CIDR blocklists, and bounded concurrent forward DNS resolution (`<= 250ms` per query, max 10 workers, disabled in `--offline` mode).
  - Optional Stratum JSON-RPC inspection isolated behind `-tags dpi`.
- **Behavioral & Pure-Go Idle-Evasion Engine (`internal/behavior`):**
  - Normalized multi-core sliding-window CPU sampler (30s window / 2s interval) and optional `nvidia-smi` / `rocm-smi` GPU utilization checks.
  - Pure-Go user-idle timers (`GetLastInputInfo` on Windows, `ioreg -c IOHIDSystem` on macOS, `xprintidle`/`systemd-logind` with `idle_unsupported` fallback on Linux) to detect idle-evasion throttling.
- **Cross-Platform Persistence & BYOVD Auditing (`internal/persistence`):**
  - **Windows:** `HKCU`/`HKLM` `Run` & `RunOnce` keys, Scheduled Tasks, WMI `CommandLineEventConsumer` subscriptions (when elevated), and loaded vulnerable BYOVD drivers (`WinRing0x64.sys`, `WinRing0.sys`, `RTCore64.sys`).
  - **Linux:** User/system crontabs, `systemd` units, `/etc/rc.local`, `/etc/ld.so.preload`, and shell startup hooks (`~/.bashrc`, `~/.profile`, `~/.zshrc`).
  - **macOS:** `LaunchAgents` and `LaunchDaemons` `.plist` entries.
- **Safety-First Remediation & Allowlisting (`internal/remediation`):**
  - **Hardcoded Kill-Safety Denylist:** Refuses to touch MinerGuard's own PID, parent/GUI PID, PID `0`, PID `1`, Windows PID `4` (`System`), and canonical `%SystemRoot%\System32` critical OS binaries (`csrss.exe`, `lsass.exe`, `smss.exe`, `wininit.exe`, `services.exe`).
  - **Cross-Filesystem Quarantine Vault:** Graceful termination, `O_NOFOLLOW`/reparse-point symlink rejection, non-executable `0600` / restrictive user-only ACL vault copy (`~/.minerguard/quarantine/` or `%LOCALAPPDATA%\MinerGuard\quarantine\`), original unlink, and atomic `quarantine_index.json` update.
  - **Allowlisting:** SHA-256 bypass, canonical non-temp paths, and cryptographic code-signing verification (`WinVerifyTrust` on Windows, `codesign --verify --strict` on macOS).
- **Pro Edition Capabilities (`internal/licensing`, `internal/updater`, `internal/alerting`, `gui/`):**
  - Gumroad license verification with machine-bound HMAC-SHA256 14-day offline grace tokens.
  - Ed25519-signed HTTPS blocklist updater with monotonic version/timestamp rollback protection.
  - Native OS notifications and Discord/Slack/Custom JSON webhooks with exponential retry (`5xx` retries up to 3x; fails fast on `4xx`).
  - Tauri v2 + React + Tailwind system-tray UI invoking the Go sidecar strictly via typed argument arrays (zero shell interpolation).

---

## Repository Structure

```text
minerguard/
├── cmd/minerguard/        # CLI entrypoint, flags, table/JSON rendering, exit codes
├── internal/
│   ├── types/             # Section 4.1 JSON schema & shared models
│   ├── scanner/           # Process enumeration, CLI/config/wallet/masquerade/fileless checks
│   ├── network/           # Socket-to-PID mapping, pool ports, IP/CIDR/DNS blocklist, //go:build dpi
│   ├── behavior/          # Sliding-window CPU/GPU monitor & pure-Go OS idle timers
│   ├── persistence/       # OS-tagged auditors (audit_windows.go, audit_linux.go, audit_darwin.go)
│   ├── scoring/           # Weighted risk engine (0–100) & thresholds
│   ├── remediation/       # Kill-safety denylist, safe quarantine vault, allowlist & code-signing
│   ├── licensing/         # Gumroad API client & 14-day machine-bound offline grace token
│   ├── updater/           # Ed25519-signed blocklist updater with rollback protection
│   └── alerting/          # Native OS toast notifications & retryable webhooks
├── configs/
│   ├── blocklist.json     # Bundled mining pool domains, IPs/CIDRs, and ports
│   └── allowlist.example.json
├── gui/                   # Tauri v2 + React + Vite + Tailwind CSS + TypeScript Pro GUI
├── tests/                 # End-to-end acceptance criteria integration tests
└── .github/workflows/     # CI test & cross-compilation workflow
```

---

## Prerequisites

- **Core CLI Engine:** [Go 1.22+](https://go.dev/dl/)
- **Pro Desktop GUI (optional):**
  - [Node.js 20+](https://nodejs.org/) & `npm`
  - [Rust & Cargo](https://rustup.rs/) + Tauri v2 system prerequisites (WebView2 / MSVC or MinGW-w64 on Windows; `libwebkit2gtk-4.1-dev` / `libayatana-appindicator3-dev` on Linux; Xcode CLI tools on macOS)

---

## How to Compile

### 1. Static Go Core CLI (`CGO_ENABLED=0`)

Build for your current host:

```bash
CGO_ENABLED=0 go build -o minerguard ./cmd/minerguard
```

Cross-compile all 4 supported release targets:

```bash
# Windows (amd64)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o build/minerguard-windows-amd64.exe ./cmd/minerguard

# Linux (amd64)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o build/minerguard-linux-amd64 ./cmd/minerguard

# Linux (arm64)
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o build/minerguard-linux-arm64 ./cmd/minerguard

# macOS (Apple Silicon / arm64)
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o build/minerguard-darwin-arm64 ./cmd/minerguard
```

Optional Stratum DPI build (isolated behind the `dpi` build tag):

```bash
go build -tags dpi -o build/minerguard-dpi ./cmd/minerguard
```

### 2. Tauri v2 Pro Desktop GUI (`gui/`)

First copy the compiled Go sidecar binary into `gui/src-tauri/binaries/` using Tauri's target-triple naming:
- Windows (MSVC): `minerguard-x86_64-pc-windows-msvc.exe`
- Windows (MinGW-w64 / GNU): `minerguard-x86_64-pc-windows-gnu.exe`
- Linux x86_64: `minerguard-x86_64-unknown-linux-gnu`
- Linux arm64: `minerguard-aarch64-unknown-linux-gnu`
- macOS Apple Silicon: `minerguard-aarch64-apple-darwin`

Then install frontend dependencies and build or run the Tauri desktop app:

```bash
cd gui
npm install

# Run in desktop dev mode (hot-reloading Vite + Tauri window)
npm run tauri dev

# Build standalone executable with embedded frontend (no dev server needed)
npm run tauri build -- --no-bundle

# Or build full OS installer bundles (.msi/.nsis/.deb/.AppImage/.dmg)
npm run tauri build
```

> **Note (Windows MinGW-w64):** If using the `stable-x86_64-pc-windows-gnu` Rust toolchain instead of Visual Studio MSVC Build Tools, set `RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-gnu` before running `npm run tauri dev` / `npm run tauri build`. Always use `npm run tauri build` (not bare `cargo build --release`) so Tauri embeds `gui/dist/`.

---

## How to Run

### Common CLI Commands

```bash
# Run a one-shot full system scan (human-readable table)
./minerguard --scan

# Strict offline scan (zero outbound DNS/network calls) with Section 4.1 JSON output
./minerguard --scan --json --offline

# Use a custom allowlist and blocklist
./minerguard --scan --allowlist ./configs/allowlist.example.json --blocklist ./configs/blocklist.json

# Continuous watch mode (samples CPU/idle-evasion every 2s, scans every 10s)
./minerguard --watch --interval 10s --notify

# Watch mode with Discord webhook alerts
./minerguard --watch --interval 15s --webhook "https://discord.com/api/webhooks/..." --webhook-format discord

# Terminate and safely quarantine confirmed miners (score >= 60) interactively
./minerguard --scan --quarantine

# Non-interactive quarantine for automation/CI
./minerguard --scan --quarantine --yes --min-score 60 --json
```

### CLI Flags Reference

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--scan` | `true` | Run a single full process, socket, and persistence scan |
| `--watch` | `false` | Run continuous monitoring & behavioral idle-evasion loop |
| `--interval` | `10s` | Polling interval for `--watch` mode |
| `--json` | `false` | Emit clean JSON (`schema_version: "1.1"`) with zero ANSI codes |
| `--offline` | `false` | Strict zero-network mode (disables forward DNS & updates) |
| `--kill` | `false` | Terminate processes scoring `>= --min-score` |
| `--quarantine` | `false` | Terminate and safely isolate binaries into the quarantine vault |
| `--min-score` | `60` | Minimum risk score threshold (`0–100`) for remediation |
| `--target-pid` | `0` | Restrict `--kill`/`--quarantine` to one specific PID |
| `--yes` | `false` | Skip interactive confirmation prompt |
| `--allowlist` | `""` | Path to `allowlist.json` |
| `--blocklist` | `""` | Path to `blocklist.json` |
| `--dpi` | `false` | Enable optional Stratum DPI (requires `-tags dpi` & elevation) |
| `--webhook` | `""` | Webhook URL for `HIGH` findings in `--watch` mode |
| `--webhook-format` | `custom` | Payload format: `custom`, `discord`, or `slack` |
| `--notify` | `false` | Enable native OS desktop notifications in `--watch` mode |

### Risk Scoring & Exit Codes

| Risk Score | Severity | Exit Code |
| :---: | :--- | :---: |
| `0–29` | `CLEAN` | `0` |
| `30–59` | `MEDIUM` (Suspicious) | `1` |
| `60–100` | `HIGH` (Confirmed Miner) | `2` |
| — | Fatal Runtime Error | `3` |

---

## Running Tests

```bash
# 1. Run all Go unit & integration tests with the race detector and coverage
go test -v -race -coverprofile=coverage.out ./internal/... ./cmd/... ./tests/...
go tool cover -func=coverage.out

# 2. Run optional DPI build-tag tests
go test -v -tags dpi ./internal/network/...

# 3. Run React/Vitest UI tests
cd gui && npm test

# 4. Run Tauri Rust sidecar security boundary tests
# (Requires the compiled Go sidecar binary placed in gui/src-tauri/binaries/ first)
cd gui/src-tauri && cargo test --lib
```

---

## License

Community Edition CLI is open-source under the [MIT License](LICENSE).
