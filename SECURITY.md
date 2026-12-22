# Security Policy

## Reporting a Vulnerability

If you discover a security issue in MinerGuard (such as a kill-safety denylist bypass, symlink/TOCTOU vulnerability in the quarantine vault, Ed25519 signature verification flaw, or Tauri sidecar argument-injection vector), please **do not** open a public issue with exploit details.

Instead, report it privately to the repository maintainers with:
- Affected component and version/commit
- Minimal reproduction steps or proof-of-concept
- Expected vs. actual security boundary behavior

## Security Design Guarantees

- Core engine runs deterministically in user space (`CGO_ENABLED=0`) with zero telemetry.
- `--scan --offline` produces zero outbound network requests.
- Quarantine operations enforce `O_NOFOLLOW` (Unix) / reparse-point checks (Windows), non-executable vault permissions, and atomic index updates.
- Tauri v2 desktop commands invoke the Go sidecar strictly via explicit typed argument arrays without shell interpolation.
