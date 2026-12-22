# Contributing to MinerGuard

Contributions to detection signatures, OS persistence auditors, and tests are welcome.

## Guidelines

1. **Maintain Pure-Go `CGO_ENABLED=0` Compliance:** All default packages must cross-compile cleanly with `CGO_ENABLED=0` for `windows/amd64`, `linux/amd64`, `linux/arm64`, and `darwin/arm64`. Any CGO-dependent capability must be isolated behind a non-default build tag.
2. **Preserve Deterministic Behavior & Privacy:** Never introduce telemetry, outbound network calls in `--offline` mode, or non-deterministic AI/LLM dependencies into the core engine.
3. **Never weaken the Kill-Safety Denylist:** Own PID, parent PID, PID `0`/`1`/`4`, and canonical Windows System32 critical processes must always remain protected.
4. **Tests Required:** Run the full test suite before opening a PR:
   ```bash
   go test -v -race ./internal/... ./cmd/... ./tests/...
   go test -v -tags dpi ./internal/network/...
   (cd gui && npm test && npm run build)
   (cd gui/src-tauri && cargo test --lib)
   ```
