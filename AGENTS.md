# AGENTS.md

项目全量指引（架构/命令/五种代理模式/CI-CD/Git 与发版/版本历史）单源在 [CLAUDE.md](CLAUDE.md)，**先读它**；本文件只保留 CLAUDE.md 未覆盖的开发守则与 CI 补充，与 CLAUDE.md 同等效力（2026-12-07 去重清退重复节）。

## 开发守则（CLAUDE.md 未覆盖部分）

- Prefer existing package patterns and tunnel abstractions over new architecture; keep changes scoped to the requested behavior.
- Add tests near the changed package when changing behavior or concurrency. For TLS/mux/shadowsocks/networking changes, run the relevant package tests first, then the full suite if feasible.
- Be careful with goroutines and channels in tunnel code; avoid blocking sends in hot paths unless backpressure is intentional and documented.
- Do not update dependencies opportunistically unless the task is dependency maintenance.
- Do not remove or rewrite user changes in a dirty worktree.
- `make test` already sets `SHADOWSOCKS_SF_CAPACITY="-1"`; direct `go test ./...` without that variable can fail in Shadowsocks tests.

## CI 补充（CLAUDE.md 未覆盖部分）

- `.github/workflows/test.yml` runs `go mod tidy` / `go mod verify` / `make test` on Ubuntu/Windows/macOS; `.github/workflows/linter.yml` runs golangci-lint with `.github/linters/.golangci.yml`.
- Dependabot 忽略清单：`github.com/xtaci/smux` major 与 `github.com/txthinking/socks5` 更新被有意忽略（需手动迁移），不要在依赖任务里强行升级。
- When diagnosing CI, do not assume all failures are caused by the current diff — check the failing package and the changed files. Shadowsocks timeouts have occurred independently of TLS/mux-only changes.
- Race reports: existing WebSocket race-test behavior may be pre-existing; isolate race reports to the package under investigation before attributing them to a current change.
- `go.mod` targets Go `1.25.0`; CI pins `actions/setup-go` at Go `1.25`.
