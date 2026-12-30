# Trojan-Go-Next (V2 Architecture Guide)

[简体中文](README_cn.md) | [English](README.md) | [V1 Archive (EN)](README.v1.md) | [V1 归档 (ZH)](README_cn.v1.md)

> **V2 Positioning**: This repository hosts the **V1 Go engine** (`trojan-go-next` **`v1.5.1`**), now operating in a **dual-track, dual-repository** architecture alongside the standalone, protocol-compatible **V2 Rust engine** ([`../trojan-rs`](../trojan-rs/README.md), **`v0.1.0`**). Neither repository replaces or forces removal of the other: keep Go for full proxy features, uTLS fingerprints, and Windows deployments; adopt Rust as a drop-in, memory-safe Tier 1 server/cascade core (including `/etc/tg-ops/config.yaml` compatibility).

---

## V1 → V2 Architecture Evolution

```mermaid
flowchart TB
    subgraph Clients["Clients & Field Nodes"]
        C1["Legacy frpbin opsagent (Go v1.1.0 / ws_plain TextFrame)"]
        C2["trojan-go-next Client (Go v1.5.1 / uTLS / REALITY)"]
        C3["trojan-rs Client / Cascade (Rust v0.1.0)"]
    end

    subgraph V1["V1 Track: trojan-go-next (Go v1.5.1, this repo)"]
        V1_TLS["TLS / ShadowTLS v3 / ws & ws_plain (custom RFC6455 framer)"]
        V1_PROTO["Trojan + reverse (5-frame) + smux v1 + frameshape"]
        V1_ECO["SOCKS5 / HTTP / TProxy / Dokodemo / Shadowsocks / Router / gRPC"]
        V1_TLS --> V1_PROTO --> V1_ECO
    end

    subgraph V2["V2 Track: trojan-rs (Rust v0.1.0, ../trojan-rs)"]
        V2_TLS["transport-tls (tokio-rustls + aws-lc-rs / tls-ring + hot-reload + pin)"]
        V2_WS["ws-lite (zero-copy RFC6455, non-UTF-8 TextFrame compat)"]
        V2_PROTO["trojan-proto (64KiB RewindStream + CT SHA-224 + reverse + ZeroizeOnDrop)"]
        V2_SMUX["smux-shaped (smux v1/v2 + ChaCha20Rng frameshape + single-frame coalesce)"]
        V2_TLS --> V2_WS --> V2_PROTO --> V2_SMUX
    end

    C1 -->|"Tier 1 byte-compatible"| V1_TLS
    C1 -->|"Drop-in tg-ops replacement"| V2_TLS
    C2 <-->|"Cross-repo verified"| V2_TLS
    C3 <-->|"Cross-repo verified"| V1_TLS
```

### What Changed in `v1.5.1` (Go V1 Track Hotfix)

Merged to `main` at `4111bb9` (after full Docker E2E & cross-repo interop validation):

1. **`statistic/memory/memory.go` (`AddIP` quota bypass fix)**: Initialized per-IP reference count to `1` instead of `0`. Two concurrent connections from the same IP now keep the slot occupied after the first closes, continue rejecting distinct IPs under quota, and release the slot only when the last connection closes.
2. **`tunnel/trojan/server.go` (56B credential leak fix)**: Added `hashPrefix` (8-byte prefix, matching `tunnel/reverse/server.go`) so connection-close `INFO` logs emit `user=<8B>` instead of the full 56-byte SHA-224 wire credential.
3. **`tunnel/websocket/framer.go` (3 P0 fixes)**:
   - Server-side `WriteBuffers` now prepends a single unmasked `FIN+opBinary (0x82)` RFC 6455 frame header via `encodeBinaryHeader`, handles empty vectors (`0, nil`), avoids mutating caller slices, and returns payload bytes written (excluding the frame header).
   - Converted `readClosed` to `atomic.Bool`, eliminating the cross-lock data race between `Read` (`readMu`) and `Close` (`writeMu`).
   - Rejected fragmented control frames (`!h.fin` for `opPing`/`opPong`/`opClose`) before payload allocation per RFC 6455 §5.5.

---

## Protocol Compatibility Matrix

| Tier | Protocol / Capability | Go `trojan-go-next` (`v1.5.1`) | Rust `trojan-rs` (`v0.1.0`) | Notes |
|---|---|---|---|---|
| **Tier 1 (Verified)** | TLS 1.2/1.3 + same-port fallback | `crypto/tls`, hot-reload, `fallback_addr` | `tokio-rustls` + `aws-lc-rs` (opt. `tls-ring`), hot-reload, `cert_pin_sha256` (disables TLS 1.3 resumption) | Rust preserves HTTP response on client TCP half-close (`relay_half_close`); Go `redirector.go` closes both ways on EOF |
| **Tier 1 (Verified)** | WebSocket (`wss` + `ws_plain`) | Custom RFC 6455 framer; `ws_plain` via `transport-plugin.type: plaintext` | `ws-lite`: reads `opText`/`opBinary` without UTF-8 check (compat with `v1.1.0` `ws_plain`), writes `opBinary`, bounded `pending_ctrl = 32` | Cross-container tested in both directions |
| **Tier 1 (Verified)** | Trojan header / UDP / Mux (`simplesocks`) | `0x01` Connect, `0x03` UDP, `0x04` Reverse, `0x7f` Mux | `0x01` Connect, `0x03` UDP (`8192B` cap), `0x04` Reverse, `0x05` ReverseV2, `0x7f` Mux (`read_simplesocks_header`, no trailing CRLF) | Constant-time SHA-224 auth in Rust; 8B prefix logging in both |
| **Tier 1 (Verified)** | `reverse` 5-frame + ACL + `smux` | `smux v1` + `frameshape` + `keepalive_jitter` | `smux v1` (`0x04`) + `v2` (`0x05`) + `ChaCha20Rng` `frameshape`, single-buffer `[8B hdr \| payload]` writes, optional `same_user_preempt` | Single-frame coalesce in Rust removes the 8B TLS record header fingerprint |
| **Tier 1 (Verified)** | Config compatibility | JSON & YAML (`example/server.yaml`) | Native YAML & JSON (`/etc/tg-ops/config.yaml`, `kebab-case` & `snake_case` aliases) | Rust CLI supports `-c <config>` and `--check-config` |
| **Tier 2 (Go only / Roadmap)** | ShadowTLS v3 server, REALITY outbound, uTLS client fingerprints | Built-in (`full` build tag) | Planned optional features (isolated outside core MVP) | Keep Go when uTLS/ShadowTLS/REALITY is required |
| **Tier 3 (Go only / Out of Scope in Rust)** | SOCKS5 / HTTP / TProxy / Dokodemo, Shadowsocks AEAD, GeoIP/GeoSite router, gRPC API | Built-in (`full` build tag) | Intentionally excluded to keep core minimal | Use Go for full general-purpose proxy nodes |

---

## Verified V1 vs V2 Comparison

Only facts and measurements verified directly on this machine (`linux/arm64` Docker 29.8.2 & `darwin/arm64` host) are listed below:

| Dimension | Go `trojan-go-next` (`v1.5.1`) | Rust `trojan-rs` (`v0.1.0`) |
|---|---|---|
| Safety model | Go runtime + `v1.5.1` P0 fixes (`-race` clean on `memory`/`trojan`/`websocket`/`reverse`) | `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]`, `ZeroizeOnDrop`, `ConstantTimeEq` |
| Static/release binary | **17 MB** (`linux/arm64`, `CGO_ENABLED=0 -tags "full" -trimpath`) | **5.0 MiB** (`darwin/arm64`, `--release`, LTO thin + strip) |
| Docker test image | `trojan-go:v1.5.1-test` (**53.6 MB**, `alpine:3.20` + geo data) | `trojan-rs:v0.1.0-test` (**112 MB**, `debian:bookworm-slim`, non-root UID 10001) |
| HTTP/1.1 fallback half-close | Observed truncated (`redirector.go` closes both ways on EOF) | Preserved (`relay_half_close` via `shutdown()`) |
| Anti-probing / Concurrency | `RewindConn`, 4B hex prefix fast-fail | 64 KiB `RewindStream`, incremental `HeaderScanner` (`DEAD`/`GET` parity), 2.5s sniff window, `handshake_sem` + `fallback_sem` (256) |
| Credential hygiene | `user=<8B>` / `hash=<8B>` in logs (0 full 56B hashes verified in container logs) | `ZeroizeOnDrop` + digest-only cert snapshot + `Zeroizing` key reads (0 full 56B hashes / 0 passwords in debug logs) |
| Cross-repo Docker interop | Verified (Direction A & B, TLS/WSS/`ws_plain` Connect + Reverse + `frameshape`) | Verified (Direction A & B + half-close fallback + log audit) |
| Recommended role | General proxy ecosystem, ShadowTLS/REALITY/uTLS, Windows nodes | Drop-in `tg-ops` Linux server / cascade core |

---

## Quick Start & Verified Commands

### 1. Local Build & Test (`trojan-go-next` V1, this repo)

```bash
# Run race detector on the hotfixed packages
GOFLAGS=-p=2 go test -race -count=1 ./statistic/memory/... ./tunnel/trojan/... ./tunnel/websocket/... ./tunnel/reverse/...

# Full test suite (SHADOWSOCKS_SF_CAPACITY="-1" is required; see Makefile)
make test

# Cross-compile static linux/arm64 binary using vendored dependencies
mkdir -p build
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build \
  -mod=vendor -tags "full" -trimpath \
  -ldflags="-s -w -buildid= -X github.com/p4gefau1t/trojan-go/constant.Version=v1.5.1 -X github.com/p4gefau1t/trojan-go/constant.Commit=$(git rev-parse HEAD)" \
  -o build/trojan-go-next .
```

### 2. Docker Build (`Dockerfile.runtime` / `Dockerfile`)

For offline or private-module builds, copy `geoip.dat`, `geosite.dat`, and `geoip-only-cn-private.dat` alongside `build/trojan-go-next` and package with `Dockerfile.runtime`:

```bash
docker build -f Dockerfile.runtime -t trojan-go:v1.5.1-test build/
docker run --rm --entrypoint /usr/local/bin/trojan-go-next trojan-go:v1.5.1-test -version
```

`ws_plain` server mode in `trojan-go-next` requires `transport-plugin: { enabled: true, type: plaintext }` together with `websocket.enabled: true`. Standard TLS/WSS/`reverse` configuration examples live in [`example/server.yaml`](example/server.yaml) and [`example/server.json`](example/server.json).

### 3. Dual-Track V2 Rust Engine & Cross-Container Interop (`../trojan-rs`)

```bash
cd ../trojan-rs
cargo test --workspace
cargo build --release
docker build -t trojan-rs:v0.1.0-test .

# Requires local trojan-rs:v0.1.0-test and trojan-go:v1.5.1-test images
./scripts/docker-interop-test.sh
```

Verified Docker interop coverage (`./scripts/docker-interop-test.sh`, cleans up all containers and networks via `trap`):
- **Go client → Rust server**: TLS Connect (32 KiB), WSS Connect, `ws_plain` Connect, TLS `reverse` + `frameshape` (64 KiB), `ws_plain` `reverse` (32 KiB), HTTP/1.1 fallback half-close (`GET /` and `DEAD /`), and zero-56B-hash debug-log audit.
- **Rust client → Go server**: TLS `reverse` + `frameshape` (64 KiB) and `ws_plain` `reverse` (32 KiB).

---

## Documentation & Archives

- **V1 Originals (preserved verbatim)**: [`README.v1.md`](README.v1.md) (English), [`README_cn.v1.md`](README_cn.v1.md) (简体中文)
- **Project Engineering Guides**: [`CLAUDE.md`](CLAUDE.md), [`AGENTS.md`](AGENTS.md)
- **V2 Rust Sibling Repo**: [`../trojan-rs/README.md`](../trojan-rs/README.md)
- **Configuration Templates**: [`example/server.yaml`](example/server.yaml), [`example/client.yaml`](example/client.yaml), [`example/server.json`](example/server.json), [`example/client.json`](example/client.json)

## License

Licensed under GNU General Public License v3.0. See [`LICENSE`](LICENSE).
