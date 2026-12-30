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

## Performance & Stress Benchmark (Linux `x86_64`)

Measured on `rain` (`Linux 5.15.0-171-generic x86_64`, `Intel(R) Xeon(R) Gold 6148 CPU @ 2.40GHz`, 4 vCPU, `15Gi` RAM / `4.2Gi` available, `ulimit -n 65535`, loopback `127.0.0.1`). Raw unedited output: `rain:/home/ubuntu/trojan-rs-test/bench-report-20261230.txt`.

- **Binaries**: `trojan-rs 0.1.0` (`x86_64-unknown-linux-musl` static-pie, `aws-lc-rs`, **`6.8M`**) vs `Trojan-Go v1.5.1-hotfix` (`34d1d242ed9a7d1f38e102fa78ddab27d5c96f06`, `CGO_ENABLED=0 amd64`, `19M`).
- **Methodology**: Same Go load generator (`ClientSessionCache: nil`, every connection performs a full TLS handshake) and identical `127.0.0.1` echo/sink/HTTP fallback upstreams.

### 1. TLS Connect Concurrency Ladder (C64 → C1000, 4 KiB echo, `hold=600ms`)

`trojan-rs` defaults to `max_handshake_concurrency: 256` (so C512/C1000 intentionally shed excess handshakes to cap memory/CPU). Both default (`256`) and raised (`1024`) settings are reported:

| Target | C | OK / Err | Total (ms) | Setup (conn/s) | p50 / p95 / p99 / max (ms) | Idle / Peak RSS (kB) | VmHWM (kB) | Peak FDs | CPU (ms) |
|---|---:|---:|---:|---:|---|---:|---:|---:|---:|
| `go` | 64 | 64 / 0 | 707.0 | 598.1 | 81.30 / 104.93 / 105.25 / 105.68 | 15,576 / 22,288 | 23,048 | 66 | 190 |
| `go` | 256 | 256 / 0 | 986.1 | 663.1 | 220.69 / 346.42 / 357.83 / 373.37 | 14,344 / 25,748 | 26,260 | 165 | 720 |
| `go` | 512 | 512 / 0 | 1,355.2 | 678.0 | 567.56 / 696.21 / 735.20 / 741.79 | 14,844 / 37,704 | 38,524 | 623 | 1,480 |
| `go` | 1000 | 1000 / 0 | 2,096.1 | 668.4 | 973.66 / 1,378.35 / 1,412.59 / 1,483.44 | 14,388 / 49,428 | 49,452 | 1,027 | 2,740 |
| `rs` (cap 256) | 64 | 64 / 0 | 754.4 | 414.5 | 149.86 / 152.85 / 153.35 / 153.52 | 3,988 / 8,100 | 8,132 | 138 | 140 |
| `rs` (cap 256) | 256 | 256 / 0 | 1,800.1 | 213.3 | 232.66 / 1,153.43 / 1,155.44 / 1,174.04 | 3,864 / 11,612 | 11,612 | 316 | 490 |
| `rs` (cap 256) | 512 | 393 / 119 | 1,884.1 | 306.0 | 430.88 / 1,201.49 / 1,204.00 / 1,206.43 | 4,052 / 15,832 | 15,884 | 548 | 730 |
| `rs` (cap 256) | 1000 | 521 / 479 | 1,837.9 | 420.9 | 609.83 / 1,149.68 / 1,150.76 / 1,151.40 | 4,132 / 22,896 | 22,952 | 842 | 930 |
| `rs` (cap 1024) | 64 | 64 / 0 | 801.6 | 317.5 | 196.29 / 199.65 / 200.66 / 200.73 | 3,924 / 8,036 | 8,240 | 138 | 160 |
| `rs` (cap 1024) | 256 | 256 / 0 | 1,784.9 | 216.0 | 254.92 / 1,127.96 / 1,128.44 / 1,128.57 | 3,888 / 11,324 | 11,332 | 292 | 480 |
| `rs` (cap 1024) | 512 | 512 / 0 | 2,002.9 | 365.0 | 345.97 / 1,325.12 / 1,328.57 / 1,330.68 | 3,872 / 15,324 | 15,388 | 526 | 890 |
| `rs` (cap 1024) | 1000 | 1000 / 0 | 3,917.0 | 301.5 | 863.59 / 3,180.41 / 3,183.60 / 3,184.41 | 4,120 / 40,036 | 40,100 | 1,768 | 1,760 |

*Trade-off note*: `trojan-rs` uses **3.5×–3.9× less idle RSS**, **2.0×–2.8× less peak RSS** (at C64–C512), and **36% less CPU** at C1000 (`1,760ms` vs `2,740ms`), while Go `crypto/tls` currently completes large burst handshake waves faster (`p99 1.41s` vs `3.18s` at C1000).

### 2. Single-Stream & Multi-Stream Throughput + HoL Isolation

- **Single-stream TLS Connect (`128 MiB`)**:
  - `go`: `269.4ms`, `475.11 MB/s`, `rss=16,308kB`, `hwm=16,308kB`, `cpu=200ms`
  - `rs`: `215.4ms`, **`594.37 MB/s`**, **`rss=5,024kB`**, `hwm=5,120kB`, `cpu=220ms`
- **TLS `reverse` + `frameshape` (`4096–16384`, `keepalive-jitter: 0.2`)**:

| Stack | Single `64 MiB` | Multi `16×2 MiB` | Multi `64×2 MiB` | HoL (`64` probes during `64 MiB` bulk) |
|---|---|---|---|---|
| `go-cli → go-srv` (`smux v1`) | `208.87 MB/s` (`rss=19,768kB`, `hwm=19,768kB`, `cpu=230ms`) | `156.58 MB/s` (`rss=21,484kB`, `cpu=140ms`) | `185.42 MB/s` (`rss=25,104kB`, `cpu=460ms`) | `64/64`, `p50=15.32ms`, `p95=26.05ms`, `p99=30.62ms`, `max=34.41ms`, `hwm=26,444kB` |
| `rs-cli → rs-srv` (`smux v1`, `0x04`) | `189.51 MB/s` (`rss=5,100kB`, `hwm=15,656kB`, `cpu=170ms`) | `122.34 MB/s` (`rss=5,336kB`, `cpu=170ms`) | `108.79 MB/s` (`rss=5,368kB`, `cpu=730ms`) | `64/64`, **`p50=7.20ms`, `p95=13.41ms`, `p99=14.56ms`, `max=14.73ms`**, `hwm=19,156kB` |
| `rs-cli → rs-srv` (`smux v2`, `0x05`) | `135.18 MB/s` (`rss=5,136kB`, **`hwm=5,440kB`**, `cpu=240ms`) | `120.83 MB/s` (`rss=5,560kB`, `cpu=160ms`) | `110.64 MB/s` (`rss=5,980kB`, `cpu=460ms`) | `64/64`, `p50=7.81ms`, `p95=34.58ms`, `p99=34.76ms`, `max=34.96ms`, `hwm=18,596kB` |

*Trade-off note*: Go currently leads raw multi-stream `reverse` throughput (`185.42 MB/s` vs `108.79–110.64 MB/s`), while `trojan-rs` holds **~3.7×–4.7× lower steady RSS**, cuts `smux v2` single-stream `VmHWM` to `5,440kB`, and halves `smux v1` HoL interactive latency (`p99 14.56ms` vs `30.62ms`).

### 3. Anti-Probe + Slowloris Resilience (`80 GET` + `60 DEAD` + `60 Slowloris` + `64 legit TLS`)

| Target | Legit OK | p50 / p99 / max (ms) | `GET` fallback | `DEAD` fallback | RSS / VmHWM (kB) | CPU (ms) |
|---|---:|---|---:|---:|---:|---:|
| `go` | 64/64 | 228.15 / 339.68 / 341.85 | 2/80 | 3/60 | 23,840 / 24,724 | 610 |
| `rs` (cap 256) | 64/64 | 1,061.07 / 1,063.60 / 1,064.34 | **80/80** | **60/60** | 6,928 / 9,168 | **360** |
| `rs` (cap 1024) | 64/64 | **150.08 / 160.17 / 160.22** | **80/80** | **60/60** | **6,176 / 9,268** | 370 |

Go's `redirector.go` truncates most fallback HTTP responses upon client TCP half-close (`2/80` `GET`, `3/60` `DEAD`), whereas `trojan-rs` `relay_half_close` preserves **100%** (`80/80` and `60/60`). With default `max_handshake_concurrency: 256`, the 200 concurrent probes queue legitimate TLS handshakes (`p99=1,063.60ms`); with `1024`, legitimate `p99` drops to **`160.17ms`**.

### 4. Short-Connection Storm & Leak Check (`3000` TLS Connects, 8 workers, 1 KiB echo, 5s settle)

| Target | OK / Err | Elapsed (ms) | Rate (conn/s) | Before / After / 5s RSS (kB) | VmHWM (kB) | Before / After / 5s FDs | CPU (ms) |
|---|---:|---:|---:|---|---:|---|---:|
| `go` | 3000 / 0 | 4,485.8 | 668.8 | 14,840 / 23,012 / 23,012 | 24,092 | 6 / 8 / 6 | 8,270 |
| `rs` | 3000 / 0 | **3,847.5** | **779.7** | **3,980 / 5,460 / 5,392** | **5,780** | 10 / 12 / 10 | **4,850** |

---

## Same-Config Full-Feature Compatibility Matrix (`M1–M5`)

Verified on `rain` (`Linux 5.15.0-171-generic x86_64`, `127.0.0.1:37300–37329`) by launching both `trojan-go v1.5.1-hotfix` (`sha256=c2ea300d85456c5057862b52588d381465a7438b7e52f9a1522e90430b3c4bae`) and `trojan-rs 0.1.0` (`sha256=3136f08a740cee638acfbe1aa3894c69ba1c5b2989fd30d03957ac377a3666dd`) with **byte-for-byte identical** YAML/JSON configuration files via `../trojan-rs/scripts/full-compat-test.sh`. Raw output: `rain:/home/ubuntu/trojan-rs-test/full-compat-report-20261230.txt` (**`PASS=40`, `DIFF=2`, `FAIL=0`**).

### Config Compatibility Alignment (`../trojan-rs/bins/trojan-rs`)

- `transport-plugin: { enabled: true, type: plaintext }` maps directly to `ws_plain` (alongside `websocket.plain: true`)
- `websocket.hostname` aliased to `websocket.host`
- `reverse.users[].allow-ports` accepts bare integer ports and range strings (e.g. `[27061, "27062-27065"]`)
- `mux` section shaping fields (`frame-min`, `frame-max`, `keepalive-jitter`) merged into `shaping` when unset
- `log-level` accepts integers `0..=5` and strings; optional `ip-limit` wired to `IpQuotaTracker` (default `0` unlimited)
- `ssl` accepts `reuse-session`, `fingerprint`, `curves`, `cipher`, `prefer-server-cipher`, `key-log`
- Unsupported Tier 3 sections (`router`, `api`, `mysql`, `shadowsocks`, `shadowtls`, `reality`, etc.) are safely ignored with a `WARN` log

### Result Summary (`M1–M5`)

| Module | Scenario (identical config) | `trojan-go v1.5.1` | `trojan-rs v0.1.0` |
|---|---|---|---|
| **M1** | M1a kebab YAML + `mux` + `websocket.hostname` + `log-level: 1` + Tier 3 | `PASS` | `PASS` (+ `WARN` M1e) |
| **M1** | M1b snake_case JSON (`users` list) | `PASS` | `PASS` |
| **M1** | M1b-ext JSON `users` map + mixed integer/range `allow_ports` | — (`[]string` only) | `PASS` |
| **M2** | M2a TCP Connect IPv4 `127.0.0.1` | `PASS` | `PASS` |
| **M2** | M2b TCP Connect IPv6 `[::1]` | `PASS` | `PASS` |
| **M2** | M2c TCP Connect domain `localhost` | `PASS` | `PASS` |
| **M2** | M2d UDP Associate (`Cmd=0x03`, 16B + 1400B MTU × 5) | `PASS` | `PASS` |
| **M2** | M2e Mux (`0x7f` `MUX_CONN` + no-CRLF `simplesocks`, 8 streams) | `PASS` | `PASS` |
| **M3** | M3a same-port TLS + WSS + HTTPS fallback 3-way concurrent | `PASS` | `PASS` |
| **M3** | M3b `ws_plain` (`transport-plugin: plaintext`) Connect + Reverse | `PASS` | `PASS` |
| **M3** | M3c wrong WS path fallback | `PASS` | `PASS` |
| **M3** | M3d legacy `v1.1.0` non-UTF-8 `TextFrame(0x1)` raw binary echo | `PASS` | `PASS` |
| **M4** | M4a–c `Bind`/`Ping`-`Pong`/`Unbind`/Rebind/ACL (`<1024`, unauth, `CodeLimit`, `CodeInUse`) | `PASS` | `PASS` |
| **M4** | M4d client `SIGKILL` reclaims port & allows immediate rebind | `PASS` | `PASS` |
| **M4** | M4f `smux v2` (`0x05`) + cross-user guard + `same_user_preempt` | — (Rust ext) | `PASS` |
| **M5** | M5a anti-probe (`GET /`, `DEAD /`, 4 KiB header, wrong password, TCP half-close) | `DIFF` (`HALF_CLOSE_OK=false`, `BAD_PW_FB=false`) | `PASS` (5/5 `true`) |
| **M5** | M5b `plain_http_response` static file (`remote_port=0`, `fallback_port=0`) | `DIFF` (did not bind) | `PASS` |
| **M5** | M5c no-SAN self-signed + IP SNI + `cert_pin_sha256` match | — (Rust check) | `PASS` |
| **M5** | M5d ACME cert hot-reload zero-drop on live `reverse` tunnel | — (Rust check) | `PASS` |
| **M5** | M5e `ip-limit=1` (2 conns same IP, close 1 blocks 2nd IP, close 2 admits) | — (Rust check) | `PASS` |
| **M5** | M5f log audit across all runs incl. `log-level: 0` (0 full 56B hash / 0 pw) | — (verified in Docker) | `PASS` |
| **M5** | M5g `SIGTERM` graceful shutdown releases listener + reverse ports | — (Rust check) | `PASS` |

Note on `M5` `DIFF` items: `trojan-go v1.5.1` reflects its known `redirector.go` EOF→Close truncation under client TCP half-close (`HALF_CLOSE_OK=false`, `BAD_PW_FB=false`; `GET_NO_FIN_OK=true`, `DEAD_OK=true`, `BIG4K_OK=true`) and its `tls/server.go` behavior when both `remote_port` and `fallback_port` are `0`. All 40 runnable cases passed with `0` failures.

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
