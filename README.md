# Trojan-Go-Next (DEPRECATED — Frozen at `v1.5.1`)

> [!CAUTION]
> **This repository (`corevx/trojan-go-next`) is officially DEPRECATED and frozen at `v1.5.1`** (which includes the final 3 P0 hotfixes: `AddIP` quota bypass, 56B hash log truncation, and WebSocket `WriteBuffers`/race/control-frame fixes). This repository will be archived/sunset with no further feature development.
>
> For all production and new deployments, migrate to the protocol-compatible, memory-safe, higher-performance Rust rewrite:
> - **Repository**: [https://github.com/corevx/trojan-rs](https://github.com/corevx/trojan-rs)
> - **Documentation**: [https://corevx.github.io/trojan-rs/](https://corevx.github.io/trojan-rs/)
>
> **3-Step Migration**:
> 1. Validate your existing YAML/JSON config directly: `/usr/local/bin/trojan-rs -c /etc/tg-ops/config.yaml --check-config`
> 2. Update systemd `ExecStart` flag from `-config` to `--config` (or `-c`)
> 3. Perform an atomic inode swap while keeping a rollback backup (`cp /usr/local/bin/tg-ops /usr/local/bin/tg-ops.bak && cp trojan-rs /usr/local/bin/tg-ops.new && mv /usr/local/bin/tg-ops.new /usr/local/bin/tg-ops`)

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

Measured on `rain` (`Linux 5.15.0-171-generic x86_64`, `Intel(R) Xeon(R) Gold 6148 CPU @ 2.40GHz`, 4 vCPU, `15Gi` RAM / `4.1Gi` available, `ulimit -n 65535`, loopback `127.0.0.1`). Raw unedited reports:
- **Optimized (`b669c4d`)**: `rain:/home/ubuntu/trojan-rs-test/bench-report-20261230-opt.txt` (`trojan-rs 0.1.0`, `x86_64-unknown-linux-musl` static-pie, `aws-lc-rs`, **`7.0M`**, `sha256=a70c53725cbb9e13173d034b440d0d15286435eaf9f522606f71231c0460f9f9`)
- **Baseline (`1b68bcc`)**: `rain:/home/ubuntu/trojan-rs-test/bench-report-20261230.txt` (`trojan-rs 0.1.0`, `6.8M`)
- **Reference Go binary**: `Trojan-Go v1.5.1-hotfix` (`34d1d242ed9a7d1f38e102fa78ddab27d5c96f06`, `CGO_ENABLED=0 amd64`, `19M`, `sha256=c2ea300d85456c5057862b52588d381465a7438b7e52f9a1522e90430b3c4bae`)
- **Methodology**: Same Go load generator (`ClientSessionCache: nil`, every connection performs a full TLS handshake) and identical `127.0.0.1` echo/sink/HTTP fallback upstreams.

### Hot-Path Optimizations (`../trojan-rs` @ `b669c4d`)

1. **TLS/demux single-read & lock-split cert resolver** (`transport-tls`): single-read `accept_tls_or_fallback` (`512B`) and `demux_http_or_trojan` (`64B`); `HotReloadCertResolver` separates `active_key: RwLock<Arc<CertifiedKey>>` from `snapshot: Mutex<FileSnapshot>` + `generation: AtomicU64`.
2. **Lock-free duplex `smux-shaped`**: FIFO `VecDeque<Waker>` (`pop_front()` wakes 1 waiter), native `Stream::into_split() -> (StreamReadHalf, StreamWriteHalf)`, reusable `BytesMut` + `rd_scratch` zero-copy `recv_loop`, `pop_batch(16)` + single-task lock-free duplex `io_loop` (removes `BiLock` contention on `TlsStream`, write path drains even when `rx` is stalled).
3. **Accept & relay path** (`bins/trojan-rs`): `listen(4096)` + dedicated OS accept thread (`current_thread` Tokio `enable_io` runtime dispatching `std::net::TcpStream` via `main_handle.spawn`), `event_interval(31)` / `global_queue_interval(31)`, `64 KiB` relay buffers, lock-free `into_split()`.

### Before (`1b68bcc`) vs After (`b669c4d`) Summary

| Metric | Baseline (`1b68bcc`) | Optimized (`b669c4d`) | Same-run `go` (`opt` run) | Change |
|---|---:|---:|---:|---|
| D1 `rs-cap-1024` C256 `p99` | `1,128.44 ms` | **`392.30 ms`** | `463.52 ms` | **2.88× faster** (faster than Go) |
| D1 `rs-cap-1024` C512 `p99` / `setup_cps` | `1,328.57 ms` / `365.0` | **`527.62 ms` / `958.4`** | `1,036.33 ms` / `478.3` | **2.52× lower p99, 2.63× cps** |
| D1 `rs-cap-1024` C1000 `p99` / total | `3,183.60 ms` / `3,917.0 ms` | **`1,442.52 ms` / `2,079.3 ms`** | `1,338.82 ms` / `2,038.1 ms` | **2.21× lower p99** (CPU `1,700ms` vs Go `2,760ms`) |
| D1 `rs-default-256` C1000 `ok / err` | `521 / 479` (`p99 1,150.76 ms`) | `273 / 727` (`p99 432.12 ms`) | `1000 / 0` (`p99 1,338.82 ms`) | Faster backlog shedding under fixed cap `256` |
| D2 `rs` `reverse v1` `16×2 MiB` | `122.34 MB/s` (`cpu 170ms`) | **`219.97 MB/s`** (`cpu 100ms`) | `112.20 MB/s` (`cpu 160ms`) | **+80%** throughput, **-41%** CPU |
| D2 `rs` `reverse v1` `64×2 MiB` | `108.79 MB/s` (`cpu 730ms`) | **`213.94 MB/s`** (`cpu 430ms`) | `119.21 MB/s` (`cpu 610ms`) | **+97%** throughput, **-41%** CPU |
| D2 `rs` `reverse v2` single `64 MiB` | `135.18 MB/s` | **`198.75 MB/s`** (`hwm 5,680kB`) | `116.29 MB/s` (`v1`) | **+47%** throughput |
| D2 `rs` `reverse v2` `64×2 MiB` | `110.64 MB/s` (`cpu 460ms`) | **`214.57 MB/s`** (`cpu 430ms`) | `119.21 MB/s` (`v1`) | **+94%** throughput |
| D2 `rs` `reverse v2` HoL `p99` | `34.76 ms` | **`7.20 ms`** (`max 7.44ms`) | `25.86 ms` (`v1`) | **4.83× lower p99** |
| D3 `rs-default-256` legit `p99` | `1,063.60 ms` | **`171.12 ms`** | `253.45 ms` | **6.22× lower p99** (`80/80`, `60/60` preserved) |
| D3 `rs-cap-1024` legit `p99` | `160.17 ms` | `285.58 ms` | `253.45 ms` | Slightly higher (still `80/80`, `60/60`, `cpu 450ms`) |
| D4 `rs` 3000-conn storm `cps` / `cpu` | `779.7` / `4,850 ms` | `770.6` / `5,070 ms` | `639.9` / `8,490 ms` | Flat, zero leak (`fds 15→17→15`) |

*Honesty note on host variance & trade-offs*: In the optimized run, `go` single-stream Connect (`475.11 → 346.60 MB/s`), `rs` single-stream Connect (`594.37 → 389.21 MB/s`), and `go` `reverse` (`208.87 → 116.29 MB/s` single, `185.42 → 119.21 MB/s` 64c) were all lower than the earlier baseline run, indicating modest run-to-run host jitter on `rain`; same-run comparisons above are therefore side-by-side. Under the dedicated accept thread + `listen(4096)`, `rs-cap-1024` drains sockets eagerly so peak FDs/RSS at C1000 rose modestly (`1,768 → 1,974` FDs, `40,036 → 45,108 kB` peak RSS, still below Go's `48,540 kB`), and `rs-default-256` rejects excess burst handshakes faster (`273/727` at C1000 vs `521/479`).

### 1. TLS Connect Concurrency Ladder (C64 → C1000, 4 KiB echo, `hold=600ms`) — Optimized Run

`trojan-rs` defaults to `max_handshake_concurrency: 256` (so C512/C1000 intentionally shed excess handshakes to cap memory/CPU). Both default (`256`) and raised (`1024`) settings are reported:

| Target | C | OK / Err | Total (ms) | Setup (conn/s) | p50 / p95 / p99 / max (ms) | Idle / Peak RSS (kB) | VmHWM (kB) | Peak FDs | CPU (ms) |
|---|---:|---:|---:|---:|---|---:|---:|---:|---:|
| `go` | 64 | 64 / 0 | 751.7 | 421.9 | 141.92 / 145.24 / 145.60 / 150.53 | 14,360 / 22,808 | 22,808 | 82 | 190 |
| `go` | 256 | 256 / 0 | 1,112.7 | 499.4 | 287.02 / 441.83 / 463.52 / 466.25 | 14,392 / 25,408 | 25,616 | 173 | 750 |
| `go` | 512 | 512 / 0 | 1,670.4 | 478.3 | 643.81 / 952.53 / 1,036.33 / 1,062.94 | 14,396 / 34,148 | 34,148 | 428 | 1,430 |
| `go` | 1000 | 1000 / 0 | 2,038.1 | 695.4 | 915.44 / 1,295.09 / 1,338.82 / 1,397.17 | 14,900 / 48,540 | 48,552 | 1,045 | 2,760 |
| `rs` (cap 256) | 64 | 64 / 0 | 720.7 | 530.4 | 116.39 / 119.32 / 119.71 / 119.74 | 4,112 / 8,024 | 8,048 | 143 | 150 |
| `rs` (cap 256) | 256 | 256 / 0 | 985.7 | 663.8 | 298.38 / 364.48 / 378.72 / 383.80 | 4,240 / 16,028 | 16,040 | 527 | 470 |
| `rs` (cap 256) | 512 | 366 / 146 | 1,036.8 | 838.0 | 306.25 / 408.17 / 428.64 / 434.57 | 4,244 / 22,084 | 22,088 | 747 | 660 |
| `rs` (cap 256) | 1000 | 273 / 727 | 1,036.3 | 625.7 | 381.85 / 426.66 / 432.12 / 433.23 | 4,244 / 17,028 | 17,060 | 561 | 530 |
| `rs` (cap 1024) | 64 | 64 / 0 | 760.7 | 398.2 | 146.38 / 157.77 / 158.10 / 160.01 | 4,236 / 8,052 | 8,068 | 143 | 140 |
| `rs` (cap 1024) | 256 | 256 / 0 | 999.4 | 641.0 | 326.80 / 373.58 / 392.30 / 394.40 | 4,100 / 15,732 | 15,744 | 527 | 520 |
| `rs` (cap 1024) | 512 | 512 / 0 | 1,134.2 | 958.4 | 421.62 / 497.66 / 527.62 / 530.68 | 4,028 / 25,588 | 25,652 | 1,039 | 920 |
| `rs` (cap 1024) | 1000 | 1000 / 0 | 2,079.3 | 676.0 | 1,113.87 / 1,390.09 / 1,442.52 / 1,470.28 | 4,120 / 45,108 | 45,368 | 1,974 | 1,700 |

### 2. Single-Stream & Multi-Stream Throughput + HoL Isolation — Optimized Run

- **Single-stream TLS Connect (`128 MiB`)**:
  - `go`: `369.3ms`, `346.60 MB/s`, `rss=16,380kB`, `hwm=16,380kB`, `cpu=200ms`
  - `rs`: `328.9ms`, **`389.21 MB/s`**, **`rss=5,316kB`**, `hwm=5,316kB`, `cpu=230ms`
- **TLS `reverse` + `frameshape` (`4096–16384`, `keepalive-jitter: 0.2`)**:

| Stack | Single `64 MiB` | Multi `16×2 MiB` | Multi `64×2 MiB` | HoL (`64` probes during `64 MiB` bulk) |
|---|---|---|---|---|
| `go-cli → go-srv` (`smux v1`) | `116.29 MB/s` (`rss=20,056kB`, `hwm=20,056kB`, `cpu=250ms`) | `112.20 MB/s` (`rss=20,964kB`, `cpu=160ms`) | `119.21 MB/s` (`rss=26,764kB`, `cpu=610ms`) | `64/64`, `p50=14.38ms`, `p95=24.89ms`, `p99=25.86ms`, `max=25.92ms`, `hwm=27,684kB`, `cpu=330ms` |
| `rs-cli → rs-srv` (`smux v1`, `0x04`) | `188.93 MB/s` (`rss=5,328kB`, `hwm=17,108kB`, `cpu=190ms`) | **`219.97 MB/s`** (`rss=5,744kB`, `hwm=17,788kB`, **`cpu=100ms`**) | **`213.94 MB/s`** (`rss=5,484kB`, `hwm=22,720kB`, **`cpu=430ms`**) | `64/64`, `p50=9.17ms`, `p95=13.65ms`, `p99=15.84ms`, `max=20.93ms`, `hwm=22,720kB`, `cpu=220ms` |
| `rs-cli → rs-srv` (`smux v2`, `0x05`) | **`198.75 MB/s`** (`rss=5,432kB`, **`hwm=5,680kB`**, `cpu=250ms`) | `181.24 MB/s` (`rss=5,256kB`, `hwm=10,096kB`, `cpu=130ms`) | **`214.57 MB/s`** (`rss=7,224kB`, `hwm=22,256kB`, **`cpu=430ms`**) | `64/64`, **`p50=3.37ms`, `p95=6.88ms`, `p99=7.20ms`, `max=7.44ms`**, `hwm=22,256kB`, `cpu=240ms` |

### 3. Anti-Probe + Slowloris Resilience (`80 GET` + `60 DEAD` + `60 Slowloris` + `64 legit TLS`) — Optimized Run

| Target | Legit OK | p50 / p99 / max (ms) | `GET` fallback | `DEAD` fallback | RSS / VmHWM (kB) | CPU (ms) |
|---|---:|---|---:|---:|---:|---:|
| `go` | 64/64 | 209.17 / 253.45 / 255.17 | 6/80 | 1/60 | 25,848 / 27,836 | 630 |
| `rs` (cap 256) | 64/64 | **163.51 / 171.12 / 174.28** | **80/80** | **60/60** | **7,480 / 10,624** | **380** |
| `rs` (cap 1024) | 64/64 | 270.37 / 285.58 / 287.51 | **80/80** | **60/60** | 8,344 / 11,236 | 450 |

Go's `redirector.go` truncates most fallback HTTP responses upon client TCP half-close (`6/80` `GET`, `1/60` `DEAD`), whereas `trojan-rs` `relay_half_close` preserves **100%** (`80/80` and `60/60`).

### 4. Short-Connection Storm & Leak Check (`3000` TLS Connects, 8 workers, 1 KiB echo, 5s settle) — Optimized Run

| Target | OK / Err | Elapsed (ms) | Rate (conn/s) | Before / After / 5s RSS (kB) | VmHWM (kB) | Before / After / 5s FDs | CPU (ms) |
|---|---:|---:|---:|---|---:|---|---:|
| `go` | 3000 / 0 | 4,688.2 | 639.9 | 15,040 / 22,596 / 22,596 | 23,968 | 7 / 7 / 7 | 8,490 |
| `rs` | 3000 / 0 | **3,893.3** | **770.6** | **4,096 / 5,464 / 5,372** | **5,792** | 15 / 17 / 15 | **5,070** |

---

## Same-Config Full-Feature Compatibility Matrix (`M1–M5`)

Verified on `rain` (`Linux 5.15.0-171-generic x86_64`, `127.0.0.1:37300–37329`) by launching both `trojan-go v1.5.1-hotfix` (`sha256=c2ea300d85456c5057862b52588d381465a7438b7e52f9a1522e90430b3c4bae`) and `trojan-rs 0.1.0` with **byte-for-byte identical** YAML/JSON configuration files via `../trojan-rs/scripts/full-compat-test.sh`.
- Initial report (`8a09c28`, `sha256=3136f08a740cee638acfbe1aa3894c69ba1c5b2989fd30d03957ac377a3666dd`): `rain:/home/ubuntu/trojan-rs-test/full-compat-report-20261230.txt` (**`PASS=40`, `DIFF=2`, `FAIL=0`**)
- Post-optimization re-verification (`b669c4d`, `sha256=a70c53725cbb9e13173d034b440d0d15286435eaf9f522606f71231c0460f9f9`): `rain:/home/ubuntu/trojan-rs-test/full-compat-report-20261230-opt.txt` (**`PASS=40`, `DIFF=2`, `FAIL=0`**, zero regression)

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
