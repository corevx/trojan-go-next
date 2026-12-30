# Trojan-Go-Next（已弃用 DEPRECATED — 最终停留在 `v1.5.1`）

> [!CAUTION]
> **本仓库（`corevx/trojan-go-next`）已正式弃用（DEPRECATED），版本号最终停留在 `v1.5.1`**（包含 3 处 P0 安全热修：`AddIP` 配额绕过、56B hash 日志截断、WebSocket `WriteBuffers`/跨锁竞态/分片控制帧拦截），后续将归档关停，不再开发新特性。
>
> 所有生产环境与新部署请全面迁移至协议完全兼容、内存安全且性能更高的 Rust 重写版：
> - **代码仓库**：[https://github.com/corevx/trojan-rs](https://github.com/corevx/trojan-rs)
> - **文档站点**：[https://corevx.github.io/trojan-rs/](https://corevx.github.io/trojan-rs/)
>
> **3 步平滑迁移指引**：
> 1. 直接校验现有 YAML/JSON 配置：`/usr/local/bin/trojan-rs -c /etc/tg-ops/config.yaml --check-config`
> 2. 将 systemd `ExecStart` 中的配置参数由 `-config` 改为 `--config`（或 `-c`）
> 3. 保留 `.bak` 回滚备份并原子替换 inode（`cp /usr/local/bin/tg-ops /usr/local/bin/tg-ops.bak && cp trojan-rs /usr/local/bin/tg-ops.new && mv /usr/local/bin/tg-ops.new /usr/local/bin/tg-ops`）

[简体中文](README_cn.md) | [English](README.md) | [V1 归档 (ZH)](README_cn.v1.md) | [V1 Archive (EN)](README.v1.md)

> **V2 定位**：本仓库承载 **V1 Go 引擎**（`trojan-go-next` **`v1.5.1`**），与独立同协议的 **V2 Rust 引擎**（[`../trojan-rs`](../trojan-rs/README.md)，**`v0.1.0`**）构成**双轨双仓**架构。两仓互补共存、不强行剥离：需要完整代理生态、uTLS 指纹、ShadowTLS v3 / REALITY 或 Windows 节点时继续使用 Go 版；需要内存安全、极简体积、零 GC 尾延迟抖动的 Tier 1 服务端/级联内核（原生兼容 `/etc/tg-ops/config.yaml`）时直接切换到 Rust 版。

---

## V1 → V2 架构演进全景

```mermaid
flowchart TB
    subgraph Clients["客户端与现网节点"]
        C1["现网 frpbin opsagent (Go v1.1.0 / ws_plain TextFrame)"]
        C2["trojan-go-next 客户端 (Go v1.5.1 / uTLS / REALITY)"]
        C3["trojan-rs 客户端 / 级联节点 (Rust v0.1.0)"]
    end

    subgraph V1["V1 轨：trojan-go-next (Go v1.5.1，本仓)"]
        V1_TLS["TLS / ShadowTLS v3 / ws 与 ws_plain (自研 RFC6455 帧器)"]
        V1_PROTO["Trojan + reverse (5 帧) + smux v1 + frameshape"]
        V1_ECO["SOCKS5 / HTTP / TProxy / Dokodemo / Shadowsocks / 路由 / gRPC"]
        V1_TLS --> V1_PROTO --> V1_ECO
    end

    subgraph V2["V2 轨：trojan-rs (Rust v0.1.0，../trojan-rs)"]
        V2_TLS["transport-tls (tokio-rustls + aws-lc-rs / tls-ring + 热重载 + pin)"]
        V2_WS["ws-lite (零拷贝 RFC6455，兼容非 UTF-8 TextFrame)"]
        V2_PROTO["trojan-proto (64KiB RewindStream + 恒定时间 SHA-224 + reverse + ZeroizeOnDrop)"]
        V2_SMUX["smux-shaped (smux v1/v2 + ChaCha20Rng frameshape + 单帧合并写出)"]
        V2_TLS --> V2_WS --> V2_PROTO --> V2_SMUX
    end

    C1 -->|"Tier 1 逐字节兼容"| V1_TLS
    C1 -->|"零改动替身 tg-ops"| V2_TLS
    C2 <-->|"跨仓互通实测通过"| V2_TLS
    C3 <-->|"跨仓互通实测通过"| V1_TLS
```

### `v1.5.1`（Go V1 轨热修）核心修复

已合入 `main`（`4111bb9`），并通过本地 Docker 容器实测与跨仓双向互通验证：

1. **`statistic/memory/memory.go`（`AddIP` 配额绕过修复）**：首次登记 IP 引用计数改为初始化为 `1`（原为 `0`），确保同 IP 连入 2 条连接、断开第 1 条后仍占用名额并拒绝新 IP，直至最后一条连接关闭才释放。
2. **`tunnel/trojan/server.go`（56B 凭证日志泄漏修复）**：新增 `hashPrefix`（8B 截断，对齐 `tunnel/reverse/server.go`），断连 `INFO` 日志仅输出 `user=<8B>`，严禁写入完整 56B SHA-224 凭证。
3. **`tunnel/websocket/framer.go`（3 处 P0 修复）**：
   - 服务端 `WriteBuffers` 提取 `encodeBinaryHeader` 补齐单个无掩码 `FIN+opBinary (0x82)` RFC 6455 帧头，处理空向量（返回 `0, nil`）、不修改调用方切片，并按 payload 字节数记账返回值（扣除帧头长度）。
   - `readClosed` 改为 `atomic.Bool`，消除 `Read`（`readMu`）与 `Close`（`writeMu`）之间的跨锁 data race。
   - 控制帧分支（`opPing`/`opPong`/`opClose`）在分配前校验 `!h.fin`（RFC 6455 §5.5 禁止分片控制帧）。

---

## 协议兼容矩阵

| 层级 | 协议 / 能力 | Go `trojan-go-next` (`v1.5.1`) | Rust `trojan-rs` (`v0.1.0`) | 说明 |
|---|---|---|---|---|
| **Tier 1（已实测）** | TLS 1.2/1.3 + 同口回落 | `crypto/tls`、证书热重载、`fallback_addr` | `tokio-rustls` + `aws-lc-rs`（可选 `tls-ring`）、热重载、`cert_pin_sha256`（禁用 TLS 1.3 resumption） | Rust `relay_half_close` 完整保留客户端 TCP 半关闭后的 HTTP 响应；Go `redirector.go` 在 EOF 时双向关闭 |
| **Tier 1（已实测）** | WebSocket（`wss` + `ws_plain`） | 自研 RFC 6455 帧器；`ws_plain` 通过 `transport-plugin.type: plaintext` 开启 | `ws-lite`：读侧双收 `opText`/`opBinary` 且不校 UTF-8（兼容 `v1.1.0` `ws_plain`），写侧统一 `opBinary`，`pending_ctrl` 硬上限 `32` | 双向跨容器实测通过 |
| **Tier 1（已实测）** | Trojan 协议头 / UDP / Mux（`simplesocks`） | `0x01` Connect、`0x03` UDP、`0x04` Reverse、`0x7f` Mux | `0x01` Connect、`0x03` UDP（上限 `8192B`）、`0x04` Reverse、`0x05` ReverseV2、`0x7f` Mux（`read_simplesocks_header`，无尾部 CRLF） | Rust 全程恒定时间 SHA-224 鉴权；双轨日志均仅输出 8B 前缀 |
| **Tier 1（已实测）** | `reverse` 5 帧 + ACL + `smux` | `smux v1` + `frameshape` + `keepalive_jitter` | `smux v1`（`0x04`）+ `v2`（`0x05`）+ `ChaCha20Rng` `frameshape`，单缓冲 `[8B hdr \| payload]` 合并写出，可选 `same_user_preempt` | Rust 单帧合并写出消除 8B TLS record 帧头指纹 |
| **Tier 1（已实测）** | 配置兼容 | JSON & YAML（`example/server.yaml`） | 原生 YAML & JSON（兼容 `/etc/tg-ops/config.yaml`，支持 `kebab-case` 与 `snake_case` 别名） | Rust CLI 支持 `-c <config>` 与 `--check-config` |
| **Tier 2（Go 独有 / 规划）** | ShadowTLS v3 服务端、REALITY 出站、uTLS 客户端指纹 | 已内置（`full` build tag） | 规划为独立可选 feature，不污染核心 MVP | 需 uTLS/ShadowTLS/REALITY 时用 Go |
| **Tier 3（Go 独有 / Rust 裁剪）** | SOCKS5 / HTTP / TProxy / Dokodemo、Shadowsocks AEAD、GeoIP/GeoSite 路由、gRPC API | 已内置（`full` build tag） | 有意不纳入内核以保持精简攻击面 | 通用多协议代理场景用 Go |

---

## V1 vs V2 实测对比

以下仅列出本机（`linux/arm64` Docker 29.8.2 与 `darwin/arm64` 宿主）实测数据，不含未经验证的估算指标：

| 维度 | Go `trojan-go-next` (`v1.5.1`) | Rust `trojan-rs` (`v0.1.0`) |
|---|---|---|
| 安全基线 | Go runtime + `v1.5.1` P0 热修（`memory`/`trojan`/`websocket`/`reverse` 4 包 `-race` 全绿） | `#![forbid(unsafe_code)]`、`#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]`、`ZeroizeOnDrop`、`ConstantTimeEq` |
| 产物大小 | **17 MB**（`linux/arm64` 静态二进制，`CGO_ENABLED=0 -tags "full" -trimpath`） | **5.0 MiB**（`darwin/arm64` `--release`，`lto = "thin"` + `strip`） |
| Docker 测试镜像 | `trojan-go:v1.5.1-test`（**53.6 MB**，`alpine:3.20` 含 `geo*.dat`） | `trojan-rs:v0.1.0-test`（**112 MB**，`debian:bookworm-slim`，非 root UID 10001） |
| HTTP/1.1 回落半关闭 | 实测截断（`redirector.go` 已知 EOF→Close 行为） | 完整保真（`relay_half_close` 调 `shutdown()`） |
| 抗探测与并发闸 | `RewindConn`、4B hex 前缀快速回落 | 64 KiB `RewindStream`、增量 `HeaderScanner`（消除 `DEAD`/`GET` 时序差）、2.5s 短嗅探窗、`handshake_sem` + 独立 `fallback_sem`（256） |
| 凭证与密钥驻留 | 日志仅输出 `user=<8B>` / `hash=<8B>`（容器日志 0 条完整 56B hash） | `ZeroizeOnDrop` + 证书快照仅存摘要 + `Zeroizing` 读私钥（debug 日志 0 条完整 56B hash / 0 明文密码） |
| 跨仓容器互通 | 已通过（方向 A/B，TLS/WSS/`ws_plain` Connect + Reverse + `frameshape`） | 已通过（方向 A/B + 半关闭回落 + 日志审计） |
| 推荐职责分工 | 通用代理生态、ShadowTLS/REALITY/uTLS、Windows 节点 | `tg-ops` 零改动 Linux 服务端替身 / 级联核心 |

---

## 性能与极限压测对比（Linux `x86_64`）

实测环境：`rain`（`Linux 5.15.0-171-generic x86_64`，`Intel(R) Xeon(R) Gold 6148 CPU @ 2.40GHz`，4 vCPU，`15Gi` 内存 / `4.1Gi` 可用，`ulimit -n 65535`，`127.0.0.1` 回环）。原始未编辑报告：
- **优化后（`b669c4d`）**：`rain:/home/ubuntu/trojan-rs-test/bench-report-20261230-opt.txt`（`trojan-rs 0.1.0`，`x86_64-unknown-linux-musl` static-pie，`aws-lc-rs`，**`7.0M`**，`sha256=a70c53725cbb9e13173d034b440d0d15286435eaf9f522606f71231c0460f9f9`）
- **优化前基线（`1b68bcc`）**：`rain:/home/ubuntu/trojan-rs-test/bench-report-20261230.txt`（`trojan-rs 0.1.0`，`6.8M`）
- **对照 Go 产物**：`Trojan-Go v1.5.1-hotfix`（`34d1d242ed9a7d1f38e102fa78ddab27d5c96f06`，`CGO_ENABLED=0 amd64`，`19M`，`sha256=c2ea300d85456c5057862b52588d381465a7438b7e52f9a1522e90430b3c4bae`）
- **测试口径**：同一套 Go 压测器（`ClientSessionCache: nil`，每次连接均执行完整 TLS 握手），同一本机 `127.0.0.1` echo / sink / HTTP 回落上游。

### 热路径优化项（`../trojan-rs` @ `b669c4d`）

1. **TLS/demux 单次读与证书解析器锁分离**（`transport-tls`）：`accept_tls_or_fallback`（`512B`）与 `demux_http_or_trojan`（`64B`）改为单次读；`HotReloadCertResolver` 将热路径 `active_key: RwLock<Arc<CertifiedKey>>` 与冷路径 `snapshot: Mutex<FileSnapshot>` + `generation: AtomicU64` 解耦。
2. **无锁双工 `smux-shaped`**：FIFO `VecDeque<Waker>`（每次 `pop_front()` 仅唤醒 1 个 waiter）、原生 `Stream::into_split() -> (StreamReadHalf, StreamWriteHalf)`、复用 `BytesMut` + `rd_scratch` 零拷贝 `recv_loop`、`pop_batch(16)` + 单任务无锁双工 `io_loop`（消除 `TlsStream` 的 `BiLock` 锁竞争，`rx` 满背压时写路径不阻塞）。
3. **Accept 与转发路径**（`bins/trojan-rs`）：`listen(4096)` + 独立 OS accept 线程（`current_thread` Tokio `enable_io` runtime 经 `main_handle.spawn` 派发 `std::net::TcpStream`）、`event_interval(31)` / `global_queue_interval(31)`、`64 KiB` 转发缓冲与全路径无锁 `into_split()`。

### 优化前（`1b68bcc`）vs 优化后（`b669c4d`）对比汇总

| 指标 | 优化前（`1b68bcc`） | 优化后（`b669c4d`） | 同轮 `go`（`opt` 轮） | 变化 |
|---|---:|---:|---:|---|
| D1 `rs-cap-1024` C256 `p99` | `1,128.44 ms` | **`392.30 ms`** | `463.52 ms` | **快 2.88×**（快于 Go） |
| D1 `rs-cap-1024` C512 `p99` / `setup_cps` | `1,328.57 ms` / `365.0` | **`527.62 ms` / `958.4`** | `1,036.33 ms` / `478.3` | **p99 降 2.52×，建链速率 2.63×** |
| D1 `rs-cap-1024` C1000 `p99` / total | `3,183.60 ms` / `3,917.0 ms` | **`1,442.52 ms` / `2,079.3 ms`** | `1,338.82 ms` / `2,038.1 ms` | **p99 降 2.21×**（CPU `1,700ms` vs Go `2,760ms`） |
| D1 `rs-default-256` C1000 `ok / err` | `521 / 479`（`p99 1,150.76 ms`） | `273 / 727`（`p99 432.12 ms`） | `1000 / 0`（`p99 1,338.82 ms`） | 固定上限 `256` 下更快丢弃超额积压 |
| D2 `rs` `reverse v1` `16×2 MiB` | `122.34 MB/s`（`cpu 170ms`） | **`219.97 MB/s`**（`cpu 100ms`） | `112.20 MB/s`（`cpu 160ms`） | **吞吐 +80%**，**CPU -41%** |
| D2 `rs` `reverse v1` `64×2 MiB` | `108.79 MB/s`（`cpu 730ms`） | **`213.94 MB/s`**（`cpu 430ms`） | `119.21 MB/s`（`cpu 610ms`） | **吞吐 +97%**，**CPU -41%** |
| D2 `rs` `reverse v2` 单流 `64 MiB` | `135.18 MB/s` | **`198.75 MB/s`**（`hwm 5,680kB`） | `116.29 MB/s`（`v1`） | **吞吐 +47%** |
| D2 `rs` `reverse v2` `64×2 MiB` | `110.64 MB/s`（`cpu 460ms`） | **`214.57 MB/s`**（`cpu 430ms`） | `119.21 MB/s`（`v1`） | **吞吐 +94%** |
| D2 `rs` `reverse v2` HoL `p99` | `34.76 ms` | **`7.20 ms`**（`max 7.44ms`） | `25.86 ms`（`v1`） | **p99 降 4.83×** |
| D3 `rs-default-256` 合法 `p99` | `1,063.60 ms` | **`171.12 ms`** | `253.45 ms` | **p99 降 6.22×**（`80/80`、`60/60` 全保） |
| D3 `rs-cap-1024` 合法 `p99` | `160.17 ms` | `285.58 ms` | `253.45 ms` | 略升（仍保持 `80/80`、`60/60`、`cpu 450ms`） |
| D4 `rs` 3000 短连浪涌 `cps` / `cpu` | `779.7` / `4,850 ms` | `770.6` / `5,070 ms` | `639.9` / `8,490 ms` | 持平，零泄漏（`fds 15→17→15`） |

*宿主波动与权衡说明*：优化轮中 `go` 单流 Connect（`475.11 → 346.60 MB/s`）、`rs` 单流 Connect（`594.37 → 389.21 MB/s`）与 `go` `reverse`（单流 `208.87 → 116.29 MB/s`、64 并发 `185.42 → 119.21 MB/s`）均较基线轮偏低，表明 `rain` 存在一定跨轮次宿主抖动，因此上表并列展示**同轮 `go` 实测值**。独立 accept 线程 + `listen(4096)` 更快排空队列，使 `rs-cap-1024` C1000 峰值 FD/RSS 略有上升（`1,768 → 1,974` FD、`40,036 → 45,108 kB`，仍低于 Go 的 `48,540 kB`），同时 `rs-default-256` 更快拒绝超额突发握手（C1000 为 `273/727`，此前为 `521/479`）。

### 1. TLS Connect 并发阶梯（C64 → C1000，4 KiB 回显，`hold=600ms`）— 优化轮

`trojan-rs` 默认 `max_handshake_concurrency: 256`（因此 C512/C1000 会主动丢弃超额握手以限制内存与 CPU 峰值）。下表同时列出默认（`256`）与放宽至 `1024` 两种实测结果：

| 目标 | C | OK / Err | 总耗时 (ms) | 建链速率 (conn/s) | p50 / p95 / p99 / max (ms) | 空闲 / 峰值 RSS (kB) | VmHWM (kB) | 峰值 FD | CPU (ms) |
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

### 2. 单流与多流吞吐 + 队头阻塞（HoL）隔离 — 优化轮

- **单流 TLS Connect（`128 MiB`）**：
  - `go`：`369.3ms`，`346.60 MB/s`，`rss=16,380kB`，`hwm=16,380kB`，`cpu=200ms`
  - `rs`：`328.9ms`，**`389.21 MB/s`**，**`rss=5,316kB`**，`hwm=5,316kB`，`cpu=230ms`
- **TLS `reverse` + `frameshape`（`4096–16384`，`keepalive-jitter: 0.2`）**：

| 协议栈 | 单流 `64 MiB` | 多流 `16×2 MiB` | 多流 `64×2 MiB` | HoL（`64 MiB` 大流期间并发 `64` 交互小包） |
|---|---|---|---|---|
| `go-cli → go-srv`（`smux v1`） | `116.29 MB/s`（`rss=20,056kB`，`hwm=20,056kB`，`cpu=250ms`） | `112.20 MB/s`（`rss=20,964kB`，`cpu=160ms`） | `119.21 MB/s`（`rss=26,764kB`，`cpu=610ms`） | `64/64`，`p50=14.38ms`，`p95=24.89ms`，`p99=25.86ms`，`max=25.92ms`，`hwm=27,684kB`，`cpu=330ms` |
| `rs-cli → rs-srv`（`smux v1`，`0x04`） | `188.93 MB/s`（`rss=5,328kB`，`hwm=17,108kB`，`cpu=190ms`） | **`219.97 MB/s`**（`rss=5,744kB`，`hwm=17,788kB`，**`cpu=100ms`**） | **`213.94 MB/s`**（`rss=5,484kB`，`hwm=22,720kB`，**`cpu=430ms`**） | `64/64`，`p50=9.17ms`，`p95=13.65ms`，`p99=15.84ms`，`max=20.93ms`，`hwm=22,720kB`，`cpu=220ms` |
| `rs-cli → rs-srv`（`smux v2`，`0x05`） | **`198.75 MB/s`**（`rss=5,432kB`，**`hwm=5,680kB`**，`cpu=250ms`） | `181.24 MB/s`（`rss=5,256kB`，`hwm=10,096kB`，`cpu=130ms`） | **`214.57 MB/s`**（`rss=7,224kB`，`hwm=22,256kB`，**`cpu=430ms`**） | `64/64`，**`p50=3.37ms`，`p95=6.88ms`，`p99=7.20ms`，`max=7.44ms`**，`hwm=22,256kB`，`cpu=240ms` |

### 3. 抗探测回落 + Slowloris 并发冲击（`80 GET` + `60 DEAD` + `60 Slowloris` + `64 合法 TLS`）— 优化轮

| 目标 | 合法成功 | p50 / p99 / max (ms) | `GET` 回落 | `DEAD` 回落 | RSS / VmHWM (kB) | CPU (ms) |
|---|---:|---|---:|---:|---:|---:|
| `go` | 64/64 | 209.17 / 253.45 / 255.17 | 6/80 | 1/60 | 25,848 / 27,836 | 630 |
| `rs` (cap 256) | 64/64 | **163.51 / 171.12 / 174.28** | **80/80** | **60/60** | **7,480 / 10,624** | **380** |
| `rs` (cap 1024) | 64/64 | 270.37 / 285.58 / 287.51 | **80/80** | **60/60** | 8,344 / 11,236 | 450 |

Go 的 `redirector.go` 在客户端 TCP 半关闭时会截断绝大多数回落 HTTP 响应（`6/80` `GET`、`1/60` `DEAD`），而 `trojan-rs` 的 `relay_half_close` 完整保留 **100%**（`80/80`、`60/60`）。

### 4. 高频短连接浪涌与泄漏核验（`3000` 次 TLS Connect，8 workers，1 KiB 回显，静置 5s）— 优化轮

| 目标 | OK / Err | 总耗时 (ms) | 速率 (conn/s) | 前 / 后 / 静置 5s RSS (kB) | VmHWM (kB) | 前 / 后 / 静置 5s FD | CPU (ms) |
|---|---:|---:|---:|---|---:|---|---:|
| `go` | 3000 / 0 | 4,688.2 | 639.9 | 15,040 / 22,596 / 22,596 | 23,968 | 7 / 7 / 7 | 8,490 |
| `rs` | 3000 / 0 | **3,893.3** | **770.6** | **4,096 / 5,464 / 5,372** | **5,792** | 15 / 17 / 15 | **5,070** |

---

## 同配置全功能兼容测试矩阵（`M1–M5`）

在 `rain`（`Linux 5.15.0-171-generic x86_64`，`127.0.0.1:37300–37329`）上通过 `../trojan-rs/scripts/full-compat-test.sh` 使用**逐字节完全相同的** YAML / JSON 配置文件分别启动 `trojan-go v1.5.1-hotfix`（`sha256=c2ea300d85456c5057862b52588d381465a7438b7e52f9a1522e90430b3c4bae`）与 `trojan-rs 0.1.0` 实测。
- 首次报告（`8a09c28`，`sha256=3136f08a740cee638acfbe1aa3894c69ba1c5b2989fd30d03957ac377a3666dd`）：`rain:/home/ubuntu/trojan-rs-test/full-compat-report-20261230.txt`（**`PASS=40`，`DIFF=2`，`FAIL=0`**）
- 优化后回归验证（`b669c4d`，`sha256=a70c53725cbb9e13173d034b440d0d15286435eaf9f522606f71231c0460f9f9`）：`rain:/home/ubuntu/trojan-rs-test/full-compat-report-20261230-opt.txt`（**`PASS=40`，`DIFF=2`，`FAIL=0`**，零回归）

### 配置兼容补齐项（`../trojan-rs/bins/trojan-rs`）

- `transport-plugin: { enabled: true, type: plaintext }` 自动映射为 `ws_plain`（保留 `websocket.plain: true` 兼容）
- `websocket.hostname` 与 `websocket.host` 互为别名
- `reverse.users[].allow-ports` 同时支持裸整数端口与区间字符串（如 `[27061, "27062-27065"]`）
- 顶层 `mux` 节的 `frame-min` / `frame-max` / `keepalive-jitter` 自动并入 `shaping`
- `log-level` 同时支持整数 `0..=5` 与字符串；可选 `ip-limit` 接线至 `IpQuotaTracker`（默认 `0` 不限）
- `ssl` 兼容 `reuse-session`、`fingerprint`、`curves`、`cipher`、`prefer-server-cipher`、`key-log`
- 不支持的 Tier 3 节（`router`、`api`、`mysql`、`shadowsocks`、`shadowtls`、`reality` 等）安全忽略并输出 `WARN`

### 测试矩阵汇总（`M1–M5`）

| 模块 | 测试场景（同一份配置文件） | `trojan-go v1.5.1` | `trojan-rs v0.1.0` |
|---|---|---|---|
| **M1** | M1a kebab YAML + `mux` + `websocket.hostname` + `log-level: 1` + Tier 3 | `PASS` | `PASS`（含 `WARN` M1e） |
| **M1** | M1b snake_case JSON（`users` list） | `PASS` | `PASS` |
| **M1** | M1b-ext JSON `users` map + 混整数/区间 `allow_ports` | —（仅 `[]string`） | `PASS` |
| **M2** | M2a TCP Connect IPv4 `127.0.0.1` | `PASS` | `PASS` |
| **M2** | M2b TCP Connect IPv6 `[::1]` | `PASS` | `PASS` |
| **M2** | M2c TCP Connect 域名 `localhost` | `PASS` | `PASS` |
| **M2** | M2d UDP Associate（`Cmd=0x03`，16B + 1400B MTU × 5） | `PASS` | `PASS` |
| **M2** | M2e Mux（`0x7f` `MUX_CONN` + 无 CRLF `simplesocks`，8 并发流） | `PASS` | `PASS` |
| **M3** | M3a 同端口 TLS + WSS + HTTPS 回落三路并发 | `PASS` | `PASS` |
| **M3** | M3b `ws_plain`（`transport-plugin: plaintext`）Connect + Reverse | `PASS` | `PASS` |
| **M3** | M3c 错误 WS path 无损回落 | `PASS` | `PASS` |
| **M3** | M3d 旧版 `v1.1.0` 非 UTF-8 `TextFrame(0x1)` 原始二进制回显 | `PASS` | `PASS` |
| **M4** | M4a–c `Bind`/`Ping`-`Pong`/`Unbind`/重绑/ACL（`<1024`、未授权、`CodeLimit`、`CodeInUse`） | `PASS` | `PASS` |
| **M4** | M4d 客户端 `SIGKILL` 强杀后服务端自动回收端口并允许立即重绑 | `PASS` | `PASS` |
| **M4** | M4f `smux v2`（`0x05`）+ 跨用户防护 + `same_user_preempt` | —（Rust 扩展） | `PASS` |
| **M5** | M5a 抗探测（`GET /`、`DEAD /`、4 KiB 大头、错密码、TCP 半关闭） | `DIFF`（`HALF_CLOSE_OK=false`，`BAD_PW_FB=false`） | `PASS`（5/5 `true`） |
| **M5** | M5b `plain_http_response` 静态文件（`remote_port=0`，`fallback_port=0`） | `DIFF`（未绑定监听） | `PASS` |
| **M5** | M5c 无 SAN 自签证书 + IP SNI + `cert_pin_sha256` 匹配 | —（Rust 校验） | `PASS` |
| **M5** | M5d ACME 证书热重载零断链（活跃 `reverse` 隧道期间换证） | —（Rust 校验） | `PASS` |
| **M5** | M5e `ip-limit=1`（同 IP 2 条断 1 条仍拒新 IP，断第 2 条放行） | —（Rust 校验） | `PASS` |
| **M5** | M5f 全程日志审计含 `log-level: 0`（0 完整 56B hash / 0 明文密码） | —（Docker 已验） | `PASS` |
| **M5** | M5g `SIGTERM` 优雅退出释放监听与反向端口 | —（Rust 校验） | `PASS` |

`M5` 两项 `DIFF` 说明：`trojan-go v1.5.1` 体现其已知 `redirector.go` 客户端 TCP 半关闭 EOF→Close 截断行为（`HALF_CLOSE_OK=false`、`BAD_PW_FB=false`；`GET_NO_FIN_OK=true`、`DEAD_OK=true`、`BIG4K_OK=true`），以及 `remote_port==0 && fallback_port==0` 时的 `tls/server.go` 未绑定监听行为。全部 40 项可运行测试均通过，`0` 失败。

---

## 快速上手与实跑命令

### 1. 本地构建与测试（`trojan-go-next` V1，本仓）

```bash
# 对热修涉及的 4 个包运行 race 检测
GOFLAGS=-p=2 go test -race -count=1 ./statistic/memory/... ./tunnel/trojan/... ./tunnel/websocket/... ./tunnel/reverse/...

# 运行全量测试（SHADOWSOCKS_SF_CAPACITY="-1" 为必设项，见 Makefile）
make test

# 使用仓库 vendored 依赖静态交叉编译 linux/arm64 二进制
mkdir -p build
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build \
  -mod=vendor -tags "full" -trimpath \
  -ldflags="-s -w -buildid= -X github.com/p4gefau1t/trojan-go/constant.Version=v1.5.1 -X github.com/p4gefau1t/trojan-go/constant.Commit=$(git rev-parse HEAD)" \
  -o build/trojan-go-next .
```

### 2. Docker 构建（`Dockerfile.runtime` / `Dockerfile`）

离线或含私有模块环境推荐将 `geoip.dat`、`geosite.dat`、`geoip-only-cn-private.dat` 与 `build/trojan-go-next` 放在同目录后用 `Dockerfile.runtime` 打包：

```bash
docker build -f Dockerfile.runtime -t trojan-go:v1.5.1-test build/
docker run --rm --entrypoint /usr/local/bin/trojan-go-next trojan-go:v1.5.1-test -version
```

`trojan-go-next` 的 `ws_plain` 服务端配置需同时设置 `websocket.enabled: true` 与 `transport-plugin: { enabled: true, type: plaintext }`。标准 TLS/WSS/`reverse` 配置模板见 [`example/server.yaml`](example/server.yaml) 与 [`example/server.json`](example/server.json)。

### 3. V2 Rust 引擎与跨容器双向互通实测（`../trojan-rs`）

```bash
cd ../trojan-rs
cargo test --workspace
cargo build --release
docker build -t trojan-rs:v0.1.0-test .

# 需本地存在 trojan-rs:v0.1.0-test 与 trojan-go:v1.5.1-test 镜像
./scripts/docker-interop-test.sh
```

`./scripts/docker-interop-test.sh` 已实测覆盖（退出时经 `trap` 自动清理全部测试容器与临时网络）：
- **方向 A（Go 客户端 → Rust 服务端）**：TLS Connect（32 KiB）、WSS Connect、`ws_plain` Connect、TLS `reverse` + `frameshape`（64 KiB）、`ws_plain` `reverse`（32 KiB）、HTTP/1.1 回落半关闭（`GET /` 与 `DEAD /`），以及 debug 日志零 56B hash 审计。
- **方向 B（Rust 客户端 → Go 服务端）**：TLS `reverse` + `frameshape`（64 KiB）与 `ws_plain` `reverse`（32 KiB）。

---

## 文档与归档索引

- **V1 原始 README（逐字节保留）**：[`README_cn.v1.md`](README_cn.v1.md)（简体中文）、[`README.v1.md`](README.v1.md)（English）
- **工程与开发指引**：[`CLAUDE.md`](CLAUDE.md)、[`AGENTS.md`](AGENTS.md)
- **V2 Rust 独立兄弟仓**：[`../trojan-rs/README.md`](../trojan-rs/README.md)
- **配置模板**：[`example/server.yaml`](example/server.yaml)、[`example/client.yaml`](example/client.yaml)、[`example/server.json`](example/server.json)、[`example/client.json`](example/client.json)

## 许可证

基于 GNU General Public License v3.0 开源，详见 [`LICENSE`](LICENSE)。
