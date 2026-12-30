# Trojan-Go-Next（V2 架构总览）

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

实测环境：`rain`（`Linux 5.15.0-171-generic x86_64`，`Intel(R) Xeon(R) Gold 6148 CPU @ 2.40GHz`，4 vCPU，`15Gi` 内存 / `4.2Gi` 可用，`ulimit -n 65535`，`127.0.0.1` 回环）。原始未编辑输出落盘于 `rain:/home/ubuntu/trojan-rs-test/bench-report-20261230.txt`。

- **被测产物**：`trojan-rs 0.1.0`（`x86_64-unknown-linux-musl` static-pie，`aws-lc-rs`，**`6.8M`**）vs `Trojan-Go v1.5.1-hotfix`（`34d1d242ed9a7d1f38e102fa78ddab27d5c96f06`，`CGO_ENABLED=0 amd64`，`19M`）。
- **测试口径**：同一套 Go 压测器（`ClientSessionCache: nil`，每次连接均执行完整 TLS 握手），同一本机 `127.0.0.1` echo / sink / HTTP 回落上游。

### 1. TLS Connect 并发阶梯（C64 → C1000，4 KiB 回显，`hold=600ms`）

`trojan-rs` 默认 `max_handshake_concurrency: 256`（因此 C512/C1000 会主动丢弃超额握手以限制内存与 CPU 峰值）。下表同时列出默认（`256`）与放宽至 `1024` 两种实测结果：

| 目标 | C | OK / Err | 总耗时 (ms) | 建链速率 (conn/s) | p50 / p95 / p99 / max (ms) | 空闲 / 峰值 RSS (kB) | VmHWM (kB) | 峰值 FD | CPU (ms) |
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

*权衡说明*：`trojan-rs` 空闲 RSS 低 **3.5×–3.9×**、C64–C512 峰值 RSS 低 **2.0×–2.8×**、C1000 CPU 消耗低 **36%**（`1,760ms` vs `2,740ms`）；而 Go `crypto/tls` 在超大瞬时全量握手洪峰下的建链尾延迟当前更短（C1000 `p99 1.41s` vs `3.18s`）。

### 2. 单流与多流吞吐 + 队头阻塞（HoL）隔离

- **单流 TLS Connect（`128 MiB`）**：
  - `go`：`269.4ms`，`475.11 MB/s`，`rss=16,308kB`，`hwm=16,308kB`，`cpu=200ms`
  - `rs`：`215.4ms`，**`594.37 MB/s`**，**`rss=5,024kB`**，`hwm=5,120kB`，`cpu=220ms`
- **TLS `reverse` + `frameshape`（`4096–16384`，`keepalive-jitter: 0.2`）**：

| 协议栈 | 单流 `64 MiB` | 多流 `16×2 MiB` | 多流 `64×2 MiB` | HoL（`64 MiB` 大流期间并发 `64` 交互小包） |
|---|---|---|---|---|
| `go-cli → go-srv`（`smux v1`） | `208.87 MB/s`（`rss=19,768kB`，`hwm=19,768kB`，`cpu=230ms`） | `156.58 MB/s`（`rss=21,484kB`，`cpu=140ms`） | `185.42 MB/s`（`rss=25,104kB`，`cpu=460ms`） | `64/64`，`p50=15.32ms`，`p95=26.05ms`，`p99=30.62ms`，`max=34.41ms`，`hwm=26,444kB` |
| `rs-cli → rs-srv`（`smux v1`，`0x04`） | `189.51 MB/s`（`rss=5,100kB`，`hwm=15,656kB`，`cpu=170ms`） | `122.34 MB/s`（`rss=5,336kB`，`cpu=170ms`） | `108.79 MB/s`（`rss=5,368kB`，`cpu=730ms`） | `64/64`，**`p50=7.20ms`，`p95=13.41ms`，`p99=14.56ms`，`max=14.73ms`**，`hwm=19,156kB` |
| `rs-cli → rs-srv`（`smux v2`，`0x05`） | `135.18 MB/s`（`rss=5,136kB`，**`hwm=5,440kB`**，`cpu=240ms`） | `120.83 MB/s`（`rss=5,560kB`，`cpu=160ms`） | `110.64 MB/s`（`rss=5,980kB`，`cpu=460ms`） | `64/64`，`p50=7.81ms`，`p95=34.58ms`，`p99=34.76ms`，`max=34.96ms`，`hwm=18,596kB` |

*权衡说明*：Go 当前在多流 `reverse` 原始吞吐上领先（`185.42 MB/s` vs `108.79–110.64 MB/s`）；而 `trojan-rs` 稳态 RSS 低 **~3.7×–4.7×**、`smux v2` 单流峰值 `VmHWM` 仅 `5,440kB`，且 `smux v1` HoL 交互尾延迟减半（`p99 14.56ms` vs `30.62ms`）。

### 3. 抗探测回落 + Slowloris 并发冲击（`80 GET` + `60 DEAD` + `60 Slowloris` + `64 合法 TLS`）

| 目标 | 合法成功 | p50 / p99 / max (ms) | `GET` 回落 | `DEAD` 回落 | RSS / VmHWM (kB) | CPU (ms) |
|---|---:|---|---:|---:|---:|---:|
| `go` | 64/64 | 228.15 / 339.68 / 341.85 | 2/80 | 3/60 | 23,840 / 24,724 | 610 |
| `rs` (cap 256) | 64/64 | 1,061.07 / 1,063.60 / 1,064.34 | **80/80** | **60/60** | 6,928 / 9,168 | **360** |
| `rs` (cap 1024) | 64/64 | **150.08 / 160.17 / 160.22** | **80/80** | **60/60** | **6,176 / 9,268** | 370 |

Go 的 `redirector.go` 在客户端 TCP 半关闭时会截断绝大多数回落 HTTP 响应（`2/80` `GET`、`3/60` `DEAD`），而 `trojan-rs` 的 `relay_half_close` 完整保留 **100%**（`80/80`、`60/60`）。默认 `max_handshake_concurrency: 256` 下 200 条并发探测会使合法 TLS 握手短暂排队（`p99=1,063.60ms`）；调至 `1024` 后合法 `p99` 降至 **`160.17ms`**。

### 4. 高频短连接浪涌与泄漏核验（`3000` 次 TLS Connect，8 workers，1 KiB 回显，静置 5s）

| 目标 | OK / Err | 总耗时 (ms) | 速率 (conn/s) | 前 / 后 / 静置 5s RSS (kB) | VmHWM (kB) | 前 / 后 / 静置 5s FD | CPU (ms) |
|---|---:|---:|---:|---|---:|---|---:|
| `go` | 3000 / 0 | 4,485.8 | 668.8 | 14,840 / 23,012 / 23,012 | 24,092 | 6 / 8 / 6 | 8,270 |
| `rs` | 3000 / 0 | **3,847.5** | **779.7** | **3,980 / 5,460 / 5,392** | **5,780** | 10 / 12 / 10 | **4,850** |

---

## 同配置全功能兼容测试矩阵（`M1–M5`）

在 `rain`（`Linux 5.15.0-171-generic x86_64`，`127.0.0.1:37300–37329`）上通过 `../trojan-rs/scripts/full-compat-test.sh` 使用**逐字节完全相同的** YAML / JSON 配置文件分别启动 `trojan-go v1.5.1-hotfix`（`sha256=c2ea300d85456c5057862b52588d381465a7438b7e52f9a1522e90430b3c4bae`）与 `trojan-rs 0.1.0`（`sha256=3136f08a740cee638acfbe1aa3894c69ba1c5b2989fd30d03957ac377a3666dd`）实测。原始未编辑报告：`rain:/home/ubuntu/trojan-rs-test/full-compat-report-20261230.txt`（**`PASS=40`，`DIFF=2`，`FAIL=0`**）。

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
