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
