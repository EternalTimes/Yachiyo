# 路线图与首批任务

状态：已于 2026-12-11 补全至 `v1.0` 总路线规划（含代理类型全矩阵、主流软件对齐握手与后量子/零弱加密基线、外部进程低损耗扩展架构）。以下按依赖与验收安排，不是固定发布日期。

- **已完成阶段**：
  - **M1（`v0.1-alpha`）**：`done`。CLI、原生 YAML 配置、mixed / SOCKS5 / HTTP CONNECT TCP 入站、`DIRECT` / `REJECT` / SOCKS5 TCP 出站、顺序规则及 Tier 1–6 端到端测试均已通过。
  - **M2（`v0.1` 代码与互通/负载基线）**：`done`（8 小时无人值守浸泡入口已就绪，待挂机跑满）。已完成 `SIGHUP` 原子配置快照热重载、`Selector` / `UrlTest` / `Fallback` 策略组与主动 HTTP 204 探针、Unix 域套接字 IPC 状态与诊断、Trojan TCP 出站（支持 `ca_cert` 严格证书校验）、全量依赖许可审计（见 [DEPENDENCIES.md](DEPENDENCIES.md)）、与独立 `Xray 26.3.27` 服务端互通测试（Tier 9）及四阶段可重复负载基线测量（见 [BENCHMARKS.md](BENCHMARKS.md)）。
- **当前进行阶段**：**M3 剩余（`D05` macOS TUN 待定案） & M4（`v0.3`）**——`in-progress`：
  - **M3.1（显式 UDP 代理链路）**：`done`。已完成 SOCKS5 `UDP ASSOCIATE`（`0x03`）入站、按数据报目标顺序规则求值、`DIRECT` / `REJECT` / `SOCKS5` UDP（含 RFC 1929 认证）/ `Trojan` UDP（`0x03` + 严格 TLS）出站、有界会话上限（`limits.max_udp_sessions`）与空闲超时（`timeouts.udp_idle_secs`）、Tier 10 端到端及独立 `Xray` Trojan UDP 互通测试。
  - **M3.2（独立 DNS 解析模块）**：`done`。已完成真实 IP 模式独立 DNS 解析器（`UDP` / `TCP` / `DoT` / `DoH`、`bootstrap` 解析隔离防环路、有界 TTL 缓存与负缓存、显式 `fallback` 不静默退回系统解析器、`SIGHUP` 热重载及 IPC `status` 遥测），并通过 Tier 11 端到端测试。
  - **M3.3（普通 HTTP 转发、HTTP 出站与规则扩展）**：`done`。已完成绝对 URI 普通 HTTP 代理转发（剥离 hop-by-hop 头）、`type: http` 出站（RFC 9110 `CONNECT` + RFC 7617 Basic 认证及脱敏）、`DOMAIN-KEYWORD` / `NETWORK` / `DST-PORT` / `SRC-PORT` / `SRC-IP-CIDR` 规则及 `REJECT-DROP` 静默拒绝，并通过 Tier 12 端到端测试。
  - **M3.4（TLS 1.3 默认基线收紧、`YAC-003` 审计与 ADR-003 定案）**：`done`。已接受 **ADR-003**（`D11`，纯 `AGPL-3.0-only` 路线：`rustls 0.23.49` + `ring` + 纯 Rust `ml-kem`，禁用 `aws-lc-sys`/BoringSSL，清零全部 8 项 Dependabot 安全警报）。
  - **M3.5 前置调研（`YAC-004` / `D05` macOS TUN 路线）**：调研报告已完成（见 [YAC-004-MACOS-TUN-RESEARCH.md](YAC-004-MACOS-TUN-RESEARCH.md)）；`D05` 仍保持 `open`，待维护者定案并授权受控实机网络修改后再实施 macOS TUN 与异常恢复入口。
  - **M4.1（纯 Rust 后量子混合密钥交换 `X25519MLKEM768`）**：`done`。已通过 `ml-kem` + `ring::X25519` 实现 `rustls` `SupportedKxGroup`（`0x11ec`）并默认置于 TLS 1.3 首选组，已实测与本地 `Xray 26.3.27`（Go 1.26.1）实时协商 `X25519MLKEM768`。
  - **M4.2（Shadowsocks AEAD & AEAD-2022 出站）**：`done`。已实现经典 AEAD（`aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305`）与 SIP022 AEAD-2022（`2022-blake3-aes-128-gcm` / `2022-blake3-aes-256-gcm` / `2022-blake3-chacha20-poly1305`）TCP/UDP 出站（硬性拒绝弱流加密），全 6 套件均已通过 Tier 13 及独立 `Xray` TCP/UDP 互通验证。
  - **M4.3（RFC 6455 WebSocket 传输与 VLESS + TLS/WS 出站）**：`done`。已实现纯 Rust RFC 6455 WebSocket 传输层（正交挂载于 VLESS 与 Trojan）及标准 VLESS v0 TCP/UDP 出站（自动继承 TLS 1.3 + `X25519MLKEM768`），并通过 Tier 14 自包含 Mock 与独立 `Xray` 互通验证。
  - **M4.4–M4.7（VLESS + REALITY、Rule-Set 与复合规则、Mihomo 翻译层与 IPC 策略切换）**：`done`。零新增第三方 crate：
    - 纯 Rust XTLS REALITY 客户端（常量时间 RFC 7748 X25519 + AES-256-GCM SessionID 认证 + HMAC-SHA512 临时 Ed25519 证书验签 + TLS 1.3 记录层），已通过 Tier 15 与本地 `Xray 26.3.27` 实时 TCP/UDP 互通及错误 `short_id` 回落拒绝测试；
    - 规则集提供者 `rule_providers`（本地 `file` 与受控 `https://` 原子刷新、反转域名 Trie 索引）与 `RULE-SET` / `AND` / `OR` / `NOT` 复合规则；
    - 独立 Mihomo 配置子集翻译器 `yachiyo import-mihomo`（含结构化差异与不支持项报告，绝不静默丢弃）；
    - IPC 运行时 `selector` 动态切换 `yachiyo select <group> <target>`；均已通过 Tier 16 端到端测试。
  - **M4 剩余可选项**：纯 Rust `ClientHello` Profile 对齐、GeoIP / GeoSite 二进制库；以及待 `D05` 定案后的 macOS TUN。

## 1. 里程碑总览（`v0.1` → `v1.0`）

| 阶段 | 交付 | 完成门槛 | 初始投入估计 |
| --- | --- | --- | --- |
| M0：选型与风险验证 | 语言决策、最小转发原型、依赖许可清单、macOS 接入调查 | ADR-001 接受；本机完成转发与资源基线；TUN 两候选有权限 / 分发 / 恢复证据；决定最低 OS，确认依赖与已选 AGPL-3.0-only 的组合兼容性 | 3–7 个有效工作日 |
| M1：v0.1-alpha | CLI、最小配置、HTTP CONNECT / SOCKS5 TCP 入站、DIRECT / REJECT / SOCKS5 TCP 出站、顺序规则 | 本地端到端、IPv4 / IPv6 声明范围、超时 / 半关闭 / 拒绝和错误配置测试通过；退出后资源回收 | 1–2 周（已完成） |
| M2：v0.1 | Trojan TCP、选择策略、有限健康检查、状态与诊断、配置快照重载 | 与独立 Trojan 服务端互通；配置失败保留旧状态；8 小时可重复负载记录无持续无界增长；日常显式代理可用 | 1–2 周（已完成，待 8h 浸泡跑满） |
| M3：v0.2 | UDP 会话（SOCKS5 UDP / Trojan UDP）、普通 HTTP 转发与 HTTP 出站、独立 DNS（DoU/DoT/DoH）、macOS TUN（`D05`）、系统恢复入口；收紧 TLS 1.3 + 零弱加密基线并完成 `D11` TLS 引擎与 PQ 后端选型（`YAC-003`） | UDP / DNS 先独立通过；实机通过路由、DNS、休眠、网络切换、强退恢复；连续 24 小时负载及日常验收；完成 `D05` 与 `D11` 选型证据 | 3–5 周，选型不确定性最大 |
| M4：v0.3 | Shadowsocks（仅 AEAD / AEAD-2022）、VLESS + TLS / REALITY、WebSocket 传输；后量子混合密钥交换（`X25519MLKEM768`）与主流软件对齐 TLS 握手 Profile；Rule-Set / GeoIP / GeoSite；远端订阅安全更新；Mihomo 配置翻译层（子集 + 差异报告） | 新增协议各有独立服务端互通与资源基线；ClientHello 与同平台主流浏览器真实抓包差异可验证；不支持配置显式报错；更新失败不破坏旧状态 | 3–5 周，按协议逐项估计 |
| M5：v0.4 | Hysteria2、TUIC v5、VMess（仅 AEAD）、AnyTLS；gRPC / HTTPUpgrade / XHTTP / QUIC 与 HTTP/2 帧一致性对齐；协议嗅探（TLS/HTTP/QUIC）、进程名规则；可选 loopback HTTP/WS 控制 API（`D08`）；Fake-IP 独立评估（`D09`）；跟进底层密码库接入 ML-DSA / 混合后量子证书验证 | 传输 × 协议按声明矩阵实测；控制 API 默认 loopback + 鉴权；嗅探零误判回退；ML-DSA 先通过自建 `ca_cert` 互通测试 | M3/M4 后评估 |
| M6：v0.5 | Linux（TUN / TPROXY）、Windows（Wintun）；WireGuard / SSH 出站；`LoadBalance`、链式代理（`dialer-proxy` / `Relay`）；受控外部进程扩展（`D12`：UDS 0-RTT 极简流头 / 可选 `SCM_RIGHTS` FD 移交，支撑 Snell / Tailscale / ZeroTier 等独立进程接入） | 各平台独立实机验证与退出清理；链式代理防环路校验；外部进程通道经同条件基准测试并禁止远端订阅拉起本地程序 | M4 后评估 |
| M7：v1.0 | 基于实测瓶颈的性能优化；Smart 自动策略实验（`D09`）；外部 GUI 对接契约；发布签名与 AGPL-3.0-only 对应源码归档 | 与 Mihomo 同条件对照基线达标；72 小时混合负载无持续增长；全量许可与安全审计通过 | M6 后评估 |

粗略工作量约 8–14 周到 v0.3；签名、协议依赖、TLS 引擎许可审查和 TUN 风险可能使周期延长。版本是否交付以门槛为准，而非日历日期。

### 1.1 代理类型与安全传输全矩阵规划

协议层、安全握手层与传输层正交解耦；任何组合均须通过依赖许可审查（`AGPL-3.0-only`）与独立服务端互通测试后才纳入支持声明。

| 类别 | 能力项 | 目标阶段 | 关键约束与准入原则 |
| --- | --- | --- | --- |
| **入站（Inbound）** | Mixed（TCP 已有 → +UDP）、SOCKS5（TCP 已有 → +UDP）、HTTP CONNECT（已有）+ 普通 HTTP 转发 | `v0.1`–`v0.2` | 默认仅绑定 loopback，显式 `--allow-lan` 才放开 |
| **入站（Inbound）** | macOS TUN（L3 IPv4/IPv6）、本地 DNS 入站 | `v0.2` | 依赖 `D05` 实验定案与异常恢复验证 |
| **入站（Inbound）** | Linux TUN / TPROXY / REDIRECT、Windows Wintun | `v0.5` | 平台逻辑隔离在 `platform`，不渗入 `core` |
| **出站（Outbound）** | `DIRECT`、`REJECT`（+ `REJECT-DROP`）、SOCKS5（TCP/UDP）、HTTP、Trojan（TCP/UDP） | `v0.1`–`v0.2` | 密码与敏感信息全路径脱敏 |
| **出站（Outbound）** | Shadowsocks（仅 AEAD / AEAD-2022）、VLESS（含流控候选） | `v0.3` | 拒绝所有弱流加密（RC4/CFB/CTR 等） |
| **出站（Outbound）** | Hysteria2、TUIC v5、VMess（仅 AEAD，`alterId=0`）、AnyTLS | `v0.4` | 按真实节点使用需求逐项立项与互通 |
| **出站（Outbound）** | WireGuard、SSH | `v0.5` | 支持与链式代理（`dialer-proxy`）组合且校验无环 |
| **外部进程扩展（`D12`）** | 独立外部进程桥接（如 Snell / Tailscale / ZeroTier 等私有逆向或独立守护进程） | `v0.5`（现已可通过 SOCKS5 对接） | 禁止进程内 `.dylib`/`.so` 插件；优先 UDS 0-RTT 极简流头 + 缓冲池/背压（可选 `SCM_RIGHTS` FD 移交）；禁止远端订阅拉起本地程序 |
| **安全与握手（`D11`）** | TLS 1.3 优先 + 零弱加密 + 严格证书校验；`X25519MLKEM768` 后量子混合密钥交换；主流软件对齐握手 Profile；REALITY；后续 ML-DSA / 混合后量子证书 | `v0.2`–`v0.4` | 拒绝 SSLv3/TLS 1.0/1.1、静态 RSA、RC4、3DES、AES-CBC、MD5/SHA-1、RSA < 2048-bit；握手一致性以本地抓包对照真实主流浏览器验收 |
| **传输层（Transport）** | 原生 TCP（已有）、WebSocket（`v0.3`）、gRPC / HTTPUpgrade / XHTTP / QUIC（`v0.4`） | `v0.1`–`v0.4` | 对齐 HTTP/2 帧特征（`SETTINGS`、窗口、伪头顺序），避免与外层 TLS Profile 特征矛盾 |

### 1.2 核心功能模块演进

- **路由与规则（`router`）**：`v0.1` 顺序基础规则 → `v0.2` 补齐 `NETWORK` / `DST-PORT` / `SRC-PORT` / `SRC-IP-CIDR` / `DOMAIN-KEYWORD` → `v0.3` 规则集（Rule-Set、Trie/Radix 索引）、GeoIP/GeoSite、`AND`/`OR`/`NOT` 与正则 → `v0.4` 协议嗅探（TLS/HTTP/QUIC）与进程名匹配。
- **策略组与调度（`outbound`）**：`v0.1` `Selector` / `UrlTest` / `Fallback` → `v0.2`–`v0.3` 运行时动态切换与状态持久化、健康检查防风暴 → `v0.5` `LoadBalance` 与链式代理 → `v1.0` 按实测基线评估 Smart 自动策略（`D09`）。
- **独立 DNS（`resolver`）**：`v0.2` 隔离 Bootstrap / 规则求值 / 目标出站 / 探活四类解析，支持 DoU/DoT/DoH、分流策略、有界 TTL 缓存与负缓存（加密 DNS 失败不静默退回明文）→ `v0.4` 补齐 DoQ 并单独评估 Fake-IP（`D09`）。
- **配置与控制面（`config` / `controller`）**：原生 `schema_version` + `deny_unknown_fields` 保持严格校验；`v0.3` 提供独立 Mihomo 配置翻译层与远端 Provider 原子更新（严禁脚本执行）；`v0.4` 按 `D08` 评估 loopback HTTP/WS 管理 API。

## 2. 首版可用的定义

使用虚构示例配置可以完成配置校验、前台启动、状态查看与正常停止；真实节点通过本地私有配置提供。浏览器通过显式代理按域名 / CIDR 选择 DIRECT、REJECT 或远端出站。错误可以定位，密码不会进入日志，退出后不遗留监听和活跃任务。

v0.1 的“可用”限定为已测试的 TCP 显式代理场景；TUN、UDP、全局 DNS 接管和完整 Mihomo YAML 兼容属于后续里程碑。

## 3. 第一轮任务队列

| ID | 任务与验收 | 依赖 | 输出 |
| --- | --- | --- | --- |
| YAC-001 | 明确最近一批实际节点协议、TCP / UDP 需求、最低 macOS 和分发渠道；没有节点资料也可用虚构样例继续原型 | 无 | 范围表与待验证项 |
| YAC-002 | ~~Go / Rust 对照~~ 2026-11-08 改为 Rust 验证原型：即 §3.1 的第一个切片，记录二进制大小、RSS、吞吐与错误处理复杂度，仅用于验证 Rust 实现，不作语言对比 | 无 | ADR-001 已接受；原始测量 |
| YAC-003 | 检查候选协议、TUN 栈及 `D11` TLS/后量子密码引擎（`rustls + aws-lc-rs` vs BoringSSL 等）的许可证与维护状况，评估与 AGPL-3.0-only 的组合兼容性、后量子支持与握手一致性 | 无 | 依赖清单、许可兼容性与 TLS 引擎对比结论 |
| YAC-004 | 核查原生接口 / helper 与 Network Extension 的权限、签名、分发及恢复路径 | 无 | macOS 接入实验记录；失败也需保留证据 |
| YAC-005 | 定义最小 schema 与连接 / 规则契约；覆盖无效引用、域名、CIDR 和 IPv6 | YAC-001 | schema 草案、虚构样例和测试场景 |
| YAC-006 | 按 ADR-001（Rust）建立 Cargo workspace 骨架、格式化、测试入口、Linux + macOS 短时 CI；本地仓库可先运行 | YAC-002；依赖许可随引入逐项检查 | 可构建骨架、经验证的命令 |
| YAC-007 | DIRECT / REJECT 与转发器；受控端到端测试半关闭、取消、短写和超时 | YAC-005、006 | 第一条稳定数据链路 |
| YAC-008 | HTTP CONNECT 与 SOCKS5 TCP 入站及 SOCKS5 TCP 出站；错误与认证路径可测 | YAC-007 | M1 候选与互通记录 |

这些 ID 为本地规划编号，尚未创建外部 issue。2026-11-08 调整：语言已定为 Rust，首个代码任务为 §3.1 切片（合并 YAC-002 / 006 与 YAC-007 / 008 的 DIRECT 部分）；YAC-001、003、004 继续进行，但不阻塞该切片；YAC-005 排在该切片之后。

### 3.1 第一个代码切片：SOCKS5 / HTTP CONNECT → DIRECT

状态：`done`（已在 M1 落地并通过 Tier 1–4 端到端测试）。所属：M0 验证原型，同时作为 M1 的第一条数据链路。

范围：
- 入站：SOCKS5 无认证 CONNECT，支持 IPv4、IPv6、域名三种地址类型；HTTP CONNECT。
- 出站：仅 DIRECT。目标域名交由系统解析器解析（参见架构 §4 中对 v0.1 DNS 的说明）。
- 启动方式：只用 CLI 参数，不读取配置文件，不做规则求值。
- 端口：默认一个 mixed 端口 `127.0.0.1:18484`，按首字节区分协议，`0x05` 为 SOCKS5，其余按 HTTP 处理；可用 `--socks` / `--http` 另外指定独立端口。截至 2026-11-08，18484 在 IANA 注册表中属于未分配段 18464–18515；刻意避开 7890 / 7891 等常见代理工具的默认端口。

默认值（均可通过 CLI 覆盖）：
- 只绑定 loopback；绑定非 loopback 地址时需要显式传 `--allow-lan`。
- 握手超时 10s，出站连接超时 10s，双向空闲超时 300s。
- 并发连接上限 1024，超出时拒绝新连接并记录日志。
- SIGINT / SIGTERM：立即停止 accept，给现有连接最多 5s 排空，然后强制关闭；退出码反映是否干净退出。
- 日志只记录目标主机与端口，不记录载荷。

不在范围内：配置文件与 schema（YAC-005）、规则、REJECT、SOCKS5 认证与出站、普通 HTTP 代理（非 CONNECT 请求转发）、UDP、修改系统代理。

验收：
- 用本地 echo 服务做集成测试，覆盖 SOCKS5 三种地址类型、HTTP CONNECT、半关闭、握手超时、非法请求、并发上限和优雅退出。
- 用 curl 的 `--socks5-hostname` 与 `-x` 手动验证，并照实记录命令和结果；浏览器验证同样如实记录。
- 退出后不遗留监听与活跃任务。
- 记录一次 RSS / 吞吐基线，写明版本、硬件、负载和测量方法；只作基线，不下性能结论。
- `cargo fmt --check`、`cargo clippy -- -D warnings`、`cargo test` 在本地通过；CI 增加 Linux + macOS 的这三项检查。
- 引入的依赖逐项记录版本、许可证和用途。

交付：在本地分支 `feat/m1-direct-slice` 上提交，不推送远端；不改动未跟踪的 `.agents/`。

## 4. 质量与性能验收

基准固定三组：空闲；200 条空闲 / 低流量 TCP 连接；200 条活动连接及可重复流量。另测短连接风暴与反复重载。记录客户端和服务端配置、连接建立速率、带宽、日志等级、采样周期、RSS 峰值及回落趋势，不能只报单点内存。

M2 的 8 小时与 M3 的 24 小时属于初始稳定性门槛，不等于生产级可靠性证明。M0 定义容忍范围：内存、任务数与文件描述符在预热后应围绕负载波动，结束后回落到可解释范围；发现稳定增长必须定位，不能靠重启掩盖。

性能硬指标在有基线后填写：200 连接 RSS 上限、吞吐损失、p95 延迟增量、重载耗时、恢复时限。没有基线时保留空缺，不能把愿望写成实测。

## 5. 主要风险与调整条件

| 风险 | 提前验证 | 影响与处理 |
| --- | --- | --- |
| macOS TUN 权限 / 分发不成立 | M0 原型和官方要求核查 | 延后 v0.2，先稳定显式代理 |
| 协议库许可不适配 | 引入前检查 | 更换依赖或调整许可证，不能先复制后补手续 |
| DNS 递归与代理回环 | DNS 策略独立集成测试 | 阻断 TUN 合入，先修正出站路径 |
| 用户时间与模型配额不足 | 每周比较可验收产出 | 缩减并行功能，保持里程碑闭环 |
| 兼容需求失控 | 固定字段及协议矩阵 | 未支持能力显式报错，按实际配置新增 |

## 6. 进度规则

任务状态使用 proposed / ready / in-progress / blocked / done。done 必须附验证记录。每周更新完成项、阻塞、下一项和范围变化；没有实际工作则如实记录。定期任务与自动化在需要时另行建立，本初稿没有启用任何定时操作。
