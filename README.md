# Yachiyo

类似 Mihomo 的跨平台代理内核，首发 macOS。当前已完成 M1–M2（`v0.1`）、M3（`v0.2`）显式代理与独立 DNS、**ADR-003**（纯 `AGPL-3.0-only` 后量子 TLS 路线），以及 M4（`v0.3`）核心交付（纯 Rust `X25519MLKEM768` 后量子混合密钥交换、Shadowsocks AEAD/AEAD-2022、VLESS + TLS / REALITY / WebSocket、Trojan + WS、Rule-Set 与 `AND`/`OR`/`NOT` 复合规则、Mihomo 配置翻译层与 IPC 策略组切换）；macOS TUN 路线 `D05` 仍保持 `open` 待定案。

项目名称、macOS 首发、Rust 单语言实现（ADR-001，2026-11-08）、纯 `AGPL-3.0-only` 许可证（ADR-002）与纯 Rust/ring TLS 后量子路线（ADR-003，2026-12-22）均已确认；macOS TUN 路线 `D05` 仍待实验证据与维护者定案。

## 文档入口

| 文档 | 用途 |
| --- | --- |
| [项目原则](docs/PROJECT.md) | 定位、范围、兼容性及优先级 |
| [架构草案](docs/ARCHITECTURE.md) | 模块边界、数据流、DNS 与 macOS 接入 |
| [配置规范](docs/CONFIG-SCHEMA.md) | 原生 YAML 配置 schema、出站组、热重载与 IPC 诊断命令 |
| [开发规范](CONTRIBUTING.md) | 任务、提交、构建验证命令、测试分层与评审 |
| [AI 工作约定](AGENTS.md) | 代码代理在本项目中的执行规则 |
| [AI 协作流程](docs/AI-WORKFLOW.md) | 订阅资源分工、上下文交接和成本控制 |
| [CI 方案](docs/CI.md) | 检查分层、macOS 验证和权限 |
| [安全与发布基线](docs/RELEASE.md) | 默认行为、故障恢复及发布门槛 |
| [路线图](docs/ROADMAP.md) | 阶段范围、验收条件和任务进度 |
| [决策记录](docs/DECISIONS.md) | 已确认事项、建议和待决策事项 |
| [许可证说明](docs/LICENSING.md) | AGPL 的范围、源码提供与依赖要求 |
| [依赖与许可审计](docs/DEPENDENCIES.md) | Cargo 依赖树与 `AGPL-3.0-only` 兼容性台账 |
| [YAC-003 TLS 与 TUN 栈审计](docs/YAC-003-TLS-TUN-AUDIT.md) | `D11` TLS/后量子引擎许可合规核查与 `tun-rs` / `smoltcp` 评估 |
| [YAC-004 macOS TUN 调研](docs/YAC-004-MACOS-TUN-RESEARCH.md) | `D05` 原生 `utun` + helper 与 Network Extension（TN3134）对比证据 |
| [基准与互通报告](docs/BENCHMARKS.md) | M2 四阶段负载基线、Xray 互通记录与 8h 浸泡入口 |
| [仓库配置](docs/REPOSITORY-SETUP.md) | 自动化、安全设置与分支保护 |

建议从项目原则、路线图和决策记录开始阅读。实现任务必须引用所属里程碑与验收条件。

## 当前状态与下一目标

- **已落地能力（M1–M3 显式代理与 DNS + M4.1–M4.3 后量子 TLS 与多协议出站）**：
  - 入站：mixed 首字节嗅探端口（默认 `127.0.0.1:18484`）及独立 SOCKS5（TCP CONNECT + UDP ASSOCIATE）/ HTTP（CONNECT + 绝对 URI 普通 HTTP 转发）监听，默认限制 loopback。
  - 规则与策略：版本化原生 YAML 配置（`schema_version: 1`），顺序规则（`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`SRC-IP-CIDR`、`NETWORK`、`DST-PORT`、`SRC-PORT`、`RULE-SET`、`AND`/`OR`/`NOT`、`MATCH`）、`rule_providers`（本地文件与受控 HTTPS 原子刷新 + 反转域名 Trie 索引）、`DIRECT` / `REJECT` / `REJECT-DROP`，`Selector` / `UrlTest` / `Fallback` 策略组与主动 HTTP 204 探针。
  - 安全与后量子 TLS（ADR-003）：坚持纯 `AGPL-3.0-only` 依赖树（禁用 `aws-lc-sys`/BoringSSL）；默认仅启用 **TLS 1.3** + 纯 Rust `X25519MLKEM768` 后量子混合密钥交换（已与独立 `Xray 26.3.27` Go 1.26.1 实测实时协商），并内置纯 Rust XTLS REALITY 认证传输。
  - 出站与传输：SOCKS5（TCP/UDP）、HTTP CONNECT（含 Basic 认证）、Trojan（TCP/UDP，TLS + 可选 RFC 6455 WebSocket）、Shadowsocks（仅 AEAD 与 SIP022 AEAD-2022，TCP/UDP，拒绝弱流加密）、VLESS v0（TCP/UDP，TLS / XTLS REALITY + 可选 RFC 6455 WebSocket）；全部协议均已通过与独立 `Xray 26.3.27` 服务端的 TCP/UDP 互通验证（Tier 1–16）。
  - 独立 DNS（真实 IP 模式）：支持 `UDP` / `TCP` / `DoT` / `DoH`、`bootstrap` 解析隔离防环路、有界 TTL + 负缓存、显式 `fallback` 不静默退回系统 DNS。
  - 运维与控制面：`SIGHUP` 原子配置快照热重载（在途连接无损保持）、Unix 域套接字 IPC 实时诊断与策略组切换（`status` / `nodes` / `connections` / `stats` / `ping` / `select`）、以及 Mihomo 配置子集离线翻译（`yachiyo import-mihomo` + 显式差异报告）。
- **下一阶段入口**：纯 Rust `ClientHello` Profile 对齐、GeoIP/GeoSite、M5（`v0.4`）协议扩展；以及待维护者对 `D05`（macOS TUN 路线，见 [YAC-004 调研报告](docs/YAC-004-MACOS-TUN-RESEARCH.md)）定案并授权后再推进 macOS TUN 接入。
- **操作边界状态**：未安装系统守护服务，未修改本机系统代理、DNS 或路由设置。

## 许可证

除另有声明的第三方内容外，Yachiyo 的项目原创代码、配置示例与配套文档采用 GNU Affero General Public License version 3 only，SPDX 标识为 `AGPL-3.0-only`，全文见 [LICENSE](LICENSE)。目标是使受许可证覆盖的衍生版本保持源码开放，包括修改后仅向远程用户提供网络服务的情况。具体义务与边界见[许可证说明](docs/LICENSING.md)。
