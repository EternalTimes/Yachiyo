<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# YAC-003：TLS / 后量子密码引擎（`D11`）与用户态 TUN / TCP-IP 栈许可及技术审计

- **任务编号**：`YAC-003`（对应 [ROADMAP.md](ROADMAP.md) §3 与 [DECISIONS.md](DECISIONS.md) `D11` / `D05` / `ADR-002`）
- **状态**：审计完成；维护者已于 2026-12-22 正式接受 **`D11` / `ADR-003`（纯 `AGPL-3.0-only` 路径 A）**，见 [DECISIONS.md](DECISIONS.md) §4。`D05`（macOS TUN 路线）仍保持 `open`。
- **审计日期**：2026-12-22
- **核心约束**：原创代码与组合产物遵循 `AGPL-3.0-only`（[LICENSING.md](LICENSING.md)），禁止未经明确授权引入与 `AGPL-3.0-only` 冲突的许可条款（尤其是旧版 OpenSSL / SSLeay 四句式广告条款）；协议与密码库选型须以真实仓库/crates.io 声明与可验证测试为依据。

---

## 1. 审计范围

1. **`D11` TLS 与后量子混合密钥交换（`X25519MLKEM768`）及握手对齐引擎候选**：
   - `rustls` + `ring`（当前 M2/M3 基线）
   - `rustls` + `aws-lc-rs`（`aws-lc-sys`）
   - `rustls` + `ring` + 纯 Rust ML-KEM 扩展（`ml-kem` / `libcrux-ml-kem` 自定义 `SupportedKxGroup`）
   - `boring2` / BoringSSL（C++ FFI）
2. **用户态 TUN 设备与 L3/L4 TCP-IP 网络栈候选（服务 M3 `D05` 原生 `utun` 候选路线）**：
   - `tun-rs`（跨平台 TUN/utun 设备抽象）
   - `smoltcp`（事件驱动用户态 TCP/IP 栈）

---

## 2. `D11` TLS 与后量子密码引擎对比矩阵

| 维度 | `rustls` + `ring`（现状） | `rustls` + `ring` + 纯 Rust ML-KEM (`ml-kem` / `libcrux`) | `rustls` + `aws-lc-rs` (`aws-lc-sys`) | `boring2` / BoringSSL |
| --- | --- | --- | --- | --- |
| **SPDX 许可证（含传递 C 源码）** | `rustls`: `Apache-2.0 OR ISC OR MIT`<br>`ring`: `Apache-2.0 AND ISC`（M2 已逐文件核查无旧 OpenSSL 广告条款） | `rustls` + `ring` 同左<br>`libcrux`: `Apache-2.0`<br>`ml-kem` (RustCrypto): `MIT OR Apache-2.0` | `aws-lc-rs`: `ISC OR Apache-2.0`<br>**`aws-lc-sys` 包含 `OpenSSL`（旧版 OpenSSL/SSLeay 混合条款）** | `boring2` 封装: `Apache-2.0`<br>**BoringSSL 底层仍含历史 `OpenSSL` / `SSLeay` 广告条款文件** |
| **与纯 `AGPL-3.0-only` 兼容性** | **100% 兼容**（零附加限制） | **100% 兼容**（零附加限制，无需许可证例外） | **存在冲突风险**：旧版 OpenSSL 广告条款与 AGPLv3 第 7 条“禁止附加限制”冲突，除非项目追加 OpenSSL 链接例外 | **存在冲突风险**：同 `aws-lc-sys`，受历史 OpenSSL/SSLeay 广告条款影响，需链接例外 |
| **TLS 1.3 + 零弱加密基线** | 原生支持（M3.4 已收紧为默认仅 TLS 1.3 AEAD） | 原生支持 | 原生支持 | 原生支持 |
| **后量子 `X25519MLKEM768`** | 不支持（`ring` 未提供 ML-KEM） | **可支持**：通过 `rustls::crypto::CryptoProvider::kx_groups` 注入 `X25519MLKEM768`（`rustls` `0.23` 开放自定义 `SupportedKxGroup` trait） | **开箱即用**：`aws-lc-rs >= 1.12` + `rustls` 原生内置 | **开箱即用**（与 Chrome 同步最早） |
| **主流软件握手对齐（ClientHello / ALPN / 扩展顺序 / GREASE）** | `rustls` 标准指纹（可定制 ALPN、密码套件、命名组顺序；不支持原生 GREASE / 任意扩展重排） | 同 `rustls`；M4 需对比主流日常软件真实抓包验证差距 | 同 `rustls` | **最强**：可直接控制 GREASE、压缩证书、扩展顺序，最接近 Chromium 实包 |
| **构建链与跨平台维护成本** | 仅需标准 Rust + C 编译器（`cc`） | 纯 Rust + 现有 `ring` 工具链，无 CMake/NASM/Perl/Go 额外依赖 | 需要 CMake / C 编译器（部分平台需 NASM / Go / bindgen） | 需要 CMake + Ninja + libclang/bindgen + C++ 工具链，交叉编译与 CI 维护成本高 |

### 2.1 关键合规发现（重要阻断项）

> [!IMPORTANT]
> 本次实查确认：`aws-lc-sys` 在 crates.io 的复合 SPDX 声明包含 **`OpenSSL`**（完整表达式形如 `ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND ... AND OpenSSL`），BoringSSL 上游同样保留部分历史 OpenSSL / SSLeay 双许可文件。
>
> 根据 FSF 对 GNU GPLv3 / AGPLv3 第 7 条的官方解释，旧版 OpenSSL 许可第 3 条（广告条款）属于不允许施加的附加限制，**在未声明 OpenSSL 链接例外（Additional Permission under AGPLv3 §7）的情况下，不能将纯 `AGPL-3.0-only` 代码与受旧 OpenSSL 广告条款覆盖的组件静态链接分发**。

### 2.2 面向 `D11` 的决策路径与定案结论（已接受路径 A：`ADR-003`）

1. **路径 A（纯 `AGPL-3.0-only` 无例外路线 — 已于 2026-12-22 定案为 `ADR-003`）**：
   - 保持 `rustls` + `ring` 作为默认 TLS 1.3 引擎（M3.4 已完成零弱加密基线收紧）。
   - 通过 `rustls` 的 `SupportedKxGroup` 扩展点结合纯 Rust `Apache-2.0 OR MIT` 的 `ml-kem`（或备选 `libcrux-ml-kem` `Apache-2.0`）落地 `X25519MLKEM768` 后量子混合密钥交换，并以本地独立服务端（Go 1.26 / Xray）实测验证。
   - M4 后续对齐 Chrome / Safari（含微信内标准 HTTPS 流量所用的浏览器/系统栈）握手指纹时，采用 Go `uTLS` 同款思路在极简 `rustls` 补丁层定制 `ClientHello` 序列化，配对上层 HTTP/2 `SETTINGS` 对齐与本地抓包验证。
   - **优点**：完全不触碰旧 OpenSSL 广告条款，不修改 `AGPL-3.0-only` 许可证边界，构建链轻量，且便于后续 VLESS + REALITY 握手定制。
   - **代价**：上游 `rustls` 发版时需同步维护薄 `ClientHello` 补丁。
2. **备选补充：OpenSSL 3.5+ LTS（`Apache-2.0`，未选用）**：
   - OpenSSL 自 3.0 起已切换为纯 `Apache-2.0`（无旧广告条款），且 3.5 LTS 原生支持 `X25519MLKEM768` 与 `ML-DSA`；但引入 C FFI 复杂度且无法满足 Chrome 级 `ClientHello` 扩展排布，故不作为主路线。
3. **路径 B（`AGPL-3.0-only` + §7 链接例外 + `aws-lc-rs` / BoringSSL — 已排除）**：
   - 因维护者明确要求坚持纯粹 `AGPL-3.0-only`，主工作区禁止引入 `aws-lc-sys` 与 BoringSSL。

---

## 3. 用户态 TUN 与 TCP/IP 栈许可与技术审计（服务 `D05`）

若 `D05` 选择“原生虚拟接口（macOS `utun`）+ 用户态网络栈”路线，遵循 [ARCHITECTURE.md](ARCHITECTURE.md) §5“避免自行从零实现用户态 TCP/IP 栈”，本次审查两个主流 Rust 组件：

| 组件 | 职责 | SPDX 许可证 | 与 `AGPL-3.0-only` 兼容性 | 维护状态与关键技术事实 |
| --- | --- | --- | --- | --- |
| **`tun-rs`** | 跨平台 L3 TUN 设备创建与异步收发（macOS `utun` / Linux `/dev/net/tun` / Windows Wintun） | `Apache-2.0` | **完全兼容**（保留版权与 `NOTICE` 即可） | 活跃维护，原生支持 Tokio 异步 I/O 与 IPv4/IPv6 地址配置；自动处理 macOS `utun` 4 字节 PI（Packet Information）协议族头部，降低平台差异泄露到 `core` 的风险。 |
| **`smoltcp`** | 纯 Rust 事件驱动用户态 TCP/IP 协议栈（IPv4/IPv6、TCP、UDP、ICMP） | `0BSD` | **完全兼容**（无附加限制的极简宽松许可） | 成熟、活跃维护（`smoltcp-rs`），无 C 依赖、内存安全；作为“无状态/单端”代理终端使用时，需要在上层封装虚拟网卡适配器（`phy::Device`）并做好并发 TCP 状态机表、窗口背压与空闲连接回收，避免直接暴露裸 socket 泄漏。 |

### 3.1 技术与风险核查结论

1. **许可风险低**：`tun-rs`（`Apache-2.0`）与 `smoltcp`（`0BSD`）均 100% 兼容 `AGPL-3.0-only`，且无 C/C++ 工具链或旧 OpenSSL 遗留问题。
2. **架构边界要求**：
   - 若采用 `tun-rs` + `smoltcp`，所有 `utun` 创建、路由/DNS 系统配置与 `pf`/旁路接口绑定必须隔离在独立的 `platform` 模块，**严禁渗入 `yachiyo-core`**。
   - 代理服务器 IP、Bootstrap DNS 服务器与出站直连 socket 在 macOS 上必须绑定物理出站接口（如 `IP_BOUND_IF` / `IPV6_BOUND_IF`）或显式直连路由排除，防止流量重新被导入 `utun` 形成死循环。
   - UDP 隧道流量须直接走 `yachiyo-core` 已落地的 M3.1 有界会话与空闲超时机制，避免 `smoltcp` 内部无界缓冲。

---

## 4. 下一步进入 ADR 的前置验收项

- **`D11` / `ADR-003`（已接受）**：按路径 A 立即落地纯 Rust `X25519MLKEM768` 并完成与独立 Go 1.26 / Xray 服务端实测互通；后续在 M4 开展本地 Wireshark/tshark 抓包对照。
- **`D05` 定案前**：结合 [YAC-004-MACOS-TUN-RESEARCH.md](YAC-004-MACOS-TUN-RESEARCH.md) 的权限、分发与异常恢复证据，由维护者决定原生 `utun + helper` 还是 `Network Extension`。
