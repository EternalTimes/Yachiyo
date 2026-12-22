<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# YAC-004：macOS TUN 接入路线（`D05`）与最低平台基线（`D04`）调研报告

- **任务编号**：`YAC-004`（对应 [ROADMAP.md](ROADMAP.md) §3、[ARCHITECTURE.md](ARCHITECTURE.md) §5 与 [DECISIONS.md](DECISIONS.md) `D04` / `D05`）
- **状态**：只读资料与架构证据汇总完成；**未改动本机 macOS 系统代理、DNS、路由表，也未安装任何特权 helper**。`D05` 与 `D04` 仍保持 `open`，待维护者审查后以 ADR 定案。
- **调研日期**：2026-12-22

---

## 1. 两条候选路线的核心对比

依据 Apple 官方技术文档 **TN3134 (*Network Extension provider deployment*)**、`com.apple.developer.networking.networkextension` entitlement 规范及 macOS Darwin `utun` / 路由子系统机制，对比如下：

| 对比维度 | 路线 1：原生 `utun` + 最小权限 Helper | 路线 2：Network Extension (`NEPacketTunnelProvider`) |
| --- | --- | --- |
| **实现形态** | 纯 Rust 核心 + `tun-rs` / `smoltcp`（详见 [YAC-003](YAC-003-TLS-TUN-AUDIT.md)）+ 受控特权 helper（或 `sudo` / `SMAppService` 守护进程） | 必须提供 macOS App Bundle（`.app`）承载内嵌 `.systemextension`（Developer ID 分发）或 `.appex`（Mac App Store），Swift/ObjC 宿主壳 + FFI 桥接 Rust 内核 |
| **Apple 签名与 Entitlement 门槛** | **无需 Apple 审批特殊 Network Extension entitlement**；本地开发与开源自编译即可运行；正式分发仅需常规 Developer ID 签名与公证（Notarization） | **强依赖付费 Apple Developer 账号与受限 entitlement**：Developer ID 分发必须打包为 **System Extension**（TN3134），宿主 App 须具备 `com.apple.developer.system-extension.install` 与 `com.apple.developer.networking.networkextension`（`packet-tunnel`），且须通过公证与正确 Provisioning Profile 匹配 |
| **开源 / AGPL-3.0-only 社区自构建友好度** | **高**：任意用户从源码 `cargo build` 即可在自己机器上完整编译与运行（满足 AGPL 用户自由修改、重新编译与运行的实质自由） | **低**：第三方开源构建者若无付费 Apple Developer 账号与对应 entitlement profile，无法在开启 SIP 的日常 macOS 上激活 System Extension |
| **用户首次授权体验** | 安装/启动 helper 时需一次管理员提权授权（`sudo` 或 `SMAppService` 审批） | 需经过 **System Settings → Privacy & Security** 手动允许 System Extension，再弹窗批准 VPN 配置（无法完全无感知，除非企业 MDM 预置） |
| **防代理回环机制** | 需主动识别物理默认出口接口（`en0` 等），对代理出站 / Bootstrap DNS socket 设置 `IP_BOUND_IF` / `IPV6_BOUND_IF` 或排除路由 | macOS `NEPacketTunnelProvider` 隧道内可通过 `NWConnection` / 绑定接口与 `includedRoutes` / `excludedRoutes` 配合系统网络栈自动隔离 |
| **休眠 / 唤醒 / 网络切换处理** | 需监听 macOS `SystemConfiguration` (`SCDynamicStore`) 默认路由/接口变化，刷新绑定出口接口并重建失效上游连接 | 系统自带 `NEPacketTunnelProvider` 生命周期回调（`sleep` / `wake` / `defaultPath` 变更） |
| **崩溃 / `SIGKILL` / 掉电后的网络恢复** | **最大风险点，必须工程化兜底**：进程被 `SIGKILL` 时 `utun` 接口由内核自动销毁（关联路由随之失效），但此前通过 `scutil` / `networksetup` 修改的系统 DNS 若未恢复会导致“断网” | **原生优势**：System Extension 崩溃或停止时，macOS 系统网络栈自动撤销 VPN 隧道路由与隧道 DNS 设置，不会遗留残破的系统 DNS |

---

## 2. 路线 1（原生 `utun` + Helper）的异常恢复与安全设计要求

如果维护者基于 **CLI 优先、纯 Rust 单语言（ADR-001）与 AGPL 开源可自编译性（ADR-002）** 倾向选择路线 1，则进入 M3 实施前**必须**满足以下硬性恢复与边界设计（缺一不可）：

1. **状态日志（State Journal）与所有权归属校验**：
   - 在修改任何系统 DNS（例如针对指定 Network Service 设置本地 DNS 监听地址）或附加路由前，将原值、目标接口名、操作时间戳、进程 PID 与 Yachiyo 实例标记原子写入持久化状态文件（例如 `/var/db/yachiyo/network-state.json` 或受控目录）。
   - 恢复时**只恢复仍与 Yachiyo 写入标记匹配的条目**；若用户在此期间手动修改了系统 DNS，不得粗暴覆盖用户的新配置（遵守 [ARCHITECTURE.md](ARCHITECTURE.md) §5）。
2. **四类退出场景的确定性恢复路径**：
   - **正常退出（`SIGINT`/`SIGTERM`）**：先还原系统 DNS 与路由 → 排空连接 → 关闭 `utun` → 删除状态日志。
   - **启动中途失败**：每一步系统变更均配对回滚步骤，启动失败立即执行逆序回滚。
   - **`SIGKILL` / 进程崩溃 / 掉电**：`utun` fd 由内核回收；下一次启动（或显式执行 `yachiyo tun recover` 独立恢复子命令）读取残留状态日志，确认原 PID 已不存在后立即执行幂等 `reconcile` 恢复原 DNS/路由。
   - **独立无依赖恢复入口**：提供不依赖完整代理启动的 `yachiyo tun recover`（以及文档化的手工 `networksetup -setdnsservers <Service> empty` 紧急命令），确保即使主程序损坏用户也能 10 秒内恢复联网。
3. **特权最小化边界**：
   - 代理核心数据面（规则求值、协议解析、TLS、DNS 缓存）尽量避免不必要的高权限暴露；若拆分为最小权限 helper，仅由 helper 负责创建 `utun` fd（通过 Unix Domain Socket `SCM_RIGHTS` 移交主进程）及执行受白名单限制的路由/DNS 配置与恢复。

---

## 3. 路线 2（Network Extension）的现实约束总结

依据 Apple TN3134：
- 只要脱离 Mac App Store 通过 GitHub Releases / Homebrew（Developer ID）分发，macOS Packet Tunnel **必须**采用 `.systemextension`，且需要嵌套在 `.app` 包的 `Contents/Library/SystemExtensions/` 目录下由 `OSSystemExtensionManager` 激活。
- 这意味着**纯 CLI 二进制无法直接承载 Network Extension**，必须提前引入 Xcode 工程、Swift/ObjC 容器 App、Apple Developer 付费证书、公证流水线与 Rust-Swift FFI 边界。
- 因此，路线 2 更适合未来拥有独立 macOS GUI App（`D08`）与正式签名发布渠道后作为可选分发形态，而非 `v0.2` CLI 阶段的首选最小闭环。

---

## 4. `D04`（macOS 最低版本与架构支持）建议输入

- **首要架构**：`aarch64-apple-darwin`（macOS arm64，当前开发机与 CI 实测平台）。
- **候选架构**：`x86_64-apple-darwin`（amd64）待具备实机或 CI 交叉编译+运行验证后再正式声明支持，目前不提前承诺。
- **最低 macOS 版本建议**：结合当前 Rust 工具链（`rustc 1.85+` MSRV / 实测 `1.100.1`）与 Apple `SMAppService`（macOS 13+）及 Apple 安全更新周期，建议将 `D04` 候选最低版本定为 **macOS 13 (Ventura) 或 macOS 14 (Sonoma)**（若不依赖 `SMAppService` 仅用 `utun` + `launchd`，可兼容至 Rust 工具链支持下限，但实际验收只覆盖当前可实测的 macOS 版本）。

---

## 5. 待维护者定案的决策问题（`D05` & `D04`）

1. **`D05` 路线选择**：是否接受在 `v0.2`（M3）先采用 **路线 1（原生 `utun` + 最小权限 helper + 持久化状态日志 + `yachiyo tun recover`）** 以保障纯 Rust CLI 与 AGPL 开源可自编译性，并将 Network Extension 延后至未来 GUI App 阶段评估？
2. **实机验证授权**：在 `D05` 定案后，进入 `utun` 实机集成测试前，需由维护者明确授权可受控修改测试机系统路由/DNS（并在单次测试结束自动验证恢复）。
3. **`D04` 最低支持声明**：确认 `v0.2` 是否仅正式声明支持 `macOS 14+ (arm64)`（与当前实测环境一致），将 `amd64` 保持为候选。
