# 决策记录

更新：2026-12-22。accepted 代表已有明确依据；proposed 代表建议；open 代表尚待选择。不能将本文中的建议追溯成此前对话已经做出的决定。

## 1. 当前清单

| ID | 事项 | 状态 | 当前内容 / 结案条件 |
| --- | --- | --- | --- |
| D00 | 名称与首发方向 | accepted | 用户确认暂定名 Yachiyo；沿用此前 macOS 首发方向 |
| D01 / ADR-001 | 实现语言 | accepted | 2026-11-08 用户选定 Rust；未做 Go 对照实验，复核条件见 ADR-001 |
| D02 | 仓库与托管 | accepted | GitHub 公开单仓库 EternalTimes/Yachiyo 已建立 |
| D03 / ADR-002 | 许可证 | accepted | 按用户希望衍生品持续开放源码的方向采用 AGPL-3.0-only；第三方依赖仍逐项检查兼容性 |
| D04 | macOS 最低版本与架构 | open | arm64 优先；最低 OS 和 amd64 支持由 M0 实验与测试资源确定 |
| D05 | macOS TUN 路线 | open | 比较原生虚拟接口 + helper 与 Network Extension，包含分发和异常恢复证据 |
| D06 | 原生配置 | proposed | 版本化 schema，YAML 优先候选；兼容层与核心分开 |
| D07 | v0.1 范围 | proposed | TCP 显式代理、顺序规则、SOCKS5 / Trojan；由任务与互通证据细化。第一个代码切片已确定，见路线图 §3.1 |
| D08 | GUI 与控制 API | open | 首先 CLI；Mihomo API 兼容单独评估，不由配置兼容推导 |
| D09 | fake-IP 与自动策略 | deferred | 真实 IP DNS 与基础指标稳定后评估 |
| D10 | 模型与付费 API | proposed | 优先现有订阅；基于相同任务比较质量、时间与支出，不预设新付费 |
| D11 / ADR-003 | 安全握手、后量子与零弱加密基线 | accepted | 2026-12-22 维护者定案纯 `AGPL-3.0-only` 路线（不追加 §7 OpenSSL 链接例外）：排除 `aws-lc-sys` 与 BoringSSL，采用 `rustls` + `ring` + 纯 Rust `ml-kem`（`X25519MLKEM768`）+ 后续受控 `ClientHello` Profile 补丁，详见 ADR-003 |
| D12 | 外部模块扩展与低损耗通信 | open（边界 accepted） | 2026-12-11 用户确认扩展边界：不引入进程内动态库（`.dylib`/`.so`）插件，私有逆向或存在许可灰区的模块（如 Snell）通过独立外部进程对接且禁止远端订阅拉起本地程序；主内核与附加进程的低损耗传输默认模式（UDS 0-RTT 流头 vs 可选 `SCM_RIGHTS` FD 移交）待 M5/M6 实测基准后定案 |

## 2. ADR-001：语言与运行时

状态：accepted；日期：2026-11-08；负责人：项目维护者。

背景：项目需要协议生态、稳定转发、macOS 适配和后续跨平台。当前为单人配合 AI 开发，应同时衡量维护成本与可验证的性能。

候选：Go；Rust。初稿建议以 Go 作为首个原型语言，并以 Go / Rust 对照实验决定。

决定：采用 Rust，单语言实现。依据为用户在 2026-11-08 的选择：直接选 Rust，第一个功能就是 Rust 版「SOCKS5 / HTTP CONNECT → DIRECT」，实测只用于验证，不用于对比。原计划的 Go / Rust 对照实验取消，YAC-002 改为 Rust 验证原型。

已知代价：
- 没有对照数据，不能据此宣称 Rust 比 Go 更省内存、更快或开发更快；后续性能结论只描述 Rust 实现本身的实测结果。
- 初稿以 Go 为首选的理由（协议生态、迭代速度、减少跨语言边界）没有经过实验否定；该决定是在缺少对照证据的情况下作出的取舍。
- 用户态 TCP/IP 栈、协议实现等关键依赖的可用性尚未核查（YAC-003），可能需要自行补齐更多实现。

复核条件：出现以下任一情况时重新评估，并在本节记录证据：
1. YAC-003 / YAC-004 发现 TUN 路线或首发协议所需的关键 Rust 依赖不可用、维护停滞，或许可证与 AGPL-3.0-only 不兼容，且自行实现的代价不可接受。
2. M2 / M3 的资源或稳定性门槛因语言或运行时原因无法达到。
3. 维护和测试成本明显超出单人配合 AI 的承受范围。

工具链与布局（第一个切片实施时落地并验证，以下为已确定方向）：
- 使用 stable 工具链，以 `rust-toolchain.toml` 固定具体版本。Rust 安全修复只针对最新 stable，固定的版本需要随之升级；具体版本号在实施时查证。本机 2026-11-08 观察到 Homebrew 安装的 rustc 1.99.1（aarch64-apple-darwin），这不代表最终固定的版本。[Rust 安全政策](https://www.rust-lang.org/policies/security)。
- 采用 Cargo workspace：`crates/yachiyo-core`（连接契约、转发、出站），`crates/yachiyo-inbound`（SOCKS5 / HTTP CONNECT 入站），`yachiyo-cli`（二进制入口）。core 不依赖任何入站协议实现。
- 候选直接依赖：tokio（异步运行时）、clap（CLI 参数）、tracing（日志）、thiserror（库错误类型）、anyhow（仅限 CLI）。引入时逐项记录版本、许可证与用途，并核对与 AGPL-3.0-only 的组合关系，不以本列表代替审查。
- 构建与检查命令为 `cargo fmt --check`、`cargo clippy -- -D warnings`、`cargo test`，在第一个切片中验证后写入 CONTRIBUTING 与 CI。

## 3. ADR-002：衍生版本保持开放源码

状态：accepted；日期：2026-10-31。

依据：用户在比较 GPL / AGPL 后明确表示：“我更希望如果未来有衍生品，大家都能保持开放代码”。选择 GNU AGPL version 3；具体版本写法采用 AGPL-3.0-only，避免未经再次决策即授权改用未知的未来版本。

范围：项目原创代码、配置示例与配套文档；单独声明的第三方内容继续按原许可处理。当前没有已引入的代码依赖，兼容性审查随依赖引入进行。

取舍：覆盖分发衍生作品和修改后提供远程网络交互的源码提供义务，允许商业使用；闭源嵌入受覆盖程序的空间更小。不能由此保证所有外围程序都受 AGPL 覆盖，也不要求私人自用的修改一律公开。详见 [LICENSING.md](LICENSING.md)。

实施：根目录保留完整 LICENSE；后续源码标记 SPDX；发布提供与产物匹配的对应源码；设计适合代理用户的源码获取入口。第三方代码、GPLv3 组合以及独立程序边界按实际许可和组合方式审查。

复核：新增核心依赖、改变打包边界或未来考虑另行授权时复核全部权利来源，不能只修改根目录 LICENSE 就替他人贡献或第三方代码改换许可。

## 4. ADR-003：纯 `AGPL-3.0-only` 下的 TLS、后量子与握手引擎路线

状态：accepted；日期：2026-12-22；负责人：项目维护者。

问题与约束：
- Yachiyo 需要全栈禁用弱加密（默认仅 TLS 1.3 AEAD，显式 opt-in 现代 ECDHE+AEAD TLS 1.2）、支持后量子混合密钥交换（`X25519MLKEM768`）及后续主流软件（Chrome / Safari）握手对齐。
- 同时必须严格遵守 ADR-002 的纯粹 `AGPL-3.0-only` 许可证边界，避免引入旧版 OpenSSL / SSLeay 四句式广告条款。

候选及取舍：
1. `rustls + aws-lc-rs`（`aws-lc-sys`）或 `boring2` / BoringSSL：开箱支持 `X25519MLKEM768`（BoringSSL 亦支持精细指纹控制），但经 `YAC-003` 实地核查，两者底层均包含受旧版 `OpenSSL` / `SSLeay` 广告条款覆盖的文件，与纯 `AGPL-3.0-only` 冲突（除非为项目追加 AGPLv3 §7 链接例外），且引入 CMake / C++ / bindgen 交叉编译负担。
2. OpenSSL 3.5+ LTS（`Apache-2.0`）：许可完全兼容且原生内置 `X25519MLKEM768` / `ML-DSA`，但引入 C FFI 复杂度且无法直接满足 Chrome 级 `ClientHello` 扩展编排需求。
3. **`rustls` + `ring` + 纯 Rust `ml-kem`（`SupportedKxGroup`）+ 后续极简受控 `ClientHello` Profile 补丁**：全部依赖均为 `MIT` / `Apache-2.0` / `ISC` 宽松许可，100% 兼容纯 `AGPL-3.0-only`（零例外），保持纯 Rust 单语言与轻量构建链；可通过 `X25519MLKEM768` 与独立服务端（如 Go 1.26 / Xray）互通，并在 M4 后续按 Go `uTLS` 同款思路在受控 `ClientHello` 编码层对齐 Chrome / Safari 指纹及支持 REALITY。

实验、官方资料与测试证据：
- 见 [YAC-003-TLS-TUN-AUDIT.md](YAC-003-TLS-TUN-AUDIT.md) 对 `aws-lc-sys` SPDX 表达式、BoringSSL 许可条款、`ring 0.17.14` 逐文件审计、`rustls 0.23.46` `SupportedKxGroup` 接口与 RustCrypto `ml-kem`（`Apache-2.0 OR MIT`，MSRV 1.85）的核查记录。

决定与适用范围：
- 接受候选 3：坚持纯粹 `AGPL-3.0-only`（不追加 §7 OpenSSL 链接例外），明确禁止在主工作区引入 `aws-lc-sys` 或 BoringSSL；使用 `rustls`（`ring` provider）+ 纯 Rust `ml-kem` 实现 `X25519MLKEM768` 后量子混合密钥交换，并作为 M4 握手对齐与 REALITY 的统一密码学基础。

已知代价：
- 上游 `rustls` 不接受浏览器指纹模拟 PR，因此后续落地 Chrome / Safari `ClientHello` Profile 时需维护一层尽量薄的 `ClientHello` 序列化补丁，并在上游 `rustls` 发布安全修复时及时同步。
- 纯 Rust ML-KEM 在无手写汇编加速的平台上密钥封装耗时略高于 `aws-lc-rs`，需在 M4 基准中如实测量并记录。

迁移、回退与复核条件：
- 若纯 Rust `ml-kem` 出现严重安全漏洞或维护停滞，可无缝切换至同样兼容 `AGPL-3.0-only` 的 `libcrux-ml-kem`（`Apache-2.0`）；仅在未来维护者明确决定引入 §7 链接例外时才重新评估 `aws-lc-rs` / BoringSSL。

受影响文档及任务：`YAC-003`、[YAC-003-TLS-TUN-AUDIT.md](YAC-003-TLS-TUN-AUDIT.md)、[DEPENDENCIES.md](DEPENDENCIES.md)、M4 后量子与握手对齐任务。

## 5. ADR 模板

```text
编号与标题：
状态 / 日期 / 负责人：
问题与约束：
候选及取舍：
实验、官方资料与测试证据：
决定与适用范围：
已知代价：
迁移、回退与复核条件：
受影响文档及任务：
```

## 6. 初稿变更记录

- 2026-10-31：建立项目原则、架构、开发与 AI 规则、CI、安全发布基线、里程碑与任务队列。未实施代码或改变系统网络；待决策事项保留原状态。
- 2026-10-31：记录衍生版本持续开放源码的用户偏好，接受 ADR-002，采用 AGPL-3.0-only 并加入 LICENSE 与许可证说明。
- 2026-11-08：经用户访谈接受 ADR-001，采用 Rust，取消 Go / Rust 对照实验；在路线图中确定第一个代码切片（SOCKS5 / HTTP CONNECT → DIRECT，mixed 端口 127.0.0.1:18484）。本次只修改文档，未写代码。
- 2026-12-11：补充总路线规划（v0.1 → v1.0），记录 D11（主流软件对齐握手、后量子与零弱加密原则，底层 TLS 引擎待 `YAC-003` 实测与许可审查定案）与 D12（排除进程内动态库插件、预留独立外部进程低损耗扩展接口，传输默认模式待 M5/M6 实测定案）。本次仅更新规划文档，未改动代码或系统设置。
- 2026-12-22：接受 ADR-003（`D11`），正式确立纯 `AGPL-3.0-only`（无 §7 OpenSSL 链接例外）的 `rustls` + `ring` + 纯 Rust `ml-kem`（`X25519MLKEM768`）与受控 `ClientHello` 补丁路线；`D05`（macOS TUN）继续保持 `open`。
