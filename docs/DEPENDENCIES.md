<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 第三方依赖与 AGPL-3.0-only 许可证合规审计

决策与依据参考：ADR-001（语言与运行时，见 [DECISIONS.md](DECISIONS.md) §2）、ADR-002（开源许可证，见 [DECISIONS.md](DECISIONS.md) §3）、ADR-003（纯 `AGPL-3.0-only` TLS / 后量子密码引擎路线，见 [DECISIONS.md](DECISIONS.md) §4）、[LICENSING.md](LICENSING.md)。  
审计日期：2026-12-22；基准版本：Yachiyo `0.1.0-alpha.0`（M4.1–M4.3：安全警报清零 + 纯 Rust `X25519MLKEM768` 后量子 TLS + Shadowsocks AEAD/AEAD-2022 + VLESS + WebSocket）。

---

## 1. 审计背景与合规原则

根据 Project Yachiyo 核心规范（[PROJECT.md](PROJECT.md) 及 [LICENSING.md](LICENSING.md) §4）与 ADR-003，本项目原创代码、配置示例与配套文档严格采用 **纯粹的 GNU Affero General Public License version 3 only**（SPDX 标识：`AGPL-3.0-only`，**不添加** AGPLv3 §7 OpenSSL 例外条款）。

在 Rust Cargo workspace 中引入第三方代码或根证书数据依赖时，执行前置与持续许可证审查，确保：
1. **组合合法性**：第三方依赖的许可证必须与纯 `AGPL-3.0-only` 兼容，允许以静态链接或源码/数据内联形式组合到受 `AGPL-3.0-only` 约束的最终二进制（`yachiyo`）中，且不违反原许可条款。
2. **严禁不兼容组件**：严禁引入 `aws-lc-sys` / `aws-lc-fips-sys` / BoringSSL（含旧版 OpenSSL/SSLeay 四句式广告条款）、商业排他（Commons Clause、BSL）、网络服务排他（SSPL）或 GPLv2-only 组件。
3. **保留原版权声明与许可文本**：宽松型许可证（MIT、Apache-2.0、ISC、BSD-3-Clause、CC0-1.0、MIT-0、Unlicense、Unicode-3.0）及开放数据许可（CDLA-Permissive-2.0）要求在分发副本或对应数据时保留原作者版权声明、免责声明或许可正文。
4. **满足 AGPL-3.0 第 13 条网络交互要求**：所有被依赖组件必须允许随对应源码无附加限制地向公众提供。

---

## 2. 审计结论总览（M4.1–M4.3 状态）

经过对根目录 `Cargo.toml`、`Cargo.lock` 以及 4 个 workspace 子包（`yachiyo-core`、`yachiyo-inbound`、`yachiyo-cli`、`yachiyo-e2e`）的核查：

- **安全警报清零（Dependabot Alerts #1–#8）**：已将 `rustls` 升级锁定至 `0.23.49`（修复补丁基线 `>= 0.23.46`）、`rustls-webpki` 升级锁定至 `0.103.17`（修复补丁基线 `>= 0.103.13`，含高危 `GHSA-82j2-j2ch-gfr8`）、`rustls-pki-types` 升级至 `1.16.0`。
- **直接生产依赖（Direct Production Dependencies）**：16 个（`tokio`、`tracing`、`tracing-subscriber`、`clap`、`thiserror`、`serde`、`serde_yml`、`rustls`、`tokio-rustls`、`rustls-pki-types`、`webpki-roots`、`ring`、`ml-kem`、`blake3`、`aes`、`chacha20poly1305`；RFC 6455 WebSocket 传输、Trojan SHA-224 与 VLESS v0 协议均采用纯 Rust 零新增外部依赖实现）。
- **直接测试专用依赖（Direct E2E Test Dependencies，仅 `tests/Cargo.toml`，不进入发布二进制）**：`libc`（以及复用工作区已声明的 `tokio`、`rustls`、`tokio-rustls`、`rustls-pki-types`、`ring`）。
- **解析锁定的第三方包条目总数（Total Third-Party Lockfile Packages）**：106 个（对应 105 个唯一 crate 名称，其中平台条件依赖 `windows-sys` 同时锁定 `0.52.0` 与 `0.61.2`；连同 4 个内部 workspace 包，全图共 110 个包）。
- **许可证类型分布（共 106 项）**：
  - `MIT OR Apache-2.0` / `Apache-2.0 OR MIT`：84 个（`MIT OR Apache-2.0` 65 个 + `Apache-2.0 OR MIT` 19 个）
  - `MIT`：10 个（`tokio`、`tokio-macros`、`tracing`、`tracing-core`、`tracing-subscriber`、`bytes`、`mio`、`matchers`、`nu-ansi-term`、`sharded-slab`）
  - `Unlicense OR MIT`：2 个（`aho-corasick`、`memchr`）
  - `ISC`：2 个（`rustls-webpki`、`untrusted`）
  - `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception`：1 个（`blake3`）
  - `CC0-1.0 OR MIT-0 OR Apache-2.0`：1 个（`constant_time_eq`）
  - `Apache-2.0 AND ISC`：1 个（`ring 0.17.14`）
  - `Apache-2.0 OR ISC OR MIT`：1 个（`rustls 0.23.49`）
  - `BSD-3-Clause`：1 个（`subtle`）
  - `(MIT OR Apache-2.0) AND Unicode-3.0`：1 个（`unicode-ident`）
  - `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`：1 个（`wasi`）
  - `CDLA-Permissive-2.0`：1 个（`webpki-roots`）
- **合规评定**：**100% 审计通过**。依赖树中 **零 `aws-lc-sys`、零 BoringSSL、零旧版 OpenSSL/SSLeay 广告条款**；全部 106 个第三方锁定包均采用 FSF 认可与纯 `AGPL-3.0-only` 兼容的宽松自由软件许可证或宽松开放数据许可证。

---

## 3. 工作区直接依赖逐项审查详表

| 依赖名称 | 声明版本约束 | 锁定版本 (`Cargo.lock`) | SPDX 许可证 | 引入模块及启用特性 | 项目内核心用途 | AGPL-3.0-only 兼容性与依据 |
|---|---|---|---|---|---|---|
| **tokio** | `^1.43` | `1.54.1` | `MIT` | `yachiyo-core` (`net`, `io-util`, `time`, `sync`, `rt`, `macros`)<br>`yachiyo-inbound` (`net`, `io-util`, `time`, `sync`)<br>`yachiyo-cli` (`rt-multi-thread`, `net`, `io-util`, `time`, `sync`, `signal`, `macros`)<br>`yachiyo-e2e` (`rt-multi-thread`, `net`, `io-util`, `time`, `sync`, `process`, `macros`) | 异步运行时内核、TCP / UDP / Unix Socket 监听与拨号、定时器、并发控制及信号监听 | **完全兼容**（MIT）。 |
| **tracing** | `^0.1` | `0.1.44` | `MIT` | `yachiyo-core`, `yachiyo-inbound`, `yachiyo-cli` (`std`) | 结构化诊断与事件埋点；严格遵守零载荷日志策略 | **完全兼容**（MIT）。 |
| **tracing-subscriber** | `^0.3` | `0.3.23` | `MIT` | `yachiyo-cli` (`fmt`, `env-filter`, `ansi`) | 日志过滤与终端格式化订阅器 | **完全兼容**（MIT）。 |
| **clap** | `^4.5` | `4.6.7` | `MIT OR Apache-2.0` | `yachiyo-cli` (`derive`, `std`, `help`, `usage`) | CLI 参数与诊断子命令解析 | **完全兼容**（MIT / Apache-2.0）。 |
| **thiserror** | `^2.0` | `2.0.21` | `MIT OR Apache-2.0` | `yachiyo-core`, `yachiyo-inbound`, `yachiyo-cli` | 强类型错误枚举 | **完全兼容**（MIT / Apache-2.0）。 |
| **serde** | `^1.0` | `1.0.229` | `MIT OR Apache-2.0` | `yachiyo-core` (`derive`) | 原生配置 schema 反序列化与 `deny_unknown_fields` 严格校验 | **完全兼容**（MIT / Apache-2.0）。 |
| **serde_yml** | `^0.0.13` | `0.0.13` | `MIT OR Apache-2.0` | `yachiyo-core` | 原生 YAML 配置解析（配合前置体积/嵌套/别名防护） | **完全兼容**（MIT / Apache-2.0）。 |
| **rustls** | `^0.23.46` | `0.23.49` | `Apache-2.0 OR ISC OR MIT` | `yachiyo-core` (`ring`, `std`, `tls12`)<br>`yachiyo-e2e` (dev, 同上) | Trojan / VLESS / DoT / DoH 现代 TLS 1.3 客户端协议栈（修复全部 8 项 rustls/webpki 漏洞警报） | **完全兼容**（三选一宽松许可）。 |
| **tokio-rustls** | `^0.26` | `0.26.2` | `MIT OR Apache-2.0` | `yachiyo-core` (`ring`, `tls12`)<br>`yachiyo-e2e` (dev, 同上) | 将 `rustls` 连接器适配为 Tokio `AsyncRead` / `AsyncWrite` 流 | **完全兼容**（MIT / Apache-2.0）。 |
| **rustls-pki-types** | `^1` | `1.16.0` | `MIT OR Apache-2.0` | `yachiyo-core` (`std`)<br>`yachiyo-e2e` (dev, `std`) | TLS `ServerName`、`CertificateDer` 与私钥基础类型 | **完全兼容**（MIT / Apache-2.0）。 |
| **webpki-roots** | `^0.26` | `0.26.10` | `CDLA-Permissive-2.0` | `yachiyo-core` | Mozilla CA 根证书信任锚静态数据集 | **完全兼容**（见 §4.3）。 |
| **ring** | `^0.17` | `0.17.14` | `Apache-2.0 AND ISC` | `yachiyo-core` (`std`)<br>`yachiyo-e2e` (dev, `std`) | TLS 底层密码学原语、CSPRNG、HKDF-SHA1、AES-GCM / ChaCha20-Poly1305、WebSocket SHA-1 Accept 与 X25519 密钥交换 | **完全兼容**（见 §4.2，无旧版 OpenSSL 广告条款）。 |
| **ml-kem** | `^0.3` | `0.3.8` | `Apache-2.0 OR MIT` | `yachiyo-core` (`alloc`, `zeroize`) | 纯 Rust FIPS 203 ML-KEM-768，与 `ring::X25519` 组合实现 TLS 1.3 `X25519MLKEM768` 后量子混合密钥交换（ADR-003） | **完全兼容**（Apache-2.0 / MIT，全传递依赖均为宽松许可）。 |
| **blake3** | `^1.8` | `1.8.9` | `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` | `yachiyo-core` (`std`) | Shadowsocks AEAD-2022（SIP022）会话子密钥派生（`derive_key`） | **完全兼容**（CC0-1.0 / Apache-2.0）。 |
| **aes** | `^0.9` | `0.9.4` | `MIT OR Apache-2.0` | `yachiyo-core` (`zeroize`) | Shadowsocks AEAD-2022（SIP022）UDP 独立包头 AES-128/256-ECB 块加密 | **完全兼容**（MIT / Apache-2.0）。 |
| **chacha20poly1305** | `^0.11` | `0.11.0` | `Apache-2.0 OR MIT` | `yachiyo-core` (`alloc`) | Shadowsocks AEAD-2022（`2022-blake3-chacha20-poly1305`）UDP 24 字节 nonce `XChaCha20-Poly1305` 加密 | **完全兼容**（Apache-2.0 / MIT）。 |
| **libc** | `^0.2` | `0.2.191` | `MIT OR Apache-2.0` | `yachiyo-e2e`（测试专用） | 端到端测试向子进程发送 `SIGINT` / `SIGTERM` / `SIGHUP` 信号 | **完全兼容**（MIT / Apache-2.0）。 |

---

## 4. AGPL-3.0-only 许可证组合与专项法律核查

### 4.1 宽松软件许可（MIT / Apache-2.0 / ISC / BSD-3-Clause / CC0-1.0 / MIT-0）组合机制
- **MIT、ISC、CC0-1.0、MIT-0、Unlicense**：极简宽松许可或公有领域放弃条款，允许无限制静态链接、修改与再分发。组合进 `AGPL-3.0-only` 作品时整体遵循 `AGPL-3.0-only`。
- **BSD-3-Clause（`subtle`）**：修订版三句式 BSD 许可（无 4-clause 广告条款），FSF 确认与 GPLv3 / AGPLv3 完全兼容。
- **Apache-2.0**：专利授权与终止条款受 GNU AGPLv3 第 7 条明确接纳，FSF 官方确认为与 AGPLv3 完全兼容。

### 4.2 `ring 0.17.14` 与纯 Rust 后量子组合核查（ADR-003）
- `ring 0.17.14` 的 SPDX 声明为 **`Apache-2.0 AND ISC`**，已彻底清除旧版 OpenSSL/SSLeay 广告条款。
- 新增 `ml-kem 0.3.8`（RustCrypto 纯 Rust FIPS 203 实现）、`blake3 1.8.9`、`aes 0.9.4`、`chacha20poly1305 0.11.0` 及其全部传递依赖均为 `MIT OR Apache-2.0` / `Apache-2.0 OR MIT` / `CC0-1.0` 宽松许可，完全避免引入 `aws-lc-sys` 与 BoringSSL。

### 4.3 `webpki-roots 0.26.10`（`CDLA-Permissive-2.0`）核查
- `webpki-roots` 采用 **CDLA-Permissive-2.0**，第 3.1 条明确不对使用数据生成的编译产物施加限制；发布归档时在 `THIRD_PARTY_LICENSES` 中附带其协议文本即可履行全部义务。

---

## 5. `Cargo.lock` 全量第三方依赖审计清单（106 项）

以下为当前工作区 `Cargo.lock` 解析出的全部 106 个第三方包条目（由 `cargo metadata` 导出，按名称与版本排序）：

| # | Crate 名称 | 锁定版本 | SPDX 标识 | 兼容性判定 |
|---|---|---|---|---|
| 1 | `aead` | `0.6.1` | `MIT OR Apache-2.0` | 兼容 |
| 2 | `aes` | `0.9.4` | `MIT OR Apache-2.0` | 兼容 |
| 3 | `aho-corasick` | `1.1.5` | `Unlicense OR MIT` | 兼容 |
| 4 | `anstyle` | `1.0.14` | `MIT OR Apache-2.0` | 兼容 |
| 5 | `arrayvec` | `0.7.9` | `MIT OR Apache-2.0` | 兼容 |
| 6 | `autocfg` | `1.5.2` | `Apache-2.0 OR MIT` | 兼容 |
| 7 | `base64ct` | `1.8.3` | `Apache-2.0 OR MIT` | 兼容 |
| 8 | `blake3` | `1.8.9` | `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` | 兼容 |
| 9 | `block-buffer` | `0.12.3` | `MIT OR Apache-2.0` | 兼容 |
| 10 | `bytes` | `1.12.1` | `MIT` | 兼容 |
| 11 | `cc` | `1.2.21` | `MIT OR Apache-2.0` | 兼容（编译期） |
| 12 | `cfg-if` | `1.0.5` | `MIT OR Apache-2.0` | 兼容 |
| 13 | `chacha20` | `0.10.2` | `MIT OR Apache-2.0` | 兼容 |
| 14 | `chacha20poly1305` | `0.11.0` | `Apache-2.0 OR MIT` | 兼容 |
| 15 | `cipher` | `0.5.3` | `MIT OR Apache-2.0` | 兼容 |
| 16 | `clap` | `4.6.7` | `MIT OR Apache-2.0` | 兼容 |
| 17 | `clap_builder` | `4.6.7` | `MIT OR Apache-2.0` | 兼容 |
| 18 | `clap_derive` | `4.6.7` | `MIT OR Apache-2.0` | 兼容（编译期） |
| 19 | `clap_lex` | `1.1.1` | `MIT OR Apache-2.0` | 兼容 |
| 20 | `cmov` | `0.5.4` | `Apache-2.0 OR MIT` | 兼容 |
| 21 | `const-oid` | `0.10.3` | `Apache-2.0 OR MIT` | 兼容 |
| 22 | `constant_time_eq` | `0.6.2` | `CC0-1.0 OR MIT-0 OR Apache-2.0` | 兼容 |
| 23 | `cpubits` | `0.1.1` | `MIT OR Apache-2.0` | 兼容 |
| 24 | `cpufeatures` | `0.3.2` | `MIT OR Apache-2.0` | 兼容 |
| 25 | `crypto-common` | `0.2.2` | `MIT OR Apache-2.0` | 兼容 |
| 26 | `ctutils` | `0.4.9` | `Apache-2.0 OR MIT` | 兼容 |
| 27 | `der` | `0.8.3` | `Apache-2.0 OR MIT` | 兼容 |
| 28 | `digest` | `0.11.3` | `MIT OR Apache-2.0` | 兼容 |
| 29 | `equivalent` | `1.0.3` | `Apache-2.0 OR MIT` | 兼容 |
| 30 | `errno` | `0.3.14` | `MIT OR Apache-2.0` | 兼容 |
| 31 | `getrandom` | `0.2.16` | `MIT OR Apache-2.0` | 兼容 |
| 32 | `hashbrown` | `0.17.1` | `MIT OR Apache-2.0` | 兼容 |
| 33 | `heck` | `0.5.0` | `MIT OR Apache-2.0` | 兼容（编译期） |
| 34 | `hybrid-array` | `0.4.16` | `MIT OR Apache-2.0` | 兼容 |
| 35 | `indexmap` | `2.14.2` | `Apache-2.0 OR MIT` | 兼容 |
| 36 | `inout` | `0.2.6` | `MIT OR Apache-2.0` | 兼容 |
| 37 | `keccak` | `0.2.4` | `Apache-2.0 OR MIT` | 兼容 |
| 38 | `kem` | `0.3.0` | `Apache-2.0 OR MIT` | 兼容 |
| 39 | `lazy_static` | `1.5.1` | `MIT OR Apache-2.0` | 兼容 |
| 40 | `libc` | `0.2.191` | `MIT OR Apache-2.0` | 兼容 |
| 41 | `matchers` | `0.2.0` | `MIT` | 兼容 |
| 42 | `memchr` | `2.8.3` | `Unlicense OR MIT` | 兼容 |
| 43 | `mio` | `1.2.4` | `MIT` | 兼容 |
| 44 | `ml-kem` | `0.3.8` | `Apache-2.0 OR MIT` | 兼容 |
| 45 | `module-lattice` | `0.2.7` | `Apache-2.0 OR MIT` | 兼容 |
| 46 | `noyalib` | `0.0.5` | `MIT OR Apache-2.0` | 兼容 |
| 47 | `nu-ansi-term` | `0.50.3` | `MIT` | 兼容 |
| 48 | `num-traits` | `0.2.19` | `MIT OR Apache-2.0` | 兼容 |
| 49 | `once_cell` | `1.21.4` | `MIT OR Apache-2.0` | 兼容 |
| 50 | `pin-project-lite` | `0.2.17` | `Apache-2.0 OR MIT` | 兼容 |
| 51 | `pkcs8` | `0.11.0` | `Apache-2.0 OR MIT` | 兼容 |
| 52 | `poly1305` | `0.9.1` | `Apache-2.0 OR MIT` | 兼容 |
| 53 | `proc-macro2` | `1.0.107` | `MIT OR Apache-2.0` | 兼容（编译期） |
| 54 | `quote` | `1.0.47` | `MIT OR Apache-2.0` | 兼容（编译期） |
| 55 | `rand_core` | `0.10.1` | `MIT OR Apache-2.0` | 兼容 |
| 56 | `regex-automata` | `0.4.18` | `MIT OR Apache-2.0` | 兼容 |
| 57 | `regex-syntax` | `0.8.11` | `MIT OR Apache-2.0` | 兼容 |
| 58 | `ring` | `0.17.14` | `Apache-2.0 AND ISC` | 兼容（见 §4.2） |
| 59 | `rustc-hash` | `2.1.3` | `Apache-2.0 OR MIT` | 兼容 |
| 60 | `rustls` | `0.23.49` | `Apache-2.0 OR ISC OR MIT` | 兼容 |
| 61 | `rustls-pki-types` | `1.16.0` | `MIT OR Apache-2.0` | 兼容 |
| 62 | `rustls-webpki` | `0.103.17` | `ISC` | 兼容 |
| 63 | `rustversion` | `1.0.23` | `MIT OR Apache-2.0` | 兼容（编译期） |
| 64 | `serde` | `1.0.229` | `MIT OR Apache-2.0` | 兼容 |
| 65 | `serde_core` | `1.0.229` | `MIT OR Apache-2.0` | 兼容 |
| 66 | `serde_derive` | `1.0.229` | `MIT OR Apache-2.0` | 兼容（编译期） |
| 67 | `serde_yml` | `0.0.13` | `MIT OR Apache-2.0` | 兼容 |
| 68 | `sha3` | `0.12.0` | `MIT OR Apache-2.0` | 兼容 |
| 69 | `shake` | `0.1.0` | `MIT OR Apache-2.0` | 兼容 |
| 70 | `sharded-slab` | `0.1.7` | `MIT` | 兼容 |
| 71 | `shlex` | `1.3.0` | `MIT OR Apache-2.0` | 兼容（编译期） |
| 72 | `signal-hook-registry` | `1.4.8` | `MIT OR Apache-2.0` | 兼容 |
| 73 | `smallvec` | `1.16.5` | `MIT OR Apache-2.0` | 兼容 |
| 74 | `socket2` | `0.6.5` | `MIT OR Apache-2.0` | 兼容 |
| 75 | `spki` | `0.8.1` | `Apache-2.0 OR MIT` | 兼容 |
| 76 | `sponge-cursor` | `0.1.0` | `MIT OR Apache-2.0` | 兼容 |
| 77 | `subtle` | `2.6.1` | `BSD-3-Clause` | 兼容 |
| 78 | `syn` | `3.0.10` | `MIT OR Apache-2.0` | 兼容（编译期） |
| 79 | `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | 兼容 |
| 80 | `thiserror-impl` | `2.0.21` | `MIT OR Apache-2.0` | 兼容（编译期） |
| 81 | `thread_local` | `1.1.10` | `MIT OR Apache-2.0` | 兼容 |
| 82 | `tokio` | `1.54.1` | `MIT` | 兼容 |
| 83 | `tokio-macros` | `2.7.2` | `MIT` | 兼容（编译期） |
| 84 | `tokio-rustls` | `0.26.2` | `MIT OR Apache-2.0` | 兼容 |
| 85 | `tracing` | `0.1.44` | `MIT` | 兼容 |
| 86 | `tracing-core` | `0.1.36` | `MIT` | 兼容 |
| 87 | `tracing-subscriber` | `0.3.23` | `MIT` | 兼容 |
| 88 | `typenum` | `1.20.1` | `MIT OR Apache-2.0` | 兼容 |
| 89 | `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | 兼容（编译期） |
| 90 | `universal-hash` | `0.6.1` | `MIT OR Apache-2.0` | 兼容 |
| 91 | `untrusted` | `0.9.0` | `ISC` | 兼容 |
| 92 | `wasi` | `0.11.1+wasi-snapshot-preview1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 兼容（目标平台条件依赖） |
| 93 | `webpki-roots` | `0.26.10` | `CDLA-Permissive-2.0` | 兼容（见 §4.3） |
| 94 | `windows-link` | `0.2.1` | `MIT OR Apache-2.0` | 兼容（Windows 条件依赖） |
| 95 | `windows-sys` | `0.52.0` | `MIT OR Apache-2.0` | 兼容（Windows 条件依赖） |
| 96 | `windows-sys` | `0.61.2` | `MIT OR Apache-2.0` | 兼容（Windows 条件依赖） |
| 97 | `windows-targets` | `0.52.6` | `MIT OR Apache-2.0` | 兼容（Windows 条件依赖） |
| 98 | `windows_aarch64_gnullvm` | `0.52.6` | `MIT OR Apache-2.0` | 兼容（Windows 条件依赖） |
| 99 | `windows_aarch64_msvc` | `0.52.6` | `MIT OR Apache-2.0` | 兼容（Windows 条件依赖） |
| 100 | `windows_i686_gnu` | `0.52.6` | `MIT OR Apache-2.0` | 兼容（Windows 条件依赖） |
| 101 | `windows_i686_gnullvm` | `0.52.6` | `MIT OR Apache-2.0` | 兼容（Windows 条件依赖） |
| 102 | `windows_i686_msvc` | `0.52.6` | `MIT OR Apache-2.0` | 兼容（Windows 条件依赖） |
| 103 | `windows_x86_64_gnu` | `0.52.6` | `MIT OR Apache-2.0` | 兼容（Windows 条件依赖） |
| 104 | `windows_x86_64_gnullvm` | `0.52.6` | `MIT OR Apache-2.0` | 兼容（Windows 条件依赖） |
| 105 | `windows_x86_64_msvc` | `0.52.6` | `MIT OR Apache-2.0` | 兼容（Windows 条件依赖） |
| 106 | `zeroize` | `1.9.2` | `Apache-2.0 OR MIT` | 兼容 |

---

## 6. 后续维护与发布合规流程

为持续保持纯 `AGPL-3.0-only` 合规与供应链安全，执行以下约束：

1. **新依赖引入审查标准**：
   - 任何修改 `Cargo.toml` 引入新依赖的提交，必须核查其版本、SPDX 标识及上游 `LICENSE` 正文，并同步更新本台账。
   - 严禁引入 `aws-lc-sys`、BoringSSL、旧版 OpenSSL/SSLeay 广告条款、SSPL 或 GPLv2-only 组件。
2. **发布归档材料准备**：
   - 构建正式发布产物时，提取所有依赖项的版权声明与许可正文，形成 `THIRD_PARTY_LICENSES` 随二进制一同打包分发。
3. **网络用户源码入口**：
   - 按照 [LICENSING.md](LICENSING.md) §3，发布版本须明确对应精确 Git 标签 / Commit 与构建材料，履行 `AGPL-3.0-only` 第 13 条合规承诺。
