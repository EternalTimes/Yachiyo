# 原生配置 Schema 说明（YAC-005）

状态：v0.1 最小原生 schema（`schema_version: 1`）。

## 1. 格式与安全限制

- 格式：YAML（UTF-8）。
- 文件体积上限：1 MiB（`1048576` 字节）。
- 禁止使用 YAML 锚点与别名（`&anchor` / `*alias`），防止别名展开炸弹。
- 嵌套深度上限：16 层。
- 规则数量上限：`10000` 条。
- 严格字段校验：所有配置结构体均启用 `deny_unknown_fields`，任何未定义或尚未支持的字段都会直接报错，不会静默忽略。
- 禁止执行配置内脚本。

## 2. 顶层字段

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `schema_version` | `u32` | 是 | — | 当前仅支持 `1` |
| `listeners` | object | 否 | `mixed: 127.0.0.1:18484`, `allow_lan: false` | 监听端点配置 |
| `timeouts` | object | 否 | `10 / 10 / 300 / 60 / 5` 秒 | 超时配置 |
| `limits` | object | 否 | `max_connections: 1024`, `max_udp_sessions: 1024` | 资源与并发限制 |
| `logging` | object | 否 | `level: "info"` | 日志级别配置 |
| `dns` | object | 否 | 省略时沿用系统解析器 | 独立 DNS 解析策略（M3.2，真实 IP 模式） |
| `outbounds` | `Map<string, object>` | 否 | `{}` | 命名出站节点定义（键为策略名） |
| `rule_providers` | `Map<string, object>` | 否 | `{}` | 命名规则集提供者（`file` / 受控 `https`） |
| `rules` | `Vec<string>` | 是 | — | 顺序规则列表，末尾必须为 `MATCH,<POLICY>` |

### `listeners`

| 字段 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `mixed` | `SocketAddr`（可选） | 当 `mixed`/`socks`/`http` 均未设置时为 `127.0.0.1:18484` | 首字节嗅探混合端口（`0x05` 为 SOCKS5，其余按 HTTP CONNECT / 普通 HTTP 代理转发处理） |
| `socks` | `SocketAddr`（可选） | `null` | 独立 SOCKS5（TCP CONNECT + UDP ASSOCIATE）监听端点 |
| `http` | `SocketAddr`（可选） | `null` | 独立 HTTP（CONNECT 隧道 + 绝对 URI 普通 HTTP 转发）监听端点 |
| `allow_lan` | `bool` | `false` | 为 `false` 时拒绝任何非 loopback 地址（含 `0.0.0.0`、`[::]` 与局域网 IP） |

约束：三个端点不能配置重复的监听地址。

### `timeouts`

所有超时值必须大于 `0` 秒：
- `handshake_secs`（默认 `10`）：入站协议握手超时。
- `connect_secs`（默认 `10`）：出站拨号超时。
- `idle_secs`（默认 `300`）：TCP 双向转发空闲超时。
- `udp_idle_secs`（默认 `60`）：SOCKS5 `UDP ASSOCIATE` 会话空闲超时。
- `drain_secs`（默认 `5`）：收到 SIGINT / SIGTERM 后的最大连接排空时间。

### `limits`

- `max_connections`（默认 `1024`，必须 `> 0`）：最大并发连接数上限。
- `max_udp_sessions`（默认 `1024`，必须 `> 0`）：最大并发上游 UDP 中继会话数上限。

### `logging`

- `level`（默认 `"info"`）：tracing 日志过滤指令；所有级别均严格遵守零载荷日志策略（不输出应用数据载荷）。

### `dns`（M3.2 独立 DNS 解析器）

省略 `dns` 段时默认保持系统解析器行为；配置 `dns` 后默认 `enable: true`：
- `enable`（可选，`bool`，默认 `true`）：是否启用独立 DNS 解析器。
- `mode`（可选，`string`，默认 `"real-ip"`）：当前仅支持 `"real-ip"`；`fake-ip` 按 `D09` 延后并在配置校验阶段显式拒绝。
- `nameservers`（启用时必填，`Vec<string>`）：主解析服务器列表，支持 `udp://ip[:port]`（或裸 `ip[:port]`）、`tcp://ip[:port]`、`tls://host[:853]`（DoT）、`https://host[:443][/dns-query]`（DoH）及显式 `"system"`。
- `fallback`（可选，`Vec<string>`）：显式备用 DNS 服务器列表；仅当主解析器全部返回传输错误或 `SERVFAIL`/`REFUSED` 时触发，**不会**在未配置 `"system"` 时静默退回系统解析器。
- `bootstrap`（可选，`Vec<string>`）：仅限基于 IP 的 `udp://`/`tcp://`（或 `"system"`），专用于解析代理节点域名（SOCKS5/Trojan）与域名型 DoT/DoH 服务器自身域名，严禁形成解析环路；当 `nameservers`/`fallback` 含域名型 DoT/DoH 时必须配置 `bootstrap`。
- `timeout_secs`（可选，`u64`，默认 `5`，必须 `> 0`）：单次上游 DNS 查询超时秒数。
- `cache_size`（可选，`usize`，默认 `4096`，必须 `> 0`）：有界缓存最大条目数。
- `min_ttl_secs` / `max_ttl_secs`（可选，`u64`，默认 `0` / `86400`）：正缓存 TTL 裁剪区间（`max_ttl_secs >= min_ttl_secs`）。
- `negative_ttl_secs`（可选，`u64`，默认 `60`）：`NXDOMAIN` / `NODATA` 负缓存时长（`0` 表示关闭负缓存）。
- `prefer_ipv4`（可选，`bool`，默认 `true`）：`A` / `AAAA` 双栈并发解析后的首选顺序。
- `ca_cert`（可选，`string`）：DoT/DoH 自定义受信任 CA 证书路径（PEM/DER，上限 2 MiB）。
- `skip_cert_verify`（可选，`bool`，默认 `false`）：是否跳过 DoT/DoH TLS 证书校验（默认严格校验）。
- `allow_tls12`（可选，`bool`，默认 `false`）：默认仅允许 **TLS 1.3** 与现代 AEAD 套件（并默认优先启用纯 Rust `X25519MLKEM768` 后量子混合密钥交换）；显式设为 `true` 时额外允许现代 ECDHE+AEAD TLS 1.2，继续禁用静态 RSA、RC4、3DES、AES-CBC 与 MD5/SHA-1。

### `outbounds`（YAC-008 & M2）

以 `<name>: <outbound_config>` 映射定义命名出站节点与选择策略组，规则中的 `<POLICY>` 可直接引用此处定义的 `<name>`：

- 名称约束：不能为空、仅由 ASCII 字母、数字、`-` 或 `_` 组成，且不能使用保留策略名 `DIRECT` / `REJECT` / `REJECT-DROP`（大小写不敏感）。
- 当前支持类型：
  - `type: socks5`：标准 SOCKS5 TCP/UDP 出站（支持 RFC 1928 无认证 `0x00` 与 RFC 1929 用户名/密码认证 `0x02`）。
    - `server`（必填，`string`）：上游 SOCKS5 地址（`host:port` 或 `[ipv6]:port`，端口范围 `1..=65535`）。
    - `username`（可选，`string`）：RFC 1929 用户名（1..=255 字节，不可为空）。
    - `password`（可选，`string`）：RFC 1929 密码（1..=255 字节，不可为空）。
    - 约束：`username` 与 `password` 必须同时提供或同时省略；日志与 `Debug` 输出会对 `password` 脱敏。
  - `type: http`（标准 HTTP CONNECT TCP 出站，M3.3）：支持 RFC 9110 `CONNECT` 隧道与可选 RFC 7617 Basic 认证。
    - `server`（必填，`string`）：上游 HTTP 代理地址（`host:port` 或 `[ipv6]:port`，端口范围 `1..=65535`）。
    - `username`（可选，`string`）：Basic 认证用户名（不可为空，且不能含 `:`、`\r`、`\n`）。
    - `password`（可选，`string`）：Basic 认证密码（不可为空，且不能含 `\r`、`\n`）。
    - 约束：`username` 与 `password` 必须同时提供或同时省略；日志与 `Debug` 输出会对 `password` 脱敏；仅支持 TCP（UDP 命中该出站时静默丢弃并记录 debug 日志）。
  - `type: trojan`（标准 Trojan TCP/UDP 出站，M2.2 / M3.1 / M4.3）：基于 TLS 1.3（默认优先 `X25519MLKEM768` 后量子混合密钥交换）及可选 WebSocket 传输的 Trojan 协议。
    - `server`（必填，`string`）：上游 Trojan 服务端地址（`host:port` 或 `[ipv6]:port`，端口范围 `1..=65535`）。
    - `password`（必填，`string`）：Trojan 认证密码（经纯 Rust FIPS 180-4 SHA-224 处理为 56 字符十六进制摘要；日志与调试信息中自动脱敏）。
    - `sni`（可选，`string`）：TLS Server Name Indication（若未指定则默认从 `server` 提取主机名；若是 IP 地址则使用对应 IP 类型 ServerName）。
    - `alpn`（可选，`Vec<string>`，原生 TLS 默认 `["h2", "http/1.1"]`，配置 `transport: ws` 时默认 `["http/1.1"]`）：TLS ALPN 协商应用层协议列表。
    - `ca_cert`（可选，`string`）：自定义受信任根证书文件路径（支持 PEM `CERTIFICATE` 或 ASN.1 DER 格式，上限 2 MiB），用于在不关闭证书校验的前提下验证自建 CA 或受控测试服务端证书。
    - `skip_cert_verify`（可选，`bool`，默认 `false`）：是否跳过 TLS 证书合法性校验（仅限受控开发/实验场景显式启用）。
    - `allow_tls12`（可选，`bool`，默认 `false`）：默认仅启用 **TLS 1.3** + `X25519MLKEM768` + 零弱加密基线；显式设为 `true` 时允许现代 ECDHE+AEAD TLS 1.2（仍禁止静态 RSA、RC4、3DES、AES-CBC 与弱哈希）。
    - `transport`（可选，object）：可选传输层封装，当前支持 RFC 6455 WebSocket（`type: ws`，`path` 必须以 `/` 开头，可选 `host` 与 `headers`，严格拦截 CR/LF/NUL 注入及保留升级头覆盖）。
  - `type: shadowsocks`（Shadowsocks AEAD / AEAD-2022 TCP & UDP 出站，M4.2）：仅允许现代 AEAD 与 SIP022 套件，配置阶段硬性拒绝所有弱流加密（`rc4*`、`aes-*-cfb`、`aes-*-ctr`、`chacha20`、`none` 等）。
    - `server`（必填，`string`）：上游 Shadowsocks 服务端地址（`host:port` 或 `[ipv6]:port`，端口范围 `1..=65535`）。
    - `cipher`（必填，`string`）：允许值仅限 `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`、`2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305`。
    - `password`（必填，`string`）：经典 AEAD 为口令（经 `EVP_BytesToKey` 派生）；AEAD-2022 为标准 Base64 编码的 16 字节或 32 字节 PSK。日志与 `Debug` 输出严格脱敏。
  - `type: vless`（标准 VLESS v0 TCP & UDP 出站，M4.3）：基于 TLS 1.3（默认优先 `X25519MLKEM768` 后量子混合密钥交换）及可选 WebSocket 传输的 VLESS 协议。
    - `server`（必填，`string`）：上游 VLESS 服务端地址（`host:port` 或 `[ipv6]:port`，端口范围 `1..=65535`）。
    - `uuid`（必填，`string`）：标准 36 字符连字符 UUID 或 32 字符十六进制 UUID（日志与 `Debug` 输出严格脱敏为 `[REDACTED_UUID]`）。
    - `sni` / `alpn` / `ca_cert` / `skip_cert_verify` / `allow_tls12` / `transport`：语义与 `type: trojan` 完全一致（支持 `transport: { type: ws, path, host, headers }`，启用 WebSocket 且未显式指定 `alpn` 时默认协商 `["http/1.1"]`）。
    - `reality`（可选，object，M4.6）：纯 Rust XTLS REALITY TLS 1.3 认证配置（`public_key` 32 字节 Base64/Base64URL X25519 公钥，可选 `short_id` 0..=16 位偶长度 hex）；启用时必须显式提供 `sni`，且禁止与 `ca_cert`、`skip_cert_verify: true` 或 `allow_tls12: true` 混用。
  - `type: selector`（选择策略组）：静态或手动选择候选节点。
    - `outbounds`（必填，`Vec<string>`）：非空候选出站列表（可引用其他已定义的出站节点或 `DIRECT` / `REJECT`）。
    - `selected`（可选，`string`）：初始激活的目标（若省略则默认取 `outbounds` 首项；若指定则必须存在于 `outbounds` 列表中）。
  - `type: url-test`（自动测速健康检查组）：根据定期 HTTP GET 探针结果选择延迟最低的可用候选节点。
    - `outbounds`（必填，`Vec<string>`）：非空候选出站列表。
    - `url`（可选，`string`，默认 `"http://cp.cloudflare.com/generate_204"`）：健康检查探活 HTTP URL。
    - `interval_secs`（可选，`u64`，默认 `300`，必须 `> 0`）：探针执行间隔秒数。
    - `timeout_secs`（可选，`u64`，默认 `5`，必须 `> 0`）：单次探活超时秒数。
    - `tolerance_ms`（可选，`u64`，默认 `50`）：延迟容差阈值（毫秒）；仅当新最优候选比当前选定候选快超过容差时才切换，防止网络微小抖动引发频繁路由跳变。
  - `type: fallback`（故障转移健康检查组）：按声明顺序选用首个处于可用状态的候选节点。
    - `outbounds`（必填，`Vec<string>`）：非空候选出站列表（按优先级从前至后排列）。
    - `url`（可选，`string`，默认 `"http://cp.cloudflare.com/generate_204"`）：健康检查探活 HTTP URL。
    - `interval_secs`（可选，`u64`，默认 `300`，必须 `> 0`）：探针执行间隔秒数。
    - `timeout_secs`（可选，`u64`，默认 `5`，必须 `> 0`）：单次探活超时秒数。
- 依赖图与环路约束：出站组之间允许嵌套引用，但严禁形成环路（例如 A -> B -> A）或自引用，配置校验阶段会执行拓扑检测并在发现环路时立即拒绝。

### `rule_providers`（M4.4 规则集提供者）

以 `<name>: <provider_config>` 映射定义命名规则集，供 `RULE-SET,<name>,<POLICY>[,no-resolve]` 或复合规则引用：
- `type: file`：本地静态规则文件（`behavior: domain | ipcidr | classical`，`format: text | yaml`，`path`，单文件上限 8 MiB / 200,000 条）。
- `type: http`：受控 HTTPS 远端规则集（**仅允许 `https://`**，默认严格 TLS 1.3 证书校验，可选 `ca_cert` / `skip_cert_verify` / 本地缓存 `path` / `interval_secs` / `timeout_secs`；刷新失败自动保留上次有效快照，严禁脚本执行）。

## 3. 规则语义与求值顺序

规则按声明顺序**首个匹配生效**，末尾**必须**有一条显式的 `MATCH,<POLICY>` 默认动作，且 `MATCH` 不能出现在末尾之前。

当前支持策略（`<POLICY>`）：
- `DIRECT`：通过已配置的独立 DNS（或省略 `dns:` 时的系统解析器）解析并直连目标。
- `REJECT`：拒绝连接，不发起出站拨号；SOCKS5 返回 `REP = 0x02`（Connection not allowed by ruleset），HTTP 返回 `403 Forbidden`，UDP 静默丢弃。
- `REJECT-DROP`（M3.3）：不返回协议拒绝响应，直接静默断开 TCP 连接或丢弃 UDP 数据报。
- `<outbound_name>`：将连接经由 `outbounds` 中已声明的对应命名出站节点转发；引用未定义的出站名称会在配置校验阶段直接失败。

当前支持规则类型：
1. `DOMAIN,<host>,<POLICY>`：精确域名匹配（大小写不敏感，规范化尾随 `.`；国际化域名需与请求中的 ASCII / Punycode 形式一致）。
2. `DOMAIN-SUFFIX,<suffix>,<POLICY>`：按 DNS 标签边界匹配域名后缀（例如 `example.org` 匹配 `example.org` 与 `sub.example.org`，不匹配 `badexample.org`）。
3. `DOMAIN-KEYWORD,<keyword>,<POLICY>`（M3.3）：对目标域名执行大小写不敏感的子串匹配（仅对域名目标生效）。
4. `IP-CIDR,<cidr>,<POLICY>[,no-resolve]`：IPv4 或 IPv6 目标 CIDR 匹配。
   - 若目标本身是 IP，直接匹配。
   - 若目标为域名且**未**指定 `no-resolve`，则仅在求值到达该规则时触发 DNS 解析（在单次求值内缓存结果并保留原始域名）；若解析失败则跳过该条继续向下匹配。
   - 若目标为域名且指定了 `no-resolve`，则不触发 DNS 解析，直接跳过。
5. `SRC-IP-CIDR,<cidr>,<POLICY>`（M3.3）：按入站客户端源 IP 匹配 IPv4 / IPv6 CIDR（自动归一化 IPv4-mapped IPv6，不触发 DNS 解析）。
6. `NETWORK,<tcp|udp>,<POLICY>`（M3.3）：按传输层协议（`tcp` 或 `udp`，大小写不敏感）匹配。
7. `DST-PORT,<port|start-end>,<POLICY>`（M3.3）：按目标单端口（如 `443`）或闭区间（如 `8000-8080`，`1..=65535`）匹配。
8. `SRC-PORT,<port|start-end>,<POLICY>`（M3.3）：按入站客户端源端口或闭区间匹配。
9. `RULE-SET,<provider>,<POLICY>[,no-resolve]`（M4.4）：匹配 `rule_providers` 中定义的规则集（域名采用反转标签 Trie 索引，IP 采用 CIDR 集合；`no-resolve` 跳过域名 DNS 解析）。
10. `AND,((<matcher1>),(<matcher2>),...),<POLICY>` / `OR,(...),<POLICY>` / `NOT,((<matcher>)),<POLICY>`（M4.4）：复合逻辑规则，支持嵌套上述基础匹配器与 `RULE-SET`（嵌套深度上限 8 层、单组子规则上限 32 条）。
11. `MATCH,<POLICY>`：显式默认动作，必须位于规则列表末尾。

## 4. CLI 用法与配置快照重载

- 校验配置而不启动监听：`yachiyo --config docs/examples/config.example.yaml --check`
- 使用配置文件启动：`yachiyo --config docs/examples/config.example.yaml`
- 不传 `--config` 时保持纯 CLI 参数模式，默认监听 `127.0.0.1:18484` 并将全部连接转发至 `DIRECT`。

### 配置快照重载（`SIGHUP`，M2）

使用 `--config` 启动时，向进程发送 `SIGHUP` 会触发原子快照重载：
- 可热重载字段：`timeouts.handshake_secs`、`timeouts.connect_secs`、`timeouts.idle_secs`、`timeouts.udp_idle_secs`、`dns`、`outbounds`、`rules`。重载成功后新连接/新 UDP 会话立即使用新快照（`config_generation` 递增），已建立连接继续使用其接入时捕获的旧快照完成。
- 需重启字段：`listeners`（监听地址）、`limits.max_connections` 与 `limits.max_udp_sessions`。若这些字段发生变化或新配置解析/语义校验失败，本次重载会被拒绝并记录错误日志，**当前运行中的快照保持不变**。`logging.level` 变更同样需要重启才能生效，重载时会记录告警并保留当前日志级别。

### 状态查询与诊断 IPC（M2.1）

守护进程运行时会在默认路径 `/tmp/yachiyo.sock`（可通过 `--ipc-path <path>` 或别名 `--socket <path>` 指定）监听 Unix 域套接字，供 CLI 查询实时运行指标与状态：
- 查询概览状态：`yachiyo status [--ipc-path <path>] [--json]`
- 查询出站节点与选择组延迟：`yachiyo nodes [--ipc-path <path>] [--json]`
- 查询当前活跃连接追踪：`yachiyo connections [--ipc-path <path>] [--json]`（严格遵守零载荷策略，脱敏敏感凭证）
- 查询全局传输遥测统计：`yachiyo stats [--ipc-path <path>] [--json]`
- 探活探测：`yachiyo ping [--ipc-path <path>] [--json]`
- 运行时动态切换 `selector` 策略组目标：`yachiyo select <group> <target> [--ipc-path <path>] [--json]`
- Mihomo (Clash Meta) 配置子集离线翻译（附显式差异与不支持项报告）：`yachiyo import-mihomo <input.yaml> [-o <output.yaml>] [--json]`

参考示例：[config.example.yaml](examples/config.example.yaml)。
