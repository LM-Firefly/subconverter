---
feature: tsubasa-outbound
status: delivered
updated: 2026-12-31
source: feat/tsubasa-upstream-updates
---

# Tsubasa v2 Streams Outbound 解析与导出

## Report

**What was built** — subconverter 新增 mihomo 专属协议 Tsubasa v2 Streams 出站的
完整解析与导出：`type: tsubasa` 的 Clash YAML 源解析（对齐 mihomo `TsubasaOption`
全部字段）、`tsubasa://` 分享链接解析（对齐 mihomo `converter.go` 规则，与
yamabiko/tsubasactl 生态交叉验证，含 `tcp+look=tls→quic` 重映射与非法链接丢弃）、
`target=clash` 全字段导出（非默认值才写出，`tfo` 拼写豁免）、`mixed` 链接导出
（obfs/look 互斥门控，`transport`/`ports` 仅链接字段往返且经合法性门控），
其余目标不支持该协议。
**修订（mihomo `cbfc624`）**：新增 `ports`（YAML 区间语法、`port` 可选且
`ports[0]` 覆盖、链接仅纯数字 ≤8 非零不重复、mixed 门控防自我丢弃）、
`renew-flows`（仅 clash）、`look-name` 多域名透传；链接 ports/主端口校验
逐位解析规避 `atoi` 溢出回绕，切分前拒绝空段以对齐 Go `strings.Split` 语义。
端到端测试覆盖正例、负例与 7 个不支持目标的缺席检查。

**Verification** — worktree `feat/tsubasa-upstream-updates`（base `main` @ aa8b7a6）：
- `cmake -B build -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Debug && cmake --build build --parallel 8` → PASS，0 errors
- `python tests/test_protocol_fields.py --binary build/subconverter.exe` → PASS：
  Checks: 1411, failures: 0, xfails: 0；覆盖矩阵 Tsubasa: clash=PASS,
  mixed=PASS, 其余=N/A；既有协议矩阵无回归。
- 独立评审（2 Medium + 1 Low）与增量复审（3/3 FIXED，等价性核验通过）：
  尾逗号空项、`atoi` 溢出回绕、`/` 分隔符均已修复并补负例断言；复审建议的
  链接主端口同类残留已一并收口（`c998495`）。
- 上轮遗留环境备注（PRE-EXISTING）：本机安全策略拒绝新构建二进制写系统
  `%TEMP%`，测试 harness 使用仓库 `tmp/` 规避，与产品行为无关。

## [S1] Problem

mihomo 在 commit `3f82d2b`（2026-12-29）新增了 Tsubasa v2 Streams 出站（`type: tsubasa`），
并在 `common/convert/converter.go` 中定义了 `tsubasa://` 分享链接的解析规则。
subconverter 目前完全不认识该协议：来自 mihomo 订阅的 `type: tsubasa` 节点无法解析，
`target=clash` 无法导出该类型，`tsubasa://` 链接无法作为源导入，`mixed` 目标也无法导出链接。

**修订（2026-12-31，mihomo `cbfc624409722e88c214deed0baeadd9d04c5f76`
"chore: adapt some upstream protocol updates in Tsubasa"）**：上游在 `3f82d2b`
之后调整了配置面，本 feature 需要对齐：

1. 新增 `ports` 出站字段（`proxy:"ports,omitempty"`）：YAML 形如 `443,8443-8445`，
   支持 `-` 区间，展开后最多 8 个端口、不可为 0/重复；设置后可省略 `port`
   （`port` 变为 `omitempty`，有 `ports` 时取列表首端口）。备用服务器同样适用。
2. 链接新增 `ports` 查询参数：**仅纯数字逗号列表**（≤8 个、非 0、不重复），
   区间写法（如 `443-445`）在链接中非法——mihomo converter 直接丢弃该链接。
3. 新增 `renew-flows`（`*bool`）：QUIC 外观下路径无回应时优先更换外层 UDP 连接。
   链接格式无此参数，仅 clash YAML 表达。
4. `look-name` 语义扩展为**逗号/空格分隔的多域名**（链接 `sni=` 同步）；
   本实现为字符串透传，天然兼容，需补测试覆盖。

## [S2] Design

### S2.1 参考标准（字段权威来源）

1. **Clash/mihomo YAML 字段**：mihomo `docs/config.yaml` + `adapter/outbound/tsubasa.go`
   的 `TsubasaOption`（commit `3f82d2bf75c61a68b107849b74b1393fa91ddfab`，
   字段修订对齐 `cbfc624409722e88c214deed0baeadd9d04c5f76`）。
   subconverter 的解析与导出字段名与其 `proxy:` tag 一一对应。
2. **`tsubasa://` 分享链接**：以 mihomo `common/convert/converter.go` 的 `case "tsubasa"`
   为权威（`3f82d2b` 引入，`cbfc624` 增加 `ports` 参数），并用官方生态
   `byJoey/tsubasactl` 的 `ParseURI`（注明"校验规则与官方 yamabiko 保持一致"）交叉印证。
   链接格式：

   ```
   tsubasa://<password>@<host>:<port>?transport=&obfs=&look=&sni=&hello=&also=&ports=&via=#<name>
   ```

   - `password`：userinfo，允许内含 `:`（整体为密码，非 user:pass 分离）；必填。
   - `transport`：接受 `""`/`udp`/`faketcp-auto`（原样）与 `tcp`（历史链接，
     `look=tls` 时重映射为 `quic`）；其余拒绝（节点丢弃）。
   - `obfs`：`""`/`none` → 无；`tls` → `obfs: true`（此时不允许同时有 look）。
   - `look`：仅 `""`/`quic`（mihomo `Config.Look` 只接受这两值）；`sni` → `look-name`；
     `hello=browser` → `hello: browser`。
   - `also`：逗号分隔的 IP 或 `IP:port` 列表，逐项校验（裸 IP 端口为 0 合法，
     `IP:port` 端口必须非 0）。
   - `ports`（`cbfc624` 新增）：逗号分隔的**纯数字**端口列表；≤8 项、每项
     `1..65535`、不可重复、不可为空项（含尾逗号——本仓库 `split` 会丢弃尾部
     空段，需在切分前显式拒绝前导/尾随/连续逗号）——任一不满足则整条链接丢弃。
     数值解析不得经 `std::atoi`（溢出回绕会把超长数字串误判进合法区间），
     须逐位累加并随时上限 `65535`。区间写法（`443-445`）在链接中非法
     （mihomo converter 的 `strconv.ParseUint` 直接失败）。校验通过后按原样
     （raw query 值）存入 `TsubasaPorts`。
   - `via`：非空即拒绝（mihomo 不支持经由中继链）。
   - `#fragment` → 节点名，缺省用 `host:port`。
   - yamabiko 生态的 `look=tls`、`transport=faketcp` 不被 mihomo 接受，本实现不解析
     （与 mihomo converter 行为一致，节点丢弃）。

### S2.2 数据模型（`src/parser/config/proxy.h`）

- `ProxyType` 枚举新增 `Tsubasa`，`getProxyTypeName` 返回 `"Tsubasa"`。
- `#define TSUBASA_DEFAULT_GROUP "TsubasaProvider"`。
- Proxy 新增 Tsubasa 专属字段段（全部带默认值，语义与 mihomo tag 对齐）：
  - 链接专用：`TsubasaTransport`（字符串，`""`/`tcp`/`faketcp-auto`；mihomo 出站
    没有 transport 键，该字段仅供 `tsubasa://` 往返，**不写入 clash YAML**）。
  - 基础：`TsubasaServers`（`StringArray`）、`TsubasaPorts`（字符串，YAML 区间语法
    `443,8443-8445` / 链接纯数字列表原样保存；mihomo tag `ports`）、
    `TsubasaKeepAlive`、
    `TsubasaHop`（字符串时长原样保存）、`TsubasaHello`、`TsubasaWindow`、`TsubasaPolicy`、
    `TsubasaMTU`（int，默认 0 表示未设）。
  - 窗口/限速：`TsubasaConnWindow`、`TsubasaStreamWindow`、`TsubasaStreamSendBuffer`、
    `TsubasaMaxRate`（字符串原样）。
  - 布尔/开关：`TsubasaTailRepair`、`TsubasaReorder`、`TsubasaCalibrate`、`TsubasaPMTU`、
    `TsubasaHARQ`（tribool，区分未设/false）；`TsubasaFEC`、`TsubasaCC`、`TsubasaObfs`、
    `TsubasaRests`、`TsubasaRenewFlows`（tribool；mihomo tag `renew-flows`，`cbfc624`）。
  - 重排：`TsubasaReorderHold`（字符串）、`TsubasaReorderDepth`（int）。
  - FEC：`TsubasaFECGen/FECMin/FECMax`（int）、`TsubasaFECFlush/FECAdapt`（字符串）、
    `TsubasaFECTarget`（double，默认 0）。
  - 校准：`TsubasaCalibrateSizes`（`StringArray`，导出时 `to_int` 转回数字）、
    `TsubasaCalibrateMin/Max/Repeat`（int）、`TsubasaCalibrateTimeout/CalibrateInterval`
    （字符串）。
  - 多路径：`TsubasaPaths`（int）、`TsubasaAlso`（`StringArray`）。
  - 伪装：`TsubasaObfsPrefix`、`TsubasaAutotune`、`TsubasaLook`、`TsubasaLookName`。
- 节点名、server、port、password、udp 走既有 `commonConstruct` 通用字段；
  tsubasa 的 `udp` 默认为 true（mihomo parser 同样默认 `UDP: true`）。

### S2.3 解析（`src/parser/subparser.{h,cpp}`）

- `tsubasaConstruct(node, group, remarks, server, port, password, ...)`：
  调 `commonConstruct(..., ProxyType::Tsubasa, ...)`，写入 S2.2 字段；
  `udp` 缺省置 true。
- **Clash 源**：`explodeClash` 增加 `case "tsubasa"_hash:`，从 `singleproxy` 读取
  全部 S2.1 YAML 字段（缺失即默认），读取方式与 naive/mieru 分支一致
  （`>>=` 提取、`safe_as` 转数字、tribool 处理三态布尔）。
  **port 可选（`cbfc624`）**：当 `port` 缺失/为 0 但存在非空 `ports` 时不得跳过
  节点（common 入口检查需为 tsubasa 豁免）；此时从 `ports` 串中取第一个数字
  （遇 `,`、`-` 或 `/` 截断——mihomo `NewUnsignedRanges` 将 `,` 归一为 `/`）填入
  `Port`，对齐 mihomo `option.Port = ports[0]`；解析失败则 `Port` 留 0
  （`port: 0` + 合法 `ports` 在 mihomo 侧仍合法）。
- **分享链接**：
  - `explodeTsubasa(std::string link, Proxy &node)`：前缀分发
    （`tsubasa://` → `explodeStdTsubasa`）。
  - `explodeStdTsubasa`：按 S2.1 规则解析；任何校验失败直接返回空节点
    （由调用方按"无效链接"跳过，行为对齐 mihomo converter 的 `continue`）。
    链接必带 `port`（mihomo converter 同样强制），与 `ports` 参数并存。
  - 在链接统一分发处（`explode(link, node)` 的 scheme 链）注册 `tsubasa://`。
- 解析出的链接字段映射：`transport` → `TsubasaTransport`（仅链接往返，不进 clash
  YAML——mihomo converter 同样校验后丢弃 transport，但 subconverter 保留它以便
  mixed 输出对 yamabiko/tsubasactl 生态无损）；`obfs/look/sni/hello/also/ports`
  → S2.2 对应字段（`sni` → `TsubasaLookName`，多域名逗号列表原样保存）；
  `password` → 通用 password；fragment →
  remarks（缺省 `host:port`，IPv6 加方括号，对齐 mihomo `u.Host`）。

### S2.4 导出（`src/generator/config/subexport.cpp`）

- **`target=clash`**：`ProxyTypeToClashType` 映射加 `{ProxyType::Tsubasa, "TSUBASA"}`；
  clash 导出 switch 增加 `case ProxyType::Tsubasa:`：
  - 必写：`type: tsubasa`、`server`、`port`、`password`、`udp: true`。
  - 与 mihomo 文档示例一致，仅写出**非默认**的可选字段（空串/0/未设 tribool 不写）；
    `tribool` 写出 `true`/`false` 显式值，`tribool()` 不写。
  - `servers`/`also`/`calibrate-sizes` 为 YAML 数组；`fec-target` 为浮点。
  - 通用段沿用现有公共逻辑；**tfo 拼写豁免**：mihomo BasicOption 用 `tfo`，
    与 Naive 相同，公共尾段对 Tsubasa 写 `tfo` 而非 `fast-open`。
  - **`cbfc624` 新增字段**：`ports`（`TsubasaPorts` 非空时写出原串）、
    `renew-flows`（`TsubasaRenewFlows` 非 undef 时写出显式值）。
- **`mixed`（分享链接导出）**：
  - types 位掩码注释扩展：`tsubasa=131072`（`GETBIT(types,18)`，宏为 1-based），
    GETBIT 解包加 `tsubasa`。
  - `case ProxyType::Tsubasa:` 生成
    `tsubasa://<urlEncode(password)>@<host>:<port>?<query>#<urlEncode(name)>`：
    - query 仅在非默认时输出：`transport`（`TsubasaTransport` 非空且非 `udp` 时）、
      `obfs=tls`、`look=quic`、`sni=<look-name>`、`hello=browser`、
      `also=<逗号连接>`、`ports=<值>`（未设则省略）。
    - **`ports` 链接合法性门控**：仅当值满足 mihomo converter 的链接规则
      （纯数字逗号列表、≤8 项、非 0、不重复）时输出；含区间的 YAML 值
      （如 `443-445`）不得写入链接——否则 mihomo 与本仓库解析都会丢弃该节点。
    - `renew-flows` 无链接表达，mixed 不输出。
    - `obfs` 与 `look` 互斥门控：`look` 非空时不输出 `obfs`（mihomo 运行时拒绝
      二者并存，同时避免本仓库链接解析在下一轮导入时自我丢弃节点）。
    - `via` 永不输出；IPv6 host 用 `[...]` 包裹（与 Naive 链接导出一致）。
- **其他目标**（surge/loon/singbox 等）：不支持该协议，节点不出现
  （沿用现有"目标不支持则跳过"的机制）。

### S2.5 测试（`tests/test_protocol_fields.py`）

- `PROTOCOLS` 加 `"Tsubasa"`；`SUPPORT = {"clash", "mixed"}`。
- Clash YAML 样例 ≥3 个：
  - 全字段样例（覆盖 servers/also/keepalive/hop/window/policy/conn-window/
    stream-window/stream-send-buffer/max-rate/tail-repair/reorder*/fec*/harq/cc/
    calibrate*/pmtu/paths/mtu/obfs*/autotune/look/look-name/hello/rests）；
  - 最小样例（server/port/password）；
  - `look: quic` + `hello: browser` + `also` 样例。
- `tsubasa://` URI 样例：IPv6、`obfs=tls`、`transport=faketcp-auto`、
  `transport=tcp&look=tls` 重映射为 `look=quic`，以及被拒绝的负例
  （`via=`、未知 transport、非法 `also`——断言节点被丢弃）。
- **`cbfc624` 增量样例**：
  - Clash YAML：`ports: 443,8443-8445` 且**无 `port`** 的节点（断言解析成功、
    `port` 取列表首值、导出 `ports` 原样）；`renew-flows: true` 往返；
    `look-name` 逗号多域名往返。
  - URI：`ports=443,8443` 正例往返；负例 `ports=0`、`ports=1,2,3,4,5,6,7,8,9`
    （>8）、`ports=443,443`（重复）、`ports=443-445`（区间）、`ports=443,`
    （尾逗号空项）、`ports=4294967739`（溢出回绕）断言丢弃
    （对齐 mihomo `converter_test.go`，尾逗号/溢出为评审增补）。
  - mixed：`ports` 纯数字列表输出；含区间的 YAML 节点 mixed **不**输出 `ports`。
- 校验函数：
  - `check_tsubasa_clash` / `check_tsubasa_clash_uri`：target=clash 输出逐字段比对
    （含 `tfo: true` → 导出 `tfo` 而非 `fast-open`）；
  - `check_tsubasa_mixed`：mixed 链接字段往返比对（含 transport 往返）；
  - absent 检查：tsubasa 节点不出现在不支持的目标产物中（7 个目标）。
- 测试工作目录使用仓库 `tmp/`（gitignored）：部分主机上新构建的二进制对系统
  `%TEMP%` 写入返回 EACCES，而仓库树可写（见 Journey log）。

## [S3] Out of Scope

- sing-box / Surge / Loon / Quantumult X 等其他目标的 tsubasa 导出（协议为 mihomo 专属）。
- mihomo `listeners` 入站（TsubasaServer）字段——subconverter 不处理入站配置。
- `tsubasa://` 的 `via=`（中继链）与 yamabiko 的 `look=tls`、`transport=faketcp`。
- 订阅过滤规则、策略组图标等与协议字段无关的既有功能改动。
- 上游 PR/发布流程（由用户在 Finish 阶段决定）。

## Tasks

- [x] T1: proxy.h 新增 ProxyType::Tsubasa、类型名、默认组与全部字段 — acceptance: 编译通过，类型名输出 "Tsubasa" (covers: S2.2)
- [x] T2: subparser 实现 tsubasaConstruct、explodeClash `tsubasa` 分支、explodeStdTsubasa 链接解析与分发注册 — acceptance: YAML 源与 tsubasa:// 链接均能生成带正确字段的节点，非法链接被丢弃 (covers: S2.3) (depends: T1)
- [x] T3: subexport 实现 clash 导出与 mixed 链接导出（含 types 位掩码） — acceptance: target=clash 输出与 mihomo 字段名一致且非默认字段齐全；mixed 输出符合 S2.1 链接格式 (covers: S2.4) (depends: T1)
- [x] T4: test_protocol_fields.py 增加 Tsubasa 样例、产物与断言 — acceptance: `python tests/test_protocol_fields.py --binary build/subconverter` 全部通过，覆盖矩阵显示 Tsubasa: clash/mixed (covers: S2.5) (depends: T2, T3)
- [x] T5: worktree 内完整构建并运行端到端测试 — acceptance: 测试进程退出码 0（或仅含已标记的 PRE-EXISTING 基线失败）(depends: T4)

修订任务（对齐 mihomo `cbfc624`）：

- [x] T6: proxy.h 增加 `TsubasaPorts`/`TsubasaRenewFlows`；explodeClash 支持
  port 可选（有 ports 不跳过、取首端口）并读取两字段；explodeStdTsubasa 按
  S2.1 新规则校验链接 `ports` — acceptance: 无 port 仅 ports 的 YAML 节点解析
  成功且 Port=列表首值；`ports=443-445` 等非法链接被丢弃 (covers: S2.1/S2.2/S2.3)
- [x] T7: subexport 导出 `ports`/`renew-flows`（clash），mixed 按门控输出
  `ports` — acceptance: clash 输出含 ports/renew-flows；mixed 仅对纯数字列表
  输出 ports，区间值不输出 (covers: S2.4) (depends: T6)
- [x] T8: 测试增量（S2.5 列出的 cbfc624 样例与断言）并跑全量 — acceptance:
  `python tests/test_protocol_fields.py --binary build/subconverter.exe` 全绿，
  新增断言覆盖 ports/renew-flows/多域名/负例 (covers: S2.5) (depends: T6, T7)

## Journey log

- 2026-12-31 环境：本机拒绝新构建的 subconverter.exe 向系统 `%TEMP%` 写文件
  （fopen EACCES），PowerShell/独立 g++ 程序与仓库 D: 目录均可写，主仓库基线同样
  复现——属环境策略而非代码回归。测试 harness 改用仓库 `tmp/`（已 gitignored）
  作工作目录。诊断期间临时加在 `fileWrite` 的日志已全部回退。
- 2026-12-31 独立评审修正（跨两个提交）：mixed 导出补 `transport` 往返
  （`TsubasaTransport` 仅链接字段，不进 clash YAML——mihomo converter 校验后丢弃，
  subconverter 保留以对 yamabiko 生态无损）；`tfo`/`fast-open` 拼写豁免（对齐
  Naive 与 mihomo BasicOption）；mixed 输出对 `obfs`/`look` 互斥门控；IPv6 缺省
  节点名加方括号；测试解析器 `parse_yaml_list` 的 map 判定由"任意冒号"收紧为
  `": "`（否则 `host:port` 列表项被误判为 map）。新增负例（via/坏 transport/
  坏 also 被丢弃）、`tcp+look=tls`→`quic` 重映射与 transport 往返断言。
  增量复审 5/5 FIXED，无新问题。
- 2026-12-31 cbfc624 修订评审：2 Medium（本仓 `split` 丢尾空段导致尾逗号
  `ports=443,` 被误收；`to_int`/`atoi` 溢出回绕把超长数字串误判进 1..65535）
  + 1 Low（YAML 首端口提取不认 `/` 分隔，mihomo `NewUnsignedRanges` 会归一）。
  修复：切分前显式拒绝前导/尾随/连续逗号；新增 `tsubasaParseLinkPort`
  逐位累加解析（两处校验点 + YAML 首端口 + 链接主端口共用）；`find_first_of(",-/")`。
  增量复审 3/3 FIXED 并给出与 mihomo converter 的逐条等价性论证。
- 2026-12-31 Backlog（评审 Low/Info，未纳入本次范围）：YAML `ports` 不做
  整体合法性校验（pass-through 哲学，mihomo 载入时自会拒绝垃圾值）；
  `trim()` 仅裁半角空格与 Go `TrimSpace` 有差（tab 分隔项本仓库误拒）；
  链接 ports 校验在 subparser/subexport 双份维护需人工同步；
  测试可补链接侧多域名 `sni=`、YAML 纯数字 ports 的 mixed 直接正例。
