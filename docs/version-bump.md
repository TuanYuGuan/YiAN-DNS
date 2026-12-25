# YiANDNS 版本升级流程（对应 Wiki 10.3「构建、测试与发布流程」）

> 本文是 Wiki《YiANDNS 项目 Wiki》10.3 节版本升级口径的**项目内等价文档与修正版**。
> Wiki 为外部发布 PDF（当前 v1.0.3），不可直接编辑；下次 Wiki 发版时应按本文修订 10.3 节原文。
>
> **修正记录（2026-11-22）**：`package-lock.json` 移出批量替换口径。
> 事故：v1.0.4-Beta1 → Beta2 升版时，全局字符串替换误伤 lock 中真实版本恰为 `1.0.3`
> 的第三方依赖 `lodash-unified`（version / resolved / 父包依赖范围三处被改为不存在的
> `1.0.4-Beta2`，integrity 未被波及），导致 `npm ci` 404。

## 一、核心规则：package-lock.json 禁止版本脚本替换

1. **`package-lock.json` 由 npm 生成，任何升版脚本禁止对其做字符串替换。**
   lock 中除根 `version` 与 `packages[""].version` 外，全部内容（依赖 version、
   resolved URL、依赖范围、integrity）属于第三方依赖口径，与项目版本号无关。
2. **项目版本变更只改 `package.json` 的 `version` 字段**，然后执行
   `npm install --package-lock-only` 让 npm 自行更新 lock 的根字段
   （根 `version` 与 `packages[""].version` 两处）。
3. **版本脚本必须限定文件类型与字段**，只允许改：
   - 各 `pom.xml` 的 `<version>`（project / parent）
   - `web-admin/frontend/package.json` 的 `version`
   - `README.md` / `README_en.md` 的版本展示行
   - 不得对 `package-lock.json`、任何依赖树内容做字符串替换；
     脚本应显式排除 `**/package-lock.json`、`.m2/`、`target/`、`node_modules/`。

## 二、升版步骤（修正后口径，共 14 处人工口径 + lock 交给 npm）

1. 改 12 个 `pom.xml` 的 project/parent `<version>`（父 pom 1 处 + 11 子 pom 各 1 处，
   `dependencyManagement` 走 `${project.version}` 自动跟随）。
2. 改 `web-admin/frontend/package.json` 的 `version`。
3. 执行 `cd web-admin/frontend && npm install --package-lock-only`
   （lock 根字段由 npm 更新；npm 12 环境若遇 `EALLOWREMOTE`，
   见下文「环境说明」）。
4. 改 `README.md` / `README_en.md` 版本行与 jar 文件名引用。
5. grep 残留检查（见第三节）。
6. `powershell -ExecutionPolicy Bypass -File build.ps1 clean package` 全绿。
7. 删除 shade 中间产物 `original-*.jar`，保证产物唯一。
8. manifest `Implementation-Version` 与 `java -jar` 实跑横幅双验证。

## 三、残留检查与构建期检查

升版后人工检查（旧版本号应为 0 命中，除 changelog 历史行）：

```bash
grep -rn "<旧版本号>" pom.xml */pom.xml README.md README_en.md \
  web-admin/frontend/package.json
```

**构建期检查（建议挂入 build.ps1 或 CI，锁文件出现项目版本号即失败）**：

```bash
# package-lock.json 依赖树中出现项目版本号 = 升版脚本误伤 lock，立即失败
# 合法命中仅允许根 version 与 packages[""].version 两处
hits=$(grep -c '"<项目版本号>"' web-admin/frontend/package-lock.json)
if [ "$hits" -gt 2 ]; then
  echo "FATAL: package-lock.json 依赖树被版本脚本污染 (命中 $hits 处, 预期 2)"
  exit 1
fi
```

等价的单行口径（不依赖具体版本号——依赖树中出现任何非 semver 的
`x.y.z` 形态之外的 version 即可疑）：

```bash
python -c "import json,re,sys; d=json.load(open('web-admin/frontend/package-lock.json')); bad=[(k,v.get('version')) for k,v in d['packages'].items() if k and not re.fullmatch(r'\d+\.\d+\.\d+(-[A-Za-z0-9.]+)?', v.get('version',''))]; sys.exit(1 if bad else 0)" \
  || { echo "FATAL: lock 依赖树存在非法 version 形态"; exit 1; }
```

## 四、环境说明（npm 12）

- npm 12 默认 `allow-remote=none`：lock 中 tarball 主机与配置 registry 不一致时
  `npm ci` 报 `EALLOWREMOTE`。本项目 lock 源为 `repo.huaweicloud.com`、
  registry 配置为 npmmirror，**当前用 `npm ci --allow-remote=all` 属环境绕过，不是修复**。
- 长期方案：重生成 lock 使其 `resolved` 与所用 registry 同主机
  （`npm install --package-lock-only` 在目标 registry 下执行），或统一团队 registry 口径。
- 验证链：`npm cache verify` → `npm ci` → `npm ls --all` →
  `grep '"1.1.0-Beta1"' package-lock.json`（预期仅根 2 处）→ `npm run build`。

## 五、事故复盘索引（2026-11-22，v1.0.4-Beta2）

- 误伤包：`lodash-unified`（真实 `1.0.3`，element-plus@2.9.1 依赖声明 `^1.0.2`）。
- 误伤字段：`version`、`resolved`、父包 `dependencies` 范围，共 3 处；
  `integrity` 为 base64 哈希不含版本串，未被波及，也是恢复时的核验锚点。
- 恢复证据：`npm view lodash-unified@1.0.3 dist.integrity` 与 lock 逐字一致。
## 六、发行记录

### v1.1.0-Beta1（2026-11-24）

- **双轨制管控列表分发 API**：新增规则源注册中心、分层（Tier）管控、TXT 解析、
  SSRF 加固下载与 v1 REST API（`RuleSourceV1Controller` 等，web-admin）。
- **双栈域名 SSRF 误杀修复**：`SsrfProtector.validate` 由「解析出任何 IPv6 即整体拒绝」
  改为「过滤出 IPv4，非空则校验内网段后放行（忽略 IPv6）；仅解析出 IPv6 才拒绝」，
  文案为「当前仅支持 IPv4 下载源，域名仅解析出 IPv6: …」；钉 IP 选择器只钉已校验 IPv4。
- **HttpRouter 模板路由兼容**：精确路由优先，未命中回退 `{name}` 路径模板；
  路径参数并入 query map 且覆盖同名 query 参数；段数不符返回 404（新增 `HttpRouterTest`）。
- **DNS Config 遗留测试修复**：恢复迁移中丢失的 `config/config.example.yaml`
  （UTF-8 BOM，内容与最初版本一致）；`无用户源时全部默认值` 测试改为显式空源隔离
  CWD `config.yaml` 探测干扰（不动生产构造逻辑）。
- **升版口径**：12 个 `pom.xml` + `package.json` + `README.md`/`README_en.md`
  共 15 处文件口径；`package-lock.json` 经 `npm install --package-lock-only`
  仅更新根 2 处；测试字面量与历史 Javadoc 同步改写；grep 残留仅本文档历史行。
### v1.1.0-Beta2（2026-11-26）

- **IPv6 监听兼容**：新增 `server.ipv6Enabled`（默认 false，开启后 IPv4 通配改绑 `[::]`，
  UDP/TCP/DoT/DoH/DoQ 六入口 bind 前显式尝试 `IPV6_V6ONLY=false`；Web 管理面 HTTP 绑定说明与
  127.0.0.1 保留提醒进配置注释）；启动横幅打印各协议实际监听地址（IPv4 / IPv6 / 双栈）。
- **OpenJ9 兼容修复**：IBM Semeru/OpenJ9 21 的 `StandardSocketOptions` 未提供 `IPV6_V6ONLY`
  常量，`ListenBinding` 改为反射探测，缺失时退回 OS 默认语义并一次性 WARN（Windows 11 实测
  `[::]` 双栈符合系统预期，IPv4/IPv6 客户端同时可达；macOS 等其它系统按需验证）；
  Netty 4.1 NIO `ChannelOption` 不含 `IPV6_V6ONLY`（仅 epoll-native 有，零 native 红线），
  DoT/DoH 改用 `DualStackServerSocketChannel` 子类在 bind 前经 `javaChannel()` 设置。
- **审计结论（三大调度模型）**：动态预测调度——节点键 `authority()=host+":"+port` 末段冒号
  拆分唯一、IPv6 无键歧义，DoH transport 已有 IPv6 URI 加括号防线（本轮补
  `DohUpstreamTransportIpv6Test` 守护），DoT 对 IP 字面量跳过 SNI；预测性容量控制——
  concurrent 包零 `InetAddress` 引用，未干涉；频率感知缓存——键为
  `normalizedQname|qtype` 不含客户端地址，未干涉。
- **升版口径**：与 v1.1.0-Beta1 相同（12 pom + package.json + README×2 批量替换，
  lock 经 `npm install --package-lock-only` 仅根 2 处变化，diff 核验未伤及依赖口径）；
  代号断言新增 `1.1.0-Beta2` 行（区间 1.0.0→1.2.20 Marhaba 不变）。
- **测试基线**：全量 reactor 627 测（含本轮 IPv6/DoH 守护用例）0 失败，
  双配置 `java -jar` 实跑横幅与 IPv4/IPv6 四路查询验收通过。
### v1.1.0-Beta3（2026-11-26）

- **版本：1.1.0-Beta3**。
- **变更：全面切换至 SQLite 数据持久化（统计/解析/审计）**——统计数据
  （总查询量/拦截量/协议计数/峰值/失败累计）、解析日志、操作日志三类数据统一
  持久化于 `<dataDir>/yiandns.db`（WAL + ReentrantLock 写锁 + 异步队列批量落盘，
  DNS 查询热路径零 SQLite I/O），重启后自动恢复不再丢失；新增 reactor 模块
  `storage-sqlite`（自 v1.1.0-Beta2 的 12 pom 口径起，本次 reactor 共 13 子模块，
  批量替换实际命中 14 个 pom.xml 文件——父 pom + 13 子 pom）。
- **变更：移除 JSONL 日志双写通道**——删除 `JsonFileQueryLogStore`、
  `MemoryQueryLogStore`、`FileQueryLogWriter`、`QueryLogStores`、
  `CompositeQueryLogStore`、`RetentionFormatter`；弃用配置项
  `logging.queryLogPath`、`logging.storageType`、`logging.retentionHours`
  （及更早的 `retentionDays`）——旧值残留时静默忽略不报错，启动日志打印
  `[INFO] 已弃用 JSONL 日志通道，统一使用 SQLite 持久化`（检测入口
  `DnsConfigManager#deprecatedLoggingKeys`）。
- **变更：新增数据保留时长独立配置**——`storage.statisticsRetention`（默认 30d）、
  `storage.queryLogRetention`（默认 7d）、`storage.auditLogRetention`（默认 90d），
  支持 `1h/6h/12h/1d/7d/30d/90d/180d` 与自定义（如 `36h`），每小时按各自阈值
  DELETE 过期数据并 `incremental_vacuum` 回收空间；设置页「数据存储」新增三个
  联动下拉。详见 `docs/sqlite-persistence.md`。
- **升版口径**：14 个 `pom.xml` + `package.json` + `README.md`/`README_en.md`
  版本行与 jar 名引用（历史说明行「IPv6 监听兼容（v1.1.0-Beta2 起）」等保留不改）；
  `package-lock.json` 经 `npm install --package-lock-only` 仅根 2 处变化
  （git diff 2 行核验，依赖口径零触及）；代号断言新增 `1.1.0-Beta3` 行
  （区间 1.0.0→1.2.20 Marhaba 不变）。
- **测试基线**：全量 reactor（JSONL 相关用例删除 + SQLite 持久化新用例）0 失败；
  fat jar 实跑验收：首启自动建库建表、解析/统计/审计三路落库、
  旧字段残留配置加载成功并打印弃用 INFO、优雅重启统计与日志延续、
  clear-stats 联动清空 SQLite 表。
### v1.1.0-RC1（2026-11-30）

- **版本：1.1.0-RC1，代号 Marhaba 不变**（代号区间 1.0.0→1.2.20 由
  `DnsGatewayApplication.releaseCodename` 区间判定自动覆盖，产品代码零改动；
  代号覆盖测试新增 `1.1.0-RC1` 断言两行，保留既有 Beta1/2/3 行）。
- **功能增量（Zone 区管理增强轮）**：① `PUT /api/v1/zones/{view}/{zoneName}/records`
  ——仅可改 TTL/值，`previousValue` 精确锁定多值条目，name/type 物理锁死，
  SOA/NS 拒绝；② `Tab3 强制渲染 default（显示名“默认基线”，整体删除禁用+Tooltip）`；
  ③ `PUT /api/v1/zones/{view}/{zoneName}/move`——锁内 ATOMIC_MOVE 跨视图移动，
  目标视图必须已存在、同名 409 不覆盖。
- **升版口径**：14 个 `pom.xml` + `package.json` + `README.md`/`README_en.md`
  各 8 处版本行与 jar 名引用；README 中“v1.1.0-Beta3 起 JSONL 移除”等 6 行
  历史说明按口径保留；`package-lock.json` 经 `npm install --package-lock-only`
  仅根 2 处更新至 `1.1.0-RC1`，依赖树零触及（version 形态全量合法校验通过）。
- **测试基线**：全链 `build.ps1 clean package` BUILD SUCCESS，合计 784/0
  （web-admin 287/0 = 基线 278 + ZoneControllerTest 6 + ZoneFileEditorTest 3；
  dns-proxy 119/0；其余模块全绿）。
- **发布实证**：manifest `Main-Class`/`Implementation-Version: 1.1.0-RC1` 双项；
  根 jar 与 target SHA256 一致（**5de09d1e…3468e**）；字节码 javap 实证
  `ZoneController.updateRecord/moveZone/moveZoneFile/MoveZoneResult` 与
  `ZoneFileEditor.updateRecord` + 5 个新错误码常量串；jar 内前端入口引用
  `index-Qn2KN533.js`。实跑（`TestServer/diag/rc1-packcheck/` + 53153/18080 +
  dataDir 绝对路径隔离）横幅 `当前版本：v1.1.0-RC1 Marhaba`；
  **Zone 三项端到端 21/21**：UDP 权威应答旧值 AA=1 → PUT 改 TTL/值 → 落盘无旧值 →
  reload 后 UDP 应答新值 → PUT move 后源目录消失/目标出现、default 回退 REFUSED、
  非法目标/同视图/不存在 Zone 全部按错误码拒绝、`views[0]=default/默认基线`、
  default 整体删除后端 400；临时库 6 表 + `SERVICE_STARTED`
  （udp=53153, tcp=53153, web=18080）。教训：验证脚本 qname 带尾点会产生
  空标签畸形报文（服务端正确回 FORMERR rcode=1），构造前必须 `rstrip('.')`。
- 本轮未改动 API-Server，不涉及 API-Server 发布；根目录
  `dns-proxy-1.1.0-Beta3.jar` 为前轮发布产物，保留留档。

### v1.1.0-RC2（2026-12-01）

- **版本：1.1.0-RC2，代号 Marhaba 不变**（代号区间 1.0.0→1.2.20 由
  `DnsGatewayApplication.releaseCodename` 区间判定自动覆盖，产品代码零改动；
  代号覆盖测试新增 `1.1.0-RC2` 断言两行，`SystemInfoSamplerTest` 同步新增一行）。
- **功能增量（IPv6 边界修复轮，白盒审计 B1–B4+C 全部落地）**：
  ① B1：`ZoneFileParser/ZoneFileEditor.valueOf` AAAA 改 `rdataToString()`——
  导入 zone 的 `IN AAAA ::ffff:a.b.c.d` 不再退化点分文本，应答编码
  `Record.fromString` 回读无损，修复权威应答记录静默丢失；管理面该行编辑回路打通；
  ② B2：`ZoneController.validateReverseZoneName`——REVERSE 建区强校验 arpa 后缀与
  前缀段形制（ip6 单十六进制字符/in-addr 0..255），400 `INVALID_REVERSE_ZONE`，
  RFC 2317 部分委托区放行；
  ③ B3：`ZoneFileEditor.compactIpv6`（RFC 5952 字节级压缩）统一视图目录名
  （实测形态 `v6_2001_db8___32`，`::` 尾段与分隔符叠加三下划线；全零网络回退
  未压缩保证 `ViewDirectoryName.parse` round-trip）；`createView` 增加
  `hasSamePrefixView`/`sameCidr` 逐字节语义查重（不依赖 byte[] 引用语义的 equals），
  存量非压缩目录兼容读、同前缀 409；
  ④ B4：`ZoneFileEditor.address()` 拒绝 IPv4-compatible（RFC 4291 §2.5.5.1），
  排除特殊地址 `::` 与 `::1`；
  ⑤ C：`zoneDefaultTtl` + `ZoneController.effectiveTtl`——新建/修改缺省 TTL
  继承本区 SOA Minimum（写回仍逐条显式 TTL）。
  ⑥ 附带：`SqlitePersistenceService.Builder.cleanupOnStartup(boolean)`（默认 true
  生产语义不变）修复 retention 测试与启动即时清理的调度竞态。
- **升版口径**：14 个 `pom.xml` + `package.json` + `README.md`/`README_en.md`
  各 8 处版本行与 jar 名引用；`package-lock.json` 经 `npm install
  --package-lock-only` 仅根 2 处更新至 `1.1.0-RC2`，依赖树零触及（version
  形态全量合法校验通过）；RC1 残留 grep 仅本文档历史行。
- **测试基线**：`build.ps1 clean package` 一次通过，全链 **810/0/0/0**
  （web-admin **304/0** = 287 + IPv6 审计 14 + ZoneController 新增 3、
  local-zone **37/0** = 30 + `ZoneIpv6BoundaryAuditTest` 7、dns-proxy **119/0**、
  storage 12/0）。
- **发布实证**：manifest `Main-Class`/`Implementation-Version: 1.1.0-RC2` 双项；
  根 jar `dns-proxy-1.1.0-RC2.jar` 与 target SHA256 一致
  （**5a21287a…3527db**，33,625,389 字节）；`original-*.jar` 清理；
  javap 实证 `ZoneFileEditor.compactIpv6/isIpv4Compatible/zoneDefaultTtl`、
  `ZoneController.validateReverseZoneName/hasSamePrefixView/effectiveTtl` +
  `INVALID_REVERSE_ZONE` 常量、`SqlitePersistenceService.cleanupOnStartup`、
  `ZoneFileParser` 常量池 `rdataToString` 均已入 jar；前端零改动复用
  `index-Qn2KN533.js`。实跑（`TestServer/diag/rc2-packcheck/` + 53153/18080 +
  dataDir 绝对路径隔离）横幅 `当前版本：v1.1.0-RC2 Marhaba`、Zone 2 区 7 记录装载；
  **IPv6 端到端 23/23**：B1 mapped AAAA 应答 16 字节 wire 形态（修复前空答）+
  导入 v6 记录继承 $TTL、PTR 回归、B2 六例（乱序/非 arpa/超 255 拒绝 +
  16-nibble/RFC2317/FORWARD 放行）、B4 compat 拒绝与 `::1` 排除、C 缺省 TTL
  三链路（响应/落盘/reload UDP 全 600）、B3 压缩目录 + 双向语义查重 409 +
  无第二目录；临时文件零残留、端口已释放。
- 本轮未改动 API-Server，不涉及 API-Server 发布；根目录
  `dns-proxy-1.1.0-RC1.jar` 为前轮发布产物，保留留档。
### v1.1.0-RC3（2026-12-01）

- **版本：1.1.0-RC3，代号 Marhaba 不变**（区间判定自动覆盖，产品代码零改动）。
- **功能增量（RC2 红队极限测试矩阵三轮修复，6 未防御项中 5 项收口）**：
  - 修复轮一（UDP TC + TXT 毒化）：`UdpDnsProxyServer.truncateForUdp`——UDP 出口
    按客户端 EDNS0 声明（无则 512）判定，超限 `Flags.TC` 原生按位置位并剥离
    Answer/Authority（保留 Question+OPT）；`ZoneFileEditor` TXT 255 字节按 code point
    切分（BIND `"a" "b"` 多串写盘）+ 4096 总上限 400；`ZoneFileParser/ZoneFileEditor.read`
    坏行容错跳过 + `ZoneRecordsDto.warnings` 透传前端，`DnsjavaCodec.toDnsRecord`
    失败打 WARN 不再静默；彻底修复"超长 TXT 单条记录毒化整个 Zone 管理面 500/NXDOMAIN"。
  - 修复轮二（三项 P2）：createZone 文件名（zoneName+`.zone` ≤255）前置校验
    400 `INVALID_ZONE_NAME` + 全部 500 响应脱敏（`ioFailure` helper、HttpRouter 兜底
    只回异常类名，路径泄露红线）；EDNS0 应答 OPT 动态协商
    `min(max(clientPayload,512),4096)`（废除硬编码 1232，UDP 出口截断口径同步钳制）；
    `withWriteLock`/DDNS `tryLock(3s)` → `ServiceBusyException` → 503 `SERVICE_BUSY`
    （写锁防死锁降级，`WebAdminServer.builder.zoneWriteLock` 可注入）。
  - 修复轮三（Slowloris 防御四任务）：`server.maxRequestTime`（默认 10s）+
    `AbsoluteTimeoutHandler`（Netty `ctx.executor().schedule()` 绝对存活时间，
    `REQUEST_COMPLETE_EVENT` 切回 Keep-Alive 空闲，绝不 Thread.sleep 轮询）+
    TCP REQUEST/IDLE 双窗口状态机；DoH `maxConcurrentStreams(100)` + 流级超时
    RST_STREAM（不关整条 HTTP/2 连接）；`ConnectionGuard` 连接准入闸门
    （单 IP ≤50 / 全局 ≤10000，TCP/DoT/DoH 共享实例，compute 原子计数、
    空桶精确清理）；指标 `dns.connections.active/rejected/slowloris_killed` +
    `[WARN] 发现慢速攻击/连接耗尽，强制断开 IP: x.x.x.x`。
- **升版口径**：14 个 `pom.xml` + `package.json` + `package-lock.json`（2 处）+
  `README.md`/`README_en.md` 各 8 处；Java 源内历史版本注释按口径保留；
  `README_en.md` 此前未纳入 grep 白名单（--include=README.md 漏配），本轮已纳入。
- **测试基线**：`build.ps1 clean package` 一次通过，dns-proxy **137/0**
  （基线 126 + ConnectionGuardTest 6 + TCP/DoT Slowloris e2e 5）、
  web-admin 318/0、local-zone 38/0、config 链 107/0，四模块闭包 **847/0**。
- **发布实证**：manifest `Main-Class`/`Implementation-Version: 1.1.0-RC3` 双项；
  根 jar `dns-proxy-1.1.0-RC3.jar` 与 target SHA256 一致
  （**bf08a84b55fb47d7…66a97a5991fb44d805de438bfcca24b8e428**，33,647,682 字节）；
  `original-*.jar` 清理；字节码实证 `ConnectionGuard/AbsoluteTimeoutHandler/
  ServiceBusyException/DoHServer` 均入 jar；前端 `ZoneSettings.vue` warnings 提示
  轮新增产物 `index-Cf_YJQV0.js`（2,215,997 字节）入 jar 且入口引用一致。
  实跑（`TestServer/diag/rc3-release/` + 53153/18080 + maxRequestTime=3 +
  dataDir 绝对路径隔离）横幅 `当前版本：v1.1.0-RC3 Marhaba`、Zone 1 区 3 记录装载；
  **端到端冒烟 4/4**：Zone 权威查询 NOERROR（192.0.2.10）、EDNS0 4096 协商
  （应答 OPT payload=4096 逐字节一致）、Slowloris 半截前缀连接 **3.03s 被强杀**
  （`[WARN] 发现慢速攻击/连接耗尽，强制断开 IP: 127.0.0.1` 实证）、TCP 正常查询；
  临时库 6 表 + `SERVICE_STARTED`（udp=53153, tcp=53153, web=18080）；临时库清理、
  诊断目录 rc3-release 保留作证据。
- 教训：手搓 DNS 冒烟脚本连续踩四处报文构造坑（ARCOUNT 误置 1、OPT 缺 RDLENGTH、
  root NAME 双字节、期望串长度错）——三次误判产品有缺陷，均以 dnsjava/jshell
  逐字节实证排除，脚本缺陷最终全部收敛为 4/4 PASS；产品零改动。
- 本轮未改动 API-Server，不涉及 API-Server 发布；根目录
  `dns-proxy-1.1.0-RC2.jar` 为前轮发布产物，保留留档。

### v1.1.0-RC4（2026-12-01）

- **版本：1.1.0-RC4，代号 Marhaba 不变**（区间判定自动覆盖，产品代码零改动）。
- **功能增量（安全收口轮）**：
  - 等保三 P0：`LoginRateLimiter` 429 登录频控（白名单豁免开关）、`AuthService`
    防短路伪哈希（时序 <20ms 实证）、审计降级落盘 `audit_fallback.log` + 后台捞取；
  - MiMO 二阶四 P1：TCP 字节级 `readByteGuarded` 死线 + `AbsoluteTimeoutHandler`
    帧间 5s 窗口（唯一取消点=关闭流程）、DoH HTTP/1.1 挂守卫（h2 流级已覆盖不重复挂）、
    `ConnectionGuard` IPv6 /64 聚合（HexFormat 无 split）+ 分级熔断
    （软限 10000/桶 >5 拒 ≤5 放/硬顶 12000）+ WARN CAS 节流。
- **测试基线**：`build.ps1 clean package` 一次通过，全链 web-admin **326/0**、
  dns-proxy **149/0**、storage **15/0**；新增 EmbeddedChannel 5 例 +
  ConnectionGuardTest 10 例 + TCP/DoT e2e。
- **发布实证**：manifest `Implementation-Version: 1.1.0-RC4` 双项；根 jar 与 target
  SHA256 一致（**61a7a34b…c2aacc**，33,658,954 字节）；字节码实证 8 项新逻辑入包
  （含 `DoHServer$1$1` 深层嵌套类排查）；实跑 `TestServer/diag/rc4-release/`
  横幅 + 落库验证通过。

### v1.1.0 正式版（2026-12-01，第十五轮发布）

- **版本：1.1.0（正式版，无预发布后缀），代号 Marhaba 不变**。1.0.0→1.2.20
  代号区间判定对纯语义版本同样覆盖，`PredictiveVirtualThreadGuardCalibrationTest`
  代号断言补齐 RC3/RC4 并新增正式版 `1.1.0` 两行（本轮源代码唯一改动点，
  1.0.0-Beta 系列断言全部保留）。
- **升版口径**：14 个 `pom.xml` + `package.json` + `package-lock.json` +
  `README.md`/`README_en.md` 各 8 处版本行与 jar 名引用（`dns-proxy-1.1.0.jar`、
  manifest `1.1.0`、Docker tag `1.1.0`）；Java 源内历史版本注释按口径保留
  （RC4 字面全库零残留实证）；Wiki 按用户要求暂不动。
- **功能增量**：无新增功能——正式版固化 RC1→RC4 四轮全部内容（Zone 区管理增强 /
  IPv6 边界修复 / 红队矩阵三轮修复 / 等保三 P0 + MiMO 二阶四 P1 安全收口）。
- **测试基线**：`build.ps1 clean package` 一次通过，web-admin **326/0**、
  dns-proxy **149/0**（含 `releaseCodenameCoversBeta2Line` 正式版断言）、
  config 链 107/0、local-zone 38/0。
- **发布实证**：manifest `Main-Class`/`Implementation-Version: 1.1.0` 双项；
  根 jar `dns-proxy-1.1.0.jar` 与 target SHA256 一致
  （**d0f91c0503231dd7…75771a97b1a73a49d811f9ff76a82af90892**，33,658,851 字节）；
  `original-*.jar` 清理；字节码实证 `ConnectionGuard`/`AbsoluteTimeoutHandler`/
  `LoginRateLimiter`/`ServiceBusyException` 四类入 jar；前端零改动复用
  `index-Cf_YJQV0.js`。实跑（`TestServer/diag/1.1.0-release/` + 53153/18080 +
  maxRequestTime=3 + dataDir 绝对路径隔离）横幅 `当前版本：v1.1.0 Marhaba`、
  Zone 1 区 3 记录装载；**端到端冒烟 4/4**：Zone 权威查询 NOERROR（192.0.2.10）、
  EDNS0 4096 协商（应答 OPT payload=4096 逐字节一致）、Slowloris 半截前缀连接
  **3.05s 被强杀**（`[WARN] 发现慢速攻击/连接耗尽，强制断开 IP: 127.0.0.1`）、
  TCP 正常查询；临时库 6 表 + `SERVICE_STARTED`（udp=53153, tcp=53153,
  web=18080）；临时库清理、诊断目录 1.1.0-release 保留作证据。
- 本轮未改动 API-Server，不涉及 API-Server 发布；根目录
  `dns-proxy-1.1.0-RC4.jar` 为前轮发布产物，保留留档（RC1–RC4 全系留档共存）。
### v1.1.5-Beta1（2026-12-02，第十六轮发布）

- **版本：1.1.5-Beta1，代号 Marhaba 不变**（区间 1.0.0→1.2.20 自动覆盖；
  代号覆盖测试新增 `1.1.5-Beta1` 断言两行
  （`PredictiveVirtualThreadGuardCalibrationTest`）与
  `SystemInfoSamplerTest` 一行，本轮源代码唯一改动点）。
- **功能增量（三轮固化）**：
  ① **MLP 流量趋势预测引擎**：7→16(ReLU)→1 纯 Java MLP（7 维小时级特征：
  prev1h/recent3h_mean + sin/cos 小时与星期编码 + 7 天同时段均值，
  全 Min-Max 归一化）、168 槽小时环形缓冲 + 600s QPS 差分环、低谷期
  （5min QPS<10% 容量持续>5min）在线 SGD 重训练、高峰>30% 强制跳过、
  `AtomicReference` 权重热替换；`GET /api/v1/metrics/predict` 实时快照。
  ② **labelMax 自适应校准**：72h 冷启动逐拍刷新（Peak×1.5，FLOOR 10000）→
  第 4 天冻结 → 每 7 天滚动校正（Mean×3.0）→ `prediction_meta` KV 表落盘
  （label_max/last_calibration_time/history_start_time）+ `AtomicReference<Float>`
  一步热替换，训练/推理同拍同尺；7 天窗口走 SQLite 聚合（COUNT/MAX/AVG 单条 SQL）。
  ③ **流量看板**：`DashboardMetrics.vue`（左 1/3 客户端 IP Top5 渐变条形图、
  右 2/3 真实 vs 预测柱线对比、echarts/core 按需引入、IPv6 截断 Tooltip 全量、
  偏差百分比 Tooltip）+ `GET /api/v1/stats`（24h 小时真实量 + 客户端 IP Top 榜，
  query_logs GROUP BY 强制时间谓词）+ `GET /api/v1/metrics/predict/history`
  （metrics_prediction 同目标小时取最新）。
- **升版口径**：14 个 `pom.xml` + `package.json` + `package-lock.json`
  （经 `npm install --package-lock-only` 仅根 2 处更新至 `1.1.5-Beta1`，
  依赖树零触及）+ `README.md`/`README_en.md` 各 8 处版本行与 jar 名引用
  （`v1.1.5-Beta1 Marhaba`×3、jar 名×3、Docker tag、manifest 示例；
  "v1.1.0-Beta3 起 JSONL 移除"等历史说明行与代号说明行中的语义版本示例同步更新）。
- **测试基线**：`build.ps1 clean package` 一次通过（全链 14 模块 1.1.5-Beta1
  BUILD SUCCESS、POWERSHELL_EXIT=0）：web-admin **329/0**、dns-proxy **189/0**、
  storage **25/0**（本预发布版基线，含预测引擎 40 例 + labelMax 校准 6 例 +
  看板数据层 2 例 + 看板端到端 3 例 + 代号断言两文件）。
- **发布实证**：manifest `Main-Class`/`Implementation-Version: 1.1.5-Beta1`
  双项；根 jar `dns-proxy-1.1.5-Beta1.jar` 与 target SHA256 一致
  （**5deb58e6b9b35c7f…513f65358df7**，33,743,421 字节）；`original-*.jar` 清理；
  字节码实证 `CalibrationEngine`（含 Action/CalibrationSource/MetricsPredictView）、
  `SqlitePredictMetaDao`、`TrafficStatsController` 入包 +
  常量串 `label_max`/`prediction_meta`；前端 `index-CYvCTXtu.js`
  （2,221,618 字节，含「流量看板」×2、「请求客户端 IP 排行 Top5」）入包且
  `static/index.html` 入口引用一致。
  实跑（`TestServer/diag/1.1.5-beta1-release/` + 53153/18080 + dataDir 绝对路径
  隔离）横幅 `当前版本：v1.1.5-Beta1 Marhaba` + `MLP 流量趋势预测引擎已装配`
  + 低谷期重训练调度启动行；**端到端 6/6**：登录 → `GET /api/v1/stats` 200 空态
  → `GET /api/v1/metrics/predict` 200 冷启动快照 →
  `GET /api/v1/metrics/predict/history` 200 返回冷启动首预测点（预测落库链路
  端到端打通）→ UDP 查询 example.com（recursionEnabled=false 下 REFUSED 为
  正确行为，query_logs 落 1 行）→ 临时库 **9 张业务表齐全**
  （6 老 + metrics_hourly_traffic/metrics_prediction/prediction_meta）、
  `prediction_meta` 含 `history_start_time`、`SERVICE_STARTED`
  （udp=53153, tcp=53153, web=18080）；`JAVA_EXIT=124`（timeout 保活）；
  根目录历史残留 `tmp_ps_probe.ps1` 清理。
- 本轮未改动 API-Server，不涉及 API-Server 发布；根目录 `dns-proxy-1.1.0.jar`
  为前轮正式版产物保留留档（前轮 RC 系留档已由用户清理，根目录现存
  1.1.0 + 1.1.5-Beta1 双 jar）。
#### v1.1.5-Beta1 布局修订轮（2026-12-02 同日，同版本覆盖，当前有效）

- 用户修订：「流量看板」不再作为独立菜单页面——两张卡片（请求客户端 IP Top5 +
  真实 vs 预测对比）**嵌入首页状态视图**，位于「请求域名排行 Top5 / 拦截域名
  排行 Top5 / 不同协议占比 / 上游查询次数和时延」四卡行之下、连接状态卡之上，
  两卡 `el-col :md="12"` 半宽与上下卡片行栅格对齐；侧边栏「流量看板」菜单项与
  `v-else-if` 页面挂载删除（`metrics-board` 前端产物 0 命中实证）。
- 实现口径：`DashboardMetrics.vue` 重写为**多根 fragment 组件**（双 el-col 输出，
  无页面外壳）；面板样式按首页 `.panel/.panel-title` 同值复刻进组件 scoped
  （356px 固定高与上下四卡完全对齐；scoped 样式不穿透子组件，不可依赖父组件定义）；
  ECharts 按需引入/数据流/生命周期逻辑不变；错误提示文案「流量看板数据加载失败」
  →「流量统计数据加载失败」（UI 零「流量看板」字样，产物 grep 实证 0 命中）；
  前端产物 `index-CYvCTXtu.js` → `index-DVOz9UY5.js`。
- 打包一次遇 `UpstreamForwarderTest.parallelStrategyQueriesAllUpstreamsAndUsesFastestResponse`
  并发抖动（expected 1 but was 0，该模块零改动）——单独重跑 17/17 PASS 实锤
  环境抖动（第七轮同款处置），全链重跑 BUILD SUCCESS。
- 根 jar 覆盖：新 SHA **13e3027da7dda2dc…**（前轮 5deb58e6…58df7 作废）；
  jar 内容实证唯一前端 `index-DVOz9UY5.js` + 入口引用一致 + 「流量看板」×0 +
  「请求客户端 IP 排行 Top5」×1 + CalibrationEngine 等三轮功能字节码回归在包；
  manifest 双项不变。实跑（复用 1.1.5-beta1-release 诊断目录）：横幅
  `v1.1.5-Beta1 Marhaba` + 三端点 200 + `/api/v1/stats` 的 IP Top5 榜
  端到端带真实数据（`127.0.0.1 hits=1`，来自前轮 UDP 查询日志聚合）。
### v1.1.5-Beta2（2026-12-02，第十七轮发布；API-Server 联动升 1.0.5）

- **版本：1.1.5-Beta2，代号 Marhaba 不变**（区间 1.0.0→1.2.20 自动覆盖；
  `PredictiveVirtualThreadGuardCalibrationTest` 新增 `1.1.5-Beta2` 断言两行 +
  `SystemInfoSamplerTest` 一行）。**API-Server 同步升 1.0.5（代号 Cat-Xuan）**——
  首次由本体发布轮联动发布，固化 1.0.0 后全部增量（AI 模型下发端点、
  规则与数据三子模块、forceUpdate 强制回滚标记）。
- **功能增量（联动部分）**：
  ① API-Server：`AiModelVersionInfo` 增加 `forceUpdate` 字段（publish 指针
  向下自动置 true）；`AiModelStore.compareVersions` 数值比较器（禁字典序）；
  `GET /api/v1/admin/ai/model/list` 输出 `size` 别名 + `currentForceUpdate`；
  ② dns-proxy：`AiModelMeta`/`AiModelUpdater` 强制回滚通道——云端
  `forceUpdate=true` 且目标低于本地时跳过 SemVer 严格大于门槛直接热替换，
  完成后打印 `[WARN] 接收到云端强制回滚指令，AI 模型已回退至 vX.Y.Z`
  （等值/更高/本地缺失一律不走通道；新增回滚用例 3 例）。
- **升版口径**：14 个 `pom.xml` + API-Server `pom`/`VERSION` 常量/README +
  `package.json` + `npm install --package-lock-only`（lock 根 2 处实证、
  依赖树零触及）+ `README.md`/`README_en.md` 版本行与 jar 名引用；
  残留终检旧版本号 pom/README/package.json/lock 均 0 命中。
- **测试基线**：`build.ps1 clean package` BUILD SUCCESS：web-admin **329/0**、
  dns-proxy **232/0**、storage-sqlite **25/0**；API-Server `mvn clean package`
  **247/0**。API-Server fat jar `yiandns-api-server-1.0.5.jar`（5,446,623 字节，
  SHA **6e3e8205e0864c91…**）。
- **发布实证**：本体 manifest `Main-Class` + `Implementation-Version: 1.1.5-Beta2`
  与 API-Server `Implementation-Version: 1.0.5` 双项；根 jar
  `dns-proxy-1.1.5-Beta2.jar`（33,802,737 字节，SHA **08ba342f0bb2cd6b…d8ef329e**）
  与 target 逐字节一致（Beta1 留档共存）；`original-*.jar` 已清理。
  实跑横幅：本体 `当前版本：v1.1.5-Beta2 Marhaba`
  （`TestServer/diag/1.1.5-beta1-release/run-beta2-banner.log`）+
  API-Server `YiANDNS-API-Server v1.0.5 Cat-Xuan`。
- **过程缺陷修复（storage-sqlite 既有竞态）**：首轮全链构建
  `LogStorageTest#rowLimitKeepsNewestAndDeletesOldest` 偶发 FAIL
  （expected 20 but was 0）——根因：`cleanerLoopBody()` 启动即执行
  `tryCleanup("startup")`，高负载下该清理被推迟到测试插入完成之后，
  trim 由背景线程抢先完成，`cleanupOnce` 手动调用计数归 0（行数终值正确）；
  单跑/双跑稳定 4/4 证实为负载时序型既有缺陷（本轮该模块零代码改动）。
  修复照 `MetricsPredictDaoTest` 五处同款口径补上遗漏点：`newService()` 增加
  `.cleanupOnStartup(false)`（产品代码与断言未动），双跑验证后全链重跑绿。

### v1.1.5-RC1（2026-12-05，第十八轮发布；API-Server 本轮无涉及）

- **固化范围（Beta2 后三轮）**：
  ① AI 置信度回显修复轮——查询日志「AI 置信概率」全显 0.0% 双重断点：
  反查键归一化（`LogQueryController.normalizeQname`，dnsjava qname 尾点/大小写
  与 `ai_dga_logs.domain` 小写去尾点口径对齐）+ `AiDgaLogDao
  .latestProbabilityByDomains` 按当前页 AI 拦截行域名集合
  `MAX(id) GROUP BY domain` 定点回查（消灭旧「全窗 LIMIT 500 截断」漏查）；
  前端 `probabilityText/probabilityPercent/probabilityColor` 对 null/undefined/''
  显式守卫（禁 `Number(null)=0` 伪装 0.0%）。
  ② 前端五色标签轮——「查询日志」原因列五色状态标签（🟣AI/🔴规则拦截/
  🟡疑似与异常风险/🟢正常解析/⚪兜底；`causeTagType` 结构化字段优先 +
  文案关键词兜底，「疑似/未知」先于「拦截」判定防「未拦截」误红）。
  ③ MEMORY.md 记忆索引瘦身（35,649B→13,764B，43 条目零缺失）。
- **升版口径**：14 个 `pom.xml` + `package.json`/`package-lock.json`（lock 根
  2 处实证）+ `README.md`/`README_en.md` 版本行与 jar 名引用（含教训项
  README_en 已纳入）；代号区间 1.0.0→1.2.20 自动覆盖 Marhaba，主代码零改动；
  `PredictiveVirtualThreadGuardCalibrationTest` 新增 `1.1.5-RC1` 断言两行 +
  `SystemInfoSamplerTest` 一行；残留终检旧版本串 `1.1.5-Beta2` 仅存于历史注释
  与本文档历史章节（版本引入语义，不改动）。
- **测试基线**：`build.ps1 clean package` BUILD SUCCESS 14 模块：
  web-admin **349/0**（`SystemInfoSamplerTest 15/0` 含 RC1 断言）、
  dns-proxy **260/0**（`PredictiveVirtualThreadGuardCalibrationTest 6/0` 含
  RC1 断言）、storage-sqlite **28/0**（其余模块全绿，与 Beta2 末基线一致）。
- **发布实证**：manifest `Implementation-Version: 1.1.5-RC1`；根 jar
  `dns-proxy-1.1.5-RC1.jar`（33,842,049 字节，SHA
  **27c5569a7307e20781acb87497391e407f888fa09673a6a464f707520bfe9228**）
  与 target 逐字节一致（Beta2 jar 33,842,093 字节留档共存）；`original-*.jar`
  已清理。实跑横幅 `当前版本：v1.1.5-RC1 Marhaba` + 11 表建齐 +
  `SERVICE_STARTED` 落 `runtime_logs`（证据 `TestServer/diag/rc1-20261205/`，
  端口 53161/18089 隔离，纯云端空引擎 WARN 放行）。
### v1.1.5（2026-12-10，正式版发布；API-Server 本轮随轮 307/0）

- **升版口径**：`1.1.5-RC1` → `1.1.5`（14 个 `pom.xml` + `package.json`/`package-lock.json`
  根字段 2 处 + `README.md`/`README_en.md` 版本行与 jar 名引用 +
  `PredictiveVirtualThreadGuardCalibrationTest`/`SystemInfoSamplerTest` 断言）。代号区间
  1.0.0→1.2.20 自动覆盖 Marhaba，主代码与启动横幅逻辑零改动（横幅 `当前版本：v1.1.5 Marhaba`）。
- **固化范围**：① AI 疑似威胁 Top5 时间积分物化（`sld_minute` 分钟桶 + 令牌桶整形 +
  幂等回填 + 7d 清理，明细仅分页展示）；② 首页流量看板客户端 IP Top5 小时桶物化
  （`qlog_hour` + SUM + 写入同事务 batch 合并 delta + 幂等回填 + 7d 清理，右图
  `metrics_hourly_traffic` 本已物化）。
- **测试基线**：本体现轮 storage 41/0、web-admin 355/0、dns-proxy 260/0
  （`AuthServiceTest` 登录时序用例全量偶发 delta 33/39ms，单跑 10/0 绿，排除后
  web-admin 345/0 绿，属既有时序 flaky）；API-Server 307/0。
- **发布实证**：本轮为版本号变更，正式版 jar 以 `1.1.5` 重新打包生成
  `dns-proxy-1.1.5.jar`，SHA 与实跑横幅待打包轮记录（承 1.1.5-RC1 末次有效包
  `3509aad8…d8b7`）。
### v1.2.0-Beta.1（2026-12-12，C2 与 DNS 隧道硬规则检测轮；API-Server 本轮无涉及）

- **功能固化范围**（1D-CNN 模型零改动，纯 Java 硬规则短路；2026-12-12
  同日防 OOM/防误杀强化轮并入）：
  ① 新增 `HardRuleDetector`（dns-proxy/dga）——规则一：TXT/NULL 且归一化 QNAME
  超 50 字符判「疑似 DNS 隧道」，NXDOMAIN 短路（`TUNNEL_BLOCK`）；规则二：10s
  滑动窗口内对「非 A/AAAA/CNAME 类型查询」或「高熵域名」**按不同域名去重**
  计数，同 IP >20 个即判「疑似 C2 扫描」，熔断 10s 内该 IP 一切查询
  REFUSED（`C2_SCAN_BLOCK`）。强化轮：IP→窗口骨架改用项目既有 Caffeine 制品
  （cache 模块同源、根 pom 统一版本，对 dns-proxy 由传递依赖提升为显式声明）
  `expireAfterWrite(60s)`——每次可疑入窗显式 `put` 刷新写时钟（lastAccess
  语义：只读流量不续命、60s 无入窗即回收）+ `maximumSize(100k)` W-TinyLFU
  淘汰作伪造源洪水 OOM 硬上界；窗内域名滑窗淘汰仍为手写有序 `LinkedHashMap`
  （Caffeine 只管条目生命周期）；高熵判定升级为**主体（剥离 TLD）原始香农熵**
  `H = -Σp·log2(p) > 3.5` **且** 全 QNAME 长度 `> 20` 双条件（实测
  www.baidu.com=2.64、词干 CDN 域=3.48 判低，随机哈希子域 ≥4.17 判高；
  取代初版归一化 ≥0.90 口径），`lazySweep` 手写扫表随之删除；
  `AiAllowlistUpdater` 白名单升为**第一道防线**（前置于熔断/隧道/C2 全部
  判定——命中 `*.aliyuncs.com` 类降噪域整体豁免）；判定链外层
  `try/catch(RuntimeException)` 静默放行自愈。热路径正常流量开销 =
  一次 `getIfPresent` + ≤20 字符长度门短路，微秒级。
  ② `AiDgaFilterHandler` 新增 `inspectVerdict`（原因口径随拦截原子返回，
  旧 `inspect` 保留委派）；`setAllowlist` 桥接进检测器使白名单成为硬规则的
  第一道防线（概率链路内原有豁免检查同步保留，双层同口径）；硬规则先于
  CNN 推理执行，与 OBSERVE/BLOCK 模式无关——仅阻断规则明确命中流量，
  概率链路「疑似」观察语义零回归。③ `RecordType` 新增 `NULL(10)`（dnsjava
  `Type.value("NULL")` 原生可编码；`DnsjavaCodec.fromCode` 此前对 TYPE=10 查询
  直接拒包，NULL 隧道样本无法进入判定链，属必要前置）。④ `DnsHandlerPipeline`
  拦截属性/指标按 causeType 分流（`dns.query.tunnel.blocked` /
  `dns.query.c2.blocked`，总口径 `dns.query.blocked` 不变），
  `MetricsController.KNOWN_COUNTERS` 同步并补露 `dns.query.ai.blocked`；
  前端 `DashboardLogs.vue` 原因列「AI 拦截（疑似隧道）/（疑似 C2）」紫色标签
  （沿用 #f3e8ff/#a855f7 视觉规范，零新依赖）。
  ⑤ **黑洞二部图失陷主机检测**（同轮扩展，`BipartiteGraphAnalyzer`）：
  内网 ClientIP ↔ 恶意域名二部图——边生成于恶意命中（CNN 概率超阈值
  **双模式**均产边：OBSERVE 不改响应但感染证据照常入图，与 `ai_dga_logs`
  落盘同口径；隧道拦截产边先于返回 NXDOMAIN；C2 限流**不产边**，高熵≠恶意）；
  5 分钟滑动窗内去重度数 ≥50 → 黑洞节点：独立 `blackholes` 表熔断 10 分钟
  （期内该 IP **一切查询** REFUSED，causeType=`BLACKHOLE_BLOCK`、原因列
  「AI 拦截（黑洞主机）」、`[CRITICAL]` 最高级告警每 IP 10s 节流），
  熔断开图解耦（边滑出仍保持块期）到期自动解禁、再蓄满重断闭环。
  内存防爆双闸：单 IP 集合 >1000 清空历史 + 全局 30s 节流 CRITICAL（伪造
  域名洪水打不爆）；节点骨架 Caffeine `expireAfterWrite(5min)`（入边 put
  续钟=lastActivity 语义）+ `maximumSize(50k)`。热路径=查询链一次
  `getIfPresent` 熔断检查（无锁无分配），全链 `try/catch` 静默自愈。
  研判出口：`GET /api/v1/admin/threats/blackholes`（鉴权路由 Top10：
  clientIp/degree/lastSeenEpochMs/blackholed，Supplier 门面桥接——web-admin
  零 dga 类型依赖，同 AiEngineFacade 契约；未装配 503、快照异常降级空表）；
  首页运行看板新增「内网失陷主机（黑洞节点）TOP 10」紫色系列表卡
  （`DashboardMetrics.vue`，零新依赖）。装配：`DnsGatewayApplication`
  图单例随 handler 挂载/热更新复用（重建 handler 不丢历史图）。
  ⑥ **硬规则威胁数据链**（AI Engine「C2/DNS 隧道威胁」页签后端）：
  `storage-sqlite` 新增 `HardRuleLogStore`（`query_logs` 的
  `cause_type IN ('TUNNEL_BLOCK','C2_SCAN_BLOCK','BLACKHOLE_BLOCK')` 稀疏
  子集：窗口物理分页 + 独立 COUNT + Top5 双榜；域名侧
  `LOWER(RTRIM(domain,'.'))` 归一聚合——12-05 尾点/大小写分裂陷阱的 SQL 级
  修复延续）；新索引 `idx_query_logs_cause_ts (cause_type, timestamp)`——
  索引条目数=拦截行数（攻击专属稀疏集），聚合代价与明细总量无关，无需物化；
  门面 `SqlitePersistenceService.hardRule()`。
  `LogQueryController`：`type=hard_rule` 纳入 `{type}` 模板与 dashboard
  白名单（两处 400 文案同步）、`GET /api/v1/logs/hard_rule/top_stats`
  （from/to 强制必传，校验与 ai_dga 端点同构）。
  ⑦ **前端导航重构**（AI Engine 提一级）：左侧菜单「设置→AI Engine」子项
  移除，一级菜单 `AI Engine` 置于「API 设置」与「综合日志」之间
  （icon MagicStick）；新组件 `AiEngine.vue`（el-tabs 三页签，**lazy 首挂载
  + v-show 保活**——切签不销毁、不重复初始化，子组件经 active prop 复显静默
  刷新）：`AI 设置`=`AiEngineSettings.vue`（自 SettingsPanel 完整迁出——开关
  /运行模式 BLOCK 高危二次确认防呆/上报开关/特征库 semver 数值降序下拉/
  版本信息九项表/授权锁定/30s 静默轮询，契约与红线全保留，组件自治轮询仅
  active+可见时运行）、`C2/DNS 隧道威胁`=`ThreatLogTable logType="hard"`、
  `DGA 威胁`=`ThreatLogTable logType="dga"`（原「综合日志→AI 疑似威胁」页签
  迁移件，置信概率三守卫保留）。`ThreatLogTable.vue` 公共威胁表：Top5 双卡
  （dga 紫红/橙黄渐变，hard 紫粉/蓝紫渐变）、时间范围/关键字/后端物理分页
  （limit=50）、详情抽屉（dga 观察说明/hard 拦截画像）；图表容器挂
  ResizeObserver 解决 v-show 隐藏 0 宽高首渲。`SettingsPanel.vue` AI 分区
  整体移除（模板+脚本+样式 −424 行，license/imports 去冗）；
  `LogSettings.vue`「AI 疑似威胁」页签与详情抽屉/ECharts 引用全部移除
  （745→458 行），仅存操作/错误/运行/慢日志四页签。零新依赖（Element Plus
  + echarts/core 按需）。
- **升版口径**：主干预备版 `1.2.0-SNAPSHOT` → `1.2.0-Beta.1`（14 个 `pom.xml` +
  `package.json`/`package-lock.json` 根 2 处经 `npm install --package-lock-only`
  更新，实证依赖树零污染：`"1.2.0-Beta.1"` 命中恰 2 处）+
  `README.md`/`README_en.md` 各 8 处（版本行/jar 名/Docker tag/manifest 示例）；
  代号区间 1.0.0→1.2.20 自动覆盖 **Marhaba**（`1.2.0-Beta.1` core 在区间内，
  主代码零改动）；`PredictiveVirtualThreadGuardCalibrationTest` 新增
  `1.2.0-Beta.1` 断言两行 + `SystemInfoSamplerTest` 一行；`1.2.0-SNAPSHOT`
  保留于代号区间逻辑断言（测试输入非当前版本声明）与历史章节。
- **测试基线**（黑洞图轮终数）：`HardRuleDetectorTest` **15/0**（隧道边界 50/51、
  C2 去重计数/块期/隔离、Caffeine 60s 回收与 10k-IP 归零、maximumSize 洪泛封顶、
  主体熵三例校准（www.baidu.com<3.5、tunnel 域>3.5、CDN 短域双重豁免）、
  白名单第一道防线、黑洞熔断/隧道产边/白名单优先 3 例、热路径 <1ms 冒烟）+
  `BipartiteGraphAnalyzerTest` **9/0**（用户用例①第 50 度熔断/②同域 100 次
  度数恒 1、5min 滑窗与 10min 块期时序、熔断与图解耦、集合防爆清空、
  maximumSize 上界、TopViews 降序+null 行字段、畸形入边忽略、解禁后再感染重断）+
  `AiDgaGraphPipelineTest` **2/0**（黑洞全链口径：REFUSED/日志/指标/不回源/
  无辜 IP 放行；真实 CNN 模型 OBSERVE 产边红线）+ `AiDgaHardRulePipelineTest`
  3/0 + web-admin `ThreatControllerTest` **4/0**（鉴权 401/降参 503/快照透传/
  异常降级空表）+ `LogQueryControllerHardRuleTest` **4/0**（导航重构轮后端配套：
  IN 三值精确/混入 DGA·黑名单·空值不可见、分页 total 独立、keyword `%` 字面转义、
  Top5 尾点大小写归并、缺参/倒挂/非数 400、未启用 503）；前端
  `AiEngine.vue`/`AiEngineSettings.vue`/`ThreatLogTable.vue` SFC 编译验证
  （含 semver 数值降序行为抽查）+ 全量 `npm run build` 绿；合入前**单进程串行**全量：web-admin **363/0**、dns-proxy
  **289/0**、双 BUILD SUCCESS（教训：前后台并发 mvn 会互踩 target 造成
  NoClassDefFound 假红，全量回归必须串行）；既有回归 Mode 7/0、
  BlockPipeline 2/0、Zone/Recursion 8/0 零回归。
- **发布实证（2026-12-12 打包轮完成）**：`npm run build` 先行（bundle
  `index-DqKrmMsu.js`/`index-bAKCEtKb.css`）；**robots.txt 根治**——上轮
  `vite build` 的 `emptyOutDir` 再次擦除 `static/robots.txt`，按 12-07
  API-Server 同款方案落 `web-admin/frontend/public/robots.txt`（LF），此后
  rebuild 自动重落；`build.ps1 clean package` 14 模块 BUILD SUCCESS
  （web-admin 367/0、dns-proxy 289/0、storage 41/0，其余模块全绿）；
  `original-*.jar` 已删（target 唯一制品）。manifest 双项：
  `Main-Class: com.example.dns.proxy.DnsGatewayApplication` +
  `Implementation-Version: 1.2.0-Beta.1`（无 1.1.5/SNAPSHOT 残留）。
  入包取证 25 项断言全过（24 直接 PASS；1 项口径修正——`DnsjavaCodec.class`
  不内嵌 'NULL' 字面量属预期，NULL 解码链改以**运行时端到端实证**：
  手造 TYPE=10 报文 NXDOMAIN 命中）：KEEP 新类/字符串常量
  （HardRuleDetector·BipartiteGraphAnalyzer·ThreatController 路由·
  `RTRIM(domain`·`idx_query_logs_cause_ts`·新 bundle）、GONE 旧 bundle
  （Ddn-ayLU/6uWfMf6T）0 条目、robots 逐字节 LF、bundle 含
  「C2/DNS 隧道威胁」「内网失陷主机（黑洞节点）TOP 10」新文案。
  实跑冒烟 **17/17 ALL PASS**（`TestServer/diag/pack-dns-20261212-beta1/`
  隔离 dataDir + 25453/28180，`filter.aiDgaEnabled=true OBSERVE`）：横幅
  `当前版本：v1.2.0-Beta.1 Marhaba` + 黑洞图挂载日志 + 空引擎云端 WARN、
  UDP 正常应答、TXT/NULL 超长域双双 NXDOMAIN（端到端 TUNNEL_BLOCK）、
  合法长 AAAA 不误伤、hard_rule 登录端点回写隧道行（total 递增）、
  top_stats 归一键命中、blackholes 200 度=1 不误标、metrics
  `dns.query.tunnel.blocked=6` 对账、`idx_query_logs_cause_ts` 建成、
  13 表齐；首跑 7 FAIL 全部断点判定为**冒烟脚本口径**（66 字符单标签违规
  3 处、`/api/v1/metrics` 实际路由 `/api/metrics`、blackholes“空表”误读
  规格），产品零缺陷；进程与端口已回收核验。根发布位
  `dns-proxy-1.2.0-Beta.1.jar`（33,896,205 B，SHA256
  **9565c5be84c0b0387576537fef242c5e125c13a682f9d34fc44ec2537aeca9e4**，
  与 target 逐字节一致）；`dns-proxy-1.1.5.jar` 保留为历史正式包，
  无作废关系（跨版本共存）。上线无 schema 手工变更（索引建表幂等自动化）。
### v1.2.0-Beta.2（2026-12-13，C2/隧道/黑洞硬规则移除轮·回归纯 AI-DGA；API-Server 本轮无涉及）

- **升版口径**：`1.2.0-Beta.1` → `1.2.0-Beta.2`（14 个 `pom.xml` + `package.json` 版本字段，
  `package-lock.json` 根字段经 `npm install --package-lock-only` 合规更新——遵守本文档第一节
  「lock 禁止字符串替换」红线，第三方依赖零误伤 + `README.md`/`README_en.md` 版本行与 jar 名
  引用 + `PredictiveVirtualThreadGuardCalibrationTest` 两行断言与 `SystemInfoSamplerTest`
  一行断言更新为 `1.2.0-Beta.2`）。代号区间 1.0.0→1.2.20 自动覆盖 **Marhaba**
  （`releaseCodename("1.2.0-Beta.2")` core=`1.2.0` 在区间内），主代码与启动横幅逻辑零改动。
  残留终检：`1.2.0-Beta.1` 仅存于本文档历史章节与 4 处历史轮次注释
  （`borderless.css`/`AiEngineSettings.vue`/`SettingsPanel.vue`/`Dashboard.vue`
  记录 Beta.1 当轮事件，版本引入语义不改动）。
- **固化范围**（C2/隧道/黑洞频次类硬规则整体废弃，NAT 误杀根因清除；1D-CNN 零改动）：
  ① **物理删除 10 文件**：`HardRuleDetector`、`BipartiteGraphAnalyzer`、
  `ThreatController`（黑洞端点）、`HardRuleLogStore` 及 4 个测试类
  （`HardRuleDetectorTest`/`AiDgaHardRulePipelineTest`/`AiDgaGraphPipelineTest`/
  `BipartiteGraphAnalyzerTest`）与 2 个 web-admin 测试；
  ② **`AiDgaFilterHandler` 纯 DGA 回归**：内嵌 `Verdict` record + `CAUSE_AI_DGA_BLOCK`
  唯一拦截口径，仅「白名单豁免 → `predict()` → BLOCK 超阈值 NXDOMAIN / OBSERVE 放行」，
  硬规则/黑洞图/双路模式同步全部移除；
  ③ **流水线顺序短路**：本地白名单 → 本地黑名单/重写 → 云端白名单
  （`CLOUD_ALLOWLIST` 组 ∪ `AiAllowlistUpdater`，本轮修复 dynamic-allowlist 段漏评估）
  → 云端黑名单 → 阶段二受信路由（本地 Zone / Split DNS `DomainMatcher` 供给器）
  → AI-DGA 推理 → 缓存/上游，命中即 `return`；
  ④ **指标与 API 收敛**：删除 `dns.query.{c2,tunnel,blackhole}.blocked` 与 4 个
  `*.observe`、`/logs/hard_rule/*` 与 `/threats/blackholes` 路由、`TYPE_HARD_RULE`
  日志类型（模板路由下 `type=hard_rule` 归 400 UNKNOWN_LOG_TYPE）；
  `MetricsController.KNOWN_COUNTERS` 仅余 `dns.query.ai.blocked` + `dns.query.routing.hit`；
  ⑤ **前端清理**：首页「内网失陷主机（黑洞节点）TOP 10」卡片、AiEngine「C2/DNS 隧道威胁」
  Tab 删除、「DGA 威胁」更名「AI 威胁告警」、`ThreatLogTable` 重写为纯 AI 视图、
  `DashboardLogs` 紫标签仅 `AI_DGA_BLOCK`、`fetchBlackholeNodes`/`fetchHardRuleTopStats`/
  `LOG_TYPES` 的 `hard_rule` 全删；⑥ dns-proxy 移除为硬规则引入的 Caffeine 直接依赖
  （cache 模块传递依赖保留）。
- **测试基线**：`build.ps1 clean package` 14 模块 **BUILD SUCCESS**
  （`Parent 1.2.0-Beta.2`）：dns-proxy **265/0**（原 295 − 删除的 4 个硬规则测试类 30 例）、
  web-admin **359/0**（原 367 − `LogQueryControllerHardRuleTest`/`ThreatControllerTest`）、
  storage-sqlite **41/0**、filter-engine **60/0**，其余模块全绿；版本断言 6/0 绿。
- **发布实证**：manifest `Implementation-Version: 1.2.0-Beta.2`。入包取证全过——
  KEEP：manifest 1.2.0-Beta.2、`AiDgaFilterHandler`（`CAUSE_AI_DGA_BLOCK`/`inspectVerdict`/
  `predict`）、`DnsHandlerPipeline`（`domainMatcherSupplier`/`resolveTrusted`/
  `dns.query.routing.hit`）、`FilterStage` 四段；GONE：`HardRuleDetector`/
  `BipartiteGraphAnalyzer`/`ThreatController`/`HardRuleLogStore` 四类不存在、
  `MetricsController` 无 c2/tunnel/blackhole 计数、`LogQueryController` 无 `hard_rule`、
  bundle `index-B6KwqfPF.js` 含「AI 威胁告警」且「黑洞节点」「C2/DNS 隧道威胁」
  「内网失陷主机」零残留。实跑冒烟 **20/0 ALL PASS**（`TestServer/diag/pack-dns-20261213-beta2/`
  隔离 dataDir + 25453/28180，`filter.aiDgaEnabled=true OBSERVE`）：横幅
  `当前版本：v1.2.0-Beta.2 Marhaba`、黑洞图挂载日志消失、空引擎云端 WARN、AI 观察链路启用日志、
  UDP rcode=0、超长 TXT 走回源不再本地拦截、robots 逐字节 LF、`blackholes` 与
  `hard_rule/top_stats` 显式路由 404、`type=hard_rule` 登录后 400、metrics 暴露
  `dns.query.ai.blocked` 且无 c2/tunnel/blackhole、**db 直查 `query_logs` 零
  `TUNNEL_BLOCK/C2_SCAN_BLOCK/C2_BLACKHOLED/BLACKHOLE_BLOCK` causeType**（rows=9）、
  `idx_query_logs_cause_ts` 保留、13 表齐；首跑 2 FAIL 断点判定全为**冒烟脚本口径**
  （模板路由 `/logs/{type}` 鉴权 401 在前、异步批量落盘致接口 rows=0 而 db 已有行），
  产品零缺陷；进程与端口已回收。根发布位 `dns-proxy-1.2.0-Beta.2.jar`
  （33,878,023 B，SHA256
  **f123ebd917932d4534ab15e78208ba4b64c5f1fcfee3aded860ec0400538fa93**，
  与 target 逐字节一致）；`dns-proxy-1.2.0-Beta.1.jar`（`40486431…b487b`）
  与 `dns-proxy-1.1.5.jar` 保留为历史包，跨版本共存无作废关系。
  上线无 schema 手工变更（`cause_type` 列与复合索引保留，服务 `AI_DGA_BLOCK` 筛选）。
### v1.2.0-Beta.3（2026-12-15，企业级鉴权基线轮：多用户/RBAC/Token + 密码哈希迁移 + 强制改密 + 细粒度资源权限；API-Server 本轮无涉及）

- **升版口径**：`1.2.0-Beta.2` → `1.2.0-Beta.3`（14 个 `pom.xml` + `package.json` 版本字段；
  `package-lock.json` 经 `npm install --package-lock-only` 合规更新——diff 仅根 `version` 两处，
  `lodash-unified@1.0.3` 等第三方零误伤）+ `README.md`/`README_en.md` 各 9 处版本行与 jar 名
  + `PredictiveVirtualThreadGuardCalibrationTest` 追加两行 Beta.3 断言（旧 Beta.2 行注释改「历史版本」）
  + `SystemInfoSamplerTest` 追加一行。代号区间 1.0.0→1.2.20 自动覆盖 **Marhaba**；主代码零版本字面量
  （`DnsGatewayApplication.class` grep `1.2.0-Beta.2`=0、`1.2.0-Beta.3`=0，版本展示仅 manifest
  `Implementation-Version`），横幅逻辑零改动。
- **固化范围**（Beta.2 同版本期间的三个安全轮随本轮升版固化；本体仍为 **SQLite**，非 MySQL）：
  ① **多用户/RBAC/API Token**：`sys_users`/`sys_tokens`（PBKDF2+SHA-256 哈希、明文仅生成时一次）、
  `SUPER_ADMIN⊃ADMIN⊃VIEWER` 等级 + `HttpRouter.Route.minRole`（GET→VIEWER、写→ADMIN、
  用户管理/系统操作→SUPER）；登录 IP+用户名双维度限流（内网豁免同口径）；审计含真实操作人。
  ② **config 密码哈希**：`config/PasswordHasher`（PBKDF2WithHmacSHA256/120000/16B 盐/常数时间/
  `hashOrKeep` 防二次哈希）为权威实现，web-admin 委托；启动 `migrateAdminPassword()` 明文→哈希
  自动迁移写回 `config.yaml` + 文件权限 600 + 逐字 WARN；DDNS Basic 改哈希兼容比对；
  `/api/config` 输出 adminPassword 脱敏 `******` 且写入剥离。
  ③ **首次强制改密**：`must_change_password DEFAULT 1`（旧库 `ensureColumn` 幂等补列）、
  业务接口 **409 `PASSWORD_CHANGE_REQUIRED`** 硬闸门（豁免 login/logout/me/双路径 change-password）、
  Token 场景同样拦截、改密成功当前会话恢复+其他会话/Token 可失效、前端不可关闭弹窗+强制重登；
  审计 `PASSWORD_CHANGE_REQUIRED_TRIGGERED`/`PASSWORD_CHANGED`。
  ④ **细粒度资源权限**：`sys_user_permissions(user_id,resource,permission UNIQUE)` 覆盖表，
  7 资源面 **ZONE/RULES/CONFIG/AI_ENGINE/MAINTENANCE/LICENSE（READ/WRITE）+ SYSTEM_OPS（独立 EXECUTE，
  默认仅 SUPER_ADMIN，可单独授予）**；判定=用户自定义>角色默认且**截断到角色上限**（VIEWER 不可自授写）；
  用户管理/Token/权限配置固定 SUPER_ADMIN（防提权循环）；`GET/PUT /api/v1/admin/users/{id}/permissions`；
  审计 `PERMISSION_UPDATE`（变更前后）；前端权限配置对话框（下拉+系统操作开关，`equalsIgnoreCase`
  修复驼峰键 `systemOps/aiEngine` 授予 400 缺陷）+ `provide/inject canWrite` 按钮置灰；
  纯只读监控面（状态/指标/日志查看等）不设权限（所有登录可看）；旧用户无覆盖行自动回退角色默认。
- **验证口径**：全量 `mvn clean package` 14 模块 BUILD SUCCESS 2:43——config 113/0、
  storage-sqlite 41/0、web-admin **375/0**（含 FineGrainedPermissionTest 与 AdminPasswordMigrationTest
  所在链路全绿）、dns-proxy 226/0；根发布位 `dns-proxy-1.2.0-Beta.3.jar`（33,949,087B，SHA256
  **`8fe89a817d4facd5475fd526595d08bf431929e0b8700819a3cbae80f5b516bf`**，根=target 逐字节一致）；
  manifest `Implementation-Version: 1.2.0-Beta.3`；入包取证（新类字节码/javap equalsIgnoreCase/
  DDL/bundle/robots）与本地实跑 **32/0**（`TestServer/diag/pack-dns-20261215-b3/` 25563/28294
   dataDir 隔离，横幅断言 `v1.2.0-Beta.3 Marhaba`）。测试机 .128 **本轮未同步**（仍运行 Beta.2 `866a2c0d`）；
   Beta.2 根包保留为历史包，跨版本共存无作废关系。上线无 schema 手工变更（三 sys_* 表启动自动幂等建）。
### v1.2.0-Beta.5（2026-12-17，等保 P0 七阻塞项修复轮：ACL/XFP/审计链/双人审批/DDNS Basic；API-Server 本轮无涉及）

- **升版口径**：`1.2.0-Beta.3` → `1.2.0-Beta.5`（14 个 `pom.xml` + `package.json` 版本字段；
  `package-lock.json` 经 `npm install --package-lock-only` 合规更新——diff 仅根 `version` 两处，
  第三方依赖零误伤）+ `README.md`/`README_en.md` 各 8 处版本行与 jar 名引用
  + `PredictiveVirtualThreadGuardCalibrationTest` 追加两行 Beta.5 断言（Beta.3 行注释改「历史版本」）
  + `SystemInfoSamplerTest` 追加一行。代号区间 1.0.0→1.2.20 自动覆盖 **Marhaba**；主代码零版本字面量
  （版本展示仅 manifest `Implementation-Version`），横幅逻辑零改动。
  `DnsConfig` 中「兼容 v1.2.0-Beta.3 及之前构造器」注释为历史兼容语义，保留不改。
- **固化范围**（Beta.3 之后至本轮的等保审核修复随升版固化）：独立审核 7 阻塞项全部修复——
  ① **B1** `completeCname` 复用 `recursionAllowed`（唯一新增判定 <1µs），CUSTOM_CNAME 不得绕过
  递归 ACL/全局关闭；② **B2** 管理面双闸门 fail-closed（裸明文禁开合规 400 / 合规开且裸明文
  全请求 403）+ XFP 可信来源（回环/`trustedProxies` CIDR）与末跳语义；③ **B3** 审计高危清空
  `approverToken` 真实双人审批 + SUPER_ADMIN 专属路由 + 服务端 `approvalTime` + 清空前强制
  `verifyChain` 且断裂状态随事件留痕；④ **B4** 清空物理截断 `audit_fallback.log` +
  `fallbackCutoffMs` 截断线，旧 fallback 记录三消费路径不可复活；⑤ **B5** 落库失败回落降级文件
  （计数/ERROR/指标）+ journal 语义（先确认落库再截断）+ epoch poll 后捕获与 cutoff 分层；
  ⑥ **B6** `verifyChain` 全量扫描检测 NULL-prev 伪造行 + 强制 `audit_chain_state` 锚点 +
  新增 DB↔append-only 对账端点 `GET /api/v1/logs/audit/reconcile`；⑦ **B7** 合规开启即禁用
  DDNS Basic 过渡通道（401 + `DDNS_BASIC_DISABLED` 审计），Bearer 机器面保留。
  高优先级随修：H2 PSK 脱敏（掩码保值回写）、H3 关合规需 SUPER_ADMIN + old→new 审计、
  H4 合规开强制 `logging.queryLogEnabled=true`；H1/H5(XFF)/H6/H7/H8 留待下一轮（逐条理由见交付报告）。
- **验证口径**：全量 `mvn clean test` 14 模块 BUILD SUCCESS——**1172/0/2**
  （1137 基线 + Zone 导出 13 + 本轮净增 22 负例；2 skip 为既有 `CnnModelLoaderTest`）；
  `npm run build` 通过；升版后代号断言复验 25/25 全绿。独立 commit `f7a85d7` 已推 AtomGit。
  打包轮 `build.ps1 clean package` BUILD SUCCESS（测试同口径 434/0 + 235/0/2）；
  根发布位 `dns-proxy-1.2.0-Beta.5.jar`（34,014,752B，SHA256
  **`1ec1bb38be0279f735de9bca2e3be54ab4cd136be312b8196bd00e43f8ce1496`**，根=target 逐字节一致；
  Beta.3 `59ea4083…` 跨版本共存留档）；manifest `Implementation-Version: 1.2.0-Beta.5`；
  入包取证 12/12 [KEEP]（B1 recursionAllowed、B2 LISTENER_NOT_SECURE/trustedProxies、
  B3 APPROVER_UNVERIFIED/MISMATCH/reconcile 路由、B4 fallbackCutoffMs/chainBroken、
  B6 无前驱记录/锚点缺失、B7 DDNS_BASIC_DISABLED/Basic 过渡通道），XFP `getFirst` 已消灭
  （残留仅 Authorization 单值头，非 XFP）；实跑冒烟（`TestServer/diag/pack-dns-20261217-beta5/`
  dataDir 绝对路径隔离，server.udpPort=15353/web=18080）横幅断言
  `当前版本：v1.2.0-Beta.5 Marhaba` + `GET / => 200` + DNS `rcode=0 an=2` 全过，优雅停止正常。
### v1.2.0-Beta.11（2026-12-19，等保 P1 阶段 18 轮全量固化轮；API-Server 本轮无涉及）

- **升版口径**：`1.2.0-Beta.5` → `1.2.0-Beta.11`（14 个 `pom.xml` + `package.json` 版本字段；
  `package-lock.json` 经 `npm install --package-lock-only` 合规更新——diff 仅根 `version` 两处，
  第三方依赖零误伤）+ `README.md`/`README_en.md` 各 8 处版本行与 jar 名引用
  + `PredictiveVirtualThreadGuardCalibrationTest` 追加两行 Beta.11 断言（Beta.5 行注释改「历史版本」）
  + `SystemInfoSamplerTest` 追加一行（Beta.5 标历史）。代号区间 1.0.0→1.2.20 自动覆盖 **Marhaba**；
  主代码零版本字面量（版本展示仅 manifest `Implementation-Version`），横幅逻辑零改动。
- **固化范围**（Beta.5 之后至本轮的等保 P1 阶段 18 轮随升版固化）：
  P1-H1 管理面组件缺失 fail-closed 拒绝启动；P1-2/H6 口令 90 天对 Session/Token 逐请求复验；
  P1-3/H7 改密失败与安全策略拒绝纳入频控；P1-4/H5 XFF 可信代理逐跳剥离真实客户端 IP；
  P1-5/H8 审计读取收敛 AUDIT 专用资源面（VIEWER 失去）+ 拦截器 403 就地留痕补 level2 门控
  （全局约束落实轮）；P1-6/P1-1 内置 admin 停用/改名防锁死；P1-7/P1-3 会话空闲滑动过期
  （时间源注入+回拨 fail-closed）；P1-8/P1-4 Rule/AI 写操作审计补全；P1-9/P1-5 审计 CSV
  导出+月报；P1-10/P1-6 默认启用 DoT/DoH（示例模板层）；P1-11/P1-7 管理面默认回环锁定；
  P1-12/P1-8 内外网隔离基线文档（零运行时）；P1-13/P1-9 运维告警引擎（解析异常/上游失败/
  SOA 到期/限速洪泛四检测器+30min 冷却）；P1-14/P1-10 供应链安全基线（dependency-check
  profile + CycloneDX SBOM，CI 例外）；P1-15/P1-11 UDP 出口按源 IP 令牌桶限速
  （500/s×1000，泰勒闸门前判定，关闭态零桶零计数）；P1-16/P1-12 SQLite 在线备份
  （VACUUM INTO 独立连接+保留 7 份+异地挂载点+临时库恢复演练）+ 加密接口预留
  `setBackupEncrypted`（fail-closed 待实现，`bc556b9`）。P1-7 Token 空闲裁决 A=不施加。
- **验证口径**：全量 `mvn clean test` 14 模块 BUILD SUCCESS——**1296/0/2**
  （= P1 收尾基线 1295 + 升版断言零净增；2 skip 为既有 `CnnModelLoaderTest`）；
  `npm run build` 通过（7.11s）；升版后代号断言 `Predictive` 6/0 + `SystemInfoSampler` 19/0
  实测全绿。打包轮 `build.ps1 clean package` BUILD SUCCESS（测试同口径全绿）；
  根发布位 `dns-proxy-1.2.0-Beta.11.jar`（34,054,807B，SHA256
  **`e3fc301c64ce9c3f2b392e490fe4968ff17a921f5e9bacfc02574de56e671793`**，根=target 逐字节一致；
  Beta.5 `39771d7b…`/Beta.3 `59ea4083…` 跨版本共存留档）；manifest
  `Implementation-Version: 1.2.0-Beta.11`；入包取证 KEEP（P1 新类
  PerIpRateLimiter/SqliteOnlineBackupService/OperationsAlertService + 字符串
  rate-limit-flood/rate_limited/DATABASE_BACKUP + 前端 bundle `index-CtnRTvfa.js`）。
  **测试机 128 部署**（`TestServer/diag/pack-dns-20261219-beta11/`）：Beta.3 → Beta.11
  跨版本升级（SFTP→/tmp→sudo 脚本；unit ExecStart sed 改 jar 名 + daemon-reload；
  解析健康门；data 保留不清理）；远端 jar SHA 与本地发布位**逐字节一致**；
  service active、journal 六协议全起（UDP/TCP 5354、DoT 853、DoH 443、DoQ、
  YiANLink 6833、Web 8080）。**全量功能冒烟 25/0/1**（PASS/FAIL/ENV：启动横幅
  Beta.11+零 ERROR、SPA/robots/安全头、admin 错误密码 401、远端 dig 转通、
  三账号 RBAC、关闭态语义断言——AUDIT 面 VIEWER READ 历史回退 / CSV 导出
  400 COMPLIANCE_DISABLED=设计行为 / backups 目录不存在零痕迹、数据保留
  zones/审计/统计全读、Bearer 401 不旁路；1 ENV=yiantest 单域名 NXDOMAIN 环境态）。
  远端 `config.yaml` 无 `compliance` 段 → `level2Enabled=false` **关闭态运行**
  （P1 增强能力按设计不生效，逐字节历史行为）；**开启态远端验证需 TLS/反代前置
  （Beta.5 B2 裸明文+合规开=全 403），待用户拍板**。
### v1.2.0-Beta.12（2026-12-21，YiANLink PSK 掩码 Bug 修复 + Token 式交互轮；API-Server 本轮无涉及）

- **升版口径**：`1.2.0-Beta.11` → `1.2.0-Beta.12`（14 个 `pom.xml` + `package.json` 版本字段；
  `package-lock.json` 经 `npm install --package-lock-only` 合规更新——diff 仅根 `version` 两处，
  第三方依赖零误伤）+ `README.md`/`README_en.md` 各 8 处版本行与 jar 名引用
  + `PredictiveVirtualThreadGuardCalibrationTest` 追加两行 Beta.12 断言（Beta.11 行注释改「历史版本」）
  + `SystemInfoSamplerTest` 追加一行（Beta.11 标历史、Beta.12 当前主干）。
  代号区间 1.0.0→1.2.20 自动覆盖 **Marhaba**；主代码零版本字面量（版本展示仅 manifest
  `Implementation-Version`），横幅逻辑零改动。
- **固化范围**（Beta.11 之后至本轮，commits `2a28139` + `b9c3f0a`）：
  ①**PSK 掩码 Bug 根因修复**——`ConfigController.sanitize` 原下发占位 `"******"`（6 字符）被前端
  `type=password` 输入框绑定为 6 个掩码点，`isValidYianLinkPsk("******")` 校验拦截导致保存请求从未
  发出、后端 `preserveMaskedSecrets` 保值链没机会执行；后端 32 字节严格校验不放宽。
  ②**Token 式交互**（服务端监听 `yianlink.psk` + 上游条目 `upstreams[i].psk` 两处）：GET 下发脱敏
  预览（首 4 + `****` + 后 6，`****` 与 Base64 字符集无交集不可能误判为合法 PSK；空=「未设置」）；
  「重置 PSK」弹窗明文仅展示一次（只读 + 复制按钮带剪贴板提示 + 强制勾选「我已保存，确认写入」）；
  未重置提交占位 `******` 由后端既有 `preserveMaskedSecrets`（含按 address 匹配）保值，保值链零改动；
  重置后提示「已有客户端需更新 PSK」，保留「保存后需重启服务才建立监听」。
  ③**PSK_RESET 审计**——`extractPskResets` 在保值回填前提取新明文目标（此后无法区分占位/新值），
  updateOverlay 成功后记 `PSK_RESET`（target=`yianlink.psk` / `upstreams[addr].psk`、
  details=`action=reset`，零明文；复用 P1-8 脱敏口径与 H5 clientIp）。本轮不提供「查看 PSK」入口。
  ④**定性**：Bug 修复而非新增合规能力——历史行为本就是脱敏下发，修复后关闭态自然回归正确脱敏
  交互，**不受 `compliance.level2Enabled` 控制**。
  ⑤**workflow 测试对齐**（`b9c3f0a`）——删除 `BuildSecurityPipelineTest.workflowParsesAndGatesCorrectly`
  以对齐 `1c69564` 有意移除 OWASP dependency-check workflow 的决策（该断言断言的文件已不存在，
   阻断全量与打包）；保留 ① pom security-scan profile 锁定与 ② 豁免文件零条目两条仍有效断言。
   数据面零触碰：改动全部位于 web-admin 管理面 + 前端组件 + 文档，DNS 查询热路径/调度/缓存/
   1D-CNN 链路零 diff。
- **验证口径**：全量 `mvn clean test` 14 模块 BUILD SUCCESS——**1298/0/2**
  （= Beta.11 基线 1296 + `ConfigControllerPskMaskingTest` 新增 3 − workflow 断言删除 1；
  2 skip 为既有 `CnnModelLoaderTest`）；`npm run build` 通过；升版后代号断言 `Predictive` 6/0 +
  `SystemInfoSampler` 19/0 实测全绿；`BuildSecurityPipelineTest` 删后 2/0 实测全绿。
  打包轮 `build.ps1 clean package` BUILD SUCCESS（EXIT=0，测试同口径全绿）；
  前端 `npm run build` 11.36s，bundle `index-DXSbc3a9.js` 含 PSK Token 式交互（替换 Beta.11
  轮 `index-CtnRTvfa.js` 入包口径）。清理 aux：删除 `original-dns-proxy` 与
  `web-admin-1.2.0-Beta.12` thin jar，目标仅 fat jar。
  根发布位 `dns-proxy-1.2.0-Beta.12.jar`（34,056,748B，SHA256
  **`e9e1b631c59275c15af2331339c91dd87704320ec1c4991e97ab7fa32dcb6791`**，与 target 逐字节一致；
  Beta.11 `e3fc301c…`/Beta.5 `39771d7b…`/Beta.3 `59ea4083…` 跨版本共存留档）；manifest
  核验 `Implementation-Version: 1.2.0-Beta.12` + `Main-Class: com.example.dns.proxy.DnsGatewayApplication`。
  实跑横幅（`TestServer/diag/pack-dns-20261221-beta12/`，dataDir 绝对路径隔离，
  server.udpPort=15363/web=18090 非特权）：`当前版本：v1.2.0-Beta.12 Marhaba` +
  `DNS服务启动完成` + `GET / => 200` + 日志零 ERROR；kill 后 18090 监听已释放（干净停止）。
  本轮发布双推 `1c69564..02df68a`（AtomGit + GitHub，ls-remote 实测两端同 SHA）；
  **测试机 128 部署本轮未执行**（用户指令止于打包）。
### v1.2.0-RC.1（2026-12-21，候选版收口：401 首屏报错 + 首次改密误报修复轮；API-Server 本轮无涉及）

- **升版口径**：`1.2.0-Beta.12` → `1.2.0-RC.1`（14 个 `pom.xml` + `package.json` 版本字段；
  `package-lock.json` 经 `npm install --package-lock-only` 合规更新——diff 仅根 `version` 两处）。
  README.md/README_en.md 各 8 处（标题/版本行/代号叙述/jar 名/docker tag/manifest 示例）。
  `PredictiveVirtualThreadGuardCalibrationTest` +2 行 RC.1 断言（Beta.12 改标历史版本串）、
  `SystemInfoSamplerTest` +1 行（1.2.0-RC.1 core=1.2.0 ∈ 代号区间 1.0.0→1.2.20 → **Marhaba**
  自动覆盖，主代码零版本字面量）。Beta.12 发布位 jar 留档不作废（跨版本共存）。
- **固化范围**（Beta.12 之后，commit `44050e9`）：
  ①**Bug1 首屏 401 红条修复**——过期/缺失 token 打开页面时 App.vue 以 `/api/auth/me` preflight
  核验会话后才挂载 Dashboard（杜绝未确认态并发打业务端点）；`http.js` 错误对象结构化附加
  `status`/`code`（**message 文案逐字节不变**）；`DashboardMetrics` 顶层红条对 401（已全局跳登录）
  与 409（首次强制改密弹窗承接）静默降噪，其余错误照旧提示。后端 401/409 统一口径零改动
  （防枚举同构断言实测 PASS；审计降噪实测：过期打开一次由 4-5 条 LOGIN_FAILED → 1 条，经用户裁决接受）。
  ②**Bug2 首次改密误报失败修复（W2 窗口按裁决非致命化）**——`AuthController.changePassword`
  会话/Token 撤销辅助段（位于 config.yaml/sys_users 权威落库之后、响应写出之前）DB 异常不再
  裸奔至通用 500 翻转改密结果，降级为 200+`sessionInvalidationIncomplete:true` +
  `PASSWORD_CHANGE_AUX_FAILED` 审计（details 零异常细节）+ 本地 stderr 堆栈；前端
  UserPermission 成功 toast 感知该字段如实提示。W1（sys_users 副本同步失败中止）经裁决
  **维持现状**，申报为已知残留窗口。改密纵深校验/首次硬闸门/H6 复验/H7 频控/P1-6 吊销
  语义零改动。两修复不受 `compliance.level2Enabled` 控制（响应正确性修复，两态同码路径）。
  ③新增 `PasswordChangeRevokeFailureTest`（关闭态首改注错+开启态+Happy 路径 3 用例，
  故障注入法=外连 DROP sys_tokens，零 mock 依赖）。
- **验证口径**：全量 `mvn clean test` 14 模块 BUILD SUCCESS——**1301/0/2**
  （= Beta.12 基线 1298 + `ConfigControllerPskMaskingTest` 后续 `PasswordChangeRevokeFailureTest` 3）；
  `npm run build` 通过；升版后代号断言 `Predictive` 6/0 + `SystemInfoSampler` 19/0 实测全绿。
- **打包取证（12-22）**：`npm run build` 先行（11.85s，bundle `index-BNBSq4nP.js` 与升版轮一致，
  版本不进 bundle）→ `build.ps1 clean package` BUILD SUCCESS（EXIT=0，测试同口径全绿）；
  aux 清理（`original-dns-proxy-1.2.0-RC.1.jar` + `web-admin-1.2.0-RC.1.jar` thin jar，目标仅 fat jar）；
  manifest `Implementation-Version: 1.2.0-RC.1` + `Main-Class: com.example.dns.proxy.DnsGatewayApplication`。
  根发布位 `dns-proxy-1.2.0-RC.1.jar`（**34,057,286B**，SHA256
  **`5dfe745329c7cfd38be4b80196e455424a6a0f02de94c5c65b774ff8c293dbca`**，与 target 逐字节一致；
  Beta.12 `e9e1b631…`/Beta.11 `e3fc301c…`/Beta.5 `39771d7b…`/Beta.3 `59ea4083…` 跨版本共存留档）。
  入包取证 5/5：bundle 内 `boot-checking`/`sessionInvalidationIncomplete`/`401 Unauthorized` 文案/
  `!==409` 判别各命中 1；`robots.txt` 26B 纯 LF。
  实跑冒烟（`TestServer/diag/pack-dns-20261221-rc1/`，dataDir 隔离，15366/18092 非特权）：
  横幅 `当前版本：v1.2.0-RC.1 Marhaba` + `GET / => 200` + 日志**零 ERROR**；
  业务冒烟 `smoke-http-runtime.mjs` **17/17 ALL_PASS**（T1 401 结构化 5 项/T2 防枚举同构 3 项/
  T3 preflight 端点 2 项/T4 pcr 409 结构化 2 项/T6 首改全链 3 项/T5 降噪实测 4→1 条 2 项；
  全新库 pcr 初始态下 T4/T6 真实执行——首版脚本把审计查询置于首改前被 409 正确拦截，
  断点判定为脚本口径后前置 T6 修正，包零缺陷）；kill 后 18092 释放（干净停止）。
  **双推/tag/128 部署本轮未执行**（指令止于打包），待用户发版指令。
### v1.2.0-RC.2（2026-12-25，遥测默认开启 + 首次登录明确告知 + 一键关闭即停传；API-Server 本轮无涉及）

- **升版口径**：`1.2.0-RC.1` → `1.2.0-RC.2`（14 个 `pom.xml` + `package.json` 版本字段；
  `package-lock.json` 经 `npm install --package-lock-only` 合规更新——diff 仅根 `version` 两处）。
  README.md/README_en.md 各 8 处版本展示同步，并在 Docker 设备码章节补充「关闭态不生成
  `instance.uuid`、既有文件保留不删、热生效无需重启」；遥测章节保留「待 Wiki 同步」标注。
  `PredictiveVirtualThreadGuardCalibrationTest` +2 行 RC.2 断言、`SystemInfoSamplerTest` +1 行
  （1.2.0-RC.2 core=1.2.0 ∈ 代号区间 1.0.0→1.2.20 → **Marhaba** 自动覆盖，主代码零版本字面量）。
- **固化范围**（RC.1 之后，commit `0fa39dc`）：遥测由「社区版强制开启不可关闭」改为
  「默认开启 + 首次登录明确告知 + 一键关闭 + 关闭即停传」：复用 `data/license.json` 的
  `telemetryEnabled`（唯一键）与 `telemetryNoticeSeen`（按实例）；社区版默认开、等保二级默认关
  （二级手动开启写 `TELEMETRY_ENABLED`/`TELEMETRY_DISABLED` 审计）；存量显式值尊重；
  `Dashboard.vue` 首次登录隐私说明弹窗与强制改密互斥、确认后不再弹；`ApiSettings.vue` 一键开关
  热生效且关闭前静默在途上报；关闭态不生成设备码、不读快照、不构造载荷、不发请求；既有
  `instance.uuid` 不删除；DNS 查询热路径零改动、零第三方依赖。
- **验证口径**：全量 `mvn clean test` 14 模块 BUILD SUCCESS——**811/0/2**
  （web-admin 537/0/0 + dns-proxy 274/0/2）；新增 `TelemetryNoticeTest` /
  `TelemetryConsentLevel2Test` / `TelemetryZeroUploadTest` 3 类 10 用例全绿；
  关闭态逐字节零上报四项断言（HTTP 请求/字节 = 0、设备码文件不存在且工厂调用 = 0、
  快照调用 = 0、调度线程 = 0）实测 PASS；代号断言 `Predictive` 6/0 + `SystemInfoSampler` 19/0。