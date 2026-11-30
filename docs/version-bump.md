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
