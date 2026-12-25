简体中文 | [English](README_en.md) | [YiANDNSWiki(中文)](https://www.yiancloud.com.cn/yiandns_chinese_wiki) | [YiANDNSWiki(English)](https://www.yiancloud.com.cn/yiandns_english_wiki) | [软件隐私政策](https://www.yiancloud.com.cn/yiandns-rivacy)


# 易安云网联DNS网关系统(YiANDNS)（v1.2.0-RC.2 Marhaba）

企业级 DNS 服务系统：UDP/TCP 双栈监听、DoT/DoH/DoQ 与 YiAN-Link 加密传输、广告/追踪域名过滤、客户端分组策略与域名分流（Split DNS）、频率感知动态 TTL 缓存、多上游负载均衡/趋势预测/并行请求与熔断降级、查询日志与首页性能监控、Web 管理 REST API、ServiceLoader 插件扩展。

- **版本**：v1.2.0-RC.2 Marhaba
- **运行时要求**：JDK 21 及以上（构建产物以 `--release 21` 编译）
- **工程结构**：Maven 多模块——1 个父 POM + 11 个代码模块，共 12 个 reactor 构建项目

## 发行版代号

- 本项目发行版自 **v1.0.0** 起至 **v1.2.20** 统一使用发行版代号 **Marhaba**；当前版本 `v1.2.0-RC.2 Marhaba`。代号仅用于发行版展示（README、启动横幅），Maven `pom` 与 manifest 构建版本号保持纯语义版本 `1.2.0-RC.2`（语义版本规范不允许空格与引号）。

---

## 软件隐私政策

YiANDNS 坚信，底层网络基础设施的演进离不开真实环境的数据反馈。为了持续优化“微积分自适应调度算法”与“温度感知缓存”在复杂网络下的表现，YiANDNS 内置了极简的遥测（Telemetry）模块。

> **我们的承诺**：绝对不收集任何 DNS 查询记录、IP 地址或明文硬件标识。所有上报数据均经过严格的单向 SHA-256 匿名化处理，仅用于系统性能诊断与算法调优。

YiANDNS 实行「默认开启 + 首次登录明确告知 + 一键关闭 + 关闭即停传」的遥测策略，社区版与授权版使用同一开关，均可在管理面自由关闭：

### 默认态与告知

- **社区版（默认）**：默认开启匿名遥测，每 15 分钟上报一次最小聚合指标；首次登录管理面时弹出一次隐私说明（告知上报什么、不上报什么、如何关闭），确认后按实例记录 `telemetryNoticeSeen` 且不再重复弹窗（与首次登录强制改密弹窗互斥）。
- **等保二级 (`compliance.level2Enabled: true`)**：按数据最小化原则**默认关闭**遥测；管理员仍可在设置页显式开启，开关变更记入审计事件 `TELEMETRY_ENABLED` / `TELEMETRY_DISABLED`。存量 `data/license.json` 中已显式写入的 `telemetryEnabled` 值一律尊重，不擅自打开或关闭。

### 一键关闭与关闭即停传

进入「API 设置 → 授权状态 → 允许遥测」关闭开关即可，**热生效、无需重启**：关闭态立即撤销周期调度并静默在途上报，不生成设备码（`data/instance.uuid` 不新建、既有文件不删）、不读取指标快照、不构造遥测载荷、不发送任何请求；既有 DNS 统计计数器（仪表盘口径）不受影响。

> 遥测唯一配置键复用 `data/license.json` 的 `telemetryEnabled`，不新增第二套配置；遥测上报字段为客户端版本、JVM 版本、设备码（MAC+系统特征 SHA-256 前 32 位）、解析与拦截总量、峰值 QPS、延迟 P50/P95/P99/P999、运行时长与上报时间，不含域名与客户端 IP。

我们深知“信任”是网络协议的灵魂。YiANDNS 始终致力于用纯粹的 Java 与数学，构建透明、可信的底层网络基础设施。关于遥测收集的具体字段与安全机制，请查阅完整的[软件隐私政策](https://www.yiancloud.com.cn/yiandns-rivacy)。

> 文档同步标注：本段遥测口径已更新，现行版本 Wiki（`Documents/现行版本版本Wiki/YiANDNS-Wiki-v1.2.0-Beta.5.docx` 等）**待 Wiki 同步**。

---

## 快速开始

> ⚠️ **安全警告**：Web 管理默认账号口令为 `admin` / `admin`（见示例配置 `web.adminPassword`）。
> 将服务暴露到公网或非受信网络之前，**务必修改默认口令**，并将 `web.bindAddress` 限制为可信网段。

### 等保二级管理面 HTTPS

开启 `compliance.level2Enabled` 后，管理面强制仅监听 `127.0.0.1` 并要求 HTTPS，二者任选其一：

- **内置 HTTPS**：配置 `web.tls.certFile` / `web.tls.keyFile`（X.509 PEM 证书链 + PKCS#8 未加密私钥），重启后由 `HttpsServer` 终结 TLS；
- **前置反代**：设置 `web.tls.terminatedByProxy: true`，由 Nginx/Apache 终结 TLS 并转发到 `127.0.0.1:8080`，反代必须设置 `X-Forwarded-Proto: https`。

未配置证书且未启用反代时**启动失败**（绝不静默降级为明文）。合规开启后所有响应注入
`Strict-Transport-Security: max-age=31536000; includeSubDomains`；关闭合规开关并重启可恢复原 HTTP 明文监听。
反代示例：`proxy_pass http://127.0.0.1:8080; proxy_set_header X-Forwarded-Proto https;`

### 1. 获取发行版

- 已发布 Release 时：前往项目托管平台（AtomGit）的 **Releases（发行版）** 页面下载打包好的 `dns-proxy-1.2.0-RC.2.jar`，无需本地构建。
- 尚未发布 Release 或需要定制构建时：按下方"从源码构建"流程自行构建。

> 仓库 `.gitignore` 已排除 `target/` 与 `*.jar`，编译产物不随源码分发；`git clone` 后需自行构建才能得到可执行 jar。

### 2. 运行

```powershell
# 使用示例配置启动（DNS 监听 0.0.0.0:53，Web 管理 127.0.0.1:8080）
java -jar "dns-proxy\target\dns-proxy-1.2.0-RC.2.jar" "config\config.example.yaml"

# 不传参数时自动探测当前目录的 config.yaml / config.yml / config.json；
# 均不存在则使用内置默认配置启动。
```

### 3. 验证与访问

```powershell
# 向本机 DNS 发起查询
nslookup baidu.com 127.0.0.1
```

| 入口 | 地址 | 说明 |
|------|------|------|
| DNS 数据面 | `0.0.0.0:53`（UDP + TCP） | 示例配置默认端口，可改为任意未占用端口 |
| 安全传输 | DoT `853` / DoH `443` / DoQ `853` / YiAN-Link `6833` | 按需启用（见配置 `server.dot/doh/doq`、`yianlink`），证书放运行目录 `TLS/`；DoT/DoH 最低 TLS 版本可配（默认 TLSv1.3，老客户端过渡可降 TLSv1.2），DoT 不协商 ALPN，任何版本下仅下发现代 ECDHE/AEAD 套件；不修改 JDK 安全属性（SSLv3/TLSv1/TLSv1.1 始终封杀）；`server.hostname` 配置对外域名后启动时校验证书覆盖该域名，并在横幅输出客户端连接提示；YiAN-Link 为私有加密传输（AES-256-GCM + PSK），按协议前缀 `YIANLINK` 计入监控面板 |
| Web 管理 | http://127.0.0.1:8080 | 默认账号 `admin` / `admin`，登录页 `/index.html` |
| 综合日志 | `data/yiandns.db`（query_logs / audit_logs / error_logs / runtime_logs / slow_logs） | SQLite 异步批量落盘；时间保留 + error/slow 行数硬上限 |

### 4. Docker / 容器部署（设备码持久化）

社区版匿名遥测使用**实例设备码**（`data/instance.uuid`）标识设备：首次启动优先用
物理网卡 MAC + 操作系统特征做 SHA-256，取前 32 位；容器内拿不到 MAC 时自动降级为
`UUID.randomUUID()`。设备码只含哈希，不含 MAC、主机名或客户端 IP；上报时置于 JSON
Body 的 `uuidCode` 与请求头 `X-Client-UUID`，不再依赖 `Authorization: Bearer <API Key>`。
遥测关闭时不会生成 `instance.uuid`（既有文件保留不删），关闭热生效无需重启；设备码仅在遥测开启的实例上生成与上报。

> ⚠️ **如果在 Docker 部署，若希望保持设备唯一性，请务必挂载 `data/` 目录。**
> 不挂载时容器重建/升级会丢失 `instance.uuid`，设备码被重新生成，API-Server 管理端
> 会把同一台主机识别为多个「设备_xxxxxx」。

```bash
docker run -d --name yiandns \
  -p 53:53/udp -p 53:53/tcp -p 8080:8080 \
  -v /opt/yiandns/data:/app/data \
  -v /opt/yiandns/config:/app/config \
  -v /opt/yiandns/TLS:/app/TLS \
  yiandns/dns-proxy:1.2.0-RC.2
```

`data/` 下同时保存 `yiandns.db`、`license.json`、`instance.uuid` 等运行期状态，挂载后
重启、掉电与容器重建均保持设备码与统计/日志数据不变。

### 5. 优雅关闭

前台运行时按 `Ctrl+C` 触发 shutdown hook：依次停止 Web 管理 → DoQ/DoH/DoT 安全传输 → UDP/TCP 监听 → 排空在途请求（默认 500ms）→ 停止插件 → 关闭上游连接池 → 落盘查询日志缓冲。

---

## 命令行与退出码

```
java -jar dns-proxy-1.2.0-RC.2.jar [配置文件路径]
```

| 退出码 | 常量 | 含义 |
|--------|------|------|
| 0 | EXIT_OK | 正常退出 |
| 1 | EXIT_STARTUP_FAILURE | 启动失败（上游全无效、未预期异常等） |
| 2 | EXIT_CONFIG_ERROR | 配置校验失败（逐条打印字段路径与原因） |
| 3 | EXIT_PORT_IN_USE | DNS 监听端口被占用 |

容错策略：过滤规则文件缺失仅告警跳过；单个插件启动失败告警后继续；查询日志文件目录不可写自动降级为内存模式；上游运行期不可达由健康检查熔断 + failover 自动切换，不阻塞启动。

---

## 配置说明

完整示例见 `config/config.example.yaml`（分层模型：未写出的字段回退内置默认值）。

```yaml
server:              # DNS 监听
  bindAddress: 0.0.0.0
  ipv6Enabled: false # IPv6 监听开关（默认 false；true 时通配改绑 [::] 双栈，详见 config.example.yaml）
  recursionEnabled: true # 全局递归开关（关闭时未命中本地 Zone 一律 REFUSED）
  allowRecursion: []  # 等保二级递归 ACL：允许递归的来源 CIDR 列表（空=全部拒绝）
  udpPort: 53        # 0 不允许；tcpPort: 0 表示禁用 TCP
  tcpPort: 53
  hostname: ""        # 对外服务域名（可选，如 dns.example.com）：启动时校验证书 SAN/CN 覆盖该域名，
                      # 未覆盖则启动失败并列出证书实际域名；横幅输出 DoH/DoT/DoQ 客户端连接提示
  tls:               # 安全传输证书（DoT/DoH/DoQ 共享，任一协议启用时必须存在）
    certFile: TLS/fullchain.pem   # PEM 全链证书
    keyFile: TLS/privkey.pem      # PEM 私钥（PKCS#8 或 PKCS#1；DoQ 仅支持 RSA）
    minVersion: TLSv1.3           # DoT/DoH 最低 TLS 版本：TLSv1.3（默认）/ TLSv1.2（老客户端过渡）
                                  # 仅下发现代 ECDHE/AEAD 套件；DoT 不协商 ALPN；DoQ 固定 TLS 1.3
                                  # 所有协议均不支持已淘汰的 TLSv1/TLSv1.1

  dot:               # DNS over TLS（RFC 7858），默认禁用
    enabled: false
    port: 853
  doh:               # DNS over HTTPS（RFC 8484，HTTP/2 h2 与 HTTP/1.1 均支持），默认禁用
    enabled: false
    port: 443
    path: /dns-query
  doq:               # DNS over QUIC（RFC 9250，ALPN doq），默认禁用，可与 DoT 同端口共存
    enabled: false
    port: 853
yianlink:            # YiAN-Link 私有加密传输（仅搬运 DNS 报文，不做解析/缓存/过滤）
  enabled: false
  port: 6833          # 不得与明文 TCP / DoT / DoH 端口冲突
  psk: ""             # 256 位 Base64 预共享密钥（解码后 32 字节），enabled=true 时必填
                     # 管理面 Token 式：GET /api/config 下发脱敏预览（首4+****+后6），永不下发明文；
                     # 前端「重置 PSK」生成新值→弹窗明文仅展示一次→确认写入；未重置时保存提交占位
                     # ****** 由后端保值回填原值；重置记 PSK_RESET 审计（details 不含明文，复用 P1-8/H5 口径）
upstreams:           # 上游 DNS（至少一条；节点权重无需配置，由趋势预测自动计算）
  - address: https://doh.pub/dns-query   # 支持 host / host:port / 完整 URL（DoH 可带路径）
    protocol: DOH            # UDP / TCP / DOT / DOH / YIANLINK（默认端口 53/53/853/443/6833）
  - address: tls://dot.pub  # DoT 也可写 tls://dot.pub（等价 dot.pub:853）
    protocol: DOT            # 地址前缀须与 protocol 一致，否则告警跳过该条目
  - address: yianlink://192.0.2.5:6833   # YiAN-Link 私有加密上游（AES-256-GCM 帧协议，默认端口 6833）
    protocol: YIANLINK       # 密钥按条目级 psk 配置（与对端网关 yianlink.psk 同值），缺失时校验报错
    psk: ""                  # 256 位 Base64（解码后 32 字节）；管理面 Token 式交互同 yianlink.psk
upstream:            # 上游查询方式（设置 → DNS 服务 → 上游查询方式，可热更新）
  strategy: ROUND_ROBIN      # ROUND_ROBIN 负载均衡 / TREND_PREDICTION 趋势预测 / PARALLEL 并行请求
  resetStateOnUpdate: false  # 保存配置时是否重置熔断与 RTT 状态（false = 尽量保留）
domainRouting:       # 域名分流（Split DNS）：命中域名绕过智能调度、直连指定上游（可热更新）
  - domainPattern: www.a.com        # 精确域名
    upstreamAddress: 223.5.5.5:53   # [udp|tcp|dot|doh://]host[:port]，缺省 udp:53
    timeoutMs: 2000                 # 专属上游超时（0 = 默认 2000ms），超时返回 SERVFAIL
  - domainPattern: "*.b.com"        # 通配符：命中 b.com 任意层级子域（不含 b.com 自身）
    upstreamAddress: udp://119.29.29.29:5353
    timeoutMs: 0
  # 环路防护：upstreamAddress 不得指向本网关自身 DNS 监听地址（保存时直接拒绝）
filter:              # AdGuard 风格规则（文件不存在则告警跳过）
  blocklists: [data/filters/ad-hosts.txt]   # 全局黑名单（||domain^、hosts IP 行等）
  allowlists: [data/filters/allow.txt]      # 全局白名单（@@ 例外优先于黑名单）
  rewrites:   [data/filters/rewrites.txt]   # 重写：源域名 目标IP/IPv6/CNAME（精确源一对一或 *. 通配源跨域；禁止同域自指，CNAME 自动检环）
  clients:                          # 按客户端 IP/CIDR 套用独立名单
    - client: 192.168.2.0/24
      blocklists: [data/filters/kid-block.txt]
cache:
  enabled: true
  maxEntries: 100000                # 缓存容量（默认引擎「频率感知」，caffeine 可回退）
  defaultTtlSeconds: 300
  negativeTtlSeconds: 60            # NXDOMAIN 负缓存
  minTtlSeconds: 0                  # 最小缓存 TTL（0 = 不限制；频率感知引擎 min=0 或 ≥30 才启用浮动）
  maxTtlSeconds: 0                  # 最大缓存 TTL（0 = 不限制；频率感知引擎 max=0 或 ≤86400）
storage:                            # 数据存储根目录（查询日志/SQLite 库落盘基准；相对路径以 Jar 所在目录解析）
  dataDir: data
  statisticsRetention: 30d          # 统计数据保留：1h/6h/12h/1d/7d/30d/90d/180d 或自定义（如 36h）
  queryLogRetention: 7d             # 解析日志（SQLite query_logs 表）保留时长；等保二级开启时默认/下限均为 180d
  auditLogRetention: 90d            # 操作日志（SQLite audit_logs 表）保留时长；等保二级开启时默认/下限均为 180d
logging:                            # v1.1.0-Beta3：queryLogPath / retentionHours / storageType
                                    # 已随 JSONL 通道移除，旧值残留时静默忽略（不报错）
  queryLogEnabled: true
  statsRetentionHours: 24           # 统计数据窗口（小时）
  maxEntries: 100000                # 内存环形缓冲最大条目
  auditSyslogHost: ""               # 等保二级审计可选 syslog 转发目标（空=关闭）
  auditSyslogPort: 514              # syslog UDP 端口（默认 514）
web:                                # Web 管理面（与 DNS 数据面分离，不影响查询路径）
  enabled: true
  bindAddress: 127.0.0.1
  port: 8080
  adminUsername: admin
  adminPassword: admin              # ⚠️ 生产环境务必修改
plugins:                            # 插件私有配置（插件经 DnsConfigProvider.subset("plugins.<name>") 读取）
  rate-limiter:
    qps: 5000
```

> **配置持久化**：Web 管理端保存的设置先做整体校验，通过后按扩展名（YAML/JSON）原子写回启动时使用的配置文件，再切换运行期配置；写盘失败则本次保存整体不生效，不会出现"重启后设置丢失"。多配置文件合并启动时，写回第一个源文件。

> **数据持久化（SQLite）**：统计数据（总查询量/拦截量/协议计数/峰值/失败累计）、解析日志、操作日志、错误日志、运行日志与慢日志统一持久化在 `<dataDir>/yiandns.db`（WAL 模式，首次启动自动建库建表建索引，5 张日志表均带时间戳索引），服务重启后累计值与历史日志自动恢复，不再丢失。Zone 区配置不受影响，仍按 BIND 文件目录结构持久化。日志写入全部走**有界内存队列 + 单虚拟线程批量落盘**（DNS 查询热路径零 SQLite I/O；队列满直接丢弃并累加丢弃计数，绝不背压 DNS 主线程），并按 `storage.statisticsRetention / queryLogRetention / auditLogRetention` 三档独立保留时长每小时自动清理（过期 DELETE + incremental_vacuum 空间回收）。三张扩展日志表沿用 `storage.queryLogRetention` 做时间清理，其中 `error_logs` 额外限制 20000 行、`slow_logs` 额外限制 50000 行（`ORDER BY timestamp DESC LIMIT 1 OFFSET N` 子查询定位边界后单条 DELETE），与时间清理构成**双重防膨胀**机制。综合日志通过 `GET /api/v1/logs/{audit|error|runtime|slow}?from=&to=&keyword=&limit=&offset=` 分页查询；错误等级阈值与慢日志耗时阈值在「综合日志」页动态调整（`PUT /api/v1/logs/settings`，后端 `AtomicReference` 立即生效并写入 `log-settings.properties`，不重载 Logback、不重启服务）。SQLite 打开失败时系统自动降级为纯内存模式（查询日志重启即清空），不影响 DNS 服务。
>
> **等保二级审计留存（P0-4）**：`compliance.level2Enabled=true` 时，`storage.auditLogRetention` 未显式配置默认取 **180d**；显式配置低于 180d 将被拒绝加载/保存（错误信息指向 `storage.auditLogRetention`，后端独立校验，不依赖前端置灰）。配置 180d、360d 或任意 ≥180d 的自定义值均可；关闭合规开关后恢复默认 90d 与原有校验行为。关闭时已按 180d 保留的历史记录不会立即回缩删除，仅在下一次保留期清理时按关闭态阈值执行。审计日志与查询日志（`storage.queryLogRetention`）保留时长相互独立。
>
> **等保二级审计防删改（P0-5）**：`compliance.level2Enabled=true` 时，`clear-query-log` 不再清除 `audit_logs`；审计清空必须调用独立高危端点 `POST /api/v1/logs/audit/clear`，请求体需 `confirm=true`、审批人 `approver`（不得与操作人相同）与可选 `approvalTime/reason`，清空事件自身（含操作人、审批人、审批时间）先落库并保留。`audit_logs` 新增 `prev_hash`（前驱哈希）与 `hash`（自身哈希）列，启动时自动幂等补列，旧记录保持 NULL；哈希使用 SHA-256，首条从固定 GENESIS 起链。合规开启时同步追加独立文件 `<dataDir>/audit_trail.log`（append-only，写失败只 WARN，不影响 SQLite/DNS），可选通过 `logging.auditSyslogHost` + `logging.auditSyslogPort`（默认 514）转发 syslog。链校验：`GET /api/v1/logs/audit/verify`，启动时自动全量校验一次；发现断裂输出 `[ERROR]` 并写入留痕文件。关闭合规后恢复旧行为：`clear-query-log` 可清 `audit_logs`，不写哈希链、不写独立文件。
>
> **等保二级递归 ACL（P0-6）**：`compliance.level2Enabled=true` 时，`server.recursionEnabled=true` 还必须满足来源 IP 命中 `server.allowRecursion` 中的 CIDR 才允许递归；未命中、`allowRecursion` 为空或格式非法配置均按拒绝处理（空列表启动 WARN，非法 CIDR 启动失败）。`server.recursionEnabled=false` 全局关闭优先于 ACL，未命中本地 Zone 一律 REFUSED，不执行 CIDR 匹配。ACL 仅取 DNS 请求的 `clientAddress()`（不读取 `X-Forwarded-For`）；反代场景需由前置代理保留真实源地址或另行扩展。推荐至少配置内网网段（如 `192.168.0.0/16`、`10.0.0.0/8`、`172.16.0.0/12`、`127.0.0.0/8`）及实际客户端 IPv6 前缀。关闭合规后仅由 `recursionEnabled` 控制，无 ACL 检查，允许所有源 IP 递归。
>
> **等保二级访问日志留存（P0-7）**：`compliance.level2Enabled=true` 时，`storage.queryLogRetention` 未显式配置默认取 **180d**；显式低于 180d 拒绝加载/保存（错误信息指向 `storage.queryLogRetention` 并说明“等保二级要求 DNS 访问日志留存不少于 180 天”）。允许 180d、360d 或任意自定义 ≥180d；关闭合规后未显式配置恢复默认 7d，已按 180d 留存的记录不立即回缩，仅在下一次清理时按关闭态阈值执行。查询日志与审计日志保留策略相互独立。
>
> **等保二级组件 fail-closed（P1-H1）**：`compliance.level2Enabled=true` 时，管理面启动前强制检查三个关键组件——`sqlitePersistence`（SQLite 持久化）、`auditLog`（审计服务）、`userService`（多用户体系），任一缺失即**拒绝管理面启动**并打印 `[FATAL]`（点名缺失组件与修复方向，不回显数据目录路径/密码/连接串）；**DNS 查询服务不受影响照常运行**，组件恢复（通常为修复 `storage.dataDir` 路径/磁盘空间/文件权限）后重启即恢复管理面。该检查发生在任何监听端口绑定之前，不会泄漏 socket；运行期热切换打开合规开关时，登录入口同样 fail-closed 拒绝（多用户凭据校验器未装配则拒绝一切登录，绝不回退旧单账号）。**合规关闭时完全保持历史降级行为**：SQLite 打开失败仅 `[WARN]` 降级纯内存、管理面照常启动、旧单账号登录可用。部署要求：开启合规前请确保 SQLite 数据目录可写、磁盘空间充足、`sys_users` 等表结构完整。
>
> **等保二级口令过期复验（P1-2 / H6）**：`compliance.level2Enabled=true` 时口令有效期 **90 天**（`PasswordPolicy.MAX_AGE_MS`）对既有凭据逐请求生效：① **Session**——正常态会话（`passwordChangeRequired=false`）在 `AuthService.validate` 复验口令过期基准，过期即移除会话返回 401（引导态会话豁免本层拒绝，由既有 `enforcePasswordChange` 409 闸门限制在改密白名单，防止过期用户改密死锁）；合规关闭期建立的历史会话（快照为 0，无法事后评估策略）在开关开启后同样拒绝，**重新登录即接受完整策略评估**（H6 现状3）。② **Token**——`UserService.verify(rawToken)` 校验所属用户 `last_password_change`，口令过期即鉴权失败（HTTP 401，与 Token 无效语义一致），改密时既有 `revokeAllTokens` 联动吊销，永久 Token（`expiresAt=0`）无法穿越口令有效期。③ **`last_password_change=0`（迁移前未知）**——首登成功瞬间条件写入当前时间（`WHERE last_password_change=0` 幂等，每用户一生一次，宽限期一次），此后按 90 天正常计时；**合规关闭时不写入，0 永远是 0，历史行为逐字节不变**。改密成功后会话快照同步刷新为 `now+90d`，恢复常态。
>
> **等保二级安全事件审计与改密频控（P1-3 / H7）**：`compliance.level2Enabled=true` 时以下安全事件统一写入审计哈希链（`SecurityAuditFilter` → `AuditLogService`，append-only 不绕过既有链）：① **`PASSWORD_CHANGE_FAILED`**——改密旧密码错误/口令策略拒绝（400），同时接入 `(username, ip)` 频控：**与登录共享同一 `complianceLimiter`**（5 次/300s 统一认证失败预算，防「登录限死后转改密继续猜」绕过），第 6 次起 429 `TOO_MANY_ATTEMPTS`（仅桶级冷却 5 分钟，**不锁账号、不吊销会话**，攻击者无法用改密端点锁死受害者），改密成功清零计数；429 拦截另记 `BRUTE_FORCE_BLOCKED`（detail 标注 password-change），失败同时计入既有 `BRUTE_FORCE_DETECTED` 滑动窗口。② **`HTTPS_REQUIRED_REJECTED`**——`HTTPS_REQUIRED` 400 与 `LISTENER_NOT_SECURE` 403（`applySecurity` 在 dispatch 之前拒绝、绕过后置 403 钩子，故就地留痕）。③ **`POLICY_REJECTED`**——用户管理策略拒绝（create/update/reset/delete 的口令/角色校验 400，detail 携带 `INVALID_USER`/`INVALID_PASSWORD`）与审计高危清空参数非法（`CONFIRM_REQUIRED`/`APPROVER_*`/`INVALID_APPROVAL`，该入口有 `isComplianceEnabled` 前置故天然仅合规开触发）。RBAC 越权 403 仍由既有 `afterHandler`→`FORBIDDEN_ACCESS` 覆盖，不重复记；`BAD_JSON` 等语法错误不属安全事件不记。**合规关闭时不新增任何审计与频控**：改密连错 N 次保持历史 400，audit_logs 无新 action。
>
> **等保二级真实客户端 IP 解析（P1-4 / H5）**：`compliance.level2Enabled=true` 时，管理面审计 `client_ip`、登录/改密频控（IP 维度与 `(username, ip)` 账号维度）、DDNS 来源 IP 统一改用 **XFF（X-Forwarded-For）解析后的真实客户端 IP**——仅当 TCP 远端为**可信代理**（回环或命中 `web.tls.trustedProxies` CIDR，**复用 B2 既有配置，零新增**）时才采信 XFF，并按**逐跳剥离**语义从右往左跳过可信代理、取第一个不可信地址（伪造首段永不采信；垃圾段停止左移退回候选，宁可失真不采信）；**不可信来源的 XFF 头整体忽略**（直连攻击者伪造 XFF 不污染审计/限流/锁定）。修复两处失真：① 合规开强制回环后审计 `client_ip` 全为 `127.0.0.1`，无法满足「谁从哪里操作」取证；② `LoginRateLimiter` 对回环 IP 维度完全豁免导致 IP 频控整体失效、账号桶挤在同一键上互相拖累（近似全局锁定）。**DDNS `resolveIp`**：合规开与管理面统一（可信才采信，直连场景无 XFF 天然走远端地址）；**合规关保持历史行为**（无条件 XFF 首段，逐字节回归）；经反代部署 DDNS 须把反代源加入 `web.tls.trustedProxies`，否则自动取 IP 回退为远端地址。合规关闭时全部路径不解析 XFF，client_ip=远端地址（历史契约）。XFF 解析仅发生在管理面每请求一次（纯字符串操作 + IP 字面量校验，零 DNS、零 IO），不进入 DNS 查询路径。
>
> **等保二级审计读取专用权限（P1-5 / H8）**：`compliance.level2Enabled=true` 时新增第 8 个资源面 **`AUDIT`（审计日志，key=`audit`）**，三个审计读取端点收敛至该面——`GET /api/v1/logs/audit`（分页，新增精确路由优先于 template `{type}`）、`GET /api/v1/logs/audit/verify`（链校验）、`GET /api/v1/logs/audit/reconcile`（DB↔文件对账，后两者自 `MAINTENANCE` 面迁入）。角色矩阵（`PermissionPolicy` 特例，`level2=true` 时）：**SUPER_ADMIN default/cap=READ**（新超管零操作即有；审计面无 WRITE 语义，高危清空仍走 SUPER_ADMIN 专属路由+B3 双人审批）；**ADMIN default=NONE、cap=READ**（超管经既有 `PUT /api/v1/admin/users/{id}/permissions {"audit":"READ"}` 显式授予，走 `saveOverrides` cap 校验+`PERMISSION_UPDATE` 审计+缓存失效，权限对话框「审计日志」项同步可选）；**VIEWER default=NONE 且 cap=NONE（彻底失去且不可被授予，授予请求 400 INVALID_PERMISSION）**。无权限访问返回既有 403 `FORBIDDEN`（描述点名「审计日志」面，不泄漏审计数据），并记 `FORBIDDEN_ACCESS` 审计——本轮同时补齐既有缺口：拦截器层 RBAC 403（资源面/角色不足）此前提前 return 绕过 `afterHandler` 钩子导致越权探测无痕，现就地留痕（与业务 403 口径统一，P0 `FORBIDDEN_ACCESS` 语义完整化；**该拦截器留痕按 P1 全局约束受 `level2Enabled` 门控——合规关闭时静默、回归历史"拦截器 403 无痕"，P0 `afterHandler` 对 handler 内业务 403 的既有留痕不受门控、逐字节不变**；频控沿用 H7 口径仅认证面，越权探测由审计告警链覆盖）。**不收敛**：`POST /api/v1/logs/audit/clear`（写）、`GET /api/v1/logs`（dashboard 有意不含 audit）、`/api/v1/logs/settings`、`type=error/runtime/slow/ai_dga`（业务日志）；**全部审计写入埋点零触碰**。**合规关闭时 `AUDIT` 面按普通面规则回退**（VIEWER default/cap=READ，历史可读、可授予），完全回归历史行为。无新增配置项、无平行白名单（复用 `Resource`/`PermissionService`/`sys_user_permissions` 全链路）。
>
> **等保二级内置管理员生命周期（P1-6 / P1-1）**：`compliance.level2Enabled=true` 时内置 `admin`（config 权威 `web.adminUsername` 对应账号）支持**停用与重命名**，均复用既有端点 `PUT /api/v1/admin/users/{id}`（SUPER_ADMIN 专属，ADMIN/VIEWER 403 且留痕）——**停用**=`{"status":"DISABLED"}`：防锁死 fail-closed（系统中必须存在**其他 ACTIVE 的 SUPER_ADMIN**，DISABLED 超管不计入——请先 `POST /api/v1/admin/users {"role":"SUPER_ADMIN"}` 建新超管），成功后登录拒绝（config 凭据分支 active 拦截，凭据校验后判定、401 统一口径防枚举）、**既有会话立即失效**（`invalidateOtherSessions` 全移除）、**API Token 经 active 复验拒绝**（`verify(rawToken)` 既有机制零新增）；重新启用=`{"status":"ACTIVE"}` 同端点反向。**重命名**=`{"username":"新名"}`：保留 user id 与全部关联（权限/Token 按 userId 跟随，历史 `audit_logs.username` 为文本快照不改写、改名事件 details 建立归属链），写入顺序为先 config 权威后 DB（DB 失败即回滚 config 收敛一致态；新名 2-32 位字母/数字/`_ . -`，重名 400）。两操作均记 `USER_UPDATE` 审计（details 含 `builtinAdmin=true`/`renamed=旧->新`/`invalidatedSessions=N`），判定+写入持单例锁防并发绕过。**改名不要求存在其他超管**（同一账号仅换名，不减损超管数量；否则"唯一超管改名"这一迁移第一步反被阻断）。**合规关闭完全回归历史**：停用可写库但登录不拦截（历史"config 凭据权威不查 active"怪状逐字节保留）；改名请求明确 400 拒绝（历史无此能力，不静默忽略）。无新增配置项、无 schema 变更（复用 `sys_users.status/username` 既有列）。
>
> **等保二级会话空闲滑动过期（P1-7 / P1-3）**：`compliance.level2Enabled=true` 时管理面登录会话在既有**绝对 8 小时上限不变**（`AuthService` 构造固定，非配置键）之上启用**空闲 15 分钟滑动过期**（阈值单一来源：`DEFAULT_IDLE_TIMEOUT_MS=15*60_000`，程序化注入点 `setIdleTimeoutMillis`（装配/测试用，`Math.max(0,·)` 钳制）——**不新增 YAML 键**：当前配置模型无任何既有会话超时结构可复用，新增键将波及 `DnsConfig` 构造链 10+ 处，与"最小改动/不新增第二套配置"红线冲突，待配置模型轮次统一落地）：每次有效 `validate` 刷新最近活动时刻（纯内存 `ConcurrentHashMap` 写、零 DB、无节流——内存写无放大且节流会使活动时刻失真）；空闲判定取**严格大于**语义（恰满 15 分钟宽限一次）；**续期只动活动时刻，不延长绝对 `expiresAt`**——等价 `min(now+idle, absoluteExpiry)`，持续活跃满 8 小时仍到期；**时钟回拨 fail-closed**——墙钟回落到上次活动时刻之前（NTP 校正/人为调钟）按空闲失效并移除，`validate` 与 `purgeExpired` 同口径；全部时间判定经可注入时钟 `setClock(LongSupplier)` 统一取时（默认 `System::currentTimeMillis` 行为逐字节等价，测试构造空闲/回拨场景零 sleep）。失效后统一 401「未登录或 token 已过期」文案（不区分空闲超时与凭据无效，防会话状态枚举），经 `HttpRouter` 既有 `LOGIN_FAILED` 埋点留痕（H7 口径零新增）。**API Token 不受空闲维度影响**：Token 命中每次经 `verify(rawToken)` 复验并新建快照会话（无空闲状态载体），其生命周期由绝对 `expires_at`、账号 `active`（含 P1-6 停用/改密吊销联动）与口令 90 天过期（H6）三维闭环——设备面（DDNS 低频上报）不被 15 分钟空闲掐断。**与 P1-6 正交**：停用/改名在操作瞬间主动清空会话并审计计数 `invalidatedSessions=N`，空闲失效为被动逐请求清理，两机制集合不相交、互不混淆计数。**合规关闭（或 `idleTimeoutMs=0`）完全回归历史**：只有绝对 8h、不判定空闲、不刷新活动时刻、回拨亦保持历史放行——逐字节不变；判定仅在管理面 `validate`/`purge`，不触碰 DNS 查询路径。
>
> **等保二级写操作审计补全（P1-8 / P1-4）**：`compliance.level2Enabled=true` 时补齐规则与 AI 引擎**写路径**审计（复用 `AuditLogService.record` 异步哈希链，非阻塞 offer，零同步落盘、零新表零新体系），事件命名沿用既有 `*_UPDATE`/`*_REJECTED` 两段式风格：
> ① **RuleController 八个写端点**全部纳入：`POST/PUT /api/rules`（追加/替换）与快捷放行/拦截 `POST /api/v1/rules/whitelist|blocklist` 记 **`RULE_UPDATE`**（target=组名；details=`Mode: append|replace|quick-allow|quick-block`、行数/字节摘要、Added 与三组计数——**规则内容全文一律不入审计**；快捷模式的 domain 作为目标资源标识完整记录）；校验拒绝、`accepted=false`（域名非法/重复）与 404 记 **`RULE_REJECTED`**（带原因）。
> ② **远程源四端点** `POST/PUT/DELETE /api/rules/sources`、`POST …/refresh` 记 **`RULE_SOURCE_UPDATE`**（`Action: add|save|remove|refresh`）/`RULE_SOURCE_REJECTED`：目标资源以 `id/name` 标识，**URL 一律剥离 query/fragment 脱敏**（订阅地址 query 常携 token/key，对齐 H2 PSK 先例）；**删除前反查 `sources()` 留 `before{name,url}` 前值**；刷新记作用域与触发数。
> ③ **AI 引擎写操作**：仅 `POST /api/v1/ai/engine/check`（触发版本/白名单异步对齐）为 config 域外的写端点，记 **`AI_ENGINE_CHECK`/`AI_ENGINE_CHECK_REJECTED`**——只埋点，不改推理/对齐逻辑；异常消息截断入审计（API Key 仅存在于请求头，绝不入事件）。**AI 策略/开关配置写（filter.ai* 等）经 `PUT /api/config` 已由既有 `CONFIG_UPDATE`/`CONFIG_REJECTED` 三态审计覆盖并脱敏（H2），本轮零触碰、不重复埋点**。
> ④ **口径对齐**：操作者取 `HttpRouter.operatorOf`（会话反解）、客户端 IP 复用 **H5 `clientIp` 逐跳剥离**实例口径（不可信来源 XFF 同样忽略）；时间戳/哈希链由 `AuditLogService` 既有能力承载。**403 权限拒绝由 H8 拦截器就地 `FORBIDDEN_ACCESS` 留痕——handler 未执行，业务层结构上不可能双记**（有测试锁定）。**不复用 H7 频控**（频控仅认证面；业务写受 RBAC 资源面 WRITE 上限门控，批量导入=每请求一条事件，天然是聚合粒度）。**合规关闭时上述全部新事件静默**（旧构造注入 `()->false`，直建测试/降级装配零行为变化），既有事件（LOGIN_FAILED/CONFIG_UPDATE/USER_UPDATE/FORBIDDEN_ACCESS 等）逐字节不变。
>
> **等保二级审计导出 CSV 与月度报告（P1-9 / P1-5）**：`compliance.level2Enabled=true` 时新增两个**只读导出端点**，均挂 H8 `AUDIT` 资源面（SUPER 默认放行 / ADMIN 须显式授予 READ / VIEWER cap=NONE 403+拦截器 `FORBIDDEN_ACCESS` 留痕——结构上无绕过面）：① **`GET /api/v1/logs/audit/export`**（CSV 流式导出）——`from/to`（epoch 毫秒，缺省最近 7 天）**窗口 >31 天 400 拒绝不截断**（截断的取证材料有误导性）、`maxRows`（1..50000 缺省 50000）到达即停写并回查 1 条**精确判定 truncated**；响应为 `Content-Disposition: attachment` 分块流式（每批 500=LogQuery 上限，内存 O(批) 与总量无关），**UTF-8 BOM**（Excel 中文），表头 9 列 `timestamp,datetime,username,client_ip,action,target,details,prev_hash,hash`（哈希链列让导出件可**离线重验**）；转义=RFC4180（含 `, " CR LF` 双引号包裹+引号加倍）+ **公式注入防护**（`= + - @ TAB CR` 前缀加 `'`，OWASP 口径）；details 原文输出**不二次脱敏**——写入侧已按 H2/P1-8 口径脱敏，导出仅做格式级防护。② **`GET /api/v1/logs/audit/report?month=YYYY-MM`**（月度审计报告，JSON，缺省当月）——`{month, from, to, total, byAction, topUsers[10], topClientIps[10], chainVerify}`；聚合为 `audit_logs` **范围 SQL GROUP BY**（`AuditLogDao.aggregateByAction/topBy`，列名白名单 `username/client_ip` 防注入；月窗口 ≤31 天单次扫描，低频测评操作不建物化桶、不碰查询日志高频排行红线），`chainVerify` 复用既有 `verifyChain()` 四字段。③ **导出自身留痕**：两操作记 **`AUDIT_LOG_EXPORT`**（与 `AUDIT_LOG_CLEAR` 同族；details `Mode: csv-export|monthly-report` + 范围/rows/truncated 或 month/total/chainIntact；finally 记录——中途断连亦有痕），操作者=会话反解、IP=**H5 逐跳剥离口径**；不复用 H7 频控（仅认证面，P1-8 既定）。**合规关闭：export/report 400 `COMPLIANCE_DISABLED` 明确拒绝（P1-6 同口径），既有 `/api/v1/logs/audit` 分页与 verify/reconcile/clear 行为逐字节不变**。无新增配置项、无 schema 变更、零第三方 CSV 库（纯 JDK StringBuilder/Writer）。
>
> **加密 DNS 基线（P1-10 / P1-6）**：`config/config.example.yaml` 默认启用 **DoT（853）与 DoH（443，`/dns-query`）**（等保二级通信传输加密基线；DoQ 因客户端生态与依赖较重不入默认基线，按需启用）。两条硬边界：**① 静态模板基线，运行时默认值不变**——配置模型 `defaults()` 的 dot/doh/doq 仍为关闭，既有用户配置文件未写 `server.dot/doh` 字段时升级后行为与旧版**逐字节一致**（不占 853/443、不要求证书、启动链零改动），只有显式复制示例或显式写 `enabled: true` 才启用；DoT/DoH 的启用历来由用户配置驱动，与 `compliance.level2Enabled` 开关无关（不设运行时门控，避免破坏既有显式开启部署）。**② 证书是启动硬前置（fail-closed）**——启用任一加密协议时 `server.tls.certFile/keyFile` 必须为有效 PEM 证书/私钥配对：文件缺失、不可读、配对校验失败、或配置 `server.hostname` 时叶证书 SAN/CN 未覆盖该域名，一律**启动失败**（启动级异常+既有退出码，逆序回滚），**绝不静默降级为明文**；端口占用沿用既有 `PortInUseException` 语义（与 UDP/TCP/Web 同口径）。证书签发（自签/Let's Encrypt）见 **Wiki 5.3**，客户端接入示例见 **Wiki 5.5**；443 与同机反代/站点冲突时改 `server.doh.port` 或关闭 DoH 仅保留 DoT（择一即满足基线）。明文 UDP/TCP 53 与加密通道**并存**——仅限内网/受限场景或存量客户端过渡期，对外服务应引导客户端走 DoT/DoH；**上游出口**同样建议优先 DOT/DOH 条目（示例 upstreams 已含 1.1.1.1 DoT 示范），明文 UDP 上游仅作内网转发或加密上游不可达时的兜底。
>
> **管理面最小化暴露基线（P1-11 / P1-7）**：Web 管理面**默认仅本机可访问（`127.0.0.1`）**——三层同默认：配置模型 `WebConfig.defaults()`、字段缺省回落（未写/空白 → `127.0.0.1`）与 `config.example.yaml`（该默认自首次提交以来从未变更，本轮为注释/文档固化 + 测试行为锁定，**运行时产品代码零改动**）。`compliance.level2Enabled=true` 时另有既有硬约束：非回环绑定**强制改回 `127.0.0.1` 并打 WARN**（管理面仅监听回环是合规硬要求，远程访问必须经前置反代）。**合规关闭时显式配置按原样生效、绝不覆盖**——`0.0.0.0`/内网/公网 IP 均可绑定且不加启动告警（2026-12-06 拍板"允许公网访问"，公网为被许可部署形态；剩余风险已知情接受，防暴露由下述三防线承担）。**显式暴露公网的前置条件**：① `web.tls` 证书或前置反代 TLS（`web.tls.terminatedByProxy=true`）；② 登录频控（5 次/60s；合规开启另有 `(username,ip)` 维度）与全链审计在位；③ 防抓取双保险（`robots.txt Disallow: /` + `X-Robots-Tag: noindex,nofollow,noarchive` 等三安全头）在位。**远程管理推荐前置反代**：Nginx/Caddy 终结 HTTPS → 上游指向 `127.0.0.1:8080` → 网关设 `web.tls.terminatedByProxy: true`（B2/H1 反代模式，X-Forwarded-Proto 校验 + H5 可信代理 XFF 逐跳解析联动，跨机反代另配 `web.tls.trustedProxies` CIDR）。绑定失败语义与地址值无关：端口占用 → `PortInUseException`（协议名+端口）→ 逆序回滚 + 既有退出码，与 UDP/TCP/DoT/DoH 完全同口径。
>
> **内外网隔离基线（P1-12 / P1-8）**：部署侧等保基线文档（文档类工程基线，本身不随 `compliance.level2Enabled` 切换；文中运行时行为逐条标注开关边界，段尾有汇总）。**一、双实例部署（主形态，进程级隔离）**：内网实例与外网实例为**两个完全独立的进程**——各自独立 `config.yaml`、独立 `storage.dataDir`（数据单根：SQLite 审计/统计、查询日志、`zones` 视图目录全部隔离于该根下），互不共享端口与文件。**内网实例**：`web.bindAddress: 127.0.0.1`（或内网管理 IP），客户端为内网网段，`upstreams` 指向内网 DNS（明文 UDP 仅限内网使用，对外仍建议 DOT/DOH），本地 Zone 承载内部权威域名。**外网实例**：数据面端口按 DMZ/对外地址暴露，客户端为外网，`upstreams` **全部走 DOT/DOH 加密出站**（承接 P1-10 基线）；`server.dot.enabled`/`server.doh.enabled: true` 并配置有效证书（证书缺失=启动失败 fail-closed，该行为与开关无关）；管理面不直接暴露端口，须经前置反代（`web.tls.terminatedByProxy: true`，反代终结 HTTPS → 上游指向 `127.0.0.1:8080`；跨机反代另配 `web.tls.trustedProxies` CIDR，H5 XFF 逐跳解析方可取到真实客户端 IP）。**二、双视图部署（辅助形态，单实例内逻辑隔离，与开关无关）**：本地 Zone 按客户端网段隔离解析结果——`<storage.dataDir>/zones` 下 `default/` 为基线视图，`v4_<点分地址>_<前缀长度>`（如 `v4_192.168.1.0_24`）与 `v6_<下划线地址>_<前缀长度>`（如 `v6_2001_db8__32`）为网段视图；LPM 前缀树选取**最具体**视图，同名 zone 覆盖 `default`，IPv4-mapped IPv6 客户端归一化为 IPv4 命中 `v4_` 视图。内部专用域名只放入内网网段视图，对外查询走 `default`——无需部署双实例即可实现视图级内外隔离；视图数据物理目录隔离（写入遵循原子写红线，禁止跨目录搬移）。**三、隔离边界清单**：①管理面 vs 数据面——管理面默认仅回环（P1-11，历史默认值），数据面按需监听 53/853/443，两者不共用端口；②内网 vs 外网——双实例隔进程与数据根，双视图按客户端 IP 隔离解析结果；③上游出站 vs 客户端接入——**两方向加密各自独立配置**：入站=`server.dot/doh`（+证书），出站=`upstreams[].protocol`（DOT/DOH；明文 UDP 仅内网转发或加密上游不可达兜底）；④审计/日志——各实例 `audit_logs`/`query_logs`/统计全在各自 `storage.dataDir`，留存与清理互不影响（合规开启时查询/审计日志 ≥180d 属 level2 行为），测评取证出口=各实例自身 `/api/v1/logs/audit`（分页/CSV 导出/月度报告，H8 AUDIT 面权限收敛）+ append-only 文件对账。**四、与既有合规能力联动速查**（细节见各对应段落，此处不重述）：H1——level2=true 时管理面强制回环改绑、TLS/反代硬前置、组件缺失拒绝管理面启动；P1-11——三层默认回环（与开关无关），level2=true 强制回环，合规关显式绑定按原样生效（公网暴露为拍板许可形态）；H8——level2=true 时审计读取仅 SUPER_ADMIN 与被显式授予 READ 的 ADMIN；P1-10——示例默认启用 DoT/DoH（配置驱动，与开关无关），证书缺失 fail-closed；H5/B2——level2=true 时可信代理判定 + XFF 逐跳剥离 + XFP 明文拒绝。**五、开关边界汇总**——**仅 `level2Enabled=true` 生效**：管理面强制回环与 TLS/反代硬前置、AUDIT 读取面收敛、登录/改密频控与安全事件审计、口令 90 天复验、XFF 真实客户端 IP、审计 CSV 导出/月度报告、查询/审计日志 180d 存留下限、递归 ACL（`server.allowRecursion`）；**与开关无关（架构选择/历史默认，两态均生效）**：双实例部署本身、双视图解析隔离、`storage.dataDir` 数据根隔离、管理面默认回环、显式 `web.bindAddress` 按原样生效（合规关闭时）、入站/出站加密传输配置驱动、证书缺失 fail-closed。
>
> **运维告警能力（P1-13 / P1-9）**：仅 `compliance.level2Enabled=true` 时生效——网关内置 `OperationsAlertService`（后台虚拟线程 `ops-alert-engine`，默认 60s 周期）旁路检测三类运行异常信号；数据源全部为既有无锁读面（`PerformanceMetrics.snapshot()` 滑窗、`dns.upstream.queries/failures{server}` 计数器差分、`ZoneSnapshot` 不可变快照 + zone 文件 mtime），**查询主链路零新增计数器/锁/IO**。合规关闭完全不检测、不建基线、不上报、不留痕（每轮首行短路，支持热开关，行为与升级前逐字节一致）。触发条件（阈值代码常量单一来源，装配/测试可注入调整，零新增 YAML 键）——①**解析异常**：窗口三口径失败率（upstream 超时+SERVFAIL / REFUSED / NXDOMAIN）≥20% 且窗口查询总数 ≥100；②**上游失败（按节点）**：per-node 计数器基线差分，增量失败率 ≥50% 且增量查询 ≥50，首轮只建档不触发（重启不误报，负增量=清统计自动重建基线）；③**SOA 到期**：解析 zone SOA rdata 的 expire 字段，以文件最后修改时间为基准，`mtime+expire` 已过期→`soa-expired`、剩余 ≤7 天→`soa-expiring`（无 SOA/字段非法静默跳过不误报）。留痕双通道：审计事件 **`OPERATIONS_ALERT`**（operator=`alert-engine`、client_ip=`local`——系统内部来源标识，不与 H5 真实 IP/登录账号混淆；details 以 `Type:` 区分三类，P1-8/P1-9 Mode 同族先例）+ 计数 `dns.alert.triggered{type}`（Prometheus 侧既有哲学）；告警历史复用 `/api/v1/logs/audit` 查询与 P1-9 导出、H8 权限面——**零新端点、零新权限面、零管理 UI**。防风暴：键级（type+target）**30 分钟冷却去重**（持续劣化每 30 分钟再提醒一次；不复用 H7 登录频控口径——认证面语义禁止混用；时钟回拨保守跳过）。留痕经既有 VIP 异步队列非阻塞（审计通道缺位时仅计数降级、绝不抛错、不拖垮检测线程与主链路）。
>
> **供应链安全（P1-14 / P1-10）**：本节属 **CI/构建类工程基线，与 `compliance.level2Enabled` 无关**（不受运行时开关管理；本轮**产品代码零改动**——fat jar 以 profile 接入前后**14,238 条目/字节基线逐项一致**且 jar 内对 `dependency-check`/`cyclonedx` 解包 grep=0，零运行时改动实测锁定，关闭态天然回归）。① **依赖漏洞扫描**：父 POM `security-scan` profile（**非常规激活**，`mvn clean test`/`package`/发布打包路径完全不经过）锁定 `org.owasp:dependency-check-maven:12.1.0`（Central 实测 200），`failBuildOnCVSS=7`——**CVSS≥7 高危即阻断 CI 扫描 job**（PR 红标 + push/每周一定时/手动触发），HTML+JSON 双格式报告；NVD 数据在线更新，`NVD_API_KEY` 仅经 CI **Secrets 注入**（无 key 降级限速运行不失败，仓库内零明文凭据）。② **豁免机制**：根目录 `dependency-check-suppressions.xml`——**默认零条目=全量阻断基线**；新增豁免必须记录 CVE 编号/理由/到期复审日并经理论负责人批准（禁全通配，`mustMatch` 精确到 ecosystem+name+version），模板示例保持注释态。③ **SBOM**：`org.cyclonedx:cyclonedx-maven-plugin:2.8.2`（Central 实测；goal 实名 `makeAggregateBom`）`makeAggregateBom` 聚合全 13 模块依赖图，JSON+XML 双格式（CycloneDX 1.5，实测 40 组件 = 内部模块 13 + 第三方运行时 27，JUnit 等 test scope 不入），与 fat jar 运行时清单天然一致、无任何插件自身泄漏④ **留存与发布**：workflow 将扫描报告与 SBOM 上传 **CI artifact（保留 30 天）**；Release 轮由打包流程按台账取用附加（双验证口径不变）。本地入口 `mvn -B -Psecurity-scan -DskipTests verify`；本机已实测插件解析（help 目标）与 SBOM 真实生成（NVD 全量扫描需在线 API 配额，执行落 CI，本地不重复跑以免触发限流——如实边界）。⑤ **不破坏既有构建**：顶层 `<build><plugins>` 绝无扫描插件（结构锁定测试 `BuildSecurityPipelineTest` 3 例断言 profile 隔离/无凭据明文/默认零豁免，复用既有 snakeyaml/JDK DOM——零新增依赖）；既有依赖坐标与版本零变更（SBOM 组件清单逐项等于 `properties` 锁定值）。
>
> **UDP 出口限速（P1-15 / P1-11）**：UDP 数据面新增**按源 IP 令牌桶准入层**（`PerIpRateLimiter`，仅 `compliance.level2Enabled=true` 生效；DoT/DoH/DoQ 属 TLS 会话面，不在本层范围）。① **参数校准（单一来源常量，零配置键）**：单源稳态 500 token/s、突发容量 1000——Little 定律 C=λ_burst·W_burst（500/s×2s 突发窗口）；Zipf(α≈1.1) N=1000 源下最大源合法份额 ≈13%，企业网关基线 ~4000 QPS 时最大源合法峰值 ≈500/s（恰为合法重源上界，同时给放大攻击留 200×+ 截断余量），部署调整经 `setThresholds` 注入。② **正交关系（红线）**：独立判定单元，判定发生在泰勒余项闸门**之前**、互不读写对方状态；不修改 SWRR/代价能量 J 权重、不修改缓存 TTL、不碰 1D-CNN（本轮 diff 仅限速器/UDP 装配/告警第 4 检测器/测试/文档）。③ **拒绝语义**：耗尽拒绝新桶、65,536 桶上限超限且 5 分钟空闲淘汰无回收时 **fail-closed 拒绝新源**（内存保护优先；空闲时长蕴含令牌可补满——补满耗时 ≤2s ≪ 5min，丢弃无损）→ 复用既有 `rejectWithServfail` 快速失败（不建虚拟线程、不进流水线、固定小包回写不放大上游），计数 `dns.query.rate_limited` 并接入 P1-13 告警引擎第 4 检测器 `rate-limit-flood`（rate_limited/total 差分三阈值：≥100 且 ≥200 且比值 ≥0.25，首轮建档不报，复用 30min 冷却）；热路径 key 取 `InetAddress` 引用（零字符串分配，10M 判定软上界断言通过）。④ **关闭态（实测断言）**：`tryAcquire` 首行短路——零桶读写、零计数；集成实测关闭态 3 包全 NOERROR、`rate_limited`=0、桶数=0，开启态耗尽第 2 包 SERVFAIL 且复用原查询 ID。
>
> **数据备份与恢复（P1-16 / P1-12）**：SQLite **在线备份 + 异地保留 + 恢复演练**（`SqliteOnlineBackupService`，仅 `compliance.level2Enabled=true` 生效）。① **在线备份方式（零阻塞）**：`VACUUM INTO`（sqlite-jdbc 3.45.3 内嵌 SQLite 3.45）在**独立短连接**上执行——不占用 `SqliteStorage` 主连接与 `ioLock`，审计 VIP 异步队列 flush 零争抢；源库仅持读事务，`journal_mode=WAL` 下读写并行，查询主链路与统计写不受阻塞；全程在后台虚拟线程（默认每日一次，调度线程常驻、每轮首行短路，热开即恢复——P1-13 同构）。② **异地保留**：备份命名 `yiandns-backup-yyyyMMdd-HHmmss-SSS.db`（毫秒防碰撞，字典序=时间序），目录 `<dataDir>/backups/`，**保留 7 份**（超额按名倒序清理）；可选 `setOffsiteDirectory` 注入异地挂载点（配置后备份完成后同线程拷贝），未配置则仅本地（**异地同步义务由运维承担**，对象存储不在本轮范围）；参数为常量单源 + setter，**零第二套配置**。③ **恢复演练**：`restoreDrill(backupFile)` 把备份恢复到**临时目录**（**绝不触碰生产 dbFile**），校验 `PRAGMA integrity_check`=ok + 核心三表行数与源库对比，临时库用后即删；真实灾难恢复：停服务 → 用备份替换 `yiandns.db` → 启动 → 健康检查。④ **留痕与权限**：备份/演练均写审计 `DATABASE_BACKUP`/`DATABASE_RESTORE_DRILL`（P1-8 口径：operator=system，details 仅含文件名/字节数/耗时/行数，不含库数据内容）；**本轮无 HTTP 端点/UI**（能力入口为服务方法，全部受开关管理，后续端点须挂既有管理面权限）。⑤ **文件保护**：POSIX 600 尝试设置（Windows 无 POSIX ACL 时依赖目录/卷 ACL——如实边界）；**加密接口已预留**（`setBackupEncrypted`，裁决落地：默认 false=明文现状，置 true 时 fail-closed 拒绝出备份、绝不静默明文，实现待客户实际情况裁决后落地）；`backups/` 目录与 web 静态资源（jar 内 classpath）天然隔离，文件名固定前缀无用户可控成分。⑥ **关闭态（实测断言）**：`backupOnce`/`restoreDrill` 首行短路——不建目录、不生成文件、不开连接、不留痕（集成实测关闭态零文件零留痕、热开后恢复）。
>
> **JSONL 通道移除（v1.1.0-Beta3）**：查询日志不再写任何 JSONL 文件；
> `logging.queryLogPath`、`logging.storageType`、`logging.retentionHours`（及 `retentionDays`）
> 已弃用，残留在配置文件中会被静默忽略（不报错），启动日志打印
> `[INFO] 已弃用 JSONL 日志通道，统一使用 SQLite 持久化`。

### TLS 版本与老设备兼容

- **默认 TLSv1.3**：DoT 与 DoH 的 `server.tls.minVersion` 默认 `TLSv1.3`，仅与 TLS 1.3 客户端协商；DoQ 依 RFC 9250 固定 TLS 1.3。
- **老客户端过渡**：确需接入仅支持 TLS 1.2 的旧设备时，将 `minVersion` 显式降为 `TLSv1.2`（服务端同时启用 1.2/1.3）。该配置只放宽版本下限，**不会**引入弱套件——任何版本下都只下发现代 ECDHE/AEAD 套件。
- **不支持的客户端**：仅实现 `TLS_RSA_*` 静态 RSA 密钥交换（无前向保密）或仅 CBC 套件的遗留客户端一律无法握手，且不计划兼容；此类设备建议改走 DoH（HTTPS 组件通常套件更全）或升级系统 TLS 组件。
- **DoT 契约**：DoT 始终不协商 ALPN（RFC 7858），与 minVersion 配置无关；SSLv3/TLSv1/TLSv1.1 在任何配置下均被拒绝。

---

## Web 管理 REST API

除登录与静态页外，均需请求头 `Authorization: Bearer <登录返回的 token>`。

| 方法 | 路径 | 说明 |
|------|------|------|
| POST | /api/auth/login | 匿名登录，返回 token（8 小时有效） |
| POST | /api/auth/logout | 注销当前会话 |
| GET | /api/auth/me | 当前会话信息 |
| GET | /api/status | DNS/Web 端口与运行状态 |
| GET | /api/queries?q=&status=&reason=&limit=N | 最近查询日志（域名/客户端模糊搜索 + 状态/原因过滤） |
| GET | /api/queries/detail?id=<时间戳毫秒> | 单条查询详情 |
| GET | /api/stats?topN=N | 查询统计与 Top 域名 |
| GET | /api/v1/zones/status | Zone 区状态：视图列表（default/v4_/v6_）与各视图 Zone、记录计数 |
| POST | /api/v1/zones/upload?view= | 上传 BIND 格式 `.zone` 文件导入（multipart 字段 `file`，全量覆盖写并热重载，ZONE WRITE） |
| GET | /api/v1/zones/export/{view}/{zoneName} | 导出单个 Zone（`text/plain`，`filename="<zoneName>.zone"`，磁盘原始字节，可直接回传导入接口无损还原） |
| GET | /api/v1/zones/export/{view} | 导出某视图全部 Zone（`application/zip`，条目 `<view>/<zoneName>.zone`；`GET /api/v1/zones/export?view=` 为等价 query 写法） |
| GET | /api/v1/zones/export | 导出全部视图（`application/zip`，`zones-all-<yyyyMMddHHmmss>.zip`，保留 view 两层目录结构） |
| POST | /api/v1/zones | 新建空 Zone 骨架（body: zoneName + view + type） |
| POST | /api/v1/zones/views | 新建网段视图（body: cidr，如 `10.0.0.0/16` → `v4_10.0.0.0_16`） |
| PUT | /api/v1/zones/views/{view}/name | 重命名视图显示名 |
| DELETE | /api/v1/zones/views/{view} | 删除视图及其全部 Zone（`default` 不可删） |
| GET/POST/PUT/DELETE | /api/v1/zones/{view}/{zoneName}/records | 解析记录增删改查 |
| PUT | /api/v1/zones/{view}/{zoneName}/move | 跨视图移动 Zone |
| DELETE | /api/v1/zones/{view}/{zoneName} | 删除单个 Zone |
| GET | /api/rules?group= | 读取某个列表的本地规则原文、计数与上游源状态（group=blocklist/allowlist/rewrite/custom） |
| POST | /api/rules | 追加规则文本（body: content + group=blocklist/allowlist/rewrite/custom），持久化至 `data/filters/user-rules.tsv` 并异步热重建过滤引擎 |
| PUT | /api/rules | 用文本整体替换某个规则组（group=blocklist/allowlist/rewrite/custom） |
| GET | /api/rules/sources | 查看 HTTP(S) 远程规则源及下载状态 |
| POST | /api/rules/sources | 添加远程规则源（name + url + group + intervalSeconds + enabled），按间隔并发拉取并自动识别 Adblock/hosts/纯域名/混合格式 |
| PUT | /api/rules/sources | 按列表整体同步上游列表项（group + sources[{name,url}] + intervalSeconds + enabled；intervalSeconds=0 表示关闭自动更新；兼容旧 urls 数组） |
| DELETE | /api/rules/sources?id= | 删除远程规则源并清除其缓存 |
| GET | /api/v1/logs/{type}?from=&to=&keyword=&limit=&offset= | 综合日志分页查询（type=audit/error/runtime/slow；时间范围 epoch 毫秒、关键字匹配；默认 50 条、硬上限 500，返回 items/total） |
| GET | /api/v1/logs/settings | 读取错误等级阈值、慢日志耗时阈值与 error/slow 行数硬上限 |
| PUT | /api/v1/logs/settings | 动态调整日志阈值（body: errorLogThreshold/slowLogThresholdMs），立即生效并写入 `log-settings.properties` |
| POST | /api/rules/sources/refresh[?id=或?group=] | 立即刷新一个、某个列表组或全部远程规则源 |
| GET | /api/plugins | 已加载插件列表 |
| GET | /api/config | 配置树（敏感字段脱敏） |
| PUT | /api/config | 增量 patch 更新（深合并，整体原子校验），校验通过后写回启动时使用的配置文件（YAML/JSON），重启后保留 |
| POST | /api/system/restart | 异步重启 DNS/Web 服务（设置-基本设置-系统设置），重读配置并重新绑定端口 |
| POST | /api/system/shutdown | 异步关闭服务并退出进程（设置-基本设置-系统设置） |
| GET | /api/system/info | 系统状态：运行时间、线程数、Load、内存占用/GC、当前系统与 Java 版本 |
| POST | /api/upstream/reset | 清零全部上游熔断计数与趋势预测 RTT 积分（上游配置本身不变） |
| POST | /api/maintenance/clear-query-log | 清空查询日志内存缓冲并删除 SQLite query_logs 表（不影响统计） |
| POST | /api/maintenance/clear-stats | 清除统计数据：指标计数器、24h 日志统计与排行、首页全部性能指标（含 lifetime 累计与 12 小时历史曲线） |
| GET | /api/connections | 各协议活跃连接数（TCP / DoT / DoH / YiANLink / 总数） |
| GET | /api/metrics | 指标计数器、平均延迟、实时 QPS、缓存命中率、协议占比与上游统计 |
| GET | /api/metrics/performance | 首页性能指标（建议 5 秒刷新）：峰值 QPS 卡片 = 启动至今最高 60 秒窗口平均（`peakQps.lifetime`，单调不减；`peakQps.value` 为最近 1 小时窗口峰值，仅诊断用）、最近 60 秒 P50/P95/P99/P999、解析失败三口径（60 秒 `total/rate`、当前小时 `currentHour`、启动至今累计 `lifetime` = 卡片主值）与 5 秒 × 60 点实时序列 |
| GET | /api/metrics/history | 首页最近 12 小时曲线（建议 30 秒刷新）：秒级 QPS（43200 点）+ 小时级查询量/拦截量/解析失败/峰值 QPS/缓存命中率（各 12 点，单小时指标） |
| GET | /index.html | 管理页（匿名） |

### Zone 区与导出

- **导入**：`POST /api/v1/zones/upload?view=<view>` 接收 BIND 格式 `.zone` 文件（multipart 字段 `file`），全量覆盖写入 `data/zones/<view>/<zoneName>.zone` 并热重载；`view` 为 `default` 或由网段自动生成的 `v4_*` / `v6_*` 目录。
- **导出（只读）**：三种粒度——单 Zone（`.zone` 文件）、单视图 zip、全部视图 zip。zip 条目固定两层 `<view>/<zoneName>.zone`，与磁盘目录同构，整包可解压回 `data/zones/` 还原，也可逐文件经导入接口回读。导出仅读磁盘原始字节，不修改任何 Zone 数据、不触发热重载、不占写锁。
- **格式兼容**：导出内容与导入互为恒等（含 SOA/NS 骨架记录），导出的 `.zone` 可直接经 `POST /api/v1/zones/upload` 无损还原。
- **路径安全**：`view` / `zoneName` 与导入共用同一白名单与规范化校验，拒绝 `../`、绝对路径与非法字符；zip 条目名 100% 由磁盘文件名拼接，不含任何外部输入。
- **边界行为**：`data/zones` 根目录不存在（从未导入过 Zone 的部署）时全量导出返回 200 空 zip；指定不存在的视图返回 404 `VIEW_NOT_FOUND`；单 Zone 不存在返回 404 `ZONE_NOT_FOUND`。
- **权限与审计**：导出走 ZONE 资源面 READ（GET 自动判定，`HttpRouter` 对无显式需求面的 GET 默认 READ），无权限返回 403；审计服务装配时每次导出写入 `ZONE_EXPORT` 审计事件（操作人、客户端 IP、导出范围、Zone 数量），用于追溯“谁导走了 Zone 数据”，区别于写操作的 `ZONE_UPDATE`。

### 首页监控口径

- **两档折线**：实时档 = 5 秒 × 60 点（最近 5 分钟的当前 QPS 与 P 分位，空桶显示 `null`）；小时档 = 3600 秒 × 12 点（查询量/拦截量/解析失败/峰值 QPS/缓存命中率，每点均为**该自然小时内的单小时指标**，不是累计和）。
- **累计类卡片**：DNS 查询次数、解析失败次数、峰值 QPS 的卡片主值均为**服务启动至今的累计/最高值**（单调不减，不随窗口滑动回落）；同名折线仍展示历史分布。
- **拦截口径**：仅**黑名单 + 自定义拦截**（过滤动作 `BLOCK_NXDOMAIN`）计入拦截次数；白名单（放行）、重写（`REWRITE_A/AAAA`、`CUSTOM_CNAME`）与域名分流（指定上游）不计入。
- **失败口径**：NXDOMAIN 属正常业务响应不计失败；仅 SERVFAIL / REFUSED / 网络层异常计入，且主动拦截不计失败。
- **清除统计数据**：一次清空指标计数器、24h 日志统计与排行以及首页全部性能指标（QPS 缓冲、峰值/失败 lifetime、延迟直方图、小时历史桶、实时序列），清除后从零重新统计。详细字段语义见 `docs/performance-metrics.md`。

---

## 系统要求与已知限制

- **主要支持平台**：**Windows 11**（本项目的 IPv6 双栈实跑验收、全量回归与冒烟均在该平台完成），
  同时支持主流 **Linux** 发行版（使用等价的 Maven / `java -jar` 命令，见下文）。
- **IPv6 监听兼容（v1.1.0-Beta2 起）**：默认 `server.ipv6Enabled: false`，行为与升级前完全一致；
  开启后 IPv4 通配 `0.0.0.0` 改绑 `[::]`，各监听器在 bind 前对 JDK 提供的 socket 显式尝试
  `IPV6_V6ONLY=false`（HotSpot 支持该选项；IBM Semeru/OpenJ9 未提供，将退回系统默认并输出一次
  WARN）。**在 Windows 11 环境下，绑定 `[::]` 的 IPv6 双栈行为符合操作系统预期（实测 IPv4 与
  IPv6 客户端同时可达）；macOS 等其它系统请按需验证。**
- **Web 管理面限制**：基于 JDK `HttpServer`，无 socket option 通道。`server.ipv6Enabled=true` 且
  `web.bindAddress: 0.0.0.0` 时管理面同样改绑 `[::]`；若需保留 `127.0.0.1` 本机管理访问，
  请明确将 `web.bindAddress` 设为 `127.0.0.1`（默认值即如此）。

## 从源码构建

### 前置条件

| 依赖 | 版本 | 说明 |
|------|------|------|
| JDK | 21+ | 需配置 `JAVA_HOME` 并将 `java` 加入 `PATH`（以 `--release 21` 编译，更高版本 JDK 可用） |
| Maven | 3.6+ | 需全局安装并将 `mvn` 加入 `PATH`；构建使用项目内 `maven-settings.xml`（阿里云镜像 + 本地仓库配置），无需改动全局 settings |

> **跨平台说明**：Java 代码与运行方式完全跨平台；当前 `build.ps1` / `smoke.ps1` 为 Windows PowerShell 脚本，Linux / macOS 用户可直接使用等价的 Maven 命令（见下）。

### 构建与测试

```powershell
# 全量构建（编译 + 全部单测 + 打包可执行 fat jar）
powershell -File "build.ps1" clean package

# 单模块测试（-am 会同步构建其依赖模块，必带）
powershell -File "build.ps1" -pl dns-proxy -am clean test

# 端到端冒烟：随机端口拉起 UDP+TCP，9 项断言
# （NOERROR/NXDOMAIN/REFUSED/CNAME/AAAA/Drop/TCP/响应链改写/缓存命中），需先完成 package
powershell -File "smoke.ps1"
```

Linux / macOS 等价命令：

```bash
mvn -s maven-settings.xml -B clean package          # 全量构建
mvn -s maven-settings.xml -B -pl dns-proxy -am clean test
```

`build.ps1` 在委托 `mvn` 前会注入 `MAVEN_OPTS=-Daether.syncContext.named.factory=noop`（规避部分受限环境下 Maven 的文件锁拦截，对普通环境无副作用）。

### 可执行 fat jar 打包机制

`package` 阶段由 `dns-proxy` 模块的 maven-shade-plugin 生成单一可执行 jar：合并全部内部模块与第三方依赖、拼接 `META-INF/services` 资源保留 ServiceLoader 扩展、剔除依赖签名文件与 module-info，并写入：

```
Main-Class: com.example.dns.proxy.DnsGatewayApplication
Implementation-Version: 1.2.0-RC.2
```
---

## 项目结构

Maven reactor 共 12 个项目 = 1 个父 POM（`pom.xml`，仅聚合与依赖管理）+ 下列 11 个代码模块：

| 模块 | 职责 |
|------|------|
| dns-server-api | DNS 消息/交换/编解码接口层 |
| dns-core | dnsjava 编解码落地、应答工厂（NOERROR/NXDOMAIN/REFUSED/CNAME/A/AAAA） |
| plugin-api | 插件扩展点（DnsPlugin、请求/响应过滤器、上游/缓存/配置/指标 Provider） |
| config | YAML 分层配置加载与字段级校验（ConfigError 列表） |
| logging | 解析日志（SQLite query_logs 持久化 + 内存环形缓冲，异步刷盘；v1.1.0-Beta3 起 JSONL 通道已移除） |
| storage-sqlite | SQLite 持久化：statistics/query_logs/audit_logs/error_logs/runtime_logs/slow_logs 自动建表，有界队列异步落盘、时间保留 + 行数硬上限清理、重启恢复 |
| metrics | 内存指标注册表（计数器/延迟/仪表）+ 首页性能指标门面（QPS 环形缓冲、峰值与 lifetime、延迟分位直方图、失败分类、12 小时小时桶） |
| filter-engine | AdGuard 风格规则解析、黑名单/白名单/重写匹配、按客户端分组的过滤引擎 |
| upstream-resolver | UDP/TCP/DoT/DoH/YiAN-Link 上游传输、负载均衡/趋势预测（RTT 代价能量 + SWRR）/并行请求、熔断健康检查 |
| cache | 频率感知动态 TTL 缓存（访问频次浮动 TTL、负缓存、统计；`-Ddns.cache.engine=caffeine` 回退 Caffeine W-TinyLFU） |
| dns-proxy | UDP/TCP/DoT/DoH/DoQ/YiAN-Link 代理服务器、查询流水线（过滤 → 缓存 → 域名分流 → 上游）、整体启动入口 |
| web-admin | Web 管理 REST API（JDK HttpServer + 虚拟线程、PBKDF2 口令、Bearer 会话），含首页监控、综合日志（操作/错误/运行/慢）、管控规则、DNS 协议与系统设置 |

启动入口 `com.example.dns.proxy.DnsGatewayApplication` 按 12 步装配：配置加载 → 指标 → 查询日志 → 插件装载 → 动态规则服务 → 过滤引擎 → 缓存 → 上游转发器 → 查询流水线 → UDP/TCP 监听 → 安全传输（DoT/DoH/DoQ） → Web 管理。

---

## 核心数学模型

本项目有两处核心算法基于明确的数学模型：上游「趋势预测」动态调度（`upstream-resolver` 的 `com.example.dns.upstream.scheduler` 包）与缓存「频率感知动态 TTL」（`cache` 模块的 `FrequencyAwareCache`）。以下公式与代码实现严格一一对应。

### 上游调度：趋势预测（TREND_PREDICTION）

该模型仅用于上游查询方式「趋势预测」；「负载均衡」（ROUND_ROBIN，顺序轮换）与「并行请求」（PARALLEL，并发全部取最快）不使用本模型。节点权重完全由后台调度器自动计算，无需手动配置。

#### 1. 节点时序指标（NodeMetrics）

每个上游节点维护一份不可变指标快照，通过 `AtomicReference` CAS 无锁更新（每次成功查询采样一次 RTT，单位毫秒）：

| 指标 | 定义 | 默认参数 |
|------|------|----------|
| μ（EMA RTT） | `μ(t) = α·rtt(t) + (1-α)·μ(t-1)` | α = 0.3 |
| v（一阶导，恶化速度） | `v(t) = μ(t) - μ(t-1)`，正数表示变慢 | — |
| a（二阶导，恶化加速度） | `a(t) = μ(t) - 2·μ(t-1) + μ(t-2)` | — |
| σ（RTT 标准差） | 最近窗口的样本标准差（分母 n-1） | 窗口 = 5 个样本 |
| 积分健康窗口 | 布尔环形窗口，每秒记录一次「本周期未被熔断」 | N = 10 |

#### 2. 代价能量函数 J

```
J = exp(0.01·μ) + 2·max(0, v) + 1.5·|a| + σ/μ
```

| 项 | 惩罚对象 | 设计语义 |
|----|----------|----------|
| `exp(0.01·μ)` | RTT 绝对水平 | μ 每增加 100ms，该项放大约 e 倍（指数惩罚） |
| `2·max(0, v)` | 上行趋势 | 只惩罚变慢（v>0），变快不奖励 |
| `1.5·|a|` | 曲率 / 抖动 | 恶化加速度越剧烈代价越高 |
| `σ/μ` | 相对离散度 | 变异系数，衡量节点稳定性 |

冷启动补全：节点尚无样本时 μ=σ=0，`σ/μ` 数学上未定义；实现将该项贡献定义为 0（无观测即无离散度），其余三项不变。

#### 3. Softmax 权重

```
logit_i = -0.5·J_i + ln(b_i)
W_i = exp(logit_i) / Σ_k exp(logit_k)
```

- `b` 为积分健康加成倍率：仅当积分窗口**已填满且全部健康**（连续 10 秒无熔断）时 `b = 1.2`，否则 `b = 1`。该加成等价于对未归一化权重乘以 `b`。
- **熔断节点 `W_i` 直接置 0**（由 `BackoffController` 函数式接口适配 `UpstreamHealth.isOpen` 判定，节点键为 `host:port` authority）。
- 数值实现利用 Softmax 的平移不变性（先减去最大 logit 再取指数），避免 `exp(-0.5·J)` 在 J 很大时整体下溢为 0 导致 0/0；数学结果与原式完全相同。

#### 4. 量化发布

- 归一化权重 `W × 100` 四舍五入为 0~100 的整数，写入 `AtomicIntegerArray`；健康节点权重为正但取整后为 0 时提升为 1，防止量化饿死。
- 后台**单线程**（守护线程 `dns-weight-scheduler`）固定 **1 秒**周期执行「采样 → 计算 → 发布」；启动时先同步发布一次，避免首个周期内权重全 0；单轮计算失败保留上一版权重。
- 主请求链路只读该数组（无锁、无分配），计算与发布完全不在查询路径上。

#### 5. SWRR 平滑加权轮询（SmoothWeightedRoundRobinRouter）

在发布权重之上执行 Nginx 风格平滑加权轮询，避免高权重节点被连续扎堆选中：

```
每轮：current[i] += weight[i]（所有可用节点）
选中：current 最大的节点 i*
扣减：current[i*] -= Σ weight
```

- 并发语义：每节点两次 `addAndGet`，**所有 current 权重之和严格守恒**（每次调用净变化为 0），长期选中比例严格收敛到权重比；「选最大」与「扣减」非同一原子操作，瞬时平滑性弱化是有意取舍（避免查询路径全局锁）。
- 权重为 0 的节点（熔断或量化为 0）不参与选路且 current 归零，避免恢复瞬间因历史欠账被连续选中；全部节点权重为 0 时返回 -1，由上层降级处理。

### 缓存：频率感知动态 TTL（FrequencyAwareCache）

默认缓存引擎即为本引擎（温度缓存）；显式设置 JVM 参数 `-Ddns.cache.engine=caffeine` 可回退到 Caffeine（W-TinyLFU），既有配置字段与 REST 契约不变。动态浮动仍受 `minTtlSeconds/maxTtlSeconds` 约束（min=0 或 ≥30、max=0 或 ≤86400，默认 0/0 即全开）。

#### 1. 访问频率 f（指数衰减频次）

每次访问该域名的缓存条目，以无锁 CAS（`AtomicReference` 指向不可变数据）更新频率：

```
f ← f·exp(-λ·Δt) + 1        λ = ln2 / 300
```

- 半衰期 300 秒：5 分钟不访问则热度减半，避免历史访问永久抬高 TTL。
- 读取时按 `f·exp(-λ·(now - lastAccess))` 折算当前值；CAS 重试时取 `max(now, lastAccess)` 作为时间基准，防止时钟倒挂导致频次被过度衰减。

#### 2. 频率倍率函数 mult(f)

Michaelis-Menten 形式的饱和函数（k 默认 100，即 `frequencyK` 半饱和点）：

```
mult(f) = 2/3 + (1.75 - 2/3)·f/(f+k)
```

| f | mult(f) | 语义 |
|---|---------|------|
| 0 | 2/3 | 冷域名缩短 TTL，加快失效周转 |
| k = 100 | 1.2083（中值） | 典型热点域名的分钟级热度 |
| → ∞ | 1.75 | 热点 TTL 放大上限，避免长期不复核上游 |

#### 3. TTL 计算链与边界

```
ttlDyn = round(ttlBase · mult(f))
  → 绝对安全 clamp [10, 86400] 秒
  → 用户边界：先按 maxCacheTime 截断，再按 minCacheTime 提升（0 = 不限制）
```

- 数值实现先做有限性与区间拦截再 `Math.round`，不依赖尾部 clamp 兜底超大 double。
- 动态浮动**开启条件**（全部满足）：`minCacheTime == 0 或 ≥ 30`；`maxCacheTime == 0 或 ≤ 86400`；两者均 > 0 时 `min ≤ max`。不满足时构造器告警并退化为传统逻辑：`applyUserBounds(clamp(ttlBase, 10, 86400), min, max)`。

#### 4. 负缓存（NXDOMAIN）语义

NXDOMAIN 只做安全 clamp 与 `maxCacheTime` 截断，**绝不被 `minCacheTime` 提升**。这是与正缓存的有意分歧：负缓存的业务意义是「允许域名快速复活」，被 min 提升会人为拉长新注册域名「解析不存在」的窗口。

#### 5. 容量淘汰（采样退化）

容量超限时随机采样 5 条，淘汰「衰减访问分数」最低者，不做全表排序：

```
s ← 0.99·s + 1（每次命中）
```

访问分数稳态上限约 100（`1/(1-0.99)`），长期运行后冷热条目仍可区分；频率 `f`（管 TTL）与访问分数 `s`（管淘汰）是两套独立的热度语义。

---

## 插件扩展

实现 `plugin-api` 的 `com.example.dns.plugin.DnsPlugin` 接口，经 `META-INF/services/com.example.dns.plugin.DnsPlugin` 注册：

- **classpath 提供者**：随 fat jar 内嵌（shade 的 `ServicesResourceTransformer` 保证多 jar SPI 合并）
- **外部目录**：将插件 jar 放入运行目录的 `plugins/` 下自动装载

插件可在 `DnsPlugin.start(PluginContext)` 中通过 `pluginConfig()` 读取配置段（对应 YAML 的 `plugins.<name>`）；单个插件启动失败仅告警，不影响服务。

---

## 技术栈

Java 21（虚拟线程）、Maven 3.6+、dnsjava 3.6.1、Caffeine 3.1.8、SnakeYAML 2.3、Jackson 2.18、Netty 4.1（DoT/DoH 传输 + TLS 走 JDK SSLContext，无 native 依赖）、Kwik 0.8.6（纯 Java QUIC，DoQ）、BouncyCastle bcpkix（PEM 私钥解析）、JUnit 5。安全传输全链路纯 Java，一次打包在任意发行版（含 Alpine/musl）与任意架构（x86/ARM）零 native 依赖直接运行。

## 性能与测试 (Performance & Testing)

- **纯血跨平台**：本项目基于 Java 21 开发，100% 纯血无任何 Native 依赖，完美支持 x86 与 ARM64 架构（如树莓派）。
- **极限压测数据**：在树莓派 4B (ARM64) + 华为毕昇 JDK 21 环境下，经受 1200 并发真实公网压测：
  - **UDP**：QPS 达到 6599+，成功率 95.6%
  - **TCP**：QPS 达到 3974+，成功率 99.2%
  - 内存与 GC 极稳，压测期间无 OOM 且停顿时间极低。
- **行业标杆对比**：在同环境下，各项性能指标及连接稳定性均优于主流同类开源项目。

## 社区互惠与回馈倡议 (Community Give-back)

本项目基于 Mulan PSL v2 协议开源，允许自由商用、修改及闭源分发。

但作为个人主导的底层基础设施项目，它的茁壮成长离不开社区的真实反馈。因此，我们强烈倡议（非强制义务）：
如果您在商业闭源项目中使用或基于本项目进行了二次开发，在条件允许的情况下，我们恳请您：

反馈真实场景的 Bug：结合实际业务的高并发或特殊网络环境，向项目提交 Issue 或改进建议。

回馈社区：如果您通过本项目获得了显著的商业收益，欢迎以提交代码（PR）、完善文档或资金赞助的方式支持项目发展。

(注：以上条款仅为社区互惠的道德倡议，不构成任何法律上的强制要求。您完全有权在不履行上述倡议的情况下，合法、自由且闭源地使用本项目。)

## 免责声明 (Disclaimer)

1. 本项目仅供学习、研究和合法的企业内部网络管理使用。
2. 请勿将本项目用于任何违反当地法律法规的用途（如大规模扫描、DDoS 攻击、劫持等）。
3. 用户在使用本项目时，需自行承担因配置不当或网络环境导致的一切风险。作者不对任何因使用本项目而产生的直接或间接损失负责。