# DNS Gateway（v1.0.2-RC1）

企业级 DNS 服务系统：UDP/TCP 双栈监听、DoT/DoH/DoQ 安全传输服务端、广告/追踪域名过滤、客户端分组策略、W-TinyLFU 缓存、多上游负载均衡与熔断降级、查询日志与指标采集、Web 管理 REST API、ServiceLoader 插件扩展。

- **版本**：v1.0.2-RC1（内部版本号已写入 jar MANIFEST 与启动横幅）
- **运行时要求**：JDK 21 及以上（构建产物以 `--release 21` 编译）
- **工程结构**：Maven 多模块——1 个父 POM + 11 个代码模块，共 12 个 reactor 构建项目

---

## 快速开始

> ⚠️ **安全警告**：Web 管理默认账号口令为 `admin` / `admin`（见示例配置 `web.adminPassword`）。
> 将服务暴露到公网或非受信网络之前，**务必修改默认口令**，并将 `web.bindAddress` 限制为可信网段。

### 1. 获取发行版

- 已发布 Release 时：前往项目托管平台（Gitee）的 **Releases（发行版）** 页面下载打包好的 `dns-proxy-1.0.2-RC1.jar`，无需本地构建。
- 尚未发布 Release 或需要定制构建时：按下方"从源码构建"流程自行构建。

> 仓库 `.gitignore` 已排除 `target/` 与 `*.jar`，编译产物不随源码分发；`git clone` 后需自行构建才能得到可执行 jar。

### 2. 运行

```powershell
# 使用示例配置启动（DNS 监听 0.0.0.0:53，Web 管理 127.0.0.1:8080）
java -jar "dns-proxy\target\dns-proxy-1.0.2-RC1.jar" "config\config.example.yaml"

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
| 安全传输 | DoT `853` / DoH `443` / DoQ `853` | 按需启用（见配置 `server.dot/doh/doq`），证书放运行目录 `TLS/`；DoT 固定纯 TLS 1.2 且不协商 ALPN，DoH 默认仅 TLS 1.2/1.3 + 现代 ECDHE/AEAD 套件；默认不修改 JDK 安全属性，仅当显式开启 `server.tls.legacyRsaCompat` 时才临时放宽 TLS_RSA_*（SSLv3/TLSv1/TLSv1.1 始终封杀）；`server.hostname` 配置对外域名后启动时校验证书覆盖该域名，并在横幅输出客户端连接提示 |
| Web 管理 | http://127.0.0.1:8080 | 默认账号 `admin` / `admin`，登录页 `/index.html` |
| 查询日志 | `data/querylog/` | JSONL 按天轮转文件 |

### 4. 优雅关闭

前台运行时按 `Ctrl+C` 触发 shutdown hook：依次停止 Web 管理 → DoQ/DoH/DoT 安全传输 → UDP/TCP 监听 → 排空在途请求（默认 500ms）→ 停止插件 → 关闭上游连接池 → 落盘查询日志缓冲。

---

## 命令行与退出码

```
java -jar dns-proxy-1.0.2-RC1.jar [配置文件路径]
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
  udpPort: 53        # 0 不允许；tcpPort: 0 表示禁用 TCP
  tcpPort: 53
  hostname: ""        # 对外服务域名（可选，如 dns.example.com）：启动时校验证书 SAN/CN 覆盖该域名，
                      # 未覆盖则启动失败并列出证书实际域名；横幅输出 DoH/DoT/DoQ 客户端连接提示
  tls:               # 安全传输证书（DoT/DoH/DoQ 共享，任一协议启用时必须存在）
    certFile: TLS/fullchain.pem   # PEM 全链证书
    keyFile: TLS/privkey.pem      # PEM 私钥（PKCS#8 或 PKCS#1；DoQ 仅支持 RSA）
    minVersion: TLSv1.2           # DoH 最低 TLS 版本：TLSv1.2（默认）/ TLSv1.3（最高安全）
                                  # DoT 固定纯 TLSv1.2 且彻底禁用 ALPN（不受本项影响）；DoQ 固定 TLS 1.3
                                  # 所有协议均不支持已淘汰的 TLSv1/TLSv1.1
    legacyRsaCompat: false        # 兼容老旧客户端（默认 false）：开启后额外下发 TLS_RSA_* 并放宽
                                  # JDK 禁用列表，仅建议用于无法升级的老设备；SSLv3/TLSv1/TLSv1.1
                                  # 始终封杀。需 TLSv1.2；开启需重启服务完全生效，关闭立即生效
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
upstreams:           # 上游 DNS（至少一条）
  - address: 223.5.5.5        # 支持 host 或 host:port
    protocol: UDP            # UDP / TCP / DOT / DOH（默认端口 53/53/853/443）
    weight: 2                # 越大越优先（映射为内部 priority）
upstream:            # 上游查询方式（设置 → DNS 服务 → 上游查询方式，可热更新）
  strategy: ROUND_ROBIN      # ROUND_ROBIN 负载均衡 / PARALLEL 并行请求
filter:              # AdGuard 风格规则（文件不存在则告警跳过）
  blocklists: [data/filters/ad-hosts.txt]   # 全局黑名单（||domain^、hosts IP 行等）
  allowlists: [data/filters/allow.txt]      # 全局白名单（@@ 例外优先于黑名单）
  rewrites:   [data/filters/rewrites.txt]   # 重写：源域名 目标IP/IPv6/CNAME（严格一对一，CNAME 自动检环）
  clients:                          # 按客户端 IP/CIDR 套用独立名单
    - client: 192.168.2.0/24
      blocklists: [data/filters/kid-block.txt]
cache:
  enabled: true
  maxEntries: 100000                # Caffeine W-TinyLFU 容量
  defaultTtlSeconds: 300
  negativeTtlSeconds: 60            # NXDOMAIN 负缓存
logging:
  queryLogEnabled: true
  queryLogPath: data/querylog
  storageType: JSONL                # JSONL / MEMORY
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

---

## Web 管理 REST API

除登录与静态页外，均需请求头 `Authorization: Bearer <登录返回的 token>`。

| 方法 | 路径 | 说明 |
|------|------|------|
| POST | /api/auth/login | 匿名登录，返回 token（8 小时有效） |
| POST | /api/auth/logout | 注销当前会话 |
| GET | /api/auth/me | 当前会话信息 |
| GET | /api/status | DNS/Web 端口与运行状态 |
| GET | /api/queries?limit=N | 最近查询日志 |
| GET | /api/stats?topN=N | 查询统计与 Top 域名 |
| GET | /api/rules?group= | 读取某个列表的本地规则原文、计数与上游源状态（group=blocklist/allowlist/rewrite/custom） |
| POST | /api/rules | 追加规则文本（body: content + group=blocklist/allowlist/rewrite/custom），持久化至 `data/filters/user-rules.tsv` 并异步热重建过滤引擎 |
| PUT | /api/rules | 用文本整体替换某个规则组（group=blocklist/allowlist/rewrite/custom） |
| GET | /api/rules/sources | 查看 HTTP(S) 远程规则源及下载状态 |
| POST | /api/rules/sources | 添加远程规则源（name + url + group + intervalSeconds + enabled），按间隔并发拉取并自动识别 Adblock/hosts/纯域名/混合格式 |
| PUT | /api/rules/sources | 按列表整体同步上游列表项（group + sources[{name,url}] + intervalSeconds + enabled；intervalSeconds=0 表示关闭自动更新；兼容旧 urls 数组） |
| DELETE | /api/rules/sources?id= | 删除远程规则源并清除其缓存 |
| POST | /api/rules/sources/refresh[?id=或?group=] | 立即刷新一个、某个列表组或全部远程规则源 |
| GET | /api/plugins | 已加载插件列表 |
| GET | /api/config | 配置树（敏感字段脱敏） |
| PUT | /api/config | 增量 patch 更新（深合并，整体原子校验），校验通过后写回启动时使用的配置文件（YAML/JSON），重启后保留 |
| POST | /api/system/restart | 异步重启 DNS/Web 服务（设置-基本设置-系统设置），重读配置并重新绑定端口 |
| POST | /api/system/shutdown | 异步关闭服务并退出进程（设置-基本设置-系统设置） |
| GET | /api/metrics | 指标计数器与平均延迟 |
| GET | /index.html | 管理页（匿名） |

---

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
Implementation-Version: 1.0.2-RC1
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
| logging | 查询日志（JSONL 按天轮转 / 内存环形缓冲，异步刷盘） |
| metrics | 内存指标注册表（计数器/延迟/仪表） |
| filter-engine | AdGuard 风格规则解析、黑名单/白名单/重写匹配、按客户端分组的过滤引擎 |
| upstream-resolver | UDP/TCP/DoT/DoH 上游传输、轮询/优先级/failover 负载均衡、熔断健康检查 |
| cache | Caffeine W-TinyLFU 缓存（per-entry TTL、负缓存、统计） |
| dns-proxy | UDP/TCP/DoT/DoH/DoQ 代理服务器、查询流水线（过滤→缓存→上游）、整体启动入口 |
| web-admin | Web 管理 REST API（JDK HttpServer + 虚拟线程、PBKDF2 口令、Bearer 会话） |

启动入口 `com.example.dns.proxy.DnsGatewayApplication` 按 12 步装配：配置加载 → 指标 → 查询日志 → 插件装载 → 动态规则服务 → 过滤引擎 → 缓存 → 上游转发器 → 查询流水线 → UDP/TCP 监听 → 安全传输（DoT/DoH/DoQ） → Web 管理。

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