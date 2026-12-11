# 🤝 为 YiANDNS 贡献力量

[简体中文](CONTRIBUTING.md) | [项目主页](README.md) |
[Wiki（中文）](https://www.yiancloud.com.cn/yiandns_chinese_wiki) |
[Wiki（English）](https://www.yiancloud.com.cn/yiandns_english_wiki)

感谢你愿意花时间了解 **YiANDNS（易安云网联 DNS 网关）**！这是一个以 **Java 21** 为核心、追求"用纯粹的 Java 与数学构建透明可信网络基础设施"的开源项目。

我们相信，开源项目的生命力不只来自代码，也来自每一个提出问题、补充文档、复现 Bug、写下测试的人。**哪怕只是修正一个错别字，也是对这个项目莫大的支持。** 🙌

> 本文档面向所有贡献者：第一次提 Issue 的朋友、想修个小 Bug 的同学、以及准备共建底层协议与算法的资深开发者。请按自己的节奏阅读，不必一次看完。

---

## 📚 目录

1. [参与方式分级](#1-参与方式分级)
2. [开发环境搭建](#2-开发环境搭建)
3. [代码规范与提交信息格式](#3-代码规范与提交信息格式)
4. [PR（Pull Request）流程](#4-prpull-request-流程)
5. [Issue 指引](#5-issue-指引)
6. [行为准则](#6-行为准则)
7. [社区交流渠道](#7-社区交流渠道)
8. [许可证说明](#8-许可证说明)

---

## 1. 参与方式分级

贡献没有高低贵贱，只有"你此刻方便做什么"。我们刻意把参与门槛拆成三级，你完全可以从 Level 1 开始，随时停下，也随时升级。

| 级别 | 定位 | 典型贡献 | 需要什么 |
|:---:|:---|:---|:---|
| 🟢 **Level 1** | **体验** | 报告 Bug、完善文档、中英文翻译、提出 UI/交互建议、补充使用示例、在 Discussions 里帮助其他用户 | 一台能跑起程序的电脑 + 愿意描述清楚问题的耐心 |
| 🟡 **Level 2** | **贡献** | 补充单元测试、修复常规 Bug、优化 Web UI、编写示例脚本、整理 Issue 模板 | 基础 Java / Vue 3 能力，能读懂模块边界与测试 |
| 🔴 **Level 3** | **共建** | 新功能（协议扩展、AI 检测与流量预测）、重构底层架构、性能调优、安全加固 | Java 21 并发/网络功底，或算法、协议、安全专长 |

### 给第一次贡献者的建议 🚀

- **从 Level 1 开始就很好。** 一个高质量、可复现的 Bug 报告，价值往往超过十行随手写的代码。
- **先讨论，再动手。** 涉及新功能、新依赖、接口或配置语义变更的想法，请先开 Issue 对齐方向，避免辛苦写的 PR 因方向不一致而返工。
- **小 PR 更容易被合并。** 一个 PR 只做一件事：修一个 Bug、加一组测试、改一处文档。
- **不要害怕提问。** "我这样改对不对？"永远比"我猜着改完再问"更省时间。

> 我们尤其欢迎两类贡献：**能稳定复现问题的测试**，以及**能让现有行为更可解释的文档**。它们比新功能更能降低整个项目的长期成本。

---

## 2. 开发环境搭建

完整的安装、配置与运行说明请优先阅读 **项目 Wiki** 与 [`README.md`](README.md) 的「从源码构建」章节。本节只给出贡献者最常用的最短路径。

### 2.1 必备环境

| 工具 | 版本要求 | 用途 | 备注 |
|:---|:---|:---|:---|
| **JDK** | **21+** | 编译与运行 | 构建以 `--release 21` 编译；需配置 `JAVA_HOME` 并把 `java`、`javac` 加入 `PATH` |
| **Maven** | **3.6+** | 多模块构建与测试 | 使用仓库内 `maven-settings.xml`，无需改动全局 `settings.xml` |
| **Node.js** | **20+**（含 npm） | 仅前端开发需要 | 前端位于 `web-admin/frontend/`，使用 Vite 6 + Vue 3 |
| **Git** | 任意较新版本 | 版本管理 | 主仓库托管于 AtomGit |

> 💡 **不需要**安装 Spring Boot、Tomcat、数据库服务或任何 DNS 中间件。管理后台基于 JDK 内置 `HttpServer`，持久化使用内嵌 SQLite。

### 2.2 核心构建命令

**全量构建（编译 + 全部单元测试 + 打包可执行 fat jar）：**

```powershell
# Windows（推荐，自动注入必要的 MAVEN_OPTS）
powershell -File "build.ps1" clean package
```

```bash
# Linux / macOS
mvn -s maven-settings.xml -B clean package
```

**单模块测试（`-am` 会同步构建依赖模块，务必带上）：**

```bash
mvn -s maven-settings.xml -B -pl dns-proxy -am clean test
```

**前端开发与构建：**

```bash
cd web-admin/frontend
npm install          # 首次执行
npm run dev          # 本地开发，默认 5173，/api 代理到 http://localhost:8080
npm run build        # 产物输出到 web-admin/src/main/resources/static
```

**端到端冒烟（需先完成 `package`）：**

```powershell
powershell -File "smoke.ps1"
```

### 2.3 项目结构速览

Maven reactor 共 **12 个项目** = 1 个父 POM + 11 个代码模块。常用模块如下：

| 模块 | 职责 | 常见贡献场景 |
|:---|:---|:---|
| `dns-server-api` / `dns-core` | DNS 消息、编解码、应答工厂 | 协议字段、响应构造 |
| `filter-engine` | 规则解析、黑白名单、重写、客户端分组 | 规则语义、匹配性能 |
| `upstream-resolver` | UDP/TCP/DoT/DoH/YiAN-Link 上游、调度与熔断 | 传输、负载均衡、故障转移 |
| `cache` | 频率感知动态 TTL 缓存 | 缓存策略与命中率 |
| `local-zone` | 本地 Zone 权威解析 | Zone 文件读写与视图 |
| `storage-sqlite` / `logging` / `metrics` | 持久化、日志、指标 | 查询、清理、统计口径 |
| `dns-proxy` | 六协议入口、查询流水线、启动装配 | 主链路与端到端行为 |
| `web-admin` | REST API + Vue 3 管理前端 | 接口、页面、交互 |

### 2.4 不可逾越的红线 🚧

这些不是"风格偏好"，而是项目长期坚持的工程约束。违反红线的 PR 即使功能正确也不会被合并。

1. **不引入重量级第三方框架。** 禁止引入 Spring / Spring Boot、ORM 框架、通用日志框架、RPC 框架等。
   业务代码优先使用 **JDK 21 原生 API**（虚拟线程、`Record`、`java.net.http`、`HttpServer`、
   `java.util.concurrent`、JMX 等）。
2. **新增任何依赖都必须先开 Issue 讨论。** 需要说明用途、许可证、体积、可维护性与"能否用 JDK 原生实现"。已存在的依赖（如 dnsjava、Netty、Kwik、SQLite JDBC）不得随升级随意替换。
3. **前端不新增第三方依赖。** Vue 3、Element Plus、ECharts 已能满足需求；图表必须按需引入，禁止为一个小功能引入新的 UI/图表/状态库。
4. **保持数据契约稳定。** API JSON 字段使用 `camelCase`，数据库列使用 `snake_case`；不得随意改名、删字段或改变单位与统计口径。
5. **不削弱安全默认值。** 不得绕过鉴权、关闭安全校验、放宽 TLS 最低版本、把密钥写入日志，或以"方便调试"为由降低默认安全强度。
6. **Zone 写入必须走既有原子链路。** 统一通过 `ZoneFileEditor` 原子写 + 写锁 + `reload()`，禁止直接覆盖文件、用 `Files.move` 改变 Zone 物理目录结构。
7. **不为了让测试变绿而修改断言。** 测试失败时先判断是产品缺陷还是测试口径错误；修正产品代码或补正测试前提，禁止弱化断言、跳过用例或以反复重跑掩盖时序问题。

---

## 3. 代码规范与提交信息格式

### 3.1 Java 规范 ☕

- 遵循标准 Java 命名规范：类名 `UpperCamelCase`、方法与变量 `lowerCamelCase`、常量 `UPPER_SNAKE_CASE`、包名全小写。
- 包结构沿用 `com.example.dns.<module>`，新增类放在职责对应的模块与包内，不要把业务逻辑堆进启动类。
- 合理使用 Java 21 特性，而不是为了"显得新"而滥用：
  - **虚拟线程**：用于阻塞式 IO、HTTP 请求处理等场景；禁止 `Thread.sleep` 轮询，禁止无界创建平台线程。
  - **`Record`**：用于不可变的配置快照、DTO、指标样本；热路径上避免因装箱/临时对象产生额外分配。
  - **并发工具**：共享可变状态优先使用 `volatile` 快照、`AtomicReference`、`ConcurrentHashMap.compute` 等无锁/细粒度锁方案；跨线程可见性必须写清楚。
- 热路径（DNS 查询链路）遵循"**零分配、无阻塞、可预测**"：不得在查询线程里做同步磁盘 IO、远程调用或大对象分配；异步队列必须是有界且非阻塞的。
- **Javadoc**：所有 `public` / `protected` 类型与关键方法需有 Javadoc，说明用途、参数、返回值、线程安全性与异常语义。涉及算法或统计口径的，必须在注释中写明公式与单位。
- **异常处理**：禁止 `catch (Exception e) { }` 静默吞异常。坏数据应记录 `WARN` 并跳过/降级，单条坏记录不得拖垮整个模块或接口；对外错误响应需脱敏，不泄露路径、堆栈或凭据。
- **SQL**：使用原生 SQL 与参数化查询；列名 `snake_case`；分页使用 `LIMIT ? OFFSET ?`；统计查询必须带时间约束，避免全表扫描。
- **日志**：使用项目既有日志抽象，禁止在日志中输出口令、Token、API Key、私钥或完整客户端敏感信息。

### 3.2 Vue 规范 🖼️

- 使用 **Vue 3 `<script setup>` 组合式 API**，不新增 Options API 组件。
- UI 组件统一使用 **Element Plus**，保持与现有 `SettingsPanel.vue`、`Dashboard.vue` 等页面一致的间距、字号、卡片与配色。
- 样式使用 **`<style scoped>`**，避免污染全局；颜色优先复用现有 CSS 变量/主题色。
- 图表统一使用 **ECharts**，并按需引入模块（core + 所需 chart/component），禁止引入第二套图表库。
- 网络请求集中在 `src/api/` 对应模块，组件内不直接拼 URL；分页、筛选、轮询等状态要可取消、可清理（组件卸载时清除定时器）。
- 接口字段保持 `camelCase`；展示层对 `null` / `undefined` / `''` 做显式守卫，禁止用 `Number(null)` 之类方式把"无数据"伪装成 `0`。
- `v-model` 与后端配置字段一一对应，布尔/数值类型不要在前端静默转换，避免"UI 看起来关了、后端其实开着"。

### 3.3 提交信息格式（Conventional Commits）📝

提交信息采用 **Conventional Commits**，格式如下：

```text
<type>(<scope>): <简短中文描述>

<可选正文：为什么这样改，而不是单纯罗列改了什么>

<可选脚注：BREAKING CHANGE / Closes #123>
```

**常用 type：**

| type | 含义 | 示例 |
|:---|:---|:---|
| `feat` | 新功能 | `feat: 新增 AI DGA 拦截模式` |
| `fix` | 修复缺陷 | `fix: 修复 GC 停顿时间计算错误` |
| `docs` | 文档变更 | `docs: 更新 README` |
| `test` | 测试相关 | `test(local-zone): 补充超长 TXT 记录用例` |
| `refactor` | 不改变外部行为的重构 | `refactor(cache): 拆分 TTL 计算逻辑` |
| `perf` | 性能优化 | `perf(upstream-resolver): 降低调度热路径分配` |
| `style` | 仅格式/空白/命名 | `style(web-admin): 统一缩进` |
| `chore` | 构建、依赖、杂项 | `chore: 升级 dnsjava 至 3.6.1` |
| `build` / `ci` | 构建脚本或流水线 | `build: 调整 shade 插件过滤规则` |

**要求：**

- 描述使用中文、动词开头、不加句号，控制在 50 字以内。
- `scope` 建议使用模块名：`dns-proxy`、`web-admin`、`local-zone`、`cache`、`storage-sqlite`、`upstream-resolver`、`frontend`、`docs` 等。
- 一次提交只做一件事；不要把"功能 + 格式化 + 依赖升级"混在一个 commit 里。
- 破坏性变更必须写 `BREAKING CHANGE:` 脚注，并在 PR 中说明迁移方式。
- **不要擅自修改版本号。** 升版与发布由 Maintainer 统一按项目流程执行。

---

## 4. PR（Pull Request）流程

### 4.1 分支命名

| 前缀 | 用途 | 示例 |
|:---|:---|:---|
| `feature/` | 新功能 | `feature/dns-doh-get` |
| `bugfix/` | 缺陷修复 | `bugfix/udp-truncate-tc-flag` |
| `docs/` | 文档与注释 | `docs/contributing-guide` |
| `test/` | 测试补充 | `test/zone-txt-split` |
| `refactor/` | 重构 | `refactor/cache-ttl` |

- 通用格式：`feature/xxx`、`bugfix/xxx`、`docs/xxx`、`test/xxx`、`refactor/xxx`。
- 从最新的 `main` 切出，分支名小写、用连字符分隔，不要用个人姓名或无意义编号。
- 禁止直接向 `main` 推送；禁止对已推送的公共分支做 force push。

### 4.2 提交前自检

```bash
# 1) 全量构建 + 单测 + 打包（必须成功）
mvn -s maven-settings.xml -B clean package

# 2) 只跑受影响模块（更快，但仍需 -am）
mvn -s maven-settings.xml -B -pl web-admin -am clean test

# 3) 前端有改动时（产物会进入 web-admin 静态资源）
cd web-admin/frontend && npm run build
```

- **单元测试必须全绿。** 多模块下如遇 "No tests were executed"，使用
  `-DfailIfNoTests=false -Dsurefire.failIfNoSpecifiedTests=false` 仅用于跳过"该模块确实没有测试"的情况，
  不得用它掩盖失败用例。
- **时序相关用例偶发失败**（如限流、超时类测试）：先单独重跑定位根因，并给出对照实验结论，不要用"重跑三次都绿"当作修复。
- **涉及数据面链路的改动**（`dns-proxy` / `filter-engine` / `cache` / `upstream-resolver`），合并前至少回归 `web-admin` 与 `dns-proxy` 两个模块。
- **涉及前端**的改动，请在 PR 中附上页面截图（改动前/后更佳）。
- **涉及协议、算法、统计口径**的改动，请在 PR 中给出公式、单位、边界条件与预期数值变化。

### 4.3 PR 描述模板

请复制以下模板填写，缺失"测试结果"或"关联 Issue"的 PR 会被要求补充：

```markdown
## 背景与动机
<!-- 这个改动解决什么问题？不修会怎样？关联的 Issue：#__ -->

## 修改内容
<!-- 用条目说明改了什么，重点写"为什么"，不要只贴 diff -->
- 
- 

## 测试结果
<!-- 必填：命令 + 结果摘要；前端改动附截图；协议/算法改动附前后对比 -->
- 构建：`mvn -s maven-settings.xml -B clean package` ✅
- 单测：`xxx` 模块 `NN/NN` 通过
- 手工验证：`nslookup ...` / 页面点击路径 / 截图
- 未覆盖项与原因：

## 自查清单
- [ ] 未新增第三方依赖（或已在 Issue 中确认）
- [ ] 未改动既有 API/数据库字段契约（或已在 PR 中说明兼容方案）
- [ ] 未降低安全默认值、未输出敏感信息到日志
- [ ] 新增/修改的 public 方法已补 Javadoc
- [ ] Zone 写入仍走原子写 + 写锁 + reload
- [ ] 提交信息符合 Conventional Commits
```

### 4.4 Review 与合并机制

- **至少一名 Maintainer 审批通过** 才能合并；涉及安全、协议、存储、调度算法的改动建议两名 Review。
- PR 必须通过项目的 **构建与单元测试门槛**（CI 或维护者本地构建结果均可作为证据），且无冲突、无未处理 Review 意见。
- Review 关注：正确性、边界条件、并发与资源释放、性能影响、可读性、测试覆盖、契约兼容性。
- 合并方式默认 **Squash merge**，提交信息由 Maintainer 按 Conventional Commits 整理。
- 如果 Review 意见暂时无法处理，请在 PR 中说明原因并标记 `WIP`，不要让 PR 长期静默。
- 维护者也是志愿者，通常会在 **3～7 个工作日**内给出首次反馈；超过一周没有响应，欢迎在 PR 中礼貌 `ping`。

---

## 5. Issue 指引

### 5.1 提交前请先搜索

- 先在 **Issues** 与 **Discussions** 中搜索相同关键词，避免重复。
- **使用问题 / 配置求助 / 方案讨论** 请走 Discussions，不要开 Issue。
- **安全漏洞** 请勿公开提交 Issue，请通过文末的私密渠道联系维护者。
- 提交 Issue 时请选择对应模板（Bug / Feature）；若平台未提供模板，请直接套用下方 Markdown 模板。

### 5.2 🐞 Bug 报告模板

```markdown
## 环境信息
- 操作系统：
- JDK 版本（`java -version`）：
- YiANDNS 版本（启动横幅或 `README`）：
- 部署方式：源码构建 / Release jar / Docker
- 相关配置（请脱敏，务必删除口令、私钥、API Key、公网 IP）：

## 复现步骤
1. 
2. 
3. 

## 预期行为
<!-- 你期望发生什么 -->

## 实际行为
<!-- 实际发生了什么；错误码、返回体、页面表现 -->

## 日志与截图
<!-- 相关日志片段（请脱敏）、截图、`data/yiandns.db` 中的相关记录说明 -->

## 补充说明
<!-- 是否稳定复现；是否仅特定客户端/协议/视图触发；尝试过哪些排查 -->
```

> 小技巧：能稳定复现的最小配置、最小 Zone 文件、最小请求序列，是加速定位的关键。若能提供"同类场景是否也受影响"（例如 DoH 出问题时同时验证 DoT），会极大提升修复效率。

### 5.3 ✨ Feature 需求模板

```markdown
## 功能背景
<!-- 你遇到的实际场景是什么？当前做法为何不够用？ -->

## 期望方案
<!-- 你希望它以什么形式工作：配置项、API、页面交互、协议行为 -->

## 替代方案考量
<!-- 你考虑过哪些替代方案？为什么不采用？是否可用现有能力组合实现？ -->

## 影响范围
<!-- 是否涉及协议/API/数据库/配置兼容性；是否可能影响性能或安全默认值 -->

## 参考实现
<!-- 其他项目或标准文档链接（可选） -->
```

### 5.4 Issue 处理约定

- 一个 Issue 只描述一个问题；不要把多个不相关的 Bug 混在一起。
- 标题请包含关键对象与现象，例如：`UDP 响应超过 512 字节时未置 TC 位`，而不是 `有个 Bug`。
- 维护者可能添加 `good first issue`、`help wanted`、`needs-repro`、`security` 等标签，欢迎按标签认领。
- 长时间无进展的 Issue 会被标记 `stale`，如有新信息请直接补充复现条件。

---

## 6. 行为准则（Code of Conduct）

我们希望 YiANDNS 社区是一个**专业、友好、包容**的技术空间。无论你是初学者还是资深工程师，都应能在这里安心提问、坦然纠错。

### 我们提倡 ✅

- **对事不对人。** 批评代码、方案与结论，不评判个人能力、背景或身份。
- **就事论事、给出证据。** 用日志、复现步骤、测试结果说话；不同意时说明理由与替代方案。
- **耐心与善意。** 新人问的基础问题，可能正是文档缺失的地方；回答时顺手指出可改进的文档位置。
- **尊重不同意见。** 技术路线可以有分歧，但讨论应围绕权衡（性能、复杂度、兼容性、维护成本）展开。
- **承认不确定。** "我不确定，但可以这样验证" 比"肯定是你环境问题"更有价值。

### 我们坚决反对 ❌

- 人身攻击、侮辱、嘲讽、恶意贬低。
- 基于性别、年龄、地域、民族、宗教、性取向、残障、外貌或技术背景的歧视性言论。
- 性暗示、骚扰、威胁、跟踪，以及未经允许公开他人隐私信息（含真实姓名、住址、IP、聊天记录）。
- 刷屏、恶意引战、重复提交垃圾 Issue/PR、故意破坏构建或测试。
- 在公开渠道披露未修复的安全漏洞细节。

### 执行方式

- 违规内容会被编辑、隐藏或删除；情节严重或屡次违规者将被警告、临时禁言，直至永久移出社区。
- 遇到不当行为，可通过文末的私密联系方式向 Maintainer 报告。所有报告将被**保密处理**，并尽快给出结论。
- 本准则适用于 Issues、Pull Requests、Discussions、代码评论以及项目相关的公开/即时通讯场景。

---

## 7. 社区交流渠道

| 渠道 | 用途 | 入口 |
|:---|:---|:---|
| 🐞 **Issues（AtomGit）** | 具体的 Bug 反馈、功能跟进、可复现问题 | <https://atomgit.com/yiancloud/yiandns/issues> |
| 💬 **Discussions / 论坛** | 开放式技术讨论、使用求助、方案预研、经验分享 | AtomGit 仓库 Discussions 区（若未开通，请先开 Issue 申请） |
| 📖 **Wiki（中文）** | 安装、配置、运维、开发指南 | <https://www.yiancloud.com.cn/yiandns_chinese_wiki> |
| 📖 **Wiki（English）** | 英文文档与指南 | <https://www.yiancloud.com.cn/yiandns_english_wiki> |
| 💌 **即时通讯** | 快速提问、社区闲聊、版本动态 | 微信群：`<维护者填写群二维码/邀请方式>`；QQ 群：`<群号占位>`；Discord：`<邀请链接占位>` |
| 🔐 **安全问题私密报告** | 未公开漏洞、凭据泄露等敏感事项 | `<维护者填写安全邮箱或私密渠道占位>` |

> ⚠️ **渠道使用建议**：可复现的 Bug 走 Issues；"怎么配置"、"选哪种方案"走 Discussions；即时通讯适合快速确认，但**结论请回到 Issue/Discussions 留档**，方便后来者检索。
>
> 🔒 请勿在任何公开渠道粘贴真实口令、私钥、API Key、完整客户端 IP 列表或生产数据库文件。

---

## 8. 许可证说明

### 📜 MulanPSL-2.0（木兰宽松许可证，第 2 版）

本项目采用 **MulanPSL-2.0（木兰宽松许可证）** 开源，许可证全文见仓库根目录 [`LICENSE`](LICENSE)，官方文本：<http://license.coscl.org.cn/MulanPSL2>。

> MulanPSL-2.0 是一款由中国科学院软件研究所主导、面向中英文双语环境的宽松型开源许可证，允许自由使用、修改、分发与商业使用，要求保留版权与许可声明，并提供专利授权。

### 贡献授权声明

- **提交 Pull Request 即代表你同意**：你的贡献将以 **MulanPSL-2.0** 授权给本项目及所有下游使用者。
- 你需保证：提交的内容为**原创**，或你已获得权利人授权；不包含与你所在单位、雇主或第三方协议冲突的代码。
- 引用第三方代码、算法或数据时，必须在 PR 中注明来源与许可证，且许可证需与 MulanPSL-2.0 **兼容**；禁止引入 GPL/AGPL 等强传染性许可证代码（除非事先获得 Maintainer 明确同意）。
- 请勿删除源码中的版权头与许可证声明；新增文件建议保留项目统一的版权与许可头。
- 文档、示例脚本、Issue 模板等非代码贡献，同样在上述许可与授权声明范围内。

---

## 🙏 最后

感谢你读到这里。无论你是来报一个 Bug、修一个错别字，还是准备重构一条热路径，**你的时间都值得被尊重**。

如果你不确定从哪里开始，欢迎在 Discussions 里说一句"我想参与，能做点什么？"，我们会尽量给出适合你当前经验的任务。

**愿我们用一个一个可验证的小改动，把 YiANDNS 做得更稳、更快、更透明。** 🚀

---

<p align="center">
  <sub>YiANDNS · 易安云网联 DNS 网关 · MulanPSL-2.0</sub>
</p>