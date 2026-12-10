<template>
  <div class="panel settings-panel">
    <div class="settings-head">
      <div class="settings-heading">
        <span class="settings-caption">设置</span>
        <span class="settings-current">{{ sectionTitle }}</span>
      </div>
      <span class="settings-desc">{{ sectionDesc }}</span>
    </div>

    <el-form v-if="section === 'basic'" label-width="150px" class="settings-form" @submit.prevent>
      <el-tabs v-model="basicTab" class="basic-tabs">
        <el-tab-pane label="系统设置" name="system">
          <section class="settings-section">
            <div class="section-title">系统状态</div>
            <div class="status-lines">
              <div class="status-line">
                <span class="status-label">当前系统</span>
                <span class="status-value">{{ formatOs() }}</span>
              </div>
              <div class="status-line">
                <span class="status-label">当前版本</span>
                <span class="status-value">{{ formatVersion() }}</span>
              </div>
              <div class="status-line java-line">
                <span class="status-label">Java 版本</span>
                <div class="java-version">
                  <div v-for="(line, index) in javaVersionLines" :key="index">{{ line }}</div>
                </div>
              </div>
              <div class="status-line">
                <span class="status-label">垃圾回收器</span>
                <span class="status-value">{{ sysInfo.gcStrategy || 'Unknown GC' }}</span>
              </div>
              <div class="status-line">
                <span class="status-label">系统运行时间</span>
                <span class="status-value">{{ formatUptime(sysInfo.uptimeMillis) }}</span>
              </div>
              <div class="status-line">
                <span class="status-label">线程数</span>
                <span class="status-value">{{ sysInfo.threadCount }} 个</span>
              </div>
              <div class="status-line">
                <span class="status-label">系统负载</span>
                <span class="status-value">
                  Load1 {{ formatLoad(sysInfo.load1) }} · Load5 {{ formatLoad(sysInfo.load5) }} · Load15 {{ formatLoad(sysInfo.load15) }}
                </span>
              </div>
            </div>
            <div class="stat-grid">
              <div class="stat-card">
                <div class="stat-card-title">内存占用</div>
                <table class="stat-table">
                  <tbody>
                    <tr><th>堆内存</th><td>{{ formatHeap() }}</td></tr>
                    <tr><th>栈内存</th><td>{{ formatMb(sysInfo.stackUsedBytes) }}</td></tr>
                    <tr><th>直接内存</th><td>{{ formatDirect() }}</td></tr>
                  </tbody>
                </table>
              </div>
              <div class="stat-card">
                <div class="stat-card-title">
                  垃圾回收
                  <span v-if="isLowLatencyGc" class="gc-lowlatency-tag">低延迟</span>
                </div>
                <table class="stat-table">
                  <tbody>
                    <template v-if="sysInfo.isGenerational">
                      <tr>
                        <th>GC 次数</th>
                        <td>Young {{ sysInfo.youngGcCount }} / Old {{ sysInfo.oldGcCount }}</td>
                      </tr>
                      <tr>
                        <th>GC 时间</th>
                        <td>Young {{ formatGcTime(sysInfo.youngGcTimeMs) }} / Old {{ formatGcTime(sysInfo.oldGcTimeMs) }}</td>
                      </tr>
                    </template>
                    <template v-else>
                      <tr>
                        <th>总 GC 次数</th>
                        <td>{{ sysInfo.totalGcCount }}</td>
                      </tr>
                      <tr>
                        <th>总 GC 时间</th>
                        <td>{{ formatGcTime(sysInfo.totalGcTimeMs) }}</td>
                      </tr>
                    </template>
                    <tr>
                      <th>停顿时间</th>
                      <td>{{ formatPause(sysInfo.recentGcPauseMs) }}</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
            <div class="form-tip status-tip">
              状态数据每 3 秒自动刷新；栈内存按线程数 × 单线程栈大小估算；Windows 平台无法获取系统负载时显示 N/A。
            </div>
          </section>

          <div class="section-divider"></div>

          <section class="settings-section">

            <div class="section-title">系统操作</div>
            <el-form-item label="服务控制">
              <el-button type="warning" :loading="restarting" @click="confirmRestart">重启服务</el-button>
              <el-button type="danger" :loading="shuttingDown" @click="confirmShutdown">关闭服务</el-button>
            </el-form-item>
            <div class="form-tip notes">
              重启会短暂中断 DNS 与 Web 管理，恢复后需重新登录；关闭服务后进程退出，需要手动重新启动。
            </div>
          </section>
        </el-tab-pane>

        <el-tab-pane label="日志设置" name="log">
          <section class="settings-section">
            <div class="section-title">数据存储</div>
            <el-form-item label="数据目录">
              <el-input v-model="basic.dataDir" placeholder="data（相对 Jar 目录）" class="system-input" />
              <div class="form-tip">数据库、规则缓存等运行数据根目录；相对路径以 Jar 目录为基准，也可填绝对路径</div>
            </el-form-item>
            <el-form-item label="统计数据保留">
              <el-select v-model="basic.statisticsRetentionChoice" class="time-select">
                <el-option v-for="o in STORAGE_RETENTION_OPTIONS" :key="'st:' + o.value" :label="o.label" :value="o.value" />
                <el-option label="自定义" value="custom" />
              </el-select>
              <el-input-number
                v-if="basic.statisticsRetentionChoice === 'custom'"
                v-model="basic.customStatisticsHours"
                :min="1" :max="8760" controls-position="right" class="time-input"
              />
              <span class="time-hint">{{ storageRetentionLabel(storageRetentionOf('statistics')) }}</span>
            </el-form-item>
            <el-form-item label="解析日志保留">
              <el-select v-model="basic.queryLogRetentionChoice" class="time-select">
                <el-option v-for="o in STORAGE_RETENTION_OPTIONS" :key="'ql:' + o.value" :label="o.label" :value="o.value" />
                <el-option label="自定义" value="custom" />
              </el-select>
              <el-input-number
                v-if="basic.queryLogRetentionChoice === 'custom'"
                v-model="basic.customQueryLogHours"
                :min="1" :max="8760" controls-position="right" class="time-input"
              />
              <span class="time-hint">{{ storageRetentionLabel(storageRetentionOf('queryLog')) }}</span>
            </el-form-item>
            <el-form-item label="操作日志保留">
              <el-select v-model="basic.auditLogRetentionChoice" class="time-select">
                <el-option v-for="o in STORAGE_RETENTION_OPTIONS" :key="'au:' + o.value" :label="o.label" :value="o.value" />
                <el-option label="自定义" value="custom" />
              </el-select>
              <el-input-number
                v-if="basic.auditLogRetentionChoice === 'custom'"
                v-model="basic.customAuditLogHours"
                :min="1" :max="8760" controls-position="right" class="time-input"
              />
              <span class="time-hint">{{ storageRetentionLabel(storageRetentionOf('auditLog')) }}</span>
            </el-form-item>
            <div class="form-tip">
              统计/解析/操作日志持久化于 SQLite（dataDir/yiandns.db），重启不丢失；三项保留时长独立生效，每小时自动清理过期数据。
            </div>
            <el-form-item>
              <el-button type="primary" :loading="saving.system" @click="saveSystem">保存存储设置</el-button>
              <el-button @click="loadAll">重置</el-button>
            </el-form-item>
          </section>

          <div class="section-divider"></div>

          <el-form-item label="统计保存时间">
            <el-select v-model="basic.statsChoice" class="time-select">
              <el-option v-for="o in STATS_RETENTION_OPTIONS" :key="o.value" :label="o.label" :value="o.value" />
              <el-option label="自定义" value="custom" />
            </el-select>
            <el-input-number
              v-if="basic.statsChoice === 'custom'"
              v-model="basic.customStatsHours"
              :min="1" :max="8760" controls-position="right" class="time-input"
            />
            <span class="time-hint">{{ formatRetention(statsHoursOf(basic)) }}</span>
          </el-form-item>
          <el-form-item>
            <el-button type="primary" :loading="saving.log" @click="saveLog">保存日志设置</el-button>
            <el-button @click="loadAll">重置</el-button>
          </el-form-item>
          <el-form-item label="数据清理">
            <el-button class="danger-outline" :loading="clearing" @click="confirmClear('log')">
              清除保存数据
            </el-button>
            <el-button class="danger-outline" :loading="clearing" @click="confirmClear('stats')">
              清除统计数据
            </el-button>
            <div class="form-tip">
              清除保存数据 = 解析日志（query_logs）+ 操作日志（audit_logs）+ 综合日志四表（error_logs / runtime_logs / slow_logs / ai_dga_logs 即错误·运行·慢·AI 疑似威胁）；清除统计数据 = statistics 表与内存计数。六张 SQLite 日志/统计表均有对应清理入口。
            </div>
          </el-form-item>
          <div class="form-tip notes">
            统计保存时间为内存小时桶滚动窗口，重启后由 SQLite 持久化统计自动恢复累计值；清除操作不可恢复。
          </div>
        </el-tab-pane>
      </el-tabs>
    </el-form>

    <el-form v-else-if="section === 'service'" label-width="150px" class="settings-form" @submit.prevent>
      <section class="settings-section">
        <div class="section-title">上游设置</div>
        <el-form-item label="上游 DNS 服务器">
          <div class="upstream-block">
            <div class="upstream-toolbar">
              <span class="form-tip">支持 UDP / TCP / DOT / DOH / YIANLINK；保存后立即生效，无需重启</span>
              <div class="upstream-actions">
                <el-button size="small" :loading="resettingUpstreams" @click="resetUpstreams">
                  重置上游状态
                </el-button>
                <el-button type="primary" plain size="small" @click="addUpstream">+ 添加</el-button>
              </div>
            </div>
            <el-table :data="service.upstreams" size="small" border class="upstream-edit-table">
              <el-table-column label="地址" min-width="200">
                <template #default="{ row }">
                  <el-input v-model="row.address"
                            placeholder="223.5.5.5 / https://doh.pub/dns-query / tls://dot.pub / yianlink://192.0.2.5:6833" />
                </template>
              </el-table-column>
              <el-table-column label="协议" width="130">
                <template #default="{ row }">
                  <el-select v-model="row.protocol">
                    <el-option v-for="p in UPSTREAM_PROTOCOLS" :key="p" :label="p" :value="p" />
                  </el-select>
                </template>
              </el-table-column>
              <el-table-column label="YiANLink 密钥" width="250">
                <template #default="{ row }">
                  <el-input v-if="row.protocol === 'YIANLINK'" v-model="row.psk"
                            type="password" show-password
                            placeholder="256 位 Base64 预共享密钥" />
                  <span v-else class="form-tip">—</span>
                </template>
              </el-table-column>

              <el-table-column label="操作" width="80" align="center">
                <template #default="{ $index }">
                  <el-button link type="danger" @click="removeUpstream($index)">删除</el-button>
                </template>
              </el-table-column>
            </el-table>
          </div>
        </el-form-item>

        <el-form-item label="上游查询方式">
          <el-select v-model="service.strategy" class="time-select">
            <el-option label="负载均衡" value="ROUND_ROBIN" />
            <el-option label="趋势预测" value="TREND_PREDICTION" />
            <el-option label="并行请求" value="PARALLEL" />
          </el-select>
        </el-form-item>

        <el-form-item label="保存时重置状态">
          <el-switch v-model="service.resetStateOnUpdate" />
          <span class="form-tip">开启后每次保存都会清空熔断计数与 RTT 积分；关闭则尽量复用（上游节点增删会自动重置）</span>
        </el-form-item>
      </section>

      <div class="section-divider"></div>

      <section class="settings-section">
        <div class="section-title">缓存设置</div>
        <el-form-item label="开启缓存">
          <el-switch v-model="service.cache.enabled" />
        </el-form-item>
        <el-form-item label="最大缓存时间">
          <el-input-number v-model="service.cache.maxTtlSeconds" :min="0" :max="604800"
                           controls-position="right" :disabled="!service.cache.enabled" class="cache-input" />
          <span class="time-hint">秒（0 = 不限制，超过则截断）</span>
        </el-form-item>
        <el-form-item label="最小缓存时间">
          <el-input-number v-model="service.cache.minTtlSeconds" :min="0" :max="604800"
                           controls-position="right" :disabled="!service.cache.enabled" class="cache-input" />
          <span class="time-hint">秒（0 = 不限制，低于则提升）</span>
        </el-form-item>
        <el-form-item label="缓存条目">
          <el-input-number v-model="service.cache.maxEntries" :min="1" :max="10000000"
                           controls-position="right" :disabled="!service.cache.enabled" class="cache-input" />
        </el-form-item>
        <el-form-item label="默认 TTL">
          <el-input-number v-model="service.cache.defaultTtlSeconds" :min="1" :max="604800"
                           controls-position="right" :disabled="!service.cache.enabled" class="cache-input" />
          <span class="time-hint">秒（上游未返回 TTL 时使用）</span>
        </el-form-item>
        <el-form-item label="否定缓存 TTL">
          <el-input-number v-model="service.cache.negativeTtlSeconds" :min="0" :max="604800"
                           controls-position="right" :disabled="!service.cache.enabled" class="cache-input" />
          <span class="time-hint">秒（NXDOMAIN 负缓存）</span>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="saving.service" @click="saveService">保存配置</el-button>
          <el-button @click="loadAll">重置</el-button>
        </el-form-item>
      </section>
    </el-form>

    <el-form v-else-if="section === 'rules'" label-width="0" class="settings-form rules-form" @submit.prevent>
      <el-tabs v-model="rules.active" class="rule-tabs" @tab-change="onRuleTabChange">
        <el-tab-pane v-for="def in RULE_LIST_DEFS" :key="def.key"
                     :label="def.label" :name="def.key">
          <template v-if="def.kind === 'sources'">
            <div class="rule-head">
              <div class="rule-control">
                <span class="rule-label">自动更新时长</span>
                <el-select v-model="rules[def.key].interval" class="time-select">
                  <el-option v-for="o in RULE_UPDATE_OPTIONS" :key="o.value"
                             :label="o.label" :value="o.value" />
                </el-select>
              </div>
              <div class="rule-head-actions">
                <el-button type="primary" plain size="small"
                           @click="addSourceRow(def.key)">+ 添加列表</el-button>
              </div>
            </div>

            <el-table :data="pageRows(def.key)" size="small" border
                      class="rule-table" empty-text="暂无上游列表">
              <el-table-column label="名称" min-width="200">
                <template #default="{ row }">
                  <div class="rule-row-inline">
                    <el-input v-model="row.name" placeholder="列表名称" />
                    <el-button link type="danger" @click="removeRow(def.key, row)">删除</el-button>
                  </div>
                </template>
              </el-table-column>
              <el-table-column label="URL" min-width="320">
                <template #default="{ row }">
                  <el-input v-model="row.url" placeholder="https://example.com/hosts.txt" />
                </template>
              </el-table-column>
              <el-table-column label="规则" width="100" align="center">
                <template #default="{ row }">{{ row.ruleCount ?? 0 }}</template>
              </el-table-column>
              <el-table-column label="上次更新" width="200">
                <template #default="{ row }">
                  <span :title="row.lastError || ''">{{ lastUpdateText(row) }}</span>
                </template>
              </el-table-column>
            </el-table>

            <el-pagination v-model:current-page="rules[def.key].page" :page-size="10"
                           :total="rules[def.key].rows.length"
                           layout="total, prev, pager, next" small
                           class="rule-pagination" />

            <div class="rule-footer">
              <div class="rule-actions">
                <el-button type="primary" :loading="rules[def.key].saving"
                           @click="saveRuleList(def.key)">保存</el-button>
                <el-button :loading="rules[def.key].updating"
                           @click="updateRuleList(def.key)">更新列表</el-button>
              </div>
              <span class="rule-status">{{ ruleStatus(def.key) }}</span>
            </div>
          </template>

          <template v-else-if="def.kind === 'routing'">
            <div class="rule-head">
              <span class="rule-label">
                命中的域名绕过智能调度、直连指定上游；支持精确域名与通配符，如 www.a.com / *.b.com
              </span>
              <div class="rule-head-actions">
                <el-button type="primary" plain size="small"
                           @click="addRoutingRow()">+ 添加规则</el-button>
              </div>
            </div>

            <el-table :data="pageRows('routing')" size="small" border
                      class="rule-table" empty-text="暂无分流规则">
              <el-table-column label="域名规则" min-width="240">
                <template #default="{ row }">
                  <div class="rule-row-inline">
                    <el-input v-model="row.domain" placeholder="www.a.com 或 *.b.com" />
                    <el-button link type="danger" @click="removeRow('routing', row)">删除</el-button>
                  </div>
                </template>
              </el-table-column>
              <el-table-column label="指定上游" min-width="300">
                <template #default="{ row }">
                  <el-input v-model="row.address"
                            placeholder="8.8.8.8:53 / udp://1.2.3.4:5353 / dot://dns.google" />
                </template>
              </el-table-column>
              <el-table-column label="超时(ms)" width="160">
                <template #default="{ row }">
                  <el-input-number v-model="row.timeout" :min="0" :max="60000"
                                   controls-position="right" class="timeout-input" />
                </template>
              </el-table-column>
            </el-table>

            <el-pagination v-model:current-page="rules.routing.page" :page-size="10"
                           :total="rules.routing.rows.length"
                           layout="total, prev, pager, next" small
                           class="rule-pagination" />

            <div class="rule-footer">
              <div class="rule-actions">
                <el-button type="primary" :loading="rules.routing.saving"
                           @click="saveRuleList('routing')">保存</el-button>
              </div>
              <span class="rule-status">{{ ruleStatus('routing') }}</span>
            </div>
          </template>

          <template v-else-if="def.kind === 'rewrite'">
            <div class="rule-head">
              <span class="rule-label">一对一映射：选择类型后填写源域名与解析结果，禁止通配符源域名</span>
              <div class="rule-head-actions">
                <el-button type="primary" plain size="small"
                           @click="addRewriteRow()">+ 添加规则</el-button>
              </div>
            </div>

            <el-table :data="pageRows('rewrite')" size="small" border
                      class="rule-table" empty-text="暂无重写规则">
              <el-table-column label="类型" width="170">
                <template #default="{ row }">
                  <div class="rule-row-inline">
                    <el-select v-model="row.type" class="rewrite-type-select">
                      <el-option label="A（IPv4）" value="A" />
                      <el-option label="AAAA（IPv6）" value="AAAA" />
                      <el-option label="CNAME" value="CNAME" />
                    </el-select>
                    <el-button link type="danger" @click="removeRow('rewrite', row)">删除</el-button>
                  </div>
                </template>
              </el-table-column>
              <el-table-column label="域名" min-width="240">
                <template #default="{ row }">
                  <el-input v-model="row.domain" placeholder="source.example.com" />
                </template>
              </el-table-column>
              <el-table-column label="解析结果" min-width="280">
                <template #default="{ row }">
                  <el-input v-model="row.result"
                            placeholder="1.2.3.4 / 2001:db8::1 / origin.example.net" />
                </template>
              </el-table-column>
            </el-table>

            <el-pagination v-model:current-page="rules.rewrite.page" :page-size="10"
                           :total="rules.rewrite.rows.length"
                           layout="total, prev, pager, next" small
                           class="rule-pagination" />

            <div class="rule-footer">
              <div class="rule-actions">
                <el-button type="primary" :loading="rules.rewrite.saving"
                           @click="saveRuleList('rewrite')">保存</el-button>
              </div>
              <span class="rule-status">{{ ruleStatus('rewrite') }}</span>
            </div>
          </template>

          <template v-else>
            <el-input v-model="rules[def.key].content" type="textarea" :rows="12"
                      class="rule-textarea" :placeholder="def.placeholder" />
            <div class="rule-footer">
              <div class="rule-actions">
                <el-button type="primary" :loading="rules[def.key].saving"
                           @click="saveRuleList(def.key)">保存</el-button>
              </div>
              <span class="rule-status">{{ ruleStatus(def.key) }}</span>
            </div>
          </template>
        </el-tab-pane>
      </el-tabs>
      <div class="form-tip rules-note">
        保存后立即生效，无需重启。黑/白名单以上游列表为单位管理，每 10 条分页；
        域名分流命中后绕过智能调度直连指定上游（专属超时默认 2000ms，专属上游熔断期间自动降级回默认调度）；
        重写列表按类型、域名、解析结果维护；自定义列表支持黑名单、白名单（@@）与重写混合语法。
      </div>
    </el-form>

    <el-form v-else-if="section === 'protocol'" label-width="150px" class="settings-form" @submit.prevent>
      <el-form-item label="递归解析">
        <el-switch v-model="protocol.recursionEnabled" />
        <span class="time-hint">关闭后仅响应本地 Zone 权威解析，外部域名查询返回 REFUSED（RA=0）</span>
      </el-form-item>
      <el-form-item label="UDP-DNS">
        <el-switch v-model="protocol.udpEnabled" />
        <span class="protocol-port">端口</span>
        <el-input-number v-model="protocol.udpPort" :min="1" :max="65535"
                         controls-position="right" :disabled="!protocol.udpEnabled" class="port-input" />
      </el-form-item>
      <el-form-item label="TCP-DNS">
        <el-switch v-model="protocol.tcpEnabled" />
        <span class="protocol-port">端口</span>
        <el-input-number v-model="protocol.tcpPort" :min="1" :max="65535"
                         controls-position="right" :disabled="!protocol.tcpEnabled" class="port-input" />
      </el-form-item>
      <el-form-item label="YiANLink">
        <el-switch v-model="protocol.yianLinkEnabled" />
        <span class="time-hint">YiAN-Link 私有传输（AES-256-GCM + PSK，无需证书）</span>
      </el-form-item>
      <template v-if="protocol.yianLinkEnabled">
        <el-form-item label="YiANLink 端口">
          <el-input-number v-model="protocol.yianLinkPort" :min="1" :max="65535"
                           controls-position="right" class="port-input" />
        </el-form-item>
        <el-form-item label="预共享密钥">
          <div class="psk-row">
            <el-input v-model="protocol.yianLinkPsk" type="password" show-password
                      placeholder="256 位 Base64（32 字节）" class="system-input" />
            <el-button size="small" @click="generateYianLinkPsk">随机生成</el-button>
          </div>
          <div class="time-hint psk-hint">客户端需配置同一密钥；保存后需重启服务才会建立监听</div>
        </el-form-item>
      </template>
      <el-form-item label="加密DNS">
        <el-switch v-model="protocol.secureEnabled" />
        <span class="time-hint">DoT / DoH / DoQ（需提供证书与私钥）</span>
      </el-form-item>
      <template v-if="protocol.secureEnabled">
        <el-form-item label="服务域名">
          <el-input v-model="protocol.hostname" placeholder="dns.example.com（可选，用于证书匹配）" />
        </el-form-item>
        <el-form-item label="DoT 端口">
          <el-input-number v-model="protocol.dotPort" :min="1" :max="65535" controls-position="right" class="port-input" />
        </el-form-item>
        <el-form-item label="DoH 端口">
          <el-input-number v-model="protocol.dohPort" :min="1" :max="65535" controls-position="right" class="port-input" />
        </el-form-item>
        <el-form-item label="DoQ 端口">
          <el-input-number v-model="protocol.doqPort" :min="1" :max="65535" controls-position="right" class="port-input" />
        </el-form-item>
        <el-form-item label="最低 TLS 版本">
          <el-select v-model="protocol.minTlsVersion" class="time-select">
            <el-option label="TLS 1.3（默认，最高安全）" value="TLSv1.3" />
            <el-option label="TLS 1.2（老客户端过渡）" value="TLSv1.2" />
          </el-select>
          <span class="time-hint">作用于 DoT/DoH（默认 TLS 1.3，1.2 仅老客户端过渡）；DoT 不协商 ALPN；DoQ 固定 TLS 1.3</span>
        </el-form-item>
        <el-form-item label="证书位置">
          <el-input v-model="protocol.certFile" placeholder="TLS/fullchain.pem" />
        </el-form-item>
        <el-form-item label="私钥位置">
          <el-input v-model="protocol.keyFile" placeholder="TLS/privkey.pem" />
        </el-form-item>
      </template>
      <el-form-item>
        <el-button type="primary" :loading="saving.protocol" @click="saveProtocol">保存配置</el-button>
        <el-button @click="loadAll">重置</el-button>
      </el-form-item>
      <div class="form-tip notes">
        协议开关与端口保存后立即重建监听；切换瞬间可能有短暂中断，失败时自动回滚到上一套配置。
        所有设置会写入配置文件，重启后自动沿用。若 UDP 与 TCP 均关闭将无法保存（至少启用一种）。
        YiANLink 监听仅在服务启动时装配，修改开关、端口或密钥后需重启服务生效。

      </div>
    </el-form>

    <!-- ===== AI Engine 分区 ===== -->
    <el-form v-else-if="section === 'ai'" label-width="150px" class="settings-form" @submit.prevent>
      <el-alert v-if="aiEngineLocked" type="warning" :closable="false" show-icon
                class="ai-lock-alert"
                title="当前授权版本不支持 AI Engine"
                description="AI Engine 仅高级版可用；专业版与企业免费版均不可开启，如需使用请升级授权。" />

      <section class="settings-section">
        <div class="section-title">AI Engine</div>
        <el-form-item label="AI Engine 开关">
          <el-switch v-model="ai.engineEnabled" :disabled="aiEngineLocked" />
          <span class="time-hint">
            开启后对 DNS 查询做 DGA 疑似检测（观察模式：仅记录日志、绝不拦截、不修改响应）
          </span>
        </el-form-item>
        <el-form-item label="AI 运行模式">
          <el-select
            v-model="ai.mode"
            :disabled="aiEngineLocked"
            style="width: 260px"
            @change="onAiModeChange"
          >
            <el-option label="观察模式 (仅告警不拦截)" value="OBSERVE" />
            <el-option label="拦截模式 (直接阻断恶意域名)" value="BLOCK" />
          </el-select>
          <span class="time-hint">
            {{ ai.mode === 'BLOCK'
              ? 'AI 判定恶意（概率 > 阈值）的域名将被 NXDOMAIN 阻断；云端 AI 拦截白名单降噪豁免的域名仍正常解析'
              : '仅记录日志与告警，绝不拦截任何 DNS 请求（建议先以本模式观察并做白名单降噪）' }}
          </span>
        </el-form-item>
        <el-form-item label="AI 异常域名上报">
          <el-switch v-model="ai.reportEnabled" :disabled="aiEngineLocked" />
          <span class="time-hint">
            将高置信疑似异常域名上报至云端威胁情报
          </span>
        </el-form-item>
        <!-- 开启后联动：特征库版本下拉（语义化数值倒序，首项标注最新） -->
        <el-form-item v-if="ai.engineEnabled && !aiEngineLocked" label="特征库版本">
          <el-select
            v-model="ai.pinnedVersion"
            :loading="aiVersionBusy"
            :disabled="aiVersionBusy || !ai.available"
            style="width: 360px"
            @change="applyAiModelVersion"
          >
            <el-option
              value="auto"
              :label="'自动 · 跟随云端最新' + (aiLatestVersion ? '（' + aiLatestVersion + '｜最新）' : '')"
            />
            <el-option
              v-for="(item, idx) in sortedAiVersions"
              :key="item.version"
              :value="item.version"
              :label="aiVersionLabel(item, idx)"
            />
          </el-select>
          <span class="time-hint">
            {{ ai.available
              ? '本地当前生效：' + (ai.localModelVersion || '默认模型') + '；切换即刻热替换'
              : '未绑定 API Key 或授权不足，无法拉取云端版本列表' }}
          </span>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="saving.ai" :disabled="aiEngineLocked"
                     @click="saveAiEngine">保存配置</el-button>
          <el-button @click="loadAll">重置</el-button>
        </el-form-item>
      </section>

      <section class="settings-section">
        <div class="section-title">特征库版本信息</div>
        <el-descriptions :column="2" border size="small" class="ai-version-desc">
          <el-descriptions-item label="特征库版本">
            {{ featureDisplay.version }}
            <el-tag
              v-if="featureDisplay.latestTag"
              size="small" type="success" class="latest-tag"
            >最新</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="版本策略">{{ featureDisplay.strategy }}</el-descriptions-item>
          <el-descriptions-item label="白名单条目数">
            {{ featureDisplay.allowlist }}
            <span v-if="featureDisplay.allowlistSync" class="time-hint">
              同步于 {{ featureDisplay.allowlistSync }}
            </span>
          </el-descriptions-item>
          <el-descriptions-item label="更新日期">{{ featureDisplay.updatedAt }}</el-descriptions-item>
          <el-descriptions-item label="模型架构">{{ featureDisplay.model }}</el-descriptions-item>
          <el-descriptions-item label="词表 / 嵌入">{{ featureDisplay.vocab }}</el-descriptions-item>
          <el-descriptions-item label="卷积层">{{ featureDisplay.conv }}</el-descriptions-item>
          <el-descriptions-item label="训练样本">{{ featureDisplay.trainSamples }}</el-descriptions-item>
          <el-descriptions-item label="验证准确率">{{ featureDisplay.accuracy }}</el-descriptions-item>
        </el-descriptions>
        <div class="form-tip notes">{{ featureDisplay.tip }}</div>
      </section>
    </el-form>
  </div>
</template>

<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  clearQueryLog as apiClearQueryLog,
  clearStats as apiClearStats,
  fetchAiEngineStatus,
  fetchAiModelVersions,
  fetchConfig,
  fetchSystemInfo,
  resetUpstreamState as apiResetUpstreamState,
  restartService,
  saveConfig,
  shutdownService,
  triggerAiEngineCheck
} from '../api/settings.js'
import {
  fetchRuleList,
  refreshRuleSources,
  saveRuleContent,
  saveRuleSources
} from '../api/rules.js'
import { fetchLicenseStatus } from '../api/license.js'


const UPSTREAM_PROTOCOLS = ['UDP', 'TCP', 'DOT', 'DOH', 'YIANLINK']

// 地址前缀与协议允许的映射：DoH 用 https/doh，DoT 用 tls/dot，YiAN-Link 用 yianlink，与后端 UpstreamAddressParser 保持一致
const UPSTREAM_SCHEMES = {
  UDP: ['udp'],
  TCP: ['tcp'],
  DOT: ['dot', 'tls'],
  DOH: ['doh', 'https'],
  YIANLINK: ['yianlink']
}

// 只校验「前缀与协议是否匹配」，端口/IPv6/路径解析仍以后端为准，避免两端口径漂移
function upstreamAddressProblem(address, protocol) {
  const raw = String(address || '').trim()
  const sep = raw.indexOf('://')
  if (sep <= 0) return ''
  const scheme = raw.slice(0, sep).toLowerCase()
  const allowed = UPSTREAM_SCHEMES[protocol] || []
  if (!allowed.includes(scheme)) {
    return '地址前缀 ' + scheme + ':// 与协议 ' + protocol
      + ' 不匹配（可用 ' + allowed.join('/') + '，或直接填 host:port）'
  }
  return ''
}
const RULE_LIST_DEFS = [
  { key: 'blocklist', label: '黑名单列表', kind: 'sources' },
  { key: 'allowlist', label: '白名单列表', kind: 'sources' },
  { key: 'routing', label: '域名分流', kind: 'routing' },
  { key: 'rewrite', label: '重写列表', kind: 'rewrite' },
  { key: 'custom', label: '自定义列表', kind: 'custom',
    placeholder: '混合规则：||ads.example.com^\n@@||safe.example.com^\nsource.example.com 1.2.3.4' }
]
const RULE_UPDATE_OPTIONS = [
  { label: '关闭', value: 0 },
  { label: '1 小时', value: 3600 },
  { label: '6 小时', value: 21600 },
  { label: '12 小时', value: 43200 },
  { label: '1 天', value: 86400 },
  { label: '3 天', value: 259200 },
  { label: '7 天', value: 604800 }
]
// storage.*Retention 下拉预设（value 直接落库 RetentionMillis 语法字符串，全局唯一键为前缀+value）
const STORAGE_RETENTION_OPTIONS = [
  { label: '1 小时', value: '1h' },
  { label: '6 小时', value: '6h' },
  { label: '12 小时', value: '12h' },
  { label: '1 天', value: '1d' },
  { label: '7 天', value: '7d' },
  { label: '30 天', value: '30d' },
  { label: '90 天', value: '90d' },
  { label: '180 天', value: '180d' }
]

const STATS_RETENTION_OPTIONS = [
  { label: '1 天（24 小时）', value: 24 },
  { label: '7 天（168 小时）', value: 168 },
  { label: '30 天（720 小时）', value: 720 }
]

// 分区由左侧纵栏二级菜单驱动（v-model:section），面板内部不再提供下拉框
const section = defineModel('section', { default: 'basic' })

const SECTION_TITLES = {
  basic: '基本设置',
  service: 'DNS服务',
  rules: '管控规则',
  ai: 'AI Engine',
  protocol: 'DNS协议'
}
const SECTION_DESCS = {
  basic: '系统运行状态、数据存储位置与服务控制',
  service: '上游 DNS 服务器、查询策略与缓存参数',
  rules: '黑白名单、域名分流与重写规则',
  ai: 'AI 引擎开关、异常域名上报与特征库版本信息',
  protocol: '监听协议、端口与加密传输配置'
}
const sectionTitle = computed(() => SECTION_TITLES[section.value] || '设置')
const sectionDesc = computed(() => SECTION_DESCS[section.value] || '')

const basicTab = ref('system')
const saving = reactive({ system: false, log: false, service: false, protocol: false, ai: false })
const clearing = ref(false)
const restarting = ref(false)
const shuttingDown = ref(false)

const basic = reactive({
  dataDir: 'data',

  statsChoice: 24,
  customStatsHours: 24,
  statisticsRetentionChoice: '30d',
  customStatisticsHours: 24,
  queryLogRetentionChoice: '7d',
  customQueryLogHours: 24,
  auditLogRetentionChoice: '90d',
  customAuditLogHours: 24
})

const sysInfo = reactive({
  uptimeMillis: 0,
  threadCount: 0,
  load1: -1,
  load5: -1,
  load15: -1,
  heapUsedBytes: 0,
  heapMaxBytes: -1,
  stackUsedBytes: 0,
  directUsedBytes: 0,
  directMaxBytes: -1,
  youngGcCount: 0,
  oldGcCount: 0,
  youngGcTimeMs: 0,
  oldGcTimeMs: 0,
  recentGcPauseMs: 0,
  totalGcTimeMs: 0,
  totalGcCount: 0,
  jvmVendor: '',
  gcStrategy: '',
  isGenerational: false,
  osName: '',
  osVersion: '',
  osArch: '',
  javaVersion: '',
  version: '',
  codename: ''
})

const javaVersionLines = computed(() => {
  const text = String(sysInfo.javaVersion || '').trim()
  return text ? text.split('\n') : ['N/A']
})

/** 非分代低延迟 GC（ZGC / Shenandoah / OpenJ9 Balanced / Metronome）→ 绿色「低延迟」小标签；分代 GC 不打标。 */
const isLowLatencyGc = computed(() => {
  if (sysInfo.isGenerational) return false
  return /zgc|shenandoah|balanced|metronome/i.test(String(sysInfo.gcStrategy || ''))
})

function formatVersion() {
  const version = String(sysInfo.version || '').trim()
  if (!version) return '未知'
  const codename = String(sysInfo.codename || '').trim()
  return 'v' + version + (codename ? ' ' + codename : '')
}

let systemInfoTimer = null

const resettingUpstreams = ref(false)

const SYSTEM_INFO_INTERVAL = 3000

function formatOs() {
  const name = String(sysInfo.osName || '').trim()
  const version = String(sysInfo.osVersion || '').trim()
  const arch = String(sysInfo.osArch || '').trim()
  if (!name && !version && !arch) return 'N/A'
  let text = name || '未知系统'
  if (version && !/\d$/.test(name)) {
    text += ' ' + version
  }
  if (arch) {
    text += ' (' + arch + ')'
  }
  return text
}

function formatUptime(ms) {
  const totalSeconds = Math.max(0, Math.floor((Number(ms) || 0) / 1000))
  const days = Math.floor(totalSeconds / 86400)
  const hours = Math.floor((totalSeconds % 86400) / 3600)
  const minutes = Math.floor((totalSeconds % 3600) / 60)
  if (days >= 1) return days + ' 天 ' + hours + ' 小时'
  if (hours >= 1) return hours + ' 小时 ' + minutes + ' 分钟'
  return minutes + ' 分钟'
}

function formatLoad(value) {
  const v = Number(value)
  if (!Number.isFinite(v) || v < 0) return 'N/A'
  return v.toFixed(2)
}

function formatMb(bytes) {
  const v = Number(bytes)
  if (!Number.isFinite(v) || v < 0) return 'N/A'
  return (v / (1024 * 1024)).toFixed(1) + ' MB'
}

function formatWithLimit(usedBytes, maxBytes) {
  const used = formatMb(usedBytes)
  const max = Number(maxBytes)
  return max > 0 ? used + ' / ' + formatMb(max) : used
}

function formatHeap() {
  return formatWithLimit(sysInfo.heapUsedBytes, sysInfo.heapMaxBytes)
}

function formatDirect() {
  return formatWithLimit(sysInfo.directUsedBytes, sysInfo.directMaxBytes)
}

function formatGcTime(ms) {
  const v = Number(ms)
  if (!Number.isFinite(v) || v < 0) return 'N/A'
  return v < 1000 ? v + ' ms' : (v / 1000).toFixed(2) + ' s'
}

function formatPause(ms) {
  const v = Math.max(0, Number(ms) || 0)
  return '最近 3 秒 ' + v + ' ms'
}

async function loadSystemInfo() {
  try {
    const info = await fetchSystemInfo()
    if (info) Object.assign(sysInfo, info)
  } catch (e) {
    console.warn('[DNS控制台] 加载系统状态失败:', e)
  }
}

function startSystemInfoPolling() {
  if (systemInfoTimer) return
  systemInfoTimer = setInterval(() => {
    if (document.hidden) return
    if (section.value === 'basic' && basicTab.value === 'system') {
      loadSystemInfo()
    }
    // AI 分区：轮询引擎状态 + 授权等级（感知授权升级与模型异步热更新，开启后表格自动刷新）
    if (section.value === 'ai') {
      loadAiEngine()
      loadLicenseStatus()
    }
  }, SYSTEM_INFO_INTERVAL)
}

function stopSystemInfoPolling() {
  if (systemInfoTimer) {
    clearInterval(systemInfoTimer)
    systemInfoTimer = null
  }
}

const service = reactive({
  upstreams: [],
  strategy: 'ROUND_ROBIN',
  resetStateOnUpdate: false,
  cache: {
    enabled: true,
    maxEntries: 100000,
    defaultTtlSeconds: 300,
    negativeTtlSeconds: 60,
    minTtlSeconds: 0,
    maxTtlSeconds: 0
  }
})

const protocol = reactive({
  recursionEnabled: true,
  udpEnabled: true,
  udpPort: 53,
  tcpEnabled: true,
  tcpPort: 53,
  yianLinkEnabled: false,
  yianLinkPort: 6833,
  yianLinkPsk: '',
  secureEnabled: false,
  hostname: '',
  minTlsVersion: 'TLSv1.3',

  dotPort: 853,
  dohPort: 443,
  doqPort: 853,
  certFile: 'TLS/fullchain.pem',
  keyFile: 'TLS/privkey.pem'
})

// ===== AI Engine 分区：开关 / 异常上报 / 特征库版本 =====
const ai = reactive({
  engineEnabled: false,
  reportEnabled: false,
  mode: 'OBSERVE',
  available: false,
  pinnedVersion: 'auto',
  localModelVersion: '',
  allowlistCount: 0,
  allowlistLastSyncAt: '',
  // 后端 status 真实指标（仅模型加载成功时有值；未装配/未加载为 null/空串，绝不兜底假数据）
  localAccuracy: null,
  localTrainSamples: null,
  localReleaseDate: ''
})
const aiVersions = ref([])
const aiVersionBusy = ref(false)

/** 解析 vX.Y.Z → 数值三元组；非法返回 null（不参与比较排序沉底）。 */
function parseSemver(v) {
  const m = /^v(\d+)\.(\d+)\.(\d+)$/.exec(String(v || '').trim())
  if (!m) return null
  return { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]) }
}

/**
 * 语义化数值比较（红线：严禁字符串序 —— v1.10.0 必须大于 v1.9.0，
 * 与后端 AiModelStore.compareVersions 同口径）。
 */
function semverCompare(a, b) {
  const pa = parseSemver(a)
  const pb = parseSemver(b)
  if (!pa && !pb) return 0
  if (!pa) return -1
  if (!pb) return 1
  if (pa.major !== pb.major) return pa.major - pb.major
  if (pa.minor !== pb.minor) return pa.minor - pb.minor
  return pa.patch - pb.patch
}

/** 云端版本<b>数值降序</b>列表：idx===0 即“最新”（唯一判定依据）。 */
const sortedAiVersions = computed(() =>
  [...aiVersions.value].sort((a, b) => semverCompare(b.version, a.version))
)

/** 最新版号（列表首位；空表为空串）。 */
const aiLatestVersion = computed(() =>
  sortedAiVersions.value.length > 0 ? sortedAiVersions.value[0].version : ''
)

/** 表格信息口径版本：本地已生效 > pinned 指定目标 > 云端最新首条。 */
const aiInfoVersion = computed(() => {
  if (ai.localModelVersion) return ai.localModelVersion
  const pinned = ai.pinnedVersion
  if (pinned && pinned !== 'auto') return pinned
  return aiLatestVersion.value || ''
})

/** 下拉选项文字：v1.0.2 (2026-12-02 | 准确率: 95.7%) + idx0 追加（最新）。 */
function aiVersionLabel(item, idx) {
  const date = String(item.releaseDate || '').slice(0, 10) || '—'
  const acc = Number(item.accuracy) || 0
  const accText = acc > 0
    ? ` | 准确率: ${(acc > 1 ? acc : acc * 100).toFixed(1)}%`
    : ''
  const base = `${item.version} (${date}${accText})`
  if (idx === 0) return base + '（最新）'
  if (item.latest) return base + '（当前发布）'
  return base + (item.version === ai.localModelVersion ? '（本地生效）' : '')
}

/** 拉取 AI Engine 运行态；可用时顺带取云端版本列表（失败静默空表）。 */
async function loadAiEngine() {
  try {
    const st = await fetchAiEngineStatus()
    if (st) {
      ai.available = st.available === true
      ai.pinnedVersion = st.pinnedVersion || 'auto'
      ai.localModelVersion = st.localModelVersion || ''
      ai.allowlistCount = Number(st.allowlistCount) || 0
      ai.allowlistLastSyncAt = st.allowlistLastSyncAt || ''
      // 真实模型指标：后端仅在加载成功时给数值，未加载为 null/空串（保持 null 语义，不转 0）
      ai.localAccuracy = (st.accuracy === null || st.accuracy === undefined) ? null : Number(st.accuracy)
      ai.localTrainSamples = (st.trainSamples === null || st.trainSamples === undefined) ? null : Number(st.trainSamples)
      ai.localReleaseDate = st.releaseDate || ''
    }
    if (ai.available) {
      const data = await fetchAiModelVersions()
      aiVersions.value = (data && data.versions) || []
    } else {
      aiVersions.value = []
    }
  } catch (e) {
    console.warn('[DNS控制台] AI Engine 状态加载失败（版本选择隐藏）:', e)
    ai.available = false
    aiVersions.value = []
  }
}

/**
 * 应用所选特征库版本：写配置 filter.aiModelVersion（持久化热更新，后端
 * applyAiDga 同步 pinned 并异步对齐）→ 触发立即检查 → 刷新快照。
 * @param {string} version 'auto' 或语义化版本号
 */
async function applyAiModelVersion(version) {
  if (aiVersionBusy.value) return
  aiVersionBusy.value = true
  const previous = ai.pinnedVersion
  try {
    await saveConfig({ filter: { aiModelVersion: version } })
    try {
      await triggerAiEngineCheck()
    } catch (ignore) {
      /* 对齐触发失败不阻断：24h 周期兜底 */
    }
    ElMessage.success(version === 'auto'
      ? '已恢复自动模式：跟随云端最新版本'
      : `已指定特征库版本 ${version}，正在热替换…`)
    await loadAiEngine()
  } catch (e) {
    console.error('[DNS控制台] 应用特征库版本失败:', e)
    ElMessage.error('应用失败：' + e.message)
    await loadAiEngine()
  } finally {
    aiVersionBusy.value = false
    void previous
  }
}

// 已加载 DGA 1D-CNN 模型的结构事实（仅 featureInfoActive 时展示；指标一律走真实数据源）
const AI_FEATURE_LIBRARY = {
  model: 'DGA-CNN（1D-CNN）',
  vocab: '128 × 16',
  conv: '32 通道 × 核 3'
}

const licenseStatus = reactive({
  bound: false,
  valid: false,
  tier: '',
  tierName: '社区版',
  loaded: false
})

/** AI Engine 仅高级版（PREMIUM）可用：未绑定、未加载、专业版/企业免费版等其余等级一律锁定。 */
const aiEngineLocked = computed(() => {
  if (!licenseStatus.loaded) return true
  if (!licenseStatus.bound) return true
  const tier = String(licenseStatus.tier || '').toUpperCase()
  return tier !== 'PREMIUM'
})

/** 读取授权状态（决定 AI Engine 是否锁定）。 */
async function loadLicenseStatus() {
  try {
    const status = await fetchLicenseStatus()
    if (status) {
      licenseStatus.bound = status.bound === true
      licenseStatus.valid = status.valid === true
      licenseStatus.tier = String(status.tier || '')
      licenseStatus.tierName = status.tierName || '社区版'
    }
  } catch (e) {
    console.warn('[DNS控制台] 授权状态加载失败，AI Engine 按社区版处理:', e)
  } finally {
    licenseStatus.loaded = true
    if (aiEngineLocked.value) {
      ai.engineEnabled = false
      ai.reportEnabled = false
    }
  }
}

/**
 * 运行模式切换防呆红线：选择「拦截模式」必须弹高危二次确认；
 * 用户取消（或关闭弹窗）立即弹回「观察模式」，不落任何后端写请求。
 */
function onAiModeChange(value) {
  if (value !== 'BLOCK') {
    return
  }
  ElMessageBox.confirm(
    '⚠️ 拦截模式将直接阻断被 AI 判定为恶意的域名解析。'
      + '在开启前，请确保您已充分使用观察模式并对误报进行了白名单降噪。是否确认开启？',
    '高危操作确认',
    { type: 'warning', confirmButtonText: '确认开启拦截', cancelButtonText: '保持观察模式' }
  ).catch(() => {
    ai.mode = 'OBSERVE'
  })
}

/** 保存 AI Engine 开关（深合并写入 filter.aiDgaEnabled / filter.aiReportEnabled / filter.aiDgaMode 与版本偏好，后端热更新立即生效）。 */
async function saveAiEngine() {
  if (aiEngineLocked.value) {
    ElMessage.warning('AI Engine 仅高级版可用，当前授权版本无法开启')
    return
  }
  saving.ai = true
  try {
    // 版本偏好、上报开关与运行模式随开关一并落盘（后端 applyAiDga 热同步，
    // BLOCK↔OBSERVE 切换免重启即刻生效）
    await saveConfig({
      filter: {
        aiDgaEnabled: ai.engineEnabled,
        aiModelVersion: ai.pinnedVersion || 'auto',
        aiReportEnabled: ai.reportEnabled,
        aiDgaMode: ai.mode
      }
    })
    try {
      await triggerAiEngineCheck()
    } catch (ignore) {
      /* 对齐触发失败不阻断（24h 周期兜底） */
    }
    if (!ai.engineEnabled && ai.allowlistCount >= 0) {
      // 开关关闭不影响白名单/版本展示刷新
    }
    await loadAiEngine()
    ElMessage.success('AI Engine 配置已保存并立即生效')
  } catch (e) {
    console.error('[DNS控制台] AI Engine 保存失败:', e)
    ElMessage.error('保存失败：' + e.message)
  } finally {
    saving.ai = false
  }
}

/** 信息展示版本对应的云端条目（发布日期/训练样本/准确率；未命中 null 回退静态口径）。 */
const aiLocalVersionMeta = computed(() => {
  if (!aiInfoVersion.value) return null
  const cur = sortedAiVersions.value.find((i) => i.version === aiInfoVersion.value)
  return cur || null
})

/**
 * 特征库信息是否生效：AI 开启 + 后端可用 + 有真实版本口径
 * （本地已加载 / pinned 指定 / 云端列表有版本，三者任一）。
 * 不满足任一条件 → 表格全部展示 '-'，杜绝「未生效却展示高精数据」假象。
 */
const featureInfoActive = computed(() =>
  ai.engineEnabled === true && ai.available === true && Boolean(aiInfoVersion.value)
)

/**
 * 特征库版本信息统一展示（模板唯一数据源）。
 * 未生效：九项全 '-' + 未生效提示语；生效：真实数据（云端命中 > status 本地指标 > '-'），
 * 模型架构/词表/卷积层为已加载模型的结构事实，仅生效时展示。
 */
const featureDisplay = computed(() => {
  if (!featureInfoActive.value) {
    return {
      version: '-',
      strategy: '-',
      allowlist: '-',
      allowlistSync: '',
      updatedAt: '-',
      model: '-',
      vocab: '-',
      conv: '-',
      trainSamples: '-',
      accuracy: '-',
      latestTag: false,
      tip: '开启 AI Engine 并绑定有效授权后，将展示云端下发的特征库信息。'
    }
  }
  const meta = aiLocalVersionMeta.value
  const cloudSamples = Number(meta && meta.trainSamples) || 0
  const cloudAcc = Number(meta && meta.accuracy) || 0
  const samples = cloudSamples > 0 ? cloudSamples : (Number(ai.localTrainSamples) || 0)
  const acc = cloudAcc > 0 ? cloudAcc : (Number(ai.localAccuracy) || 0)
  const date = meta && meta.releaseDate
    ? String(meta.releaseDate).slice(0, 10)
    : (ai.localReleaseDate ? String(ai.localReleaseDate).slice(0, 10) : '-')
  return {
    version: aiInfoVersion.value,
    strategy: ai.pinnedVersion === 'auto' || !ai.pinnedVersion
      ? '自动（跟随云端最新）' : '指定：' + ai.pinnedVersion,
    allowlist: String(ai.allowlistCount || 0),
    allowlistSync: ai.allowlistLastSyncAt ? String(ai.allowlistLastSyncAt).slice(0, 10) : '',
    updatedAt: date,
    model: AI_FEATURE_LIBRARY.model,
    vocab: AI_FEATURE_LIBRARY.vocab,
    conv: AI_FEATURE_LIBRARY.conv,
    trainSamples: samples > 0 ? samples.toLocaleString('en-US') : '-',
    accuracy: acc > 0 ? `${(acc > 1 ? acc : acc * 100).toFixed(2)}%` : '-',
    latestTag: Boolean(ai.localModelVersion && ai.localModelVersion === aiLatestVersion.value),
    tip: '特征库默认随发布版本内置；绑定 API Key 并开启 AI Engine 后可选择应用云端版本，'
      + '白名单条目数来自云端「AI 拦截白名单」热更同步。'
  }
})

const ruleTemplate = () => ({
  content: '',
  rows: [],
  interval: 0,
  count: 0,
  page: 1,
  loaded: false,
  saving: false,
  updating: false
})

const rules = reactive({
  active: 'blocklist',
  blocklist: ruleTemplate(),
  allowlist: ruleTemplate(),
  routing: ruleTemplate(),
  rewrite: ruleTemplate(),
  custom: ruleTemplate()
})

/**
 * 取某项 storage 保留时长（RetentionMillis 语法字符串，如 '7d'、'36h'）。
 * @param {'statistics'|'queryLog'|'auditLog'} kind 配置类别
 */
function storageRetentionOf(kind) {
  const map = {
    statistics: ['statisticsRetentionChoice', 'customStatisticsHours'],
    queryLog: ['queryLogRetentionChoice', 'customQueryLogHours'],
    auditLog: ['auditLogRetentionChoice', 'customAuditLogHours']
  }
  const [choiceKey, hoursKey] = map[kind]
  const choice = basic[choiceKey]
  if (choice !== 'custom') return choice
  return `${Math.max(1, Math.round(basic[hoursKey] || 1))}h`
}

/** 把配置值（'7d'/'36h' 等）同步进下拉与自定义小时数状态。 */
function applyStorageRetention(raw, choiceKey, hoursKey) {
  const value = String(raw || '')
  if (STORAGE_RETENTION_OPTIONS.some(o => o.value === value)) {
    basic[choiceKey] = value
  } else {
    basic[choiceKey] = 'custom'
    const hours = /^(\d+)h$/.exec(value)
    const days = /^(\d+)d$/.exec(value)
    if (hours) basic[hoursKey] = Number(hours[1])
    else if (days) basic[hoursKey] = Number(days[1]) * 24
  }
}

/** 保留时长中文提示。 */
function storageRetentionLabel(value) {
  const days = /^(\d+)d$/.exec(value)
  const hours = /^(\d+)h$/.exec(value)
  if (days) return `${days[1]} 天（${Number(days[1]) * 24} 小时）`
  if (hours) return `${hours[1]} 小时`
  return value
}


function statsHoursOf(form) {
  return form.statsChoice === 'custom'
    ? Math.max(1, Math.round(form.customStatsHours || 1))
    : form.statsChoice
}

function formatRetention(hours) {
  const h = Math.max(1, Number(hours) || 1)
  if (h < 24) return '1 天'
  if (h >= 720) {
    return h % 24 === 0 ? (h / 24) + ' 天' : (h / 24).toFixed(1) + ' 天'
  }
  const days = Math.floor(h / 24)
  const rest = h % 24
  return rest === 0 ? days + ' 天' : days + ' 天 ' + rest + ' 小时'
}

function addUpstream() {
  service.upstreams.push({ address: '', protocol: 'UDP', psk: '' })
}

function removeUpstream(index) {
  service.upstreams.splice(index, 1)
}

async function loadAll() {
  try {
    const cfg = await fetchConfig()
    basic.dataDir = cfg.storage?.dataDir ?? 'data'

    applyStorageRetention(cfg.storage?.statisticsRetention ?? '30d',
      'statisticsRetentionChoice', 'customStatisticsHours')
    applyStorageRetention(cfg.storage?.queryLogRetention ?? '7d',
      'queryLogRetentionChoice', 'customQueryLogHours')
    applyStorageRetention(cfg.storage?.auditLogRetention ?? '90d',
      'auditLogRetentionChoice', 'customAuditLogHours')

    const statsHours = Number(cfg.logging?.statsRetentionHours ?? 24)
    const statsPreset = STATS_RETENTION_OPTIONS.find(o => o.value === statsHours)
    if (statsPreset) {
      basic.statsChoice = statsPreset.value
    } else {
      basic.statsChoice = 'custom'
      basic.customStatsHours = statsHours
    }

    service.upstreams = (cfg.upstreams || []).map(u => ({
      address: u.address ?? '',
      protocol: String(u.protocol ?? 'UDP').toUpperCase(),
      psk: u.psk ?? ''
    }))
    const strategy = String(cfg.upstream?.strategy ?? 'ROUND_ROBIN').toUpperCase()
    service.strategy = ['PARALLEL', 'TREND_PREDICTION'].includes(strategy)
      ? strategy
      : 'ROUND_ROBIN'
    service.resetStateOnUpdate = cfg.upstream?.resetStateOnUpdate === true
    const cache = cfg.cache || {}
    service.cache.enabled = cache.enabled !== false
    service.cache.maxEntries = Number(cache.maxEntries ?? 100000)
    service.cache.defaultTtlSeconds = Number(cache.defaultTtlSeconds ?? 300)
    service.cache.negativeTtlSeconds = Number(cache.negativeTtlSeconds ?? 60)
    service.cache.minTtlSeconds = Number(cache.minTtlSeconds ?? 0)
    service.cache.maxTtlSeconds = Number(cache.maxTtlSeconds ?? 0)

    const server = cfg.server || {}
    protocol.recursionEnabled = server.recursionEnabled !== false
    protocol.udpEnabled = server.udpEnabled !== false
    protocol.udpPort = Number(server.udpPort ?? 53)
    const tcpPort = Number(server.tcpPort ?? 0)
    protocol.tcpEnabled = tcpPort > 0
    protocol.tcpPort = tcpPort > 0 ? tcpPort : 53
    const yianLink = cfg.yianlink || {}
    protocol.yianLinkEnabled = yianLink.enabled === true
    protocol.yianLinkPort = Number(yianLink.port ?? 6833)
    protocol.yianLinkPsk = yianLink.psk || ''
    protocol.secureEnabled = Boolean(server.dot?.enabled || server.doh?.enabled || server.doq?.enabled)
    protocol.hostname = server.hostname || ''
    protocol.minTlsVersion = server.tls?.minVersion || 'TLSv1.3'

    protocol.dotPort = Number(server.dot?.port ?? 853)
    protocol.dohPort = Number(server.doh?.port ?? 443)
    protocol.doqPort = Number(server.doq?.port ?? 853)
    protocol.certFile = server.tls?.certFile || 'TLS/fullchain.pem'
    protocol.keyFile = server.tls?.keyFile || 'TLS/privkey.pem'

    // AI Engine：filter.aiDgaEnabled / filter.aiReportEnabled 以落盘配置为唯一事实
    // 来源（仅高级版可用，其余等级锁定为关；上报开关不再走 localStorage 本地记忆）
    const filter = cfg.filter || {}
    ai.engineEnabled = filter.aiDgaEnabled === true && !aiEngineLocked.value
    ai.reportEnabled = filter.aiReportEnabled === true && !aiEngineLocked.value
    // 运行模式回显：以落盘配置为唯一事实来源（非法/缺失一律回退观察模式，与后端净化同口径）
    ai.mode = String(filter.aiDgaMode || 'OBSERVE').toUpperCase() === 'BLOCK'
            && !aiEngineLocked.value ? 'BLOCK' : 'OBSERVE'
    if (aiEngineLocked.value) {
      ai.reportEnabled = false
    }
    // 运行态快照 + 云端版本列表 + 白名单条目数（AI 关闭也拉：条目数持续展示）
    loadAiEngine()
  } catch (e) {
    console.warn('[DNS控制台] 加载配置失败:', e)
    ElMessage.error('配置加载失败：' + e.message)
  }
}

async function saveSystem() {
  saving.system = true
  try {
    await saveConfig({
      storage: {
        dataDir: basic.dataDir.trim() || 'data',
        statisticsRetention: storageRetentionOf('statistics'),
        queryLogRetention: storageRetentionOf('queryLog'),
        auditLogRetention: storageRetentionOf('auditLog')
      }
    })
    ElMessage.success('系统设置已保存到配置文件')
  } catch (e) {
    console.error('[DNS控制台] 保存系统设置失败:', e)
    ElMessage.error('保存失败：' + e.message)
  } finally {
    saving.system = false
  }
}

async function saveLog() {
  const statsHours = statsHoursOf(basic)
  saving.log = true
  try {
    await saveConfig({
      logging: {
        statsRetentionHours: statsHours
      }
    })
    ElMessage.success('日志设置已保存到配置文件' + (statsHours < 24 ? '（不足 1 天按 1 天执行）' : ''))
  } catch (e) {
    console.error('[DNS控制台] 保存日志设置失败:', e)
    ElMessage.error('保存失败：' + e.message)
  } finally {
    saving.log = false
  }
}

async function confirmRestart() {
  try {
    await ElMessageBox.confirm(
      '重启会短暂中断 DNS 查询与 Web 管理，服务恢复后当前登录会话失效，需要重新登录。确定重启？',
      '重启服务',
      { type: 'warning', confirmButtonText: '确定重启', cancelButtonText: '取消' }
    )
  } catch {
    return
  }
  restarting.value = true
  try {
    const result = await restartService()
    ElMessage.success(result?.message || '重启指令已发送')
    waitForRestart()
  } catch (e) {
    console.error('[DNS控制台] 重启服务失败:', e)
    ElMessage.error('重启失败：' + e.message)
    restarting.value = false
  }
}

async function waitForRestart() {
  for (let i = 0; i < 30; i++) {
    await new Promise(resolve => setTimeout(resolve, 700))
    try {
      const res = await fetch('/index.html', { cache: 'no-store' })
      if (res.ok) {
        window.location.reload()
        return
      }
    } catch {
      // 服务尚未恢复，继续等待
    }
  }
  restarting.value = false
  ElMessage.error('服务恢复超时，请手动刷新页面')
}

async function confirmShutdown() {
  try {
    await ElMessageBox.confirm(
      '关闭服务将停止 DNS 解析与 Web 管理并退出进程，需要手动重新启动。确定关闭？',
      '关闭服务',
      { type: 'error', confirmButtonText: '确定关闭', cancelButtonText: '取消' }
    )
  } catch {
    return
  }
  shuttingDown.value = true
  try {
    const result = await shutdownService()
    ElMessage.success(result?.message || '关闭指令已发送')
    shuttingDown.value = false
  } catch (e) {
    console.error('[DNS控制台] 关闭服务失败:', e)
    ElMessage.error('关闭失败：' + e.message)
    shuttingDown.value = false
  }
}

async function resetUpstreams() {
  try {
    await ElMessageBox.confirm(
      '将清空全部上游的熔断状态与趋势预测 RTT 积分，上游配置本身不变。是否继续？',
      '重置上游状态',
      { type: 'warning', confirmButtonText: '重置', cancelButtonText: '取消' }
    )
  } catch (e) {
    return
  }
  resettingUpstreams.value = true
  try {
    const res = await apiResetUpstreamState()
    ElMessage.success(res?.message || '上游状态已重置')
  } catch (e) {
    console.error('[DNS控制台] 重置上游状态失败:', e)
    ElMessage.error('重置失败：' + e.message)
  } finally {
    resettingUpstreams.value = false
  }
}

async function saveService() {
  const upstreams = service.upstreams
    .filter(u => (u.address || '').trim().length > 0)
    .map(u => ({
      address: u.address.trim(),
      protocol: String(u.protocol || 'UDP').toUpperCase(),
      psk: String(u.psk || '').trim()
    }))
  if (upstreams.length === 0) {
    ElMessage.warning('至少需要添加一个上游 DNS 服务器')
    return
  }
  for (const upstream of upstreams) {
    const problem = upstreamAddressProblem(upstream.address, upstream.protocol)
    if (problem) {
      ElMessage.warning(problem)
      return
    }
    if (upstream.protocol === 'YIANLINK' && !isValidYianLinkPsk(upstream.psk)) {
      ElMessage.warning('YIANLINK 上游必须配置 psk（256 位 Base64 预共享密钥）')
      return
    }
  }
  saving.service = true
  try {
    await saveConfig({
      upstreams,
      upstream: {
        strategy: service.strategy,
        resetStateOnUpdate: service.resetStateOnUpdate
      },
      cache: {
        enabled: service.cache.enabled,
        maxEntries: Number(service.cache.maxEntries) || 100000,
        defaultTtlSeconds: Number(service.cache.defaultTtlSeconds) || 300,
        negativeTtlSeconds: Number(service.cache.negativeTtlSeconds) || 0,
        minTtlSeconds: Number(service.cache.minTtlSeconds) || 0,
        maxTtlSeconds: Number(service.cache.maxTtlSeconds) || 0
      }
    })
    ElMessage.success('DNS 服务配置已保存到配置文件并立即生效')
  } catch (e) {
    console.error('[DNS控制台] 保存 DNS 服务失败:', e)
    ElMessage.error('保存失败：' + e.message)
  } finally {
    saving.service = false
  }
}

async function saveProtocol() {
  if (protocol.yianLinkEnabled && !isValidYianLinkPsk(protocol.yianLinkPsk)) {
    ElMessage.error('YiANLink 预共享密钥必须是 256 位（Base64 编码的 32 字节）')
    return
  }
  const patch = {
    server: {
      recursionEnabled: protocol.recursionEnabled,
      udpEnabled: protocol.udpEnabled,
      udpPort: Number(protocol.udpPort) || 53,
      tcpPort: protocol.tcpEnabled ? (Number(protocol.tcpPort) || 53) : 0,
      hostname: (protocol.hostname || '').trim(),
      tls: {
        certFile: (protocol.certFile || '').trim(),
        keyFile: (protocol.keyFile || '').trim(),
        minVersion: protocol.minTlsVersion || 'TLSv1.3'
      },
      dot: { enabled: protocol.secureEnabled, port: Number(protocol.dotPort) || 853 },
      doh: { enabled: protocol.secureEnabled, port: Number(protocol.dohPort) || 443 },
      doq: { enabled: protocol.secureEnabled, port: Number(protocol.doqPort) || 853 }
    },
    yianlink: {
      enabled: protocol.yianLinkEnabled,
      port: Number(protocol.yianLinkPort) || 6833,
      psk: (protocol.yianLinkPsk || '').trim()
    }
  }
  saving.protocol = true
  try {
    await saveConfig(patch)
    const message = 'DNS 协议配置已保存到配置文件并立即生效'
    ElMessage.success(protocol.yianLinkEnabled
      ? message + '；YiANLink 监听需重启服务后生效'
      : message)
  } catch (e) {
    console.error('[DNS控制台] 保存 DNS 协议失败:', e)
    ElMessage.error('保存失败：' + e.message)
  } finally {
    saving.protocol = false
  }
}

function isValidYianLinkPsk(value) {
  try {
    return atob(String(value || '').trim()).length === 32
  } catch {
    return false
  }
}

function generateYianLinkPsk() {
  protocol.yianLinkPsk = randomYianLinkPsk()
  ElMessage.success('已生成 256 位 PSK，请同步配置到客户端')
}

// 随机 256 位 Base64 PSK（仅服务端监听段「随机生成」使用；YIANLINK 上游条目只提供输入框，无生成入口）
function randomYianLinkPsk() {
  const bytes = new Uint8Array(32)
  crypto.getRandomValues(bytes)
  let binary = ''
  for (const byte of bytes) {
    binary += String.fromCharCode(byte)
  }
  return btoa(binary)
}

async function confirmClear(kind) {
  const isLog = kind === 'log'
  try {
    await ElMessageBox.confirm(
      isLog
        ? '将清空内存中的查询记录，并删除 SQLite 中的解析日志（query_logs）、操作日志（audit_logs）与综合日志四表（错误 error_logs / 运行 runtime_logs / 慢日志 slow_logs / AI 疑似威胁 ai_dga_logs），且不可恢复。确定继续？'
        : '将清零统计小时桶、累计计数与排行，重置仪表盘指标计数器，并清空 SQLite 统计数据（statistics）。确定继续？',
      '确认清除',
      { type: 'warning', confirmButtonText: '确定清除', cancelButtonText: '取消' }
    )
  } catch {
    return
  }
  clearing.value = true
  try {
    if (isLog) {
      await apiClearQueryLog()
    } else {
      await apiClearStats()
    }
    ElMessage.success(isLog ? '已清除保存数据' : '已清除统计数据')
  } catch (e) {
    console.error('[DNS控制台] 清除失败:', e)
    ElMessage.error('清除失败：' + e.message)
  } finally {
    clearing.value = false
  }
}

const RULE_PAGE_SIZE = 10

function ruleKind(group) {
  return RULE_LIST_DEFS.find(def => def.key === group)?.kind || 'custom'
}

function ruleCountKey(group) {
  if (group === 'blocklist') return 'blockRuleCount'
  if (group === 'allowlist') return 'allowRuleCount'
  if (group === 'rewrite') return 'rewriteRuleCount'
  return 'customRuleCount'
}

function sourceRows(sources) {
  return (sources || []).map(source => ({
    name: source.name || '',
    url: source.url || '',
    ruleCount: Number(source.ruleCount || 0),
    status: source.status || '',
    lastError: source.lastError || '',
    lastSuccessEpochMs: Number(source.lastSuccessEpochMs || 0)
  }))
}

function ipv4Like(value) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(String(value || '').trim())
}

function rewriteTypeOf(result) {
  const value = String(result || '').trim()
  if (ipv4Like(value)) return 'A'
  if (value.includes(':')) return 'AAAA'
  return 'CNAME'
}

// 单行重写文本 -> 行对象数组。一行只允许「域名 目标」两个 token，
// 若出现多 token 说明是历史脏数据（多行曾被拼成一行），按两列一组还原，避免继续坍缩。
function splitRewriteLine(line) {
  const parts = line.split(/\s+/).filter(Boolean)
  if (parts.length < 2) return []
  if (parts.length === 2) {
    return [{ type: rewriteTypeOf(parts[1]), domain: parts[0], result: parts[1] }]
  }
  const rows = []
  for (let i = 0; i + 1 < parts.length; i += 2) {
    rows.push({ type: rewriteTypeOf(parts[i + 1]), domain: parts[i], result: parts[i + 1] })
  }
  return rows
}

function rewriteRowsFromContent(content) {
  return String(content || '')
    // 注意：必须用显式换行字符类。JS 正则没有 \R（那会被解析成字面字母 R），
    // 用 /\R/ 会把整段文本当成一行，进而导致多行规则被空格拼接到一起。
    .split(/\r\n|\r|\n/)
    .map(line => line.trim())
    .filter(line => line.length > 0 && !line.startsWith('#') && !line.startsWith('!'))
    .flatMap(line => splitRewriteLine(line))
}

function rewriteContentFromRows(rows) {
  return rows
    .map(row => `${String(row.domain || '').trim()} ${String(row.result || '').trim()}`)
    .map(line => line.trim())
    .filter(line => line.length > 0)
    .join('\n')
}

function applyRuleData(group, data) {
  const list = rules[group]
  if (!list || !data) return
  list.content = data.content || ''
  list.count = Number(data[ruleCountKey(group)] ?? 0)
  if (ruleKind(group) === 'sources') {
    list.rows = sourceRows(data.sources)
    const enabled = (data.sources || []).find(source => source.enabled)
    list.interval = enabled ? Number(enabled.intervalSeconds || 0) : 0
  } else if (ruleKind(group) === 'rewrite') {
    list.rows = rewriteRowsFromContent(data.content)
  } else {
    list.rows = []
  }
  list.loaded = true
  clampRulePage(group)
}

async function loadRuleList(group, force = false) {
  const list = rules[group]
  if (!list) return
  if (list.loaded && !force) return
  if (group === 'routing') {
    // 域名分流规则保存在主配置 domainRouting 段，从配置接口加载
    try {
      const cfg = await fetchConfig()
      list.rows = (cfg.domainRouting || []).map(rule => ({
        domain: String(rule.domainPattern || ''),
        address: String(rule.upstreamAddress || ''),
        timeout: Number(rule.timeoutMs || 0)
      }))
      list.loaded = true
      clampRulePage(group)
    } catch (e) {
      console.error('[DNS控制台] 加载域名分流规则失败:', e)
      ElMessage.error('域名分流规则加载失败：' + e.message)
    }
    return
  }
  try {
    const data = await fetchRuleList(group)
    applyRuleData(group, data)
  } catch (e) {
    console.error('[DNS控制台] 加载规则列表失败:', group, e)
    ElMessage.error('规则列表加载失败：' + e.message)
  }
}

function onRuleTabChange(name) {
  loadRuleList(name)
}

function clampRulePage(group) {
  const list = rules[group]
  if (!list) return
  const maxPage = Math.max(1, Math.ceil(list.rows.length / RULE_PAGE_SIZE))
  list.page = Math.min(Math.max(1, Number(list.page) || 1), maxPage)
}

// 分页视图缓存：输入框编辑只会改元素属性，不会改变 rows 引用/长度/页码，
// 命中缓存即可让 el-table 的 data 引用保持稳定，避免整表重建导致输入框失焦。
const pageViewCache = new WeakMap()

function pageRows(group) {
  const list = rules[group]
  if (!list) return []
  clampRulePage(group)
  const start = (list.page - 1) * RULE_PAGE_SIZE
  const cached = pageViewCache.get(list)
  if (cached
    && cached.rows === list.rows
    && cached.length === list.rows.length
    && cached.start === start) {
    return cached.view
  }
  const view = list.rows.slice(start, start + RULE_PAGE_SIZE)
  pageViewCache.set(list, { rows: list.rows, length: list.rows.length, start, view })
  return view
}

function addSourceRow(group) {
  const list = rules[group]
  if (!list) return
  list.rows.push({ name: '', url: '', ruleCount: 0, status: 'pending', lastError: '', lastSuccessEpochMs: 0 })
  list.page = Math.max(1, Math.ceil(list.rows.length / RULE_PAGE_SIZE))
}

function addRewriteRow() {
  rules.rewrite.rows.push({ type: 'A', domain: '', result: '' })
  rules.rewrite.page = Math.max(1, Math.ceil(rules.rewrite.rows.length / RULE_PAGE_SIZE))
}

function addRoutingRow() {
  rules.routing.rows.push({ domain: '', address: '', timeout: 0 })
  rules.routing.page = Math.max(1, Math.ceil(rules.routing.rows.length / RULE_PAGE_SIZE))
}

function removeRow(group, row) {
  const list = rules[group]
  if (!list) return
  const index = list.rows.indexOf(row)
  if (index >= 0) list.rows.splice(index, 1)
  clampRulePage(group)
}

function lastUpdateText(row) {
  if (row.status === 'downloading') return '更新中…'
  if (row.status === 'error') return '更新失败'
  const at = Number(row.lastSuccessEpochMs || 0)
  if (at > 0) return new Date(at).toLocaleString()
  if (row.status === 'paused') return '自动更新已关闭'
  return '尚未更新'
}

function ruleStatus(group) {
  const list = rules[group]
  if (!list) return ''
  if (!list.loaded) return '未加载'
  const kind = ruleKind(group)
  if (kind === 'sources') {
    if (list.rows.length === 0) return '暂无上游列表'
    const remoteCount = list.rows.reduce((sum, row) => sum + Number(row.ruleCount || 0), 0)
    const downloading = list.rows.some(row => row.status === 'downloading')
    const failed = list.rows.find(row => row.status === 'error')
    const lastSuccess = list.rows.reduce((max, row) =>
      Math.max(max, Number(row.lastSuccessEpochMs || 0)), 0)
    const state = downloading
      ? '正在更新…'
      : failed
        ? '部分列表更新失败'
        : lastSuccess > 0
          ? '最近更新 ' + new Date(lastSuccess).toLocaleString()
          : '等待首次更新'
    return list.rows.length + ' 个列表 · 上游 ' + remoteCount + ' 条 · ' + state
  }
  if (kind === 'rewrite') {
    return list.rows.length + ' 条重写规则'
  }
  if (kind === 'routing') {
    return list.rows.length + ' 条分流规则'
  }
  return '本地 ' + list.count + ' 条'
}

function validateRewriteRows(rows) {
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i]
    const domain = String(row.domain || '').trim()
    const result = String(row.result || '').trim()
    if (!domain || !result) {
      ElMessage.error('第 ' + (i + 1) + ' 行：域名和解析结果不能为空')
      return false
    }
    if (/\s/.test(domain)) {
      ElMessage.error('第 ' + (i + 1) + ' 行：域名不能包含空白字符（一行只能有一条规则）')
      return false
    }
    if (/\s/.test(result)) {
      ElMessage.error('第 ' + (i + 1) + ' 行：解析结果不能包含空白字符（一行只能有一条规则）')
      return false
    }
    if (domain.includes('*')) {
      ElMessage.error('第 ' + (i + 1) + ' 行：重写源域名不能使用通配符')
      return false
    }
    if (row.type === 'A' && !ipv4Like(result)) {
      ElMessage.error('第 ' + (i + 1) + ' 行：A 记录目标必须是 IPv4 地址')
      return false
    }
    if (row.type === 'AAAA' && !result.includes(':')) {
      ElMessage.error('第 ' + (i + 1) + ' 行：AAAA 记录目标必须是 IPv6 地址')
      return false
    }
    if (row.type === 'CNAME') {
      if (result.includes('*') || result.split('.').filter(Boolean).length < 3) {
        ElMessage.error('第 ' + (i + 1) + ' 行：CNAME 目标必须是有效子域名')
        return false
      }
    }
  }
  return true
}

const DOMAIN_PATTERN_RE = /^(\*\.)?([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]*[a-z0-9])?$/

function validateRoutingRows(rows) {
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i]
    const domain = String(row.domain || '').trim().toLowerCase().replace(/\.$/, '')
    const address = String(row.address || '').trim()
    if (!domain || !address) {
      ElMessage.error('第 ' + (i + 1) + ' 行：域名规则和指定上游不能为空')
      return false
    }
    if (!DOMAIN_PATTERN_RE.test(domain)) {
      ElMessage.error('第 ' + (i + 1) + ' 行：域名规则必须是合法域名（支持 *.example.com 通配符）')
      return false
    }
    if (/\s/.test(address)) {
      ElMessage.error('第 ' + (i + 1) + ' 行：指定上游不能包含空格')
      return false
    }
    const timeout = Number(row.timeout || 0)
    if (!Number.isFinite(timeout) || timeout < 0) {
      ElMessage.error('第 ' + (i + 1) + ' 行：超时必须为非负整数（0 表示使用默认 2000ms）')
      return false
    }
  }
  const seen = new Set()
  for (const row of rows) {
    const key = String(row.domain || '').trim().toLowerCase().replace(/\.$/, '')
    if (seen.has(key)) {
      ElMessage.error('域名规则重复定义：' + key)
      return false
    }
    seen.add(key)
  }
  return true
}

async function saveRuleList(group) {
  const list = rules[group]
  if (!list) return
  const kind = ruleKind(group)
  list.saving = true
  try {
    if (kind === 'sources') {
      const sources = list.rows
        .map(row => ({ name: String(row.name || '').trim(), url: String(row.url || '').trim() }))
        .filter(row => row.url.length > 0)
      const interval = Number(list.interval || 0)
      await saveRuleSources(group, sources, interval || 3600, interval > 0)
      await loadRuleList(group, true)
      setTimeout(() => loadRuleList(group, true), 1500)
      ElMessage.success(sources.length === 0
        ? '上游列表已清空'
        : '上游列表已保存并立即生效')
      return
    }
    if (kind === 'routing') {
      if (!validateRoutingRows(list.rows)) return
      const routing = list.rows.map(row => ({
        domainPattern: String(row.domain || '').trim().toLowerCase().replace(/\.$/, ''),
        upstreamAddress: String(row.address || '').trim(),
        timeoutMs: Number(row.timeout || 0)
      }))
      await saveConfig({ domainRouting: routing })
      await loadRuleList('routing', true)
      ElMessage.success('域名分流规则已保存并立即生效（指向本网关的环路配置会被拒绝）')
      return
    }
    if (kind === 'rewrite') {
      if (!validateRewriteRows(list.rows)) return
      await saveRuleContent('rewrite', rewriteContentFromRows(list.rows))
      await loadRuleList('rewrite', true)
      ElMessage.success('重写列表已保存并立即生效')
      return
    }
    await saveRuleContent('custom', list.content)
    await loadRuleList('custom', true)
    ElMessage.success('自定义列表已保存并立即生效')
  } catch (e) {
    console.error('[DNS控制台] 保存规则列表失败:', group, e)
    ElMessage.error('保存失败：' + e.message)
  } finally {
    list.saving = false
  }
}

async function updateRuleList(group) {
  const list = rules[group]
  if (!list) return
  list.updating = true
  try {
    const result = await refreshRuleSources(group)
    ElMessage.success(result?.message || '已触发上游更新')
    setTimeout(() => loadRuleList(group, true), 1500)
  } catch (e) {
    console.error('[DNS控制台] 更新上游列表失败:', group, e)
    ElMessage.error('更新失败：' + e.message)
  } finally {
    list.updating = false
  }
}

watch(section, value => {
  if (value === 'rules') {
    loadRuleList(rules.active)
  }
})

watch(() => rules.active, name => {
  loadRuleList(name)
})

watch([section, basicTab], ([sec, tab]) => {
  if (sec === 'basic' && tab === 'system') {
    loadSystemInfo()
  }
})

onMounted(async () => {
  // 先取授权等级（决定 AI Engine 是否锁定），再加载配置，避免开关回填绕过版本门槛
  await loadLicenseStatus()
  await loadAll()
  loadSystemInfo()
  startSystemInfoPolling()
})

onBeforeUnmount(stopSystemInfoPolling)
</script>

<style scoped>
.settings-panel {
  height: auto !important;
  min-height: 420px;
  overflow: visible;
}
.settings-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  margin-bottom: 18px;
  padding-bottom: 12px;
  border-bottom: 1px solid #eef2f7;
}
.settings-heading {
  display: flex;
  align-items: baseline;
  gap: 10px;
  min-width: 0;
}
.settings-caption {
  font-size: 14px;
  font-weight: 600;
  color: #94a3b8;
}
.settings-current {
  font-size: 18px;
  font-weight: 700;
  color: #0f172a;
  white-space: nowrap;
}
.settings-desc {
  color: #94a3b8;
  font-size: 12px;
  text-align: right;
}
@media (max-width: 900px) {
  .settings-head {
    flex-direction: column;
    align-items: flex-start;
    gap: 6px;
  }
  .settings-desc {
    text-align: left;
  }
}
.settings-form {
  max-width: 920px;
}
.basic-tabs :deep(.el-tabs__header) {
  margin-bottom: 16px;
}
.settings-section {
  padding: 2px 0 4px;
}
.section-title {
  display: flex;
  align-items: center;
  margin-bottom: 18px;
  font-size: 18px;
  font-weight: 600;
  color: #0f172a;
  letter-spacing: 0.5px;
}
.section-title::before {
  content: '';
  width: 4px;
  height: 18px;
  margin-right: 10px;
  border-radius: 2px;
  background: #2563eb;
}
.section-divider {
  height: 1px;
  margin: 26px 0 28px;
  background: #e2e8f0;
}
.status-lines {
  display: flex;
  flex-direction: column;
  gap: 10px;
  margin-bottom: 18px;
}
.status-line {
  display: flex;
  align-items: baseline;
  gap: 14px;
}
.status-label {
  width: 110px;
  flex: 0 0 110px;
  color: #64748b;
  font-size: 13px;
}
.status-value {
  color: #0f172a;
  font-size: 14px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
.java-line {
  align-items: flex-start;
}
.java-version {
  color: #64748b;
  font-family: Consolas, 'Courier New', 'Cascadia Mono', monospace;
  font-size: 12px;
  line-height: 1.75;
  letter-spacing: 0.2px;
  word-break: break-word;
}
.gc-lowlatency-tag {
  display: inline-block;
  margin-left: 8px;
  padding: 0 8px;
  border: 1px solid #6ee7b7;
  border-radius: 999px;
  background: #ecfdf5;
  color: #059669;
  font-size: 11px;
  font-weight: 600;
  line-height: 1.7;
  vertical-align: middle;
}
.stat-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 18px;
}
.stat-card {
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  overflow: hidden;
  background: #fff;
}
.stat-card-title {
  padding: 10px 14px;
  background: #f8fafc;
  border-bottom: 1px solid #e2e8f0;
  color: #334155;
  font-size: 14px;
  font-weight: 600;
}
.stat-table {
  width: 100%;
  border-collapse: collapse;
}
.stat-table th,
.stat-table td {
  padding: 10px 14px;
  border-bottom: 1px solid #eef2f7;
  font-size: 13px;
  text-align: left;
}
.stat-table tr:last-child th,
.stat-table tr:last-child td {
  border-bottom: none;
}
.stat-table th {
  width: 40%;
  color: #64748b;
  font-weight: 500;
  background: #fff;
}
.stat-table td {
  color: #0f172a;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
.status-tip {
  margin-top: 14px;
}
@media (max-width: 900px) {
  .stat-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
.system-input {
  width: 420px;
}
.path-row {
  display: flex;
  gap: 12px;
  width: 100%;
}
.time-select {
  width: 180px;
}
.time-input,
.cache-input,
.port-input {
  width: 150px;
}
.time-hint {
  margin-left: 10px;
  color: #64748b;
  font-size: 12px;
}
.protocol-port {
  margin: 0 10px 0 18px;
  color: #64748b;
  font-size: 13px;
}
.psk-row {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
}
.psk-hint {
  margin: 6px 0 0;
  color: #64748b;
  font-size: 12px;
}
.upstream-block {
  width: 100%;
}
.upstream-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 8px;
}
.upstream-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.upstream-edit-table {
  width: 100%;
  min-width: 680px;
}

.rules-form {
  max-width: 980px;
}
.rule-head-actions {
  margin-left: auto;
}
.rule-table {
  width: 100%;
}
.rule-row-inline {
  display: flex;
  align-items: center;
  gap: 8px;
}
.rule-row-inline .el-input {
  flex: 1;
}
.rewrite-type-select {
  width: 110px;
}
.timeout-input {
  width: 120px;
}
.rule-pagination {
  display: flex;
  justify-content: flex-end;
  margin-top: 10px;
}
.rule-tabs :deep(.el-tabs__header) {
  margin-bottom: 14px;
}
.rule-head {
  display: flex;
  align-items: flex-end;
  gap: 18px;
  margin-bottom: 12px;
  padding: 12px 14px;
  background: #f8fafc;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
}
.rule-control {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.rule-control.rule-url {
  flex: 1;
  min-width: 320px;
}
.rule-label {
  color: #475569;
  font-size: 13px;
}
.rule-textarea :deep(textarea) {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 13px;
  line-height: 1.65;
}
.rule-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  margin-top: 12px;
}
.rule-actions {
  display: flex;
  gap: 10px;
}
.rule-status {
  color: #64748b;
  font-size: 12px;
  text-align: right;
}
.rules-note {
  margin-top: 14px;
}
.form-tip {
  color: #94a3b8;
  font-size: 12px;
  line-height: 1.7;
}
.notes {
  padding-left: 150px;
}
.danger-outline {
  border-color: #ef4444;
  color: #ef4444;
  background: #fff;
}
.danger-outline:hover {
  border-color: #dc2626;
  color: #dc2626;
  background: #fef2f2;
}
.ai-lock-alert {
  margin-bottom: 16px;
}
.ai-version-desc {
  max-width: 760px;
}
</style>