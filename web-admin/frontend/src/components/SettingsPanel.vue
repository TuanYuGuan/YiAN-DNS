<template>
  <div class="page-wrapper page-container settings-panel">
    <div class="settings-head">
      <div class="settings-heading page-title">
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

            <div class="section-title">等保二级合规</div>
            <el-form-item label="启用等保二级合规">
              <el-switch v-model="basic.complianceLevel2" />
              <div class="form-tip">
                开启后启用口令复杂度（≥8 位，大写/小写/数字/特殊四类中至少三类）、弱口令与用户名相同拦截、90 天口令过期引导改密；
                切换即时生效，无需重启。关闭时完全恢复原有策略。
              </div>
            </el-form-item>
            <el-form-item label="当前管理面协议">
              <el-tag :type="managementProtocol === 'HTTPS' ? 'success' : 'info'" size="small">
                {{ managementProtocol }}
              </el-tag>
              <div class="form-tip">
                开启合规后管理面强制仅监听 127.0.0.1；内置 HTTPS 或前置反代二选一。切换 HTTP/HTTPS 监听需重启服务。
              </div>
            </el-form-item>
            <el-form-item label="证书文件">
              <el-input v-model="basic.tlsCertFile" placeholder="TLS/fullchain.pem" class="system-input" />
              <div class="form-tip">X.509 证书链（leaf 在前）；前置反代模式下可留空</div>
            </el-form-item>
            <el-form-item label="私钥文件">
              <el-input v-model="basic.tlsKeyFile" type="password" show-password
                        placeholder="TLS/privkey.pem" class="system-input" />
              <div class="form-tip">必须为 PKCS#8 未加密 PEM（BEGIN PRIVATE KEY）；旧 PKCS#1 请先转换</div>
            </el-form-item>
            <el-form-item label="前置反代终结 TLS">
              <el-switch v-model="basic.tlsTerminatedByProxy" />
              <div class="form-tip">开启后程序只监听回环 HTTP，要求请求头 X-Forwarded-Proto: https</div>
            </el-form-item>
            <el-form-item label="启用 HSTS">
              <el-switch v-model="basic.tlsHstsEnabled" />
              <div class="form-tip">仅在合规开启时注入 Strict-Transport-Security（一年，含子域）</div>
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :loading="saving.system" :disabled="!canWrite('config')"
                         @click="saveSystem">保存合规设置</el-button>
              <el-button @click="loadAll">重置</el-button>
            </el-form-item>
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

        <el-tab-pane v-if="isSuperAdmin" label="用户与权限" name="users">
          <UserPermission />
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
                <el-option v-for="o in queryRetentionOptions" :key="'ql:' + o.value"
                           :label="o.label" :value="o.value" :disabled="o.disabled === true" />
                <el-option label="自定义" value="custom" />
              </el-select>
              <el-input-number
                v-if="basic.queryLogRetentionChoice === 'custom'"
                v-model="basic.customQueryLogHours"
                :min="queryCustomMinHours" :max="8760" controls-position="right" class="time-input"
              />
              <span class="time-hint">{{ storageRetentionLabel(storageRetentionOf('queryLog')) }}</span>
              <div v-if="basic.complianceLevel2" class="form-tip">
                等保二级要求 DNS 访问日志留存不少于 180 天：低于 180 天的选项已置灰，自定义值保存前强制核验 ≥180 天。
              </div>
            </el-form-item>
            <el-form-item label="操作日志保留">
              <el-select v-model="basic.auditLogRetentionChoice" class="time-select">
                <el-option v-for="o in auditRetentionOptions" :key="'au:' + o.value"
                           :label="o.label" :value="o.value" :disabled="o.disabled === true" />
                <el-option label="自定义" value="custom" />
              </el-select>
              <el-input-number
                v-if="basic.auditLogRetentionChoice === 'custom'"
                v-model="basic.customAuditLogHours"
                :min="auditCustomMinHours" :max="8760" controls-position="right" class="time-input"
              />
              <span class="time-hint">{{ storageRetentionLabel(storageRetentionOf('auditLog')) }}</span>
              <div v-if="basic.complianceLevel2" class="form-tip">
                等保二级要求审计日志留存不少于 180 天：低于 180 天的选项已置灰，自定义值保存前强制核验 ≥180 天。
              </div>
            </el-form-item>
            <div class="form-tip">
              统计/解析/操作日志持久化于 SQLite（dataDir/yiandns.db），重启不丢失；三项保留时长独立生效，每小时自动清理过期数据。
            </div>
            <el-form-item>
              <el-button type="primary" :loading="saving.storage" :disabled="!canWrite('config')"
                         @click="saveStorage">保存存储设置</el-button>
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
              <el-button type="primary" :loading="saving.log" :disabled="!canWrite('config')"
                         @click="saveLog">保存日志设置</el-button>
            <el-button @click="loadAll">重置</el-button>
          </el-form-item>
          <el-form-item label="数据清理">
            <el-button class="danger-outline" :loading="clearing"
                       :disabled="!canWrite('maintenance')" @click="confirmClear('log')">
              清除保存数据
            </el-button>
            <el-button class="danger-outline" :loading="clearing"
                       :disabled="!canWrite('maintenance')" @click="confirmClear('stats')">
              清除统计数据
            </el-button>
            <div class="form-tip">
              清除保存数据 = 解析日志（query_logs）+ 综合日志四表（error_logs / runtime_logs / slow_logs / ai_dga_logs 即错误·运行·慢·AI 疑似威胁）；关闭等保二级时同时清除操作日志（audit_logs）。合规开启后 audit_logs 受防删改保护，清空须到「综合日志 → 操作日志 → 清空操作日志（高危）」完成二次确认与双人审批。清除统计数据 = statistics 表与内存计数。
            </div>
          </el-form-item>
          <div class="form-tip notes">
            统计保存时间为内存小时桶滚动窗口，重启后由 SQLite 持久化统计自动恢复累计值；清除操作不可恢复。
          </div>
        </el-tab-pane>
      </el-tabs>
    </el-form>

    <!-- DNS 服务合并页：上游 / 缓存 / 协议三页签共用同一份 reactive 状态；
         保存与接口调用仍由本组件承载，子组件只负责展示与事件回传 -->
    <div v-else-if="section === 'service'" class="settings-form dns-service-page">
      <el-tabs v-model="dnsServiceTab" class="dns-service-tabs">
        <el-tab-pane label="上游设置" name="upstream">
          <UpstreamSettings
            :service="service"
            :protocols="UPSTREAM_PROTOCOLS"
            :saving="saving.service"
            :resetting="resettingUpstreams"
            @add="addUpstream"
            @remove="removeUpstream"
            @reset-upstreams="resetUpstreams"
            @save="saveService"
            @reset="loadAll"
          />
        </el-tab-pane>
        <el-tab-pane label="缓存设置" name="cache">
          <CacheSettings
            :service="service"
            :saving="saving.service"
            @save="saveService"
            @reset="loadAll"
          />
        </el-tab-pane>
        <el-tab-pane label="协议设置" name="protocol">
          <ProtocolSettings
            :protocol="protocol"
            :saving="saving.protocol"
            :compliance-enabled="basic.complianceLevel2"
            @save="saveProtocol"
            @reset="loadAll"
            @reset-psk="onResetPsk"
          />
        </el-tab-pane>
      </el-tabs>
    </div>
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
              <span class="rule-label">一对一映射：选择类型后填写源域名与解析结果，支持 *. 通配源跨域重写，禁止指向同域或其子域</span>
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


  </div>
</template>

<script setup>
import { computed, inject, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import UpstreamSettings from './UpstreamSettings.vue'
import CacheSettings from './CacheSettings.vue'
import ProtocolSettings from './ProtocolSettings.vue'
import UserPermission from './UserPermission.vue'
import {
  clearQueryLog as apiClearQueryLog,
  clearStats as apiClearStats,
  fetchConfig,
  fetchSystemInfo,
  resetUpstreamState as apiResetUpstreamState,
  restartService,
  saveConfig,
  shutdownService,
} from '../api/settings.js'
import {
  fetchRuleList,
  refreshRuleSources,
  saveRuleContent,
  saveRuleSources
} from '../api/rules.js'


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

/** 等保二级审计日志最低留存：180 天 = 4320 小时。 */
const LEVEL2_AUDIT_MIN_HOURS = 180 * 24
/** 等保二级 DNS 访问日志最低留存：180 天 = 4320 小时。 */
const LEVEL2_QUERY_MIN_HOURS = 180 * 24

/**
 * 访问日志留存下拉：合规开启时 <180d 选项置灰不可选，可选集合仅 180d / 360d / 自定义；
 * 关闭合规后恢复原全量选项。
 */
const queryRetentionOptions = computed(() => {
  const options = STORAGE_RETENTION_OPTIONS.map(o => ({
    ...o,
    disabled: basic.complianceLevel2 && retentionToHours(o.value) < LEVEL2_QUERY_MIN_HOURS
  }))
  if (basic.complianceLevel2 || basic.queryLogRetentionChoice === '360d') {
    return [...options, { label: '360 天', value: '360d', disabled: false }]
  }
  return options
})

/** 合规开启时自定义访问日志留存输入下限（小时）。 */
const queryCustomMinHours = computed(() => basic.complianceLevel2 ? LEVEL2_QUERY_MIN_HOURS : 1)

const STATS_RETENTION_OPTIONS = [
  { label: '1 天（24 小时）', value: 24 },
  { label: '7 天（168 小时）', value: 168 },
  { label: '30 天（720 小时）', value: 720 }
]

// 分区由左侧纵栏二级菜单驱动（v-model:section），面板内部不再提供下拉框
const section = defineModel('section', { default: 'basic' })
// 当前登录用户角色：仅 SUPER_ADMIN 显示「用户与权限」页签
const props = defineProps({
  currentRole: { type: String, default: '' }
})
const isSuperAdmin = computed(() => props.currentRole === 'SUPER_ADMIN')
// 细粒度权限（Dashboard provide 的当前用户资源面有效权限）：控制写按钮与保存入口
const permissions = inject('permissions', ref({}))
function canWrite(resource) {
  const p = permissions.value && permissions.value[resource]
  if (!p) return true // 未返回权限（旧后端/未启用）→ 不拦截，向后兼容
  return p === 'WRITE' || p === 'EXECUTE'
}
function canExecute(resource) {
  return permissions.value && permissions.value[resource] === 'EXECUTE'
}

const SECTION_TITLES = {
  basic: '基本设置',
  service: 'DNS 服务',
  rules: '管控规则',
  protocol: 'DNS协议'
}
const SECTION_DESCS = {
  basic: '系统运行状态、数据存储位置与服务控制',
  service: '上游 DNS 服务器、查询策略与缓存参数',
  rules: '黑白名单、域名分流与重写规则',
  protocol: '监听协议、端口与加密传输配置'
}
const sectionTitle = computed(() => SECTION_TITLES[section.value] || '设置')
const sectionDesc = computed(() => SECTION_DESCS[section.value] || '')

const basicTab = ref('system')
// DNS 服务合并页页签（纯 UI 状态，表单数据仍由 service/protocol 持有）
const dnsServiceTab = ref('upstream')
const saving = reactive({ system: false, storage: false, log: false, service: false, protocol: false })
const clearing = ref(false)
const restarting = ref(false)
const shuttingDown = ref(false)

const basic = reactive({
  dataDir: 'data',
  complianceLevel2: false,
  tlsCertFile: '',
  tlsKeyFile: '',
  tlsHstsEnabled: true,
  tlsTerminatedByProxy: false,

  statsChoice: 24,
  customStatsHours: 24,
  statisticsRetentionChoice: '30d',
  customStatisticsHours: 24,
  queryLogRetentionChoice: '7d',
  customQueryLogHours: 24,
  auditLogRetentionChoice: '90d',
  customAuditLogHours: 24
})

/**
 * 审计留存下拉：合规开启时 <180d 选项置灰不可选，可选集合仅 180d / 360d / 自定义；
 * 关闭合规后恢复原全量选项（不显示 360d）。
 */
const auditRetentionOptions = computed(() => {
  const options = STORAGE_RETENTION_OPTIONS.map(o => ({
    ...o,
    disabled: basic.complianceLevel2 && retentionToHours(o.value) < LEVEL2_AUDIT_MIN_HOURS
  }))
  // 360d 仅作为合规场景快捷项；关闭合规时若配置本身为 360d 也保留显示
  if (basic.complianceLevel2 || basic.auditLogRetentionChoice === '360d') {
    return [...options, { label: '360 天', value: '360d', disabled: false }]
  }
  return options
})

/** 合规开启时自定义审计留存输入下限（小时）。 */
const auditCustomMinHours = computed(() => basic.complianceLevel2 ? LEVEL2_AUDIT_MIN_HOURS : 1)

/** 保留时长文本 → 小时数（仅供前端选项/核验使用，非法格式返回 0）。 */
function retentionToHours(value) {
  const text = String(value || '')
  const days = /^(\d+)d$/.exec(text)
  const hours = /^(\d+)h$/.exec(text)
  if (days) return Number(days[1]) * 24
  if (hours) return Number(hours[1])
  return 0
}

/** 当前浏览器访问管理面的协议（HTTPS/HTTP）。 */
const managementProtocol = computed(() => window.location.protocol === 'https:' ? 'HTTPS' : 'HTTP')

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
  allowRecursionText: '',
  udpEnabled: true,
  udpPort: 53,
  tcpEnabled: true,
  tcpPort: 53,
  yianLinkEnabled: false,
  yianLinkPort: 6833,
  yianLinkPsk: '',
  yianLinkPskNew: '',
  secureEnabled: false,
  hostname: '',
  minTlsVersion: 'TLSv1.3',

  dotPort: 853,
  dohPort: 443,
  doqPort: 853,
  certFile: 'TLS/fullchain.pem',
  keyFile: 'TLS/privkey.pem'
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
function applyStorageRetention(raw, choiceKey, hoursKey, extraPresets = []) {
  const value = String(raw || '')
  if (STORAGE_RETENTION_OPTIONS.some(o => o.value === value) || extraPresets.includes(value)) {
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
  service.upstreams.push({ address: '', protocol: 'UDP', psk: '', pskNew: '' })
}

function removeUpstream(index) {
  service.upstreams.splice(index, 1)
}

async function loadAll() {
  try {
    const cfg = await fetchConfig()
    basic.dataDir = cfg.storage?.dataDir ?? 'data'
    basic.complianceLevel2 = cfg.compliance?.level2Enabled === true
    basic.tlsCertFile = cfg.web?.tls?.certFile ?? ''
    basic.tlsKeyFile = cfg.web?.tls?.keyFile ?? ''
    basic.tlsHstsEnabled = cfg.web?.tls?.hstsEnabled !== false
    basic.tlsTerminatedByProxy = cfg.web?.tls?.terminatedByProxy === true

    applyStorageRetention(cfg.storage?.statisticsRetention ?? '30d',
      'statisticsRetentionChoice', 'customStatisticsHours')
    applyStorageRetention(cfg.storage?.queryLogRetention ?? '7d',
      'queryLogRetentionChoice', 'customQueryLogHours', ['360d'])
    applyStorageRetention(cfg.storage?.auditLogRetention ?? '90d',
      'auditLogRetentionChoice', 'customAuditLogHours', ['360d'])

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
      psk: u.psk ?? '',
      pskNew: ''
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
    protocol.allowRecursionText = Array.isArray(server.allowRecursion)
      ? server.allowRecursion.join('\n') : ''
    protocol.udpEnabled = server.udpEnabled !== false
    protocol.udpPort = Number(server.udpPort ?? 53)
    const tcpPort = Number(server.tcpPort ?? 0)
    protocol.tcpEnabled = tcpPort > 0
    protocol.tcpPort = tcpPort > 0 ? tcpPort : 53
    const yianLink = cfg.yianlink || {}
    protocol.yianLinkEnabled = yianLink.enabled === true
    protocol.yianLinkPort = Number(yianLink.port ?? 6833)
    protocol.yianLinkPsk = yianLink.psk || ''
    protocol.yianLinkPskNew = ''
    protocol.secureEnabled = Boolean(server.dot?.enabled || server.doh?.enabled || server.doq?.enabled)
    protocol.hostname = server.hostname || ''
    protocol.minTlsVersion = server.tls?.minVersion || 'TLSv1.3'

    protocol.dotPort = Number(server.dot?.port ?? 853)
    protocol.dohPort = Number(server.doh?.port ?? 443)
    protocol.doqPort = Number(server.doq?.port ?? 853)
    protocol.certFile = server.tls?.certFile || 'TLS/fullchain.pem'
    protocol.keyFile = server.tls?.keyFile || 'TLS/privkey.pem'

  } catch (e) {
    console.warn('[DNS控制台] 加载配置失败:', e)
    ElMessage.error('配置加载失败：' + e.message)
  }
}

async function saveSystem() {
  if (!canWrite('config')) {
    ElMessage.warning('无「配置管理」写权限')
    return
  }
  saving.system = true
  try {
    // 合规设置只提交 compliance + web：审计留存未显式配置时由后端按合规开关取 180d 默认，
    // 避免切换开关时把默认值固化进配置文件（关闭后仍可回归 90d 默认）。
    await saveConfig({
      compliance: {
        level2Enabled: basic.complianceLevel2
      },
      web: {
        tls: {
          certFile: (basic.tlsCertFile || '').trim(),
          keyFile: (basic.tlsKeyFile || '').trim(),
          hstsEnabled: basic.tlsHstsEnabled,
          terminatedByProxy: basic.tlsTerminatedByProxy
        }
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

async function saveStorage() {
  if (!canWrite('config')) {
    ElMessage.warning('无「配置管理」写权限')
    return
  }
  const queryHours = retentionToHours(storageRetentionOf('queryLog'))
  if (basic.complianceLevel2 && queryHours < LEVEL2_QUERY_MIN_HOURS) {
    ElMessage.error('等保二级要求 DNS 访问日志留存不少于 180 天，请选择 180 天或以上')
    return
  }
  const auditHours = retentionToHours(storageRetentionOf('auditLog'))
  if (basic.complianceLevel2 && auditHours < LEVEL2_AUDIT_MIN_HOURS) {
    ElMessage.error('等保二级要求审计日志留存不少于 180 天，请选择 180 天或以上')
    return
  }
  saving.storage = true
  try {
    await saveConfig({
      storage: {
        dataDir: basic.dataDir.trim() || 'data',
        statisticsRetention: storageRetentionOf('statistics'),
        queryLogRetention: storageRetentionOf('queryLog'),
        auditLogRetention: storageRetentionOf('auditLog')
      }
    })
    ElMessage.success('存储设置已保存到配置文件')
  } catch (e) {
    console.error('[DNS控制台] 保存存储设置失败:', e)
    ElMessage.error('保存失败：' + e.message)
  } finally {
    saving.storage = false
  }
}

async function saveLog() {
  if (!canWrite('config')) {
    ElMessage.warning('无「配置管理」写权限')
    return
  }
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
      // Token 式：重置后的新明文优先；未重置提交占位 ****** 由后端 preserveMaskedSecrets 保值
      psk: String(u.pskNew || '').trim() || '******'
    }))
  if (upstreams.length === 0) {
    ElMessage.warning('至少需要添加一个上游 DNS 服务器')
    return
  }
  for (const [i, upstream] of upstreams.entries()) {
    const problem = upstreamAddressProblem(upstream.address, upstream.protocol)
    if (problem) {
      ElMessage.warning(problem)
      return
    }
    // YIANLINK 上游：只校验重置后的新 PSK（pskNew）；占位 ****** 视为未修改，由后端保值
    if (upstream.protocol === 'YIANLINK') {
      const newPsk = String(service.upstreams[i]?.pskNew || '').trim()
      if (newPsk && !isValidYianLinkPsk(newPsk)) {
        ElMessage.warning('YiANLink 上游新 PSK 必须是 256 位（Base64 编码的 32 字节）')
        return
      }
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
  // Token 式：只校验重置后的新 PSK（yianLinkPskNew）；未重置提交占位 ****** 由后端保值
  if (protocol.yianLinkEnabled && protocol.yianLinkPskNew
      && !isValidYianLinkPsk(protocol.yianLinkPskNew)) {
    ElMessage.error('YiANLink 新预共享密钥必须是 256 位（Base64 编码的 32 字节）')
    return
  }
  const patch = {
    server: {
      recursionEnabled: protocol.recursionEnabled,
      allowRecursion: String(protocol.allowRecursionText || '')
        .split(/[\n,]+/)
        .map(value => value.trim())
        .filter(Boolean),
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
      // 重置后的新明文优先；未重置提交占位 ****** 由后端 preserveMaskedSecrets 保值
      psk: (protocol.yianLinkPskNew || '').trim() || '******'
    }
  }
  saving.protocol = true
  try {
    await saveConfig(patch)
    protocol.yianLinkPskNew = ''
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

function onResetPsk(newPsk) {
  protocol.yianLinkPskNew = newPsk
}

async function confirmClear(kind) {
  const isLog = kind === 'log'
  try {
    await ElMessageBox.confirm(
      isLog
        ? (basic.complianceLevel2
            ? '合规已开启：将清空内存查询记录、SQLite 解析日志（query_logs）与综合日志四表（error_logs / runtime_logs / slow_logs / ai_dga_logs）；操作日志（audit_logs）受审计防删改保护不会被清除。清空审计日志请到「综合日志 → 操作日志 → 清空操作日志（高危）」。确定继续？'
            : '将清空内存中的查询记录，并删除 SQLite 中的解析日志（query_logs）、操作日志（audit_logs）与综合日志四表（错误 error_logs / 运行 runtime_logs / 慢日志 slow_logs / AI 疑似威胁 ai_dga_logs），且不可恢复。确定继续？')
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

function normalizeRewriteDomain(value) {
  return String(value || '').trim().toLowerCase().replace(/\.+$/, '')
}

function rewriteWildcardBase(domain) {
  if (!domain.startsWith('*.')) return null
  const base = domain.slice(2)
  const labels = base.split('.')
  if (!base.includes('*') || base.length > 253 || labels.length < 2
      || labels.some(label => !label || label.length > 63
        || label.startsWith('-') || label.endsWith('-')
        || !/^[a-z0-9-]+$/.test(label))) {
    return null
  }
  return base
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
    const normalizedDomain = normalizeRewriteDomain(domain)
    const wildcardBase = rewriteWildcardBase(normalizedDomain)
    if (wildcardBase === null && normalizedDomain.startsWith('*.')) {
      ElMessage.error('第 ' + (i + 1) + ' 行：通配符源仅支持 *. 形式且基域至少两级（如 *.ex.com）')
      return false
    }
    if (wildcardBase === null && domain.includes('*')) {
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
      if (wildcardBase !== null) {
        const normalizedResult = normalizeRewriteDomain(result)
        if (normalizedResult === wildcardBase
            || normalizedResult.endsWith('.' + wildcardBase)) {
          ElMessage.error('第 ' + (i + 1) + ' 行：通配符源的目标不能指向同域或其子域名')
          return false
        }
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
  if (!canWrite('rules')) {
    ElMessage.warning('无「管控规则」写权限')
    return
  }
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
  if (!canWrite('rules')) {
    ElMessage.warning('无「管控规则」写权限')
    return
  }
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

// 打开合规开关时若访问/审计留存仍低于 180 天，自动采用合规默认 180d（随后可改 360d/自定义）
watch(() => basic.complianceLevel2, enabled => {
  if (!enabled) {
    return
  }
  if (retentionToHours(storageRetentionOf('queryLog')) < LEVEL2_QUERY_MIN_HOURS) {
    basic.queryLogRetentionChoice = '180d'
  }
  if (retentionToHours(storageRetentionOf('auditLog')) < LEVEL2_AUDIT_MIN_HOURS) {
    basic.auditLogRetentionChoice = '180d'
  }
})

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
  // v1.2.0-Beta.1 导航重构：AI Engine 提为一级页（AiEngine.vue），
  // 本页不再加载授权门槛（原为 AI 分区锁定服务）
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
  /* 与 API 设置一致：标题下间距交给 .page-container 的 16px gap，不再额外叠加 */
  margin-bottom: 0;
  padding-bottom: 0;
  border-bottom: none;
}
.settings-heading {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}
.settings-caption {
  font-size: 13px;
  font-weight: 500;
  color: #94a3b8;
}
.settings-current {
  font-size: 20px;
  font-weight: 600;
  color: var(--yd-title-color, #333);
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
/* DNS 服务合并页：三页签沿用 AI Engine 的无界风，去底部灰线 + 统一页签间距 */
.dns-service-tabs :deep(.el-tabs__header) {
  margin-bottom: 16px;
}
.dns-service-tabs :deep(.el-tabs__nav-wrap::after) {
  display: none;
}
.settings-section {
  /* 外层留白由 .page-wrapper 提供：内部分区保持透明，仅靠留白与细分隔成组 */
  background: transparent;
  border: none;
  border-radius: 0;
  box-shadow: none;
  padding: 0;
  margin-bottom: 26px;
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
  /* 分区细线统一引用全局线色令牌（极浅灰，非硬边） */
  background: var(--yd-line-row, #ebeef5);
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
  /* 内部状态子卡亦无界：浅底自成一区，去硬描边 */
  border: none;
  border-radius: 8px;
  overflow: hidden;
  background: #f8fafc;
}
.stat-card-title {
  padding: 10px 14px;
  background: #f8fafc;
  /* 行分隔线保留（极浅灰规范），统一引用全局线色令牌 */
  border-bottom: 1px solid var(--yd-line-row, #ebeef5);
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
  /* 保留行分隔线（行底极浅灰规范），统一引用全局线色令牌 */
  border-bottom: 1px solid var(--yd-line-row, #ebeef5);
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
  /* 工具条去硬边框（无界极简） */
  border: none;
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
</style>