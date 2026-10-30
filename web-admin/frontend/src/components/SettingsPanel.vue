<template>
  <div class="panel settings-panel">
    <div class="settings-head">
      <div class="panel-title">查询设置</div>
      <el-select v-model="section" class="section-select">
        <el-option label="基本设置" value="basic" />
        <el-option label="DNS服务" value="service" />
        <el-option label="DNS协议" value="protocol" />
      </el-select>
    </div>

    <el-form v-if="section === 'basic'" label-width="150px" class="settings-form" @submit.prevent>
      <el-form-item label="日志保存位置">
        <div class="path-row">
          <el-input v-model="basic.dataDir" placeholder="data（相对 Jar 目录）" />
          <el-input v-model="basic.queryLogPath" placeholder="querylog（相对数据目录）" />
        </div>
        <div class="form-tip">数据目录 + 查询日志子目录；相对路径以 Jar 目录/数据目录为基准，也可填绝对路径</div>
      </el-form-item>
      <el-form-item label="日志保存时间">
        <el-select v-model="basic.retentionChoice" class="time-select">
          <el-option v-for="o in LOG_RETENTION_OPTIONS" :key="o.value" :label="o.label" :value="o.value" />
          <el-option label="自定义" value="custom" />
        </el-select>
        <el-input-number
          v-if="basic.retentionChoice === 'custom'"
          v-model="basic.customRetentionHours"
          :min="1" :max="8760" controls-position="right" class="time-input"
        />
        <span class="time-hint">{{ formatRetention(retentionHoursOf(basic)) }}</span>
      </el-form-item>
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
        <el-button type="primary" :loading="saving.basic" @click="saveBasic">保存配置</el-button>
        <el-button @click="loadAll">重置</el-button>
      </el-form-item>
      <el-form-item label="数据清理">
        <el-button class="danger-outline" :loading="clearing" @click="confirmClear('log')">
          清除保存数据
        </el-button>
        <el-button class="danger-outline" :loading="clearing" @click="confirmClear('stats')">
          清除统计数据
        </el-button>
      </el-form-item>
      <div class="form-tip notes">
        日志位置与保留时长在服务重启后完全生效；清除操作不可恢复。
      </div>
    </el-form>

    <el-form v-else-if="section === 'service'" label-width="150px" class="settings-form" @submit.prevent>
      <el-form-item label="上游 DNS 服务器">
        <div class="upstream-block">
          <div class="upstream-toolbar">
            <span class="form-tip">支持 UDP / TCP / DOT / DOH；保存后立即生效，无需重启</span>
            <el-button type="primary" plain size="small" @click="addUpstream">+ 添加</el-button>
          </div>
          <el-table :data="service.upstreams" size="small" border class="upstream-edit-table">
            <el-table-column label="地址" min-width="200">
              <template #default="{ row }">
                <el-input v-model="row.address" placeholder="223.5.5.5 或 host:port" />
              </template>
            </el-table-column>
            <el-table-column label="协议" width="130">
              <template #default="{ row }">
                <el-select v-model="row.protocol">
                  <el-option v-for="p in UPSTREAM_PROTOCOLS" :key="p" :label="p" :value="p" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="权重" width="120">
              <template #default="{ row }">
                <el-input-number v-model="row.weight" :min="1" :max="100" controls-position="right" size="small" />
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
          <el-option label="并行请求" value="PARALLEL" />
        </el-select>
      </el-form-item>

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
    </el-form>

    <el-form v-else label-width="150px" class="settings-form" @submit.prevent>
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
          <el-select v-model="protocol.minTlsVersion" class="time-select" @change="onMinTlsVersionChange">
            <el-option label="TLS 1.2（兼容性优先）" value="TLSv1.2" />
            <el-option label="TLS 1.3（最高安全）" value="TLSv1.3" />
          </el-select>
          <span class="time-hint">DoT 固定纯 TLS 1.2 且不协商 ALPN；DoQ 固定 TLS 1.3；本项仅作用于 DoH</span>
        </el-form-item>
        <el-form-item label="兼容老旧客户端">
          <el-switch v-model="protocol.legacyRsaCompat"
                     :disabled="!protocol.secureEnabled || protocol.minTlsVersion === 'TLSv1.3'"
                     @change="onLegacyRsaToggle" />
          <span class="time-hint">
            默认关闭，仅下发现代 ECDHE 套件；开启后允许 TLS_RSA_*（放宽 JDK 禁用列表），
            SSLv3/TLSv1/TLSv1.1 仍封杀
          </span>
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
        老旧客户端兼容关闭时立即生效，开启需重启服务完全生效。
      </div>
    </el-form>
  </div>
</template>

<script setup>
import { onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  clearQueryLog as apiClearQueryLog,
  clearStats as apiClearStats,
  fetchConfig,
  saveConfig
} from '../api/settings.js'

const UPSTREAM_PROTOCOLS = ['UDP', 'TCP', 'DOT', 'DOH']
const LOG_RETENTION_OPTIONS = [
  { label: '1 天', value: 24 },
  { label: '7 天', value: 168 },
  { label: '30 天', value: 720 },
  { label: '90 天', value: 2160 }
]
const STATS_RETENTION_OPTIONS = [
  { label: '1 天（24 小时）', value: 24 },
  { label: '7 天（168 小时）', value: 168 },
  { label: '30 天（720 小时）', value: 720 }
]

const section = ref('basic')
const saving = reactive({ basic: false, service: false, protocol: false })
const clearing = ref(false)

const basic = reactive({
  dataDir: 'data',
  queryLogPath: 'querylog',
  retentionChoice: 168,
  customRetentionHours: 24,
  statsChoice: 24,
  customStatsHours: 24
})

const service = reactive({
  upstreams: [],
  strategy: 'ROUND_ROBIN',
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
  udpEnabled: true,
  udpPort: 53,
  tcpEnabled: true,
  tcpPort: 53,
  secureEnabled: false,
  hostname: '',
  minTlsVersion: 'TLSv1.2',
  legacyRsaCompat: false,
  dotPort: 853,
  dohPort: 443,
  doqPort: 853,
  certFile: 'TLS/fullchain.pem',
  keyFile: 'TLS/privkey.pem'
})

function retentionHoursOf(form) {
  return form.retentionChoice === 'custom'
    ? Math.max(1, Math.round(form.customRetentionHours || 1))
    : form.retentionChoice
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
  service.upstreams.push({ address: '', protocol: 'UDP', weight: 1 })
}

function removeUpstream(index) {
  service.upstreams.splice(index, 1)
}

async function loadAll() {
  try {
    const cfg = await fetchConfig()
    basic.dataDir = cfg.storage?.dataDir ?? 'data'
    basic.queryLogPath = cfg.logging?.queryLogPath ?? 'querylog'
    const hours = Number(cfg.logging?.retentionHours ?? 168)
    const preset = LOG_RETENTION_OPTIONS.find(o => o.value === hours)
    if (preset) {
      basic.retentionChoice = preset.value
    } else {
      basic.retentionChoice = 'custom'
      basic.customRetentionHours = hours
    }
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
      weight: Number(u.weight ?? 1)
    }))
    const strategy = String(cfg.upstream?.strategy ?? 'ROUND_ROBIN').toUpperCase()
    service.strategy = strategy === 'PARALLEL' ? 'PARALLEL' : 'ROUND_ROBIN'
    const cache = cfg.cache || {}
    service.cache.enabled = cache.enabled !== false
    service.cache.maxEntries = Number(cache.maxEntries ?? 100000)
    service.cache.defaultTtlSeconds = Number(cache.defaultTtlSeconds ?? 300)
    service.cache.negativeTtlSeconds = Number(cache.negativeTtlSeconds ?? 60)
    service.cache.minTtlSeconds = Number(cache.minTtlSeconds ?? 0)
    service.cache.maxTtlSeconds = Number(cache.maxTtlSeconds ?? 0)

    const server = cfg.server || {}
    protocol.udpEnabled = server.udpEnabled !== false
    protocol.udpPort = Number(server.udpPort ?? 53)
    const tcpPort = Number(server.tcpPort ?? 0)
    protocol.tcpEnabled = tcpPort > 0
    protocol.tcpPort = tcpPort > 0 ? tcpPort : 53
    protocol.secureEnabled = Boolean(server.dot?.enabled || server.doh?.enabled || server.doq?.enabled)
    protocol.hostname = server.hostname || ''
    protocol.minTlsVersion = server.tls?.minVersion || 'TLSv1.2'
    protocol.legacyRsaCompat = server.tls?.legacyRsaCompat === true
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

async function saveBasic() {
  const hours = retentionHoursOf(basic)
  const statsHours = statsHoursOf(basic)
  saving.basic = true
  try {
    await saveConfig({
      storage: { dataDir: basic.dataDir.trim() || 'data' },
      logging: {
        queryLogPath: basic.queryLogPath.trim() || 'querylog',
        retentionHours: hours,
        statsRetentionHours: statsHours
      }
    })
    ElMessage.success('基本设置已保存到配置文件' + (hours < 24 || statsHours < 24 ? '（不足 1 天按 1 天执行）' : ''))
  } catch (e) {
    console.error('[DNS控制台] 保存基本设置失败:', e)
    ElMessage.error('保存失败：' + e.message)
  } finally {
    saving.basic = false
  }
}

async function saveService() {
  const upstreams = service.upstreams
    .filter(u => (u.address || '').trim().length > 0)
    .map(u => ({
      address: u.address.trim(),
      protocol: String(u.protocol || 'UDP').toUpperCase(),
      weight: Math.max(1, Number(u.weight) || 1)
    }))
  if (upstreams.length === 0) {
    ElMessage.warning('至少需要添加一个上游 DNS 服务器')
    return
  }
  saving.service = true
  try {
    await saveConfig({
      upstreams,
      upstream: { strategy: service.strategy },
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

async function onLegacyRsaToggle(value) {
  if (!value) return
  try {
    await ElMessageBox.confirm(
      '开启后将允许 TLS_RSA_* 套件（无前向保密），并放宽 JDK 对 RSA 密钥交换的禁用限制；'
        + 'SSLv3/TLSv1/TLSv1.1 仍保持封杀。该开关需重启服务后完全生效，仅建议用于无法升级的老旧客户端。',
      '兼容老旧客户端',
      { type: 'warning', confirmButtonText: '确认开启', cancelButtonText: '取消' }
    )
  } catch {
    protocol.legacyRsaCompat = false
  }
}

function onMinTlsVersionChange(value) {
  if (value === 'TLSv1.3') {
    protocol.legacyRsaCompat = false
  }
}

async function saveProtocol() {
  const patch = {
    server: {
      udpEnabled: protocol.udpEnabled,
      udpPort: Number(protocol.udpPort) || 53,
      tcpPort: protocol.tcpEnabled ? (Number(protocol.tcpPort) || 53) : 0,
      hostname: (protocol.hostname || '').trim(),
      tls: {
        certFile: (protocol.certFile || '').trim(),
        keyFile: (protocol.keyFile || '').trim(),
        minVersion: protocol.minTlsVersion || 'TLSv1.2',
        legacyRsaCompat: protocol.minTlsVersion === 'TLSv1.3'
          ? false
          : Boolean(protocol.legacyRsaCompat)
      },
      dot: { enabled: protocol.secureEnabled, port: Number(protocol.dotPort) || 853 },
      doh: { enabled: protocol.secureEnabled, port: Number(protocol.dohPort) || 443 },
      doq: { enabled: protocol.secureEnabled, port: Number(protocol.doqPort) || 853 }
    }
  }
  saving.protocol = true
  try {
    await saveConfig(patch)
    ElMessage.success(protocol.legacyRsaCompat
      ? 'DNS 协议配置已保存：老旧客户端兼容将在重启服务后完全生效'
      : 'DNS 协议配置已保存到配置文件并立即生效')
  } catch (e) {
    console.error('[DNS控制台] 保存 DNS 协议失败:', e)
    ElMessage.error('保存失败：' + e.message)
  } finally {
    saving.protocol = false
  }
}

async function confirmClear(kind) {
  const isLog = kind === 'log'
  try {
    await ElMessageBox.confirm(
      isLog
        ? '将清空内存中的查询记录并删除磁盘 JSONL 日志文件，且不可恢复。确定继续？'
        : '将清零统计小时桶、累计计数与排行，并重置仪表盘指标计数器。确定继续？',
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

onMounted(loadAll)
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
  margin-bottom: 18px;
}
.section-select {
  width: 170px;
}
.settings-form {
  max-width: 920px;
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
.upstream-edit-table {
  width: 100%;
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