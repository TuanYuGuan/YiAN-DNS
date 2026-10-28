<template>
  <div class="app">
    <header class="header">
      <div class="logo">易安云网联<span>DNS网关控制台</span></div>
      <div class="header-right">
        <el-menu
          mode="horizontal"
          :default-active="activeNav"
          :ellipsis="false"
          class="nav-menu"
          @select="onNavSelect"
        >
          <el-menu-item index="status">
            状态
            <span class="status-badge" :class="online ? 'online' : 'error'">
              <span class="status-dot"></span>
              {{ online ? '运行中' : '连接异常' }}
            </span>
          </el-menu-item>
          <el-menu-item index="settings">设置</el-menu-item>
          <el-menu-item index="logs">查询日志</el-menu-item>
        </el-menu>
        <el-button size="small" class="logout-btn" @click="handleLogout">
          退出登录
        </el-button>
      </div>
    </header>

    <main class="dashboard">
      <template v-if="activeNav === 'status'">
        <el-row :gutter="20" class="card-row">
          <el-col :xs="24" :sm="12" :md="6" v-for="c in statCards" :key="c.title">
            <StatCard :title="c.title" :value="c.value" :color="c.color" :trend="c.trend" />
          </el-col>
        </el-row>

        <el-row :gutter="20" class="card-row">
          <el-col :xs="24" :md="12">
            <div class="panel">
              <div class="panel-title">请求域名排行 Top5</div>
              <ChartCard :option="topDomainsOption" height="300px" />
            </div>
          </el-col>
          <el-col :xs="24" :md="12">
            <div class="panel">
              <div class="panel-title">拦截域名排行 Top5</div>
              <ChartCard :option="topBlockedOption" height="300px" />
            </div>
          </el-col>
          <el-col :xs="24" :md="12">
            <div class="panel">
              <div class="panel-title">不同协议占比</div>
              <ChartCard :option="protocolsOption" height="300px" />
            </div>
          </el-col>
          <el-col :xs="24" :md="12">
            <div class="panel">
              <div class="panel-title">上游查询次数和时延</div>
              <ChartCard :option="upstreamOption" height="300px" />
            </div>
          </el-col>
        </el-row>

        <el-row :gutter="20" class="card-row">
          <el-col :xs="24">
            <div class="panel panel-auto">
              <div class="panel-title">连接状态</div>
              <div class="conn-grid">
                <div class="conn-item" v-for="c in connectionCards" :key="c.name">
                  <span class="conn-name">{{ c.name }}</span>
                  <span class="conn-count" :class="{ active: c.value > 0 }">{{ c.value }}</span>
                </div>
              </div>
            </div>
          </el-col>
        </el-row>
      </template>

      <template v-else-if="activeNav === 'settings'">
        <el-row :gutter="20" class="card-row">
          <el-col :xs="24" :md="12">
            <div class="panel panel-form">
              <div class="panel-title">数据存储</div>
              <el-form :model="settingsForm" label-width="140px" @submit.prevent>
                <el-form-item label="数据目录">
                  <el-input v-model="settingsForm.dataDir" placeholder="data（相对 Jar 目录）" />
                  <div class="form-tip">相对路径以 Jar 包所在目录为基准，默认 data；也可填绝对路径</div>
                </el-form-item>
                <el-form-item label="查询日志路径">
                  <el-input v-model="settingsForm.queryLogPath" placeholder="querylog（相对数据目录）" />
                  <div class="form-tip">相对数据目录的子目录；绝对路径则直接使用</div>
                </el-form-item>
                <el-form-item label="日志保留时长">
                  <el-select v-model="settingsForm.retentionChoice" class="retention-select">
                    <el-option v-for="o in retentionOptions" :key="o.value" :label="o.label" :value="o.value" />
                    <el-option label="自定义" value="custom" />
                  </el-select>
                  <el-input-number
                    v-if="settingsForm.retentionChoice === 'custom'"
                    v-model="settingsForm.customRetentionHours"
                    :min="1" :max="8760" controls-position="right"
                    class="custom-retention"
                  />
                  <span v-if="settingsForm.retentionChoice === 'custom'" class="retention-hint">
                    小时（{{ formatRetention(settingsForm.customRetentionHours) }}）
                  </span>
                </el-form-item>
                <el-form-item>
                  <el-button type="primary" :loading="settingsSaving" @click="saveSettings">
                    保存配置
                  </el-button>
                  <el-button @click="loadSettings">重置</el-button>
                </el-form-item>
              </el-form>
            </div>
          </el-col>
          <el-col :xs="24" :md="12">
            <div class="panel panel-form">
              <div class="panel-title">说明</div>
              <ul class="settings-notes">
                <li>保留时长统一以小时写入配置文件（24=1天、168=7天、720=30天、2160=90天）。</li>
                <li>不足 1 天按 1 天显示；1-29 天整数天按"N 天"显示；≥30 天按天显示。</li>
                <li>存储目录与日志路径修改在下次重启后完全生效。</li>
                <li>配置校验失败时返回字段级错误，当前配置保持不变。</li>
              </ul>
            </div>
          </el-col>
        </el-row>
      </template>

      <el-empty v-else description="查询日志页面（开发中）" />
    </main>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import * as echarts from 'echarts'
import { ElMessage } from 'element-plus'
import StatCard from './StatCard.vue'
import ChartCard from './ChartCard.vue'
import { request, clearToken } from '../api/http.js'

const emit = defineEmits(['logout'])

const activeNav = ref('status')
const online = ref(false)
const metrics = reactive({
  qps: { value: 0, trend: [] },
  queries: { value: 0, trend: [] },
  blocked: { value: 0, trend: [] },
  hitRate: { value: 0, trend: [] },
  topDomains: [],
  topBlocked: [],
  protocols: [],
  upstream: { labels: [], counts: [], latencies: [] }
})
const connections = reactive({ TCP: 0, DoT: 0, DoH: 0, totalActive: 0 })
const retentionOptions = [
  { label: '1 天', value: 24 },
  { label: '7 天', value: 168 },
  { label: '30 天', value: 720 },
  { label: '90 天', value: 2160 }
]
const settingsForm = reactive({
  dataDir: 'data',
  queryLogPath: 'querylog',
  retentionChoice: 168,
  customRetentionHours: 24
})
const settingsSaving = ref(false)
let timer = null

const fmt = n => Number(n).toLocaleString('zh-CN')

const statCards = computed(() => [
  { title: '当前 QPS', value: fmt(metrics.qps.value), color: '#3b82f6', trend: metrics.qps.trend },
  { title: 'DNS 查询次数', value: fmt(metrics.queries.value), color: '#8b5cf6', trend: metrics.queries.trend },
  { title: '拦截的 DNS 查询次数', value: fmt(metrics.blocked.value), color: '#ef4444', trend: metrics.blocked.trend },
  { title: '缓存命中率', value: Number(metrics.hitRate.value).toFixed(1) + '%', color: '#10b981', trend: metrics.hitRate.trend }
])

const connectionCards = computed(() => [
  { name: 'TCP 活跃连接', value: connections.TCP || 0 },
  { name: 'DoT 活跃连接', value: connections.DoT || 0 },
  { name: 'DoH 活跃连接', value: connections.DoH || 0 },
  { name: '总活跃连接', value: connections.totalActive || 0 }
])

function formatRetention(hours) {
  const h = Math.max(1, Number(hours) || 1)
  if (h < 24) return '1 天'
  if (h >= 720) {
    if (h % 24 === 0) return (h / 24) + ' 天'
    return (h / 24).toFixed(1) + ' 天'
  }
  const days = Math.floor(h / 24)
  const rest = h % 24
  return rest === 0 ? days + ' 天' : days + ' 天 ' + rest + ' 小时'
}

const barOption = (rows, colorStops) => ({
  tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
  grid: { left: 150, right: 24, top: 12, bottom: 24 },
  xAxis: { type: 'value', splitLine: { lineStyle: { type: 'dashed', color: '#e2e8f0' } } },
  yAxis: {
    type: 'category',
    data: rows.map(r => r.name).reverse(),
    axisTick: { show: false },
    axisLine: { show: false },
    axisLabel: { color: '#475569', width: 132, overflow: 'truncate' }
  },
  series: [
    {
      type: 'bar',
      data: rows.map(r => r.value).reverse(),
      barWidth: 14,
      itemStyle: {
        borderRadius: 7,
        color: new echarts.graphic.LinearGradient(0, 0, 1, 0, colorStops)
      }
    }
  ]
})

const topDomainsOption = computed(() =>
  barOption(metrics.topDomains, [
    { offset: 0, color: '#93c5fd' },
    { offset: 1, color: '#2563eb' }
  ])
)

const topBlockedOption = computed(() =>
  barOption(metrics.topBlocked, [
    { offset: 0, color: '#fca5a5' },
    { offset: 1, color: '#dc2626' }
  ])
)

const protocolColors = ['#3b82f6', '#8b5cf6', '#10b981', '#f59e0b', '#ef4444']
const protocolsOption = computed(() => ({
  tooltip: { trigger: 'item', formatter: '{b}: {c}（{d}%）' },
  legend: { bottom: 4, itemWidth: 12, itemHeight: 12, textStyle: { color: '#475569' } },
  series: [
    {
      type: 'pie',
      radius: ['45%', '70%'],
      center: ['50%', '44%'],
      data: metrics.protocols.map((p, i) => ({ ...p, itemStyle: { color: p.color || protocolColors[i % protocolColors.length] } })),
      label: { show: false },
      emphasis: {
        label: { show: true, fontWeight: 'bold', fontSize: 14 },
        itemStyle: { shadowBlur: 10, shadowColor: 'rgba(0,0,0,0.2)' }
      },
      itemStyle: { borderColor: '#fff', borderWidth: 2 }
    }
  ]
}))

const upstreamOption = computed(() => ({
  tooltip: { trigger: 'axis' },
  legend: { top: 4, textStyle: { color: '#475569' } },
  grid: { left: 56, right: 56, top: 44, bottom: 28 },
  xAxis: {
    type: 'category',
    data: metrics.upstream.labels,
    axisLabel: { color: '#64748b' },
    axisLine: { lineStyle: { color: '#cbd5e1' } }
  },
  yAxis: [
    {
      type: 'value',
      name: '次数',
      splitLine: { lineStyle: { type: 'dashed', color: '#e2e8f0' } },
      axisLabel: { color: '#64748b' },
      nameTextStyle: { color: '#94a3b8' }
    },
    {
      type: 'value',
      name: '时延(ms)',
      splitLine: { show: false },
      axisLabel: { color: '#64748b' },
      nameTextStyle: { color: '#94a3b8' }
    }
  ],
  series: [
    {
      name: '上游查询次数',
      type: 'line',
      smooth: true,
      symbol: 'none',
      data: metrics.upstream.counts,
      lineStyle: { width: 2, color: '#3b82f6' },
      areaStyle: {
        color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
          { offset: 0, color: 'rgba(59,130,246,0.35)' },
          { offset: 1, color: 'rgba(59,130,246,0.02)' }
        ])
      }
    },
    {
      name: '平均时延',
      type: 'line',
      smooth: true,
      symbol: 'none',
      yAxisIndex: 1,
      data: metrics.upstream.latencies,
      lineStyle: { width: 2, color: '#f59e0b' }
    }
  ]
}))

const finiteNumber = (...candidates) =>
  candidates.find(v => typeof v === 'number' && Number.isFinite(v))

function pushTrend(key, value) {
  if (typeof value !== 'number' || !Number.isFinite(value)) return
  const trend = metrics[key].trend
  metrics[key].trend = [...trend.slice(1), value]
}

function applyMetrics(data) {
  if (!data || typeof data !== 'object') return
  const counters = data.counters || {}
  const stats = data.stats || {}

  const qps = finiteNumber(data.qps, counters['dns.qps'], counters.qps)
  if (qps != null) {
    metrics.qps.value = Math.round(qps)
    pushTrend('qps', metrics.qps.value)
  }

  const total = finiteNumber(data.totalQueries, counters['dns.query.total'], counters.queryTotal, stats.total, stats.total24h)
  if (total != null) {
    metrics.queries.value = Math.round(total)
    pushTrend('queries', metrics.queries.value)
  }

  const blocked = finiteNumber(data.blockedQueries, counters['dns.query.blocked'], counters.blocked, stats.blocked, stats.blocked24h)
  if (blocked != null) {
    metrics.blocked.value = Math.round(blocked)
    pushTrend('blocked', metrics.blocked.value)
  }

  let hitRate = finiteNumber(data.cacheHitRate, stats.cacheHitRate, stats.hitRate)
  if (hitRate != null) {
    if (hitRate <= 1) hitRate = +(hitRate * 100).toFixed(1)
    metrics.hitRate.value = hitRate
    pushTrend('hitRate', hitRate)
  }

  const latency = finiteNumber(data.upstreamAvgLatencyMs, data.avgLatencyMs, counters['dns.upstream.latency.avg'])
  if (latency != null) {
    metrics.upstream = { ...metrics.upstream, latencies: [...metrics.upstream.latencies.slice(-29), latency] }
  }

  const upstreamCounts = finiteNumber(data.upstreamQueries, counters['dns.upstream.queries'])
  if (upstreamCounts != null) {
    metrics.upstream = { ...metrics.upstream, counts: [...metrics.upstream.counts.slice(-29), upstreamCounts] }
  }
  if (metrics.upstream.counts.length > metrics.upstream.labels.length) {
    const now = new Date()
    const label = [now.getHours(), now.getMinutes(), now.getSeconds()]
      .map(v => String(v).padStart(2, '0')).join(':')
    metrics.upstream = { ...metrics.upstream, labels: [...metrics.upstream.labels.slice(-29), label] }
  }

  if (Array.isArray(data.protocols)) {
    metrics.protocols = data.protocols.map(p => ({
      name: p.name ?? p.protocol,
      value: Number(p.value ?? p.count ?? 0),
      color: p.color
    }))
  }
}

function toTopRows(list) {
  return list.slice(0, 5).map(d => ({
    name: d.qname ?? d.domain ?? d.name ?? '',
    value: Number(d.count ?? d.value ?? 0)
  }))
}

function applyStats(data) {
  if (!data || typeof data !== 'object') return
  if (Array.isArray(data.topDomains)) {
    metrics.topDomains = toTopRows(data.topDomains)
  }
  const blockedList = data.blockedDomains ?? data.topBlockedDomains ?? data.topBlocked
  if (Array.isArray(blockedList)) {
    metrics.topBlocked = toTopRows(blockedList)
  }
}

async function fetchData() {
  try {
    const [metricsData, statsData, , connData] = await Promise.all([
      request('/api/metrics'),
      request('/api/stats?topN=5'),
      request('/api/status'),
      request('/api/connections')
    ])
    applyMetrics(metricsData)
    applyStats(statsData)
    if (connData && typeof connData === 'object') {
      connections.TCP = Number(connData.active?.TCP || 0)
      connections.DoT = Number(connData.active?.DoT || 0)
      connections.DoH = Number(connData.active?.DoH || 0)
      connections.totalActive = Number(connData.totalActive || 0)
    }
    online.value = true
  } catch (e) {
    console.error('[DNS控制台] fetchData 失败，保留最后一次成功数据:', e)
    online.value = false
  }
}

async function handleLogout() {
  try {
    await request('/api/auth/logout', { method: 'POST' })
  } catch (e) {
    console.warn('[DNS控制台] logout 接口调用失败，仍执行本地登出:', e)
  }
  clearToken()
  emit('logout')
}

async function fetchQueryLogs(limit = 100) {
  return request(`/api/queries?limit=${limit}`)
}

async function addRule(content, group = 'blocklist') {
  return request('/api/rules', {
    method: 'POST',
    body: JSON.stringify({ content, group })
  })
}

async function fetchPlugins() {
  return request('/api/plugins')
}

async function fetchConfig() {
  return request('/api/config')
}

async function updateConfig(patch) {
  return request('/api/config', {
    method: 'PUT',
    body: JSON.stringify(patch)
  })
}

async function loadSettings() {
  try {
    const cfg = await fetchConfig()
    settingsForm.dataDir = cfg.storage?.dataDir ?? 'data'
    settingsForm.queryLogPath = cfg.logging?.queryLogPath ?? 'querylog'
    const hours = Number(cfg.logging?.retentionHours ?? 168)
    const preset = retentionOptions.find(o => o.value === hours)
    if (preset) {
      settingsForm.retentionChoice = preset.value
    } else {
      settingsForm.retentionChoice = 'custom'
      settingsForm.customRetentionHours = hours
    }
  } catch (e) {
    console.warn('[DNS控制台] 加载配置失败:', e)
  }
}

async function saveSettings() {
  const hours = settingsForm.retentionChoice === 'custom'
    ? Math.max(1, Math.round(settingsForm.customRetentionHours || 1))
    : settingsForm.retentionChoice
  settingsSaving.value = true
  try {
    await updateConfig({
      storage: { dataDir: settingsForm.dataDir },
      logging: { queryLogPath: settingsForm.queryLogPath, retentionHours: hours }
    })
    ElMessage.success('配置已保存' + (hours < 24 ? '（保留时长不足 1 天按 1 天执行）' : ''))
  } catch (e) {
    console.error('[DNS控制台] 保存配置失败:', e)
    ElMessage.error('配置保存失败：' + e.message)
  } finally {
    settingsSaving.value = false
  }
}

function onNavSelect(index) {
  activeNav.value = index
  if (index === 'settings') {
    loadSettings()
  }
}

onMounted(() => {
  fetchData()
  timer = setInterval(fetchData, 3000)
})

onBeforeUnmount(() => {
  if (timer) {
    clearInterval(timer)
    timer = null
  }
})
</script>


<style scoped>
.app {
  min-height: 100vh;
  display: flex;
  flex-direction: column;
}
.header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 24px;
  background: #fff;
  border-bottom: 1px solid #eef2f7;
  height: 60px;
  flex-shrink: 0;
}
.logo {
  font-size: 17px;
  font-weight: 700;
  color: #0f172a;
}
.logo span {
  color: #3b82f6;
}
.header-right {
  display: flex;
  align-items: center;
  gap: 16px;
}
.nav-menu {
  border-bottom: none !important;
}
.logout-btn {
  flex-shrink: 0;
}
.status-badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  margin-left: 10px;
  padding: 2px 10px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 500;
  line-height: 1.6;
}
.status-badge.online {
  color: #16a34a;
  background: #dcfce7;
}
.status-badge.error {
  color: #dc2626;
  background: #fee2e2;
}
.status-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
}
.status-badge.online .status-dot {
  background: #22c55e;
  animation: breathe 2s ease-in-out infinite;
}
.status-badge.error .status-dot {
  background: #ef4444;
}
@keyframes breathe {
  0%,
  100% {
    box-shadow: 0 0 0 0 rgba(34, 197, 94, 0.55);
  }
  50% {
    box-shadow: 0 0 0 5px rgba(34, 197, 94, 0);
  }
}
.dashboard {
  flex: 1;
  width: 100%;
  max-width: 1400px;
  margin: 0 auto;
  padding: 24px;
  overflow-x: hidden;
}
.card-row {
  margin-bottom: 4px;
}
.card-row .el-col {
  margin-bottom: 20px;
}
.panel {
  background: #fff;
  border: 1px solid #eef2f7;
  border-radius: 12px;
  padding: 18px 20px;
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.06);
  height: 356px;
}
.panel-title {
  font-size: 14px;
  font-weight: 600;
  color: #334155;
  margin-bottom: 8px;
}
.panel-auto {
  height: auto;
}
.conn-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 12px;
  padding: 8px 0 4px;
}
.conn-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 12px 16px;
  background: #f8fafc;
  border: 1px solid #eef2f7;
  border-radius: 8px;
}
.conn-name {
  font-size: 13px;
  color: #64748b;
}
.conn-count {
  font-size: 20px;
  font-weight: 700;
  color: #94a3b8;
  font-variant-numeric: tabular-nums;
}
.conn-count.active {
  color: #3b82f6;
}
.panel-form {
  height: auto;
  min-height: 300px;
}
.form-tip {
  font-size: 12px;
  color: #94a3b8;
  line-height: 1.5;
  margin-top: 4px;
}
.retention-select {
  width: 160px;
  margin-right: 12px;
}
.custom-retention {
  width: 160px;
}
.retention-hint {
  font-size: 12px;
  color: #64748b;
  margin-left: 8px;
}
.settings-notes {
  margin: 4px 0 0;
  padding-left: 18px;
  color: #64748b;
  font-size: 13px;
  line-height: 2;
}
</style>