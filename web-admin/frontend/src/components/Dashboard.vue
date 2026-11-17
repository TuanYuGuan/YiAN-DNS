<template>
  <div class="app">
    <header class="header">
      <div class="logo">易安云网联<span>DNS网关系统(YiANDNS)控制台</span></div>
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
              <el-table
                :data="metrics.upstreams"
                size="small"
                height="240"
                empty-text="暂无上游数据"
                class="upstream-table"
                :default-sort="{ prop: 'queries', order: 'descending' }"
              >
                <el-table-column prop="server" label="上游服务器" min-width="140" show-overflow-tooltip />
                <el-table-column prop="queries" label="尝试次数" width="100" align="right" sortable />
                <el-table-column prop="failures" label="失败次数" width="100" align="right" sortable>
                  <template #default="{ row }">
                    <span :class="{ 'upstream-failures': Number(row.failures) > 0 }">
                      {{ row.failures }}
                    </span>
                  </template>
                </el-table-column>
                <el-table-column prop="avgLatencyMs" label="响应时间" width="110" align="right" sortable>
                  <template #default="{ row }">
                    <span
                      :class="{ 'upstream-no-sample': Number(row.avgLatencyMs) < 0 }"
                      :title="Number(row.avgLatencyMs) < 0 ? '该上游暂无成功响应，全部尝试均已失败' : ''"
                    >{{ formatLatency(row.avgLatencyMs) }}</span>
                  </template>
                </el-table-column>
              </el-table>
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

      <SettingsPanel v-else-if="activeNav === 'settings'" />

      <QuerySettings v-else />
    </main>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import * as echarts from 'echarts'
import { ElMessage } from 'element-plus'
import StatCard from './StatCard.vue'
import ChartCard from './ChartCard.vue'
import QuerySettings from './QuerySettings.vue'
import SettingsPanel from './SettingsPanel.vue'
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
  upstreams: []
})
const connections = reactive({ TCP: 0, DoT: 0, DoH: 0, YiANLink: 0, totalActive: 0 })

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
  { name: 'YiANLink 连接', value: connections.YiANLink || 0 },
  { name: '总活跃连接', value: connections.totalActive || 0 }
])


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

const protocolColors = ['#3b82f6', '#8b5cf6', '#10b981', '#f59e0b', '#ef4444', '#14b8a6']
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


const finiteNumber = (...candidates) =>
  candidates.find(v => typeof v === 'number' && Number.isFinite(v))

function formatLatency(value) {
  const n = Number(value)
  // -1 = 后端明确表示“没有任何成功响应样本”，与真实的 0.0ms 区分开
  if (!Number.isFinite(n) || n < 0) return '—'
  return `${n.toFixed(1)} ms`
}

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

  if (Array.isArray(data.upstreams)) {
    metrics.upstreams = data.upstreams.map(u => ({
      server: u.server || u.address || '-',
      queries: Number(u.queries ?? 0),
      failures: Number(u.failures ?? 0),
      // 后端无成功样本时返回 -1；兼容旧后端缺字段的情况，同样显示为“无样本”
      avgLatencyMs: u.avgLatencyMs == null ? -1 : Number(u.avgLatencyMs)
    }))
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
      connections.YiANLink = Number(connData.active?.YIANLINK || connData.yianLinkConnections || 0)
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

function onNavSelect(index) {
  activeNav.value = index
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
.upstream-table :deep(.el-table__cell) {
  height: 40px;
  padding: 0;
}
.upstream-table :deep(.el-table__header-wrapper) {
  flex-shrink: 0;
}
.upstream-failures {
  color: #f56c6c;
  font-weight: 600;
}
.upstream-no-sample {
  color: #909399;
}
</style>