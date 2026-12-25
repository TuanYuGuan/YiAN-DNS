<template>
  <div class="app">
    <aside class="sidebar">
      <!-- 左上品牌文字：仅移除 Yi 图标，文字保留；品牌括注字样全站不出现 -->
      <div class="sidebar-logo">
        <div class="logo-text">
          <div class="logo-name">易安云网联</div>
          <div class="logo-sub">DNS网关系统</div>
        </div>
      </div>

      <div class="sidebar-status" :class="online ? 'online' : 'error'">
        <span class="status-dot"></span>
        <span class="status-text">{{ online ? '运行中' : '连接异常' }}</span>
      </div>

      <!-- 左侧纵栏：设置改为二级菜单，点击标题整栏展开分区 -->
      <el-menu
        :default-active="activeNav"
        :default-openeds="['settings']"
        :ellipsis="false"
        class="sidebar-menu"
        @select="onNavSelect"
      >
        <el-menu-item index="status">
          <el-icon><Histogram /></el-icon>
          <span>状态</span>
        </el-menu-item>
          <el-sub-menu index="settings">
            <template #title>
              <el-icon><Setting /></el-icon>
              <span>设置</span>
            </template>
            <el-menu-item index="settings:basic">基本设置</el-menu-item>
            <el-menu-item index="settings:service">DNS 服务</el-menu-item>
            <el-menu-item index="settings:rules">管控规则</el-menu-item>

          </el-sub-menu>
          <el-menu-item index="zones">
            <el-icon><Location /></el-icon>
            <span>Zone 区</span>
          </el-menu-item>
          <el-menu-item index="api-settings">
            <el-icon><Connection /></el-icon>
            <span>API 设置</span>
          </el-menu-item>
          <!-- AI Engine 一级菜单（v1.2.0-Beta.1 导航重构：自「设置」子项提升，
               置于「API 设置」与「综合日志」之间） -->
          <el-menu-item index="ai-engine">
            <el-icon><MagicStick /></el-icon>
            <span>AI Engine</span>
          </el-menu-item>
          <el-menu-item index="logs">
            <el-icon><Document /></el-icon>
            <span>综合日志</span>
          </el-menu-item>
          <el-menu-item index="log-board">
            <el-icon><DataBoard /></el-icon>
            <span>查询日志</span>
          </el-menu-item>

      </el-menu>

      <div class="sidebar-footer">
        <el-button size="small" class="logout-btn" @click="handleLogout">
          退出登录
        </el-button>
      </div>
    </aside>

    <!-- 首页仪表盘保留 24px 主区边距；功能页由 .page-wrapper 自行提供留白，
         避免 24px + 24px 双重缩进（仅布局类切换，不动业务逻辑） -->
    <main class="dashboard" :class="{ 'dashboard--flush': activeNav !== 'status' }">
      <div class="dashboard-inner">
        <template v-if="activeNav === 'status'">
          <el-row :gutter="20" class="card-row">
            <el-col :xs="24" :sm="12" :md="6" v-for="c in statCards" :key="c.title">
              <StatCard
                :title="c.title"
                :value="c.value"
                :color="c.color"
                :trend="c.trend"
                :trend-start-seconds="c.trendStartSeconds"
                :trend-step-seconds="c.trendStepSeconds"
                :trend-unit="c.trendUnit"
                :trend-label="c.trendLabel"
                :trend-smooth="c.trendSmooth"
                :trend-min="c.trendMin"
                :trend-max="c.trendMax"
                :trend2="c.trend2"
                :trend2-label="c.trend2Label"
                :trend2-color="c.trend2Color"
              />
            </el-col>
          </el-row>

          <!-- 第二排：性能与质量指标（峰值 QPS / P 分位 / 解析失败），与第一排同卡片风格 -->
          <el-row :gutter="20" class="card-row">
            <el-col :xs="24" :sm="12" :md="6" v-for="c in performanceCards" :key="c.title">
              <StatCard
                :title="c.title"
                :value="c.value"
                :color="c.color"
                :trend="c.trend"
                :trend-start-seconds="c.trendStartSeconds"
                :trend-step-seconds="c.trendStepSeconds"
                :trend-unit="c.trendUnit"
                :trend-label="c.trendLabel"
                :trend-smooth="c.trendSmooth"
                :trend-min="c.trendMin"
                :trend-max="c.trendMax"
                :trend2="c.trend2"
                :trend2-label="c.trend2Label"
                :trend2-color="c.trend2Color"
              />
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

          <!-- 流量看板区块（fragment 组件）：客户端 IP Top5 + 真实 vs 预测对比。
               必须包在 el-row(flex) 容器内，两个 :md=12 的 el-col 才会与上方
               「请求域名排行 / 拦截域名排行」同栅格并排；缺 el-row 会退化为上下并列。 -->
          <el-row :gutter="20" class="card-row">
            <DashboardMetrics />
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

        <SettingsPanel v-else-if="activeNav.startsWith('settings:')" v-model:section="settingsSection" :current-role="currentRole" />

        <ZoneSettings v-else-if="activeNav === 'zones'" />

        <ApiSettings v-else-if="activeNav === 'api-settings'" />

        <!-- AI Engine 一级页（AI 设置 / C2·隧道威胁 / DGA 威胁三页签） -->
        <AiEngine v-else-if="activeNav === 'ai-engine'" />

        <DashboardLogs v-else-if="activeNav === 'log-board'" />


        <LogSettings v-else />
      </div>
    </main>

    <!-- 首次登录强制修改默认密码（后端开启强制闸门，未改前无法访问其它接口） -->
    <el-dialog
      v-model="cpVisible"
      title="首次登录必须修改默认密码"
      width="420px"
      :close-on-click-modal="false"
      :close-on-press-escape="false"
      :show-close="false"
    >
      <el-form label-width="100px">
        <el-form-item label="原密码">
          <el-input v-model="cpForm.oldPassword" type="password" show-password />
        </el-form-item>
        <el-form-item label="新密码">
          <el-input v-model="cpForm.newPassword" type="password" show-password placeholder="至少 6 位" />
        </el-form-item>
        <el-form-item label="确认新密码">
          <el-input v-model="cpForm.confirm" type="password" show-password />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button type="primary" :loading="cpSaving" @click="submitChangePassword">提交</el-button>
      </template>
    </el-dialog>

    <!-- 首次登录遥测隐私说明（按实例只弹一次；与强制改密互斥） -->
    <el-dialog
      v-model="telemetryNoticeVisible"
      title="遥测与隐私说明（首次告知）"
      width="560px"
      :close-on-click-modal="false"
      :close-on-press-escape="false"
      :show-close="false"
    >
      <p class="privacy-intro">
        为改进网关稳定性与性能，YiANDNS 默认开启匿名遥测（当前状态：{{ telemetryNoticeEnabled ? '开启' : '关闭' }}），每 15 分钟上报一次最小聚合指标：
      </p>
      <ul class="privacy-list">
        <li><b>上报</b>：客户端版本、JVM 版本、设备码（物理网卡 MAC 与系统特征 SHA-256 前 32 位，不含明文）、解析总次数、拦截总次数、峰值 QPS、延迟 P50/P95/P99/P999、运行时长与上报时间。</li>
        <li><b>不上报</b>：查询域名、客户端 IP、明文 MAC / 主机名、DNS 报文内容。</li>
        <li><b>如何关闭</b>：进入「API 设置 → 授权状态 → 允许遥测」，关闭后立即停止采集与上报，无需重启。</li>
      </ul>
      <p class="privacy-policy">
        完整政策：<a
          href="https://www.yiancloud.com.cn/yiandns-rivacy"
          target="_blank"
          rel="noopener noreferrer"
        >软件隐私政策</a>
      </p>
      <template #footer>
        <el-button
          type="primary"
          :loading="telemetryNoticeSaving"
          @click="confirmTelemetryNotice"
        >我已了解，继续</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount, markRaw, provide } from 'vue'
import * as echarts from 'echarts'
import { ElMessage } from 'element-plus'
import { Histogram, Setting, Document, Connection, Location, DataBoard, TrendCharts, MagicStick } from '@element-plus/icons-vue'
import StatCard from './StatCard.vue'
import ChartCard from './ChartCard.vue'
import LogSettings from './LogSettings.vue'
import DashboardLogs from './DashboardLogs.vue'
import DashboardMetrics from './DashboardMetrics.vue'
import SettingsPanel from './SettingsPanel.vue'
import ApiSettings from './ApiSettings.vue'
import AiEngine from './AiEngine.vue'
import ZoneSettings from './ZoneSettings.vue'
import { request, clearToken } from '../api/http.js'
import { changePassword, fetchMe } from '../api/auth.js'
import { fetchLicenseStatus, markTelemetryNoticeSeen } from '../api/license.js'

const emit = defineEmits(['logout'])

// 侧边栏菜单 index 约定：status / settings:<分区> / zones / api-settings / logs / log-board
const activeNav = ref('status')
// 设置分区（basic/service/rules/protocol），由左侧纵栏二级菜单驱动
const settingsSection = ref('basic')
const online = ref(false)
// 当前登录用户角色（用于按角色隐藏「用户与权限」页签）与首次登录强制改密
const currentRole = ref('')
// 当前用户各资源面有效权限（me.permissions；子组件 inject 后按面控制写按钮）
const permissions = ref({})
provide('permissions', permissions)
const cpVisible = ref(false)
const cpSaving = ref(false)
const cpForm = reactive({ oldPassword: '', newPassword: '', confirm: '' })
// 首次登录隐私说明：与强制改密弹窗互斥，按实例确认后不再重复弹
const telemetryNoticeVisible = ref(false)
const telemetryNoticeSaving = ref(false)
const telemetryNoticeEnabled = ref(true)
let telemetryNoticeChecked = false
// 仅保存卡片数值（value）；折线一律来自后端序列，不再维护本地 sparkline
const metrics = reactive({
  qps: { value: 0 },
  queries: { value: 0 },
  blocked: { value: 0 },
  hitRate: { value: 0 },
  topDomains: [],
  topBlocked: [],
  protocols: [],
  upstreams: []
})
const connections = reactive({ TCP: 0, DoT: 0, DoH: 0, YiANLink: 0, totalActive: 0 })

// 历史曲线（/api/metrics/history，30 秒刷新）：
// 查询/拦截/失败/峰值/缓存命中率均为小时级 12 点（单小时指标，intervalSeconds=3600）。
// 当前 QPS 与 P 分位不走此接口——它们是 5 秒粒度实时序列，由 performance 接口提供。
const history = reactive({
  loaded: false,
  queries: [],
  queriesStart: 0,
  queriesStep: 3600,
  blocked: [],
  blockedStart: 0,
  blockedStep: 3600,
  cache: [],
  cacheStart: 0,
  cacheStep: 3600,
  failures: [],
  failuresStart: 0,
  failuresStep: 3600,
  peakQps: [],
  peakQpsStart: 0,
  peakQpsStep: 3600
})

// 实时指标（/api/metrics/performance，5 秒刷新）：
// series = 后端 5 秒粒度 60 点（最近 5 分钟）；空采样点保留 null（折线断点、悬停显示 null）。
// 失败卡片值用 lifetime（启动至今累计，与 dns.query.total 同为单调累加），不用会归零的窗口 total。
// 峰值卡片值用 peakQps.lifetime（启动至今最高 60 秒窗口平均 QPS，单调不减、永不下降）。
const perf = reactive({
  hasLatency: false,
  peakQps: { lifetime: 0 },
  p50: 0,
  p95: 0,
  p99: 0,
  p999: 0,
  failures: { total: 0, currentHour: 0, lifetime: 0, rate: 0 },
  seriesLoaded: false,
  seriesStart: 0,
  seriesStep: 5,
  qpsTrend: [],
  p50Trend: [],
  p95Trend: [],
  p99Trend: [],
  p999Trend: []
})

let timer = null
let perfTimer = null
let historyTimer = null

const fmt = n => Number(n).toLocaleString('zh-CN')

// 小时级序列选择器（查询/拦截/失败/峰值/缓存命中率）：
// 优先后端 12 小时历史；未加载时返回空数组（首屏 fetchHistory 立即触发，空窗极短）。
function hourlySeries(key, options) {
  const loaded = history.loaded && Array.isArray(history[key]) && history[key].length > 0
  return {
    trend: loaded ? history[key] : [],
    trendStartSeconds: loaded ? history[`${key}Start`] : 0,
    trendStepSeconds: loaded ? history[`${key}Step`] : 0,
    trendUnit: options.unit,
    trendLabel: options.label,
    trendSmooth: options.smooth !== false,
    trendMin: options.min == null ? null : options.min,
    trendMax: options.max == null ? null : options.max
  }
}

// 5 秒粒度实时序列选择器（当前 QPS、P 分位）：来自 performance 接口的 60 点 / 5 分钟。
function realtimeSeries(pointsKey, options) {
  return {
    trend: perf[pointsKey],
    trendStartSeconds: perf.seriesLoaded ? perf.seriesStart : 0,
    trendStepSeconds: perf.seriesLoaded ? perf.seriesStep : 0,
    trendUnit: options.unit,
    trendLabel: options.label,
    trendSmooth: options.smooth === true,
    trendMin: options.min == null ? null : options.min,
    trendMax: options.max == null ? null : options.max
  }
}

const statCards = computed(() => [
  {
    title: '当前 QPS',
    value: fmt(metrics.qps.value),
    color: '#3b82f6',
    // 每 5 秒一个点、共 5 分钟（60 点）；空采样点为 null，悬停显示 null
    ...realtimeSeries('qpsTrend', { unit: ' QPS', label: '每秒查询数' })
  },
  {
    title: 'DNS 查询次数',
    value: fmt(metrics.queries.value),
    color: '#8b5cf6',
    ...hourlySeries('queries', { unit: ' 次', label: '本小时查询量', smooth: false })
  },
  {
    title: '拦截的 DNS 查询次数',
    value: fmt(metrics.blocked.value),
    color: '#ef4444',
    ...hourlySeries('blocked', { unit: ' 次', label: '本小时拦截量', smooth: false })
  },
  {
    title: '缓存命中率',
    value: Number(metrics.hitRate.value).toFixed(1) + '%',
    color: '#10b981',
    ...hourlySeries('cache', { unit: '%', label: '单小时命中率', min: 0, max: 100 })
  }
])

// 格式化毫秒：无样本（-1）显示 “—”，与真实的 0ms 区分。
function formatMs(value) {
  return perf.hasLatency && Number.isFinite(value) && value >= 0
    ? `${Math.round(value)}ms`
    : '—'
}

// 失败率显示：rate 为 0~1 小数；示例 18 / 3600000 → 0.0005%。
function formatFailureRate(rate) {
  const percent = Number(rate) * 100
  if (!Number.isFinite(percent) || percent <= 0) return '0%'
  const digits = percent < 0.0001 ? 6 : 4
  const text = percent.toFixed(digits).replace(/0+$/, '').replace(/\.$/, '')
  return `${text}%`
}

// P99 超 80ms 橙色；P999 超 150ms 或失败率超 0.1% 红色。
function latencyToneColor() {
  if (perf.p999 > 150) return '#ef4444'
  if (perf.p99 > 80) return '#f59e0b'
  return '#8b5cf6'
}

const performanceCards = computed(() => [
  {
    title: '峰值 QPS',
    // 卡片值 = 启动至今峰值（单调不减、永不下降）；小时折线 = 近 12 小时每小时峰值
    value: fmt(Math.round(perf.peakQps.lifetime)),
    color: '#3b82f6',
    // 小时折线：单小时峰值（60 秒窗口平均的最大值），12 点 / 12 小时
    ...hourlySeries('peakQps', { unit: ' QPS', label: '单小时峰值 QPS', smooth: false })
  },
  {
    title: 'P50 / P95 延迟',
    value: `${formatMs(perf.p50)} / ${formatMs(perf.p95)}`,
    color: '#10b981',
    // 5 秒折线画两条：P50 与 P95 各一条，双值卡两条线都显示
    ...realtimeSeries('p50Trend', { unit: 'ms', label: 'P50' }),
    trend2: perf.p95Trend,
    trend2Label: 'P95',
    trend2Color: '#3b82f6'
  },
  {
    title: 'P99 / P999 延迟',
    value: `${formatMs(perf.p99)} / ${formatMs(perf.p999)}`,
    color: latencyToneColor(),
    ...realtimeSeries('p99Trend', { unit: 'ms', label: 'P99' }),
    trend2: perf.p999Trend,
    trend2Label: 'P999',
    trend2Color: '#ef4444'
  },
  {
    title: '解析失败次数',
    // 卡片值 = 启动至今累计（与 DNS 查询次数同为单调累加、不重置）；副文本保留 60 秒失败率
    value: `${fmt(perf.failures.lifetime)} (${formatFailureRate(perf.failures.rate)})`,
    // 固定红色字体与折线，不再按失败率阈值变色
    color: '#ef4444',
    // 小时折线：每小时失败次数（单小时指标，非累计和），12 点 / 12 小时
    ...hourlySeries('failures', { unit: ' 次', label: '单小时失败次数', smooth: false })
  }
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

function applyMetrics(data) {
  if (!data || typeof data !== 'object') return
  const counters = data.counters || {}
  const stats = data.stats || {}

  const qps = finiteNumber(data.qps, counters['dns.qps'], counters.qps)
  if (qps != null) {
    metrics.qps.value = Math.round(qps)
  }

  const total = finiteNumber(data.totalQueries, counters['dns.query.total'], counters.queryTotal, stats.total, stats.total24h)
  if (total != null) {
    metrics.queries.value = Math.round(total)
  }

  const blocked = finiteNumber(data.blockedQueries, counters['dns.query.blocked'], counters.blocked, stats.blocked, stats.blocked24h)
  if (blocked != null) {
    metrics.blocked.value = Math.round(blocked)
  }

  let hitRate = finiteNumber(data.cacheHitRate, stats.cacheHitRate, stats.hitRate)
  if (hitRate != null) {
    if (hitRate <= 1) hitRate = +(hitRate * 100).toFixed(1)
    metrics.hitRate.value = hitRate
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

// 轻度指数平滑：首帧直接采用后端值，之后按 45% 权重逼近，避免窗口边界的个位数抖动。
function smoothValue(previous, next) {
  if (!Number.isFinite(next)) return previous
  if (!Number.isFinite(previous) || previous <= 0) return next
  return previous + (next - previous) * 0.45
}

function applyPerformance(data) {
  if (!data || typeof data !== 'object') return
  const peak = Number(data.peakQps?.lifetime)
  if (Number.isFinite(peak)) {
    // lifetime = 启动至今峰值，单调不减：直接取值不做平滑（平滑会让显示值回落）；
    // Math.max 防乱序刷新回退，小时折线仍由 history 序列提供
    perf.peakQps.lifetime = Math.max(perf.peakQps.lifetime, peak)
  }

  const overall = data.latency?.overall
  const p50 = Number(overall?.p50Ms)
  const p95 = Number(overall?.p95Ms)
  const p99 = Number(overall?.p99Ms)
  const p999 = Number(overall?.p999Ms)
  const hasAll = [p50, p95, p99, p999]
    .every(v => Number.isFinite(v) && v >= 0)
  perf.hasLatency = hasAll
  if (hasAll) {
    perf.p50 = smoothValue(perf.p50, p50)
    perf.p95 = smoothValue(perf.p95, p95)
    perf.p99 = smoothValue(perf.p99, p99)
    perf.p999 = smoothValue(perf.p999, p999)
  }

  const failures = data.failures
  if (failures && typeof failures === 'object') {
    // lifetime = 启动至今累计（卡片主值）；total/rate = 60 秒窗口（失败率与着色）
    perf.failures.total = Number(failures.total || 0)
    perf.failures.currentHour = Number(failures.currentHour ?? (failures.total || 0))
    perf.failures.lifetime = Number(failures.lifetime || 0)
    perf.failures.rate = Number(failures.rate || 0)
  }

  // 5 秒粒度实时序列（60 点 / 5 分钟）：null 原样保留——折线断点、悬停显示 null
  const points = data.series?.points
  if (Array.isArray(points) && points.length) {
    perf.qpsTrend = markRaw(points.map(p => (p.qps == null ? null : Number(p.qps))))
    perf.p50Trend = markRaw(points.map(p => (p.p50Ms == null ? null : Number(p.p50Ms))))
    perf.p95Trend = markRaw(points.map(p => (p.p95Ms == null ? null : Number(p.p95Ms))))
    perf.p99Trend = markRaw(points.map(p => (p.p99Ms == null ? null : Number(p.p99Ms))))
    perf.p999Trend = markRaw(points.map(p => (p.p999Ms == null ? null : Number(p.p999Ms))))
    perf.seriesStart = Number(points[0].epochSecond || 0)
    perf.seriesStep = Number(data.series.intervalSeconds || 5)
    perf.seriesLoaded = true
  }
}

async function fetchPerformance() {
  try {
    const data = await request('/api/metrics/performance')
    applyPerformance(data)
  } catch (e) {
    console.error('[DNS控制台] 性能指标刷新失败，保留最后一次成功数据:', e)
  }
}

// 历史曲线（30 秒刷新）：小时级序列统一为 {intervalSeconds, points} 包装结构。
// 每个点是该小时的单小时指标（非累计和）；空桶 count=0，缓存无样本 hitRate=null 归 0——
// 悬停时显示对应历史小时 + 0。
function applyHistory(data) {
  if (!data || typeof data !== 'object') return

  const applyHourly = (series, key, mapValue) => {
    if (!Array.isArray(series?.points) || !series.points.length) return
    history[key] = series.points.map(mapValue)
    history[`${key}Start`] = Number(series.points[0].epochSecond || 0)
    history[`${key}Step`] = Number(series.intervalSeconds || 3600)
  }
  const countOf = p => Number(p.count || 0)
  applyHourly(data.queries, 'queries', countOf)
  applyHourly(data.blocked, 'blocked', countOf)
  applyHourly(data.failures, 'failures', countOf)
  applyHourly(data.peakQps, 'peakQps', p => Number(p.value || 0))
  // 缓存命中率：无样本小时（hitRate=null）归 0，与其余非实时指标的悬停语义一致
  applyHourly(data.cacheHitRate, 'cache',
    p => (p.hitRate == null ? 0 : +(Number(p.hitRate) * 100).toFixed(1)))

  history.loaded = true
}

async function fetchHistory() {
  try {
    const data = await request('/api/metrics/history')
    applyHistory(data)
  } catch (e) {
    console.error('[DNS控制台] 历史曲线刷新失败，保留最后一次成功数据:', e)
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

/** 加载当前登录用户身份（角色 + 是否需强制改密）；与遥测首次告知互斥。 */
async function loadIdentity() {
  try {
    const me = await fetchMe()
    if (me) {
      currentRole.value = me.role || ''
      permissions.value = me.permissions || {}
      if (me.mustChangePassword) {
        cpVisible.value = true
        return
      }
      await checkTelemetryNotice()
    }
  } catch (e) {
    console.warn('[DNS控制台] 加载当前用户信息失败:', e)
  }
}

/** 首次登录隐私说明：telemetryNoticeSeen=false 时弹一次，确认后按实例持久化。 */
async function checkTelemetryNotice() {
  if (telemetryNoticeChecked) {
    return
  }
  try {
    const status = await fetchLicenseStatus()
    telemetryNoticeChecked = true
    if (status && status.telemetryNoticeSeen === false) {
      telemetryNoticeEnabled.value = Boolean(status.telemetryEnabled)
      telemetryNoticeVisible.value = true
    }
  } catch (e) {
    console.warn('[DNS控制台] 加载遥测告知状态失败:', e)
  }
}

/** 用户确认隐私说明：写入已告知状态；写盘失败时保持弹窗，避免未记录即消失。 */
async function confirmTelemetryNotice() {
  telemetryNoticeSaving.value = true
  try {
    await markTelemetryNoticeSeen()
    telemetryNoticeVisible.value = false
  } catch (e) {
    ElMessage.error('保存遥测告知状态失败：' + (e?.message || '请重试'))
  } finally {
    telemetryNoticeSaving.value = false
  }
}

/** 提交首次登录的强制改密。 */
async function submitChangePassword() {
  if (!cpForm.oldPassword || !cpForm.newPassword) {
    ElMessage.warning('请输入原密码和新密码')
    return
  }
  if (cpForm.newPassword.length < 12 || cpForm.newPassword.length > 128) {
    ElMessage.warning('新密码长度必须为 12-128 字符')
    return
  }
  if (!/[A-Z]/.test(cpForm.newPassword) || !/[a-z]/.test(cpForm.newPassword)
      || !/\d/.test(cpForm.newPassword) || !/[^A-Za-z0-9]/.test(cpForm.newPassword)) {
    ElMessage.warning('新密码必须包含大写字母、小写字母、数字和符号')
    return
  }
  if (cpForm.newPassword === cpForm.oldPassword) {
    ElMessage.warning('新密码不能与旧密码相同')
    return
  }
  if (cpForm.newPassword !== cpForm.confirm) {
    ElMessage.warning('两次输入的新密码不一致')
    return
  }
  cpSaving.value = true
  try {
    await changePassword(cpForm.oldPassword, cpForm.newPassword, cpForm.confirm, true)
    cpVisible.value = false
    cpForm.oldPassword = ''
    cpForm.newPassword = ''
    cpForm.confirm = ''
    // 改密成功 → 强制重新登录（清除本地 token 并引导回登录页，不可继续停留在控制台）
    await ElMessageBox.alert('密码已修改，请重新登录', '修改成功', {
      type: 'success',
      confirmButtonText: '重新登录',
      showCancelButton: false,
      closeOnClickModal: false,
      closeOnPressEscape: false
    }).catch(() => {})
    clearToken()
    emit('logout')
  } catch (e) {
    ElMessage.error('修改失败：' + e.message)
  } finally {
    cpSaving.value = false
  }
}


// 侧边栏选中：settings:<分区> 同步给设置面板，同时保持菜单高亮
function onNavSelect(index) {
  if (index.startsWith('settings:')) {
    settingsSection.value = index.slice('settings:'.length)
  }
  activeNav.value = index
}

onMounted(() => {
  loadIdentity()
  fetchData()
  fetchPerformance()
  fetchHistory()
  timer = setInterval(fetchData, 3000)
  perfTimer = setInterval(fetchPerformance, 5000)
  historyTimer = setInterval(fetchHistory, 30000)
})

onBeforeUnmount(() => {
  if (timer) {
    clearInterval(timer)
    timer = null
  }
  if (perfTimer) {
    clearInterval(perfTimer)
    perfTimer = null
  }
  if (historyTimer) {
    clearInterval(historyTimer)
    historyTimer = null
  }
})
</script>


<style scoped>
.privacy-intro {
  margin: 0 0 10px;
  line-height: 1.6;
}

.privacy-list {
  margin: 0 0 12px;
  padding-left: 20px;
  line-height: 1.7;
}

.privacy-list li {
  margin-bottom: 6px;
}

.privacy-policy {
  margin: 0;
  font-size: 13px;
}

.privacy-policy a {
  color: var(--el-color-primary);
  text-decoration: underline;
}

.app {
  display: flex;
  height: 100vh;
  overflow: hidden;
}

/* ===== 侧边栏 ===== */
.sidebar {
  width: 220px;
  flex-shrink: 0;
  background: #F5F5F5;
  border-right: 1px solid var(--yd-line-row, #ebeef5);
  display: flex;
  flex-direction: column;
  height: 100vh;
}

/* 左上品牌文字：无图标纯文字两行 */
.sidebar-logo {
  padding: 14px 20px 10px;
}
.sidebar-logo .logo-text {
  display: flex;
  flex-direction: column;
}
.sidebar-logo .logo-name {
  font-size: 16px;
  font-weight: 700;
  color: #1f2937;
  line-height: 1.3;
  letter-spacing: 1px;
}
.sidebar-logo .logo-sub {
  font-size: 11px;
  color: #9ca3af;
  line-height: 1.4;
  margin-top: 2px;
}

.sidebar-status {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 12px 20px;
  font-size: 12px;
  font-weight: 500;
}
.sidebar-status .status-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
}
.sidebar-status.online {
  color: #16a34a;
}
.sidebar-status.online .status-dot {
  background: #22c55e;
  animation: breathe 2s ease-in-out infinite;
}
.sidebar-status.error {
  color: #dc2626;
}
.sidebar-status.error .status-dot {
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

.sidebar-menu {
  flex: 1;
  border-right: none !important;
  background: transparent !important;
  --el-menu-bg-color: transparent;
  --el-menu-hover-bg-color: rgba(0, 0, 0, 0.03);
  overflow: hidden;
}
.sidebar-menu .el-menu-item {
  height: 44px;
  line-height: 44px;
  color: #475569;
  font-size: 14px;
  margin: 2px 8px;
  border-radius: 6px;
  transition: none;
}
.sidebar-menu .el-menu-item:hover {
  background: rgba(0, 0, 0, 0.03);
  color: #0f172a;
}
.sidebar-menu .el-menu-item.is-active {
  /* 无界极简：浅蓝底 + 蓝字加粗，无粗边框/右侧线 */
  color: #409eff;
  background: #ecf5ff;
  font-weight: 600;
  border-right: none;
  box-shadow: none;
}
.sidebar-menu .el-menu-item.is-active .el-icon {
  color: #409eff;
}
.sidebar-menu .el-menu-item .el-icon {
  margin-right: 8px;
  color: #94a3b8;
  font-size: 16px;
}

/* 设置二级菜单（纵栏下拉） */
.sidebar-menu :deep(.el-sub-menu__title) {
  height: 44px;
  line-height: 44px;
  color: #475569;
  font-size: 14px;
  margin: 2px 8px;
  border-radius: 6px;
  padding-left: 20px;
}
.sidebar-menu :deep(.el-sub-menu__title:hover) {
  background: rgba(0, 0, 0, 0.03);
  color: #0f172a;
}
.sidebar-menu :deep(.el-sub-menu__title .el-icon) {
  margin-right: 8px;
  color: #94a3b8;
  font-size: 16px;
}
.sidebar-menu :deep(.el-sub-menu.is-active > .el-sub-menu__title) {
  color: #3b82f6;
}
.sidebar-menu :deep(.el-sub-menu.is-active > .el-sub-menu__title .el-icon) {
  color: #3b82f6;
}
.sidebar-menu :deep(.el-menu--inline) {
  background: transparent !important;
}
.sidebar-menu :deep(.el-menu--inline .el-menu-item) {
  height: 38px;
  line-height: 38px;
  padding-left: 46px;
  font-size: 13px;
}
.sidebar-menu :deep(.el-menu--inline .el-menu-item.is-active) {
  background: rgba(59, 130, 246, 0.10);
}

.sidebar-footer {
  padding: 12px 18px;
  border-top: 1px solid var(--yd-line-row, #ebeef5);
}
.logout-btn {
  width: 100%;
}

/* ===== 主内容区 ===== */
.dashboard {
  flex: 1;
  min-width: 0;
  width: 100%;
  overflow-x: hidden;
  overflow-y: auto;
  padding: 24px;
  background: #fff;
  /* 滚动条收敛为右侧细条，避免出现在内容框中部 */
  scrollbar-width: thin;
  scrollbar-color: #cfd8e3 transparent;
}
/* 功能页：外层留白交给 .page-wrapper（24px），主区不再叠加第二层 24px */
.dashboard--flush {
  padding: 0;
}
.dashboard::-webkit-scrollbar {
  width: 8px;
  height: 8px;
}
.dashboard::-webkit-scrollbar-track {
  background: transparent;
}
.dashboard::-webkit-scrollbar-thumb {
  background: #dbe2ea;
  border-radius: 4px;
}
.dashboard::-webkit-scrollbar-thumb:hover {
  background: #c3ccd8;
}
.dashboard-inner {
  max-width: 1400px;
  margin: 0 auto;
}
.card-row {
  margin-bottom: 4px;
}
.card-row .el-col {
  margin-bottom: 20px;
}
.panel {
  background: var(--yd-card-bg, #fff);
  border: none;
  border-radius: var(--yd-card-radius, 8px);
  padding: 18px 20px;
  box-shadow: var(--yd-card-shadow, 0 2px 12px 0 rgba(0, 0, 0, 0.05));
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
  /* 无界极简：卡内 mini 条去描边，靠浅灰底色自成一区 */
  border: none;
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