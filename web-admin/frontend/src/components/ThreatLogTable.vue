<!--
  AI 威胁告警表格（ThreatLogTable）：数据源 ai_dga_logs，1D-CNN 概率判定——
  置信概率进度条列 + 「仅观察不拦截」处置说明，原「综合日志→AI 疑似威胁」迁移件。
  组成：顶部 Top5 双卡（ECharts core 按需）、时间范围 + 关键字 + 后端物理分页
  （fetchLogs/ai_dga 契约 limit≤500，禁全量拉取）、行详情抽屉。
  active prop：父页 el-tabs lazy 首挂载 + v-show 保活复显信号——复显时立即刷新双榜
  （时间窗随停留漂移，重进页签即重查）；图表容器挂 ResizeObserver，
  display:none→block 的尺寸跃迁自动 resize，杜绝隐藏的 0 宽首渲问题。
  零新依赖：Element Plus + echarts/core（红线）。
-->
<template>
  <div class="threat-table">
    <!-- 顶部双卡排行 -->
    <div class="ai-top-stats">
      <div class="ai-stat-card">
        <div class="ai-stat-title">{{ copy.domainsTitle }}</div>
        <div class="ai-stat-body">
          <div ref="domainRef" class="ai-stat-chart" />
          <p v-if="domainEmpty" class="ai-stat-empty">该时间范围内暂无数据</p>
        </div>
      </div>
      <div class="ai-stat-card">
        <div class="ai-stat-title">{{ copy.ipsTitle }}</div>
        <div class="ai-stat-body">
          <div ref="ipRef" class="ai-stat-chart" />
          <p v-if="ipEmpty" class="ai-stat-empty">该时间范围内暂无数据</p>
        </div>
      </div>
    </div>

    <div class="log-toolbar">
      <el-select v-model="rangeKey" class="range-select" @change="changeRange">
        <el-option v-for="option in RANGE_OPTIONS" :key="option.value"
                   :label="option.label" :value="option.value" />
      </el-select>
      <el-input v-model="keyword" class="search-input" clearable
                :placeholder="copy.searchPlaceholder" @keyup.enter="search" />
      <el-button type="primary" :loading="loading" @click="search">查询</el-button>
      <span class="toolbar-hint">共 {{ total }} 条 · 每页 {{ PAGE_SIZE }} 条 · {{ copy.rowHint }}</span>
    </div>

    <el-table v-loading="loading" :data="rows" size="small" border stripe
              class="log-table" :empty-text="copy.emptyText">
      <el-table-column label="时间" width="180">
        <template #default="{ row }">{{ formatTime(row.timestamp) }}</template>
      </el-table-column>
      <el-table-column prop="clientIp" label="客户端 IP" width="180" show-overflow-tooltip />
      <el-table-column prop="domain" label="查询域名" min-width="260" show-overflow-tooltip />
      <!-- 置信概率进度条（null/空值三守卫：'-' 而非 0.0% 伪装） -->
      <el-table-column label="AI 置信概率" width="240">
        <template #default="{ row }">
          <div class="ai-prob-cell">
            <el-progress :percentage="probabilityPercent(row.probability)"
                         :stroke-width="12" :color="probabilityColor(row.probability)"
                         :show-text="false" class="ai-prob-bar" />
            <el-tag type="warning" size="small" effect="plain" class="ai-prob-tag">
              {{ probabilityText(row.probability) }}
            </el-tag>
          </div>
        </template>
      </el-table-column>
      <el-table-column label="操作" width="90" fixed="right">
        <template #default="{ row }">
          <el-button link type="primary" size="small" @click="openDetail(row)">详情</el-button>
        </template>
      </el-table-column>
    </el-table>
    <el-pagination class="log-pagination" background :total="total"
                   :page-size="PAGE_SIZE" :current-page="page"
                   layout="total, prev, pager, next, jumper"
                   @current-change="changePage" />

    <!-- 行详情抽屉 -->
    <el-drawer v-model="detailVisible" :title="copy.drawerTitle" size="40%">
      <el-descriptions :column="1" border size="small">
        <el-descriptions-item label="判定时间">{{ formatTime(detailRow?.timestamp) }}</el-descriptions-item>
        <el-descriptions-item label="客户端 IP">{{ detailRow?.clientIp || '-' }}</el-descriptions-item>
        <el-descriptions-item label="查询域名">{{ detailRow?.domain || '-' }}</el-descriptions-item>
        <el-descriptions-item label="AI 置信概率">
          <el-tag type="warning" effect="dark">{{ probabilityText(detailRow?.probability) }}</el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="处置说明">
          观察模式：仅记录，不拦截、不修改 DNS 响应
        </el-descriptions-item>
      </el-descriptions>
    </el-drawer>
  </div>
</template>

<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
// ECharts 按需引入（红线：禁止全量 import * as echarts from 'echarts'）
import * as echarts from 'echarts/core'
import { BarChart } from 'echarts/charts'
import { GridComponent, TooltipComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import { fetchAiDgaTopStats, fetchLogs } from '../api/logs.js'

echarts.use([BarChart, GridComponent, TooltipComponent, CanvasRenderer])

const props = defineProps({
  /** 页签是否处于激活态（v-show 保活组件的复显刷新信号，父 el-tabs 传入）。 */
  active: { type: Boolean, default: true }
})

/** 每页固定 50 条：后端分页，禁止一次性加载整表（与综合日志同红线）。 */
const PAGE_SIZE = 50

const RANGE_OPTIONS = [
  { label: '最近 1 小时', value: '1h', ms: 1 * 60 * 60 * 1000 },
  { label: '最近 6 小时', value: '6h', ms: 6 * 60 * 60 * 1000 },
  { label: '最近 12 小时', value: '12h', ms: 12 * 60 * 60 * 1000 },
  { label: '最近 1 天', value: '1d', ms: 24 * 60 * 60 * 1000 },
  { label: '最近 7 天', value: '7d', ms: 7 * 24 * 60 * 60 * 1000 },
  { label: '最近 30 天', value: '30d', ms: 30 * 24 * 60 * 60 * 1000 }
]

/** 文案（模板与抽屉共用）。 */
const copy = {
  domainsTitle: '被判定最多的二级域名 Top5',
  ipsTitle: '被判定最多的客户端 IP Top5',
  searchPlaceholder: '客户端 IP / 查询域名',
  rowHint: '观察模式（不拦截）',
  emptyText: '该时间范围内暂无 AI 疑似威胁',
  drawerTitle: 'AI 威胁告警详情'
}

const rangeKey = ref('1h')
const keyword = ref('')
const page = ref(1)
const rows = ref([])
const total = ref(0)
const loading = ref(false)
const detailVisible = ref(false)
const detailRow = ref(null)
const domainRef = ref(null)
const ipRef = ref(null)
const domainEmpty = ref(false)
const ipEmpty = ref(false)
let domainChart = null
let ipChart = null
let domainObserver = null
let ipObserver = null
let debounceTimer = null

const rangeMs = computed(() => {
  const option = RANGE_OPTIONS.find(item => item.value === rangeKey.value)
  return option ? option.ms : RANGE_OPTIONS[0].ms
})

function formatTime(timestamp) {
  const value = Number(timestamp)
  if (!value) return '-'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '-'
  return date.toLocaleString('zh-CN', { hour12: false })
}

/** AI 概率三守卫（延续 12-05 修复红线：null/undefined/'' 绝不渲染成 0.0%）。 */
function probabilityPercent(probability) {
  if (probability === null || probability === undefined || probability === '') return 0
  const value = Number(probability)
  if (!Number.isFinite(value)) return 0
  return Math.max(0, Math.min(100, Math.round(value * 100)))
}

function probabilityText(probability) {
  if (probability === null || probability === undefined || probability === '') return '-'
  const value = Number(probability)
  if (!Number.isFinite(value)) return '-'
  return `${(value * 100).toFixed(1)}%`
}

function probabilityColor(probability) {
  if (probability === null || probability === undefined || probability === '') return '#f59e0b'
  const value = Number(probability)
  return value >= 0.97 ? '#a855f7' : '#f59e0b'
}

function openDetail(row) {
  detailRow.value = row
  detailVisible.value = true
}

// ---------------------------------------------------------------- 双榜图表

const GRADIENT_DOMAINS = [{ offset: 0, color: '#8b5cf6' }, { offset: 1, color: '#ef4444' }]
const GRADIENT_IPS = [{ offset: 0, color: '#f97316' }, { offset: 1, color: '#fbbf24' }]

function shortenLabel(text) {
  const s = String(text ?? '')
  return s.length > 20 ? `${s.slice(0, 19)}…` : s
}

function buildBarOption(items, colorStops) {
  const list = Array.isArray(items) ? items.slice(0, 5) : []
  return {
    tooltip: {
      trigger: 'item',
      formatter: p => `${list[p.dataIndex]?.name ?? p.name}<br/>次数: ${Number(p.value).toLocaleString('zh-CN')}`
    },
    grid: { left: 8, right: 28, top: 10, bottom: 8, containLabel: true },
    xAxis: {
      type: 'value',
      axisLabel: { color: '#5b6b7f', formatter: v => Number(v).toLocaleString('zh-CN') },
      splitLine: { lineStyle: { color: '#f0f2f5' } }
    },
    yAxis: {
      type: 'category',
      inverse: true,
      data: list.map(item => shortenLabel(item.name)),
      axisTick: { show: false },
      axisLine: { show: false },
      axisLabel: { color: '#3c4a5a', fontSize: 12 }
    },
    series: [{
      type: 'bar',
      barWidth: 16,
      data: list.map(item => Number(item.value) || 0),
      itemStyle: {
        borderRadius: [0, 9, 9, 0],
        color: { type: 'linear', x: 0, y: 0, x2: 1, y2: 0, colorStops }
      }
    }]
  }
}

/** 容器已有真实宽度才 init（v-show 隐藏期宽 0，init 会得到废画布）；
 *  ResizeObserver 负责 0→N 跃迁时补 init + resize。 */
function ensureChart(el, current) {
  if (!el || el.clientWidth <= 0) return current
  return current || echarts.init(el)
}

function attachObservers() {
  if (typeof ResizeObserver === 'undefined') return
  if (domainRef.value && !domainObserver) {
    domainObserver = new ResizeObserver(() => {
      domainChart = ensureChart(domainRef.value, domainChart)
      domainChart?.resize()
    })
    domainObserver.observe(domainRef.value)
  }
  if (ipRef.value && !ipObserver) {
    ipObserver = new ResizeObserver(() => {
      ipChart = ensureChart(ipRef.value, ipChart)
      ipChart?.resize()
    })
    ipObserver.observe(ipRef.value)
  }
}

async function loadTopStats() {
  const now = Date.now()
  try {
    const data = await fetchAiDgaTopStats({ from: now - rangeMs.value, to: now })
    const topDomains = Array.isArray(data?.topDomains) ? data.topDomains : []
    const topIps = Array.isArray(data?.topIps) ? data.topIps : []
    domainEmpty.value = topDomains.length === 0
    ipEmpty.value = topIps.length === 0
    await nextTick()
    domainChart = ensureChart(domainRef.value, domainChart)
    ipChart = ensureChart(ipRef.value, ipChart)
    domainChart?.setOption(buildBarOption(topDomains, GRADIENT_DOMAINS), true)
    ipChart?.setOption(buildBarOption(topIps, GRADIENT_IPS), true)
    domainChart?.resize()
    ipChart?.resize()
  } catch (e) {
    // 双榜为辅助视图：失败不阻断列表（与原页签同降级口径）
    console.error('[DNS控制台] AI 威胁 Top5 统计加载失败:', e)
  }
}

// ---------------------------------------------------------------- 列表分页

async function loadRows() {
  loading.value = true
  try {
    const now = Date.now()
    const data = await fetchLogs('ai_dga', {
      from: now - rangeMs.value,
      to: now,
      keyword: keyword.value.trim(),
      limit: PAGE_SIZE,
      offset: (page.value - 1) * PAGE_SIZE
    })
    rows.value = Array.isArray(data?.items) ? data.items : []
    total.value = Number(data?.total) || 0
  } catch (e) {
    console.error('[DNS控制台] AI 威胁日志加载失败:', e)
    ElMessage.error('AI 威胁日志加载失败')
  } finally {
    loading.value = false
  }
}

function reloadAll() {
  loadRows()
  loadTopStats()
}

function changeRange() {
  page.value = 1
  reloadAll()
}

function changePage(current) {
  page.value = current
  loadRows()
}

function search() {
  if (debounceTimer) {
    clearTimeout(debounceTimer)
    debounceTimer = null
  }
  page.value = 1
  loadRows()
}

function scheduleLoad() {
  if (debounceTimer) clearTimeout(debounceTimer)
  debounceTimer = setTimeout(search, 300)
}

watch(keyword, scheduleLoad)

// 页签复显（v-show 保活后隐藏期间窗口漂移）：立即重拉列表与双榜
watch(() => props.active, value => {
  if (value) reloadAll()
})

function handleResize() {
  domainChart?.resize()
  ipChart?.resize()
}

onMounted(() => {
  attachObservers()
  reloadAll()
  window.addEventListener('resize', handleResize)
})

onBeforeUnmount(() => {
  if (debounceTimer) clearTimeout(debounceTimer)
  window.removeEventListener('resize', handleResize)
  domainObserver?.disconnect()
  ipObserver?.disconnect()
  domainChart?.dispose()
  ipChart?.dispose()
  domainChart = null
  ipChart = null
})
</script>

<style scoped>
.log-toolbar {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  padding: 14px 18px;
  margin-bottom: 12px;
  /* 无界极简（AI 页签内）：外层 .page-wrapper 提供留白，筛选条为浅底工具区 */
  background: #f8fafc;
  border: none;
  border-radius: 8px;
  box-shadow: none;
}
.range-select {
  width: 140px;
}
.search-input {
  flex: 1;
  min-width: 220px;
  max-width: 360px;
}
.toolbar-hint {
  color: #94a3b8;
  font-size: 12px;
}
.log-table {
  width: 100%;
}
.log-pagination {
  margin-top: 14px;
  justify-content: flex-end;
}
.ai-prob-cell {
  display: flex;
  align-items: center;
  gap: 8px;
}
.ai-prob-bar {
  flex: 1;
  min-width: 90px;
}
.ai-prob-tag {
  font-variant-numeric: tabular-nums;
  color: #7c3aed;
  border-color: #d8b4fe;
}
.ai-top-stats {
  display: flex;
  gap: 16px;
  flex-wrap: wrap;
  margin-bottom: 12px;
}
.ai-stat-card {
  flex: 1 1 320px;
  min-width: 280px;
}
.ai-stat-title {
  font-size: 14px;
  font-weight: 600;
  color: #334155;
  padding-bottom: 12px;
}
.ai-stat-body {
  position: relative;
}
.ai-stat-chart {
  width: 100%;
  height: 220px;
}
.ai-stat-empty {
  position: absolute;
  inset: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  margin: 0;
  color: #9aa8b6;
  font-size: 13px;
}
</style>