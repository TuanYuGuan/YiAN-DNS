<template>
  <div class="log-panel">
    <div class="log-head">
      <div class="section-title">综合日志</div>
      <div class="head-actions">
        <el-tag type="success" size="small" effect="plain">
          错误阈值 {{ settings.errorLogThreshold }}
        </el-tag>
        <el-tag type="info" size="small" effect="plain">
          慢日志 &ge; {{ settings.slowLogThresholdMs }}ms
        </el-tag>
        <el-button size="small" :loading="loading" @click="reload">刷新</el-button>
      </div>
    </div>

    <el-tabs v-model="activeTab" class="log-tabs" @tab-change="onTabChange">
      <!-- Tab 1：操作日志（登录/登出、配置修改、重启关闭、清理数据） -->
      <el-tab-pane label="操作日志" name="audit">
        <div class="log-toolbar">
          <el-select v-model="rangeKey" class="range-select" @change="changeRange">
            <el-option v-for="option in RANGE_OPTIONS" :key="option.value"
                       :label="option.label" :value="option.value" />
          </el-select>
          <el-input v-model="keyword" class="search-input" clearable
                    placeholder="操作人 / IP / 操作类型 / 详情"
                    @keyup.enter="search" />
          <el-button type="primary" :loading="loading" @click="search">查询</el-button>
          <span class="toolbar-hint">共 {{ total }} 条 · 每页 {{ PAGE_SIZE }} 条</span>
        </div>
        <el-table v-loading="loading" :data="rows" size="small" border stripe
                  class="log-table" empty-text="该时间范围内暂无操作日志">
          <el-table-column label="时间" width="180">
            <template #default="{ row }">{{ formatTime(row.timestamp) }}</template>
          </el-table-column>
          <el-table-column prop="username" label="操作人" width="150" show-overflow-tooltip />
          <el-table-column prop="clientIp" label="IP" width="160" show-overflow-tooltip />
          <el-table-column prop="action" label="操作类型" width="200" show-overflow-tooltip />
          <el-table-column label="详情" min-width="320" show-overflow-tooltip>
            <template #default="{ row }">{{ auditDetail(row) }}</template>
          </el-table-column>
        </el-table>
        <el-pagination class="log-pagination" background :total="total"
                       :page-size="PAGE_SIZE" :current-page="page"
                       layout="total, prev, pager, next, jumper"
                       @current-change="changePage" />
      </el-tab-pane>

      <!-- Tab 2：错误日志（系统异常、上游失败、解析报错） -->
      <el-tab-pane label="错误日志" name="error">
        <div class="log-toolbar">
          <el-select v-model="rangeKey" class="range-select" @change="changeRange">
            <el-option v-for="option in RANGE_OPTIONS" :key="option.value"
                       :label="option.label" :value="option.value" />
          </el-select>
          <el-input v-model="keyword" class="search-input" clearable
                    placeholder="级别 / 异常类 / 错误信息"
                    @keyup.enter="search" />
          <el-button type="primary" :loading="loading" @click="search">查询</el-button>
          <span class="toolbar-hint">共 {{ total }} 条 · 每页 {{ PAGE_SIZE }} 条</span>
          <div class="threshold-box">
            <span class="threshold-label">等级阈值</span>
            <el-select v-model="errorThreshold" size="small" class="threshold-select"
                       :loading="savingSettings" @change="saveErrorThreshold">
              <el-option label="WARN（全部）" value="WARN" />
              <el-option label="ERROR" value="ERROR" />
              <el-option label="FATAL" value="FATAL" />
            </el-select>
            <span class="limit-hint">上限 {{ settings.limits.errorLogs.toLocaleString() }} 行</span>
          </div>
        </div>
        <el-table v-loading="loading" :data="rows" size="small" border stripe
                  class="log-table" empty-text="该时间范围内暂无错误日志">
          <el-table-column label="时间" width="180">
            <template #default="{ row }">{{ formatTime(row.timestamp) }}</template>
          </el-table-column>
          <el-table-column label="错误级别" width="110">
            <template #default="{ row }">
              <el-tag :type="levelType(row.level)" size="small" effect="dark">{{ row.level }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="exceptionClass" label="异常类" width="260" show-overflow-tooltip />
          <el-table-column prop="message" label="错误信息" min-width="360" show-overflow-tooltip />
        </el-table>
        <el-pagination class="log-pagination" background :total="total"
                       :page-size="PAGE_SIZE" :current-page="page"
                       layout="total, prev, pager, next, jumper"
                       @current-change="changePage" />
      </el-tab-pane>

      <!-- Tab 3：运行日志（服务启停、监听状态、热更新） -->
      <el-tab-pane label="运行日志" name="runtime">
        <div class="log-toolbar">
          <el-select v-model="rangeKey" class="range-select" @change="changeRange">
            <el-option v-for="option in RANGE_OPTIONS" :key="option.value"
                       :label="option.label" :value="option.value" />
          </el-select>
          <el-input v-model="keyword" class="search-input" clearable
                    placeholder="事件类型 / 消息"
                    @keyup.enter="search" />
          <el-button type="primary" :loading="loading" @click="search">查询</el-button>
          <span class="toolbar-hint">共 {{ total }} 条 · 每页 {{ PAGE_SIZE }} 条</span>
        </div>
        <el-table v-loading="loading" :data="rows" size="small" border stripe
                  class="log-table" empty-text="该时间范围内暂无运行日志">
          <el-table-column label="时间" width="180">
            <template #default="{ row }">{{ formatTime(row.timestamp) }}</template>
          </el-table-column>
          <el-table-column prop="eventType" label="事件类型" width="240" show-overflow-tooltip />
          <el-table-column prop="message" label="消息" min-width="420" show-overflow-tooltip />
        </el-table>
        <el-pagination class="log-pagination" background :total="total"
                       :page-size="PAGE_SIZE" :current-page="page"
                       layout="total, prev, pager, next, jumper"
                       @current-change="changePage" />
      </el-tab-pane>

      <!-- Tab 4：慢日志（超过耗时阈值的 DNS 解析请求） -->
      <el-tab-pane label="慢日志" name="slow">
        <div class="log-toolbar">
          <el-select v-model="rangeKey" class="range-select" @change="changeRange">
            <el-option v-for="option in RANGE_OPTIONS" :key="option.value"
                       :label="option.label" :value="option.value" />
          </el-select>
          <el-input v-model="keyword" class="search-input" clearable
                    placeholder="客户端 IP / 查询域名 / 类型"
                    @keyup.enter="search" />
          <el-button type="primary" :loading="loading" @click="search">查询</el-button>
          <span class="toolbar-hint">共 {{ total }} 条 · 每页 {{ PAGE_SIZE }} 条</span>
          <div class="threshold-box">
            <span class="threshold-label">耗时阈值(ms)</span>
            <el-input-number v-model="slowThresholdMs" size="small" :min="1" :max="600000"
                             :step="100" controls-position="right" class="threshold-input" />
            <el-button size="small" type="primary" plain :loading="savingSettings"
                       @click="saveSlowThreshold">保存</el-button>
            <span class="limit-hint">上限 {{ settings.limits.slowLogs.toLocaleString() }} 行</span>
          </div>
        </div>
        <el-table v-loading="loading" :data="rows" size="small" border stripe
                  class="log-table" empty-text="该时间范围内暂无慢日志">
          <el-table-column label="时间" width="180">
            <template #default="{ row }">{{ formatTime(row.timestamp) }}</template>
          </el-table-column>
          <el-table-column prop="clientIp" label="客户端 IP" width="180" show-overflow-tooltip />
          <el-table-column prop="domain" label="查询域名" min-width="280" show-overflow-tooltip />
          <el-table-column prop="type" label="类型" width="110" />
          <el-table-column label="耗时" width="140">
            <template #default="{ row }">
              <span :class="{ 'slow-critical': Number(row.elapsedMs) >= 1000 }">
                {{ row.elapsedMs }} ms
              </span>
            </template>
          </el-table-column>
        </el-table>
        <el-pagination class="log-pagination" background :total="total"
                       :page-size="PAGE_SIZE" :current-page="page"
                       layout="total, prev, pager, next, jumper"
                       @current-change="changePage" />
      </el-tab-pane>
      <!-- Tab 5：AI 疑似威胁（DGA 观察模式：模型置信概率超阈值的查询，仅观察落盘、绝不拦截） -->
      <el-tab-pane label="AI 疑似威胁" name="ai_dga">
        <!-- 顶部双卡排行：二级域名 Top5（紫/红渐变）+ 客户端 IP Top5（橙/黄渐变） -->
        <div class="ai-top-stats">
          <el-card shadow="never" class="ai-stat-card">
            <template #header>
              <span class="ai-stat-title">被拦截最多的二级域名 Top5</span>
            </template>
            <div class="ai-stat-body">
              <div ref="aiDomainRef" class="ai-stat-chart" />
              <p v-if="aiDomainEmpty" class="ai-stat-empty">该时间范围内暂无数据</p>
            </div>
          </el-card>
          <el-card shadow="never" class="ai-stat-card">
            <template #header>
              <span class="ai-stat-title">被拦截最多的客户端 IP Top5</span>
            </template>
            <div class="ai-stat-body">
              <div ref="aiIpRef" class="ai-stat-chart" />
              <p v-if="aiIpEmpty" class="ai-stat-empty">该时间范围内暂无数据</p>
            </div>
          </el-card>
        </div>
        <div class="log-toolbar">
          <el-select v-model="rangeKey" class="range-select" @change="changeRange">
            <el-option v-for="option in RANGE_OPTIONS" :key="option.value"
                       :label="option.label" :value="option.value" />
          </el-select>
          <el-input v-model="keyword" class="search-input" clearable
                    placeholder="客户端 IP / 查询域名"
                    @keyup.enter="search" />
          <el-button type="primary" :loading="loading" @click="search">查询</el-button>
          <span class="toolbar-hint">共 {{ total }} 条 · 每页 {{ PAGE_SIZE }} 条 · 观察模式（不拦截）</span>
        </div>
        <el-table v-loading="loading" :data="rows" size="small" border stripe
                  class="log-table" empty-text="该时间范围内暂无 AI 疑似威胁">
          <el-table-column label="时间" width="180">
            <template #default="{ row }">{{ formatTime(row.timestamp) }}</template>
          </el-table-column>
          <el-table-column prop="clientIp" label="客户端 IP" width="180" show-overflow-tooltip />
          <el-table-column prop="domain" label="查询域名" min-width="280" show-overflow-tooltip />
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
              <el-button link type="primary" size="small" @click="openAiDetail(row)">详情</el-button>
            </template>
          </el-table-column>
        </el-table>
        <el-pagination class="log-pagination" background :total="total"
                       :page-size="PAGE_SIZE" :current-page="page"
                       layout="total, prev, pager, next, jumper"
                       @current-change="changePage" />
      </el-tab-pane>
    </el-tabs>

    <!-- AI 疑似威胁详情抽屉（紫色系，与黑名单红色区分；明确标注"仅观察不拦截"） -->
    <el-drawer v-model="aiDetailVisible" title="AI 疑似威胁详情" size="40%">
      <el-descriptions :column="1" border size="small">
        <el-descriptions-item label="判定时间">{{ formatTime(aiDetailRow?.timestamp) }}</el-descriptions-item>
        <el-descriptions-item label="客户端 IP">{{ aiDetailRow?.clientIp || '-' }}</el-descriptions-item>
        <el-descriptions-item label="查询域名">{{ aiDetailRow?.domain || '-' }}</el-descriptions-item>
        <el-descriptions-item label="AI 置信概率">
          <el-tag type="warning" effect="dark">{{ probabilityText(aiDetailRow?.probability) }}</el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="处置说明">观察模式：仅记录，不拦截、不修改 DNS 响应</el-descriptions-item>
      </el-descriptions>
    </el-drawer>
  </div>
</template>

<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
// ECharts 按需引入：仅注册本区块使用的图表/组件/渲染器，禁止全量 import * as echarts
import * as echarts from 'echarts/core'
import { BarChart } from 'echarts/charts'
import { GridComponent, TooltipComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import { fetchAiDgaTopStats, fetchLogs, fetchLogSettings, saveLogSettings } from '../api/logs.js'

echarts.use([BarChart, GridComponent, TooltipComponent, CanvasRenderer])

/** 每页固定 50 条：后端分页，禁止一次性加载整表。 */
const PAGE_SIZE = 50

/** 时间范围预设：value 全局唯一，ms 用于计算 from/to。 */
const RANGE_OPTIONS = [
  { label: '最近 1 小时', value: '1h', ms: 1 * 60 * 60 * 1000 },
  { label: '最近 6 小时', value: '6h', ms: 6 * 60 * 60 * 1000 },
  { label: '最近 12 小时', value: '12h', ms: 12 * 60 * 60 * 1000 },
  { label: '最近 1 天', value: '1d', ms: 24 * 60 * 60 * 1000 },
  { label: '最近 7 天', value: '7d', ms: 7 * 24 * 60 * 60 * 1000 },
  { label: '最近 30 天', value: '30d', ms: 30 * 24 * 60 * 60 * 1000 }
]

const activeTab = ref('audit')
const rangeKey = ref('1h')
const keyword = ref('')
const page = ref(1)
const rows = ref([])
const total = ref(0)
const loading = ref(false)
const savingSettings = ref(false)
/** AI 疑似威胁详情抽屉状态。 */
const aiDetailVisible = ref(false)
const aiDetailRow = ref(null)

/** AI 疑似威胁 Top5 双卡：ECharts 实例引用与空态标记。 */
const aiDomainRef = ref(null)
const aiIpRef = ref(null)
const aiDomainEmpty = ref(false)
const aiIpEmpty = ref(false)
let aiDomainChart = null
let aiIpChart = null

const errorThreshold = ref('WARN')
const slowThresholdMs = ref(500)
const settings = reactive({
  errorLogThreshold: 'WARN',
  slowLogThresholdMs: 500,
  limits: { errorLogs: 20000, slowLogs: 50000 }
})

let debounceTimer = null

const rangeMs = computed(() => {
  const option = RANGE_OPTIONS.find(item => item.value === rangeKey.value)
  return option ? option.ms : RANGE_OPTIONS[0].ms
})

/** 时间格式化（本地时区，24 小时制）。 */
function formatTime(timestamp) {
  const value = Number(timestamp)
  if (!value) return '-'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '-'
  return date.toLocaleString('zh-CN', { hour12: false })
}

/** AI 概率 → 进度条百分比（0~100 整数）；null/空值按 0（Number(null)===0 陷阱显式拦截）。 */
function probabilityPercent(probability) {
  if (probability === null || probability === undefined || probability === '') return 0
  const value = Number(probability)
  if (!Number.isFinite(value)) return 0
  return Math.max(0, Math.min(100, Math.round(value * 100)))
}

/** AI 概率 → 文案（保留 1 位小数百分比）；null/空值返回 "-"，不得伪装成 0.0%。 */
function probabilityText(probability) {
  if (probability === null || probability === undefined || probability === '') return '-'
  const value = Number(probability)
  if (!Number.isFinite(value)) return '-'
  return `${(value * 100).toFixed(1)}%`
}

/** AI 概率 → 进度条颜色：高置信紫、次高橙，区别于黑名单红色。 */
function probabilityColor(probability) {
  if (probability === null || probability === undefined || probability === '') return '#f59e0b'
  const value = Number(probability)
  return value >= 0.97 ? '#a855f7' : '#f59e0b'
}

/** 打开 AI 疑似威胁详情抽屉。 */
function openAiDetail(row) {
  aiDetailRow.value = row
  aiDetailVisible.value = true
}

/** 操作详情：target + details 合并展示，避免丢失上下文。 */
function auditDetail(row) {
  const target = row?.target || ''
  const details = row?.details || ''
  if (target && details) return `${target} · ${details}`
  return target || details || '-'
}

/** 错误级别标签颜色。 */
function levelType(level) {
  if (level === 'FATAL' || level === 'ERROR') return 'danger'
  if (level === 'WARN') return 'warning'
  return 'info'
}

/**
 * 按当前 Tab + 时间范围 + 关键字加载一页数据。
 * from/to 每次重新计算，避免页面长时间停留导致窗口漂移。
 */
async function loadLogs() {
  loading.value = true
  try {
    const now = Date.now()
    const data = await fetchLogs(activeTab.value, {
      from: now - rangeMs.value,
      to: now,
      keyword: keyword.value.trim(),
      limit: PAGE_SIZE,
      offset: (page.value - 1) * PAGE_SIZE
    })
    rows.value = Array.isArray(data?.items) ? data.items : []
    total.value = Number(data?.total) || 0
  } catch (e) {
    console.error('[DNS控制台] 日志加载失败:', e)
    ElMessage.error('日志加载失败')
  } finally {
    loading.value = false
  }
}

/** 读取当前阈值设置；失败时仅提示，不阻塞日志列表。 */
async function loadSettings() {
  try {
    const data = await fetchLogSettings()
    if (data) {
      settings.errorLogThreshold = data.errorLogThreshold || 'WARN'
      settings.slowLogThresholdMs = Number(data.slowLogThresholdMs) || 500
      settings.limits.errorLogs = Number(data?.limits?.errorLogs) || 20000
      settings.limits.slowLogs = Number(data?.limits?.slowLogs) || 50000
      errorThreshold.value = settings.errorLogThreshold
      slowThresholdMs.value = settings.slowLogThresholdMs
    }
  } catch (e) {
    console.error('[DNS控制台] 日志设置加载失败:', e)
  }
}

/** 顶部刷新：同时刷新设置与当前日志页（AI 页签额外刷新双卡排行）。 */
function reload() {
  loadSettings()
  loadLogs()
  if (activeTab.value === 'ai_dga') {
    loadAiTopStats()
  }
}

/** 切换 Tab：显式接收 tab name（不依赖 v-model 刷新时机），回到第一页再查询。 */
async function onTabChange(name) {
  activeTab.value = name
  rows.value = []
  total.value = 0
  page.value = 1
  loadLogs()
  if (name === 'ai_dga') {
    // 切到 AI 页签：等待容器可见后再初始化/渲染图表（隐藏容器宽高为 0 会导致图表不显示）
    await nextTick()
    loadAiTopStats()
  }
}

/** 切换时间范围：回到第一页，图表与表格同步刷新。 */
function changeRange() {
  page.value = 1
  loadLogs()
  if (activeTab.value === 'ai_dga') {
    loadAiTopStats()
  }
}

/** 分页变化。 */
function changePage(current) {
  page.value = current
  loadLogs()
}

/** 关键字即时查询（清掉防抖计时器，避免重复请求）。 */
function search() {
  if (debounceTimer) {
    clearTimeout(debounceTimer)
    debounceTimer = null
  }
  page.value = 1
  loadLogs()
}

/** 错误等级阈值：下拉即保存；失败回滚到后端当前值。 */
async function saveErrorThreshold(value) {
  const previous = settings.errorLogThreshold
  savingSettings.value = true
  try {
    const data = await saveLogSettings({ errorLogThreshold: value })
    applySettings(data)
    ElMessage.success(`错误日志等级阈值已调整为 ${value}`)
  } catch (e) {
    console.error('[DNS控制台] 错误阈值保存失败:', e)
    errorThreshold.value = previous
    ElMessage.error('错误阈值保存失败')
  } finally {
    savingSettings.value = false
  }
}

/** 慢日志耗时阈值：点击保存后生效并写入本地属性文件。 */
async function saveSlowThreshold() {
  const value = Number(slowThresholdMs.value)
  if (!Number.isFinite(value) || value < 1 || value > 600000) {
    ElMessage.warning('慢日志阈值需在 1~600000ms 之间')
    return
  }
  savingSettings.value = true
  try {
    const data = await saveLogSettings({ slowLogThresholdMs: value })
    applySettings(data)
    ElMessage.success(`慢日志阈值已调整为 ${value}ms`)
  } catch (e) {
    console.error('[DNS控制台] 慢日志阈值保存失败:', e)
    ElMessage.error('慢日志阈值保存失败')
  } finally {
    savingSettings.value = false
  }
}

/** 用后端返回值同步页面设置，保证展示与生效一致。 */
function applySettings(data) {
  if (!data) return
  settings.errorLogThreshold = data.errorLogThreshold || settings.errorLogThreshold
  settings.slowLogThresholdMs = Number(data.slowLogThresholdMs) || settings.slowLogThresholdMs
  settings.limits.errorLogs = Number(data?.limits?.errorLogs) || settings.limits.errorLogs
  settings.limits.slowLogs = Number(data?.limits?.slowLogs) || settings.limits.slowLogs
  errorThreshold.value = settings.errorLogThreshold
  slowThresholdMs.value = settings.slowLogThresholdMs
}

/** 关键字输入防抖 300ms。 */
function scheduleLoad() {
  if (debounceTimer) clearTimeout(debounceTimer)
  debounceTimer = setTimeout(() => {
    page.value = 1
    loadLogs()
  }, 300)
}

// ---------------------------------------------------------------- AI 疑似威胁 Top5 双卡
/** 左卡二级域名渐变（紫 → 红）。 */
const AI_DOMAIN_GRADIENT = [
  { offset: 0, color: '#8b5cf6' },
  { offset: 1, color: '#ef4444' }
]
/** 右卡客户端 IP 渐变（橙 → 黄）。 */
const AI_IP_GRADIENT = [
  { offset: 0, color: '#f97316' },
  { offset: 1, color: '#fbbf24' }
]

/** 超长标签（域名/IPv6）截断显示，Tooltip 仍展示全量。 */
function shortenAiLabel(text) {
  const s = String(text ?? '')
  return s.length > 20 ? `${s.slice(0, 19)}…` : s
}

/** 共享 Top5 横向条形图配置构造器（仅渐变色不同）。 */
function buildAiBarOption(items, colorStops) {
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
      data: list.map(item => shortenAiLabel(item.name)),
      axisTick: { show: false },
      axisLine: { show: false },
      axisLabel: { color: '#3c4a5a', fontSize: 12 }
    },
    series: [
      {
        type: 'bar',
        barWidth: 16,
        data: list.map(item => Number(item.value) || 0),
        itemStyle: {
          borderRadius: [0, 9, 9, 0],
          color: { type: 'linear', x: 0, y: 0, x2: 1, y2: 0, colorStops }
        }
      }
    ]
  }
}

/** 惰性初始化两个 ECharts 实例（容器隐藏时 init 会得到 0 尺寸，需切页后可见再 init）。 */
function ensureAiCharts() {
  if (aiDomainRef.value && !aiDomainChart) {
    aiDomainChart = echarts.init(aiDomainRef.value)
  }
  if (aiIpRef.value && !aiIpChart) {
    aiIpChart = echarts.init(aiIpRef.value)
  }
}

/** 释放图表实例（组件卸载时避免内存泄漏）。 */
function disposeAiCharts() {
  if (aiDomainChart) {
    aiDomainChart.dispose()
    aiDomainChart = null
  }
  if (aiIpChart) {
    aiIpChart.dispose()
    aiIpChart = null
  }
}

/** 加载并渲染两张 Top5 横向条形图（与当前时间范围同步刷新）。 */
async function loadAiTopStats() {
  const now = Date.now()
  try {
    const data = await fetchAiDgaTopStats({ from: now - rangeMs.value, to: now })
    const topDomains = Array.isArray(data?.topDomains) ? data.topDomains : []
    const topIps = Array.isArray(data?.topIps) ? data.topIps : []
    aiDomainEmpty.value = topDomains.length === 0
    aiIpEmpty.value = topIps.length === 0
    ensureAiCharts()
    aiDomainChart?.setOption(buildAiBarOption(topDomains, AI_DOMAIN_GRADIENT), true)
    aiIpChart?.setOption(buildAiBarOption(topIps, AI_IP_GRADIENT), true)
    aiDomainChart?.resize()
    aiIpChart?.resize()
  } catch (e) {
    // 排行图为辅助信息：失败不阻断日志列表，仅控制台留痕
    console.error('[DNS控制台] AI Top5 统计加载失败:', e)
  }
}

/** 窗口尺寸变化时重绘（图表容器随布局变化）。 */
function handleAiResize() {
  aiDomainChart?.resize()
  aiIpChart?.resize()
}

watch(keyword, scheduleLoad)

onMounted(() => {
  loadSettings()
  loadLogs()
  window.addEventListener('resize', handleAiResize)
})

onBeforeUnmount(() => {
  if (debounceTimer) clearTimeout(debounceTimer)
  window.removeEventListener('resize', handleAiResize)
  disposeAiCharts()
})
</script>

<style scoped>
.log-panel {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.log-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.section-title {
  font-size: 18px;
  font-weight: 600;
  color: #1f2d3d;
}
.head-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}
.log-tabs :deep(.el-tabs__header) {
  margin-bottom: 12px;
}
.log-toolbar {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  padding: 12px 14px;
  margin-bottom: 12px;
  background: #fff;
  border: 1px solid #eef2f7;
  border-radius: 12px;
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.06);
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
.threshold-box {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-left: auto;
}
.threshold-label {
  color: #475569;
  font-size: 13px;
  white-space: nowrap;
}
.threshold-select {
  width: 140px;
}
.threshold-input {
  width: 140px;
}
.limit-hint {
  color: #94a3b8;
  font-size: 12px;
  white-space: nowrap;
}
.log-table {
  width: 100%;
}
.log-pagination {
  margin-top: 14px;
  justify-content: flex-end;
}
.slow-critical {
  color: #ef4444;
  font-weight: 600;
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
/* AI 疑似威胁顶部双卡：左右并排，窄屏自动换行 */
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