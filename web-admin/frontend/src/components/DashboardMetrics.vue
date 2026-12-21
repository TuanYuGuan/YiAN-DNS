<!--
  流量看板区块（DashboardMetrics，2026-12-02 布局修订轮）：
  嵌入首页状态视图，「请求域名排行 Top5 / 拦截域名排行 Top5」卡片行之下、
  连接状态卡之上，两张 el-col :md="12" 半宽卡与上下卡片行对齐。
  - 左卡：请求客户端 IP 排行 Top5（ECharts 横向渐变条形图，IPv6 截断 + Tooltip 全量）；
  - 右卡：每小时解析量组合图（柱=实际，线=MLP 预测，同 X 轴对齐；Tooltip 只显示实际与预测）。
  数据流：并行请求 /api/v1/stats 与 /api/v1/metrics/predict/history，
  以整点 epoch 毫秒（hourBucket / targetHourBucket）为对齐键合并为 24 点序列。
  ECharts 按需引入（echarts/core + Bar/Line + Grid/Tooltip/Legend + CanvasRenderer）；
  组件随首页 v-if 挂载/卸载，onBeforeUnmount dispose 并移除 resize 监听。
  注：本组件为多根 fragment，Dashboard.vue 的 scoped .panel 样式不会穿透，
  面板样式在本组件内按首页 .panel/.panel-title 同值复刻（356px 高度与上下卡对齐）。
-->
<template>
  <el-col :xs="24" :md="12">
    <div class="panel">
      <div class="panel-title">请求客户端 IP 排行 Top5</div>
      <div ref="topClientsRef" class="metrics-chart" />
      <p v-if="topEmpty" class="metrics-empty">暂无客户端请求数据（窗口 24h）</p>
    </div>
  </el-col>
  <el-col :xs="24" :md="12">
    <div class="panel">
      <div class="panel-title">每小时解析量</div>
      <div ref="compareRef" class="metrics-chart" />
      <p v-if="compareEmpty" class="metrics-empty">暂无预测历史（MLP 引擎尚未产出或持久化未启用）</p>
    </div>
  </el-col>

</template>

<script setup>
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
// ECharts 按需引入：仅注册本区块使用的图表/组件/渲染器，禁止全量 import * as echarts from 'echarts'
import * as echarts from 'echarts/core'
import { BarChart, LineChart } from 'echarts/charts'
import { GridComponent, LegendComponent, TooltipComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import { fetchPredictHistory, fetchTrafficStats } from '../api/stats.js'

echarts.use([BarChart, LineChart, GridComponent, LegendComponent, TooltipComponent, CanvasRenderer])

const HOUR_MS = 3_600_000
const WINDOW_POINTS = 24
const GRID_LINE_COLOR = '#f0f2f5'

const topClientsRef = ref(null)
const compareRef = ref(null)
const topEmpty = ref(false)
const compareEmpty = ref(false)


let topChart = null
let compareChart = null
// 完整 IP 列表（Y 轴截断显示，Tooltip 取全量）
let fullClientIps = []

const fmt = n => Number(n ?? 0).toLocaleString('zh-CN')


/** IPv6 等超长地址截断为 13 位 + 省略号（IPv4 最长 15 位不受影响）。 */
function shortenIp(ip) {
  const text = String(ip ?? '')
  return text.length > 15 ? `${text.slice(0, 13)}…` : text
}

/** 整点 epoch 毫秒 → `12-01 09:00` 轴标签（本地时区）。 */
function formatHourLabel(ms) {
  const date = new Date(ms)
  const pad = v => String(v).padStart(2, '0')
  return `${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:00`
}

/** 生成以当前开放小时为末端的 24 个整点桶（升序）。 */
function buildHourSkeleton(nowMs) {
  const openHour = Math.floor(nowMs / HOUR_MS) * HOUR_MS
  const buckets = []
  for (let offset = WINDOW_POINTS - 1; offset >= 0; offset--) {
    buckets.push(openHour - offset * HOUR_MS)
  }
  return buckets
}

/**
 * 核心数据处理：把两个异源 JSON 数组按时间戳对齐合并为 ECharts 序列。
 * 真实量键 = stats.hourlyTraffic[].hourBucket；预测键 = history.points[].targetHourBucket；
 * 预测缺位保持 null（折线断点如实反映"该小时无预测记录"），柱缺位补 0。
 */
function alignSeries(buckets, hourlyTraffic, predictions) {
  const actualMap = new Map((hourlyTraffic ?? []).map(p => [Number(p.hourBucket), Number(p.queryCount)]))
  const predictedMap = new Map((predictions ?? []).map(p => [Number(p.targetHourBucket), Number(p.predictedHourlyCount)]))
  return {
    labels: buckets.map(formatHourLabel),
    actual: buckets.map(bucket => actualMap.get(bucket) ?? 0),
    predicted: buckets.map(bucket => {
      const value = predictedMap.get(bucket)
      return Number.isFinite(value) ? value : null
    }),
  }
}

/** 柱线同轴共享量纲（双轴会让对比刻度错位，需求明确"共享量级"，故单轴实现）。 */
function buildCompareOption(aligned) {
  return {
    tooltip: {
      trigger: 'axis',
      formatter: compareTooltipFormatter,
    },
    legend: {
      top: 0,
      right: 8,
      itemWidth: 14,
      textStyle: { color: '#5b6b7f' },
    },
    grid: { left: 8, right: 16, top: 32, bottom: 8, containLabel: true },
    xAxis: {
      type: 'category',
      data: aligned.labels,
      boundaryGap: true,
      axisLine: { lineStyle: { color: '#dfe6ee' } },
      axisLabel: { color: '#5b6b7f', fontSize: 11 },
    },
    yAxis: {
      type: 'value',
      name: '解析次数',
      nameTextStyle: { color: '#5b6b7f' },
      axisLabel: { color: '#5b6b7f', formatter: value => fmt(value) },
      splitLine: { lineStyle: { color: GRID_LINE_COLOR } },
    },
    series: [
      {
        name: '实际解析量',
        type: 'bar',
        data: aligned.actual,
        barWidth: 18,
        itemStyle: { color: '#1890ff', borderRadius: [3, 3, 0, 0] },
      },
      {
        name: '预测解析量',
        type: 'line',
        data: aligned.predicted,
        smooth: true,
        symbol: 'circle',
        symbolSize: 6,
        connectNulls: false,
        itemStyle: { color: '#52c41a' },
        lineStyle: { width: 2, color: '#52c41a' },
      },
    ],
  }
}

/** 悬浮同显：实际 | 预测（如 实际: 120,000 | 预测: 115,000）。 */
function compareTooltipFormatter(params) {
  if (!Array.isArray(params) || params.length === 0) {
    return ''
  }
  const find = name => params.find(item => item.seriesName === name)
  const actualItem = find('实际解析量')
  const predictedItem = find('预测解析量')
  const actual = actualItem ? Number(actualItem.value) : null
  const predicted = predictedItem ? Number(predictedItem.value) : null
  const lines = [`<strong>${params[0].axisValue}</strong>`]
  lines.push(`实际: ${actual == null ? '—' : fmt(actual)} | 预测: ${predicted == null ? '—' : fmt(predicted)}`)
  return lines.join('<br/>')
}

/** 左卡横向条形图：渐变蓝柱 + 圆角 + 精简网格；Tooltip 展示完整 IP。 */
function buildTopClientsOption(hits) {
  fullClientIps = hits.map(item => item.clientIp)
  return {
    tooltip: {
      trigger: 'item',
      formatter: params => `${fullClientIps[params.dataIndex] ?? params.name}<br/>请求次数: ${fmt(params.value)}`,
    },
    grid: { left: 8, right: 28, top: 8, bottom: 8, containLabel: true },
    xAxis: {
      type: 'value',
      name: '请求次数',
      nameTextStyle: { color: '#5b6b7f' },
      axisLabel: { color: '#5b6b7f', formatter: value => fmt(value) },
      splitLine: { lineStyle: { color: GRID_LINE_COLOR } },
    },
    yAxis: {
      type: 'category',
      inverse: true,
      data: hits.map(item => shortenIp(item.clientIp)),
      axisTick: { show: false },
      axisLine: { show: false },
      axisLabel: { color: '#3c4a5a', fontSize: 12 },
    },
    series: [
      {
        name: '请求次数',
        type: 'bar',
        barWidth: 18,
        data: hits.map(item => ({
          value: item.hits,
          name: shortenIp(item.clientIp),
        })),
        itemStyle: {
          borderRadius: [0, 9, 9, 0],
          color: {
            type: 'linear',
            x: 0,
            y: 0,
            x2: 1,
            y2: 0,
            colorStops: [
              { offset: 0, color: '#1890ff' },
              { offset: 1, color: '#36cfc9' },
            ],
          },
        },
      },
    ],
  }
}

function safeDispose(chart) {
  if (chart) {
    chart.dispose()
  }
  return null
}

function handleWindowResize() {
  topChart?.resize()
  compareChart?.resize()
}

async function loadBoard() {
  try {
    // 核心数据流：并行请求两个异源端点，再按整点时间戳对齐合并
    const [stats, history] = await Promise.all([
      fetchTrafficStats(),
      fetchPredictHistory().catch(error => {
        console.error('[DNS控制台] 流量统计数据加载失败（可独立降级）', error)
        return { points: [] }
      }),
    ])
    const buckets = buildHourSkeleton(Date.now())
    const hourlyTraffic = stats?.hourlyTraffic ?? []
    const predictions = history?.points ?? []

    // 左卡：客户端 IP Top5
    const topClients = (stats?.topClients ?? []).slice(0, 5)
    topEmpty.value = topClients.length === 0
    topChart?.setOption(buildTopClientsOption(topClients), true)

    // 右卡：真实 vs 预测（按 hourBucket / targetHourBucket 对齐合并）
    const aligned = alignSeries(buckets, hourlyTraffic, predictions)
    compareEmpty.value = aligned.actual.every(v => v === 0) && aligned.predicted.every(v => v == null)
    compareChart?.setOption(buildCompareOption(aligned), true)
  } catch (error) {
    console.error('[DNS控制台] 流量统计数据加载失败', error)
    // 统一 401 口径降噪（12-21 修复）：401 已由 http.js 清会话并跳回登录页，
    // 首登强制改密期间 409 由改密弹窗承接——两者均不再把鉴权状态顶成红色提示，
    // 避免「打开页面顶部报 401 Unauthorized: GET /api/v1/stats」；其余错误照旧提示
    if (error?.status !== 401 && error?.status !== 409) {
      ElMessage.error(error?.message || '流量统计数据加载失败')
    }
  }
}

onMounted(async () => {
  topChart = echarts.init(topClientsRef.value)
  compareChart = echarts.init(compareRef.value)
  window.addEventListener('resize', handleWindowResize)
  await loadBoard()
})

onBeforeUnmount(() => {
  window.removeEventListener('resize', handleWindowResize)
  topChart = safeDispose(topChart)
  compareChart = safeDispose(compareChart)
})
</script>

<style scoped>
/* 与首页 .panel 同值复刻（Dashboard.vue scoped 样式不穿透子组件）：
   356px 固定高与上下卡片行完全对齐 */
.panel {
  background: var(--yd-card-bg, #fff);
  border: none;
  border-radius: var(--yd-card-radius, 8px);
  padding: 18px 20px;
  box-shadow: var(--yd-card-shadow, 0 2px 12px 0 rgba(0, 0, 0, 0.05));
  height: 356px;
  position: relative;
  box-sizing: border-box;
}

.panel-title {
  font-size: 14px;
  font-weight: 600;
  color: #334155;
  margin-bottom: 8px;
}

.metrics-chart {
  width: 100%;
  height: 300px;
}

.metrics-empty {
  position: absolute;
  left: 0;
  right: 0;
  top: 55%;
  margin: 0;
  text-align: center;
  font-size: 13px;
  color: #9aa8b6;
}

</style>