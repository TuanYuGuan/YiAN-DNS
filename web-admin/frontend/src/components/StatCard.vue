<template>
  <div class="stat-card">
    <div class="stat-title">{{ title }}</div>
    <div class="stat-value" :style="{ color }">{{ value }}</div>
    <div ref="chartEl" class="stat-spark"></div>
  </div>
</template>

<script setup>
import { ref, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import * as echarts from 'echarts'

const props = defineProps({
  title: { type: String, required: true },
  value: { type: String, required: true },
  color: { type: String, default: '#3b82f6' },
  trend: { type: Array, default: () => [] },
  // 历史曲线：起始 epoch 秒、点间隔秒；为 0 时退化为本地 sparkline
  trendStartSeconds: { type: Number, default: 0 },
  trendStepSeconds: { type: Number, default: 0 },
  trendUnit: { type: String, default: '' },
  trendLabel: { type: String, default: '' },
  trendSmooth: { type: Boolean, default: true },
  trendMin: { type: Number, default: null },
  trendMax: { type: Number, default: null },
  // 第二条折线（P50/P95、P99/999 双值卡各画一条，避免只显示一个值）
  trend2: { type: Array, default: () => [] },
  trend2Label: { type: String, default: '' },
  trend2Color: { type: String, default: '' }
})

const chartEl = ref(null)
let chart = null

const pad = n => String(n).padStart(2, '0')

function formatEpoch(epochSecond) {
  const d = new Date(epochSecond * 1000)
  const date = `${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
  const time = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
  if (props.trendStepSeconds >= 3600) {
    return `${date} ${pad(d.getHours())}:00`
  }
  if (props.trendStepSeconds >= 60) {
    return `${date} ${pad(d.getHours())}:${pad(d.getMinutes())}`
  }
  return `${date} ${time}`
}

const hasTimeAxis = computed(() =>
  props.trendStartSeconds > 0 && props.trendStepSeconds > 0)

// 折线点数取两条线的较大值，保证双线 x 轴对齐
const pointCount = computed(() =>
  Math.max(props.trend.length, props.trend2.length))

// 悬停值格式：无数据（null）显示 null；有值显示 数值+单位。
// 实时指标（当前 QPS、P 分位）的空采样点在数据层保留为 null；
// 小时级非实时指标的空桶已在数据层归 0，悬停显示历史小时 + 0。
function formatPointValue(raw) {
  if (raw == null || (typeof raw === 'number' && Number.isNaN(raw))) {
    return 'null'
  }
  return `${raw}${props.trendUnit}`
}

const option = computed(() => ({
  animation: false,
  grid: { left: 0, right: 0, top: 10, bottom: 0 },
  tooltip: hasTimeAxis.value
    ? {
        trigger: 'axis',
        confine: true,
        axisPointer: { type: 'line' },
        formatter: params => {
          const list = Array.isArray(params) ? params : [params]
          const visible = list.filter(p => p != null)
          if (!visible.length) return ''
          const index = Number(visible[0].dataIndex)
          const epochSecond = props.trendStartSeconds + index * props.trendStepSeconds
          const lines = visible.map(p => {
            const label = p.seriesName || props.trendLabel || props.title
            return `${label}：${formatPointValue(p.value)}`
          })
          return `${formatEpoch(epochSecond)}<br/>${lines.join('<br/>')}`
        }
      }
    : { show: false },
  xAxis: {
    type: 'category',
    show: false,
    boundaryGap: false,
    data: Array.from({ length: pointCount.value }, (_, i) => i)
  },
  yAxis: {
    type: 'value',
    show: false,
    min: props.trendMin,
    max: props.trendMax
  },
  series: [
    {
      name: props.trendLabel || props.title,
      type: 'line',
      smooth: props.trendSmooth,
      symbol: 'none',
      showSymbol: false,
      sampling: 'lttb',
      connectNulls: false,
      data: props.trend,
      lineStyle: { width: 2, color: props.color },
      areaStyle: {
        color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
          { offset: 0, color: props.color + '66' },
          { offset: 1, color: props.color + '05' }
        ])
      }
    },
    // 第二条折线仅在传入 trend2 时渲染（双值卡两条线都画，折线不再“缺一个值”）
    ...(props.trend2.length
      ? [{
          name: props.trend2Label,
          type: 'line',
          smooth: props.trendSmooth,
          symbol: 'none',
          showSymbol: false,
          sampling: 'lttb',
          connectNulls: false,
          data: props.trend2,
          lineStyle: { width: 2, color: props.trend2Color || props.color },
          areaStyle: {
            color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: (props.trend2Color || props.color) + '40' },
              { offset: 1, color: (props.trend2Color || props.color) + '05' }
            ])
          }
        }]
      : [])
  ]
}))

const resize = () => chart && chart.resize()

onMounted(() => {
  chart = echarts.init(chartEl.value)
  chart.setOption(option.value)
  window.addEventListener('resize', resize)
})

watch(
  () => [
    props.trend,
    props.trend2,
    props.trend2Label,
    props.trend2Color,
    props.color,
    props.trendStartSeconds,
    props.trendStepSeconds,
    props.trendSmooth,
    props.trendMin,
    props.trendMax
  ],
  () => {
    if (chart) chart.setOption(option.value, false)
  }
)

onBeforeUnmount(() => {
  window.removeEventListener('resize', resize)
  if (chart) {
    chart.dispose()
    chart = null
  }
})
</script>

<style scoped>
.stat-card {
  background: var(--yd-card-bg, #fff);
  border: none;
  border-radius: var(--yd-card-radius, 8px);
  padding: 18px 20px 8px;
  box-shadow: var(--yd-card-shadow, 0 2px 12px 0 rgba(0, 0, 0, 0.05));
  height: 148px;
  display: flex;
  flex-direction: column;
}
.stat-title {
  font-size: 13px;
  color: #64748b;
  margin-bottom: 8px;
}
.stat-value {
  font-size: 30px;
  font-weight: 700;
  line-height: 1.1;
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
  transition: color 0.35s ease;
}
.stat-spark {
  flex: 1;
  min-height: 48px;
  margin-top: 8px;
}
</style>