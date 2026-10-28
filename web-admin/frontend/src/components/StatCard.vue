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
  trend: { type: Array, default: () => [] }
})

const chartEl = ref(null)
let chart = null

const option = computed(() => ({
  grid: { left: 0, right: 0, top: 10, bottom: 0 },
  xAxis: { type: 'category', show: false, boundaryGap: false, data: props.trend.map((_, i) => i) },
  yAxis: { type: 'value', show: false },
  series: [
    {
      type: 'line',
      smooth: true,
      symbol: 'none',
      data: props.trend,
      lineStyle: { width: 2, color: props.color },
      areaStyle: {
        color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
          { offset: 0, color: props.color + '66' },
          { offset: 1, color: props.color + '05' }
        ])
      }
    }
  ]
}))

const resize = () => chart && chart.resize()

onMounted(() => {
  chart = echarts.init(chartEl.value)
  chart.setOption(option.value)
  window.addEventListener('resize', resize)
})

watch(
  () => [props.trend, props.color],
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
  background: #fff;
  border: 1px solid #eef2f7;
  border-radius: 12px;
  padding: 18px 20px 8px;
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.06);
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
}
.stat-spark {
  flex: 1;
  min-height: 48px;
  margin-top: 8px;
}
</style>