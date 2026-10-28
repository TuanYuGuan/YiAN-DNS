<template>
  <div ref="chartEl" class="chart-box" :style="{ height }"></div>
</template>

<script setup>
import { ref, watch, onMounted, onBeforeUnmount } from 'vue'
import * as echarts from 'echarts'

const props = defineProps({
  option: { type: Object, required: true },
  height: { type: String, default: '300px' }
})

const chartEl = ref(null)
let chart = null

const resize = () => chart && chart.resize()

onMounted(() => {
  chart = echarts.init(chartEl.value)
  chart.setOption(props.option)
  window.addEventListener('resize', resize)
})

watch(
  () => props.option,
  opt => {
    if (chart) chart.setOption(opt, false)
  },
  { deep: true }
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
.chart-box {
  width: 100%;
}
</style>