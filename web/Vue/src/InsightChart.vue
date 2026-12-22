<template>
  <div ref="container" class="insight-chart" role="img" :aria-label="label"></div>
</template>

<script setup>
import { onMounted, onUnmounted, ref, watch } from 'vue'
import { init, use } from 'echarts/core'
import { LineChart, PieChart } from 'echarts/charts'
import { AriaComponent, GridComponent, TooltipComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'

use([LineChart, PieChart, AriaComponent, GridComponent, TooltipComponent, CanvasRenderer])
const props = defineProps({ option: { type: Object, required: true }, label: { type: String, required: true } })
const container = ref(null)
let chart
let observer
const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches
const chartOption = () => ({ ...props.option, animation: !reducedMotion })
onMounted(() => {
  chart = init(container.value, null, { renderer: 'canvas' })
  chart.setOption(chartOption())
  observer = new ResizeObserver(() => chart?.resize())
  observer.observe(container.value)
})
watch(() => props.option, () => chart?.setOption(chartOption(), { notMerge: true }))
onUnmounted(() => {
  observer?.disconnect()
  chart?.dispose()
  chart = null
})
</script>

<style scoped>
.insight-chart { width: 100%; height: 100%; min-width: 0; }
</style>
