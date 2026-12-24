<template>
  <div ref="root" class="animated-model-score" :aria-label="target == null ? '模型评分未取得' : `模型评分 ${target} 分`">
    <div class="model-score-line"><span>模型评分</span><strong :style="target == null ? {} : { color }">{{ target == null ? '—' : Math.round(displayed * 100) / 100 }}</strong></div>
    <div class="model-score-track"><i v-if="target != null" :style="{ width: `${displayed}%`, backgroundColor: color }"></i></div>
  </div>
</template>

<script setup>
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { animatedScore, scoreColor, scorePercent } from './scoreAnimation.js'

const props = defineProps({ score: { type: [Number, String], default: null } })
const root = ref(null)
const displayed = ref(0)
const target = computed(() => scorePercent(props.score))
const color = computed(() => scoreColor(displayed.value))
let frame = 0
let observer
let motion
let visible = false

function animate() {
  cancelAnimationFrame(frame)
  if (target.value == null) { displayed.value = 0; return }
  if (!visible) return
  if (motion?.matches) { displayed.value = target.value; return }
  const from = displayed.value
  const end = target.value
  const start = performance.now()
  const tick = now => {
    displayed.value = animatedScore(from, end, now - start)
    if (now - start < 2200) frame = requestAnimationFrame(tick)
  }
  frame = requestAnimationFrame(tick)
}
watch(target, animate)
onMounted(() => {
  motion = window.matchMedia('(prefers-reduced-motion: reduce)')
  motion.addEventListener('change', animate)
  if (!('IntersectionObserver' in window)) { visible = true; animate(); return }
  observer = new IntersectionObserver(entries => {
    if (entries.some(entry => entry.isIntersecting)) {
      visible = true
      observer.disconnect()
      animate()
    }
  })
  observer.observe(root.value)
})
onUnmounted(() => {
  cancelAnimationFrame(frame)
  observer?.disconnect()
  motion?.removeEventListener('change', animate)
})
</script>

<style scoped>
/* Frame-driven width and color stay synchronized with the displayed number. */
.animated-model-score .model-score-track > i { animation: none; transition: none; }
</style>
