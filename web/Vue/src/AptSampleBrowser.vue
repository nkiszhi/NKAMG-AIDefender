<template>
  <section class="portal-home-panel apt-sample-panel" aria-labelledby="apt-sample-heading">
    <div class="portal-panel-heading">
      <div><span class="eyebrow">APT SAMPLE LIBRARY</span><h3 id="apt-sample-heading">APT 样本情报</h3></div>
      <button type="button" :disabled="loading" @click="loadPage('')">{{ loading ? '读取中' : '刷新' }}</button>
    </div>
    <p class="apt-sample-description">点击 SHA256 查看检测报告 · 下载 ZIP 解压密码 <code>infected</code></p>
    <p v-if="usage" class="apt-sample-usage">今日下载 {{ usage.files_used }}/{{ usage.files_limit }} 个 · {{ formatBytes(usage.bytes_used) }}/{{ formatBytes(usage.bytes_limit) }}</p>
    <p v-if="message" class="apt-sample-message" role="status">{{ message }}</p>
    <div v-else-if="loading && !samples.length" class="apt-sample-message" role="status">正在读取 APT 样本清单…</div>
    <div v-else-if="samples.length" ref="sampleList" class="apt-sample-list" @mouseenter="paused = true" @mouseleave="paused = false" @focusin="paused = true" @focusout="paused = false">
      <article v-for="sample in samples" :key="sample.sha256" class="apt-sample-row">
        <div class="apt-sample-info">
          <button class="apt-sample-sha" type="button" :title="sample.sha256" @click="$emit('open-sample', sample.sha256)">{{ sample.sha256 }}</button>
          <div class="apt-sample-tags">
            <span v-for="(detail, index) in sampleDetails(sample)" :key="`${index}-${detail}`" class="apt-sample-tag">{{ detail }}</span>
          </div>
        </div>
        <a v-if="encryptedDownloads" :href="`/api-backend/apt/samples/${sample.sha256}/download`" :download="`${sample.sha256}.zip`">下载</a>
        <span v-else class="apt-sample-meta">待更新</span>
      </article>
      <button v-if="nextCursor" class="apt-sample-next" type="button" :disabled="loading" @click="loadPage(nextCursor, true)">加载更多</button>
    </div>
    <p v-else class="apt-sample-message">当前 APT 清单没有可显示的 PE 样本。</p>
  </section>
</template>

<script setup>
import { onMounted, onUnmounted, ref } from 'vue'

defineEmits(['open-sample'])

const samples = ref([])
const nextCursor = ref('')
const usage = ref(null)
const loading = ref(false)
const message = ref('')
const sampleList = ref(null)
const paused = ref(false)
const encryptedDownloads = ref(false)
let scrollTimer

function sampleDetails(sample) {
  return [sample.category, sample.family, sample.filetype, sample.date, formatBytes(sample.file_size)].filter(Boolean)
}

async function loadPage(after, append = false) {
  loading.value = true
  message.value = ''
  try {
    const query = new URLSearchParams({ limit: '50' })
    if (after) query.set('after', after)
    const response = await fetch(`/api-backend/apt/samples?${query}`, { credentials: 'same-origin', cache: 'no-store' })
    const data = await response.json()
    if (!response.ok) throw new Error(data.detail || 'APT 样本清单读取失败')
    samples.value = append ? [...samples.value, ...data.samples] : data.samples
    nextCursor.value = data.next_cursor || ''
    usage.value = data.download_usage || usage.value
    encryptedDownloads.value = data.web_download_format === 'encrypted_zip'
  } catch (error) {
    message.value = error.message || 'APT 样本清单暂时不可用'
  } finally {
    loading.value = false
  }
}

function formatBytes(value) {
  const bytes = Number(value) || 0
  if (bytes < 1024) return `${bytes} B`
  const units = ['KiB', 'MiB', 'GiB', 'TiB']
  let size = bytes / 1024
  let index = 0
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024
    index += 1
  }
  return `${size.toFixed(1)} ${units[index]}`
}

onMounted(() => {
  loadPage('')
  scrollTimer = window.setInterval(() => {
    const list = sampleList.value
    if (!list || paused.value || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return
    if (list.scrollHeight <= list.clientHeight) return
    list.scrollTop = list.scrollTop + 1 >= list.scrollHeight - list.clientHeight ? 0 : list.scrollTop + 1
  }, 80)
})
onUnmounted(() => window.clearInterval(scrollTimer))
</script>
