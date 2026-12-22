<template>
  <div class="batch-root">
    <input ref="folderPicker" hidden type="file" webkitdirectory multiple @change="chooseFiles" />
    <input ref="filePicker" hidden type="file" multiple @change="chooseFiles" />

    <section v-if="mode === 'history' || files.length || batch || error" class="batch-panel"
      :class="{ 'batch-upload': mode === 'upload' }" aria-label="批次明细">
    <header v-if="mode === 'history'" class="batch-toolbar">
      <strong>批次记录</strong>
      <div class="batch-actions">
        <button class="portal-account-button" type="button" :disabled="busy" @click="refresh">刷新</button>
      </div>
    </header>

    <p v-if="error" class="portal-auth-error" role="alert">{{ error }}</p>
    <p v-if="progress" class="batch-note" role="status">{{ progress }}</p>

    <div v-if="files.length && !batch" class="batch-preview">
      <strong>待上传 {{ files.length }} 个文件 · {{ sizeLabel(totalSize) }}</strong>
      <small class="batch-note">最多 100 个文件 · 单文件上限 {{ sizeLabel(maxSize) }}</small>
      <ul><li v-for="file in files" :key="filePath(file)">{{ filePath(file) }} <small>{{ sizeLabel(file.size) }}</small></li></ul>
      <div class="batch-actions">
        <button class="portal-primary-button" type="button" :disabled="busy" @click="submitFiles">确认上传</button>
        <button v-if="mode === 'upload'" class="portal-account-button" type="button" :disabled="busy" @click="clearBatch">清除选择</button>
      </div>
    </div>

    <template v-for="row in (mode === 'history' ? rows : [null])" :key="row?.batch_id || 'upload'">
      <div v-if="row" class="batch-row" :class="{ 'batch-row-current': row.batch_id === initialBatch }">
        <div class="batch-row-name"><strong>{{ row.total }} 个样本检测</strong><code>{{ row.batch_id }}</code></div>
        <span class="portal-task-status batch-status" :class="`status-${row.status}`">
          <i aria-hidden="true"></i>{{ label(row.status) }}
        </span>
        <time :datetime="row.created_at">{{ timeLabel(row.created_at) }}</time>
        <button class="portal-account-button" type="button" :disabled="busy"
          :aria-expanded="batch?.batch_id === row.batch_id" :aria-controls="'batch-detail-' + row.batch_id"
          @click="toggleDetails(row.batch_id)">{{ batch?.batch_id === row.batch_id ? '收起' : '展开' }}</button>
      </div>
      <div v-if="batch && (!row || row.batch_id === batch.batch_id)" :id="'batch-detail-' + batch.batch_id"
        :class="{ 'batch-details': row }">
      <div class="batch-summary">
        <strong class="portal-task-status batch-status" :class="`status-${batch.status}`">
          <i aria-hidden="true"></i>{{ label(batch.status) }}
        </strong>
        <span v-for="(count, state) in batch.counts" :key="state">{{ label(state) }} {{ count }}</span>
        <span v-if="batch.notification_status">{{ mailLabel[batch.notification_status] }}</span>
      </div>

      <div v-if="batch.status === 'uploading'" class="batch-actions batch-note">
        <template v-if="batch.counts.pending_upload">
          <button class="portal-account-button" type="button" :disabled="busy" @click="folderPicker.click()">选择原文件夹</button>
          <button class="portal-account-button" type="button" :disabled="busy" @click="filePicker.click()">选择缺少的文件</button>
          <button v-if="files.length" class="portal-primary-button" type="button" :disabled="busy" @click="submitFiles">确认补传</button>
        </template>
        <label v-if="batch.counts.received && excluded.length"><input v-model="acceptExclusions" type="checkbox" :disabled="busy" /> 排除 {{ excluded.length }} 个无效或未上传文件</label>
        <button v-if="batch.counts.received && (!excluded.length || acceptExclusions)"
          class="portal-primary-button" type="button" :disabled="busy" @click="seal">
          {{ excluded.length ? '仅检测已接收文件' : '加入检测队列' }}
        </button>
      </div>
      <p v-if="batch.status === 'uploading' && batch.counts.pending_upload" class="batch-note">
        {{ files.length ? `已选 ${files.length} 个文件，确认补传后，接收齐全即自动排队。` : '选择原文件夹或缺少的文件，补传齐全后自动排队。' }}
      </p>

      <div v-if="mode === 'history' || batch.status === 'uploading'" class="portal-task-table-scroll">
        <table class="portal-task-table batch-table">
          <thead><tr><th>文件 / SHA256</th><th>大小</th><th>状态</th><th>检测结果</th><th v-if="mode === 'history'" class="portal-task-action">操作</th></tr></thead>
          <tbody>
            <tr v-for="item in batch.items" :key="item.item_id">
              <td class="portal-task-identity"><strong>{{ item.relative_path }}</strong><code>{{ item.sha256 || item.expected_sha256 }}</code></td>
              <td>{{ sizeLabel(item.file_size ?? item.expected_size) }}</td>
              <td>
                <span class="portal-task-status batch-status" :class="`status-${item.status}`">
                  <i aria-hidden="true"></i>{{ label(item.status) }}
                </span>
                <small v-if="uploadErrors[item.item_id] || item.error_code" class="batch-code">{{ uploadErrors[item.item_id] || batchErrorMessage(item.error_code) }}</small>
              </td>
              <td>{{ verdict(item.result) }}</td>
              <td v-if="mode === 'history'" class="portal-task-action">
                <button v-if="item.status === 'completed' && item.result" type="button" @click="$emit('open-report', { batchId: batch.batch_id, item })">查看检测结果 →</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="batch-actions batch-note">
        <button v-if="row && batch.status !== 'uploading'" class="portal-account-button" type="button" :disabled="busy" @click="download">导出 CSV</button>
        <button v-if="['uploading', 'pending_schedule', 'running'].includes(batch.status)" class="portal-account-button" type="button" :disabled="busy" @click="cancelBatch">取消未执行条目</button>
        <button v-if="mode === 'upload'" class="portal-account-button" type="button" :disabled="busy" @click="$emit('open-batch', batch.batch_id)">打开任务中心 →</button>
        <button v-if="mode === 'upload' && batch.status !== 'uploading'" class="portal-account-button" type="button" @click="clearBatch">新建批次</button>
      </div>
      </div>
    </template>

    <template v-if="mode === 'history'">
      <p v-if="!rows.length && !error" class="portal-task-empty">{{ busy ? '正在读取批次…' : '当前账号暂无批量检测记录。' }}</p>
      <button v-if="nextPage" class="portal-account-button" type="button" :disabled="busy" @click="run(() => loadList(true))">加载更多</button>
    </template>
    </section>
  </div>
</template>

<script setup>
import { computed, onMounted, onUnmounted, ref, shallowRef } from 'vue'
import { hashFile } from './hashFile.js'

const props = defineProps({
  mode: { type: String, required: true },
  api: { type: Function, required: true },
  baseUrl: { type: String, required: true },
  csrfToken: { type: String, required: true },
  maxSize: { type: Number, required: true },
  initialBatch: { type: String, default: '' },
  expandInitial: Boolean
})
const emit = defineEmits(['open-batch', 'open-report', 'single-file'])
defineExpose({ openPicker, acceptFiles })

const folderPicker = ref()
const filePicker = ref()
const files = shallowRef([])
const rows = ref([])
const batch = ref(null)
const nextPage = ref(null)
const acceptExclusions = ref(false)
const busy = ref(false)
const error = ref('')
const progress = ref('')
const uploadErrors = ref({})
const lifetime = new AbortController()
let manifest
let timer

const states = {
  uploading: '待补传', pending_upload: '待上传', received: '已接收', invalid: '无效文件',
  excluded: '已排除', pending_schedule: '排队中', queued: '排队中', running: '检测中',
  completed: '已完成', failed: '失败', partial_failure: '部分完成', cancelled: '已取消', needs_review: '结果待核对'
}
const mailLabel = { pending: '邮件待发送', sending: '邮件发送中', sent: '邮件已提交', failed: '邮件发送失败', skipped: '邮件已跳过' }
const label = status => states[status] || status
const filePath = file => file.webkitRelativePath || file.name
const totalSize = computed(() => files.value.reduce((sum, file) => sum + file.size, 0))
const excluded = computed(() => batch.value?.items.filter(item => ['invalid', 'pending_upload'].includes(item.status)) || [])

function batchErrorMessage(code) {
  if (code === 'MODEL_REQUIRED_FEATURES_MISSING') return '模型未能提取所需特征，无法给出判定'
  return code
}

function sizeLabel(size) {
  return size < 1048576 ? `${size.toLocaleString()} B` : `${(size / 1048576).toFixed(1)} MiB`
}

function timeLabel(value) {
  return new Date(value).toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai', hour12: false })
}

function verdict(result) {
  if (result?.is_malicious === true) return result.virus_name || '检出风险'
  if (result?.is_malicious === false) return '未检出'
  return '—'
}

async function request(path, body) {
  const { data } = await props.api.post(`${props.baseUrl}/detect/account/batches/${path}`, body, {
    headers: { 'X-CSRF-Token': props.csrfToken }, signal: lifetime.signal,
    timeout: body instanceof FormData ? 600000 : 15000
  })
  return data
}

async function run(action) {
  if (busy.value || lifetime.signal.aborted) return
  busy.value = true
  error.value = ''
  try {
    await action()
  } catch (reason) {
    if (lifetime.signal.aborted) return
    const detail = reason.response?.data?.detail
    error.value = reason.response?.status === 429 ? '请求过于频繁。请稍后补传，已接收文件会保留。'
      : typeof detail === 'string' ? detail : (reason.message || '操作未完成，请重试。')
  } finally {
    busy.value = false
    progress.value = ''
  }
}

function openPicker(kind) {
  if (busy.value) return
  if (batch.value?.status === 'uploading') {
    emit('open-batch', batch.value.batch_id)
    return
  }
  const picker = kind === 'folder' ? folderPicker : filePicker
  picker.value?.click()
}

function chooseFiles(event) {
  const isFolder = event.target === folderPicker.value
  const selected = Array.from(event.target.files)
  event.target.value = ''
  acceptFiles(selected, isFolder)
}

function acceptFiles(selected, isFolder = false) {
  if (busy.value) return
  if (!selected.length) return
  if (props.mode === 'upload' && batch.value?.status !== 'uploading') {
    clearBatch()
    if (!isFolder && selected.length === 1) {
      emit('single-file', selected[0])
      return
    }
  }
  error.value = ''
  if (selected.length > 100) { error.value = '最多选择 100 个文件，请缩小选择范围。'; return }
  if (new Set(selected.map(filePath)).size !== selected.length) { error.value = '所选文件存在同名路径，请从文件夹选择。'; return }
  if (!batch.value && selected.some(file => file.size === 0 || file.size > props.maxSize)) {
    error.value = '清单中有空文件或超限文件，请调整选择。'
    return
  }
  files.value = selected
  manifest = undefined
  acceptExclusions.value = false
}

function identifier() {
  return [...crypto.getRandomValues(new Uint8Array(16))].map(byte => byte.toString(16).padStart(2, '0')).join('')
}

function submitFiles() {
  return run(async () => {
    if (!batch.value) {
      if (!manifest) {
        const items = []
        for (const file of files.value) {
          progress.value = `核对文件 ${items.length + 1} / ${files.value.length}`
          items.push({ item_id: identifier(), relative_path: filePath(file), file_size: file.size,
            sha256: await hashFile(file, { signal: lifetime.signal }) })
        }
        manifest = { request_id: identifier(), items }
      }
      batch.value = await request('create', manifest)
    } else {
      await readBatch(batch.value.batch_id)
    }
    if (batch.value.status !== 'uploading') {
      if (props.mode === 'upload') emit('open-batch', batch.value.batch_id)
      return
    }
    acceptExclusions.value = false
    const selected = new Map(files.value.map(file => [filePath(file), file]))
    const missing = batch.value.items.filter(item => item.status === 'pending_upload')
    // The file picker omits the folder path. Recover it only for a matching file identity.
    for (const file of files.value) {
      if (file.webkitRelativePath || missing.some(item => item.relative_path === file.name)) continue
      const candidates = missing.filter(item => !selected.has(item.relative_path)
        && item.relative_path.split('/').pop() === file.name && item.expected_size === file.size)
      if (!candidates.length) continue
      const sha256 = await hashFile(file, { signal: lifetime.signal })
      for (const item of candidates) {
        if (item.expected_sha256 === sha256) selected.set(item.relative_path, file)
      }
    }
    const pending = missing.filter(item => selected.has(item.relative_path))
    if (!pending.length && excluded.value.length) throw new Error('所选文件与待补传清单不匹配。请重选原文件夹。')
    for (const [index, item] of pending.entries()) {
      progress.value = `上传文件 ${index + 1} / ${pending.length}`
      const file = selected.get(item.relative_path)
      if (file.size !== item.expected_size) {
        uploadErrors.value[item.item_id] = '文件大小与原清单不一致，请选择原文件。'
        continue
      }
      const form = new FormData()
      form.append('file', file)
      delete uploadErrors.value[item.item_id]
      try {
        batch.value = await uploadItem(item, form, index, pending.length)
      } catch (reason) {
        const detail = reason.response?.data?.detail
        if (detail?.code !== 'UPLOAD_FILE_UNAVAILABLE') throw reason
        uploadErrors.value[item.item_id] = detail.message
      }
    }
    if (batch.value.counts.received && !excluded.value.length) {
      await queueBatch([])
    } else {
      error.value = '还有文件待补传或无效。补传齐全后会自动排队。'
    }
  })
}

async function uploadItem(item, form, index, total) {
  const path = `${batch.value.batch_id}/items/${item.item_id}/upload`
  try {
    return await request(path, form)
  } catch (reason) {
    if (reason.response?.status !== 429) throw reason
    const seconds = Math.max(1, Math.min(60, Number(reason.response.headers?.['retry-after']) || 60))
    progress.value = `请求过于频繁，${seconds} 秒后继续上传 ${index + 1} / ${total}`
    await new Promise(resolve => setTimeout(resolve, seconds * 1000))
    lifetime.signal.throwIfAborted()
    return request(path, form)
  }
}

function seal() {
  return run(() => queueBatch(excluded.value.map(item => item.item_id)))
}

async function queueBatch(excludedIds) {
  progress.value = '正在加入检测队列…'
  batch.value = await request(`${batch.value.batch_id}/seal`, { excluded_item_ids: excludedIds })
  updateRow()
  if (props.mode === 'upload') emit('open-batch', batch.value.batch_id)
}

function cancelBatch() {
  if (!window.confirm('取消尚未执行的条目？已开始检测的文件会继续处理。')) return
  return run(async () => {
    batch.value = await request(`${batch.value.batch_id}/cancel`)
    updateRow()
  })
}

function clearBatch() {
  batch.value = null
  files.value = []
  uploadErrors.value = {}
  manifest = undefined
  acceptExclusions.value = false
  error.value = ''
}

async function loadList(append = false) {
  const data = await request('list', { limit: 20, before_id: append ? nextPage.value : null })
  const existingIds = new Set(rows.value.map(row => row.batch_id))
  rows.value = append ? [...rows.value, ...data.batches.filter(row => !existingIds.has(row.batch_id))] : data.batches
  nextPage.value = data.next_before_id
}

async function readBatch(id) {
  batch.value = await request(`${id}/query`)
  updateRow()
}

function updateRow() {
  const row = rows.value.find(row => row.batch_id === batch.value.batch_id)
  if (row) row.status = batch.value.status
}

function refresh() {
  return run(async () => {
    await loadList()
    if (batch.value && rows.value.some(row => row.batch_id === batch.value.batch_id)) {
      await readBatch(batch.value.batch_id)
    } else if (batch.value) {
      clearBatch()
    }
  })
}

function toggleDetails(id) {
  const isOpen = batch.value?.batch_id === id
  clearBatch()
  if (!isOpen) return run(() => readBatch(id))
}

function download() {
  return run(async () => {
    const data = await request(`${batch.value.batch_id}/csv`)
    const url = URL.createObjectURL(new Blob([data.content], { type: 'text/csv;charset=utf-8' }))
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = data.filename
    anchor.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  })
}

function startPolling() {
  timer = setInterval(() => {
    if (rows.value.some(row => ['pending_schedule', 'running'].includes(row.status))
      || ['pending', 'sending'].includes(batch.value?.notification_status)) {
      void run(async () => {
        if (rows.value.length <= 20) await loadList()
        if (batch.value) await readBatch(batch.value.batch_id)
      })
    }
  }, 5000)
}
onMounted(() => {
  if (props.mode === 'history') {
    void run(async () => {
      await loadList()
      if (props.expandInitial && props.initialBatch) {
        await readBatch(props.initialBatch)
        if (!rows.value.some(row => row.batch_id === props.initialBatch)) {
          rows.value.unshift({ batch_id: batch.value.batch_id, status: batch.value.status,
            total: batch.value.total, created_at: batch.value.created_at })
        }
      }
    })
    startPolling()
  }
})
onUnmounted(() => {
  clearInterval(timer)
  lifetime.abort()
})
</script>

<style scoped>
.batch-panel { padding: 18px; min-width: 0; }
.batch-upload { width: min(100%, 1040px); margin: 14px auto 0; border: 1px solid #314263; border-radius: 11px; background: #141f33; }
.batch-toolbar, .batch-actions, .batch-summary { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.batch-toolbar { justify-content: space-between; }
.batch-note, .batch-code { display: block; margin-top: 4px; color: #a0b3d7; }
.batch-actions.batch-note { display: flex; margin: 12px 0 0; }
.batch-summary, .batch-preview { margin: 14px 0; padding: 12px; border-radius: 8px; background: #192842; color: #d7e3f8; }
.batch-row { display: grid; grid-template-columns: minmax(0, 1fr) minmax(5rem, .35fr) minmax(9rem, .55fr) auto; gap: 12px; align-items: center; padding: 12px; border-bottom: 1px solid #2b3952; color: #c0cde1; }
.batch-row-current, .batch-details { background: #141f33; }
.batch-row-name { min-width: 0; display: flex; align-items: baseline; flex-wrap: wrap; column-gap: 12px; }
.batch-row-name code { overflow-wrap: anywhere; color: #9badc9; }
.batch-status {
  justify-self: start;
  padding: 4px 9px;
  border: 1px solid color-mix(in srgb, currentColor 25%, transparent);
  border-radius: 999px;
  background: color-mix(in srgb, currentColor 10%, transparent);
  font-weight: 600;
  line-height: 1.35;
}
.batch-status.status-running { color: #99c3ff; }
.batch-status.status-pending_schedule, .batch-status.status-queued { color: #c7b6ff; }
.batch-status.status-partial_failure, .batch-status.status-needs_review,
.batch-status.status-uploading, .batch-status.status-pending_upload { color: #e9c77a; }
.batch-status.status-invalid { color: #f18a9b; }
.batch-code { overflow-wrap: anywhere; }
.batch-details { padding: 1px 12px 12px; }
.batch-actions button:disabled { opacity: .55; cursor: not-allowed; }
.batch-preview ul { margin: 8px 0 12px; padding-left: 20px; max-height: 145px; overflow: auto; overflow-wrap: anywhere; }
.batch-preview li small { color: #a0b3d7; }
.batch-table { margin-top: 12px; }
.batch-table .portal-task-identity { overflow-wrap: anywhere; }
@media (max-width: 620px) {
  .batch-row { grid-template-columns: minmax(0, 1fr) auto; }
  .batch-row-name code { font-size: 11px; }
}
</style>
