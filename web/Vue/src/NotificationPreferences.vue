<template>
  <section class="personal-notification-settings" :aria-busy="loading || saving">
    <h3>邮件通知</h3>
    <p>检测结束后，将结果摘要与安全建议发送到本账号已验证的邮箱。完整结果可在任务中心查看。</p>
    <p v-if="loading" role="status">正在读取通知设置…</p>
    <template v-else-if="savedValue !== null">
      <div class="notification-options">
        <label><input v-model="singleEnabled" type="checkbox" :disabled="saving" /><span><b>单样本检测邮件</b><small>单个文件检测完成后通知，默认关闭</small></span></label>
        <label><input v-model="batchEnabled" type="checkbox" :disabled="saving" /><span><b>批量检测邮件</b><small>整个批次结束后发送汇总与 CSV，默认开启</small></span></label>
      </div>
      <p>关闭后，尚未开始发送的通知会跳过。已开始发送的邮件可能仍会收到。</p>
      <button type="button" class="portal-account-button" :disabled="saving || (singleEnabled === savedValue.single && batchEnabled === savedValue.batch)" @click="save">{{ saving ? '正在保存…' : '保存通知设置' }}</button>
    </template>
    <p v-if="error" class="portal-auth-error" role="alert">{{ error }} <button v-if="savedValue === null" type="button" class="portal-link-button" @click="load">重试</button></p>
    <p v-if="success" role="status">{{ success }}</p>
  </section>
</template>

<script setup>
import { onUnmounted, ref, watch } from 'vue'

const props = defineProps({ session: { type: Object, required: true } })
const singleEnabled = ref(false)
const batchEnabled = ref(true)
const savedValue = ref(null)
const loading = ref(false)
const saving = ref(false)
const error = ref('')
const success = ref('')
let controller

async function requestPreferences(method) {
  controller?.abort()
  const request = new AbortController()
  controller = request
  const session = props.session
  const timeout = setTimeout(() => request.abort(), 15000)
  error.value = ''
  success.value = ''
  loading.value = method === 'GET'
  saving.value = method === 'PUT'
  try {
    const options = { method, signal: request.signal, cache: 'no-store', credentials: 'same-origin' }
    if (method === 'PUT') {
      options.headers = { 'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf_token }
      options.body = JSON.stringify({ single_email_enabled: singleEnabled.value, batch_email_enabled: batchEnabled.value })
    }
    const response = await fetch('/auth/notification-preferences', options)
    const payload = await response.json().catch(() => ({}))
    if (controller !== request || props.session !== session) return
    if (response.status === 404) throw new Error('账号服务尚未加载邮件通知设置。')
    if (!response.ok) throw new Error(payload.detail || '通知设置暂时不可用，请稍后重试。')
    if (typeof payload.single_email_enabled !== 'boolean' || typeof payload.batch_email_enabled !== 'boolean') throw new Error('通知设置返回异常，请重新读取。')
    singleEnabled.value = payload.single_email_enabled
    batchEnabled.value = payload.batch_email_enabled
    savedValue.value = { single: singleEnabled.value, batch: batchEnabled.value }
    if (method === 'PUT') success.value = '通知设置已保存'
  } catch (cause) {
    if (controller === request) error.value = request.signal.aborted ? '请求超时，请重试。' : cause.message
  } finally {
    clearTimeout(timeout)
    if (controller === request) {
      loading.value = false
      saving.value = false
    }
  }
}

function load() { return requestPreferences('GET') }
function save() { return requestPreferences('PUT') }

watch(() => props.session, () => {
  savedValue.value = null
  singleEnabled.value = false
  batchEnabled.value = true
  void load()
}, { immediate: true })
onUnmounted(() => {
  controller?.abort()
  controller = null
})
</script>

<style scoped>
.notification-options { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; margin: 20px 0; }
.notification-options label { display: flex; align-items: flex-start; gap: 10px; padding: 18px; border: 1px solid #354967; border-radius: 9px; background: #152237; cursor: pointer; }
.notification-options input { width: 18px; height: 18px; flex: 0 0 18px; margin-top: 2px; accent-color: #87a8f7; }
.notification-options b { display: block; font-size: 14px; color: #d9e6fb; }
.notification-options small { display: block; margin-top: 7px; color: #9dafcc; font-size: 12px; line-height: 1.7; }
@media (max-width: 600px) { .notification-options { grid-template-columns: minmax(0, 1fr); } }
</style>
