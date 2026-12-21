<template>
  <section class="personal-notification-settings" :aria-busy="loading || saving">
    <h3>邮件通知</h3>
    <p>检测结束后，将结果摘要与安全建议发送到本账号已验证的邮箱。完整结果可在任务中心查看。</p>
    <p v-if="loading" role="status">正在读取通知设置…</p>
    <template v-else-if="savedValue !== null">
      <label><input v-model="enabled" type="checkbox" :disabled="saving" />接收检测完成邮件</label>
      <p>关闭后，尚未开始发送的通知会跳过。已开始发送的邮件可能仍会收到。</p>
      <button type="button" class="portal-account-button" :disabled="saving || enabled === savedValue" @click="save">{{ saving ? '正在保存…' : '保存通知设置' }}</button>
    </template>
    <p v-if="error" class="portal-auth-error" role="alert">{{ error }} <button v-if="savedValue === null" type="button" class="portal-link-button" @click="load">重试</button></p>
    <p v-if="success" role="status">{{ success }}</p>
  </section>
</template>

<script setup>
import { onUnmounted, ref, watch } from 'vue'

const props = defineProps({ session: { type: Object, required: true } })
const enabled = ref(false)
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
      options.body = JSON.stringify({ detection_email_enabled: enabled.value })
    }
    const response = await fetch('/auth/notification-preferences', options)
    const payload = await response.json().catch(() => ({}))
    if (controller !== request || props.session !== session) return
    if (response.status === 404) throw new Error('账号服务尚未加载邮件通知设置。')
    if (!response.ok) throw new Error(payload.detail || '通知设置暂时不可用，请稍后重试。')
    if (typeof payload.detection_email_enabled !== 'boolean') throw new Error('通知设置返回异常，请重新读取。')
    enabled.value = payload.detection_email_enabled
    savedValue.value = payload.detection_email_enabled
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
  enabled.value = false
  void load()
}, { immediate: true })
onUnmounted(() => {
  controller?.abort()
  controller = null
})
</script>
