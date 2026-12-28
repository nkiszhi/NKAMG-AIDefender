<template>
  <button class="portal-messages-trigger" type="button" title="通知" aria-label="通知"
    :aria-expanded="open" @click="toggle"><el-icon aria-hidden="true"><Bell /></el-icon><span v-if="unread" class="portal-messages-badge">{{ unread > 99 ? '99+' : unread }}</span></button>
  <section v-if="open" class="portal-messages" aria-label="站内通知" @keydown.esc="open = false">
    <header><strong>通知</strong><button type="button" aria-label="关闭通知" @click="open = false">×</button></header>
    <p v-if="error" role="alert">{{ error }} <button type="button" @click="load">重试</button></p>
    <p v-else-if="loading && !messages.length">正在读取通知…</p>
    <p v-else-if="!messages.length">暂无通知</p>
    <div v-else class="portal-messages-list">
      <article v-for="message in messages" :key="message.id" :class="{ unread: !message.is_read }">
        <div><b>{{ message.audience === 'admin' ? '新用户注册' : '平台公告' }}</b><time>{{ formatTime(message.created_at) }}</time></div>
        <p>{{ message.body }}</p>
        <button v-if="!message.is_read" type="button" @click="markRead(message)">标为已读</button>
      </article>
    </div>
    <form v-if="isAdmin" @submit.prevent="publish">
      <label for="platform-announcement">发布公告</label>
      <textarea id="platform-announcement" v-model="announcement" maxlength="2000" rows="3" placeholder="输入所有登录用户可见的内容" required></textarea>
      <button type="submit" :disabled="sending || !announcement.trim()">{{ sending ? '发布中…' : '发布' }}</button>
    </form>
  </section>
</template>

<script setup>
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { Bell } from '@element-plus/icons-vue'

const props = defineProps({ session: { type: Object, required: true } })
const isAdmin = computed(() => props.session.user.role === 'admin' && props.session.user.capabilities?.includes('admin.users'))
const open = ref(false)
const messages = ref([])
const unread = ref(0)
const error = ref('')
const loading = ref(false)
const sending = ref(false)
const announcement = ref('')
let timer

async function load() {
  if (loading.value) return
  loading.value = true
  try {
    const response = await fetch('/auth/messages', { cache: 'no-store' })
    if (!response.ok) throw new Error('通知暂时无法读取')
    const data = await response.json()
    messages.value = data.messages
    unread.value = data.unread
    error.value = ''
  } catch (err) {
    error.value = err.message || '通知暂时无法读取'
  } finally {
    loading.value = false
  }
}
function toggle() {
  open.value = !open.value
  if (open.value) void load()
}
async function markRead(message) {
  try {
    const response = await fetch(`/auth/messages/${message.id}/read`, { method: 'POST', headers: { 'X-CSRF-Token': props.session.csrf_token } })
    if (!response.ok) throw new Error('未能更新已读状态')
    await load()
  } catch (err) { error.value = err.message }
}
async function publish() {
  if (sending.value || !announcement.value.trim()) return
  sending.value = true
  try {
    const response = await fetch('/auth/messages', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': props.session.csrf_token }, body: JSON.stringify({ body: announcement.value }) })
    if (!response.ok) throw new Error('公告发布失败')
    announcement.value = ''
    await load()
  } catch (err) { error.value = err.message } finally { sending.value = false }
}
function formatTime(value) { return value ? value.replace('T', ' ').slice(0, 16) + ' UTC' : '' }
onMounted(() => { void load(); timer = setInterval(load, 60000) })
onUnmounted(() => clearInterval(timer))
</script>
