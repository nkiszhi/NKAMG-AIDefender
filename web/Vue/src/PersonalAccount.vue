<template>
  <section class="portal-workspace-page personal-account-page">
    <header class="personal-account-header">
      <span class="personal-account-avatar" aria-hidden="true">{{ session.user.display_name.slice(0, 1) }}</span>
      <div><h2>{{ session.user.display_name }}</h2><p>{{ session.user.email }}</p></div>
      <span class="portal-role-badge">{{ roleLabel }}</span>
    </header>
    <nav class="personal-account-tabs" aria-label="个人中心栏目">
      <button type="button" :class="{ active: tab === 'profile' }" :aria-pressed="tab === 'profile'" @click="emit('update:tab', 'profile')">个人资料</button>
      <button type="button" :class="{ active: tab === 'comments' }" :aria-pressed="tab === 'comments'" @click="emit('update:tab', 'comments')">我的评论</button>
      <button type="button" @click="emit('open-keys')">API Key 与用量 ↗</button>
    </nav>
    <template v-if="tab === 'profile'">
    <dl class="personal-account-details">
      <div><dt>显示名称</dt><dd>{{ session.user.display_name }}</dd></div>
      <div><dt>邮箱</dt><dd>{{ session.user.email }}</dd></div>
      <div><dt>账号角色</dt><dd>{{ roleLabel }}</dd></div>
      <div><dt>注册时间</dt><dd>{{ formatTime(session.user.created_at) }}</dd></div>
      <div><dt>邮箱验证时间</dt><dd>{{ formatTime(session.user.email_verified_at) }}</dd></div>
    </dl>
    <NotificationPreferences :session="session" />
    <section class="personal-notification-settings">
      <h3>修改密码</h3>
      <p>保存后，所有已登录设备都需要使用新密码重新登录。</p>
      <form class="personal-password-form" @submit.prevent="changePassword">
        <label>当前密码<input v-model="currentPassword" type="password" autocomplete="current-password" maxlength="128" required :disabled="passwordSaving" /></label>
        <label>新密码<input v-model="newPassword" type="password" autocomplete="new-password" minlength="12" maxlength="128" required :disabled="passwordSaving" /></label>
        <label>确认新密码<input v-model="confirmedPassword" type="password" autocomplete="new-password" minlength="12" maxlength="128" required :disabled="passwordSaving" /></label>
        <p v-if="passwordError" class="portal-auth-error" role="alert">{{ passwordError }}</p>
        <button class="portal-account-button" type="submit" :disabled="passwordSaving">{{ passwordSaving ? '正在保存…' : '修改密码' }}</button>
      </form>
    </section>
    </template>
    <section v-else class="personal-comments" :aria-busy="loading">
      <header class="personal-comments-heading"><h3>我的评论 <span v-if="total !== null">{{ total }}</span></h3><button class="portal-account-button" type="button" :disabled="loading" @click="loadComments()">刷新</button></header>
      <p v-if="error" class="portal-auth-error" role="alert">{{ error }} <button type="button" class="portal-link-button" :disabled="loading" @click="loadComments(!!comments.length)">重试</button></p>
      <p v-if="loading && !comments.length" class="personal-comments-empty" role="status">正在读取个人评论…</p>
      <div v-else-if="!comments.length && !error" class="personal-comments-empty"><h3>还没有发布评论</h3><p>在样本社区分享分析后，可以在这里找回讨论。</p></div>
      <ol v-else class="personal-comments-list">
        <li v-for="comment in comments" :key="comment.id">
          <div class="personal-comment-meta"><span>样本讨论</span><time>{{ formatTime(comment.created_at) }}</time></div>
          <button class="personal-comment-sample" type="button" @click="emit('open-sample', comment.sha256)">{{ comment.sha256 }} <span aria-hidden="true">↗</span></button>
          <p>{{ comment.body }}</p>
          <button type="button" class="portal-link-button" @click="emit('open-sample', comment.sha256)">查看讨论 →</button>
        </li>
      </ol>
      <button v-if="nextBeforeId" class="portal-account-button personal-comments-more" type="button" :disabled="loading" @click="loadComments(true)">{{ loading ? '正在读取…' : '加载更早评论' }}</button>
    </section>
  </section>
</template>

<script setup>
import { onUnmounted, ref, watch } from 'vue'
import NotificationPreferences from './NotificationPreferences.vue'

const props = defineProps({
  session: { type: Object, required: true },
  roleLabel: { type: String, required: true },
  tab: { type: String, default: 'profile' }
})
const emit = defineEmits(['update:tab', 'open-sample', 'open-keys', 'password-changed'])
const currentPassword = ref('')
const newPassword = ref('')
const confirmedPassword = ref('')
const passwordError = ref('')
const passwordSaving = ref(false)
const comments = ref([])
const total = ref(null)
const nextBeforeId = ref(null)
const loading = ref(false)
const error = ref('')
let controller

async function changePassword() {
  if (passwordSaving.value) return
  passwordError.value = ''
  if (newPassword.value !== confirmedPassword.value) {
    passwordError.value = '两次输入的新密码不一致。'
    return
  }
  const session = props.session
  passwordSaving.value = true
  try {
    const response = await fetch('/auth/password/change', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf_token },
      body: JSON.stringify({ current_password: currentPassword.value, new_password: newPassword.value })
    })
    if (props.session !== session) return
    if (response.status !== 204) {
      const payload = await response.json().catch(() => ({}))
      throw new Error(typeof payload.detail === 'string' && response.status !== 404
        ? payload.detail : '密码修改暂不可用，请稍后重试。')
    }
    emit('password-changed', session)
  } catch (cause) {
    if (props.session === session) passwordError.value = cause.message
  } finally {
    currentPassword.value = ''
    newPassword.value = ''
    confirmedPassword.value = ''
    passwordSaving.value = false
  }
}

function formatTime(value) {
  if (!value) return '暂未取得'
  const date = new Date(/(?:Z|[+-]\d{2}:\d{2})$/.test(value) ? value : `${value}Z`)
  return Number.isNaN(date.getTime()) ? '时间未知' : date.toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai', hour12: false })
}

async function loadComments(append = false) {
  controller?.abort()
  const request = new AbortController()
  controller = request
  const session = props.session
  loading.value = true
  error.value = ''
  if (!append) {
    comments.value = []
    total.value = null
    nextBeforeId.value = null
  }
  try {
    const query = new URLSearchParams({ limit: '20' })
    if (append && nextBeforeId.value) query.set('before_id', String(nextBeforeId.value))
    const response = await fetch(`/auth/community/me/comments?${query}`, {
      signal: request.signal, cache: 'no-store', credentials: 'same-origin'
    })
    const payload = await response.json().catch(() => ({}))
    if (controller !== request || props.session !== session) return
    if (!response.ok) throw new Error(response.status === 404 ? '个人评论接口暂未加载，请稍后重试。' : payload.detail || '个人评论暂时无法读取。')
    comments.value = append ? comments.value.concat(payload.comments || []) : payload.comments || []
    total.value = payload.total
    nextBeforeId.value = payload.next_before_id
  } catch (cause) {
    if (controller === request && !request.signal.aborted) error.value = cause.message
  } finally {
    if (controller === request) loading.value = false
  }
}

watch([() => props.session, () => props.tab], () => {
  currentPassword.value = ''
  newPassword.value = ''
  confirmedPassword.value = ''
  passwordError.value = ''
  controller?.abort()
  controller = null
  loading.value = false
  comments.value = []
  total.value = null
  nextBeforeId.value = null
  error.value = ''
  if (props.tab === 'comments') void loadComments()
}, { immediate: true })
onUnmounted(() => controller?.abort())
</script>

<style scoped>
.personal-password-form { display: grid; gap: 12px; max-width: 360px; }
.personal-password-form label { display: grid; gap: 6px; }
.personal-password-form input { width: 100%; padding: 9px 11px; border: 1px solid #394a67; border-radius: 8px; background: #111b2d; color: #eef3ff; }
.personal-password-form button { justify-self: start; }
</style>
