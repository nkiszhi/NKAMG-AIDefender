<template>
  <section class="sample-community">
    <header class="sample-community-heading">
      <div>
        <h2>样本讨论</h2>
      </div>
      <span class="sample-community-total">{{ total }} 条讨论</span>
    </header>

    <div class="sample-community-identity">
      <span>样本 SHA256</span>
      <code>{{ sha256 }}</code>
      <button class="portal-link-button" type="button" @click="copyLink">复制讨论入口</button>
    </div>

    <form class="sample-community-composer" @submit.prevent="submitComment">
      <label for="sample-community-comment">分享分析结论或可核对的证据</label>
      <textarea id="sample-community-comment" v-model="draft" maxlength="5000" rows="3"
        placeholder="请描述与该样本相关的分析依据，避免粘贴密码、密钥等敏感信息。" :disabled="submitting" />
      <div class="sample-community-compose-footer">
        <span>{{ draft.length }} / 5000</span>
        <button class="portal-primary-button" type="submit" :disabled="submitting || !draft.trim()">
          {{ submitting ? '正在发布…' : '发布评论' }}
        </button>
      </div>
    </form>

    <p v-if="notice" class="sample-community-notice" role="status">{{ notice }}</p>
    <div v-if="error" class="sample-community-error" role="alert">{{ error }} <button v-if="!comments.length && !submitting" class="portal-link-button" type="button" :disabled="loading" @click="loadComments">重新读取</button></div>
    <div v-if="loading" class="sample-community-state" role="status">正在读取样本讨论…</div>
    <div v-else-if="!comments.length && !error" class="sample-community-empty" role="status">
      <h3>还没有评论</h3>
      <p>可以先分享这份样本的分析结论或可核对证据。</p>
    </div>
    <ol v-else class="sample-community-list" aria-label="样本评论">
      <li v-for="comment in comments" :key="comment.id" class="sample-community-comment">
        <div class="sample-community-comment-heading">
          <strong>{{ comment.author }}</strong>
          <time :datetime="toIsoTime(comment.created_at)">{{ formatTime(comment.created_at) }}</time>
        </div>
        <p>{{ comment.body }}</p>
      </li>
    </ol>

    <button v-if="nextBeforeId" class="portal-account-button sample-community-more" type="button"
      :disabled="loadingMore" @click="loadMore">
      {{ loadingMore ? '正在读取…' : '加载更早评论' }}
    </button>
  </section>
</template>

<script setup>
import { onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'

const props = defineProps({
  sha256: { type: String, required: true },
  csrfToken: { type: String, default: '' }
})

const emit = defineEmits(['total'])
const comments = ref([])
const total = ref(0)
const nextBeforeId = ref(null)
const draft = ref('')
const loading = ref(false)
const loadingMore = ref(false)
const submitting = ref(false)
const error = ref('')
const notice = ref('')

async function requestComments(beforeId = null) {
  const query = new URLSearchParams({ limit: '50' })
  if (beforeId) query.set('before_id', String(beforeId))
  const response = await fetch(`/auth/community/${props.sha256}?${query}`, { credentials: 'same-origin' })
  const payload = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(payload.detail || '样本讨论暂时无法读取，请稍后重试。')
  return payload
}

async function loadComments() {
  loading.value = true
  error.value = ''
  try {
    const result = await requestComments()
    comments.value = result.comments || []
    total.value = result.total || 0
    emit('total', total.value)
    nextBeforeId.value = result.next_before_id
  } catch (cause) {
    error.value = cause.message
  } finally {
    loading.value = false
  }
}

async function loadMore() {
  if (!nextBeforeId.value || loadingMore.value) return
  loadingMore.value = true
  error.value = ''
  try {
    const result = await requestComments(nextBeforeId.value)
    comments.value.push(...(result.comments || []))
    nextBeforeId.value = result.next_before_id
  } catch (cause) {
    error.value = cause.message
  } finally {
    loadingMore.value = false
  }
}

async function submitComment() {
  const body = draft.value.trim()
  if (!body || submitting.value) return
  submitting.value = true
  error.value = ''
  notice.value = ''
  try {
    const response = await fetch(`/auth/community/${props.sha256}`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': props.csrfToken },
      body: JSON.stringify({ body })
    })
    const payload = await response.json().catch(() => ({}))
    if (!response.ok) throw new Error(payload.detail || '评论发布失败，请稍后重试。')
    comments.value.unshift(payload.comment)
    total.value += 1
    emit('total', total.value)
    draft.value = ''
    notice.value = '评论已发布。'
  } catch (cause) {
    error.value = cause.message
  } finally {
    submitting.value = false
  }
}

function toIsoTime(value) {
  if (!value) return ''
  return `${String(value).replace(' ', 'T').replace(/Z?$/, 'Z')}`
}

function formatTime(value) {
  const date = new Date(toIsoTime(value))
  return Number.isNaN(date.getTime()) ? '时间未知' : date.toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai', hour12: false })
}

async function copyLink() {
  try {
    const url = new URL(`/sample/${props.sha256}`, window.location.origin)
    url.searchParams.set('tab', 'community')
    await navigator.clipboard.writeText(url.href)
    ElMessage.success('已复制样本讨论入口')
  } catch {
    ElMessage.error('复制失败，请复制地址栏中的讨论入口')
  }
}

onMounted(loadComments)
</script>
