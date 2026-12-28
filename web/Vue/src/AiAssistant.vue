<template>
  <div class="ai-assistant-root">
    <div class="ai-floating-hint" :style="floatingHintStyle" aria-hidden="true">
      <b>AI 安全助手</b><span>点我提问</span>
    </div>
    <button
      class="ai-floating-button"
      ref="floatingButton"
      type="button"
      aria-label="打开 AI 安全助手"
      :style="floatingButtonStyle"
      @pointerdown="startDragging"
      @pointermove="moveFloatingButton"
      @pointerup="stopDragging"
      @pointercancel="stopDragging"
      @click="openAssistant"
    >
      <img src="/nkamg-favicon.png" alt="" draggable="false">
    </button>

    <div v-if="open" class="ai-dialog-backdrop" @click.self="$emit('update:open', false)">
      <section class="ai-assistant-dialog" role="dialog" aria-labelledby="ai-dialog-title">
        <header class="ai-dialog-header">
          <div><img class="ai-dialog-mark" src="/nkamg-favicon.png" alt=""><div><h2 id="ai-dialog-title">AI 安全助手</h2><p>安全威胁、样本报告与防护分析</p></div></div>
          <div class="ai-dialog-actions"><button class="ai-new-chat ai-reset-chat" type="button" @click="resetChat" aria-label="新建对话" title="新建对话">↻</button><button class="ai-dialog-close" type="button" aria-label="关闭 AI 助手" @click="$emit('update:open', false)">×</button></div>
        </header>

        <div v-if="sampleSha" class="ai-sample-context"><span>当前关联样本</span><code>{{ sampleSha }}</code><button type="button" @click="$emit('clear-sample')">移除关联</button></div>
        <div class="ai-assistant-layout">

          <main class="ai-chat-panel">
            <div ref="messageList" class="ai-message-list" aria-live="polite">
              <div v-if="!messages.length" class="ai-welcome"><div class="ai-orb">✦</div><h3>{{ sampleSha ? '围绕当前样本开始提问' : '你想了解什么安全问题？' }}</h3><p>{{ sampleSha ? '问题将关联上方显示的 SHA256。' : '可询问安全知识，也可从样本报告关联上下文。' }}</p><div class="ai-quick-prompts"><button v-for="prompt in suggestions" :key="prompt" type="button" @click="sendPrompt(prompt)">{{ prompt }}</button></div></div>
              <article v-for="message in messages" :key="message.id" class="ai-message" :class="message.role"><div class="ai-message-content"><p>{{ message.text }}</p><small v-if="message.role === 'assistant'">{{ message.error ? '本次请求未完成' : message.generated === false ? (message.scopeRestricted ? '提问范围提示' : message.attackKnowledge?.missing_ids?.length ? '知识检索提示' : '报告读取提示') : message.sources?.length ? 'Qwen2.5-3B 本地生成 · 已提供报告字段' : 'Qwen2.5-3B 本地生成 · 安全知识问答' }}</small><details v-if="message.sampleSha && !message.error && !message.scopeRestricted" class="ai-evidence"><summary>本次报告依据 · {{ message.sources?.length || 0 }} 个字段</summary><code>{{ message.sampleSha }}</code><p>以下为本次提供给模型的字段节选，结论请结合原始报告核对。</p><div v-for="report in message.reports" :key="report.source"><b>{{ report.source }}</b> · {{ reportStatus(report.status) }}</div><div v-for="source in message.sources" :key="source.source + source.field" class="ai-evidence-field"><b>{{ source.source }}</b><code>{{ source.field }}</code><pre>{{ source.value }}</pre><small v-if="source.truncated">字段已截取，完整内容请查看样本报告</small></div></details>
                <details v-if="message.attackKnowledge?.sources?.length || message.attackKnowledge?.missing_ids?.length" class="ai-evidence">
                  <summary>ATT&amp;CK 知识依据 · {{ message.attackKnowledge.version }}</summary>
                  <p v-if="message.attackKnowledge.sources.length">本次提供给模型的官方条目，点击可查看来源。</p>
                  <p v-if="message.attackKnowledge.missing_ids?.length">本地知识未找到 {{ message.attackKnowledge.missing_ids.join('、') }}，请核对编号和矩阵。</p>
                  <p v-if="message.attackKnowledge.truncated">本次仅选取部分匹配条目，可按单个编号继续提问。</p>
                  <div v-for="source in message.attackKnowledge.sources" :key="source.domain + source.id" class="ai-evidence-field">
                    <a :href="source.url" target="_blank" rel="noopener noreferrer">{{ source.id }} · {{ source.name }}</a>
                    <small>{{ { 'enterprise-attack': '企业', 'mobile-attack': '移动', 'ics-attack': '工控' }[source.domain] || source.domain }} · {{ { tactic: '战术', technique: '技术', subtechnique: '子技术' }[source.type] || source.type }}</small>
                    <p v-if="source.tactics.length">战术 {{ source.tactics.map(item => item.id + ' ' + item.name).join('、') }}</p>
                    <p v-if="source.parent">父技术 {{ source.parent.id }} · {{ source.parent.name }}</p>
                    <small v-if="source.revoked || source.deprecated">此条目已撤销或弃用</small>
                  </div>
                </details>
              </div></article>
            </div>
            <details class="ai-compact-help"><summary>使用说明</summary><p>直接提问或粘贴报告片段，也可以从样本页关联报告。支持安全知识、ATT&amp;CK 与防护分析，切换样本会开始新对话。</p></details>
            <form class="ai-composer" @submit.prevent="submitQuestion"><textarea ref="questionInput" v-model="draft" :disabled="busy" rows="2" maxlength="2000" placeholder="描述安全问题，或询问当前样本…" aria-label="输入安全问题" @keydown.enter.exact.prevent="submitQuestion"/><div class="ai-composer-footer"><span>{{ draft.length }} / 2000 · 请勿输入密码、密钥等敏感信息</span><button type="submit" :disabled="busy || !draft.trim()">{{ busy ? '生成中…' : '发送问题 ↑' }}</button></div></form>
            <p class="ai-disclaimer">AI 回复可能不准确。样本结论应以可核验的报告证据和检测结果为准。</p>
          </main>
        </div>
      </section>
    </div>
  </div>
</template>

<script setup>
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'

const props = defineProps({
  open: { type: Boolean, default: false },
  sampleSha: { type: String, default: '' },
  csrfToken: { type: String, default: '' }
})
const emit = defineEmits(['update:open', 'clear-sample'])
const suggestions = ['如何判断一个 PE 样本是否可疑？', '解释恶意软件常见持久化方式', '如何理解 ATT&CK 技术编号？']
const draft = ref('')
const busy = ref(false)
const messages = ref([])
const messageList = ref(null)
const questionInput = ref(null)
const floatingButton = ref(null)
const floatingPosition = ref(null)
let dragStart = null
let didDrag = false
let nextMessageId = 1
let activeRequest = null

const floatingButtonStyle = computed(() => {
  if (!floatingPosition.value) return undefined
  return {
    left: `${floatingPosition.value.left}px`,
    top: `${floatingPosition.value.top}px`,
    right: 'auto',
    bottom: 'auto'
  }
})

const floatingHintStyle = computed(() => {
  if (!floatingPosition.value) return undefined
  return {
    left: `${Math.max(8, floatingPosition.value.left - 112)}px`,
    top: `${Math.max(8, floatingPosition.value.top + 8)}px`,
    right: 'auto',
    bottom: 'auto'
  }
})

function startDragging(event) {
  if (!event.isPrimary || event.button !== 0) return
  const bounds = event.currentTarget.getBoundingClientRect()
  dragStart = {
    pointerId: event.pointerId,
    pointerX: event.clientX,
    pointerY: event.clientY,
    left: bounds.left,
    top: bounds.top
  }
  didDrag = false
  event.currentTarget.setPointerCapture(event.pointerId)
}

function moveFloatingButton(event) {
  if (!dragStart || event.pointerId !== dragStart.pointerId) return
  const deltaX = event.clientX - dragStart.pointerX
  const deltaY = event.clientY - dragStart.pointerY
  if (!didDrag && Math.hypot(deltaX, deltaY) < 5) return
  didDrag = true
  const button = floatingButton.value
  if (!button) return
  const maxLeft = Math.max(0, window.innerWidth - button.offsetWidth)
  const maxTop = Math.max(0, window.innerHeight - button.offsetHeight)
  floatingPosition.value = {
    left: Math.min(maxLeft, Math.max(0, dragStart.left + deltaX)),
    top: Math.min(maxTop, Math.max(0, dragStart.top + deltaY))
  }
}

function stopDragging(event) {
  if (!dragStart || event.pointerId !== dragStart.pointerId) return
  dragStart = null
  if (event.type === 'pointercancel') didDrag = false
}

function keepFloatingButtonVisible() {
  if (!floatingPosition.value || !floatingButton.value) return
  const maxLeft = Math.max(0, window.innerWidth - floatingButton.value.offsetWidth)
  const maxTop = Math.max(0, window.innerHeight - floatingButton.value.offsetHeight)
  floatingPosition.value = {
    left: Math.min(maxLeft, floatingPosition.value.left),
    top: Math.min(maxTop, floatingPosition.value.top)
  }
}

function openAssistant() {
  if (didDrag) {
    didDrag = false
    return
  }
  emit('update:open', true)
}

function reportStatus(status) {
  return ({ loaded: '已读取', missing: '报告缺失', unavailable: '读取失败', identity_mismatch: '样本身份校验失败', forbidden: '无访问权限', timeout: '读取超时' })[status] || '状态未知'
}

function resetChat() {
  activeRequest?.abort()
  activeRequest = null
  busy.value = false
  messages.value = []
  draft.value = ''
}

function sendPrompt(prompt) {
  draft.value = prompt
  void submitQuestion()
}

function submitQuestion() {
  const question = draft.value.trim()
  if (!question || busy.value) return
  messages.value.push({ id: nextMessageId++, role: 'user', text: question })
  draft.value = ''
  busy.value = true
  const history = messages.value.slice(0, -1).slice(-12).map(message => ({ role: message.role, content: message.text }))
  void requestAnswer(question, history)
}

async function requestAnswer(question, history) {
  const controller = new AbortController()
  activeRequest = controller
  const sampleSha = props.sampleSha
  try {
    const response = await fetch('/auth/ai/chat', {
      method: 'POST',
      signal: controller.signal,
      cache: 'no-store',
      headers: {
        'Content-Type': 'application/json',
        ...(props.csrfToken ? { 'X-CSRF-Token': props.csrfToken } : {})
      },
      body: JSON.stringify({ question, history, sample_sha256: sampleSha || null })
    })
    const result = await response.json().catch(() => ({}))
    if (!response.ok) throw new Error(result.detail || 'AI 请求失败，请稍后重试')
    if (activeRequest !== controller) return
    messages.value.push({ id: nextMessageId++, role: 'assistant', text: result.answer, sources: result.sources || [], reports: result.reports || [], sampleSha: result.sample_sha256, generated: result.generated !== false, attackKnowledge: result.attack_knowledge, scopeRestricted: result.scope_restricted === true })
  } catch (error) {
    if (activeRequest !== controller || error.name === 'AbortError') return
    messages.value.push({ id: nextMessageId++, role: 'assistant', text: error.message || 'AI 服务暂时不可用，请稍后重试。', error: true })
  } finally {
    if (activeRequest === controller) { activeRequest = null; busy.value = false }
  }
}

watch(() => props.sampleSha, resetChat)

onMounted(() => window.addEventListener('resize', keepFloatingButtonVisible))

watch(() => props.open, async isOpen => {
  if (!isOpen) return
  await nextTick()
  questionInput.value?.focus()
})

watch(messages, async () => {
  await nextTick()
  if (messageList.value) messageList.value.scrollTop = messageList.value.scrollHeight
}, { deep: true })

function handleKeydown(event) {
  if (event.key === 'Escape' && props.open) emit('update:open', false)
}

watch(() => props.open, (isOpen, wasOpen) => {
  if (isOpen && !wasOpen) window.addEventListener('keydown', handleKeydown)
  if (!isOpen && wasOpen) window.removeEventListener('keydown', handleKeydown)
})

onUnmounted(() => {
  activeRequest?.abort()
  window.removeEventListener('keydown', handleKeydown)
  window.removeEventListener('resize', keepFloatingButtonVisible)
})
</script>

<style scoped>
.ai-evidence { margin-top: 12px; font-size: 12px; overflow-wrap: anywhere; }
.ai-evidence summary { cursor: pointer; color: #6589e8; }
.ai-evidence a { color: #8eafff; text-underline-offset: 3px; }
.ai-evidence code { display: block; white-space: normal; margin: 6px 0; }
.ai-evidence-field { border-top: 1px solid #d9e0ea; padding-top: 8px; margin-top: 8px; }
.ai-evidence pre { white-space: pre-wrap; overflow-wrap: anywhere; font: inherit; }
</style>
