<template>
  <section class="admin-account-editor" aria-labelledby="admin-editor-title" :aria-busy="busy || saving">
    <header class="portal-page-heading"><div><h3 id="admin-editor-title">账号权限与 Key 策略</h3><p>{{ account.email }}</p></div><button class="portal-account-button" type="button" :disabled="saving" @click="emit('close')">关闭</button></header>
    <p v-if="error" class="portal-auth-error" role="alert">{{ error }}</p>
    <button v-if="(!detail || error) && !busy && !saving" class="portal-account-button" type="button" @click="load">重新读取</button>
    <form v-if="detail" @submit.prevent="save">
      <fieldset :disabled="busy || saving"><legend>账号设置</legend>
        <div class="admin-settings-grid"><label>角色<select :value="form.role" @change="changeRole($event.target.value)"><option value="user">普通用户</option><option value="advanced">高级用户</option></select></label><label>账号状态<select v-model="form.status"><option value="active">启用</option><option value="disabled">停用</option></select></label><label>Key 状态<select v-model="form.key_status"><option value="active">启用</option><option value="disabled">停用</option></select></label></div>
        <div class="admin-default-heading"><div><h4>单项权限</h4><p>当前默认方案：{{ roleLabel }}。切换角色会自动载入整套默认值，也可在下方单独调整。</p></div><button class="portal-account-button" type="button" @click="resetRoleDefaults">恢复{{ roleLabel }}默认</button></div>
        <div class="admin-permission-grid"><label v-for="permission in detail.available_permissions" :key="permission.code"><span>{{ permission.name }}</span><small>{{ permission.code }} · 默认{{ permissionDefault(permission.code) ? '允许' : '关闭' }}</small><select :value="form.permission_overrides[permission.code] || ''" @change="setPermission(permission.code, $event.target.value)"><option value="">使用默认</option><option value="allow">允许</option><option value="deny">禁止</option></select></label></div>
        <h4>Key 次数与频率</h4><p>切换角色后自动采用对应默认策略。留空表示继承，0 表示零额度；AI 问答保持登录用户不限使用。API鉴权、扣额和限频仍待接入。</p>
        <div class="portal-task-table-scroll"><table class="portal-task-table admin-policy-table"><thead><tr><th>能力</th><th>每分钟次数</th><th>每日次数</th><th>累计次数</th><th>策略开关</th></tr></thead><tbody><tr v-for="permission in policyPermissions" :key="permission.code"><td>{{ permission.name }}<small>{{ permission.code }} · 默认{{ policyDefault(permission.code).enabled ? '启用' : '关闭' }}</small></td><td v-for="field in limitFields" :key="field"><input v-model="policies[permission.code][field]" type="number" min="0" max="9007199254740991" step="1" :placeholder="policyLimitPlaceholder(permission.code, field)" :aria-label="`${permission.name} ${field}`" /></td><td><select v-model="policies[permission.code].enabled" :aria-label="`${permission.name}策略开关`"><option value="">使用默认</option><option value="true">启用</option><option value="false">停用</option></select></td></tr></tbody></table></div>
        <label class="admin-change-reason">调整原因<textarea v-model="reason" maxlength="500" rows="2" aria-describedby="admin-save-requirements" placeholder="填写调整依据，保存后写入审计记录" /></label>
        <label class="admin-confirm"><input v-model="confirmed" type="checkbox" aria-describedby="admin-save-requirements" />确认以上角色、权限与 Key 策略调整</label>
        <p id="admin-save-requirements" class="admin-save-requirements">保存前需要勾选确认，并填写调整原因。</p>
        <button class="portal-primary-button" type="submit" :disabled="busy || saving">{{ saving ? '正在保存…' : '保存调整' }}</button>
      </fieldset>
    </form>
    <p v-if="notice" role="status">{{ notice }}</p>
  </section>
</template>

<script setup>
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue'

const props = defineProps({ account: { type: Object, required: true }, session: { type: Object, required: true } })
const emit = defineEmits(['close', 'saved'])
const detail = ref(null)
const busy = ref(false)
const saving = ref(false)
const error = ref('')
const notice = ref('')
const reason = ref('')
const confirmed = ref(false)
const form = reactive({ role: 'user', status: 'active', key_status: 'active', permission_overrides: {} })
const policies = reactive({})
const limitFields = ['minute_limit', 'daily_limit', 'lifetime_limit']
const policyPermissions = computed(() => (detail.value?.available_permissions || []).filter(item => !item.code.startsWith('ai.')))
const roleLabel = computed(() => form.role === 'advanced' ? '高级用户' : '普通用户')
const activeRoleDefaults = computed(() => detail.value?.role_defaults?.[form.role] || { capabilities: [], policies: {} })
let controller

function applyDetail(body) {
  detail.value = body
  Object.assign(form, body.settings)
  for (const key of Object.keys(policies)) delete policies[key]
  for (const permission of body.available_permissions) {
    const policy = body.settings.api_policies[permission.code] || {}
    policies[permission.code] = Object.fromEntries(limitFields.map(field => [field, policy[field] ?? '']))
    policies[permission.code].enabled = policy.enabled == null ? '' : String(policy.enabled)
  }
  reason.value = ''
  confirmed.value = false
}

async function load() {
  controller?.abort()
  const current = new AbortController()
  controller = current
  busy.value = true
  detail.value = null
  error.value = ''
  notice.value = ''
  try {
    const response = await fetch(`/auth/admin/users/${props.account.id}`, { cache: 'no-store', signal: current.signal })
    const body = await response.json()
    if (!response.ok) throw new Error(typeof body.detail === 'string' ? body.detail : '账号设置读取失败')
    if (!current.signal.aborted) applyDetail(body)
  } catch (failure) {
    if (!current.signal.aborted) error.value = failure.message || '账号设置读取失败'
  } finally {
    if (controller === current) busy.value = false
  }
}

function setPermission(code, value) {
  if (value) form.permission_overrides[code] = value
  else delete form.permission_overrides[code]
}

function permissionDefault(code) {
  return activeRoleDefaults.value.capabilities.includes(code)
}

function policyDefault(code) {
  return activeRoleDefaults.value.policies[code] || { enabled: false }
}

function policyLimitPlaceholder(code, field) {
  const value = policyDefault(code)[field]
  return value == null ? '默认不限' : `默认 ${value}`
}

function resetRoleDefaults() {
  form.permission_overrides = {}
  for (const permission of policyPermissions.value) {
    policies[permission.code] = Object.fromEntries(limitFields.map(field => [field, '']))
    policies[permission.code].enabled = ''
  }
}

function changeRole(role) {
  if (role === form.role) return
  form.role = role
  resetRoleDefaults()
}

async function save() {
  if (saving.value || busy.value) return
  error.value = ''
  notice.value = ''
  if (!confirmed.value) {
    error.value = '请先勾选确认本次调整。'
    return
  }
  if (!reason.value.trim()) {
    error.value = '请填写调整原因后再保存。'
    return
  }
  const apiPolicies = JSON.parse(JSON.stringify(detail.value.settings.api_policies))
  for (const permission of policyPermissions.value) {
    const policy = policies[permission.code]
    const values = {}
    for (const field of limitFields) {
      const raw = policy[field]
      const value = raw === '' ? null : Number(raw)
      if (value !== null && (!Number.isSafeInteger(value) || value < 0)) {
        error.value = '次数请填写非负整数，或留空继承角色配置。'
        return
      }
      values[field] = value
    }
    values.enabled = policy.enabled === '' ? null : policy.enabled === 'true'
    if (Object.values(values).every(value => value === null)) delete apiPolicies[permission.code]
    else apiPolicies[permission.code] = values
  }
  saving.value = true
  notice.value = '正在保存账号调整…'
  const current = controller
  try {
    const response = await fetch(`/auth/admin/users/${props.account.id}`, {
      method: 'PUT', cache: 'no-store', signal: current.signal,
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': props.session.csrf_token },
      body: JSON.stringify({ ...form, api_policies: apiPolicies, revision: detail.value.revision, reason: reason.value.trim(), confirmed: true })
    })
    const body = await response.json().catch(() => ({}))
    if (!response.ok) {
      const detailMessage = typeof body.detail === 'string'
        ? body.detail
        : Array.isArray(body.detail)
          ? `提交内容未通过校验：${body.detail.slice(0, 3).map(item => item.msg).join('、')}`
          : ''
      throw new Error(detailMessage || `保存失败（HTTP ${response.status}），请重新读取设置后核对`)
    }
    if (current.signal.aborted) return
    applyDetail(body)
    notice.value = '账号设置已保存并记录审计。Key 策略执行仍待接入。'
    emit('saved')
  } catch (failure) {
    if (!current.signal.aborted) {
      notice.value = ''
      error.value = failure.message || '保存失败，请重新读取核对结果后再操作'
    }
  } finally {
    saving.value = false
  }
}

watch(() => props.session, () => { controller?.abort(); detail.value = null; emit('close') })
onMounted(load)
onUnmounted(() => controller?.abort())
</script>
