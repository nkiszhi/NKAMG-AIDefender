<template>
  <section class="portal-workspace-page api-reference-page api-docs">
    <header class="portal-page-heading docs-heading">
      <div>
        <h2>API 使用说明</h2>
        <p>通过客户端或 Python，将样本检测接入你的工作流程。</p>
      </div>
      <div class="docs-tabs" role="group" aria-label="文档分类">
        <button type="button" :aria-pressed="section === 'guide'" :class="{ active: section === 'guide' }" @click="section = 'guide'">快速接入</button>
        <button type="button" :aria-pressed="section === 'reference'" :class="{ active: section === 'reference' }" @click="section = 'reference'">接口参考</button>
      </div>
    </header>
    <p class="docs-notice" role="status" aria-live="polite">{{ copyNotice }}</p>
    <div v-if="section === 'reference'" class="api-reference-layout">
      <nav class="api-reference-nav" aria-label="API 接口目录">
        <button v-for="item in endpoints" :key="item.id" type="button" :class="{ active: selected === item.id }" :aria-current="selected === item.id ? 'true' : undefined" @click="selected = item.id">
          <small :class="{ 'is-get': item.method === 'GET' }">{{ item.method }}</small>
          <span>{{ item.title }}</span>
        </button>
      </nav>
      <article class="api-reference-content">
        <div class="api-reference-status">{{ endpoint.status }}</div>
        <h3>{{ endpoint.title }}</h3>
        <p>{{ endpoint.description }}</p>
        <div class="api-reference-path">
          <b>{{ endpoint.method }}</b>
          <code>{{ endpoint.path }}</code>
          <button type="button" class="docs-button" @click="copyText(endpoint.path)">复制路径</button>
        </div>
        <h4>访问与鉴权</h4>
        <p>{{ endpoint.access }}</p>
        <template v-if="endpoint.parameters.length">
          <h4>请求参数</h4>
          <div class="portal-task-table-scroll">
            <table class="portal-task-table">
              <thead>
                <tr>
                  <th>名称</th>
                  <th>位置 / 类型</th>
                  <th>说明</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="param in endpoint.parameters" :key="param[0]">
                  <td>
                    <code>{{ param[0] }}</code>
                  </td>
                  <td>{{ param[1] }}</td>
                  <td>{{ param[2] }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </template>
        <template v-if="endpoint.example">
          <h4>调用示例</h4>
          <div class="docs-code">
            <div class="docs-code-heading">
              <span>请求示例</span>
              <button type="button" class="docs-button" @click="copyText(endpoint.example)">复制示例</button>
            </div>
            <pre><code>{{ endpoint.example }}</code></pre>
          </div>
        </template>
        <h4>响应与处理</h4>
        <p>{{ endpoint.response }}</p>
        <h4>接入注意事项</h4>
        <ul>
          <li v-for="note in endpoint.notes" :key="note">{{ note }}</li>
        </ul>
      </article>
    </div>
    <div v-if="section === 'guide'" class="docs-guide">
      <section class="docs-panel docs-overview">
        <div class="docs-section-title">
          <div>
            <h3>接口概览</h3>
            <p>选择接口查看鉴权方式、参数与调用示例。</p>
          </div>
        </div>
        <div class="docs-capabilities">
          <button v-for="item in endpoints" :key="item.id" type="button" @click="selected = item.id; section = 'reference'">
            <span class="docs-capability-heading">
              <strong>{{ item.title }}</strong>
              <small>{{ item.method }}</small>
            </span>
            <span>{{ item.description }}</span>
          </button>
        </div>
      </section>
      <section class="docs-panel docs-account-quota" :aria-busy="usageLoading">
        <header class="docs-section-title">
          <div>
            <h3>我的 API 样本配额</h3>
            <p>当前账号生效的检测提交额度，单文件和批量上传共用。</p>
          </div>
          <button type="button" class="docs-button" :disabled="usageLoading" @click="$emit('refresh-usage')">{{ usageLoading ? '正在刷新…' : '刷新配额' }}</button>
        </header>
        <p v-if="usageLoading" role="status">正在读取账号配额…</p>
        <p v-else-if="usageError" class="docs-quota-error" role="alert">{{ usageError }}</p>
        <template v-else-if="usage && quotaMetrics.length">
          <p v-if="usage.enabled === false || usage.capability_allowed === false" class="docs-quota-error" role="status">当前账号的 API 文件检测未启用。</p>
          <div class="docs-quota-metrics">
            <article v-for="metric in quotaMetrics" :key="metric.label">
              <span>{{ metric.label }}</span>
              <strong>{{ quotaText(metric.limit) }}</strong>
              <small>已用 {{ quotaText(metric.used) }} · 剩余 {{ quotaText(metric.remaining) }}</small>
            </article>
          </div>
          <p class="docs-hint">每日额度按北京时间零点刷新，近 60 秒额度滚动计量。查询和下载按各自接口策略计量。</p>
        </template>
        <p v-else role="status">暂未取得账号配额，请刷新重试。</p>
      </section>
      <div class="docs-downloads">
        <article class="docs-download">
          <span class="docs-format">EXE</span>
          <div>
            <h3>Windows 上传客户端</h3>
            <p>图形化上传、断点续传，支持 JSON 和 CSV 导出。</p>
          </div>
          <a href="/downloads/AIDefender-Upload.exe" download="AIDefender-Upload.exe" class="docs-button docs-primary">下载 Windows 客户端</a>
        </article>
        <article class="docs-download">
          <span class="docs-format">PY</span>
          <div>
            <h3>Python 客户端</h3>
            <p>用于脚本与自动化工作流，自动处理加密及结果读取。</p>
          </div>
          <a href="/aidefender_client.py" download="aidefender_client.py" class="docs-button">下载 Python 客户端</a>
        </article>
      </div>
      <div class="docs-address">
        <div>
          <span>客户端连接地址</span>
          <code>{{ apiBase }}</code>
        </div>
        <button type="button" class="docs-button" @click="copyText(apiBase)">复制地址</button>
      </div>
      <section class="docs-panel">
        <h3>使用 Windows 客户端</h3>
        <ol class="docs-steps">
          <li>
            <strong>填写连接信息</strong>
            <p>运行 AIDefender-Upload.exe，填写上方客户端连接地址和「API Key 与用量」中的本人 Key。Key 默认隐藏，仅保存在客户端本次运行内存中。</p>
          </li>
          <li>
            <strong>选择文件并上传</strong>
            <p>单文件模式选择一个 PE 样本。高级用户与管理员可选择多个文件或文件夹进行批量上传，每批最多 100 个样本。</p>
          </li>
          <li>
            <strong>保存断点与结果</strong>
            <p>开始上传时选择断点保存位置，中断后用「从断点续传」打开原文件。「查询已有任务」可继续查看进度，结果可导出 JSON，批次可导出 CSV。</p>
          </li>
        </ol>
      </section>
      <section class="docs-panel">
        <h3>使用 Python 接入</h3>
        <p>将 aidefender_client.py 放在脚本同一目录，安装依赖后运行示例。</p>
        <div class="docs-command">
          <code>python -m pip install requests cryptography</code>
          <button type="button" class="docs-button" @click="copyText('python -m pip install requests cryptography')">复制命令</button>
        </div>
        <div class="docs-code">
          <div class="docs-code-heading">
            <span>Python · 单样本检测</span>
            <button type="button" class="docs-button" @click="copyText(pythonExample)">复制示例</button>
          </div>
          <pre><code>{{ pythonExample }}</code></pre>
        </div>
        <p class="docs-hint">输入 Key 时隐藏。保存请求编号，重试时复用原编号和同一文件。进度查询建议间隔 3 秒，429 按 Retry-After 等待。</p>
        <details class="docs-details">
          <summary>批量调用与断点续传</summary>
          <p>批量调用使用 <code>client.submit_folder("samples", "batch-state.json")</code>，后续通过 <code>client.batch_result(batch_id)</code> 查询。同一断点文件保留批次清单和请求编号，文件内容变化时停止续传。</p>
        </details>
      </section>
      <div class="docs-security">
        <section class="docs-panel">
          <h3>鉴权与加密</h3>
          <p>请求使用 RSA-OAEP 封装 AES-256-GCM 会话密钥，Key 随加密元数据传输，响应校验解密后读取。客户端自动处理这些步骤。受保护接口的明文请求返回 426。</p>
          <div class="docs-callout">
            <strong>APT 接口的传输方式</strong>
            <p>APT 清单和下载目前使用 Bearer Key，尚未强制应用层加密。使用 HTTP 时，这两项的 Key 和响应内容会经网络明文传输。</p>
          </div>
        </section>
      </div>
    </div>
  </section>
</template>

<script setup>
import { computed, ref } from 'vue'

const props = defineProps({
  usage: { type: Object, default: null },
  usageLoading: { type: Boolean, default: false },
  usageError: { type: String, default: '' }
})
defineEmits(['refresh-usage'])

const quotaMetrics = computed(() => {
  const periods = props.usage?.periods
  if (!periods) return []
  return [
    { ...periods.minute, label: '近 60 秒额度' },
    { ...periods.daily, label: '每日额度' },
    { ...periods.lifetime, label: '累计额度' }
  ]
})

function quotaText(value) {
  if (value === null) return '不限'
  if (!Number.isFinite(value)) return '暂未提供'
  return value.toLocaleString('zh-CN')
}

const section = ref('guide')
const selected = ref('key-detect')
const copyNotice = ref('')
const apiBase = `${window.location.origin}/api-backend`
const pythonExample = `import getpass
import json
import time
import uuid
from aidefender_client import AIDefenderClient

client = AIDefenderClient(
    "${apiBase}",
    getpass.getpass("API Key "),
)
request_id = uuid.uuid4().hex
print("请求编号", request_id, flush=True)
result = client.submit("sample.exe", request_id)
deadline = time.monotonic() + 600
while result.get("status") in ("queued", "running") and time.monotonic() < deadline:
    time.sleep(3)
    result = client.result(request_id)
print(json.dumps(result, ensure_ascii=False, indent=2))`

async function copyText(value) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(value)
    } else {
      const input = document.createElement('textarea')
      input.value = value
      document.body.appendChild(input)
      try {
        input.select()
        if (!document.execCommand('copy')) throw new Error('copy failed')
      } finally {
        input.remove()
      }
    }
    copyNotice.value = '已复制到剪贴板'
  } catch {
    copyNotice.value = '复制失败，请选中内容手动复制'
  }
}

const endpoints = [
  {
    id: 'apt-list', title: 'APT 样本清单', method: 'GET', path: '/api/v1/apt/samples', status: '高级用户 · 需要Key',
    description: '分页读取 APT PE 样本的 SHA256 和文件大小。结果每页最多100条。',
    access: '使用高级用户或管理员本人的 API Key。',
    parameters: [['Authorization', 'Bearer Key', '使用高级用户本人 API Key'], ['limit', 'query / 整数', '默认50，范围1–100'], ['after', 'query / SHA256', '继续读取时使用上一页 next_cursor']],
    response: '返回 samples、next_cursor 和 download_usage。',
    example: `import getpass, requests\nheaders = {'Authorization': 'Bearer ' + getpass.getpass('API Key: ')}\nr = requests.get('${apiBase}/api/v1/apt/samples', headers=headers, params={'limit': 50}, timeout=30)\nr.raise_for_status()\nprint(r.json())`,
    notes: ['清单不包含样本文件内容。', '请求频率沿用账号 query.sha256 每分钟限额。']
  },
  {
    id: 'apt-download', title: '按 SHA256 下载 APT PE', method: 'GET', path: '/api/v1/apt/samples/{sha256}/download', status: '高级用户 · 需要Key',
    description: '按 SHA256 下载一个 APT PE 样本。每次下载计入账号当天的文件数与实际传输字节额度。',
    access: '使用高级用户或管理员本人的 API Key。',
    parameters: [['Authorization', 'Bearer Key', '使用高级用户本人 API Key'], ['sha256', 'path / SHA256', '64位十六进制样本 SHA256'], ['Range', 'header / bytes', '可选，支持单段续传']],
    response: '200返回完整样本，206返回部分内容。401为Key无效，403为非高级用户或权限未开通，404为样本不存在，416为Range无效，429为频率或每日额度已满并附Retry-After。',
    example: `import getpass, hashlib, requests\nsha256 = '<样本SHA256>'\nheaders = {'Authorization': 'Bearer ' + getpass.getpass('API Key: ')}\nr = requests.get('${apiBase}/api/v1/apt/samples/' + sha256 + '/download', headers=headers, timeout=60)\nr.raise_for_status()\nif hashlib.sha256(r.content).hexdigest() != sha256.lower():\n    raise ValueError('样本 SHA256 校验失败')\nwith open(sha256 + '.bin', 'wb') as sample:\n    sample.write(r.content)`,
    notes: ['API 返回原始样本文件，服务端下载前校验样本 SHA256。', '每日额度默认500个文件、2 GiB，部署者可通过 AIDEFENDER_APT_DAILY_FILE_LIMIT 和 AIDEFENDER_APT_DAILY_BYTE_LIMIT 调整。']
  },
  {
    id: 'key-detect', title: 'Key 单样本检测', method: 'POST', path: '/api/v2/detect', status: '需要Key',
    description: '提交一个有效PE样本，返回任务编号与排队状态，随后读取已有检测结果。',
    access: '使用本人专属Key，服务端核对账号状态、Key状态、文件检测权限及管理员配置的API策略。',
    parameters: [['file', 'form-data / 文件', '必填，单个有效PE'], ['Authorization', '加密元数据', 'Bearer 加本人Key，由客户端自动封装'], ['X-Detection-ID', '加密元数据', '必填，32位小写十六进制编号，重试复用'], ['X-Expected-SHA256', '加密元数据', '必填，服务端校验实际文件内容'], ['wait_seconds', 'query / 整数', '默认0，范围0–600']],
    example: 'python aidefender_client.py --base-url <API_BASE> --file sample.exe --output result.json',
    response: '202表示排队或执行中，200返回最终结果。401为Key无效，403为权限或策略禁止，409为请求编号冲突，413为文件过大，422为文件或SHA256无效，429为额度或队列限制并附Retry-After。',
    notes: ['API_BASE为检测服务根地址，例如网站的/api-backend入口。', '接收入队成功扣一次样本额度，幂等重试不重复扣额。']
  },
  {
    id: 'key-result', title: '读取本人 Key 任务', method: 'POST', path: '/api/v2/detect/tasks/query', status: '需要Key',
    description: '通过同账号Key读取任务进度和最终结果，其他账号请求返回404。',
    access: '要求有效 Key 及文件检测权限，任务查询受账号对应的查询频率策略限制。',
    parameters: [['task_id', 'JSON / 字符串', '提交时使用的32位请求编号'], ['wait_seconds', 'JSON / 整数', '客户端使用0进行短轮询'], ['include_details', 'JSON / 布尔', '设为true读取逐模型结果']],
    example: 'python aidefender_client.py --base-url <API_BASE> --task-id <TASK_ID> --output result.json',
    response: '200为最终结果，202为等待中，404为任务不存在、非本人或已过期，429为进度查询限频。',
    notes: ['读取结果不消耗样本提交额度。', '默认立即返回任务状态，可指定wait_seconds等待最多3600秒。仍未完成时保存任务编号继续查询。']
  },
  {
    id: 'sample', title: '按 SHA256 查询样本', method: 'POST', path: '/sample-search', status: '需要Key · 需要加密传输',
    description: '查询样本库中的 PE 记录及已保存的模型结果。',
    access: '提供有效 Key 和 query.sha256 权限，查询受账号频率限制。',
    parameters: [['value', 'JSON / 字符串', '64 位十六进制 SHA256，大小写均接受']],
    example: `import getpass, json\nfrom aidefender_client import AIDefenderClient\nclient = AIDefenderClient('${apiBase}', getpass.getpass('API Key: '))\nbody = json.dumps({'value': '<样本SHA256>'}).encode('utf-8')\nprint(client._request('/sample-search', body, 'application/json'))`,
    response: '返回 record_found、sha256、sample_record 与可用模型结果。422 为哈希无效，503 为样本库暂不可用。',
    notes: ['查询命中不代表已经重新执行模型。', '未命中时 record_found 为 false。']
  },
  {
    id: 'batch', title: 'Key 批量检测', method: 'POST', path: '/api/v2/detect/batches/create', status: '高级用户 · 需要Key',
    description: '高级用户和管理员提交最多100个文件，支持断点补传、读取批次、取消和CSV导出。',
    access: '有效Key及detection.file、detection.batch权限。单文件和批次按账号共享额度，管理员额度无限。',
    parameters: [['request_id', 'JSON / 字符串', '32位十六进制幂等编号'], ['items', 'JSON / 数组', '1至100项，包含item_id、relative_path、sha256、file_size']], example: 'python aidefender_client.py --base-url <API_BASE> --folder samples --state batch-state.json --output batch.json --csv batch.csv', response: '创建清单后逐项上传并seal封批。每个有效文件接收成功扣额，重试返回已有回执。429按Retry-After等待，使用同一断点文件续传。',
    notes: ['同一断点文件保留批次清单和请求编号，文件内容变化时停止续传。', '批次路径后缀包括/{batch_id}/query、csv、cancel、seal及/{batch_id}/items/{item_id}/upload，均为POST。', '所有账号的网页和API批量检测合计最多占用一个模型节点。批次完成邮件沿用账号通知偏好。']
  }
]
const endpoint = computed(() => endpoints.find(item => item.id === selected.value))
</script>

<style scoped>
.api-docs {
  --doc-surface: #121e31;
  --doc-soft: #18263b;
  --doc-code: #0b1423;
  --doc-text: #e7eefb;
  --doc-muted: #aebed6;
  --doc-line: #2d3c54;
  --doc-accent: #a1bfff;
  --doc-selected: #223758;
  --doc-green: #8bd6bc;
  display: block;
  min-width: 0;
  max-width: 1440px;
  margin-inline: auto;
  color: var(--doc-text);
  font-size: 14px;
  line-height: 1.75;
}
:global(.portal-light .api-docs) {
  --doc-surface: #fff;
  --doc-soft: #f3f6fb;
  --doc-code: #f4f6fa;
  --doc-text: #23334b;
  --doc-muted: #4d5f79;
  --doc-line: #d8e1ed;
  --doc-accent: #315eaa;
  --doc-selected: #eaf0fc;
  --doc-green: #167459;
}
.api-docs *, .api-docs *::before, .api-docs *::after { box-sizing: border-box; }
.api-docs h2, .api-docs h3, .api-docs h4, .api-docs p { margin: 0; }
.api-docs h2 { font-size: 28px; color: var(--doc-text); }
.api-docs h3 { font-size: 19px; color: var(--doc-text); line-height: 1.5; }
.api-docs h4 { font-size: 15px; color: var(--doc-text); }
.api-docs p, .api-docs li { color: var(--doc-muted); line-height: 1.85; }
.api-docs code { font-family: 'Cascadia Code', Consolas, monospace; font-size: 13px; }
.api-docs .docs-heading { display: flex; justify-content: space-between; gap: 24px; flex-wrap: wrap; align-items: center; margin-bottom: 24px; }
.docs-heading p { margin-top: 6px; }
.docs-tabs { display: flex; gap: 4px; padding: 4px; background: var(--doc-code); border: 1px solid var(--doc-line); border-radius: 10px; flex-shrink: 0; }
.docs-tabs button { border: 0; background: transparent; color: var(--doc-muted); padding: 9px 20px; border-radius: 7px; font: inherit; cursor: pointer; }
.docs-tabs button.active { background: var(--doc-selected); color: var(--doc-accent); font-weight: 600; }
.docs-address { display: flex; align-items: center; justify-content: space-between; gap: 16px; background: var(--doc-soft); border: 1px solid var(--doc-line); padding: 14px 20px; border-radius: 10px; }
.docs-address > div { display: flex; align-items: center; gap: 20px; min-width: 0; }
.docs-address span { color: var(--doc-muted); flex-shrink: 0; }
.docs-address code { overflow-wrap: anywhere; }
.api-docs .docs-notice { min-height: 26px; font-size: 12px; color: var(--doc-accent); }
.docs-button { display: inline-flex; align-items: center; justify-content: center; text-align: center; padding: 8px 14px; border-radius: 7px; border: 1px solid var(--doc-line); background: var(--doc-soft); color: var(--doc-accent); font: inherit; font-size: 13px; font-weight: 600; text-decoration: none; cursor: pointer; flex-shrink: 0; }
.docs-button:hover { border-color: var(--doc-accent); }
.docs-button.docs-primary { background: #416bb5; color: #fff; border-color: #416bb5; }
.api-docs button:focus-visible, .api-docs a:focus-visible, .api-docs summary:focus-visible { outline: 2px solid var(--doc-accent); outline-offset: 3px; }
.docs-downloads { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 20px; margin-bottom: 20px; }
.docs-download { display: grid; grid-template-columns: 44px minmax(0, 1fr); align-items: start; column-gap: 16px; row-gap: 18px; padding: 24px; background: var(--doc-surface); border: 1px solid var(--doc-line); border-radius: 12px; }
.docs-download h3 { font-size: 18px; }
.docs-download p { margin-top: 6px; }
.docs-download a { grid-column: 2; justify-self: start; }
.docs-format { display: grid; place-items: center; width: 44px; height: 48px; background: var(--doc-selected); color: var(--doc-accent); border-radius: 9px; font-family: Consolas, monospace; font-weight: 700; }
.docs-panel { min-width: 0; padding: 28px; border: 1px solid var(--doc-line); border-radius: 12px; background: var(--doc-surface); margin-bottom: 20px; }
.docs-panel > h3 { margin-bottom: 12px; }
.docs-steps { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); padding-left: 22px; gap: 32px; margin: 20px 0 0; }
.docs-steps li { padding-left: 5px; }
.docs-steps li::marker { color: var(--doc-accent); font-weight: 700; }
.docs-steps strong { color: var(--doc-text); }
.docs-steps p { margin-top: 8px; font-size: 13px; }
.docs-command { display: flex; gap: 16px; align-items: center; justify-content: space-between; background: var(--doc-code); border: 1px solid var(--doc-line); padding: 12px 16px; border-radius: 8px; margin: 20px 0 16px; }
.docs-command code { overflow-wrap: anywhere; }
.docs-code { min-width: 0; border: 1px solid var(--doc-line); border-radius: 9px; overflow: hidden; background: var(--doc-code); }
.docs-code-heading { display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 10px 18px; background: var(--doc-soft); border-bottom: 1px solid var(--doc-line); color: var(--doc-muted); font-size: 12px; }
.docs-code-heading .docs-button { padding: 4px 10px; }
.api-docs .docs-code pre { margin: 0; padding: 20px; overflow: auto; max-height: 450px; line-height: 1.8; color: var(--doc-text) !important; background: var(--doc-code); white-space: pre; overflow-wrap: normal; }
.docs-hint { margin-top: 16px !important; font-size: 13px; }
.docs-details { margin-top: 18px; padding-top: 16px; border-top: 1px solid var(--doc-line); }
.docs-details summary { color: var(--doc-accent); cursor: pointer; }
.docs-details p { padding-top: 12px; overflow-wrap: anywhere; }
.docs-callout { margin-top: 24px; border-left: 3px solid var(--doc-accent); padding: 16px 20px; background: var(--doc-soft); border-radius: 0 8px 8px 0; }
.docs-callout p { margin-top: 6px; font-size: 13px; }
.api-docs .api-reference-layout { grid-template-columns: 220px minmax(0, 1fr); gap: 28px; align-items: start; }
.api-docs .api-reference-nav { position: sticky; top: 24px; }
.api-docs .api-reference-nav button { display: flex; align-items: flex-start; gap: 10px; padding: 12px; font: inherit; font-size: 13px; color: var(--doc-muted); border-radius: 8px; }
.api-docs .api-reference-nav button.active { color: var(--doc-text); background: var(--doc-selected); border-color: var(--doc-line); }
.api-docs .api-reference-nav small { color: var(--doc-accent); font: 700 11px/24px Consolas, monospace; min-width: 34px; margin: 0; }
.api-docs .api-reference-nav small.is-get { color: var(--doc-green); }
.api-docs .api-reference-content { padding: 28px; border-color: var(--doc-line); background: var(--doc-surface); border-radius: 12px; box-shadow: none; }
.api-docs .api-reference-content h3 { font-size: 24px; margin: 10px 0; color: var(--doc-text); }
.api-docs .api-reference-content h4 { margin: 24px 0 10px; color: var(--doc-text); }
.api-docs .api-reference-content p, .api-docs .api-reference-content li { color: var(--doc-muted) !important; font-size: 14px; }
.api-docs .api-reference-status { color: var(--doc-accent); }
.api-docs .api-reference-path { align-items: center; gap: 14px; background: var(--doc-code); border: 1px solid var(--doc-line); padding: 12px 16px; border-radius: 8px; margin-top: 24px; }
.api-docs .api-reference-path b { color: var(--doc-green); font-size: 12px; }
.api-docs .api-reference-path code { color: var(--doc-text); flex: 1; min-width: 0; }
.api-docs table { width: 100%; border-collapse: collapse; font-size: 13px; text-align: left; }
.api-docs table th { background: var(--doc-soft); font-weight: 500; color: var(--doc-muted); }
.api-docs table th, .api-docs table td { padding: 13px 16px; border-bottom: 1px solid var(--doc-line); vertical-align: top; }
.api-docs table td { color: var(--doc-text); overflow-wrap: anywhere; }
.api-docs .portal-task-table { min-width: 490px; }
.api-docs :is(pre, .portal-task-table-scroll, .api-reference-nav) { scrollbar-width: thin; scrollbar-color: var(--doc-line) var(--doc-code); }
@media (max-width: 1100px) {
  .api-docs .api-reference-layout { grid-template-columns: 180px minmax(0, 1fr); gap: 18px; }
  .docs-steps { grid-template-columns: 1fr; gap: 18px; }
}
@media (max-width: 760px) {
  .api-docs .docs-heading { align-items: flex-start; flex-direction: column; gap: 18px; }
  .docs-tabs { width: 100%; }
  .docs-tabs button { flex: 1; }
  .api-docs h2 { font-size: 24px; }
  .docs-address { padding: 14px; }
  .docs-address > div { flex-direction: column; align-items: flex-start; gap: 4px; }
  .docs-address code { font-size: 11px; }
  .docs-downloads { grid-template-columns: 1fr; gap: 14px; }
  .docs-download, .docs-panel { padding: 20px; }
  .api-docs .api-reference-layout { grid-template-columns: minmax(0, 1fr); gap: 16px; }
  .api-docs .api-reference-nav { position: static; flex-direction: row; overflow: auto; padding-bottom: 6px; }
  .api-docs .api-reference-nav button { flex: 0 0 170px; }
  .api-docs .api-reference-content { padding: 20px; }
  .api-docs .api-reference-path { flex-wrap: wrap; padding: 12px; gap: 8px; }
  .api-reference-path .docs-button { margin-left: auto; }
  .api-reference-path code { flex-basis: calc(100% - 50px) !important; }
  .docs-command { align-items: flex-start; flex-direction: column; }
  .api-docs .docs-code pre { padding: 16px; }
  .docs-code code { font-size: 12px; }
}

.docs-section-title { display: flex; align-items: center; justify-content: space-between; gap: 18px; margin-bottom: 18px; }
.docs-section-title p { margin-top: 5px; font-size: 13px; }
.docs-capabilities { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0 28px; }
.docs-capabilities button { padding: 16px 0; border: 0; border-top: 1px solid var(--doc-line); text-align: left; background: transparent; color: var(--doc-muted); font: inherit; cursor: pointer; }
.docs-capabilities button > span:last-child { display: block; font-size: 13px; line-height: 1.8; }
.docs-capabilities button:hover strong { color: var(--doc-accent); }
.docs-capability-heading { display: flex; align-items: center; justify-content: space-between; gap: 14px; margin-bottom: 6px; }
.docs-capability-heading strong { color: var(--doc-text); font-size: 14px; }
.docs-capability-heading small { font-family: Consolas, monospace; font-size: 11px; color: var(--doc-accent); }
.docs-quota-metrics { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 24px; }
.docs-quota-metrics article { display: flex; flex-direction: column; padding-left: 18px; border-left: 2px solid var(--doc-line); }
.docs-quota-metrics article > span, .docs-quota-metrics small { color: var(--doc-muted); font-size: 13px; }
.docs-quota-metrics strong { margin: 4px 0; color: var(--doc-text); font-size: 25px; }
.api-docs .docs-quota-error { color: #d66a6a; }
.docs-button:disabled { opacity: .65; cursor: wait; }
.api-docs .docs-address { margin-bottom: 20px; padding: 10px 16px; }
@media (max-width: 760px) {
  .docs-capabilities { grid-template-columns: minmax(0, 1fr); }
  .docs-section-title { align-items: flex-start; }
  .docs-quota-metrics { grid-template-columns: minmax(0, 1fr); gap: 16px; }
  .docs-quota-metrics strong { font-size: 23px; }
}
</style>
