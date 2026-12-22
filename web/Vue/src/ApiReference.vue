<template>
  <section class="portal-workspace-page api-reference-page">
    <header class="portal-page-heading"><div><h2>API 使用说明</h2><p>接口契约、接入状态与调用方式</p></div></header>
    <div class="api-reference-layout">
      <nav class="api-reference-nav" aria-label="API 接口目录">
        <button v-for="item in endpoints" :key="item.id" type="button" :class="{ active: selected === item.id }" @click="selected = item.id"><small>{{ item.method }}</small>{{ item.title }}</button>
      </nav>
      <article class="api-reference-content">
        <div class="api-reference-status">{{ endpoint.status }}</div>
        <h3>{{ endpoint.title }}</h3><p>{{ endpoint.description }}</p>
        <div class="api-reference-path"><b>{{ endpoint.method }}</b><code>{{ endpoint.path }}</code></div>
        <h4>访问与鉴权</h4><p>{{ endpoint.access }}</p>
        <template v-if="endpoint.parameters.length">
          <h4>请求参数</h4><div class="portal-task-table-scroll"><table class="portal-task-table"><thead><tr><th>名称</th><th>位置 / 类型</th><th>说明</th></tr></thead><tbody><tr v-for="param in endpoint.parameters" :key="param[0]"><td><code>{{ param[0] }}</code></td><td>{{ param[1] }}</td><td>{{ param[2] }}</td></tr></tbody></table></div>
        </template>
        <template v-if="endpoint.example"><h4>调用示例</h4><pre>{{ endpoint.example }}</pre></template>
        <h4>响应与处理</h4><p>{{ endpoint.response }}</p>
        <h4>接入注意事项</h4><ul><li v-for="note in endpoint.notes" :key="note">{{ note }}</li></ul>
      </article>
    </div>
    <section class="api-reference-summary">
      <h3>Windows 上传客户端</h3>
      <p>下载后双击运行 AIDefender-Upload.exe，填写服务地址和本人 Key，选择单文件上传或批量上传。程序自动加密上传并读取检测结果。</p>
      <a href="/downloads/AIDefender-Upload.exe" download="AIDefender-Upload.exe" class="portal-link-button">下载 Windows 客户端（EXE）</a>
      <p>当前服务地址为 {{ apiBase }}。Key 在「API Key 与用量」取得，默认隐藏，仅保存在客户端本次运行内存中。</p>
      <p>单文件模式选择一个样本；批量模式选择多个文件或文件夹，高级用户与管理员可用。点击「开始上传」时选择断点文件的保存位置。中断后用「从断点续传」打开原文件；使用「查询已有任务」继续查看进度，结果可导出 JSON，批次可导出 CSV。</p>
      <p>普通用户默认每分钟4个、每日500个样本，高级用户默认每分钟20个、每日5000个样本。管理员样本额度无限。每日按北京时间零点刷新。普通及高级用户的任务进度查询每分钟60次，管理员账号级进度查询无限。单文件上限以服务端上传策略为准，公网部署要求10 MiB。</p>
    </section>
    <section class="api-reference-summary">
      <h3>Python 与程序接入</h3>
      <p>自动化脚本可下载Python客户端。把 aidefender_client.py 放到自己的脚本同一目录，安装 requests 和 cryptography 后，通过下方示例调用。</p>
      <a href="/aidefender_client.py" download="aidefender_client.py" class="portal-link-button">下载 Python 客户端</a>
      <p>请求使用RSA-OAEP封装AES-256-GCM会话密钥，Key随加密元数据传输，响应校验解密后再读取结果。客户端自动完成这些步骤。受保护接口要求相同加密协议，明文请求会返回426。</p>
      <p>APT 清单和下载接口目前使用 Bearer Key，尚未强制应用层加密。当前网站使用 HTTP，这两项的 Key 和响应内容会经网络明文传输。</p>
      <pre>python -m pip install requests cryptography</pre>
      <button type="button" class="portal-link-button" @click="copyPythonExample">复制 Python 示例</button>
      <p v-if="copyNotice" role="status">{{ copyNotice }}</p>
      <pre>{{ pythonExample }}</pre>
      <p>输入Key时隐藏。保存程序输出的请求编号，重试时复用原编号和同一文件。批量调用使用 client.submit_folder("samples", "batch-state.json")，后续通过 client.batch_result(batch_id) 查询。进度查询每次间隔建议3秒，429按Retry-After等待。</p>
    </section>
    <section class="api-reference-summary"><h3>开放能力</h3><div class="api-reference-roadmap"><article><strong>Key 单样本检测</strong><p>使用账号 Key 检测样本、查询本人任务并计量。</p></article><article><strong>Key 批量上传</strong><p>高级用户及管理员每批最多100个样本，可查询结果及导出 CSV。</p></article><article><strong>APT 样本下载</strong><p>高级用户使用 API Key 按 SHA256 下载单个 PE。每分钟请求数沿用样本查询策略，每日文件数与字节数按账号独立统计，支持 Range 续传。</p></article></div></section>
  </section>
</template>

<script setup>
import { computed, ref } from 'vue'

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

async function copyPythonExample() {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(pythonExample)
    } else {
      const input = document.createElement('textarea')
      input.value = pythonExample
      document.body.appendChild(input)
      try {
        input.select()
        if (!document.execCommand('copy')) throw new Error('copy failed')
      } finally {
        input.remove()
      }
    }
    copyNotice.value = '示例已复制'
  } catch {
    copyNotice.value = '请选中下方代码手动复制'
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
    access: '要求有效Key及文件检测权限，普通及高级用户每分钟最多60次，管理员无限。',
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
