import { spawn } from 'node:child_process'
import { createTraceReportRepository } from './traceReportRepository.js'
import { BlockList, isIPv4 } from 'node:net'
import { join } from 'node:path'
import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import { configureUploadProxy } from './uploadProxy.js'
import { authApiUrl, authorizeRequest, isBasicShaQuery, basicSampleFields, protectPlatformStats } from './platformAccess.js'

const traceSearchIndex = 'trace-samples-bench'
const traceSearchUrl = process.env.TRACE_SEARCH_URL || `http://127.0.0.1:19220/${traceSearchIndex}/_search`
const traceSearchUsername = process.env.TRACE_SEARCH_USERNAME || ''
const traceSearchPassword = process.env.TRACE_SEARCH_PASSWORD || ''
if (Boolean(traceSearchUsername) !== Boolean(traceSearchPassword)) {
  throw new Error('TRACE_SEARCH_USERNAME and TRACE_SEARCH_PASSWORD must be configured together')
}
if (traceSearchUsername && new URL(traceSearchUrl).protocol !== 'https:') {
  throw new Error('Authenticated report search requires HTTPS')
}
const traceSearchAuthorization = traceSearchUsername
  ? `Basic ${Buffer.from(`${traceSearchUsername}:${traceSearchPassword}`).toString('base64')}`
  : ''

function fetchTraceSearch(url, options) {
  const headers = { ...options.headers }
  if (traceSearchAuthorization) headers.Authorization = traceSearchAuthorization
  return fetch(url, { ...options, headers, redirect: 'error' })
}
const traceArchiveRoot = process.env.TRACE_REPORT_ARCHIVE_ROOT || 'H:\\sample_trace\\reports\\run-20261204-01\\archives'
const lanPreviewCidr = process.env.AIDEFENDER_LAN_PREVIEW_CIDR
const lanPreviewCidrs = lanPreviewCidr ? lanPreviewCidr.split(',') : []
const lanPreviewClients = new BlockList()
for (const cidr of lanPreviewCidrs) {
  const [network, prefix, extra] = cidr.trim().split('/')
  if (!isIPv4(network) || !/^(?:[1-9]|[12]\d|3[0-2])$/.test(prefix) || extra !== undefined) {
    throw new Error('AIDEFENDER_LAN_PREVIEW_CIDR must contain comma-separated IPv4 subnets')
  }
  lanPreviewClients.addSubnet(network, Number(prefix), 'ipv4')
}
const reportVerification = [
  'import hashlib, json, sys, tarfile',
  'from pathlib import PurePosixPath',
  'archive, member, expected_sha = sys.argv[1:4]',
  'path = PurePosixPath(member)',
  'if path.is_absolute() or ".." in path.parts or not member.startswith("reports/"): raise ValueError("invalid report member")',
  'with tarfile.open(archive, "r|gz") as bundle:',
  '    info = next(entry for entry in bundle if entry.name == member)',
  '    if not info.isfile() or info.size > 8 * 1024 * 1024: raise ValueError("invalid report size")',
  '    stream = bundle.extractfile(info)',
  '    raw = stream.read(info.size + 1) if stream else b""',
  'if len(raw) != info.size or hashlib.sha256(raw).hexdigest() != expected_sha.lower(): raise ValueError("report identity mismatch")',
  'payload = json.loads(raw)'
].join('\n')
const traceReports = createTraceReportRepository({
  manifestPath: process.env.TRACE_REPORT_MANIFEST || 'H:/sample_trace/reports/run-20261204-01/import_manifest.jsonl',
  reportsRoot: process.env.TRACE_REPORT_JSON_ROOT || 'H:/sample_trace/benchmarks/opensearch_20261207/reports',
  searchUrl: traceSearchUrl,
  readArchive: readJsonReport,
  fetchImpl: fetchTraceSearch
})

function canAccessLocalData(request) {
  const address = (request.socket?.remoteAddress || '').replace(/^::ffff:/i, '')
  return address === '127.0.0.1' || address === '::1' ||
    (isIPv4(address) && lanPreviewClients.check(address, 'ipv4'))
}

function writeJson(response, status, payload) {
  response.statusCode = status
  response.setHeader('Content-Type', 'application/json; charset=utf-8')
  response.setHeader('Cache-Control', 'no-store')
  response.end(JSON.stringify(payload))
}

async function searchTraceIndex(request, response) {
  if (!canAccessLocalData(request)) {
    writeJson(response, 403, { detail: '当前网络无法访问本地测试搜索' })
    return
  }
  if (request.method !== 'GET') {
    writeJson(response, 405, { detail: '只支持 GET 查询' })
    return
  }

  const params = new URL(request.url || '/', 'http://localhost').searchParams
  const query = (params.get('q') || '').trim()
  const type = params.get('type') || ''
  if (!query || query.length > 512) {
    writeJson(response, 422, { detail: '查询内容不能为空且最多512个字符' })
    return
  }

  const queryDsl = buildTraceQuery(type, query)
  if (!queryDsl) {
    writeJson(response, 422, { detail: '当前本地搜索库暂不支持此类输入' })
    return
  }

  const basicQuery = isBasicShaQuery(type, query)
  if (!await authorizeRequest(request, response, basicQuery ? 'query.sha256' : 'trace.public')) return

  try {
    const upstream = await fetchTraceSearch(traceSearchUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        size: 8,
        track_total_hits: true,
        _source: ['sha256', 'hashes', 'names', 'file_type', 'file_size', 'first_submission', 'vt_stats', 'threat_label', 'tags', 'report_flags'],
        query: queryDsl
      }),
      signal: AbortSignal.timeout(15000)
    })
    if (!upstream.ok) throw new Error(`OpenSearch HTTP ${upstream.status}`)
    const result = await upstream.json()
    const hits = (result.hits?.hits || []).map(hit => hit._source || {})
    writeJson(response, 200, {
      source: 'OpenSearch',
      total: result.hits?.total?.value ?? hits.length,
      hits: basicQuery ? hits.map(basicSampleFields) : hits
    })
  } catch {
    writeJson(response, 503, { detail: '本地 OpenSearch 搜索服务暂不可用' })
  }
}

async function getTraceSampleDetail(request, response) {
  if (!canAccessLocalData(request)) {
    writeJson(response, 403, { detail: '当前网络无法访问本地测试详情' })
    return
  }
  if (request.method !== 'GET') {
    writeJson(response, 405, { detail: '只支持 GET 查询' })
    return
  }

  const url = new URL(request.url || '/', 'http://localhost')
  const match = url.pathname.match(/^\/([a-f\d]{64})(?:\/reports\/(file|behavior|mitre))?$/i)
  if (!match) {
    writeJson(response, 422, { detail: '样本 SHA256 格式无效' })
    return
  }

  if (!await authorizeRequest(request, response, 'trace.public')) return

  try {
    const detail = await traceReports.detail(match[1].toLowerCase())
    if (!detail) {
      writeJson(response, 404, { detail: '本地索引中没有该样本' })
      return
    }
    const reportType = match[2]?.toLowerCase()
    if (reportType) {
      const report = detail.reports?.find(item => item.report_type === reportType)
      if (!report) {
        writeJson(response, 404, { detail: '当前样本未登记此类报告' })
        return
      }
      const content = await loadTraceReport(match[1].toLowerCase(), report)
      writeJson(response, report.present && !content.raw_available ? 503 : 200, {
        sha256: detail.sample.sha256,
        ...content,
        detail: report.present && !content.raw_available ? '报告读取超时、归档不可用或校验失败，可重试。' : ''
      })
      return
    }
    if (url.searchParams.get('view') === 'summary') {
      writeJson(response, 200, {
        sample: detail.sample,
        reports: (detail.reports || []).map(report => ({
          report_type: report.report_type,
          file_size: report.file_size,
          source_mtime: report.source_mtime,
          present: Boolean(report.present)
        }))
      })
      return
    }
    const reports = await Promise.all((detail.reports || []).map(report => loadTraceReport(match[1].toLowerCase(), report)))
    const behaviorReport = reports.find(report => report.report_type === 'behavior')
    writeJson(response, 200, {
      sample: detail.sample,
      reports,
      raw_behavior: behaviorReport?.raw_content || null,
      raw_behavior_verified: Boolean(behaviorReport?.raw_available),
      behavior_report_message: behaviorReport?.present && !behaviorReport.raw_available
        ? '行为报告已登记，但未能读取并通过 SHA256 校验，仅显示库内结构化摘要。'
        : ''
    })
  } catch (error) {
    console.error('本地样本报告读取失败', error)
    writeJson(response, 503, { detail: '读取本地样本详情失败，请检查搜索服务与报告文件' })
  }
}

async function loadTraceReport(sha, report) {
  const rawContent = report.present ? await traceReports.read(sha, report) : null
  return {
    report_type: report.report_type,
    file_size: report.file_size,
    source_mtime: report.source_mtime,
    present: Boolean(report.present),
    raw_available: rawContent !== null,
    raw_content: rawContent
  }
}

function readJsonReport(sha, report) {
  const [archiveName, member] = String(report.relative_path || '').split('::')
  const expectedMembers = {
    file: `reports/${sha}.json`,
    behavior: `reports/${sha}_behaviour_summary.json`,
    mitre: `reports/${sha}_behaviour_mitre_trees.json`
  }
  if (!['file', 'behavior', 'mitre'].includes(report.report_type)
      || !archiveName || archiveName.includes('/') || archiveName.includes('\\')
      || !/^reports_[0-9a-f]{2}_[0-9a-f]{2}\.tar\.gz$/i.test(archiveName)
      || member !== expectedMembers[report.report_type]
      || !/^[a-f\d]{64}$/i.test(report.report_file_sha256 || '')) {
    return Promise.resolve(null)
  }

  const extractor = [
    reportVerification,
    'sys.stdout.write(json.dumps(payload, ensure_ascii=True, separators=(",", ":")))'
  ].join('\n')

  return new Promise(resolve => {
    const python = process.env.TRACE_REPORT_PYTHON || (process.platform === 'win32' ? 'python' : 'python3')
    const child = spawn(python, [
      '-c', extractor,
      join(traceArchiveRoot, archiveName), member, report.report_file_sha256
    ], { windowsHide: true })
    let output = ''
    const timeout = setTimeout(() => {
      child.kill()
      resolve(null)
    }, 60000)
    child.stdout.setEncoding('utf8')
    child.stdout.on('data', chunk => { output += chunk })
    child.on('error', () => {
      clearTimeout(timeout)
      resolve(null)
    })
    child.on('close', code => {
      clearTimeout(timeout)
      if (code !== 0) {
        resolve(null)
        return
      }
      try {
        resolve(JSON.parse(output))
      } catch {
        resolve(null)
      }
    })
  })
}

function buildTraceQuery(type, query) {
  const value = query.trim()
  if (type === 'hash') {
    const prefix = value.match(/^(md5|sha1|sha256)\s*:\s*/i)?.[1]?.toLowerCase()
    const hashValue = value.replace(/^(?:md5|sha1|sha256)\s*:\s*/i, '').toLowerCase()
    const field = prefix || ({ 32: 'md5', 40: 'sha1', 64: 'sha256' })[hashValue.length]
    if (!field || !/^[a-f\d]+$/i.test(hashValue)) return null
    return { term: { [field === 'sha256' ? 'sha256' : `hashes.${field}`]: hashValue } }
  }
  if (type === 'attack') {
    return { nested: { path: 'attack', query: { term: { 'attack.id': value.toUpperCase() } } } }
  }
  if (type === 'ip' || type === 'domain' || type === 'url') {
    let host = value
    if (type === 'url') {
      try { host = new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(value) ? value : `https://${value}`).hostname } catch { return null }
    }
    return {
      nested: {
        path: 'iocs',
        query: { wildcard: { 'iocs.value': { value: `*${escapeWildcard(host)}*`, case_insensitive: true } } }
      }
    }
  }
  if (type === 'file') {
    return { match_phrase: { names: value } }
  }
  if (type === 'intel' || type === 'cve') {
    return {
      multi_match: {
        query: value,
        fields: ['names', 'threat_label', 'tags', 'behavior.commands', 'behavior.process_names', 'behavior.signatures'],
        type: 'best_fields',
        operator: 'and'
      }
    }
  }
  return null
}

function escapeWildcard(value) {
  return value.replace(/[\\*?]/g, character => `\\${character}`)
}

function localTraceSearchPlugin() {
  const register = server => {
    if (lanPreviewCidrs.length > 0) {
      server.middlewares.use((request, response, next) => {
        if (!canAccessLocalData(request)) {
          writeJson(response, 403, { detail: '当前网络无法访问局域网演示' })
          return
        }
        next()
      })
    }
    server.middlewares.use('/local-api/trace-search', searchTraceIndex)
    server.middlewares.use('/local-api/trace-samples', getTraceSampleDetail)
    server.middlewares.use('/api-backend', protectPlatformStats)
  }
  return {
    name: 'local-trace-search',
    configureServer: register,
    configurePreviewServer: register
  }
}

const proxy = {
  '/auth': {
    target: authApiUrl,
    changeOrigin: true,
    xfwd: process.env.AIDEFENDER_TRUSTED_PROXY === 'true',
    timeout: 130000,
    proxyTimeout: 130000
  },
  '/api-backend': {
    target: process.env.AIDEFENDER_API_URL || 'http://127.0.0.1:5006',
    changeOrigin: true,
    xfwd: process.env.AIDEFENDER_TRUSTED_PROXY === 'true',
    timeout: 660000,
    proxyTimeout: 660000,
    configure: configureUploadProxy,
    rewrite: path => path.replace(/^\/api-backend/, '')
  }
}

export default defineConfig({
  plugins: [vue(), localTraceSearchPlugin()],
  server: {
    port: 9528,
    strictPort: true,
    allowedHosts: ['malware.adversarylabx.com', '82.156.70.96'],
    proxy
  },
  preview: {
    port: 9528,
    strictPort: true,
    allowedHosts: ['malware.adversarylabx.com', '82.156.70.96'],
    proxy
  }
})
