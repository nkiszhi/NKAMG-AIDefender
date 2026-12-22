import test from 'node:test'
import assert from 'node:assert/strict'
import { useSampleReport, vendorFindingsFromReport } from '../src/sampleReport.js'

const sha = 'a'.repeat(64)
const otherSha = 'b'.repeat(64)
const summary = (sampleSha = sha) => ({
  sample: { sha256: sampleSha, names: ['test.exe'] },
  reports: ['file', 'behavior', 'mitre'].map(report_type => ({ report_type, present: true }))
})
const jsonResponse = (payload, status = 200) => new Response(JSON.stringify(payload), { status })
const reportResponse = (report_type, sampleSha = sha) => jsonResponse({
  sha256: sampleSha, report_type, present: true, raw_available: true, raw_content: { data: {} }
})

test('sample identity and summary appear while file report is still pending, other reports load on demand', async () => {
  let releaseSummary
  let releaseFile
  const calls = []
  const loader = useSampleReport(url => {
    calls.push(url)
    if (url.endsWith('?view=summary')) return new Promise(resolve => { releaseSummary = resolve })
    return new Promise(resolve => { releaseFile = resolve })
  })
  const initial = { sha256: sha, names: ['search-hit.exe'] }
  const loading = loader.loadSampleReport(sha, initial)
  assert.equal(loader.sampleDetail.value.sample.names[0], 'search-hit.exe')
  assert.equal(loader.sampleDetailLoading.value, true)
  releaseSummary(jsonResponse(summary()))
  await loading
  assert.equal(loader.sampleDetailLoading.value, false)
  assert.equal(loader.sampleDetail.value.reports[0].load_state, 'loading')
  assert.equal(loader.sampleDetail.value.reports[1].load_state, 'idle')
  assert.equal(calls.length, 2)
  await loader.loadReport('file')
  assert.equal(calls.length, 2, 'duplicate pending requests are suppressed')
  releaseFile(reportResponse('file'))
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(loader.sampleDetail.value.reports[0].load_state, 'loaded')
  await loader.loadReport('file')
  assert.equal(calls.length, 2, 'loaded reports are reused within the current sample')
  loader.cancelSampleReport()
})

test('a late response from the previous sample cannot replace the current summary', async () => {
  let releaseOld
  let oldSignal
  const loader = useSampleReport((url, options) => {
    if (url.includes(sha)) {
      oldSignal = options.signal
      return new Promise(resolve => { releaseOld = resolve })
    }
    if (url.endsWith('?view=summary')) return Promise.resolve(jsonResponse(summary(otherSha)))
    return Promise.resolve(reportResponse('file', otherSha))
  })
  const old = loader.loadSampleReport(sha)
  await loader.loadSampleReport(otherSha)
  assert.equal(oldSignal.aborted, true)
  releaseOld(jsonResponse(summary()))
  await old
  assert.equal(loader.sampleDetail.value.sample.sha256, otherSha)
  assert.equal(loader.sampleDetailMessage.value, '')
  loader.cancelSampleReport()
})

test('report failure leaves summary visible and can be retried independently', async () => {
  let attempts = 0
  const loader = useSampleReport(url => {
    if (url.endsWith('?view=summary')) return Promise.resolve(jsonResponse(summary()))
    attempts += 1
    return Promise.resolve(attempts === 1
      ? jsonResponse({ detail: '归档读取超时' }, 503)
      : reportResponse('file'))
  })
  await loader.loadSampleReport(sha)
  await new Promise(resolve => setImmediate(resolve))
  const file = loader.sampleDetail.value.reports[0]
  assert.equal(file.load_state, 'error')
  assert.equal(file.message, '归档读取超时')
  assert.equal(loader.sampleDetail.value.sample.sha256, sha)
  assert.equal(loader.sampleDetailLoading.value, false)
  await loader.loadReport('file')
  assert.equal(file.load_state, 'loaded')
  assert.equal(attempts, 2)
  loader.cancelSampleReport()
})

test('missing reports remain missing and mismatched report identity is rejected', async () => {
  const data = summary()
  data.reports[0].present = false
  let calls = 0
  const loader = useSampleReport(url => {
    calls += 1
    if (url.endsWith('?view=summary')) return Promise.resolve(jsonResponse(data))
    return Promise.resolve(reportResponse('behavior', otherSha))
  })
  await loader.loadSampleReport(sha)
  await loader.loadReport('file')
  assert.equal(calls, 1)
  assert.equal(loader.sampleDetail.value.reports[0].load_state, 'missing')
  await loader.loadReport('behavior')
  assert.equal(loader.sampleDetail.value.reports[1].load_state, 'error')
  assert.equal(loader.sampleDetail.value.raw_behavior, undefined)
  loader.cancelSampleReport()
})

test('vendor entries expose engine names, findings and explicit unsupported or clean states', () => {
  const findings = vendorFindingsFromReport({
    EngineA: { category: 'malicious', result: 'Trojan.Test' },
    EngineB: { category: 'undetected', result: null },
    EngineC: { category: 'type-unsupported', result: null }
  })
  assert.deepEqual(findings.map(item => item.engine), ['EngineA', 'EngineB', 'EngineC'])
  assert.equal(findings[0].result, 'Trojan.Test')
  assert.equal(findings[1].status, '未检出')
  assert.equal(findings[2].status, '不支持此文件类型')
})

test('late report completion cannot populate a different sample after navigation', async () => {
  let releaseFile
  const loader = useSampleReport(url => {
    if (url.endsWith('?view=summary')) return Promise.resolve(jsonResponse(summary(url.includes(otherSha) ? otherSha : sha)))
    if (url.includes(sha)) return new Promise(resolve => { releaseFile = resolve })
    return Promise.resolve(reportResponse('file', otherSha))
  })
  await loader.loadSampleReport(sha)
  await loader.loadSampleReport(otherSha)
  await new Promise(resolve => setImmediate(resolve))
  const currentReport = loader.sampleDetail.value.reports[0]
  releaseFile(reportResponse('file'))
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(loader.sampleDetail.value.sample.sha256, otherSha)
  assert.equal(loader.sampleDetail.value.reports[0], currentReport)
  assert.equal(currentReport.load_state, 'loaded')
  loader.cancelSampleReport()
})

test('summary timeout exits loading and keeps the search hit readable', async () => {
  const loader = useSampleReport(() => Promise.reject(new DOMException('timed out', 'TimeoutError')))
  await loader.loadSampleReport(sha, { sha256: sha, names: ['search-hit.exe'] })
  assert.equal(loader.sampleDetailLoading.value, false)
  assert.match(loader.sampleDetailMessage.value, /超时/)
  assert.equal(loader.sampleDetail.value.sample.names[0], 'search-hit.exe')
  loader.cancelSampleReport()
})
