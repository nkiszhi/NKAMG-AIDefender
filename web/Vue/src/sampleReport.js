import { ref } from 'vue'

export function useSampleReport(fetchReport = (...args) => fetch(...args)) {
  const sampleDetail = ref(null)
  const sampleDetailLoading = ref(false)
  const sampleDetailMessage = ref('')
  let controller = null

  function cancelSampleReport() {
    controller?.abort()
    controller = null
    sampleDetailLoading.value = false
  }

  async function loadSampleReport(sha256, initialSample) {
    cancelSampleReport()
    const requestController = new AbortController()
    controller = requestController
    sampleDetail.value = { sample: initialSample || { sha256 }, reports: [] }
    sampleDetailLoading.value = true
    sampleDetailMessage.value = ''
    try {
      const response = await fetchReport(`/local-api/trace-samples/${sha256}?view=summary`, {
        signal: AbortSignal.any([requestController.signal, AbortSignal.timeout(15000)])
      })
      const data = await response.json()
      if (!response.ok) throw new Error(data.detail || '读取样本摘要失败')
      if (controller !== requestController) return
      if (data.sample?.sha256 !== sha256) throw new Error('样本摘要身份不匹配，请重试')
      sampleDetail.value = {
        ...data,
        reports: (data.reports || []).map(report => ({
          ...report,
          load_state: report.present ? 'idle' : 'missing',
          message: ''
        }))
      }
      void loadReport('file')
    } catch (error) {
      if (controller !== requestController) return
      sampleDetailMessage.value = error.name === 'TimeoutError'
        ? '样本摘要读取超时，请重试。'
        : error.message || '读取样本摘要失败'
    } finally {
      if (controller === requestController) sampleDetailLoading.value = false
    }
  }

  async function loadReport(reportType) {
    const detail = sampleDetail.value
    const report = detail?.reports.find(item => item.report_type === reportType)
    if (!controller || !report?.present || ['loading', 'loaded'].includes(report.load_state)) return
    const requestController = controller
    report.load_state = 'loading'
    report.message = ''
    try {
      const response = await fetchReport(`/local-api/trace-samples/${detail.sample.sha256}/reports/${reportType}`, {
        signal: AbortSignal.any([requestController.signal, AbortSignal.timeout(75000)])
      })
      const data = await response.json()
      if (controller !== requestController) return
      if (!response.ok) throw new Error(data.detail || '报告读取失败，请重试。')
      if (data.sha256 !== detail.sample.sha256 || data.report_type !== reportType) {
        throw new Error('报告身份不匹配，请重试。')
      }
      if (!data.present) {
        Object.assign(report, data, { load_state: 'missing' })
        return
      }
      if (!data.raw_available || data.raw_content == null) throw new Error('报告正文未通过校验，请重试。')
      Object.assign(report, data, { load_state: 'loaded' })
      if (reportType === 'behavior') {
        detail.raw_behavior = data.raw_content
        detail.raw_behavior_verified = true
      }
    } catch (error) {
      if (controller !== requestController) return
      report.load_state = 'error'
      report.message = error.name === 'TimeoutError'
        ? '报告读取超时，请重试。'
        : error.message || '报告读取失败，请重试。'
    }
  }

  return { sampleDetail, sampleDetailLoading, sampleDetailMessage, loadSampleReport, loadReport, cancelSampleReport }
}

export function vendorFindingsFromReport(results = {}) {
  const categories = {
    malicious: '恶意',
    suspicious: '可疑',
    undetected: '未检出',
    harmless: '无害',
    'type-unsupported': '不支持此文件类型',
    timeout: '超时',
    'confirmed-timeout': '超时已确认',
    failure: '检测失败'
  }
  return Object.entries(results || {}).map(([engine, finding]) => ({
    engine,
    category: finding?.category || 'unknown',
    status: categories[finding?.category] || finding?.category || '未提供判定',
    result: finding?.result || ''
  }))
}
