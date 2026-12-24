export function hasStoredModelReport(result) {
  return Boolean((result?.database_hit || result?.record_found) && result?.stored_model_report?.available)
}

export function hasVisibleModelReport(result) {
  const models = result?.exe_result || result?.results || {}
  const hasModels = Object.keys(models).some(name => !['集成结果', 'error'].includes(name))
  return Boolean((result?.is_pe || hasStoredModelReport(result)) && hasModels
    && models['集成结果']?.source !== 'signature')
}

export function initialReportSection(result) {
  if (hasStoredModelReport(result)) return 'modelDetection'
  return result?.is_pe && !result.database_hit ? 'modelDetection' : 'fileInfo'
}

export function ensembleMetrics(ensemble, summary, rows) {
  if (!['models', 'stored'].includes(ensemble?.source)) return null
  const valid = rows.filter(row => ['Malicious', 'Benign'].includes(row.result)).length
  const total = ensemble.total_models ?? summary?.total_models ?? rows.length
  const ok = ensemble.ok_models ?? summary?.valid_model_count ?? valid
  return {
    probability: ensemble.probability,
    count: Number.isInteger(total) && total > 0 && Number.isInteger(ok) && ok >= 0 && ok <= total
      ? `${ok}/${total}` : '—'
  }
}

export function verdictModelSummary(verdict, ensemble, summary, rows) {
  const total = [ensemble?.total_models, summary?.total_models, rows.length]
    .map(Number).find(value => Number.isInteger(value) && value > 0) ?? 0
  const malicious = rows.filter(row => row.result === 'Malicious').length
  const benign = rows.filter(row => row.result === 'Benign').length
  const valid = Number.isInteger(ensemble?.ok_models) ? ensemble.ok_models
    : Number.isInteger(summary?.valid_model_count) ? summary.valid_model_count
      : malicious + benign
  if (verdict === 'Malicious' || ['Generic.ML.Low', 'Generic.ML.Medium', 'Generic.ML.High'].includes(verdict)) {
    return { label: '恶意模型', count: `${malicious}/${total}`, tone: 'danger' }
  }
  if (verdict === 'Benign') {
    return { label: '安全模型', count: `${benign}/${total}`, tone: 'success' }
  }
  return { label: '有效模型', count: total ? `${valid}/${total}` : '—', tone: 'neutral' }
}
