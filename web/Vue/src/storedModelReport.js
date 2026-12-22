export function hasStoredModelReport(result) {
  return Boolean(result?.database_hit && result?.stored_model_report?.available)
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
