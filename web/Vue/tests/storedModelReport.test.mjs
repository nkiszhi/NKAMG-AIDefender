import test from 'node:test'
import assert from 'node:assert/strict'
import { ensembleMetrics, hasStoredModelReport, initialReportSection, verdictModelSummary } from '../src/storedModelReport.js'

test('hash-only membership keeps file information without inventing model report', () => {
  const result = { database_hit: true, hash_search: true, stored_model_report: { available: false } }
  assert.equal(hasStoredModelReport(result), false)
  assert.equal(initialReportSection(result), 'fileInfo')
})
test('saved results are visible for both SHA searches and browser preflight hits', () => {
  for (const hash_search of [true, false]) {
    const result = { database_hit: true, hash_search, stored_model_report: { available: true } }
    assert.equal(hasStoredModelReport(result), true)
    assert.equal(initialReportSection(result), 'modelDetection')
  }
})
test('ordinary PE model report and non-PE failure retain initial sections', () => {
  assert.equal(initialReportSection({ is_pe: true, database_hit: false }), 'modelDetection')
  assert.equal(initialReportSection({ is_pe: false, database_hit: false }), 'fileInfo')
  assert.equal(hasStoredModelReport({ database_hit: false, stored_model_report: { available: true } }), false)
})

test('stored and live summaries share scores and counts without estimating missing scores', () => {
  const rows = [{result:'Benign'}, {result:'检测失败'}]
  for (const source of ['stored','models']) {
    const data = {source, probability:0.0001, ok_models:33, total_models:33}
    assert.deepEqual(ensembleMetrics(data, null, rows), {probability:0.0001, count:'33/33'})
  }
  assert.deepEqual(ensembleMetrics({source:'stored'}, {total_models:33}, rows), {probability:undefined, count:'1/33'})
  assert.equal(ensembleMetrics({source:'stored', ok_models:0, total_models:33}, null, rows).count, '0/33')
  assert.equal(ensembleMetrics({source:'signature'}, null, rows), null)
})

test('ensemble verdict displays the matching red malicious or green safe model count', () => {
  const rows = [
    { result: 'Malicious' }, { result: 'Malicious' },
    ...Array.from({ length: 30 }, () => ({ result: 'Benign' })),
    { result: 'not-run' }
  ]
  const ensemble = { total_models: 33, ok_models: 32 }
  assert.deepEqual(verdictModelSummary('Malicious', ensemble, null, rows),
    { label: '恶意模型', count: '2/33', tone: 'danger' })
  for (const grade of ['Low', 'Medium', 'High']) {
    assert.equal(verdictModelSummary('Generic.ML.' + grade, ensemble, null, rows).count, '2/33')
  }
  assert.deepEqual(verdictModelSummary('Benign', ensemble, null, rows),
    { label: '安全模型', count: '30/33', tone: 'success' })
  assert.deepEqual(verdictModelSummary('Unknown', ensemble, null, rows),
    { label: '有效模型', count: '32/33', tone: 'neutral' })
})
