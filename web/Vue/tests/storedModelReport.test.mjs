import test from 'node:test'
import assert from 'node:assert/strict'
import { ensembleMetrics, hasStoredModelReport, initialReportSection } from '../src/storedModelReport.js'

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
