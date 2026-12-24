import test from 'node:test'
import assert from 'node:assert/strict'
import { summarizeUrlModels } from '../src/urlModelSummary.js'

test('URL summary groups all three verdicts and averages model scores as percentages', () => {
  const summary = summarizeUrlModels([
    { verdict: 0, score: 0.2 },
    { verdict: 2, score: 55 },
    { verdict: 1, score: 0.8 },
    { verdict: 1, score: null }
  ])
  assert.equal(summary.total, 4)
  assert.equal(summary.averageScore, 51.7)
  assert.deepEqual(summary.groups.map(({ key, count, percent }) => ({ key, count, percent })), [
    { key: 'safe', count: 1, percent: 25 },
    { key: 'suspicious', count: 1, percent: 25 },
    { key: 'malicious', count: 2, percent: 50 }
  ])
})

test('empty or absent URL model results do not invent a score or detections', () => {
  assert.deepEqual(summarizeUrlModels(), {
    total: 0,
    groups: [
      { key: 'safe', label: '未检出 DGA', verdict: 0, tone: 'safe', count: 0, percent: 0 },
      { key: 'suspicious', label: '疑似 DGA', verdict: 2, tone: 'warning', count: 0, percent: 0 },
      { key: 'malicious', label: '检出 DGA', verdict: 1, tone: 'danger', count: 0, percent: 0 }
    ],
    averageScore: null
  })
})
