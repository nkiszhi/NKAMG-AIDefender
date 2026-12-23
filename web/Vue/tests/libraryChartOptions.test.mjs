import test from 'node:test'
import assert from 'node:assert/strict'
import { distributionOption, monthlyTrendOption } from '../src/libraryChartOptions.js'

test('monthly chart preserves each month and exact counts including zero', () => {
  const rows = [{ name: '2026-11', count: 12345 }, { name: '2026-12', count: 0 }]
  const option = monthlyTrendOption(rows, '恶意样本')
  assert.deepEqual(option.xAxis.data, ['2026-11', '2026-12'])
  assert.deepEqual(option.series[0].data, [12345, 0])
  assert.equal(option.series[0].name, '恶意样本')
  assert.equal(option.series[0].showSymbol, true)
  assert.equal(option.series[0].showAllSymbol, true)
  assert.equal(option.series[0].symbol, 'circle')
  assert.equal(option.series[0].symbolSize, 6)
  assert.equal(option.tooltip.valueFormatter(12345), '12,345')
})

test('distribution preserves all supplied categories without merging or truncation', () => {
  const rows = Array.from({ length: 12 }, (_, index) => ({ name: `category-${index}`, count: index }))
  const option = distributionOption(rows)
  assert.deepEqual(option.series[0].data, rows.map(row => ({ name: row.name, value: row.count })))
  assert.equal(option.tooltip.renderMode, 'richText')
  assert.equal(rows.length, 12)
})

test('empty chart options are valid and labels stay outside HTML rendering', () => {
  assert.deepEqual(distributionOption([]).series[0].data, [])
  assert.deepEqual(monthlyTrendOption([], 'empty').series[0].data, [])
  const option = distributionOption([{ name: '<img src=x>', count: 1 }])
  assert.equal(option.tooltip.renderMode, 'richText')
  assert.equal(option.series[0].data[0].name, '<img src=x>')
})
