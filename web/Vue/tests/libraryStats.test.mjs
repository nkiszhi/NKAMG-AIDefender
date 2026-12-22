import test from 'node:test'
import assert from 'node:assert/strict'
import { visibleDomainSources, sortedStats } from '../src/libraryStats.js'

test('source placeholder is hidden without modifying source counts', () => {
  const rows = [{ name: '(static)', count: 1000 }, { name: 'a', count: 10 }, { name: ' STATIC ', count: 2 }]
  assert.deepEqual(visibleDomainSources(rows), [{ name: 'a', count: 10 }])
  assert.equal(rows.length, 3)
  assert.deepEqual(visibleDomainSources(), [])
})
test('category data is sorted without truncation or mutation', () => {
  assert.deepEqual(sortedStats(), [])
  assert.deepEqual(sortedStats([{ name: 'zero', count: 0 }]), [{ name: 'zero', count: 0 }])
  const rows = Array.from({ length: 8 }, (_, count) => ({ name: String(count), count }))
  const ranked = sortedStats(rows)
  assert.equal(ranked.length, 8)
  assert.equal(ranked[0].name, '7')
  assert.equal(rows[0].name, '0')
})
