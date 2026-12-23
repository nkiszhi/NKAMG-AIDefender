import test from 'node:test'
import assert from 'node:assert/strict'
import { withOtherStats } from '../src/libraryStats.js'
test('includes remaining named records and preserves ranking', () => {
 const rows = [{name:'b',count:20},{name:'a',count:50}]
 assert.deepEqual(withOtherStats(rows,100),[{name:'a',count:50},{name:'b',count:20},{name:'其他',count:30}])
 assert.equal(rows.length,2)
})
test('empty missing zero and invalid totals never fabricate a tail', () => {
 for (const total of [undefined,NaN,0,-1,5,10]) {
  assert.deepEqual(withOtherStats([{name:'a',count:10}],total),[{name:'a',count:10}])
 }
 assert.deepEqual(withOtherStats([],0),[])
})
