import test from 'node:test'
import assert from 'node:assert/strict'
import { authorizeRequest, isBasicShaQuery, basicSampleFields } from '../platformAccess.js'

function response() {
  return { headers: {}, setHeader(name, value) { this.headers[name] = value }, end(body) { this.body = body } }
}

test('authorization forwards only the cookie and trusts explicit server approval', async () => {
  const result = response()
  const allowed = await authorizeRequest({ headers: { cookie: 'test-cookie', 'x-role': 'admin' } }, result, 'trace.public', async (url, options) => {
    assert.match(url, /capability=trace.public$/)
    assert.deepEqual(options.headers, { Cookie: 'test-cookie' })
    assert.equal(options.redirect, 'error')
    return { ok: true, json: async () => ({ allowed: true }) }
  })
  assert.equal(allowed, true)
  assert.equal(result.headers['Cache-Control'], 'no-store')
})

for (const status of [401, 403, 500]) {
  test(`authorization rejects upstream ${status}`, async () => {
    const result = response()
    assert.equal(await authorizeRequest({ headers: {} }, result, 'trace.public', async () => ({ ok: false, status })), false)
    assert.equal(result.statusCode, status === 500 ? 503 : status)
  })
}

test('authorization fails closed on unavailable or malformed service', async () => {
  for (const fetcher of [async () => { throw new Error('private details') }, async () => ({ ok: true, json: async () => ({}) })]) {
    const result = response()
    assert.equal(await authorizeRequest({ headers: {} }, result, 'stats.platform', fetcher), false)
    assert.equal(result.statusCode, 503)
    assert.equal(result.body.includes('private details'), false)
  }
})

test('basic query recognizes only exact SHA256 and limits returned fields', () => {
  const sha = 'a'.repeat(64)
  assert.equal(isBasicShaQuery('hash', sha), true)
  assert.equal(isBasicShaQuery('hash', `SHA256: ${sha}`), true)
  for (const [type, query] of [['hash', `md5:${sha}`], ['hash', 'a'.repeat(32)], ['url', sha], ['hash', `${sha}*`]]) {
    assert.equal(isBasicShaQuery(type, query), false)
  }
  const basic = basicSampleFields({ sha256: sha, names: ['sample'], iocs: ['private'], behavior: {}, attack: [], report_flags: {} })
  assert.equal(basic.sha256, sha)
  for (const key of ['iocs', 'behavior', 'attack', 'report_flags']) assert.equal(key in basic, false)
})
