import test from 'node:test'
import assert from 'node:assert/strict'
import { buildSampleRelations, buildFileRelations } from '../src/sampleRelations.js'

test('merges domain identity and preserves DNS and communication evidence', () => {
  const groups = buildSampleRelations([{ type: 'domain', value: 'EXAMPLE.com.' }], {
    dns_lookups: [{ hostname: 'example.com', resolved_ips: ['2001:db8::1'] }],
    ip_traffic: [
      { destination_ip: '2001:0db8:0:0:0:0:0:1', destination_port: 443, transport_layer_protocol: 'TCP' },
      { destination_ip: '2001:db8::1', destination_port: 80, transport_layer_protocol: 'TCP' }
    ]
  })
  assert.equal(groups[0].items.length, 1)
  assert.equal(groups[0].items[0].sources.length, 2)
  assert.equal(groups[1].items.length, 1)
  assert.equal(groups[1].items[0].evidence.length, 3)
})

test('merges dropped files by valid SHA and preserves paths and process evidence', () => {
  const sha = 'a'.repeat(64)
  const [group] = buildFileRelations({ files_dropped: [
    { sha256: sha.toUpperCase(), path: 'one.exe', process_id: 0 },
    { sha256: sha, path: 'two.exe', process_name: 'parent.exe' },
    { path: 'same-path' }, { path: 'same-path' },
    { sha256: 'invalid' }, null
  ] })
  assert.equal(group.items.length, 4)
  assert.equal(group.items[0].sha256, sha)
  assert.equal(group.items[0].evidence.length, 2)
  assert.equal(group.items[0].evidence[1].recordNumber, 2)
  assert.ok(group.items[0].evidence[0].fields.some(field => field.value === 0))
  assert.equal(group.items[3].sha256, '')
  assert.equal(group.items[3].evidence[0].fields[0].value, 'invalid')
})

test('keeps URL path case and individual HTTP records', () => {
  const groups = buildSampleRelations([], { http_conversations: [
    { url: 'https://example.com/A', request_method: 'GET', response_status_code: 200 },
    { url: 'https://example.com/A', request_method: 'POST' },
    { url: 'https://example.com/a' }
  ] })
  assert.equal(groups[2].items.length, 2)
  assert.equal(groups[2].items[0].evidence.length, 2)
  assert.match(groups[2].items[0].evidence[0].text, /HTTP 200/)
})

test('accepts missing reports and malformed optional fields', () => {
  assert.ok(buildSampleRelations(null, null).every(group => !group.items.length))
  const groups = buildSampleRelations([null, { type: 'ip', value: 123 }], {
    dns_lookups: [null, { hostname: 'example.com', resolved_ips: {} }],
    ip_traffic: [null], http_conversations: [null, { url: {} }]
  })
  assert.equal(groups[0].items.length, 1)
  assert.equal(groups[1].items.length, 0)
  assert.equal(groups[2].items.length, 0)
})

test('resource identity retains separate record provenance and available zero values', () => {
  const sha = 'b'.repeat(64)
  const [, group] = buildFileRelations(null, { pe_info: { resource_details: [
    { sha256: sha, type: 'RT_ICON', filetype: 'PNG', lang: 'NEUTRAL', entropy: 0, chi2: 0 },
    { sha256: sha.toUpperCase(), type: 'RT_GROUP_ICON' },
    { type: 'RT_VERSION' }, null
  ] } })
  assert.equal(group.items.length, 2)
  assert.equal(group.items[0].name, 'RT_ICON · PNG')
  assert.equal(group.items[0].evidence.length, 2)
  assert.equal(group.items[0].evidence[0].source, '文件报告 pe_info.resource_details')
  assert.ok(group.items[0].evidence[0].fields.some(field => field.label === '熵' && field.value === 0))
  assert.ok(!group.items[1].evidence[0].fields.some(field => field.label === '文件类型'))
  assert.ok(buildFileRelations(null, null).every(item => item.items.length === 0))
})
