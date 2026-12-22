import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, writeFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createHash } from 'node:crypto'
import { createTraceReportRepository } from '../traceReportRepository.js'

test('indexed sample reads verified JSON and rejects modified files', async () => {
  const root = await mkdtemp(join(tmpdir(), 'trace-report-'))
  const sha = 'a'.repeat(64)
  const raw = JSON.stringify({ data: { attributes: { sha256: sha, last_analysis_results: { vendor: { result: 'test' } } } } })
  const manifestPath = join(root, 'manifest.jsonl')
  const filename = `${sha}.json`
  try {
    await writeFile(join(root, filename), raw)
    await writeFile(manifestPath, JSON.stringify({ sha256: sha, archive: 'reports_aa_ab.tar.gz', reports: {
      vt_file: { path: filename, size: Buffer.byteLength(raw), sha256: createHash('sha256').update(raw).digest('hex') }
    } }))
    let archiveReads = 0
    const repository = createTraceReportRepository({ manifestPath, reportsRoot: root, searchUrl: 'http://search',
      fetchImpl: async () => ({ ok: true, json: async () => ({ hits: { hits: [{ _source: { sha256: sha } }] } }) }),
      readArchive: async () => { archiveReads++; return JSON.parse(raw) }
    })
    const detail = await repository.detail(sha)
    assert.equal(detail.reports.length, 1)
    assert.equal((await repository.read(sha, detail.reports[0])).data.attributes.sha256, sha)
    assert.equal(archiveReads, 0)
    await writeFile(join(root, filename), raw.replace('test', 'fake'))
    await assert.rejects(repository.read(sha, detail.reports[0]), /checksum/)
    await rm(join(root, filename))
    assert.equal((await repository.read(sha, detail.reports[0])).data.attributes.sha256, sha)
    assert.equal(archiveReads, 1)
    await assert.rejects(repository.detail('../bad'), /identity/)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})
