import { createReadStream } from 'node:fs'
import { readFile, stat } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { basename, join } from 'node:path'
import { createInterface } from 'node:readline'

const kinds = { vt_file: 'file', vt_behaviour_summary: 'behavior', vt_behaviour_mitre_trees: 'mitre' }
const suffixes = { file: '.json', behavior: '_behaviour_summary.json', mitre: '_behaviour_mitre_trees.json' }

export function createTraceReportRepository({ manifestPath, reportsRoot, searchUrl, readArchive, fetchImpl = fetch }) {
  let catalogPromise
  let catalogVersion

  async function catalog() {
    const info = await stat(manifestPath)
    const version = `${info.size}:${info.mtimeMs}`
    if (!catalogPromise || catalogVersion !== version) {
      catalogVersion = version
      catalogPromise = (async () => {
        const entries = new Map()
        const lines = createInterface({ input: createReadStream(manifestPath), crlfDelay: Infinity })
        for await (const line of lines) {
          if (!line.trim()) continue
          const group = JSON.parse(line)
          if (!/^[a-f\d]{64}$/.test(group.sha256) || entries.has(group.sha256)) throw new Error('Invalid report manifest identity')
          const archive = basename(group.archive.replaceAll('\\', '/'))
          const reports = Object.entries(group.reports).map(([kind, item]) => {
            const reportType = kinds[kind]
            const filename = `${group.sha256}${suffixes[reportType]}`
            if (!reportType || ![filename, `reports/${filename}`].includes(item.path)
                || !/^reports_[a-f\d]{2}_[a-f\d]{2}\.tar\.gz$/.test(archive)
                || !/^[a-f\d]{64}$/.test(item.sha256)
                || !Number.isSafeInteger(item.size) || item.size <= 0 || item.size > 8 * 1024 * 1024) {
              throw new Error('Invalid report manifest entry')
            }
            return { report_type: reportType, file_size: item.size, source_mtime: null, present: true,
              relative_path: `${archive}::reports/${filename}`, report_file_sha256: item.sha256 }
          })
          entries.set(group.sha256, reports)
        }
        return entries
      })()
      catalogPromise.catch(() => { catalogPromise = undefined })
    }
    return catalogPromise
  }

  async function detail(sha) {
    if (!/^[a-f\d]{64}$/.test(sha)) throw new Error('Invalid sample identity')
    const response = await fetchImpl(searchUrl, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ size: 1, query: { term: { sha256: sha } } }), signal: AbortSignal.timeout(15000)
    })
    if (!response.ok) throw new Error(`Search HTTP ${response.status}`)
    const result = await response.json()
    const sample = result.hits?.hits?.[0]?._source
    if (!sample) return null
    if (sample.sha256 !== sha) throw new Error('Search identity mismatch')
    return { sample, reports: (await catalog()).get(sha) || [] }
  }

  async function read(sha, report) {
    const filename = `${sha}${suffixes[report.report_type]}`
    let payload
    try {
      const path = join(reportsRoot, filename)
      const info = await stat(path)
      if (info.size !== report.file_size) throw new Error('Report size mismatch')
      const raw = await readFile(path)
      if (raw.length !== report.file_size || createHash('sha256').update(raw).digest('hex') !== report.report_file_sha256) {
        throw new Error('Report checksum mismatch')
      }
      payload = JSON.parse(raw.toString('utf8'))
    } catch (error) {
      if (error.code !== 'ENOENT') throw error
      payload = await readArchive(sha, report)
    }
    if (!payload) return null
    const internalSha = payload.data?.attributes?.sha256
    if ((report.report_type === 'file' && internalSha !== sha) || (internalSha && internalSha !== sha)) {
      throw new Error('Report sample identity mismatch')
    }
    return report.report_type === 'behavior' ? payload.data || {} : payload
  }

  return { detail, read }
}
