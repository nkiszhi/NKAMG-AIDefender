const asList = value => Array.isArray(value) ? value : []
const asText = value => typeof value === 'string' ? value.trim() : ''

function objectKey(type, value) {
  if (type === 'domain') return value.toLowerCase().replace(/\.$/, '')
  if (type === 'ip') {
    try {
      return new URL(`http://[${value}]/`).hostname.toLowerCase()
    } catch {
      return value.toLowerCase()
    }
  }
  return value
}

export function buildSampleRelations(iocs, behavior) {
  const groups = [
    { type: 'domain', label: '域名', objects: new Map() },
    { type: 'ip', label: 'IP', objects: new Map() },
    { type: 'url', label: 'URL', objects: new Map() }
  ]
  const byType = new Map(groups.map(group => [group.type, group]))

  function add(type, rawValue, source, evidence) {
    const value = asText(rawValue)
    const group = byType.get(type)
    if (!value || !group) return
    const key = objectKey(type, value)
    if (!group.objects.has(key)) {
      group.objects.set(key, { key, value, sources: [], evidence: [] })
    }
    const object = group.objects.get(key)
    if (!object.sources.includes(source)) object.sources.push(source)
    if (evidence) object.evidence.push({ source, ...evidence })
  }

  for (const ioc of asList(iocs)) {
    if (ioc && typeof ioc === 'object') add(ioc.type, ioc.value, '结构化 IOC')
  }
  for (const record of asList(behavior?.dns_lookups)) {
    const hostname = asText(record?.hostname)
    const addresses = asList(record?.resolved_ips).map(asText).filter(Boolean)
    add('domain', hostname, 'DNS 解析记录', { text: addresses.join('、') || '报告未提供解析 IP' })
    for (const address of addresses) {
      add('ip', address, 'DNS 解析记录', { text: hostname || '报告未提供域名' })
    }
  }
  for (const record of asList(behavior?.ip_traffic)) {
    const port = record?.destination_port
    const protocol = asText(record?.transport_layer_protocol)
    const fields = []
    if (typeof port === 'number' || typeof port === 'string') fields.push(`目标端口 ${port}`)
    if (protocol) fields.push(protocol)
    add('ip', record?.destination_ip, 'IP 通信记录', { text: fields.join(' · ') || '报告未提供端口与协议' })
  }
  for (const record of asList(behavior?.http_conversations)) {
    const fields = []
    const method = asText(record?.request_method)
    if (method) fields.push(method)
    if (typeof record?.response_status_code === 'number' || typeof record?.response_status_code === 'string') {
      fields.push(`HTTP ${record.response_status_code}`)
    }
    add('url', record?.url, 'HTTP 通信记录', { text: fields.join(' · ') || '报告未提供方法与响应状态' })
  }
  return groups.map(({ type, label, objects }) => ({ type, label, items: [...objects.values()] }))
}

export function buildFileRelations(behavior, fileAttributes) {
  const groups = [
    { type: 'dropped', label: '释放文件', source: '行为报告 files_dropped', records: asList(behavior?.files_dropped) },
    { type: 'resources', label: 'PE 资源子文件', source: '文件报告 pe_info.resource_details', records: asList(fileAttributes?.pe_info?.resource_details) }
  ]
  return groups.map(group => {
    const objects = new Map()
    group.records.forEach((record, index) => {
      if (!record || typeof record !== 'object' || Array.isArray(record)) return
      const reportedHash = asText(record.sha256)
      const sha256 = /^[a-f\d]{64}$/i.test(reportedHash) ? reportedHash.toLowerCase() : ''
      const path = asText(record.path)
      const fileType = group.type === 'resources' ? asText(record.filetype) : asText(record.type)
      const resourceType = group.type === 'resources' ? asText(record.type) : ''
      if (!reportedHash && !path && !fileType && !resourceType) return
      // A path alone cannot establish that two records represent the same file.
      const key = sha256 || `record-${index}`
      if (!objects.has(key)) {
        const name = group.type === 'resources'
          ? [resourceType, fileType].filter(Boolean).join(' · ') || reportedHash
          : path || fileType || reportedHash
        objects.set(key, { key, sha256, name, evidence: [] })
      }
      const fields = [
        { label: '报告 SHA256（格式异常）', value: reportedHash && !sha256 ? reportedHash : '' },
        { label: '路径', value: path },
        { label: '文件类型', value: fileType },
        { label: '资源类型', value: resourceType },
        { label: '语言', value: asText(record.lang) },
        { label: '关联进程', value: asText(record.process_name) },
        { label: '进程 ID', value: record.process_id },
        { label: '熵', value: record.entropy },
        { label: 'Chi²', value: record.chi2 }
      ].filter(field => (typeof field.value === 'string' && field.value !== '') || typeof field.value === 'number')
      objects.get(key).evidence.push({ source: group.source, recordNumber: index + 1, fields })
    })
    return { type: group.type, label: group.label, items: [...objects.values()] }
  })
}
