export function visibleDomainSources(rows = []) {
  return rows.filter(row => !/^\(?static\)?$/i.test(row.name.trim()))
    .slice().sort((a, b) => b.count - a.count)
}

export function sortedStats(rows = []) {
  return rows.slice().sort((a, b) => b.count - a.count)
}

// Never infer the missing tail from the entire sample library.
export function withOtherStats(rows = [], total) {
  const ranked = sortedStats(rows)
  const shown = ranked.reduce((sum, row) => sum + Number(row.count || 0), 0)
  const remainder = Number(total) - shown
  if (Number.isFinite(remainder) && remainder > 0) ranked.push({ name: '其他', count: remainder })
  return ranked
}
