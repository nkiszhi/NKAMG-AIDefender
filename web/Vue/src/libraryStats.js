export function visibleDomainSources(rows = []) {
  return rows.filter(row => !/^\(?static\)?$/i.test(row.name.trim()))
    .slice().sort((a, b) => b.count - a.count)
}

export function sortedStats(rows = []) {
  return rows.slice().sort((a, b) => b.count - a.count)
}
