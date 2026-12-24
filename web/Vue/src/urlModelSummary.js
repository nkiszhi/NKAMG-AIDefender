export function summarizeUrlModels(rows = []) {
  const models = Array.isArray(rows) ? rows : []
  const total = models.length
  const groups = [
    { key: 'safe', label: '未检出 DGA', verdict: 0, tone: 'safe' },
    { key: 'suspicious', label: '疑似 DGA', verdict: 2, tone: 'warning' },
    { key: 'malicious', label: '检出 DGA', verdict: 1, tone: 'danger' }
  ].map(group => {
    const count = models.filter(row => row?.verdict === group.verdict).length
    return { ...group, count, percent: total ? Math.round(count / total * 100) : 0 }
  })
  const scores = models.filter(row => row?.score != null && row.score !== '')
    .map(row => Number(row.score)).filter(Number.isFinite)
    .map(score => Math.max(0, Math.min(100, score <= 1 ? score * 100 : score)))
  const averageScore = scores.length
    ? Math.round(scores.reduce((sum, score) => sum + score, 0) / scores.length * 10) / 10
    : null
  return { total, groups, averageScore }
}
