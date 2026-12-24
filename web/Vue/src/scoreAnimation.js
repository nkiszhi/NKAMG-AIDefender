export const SCORE_ANIMATION_MS = 2200

export function scorePercent(score) {
  if (score == null || score === '' || !Number.isFinite(Number(score))) return null
  const value = Number(score)
  return Math.max(0, Math.min(100, value <= 1 ? value * 100 : value))
}

export function scoreColor(percent) {
  if (percent >= 50) return '#ef5660'
  const hue = Math.round(145 - (percent / 50) * 105)
  return `hsl(${hue} 62% 46%)`
}

export function animatedScore(from, target, elapsed, duration = SCORE_ANIMATION_MS) {
  const t = Math.max(0, Math.min(1, elapsed / duration))
  const eased = t * t * (3 - 2 * t)
  return t === 1 ? target : from + (target - from) * eased
}
