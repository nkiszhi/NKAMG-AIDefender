import test from 'node:test'
import assert from 'node:assert/strict'
import { animatedScore, scorePercent, scoreColor, SCORE_ANIMATION_MS } from '../src/scoreAnimation.js'

test('scores preserve normalization, missing values and limits', () => {
  assert.equal(scorePercent(.6684), 66.84)
  assert.equal(scorePercent(43.17), 43.17)
  for (const value of [null, undefined, '', 'oops']) assert.equal(scorePercent(value), null)
  assert.equal(scorePercent(0), 0)
  assert.equal(scorePercent(1), 100)
  assert.equal(scorePercent(110), 100)
})
test('score rises monotonically over 2.2 seconds and lands exactly on the result', () => {
  let previous = 0
  for (let ms = 0; ms <= SCORE_ANIMATION_MS; ms += 20) {
    const value = animatedScore(0, 66.84, ms)
    assert.ok(value >= previous && value <= 66.84)
    previous = value
  }
  assert.ok(animatedScore(0, 66.84, 850) < 33.42)
  assert.equal(animatedScore(0, 66.84, SCORE_ANIMATION_MS), 66.84)
  assert.equal(animatedScore(0, 0, SCORE_ANIMATION_MS), 0)
  assert.equal(animatedScore(20, 10, SCORE_ANIMATION_MS), 10)
})
test('color follows the displayed score and turns red at 50', () => {
  assert.equal(scoreColor(0), 'hsl(145 62% 46%)')
  assert.equal(scoreColor(45), 'hsl(51 62% 46%)')
  assert.equal(scoreColor(50), '#ef5660')
  assert.equal(scoreColor(100), '#ef5660')
})
