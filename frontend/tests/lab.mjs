import test from 'node:test'
import assert from 'node:assert/strict'
import { countVerdicts, filterCommands, isoPoint, replaySteps, splitDiff, timelineFrames } from '../src/utils/lab.js'

test('countVerdicts keeps unproven separate from pass', () => {
  assert.deepEqual(countVerdicts({ a: 'pass', b: 'fail', c: 'manual_review', d: 'error' }), { pass: 1, fail: 1, fog: 2 })
})

test('timelineFrames labels resolved and newly failing checks in recording order', () => {
  const frames = timelineFrames([{ device_id: 'r1', assessments: [
    { assessment_id: 'b', order: 5, verdicts: { 'V-006': 'pass', 'V-071': 'fail', 'V-003': 'manual_review' } },
    { assessment_id: 'a', order: 1, verdicts: { 'V-006': 'fail', 'V-071': 'pass', 'V-003': 'fail' } },
  ] }])
  assert.equal(frames[0].assessment_id, 'a')
  assert.equal(frames[0].first, true)
  assert.deepEqual(frames[1].changes, [
    { code: 'V-003', kind: 'no longer proven failing' },
    { code: 'V-006', kind: 'resolved' },
    { code: 'V-071', kind: 'newly failing' },
  ])
})

test('replaySteps walks core outward and ignores empty layers', () => {
  const layers = {
    core: { device_id: 'r1', vcode: 'V-071' },
    rings: [[{ label: 'Gi0/0', sub: 'ACL permit' }], [{ subnet: '10.0.0.0/24' }], [{ label: 'r2', via: 'shares subnet' }]],
    links: [{ fl: -1, fi: -1, tl: 0, ti: 0 }, { fl: 1, fi: 0, tl: 2, ti: 0 }, { fl: 0, fi: 0, tl: 1, ti: 0 }],
  }
  assert.deepEqual(replaySteps(layers).map(step => step.key), ['core', '0-0', '1-0', '2-0'])
  assert.deepEqual(replaySteps({ rings: [[]] }), [])
})

test('splitDiff pairs removals with additions and numbers both sides', () => {
  const rows = splitDiff('--- a\n+++ b\n@@ -1,3 +1,3 @@\n keep\n-old\n+new\n+extra\n')
  assert.deepEqual(rows.map(row => row.kind), ['hunk', 'same', 'change', 'add'])
  assert.equal(rows[2].left.n, 2)
  assert.equal(rows[3].right.n, 3)
})

test('filterCommands requires every word and prefers label prefixes', () => {
  const commands = [{ label: 'Open lab results', group: 'Page' }, { label: 'Results', group: 'Page' }]
  assert.equal(filterCommands(commands, 'results')[0].label, 'Results')
  assert.equal(filterCommands(commands, 'results nothing').length, 0)
})

test('isoPoint lifts height upward', () => {
  assert.ok(isoPoint(1, 1, 10).y < isoPoint(1, 1, 0).y)
})
