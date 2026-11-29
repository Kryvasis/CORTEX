/** Pure helpers for the Lab views, palette and diff viewer. No DOM, no React. */

export const SEMANTIC_CODES = ['V-003', 'V-006', 'V-013', 'V-057', 'V-058', 'V-071', 'V-104', 'V-107', 'V-108']

export const verdictTone = verdict => verdict === 'pass' ? 'pass' : verdict === 'fail' ? 'fail' : 'fog'

export function countVerdicts(verdicts) {
  const counts = { pass: 0, fail: 0, fog: 0 }
  for (const verdict of Object.values(verdicts || {})) counts[verdictTone(verdict)] += 1
  return counts
}

export const latestAssessment = device => device?.assessments?.[device.assessments.length - 1] || null

/** One frame per recorded assessment, in recording order, across all devices. */
export function timelineFrames(devices) {
  const events = []
  for (const device of devices || []) {
    for (const assessment of device.assessments || []) events.push({ device, assessment })
  }
  events.sort((a, b) => a.assessment.order - b.assessment.order)
  const state = {}
  return events.map(({ device, assessment }) => {
    const previous = state[device.device_id]
    const changes = []
    if (previous) {
      const codes = new Set([...Object.keys(previous.verdicts), ...Object.keys(assessment.verdicts)])
      for (const code of [...codes].sort()) {
        const before = previous.verdicts[code]
        const after = assessment.verdicts[code]
        if (before === after) continue
        if (before === 'fail' && after === 'pass') changes.push({ code, kind: 'resolved' })
        else if (after === 'fail') changes.push({ code, kind: 'newly failing' })
        else if (before === 'fail') changes.push({ code, kind: 'no longer proven failing' })
        else changes.push({ code, kind: 'changed' })
      }
    }
    state[device.device_id] = assessment
    return {
      device_id: device.device_id,
      assessment_id: assessment.assessment_id,
      timestamp: assessment.timestamp,
      first: !previous,
      changes,
      state: { ...state },
    }
  })
}

/** Breadth-first reveal order over blast layers produced by computeBlastLayers. */
export function replaySteps(layers) {
  if (!layers || layers.error || !layers.rings?.[0]?.length) return []
  const { core, rings, links } = layers
  const steps = [{ key: 'core', from: null, caption: `Start: ${core.device_id} records ${core.vcode}.` }]
  const seen = new Set(['core'])
  const queue = ['core']
  const keyOf = (level, index) => level === -1 ? 'core' : `${level}-${index}`
  while (queue.length) {
    const from = queue.shift()
    for (const link of links) {
      if (keyOf(link.fl, link.fi) !== from) continue
      const key = keyOf(link.tl, link.ti)
      if (seen.has(key)) continue
      const node = rings[link.tl]?.[link.ti]
      if (!node) continue
      seen.add(key)
      queue.push(key)
      let caption
      if (link.tl === 0) caption = `Exposed through ${node.label}: ${node.sub}${node.protocol ? ` (${node.protocol})` : ''}.`
      else if (link.tl === 1) caption = node.internet ? 'Reaches 0.0.0.0/0, open to the internet.' : `That path sits on subnet ${node.subnet}.`
      else caption = `Peer ${node.label}: ${node.via}. Derived from configuration, not tested reachability.`
      steps.push({ key, from, caption })
    }
  }
  return steps
}

/** Parse a unified diff into side-by-side rows: {left, right, kind}. */
export function splitDiff(diff) {
  const rows = []
  let removed = []
  let added = []
  const flush = () => {
    for (let i = 0; i < Math.max(removed.length, added.length); i += 1) {
      const left = removed[i] ?? null
      const right = added[i] ?? null
      rows.push({ left, right, kind: left && right ? 'change' : left ? 'remove' : 'add' })
    }
    removed = []
    added = []
  }
  let leftNo = 0
  let rightNo = 0
  let inHunk = false
  for (const line of String(diff || '').split('\n')) {
    const hunk = line.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/)
    if (hunk) {
      flush()
      leftNo = Number(hunk[1])
      rightNo = Number(hunk[2])
      rows.push({ kind: 'hunk', text: line })
      inHunk = true
    } else if (!inHunk) {
      continue
    } else if (line.startsWith('-')) {
      removed.push({ n: leftNo, text: line.slice(1) })
      leftNo += 1
    } else if (line.startsWith('+')) {
      added.push({ n: rightNo, text: line.slice(1) })
      rightNo += 1
    } else if (line.startsWith(' ')) {
      flush()
      rows.push({ kind: 'same', left: { n: leftNo, text: line.slice(1) }, right: { n: rightNo, text: line.slice(1) } })
      leftNo += 1
      rightNo += 1
    }
  }
  flush()
  return rows
}

/** Isometric projection of a grid cell (x right-down, y left-down, z up). */
export function isoPoint(x, y, z = 0) {
  return { x: (x - y) * 0.866, y: (x + y) * 0.5 - z }
}

/** Rank palette commands: every typed word must appear; label prefix wins. */
export function filterCommands(commands, query, limit = 12) {
  const words = String(query || '').toLowerCase().split(/\s+/).filter(Boolean)
  return commands
    .map((command, order) => {
      const text = `${command.label} ${command.group}`.toLowerCase()
      if (!words.every(word => text.includes(word))) return null
      const prefix = words.length && command.label.toLowerCase().startsWith(words[0]) ? 0 : 1
      return { command, rank: prefix, order }
    })
    .filter(Boolean)
    .sort((a, b) => a.rank - b.rank || a.order - b.order)
    .slice(0, limit)
    .map(item => item.command)
}
