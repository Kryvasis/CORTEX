import { useState } from 'react'
import { countVerdicts, isoPoint, latestAssessment } from '../../utils/lab'

const TILE = 170
const HALF = 34
const FLOOR = 3

const polygon = points => points.map(p => `${p.x},${p.y}`).join(' ')

function Block({ x, y, base, height, tone }) {
  const corner = (dx, dy, z) => isoPoint(x + dx, y + dy, z)
  const top = base + height
  return <g className={`city-block is-${tone}`}>
    <polygon className="face-left" points={polygon([corner(-HALF, HALF, base), corner(HALF, HALF, base), corner(HALF, HALF, top), corner(-HALF, HALF, top)])} />
    <polygon className="face-right" points={polygon([corner(HALF, HALF, base), corner(HALF, -HALF, base), corner(HALF, -HALF, top), corner(HALF, HALF, top)])} />
    <polygon className="face-top" points={polygon([corner(-HALF, -HALF, top), corner(HALF, -HALF, top), corner(HALF, HALF, top), corner(-HALF, HALF, top)])} />
  </g>
}

export default function CityPanel({ timeline, topology, onInspect }) {
  const [hover, setHover] = useState('')
  const columns = Math.max(1, Math.ceil(Math.sqrt(timeline.devices.length)))
  const buildings = timeline.devices.map((device, i) => ({
    id: device.device_id, vendor: device.vendor,
    x: (i % columns) * TILE, y: Math.floor(i / columns) * TILE,
    counts: countVerdicts(latestAssessment(device)?.verdicts),
  }))
  if (!buildings.length) return <p className="lab-state">No devices recorded yet.</p>
  const byId = Object.fromEntries(buildings.map(b => [b.id, b]))
  const roads = (topology?.edges || []).filter(edge => byId[edge.a] && byId[edge.b] && edge.a !== edge.b)
  const tallest = Math.max(...buildings.map(b => (b.counts.pass + b.counts.fail + b.counts.fog) * FLOOR))
  const extent = buildings.flatMap(b => [[-60, -60], [60, -60], [60, 60], [-60, 60]].map(([dx, dy]) => isoPoint(b.x + dx, b.y + dy)))
  const minX = Math.min(...extent.map(p => p.x)) - 20
  const maxX = Math.max(...extent.map(p => p.x)) + 20
  const minY = Math.min(...extent.map(p => p.y)) - tallest - 30
  const maxY = Math.max(...extent.map(p => p.y)) + 40
  const info = byId[hover]
  return <div className="city">
    <svg viewBox={`${minX} ${minY} ${maxX - minX} ${maxY - minY}`} role="group" aria-label="Isometric city of assessed devices">
      {roads.map((edge, i) => {
        const a = isoPoint(byId[edge.a].x, byId[edge.a].y)
        const b = isoPoint(byId[edge.b].x, byId[edge.b].y)
        return <line key={i} className="city-road" x1={a.x} y1={a.y} x2={b.x} y2={b.y}><title>{`${edge.a} ↔ ${edge.b}: ${edge.subnet || edge.via}`}</title></line>
      })}
      {[...buildings].sort((a, b) => (a.x + a.y) - (b.x + b.y)).map((b, order) => {
        let base = 0
        const label = isoPoint(b.x + HALF, b.y + HALF)
        return <g key={b.id} className={`city-building${hover && hover !== b.id ? ' is-dim' : ''}`} style={{ animationDelay: `${order * 90}ms` }} tabIndex={0} role="button"
          aria-label={`${b.id}: ${b.counts.fail} fail, ${b.counts.pass} pass, ${b.counts.fog} unproven. Open X-ray.`}
          onClick={() => onInspect(b.id)} onKeyDown={event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); onInspect(b.id) } }}
          onMouseEnter={() => setHover(b.id)} onMouseLeave={() => setHover('')} onFocus={() => setHover(b.id)} onBlur={() => setHover('')}>
          {['pass', 'fog', 'fail'].map(tone => {
            const height = b.counts[tone] * FLOOR
            if (!height) return null
            const block = <Block key={tone} x={b.x} y={b.y} base={base} height={height} tone={tone} />
            base += height
            return block
          })}
          <text x={label.x} y={label.y + 16} textAnchor="middle">{b.id.length > 18 ? `${b.id.slice(0, 17)}…` : b.id}</text>
        </g>
      })}
    </svg>
    <p role="status" className="field-help">{info ? `${info.id} (${info.vendor}): ${info.counts.fail} fail on top, ${info.counts.fog} unproven (dark), ${info.counts.pass} pass at the base.` : 'Height is checks recorded. Lit floors passed, dark floors are unproven, red floors failed. Roads are config-inferred links. Select a building to X-ray it.'}</p>
  </div>
}
