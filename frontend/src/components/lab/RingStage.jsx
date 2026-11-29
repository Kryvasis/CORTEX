const RADIUS = [0, 95, 180, 265]
const SIZE = 640
const CENTER = SIZE / 2
const short = (value, n = 18) => String(value || '').length > n ? `${String(value).slice(0, n - 1)}…` : String(value || '')

/** Concentric blast rings. `collapsed` pulls every ring into the core; `visible`
 *  and `active` (key sets/keys) drive the replay. */
export default function RingStage({ layers, collapsed = false, visible = null, active = '', label }) {
  if (!layers || layers.error || !layers.rings?.[0]?.length) {
    return <p className="lab-state">No recorded exposure path for this control. That is missing evidence, not proof of safety.</p>
  }
  const positions = { core: { x: CENTER, y: CENTER } }
  layers.rings.forEach((ring, level) => ring.forEach((node, i) => {
    const angle = -Math.PI / 2 + ((i + level * 0.33) * 2 * Math.PI) / ring.length
    positions[`${level}-${i}`] = { x: CENTER + RADIUS[level + 1] * Math.cos(angle), y: CENTER + RADIUS[level + 1] * Math.sin(angle) }
  }))
  const shown = key => !visible || visible.has(key)
  const keyOf = (level, i) => level === -1 ? 'core' : `${level}-${i}`
  const move = key => {
    const p = collapsed ? positions.core : positions[key]
    return { transform: `translate(${p.x}px, ${p.y}px) scale(${collapsed && key !== 'core' ? 0 : 1})` }
  }
  return <svg className={`ring-stage${collapsed ? ' is-collapsed' : ''}`} viewBox={`0 0 ${SIZE} ${SIZE}`} role="img" aria-label={label}>
    {[1, 2, 3].map(r => <circle key={r} className="ring-orbit" cx={CENTER} cy={CENTER} r={RADIUS[r]} />)}
    {layers.links.map((link, i) => {
      const from = keyOf(link.fl, link.fi)
      const to = keyOf(link.tl, link.ti)
      if (!positions[from] || !positions[to] || !shown(from) || !shown(to)) return null
      return <line key={i} className={`ring-link${active === to ? ' is-active' : ''}`} x1={positions[from].x} y1={positions[from].y} x2={positions[to].x} y2={positions[to].y} strokeDasharray={link.dashed ? '5 5' : undefined} />
    })}
    {layers.rings.map((ring, level) => ring.map((node, i) => {
      const key = `${level}-${i}`
      if (!shown(key)) return null
      const text = node.subnet && level === 1 ? node.subnet : node.device_id || node.label
      return <g key={key} className={`ring-node level-${level}${node.sensitive || node.internet ? ' is-hot' : ''}${active === key ? ' is-active' : ''}`} style={move(key)}>
        <title>{`${node.label || node.subnet}${node.via ? `: ${node.via}` : ''}`}</title>
        <circle r={level === 2 ? 19 : 15} />
        <text y={level === 2 ? 34 : 30} textAnchor="middle">{short(text)}</text>
      </g>
    }))}
    <g className={`ring-core${active === 'core' ? ' is-active' : ''}`} style={move('core')}>
      <circle r={34} />
      <text y={-3} textAnchor="middle">{short(layers.core.device_id, 11)}</text>
      <text y={13} textAnchor="middle">{layers.core.vcode}</text>
    </g>
  </svg>
}
