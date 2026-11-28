import { useState } from 'react'
import { useSearchParams, Link } from 'react-router-dom'
import SceneHeader from '../components/SceneHeader'
import { validSession } from '../utils/activeSession'

const color = r => r < 0 ? '#616d66' : r >= 80 ? '#a8c9b4' : r >= 50 ? '#d9c596' : '#e4a59c'

export default function TopologyView({ api, toast }) {
  const [params] = useSearchParams()
  const [input, setInput] = useState(params.get('session') || '')
  const [topo, setTopo] = useState(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [zoom, setZoom] = useState(1)
  const [onlyFailing, setOnlyFailing] = useState(false)

  async function load(e) {
    e?.preventDefault()
    if (!validSession(input.trim())) { setError('Invalid session name'); return }
    setLoading(true); setError('')
    try {
      const r = await fetch(`${api}/session/${encodeURIComponent(input.trim())}/topology`)
      const d = await r.json()
      if (!r.ok) throw new Error(d.error || `Topology unavailable (${r.status})`)
      setTopo(d); toast('Topology loaded', 'success')
    } catch (err) { setError(err.message) } finally { setLoading(false) }
  }

  const _nodes = topo?.nodes || []; const _edges = topo?.edges || []; const blast = topo?.blast_paths || topo?.blast_lite || {}
  const nodes = onlyFailing ? _nodes.filter(n => (n.failed_controls || []).length > 0) : _nodes
  const ids = new Set(nodes.map(n => n.device_id))
  const edges = _edges.filter(e => ids.has(e.a) && (ids.has(e.b) || e.unresolved))
  const W = 720, H = Math.max(220, nodes.length * 110);
  const pos = nodes.map((_, i) => ({ x: 120 + (i % 3) * 240, y: 70 + Math.floor(i / 3) * 110 }))

  return <div>
    <SceneHeader title="Topology & blast-radius" description="Exact subnets from interface IP+mask with posture. Blast paths show interface → ACL/permit → control. Not live reachability." />
    <form onSubmit={load} className="assessment-toolbar">
      <label>Saved session<input value={input} maxLength={64} onChange={e => setInput(e.target.value)} /></label>
      <button className="btn-primary" disabled={loading || !input.trim()}>{loading ? 'Loading…' : 'Load topology'}</button>
    </form>
    {error && <p role="alert">{error}</p>}
    {!topo && !error && <div className="empty-state card"><h2>No topology loaded</h2><p>Upload configs, then load a session to infer subnet links.</p><Link className="btn-secondary" to="/upload">Upload & collect</Link></div>}
    {topo && <>
      <p className="field-help">{topo.basis} {topo.assessment_scope}</p>
      <section className="card"><h2>Network graph ({nodes.length} devices, {edges.length} links)</h2>
        <div className="assessment-toolbar"><button type="button" className="btn-secondary" onClick={() => setZoom(z => Math.min(2, +(z + 0.2).toFixed(1)))}>Zoom +</button><button type="button" className="btn-secondary" onClick={() => setZoom(z => Math.max(0.5, +(z - 0.2).toFixed(1)))}>Zoom −</button><label><input type="checkbox" checked={onlyFailing} onChange={e => setOnlyFailing(e.target.checked)} /> failing only</label><span>zoom {zoom}x · drag to scroll</span></div>
        <div style={{overflow:'auto', border:'1px solid #2c302f', borderRadius: 12, cursor:'grab'}} onMouseDown={e => { const el = e.currentTarget; el.dataset.drag = '1'; el.dataset.x = e.clientX; el.dataset.y = e.clientY; el.dataset.sl = el.scrollLeft; el.dataset.st = el.scrollTop }} onMouseMove={e => { const el = e.currentTarget; if (el.dataset.drag !== '1') return; el.scrollLeft = (+el.dataset.sl) - (e.clientX - (+el.dataset.x)); el.scrollTop = (+el.dataset.st) - (e.clientY - (+el.dataset.y)) }} onMouseUp={e => { e.currentTarget.dataset.drag = '0' }} onMouseLeave={e => { e.currentTarget.dataset.drag = '0' }}><svg width={W * zoom} height={H * zoom} viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Device subnet graph" style={{maxWidth: 760 * zoom}}>
          {edges.map((ed, i) => {
            const a = nodes.findIndex(n => n.device_id === ed.a); const b = nodes.findIndex(n => n.device_id === ed.b);
            if (a < 0 || b < 0) return null
            return <g key={i}><line x1={pos[a].x} y1={pos[a].y} x2={pos[b].x} y2={pos[b].y} stroke="#4c5250" strokeWidth={2} /><text x={(pos[a].x + pos[b].x) / 2} y={(pos[a].y + pos[b].y) / 2 - 6} fill="#b2b8b4" fontSize={11}>{ed.subnet}</text></g>
          })}
          {nodes.map((n, i) => <g key={n.device_id}><circle cx={pos[i].x} cy={pos[i].y} r={26} fill={color(n.pass_rate)} stroke="#e6ece7" strokeWidth={2} /><text x={pos[i].x} y={pos[i].y + 4} textAnchor="middle" fontSize={11} fill="#111412">{(n.pass_rate < 0 ? '—' : n.pass_rate + '%')}</text><text x={pos[i].x} y={pos[i].y + 44} textAnchor="middle" fill="#f0f2ef" fontSize={12}>{n.device_id}{n.hostname ? ` (${n.hostname})` : ''}</text><text x={pos[i].x} y={pos[i].y + 58} textAnchor="middle" fill="#b2b8b4" fontSize={11}>{n.vendor} · {(n.failed_controls || []).join(', ') || 'no fails'}</text></g>)}
        </svg></div>
      </section>
      <section className="card"><h2>Blast paths (interface → rule → control)</h2>{nodes.map(n => <details key={n.device_id} className="evidence-disclosure"><summary>{n.device_id} — {(n.failed_controls || []).join(', ') || 'no recorded fails'}</summary>{['V-003','V-006','V-013','V-057','V-071'].map(vc => <div key={vc}><strong>{vc}</strong>{((blast[n.device_id]?.[vc]) || []).length === 0 ? <span> — no path</span> : (blast[n.device_id][vc]).map((p, j) => <p key={j}><code>{p.interface || p.acl || '?'}</code> · {p.via} · {p.effect}{p.rule ? ` · ${p.rule}` : ''}</p>)}</div>)}</details>)}</section>
    </>}
  </div>
}
