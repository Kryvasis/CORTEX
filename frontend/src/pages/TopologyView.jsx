import { useState, useMemo, useEffect, useRef } from 'react'
import { useSearchParams, Link } from 'react-router-dom'
import SceneHeader from '../components/SceneHeader'
import { validSession } from '../utils/activeSession'
import { computeBlastLayers } from '../utils/blastLayers'
import '../topology.css'

const color = r => r < 0 ? '#616d66' : r >= 80 ? '#a8c9b4' : r >= 50 ? '#d9c596' : '#e4a59c'

export default function TopologyView({ api, toast }) {
  const [params] = useSearchParams()
  const [input, setInput] = useState(params.get('session') || '')
  const [topo, setTopo] = useState(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [zoom, setZoom] = useState(1)
  const [onlyFailing, setOnlyFailing] = useState(false)
  const loadRef = useRef(null)

  async function load(e, name = input.trim()) {
    e?.preventDefault()
    if (!validSession(name)) { setError('Invalid session name'); return }
    setLoading(true); setError('')
    try {
      const r = await fetch(`${api}/session/${encodeURIComponent(name)}/topology`)
      const d = await r.json()
      if (!r.ok) throw new Error(d.error || `Topology unavailable (${r.status})`)
      setTopo(d); toast('Topology loaded', 'success')
    } catch (err) { setError(err.message) } finally { setLoading(false) }
  }
  useEffect(() => { loadRef.current = load });
  useEffect(() => {
    const requested = params.get('session') || '';
    if (requested && !topo) loadRef.current(null, requested);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const _nodes = topo?.nodes || []; const _edges = topo?.edges || []; const blast = topo?.blast_paths || topo?.blast_lite || {}
  const nodes = onlyFailing ? _nodes.filter(n => (n.failed_controls || []).length > 0) : _nodes
  const ids = new Set(nodes.map(n => n.device_id))
  const edges = _edges.filter(e => ids.has(e.a) && (ids.has(e.b) || e.unresolved))
  const W = 760, H = Math.max(260, nodes.length * 44 + 220);
  const pos = nodes.map((_, i) => ({ x: 170 + (i % 3) * 210, y: 80 + Math.floor(i / 3) * 132 }))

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
        <div style={{overflow:'auto', border:'1px solid #2c302f', borderRadius: 12, cursor:'grab'}} onMouseDown={e => { const el = e.currentTarget; el.dataset.drag = '1'; el.dataset.x = e.clientX; el.dataset.y = e.clientY; el.dataset.sl = el.scrollLeft; el.dataset.st = el.scrollTop }} onMouseMove={e => { const el = e.currentTarget; if (el.dataset.drag !== '1') return; el.scrollLeft = (+el.dataset.sl) - (e.clientX - (+el.dataset.x)); el.scrollTop = (+el.dataset.st) - (e.clientY - (+el.dataset.y)) }} onMouseUp={e => { e.currentTarget.dataset.drag = '0' }} onMouseLeave={e => { e.currentTarget.dataset.drag = '0' }}><svg width={W * zoom} height={H * zoom} className="topo-svg" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Device subnet graph" style={{maxWidth: 760 * zoom}}>
          {(() => { const seenSubnet = new Set(); return edges.map((ed, i) => {
            const a = nodes.findIndex(n => n.device_id === ed.a); const b = nodes.findIndex(n => n.device_id === ed.b);
            if (a < 0 || b < 0) return null
            const tag = ed.subnet ? (seenSubnet.has(ed.subnet) ? '' : (seenSubnet.add(ed.subnet), ed.subnet)) : ed.via.split(' (')[0];
            return <g key={i}><line className="topo-link" style={{ animationDelay: `${120 + i * 60}ms` }} x1={pos[a].x} y1={pos[a].y} x2={pos[b].x} y2={pos[b].y} stroke="#4c5250" strokeWidth={2} /><text className="topo-tag" x={(pos[a].x + pos[b].x) / 2} y={(pos[a].y + pos[b].y) / 2 - 6} fill="#b2b8b4" fontSize={11}>{tag}</text></g>
          })})()}
          {nodes.map((n, i) => <g key={n.device_id} className="topo-node" style={{ animationDelay: `${i * 45}ms` }}><circle cx={pos[i].x} cy={pos[i].y} r={26} fill={color(n.pass_rate)} stroke="#e6ece7" strokeWidth={2} /><text x={pos[i].x} y={pos[i].y + 4} textAnchor="middle" fontSize={11} fill="#111412">{(n.pass_rate < 0 ? '—' : n.pass_rate + '%')}</text><text x={pos[i].x} y={pos[i].y + 44} textAnchor="middle" fill="#f0f2ef" fontSize={12}>{n.device_id}{n.hostname ? ` (${n.hostname})` : ''}</text><text x={pos[i].x} y={pos[i].y + 58} textAnchor="middle" fill="#b2b8b4" fontSize={11}>{short(`${n.vendor} · ${(n.failed_controls || []).join(', ') || 'no fails'}`, 34)}</text></g>)}
        </svg></div>
      </section>
      <section className="card"><h2>Blast paths (interface → rule → control)</h2>{nodes.map(n => <details key={n.device_id} className="evidence-disclosure"><summary>{n.device_id} — {(n.failed_controls || []).join(', ') || 'no recorded fails'}</summary>{['V-003','V-006','V-013','V-057','V-071'].map(vc => <div key={vc}><strong>{vc}</strong>{((blast[n.device_id]?.[vc]) || []).length === 0 ? <span> — no path</span> : (blast[n.device_id][vc]).map((p, j) => <p key={j}><code>{p.interface || p.acl || '?'}</code> · {p.via} · {p.effect}{p.rule ? ` · ${p.rule}` : ''}</p>)}</div>)}</details>)}</section>
      <BlastOnion topo={topo} />
    </>}
  </div>
}

const RING_R = [0, 100, 195, 290];
const short = (s, n) => String(s || '').length > n ? String(s).slice(0, n - 1) + '…' : String(s || '');

function BlastOnion({ topo }) {
  const withFails = (topo.nodes || []).filter(n => (n.failed_controls || []).length > 0);
  const [dev, setDev] = useState('');
  const [code, setCode] = useState('');
  const deviceId = dev || (withFails[0] && withFails[0].device_id) || '';
  const device = (topo.nodes || []).find(n => n.device_id === deviceId);
  const codes = device ? (device.failed_controls || []).filter(c => ((topo.blast_paths || {})[deviceId] || {})[c]) : [];
  const vcode = code && codes.includes(code) ? code : (codes[0] || '');
  const g = useMemo(() => deviceId && vcode ? computeBlastLayers(topo, deviceId, vcode) : null, [topo, deviceId, vcode]);
  const SZ = 2 * (RING_R[3] + 80);
  const C = SZ / 2;
  const at = (ring, i, n) => {
    if (ring === 0) return { x: C, y: C };
    const a = -Math.PI / 2 + (i * 2 * Math.PI) / Math.max(n, 1);
    return { x: C + RING_R[ring] * Math.cos(a), y: C + RING_R[ring] * Math.sin(a) };
  };
  const nodePos = new Map();
  if (g && !g.error) {
    nodePos.set('core', at(0, 0, 1));
    g.rings.forEach((ring, ri) => ring.forEach((n, i) => nodePos.set(`${ri}-${i}`, at(ri + 1, i, ring.length))));
  }
  const pt = key => nodePos.get(key) || { x: C, y: C };
  const ref = l => l.fl === -1 ? 'core' : `${l.fl}-${l.fi}`;
  const refTo = l => `${l.tl}-${l.ti}`;
  if (!withFails.length) return <section className="card"><h2>Blast layers</h2><p>No failing controls in this session — nothing to layer.</p></section>;
  return <section className="card" aria-labelledby="blast-heading">
    <h2 id="blast-heading">Blast layers (onion)</h2>
    <ul className="onion-key" aria-label="Blast layer key">
      <li><span className="onion-swatch" style={{ background: '#f0f2ef' }} /> core finding</li>
      <li><span className="onion-swatch" style={{ background: '#292d2c' }} /> exposure</li>
      <li><span className="onion-swatch" style={{ background: '#e4a59c' }} /> sensitive / internet</li>
      <li><span className="onion-swatch" style={{ background: '#191b1b' }} /> subnet ring</li>
      <li><span className="onion-swatch" style={{ background: 'transparent', borderStyle: 'dashed' }} /> CDP/LLDP peer</li>
    </ul>
    <p className="field-help">Rings read outward: exposures → subnets → peer devices. Config-inferred, not live reachability.</p>
    <p className="field-help" style={{display:'none'}}>Core = the failing finding. Ring 1 = direct exposures. Ring 2 = subnets they reach. Ring 3 = peer devices on those subnets (lateral blast). Red = sensitive. Dashed = CDP/LLDP neighbor, possibly unresolved. Config-inferred, not live reachability.</p>
    <div className="assessment-toolbar">
      <label>Device<select value={deviceId} onChange={e => { setDev(e.target.value); setCode('') }}>{withFails.map(n => <option key={n.device_id} value={n.device_id}>{n.device_id} ({(n.failed_controls || []).length} fails)</option>)}</select></label>
      <label>Control<select value={vcode} onChange={e => setCode(e.target.value)}>{codes.map(c => <option key={c} value={c}>{c}</option>)}</select></label>
    </div>
    {g && !g.error && <>
      <p className="field-help">{g.core.device_id}{g.core.hostname ? ` (${g.core.hostname})` : ''} · {g.core.vcode} · {g.core.failing ? 'recorded fail' : 'not a recorded fail'} · {g.notice}</p>
      <div style={{ overflow: 'auto', border: '1px solid #2c302f', borderRadius: 12 }}>
        <svg width="100%" className="onion-svg" viewBox={`0 0 ${SZ} ${SZ}`} role="img" aria-label={`Blast layers for ${deviceId} ${vcode}`} style={{ maxWidth: 720 }}>
          {[1, 2, 3].map(r => <circle key={r} className="onion-ring" pathLength={1} style={{ animationDelay: `${r * 90}ms` }} cx={C} cy={C} r={RING_R[r]} />)}
          {[1, 2, 3].map(r => { const lx = C + (RING_R[r] + 16) * Math.cos(-0.6); const ly = C + (RING_R[r] + 16) * Math.sin(-0.6); return <text key={r} x={lx} y={ly} fill="#616d66" fontSize={11}>{["exposures", "subnets", "peers"][r - 1]}</text> })}
          {g.links.map((l, i) => { const a = pt(ref(l)); const b = pt(refTo(l)); return <line key={i} x1={a.x} y1={a.y} x2={b.x} y2={b.y} className="onion-link" style={{ animationDelay: `${300 + i * 25}ms` }} stroke="#4c5250" strokeWidth={1.5} strokeDasharray={l.dashed ? '5 4' : undefined} /> })}
          <g className="onion-core" style={{ animationDelay: '80ms' }}><circle cx={C} cy={C} r={30} fill="#f0f2ef" stroke="#e6ece7" strokeWidth={2} /><text x={C} y={C - 2} textAnchor="middle" fontSize={12} fontWeight={700} fill="#111412">{short(g.core.device_id, 12)}</text><text x={C} y={C + 13} textAnchor="middle" fontSize={11} fill="#111412">{g.core.vcode}</text></g>
          {g.rings[0].map((n, i) => { const p = pt(`0-${i}`); return <g key={n.id} className="onion-node" style={{ animationDelay: `${360 + i * 30}ms` }}><circle cx={p.x} cy={p.y} r={20} fill={n.sensitive ? '#e4a59c' : '#292d2c'} stroke="#4c5250" strokeWidth={2} /><text x={p.x} y={p.y + 34} textAnchor="middle" fill="#f0f2ef" fontSize={11}>{short(n.label, 14)}</text></g> })}
          {g.rings[1].map((n, i) => { const p = pt(`1-${i}`); return <g key={n.id} className="onion-node" style={{ animationDelay: `${480 + i * 30}ms` }}><circle cx={p.x} cy={p.y} r={20} fill={n.internet ? '#e4a59c' : '#191b1b'} stroke="#4c5250" strokeWidth={2} /><text x={p.x} y={p.y + 34} textAnchor="middle" fill="#b2b8b4" fontSize={10}>{short(n.subnet, 18)}</text></g> })}
          {g.rings[2].map((n, i) => { const p = pt(`2-${i}`); const f = n.pass_rate == null || n.pass_rate < 0 ? '#616d66' : n.pass_rate >= 80 ? '#a8c9b4' : n.pass_rate >= 50 ? '#d9c596' : '#e4a59c'; return <g key={n.id} className="onion-node" style={{ animationDelay: `${600 + i * 30}ms` }}><circle cx={p.x} cy={p.y} r={22} fill={f} stroke={n.unresolved ? '#d9c596' : '#e6ece7'} strokeWidth={2} strokeDasharray={n.dashed ? '5 3' : undefined} /><text x={p.x} y={p.y + 36} textAnchor="middle" fill="#f0f2ef" fontSize={11}>{short(n.device_id || n.label, 14)}</text></g> })}
        </svg>
      </div>
      <details className="evidence-disclosure"><summary>Ring detail ({g.rings[0].length + g.rings[1].length + g.rings[2].length} nodes)</summary>
        {g.rings[0].map(n => <p key={n.id}><strong>L1</strong> <code>{n.label}</code> · {n.sub}{n.rule ? ` · ${n.rule}` : ''}{n.sensitive ? ' · sensitive' : ''}</p>)}
        {g.rings[1].map(n => <p key={n.id}><strong>L2</strong> <code>{n.subnet}</code>{n.internet ? ' · internet-reachable, peers not enumerable' : ''}</p>)}
        {g.rings[2].map(n => <p key={n.id}><strong>L3</strong> <code>{n.label}</code> · {n.via}{n.unresolved ? ' · unresolved' : ''}{n.failed_controls && n.failed_controls.length ? ` · fails: ${n.failed_controls.join(', ')}` : ''}</p>)}
      </details>
    </>}
  </section>;
}
