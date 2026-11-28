import { useState, useMemo, useEffect, useRef } from 'react'
import { useSearchParams, Link } from 'react-router-dom'
import SceneHeader from '../components/SceneHeader'
import { validSession } from '../utils/activeSession'
import { computeBlastLayers } from '../utils/blastLayers'
import '../topology.css'

const color = r => r < 0 ? 'var(--text-faint)' : r >= 80 ? 'var(--green)' : r >= 50 ? 'var(--accent)' : 'var(--red)'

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
      <p className="field-help">{topo.basis} {topo.assessment_scope} {topo.protocol_basis}</p>
      <section className="card topology-map" aria-labelledby="topology-map-heading">
        <div className="section-heading section-heading-compact">
          <div>
            <h2 id="topology-map-heading">Network graph</h2>
            <p>Subnet links read left to right. Protocol labels come from recorded configuration, not live traffic.</p>
          </div>
          <span className="badge badge-info">{nodes.length} devices · {edges.length} links</span>
        </div>
        <div className="assessment-toolbar"><button type="button" className="btn-secondary" onClick={() => setZoom(z => Math.min(2, +(z + 0.2).toFixed(1)))}>Zoom +</button><button type="button" className="btn-secondary" onClick={() => setZoom(z => Math.max(0.5, +(z - 0.2).toFixed(1)))}>Zoom −</button><label><input type="checkbox" checked={onlyFailing} onChange={e => setOnlyFailing(e.target.checked)} /> failing only</label><span>zoom {zoom}x · drag to scroll</span></div>
        <div className="topology-viewport" onMouseDown={e => { const el = e.currentTarget; el.dataset.drag = '1'; el.dataset.x = e.clientX; el.dataset.y = e.clientY; el.dataset.sl = el.scrollLeft; el.dataset.st = el.scrollTop }} onMouseMove={e => { const el = e.currentTarget; if (el.dataset.drag !== '1') return; el.scrollLeft = (+el.dataset.sl) - (e.clientX - (+el.dataset.x)); el.scrollTop = (+el.dataset.st) - (e.clientY - (+el.dataset.y)) }} onMouseUp={e => { e.currentTarget.dataset.drag = '0' }} onMouseLeave={e => { e.currentTarget.dataset.drag = '0' }}><svg width={W * zoom} height={H * zoom} className="topo-svg" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Device subnet graph" style={{maxWidth: 760 * zoom}}>
          {(() => { const seenSubnet = new Set(); return edges.map((ed, i) => {
            const a = nodes.findIndex(n => n.device_id === ed.a); const b = nodes.findIndex(n => n.device_id === ed.b);
            if (a < 0 || b < 0) return null
            const baseTag = ed.subnet ? (seenSubnet.has(ed.subnet) ? '' : (seenSubnet.add(ed.subnet), ed.subnet)) : ed.via.split(' (')[0];
            const tag = !baseTag ? '' : ed.protocol ? short(`${baseTag} · ${ed.protocol}`, 34) : baseTag;
            return <g key={i}><title>{`${ed.a} → ${ed.b} · ${ed.protocol || 'protocol not recorded'}${ed.protocol_detail ? ` — ${ed.protocol_detail}` : ''} · ${ed.subnet || ed.via}`}</title><line className="topo-link" style={{ animationDelay: `${120 + i * 60}ms` }} x1={pos[a].x} y1={pos[a].y} x2={pos[b].x} y2={pos[b].y} /><text className="topo-tag" x={(pos[a].x + pos[b].x) / 2} y={(pos[a].y + pos[b].y) / 2 - 6}>{tag}</text></g>
          })})()}
          {nodes.map((n, i) => <g key={n.device_id} className="topo-node" style={{ animationDelay: `${i * 45}ms` }}><circle cx={pos[i].x} cy={pos[i].y} r={26} fill={color(n.pass_rate)} stroke="var(--text)" strokeWidth={2} /><text className="topo-node-value" x={pos[i].x} y={pos[i].y + 4} textAnchor="middle">{(n.pass_rate < 0 ? '—' : n.pass_rate + '%')}</text><text className="topo-node-name" x={pos[i].x} y={pos[i].y + 44} textAnchor="middle">{n.device_id}{n.hostname ? ` (${n.hostname})` : ''}</text><text className="topo-node-sub" x={pos[i].x} y={pos[i].y + 58} textAnchor="middle">{short(`${n.vendor} · ${(n.failed_controls || []).join(', ') || 'no fails'}`, 34)}</text></g>)}
        </svg></div>
      </section>
      <section className="card topology-paths" aria-labelledby="topology-paths-heading">
        <div className="section-heading section-heading-compact"><div><h2 id="topology-paths-heading">Blast paths</h2><p>Each line traces an interface or ACL rule to a failing control. Protocol tags explain the transport before the rule text.</p></div></div>
        {nodes.map(n => <details key={n.device_id} className="evidence-disclosure"><summary>{n.device_id} — {(n.failed_controls || []).join(', ') || 'no recorded fails'}</summary>{['V-003','V-006','V-013','V-057','V-071','V-108'].map(vc => <div key={vc}><strong>{vc}</strong>{((blast[n.device_id]?.[vc]) || []).length === 0 ? <span> — no path</span> : (blast[n.device_id][vc]).map((p, j) => <p key={j}><code>{p.interface || p.acl || '?'}</code> · <span className="proto-tag">{p.protocol || 'protocol not recorded'}</span> · {p.protocol_detail ? `${p.protocol_detail} · ` : ''}{p.via} · {p.effect}{p.rule ? ` · ${p.rule}` : ''}</p>)}</div>)}</details>)}
      </section>
      <ProtocolPanel topo={topo} />
      <BlastOnion topo={topo} />
    </>}
  </div>
}

const RING_R = [0, 100, 195, 290];
const short = (s, n) => String(s || '').length > n ? String(s).slice(0, n - 1) + '…' : String(s || '');

function ProtocolPanel({ topo }) {
  const declarations = topo?.protocol_declarations || {};
  const devices = Object.keys(declarations);
  const [selected, setSelected] = useState('');
  const deviceId = selected && declarations[selected] ? selected : (devices[0] || '');
  const list = declarations[deviceId] || [];
  const scopes = [...new Set(list.map(item => item.scope || 'unscoped'))];
  const reference = topo?.protocol_reference || [];

  return <section className="card protocol-panel" aria-labelledby="protocol-heading">
    <div className="section-heading section-heading-compact">
      <div>
        <h2 id="protocol-heading">Declared protocols</h2>
        <p>What the configuration actually declares, with the scope and evidence behind each protocol.</p>
      </div>
      <span className="badge badge-info">{list.length} declared</span>
    </div>
    {devices.length === 0 ? (
      <p className="field-help">No protocol declarations were recorded for this session.</p>
    ) : (
      <>
        <div className="assessment-toolbar protocol-toolbar">
          <label>Device<select value={deviceId} onChange={e => setSelected(e.target.value)}>{devices.map(id => <option key={id} value={id}>{id}</option>)}</select></label>
          <span className="field-help">Ports below are well-known mappings, not observed traffic.</span>
        </div>
        {scopes.length === 0 ? <p className="field-help">No protocols were recorded for {deviceId}.</p> : scopes.map(scope => (
          <div key={scope} className="protocol-scope">
            <h3>{scope}</h3>
            <div className="protocol-list">
              {list.filter(item => (item.scope || 'unscoped') === scope).map((item, i) => (
                <article key={`${scope}-${item.protocol}-${i}`} className="protocol-item">
                  <span className="badge badge-info proto-tag">{item.protocol}</span>
                  <span>{item.detail}</span>
                  {item.evidence && <code>{short(item.evidence, 120)}</code>}
                </article>
              ))}
            </div>
          </div>
        ))}
      </>
    )}
    {reference.length > 0 && <details className="evidence-disclosure protocol-reference"><summary>Protocol and port reference</summary><div className="protocol-reference-grid">{reference.map(item => <p key={item.protocol}><span className="badge proto-tag">{item.protocol}</span><strong>{item.transport}</strong> — {item.note}</p>)}</div></details>}
  </section>;
}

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
  return <section className="card topology-onion" aria-labelledby="blast-heading">
    <div className="section-heading section-heading-compact">
      <div>
        <h2 id="blast-heading">Blast layers</h2>
        <p>Rings read outward: the failing finding, direct exposures, subnets, then peer devices.</p>
      </div>
      <span className="badge badge-review">config-inferred</span>
    </div>
    <ul className="onion-key" aria-label="Blast layer key">
      <li><span className="onion-swatch swatch-core" /> core finding</li>
      <li><span className="onion-swatch swatch-exposure" /> exposure</li>
      <li><span className="onion-swatch swatch-sensitive" /> sensitive / internet</li>
      <li><span className="onion-swatch swatch-subnet" /> subnet ring</li>
      <li><span className="onion-swatch swatch-peer" /> neighbor, possibly unresolved</li>
    </ul>
    <div className="assessment-toolbar">
      <label>Device<select value={deviceId} onChange={e => { setDev(e.target.value); setCode('') }}>{withFails.map(n => <option key={n.device_id} value={n.device_id}>{n.device_id} ({(n.failed_controls || []).length} fails)</option>)}</select></label>
      <label>Control<select value={vcode} onChange={e => setCode(e.target.value)}>{codes.map(c => <option key={c} value={c}>{c}</option>)}</select></label>
    </div>
    {g && !g.error && <>
      <p className="field-help onion-notice">{g.core.device_id}{g.core.hostname ? ` (${g.core.hostname})` : ''} · <span className="badge badge-info">{g.core.vcode}</span> · {g.core.failing ? 'recorded fail' : 'not a recorded fail'} · {g.notice}</p>
      <div className="onion-viewport">
        <svg width="100%" className="onion-svg" viewBox={`0 0 ${SZ} ${SZ}`} role="img" aria-label={`Blast layers for ${deviceId} ${vcode}`} style={{ maxWidth: 720 }}>
          {[1, 2, 3].map(r => <circle key={r} className="onion-ring" pathLength={1} style={{ animationDelay: `${r * 90}ms` }} cx={C} cy={C} r={RING_R[r]} />)}
          {[1, 2, 3].map(r => { const lx = C + (RING_R[r] + 16) * Math.cos(-0.6); const ly = C + (RING_R[r] + 16) * Math.sin(-0.6); return <text key={r} className="onion-ring-label" x={lx} y={ly}>{["exposures", "subnets", "peers"][r - 1]}</text> })}
          {g.links.map((l, i) => { const a = pt(ref(l)); const b = pt(refTo(l)); return <line key={i} x1={a.x} y1={a.y} x2={b.x} y2={b.y} className="onion-link" style={{ animationDelay: `${300 + i * 25}ms` }} strokeDasharray={l.dashed ? '5 4' : undefined} /> })}
          <g className="onion-core" style={{ animationDelay: '80ms' }}><circle cx={C} cy={C} r={30} fill="var(--text)" stroke="var(--text)" strokeWidth={2} /><text className="onion-core-id" x={C} y={C - 2} textAnchor="middle">{short(g.core.device_id, 12)}</text><text className="onion-core-code" x={C} y={C + 13} textAnchor="middle">{g.core.vcode}</text></g>
          {g.rings[0].map((n, i) => { const p = pt(`0-${i}`); return <g key={n.id} className="onion-node" style={{ animationDelay: `${360 + i * 30}ms` }}><circle cx={p.x} cy={p.y} r={20} fill={n.sensitive ? 'var(--red)' : 'var(--surface3)'} stroke="var(--border-strong)" strokeWidth={2} /><text className="onion-node-label" x={p.x} y={p.y + 34} textAnchor="middle">{short(n.label, 14)}</text></g> })}
          {g.rings[1].map((n, i) => { const p = pt(`1-${i}`); return <g key={n.id} className="onion-node" style={{ animationDelay: `${480 + i * 30}ms` }}><circle cx={p.x} cy={p.y} r={20} fill={n.internet ? 'var(--red)' : 'var(--surface2)'} stroke="var(--border-strong)" strokeWidth={2} /><text className="onion-node-sub" x={p.x} y={p.y + 34} textAnchor="middle">{short(n.subnet, 18)}</text></g> })}
          {g.rings[2].map((n, i) => { const p = pt(`2-${i}`); return <g key={n.id} className="onion-node" style={{ animationDelay: `${600 + i * 30}ms` }}><circle cx={p.x} cy={p.y} r={22} fill={color(n.pass_rate)} stroke={n.unresolved ? 'var(--accent)' : 'var(--text)'} strokeWidth={2} strokeDasharray={n.dashed ? '5 3' : undefined} /><text className="onion-node-label" x={p.x} y={p.y + 36} textAnchor="middle">{short(n.device_id || n.label, 14)}</text></g> })}
        </svg>
      </div>
      <details className="evidence-disclosure onion-detail"><summary>Ring detail ({g.rings[0].length + g.rings[1].length + g.rings[2].length} nodes)</summary>
        {g.rings[0].map(n => <p key={n.id}><strong>L1</strong> <code>{n.label}</code> · <span className="proto-tag">{n.protocol || 'protocol not recorded'}</span> · {n.sub}{n.rule ? ` · ${n.rule}` : ''}{n.sensitive ? ' · sensitive' : ''}</p>)}
        {g.rings[1].map(n => <p key={n.id}><strong>L2</strong> <code>{n.subnet}</code>{n.internet ? ' · internet-reachable, peers not enumerable' : ''}</p>)}
        {g.rings[2].map(n => <p key={n.id}><strong>L3</strong> <code>{n.label}</code> · <span className="proto-tag">{n.protocol || 'protocol not recorded'}</span> · {n.via}{n.unresolved ? ' · unresolved' : ''}{n.failed_controls && n.failed_controls.length ? ` · fails: ${n.failed_controls.join(', ')}` : ''}</p>)}
      </details>
    </>}
  </section>;
}
