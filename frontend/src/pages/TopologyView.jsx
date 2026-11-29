import { useState, useMemo, useEffect, useRef, useCallback, forwardRef } from 'react'
import { useSearchParams, useLocation, Link } from 'react-router-dom'
import SceneHeader from '../components/SceneHeader'
import { rememberSession, validSession } from '../utils/activeSession'
import EvidencePanel from '../components/lab/EvidencePanel'
import { useScrollToSection } from '../utils/useScrollToSection'
import { computeBlastLayers, computeRippleWaves, RING_META } from '../utils/blastLayers'
import { deviceRole, sortDevices, layoutGraph, fitZoom, matchDevice, elbowPath, nodeBoxes, placeEdgeTag } from '../utils/topologyLayout'
import '../topology.css'

const SECTIONS = ['defuse', 'replay', 'city']
const color = r => r < 0 ? 'var(--text-faint)' : r >= 80 ? 'var(--green)' : r >= 50 ? 'var(--accent)' : 'var(--red)'
const short = (s, n) => String(s || '').length > n ? String(s).slice(0, n - 1) + '…' : String(s || '');
const ROLE_LABEL = { firewall: 'Firewall', switch: 'Switch', cloud: 'Cloud security group', generic: 'Generic device' };

// Original device silhouettes (24px stroke vocabulary, matches WorkspaceIcon).
// Router / endpoint / server are deliberately absent: the product records no
// device-role evidence for them, and unknown roles must not be invented.
const GLYPH_PATHS = {
  firewall: <><rect x="4" y="6" width="16" height="12" rx="1" /><path d="M4 10h16M4 14h16M12 6v4M8 10v4M16 10v4M12 14v4" /></>,
  switch: <path d="M7 4v9m0 0-2.5-2.5M7 13l2.5-2.5M17 20v-9m0 0-2.5 2.5M17 11l2.5 2.5" />,
  cloud: <path d="M6.5 18.5h10.5a3.5 3.5 0 0 0 .7-6.93A5.5 5.5 0 0 0 7 10.3a4.2 4.2 0 0 0-.5 8.2z" />,
  generic: <><rect x="4" y="4.5" width="16" height="11" rx="1" /><path d="M8 20.5h8m-4-5v5" /></>,
};
function DeviceGlyph({ role, size = 26 }) {
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{GLYPH_PATHS[role] || GLYPH_PATHS.generic}</svg>;
}

export default function TopologyView({ api, toast }) {
  const [params, setParams] = useSearchParams()
  const location = useLocation()
  const defuseRef = useRef(null)
  const replayRef = useRef(null)
  const cityRef = useRef(null)
  const loadedRef = useRef('')
  const [input, setInput] = useState(params.get('session') || '')
  const [topo, setTopo] = useState(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [zoom, setZoom] = useState(1)
  const [onlyFailing, setOnlyFailing] = useState(false)
  const [search, setSearch] = useState('')
  const [offsets, setOffsets] = useState({})
  const [selectedId, setSelectedId] = useState(params.get('device') || '')
  const [blastFocus, setBlastFocus] = useState(null)
  const loadRef = useRef(null)
  const viewportRef = useRef(null)
  const inspectorRef = useRef(null)
  const onionRef = useRef(null)
  const dragRef = useRef(null)

  async function load(e, name = input.trim()) {
    e?.preventDefault()
    if (!validSession(name)) { setError('Invalid session name'); return }
    setLoading(true); setError('')
    try {
      const r = await fetch(`${api}/session/${encodeURIComponent(name)}/topology`)
      const d = await r.json()
      if (!r.ok) throw new Error(d.error || `Topology unavailable (${r.status})`)
      loadedRef.current = name; setInput(name); rememberSession(name)
      setTopo(d); setSelectedId(''); setOffsets({}); setZoom(1); setSearch(''); toast('Topology loaded', 'success')
    } catch (err) { setError(err.message) } finally { setLoading(false) }
  }
  useEffect(() => { loadRef.current = load });
  const requested = params.get('session') || '';
  useEffect(() => {
    if (requested && requested !== loadedRef.current) loadRef.current(null, requested);
  }, [requested]);

  // Links may ask for a section further down this page.
  const sectionRefs = { defuse: defuseRef, replay: replayRef, city: cityRef }
  useScrollToSection(topo ? sectionRefs[params.get('tab')] || null : null, location.key)

  const allNodes = useMemo(() => sortDevices(topo?.nodes || []), [topo]);
  const grid = useMemo(() => layoutGraph(allNodes.map(n => n.device_id)), [allNodes]);
  const nodes = onlyFailing ? allNodes.filter(n => (n.failed_controls || []).length > 0) : allNodes
  const shown = useMemo(() => new Set(nodes.map(n => n.device_id)), [nodes])
  const blast = topo?.blast_paths || topo?.blast_lite || {}
  const W = 760
  const rows = Math.max(1, Math.ceil(nodes.length / 3));
  const H = Math.max(280, rows * 140 + 140);
  const pos = useCallback(id => {
    const g = grid[id] || { x: 170, y: 80 };
    const o = offsets[id] || { x: 0, y: 0 };
    return { x: g.x + o.x, y: g.y + o.y };
  }, [grid, offsets]);
  const posById = useMemo(() => { const m = {}; for (const n of nodes) m[n.device_id] = pos(n.device_id); return m; }, [nodes, pos]);
  const labelBoxes = useMemo(() => nodeBoxes(nodes, posById), [nodes, posById]);

  const selected = allNodes.find(n => n.device_id === selectedId) || null;
  const neighborIds = useMemo(() => {
    if (!selected || !topo) return new Set();
    const s = new Set();
    for (const ed of topo.edges || []) {
      if (ed.a === selected.device_id && shown.has(ed.b)) s.add(ed.b);
      else if (ed.b === selected.device_id && shown.has(ed.a)) s.add(ed.a);
    }
    return s;
  }, [selected, topo, shown]);
  const visibleEdges = (topo?.edges || []).filter(e => shown.has(e.a) && (shown.has(e.b) || e.unresolved));

  function select(id, opts = {}) {
    setSelectedId(id);
    const sp = new URLSearchParams(params);
    if (id) sp.set('device', id); else sp.delete('device');
    sp.delete('tab'); // choosing a node must not jump to a linked section
    setParams(sp, { replace: true });
    if (opts.scrollToInspector && inspectorRef.current) inspectorRef.current.scrollIntoView({ block: 'nearest' });
  }

  function viewBlast(deviceId, vcode) {
    setBlastFocus({ device: deviceId, vcode, nonce: Date.now() });
    if (onionRef.current) onionRef.current.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function resetLayout() {
    setZoom(1); setOffsets({}); setSearch('');
    if (viewportRef.current) { viewportRef.current.scrollLeft = 0; viewportRef.current.scrollTop = 0; }
  }
  function fitView() {
    const el = viewportRef.current;
    const z = fitZoom(el ? el.clientWidth : 0, W + 40, zoom);
    setZoom(z);
    if (el) { el.scrollLeft = 0; el.scrollTop = 0; }
  }

  // manual node drag: view-only offsets; the deterministic grid stays untouched
  function onNodePointerDown(e, id) {
    if (e.button !== 0) return;
    dragRef.current = { id, x: e.clientX, y: e.clientY, moved: false, origin: null };
    e.currentTarget.setPointerCapture?.(e.pointerId);
  }
  function onNodePointerMove(e, id) {
    const d = dragRef.current;
    if (!d || d.id !== id) return;
    const dx = e.clientX - d.x, dy = e.clientY - d.y;
    if (!d.moved && Math.hypot(dx, dy) < 4) return;
    d.moved = true;
    if (!d.origin) d.origin = offsets[id] || { x: 0, y: 0 };
    const ox = d.origin.x + dx / zoom, oy = d.origin.y + dy / zoom;
    setOffsets(prev => ({ ...prev, [id]: { x: ox, y: oy } }));
  }
  function onNodePointerUp(e, id) {
    // Selection happens in onClick (single path); keep dragRef so a drag
    // followed by release does not also count as a click.
    const d = dragRef.current;
    if (!d || d.id !== id) dragRef.current = null;
  }
  function onNodeClick(e, id) {
    const d = dragRef.current;
    dragRef.current = null;
    if (d && d.id === id && d.moved) return; // was a drag, not a click
    select(selectedId === id ? '' : id);
  }
  function onNodeKey(e, id) {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); select(selectedId === id ? '' : id); }
  }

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
      <div className="topo-layout">
        <section className="card topology-map" aria-labelledby="topology-map-heading">
          <div className="section-heading section-heading-compact">
            <div>
              <h2 id="topology-map-heading">Network graph</h2>
              <p>Drag nodes to arrange; dragging changes only the view. Positions survive selection and filtering — Reset restores them.</p>
            </div>
            <span className="badge badge-info">{nodes.length} devices · {visibleEdges.length} links</span>
          </div>
          <div className="assessment-toolbar topo-toolbar" role="toolbar" aria-label="Graph controls">
            <label>Search<input value={search} maxLength={64} onChange={e => setSearch(e.target.value)} placeholder="device, host, vendor" aria-label="Search devices" /></label>
            <button type="button" className="btn-secondary" onClick={() => setZoom(z => Math.min(2, +(z + 0.2).toFixed(1)))}>Zoom +</button>
            <button type="button" className="btn-secondary" onClick={() => setZoom(z => Math.max(0.5, +(z - 0.2).toFixed(1)))}>Zoom −</button>
            <button type="button" className="btn-secondary" onClick={fitView} title="Fit the whole graph in view">Fit view</button>
            <button type="button" className="btn-secondary" onClick={resetLayout} title="Clear search, zoom, and manual positions">Reset layout</button>
            <label><input type="checkbox" checked={onlyFailing} onChange={e => setOnlyFailing(e.target.checked)} /> failing only</label>
          </div>
          <details className="topo-legend"><summary>Legend</summary>
            <ul className="onion-key" aria-label="Graph key">
              <li><span className="onion-swatch"><DeviceGlyph role="firewall" size={12} /></span> firewall (FortiOS, PAN-OS)</li>
              <li><span className="onion-swatch"><DeviceGlyph role="switch" size={12} /></span> switch (SONiC)</li>
              <li><span className="onion-swatch"><DeviceGlyph role="cloud" size={12} /></span> cloud group (AWS)</li>
              <li><span className="onion-swatch"><DeviceGlyph role="generic" size={12} /></span> generic — role not recorded</li>
              <li><span className="onion-swatch" style={{ background: 'var(--green)' }} /> passing posture</li>
              <li><span className="onion-swatch" style={{ background: 'var(--red)' }} /> failing posture</li>
              <li><span className="onion-swatch topo-link-key" aria-hidden="true" /> elbow link — protocol · subnet or neighbor</li>
            </ul>
            <p className="field-help">Roles come from the vendor family only. Cisco, Juniper and others stay generic: the product records no role evidence for them. Edge labels name the protocol and connection type (subnet co-membership or neighbor discovery); port labels appear for the selected device only. Hover any edge for protocol detail.</p>
          </details>
          <details className="topo-devices"><summary>Device list ({nodes.length}) — keyboard route to every node</summary>
            <ul>{nodes.map(n => <li key={n.device_id}><button type="button" aria-pressed={selectedId === n.device_id} onClick={() => select(n.device_id)}>{n.device_id}{n.hostname ? ` (${n.hostname})` : ''} · {n.vendor} · {(n.failed_controls || []).length ? `${n.failed_controls.length} fails` : 'no fails'}</button></li>)}</ul>
          </details>
          <div className="topology-viewport" ref={viewportRef} onMouseDown={e => { const el = e.currentTarget; if (e.target.closest('.topo-node')) return; el.dataset.drag = '1'; el.dataset.x = e.clientX; el.dataset.y = e.clientY; el.dataset.sl = el.scrollLeft; el.dataset.st = el.scrollTop }} onMouseMove={e => { const el = e.currentTarget; if (el.dataset.drag !== '1') return; el.scrollLeft = (+el.dataset.sl) - (e.clientX - (+el.dataset.x)); el.scrollTop = (+el.dataset.st) - (e.clientY - (+el.dataset.y)) }} onMouseUp={e => { e.currentTarget.dataset.drag = '0' }} onMouseLeave={e => { e.currentTarget.dataset.drag = '0' }}>
            <svg width={W * zoom} height={H * zoom} className="topo-svg" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Device subnet graph" style={{ maxWidth: 760 * zoom }}>
              {(() => { const seenTag = new Set(); const placedTags = []; return visibleEdges.map((ed, i) => {
                const a = pos(ed.a);
                const bPos = ed.b && shown.has(ed.b) ? pos(ed.b) : null;
                if (!bPos && !ed.unresolved) return null;
                const end = bPos || { x: a.x + 90, y: a.y - 60 };
                const route = elbowPath(a, end);
                const anchor = placeEdgeTag(a, end, route.horizontalFirst, labelBoxes, placedTags);
                const incident = !!selectedId && (ed.a === selectedId || ed.b === selectedId);
                const dim = selectedId && !incident;
                const proto = ed.protocol || (ed.subnet ? 'IPv4' : 'CDP/LLDP');
                const kind = ed.subnet ? 'subnet' : 'neighbor';
                const members = (ed.members || []).filter(m => m.startsWith(selectedId + ':')).map(m => m.split(':')[1]);
                let tag = '';
                if (incident) {
                  tag = members.length ? `${members.join(', ')} · ${proto}` : `${proto} · ${ed.subnet || kind}`;
                } else {
                  const key = `${proto} ${kind === 'subnet' ? ed.subnet : kind}`;
                  if (!seenTag.has(key)) { seenTag.add(key); tag = key; }
                }
                return <g key={i} className={dim ? 'topo-edge-dim' : undefined}>
                  <title>{`${ed.a} → ${ed.b || '?'} · ${ed.protocol || 'protocol not recorded'}${ed.protocol_detail ? ` — ${ed.protocol_detail}` : ''} · ${ed.subnet || ed.via}`}</title>
                  <path className="topo-link" style={{ animationDelay: `${Math.min(i, 12) * 15}ms` }} d={route.d} strokeDasharray={ed.unresolved && !bPos ? '5 4' : undefined} />
                  {tag && <text className="topo-tag" x={anchor.x} y={anchor.y} textAnchor={anchor.anchor}>{short(tag, 30)}</text>}
                </g>;
              }); })()}
              {nodes.map(n => {
                const p = pos(n.device_id);
                const role = deviceRole(n.vendor);
                const isSel = selectedId === n.device_id;
                const q = search.trim();
                const hit = matchDevice(n, q);
                const dim = (selectedId && !isSel && !neighborIds.has(n.device_id)) || (q && !hit);
                return <g key={n.device_id} transform={`translate(${p.x} ${p.y})`}
                  className={`topo-cell${isSel ? ' is-selected' : ''}${dim ? ' is-dim' : ''}${q && hit ? ' is-match' : ''}`}
                  tabIndex={0} role="button" aria-pressed={isSel}
                  aria-label={`${n.device_id}${n.hostname ? `, ${n.hostname}` : ''}, ${ROLE_LABEL[role]}${role === 'generic' ? ', role not recorded' : ''}, ${n.vendor}, ${n.pass_rate < 0 ? 'unscored' : n.pass_rate + '% pass'}, ${(n.failed_controls || []).join(', ') || 'no failing controls'}`}
                  onClick={e => onNodeClick(e, n.device_id)}
                  onKeyDown={e => onNodeKey(e, n.device_id)}
                  onPointerDown={e => onNodePointerDown(e, n.device_id)}
                  onPointerMove={e => onNodePointerMove(e, n.device_id)}
                  onPointerUp={e => onNodePointerUp(e, n.device_id)}>
                  <g className="topo-node"><rect className="topo-frame" x={-30} y={-30} width={60} height={60} rx={14} />
                  <g className="topo-glyph" transform="translate(-13 -20)" color="var(--text-dim)"><svg width={26} height={26} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{GLYPH_PATHS[role] || GLYPH_PATHS.generic}</svg></g>
                  <circle className="topo-posture" cx={21} cy={-21} r={6} fill={color(n.pass_rate)} />
                  <text className="topo-node-name" y={46} textAnchor="middle">{short(n.device_id, 16)}</text>
                  <text className="topo-node-sub" y={60} textAnchor="middle">{short(n.hostname || n.vendor, 20)}</text>
                  </g>
                </g>;
              })}
            </svg>
          </div>
          <p className="field-help">zoom {zoom}x · drag background to pan, drag a node to arrange · ports label the selected device only</p>
        </section>
        <DeviceInspector key={selectedId || 'none'} ref={inspectorRef} node={selected} blast={blast} onViewBlast={viewBlast} onClose={() => select('')} />
      </div>
      {SECTIONS.map(view => <div key={view} ref={sectionRefs[view]} className="page-section"><EvidencePanel key={loadedRef.current} api={api} toast={toast} view={view} topologyData={topo} /></div>)}
      <section className="card topology-paths" aria-labelledby="topology-paths-heading">
        <div className="section-heading section-heading-compact"><div><h2 id="topology-paths-heading">Blast paths</h2><p>Each line traces an interface or ACL rule to a failing control. Protocol tags explain the transport before the rule text.</p></div></div>
        {sortDevices(allNodes).map(n => <details key={n.device_id} className="evidence-disclosure"><summary>{n.device_id} — {(n.failed_controls || []).join(', ') || 'no recorded fails'}</summary>{['V-003', 'V-006', 'V-013', 'V-057', 'V-071', 'V-108'].map(vc => <div key={vc}><strong>{vc}</strong>{((blast[n.device_id]?.[vc]) || []).length === 0 ? <span> — no path</span> : (blast[n.device_id][vc]).map((p, j) => <p key={j}><code>{p.interface || p.acl || '?'}</code> · <span className="proto-tag">{p.protocol || 'protocol not recorded'}</span> · {p.protocol_detail ? `${p.protocol_detail} · ` : ''}{p.via} · {p.effect}{p.rule ? ` · ${p.rule}` : ''}</p>)}</div>)}</details>)}
      </section>
      <section className="card protocol-panel" aria-labelledby="protocol-heading">
        <ProtocolPanel topo={topo} />
      </section>
      <div ref={onionRef}><BlastOnion topo={topo} blast={blast} focus={blastFocus} onInspect={id => select(id, { scrollToInspector: true })} /></div>
    </>}
  </div>
}

const DeviceInspector = forwardRef(function DeviceInspector({ node, blast, onViewBlast, onClose }, ref) {
  if (!node) return <aside className="card topo-inspector is-empty" aria-label="Device inspector"><h2>Inspector</h2><p className="field-help">Select a device in the graph or the device list to inspect it.</p></aside>;
  const role = deviceRole(node.vendor);
  const ifaces = node.interfaces || [];
  const fails = node.failed_controls || [];
  const origins = fails.filter(vc => ((blast || {})[node.device_id] || {})[vc]);
  return <aside className="card topo-inspector" aria-label={`Inspector for ${node.device_id}`} ref={ref} tabIndex={-1}>
    <div className="section-heading section-heading-compact">
      <div><h2>{node.device_id}</h2><p>{ROLE_LABEL[role]}{role === 'generic' ? ' — role not recorded' : ''} · {node.vendor || 'vendor not recorded'}</p></div>
      <button type="button" className="btn-secondary" onClick={onClose}>Clear</button>
    </div>
    <div className="inspector-id"><DeviceGlyph role={role} size={34} /></div>
    <dl className="inspector-facts">
      <div><dt>Hostname</dt><dd>{node.hostname || 'not recorded'}</dd></div>
      <div><dt>Posture</dt><dd>{node.pass_rate < 0 ? 'unscored' : `${node.pass_rate}% pass`}{fails.length ? ` · fails: ${fails.join(', ')}` : ' · no failing controls'}</dd></div>
      <div><dt>Interfaces</dt><dd>{ifaces.length ? `${ifaces.length} with addresses` : 'none recorded'}</dd></div>
    </dl>
    {ifaces.length > 0 && <div className="table-wrap"><table className="evidence-table inspector-table"><caption className="sr-only">Interfaces of {node.device_id}</caption><thead><tr><th scope="col">Interface</th><th scope="col">IP / subnet</th><th scope="col">Access</th></tr></thead><tbody>{ifaces.map((f, i) => <tr key={i}><td><code>{f.name || 'unnamed'}</code></td><td><code>{f.ip || '—'}{f.subnet ? ` · ${f.subnet}` : ''}</code></td><td>{(f.allowaccess || []).join(', ') || '—'}</td></tr>)}</tbody></table></div>}
    {origins.length > 0 ? (
      <div>
        <p className="field-help">Valid blast origin: {origins.length} failing control{origins.length > 1 ? 's have' : ' has'} recorded exposure data.</p>
        {origins.map(vc => <p key={vc}><button type="button" className="btn-secondary" onClick={() => onViewBlast(node.device_id, vc)}>View blast radius · {vc}</button></p>)}
      </div>
    ) : (
      <p className="field-help">{fails.length === 0 ? 'Not a valid blast origin: no failing controls are recorded for this device.' : 'Not a valid blast origin: these failing controls have no recorded exposure data (they may need live evidence). Neither state means the device is safe.'}</p>
    )}
  </aside>;
});

function ProtocolPanel({ topo }) {
  const declarations = topo?.protocol_declarations || {};
  const devices = Object.keys(declarations);
  const [selected, setSelected] = useState('');
  const deviceId = selected && declarations[selected] ? selected : (devices[0] || '');
  const list = declarations[deviceId] || [];
  const scopes = [...new Set(list.map(item => item.scope || 'unscoped'))];
  const reference = topo?.protocol_reference || [];

  return <section aria-labelledby="protocol-heading">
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

const RING_R = [0, 100, 195, 290];

function BlastOnion({ topo, blast, focus, onInspect }) {
  const withFails = (topo.nodes || []).filter(n => (n.failed_controls || []).length > 0);
  const [dev, setDev] = useState('');
  const [code, setCode] = useState('');
  useEffect(() => {
    if (focus && focus.nonce) { setDev(focus.device); setCode(focus.vcode); }
  }, [focus]);
  const [ripple, setRipple] = useState(null);
  const [litKeys, setLitKeys] = useState([]);
  const rippleTimers = useRef([]);
  const waveSeq = useRef(0);
  const [reducedMotion] = useState(() => typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  const stopRipple = () => { rippleTimers.current.forEach(clearTimeout); rippleTimers.current = []; setRipple(null); setLitKeys([]); };
  useEffect(() => () => { rippleTimers.current.forEach(clearTimeout); rippleTimers.current = []; }, []);
  const startRipple = (key) => {
    rippleTimers.current.forEach(clearTimeout);
    rippleTimers.current = [];
    if (!g || g.error) return;
    const posObj = {};
    nodePos.forEach((v, k) => { posObj[k] = v; });
    const ab = g.links.map(l => ({ a: ref(l), b: refTo(l) }));
    const plan = computeRippleWaves(posObj, ab, key);
    if (reducedMotion) { setLitKeys(plan.hits.map(h => h.key)); setRipple({ id: ++waveSeq.current, key, waves: [] }); return; }
    waveSeq.current += 1;
    setRipple({ id: waveSeq.current, key, waves: plan.waves });
    setLitKeys([]);
    plan.hits.forEach(h => {
      rippleTimers.current.push(setTimeout(() => {
        setLitKeys(prev => (prev.includes(h.key) ? prev : [...prev, h.key]));
      }, h.atMs));
    });
  };
  const hoverProps = key => ({ onMouseEnter: () => startRipple(key), onMouseLeave: stopRipple, onFocus: () => startRipple(key), onBlur: stopRipple });
  const isLit = k => litKeys.includes(k);
  const deviceId = dev || (withFails[0] && withFails[0].device_id) || '';
  const device = (topo.nodes || []).find(n => n.device_id === deviceId);
  const codes = device ? (device.failed_controls || []).filter(c => ((blast || {})[deviceId] || {})[c]) : [];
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
  if (!withFails.length) return <section className="card"><h2>Blast layers</h2><p>No failing controls in this session — no origin is available, and that is not proof the network is safe.</p></section>;
  return <section className="card topology-onion" aria-labelledby="blast-heading">
    <div className="section-heading section-heading-compact">
      <div>
        <h2 id="blast-heading">Blast layers</h2>
        <p>Rings read outward: the failing finding, direct exposures, subnets, then peer devices. <a href="#topology-map-heading">Back to graph</a>.</p>
      </div>
      <span className="badge badge-review">config-inferred</span>
    </div>
    <ul className="onion-key" aria-label="Blast layer key">
      <li><span className="onion-swatch swatch-core" /> core finding</li>
      <li><span className="onion-swatch swatch-exposure" /> exposure</li>
      <li><span className="onion-swatch swatch-sensitive" /> sensitive / internet</li>
      <li><span className="onion-swatch swatch-subnet" /> subnet ring</li>
      <li><span className="onion-swatch swatch-peer" /> co-subnet peer (derived)</li>
      <li><span className="onion-swatch swatch-cdp" /> CDP/LLDP peer (derived)</li>
      <li><span className="onion-swatch swatch-ripple" /> hover ripple = traced blast radius</li>
    </ul>
    <p className="field-help onion-hint">Hover or focus any node to trace its ripple along recorded links. Linked nodes flash red on contact, then re-emit once.</p>
    <div className="assessment-toolbar">
      <label>Device<select value={deviceId} onChange={e => { setDev(e.target.value); setCode('') }}>{withFails.map(n => <option key={n.device_id} value={n.device_id}>{n.device_id} ({(n.failed_controls || []).length} fails)</option>)}</select></label>
      <label>Control<select value={vcode} onChange={e => setCode(e.target.value)}>{codes.map(c => <option key={c} value={c}>{c}</option>)}</select></label>
    </div>
    {!g || g.error ? <p role="alert">Blast data unavailable for this selection.</p> : !vcode ? (
      <p role="status">Impact depth unavailable for {deviceId}: its failing controls have no recorded exposure data (they may need live evidence). This is not proof the device is safe.</p>
    ) : <>
      <p className="field-help onion-notice">{g.core.device_id}{g.core.hostname ? ` (${g.core.hostname})` : ''} · <span className="badge badge-info">{g.core.vcode}</span> · {g.core.failing ? 'recorded fail' : 'not a recorded fail'} · rings show {g.totals.l1.visible}/{g.totals.l1.total} exposures, {g.totals.l2.visible}/{g.totals.l2.total} subnets, {g.totals.l3.visible}/{g.totals.l3.total} peers · {g.notice}</p>
      <div className="onion-viewport">
        <svg width="100%" className="onion-svg" viewBox={`0 0 ${SZ} ${SZ}`} role="img" aria-label={`Blast layers for ${deviceId} ${vcode}`} style={{ maxWidth: 720 }}>
          <defs>
            <radialGradient id="orbShade" cx="50%" cy="42%" r="65%">
              <stop offset="0%" stopColor="#000" stopOpacity="0" />
              <stop offset="68%" stopColor="#000" stopOpacity="0" />
              <stop offset="100%" stopColor="#000" stopOpacity="0.5" />
            </radialGradient>
            <radialGradient id="orbGloss" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#fff" stopOpacity="0.7" />
              <stop offset="60%" stopColor="#fff" stopOpacity="0" />
            </radialGradient>
          </defs>
          {[1, 2, 3].map(r => <circle key={r} className="onion-ring" pathLength={1} style={{ animationDelay: `${r * 60}ms` }} cx={C} cy={C} r={RING_R[r]} />)}
          {[1, 2, 3].map(r => { const lx = C + (RING_R[r] + 16) * Math.cos(-0.6); const ly = C + (RING_R[r] + 16) * Math.sin(-0.6); return <text key={r} className="onion-ring-label" x={lx} y={ly}>{RING_META[r - 1].label.split(' (')[0]}{RING_META[r - 1].derived ? ' · derived' : ''}</text> })}
          {ripple && ripple.waves.map(w => <g key={`${ripple.id}-${w.id}`}><circle className="onion-ripple-shadow" cx={w.cx} cy={w.cy} r={w.rMax} style={{ animationDuration: `${w.durMs}ms`, animationDelay: `${w.delayMs}ms` }} /><circle className="onion-ripple" cx={w.cx} cy={w.cy} r={w.rMax} style={{ animationDuration: `${w.durMs}ms`, animationDelay: `${w.delayMs}ms` }} /></g>)}
          {g.links.map((l, i) => { const a = pt(ref(l)); const b = pt(refTo(l)); return <line key={i} x1={a.x} y1={a.y} x2={b.x} y2={b.y} className="onion-link" style={{ animationDelay: `${150 + i * 15}ms` }} strokeDasharray={l.dashed || (l.fl === 1) ? '5 4' : undefined} /> })}
          <g className={`onion-core${isLit('core') ? ' is-hit' : ''}`} style={{ animationDelay: '80ms' }} tabIndex={0} {...hoverProps('core')}><title>Blast origin — hover to trace its ripple</title><circle className="node-disc" cx={C} cy={C} r={30} fill="var(--text)" stroke="var(--text)" strokeWidth={2} /><circle className="orb-shade" cx={C} cy={C} r={30} fill="url(#orbShade)" pointerEvents="none" /><circle className="orb-gloss" cx={(C) - 30 * 0.32} cy={(C) - 30 * 0.34} r={30 * 0.42} fill="url(#orbGloss)" pointerEvents="none" /><text className="onion-core-id" x={C} y={C - 2} textAnchor="middle">{short(g.core.device_id, 12)}</text><text className="onion-core-code" x={C} y={C + 13} textAnchor="middle">{g.core.vcode}</text><circle className="hit-halo" cx={C} cy={C} r={38} /></g>
          {g.rings[0].map((n, i) => { const p = pt(`0-${i}`); return <g key={n.id} className={`onion-node${isLit(`0-${i}`) ? ' is-hit' : ''}`} style={{ animationDelay: `${180 + i * 20}ms` }} tabIndex={0} {...hoverProps(`0-${i}`)}><title>{`${n.label} · ${n.sub} — hover to trace its ripple`}</title><circle className="node-disc" cx={p.x} cy={p.y} r={20} fill={n.sensitive ? 'var(--red)' : 'var(--surface3)'} stroke="var(--border-strong)" strokeWidth={2} /><circle className="orb-shade" cx={p.x} cy={p.y} r={20} fill="url(#orbShade)" pointerEvents="none" /><circle className="orb-gloss" cx={(p.x) - 20 * 0.32} cy={(p.y) - 20 * 0.34} r={20 * 0.42} fill="url(#orbGloss)" pointerEvents="none" /><text className="onion-node-label" x={p.x} y={p.y < C ? p.y - 30 : p.y + 34} textAnchor="middle">{short(n.label, 14)}</text><circle className="hit-halo" cx={p.x} cy={p.y} r={28} /></g> })}
          {g.rings[1].map((n, i) => { const p = pt(`1-${i}`); return <g key={n.id} className={`onion-node${isLit(`1-${i}`) ? ' is-hit' : ''}`} style={{ animationDelay: `${220 + i * 20}ms` }} tabIndex={0} {...hoverProps(`1-${i}`)}><title>{`${n.subnet} — hover to trace its ripple`}</title><circle className="node-disc" cx={p.x} cy={p.y} r={20} fill={n.internet ? 'var(--red)' : 'var(--surface2)'} stroke="var(--border-strong)" strokeWidth={2} /><circle className="orb-shade" cx={p.x} cy={p.y} r={20} fill="url(#orbShade)" pointerEvents="none" /><circle className="orb-gloss" cx={(p.x) - 20 * 0.32} cy={(p.y) - 20 * 0.34} r={20 * 0.42} fill="url(#orbGloss)" pointerEvents="none" /><text className="onion-node-sub" x={p.x} y={p.y < C ? p.y - 30 : p.y + 34} textAnchor="middle">{short(n.subnet, 18)}</text><circle className="hit-halo" cx={p.x} cy={p.y} r={28} /></g> })}
          {g.rings[2].map((n, i) => { const p = pt(`2-${i}`); const clickable = !!(n.device_id && deviceExists(topo, n.device_id)); return <g key={n.id} className={`onion-node${clickable ? ' is-clickable' : ''}${isLit(`2-${i}`) ? ' is-hit' : ''}`} style={{ animationDelay: `${260 + i * 20}ms` }} tabIndex={0} role={clickable ? 'button' : undefined} aria-label={clickable ? `Inspect ${n.label}` : undefined} onClick={clickable ? () => onInspect(n.device_id) : undefined} onKeyDown={clickable ? (e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onInspect(n.device_id); } }) : undefined} {...hoverProps(`2-${i}`)}><title>{`${n.label} · ${n.via} — hover to trace its ripple`}</title><circle className="node-disc" cx={p.x} cy={p.y} r={22} fill={color(n.pass_rate)} stroke={n.unresolved ? 'var(--accent)' : 'var(--text)'} strokeWidth={2} strokeDasharray={n.dashed ? '5 3' : undefined} /><circle className="orb-shade" cx={p.x} cy={p.y} r={22} fill="url(#orbShade)" pointerEvents="none" /><circle className="orb-gloss" cx={(p.x) - 22 * 0.32} cy={(p.y) - 22 * 0.34} r={22 * 0.42} fill="url(#orbGloss)" pointerEvents="none" /><text className="onion-node-label" x={p.x} y={p.y < C ? p.y - 32 : p.y + 36} textAnchor="middle">{short(n.device_id || n.label, 14)}</text><circle className="hit-halo" cx={p.x} cy={p.y} r={30} /></g> })}
        </svg>
      </div>
      <RingOverflow ring={RING_META[0]} nodes={g.overflow.l1} render={n => <><code>{n.label}</code> · {n.sub}</>} />
      <RingOverflow ring={RING_META[1]} nodes={g.overflow.l2} render={n => <><code>{n.subnet}</code></>} />
      <RingOverflow ring={RING_META[2]} nodes={g.overflow.l3} render={n => <><code>{n.label}</code> · {n.via}</>} onSelect={onInspect} topo={topo} />
      <details className="evidence-disclosure onion-detail"><summary>Ring detail ({g.totals.l1.visible}/{g.totals.l1.total} exposures · {g.totals.l2.visible}/{g.totals.l2.total} subnets · {g.totals.l3.visible}/{g.totals.l3.total} peers)</summary>
        {g.rings[0].map(n => <p key={n.id}><strong>L1</strong> <code>{n.label}</code> · <span className="proto-tag">{n.protocol || 'protocol not recorded'}</span> · {n.sub}{n.rule ? ` · ${n.rule}` : ''}{n.sensitive ? ' · sensitive' : ''}</p>)}
        {g.rings[1].map(n => <p key={n.id}><strong>L2</strong> <code>{n.subnet}</code>{n.internet ? ' · internet-reachable, peers not enumerable' : ''}</p>)}
        {g.rings[2].map(n => <p key={n.id}><strong>L3</strong> <code>{n.label}</code> · <span className="proto-tag">{n.protocol || 'protocol not recorded'}</span> · {n.via}{n.unresolved ? ' · unresolved' : ''}{n.failed_controls && n.failed_controls.length ? ` · fails: ${n.failed_controls.join(', ')}` : ''}</p>)}
      </details>
    </>}
  </section>;
}

function deviceExists(topo, id) {
  return (topo.nodes || []).some(n => n.device_id === id);
}

function RingOverflow({ ring, nodes, render, onSelect, topo }) {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState('');
  if (!nodes || !nodes.length) return null;
  const shown = nodes.filter(n => !q.trim() || JSON.stringify(n).toLowerCase().includes(q.trim().toLowerCase()));
  return <details className="evidence-disclosure onion-overflow" open={open} onToggle={e => setOpen(e.target.open)}>
    <summary>+{nodes.length} more in {ring.label.toLowerCase()}{ring.derived ? ' (derived)' : ''}</summary>
    <label>Filter<input value={q} maxLength={64} onChange={e => setQ(e.target.value)} placeholder="filter hidden nodes" aria-label={`Filter hidden ${ring.label}`} /></label>
    <ul>{shown.map((n, i) => {
      const canSelect = !!(onSelect && n.device_id && topo && deviceExists(topo, n.device_id));
      return <li key={n.id || i}>{canSelect
        ? <button type="button" onClick={() => onSelect(n.device_id)}>{n.label || n.subnet} · {n.via || ''}</button>
        : <span>{render(n)}</span>}</li>;
    })}</ul>
    {shown.length === 0 && <p className="field-help">No hidden nodes match.</p>}
  </details>;
}
