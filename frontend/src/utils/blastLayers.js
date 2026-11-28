/**
 * Onion-layered blast radius computation (pure, UI-agnostic).
 * Consumes the GET /api/session/<name>/topology payload shape and produces
 * concentric rings for one (device, vcode) finding:
 *   core -> L1 exposed interfaces/rules -> L2 subnets -> L3 peer devices.
 * Never invents links: every ring entry traces to blast_paths, interface
 * subnets, subnet edges, or CDP/LLDP neighbor edges in the payload.
 */

export const RING_CAP = { l1: 12, l2: 8, l3: 14 };

/** Ring labels name the metric each ring actually represents.
 *  L3 peers are derived from subnet co-membership, never measured reachability. */
export const RING_META = [
  { key: 'exposures', label: 'Direct exposures (blast paths)', derived: false },
  { key: 'subnets', label: 'Reached subnets (blast chains)', derived: false },
  { key: 'peers', label: 'Co-subnet devices (derived)', derived: true },
];

function normPaths(raw) {
  if (!Array.isArray(raw)) return [];
  return raw.map(p => {
    if (typeof p === 'string') {
      return { interface: p, via: 'stored summary', effect: '', exposed_via: [], sensitive: false };
    }
    if (p && typeof p === 'object') {
      return {
        interface: p.interface || '',
        acl: p.acl || '',
        rule: p.rule || '',
        via: p.via || '',
        effect: p.effect || '',
        evidence: p.evidence || '',
        protocol: p.protocol || '',
        protocol_detail: p.protocol_detail || '',
        exposed_via: Array.isArray(p.exposed_via) ? p.exposed_via.map(String) : [],
        sensitive: p.sensitive === true,
      };
    }
    return null;
  }).filter(Boolean);
}

function subnetsOfPath(path, ifaceSubnet) {
  const out = [];
  for (const ev of path.exposed_via || []) {
    if (typeof ev === 'string' && ev.startsWith('subnet ')) {
      const sn = ev.slice('subnet '.length).trim();
      if (sn && !out.includes(sn)) out.push(sn);
    }
  }
  // interface-named path: resolve its own subnet from the device record
  const ifName = (path.interface || '').split(' (')[0];
  if (ifName && ifaceSubnet[ifName] && !out.includes(ifaceSubnet[ifName])) out.push(ifaceSubnet[ifName]);
  return out;
}

export function computeBlastLayers(topo, deviceId, vcode) {
  const vc = String(vcode || '').toUpperCase();
  const nodes = (topo && Array.isArray(topo.nodes)) ? topo.nodes : [];
  const edges = (topo && Array.isArray(topo.edges)) ? topo.edges : [];
  const device = nodes.find(n => n.device_id === deviceId);
  if (!device) return { error: `Unknown device: ${deviceId}`, state: 'unknown', core: null, rings: [[], [], []], links: [], totals: null, overflow: null, notice: '' };
  const core = {
    device_id: device.device_id,
    hostname: device.hostname || '',
    vendor: device.vendor || '',
    vcode: vc,
    failing: (device.failed_controls || []).includes(vc),
  };
  const emptyTotals = { l1: { visible: 0, total: 0 }, l2: { visible: 0, total: 0 }, l3: { visible: 0, total: 0 } };
  const emptyOverflow = { l1: [], l2: [], l3: [] };
  const empty = { core, state: 'ok', rings: [[], [], []], links: [], totals: emptyTotals, overflow: emptyOverflow, notice: '' };
  const paths = normPaths(topo && topo.blast_paths && topo.blast_paths[deviceId] && topo.blast_paths[deviceId][vc]);
  if (paths.length === 0) {
    const hasFails = (device.failed_controls || []).length > 0;
    return { ...empty,
      state: hasFails ? 'unavailable' : 'empty',
      notice: hasFails
        ? `Impact depth unavailable for ${deviceId} ${vc}: the finding needs live evidence or has no recorded exposure chain. This is not proof the network is safe.`
        : `${deviceId} has no failing controls — no blast origin is available.` };
  }
  const ifaceSubnet = {};
  for (const f of device.interfaces || []) {
    if (f && f.name && f.subnet) ifaceSubnet[f.name] = f.subnet;
  }
  // L1: direct exposures (full list kept for the overflow control)
  const fullL1 = paths.map((p, i) => ({
    id: `l1-${i}`,
    label: p.interface || p.acl || 'exposure',
    sub: p.via,
    protocol: p.protocol || '',
    protocol_detail: p.protocol_detail || '',
    rule: p.rule,
    sensitive: p.sensitive,
    kind: p.acl && !p.interface ? 'acl' : (/sg|security group/i.test(p.interface || '') ? 'sg' : 'interface'),
    subnets: subnetsOfPath(p, ifaceSubnet),
  }));
  const l1 = fullL1.slice(0, RING_CAP.l1);
  const truncatedL1 = paths.length - l1.length;
  // L2: unique subnets across ALL paths (overflow kept for the +N control)
  const seen = new Set();
  const fullL2 = [];
  for (const n of fullL1) {
    for (const sn of n.subnets) {
      if (seen.has(sn)) continue;
      seen.add(sn);
      fullL2.push({ id: `l2x-${fullL2.length}`, subnet: sn, internet: sn === '0.0.0.0/0' });
    }
  }
  const l2 = fullL2.slice(0, RING_CAP.l2).map((n, i) => ({ ...n, id: `l2-${i}` }));
  // L3: peers on those subnets + CDP/LLDP neighbors of the core device
  const totals = { l1: { visible: 0, total: paths.length }, l2: { visible: 0, total: 0 }, l3: { visible: 0, total: 0 } };
  const _allSubnets = new Set();
  paths.forEach(pp => subnetsOfPath(pp, ifaceSubnet).forEach(s => _allSubnets.add(s)));
  totals.l2.total = _allSubnets.size;
  const byId = new Map(nodes.map(n => [n.device_id, n]));
  const fullL3 = [];
  const l3Keys = new Set();
  const l3SeenAll = new Set();
  const pushPeer = (peer) => {
    const key = `dev:${peer.device_id || peer.label}`;
    if (l3Keys.has(key)) return;
    l3Keys.add(key);
    fullL3.push({ id: `l3x-${fullL3.length}`, ...peer });
  };
  const realSubnets = fullL2.filter(s => !s.internet).map(s => s.subnet);
  for (const ed of edges) {
    if (!ed || !ed.subnet || !realSubnets.includes(ed.subnet)) continue;
    const pair = [ed.a, ed.b].filter(Boolean);
    if (!pair.includes(deviceId)) continue;
    for (const peerId of pair) {
      if (peerId === deviceId) continue;
      l3SeenAll.add(`dev:${peerId}`);
      const pn = byId.get(peerId);
      pushPeer({
        device_id: peerId,
        label: peerId + (pn && pn.hostname ? ` (${pn.hostname})` : ''),
        via: `shares ${ed.subnet}`,
        protocol: ed.protocol || 'IPv4',
        protocol_detail: ed.protocol_detail || 'Shared subnet inferred from interface IP/mask',
        subnet: ed.subnet,
        unresolved: false,
        pass_rate: pn ? pn.pass_rate : -1,
        failed_controls: pn ? (pn.failed_controls || []) : [],
        dashed: false,
      });
    }
  }
  for (const ed of edges) {
    if (!ed || ed.subnet || !String(ed.via || '').startsWith('cdp/lldp')) continue;
    if (ed.a !== deviceId && ed.b !== deviceId) continue;
    const raw = ed.a === deviceId ? ed.b : ed.a;
    if (!raw) continue;
    l3SeenAll.add(`dev:${raw}`);
    const pn = byId.get(raw);
    pushPeer({
      device_id: pn ? raw : '',
      label: raw + (pn && pn.hostname ? ` (${pn.hostname})` : '') + (pn ? '' : ' (unresolved)'),
      via: String(ed.via || '').split(' (')[0],
      protocol: ed.protocol || 'CDP/LLDP',
      protocol_detail: ed.protocol_detail || 'Neighbor advertised in config text',
      subnet: '',
      unresolved: !pn,
      pass_rate: pn ? pn.pass_rate : -1,
      failed_controls: pn ? (pn.failed_controls || []) : [],
      dashed: true,
    });
  }
  const l3 = fullL3.slice(0, RING_CAP.l3).map((n, i) => ({ ...n, id: `l3-${i}` }));
  const extraPeers = fullL3.length - l3.length;
  totals.l1.visible = l1.length;
  totals.l2.visible = l2.length;
  totals.l3.visible = l3.length;
  totals.l3.total = fullL3.length;
  // links
  const links = [];
  l1.forEach((n, fi) => links.push({ fl: -1, fi: -1, tl: 0, ti: fi, dashed: false }));
  l1.forEach((n, fi) => {
    n.subnets.forEach(sn => {
      const ti = l2.findIndex(s => s.subnet === sn);
      if (ti >= 0) links.push({ fl: 0, fi, tl: 1, ti, dashed: false });
    });
  });
  l3.forEach((n, ti) => {
    if (n.subnet) {
      const fi = l2.findIndex(s => s.subnet === n.subnet);
      if (fi >= 0) { links.push({ fl: 1, fi, tl: 2, ti, dashed: false }); return; }
    }
    links.push({ fl: -1, fi: -1, tl: 2, ti, dashed: n.dashed === true });
  });
  totals.l1.visible = l1.length;
  totals.l2.visible = l2.length;
  totals.l3.visible = l3.length;
  const overflow = {
    l1: fullL1.slice(RING_CAP.l1),
    l2: fullL2.slice(RING_CAP.l2),
    l3: fullL3.slice(RING_CAP.l3),
  };
  let notice = '';
  if (truncatedL1 > 0) notice += `Showing ${l1.length} of ${paths.length} direct exposures. `;
  if (extraPeers > 0) notice += `+${extraPeers} more peers hidden. `;
  if (l2.some(s => s.internet)) notice += '0.0.0.0/0 means internet-reachable — no peer enumeration possible. ';
  notice += 'Config-inferred only; not a live reachability proof.';
  return { core, state: 'ok', rings: [l1, l2, l3], links, totals, overflow, notice: notice.trim() };
}

/* Hover ripple planner: pure, no DOM, no timers.
 * pos: {key: {x, y}} in SVG units. links: [{a, b}] undirected blast relations.
 * Returns waves (expanding rings) and hits (node keys + the ms at which the
 * ripple front reaches them). Only linked nodes ever light: the ripple is a
 * visual trace of computed relations, never a proximity guess. Affected nodes
 * re-emit once (secondary wave); nodes lit by secondary waves do not re-emit. */
export const RIPPLE_SPEED = 260; // svg px per second — slow traceable expand
export const RIPPLE_GAP = 160; // ms between a node lighting and re-emitting
export const RIPPLE_MAX_WAVES = 7;
export const RIPPLE_MAX_DUR = 2400; // ms — keeps ripple front synced with hit timing

export function computeRippleWaves(pos, links, originKey, opts = {}) {
  const speed = opts.speed || RIPPLE_SPEED;
  const gap = opts.gapMs == null ? RIPPLE_GAP : opts.gapMs;
  const maxWaves = opts.maxWaves || RIPPLE_MAX_WAVES;
  const P = k => pos && pos[k];
  if (!P(originKey)) return { waves: [], hits: [] };
  const adj = new Map();
  const link = (a, b) => {
    if (!P(a) || !P(b) || a === b) return;
    if (!adj.has(a)) adj.set(a, []);
    if (!adj.get(a).includes(b)) adj.get(a).push(b);
  };
  (links || []).forEach(l => { if (l) { link(l.a, l.b); link(l.b, l.a); } });
  const dist = (a, b) => Math.hypot(P(a).x - P(b).x, P(a).y - P(b).y);
  const lit = new Set([originKey]);
  const waves = [];
  const hits = [];
  const emit = (key, delayMs) => {
    const nbs = (adj.get(key) || []).filter(n => !lit.has(n));
    if (!nbs.length) return [];
    const ds = nbs.map(n => ({ n, d: dist(key, n) }));
    const rMax = Math.max(...ds.map(x => x.d));
    const durMs = Math.min(RIPPLE_MAX_DUR, Math.max(180, (rMax / speed) * 1000));
    waves.push({ id: `w${waves.length}`, key, cx: P(key).x, cy: P(key).y, rMax, delayMs, durMs });
    return ds;
  };
  const d0 = emit(originKey, 0);
  d0.forEach(({ n, d }) => {
    lit.add(n);
    hits.push({ key: n, atMs: Math.round(d / speed * 1000) });
  });
  for (const { n, d } of d0) {
    if (waves.length >= maxWaves) break;
    const at = (d / speed) * 1000 + gap;
    const d2 = emit(n, Math.round(at));
    d2.forEach(({ n: m, d: dd }) => {
      if (lit.has(m)) return;
      lit.add(m);
      hits.push({ key: m, atMs: Math.round(at + (dd / speed) * 1000) });
    });
  }
  hits.sort((a, b) => a.atMs - b.atMs);
  return { waves, hits };
}
