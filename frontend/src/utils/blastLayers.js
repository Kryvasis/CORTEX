/**
 * Onion-layered blast radius computation (pure, UI-agnostic).
 * Consumes the GET /api/session/<name>/topology payload shape and produces
 * concentric rings for one (device, vcode) finding:
 *   core -> L1 exposed interfaces/rules -> L2 subnets -> L3 peer devices.
 * Never invents links: every ring entry traces to blast_paths, interface
 * subnets, subnet edges, or CDP/LLDP neighbor edges in the payload.
 */

export const RING_CAP = { l1: 12, l2: 8, l3: 14 };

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
  if (!device) return { error: `Unknown device: ${deviceId}` };
  const core = {
    device_id: device.device_id,
    hostname: device.hostname || '',
    vendor: device.vendor || '',
    vcode: vc,
    failing: (device.failed_controls || []).includes(vc),
  };
  const empty = { core, rings: [[], [], []], links: [], notice: '' };
  const paths = normPaths(topo && topo.blast_paths && topo.blast_paths[deviceId] && topo.blast_paths[deviceId][vc]);
  if (paths.length === 0) {
    return { ...empty, notice: `No recorded blast path for ${deviceId} ${vc} — nothing failed through a known exposure, or the finding needs live evidence.` };
  }
  const ifaceSubnet = {};
  for (const f of device.interfaces || []) {
    if (f && f.name && f.subnet) ifaceSubnet[f.name] = f.subnet;
  }
  // L1: direct exposures
  const l1 = paths.slice(0, RING_CAP.l1).map((p, i) => ({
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
  const truncatedL1 = paths.length - l1.length;
  // L2: unique subnets
  const seen = new Set();
  const l2 = [];
  for (const n of l1) {
    for (const sn of n.subnets) {
      if (seen.has(sn) || l2.length >= RING_CAP.l2) continue;
      seen.add(sn);
      l2.push({ id: `l2-${l2.length}`, subnet: sn, internet: sn === '0.0.0.0/0' });
    }
  }
  // L3: peers on those subnets + CDP/LLDP neighbors of the core device
  const byId = new Map(nodes.map(n => [n.device_id, n]));
  const l3 = [];
  const l3Keys = new Set();
  const pushPeer = (peer) => {
    const key = `dev:${peer.device_id || peer.label}`;
    if (l3Keys.has(key)) return true; // duplicate, not hidden
    if (l3.length >= RING_CAP.l3) return false; // genuinely capped
    l3Keys.add(key);
    l3.push({ id: `l3-${l3.length}`, ...peer });
    return true;
  };
  let extraPeers = 0;
  const realSubnets = l2.filter(s => !s.internet).map(s => s.subnet);
  for (const ed of edges) {
    if (!ed || !ed.subnet || !realSubnets.includes(ed.subnet)) continue;
    const pair = [ed.a, ed.b].filter(Boolean);
    if (!pair.includes(deviceId)) continue;
    for (const peerId of pair) {
      if (peerId === deviceId) continue;
      const pn = byId.get(peerId);
      if (!pushPeer({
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
      })) extraPeers++;
    }
  }
  for (const ed of edges) {
    if (!ed || ed.subnet || !String(ed.via || '').startsWith('cdp/lldp')) continue;
    if (ed.a !== deviceId && ed.b !== deviceId) continue;
    const raw = ed.a === deviceId ? ed.b : ed.a;
    if (!raw) continue;
    const pn = byId.get(raw);
    if (!pushPeer({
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
    })) extraPeers++;
  }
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
  let notice = '';
  if (truncatedL1 > 0) notice += `Showing ${l1.length} of ${paths.length} direct exposures. `;
  if (extraPeers > 0) notice += `+${extraPeers} more peers hidden. `;
  if (l2.some(s => s.internet)) notice += '0.0.0.0/0 means internet-reachable — no peer enumeration possible. ';
  notice += 'Config-inferred only; not a live reachability proof.';
  return { core, rings: [l1, l2, l3], links, notice: notice.trim() };
}
