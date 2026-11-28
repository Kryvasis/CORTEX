import assert from 'node:assert/strict'
import { test } from 'node:test'
import { computeBlastLayers } from '../src/utils/blastLayers.js'

// Mirrors the live topology payload shape for r1/fw1/r2/j1/aws1.
const topo = {
  nodes: [
    { device_id: 'r1', vendor: 'Cisco', hostname: 'R1', pass_rate: 0, failed_controls: ['V-003', 'V-071'], interfaces: [{ name: 'Gi0/0', ip: '10.0.5.1', mask: '255.255.255.0', subnet: '10.0.5.0/24', allowaccess: [] }], acl_count: 2 },
    { device_id: 'r2', vendor: 'Cisco', hostname: 'R2', pass_rate: 100, failed_controls: [], interfaces: [{ name: 'Gi0/1', ip: '10.0.5.2', mask: '255.255.255.0', subnet: '10.0.5.0/24', allowaccess: [] }], acl_count: 0 },
    { device_id: 'fw1', vendor: 'FortiOS', hostname: 'FW1', pass_rate: 40, failed_controls: ['V-071'], interfaces: [{ name: 'port1', ip: '192.168.10.1', mask: '255.255.255.0', subnet: '192.168.10.0/24', allowaccess: ['ping', 'ssh', 'http', 'telnet'] }], acl_count: 0 },
    { device_id: 'j1', vendor: 'Juniper', hostname: 'J1', pass_rate: 20, failed_controls: ['V-071'], interfaces: [{ name: 'ge-0/0/0', ip: '10.9.0.1', mask: '255.255.255.0', subnet: '10.9.0.0/24', allowaccess: [] }], acl_count: 0 },
    { device_id: 'aws1', vendor: 'AWS', hostname: 'sg-demo', pass_rate: 0, failed_controls: ['V-108'], interfaces: [{ name: 'eni', ip: '10.0.5.9', mask: '', subnet: '10.0.5.0/24', allowaccess: [] }], acl_count: 0 },
  ],
  edges: [
    { a: 'r1', b: 'r2', subnet: '10.0.5.0/24', via: 'same-subnet from interface IP/mask (config evidence, not live LLDP)', protocol: 'IPv4', protocol_detail: 'Shared subnet inferred from interface IP/mask', members: ['r1:Gi0/0', 'r2:Gi0/1'] },
    { a: 'r1', b: 'fw1', subnet: '10.0.5.0/24', via: 'same-subnet from interface IP/mask (config evidence, not live LLDP)', protocol: 'IPv4', protocol_detail: 'Shared subnet inferred from interface IP/mask', members: ['r1:Gi0/0', 'fw1:port2'] },
    { a: 'r1', b: 'ghost', subnet: '', via: 'cdp/lldp neighbor Gi0/1 (config evidence)', protocol: 'Discovery (CDP/LLDP)', protocol_detail: 'Neighbor ghost advertised in config text', members: ['r1:Gi0/1'], unresolved: true },
  ],
  blast_paths: {
    r1: {
      'V-071': [
        { interface: 'Gi0/0', acl: '101', rule: 'permit tcp src=any any dst=eq telnet port=telnet', protocol: 'Telnet / TCP 23', protocol_detail: 'ACL 101 permit tcp port telnet', via: 'ACL permit', effect: 'V-071 reachable via 101', evidence: 'L19', exposed_via: ['Gi0/0', 'subnet 10.0.5.0/24'], sensitive: false },
        { interface: '(global VTY/service)', via: 'global VTY', effect: 'x', evidence: 'L11', exposed_via: ['management-plane'], sensitive: true },
      ],
    },
    fw1: {
      'V-071': [{ interface: 'port1', ip: '192.168.10.1', via: 'allowaccess ping,ssh,http,telnet', effect: 'V-071 exposed on port1', evidence: 'L9', exposed_via: ['port1 (192.168.10.1)', 'subnet 192.168.10.0/24'], sensitive: true }],
    },
    r2: { 'V-071': [] },
    aws1: {
      'V-108': [{ interface: 'sg-demo', acl: 'sg-demo', rule: 'JSON: 0.0.0.0/0 permits 23', via: 'SG ingress open to 0.0.0.0/0', effect: 'V-108 reachable', evidence: 'JSON', exposed_via: ['sg-demo', 'subnet 0.0.0.0/0'], sensitive: true }],
    },
  },
};

test('r1 V-071 builds core, exposures, subnet, peers', () => {
  const g = computeBlastLayers(topo, 'r1', 'V-071');
  assert.equal(g.error, undefined);
  assert.equal(g.core.device_id, 'r1');
  assert.equal(g.core.failing, true);
  assert.equal(g.rings[0].length, 2);
  assert.deepEqual(g.rings[1].map(s => s.subnet), ['10.0.5.0/24']);
  const peers = g.rings[2].map(p => p.device_id);
  assert.ok(peers.includes('r2'));
  assert.ok(peers.includes('fw1'));
  assert.ok(g.links.some(l => l.fl === -1 && l.tl === 0));
  assert.ok(g.links.some(l => l.fl === 1 && l.tl === 2));
  assert.equal(g.rings[0][0].protocol, 'Telnet / TCP 23');
  assert.ok(g.rings[2].every(p => p.protocol));
});

test('unresolved CDP neighbor appears dashed in L3', () => {
  const g = computeBlastLayers(topo, 'r1', 'V-071');
  const ghost = g.rings[2].find(p => p.label.startsWith('ghost'));
  assert.ok(ghost);
  assert.equal(ghost.unresolved, true);
  assert.ok(g.links.some(l => l.tl === 2 && l.dashed === true));
});

test('V-108 internet subnet flagged, no peers enumerated', () => {
  const g = computeBlastLayers(topo, 'aws1', 'V-108');
  assert.equal(g.rings[1].length, 1);
  assert.equal(g.rings[1][0].internet, true);
  assert.equal(g.rings[2].length, 0);
  assert.match(g.notice, /internet-reachable/);
});

test('empty paths keep core with honest notice', () => {
  const g = computeBlastLayers(topo, 'r2', 'V-071');
  assert.deepEqual(g.rings, [[], [], []]);
  assert.equal(g.core.device_id, 'r2');
  assert.match(g.notice, /No recorded blast path/);
});

test('unknown device errors', () => {
  assert.match(computeBlastLayers(topo, 'nope', 'V-071').error, /Unknown device/);
  assert.match(computeBlastLayers(null, 'r1', 'V-071').error, /Unknown device/);
});

test('blast_lite string arrays normalize', () => {
  const lite = { nodes: topo.nodes, edges: [], blast_paths: { j1: { 'V-071': ['ge-0/0/0'] } } };
  const g = computeBlastLayers(lite, 'j1', 'v-071');
  assert.equal(g.rings[0].length, 1);
  assert.equal(g.rings[0][0].label, 'ge-0/0/0');
  assert.deepEqual(g.rings[1].map(s => s.subnet), ['10.9.0.0/24']);
});

test('long path lists are capped, not dropped silently', () => {
  const many = Array.from({ length: 30 }, (_, i) => ({ interface: `if${i}`, via: 'x', exposed_via: ['subnet 10.0.5.0/24'] }));
  const big = { nodes: topo.nodes, edges: topo.edges, blast_paths: { r1: { 'V-071': many } } };
  const g = computeBlastLayers(big, 'r1', 'V-071');
  assert.equal(g.rings[0].length, 12);
  assert.match(g.notice, /Showing 12 of 30/);
});
