import assert from 'node:assert/strict'
import { test } from 'node:test'
import { deviceRole, sortDevices, layoutGraph, graphBounds, fitZoom, matchDevice, saveViewport, loadViewport, clearViewportCache } from '../src/utils/topologyLayout.js'

test('role mapping assigns only what vendor evidence supports', () => {
  assert.equal(deviceRole('FortiOS'), 'firewall');
  assert.equal(deviceRole('PAN-OS'), 'firewall');
  assert.equal(deviceRole('SONiC'), 'switch');
  assert.equal(deviceRole('AWS'), 'cloud');
  assert.equal(deviceRole('Cisco'), 'generic');
  assert.equal(deviceRole('Juniper'), 'generic');
  assert.equal(deviceRole(''), 'generic');
  assert.equal(deviceRole(null), 'generic');
});

test('layout is deterministic and stable under reorder', () => {
  const a = layoutGraph(['r2', 'r1', 'fw1']);
  const b = layoutGraph(['fw1', 'r1', 'r2']);
  assert.deepEqual(a, b);
  // grid: 3 columns
  assert.deepEqual(a.fw1, { x: 170, y: 80 });
  assert.deepEqual(a.r1, { x: 380, y: 80 });
  assert.deepEqual(a.r2, { x: 590, y: 80 });
  const c = layoutGraph(['d', 'c', 'b', 'a']);
  assert.equal(c.a.y, 80);
  assert.equal(c.d.y, 80 + 132);
});

test('drag offsets live outside layout: grid ignores them', () => {
  const base = layoutGraph(['r1', 'r2']);
  const rendered = { x: base.r1.x + 40, y: base.r1.y - 10 };
  assert.deepEqual(layoutGraph(['r1', 'r2']).r1, base.r1);
  assert.deepEqual(rendered, { x: 210, y: 70 });
});

test('fitZoom clamps and ignores empty input', () => {
  assert.equal(fitZoom(720, 760, 1), 0.95);
  assert.equal(fitZoom(0, 760, 1), 1);
  assert.equal(fitZoom(720, 0, 1), 1);
  assert.equal(fitZoom(5000, 100, 1), 2);
  assert.equal(fitZoom(10, 1000, 1), 0.5);
});

test('search matches id, hostname, vendor; empty matches all', () => {
  const n = { device_id: 'fw1', hostname: 'FW1', vendor: 'FortiOS' };
  assert.equal(matchDevice(n, ''), true);
  assert.equal(matchDevice(n, 'fw'), true);
  assert.equal(matchDevice(n, 'FORTI'), true);
  assert.equal(matchDevice(n, 'cisco'), false);
});

test('sortDevices orders by stable id', () => {
  assert.deepEqual(sortDevices([{ device_id: 'b' }, { device_id: 'a' }]).map(n => n.device_id), ['a', 'b']);
});

test('viewport cache round-trips per session', () => {
  clearViewportCache();
  assert.equal(loadViewport('s'), null);
  saveViewport('s', { zoom: 1.5, onlyFailing: true });
  assert.deepEqual(loadViewport('s'), { zoom: 1.5, onlyFailing: true });
  saveViewport('s2', { zoom: 1 });
  assert.deepEqual(loadViewport('s'), { zoom: 1.5, onlyFailing: true });
});

test('graphBounds measures content', () => {
  assert.deepEqual(graphBounds({}), { w: 0, h: 0 });
  const b = graphBounds({ a: { x: 0, y: 0 }, b: { x: 100, y: 50 } });
  assert.deepEqual(b, { w: 100, h: 50 });
});
