import assert from 'node:assert/strict'
import { test } from 'node:test'
import { deviceRole, sortDevices, layoutGraph, graphBounds, fitZoom, matchDevice, saveViewport, loadViewport, clearViewportCache, elbowPath, nodeBoxes, placeEdgeTag } from '../src/utils/topologyLayout.js'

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

test('elbow routes along the dominant axis with corner point', () => {
  const h = elbowPath({ x: 0, y: 0 }, { x: 100, y: 10 });
  assert.equal(h.horizontalFirst, true);
  assert.equal(h.d, 'M 0 0 H 100 V 10');
  assert.deepEqual(h.corner, { x: 100, y: 0 });
  const v = elbowPath({ x: 0, y: 0 }, { x: 10, y: 100 });
  assert.equal(v.horizontalFirst, false);
  assert.equal(v.d, 'M 0 0 V 100 H 10');
  assert.deepEqual(v.corner, { x: 0, y: 100 });
});

test('elbow ties prefer horizontal and handle zero length', () => {
  const t = elbowPath({ x: 5, y: 5 }, { x: 15, y: 15 });
  assert.equal(t.horizontalFirst, true);
  const z = elbowPath({ x: 3, y: 4 }, { x: 3, y: 4 });
  assert.equal(z.d, 'M 3 4 H 3 V 4');
  assert.deepEqual(z.corner, { x: 3, y: 4 });
});

test('placeEdgeTag prefers the default anchor in open space', () => {
  const t = placeEdgeTag({ x: 0, y: 0 }, { x: 200, y: 0 }, true, []);
  assert.deepEqual([t.x, t.y, t.anchor], [100, -8, 'middle']);
  const v = placeEdgeTag({ x: 0, y: 0 }, { x: 0, y: 200 }, false, []);
  assert.deepEqual([v.x, v.y, v.anchor], [12, 96, 'start']);
});

test('placeEdgeTag dodges node boxes and falls back gracefully', () => {
  const boxes = [{ x0: 90, y0: -20, x1: 110, y1: 20 }];
  const t = placeEdgeTag({ x: 0, y: 0 }, { x: 200, y: 0 }, true, boxes);
  assert.ok(!(t.x === 100 && t.y === -8), 'must not sit inside the node box');
  const allBlocked = [{ x0: -1000, y0: -1000, x1: 1000, y1: 1000 }];
  const f = placeEdgeTag({ x: 0, y: 0 }, { x: 200, y: 0 }, true, allBlocked);
  assert.deepEqual([f.x, f.y], [100, -8]);
  assert.deepEqual(nodeBoxes([{ device_id: 'a' }], { a: { x: 10, y: 20 } }), [{ x0: -26, y0: -16, x1: 46, y1: 84 }]);
  assert.deepEqual(nodeBoxes([{ device_id: 'a' }, { device_id: 'b' }], { a: { x: 0, y: 0 } }).length, 1);
});

test('parallel edges get separated label anchors', () => {
  const a = { x: 0, y: 0 }, end = { x: 200, y: 0 };
  const placed = [];
  const first = placeEdgeTag(a, end, true, [], placed);
  const second = placeEdgeTag(a, end, true, [], placed);
  assert.deepEqual([first.x, first.y], [100, -8]);
  assert.ok(second.x !== 100 || second.y !== -8, 'second tag must move');
  assert.equal(placed.length, 2);
});
