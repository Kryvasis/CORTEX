/**
 * Pure layout + viewport helpers for the topology workspace.
 * No DOM, no React: deterministic placement, stable ordering, types.
 * Manual drag offsets and viewport zoom live outside this module;
 * layout() itself is a pure function of the sorted device list.
 */

export const COLS = 3;
export const COL_X = 210;
export const ROW_Y = 132;
export const ORIGIN_X = 170;
export const ORIGIN_Y = 80;

/** Role glyph assignment from vendor family only. Cisco/Juniper/AWS stay
 *  generic: the product knows no device role for them. */
export function deviceRole(vendor) {
  const v = String(vendor || '').toLowerCase();
  if (v.includes('forti') || v.includes('pan-os') || v.includes('palo')) return 'firewall';
  if (v.includes('sonic')) return 'switch';
  if (v.includes('aws') || v.includes('cloud')) return 'cloud';
  return 'generic';
}

export function sortDevices(nodes) {
  return [...nodes].sort((a, b) => String(a.device_id).localeCompare(String(b.device_id)));
}

/** Deterministic grid placement keyed by stable device_id. */
export function layoutGraph(deviceIds) {
  const sorted = [...deviceIds].sort();
  const pos = {};
  sorted.forEach((id, i) => {
    pos[id] = { x: ORIGIN_X + (i % COLS) * COL_X, y: ORIGIN_Y + Math.floor(i / COLS) * ROW_Y };
  });
  return pos;
}

export function graphBounds(pos) {
  const pts = Object.values(pos);
  if (!pts.length) return { w: 0, h: 0 };
  const xs = pts.map(p => p.x);
  const ys = pts.map(p => p.y);
  return { w: Math.max(...xs) - Math.min(...xs), h: Math.max(...ys) - Math.min(...ys) };
}

/** Zoom factor that fits content width into the container. Pure. */
export function fitZoom(containerWidth, contentWidth, current) {
  if (!containerWidth || !contentWidth) return current;
  const z = containerWidth / contentWidth;
  return Math.min(2, Math.max(0.5, Math.round(z * 100) / 100));
}

export function matchDevice(node, query) {
  const q = String(query || '').trim().toLowerCase();
  if (!q) return true;
  return [node.device_id, node.hostname, node.vendor]
    .filter(Boolean).some(s => String(s).toLowerCase().includes(q));
}

/** In-memory viewport cache so remounts restore zoom/filter/scroll. */
const viewportCache = new Map();
export function saveViewport(session, state) {
  if (session) viewportCache.set(session, { ...state });
}
export function loadViewport(session) {
  return viewportCache.get(session) || null;
}
export function clearViewportCache() { viewportCache.clear(); }

/** Orthogonal elbow routing between two points. Routes along the dominant
 * axis first so links read as clean horizontal/vertical segments. */
export function elbowPath(a, b) {
  const ax = a.x, ay = a.y, bx = b.x, by = b.y;
  const horizontalFirst = Math.abs(bx - ax) >= Math.abs(ay - by);
  const d = horizontalFirst
    ? `M ${ax} ${ay} H ${bx} V ${by}`
    : `M ${ax} ${ay} V ${by} H ${bx}`;
  return { d, corner: horizontalFirst ? { x: bx, y: ay } : { x: ax, y: by }, horizontalFirst };
}

/** Label boxes for node glyphs + captions (for edge-tag collision checks). */
export function nodeBoxes(nodes, posById) {
  const boxes = [];
  for (const n of nodes) {
    const p = posById[n.device_id];
    if (!p) continue;
    boxes.push({ x0: p.x - 36, y0: p.y - 36, x1: p.x + 36, y1: p.y + 64 });
  }
  return boxes;
}

/**
 * Pick a label anchor for an elbow edge that avoids node boxes and
 * already-placed labels (parallel edges share geometry, so their tags
 * would otherwise stack). Falls back to the default (halo keeps it legible).
 */
export function placeEdgeTag(a, end, horizontalFirst, boxes, placed) {
  const mx = (a.x + end.x) / 2, my = (a.y + end.y) / 2;
  const cands = horizontalFirst
    ? [{ x: mx, y: my - 8, anchor: 'middle' }, { x: mx, y: my + 22, anchor: 'middle' },
       { x: (a.x * 3 + end.x) / 4, y: my - 8, anchor: 'middle' }, { x: (a.x + end.x * 3) / 4, y: my - 8, anchor: 'middle' },
       { x: mx + 14, y: my, anchor: 'start' }]
    : [{ x: mx + 12, y: my - 4, anchor: 'start' }, { x: mx - 12, y: my - 4, anchor: 'end' },
       { x: mx + 12, y: (a.y * 3 + end.y) / 4, anchor: 'start' }, { x: mx + 12, y: (a.y + end.y * 3) / 4, anchor: 'start' },
       { x: mx, y: my - 8, anchor: 'middle' }];
  const hit = (x, y) => (boxes || []).some(b => x >= b.x0 - 6 && x <= b.x1 + 6 && y >= b.y0 - 6 && y <= b.y1 + 6);
  const clash = (x, y) => (placed || []).some(p => Math.abs(p.x - x) < 52 && Math.abs(p.y - y) < 16);
  for (const c of cands) if (!hit(c.x, c.y) && !clash(c.x, c.y)) { if (placed) placed.push(c); return c; }
  const fb = cands[0];
  if (placed) placed.push(fb);
  return fb;
}
