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
