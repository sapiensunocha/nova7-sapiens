import * as SecureStore from 'expo-secure-store';

const SCAN_INDEX_KEY = 'nova7_scan_index';
const SCAN_PREFIX    = 'nova7_s_';
const QUEUE_KEY      = 'nova7_queue';
const MAX_SCANS      = 20;

// ── Scan cache ────────────────────────────────────────────────────────────────

export async function cacheScans(scans) {
  try {
    const toStore = scans.slice(0, MAX_SCANS).map(compactScan);
    const ids = toStore.map(s => s._cacheId);
    await SecureStore.setItemAsync(SCAN_INDEX_KEY, JSON.stringify(ids));
    await Promise.all(
      toStore.map(s => SecureStore.setItemAsync(SCAN_PREFIX + s._cacheId, JSON.stringify(s)))
    );
  } catch (_) {}
}

export async function cacheSingleScan(scan) {
  try {
    const compact = compactScan(scan);
    const indexStr = await SecureStore.getItemAsync(SCAN_INDEX_KEY);
    const index = indexStr ? JSON.parse(indexStr) : [];
    const newIndex = [compact._cacheId, ...index.filter(id => id !== compact._cacheId)].slice(0, MAX_SCANS);
    await SecureStore.setItemAsync(SCAN_INDEX_KEY, JSON.stringify(newIndex));
    await SecureStore.setItemAsync(SCAN_PREFIX + compact._cacheId, JSON.stringify(compact));
  } catch (_) {}
}

export async function getCachedScans() {
  try {
    const indexStr = await SecureStore.getItemAsync(SCAN_INDEX_KEY);
    if (!indexStr) return [];
    const index = JSON.parse(indexStr);
    const results = await Promise.all(
      index.map(async (id) => {
        const item = await SecureStore.getItemAsync(SCAN_PREFIX + id);
        return item ? JSON.parse(item) : null;
      })
    );
    return results.filter(Boolean);
  } catch (_) { return []; }
}

// ── Offline queue ─────────────────────────────────────────────────────────────

export async function addToQueue(item) {
  try {
    const existing = await getQueue();
    const updated = [...existing, { ...item, _queuedAt: Date.now() }];
    await SecureStore.setItemAsync(QUEUE_KEY, JSON.stringify(updated));
  } catch (_) {}
}

export async function getQueue() {
  try {
    const str = await SecureStore.getItemAsync(QUEUE_KEY);
    return str ? JSON.parse(str) : [];
  } catch (_) { return []; }
}

export async function clearQueue() {
  try { await SecureStore.deleteItemAsync(QUEUE_KEY); } catch (_) {}
}

export async function removeFromQueue(index) {
  try {
    const queue = await getQueue();
    queue.splice(index, 1);
    await SecureStore.setItemAsync(QUEUE_KEY, JSON.stringify(queue));
  } catch (_) {}
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function compactScan(scan) {
  const id = scan.id || `local_${scan.engine}_${Date.now()}`;
  const resultPreview = buildResultPreview(scan.result_data);
  return {
    _cacheId:      id,
    id:            scan.id,
    engine:        scan.engine,
    lat:           scan.lat,
    lng:           scan.lng,
    target_mineral: scan.target_mineral,
    scan_type:     scan.scan_type,
    created_at:    scan.created_at,
    result_data:   resultPreview,
    _cached:       true,
  };
}

function buildResultPreview(data) {
  if (!data) return {};
  try {
    const str = JSON.stringify(data);
    if (str.length <= 4000) return data;
    // Keep top-level scalar values + first section
    const preview = {};
    let size = 0;
    for (const [k, v] of Object.entries(data)) {
      if (size > 3000) break;
      if (typeof v !== 'object') {
        preview[k] = v;
        size += String(v).length;
      } else if (Array.isArray(v) && v.length > 0) {
        preview[k] = v.slice(0, 3);
        size += 200;
      } else if (v && typeof v === 'object') {
        preview[k] = Object.fromEntries(Object.entries(v).slice(0, 5));
        size += 300;
      }
    }
    preview._truncated = true;
    return preview;
  } catch (_) { return {}; }
}
