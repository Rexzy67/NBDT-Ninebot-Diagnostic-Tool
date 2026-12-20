// boards.js — Per-device BLE board (module) address resolution.
//
// Direct JS port of backend/vendor/boards.py. Different Segway/Ninebot models
// place the same logical role on different BLE board IDs (e.g. vehicle control
// is `ecu` 0x09 on the E125S, `vcu` 0x16 on GT3/ZT3/G3, and `ctrl` 0x20 on
// classic KickScooters). boards.json contains the module-name -> board-ID maps.

export const ALIASES = Object.freeze({
  e125s: "66",
  e150s: "4102",
  e250s: "4102",
  gt3: "257",
  supergt3: "257",
  "superscooter-gt3": "257",
  zt3: "256",
  zt3pro: "256",
  g3: "258",
  maxg3: "258",
  g3plus: "258",
});

let _cachedBoards = null;

/**
 * Load board definitions from ./boards.json (browser fetch).
 * Returns the `devices` map keyed by hardware id string.
 */
export async function loadBoards(url = "./boards.json") {
  if (_cachedBoards) return _cachedBoards;
  const resp = await fetch(url);
  if (!resp.ok) {
    throw new Error(`Failed to load boards.json (HTTP ${resp.status})`);
  }
  const data = await resp.json();
  _cachedBoards = data.devices || {};
  return _cachedBoards;
}

/**
 * Inject preloaded devices map (handy for tests / Node without fetch).
 */
export function setBoardsCache(devices) {
  _cachedBoards = devices || null;
}

/**
 * Match a device by hardware id, alias, exact slug/name, or substring.
 * Returns { hw, entry } or null.
 */
export function findDevice(query, devices = _cachedBoards || {}) {
  const q = String(query ?? "").trim().toLowerCase();
  if (!q) return null;

  if (Object.prototype.hasOwnProperty.call(devices, q)) {
    return { hw: q, entry: devices[q] };
  }
  const aliased = ALIASES[q];
  if (aliased && Object.prototype.hasOwnProperty.call(devices, aliased)) {
    return { hw: aliased, entry: devices[aliased] };
  }

  for (const [hw, d] of Object.entries(devices)) {
    const slug = (d.slug || "").toLowerCase();
    const name = (d.name || "").toLowerCase();
    if (q === slug || q === name) return { hw, entry: d };
  }
  for (const [hw, d] of Object.entries(devices)) {
    const slug = (d.slug || "").toLowerCase();
    const name = (d.name || "").toLowerCase();
    if (slug.includes(q) || name.includes(q)) return { hw, entry: d };
  }
  return null;
}

/**
 * Map a device's raw module map to the logical roles nb-protocol.js uses.
 * Only present roles are returned (missing ones keep the builder defaults).
 */
export function resolveRoles(modules = {}) {
  const g = (k) => (modules[k] != null ? modules[k] : undefined);
  const raw = {
    dis: g("dis") ?? g("dash") ?? g("tft"),
    ble: g("ble"),
    vcu: g("vcu") ?? g("ecu") ?? g("ctrl") ?? g("kit_ctrl"),
    mcu: g("mcu") ?? g("ctrl") ?? g("driver"),
    bms1: g("bms1") ?? g("bms"),
    bms2: g("bms2"),
    hep: g("hep"),
  };
  const out = {};
  for (const [k, v] of Object.entries(raw)) {
    if (v !== undefined) out[k] = v;
  }
  return out;
}

/**
 * Return scooter/motor/ebike profiles sorted by display name for dropdowns.
 */
export function listProfiles(devices = _cachedBoards || {}, { models = null } = {}) {
  const allowed = models ? new Set(models) : null;
  return Object.entries(devices)
    .filter(([, d]) => !allowed || allowed.has(d.model))
    .map(([hw, entry]) => ({
      hw,
      name: entry.name || `Device ${hw}`,
      model: entry.model || "other",
      slug: entry.slug || "",
      roles: resolveRoles(entry.modules || {}),
    }))
    .sort((a, b) => a.name.localeCompare(b.name));
}

export function fmtHex(n) {
  return "0x" + Number(n).toString(16).padStart(2, "0").toUpperCase();
}

export function describeRoles(roles = {}) {
  return Object.entries(roles)
    .map(([k, v]) => `${k}=${fmtHex(v)}`)
    .join(", ");
}

export function describe(entry, roles) {
  const mods = Object.entries(entry.modules || {})
    .sort((a, b) => a[1] - b[1])
    .map(([k, v]) => `${k}=${fmtHex(v)}`)
    .join(", ");
  const roleStr = Object.entries(roles)
    .map(([k, v]) => `${k}->${fmtHex(v)}`)
    .join(", ");
  return `${entry.name} (modules: ${mods})\n  roles: ${roleStr}`;
}
