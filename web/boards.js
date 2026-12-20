// boards.js — X3 KickScooter board definitions and SN-prefix auto-detection.
//
// Supported models ONLY: Ninebot X3 generation (Max G3, ZT3 Pro, F3 / F3 Pro).
// E3 and other generations are intentionally not supported.

export const SUPPORTED_HW_IDS = Object.freeze(["256", "258", "259"]);

export const ALIASES = Object.freeze({
  zt3: "256",
  zt3pro: "256",
  g3: "258",
  maxg3: "258",
  g3plus: "258",
  f3: "259",
  f3pro: "259",
});

// Exact serial-number prefix map (first 4 characters) for supported X3 models.
export const SN_PREFIXES = Object.freeze({
  // Max G3 (HW 258)
  "1CGA": { hw: "258", model: "Max G3", region: "EU", speed: "25 km/h" },
  "1CGB": { hw: "258", model: "Max G3", region: "DE", speed: "20 km/h" },
  "1CGC": { hw: "258", model: "Max G3", region: "US", speed: "Standard (45 km/h)" },
  "1CGD": { hw: "258", model: "Max G3", region: "AUS", speed: "25 km/h (45 km/h)" },
  "1CGE": { hw: "258", model: "Max G3", region: "US", speed: "45 km/h" },
  "1CGI": { hw: "258", model: "Max G3", region: "EU?", speed: "25 km/h" },

  // ZT3 Pro (HW 256)
  "1K1D": { hw: "256", model: "ZT3 Pro", region: "DE", speed: "20 km/h" },
  "1K1E": { hw: "256", model: "ZT3 Pro", region: "EU", speed: "25 km/h" },
  "1K1I": { hw: "256", model: "ZT3 Pro", region: "Italy", speed: "25 km/h" },
  "1K1U": { hw: "256", model: "ZT3 Pro", region: "US", speed: "40 km/h" },
  "1K1Z": { hw: "256", model: "ZT3 Pro", region: "CN", speed: "32 km/h" },

  // F3 / F3 Pro (HW 259)
  "1EFA": { hw: "259", model: "F3 / F3 Pro", region: "CN", speed: "32 km/h" },
  "1EFB": { hw: "259", model: "F3 / F3 Pro", region: "US", speed: "32 km/h" },
  "1EFC": { hw: "259", model: "F3 / F3 Pro", region: "US", speed: "Standard (35 km/h)" },
  "1EFD": { hw: "259", model: "F3 / F3 Pro", region: "DE", speed: "20 km/h" },
  "1EFE": { hw: "259", model: "F3 / F3 Pro", region: "EU", speed: "25 km/h" },
});

// Built-in fallback board map (identical for Max G3, ZT3 Pro, F3 / F3 Pro) so
// auto-detection still resolves roles cleanly even if boards.json fails to load.
const FALLBACK_MODULES = Object.freeze({
  mcu: 2,
  ble: 4,
  bms2: 6,
  bms1: 7,
  vcu: 22,
  tft: 35,
});

const SUPPORTED_SET = new Set(SUPPORTED_HW_IDS);
let _cachedBoards = null;

function filterSupported(devices = {}) {
  const out = {};
  for (const [hw, entry] of Object.entries(devices)) {
    if (SUPPORTED_SET.has(String(hw))) out[String(hw)] = entry;
  }
  return out;
}

/**
 * Load supported X3 board definitions from ./boards.json (browser fetch).
 * Any non-X3 entries (e.g. E3) are filtered out.
 */
export async function loadBoards(url = "./boards.json") {
  if (_cachedBoards) return _cachedBoards;
  const resp = await fetch(url);
  if (!resp.ok) {
    throw new Error(`Failed to load boards.json (HTTP ${resp.status})`);
  }
  const data = await resp.json();
  _cachedBoards = filterSupported(data.devices || {});
  return _cachedBoards;
}

/**
 * Inject preloaded devices map (used by tests / Node without fetch).
 */
export function setBoardsCache(devices) {
  _cachedBoards = devices ? filterSupported(devices) : null;
}

/**
 * Match a supported X3 scooter by hardware id, alias, exact slug/name, or substring.
 * Returns { hw, entry } or null.
 */
export function findDevice(query, devices = _cachedBoards || {}) {
  const devs = filterSupported(devices);
  const q = String(query ?? "").trim().toLowerCase();
  if (!q) return null;

  if (Object.prototype.hasOwnProperty.call(devs, q)) {
    return { hw: q, entry: devs[q] };
  }
  const aliased = ALIASES[q];
  if (aliased && Object.prototype.hasOwnProperty.call(devs, aliased)) {
    return { hw: aliased, entry: devs[aliased] };
  }

  for (const [hw, d] of Object.entries(devs)) {
    const slug = (d.slug || "").toLowerCase();
    const name = (d.name || "").toLowerCase();
    if (q === slug || q === name) return { hw, entry: d };
  }
  for (const [hw, d] of Object.entries(devs)) {
    const slug = (d.slug || "").toLowerCase();
    const name = (d.name || "").toLowerCase();
    if (slug.includes(q) || name.includes(q)) return { hw, entry: d };
  }
  return null;
}

/**
 * Auto-detect a supported X3 scooter model, region, stock speed spec, and
 * resolved BLE board roles from a serial number (or BLE name containing the SN).
 * Returns null if the SN does not match any supported X3 prefix.
 */
export function matchModelBySn(snOrName, devices = _cachedBoards || {}) {
  const raw = String(snOrName ?? "").replace(/\0/g, "").trim().toUpperCase();
  if (raw.length < 4) return null;

  let matchedPrefix = null;
  const start4 = raw.slice(0, 4);
  if (Object.prototype.hasOwnProperty.call(SN_PREFIXES, start4)) {
    matchedPrefix = start4;
  } else {
    // Handle advertised names that wrap the SN with a separator (e.g. NB-1CGA...)
    for (const prefix of Object.keys(SN_PREFIXES)) {
      const idx = raw.indexOf(prefix);
      if (idx > 0 && /[^A-Z0-9]/.test(raw[idx - 1])) {
        matchedPrefix = prefix;
        break;
      }
    }
  }
  if (!matchedPrefix) return null;

  const meta = SN_PREFIXES[matchedPrefix];
  const entry = devices[meta.hw] || {
    name: `Segway ${meta.model}`,
    model: "scooter",
    modules: { ...FALLBACK_MODULES },
  };
  const roles = resolveRoles(entry.modules || FALLBACK_MODULES);
  return {
    prefix: matchedPrefix,
    hw: meta.hw,
    model: meta.model,
    region: meta.region,
    speed: meta.speed,
    entry,
    roles,
  };
}

/**
 * Map a device's raw module map to the logical roles nb-protocol.js uses.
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

export function listProfiles(devices = _cachedBoards || {}) {
  const devs = filterSupported(devices);
  return Object.entries(devs)
    .map(([hw, entry]) => ({
      hw,
      name: entry.name || `Device ${hw}`,
      model: entry.model || "scooter",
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

export function formatDetectedModel(match) {
  if (!match) return "Unknown / unsupported model";
  return `${match.model} — ${match.region} (${match.speed}) [SN ${match.prefix}, ID ${match.hw}]`;
}
