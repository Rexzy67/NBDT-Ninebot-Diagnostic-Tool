// storage.js — Optional browser localStorage helpers for saved scooter sessions
// and recent devices (Web Bluetooth does not expose MAC addresses, so entries
// are keyed by device serial/advertised name).

const SESSIONS_KEY = "nbdt.sessions.v1";
const PREFS_KEY = "nbdt.prefs.v3";

function getStore(storage) {
  if (storage) return storage;
  try {
    return typeof localStorage !== "undefined" ? localStorage : null;
  } catch (_) {
    return null;
  }
}

function readJson(key, fallback, storage) {
  const s = getStore(storage);
  if (!s) return fallback;
  try {
    const raw = s.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch (_) {
    return fallback;
  }
}

function writeJson(key, value, storage) {
  const s = getStore(storage);
  if (!s) return false;
  try {
    s.setItem(key, JSON.stringify(value));
    return true;
  } catch (_) {
    return false;
  }
}

export function normalizeHex(hex) {
  return String(hex || "").replace(/[^0-9a-fA-F]/g, "").toLowerCase();
}

export function hexToBytes(hex) {
  const clean = normalizeHex(hex);
  if (!clean || clean.length % 2 !== 0) return null;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHexLocal(bytes) {
  return Array.from(bytes || [])
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function loadPrefs(storage) {
  const defaults = {
    protocol: "gen2",
    fragmentSize: 20,
    rememberPassword: true,
    autoAuth: true,
  };
  const saved = readJson(PREFS_KEY, {}, storage);
  return { ...defaults, ...(saved && typeof saved === "object" ? saved : {}) };
}

export function savePrefs(partial, storage) {
  const next = { ...loadPrefs(storage), ...partial };
  writeJson(PREFS_KEY, next, storage);
  return next;
}

export function listSessions(storage) {
  const map = readJson(SESSIONS_KEY, {}, storage);
  if (!map || typeof map !== "object") return [];
  return Object.entries(map)
    .map(([key, v]) => ({ key, ...v }))
    .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
}

export function loadSession(btName, storage) {
  if (!btName) return null;
  const map = readJson(SESSIONS_KEY, {}, storage);
  if (!map || typeof map !== "object") return null;
  const entry = map[btName];
  if (!entry || typeof entry !== "object") return null;
  return { key: btName, ...entry };
}

export function saveSession(btName, { passwordHex = null, sn = null, gen = "gen3", model = null, region = null, snPrefix = null } = {}, storage) {
  if (!btName) return false;
  const map = readJson(SESSIONS_KEY, {}, storage);
  const existing = map[btName] || {};
  map[btName] = {
    ...existing,
    btName,
    passwordHex: passwordHex !== null ? normalizeHex(passwordHex) : (existing.passwordHex || null),
    sn: sn ?? existing.sn ?? null,
    gen: gen || existing.gen || "gen3",
    model: model ?? existing.model ?? null,
    region: region ?? existing.region ?? null,
    snPrefix: snPrefix ?? existing.snPrefix ?? null,
    updatedAt: Date.now(),
  };
  return writeJson(SESSIONS_KEY, map, storage);
}

export function deleteSession(btName, storage) {
  const map = readJson(SESSIONS_KEY, {}, storage);
  if (!map || !Object.prototype.hasOwnProperty.call(map, btName)) return false;
  delete map[btName];
  return writeJson(SESSIONS_KEY, map, storage);
}

export function clearAllSessions(storage) {
  const s = getStore(storage);
  if (!s) return false;
  try {
    s.removeItem(SESSIONS_KEY);
    return true;
  } catch (_) {
    return false;
  }
}
