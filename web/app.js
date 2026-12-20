// app.js — UI wiring for the NBDT Web Bluetooth build. No build step.

import { ScooterClient, webBluetoothSupported } from "./ble.js";
import { loadBoards, describeRoles, formatDetectedModel } from "./boards.js";
import { DEFAULT_BOARDS, getBoards } from "./nb-protocol.js";
import {
  loadPrefs, savePrefs, listSessions, loadSession, saveSession,
  deleteSession, clearAllSessions, hexToBytes, bytesToHexLocal,
} from "./storage.js";

const BUILD_VERSION = "2026.12.20-r10";
const $ = (id) => document.getElementById(id);
const el = {
  protocol: $("protocol"),
  detectedModel: $("detected-model"),
  boardRoles: $("board-roles"),
  autoAuth: $("auto-auth"),
  fragmentSize: $("fragment-size"),
  servicePref: $("service-pref"),
  writeMode: $("write-mode"),
  rememberPassword: $("remember-password"),
  manualPassword: $("manual-password"),
  savedSessions: $("saved-sessions"),
  btnClearSessions: $("btn-clear-sessions"),
  btnConnect: $("btn-connect"),
  btnConnectAny: $("btn-connect-any"),
  btnDisconnect: $("btn-disconnect"),
  btnAuth: $("btn-auth"),
  btnProbe: $("btn-probe"),
  btnForgetPwd: $("btn-forget-pwd"),
  btnInfo: $("btn-info"),
  btnTelemetry: $("btn-telemetry"),
  btnCopyLog: $("btn-copy-log"),
  btnClearLog: $("btn-clear-log"),
  btnCopyFrames: $("btn-copy-frames"),
  btnClearFrames: $("btn-clear-frames"),
  frameCount: $("frame-count"),
  connStatus: $("connection-status"),
  authStatus: $("auth-status"),
  errorArea: $("error-area"),
  infoArea: $("info-area"),
  telemetryArea: $("telemetry-area"),
  logArea: $("log-area"),
  frameArea: $("frame-area"),
  compatBanner: $("compat-banner"),
  promptBanner: $("prompt-banner"),
};

let boardsMap = {};
let frameCounter = 0;
let uiBusy = false;

const client = new ScooterClient({
  onDisconnected: () => {
    log("Scooter disconnected.", "warn");
    hidePrompt();
    updateDetectedModel(null, null);
    updateStatus();
  },
});

// ---------------------------------------------------------------------------
// Logging / status / banners / raw frame trace
// ---------------------------------------------------------------------------

function now() {
  return new Date().toLocaleTimeString();
}

function log(line, level = "info") {
  const span = document.createElement("span");
  span.className = "log-" + level;
  span.textContent = `[${now()}] ${line}\n`;
  el.logArea.appendChild(span);
  el.logArea.scrollTop = el.logArea.scrollHeight;
}

const MAX_FRAMES = 400;
function logFrame(ev) {
  frameCounter += 1;
  el.frameCount.textContent = String(frameCounter);
  const span = document.createElement("span");
  const bad = ev.rc != null && ev.rc !== 0;
  span.className = bad ? "frame-bad" : `frame-${ev.dir}`;
  const tag = ev.dir.toUpperCase().padEnd(7);
  const label = ev.label ? ` ${ev.label}` : "";
  const rc = ev.rc != null ? ` rc=${ev.rc}` : "";
  span.textContent = `[${now()}] ${tag}${label} (${ev.len}B${rc}): ${ev.hex}\n`;
  el.frameArea.appendChild(span);
  while (el.frameArea.childNodes.length > MAX_FRAMES) {
    el.frameArea.removeChild(el.frameArea.firstChild);
  }
  el.frameArea.scrollTop = el.frameArea.scrollHeight;
}

async function copyText(text, label) {
  if (!text.trim()) {
    log(`Nothing to copy (${label}).`, "warn");
    return;
  }
  try {
    await navigator.clipboard.writeText(text);
    log(`Copied ${label} to clipboard.`, "ok");
  } catch (_) {
    log(`Could not access clipboard for ${label}. Select and copy manually.`, "warn");
  }
}

function showError(msg) {
  el.errorArea.textContent = msg;
  el.errorArea.hidden = false;
}
function clearError() {
  el.errorArea.hidden = true;
  el.errorArea.textContent = "";
}
function showPrompt(msg) {
  el.promptBanner.textContent = "⚠ " + msg;
  el.promptBanner.hidden = false;
}
function hidePrompt() {
  el.promptBanner.hidden = true;
}

function handleError(e, ctx) {
  const msg = e && e.message ? e.message : String(e);
  if (e && (e.name === "NotFoundError" || e.name === "AbortError")) {
    log(`${ctx} canceled — no device selected.`, "warn");
    return;
  }
  log(`${ctx} failed: ${msg}`, "error");
  showError(msg);
}

function updateStatus() {
  const c = client;
  el.connStatus.textContent = c.connected
    ? `Connection: connected to ${c.btName || "device"} (${c.gen})`
    : "Connection: disconnected";
  el.authStatus.textContent = c.authenticated
    ? "Authentication: authenticated"
    : "Authentication: not authenticated";
  el.authStatus.style.color = c.authenticated ? "var(--ok)" : "";

  const supported = webBluetoothSupported() && window.isSecureContext;
  const busy = uiBusy || c.busy;
  el.btnConnect.disabled = !supported || c.connected || busy;
  el.btnConnectAny.disabled = !supported || c.connected || busy;
  el.btnDisconnect.disabled = !c.connected || busy;
  el.btnAuth.disabled = !c.connected || c.authenticated || busy;
  el.btnProbe.disabled = !c.connected || c.authenticated || busy;
  el.btnInfo.disabled = !c.connected || !c.authenticated || busy;
  el.btnTelemetry.disabled = !c.connected || !c.authenticated || busy;

  const saved = c.btName ? loadSession(c.btName) : null;
  el.btnForgetPwd.disabled = !saved || !saved.passwordHex || busy;
}

function setBusy(busy) {
  // Track UI busy separately from ScooterClient.busy — mutating client.busy
  // directly trips client._guardBusy() inside connect/authenticate/read*.
  uiBusy = Boolean(busy);
  updateStatus();
}

function checkCompat() {
  const issues = [];
  if (!window.isSecureContext) {
    issues.push(
      "This page is not a secure context. Web Bluetooth requires HTTPS — open the GitHub Pages URL (not a local file or http:// LAN address)."
    );
  }
  if (!webBluetoothSupported()) {
    issues.push(
      "Web Bluetooth is not supported in this browser. Use Chrome on Android, or desktop Chrome/Edge."
    );
  }
  if (issues.length) {
    el.compatBanner.hidden = false;
    el.compatBanner.className = "banner error";
    el.compatBanner.textContent = issues.join(" ");
  }
}

// ---------------------------------------------------------------------------
// Auto-detected model + board roles + saved sessions UI
// ---------------------------------------------------------------------------

function updateDetectedModel(match, source, prefix = null) {
  if (match) {
    el.detectedModel.textContent = `Detected model: ${formatDetectedModel(match)}`;
    el.detectedModel.style.color = "var(--ok)";
    el.boardRoles.textContent = `Roles (${match.model}): ${describeRoles(getBoards())}`;
  } else if (source === "handshake SN") {
    el.detectedModel.textContent = `Detected model: unsupported SN prefix '${prefix || "?"}' (X3 only: Max G3, ZT3 Pro, F3 / F3 Pro — E3 not supported)`;
    el.detectedModel.style.color = "var(--warn)";
    el.boardRoles.textContent = `Roles (X3 default): ${describeRoles(DEFAULT_BOARDS)}`;
  } else {
    el.detectedModel.textContent = "Detected model: waiting for connection (auto-detected from SN prefix)";
    el.detectedModel.style.color = "";
    el.boardRoles.textContent = `Roles (X3 default): ${describeRoles(DEFAULT_BOARDS)}`;
  }
}

async function initBoards() {
  try {
    boardsMap = await loadBoards("./boards.json");
    client.boardsMap = boardsMap;
    updateDetectedModel(null, null);
    log(`Loaded ${Object.keys(boardsMap).length} supported X3 board profiles (Max G3, ZT3 Pro, F3 / F3 Pro).`);
  } catch (e) {
    log(`Could not load boards.json (${e.message}) — using built-in X3 board layout.`, "warn");
  }
}

function renderSavedSessions() {
  const sessions = listSessions();
  if (!sessions.length) {
    el.savedSessions.className = "hint";
    el.savedSessions.textContent = "No saved scooters yet.";
    return;
  }
  el.savedSessions.className = "";
  el.savedSessions.innerHTML = "";
  for (const s of sessions) {
    const row = document.createElement("div");
    row.className = "session-item";
    const info = document.createElement("div");
    const title = document.createElement("div");
    const modelLabel = s.model ? ` — ${s.model}${s.region ? ` (${s.region})` : ""}` : "";
    title.textContent = `${s.btName}${modelLabel} (${s.gen || "gen3"})`;
    const meta = document.createElement("div");
    meta.className = "session-meta";
    const parts = [];
    if (s.sn) parts.push(`SN: ${s.sn}`);
    parts.push(s.passwordHex ? "password saved" : "no password");
    if (s.updatedAt) parts.push(new Date(s.updatedAt).toLocaleDateString());
    meta.textContent = parts.join(" · ");
    info.appendChild(title);
    info.appendChild(meta);

    const btn = document.createElement("button");
    btn.className = "small ghost";
    btn.type = "button";
    btn.textContent = "Forget";
    btn.addEventListener("click", () => {
      deleteSession(s.btName);
      renderSavedSessions();
      updateStatus();
      log(`Removed saved session for ${s.btName}.`);
    });
    row.appendChild(info);
    row.appendChild(btn);
    el.savedSessions.appendChild(row);
  }
}

// ---------------------------------------------------------------------------
// Event handler fed to the BLE client
// ---------------------------------------------------------------------------

function onEvent(ev) {
  switch (ev.type) {
    case "info": log(ev.msg); break;
    case "ok": log(ev.msg, "ok"); break;
    case "warn": log(ev.msg, "warn"); break;
    case "error": log(ev.msg, "error"); showError(ev.msg); break;
    case "prompt": showPrompt(ev.msg); log(ev.msg, "prompt"); break;
    case "progress": log(`Reading ${ev.field}…`); break;
    case "frame": logFrame(ev); break;
    case "model": updateDetectedModel(ev.match, ev.source, ev.prefix); break;
    case "password":
      if (el.rememberPassword.checked && client.btName && ev.password) {
        saveSession(client.btName, {
          passwordHex: bytesToHexLocal(ev.password),
          sn: ev.sn || null,
          gen: client.gen,
        });
        renderSavedSessions();
        log(`Saved accepted password for ${client.btName} to localStorage.`, "ok");
      }
      break;
    case "connected": log(`Connected to ${ev.btName} (${ev.gen}).`, "ok"); break;
    case "authenticated": log(`Authenticated. Serial: ${ev.serial}`, "ok"); break;
    default: break;
  }
}

// ---------------------------------------------------------------------------
// Info & telemetry rendering
// ---------------------------------------------------------------------------

function esc(s) {
  return String(s == null ? "?" : s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
}

function renderTable(rows) {
  return (
    "<table><tbody>" +
    rows.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`).join("") +
    "</tbody></table>"
  );
}

function renderInfo(info) {
  const id = info.identification || {};
  const rows = [
    ["Detected model", id.model],
    ["Region / SN prefix", id.region ? `${id.region} (${id.sn_prefix})` : null],
    ["Stock speed spec", id.stock_speed],
    ["Serial number", id.serial_number],
    ["VCU part number", id.ecu_part_number],
    ["MCU part number", id.mcu_part_number],
    ["Battery 1 serial", id.battery_serial],
    ["Display (TFT) version", id.display_version],
    ["VCU version", id.ecu_version],
    ["MCU version", id.mcu_version],
    ["BLE version", id.ble_version],
    ["BMS1 version", id.bms1_version],
    ["BMS2 version", id.bms2_version],
  ];
  el.infoArea.classList.remove("muted");
  el.infoArea.innerHTML = renderTable(rows);
  log("Information retrieved.", "ok");
}

function fmtNum(val, unit = "", digits = null) {
  if (val == null || !Number.isFinite(val)) return "?";
  const s = digits != null ? val.toFixed(digits) : String(val);
  return `${s}${unit}`;
}

function fmtHex16(val) {
  return val == null ? "?" : `0x${val.toString(16).padStart(4, "0").toUpperCase()}`;
}

function decodeMode(rBool2) {
  if (rBool2 == null) return "?";
  const modes = [[0x01, "ECO"], [0x02, "Coast"], [0x04, "Furious"], [0x08, "M1"], [0x10, "M2"]];
  const hit = modes.find(([m]) => rBool2 & m);
  return `${hit ? hit[1] : "none"} (${fmtHex16(rBool2)})`;
}

function renderTelemetry(t) {
  const rows = [
    ["Battery", fmtNum(t.battery, "%")],
    ["BMS SOC", fmtNum(t.bms_soc, "%")],
    ["BMS voltage", fmtNum(t.voltage_v, " V", 2)],
    ["BMS current", fmtNum(t.current_a, " A", 2)],
    ["Power draw", fmtNum(t.power_w, " W")],
    ["BMS cycles", fmtNum(t.bms_cycles)],
    ["Speed", fmtNum(t.speed_kmh, " km/h", 1)],
    ["Speed limit (Gear SR)", fmtNum(t.speed_limit_kmh, " km/h")],
    ["Max speed cap (Gear SR Max)", fmtNum(t.rated_speed_kmh, " km/h")],
    ["Remaining range", fmtNum(t.range_km, " km", 1)],
    ["Odometer", fmtNum(t.odometer_km, " km", 3)],
    ["Trip distance", fmtNum(t.trip_km, " km", 2)],
    ["Trip duration", fmtNum(t.trip_time_s, " s")],
    ["Controller temp", fmtNum(t.body_temp_c, " °C", 1)],
    ["Time to full", t.time_to_full == null ? "?" : (t.time_to_full === 65535 ? "N/A" : `${t.time_to_full} min`)],
    ["Gear mode", t.gear_mode == null ? "?" : String(t.gear_mode)],
    ["Error code", t.error_code == null ? "?" : String(t.error_code)],
    ["Warning code", t.warn_code == null ? "?" : String(t.warn_code)],
    ["Status flags (rBool)", fmtHex16(t.r_bool)],
  ];
  el.telemetryArea.hidden = false;
  el.telemetryArea.classList.remove("muted");
  el.telemetryArea.innerHTML = "<h3>Live telemetry (read-only)</h3>" + renderTable(rows);
  log("Telemetry retrieved.", "ok");
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

function clampFragment() {
  let v = parseInt(el.fragmentSize.value, 10);
  if (!Number.isFinite(v)) v = 20;
  v = Math.max(20, Math.min(512, v));
  el.fragmentSize.value = String(v);
  return v;
}

function getManualPasswordBytes() {
  let raw = el.manualPassword.value.trim();
  if (!raw) return null;
  // Support pasting segway://credentials?sn=...&pwd=<32hex> URI
  if (raw.startsWith("segway://")) {
    try {
      const url = new URL(raw);
      const pwdParam = url.searchParams.get("pwd");
      if (pwdParam) raw = pwdParam;
    } catch (_) {}
  }
  const bytes = hexToBytes(raw);
  if (!bytes || bytes.length !== 16) {
    throw new Error("Manual password must be 32 hex characters (16 bytes) or a segway://credentials?pwd=... URI.");
  }
  return bytes;
}

async function doConnect(acceptAll) {
  clearError();
  hidePrompt();
  setBusy(true);
  let connectedOk = false;
  try {
    const gen = el.protocol.value;
    const frag = clampFragment();
    client.fragmentSize = frag;
    client.servicePref = el.servicePref.value;
    client.writeMode = el.writeMode.value;
    savePrefs({ protocol: gen, fragmentSize: frag });

    log(acceptAll ? "Requesting any device…" : "Requesting scooter…");
    await client.request({ acceptAll });
    if (client.device) {
      log(`Picked BLE device: name="${client.device.name || "(none)"}" id="${client.device.id || "?"}"`);
    }
    await client.connect({ gen, boardsMap, onEvent });
    connectedOk = true;
    const saved = loadSession(client.btName);
    if (saved && saved.passwordHex) {
      log(`Found saved password for ${client.btName}.`, "info");
    }
    updateStatus();
  } catch (e) {
    handleError(e, "Connect");
  } finally {
    setBusy(false);
  }

  if (connectedOk && el.autoAuth.checked) {
    await doAuthenticate();
  }
}

async function doAuthenticate() {
  clearError();
  hidePrompt();
  setBusy(true);
  try {
    const manual = getManualPasswordBytes();
    const saved = client.btName ? loadSession(client.btName) : null;
    const storedPassword = manual || (saved && saved.passwordHex ? hexToBytes(saved.passwordHex) : null);
    if (manual) {
      log("Using manually entered 16-byte password.");
    } else if (storedPassword) {
      log(`Using saved password from localStorage for ${client.btName}.`);
    }

    const res = await client.authenticate({ storedPassword, onEvent });
    const m = res.detectedModel;
    const sessionMeta = {
      sn: res.serial,
      gen: client.gen,
      model: m ? m.model : null,
      region: m ? m.region : null,
      snPrefix: m ? m.prefix : null,
    };
    if (el.rememberPassword.checked && res.password) {
      saveSession(client.btName, {
        ...sessionMeta,
        passwordHex: bytesToHexLocal(res.password),
      });
      renderSavedSessions();
      log(`Saved session & password for ${client.btName} in localStorage.`, "ok");
    } else {
      saveSession(client.btName, sessionMeta);
      renderSavedSessions();
    }
    updateStatus();
  } catch (e) {
    handleError(e, "Authenticate");
  } finally {
    hidePrompt();
    setBusy(false);
  }
}

async function doProbe() {
  clearError();
  setBusy(true);
  try {
    await client.probeChannels({ onEvent });
  } catch (e) {
    handleError(e, "Probe");
  } finally {
    setBusy(false);
  }
}

async function doInfo() {
  clearError();
  setBusy(true);
  try {
    const info = await client.readIdentification({ onEvent });
    renderInfo(info);
  } catch (e) {
    handleError(e, "Information");
  } finally {
    setBusy(false);
  }
}

async function doTelemetry() {
  clearError();
  setBusy(true);
  try {
    const t = await client.readTelemetry({ onEvent });
    renderTelemetry(t);
  } catch (e) {
    handleError(e, "Telemetry");
  } finally {
    setBusy(false);
  }
}

async function doDisconnect() {
  try {
    await client.disconnect();
  } catch (_) {}
  log("Disconnected.", "ok");
  hidePrompt();
  updateDetectedModel(null, null);
  updateStatus();
}

function doForgetPassword() {
  if (!client.btName) return;
  deleteSession(client.btName);
  renderSavedSessions();
  updateStatus();
  log(`Forgot saved password for ${client.btName}.`, "ok");
}

// ---------------------------------------------------------------------------
// Init
// ---------------------------------------------------------------------------

const initialPrefs = loadPrefs();
el.protocol.value = initialPrefs.protocol === "gen3" ? "gen3" : "gen2";
el.fragmentSize.value = String(initialPrefs.fragmentSize || 20);
el.rememberPassword.checked = Boolean(initialPrefs.rememberPassword);
el.autoAuth.checked = initialPrefs.autoAuth !== false;

el.protocol.addEventListener("change", () => savePrefs({ protocol: el.protocol.value }));
el.fragmentSize.addEventListener("change", () => savePrefs({ fragmentSize: clampFragment() }));
el.rememberPassword.addEventListener("change", () => savePrefs({ rememberPassword: el.rememberPassword.checked }));
el.autoAuth.addEventListener("change", () => savePrefs({ autoAuth: el.autoAuth.checked }));

el.btnConnect.addEventListener("click", () => doConnect(false));
el.btnConnectAny.addEventListener("click", () => doConnect(true));
el.btnDisconnect.addEventListener("click", doDisconnect);
el.btnAuth.addEventListener("click", doAuthenticate);
el.btnProbe.addEventListener("click", doProbe);
el.btnForgetPwd.addEventListener("click", doForgetPassword);
el.btnInfo.addEventListener("click", doInfo);
el.btnTelemetry.addEventListener("click", doTelemetry);

el.btnClearSessions.addEventListener("click", () => {
  clearAllSessions();
  renderSavedSessions();
  updateStatus();
  log("Cleared all saved scooters.", "ok");
});
el.btnCopyLog.addEventListener("click", () => copyText(el.logArea.textContent, "event log"));
el.btnClearLog.addEventListener("click", () => { el.logArea.textContent = ""; });
el.btnCopyFrames.addEventListener("click", () => copyText(el.frameArea.textContent, "raw frames"));
el.btnClearFrames.addEventListener("click", () => {
  el.frameArea.textContent = "";
  frameCounter = 0;
  el.frameCount.textContent = "0";
});

checkCompat();
renderSavedSessions();
updateStatus();
initBoards();
log(`NBDT build ${BUILD_VERSION} ready. Tap “Connect scooter” — your X3 model will be auto-detected from its serial number.`);
