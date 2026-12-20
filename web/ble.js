// ble.js — Web Bluetooth transport + Ninebot Encryption2 handshake.
//
// Replaces the Python `bleak` transport in backend/vendor/segway_ble_client.py
// with the browser's Web Bluetooth GATT API. The handshake and frame logic are
// ported verbatim from segway_ble_client.handshake(); only the BLE I/O differs.

import { NbCrypto, FW_DATA, generatePassword, bytesToHex } from "./nb-crypto.js";
import {
  normGen, parseFrame, buildPreComm, buildSetPwd, buildAuth,
  CMD_PRE_COMM, CMD_SET_PWD, CMD_AUTH, CMD_READ_RESP,
  buildReadSn, buildReadEcuPn, buildReadDisVersion, buildReadMcuVersion,
  buildReadBleVersion, buildReadEcuVersion, buildReadBms1Version, buildReadBms2Version,
  buildReadMainPower, buildReadBattery, buildReadSpeedLive, buildReadLeftMileage,
  buildReadSpeedLimit, buildReadRatedSpeed, buildReadMileage, buildReadSingleMileage,
  buildReadRunningTime, buildReadPower, buildReadAlarm, buildReadTimeFull,
  buildReadBool, buildReadBool2, buildReadVoltage, buildReadCycleCount, buildReadBmsSoc,
  bytesToHexSpace, fmtVersion, setBoards, resetBoards, getBoards,
} from "./nb-protocol.js";
import { matchModelBySn, describeRoles, formatDetectedModel } from "./boards.js";

// ---------------------------------------------------------------------------
// GATT UUIDs
// ---------------------------------------------------------------------------

export const NB_SERVICE = "6e400001-0000-0000-006e-696e65626f74";
export const NB_WRITE = "6e400002-0000-0000-006e-696e65626f74";
export const NB_NOTIFY = "6e400004-0000-0000-006e-696e65626f74";

export const NORDIC_SERVICE = "6e400001-b5a3-f393-e0a9-e50e24dcca9e";
export const NORDIC_WRITE = "6e400002-b5a3-f393-e0a9-e50e24dcca9e";
export const NORDIC_NOTIFY = "6e400003-b5a3-f393-e0a9-e50e24dcca9e";

export const GENERIC_ACCESS = "00001800-0000-1000-8000-00805f9b34fb";
export const GATT_DEVICE_NAME = "00002a00-0000-1000-8000-00805f9b34fb";

const OPTIONAL_SERVICES = [NB_SERVICE, NORDIC_SERVICE, GENERIC_ACCESS];

// Ninebot/Segway manufacturer-specific company IDs (from segway_ble_client.py)
// in both byte orders.
export const NINEBOT_MFR_IDS = Object.freeze([20034, 20035, 16974, 16975]);

// Device picker filters — Web Bluetooth namePrefix matching is case-sensitive,
// so include X3 SN prefixes, common Ninebot/Segway prefixes, both service UUIDs,
// and Ninebot manufacturer IDs.
export const DEVICE_FILTERS_BASE = [
  { namePrefix: "1CG" },      // Max G3 SN prefix (e.g. 1CGBF2620C0838)
  { namePrefix: "1K1" },      // ZT3 Pro SN prefix
  { namePrefix: "1EF" },      // F3 / F3 Pro SN prefix
  { namePrefix: "S1D" },
  { namePrefix: "NB" },
  { namePrefix: "NINEBOT" },
  { namePrefix: "Ninebot" },
  { namePrefix: "SEGWAY" },
  { namePrefix: "Segway" },
  { namePrefix: "G3" },
  { namePrefix: "ZT3" },
  { namePrefix: "F3" },
  { services: [NB_SERVICE] },
  { services: [NORDIC_SERVICE] },
];

export const DEVICE_FILTERS = [
  ...DEVICE_FILTERS_BASE,
  ...NINEBOT_MFR_IDS.map((companyIdentifier) => ({
    manufacturerData: [{ companyIdentifier }],
  })),
];

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function asciiBytes(s) {
  return Uint8Array.from([...String(s)].map((c) => c.charCodeAt(0)));
}

export function decodeAscii(bytes) {
  let s = "";
  for (const b of bytes) if (b !== 0) s += String.fromCharCode(b);
  return s.trim();
}

function eq(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

// ---------------------------------------------------------------------------
// Web Bluetooth device selection
// ---------------------------------------------------------------------------

export function webBluetoothSupported() {
  return "bluetooth" in navigator;
}

export async function requestScooter({ acceptAll = false } = {}) {
  if (!webBluetoothSupported()) {
    throw new Error(
      "Web Bluetooth is not available. Use Chrome on Android (or desktop Chrome/Edge) over HTTPS."
    );
  }
  if (acceptAll) {
    return navigator.bluetooth.requestDevice({
      acceptAllDevices: true,
      optionalServices: OPTIONAL_SERVICES,
    });
  }
  try {
    return await navigator.bluetooth.requestDevice({
      filters: DEVICE_FILTERS,
      optionalServices: OPTIONAL_SERVICES,
    });
  } catch (e) {
    // Fallback for browsers that reject manufacturerData filters
    if (e && e.name === "TypeError") {
      return navigator.bluetooth.requestDevice({
        filters: DEVICE_FILTERS_BASE,
        optionalServices: OPTIONAL_SERVICES,
      });
    }
    throw e;
  }
}

// ---------------------------------------------------------------------------
// Characteristic discovery (port of find_characteristics)
// ---------------------------------------------------------------------------

export async function findCharacteristics(server, _gen, onEvent = () => {}) {
  // Always prefer Nordic UART first — real X3 hardware (Max G3 1CGBF2620C0838)
  // explicitly advertises 6e400001-b5a3-f393-e0a9-e50e24dcca9e while also
  // exposing the Ninebot Custom service (which ignores PRE_COMM).
  const order = [
    { svc: NORDIC_SERVICE, write: NORDIC_WRITE, notify: NORDIC_NOTIFY, label: "Nordic UART" },
    { svc: NB_SERVICE, write: NB_WRITE, notify: NB_NOTIFY, label: "Ninebot Custom" },
  ];

  for (const cand of order) {
    try {
      const svc = await server.getPrimaryService(cand.svc);
      let allChars = [];
      try {
        allChars = await svc.getCharacteristics();
        for (const ch of allChars) {
          const p = ch.properties || {};
          const flags = ["read", "write", "writeWithoutResponse", "notify", "indicate"]
            .filter((k) => p[k])
            .join(",");
          onEvent({ type: "info", msg: `  char ${ch.uuid} [${flags || "none"}]` });
        }
      } catch (_) {}
      const writeChar = await svc.getCharacteristic(cand.write);
      const notifyChar = await svc.getCharacteristic(cand.notify);
      const writeChars = allChars.filter((c) => c.properties && (c.properties.write || c.properties.writeWithoutResponse));
      const notifyChars = allChars.filter((c) => c.properties && (c.properties.notify || c.properties.indicate));
      return {
        writeChar,
        notifyChar,
        writeChars: writeChars.length ? writeChars : [writeChar],
        notifyChars: notifyChars.length ? notifyChars : [notifyChar],
        label: cand.label,
      };
    } catch (_) {
      /* service or characteristic not exposed; try the next candidate */
    }
  }
  throw new Error("No compatible BLE service found on this device.");
}

export async function readDeviceName(server) {
  try {
    const svc = await server.getPrimaryService(GENERIC_ACCESS);
    const chr = await svc.getCharacteristic(GATT_DEVICE_NAME);
    const dv = await chr.readValue();
    const bytes = new Uint8Array(dv.buffer, dv.byteOffset, dv.byteLength);
    return decodeAscii(bytes) || null;
  } catch (_) {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Transport — frame reassembly + fragmented writes (port of BleTransport)
// ---------------------------------------------------------------------------

export class WebBleTransport {
  constructor(notifyChar, writeChar, { fragmentSize = 20, writeMode = "auto", onEvent = () => {} } = {}) {
    this.notifyChar = notifyChar;
    this.writeChar = writeChar;
    this.fragmentSize = fragmentSize;
    this._onEvent = onEvent;
    this._rxBuffer = new Uint8Array(0);
    this._queue = [];
    this._waiters = [];
    this._closed = false;
    this._closeReason = null;
    this._handler = (e) => this._onNotify(e);
    // Web Bluetooth characteristic.properties is a BluetoothCharacteristicProperties
    // object with boolean flags (NOT an Array). Calling .includes() throws TypeError.
    const props = writeChar.properties || {};
    if (writeMode === "withResponse") {
      this._useWriteNoResponse = false;
    } else if (writeMode === "withoutResponse") {
      this._useWriteNoResponse = true;
    } else {
      this._useWriteNoResponse = Boolean(props.writeWithoutResponse);
    }
  }

  get writeMode() {
    return this._useWriteNoResponse ? "writeWithoutResponse" : "writeWithResponse";
  }

  async start() {
    this._closed = false;
    this._closeReason = null;
    await this.notifyChar.startNotifications();
    this.notifyChar.addEventListener("characteristicvaluechanged", this._handler);
  }

  close(reason = new Error("Transport closed")) {
    if (this._closed) return;
    this._closed = true;
    this._closeReason = reason;
    while (this._waiters.length) {
      this._waiters.shift().reject(reason);
    }
  }

  async stop() {
    this.close(new Error("Transport stopped"));
    try { this.notifyChar.removeEventListener("characteristicvaluechanged", this._handler); } catch (_) {}
    try { await this.notifyChar.stopNotifications(); } catch (_) {}
  }

  _onNotify(e) {
    if (this._closed) return;
    const dv = e.target.value;
    const data = new Uint8Array(dv.buffer, dv.byteOffset, dv.byteLength);
    this._onEvent({
      type: "frame",
      dir: "notify",
      hex: bytesToHexSpace(data),
      len: data.length,
    });
    const merged = new Uint8Array(this._rxBuffer.length + data.length);
    merged.set(this._rxBuffer, 0);
    merged.set(data, this._rxBuffer.length);
    this._rxBuffer = merged;
    this._tryExtractFrame();
  }

  _tryExtractFrame() {
    let buf = this._rxBuffer;
    while (buf.length >= 3) {
      let idx = -1;
      for (let i = 0; i < buf.length - 1; i++) {
        if (buf[i] === 0x5a && (buf[i + 1] === 0xa5 || buf[i + 1] === 0xb5)) { idx = i; break; }
      }
      if (idx < 0) {
        this._rxBuffer =
          buf.length && buf[buf.length - 1] === 0x5a ? buf.slice(-1) : new Uint8Array(0);
        return;
      }
      if (idx > 0) { buf = buf.slice(idx); this._rxBuffer = buf; }
      if (buf.length < 3) return;
      const total = buf[2] + 13;
      if (buf.length < total) return;
      const frame = buf.slice(0, total);
      this._rxBuffer = buf.slice(total);
      buf = this._rxBuffer;
      this._deliver(frame);
    }
  }

  _deliver(frame) {
    if (this._waiters.length) this._waiters.shift().resolve(frame);
    else this._queue.push(frame);
  }

  _flushQueue() {
    this._queue.length = 0;
  }

  async send(data) {
    if (this._closed) throw this._closeReason || new Error("Transport closed");
    const d = data;
    const fs = Math.max(20, this.fragmentSize || 20);
    this._onEvent({
      type: "frame",
      dir: "tx-wire",
      hex: bytesToHexSpace(d),
      len: d.length,
    });
    for (let off = 0; off < d.length; off += fs) {
      if (this._closed) throw this._closeReason || new Error("Transport closed");
      const chunk = d.subarray(off, off + fs);
      if (this._useWriteNoResponse) {
        await this.writeChar.writeValueWithoutResponse(chunk);
      } else if (typeof this.writeChar.writeValueWithResponse === "function") {
        await this.writeChar.writeValueWithResponse(chunk);
      } else {
        await this.writeChar.writeValue(chunk);
      }
      if (off + fs < d.length) await sleep(10);
    }
  }

  async recv(timeoutMs = 5000) {
    if (this._queue.length) return this._queue.shift();
    if (this._closed) throw this._closeReason || new Error("Transport closed");
    return new Promise((resolve, reject) => {
      const waiter = {
        resolve: (f) => { clearTimeout(timer); resolve(f); },
        reject: (err) => { clearTimeout(timer); reject(err); },
      };
      const timer = setTimeout(() => {
        const i = this._waiters.indexOf(waiter);
        if (i >= 0) this._waiters.splice(i, 1);
        reject(new Error(`No response within ${timeoutMs}ms`));
      }, timeoutMs);
      this._waiters.push(waiter);
    });
  }
}

// ---------------------------------------------------------------------------
// Encrypt → send → receive → decrypt one frame (port of send_and_recv)
// ---------------------------------------------------------------------------

export async function sendAndRecvFrame(transport, crypto, frame, timeoutMs = 1500, { onEvent = () => {} } = {}) {
  onEvent({
    type: "frame",
    dir: "tx",
    hex: bytesToHexSpace(frame),
    len: frame.length,
  });
  const encrypted = crypto.encrypt(frame);
  await transport.send(encrypted);
  const respEnc = await transport.recv(timeoutMs);
  const [plain, rc] = crypto.decrypt(respEnc);
  onEvent({
    type: "frame",
    dir: "rx",
    hex: bytesToHexSpace(plain),
    len: plain.length,
    rc,
  });
  if (rc !== 0) {
    onEvent({ type: "warn", msg: `Decrypt integrity mismatch (rc=${rc}): ${bytesToHexSpace(plain)}` });
  }
  return { frame: parseFrame(plain), rc, plain };
}

// ---------------------------------------------------------------------------
// Handshake — 3-phase Encryption2 (port of segway_ble_client.handshake)
// ---------------------------------------------------------------------------

export async function handshake(transport, crypto, btNameStr, gen = "gen2",
                                { storedPassword = null, onEvent = () => {} } = {}) {
  const btName = asciiBytes(btNameStr);
  const g = normGen(gen);
  const initialKey2 = g === "gen2" ? FW_DATA : null;

  // ── Phase 1: PRE_COMM ──
  onEvent({ type: "info", msg: `Phase 1: PRE_COMM (${g})` });
  crypto.resetSn();
  crypto.setKey(btName, initialKey2);

  const frame = buildPreComm(g);
  const preCommEnc = crypto.encrypt(frame);
  onEvent({ type: "info", msg: `  TX PRE_COMM (${preCommEnc.length}B): ${bytesToHexSpace(preCommEnc)}` });
  onEvent({ type: "frame", dir: "tx", hex: bytesToHexSpace(frame), len: frame.length, label: "PRE_COMM" });
  await transport.send(preCommEnc);

  const respEnc = await transport.recv(5000);
  const [respPlain, rc1] = crypto.decrypt(respEnc);
  onEvent({ type: "info", msg: `  RX PRE_COMM (${respEnc.length}B, rc=${rc1}): ${bytesToHexSpace(respPlain)}` });
  onEvent({
    type: "frame",
    dir: "rx",
    hex: bytesToHexSpace(respPlain),
    len: respPlain.length,
    rc: rc1,
    label: "PRE_COMM",
  });
  if (rc1 !== 0) {
    onEvent({ type: "warn", msg: `PRE_COMM decrypt checksum/tag mismatch (rc=${rc1})` });
  }

  if (eq(respPlain, frame)) {
    throw new Error(
      "Device echoed the PRE_COMM frame unchanged — it rejected the handshake. " +
      `Used device name '${btNameStr}' as key. Verify it matches the scooter's exact serial/advertised name, ` +
      "or the scooter may use V3Auth (newest models), which is not supported."
    );
  }
  const resp = parseFrame(respPlain);
  if (!resp || resp.cmd !== CMD_PRE_COMM) {
    throw new Error(`Invalid PRE_COMM response: ${bytesToHexSpace(respPlain)}`);
  }
  if (resp.data.length < 30) {
    throw new Error(`PRE_COMM data too short (${resp.data.length} bytes, expected >= 30)`);
  }

  const auth = resp.data.slice(0, 16);
  const sn = resp.data.slice(16, 30);
  const snStr = decodeAscii(sn);
  const hasStoredPwd = resp.index !== 0;
  onEvent({ type: "info", msg: `  auth: ${bytesToHex(auth)}` });
  onEvent({ type: "info", msg: `  sn:   ${snStr || bytesToHex(sn)}` });
  onEvent({ type: "info", msg: `  has_stored_pwd: ${hasStoredPwd}` });
  if (snStr) {
    onEvent({ type: "sn", sn: snStr });
  }

  crypto.setAuthParam(auth);
  crypto.startSn();

  // ── Phase 2: SET_PWD ──
  let password = storedPassword && storedPassword.length >= 16 ? storedPassword.subarray(0, 16) : null;
  if (password) {
    onEvent({ type: "info", msg: "Using stored/provided password (skipping SET_PWD button press)." });
  } else {
    if (hasStoredPwd) {
      onEvent({
        type: "warn",
        msg: "Scooter reports an existing paired password, but none is saved here. Attempting SET_PWD anyway (may fail without resetting/pairing or providing the hex password).",
      });
    }
    onEvent({ type: "info", msg: "Phase 2: SET_PWD" });
    crypto.setKey(btName, auth);
    password = generatePassword(auth); // 16 bytes; session password
    const pwdFrame = buildSetPwd(password, g);
    const deadline = Date.now() + 60000;
    let prompted = false;
    for (;;) {
      if (transport._closed) {
        throw transport._closeReason || new Error("SET_PWD aborted: scooter disconnected");
      }
      onEvent({ type: "frame", dir: "tx", hex: bytesToHexSpace(pwdFrame), len: pwdFrame.length, label: "SET_PWD" });
      await transport.send(crypto.encrypt(pwdFrame));
      let resp2 = null;
      try {
        const e2 = await transport.recv(1500);
        const [p2, rc2] = crypto.decrypt(e2);
        onEvent({
          type: "frame",
          dir: "rx",
          hex: bytesToHexSpace(p2),
          len: p2.length,
          rc: rc2,
          label: "SET_PWD",
        });
        onEvent({
          type: rc2 === 0 ? "info" : "warn",
          msg: `  RX SET_PWD (${e2.length}B, rc=${rc2}): ${bytesToHexSpace(p2)}`,
        });
        if (rc2 !== 0) {
          onEvent({ type: "warn", msg: `  RX SET_PWD raw wire: ${bytesToHexSpace(e2)}` });
          // Diagnostic: check whether the scooter replied using an alternate key
          const alts = [
            ["name+FW_DATA", btName, FW_DATA],
            ["password+auth", password, auth],
            ["name+null", btName, null],
          ];
          for (const [altLabel, ak1, ak2] of alts) {
            const probe = new NbCrypto(crypto.ecbInput);
            probe.setAuthParam(auth);
            probe.setKey(ak1, ak2);
            const [ap, arc] = probe.decrypt(e2);
            if (arc === 0) {
              onEvent({ type: "ok", msg: `  (decoded with ${altLabel}, rc=0): ${bytesToHexSpace(ap)}` });
              break;
            }
          }
          onEvent({ type: "warn", msg: `SET_PWD decrypt tag mismatch (rc=${rc2})` });
        }
        resp2 = parseFrame(p2);
      } catch (err) {
        if (transport._closed) throw err;
        /* timeout — keep retrying until button pressed */
      }
      if (resp2 && resp2.cmd !== CMD_SET_PWD) {
        throw new Error(`Invalid SET_PWD response (cmd=0x${resp2.cmd.toString(16)})`);
      }
      if (resp2 && resp2.index === 1) break;
      if (!prompted) {
        onEvent({ type: "prompt", msg: "Press the power button on the scooter" });
        prompted = true;
      }
      if (Date.now() > deadline) {
        throw new Error("SET_PWD: power button not pressed within 60s");
      }
      await sleep(500);
    }
    onEvent({ type: "info", msg: "Password accepted!" });
    onEvent({ type: "password", password, sn: snStr });
    onEvent({ type: "info", msg: `  password: ${bytesToHex(password)}` });
    await sleep(150);
  }

  // ── Phase 3: AUTH ──
  onEvent({ type: "info", msg: "Phase 3: AUTH" });
  const authFrame = buildAuth(sn, g);
  let resp3 = null;
  let lastRc = null;
  for (const [label, k1, k2] of [["password+auth", password, auth], ["name+auth", btName, auth]]) {
    crypto.setKey(k1, k2);
    const authEnc = crypto.encrypt(authFrame);
    onEvent({
      type: "info",
      msg: `  TX AUTH [${label}] (${authEnc.length}B): ${bytesToHexSpace(authEnc)}`,
    });
    onEvent({
      type: "frame",
      dir: "tx",
      hex: bytesToHexSpace(authFrame),
      len: authFrame.length,
      label: `AUTH (${label})`,
    });
    await transport.send(authEnc);
    let e3;
    try {
      e3 = await transport.recv(4000);
    } catch (err) {
      if (transport._closed) throw err;
      onEvent({ type: "warn", msg: `AUTH: no reply with key ${label}` });
      continue;
    }
    const [p3, rc3] = crypto.decrypt(e3);
    lastRc = rc3;
    onEvent({
      type: rc3 === 0 ? "info" : "warn",
      msg: `  RX AUTH [${label}] (${e3.length}B, rc=${rc3}): ${bytesToHexSpace(p3)}`,
    });
    onEvent({
      type: "frame",
      dir: "rx",
      hex: bytesToHexSpace(p3),
      len: p3.length,
      rc: rc3,
      label: `AUTH (${label})`,
    });
    const parsed = parseFrame(p3);
    if (rc3 !== 0 || !parsed || parsed.cmd !== CMD_AUTH) {
      onEvent({ type: "warn", msg: `AUTH: invalid/undecryptable reply with key ${label} (rc=${rc3})` });
      continue;
    }
    resp3 = parsed;
    break;
  }
  if (!resp3 || resp3.cmd !== CMD_AUTH) {
    const hint = storedPassword
      ? " (the saved password may be stale — clear it and re-pair)"
      : lastRc === 1
        ? " (decryption tag mismatch)"
        : "";
    throw new Error(`AUTH: no valid response with either key${hint}`);
  }
  if (resp3.index !== 1) {
    throw new Error(
      `AUTH rejected (index=${resp3.index}).` +
      (storedPassword ? " Clear the saved password and re-authenticate." : "")
    );
  }

  crypto.setKey(password, auth);
  onEvent({ type: "info", msg: "Authenticated!" });
  return { password, auth, sn, hasStoredPwd };
}

// ---------------------------------------------------------------------------
// ScooterClient — orchestration used by the UI
// ---------------------------------------------------------------------------

export class ScooterClient {
  constructor({ onDisconnected = null } = {}) {
    this.device = null;
    this.server = null;
    this.transport = null;
    this.crypto = null;
    this.gen = "gen2";
    this.btName = null;
    this.connected = false;
    this.authenticated = false;
    this.busy = false;
    this.fragmentSize = 64;
    this.writeMode = "auto";
    this.lastPassword = null;
    this.lastSn = null;
    this.boardRoles = null;
    this.detectedModel = null;
    this.boardsMap = null;
    this.writeChars = [];
    this.notifyChars = [];
    this.onDisconnected = onDisconnected;
    this._boundDisconnect = () => this._handleDisconnect();
  }

  async request({ acceptAll = false } = {}) {
    if (this.device) {
      try { this.device.removeEventListener("gattserverdisconnected", this._boundDisconnect); } catch (_) {}
    }
    this.device = await requestScooter({ acceptAll });
    this.device.addEventListener("gattserverdisconnected", this._boundDisconnect);
    return this.device;
  }

  _applyAutoBoard(snOrName, source, onEvent) {
    const match = matchModelBySn(snOrName, this.boardsMap || undefined);
    if (match) {
      resetBoards();
      setBoards(match.roles);
      this.boardRoles = { ...match.roles };
      this.detectedModel = match;
      onEvent({
        type: "info",
        msg: `Auto-detected ${formatDetectedModel(match)} from ${source}.`,
      });
      onEvent({
        type: "info",
        msg: `Board roles: ${describeRoles(getBoards())}`,
      });
      onEvent({ type: "model", match, source });
    } else if (source === "handshake SN") {
      this.detectedModel = null;
      this.boardRoles = null;
      const prefix = String(snOrName || "").replace(/\0/g, "").trim().toUpperCase().slice(0, 4) || "?";
      onEvent({
        type: "warn",
        msg: `Unrecognized SN prefix '${prefix}'. This app only supports Ninebot X3 models (Max G3, ZT3 Pro, F3 / F3 Pro) — E3 is not supported. Keeping default X3 board layout.`,
      });
      onEvent({ type: "model", match: null, source, prefix });
    }
    return match;
  }

  async connect({ gen = "gen2", boardsMap = null, onEvent = () => {} } = {}) {
    this._guardBusy();
    this.busy = true;
    try {
      if (!this.device) throw new Error("Select a scooter first");
      this.gen = normGen(gen);
      if (boardsMap) this.boardsMap = boardsMap;
      this.detectedModel = null;
      this.boardRoles = null;
      resetBoards();

      const label = this.device.name || this.device.id || "device";
      onEvent({ type: "info", msg: `Connecting to ${label} (${this.gen})...` });
      this.server = await this.device.gatt.connect();
      onEvent({ type: "info", msg: "GATT connected, discovering services..." });

      const { writeChar, notifyChar, writeChars, notifyChars, label: svcLabel } =
        await findCharacteristics(this.server, this.gen, onEvent);
      this.writeChars = writeChars || [writeChar];
      this.notifyChars = notifyChars || [notifyChar];
      this.transport = new WebBleTransport(notifyChar, writeChar, {
        fragmentSize: this.fragmentSize,
        writeMode: this.writeMode,
        onEvent,
      });
      onEvent({
        type: "info",
        msg: `Using ${svcLabel} service (${this.transport.writeMode}, fragment=${this.fragmentSize}B)`,
      });
      await this.transport.start();

      const advName = this.device.name || null;
      const gattName = await readDeviceName(this.server);
      if (advName && gattName && advName !== gattName) {
        onEvent({
          type: "warn",
          msg: `Advertised name '${advName}' differs from GATT Device Name '${gattName}' — using GATT name as key.`,
        });
      }
      const name = gattName || advName;
      if (!name) throw new Error("Could not read the device name (serial). Pick a device from the scan list.");
      this.btName = name;
      onEvent({ type: "info", msg: `Device name (encryption key): ${name}` });

      const initialMatch = this._applyAutoBoard(name, "device name", onEvent);
      if (!initialMatch) {
        onEvent({
          type: "info",
          msg: `Using default X3 board layout (${describeRoles(getBoards())}). Exact model will be auto-detected from the SN after PRE_COMM.`,
        });
      }

      const ecbInput = this.gen === "gen2" ? FW_DATA.subarray(0, 16) : new Uint8Array(16);
      this.crypto = new NbCrypto(ecbInput);

      this.connected = true;
      this.authenticated = false;
      this.lastPassword = null;
      this.lastSn = null;
      onEvent({ type: "connected", btName: this.btName, gen: this.gen });
      return { btName: this.btName, gen: this.gen, detectedModel: this.detectedModel };
    } catch (e) {
      await this.disconnect();
      throw e;
    } finally {
      this.busy = false;
    }
  }

  async authenticate({ storedPassword = null, onEvent = () => {} } = {}) {
    this._guardBusy();
    if (!this.connected) throw new Error("Not connected — connect to a scooter first");
    this.busy = true;
    try {
      onEvent({ type: "info", msg: "Starting Encryption2 handshake..." });
      const wrappedEvent = (ev) => {
        if (ev.type === "sn" && ev.sn) {
          this._applyAutoBoard(ev.sn, "handshake SN", onEvent);
        }
        onEvent(ev);
      };
      const attemptHandshake = async (genToTry) => {
        this.gen = genToTry;
        const ecbInput = genToTry === "gen2" ? FW_DATA.subarray(0, 16) : new Uint8Array(16);
        this.crypto = new NbCrypto(ecbInput);
        return handshake(this.transport, this.crypto, this.btName, genToTry, {
          storedPassword,
          onEvent: wrappedEvent,
        });
      };

      let result;
      try {
        result = await attemptHandshake(this.gen);
      } catch (e) {
        const msg = e && e.message ? e.message : String(e);
        const isPreCommTimeout = /No response within/i.test(msg) && !this.transport?._closed;
        if (isPreCommTimeout) {
          const altGen = this.gen === "gen3" ? "gen2" : "gen3";
          onEvent({
            type: "warn",
            msg: `No PRE_COMM reply with ${this.gen} — retrying once with ${altGen} framing...`,
          });
          result = await attemptHandshake(altGen);
        } else {
          throw e;
        }
      }
      const { password, sn, hasStoredPwd } = result;
      this.authenticated = true;
      this.lastPassword = password;
      this.lastSn = sn;
      const serial = decodeAscii(sn);
      onEvent({ type: "authenticated", serial, password, hasStoredPwd, detectedModel: this.detectedModel });
      return { serial, password, hasStoredPwd, detectedModel: this.detectedModel };
    } catch (e) {
      this.authenticated = false;
      throw e;
    } finally {
      this.busy = false;
    }
  }

  async _read(frame, { timeoutMs = 2500, retries = 1, field = "", onEvent = () => {} } = {}) {
    let lastErr = null;
    for (let attempt = 0; attempt <= retries; attempt++) {
      if (!this.connected || !this.transport || this.transport._closed) {
        throw new Error("Scooter disconnected");
      }
      try {
        const res = await sendAndRecvFrame(this.transport, this.crypto, frame, timeoutMs, { onEvent });
        if (res.rc !== 0) {
          onEvent({ type: "warn", msg: `${field || "Read"}: decrypt tag mismatch (rc=${res.rc})` });
          continue;
        }
        return res.frame;
      } catch (e) {
        lastErr = e;
        if (this.transport?._closed || !this.connected) throw e;
        if (attempt < retries) {
          onEvent({ type: "warn", msg: `${field || "Read"} timed out — retrying (${attempt + 1}/${retries})...` });
          await sleep(100);
        }
      }
    }
    if (lastErr) {
      onEvent({ type: "warn", msg: `${field || "Read"} unavailable: ${lastErr.message}` });
    }
    return null;
  }

  _makeReaders(onEvent) {
    const readBytes = async (frame, lenMin, field) => {
      onEvent({ type: "progress", field });
      const r = await this._read(frame, { field, onEvent });
      if (!r) return null;
      if (r.cmd !== CMD_READ_RESP) {
        onEvent({ type: "warn", msg: `${field}: unexpected cmd 0x${r.cmd.toString(16)}` });
        return null;
      }
      return r.data.length >= lenMin ? r.data : null;
    };
    const readU16 = async (frame, field) => {
      const d = await readBytes(frame, 2, field);
      return d ? d[0] | (d[1] << 8) : null;
    };
    const readI16 = async (frame, field) => {
      const v = await readU16(frame, field);
      if (v == null) return null;
      return v > 0x7fff ? v - 0x10000 : v;
    };
    const readU32 = async (frame, field) => {
      const d = await readBytes(frame, 4, field);
      if (!d) return null;
      return (d[0] | (d[1] << 8) | (d[2] << 16) | (d[3] << 24)) >>> 0;
    };
    return { readBytes, readU16, readI16, readU32 };
  }

  async readIdentification({ onEvent = () => {} } = {}) {
    this._guardBusy();
    if (!this.connected) throw new Error("Not connected — connect to a scooter first");
    if (!this.authenticated) throw new Error("Authenticate before retrieving scooter information");
    this.busy = true;
    try {
      const { readBytes, readU16 } = this._makeReaders(onEvent);

      const snData = await readBytes(buildReadSn(this.gen), 4, "Serial number");
      const ecuPn = await readBytes(buildReadEcuPn(this.gen), 4, "ECU part number");
      const disVer = await readU16(buildReadDisVersion(this.gen), "Display version");
      const mcuVer = await readU16(buildReadMcuVersion(this.gen), "MCU version");
      const bleVer = await readU16(buildReadBleVersion(this.gen), "BLE version");
      const ecuVer = await readU16(buildReadEcuVersion(this.gen), "ECU version");
      const bms1Ver = await readU16(buildReadBms1Version(this.gen), "BMS1 version");
      const bms2Ver = await readU16(buildReadBms2Version(this.gen), "BMS2 version");

      const serialNumber = snData ? decodeAscii(snData) : null;
      if (serialNumber) {
        this._applyAutoBoard(serialNumber, "DIS SN", onEvent);
      }
      const m = this.detectedModel;
      return {
        connection: { btName: this.btName, gen: this.gen },
        identification: {
          model: m ? m.model : null,
          region: m ? m.region : null,
          sn_prefix: m ? m.prefix : null,
          stock_speed: m ? m.speed : null,
          serial_number: serialNumber,
          ecu_part_number: ecuPn ? decodeAscii(ecuPn) : null,
          display_version: fmtVersion(disVer),
          mcu_version: fmtVersion(mcuVer),
          ble_version: fmtVersion(bleVer),
          ecu_version: fmtVersion(ecuVer),
          bms1_version: fmtVersion(bms1Ver),
          bms2_version: fmtVersion(bms2Ver),
        },
      };
    } finally {
      this.busy = false;
    }
  }

  async readTelemetry({ onEvent = () => {} } = {}) {
    this._guardBusy();
    if (!this.connected) throw new Error("Not connected — connect to a scooter first");
    if (!this.authenticated) throw new Error("Authenticate before reading telemetry");
    this.busy = true;
    try {
      const { readU16, readI16, readU32 } = this._makeReaders(onEvent);

      const mainPower = await readU16(buildReadMainPower(this.gen), "Main power");
      const battery = await readU16(buildReadBattery(this.gen), "Battery");
      const speed = await readU16(buildReadSpeedLive(this.gen), "Speed");
      const leftMileage = await readU16(buildReadLeftMileage(this.gen), "Remaining range");
      const speedLimit = await readU16(buildReadSpeedLimit(this.gen), "Speed limit");
      const ratedSpeed = await readU16(buildReadRatedSpeed(this.gen), "Rated max speed");
      const mileage = await readU32(buildReadMileage(this.gen), "Odometer");
      const singleMileage = await readU16(buildReadSingleMileage(this.gen), "Trip distance");
      const runningTime = await readU16(buildReadRunningTime(this.gen), "Trip duration");
      const power = await readI16(buildReadPower(this.gen), "Power draw");
      const alarm = await readU16(buildReadAlarm(this.gen), "Alarm flags");
      const timeFull = await readU16(buildReadTimeFull(this.gen), "Time to full");
      const rBool = await readU16(buildReadBool(this.gen), "Status flags");
      const rBool2 = await readU16(buildReadBool2(this.gen), "Riding mode");
      const voltage = await readU16(buildReadVoltage(this.gen), "BMS voltage");
      const bmsSoc = await readU16(buildReadBmsSoc(this.gen), "BMS SOC");
      const cycles = await readU16(buildReadCycleCount(this.gen), "BMS cycles");

      return {
        main_power: mainPower,
        battery,
        speed_kmh: speed != null ? speed * 0.1 : null,
        range_km: leftMileage != null ? leftMileage * 0.1 : null,
        speed_limit_kmh: speedLimit,
        rated_speed_kmh: ratedSpeed != null ? ratedSpeed * 0.1 : null,
        odometer_km: mileage != null ? mileage * 0.001 : null,
        trip_km: singleMileage != null ? singleMileage * 0.01 : null,
        trip_time_s: runningTime,
        power_w: power,
        alarm,
        time_to_full: timeFull,
        r_bool: rBool,
        r_bool2: rBool2,
        voltage_v: voltage != null ? voltage * 0.01 : null,
        bms_soc: bmsSoc,
        bms_cycles: cycles,
      };
    } finally {
      this.busy = false;
    }
  }

  async disconnect() {
    if (this.transport) {
      try { await this.transport.stop(); } catch (_) {}
    }
    try { if (this.server && this.server.connected) this.server.disconnect(); } catch (_) {}
    this._reset();
  }

  _handleDisconnect() {
    if (this.transport) {
      this.transport.close(new Error("Scooter disconnected"));
    }
    this._reset();
    if (typeof this.onDisconnected === "function") {
      this.onDisconnected();
    }
  }

  async probeChannels({ onEvent = () => {} } = {}) {
    this._guardBusy();
    if (!this.connected) throw new Error("Not connected — connect to a scooter first");
    this.busy = true;
    const tempListeners = [];
    const replies = [];
    try {
      const notifyChars = this.notifyChars.length ? this.notifyChars : [this.transport.notifyChar];
      const writeChars = this.writeChars.length ? this.writeChars : [this.transport.writeChar];
      onEvent({
        type: "info",
        msg: `Probing ${writeChars.length} TX × ${notifyChars.length} RX char(s) for PRE_COMM reply...`,
      });

      // Listen on every notify characteristic on the service (primary already started)
      for (const nch of notifyChars) {
        const shortUuid = String(nch.uuid).slice(0, 8);
        const isPrimary = this.transport && nch.uuid === this.transport.notifyChar.uuid;
        const handler = (e) => {
          const dv = e.target.value;
          const data = new Uint8Array(dv.buffer, dv.byteOffset, dv.byteLength);
          const hex = bytesToHexSpace(data);
          replies.push({ uuid: nch.uuid, hex, len: data.length });
          onEvent({ type: "ok", msg: `  REPLY on ${shortUuid} (${data.length}B): ${hex}` });
          onEvent({ type: "frame", dir: "notify", hex, len: data.length, label: shortUuid });
        };
        if (!isPrimary) {
          try {
            await nch.startNotifications();
          } catch (err) {
            onEvent({ type: "warn", msg: `  Could not subscribe to ${shortUuid}: ${err.message}` });
            continue;
          }
        }
        nch.addEventListener("characteristicvaluechanged", handler);
        tempListeners.push({ nch, handler, isPrimary });
      }

      const btName = asciiBytes(this.btName);
      const combos = [];
      for (const gen of ["gen3", "gen2"]) {
        const ecb = gen === "gen2" ? FW_DATA.subarray(0, 16) : new Uint8Array(16);
        const crypto = new NbCrypto(ecb);
        crypto.resetSn();
        crypto.setKey(btName, gen === "gen2" ? FW_DATA : null);
        const wire = crypto.encrypt(buildPreComm(gen));
        combos.push({ gen, wire });
      }

      for (const wch of writeChars) {
        const shortW = String(wch.uuid).slice(0, 8);
        const props = wch.properties || {};
        const modes = [];
        if (props.writeWithoutResponse) modes.push("withoutResponse");
        if (props.write) modes.push("withResponse");
        if (!modes.length) continue;

        for (const mode of modes) {
          for (const { gen, wire } of combos) {
            if (!this.connected) throw new Error("Scooter disconnected during probe");
            const before = replies.length;
            onEvent({ type: "info", msg: `  try ${shortW} [${mode}] ${gen}...` });
            try {
              if (mode === "withoutResponse") {
                await wch.writeValueWithoutResponse(wire);
              } else if (typeof wch.writeValueWithResponse === "function") {
                await wch.writeValueWithResponse(wire);
              } else {
                await wch.writeValue(wire);
              }
            } catch (err) {
              onEvent({ type: "warn", msg: `    write error: ${err.message}` });
              continue;
            }
            await sleep(900);
            if (replies.length > before) {
              onEvent({
                type: "info",
                msg: `  -> Got reply for ${shortW} [${mode}] ${gen}!`,
              });
              return { replies, winner: { writeUuid: wch.uuid, mode, gen } };
            }
          }
        }
      }

      if (!replies.length) {
        onEvent({
          type: "warn",
          msg: "Probe finished: 0 notifications on any TX/RX combo (gen3 & gen2, both write modes). This strongly suggests the scooter rejects Encryption2 PRE_COMM silently (e.g. V3Auth / newer protocol or different init sequence).",
        });
      }
      return { replies, winner: null };
    } finally {
      for (const { nch, handler, isPrimary } of tempListeners) {
        try { nch.removeEventListener("characteristicvaluechanged", handler); } catch (_) {}
        if (!isPrimary) {
          try { await nch.stopNotifications(); } catch (_) {}
        }
      }
      this.busy = false;
    }
  }

  _reset() {
    this.connected = false;
    this.authenticated = false;
    this.transport = null;
    this.server = null;
    this.crypto = null;
    this.detectedModel = null;
    this.boardRoles = null;
    this.writeChars = [];
    this.notifyChars = [];
  }

  _guardBusy() {
    if (this.busy) throw new Error("Another operation is in progress");
  }
}