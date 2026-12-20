// protocol.test.mjs — tests for nb-protocol.js, boards.js, storage.js, and
// WebBleTransport / handshake / reads with a mocked Web Bluetooth characteristic
// and simulated Ninebot peer.
//
//   node web/test/protocol.test.mjs

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { NbCrypto, FW_DATA } from "../nb-crypto.js";
import {
  DEFAULT_BOARDS, setBoards, resetBoards, getBoards,
  buildFrame, parseFrame, fmtVersion,
  CMD_PRE_COMM, CMD_SET_PWD, CMD_AUTH, CMD_READ_RESP,
  buildReadDisVersion, buildReadMcuVersion, buildReadBleVersion,
  buildReadEcuVersion, buildReadBms1Version, buildReadBms2Version,
  buildReadBattery, buildReadSpeedLive, buildReadMileage, buildReadPower,
  buildReadVoltage, buildReadCycleCount,
  REG_MCU_VERSION, REG_BMS1_VERSION, REG_BMS2_VERSION, REG_DIS_VERSION,
  REG_ECU_VERSION, REG_BLE_VERSION,
} from "../nb-protocol.js";
import { findDevice, resolveRoles, listProfiles, setBoardsCache } from "../boards.js";
import { WebBleTransport, handshake, sendAndRecvFrame, asciiBytes } from "../ble.js";
import {
  hexToBytes, bytesToHexLocal, loadPrefs, savePrefs,
  saveSession, loadSession, listSessions, deleteSession, clearAllSessions,
} from "../storage.js";

const __dir = dirname(fileURLToPath(import.meta.url));
const boardsData = JSON.parse(readFileSync(join(__dir, "..", "boards.json"), "utf8"));
const devices = boardsData.devices;

let pass = 0;
let fail = 0;
async function test(name, fn) {
  try {
    await fn();
    pass++;
  } catch (e) {
    fail++;
    console.error(`FAIL ${name}: ${e.stack || e.message}`);
  }
}

function makeDeviceFrame(sourceBoard, cmd, index, data = new Uint8Array(0), sync2 = 0xa5) {
  const out = new Uint8Array(7 + data.length);
  out[0] = 0x5a;
  out[1] = sync2;
  out[2] = data.length;
  out[3] = sourceBoard;
  out[4] = 0x3e;
  out[5] = cmd;
  out[6] = index;
  out.set(data, 7);
  return out;
}

// --- nb-protocol.js ---

await test("protocol/version readers target BOARD_DIS (except BLE)", () => {
  resetBoards();
  const checkTargetReg = (frame, target, reg) => {
    assert.equal(frame[0], 0x5a);
    assert.equal(frame[1], 0xa5);
    assert.equal(frame[3], 0x3e);
    assert.equal(frame[4], target);
    assert.equal(frame[6], reg);
  };
  checkTargetReg(buildReadDisVersion("gen2"), DEFAULT_BOARDS.dis, REG_DIS_VERSION);
  checkTargetReg(buildReadMcuVersion("gen2"), DEFAULT_BOARDS.dis, REG_MCU_VERSION);
  checkTargetReg(buildReadEcuVersion("gen2"), DEFAULT_BOARDS.dis, REG_ECU_VERSION);
  checkTargetReg(buildReadBms1Version("gen2"), DEFAULT_BOARDS.dis, REG_BMS1_VERSION);
  checkTargetReg(buildReadBms2Version("gen2"), DEFAULT_BOARDS.dis, REG_BMS2_VERSION);
  checkTargetReg(buildReadBleVersion("gen2"), DEFAULT_BOARDS.ble, REG_BLE_VERSION);
});

await test("protocol/parseFrame validates full length", () => {
  const ok = makeDeviceFrame(0x01, CMD_READ_RESP, 0x10, Uint8Array.from([1, 2, 3, 4]));
  const parsed = parseFrame(ok);
  assert.ok(parsed);
  assert.equal(parsed.length, 4);
  assert.equal(parsed.board_id, 0x01);
  assert.deepEqual(Array.from(parsed.data), [1, 2, 3, 4]);

  // Truncated payload must return null
  const truncated = ok.subarray(0, ok.length - 1);
  assert.equal(parseFrame(truncated), null);
});

await test("protocol/setBoards and resetBoards", () => {
  resetBoards();
  assert.deepEqual(getBoards(), DEFAULT_BOARDS);
  setBoards({ dis: 0x23, vcu: 0x16, mcu: 0x02, bms1: 0x07 });
  assert.equal(buildReadBattery("gen3")[4], 0x23);
  assert.equal(buildReadSpeedLive("gen3")[1], 0xb5);
  assert.equal(buildReadVoltage("gen3")[4], 0x07);
  assert.equal(buildReadCycleCount("gen3")[4], 0x07);
  assert.equal(buildReadMileage("gen3")[7], 4);
  assert.equal(buildReadPower("gen3")[7], 2);
  resetBoards();
  assert.deepEqual(getBoards(), DEFAULT_BOARDS);
});

await test("protocol/fmtVersion", () => {
  assert.equal(fmtVersion(0x0123), "1.2.3");
  assert.equal(fmtVersion(0x0a01), "10.0.1");
  assert.equal(fmtVersion(null), "?");
});

await test("protocol/buildFrame length guard", () => {
  assert.throws(() => buildFrame(0x01, 0x01, 0x00, new Uint8Array(256)), /too long/i);
});

// --- boards.js ---

await test("boards/findDevice aliases and ids", () => {
  setBoardsCache(devices);
  const e125s = findDevice("e125s");
  assert.equal(e125s?.hw, "66");
  const gt3 = findDevice("gt3");
  assert.equal(gt3?.hw, "257");
  assert.deepEqual(resolveRoles(gt3.entry.modules), {
    dis: 35, ble: 4, vcu: 22, mcu: 2, bms1: 7, bms2: 6,
  });
  const max = findDevice("36");
  assert.deepEqual(resolveRoles(max.entry.modules), {
    ble: 33, vcu: 32, mcu: 32, bms1: 34,
  });
  assert.equal(findDevice("does-not-exist-xyz"), null);
  const scooters = listProfiles(devices, { models: ["scooter"] });
  assert.ok(scooters.length >= 20);
});

// --- WebBleTransport ---

function makeMockCharacteristic({ writeWithoutResponse = true, onWrite = () => {} } = {}) {
  const listeners = new Map();
  return {
    // Deliberately matches Web Bluetooth BluetoothCharacteristicProperties shape (NO .includes)
    properties: {
      writeWithoutResponse,
      write: !writeWithoutResponse,
      notify: true,
    },
    async startNotifications() {},
    async stopNotifications() {},
    addEventListener(type, fn) {
      const list = listeners.get(type) || [];
      list.push(fn);
      listeners.set(type, list);
    },
    removeEventListener(type, fn) {
      const list = listeners.get(type) || [];
      listeners.set(type, list.filter((x) => x !== fn));
    },
    emitNotify(bytes) {
      const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      const ev = { target: { value: dv } };
      for (const fn of listeners.get("characteristicvaluechanged") || []) fn(ev);
    },
    async writeValueWithoutResponse(chunk) {
      await onWrite(new Uint8Array(chunk), "withoutResponse");
    },
    async writeValueWithResponse(chunk) {
      await onWrite(new Uint8Array(chunk), "withResponse");
    },
    async writeValue() {
      throw new Error("deprecated writeValue should not be called");
    },
  };
}

await test("transport/properties.writeWithoutResponse without .includes()", async () => {
  const modes = [];
  const chNoResp = makeMockCharacteristic({
    writeWithoutResponse: true,
    onWrite: (_c, mode) => modes.push(mode),
  });
  const t1 = new WebBleTransport(chNoResp, chNoResp, { fragmentSize: 20 });
  assert.equal(t1.writeMode, "writeWithoutResponse");
  await t1.send(new Uint8Array(25));
  assert.deepEqual(modes, ["withoutResponse", "withoutResponse"]);

  const modes2 = [];
  const chResp = makeMockCharacteristic({
    writeWithoutResponse: false,
    onWrite: (_c, mode) => modes2.push(mode),
  });
  const t2 = new WebBleTransport(chResp, chResp, { fragmentSize: 20 });
  assert.equal(t2.writeMode, "writeWithResponse");
  await t2.send(new Uint8Array(10));
  assert.deepEqual(modes2, ["withResponse"]);
});

await test("transport/reassembles fragmented notifications and rejects on close", async () => {
  const ch = makeMockCharacteristic();
  const events = [];
  const t = new WebBleTransport(ch, ch, { onEvent: (e) => events.push(e) });
  await t.start();

  // Simulated 17-byte wire frame (LEN=4, total=17) split into 3 chunks with noise prefix
  const wire = new Uint8Array(17);
  wire[0] = 0x5a;
  wire[1] = 0xa5;
  wire[2] = 0x04;
  wire.fill(0xab, 3);

  const recvPromise = t.recv(2000);
  ch.emitNotify(Uint8Array.from([0x00, 0xff, 0x5a])); // split right after sync1
  ch.emitNotify(wire.subarray(1, 9));
  ch.emitNotify(wire.subarray(9));

  const got = await recvPromise;
  assert.deepEqual(Array.from(got), Array.from(wire));
  assert.equal(events.filter((e) => e.type === "frame" && e.dir === "notify").length, 3);

  // Pending recv must reject immediately on close()
  const pending = t.recv(60000);
  t.close(new Error("Scooter disconnected"));
  await assert.rejects(pending, /disconnected/i);
});

await test("ble/full simulated handshake + encrypted read round-trip", async () => {
  resetBoards();
  const btNameStr = "S1DTEST123456";
  const btName = asciiBytes(btNameStr);
  const auth = Uint8Array.from([1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]);
  const sn = asciiBytes("TESTSN00000001");
  const serverCrypto = new NbCrypto(FW_DATA);
  let phase = "pre_comm";
  let password = null;

  const ch = makeMockCharacteristic({
    writeWithoutResponse: true,
    onWrite: (chunk) => {
      // Feed chunks into server reassembler (all frames here <= 40 bytes, test sends full frames with fragmentSize=64)
      if (phase === "pre_comm") {
        serverCrypto.resetSn();
        serverCrypto.setKey(btName, FW_DATA);
        const [pt, rc] = serverCrypto.decrypt(chunk);
        assert.equal(rc, 0);
        const data = new Uint8Array(30);
        data.set(auth, 0);
        data.set(sn, 16);
        const resp = makeDeviceFrame(0x04, CMD_PRE_COMM, 0x00, data);
        ch.emitNotify(serverCrypto.encrypt(resp));
        serverCrypto.setAuthParam(auth);
        serverCrypto.startSn();
        phase = "set_pwd";
      } else if (phase === "set_pwd") {
        serverCrypto.setKey(btName, auth);
        const [pt, rc] = serverCrypto.decrypt(chunk);
        assert.equal(rc, 0);
        assert.equal(pt[3], 0x3e); // App->Device: byte 3 is BT_ID
        assert.equal(pt[5], CMD_SET_PWD);
        password = pt.subarray(7, 7 + pt[2]).slice(0, 16);
        const resp = makeDeviceFrame(0x04, CMD_SET_PWD, 0x01);
        ch.emitNotify(serverCrypto.encrypt(resp));
        phase = "auth";
      } else if (phase === "auth") {
        serverCrypto.setKey(password, auth);
        const [pt, rc] = serverCrypto.decrypt(chunk);
        assert.equal(rc, 0);
        assert.equal(pt[3], 0x3e);
        assert.equal(pt[5], CMD_AUTH);
        const resp = makeDeviceFrame(0x04, CMD_AUTH, 0x01);
        ch.emitNotify(serverCrypto.encrypt(resp));
        phase = "ready";
      } else if (phase === "ready") {
        serverCrypto.setKey(password, auth);
        const [pt, rc] = serverCrypto.decrypt(chunk);
        assert.equal(rc, 0);
        const resp = makeDeviceFrame(0x01, CMD_READ_RESP, pt[6], Uint8Array.from([0x23, 0x01]));
        ch.emitNotify(serverCrypto.encrypt(resp));
      }
    },
  });

  const transport = new WebBleTransport(ch, ch, { fragmentSize: 64 });
  await transport.start();
  const clientCrypto = new NbCrypto(FW_DATA);

  const hs = await handshake(transport, clientCrypto, btNameStr, "gen2");
  assert.equal(hs.hasStoredPwd, false);
  assert.deepEqual(Array.from(hs.sn), Array.from(sn));

  const read = await sendAndRecvFrame(transport, clientCrypto, buildReadMcuVersion("gen2"), 1000);
  assert.equal(read.rc, 0);
  assert.equal(read.frame.cmd, CMD_READ_RESP);
  assert.equal(fmtVersion(read.frame.data[0] | (read.frame.data[1] << 8)), "1.2.3");
  await transport.stop();
});

// --- storage.js ---

await test("storage/prefs and sessions round-trip", () => {
  const mem = new Map();
  const fakeStore = {
    getItem: (k) => (mem.has(k) ? mem.get(k) : null),
    setItem: (k, v) => mem.set(k, String(v)),
    removeItem: (k) => mem.delete(k),
  };

  assert.equal(loadPrefs(fakeStore).protocol, "gen2");
  savePrefs({ protocol: "gen3", profile: "257", fragmentSize: 180, rememberPassword: true }, fakeStore);
  const p = loadPrefs(fakeStore);
  assert.equal(p.protocol, "gen3");
  assert.equal(p.profile, "257");
  assert.equal(p.fragmentSize, 180);
  assert.equal(p.rememberPassword, true);

  const bytes = hexToBytes("00112233445566778899aabbccddeeff");
  assert.equal(bytes.length, 16);
  assert.equal(bytesToHexLocal(bytes), "00112233445566778899aabbccddeeff");

  saveSession("S1DABC", { passwordHex: "00112233445566778899aabbccddeeff", sn: "SN123", gen: "gen2" }, fakeStore);
  assert.equal(listSessions(fakeStore).length, 1);
  assert.equal(loadSession("S1DABC", fakeStore).sn, "SN123");
  deleteSession("S1DABC", fakeStore);
  assert.equal(loadSession("S1DABC", fakeStore), null);
  saveSession("A", { sn: "1" }, fakeStore);
  saveSession("B", { sn: "2" }, fakeStore);
  clearAllSessions(fakeStore);
  assert.equal(listSessions(fakeStore).length, 0);
});

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
