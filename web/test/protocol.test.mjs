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
  buildReadBattery, buildReadSpeedLive, buildReadMileage, buildReadCurrent,
  buildReadVoltage, buildReadCycleCount,
  REG_MCU_VERSION, REG_BMS1_VERSION, REG_BMS2_VERSION, REG_DIS_VERSION,
  REG_ECU_VERSION, REG_BLE_VERSION,
} from "../nb-protocol.js";
import {
  SUPPORTED_HW_IDS, SN_PREFIXES, findDevice, resolveRoles,
  listProfiles, matchModelBySn, setBoardsCache,
} from "../boards.js";
import {
  DEVICE_FILTERS, NINEBOT_MFR_IDS, ScooterClient,
  WebBleTransport, handshake, sendAndRecvFrame, asciiBytes,
  readWireCounter, classifyRxFrame,
} from "../ble.js";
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

await test("protocol/X3 version readers target VCU, TFT, and BLE boards", () => {
  resetBoards();
  const checkTargetReg = (frame, target, reg) => {
    assert.equal(frame[0], 0x5a);
    assert.equal(frame[1], 0xa5);
    assert.equal(frame[3], 0x3e);
    assert.equal(frame[4], target);
    assert.equal(frame[6], reg);
  };
  checkTargetReg(buildReadDisVersion("gen2"), DEFAULT_BOARDS.dis, REG_DIS_VERSION);
  checkTargetReg(buildReadBleVersion("gen2"), DEFAULT_BOARDS.ble, REG_BLE_VERSION);
  checkTargetReg(buildReadEcuVersion("gen2"), DEFAULT_BOARDS.vcu, REG_ECU_VERSION);
  checkTargetReg(buildReadMcuVersion("gen2"), DEFAULT_BOARDS.vcu, REG_MCU_VERSION);
  checkTargetReg(buildReadBms1Version("gen2"), DEFAULT_BOARDS.vcu, REG_BMS1_VERSION);
  checkTargetReg(buildReadBms2Version("gen2"), DEFAULT_BOARDS.vcu, REG_BMS2_VERSION);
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
  assert.equal(buildReadBattery("gen3")[4], 0x16);
  assert.equal(buildReadSpeedLive("gen3")[1], 0xb5);
  assert.equal(buildReadVoltage("gen3")[4], 0x07);
  assert.equal(buildReadCycleCount("gen3")[4], 0x07);
  assert.equal(buildReadMileage("gen3")[7], 4);
  assert.equal(buildReadCurrent("gen3")[7], 2);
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

await test("boards/X3-only profiles exclude E3 and match all 16 SN prefixes", () => {
  assert.deepEqual(Object.keys(devices).sort(), [...SUPPORTED_HW_IDS].sort());
  assert.equal(devices["261"], undefined, "E3 must not be included in web/boards.json");
  assert.equal(Object.keys(SN_PREFIXES).length, 16);

  setBoardsCache(devices);
  assert.equal(findDevice("e3"), null);
  assert.equal(findDevice("261"), null);
  assert.equal(findDevice("gt3"), null);
  assert.equal(findDevice("e125s"), null);

  assert.equal(findDevice("g3")?.hw, "258");
  assert.equal(findDevice("zt3")?.hw, "256");
  assert.equal(findDevice("f3")?.hw, "259");
  assert.equal(listProfiles(devices).length, 3);

  const expected = [
    ["1CGA", "Max G3", "EU", "258"],
    ["1CGB", "Max G3", "DE", "258"],
    ["1CGC", "Max G3", "US", "258"],
    ["1CGD", "Max G3", "AUS", "258"],
    ["1CGE", "Max G3", "US", "258"],
    ["1CGI", "Max G3", "EU?", "258"],
    ["1K1D", "ZT3 Pro", "DE", "256"],
    ["1K1E", "ZT3 Pro", "EU", "256"],
    ["1K1I", "ZT3 Pro", "Italy", "256"],
    ["1K1U", "ZT3 Pro", "US", "256"],
    ["1K1Z", "ZT3 Pro", "CN", "256"],
    ["1EFA", "F3 / F3 Pro", "CN", "259"],
    ["1EFB", "F3 / F3 Pro", "US", "259"],
    ["1EFC", "F3 / F3 Pro", "US", "259"],
    ["1EFD", "F3 / F3 Pro", "DE", "259"],
    ["1EFE", "F3 / F3 Pro", "EU", "259"],
  ];

  for (const [prefix, model, region, hw] of expected) {
    const m = matchModelBySn(`${prefix}1234567890`, devices);
    assert.ok(m, `Expected match for ${prefix}`);
    assert.equal(m.prefix, prefix);
    assert.equal(m.model, model);
    assert.equal(m.region, region);
    assert.equal(m.hw, hw);
    assert.deepEqual(m.roles, {
      dis: 35, ble: 4, vcu: 22, mcu: 2, bms1: 7, bms2: 6,
    });
  }

  // Case-insensitive and delimiter-prefixed names
  assert.equal(matchModelBySn("1cga9999999999")?.model, "Max G3");
  assert.equal(matchModelBySn("NB-1K1E00001234")?.model, "ZT3 Pro");
  // Unknown / unsupported SN
  assert.equal(matchModelBySn("S1DE300000001"), null);
  assert.equal(matchModelBySn("XXXX1234567890"), null);

  // Exact real-world Max G3 DE serial number
  const realMaxG3 = matchModelBySn("1CGBF2620C0838", devices);
  assert.equal(realMaxG3?.model, "Max G3");
  assert.equal(realMaxG3?.region, "DE");
  assert.equal(realMaxG3?.speed, "20 km/h");
  assert.equal(realMaxG3?.hw, "258");

  // Picker filters cover 1CGBF2620C0838 and all Ninebot manufacturer IDs
  assert.ok(DEVICE_FILTERS.some((f) => f.namePrefix && "1CGBF2620C0838".startsWith(f.namePrefix)));
  for (const cid of NINEBOT_MFR_IDS) {
    assert.ok(DEVICE_FILTERS.some((f) => f.manufacturerData?.[0]?.companyIdentifier === cid));
  }
});

await test("client/busy flag resets cleanly even after connect failure", async () => {
  const client = new ScooterClient();
  client.device = {
    name: "1CGBF2620C0838",
    id: "mock-id",
    gatt: {
      async connect() {
        throw new Error("Simulated GATT error");
      },
    },
    addEventListener() {},
    removeEventListener() {},
  };
  await assert.rejects(() => client.connect({ gen: "gen3", boardsMap: devices }), /Simulated GATT error/);
  assert.equal(client.busy, false);
  // Retrying connect must NOT throw "Another operation is in progress"
  await assert.rejects(() => client.connect({ gen: "gen3", boardsMap: devices }), /Simulated GATT error/);
  assert.equal(client.busy, false);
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

await test("ble/full simulated handshake (SET_PWD ctr=2, AUTH ctr=3, survives rc=1 frame) + stored-pwd reconnect (AUTH ctr=2)", async () => {
  resetBoards();
  const btNameStr = "1CGBF2620C0838";
  const btName = asciiBytes(btNameStr);
  // Real Session C auth where wire 5AA500B48A5B1FD65B77770002 decrypts with rc=1 to 5A A5 00 BA 3E 43 C4!
  const auth = hexToBytes("094ced0384b7789c013623714d79038d");
  const bogusRc1Wire = hexToBytes("5AA500B48A5B1FD65B77770002");
  const sn = asciiBytes("1CGBF2620C0838");
  const serverCrypto = new NbCrypto(FW_DATA);
  let phase = "pre_comm";
  let password = null;
  let rxBuf = new Uint8Array(0);
  const seenCounters = [];

  const ch = makeMockCharacteristic({
    writeWithoutResponse: true,
    onWrite: (chunk) => {
      // Reassemble 20-byte fragmented writes just like real scooter BLE firmware
      const merged = new Uint8Array(rxBuf.length + chunk.length);
      merged.set(rxBuf, 0);
      merged.set(chunk, rxBuf.length);
      rxBuf = merged;
      if (rxBuf.length < 3) return;
      const total = rxBuf[2] + 13;
      if (rxBuf.length < total) return;
      const fullFrame = rxBuf.slice(0, total);
      rxBuf = rxBuf.slice(total);

      const ctr = (fullFrame[fullFrame.length - 2] << 8) | fullFrame[fullFrame.length - 1];
      seenCounters.push([phase, ctr]);

      if (phase === "pre_comm") {
        serverCrypto.resetSn();
        serverCrypto.setKey(btName, FW_DATA);
        const [pt, rc] = serverCrypto.decrypt(fullFrame);
        assert.equal(rc, 0);
        const data = new Uint8Array(30);
        data.set(auth, 0);
        data.set(sn, 16);
        const resp = makeDeviceFrame(0x04, CMD_PRE_COMM, 0x01, data);
        ch.emitNotify(serverCrypto.encrypt(resp));
        serverCrypto.setAuthParam(auth);
        serverCrypto.startSn();
        phase = "set_pwd";
      } else if (phase === "set_pwd") {
        serverCrypto.setKey(btName, auth);
        const [pt, rc] = serverCrypto.decrypt(fullFrame);
        assert.equal(rc, 0);
        assert.equal(pt[3], 0x3e);
        assert.equal(pt[5], CMD_SET_PWD);
        password = pt.subarray(7, 7 + pt[2]).slice(0, 16);
        // First emit the exact Session C rc=1 frame that used to throw cmd=0x43!
        ch.emitNotify(bogusRc1Wire);
        // Then emit the real rc=0 button-press confirmation
        const resp = makeDeviceFrame(0x04, CMD_SET_PWD, 0x01);
        ch.emitNotify(serverCrypto.encrypt(resp));
        phase = "auth";
      } else if (phase === "auth") {
        serverCrypto.setKey(password, auth);
        const [pt, rc] = serverCrypto.decrypt(fullFrame);
        assert.equal(rc, 0);
        assert.equal(pt[3], 0x3e);
        assert.equal(pt[5], CMD_AUTH);
        const resp = makeDeviceFrame(0x04, CMD_AUTH, 0x01);
        ch.emitNotify(serverCrypto.encrypt(resp));
        phase = "ready";
      } else if (phase === "ready") {
        serverCrypto.setKey(password, auth);
        const [pt, rc] = serverCrypto.decrypt(fullFrame);
        assert.equal(rc, 0);
        const resp = makeDeviceFrame(0x16, CMD_READ_RESP, pt[6], Uint8Array.from([0x23, 0x01]));
        ch.emitNotify(serverCrypto.encrypt(resp));
      }
    },
  });

  // Fragment at 20 bytes to test real 20B+9B SET_PWD and 20B+7B AUTH fragmentation!
  const transport = new WebBleTransport(ch, ch, { fragmentSize: 20 });
  await transport.start();
  const clientCrypto = new NbCrypto(FW_DATA);

  const hs = await handshake(transport, clientCrypto, btNameStr, "gen2");
  assert.equal(hs.hasStoredPwd, true);
  assert.deepEqual(Array.from(hs.sn), Array.from(sn));
  // Verify protocol counter invariant: PRE_COMM=0, SET_PWD=2, AUTH=3
  assert.deepEqual(seenCounters, [["pre_comm", 0], ["set_pwd", 2], ["auth", 3]]);

  const read = await sendAndRecvFrame(transport, clientCrypto, buildReadMcuVersion("gen2"), 1000);
  assert.equal(read.rc, 0);
  assert.equal(read.frame.cmd, CMD_READ_RESP);
  assert.equal(read.frame.board_id, 0x16);
  assert.equal(fmtVersion(read.frame.data[0] | (read.frame.data[1] << 8)), "1.2.3");

  // Now verify stored-password reconnect skips SET_PWD and sends AUTH with counter=2
  seenCounters.length = 0;
  phase = "pre_comm";
  const origWrite = ch.writeValueWithoutResponse.bind(ch);
  // Intercept transition from pre_comm directly to auth when storedPassword is used
  const clientCrypto2 = new NbCrypto(FW_DATA);
  const ch2 = makeMockCharacteristic({
    writeWithoutResponse: true,
    onWrite: (chunk) => {
      const merged = new Uint8Array(rxBuf.length + chunk.length);
      merged.set(rxBuf, 0);
      merged.set(chunk, rxBuf.length);
      rxBuf = merged;
      if (rxBuf.length < 3 || rxBuf.length < rxBuf[2] + 13) return;
      const fullFrame = rxBuf.slice(0, rxBuf[2] + 13);
      rxBuf = rxBuf.slice(rxBuf[2] + 13);
      const ctr = (fullFrame[fullFrame.length - 2] << 8) | fullFrame[fullFrame.length - 1];
      if (ctr === 0) {
        seenCounters.push(["pre_comm", 0]);
        const data = new Uint8Array(30);
        data.set(auth, 0);
        data.set(sn, 16);
        serverCrypto.resetSn();
        serverCrypto.setKey(btName, FW_DATA);
        ch2.emitNotify(serverCrypto.encrypt(makeDeviceFrame(0x04, CMD_PRE_COMM, 0x01, data)));
        serverCrypto.setAuthParam(auth);
        serverCrypto.startSn();
      } else {
        seenCounters.push(["auth", ctr]);
        serverCrypto.setKey(password, auth);
        const [pt, rc] = serverCrypto.decrypt(fullFrame);
        assert.equal(rc, 0);
        assert.equal(pt[5], CMD_AUTH);
        ch2.emitNotify(serverCrypto.encrypt(makeDeviceFrame(0x04, CMD_AUTH, 0x01)));
      }
    },
  });
  void origWrite;
  const transport2 = new WebBleTransport(ch2, ch2, { fragmentSize: 20 });
  await transport2.start();
  await handshake(transport2, clientCrypto2, btNameStr, "gen2", { storedPassword: password });
  assert.deepEqual(seenCounters, [["pre_comm", 0], ["auth", 2]]);

  await transport.stop();
  await transport2.stop();
});

await test("ble/classifyRxFrame identifies echoed, stale, unexpected, and MAC-mismatched frames", () => {
  const txWire = hexToBytes("5AA5009345AB7D000062FF0000");
  const txPlain = hexToBytes("5AA5003E045B00");

  assert.equal(readWireCounter(txWire), 0);
  assert.equal(readWireCounter(hexToBytes("5AA500B48A5B1FD65B77770002")), 2);
  assert.equal(readWireCounter(hexToBytes("5AA5")), null);

  assert.equal(
    classifyRxFrame(txWire, txPlain, 1, { lastTxWire: txWire, lastTxPlain: txPlain }).kind,
    "echoed-wire"
  );
  assert.equal(
    classifyRxFrame(hexToBytes("5AA50011223344000000000000"), txPlain, 1, { lastTxPlain: txPlain }).kind,
    "echoed-plain"
  );
  assert.equal(
    classifyRxFrame(hexToBytes("5AA50011223344000000000000"), hexToBytes("5AA500043E5B00"), 1).kind,
    "mac-mismatch-non-sn"
  );
  const snMac = classifyRxFrame(
    hexToBytes("5AA500B48A5B1FD65B77770002"),
    hexToBytes("5AA500BA3E43C4"),
    1,
    { expectedCmd: CMD_SET_PWD, expectedBoard: 0x04, hasStoredPwd: true }
  );
  assert.equal(snMac.kind, "mac-mismatch-sn");
  assert.equal(snMac.rxCtr, 2);
  assert.match(snMac.note, /paired password/i);

  const stale = classifyRxFrame(
    hexToBytes("5AA50011223344556677880002"),
    makeDeviceFrame(0x04, CMD_PRE_COMM, 0x01),
    0,
    { expectedCmd: CMD_SET_PWD, expectedBoard: 0x04 }
  );
  assert.equal(stale.kind, "unexpected-cmd");

  const ok = classifyRxFrame(
    hexToBytes("5AA5007312A1414DC190400002"),
    makeDeviceFrame(0x04, CMD_SET_PWD, 0x01),
    0,
    { expectedCmd: CMD_SET_PWD, expectedBoard: 0x04 }
  );
  assert.equal(ok.kind, "ok");
  assert.equal(ok.rxCtr, 2);
  assert.equal(ok.parsed?.index, 1);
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
  savePrefs({ protocol: "gen3", fragmentSize: 180, rememberPassword: true }, fakeStore);
  const p = loadPrefs(fakeStore);
  assert.equal(p.protocol, "gen3");
  assert.equal(p.fragmentSize, 180);
  assert.equal(p.rememberPassword, true);

  const bytes = hexToBytes("00112233445566778899aabbccddeeff");
  assert.equal(bytes.length, 16);
  assert.equal(bytesToHexLocal(bytes), "00112233445566778899aabbccddeeff");

  saveSession("1CGA123456", {
    passwordHex: "00112233445566778899aabbccddeeff",
    sn: "1CGA123456",
    gen: "gen3",
    model: "Max G3",
    region: "EU",
    snPrefix: "1CGA",
  }, fakeStore);
  assert.equal(listSessions(fakeStore).length, 1);
  assert.equal(loadSession("1CGA123456", fakeStore).model, "Max G3");
  assert.equal(loadSession("1CGA123456", fakeStore).region, "EU");
  deleteSession("1CGA123456", fakeStore);
  assert.equal(loadSession("1CGA123456", fakeStore), null);
  saveSession("A", { sn: "1" }, fakeStore);
  saveSession("B", { sn: "2" }, fakeStore);
  clearAllSessions(fakeStore);
  assert.equal(listSessions(fakeStore).length, 0);
});

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
