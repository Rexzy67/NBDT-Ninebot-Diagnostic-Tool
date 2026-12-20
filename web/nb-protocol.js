// nb-protocol.js — Ninebot BLE Encryption2 frame builder/parser, JS port.
//
// Ports the pieces needed for Phase 1 (handshake + identification info) from
// backend/vendor/nb_protocol.py, plus the generic read/write helpers so extra
// commands port over 1:1 later. Frame layout is identical to the Python:
//
//   plaintext (App→Device): [0x5A, sync2, LEN, 0x3E, target, cmd, index, data...]
//   plaintext (Device→App): [0x5A, sync2, LEN, source_board, 0x3E, cmd, index, data...]
//   on the wire (encrypted): [0x5A, sync2, LEN, ...cipher..., tag(4), counter(2)]

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

export const SYNC1 = 0x5a;
export const SYNC2_GEN2 = 0xa5;
export const SYNC2_GEN3 = 0xb5;
export const VALID_SYNC2 = [SYNC2_GEN2, SYNC2_GEN3];
export const BT_ID = 0x3e;

export const PROTO_CONFIG = {
  gen2: { sync2: SYNC2_GEN2, vehicle_target: 0x09, vehicle_cmd: 0x64 },
  gen3: { sync2: SYNC2_GEN3, vehicle_target: 0x04, vehicle_cmd: 0x03 },
};

// Command types
export const CMD_READ = 0x01;
export const CMD_WRITE = 0x02;
export const CMD_WRITE_NR = 0x03;
export const CMD_READ_RESP = 0x04;
export const CMD_WRITE_RESP = 0x05;

// Handshake commands
export const CMD_PRE_COMM = 0x5b;
export const CMD_SET_PWD = 0x5c;
export const CMD_AUTH = 0x5d;

// Board IDs (mutable so setBoards can retarget per model; default = X3 layout:
// Max G3, ZT3 Pro, F3 / F3 Pro). E3 is not supported.
export const DEFAULT_BOARDS = Object.freeze({
  dis: 0x23,  // tft (35)
  ble: 0x04,  // ble (4)
  vcu: 0x16,  // vcu (22)
  mcu: 0x02,  // mcu (2)
  bms1: 0x07, // bms1 (7)
  bms2: 0x06, // bms2 (6)
  hep: 0x28,
});

export let BOARD_DIS = DEFAULT_BOARDS.dis;
export let BOARD_BLE = DEFAULT_BOARDS.ble;
export let BOARD_VCU = DEFAULT_BOARDS.vcu;
export let BOARD_MCU = DEFAULT_BOARDS.mcu;
export let BOARD_BMS1 = DEFAULT_BOARDS.bms1;
export let BOARD_BMS2 = DEFAULT_BOARDS.bms2;
export let BOARD_HEP = DEFAULT_BOARDS.hep;

// X3 Generation Register Map (Max G3 HW 258, ZT3 Pro HW 256, F3 HW 259)
// Ground truth from device command configs: on X3 scooters, vehicle state,
// odometer, battery %, and mirrored firmware versions live on BOARD_VCU (0x16),
// while TFT (0x23) exposes rTftV (0x01) and BLE (0x04) exposes rBleV (0x01).

// VCU registers (target BOARD_VCU = 0x16)
export const REG_SN = 0x10;             // rSN (14B)
export const REG_ECU_VERSION = 0x17;    // rCtrlV (2B)
export const REG_MCU_VERSION = 0x18;    // rMCUV (2B)
export const REG_BMS1_VERSION = 0x19;   // rBmsV (2B)
export const REG_BMS2_VERSION = 0x1a;   // rBms2V (2B)
export const REG_BOOL = 0x1c;           // rBool (2B)
export const REG_ECU_PN = 0x20;         // rPN (16B)
export const REG_RATED_SPEED = 0x46;    // rGearSRMax (2B)
export const REG_LIMIT_SPEED = 0x48;    // rGearSR (2B)
export const REG_BATTERY = 0x55;        // rBattery (2B, %)
export const REG_SPEED = 0x57;          // rSpeed (2B, 0.1 km/h)
export const REG_ERROR_CODE = 0x58;     // rErrorCode (2B)
export const REG_WARN_CODE = 0x59;      // rWarnCode (2B)
export const REG_GEAR_MODE = 0x5a;      // rGearMode (2B)
export const REG_LEFT_MILEAGE = 0x5f;   // rLeftMileage (2B, 0.1 km)
export const REG_MILEAGE = 0x62;        // rMileage (4B, meters)
export const REG_SINGLE_MILEAGE = 0x68; // rSingleMileage (2B, 0.01 km)
export const REG_RUNNING_TIME = 0x69;   // rRunningTime (2B, seconds)
export const REG_BODY_TEMP = 0x6b;      // rBodyTemp (2B)

// TFT / Display registers (target BOARD_DIS = 0x23)
export const REG_DIS_VERSION = 0x01;    // rTftV (2B)

// BLE registers (target BOARD_BLE = 0x04)
export const REG_BLE_VERSION = 0x01;    // rBleV (2B)

// MCU registers (target BOARD_MCU = 0x02)
export const REG_MCU_PN = 0x10;         // rMCUPN (16B)

// BMS registers (target BOARD_BMS1 = 0x07 / BOARD_BMS2 = 0x06)
export const REG_BATTERY_SN = 0x02;     // rBatterySN (14B)
export const REG_BMS_CYCLE_COUNT = 0x59;// rBmsCycleCountLT (2B)
export const REG_VOLTAGE = 0x8c;        // rBMSVolt (2B, 0.01 V)
export const REG_CURRENT = 0x8d;        // rBMSCur (2B, signed 0.01 A)
export const REG_BMS_SOC = 0x8f;        // rBmsSOC (2B, %)
export const REG_TIME_FULL = 0x94;      // rTimeFull (2B)

export function normGen(gen) {
  return gen === "gen3" ? "gen3" : "gen2";
}

// Override board targets for a specific model (roles: dis, ble, vcu, mcu,
// bms1, bms2, hep). Mirrors nb_protocol.set_boards.
export function setBoards(roles = {}) {
  if (roles.dis != null) BOARD_DIS = roles.dis;
  if (roles.ble != null) BOARD_BLE = roles.ble;
  if (roles.vcu != null) BOARD_VCU = roles.vcu;
  if (roles.mcu != null) BOARD_MCU = roles.mcu;
  if (roles.bms1 != null) BOARD_BMS1 = roles.bms1;
  if (roles.bms2 != null) BOARD_BMS2 = roles.bms2;
  if (roles.hep != null) BOARD_HEP = roles.hep;
}

export function resetBoards() {
  BOARD_DIS = DEFAULT_BOARDS.dis;
  BOARD_BLE = DEFAULT_BOARDS.ble;
  BOARD_VCU = DEFAULT_BOARDS.vcu;
  BOARD_MCU = DEFAULT_BOARDS.mcu;
  BOARD_BMS1 = DEFAULT_BOARDS.bms1;
  BOARD_BMS2 = DEFAULT_BOARDS.bms2;
  BOARD_HEP = DEFAULT_BOARDS.hep;
}

export function getBoards() {
  return {
    dis: BOARD_DIS,
    ble: BOARD_BLE,
    vcu: BOARD_VCU,
    mcu: BOARD_MCU,
    bms1: BOARD_BMS1,
    bms2: BOARD_BMS2,
    hep: BOARD_HEP,
  };
}

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

function u16le(v) {
  return Uint8Array.from([v & 0xff, (v >> 8) & 0xff]);
}

export function bytesToHexSpace(bytes) {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0").toUpperCase()).join(" ");
}

// ---------------------------------------------------------------------------
// Frame build / parse
// ---------------------------------------------------------------------------

export function buildFrame(target, cmd, index, data = new Uint8Array(0), gen = "gen2") {
  const d = data || new Uint8Array(0);
  const length = d.length;
  if (length > 255) throw new Error(`Data too long: ${length} > 255`);
  const sync2 = PROTO_CONFIG[normGen(gen)].sync2;
  const header = Uint8Array.from([SYNC1, sync2, length, BT_ID, target, cmd, index]);
  const out = new Uint8Array(header.length + length);
  out.set(header, 0);
  out.set(d, header.length);
  return out;
}

export function parseFrame(decrypted) {
  const b = decrypted;
  if (b.length < 7) return null;
  if (b[0] !== SYNC1 || !VALID_SYNC2.includes(b[1])) return null;
  if (b[4] !== BT_ID) return null;
  const length = b[2];
  if (b.length < 7 + length) return null;
  return {
    length,
    board_id: b[3],
    cmd: b[5],
    index: b[6],
    data: b.subarray(7, 7 + length),
  };
}

// ---------------------------------------------------------------------------
// Generic builders
// ---------------------------------------------------------------------------

export function buildRead(target, register, readLen = 2, gen = "gen2") {
  return buildFrame(target, CMD_READ, register, Uint8Array.from([readLen]), gen);
}

export function buildWriteNr(target, register, data, gen = "gen2") {
  return buildFrame(target, CMD_WRITE_NR, register, data, gen);
}

// ---------------------------------------------------------------------------
// Handshake builders
// ---------------------------------------------------------------------------

export function buildPreComm(gen = "gen2") {
  return buildFrame(BOARD_BLE, CMD_PRE_COMM, 0x00, new Uint8Array(0), gen);
}

export function buildSetPwd(password, gen = "gen2") {
  return buildFrame(BOARD_BLE, CMD_SET_PWD, 0x00, password.subarray(0, 16), gen);
}

export function buildAuth(sn, gen = "gen2") {
  return buildFrame(BOARD_BLE, CMD_AUTH, 0x00, sn.subarray(0, 14), gen);
}

// ---------------------------------------------------------------------------
// Identification readers (Phase 1 info)
// ---------------------------------------------------------------------------

// X3 identification readers (Max G3, ZT3 Pro, F3 / F3 Pro)
export const buildReadSn = (gen = "gen2") => buildRead(BOARD_VCU, REG_SN, 14, gen);
export const buildReadEcuPn = (gen = "gen2") => buildRead(BOARD_VCU, REG_ECU_PN, 16, gen);
export const buildReadMcuPn = (gen = "gen2") => buildRead(BOARD_MCU, REG_MCU_PN, 16, gen);
export const buildReadBatterySn = (gen = "gen2", bms = BOARD_BMS1) => buildRead(bms, REG_BATTERY_SN, 14, gen);
export const buildReadDisVersion = (gen = "gen2") => buildRead(BOARD_DIS, REG_DIS_VERSION, 2, gen);
export const buildReadBleVersion = (gen = "gen2") => buildRead(BOARD_BLE, REG_BLE_VERSION, 2, gen);
export const buildReadEcuVersion = (gen = "gen2") => buildRead(BOARD_VCU, REG_ECU_VERSION, 2, gen);
export const buildReadMcuVersion = (gen = "gen2") => buildRead(BOARD_VCU, REG_MCU_VERSION, 2, gen);
export const buildReadBms1Version = (gen = "gen2") => buildRead(BOARD_VCU, REG_BMS1_VERSION, 2, gen);
export const buildReadBms2Version = (gen = "gen2") => buildRead(BOARD_VCU, REG_BMS2_VERSION, 2, gen);

// Read-only X3 dashboard / BMS telemetry reads
export const buildReadBattery = (gen = "gen2") => buildRead(BOARD_VCU, REG_BATTERY, 2, gen);
export const buildReadSpeedLive = (gen = "gen2") => buildRead(BOARD_VCU, REG_SPEED, 2, gen);
export const buildReadLeftMileage = (gen = "gen2") => buildRead(BOARD_VCU, REG_LEFT_MILEAGE, 2, gen);
export const buildReadSpeedLimit = (gen = "gen2") => buildRead(BOARD_VCU, REG_LIMIT_SPEED, 2, gen);
export const buildReadRatedSpeed = (gen = "gen2") => buildRead(BOARD_VCU, REG_RATED_SPEED, 2, gen);
export const buildReadMileage = (gen = "gen2") => buildRead(BOARD_VCU, REG_MILEAGE, 4, gen);
export const buildReadSingleMileage = (gen = "gen2") => buildRead(BOARD_VCU, REG_SINGLE_MILEAGE, 2, gen);
export const buildReadRunningTime = (gen = "gen2") => buildRead(BOARD_VCU, REG_RUNNING_TIME, 2, gen);
export const buildReadBodyTemp = (gen = "gen2") => buildRead(BOARD_VCU, REG_BODY_TEMP, 2, gen);
export const buildReadErrorCode = (gen = "gen2") => buildRead(BOARD_VCU, REG_ERROR_CODE, 2, gen);
export const buildReadWarnCode = (gen = "gen2") => buildRead(BOARD_VCU, REG_WARN_CODE, 2, gen);
export const buildReadGearMode = (gen = "gen2") => buildRead(BOARD_VCU, REG_GEAR_MODE, 2, gen);
export const buildReadBool = (gen = "gen2") => buildRead(BOARD_VCU, REG_BOOL, 2, gen);
export const buildReadVoltage = (gen = "gen2", bms = BOARD_BMS1) => buildRead(bms, REG_VOLTAGE, 2, gen);
export const buildReadCurrent = (gen = "gen2", bms = BOARD_BMS1) => buildRead(bms, REG_CURRENT, 2, gen);
export const buildReadCycleCount = (gen = "gen2", bms = BOARD_BMS1) => buildRead(bms, REG_BMS_CYCLE_COUNT, 2, gen);
export const buildReadBmsSoc = (gen = "gen2", bms = BOARD_BMS1) => buildRead(bms, REG_BMS_SOC, 2, gen);
export const buildReadTimeFull = (gen = "gen2", bms = BOARD_BMS1) => buildRead(bms, REG_TIME_FULL, 2, gen);

// ---------------------------------------------------------------------------
// Version formatting (matches segway_ble_client.fmt_version)
// ---------------------------------------------------------------------------

export function fmtVersion(v) {
  if (v == null) return "?";
  return `${(v >> 8) & 0xff}.${(v >> 4) & 0xf}.${v & 0xf}`;
}