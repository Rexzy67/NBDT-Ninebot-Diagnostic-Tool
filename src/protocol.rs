//! Ninebot BLE Encryption2 frame builders, parser, and X3 register map.

use crate::boards::BoardRoles;

pub const SYNC1: u8 = 0x5a;
pub const SYNC2_GEN2: u8 = 0xa5;
pub const SYNC2_GEN3: u8 = 0xb5;
pub const BT_ID: u8 = 0x3e;

// Commands
pub const CMD_READ: u8 = 0x01;
pub const CMD_WRITE: u8 = 0x02;
pub const CMD_WRITE_NR: u8 = 0x03;
pub const CMD_READ_RESP: u8 = 0x04;
pub const CMD_WRITE_RESP: u8 = 0x05;

// Handshake commands
pub const CMD_PRE_COMM: u8 = 0x5b;
pub const CMD_SET_PWD: u8 = 0x5c;
pub const CMD_AUTH: u8 = 0x5d;

// IAP (firmware flashing) commands
pub const CMD_IAP_BEGIN: u8 = 0x07;
pub const CMD_IAP_WRITE: u8 = 0x08;
pub const CMD_IAP_VERIFY: u8 = 0x09;
pub const CMD_IAP_RESET: u8 = 0x0a;
pub const CMD_IAP_ACK: u8 = 0x0b;

// Common CPU / Hardware UID register (documented in segway-ninebot-ble as rCPUId = 218)
pub const REG_CPU_ID: u8 = 0xda;

// X3 VCU registers (BOARD_VCU = 0x16)
pub const REG_SN: u8 = 0x10;
pub const REG_ECU_VERSION: u8 = 0x17;
pub const REG_MCU_VERSION: u8 = 0x18;
pub const REG_BMS1_VERSION: u8 = 0x19;
pub const REG_BMS2_VERSION: u8 = 0x1a;
pub const REG_FUN_DISPLAY_BOOL: u8 = 0x1b;
pub const REG_BOOL: u8 = 0x1c;
pub const REG_FUN_BOOL: u8 = 0x1d;
pub const REG_FUN_BOOL2: u8 = 0x1e;
pub const REG_FUN_BOOL3: u8 = 0x1f;
pub const REG_ECU_PN: u8 = 0x20;
pub const REG_INSTRUMENT_KEY: u8 = 0x2e;
pub const REG_FUN_BOOL4: u8 = 0x2f;
pub const REG_FUN_DISPLAY_BOOL2: u8 = 0x30;
pub const REG_FUN_DISPLAY_BOOL3: u8 = 0x31;
pub const REG_FUN_DISPLAY_BOOL4: u8 = 0x32;
pub const REG_FUN_DISPLAY_BOOL5: u8 = 0x33;
pub const REG_RATED_SPEED: u8 = 0x46;
pub const REG_LIMIT_SPEED: u8 = 0x48;
pub const REG_BATTERY: u8 = 0x55;
pub const REG_SPEED: u8 = 0x57;
pub const REG_ERROR_CODE: u8 = 0x58;
pub const REG_WARN_CODE: u8 = 0x59;
pub const REG_GEAR_MODE: u8 = 0x5a;
pub const REG_LEFT_MILEAGE: u8 = 0x5f;
pub const REG_MILEAGE: u8 = 0x62;
pub const REG_SINGLE_MILEAGE: u8 = 0x68;
pub const REG_RUNNING_TIME: u8 = 0x69;
pub const REG_BODY_TEMP: u8 = 0x6b;

// X3 TFT / Display register (BOARD_DIS = 0x23)
pub const REG_DIS_VERSION: u8 = 0x01;

// X3 BLE register (BOARD_BLE = 0x04)
pub const REG_BLE_VERSION: u8 = 0x01;

// X3 MCU register (BOARD_MCU = 0x02)
pub const REG_MCU_PN: u8 = 0x10;

// X3 BMS registers (BOARD_BMS1 = 0x07 / BOARD_BMS2 = 0x06)
pub const REG_BATTERY_SN: u8 = 0x02;
pub const REG_BMS_CYCLE_COUNT: u8 = 0x59;
pub const REG_VOLTAGE: u8 = 0x8c;
pub const REG_CURRENT: u8 = 0x8d;
pub const REG_BMS_SOC: u8 = 0x8f;
pub const REG_TIME_FULL: u8 = 0x94;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProtocolGen {
    /// BLE Encryption2 (`0x5A 0xA5`) — verified on Max G3, ZT3 Pro, F3 / F3 Pro.
    #[default]
    Gen2,
    /// WiFi / Gen3 framing (`0x5A 0xB5`).
    Gen3,
}

impl ProtocolGen {
    pub fn sync2(self) -> u8 {
        match self {
            ProtocolGen::Gen2 => SYNC2_GEN2,
            ProtocolGen::Gen3 => SYNC2_GEN3,
        }
    }

    pub fn ecb_input(self) -> [u8; 16] {
        match self {
            ProtocolGen::Gen2 => crate::crypto::FW_DATA,
            ProtocolGen::Gen3 => [0u8; 16],
        }
    }

    pub fn initial_key2(self) -> Option<&'static [u8]> {
        match self {
            ProtocolGen::Gen2 => Some(&crate::crypto::FW_DATA),
            ProtocolGen::Gen3 => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedFrame {
    pub length: usize,
    pub board_id: u8,
    pub cmd: u8,
    pub index: u8,
    pub data: Vec<u8>,
}

pub fn build_frame(target: u8, cmd: u8, index: u8, data: &[u8], gen: ProtocolGen) -> Vec<u8> {
    assert!(data.len() <= 255, "Frame data too long: {} > 255", data.len());
    let mut out = Vec::with_capacity(7 + data.len());
    out.push(SYNC1);
    out.push(gen.sync2());
    out.push(data.len() as u8);
    out.push(BT_ID);
    out.push(target);
    out.push(cmd);
    out.push(index);
    out.extend_from_slice(data);
    out
}

pub fn parse_frame(decrypted: &[u8]) -> Option<ParsedFrame> {
    if decrypted.len() < 7 {
        return None;
    }
    if decrypted[0] != SYNC1 || (decrypted[1] != SYNC2_GEN2 && decrypted[1] != SYNC2_GEN3) {
        return None;
    }
    if decrypted[4] != BT_ID {
        return None;
    }
    let length = decrypted[2] as usize;
    if decrypted.len() < 7 + length {
        return None;
    }
    Some(ParsedFrame {
        length,
        board_id: decrypted[3],
        cmd: decrypted[5],
        index: decrypted[6],
        data: decrypted[7..7 + length].to_vec(),
    })
}

pub fn build_read(target: u8, register: u8, read_len: u8, gen: ProtocolGen) -> Vec<u8> {
    build_frame(target, CMD_READ, register, &[read_len], gen)
}

pub fn build_pre_comm(ble_board: u8, gen: ProtocolGen) -> Vec<u8> {
    build_frame(ble_board, CMD_PRE_COMM, 0x00, &[], gen)
}

pub fn build_set_pwd(ble_board: u8, password: &[u8; 16], gen: ProtocolGen) -> Vec<u8> {
    build_frame(ble_board, CMD_SET_PWD, 0x00, password, gen)
}

pub fn build_auth(ble_board: u8, sn: &[u8], gen: ProtocolGen) -> Vec<u8> {
    let n = sn.len().min(14);
    build_frame(ble_board, CMD_AUTH, 0x00, &sn[..n], gen)
}

// X3 Identification & Firmware readers
pub fn read_sn(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_SN, 14, g) }
pub fn read_ecu_pn(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_ECU_PN, 16, g) }
pub fn read_mcu_pn(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.mcu, REG_MCU_PN, 16, g) }
pub fn read_battery_sn(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.bms1, REG_BATTERY_SN, 14, g) }
pub fn read_dis_version(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.dis, REG_DIS_VERSION, 2, g) }
pub fn read_ble_version(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.ble, REG_BLE_VERSION, 2, g) }
pub fn read_ecu_version(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_ECU_VERSION, 2, g) }
pub fn read_mcu_version(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_MCU_VERSION, 2, g) }
pub fn read_bms1_version(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_BMS1_VERSION, 2, g) }
pub fn read_bms2_version(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_BMS2_VERSION, 2, g) }

// X3 Telemetry readers
pub fn read_battery(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_BATTERY, 2, g) }
pub fn read_speed_live(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_SPEED, 2, g) }
pub fn read_left_mileage(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_LEFT_MILEAGE, 2, g) }
pub fn read_speed_limit(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_LIMIT_SPEED, 2, g) }
pub fn read_rated_speed(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_RATED_SPEED, 2, g) }
pub fn read_mileage(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_MILEAGE, 4, g) }
pub fn read_single_mileage(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_SINGLE_MILEAGE, 2, g) }
pub fn read_running_time(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_RUNNING_TIME, 2, g) }
pub fn read_body_temp(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_BODY_TEMP, 2, g) }
pub fn read_error_code(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_ERROR_CODE, 2, g) }
pub fn read_warn_code(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_WARN_CODE, 2, g) }
pub fn read_gear_mode(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_GEAR_MODE, 2, g) }
pub fn read_bool_flags(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_BOOL, 2, g) }
pub fn read_voltage(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.bms1, REG_VOLTAGE, 2, g) }
pub fn read_current(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.bms1, REG_CURRENT, 2, g) }
pub fn read_bms_soc(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.bms1, REG_BMS_SOC, 2, g) }
pub fn read_cycle_count(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.bms1, REG_BMS_CYCLE_COUNT, 2, g) }
pub fn read_time_full(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.bms1, REG_TIME_FULL, 2, g) }

// X3 Extended hardware / feature-flag readers (VCU = 0x16)
pub fn read_fun_display_bool(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_FUN_DISPLAY_BOOL, 2, g) }
pub fn read_fun_bool(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_FUN_BOOL, 2, g) }
pub fn read_fun_bool2(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_FUN_BOOL2, 2, g) }
pub fn read_fun_bool3(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_FUN_BOOL3, 2, g) }
pub fn read_instrument_key(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_INSTRUMENT_KEY, 2, g) }
pub fn read_fun_bool4(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_FUN_BOOL4, 2, g) }
pub fn read_fun_display_bool2(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_FUN_DISPLAY_BOOL2, 2, g) }
pub fn read_fun_display_bool3(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_FUN_DISPLAY_BOOL3, 2, g) }
pub fn read_fun_display_bool4(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_FUN_DISPLAY_BOOL4, 2, g) }
pub fn read_fun_display_bool5(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_FUN_DISPLAY_BOOL5, 2, g) }
pub fn read_vcu_cpu_id(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.vcu, REG_CPU_ID, 12, g) }
pub fn read_mcu_cpu_id(r: &BoardRoles, g: ProtocolGen) -> Vec<u8> { build_read(r.mcu, REG_CPU_ID, 12, g) }

// Serial / Region write (VCU:0x10, 14-byte ASCII SN)
pub fn build_write_sn(r: &BoardRoles, sn_14: &[u8], g: ProtocolGen) -> Vec<u8> {
    let mut payload = vec![0u8; 14];
    let n = sn_14.len().min(14);
    payload[..n].copy_from_slice(&sn_14[..n]);
    build_frame(r.vcu, CMD_WRITE, REG_SN, &payload, g)
}

// IAP firmware flashing frame builders
pub fn build_iap_begin(target: u8, firmware_len: u32, g: ProtocolGen) -> Vec<u8> {
    let bytes = firmware_len.to_le_bytes();
    build_frame(target, CMD_IAP_BEGIN, 0x00, &bytes, g)
}

pub fn build_iap_write(target: u8, block_idx: u8, chunk: &[u8], g: ProtocolGen) -> Vec<u8> {
    build_frame(target, CMD_IAP_WRITE, block_idx, chunk, g)
}

pub fn build_iap_verify(target: u8, checksum: u32, g: ProtocolGen) -> Vec<u8> {
    let bytes = checksum.to_le_bytes();
    build_frame(target, CMD_IAP_VERIFY, 0x00, &bytes, g)
}

pub fn build_iap_reset(target: u8, g: ProtocolGen) -> Vec<u8> {
    build_frame(target, CMD_IAP_RESET, 0x00, &[], g)
}

pub fn iap_error_label(code: u8) -> &'static str {
    match code {
        0x00 => "OK",
        0x06 => "IAP_BUSY (flash busy erasing/writing)",
        0x07 => "IAP_FORM (packet format / alignment error)",
        0x08 => "IAP_CRC (checksum mismatch)",
        0x09 => "IAP_RESET (sequence error / bootloader aborted)",
        0x0a => "IAP_BOUNDS (address overflow or restricted target)",
        _ => "IAP_REJECTED (bootloader declined command)",
    }
}

/// Simple 32-bit additive checksum used for IAP verification framing.
pub fn firmware_sum32(data: &[u8]) -> u32 {
    data.iter().fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

pub fn fmt_version(v: Option<u16>) -> String {
    match v {
        Some(0) => "0.0.0".to_string(),
        Some(n) => format!("{}.{}.{}", (n >> 8) & 0xff, (n >> 4) & 0x0f, n & 0x0f),
        None => "—".to_string(),
    }
}

pub fn decode_ascii(bytes: &[u8]) -> String {
    bytes
        .iter()
        .copied()
        .filter(|&b| (0x20..=0x7e).contains(&b))
        .map(|b| b as char)
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn gear_mode_label(mode: u16) -> String {
    match mode {
        0 => "Park / Eco (0)".to_string(),
        1 => "Eco (1)".to_string(),
        2 => "Drive (2)".to_string(),
        3 => "Sport (3)".to_string(),
        4 => "Walk / Assist (4)".to_string(),
        other => format!("Mode {}", other),
    }
}

pub fn parse_u16_le(data: &[u8]) -> Option<u16> {
    if data.len() >= 2 {
        Some(u16::from_le_bytes([data[0], data[1]]))
    } else {
        None
    }
}

pub fn parse_i16_le(data: &[u8]) -> Option<i16> {
    if data.len() >= 2 {
        Some(i16::from_le_bytes([data[0], data[1]]))
    } else {
        None
    }
}

pub fn parse_u32_le(data: &[u8]) -> Option<u32> {
    if data.len() >= 4 {
        Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
    } else {
        None
    }
}
