//! Strongly typed domain models for dashboard data, handshake events, and saved sessions.

use crate::boards::DetectedModel;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirmwareVersions {
    pub vcu: Option<u16>,
    pub mcu: Option<u16>,
    pub display: Option<u16>,
    pub ble: Option<u16>,
    pub bms1: Option<u16>,
    pub bms2: Option<u16>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScooterIdentification {
    pub serial_number: String,
    pub vcu_part_number: Option<String>,
    pub mcu_part_number: Option<String>,
    pub battery_serial: Option<String>,
    pub model: Option<DetectedModel>,
    pub versions: FirmwareVersions,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Telemetry {
    pub battery_pct: Option<u16>,
    pub bms_soc_pct: Option<u16>,
    pub voltage_v: Option<f64>,
    pub current_a: Option<f64>,
    pub power_w: Option<i32>,
    pub bms_cycles: Option<u16>,
    pub time_to_full_min: Option<u16>,
    pub speed_kmh: Option<f64>,
    pub speed_limit_kmh: Option<u16>,
    pub rated_speed_kmh: Option<u16>,
    pub range_km: Option<f64>,
    pub odometer_km: Option<f64>,
    pub trip_km: Option<f64>,
    pub trip_time_s: Option<u16>,
    pub body_temp_c: Option<f64>,
    pub gear_mode: Option<u16>,
    pub error_code: Option<u16>,
    pub warn_code: Option<u16>,
    pub status_flags: Option<u16>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DashboardData {
    pub bt_name: String,
    pub ident: ScooterIdentification,
    pub telemetry: Telemetry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Ok,
    Warn,
    Error,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WriteMode {
    /// Prefer writeWithoutResponse when available (matches official Segway app).
    #[default]
    Auto,
    WithResponse,
    WithoutResponse,
}

#[derive(Clone, Debug)]
pub enum HandshakeEvent {
    Status { step: String, detail: Option<String> },
    PromptPowerButton { has_stored_pwd: bool },
    WaitingConfirmation,
    SerialDetected(String),
    PasswordAccepted { sn: String, password: [u8; 16] },
    ReadProgress { field: &'static str, done: usize, total: usize },
    Log { level: LogLevel, msg: String },
    Frame { dir: &'static str, label: &'static str, len: usize, rc: Option<u8>, hex: String },
}

/// Stored session record (compatible with `nbdt.sessions.v1` in browser `localStorage`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionRecord {
    pub bt_name: String,
    #[serde(default)]
    pub password_hex: Option<String>,
    #[serde(default)]
    pub sn: Option<String>,
    #[serde(default)]
    pub gen: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub sn_prefix: Option<String>,
    #[serde(default)]
    pub updated_at: Option<u64>,
}

/// Stored user preferences (compatible with `nbdt.prefs.v3`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Prefs {
    #[serde(default = "default_true")]
    pub remember_password: bool,
    #[serde(default = "default_fragment")]
    pub fragment_size: usize,
    #[serde(default)]
    pub write_mode: WriteMode,
}

fn default_true() -> bool {
    true
}

fn default_fragment() -> usize {
    512
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            remember_password: true,
            fragment_size: 512,
            write_mode: WriteMode::Auto,
        }
    }
}
