//! Supported Ninebot X3 KickScooter board definitions and SN-prefix auto-detection.
//!
//! Supported models ONLY: Max G3 (HW 258), ZT3 Pro (HW 256), and F3 / F3 Pro (HW 259).
//! E3 and older generations are intentionally excluded.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardRoles {
    pub dis: u8,
    pub ble: u8,
    pub vcu: u8,
    pub mcu: u8,
    pub bms1: u8,
    pub bms2: u8,
    pub hep: u8,
}

impl Default for BoardRoles {
    fn default() -> Self {
        // Shared X3 layout across Max G3 (258), ZT3 Pro (256), and F3 / F3 Pro (259)
        Self {
            dis: 0x23,  // TFT (35)
            ble: 0x04,  // BLE (4)
            vcu: 0x16,  // VCU (22)
            mcu: 0x02,  // MCU (2)
            bms1: 0x07, // BMS1 (7)
            bms2: 0x06, // BMS2 (6)
            hep: 0x28,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnPrefixSpec {
    pub prefix: &'static str,
    pub hw_id: u16,
    pub model: &'static str,
    pub region: &'static str,
    pub region_name: &'static str,
    pub stock_speed: &'static str,
}

pub const SUPPORTED_HW_IDS: [u16; 3] = [256, 258, 259];

pub const SN_PREFIXES: [SnPrefixSpec; 16] = [
    // Max G3 (HW 258)
    SnPrefixSpec { prefix: "1CGA", hw_id: 258, model: "Max G3", region: "EU", region_name: "Europe", stock_speed: "25 km/h" },
    SnPrefixSpec { prefix: "1CGB", hw_id: 258, model: "Max G3", region: "DE", region_name: "Germany", stock_speed: "20 km/h" },
    SnPrefixSpec { prefix: "1CGC", hw_id: 258, model: "Max G3", region: "US", region_name: "United States (Standard)", stock_speed: "45 km/h" },
    SnPrefixSpec { prefix: "1CGD", hw_id: 258, model: "Max G3", region: "AUS", region_name: "Australia", stock_speed: "25 km/h (45 km/h)" },
    SnPrefixSpec { prefix: "1CGE", hw_id: 258, model: "Max G3", region: "US", region_name: "United States", stock_speed: "45 km/h" },
    SnPrefixSpec { prefix: "1CGI", hw_id: 258, model: "Max G3", region: "EU?", region_name: "Europe (unconfirmed)", stock_speed: "25 km/h" },
    // ZT3 Pro (HW 256)
    SnPrefixSpec { prefix: "1K1D", hw_id: 256, model: "ZT3 Pro", region: "DE", region_name: "Germany", stock_speed: "20 km/h" },
    SnPrefixSpec { prefix: "1K1E", hw_id: 256, model: "ZT3 Pro", region: "EU", region_name: "Europe", stock_speed: "25 km/h" },
    SnPrefixSpec { prefix: "1K1I", hw_id: 256, model: "ZT3 Pro", region: "Italy", region_name: "Italy", stock_speed: "25 km/h" },
    SnPrefixSpec { prefix: "1K1U", hw_id: 256, model: "ZT3 Pro", region: "US", region_name: "United States", stock_speed: "40 km/h" },
    SnPrefixSpec { prefix: "1K1Z", hw_id: 256, model: "ZT3 Pro", region: "CN", region_name: "China", stock_speed: "32 km/h" },
    // F3 / F3 Pro (HW 259)
    SnPrefixSpec { prefix: "1EFA", hw_id: 259, model: "F3 / F3 Pro", region: "CN", region_name: "China", stock_speed: "32 km/h" },
    SnPrefixSpec { prefix: "1EFB", hw_id: 259, model: "F3 / F3 Pro", region: "US", region_name: "United States", stock_speed: "32 km/h" },
    SnPrefixSpec { prefix: "1EFC", hw_id: 259, model: "F3 / F3 Pro", region: "US", region_name: "United States (Standard)", stock_speed: "35 km/h" },
    SnPrefixSpec { prefix: "1EFD", hw_id: 259, model: "F3 / F3 Pro", region: "DE", region_name: "Germany", stock_speed: "20 km/h" },
    SnPrefixSpec { prefix: "1EFE", hw_id: 259, model: "F3 / F3 Pro", region: "EU", region_name: "Europe", stock_speed: "25 km/h" },
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedModel {
    pub prefix: String,
    pub hw_id: u16,
    pub model: String,
    pub region: String,
    pub region_name: String,
    pub stock_speed: String,
    pub roles: BoardRoles,
}

impl DetectedModel {
    pub fn summary(&self) -> String {
        format!(
            "{} — {} ({}) [SN {}, ID {}]",
            self.model, self.region, self.stock_speed, self.prefix, self.hw_id
        )
    }
}

/// Auto-detect a supported X3 scooter from a serial number or advertised BLE name.
/// Returns `None` for E3 or any unknown/unsupported serial prefix.
pub fn match_model_by_sn(sn_or_name: &str) -> Option<DetectedModel> {
    let raw: String = sn_or_name
        .chars()
        .filter(|&c| c != '\0')
        .collect::<String>()
        .trim()
        .to_ascii_uppercase();

    if raw.len() < 4 {
        return None;
    }

    let start4 = &raw[..4];
    let spec = SN_PREFIXES
        .iter()
        .find(|s| s.prefix == start4)
        .or_else(|| {
            // Handle names like "NB-1K1E00001234" where a delimiter precedes the SN prefix.
            SN_PREFIXES.iter().find(|s| {
                raw.find(s.prefix).is_some_and(|idx| {
                    idx > 0 && !raw.as_bytes()[idx - 1].is_ascii_alphanumeric()
                })
            })
        })?;

    Some(DetectedModel {
        prefix: spec.prefix.to_string(),
        hw_id: spec.hw_id,
        model: spec.model.to_string(),
        region: spec.region.to_string(),
        region_name: spec.region_name.to_string(),
        stock_speed: spec.stock_speed.to_string(),
        roles: BoardRoles::default(),
    })
}

pub fn describe_roles(roles: &BoardRoles) -> String {
    format!(
        "dis=0x{:02X}, ble=0x{:02X}, vcu=0x{:02X}, mcu=0x{:02X}, bms1=0x{:02X}, bms2=0x{:02X}",
        roles.dis, roles.ble, roles.vcu, roles.mcu, roles.bms1, roles.bms2
    )
}
