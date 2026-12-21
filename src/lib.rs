//! NBDT — Ninebot X3 Diagnostic Tool (100% Rust + WebAssembly + Web Bluetooth).

pub mod boards;
pub mod crypto;
pub mod handshake;
pub mod model;
pub mod protocol;

#[cfg(target_arch = "wasm32")]
pub mod ble;
#[cfg(target_arch = "wasm32")]
pub mod storage;
#[cfg(target_arch = "wasm32")]
pub mod ui;

pub const BUILD_VERSION: &str = "2026.12.21-beta11";

#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(start)]
pub fn main() -> Result<(), JsValue> {
    ui::mount_app()
}
