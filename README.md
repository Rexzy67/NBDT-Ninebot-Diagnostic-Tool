<div align="center">
  <img src="assets/readme-banner.png" alt="NBDTools — Ninebot Diagnostic Tool" width="100%" />
</div>

<br />

> [!CAUTION]
> **Disclaimer:** NBDT is under active development on the `beta` branch. Use diagnostic and configuration features responsibly and verify local laws and safety guidelines before modifying any electric scooter. The developers assume no responsibility for hardware damage, voided warranties, or legal issues resulting from the use of this software.

## Overview

**NBDT (Ninebot Diagnostic Tool)**, branded as **NBDTools**, is an open-source browser-based utility for diagnosing, inspecting, and troubleshooting **Segway-Ninebot X3 generation** electric scooters over Bluetooth Low Energy (BLE).

The current application compiles to **100% client-side Rust + WebAssembly** and communicates directly with supported scooters via **Web Bluetooth** — no backend server or native install is required. All Encryption2 cryptography runs locally in the browser and is verified against the Python reference vectors in `tests/vectors.json`.

---

## Project Status

| Area | Status | Details |
| :--- | :--- | :--- |
| Rust/WASM Core & Crypto | Implemented | Pure Rust SHA-1, SHA-256, AES-128, `derive_key`, `JavaRandom`, non-SN checksum, and SN-mode CTR + CBC-MAC verified against `tests/vectors.json`. |
| X3 Protocol & Board Map | Implemented | Frame builders/parsers and 16 SN-prefix mappings across Max G3, ZT3 Pro, and F3 / F3 Pro (`E3` intentionally excluded). |
| Telemetry & Identity Dashboard | Implemented | Reads 28 registers automatically: serial number, region code, HW ID, part numbers, 6 firmware versions (VCU, MCU, TFT, BLE, BMS1, BMS2), battery/power stats, odometer, temperatures, and fault codes. |
| Session Key Persistence | Implemented | Optional local pairing key storage (`localStorage`: `nbdt.sessions.v1`, `nbdt.prefs.v3`) plus manual 32-hex / `segway://` import. |
| Connect Screen Redesign | In Progress (Beta) | Rebuilt around the NBDTools brand mark and matte obsidian hardware-tool layout; lists permitted Web Bluetooth devices and saved sessions alongside on-demand scanning. |
| Encryption2 Auth Flow Rewrite | In Progress (Beta) | Ground-up rewrite of `src/handshake.rs` resolving challenge-invalidation, name/gen fallback, and `SET_PWD` -> `AUTH` counter-desync edge cases. Hardware verification ongoing. |
| Scooter Settings Editor | Planned | Read/write toggles and configurable parameters matching the official Ninebot app. |
| Firmware Flasher & Repository | Planned | Guided firmware selection and flashing workflow with compatible firmware packages. |
| Guides & Tutorials Library | Planned | Expanded in-app troubleshooting guides, error code lookup, and hardware tutorials (ST-Link, battery replacement). |

---

## Currently Working On (`beta`)

- **Ground-up Authentication Rewrite (`src/handshake.rs`):**
  - Clean phase-separated state machine (`PRE_COMM` -> `SET_PWD` -> `WAITING_FOR_BUTTON` -> `AUTH` -> `COMM`) with strict CBC-MAC validation (`rc == 0` only).
  - Drains stale RX bytes before each `PRE_COMM` attempt and uses patient timeouts so an in-flight challenge is not silently invalidated.
  - Iterates distinct `(bt_name, gen)` candidates (GATT `0x2A00` name vs. advertised name; Gen2 `0x5AA5` first, optional Gen3 `0x5AB5` fallback on echo).
  - Reconciles both observed scooter counter behaviors after `SET_PWD`: tries `(password, auth)` at `rx_ctr + 1` first, then `tx_max + 1` before ever falling back to `(bt_name, auth)`.
  - Read-only diagnostic alternate-key probing on `rc != 0` frames for debugging logs, with automatic redaction of auth challenges and pairing keys.
- **Connect Screen & UI Overhaul (`src/ui.rs`, `assets/style.css`):**
  - Replaced legacy `9Scoot` branding with the `NBDTools` lockup and mark.
  - Supports direct reconnection to previously permitted Web Bluetooth devices via `navigator.bluetooth.getDevices()` while keeping honest on-demand picker scanning.
  - Unified Troubleshooting & Guides view and collapsible Diagnostics panel (write mode override, fragment size, event log, raw frame export).
- **Real Hardware Verification:** Testing the rewritten handshake against Max G3 (`1CGBF2620C0838`), followed by ZT3 Pro and F3 / F3 Pro.

<br />

<div align="center">
  <img src="assets/handshake-flow.svg" alt="NBDT Encryption2 Handshake State Machine" width="100%" />
</div>

---

## Supported Models

NBDT currently targets **X3 generation** scooters only (shared board layout: `DIS=0x23`, `BLE=0x04`, `VCU=0x16`, `MCU=0x02`, `BMS1=0x07`, `BMS2=0x06`):

| Model | HW ID | Supported SN Prefixes | Regions |
| :--- | :--- | :--- | :--- |
| Ninebot Max G3 | `258` | `1CGA`, `1CGB`, `1CGC`, `1CGD`, `1CGE`, `1CGI` | EU, DE, US, AUS |
| Ninebot ZT3 Pro | `256` | `1K1D`, `1K1E`, `1K1I`, `1K1U`, `1K1Z` | DE, EU, Italy, US, CN |
| Ninebot F3 / F3 Pro | `259` | `1EFA`, `1EFB`, `1EFC`, `1EFD`, `1EFE` | CN, US, DE, EU |

---

## Upcoming Features

- **Scooter Settings:** Editable vehicle settings and mode options directly from the dashboard.
- **Firmware Flasher:** Guided firmware flashing flow with pre-flight validation.
- **Firmware Repository:** Curated compatibility list and firmware archive for supported X3 models.
- **Troubleshooting & Error Reference:** Searchable error/warning code index and diagnostic checklists.
- **Hardware Tutorials:** Step-by-step guides covering topics from ST-Link recovery to battery servicing.

---

## Requirements

- **Browser:** Chrome on Android, or Chrome / Edge on desktop (Web Bluetooth API required).
- **Origin:** Served over **HTTPS** (such as GitHub Pages) or `localhost`.
- **Scooter state:** Powered on with display awake and disconnected from the official Segway Mobility app.

---

## Repository Structure

```text
NBDT/
├── assets/
│   ├── index.html          # Static entry shell for GitHub Pages
│   ├── style.css           # Matte obsidian UI stylesheet
│   ├── nbdtools-logo.png   # Full NBDTools lockup (transparent)
│   ├── nbdtools-mark.png   # Square NBDTools icon mark (favicon / header)
│   ├── readme-banner.png   # README header banner
│   └── handshake-flow.svg  # Encryption2 handshake architecture diagram
├── src/
│   ├── lib.rs              # Crate entry & BUILD_VERSION
│   ├── ble.rs              # Web Bluetooth transport & GATT bindings
│   ├── boards.rs           # X3 board IDs and SN-prefix auto-detection
│   ├── crypto.rs           # Pure Rust Encryption2 primitives
│   ├── handshake.rs        # Rewritten auth state machine & dashboard reader
│   ├── model.rs            # Typed domain models, events, and prefs
│   ├── protocol.rs         # Frame builders/parsers & X3 register map
│   ├── storage.rs          # localStorage session/preference helpers
│   └── ui.rs               # Pure Rust DOM renderer & state controller
├── tests/
│   ├── crypto_vectors.rs   # Byte-for-byte crypto verification tests
│   ├── generate_vectors.py # Python vector generator
│   ├── protocol_handshake.rs # Mock-scooter handshake & edge-case tests
│   └── vectors.json        # Deterministic reference vectors
├── backend/vendor/         # Reference Python files (Apache-2.0, NootNooot)
└── .github/workflows/
    └── pages.yml           # CI tests, WASM build, and GitHub Pages deploy
```

---

## Local Development

```bash
# Regenerate crypto reference vectors (optional)
python -m pip install pycryptodome
python tests/generate_vectors.py

# Run Rust unit & handshake simulation tests
cargo test --locked

# Build the WebAssembly release binary
cargo build --locked --target wasm32-unknown-unknown --release

# Package static output (requires wasm-bindgen CLI matching Cargo.toml)
mkdir -p dist/pkg
wasm-bindgen --target web --no-typescript --out-dir dist/pkg target/wasm32-unknown-unknown/release/nbdt.wasm
cp assets/index.html assets/style.css assets/nbdtools-logo.png assets/nbdtools-mark.png dist/
```

GitHub Pages deploys automatically on pushes to `main` and `beta` via [`.github/workflows/pages.yml`](.github/workflows/pages.yml).

---

## Community & Support

For test logs, hardware reports, development updates, or contributions, join the Discord server:

- **Discord:** [discord.gg/dQTxxHCexX](https://discord.gg/dQTxxHCexX)

---

## Credits & Attribution

- **BLE Handshake & `Encryption2` Reference:** [`sfw9/g3-connect`](https://github.com/sfw9/g3-connect) — critical reference for the verified Ninebot MAX G3 Web Bluetooth pairing flow (single-write 29-byte ATT frames, chained RX/TX counters, 500 ms repeat cadence, and WebCrypto validation).
- **Protocol & Crypto Reference:** `segway-ninebot-ble-cli` (Copyright 2026 NootNooot, Apache License 2.0; see `backend/vendor/LICENSE` and `backend/vendor/NOTICE`).
- **License:** NBDT is licensed under the MIT License (see `Cargo.toml`).
- Segway and Ninebot are trademarks of their respective owners. NBDT is an unofficial, independently developed project and is not affiliated with or endorsed by Segway Inc. or Ninebot.
