//! Pure Rust DOM renderer and state controller for NBDTools / NBDT.
//!
//! Layout follows a crisp, restrained hardware-diagnostic aesthetic:
//! - Full-width header with the NBDTools mark/logo and Troubleshooting & Guides.
//! - Left-aligned Connect screen listing real permitted Web Bluetooth devices
//!   (`navigator.bluetooth.getDevices()`) and saved sessions, plus on-demand
//!   Bluetooth picker scanning. No fake placeholder scooters.
//! - Unified Busy/Pairing, Dashboard, Troubleshooting, and Diagnostics views.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::spawn_local;
use web_sys::{
    Document, Element, Event, HtmlButtonElement, HtmlInputElement, HtmlSelectElement,
};

use crate::ble::{
    is_secure_context, is_user_cancel, js_err_string, list_permitted_devices, request_scooter,
    web_bluetooth_supported, BluetoothDevice, BluetoothRemoteGattServer, WebBleTransport,
};
use crate::boards::{describe_roles, match_model_by_sn, BoardRoles, SN_PREFIXES};
use crate::crypto::{bytes_to_hex, hex_to_bytes, sha256, NbCrypto};
use crate::handshake::{
    change_region_serial, flash_firmware_iap, handshake_with_candidates, probe_register,
    read_dashboard, read_extended_hardware, FlashProgress, HandshakeConfig, HandshakeError,
    Transport,
};
use crate::model::{
    DashboardData, ExtendedHardware, FirmwareVersions, HandshakeEvent, LogLevel, Prefs,
    ScooterIdentification, SessionRecord, Telemetry, UnitSystem, WriteMode,
};
use crate::protocol::{fmt_version, gear_mode_label, ProtocolGen};
use crate::storage::{
    clear_all_sessions, delete_session, list_sessions, load_prefs, load_session, save_prefs,
    save_session,
};
use crate::BUILD_VERSION;

const WIKI_URL: &str = "https://github.com/Rexzy67/NBDT-Ninebot-Diagnostic-Tool-/wiki";
const REPO_URL: &str = "https://github.com/Rexzy67/NBDT-Ninebot-Diagnostic-Tool-";
const DISCORD_URL: &str = "https://discord.gg/dQTxxHCexX";

#[derive(Clone, Copy, PartialEq, Eq)]
enum DashTab {
    Overview,
    Toolkit,
    Flash,
    Dashboard,
    Settings,
}

impl DashTab {
    fn topbar_title(self) -> &'static str {
        match self {
            DashTab::Overview => "Scooter Overview",
            DashTab::Toolkit => "Toolkit",
            DashTab::Flash => "Firmware Flash",
            DashTab::Dashboard => "Live Dashboard",
            DashTab::Settings => "Settings",
        }
    }

    fn page_title(self, is_demo: bool) -> &'static str {
        match (self, is_demo) {
            (DashTab::Overview, true) => "NBDT - Overview (Demo)",
            (DashTab::Overview, false) => "NBDT - Overview",
            (DashTab::Toolkit, true) => "NBDT - Toolkit (Demo)",
            (DashTab::Toolkit, false) => "NBDT - Toolkit",
            (DashTab::Flash, true) => "NBDT - Flash (Demo)",
            (DashTab::Flash, false) => "NBDT - Flash",
            (DashTab::Dashboard, true) => "NBDT - Dashboard (Demo)",
            (DashTab::Dashboard, false) => "NBDT - Dashboard",
            (DashTab::Settings, true) => "NBDT - Settings (Demo)",
            (DashTab::Settings, false) => "NBDT - Settings",
        }
    }
}

#[derive(Clone)]
enum Screen {
    Home,
    Settings,
    Privacy,
    Licenses,
    Busy {
        step: String,
        detail: Option<String>,
        prompt_button: bool,
        waiting_confirm: bool,
        progress: Option<(usize, usize)>,
    },
    Dashboard {
        data: DashboardData,
        is_demo: bool,
    },
}

fn demo_dashboard_data() -> DashboardData {
    let model = match_model_by_sn("1CGBDEMO00001");
    DashboardData {
        bt_name: "1CGBDEMO00001".into(),
        ident: ScooterIdentification {
            serial_number: "1CGBDEMO00001".into(),
            vcu_part_number: Some("VCU-G3-DE-DEMO".into()),
            mcu_part_number: Some("MCU-G3-DEMO-01".into()),
            battery_serial: Some("BAT1DEMO000042".into()),
            model,
            versions: FirmwareVersions {
                vcu: Some(0x0218),
                mcu: Some(0x0160),
                display: Some(0x0152),
                ble: Some(0x0045),
                bms1: Some(0x0134),
                bms2: Some(0x0000),
            },
        },
        telemetry: Telemetry {
            battery_pct: Some(84),
            bms_soc_pct: Some(83),
            voltage_v: Some(51.40),
            current_a: Some(-0.85),
            power_w: Some(-44),
            bms_cycles: Some(14),
            time_to_full_min: Some(65535),
            speed_kmh: Some(0.0),
            speed_limit_kmh: Some(20),
            rated_speed_kmh: Some(20),
            range_km: Some(41.5),
            odometer_km: Some(186.42),
            trip_km: Some(6.80),
            trip_time_s: Some(1345),
            body_temp_c: Some(24.5),
            gear_mode: Some(3),
            error_code: Some(0),
            warn_code: Some(0),
            status_flags: Some(0x0B41),
        },
        extended: ExtendedHardware {
            fun_display_bool: Some(0xE85F),
            fun_bool: Some(0x9CA6),
            fun_bool2: Some(0x8181),
            fun_bool3: Some(0x0A00),
            instrument_key: Some(0x0004),
            fun_bool4: Some(0x0010),
            fun_display_bool2: Some(0x85E0),
            fun_display_bool3: Some(0xFE9B),
            fun_display_bool4: Some(0x0040),
            fun_display_bool5: Some(0x0000),
            cipher: Some("tea".into()),
            transport_cipher: Some("Encryption2 (AES-128 CTR + CBC-MAC)".into()),
            has_unique_encryption: Some(true),
            flashing_unrestricted: Some(true),
            vcu_uid: Some("FF0000000000000000000001".into()),
            mcu_uid: Some("FF0000000000000000000002".into()),
            random_register: Some("6366772E7368".into()),
            uid_source: Some("Demo sample".into()),
            captured_at: Some("Demo sample".into()),
        },
    }
}

struct ActiveConn {
    transport: WebBleTransport,
    crypto: NbCrypto,
    roles: BoardRoles,
    gen: ProtocolGen,
    sn_str: String,
}

struct AppState {
    screen: Screen,
    dash_tab: DashTab,
    error: Option<String>,
    logs: Vec<(String, LogLevel, String)>,
    frames: Vec<(String, &'static str, &'static str, usize, Option<u8>, String)>,
    prefs: Prefs,
    manual_key_input: String,
    permitted_devices: Vec<BluetoothDevice>,
    scanning_known: bool,
    conn: Option<ActiveConn>,
    active_cancel: Option<Rc<Cell<bool>>>,
    active_gatt: Option<BluetoothRemoteGattServer>,
    busy_op: bool,
    diagnostics_open: bool,
    hw_details_open: bool,
    mobile_menu_open: bool,
    confirm_clear_keys: bool,
    settings_notice: Option<String>,
    probe_board: String,
    probe_reg: String,
    probe_len: String,
    probe_result: Option<String>,
    region_target_prefix: String,
    region_confirm: bool,
    region_status: Option<(bool, String)>,
    flash_target: u8,
    flash_file_name: Option<String>,
    flash_file_bytes: Option<Vec<u8>>,
    flash_file_sha256: Option<String>,
    flash_ack_risk: bool,
    flash_progress: Option<FlashProgress>,
    flash_result: Option<(bool, String)>,
}

impl AppState {
    fn new() -> Self {
        Self {
            screen: Screen::Home,
            dash_tab: DashTab::Overview,
            error: None,
            logs: Vec::new(),
            frames: Vec::new(),
            prefs: load_prefs(),
            manual_key_input: String::new(),
            permitted_devices: Vec::new(),
            scanning_known: false,
            conn: None,
            active_cancel: None,
            active_gatt: None,
            busy_op: false,
            diagnostics_open: false,
            hw_details_open: false,
            mobile_menu_open: false,
            confirm_clear_keys: false,
            settings_notice: None,
            probe_board: "0x16".into(),
            probe_reg: "0xDA".into(),
            probe_len: "12".into(),
            probe_result: None,
            region_target_prefix: String::new(),
            region_confirm: false,
            region_status: None,
            flash_target: 0x16,
            flash_file_name: None,
            flash_file_bytes: None,
            flash_file_sha256: None,
            flash_ack_risk: false,
            flash_progress: None,
            flash_result: None,
        }
    }

    fn push_log(&mut self, level: LogLevel, msg: String) {
        let t = now_label();
        if self.logs.len() >= 300 {
            self.logs.remove(0);
        }
        self.logs.push((t, level, msg));
    }

    fn push_frame(
        &mut self,
        dir: &'static str,
        label: &'static str,
        len: usize,
        rc: Option<u8>,
        hex: String,
    ) {
        let t = now_label();
        if self.frames.len() >= 350 {
            self.frames.remove(0);
        }
        self.frames.push((t, dir, label, len, rc, hex));
    }

    fn logs_text(&self) -> String {
        self.logs
            .iter()
            .map(|(t, _, m)| format!("[{t}] {m}"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn frames_text(&self) -> String {
        self.frames
            .iter()
            .map(|(t, d, lbl, len, rc, hex)| {
                let rc_str = rc.map(|v| format!(" rc={v}")).unwrap_or_default();
                format!("[{t}] {d:<6} {lbl:<8} ({len}B{rc_str}): {hex}")
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

// ---------------------------------------------------------------------------
// DOM & SVG helpers
// ---------------------------------------------------------------------------

fn now_label() -> String {
    let d = js_sys::Date::new_0();
    format!("{:02}:{:02}:{:02}", d.get_hours(), d.get_minutes(), d.get_seconds())
}

fn doc() -> Document {
    web_sys::window().expect("window").document().expect("document")
}

fn el(tag: &str, class: &str) -> Element {
    let e = doc().create_element(tag).expect("create element");
    if !class.is_empty() {
        e.set_class_name(class);
    }
    e
}

fn text_el(tag: &str, class: &str, text: &str) -> Element {
    let e = el(tag, class);
    e.set_text_content(Some(text));
    e
}

fn svg_el(class: &str, inner_svg: &str) -> Element {
    let span = el("span", class);
    span.set_inner_html(inner_svg);
    span
}

fn append(parent: &Element, child: &Element) {
    let _ = parent.append_child(child);
}

fn button(label: &str, class: &str, mut on_click: impl FnMut() + 'static) -> HtmlButtonElement {
    let btn: HtmlButtonElement = el("button", class).dyn_into().expect("button");
    btn.set_type("button");
    btn.set_text_content(Some(label));
    let closure = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        on_click();
    });
    let _ = btn.add_event_listener_with_callback("click", closure.as_ref().unchecked_ref());
    closure.forget();
    btn
}

fn icon_button(
    icon_svg: &str,
    label: &str,
    icon_after: bool,
    class: &str,
    mut on_click: impl FnMut() + 'static,
) -> HtmlButtonElement {
    let btn: HtmlButtonElement = el("button", class).dyn_into().expect("button");
    btn.set_type("button");
    let ico = svg_el("", icon_svg);
    let lbl = text_el("span", "", label);
    if icon_after {
        append(&btn, &lbl);
        append(&btn, &ico);
    } else {
        append(&btn, &ico);
        append(&btn, &lbl);
    }
    let closure = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        on_click();
    });
    let _ = btn.add_event_listener_with_callback("click", closure.as_ref().unchecked_ref());
    closure.forget();
    btn
}

const SVG_BT: &str = r#"<svg class="ico-lg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m7 7 10 10-5 5V2l5 5L7 17"/></svg>"#;
const SVG_BT_SM: &str = r#"<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m7 7 10 10-5 5V2l5 5L7 17"/></svg>"#;
const SVG_HELP: &str = r#"<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M9.6 9a2.5 2.5 0 0 1 4.9.8c0 1.6-2.5 2.2-2.5 3.7"/><circle cx="12" cy="17.2" r=".6" fill="currentColor"/></svg>"#;
const SVG_REFRESH: &str = r#"<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 16h5v5"/></svg>"#;
const SVG_ARROW_RIGHT: &str = r#"<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>"#;
const SVG_POWER: &str = r#"<svg class="ico-lg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/></svg>"#;
const SVG_LINK: &str = r#"<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>"#;
const SVG_KEY: &str = r#"<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 9.3-9.3"/><path d="m17 6 3 3"/><path d="m14.5 8.5 2 2"/></svg>"#;
const SVG_GRID: &str = r#"<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>"#;
const SVG_WRENCH: &str = r#"<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/></svg>"#;
const SVG_BOLT: &str = r#"<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>"#;
const SVG_GAUGE: &str = r#"<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/></svg>"#;
const SVG_LOGOUT: &str = r#"<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>"#;
const SVG_GEAR: &str = r#"<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>"#;
const SVG_FLASK: &str = r#"<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 2v7.31L4.88 18.2A2 2 0 0 0 6.6 21h10.8a2 2 0 0 0 1.72-2.8L14 9.31V2"/><path d="M8.5 2h7"/><path d="M7 16h10"/></svg>"#;
const SVG_MENU: &str = r#"<svg class="ico-lg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><line x1="4" y1="7" x2="20" y2="7"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="17" x2="20" y2="17"/></svg>"#;
const SVG_CLOSE: &str = r#"<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>"#;
const SVG_CHIP: &str = r#"<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="6" y="6" width="12" height="12" rx="2"/><rect x="9.5" y="9.5" width="5" height="5"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/></svg>"#;

fn screen_title(screen: &Screen, dash_tab: DashTab) -> &'static str {
    match screen {
        Screen::Home => "NBDT - Connect",
        Screen::Settings => "NBDT - Settings",
        Screen::Privacy => "NBDT - Privacy Policy",
        Screen::Licenses => "NBDT - Open Source Licenses",
        Screen::Busy { .. } => "NBDT - Connecting",
        Screen::Dashboard { is_demo, .. } => dash_tab.page_title(*is_demo),
    }
}

fn switch_dash_tab(root: &Element, state: &Rc<RefCell<AppState>>, next: DashTab) {
    if state.borrow().dash_tab == next {
        if state.borrow().mobile_menu_open {
            state.borrow_mut().mobile_menu_open = false;
            render(root, state);
        }
        return;
    }
    state.borrow_mut().mobile_menu_open = false;
    if let Some(view) = doc().query_selector(".page-view").ok().flatten() {
        let _ = view.class_list().add_1("fade-out");
        let r = root.clone();
        let st_rc = Rc::clone(state);
        spawn_local(async move {
            crate::ble::sleep_ms(115).await;
            let mut st = st_rc.borrow_mut();
            st.dash_tab = next;
            st.confirm_clear_keys = false;
            st.settings_notice = None;
            drop(st);
            render(&r, &st_rc);
        });
    } else {
        let mut st = state.borrow_mut();
        st.dash_tab = next;
        st.confirm_clear_keys = false;
        st.settings_notice = None;
        drop(st);
        render(root, state);
    }
}

fn navigate(root: &Element, state: &Rc<RefCell<AppState>>, next: Screen) {
    if let Some(view) = doc().query_selector(".page-view").ok().flatten() {
        let _ = view.class_list().add_1("fade-out");
        let r = root.clone();
        let st_rc = Rc::clone(state);
        spawn_local(async move {
            crate::ble::sleep_ms(115).await;
            st_rc.borrow_mut().screen = next;
            st_rc.borrow_mut().confirm_clear_keys = false;
            st_rc.borrow_mut().settings_notice = None;
            render(&r, &st_rc);
        });
    } else {
        let mut st = state.borrow_mut();
        st.screen = next;
        st.confirm_clear_keys = false;
        st.settings_notice = None;
        drop(st);
        render(root, state);
    }
}

fn ext_link(label: &str, href: &str, class: &str) -> Element {
    let a = el("a", class);
    let _ = a.set_attribute("href", href);
    let _ = a.set_attribute("target", "_blank");
    let _ = a.set_attribute("rel", "noopener noreferrer");
    a.set_text_content(Some(label));
    a
}

fn parse_manual_password(raw: &str) -> Result<Option<[u8; 16]>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let hex_part = if trimmed.starts_with("segway://") {
        trimmed
            .split('?')
            .nth(1)
            .and_then(|q| q.split('&').find_map(|pair| pair.strip_prefix("pwd=")))
            .unwrap_or(trimmed)
    } else {
        trimmed
    };
    let bytes = hex_to_bytes(hex_part)
        .filter(|b| b.len() == 16)
        .ok_or_else(|| {
            "Manual key must be 32 hex characters (16 bytes) or a segway://credentials?pwd= link."
                .to_string()
        })?;
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(Some(out))
}

fn copy_to_clipboard(text: String) {
    if text.is_empty() {
        return;
    }
    if let Some(win) = web_sys::window() {
        let nav = win.navigator();
        if let Ok(clip) = js_sys::Reflect::get(&nav, &JsValue::from_str("clipboard")) {
            if !clip.is_undefined() && !clip.is_null() {
                if let Ok(fn_val) = js_sys::Reflect::get(&clip, &JsValue::from_str("writeText")) {
                    if let Ok(f) = fn_val.dyn_into::<js_sys::Function>() {
                        let _ = f.call1(&clip, &JsValue::from_str(&text));
                    }
                }
            }
        }
    }
}

pub fn mount_app() -> Result<(), JsValue> {
    let root = doc()
        .get_element_by_id("app")
        .ok_or_else(|| JsValue::from_str("Missing #app mount point"))?;
    let state = Rc::new(RefCell::new(AppState::new()));
    state.borrow_mut().push_log(
        LogLevel::Info,
        format!("NBDT Rust/WASM build {BUILD_VERSION} ready."),
    );
    match crate::crypto::self_test() {
        Ok(()) => state.borrow_mut().push_log(
            LogLevel::Ok,
            "WASM crypto self-test: PASS (g3-connect Gen2 + chained-counter vectors).".into(),
        ),
        Err(reason) => state.borrow_mut().push_log(
            LogLevel::Error,
            format!("WASM crypto self-test: FAIL ({reason})"),
        ),
    }
    render(&root, &state);
    refresh_permitted_devices(root, state);
    Ok(())
}

fn refresh_permitted_devices(root: Element, state: Rc<RefCell<AppState>>) {
    if !is_secure_context() || !web_bluetooth_supported() {
        return;
    }
    state.borrow_mut().scanning_known = true;
    spawn_local(async move {
        let devices = list_permitted_devices().await;
        let count = devices.len();
        {
            let mut st = state.borrow_mut();
            st.scanning_known = false;
            st.permitted_devices = devices;
            if count > 0 {
                st.push_log(
                    LogLevel::Info,
                    format!("Loaded {count} previously permitted Bluetooth device(s)."),
                );
            }
        }
        render(&root, &state);
    });
}

// ---------------------------------------------------------------------------
// Connection, rewritten auth flow, and dashboard reads
// ---------------------------------------------------------------------------

fn start_picker_flow(root: Element, state: Rc<RefCell<AppState>>, accept_all: bool) {
    if state.borrow().busy_op {
        return;
    }
    {
        let mut st = state.borrow_mut();
        st.busy_op = true;
        st.error = None;
        st.screen = Screen::Busy {
            step: "Select your scooter…".into(),
            detail: Some("Choose your Max G3, ZT3 Pro, or F3 from the browser picker.".into()),
            prompt_button: false,
            waiting_confirm: false,
            progress: None,
        };
    }
    render(&root, &state);

    spawn_local(async move {
        let device = match request_scooter(accept_all).await {
            Ok(d) => d,
            Err(e) => {
                let mut st = state.borrow_mut();
                st.busy_op = false;
                st.screen = Screen::Home;
                if is_user_cancel(&e) {
                    st.push_log(LogLevel::Warn, "Device selection canceled.".into());
                } else {
                    let msg = js_err_string(&e);
                    st.error = Some(msg.clone());
                    st.push_log(LogLevel::Error, format!("Picker error: {msg}"));
                }
                drop(st);
                render(&root, &state);
                return;
            }
        };
        connect_with_device(root, state, device).await;
    });
}

fn start_direct_connect(root: Element, state: Rc<RefCell<AppState>>, device: BluetoothDevice) {
    if state.borrow().busy_op {
        return;
    }
    {
        let mut st = state.borrow_mut();
        st.busy_op = true;
        st.error = None;
        st.screen = Screen::Busy {
            step: format!(
                "Connecting to {}…",
                device.name().unwrap_or_else(|| "scooter".into())
            ),
            detail: Some("Opening Bluetooth GATT link".into()),
            prompt_button: false,
            waiting_confirm: false,
            progress: None,
        };
    }
    render(&root, &state);

    spawn_local(async move {
        connect_with_device(root, state, device).await;
    });
}

async fn connect_with_device(
    root: Element,
    state: Rc<RefCell<AppState>>,
    device: BluetoothDevice,
) {
    let picked_name = device.name().unwrap_or_else(|| "(unnamed)".into());
    let cancel_flag = Rc::new(Cell::new(false));
    {
        let mut st = state.borrow_mut();
        st.active_cancel = Some(Rc::clone(&cancel_flag));
        st.push_log(LogLevel::Info, format!("Selected device: {picked_name}"));
        st.screen = Screen::Busy {
            step: format!("Connecting to {picked_name}…"),
            detail: Some("Opening Bluetooth GATT link".into()),
            prompt_button: false,
            waiting_confirm: false,
            progress: None,
        };
    }
    render(&root, &state);

    let root_for_ev = root.clone();
    let state_for_ev = Rc::clone(&state);
    let on_event: Rc<RefCell<dyn FnMut(HandshakeEvent)>> =
        Rc::new(RefCell::new(move |ev: HandshakeEvent| {
            handle_event(&root_for_ev, &state_for_ev, ev);
        }));

    let root_for_disc = root.clone();
    let state_for_disc = Rc::clone(&state);
    let on_disconnect: Rc<dyn Fn()> = Rc::new(move || {
        let mut st = state_for_disc.borrow_mut();
        if st.conn.is_some() {
            st.conn = None;
            st.busy_op = false;
            st.screen = Screen::Home;
            st.push_log(LogLevel::Warn, "Scooter disconnected.".into());
            if st.error.is_none() {
                st.error = Some("Scooter disconnected. Select it again to reconnect.".into());
            }
        }
        drop(st);
        render(&root_for_disc, &state_for_disc);
    });

    let (frag, write_mode) = {
        let st = state.borrow();
        (st.prefs.fragment_size, st.prefs.write_mode)
    };
    let mut transport =
        match WebBleTransport::connect(device, frag, write_mode, Rc::clone(&on_event), on_disconnect)
            .await
        {
            Ok(t) => t,
            Err(msg) => {
                let mut st = state.borrow_mut();
                st.active_cancel = None;
                st.busy_op = false;
                st.screen = Screen::Home;
                st.error = Some(msg.clone());
                st.push_log(LogLevel::Error, format!("Connect failed: {msg}"));
                drop(st);
                render(&root, &state);
                return;
            }
        };

    if cancel_flag.get() {
        transport.disconnect();
        let mut st = state.borrow_mut();
        st.active_cancel = None;
        st.active_gatt = None;
        return;
    }

    state.borrow_mut().active_gatt = Some(transport.server.clone());

    let name_candidates = transport.name_candidates.clone();
    let primary_name = transport.bt_name.clone();
    let initial_model = name_candidates.iter().find_map(|n| match_model_by_sn(n));
    let mut roles = initial_model.as_ref().map(|m| m.roles).unwrap_or_default();

    if let Some(m) = &initial_model {
        state
            .borrow_mut()
            .push_log(LogLevel::Ok, format!("Auto-detected {}", m.summary()));
    } else {
        state.borrow_mut().push_log(
            LogLevel::Warn,
            format!("SN prefix from {name_candidates:?} not recognized yet — checking after PRE_COMM."),
        );
    }

    // Resolve stored password across all candidate names (manual key takes priority)
    let manual_input = state.borrow().manual_key_input.clone();
    let manual_pwd = match parse_manual_password(&manual_input) {
        Ok(p) => p,
        Err(msg) => {
            transport.disconnect();
            let mut st = state.borrow_mut();
            st.busy_op = false;
            st.screen = Screen::Home;
            st.error = Some(msg);
            drop(st);
            render(&root, &state);
            return;
        }
    };
    let saved_entry = if manual_pwd.is_none() {
        name_candidates.iter().find_map(|n| {
            load_session(n)
                .and_then(|s| s.password_hex)
                .and_then(|h| hex_to_bytes(&h))
                .filter(|b| b.len() == 16)
                .map(|b| {
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(&b);
                    (n.clone(), arr)
                })
        })
    } else {
        None
    };
    let saved_key_name = saved_entry.as_ref().map(|(n, _)| n.clone());
    let saved_pwd = saved_entry.map(|(_, p)| p);
    let using_cached_auto = manual_pwd.is_none() && saved_pwd.is_some();
    let initial_pwd = manual_pwd.or(saved_pwd);

    let mut crypto = NbCrypto::new(ProtocolGen::Gen2.ecb_input());
    let cfg = HandshakeConfig {
        ble_board: roles.ble,
        ..HandshakeConfig::default()
    };

    let hs_res = {
        let mut emit = |ev: HandshakeEvent| {
            handle_event(&root, &state, ev);
        };
        match handshake_with_candidates(
            &mut transport,
            &mut crypto,
            &name_candidates,
            initial_pwd,
            &cfg,
            &mut emit,
        )
        .await
        {
            Ok(ok) => Ok(ok),
            Err(
                HandshakeError::AuthFailed { used_stored_password: true, .. }
                | HandshakeError::AuthRejected { used_stored_password: true, .. },
            ) if using_cached_auto => {
                if let Some(k) = &saved_key_name {
                    delete_session(k);
                }
                emit(HandshakeEvent::Log {
                    level: LogLevel::Warn,
                    msg: "Saved key rejected — cleared it and retrying fresh pairing.".into(),
                });
                crypto = NbCrypto::new(ProtocolGen::Gen2.ecb_input());
                handshake_with_candidates(
                    &mut transport,
                    &mut crypto,
                    &name_candidates,
                    None,
                    &cfg,
                    &mut emit,
                )
                .await
            }
            Err(e) => Err(e),
        }
    };

    let hs = match hs_res {
        Ok(h) => h,
        Err(e) => {
            let msg = e.to_string();
            transport.disconnect();
            let mut st = state.borrow_mut();
            let canceled = st.active_cancel.take().is_some_and(|f| f.get());
            st.active_gatt = None;
            st.busy_op = false;
            st.screen = Screen::Home;
            if !canceled {
                st.error = Some(msg.clone());
                st.push_log(LogLevel::Error, format!("Handshake failed: {msg}"));
            }
            drop(st);
            render(&root, &state);
            return;
        }
    };

    let detected = match_model_by_sn(&hs.sn_str)
        .or_else(|| match_model_by_sn(&hs.bt_name))
        .or_else(|| match_model_by_sn(&primary_name));
    if let Some(m) = &detected {
        roles = m.roles;
    }

    let remember = state.borrow().prefs.remember_password;
    let gen_str = match hs.gen {
        ProtocolGen::Gen2 => "gen2",
        ProtocolGen::Gen3 => "gen3",
    };
    save_session(SessionRecord {
        bt_name: hs.bt_name.clone(),
        password_hex: if remember { Some(bytes_to_hex(&hs.password)) } else { None },
        sn: Some(hs.sn_str.clone()),
        gen: Some(gen_str.into()),
        model: detected.as_ref().map(|m| m.model.clone()),
        region: detected.as_ref().map(|m| m.region.clone()),
        sn_prefix: detected.as_ref().map(|m| m.prefix.clone()),
        updated_at: None,
    });

    let dash_res = {
        let mut emit = |ev: HandshakeEvent| {
            handle_event(&root, &state, ev);
        };
        read_dashboard(
            &mut transport,
            &mut crypto,
            &hs.bt_name,
            &hs.sn_str,
            &roles,
            hs.gen,
            &mut emit,
        )
        .await
    };

    match dash_res {
        Ok(mut data) => {
            if state.borrow().prefs.auto_read_extended {
                let mut emit = |ev: HandshakeEvent| {
                    handle_event(&root, &state, ev);
                };
                match read_extended_hardware(&mut transport, &mut crypto, &roles, hs.gen, &mut emit)
                    .await
                {
                    Ok(mut ext) => {
                        ext.captured_at = Some(now_label());
                        data.extended = ext;
                    }
                    Err(e) => {
                        state.borrow_mut().push_log(
                            LogLevel::Warn,
                            format!("Extended hardware read skipped: {e}"),
                        );
                    }
                }
            }
            let mut st = state.borrow_mut();
            st.active_cancel = None;
            st.active_gatt = None;
            st.conn = Some(ActiveConn {
                transport,
                crypto,
                roles,
                gen: hs.gen,
                sn_str: data.ident.serial_number.clone(),
            });
            st.busy_op = false;
            st.error = None;
            st.push_log(LogLevel::Ok, "Dashboard ready.".into());
            st.screen = Screen::Dashboard { data, is_demo: false };
        }
        Err(e) => {
            let msg = e.to_string();
            transport.disconnect();
            let mut st = state.borrow_mut();
            let canceled = st.active_cancel.take().is_some_and(|f| f.get());
            st.active_gatt = None;
            st.busy_op = false;
            st.screen = Screen::Home;
            if !canceled {
                st.error = Some(msg.clone());
                st.push_log(LogLevel::Error, format!("Failed reading dashboard: {msg}"));
            }
        }
    }
    render(&root, &state);
}

fn start_refresh_flow(root: Element, state: Rc<RefCell<AppState>>) {
    let (conn_opt, prev_ext, auto_ext) = {
        let mut st = state.borrow_mut();
        if st.busy_op {
            return;
        }
        let Some(conn) = st.conn.take() else {
            return;
        };
        let prev_ext = match &st.screen {
            Screen::Dashboard { data, .. } => data.extended.clone(),
            _ => ExtendedHardware::default(),
        };
        st.busy_op = true;
        st.error = None;
        (conn, prev_ext, st.prefs.auto_read_extended)
    };
    render(&root, &state);

    spawn_local(async move {
        let mut conn = conn_opt;
        let bt_name = conn.transport.bt_name.clone();
        let res = {
            let mut emit = |ev: HandshakeEvent| {
                handle_event(&root, &state, ev);
            };
            read_dashboard(
                &mut conn.transport,
                &mut conn.crypto,
                &bt_name,
                &conn.sn_str,
                &conn.roles,
                conn.gen,
                &mut emit,
            )
            .await
        };
        match res {
            Ok(mut data) => {
                if auto_ext {
                    let mut emit = |ev: HandshakeEvent| {
                        handle_event(&root, &state, ev);
                    };
                    if let Ok(mut ext) = read_extended_hardware(
                        &mut conn.transport,
                        &mut conn.crypto,
                        &conn.roles,
                        conn.gen,
                        &mut emit,
                    )
                    .await
                    {
                        ext.captured_at = Some(now_label());
                        data.extended = ext;
                    } else {
                        data.extended = prev_ext;
                    }
                } else {
                    data.extended = prev_ext;
                }
                let mut st = state.borrow_mut();
                st.busy_op = false;
                st.conn = Some(conn);
                st.screen = Screen::Dashboard { data, is_demo: false };
                st.push_log(LogLevel::Ok, "Dashboard refreshed.".into());
            }
            Err(e) => {
                let msg = e.to_string();
                conn.transport.disconnect();
                let mut st = state.borrow_mut();
                st.busy_op = false;
                st.screen = Screen::Home;
                st.error = Some(msg.clone());
                st.push_log(LogLevel::Error, format!("Refresh failed: {msg}"));
            }
        }
        render(&root, &state);
    });
}

fn start_extended_read_flow(root: Element, state: Rc<RefCell<AppState>>) {
    let conn_opt = {
        let mut st = state.borrow_mut();
        if st.busy_op {
            return;
        }
        let Some(conn) = st.conn.take() else {
            return;
        };
        st.busy_op = true;
        st.settings_notice = None;
        conn
    };
    render(&root, &state);

    spawn_local(async move {
        let mut conn = conn_opt;
        let res = {
            let mut emit = |ev: HandshakeEvent| {
                handle_event(&root, &state, ev);
            };
            read_extended_hardware(
                &mut conn.transport,
                &mut conn.crypto,
                &conn.roles,
                conn.gen,
                &mut emit,
            )
            .await
        };
        let mut st = state.borrow_mut();
        st.busy_op = false;
        match res {
            Ok(mut ext) => {
                ext.captured_at = Some(now_label());
                if let Screen::Dashboard { data, .. } = &mut st.screen {
                    data.extended = ext;
                }
                st.conn = Some(conn);
                st.settings_notice = Some("Extended hardware registers updated from scooter.".into());
                st.push_log(LogLevel::Ok, "Extended hardware details refreshed.".into());
            }
            Err(e) => {
                let msg = e.to_string();
                if conn.transport.is_closed() {
                    conn.transport.disconnect();
                    st.screen = Screen::Home;
                    st.error = Some(msg.clone());
                } else {
                    st.conn = Some(conn);
                    st.settings_notice = Some(format!("Extended read failed: {msg}"));
                }
                st.push_log(LogLevel::Error, format!("Extended read failed: {msg}"));
            }
        }
        drop(st);
        render(&root, &state);
    });
}

fn parse_hex_u8(raw: &str) -> Option<u8> {
    let t = raw.trim();
    let s = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    u8::from_str_radix(s, 16).ok()
}

fn start_register_probe(root: Element, state: Rc<RefCell<AppState>>) {
    let (conn_opt, board_s, reg_s, len_s) = {
        let mut st = state.borrow_mut();
        if st.busy_op {
            return;
        }
        let Some(conn) = st.conn.take() else {
            st.probe_result = Some("Connect to a live scooter first to probe registers.".into());
            drop(st);
            render(&root, &state);
            return;
        };
        st.busy_op = true;
        st.probe_result = Some("Reading…".into());
        (conn, st.probe_board.clone(), st.probe_reg.clone(), st.probe_len.clone())
    };
    render(&root, &state);

    let board = parse_hex_u8(&board_s).unwrap_or(0x16);
    let reg = parse_hex_u8(&reg_s).unwrap_or(0xda);
    let read_len = len_s.trim().parse::<u8>().unwrap_or(12).clamp(1, 32);

    spawn_local(async move {
        let mut conn = conn_opt;
        let res = {
            let mut emit = |ev: HandshakeEvent| handle_event(&root, &state, ev);
            probe_register(&mut conn.transport, &mut conn.crypto, board, reg, read_len, conn.gen, &mut emit).await
        };
        let mut st = state.borrow_mut();
        st.busy_op = false;
        match res {
            Ok(Some(bytes)) => {
                let hex = bytes_to_hex(&bytes).to_ascii_uppercase();
                let ascii: String = bytes
                    .iter()
                    .map(|&b| if (0x20..=0x7e).contains(&b) { b as char } else { '.' })
                    .collect();
                st.probe_result = Some(format!(
                    "0x{board:02X}:0x{reg:02X} ({}B) = {hex}  |  ascii: {ascii}",
                    bytes.len()
                ));
                st.conn = Some(conn);
            }
            Ok(None) => {
                st.probe_result = Some(format!(
                    "0x{board:02X}:0x{reg:02X} returned no READ_RESP (unsupported or blocked)."
                ));
                st.conn = Some(conn);
            }
            Err(e) => {
                let msg = e.to_string();
                if conn.transport.is_closed() {
                    conn.transport.disconnect();
                    st.screen = Screen::Home;
                    st.error = Some(msg.clone());
                } else {
                    st.conn = Some(conn);
                }
                st.probe_result = Some(format!("Probe error: {msg}"));
            }
        }
        drop(st);
        render(&root, &state);
    });
}

fn start_region_change_flow(root: Element, state: Rc<RefCell<AppState>>, new_sn: String) {
    let conn_opt = {
        let mut st = state.borrow_mut();
        if st.busy_op {
            return;
        }
        let Some(conn) = st.conn.take() else {
            return;
        };
        st.busy_op = true;
        st.region_status = None;
        conn
    };
    render(&root, &state);

    spawn_local(async move {
        let mut conn = conn_opt;
        let res = {
            let mut emit = |ev: HandshakeEvent| handle_event(&root, &state, ev);
            change_region_serial(
                &mut conn.transport,
                &mut conn.crypto,
                &conn.roles,
                conn.gen,
                &new_sn,
                &mut emit,
            )
            .await
        };
        let mut st = state.borrow_mut();
        st.busy_op = false;
        st.region_confirm = false;
        match res {
            Ok((true, readback)) => {
                conn.sn_str = readback.clone();
                if let Screen::Dashboard { data, .. } = &mut st.screen {
                    data.ident.serial_number = readback.clone();
                    data.ident.model = match_model_by_sn(&readback).or(data.ident.model.clone());
                }
                st.conn = Some(conn);
                st.region_status = Some((
                    true,
                    format!("Region updated and verified ({readback}). Power-cycle the scooter to apply."),
                ));
            }
            Ok((false, readback)) => {
                st.conn = Some(conn);
                st.region_status = Some((
                    false,
                    format!(
                        "Scooter rejected or ignored the serial write (read back: {readback}). Stock X3 firmware blocks BLE region changes and requires ST-Link."
                    ),
                ));
            }
            Err(e) => {
                let msg = e.to_string();
                if conn.transport.is_closed() {
                    conn.transport.disconnect();
                    st.screen = Screen::Home;
                    st.error = Some(msg.clone());
                } else {
                    st.conn = Some(conn);
                }
                st.region_status = Some((false, format!("Region change failed: {msg}")));
            }
        }
        drop(st);
        render(&root, &state);
    });
}

fn start_flash_flow(root: Element, state: Rc<RefCell<AppState>>) {
    let (conn_opt, target, fw_opt, cancel_flag) = {
        let mut st = state.borrow_mut();
        if st.busy_op {
            return;
        }
        let Some(fw) = st.flash_file_bytes.clone() else {
            return;
        };
        let Some(conn) = st.conn.take() else {
            return;
        };
        let flag = Rc::new(Cell::new(false));
        st.busy_op = true;
        st.active_cancel = Some(Rc::clone(&flag));
        st.flash_result = None;
        st.flash_progress = Some(FlashProgress {
            stage: "begin",
            done: 0,
            total: (fw.len() + 127) / 128,
        });
        (conn, st.flash_target, Some(fw), flag)
    };
    render(&root, &state);

    spawn_local(async move {
        let mut conn = conn_opt;
        let fw = fw_opt.unwrap_or_default();
        let res = {
            let mut emit = |ev: HandshakeEvent| handle_event(&root, &state, ev);
            let mut on_prog = |prog: FlashProgress| {
                state.borrow_mut().flash_progress = Some(prog);
                render(&root, &state);
            };
            flash_firmware_iap(
                &mut conn.transport,
                &mut conn.crypto,
                target,
                &fw,
                conn.gen,
                &cancel_flag,
                &mut on_prog,
                &mut emit,
            )
            .await
        };
        let mut st = state.borrow_mut();
        st.busy_op = false;
        st.active_cancel = None;
        match res {
            Ok(()) => {
                st.conn = Some(conn);
                st.flash_result = Some((
                    true,
                    "IAP transfer, verify, and reset completed. Power-cycle your scooter and reconnect to verify versions.".into(),
                ));
            }
            Err(msg) => {
                if conn.transport.is_closed() {
                    conn.transport.disconnect();
                    st.screen = Screen::Home;
                    st.error = Some(msg.clone());
                } else {
                    st.conn = Some(conn);
                }
                st.flash_result = Some((false, msg));
            }
        }
        drop(st);
        render(&root, &state);
    });
}

fn disconnect_now(root: &Element, state: &Rc<RefCell<AppState>>) {
    let mut st = state.borrow_mut();
    if let Some(flag) = st.active_cancel.take() {
        flag.set(true);
    }
    if let Some(server) = st.active_gatt.take() {
        if server.connected() {
            server.disconnect();
        }
    }
    if let Some(mut conn) = st.conn.take() {
        conn.transport.disconnect();
    }
    st.busy_op = false;
    st.error = None;
    st.dash_tab = DashTab::Overview;
    st.screen = Screen::Home;
    st.push_log(LogLevel::Info, "Disconnected.".into());
    drop(st);
    render(root, state);
}

fn handle_event(root: &Element, state: &Rc<RefCell<AppState>>, ev: HandshakeEvent) {
    let should_render = match ev {
        HandshakeEvent::Status { step, detail } => {
            let mut st = state.borrow_mut();
            if matches!(st.screen, Screen::Busy { .. }) {
                let (prompt_button, waiting_confirm) = match &st.screen {
                    Screen::Busy { prompt_button, waiting_confirm, .. } => {
                        (*prompt_button, *waiting_confirm)
                    }
                    _ => (false, false),
                };
                st.screen = Screen::Busy {
                    step,
                    detail,
                    prompt_button,
                    waiting_confirm,
                    progress: None,
                };
                true
            } else {
                false
            }
        }
        HandshakeEvent::PromptPowerButton { has_stored_pwd } => {
            let mut st = state.borrow_mut();
            let detail = if has_stored_pwd {
                "This scooter already has a pairing key. Tap its power button once to pair with NBDT, or cancel and enter the existing key in Diagnostics."
            } else {
                "Tap the power button on your scooter once to approve pairing."
            };
            st.screen = Screen::Busy {
                step: "Press the power button once".into(),
                detail: Some(detail.into()),
                prompt_button: true,
                waiting_confirm: false,
                progress: None,
            };
            true
        }
        HandshakeEvent::WaitingConfirmation => {
            let mut st = state.borrow_mut();
            st.screen = Screen::Busy {
                step: "Confirming pairing…".into(),
                detail: Some("Scooter acknowledged — finishing handshake.".into()),
                prompt_button: true,
                waiting_confirm: true,
                progress: None,
            };
            true
        }
        HandshakeEvent::SerialDetected(sn) => {
            let mut st = state.borrow_mut();
            if let Some(m) = match_model_by_sn(&sn) {
                st.push_log(LogLevel::Ok, format!("Verified model: {}", m.summary()));
            }
            false
        }
        HandshakeEvent::PasswordAccepted { .. } => {
            state
                .borrow_mut()
                .push_log(LogLevel::Ok, "Pairing confirmed by scooter.".into());
            false
        }
        HandshakeEvent::ReadProgress { field, done, total } => {
            let mut st = state.borrow_mut();
            if matches!(st.screen, Screen::Busy { .. }) {
                st.screen = Screen::Busy {
                    step: "Reading scooter data…".into(),
                    detail: Some(format!("{field} ({done}/{total})")),
                    prompt_button: false,
                    waiting_confirm: false,
                    progress: Some((done, total)),
                };
                true
            } else {
                false
            }
        }
        HandshakeEvent::Log { level, msg } => {
            state.borrow_mut().push_log(level, msg);
            false
        }
        HandshakeEvent::Frame { dir, label, len, rc, hex } => {
            state.borrow_mut().push_frame(dir, label, len, rc, hex);
            false
        }
    };
    if should_render {
        render(root, state);
    }
}

// ---------------------------------------------------------------------------
// DOM rendering
// ---------------------------------------------------------------------------

fn render(root: &Element, state: &Rc<RefCell<AppState>>) {
    root.set_inner_html("");

    let (screen, dash_tab, error, diagnostics_open) = {
        let st = state.borrow();
        (
            st.screen.clone(),
            st.dash_tab,
            st.error.clone(),
            st.diagnostics_open,
        )
    };
    doc().set_title(screen_title(&screen, dash_tab));

    if let Screen::Dashboard { data, is_demo } = screen {
        append(
            root,
            &render_dashboard_shell(root, state, &data, is_demo, dash_tab, diagnostics_open, error),
        );
        return;
    }

    let page = el("div", "page");
    append(&page, &render_header(root, state));

    let main = el("main", "main-wrap");
    let view = el("div", "page-view");
    if let Some(err) = error {
        append(&view, &render_error_banner(root, state, &err));
    }

    match screen {
        Screen::Home => append(&view, &render_connect_screen(root, state)),
        Screen::Settings => append(&view, &render_standalone_settings_screen(root, state)),
        Screen::Privacy => append(&view, &render_privacy_screen(root, state)),
        Screen::Licenses => append(&view, &render_licenses_screen(root, state)),
        Screen::Busy {
            step,
            detail,
            prompt_button,
            waiting_confirm,
            progress,
        } => {
            append(
                &view,
                &render_busy_screen(
                    root,
                    state,
                    &step,
                    detail.as_deref(),
                    prompt_button,
                    waiting_confirm,
                    progress,
                ),
            );
        }
        Screen::Dashboard { .. } => unreachable!(),
    }

    append(&main, &view);

    if diagnostics_open {
        append(&main, &render_diagnostics_panel(root, state));
    }

    append(&page, &main);
    append(&page, &render_footer(root, state));
    append(root, &page);
}

fn render_error_banner(root: &Element, state: &Rc<RefCell<AppState>>, err: &str) -> Element {
    let box_el = el("div", "banner error");
    let head = el("div", "banner-head");
    append(&head, &text_el("strong", "", "Connection failed"));
    append(&box_el, &head);
    append(&box_el, &text_el("div", "banner-body", err));

    let actions = el("div", "banner-actions");
    let d_root = root.clone();
    let d_state = Rc::clone(state);
    append(
        &actions,
        &button("Open diagnostics", "btn-text", move || {
            d_state.borrow_mut().diagnostics_open = true;
            render(&d_root, &d_state);
        }),
    );
    let x_root = root.clone();
    let x_state = Rc::clone(state);
    append(
        &actions,
        &button("Dismiss", "btn-text", move || {
            x_state.borrow_mut().error = None;
            render(&x_root, &x_state);
        }),
    );
    append(&box_el, &actions);
    box_el
}

fn render_header(root: &Element, state: &Rc<RefCell<AppState>>) -> Element {
    let header = el("header", "site-header");
    let inner = el("div", "header-inner");

    let brand_root = root.clone();
    let brand_state = Rc::clone(state);
    let brand: HtmlButtonElement = el("button", "brand").dyn_into().expect("button");
    brand.set_type("button");
    let logo = el("img", "brand-logo");
    let _ = logo.set_attribute("src", "./nbdtools-logo.png");
    let _ = logo.set_attribute("alt", "NBDTools");
    let _ = logo.set_attribute("height", "24");
    append(&brand, &logo);
    append(&brand, &el("span", "brand-divider"));
    append(&brand, &text_el("span", "brand-long", "Ninebot Diagnostic Tools"));
    let brand_cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        if !matches!(
            brand_state.borrow().screen,
            Screen::Dashboard { .. } | Screen::Busy { .. } | Screen::Home
        ) {
            navigate(&brand_root, &brand_state, Screen::Home);
        }
    });
    let _ = brand.add_event_listener_with_callback("click", brand_cb.as_ref().unchecked_ref());
    brand_cb.forget();
    append(&inner, &brand);

    let actions = el("div", "header-actions");
    let (is_dash, is_demo, busy) = {
        let st = state.borrow();
        match &st.screen {
            Screen::Dashboard { is_demo, .. } => (true, *is_demo, st.busy_op),
            _ => (false, false, st.busy_op),
        }
    };

    if is_dash {
        if is_demo {
            let e_root = root.clone();
            let e_state = Rc::clone(state);
            append(&actions, &text_el("span", "demo-tag", "DEMO"));
            append(
                &actions,
                &button("Exit demo", "btn btn-sm btn-ghost", move || {
                    navigate(&e_root, &e_state, Screen::Home);
                }),
            );
        } else {
            let r_root = root.clone();
            let r_state = Rc::clone(state);
            let refresh_btn = button(
                if busy { "Reading…" } else { "Refresh" },
                "btn btn-sm",
                move || {
                    start_refresh_flow(r_root.clone(), Rc::clone(&r_state));
                },
            );
            if busy {
                refresh_btn.set_disabled(true);
            }
            let d_root = root.clone();
            let d_state = Rc::clone(state);
            let disc_btn = button("Disconnect", "btn btn-sm btn-ghost", move || {
                disconnect_now(&d_root, &d_state);
            });
            append(&actions, &refresh_btn);
            append(&actions, &disc_btn);
        }
    } else {
        // External redirect to GitHub Wiki
        let wiki_link = el("a", "header-link");
        let _ = wiki_link.set_attribute("href", WIKI_URL);
        let _ = wiki_link.set_attribute("target", "_blank");
        let _ = wiki_link.set_attribute("rel", "noopener noreferrer");
        append(&wiki_link, &svg_el("", SVG_HELP));
        append(&wiki_link, &text_el("span", "header-link-label", "Guides"));
        append(&actions, &wiki_link);
    }

    append(&inner, &actions);
    append(&header, &inner);
    header
}

fn render_connect_screen(root: &Element, state: &Rc<RefCell<AppState>>) -> Element {
    let wrap = el("div", "");

    // Heading
    let heading = el("div", "connect-heading");
    append(&heading, &text_el("h1", "page-title", "Connect"));
    append(
        &heading,
        &text_el("p", "page-sub", "Choose a nearby e-scooter to connect over Bluetooth."),
    );
    append(&wrap, &heading);

    let secure = is_secure_context();
    let bt_ok = web_bluetooth_supported();
    let supported = secure && bt_ok;

    // Build real device entries (permitted Web Bluetooth devices + saved sessions)
    let permitted = state.borrow().permitted_devices.clone();
    let sessions = list_sessions();

    let mut permitted_names: Vec<String> = Vec::new();
    for d in &permitted {
        if let Some(n) = d.name() {
            permitted_names.push(n);
        }
    }
    let extra_sessions: Vec<SessionRecord> = sessions
        .into_iter()
        .filter(|s| !permitted_names.iter().any(|n| n == &s.bt_name))
        .collect();
    let total_known = permitted.len() + extra_sessions.len();

    // Bluetooth status bar (bare Bluetooth icon, no READY TO SCAN pill)
    let status_card = el("section", "status-card");
    let status_left = el("div", "status-left");
    let badge = svg_el(if supported { "bt-icon-bare" } else { "bt-icon-bare off" }, SVG_BT);
    let status_text = el("div", "");
    let (status_title, status_sub) = if !secure {
        (
            "HTTPS required",
            "Open NBDT over HTTPS (or localhost) to use Web Bluetooth.",
        )
    } else if !bt_ok {
        (
            "Web Bluetooth unavailable",
            "Use Chrome on Android, or desktop Chrome / Edge.",
        )
    } else {
        (
            "Bluetooth is on",
            "Keep your scooter powered on and close to this device.",
        )
    };
    append(&status_text, &text_el("div", "status-title", status_title));
    append(&status_text, &text_el("div", "status-sub", status_sub));
    append(&status_left, &badge);
    append(&status_left, &status_text);
    append(&status_card, &status_left);

    let status_right = el("div", "status-right");
    let scan_root = root.clone();
    let scan_state = Rc::clone(state);
    let scan_label = if total_known > 0 { "Scan again" } else { "Scan for scooters" };
    let scan_btn = icon_button(SVG_REFRESH, scan_label, true, "btn btn-sm", move || {
        start_picker_flow(scan_root.clone(), Rc::clone(&scan_state), false);
    });
    if !supported {
        scan_btn.set_disabled(true);
    }
    append(&status_right, &scan_btn);
    append(&status_card, &status_right);
    append(&wrap, &status_card);

    // Nearby and Saved scooters list
    let sec_head = el("div", "section-head");
    let title_grp = el("div", "section-title-group");
    append(&title_grp, &text_el("h2", "section-title", "Nearby and Saved"));
    append(&title_grp, &text_el("span", "count-box", &format!("{total_known:02}")));
    append(&sec_head, &title_grp);
    append(&wrap, &sec_head);

    if total_known == 0 {
        let empty = el("section", "empty-card");
        append(
            &empty,
            &text_el(
                "div",
                "empty-title",
                if supported {
                    "No paired scooters in view yet"
                } else {
                    "Browser Bluetooth is not available here"
                },
            ),
        );
        append(
            &empty,
            &text_el(
                "p",
                "empty-sub",
                "Web Bluetooth scans through your browser's device picker for privacy. Click below to find a nearby Max G3, ZT3 Pro, or F3 / F3 Pro.",
            ),
        );
        let acts = el("div", "empty-actions");
        let p_root = root.clone();
        let p_state = Rc::clone(state);
        let primary_btn = icon_button(SVG_ARROW_RIGHT, "Scan via Bluetooth", true, "btn btn-primary", move || {
            start_picker_flow(p_root.clone(), Rc::clone(&p_state), false);
        });
        if !supported {
            primary_btn.set_disabled(true);
        }
        append(&acts, &primary_btn);

        let a_root = root.clone();
        let a_state = Rc::clone(state);
        let all_btn = button("Show all devices", "btn btn-ghost", move || {
            start_picker_flow(a_root.clone(), Rc::clone(&a_state), true);
        });
        if !supported {
            all_btn.set_disabled(true);
        }
        append(&acts, &all_btn);
        append(&empty, &acts);
        append(&wrap, &empty);
    } else {
        let list = el("div", "device-list");

        // 1. Permitted Web Bluetooth devices (direct connect, zero extra picker)
        for dev in permitted {
            let name = dev.name().unwrap_or_else(|| "Unnamed scooter".into());
            let detected = match_model_by_sn(&name);
            let session = load_session(&name);
            let model_name = detected
                .as_ref()
                .map(|m| format!("Ninebot {}", m.model))
                .or_else(|| {
                    session
                        .as_ref()
                        .and_then(|s| s.model.as_deref().map(|m| format!("Ninebot {m}")))
                })
                .unwrap_or_else(|| "Ninebot X3 scooter".into());
            let region_code = detected
                .as_ref()
                .map(|m| m.region.clone())
                .or_else(|| session.as_ref().and_then(|s| s.region.clone()));
            let has_key = session.and_then(|s| s.password_hex).is_some();

            let card = el("article", "device-card");
            let top = el("div", "device-card-top");
            let left = el("div", "");
            append(&left, &text_el("div", "device-model", &model_name));
            let info_row = el("div", "device-info-row");
            append(&info_row, &text_el("span", "device-sn", &name));
            if let Some(reg) = region_code {
                append(&info_row, &text_el("span", "region-badge", &reg));
            }
            append(&left, &info_row);
            append(&top, &left);
            if has_key {
                let kb = el("span", "key-saved-badge");
                append(&kb, &svg_el("", SVG_KEY));
                append(&kb, &text_el("span", "", "Key saved"));
                append(&top, &kb);
            }
            append(&card, &top);

            let foot = el("div", "device-card-foot");
            let sig = el("div", "device-signal live");
            append(&sig, &svg_el("", SVG_LINK));
            append(&sig, &text_el("span", "", "Ready to reconnect"));
            append(&foot, &sig);

            let d_acts = el("div", "device-actions");
            let c_root = root.clone();
            let c_state = Rc::clone(state);
            let c_dev = dev.clone();
            let conn_btn = icon_button(SVG_ARROW_RIGHT, "Connect", true, "btn btn-sm", move || {
                start_direct_connect(c_root.clone(), Rc::clone(&c_state), c_dev.clone());
            });
            append(&d_acts, &conn_btn);
            append(&foot, &d_acts);
            append(&card, &foot);
            append(&list, &card);
        }

        // 2. Saved localStorage sessions not yet returned by getDevices()
        for sess in extra_sessions {
            let name = sess.bt_name.clone();
            let detected = match_model_by_sn(&name);
            let model_name = detected
                .as_ref()
                .map(|m| format!("Ninebot {}", m.model))
                .or_else(|| sess.model.as_deref().map(|m| format!("Ninebot {m}")))
                .unwrap_or_else(|| "Saved scooter".into());
            let region_code = detected
                .as_ref()
                .map(|m| m.region.clone())
                .or_else(|| sess.region.clone());
            let has_key = sess.password_hex.is_some();

            let card = el("article", "device-card");
            let top = el("div", "device-card-top");
            let left = el("div", "");
            append(&left, &text_el("div", "device-model", &model_name));
            let info_row = el("div", "device-info-row");
            append(&info_row, &text_el("span", "device-sn", &name));
            if let Some(reg) = region_code {
                append(&info_row, &text_el("span", "region-badge", &reg));
            }
            append(&left, &info_row);
            append(&top, &left);
            if has_key {
                let kb = el("span", "key-saved-badge");
                append(&kb, &svg_el("", SVG_KEY));
                append(&kb, &text_el("span", "", "Key saved"));
                append(&top, &kb);
            }
            append(&card, &top);

            let foot = el("div", "device-card-foot");
            let sig = el("div", "device-signal");
            append(&sig, &svg_el("", SVG_BT_SM));
            append(&sig, &text_el("span", "", "Connect"));
            append(&foot, &sig);

            let d_acts = el("div", "device-actions");
            let c_root = root.clone();
            let c_state = Rc::clone(state);
            let conn_btn = icon_button(SVG_ARROW_RIGHT, "Connect", true, "btn btn-sm", move || {
                start_picker_flow(c_root.clone(), Rc::clone(&c_state), false);
            });
            if !supported {
                conn_btn.set_disabled(true);
            }
            append(&d_acts, &conn_btn);
            append(&foot, &d_acts);
            append(&card, &foot);
            append(&list, &card);
        }

        append(&wrap, &list);

        let note = el("div", "list-foot-note");
        append(&note, &text_el("span", "", "No other scooters found."));
        let a_root = root.clone();
        let a_state = Rc::clone(state);
        let all_link = button("Scooter missing? Show all Bluetooth devices", "btn-text", move || {
            start_picker_flow(a_root.clone(), Rc::clone(&a_state), true);
        });
        if !supported {
            all_link.set_disabled(true);
        }
        append(&note, &all_link);
        append(&wrap, &note);
    }

    wrap
}

fn render_privacy_screen(root: &Element, state: &Rc<RefCell<AppState>>) -> Element {
    let wrap = el("div", "");
    let heading = el("div", "connect-heading");
    append(&heading, &text_el("h1", "page-title", "Privacy Policy"));
    append(
        &heading,
        &text_el(
            "p",
            "page-sub",
            "How NBDT / NBDTools handles data, local storage, Bluetooth permissions, and liability.",
        ),
    );
    append(&wrap, &heading);

    let doc_el = el("article", "doc-article");
    let meta = el("div", "doc-meta");
    append(&meta, &text_el("span", "", "NBDTools / NBDT"));
    append(&meta, &text_el("span", "footer-sep", "|"));
    append(&meta, &text_el("span", "", &format!("Version {BUILD_VERSION}")));
    append(&meta, &text_el("span", "footer-sep", "|"));
    append(&meta, &text_el("span", "", "Client-side application"));
    append(&doc_el, &meta);

    let add_sec = |parent: &Element, title: &str, paragraphs: &[&str]| {
        let s = el("section", "doc-section");
        append(&s, &text_el("h2", "doc-h2", title));
        for p in paragraphs {
            append(&s, &text_el("p", "doc-p", p));
        }
        append(parent, &s);
    };

    add_sec(
        &doc_el,
        "1. Overview & Local-Only Architecture",
        &[
            "NBDT (Ninebot Diagnostic Tool, branded as NBDTools) operates entirely inside your web browser using Rust compiled to WebAssembly and the Web Bluetooth API. There is no NBDT backend server, account system, telemetry endpoint, or database.",
            "All cryptographic operations (Encryption2 key derivation, AES-128 CTR, and CBC-MAC verification), register reads, and diagnostics execute strictly on your device.",
        ],
    );

    add_sec(
        &doc_el,
        "2. Data We Do Not Collect",
        &[
            "NBDT does not collect, transmit, sell, or share scooter serial numbers, hardware UIDs, pairing keys, mileage, battery statistics, location data, IP addresses, or usage analytics. No tracking cookies or third-party analytics scripts are included in the application.",
        ],
    );

    add_sec(
        &doc_el,
        "3. Local Browser Storage",
        &[
            "When \"Remember pairing keys\" is enabled in Settings, NBDT stores pairing keys and basic scooter identification metadata (Bluetooth name, model, region, serial prefix, and timestamp) inside your browser's localStorage under the keys nbdt.sessions.v1 and nbdt.prefs.v4.",
            "This data remains on your device until you remove an individual entry, use \"Clear all remembered pairing codes\" in Settings, or clear site data in your browser.",
        ],
    );

    add_sec(
        &doc_el,
        "4. Web Bluetooth Permissions",
        &[
            "Access to nearby Bluetooth devices is controlled by your browser's native Web Bluetooth permission prompt. NBDT can only communicate with devices you explicitly select or have previously permitted through your browser.",
        ],
    );

    add_sec(
        &doc_el,
        "5. Firmware Files & Diagnostic Logs",
        &[
            "Firmware files selected in the Flash tab are read solely in browser memory to compute their SHA-256 digest and send IAP blocks directly to your scooter over Bluetooth. They are never uploaded anywhere.",
            "When diagnostic logs are copied manually from the Diagnostics drawer, auth challenges and pairing keys are redacted automatically when log redaction is enabled. Always review copied output before sharing publicly.",
        ],
    );

    add_sec(
        &doc_el,
        "6. Third-Party Services & Links",
        &[
            "The interface loads typography stylesheets from Google Fonts (Inter and JetBrains Mono). External links such as GitHub, the GitHub Wiki, and Discord are governed by their respective third-party privacy policies once opened.",
        ],
    );

    let disc = el("section", "doc-section");
    append(&disc, &text_el("h2", "doc-h2", "7. Disclaimer of Warranty & Limitation of Liability"));
    let callout = el("div", "doc-callout");
    append(
        &callout,
        &text_el(
            "p",
            "doc-p",
            "THIS SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, AND NONINFRINGEMENT.",
        ),
    );
    append(
        &callout,
        &text_el(
            "p",
            "doc-p",
            "By using NBDT / NBDTools, you acknowledge that diagnostic, region-change, and firmware-flashing operations carry inherent risk. The authors and contributors accept no responsibility or liability for any damage, bricked controllers, data loss, voided warranties, personal injury, or legal consequences resulting from use or misuse of this software.",
        ),
    );
    append(&disc, &callout);
    append(&doc_el, &disc);

    append(&wrap, &doc_el);

    let back_row = el("div", "doc-actions");
    let b_root = root.clone();
    let b_state = Rc::clone(state);
    append(
        &back_row,
        &button("Back to Connect", "btn btn-sm", move || {
            navigate(&b_root, &b_state, Screen::Home);
        }),
    );
    append(&wrap, &back_row);
    wrap
}

fn render_licenses_screen(root: &Element, state: &Rc<RefCell<AppState>>) -> Element {
    let wrap = el("div", "");
    let heading = el("div", "connect-heading");
    append(&heading, &text_el("h1", "page-title", "Open Source Licenses"));
    append(
        &heading,
        &text_el(
            "p",
            "page-sub",
            "Attribution, protocol references, and third-party open-source packages used in NBDT.",
        ),
    );
    append(&wrap, &heading);

    let doc_el = el("article", "doc-article");
    let meta = el("div", "doc-meta");
    append(&meta, &text_el("span", "", "NBDTools / NBDT"));
    append(&meta, &text_el("span", "footer-sep", "|"));
    append(&meta, &text_el("span", "", "MIT License"));
    append(&meta, &text_el("span", "footer-sep", "|"));
    append(&meta, &text_el("span", "", &format!("Version {BUILD_VERSION}")));
    append(&doc_el, &meta);

    // 1. Project license
    let s1 = el("section", "doc-section");
    append(&s1, &text_el("h2", "doc-h2", "1. NBDT / NBDTools"));
    let p1 = el("p", "doc-p");
    append(&p1, &ext_link("NBDT-Ninebot-Diagnostic-Tool-", REPO_URL, "license-link"));
    append(
        &p1,
        &text_el(
            "span",
            "",
            " is open-source software licensed under the MIT License. Permission is granted to use, copy, modify, and distribute the software subject to the license terms. The software is provided \"as is\", without warranty of any kind.",
        ),
    );
    append(&s1, &p1);
    append(&doc_el, &s1);

    // 2. Trademark notice
    let s2 = el("section", "doc-section");
    append(&s2, &text_el("h2", "doc-h2", "2. Trademarks & Affiliation"));
    append(
        &s2,
        &text_el(
            "p",
            "doc-p",
            "Segway and Ninebot are trademarks of their respective owners. NBDT is an independent, community-developed diagnostic utility and is not affiliated with, endorsed by, or supported by Segway Inc. or Ninebot.",
        ),
    );
    append(&doc_el, &s2);

    // 3. Protocol references
    let s3 = el("section", "doc-section");
    append(&s3, &text_el("h2", "doc-h2", "3. Protocol & Handshake References"));
    let ul = el("ul", "doc-list");

    let li1 = el("li", "");
    append(&li1, &ext_link("sfw9/g3-connect", "https://github.com/sfw9/g3-connect", "license-link"));
    append(&li1, &text_el("span", "", " — reference for the verified Ninebot Max G3 Web Bluetooth Encryption2 handshake (single-write 29-byte ATT frames, chained RX/TX counters, 500 ms repeat cadence)."));
    append(&ul, &li1);

    let li2 = el("li", "");
    append(&li2, &ext_link("segway-ninebot-ble-cli", "https://nootnooot.codeberg.page/segway-ninebot-ble/", "license-link"));
    append(&li2, &text_el("span", "", " (Copyright 2026 NootNooot, Apache License 2.0) — reference Python protocol documentation, board map, rCPUId (0xDA), and crypto implementation."));
    append(&ul, &li2);

    append(&s3, &ul);
    append(&doc_el, &s3);

    // 4. Rust crates table
    let s4 = el("section", "doc-section");
    append(&s4, &text_el("h2", "doc-h2", "4. Third-Party Rust Crates"));
    let table = el("table", "doc-table");
    let thead = el("thead", "");
    let thr = el("tr", "");
    append(&thr, &text_el("th", "", "Crate"));
    append(&thr, &text_el("th", "", "License"));
    append(&thr, &text_el("th", "", "Role"));
    append(&thead, &thr);
    append(&table, &thead);

    let tbody = el("tbody", "");
    for (name, url, lic, role) in [
        ("serde", "https://crates.io/crates/serde", "MIT OR Apache-2.0", "Serialization framework"),
        ("serde_json", "https://crates.io/crates/serde_json", "MIT OR Apache-2.0", "Local storage JSON"),
        ("wasm-bindgen", "https://crates.io/crates/wasm-bindgen", "MIT OR Apache-2.0", "JS / WASM bindings"),
        ("wasm-bindgen-futures", "https://crates.io/crates/wasm-bindgen-futures", "MIT OR Apache-2.0", "Async browser runtime"),
        ("js-sys", "https://crates.io/crates/js-sys", "MIT OR Apache-2.0", "ECMAScript intrinsics"),
        ("web-sys", "https://crates.io/crates/web-sys", "MIT OR Apache-2.0", "DOM & Web API bindings"),
        ("futures-channel", "https://crates.io/crates/futures-channel", "MIT OR Apache-2.0", "Async BLE channels"),
    ] {
        let tr = el("tr", "");
        let td1 = el("td", "mono");
        append(&td1, &ext_link(name, url, "license-link"));
        append(&tr, &td1);
        append(&tr, &text_el("td", "", lic));
        append(&tr, &text_el("td", "", role));
        append(&tbody, &tr);
    }
    append(&table, &tbody);
    append(&s4, &table);
    append(&doc_el, &s4);

    // 5. Fonts
    let s5 = el("section", "doc-section");
    append(&s5, &text_el("h2", "doc-h2", "5. Typography"));
    let p5 = el("p", "doc-p");
    append(&p5, &text_el("span", "", "Interface typography uses "));
    append(&p5, &ext_link("Inter", "https://fonts.google.com/specimen/Inter", "license-link"));
    append(&p5, &text_el("span", "", " and "));
    append(&p5, &ext_link("JetBrains Mono", "https://fonts.google.com/specimen/JetBrains+Mono", "license-link"));
    append(&p5, &text_el("span", "", " under the SIL Open Font License 1.1."));
    append(&s5, &p5);
    append(&doc_el, &s5);

    append(&wrap, &doc_el);

    let back_row = el("div", "doc-actions");
    let b_root = root.clone();
    let b_state = Rc::clone(state);
    append(
        &back_row,
        &button("Back to Connect", "btn btn-sm", move || {
            navigate(&b_root, &b_state, Screen::Home);
        }),
    );
    append(&wrap, &back_row);
    wrap
}

fn render_busy_screen(
    root: &Element,
    state: &Rc<RefCell<AppState>>,
    step: &str,
    detail: Option<&str>,
    prompt_button: bool,
    waiting_confirm: bool,
    progress: Option<(usize, usize)>,
) -> Element {
    let card = el(
        "section",
        if prompt_button { "busy-panel prompt" } else { "busy-panel" },
    );

    if prompt_button {
        if waiting_confirm {
            append(&card, &el("div", "spinner"));
        } else {
            append(&card, &svg_el("power-badge", SVG_POWER));
        }
    } else {
        append(&card, &el("div", "spinner"));
    }

    append(&card, &text_el("h2", "busy-title", step));
    if let Some(d) = detail {
        append(&card, &text_el("p", "busy-sub", d));
    }

    if let Some((done, total)) = progress {
        let pct = ((done as f64 / total.max(1) as f64) * 100.0).round() as i32;
        let bar = el("div", "progress-track");
        let fill = el("div", "progress-fill");
        let _ = fill.set_attribute("style", &format!("width: {pct}%"));
        append(&bar, &fill);
        append(&card, &bar);
    }

    let c_root = root.clone();
    let c_state = Rc::clone(state);
    append(
        &card,
        &button("Cancel", "btn btn-sm btn-ghost", move || {
            disconnect_now(&c_root, &c_state);
        }),
    );
    card
}

fn render_dashboard_shell(
    root: &Element,
    state: &Rc<RefCell<AppState>>,
    data: &DashboardData,
    is_demo: bool,
    tab: DashTab,
    diagnostics_open: bool,
    error: Option<String>,
) -> Element {
    let menu_open = state.borrow().mobile_menu_open;
    let shell_cls = if menu_open { "dash-shell menu-open" } else { "dash-shell" };
    let shell = el("div", shell_cls);

    // Mobile backdrop
    let backdrop = el("div", "sidebar-backdrop");
    let bd_root = root.clone();
    let bd_state = Rc::clone(state);
    let bd_cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        bd_state.borrow_mut().mobile_menu_open = false;
        render(&bd_root, &bd_state);
    });
    let _ = backdrop.add_event_listener_with_callback("click", bd_cb.as_ref().unchecked_ref());
    bd_cb.forget();
    append(&shell, &backdrop);

    // Sidebar / Mobile drawer
    let sidebar = el("aside", "dash-sidebar");
    let sb_top = el("div", "sidebar-top-row");
    let sb_brand: HtmlButtonElement = el("button", "sidebar-brand").dyn_into().expect("button");
    sb_brand.set_type("button");
    let logo = el("img", "brand-logo");
    let _ = logo.set_attribute("src", "./nbdtools-logo.png");
    let _ = logo.set_attribute("alt", "NBDTools");
    let _ = logo.set_attribute("height", "22");
    append(&sb_brand, &logo);
    let b_root = root.clone();
    let b_state = Rc::clone(state);
    let b_cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        switch_dash_tab(&b_root, &b_state, DashTab::Overview);
    });
    let _ = sb_brand.add_event_listener_with_callback("click", b_cb.as_ref().unchecked_ref());
    b_cb.forget();
    append(&sb_top, &sb_brand);

    let close_btn: HtmlButtonElement = el("button", "icon-btn mobile-close-btn").dyn_into().expect("button");
    close_btn.set_type("button");
    let _ = close_btn.set_attribute("aria-label", "Close navigation menu");
    append(&close_btn, &svg_el("", SVG_CLOSE));
    let cl_root = root.clone();
    let cl_state = Rc::clone(state);
    let cl_cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        cl_state.borrow_mut().mobile_menu_open = false;
        render(&cl_root, &cl_state);
    });
    let _ = close_btn.add_event_listener_with_callback("click", cl_cb.as_ref().unchecked_ref());
    cl_cb.forget();
    append(&sb_top, &close_btn);
    append(&sidebar, &sb_top);

    let nav = el("nav", "sidebar-nav");
    for (item_tab, icon, label) in [
        (DashTab::Overview, SVG_GRID, "Overview"),
        (DashTab::Toolkit, SVG_WRENCH, "Toolkit"),
        (DashTab::Flash, SVG_BOLT, "Flash"),
        (DashTab::Dashboard, SVG_GAUGE, "Dashboard"),
        (DashTab::Settings, SVG_GEAR, "Settings"),
    ] {
        let cls = if tab == item_tab { "nav-item active" } else { "nav-item" };
        let t_root = root.clone();
        let t_state = Rc::clone(state);
        append(
            &nav,
            &icon_button(icon, label, false, cls, move || {
                switch_dash_tab(&t_root, &t_state, item_tab);
            }),
        );
    }
    append(&sidebar, &nav);

    append(&sidebar, &el("div", "sidebar-divider"));

    let exit_label = if is_demo { "Exit demo" } else { "Disconnect" };
    let e_root = root.clone();
    let e_state = Rc::clone(state);
    append(
        &sidebar,
        &icon_button(SVG_LOGOUT, exit_label, false, "nav-item", move || {
            e_state.borrow_mut().mobile_menu_open = false;
            if is_demo {
                e_state.borrow_mut().dash_tab = DashTab::Overview;
                navigate(&e_root, &e_state, Screen::Home);
            } else {
                disconnect_now(&e_root, &e_state);
            }
        }),
    );

    append(&sidebar, &text_el("div", "sidebar-footer", &format!("v{BUILD_VERSION}")));
    append(&shell, &sidebar);

    // Main column
    let main_col = el("div", "dash-main");

    // Fixed single-line Topbar with mobile burger button
    let topbar = el("header", "dash-topbar");
    let top_left = el("div", "dash-topbar-left");

    let burger: HtmlButtonElement = el("button", "icon-btn burger-btn").dyn_into().expect("button");
    burger.set_type("button");
    let _ = burger.set_attribute("aria-label", "Open navigation menu");
    append(&burger, &svg_el("", SVG_MENU));
    let m_root = root.clone();
    let m_state = Rc::clone(state);
    let m_cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        let mut st = m_state.borrow_mut();
        st.mobile_menu_open = !st.mobile_menu_open;
        drop(st);
        render(&m_root, &m_state);
    });
    let _ = burger.add_event_listener_with_callback("click", m_cb.as_ref().unchecked_ref());
    m_cb.forget();
    append(&top_left, &burger);
    append(&top_left, &text_el("h1", "dash-topbar-title", tab.topbar_title()));
    append(&topbar, &top_left);

    let top_actions = el("div", "dash-topbar-actions");
    if !is_demo {
        let busy = state.borrow().busy_op;
        let r_root = root.clone();
        let r_state = Rc::clone(state);
        let refresh_btn = button(
            if busy { "Reading…" } else { "Refresh" },
            "btn btn-sm",
            move || {
                start_refresh_flow(r_root.clone(), Rc::clone(&r_state));
            },
        );
        if busy {
            refresh_btn.set_disabled(true);
        }
        append(&top_actions, &refresh_btn);
    }

    let g_root = root.clone();
    let g_state = Rc::clone(state);
    let gear_cls = if tab == DashTab::Settings { "icon-btn active" } else { "icon-btn" };
    let gear_btn: HtmlButtonElement = el("button", gear_cls).dyn_into().expect("button");
    gear_btn.set_type("button");
    let _ = gear_btn.set_attribute("title", "Settings");
    let _ = gear_btn.set_attribute("aria-label", "Settings");
    append(&gear_btn, &svg_el("", SVG_GEAR));
    let g_cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        switch_dash_tab(&g_root, &g_state, DashTab::Settings);
    });
    let _ = gear_btn.add_event_listener_with_callback("click", g_cb.as_ref().unchecked_ref());
    g_cb.forget();
    append(&top_actions, &gear_btn);
    append(&topbar, &top_actions);
    append(&main_col, &topbar);

    // Demo banner
    if is_demo {
        let banner = el("div", "demo-banner");
        let b_left = el("div", "demo-banner-left");
        append(&b_left, &svg_el("", SVG_FLASK));
        append(&b_left, &text_el("span", "", "Demo mode"));
        append(&banner, &b_left);
        let x_root = root.clone();
        let x_state = Rc::clone(state);
        append(
            &banner,
            &button("Exit demo", "btn-text", move || {
                x_state.borrow_mut().dash_tab = DashTab::Overview;
                navigate(&x_root, &x_state, Screen::Home);
            }),
        );
        append(&main_col, &banner);
    }

    // Content area
    let content = el("main", "dash-content");
    let view = el("div", "page-view");
    if let Some(err) = error {
        append(&view, &render_error_banner(root, state, &err));
    }
    match tab {
        DashTab::Overview => append(&view, &render_overview_tab(root, state, data, is_demo)),
        DashTab::Toolkit => append(&view, &render_toolkit_tab(root, state, data, is_demo)),
        DashTab::Flash => append(&view, &render_flash_tab(root, state, data, is_demo)),
        DashTab::Dashboard => append(&view, &render_dashboard_tab(data, state.borrow().prefs.unit_system)),
        DashTab::Settings => append(&view, &render_settings_view(root, state, Some((data, is_demo)))),
    }
    append(&content, &view);

    if diagnostics_open {
        append(&content, &render_diagnostics_panel(root, state));
    }

    append(&main_col, &content);
    append(&shell, &main_col);
    shell
}

fn scooter_image_for_hw_id(hw_id: Option<u16>) -> &'static str {
    match hw_id {
        Some(256) => "./scooter-zt3.png",
        Some(259) => "./scooter-f3.png",
        _ => "./scooter-g3.png",
    }
}

fn render_overview_tab(
    root: &Element,
    state: &Rc<RefCell<AppState>>,
    data: &DashboardData,
    is_demo: bool,
) -> Element {
    let wrap = el("div", "");
    let grid = el("div", "overview-grid");
    let ident = &data.ident;
    let tel = &data.telemetry;
    let model = ident.model.as_ref();

    let sn_display = if ident.serial_number.is_empty() {
        &data.bt_name
    } else {
        &ident.serial_number
    };

    // Left: Scooter hero card — model, hardware-details icon button, transparent PNG, compact battery bar
    let hero = el("section", "scooter-hero-card");
    let head = el("div", "scooter-hero-head");
    let title_wrap = el("div", "");
    let model_name = model
        .map(|m| format!("Ninebot {}", m.model))
        .unwrap_or_else(|| "Ninebot X3".into());
    append(&title_wrap, &text_el("h2", "scooter-hero-model", &model_name));
    let sub_line = model
        .map(|m| format!("Segway {}", m.model))
        .unwrap_or_else(|| "Unrecognized SN prefix (E3 is not supported)".into());
    append(&title_wrap, &text_el("div", "scooter-hero-sub", &sub_line));
    append(&head, &title_wrap);

    // Icon-only Hardware details button tucked inside the Scooter frame
    let hw_open = state.borrow().hw_details_open;
    let hw_btn_cls = if hw_open { "hw-icon-btn active" } else { "hw-icon-btn" };
    let hw_btn: HtmlButtonElement = el("button", hw_btn_cls).dyn_into().expect("button");
    hw_btn.set_type("button");
    let _ = hw_btn.set_attribute("title", "Hardware details");
    let _ = hw_btn.set_attribute("aria-label", "Hardware details");
    append(&hw_btn, &svg_el("", SVG_CHIP));
    let t_root = root.clone();
    let t_state = Rc::clone(state);
    let hw_cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        let mut st = t_state.borrow_mut();
        st.hw_details_open = !st.hw_details_open;
        drop(st);
        render(&t_root, &t_state);
    });
    let _ = hw_btn.add_event_listener_with_callback("click", hw_cb.as_ref().unchecked_ref());
    hw_cb.forget();
    append(&head, &hw_btn);
    append(&hero, &head);

    let stage = el("div", "scooter-stage");
    let img = el("img", "scooter-img");
    let _ = img.set_attribute("src", scooter_image_for_hw_id(model.map(|m| m.hw_id)));
    let _ = img.set_attribute("alt", &model_name);
    append(&stage, &img);
    append(&hero, &stage);

    // Compact, restrained battery bar
    let pct_val = tel.battery_pct.or(tel.bms_soc_pct);
    let strip = el("div", "overview-battery-compact");
    append(&strip, &text_el("span", "bat-label-sm", "Battery"));
    let track = el("div", "bat-track");
    if let Some(p) = pct_val {
        let fill_cls = if p >= 50 { "bat-fill ok" } else if p >= 20 { "bat-fill warn" } else { "bat-fill err" };
        let fill = el("div", fill_cls);
        let _ = fill.set_attribute("style", &format!("width: {}%", p.min(100)));
        append(&track, &fill);
        append(&strip, &track);
        let tone = if p >= 50 { "ok" } else if p >= 20 { "warn" } else { "err" };
        append(&strip, &text_el("span", &format!("bat-val-sm {tone}"), &format!("{p}%")));
    } else {
        append(&strip, &track);
        append(&strip, &text_el("span", "bat-val-sm", "—"));
    }
    append(&hero, &strip);
    append(&grid, &hero);

    // Right: Clean firmware & identity table (TFT & BMS 2 removed; Region placed next to SN)
    let table = el("section", "info-table-card");
    for (k, v) in [
        ("BLE", fmt_version(ident.versions.ble)),
        ("VCU", fmt_version(ident.versions.vcu)),
        ("MCU", fmt_version(ident.versions.mcu)),
        ("BMS", fmt_version(ident.versions.bms1)),
    ] {
        append(&table, &info_row(k, &v));
    }

    let sn_row = el("div", "info-row");
    append(&sn_row, &text_el("span", "info-key", "Serial number"));
    let sn_val = el("span", "info-val");
    append(&sn_val, &text_el("span", "", sn_display));
    if let Some(m) = model {
        append(&sn_val, &text_el("span", "region-badge", &format!("{} · {}", m.region, m.region_name)));
    }
    let sn_copy = sn_display.to_string();
    append(
        &sn_val,
        &button("Copy", "copy-mini", move || {
            copy_to_clipboard(sn_copy.clone())
        }),
    );
    append(&sn_row, &sn_val);
    append(&table, &sn_row);

    append(&grid, &table);
    append(&wrap, &grid);

    if hw_open {
        append(&wrap, &render_hardware_details_panel(root, state, data, is_demo));
    }

    wrap
}

fn build_hw_details_json(data: &DashboardData) -> String {
    let ident = &data.ident;
    let ext = &data.extended;
    let model = ident.model.as_ref();
    let model_slug = match model.map(|m| m.hw_id) {
        Some(256) => "zt3",
        Some(259) => "f3",
        _ => "g3",
    };
    let sn_display = if ident.serial_number.is_empty() {
        data.bt_name.clone()
    } else {
        ident.serial_number.clone()
    };
    let vcu_board = format!("{model_slug}_VCU_AT32");
    let ble_board = format!("{model_slug}_BLE");
    let vcu_ver = fmt_version(ident.versions.vcu);
    let mcu_ver = fmt_version(ident.versions.mcu);
    let ble_ver = fmt_version(ident.versions.ble);
    let bms_ver = fmt_version(ident.versions.bms1);
    let bms2_ver = fmt_version(ident.versions.bms2);

    let json_opt_str = |o: Option<&str>| match o {
        Some(s) => format!("\"{s}\""),
        None => "null".into(),
    };
    let json_opt_bool = |o: Option<bool>| match o {
        Some(b) => b.to_string(),
        None => "null".into(),
    };
    let json_opt_hex = |o: Option<u16>| match o {
        Some(v) => format!("\"0x{v:04X}\""),
        None => "null".into(),
    };

    format!(
        "{{\n  \"model\": \"{model_slug}\",\n  \"devices\": {{\n    \"vcu\": {{\n      \"board\": \"{vcu_board}\",\n      \"cipher\": {},\n      \"has_unique_encryption\": {},\n      \"flashing_unrestricted\": {},\n      \"uid\": {},\n      \"firmware_version\": \"{vcu_ver}\",\n      \"serial_number\": \"{sn_display}\",\n      \"part_number\": {},\n      \"random_register\": {}\n    }},\n    \"mcu\": {{\n      \"board\": \"x3_MCU_AT32\",\n      \"cipher\": {},\n      \"has_unique_encryption\": {},\n      \"flashing_unrestricted\": {},\n      \"uid\": {},\n      \"firmware_version\": \"{mcu_ver}\",\n      \"part_number\": {},\n      \"random_register\": {}\n    }},\n    \"ble\": {{\n      \"board\": \"{ble_board}\",\n      \"cipher\": {},\n      \"has_unique_encryption\": false,\n      \"flashing_unrestricted\": {},\n      \"firmware_version\": \"{ble_ver}\"\n    }},\n    \"bms\": {{\n      \"board\": \"x3_BMS\",\n      \"cipher\": {},\n      \"has_unique_encryption\": false,\n      \"flashing_unrestricted\": {},\n      \"firmware_version\": \"{bms_ver}\",\n      \"battery_serial\": {}\n    }},\n    \"bms_hw\": {{\n      \"firmware_version\": \"{bms2_ver}\"\n    }},\n    \"bms_fw\": {{\n      \"firmware_version\": \"{bms_ver}\"\n    }}\n  }},\n  \"extended_registers\": {{\n    \"rFunDisplayBool\": {},\n    \"rFunBool\": {},\n    \"rFunBool2\": {},\n    \"rFunBool3\": {},\n    \"rInstumentKey\": {},\n    \"rFunBool4\": {},\n    \"rFunDisplayBool2\": {},\n    \"rFunDisplayBool3\": {},\n    \"rFunDisplayBool4\": {},\n    \"rFunDisplayBool5\": {}\n  }}\n}}",
        json_opt_str(ext.cipher.as_deref()),
        json_opt_bool(ext.has_unique_encryption),
        json_opt_bool(ext.flashing_unrestricted),
        json_opt_str(ext.vcu_uid.as_deref()),
        json_opt_str(ident.vcu_part_number.as_deref()),
        json_opt_str(ext.random_register.as_deref()),
        json_opt_str(ext.cipher.as_deref()),
        json_opt_bool(ext.has_unique_encryption),
        json_opt_bool(ext.flashing_unrestricted),
        json_opt_str(ext.mcu_uid.as_deref()),
        json_opt_str(ident.mcu_part_number.as_deref()),
        json_opt_str(ext.random_register.as_deref()),
        json_opt_str(ext.cipher.as_deref()),
        json_opt_bool(ext.flashing_unrestricted),
        json_opt_str(ext.cipher.as_deref()),
        json_opt_bool(ext.flashing_unrestricted),
        json_opt_str(ident.battery_serial.as_deref()),
        json_opt_hex(ext.fun_display_bool),
        json_opt_hex(ext.fun_bool),
        json_opt_hex(ext.fun_bool2),
        json_opt_hex(ext.fun_bool3),
        json_opt_hex(ext.instrument_key),
        json_opt_hex(ext.fun_bool4),
        json_opt_hex(ext.fun_display_bool2),
        json_opt_hex(ext.fun_display_bool3),
        json_opt_hex(ext.fun_display_bool4),
        json_opt_hex(ext.fun_display_bool5),
    )
}

fn render_hardware_details_panel(
    root: &Element,
    state: &Rc<RefCell<AppState>>,
    data: &DashboardData,
    is_demo: bool,
) -> Element {
    let ident = &data.ident;
    let ext = &data.extended;
    let model = ident.model.as_ref();
    let model_slug = match model.map(|m| m.hw_id) {
        Some(256) => "zt3",
        Some(259) => "f3",
        _ => "g3",
    };
    let sn_display = if ident.serial_number.is_empty() {
        data.bt_name.clone()
    } else {
        ident.serial_number.clone()
    };
    let vcu_board = format!("{model_slug}_VCU_AT32");
    let ble_board = format!("{model_slug}_BLE");
    let vcu_ver = fmt_version(ident.versions.vcu);
    let mcu_ver = fmt_version(ident.versions.mcu);
    let ble_ver = fmt_version(ident.versions.ble);
    let bms_ver = fmt_version(ident.versions.bms1);
    let bms2_ver = fmt_version(ident.versions.bms2);

    let cipher_txt = ext.cipher.as_deref().unwrap_or("tea");
    let transport_txt = ext.transport_cipher.as_deref().unwrap_or("Encryption2 (AES-128)");
    let vcu_uid = ext.vcu_uid.as_deref().unwrap_or("Blocked / not returned (0xDA)");
    let mcu_uid = ext.mcu_uid.as_deref().unwrap_or("Blocked / not returned (0xDA)");
    let rand_reg = ext
        .random_register
        .as_deref()
        .unwrap_or("Not set (SHFW marker only)");
    let unique_enc = match ext.has_unique_encryption {
        Some(true) => ("true (AT32)", Some("ok")),
        Some(false) => ("false", None),
        None => ("unknown", Some("warn")),
    };
    let unrestricted = match ext.flashing_unrestricted {
        Some(true) => ("true (SHFW)", Some("ok")),
        Some(false) => ("false (locked)", Some("warn")),
        None => ("unconfirmed (stock)", Some("warn")),
    };

    let json_text = build_hw_details_json(data);

    let panel = el("section", "hw-details-panel");
    let head = el("div", "hw-details-head");
    let title_grp = el("div", "");
    append(&title_grp, &text_el("h3", "hw-details-title", "Hardware details"));
    let mut sub_bits: Vec<String> = vec![format!("Transport: {transport_txt}")];
    if let Some(src) = &ext.uid_source {
        sub_bits.push(format!("UID source: {src}"));
    }
    if let Some(ts) = &ext.captured_at {
        sub_bits.push(format!("Updated: {ts}"));
    }
    append(&title_grp, &text_el("div", "settings-row-desc", &sub_bits.join(" · ")));
    append(&head, &title_grp);

    let head_acts = el("div", "hw-head-actions");
    if !is_demo {
        let busy = state.borrow().busy_op;
        let r_root = root.clone();
        let r_state = Rc::clone(state);
        let read_btn = button(
            if busy { "Reading…" } else { "Read extended" },
            "btn btn-sm",
            move || {
                start_extended_read_flow(r_root.clone(), Rc::clone(&r_state));
            },
        );
        if busy {
            read_btn.set_disabled(true);
        }
        append(&head_acts, &read_btn);
    }
    let copy_json = json_text.clone();
    append(
        &head_acts,
        &button("Copy JSON", "btn btn-sm btn-ghost", move || {
            copy_to_clipboard(copy_json.clone())
        }),
    );
    append(&head, &head_acts);
    append(&panel, &head);

    let cards = el("div", "hw-devices-grid");
    append(
        &cards,
        &hw_device_card(
            "VCU",
            &[
                ("board", vcu_board.as_str(), None),
                ("cipher", cipher_txt, None),
                ("unique_enc", unique_enc.0, unique_enc.1),
                ("unrestricted", unrestricted.0, unrestricted.1),
                ("uid", vcu_uid, None),
                ("firmware", vcu_ver.as_str(), None),
                ("serial", sn_display.as_str(), None),
                ("random_reg", rand_reg, None),
            ],
        ),
    );
    append(
        &cards,
        &hw_device_card(
            "MCU",
            &[
                ("board", "x3_MCU_AT32", None),
                ("cipher", cipher_txt, None),
                ("unique_enc", unique_enc.0, unique_enc.1),
                ("unrestricted", unrestricted.0, unrestricted.1),
                ("uid", mcu_uid, None),
                ("firmware", mcu_ver.as_str(), None),
                ("random_reg", rand_reg, None),
            ],
        ),
    );
    append(
        &cards,
        &hw_device_card(
            "BLE",
            &[
                ("board", ble_board.as_str(), None),
                ("cipher", cipher_txt, None),
                ("unique_enc", "false", None),
                ("unrestricted", unrestricted.0, unrestricted.1),
                ("firmware", ble_ver.as_str(), None),
            ],
        ),
    );
    append(
        &cards,
        &hw_device_card(
            "BMS",
            &[
                ("board", "x3_BMS", None),
                ("cipher", cipher_txt, None),
                ("unique_enc", "false", None),
                ("unrestricted", unrestricted.0, unrestricted.1),
                ("firmware", bms_ver.as_str(), None),
                ("bms_hw", bms2_ver.as_str(), None),
                ("bms_fw", bms_ver.as_str(), None),
            ],
        ),
    );
    let roles = model.map(|m| m.roles).unwrap_or_default();
    let roles_str = describe_roles(&roles);
    append(
        &cards,
        &hw_device_card(
            "IDENTIFICATION",
            &[
                ("model", model_slug, None),
                ("vcu_pn", ident.vcu_part_number.as_deref().unwrap_or("—"), None),
                ("mcu_pn", ident.mcu_part_number.as_deref().unwrap_or("—"), None),
                ("battery_sn", ident.battery_serial.as_deref().unwrap_or("—"), None),
                ("roles", roles_str.as_str(), None),
            ],
        ),
    );

    let fmt_reg = |v: Option<u16>| match v {
        Some(n) => format!("0x{n:04X} ({n})"),
        None => "—".into(),
    };
    let r_disp1 = fmt_reg(ext.fun_display_bool);
    let r_fun1 = fmt_reg(ext.fun_bool);
    let r_fun2 = fmt_reg(ext.fun_bool2);
    let r_fun3 = fmt_reg(ext.fun_bool3);
    let r_inst = fmt_reg(ext.instrument_key);
    let r_fun4 = fmt_reg(ext.fun_bool4);
    let r_disp2 = fmt_reg(ext.fun_display_bool2);
    let r_disp3 = fmt_reg(ext.fun_display_bool3);
    let r_disp4 = fmt_reg(ext.fun_display_bool4);
    let r_disp5 = fmt_reg(ext.fun_display_bool5);
    append(
        &cards,
        &hw_device_card(
            "FEATURE REGISTERS (0x16)",
            &[
                ("rFunDisplayBool", r_disp1.as_str(), None),
                ("rFunBool", r_fun1.as_str(), None),
                ("rFunBool2", r_fun2.as_str(), None),
                ("rFunBool3", r_fun3.as_str(), None),
                ("rInstumentKey", r_inst.as_str(), None),
                ("rFunBool4", r_fun4.as_str(), None),
                ("rFunDisplayBool2", r_disp2.as_str(), None),
                ("rFunDisplayBool3", r_disp3.as_str(), None),
                ("rFunDisplayBool4", r_disp4.as_str(), None),
                ("rFunDisplayBool5", r_disp5.as_str(), None),
            ],
        ),
    );

    append(&panel, &cards);

    // Note about SHU UID / random_register behavior
    append(
        &panel,
        &text_el(
            "div",
            "settings-row-desc",
            "Note: NBDT probes rCPUId (0xDA, 12B) on VCU and MCU. If stock X3 firmware blocks 0xDA over BLE, use the read-only probe below or check via SHFW/ST-Link. random_register (6366772E7368 = \"cfw.sh\") is an SHFW marker absent on stock firmware.",
        ),
    );

    // Read-only register probe bar
    let (p_board, p_reg, p_len, p_res, busy) = {
        let st = state.borrow();
        (
            st.probe_board.clone(),
            st.probe_reg.clone(),
            st.probe_len.clone(),
            st.probe_result.clone(),
            st.busy_op,
        )
    };
    let probe_bar = el("div", "hw-probe-bar");
    let mk_field = |label: &str, val: String, on_input: Box<dyn Fn(String)>| -> Element {
        let f = el("div", "hw-probe-field");
        append(&f, &text_el("label", "field-label", label));
        let inp: HtmlInputElement = el("input", "text-input").dyn_into().expect("input");
        inp.set_type("text");
        inp.set_value(&val);
        let inp_c = inp.clone();
        let cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
            on_input(inp_c.value());
        });
        let _ = inp.add_event_listener_with_callback("input", cb.as_ref().unchecked_ref());
        cb.forget();
        append(&f, &inp);
        f
    };
    let s1 = Rc::clone(state);
    append(&probe_bar, &mk_field("Board", p_board, Box::new(move |v| s1.borrow_mut().probe_board = v)));
    let s2 = Rc::clone(state);
    append(&probe_bar, &mk_field("Register", p_reg, Box::new(move |v| s2.borrow_mut().probe_reg = v)));
    let s3 = Rc::clone(state);
    append(&probe_bar, &mk_field("Bytes", p_len, Box::new(move |v| s3.borrow_mut().probe_len = v)));

    let pr_root = root.clone();
    let pr_state = Rc::clone(state);
    let probe_btn = button(if busy { "Reading…" } else { "Probe (read)" }, "btn btn-sm", move || {
        start_register_probe(pr_root.clone(), Rc::clone(&pr_state));
    });
    if busy || is_demo {
        probe_btn.set_disabled(true);
    }
    append(&probe_bar, &probe_btn);
    if let Some(txt) = p_res {
        append(&probe_bar, &text_el("div", "hw-probe-result", &txt));
    }
    append(&panel, &probe_bar);
    panel
}

fn hw_device_card(title: &str, rows: &[(&str, &str, Option<&str>)]) -> Element {
    let card = el("div", "hw-device-card");
    let head = el("div", "hw-device-head");
    append(&head, &text_el("span", "hw-device-name", title));
    append(&card, &head);
    for (k, v, tone) in rows {
        let row = el("div", "hw-kv");
        append(&row, &text_el("span", "hw-kv-k", k));
        let cls = match tone {
            Some(t) => format!("hw-kv-v {t}"),
            None => "hw-kv-v".into(),
        };
        append(&row, &text_el("span", &cls, v));
        append(&card, &row);
    }
    card
}

fn info_row(key: &str, value: &str) -> Element {
    let row = el("div", "info-row");
    append(&row, &text_el("span", "info-key", key));
    append(&row, &text_el("span", "info-val", value));
    row
}

fn render_toolkit_tab(
    root: &Element,
    state: &Rc<RefCell<AppState>>,
    data: &DashboardData,
    is_demo: bool,
) -> Element {
    let stack = el("div", "settings-stack");
    let model = data.ident.model.as_ref();
    let current_sn = if data.ident.serial_number.is_empty() {
        data.bt_name.clone()
    } else {
        data.ident.serial_number.clone()
    };
    let hw_id = model.map(|m| m.hw_id).unwrap_or(258);
    let specs: Vec<_> = SN_PREFIXES.iter().filter(|s| s.hw_id == hw_id).collect();

    let (target_pref, confirm_checked, status_opt, busy) = {
        let mut st = state.borrow_mut();
        if st.region_target_prefix.is_empty()
            || !specs.iter().any(|s| s.prefix == st.region_target_prefix)
        {
            if let Some(first) = specs.first() {
                st.region_target_prefix = first.prefix.to_string();
            }
        }
        (
            st.region_target_prefix.clone(),
            st.region_confirm,
            st.region_status.clone(),
            st.busy_op,
        )
    };

    let suffix = if current_sn.len() >= 14 {
        &current_sn[4..14]
    } else if current_sn.len() > 4 {
        &current_sn[4..]
    } else {
        "0000000000"
    };
    let candidate_sn = format!("{target_pref}{suffix}");
    let same_prefix = current_sn.starts_with(&target_pref);

    let card = el("section", "dash-card");
    let head = el("div", "dash-card-head");
    let hl = el("div", "");
    append(&hl, &text_el("h2", "dash-card-title", "Region Changer"));
    append(
        &hl,
        &text_el(
            "p",
            "dash-card-sub",
            "Change the 4-character serial prefix over BLE (VCU:0x10) with immediate read-back verification.",
        ),
    );
    append(&head, &hl);
    if is_demo {
        append(&head, &text_el("span", "demo-tag", "DEMO"));
    }
    append(&card, &head);

    let body = el("div", "dash-card-body");
    if let Some((ok, msg)) = status_opt {
        let b = el("div", if ok { "banner ok" } else { "banner warn" });
        append(&b, &text_el("div", "banner-body", &msg));
        append(&body, &b);
    }

    let sel_wrap = el("div", "");
    append(&sel_wrap, &text_el("label", "field-label", "Target region profile (matched to hardware ID)"));
    let sel: HtmlSelectElement = el("select", "select-input").dyn_into().expect("select");
    for spec in &specs {
        let opt = el("option", "");
        let _ = opt.set_attribute("value", spec.prefix);
        opt.set_text_content(Some(&format!(
            "{} — {} · {} ({})",
            spec.prefix, spec.region, spec.region_name, spec.stock_speed
        )));
        if spec.prefix == target_pref {
            let _ = opt.set_attribute("selected", "");
        }
        append(&sel, &opt);
    }
    let rs_root = root.clone();
    let rs_state = Rc::clone(state);
    let sel_c = sel.clone();
    let cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        let mut st = rs_state.borrow_mut();
        st.region_target_prefix = sel_c.value();
        st.region_confirm = false;
        drop(st);
        render(&rs_root, &rs_state);
    });
    let _ = sel.add_event_listener_with_callback("change", cb.as_ref().unchecked_ref());
    cb.forget();
    append(&sel_wrap, &sel);
    append(&body, &sel_wrap);

    // Before -> After SN preview
    let preview = el("div", "sn-preview-box");
    append(&preview, &text_el("span", "", &current_sn));
    append(&preview, &text_el("span", "sn-arrow", "→"));
    append(&preview, &text_el("span", "ok", &candidate_sn));
    append(&body, &preview);

    let warn = el("div", "doc-callout");
    append(
        &warn,
        &text_el(
            "p",
            "doc-p",
            "Note: On stock locked X3 firmware, BLE serial writes to VCU:0x10 are usually blocked by Segway security and require an ST-Link programmer. Modifying speed limits may violate local road laws and void your warranty.",
        ),
    );
    append(&body, &warn);

    let chk_row = el("label", "check-row");
    let cb_in: HtmlInputElement = el("input", "").dyn_into().expect("checkbox");
    cb_in.set_type("checkbox");
    cb_in.set_checked(confirm_checked);
    let ck_root = root.clone();
    let ck_state = Rc::clone(state);
    let ck_c = cb_in.clone();
    let ck_cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        ck_state.borrow_mut().region_confirm = ck_c.checked();
        render(&ck_root, &ck_state);
    });
    let _ = cb_in.add_event_listener_with_callback("change", ck_cb.as_ref().unchecked_ref());
    ck_cb.forget();
    append(&chk_row, &cb_in);
    append(
        &chk_row,
        &text_el("span", "", "I understand the risk and verified local laws for this region profile."),
    );
    append(&body, &chk_row);

    let acts = el("div", "settings-actions");
    let a_root = root.clone();
    let a_state = Rc::clone(state);
    let target_sn = candidate_sn.clone();
    let apply_btn = button(
        if busy {
            "Writing…"
        } else if is_demo {
            "Apply region (disabled in Demo)"
        } else {
            "Apply region & verify"
        },
        "btn btn-sm btn-primary",
        move || {
            start_region_change_flow(a_root.clone(), Rc::clone(&a_state), target_sn.clone());
        },
    );
    if is_demo || busy || !confirm_checked || same_prefix || candidate_sn.len() != 14 {
        apply_btn.set_disabled(true);
    }
    append(&acts, &apply_btn);
    append(&body, &acts);
    append(&card, &body);
    append(&stack, &card);

    // Upcoming Toolkit modules
    let more = el("section", "dash-card");
    let mh = el("div", "dash-card-head");
    append(&mh, &text_el("h2", "dash-card-title", "Additional Utilities"));
    append(&more, &mh);
    let mb = el("div", "dash-card-body");
    append(
        &mb,
        &text_el(
            "p",
            "settings-row-desc",
            "Planned read/write utilities kept disabled until verified individually on X3 hardware:",
        ),
    );
    let chips = el("div", "planned-chips");
    for lbl in ["Speed limit", "Cruise control", "Energy recovery (KERS)", "Auto-lock timer", "Tail light mode", "Alarm sensitivity"] {
        append(&chips, &text_el("span", "planned-chip", lbl));
    }
    append(&mb, &chips);
    append(&more, &mb);
    append(&stack, &more);
    stack
}

fn render_flash_tab(
    root: &Element,
    state: &Rc<RefCell<AppState>>,
    data: &DashboardData,
    is_demo: bool,
) -> Element {
    let stack = el("div", "settings-stack");
    let (target, fname, fbytes_len, fsha, ack_risk, prog, fres, busy) = {
        let st = state.borrow();
        (
            st.flash_target,
            st.flash_file_name.clone(),
            st.flash_file_bytes.as_ref().map(|v| v.len()),
            st.flash_file_sha256.clone(),
            st.flash_ack_risk,
            st.flash_progress.clone(),
            st.flash_result.clone(),
            st.busy_op,
        )
    };
    let bat_pct = data.telemetry.battery_pct.or(data.telemetry.bms_soc_pct);
    let bat_ok = bat_pct.is_some_and(|p| p >= 30);
    let is_bin = fname
        .as_deref()
        .is_some_and(|n| n.to_ascii_lowercase().ends_with(".bin"));
    let ready_to_flash = !is_demo && !busy && is_bin && fbytes_len.is_some_and(|n| n > 0) && bat_ok && ack_risk;

    let card = el("section", "dash-card");
    let head = el("div", "dash-card-head");
    let hl = el("div", "");
    append(&hl, &text_el("h2", "dash-card-title", "Firmware Flash (IAP)"));
    append(
        &hl,
        &text_el(
            "p",
            "dash-card-sub",
            "Local Ninebot IAP flow: Begin (0x07) -> Transfer 128B blocks (0x08) -> Verify (0x09) -> Reset (0x0A).",
        ),
    );
    append(&head, &hl);
    if is_demo {
        append(&head, &text_el("span", "demo-tag", "DEMO"));
    }
    append(&card, &head);

    let body = el("div", "dash-card-body");

    // Step indicator
    let stage_name = prog.as_ref().map(|p| p.stage).unwrap_or("");
    let steps = el("div", "flash-steps");
    let stage_idx = match stage_name {
        "begin" => 1,
        "transfer" => 2,
        "verify" => 3,
        "reset" => 4,
        _ => 0,
    };
    for (idx, lbl) in [(1, "1. Begin 0x07"), (2, "2. Write 0x08"), (3, "3. Verify 0x09"), (4, "4. Reset 0x0A")] {
        let cls = if stage_idx > idx || (stage_idx == 4 && fres.as_ref().is_some_and(|(ok, _)| *ok)) {
            "flash-step done"
        } else if stage_idx == idx {
            "flash-step active"
        } else {
            "flash-step"
        };
        append(&steps, &text_el("div", cls, lbl));
    }
    append(&body, &steps);

    if let Some((ok, msg)) = fres {
        let b = el("div", if ok { "banner ok" } else { "banner error" });
        append(&b, &text_el("div", "banner-body", &msg));
        append(&body, &b);
    }

    // 1. Target board
    let roles = data.ident.model.as_ref().map(|m| m.roles).unwrap_or_default();
    let t_wrap = el("div", "");
    append(&t_wrap, &text_el("label", "field-label", "Target board"));
    let sel: HtmlSelectElement = el("select", "select-input").dyn_into().expect("select");
    for (board_id, lbl) in [
        (roles.vcu, format!("VCU (0x{:02X}) — current {}", roles.vcu, fmt_version(data.ident.versions.vcu))),
        (roles.mcu, format!("MCU (0x{:02X}) — current {}", roles.mcu, fmt_version(data.ident.versions.mcu))),
        (roles.ble, format!("BLE (0x{:02X}) — current {}", roles.ble, fmt_version(data.ident.versions.ble))),
        (roles.bms1, format!("BMS (0x{:02X}) — current {}", roles.bms1, fmt_version(data.ident.versions.bms1))),
    ] {
        let opt = el("option", "");
        let _ = opt.set_attribute("value", &board_id.to_string());
        opt.set_text_content(Some(&lbl));
        if target == board_id {
            let _ = opt.set_attribute("selected", "");
        }
        append(&sel, &opt);
    }
    let ft_state = Rc::clone(state);
    let sel_c = sel.clone();
    let ft_cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        if let Ok(id) = sel_c.value().parse::<u8>() {
            ft_state.borrow_mut().flash_target = id;
        }
    });
    let _ = sel.add_event_listener_with_callback("change", ft_cb.as_ref().unchecked_ref());
    ft_cb.forget();
    append(&t_wrap, &sel);
    append(&body, &t_wrap);

    // 2. Local file picker (stays strictly in browser memory)
    let drop_box = el("div", "file-drop");
    append(&drop_box, &text_el("span", "settings-row-label", "Select firmware binary (.bin)"));
    let fin: HtmlInputElement = el("input", "file-input").dyn_into().expect("input");
    fin.set_type("file");
    let _ = fin.set_attribute("accept", ".bin,.zip,.enc");
    let f_root = root.clone();
    let f_state = Rc::clone(state);
    let fin_c = fin.clone();
    let file_cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        let Ok(files_val) = js_sys::Reflect::get(&fin_c, &JsValue::from_str("files")) else {
            return;
        };
        if files_val.is_undefined() || files_val.is_null() {
            return;
        }
        let Ok(item_fn) = js_sys::Reflect::get(&files_val, &JsValue::from_str("item")) else {
            return;
        };
        let Ok(item_fn) = item_fn.dyn_into::<js_sys::Function>() else {
            return;
        };
        let Ok(file) = item_fn.call1(&files_val, &JsValue::from_f64(0.0)) else {
            return;
        };
        if file.is_undefined() || file.is_null() {
            return;
        }
        let name = js_sys::Reflect::get(&file, &JsValue::from_str("name"))
            .ok()
            .and_then(|v| v.as_string())
            .unwrap_or_else(|| "firmware.bin".into());
        let Ok(ab_fn) = js_sys::Reflect::get(&file, &JsValue::from_str("arrayBuffer")) else {
            return;
        };
        let Ok(ab_fn) = ab_fn.dyn_into::<js_sys::Function>() else {
            return;
        };
        let Ok(promise_val) = ab_fn.call0(&file) else {
            return;
        };
        let Ok(promise) = promise_val.dyn_into::<js_sys::Promise>() else {
            return;
        };
        let r = f_root.clone();
        let st_rc = Rc::clone(&f_state);
        spawn_local(async move {
            match wasm_bindgen_futures::JsFuture::from(promise).await {
                Ok(buf) => {
                    let bytes = js_sys::Uint8Array::new(&buf).to_vec();
                    let digest = sha256(&bytes);
                    let mut st = st_rc.borrow_mut();
                    st.flash_file_name = Some(name);
                    st.flash_file_bytes = Some(bytes);
                    st.flash_file_sha256 = Some(bytes_to_hex(&digest));
                    st.flash_result = None;
                    std::mem::drop(st);
                    render(&r, &st_rc);
                }
                Err(_) => {
                    st_rc.borrow_mut().flash_result = Some((false, "Could not read selected file.".into()));
                    render(&r, &st_rc);
                }
            }
        });
    });
    let _ = fin.add_event_listener_with_callback("change", file_cb.as_ref().unchecked_ref());
    file_cb.forget();
    append(&drop_box, &fin);

    if let Some(n) = fname {
        let size_txt = fbytes_len.map(|l| format!("{l} bytes")).unwrap_or_default();
        append(&drop_box, &text_el("div", "mono", &format!("{n} ({size_txt})")));
        if let Some(h) = fsha {
            append(&drop_box, &text_el("div", "settings-row-desc mono", &format!("SHA-256: {h}")));
        }
        if !is_bin {
            append(
                &drop_box,
                &text_el(
                    "div",
                    "warn",
                    "Extract .zip / encrypted packages first — BLE IAP expects a raw .bin payload.",
                ),
            );
        }
    } else {
        append(
            &drop_box,
            &text_el("span", "settings-row-desc", "Files are read strictly in browser memory and never uploaded."),
        );
    }
    append(&body, &drop_box);

    // 3. Pre-flight checks
    let checks = el("div", "check-list");
    let mk_chk = |ok: bool, text: String| -> Element {
        let r = el("div", "check-item");
        append(&r, &el("span", if ok { "check-dot ok" } else { "check-dot err" }));
        append(&r, &text_el("span", "", &text));
        r
    };
    append(&checks, &mk_chk(is_bin && fbytes_len.is_some_and(|n| n > 0), "Valid non-empty .bin firmware image loaded".into()));
    append(
        &checks,
        &mk_chk(
            bat_ok,
            match bat_pct {
                Some(p) => format!("Battery level >= 30% (currently {p}%)"),
                None => "Battery level unknown (minimum 30% required)".into(),
            },
        ),
    );
    append(&checks, &mk_chk(!is_demo, if is_demo { "Live BLE connection required (Demo mode active)" } else { "Authenticated BLE session active" }.into()));
    append(&body, &checks);

    // Progress bar when active
    if let Some(p) = &prog {
        let pct = ((p.done as f64 / p.total.max(1) as f64) * 100.0).round() as i32;
        append(&body, &text_el("div", "mono settings-row-desc", &format!("Stage: {} — block {}/{} ({pct}%)", p.stage, p.done, p.total)));
        let track = el("div", "progress-track");
        let _ = track.set_attribute("style", "max-width:none;");
        let fill = el("div", "progress-fill");
        let _ = fill.set_attribute("style", &format!("width: {pct}%"));
        append(&track, &fill);
        append(&body, &track);
    }

    // Risk acknowledgment
    let ack_row = el("label", "check-row");
    let ack_cb: HtmlInputElement = el("input", "").dyn_into().expect("checkbox");
    ack_cb.set_type("checkbox");
    ack_cb.set_checked(ack_risk);
    let ak_root = root.clone();
    let ak_state = Rc::clone(state);
    let ack_c = ack_cb.clone();
    let ack_ev = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        ak_state.borrow_mut().flash_ack_risk = ack_c.checked();
        render(&ak_root, &ak_state);
    });
    let _ = ack_cb.add_event_listener_with_callback("change", ack_ev.as_ref().unchecked_ref());
    ack_ev.forget();
    append(&ack_row, &ack_cb);
    append(
        &ack_row,
        &text_el(
            "span",
            "",
            "I confirm the firmware matches my exact hardware revision and accept the risk of bricking (ST-Link may be required if interrupted or rejected by stock firmware).",
        ),
    );
    append(&body, &ack_row);

    let acts = el("div", "settings-actions");
    let fl_root = root.clone();
    let fl_state = Rc::clone(state);
    let flash_btn = button(
        if busy { "Flashing…" } else { "Start flash" },
        "btn btn-sm btn-primary",
        move || {
            start_flash_flow(fl_root.clone(), Rc::clone(&fl_state));
        },
    );
    if !ready_to_flash {
        flash_btn.set_disabled(true);
    }
    append(&acts, &flash_btn);

    if busy {
        let c_state = Rc::clone(state);
        append(
            &acts,
            &button("Abort transfer", "btn btn-sm btn-danger", move || {
                if let Some(flag) = &c_state.borrow().active_cancel {
                    flag.set(true);
                }
            }),
        );
    }
    append(&body, &acts);
    append(&card, &body);
    append(&stack, &card);
    stack
}

fn render_standalone_settings_screen(root: &Element, state: &Rc<RefCell<AppState>>) -> Element {
    let wrap = el("div", "");
    let heading = el("div", "connect-heading");
    append(&heading, &text_el("h1", "page-title", "Settings"));
    append(
        &heading,
        &text_el(
            "p",
            "page-sub",
            "Manage global preferences, Bluetooth transport options, and saved pairing keys.",
        ),
    );
    append(&wrap, &heading);
    append(&wrap, &render_settings_view(root, state, None));

    let back_row = el("div", "list-foot-note");
    let b_root = root.clone();
    let b_state = Rc::clone(state);
    append(
        &back_row,
        &button("Back to Connect screen", "btn btn-sm", move || {
            navigate(&b_root, &b_state, Screen::Home);
        }),
    );
    append(&wrap, &back_row);
    wrap
}

fn render_settings_view(
    root: &Element,
    state: &Rc<RefCell<AppState>>,
    active: Option<(&DashboardData, bool)>,
) -> Element {
    let stack = el("div", "settings-stack");
    let (prefs, notice, confirm_clear, busy, diag_open) = {
        let st = state.borrow();
        (
            st.prefs.clone(),
            st.settings_notice.clone(),
            st.confirm_clear_keys,
            st.busy_op,
            st.diagnostics_open,
        )
    };

    if let Some(msg) = notice {
        append(&stack, &text_el("div", "settings-notice", &msg));
    }

    // 1. Scooter-specific settings (only when connected or in Demo mode)
    if let Some((data, is_demo)) = active {
        let card = el("section", "dash-card");
        let head = el("div", "dash-card-head");
        let head_l = el("div", "");
        append(&head_l, &text_el("h2", "dash-card-title", "Scooter Settings"));
        let model_label = data
            .ident
            .model
            .as_ref()
            .map(|m| format!("Ninebot {} · {} · {}", m.model, m.region, data.ident.serial_number))
            .unwrap_or_else(|| data.bt_name.clone());
        append(&head_l, &text_el("p", "dash-card-sub", &model_label));
        append(&head, &head_l);
        if is_demo {
            append(&head, &text_el("span", "demo-tag", "DEMO"));
        }
        append(&card, &head);

        let body = el("div", "dash-card-body");
        let acts = el("div", "settings-actions");
        if !is_demo {
            let r_root = root.clone();
            let r_state = Rc::clone(state);
            let refresh_btn = button(
                if busy { "Reading…" } else { "Refresh telemetry" },
                "btn btn-sm",
                move || {
                    start_refresh_flow(r_root.clone(), Rc::clone(&r_state));
                },
            );
            if busy {
                refresh_btn.set_disabled(true);
            }
            append(&acts, &refresh_btn);

            let e_root = root.clone();
            let e_state = Rc::clone(state);
            let ext_btn = button(
                if busy { "Reading…" } else { "Read extended details" },
                "btn btn-sm",
                move || {
                    start_extended_read_flow(e_root.clone(), Rc::clone(&e_state));
                },
            );
            if busy {
                ext_btn.set_disabled(true);
            }
            append(&acts, &ext_btn);
        }

        let sn_copy = if data.ident.serial_number.is_empty() {
            data.bt_name.clone()
        } else {
            data.ident.serial_number.clone()
        };
        append(
            &acts,
            &button("Copy serial number", "btn btn-sm btn-ghost", move || {
                copy_to_clipboard(sn_copy.clone())
            }),
        );

        let hw_json = build_hw_details_json(data);
        append(
            &acts,
            &button("Copy hardware JSON", "btn btn-sm btn-ghost", move || {
                copy_to_clipboard(hw_json.clone())
            }),
        );

        if !is_demo {
            let bt_name = data.bt_name.clone();
            let f_root = root.clone();
            let f_state = Rc::clone(state);
            append(
                &acts,
                &button("Forget this scooter's key", "btn btn-sm btn-danger", move || {
                    delete_session(&bt_name);
                    f_state.borrow_mut().settings_notice =
                        Some(format!("Cleared saved pairing key for {bt_name}."));
                    render(&f_root, &f_state);
                }),
            );
        }
        append(&body, &acts);
        append(&body, &text_el("span", "settings-row-desc", "Use Toolkit to test region prefix changes, or Flash for local IAP firmware transfers."));
        append(&card, &body);
        append(&stack, &card);
    }

    // 2. Global App Settings
    let g_outer = el("section", "dash-card");
    let g_head = el("div", "dash-card-head");
    let g_hl = el("div", "");
    append(&g_hl, &text_el("h2", "dash-card-title", "Global Settings"));
    append(
        &g_hl,
        &text_el("p", "dash-card-sub", "Stored locally in your browser (localStorage)."),
    );
    append(&g_head, &g_hl);
    append(&g_outer, &g_head);
    let g_card = el("div", "settings-group-rows");

    // Remember pairing keys
    append(
        &g_card,
        &settings_toggle_row(
            "Remember pairing keys",
            "Save generated keys locally so you can reconnect without tapping the power button.",
            prefs.remember_password,
            {
                let st_rc = Rc::clone(state);
                move |checked| {
                    let mut st = st_rc.borrow_mut();
                    st.prefs.remember_password = checked;
                    save_prefs(&st.prefs);
                }
            },
        ),
    );

    // Auto-read extended hardware details
    append(
        &g_card,
        &settings_toggle_row(
            "Auto-read extended hardware details",
            "Read the 10 verified X3 VCU (0x16) feature and display registers on connect and refresh.",
            prefs.auto_read_extended,
            {
                let st_rc = Rc::clone(state);
                move |checked| {
                    let mut st = st_rc.borrow_mut();
                    st.prefs.auto_read_extended = checked;
                    save_prefs(&st.prefs);
                }
            },
        ),
    );

    // Redact sensitive fields in copied logs
    append(
        &g_card,
        &settings_toggle_row(
            "Redact keys in exported logs",
            "Keep auth challenges and saved pairing keys scrubbed when copying diagnostic logs.",
            prefs.redact_logs,
            {
                let st_rc = Rc::clone(state);
                move |checked| {
                    let mut st = st_rc.borrow_mut();
                    st.prefs.redact_logs = checked;
                    save_prefs(&st.prefs);
                }
            },
        ),
    );

    // Display units
    {
        let row = el("div", "settings-row");
        let info = el("div", "settings-row-info");
        append(&info, &text_el("span", "settings-row-label", "Display units"));
        append(&info, &text_el("span", "settings-row-desc", "Convert speeds, range, odometer, and temperatures."));
        append(&row, &info);
        let ctrl = el("div", "settings-row-ctrl");
        let sel: HtmlSelectElement = el("select", "select-input settings-select").dyn_into().expect("select");
        for (val, lbl) in [("metric", "Metric (km, °C)"), ("imperial", "Imperial (mi, °F)")] {
            let opt = el("option", "");
            let _ = opt.set_attribute("value", val);
            opt.set_text_content(Some(lbl));
            if (val == "metric" && prefs.unit_system == UnitSystem::Metric)
                || (val == "imperial" && prefs.unit_system == UnitSystem::Imperial)
            {
                let _ = opt.set_attribute("selected", "");
            }
            append(&sel, &opt);
        }
        let u_root = root.clone();
        let u_state = Rc::clone(state);
        let sel_c = sel.clone();
        let cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
            let mut st = u_state.borrow_mut();
            st.prefs.unit_system = if sel_c.value() == "imperial" {
                UnitSystem::Imperial
            } else {
                UnitSystem::Metric
            };
            save_prefs(&st.prefs);
            drop(st);
            render(&u_root, &u_state);
        });
        let _ = sel.add_event_listener_with_callback("change", cb.as_ref().unchecked_ref());
        cb.forget();
        append(&ctrl, &sel);
        append(&row, &ctrl);
        append(&g_card, &row);
    }

    // GATT write mode
    {
        let row = el("div", "settings-row");
        let info = el("div", "settings-row-info");
        append(&info, &text_el("span", "settings-row-label", "GATT write mode"));
        append(&info, &text_el("span", "settings-row-desc", "Default Auto matches the official Segway app."));
        append(&row, &info);
        let ctrl = el("div", "settings-row-ctrl");
        let sel: HtmlSelectElement = el("select", "select-input settings-select").dyn_into().expect("select");
        for (val, lbl) in [
            ("auto", "Auto (no response)"),
            ("withResponse", "With response"),
            ("withoutResponse", "Without response"),
        ] {
            let opt = el("option", "");
            let _ = opt.set_attribute("value", val);
            opt.set_text_content(Some(lbl));
            let selected = matches!(
                (val, prefs.write_mode),
                ("auto", WriteMode::Auto)
                    | ("withResponse", WriteMode::WithResponse)
                    | ("withoutResponse", WriteMode::WithoutResponse)
            );
            if selected {
                let _ = opt.set_attribute("selected", "");
            }
            append(&sel, &opt);
        }
        let m_state = Rc::clone(state);
        let sel_c = sel.clone();
        let cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
            let mut st = m_state.borrow_mut();
            st.prefs.write_mode = match sel_c.value().as_str() {
                "withResponse" => WriteMode::WithResponse,
                "withoutResponse" => WriteMode::WithoutResponse,
                _ => WriteMode::Auto,
            };
            save_prefs(&st.prefs);
        });
        let _ = sel.add_event_listener_with_callback("change", cb.as_ref().unchecked_ref());
        cb.forget();
        append(&ctrl, &sel);
        append(&row, &ctrl);
        append(&g_card, &row);
    }

    // Fragment size
    {
        let row = el("div", "settings-row");
        let info = el("div", "settings-row-info");
        append(&info, &text_el("span", "settings-row-label", "ATT fragment size"));
        append(&info, &text_el("span", "settings-row-desc", "512 bytes sends handshake frames in one write (recommended)."));
        append(&row, &info);
        let ctrl = el("div", "settings-row-ctrl");
        let sel: HtmlSelectElement = el("select", "select-input settings-select").dyn_into().expect("select");
        for (val, lbl) in [
            (512usize, "512 bytes (Single write)"),
            (64usize, "64 bytes"),
            (20usize, "20 bytes (Legacy)"),
        ] {
            let opt = el("option", "");
            let _ = opt.set_attribute("value", &val.to_string());
            opt.set_text_content(Some(lbl));
            if prefs.fragment_size == val {
                let _ = opt.set_attribute("selected", "");
            }
            append(&sel, &opt);
        }
        let f_state = Rc::clone(state);
        let sel_c = sel.clone();
        let cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
            if let Ok(n) = sel_c.value().parse::<usize>() {
                let mut st = f_state.borrow_mut();
                st.prefs.fragment_size = n;
                save_prefs(&st.prefs);
            }
        });
        let _ = sel.add_event_listener_with_callback("change", cb.as_ref().unchecked_ref());
        cb.forget();
        append(&ctrl, &sel);
        append(&row, &ctrl);
        append(&g_card, &row);
    }

    // Utility buttons
    let util_row = el("div", "settings-actions");
    let d_root = root.clone();
    let d_state = Rc::clone(state);
    append(
        &util_row,
        &button(
            if diag_open { "Hide diagnostics drawer" } else { "Open diagnostics drawer" },
            "btn btn-sm btn-ghost",
            move || {
                let mut st = d_state.borrow_mut();
                st.diagnostics_open = !st.diagnostics_open;
                drop(st);
                render(&d_root, &d_state);
            },
        ),
    );
    let rs_root = root.clone();
    let rs_state = Rc::clone(state);
    append(
        &util_row,
        &button("Reset preferences to defaults", "btn btn-sm btn-ghost", move || {
            let mut st = rs_state.borrow_mut();
            st.prefs = Prefs::default();
            save_prefs(&st.prefs);
            st.settings_notice = Some("Preferences reset to defaults.".into());
            drop(st);
            render(&rs_root, &rs_state);
        }),
    );
    append(&g_outer, &g_card);
    let util_wrap = el("div", "dash-card-body");
    append(&util_wrap, &util_row);
    append(&g_outer, &util_wrap);
    append(&stack, &g_outer);

    // 3. Remembered Pairing Keys
    let s_card = el("section", "dash-card");
    let sessions = list_sessions();
    let s_head = el("div", "dash-card-head");
    let s_hl = el("div", "");
    append(&s_hl, &text_el("h2", "dash-card-title", "Remembered Pairing Keys"));
    append(
        &s_hl,
        &text_el(
            "p",
            "dash-card-sub",
            &format!("{} saved scooter session(s) in this browser.", sessions.len()),
        ),
    );
    append(&s_head, &s_hl);
    append(&s_card, &s_head);
    let s_body = el("div", "dash-card-body");

    if sessions.is_empty() {
        append(
            &s_body,
            &text_el("div", "settings-row-desc", "No remembered pairing keys stored yet."),
        );
    } else {
        let list = el("div", "settings-saved-list");
        for sess in &sessions {
            let item = el("div", "settings-saved-item");
            let meta = el("div", "settings-saved-meta");
            let model_txt = sess
                .model
                .as_deref()
                .map(|m| format!("Ninebot {m}"))
                .unwrap_or_else(|| "Saved scooter".into());
            append(&meta, &text_el("span", "device-model", &model_txt));
            append(&meta, &text_el("span", "device-sn", &sess.bt_name));
            if let Some(r) = &sess.region {
                append(&meta, &text_el("span", "region-badge", r));
            }
            if sess.password_hex.is_some() {
                append(&meta, &text_el("span", "key-saved-badge", "Key saved"));
            }
            append(&item, &meta);

            let name = sess.bt_name.clone();
            let f_root = root.clone();
            let f_state = Rc::clone(state);
            append(
                &item,
                &button("Forget", "btn btn-sm btn-ghost", move || {
                    delete_session(&name);
                    f_state.borrow_mut().settings_notice = Some(format!("Forgot saved session for {name}."));
                    render(&f_root, &f_state);
                }),
            );
            append(&list, &item);
        }
        append(&s_body, &list);

        let clear_acts = el("div", "settings-actions");
        if confirm_clear {
            let c_root = root.clone();
            let c_state = Rc::clone(state);
            append(
                &clear_acts,
                &button("Confirm clear all keys", "btn btn-sm btn-danger", move || {
                    clear_all_sessions();
                    let mut st = c_state.borrow_mut();
                    st.confirm_clear_keys = false;
                    st.settings_notice = Some("Cleared all remembered pairing keys.".into());
                    drop(st);
                    render(&c_root, &c_state);
                }),
            );
            let x_root = root.clone();
            let x_state = Rc::clone(state);
            append(
                &clear_acts,
                &button("Cancel", "btn btn-sm btn-ghost", move || {
                    x_state.borrow_mut().confirm_clear_keys = false;
                    render(&x_root, &x_state);
                }),
            );
        } else {
            let c_root = root.clone();
            let c_state = Rc::clone(state);
            append(
                &clear_acts,
                &button("Clear all remembered pairing codes", "btn btn-sm btn-danger", move || {
                    c_state.borrow_mut().confirm_clear_keys = true;
                    render(&c_root, &c_state);
                }),
            );
        }
        append(&s_body, &clear_acts);
    }

    append(&s_card, &s_body);
    append(&stack, &s_card);
    stack
}

fn settings_toggle_row(
    label: &str,
    desc: &str,
    checked: bool,
    mut on_change: impl FnMut(bool) + 'static,
) -> Element {
    let row = el("div", "settings-row");
    let info = el("div", "settings-row-info");
    append(&info, &text_el("span", "settings-row-label", label));
    append(&info, &text_el("span", "settings-row-desc", desc));
    append(&row, &info);

    let ctrl = el("div", "settings-row-ctrl");
    let switch = el("label", "switch");
    let cb: HtmlInputElement = el("input", "").dyn_into().expect("checkbox");
    cb.set_type("checkbox");
    cb.set_checked(checked);
    let cb_clone = cb.clone();
    let closure = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        on_change(cb_clone.checked());
    });
    let _ = cb.add_event_listener_with_callback("change", closure.as_ref().unchecked_ref());
    closure.forget();
    append(&switch, &cb);
    append(&switch, &el("span", "switch-slider"));
    append(&ctrl, &switch);
    append(&row, &ctrl);
    row
}

fn render_dashboard_tab(data: &DashboardData, units: UnitSystem) -> Element {
    let cluster = el("div", "dash-cluster");
    let tel = &data.telemetry;
    let imperial = units == UnitSystem::Imperial;
    let spd_unit = if imperial { "mph" } else { "km/h" };
    let spd_val = tel.speed_kmh.unwrap_or(0.0) * if imperial { 0.621_371 } else { 1.0 };
    let cap_kmh = tel
        .rated_speed_kmh
        .or(tel.speed_limit_kmh)
        .unwrap_or(25)
        .max(20) as f64;
    let cap_disp = cap_kmh * if imperial { 0.621_371 } else { 1.0 };
    let ratio = (spd_val / cap_disp.max(1.0)).clamp(0.0, 1.0);

    let fmt_spd_int = |v: Option<u16>| {
        v.map(|k| {
            if imperial {
                format!("{:.0} mph", (k as f64) * 0.621_371)
            } else {
                format!("{k} km/h")
            }
        })
        .unwrap_or_else(|| "—".into())
    };
    let fmt_dist = |v: Option<f64>, dec: usize| {
        v.map(|k| {
            if imperial {
                let mi = k * 0.621_371;
                if dec == 1 { format!("{mi:.1} mi") } else { format!("{mi:.2} mi") }
            } else if dec == 1 {
                format!("{k:.1} km")
            } else {
                format!("{k:.2} km")
            }
        })
        .unwrap_or_else(|| "—".into())
    };
    let fmt_temp = |v: Option<f64>| {
        v.map(|c| {
            if imperial {
                format!("{:.1} °F", c * 1.8 + 32.0)
            } else {
                format!("{c:.1} °C")
            }
        })
        .unwrap_or_else(|| "—".into())
    };

    let top_grid = el("div", "dash-top-grid");

    // 1. Speedometer arc gauge
    let speedo = el("section", "speedo-card");
    // Semi-circular arc from 210 deg to -30 deg (240 deg sweep, radius 86, circum part ~ 360.2)
    let arc_len = 360.2_f64;
    let dash_offset = arc_len * (1.0 - ratio);
    let svg_markup = format!(
        r#"<svg class="speedo-svg" viewBox="0 0 240 165" aria-label="Speedometer">
  <path class="speedo-track" d="M 45.5 148 A 86 86 0 1 1 194.5 148" stroke-dasharray="{arc_len:.1}" stroke-dashoffset="0"/>
  <path class="speedo-arc" d="M 45.5 148 A 86 86 0 1 1 194.5 148" stroke-dasharray="{arc_len:.1}" stroke-dashoffset="{dash_offset:.1}"/>
  <text class="speedo-num" x="120" y="106" text-anchor="middle">{spd_val:.1}</text>
  <text class="speedo-unit" x="120" y="130" text-anchor="middle">{spd_unit}</text>
</svg>"#
    );
    speedo.set_inner_html(&svg_markup);
    let meta = el("div", "speedo-meta");
    let m1 = el("span", "");
    m1.set_inner_html(&format!("Limit <strong>{}</strong>", fmt_spd_int(tel.speed_limit_kmh)));
    append(&meta, &m1);
    let m2 = el("span", "");
    m2.set_inner_html(&format!(
        "Mode <strong>{}</strong>",
        tel.gear_mode.map(gear_mode_label).unwrap_or_else(|| "—".into())
    ));
    append(&meta, &m2);
    append(&speedo, &meta);
    append(&top_grid, &speedo);

    // 2. Right KPI column: Battery + Temperature & Remaining Mileage
    let kpi_col = el("div", "primary-kpi-col");

    let bat_card = el("section", "kpi-card");
    let bat_head = el("div", "kpi-head");
    append(&bat_head, &text_el("span", "kpi-label", "Battery"));
    let pct_val = tel.battery_pct.or(tel.bms_soc_pct);
    let bat_tone = pct_val
        .map(|p| if p >= 50 { "ok" } else if p >= 20 { "warn" } else { "err" })
        .unwrap_or("");
    append(
        &bat_head,
        &text_el(
            "span",
            &format!("kpi-value {bat_tone}"),
            &pct_val.map(|p| format!("{p}%")).unwrap_or_else(|| "—".into()),
        ),
    );
    append(&bat_card, &bat_head);

    if let Some(p) = pct_val {
        let track = el("div", "bat-track");
        let fill = el("div", &format!("bat-fill {bat_tone}"));
        let _ = fill.set_attribute("style", &format!("width: {}%", p.min(100)));
        append(&track, &fill);
        append(&bat_card, &track);
    }

    let mut bat_sub_parts: Vec<String> = Vec::new();
    if let Some(v) = tel.voltage_v {
        bat_sub_parts.push(format!("{v:.2} V"));
    }
    if let Some(a) = tel.current_a {
        bat_sub_parts.push(format!("{a:.2} A"));
    }
    if let Some(w) = tel.power_w {
        bat_sub_parts.push(format!("{w} W"));
    }
    let ttf_note = match tel.time_to_full_min {
        Some(65535) | None => None,
        Some(m) => Some(format!("{m} min to full")),
    };
    if let Some(t) = ttf_note {
        bat_sub_parts.push(t);
    }
    let bat_sub_str = if bat_sub_parts.is_empty() {
        "No BMS data".to_string()
    } else {
        bat_sub_parts.join("  ·  ")
    };
    append(&bat_card, &text_el("span", "kpi-sub", &bat_sub_str));
    append(&kpi_col, &bat_card);

    let pair = el("div", "kpi-pair-row");

    let range_card = el("section", "kpi-card");
    append(&range_card, &text_el("span", "kpi-label", "Remaining mileage"));
    append(&range_card, &text_el("span", "kpi-value", &fmt_dist(tel.range_km, 1)));
    append(&pair, &range_card);

    let temp_card = el("section", "kpi-card");
    append(&temp_card, &text_el("span", "kpi-label", "Temperature"));
    append(&temp_card, &text_el("span", "kpi-value", &fmt_temp(tel.body_temp_c)));
    append(&pair, &temp_card);

    append(&kpi_col, &pair);
    append(&top_grid, &kpi_col);
    append(&cluster, &top_grid);

    // 3. Compact secondary strip (only important remaining info)
    let strip = el("div", "dash-strip");
    let (health_txt, health_tone) = match (tel.error_code, tel.warn_code) {
        (Some(0), Some(0)) => ("Clear".into(), Some("ok")),
        (Some(e), _) if e != 0 => (format!("Error {e}"), Some("err")),
        (_, Some(w)) if w != 0 => (format!("Warn {w}"), Some("warn")),
        _ => ("—".into(), None),
    };
    for (lbl, val, tone) in [
        ("Odometer", fmt_dist(tel.odometer_km, 2), None),
        ("Trip", fmt_dist(tel.trip_km, 2), None),
        ("Trip time", tel.trip_time_s.map(fmt_duration).unwrap_or_else(|| "—".into()), None),
        ("Cycles", tel.bms_cycles.map(|v| v.to_string()).unwrap_or_else(|| "—".into()), None),
        ("Faults", health_txt, health_tone),
    ] {
        let tile = el("div", "strip-tile");
        append(&tile, &text_el("span", "micro-label", lbl));
        let cls = match tone {
            Some(t) => format!("stat-val {t}"),
            None => "stat-val".into(),
        };
        append(&tile, &text_el("span", &cls, &val));
        append(&strip, &tile);
    }
    append(&cluster, &strip);
    cluster
}

fn fmt_duration(secs: u16) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h}h {m:02}m")
    } else if m > 0 {
        format!("{m}m {s:02}s")
    } else {
        format!("{s}s")
    }
}

fn render_diagnostics_panel(root: &Element, state: &Rc<RefCell<AppState>>) -> Element {
    let panel = el("section", "drawer");
    let head = el("div", "drawer-head");
    append(&head, &text_el("span", "micro-label", "ADVANCED & DIAGNOSTICS"));
    let close_root = root.clone();
    let close_state = Rc::clone(state);
    append(
        &head,
        &button("Close", "btn btn-sm btn-ghost", move || {
            close_state.borrow_mut().diagnostics_open = false;
            render(&close_root, &close_state);
        }),
    );
    append(&panel, &head);

    let body = el("div", "drawer-body");

    // Remember key toggle
    let check_row = el("label", "check-row");
    let cb: HtmlInputElement = el("input", "").dyn_into().expect("checkbox");
    cb.set_type("checkbox");
    cb.set_checked(state.borrow().prefs.remember_password);
    let st_rem = Rc::clone(state);
    let cb_clone = cb.clone();
    let rem_cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        let mut st = st_rem.borrow_mut();
        st.prefs.remember_password = cb_clone.checked();
        save_prefs(&st.prefs);
    });
    let _ = cb.add_event_listener_with_callback("change", rem_cb.as_ref().unchecked_ref());
    rem_cb.forget();
    append(&check_row, &cb);
    append(&check_row, &text_el("span", "", "Remember pairing key on this device (localStorage)"));
    append(&body, &check_row);

    // Manual key + write mode + fragment size
    let form = el("div", "form-grid");

    let key_wrap = el("div", "");
    append(&key_wrap, &text_el("label", "field-label", "Existing key (32 hex chars or segway:// link)"));
    let key_input: HtmlInputElement = el("input", "text-input").dyn_into().expect("input");
    key_input.set_type("text");
    key_input.set_placeholder("Leave blank to pair automatically");
    key_input.set_value(&state.borrow().manual_key_input);
    let st_key = Rc::clone(state);
    let ki_clone = key_input.clone();
    let key_cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        st_key.borrow_mut().manual_key_input = ki_clone.value();
    });
    let _ = key_input.add_event_listener_with_callback("input", key_cb.as_ref().unchecked_ref());
    key_cb.forget();
    append(&key_wrap, &key_input);
    append(&form, &key_wrap);

    let mode_wrap = el("div", "");
    append(&mode_wrap, &text_el("label", "field-label", "GATT write mode"));
    let mode_sel: HtmlSelectElement = el("select", "select-input").dyn_into().expect("select");
    let current_mode = state.borrow().prefs.write_mode;
    for (val, label) in [
        ("auto", "Auto (no response)"),
        ("withResponse", "With response"),
        ("withoutResponse", "Without response"),
    ] {
        let opt = el("option", "");
        let _ = opt.set_attribute("value", val);
        opt.set_text_content(Some(label));
        let selected = matches!(
            (val, current_mode),
            ("auto", WriteMode::Auto)
                | ("withResponse", WriteMode::WithResponse)
                | ("withoutResponse", WriteMode::WithoutResponse)
        );
        if selected {
            let _ = opt.set_attribute("selected", "");
        }
        append(&mode_sel, &opt);
    }
    let st_mode = Rc::clone(state);
    let ms_clone = mode_sel.clone();
    let mode_cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        let mut st = st_mode.borrow_mut();
        st.prefs.write_mode = match ms_clone.value().as_str() {
            "withResponse" => WriteMode::WithResponse,
            "withoutResponse" => WriteMode::WithoutResponse,
            _ => WriteMode::Auto,
        };
        save_prefs(&st.prefs);
    });
    let _ = mode_sel.add_event_listener_with_callback("change", mode_cb.as_ref().unchecked_ref());
    mode_cb.forget();
    append(&mode_wrap, &mode_sel);
    append(&form, &mode_wrap);

    let frag_wrap = el("div", "");
    append(&frag_wrap, &text_el("label", "field-label", "Fragment size"));
    let frag_sel: HtmlSelectElement = el("select", "select-input").dyn_into().expect("select");
    let current_frag = state.borrow().prefs.fragment_size;
    for (val, label) in [
        (512usize, "512 bytes (Single write)"),
        (64usize, "64 bytes"),
        (20usize, "20 bytes (Legacy)"),
    ] {
        let opt = el("option", "");
        let _ = opt.set_attribute("value", &val.to_string());
        opt.set_text_content(Some(label));
        if current_frag == val {
            let _ = opt.set_attribute("selected", "");
        }
        append(&frag_sel, &opt);
    }
    let st_frag = Rc::clone(state);
    let fs_clone = frag_sel.clone();
    let frag_cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        if let Ok(n) = fs_clone.value().parse::<usize>() {
            let mut st = st_frag.borrow_mut();
            st.prefs.fragment_size = n;
            save_prefs(&st.prefs);
        }
    });
    let _ = frag_sel.add_event_listener_with_callback("change", frag_cb.as_ref().unchecked_ref());
    frag_cb.forget();
    append(&frag_wrap, &frag_sel);
    append(&form, &frag_wrap);

    append(&body, &form);

    // Event log + frame copy
    let toolbar = el("div", "diag-toolbar");
    append(&toolbar, &text_el("span", "micro-label", "EVENT LOG"));
    let btns = el("div", "diag-btns");
    let st_cl = Rc::clone(state);
    append(
        &btns,
        &button("Copy log", "btn btn-sm btn-ghost", move || {
            copy_to_clipboard(st_cl.borrow().logs_text());
        }),
    );
    let st_cf = Rc::clone(state);
    let fcount = state.borrow().frames.len();
    append(
        &btns,
        &button(&format!("Copy frames ({fcount})"), "btn btn-sm btn-ghost", move || {
            copy_to_clipboard(st_cf.borrow().frames_text());
        }),
    );
    append(&toolbar, &btns);
    append(&body, &toolbar);

    append(&body, &text_el("pre", "log-pre", &state.borrow().logs_text()));
    append(&panel, &body);
    panel
}

fn render_footer(root: &Element, state: &Rc<RefCell<AppState>>) -> Element {
    let footer = el("footer", "site-footer");
    let inner = el("div", "footer-inner");

    let left = el("div", "footer-left");
    append(&left, &text_el("span", "footer-brand", "© 2026 NBDTools"));
    append(&left, &text_el("span", "footer-sep", "·"));
    append(&left, &text_el("span", "footer-meta", &format!("v{BUILD_VERSION}")));
    append(&left, &text_el("span", "footer-sep", "·"));

    let p_root = root.clone();
    let p_state = Rc::clone(state);
    append(
        &left,
        &button("Privacy", "btn-text", move || {
            if !matches!(p_state.borrow().screen, Screen::Busy { .. } | Screen::Privacy) {
                navigate(&p_root, &p_state, Screen::Privacy);
            }
        }),
    );
    append(&left, &text_el("span", "footer-sep", "·"));

    let l_root = root.clone();
    let l_state = Rc::clone(state);
    append(
        &left,
        &button("Licenses", "btn-text", move || {
            if !matches!(l_state.borrow().screen, Screen::Busy { .. } | Screen::Licenses) {
                navigate(&l_root, &l_state, Screen::Licenses);
            }
        }),
    );
    append(&left, &text_el("span", "footer-sep", "·"));

    let dm_root = root.clone();
    let dm_state = Rc::clone(state);
    let in_demo = matches!(
        state.borrow().screen,
        Screen::Dashboard { is_demo: true, .. }
    );
    append(
        &left,
        &button(if in_demo { "Exit demo" } else { "Demo mode" }, "btn-text", move || {
            if matches!(dm_state.borrow().screen, Screen::Busy { .. }) {
                return;
            }
            if matches!(
                dm_state.borrow().screen,
                Screen::Dashboard { is_demo: true, .. }
            ) {
                navigate(&dm_root, &dm_state, Screen::Home);
            } else {
                dm_state.borrow_mut().error = None;
                navigate(
                    &dm_root,
                    &dm_state,
                    Screen::Dashboard {
                        data: demo_dashboard_data(),
                        is_demo: true,
                    },
                );
            }
        }),
    );
    append(&left, &text_el("span", "footer-sep", "·"));

    let s_root = root.clone();
    let s_state = Rc::clone(state);
    append(
        &left,
        &button("Settings", "btn-text", move || {
            if !matches!(s_state.borrow().screen, Screen::Busy { .. } | Screen::Settings) {
                navigate(&s_root, &s_state, Screen::Settings);
            }
        }),
    );
    append(&left, &text_el("span", "footer-sep", "·"));

    let d_root = root.clone();
    let d_state = Rc::clone(state);
    let open = state.borrow().diagnostics_open;
    append(
        &left,
        &button(
            if open { "Hide diagnostics" } else { "Diagnostics" },
            "btn-text",
            move || {
                let mut st = d_state.borrow_mut();
                st.diagnostics_open = !st.diagnostics_open;
                drop(st);
                render(&d_root, &d_state);
            },
        ),
    );
    append(&inner, &left);

    let right = el("div", "footer-right");
    let gh = el("a", "footer-link");
    let _ = gh.set_attribute("href", REPO_URL);
    let _ = gh.set_attribute("target", "_blank");
    let _ = gh.set_attribute("rel", "noopener noreferrer");
    gh.set_text_content(Some("GitHub"));
    append(&right, &gh);
    append(&right, &text_el("span", "footer-sep", "·"));
    let dc = el("a", "footer-link");
    let _ = dc.set_attribute("href", DISCORD_URL);
    let _ = dc.set_attribute("target", "_blank");
    let _ = dc.set_attribute("rel", "noopener noreferrer");
    dc.set_text_content(Some("Discord"));
    append(&right, &dc);
    append(&inner, &right);

    append(&footer, &inner);
    footer
}
