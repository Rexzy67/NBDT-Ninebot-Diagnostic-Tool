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
use crate::boards::{describe_roles, match_model_by_sn, BoardRoles};
use crate::crypto::{bytes_to_hex, hex_to_bytes, NbCrypto};
use crate::handshake::{
    handshake_with_candidates, read_dashboard, HandshakeConfig, HandshakeError,
};
use crate::model::{
    DashboardData, FirmwareVersions, HandshakeEvent, LogLevel, Prefs, ScooterIdentification,
    SessionRecord, Telemetry, WriteMode,
};
use crate::protocol::{fmt_version, gear_mode_label, ProtocolGen};
use crate::storage::{
    delete_session, list_sessions, load_prefs, load_session, save_prefs, save_session,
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
}

impl DashTab {
    fn topbar_title(self) -> &'static str {
        match self {
            DashTab::Overview => "Scooter Overview",
            DashTab::Toolkit => "Toolkit",
            DashTab::Flash => "Firmware Flash",
            DashTab::Dashboard => "Live Dashboard",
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
        }
    }
}

#[derive(Clone)]
enum Screen {
    Home,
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

fn screen_title(screen: &Screen, dash_tab: DashTab) -> &'static str {
    match screen {
        Screen::Home => "NBDT - Connect",
        Screen::Privacy => "NBDT - Privacy Policy",
        Screen::Licenses => "NBDT - Open Source Licenses",
        Screen::Busy { .. } => "NBDT - Connecting",
        Screen::Dashboard { is_demo, .. } => dash_tab.page_title(*is_demo),
    }
}

fn switch_dash_tab(root: &Element, state: &Rc<RefCell<AppState>>, next: DashTab) {
    if state.borrow().dash_tab == next {
        return;
    }
    if let Some(view) = doc().query_selector(".page-view").ok().flatten() {
        let _ = view.class_list().add_1("fade-out");
        let r = root.clone();
        let st_rc = Rc::clone(state);
        spawn_local(async move {
            crate::ble::sleep_ms(115).await;
            st_rc.borrow_mut().dash_tab = next;
            render(&r, &st_rc);
        });
    } else {
        state.borrow_mut().dash_tab = next;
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
            render(&r, &st_rc);
        });
    } else {
        state.borrow_mut().screen = next;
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
        Ok(data) => {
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
    let conn_opt = {
        let mut st = state.borrow_mut();
        if st.busy_op {
            return;
        }
        let Some(conn) = st.conn.take() else {
            return;
        };
        st.busy_op = true;
        st.error = None;
        conn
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
        let mut st = state.borrow_mut();
        st.busy_op = false;
        match res {
            Ok(data) => {
                st.conn = Some(conn);
                st.screen = Screen::Dashboard { data, is_demo: false };
                st.push_log(LogLevel::Ok, "Dashboard refreshed.".into());
            }
            Err(e) => {
                let msg = e.to_string();
                conn.transport.disconnect();
                st.screen = Screen::Home;
                st.error = Some(msg.clone());
                st.push_log(LogLevel::Error, format!("Refresh failed: {msg}"));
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
        let wiki_link = el("a", "header-link header-link-anchor");
        let _ = wiki_link.set_attribute("href", WIKI_URL);
        let _ = wiki_link.set_attribute("target", "_blank");
        let _ = wiki_link.set_attribute("rel", "noopener noreferrer");
        append(&wiki_link, &svg_el("", SVG_HELP));
        append(&wiki_link, &text_el("span", "header-link-label", "Troubleshooting & Guides"));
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
    append(&heading, &text_el("h1", "page-title", "Pick your scooter"));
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
            append(&left, &text_el("div", "device-sn", &name));
            let info_row = el("div", "device-info-row");
            append(&info_row, &text_el("span", "device-model", &model_name));
            if let Some(reg) = region_code {
                append(&info_row, &text_el("span", "region-badge", &reg));
            }
            append(&left, &info_row);
            append(&top, &left);
            if has_key {
                let kb = el("span", "key-saved-badge");
                append(&kb, &svg_el("", SVG_KEY));
                append(&kb, &text_el("span", "", "KEY SAVED"));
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
            append(&left, &text_el("div", "device-sn", &name));
            let info_row = el("div", "device-info-row");
            append(&info_row, &text_el("span", "device-model", &model_name));
            if let Some(reg) = region_code {
                append(&info_row, &text_el("span", "region-badge", &reg));
            }
            append(&left, &info_row);
            append(&top, &left);
            if has_key {
                let kb = el("span", "key-saved-badge");
                append(&kb, &svg_el("", SVG_KEY));
                append(&kb, &text_el("span", "", "KEY SAVED"));
                append(&top, &kb);
            }
            append(&card, &top);

            let foot = el("div", "device-card-foot");
            let sig = el("div", "device-signal");
            append(&sig, &svg_el("", SVG_BT_SM));
            append(&sig, &text_el("span", "", "Select via Bluetooth picker"));
            append(&foot, &sig);

            let d_acts = el("div", "device-actions");
            let f_root = root.clone();
            let f_state = Rc::clone(state);
            let f_name = name.clone();
            append(
                &d_acts,
                &button("Forget", "btn btn-sm btn-ghost", move || {
                    delete_session(&f_name);
                    render(&f_root, &f_state);
                }),
            );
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
            "NBDT runs entirely inside your browser with no backend servers or tracking.",
        ),
    );
    append(&wrap, &heading);

    let grid = el("div", "guide-grid");

    let c1 = el("section", "guide-card");
    append(&c1, &text_el("h2", "guide-title", "No remote data collection"));
    append(
        &c1,
        &text_el(
            "p",
            "guide-body",
            "Scooter serial numbers, telemetry, pairing keys, and diagnostic logs never leave your device. There are no analytics scripts, cookies, or external API calls during Bluetooth sessions.",
        ),
    );
    append(&grid, &c1);

    let c2 = el("section", "guide-card");
    append(&c2, &text_el("h2", "guide-title", "Local browser storage"));
    append(
        &c2,
        &text_el(
            "p",
            "guide-body",
            "When \"Remember pairing key\" is enabled, NBDT stores session metadata and your scooter's pairing key in localStorage so you can reconnect without re-pairing. You can delete any saved entry or disable storage anytime.",
        ),
    );
    append(&grid, &c2);

    append(&wrap, &grid);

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

fn render_licenses_screen(root: &Element, state: &Rc<RefCell<AppState>>) -> Element {
    let wrap = el("div", "");
    let heading = el("div", "connect-heading");
    append(&heading, &text_el("h1", "page-title", "Open Source Licenses & Credits"));
    append(
        &heading,
        &text_el(
            "p",
            "page-sub",
            "Third-party references and open-source software used in NBDT.",
        ),
    );
    append(&wrap, &heading);

    let grid = el("div", "guide-grid");

    let c1 = el("section", "guide-card");
    append(&c1, &text_el("h2", "guide-title", "NBDT / NBDTools (MIT License)"));
    let p1 = el("p", "guide-body");
    append(&p1, &ext_link("NBDT", REPO_URL, "license-link"));
    append(
        &p1,
        &text_el(
            "span",
            "",
            " is open-source software distributed under the MIT License. Segway and Ninebot are trademarks of their respective owners; NBDT is not affiliated with or endorsed by Segway Inc. or Ninebot.",
        ),
    );
    append(&c1, &p1);
    append(&grid, &c1);

    let c2 = el("section", "guide-card");
    append(&c2, &text_el("h2", "guide-title", "Protocol & Handshake References"));
    let ul = el("ul", "guide-list");
    let li1 = el("li", "");
    append(&li1, &ext_link("sfw9/g3-connect", "https://github.com/sfw9/g3-connect", "license-link"));
    append(&li1, &text_el("span", "", " — reference for the verified MAX G3 Web Bluetooth Encryption2 handshake (single-write 29B ATT frames, chained counters, 500 ms repeat cadence)."));
    append(&ul, &li1);

    let li2 = el("li", "");
    append(&li2, &ext_link("segway-ninebot-ble-cli", "https://nootnooot.codeberg.page/segway-ninebot-ble/", "license-link"));
    append(&li2, &text_el("span", "", " (Copyright 2026 NootNooot, Apache License 2.0) — reference Python protocol, board map, and crypto implementation."));
    append(&ul, &li2);

    let li3 = el("li", "");
    append(&li3, &text_el("span", "", "Rust crates: "));
    for (i, (name, url)) in [
        ("serde", "https://crates.io/crates/serde"),
        ("serde_json", "https://crates.io/crates/serde_json"),
        ("wasm-bindgen", "https://crates.io/crates/wasm-bindgen"),
        ("wasm-bindgen-futures", "https://crates.io/crates/wasm-bindgen-futures"),
        ("js-sys", "https://crates.io/crates/js-sys"),
        ("web-sys", "https://crates.io/crates/web-sys"),
        ("futures-channel", "https://crates.io/crates/futures-channel"),
    ]
    .iter()
    .enumerate()
    {
        if i > 0 {
            append(&li3, &text_el("span", "", ", "));
        }
        append(&li3, &ext_link(name, url, "license-link"));
    }
    append(&ul, &li3);

    append(&c2, &ul);
    append(&grid, &c2);

    append(&wrap, &grid);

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
    let shell = el("div", "dash-shell");

    // Sidebar
    let sidebar = el("aside", "dash-sidebar");
    let sb_brand: HtmlButtonElement = el("button", "sidebar-brand").dyn_into().expect("button");
    sb_brand.set_type("button");
    let logo = el("img", "brand-logo");
    let _ = logo.set_attribute("src", "./nbdtools-logo.png");
    let _ = logo.set_attribute("alt", "NBDTools");
    let _ = logo.set_attribute("height", "24");
    append(&sb_brand, &logo);
    let b_root = root.clone();
    let b_state = Rc::clone(state);
    let b_cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        switch_dash_tab(&b_root, &b_state, DashTab::Overview);
    });
    let _ = sb_brand.add_event_listener_with_callback("click", b_cb.as_ref().unchecked_ref());
    b_cb.forget();
    append(&sidebar, &sb_brand);

    let nav = el("nav", "sidebar-nav");
    for (item_tab, icon, label) in [
        (DashTab::Overview, SVG_GRID, "Overview"),
        (DashTab::Toolkit, SVG_WRENCH, "Toolkit"),
        (DashTab::Flash, SVG_BOLT, "Flash"),
        (DashTab::Dashboard, SVG_GAUGE, "Dashboard"),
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

    // Topbar
    let topbar = el("header", "dash-topbar");
    append(&topbar, &text_el("h1", "dash-topbar-title", tab.topbar_title()));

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
    let gear_cls = if diagnostics_open { "icon-btn active" } else { "icon-btn" };
    let gear_btn: HtmlButtonElement = el("button", gear_cls).dyn_into().expect("button");
    gear_btn.set_type("button");
    let _ = gear_btn.set_attribute("title", "Advanced & Diagnostics");
    let _ = gear_btn.set_attribute("aria-label", "Advanced & Diagnostics");
    append(&gear_btn, &svg_el("", SVG_GEAR));
    let g_cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        let mut st = g_state.borrow_mut();
        st.diagnostics_open = !st.diagnostics_open;
        drop(st);
        render(&g_root, &g_state);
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
        append(&b_left, &text_el("span", "", "DEMO MODE"));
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
        DashTab::Toolkit => append(
            &view,
            &render_placeholder_tab(
                "Toolkit",
                "Device utilities, region configuration, and diagnostic commands for X3-series scooters are planned for an upcoming beta build.",
            ),
        ),
        DashTab::Flash => append(
            &view,
            &render_placeholder_tab(
                "Firmware Flash",
                "Firmware flashing is not enabled yet. Read-only inspection and live telemetry are available in Overview and Dashboard.",
            ),
        ),
        DashTab::Dashboard => append(&view, &render_dashboard_tab(data)),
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

    // Left: Scooter hero card — model, transparent scooter PNG, and battery left ONLY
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

    if let Some(m) = model {
        append(&head, &text_el("span", "region-badge", &m.region));
    }
    append(&hero, &head);

    let stage = el("div", "scooter-stage");
    let img = el("img", "scooter-img");
    let _ = img.set_attribute("src", scooter_image_for_hw_id(model.map(|m| m.hw_id)));
    let _ = img.set_attribute("alt", &model_name);
    append(&stage, &img);
    append(&hero, &stage);

    let pct_val = tel.battery_pct.or(tel.bms_soc_pct);
    let strip = el("div", "overview-battery-strip");
    append(&strip, &text_el("span", "micro-label", "BATTERY"));
    let track = el("div", "bat-track");
    if let Some(p) = pct_val {
        let fill_cls = if p >= 50 { "bat-fill ok" } else if p >= 20 { "bat-fill warn" } else { "bat-fill err" };
        let fill = el("div", fill_cls);
        let _ = fill.set_attribute("style", &format!("width: {}%", p.min(100)));
        append(&track, &fill);
        append(&strip, &track);
        let tone = if p >= 50 { "ok" } else if p >= 20 { "warn" } else { "err" };
        append(&strip, &text_el("span", &format!("mono {tone}"), &format!("{p}%")));
    } else {
        append(&strip, &track);
        append(&strip, &text_el("span", "mono", "—"));
    }
    append(&hero, &strip);
    append(&grid, &hero);

    // Right: Clean firmware & identity table + Hardware details toggle button
    let info_col = el("div", "info-col");
    let table = el("section", "info-table-card");
    for (k, v) in [
        ("BLE", fmt_version(ident.versions.ble)),
        ("VCU", fmt_version(ident.versions.vcu)),
        ("MCU", fmt_version(ident.versions.mcu)),
        ("TFT Display", fmt_version(ident.versions.display)),
        ("BMS 1", fmt_version(ident.versions.bms1)),
        ("BMS 2", fmt_version(ident.versions.bms2)),
    ] {
        append(&table, &info_row(k, &v));
    }

    let sn_row = el("div", "info-row");
    append(&sn_row, &text_el("span", "info-key", "Serial number"));
    let sn_val = el("span", "info-val");
    append(&sn_val, &text_el("span", "", sn_display));
    let sn_copy = sn_display.to_string();
    append(
        &sn_val,
        &button("Copy", "copy-mini", move || {
            copy_to_clipboard(sn_copy.clone())
        }),
    );
    append(&sn_row, &sn_val);
    append(&table, &sn_row);

    let region_label = model
        .map(|m| format!("{} · {} ({})", m.region, m.region_name, m.stock_speed))
        .unwrap_or_else(|| "Unknown".into());
    append(&table, &info_row("Region", &region_label));
    append(&info_col, &table);

    let hw_open = state.borrow().hw_details_open;
    let toggle_row = el("div", "hw-toggle-row");
    let t_root = root.clone();
    let t_state = Rc::clone(state);
    append(
        &toggle_row,
        &button(
            if hw_open { "Hide hardware details" } else { "Hardware details" },
            "btn btn-sm btn-ghost",
            move || {
                let mut st = t_state.borrow_mut();
                st.hw_details_open = !st.hw_details_open;
                drop(st);
                render(&t_root, &t_state);
            },
        ),
    );
    append(&info_col, &toggle_row);
    append(&grid, &info_col);
    append(&wrap, &grid);

    if hw_open {
        append(&wrap, &render_hardware_details_panel(data, is_demo));
    }

    wrap
}

fn render_hardware_details_panel(data: &DashboardData, is_demo: bool) -> Element {
    let ident = &data.ident;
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

    let vcu_uid = if is_demo { "FF0000000000000000000001" } else { "Not read" };
    let mcu_uid = if is_demo { "FF0000000000000000000002" } else { "Not read" };
    let rand_reg = if is_demo { "6366772E7368" } else { "Not read" };
    let unique_enc = if is_demo { "true" } else { "unknown" };
    let unrestricted = if is_demo { "true" } else { "unknown" };

    let json_text = format!(
        "{{\n  \"model\": \"{model_slug}\",\n  \"devices\": {{\n    \"vcu\": {{\n      \"board\": \"{vcu_board}\",\n      \"cipher\": \"tea\",\n      \"has_unique_encryption\": {unique_enc},\n      \"flashing_unrestricted\": {unrestricted},\n      \"uid\": \"{vcu_uid}\",\n      \"firmware_version\": \"{vcu_ver}\",\n      \"serial_number\": \"{sn_display}\",\n      \"random_register\": \"{rand_reg}\"\n    }},\n    \"mcu\": {{\n      \"board\": \"x3_MCU_AT32\",\n      \"cipher\": \"tea\",\n      \"has_unique_encryption\": {unique_enc},\n      \"flashing_unrestricted\": {unrestricted},\n      \"uid\": \"{mcu_uid}\",\n      \"firmware_version\": \"{mcu_ver}\",\n      \"random_register\": \"{rand_reg}\"\n    }},\n    \"ble\": {{\n      \"board\": \"{ble_board}\",\n      \"cipher\": \"tea\",\n      \"has_unique_encryption\": false,\n      \"flashing_unrestricted\": {unrestricted},\n      \"firmware_version\": \"{ble_ver}\"\n    }},\n    \"bms\": {{\n      \"board\": \"x3_BMS\",\n      \"cipher\": \"tea\",\n      \"has_unique_encryption\": false,\n      \"flashing_unrestricted\": {unrestricted},\n      \"firmware_version\": \"{bms_ver}\"\n    }},\n    \"bms_hw\": {{\n      \"firmware_version\": \"{bms2_ver}\"\n    }},\n    \"bms_fw\": {{\n      \"firmware_version\": \"{bms_ver}\"\n    }}\n  }}\n}}"
    );

    let panel = el("section", "hw-details-panel");
    let head = el("div", "hw-details-head");
    append(&head, &text_el("h3", "hw-details-title", "Hardware details"));
    let copy_json = json_text.clone();
    append(
        &head,
        &button("Copy JSON", "btn btn-sm btn-ghost", move || {
            copy_to_clipboard(copy_json.clone())
        }),
    );
    append(&panel, &head);

    let cards = el("div", "hw-devices-grid");
    append(
        &cards,
        &hw_device_card(
            "VCU",
            &[
                ("board", vcu_board.as_str(), None),
                ("cipher", "tea", None),
                ("unique_enc", unique_enc, Some(if is_demo { "ok" } else { "warn" })),
                ("unrestricted", unrestricted, Some(if is_demo { "ok" } else { "warn" })),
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
                ("cipher", "tea", None),
                ("unique_enc", unique_enc, Some(if is_demo { "ok" } else { "warn" })),
                ("unrestricted", unrestricted, Some(if is_demo { "ok" } else { "warn" })),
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
                ("cipher", "tea", None),
                ("unique_enc", "false", None),
                ("unrestricted", unrestricted, Some(if is_demo { "ok" } else { "warn" })),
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
                ("cipher", "tea", None),
                ("unique_enc", "false", None),
                ("unrestricted", unrestricted, Some(if is_demo { "ok" } else { "warn" })),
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
    append(&panel, &cards);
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

fn render_placeholder_tab(title: &str, body: &str) -> Element {
    let panel = el("section", "placeholder-panel");
    append(&panel, &text_el("h2", "placeholder-title", title));
    append(&panel, &text_el("p", "guide-body", body));
    panel
}

fn render_dashboard_tab(data: &DashboardData) -> Element {
    let wrap = el("div", "dashboard");
    let tel = &data.telemetry;

    // 1. Battery & power
    let bat_card = el("section", "panel");
    let bat_head = el("div", "panel-head");
    append(&bat_head, &text_el("h2", "panel-title", "Battery & Power"));
    let pct_val = tel.battery_pct.or(tel.bms_soc_pct);
    if let Some(p) = pct_val {
        let tone = if p >= 50 { "ok" } else if p >= 20 { "warn" } else { "err" };
        append(&bat_head, &text_el("span", &format!("bat-pct {tone}"), &format!("{p}%")));
    }
    append(&bat_card, &bat_head);

    if let Some(p) = pct_val {
        let track = el("div", "bat-track");
        let fill_cls = if p >= 50 { "bat-fill ok" } else if p >= 20 { "bat-fill warn" } else { "bat-fill err" };
        let fill = el("div", fill_cls);
        let _ = fill.set_attribute("style", &format!("width: {}%", p.min(100)));
        append(&track, &fill);
        append(&bat_card, &track);
    }

    let bat_grid = el("div", "grid-3");
    append(&bat_grid, &stat_tile("BMS SOC", &tel.bms_soc_pct.map(|v| format!("{v}%")).unwrap_or_else(|| "—".into()), "", None));
    append(&bat_grid, &stat_tile("Voltage", &tel.voltage_v.map(|v| format!("{v:.2} V")).unwrap_or_else(|| "—".into()), "", None));
    append(&bat_grid, &stat_tile("Current", &tel.current_a.map(|v| format!("{v:.2} A")).unwrap_or_else(|| "—".into()), "", None));
    append(&bat_grid, &stat_tile("Power Draw", &tel.power_w.map(|v| format!("{v} W")).unwrap_or_else(|| "—".into()), "", None));
    append(&bat_grid, &stat_tile("Charge Cycles", &tel.bms_cycles.map(|v| v.to_string()).unwrap_or_else(|| "—".into()), "", None));
    let ttf = match tel.time_to_full_min {
        Some(65535) => "Not charging".into(),
        Some(m) => format!("{m} min"),
        None => "—".into(),
    };
    append(&bat_grid, &stat_tile("Time to Full", &ttf, "", None));
    append(&bat_card, &bat_grid);
    append(&wrap, &bat_card);

    // 2. Telemetry overview
    let stats_card = el("section", "panel");
    append(&stats_card, &text_el("h2", "panel-title", "Scooter Telemetry"));
    let sg = el("div", "grid-3");
    append(&sg, &stat_tile("Speed Limit", &tel.speed_limit_kmh.map(|v| format!("{v} km/h")).unwrap_or_else(|| "—".into()), "", None));
    append(&sg, &stat_tile("Max Speed Cap", &tel.rated_speed_kmh.map(|v| format!("{v} km/h")).unwrap_or_else(|| "—".into()), "", None));
    append(&sg, &stat_tile("Current Speed", &tel.speed_kmh.map(|v| format!("{v:.1} km/h")).unwrap_or_else(|| "—".into()), "", None));
    append(&sg, &stat_tile("Est. Range", &tel.range_km.map(|v| format!("{v:.1} km")).unwrap_or_else(|| "—".into()), "", None));
    append(&sg, &stat_tile("Odometer", &tel.odometer_km.map(|v| format!("{v:.2} km")).unwrap_or_else(|| "—".into()), "", None));
    append(&sg, &stat_tile("Trip Distance", &tel.trip_km.map(|v| format!("{v:.2} km")).unwrap_or_else(|| "—".into()), "", None));
    append(&sg, &stat_tile("Trip Time", &tel.trip_time_s.map(fmt_duration).unwrap_or_else(|| "—".into()), "", None));
    append(&sg, &stat_tile("Controller Temp", &tel.body_temp_c.map(|v| format!("{v:.1} °C")).unwrap_or_else(|| "—".into()), "", None));
    append(&sg, &stat_tile("Gear Mode", &tel.gear_mode.map(gear_mode_label).unwrap_or_else(|| "—".into()), "", None));
    let (err_txt, err_tone) = match tel.error_code {
        Some(0) => ("None".into(), Some("ok")),
        Some(n) => (format!("Code {n}"), Some("err")),
        None => ("—".into(), None),
    };
    append(&sg, &stat_tile("Error Code", &err_txt, "", err_tone));
    let (warn_txt, warn_tone) = match tel.warn_code {
        Some(0) => ("None".into(), Some("ok")),
        Some(n) => (format!("Code {n}"), Some("warn")),
        None => ("—".into(), None),
    };
    append(&sg, &stat_tile("Warning Code", &warn_txt, "", warn_tone));
    append(
        &sg,
        &stat_tile(
            "Status Flags",
            &tel.status_flags.map(|f| format!("0x{f:04X}")).unwrap_or_else(|| "—".into()),
            "mono",
            None,
        ),
    );
    append(&stats_card, &sg);
    append(&wrap, &stats_card);
    wrap
}

fn stat_tile(label: &str, value: &str, extra_cls: &str, tone: Option<&str>) -> Element {
    let tile_cls = if extra_cls == "accent" { "stat-tile accent" } else { "stat-tile" };
    let tile = el("div", tile_cls);
    append(&tile, &text_el("span", "micro-label", label));
    let mut cls = "stat-val".to_string();
    if !extra_cls.is_empty() && extra_cls != "accent" {
        cls.push(' ');
        cls.push_str(extra_cls);
    }
    if let Some(t) = tone {
        cls.push(' ');
        cls.push_str(t);
    }
    append(&tile, &text_el("span", &cls, value));
    tile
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
    append(&left, &text_el("span", "", "© 2026 NBDTools"));
    append(&left, &text_el("span", "footer-sep", "|"));
    append(&left, &text_el("span", "footer-meta", &format!("build {BUILD_VERSION}")));
    append(&left, &text_el("span", "footer-sep", "|"));

    let p_root = root.clone();
    let p_state = Rc::clone(state);
    append(
        &left,
        &button("Privacy Policy", "btn-text", move || {
            if !matches!(p_state.borrow().screen, Screen::Busy { .. } | Screen::Privacy) {
                navigate(&p_root, &p_state, Screen::Privacy);
            }
        }),
    );
    append(&left, &text_el("span", "footer-sep", "|"));

    let l_root = root.clone();
    let l_state = Rc::clone(state);
    append(
        &left,
        &button("Open Source Licenses", "btn-text", move || {
            if !matches!(l_state.borrow().screen, Screen::Busy { .. } | Screen::Licenses) {
                navigate(&l_root, &l_state, Screen::Licenses);
            }
        }),
    );
    append(&left, &text_el("span", "footer-sep", "|"));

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
    append(&left, &text_el("span", "footer-sep", "|"));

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
    append(&right, &text_el("span", "footer-sep", "|"));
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
