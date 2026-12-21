//! Pure Rust DOM renderer and state controller for NBDT.
//!
//! Designed around a dead-simple user flow:
//! 1. Landing view: one prominent "Connect Scooter" button.
//! 2. Automatic flow: connects, detects model/region from SN prefix, authenticates
//!    (auto-retrying with fresh pairing if a cached key is stale), and reads all info.
//! 3. Clean Dashboard: model, region code, all 6 firmware versions, battery/power,
//!    speed/range/odometer/trip/temperature/errors, and hardware part numbers.
//! 4. Collapsed "Advanced & Diagnostics" drawer at the bottom so normal users never
//!    see technical clutter, while debug logs remain one tap away.

use std::cell::RefCell;
use std::rc::Rc;

use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::spawn_local;
use web_sys::{Document, Element, Event, HtmlButtonElement, HtmlElement, HtmlInputElement};

use crate::ble::{
    is_secure_context, is_user_cancel, js_err_string, request_scooter, web_bluetooth_supported,
    WebBleTransport,
};
use crate::boards::{describe_roles, match_model_by_sn, BoardRoles};
use crate::crypto::{bytes_to_hex, hex_to_bytes, NbCrypto};
use crate::handshake::{handshake, read_dashboard, HandshakeConfig, HandshakeError};
use crate::model::{DashboardData, HandshakeEvent, LogLevel, Prefs, SessionRecord};
use crate::protocol::{fmt_version, gear_mode_label, ProtocolGen};
use crate::storage::{
    delete_session, list_sessions, load_prefs, load_session, save_prefs, save_session,
};
use crate::BUILD_VERSION;

#[derive(Clone, Debug)]
enum Screen {
    Home,
    Busy {
        step: String,
        detail: Option<String>,
        prompt_button: bool,
        waiting_confirm: bool,
        progress: Option<(usize, usize)>,
    },
    Dashboard(DashboardData),
}

struct ActiveConn {
    transport: WebBleTransport,
    crypto: NbCrypto,
    roles: BoardRoles,
    sn_str: String,
}

struct AppState {
    screen: Screen,
    error: Option<String>,
    logs: Vec<(String, LogLevel, String)>,
    frames: Vec<(String, &'static str, &'static str, usize, Option<u8>, String)>,
    prefs: Prefs,
    manual_key_input: String,
    conn: Option<ActiveConn>,
    busy_op: bool,
    diagnostics_open: bool,
}

impl AppState {
    fn new() -> Self {
        Self {
            screen: Screen::Home,
            error: None,
            logs: Vec::new(),
            frames: Vec::new(),
            prefs: load_prefs(),
            manual_key_input: String::new(),
            conn: None,
            busy_op: false,
            diagnostics_open: false,
        }
    }

    fn push_log(&mut self, level: LogLevel, msg: String) {
        let t = now_label();
        if self.logs.len() >= 250 {
            self.logs.remove(0);
        }
        self.logs.push((t, level, msg));
    }

    fn push_frame(&mut self, dir: &'static str, label: &'static str, len: usize, rc: Option<u8>, hex: String) {
        let t = now_label();
        if self.frames.len() >= 300 {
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

fn parse_manual_password(raw: &str) -> Result<Option<[u8; 16]>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let hex_part = if trimmed.starts_with("segway://") {
        trimmed
            .split('?')
            .nth(1)
            .and_then(|q| {
                q.split('&')
                    .find_map(|pair| pair.strip_prefix("pwd="))
            })
            .unwrap_or(trimmed)
    } else {
        trimmed
    };
    let bytes = hex_to_bytes(hex_part)
        .filter(|b| b.len() == 16)
        .ok_or_else(|| "Manual key must be 32 hex characters (16 bytes) or a segway://credentials?pwd=… link.".to_string())?;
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
    render(&root, &state);
    Ok(())
}

// ---------------------------------------------------------------------------
// Actions (Connect -> Auto-Auth -> Auto-Read Dashboard)
// ---------------------------------------------------------------------------

fn start_connect_flow(root: Element, state: Rc<RefCell<AppState>>, accept_all: bool) {
    if state.borrow().busy_op {
        return;
    }
    {
        let mut st = state.borrow_mut();
        st.busy_op = true;
        st.error = None;
        st.screen = Screen::Busy {
            step: "Select your scooter…".into(),
            detail: Some("Choose your Max G3, ZT3 Pro, or F3 from the picker".into()),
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

        let picked_name = device.name().unwrap_or_else(|| "(unnamed)".into());
        {
            let mut st = state.borrow_mut();
            st.push_log(LogLevel::Info, format!("Selected device: {picked_name}"));
            st.screen = Screen::Busy {
                step: format!("Connecting to {picked_name}…"),
                detail: Some("Opening Bluetooth link".into()),
                prompt_button: false,
                waiting_confirm: false,
                progress: None,
            };
        }
        render(&root, &state);

        let root_for_ev = root.clone();
        let state_for_ev = Rc::clone(&state);
        let on_event: Rc<RefCell<dyn FnMut(HandshakeEvent)>> = Rc::new(RefCell::new(move |ev: HandshakeEvent| {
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
                    st.error = Some("Scooter disconnected. Tap Connect Scooter to reconnect.".into());
                }
            }
            drop(st);
            render(&root_for_disc, &state_for_disc);
        });

        let frag = state.borrow().prefs.fragment_size;
        let mut transport = match WebBleTransport::connect(device, frag, Rc::clone(&on_event), on_disconnect).await {
            Ok(t) => t,
            Err(msg) => {
                let mut st = state.borrow_mut();
                st.busy_op = false;
                st.screen = Screen::Home;
                st.error = Some(msg.clone());
                st.push_log(LogLevel::Error, format!("Connect failed: {msg}"));
                drop(st);
                render(&root, &state);
                return;
            }
        };

        let bt_name = transport.bt_name.clone();
        let initial_model = match_model_by_sn(&bt_name);
        let mut roles = initial_model.as_ref().map(|m| m.roles).unwrap_or_default();

        if let Some(m) = &initial_model {
            state.borrow_mut().push_log(LogLevel::Ok, format!("Auto-detected {}", m.summary()));
        } else {
            state.borrow_mut().push_log(
                LogLevel::Warn,
                format!("SN prefix from '{bt_name}' not recognized yet — checking after handshake."),
            );
        }

        // Resolve stored password (manual override takes priority over saved localStorage key)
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
        let saved_pwd = if manual_pwd.is_none() {
            load_session(&bt_name)
                .and_then(|s| s.password_hex)
                .and_then(|h| hex_to_bytes(&h))
                .filter(|b| b.len() == 16)
                .map(|b| {
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(&b);
                    arr
                })
        } else {
            None
        };
        let using_cached_auto = manual_pwd.is_none() && saved_pwd.is_some();
        let initial_pwd = manual_pwd.or(saved_pwd);

        let gen = ProtocolGen::Gen2;
        let mut crypto = NbCrypto::new(gen.ecb_input());
        let cfg = HandshakeConfig {
            gen,
            ble_board: roles.ble,
            ..HandshakeConfig::default()
        };

        let hs_res = {
            let mut emit = |ev: HandshakeEvent| {
                handle_event(&root, &state, ev);
            };
            match handshake(&mut transport, &mut crypto, &bt_name, initial_pwd, &cfg, &mut emit).await {
                Ok(ok) => Ok(ok),
                // If a saved localStorage key failed, automatically clear it and fall back to fresh pairing!
                Err(
                    HandshakeError::AuthFailed { used_stored_password: true, .. }
                    | HandshakeError::AuthRejected { used_stored_password: true, .. },
                ) if using_cached_auto => {
                    delete_session(&bt_name);
                    emit(HandshakeEvent::Log {
                        level: LogLevel::Warn,
                        msg: "Saved pairing key rejected — cleared it and switching to fresh pairing.".into(),
                    });
                    crypto = NbCrypto::new(gen.ecb_input());
                    handshake(&mut transport, &mut crypto, &bt_name, None, &cfg, &mut emit).await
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
                st.busy_op = false;
                st.screen = Screen::Home;
                st.error = Some(msg.clone());
                st.push_log(LogLevel::Error, format!("Handshake failed: {msg}"));
                drop(st);
                render(&root, &state);
                return;
            }
        };

        let detected = match_model_by_sn(&hs.sn_str).or_else(|| match_model_by_sn(&bt_name));
        if let Some(m) = &detected {
            roles = m.roles;
        }

        // Persist session (and pairing key when "remember" is enabled)
        let remember = state.borrow().prefs.remember_password;
        save_session(SessionRecord {
            bt_name: bt_name.clone(),
            password_hex: if remember { Some(bytes_to_hex(&hs.password)) } else { None },
            sn: Some(hs.sn_str.clone()),
            gen: Some("gen2".into()),
            model: detected.as_ref().map(|m| m.model.clone()),
            region: detected.as_ref().map(|m| m.region.clone()),
            sn_prefix: detected.as_ref().map(|m| m.prefix.clone()),
            updated_at: None,
        });

        // Automatically read all firmware versions, region/ID, and telemetry
        let dash_res = {
            let mut emit = |ev: HandshakeEvent| {
                handle_event(&root, &state, ev);
            };
            read_dashboard(&mut transport, &mut crypto, &bt_name, &hs.sn_str, &roles, gen, &mut emit).await
        };

        match dash_res {
            Ok(data) => {
                let mut st = state.borrow_mut();
                st.conn = Some(ActiveConn {
                    transport,
                    crypto,
                    roles,
                    sn_str: data.ident.serial_number.clone(),
                });
                st.busy_op = false;
                st.error = None;
                st.push_log(LogLevel::Ok, "Dashboard ready.".into());
                st.screen = Screen::Dashboard(data);
            }
            Err(e) => {
                let msg = e.to_string();
                transport.disconnect();
                let mut st = state.borrow_mut();
                st.busy_op = false;
                st.screen = Screen::Home;
                st.error = Some(msg.clone());
                st.push_log(LogLevel::Error, format!("Failed reading dashboard: {msg}"));
            }
        }
        render(&root, &state);
    });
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
                ProtocolGen::Gen2,
                &mut emit,
            )
            .await
        };
        let mut st = state.borrow_mut();
        st.busy_op = false;
        match res {
            Ok(data) => {
                st.conn = Some(conn);
                st.screen = Screen::Dashboard(data);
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
    if let Some(mut conn) = st.conn.take() {
        conn.transport.disconnect();
    }
    st.busy_op = false;
    st.error = None;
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
                    Screen::Busy { prompt_button, waiting_confirm, .. } => (*prompt_button, *waiting_confirm),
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
                "This scooter is already paired to another app (e.g. Segway). Tap its power button once to pair with NBDT — or cancel and enter its existing key under Advanced."
            } else {
                "Tap the power button on your scooter to approve pairing."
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
                detail: Some("Hold on — finishing secure handshake.".into()),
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
            state.borrow_mut().push_log(LogLevel::Ok, "Pairing confirmed by scooter.".into());
            false
        }
        HandshakeEvent::ReadProgress { field, done, total } => {
            let mut st = state.borrow_mut();
            if matches!(st.screen, Screen::Busy { .. }) {
                st.screen = Screen::Busy {
                    step: "Loading scooter dashboard…".into(),
                    detail: Some(format!("Reading {field} ({done}/{total})")),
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
// DOM Rendering
// ---------------------------------------------------------------------------

fn render(root: &Element, state: &Rc<RefCell<AppState>>) {
    root.set_inner_html("");

    let shell = el("div", "shell");
    append(&shell, &render_header(root, state));

    let compat_issues = check_compat();
    if let Some(issue) = compat_issues {
        append(&shell, &text_el("div", "banner error", &issue));
    }

    let (screen, error) = {
        let st = state.borrow();
        (st.screen.clone(), st.error.clone())
    };

    if let Some(err) = error {
        let box_el = el("div", "banner error");
        let title = text_el("strong", "", "Could not complete connection");
        let body = text_el("div", "banner-body", &err);
        append(&box_el, &title);
        append(&box_el, &body);
        let d_root = root.clone();
        let d_state = Rc::clone(state);
        let show_log = button("View diagnostics log", "btn-link", move || {
            d_state.borrow_mut().diagnostics_open = true;
            render(&d_root, &d_state);
        });
        append(&box_el, &show_log);
        append(&shell, &box_el);
    }

    match screen {
        Screen::Home => append(&shell, &render_home(root, state)),
        Screen::Busy { step, detail, prompt_button, waiting_confirm, progress } => {
            append(&shell, &render_busy(root, state, &step, detail.as_deref(), prompt_button, waiting_confirm, progress));
        }
        Screen::Dashboard(data) => append(&shell, &render_dashboard(root, state, &data)),
    }

    append(&shell, &render_diagnostics_drawer(root, state));
    append(&shell, &render_footer());
    append(root, &shell);
}

fn check_compat() -> Option<String> {
    if !is_secure_context() {
        return Some("Web Bluetooth requires HTTPS. Open this app via GitHub Pages (HTTPS).".into());
    }
    if !web_bluetooth_supported() {
        return Some("Web Bluetooth is not supported in this browser. Open in Chrome on Android, or desktop Chrome/Edge.".into());
    }
    None
}

fn render_header(root: &Element, state: &Rc<RefCell<AppState>>) -> Element {
    let header = el("header", "topbar");
    let brand = el("div", "brand");
    append(&brand, &text_el("span", "logo", "NBDT"));
    append(&brand, &text_el("span", "pill-gen", "X3"));
    append(&header, &brand);

    let is_connected = matches!(state.borrow().screen, Screen::Dashboard(_));
    if is_connected {
        let actions = el("div", "topbar-actions");
        let r_root = root.clone();
        let r_state = Rc::clone(state);
        let refresh_btn = button("Refresh", "btn-sm ghost", move || {
            start_refresh_flow(r_root.clone(), Rc::clone(&r_state));
        });
        if state.borrow().busy_op {
            refresh_btn.set_disabled(true);
            refresh_btn.set_text_content(Some("Reading…"));
        }
        let d_root = root.clone();
        let d_state = Rc::clone(state);
        let disc_btn = button("Disconnect", "btn-sm ghost", move || {
            disconnect_now(&d_root, &d_state);
        });
        append(&actions, &refresh_btn);
        append(&actions, &disc_btn);
        append(&header, &actions);
    }
    header
}

fn render_home(root: &Element, state: &Rc<RefCell<AppState>>) -> Element {
    let card = el("section", "card hero-connect");
    append(&card, &text_el("h1", "hero-title", "Connect your scooter"));
    append(
        &card,
        &text_el(
            "p",
            "hero-sub",
            "Tap once to connect. NBDT detects your model, region code, firmware versions, and live battery data automatically.",
        ),
    );

    let chips = el("div", "model-chips");
    for label in ["Max G3", "ZT3 Pro", "F3 / F3 Pro"] {
        append(&chips, &text_el("span", "chip", label));
    }
    append(&card, &chips);

    let supported = is_secure_context() && web_bluetooth_supported();
    let c_root = root.clone();
    let c_state = Rc::clone(state);
    let connect_btn = button("Connect Scooter", "btn-primary btn-lg", move || {
        start_connect_flow(c_root.clone(), Rc::clone(&c_state), false);
    });
    if !supported {
        connect_btn.set_disabled(true);
    }
    append(&card, &connect_btn);

    let a_root = root.clone();
    let a_state = Rc::clone(state);
    let any_btn = button("Scooter not listed? Show all devices", "btn-link", move || {
        start_connect_flow(a_root.clone(), Rc::clone(&a_state), true);
    });
    if !supported {
        any_btn.set_disabled(true);
    }
    append(&card, &any_btn);

    let sessions = list_sessions();
    if let Some(last) = sessions.first() {
        let model = last.model.as_deref().unwrap_or("Saved scooter");
        let region = last.region.as_deref().map(|r| format!(" · {r}")).unwrap_or_default();
        let note = text_el(
            "div",
            "last-device",
            &format!("Last paired: {model}{region} ({})", last.bt_name),
        );
        append(&card, &note);
    }

    card
}

fn render_busy(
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
        if prompt_button { "card busy-card prompt-card" } else { "card busy-card" },
    );

    if prompt_button {
        append(&card, &text_el("div", "power-ring", if waiting_confirm { "…" } else { "⏻" }));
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
    let cancel_btn = button("Cancel", "btn-sm ghost", move || {
        disconnect_now(&c_root, &c_state);
    });
    append(&card, &cancel_btn);
    card
}

fn render_dashboard(_root: &Element, _state: &Rc<RefCell<AppState>>, data: &DashboardData) -> Element {
    let wrap = el("div", "dashboard");
    let ident = &data.ident;
    let tel = &data.telemetry;
    let model = ident.model.as_ref();

    // 1. Hero Identity Card
    let hero = el("section", "card dash-hero");
    let head = el("div", "dash-hero-top");
    let title_wrap = el("div", "");
    let model_name = model.map(|m| m.model.as_str()).unwrap_or("Ninebot X3");
    append(&title_wrap, &text_el("h1", "dash-model", model_name));
    let sub_region = model
        .map(|m| format!("{} · {}", m.region_name, m.stock_speed))
        .unwrap_or_else(|| "Unrecognized SN prefix (E3 is not supported)".into());
    append(&title_wrap, &text_el("div", "dash-region-sub", &sub_region));
    append(&head, &title_wrap);
    append(&head, &text_el("span", "status-pill ok", "Connected"));
    append(&hero, &head);

    let badges = el("div", "badge-row");
    append(&badges, &badge_item("Region Code", model.map(|m| m.region.as_str()).unwrap_or("Unknown"), "accent"));
    append(&badges, &badge_item("Stock Speed", model.map(|m| m.stock_speed.as_str()).unwrap_or("—"), ""));
    append(&badges, &badge_item("SN Prefix", model.map(|m| m.prefix.as_str()).unwrap_or("—"), ""));
    append(
        &badges,
        &badge_item(
            "HW ID",
            &model.map(|m| m.hw_id.to_string()).unwrap_or_else(|| "—".into()),
            "",
        ),
    );
    append(&hero, &badges);

    let sn_row = el("div", "sn-row");
    let sn_text = el("div", "");
    append(&sn_text, &text_el("span", "micro-label", "SERIAL NUMBER"));
    append(&sn_text, &text_el("div", "sn-value", if ident.serial_number.is_empty() { &data.bt_name } else { &ident.serial_number }));
    append(&sn_row, &sn_text);
    let sn_copy = if ident.serial_number.is_empty() { data.bt_name.clone() } else { ident.serial_number.clone() };
    append(&sn_row, &button("Copy", "btn-sm ghost", move || copy_to_clipboard(sn_copy.clone())));
    append(&hero, &sn_row);
    append(&wrap, &hero);

    // 2. Firmware Versions Card (all 6 modules)
    let fw_card = el("section", "card");
    append(&fw_card, &text_el("h2", "card-title", "Firmware Versions"));
    let fw_grid = el("div", "grid-3");
    let fw_items = [
        ("VCU (Controller)", fmt_version(ident.versions.vcu)),
        ("MCU (Motor)", fmt_version(ident.versions.mcu)),
        ("Display (TFT)", fmt_version(ident.versions.display)),
        ("BLE (Bluetooth)", fmt_version(ident.versions.ble)),
        ("BMS 1 (Main)", fmt_version(ident.versions.bms1)),
        ("BMS 2 (External)", fmt_version(ident.versions.bms2)),
    ];
    for (name, ver) in fw_items {
        append(&fw_grid, &stat_tile(name, &ver, "mono", None));
    }
    append(&fw_card, &fw_grid);
    append(&wrap, &fw_card);

    // 3. Battery & Power Card
    let bat_card = el("section", "card");
    let bat_head = el("div", "card-head");
    append(&bat_head, &text_el("h2", "card-title", "Battery & Power"));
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

    // 4. Scooter Stats & Status Card
    let stats_card = el("section", "card");
    append(&stats_card, &text_el("h2", "card-title", "Scooter Overview"));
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

    // 5. Hardware & Part Numbers Card
    let hw_card = el("section", "card");
    append(&hw_card, &text_el("h2", "card-title", "Hardware Details"));
    let table = el("div", "kv-list");
    let roles = model.map(|m| m.roles).unwrap_or_default();
    let rows = [
        ("Serial Number", if ident.serial_number.is_empty() { data.bt_name.clone() } else { ident.serial_number.clone() }),
        ("VCU Part Number", ident.vcu_part_number.clone().unwrap_or_else(|| "—".into())),
        ("MCU Part Number", ident.mcu_part_number.clone().unwrap_or_else(|| "—".into())),
        ("Battery 1 Serial", ident.battery_serial.clone().unwrap_or_else(|| "—".into())),
        ("Board Roles", describe_roles(&roles)),
    ];
    for (k, v) in rows {
        let row = el("div", "kv-row");
        append(&row, &text_el("span", "kv-key", k));
        append(&row, &text_el("span", "kv-val mono", &v));
        append(&table, &row);
    }
    append(&hw_card, &table);
    append(&wrap, &hw_card);

    wrap
}

fn badge_item(label: &str, value: &str, tone: &str) -> Element {
    let cls = if tone.is_empty() { "badge-box".into() } else { format!("badge-box {tone}") };
    let b = el("div", &cls);
    append(&b, &text_el("span", "micro-label", label));
    append(&b, &text_el("span", "badge-val", value));
    b
}

fn stat_tile(label: &str, value: &str, extra_cls: &str, tone: Option<&str>) -> Element {
    let tile = el("div", "stat-tile");
    append(&tile, &text_el("span", "stat-label", label));
    let mut cls = "stat-val".to_string();
    if !extra_cls.is_empty() {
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

fn render_diagnostics_drawer(root: &Element, state: &Rc<RefCell<AppState>>) -> Element {
    let details = el("details", "drawer");
    let is_open = state.borrow().diagnostics_open;
    if is_open {
        let _ = details.set_attribute("open", "");
    }
    let st_toggle = Rc::clone(state);
    let d_clone = details.clone();
    let toggle_cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        st_toggle.borrow_mut().diagnostics_open = d_clone.has_attribute("open");
    });
    let _ = details.add_event_listener_with_callback("toggle", toggle_cb.as_ref().unchecked_ref());
    toggle_cb.forget();

    let summary = text_el("summary", "drawer-summary", "Advanced & Diagnostics");
    append(&details, &summary);

    let body = el("div", "drawer-body");

    // Remember pairing key checkbox
    let check_row = el("label", "check-row");
    let cb: HtmlInputElement = el("input", "").dyn_into().expect("checkbox");
    cb.set_type("checkbox");
    cb.set_checked(state.borrow().prefs.remember_password);
    let st_rem = Rc::clone(state);
    let cb_clone = cb.clone();
    let rem_listener = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        let mut st = st_rem.borrow_mut();
        st.prefs.remember_password = cb_clone.checked();
        save_prefs(&st.prefs);
    });
    let _ = cb.add_event_listener_with_callback("change", rem_listener.as_ref().unchecked_ref());
    rem_listener.forget();
    append(&check_row, &cb);
    append(&check_row, &text_el("span", "", "Remember pairing key on this device (localStorage)"));
    append(&body, &check_row);

    // Optional manual key override
    let key_wrap = el("div", "field");
    append(
        &key_wrap,
        &text_el("label", "field-label", "Optional existing key (32 hex chars or segway:// link)"),
    );
    let key_input: HtmlInputElement = el("input", "text-input").dyn_into().expect("input");
    key_input.set_type("text");
    key_input.set_placeholder("Leave empty to pair automatically");
    key_input.set_value(&state.borrow().manual_key_input);
    let st_key = Rc::clone(state);
    let ki_clone = key_input.clone();
    let key_listener = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
        st_key.borrow_mut().manual_key_input = ki_clone.value();
    });
    let _ = key_input.add_event_listener_with_callback("input", key_listener.as_ref().unchecked_ref());
    key_listener.forget();
    append(&key_wrap, &key_input);
    append(&body, &key_wrap);

    // Saved keys quick list
    let sessions = list_sessions();
    if !sessions.is_empty() {
        let s_wrap = el("div", "saved-list");
        for s in sessions {
            let row = el("div", "saved-row");
            let label = format!(
                "{} — {}{}",
                s.model.as_deref().unwrap_or("Scooter"),
                s.bt_name,
                if s.password_hex.is_some() { " (key saved)" } else { "" }
            );
            append(&row, &text_el("span", "kv-key", &label));
            let name = s.bt_name.clone();
            let r_root = root.clone();
            let r_state = Rc::clone(state);
            append(&row, &button("Forget", "btn-sm ghost", move || {
                delete_session(&name);
                render(&r_root, &r_state);
            }));
            append(&s_wrap, &row);
        }
        append(&body, &s_wrap);
    }

    // Diagnostic logs + raw frames copy
    let log_head = el("div", "diag-head");
    append(&log_head, &text_el("span", "micro-label", "EVENT LOG"));
    let log_btns = el("div", "diag-btns");
    let st_cl = Rc::clone(state);
    append(&log_btns, &button("Copy log", "btn-sm ghost", move || {
        copy_to_clipboard(st_cl.borrow().logs_text());
    }));
    let st_cf = Rc::clone(state);
    let fcount = state.borrow().frames.len();
    append(&log_btns, &button(&format!("Copy frames ({fcount})"), "btn-sm ghost", move || {
        copy_to_clipboard(st_cf.borrow().frames_text());
    }));
    append(&log_head, &log_btns);
    append(&body, &log_head);

    let pre = text_el("pre", "log-pre", &state.borrow().logs_text());
    let _ = pre.dyn_ref::<HtmlElement>().map(|_| ());
    append(&body, &pre);

    append(&details, &body);
    details
}

fn render_footer() -> Element {
    let f = el("footer", "foot");
    append(
        &f,
        &text_el(
            "span",
            "",
            &format!("NBDT · 100% Rust + WebAssembly · build {BUILD_VERSION}"),
        ),
    );
    f
}
