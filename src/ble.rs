//! Web Bluetooth transport implementation for `wasm32-unknown-unknown`.
//!
//! Uses direct `#[wasm_bindgen]` extern bindings for Web Bluetooth so the crate
//! builds cleanly without `--cfg=web_sys_unstable_apis`. Prefers Nordic UART
//! (`6e400001-b5a3-f393-e0a9-e50e24dcca9e`) verified on Max G3, falls back to
//! Ninebot Custom (`6e400001-0000-0000-006e-696e65626f74`), and also supports
//! listing previously permitted devices via `navigator.bluetooth.getDevices()`.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use futures_channel::oneshot;
use js_sys::{Array, DataView, Function, Object, Promise, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::Event;

use crate::boards::match_model_by_sn;
use crate::crypto::bytes_to_hex_space;
use crate::handshake::{HandshakeError, Transport};
use crate::model::{HandshakeEvent, LogLevel, WriteMode};
use crate::protocol::{SYNC1, SYNC2_GEN2, SYNC2_GEN3};

// ---------------------------------------------------------------------------
// Direct Web Bluetooth JS bindings (stable across web-sys versions)
// ---------------------------------------------------------------------------

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = Bluetooth)]
    type Bluetooth;

    #[wasm_bindgen(method, js_name = requestDevice)]
    fn request_device(this: &Bluetooth, options: &JsValue) -> Promise;

    #[wasm_bindgen(js_name = BluetoothDevice, extends = web_sys::EventTarget)]
    #[derive(Clone)]
    pub type BluetoothDevice;

    #[wasm_bindgen(method, getter)]
    pub fn id(this: &BluetoothDevice) -> Option<String>;

    #[wasm_bindgen(method, getter)]
    pub fn name(this: &BluetoothDevice) -> Option<String>;

    #[wasm_bindgen(method, getter)]
    pub fn gatt(this: &BluetoothDevice) -> Option<BluetoothRemoteGattServer>;

    #[wasm_bindgen(js_name = BluetoothRemoteGattServer)]
    #[derive(Clone)]
    pub type BluetoothRemoteGattServer;

    #[wasm_bindgen(method, getter)]
    pub fn connected(this: &BluetoothRemoteGattServer) -> bool;

    #[wasm_bindgen(method)]
    fn connect(this: &BluetoothRemoteGattServer) -> Promise;

    #[wasm_bindgen(method)]
    pub fn disconnect(this: &BluetoothRemoteGattServer);

    #[wasm_bindgen(method, js_name = getPrimaryService)]
    fn get_primary_service(this: &BluetoothRemoteGattServer, uuid: &str) -> Promise;

    #[wasm_bindgen(method, js_name = getPrimaryServices)]
    fn get_primary_services(this: &BluetoothRemoteGattServer) -> Promise;

    #[wasm_bindgen(js_name = BluetoothRemoteGattService)]
    type BluetoothRemoteGattService;

    #[wasm_bindgen(method, getter)]
    fn uuid(this: &BluetoothRemoteGattService) -> String;

    #[wasm_bindgen(method, js_name = getCharacteristic)]
    fn get_characteristic(this: &BluetoothRemoteGattService, uuid: &str) -> Promise;

    #[wasm_bindgen(method, js_name = getCharacteristics)]
    fn get_characteristics(this: &BluetoothRemoteGattService) -> Promise;

    #[wasm_bindgen(js_name = BluetoothRemoteGattCharacteristic, extends = web_sys::EventTarget)]
    #[derive(Clone)]
    pub type BluetoothRemoteGattCharacteristic;

    #[wasm_bindgen(method, getter)]
    fn uuid(this: &BluetoothRemoteGattCharacteristic) -> String;

    #[wasm_bindgen(method, getter)]
    fn properties(this: &BluetoothRemoteGattCharacteristic) -> BluetoothCharacteristicProperties;

    #[wasm_bindgen(method, getter)]
    fn value(this: &BluetoothRemoteGattCharacteristic) -> Option<DataView>;

    #[wasm_bindgen(method, js_name = startNotifications)]
    fn start_notifications(this: &BluetoothRemoteGattCharacteristic) -> Promise;

    #[wasm_bindgen(method, js_name = readValue)]
    fn read_value(this: &BluetoothRemoteGattCharacteristic) -> Promise;

    #[wasm_bindgen(method, catch, js_name = writeValueWithResponse)]
    fn write_value_with_response(
        this: &BluetoothRemoteGattCharacteristic,
        value: &Uint8Array,
    ) -> Result<Promise, JsValue>;

    #[wasm_bindgen(method, catch, js_name = writeValueWithoutResponse)]
    fn write_value_without_response(
        this: &BluetoothRemoteGattCharacteristic,
        value: &Uint8Array,
    ) -> Result<Promise, JsValue>;

    #[wasm_bindgen(js_name = BluetoothCharacteristicProperties)]
    type BluetoothCharacteristicProperties;

    #[wasm_bindgen(method, getter)]
    fn write(this: &BluetoothCharacteristicProperties) -> bool;

    #[wasm_bindgen(method, getter, js_name = writeWithoutResponse)]
    fn write_without_response(this: &BluetoothCharacteristicProperties) -> bool;

    #[wasm_bindgen(method, getter)]
    fn notify(this: &BluetoothCharacteristicProperties) -> bool;

    #[wasm_bindgen(method, getter)]
    fn indicate(this: &BluetoothCharacteristicProperties) -> bool;
}

// ---------------------------------------------------------------------------
// Ninebot / Nordic GATT UUIDs & picker filters
// ---------------------------------------------------------------------------

pub const NB_SERVICE: &str = "6e400001-0000-0000-006e-696e65626f74";
pub const NB_WRITE: &str = "6e400002-0000-0000-006e-696e65626f74";
pub const NB_NOTIFY: &str = "6e400004-0000-0000-006e-696e65626f74";

pub const NORDIC_SERVICE: &str = "6e400001-b5a3-f393-e0a9-e50e24dcca9e";
pub const NORDIC_WRITE: &str = "6e400002-b5a3-f393-e0a9-e50e24dcca9e";
pub const NORDIC_NOTIFY: &str = "6e400003-b5a3-f393-e0a9-e50e24dcca9e";

pub const GENERIC_ACCESS: &str = "00001800-0000-1000-8000-00805f9b34fb";
pub const GATT_DEVICE_NAME: &str = "00002a00-0000-1000-8000-00805f9b34fb";

const NINEBOT_MFR_IDS: [u16; 4] = [20034, 20035, 16974, 16975];
const NAME_PREFIXES: [&str; 12] = [
    "1CG", "1K1", "1EF", "S1D", "NB", "NINEBOT", "Ninebot", "SEGWAY", "Segway", "G3", "ZT3", "F3",
];

fn set_prop(obj: &Object, key: &str, val: &JsValue) {
    let _ = Reflect::set(obj, &JsValue::from_str(key), val);
}

fn navigator_bluetooth() -> Option<Bluetooth> {
    let win = web_sys::window()?;
    let nav = win.navigator();
    let bt = Reflect::get(&nav, &JsValue::from_str("bluetooth")).ok()?;
    if bt.is_undefined() || bt.is_null() {
        return None;
    }
    Some(bt.unchecked_into::<Bluetooth>())
}

pub fn web_bluetooth_supported() -> bool {
    navigator_bluetooth().is_some()
}

pub fn is_secure_context() -> bool {
    web_sys::window().is_some_and(|w| w.is_secure_context())
}

pub fn js_err_string(e: &JsValue) -> String {
    if let Some(s) = e.as_string() {
        return s;
    }
    if let Ok(err) = e.clone().dyn_into::<js_sys::Error>() {
        let name: String = err.name().into();
        let msg: String = err.message().into();
        if !msg.is_empty() {
            return msg;
        }
        if !name.is_empty() {
            return name;
        }
    }
    format!("{e:?}")
}

pub fn is_user_cancel(e: &JsValue) -> bool {
    if let Ok(err) = e.clone().dyn_into::<js_sys::Error>() {
        let name: String = err.name().into();
        return name == "NotFoundError" || name == "AbortError";
    }
    false
}

pub async fn sleep_ms(ms: u32) {
    let promise = Promise::new(&mut |resolve, _reject| {
        if let Some(win) = web_sys::window() {
            let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms as i32);
        } else {
            let _ = resolve.call0(&JsValue::UNDEFINED);
        }
    });
    let _ = JsFuture::from(promise).await;
}

/// Lists previously permitted Web Bluetooth devices via `navigator.bluetooth.getDevices()`
/// when supported by the browser. Never prompts the user.
pub async fn list_permitted_devices() -> Vec<BluetoothDevice> {
    let Some(bt) = navigator_bluetooth() else {
        return Vec::new();
    };
    let Ok(fn_val) = Reflect::get(&bt, &JsValue::from_str("getDevices")) else {
        return Vec::new();
    };
    let Ok(get_devices) = fn_val.dyn_into::<Function>() else {
        return Vec::new();
    };
    let Ok(promise_val) = get_devices.call0(&bt) else {
        return Vec::new();
    };
    let Ok(promise) = promise_val.dyn_into::<Promise>() else {
        return Vec::new();
    };
    let Ok(res) = JsFuture::from(promise).await else {
        return Vec::new();
    };
    let Ok(arr) = res.dyn_into::<Array>() else {
        return Vec::new();
    };
    let mut devices = Vec::with_capacity(arr.length() as usize);
    for i in 0..arr.length() {
        let val = arr.get(i);
        if !val.is_undefined() && !val.is_null() {
            devices.push(val.unchecked_into::<BluetoothDevice>());
        }
    }
    devices
}

fn optional_services() -> Array {
    let arr = Array::new();
    arr.push(&JsValue::from_str(NB_SERVICE));
    arr.push(&JsValue::from_str(NORDIC_SERVICE));
    arr.push(&JsValue::from_str(GENERIC_ACCESS));
    arr
}

fn build_filters(include_mfr: bool) -> Array {
    let filters = Array::new();
    for prefix in NAME_PREFIXES {
        let f = Object::new();
        set_prop(&f, "namePrefix", &JsValue::from_str(prefix));
        filters.push(&f);
    }
    for svc in [NB_SERVICE, NORDIC_SERVICE] {
        let f = Object::new();
        let svcs = Array::new();
        svcs.push(&JsValue::from_str(svc));
        set_prop(&f, "services", &svcs);
        filters.push(&f);
    }
    if include_mfr {
        for cid in NINEBOT_MFR_IDS {
            let f = Object::new();
            let mfr = Object::new();
            set_prop(&mfr, "companyIdentifier", &JsValue::from_f64(cid as f64));
            let mfrs = Array::new();
            mfrs.push(&mfr);
            set_prop(&f, "manufacturerData", &mfrs);
            filters.push(&f);
        }
    }
    filters
}

pub async fn request_scooter(accept_all: bool) -> Result<BluetoothDevice, JsValue> {
    let bt = navigator_bluetooth()
        .ok_or_else(|| JsValue::from_str("Web Bluetooth is not available in this browser."))?;
    let opt_svcs = optional_services();

    let device_val = if accept_all {
        let opts = Object::new();
        set_prop(&opts, "acceptAllDevices", &JsValue::TRUE);
        set_prop(&opts, "optionalServices", &opt_svcs);
        JsFuture::from(bt.request_device(&opts)).await?
    } else {
        let opts = Object::new();
        set_prop(&opts, "filters", &build_filters(true));
        set_prop(&opts, "optionalServices", &opt_svcs);
        match JsFuture::from(bt.request_device(&opts)).await {
            Ok(v) => v,
            Err(e) => {
                // Retry without manufacturerData if the browser rejects that filter type.
                let is_type_err = e
                    .clone()
                    .dyn_into::<js_sys::Error>()
                    .is_ok_and(|err| String::from(err.name()) == "TypeError");
                if is_type_err {
                    let fallback = Object::new();
                    set_prop(&fallback, "filters", &build_filters(false));
                    set_prop(&fallback, "optionalServices", &opt_svcs);
                    JsFuture::from(bt.request_device(&fallback)).await?
                } else {
                    return Err(e);
                }
            }
        }
    };
    Ok(device_val.unchecked_into::<BluetoothDevice>())
}

async fn get_service_chars(
    server: &BluetoothRemoteGattServer,
    svc_uuid: &str,
    write_uuid: &str,
    notify_uuid: &str,
) -> Option<(BluetoothRemoteGattCharacteristic, BluetoothRemoteGattCharacteristic)> {
    let svc: BluetoothRemoteGattService = JsFuture::from(server.get_primary_service(svc_uuid))
        .await
        .ok()?
        .unchecked_into();
    let w: BluetoothRemoteGattCharacteristic = JsFuture::from(svc.get_characteristic(write_uuid))
        .await
        .ok()?
        .unchecked_into();
    let n: BluetoothRemoteGattCharacteristic = JsFuture::from(svc.get_characteristic(notify_uuid))
        .await
        .ok()?
        .unchecked_into();
    Some((w, n))
}

/// Fallback scanner mirroring `segway_ble_client.find_characteristics`: inspect any
/// `6e4000xx` primary service and pick its writable and notifiable characteristics.
async fn find_fallback_uart_chars(
    server: &BluetoothRemoteGattServer,
) -> Option<(
    String,
    String,
    String,
    BluetoothRemoteGattCharacteristic,
    BluetoothRemoteGattCharacteristic,
)> {
    let svcs_val = JsFuture::from(server.get_primary_services()).await.ok()?;
    let svcs: Array = svcs_val.dyn_into().ok()?;
    for i in 0..svcs.length() {
        let svc: BluetoothRemoteGattService = svcs.get(i).unchecked_into();
        let svc_uuid = svc.uuid().to_ascii_lowercase();
        if !svc_uuid.contains("6e4000") {
            continue;
        }
        let Ok(chars_val) = JsFuture::from(svc.get_characteristics()).await else {
            continue;
        };
        let Ok(chars) = chars_val.dyn_into::<Array>() else {
            continue;
        };
        let mut found_w: Option<BluetoothRemoteGattCharacteristic> = None;
        let mut found_n: Option<BluetoothRemoteGattCharacteristic> = None;
        for j in 0..chars.length() {
            let ch: BluetoothRemoteGattCharacteristic = chars.get(j).unchecked_into();
            let props = ch.properties();
            if found_w.is_none() && (props.write() || props.write_without_response()) {
                found_w = Some(ch.clone());
            }
            if found_n.is_none() && props.notify() {
                found_n = Some(ch);
            }
        }
        if let (Some(w), Some(n)) = (found_w, found_n) {
            return Some((svc_uuid, w.uuid(), n.uuid(), w, n));
        }
    }
    None
}

async fn read_gatt_device_name(server: &BluetoothRemoteGattServer) -> Option<String> {
    let svc: BluetoothRemoteGattService = JsFuture::from(server.get_primary_service(GENERIC_ACCESS))
        .await
        .ok()?
        .unchecked_into();
    let ch: BluetoothRemoteGattCharacteristic =
        JsFuture::from(svc.get_characteristic(GATT_DEVICE_NAME))
            .await
            .ok()?
            .unchecked_into();
    let val = JsFuture::from(ch.read_value()).await.ok()?;
    let dv: DataView = val.dyn_into().ok()?;
    let mut bytes = vec![0u8; dv.byte_length()];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = dv.get_uint8(i);
    }
    let name: String = bytes
        .into_iter()
        .filter(|&b| b != 0 && (0x20..=0x7e).contains(&b))
        .map(|b| b as char)
        .collect::<String>()
        .trim()
        .to_string();
    if name.is_empty() { None } else { Some(name) }
}

/// Orders candidate BLE names so the key most likely to be the scooter's serial
/// number is tried first during `PRE_COMM`.
fn order_name_candidates(gatt_name: Option<String>, adv_name: Option<String>) -> Vec<String> {
    let clean = |opt: Option<String>| {
        opt.map(|s| s.replace('\0', "").trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let g = clean(gatt_name);
    let a = clean(adv_name);

    let g_is_sn = g.as_deref().is_some_and(|n| match_model_by_sn(n).is_some());
    let a_is_sn = a.as_deref().is_some_and(|n| match_model_by_sn(n).is_some());

    let mut out = Vec::new();
    let push_unique = |out: &mut Vec<String>, s: Option<String>| {
        if let Some(val) = s {
            if !out.iter().any(|existing| existing == &val) {
                out.push(val);
            }
        }
    };

    if a_is_sn && !g_is_sn {
        push_unique(&mut out, a);
        push_unique(&mut out, g);
    } else {
        push_unique(&mut out, g);
        push_unique(&mut out, a);
    }
    out
}

// ---------------------------------------------------------------------------
// Frame reassembly buffer + WebBleTransport
// ---------------------------------------------------------------------------

struct RxState {
    rx_buf: Vec<u8>,
    queue: VecDeque<Vec<u8>>,
    waiter: Option<oneshot::Sender<Result<Vec<u8>, HandshakeError>>>,
    closed: bool,
    close_reason: Option<String>,
    on_frame: Option<Rc<RefCell<dyn FnMut(HandshakeEvent)>>>,
}

impl RxState {
    fn emit(&self, ev: HandshakeEvent) {
        if let Some(cb) = &self.on_frame {
            if let Ok(mut f) = cb.try_borrow_mut() {
                f(ev);
            }
        }
    }

    fn push_notify(&mut self, data: &[u8]) {
        if self.closed {
            return;
        }
        self.emit(HandshakeEvent::Log {
            level: LogLevel::Info,
            msg: format!("BLE NOTIFY received ({}B)", data.len()),
        });
        self.emit(HandshakeEvent::Frame {
            dir: "NOTIFY",
            label: "RAW",
            len: data.len(),
            rc: None,
            hex: bytes_to_hex_space(data),
        });
        self.rx_buf.extend_from_slice(data);
        self.extract_frames();
    }

    fn extract_frames(&mut self) {
        while self.rx_buf.len() >= 3 {
            let sync_pos = (0..self.rx_buf.len() - 1).find(|&i| {
                self.rx_buf[i] == SYNC1
                    && (self.rx_buf[i + 1] == SYNC2_GEN2 || self.rx_buf[i + 1] == SYNC2_GEN3)
            });
            let Some(idx) = sync_pos else {
                let keep_last = self.rx_buf.last() == Some(&SYNC1);
                self.rx_buf.clear();
                if keep_last {
                    self.rx_buf.push(SYNC1);
                }
                return;
            };
            if idx > 0 {
                self.rx_buf.drain(..idx);
            }
            if self.rx_buf.len() < 3 {
                return;
            }
            let total = self.rx_buf[2] as usize + 13;
            if self.rx_buf.len() < total {
                return;
            }
            let frame: Vec<u8> = self.rx_buf.drain(..total).collect();
            if let Some(tx) = self.waiter.take() {
                let _ = tx.send(Ok(frame));
            } else {
                self.queue.push_back(frame);
            }
        }
    }

    fn drain(&mut self) {
        self.rx_buf.clear();
        self.queue.clear();
    }

    fn close(&mut self, reason: String) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.close_reason = Some(reason.clone());
        if let Some(tx) = self.waiter.take() {
            let _ = tx.send(Err(HandshakeError::Disconnected(reason)));
        }
    }
}

pub struct WebBleTransport {
    pub device: BluetoothDevice,
    pub server: BluetoothRemoteGattServer,
    pub bt_name: String,
    pub name_candidates: Vec<String>,
    pub service_label: String,
    pub write_mode_label: &'static str,
    write_char: BluetoothRemoteGattCharacteristic,
    notify_char: BluetoothRemoteGattCharacteristic,
    use_write_no_response: bool,
    fragment_size: usize,
    // Keep extra CCCD subscriptions (e.g. 6e400004 / 6e400006 on Max G3) alive for
    // the full session so GATT state matches g3-connect.
    extra_notify_chars: Vec<BluetoothRemoteGattCharacteristic>,
    rx: Rc<RefCell<RxState>>,
    notify_cb: Closure<dyn FnMut(Event)>,
    disconnect_cb: Closure<dyn FnMut(Event)>,
    disconnected_flag: Rc<Cell<bool>>,
}

impl WebBleTransport {
    pub async fn connect(
        device: BluetoothDevice,
        fragment_size: usize,
        write_mode: WriteMode,
        on_event: Rc<RefCell<dyn FnMut(HandshakeEvent)>>,
        on_disconnect: Rc<dyn Fn()>,
    ) -> Result<Self, String> {
        let gatt = device
            .gatt()
            .ok_or_else(|| "Selected device does not expose GATT.".to_string())?;
        let server: BluetoothRemoteGattServer = JsFuture::from(gatt.connect())
            .await
            .map_err(|e| format!("GATT connect failed: {}", js_err_string(&e)))?
            .unchecked_into();

        // Prefer Nordic UART first (verified on Max G3 1CGBF2620C0838), then Ninebot Custom,
        // then any exposed 6e4000xx UART-like service.
        let (service_label, svc_uuid, write_uuid, notify_uuid, write_char, notify_char) =
            if let Some((w, n)) =
                get_service_chars(&server, NORDIC_SERVICE, NORDIC_WRITE, NORDIC_NOTIFY).await
            {
                (
                    "Nordic UART".to_string(),
                    NORDIC_SERVICE.to_string(),
                    NORDIC_WRITE.to_string(),
                    NORDIC_NOTIFY.to_string(),
                    w,
                    n,
                )
            } else if let Some((w, n)) =
                get_service_chars(&server, NB_SERVICE, NB_WRITE, NB_NOTIFY).await
            {
                (
                    "Ninebot Custom".to_string(),
                    NB_SERVICE.to_string(),
                    NB_WRITE.to_string(),
                    NB_NOTIFY.to_string(),
                    w,
                    n,
                )
            } else if let Some((svc_u, w_u, n_u, w, n)) = find_fallback_uart_chars(&server).await {
                ("UART Fallback".to_string(), svc_u, w_u, n_u, w, n)
            } else {
                server.disconnect();
                return Err("No compatible Ninebot BLE service found on this device.".into());
            };

        let props = write_char.properties();
        let can_write = props.write();
        let can_write_nr = props.write_without_response();
        let use_write_no_response = match write_mode {
            WriteMode::WithResponse => !can_write && can_write_nr,
            WriteMode::WithoutResponse => can_write_nr || !can_write,
            WriteMode::Auto => can_write_nr || !can_write,
        };
        let write_mode_label = if use_write_no_response {
            "writeWithoutResponse"
        } else {
            "writeWithResponse"
        };

        on_event.borrow_mut()(HandshakeEvent::Log {
            level: LogLevel::Info,
            msg: format!(
                "GATT {service_label}: svc={svc_uuid} write={write_uuid} [w={can_write},wnr={can_write_nr}] notify={notify_uuid} mode={write_mode_label} frag={fragment_size}B"
            ),
        });

        let rx = Rc::new(RefCell::new(RxState {
            rx_buf: Vec::new(),
            queue: VecDeque::new(),
            waiter: None,
            closed: false,
            close_reason: None,
            on_frame: Some(Rc::clone(&on_event)),
        }));
        let disconnected_flag = Rc::new(Cell::new(false));

        let rx_for_notify = Rc::clone(&rx);
        let notify_cb = Closure::<dyn FnMut(Event)>::new(move |ev: Event| {
            let Some(target) = ev.target() else { return };
            let ch: BluetoothRemoteGattCharacteristic = target.unchecked_into();
            let Some(dv) = ch.value() else { return };
            let mut buf = vec![0u8; dv.byte_length()];
            for (i, b) in buf.iter_mut().enumerate() {
                *b = dv.get_uint8(i);
            }
            if let Ok(mut st) = rx_for_notify.try_borrow_mut() {
                st.push_notify(&buf);
            }
        });

        let rx_for_disc = Rc::clone(&rx);
        let flag_for_disc = Rc::clone(&disconnected_flag);
        let disconnect_cb = Closure::<dyn FnMut(Event)>::new(move |_ev: Event| {
            flag_for_disc.set(true);
            if let Ok(mut st) = rx_for_disc.try_borrow_mut() {
                st.close("Scooter disconnected".into());
            }
            on_disconnect();
        });

        // Attach listeners BEFORE enabling notifications so no immediate packet is dropped.
        let _ = device.add_event_listener_with_callback(
            "gattserverdisconnected",
            disconnect_cb.as_ref().unchecked_ref(),
        );
        let _ = notify_char.add_event_listener_with_callback(
            "characteristicvaluechanged",
            notify_cb.as_ref().unchecked_ref(),
        );
        if let Err(e) = JsFuture::from(notify_char.start_notifications()).await {
            let _ = notify_char.remove_event_listener_with_callback(
                "characteristicvaluechanged",
                notify_cb.as_ref().unchecked_ref(),
            );
            let _ = device.remove_event_listener_with_callback(
                "gattserverdisconnected",
                disconnect_cb.as_ref().unchecked_ref(),
            );
            server.disconnect();
            return Err(format!("Could not enable notifications: {}", js_err_string(&e)));
        }
        on_event.borrow_mut()(HandshakeEvent::Log {
            level: LogLevel::Info,
            msg: format!("Notifications enabled on {notify_uuid}"),
        });

        // Match g3-connect: also enable notifications on sibling notify/indicate
        // characteristics exposed by Nordic UART and Ninebot Custom services.
        let mut extra_notify_chars: Vec<BluetoothRemoteGattCharacteristic> = Vec::new();
        if let Ok(svcs_val) = JsFuture::from(server.get_primary_services()).await {
            if let Ok(svcs) = svcs_val.dyn_into::<Array>() {
                for i in 0..svcs.length() {
                    let svc: BluetoothRemoteGattService = svcs.get(i).unchecked_into();
                    let su = svc.uuid().to_ascii_lowercase();
                    if su != NORDIC_SERVICE && su != NB_SERVICE {
                        continue;
                    }
                    let Ok(chars_val) = JsFuture::from(svc.get_characteristics()).await else {
                        continue;
                    };
                    let Ok(chars) = chars_val.dyn_into::<Array>() else {
                        continue;
                    };
                    for j in 0..chars.length() {
                        let ch: BluetoothRemoteGattCharacteristic = chars.get(j).unchecked_into();
                        let cu = ch.uuid().to_ascii_lowercase();
                        if cu == notify_uuid.to_ascii_lowercase() {
                            continue;
                        }
                        let p = ch.properties();
                        if p.notify() || p.indicate() {
                            if JsFuture::from(ch.start_notifications()).await.is_ok() {
                                on_event.borrow_mut()(HandshakeEvent::Log {
                                    level: LogLevel::Info,
                                    msg: format!("Sibling notifications enabled on {cu}"),
                                });
                                extra_notify_chars.push(ch);
                            }
                        }
                    }
                }
            }
        }

        let adv_name = device.name();
        let gatt_name = read_gatt_device_name(&server).await;
        let name_candidates = order_name_candidates(gatt_name.clone(), adv_name.clone());

        on_event.borrow_mut()(HandshakeEvent::Log {
            level: LogLevel::Info,
            msg: format!(
                "BLE names: gatt={gatt_name:?}, adv={adv_name:?}, order={name_candidates:?}"
            ),
        });

        // Clear any immediate queued bytes before starting PRE_COMM (no artificial sleep,
        // matching g3-connect).
        rx.borrow_mut().drain();

        let bt_name = name_candidates
            .first()
            .cloned()
            .ok_or_else(|| "Could not read device serial name from scooter.".to_string())?;

        Ok(Self {
            device,
            server,
            bt_name,
            name_candidates,
            service_label,
            write_mode_label,
            write_char,
            notify_char,
            use_write_no_response,
            fragment_size: fragment_size.clamp(20, 512),
            extra_notify_chars,
            rx,
            notify_cb,
            disconnect_cb,
            disconnected_flag,
        })
    }

    pub fn disconnect(&mut self) {
        self.disconnected_flag.set(true);
        if let Ok(mut st) = self.rx.try_borrow_mut() {
            st.close("Disconnected by user".into());
        }
        let _ = self.notify_char.remove_event_listener_with_callback(
            "characteristicvaluechanged",
            self.notify_cb.as_ref().unchecked_ref(),
        );
        let _ = self.device.remove_event_listener_with_callback(
            "gattserverdisconnected",
            self.disconnect_cb.as_ref().unchecked_ref(),
        );
        self.extra_notify_chars.clear();
        if self.server.connected() {
            self.server.disconnect();
        }
    }
}

impl Drop for WebBleTransport {
    fn drop(&mut self) {
        self.disconnect();
    }
}

impl Transport for WebBleTransport {
    async fn send(&mut self, data: &[u8]) -> Result<(), HandshakeError> {
        if self.is_closed() {
            return Err(HandshakeError::Disconnected("transport closed".into()));
        }
        let fs = self.fragment_size.max(20);
        let chunks: Vec<&[u8]> = data.chunks(fs).collect();
        let total = chunks.len();
        for (idx, chunk) in chunks.iter().enumerate() {
            if self.is_closed() {
                return Err(HandshakeError::Disconnected("transport closed".into()));
            }
            let arr = Uint8Array::from(*chunk);
            let p = if self.use_write_no_response {
                self.write_char.write_value_without_response(&arr)
            } else {
                self.write_char.write_value_with_response(&arr)
            }
            .map_err(|e| {
                let msg = js_err_string(&e);
                if let Ok(st) = self.rx.try_borrow() {
                    st.emit(HandshakeEvent::Log {
                        level: LogLevel::Error,
                        msg: format!(
                            "GATT write init failed chunk {}/{total} ({}B): {msg}",
                            idx + 1,
                            chunk.len()
                        ),
                    });
                }
                HandshakeError::Transport(msg)
            })?;
            JsFuture::from(p).await.map_err(|e| {
                let msg = js_err_string(&e);
                if let Ok(st) = self.rx.try_borrow() {
                    st.emit(HandshakeEvent::Log {
                        level: LogLevel::Error,
                        msg: format!(
                            "GATT write failed chunk {}/{total} ({}B): {msg}",
                            idx + 1,
                            chunk.len()
                        ),
                    });
                }
                HandshakeError::Transport(msg)
            })?;
            if idx + 1 < total {
                sleep_ms(15).await;
            }
        }
        if let Ok(st) = self.rx.try_borrow() {
            st.emit(HandshakeEvent::Log {
                level: LogLevel::Info,
                msg: format!(
                    "GATT write ok ({}B in {total} chunk(s), {})",
                    data.len(),
                    self.write_mode_label
                ),
            });
        }
        Ok(())
    }

    async fn recv(&mut self, timeout_ms: u32) -> Result<Vec<u8>, HandshakeError> {
        let rx_wait = {
            let mut st = self.rx.borrow_mut();
            if let Some(frame) = st.queue.pop_front() {
                return Ok(frame);
            }
            if st.closed {
                return Err(HandshakeError::Disconnected(
                    st.close_reason.clone().unwrap_or_else(|| "disconnected".into()),
                ));
            }
            let (tx, rx) = oneshot::channel();
            st.waiter = Some(tx);
            rx
        };

        let rx_for_timer = Rc::clone(&self.rx);
        let timer_cb = Closure::once(move || {
            if let Ok(mut st) = rx_for_timer.try_borrow_mut() {
                if let Some(tx) = st.waiter.take() {
                    let _ = tx.send(Err(HandshakeError::Timeout(format!(
                        "No response within {timeout_ms}ms"
                    ))));
                }
            }
        });
        let timer_id = web_sys::window().and_then(|win| {
            win.set_timeout_with_callback_and_timeout_and_arguments_0(
                timer_cb.as_ref().unchecked_ref(),
                timeout_ms as i32,
            )
            .ok()
        });

        let res = match rx_wait.await {
            Ok(inner) => inner,
            Err(_) => Err(HandshakeError::Disconnected("receive channel dropped".into())),
        };

        if let (Some(win), Some(id)) = (web_sys::window(), timer_id) {
            win.clear_timeout_with_handle(id);
        }
        drop(timer_cb);
        res
    }

    fn drain_rx(&mut self) {
        if let Ok(mut st) = self.rx.try_borrow_mut() {
            st.drain();
        }
    }

    fn random_password(&self, auth: &[u8; 16]) -> [u8; 16] {
        // Match g3-connect: use browser WebCrypto CSPRNG (`crypto.getRandomValues`).
        if let Some(win) = web_sys::window() {
            if let Ok(crypto_obj) = Reflect::get(&win, &JsValue::from_str("crypto")) {
                if let Ok(fn_val) = Reflect::get(&crypto_obj, &JsValue::from_str("getRandomValues"))
                {
                    if let Ok(get_random) = fn_val.dyn_into::<Function>() {
                        let arr = Uint8Array::new_with_length(16);
                        if get_random.call1(&crypto_obj, &arr).is_ok() {
                            let mut out = [0u8; 16];
                            arr.copy_to(&mut out);
                            return out;
                        }
                    }
                }
            }
        }
        crate::crypto::generate_password(auth, self.now_ms())
    }

    fn is_closed(&self) -> bool {
        self.disconnected_flag.get() || self.rx.borrow().closed
    }

    fn now_ms(&self) -> i64 {
        js_sys::Date::now() as i64
    }

    async fn sleep_ms(&mut self, ms: u32) {
        sleep_ms(ms).await;
    }
}
