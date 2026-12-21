//! Tests for X3 board detection, protocol builders/parsers, frame classification,
//! and full async Encryption2 handshake + dashboard reads.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use nbdt::boards::{match_model_by_sn, BoardRoles, SN_PREFIXES, SUPPORTED_HW_IDS};
use nbdt::crypto::{hex_to_bytes, NbCrypto, FW_DATA};
use nbdt::handshake::{
    classify_rx_frame, handshake, read_dashboard, read_wire_counter, HandshakeConfig,
    HandshakeError, RxKind, Transport,
};
use nbdt::protocol::{
    self, fmt_version, parse_frame, ProtocolGen, CMD_AUTH, CMD_PRE_COMM, CMD_READ_RESP, CMD_SET_PWD,
    REG_BATTERY, REG_BATTERY_SN, REG_BLE_VERSION, REG_BMS1_VERSION, REG_BMS2_VERSION,
    REG_BMS_CYCLE_COUNT, REG_BMS_SOC, REG_BODY_TEMP, REG_CURRENT, REG_DIS_VERSION, REG_ECU_PN,
    REG_ECU_VERSION, REG_ERROR_CODE, REG_GEAR_MODE, REG_LEFT_MILEAGE, REG_LIMIT_SPEED,
    REG_MCU_PN, REG_MCU_VERSION, REG_MILEAGE, REG_RATED_SPEED, REG_RUNNING_TIME,
    REG_SINGLE_MILEAGE, REG_SN, REG_SPEED, REG_TIME_FULL, REG_VOLTAGE, REG_WARN_CODE,
};

fn block_on<F: Future>(mut fut: F) -> F::Output {
    fn noop(_: *const ()) {}
    fn clone(p: *const ()) -> RawWaker {
        RawWaker::new(p, &VTABLE)
    }
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut pinned = unsafe { Pin::new_unchecked(&mut fut) };
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => panic!("Mock transport future should resolve synchronously"),
        }
    }
}

fn device_frame(src: u8, cmd: u8, index: u8, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + data.len());
    out.push(0x5a);
    out.push(0xa5);
    out.push(data.len() as u8);
    out.push(src);
    out.push(0x3e);
    out.push(cmd);
    out.push(index);
    out.extend_from_slice(data);
    out
}

#[derive(PartialEq, Eq)]
enum PeerPhase {
    PreComm,
    SetPwd,
    Auth,
    Ready,
}

struct MockScooter {
    crypto: NbCrypto,
    bt_name: Vec<u8>,
    auth: [u8; 16],
    sn: [u8; 14],
    password: [u8; 16],
    stored_password: Option<[u8; 16]>,
    phase: PeerPhase,
    emit_bogus_rc1: bool,
    emit_waiting_idx0: bool,
    drop_first_set_pwd: bool,
    rx_queue: VecDeque<Vec<u8>>,
    seen_counters: Vec<(&'static str, u16)>,
    time_ms: i64,
}

impl MockScooter {
    fn new(bt_name: &str, stored_password: Option<[u8; 16]>) -> Self {
        let mut sn = [0u8; 14];
        sn.copy_from_slice(bt_name.as_bytes());
        Self {
            crypto: NbCrypto::new(FW_DATA),
            bt_name: bt_name.as_bytes().to_vec(),
            auth: [0x09, 0x4c, 0xed, 0x03, 0x84, 0xb7, 0x78, 0x9c, 0x01, 0x36, 0x23, 0x71, 0x4d, 0x79, 0x03, 0x8d],
            sn,
            password: [0u8; 16],
            stored_password,
            phase: PeerPhase::PreComm,
            emit_bogus_rc1: false,
            emit_waiting_idx0: false,
            drop_first_set_pwd: false,
            rx_queue: VecDeque::new(),
            seen_counters: Vec::new(),
            time_ms: 1_700_000_000_000,
        }
    }

    fn handle_tx(&mut self, data: &[u8]) {
        let ctr = read_wire_counter(data).unwrap_or(0);
        match self.phase {
            PeerPhase::PreComm => {
                self.seen_counters.push(("pre_comm", ctr));
                self.crypto.reset_sn();
                self.crypto.set_key(Some(&self.bt_name), Some(&FW_DATA));
                let (_pt, rc) = self.crypto.decrypt(data);
                assert_eq!(rc, 0);
                let mut payload = Vec::with_capacity(30);
                payload.extend_from_slice(&self.auth);
                payload.extend_from_slice(&self.sn);
                let resp = device_frame(0x04, CMD_PRE_COMM, 0x01, &payload);
                self.rx_queue.push_back(self.crypto.encrypt(&resp));
                self.crypto.set_auth_param(&self.auth);
                self.crypto.start_sn();
                self.phase = if self.stored_password.is_some() {
                    PeerPhase::Auth
                } else {
                    PeerPhase::SetPwd
                };
            }
            PeerPhase::SetPwd => {
                self.seen_counters.push(("set_pwd", ctr));
                self.crypto.set_key(Some(&self.bt_name), Some(&self.auth));
                let (pt, rc) = self.crypto.decrypt(data);
                assert_eq!(rc, 0);
                assert_eq!(pt[5], CMD_SET_PWD);
                if self.drop_first_set_pwd {
                    self.drop_first_set_pwd = false;
                    return;
                }
                self.password.copy_from_slice(&pt[7..23]);
                if self.emit_bogus_rc1 {
                    // Exact rc=1 packet captured on Max G3 1CGBF2620C0838
                    self.rx_queue.push_back(hex_to_bytes("5AA500B48A5B1FD65B77770002").unwrap());
                }
                if self.emit_waiting_idx0 {
                    let wait = device_frame(0x04, CMD_SET_PWD, 0x00, &[]);
                    self.rx_queue.push_back(self.crypto.encrypt(&wait));
                }
                let ok = device_frame(0x04, CMD_SET_PWD, 0x01, &[]);
                self.rx_queue.push_back(self.crypto.encrypt(&ok));
                self.phase = PeerPhase::Auth;
            }
            PeerPhase::Auth => {
                self.seen_counters.push(("auth", ctr));
                let expected_pwd = self.stored_password.unwrap_or(self.password);
                self.crypto.set_key(Some(&expected_pwd), Some(&self.auth));
                let (pt, rc) = self.crypto.decrypt(data);
                assert_eq!(rc, 0);
                assert_eq!(pt[5], CMD_AUTH);
                let ok = device_frame(0x04, CMD_AUTH, 0x01, &[]);
                self.rx_queue.push_back(self.crypto.encrypt(&ok));
                self.phase = PeerPhase::Ready;
            }
            PeerPhase::Ready => {
                let pwd = self.stored_password.unwrap_or(self.password);
                self.crypto.set_key(Some(&pwd), Some(&self.auth));
                let (pt, rc) = self.crypto.decrypt(data);
                assert_eq!(rc, 0);
                let board = pt[4];
                let reg = pt[6];
                let reply_data: Vec<u8> = match (board, reg) {
                    (0x16, REG_SN) => b"1CGBF2620C0838".to_vec(),
                    (0x16, REG_ECU_PN) => b"VCU-PN-MAXG3-DE!".to_vec(),
                    (0x02, REG_MCU_PN) => b"MCU-PN-MAXG3-DE!".to_vec(),
                    (0x07, REG_BATTERY_SN) => b"BAT1SN12345678".to_vec(),
                    (0x23, REG_DIS_VERSION) => 0x0152u16.to_le_bytes().to_vec(), // 1.5.2
                    (0x04, REG_BLE_VERSION) => 0x0118u16.to_le_bytes().to_vec(), // 1.1.8
                    (0x16, REG_ECU_VERSION) => 0x0143u16.to_le_bytes().to_vec(), // 1.4.3
                    (0x16, REG_MCU_VERSION) => 0x0179u16.to_le_bytes().to_vec(), // 1.7.9
                    (0x16, REG_BMS1_VERSION) => 0x0134u16.to_le_bytes().to_vec(), // 1.3.4
                    (0x16, REG_BMS2_VERSION) => 0x0000u16.to_le_bytes().to_vec(), // 0.0.0
                    (0x16, REG_BATTERY) => 87u16.to_le_bytes().to_vec(),
                    (0x07, REG_BMS_SOC) => 86u16.to_le_bytes().to_vec(),
                    (0x07, REG_VOLTAGE) => 5120u16.to_le_bytes().to_vec(), // 51.20 V
                    (0x07, REG_CURRENT) => (-150i16).to_le_bytes().to_vec(), // -1.50 A
                    (0x07, REG_BMS_CYCLE_COUNT) => 12u16.to_le_bytes().to_vec(),
                    (0x07, REG_TIME_FULL) => 95u16.to_le_bytes().to_vec(),
                    (0x16, REG_SPEED) => 0u16.to_le_bytes().to_vec(),
                    (0x16, REG_LIMIT_SPEED) => 20u16.to_le_bytes().to_vec(),
                    (0x16, REG_RATED_SPEED) => 20u16.to_le_bytes().to_vec(),
                    (0x16, REG_LEFT_MILEAGE) => 425u16.to_le_bytes().to_vec(), // 42.5 km
                    (0x16, REG_MILEAGE) => 123_450u32.to_le_bytes().to_vec(), // 123.45 km
                    (0x16, REG_SINGLE_MILEAGE) => 845u16.to_le_bytes().to_vec(), // 8.45 km
                    (0x16, REG_RUNNING_TIME) => 1520u16.to_le_bytes().to_vec(),
                    (0x16, REG_BODY_TEMP) => 285i16.to_le_bytes().to_vec(), // 28.5 C
                    (0x16, REG_GEAR_MODE) => 3u16.to_le_bytes().to_vec(),
                    (0x16, REG_ERROR_CODE) => 0u16.to_le_bytes().to_vec(),
                    (0x16, REG_WARN_CODE) => 0u16.to_le_bytes().to_vec(),
                    _ => vec![0, 0],
                };
                let resp = device_frame(board, CMD_READ_RESP, reg, &reply_data);
                self.rx_queue.push_back(self.crypto.encrypt(&resp));
            }
        }
    }
}

impl Transport for MockScooter {
    async fn send(&mut self, data: &[u8]) -> Result<(), HandshakeError> {
        self.handle_tx(data);
        Ok(())
    }

    async fn recv(&mut self, timeout_ms: u32) -> Result<Vec<u8>, HandshakeError> {
        if let Some(pkt) = self.rx_queue.pop_front() {
            Ok(pkt)
        } else {
            self.time_ms += timeout_ms as i64;
            Err(HandshakeError::Timeout("no reply".into()))
        }
    }

    fn is_closed(&self) -> bool {
        false
    }

    fn now_ms(&self) -> i64 {
        self.time_ms
    }

    async fn sleep_ms(&mut self, ms: u32) {
        self.time_ms += ms as i64;
    }
}

#[test]
fn x3_models_and_all_16_sn_prefixes_match_and_e3_excluded() {
    assert_eq!(SUPPORTED_HW_IDS, [256, 258, 259]);
    assert_eq!(SN_PREFIXES.len(), 16);

    for spec in SN_PREFIXES {
        let m = match_model_by_sn(&format!("{}1234567890", spec.prefix))
            .unwrap_or_else(|| panic!("missing match for {}", spec.prefix));
        assert_eq!(m.prefix, spec.prefix);
        assert_eq!(m.hw_id, spec.hw_id);
        assert_eq!(m.model, spec.model);
        assert_eq!(m.region, spec.region);
    }

    let real = match_model_by_sn("1CGBF2620C0838").unwrap();
    assert_eq!(real.model, "Max G3");
    assert_eq!(real.region, "DE");
    assert_eq!(real.stock_speed, "20 km/h");
    assert_eq!(real.hw_id, 258);

    // Lowercase & delimiter-wrapped
    assert_eq!(match_model_by_sn("nb-1k1e00001234").unwrap().model, "ZT3 Pro");
    // E3 / unsupported excluded
    assert!(match_model_by_sn("S1DE300000001").is_none());
    assert!(match_model_by_sn("XXXX1234567890").is_none());
}

#[test]
fn frame_parse_and_classify_strict_mac() {
    let roles = BoardRoles::default();
    let pre = protocol::build_pre_comm(roles.ble, ProtocolGen::Gen2);
    assert_eq!(pre, [0x5a, 0xa5, 0x00, 0x3e, 0x04, 0x5b, 0x00]);
    assert!(parse_frame(&pre).is_none()); // app->device has dst=0x04, not 0x3e

    let tx_wire = hex_to_bytes("5AA5009345AB7D000062FF0000").unwrap();
    assert_eq!(read_wire_counter(&tx_wire), Some(0));
    assert_eq!(
        classify_rx_frame(&tx_wire, &pre, 1, Some(&tx_wire), Some(&pre), Some(CMD_PRE_COMM), Some(0x04), false).kind,
        RxKind::EchoedWire
    );

    let bogus_wire = hex_to_bytes("5AA500B48A5B1FD65B77770002").unwrap();
    let bogus_plain = hex_to_bytes("5AA500BA3E43C4").unwrap();
    let cls = classify_rx_frame(&bogus_wire, &bogus_plain, 1, None, None, Some(CMD_SET_PWD), Some(0x04), true);
    assert_eq!(cls.kind, RxKind::MacMismatchSn);
    assert_eq!(cls.rx_ctr, Some(2));
    assert!(cls.note.contains("paired password"));

    let stale = device_frame(0x04, CMD_PRE_COMM, 0x01, &[]);
    assert_eq!(
        classify_rx_frame(&bogus_wire, &stale, 0, None, None, Some(CMD_SET_PWD), Some(0x04), false).kind,
        RxKind::UnexpectedCmd
    );
}

#[test]
fn full_handshake_ignores_rc1_and_reads_complete_dashboard() {
    let mut scooter = MockScooter::new("1CGBF2620C0838", None);
    scooter.emit_bogus_rc1 = true;
    scooter.emit_waiting_idx0 = true;

    let mut crypto = NbCrypto::new(FW_DATA);
    let cfg = HandshakeConfig::default();
    let mut events = Vec::new();
    let hs = block_on(handshake(&mut scooter, &mut crypto, "1CGBF2620C0838", None, &cfg, &mut |ev| {
        events.push(ev);
    }))
    .expect("handshake succeeds");

    assert!(hs.has_stored_pwd);
    assert!(!hs.used_stored_password);
    assert_eq!(hs.sn_str, "1CGBF2620C0838");
    // Exact counter invariant: PRE_COMM=0, SET_PWD=2, AUTH=3
    assert_eq!(scooter.seen_counters, vec![("pre_comm", 0), ("set_pwd", 2), ("auth", 3)]);

    let dash = block_on(read_dashboard(
        &mut scooter,
        &mut crypto,
        "1CGBF2620C0838",
        &hs.sn_str,
        &BoardRoles::default(),
        ProtocolGen::Gen2,
        &mut |_| {},
    ))
    .expect("dashboard read succeeds");

    let m = dash.ident.model.unwrap();
    assert_eq!(m.model, "Max G3");
    assert_eq!(m.region, "DE");
    assert_eq!(fmt_version(dash.ident.versions.vcu), "1.4.3");
    assert_eq!(fmt_version(dash.ident.versions.mcu), "1.7.9");
    assert_eq!(fmt_version(dash.ident.versions.display), "1.5.2");
    assert_eq!(fmt_version(dash.ident.versions.ble), "1.1.8");
    assert_eq!(fmt_version(dash.ident.versions.bms1), "1.3.4");
    assert_eq!(fmt_version(dash.ident.versions.bms2), "0.0.0");
    assert_eq!(dash.telemetry.battery_pct, Some(87));
    assert_eq!(dash.telemetry.voltage_v, Some(51.2));
    assert_eq!(dash.telemetry.current_a, Some(-1.5));
    assert_eq!(dash.telemetry.power_w, Some(-77));
    assert_eq!(dash.telemetry.odometer_km, Some(123.45));
    assert_eq!(dash.telemetry.error_code, Some(0));

    // Reconnect with saved password skips SET_PWD and sends AUTH at counter=2
    let mut scooter2 = MockScooter::new("1CGBF2620C0838", Some(hs.password));
    let mut crypto2 = NbCrypto::new(FW_DATA);
    let hs2 = block_on(handshake(
        &mut scooter2,
        &mut crypto2,
        "1CGBF2620C0838",
        Some(hs.password),
        &cfg,
        &mut |_| {},
    ))
    .expect("stored-password handshake succeeds");
    assert!(hs2.used_stored_password);
    assert_eq!(scooter2.seen_counters, vec![("pre_comm", 0), ("auth", 2)]);
}

#[test]
fn set_pwd_retry_strictly_increments_counter() {
    let mut scooter = MockScooter::new("1CGBF2620C0838", None);
    scooter.drop_first_set_pwd = true;
    let mut crypto = NbCrypto::new(FW_DATA);
    let cfg = HandshakeConfig::default();

    let hs = block_on(handshake(&mut scooter, &mut crypto, "1CGBF2620C0838", None, &cfg, &mut |_| {}))
        .expect("handshake succeeds after retry");
    assert_eq!(hs.sn_str, "1CGBF2620C0838");
    // Counter must strictly increase on SET_PWD retry (2 -> 3) to satisfy replay protection.
    assert_eq!(
        scooter.seen_counters,
        vec![("pre_comm", 0), ("set_pwd", 2), ("set_pwd", 3), ("auth", 4)]
    );
}
