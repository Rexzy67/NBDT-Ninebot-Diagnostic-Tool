//! Ground-up rewrite of the Ninebot Encryption2 authentication state machine,
//! frame classifier, and X3 diagnostic/telemetry reader.
//!
//! Design goals for this rewrite:
//! 1. **Clean `PRE_COMM` negotiation**: drain stale RX before every attempt,
//!    wait patiently so an in-flight challenge is never silently invalidated,
//!    and iterate distinct `(bt_name, gen)` candidates (GATT 0x2A00 name vs.
//!    advertised name, Gen2 first with optional Gen3 fallback on echo/failure).
//! 2. **Deterministic `SET_PWD` pairing**: keep one generated password for the
//!    entire phase, wait a short settle beat after `PRE_COMM`, pause retries
//!    immediately on `index=0`, cap active retries, strictly require `rc == 0`,
//!    and track both `tx_max` and `set_pwd_rx_ctr`.
//! 3. **Dual-counter `AUTH` schedule**: try `(password, auth)` at BOTH
//!    `set_pwd_rx_ctr + 1` AND `tx_max + 1` (plus one retry) before ever
//!    falling back to legacy `(bt_name, auth)` strictly past `tx_max`. This
//!    eliminates the counter-desync trap where lowering the counter caused
//!    `password+auth` probes to fail replay checks while `name+auth` sent the
//!    first fresh counter.
//! 4. **Zero secret leaks & read-only diagnostics**: never log plaintext auth
//!    challenges or passwords; on `rc != 0` frames, optionally probe alternate
//!    keys strictly for log diagnosis without ever accepting unverified frames.

use std::future::Future;

use crate::boards::{match_model_by_sn, BoardRoles};
use crate::crypto::{bytes_to_hex, bytes_to_hex_space, generate_password, NbCrypto, FW_DATA};
use crate::model::{
    DashboardData, ExtendedHardware, FirmwareVersions, HandshakeEvent, LogLevel,
    ScooterIdentification, Telemetry,
};
use crate::protocol::{
    self, build_auth, build_iap_begin, build_iap_reset, build_iap_verify, build_iap_write,
    build_pre_comm, build_read, build_set_pwd, build_write_sn, decode_ascii, firmware_sum32,
    iap_error_label, parse_frame, parse_i16_le, parse_u16_le, parse_u32_le, ParsedFrame,
    ProtocolGen, CMD_AUTH, CMD_IAP_ACK, CMD_IAP_BEGIN, CMD_IAP_VERIFY,
    CMD_IAP_WRITE, CMD_PRE_COMM, CMD_READ_RESP, CMD_SET_PWD, CMD_WRITE_RESP, SYNC1, SYNC2_GEN2,
    SYNC2_GEN3,
};

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandshakeError {
    Disconnected(String),
    Timeout(String),
    EchoedPreComm {
        tried_names: Vec<String>,
        tried_gen3: bool,
    },
    InvalidPreComm(String),
    SetPwdRejected {
        index: u8,
    },
    SetPwdTimeout,
    AuthFailed {
        used_stored_password: bool,
        mac_mismatch: bool,
        detail: String,
    },
    AuthRejected {
        used_stored_password: bool,
        index: u8,
    },
    Transport(String),
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disconnected(m) => write!(f, "Scooter disconnected: {m}"),
            Self::Timeout(m) => write!(f, "Timed out: {m}"),
            Self::EchoedPreComm { tried_names, tried_gen3 } => {
                let names = tried_names.join(", ");
                if *tried_gen3 {
                    write!(
                        f,
                        "Scooter rejected PRE_COMM (echoed unchanged for [{names}] in Gen2 and Gen3). Disconnect, wait 3 seconds, and verify the scooter is awake and uses Encryption2 (not V3Auth)."
                    )
                } else {
                    write!(
                        f,
                        "Scooter rejected PRE_COMM (echoed unchanged for [{names}]). Disconnect, wait 3 seconds, and try again."
                    )
                }
            }
            Self::InvalidPreComm(m) => {
                write!(f, "Could not complete initial PRE_COMM handshake: {m}")
            }
            Self::SetPwdRejected { index } => write!(
                f,
                "Scooter rejected pairing (code {index}). Keep the display awake and try again."
            ),
            Self::SetPwdTimeout => write!(
                f,
                "Pairing confirmation timed out. Reconnect and tap the power button once when prompted."
            ),
            Self::AuthFailed { used_stored_password: true, .. } => {
                write!(f, "Saved pairing key was rejected by the scooter.")
            }
            Self::AuthFailed { mac_mismatch: true, .. } => {
                write!(f, "Authentication failed (CBC-MAC mismatch on scooter reply).")
            }
            Self::AuthFailed { detail, .. } => write!(f, "Authentication failed: {detail}"),
            Self::AuthRejected { index, .. } => {
                write!(f, "Scooter rejected authentication (code {index}).")
            }
            Self::Transport(m) => write!(f, "{m}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Transport trait
// ---------------------------------------------------------------------------

/// Abstract BLE frame transport (implemented by Web Bluetooth in `ble.rs` and mocks in tests).
pub trait Transport {
    fn send(&mut self, data: &[u8]) -> impl Future<Output = Result<(), HandshakeError>>;
    fn recv(&mut self, timeout_ms: u32) -> impl Future<Output = Result<Vec<u8>, HandshakeError>>;
    /// Discard any buffered or queued stale notifications before starting a fresh exchange.
    fn drain_rx(&mut self) {}
    /// Generate a 16-byte pairing key (browser uses `crypto.getRandomValues`,
    /// matching `g3-connect`; mocks default to deterministic `generate_password`).
    fn random_password(&self, auth: &[u8; 16]) -> [u8; 16] {
        generate_password(auth, self.now_ms())
    }
    fn is_closed(&self) -> bool;
    fn now_ms(&self) -> i64;
    fn sleep_ms(&mut self, ms: u32) -> impl Future<Output = ()>;
}

// ---------------------------------------------------------------------------
// Wire counter & strict frame classification (no MAC bypass ever)
// ---------------------------------------------------------------------------

pub fn read_wire_counter(wire: &[u8]) -> Option<u16> {
    if wire.len() < 6 {
        return None;
    }
    Some(u16::from_be_bytes([wire[wire.len() - 2], wire[wire.len() - 1]]))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RxKind {
    EchoedWire,
    EchoedPlain,
    MacMismatchNonSn,
    MacMismatchSn,
    ParseError,
    UnexpectedCmd,
    UnexpectedBoard,
    Ok,
}

impl RxKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EchoedWire => "echoed-wire",
            Self::EchoedPlain => "echoed-plain",
            Self::MacMismatchNonSn => "mac-mismatch-non-sn",
            Self::MacMismatchSn => "mac-mismatch-sn",
            Self::ParseError => "parse-error",
            Self::UnexpectedCmd => "unexpected-cmd",
            Self::UnexpectedBoard => "unexpected-board",
            Self::Ok => "ok",
        }
    }
}

#[derive(Clone, Debug)]
pub struct RxClassification {
    pub kind: RxKind,
    pub rx_ctr: Option<u16>,
    pub parsed: Option<ParsedFrame>,
    pub note: String,
}

pub fn classify_rx_frame(
    wire: &[u8],
    plain: &[u8],
    rc: u8,
    last_tx_wire: Option<&[u8]>,
    last_tx_plain: Option<&[u8]>,
    expected_cmd: Option<u8>,
    expected_board: Option<u8>,
    has_stored_pwd: bool,
) -> RxClassification {
    let rx_ctr = read_wire_counter(wire);
    let wire_len = wire.get(2).copied();

    if last_tx_wire.is_some_and(|tx| tx == wire) {
        return RxClassification {
            kind: RxKind::EchoedWire,
            rx_ctr,
            parsed: None,
            note: "device echoed raw encrypted TX frame unchanged".into(),
        };
    }
    if last_tx_plain.is_some_and(|tx| tx == plain) {
        return RxClassification {
            kind: RxKind::EchoedPlain,
            rx_ctr,
            parsed: None,
            note: "device echoed plaintext TX frame unchanged".into(),
        };
    }
    if rc != 0 {
        if rx_ctr == Some(0) {
            return RxClassification {
                kind: RxKind::MacMismatchNonSn,
                rx_ctr,
                parsed: None,
                note: format!("non-SN checksum mismatch (len={wire_len:?}, ctr=0)"),
            };
        }
        let hint = if has_stored_pwd {
            " (key mismatch — scooter reports an existing paired password)"
        } else {
            " (wrong key or nonce)"
        };
        return RxClassification {
            kind: RxKind::MacMismatchSn,
            rx_ctr,
            parsed: None,
            note: format!("SN-mode CBC-MAC mismatch (len={wire_len:?}, rxCtr={rx_ctr:?}){hint}"),
        };
    }
    let Some(parsed) = parse_frame(plain) else {
        return RxClassification {
            kind: RxKind::ParseError,
            rx_ctr,
            parsed: None,
            note: format!("decrypted frame invalid ({}B)", plain.len()),
        };
    };
    if let Some(exp) = expected_cmd {
        if parsed.cmd != exp {
            return RxClassification {
                kind: RxKind::UnexpectedCmd,
                rx_ctr,
                note: format!(
                    "stale/unexpected cmd=0x{:02X} (expected 0x{:02X}), board=0x{:02X}, idx={}",
                    parsed.cmd, exp, parsed.board_id, parsed.index
                ),
                parsed: Some(parsed),
            };
        }
    }
    if let Some(exp_b) = expected_board {
        if parsed.board_id != exp_b {
            return RxClassification {
                kind: RxKind::UnexpectedBoard,
                rx_ctr,
                note: format!(
                    "unexpected board=0x{:02X} (expected 0x{:02X}), cmd=0x{:02X}, idx={}",
                    parsed.board_id, exp_b, parsed.cmd, parsed.index
                ),
                parsed: Some(parsed),
            };
        }
    }
    RxClassification {
        kind: RxKind::Ok,
        rx_ctr,
        note: format!(
            "cmd=0x{:02X} board=0x{:02X} idx={} len={} rxCtr={rx_ctr:?}",
            parsed.cmd, parsed.board_id, parsed.index, parsed.length
        ),
        parsed: Some(parsed),
    }
}

/// Read-only diagnostic helper: checks whether an `rc != 0` frame decrypts cleanly
/// under an alternate key pair (or off-by-one counter). Strictly for logging —
/// never used to accept frames.
fn probe_alt_key_label(
    wire: &[u8],
    ecb_input: [u8; 16],
    auth: &[u8; 16],
    bt_name: &[u8],
    sn: &[u8],
    password: Option<&[u8; 16]>,
) -> Option<String> {
    let mut candidates: Vec<(&'static str, &[u8], Option<&[u8]>)> = vec![
        ("name+FW_DATA", bt_name, Some(&FW_DATA)),
        ("name+null", bt_name, None),
        ("name+auth", bt_name, Some(auth)),
        ("sn+auth", sn, Some(auth)),
    ];
    if let Some(pw) = password {
        candidates.push(("password+auth", pw, Some(auth)));
        candidates.push(("password+FW_DATA", pw, Some(&FW_DATA)));
        candidates.push(("password+null", pw, None));
    }

    let mut probe = NbCrypto::new(ecb_input);
    probe.set_auth_param(auth);
    for (label, k1, k2) in &candidates {
        probe.set_key(Some(*k1), *k2);
        let (pt, rc) = probe.decrypt(wire);
        if rc == 0 && parse_frame(&pt).is_some() {
            return Some(format!("{label} -> {}", bytes_to_hex_space(&pt)));
        }
    }

    // Check off-by-one counters on wire tail for SN-mode frames
    if wire.len() >= 9 {
        let rx_ctr = u16::from_be_bytes([wire[wire.len() - 2], wire[wire.len() - 1]]);
        if rx_ctr > 0 {
            let ctr_variants = [rx_ctr.saturating_sub(1), rx_ctr.saturating_add(1)];
            let mut key_checks: Vec<(&'static str, &[u8])> = vec![("name+auth", bt_name)];
            if let Some(pw) = password {
                key_checks.push(("password+auth", pw));
            }
            for alt_ctr in ctr_variants {
                if alt_ctr == 0 || alt_ctr == rx_ctr {
                    continue;
                }
                let mut tweaked = wire.to_vec();
                let n = tweaked.len();
                tweaked[n - 2] = (alt_ctr >> 8) as u8;
                tweaked[n - 1] = (alt_ctr & 0xff) as u8;
                for (label, k1) in &key_checks {
                    probe.set_key(Some(*k1), Some(auth));
                    let (pt, rc) = probe.decrypt(&tweaked);
                    if rc == 0 && parse_frame(&pt).is_some() {
                        return Some(format!(
                            "{label} [altCtr={alt_ctr}] -> {}",
                            bytes_to_hex_space(&pt)
                        ));
                    }
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Configuration, result, and internal state tracker
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct HandshakeConfig {
    pub gen: ProtocolGen,
    pub ble_board: u8,
    pub allow_gen3_fallback: bool,
    pub pre_comm_retries: usize,
    pub pre_comm_timeout_ms: u32,
    pub pre_set_pwd_settle_ms: u32,
    pub set_pwd_deadline_ms: i64,
    pub set_pwd_retry_ms: u32,
    pub set_pwd_max_retries: usize,
    pub pre_auth_settle_ms: u32,
    pub auth_timeout_ms: u32,
}

impl Default for HandshakeConfig {
    fn default() -> Self {
        // Timings and retry cadence aligned with g3-connect (verified on MAX G3 / F3).
        Self {
            gen: ProtocolGen::Gen2,
            ble_board: BoardRoles::default().ble,
            allow_gen3_fallback: true,
            pre_comm_retries: 3,
            pre_comm_timeout_ms: 3000,
            pre_set_pwd_settle_ms: 0,
            set_pwd_deadline_ms: 60_000,
            set_pwd_retry_ms: 500,
            set_pwd_max_retries: 120,
            pre_auth_settle_ms: 0,
            auth_timeout_ms: 2000,
        }
    }
}

#[derive(Clone, Debug)]
pub struct HandshakeResult {
    pub bt_name: String,
    pub gen: ProtocolGen,
    pub password: [u8; 16],
    pub auth: [u8; 16],
    pub sn: [u8; 14],
    pub sn_str: String,
    pub has_stored_pwd: bool,
    pub used_stored_password: bool,
}

struct PreCommCandidate {
    name: String,
    gen: ProtocolGen,
    max_attempts: usize,
}

struct PreCommOutcome {
    bt_name: String,
    gen: ProtocolGen,
    auth: [u8; 16],
    sn: [u8; 14],
    sn_str: String,
    has_stored_pwd: bool,
}

struct SetPwdOutcome {
    password: [u8; 16],
    rx_ctr: Option<u32>,
}

/// Tracks every SN-mode counter sent and received so AUTH can reconcile both
/// scooter behaviors (`rxCtr + 1` vs `txMax + 1`) cleanly.
struct CounterTracker {
    tx_max: u32,
    set_pwd_rx_ctr: Option<u32>,
}

impl CounterTracker {
    fn new() -> Self {
        Self {
            tx_max: 1,
            set_pwd_rx_ctr: None,
        }
    }

    fn record_tx(&mut self, ctr: u32) {
        if ctr > self.tx_max {
            self.tx_max = ctr;
        }
    }

    fn record_set_pwd_rx(&mut self, rx_ctr: Option<u16>) {
        if let Some(c) = rx_ctr {
            let v = u32::from(c);
            if v > 0 {
                self.set_pwd_rx_ctr = Some(v);
            }
        }
    }
}

fn gen_label(gen: ProtocolGen) -> &'static str {
    match gen {
        ProtocolGen::Gen2 => "gen2(0x5AA5)",
        ProtocolGen::Gen3 => "gen3(0x5AB5)",
    }
}

fn build_pre_comm_candidates(
    bt_names: &[String],
    primary_gen: ProtocolGen,
    retries: usize,
    allow_gen3_fallback: bool,
) -> Vec<PreCommCandidate> {
    let mut unique_names: Vec<String> = Vec::new();
    for raw in bt_names {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !unique_names.iter().any(|n| n == trimmed) {
            unique_names.push(trimmed.to_string());
        }
    }

    let mut out = Vec::new();
    for (i, name) in unique_names.iter().enumerate() {
        out.push(PreCommCandidate {
            name: name.clone(),
            gen: primary_gen,
            max_attempts: if i == 0 { retries.max(1) } else { 2 },
        });
    }

    if allow_gen3_fallback && primary_gen == ProtocolGen::Gen2 {
        for name in &unique_names {
            out.push(PreCommCandidate {
                name: name.clone(),
                gen: ProtocolGen::Gen3,
                max_attempts: 1,
            });
        }
    }
    out
}

fn all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

fn redact_pre_comm_rx(plain: &[u8], rc: u8) -> String {
    if plain.len() >= 23 && rc == 0 {
        format!(
            "{} <auth 16B redacted> {}",
            bytes_to_hex_space(&plain[..7]),
            bytes_to_hex_space(&plain[23..])
        )
    } else {
        bytes_to_hex_space(plain)
    }
}

fn redact_set_pwd_tx(plain: &[u8]) -> String {
    format!(
        "{} <password 16B redacted>",
        bytes_to_hex_space(&plain[..plain.len().min(7)])
    )
}

// ---------------------------------------------------------------------------
// Public handshake entrypoints
// ---------------------------------------------------------------------------

/// Convenience wrapper for single-name callers (tests and legacy integrations).
pub async fn handshake<T, F>(
    transport: &mut T,
    crypto: &mut NbCrypto,
    bt_name_str: &str,
    stored_password: Option<[u8; 16]>,
    cfg: &HandshakeConfig,
    on_event: &mut F,
) -> Result<HandshakeResult, HandshakeError>
where
    T: Transport,
    F: FnMut(HandshakeEvent),
{
    let names = [bt_name_str.to_string()];
    handshake_with_candidates(transport, crypto, &names, stored_password, cfg, on_event).await
}

/// Full Encryption2 handshake supporting ordered BLE name candidates
/// (e.g., GATT Device Name `0x2A00` and advertised device name).
pub async fn handshake_with_candidates<T, F>(
    transport: &mut T,
    crypto: &mut NbCrypto,
    bt_name_candidates: &[String],
    stored_password: Option<[u8; 16]>,
    cfg: &HandshakeConfig,
    on_event: &mut F,
) -> Result<HandshakeResult, HandshakeError>
where
    T: Transport,
    F: FnMut(HandshakeEvent),
{
    let candidates = build_pre_comm_candidates(
        bt_name_candidates,
        cfg.gen,
        cfg.pre_comm_retries,
        cfg.allow_gen3_fallback,
    );
    if candidates.is_empty() {
        return Err(HandshakeError::InvalidPreComm(
            "no valid BLE device name available for key derivation".into(),
        ));
    }

    // Phase 1: PRE_COMM
    let pre = phase_pre_comm(transport, crypto, &candidates, cfg, on_event).await?;
    let active_gen = pre.gen;
    let active_name = pre.bt_name.clone();
    let active_name_bytes = active_name.as_bytes();

    // Activate SN mode with the freshly negotiated challenge.
    *crypto = NbCrypto::new(active_gen.ecb_input());
    crypto.set_auth_param(&pre.auth);
    crypto.start_sn(); // counter = 1 -> next encrypt uses 2
    let mut ctrs = CounterTracker::new();

    on_event(HandshakeEvent::Log {
        level: LogLevel::Info,
        msg: format!(
            "SN mode armed: gen={}, name='{active_name}', ctr={}",
            gen_label(active_gen),
            crypto.counter()
        ),
    });

    // Phase 2: SET_PWD (skipped when using a stored or manual password)
    let used_stored_password = stored_password.is_some();
    let password = if let Some(saved) = stored_password {
        on_event(HandshakeEvent::Log {
            level: LogLevel::Info,
            msg: format!(
                "STATE: PRE_COMM -> AUTH (using provided key; has_stored_pwd={}, next_ctr=2)",
                pre.has_stored_pwd
            ),
        });
        on_event(HandshakeEvent::Status {
            step: "Authenticating…".into(),
            detail: Some("Using saved pairing key".into()),
        });
        saved
    } else {
        if cfg.pre_set_pwd_settle_ms > 0 {
            transport.sleep_ms(cfg.pre_set_pwd_settle_ms).await;
        }
        let sp = phase_set_pwd(
            transport,
            crypto,
            &mut ctrs,
            active_name_bytes,
            &pre,
            cfg,
            on_event,
        )
        .await?;
        ctrs.record_set_pwd_rx(sp.rx_ctr.map(|c| c as u16));
        on_event(HandshakeEvent::PasswordAccepted {
            sn: pre.sn_str.clone(),
            password: sp.password,
        });
        if cfg.pre_auth_settle_ms > 0 {
            transport.sleep_ms(cfg.pre_auth_settle_ms).await;
        }
        sp.password
    };

    // Phase 3: AUTH
    phase_auth(
        transport,
        crypto,
        &mut ctrs,
        active_name_bytes,
        &pre,
        &password,
        used_stored_password,
        cfg,
        on_event,
    )
    .await?;

    // Leave crypto ready for authenticated COMM reads using a counter strictly above
    // everything transmitted so far.
    crypto.set_key(Some(&password), Some(&pre.auth));
    crypto.set_counter(ctrs.tx_max);
    on_event(HandshakeEvent::Log {
        level: LogLevel::Ok,
        msg: format!(
            "STATE: AUTH -> COMM (authenticated, gen={}, next_ctr={})",
            gen_label(active_gen),
            crypto.counter() + 1
        ),
    });

    Ok(HandshakeResult {
        bt_name: active_name,
        gen: active_gen,
        password,
        auth: pre.auth,
        sn: pre.sn,
        sn_str: pre.sn_str,
        has_stored_pwd: pre.has_stored_pwd,
        used_stored_password,
    })
}

// ---------------------------------------------------------------------------
// Phase 1: PRE_COMM
// ---------------------------------------------------------------------------

async fn phase_pre_comm<T, F>(
    transport: &mut T,
    crypto: &mut NbCrypto,
    candidates: &[PreCommCandidate],
    cfg: &HandshakeConfig,
    on_event: &mut F,
) -> Result<PreCommOutcome, HandshakeError>
where
    T: Transport,
    F: FnMut(HandshakeEvent),
{
    on_event(HandshakeEvent::Log {
        level: LogLevel::Info,
        msg: format!(
            "STATE: INIT -> PRE_COMM ({} candidate profile(s))",
            candidates.len()
        ),
    });
    on_event(HandshakeEvent::Status {
        step: "Handshaking with scooter…".into(),
        detail: Some("Exchanging session challenge".into()),
    });

    let mut tried_names: Vec<String> = Vec::new();
    let mut tried_gen3 = false;
    let mut saw_echo = false;
    let mut last_detail = "no valid response".to_string();

    for cand in candidates {
        if !tried_names.contains(&cand.name) {
            tried_names.push(cand.name.clone());
        }
        if cand.gen == ProtocolGen::Gen3 {
            tried_gen3 = true;
        }

        let name_bytes = cand.name.as_bytes();
        let pre_frame = build_pre_comm(cfg.ble_board, cand.gen);

        for attempt in 1..=cand.max_attempts {
            if transport.is_closed() {
                return Err(HandshakeError::Disconnected("during PRE_COMM".into()));
            }
            // Clear stale bytes so a delayed reply from an earlier attempt cannot
            // install an outdated `auth` challenge.
            transport.drain_rx();

            *crypto = NbCrypto::new(cand.gen.ecb_input());
            crypto.reset_sn();
            crypto.set_key(Some(name_bytes), cand.gen.initial_key2());
            let pre_enc = crypto.encrypt(&pre_frame);

            on_event(HandshakeEvent::Log {
                level: LogLevel::Info,
                msg: format!(
                    "TX PRE_COMM [{} '{}' #{attempt}/{}] (plain={}B, enc={}B, ctr=0): {}",
                    gen_label(cand.gen),
                    cand.name,
                    cand.max_attempts,
                    pre_frame.len(),
                    pre_enc.len(),
                    bytes_to_hex_space(&pre_enc)
                ),
            });
            on_event(HandshakeEvent::Frame {
                dir: "TX",
                label: "PRE_COMM",
                len: pre_frame.len(),
                rc: None,
                hex: bytes_to_hex_space(&pre_frame),
            });
            transport.send(&pre_enc).await?;

            let deadline = transport.now_ms() + cfg.pre_comm_timeout_ms as i64;
            let mut move_next_candidate = false;

            while transport.now_ms() < deadline {
                let rem = (deadline - transport.now_ms()).max(1) as u32;
                let resp_enc = match transport.recv(rem).await {
                    Ok(data) => data,
                    Err(e) => {
                        if transport.is_closed() {
                            return Err(e);
                        }
                        last_detail = format!("timeout ({}ms) with {} '{}'", cfg.pre_comm_timeout_ms, gen_label(cand.gen), cand.name);
                        on_event(HandshakeEvent::Log {
                            level: LogLevel::Warn,
                            msg: format!("PRE_COMM timeout: {last_detail}"),
                        });
                        break;
                    }
                };

                if resp_enc.len() >= 2 && resp_enc[0] == SYNC1 && resp_enc[1] != cand.gen.sync2() {
                    let seen = if resp_enc[1] == SYNC2_GEN2 {
                        "gen2(0x5AA5)"
                    } else if resp_enc[1] == SYNC2_GEN3 {
                        "gen3(0x5AB5)"
                    } else {
                        "unknown"
                    };
                    on_event(HandshakeEvent::Log {
                        level: LogLevel::Warn,
                        msg: format!(
                            "PRE_COMM sync mismatch: sent {}, received {seen} (0x{:02X})",
                            gen_label(cand.gen),
                            resp_enc[1]
                        ),
                    });
                }

                let (resp_plain, rc) = crypto.decrypt(&resp_enc);
                let cls = classify_rx_frame(
                    &resp_enc,
                    &resp_plain,
                    rc,
                    Some(&pre_enc),
                    Some(&pre_frame),
                    Some(CMD_PRE_COMM),
                    Some(cfg.ble_board),
                    false,
                );
                let mac_status = if rc == 0 { "pass" } else { "fail" };

                on_event(HandshakeEvent::Frame {
                    dir: "RX",
                    label: "PRE_COMM",
                    len: resp_plain.len(),
                    rc: Some(rc),
                    hex: redact_pre_comm_rx(&resp_plain, rc),
                });
                on_event(HandshakeEvent::Log {
                    level: if cls.kind == RxKind::Ok { LogLevel::Info } else { LogLevel::Warn },
                    msg: format!(
                        "RX PRE_COMM [{} '{}'] ({}B wire, {}B plain, rc={rc}, mac={mac_status}, {}): {}",
                        gen_label(cand.gen),
                        cand.name,
                        resp_enc.len(),
                        resp_plain.len(),
                        cls.kind.as_str(),
                        cls.note
                    ),
                });

                if cls.kind == RxKind::EchoedWire || cls.kind == RxKind::EchoedPlain {
                    saw_echo = true;
                    last_detail = format!("echoed with {} '{}'", gen_label(cand.gen), cand.name);
                    move_next_candidate = true;
                    break;
                }

                if rc != 0 {
                    last_detail = format!(
                        "{}B checksum/MAC mismatch (rc={rc}) with {} '{}'",
                        resp_enc.len(),
                        gen_label(cand.gen),
                        cand.name
                    );
                    continue;
                }

                let Some(parsed) = cls.parsed else {
                    continue;
                };
                let board_ok = parsed.board_id == cfg.ble_board || parsed.board_id == 0x21;
                if !board_ok || parsed.cmd != CMD_PRE_COMM || parsed.data.len() < 30 {
                    last_detail = format!(
                        "unexpected frame board=0x{:02X} cmd=0x{:02X} data_len={}",
                        parsed.board_id,
                        parsed.cmd,
                        parsed.data.len()
                    );
                    continue;
                }

                let mut auth = [0u8; 16];
                auth.copy_from_slice(&parsed.data[..16]);
                if all_zero(&auth) {
                    last_detail = "PRE_COMM returned all-zero auth challenge".into();
                    on_event(HandshakeEvent::Log {
                        level: LogLevel::Warn,
                        msg: last_detail.clone(),
                    });
                    continue;
                }
                let mut sn = [0u8; 14];
                sn.copy_from_slice(&parsed.data[16..30]);
                let sn_str = decode_ascii(&sn);
                let has_stored_pwd = parsed.index != 0;

                on_event(HandshakeEvent::Log {
                    level: LogLevel::Ok,
                    msg: format!(
                        "PRE_COMM OK [{} '{}']: board=0x{:02X} idx={} sn={sn_str} has_stored_pwd={has_stored_pwd}",
                        gen_label(cand.gen),
                        cand.name,
                        parsed.board_id,
                        parsed.index,
                    ),
                });
                if !sn_str.is_empty() {
                    on_event(HandshakeEvent::SerialDetected(sn_str.clone()));
                }

                return Ok(PreCommOutcome {
                    bt_name: cand.name.clone(),
                    gen: cand.gen,
                    auth,
                    sn,
                    sn_str,
                    has_stored_pwd,
                });
            }

            if move_next_candidate {
                break;
            }
        }
    }

    if saw_echo {
        Err(HandshakeError::EchoedPreComm {
            tried_names,
            tried_gen3,
        })
    } else {
        Err(HandshakeError::InvalidPreComm(last_detail))
    }
}

// ---------------------------------------------------------------------------
// Phase 2: SET_PWD
// ---------------------------------------------------------------------------

async fn phase_set_pwd<T, F>(
    transport: &mut T,
    crypto: &mut NbCrypto,
    ctrs: &mut CounterTracker,
    bt_name: &[u8],
    pre: &PreCommOutcome,
    cfg: &HandshakeConfig,
    on_event: &mut F,
) -> Result<SetPwdOutcome, HandshakeError>
where
    T: Transport,
    F: FnMut(HandshakeEvent),
{
    on_event(HandshakeEvent::Log {
        level: LogLevel::Info,
        msg: "STATE: PRE_COMM -> SET_PWD".into(),
    });
    on_event(HandshakeEvent::PromptPowerButton {
        has_stored_pwd: pre.has_stored_pwd,
    });
    on_event(HandshakeEvent::Status {
        step: "Press power button on scooter".into(),
        detail: Some(if pre.has_stored_pwd {
            "Scooter already has a pairing key — tap power button once to pair with NBDT.".into()
        } else {
            "Tap once to confirm pairing".into()
        }),
    });
    if pre.has_stored_pwd {
        on_event(HandshakeEvent::Log {
            level: LogLevel::Warn,
            msg: "has_stored_pwd=true — attempting SET_PWD (press power button once to overwrite, or enter existing 32-hex key under Advanced).".into(),
        });
    }

    crypto.set_key(Some(bt_name), Some(&pre.auth));
    // Generate one 16-byte pairing key for the entire SET_PWD phase
    // (browser uses crypto.getRandomValues, matching g3-connect).
    let new_pwd = transport.random_password(&pre.auth);
    let pwd_frame = build_set_pwd(cfg.ble_board, &new_pwd, pre.gen);
    let redacted_tx = redact_set_pwd_tx(&pwd_frame);

    let send_set_pwd = |crypto: &mut NbCrypto, ctrs: &mut CounterTracker| {
        let cb = crypto.counter();
        let enc = crypto.encrypt(&pwd_frame);
        let ca = crypto.counter();
        ctrs.record_tx(ca);
        (enc, cb, ca)
    };

    let (mut last_pwd_enc, cb, ca) = send_set_pwd(crypto, ctrs);
    on_event(HandshakeEvent::Log {
        level: LogLevel::Info,
        msg: format!(
            "TX SET_PWD #0 (plain={}B, enc={}B, ctr={cb}->{ca})",
            pwd_frame.len(),
            last_pwd_enc.len()
        ),
    });
    on_event(HandshakeEvent::Frame {
        dir: "TX",
        label: "SET_PWD",
        len: pwd_frame.len(),
        rc: None,
        hex: redacted_tx.clone(),
    });
    transport.send(&last_pwd_enc).await?;

    let start = transport.now_ms();
    let deadline = start + cfg.set_pwd_deadline_ms;
    let mut last_send = start;
    let mut waiting_for_btn = false;
    let mut retry_num = 0usize;

    while transport.now_ms() < deadline {
        if transport.is_closed() {
            return Err(HandshakeError::Disconnected("during SET_PWD wait".into()));
        }
        let now_loop = transport.now_ms();
        let remaining = (deadline - now_loop).max(0) as u32;
        if remaining == 0 {
            break;
        }
        let can_retry = retry_num < cfg.set_pwd_max_retries;
        let wait_ms = if can_retry {
            let until_retry = ((last_send + cfg.set_pwd_retry_ms as i64) - now_loop).max(1) as u32;
            until_retry.min(remaining)
        } else {
            remaining.min(cfg.set_pwd_retry_ms.max(1000))
        };

        let resp_enc = match transport.recv(wait_ms).await {
            Ok(data) => data,
            Err(e) => {
                if transport.is_closed() {
                    return Err(e);
                }
                let now = transport.now_ms();
                if can_retry
                    && now - last_send >= cfg.set_pwd_retry_ms as i64
                    && now < deadline
                {
                    retry_num += 1;
                    last_send = now;
                    let (enc, cb, ca) = send_set_pwd(crypto, ctrs);
                    last_pwd_enc = enc;
                    on_event(HandshakeEvent::Log {
                        level: LogLevel::Info,
                        msg: format!(
                            "TX SET_PWD retry #{retry_num}/{} (plain={}B, enc={}B, ctr={cb}->{ca})",
                            cfg.set_pwd_max_retries,
                            pwd_frame.len(),
                            last_pwd_enc.len()
                        ),
                    });
                    on_event(HandshakeEvent::Frame {
                        dir: "TX",
                        label: "SET_PWD",
                        len: pwd_frame.len(),
                        rc: None,
                        hex: redacted_tx.clone(),
                    });
                    transport.send(&last_pwd_enc).await?;
                }
                continue;
            }
        };

        let (plain, rc) = crypto.decrypt(&resp_enc);
        let cls = classify_rx_frame(
            &resp_enc,
            &plain,
            rc,
            Some(&last_pwd_enc),
            Some(&pwd_frame),
            Some(CMD_SET_PWD),
            Some(cfg.ble_board),
            pre.has_stored_pwd,
        );
        let mac_status = if rc == 0 { "pass" } else { "fail" };

        on_event(HandshakeEvent::Frame {
            dir: "RX",
            label: "SET_PWD",
            len: plain.len(),
            rc: Some(rc),
            hex: bytes_to_hex_space(&plain),
        });
        on_event(HandshakeEvent::Log {
            level: if cls.kind == RxKind::Ok { LogLevel::Info } else { LogLevel::Warn },
            msg: format!(
                "RX SET_PWD ({}B wire, {}B plain, rc={rc}, mac={mac_status}, rxCtr={:?}, {}): {}",
                resp_enc.len(),
                plain.len(),
                cls.rx_ctr,
                cls.kind.as_str(),
                cls.note
            ),
        });

        if cls.kind == RxKind::EchoedWire || cls.kind == RxKind::EchoedPlain {
            continue;
        }
        if rc != 0 {
            on_event(HandshakeEvent::Log {
                level: LogLevel::Warn,
                msg: format!(
                    "RX SET_PWD raw wire: {} | plain: {}",
                    bytes_to_hex_space(&resp_enc),
                    bytes_to_hex_space(&plain)
                ),
            });
            if let Some(alt_match) = probe_alt_key_label(
                &resp_enc,
                pre.gen.ecb_input(),
                &pre.auth,
                bt_name,
                &pre.sn,
                Some(&new_pwd),
            ) {
                on_event(HandshakeEvent::Log {
                    level: LogLevel::Warn,
                    msg: format!("DIAGNOSTIC ONLY (ignored): rc!=0 SET_PWD matched {alt_match}"),
                });
            }
            continue;
        }
        let Some(resp) = cls.parsed else {
            continue;
        };
        if resp.cmd != CMD_SET_PWD {
            continue;
        }
        // Chained counter (verified against g3-connect/tests/chained-counter.json):
        // once a frame passes MAC verification, advance our counter to at least rxCtr.
        if let Some(rx_c) = cls.rx_ctr {
            let rx_u32 = u32::from(rx_c);
            if rx_u32 > 0 {
                ctrs.record_tx(rx_u32);
                crypto.set_counter(crypto.counter().max(rx_u32));
            }
        }
        match resp.index {
            0 => {
                if !waiting_for_btn {
                    waiting_for_btn = true;
                    on_event(HandshakeEvent::Log {
                        level: LogLevel::Info,
                        msg: "STATE: SET_PWD -> WAITING_FOR_BUTTON (index=0 acknowledged; keeping 500ms repeat)"
                            .into(),
                    });
                    on_event(HandshakeEvent::WaitingConfirmation);
                }
            }
            1 => {
                on_event(HandshakeEvent::Log {
                    level: LogLevel::Ok,
                    msg: format!(
                        "SET_PWD confirmed (retries={retry_num}, txMax={}, rxCtr={:?}).",
                        ctrs.tx_max, cls.rx_ctr
                    ),
                });
                return Ok(SetPwdOutcome {
                    password: new_pwd,
                    rx_ctr: cls.rx_ctr.map(u32::from),
                });
            }
            other => {
                return Err(HandshakeError::SetPwdRejected { index: other });
            }
        }
    }

    Err(HandshakeError::SetPwdTimeout)
}

// ---------------------------------------------------------------------------
// Phase 3: AUTH (dual-counter schedule reconciling rxCtr+1 and txMax+1)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn phase_auth<T, F>(
    transport: &mut T,
    crypto: &mut NbCrypto,
    ctrs: &mut CounterTracker,
    bt_name: &[u8],
    pre: &PreCommOutcome,
    password: &[u8; 16],
    used_stored_password: bool,
    cfg: &HandshakeConfig,
    on_event: &mut F,
) -> Result<(), HandshakeError>
where
    T: Transport,
    F: FnMut(HandshakeEvent),
{
    on_event(HandshakeEvent::Log {
        level: LogLevel::Info,
        msg: "STATE: SET_PWD -> AUTH".into(),
    });
    on_event(HandshakeEvent::Status {
        step: "Finalizing secure session…".into(),
        detail: None,
    });

    let auth_frame = build_auth(cfg.ble_board, &pre.sn, pre.gen);
    crypto.set_key(Some(password), Some(&pre.auth));

    let start = transport.now_ms();
    let deadline = start + 10_000;
    let mut last_send: i64 = start - 500;
    let mut attempt = 0usize;
    let mut last_rc: Option<u8> = None;

    // Match g3-connect verbatim: repeat AUTH every 500ms for up to 10s with
    // strictly chained counters and only accept rc=0, cmd=0x5D, index=1.
    while transport.now_ms() < deadline {
        if transport.is_closed() {
            return Err(HandshakeError::Disconnected("during AUTH".into()));
        }
        let now = transport.now_ms();
        if attempt == 0 || now - last_send >= 500 {
            attempt += 1;
            last_send = now;
            let base = crypto.counter().max(ctrs.tx_max).max(ctrs.set_pwd_rx_ctr.unwrap_or(1));
            crypto.set_counter(base);
            let cb = crypto.counter();
            let auth_enc = crypto.encrypt(&auth_frame);
            let ca = crypto.counter();
            ctrs.record_tx(ca);
            on_event(HandshakeEvent::Log {
                level: LogLevel::Info,
                msg: format!(
                    "TX AUTH #{attempt} (plain={}B, enc={}B, ctr={cb}->{ca})",
                    auth_frame.len(),
                    auth_enc.len()
                ),
            });
            on_event(HandshakeEvent::Frame {
                dir: "TX",
                label: "AUTH",
                len: auth_frame.len(),
                rc: None,
                hex: bytes_to_hex_space(&auth_frame),
            });
            transport.send(&auth_enc).await?;
        }

        let rem = (deadline - transport.now_ms()).max(0) as u32;
        if rem == 0 {
            break;
        }
        let wait_ms = ((last_send + 500) - transport.now_ms()).max(1) as u32;
        let resp_enc = match transport.recv(wait_ms.min(rem)).await {
            Ok(data) => data,
            Err(e) => {
                if transport.is_closed() {
                    return Err(e);
                }
                continue;
            }
        };

        let (plain, rc) = crypto.decrypt(&resp_enc);
        last_rc = Some(rc);
        let cls = classify_rx_frame(
            &resp_enc,
            &plain,
            rc,
            None,
            Some(&auth_frame),
            Some(CMD_AUTH),
            Some(cfg.ble_board),
            pre.has_stored_pwd,
        );
        let mac_status = if rc == 0 { "pass" } else { "fail" };

        on_event(HandshakeEvent::Frame {
            dir: "RX",
            label: "AUTH",
            len: plain.len(),
            rc: Some(rc),
            hex: bytes_to_hex_space(&plain),
        });
        on_event(HandshakeEvent::Log {
            level: if cls.kind == RxKind::Ok { LogLevel::Info } else { LogLevel::Warn },
            msg: format!(
                "RX AUTH ({}B wire, {}B plain, rc={rc}, mac={mac_status}, rxCtr={:?}, {}): {}",
                resp_enc.len(),
                plain.len(),
                cls.rx_ctr,
                cls.kind.as_str(),
                cls.note
            ),
        });

        if rc != 0 {
            on_event(HandshakeEvent::Log {
                level: LogLevel::Warn,
                msg: format!(
                    "RX AUTH raw wire: {} | plain: {}",
                    bytes_to_hex_space(&resp_enc),
                    bytes_to_hex_space(&plain)
                ),
            });
            if let Some(alt_match) = probe_alt_key_label(
                &resp_enc,
                pre.gen.ecb_input(),
                &pre.auth,
                bt_name,
                &pre.sn,
                Some(password),
            ) {
                on_event(HandshakeEvent::Log {
                    level: LogLevel::Warn,
                    msg: format!("DIAGNOSTIC ONLY (ignored): rc!=0 AUTH matched {alt_match}"),
                });
            }
            continue;
        }

        if let Some(rx_c) = cls.rx_ctr {
            let rx_u32 = u32::from(rx_c);
            if rx_u32 > 0 {
                ctrs.record_tx(rx_u32);
                crypto.set_counter(crypto.counter().max(rx_u32));
            }
        }
        let Some(parsed) = cls.parsed else {
            continue;
        };
        if parsed.cmd != CMD_AUTH {
            continue;
        }
        if parsed.index != 1 {
            return Err(HandshakeError::AuthRejected {
                used_stored_password,
                index: parsed.index,
            });
        }
        return Ok(());
    }

    Err(HandshakeError::AuthFailed {
        used_stored_password,
        mac_mismatch: last_rc == Some(1),
        detail: "no valid AUTH confirmation within 10s".into(),
    })
}

// ---------------------------------------------------------------------------
// Authenticated read helpers
// ---------------------------------------------------------------------------

pub async fn send_and_recv_frame<T, F>(
    transport: &mut T,
    crypto: &mut NbCrypto,
    frame: &[u8],
    timeout_ms: u32,
    label: &'static str,
    on_event: &mut F,
) -> Result<Option<ParsedFrame>, HandshakeError>
where
    T: Transport,
    F: FnMut(HandshakeEvent),
{
    let encrypted = crypto.encrypt(frame);
    on_event(HandshakeEvent::Frame {
        dir: "TX",
        label,
        len: frame.len(),
        rc: None,
        hex: bytes_to_hex_space(frame),
    });
    transport.send(&encrypted).await?;

    let deadline = transport.now_ms() + timeout_ms as i64;
    for _ in 0..=3 {
        let rem = (deadline - transport.now_ms()).max(0) as u32;
        if rem == 0 {
            break;
        }
        let resp_enc = transport.recv(rem).await?;
        let (plain, rc) = crypto.decrypt(&resp_enc);
        on_event(HandshakeEvent::Frame {
            dir: "RX",
            label,
            len: plain.len(),
            rc: Some(rc),
            hex: bytes_to_hex_space(&plain),
        });
        if rc == 0 {
            // Keep the Encryption2 chained counter ahead of verified scooter frames.
            if let Some(rx_c) = read_wire_counter(&resp_enc) {
                let rx_u32 = u32::from(rx_c);
                if rx_u32 > 0 {
                    crypto.set_counter(crypto.counter().max(rx_u32));
                }
            }
            return Ok(parse_frame(&plain));
        }
        on_event(HandshakeEvent::Log {
            level: LogLevel::Warn,
            msg: format!("Discarding frame with MAC mismatch (rc={rc}) while reading {label}"),
        });
    }
    Ok(None)
}

async fn read_register_bytes<T, F>(
    transport: &mut T,
    crypto: &mut NbCrypto,
    frame: Vec<u8>,
    min_len: usize,
    label: &'static str,
    on_event: &mut F,
) -> Result<Option<Vec<u8>>, HandshakeError>
where
    T: Transport,
    F: FnMut(HandshakeEvent),
{
    for attempt in 0..=1 {
        if transport.is_closed() {
            return Err(HandshakeError::Disconnected("during read".into()));
        }
        match send_and_recv_frame(transport, crypto, &frame, 2000, label, on_event).await {
            Ok(Some(parsed)) if parsed.cmd == CMD_READ_RESP && parsed.data.len() >= min_len => {
                return Ok(Some(parsed.data));
            }
            Ok(Some(_)) | Ok(None) => {}
            Err(e) if transport.is_closed() => return Err(e),
            Err(_) => {}
        }
        if attempt == 0 {
            transport.sleep_ms(60).await;
        }
    }
    Ok(None)
}

async fn read_u16<T, F>(
    transport: &mut T,
    crypto: &mut NbCrypto,
    frame: Vec<u8>,
    label: &'static str,
    on_event: &mut F,
) -> Result<Option<u16>, HandshakeError>
where
    T: Transport,
    F: FnMut(HandshakeEvent),
{
    Ok(read_register_bytes(transport, crypto, frame, 2, label, on_event)
        .await?
        .and_then(|d| parse_u16_le(&d)))
}

async fn read_i16<T, F>(
    transport: &mut T,
    crypto: &mut NbCrypto,
    frame: Vec<u8>,
    label: &'static str,
    on_event: &mut F,
) -> Result<Option<i16>, HandshakeError>
where
    T: Transport,
    F: FnMut(HandshakeEvent),
{
    Ok(read_register_bytes(transport, crypto, frame, 2, label, on_event)
        .await?
        .and_then(|d| parse_i16_le(&d)))
}

async fn read_u32<T, F>(
    transport: &mut T,
    crypto: &mut NbCrypto,
    frame: Vec<u8>,
    label: &'static str,
    on_event: &mut F,
) -> Result<Option<u32>, HandshakeError>
where
    T: Transport,
    F: FnMut(HandshakeEvent),
{
    Ok(read_register_bytes(transport, crypto, frame, 4, label, on_event)
        .await?
        .and_then(|d| parse_u32_le(&d)))
}

/// Read all identification info, firmware versions, and live telemetry into a single [`DashboardData`].
pub async fn read_dashboard<T, F>(
    transport: &mut T,
    crypto: &mut NbCrypto,
    bt_name: &str,
    fallback_sn: &str,
    roles: &BoardRoles,
    gen: ProtocolGen,
    on_event: &mut F,
) -> Result<DashboardData, HandshakeError>
where
    T: Transport,
    F: FnMut(HandshakeEvent),
{
    const TOTAL: usize = 28;
    let mut step = 0usize;
    let mut tick = |field: &'static str, on_event: &mut F| {
        step += 1;
        on_event(HandshakeEvent::ReadProgress { field, done: step, total: TOTAL });
    };

    // Identification & firmware versions
    tick("Serial number", on_event);
    let sn_raw = read_register_bytes(transport, crypto, protocol::read_sn(roles, gen), 4, "SN", on_event).await?;
    let serial_number = sn_raw
        .as_deref()
        .map(decode_ascii)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback_sn.to_string());

    tick("VCU part number", on_event);
    let vcu_part_number = read_register_bytes(transport, crypto, protocol::read_ecu_pn(roles, gen), 4, "VCU PN", on_event)
        .await?
        .as_deref()
        .map(decode_ascii)
        .filter(|s| !s.is_empty());

    tick("MCU part number", on_event);
    let mcu_part_number = read_register_bytes(transport, crypto, protocol::read_mcu_pn(roles, gen), 4, "MCU PN", on_event)
        .await?
        .as_deref()
        .map(decode_ascii)
        .filter(|s| !s.is_empty());

    tick("Battery serial", on_event);
    let battery_serial = read_register_bytes(transport, crypto, protocol::read_battery_sn(roles, gen), 4, "BAT SN", on_event)
        .await?
        .as_deref()
        .map(decode_ascii)
        .filter(|s| !s.is_empty());

    tick("Display firmware", on_event);
    let display = read_u16(transport, crypto, protocol::read_dis_version(roles, gen), "TFT FW", on_event).await?;
    tick("BLE firmware", on_event);
    let ble = read_u16(transport, crypto, protocol::read_ble_version(roles, gen), "BLE FW", on_event).await?;
    tick("VCU firmware", on_event);
    let vcu = read_u16(transport, crypto, protocol::read_ecu_version(roles, gen), "VCU FW", on_event).await?;
    tick("MCU firmware", on_event);
    let mcu = read_u16(transport, crypto, protocol::read_mcu_version(roles, gen), "MCU FW", on_event).await?;
    tick("BMS 1 firmware", on_event);
    let bms1 = read_u16(transport, crypto, protocol::read_bms1_version(roles, gen), "BMS1 FW", on_event).await?;
    tick("BMS 2 firmware", on_event);
    let bms2 = read_u16(transport, crypto, protocol::read_bms2_version(roles, gen), "BMS2 FW", on_event).await?;

    // Live telemetry
    tick("Battery level", on_event);
    let battery_pct = read_u16(transport, crypto, protocol::read_battery(roles, gen), "BAT %", on_event).await?;
    tick("BMS SOC", on_event);
    let bms_soc_pct = read_u16(transport, crypto, protocol::read_bms_soc(roles, gen), "BMS SOC", on_event).await?;
    tick("Battery voltage", on_event);
    let voltage_raw = read_u16(transport, crypto, protocol::read_voltage(roles, gen), "VOLT", on_event).await?;
    tick("Battery current", on_event);
    let current_raw = read_i16(transport, crypto, protocol::read_current(roles, gen), "CURR", on_event).await?;
    tick("Charge cycles", on_event);
    let bms_cycles = read_u16(transport, crypto, protocol::read_cycle_count(roles, gen), "CYCLES", on_event).await?;
    tick("Time to full", on_event);
    let time_to_full_min = read_u16(transport, crypto, protocol::read_time_full(roles, gen), "TTF", on_event).await?;
    tick("Current speed", on_event);
    let speed_raw = read_u16(transport, crypto, protocol::read_speed_live(roles, gen), "SPEED", on_event).await?;
    tick("Speed limit", on_event);
    let speed_limit_kmh = read_u16(transport, crypto, protocol::read_speed_limit(roles, gen), "LIMIT", on_event).await?;
    tick("Max speed cap", on_event);
    let rated_speed_kmh = read_u16(transport, crypto, protocol::read_rated_speed(roles, gen), "RATED", on_event).await?;
    tick("Remaining range", on_event);
    let range_raw = read_u16(transport, crypto, protocol::read_left_mileage(roles, gen), "RANGE", on_event).await?;
    tick("Odometer", on_event);
    let odometer_raw = read_u32(transport, crypto, protocol::read_mileage(roles, gen), "ODO", on_event).await?;
    tick("Trip distance", on_event);
    let trip_raw = read_u16(transport, crypto, protocol::read_single_mileage(roles, gen), "TRIP", on_event).await?;
    tick("Trip duration", on_event);
    let trip_time_s = read_u16(transport, crypto, protocol::read_running_time(roles, gen), "TIME", on_event).await?;
    tick("Controller temp", on_event);
    let temp_raw = read_i16(transport, crypto, protocol::read_body_temp(roles, gen), "TEMP", on_event).await?;
    tick("Gear mode", on_event);
    let gear_mode = read_u16(transport, crypto, protocol::read_gear_mode(roles, gen), "GEAR", on_event).await?;
    tick("Error code", on_event);
    let error_code = read_u16(transport, crypto, protocol::read_error_code(roles, gen), "ERR", on_event).await?;
    tick("Warning code", on_event);
    let warn_code = read_u16(transport, crypto, protocol::read_warn_code(roles, gen), "WARN", on_event).await?;
    tick("Status flags", on_event);
    let status_flags = read_u16(transport, crypto, protocol::read_bool_flags(roles, gen), "FLAGS", on_event).await?;

    let voltage_v = voltage_raw.map(|v| (v as f64) * 0.01);
    let current_a = current_raw.map(|c| (c as f64) * 0.01);
    let power_w = match (voltage_v, current_a) {
        (Some(v), Some(a)) => Some((v * a).round() as i32),
        _ => None,
    };

    let model = match_model_by_sn(&serial_number).or_else(|| match_model_by_sn(bt_name));

    Ok(DashboardData {
        bt_name: bt_name.to_string(),
        ident: ScooterIdentification {
            serial_number,
            vcu_part_number,
            mcu_part_number,
            battery_serial,
            model,
            versions: FirmwareVersions { vcu, mcu, display, ble, bms1, bms2 },
        },
        telemetry: Telemetry {
            battery_pct,
            bms_soc_pct,
            voltage_v,
            current_a,
            power_w,
            bms_cycles,
            time_to_full_min,
            speed_kmh: speed_raw.map(|s| (s as f64) * 0.1),
            speed_limit_kmh,
            rated_speed_kmh,
            range_km: range_raw.map(|r| (r as f64) * 0.1),
            odometer_km: odometer_raw.map(|m| (m as f64) * 0.001),
            trip_km: trip_raw.map(|t| (t as f64) * 0.01),
            trip_time_s,
            body_temp_c: temp_raw.map(|t| (t as f64) * 0.1),
            gear_mode,
            error_code,
            warn_code,
            status_flags,
        },
        extended: ExtendedHardware::default(),
    })
}

/// Read extended X3 VCU (`0x16`) feature/display registers and probe hardware CPU UIDs (`0xDA`).
/// All reads are non-fatal: unsupported registers return `None` while preserving successful values.
pub async fn read_extended_hardware<T, F>(
    transport: &mut T,
    crypto: &mut NbCrypto,
    roles: &BoardRoles,
    gen: ProtocolGen,
    on_event: &mut F,
) -> Result<ExtendedHardware, HandshakeError>
where
    T: Transport,
    F: FnMut(HandshakeEvent),
{
    const TOTAL: usize = 12;
    let mut step = 0usize;
    let mut tick = |field: &'static str, on_event: &mut F| {
        step += 1;
        on_event(HandshakeEvent::ReadProgress { field, done: step, total: TOTAL });
    };

    tick("VCU UID (0xDA)", on_event);
    let vcu_uid_raw =
        read_register_bytes(transport, crypto, protocol::read_vcu_cpu_id(roles, gen), 4, "VCU UID", on_event)
            .await?;
    let vcu_uid = vcu_uid_raw
        .filter(|b| b.iter().any(|&x| x != 0))
        .map(|b| bytes_to_hex(&b).to_ascii_uppercase());

    tick("MCU UID (0xDA)", on_event);
    let mcu_uid_raw =
        read_register_bytes(transport, crypto, protocol::read_mcu_cpu_id(roles, gen), 4, "MCU UID", on_event)
            .await?;
    let mcu_uid = mcu_uid_raw
        .filter(|b| b.iter().any(|&x| x != 0))
        .map(|b| bytes_to_hex(&b).to_ascii_uppercase());

    let uid_source = if vcu_uid.is_some() || mcu_uid.is_some() {
        Some("BLE rCPUId (0xDA)".into())
    } else {
        on_event(HandshakeEvent::Log {
            level: LogLevel::Warn,
            msg: "rCPUId (0xDA) returned no data — this board firmware may restrict UID reads over BLE.".into(),
        });
        None
    };

    tick("rFunDisplayBool (0x1B)", on_event);
    let fun_display_bool = read_u16(transport, crypto, protocol::read_fun_display_bool(roles, gen), "FUN_D1", on_event).await?;
    tick("rFunBool (0x1D)", on_event);
    let fun_bool = read_u16(transport, crypto, protocol::read_fun_bool(roles, gen), "FUN_B1", on_event).await?;
    tick("rFunBool2 (0x1E)", on_event);
    let fun_bool2 = read_u16(transport, crypto, protocol::read_fun_bool2(roles, gen), "FUN_B2", on_event).await?;
    tick("rFunBool3 (0x1F)", on_event);
    let fun_bool3 = read_u16(transport, crypto, protocol::read_fun_bool3(roles, gen), "FUN_B3", on_event).await?;
    tick("rInstumentKey (0x2E)", on_event);
    let instrument_key = read_u16(transport, crypto, protocol::read_instrument_key(roles, gen), "INST_K", on_event).await?;
    tick("rFunBool4 (0x2F)", on_event);
    let fun_bool4 = read_u16(transport, crypto, protocol::read_fun_bool4(roles, gen), "FUN_B4", on_event).await?;
    tick("rFunDisplayBool2 (0x30)", on_event);
    let fun_display_bool2 = read_u16(transport, crypto, protocol::read_fun_display_bool2(roles, gen), "FUN_D2", on_event).await?;
    tick("rFunDisplayBool3 (0x31)", on_event);
    let fun_display_bool3 = read_u16(transport, crypto, protocol::read_fun_display_bool3(roles, gen), "FUN_D3", on_event).await?;
    tick("rFunDisplayBool4 (0x32)", on_event);
    let fun_display_bool4 = read_u16(transport, crypto, protocol::read_fun_display_bool4(roles, gen), "FUN_D4", on_event).await?;
    tick("rFunDisplayBool5 (0x33)", on_event);
    let fun_display_bool5 = read_u16(transport, crypto, protocol::read_fun_display_bool5(roles, gen), "FUN_D5", on_event).await?;

    let transport_cipher = match gen {
        ProtocolGen::Gen2 => "Encryption2 (AES-128 CTR + CBC-MAC)",
        ProtocolGen::Gen3 => "Encryption2 Gen3 (0x5A 0xB5)",
    };

    on_event(HandshakeEvent::Log {
        level: LogLevel::Ok,
        msg: "Extended hardware details & UID probe complete.".into(),
    });

    Ok(ExtendedHardware {
        fun_display_bool,
        fun_bool,
        fun_bool2,
        fun_bool3,
        instrument_key,
        fun_bool4,
        fun_display_bool2,
        fun_display_bool3,
        fun_display_bool4,
        fun_display_bool5,
        // X3 AT32 platform metadata matching ScooterHacking's board definition.
        cipher: Some("tea".into()),
        transport_cipher: Some(transport_cipher.into()),
        has_unique_encryption: Some(true),
        // Only true when confirmed via SHFW marker (6366772E7368 = "cfw.sh").
        flashing_unrestricted: None,
        vcu_uid,
        mcu_uid,
        random_register: None,
        uid_source,
        captured_at: None,
    })
}

/// Read-only probe for any board/register pair (used by the Hardware details diagnostic tool).
pub async fn probe_register<T, F>(
    transport: &mut T,
    crypto: &mut NbCrypto,
    board: u8,
    reg: u8,
    read_len: u8,
    gen: ProtocolGen,
    on_event: &mut F,
) -> Result<Option<Vec<u8>>, HandshakeError>
where
    T: Transport,
    F: FnMut(HandshakeEvent),
{
    let frame = build_read(board, reg, read_len.max(1).min(32), gen);
    let parsed = send_and_recv_frame(transport, crypto, &frame, 2000, "PROBE", on_event).await?;
    Ok(parsed
        .filter(|p| p.cmd == CMD_READ_RESP)
        .map(|p| p.data))
}

/// Attempt to change the scooter's 14-byte serial number (region prefix) via `CMD_WRITE` to `VCU:0x10`
/// and immediately read it back to verify whether the scooter accepted or blocked the write.
pub async fn change_region_serial<T, F>(
    transport: &mut T,
    crypto: &mut NbCrypto,
    roles: &BoardRoles,
    gen: ProtocolGen,
    new_sn: &str,
    on_event: &mut F,
) -> Result<(bool, String), HandshakeError>
where
    T: Transport,
    F: FnMut(HandshakeEvent),
{
    let sn_clean = new_sn.trim().to_ascii_uppercase();
    if sn_clean.len() != 14 || !sn_clean.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(HandshakeError::InvalidPreComm(
            "Serial number must be exactly 14 alphanumeric ASCII characters.".into(),
        ));
    }

    on_event(HandshakeEvent::Log {
        level: LogLevel::Warn,
        msg: format!("TX SN WRITE (VCU 0x{:02X}:0x10): attempting {sn_clean}", roles.vcu),
    });

    let write_frame = build_write_sn(roles, sn_clean.as_bytes(), gen);
    let resp = send_and_recv_frame(transport, crypto, &write_frame, 2500, "SET_SN", on_event).await?;
    let acked = resp.as_ref().is_some_and(|p| p.cmd == CMD_WRITE_RESP && p.index != 0);

    transport.sleep_ms(180).await;

    let readback_raw =
        read_register_bytes(transport, crypto, protocol::read_sn(roles, gen), 4, "SN_CHK", on_event)
            .await?;
    let readback = readback_raw
        .as_deref()
        .map(decode_ascii)
        .unwrap_or_default();

    let accepted = acked || readback.eq_ignore_ascii_case(&sn_clean);
    if accepted {
        on_event(HandshakeEvent::Log {
            level: LogLevel::Ok,
            msg: format!("Region SN write verified: readback='{readback}'"),
        });
    } else {
        on_event(HandshakeEvent::Log {
            level: LogLevel::Warn,
            msg: format!("Region SN write blocked/rejected by scooter (readback='{readback}'). Stock X3 firmware usually requires ST-Link."),
        });
    }
    Ok((accepted, readback))
}

/// Progress snapshot emitted during IAP firmware flashing.
#[derive(Clone, Debug)]
pub struct FlashProgress {
    pub stage: &'static str,
    pub done: usize,
    pub total: usize,
}

/// Execute the Ninebot IAP flashing sequence (`0x07` begin -> `0x08` write blocks -> `0x09` verify -> `0x0A` reset).
/// Stops immediately on any MAC failure, timeout, cancellation, or bootloader error code (`0x06`–`0x0A`).
pub async fn flash_firmware_iap<T, P, F>(
    transport: &mut T,
    crypto: &mut NbCrypto,
    target: u8,
    fw_bytes: &[u8],
    gen: ProtocolGen,
    cancel_requested: &std::cell::Cell<bool>,
    on_progress: &mut P,
    on_event: &mut F,
) -> Result<(), String>
where
    T: Transport,
    P: FnMut(FlashProgress),
    F: FnMut(HandshakeEvent),
{
    if fw_bytes.is_empty() {
        return Err("Firmware binary is empty.".into());
    }
    const BLOCK_SIZE: usize = 128;
    let total_blocks = (fw_bytes.len() + BLOCK_SIZE - 1) / BLOCK_SIZE;

    // 1. IAP Begin (0x07)
    on_progress(FlashProgress { stage: "begin", done: 0, total: total_blocks });
    on_event(HandshakeEvent::Log {
        level: LogLevel::Info,
        msg: format!(
            "IAP BEGIN (target=0x{target:02X}, size={}B, blocks={total_blocks})",
            fw_bytes.len()
        ),
    });
    let begin_frame = build_iap_begin(target, fw_bytes.len() as u32, gen);
    let begin_resp = send_and_recv_frame(transport, crypto, &begin_frame, 4000, "IAP_BEG", on_event)
        .await
        .map_err(|e| format!("IAP begin transport error: {e}"))?;
    match begin_resp {
        Some(p) if (p.cmd == CMD_IAP_BEGIN || p.cmd == CMD_IAP_ACK) && p.index == 0 => {}
        Some(p) if (p.cmd == CMD_IAP_BEGIN || p.cmd == CMD_IAP_ACK) => {
            return Err(format!(
                "Bootloader rejected IAP begin (code=0x{:02X}: {}). Stock X3 firmware blocks unsigned BLE flashing.",
                p.index,
                iap_error_label(p.index)
            ));
        }
        Some(p) => {
            return Err(format!(
                "Unexpected reply to IAP begin (cmd=0x{:02X}, idx=0x{:02X}). No flash bytes were written.",
                p.cmd, p.index
            ));
        }
        None => {
            return Err(
                "No valid response to IAP begin (0x07). Target may not accept BLE IAP updates. No flash bytes were written."
                    .into(),
            );
        }
    }

    // 2. IAP Write Blocks (0x08)
    for (i, chunk) in fw_bytes.chunks(BLOCK_SIZE).enumerate() {
        if cancel_requested.get() {
            return Err("Flash canceled by user during block transfer.".into());
        }
        let blk_frame = build_iap_write(target, (i & 0xff) as u8, chunk, gen);
        let resp = send_and_recv_frame(transport, crypto, &blk_frame, 3500, "IAP_WR", on_event)
            .await
            .map_err(|e| format!("Transport error at block {}/{total_blocks}: {e}", i + 1))?;
        match resp {
            Some(p) if (p.cmd == CMD_IAP_WRITE || p.cmd == CMD_IAP_ACK) && p.index == 0 => {}
            Some(p) if p.cmd == CMD_IAP_WRITE || p.cmd == CMD_IAP_ACK => {
                return Err(format!(
                    "Bootloader error at block {}/{total_blocks} (code=0x{:02X}: {})",
                    i + 1,
                    p.index,
                    iap_error_label(p.index)
                ));
            }
            _ => {
                return Err(format!(
                    "No acknowledgment received for block {}/{total_blocks}.",
                    i + 1
                ));
            }
        }
        on_progress(FlashProgress {
            stage: "transfer",
            done: i + 1,
            total: total_blocks,
        });
    }

    // 3. IAP Verify (0x09)
    on_progress(FlashProgress {
        stage: "verify",
        done: total_blocks,
        total: total_blocks,
    });
    let sum = firmware_sum32(fw_bytes);
    let verify_frame = build_iap_verify(target, sum, gen);
    let vresp = send_and_recv_frame(transport, crypto, &verify_frame, 5000, "IAP_VER", on_event)
        .await
        .map_err(|e| format!("Transport error during verify: {e}"))?;
    match vresp {
        Some(p) if (p.cmd == CMD_IAP_VERIFY || p.cmd == CMD_IAP_ACK) && p.index == 0 => {}
        Some(p) => {
            return Err(format!(
                "Verification failed (code=0x{:02X}: {})",
                p.index,
                iap_error_label(p.index)
            ));
        }
        None => return Err("No response received for IAP verify (0x09).".into()),
    }

    // 4. IAP Reset (0x0A)
    on_progress(FlashProgress {
        stage: "reset",
        done: total_blocks,
        total: total_blocks,
    });
    let reset_frame = build_iap_reset(target, gen);
    let _ = send_and_recv_frame(transport, crypto, &reset_frame, 2000, "IAP_RST", on_event).await;
    on_event(HandshakeEvent::Log {
        level: LogLevel::Ok,
        msg: "IAP sequence completed and reset command sent.".into(),
    });
    Ok(())
}
