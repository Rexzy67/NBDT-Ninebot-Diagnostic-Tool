//! Platform-agnostic Ninebot Encryption2 handshake engine, frame classifier,
//! and X3 diagnostic/telemetry reader.
//!
//! Because this module talks exclusively through the [`Transport`] trait, the exact
//! same async state machine runs in WebAssembly (Web Bluetooth) and in native
//! `cargo test` simulations.

use std::future::Future;

use crate::boards::{match_model_by_sn, BoardRoles};
use crate::crypto::{bytes_to_hex_space, generate_password, NbCrypto};
use crate::model::{
    DashboardData, FirmwareVersions, HandshakeEvent, LogLevel, ScooterIdentification, Telemetry,
};
use crate::protocol::{
    self, build_auth, build_pre_comm, build_set_pwd, decode_ascii, parse_frame, parse_i16_le,
    parse_u16_le, parse_u32_le, ParsedFrame, ProtocolGen, CMD_AUTH, CMD_PRE_COMM, CMD_READ_RESP,
    CMD_SET_PWD,
};

/// Result error type for handshake/protocol operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandshakeError {
    Disconnected(String),
    Timeout(String),
    EchoedPreComm,
    SetPwdRejected { index: u8 },
    SetPwdTimeout,
    AuthFailed { used_stored_password: bool, mac_mismatch: bool, detail: String },
    AuthRejected { used_stored_password: bool, index: u8 },
    InvalidPreComm(String),
    Transport(String),
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disconnected(m) => write!(f, "Scooter disconnected: {m}"),
            Self::Timeout(m) => write!(f, "Timed out: {m}"),
            Self::EchoedPreComm => write!(
                f,
                "Scooter echoed the handshake request unchanged — disconnect, wait 3 seconds, and try again."
            ),
            Self::SetPwdRejected { index } => write!(
                f,
                "Scooter rejected pairing (code {index}). Make sure the display is awake and try again."
            ),
            Self::SetPwdTimeout => write!(
                f,
                "Pairing confirmation timed out. Tap Connect and press the power button once when prompted."
            ),
            Self::AuthFailed { used_stored_password: true, .. } => write!(
                f,
                "Saved pairing key was rejected by the scooter."
            ),
            Self::AuthFailed { mac_mismatch: true, .. } => write!(
                f,
                "Authentication failed (encryption tag mismatch)."
            ),
            Self::AuthFailed { detail, .. } => write!(f, "Authentication failed: {detail}"),
            Self::AuthRejected { index, .. } => write!(
                f,
                "Scooter rejected authentication (code {index})."
            ),
            Self::InvalidPreComm(m) => write!(f, "Unexpected response during initial handshake: {m}"),
            Self::Transport(m) => write!(f, "{m}"),
        }
    }
}

/// Abstract BLE frame transport (implemented by Web Bluetooth in `ble.rs` and mocks in tests).
pub trait Transport {
    fn send(&mut self, data: &[u8]) -> impl Future<Output = Result<(), HandshakeError>>;
    fn recv(&mut self, timeout_ms: u32) -> impl Future<Output = Result<Vec<u8>, HandshakeError>>;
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

// ---------------------------------------------------------------------------
// 3-phase Encryption2 handshake
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct HandshakeConfig {
    pub gen: ProtocolGen,
    pub ble_board: u8,
    pub pre_comm_retries: usize,
    pub pre_comm_timeout_ms: u32,
    pub set_pwd_deadline_ms: i64,
    pub set_pwd_retry_ms: u32,
    pub auth_timeout_ms: u32,
}

impl Default for HandshakeConfig {
    fn default() -> Self {
        // Retry timings aligned with upstream docs/authentication.md and handshake.dart.
        Self {
            gen: ProtocolGen::Gen2,
            ble_board: BoardRoles::default().ble,
            pre_comm_retries: 10,
            pre_comm_timeout_ms: 2000,
            set_pwd_deadline_ms: 60_000,
            set_pwd_retry_ms: 2000,
            auth_timeout_ms: 2500,
        }
    }
}

#[derive(Clone, Debug)]
pub struct HandshakeResult {
    pub password: [u8; 16],
    pub auth: [u8; 16],
    pub sn: [u8; 14],
    pub sn_str: String,
    pub has_stored_pwd: bool,
    pub used_stored_password: bool,
}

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
    let bt_name = bt_name_str.as_bytes();
    let gen = cfg.gen;
    let ble = cfg.ble_board;

    // ── Phase 1: PRE_COMM ──
    on_event(HandshakeEvent::Log {
        level: LogLevel::Info,
        msg: "STATE: INITIAL -> PRE_COMM".into(),
    });
    on_event(HandshakeEvent::Status {
        step: "Handshaking with scooter…".into(),
        detail: Some("Exchanging session challenge".into()),
    });
    let pre_frame = build_pre_comm(ble, gen);
    let mut pre_resp: Option<ParsedFrame> = None;
    let mut last_pre_plain: Option<Vec<u8>> = None;

    for attempt in 1..=cfg.pre_comm_retries {
        crypto.reset_sn();
        crypto.set_key(Some(bt_name), gen.initial_key2());
        let ctr_before = crypto.counter();
        let pre_enc = crypto.encrypt(&pre_frame);
        let ctr_after = crypto.counter();
        on_event(HandshakeEvent::Log {
            level: LogLevel::Info,
            msg: format!(
                "TX PRE_COMM #{attempt} (plain={}B, enc={}B, ctr={ctr_before}->{ctr_after}): {}",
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

        match transport.recv(cfg.pre_comm_timeout_ms).await {
            Ok(resp_enc) => {
                let (resp_plain, rc1) = crypto.decrypt(&resp_enc);
                last_pre_plain = Some(resp_plain.clone());
                let cls = classify_rx_frame(
                    &resp_enc,
                    &resp_plain,
                    rc1,
                    Some(&pre_enc),
                    Some(&pre_frame),
                    Some(CMD_PRE_COMM),
                    Some(ble),
                    false,
                );
                let mac_status = if rc1 == 0 { "pass" } else { "fail" };
                // Redact challenge bytes in PRE_COMM response frame dump.
                let redacted_pre_rx = if resp_plain.len() >= 23 && rc1 == 0 {
                    format!(
                        "{} <auth 16B redacted> {}",
                        bytes_to_hex_space(&resp_plain[..7]),
                        bytes_to_hex_space(&resp_plain[23..])
                    )
                } else {
                    bytes_to_hex_space(&resp_plain)
                };
                on_event(HandshakeEvent::Frame {
                    dir: "RX",
                    label: "PRE_COMM",
                    len: resp_plain.len(),
                    rc: Some(rc1),
                    hex: redacted_pre_rx,
                });
                on_event(HandshakeEvent::Log {
                    level: if cls.kind == RxKind::Ok { LogLevel::Info } else { LogLevel::Warn },
                    msg: format!(
                        "RX PRE_COMM ({}B wire, {}B plain, decrypt_rc={rc1}, mac={mac_status}, {}): {}",
                        resp_enc.len(),
                        resp_plain.len(),
                        cls.kind.as_str(),
                        cls.note
                    ),
                });
                if cls.kind == RxKind::EchoedPlain || cls.kind == RxKind::EchoedWire {
                    return Err(HandshakeError::EchoedPreComm);
                }
                if rc1 != 0 {
                    continue;
                }
                if let Some(parsed) = cls.parsed {
                    if parsed.cmd == CMD_PRE_COMM && parsed.data.len() >= 30 {
                        pre_resp = Some(parsed);
                        break;
                    }
                }
            }
            Err(e) => {
                if transport.is_closed() {
                    return Err(e);
                }
                if attempt == cfg.pre_comm_retries {
                    return Err(e);
                }
                on_event(HandshakeEvent::Log {
                    level: LogLevel::Warn,
                    msg: format!("PRE_COMM attempt {attempt}/{} timed out, retrying…", cfg.pre_comm_retries),
                });
            }
        }
    }

    let resp = pre_resp.ok_or_else(|| {
        HandshakeError::InvalidPreComm(
            last_pre_plain
                .as_deref()
                .map(|b| format!("{}B (rc!=0 or malformed)", b.len()))
                .unwrap_or_else(|| "none".into()),
        )
    })?;

    let mut auth = [0u8; 16];
    auth.copy_from_slice(&resp.data[..16]);
    let mut sn = [0u8; 14];
    sn.copy_from_slice(&resp.data[16..30]);
    let sn_str = decode_ascii(&sn);
    let has_stored_pwd = resp.index != 0;

    on_event(HandshakeEvent::Log {
        level: LogLevel::Info,
        msg: format!(
            "PRE_COMM parsed: board=0x{:02X} cmd=0x{:02X} idx={} data_len={} auth_len={} sn={sn_str} has_stored_pwd={has_stored_pwd}",
            resp.board_id,
            resp.cmd,
            resp.index,
            resp.data.len(),
            auth.len(),
        ),
    });
    if !sn_str.is_empty() {
        on_event(HandshakeEvent::SerialDetected(sn_str.clone()));
    }

    crypto.set_auth_param(&auth);
    crypto.start_sn(); // counter = 1 -> next encrypt uses counter = 2
    on_event(HandshakeEvent::Log {
        level: LogLevel::Info,
        msg: format!("SN mode activated: ctr={}", crypto.counter()),
    });

    // ── Phase 2: SET_PWD (skipped automatically when a stored key is supplied) ──
    let used_stored_password = stored_password.is_some();
    let password: [u8; 16] = if let Some(saved) = stored_password {
        on_event(HandshakeEvent::Log {
            level: LogLevel::Info,
            msg: format!(
                "STATE: PRE_COMM -> AUTH (skipping SET_PWD; stored key provided, has_stored_pwd={has_stored_pwd}, next_ctr={})",
                crypto.counter() + 1
            ),
        });
        on_event(HandshakeEvent::Status {
            step: "Authenticating…".into(),
            detail: Some("Using saved pairing key".into()),
        });
        saved
    } else {
        on_event(HandshakeEvent::Log {
            level: LogLevel::Info,
            msg: "STATE: PRE_COMM -> SET_PWD".into(),
        });
        on_event(HandshakeEvent::PromptPowerButton { has_stored_pwd });
        on_event(HandshakeEvent::Status {
            step: "Press power button on scooter".into(),
            detail: Some(if has_stored_pwd {
                "Already paired to another app — tap the power button once to pair with NBDT.".into()
            } else {
                "Tap once to confirm pairing".into()
            }),
        });
        if has_stored_pwd {
            on_event(HandshakeEvent::Log {
                level: LogLevel::Warn,
                msg: "Scooter reports has_stored_pwd=true. Attempting SET_PWD (press power button once to overwrite, or enter your existing {SN}_decrypt key under Advanced).".into(),
            });
        }

        crypto.set_key(Some(bt_name), Some(&auth));
        let new_pwd = generate_password(&auth, transport.now_ms());
        let pwd_frame = build_set_pwd(ble, &new_pwd, gen);
        // Never log plaintext SET_PWD payload bytes (contains the 16-byte password).
        let redacted_pwd_frame = format!(
            "{} <password 16B redacted>",
            bytes_to_hex_space(&pwd_frame[..7])
        );

        // Encrypt with a strictly increasing counter on every retry (docs/encryption.md
        // replay check rejects counter <= last_counter; matches segway_ble_client.py).
        let ctr_before = crypto.counter();
        let mut last_pwd_enc = crypto.encrypt(&pwd_frame);
        let ctr_after = crypto.counter();
        on_event(HandshakeEvent::Log {
            level: LogLevel::Info,
            msg: format!(
                "TX SET_PWD #0 (plain={}B, enc={}B, ctr={ctr_before}->{ctr_after})",
                pwd_frame.len(),
                last_pwd_enc.len()
            ),
        });
        on_event(HandshakeEvent::Frame {
            dir: "TX",
            label: "SET_PWD",
            len: pwd_frame.len(),
            rc: None,
            hex: redacted_pwd_frame.clone(),
        });
        transport.send(&last_pwd_enc).await?;

        let start = transport.now_ms();
        let deadline = start + cfg.set_pwd_deadline_ms;
        let mut last_send = start;
        let mut waiting_for_btn = false;
        let mut accepted = false;
        let mut retry_num = 0usize;

        while transport.now_ms() < deadline {
            if transport.is_closed() {
                return Err(HandshakeError::Disconnected("during pairing wait".into()));
            }
            let now_loop = transport.now_ms();
            let remaining = (deadline - now_loop).max(0) as u32;
            if remaining == 0 {
                break;
            }
            // Keep retries strictly paced at set_pwd_retry_ms even if invalid rc!=0 frames arrive.
            let wait_ms = if waiting_for_btn {
                cfg.set_pwd_retry_ms.min(remaining)
            } else {
                let until_retry = ((last_send + cfg.set_pwd_retry_ms as i64) - now_loop).max(1) as u32;
                until_retry.min(remaining)
            };

            let e2 = match transport.recv(wait_ms).await {
                Ok(data) => data,
                Err(e) => {
                    if transport.is_closed() {
                        return Err(e);
                    }
                    let now = transport.now_ms();
                    if !waiting_for_btn && now - last_send >= cfg.set_pwd_retry_ms as i64 && now < deadline {
                        retry_num += 1;
                        last_send = now;
                        let cb = crypto.counter();
                        last_pwd_enc = crypto.encrypt(&pwd_frame);
                        let ca = crypto.counter();
                        on_event(HandshakeEvent::Log {
                            level: LogLevel::Info,
                            msg: format!(
                                "TX SET_PWD retry #{retry_num} (plain={}B, enc={}B, ctr={cb}->{ca})",
                                pwd_frame.len(),
                                last_pwd_enc.len()
                            ),
                        });
                        on_event(HandshakeEvent::Frame {
                            dir: "TX",
                            label: "SET_PWD",
                            len: pwd_frame.len(),
                            rc: None,
                            hex: redacted_pwd_frame.clone(),
                        });
                        transport.send(&last_pwd_enc).await?;
                    }
                    continue;
                }
            };

            let (p2, rc2) = crypto.decrypt(&e2);
            let cls2 = classify_rx_frame(
                &e2,
                &p2,
                rc2,
                Some(&last_pwd_enc),
                Some(&pwd_frame),
                Some(CMD_SET_PWD),
                Some(ble),
                has_stored_pwd,
            );
            let mac_status = if rc2 == 0 { "pass" } else { "fail" };
            on_event(HandshakeEvent::Frame {
                dir: "RX",
                label: "SET_PWD",
                len: p2.len(),
                rc: Some(rc2),
                hex: bytes_to_hex_space(&p2),
            });
            on_event(HandshakeEvent::Log {
                level: if cls2.kind == RxKind::Ok { LogLevel::Info } else { LogLevel::Warn },
                msg: format!(
                    "RX SET_PWD ({}B wire, {}B plain, decrypt_rc={rc2}, mac={mac_status}, rxCtr={:?}, {}): {}",
                    e2.len(),
                    p2.len(),
                    cls2.rx_ctr,
                    cls2.kind.as_str(),
                    cls2.note
                ),
            });

            if cls2.kind == RxKind::EchoedWire || cls2.kind == RxKind::EchoedPlain {
                continue;
            }
            // Strictly enforce MAC validation — never parse or accept rc != 0 frames.
            if rc2 != 0 {
                continue;
            }
            let Some(resp2) = cls2.parsed else {
                continue;
            };
            if resp2.cmd != CMD_SET_PWD {
                continue;
            }
            if resp2.index == 0 {
                if !waiting_for_btn {
                    waiting_for_btn = true;
                    on_event(HandshakeEvent::Log {
                        level: LogLevel::Info,
                        msg: "STATE: SET_PWD -> WAITING_FOR_BUTTON (index=0; retries paused)".into(),
                    });
                    on_event(HandshakeEvent::WaitingConfirmation);
                }
                continue;
            }
            if resp2.index == 1 {
                accepted = true;
                let tx_before_sync = crypto.counter();
                // Align with scooterhacking/NinebotCrypto ProtocolNinebot.kt: if SET_PWD
                // retried ahead of the scooter's reply counter (e.g. txCtr=5, rxCtr=2),
                // resync counter to rxCtr so AUTH goes out at rxCtr + 1 (e.g. ctr=3).
                if let Some(rx_ctr) = cls2.rx_ctr {
                    let rx_u32 = rx_ctr as u32;
                    if rx_u32 > 0 && tx_before_sync > rx_u32 {
                        crypto.set_counter(rx_u32);
                    }
                }
                on_event(HandshakeEvent::Log {
                    level: LogLevel::Ok,
                    msg: format!(
                        "SET_PWD confirmed (retries={retry_num}, txCtr={tx_before_sync}, rxCtr={:?}, syncedCtr={}).",
                        cls2.rx_ctr,
                        crypto.counter()
                    ),
                });
                break;
            }
            return Err(HandshakeError::SetPwdRejected { index: resp2.index });
        }

        if !accepted {
            return Err(HandshakeError::SetPwdTimeout);
        }

        on_event(HandshakeEvent::PasswordAccepted {
            sn: sn_str.clone(),
            password: new_pwd,
        });
        on_event(HandshakeEvent::Log {
            level: LogLevel::Info,
            msg: "STATE: SET_PWD -> AUTH".into(),
        });
        // Give the scooter firmware a short beat to switch session key state before AUTH.
        transport.sleep_ms(100).await;
        new_pwd
    };

    // ── Phase 3: AUTH ──
    on_event(HandshakeEvent::Status {
        step: "Finalizing secure session…".into(),
        detail: None,
    });
    let auth_frame = build_auth(ble, &sn, gen);
    let mut resp3: Option<ParsedFrame> = None;
    let mut last_rc: Option<u8> = None;

    let auth_plan: [(&str, &[u8], usize); 2] = [
        ("password+auth", &password, 3),
        ("name+auth", bt_name, 1),
    ];

    'plan: for (label, k1, max_tries) in auth_plan {
        crypto.set_key(Some(k1), Some(&auth));
        for attempt in 1..=max_tries {
            let ctr_before = crypto.counter();
            let auth_enc = crypto.encrypt(&auth_frame);
            let ctr_after = crypto.counter();
            on_event(HandshakeEvent::Log {
                level: LogLevel::Info,
                msg: format!(
                    "TX AUTH [{label} #{attempt}] (plain={}B, enc={}B, ctr={ctr_before}->{ctr_after})",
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

            let attempt_deadline = transport.now_ms() + cfg.auth_timeout_ms as i64;
            while transport.now_ms() < attempt_deadline {
                let rem = (attempt_deadline - transport.now_ms()).max(0) as u32;
                if rem == 0 {
                    break;
                }
                let e3 = match transport.recv(rem).await {
                    Ok(data) => data,
                    Err(e) => {
                        if transport.is_closed() {
                            return Err(e);
                        }
                        on_event(HandshakeEvent::Log {
                            level: LogLevel::Warn,
                            msg: format!("AUTH: no reply with {label} (attempt {attempt}/{max_tries})"),
                        });
                        break;
                    }
                };
                let (p3, rc3) = crypto.decrypt(&e3);
                last_rc = Some(rc3);
                let mac_status = if rc3 == 0 { "pass" } else { "fail" };
                let cls3 = classify_rx_frame(
                    &e3,
                    &p3,
                    rc3,
                    Some(&auth_enc),
                    Some(&auth_frame),
                    Some(CMD_AUTH),
                    Some(ble),
                    has_stored_pwd,
                );
                on_event(HandshakeEvent::Frame {
                    dir: "RX",
                    label: "AUTH",
                    len: p3.len(),
                    rc: Some(rc3),
                    hex: bytes_to_hex_space(&p3),
                });
                on_event(HandshakeEvent::Log {
                    level: if cls3.kind == RxKind::Ok { LogLevel::Info } else { LogLevel::Warn },
                    msg: format!(
                        "RX AUTH [{label}] ({}B wire, {}B plain, decrypt_rc={rc3}, mac={mac_status}, rxCtr={:?}, {}): {}",
                        e3.len(),
                        p3.len(),
                        cls3.rx_ctr,
                        cls3.kind.as_str(),
                        cls3.note
                    ),
                });
                if rc3 != 0 {
                    continue;
                }
                if let Some(parsed) = cls3.parsed {
                    if parsed.cmd == CMD_AUTH {
                        resp3 = Some(parsed);
                        break 'plan;
                    }
                }
            }
        }
    }

    let Some(final_auth) = resp3 else {
        return Err(HandshakeError::AuthFailed {
            used_stored_password,
            mac_mismatch: last_rc == Some(1),
            detail: "no valid response from scooter".into(),
        });
    };
    if final_auth.index != 1 {
        return Err(HandshakeError::AuthRejected {
            used_stored_password,
            index: final_auth.index,
        });
    }

    crypto.set_key(Some(&password), Some(&auth));
    on_event(HandshakeEvent::Log {
        level: LogLevel::Ok,
        msg: "STATE: AUTH -> COMM (authenticated)".into(),
    });

    Ok(HandshakeResult {
        password,
        auth,
        sn,
        sn_str,
        has_stored_pwd,
        used_stored_password,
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
    })
}
