// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0
// Added in this fork for non-local disk backends. See NOTICE.

//! Login of a Normal session (RFC 7143, sections 6 and 13).
//!
//! The initiator offers AuthMethod=None, no digests, a single connection,
//! ErrorRecoveryLevel=0, InitialR2T=Yes and ImmediateData=Yes, and
//! accepts the outcome the target negotiates within those offers.

use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::str;

use thiserror::Error;

use super::pdu::*;
use super::uri::parse_host_port;

/// MaxRecvDataSegmentLength declared by the initiator.
pub(crate) const INITIATOR_MAX_RECV_DATA_SEGMENT_LENGTH: u32 = 256 * 1024;
/// MaxBurstLength and FirstBurstLength offered by the initiator.
const INITIATOR_BURST_LENGTH: u32 = 256 * 1024;
/// Default of MaxRecvDataSegmentLength when the target declares none.
const DEFAULT_MAX_RECV_DATA_SEGMENT_LENGTH: u32 = 8192;
/// Default of FirstBurstLength.
const DEFAULT_FIRST_BURST_LENGTH: u32 = 65536;
/// Default of MaxBurstLength.
const DEFAULT_MAX_BURST_LENGTH: u32 = 262144;
/// Largest data segment length accepted from the target during login.
const MAX_LOGIN_DATA: usize = 64 * 1024;
/// Bound on the number of Login Requests of one login.
const MAX_LOGIN_ROUNDS: usize = 16;
/// Initiator Task Tag used for the Login Requests.
const LOGIN_ITT: u32 = 0;

/// Keys sent by the target that only declare a value.
const DECLARATIVE_KEYS: &[&str] = &[
    "MaxRecvDataSegmentLength",
    "TargetAlias",
    "TargetAddress",
    "TargetPortalGroupTag",
];

#[derive(Error, Debug)]
pub enum IscsiLoginError {
    #[error("Login I/O failed")]
    Io(#[source] io::Error),
    #[error("Login protocol error: {0}")]
    Protocol(String),
    #[error("Login rejected: {0}")]
    Status(String),
    #[error("Target requires authentication, which is not supported")]
    AuthRequired,
    #[error("Target requires {0} digests, which are not supported")]
    DigestRequired(String),
    #[error("Target redirected the login more than once")]
    TooManyRedirects,
    #[error("Invalid redirect target address \"{0}\"")]
    BadRedirect(String),
}

impl From<io::Error> for IscsiLoginError {
    fn from(e: io::Error) -> Self {
        IscsiLoginError::Io(e)
    }
}

fn protocol(msg: impl Into<String>) -> IscsiLoginError {
    IscsiLoginError::Protocol(msg.into())
}

/// Negotiated operational parameters of a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SessionParams {
    pub immediate_data: bool,
    pub first_burst_length: u32,
    pub max_burst_length: u32,
    /// Largest data segment the target accepts.
    pub target_max_recv_data_segment_length: u32,
}

/// Session state at the start of the full feature phase.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LoggedIn {
    pub params: SessionParams,
    pub cmd_sn: u32,
    pub exp_stat_sn: u32,
    pub exp_cmd_sn: u32,
    pub max_cmd_sn: u32,
}

/// Result of a login attempt.
#[derive(Debug)]
pub(crate) enum LoginOutcome {
    LoggedIn(LoggedIn),
    /// The target asked to log in at another address instead.
    Redirect {
        host: String,
        port: u16,
    },
}

/// Sends a PDU made of `bhs` and `data`, padded.
pub(crate) fn send_pdu<S: Write>(s: &mut S, bhs: &Bhs, data: &[u8]) -> io::Result<()> {
    let mut buf = Vec::with_capacity(BHS_LEN + data.len() + 3);
    buf.extend_from_slice(bhs);
    buf.extend_from_slice(data);
    buf.resize(buf.len() + pad_len(data.len()), 0);
    s.write_all(&buf)
}

/// Receives a whole PDU, skipping its AHS, with a data segment of at
/// most `max_data` bytes.
pub(crate) fn recv_pdu<S: Read>(s: &mut S, max_data: usize) -> io::Result<(Header, Vec<u8>)> {
    let mut bhs = [0u8; BHS_LEN];
    s.read_exact(&mut bhs)?;
    let header = Header(bhs);
    let len = header.data_len();
    if len > max_data {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("iSCSI data segment of {len} bytes exceeds {max_data}"),
        ));
    }
    let mut data = vec![0u8; header.ahs_len() + len + pad_len(len)];
    s.read_exact(&mut data)?;
    data.drain(..header.ahs_len());
    data.truncate(len);
    Ok((header, data))
}

/// Encodes `key=value` pairs as login text.
fn encode_keys(keys: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, v) in keys {
        out.extend_from_slice(k.as_bytes());
        out.push(b'=');
        out.extend_from_slice(v.as_bytes());
        out.push(0);
    }
    out
}

/// Decodes login text into `key=value` pairs.
fn decode_keys(data: &[u8]) -> Result<Vec<(String, String)>, IscsiLoginError> {
    data.split(|b| *b == 0)
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let kv = str::from_utf8(kv).map_err(|_| protocol("login text is not UTF-8"))?;
            let (k, v) = kv
                .split_once('=')
                .ok_or_else(|| protocol(format!("malformed login key \"{kv}\"")))?;
            Ok((k.to_string(), v.to_string()))
        })
        .collect()
}

fn parse_number(key: &str, value: &str) -> Result<u32, IscsiLoginError> {
    value
        .parse::<u32>()
        .map_err(|_| protocol(format!("invalid value \"{value}\" for {key}")))
}

fn status_message(class: u8, detail: u8) -> String {
    let what = match (class, detail) {
        (2, 0x00) => "initiator error",
        (2, 0x01) => "authentication failure",
        (2, 0x02) => "authorization failure",
        (2, 0x03) => "target not found",
        (2, 0x04) => "target removed",
        (2, 0x05) => "unsupported version",
        (2, 0x06) => "too many connections",
        (2, 0x07) => "missing parameter",
        (2, 0x08) => "cannot include in session",
        (2, 0x09) => "session type not supported",
        (2, 0x0a) => "session does not exist",
        (2, 0x0b) => "invalid request during login",
        (3, 0x00) => "target error",
        (3, 0x01) => "service unavailable",
        (3, 0x02) => "out of resources",
        _ => "unknown status",
    };
    format!("{what} (status class {class:#04x}, detail {detail:#04x})")
}

/// Parses a `TargetAddress` value: `host[:port][,tpgt]`.
fn parse_target_address(value: &str) -> Result<(String, u16), IscsiLoginError> {
    let address = value.split_once(',').map_or(value, |(a, _)| a);
    parse_host_port(address, super::uri::ISCSI_DEFAULT_PORT)
        .map_err(|_| IscsiLoginError::BadRedirect(value.to_string()))
}

/// Operational keys offered by the initiator.
fn operational_offers() -> Vec<(String, String)> {
    [
        ("HeaderDigest", "None".to_string()),
        ("DataDigest", "None".to_string()),
        ("MaxConnections", "1".to_string()),
        ("InitialR2T", "Yes".to_string()),
        ("ImmediateData", "Yes".to_string()),
        (
            "MaxRecvDataSegmentLength",
            INITIATOR_MAX_RECV_DATA_SEGMENT_LENGTH.to_string(),
        ),
        ("MaxBurstLength", INITIATOR_BURST_LENGTH.to_string()),
        ("FirstBurstLength", INITIATOR_BURST_LENGTH.to_string()),
        ("DefaultTime2Wait", "2".to_string()),
        ("DefaultTime2Retain", "0".to_string()),
        ("MaxOutstandingR2T", "1".to_string()),
        ("DataPDUInOrder", "Yes".to_string()),
        ("DataSequenceInOrder", "Yes".to_string()),
        ("ErrorRecoveryLevel", "0".to_string()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}

/// Applies the target's answers and declarations to the negotiated
/// parameters. Returns the replies to keys the target offered on its own.
fn apply_keys(
    keys: &[(String, String)],
    offered: &HashSet<String>,
    params: &mut SessionParams,
) -> Result<Vec<(String, String)>, IscsiLoginError> {
    let mut replies = Vec::new();
    for (key, value) in keys {
        match key.as_str() {
            "AuthMethod" => {
                if value != "None" {
                    return Err(IscsiLoginError::AuthRequired);
                }
            }
            "HeaderDigest" | "DataDigest" => {
                if value != "None" {
                    return Err(IscsiLoginError::DigestRequired(
                        key.trim_end_matches("Digest").to_ascii_lowercase(),
                    ));
                }
            }
            // A Yes result needs both sides to say Yes.
            "ImmediateData" => params.immediate_data = value == "Yes",
            "MaxRecvDataSegmentLength" => {
                let v = parse_number(key, value)?;
                if !(512..1 << 24).contains(&v) {
                    return Err(protocol(format!("invalid {key} {v}")));
                }
                params.target_max_recv_data_segment_length = v;
            }
            "MaxBurstLength" | "FirstBurstLength" => {
                if !offered.contains(key) {
                    replies.push((key.clone(), INITIATOR_BURST_LENGTH.to_string()));
                }
                let v = parse_number(key, value)?.min(INITIATOR_BURST_LENGTH);
                if v < 512 {
                    return Err(protocol(format!("invalid {key} {v}")));
                }
                if key == "MaxBurstLength" {
                    params.max_burst_length = v;
                } else {
                    params.first_burst_length = v;
                }
            }
            "MaxConnections" | "ErrorRecoveryLevel" | "MaxOutstandingR2T" => {
                // These results are the minimum of both offers, which are
                // already the smallest useful values.
                parse_number(key, value)?;
            }
            _ if offered.contains(key) || DECLARATIVE_KEYS.contains(&key.as_str()) => {}
            // InitialR2T, DataPDUInOrder and DataSequenceInOrder were
            // offered as Yes, which wins.
            _ => replies.push((key.clone(), "NotUnderstood".to_string())),
        }
    }
    Ok(replies)
}

/// Receives one login response, sending empty requests while the target
/// continues its text.
fn recv_response<S: Read + Write>(
    s: &mut S,
    request: &LoginRequestPdu,
    exp_stat_sn: &mut u32,
) -> Result<(Header, Vec<u8>), IscsiLoginError> {
    let mut text = Vec::new();
    loop {
        let (header, data) = recv_pdu(s, MAX_LOGIN_DATA)?;
        if header.opcode() != OP_LOGIN_RSP {
            return Err(protocol(format!(
                "unexpected opcode {:#04x} during login",
                header.opcode()
            )));
        }
        if header.itt() != LOGIN_ITT {
            return Err(protocol("login response with a foreign task tag"));
        }
        *exp_stat_sn = header.stat_sn().wrapping_add(1);
        let class = (header.word36() >> 24) as u8;
        if class != 0 {
            return Ok((header, data));
        }
        text.extend_from_slice(&data);
        if text.len() > MAX_LOGIN_DATA {
            return Err(protocol("login response text too long"));
        }
        if header.flags() & LOGIN_CONTINUE == 0 {
            return Ok((header, text));
        }
        // Ask for the rest of the text.
        let more = LoginRequestPdu {
            transit: false,
            continue_: false,
            data_len: 0,
            exp_stat_sn: *exp_stat_sn,
            ..*request
        };
        send_pdu(s, &more.encode(), &[])?;
    }
}

/// Logs a Normal session in over `s`.
pub(crate) fn login<S: Read + Write>(
    s: &mut S,
    initiator_name: &str,
    target_name: &str,
    isid: [u8; 6],
) -> Result<LoginOutcome, IscsiLoginError> {
    let cmd_sn = 1;
    let mut exp_stat_sn = 0;
    let mut stage = STAGE_SECURITY;
    let mut keys: Vec<(String, String)> = vec![
        ("InitiatorName".into(), initiator_name.into()),
        ("SessionType".into(), "Normal".into()),
        ("TargetName".into(), target_name.into()),
        ("AuthMethod".into(), "None".into()),
    ];
    let mut offered: HashSet<String> = keys.iter().map(|(k, _)| k.clone()).collect();
    let mut params = SessionParams {
        immediate_data: true,
        first_burst_length: DEFAULT_FIRST_BURST_LENGTH.min(INITIATOR_BURST_LENGTH),
        max_burst_length: DEFAULT_MAX_BURST_LENGTH.min(INITIATOR_BURST_LENGTH),
        target_max_recv_data_segment_length: DEFAULT_MAX_RECV_DATA_SEGMENT_LENGTH,
    };

    for _ in 0..MAX_LOGIN_ROUNDS {
        let nsg = if stage == STAGE_SECURITY {
            STAGE_OPERATIONAL
        } else {
            STAGE_FULL_FEATURE
        };
        let data = encode_keys(&keys);
        let request = LoginRequestPdu {
            transit: true,
            continue_: false,
            csg: stage,
            nsg,
            isid,
            itt: LOGIN_ITT,
            cmd_sn,
            exp_stat_sn,
            data_len: data.len() as u32,
        };
        send_pdu(s, &request.encode(), &data)?;

        let (header, text) = recv_response(s, &request, &mut exp_stat_sn)?;
        let class = (header.word36() >> 24) as u8;
        let detail = (header.word36() >> 16) as u8;
        match class {
            0 => {}
            1 => {
                let keys = decode_keys(&text)?;
                let address = keys
                    .iter()
                    .find(|(k, _)| k == "TargetAddress")
                    .map(|(_, v)| v.as_str())
                    .ok_or_else(|| protocol("redirect without TargetAddress"))?;
                let (host, port) = parse_target_address(address)?;
                return Ok(LoginOutcome::Redirect { host, port });
            }
            _ => return Err(IscsiLoginError::Status(status_message(class, detail))),
        }

        let response_keys = decode_keys(&text)?;
        keys = apply_keys(&response_keys, &offered, &mut params)?;

        let csg = (header.flags() >> 2) & 0x3;
        if csg != stage {
            return Err(protocol(format!(
                "login response for stage {csg} while in stage {stage}"
            )));
        }
        if header.flags() & LOGIN_TRANSIT != 0 {
            match header.flags() & 0x3 {
                STAGE_FULL_FEATURE => {
                    if !keys.is_empty() {
                        return Err(protocol("target left keys unanswered"));
                    }
                    if params.first_burst_length > params.max_burst_length {
                        return Err(protocol("FirstBurstLength exceeds MaxBurstLength"));
                    }
                    return Ok(LoginOutcome::LoggedIn(LoggedIn {
                        params,
                        cmd_sn,
                        exp_stat_sn,
                        exp_cmd_sn: header.exp_cmd_sn(),
                        max_cmd_sn: header.max_cmd_sn(),
                    }));
                }
                STAGE_OPERATIONAL if stage == STAGE_SECURITY => {
                    stage = STAGE_OPERATIONAL;
                    let offers = operational_offers();
                    offered.extend(offers.iter().map(|(k, _)| k.clone()));
                    keys.extend(offers);
                }
                nsg => return Err(protocol(format!("unexpected next stage {nsg}"))),
            }
        }
    }
    Err(protocol("login did not complete"))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;
    use std::io::Cursor;

    use super::*;

    /// Builds a Login Response PDU.
    pub(crate) fn login_response(
        transit: bool,
        csg: u8,
        nsg: u8,
        status: (u8, u8),
        stat_sn: u32,
        keys: &[(&str, &str)],
    ) -> Vec<u8> {
        let data = encode_keys(
            &keys
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<Vec<_>>(),
        );
        let mut b = [0u8; BHS_LEN];
        b[0] = OP_LOGIN_RSP;
        b[1] = (csg << 2) | if transit { LOGIN_TRANSIT | nsg } else { 0 };
        b[5..8].copy_from_slice(&(data.len() as u32).to_be_bytes()[1..]);
        b[14..16].copy_from_slice(&1u16.to_be_bytes());
        b[24..28].copy_from_slice(&stat_sn.to_be_bytes());
        b[28..32].copy_from_slice(&1u32.to_be_bytes());
        b[32..36].copy_from_slice(&64u32.to_be_bytes());
        b[36] = status.0;
        b[37] = status.1;
        let mut out = Vec::new();
        send_pdu(&mut out, &b, &data).unwrap();
        out
    }

    /// Answers of a typical target to the initiator's offers.
    pub(crate) fn target_answers(overrides: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut answers: Vec<(String, String)> = [
            ("HeaderDigest", "None"),
            ("DataDigest", "None"),
            ("MaxConnections", "1"),
            ("InitialR2T", "Yes"),
            ("ImmediateData", "Yes"),
            ("MaxRecvDataSegmentLength", "8192"),
            ("MaxBurstLength", "262144"),
            ("FirstBurstLength", "65536"),
            ("DefaultTime2Wait", "2"),
            ("DefaultTime2Retain", "0"),
            ("MaxOutstandingR2T", "1"),
            ("DataPDUInOrder", "Yes"),
            ("DataSequenceInOrder", "Yes"),
            ("ErrorRecoveryLevel", "0"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        for (k, v) in overrides {
            match answers.iter_mut().find(|(key, _)| key == k) {
                Some(entry) => entry.1 = v.to_string(),
                None => answers.push((k.to_string(), v.to_string())),
            }
        }
        answers
    }

    /// A scripted stream: reads come from `input`, writes are recorded.
    struct Script {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for Script {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Script {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn run(responses: &[Vec<u8>]) -> (Result<LoginOutcome, IscsiLoginError>, Vec<Bhs>) {
        let mut s = Script {
            input: Cursor::new(responses.concat()),
            output: Vec::new(),
        };
        let result = login(&mut s, "iqn.2026-01.com.example:init", "iqn.t:x", [0x80; 6]);
        let mut sent = Vec::new();
        let mut out = Cursor::new(s.output);
        while let Ok((h, _)) = recv_pdu(&mut out, 1 << 20) {
            sent.push(h.0);
        }
        (result, sent)
    }

    fn security_ok() -> Vec<u8> {
        login_response(
            true,
            STAGE_SECURITY,
            STAGE_OPERATIONAL,
            (0, 0),
            10,
            &[("AuthMethod", "None"), ("TargetPortalGroupTag", "1")],
        )
    }

    fn operational(keys: &[(String, String)]) -> Vec<u8> {
        let keys: Vec<(&str, &str)> = keys.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        login_response(
            true,
            STAGE_OPERATIONAL,
            STAGE_FULL_FEATURE,
            (0, 0),
            11,
            &keys,
        )
    }

    #[test]
    fn normal_login() {
        let (result, sent) = run(&[security_ok(), operational(&target_answers(&[]))]);
        let LoginOutcome::LoggedIn(l) = result.unwrap() else {
            panic!("expected login");
        };
        assert_eq!(
            l.params,
            SessionParams {
                immediate_data: true,
                first_burst_length: 65536,
                max_burst_length: 262144,
                target_max_recv_data_segment_length: 8192,
            }
        );
        assert_eq!(l.exp_stat_sn, 12);
        assert_eq!((l.exp_cmd_sn, l.max_cmd_sn), (1, 64));
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0][1], LOGIN_TRANSIT | STAGE_OPERATIONAL);
        assert_eq!(sent[1][1], LOGIN_TRANSIT | (1 << 2) | STAGE_FULL_FEATURE);
    }

    #[test]
    fn login_text_is_well_formed() {
        let mut s = Script {
            input: Cursor::new([security_ok(), operational(&target_answers(&[]))].concat()),
            output: Vec::new(),
        };
        login(&mut s, "iqn.i:x", "iqn.t:x", [0x80; 6]).unwrap();
        let mut out = Cursor::new(s.output);
        let (_, first) = recv_pdu(&mut out, 1 << 20).unwrap();
        let first: HashMap<_, _> = decode_keys(&first).unwrap().into_iter().collect();
        assert_eq!(first["InitiatorName"], "iqn.i:x");
        assert_eq!(first["TargetName"], "iqn.t:x");
        assert_eq!(first["SessionType"], "Normal");
        assert_eq!(first["AuthMethod"], "None");
        let (_, second) = recv_pdu(&mut out, 1 << 20).unwrap();
        let second: HashMap<_, _> = decode_keys(&second).unwrap().into_iter().collect();
        assert_eq!(second["HeaderDigest"], "None");
        assert_eq!(second["InitialR2T"], "Yes");
        assert_eq!(second["ErrorRecoveryLevel"], "0");
    }

    #[test]
    fn immediate_data_off_and_small_bursts() {
        let answers = target_answers(&[
            ("ImmediateData", "No"),
            ("MaxBurstLength", "16384"),
            ("FirstBurstLength", "4096"),
            ("MaxRecvDataSegmentLength", "1024"),
        ]);
        let (result, _) = run(&[security_ok(), operational(&answers)]);
        let LoginOutcome::LoggedIn(l) = result.unwrap() else {
            panic!("expected login");
        };
        assert!(!l.params.immediate_data);
        assert_eq!(l.params.max_burst_length, 16384);
        assert_eq!(l.params.first_burst_length, 4096);
        assert_eq!(l.params.target_max_recv_data_segment_length, 1024);
    }

    #[test]
    fn unknown_target_key_is_answered() {
        let mut answers = target_answers(&[]);
        answers.push(("X-com.example.Foo".into(), "1".into()));
        let ops = login_response(
            false,
            STAGE_OPERATIONAL,
            0,
            (0, 0),
            11,
            &answers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect::<Vec<_>>(),
        );
        let done = login_response(true, STAGE_OPERATIONAL, STAGE_FULL_FEATURE, (0, 0), 12, &[]);
        let (result, sent) = run(&[security_ok(), ops, done]);
        assert!(matches!(result.unwrap(), LoginOutcome::LoggedIn(_)));
        assert_eq!(sent.len(), 3);
    }

    #[test]
    fn continued_response_text() {
        let mut first = login_response(
            true,
            STAGE_SECURITY,
            STAGE_OPERATIONAL,
            (0, 0),
            10,
            &[("AuthMethod", "None")],
        );
        first[1] = LOGIN_CONTINUE;
        let second = login_response(
            true,
            STAGE_SECURITY,
            STAGE_OPERATIONAL,
            (0, 0),
            11,
            &[("TargetPortalGroupTag", "1")],
        );
        let (result, sent) = run(&[first, second, operational(&target_answers(&[]))]);
        assert!(matches!(result.unwrap(), LoginOutcome::LoggedIn(_)));
        // Login, request for the continued text, operational login.
        assert_eq!(sent.len(), 3);
        assert_eq!(Header(sent[1]).data_len(), 0);
    }

    #[test]
    fn auth_and_digest_required() {
        let chap = login_response(
            false,
            STAGE_SECURITY,
            0,
            (0, 0),
            10,
            &[("AuthMethod", "Reject")],
        );
        assert!(matches!(run(&[chap]).0, Err(IscsiLoginError::AuthRequired)));

        let answers = target_answers(&[("HeaderDigest", "CRC32C")]);
        assert!(matches!(
            run(&[security_ok(), operational(&answers)]).0,
            Err(IscsiLoginError::DigestRequired(d)) if d == "header"
        ));
    }

    #[test]
    fn failure_status() {
        let not_found = login_response(false, STAGE_SECURITY, 0, (2, 3), 10, &[]);
        match run(&[not_found]).0 {
            Err(IscsiLoginError::Status(msg)) => assert!(msg.contains("target not found")),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn redirect() {
        let moved = login_response(
            false,
            STAGE_SECURITY,
            0,
            (1, 1),
            10,
            &[("TargetAddress", "[fd00::2]:3261,1")],
        );
        match run(&[moved]).0.unwrap() {
            LoginOutcome::Redirect { host, port } => {
                assert_eq!((host.as_str(), port), ("fd00::2", 3261));
            }
            other => panic!("unexpected {other:?}"),
        }

        let bad = login_response(
            false,
            STAGE_SECURITY,
            0,
            (1, 2),
            10,
            &[("TargetAddress", ":x")],
        );
        assert!(matches!(
            run(&[bad]).0,
            Err(IscsiLoginError::BadRedirect(_))
        ));
    }

    #[test]
    fn truncated_response() {
        let mut ops = operational(&target_answers(&[]));
        ops.truncate(60);
        assert!(matches!(
            run(&[security_ok(), ops]).0,
            Err(IscsiLoginError::Io(_))
        ));
    }
}
