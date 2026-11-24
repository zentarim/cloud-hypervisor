// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0
// Added in this fork for non-local disk backends. See NOTICE.

//! iSCSI URI parsing.
//!
//! Supports the subset of the libiscsi URI syntax that carries no
//! credentials and no options:
//!
//! - `iscsi://host[:port]/<target-name>[/<lun>]`
//!
//! Credentials are refused because the URI shows up in logs, snapshots
//! and the API.

use std::fmt;
use std::str::{self, FromStr};

use thiserror::Error;

/// Default iSCSI TCP port.
pub(crate) const ISCSI_DEFAULT_PORT: u16 = 3260;

/// Largest LUN that the single level LUN formats used here can address.
const MAX_LUN: u16 = 0x3fff;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum IscsiUriError {
    #[error("Unsupported iSCSI URI scheme \"{0}\"")]
    UnsupportedScheme(String),
    #[error("Invalid iSCSI URI: {0}")]
    Invalid(&'static str),
    #[error("Invalid port \"{0}\" in iSCSI URI")]
    InvalidPort(String),
    #[error("Invalid LUN \"{0}\" in iSCSI URI")]
    InvalidLun(String),
    #[error("Credentials are not supported in iSCSI URIs")]
    Credentials,
    #[error("Query parameters are not supported in iSCSI URIs")]
    Query,
}

/// Parsed iSCSI URI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IscsiUri {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) target: String,
    pub(crate) lun: u16,
}

impl IscsiUri {
    /// Returns the 8-byte SAM LUN field addressing this URI's LUN.
    ///
    /// LUNs below 256 use the peripheral device addressing method, larger
    /// ones the flat space addressing method, like libiscsi.
    pub(crate) fn lun_field(&self) -> [u8; 8] {
        let mut lun = [0u8; 8];
        if self.lun < 256 {
            lun[1] = self.lun as u8;
        } else {
            lun[0] = 0x40 | (self.lun >> 8) as u8;
            lun[1] = self.lun as u8;
        }
        lun
    }
}

impl fmt::Display for IscsiUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "iscsi://[{}]:{}", self.host, self.port)?;
        } else {
            write!(f, "iscsi://{}:{}", self.host, self.port)?;
        }
        write!(f, "/{}/{}", self.target, self.lun)
    }
}

fn percent_decode(s: &str) -> Result<String, IscsiUriError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes
                .get(i + 1..i + 3)
                .and_then(|h| str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or(IscsiUriError::Invalid("bad percent encoding"))?;
            out.push(hex);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| IscsiUriError::Invalid("target name is not UTF-8"))
}

/// Parses `host[:port]` or `[ipv6][:port]`.
pub(crate) fn parse_host_port(
    authority: &str,
    default_port: u16,
) -> Result<(String, u16), IscsiUriError> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, rest) = rest
            .split_once(']')
            .ok_or(IscsiUriError::Invalid("unterminated IPv6 address"))?;
        let port = match rest {
            "" => None,
            p => Some(
                p.strip_prefix(':')
                    .ok_or(IscsiUriError::Invalid("garbage after IPv6 address"))?,
            ),
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };

    if host.is_empty() {
        return Err(IscsiUriError::Invalid("missing host"));
    }
    let port = match port {
        None | Some("") => default_port,
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| IscsiUriError::InvalidPort(p.to_string()))?,
    };
    Ok((host.to_string(), port))
}

impl FromStr for IscsiUri {
    type Err = IscsiUriError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (scheme, rest) = s
            .split_once("://")
            .ok_or(IscsiUriError::Invalid("missing scheme"))?;
        let scheme = scheme.to_ascii_lowercase();
        if scheme != "iscsi" {
            return Err(IscsiUriError::UnsupportedScheme(scheme));
        }
        if rest.contains('?') {
            return Err(IscsiUriError::Query);
        }
        if rest.contains('#') {
            return Err(IscsiUriError::Invalid("fragments are not supported"));
        }

        let (authority, path) = rest
            .split_once('/')
            .ok_or(IscsiUriError::Invalid("missing target name"))?;
        if authority.contains('@') {
            return Err(IscsiUriError::Credentials);
        }
        let (host, port) = parse_host_port(authority, ISCSI_DEFAULT_PORT)?;

        let (target, lun) = match path.split_once('/') {
            Some((target, lun)) => (target, Some(lun)),
            None => (path, None),
        };
        let target = percent_decode(target)?;
        if target.is_empty() {
            return Err(IscsiUriError::Invalid("missing target name"));
        }
        let lun = match lun {
            None => 0,
            Some(l) => l
                .parse::<u16>()
                .ok()
                .filter(|l| *l <= MAX_LUN)
                .ok_or_else(|| IscsiUriError::InvalidLun(l.to_string()))?,
        };

        Ok(IscsiUri {
            host,
            port,
            target,
            lun,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uri(host: &str, port: u16, target: &str, lun: u16) -> IscsiUri {
        IscsiUri {
            host: host.to_string(),
            port,
            target: target.to_string(),
            lun,
        }
    }

    #[test]
    fn parse_valid() {
        let cases = [
            (
                "iscsi://10.0.0.5/iqn.2026-01.com.example:tgt",
                uri("10.0.0.5", 3260, "iqn.2026-01.com.example:tgt", 0),
            ),
            (
                "iscsi://host:3261/iqn.2026-01.com.example:tgt/3",
                uri("host", 3261, "iqn.2026-01.com.example:tgt", 3),
            ),
            (
                "ISCSI://[fd00::1]:3262/iqn.x:y/300",
                uri("fd00::1", 3262, "iqn.x:y", 300),
            ),
            (
                "iscsi://[fd00::1]/iqn.x%3Ay/0",
                uri("fd00::1", 3260, "iqn.x:y", 0),
            ),
        ];
        for (s, expected) in cases {
            assert_eq!(s.parse::<IscsiUri>().unwrap(), expected, "{s}");
        }
    }

    #[test]
    fn parse_invalid() {
        let cases = [
            (
                "nbd://host/x",
                IscsiUriError::UnsupportedScheme("nbd".into()),
            ),
            (
                "iser://host/x",
                IscsiUriError::UnsupportedScheme("iser".into()),
            ),
            ("iscsi://user%pw@host/x/0", IscsiUriError::Credentials),
            ("iscsi://user@host/x/0", IscsiUriError::Credentials),
            (
                "iscsi://host/x/0?header_digest=crc32c",
                IscsiUriError::Query,
            ),
            (
                "iscsi://host",
                IscsiUriError::Invalid("missing target name"),
            ),
            (
                "iscsi://host/",
                IscsiUriError::Invalid("missing target name"),
            ),
            ("iscsi:///x/0", IscsiUriError::Invalid("missing host")),
            ("iscsi://host:0/x", IscsiUriError::InvalidPort("0".into())),
            (
                "iscsi://host:http/x",
                IscsiUriError::InvalidPort("http".into()),
            ),
            (
                "iscsi://host/x/16384",
                IscsiUriError::InvalidLun("16384".into()),
            ),
            ("iscsi://host/x/a", IscsiUriError::InvalidLun("a".into())),
            (
                "iscsi://host/x/1/2",
                IscsiUriError::InvalidLun("1/2".into()),
            ),
            (
                "iscsi://[fd00::1/x",
                IscsiUriError::Invalid("unterminated IPv6 address"),
            ),
            ("host/x", IscsiUriError::Invalid("missing scheme")),
        ];
        for (s, expected) in cases {
            assert_eq!(s.parse::<IscsiUri>().unwrap_err(), expected, "{s}");
        }
    }

    #[test]
    fn display_round_trips() {
        for s in [
            "iscsi://10.0.0.5:3260/iqn.2026-01.com.example:tgt/1",
            "iscsi://[fd00::1]:3260/iqn.x:y/0",
        ] {
            let uri: IscsiUri = s.parse().unwrap();
            assert_eq!(uri.to_string(), s);
            assert_eq!(uri.to_string().parse::<IscsiUri>().unwrap(), uri);
        }
    }

    #[test]
    fn lun_encoding() {
        assert_eq!(uri("h", 1, "t", 5).lun_field(), [0, 5, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            uri("h", 1, "t", 0x123).lun_field(),
            [0x41, 0x23, 0, 0, 0, 0, 0, 0]
        );
    }
}
