// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0
// Added in this fork for non-local disk backends. See NOTICE.

//! iSCSI initiator backend.
//!
//! Provides [`IscsiDisk`], a `DiskFile` whose data lives in a remote
//! iSCSI logical unit:
//!
//! - `uri` - iSCSI URI parsing
//! - `pdu` - PDU definitions
//! - `login` - Normal session login and parameter negotiation
//! - `session` - full feature phase state shared by the engines
//! - `scsi` - SCSI commands, parameter data and sense data
//! - `conn` - connection setup and blocking commands
//! - `request` - splitting of block requests into SCSI commands
//! - `engine_sync` / `engine_uring` - I/O engines
//!
//! Each virtio queue has its own session, owned by the engine of that
//! queue, so there is no state shared between threads. SYNCHRONIZE CACHE
//! applies to the whole logical unit, so a flush on one session covers
//! writes made on the others. Every session uses a random ISID, so that
//! sessions of the same initiator name, such as those of a migration
//! destination, never replace each other. The session opened by
//! [`IscsiDisk::open`] is handed to the first engine.

mod conn;
mod engine_sync;
#[cfg(feature = "io_uring")]
mod engine_uring;
mod login;
mod pdu;
mod request;
mod scsi;
mod session;
mod uri;

use std::io;
use std::sync::Mutex;

use log::{info, warn};
use thiserror::Error;

use self::conn::IscsiConn;
pub use self::conn::{IscsiConnectError, IscsiSocketOptions, IscsiTcpKeepalive};
use self::engine_sync::IscsiSync;
pub use self::login::IscsiLoginError;
use self::request::LuLimits;
use self::scsi::{BlockLimits, Capacity, ScsiStatus};
pub use self::uri::{IscsiUri, IscsiUriError};
#[cfg(feature = "io_uring")]
use crate::async_io::DiskFileError;
use crate::async_io::{AsyncIo, BorrowedDiskFd};
use crate::error::{BlockError, BlockErrorKind, BlockResult};
use crate::{DiskTopology, disk_file};

/// Largest length of an iSCSI name (RFC 7143, section 4.2.7.1).
pub const MAX_ISCSI_NAME_LENGTH: usize = 223;

/// WRITE SAME length used when the target reports no limit, in blocks.
/// This is the default of the Linux SCSI disk driver.
const DEFAULT_MAX_WRITE_SAME_BLOCKS: u32 = 0x7f_ffff;

/// Number of times a probe command is re-issued after a unit attention.
const PROBE_RETRIES: usize = 6;

#[derive(Error, Debug)]
pub enum IscsiError {
    #[error("Invalid iSCSI URI")]
    Uri(#[source] IscsiUriError),
    #[error("Failed to connect to iSCSI LU")]
    Connect(#[source] IscsiConnectError),
    #[error("iSCSI command {0} failed")]
    Command(&'static str, #[source] io::Error),
    #[error("iSCSI command {0} failed with {1}")]
    Status(&'static str, String),
    #[error("iSCSI LU {0} is not a disk: peripheral qualifier {1}, device type {2:#04x}")]
    NotADisk(String, u8, u8),
    #[error("iSCSI LU {0} has an unsupported block size of {1} bytes")]
    BlockSize(String, u32),
    #[error("iSCSI LU {0} is write protected but the disk is not read-only")]
    ReadOnlyLu(String),
    #[error("iSCSI LU {0} changed: capacity or block size differ from the first session")]
    LuChanged(String),
    #[error("Resizing iSCSI disks is not supported")]
    ResizeUnsupported,
}

impl From<IscsiError> for BlockError {
    fn from(e: IscsiError) -> Self {
        let kind = match e {
            IscsiError::Uri(_) => BlockErrorKind::InvalidFormat,
            IscsiError::ResizeUnsupported => BlockErrorKind::UnsupportedFeature,
            _ => BlockErrorKind::Io,
        };
        BlockError::new(kind, e)
    }
}

/// Checks the syntax of an iSCSI name: `iqn.`, `eui.` or `naa.` prefix,
/// at most 223 bytes, and only characters allowed in iSCSI names.
pub fn check_iscsi_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    !name.is_empty()
        && name.len() <= MAX_ISCSI_NAME_LENGTH
        && ["iqn.", "eui.", "naa."]
            .iter()
            .any(|p| lower.starts_with(p) && lower.len() > p.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
}

/// Options for opening an iSCSI disk.
pub struct IscsiOpenOptions<'a> {
    pub uri: &'a str,
    pub initiator_name: &'a str,
    pub readonly: bool,
    pub use_io_uring: bool,
    pub socket: IscsiSocketOptions,
}

/// Geometry and capabilities of the logical unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LuInfo {
    capacity: Capacity,
    limits: LuLimits,
    optimal_transfer_blocks: u32,
    write_same: bool,
    write_protected: bool,
}

impl LuInfo {
    fn size(&self) -> u64 {
        self.capacity.blocks * self.capacity.block_size as u64
    }
}

/// Runs a probe command, re-issuing it after unit attentions.
fn query(
    conn: &mut IscsiConn,
    name: &'static str,
    cdb: &scsi::Cdb,
    length: u32,
) -> Result<(ScsiStatus, Vec<u8>), IscsiError> {
    for _ in 0..PROBE_RETRIES {
        let (status, data) = conn
            .query(cdb, length)
            .map_err(|e| IscsiError::Command(name, e))?;
        if !status.is_unit_attention() {
            return Ok((status, data));
        }
    }
    Err(IscsiError::Status(name, "repeated unit attentions".into()))
}

/// Like [`query`], failing unless the command succeeds.
fn query_good(
    conn: &mut IscsiConn,
    name: &'static str,
    cdb: &scsi::Cdb,
    length: u32,
) -> Result<Vec<u8>, IscsiError> {
    let (status, data) = query(conn, name, cdb, length)?;
    if !status.is_good() {
        return Err(IscsiError::Status(name, status.to_string()));
    }
    Ok(data)
}

fn read_capacity(conn: &mut IscsiConn, uri: &IscsiUri) -> Result<Capacity, IscsiError> {
    let data = query_good(
        conn,
        "READ CAPACITY (16)",
        &scsi::read_capacity_16(),
        scsi::READ_CAPACITY_16_LEN,
    )?;
    let capacity = Capacity::parse(&data)
        .ok_or_else(|| IscsiError::Status("READ CAPACITY (16)", "short parameter data".into()))?;
    if !capacity.block_size.is_power_of_two() || !(512..=65536).contains(&capacity.block_size) {
        return Err(IscsiError::BlockSize(uri.to_string(), capacity.block_size));
    }
    if capacity
        .blocks
        .checked_mul(capacity.block_size as u64)
        .is_none()
    {
        return Err(IscsiError::Status(
            "READ CAPACITY (16)",
            "capacity out of range".into(),
        ));
    }
    Ok(capacity)
}

/// Queries the logical unit addressed by `uri` over `conn`.
fn probe(conn: &mut IscsiConn, uri: &IscsiUri) -> Result<LuInfo, IscsiError> {
    query_good(conn, "TEST UNIT READY", &scsi::test_unit_ready(), 0)?;

    let inquiry = query_good(
        conn,
        "INQUIRY",
        &scsi::inquiry(None, scsi::PROBE_ALLOC_LEN),
        scsi::PROBE_ALLOC_LEN as u32,
    )?;
    match scsi::inquiry_device(&inquiry) {
        Some((0, 0)) => {}
        Some((qualifier, device_type)) => {
            return Err(IscsiError::NotADisk(
                uri.to_string(),
                qualifier,
                device_type,
            ));
        }
        None => return Err(IscsiError::Status("INQUIRY", "no data".into())),
    }

    let capacity = read_capacity(conn, uri)?;

    // Optional pages: a target that fails these is used without them.
    let vpd = |conn: &mut IscsiConn, page| -> Result<Option<Vec<u8>>, IscsiError> {
        let (status, data) = query(
            conn,
            "INQUIRY",
            &scsi::inquiry(Some(page), scsi::PROBE_ALLOC_LEN),
            scsi::PROBE_ALLOC_LEN as u32,
        )?;
        Ok(status.is_good().then_some(data))
    };
    let pages = vpd(conn, scsi::VPD_SUPPORTED_PAGES)?
        .map(|d| scsi::supported_vpd_pages(&d))
        .unwrap_or_default();
    let block_limits = if pages.contains(&scsi::VPD_BLOCK_LIMITS) {
        vpd(conn, scsi::VPD_BLOCK_LIMITS)?
            .map(|d| BlockLimits::parse(&d))
            .unwrap_or_default()
    } else {
        BlockLimits::default()
    };
    let write_same = pages.contains(&scsi::VPD_LOGICAL_BLOCK_PROVISIONING)
        && vpd(conn, scsi::VPD_LOGICAL_BLOCK_PROVISIONING)?
            .is_some_and(|d| scsi::lbp_write_same_16(&d));

    let (status, mode) = query(
        conn,
        "MODE SENSE (6)",
        &scsi::mode_sense_6(scsi::PROBE_ALLOC_LEN as u8),
        scsi::PROBE_ALLOC_LEN as u32,
    )?;
    let write_protected = status.is_good() && scsi::mode_sense_write_protected(&mode);
    if !status.is_good() {
        warn!("iSCSI MODE SENSE (6) failed with {status}, assuming the LU is writable");
    }

    let bs = capacity.block_size;
    let params = conn.session().params();
    let mut max_data_blocks = params.max_burst_length / bs;
    if block_limits.max_transfer_blocks != 0 {
        max_data_blocks = max_data_blocks.min(block_limits.max_transfer_blocks);
    }
    let max_write_same_blocks = match block_limits.max_write_same_blocks {
        0 => DEFAULT_MAX_WRITE_SAME_BLOCKS,
        n => n.min(u32::MAX as u64) as u32,
    };

    Ok(LuInfo {
        capacity,
        limits: LuLimits {
            block_size: bs,
            max_data_blocks: max_data_blocks.max(1),
            max_write_same_blocks,
        },
        optimal_transfer_blocks: block_limits.optimal_transfer_blocks,
        write_same,
        write_protected,
    })
}

/// DiskFile for an iSCSI logical unit.
#[derive(Debug)]
pub struct IscsiDisk {
    uri: IscsiUri,
    initiator_name: String,
    socket: IscsiSocketOptions,
    info: LuInfo,
    use_io_uring: bool,
    /// Session opened at open time, consumed by the first engine.
    probe: Mutex<Option<IscsiConn>>,
}

impl IscsiDisk {
    /// Logs in to the logical unit, queries it and validates it against
    /// the requested access mode.
    pub fn open(options: &IscsiOpenOptions<'_>) -> BlockResult<Self> {
        let uri: IscsiUri = options.uri.parse().map_err(IscsiError::Uri)?;
        let mut conn = IscsiConn::connect(&uri, options.initiator_name, &options.socket)
            .map_err(IscsiError::Connect)?;
        let info = probe(&mut conn, &uri)?;
        info!("Connected to iSCSI LU {uri}: {info:?}");

        if !options.readonly && info.write_protected {
            return Err(IscsiError::ReadOnlyLu(uri.to_string()).into());
        }

        Ok(Self {
            uri,
            initiator_name: options.initiator_name.to_string(),
            socket: options.socket,
            info,
            use_io_uring: options.use_io_uring,
            probe: Mutex::new(Some(conn)),
        })
    }

    /// Returns the probe session or, when the device is activated again
    /// (e.g. after a guest reset), logs in a new one.
    fn take_connection(&self) -> BlockResult<IscsiConn> {
        if let Some(conn) = self.probe.lock().unwrap().take() {
            return Ok(conn);
        }
        let mut conn = IscsiConn::connect(&self.uri, &self.initiator_name, &self.socket)
            .map_err(IscsiError::Connect)?;
        if read_capacity(&mut conn, &self.uri)? != self.info.capacity {
            return Err(IscsiError::LuChanged(self.uri.to_string()).into());
        }
        Ok(conn)
    }
}

impl disk_file::DiskSize for IscsiDisk {
    fn logical_size(&self) -> BlockResult<u64> {
        Ok(self.info.size())
    }
}

impl disk_file::PhysicalSize for IscsiDisk {
    fn physical_size(&self) -> BlockResult<u64> {
        Ok(self.info.size())
    }
}

impl disk_file::DiskFd for IscsiDisk {
    /// iSCSI disks have no local file.
    fn fd(&self) -> Result<BorrowedDiskFd<'_>, disk_file::DiskFdError> {
        Err(disk_file::DiskFdError::Unsupported)
    }
}

impl disk_file::Geometry for IscsiDisk {
    fn topology(&self) -> DiskTopology {
        let logical = self.info.capacity.block_size as u64;
        let physical = logical << self.info.capacity.physical_exponent.min(16);
        DiskTopology {
            logical_block_size: logical,
            physical_block_size: physical,
            minimum_io_size: logical,
            optimal_io_size: (self.info.optimal_transfer_blocks as u64 * logical).max(logical),
        }
    }
}

impl disk_file::SparseCapable for IscsiDisk {
    fn supports_sparse_operations(&self) -> bool {
        self.info.write_same
    }
}

impl disk_file::Resizable for IscsiDisk {
    fn resize(&mut self, _size: u64) -> BlockResult<()> {
        Err(IscsiError::ResizeUnsupported.into())
    }
}

/// Writes are only made durable by guest flush requests, as for raw
/// files.
impl disk_file::MetadataSync for IscsiDisk {}

impl disk_file::DiskFile for IscsiDisk {}

impl disk_file::AsyncDiskFile for IscsiDisk {
    fn try_clone(&self) -> BlockResult<Box<dyn disk_file::AsyncDiskFile>> {
        Ok(Box::new(IscsiDisk {
            uri: self.uri.clone(),
            initiator_name: self.initiator_name.clone(),
            socket: self.socket,
            info: self.info,
            use_io_uring: self.use_io_uring,
            probe: Mutex::new(None),
        }))
    }

    fn create_async_io(&self, _ring_depth: u32) -> BlockResult<Box<dyn AsyncIo>> {
        let conn = self.take_connection()?;

        #[cfg(feature = "io_uring")]
        if self.use_io_uring {
            return Ok(Box::new(
                engine_uring::IscsiUring::new(conn, self.info.limits, self.info.size()).map_err(
                    |e| BlockError::new(BlockErrorKind::Io, DiskFileError::NewAsyncIo(e)),
                )?,
            ));
        }

        Ok(Box::new(IscsiSync::new(
            conn,
            self.info.limits,
            self.info.size(),
        )))
    }
}

/// Returns true when the io_uring iSCSI engine can be used with `socket`.
#[cfg(feature = "io_uring")]
pub(crate) fn io_uring_supported(socket: &IscsiSocketOptions) -> bool {
    engine_uring::supported(socket.socket_timeout.is_some())
}

#[cfg(test)]
mod tests;
