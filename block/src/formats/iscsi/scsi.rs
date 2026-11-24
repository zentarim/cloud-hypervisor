// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0
// Added in this fork for non-local disk backends. See NOTICE.

//! SCSI command descriptor blocks, parameter data and sense data for the
//! commands used by the iSCSI backend (SPC-4, SBC-4).

use std::fmt;

// Status codes (SAM).
pub(crate) const STATUS_GOOD: u8 = 0x00;
pub(crate) const STATUS_CHECK_CONDITION: u8 = 0x02;
pub(crate) const STATUS_BUSY: u8 = 0x08;
pub(crate) const STATUS_RESERVATION_CONFLICT: u8 = 0x18;
pub(crate) const STATUS_TASK_SET_FULL: u8 = 0x28;
pub(crate) const STATUS_TASK_ABORTED: u8 = 0x40;

// Sense keys (SPC).
pub(crate) const SENSE_NO_SENSE: u8 = 0x0;
pub(crate) const SENSE_RECOVERED_ERROR: u8 = 0x1;
pub(crate) const SENSE_NOT_READY: u8 = 0x2;
pub(crate) const SENSE_ILLEGAL_REQUEST: u8 = 0x5;
pub(crate) const SENSE_UNIT_ATTENTION: u8 = 0x6;
pub(crate) const SENSE_DATA_PROTECT: u8 = 0x7;
pub(crate) const SENSE_ABORTED_COMMAND: u8 = 0xb;

// VPD page codes.
pub(crate) const VPD_SUPPORTED_PAGES: u8 = 0x00;
pub(crate) const VPD_BLOCK_LIMITS: u8 = 0xb0;
pub(crate) const VPD_LOGICAL_BLOCK_PROVISIONING: u8 = 0xb2;

/// Allocation length used for INQUIRY, VPD and MODE SENSE data.
pub(crate) const PROBE_ALLOC_LEN: u16 = 255;
/// Length of the READ CAPACITY (16) parameter data.
pub(crate) const READ_CAPACITY_16_LEN: u32 = 32;

pub(crate) type Cdb = [u8; 16];

pub(crate) fn test_unit_ready() -> Cdb {
    [0; 16]
}

pub(crate) fn inquiry(vpd_page: Option<u8>, alloc_len: u16) -> Cdb {
    let mut cdb = [0u8; 16];
    cdb[0] = 0x12;
    if let Some(page) = vpd_page {
        cdb[1] = 0x01;
        cdb[2] = page;
    }
    cdb[3..5].copy_from_slice(&alloc_len.to_be_bytes());
    cdb
}

pub(crate) fn read_capacity_16() -> Cdb {
    let mut cdb = [0u8; 16];
    cdb[0] = 0x9e;
    cdb[1] = 0x10;
    cdb[10..14].copy_from_slice(&READ_CAPACITY_16_LEN.to_be_bytes());
    cdb
}

/// MODE SENSE (6) of all pages without block descriptors. Only the mode
/// parameter header is used.
pub(crate) fn mode_sense_6(alloc_len: u8) -> Cdb {
    let mut cdb = [0u8; 16];
    cdb[0] = 0x1a;
    cdb[1] = 0x08;
    cdb[2] = 0x3f;
    cdb[4] = alloc_len;
    cdb
}

fn rw_16(opcode: u8, lba: u64, blocks: u32) -> Cdb {
    let mut cdb = [0u8; 16];
    cdb[0] = opcode;
    cdb[2..10].copy_from_slice(&lba.to_be_bytes());
    cdb[10..14].copy_from_slice(&blocks.to_be_bytes());
    cdb
}

pub(crate) fn read_16(lba: u64, blocks: u32) -> Cdb {
    rw_16(0x88, lba, blocks)
}

pub(crate) fn write_16(lba: u64, blocks: u32) -> Cdb {
    rw_16(0x8a, lba, blocks)
}

/// WRITE SAME (16) of one logical block of data over `blocks` blocks.
///
/// `blocks` must not be 0: depending on the WSNZ bit, 0 may mean "to the
/// end of the medium".
pub(crate) fn write_same_16(lba: u64, blocks: u32, unmap: bool) -> Cdb {
    debug_assert!(blocks > 0);
    let mut cdb = rw_16(0x93, lba, blocks);
    if unmap {
        cdb[1] = 0x08;
    }
    cdb
}

/// SYNCHRONIZE CACHE (10) of the whole medium.
pub(crate) fn synchronize_cache_10() -> Cdb {
    let mut cdb = [0u8; 16];
    cdb[0] = 0x35;
    cdb
}

/// Sense key and additional sense code of a CHECK CONDITION.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sense {
    pub key: u8,
    pub asc: u8,
    pub ascq: u8,
}

impl fmt::Display for Sense {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "sense key {:#x}, ASC/ASCQ {:#04x}/{:#04x}",
            self.key, self.asc, self.ascq
        )
    }
}

impl Sense {
    /// Parses fixed or descriptor format sense data.
    pub(crate) fn parse(data: &[u8]) -> Option<Self> {
        let code = data.first()? & 0x7f;
        match code {
            0x70 | 0x71 => Some(Sense {
                key: data.get(2)? & 0x0f,
                asc: data.get(12).copied().unwrap_or(0),
                ascq: data.get(13).copied().unwrap_or(0),
            }),
            0x72 | 0x73 => Some(Sense {
                key: data.get(1)? & 0x0f,
                asc: data.get(2).copied().unwrap_or(0),
                ascq: data.get(3).copied().unwrap_or(0),
            }),
            _ => None,
        }
    }

    pub(crate) fn is_unit_attention(&self) -> bool {
        self.key == SENSE_UNIT_ATTENTION
    }

    /// Maps the sense data to a positive errno, like QEMU's
    /// `scsi_sense_to_errno()`.
    pub(crate) fn errno(&self) -> i32 {
        match self.key {
            SENSE_NO_SENSE | SENSE_RECOVERED_ERROR | SENSE_UNIT_ATTENTION => return libc::EAGAIN,
            SENSE_ABORTED_COMMAND => return libc::ECANCELED,
            SENSE_NOT_READY | SENSE_ILLEGAL_REQUEST | SENSE_DATA_PROTECT => {}
            _ => return libc::EIO,
        }
        match (self.asc, self.ascq) {
            // PARAMETER LIST LENGTH ERROR, INVALID OPERATION CODE,
            // INVALID FIELD IN CDB, INVALID FIELD IN PARAMETER LIST
            (0x1a, 0x00) | (0x20, 0x00) | (0x24, 0x00) | (0x26, 0x00) => libc::EINVAL,
            // LBA OUT OF RANGE, SPACE ALLOCATION FAILED WRITE PROTECT
            (0x21, 0x00) | (0x27, 0x07) => libc::ENOSPC,
            // LOGICAL UNIT NOT SUPPORTED
            (0x25, 0x00) => libc::ENOTSUP,
            // MEDIUM NOT PRESENT
            (0x3a, 0x00..=0x02) => libc::ENOMEDIUM,
            // WRITE PROTECTED
            (0x27, 0x00) => libc::EACCES,
            _ => libc::EIO,
        }
    }
}

/// Outcome of a SCSI command that reached the target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ScsiStatus {
    pub status: u8,
    pub sense: Option<Sense>,
}

impl ScsiStatus {
    #[cfg(test)]
    pub(crate) const GOOD: Self = ScsiStatus {
        status: STATUS_GOOD,
        sense: None,
    };

    pub(crate) fn is_good(&self) -> bool {
        self.status == STATUS_GOOD
    }

    /// True for a CHECK CONDITION reporting a unit attention.
    pub(crate) fn is_unit_attention(&self) -> bool {
        self.status == STATUS_CHECK_CONDITION && self.sense.is_some_and(|s| s.is_unit_attention())
    }

    /// Positive errno for a non-GOOD status.
    pub(crate) fn errno(&self) -> i32 {
        match self.status {
            STATUS_GOOD => 0,
            STATUS_CHECK_CONDITION => self.sense.map_or(libc::EIO, |s| s.errno()),
            STATUS_BUSY | STATUS_TASK_SET_FULL => libc::EBUSY,
            STATUS_RESERVATION_CONFLICT => libc::EBADE,
            STATUS_TASK_ABORTED => libc::ECANCELED,
            _ => libc::EIO,
        }
    }
}

impl fmt::Display for ScsiStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SCSI status {:#04x}", self.status)?;
        if let Some(sense) = &self.sense {
            write!(f, " ({sense})")?;
        }
        Ok(())
    }
}

fn be_u32(data: &[u8], at: usize) -> u32 {
    data.get(at..at + 4)
        .map_or(0, |b| u32::from_be_bytes(b.try_into().unwrap()))
}

fn be_u64(data: &[u8], at: usize) -> u64 {
    data.get(at..at + 8)
        .map_or(0, |b| u64::from_be_bytes(b.try_into().unwrap()))
}

/// Peripheral qualifier and device type from standard INQUIRY data.
pub(crate) fn inquiry_device(data: &[u8]) -> Option<(u8, u8)> {
    data.first().map(|b| (b >> 5, b & 0x1f))
}

/// Capacity of the logical unit (READ CAPACITY (16) parameter data).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Capacity {
    pub blocks: u64,
    pub block_size: u32,
    /// Logical blocks per physical block, as a power of two.
    pub physical_exponent: u8,
}

impl Capacity {
    pub(crate) fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 14 {
            return None;
        }
        Some(Capacity {
            blocks: be_u64(data, 0).checked_add(1)?,
            block_size: be_u32(data, 8),
            physical_exponent: data[13] & 0x0f,
        })
    }
}

/// Page codes listed by the Supported VPD Pages page.
pub(crate) fn supported_vpd_pages(data: &[u8]) -> Vec<u8> {
    if data.len() < 4 {
        return Vec::new();
    }
    let len = u16::from_be_bytes([data[2], data[3]]) as usize;
    data[4..].iter().take(len).copied().collect()
}

/// Fields used from the Block Limits VPD page; 0 means "no limit" or
/// "not reported".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct BlockLimits {
    pub max_transfer_blocks: u32,
    pub optimal_transfer_blocks: u32,
    pub max_write_same_blocks: u64,
}

impl BlockLimits {
    pub(crate) fn parse(data: &[u8]) -> Self {
        BlockLimits {
            max_transfer_blocks: be_u32(data, 8),
            optimal_transfer_blocks: be_u32(data, 12),
            max_write_same_blocks: be_u64(data, 36),
        }
    }
}

/// True if the Logical Block Provisioning VPD page reports LBPWS, i.e.
/// that WRITE SAME (16) with the UNMAP bit is supported.
pub(crate) fn lbp_write_same_16(data: &[u8]) -> bool {
    data.get(5).is_some_and(|b| b & 0x40 != 0)
}

/// True if the MODE SENSE (6) header reports the medium write-protected.
pub(crate) fn mode_sense_write_protected(data: &[u8]) -> bool {
    data.get(2).is_some_and(|b| b & 0x80 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cdbs() {
        let cdb = read_16(0x0102030405060708, 0x11223344);
        assert_eq!(cdb[0], 0x88);
        assert_eq!(&cdb[2..10], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&cdb[10..14], &[0x11, 0x22, 0x33, 0x44]);
        assert_eq!(write_16(0, 1)[0], 0x8a);
        assert_eq!(write_same_16(0, 1, true)[..2], [0x93, 0x08]);
        assert_eq!(write_same_16(0, 1, false)[..2], [0x93, 0x00]);
        assert_eq!(inquiry(Some(0xb0), 255)[..5], [0x12, 1, 0xb0, 0, 255]);
        assert_eq!(read_capacity_16()[..2], [0x9e, 0x10]);
        assert_eq!(read_capacity_16()[13], 32);
        assert_eq!(synchronize_cache_10()[0], 0x35);
    }

    #[test]
    fn sense_formats() {
        let mut fixed = [0u8; 18];
        fixed[0] = 0x70;
        fixed[2] = SENSE_UNIT_ATTENTION;
        fixed[12] = 0x29;
        let sense = Sense::parse(&fixed).unwrap();
        assert!(sense.is_unit_attention());
        assert_eq!((sense.asc, sense.ascq), (0x29, 0));

        let desc = [0x72, SENSE_ILLEGAL_REQUEST, 0x24, 0x00, 0, 0, 0, 0];
        let sense = Sense::parse(&desc).unwrap();
        assert_eq!(sense.errno(), libc::EINVAL);

        assert!(Sense::parse(&[]).is_none());
        assert!(Sense::parse(&[0x7f]).is_none());
        assert!(Sense::parse(&[0x70, 0]).is_none());
    }

    #[test]
    fn status_errno() {
        let cc = |key, asc, ascq| ScsiStatus {
            status: STATUS_CHECK_CONDITION,
            sense: Some(Sense { key, asc, ascq }),
        };
        assert_eq!(ScsiStatus::GOOD.errno(), 0);
        assert_eq!(cc(SENSE_DATA_PROTECT, 0x27, 0).errno(), libc::EACCES);
        assert_eq!(cc(SENSE_ILLEGAL_REQUEST, 0x21, 0).errno(), libc::ENOSPC);
        assert_eq!(cc(0x3, 0x11, 0).errno(), libc::EIO);
        assert!(cc(SENSE_UNIT_ATTENTION, 0x29, 0).is_unit_attention());
        let busy = ScsiStatus {
            status: STATUS_BUSY,
            sense: None,
        };
        assert_eq!(busy.errno(), libc::EBUSY);
        assert!(!busy.is_unit_attention());
    }

    #[test]
    fn parameter_data() {
        let mut cap = [0u8; 32];
        cap[7] = 0xff;
        cap[10] = 0x10;
        cap[13] = 3;
        assert_eq!(
            Capacity::parse(&cap).unwrap(),
            Capacity {
                blocks: 256,
                block_size: 4096,
                physical_exponent: 3
            }
        );
        assert!(Capacity::parse(&cap[..10]).is_none());

        assert_eq!(
            supported_vpd_pages(&[0, 0, 0, 2, 0x00, 0xb0, 0xb2]),
            [0, 0xb0]
        );

        let mut bl = [0u8; 64];
        bl[11] = 8;
        bl[15] = 2;
        bl[43] = 0x40;
        assert_eq!(
            BlockLimits::parse(&bl),
            BlockLimits {
                max_transfer_blocks: 8,
                optimal_transfer_blocks: 2,
                max_write_same_blocks: 0x40,
            }
        );
        assert_eq!(BlockLimits::parse(&bl[..10]), BlockLimits::default());

        assert!(lbp_write_same_16(&[0, 0xb2, 0, 4, 0, 0x40]));
        assert!(!lbp_write_same_16(&[0, 0xb2, 0, 4, 0, 0x80]));
        assert!(mode_sense_write_protected(&[3, 0, 0x80, 0]));
        assert!(!mode_sense_write_protected(&[3, 0, 0x00, 0]));
    }
}
