// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0
// Added in this fork for non-local disk backends. See NOTICE.

//! iSCSI PDU definitions (RFC 7143, section 11) for the subset used by
//! the initiator.
//!
//! Every PDU starts with a 48-byte Basic Header Segment (BHS). Digests are
//! never negotiated, so a PDU is the BHS, optional AHS, and a data segment
//! padded to a multiple of 4 bytes.

/// Length of the Basic Header Segment.
pub(crate) const BHS_LEN: usize = 48;

/// Reserved tag value meaning "no tag".
pub(crate) const RESERVED_TAG: u32 = 0xffff_ffff;

// Initiator opcodes.
pub(crate) const OP_NOP_OUT: u8 = 0x00;
pub(crate) const OP_SCSI_CMD: u8 = 0x01;
pub(crate) const OP_LOGIN_REQ: u8 = 0x03;
pub(crate) const OP_DATA_OUT: u8 = 0x05;
pub(crate) const OP_LOGOUT_REQ: u8 = 0x06;

// Target opcodes.
pub(crate) const OP_NOP_IN: u8 = 0x20;
pub(crate) const OP_SCSI_RSP: u8 = 0x21;
pub(crate) const OP_LOGIN_RSP: u8 = 0x23;
pub(crate) const OP_DATA_IN: u8 = 0x25;
#[cfg(test)]
pub(crate) const OP_LOGOUT_RSP: u8 = 0x26;
pub(crate) const OP_R2T: u8 = 0x31;
pub(crate) const OP_ASYNC: u8 = 0x32;
pub(crate) const OP_REJECT: u8 = 0x3f;

/// Immediate delivery bit in byte 0.
const IMMEDIATE: u8 = 0x40;
/// Final bit in byte 1.
pub(crate) const FLAG_FINAL: u8 = 0x80;

// SCSI Command flags (byte 1).
const CMD_READ: u8 = 0x40;
const CMD_WRITE: u8 = 0x20;
const ATTR_SIMPLE: u8 = 0x01;

// Data-In flags (byte 1).
pub(crate) const DATA_IN_STATUS: u8 = 0x01;
// Residual flags of SCSI Response and Data-In (byte 1).
pub(crate) const RESIDUAL_UNDERFLOW: u8 = 0x02;
pub(crate) const RESIDUAL_OVERFLOW: u8 = 0x04;

// Login Request flags (byte 1).
pub(crate) const LOGIN_TRANSIT: u8 = 0x80;
pub(crate) const LOGIN_CONTINUE: u8 = 0x40;
pub(crate) const STAGE_SECURITY: u8 = 0;
pub(crate) const STAGE_OPERATIONAL: u8 = 1;
pub(crate) const STAGE_FULL_FEATURE: u8 = 3;

// Asynchronous events (byte 36 of the Asynchronous Message).
pub(crate) const ASYNC_SCSI_EVENT: u8 = 0;
pub(crate) const ASYNC_REQUEST_LOGOUT: u8 = 1;
pub(crate) const ASYNC_DROP_CONNECTION: u8 = 2;
pub(crate) const ASYNC_DROP_ALL: u8 = 3;
pub(crate) const ASYNC_NEGOTIATE: u8 = 4;

pub(crate) type Bhs = [u8; BHS_LEN];

fn put_u16(b: &mut Bhs, at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

fn put_u32(b: &mut Bhs, at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

fn put_dsl(b: &mut Bhs, len: u32) {
    debug_assert!(len < 1 << 24);
    b[5..8].copy_from_slice(&len.to_be_bytes()[1..]);
}

/// Number of padding bytes after a data segment of `len` bytes.
pub(crate) fn pad_len(len: usize) -> usize {
    (4 - len % 4) % 4
}

/// Serial number comparison (RFC 1982, SERIAL_BITS = 32): `a < b`.
pub(crate) fn sn_lt(a: u32, b: u32) -> bool {
    a != b && (b.wrapping_sub(a) as i32) > 0
}

/// Fields of a SCSI Command PDU.
pub(crate) struct ScsiCommandPdu<'a> {
    pub itt: u32,
    pub cmd_sn: u32,
    pub exp_stat_sn: u32,
    pub lun: [u8; 8],
    pub cdb: &'a [u8; 16],
    pub read: bool,
    pub write: bool,
    pub expected_length: u32,
    /// Length of the immediate data that follows the BHS.
    pub immediate_len: u32,
    /// True when no unsolicited Data-Out PDUs follow.
    pub final_: bool,
}

impl ScsiCommandPdu<'_> {
    pub(crate) fn encode(&self) -> Bhs {
        let mut b = [0u8; BHS_LEN];
        b[0] = OP_SCSI_CMD;
        b[1] = ATTR_SIMPLE
            | if self.final_ { FLAG_FINAL } else { 0 }
            | if self.read { CMD_READ } else { 0 }
            | if self.write { CMD_WRITE } else { 0 };
        put_dsl(&mut b, self.immediate_len);
        b[8..16].copy_from_slice(&self.lun);
        put_u32(&mut b, 16, self.itt);
        put_u32(&mut b, 20, self.expected_length);
        put_u32(&mut b, 24, self.cmd_sn);
        put_u32(&mut b, 28, self.exp_stat_sn);
        b[32..48].copy_from_slice(self.cdb);
        b
    }
}

/// Fields of a SCSI Data-Out PDU.
pub(crate) struct DataOutPdu {
    pub itt: u32,
    pub ttt: u32,
    pub exp_stat_sn: u32,
    pub lun: [u8; 8],
    pub data_sn: u32,
    pub offset: u32,
    pub length: u32,
    pub final_: bool,
}

impl DataOutPdu {
    pub(crate) fn encode(&self) -> Bhs {
        let mut b = [0u8; BHS_LEN];
        b[0] = OP_DATA_OUT;
        b[1] = if self.final_ { FLAG_FINAL } else { 0 };
        put_dsl(&mut b, self.length);
        b[8..16].copy_from_slice(&self.lun);
        put_u32(&mut b, 16, self.itt);
        put_u32(&mut b, 20, self.ttt);
        put_u32(&mut b, 28, self.exp_stat_sn);
        put_u32(&mut b, 36, self.data_sn);
        put_u32(&mut b, 40, self.offset);
        b
    }
}

/// NOP-Out answering a NOP-In that carries a Target Transfer Tag.
pub(crate) fn nop_out_reply(ttt: u32, lun: [u8; 8], cmd_sn: u32, exp_stat_sn: u32) -> Bhs {
    let mut b = [0u8; BHS_LEN];
    b[0] = IMMEDIATE | OP_NOP_OUT;
    b[1] = FLAG_FINAL;
    b[8..16].copy_from_slice(&lun);
    put_u32(&mut b, 16, RESERVED_TAG);
    put_u32(&mut b, 20, ttt);
    put_u32(&mut b, 24, cmd_sn);
    put_u32(&mut b, 28, exp_stat_sn);
    b
}

/// Immediate Logout Request closing the session.
pub(crate) fn logout_request(itt: u32, cmd_sn: u32, exp_stat_sn: u32) -> Bhs {
    let mut b = [0u8; BHS_LEN];
    b[0] = IMMEDIATE | OP_LOGOUT_REQ;
    // Reason code 0: close the session.
    b[1] = FLAG_FINAL;
    put_u32(&mut b, 16, itt);
    put_u32(&mut b, 24, cmd_sn);
    put_u32(&mut b, 28, exp_stat_sn);
    b
}

/// Fields of a Login Request PDU.
pub(crate) struct LoginRequestPdu {
    pub transit: bool,
    pub continue_: bool,
    pub csg: u8,
    pub nsg: u8,
    pub isid: [u8; 6],
    pub itt: u32,
    pub cmd_sn: u32,
    pub exp_stat_sn: u32,
    pub data_len: u32,
}

impl LoginRequestPdu {
    pub(crate) fn encode(&self) -> Bhs {
        let mut b = [0u8; BHS_LEN];
        b[0] = IMMEDIATE | OP_LOGIN_REQ;
        b[1] = (self.csg << 2)
            | if self.transit {
                LOGIN_TRANSIT | self.nsg
            } else {
                0
            }
            | if self.continue_ { LOGIN_CONTINUE } else { 0 };
        put_dsl(&mut b, self.data_len);
        b[8..14].copy_from_slice(&self.isid);
        // TSIH 0: a new session. CID 0.
        put_u16(&mut b, 14, 0);
        put_u32(&mut b, 16, self.itt);
        put_u32(&mut b, 24, self.cmd_sn);
        put_u32(&mut b, 28, self.exp_stat_sn);
        b
    }
}

/// Read-only view of a received BHS.
#[derive(Clone, Copy)]
pub(crate) struct Header(pub Bhs);

impl Header {
    fn u32_at(&self, at: usize) -> u32 {
        u32::from_be_bytes(self.0[at..at + 4].try_into().unwrap())
    }

    pub(crate) fn opcode(&self) -> u8 {
        self.0[0] & 0x3f
    }

    pub(crate) fn flags(&self) -> u8 {
        self.0[1]
    }

    pub(crate) fn byte2(&self) -> u8 {
        self.0[2]
    }

    pub(crate) fn byte3(&self) -> u8 {
        self.0[3]
    }

    /// Total length of the Additional Header Segments in bytes.
    pub(crate) fn ahs_len(&self) -> usize {
        self.0[4] as usize * 4
    }

    pub(crate) fn data_len(&self) -> usize {
        u32::from_be_bytes([0, self.0[5], self.0[6], self.0[7]]) as usize
    }

    pub(crate) fn lun(&self) -> [u8; 8] {
        self.0[8..16].try_into().unwrap()
    }

    pub(crate) fn itt(&self) -> u32 {
        self.u32_at(16)
    }

    pub(crate) fn ttt(&self) -> u32 {
        self.u32_at(20)
    }

    pub(crate) fn stat_sn(&self) -> u32 {
        self.u32_at(24)
    }

    pub(crate) fn exp_cmd_sn(&self) -> u32 {
        self.u32_at(28)
    }

    pub(crate) fn max_cmd_sn(&self) -> u32 {
        self.u32_at(32)
    }

    /// DataSN (Data-In), R2TSN (R2T) or status class and detail (Login
    /// Response), depending on the opcode.
    pub(crate) fn word36(&self) -> u32 {
        self.u32_at(36)
    }

    /// Buffer Offset (Data-In, R2T).
    pub(crate) fn buffer_offset(&self) -> u32 {
        self.u32_at(40)
    }

    /// Residual Count (Data-In, SCSI Response) or Desired Data Transfer
    /// Length (R2T).
    pub(crate) fn word44(&self) -> u32 {
        self.u32_at(44)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_numbers() {
        assert!(sn_lt(1, 2));
        assert!(!sn_lt(2, 2));
        assert!(!sn_lt(3, 2));
        assert!(sn_lt(u32::MAX, 0));
        assert!(!sn_lt(0, u32::MAX));
    }

    #[test]
    fn padding() {
        assert_eq!(pad_len(0), 0);
        assert_eq!(pad_len(1), 3);
        assert_eq!(pad_len(4), 0);
        assert_eq!(pad_len(6), 2);
    }

    #[test]
    fn scsi_command_layout() {
        let cdb = [0x88; 16];
        let b = ScsiCommandPdu {
            itt: 0x01020304,
            cmd_sn: 5,
            exp_stat_sn: 6,
            lun: [0, 1, 0, 0, 0, 0, 0, 0],
            cdb: &cdb,
            read: false,
            write: true,
            expected_length: 8192,
            immediate_len: 4096,
            final_: true,
        }
        .encode();
        assert_eq!(b[0], OP_SCSI_CMD);
        assert_eq!(b[1], FLAG_FINAL | CMD_WRITE | ATTR_SIMPLE);
        assert_eq!(&b[5..8], &[0, 0x10, 0]);
        assert_eq!(b[9], 1);
        let h = Header(b);
        assert_eq!(h.itt(), 0x01020304);
        assert_eq!(h.ttt(), 8192);
        assert_eq!(h.data_len(), 4096);
        assert_eq!(&b[32..48], &cdb);
    }

    #[test]
    fn login_request_layout() {
        let b = LoginRequestPdu {
            transit: true,
            continue_: false,
            csg: STAGE_OPERATIONAL,
            nsg: STAGE_FULL_FEATURE,
            isid: [0x80, 1, 2, 3, 4, 5],
            itt: 0,
            cmd_sn: 7,
            exp_stat_sn: 1,
            data_len: 100,
        }
        .encode();
        assert_eq!(b[0], 0x43);
        assert_eq!(b[1], 0x87);
        assert_eq!(&b[8..14], &[0x80, 1, 2, 3, 4, 5]);
        assert_eq!(Header(b).data_len(), 100);
    }

    #[test]
    fn nop_out_reply_layout() {
        let b = nop_out_reply(0x11, [0, 2, 0, 0, 0, 0, 0, 0], 9, 10);
        assert_eq!(b[0], 0x40);
        assert_eq!(b[1], FLAG_FINAL);
        let h = Header(b);
        assert_eq!(h.itt(), RESERVED_TAG);
        assert_eq!(h.ttt(), 0x11);
        assert_eq!(h.lun()[1], 2);
        assert_eq!(h.data_len(), 0);
    }
}
