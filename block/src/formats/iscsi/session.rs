// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0
// Added in this fork for non-local disk backends. See NOTICE.

//! Full feature phase state of one session, independent of how the
//! socket is driven.
//!
//! The engines feed every received BHS to [`Session::on_header`], read
//! the data it asks for, and send the PDUs it produces. The target is
//! untrusted: every field used to address memory is checked, and any
//! violation is reported as an error that ends the session.

use std::collections::HashMap;
use std::fmt;

use log::warn;

use super::login::{INITIATOR_MAX_RECV_DATA_SEGMENT_LENGTH, LoggedIn, SessionParams};
use super::pdu::*;
use super::scsi::{Cdb, STATUS_CHECK_CONDITION, ScsiStatus, Sense};

/// Padding source for data segments.
static ZERO_PAD: [u8; 4] = [0; 4];

/// Data transfer direction of a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Dir {
    None,
    Read,
    Write,
}

/// Error that ends the session.
#[derive(Debug)]
pub(crate) struct ProtocolError(pub String);

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "iSCSI protocol error: {}", self.0)
    }
}

fn violation(msg: impl Into<String>) -> ProtocolError {
    ProtocolError(msg.into())
}

/// A PDU to send: a BHS followed by data described by iovecs.
///
/// The iovecs point into the command's buffer or into static padding, so
/// the PDU must be sent before the command completes.
pub(crate) struct OutPdu {
    pub bhs: Bhs,
    pub data: Vec<libc::iovec>,
    /// Engine identifier of the command whose buffer `data` points into.
    #[cfg_attr(not(feature = "io_uring"), allow(dead_code))]
    pub key: Option<u64>,
}

// SAFETY: the iovecs refer to buffers owned by the commands of the session
// and to static padding, which the owning engine keeps alive and only
// accesses from its own thread.
unsafe impl Send for OutPdu {}

impl OutPdu {
    fn new(bhs: Bhs, mut data: Vec<libc::iovec>, len: usize, key: Option<u64>) -> Self {
        let pad = pad_len(len);
        if pad > 0 {
            data.push(libc::iovec {
                iov_base: ZERO_PAD.as_ptr().cast_mut().cast(),
                iov_len: pad,
            });
        }
        OutPdu { bhs, data, key }
    }
}

/// How a command ended at the target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Outcome {
    /// Engine identifier of the command.
    pub key: u64,
    pub status: ScsiStatus,
    /// Bytes transferred into the command buffer (reads).
    pub transferred: u32,
    /// Positive errno when the command failed at the iSCSI level or its
    /// data transfer was incomplete; takes precedence over `status`.
    pub errno: i32,
}

impl Outcome {
    /// Positive errno of the outcome, 0 on success.
    pub(crate) fn errno(&self) -> i32 {
        if self.errno != 0 {
            self.errno
        } else {
            self.status.errno()
        }
    }
}

/// What to do with the data segment of a received PDU.
pub(crate) enum Recv {
    /// Read the data into `iovs`, then skip `pad` bytes. `done` is the
    /// command outcome carried by the PDU, if any.
    Payload {
        iovs: Vec<libc::iovec>,
        pad: usize,
        done: Option<Outcome>,
    },
    /// Read `len` bytes (AHS, data and padding) into a buffer and pass
    /// it to [`Session::on_segment`].
    Segment { len: usize },
}

/// Result of processing a received PDU.
#[derive(Default)]
pub(crate) struct Events {
    pub send: Vec<OutPdu>,
    pub done: Option<Outcome>,
}

struct Task {
    key: u64,
    dir: Dir,
    length: u32,
    iovs: Vec<libc::iovec>,
    /// Data-In bytes received so far.
    received: u32,
    /// Bytes sent as immediate data.
    immediate: u32,
    /// Accept a short Data-In transfer (probe commands).
    allow_underflow: bool,
}

/// One logged-in session.
pub(crate) struct Session {
    params: SessionParams,
    lun: [u8; 8],
    cmd_sn: u32,
    exp_stat_sn: u32,
    exp_cmd_sn: u32,
    max_cmd_sn: u32,
    next_itt: u32,
    tasks: HashMap<u32, Task>,
}

// SAFETY: the raw iovecs of the tasks refer to buffers owned by the engine
// that owns this session, and are only used from that engine's thread.
unsafe impl Send for Session {}

impl Session {
    pub(crate) fn new(logged_in: &LoggedIn, lun: [u8; 8]) -> Self {
        Session {
            params: logged_in.params,
            lun,
            cmd_sn: logged_in.cmd_sn,
            exp_stat_sn: logged_in.exp_stat_sn,
            exp_cmd_sn: logged_in.exp_cmd_sn,
            max_cmd_sn: logged_in.max_cmd_sn,
            next_itt: 1,
            tasks: HashMap::new(),
        }
    }

    pub(crate) fn params(&self) -> &SessionParams {
        &self.params
    }

    /// True when the target accepts another non-immediate command.
    pub(crate) fn window_open(&self) -> bool {
        !sn_lt(self.max_cmd_sn, self.cmd_sn)
    }

    pub(crate) fn has_tasks(&self) -> bool {
        !self.tasks.is_empty()
    }

    fn next_itt(&mut self) -> u32 {
        loop {
            let itt = self.next_itt;
            self.next_itt = self.next_itt.wrapping_add(1);
            if itt != RESERVED_TAG && !self.tasks.contains_key(&itt) {
                return itt;
            }
        }
    }

    /// Starts a command and returns its SCSI Command PDU.
    ///
    /// `iovs` describe the `length` bytes of the command buffer and must
    /// stay valid until the command's outcome is returned or the session
    /// is dropped. The CmdSN window must be open.
    pub(crate) fn start(
        &mut self,
        key: u64,
        cdb: &Cdb,
        dir: Dir,
        length: u32,
        iovs: Vec<libc::iovec>,
        allow_underflow: bool,
    ) -> OutPdu {
        debug_assert!(self.window_open());
        let itt = self.next_itt();
        let immediate = if dir == Dir::Write && self.params.immediate_data {
            length
                .min(self.params.first_burst_length)
                .min(self.params.target_max_recv_data_segment_length)
        } else {
            0
        };
        let bhs = ScsiCommandPdu {
            itt,
            cmd_sn: self.cmd_sn,
            exp_stat_sn: self.exp_stat_sn,
            lun: self.lun,
            cdb,
            read: dir == Dir::Read,
            write: dir == Dir::Write,
            expected_length: length,
            immediate_len: immediate,
            // InitialR2T=Yes: no unsolicited Data-Out follows.
            final_: true,
        }
        .encode();
        self.cmd_sn = self.cmd_sn.wrapping_add(1);
        let data = if immediate > 0 {
            sub_iovecs(&iovs, 0, immediate as usize)
        } else {
            Vec::new()
        };
        self.tasks.insert(
            itt,
            Task {
                key,
                dir,
                length,
                iovs,
                received: 0,
                immediate,
                allow_underflow,
            },
        );
        OutPdu::new(bhs, data, immediate as usize, Some(key))
    }

    /// Forgets every command, for a session that ended. Their buffers
    /// are no longer referenced afterwards.
    #[cfg_attr(not(feature = "io_uring"), allow(dead_code))]
    pub(crate) fn clear_tasks(&mut self) {
        self.tasks.clear();
    }

    /// Immediate Logout Request closing the session.
    pub(crate) fn logout(&mut self) -> Bhs {
        let itt = self.next_itt();
        logout_request(itt, self.cmd_sn, self.exp_stat_sn)
    }

    /// Updates ExpCmdSN and MaxCmdSN (RFC 7143, section 4.2.2.1).
    fn update_window(&mut self, h: &Header) {
        let (exp, max) = (h.exp_cmd_sn(), h.max_cmd_sn());
        if sn_lt(max, exp.wrapping_sub(1)) {
            return;
        }
        if sn_lt(self.max_cmd_sn, max) {
            self.max_cmd_sn = max;
        }
        if sn_lt(self.exp_cmd_sn, exp) {
            self.exp_cmd_sn = exp;
        }
    }

    fn advance_stat_sn(&mut self, h: &Header) {
        let next = h.stat_sn().wrapping_add(1);
        if sn_lt(self.exp_stat_sn, next) {
            self.exp_stat_sn = next;
        }
    }

    /// Ends a command whose status arrived.
    fn finish(&mut self, itt: u32, status: ScsiStatus, flags: u8, response: u8) -> Outcome {
        let task = self.tasks.remove(&itt).expect("task checked by caller");
        let mut errno = 0;
        if response != 0 {
            warn!("iSCSI command failed at the target, response {response:#04x}");
            errno = libc::EIO;
        } else if status.is_good() {
            let short = task.dir == Dir::Read && task.received < task.length;
            if flags & RESIDUAL_OVERFLOW != 0
                || (!task.allow_underflow && (short || flags & RESIDUAL_UNDERFLOW != 0))
            {
                warn!(
                    "iSCSI command transferred {} of {} bytes",
                    task.received, task.length
                );
                errno = libc::EIO;
            }
        }
        Outcome {
            key: task.key,
            status,
            transferred: task.received,
            errno,
        }
    }

    fn task(&self, h: &Header, dir: Dir) -> Result<&Task, ProtocolError> {
        let task = self
            .tasks
            .get(&h.itt())
            .ok_or_else(|| violation(format!("unknown task tag {:#x}", h.itt())))?;
        if dir != Dir::None && task.dir != dir {
            return Err(violation(format!(
                "opcode {:#04x} for a command of the wrong direction",
                h.opcode()
            )));
        }
        Ok(task)
    }

    /// Processes a received BHS and tells how to receive its data
    /// segment.
    pub(crate) fn on_header(&mut self, h: &Header) -> Result<Recv, ProtocolError> {
        let opcode = h.opcode();
        let len = h.data_len();
        if len > INITIATOR_MAX_RECV_DATA_SEGMENT_LENGTH as usize {
            return Err(violation(format!("data segment of {len} bytes")));
        }
        if opcode != OP_DATA_IN {
            return Ok(Recv::Segment {
                len: h.ahs_len() + len + pad_len(len),
            });
        }

        self.update_window(h);
        if h.ahs_len() != 0 {
            return Err(violation("Data-In with an AHS"));
        }
        let task = self.task(h, Dir::Read)?;
        let offset = h.buffer_offset();
        // DataPDUInOrder=Yes: data arrives in order and without overlap.
        if offset != task.received {
            return Err(violation(format!(
                "Data-In at offset {offset}, expected {}",
                task.received
            )));
        }
        let end = offset as u64 + len as u64;
        if end > task.length as u64 {
            return Err(violation(format!(
                "Data-In up to {end} for a {} byte command",
                task.length
            )));
        }
        let iovs = sub_iovecs(&task.iovs, offset as usize, len);
        let itt = h.itt();
        self.tasks.get_mut(&itt).unwrap().received = end as u32;

        let flags = h.flags();
        let done = if flags & DATA_IN_STATUS != 0 {
            if flags & FLAG_FINAL == 0 {
                return Err(violation("Data-In with status but without the final bit"));
            }
            self.advance_stat_sn(h);
            let status = h.byte3();
            if status == STATUS_CHECK_CONDITION {
                return Err(violation("CHECK CONDITION in Data-In"));
            }
            Some(self.finish(
                itt,
                ScsiStatus {
                    status,
                    sense: None,
                },
                flags,
                0,
            ))
        } else {
            None
        };
        Ok(Recv::Payload {
            iovs,
            pad: pad_len(len),
            done,
        })
    }

    /// Processes a PDU received as [`Recv::Segment`]. `segment` holds the
    /// AHS, data and padding.
    pub(crate) fn on_segment(
        &mut self,
        h: &Header,
        segment: &[u8],
    ) -> Result<Events, ProtocolError> {
        let data = &segment[h.ahs_len()..h.ahs_len() + h.data_len()];
        let mut events = Events::default();
        match h.opcode() {
            OP_SCSI_RSP => {
                self.update_window(h);
                self.task(h, Dir::None)?;
                self.advance_stat_sn(h);
                let sense = if data.len() >= 2 {
                    let sense_len = u16::from_be_bytes([data[0], data[1]]) as usize;
                    data.get(2..2 + sense_len).and_then(Sense::parse)
                } else {
                    None
                };
                let status = ScsiStatus {
                    status: h.byte3(),
                    sense,
                };
                events.done = Some(self.finish(h.itt(), status, h.flags(), h.byte2()));
            }
            OP_R2T => {
                self.update_window(h);
                let task = self.task(h, Dir::Write)?;
                let (offset, length, ttt) = (h.buffer_offset(), h.word44(), h.ttt());
                let end = offset as u64 + length as u64;
                if ttt == RESERVED_TAG
                    || length == 0
                    || offset < task.immediate
                    || end > task.length as u64
                {
                    return Err(violation(format!(
                        "R2T for {length} bytes at {offset} of a {} byte command",
                        task.length
                    )));
                }
                let max = self.params.target_max_recv_data_segment_length;
                let mut sent = 0;
                let mut data_sn = 0;
                while sent < length {
                    let n = (length - sent).min(max);
                    let bhs = DataOutPdu {
                        itt: h.itt(),
                        ttt,
                        exp_stat_sn: self.exp_stat_sn,
                        lun: h.lun(),
                        data_sn,
                        offset: offset + sent,
                        length: n,
                        final_: sent + n == length,
                    }
                    .encode();
                    let iovs = sub_iovecs(&task.iovs, (offset + sent) as usize, n as usize);
                    events
                        .send
                        .push(OutPdu::new(bhs, iovs, n as usize, Some(task.key)));
                    sent += n;
                    data_sn += 1;
                }
            }
            OP_NOP_IN => {
                self.update_window(h);
                if h.itt() != RESERVED_TAG {
                    // We never send pings.
                    return Err(violation("NOP-In for an unknown ping"));
                }
                if h.ttt() != RESERVED_TAG {
                    let bhs = nop_out_reply(h.ttt(), h.lun(), self.cmd_sn, self.exp_stat_sn);
                    events.send.push(OutPdu::new(bhs, Vec::new(), 0, None));
                }
            }
            OP_ASYNC => {
                self.update_window(h);
                self.advance_stat_sn(h);
                match h.0[36] {
                    ASYNC_SCSI_EVENT => {}
                    ASYNC_REQUEST_LOGOUT | ASYNC_DROP_CONNECTION | ASYNC_DROP_ALL => {
                        return Err(violation(format!(
                            "target is ending the session (asynchronous event {})",
                            h.0[36]
                        )));
                    }
                    ASYNC_NEGOTIATE => {
                        warn!("Ignoring iSCSI target request to renegotiate parameters");
                    }
                    event => warn!("Ignoring iSCSI asynchronous event {event}"),
                }
            }
            OP_REJECT => {
                let itt = data
                    .get(16..20)
                    .map(|b| u32::from_be_bytes(b.try_into().unwrap()));
                return Err(violation(format!(
                    "target rejected a PDU (reason {:#04x}, task tag {itt:#x?})",
                    h.byte2()
                )));
            }
            opcode => {
                return Err(violation(format!("unexpected opcode {opcode:#04x}")));
            }
        }
        Ok(events)
    }
}

/// Returns a copy of `iovs` restricted to the byte range `[start, start + len)`.
///
/// The range must lie within the total length described by `iovs`.
pub(crate) fn sub_iovecs(iovs: &[libc::iovec], start: usize, len: usize) -> Vec<libc::iovec> {
    let mut out = Vec::new();
    let mut skip = start;
    let mut left = len;
    for iov in iovs {
        if left == 0 {
            break;
        }
        if skip >= iov.iov_len {
            skip -= iov.iov_len;
            continue;
        }
        let n = (iov.iov_len - skip).min(left);
        out.push(libc::iovec {
            // SAFETY: skip < iov_len, so the result stays inside the region.
            iov_base: unsafe { iov.iov_base.cast::<u8>().add(skip) }.cast(),
            iov_len: n,
        });
        left -= n;
        skip = 0;
    }
    debug_assert_eq!(left, 0, "iovec range out of bounds");
    out
}

/// Returns the number of bytes described by `iovs`.
pub(crate) fn iovecs_len(iovs: &[libc::iovec]) -> usize {
    iovs.iter().map(|iov| iov.iov_len).sum()
}

/// Drops the first `n` bytes from `iovs`.
pub(crate) fn advance_iovecs(iovs: &mut Vec<libc::iovec>, n: usize) {
    let total = iovecs_len(iovs);
    *iovs = sub_iovecs(iovs, n, total - n);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::iscsi::scsi;

    fn session(params: SessionParams) -> Session {
        Session::new(
            &LoggedIn {
                params,
                cmd_sn: 1,
                exp_stat_sn: 1,
                exp_cmd_sn: 1,
                max_cmd_sn: 1,
            },
            [0, 1, 0, 0, 0, 0, 0, 0],
        )
    }

    fn params() -> SessionParams {
        SessionParams {
            immediate_data: true,
            first_burst_length: 4096,
            max_burst_length: 16384,
            target_max_recv_data_segment_length: 1024,
        }
    }

    fn header(opcode: u8, flags: u8, itt: u32, f: impl FnOnce(&mut Bhs)) -> Header {
        let mut b = [0u8; BHS_LEN];
        b[0] = opcode;
        b[1] = flags;
        b[16..20].copy_from_slice(&itt.to_be_bytes());
        b[28..32].copy_from_slice(&1u32.to_be_bytes());
        b[32..36].copy_from_slice(&8u32.to_be_bytes());
        f(&mut b);
        Header(b)
    }

    fn iov(buf: &mut [u8]) -> Vec<libc::iovec> {
        vec![libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        }]
    }

    #[test]
    fn window_and_immediate_data() {
        let mut s = session(params());
        let mut buf = vec![0u8; 6000];
        let pdu = s.start(
            1,
            &scsi::write_16(0, 12),
            Dir::Write,
            6000,
            iov(&mut buf),
            false,
        );
        // Immediate data is bounded by the target's MaxRecvDataSegmentLength.
        assert_eq!(Header(pdu.bhs).data_len(), 1024);
        assert_eq!(iovecs_len(&pdu.data), 1024);
        // CmdSN 1 used up the window (MaxCmdSN 1).
        assert!(!s.window_open());

        let nop = header(OP_NOP_IN, FLAG_FINAL, RESERVED_TAG, |b| {
            b[20..24].copy_from_slice(&7u32.to_be_bytes());
        });
        assert!(matches!(
            s.on_header(&nop).unwrap(),
            Recv::Segment { len: 0 }
        ));
        let events = s.on_segment(&nop, &[]).unwrap();
        assert!(s.window_open());
        assert_eq!(events.send.len(), 1);
        assert_eq!(Header(events.send[0].bhs).ttt(), 7);
        assert_eq!(Header(events.send[0].bhs).itt(), RESERVED_TAG);
    }

    #[test]
    fn r2t_splits_data_out() {
        let mut s = session(params());
        let mut buf = vec![0u8; 6000];
        s.start(
            1,
            &scsi::write_16(0, 12),
            Dir::Write,
            6000,
            iov(&mut buf),
            false,
        );
        let r2t = header(OP_R2T, FLAG_FINAL, 1, |b| {
            b[20..24].copy_from_slice(&9u32.to_be_bytes());
            b[40..44].copy_from_slice(&1024u32.to_be_bytes());
            b[44..48].copy_from_slice(&2501u32.to_be_bytes());
        });
        let events = s.on_segment(&r2t, &[]).unwrap();
        let lens: Vec<_> = events
            .send
            .iter()
            .map(|p| Header(p.bhs).data_len())
            .collect();
        assert_eq!(lens, [1024, 1024, 453]);
        let last = Header(events.send[2].bhs);
        assert_eq!(last.buffer_offset(), 1024 + 2048);
        assert_eq!(last.flags(), FLAG_FINAL);
        assert_eq!(last.word36(), 2);
        // 453 bytes are padded to 456.
        assert_eq!(iovecs_len(&events.send[2].data), 456);

        // R2T beyond the buffer kills the session.
        let bad = header(OP_R2T, FLAG_FINAL, 1, |b| {
            b[20..24].copy_from_slice(&9u32.to_be_bytes());
            b[40..44].copy_from_slice(&5000u32.to_be_bytes());
            b[44..48].copy_from_slice(&2000u32.to_be_bytes());
        });
        assert!(s.on_segment(&bad, &[]).is_err());
    }

    #[test]
    fn data_in_and_status() {
        let mut s = session(params());
        let mut buf = vec![0u8; 1024];
        s.start(
            5,
            &scsi::read_16(0, 2),
            Dir::Read,
            1024,
            iov(&mut buf),
            false,
        );
        let data_in = |offset: u32, len: u32, flags: u8| {
            header(OP_DATA_IN, flags, 1, |b| {
                b[5..8].copy_from_slice(&len.to_be_bytes()[1..]);
                b[40..44].copy_from_slice(&offset.to_be_bytes());
            })
        };
        // Out of order data is refused.
        assert!(s.on_header(&data_in(512, 512, 0)).is_err());
        let Recv::Payload { iovs, pad, done } = s.on_header(&data_in(0, 510, 0)).unwrap() else {
            panic!("expected payload");
        };
        assert_eq!((iovecs_len(&iovs), pad, done.is_none()), (510, 2, true));
        // Past the end of the buffer.
        assert!(s.on_header(&data_in(510, 600, 0)).is_err());
        let Recv::Payload { done, .. } = s
            .on_header(&data_in(510, 514, FLAG_FINAL | DATA_IN_STATUS))
            .unwrap()
        else {
            panic!("expected payload");
        };
        let done = done.unwrap();
        assert_eq!((done.key, done.errno(), done.transferred), (5, 0, 1024));
        assert!(!s.has_tasks());
    }

    #[test]
    fn short_read_fails() {
        let mut s = session(params());
        let mut buf = vec![0u8; 1024];
        s.start(
            5,
            &scsi::read_16(0, 2),
            Dir::Read,
            1024,
            iov(&mut buf),
            false,
        );
        let rsp = header(OP_SCSI_RSP, FLAG_FINAL | RESIDUAL_UNDERFLOW, 1, |_| {});
        let events = s.on_segment(&rsp, &[]).unwrap();
        assert_eq!(events.done.unwrap().errno(), libc::EIO);
    }

    #[test]
    fn check_condition_sense() {
        let mut s = session(params());
        s.start(3, &scsi::test_unit_ready(), Dir::None, 0, Vec::new(), false);
        let mut sense = vec![0, 18, 0x70, 0, scsi::SENSE_UNIT_ATTENTION];
        sense.resize(20, 0);
        sense[14] = 0x29;
        let rsp = header(OP_SCSI_RSP, FLAG_FINAL, 1, |b| {
            b[3] = scsi::STATUS_CHECK_CONDITION;
            b[7] = 20;
        });
        let done = s.on_segment(&rsp, &sense).unwrap().done.unwrap();
        assert!(done.status.is_unit_attention());
        assert_eq!(done.errno(), libc::EAGAIN);
    }

    #[test]
    fn hostile_pdus() {
        let mut s = session(params());
        let unknown = header(OP_SCSI_RSP, FLAG_FINAL, 42, |_| {});
        assert!(s.on_segment(&unknown, &[]).is_err());
        let huge = header(OP_NOP_IN, FLAG_FINAL, RESERVED_TAG, |b| {
            b[5..8].copy_from_slice(&[0xff, 0xff, 0xff]);
        });
        assert!(s.on_header(&huge).is_err());
        let logout = header(OP_LOGOUT_RSP, FLAG_FINAL, 1, |_| {});
        assert!(s.on_segment(&logout, &[]).is_err());
        let drop = header(OP_ASYNC, 0x80, RESERVED_TAG, |b| b[36] = ASYNC_DROP_ALL);
        assert!(s.on_segment(&drop, &[]).is_err());
        let reject = header(OP_REJECT, 0x80, RESERVED_TAG, |b| b[2] = 9);
        assert!(s.on_segment(&reject, &[0; 48]).is_err());
    }

    #[test]
    fn window_ignores_inconsistent_updates() {
        let mut s = session(params());
        let stale = header(OP_NOP_IN, FLAG_FINAL, RESERVED_TAG, |b| {
            b[28..32].copy_from_slice(&10u32.to_be_bytes());
            b[32..36].copy_from_slice(&5u32.to_be_bytes());
        });
        s.on_segment(&stale, &[]).unwrap();
        assert_eq!((s.exp_cmd_sn, s.max_cmd_sn), (1, 1));
    }
}
