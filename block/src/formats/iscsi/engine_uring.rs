// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0
// Added in this fork for non-local disk backends. See NOTICE.

//! io_uring based iSCSI I/O engine.
//!
//! Commands are pipelined on one session. At most one `IORING_OP_SENDMSG`
//! and one `IORING_OP_RECVMSG` are outstanding at any time:
//!
//! - Sends are serialized: each PDU (SCSI Command with its immediate
//!   data, Data-Out, NOP-Out) is sent with one SENDMSG, and short sends
//!   resubmit the remainder before the next PDU goes out. PDUs answering
//!   the target go out before new commands, and new commands wait while
//!   the CmdSN window is closed.
//! - Receives run a small state machine driven by [`Session`]: first the
//!   48 byte BHS, then either the Data-In payload straight into the
//!   command's buffer, or the data segment into a buffer. A RECVMSG is
//!   outstanding for as long as the session lives, so NOP-In pings and
//!   asynchronous messages are answered and noticed while no I/O is in
//!   flight.
//!
//! With a socket timeout, every SENDMSG and RECVMSG is linked to an
//! `IORING_OP_LINK_TIMEOUT`, which cancels it when it makes no progress in
//! time. The session then fails like on any other socket error, except
//! for a RECVMSG submitted while no command was in flight, which is
//! simply submitted again. A stalled target is therefore detected at most
//! two socket timeouts after a command was sent.

use std::collections::{HashMap, VecDeque};
use std::os::fd::AsRawFd;
use std::{io, mem};

use io_uring::{IoUring, Probe, opcode, squeue, types};
use log::error;
use vmm_sys_util::eventfd::EventFd;

use super::conn::{IscsiConn, invalid_data, msghdr_for};
use super::pdu::{BHS_LEN, Bhs, Header};
use super::request::{Added, Chunk, Finished, LuLimits, Next, Tracker};
use super::session::{OutPdu, Outcome, Recv, advance_iovecs, iovecs_len};
use crate::async_io::{
    AsyncIo, AsyncIoCompletion, AsyncIoError, AsyncIoOperation, AsyncIoResult, CompletionCommon,
};

const SEND_TAG: u64 = 1;
const RECV_TAG: u64 = 2;
const TIMEOUT_TAG: u64 = 3;
// At most one SENDMSG and one RECVMSG, each optionally followed by a
// linked timeout, with headroom.
const RING_ENTRIES: u32 = 8;

/// Returns true when the running kernel supports the io_uring socket
/// operations used by this engine, including linked timeouts when
/// `socket_timeout` is set.
pub(crate) fn supported(socket_timeout: bool) -> bool {
    let Ok(ring) = IoUring::new(1) else {
        return false;
    };
    let mut probe = Probe::new();
    ring.submitter().register_probe(&mut probe).is_ok()
        && probe.is_supported(opcode::SendMsg::CODE)
        && probe.is_supported(opcode::RecvMsg::CODE)
        && (!socket_timeout || probe.is_supported(opcode::LinkTimeout::CODE))
}

#[derive(Clone, Copy, Debug)]
enum Phase {
    /// Sending a PDU whose data points into the buffer of command `key`.
    Send {
        key: Option<u64>,
    },
    RecvHeader,
    /// Receiving Data-In into a command buffer; `done` is the outcome the
    /// PDU carries.
    RecvPayload {
        done: Option<Outcome>,
    },
    /// Receiving a data segment into `Transfer::segment`.
    RecvSegment,
}

/// State of one outstanding SENDMSG or RECVMSG.
///
/// Boxed so that `bhs`, `pad`, `segment`, `iovs` and `msg` keep stable
/// addresses while the kernel references them.
struct Transfer {
    bhs: Bhs,
    /// Receives the padding of a Data-In segment.
    pad: [u8; 4],
    segment: Vec<u8>,
    iovs: Vec<libc::iovec>,
    msg: libc::msghdr,
    phase: Phase,
    /// The linked timeout was armed while commands were in flight.
    armed_busy: bool,
}

// SAFETY: the raw pointers in `iovs` and `msg` refer either to the boxed
// transfer itself, to command buffers retained by the engine's tracker,
// or to static padding. All move together with the engine, which is used
// by one thread at a time.
unsafe impl Send for Transfer {}

impl Transfer {
    fn new(bhs: Bhs, phase: Phase) -> Box<Self> {
        Box::new(Transfer {
            bhs,
            pad: [0; 4],
            segment: Vec::new(),
            iovs: Vec::new(),
            // SAFETY: msghdr is a plain C struct for which all-zero is valid.
            msg: unsafe { mem::zeroed() },
            phase,
            armed_busy: false,
        })
    }

    /// A transfer sending `pdu`.
    fn send(pdu: OutPdu) -> Box<Self> {
        let mut t = Self::new(pdu.bhs, Phase::Send { key: pdu.key });
        let mut iovs = Vec::with_capacity(1 + pdu.data.len());
        iovs.push(libc::iovec {
            iov_base: t.bhs.as_mut_ptr().cast(),
            iov_len: BHS_LEN,
        });
        iovs.extend(pdu.data);
        t.set_iovs(iovs);
        t
    }

    /// A transfer receiving a BHS.
    fn recv() -> Box<Self> {
        let mut t = Self::new([0; BHS_LEN], Phase::RecvHeader);
        let iov = libc::iovec {
            iov_base: t.bhs.as_mut_ptr().cast(),
            iov_len: BHS_LEN,
        };
        t.set_iovs(vec![iov]);
        t
    }

    fn set_iovs(&mut self, iovs: Vec<libc::iovec>) {
        self.iovs = iovs;
        self.msg = msghdr_for(&mut self.iovs);
    }

    /// Consumes `n` transferred bytes. Returns true if bytes remain.
    fn advance(&mut self, n: usize) -> bool {
        let mut iovs = mem::take(&mut self.iovs);
        advance_iovecs(&mut iovs, n);
        let more = iovecs_len(&iovs) > 0;
        self.set_iovs(iovs);
        more
    }
}

pub(crate) struct IscsiUring {
    conn: IscsiConn,
    limits: LuLimits,
    size: u64,
    ring: IoUring,
    completions: CompletionCommon,
    tracker: Tracker,
    next_key: u64,
    /// Every command not yet ended, keyed by engine key.
    chunks: HashMap<u64, Chunk>,
    /// Keys of commands waiting to be started.
    queue: VecDeque<u64>,
    /// PDUs answering the target, sent before new commands.
    out: VecDeque<OutPdu>,
    send: Option<Box<Transfer>>,
    recv: Option<Box<Transfer>>,
    /// Outcomes that arrived while a send still referenced the buffer of
    /// their command.
    deferred: Vec<Outcome>,
    /// Results of internal requests (blocking flushes).
    internal: HashMap<u64, i32>,
    /// Socket timeout; the kernel copies it when a linked timeout is
    /// submitted.
    timeout: Option<types::Timespec>,
}

impl IscsiUring {
    pub(crate) fn new(conn: IscsiConn, limits: LuLimits, size: u64) -> io::Result<Self> {
        let ring = IoUring::new(RING_ENTRIES)?;
        let completions = CompletionCommon::new();
        ring.submitter()
            .register_eventfd(completions.notifier().as_raw_fd())?;
        let mut engine = Self {
            timeout: conn.socket_timeout().map(types::Timespec::from),
            conn,
            limits,
            size,
            ring,
            completions,
            tracker: Tracker::new(limits),
            next_key: 0,
            chunks: HashMap::new(),
            queue: VecDeque::new(),
            out: VecDeque::new(),
            send: None,
            recv: None,
            deferred: Vec::new(),
            internal: HashMap::new(),
        };
        engine.submit_pending();
        Ok(engine)
    }

    fn idle(&self) -> bool {
        self.send.is_none() && self.out.is_empty() && self.chunks.is_empty()
    }

    /// Queues `entry`, followed by a linked timeout when a socket timeout
    /// is configured.
    fn push(&mut self, entry: squeue::Entry) -> io::Result<()> {
        let result = match &self.timeout {
            // SAFETY: the entry references a boxed Transfer that stays alive
            // until its completion is reaped, and the kernel copies the
            // timespec when the linked timeout is submitted.
            Some(timeout) => unsafe {
                self.ring.submission().push_multiple(&[
                    entry.flags(squeue::Flags::IO_LINK),
                    opcode::LinkTimeout::new(timeout)
                        .build()
                        .user_data(TIMEOUT_TAG),
                ])
            },
            // SAFETY: as above.
            None => unsafe { self.ring.submission().push(&entry) },
        };
        result.map_err(|_| io::Error::other("io_uring submission queue is full"))
    }

    fn submit_send(&mut self) -> io::Result<()> {
        let t = self.send.as_ref().unwrap();
        let entry = opcode::SendMsg::new(types::Fd(self.conn.fd()), &t.msg)
            .flags(libc::MSG_NOSIGNAL as u32)
            .build()
            .user_data(SEND_TAG);
        self.push(entry).inspect_err(|_| self.send = None)
    }

    fn submit_recv(&mut self) -> io::Result<()> {
        let busy = !self.chunks.is_empty();
        let t = self.recv.as_mut().unwrap();
        t.armed_busy = busy;
        let entry = opcode::RecvMsg::new(types::Fd(self.conn.fd()), &mut t.msg)
            .flags(libc::MSG_WAITALL as u32)
            .build()
            .user_data(RECV_TAG);
        self.push(entry).inspect_err(|_| self.recv = None)
    }

    /// Converts a failed SENDMSG or RECVMSG result into an error.
    fn socket_error(&self, res: i32) -> io::Error {
        // Only a linked timeout cancels socket operations.
        if res == -libc::ECANCELED && self.timeout.is_some() {
            self.conn.timeout_error()
        } else {
            io::Error::from_raw_os_error(-res)
        }
    }

    fn next_key(&mut self) -> u64 {
        let key = self.next_key;
        self.next_key = self.next_key.wrapping_add(1);
        key
    }

    fn deliver(&mut self, finished: Finished) {
        match finished {
            Finished::Completion(c) => self.completions.complete(c),
            Finished::Internal { id, errno } => {
                self.internal.insert(id, errno);
            }
        }
    }

    /// Queues `chunk` to be started.
    fn enqueue(&mut self, chunk: Chunk) {
        let key = self.next_key();
        self.chunks.insert(key, chunk);
        self.queue.push_back(key);
    }

    /// Handles the end of a command at the target.
    fn on_outcome(&mut self, outcome: Outcome) {
        // Data-Out the target no longer expects.
        self.out.retain(|pdu| pdu.key != Some(outcome.key));
        if let Some(t) = &self.send
            && matches!(t.phase, Phase::Send { key: Some(k) } if k == outcome.key)
        {
            // The kernel may still reference this command's buffer.
            self.deferred.push(outcome);
            return;
        }
        let Some(chunk) = self.chunks.remove(&outcome.key) else {
            return;
        };
        match self.tracker.command_done(chunk, Some(&outcome)) {
            Next::Retry(chunk) if self.conn.is_dead() => {
                if let Some(finished) = self.tracker.chunk_done(chunk.id, libc::EIO) {
                    self.deliver(finished);
                }
            }
            Next::Retry(chunk) => self.enqueue(chunk),
            Next::Done(Some(finished)) => self.deliver(finished),
            Next::Done(None) => {}
        }
    }

    /// Returns the next PDU to send: answers to the target first, then a
    /// new command if the CmdSN window allows it.
    fn next_pdu(&mut self) -> Option<OutPdu> {
        if let Some(pdu) = self.out.pop_front() {
            return Some(pdu);
        }
        while self.conn.session().window_open() {
            let key = self.queue.pop_front()?;
            let Some(chunk) = self.chunks.get(&key) else {
                continue;
            };
            let (cdb, dir, length, iovs) = self.tracker.command(chunk);
            return Some(
                self.conn
                    .session()
                    .start(key, &cdb, dir, length, iovs, false),
            );
        }
        None
    }

    /// Submits the next PDU if no send is outstanding, and a BHS receive
    /// if none is outstanding.
    fn try_submit_pending(&mut self) -> io::Result<()> {
        if self.send.is_none()
            && let Some(pdu) = self.next_pdu()
        {
            self.send = Some(Transfer::send(pdu));
            self.submit_send()?;
        }
        if self.recv.is_none() {
            self.recv = Some(Transfer::recv());
            self.submit_recv()?;
        }
        self.ring.submit()?;
        Ok(())
    }

    /// Like [`Self::try_submit_pending`], failing the session on error.
    fn submit_pending(&mut self) {
        if let Err(e) = self.try_submit_pending() {
            self.fail(&e);
        }
    }

    fn on_send(&mut self, res: i32) -> io::Result<()> {
        if res == -libc::EINTR || res == -libc::EAGAIN {
            return self.submit_send();
        }
        if res <= 0 {
            return Err(if res == 0 {
                io::Error::new(io::ErrorKind::WriteZero, "iSCSI socket accepted no data")
            } else {
                self.socket_error(res)
            });
        }
        if self.send.as_mut().unwrap().advance(res as usize) {
            return self.submit_send();
        }
        self.send = None;
        for outcome in mem::take(&mut self.deferred) {
            self.on_outcome(outcome);
        }
        Ok(())
    }

    fn on_recv(&mut self, res: i32) -> io::Result<()> {
        if res == -libc::EINTR || res == -libc::EAGAIN {
            return self.submit_recv();
        }
        if res == -libc::ECANCELED
            && self.timeout.is_some()
            && !self.recv.as_ref().unwrap().armed_busy
        {
            // Nothing was expected from the target when this timer started.
            return self.submit_recv();
        }
        if res < 0 {
            return Err(self.socket_error(res));
        }
        if res == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "iSCSI target closed the connection",
            ));
        }
        let t = self.recv.as_mut().unwrap();
        if t.advance(res as usize) {
            return self.submit_recv();
        }

        match t.phase {
            Phase::RecvHeader => {
                let header = Header(t.bhs);
                match self
                    .conn
                    .session()
                    .on_header(&header)
                    .map_err(invalid_data)?
                {
                    Recv::Payload {
                        mut iovs,
                        pad,
                        done,
                    } => {
                        if pad > 0 {
                            iovs.push(libc::iovec {
                                iov_base: t.pad.as_mut_ptr().cast(),
                                iov_len: pad,
                            });
                        }
                        if iovecs_len(&iovs) > 0 {
                            t.phase = Phase::RecvPayload { done };
                            t.set_iovs(iovs);
                            return self.submit_recv();
                        }
                        self.recv = None;
                        if let Some(outcome) = done {
                            self.on_outcome(outcome);
                        }
                    }
                    Recv::Segment { len } => {
                        if len > 0 {
                            t.segment = vec![0; len];
                            let iov = libc::iovec {
                                iov_base: t.segment.as_mut_ptr().cast(),
                                iov_len: len,
                            };
                            t.phase = Phase::RecvSegment;
                            t.set_iovs(vec![iov]);
                            return self.submit_recv();
                        }
                        self.recv = None;
                        self.on_segment(&header, &[])?;
                    }
                }
            }
            Phase::RecvPayload { done } => {
                self.recv = None;
                if let Some(outcome) = done {
                    self.on_outcome(outcome);
                }
            }
            Phase::RecvSegment => {
                let t = self.recv.take().unwrap();
                self.on_segment(&Header(t.bhs), &t.segment)?;
            }
            Phase::Send { .. } => unreachable!(),
        }
        Ok(())
    }

    fn on_segment(&mut self, header: &Header, segment: &[u8]) -> io::Result<()> {
        let events = self
            .conn
            .session()
            .on_segment(header, segment)
            .map_err(invalid_data)?;
        self.out.extend(events.send);
        if let Some(outcome) = events.done {
            self.on_outcome(outcome);
        }
        Ok(())
    }

    /// Pops one completion as `(user_data, result)`.
    fn next_cqe(&mut self) -> Option<(u64, i32)> {
        self.ring
            .completion()
            .next()
            .map(|cqe| (cqe.user_data(), cqe.result()))
    }

    /// Processes every available completion. Returns true if any was found.
    fn process_cqes(&mut self) -> bool {
        let mut any = false;
        while let Some((tag, res)) = self.next_cqe() {
            any = true;
            let result = match tag {
                SEND_TAG => self.on_send(res),
                RECV_TAG => self.on_recv(res),
                // The outcome is reported by the linked operation.
                TIMEOUT_TAG => Ok(()),
                tag => unreachable!("unknown iSCSI io_uring tag {tag}"),
            };
            if let Err(e) = result {
                // This completion was reaped and nothing was resubmitted.
                match tag {
                    SEND_TAG => self.send = None,
                    _ => self.recv = None,
                }
                self.fail(&e);
            }
        }
        if any && !self.conn.is_dead() {
            self.submit_pending();
        }
        any
    }

    /// Waits until the kernel no longer references any transfer.
    ///
    /// The socket must have been shut down so outstanding operations
    /// complete promptly.
    fn drain_kernel(&mut self) {
        while self.send.is_some() || self.recv.is_some() {
            if let Err(e) = self.ring.submit_and_wait(1) {
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                // Memory referenced by the kernel must not be freed.
                error!("Failed waiting for iSCSI io_uring completions, leaking buffers: {e}");
                mem::forget(self.send.take());
                mem::forget(self.recv.take());
                let tracker = Tracker::new(self.limits);
                mem::forget(mem::replace(&mut self.tracker, tracker));
                self.conn.session().clear_tasks();
                self.chunks.clear();
                self.queue.clear();
                self.out.clear();
                self.deferred.clear();
                return;
            }
            while let Some((tag, _)) = self.next_cqe() {
                match tag {
                    SEND_TAG => self.send = None,
                    RECV_TAG => self.recv = None,
                    _ => {}
                }
            }
        }
    }

    /// Tears the session down and fails every pending command at once.
    fn fail(&mut self, e: &io::Error) {
        self.conn.mark_dead(e);
        self.drain_kernel();
        self.conn.session().clear_tasks();
        self.queue.clear();
        self.out.clear();
        // Commands that ended before the failure keep their outcome.
        for outcome in mem::take(&mut self.deferred) {
            self.on_outcome(outcome);
        }
        for (_, chunk) in mem::take(&mut self.chunks) {
            if let Some(finished) = self.tracker.chunk_done(chunk.id, libc::EIO) {
                self.deliver(finished);
            }
        }
    }

    /// Starts a request. Returns the internal id when it has commands.
    fn start(&mut self, added: Added) -> Option<u64> {
        match added {
            Added::Done(finished) => {
                self.deliver(finished);
                None
            }
            Added::Chunks(chunks) => {
                let id = chunks[0].id;
                if self.conn.is_dead() {
                    for chunk in chunks {
                        if let Some(finished) = self.tracker.chunk_done(chunk.id, libc::EIO) {
                            self.deliver(finished);
                        }
                    }
                    return Some(id);
                }
                for chunk in chunks {
                    self.enqueue(chunk);
                }
                self.submit_pending();
                Some(id)
            }
        }
    }

    /// Drives the ring until internal request `id` completes.
    fn wait_internal(&mut self, id: u64) -> i32 {
        loop {
            if let Some(errno) = self.internal.remove(&id) {
                return errno;
            }
            if self.conn.is_dead() && !self.chunks.values().any(|c| c.id == id) {
                return libc::EIO;
            }
            match self.ring.submit_and_wait(1) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.fail(&e);
                    continue;
                }
            }
            self.process_cqes();
        }
    }
}

impl AsyncIo for IscsiUring {
    fn notifier(&self) -> &EventFd {
        self.completions.notifier()
    }

    fn submit_data_operation(&mut self, op: AsyncIoOperation) -> AsyncIoResult<()> {
        op.validate_bounds(self.size)?;
        let added = self.tracker.add_data(op);
        self.start(added);
        Ok(())
    }

    fn fsync(&mut self, user_data: Option<u64>) -> AsyncIoResult<()> {
        let added = self.tracker.add_flush(user_data);
        match (user_data, self.start(added)) {
            (None, Some(id)) => match self.wait_internal(id) {
                0 => Ok(()),
                errno => Err(AsyncIoError::Fsync(io::Error::from_raw_os_error(errno))),
            },
            _ => Ok(()),
        }
    }

    fn punch_hole(&mut self, offset: u64, length: u64, user_data: u64) -> AsyncIoResult<()> {
        let added = self.tracker.add_write_same(offset, length, true, user_data);
        self.start(added);
        Ok(())
    }

    fn write_zeroes(&mut self, offset: u64, length: u64, user_data: u64) -> AsyncIoResult<()> {
        let added = self
            .tracker
            .add_write_same(offset, length, false, user_data);
        self.start(added);
        Ok(())
    }

    fn next_completed_request(&mut self) -> Option<AsyncIoCompletion> {
        loop {
            if let Some(completion) = self.completions.next_completed() {
                return Some(completion);
            }
            if !self.process_cqes() {
                return None;
            }
        }
    }

    fn alignment(&self) -> Option<u64> {
        None
    }
}

impl Drop for IscsiUring {
    fn drop(&mut self) {
        if self.idle() {
            self.conn.disconnect();
        } else {
            self.conn.close();
        }
        self.drain_kernel();
    }
}
