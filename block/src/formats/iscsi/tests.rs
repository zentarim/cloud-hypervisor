// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0
// Added in this fork for non-local disk backends. See NOTICE.

//! Open and engine tests against an in-process fake iSCSI target.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::login::tests::{login_response, target_answers};
use super::login::{recv_pdu, send_pdu};
use super::pdu::*;
use super::{IscsiDisk, IscsiOpenOptions, IscsiSocketOptions};
use crate::async_io::{AsyncIo, AsyncIoCompletion, AsyncIoOperation, OwnedIoBuffer};
use crate::disk_file::{AsyncDiskFile, DiskSize, Geometry, SparseCapable};
use crate::error::BlockResult;

const BLOCK: usize = 512;
const BLOCKS: usize = 2048;
const SIZE: usize = BLOCK * BLOCKS;
const INITIATOR: &str = "iqn.2026-01.com.example:initiator";
const TARGET: &str = "iqn.2026-01.com.example:target";

/// Behaviour knobs for the fake target.
#[derive(Clone)]
struct Config {
    immediate_data: bool,
    /// MaxRecvDataSegmentLength declared by the target.
    mrdsl: u32,
    max_burst: u32,
    /// Largest Data-In PDU sent.
    data_in_size: usize,
    /// Report read status in the last Data-In instead of a SCSI Response.
    status_in_data_in: bool,
    /// Largest R2T issued.
    r2t_size: u32,
    /// Answer these 0-based commands of each session with a unit attention.
    unit_attention_on: Vec<usize>,
    /// Open the session with a closed CmdSN window and reopen it with a
    /// NOP-In ping.
    closed_window: bool,
    /// Close the connection when this command of a session arrives.
    close_on: Option<usize>,
    /// Stop answering from this command of a session on.
    stall_on: Option<usize>,
    /// Answer this command of a session with Data-In at a wrong offset.
    bad_offset_on: Option<usize>,
    write_protected: bool,
    lbpws: bool,
    max_write_same: u64,
    require_chap: bool,
    /// Redirect every login to this port.
    redirect_to: Option<u16>,
    /// Send a NOP-In ping after answering this command of a session.
    ping_after: Option<usize>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            immediate_data: true,
            mrdsl: 8192,
            max_burst: 262144,
            data_in_size: 8192,
            status_in_data_in: false,
            r2t_size: 262144,
            unit_attention_on: Vec::new(),
            closed_window: false,
            close_on: None,
            stall_on: None,
            bad_offset_on: None,
            write_protected: false,
            lbpws: true,
            max_write_same: 0,
            require_chap: false,
            redirect_to: None,
            ping_after: None,
        }
    }
}

#[derive(Default)]
struct Log {
    sessions: usize,
    /// CDB opcodes of the commands received.
    commands: Vec<u8>,
    /// UNMAP bit of each WRITE SAME received.
    write_same_unmap: Vec<bool>,
    nop_replies: usize,
    logouts: usize,
    largest_data_out: usize,
    r2ts: usize,
}

struct FakeTarget {
    port: u16,
    data: Arc<Mutex<Vec<u8>>>,
    log: Arc<Mutex<Log>>,
    stop: Arc<AtomicBool>,
}

impl FakeTarget {
    fn start(config: Config) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let data = Arc::new(Mutex::new(
            (0..SIZE).map(|i| (i % 251) as u8).collect::<Vec<_>>(),
        ));
        let log = Arc::new(Mutex::new(Log::default()));
        let stop = Arc::new(AtomicBool::new(false));
        {
            let (data, log, stop) = (Arc::clone(&data), Arc::clone(&log), Arc::clone(&stop));
            thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let Ok(stream) = stream else { return };
                    let (config, data, log) = (config.clone(), Arc::clone(&data), Arc::clone(&log));
                    thread::spawn(move || {
                        let _ = Session::new(stream, config, data, log).run();
                    });
                }
            });
        }
        FakeTarget {
            port,
            data,
            log,
            stop,
        }
    }

    fn uri(&self) -> String {
        format!("iscsi://127.0.0.1:{}/{TARGET}/0", self.port)
    }

    fn log<T>(&self, f: impl FnOnce(&Log) -> T) -> T {
        f(&self.log.lock().unwrap())
    }
}

impl Drop for FakeTarget {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Wake the accept loop.
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

/// Target side of one session.
struct Session {
    s: TcpStream,
    config: Config,
    data: Arc<Mutex<Vec<u8>>>,
    log: Arc<Mutex<Log>>,
    stat_sn: u32,
    exp_cmd_sn: u32,
    commands: usize,
    /// Commands that arrived while Data-Out was awaited.
    backlog: VecDeque<(Header, Vec<u8>)>,
}

type Result<T> = io::Result<T>;

impl Session {
    fn new(s: TcpStream, config: Config, data: Arc<Mutex<Vec<u8>>>, log: Arc<Mutex<Log>>) -> Self {
        Session {
            s,
            config,
            data,
            log,
            stat_sn: 100,
            exp_cmd_sn: 1,
            commands: 0,
            backlog: VecDeque::new(),
        }
    }

    fn send(&mut self, mut b: Bhs, data: &[u8]) -> Result<()> {
        b[5..8].copy_from_slice(&(data.len() as u32).to_be_bytes()[1..]);
        b[28..32].copy_from_slice(&self.exp_cmd_sn.to_be_bytes());
        b[32..36].copy_from_slice(&(self.exp_cmd_sn + 16).to_be_bytes());
        send_pdu(&mut self.s, &b, data)
    }

    fn login(&mut self) -> Result<bool> {
        let (_, text) = recv_pdu(&mut self.s, 1 << 20)?;
        let text = String::from_utf8(text).unwrap();
        assert!(text.contains(&format!("InitiatorName={INITIATOR}\0")));
        assert!(text.contains(&format!("TargetName={TARGET}\0")));
        if let Some(port) = self.config.redirect_to {
            let address = format!("127.0.0.1:{port},1");
            let rsp = login_response(false, 0, 0, (1, 1), 0, &[("TargetAddress", &address)]);
            self.s.write_all(&rsp)?;
            return Ok(false);
        }
        if self.config.require_chap {
            let rsp = login_response(false, 0, 0, (0, 0), 0, &[("AuthMethod", "Reject")]);
            self.s.write_all(&rsp)?;
            return Ok(false);
        }
        let rsp = login_response(true, 0, 1, (0, 0), 0, &[("AuthMethod", "None")]);
        self.s.write_all(&rsp)?;

        recv_pdu(&mut self.s, 1 << 20)?;
        let mrdsl = self.config.mrdsl.to_string();
        let burst = self.config.max_burst.to_string();
        let answers = target_answers(&[
            (
                "ImmediateData",
                if self.config.immediate_data {
                    "Yes"
                } else {
                    "No"
                },
            ),
            ("MaxRecvDataSegmentLength", &mrdsl),
            ("MaxBurstLength", &burst),
            ("FirstBurstLength", &burst),
        ]);
        let keys: Vec<(&str, &str)> = answers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let mut rsp = login_response(true, 1, 3, (0, 0), 1, &keys);
        let max: u32 = if self.config.closed_window { 0 } else { 64 };
        rsp[32..36].copy_from_slice(&max.to_be_bytes());
        self.s.write_all(&rsp)?;
        self.stat_sn = 2;
        self.log.lock().unwrap().sessions += 1;

        if self.config.closed_window {
            thread::sleep(Duration::from_millis(20));
            self.ping()?;
        }
        Ok(true)
    }

    /// Sends a NOP-In ping that asks for a NOP-Out.
    fn ping(&mut self) -> Result<()> {
        let mut nop = [0u8; BHS_LEN];
        nop[0] = OP_NOP_IN;
        nop[1] = FLAG_FINAL;
        nop[16..20].copy_from_slice(&RESERVED_TAG.to_be_bytes());
        nop[20..24].copy_from_slice(&0x1234u32.to_be_bytes());
        nop[24..28].copy_from_slice(&self.stat_sn.to_be_bytes());
        self.send(nop, &[])
    }

    fn run(mut self) -> Result<()> {
        if !self.login()? {
            return Ok(());
        }
        loop {
            let (h, data) = match self.backlog.pop_front() {
                Some(pdu) => pdu,
                None => recv_pdu(&mut self.s, 1 << 24)?,
            };
            match h.opcode() {
                OP_SCSI_CMD => {
                    let n = self.commands;
                    self.commands += 1;
                    self.exp_cmd_sn = u32::from_be_bytes(h.0[24..28].try_into().unwrap()) + 1;
                    if self.config.close_on == Some(n) {
                        return Ok(());
                    }
                    if self.config.stall_on.is_some_and(|s| n >= s) {
                        continue;
                    }
                    self.command(h, data, n)?;
                    if self.config.ping_after == Some(n) {
                        self.ping()?;
                    }
                }
                OP_NOP_OUT => {
                    assert_eq!(h.itt(), RESERVED_TAG);
                    assert_eq!(h.ttt(), 0x1234);
                    self.log.lock().unwrap().nop_replies += 1;
                }
                OP_LOGOUT_REQ => {
                    self.log.lock().unwrap().logouts += 1;
                    return Ok(());
                }
                op => panic!("unexpected opcode {op:#x}"),
            }
        }
    }

    fn response(&mut self, itt: u32, status: u8, sense: Option<(u8, u8)>) -> Result<()> {
        let mut b = [0u8; BHS_LEN];
        b[0] = OP_SCSI_RSP;
        b[1] = FLAG_FINAL;
        b[3] = status;
        b[16..20].copy_from_slice(&itt.to_be_bytes());
        b[24..28].copy_from_slice(&self.stat_sn.to_be_bytes());
        self.stat_sn += 1;
        let mut data = Vec::new();
        if let Some((key, asc)) = sense {
            let mut fixed = vec![0u8; 18];
            fixed[0] = 0x70;
            fixed[2] = key;
            fixed[7] = 10;
            fixed[12] = asc;
            data.extend_from_slice(&(fixed.len() as u16).to_be_bytes());
            data.extend_from_slice(&fixed);
        }
        self.send(b, &data)
    }

    fn data_in(&mut self, itt: u32, payload: &[u8], bad_offset: bool) -> Result<()> {
        let chunks: Vec<&[u8]> = payload.chunks(self.config.data_in_size).collect();
        let mut offset = if bad_offset { BLOCK as u32 } else { 0 };
        for (i, chunk) in chunks.iter().enumerate() {
            let last = i + 1 == chunks.len();
            let mut b = [0u8; BHS_LEN];
            b[0] = OP_DATA_IN;
            if last {
                b[1] = FLAG_FINAL;
                if self.config.status_in_data_in {
                    b[1] |= DATA_IN_STATUS;
                    b[24..28].copy_from_slice(&self.stat_sn.to_be_bytes());
                    self.stat_sn += 1;
                }
            }
            b[16..20].copy_from_slice(&itt.to_be_bytes());
            b[20..24].copy_from_slice(&RESERVED_TAG.to_be_bytes());
            b[36..40].copy_from_slice(&(i as u32).to_be_bytes());
            b[40..44].copy_from_slice(&offset.to_be_bytes());
            self.send(b, chunk)?;
            offset += chunk.len() as u32;
        }
        if !self.config.status_in_data_in || payload.is_empty() {
            self.response(itt, 0, None)?;
        }
        Ok(())
    }

    /// Receives the Data-Out buffer of a write command.
    fn data_out(&mut self, itt: u32, length: usize, mut buf: Vec<u8>) -> Result<Vec<u8>> {
        assert!(buf.len() <= self.config.mrdsl as usize);
        let mut r2t_sn = 0u32;
        while buf.len() < length {
            let len = (length - buf.len()).min(self.config.r2t_size as usize);
            let mut b = [0u8; BHS_LEN];
            b[0] = OP_R2T;
            b[1] = FLAG_FINAL;
            b[16..20].copy_from_slice(&itt.to_be_bytes());
            b[20..24].copy_from_slice(&(0x5000 + r2t_sn).to_be_bytes());
            b[24..28].copy_from_slice(&self.stat_sn.to_be_bytes());
            b[36..40].copy_from_slice(&r2t_sn.to_be_bytes());
            b[40..44].copy_from_slice(&(buf.len() as u32).to_be_bytes());
            b[44..48].copy_from_slice(&(len as u32).to_be_bytes());
            self.send(b, &[])?;
            self.log.lock().unwrap().r2ts += 1;
            let end = buf.len() + len;
            let mut data_sn = 0;
            loop {
                let (h, data) = recv_pdu(&mut self.s, 1 << 24)?;
                if h.opcode() == OP_SCSI_CMD {
                    // Pipelined behind this one.
                    self.backlog.push_back((h, data));
                    continue;
                }
                assert_eq!(h.opcode(), OP_DATA_OUT);
                assert_eq!(h.itt(), itt);
                assert_eq!(h.ttt(), 0x5000 + r2t_sn);
                assert_eq!(h.word36(), data_sn);
                assert_eq!(h.buffer_offset() as usize, buf.len());
                assert!(data.len() <= self.config.mrdsl as usize);
                let mut log = self.log.lock().unwrap();
                log.largest_data_out = log.largest_data_out.max(data.len());
                drop(log);
                buf.extend_from_slice(&data);
                data_sn += 1;
                if h.flags() & FLAG_FINAL != 0 {
                    break;
                }
            }
            assert_eq!(buf.len(), end);
            r2t_sn += 1;
        }
        Ok(buf)
    }

    fn command(&mut self, h: Header, imm: Vec<u8>, n: usize) -> Result<()> {
        let cdb: [u8; 16] = h.0[32..48].try_into().unwrap();
        let itt = h.itt();
        let edtl = h.ttt() as usize;
        if !self.config.immediate_data {
            assert!(imm.is_empty());
        }
        let mut log = self.log.lock().unwrap();
        log.commands.push(cdb[0]);
        if cdb[0] == 0x93 {
            log.write_same_unmap.push(cdb[1] & 0x08 != 0);
        }
        drop(log);
        if self.config.unit_attention_on.contains(&n) {
            // Consume the data of a write before failing it.
            if h.flags() & 0x20 != 0 {
                self.data_out(itt, edtl, imm)?;
            }
            return self.response(itt, 2, Some((6, 0x29)));
        }
        let lba = u64::from_be_bytes(cdb[2..10].try_into().unwrap()) as usize;
        let blocks = u32::from_be_bytes(cdb[10..14].try_into().unwrap()) as usize;
        match cdb[0] {
            0x00 | 0x35 => self.response(itt, 0, None),
            0x12 => {
                let reply = match (cdb[1] & 1, cdb[2]) {
                    (0, _) => {
                        let mut d = vec![0u8; 36];
                        d[4] = 31;
                        d
                    }
                    (_, 0x00) => vec![0, 0, 0, 3, 0x00, 0xb0, 0xb2],
                    (_, 0xb0) => {
                        let mut d = vec![0u8; 64];
                        d[1] = 0xb0;
                        d[3] = 0x3c;
                        d[12..16].copy_from_slice(&8u32.to_be_bytes());
                        d[36..44].copy_from_slice(&self.config.max_write_same.to_be_bytes());
                        d
                    }
                    (_, 0xb2) => vec![
                        0,
                        0xb2,
                        0,
                        4,
                        0,
                        if self.config.lbpws { 0x40 } else { 0 },
                        0,
                        0,
                    ],
                    _ => return self.response(itt, 2, Some((5, 0x24))),
                };
                let len = reply.len().min(edtl);
                self.data_in(itt, &reply[..len], false)
            }
            0x9e => {
                let mut d = vec![0u8; 32];
                d[0..8].copy_from_slice(&(BLOCKS as u64 - 1).to_be_bytes());
                d[8..12].copy_from_slice(&(BLOCK as u32).to_be_bytes());
                d[13] = 3;
                self.data_in(itt, &d, false)
            }
            0x1a => {
                let d = [3, 0, if self.config.write_protected { 0x80 } else { 0 }, 0];
                self.data_in(itt, &d, false)
            }
            0x88 => {
                assert_eq!(edtl, blocks * BLOCK);
                let range = lba * BLOCK..(lba + blocks) * BLOCK;
                let payload = self.data.lock().unwrap()[range].to_vec();
                let bad = self.config.bad_offset_on == Some(n);
                self.data_in(itt, &payload, bad)
            }
            0x8a => {
                assert_eq!(edtl, blocks * BLOCK);
                let buf = self.data_out(itt, edtl, imm)?;
                self.data.lock().unwrap()[lba * BLOCK..(lba + blocks) * BLOCK]
                    .copy_from_slice(&buf);
                self.response(itt, 0, None)
            }
            0x93 => {
                assert_eq!(edtl, BLOCK);
                let buf = self.data_out(itt, edtl, imm)?;
                let mut data = self.data.lock().unwrap();
                for b in 0..blocks {
                    let at = (lba + b) * BLOCK;
                    data[at..at + BLOCK].copy_from_slice(&buf);
                }
                drop(data);
                self.response(itt, 0, None)
            }
            op => panic!("unexpected CDB opcode {op:#x}"),
        }
    }
}

/// Engines to run the tests with: `true` for io_uring.
fn engines() -> Vec<bool> {
    #[allow(unused_mut)]
    let mut v = vec![false];
    #[cfg(feature = "io_uring")]
    if super::engine_uring::supported(true) {
        v.push(true);
    }
    v
}

fn open_disk(
    target: &FakeTarget,
    readonly: bool,
    socket: IscsiSocketOptions,
    uring: bool,
) -> BlockResult<IscsiDisk> {
    IscsiDisk::open(&IscsiOpenOptions {
        uri: &target.uri(),
        initiator_name: INITIATOR,
        readonly,
        use_io_uring: uring,
        socket,
    })
}

fn open(target: &FakeTarget, uring: bool) -> (IscsiDisk, Box<dyn AsyncIo>) {
    let disk = open_disk(target, false, IscsiSocketOptions::default(), uring).unwrap();
    let io = disk.create_async_io(64).unwrap();
    (disk, io)
}

/// Waits until `n` completions are available and returns them.
fn wait_n(io: &mut dyn AsyncIo, n: usize) -> Vec<AsyncIoCompletion> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut out = Vec::new();
    while out.len() < n {
        match io.next_completed_request() {
            Some(c) => out.push(c),
            None => {
                assert!(Instant::now() < deadline, "requests did not complete");
                thread::sleep(Duration::from_millis(1));
            }
        }
    }
    out
}

/// Waits for the completion of `user_data`.
fn wait(io: &mut dyn AsyncIo, user_data: u64) -> AsyncIoCompletion {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(c) = io.next_completed_request() {
            assert_eq!(c.user_data, user_data);
            return c;
        }
        assert!(
            Instant::now() < deadline,
            "request {user_data} did not complete"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

fn write(io: &mut dyn AsyncIo, offset: usize, data: Vec<u8>, user_data: u64) -> i32 {
    let op =
        AsyncIoOperation::write_from_vec(offset as i64, OwnedIoBuffer::from_vec(data), user_data);
    io.submit_data_operation(op).unwrap();
    wait(io, user_data).result
}

fn read(io: &mut dyn AsyncIo, offset: usize, len: usize, user_data: u64) -> (i32, Vec<u8>) {
    let op = AsyncIoOperation::read_to_vec(
        offset as i64,
        OwnedIoBuffer::from_vec(vec![0; len]),
        user_data,
    );
    io.submit_data_operation(op).unwrap();
    let c = wait(io, user_data);
    let data = c.buffer.map(|b| b.as_slice().to_vec()).unwrap_or_default();
    (c.result, data)
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(7).wrapping_add(seed))
        .collect()
}

#[test]
fn open_probes_the_lu() {
    let target = FakeTarget::start(Config::default());
    let (disk, _io) = open(&target, false);
    assert_eq!(disk.logical_size().unwrap(), SIZE as u64);
    let topology = disk.topology();
    assert_eq!(topology.logical_block_size, 512);
    assert_eq!(topology.physical_block_size, 4096);
    assert_eq!(topology.optimal_io_size, 4096);
    assert!(disk.supports_sparse_operations());
    assert_eq!(&target.log(|l| l.commands.clone())[..2], &[0x00, 0x12]);
}

#[test]
fn write_then_read() {
    for uring in engines() {
        for config in [
            Config::default(),
            // Small segments: immediate data, several R2Ts and Data-Out PDUs.
            Config {
                mrdsl: 1024,
                r2t_size: 3072,
                data_in_size: 1000,
                ..Config::default()
            },
            Config {
                immediate_data: false,
                status_in_data_in: true,
                ..Config::default()
            },
            // Commands larger than MaxBurstLength are split.
            Config {
                max_burst: 4096,
                ..Config::default()
            },
        ] {
            let target = FakeTarget::start(config.clone());
            let (_disk, mut io) = open(&target, uring);
            let data = pattern(40 * BLOCK, 3);
            assert_eq!(
                write(io.as_mut(), 8 * BLOCK, data.clone(), 1),
                data.len() as i32
            );
            assert_eq!(
                &target.data.lock().unwrap()[8 * BLOCK..48 * BLOCK],
                &data[..]
            );
            let (res, back) = read(io.as_mut(), 8 * BLOCK, data.len(), 2);
            assert_eq!(res, data.len() as i32);
            assert_eq!(back, data);
            if config.mrdsl == 1024 {
                assert_eq!(target.log(|l| l.largest_data_out), 1024);
            }
        }
    }
}

#[test]
fn pipelined_requests() {
    for uring in engines() {
        let target = FakeTarget::start(Config {
            mrdsl: 1024,
            r2t_size: 2048,
            max_burst: 4096,
            data_in_size: 1000,
            ..Config::default()
        });
        let (_disk, mut io) = open(&target, uring);
        let len = 24 * BLOCK;
        for i in 0..8 {
            let op = AsyncIoOperation::write_from_vec(
                (i * len) as i64,
                OwnedIoBuffer::from_vec(pattern(len, i as u8)),
                i as u64,
            );
            io.submit_data_operation(op).unwrap();
        }
        for c in wait_n(io.as_mut(), 8) {
            assert_eq!(c.result, len as i32, "write {}", c.user_data);
        }
        for i in 0..8 {
            let op = AsyncIoOperation::read_to_vec(
                (i * len) as i64,
                OwnedIoBuffer::from_vec(vec![0; len]),
                i as u64,
            );
            io.submit_data_operation(op).unwrap();
        }
        for c in wait_n(io.as_mut(), 8) {
            assert_eq!(c.result, len as i32, "read {}", c.user_data);
            let data = c.buffer.unwrap().as_slice().to_vec();
            assert_eq!(data, pattern(len, c.user_data as u8));
        }
    }
}

#[test]
fn unaligned_request_fails() {
    for uring in engines() {
        let target = FakeTarget::start(Config::default());
        let (_disk, mut io) = open(&target, uring);
        assert_eq!(write(io.as_mut(), 100, vec![0; BLOCK], 1), -libc::EINVAL);
    }
}

#[test]
fn flush_and_write_same() {
    for uring in engines() {
        let target = FakeTarget::start(Config {
            max_write_same: 16,
            ..Config::default()
        });
        let (_disk, mut io) = open(&target, uring);
        io.fsync(Some(1)).unwrap();
        assert_eq!(wait(io.as_mut(), 1).result, 0);
        io.fsync(None).unwrap();

        io.punch_hole(4 * BLOCK as u64, 20 * BLOCK as u64, 2)
            .unwrap();
        assert_eq!(wait(io.as_mut(), 2).result, 0);
        io.write_zeroes(100 * BLOCK as u64, BLOCK as u64, 3)
            .unwrap();
        assert_eq!(wait(io.as_mut(), 3).result, 0);

        let data = target.data.lock().unwrap().clone();
        assert!(data[4 * BLOCK..24 * BLOCK].iter().all(|b| *b == 0));
        assert!(data[100 * BLOCK..101 * BLOCK].iter().all(|b| *b == 0));
        assert_ne!(data[24 * BLOCK], 0);
        let commands = target.log(|l| l.commands.clone());
        assert_eq!(
            commands[commands.len() - 5..],
            [0x35, 0x35, 0x93, 0x93, 0x93]
        );
        // WRITE SAME with UNMAP split by the 16 block limit, then one without.
        assert_eq!(
            target.log(|l| l.write_same_unmap.clone()),
            [true, true, false]
        );
    }
}

#[test]
fn unit_attention_is_retried() {
    for uring in engines() {
        // Commands 0-7 belong to the probe, whose TEST UNIT READY is
        // retried; 8 is the first engine command.
        let target = FakeTarget::start(Config {
            unit_attention_on: vec![0, 8, 9],
            ..Config::default()
        });
        let (_disk, mut io) = open(&target, uring);
        let data = pattern(BLOCK, 9);
        assert_eq!(write(io.as_mut(), 0, data.clone(), 1), BLOCK as i32);
        assert_eq!(&target.data.lock().unwrap()[..BLOCK], &data[..]);

        let target = FakeTarget::start(Config {
            unit_attention_on: (7..20).collect(),
            ..Config::default()
        });
        let (_disk, mut io) = open(&target, uring);
        assert_eq!(write(io.as_mut(), 0, vec![0; BLOCK], 1), -libc::EAGAIN);
    }
}

#[test]
fn closed_window_is_reopened_by_nop_in() {
    for uring in engines() {
        let target = FakeTarget::start(Config {
            closed_window: true,
            ..Config::default()
        });
        let (_disk, mut io) = open(&target, uring);
        let (res, _) = read(io.as_mut(), 0, BLOCK, 1);
        assert_eq!(res, BLOCK as i32);
        assert_eq!(target.log(|l| l.nop_replies), 1);
    }
}

#[test]
fn ping_is_answered() {
    for uring in engines() {
        // Command 6 is the last of the probe.
        let target = FakeTarget::start(Config {
            ping_after: Some(6),
            ..Config::default()
        });
        let (_disk, mut io) = open(&target, uring);
        if uring {
            // Answered without any request in flight.
            let deadline = Instant::now() + Duration::from_secs(5);
            while target.log(|l| l.nop_replies) == 0 {
                assert!(io.next_completed_request().is_none());
                assert!(Instant::now() < deadline, "ping not answered");
                thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(read(io.as_mut(), 0, BLOCK, 1).0, BLOCK as i32);
        assert_eq!(target.log(|l| l.nop_replies), 1);
    }
}

#[test]
fn reconnects_on_reactivation() {
    for uring in engines() {
        let target = FakeTarget::start(Config::default());
        let (disk, io) = open(&target, uring);
        drop(io);
        let mut io = disk.create_async_io(64).unwrap();
        let (res, _) = read(io.as_mut(), 0, BLOCK, 1);
        assert_eq!(res, BLOCK as i32);
        drop(io);
        let clone = disk.try_clone().unwrap();
        let mut io = clone.create_async_io(64).unwrap();
        assert_eq!(read(io.as_mut(), 0, BLOCK, 2).0, BLOCK as i32);
        drop(io);
        assert_eq!(target.log(|l| l.sessions), 3);
        // Idle sessions log out.
        let deadline = Instant::now() + Duration::from_secs(5);
        while target.log(|l| l.logouts) < 3 {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
    }
}

#[test]
fn lost_session_fails_fast() {
    for uring in engines() {
        let target = FakeTarget::start(Config {
            close_on: Some(8),
            ..Config::default()
        });
        let (_disk, mut io) = open(&target, uring);
        assert_eq!(read(io.as_mut(), 0, BLOCK, 1).0, BLOCK as i32);
        assert_eq!(read(io.as_mut(), 0, BLOCK, 2).0, -libc::EIO);
        let start = Instant::now();
        assert_eq!(write(io.as_mut(), 0, vec![0; BLOCK], 3), -libc::EIO);
        assert!(start.elapsed() < Duration::from_millis(100));
    }
}

#[test]
fn socket_timeout_fails_stalled_requests() {
    for uring in engines() {
        let target = FakeTarget::start(Config {
            stall_on: Some(7),
            ..Config::default()
        });
        let socket = IscsiSocketOptions::new(None, Some(Duration::from_millis(200)), None);
        let disk = open_disk(&target, false, socket, uring).unwrap();
        let mut io = disk.create_async_io(64).unwrap();
        // An idle session outlives the socket timeout.
        thread::sleep(Duration::from_millis(500));
        assert!(io.next_completed_request().is_none());
        let start = Instant::now();
        assert_eq!(read(io.as_mut(), 0, BLOCK, 1).0, -libc::EIO);
        assert!(start.elapsed() < Duration::from_secs(5));
        let start = Instant::now();
        assert_eq!(read(io.as_mut(), 0, BLOCK, 2).0, -libc::EIO);
        assert!(start.elapsed() < Duration::from_millis(100));
        // Teardown doesn't wait for the stalled target.
        let start = Instant::now();
        drop(io);
        assert!(start.elapsed() < Duration::from_millis(100));
    }
}

#[test]
fn hostile_data_in_kills_the_session() {
    for uring in engines() {
        let target = FakeTarget::start(Config {
            bad_offset_on: Some(7),
            ..Config::default()
        });
        let (_disk, mut io) = open(&target, uring);
        assert_eq!(read(io.as_mut(), 0, 2 * BLOCK, 1).0, -libc::EIO);
        assert_eq!(read(io.as_mut(), 0, BLOCK, 2).0, -libc::EIO);
    }
}

#[test]
fn open_failures() {
    let options = IscsiSocketOptions::default();
    let target = FakeTarget::start(Config {
        write_protected: true,
        ..Config::default()
    });
    let err = open_disk(&target, false, options, false).unwrap_err();
    assert!(
        err.to_string().contains("write protected") || format!("{err:?}").contains("ReadOnlyLu")
    );
    open_disk(&target, true, options, false).unwrap();

    let target = FakeTarget::start(Config {
        require_chap: true,
        ..Config::default()
    });
    let err = open_disk(&target, false, options, false).unwrap_err();
    assert!(format!("{err:?}").contains("AuthRequired"), "{err:?}");

    let target = FakeTarget::start(Config {
        lbpws: false,
        ..Config::default()
    });
    let (disk, _io) = open(&target, false);
    assert!(!disk.supports_sparse_operations());
}

#[test]
fn redirect_is_followed_once() {
    let real = FakeTarget::start(Config::default());
    let redirector = FakeTarget::start(Config {
        redirect_to: Some(real.port),
        ..Config::default()
    });
    let (_disk, mut io) = open(&redirector, false);
    assert_eq!(read(io.as_mut(), 0, BLOCK, 1).0, BLOCK as i32);
    assert_eq!(real.log(|l| l.sessions), 1);

    let looping = FakeTarget::start(Config {
        redirect_to: Some(redirector.port),
        ..Config::default()
    });
    let err = open_disk(&looping, false, IscsiSocketOptions::default(), false).unwrap_err();
    assert!(format!("{err:?}").contains("TooManyRedirects"), "{err:?}");
}
