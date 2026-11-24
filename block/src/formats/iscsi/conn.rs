// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0
// Added in this fork for non-local disk backends. See NOTICE.

//! iSCSI connection establishment and blocking command execution.
//!
//! Lost connections are not re-established.

use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::os::fd::{AsRawFd, RawFd};
use std::time::{Duration, Instant};
use std::{fmt, io, mem};

use log::{info, warn};
use thiserror::Error;

use super::login::{IscsiLoginError, LoggedIn, LoginOutcome, login, send_pdu};
use super::pdu::{BHS_LEN, Header};
use super::scsi::{Cdb, ScsiStatus};
use super::session::{Dir, Events, OutPdu, Outcome, Recv, Session, advance_iovecs, iovecs_len};
use super::uri::IscsiUri;

/// Default timeout applied to connect and to every login read/write.
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default TCP keep-alive idle time in seconds.
const DEFAULT_KEEPALIVE_IDLE: u32 = 30;
/// Default TCP keep-alive probe interval in seconds.
const DEFAULT_KEEPALIVE_INTERVAL: u32 = 10;
/// Default number of unanswered TCP keep-alive probes.
const DEFAULT_KEEPALIVE_COUNT: u32 = 3;

/// TCP keep-alive settings of an iSCSI connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IscsiTcpKeepalive {
    /// Idle time before the first probe (`TCP_KEEPIDLE`), in seconds.
    pub idle: u32,
    /// Time between probes (`TCP_KEEPINTVL`), in seconds.
    pub interval: u32,
    /// Unanswered probes before the connection is dropped (`TCP_KEEPCNT`).
    pub count: u32,
}

impl IscsiTcpKeepalive {
    /// Uses the default for every value that is `None`.
    pub fn new(idle: Option<u32>, interval: Option<u32>, count: Option<u32>) -> Self {
        Self {
            idle: idle.unwrap_or(DEFAULT_KEEPALIVE_IDLE),
            interval: interval.unwrap_or(DEFAULT_KEEPALIVE_INTERVAL),
            count: count.unwrap_or(DEFAULT_KEEPALIVE_COUNT),
        }
    }
}

/// Socket settings of an iSCSI connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IscsiSocketOptions {
    /// Bounds each TCP connect attempt and every login read/write.
    pub handshake_timeout: Duration,
    /// Bounds every socket operation after login; `None` waits forever.
    pub socket_timeout: Option<Duration>,
    /// TCP keep-alive settings; `None` disables keep-alive.
    pub tcp_keepalive: Option<IscsiTcpKeepalive>,
}

impl IscsiSocketOptions {
    /// Uses the default handshake timeout when `handshake_timeout` is
    /// `None`.
    pub fn new(
        handshake_timeout: Option<Duration>,
        socket_timeout: Option<Duration>,
        tcp_keepalive: Option<IscsiTcpKeepalive>,
    ) -> Self {
        Self {
            handshake_timeout: handshake_timeout.unwrap_or(DEFAULT_HANDSHAKE_TIMEOUT),
            socket_timeout,
            tcp_keepalive,
        }
    }
}

impl Default for IscsiSocketOptions {
    fn default() -> Self {
        Self::new(None, None, None)
    }
}

#[derive(Error, Debug)]
pub enum IscsiConnectError {
    #[error("Failed to connect to iSCSI portal {0}")]
    Connect(String, #[source] io::Error),
    #[error("Failed to configure iSCSI socket")]
    Configure(#[source] io::Error),
    #[error("iSCSI login to {0} failed")]
    Login(String, #[source] IscsiLoginError),
}

fn set_int_option(fd: RawFd, level: i32, name: i32, value: u32) -> io::Result<()> {
    let value = value as libc::c_int;
    // SAFETY: value is a valid c_int for the duration of the call and its
    // size is passed along.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&value as *const libc::c_int).cast(),
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_keepalive(s: &TcpStream, keepalive: &IscsiTcpKeepalive) -> io::Result<()> {
    let fd = s.as_raw_fd();
    set_int_option(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1)?;
    set_int_option(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, keepalive.idle)?;
    set_int_option(
        fd,
        libc::IPPROTO_TCP,
        libc::TCP_KEEPINTVL,
        keepalive.interval,
    )?;
    set_int_option(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, keepalive.count)
}

fn set_timeouts(s: &TcpStream, timeout: Option<Duration>) -> io::Result<()> {
    s.set_read_timeout(timeout)?;
    s.set_write_timeout(timeout)
}

/// Connects to `host:port` with the handshake timeout applied to the TCP
/// connect and to every later socket read/write.
fn connect_stream(host: &str, port: u16, options: &IscsiSocketOptions) -> io::Result<TcpStream> {
    let timeout = options.handshake_timeout;
    let mut last_error = io::Error::new(io::ErrorKind::NotFound, "no address resolved");
    let mut stream = None;
    for addr in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_error = e,
        }
    }
    let s = stream.ok_or(last_error)?;
    s.set_nodelay(true)?;
    if let Some(keepalive) = &options.tcp_keepalive {
        set_keepalive(&s, keepalive)?;
    }
    set_timeouts(&s, Some(timeout))?;
    Ok(s)
}

fn display_address(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Random ISID of the "random" type (RFC 7143, section 10.12.5).
fn random_isid() -> [u8; 6] {
    let bytes = uuid::Uuid::new_v4().into_bytes();
    let mut isid = [0u8; 6];
    isid.copy_from_slice(&bytes[..6]);
    isid[0] = 0x80;
    isid
}

/// Logs in to the portal of `uri`, following at most one redirect.
/// Every connect and login operation is bounded by the handshake timeout.
fn connect_and_login(
    uri: &IscsiUri,
    initiator_name: &str,
    options: &IscsiSocketOptions,
) -> Result<(TcpStream, LoggedIn), IscsiConnectError> {
    let mut host = uri.host.clone();
    let mut port = uri.port;
    let isid = random_isid();
    let started = Instant::now();
    for redirects in 0..2 {
        let address = display_address(&host, port);
        let mut stream = connect_stream(&host, port, options)
            .map_err(|e| IscsiConnectError::Connect(address.clone(), e))?;
        match login(&mut stream, initiator_name, &uri.target, isid)
            .map_err(|e| IscsiConnectError::Login(address.clone(), e))?
        {
            LoginOutcome::LoggedIn(logged_in) => return Ok((stream, logged_in)),
            LoginOutcome::Redirect { host: h, port: p } => {
                if redirects > 0 || started.elapsed() >= options.handshake_timeout {
                    return Err(IscsiConnectError::Login(
                        address,
                        IscsiLoginError::TooManyRedirects,
                    ));
                }
                info!(
                    "iSCSI target {address} redirected the login to {}",
                    display_address(&h, p)
                );
                host = h;
                port = p;
            }
        }
    }
    unreachable!("the loop returns on its second iteration")
}

/// One logged-in iSCSI session over a single TCP connection.
pub(crate) struct IscsiConn {
    stream: TcpStream,
    session: Session,
    socket_timeout: Option<Duration>,
    dead: bool,
}

impl fmt::Debug for IscsiConn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IscsiConn")
            .field("fd", &self.stream.as_raw_fd())
            .field("params", self.session.params())
            .field("dead", &self.dead)
            .finish()
    }
}

impl IscsiConn {
    /// Connects to the portal of `uri` and logs a session in.
    pub(crate) fn connect(
        uri: &IscsiUri,
        initiator_name: &str,
        options: &IscsiSocketOptions,
    ) -> Result<Self, IscsiConnectError> {
        let (stream, logged_in) = connect_and_login(uri, initiator_name, options)?;
        Self::from_parts(stream, &logged_in, uri.lun_field(), options.socket_timeout)
            .map_err(IscsiConnectError::Configure)
    }

    /// Wraps a logged-in stream, applying `socket_timeout` to it.
    pub(crate) fn from_parts(
        stream: TcpStream,
        logged_in: &LoggedIn,
        lun: [u8; 8],
        socket_timeout: Option<Duration>,
    ) -> io::Result<Self> {
        set_timeouts(&stream, socket_timeout)?;
        Ok(Self {
            stream,
            session: Session::new(logged_in, lun),
            socket_timeout,
            dead: false,
        })
    }

    pub(crate) fn session(&mut self) -> &mut Session {
        &mut self.session
    }

    pub(crate) fn fd(&self) -> RawFd {
        self.stream.as_raw_fd()
    }

    #[cfg_attr(not(feature = "io_uring"), allow(dead_code))]
    pub(crate) fn socket_timeout(&self) -> Option<Duration> {
        self.socket_timeout
    }

    /// Error reported when a socket operation exceeds the socket timeout.
    pub(crate) fn timeout_error(&self) -> io::Error {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "iSCSI socket operation timed out after {:?}",
                self.socket_timeout.unwrap_or_default()
            ),
        )
    }

    #[cfg_attr(not(feature = "io_uring"), allow(dead_code))]
    pub(crate) fn is_dead(&self) -> bool {
        self.dead
    }

    /// Marks the session unusable and shuts the socket down.
    ///
    /// Logs once; later calls are silent.
    pub(crate) fn mark_dead(&mut self, reason: &dyn fmt::Display) {
        if !self.dead {
            warn!("iSCSI session lost, failing all further I/O: {reason}");
            self.dead = true;
            let _ = self.stream.shutdown(Shutdown::Both);
        }
    }

    /// Sends all bytes described by `iovs`.
    ///
    /// # Safety
    ///
    /// `iovs` must describe memory valid for reads for the duration of the
    /// call.
    unsafe fn send_all(&mut self, mut iovs: Vec<libc::iovec>) -> io::Result<()> {
        while iovecs_len(&iovs) > 0 {
            let msg = msghdr_for(&mut iovs);
            // SAFETY: msg describes iovecs that the caller guarantees are valid
            // for reads for the duration of this call.
            let n = unsafe { libc::sendmsg(self.fd(), &msg, libc::MSG_NOSIGNAL) };
            if n < 0 {
                match io::Error::last_os_error() {
                    e if e.kind() == io::ErrorKind::Interrupted => continue,
                    // The socket is blocking, so only SO_SNDTIMEO yields this.
                    e if e.kind() == io::ErrorKind::WouldBlock => return Err(self.timeout_error()),
                    e => return Err(e),
                }
            }
            advance_iovecs(&mut iovs, n as usize);
        }
        Ok(())
    }

    /// Fills all bytes described by `iovs`.
    ///
    /// # Safety
    ///
    /// `iovs` must describe memory valid for writes for the duration of the
    /// call.
    unsafe fn recv_all(&mut self, mut iovs: Vec<libc::iovec>) -> io::Result<()> {
        while iovecs_len(&iovs) > 0 {
            let mut msg = msghdr_for(&mut iovs);
            // SAFETY: msg describes iovecs that the caller guarantees are valid
            // for writes for the duration of this call.
            let n = unsafe { libc::recvmsg(self.fd(), &mut msg, libc::MSG_WAITALL) };
            if n < 0 {
                match io::Error::last_os_error() {
                    e if e.kind() == io::ErrorKind::Interrupted => continue,
                    // The socket is blocking, so only SO_RCVTIMEO yields this.
                    e if e.kind() == io::ErrorKind::WouldBlock => return Err(self.timeout_error()),
                    e => return Err(e),
                }
            }
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "iSCSI target closed the connection",
                ));
            }
            advance_iovecs(&mut iovs, n as usize);
        }
        Ok(())
    }

    fn recv_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: iov describes `buf`, which is exclusively borrowed for the
        // duration of this call.
        unsafe { self.recv_all(vec![iov]) }
    }

    /// Sends a PDU produced by the session.
    fn send_pdu(&mut self, pdu: OutPdu) -> io::Result<()> {
        let mut bhs = pdu.bhs;
        let mut iovs = vec![libc::iovec {
            iov_base: bhs.as_mut_ptr().cast(),
            iov_len: BHS_LEN,
        }];
        iovs.extend(pdu.data);
        // SAFETY: the first iovec describes `bhs`, which outlives the call;
        // the others point into buffers of commands that are still in
        // progress, or into static padding.
        unsafe { self.send_all(iovs) }
    }

    /// Receives and processes one PDU. Returns the command outcome it
    /// carried, if any.
    fn recv_one(&mut self) -> io::Result<Option<Outcome>> {
        let mut bhs = [0u8; BHS_LEN];
        self.recv_exact(&mut bhs)?;
        let header = Header(bhs);
        let events = match self.session.on_header(&header).map_err(invalid_data)? {
            Recv::Payload { iovs, pad, done } => {
                // SAFETY: the iovecs point into the buffer of a command in
                // progress, which its owner keeps valid for writes until the
                // command completes.
                unsafe { self.recv_all(iovs)? };
                let mut skip = [0u8; 4];
                self.recv_exact(&mut skip[..pad])?;
                Events {
                    send: Vec::new(),
                    done,
                }
            }
            Recv::Segment { len } => {
                let mut segment = vec![0u8; len];
                self.recv_exact(&mut segment)?;
                self.session
                    .on_segment(&header, &segment)
                    .map_err(invalid_data)?
            }
        };
        for pdu in events.send {
            self.send_pdu(pdu)?;
        }
        Ok(events.done)
    }

    /// Runs one command to completion.
    ///
    /// An `Err` means the session is unusable and has been marked dead.
    ///
    /// # Safety
    ///
    /// `iovs` must describe `length` bytes of memory valid for writes
    /// (reads) or reads (writes) for the duration of the call.
    pub(crate) unsafe fn execute(
        &mut self,
        cdb: &Cdb,
        dir: Dir,
        length: u32,
        iovs: Vec<libc::iovec>,
        allow_underflow: bool,
    ) -> io::Result<Outcome> {
        if self.dead {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        debug_assert_eq!(iovecs_len(&iovs), length as usize);
        let result = self.execute_inner(cdb, dir, length, iovs, allow_underflow);
        if let Err(e) = &result {
            self.mark_dead(e);
        }
        result
    }

    fn execute_inner(
        &mut self,
        cdb: &Cdb,
        dir: Dir,
        length: u32,
        iovs: Vec<libc::iovec>,
        allow_underflow: bool,
    ) -> io::Result<Outcome> {
        // A closed CmdSN window is reopened by a PDU from the target, such
        // as a NOP-In.
        while !self.session.window_open() {
            if self.recv_one()?.is_some() {
                return Err(invalid_data("status for a command that was not sent"));
            }
        }
        let pdu = self
            .session
            .start(0, cdb, dir, length, iovs, allow_underflow);
        self.send_pdu(pdu)?;
        loop {
            if let Some(outcome) = self.recv_one()? {
                return Ok(outcome);
            }
        }
    }

    /// Runs a command without data transfer, or reading into a new buffer
    /// of `length` bytes, at open time. Returns the status and the data
    /// transferred.
    pub(crate) fn query(&mut self, cdb: &Cdb, length: u32) -> io::Result<(ScsiStatus, Vec<u8>)> {
        let mut buf = vec![0u8; length as usize];
        let iovs = if length > 0 {
            vec![libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            }]
        } else {
            Vec::new()
        };
        let dir = if length > 0 { Dir::Read } else { Dir::None };
        // SAFETY: iovs describe `buf`, which outlives the call.
        let outcome = unsafe { self.execute(cdb, dir, length, iovs, true)? };
        if outcome.errno != 0 {
            return Err(io::Error::from_raw_os_error(outcome.errno));
        }
        buf.truncate(outcome.transferred as usize);
        Ok((outcome.status, buf))
    }

    /// Sends a Logout Request if the session is alive and idle, without
    /// waiting for the response, then shuts the socket down.
    pub(crate) fn disconnect(&mut self) {
        if !self.dead && !self.session.has_tasks() {
            let bhs = self.session.logout();
            let _ = send_pdu(&mut self.stream, &bhs, &[]);
        }
        self.close();
    }

    /// Shuts the socket down without notifying the target.
    pub(crate) fn close(&mut self) {
        self.dead = true;
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

pub(crate) fn invalid_data(e: impl fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

/// Builds a `msghdr` describing `iovs`.
pub(crate) fn msghdr_for(iovs: &mut [libc::iovec]) -> libc::msghdr {
    // SAFETY: msghdr is a plain C struct for which all-zero is valid.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = iovs.as_mut_ptr();
    msg.msg_iovlen = iovs.len() as _;
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isid_is_random_type() {
        let a = random_isid();
        let b = random_isid();
        assert_eq!(a[0], 0x80);
        assert_ne!(a, b);
    }

    #[test]
    fn address_display() {
        assert_eq!(display_address("fd00::1", 3260), "[fd00::1]:3260");
        assert_eq!(display_address("host", 3261), "host:3261");
    }
}
