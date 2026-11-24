// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0
// Added in this fork for non-local disk backends. See NOTICE.

//! Blocking iSCSI I/O engine.
//!
//! Each request runs to completion before `submit_*` returns, so at most
//! one SCSI command is in flight on the session.

use std::io;

use vmm_sys_util::eventfd::EventFd;

use super::conn::IscsiConn;
use super::request::{Added, Chunk, Finished, LuLimits, Next, Tracker};
use crate::async_io::{
    AsyncIo, AsyncIoCompletion, AsyncIoError, AsyncIoOperation, AsyncIoResult, CompletionCommon,
};

pub(crate) struct IscsiSync {
    conn: IscsiConn,
    size: u64,
    completions: CompletionCommon,
    tracker: Tracker,
}

impl IscsiSync {
    pub(crate) fn new(conn: IscsiConn, limits: LuLimits, size: u64) -> Self {
        Self {
            conn,
            size,
            completions: CompletionCommon::new(),
            tracker: Tracker::new(limits),
        }
    }

    /// Runs one command, re-issuing it after unit attentions.
    fn run_chunk(&mut self, mut chunk: Chunk) -> Option<Finished> {
        loop {
            let (cdb, dir, length, iovs) = self.tracker.command(&chunk);
            // SAFETY: the iovecs come from the operation retained by the
            // tracker until the request finishes, or from its zero block.
            let outcome = unsafe { self.conn.execute(&cdb, dir, length, iovs, false) }.ok();
            match self.tracker.command_done(chunk, outcome.as_ref()) {
                Next::Retry(c) => chunk = c,
                Next::Done(finished) => return finished,
            }
        }
    }

    /// Runs a request to completion and returns its result.
    fn execute(&mut self, added: Added) -> i32 {
        let finished = match added {
            Added::Chunks(chunks) => {
                let mut finished = None;
                for chunk in chunks {
                    finished = self.run_chunk(chunk);
                }
                finished.expect("request finishes with its last command")
            }
            Added::Done(finished) => finished,
        };
        match finished {
            Finished::Completion(c) => {
                let result = c.result;
                self.completions.complete(c);
                result
            }
            Finished::Internal { errno, .. } => -errno,
        }
    }
}

impl AsyncIo for IscsiSync {
    fn notifier(&self) -> &EventFd {
        self.completions.notifier()
    }

    fn submit_data_operation(&mut self, op: AsyncIoOperation) -> AsyncIoResult<()> {
        op.validate_bounds(self.size)?;
        let added = self.tracker.add_data(op);
        self.execute(added);
        Ok(())
    }

    fn fsync(&mut self, user_data: Option<u64>) -> AsyncIoResult<()> {
        let added = self.tracker.add_flush(user_data);
        let result = self.execute(added);
        if user_data.is_none() && result < 0 {
            return Err(AsyncIoError::Fsync(io::Error::from_raw_os_error(-result)));
        }
        Ok(())
    }

    fn punch_hole(&mut self, offset: u64, length: u64, user_data: u64) -> AsyncIoResult<()> {
        let added = self.tracker.add_write_same(offset, length, true, user_data);
        self.execute(added);
        Ok(())
    }

    fn write_zeroes(&mut self, offset: u64, length: u64, user_data: u64) -> AsyncIoResult<()> {
        let added = self
            .tracker
            .add_write_same(offset, length, false, user_data);
        self.execute(added);
        Ok(())
    }

    fn next_completed_request(&mut self) -> Option<AsyncIoCompletion> {
        self.completions.next_completed()
    }

    fn alignment(&self) -> Option<u64> {
        None
    }
}

impl Drop for IscsiSync {
    fn drop(&mut self) {
        self.conn.disconnect();
    }
}
