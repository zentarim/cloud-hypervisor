// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0
// Added in this fork for non-local disk backends. See NOTICE.

//! Splitting of block requests into SCSI commands and aggregation of
//! their outcomes, shared by the iSCSI I/O engines.

use std::collections::HashMap;

use super::scsi::{self, Cdb};
use super::session::{Dir, Outcome, sub_iovecs};
use crate::async_io::{AsyncIoCompletion, AsyncIoOperation};

/// Times a command is re-issued after a unit attention.
pub(crate) const MAX_UNIT_ATTENTION_RETRIES: u8 = 5;

/// Geometry and limits of a logical unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LuLimits {
    pub block_size: u32,
    /// Largest READ or WRITE command, in blocks.
    pub max_data_blocks: u32,
    /// Largest WRITE SAME command, in blocks.
    pub max_write_same_blocks: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Read,
    Write,
    Flush,
    WriteSame { unmap: bool },
}

/// One SCSI command that is part of a block request.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Chunk {
    /// Identifier of the request this command belongs to.
    pub(crate) id: u64,
    pub(crate) kind: Kind,
    pub(crate) lba: u64,
    pub(crate) blocks: u32,
    /// Byte offset of this command's data within the operation iovecs.
    pub(crate) iov_start: usize,
    /// Unit attentions this command was re-issued after.
    pub(crate) retries: u8,
}

struct Pending {
    /// `None` for requests issued internally that nobody waits on through
    /// the completion queue.
    user_data: Option<u64>,
    op: Option<AsyncIoOperation>,
    chunks_left: usize,
    errno: i32,
}

impl Pending {
    fn new(user_data: Option<u64>, op: Option<AsyncIoOperation>, chunks_left: usize) -> Self {
        Self {
            user_data,
            op,
            chunks_left,
            errno: 0,
        }
    }

    /// Converts a finished request into its outcome.
    fn finish(self, id: u64) -> Finished {
        let result = if self.errno != 0 {
            -self.errno
        } else {
            // Successful data operations report the transferred byte count.
            self.op.as_ref().map_or(0, |op| op.total_len() as i32)
        };
        match self.user_data {
            Some(user_data) => Finished::Completion(match self.op {
                Some(op) => AsyncIoCompletion::from_operation(op, result),
                None => AsyncIoCompletion::new(user_data, result, None),
            }),
            None => Finished::Internal {
                id,
                errno: self.errno,
            },
        }
    }
}

/// Outcome of a finished request.
#[derive(Debug)]
pub(crate) enum Finished {
    Completion(AsyncIoCompletion),
    /// Internal request finished with this positive errno (0 on success).
    ///
    /// `id` lets pipelining engines match the result to its waiter.
    Internal {
        #[cfg_attr(not(feature = "io_uring"), allow(dead_code))]
        id: u64,
        errno: i32,
    },
}

/// Result of adding a request.
pub(crate) enum Added {
    Chunks(Vec<Chunk>),
    /// The request needed no SCSI command and is already complete.
    Done(Finished),
}

/// What to do after a command reached its end.
pub(crate) enum Next {
    /// Re-issue the command after a unit attention.
    Retry(Chunk),
    /// The command is done; the request may have finished with it.
    Done(Option<Finished>),
}

pub(crate) struct Tracker {
    limits: LuLimits,
    next_id: u64,
    pending: HashMap<u64, Pending>,
    /// Data-Out buffer of WRITE SAME: one zeroed block.
    zero_block: Box<[u8]>,
}

// SAFETY: the raw iovecs held by the pending operations refer to buffers
// that the operations own or to guest memory, and are only used from the
// thread that owns the tracker.
unsafe impl Send for Tracker {}

impl Tracker {
    pub(crate) fn new(limits: LuLimits) -> Self {
        Self {
            limits,
            next_id: 0,
            pending: HashMap::new(),
            zero_block: vec![0u8; limits.block_size as usize].into_boxed_slice(),
        }
    }

    fn next_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        id
    }

    /// Splits `[offset, offset + length)` into commands of at most
    /// `max_blocks` blocks. Ranges not aligned to the block size fail
    /// with EINVAL.
    fn add(
        &mut self,
        user_data: u64,
        op: Option<AsyncIoOperation>,
        kind: Kind,
        offset: u64,
        length: u64,
        max_blocks: u32,
    ) -> Added {
        let id = self.next_id();
        let bs = self.limits.block_size as u64;
        if !offset.is_multiple_of(bs) || !length.is_multiple_of(bs) {
            let mut pending = Pending::new(Some(user_data), op, 0);
            pending.errno = libc::EINVAL;
            return Added::Done(pending.finish(id));
        }
        let mut chunks = Vec::new();
        let total = length / bs;
        let mut done = 0u64;
        while done < total {
            let blocks = (total - done).min(max_blocks as u64) as u32;
            chunks.push(Chunk {
                id,
                kind,
                lba: offset / bs + done,
                blocks,
                iov_start: (done * bs) as usize,
                retries: 0,
            });
            done += blocks as u64;
        }
        let pending = Pending::new(Some(user_data), op, chunks.len());
        if chunks.is_empty() {
            return Added::Done(pending.finish(id));
        }
        self.pending.insert(id, pending);
        Added::Chunks(chunks)
    }

    /// Adds a read or write operation.
    pub(crate) fn add_data(&mut self, op: AsyncIoOperation) -> Added {
        let kind = if op.is_read() {
            Kind::Read
        } else {
            Kind::Write
        };
        let offset = op.offset() as u64;
        let length = op.total_len() as u64;
        let user_data = op.user_data();
        let max = self.limits.max_data_blocks;
        self.add(user_data, Some(op), kind, offset, length, max)
    }

    /// Adds a flush request.
    ///
    /// `user_data` is `None` for internal requests.
    pub(crate) fn add_flush(&mut self, user_data: Option<u64>) -> Added {
        let id = self.next_id();
        let chunk = Chunk {
            id,
            kind: Kind::Flush,
            lba: 0,
            blocks: 0,
            iov_start: 0,
            retries: 0,
        };
        self.pending.insert(id, Pending::new(user_data, None, 1));
        Added::Chunks(vec![chunk])
    }

    /// Adds a WRITE SAME request writing zeroes, unmapping the blocks if
    /// `unmap` is set and the target can do so while keeping them zeroed.
    pub(crate) fn add_write_same(
        &mut self,
        offset: u64,
        length: u64,
        unmap: bool,
        user_data: u64,
    ) -> Added {
        let max = self.limits.max_write_same_blocks;
        self.add(
            user_data,
            None,
            Kind::WriteSame { unmap },
            offset,
            length,
            max,
        )
    }

    /// Returns the CDB, direction, data length and data buffer of `chunk`.
    pub(crate) fn command(&self, chunk: &Chunk) -> (Cdb, Dir, u32, Vec<libc::iovec>) {
        let bs = self.limits.block_size;
        match chunk.kind {
            Kind::Read | Kind::Write => {
                let length = chunk.blocks * bs;
                let iovs = self
                    .pending
                    .get(&chunk.id)
                    .and_then(|p| p.op.as_ref())
                    .map(|op| sub_iovecs(op.iovecs(), chunk.iov_start, length as usize))
                    .unwrap_or_default();
                if chunk.kind == Kind::Read {
                    (
                        scsi::read_16(chunk.lba, chunk.blocks),
                        Dir::Read,
                        length,
                        iovs,
                    )
                } else {
                    (
                        scsi::write_16(chunk.lba, chunk.blocks),
                        Dir::Write,
                        length,
                        iovs,
                    )
                }
            }
            Kind::Flush => (scsi::synchronize_cache_10(), Dir::None, 0, Vec::new()),
            Kind::WriteSame { unmap } => (
                scsi::write_same_16(chunk.lba, chunk.blocks, unmap),
                Dir::Write,
                bs,
                vec![libc::iovec {
                    // The target only reads this buffer.
                    iov_base: self.zero_block.as_ptr().cast_mut().cast(),
                    iov_len: bs as usize,
                }],
            ),
        }
    }

    /// Records the outcome of one command of a request, or `None` when
    /// the session failed before the command ended.
    pub(crate) fn command_done(&mut self, mut chunk: Chunk, outcome: Option<&Outcome>) -> Next {
        let errno = match outcome {
            Some(o) if o.errno == 0 && o.status.is_unit_attention() => {
                if chunk.retries < MAX_UNIT_ATTENTION_RETRIES {
                    log::info!("Retrying iSCSI command after unit attention: {}", o.status);
                    chunk.retries += 1;
                    return Next::Retry(chunk);
                }
                o.errno()
            }
            Some(o) => {
                let errno = o.errno();
                if errno != 0 && o.errno == 0 {
                    log::warn!(
                        "iSCSI {:?} of {} blocks at {} failed: {}",
                        chunk.kind,
                        chunk.blocks,
                        chunk.lba,
                        o.status
                    );
                }
                errno
            }
            None => libc::EIO,
        };
        Next::Done(self.chunk_done(chunk.id, errno))
    }

    /// Records the end of one command of request `id`.
    ///
    /// Returns the request outcome once its last command ended. The first
    /// error of a request wins.
    pub(crate) fn chunk_done(&mut self, id: u64, errno: i32) -> Option<Finished> {
        let pending = self.pending.get_mut(&id)?;
        if pending.errno == 0 {
            pending.errno = errno;
        }
        pending.chunks_left -= 1;
        if pending.chunks_left > 0 {
            return None;
        }
        Some(self.pending.remove(&id).unwrap().finish(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::async_io::OwnedIoBuffer;
    use crate::formats::iscsi::scsi::{STATUS_CHECK_CONDITION, ScsiStatus, Sense};

    fn limits() -> LuLimits {
        LuLimits {
            block_size: 512,
            max_data_blocks: 7,
            max_write_same_blocks: 100,
        }
    }

    fn outcome(status: ScsiStatus) -> Outcome {
        Outcome {
            key: 0,
            status,
            transferred: 0,
            errno: 0,
        }
    }

    #[test]
    fn data_split_and_aggregate() {
        let mut t = Tracker::new(limits());
        let op = AsyncIoOperation::write_from_vec(4096, OwnedIoBuffer::from_vec(vec![0; 9216]), 7);
        let Added::Chunks(chunks) = t.add_data(op) else {
            panic!("expected chunks");
        };
        let blocks: Vec<_> = chunks.iter().map(|c| c.blocks).collect();
        assert_eq!(blocks, vec![7, 7, 4]);
        assert_eq!(chunks[1].lba, 8 + 7);
        assert_eq!(chunks[2].iov_start, 14 * 512);
        let (cdb, dir, len, iovs) = t.command(&chunks[2]);
        assert_eq!((cdb[0], dir, len), (0x8a, Dir::Write, 2048));
        assert_eq!(iovs.iter().map(|i| i.iov_len).sum::<usize>(), 2048);

        let id = chunks[0].id;
        assert!(t.chunk_done(id, 0).is_none());
        assert!(t.chunk_done(id, libc::ENOSPC).is_none());
        match t.chunk_done(id, libc::EIO) {
            Some(Finished::Completion(c)) => {
                assert_eq!(c.user_data, 7);
                assert_eq!(c.result, -libc::ENOSPC);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn unaligned_request_fails() {
        let mut t = Tracker::new(limits());
        let op = AsyncIoOperation::read_to_vec(100, OwnedIoBuffer::from_vec(vec![0; 512]), 3);
        let Added::Done(Finished::Completion(c)) = t.add_data(op) else {
            panic!("expected immediate completion");
        };
        assert_eq!(c.result, -libc::EINVAL);
    }

    #[test]
    fn read_success_reports_length() {
        let mut t = Tracker::new(limits());
        let op = AsyncIoOperation::read_to_vec(0, OwnedIoBuffer::from_vec(vec![0; 512]), 3);
        let Added::Chunks(chunks) = t.add_data(op) else {
            panic!("expected chunks");
        };
        match t.command_done(chunks[0], Some(&outcome(ScsiStatus::GOOD))) {
            Next::Done(Some(Finished::Completion(c))) => {
                assert_eq!(c.result, 512);
                assert!(c.buffer.is_some());
            }
            _ => panic!("expected completion"),
        }
    }

    #[test]
    fn unit_attention_is_retried() {
        let mut t = Tracker::new(limits());
        let Added::Chunks(chunks) = t.add_write_same(0, 1024, true, 1) else {
            panic!("expected chunks");
        };
        let (cdb, dir, len, _) = t.command(&chunks[0]);
        assert_eq!((cdb[0], cdb[1], dir, len), (0x93, 0x08, Dir::Write, 512));
        let ua = outcome(ScsiStatus {
            status: STATUS_CHECK_CONDITION,
            sense: Some(Sense {
                key: scsi::SENSE_UNIT_ATTENTION,
                asc: 0x29,
                ascq: 0,
            }),
        });
        let mut chunk = chunks[0];
        for retry in 1..=MAX_UNIT_ATTENTION_RETRIES {
            match t.command_done(chunk, Some(&ua)) {
                Next::Retry(c) => {
                    assert_eq!(c.retries, retry);
                    chunk = c;
                }
                Next::Done(_) => panic!("expected a retry"),
            }
        }
        match t.command_done(chunk, Some(&ua)) {
            Next::Done(Some(Finished::Completion(c))) => assert_eq!(c.result, -libc::EAGAIN),
            _ => panic!("expected completion"),
        }
    }

    #[test]
    fn write_same_split_and_internal_flush() {
        let mut t = Tracker::new(limits());
        let Added::Chunks(chunks) = t.add_write_same(0, 150 * 512, false, 1) else {
            panic!("expected chunks");
        };
        assert_eq!(
            chunks.iter().map(|c| c.blocks).collect::<Vec<_>>(),
            [100, 50]
        );
        assert!(matches!(
            t.add_write_same(0, 0, false, 2),
            Added::Done(Finished::Completion(_))
        ));

        let Added::Chunks(chunks) = t.add_flush(None) else {
            panic!("expected chunks");
        };
        assert!(matches!(
            t.command_done(chunks[0], None),
            Next::Done(Some(Finished::Internal {
                errno: libc::EIO,
                ..
            }))
        ));
    }
}
