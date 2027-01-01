//! `WalIterator` and shared contiguous S2 stream reader with truncation detection.

use std::ops::Bound;

use async_trait::async_trait;
use s2_sdk::{
    S2Stream,
    error::{ErrorCode, ReadError},
    session::{ReadEvent, ReadSession},
    types::{ReadInput, ReadRetryPolicy, ReadStart, SequencedRecord},
};
use slatedb::wal::{WalError, WalFileRange, WalIterator, WalRows};

use crate::{
    codec::decode_batch,
    crypto::StreamCrypto,
    error::{data_error, internal_error, map_read_error},
    framing::{AssembleOutcome, WalRecordAssembler},
};

/// Translates a SlateDB [`WalFileRange`] into `(start_s2_seq, end_s2_seq_exclusive)` using
/// `wal_file_id = s2_seq_num + 1`.
pub(crate) fn wal_file_range_to_s2_bounds(
    range: WalFileRange,
) -> Result<(u64, Option<u64>), WalError> {
    let start_s2_seq = match range.0 {
        Bound::Included(id) => id.saturating_sub(1),
        Bound::Excluded(id) => id,
        Bound::Unbounded => {
            return Err(internal_error(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "WalFileRange start bound must not be Unbounded",
            )));
        }
    };

    let end_s2_seq = match range.1 {
        Bound::Excluded(id) => Some(id.saturating_sub(1)),
        Bound::Included(id) => Some(id),
        Bound::Unbounded => None,
    };

    Ok((start_s2_seq, end_s2_seq))
}

/// Fused S2 [`ReadSession`] wrapper that enforces contiguous sequence numbers and surfaces
/// [`WalError::WalTruncated`] on trimmed record gaps, heartbeat gaps, unwritten starts, and
/// truncated bounded reads.
pub(crate) struct ContiguousS2Reader {
    session: Option<ReadSession>,
    expected_s2_seq: u64,
    end_s2_seq: Option<u64>,
    terminated: bool,
}

impl ContiguousS2Reader {
    pub(crate) fn open_range(
        stream: &S2Stream,
        start_s2_seq: u64,
        end_s2_seq: Option<u64>,
    ) -> Result<Self, WalError> {
        if end_s2_seq.is_some_and(|end| end <= start_s2_seq) {
            return Ok(Self {
                session: None,
                expected_s2_seq: start_s2_seq,
                end_s2_seq,
                terminated: true,
            });
        }

        let input = match end_s2_seq {
            Some(end) => ReadInput::new(ReadStart::SeqNum(start_s2_seq))
                .with_count(end - start_s2_seq)
                .with_wait_secs(0),
            None => ReadInput::new(ReadStart::SeqNum(start_s2_seq))
                .with_retry_policy(ReadRetryPolicy::Unbounded),
        };

        let session = stream.read_session(input).map_err(map_read_error)?;
        Ok(Self {
            session: Some(session),
            expected_s2_seq: start_s2_seq,
            end_s2_seq,
            terminated: false,
        })
    }

    pub(crate) fn finish(&mut self) {
        self.terminated = true;
        self.session = None;
    }

    fn fail(&mut self, err: WalError) -> Result<Option<SequencedRecord>, WalError> {
        self.finish();
        Err(err)
    }

    pub(crate) async fn next_record(&mut self) -> Result<Option<SequencedRecord>, WalError> {
        if self.terminated {
            return Ok(None);
        }

        loop {
            if self
                .end_s2_seq
                .is_some_and(|end| self.expected_s2_seq >= end)
            {
                self.finish();
                return Ok(None);
            }

            let Some(session) = self.session.as_mut() else {
                self.finish();
                return Ok(None);
            };

            match session.next_event().await {
                Some(Ok(ReadEvent::Heartbeat(tail))) => {
                    // Per S2 read semantics, a heartbeat's `tail.seq_num` exceeds our expected
                    // sequence number only when `[expected_s2_seq, tail.seq_num)` was trimmed.
                    if tail.seq_num > self.expected_s2_seq {
                        return self.fail(WalError::WalTruncated(
                            self.expected_s2_seq.saturating_add(1),
                        ));
                    }
                }
                Some(Ok(ReadEvent::Record(rec))) => {
                    if rec.seq_num > self.expected_s2_seq {
                        return self.fail(WalError::WalTruncated(
                            self.expected_s2_seq.saturating_add(1),
                        ));
                    }
                    if self.end_s2_seq.is_some_and(|end| rec.seq_num >= end) {
                        self.finish();
                        return Ok(None);
                    }
                    self.expected_s2_seq = rec.seq_num.saturating_add(1);
                    return Ok(Some(rec));
                }
                Some(Err(ReadError::ReadUnwritten(_))) => {
                    return self.fail(WalError::WalTruncated(
                        self.expected_s2_seq.saturating_add(1),
                    ));
                }
                Some(Err(err)) => {
                    if err.has_error_code(ErrorCode::StreamNotFound) && self.expected_s2_seq > 0 {
                        return self.fail(WalError::WalTruncated(
                            self.expected_s2_seq.saturating_add(1),
                        ));
                    }
                    return self.fail(map_read_error(err));
                }
                None => {
                    let last_tail = self
                        .session
                        .as_ref()
                        .and_then(ReadSession::last_observed_tail);
                    let missing_bounded = self
                        .end_s2_seq
                        .is_some_and(|end| self.expected_s2_seq < end);
                    if missing_bounded
                        && last_tail.is_some_and(|tail| tail.seq_num > self.expected_s2_seq)
                    {
                        return self.fail(WalError::WalTruncated(
                            self.expected_s2_seq.saturating_add(1),
                        ));
                    }
                    self.finish();
                    return Ok(None);
                }
            }
        }
    }
}

/// [`WalIterator`] backed by [`ContiguousS2Reader`] and [`WalRecordAssembler`].
pub(crate) struct S2WalIterator {
    reader: ContiguousS2Reader,
    assembler: WalRecordAssembler,
}

impl S2WalIterator {
    pub(crate) fn open(
        stream: &S2Stream,
        range: WalFileRange,
        max_reassembly_bytes: usize,
        crypto: Option<StreamCrypto>,
    ) -> Result<Self, WalError> {
        let (start_s2_seq, end_s2_seq) = wal_file_range_to_s2_bounds(range)?;
        let reader = ContiguousS2Reader::open_range(stream, start_s2_seq, end_s2_seq)?;
        Ok(Self {
            reader,
            assembler: WalRecordAssembler::new(max_reassembly_bytes, crypto),
        })
    }
}

#[async_trait]
impl WalIterator for S2WalIterator {
    async fn next(&mut self) -> Result<Option<WalRows>, WalError> {
        loop {
            let Some(rec) = self.reader.next_record().await? else {
                self.assembler.discard_trailing_incomplete();
                return Ok(None);
            };

            let wal_file_id = rec.seq_num.saturating_add(1);
            let outcome = match self.assembler.push(rec) {
                Ok(outcome) => outcome,
                Err(err) => {
                    self.reader.finish();
                    return Err(data_error(err));
                }
            };

            match outcome {
                AssembleOutcome::Buffered => continue,
                AssembleOutcome::EmptyAdvance => {
                    return Ok(Some(WalRows {
                        rows: Vec::new(),
                        last_consumed_wal_file_id: wal_file_id,
                        writer_epoch: None,
                    }));
                }
                AssembleOutcome::Complete {
                    writer_epoch,
                    payload,
                } => {
                    let rows = match decode_batch(payload) {
                        Ok(rows) => rows,
                        Err(err) => {
                            self.reader.finish();
                            return Err(data_error(err));
                        }
                    };
                    return Ok(Some(WalRows {
                        rows,
                        last_consumed_wal_file_id: wal_file_id,
                        writer_epoch: Some(writer_epoch),
                    }));
                }
            }
        }
    }
}
