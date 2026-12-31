//! `WalIterator` implementation backed by an S2 [`ReadSession`].

use std::ops::Bound;

use async_trait::async_trait;
use s2_sdk::{
    S2Stream,
    error::{ErrorCode, ReadError},
    session::{ReadEvent, ReadSession},
    types::{Command, ReadInput, ReadRetryPolicy, ReadStart},
};
use slatedb::wal::{WalError, WalFileRange, WalIterator, WalRows};

use crate::{
    codec::decode_batch,
    error::{data_error, internal_error, map_read_error},
    framing::{AssembleOutcome, WalRecordAssembler},
};

/// Translates a SlateDB [`WalFileRange`] into `(start_s2_seq, end_s2_seq_exclusive)` using the
/// 1-based WAL file ID mapping `wal_file_id = s2_seq_num + 1`.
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

/// [`WalIterator`] backed by an S2 [`ReadSession`].
pub(crate) struct S2WalIterator {
    session: Option<ReadSession>,
    expected_s2_seq: u64,
    end_s2_seq: Option<u64>,
    assembler: WalRecordAssembler,
    terminated: bool,
}

impl S2WalIterator {
    pub(crate) fn open(
        stream: &S2Stream,
        range: WalFileRange,
        max_reassembly_bytes: usize,
    ) -> Result<Self, WalError> {
        let (start_s2_seq, end_s2_seq) = wal_file_range_to_s2_bounds(range)?;
        if end_s2_seq.is_some_and(|end| end <= start_s2_seq) {
            return Ok(Self::empty(start_s2_seq, end_s2_seq, max_reassembly_bytes));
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
            assembler: WalRecordAssembler::new(max_reassembly_bytes),
            terminated: false,
        })
    }

    fn empty(start_s2_seq: u64, end_s2_seq: Option<u64>, max_reassembly_bytes: usize) -> Self {
        Self {
            session: None,
            expected_s2_seq: start_s2_seq,
            end_s2_seq,
            assembler: WalRecordAssembler::new(max_reassembly_bytes),
            terminated: true,
        }
    }

    fn terminate_err(&mut self, err: WalError) -> Result<Option<WalRows>, WalError> {
        self.terminated = true;
        self.session = None;
        Err(err)
    }
}

#[async_trait]
impl WalIterator for S2WalIterator {
    async fn next(&mut self) -> Result<Option<WalRows>, WalError> {
        if self.terminated {
            return Ok(None);
        }

        loop {
            if self
                .end_s2_seq
                .is_some_and(|end| self.expected_s2_seq >= end)
            {
                self.assembler.discard_trailing_incomplete();
                self.terminated = true;
                self.session = None;
                return Ok(None);
            }

            let Some(session) = self.session.as_mut() else {
                self.terminated = true;
                return Ok(None);
            };

            match session.next_event().await {
                Some(Ok(ReadEvent::Heartbeat(tail))) => {
                    // Per S2 read semantics, a heartbeat's `tail.seq_num` exceeds our expected
                    // sequence number only when records `[expected_s2_seq, tail.seq_num)` were
                    // trimmed.
                    if tail.seq_num > self.expected_s2_seq {
                        return self.terminate_err(WalError::WalTruncated(
                            self.expected_s2_seq.saturating_add(1),
                        ));
                    }
                }
                Some(Ok(ReadEvent::Record(rec))) => {
                    if rec.seq_num > self.expected_s2_seq {
                        return self.terminate_err(WalError::WalTruncated(
                            self.expected_s2_seq.saturating_add(1),
                        ));
                    }
                    if self.end_s2_seq.is_some_and(|end| rec.seq_num >= end) {
                        self.assembler.discard_trailing_incomplete();
                        self.terminated = true;
                        self.session = None;
                        return Ok(None);
                    }

                    let rec_seq = rec.seq_num;
                    let wal_file_id = rec_seq.saturating_add(1);
                    self.expected_s2_seq = wal_file_id;

                    if rec.is_command() {
                        let outcome = match rec.command() {
                            Some(Command::Fence { .. }) => self.assembler.on_fence(),
                            _ => self.assembler.on_trim_or_other_command(),
                        };
                        match outcome {
                            AssembleOutcome::EmptyAdvance => {
                                return Ok(Some(WalRows {
                                    rows: Vec::new(),
                                    last_consumed_wal_file_id: wal_file_id,
                                    writer_epoch: None,
                                }));
                            }
                            AssembleOutcome::Buffered => continue,
                            AssembleOutcome::Complete { .. } => unreachable!(),
                        }
                    }

                    match self.assembler.on_data(rec) {
                        Ok(AssembleOutcome::Buffered) => continue,
                        Ok(AssembleOutcome::EmptyAdvance) => {
                            return Ok(Some(WalRows {
                                rows: Vec::new(),
                                last_consumed_wal_file_id: wal_file_id,
                                writer_epoch: None,
                            }));
                        }
                        Ok(AssembleOutcome::Complete {
                            writer_epoch,
                            payload,
                        }) => {
                            let rows = match decode_batch(payload) {
                                Ok(rows) => rows,
                                Err(err) => return self.terminate_err(data_error(err)),
                            };
                            return Ok(Some(WalRows {
                                rows,
                                last_consumed_wal_file_id: wal_file_id,
                                writer_epoch: Some(writer_epoch),
                            }));
                        }
                        Err(err) => return self.terminate_err(data_error(err)),
                    }
                }
                Some(Err(ReadError::ReadUnwritten(_))) => {
                    return self.terminate_err(WalError::WalTruncated(
                        self.expected_s2_seq.saturating_add(1),
                    ));
                }
                Some(Err(err)) => {
                    if err.has_error_code(ErrorCode::StreamNotFound) && self.expected_s2_seq > 0 {
                        return self.terminate_err(WalError::WalTruncated(
                            self.expected_s2_seq.saturating_add(1),
                        ));
                    }
                    return self.terminate_err(map_read_error(err));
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
                        return self.terminate_err(WalError::WalTruncated(
                            self.expected_s2_seq.saturating_add(1),
                        ));
                    }
                    self.assembler.discard_trailing_incomplete();
                    self.terminated = true;
                    self.session = None;
                    return Ok(None);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_file_range_mapping() {
        assert_eq!(
            wal_file_range_to_s2_bounds((1..1).into()).unwrap(),
            (0, Some(0))
        );
        assert_eq!(
            wal_file_range_to_s2_bounds((1..4).into()).unwrap(),
            (0, Some(3))
        );
        assert_eq!(
            wal_file_range_to_s2_bounds(WalFileRange(Bound::Excluded(0), Bound::Included(3)))
                .unwrap(),
            (0, Some(3))
        );
        assert_eq!(
            wal_file_range_to_s2_bounds((5..).into()).unwrap(),
            (4, None)
        );
        assert_eq!(
            wal_file_range_to_s2_bounds(WalFileRange(Bound::Excluded(5), Bound::Unbounded))
                .unwrap(),
            (5, None)
        );
        assert!(
            wal_file_range_to_s2_bounds(WalFileRange(Bound::Unbounded, Bound::Unbounded)).is_err()
        );
    }
}
