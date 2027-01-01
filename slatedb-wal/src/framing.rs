//! Split-record framing and single-epoch reassembly modeled on TSF.
//!
//! Each physical S2 data record carries:
//! - Header `"w"` (`16` bytes): `writer_epoch (u64 BE) || writer_seq_num (u64 BE)`
//! - Header `"p"` (`4` bytes, omitted when unsplit): packed [`PartHeader`] (`u32 BE`)
//! - Header `"e"` (`1` byte, omitted when unencrypted): encryption format ID
//! - Body: raw payload slice (or `[nonce][ciphertext][tag]` when encrypted)

use bytes::{Buf, Bytes, BytesMut};
use s2_sdk::types::{AppendRecord, Command, Header, SequencedRecord};

use crate::crypto::{
    CryptoError, ENCRYPTION_HEADER_LEN, HEADER_ENCRYPTION, StreamCrypto, WalCipher,
};

pub(crate) const HEADER_WRITER: &[u8] = b"w";
pub(crate) const HEADER_PART: &[u8] = b"p";

const WRITER_HEADER_LEN: usize = 16;
const PART_HEADER_LEN: usize = 4;

/// Maximum metered overhead per physical S2 record:
/// `8 (base) + (2 + 1 + 16) ("w") + (2 + 1 + 4) ("p") = 34`.
pub(crate) const MAX_RECORD_FRAMING_OVERHEAD_BYTES: usize =
    8 + (2 + HEADER_WRITER.len() + WRITER_HEADER_LEN) + (2 + HEADER_PART.len() + PART_HEADER_LEN);

/// Packed split-record part index and final-part marker (same layout as TSF).
///
/// Bit 31 (`0x8000_0000`) marks the final part; bits 0..=30 carry the zero-based part index.
/// An unsplit record is index `0` with the final bit set (`0x8000_0000`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PartHeader(u32);

impl PartHeader {
    pub(crate) const FINAL_BIT: u32 = 0x8000_0000;
    pub(crate) const MAX_INDEX: u32 = 0x7fff_ffff;

    pub(crate) fn new(index: u32, is_final: bool) -> Result<Self, FramingError> {
        if index > Self::MAX_INDEX {
            return Err(FramingError::PartIndexTooLarge(index));
        }
        let final_bit = if is_final { Self::FINAL_BIT } else { 0 };
        Ok(Self(final_bit | index))
    }

    pub(crate) const fn unsplit() -> Self {
        Self(Self::FINAL_BIT)
    }

    pub(crate) const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    pub(crate) const fn raw(self) -> u32 {
        self.0
    }

    pub(crate) const fn index(self) -> u32 {
        self.0 & Self::MAX_INDEX
    }

    pub(crate) const fn is_final(self) -> bool {
        self.0 & Self::FINAL_BIT != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum FramingError {
    #[error("split record part index {0} exceeds 31-bit maximum")]
    PartIndexTooLarge(u32),
    #[error("missing required WAL writer header")]
    MissingWriterHeader,
    #[error("duplicate WAL framing header {0:?}")]
    DuplicateHeader(&'static str),
    #[error("invalid WAL writer header length {0} (expected 16)")]
    InvalidWriterHeaderLength(usize),
    #[error("invalid WAL part header length {0} (expected 4)")]
    InvalidPartHeaderLength(usize),
    #[error("invalid WAL encryption header length {0} (expected 1)")]
    InvalidEncryptionHeaderLength(usize),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("writer epoch regressed within fence segment from {previous} to {observed}")]
    EpochRegressed { previous: u64, observed: u64 },
    #[error("incomplete split batch abandoned within the same writer epoch {epoch}")]
    BrokenSplitInEpoch { epoch: u64 },
    #[error("unexpected split continuation part {part_index} without matching start")]
    OrphanSplitPart { part_index: u32 },
    #[error("split record reassembly size {actual} exceeds maximum {max} bytes")]
    ReassemblyLimitExceeded { actual: usize, max: usize },
}

/// Splits an encoded logical batch into zero-copy physical parts bounded by `max_part_bytes`.
pub(crate) fn split_payload(
    data: Bytes,
    max_part_bytes: usize,
) -> Result<Vec<(PartHeader, Bytes)>, FramingError> {
    debug_assert!(max_part_bytes > 0);
    let part_count = data.len().div_ceil(max_part_bytes).max(1);
    if part_count > PartHeader::MAX_INDEX as usize + 1 {
        return Err(FramingError::PartIndexTooLarge(
            u32::try_from(part_count - 1).unwrap_or(u32::MAX),
        ));
    }
    if part_count == 1 {
        return Ok(vec![(PartHeader::unsplit(), data)]);
    }

    let mut parts = Vec::with_capacity(part_count);
    for index in 0..part_count {
        let start = index * max_part_bytes;
        let end = data.len().min(start + max_part_bytes);
        let header = PartHeader::new(index as u32, index + 1 == part_count)?;
        parts.push((header, data.slice(start..end)));
    }
    Ok(parts)
}

/// Encrypts `plaintext` (when `crypto` is `Some`) and encodes one physical part into an S2
/// [`AppendRecord`].
pub(crate) fn encode_s2_record(
    writer_epoch: u64,
    writer_seq_num: u64,
    part: PartHeader,
    plaintext: Bytes,
    crypto: Option<&mut StreamCrypto>,
) -> Result<AppendRecord, CryptoError> {
    let (encryption, body) = match crypto {
        Some(crypto) => {
            let cipher = crypto.cipher();
            let encrypted =
                crypto.encrypt_part(writer_epoch, writer_seq_num, part, plaintext.as_ref())?;
            (Some(cipher), encrypted)
        }
        None => (None, plaintext),
    };
    Ok(build_s2_record(
        writer_epoch,
        writer_seq_num,
        part,
        encryption,
        body,
    ))
}

/// Encodes one physical part into an S2 [`AppendRecord`].
pub(crate) fn build_s2_record(
    writer_epoch: u64,
    writer_seq_num: u64,
    part: PartHeader,
    encryption: Option<WalCipher>,
    body: Bytes,
) -> AppendRecord {
    let mut writer_buf = [0u8; WRITER_HEADER_LEN];
    writer_buf[..8].copy_from_slice(&writer_epoch.to_be_bytes());
    writer_buf[8..].copy_from_slice(&writer_seq_num.to_be_bytes());

    let cap = 1 + usize::from(part != PartHeader::unsplit()) + usize::from(encryption.is_some());
    let mut headers = Vec::with_capacity(cap);
    headers.push(Header::new(
        Bytes::from_static(HEADER_WRITER),
        Bytes::copy_from_slice(&writer_buf),
    ));
    if part != PartHeader::unsplit() {
        headers.push(Header::new(
            Bytes::from_static(HEADER_PART),
            Bytes::copy_from_slice(&part.raw().to_be_bytes()),
        ));
    }
    if let Some(cipher) = encryption {
        headers.push(Header::new(
            Bytes::from_static(HEADER_ENCRYPTION),
            Bytes::copy_from_slice(&[cipher.format_id()]),
        ));
    }
    AppendRecord::new(body).with_headers(headers)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ParsedHeaders {
    pub(crate) writer_epoch: u64,
    pub(crate) writer_seq_num: u64,
    pub(crate) part: PartHeader,
    pub(crate) encryption: Option<WalCipher>,
}

pub(crate) fn parse_s2_headers(record: &SequencedRecord) -> Result<ParsedHeaders, FramingError> {
    let mut writer_val: Option<&[u8]> = None;
    let mut part_val: Option<&[u8]> = None;
    let mut enc_val: Option<&[u8]> = None;

    for header in &record.headers {
        if header.name.as_ref() == HEADER_WRITER {
            if writer_val.replace(header.value.as_ref()).is_some() {
                return Err(FramingError::DuplicateHeader("w"));
            }
        } else if header.name.as_ref() == HEADER_PART {
            if part_val.replace(header.value.as_ref()).is_some() {
                return Err(FramingError::DuplicateHeader("p"));
            }
        } else if header.name.as_ref() == HEADER_ENCRYPTION
            && enc_val.replace(header.value.as_ref()).is_some()
        {
            return Err(FramingError::DuplicateHeader("e"));
        }
    }

    let writer_bytes = writer_val.ok_or(FramingError::MissingWriterHeader)?;
    if writer_bytes.len() != WRITER_HEADER_LEN {
        return Err(FramingError::InvalidWriterHeaderLength(writer_bytes.len()));
    }
    let writer_epoch = u64::from_be_bytes(writer_bytes[..8].try_into().expect("8 bytes"));
    let writer_seq_num = u64::from_be_bytes(writer_bytes[8..].try_into().expect("8 bytes"));

    let part = match part_val {
        None => PartHeader::unsplit(),
        Some(bytes) => {
            if bytes.len() != PART_HEADER_LEN {
                return Err(FramingError::InvalidPartHeaderLength(bytes.len()));
            }
            PartHeader::from_raw(u32::from_be_bytes(bytes.try_into().expect("4 bytes")))
        }
    };

    let encryption = match enc_val {
        None => None,
        Some(bytes) => {
            if bytes.len() != ENCRYPTION_HEADER_LEN {
                return Err(FramingError::InvalidEncryptionHeaderLength(bytes.len()));
            }
            Some(WalCipher::try_from_format_id(bytes[0])?)
        }
    };

    Ok(ParsedHeaders {
        writer_epoch,
        writer_seq_num,
        part,
        encryption,
    })
}

/// Ordered non-empty payload chunks implementing [`Buf`] without forcing a contiguous copy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ChunkedBytes {
    chunks: Vec<Bytes>,
    index: usize,
    offset: usize,
    remaining: usize,
}

impl ChunkedBytes {
    pub(crate) fn new(chunks: Vec<Bytes>, remaining: usize) -> Self {
        debug_assert!(chunks.iter().all(|c| !c.is_empty()));
        debug_assert_eq!(remaining, chunks.iter().map(Bytes::len).sum::<usize>());
        Self {
            chunks,
            index: 0,
            offset: 0,
            remaining,
        }
    }

    fn take_prefix(&mut self, mut len: usize) -> LogicalPayload {
        assert!(len <= self.remaining, "prefix exceeds remaining bytes");
        if len == 0 {
            return LogicalPayload::Single(Bytes::new());
        }
        let first_avail = self.chunks[self.index].len() - self.offset;
        if len <= first_avail {
            let slice = self.chunks[self.index].slice(self.offset..self.offset + len);
            self.advance(len);
            return LogicalPayload::Single(slice);
        }

        let total = len;
        let mut out = Vec::new();
        while len > 0 {
            let chunk = &self.chunks[self.index];
            let avail = chunk.len() - self.offset;
            let take = avail.min(len);
            out.push(chunk.slice(self.offset..self.offset + take));
            self.advance(take);
            len -= take;
        }
        LogicalPayload::Chunked(ChunkedBytes::new(out, total))
    }

    fn into_chunks(self) -> Vec<Bytes> {
        debug_assert_eq!(self.index, 0);
        debug_assert_eq!(self.offset, 0);
        self.chunks
    }
}

impl Buf for ChunkedBytes {
    fn remaining(&self) -> usize {
        self.remaining
    }

    fn chunk(&self) -> &[u8] {
        if self.remaining == 0 {
            return &[];
        }
        &self.chunks[self.index][self.offset..]
    }

    fn advance(&mut self, mut cnt: usize) {
        assert!(cnt <= self.remaining, "cannot advance past remaining bytes");
        self.remaining -= cnt;
        while cnt > 0 {
            let avail = self.chunks[self.index].len() - self.offset;
            if cnt < avail {
                self.offset += cnt;
                return;
            }
            cnt -= avail;
            self.index += 1;
            self.offset = 0;
        }
    }

    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        assert!(len <= self.remaining, "cannot read past remaining bytes");
        if len == 0 {
            return Bytes::new();
        }
        let avail = self.chunks[self.index].len() - self.offset;
        if len <= avail {
            let slice = self.chunks[self.index].slice(self.offset..self.offset + len);
            self.advance(len);
            return slice;
        }
        let mut buf = BytesMut::with_capacity(len);
        let mut rem = len;
        while rem > 0 {
            let slice = self.chunk();
            let take = slice.len().min(rem);
            buf.extend_from_slice(&slice[..take]);
            self.advance(take);
            rem -= take;
        }
        buf.freeze()
    }
}

/// Complete logical batch payload ready for decoding or zero-copy re-framing.
#[derive(Clone, Debug)]
pub(crate) enum LogicalPayload {
    Single(Bytes),
    Chunked(ChunkedBytes),
}

impl LogicalPayload {
    pub(crate) fn take_prefix(&mut self, len: usize) -> LogicalPayload {
        match self {
            Self::Single(bytes) => Self::Single(bytes.split_to(len)),
            Self::Chunked(chunked) => chunked.take_prefix(len),
        }
    }

    /// Consumes this unconsumed payload into its underlying zero-copy physical parts.
    pub(crate) fn into_parts(self) -> Result<Vec<(PartHeader, Bytes)>, FramingError> {
        match self {
            Self::Single(bytes) => Ok(vec![(PartHeader::unsplit(), bytes)]),
            Self::Chunked(chunked) => {
                let chunks = chunked.into_chunks();
                let count = chunks.len();
                chunks
                    .into_iter()
                    .enumerate()
                    .map(|(idx, chunk)| {
                        let header = PartHeader::new(idx as u32, idx + 1 == count)?;
                        Ok((header, chunk))
                    })
                    .collect()
            }
        }
    }
}

impl Buf for LogicalPayload {
    fn remaining(&self) -> usize {
        match self {
            Self::Single(bytes) => bytes.remaining(),
            Self::Chunked(chunked) => chunked.remaining(),
        }
    }

    fn chunk(&self) -> &[u8] {
        match self {
            Self::Single(bytes) => bytes.chunk(),
            Self::Chunked(chunked) => chunked.chunk(),
        }
    }

    fn advance(&mut self, cnt: usize) {
        match self {
            Self::Single(bytes) => bytes.advance(cnt),
            Self::Chunked(chunked) => chunked.advance(cnt),
        }
    }

    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        match self {
            Self::Single(bytes) => bytes.copy_to_bytes(len),
            Self::Chunked(chunked) => chunked.copy_to_bytes(len),
        }
    }
}

pub(crate) enum AssembleOutcome {
    /// Physical record buffered (intermediate part, or interleaved trim/duplicate mid-split).
    Buffered,
    /// Record carried no user rows outside a split; caller may advance `last_consumed_wal_file_id`.
    EmptyAdvance,
    /// Complete logical write batch ready to decode or clone.
    Complete {
        writer_epoch: u64,
        payload: LogicalPayload,
    },
}

struct PendingSplit {
    start_writer_seq: u64,
    next_part_index: u32,
    len: usize,
    chunks: Vec<Bytes>,
}

/// Single-epoch split-record reassembler and duplicate suppressor for SlateDB WAL streams.
pub(crate) struct WalRecordAssembler {
    max_reassembly_bytes: usize,
    crypto: Option<StreamCrypto>,
    current_epoch: Option<u64>,
    highest_writer_seq: Option<u64>,
    pending: Option<PendingSplit>,
}

impl WalRecordAssembler {
    pub(crate) fn new(max_reassembly_bytes: usize, crypto: Option<StreamCrypto>) -> Self {
        Self {
            max_reassembly_bytes,
            crypto,
            current_epoch: None,
            highest_writer_seq: None,
            pending: None,
        }
    }

    /// Dispatches any S2 record (command or data) into the reassembler.
    pub(crate) fn push(
        &mut self,
        record: SequencedRecord,
    ) -> Result<AssembleOutcome, FramingError> {
        if record.is_command() {
            Ok(match record.command() {
                Some(Command::Fence { .. }) => self.on_fence(),
                _ => self.on_trim_or_other_command(),
            })
        } else {
            self.on_data(record)
        }
    }

    /// Handles an S2 `fence` command: discards any incomplete split from a crashed writer and
    /// resets epoch tracking across the fence boundary.
    pub(crate) fn on_fence(&mut self) -> AssembleOutcome {
        self.pending = None;
        self.current_epoch = None;
        self.highest_writer_seq = None;
        AssembleOutcome::EmptyAdvance
    }

    /// Handles an S2 `trim` (or unrecognized) command while preserving any active split batch.
    pub(crate) fn on_trim_or_other_command(&self) -> AssembleOutcome {
        if self.pending.is_some() {
            AssembleOutcome::Buffered
        } else {
            AssembleOutcome::EmptyAdvance
        }
    }

    pub(crate) fn on_data(
        &mut self,
        record: SequencedRecord,
    ) -> Result<AssembleOutcome, FramingError> {
        let headers = parse_s2_headers(&record)?;

        // Authenticate and decrypt before mutating epoch/sequence/split state so tampered or
        // mismatched records fail immediately without buffering unauthenticated bytes.
        let body = match (&mut self.crypto, headers.encryption) {
            (None, None) => record.body,
            (None, Some(found)) => return Err(CryptoError::UnexpectedEncryption { found }.into()),
            (Some(crypto), None) => {
                return Err(CryptoError::MissingEncryption {
                    expected: crypto.cipher(),
                }
                .into());
            }
            (Some(crypto), Some(found)) if found != crypto.cipher() => {
                return Err(CryptoError::CipherMismatch {
                    expected: crypto.cipher(),
                    found,
                }
                .into());
            }
            (Some(crypto), Some(_)) => crypto.decrypt_part(
                headers.writer_epoch,
                headers.writer_seq_num,
                headers.part,
                record.body,
            )?,
        };

        match self.current_epoch {
            Some(cur) if headers.writer_epoch < cur => {
                return Err(FramingError::EpochRegressed {
                    previous: cur,
                    observed: headers.writer_epoch,
                });
            }
            Some(cur) if headers.writer_epoch > cur => {
                self.pending = None;
                self.current_epoch = Some(headers.writer_epoch);
                self.highest_writer_seq = None;
            }
            None => {
                self.current_epoch = Some(headers.writer_epoch);
                self.highest_writer_seq = None;
            }
            Some(_) => {}
        }

        if self
            .highest_writer_seq
            .is_some_and(|highest| headers.writer_seq_num <= highest)
        {
            return Ok(if self.pending.is_some() {
                AssembleOutcome::Buffered
            } else {
                AssembleOutcome::EmptyAdvance
            });
        }
        self.highest_writer_seq = Some(headers.writer_seq_num);

        if headers.part == PartHeader::unsplit() {
            if self.pending.is_some() {
                self.pending = None;
                return Err(FramingError::BrokenSplitInEpoch {
                    epoch: headers.writer_epoch,
                });
            }
            return Ok(AssembleOutcome::Complete {
                writer_epoch: headers.writer_epoch,
                payload: LogicalPayload::Single(body),
            });
        }

        let part_index = headers.part.index();
        let Some(start_writer_seq) = headers.writer_seq_num.checked_sub(u64::from(part_index))
        else {
            return Err(FramingError::OrphanSplitPart { part_index });
        };

        if part_index == 0 {
            if self.pending.is_some() {
                self.pending = None;
                return Err(FramingError::BrokenSplitInEpoch {
                    epoch: headers.writer_epoch,
                });
            }
            if body.len() > self.max_reassembly_bytes {
                return Err(FramingError::ReassemblyLimitExceeded {
                    actual: body.len(),
                    max: self.max_reassembly_bytes,
                });
            }
            let len = body.len();
            let mut chunks = Vec::new();
            if !body.is_empty() {
                chunks.push(body);
            }
            self.pending = Some(PendingSplit {
                start_writer_seq,
                next_part_index: 1,
                len,
                chunks,
            });
            return Ok(AssembleOutcome::Buffered);
        }

        let Some(mut pending) = self.pending.take() else {
            return Err(FramingError::OrphanSplitPart { part_index });
        };
        if pending.start_writer_seq != start_writer_seq || pending.next_part_index != part_index {
            return Err(FramingError::BrokenSplitInEpoch {
                epoch: headers.writer_epoch,
            });
        }

        let next_len =
            pending
                .len
                .checked_add(body.len())
                .ok_or(FramingError::ReassemblyLimitExceeded {
                    actual: usize::MAX,
                    max: self.max_reassembly_bytes,
                })?;
        if next_len > self.max_reassembly_bytes {
            return Err(FramingError::ReassemblyLimitExceeded {
                actual: next_len,
                max: self.max_reassembly_bytes,
            });
        }
        pending.len = next_len;
        if !body.is_empty() {
            pending.chunks.push(body);
        }

        if headers.part.is_final() {
            let payload = match pending.chunks.len() {
                0 => LogicalPayload::Single(Bytes::new()),
                1 => LogicalPayload::Single(pending.chunks.into_iter().next().expect("1 chunk")),
                _ => LogicalPayload::Chunked(ChunkedBytes::new(pending.chunks, pending.len)),
            };
            return Ok(AssembleOutcome::Complete {
                writer_epoch: headers.writer_epoch,
                payload,
            });
        }

        let Some(next_part_index) = part_index.checked_add(1) else {
            return Err(FramingError::PartIndexTooLarge(u32::MAX));
        };
        pending.next_part_index = next_part_index;
        self.pending = Some(pending);
        Ok(AssembleOutcome::Buffered)
    }

    pub(crate) fn discard_trailing_incomplete(&mut self) {
        self.pending = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_sequenced(seq_num: u64, rec: AppendRecord) -> SequencedRecord {
        SequencedRecord::new(seq_num, rec.body().clone(), rec.headers().to_vec(), 0)
    }

    fn drain_payload(mut payload: LogicalPayload) -> Bytes {
        let len = payload.remaining();
        payload.copy_to_bytes(len)
    }

    #[test]
    fn split_and_reassemble_with_interleaved_trim_and_retry_duplicate() {
        let data = Bytes::from((0..25usize).map(|i| i as u8).collect::<Vec<_>>());
        let parts = split_payload(data.clone(), 10).expect("split");
        assert_eq!(parts.len(), 3);

        let mut asm = WalRecordAssembler::new(1024, None);

        let r0 = to_sequenced(
            0,
            build_s2_record(1, 0, parts[0].0, None, parts[0].1.clone()),
        );
        assert!(matches!(asm.on_data(r0), Ok(AssembleOutcome::Buffered)));

        // Physical retry duplicate of part 0 must be suppressed without disturbing pending state.
        let r0_dup = to_sequenced(
            1,
            build_s2_record(1, 0, parts[0].0, None, parts[0].1.clone()),
        );
        assert!(matches!(asm.on_data(r0_dup), Ok(AssembleOutcome::Buffered)));

        // Interleaved GC trim record must not disturb the active split batch.
        assert!(matches!(
            asm.on_trim_or_other_command(),
            AssembleOutcome::Buffered
        ));

        let r1 = to_sequenced(
            3,
            build_s2_record(1, 1, parts[1].0, None, parts[1].1.clone()),
        );
        assert!(matches!(asm.on_data(r1), Ok(AssembleOutcome::Buffered)));

        let r2 = to_sequenced(
            4,
            build_s2_record(1, 2, parts[2].0, None, parts[2].1.clone()),
        );
        match asm.on_data(r2).expect("final part") {
            AssembleOutcome::Complete {
                writer_epoch,
                payload,
            } => {
                assert_eq!(writer_epoch, 1);
                assert_eq!(drain_payload(payload), data);
            }
            _ => panic!("expected Complete"),
        }
    }

    #[test]
    fn fence_discards_incomplete_split_and_resets_epoch_boundary() {
        let mut asm = WalRecordAssembler::new(1024, None);
        let p0 = to_sequenced(
            0,
            build_s2_record(
                5,
                0,
                PartHeader::new(0, false).unwrap(),
                None,
                Bytes::from_static(b"partial"),
            ),
        );
        assert!(matches!(asm.on_data(p0), Ok(AssembleOutcome::Buffered)));
        assert!(matches!(asm.on_fence(), AssembleOutcome::EmptyAdvance));

        let next = to_sequenced(
            2,
            build_s2_record(
                1,
                0,
                PartHeader::unsplit(),
                None,
                Bytes::from_static(b"fresh"),
            ),
        );
        match asm.on_data(next).expect("post-fence record") {
            AssembleOutcome::Complete {
                writer_epoch,
                payload,
            } => {
                assert_eq!(writer_epoch, 1);
                assert_eq!(drain_payload(payload), Bytes::from_static(b"fresh"));
            }
            _ => panic!("expected Complete"),
        }
    }

    #[test]
    fn rejects_broken_split_within_same_epoch_and_reassembly_overflow() {
        let mut asm = WalRecordAssembler::new(8, None);
        let p0 = to_sequenced(
            0,
            build_s2_record(
                2,
                0,
                PartHeader::new(0, false).unwrap(),
                None,
                Bytes::from_static(b"12345"),
            ),
        );
        assert!(matches!(asm.on_data(p0), Ok(AssembleOutcome::Buffered)));

        let p1 = to_sequenced(
            1,
            build_s2_record(
                2,
                1,
                PartHeader::new(1, true).unwrap(),
                None,
                Bytes::from_static(b"6789"),
            ),
        );
        assert!(matches!(
            asm.on_data(p1),
            Err(FramingError::ReassemblyLimitExceeded { actual: 9, max: 8 })
        ));

        let p0b = to_sequenced(
            2,
            build_s2_record(
                2,
                2,
                PartHeader::new(0, false).unwrap(),
                None,
                Bytes::from_static(b"ab"),
            ),
        );
        assert!(matches!(asm.on_data(p0b), Ok(AssembleOutcome::Buffered)));
        let unsplit = to_sequenced(
            3,
            build_s2_record(2, 3, PartHeader::unsplit(), None, Bytes::from_static(b"cd")),
        );
        assert!(matches!(
            asm.on_data(unsplit),
            Err(FramingError::BrokenSplitInEpoch { epoch: 2 })
        ));
    }

    #[test]
    fn rejects_encryption_mode_and_cipher_mismatches() {
        use crate::crypto::WalEncryption;

        let key = [0x42; 32];
        let mut aegis = StreamCrypto::new(WalEncryption::aegis256(key), "b", "s");
        let ct = aegis
            .encrypt_part(1, 0, PartHeader::unsplit(), b"secret")
            .unwrap();
        let enc_rec = to_sequenced(
            0,
            build_s2_record(1, 0, PartHeader::unsplit(), Some(WalCipher::Aegis256), ct),
        );
        let plain_rec = to_sequenced(
            0,
            build_s2_record(
                1,
                0,
                PartHeader::unsplit(),
                None,
                Bytes::from_static(b"plain"),
            ),
        );

        let mut plain_asm = WalRecordAssembler::new(1024, None);
        assert_eq!(
            plain_asm.on_data(enc_rec.clone()).err(),
            Some(FramingError::Crypto(CryptoError::UnexpectedEncryption {
                found: WalCipher::Aegis256,
            }))
        );

        let mut gcm_asm = WalRecordAssembler::new(
            1024,
            Some(StreamCrypto::new(WalEncryption::aes256_gcm(key), "b", "s")),
        );
        assert_eq!(
            gcm_asm.on_data(enc_rec).err(),
            Some(FramingError::Crypto(CryptoError::CipherMismatch {
                expected: WalCipher::Aes256Gcm,
                found: WalCipher::Aegis256,
            }))
        );
        assert_eq!(
            gcm_asm.on_data(plain_rec).err(),
            Some(FramingError::Crypto(CryptoError::MissingEncryption {
                expected: WalCipher::Aes256Gcm,
            }))
        );
    }
}
