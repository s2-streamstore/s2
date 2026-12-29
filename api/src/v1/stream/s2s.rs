#[cfg(any(feature = "gzip", feature = "zstd"))]
use std::io::Read;
use std::{
    fmt,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_core::Stream;
use strum::FromRepr;

use crate::compression;

/*
  REGULAR MESSAGE:
  ┌─────────────┬────────────┬─────────────────────────────┐
  │   LENGTH    │   FLAGS    │        PAYLOAD DATA         │
  │  (3 bytes)  │  (1 byte)  │     (variable length)       │
  ├─────────────┼────────────┼─────────────────────────────┤
  │ 0x00 00 XX  │ 0 CA RXXXX │  Compressed proto message   │
  └─────────────┴────────────┴─────────────────────────────┘

  TERMINAL MESSAGE:
  ┌─────────────┬────────────┬─────────────┬───────────────┐
  │   LENGTH    │   FLAGS    │ STATUS CODE │   JSON BODY   │
  │  (3 bytes)  │  (1 byte)  │  (2 bytes)  │  (variable)   │
  ├─────────────┼────────────┼─────────────┼───────────────┤
  │ 0x00 00 XX  │ 1 CA RXXXX │   HTTP Code │   JSON data   │
  └─────────────┴────────────┴─────────────┴───────────────┘

  LENGTH = size of (FLAGS + PAYLOAD), does NOT include length header itself
  Implemented limit: 2.5 MiB (smaller than 24-bit protocol maximum)
*/

const LENGTH_PREFIX_SIZE: usize = 3;
const STATUS_CODE_SIZE: usize = 2;
const MAX_FRAME_BYTES: usize = 5 * 512 * 1024; // 2.5 MiB

/*
Flag byte layout:
  ┌───┬───┬───┬───┬───┬───┬───┬───┐
  │ 7 │ 6 │ 5 │ 4 │ 3 │ 2 │ 1 │ 0 │  Bit positions
  ├───┼───┴───┼───┼───┴───┴───┴───┤
  │ T │  C C  │ R │ Reserved (0s) │  Purpose
  └───┴───────┴───┴───────────────┘

  T = Terminal flag (1 bit)
  C = Compression (2 bits, encodes 0-3)
  R = Reconnect advised (1 bit, set by a server that is about to terminate)
*/

const FLAG_TOTAL_SIZE: usize = 1;
const REGULAR_HEADER_SIZE: usize = LENGTH_PREFIX_SIZE + FLAG_TOTAL_SIZE;
// The frame length budget includes one flag byte, so payload bytes are capped at budget - flag.
const MAX_FRAME_PAYLOAD_BYTES: usize = MAX_FRAME_BYTES - FLAG_TOTAL_SIZE;
/// Maximum body bytes allowed in a terminal S2S frame (`MAX_FRAME_BYTES - 1 flag - 2 status`).
pub const MAX_TERMINAL_BODY_BYTES: usize = MAX_FRAME_PAYLOAD_BYTES - STATUS_CODE_SIZE;
const MAX_DECOMPRESSED_PAYLOAD_BYTES: usize = MAX_FRAME_PAYLOAD_BYTES;
const FLAG_TERMINAL: u8 = 0b1000_0000;
const FLAG_COMPRESSION_MASK: u8 = 0b0110_0000;
const FLAG_COMPRESSION_SHIFT: u8 = 5;
const FLAG_RECONNECT_ADVISED: u8 = 0b0001_0000;
const FRAME_MIN_SLACK_BYTES: usize = 64;

fn check_encode_payload_len(len: usize) -> std::io::Result<()> {
    if len > MAX_DECOMPRESSED_PAYLOAD_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "payload exceeds decompressed limit",
        ));
    }
    Ok(())
}

fn check_decode_payload_len(len: usize) -> std::io::Result<()> {
    if len > MAX_DECOMPRESSED_PAYLOAD_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "decompressed payload exceeds limit",
        ));
    }
    Ok(())
}

#[cfg(not(all(feature = "gzip", feature = "zstd")))]
fn unsupported_compression(algorithm: CompressionAlgorithm) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!("{} compression is not enabled", algorithm.as_str()),
    )
}

/// Compress `raw` immediately after `prefix` in a single fallibly-allocated output buffer.
///
/// Returns `Ok(Some(out))` with excess pre-allocated capacity trimmed when compression strictly
/// shrinks the payload, or `Ok(None)` when the caller should fall back to sending `raw`
/// uncompressed (`C6`, including if allocating the compression buffer runs out of memory).
fn compress_if_smaller(
    algorithm: CompressionAlgorithm,
    raw: &[u8],
    prefix: &[u8],
) -> std::io::Result<Option<Vec<u8>>> {
    let result: std::io::Result<Option<Vec<u8>>> = match algorithm {
        #[cfg(feature = "gzip")]
        CompressionAlgorithm::Gzip => compression::gzip_if_smaller(raw, prefix),
        #[cfg(feature = "zstd")]
        CompressionAlgorithm::Zstd => compression::zstd_if_smaller(raw, prefix),
        CompressionAlgorithm::None => unreachable!("caller handles uncompressed payloads"),
        #[cfg(not(all(feature = "gzip", feature = "zstd")))]
        other => {
            let _ = (raw, prefix);
            Err(unsupported_compression(other))
        }
    };
    let mut out = match result {
        Ok(out) => out,
        Err(err) if err.kind() == std::io::ErrorKind::OutOfMemory => return Ok(None),
        Err(err) => return Err(err),
    };
    if let Some(buf) = out.as_mut() {
        debug_assert!(buf.len() - prefix.len() <= MAX_FRAME_PAYLOAD_BYTES);
        // Trim excess pre-allocated capacity when compression ratio is high so inflight frames
        // don't pin an uncompressed-sized allocation while awaiting acknowledgement.
        compression::trim_excess_capacity(buf, FRAME_MIN_SLACK_BYTES);
    }
    Ok(out)
}

#[cfg(any(feature = "gzip", feature = "zstd"))]
fn read_to_end_limited(reader: impl Read, initial_capacity: usize) -> std::io::Result<Bytes> {
    let mut limited = reader.take((MAX_DECOMPRESSED_PAYLOAD_BYTES + 1) as u64);
    let mut buf = compression::try_vec_with_capacity(initial_capacity)?;
    limited.read_to_end(&mut buf)?;
    check_decode_payload_len(buf.len())?;
    compression::trim_excess_capacity(&mut buf, FRAME_MIN_SLACK_BYTES);
    Ok(Bytes::from(buf))
}

fn regular_flag(compression: CompressionAlgorithm, reconnect_advised: bool) -> u8 {
    let mut flag = ((compression as u8) << FLAG_COMPRESSION_SHIFT) & FLAG_COMPRESSION_MASK;
    if reconnect_advised {
        flag |= FLAG_RECONNECT_ADVISED;
    }
    flag
}

fn finalize_frame(mut frame: Vec<u8>) -> Bytes {
    let frame_len = frame.len() - LENGTH_PREFIX_SIZE;
    debug_assert!(frame_len <= MAX_FRAME_BYTES);
    frame[0] = ((frame_len >> 16) & 0xFF) as u8;
    frame[1] = ((frame_len >> 8) & 0xFF) as u8;
    frame[2] = (frame_len & 0xFF) as u8;
    Bytes::from(frame)
}

/// Encode `proto` into `dst` using prost's `#[doc(hidden)]` `encode_raw` (avoiding a second
/// `encoded_len()` walk) and verify the written byte count matches `expected_len`.
fn encode_proto_into(
    proto: &impl prost::Message,
    expected_len: usize,
    dst: &mut Vec<u8>,
) -> std::io::Result<()> {
    let start_len = dst.len();
    proto.encode_raw(dst);
    if dst.len() - start_len != expected_len {
        return Err(std::io::Error::other(
            "protobuf encoder wrote unexpected payload length",
        ));
    }
    Ok(())
}

/// Encode a protobuf message directly into a wire-ready S2S regular frame.
///
/// Output bytes, uncompressed fallback (`< 1 KiB` or when compression does not shrink the
/// payload), and error kinds/messages match [`SessionMessage::regular`] followed by
/// [`SessionMessage::encode`].
pub fn encode_regular_frame(
    compression: CompressionAlgorithm,
    proto: &impl prost::Message,
) -> std::io::Result<Bytes> {
    let encoded_len = proto.encoded_len();
    check_encode_payload_len(encoded_len)?;

    let mut raw = Vec::with_capacity(REGULAR_HEADER_SIZE + encoded_len);
    raw.extend_from_slice(&[0, 0, 0, regular_flag(CompressionAlgorithm::None, false)]);
    encode_proto_into(proto, encoded_len, &mut raw)?;

    let effective = compression.effective_for(encoded_len);
    if effective != CompressionAlgorithm::None {
        let prefix = [0, 0, 0, regular_flag(effective, false)];
        if let Some(out) = compress_if_smaller(effective, &raw[REGULAR_HEADER_SIZE..], &prefix)? {
            return Ok(finalize_frame(out));
        }
    }

    Ok(finalize_frame(raw))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, FromRepr)]
#[repr(u8)]
pub enum CompressionAlgorithm {
    None = 0,
    Zstd = 1,
    Gzip = 2,
}

impl CompressionAlgorithm {
    /// Wire/setting name of this compression algorithm (`"none"`, `"gzip"`, or `"zstd"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Zstd => "zstd",
            Self::Gzip => "gzip",
        }
    }

    fn effective_for(self, raw_len: usize) -> Self {
        if raw_len < compression::THRESHOLD_BYTES {
            Self::None
        } else {
            self
        }
    }

    pub fn from_accept_encoding(headers: &http::HeaderMap) -> Self {
        match compression::negotiate_accept_encoding(headers) {
            Ok(Some(compression::Encoding::Zstd)) => Self::Zstd,
            Ok(Some(compression::Encoding::Gzip)) => Self::Gzip,
            Ok(None) | Err(()) => Self::None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressedData {
    compression: CompressionAlgorithm,
    reconnect_advised: bool,
    payload: Bytes,
}

impl CompressedData {
    pub fn for_proto(
        compression: CompressionAlgorithm,
        proto: &impl prost::Message,
    ) -> std::io::Result<Self> {
        let encoded_len = proto.encoded_len();
        check_encode_payload_len(encoded_len)?;
        let mut raw = Vec::with_capacity(encoded_len);
        encode_proto_into(proto, encoded_len, &mut raw)?;
        Self::compress(compression, raw)
    }

    /// Compression algorithm signaled in the frame's flag byte.
    pub fn compression(&self) -> CompressionAlgorithm {
        self.compression
    }

    /// Whether this frame carried the reconnect-advised flag.
    ///
    /// A server sets the flag on responses when it is about to terminate,
    /// signaling that the client should proactively reconnect.
    pub fn reconnect_advised(&self) -> bool {
        self.reconnect_advised
    }

    fn compress(compression: CompressionAlgorithm, data: Vec<u8>) -> std::io::Result<Self> {
        check_encode_payload_len(data.len())?;

        let effective = compression.effective_for(data.len());
        if effective != CompressionAlgorithm::None
            && let Some(buf) = compress_if_smaller(effective, &data, &[])?
        {
            return Ok(Self {
                compression: effective,
                reconnect_advised: false,
                payload: Bytes::from(buf),
            });
        }
        Ok(Self {
            compression: CompressionAlgorithm::None,
            reconnect_advised: false,
            payload: data.into(),
        })
    }

    pub fn decompressed(self) -> std::io::Result<Bytes> {
        #[cfg(any(feature = "gzip", feature = "zstd"))]
        let fallback_capacity = || {
            self.payload
                .len()
                .saturating_mul(2)
                .clamp(compression::THRESHOLD_BYTES, MAX_DECOMPRESSED_PAYLOAD_BYTES)
        };

        match self.compression {
            CompressionAlgorithm::None => {
                check_decode_payload_len(self.payload.len())?;
                Ok(self.payload)
            }
            #[cfg(feature = "gzip")]
            CompressionAlgorithm::Gzip => {
                let mut decoder = compression::GzipDecoder::new(&self.payload[..]);
                read_to_end_limited(&mut decoder, fallback_capacity())
            }
            #[cfg(feature = "zstd")]
            CompressionAlgorithm::Zstd => {
                if let Some(&first) = self.payload.first() {
                    compression::check_zstd_frame_start(first)?;
                }
                let capacity = match zstd::zstd_safe::get_frame_content_size(&self.payload[..]) {
                    Ok(Some(content_size)) => {
                        let size = usize::try_from(content_size).unwrap_or(usize::MAX);
                        check_decode_payload_len(size)?;
                        size
                    }
                    _ => fallback_capacity(),
                };
                let decoder = compression::ZstdDecoder::new(&self.payload[..])?;
                read_to_end_limited(decoder, capacity)
            }
            #[cfg(not(all(feature = "gzip", feature = "zstd")))]
            other => Err(unsupported_compression(other)),
        }
    }

    /// Decode the protobuf payload, copying `Bytes` fields into independent allocations so
    /// decoded fields do not pin the full frame or transport buffer in memory.
    pub fn try_into_proto<P: prost::Message + Default>(self) -> std::io::Result<P> {
        let payload = self.decompressed()?;
        P::decode(payload.as_ref())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    /// Decode the protobuf payload zero-copy, slicing `Bytes` fields directly from the
    /// (decompressed) payload, which may share the backing frame or transport buffer it came from.
    ///
    /// Intended for trusted response frames (such as SDK read streams) where avoiding per-field
    /// copies is desirable and callers understand decoded `Bytes` slices share the underlying
    /// buffer.
    pub fn try_into_proto_zero_copy<P: prost::Message + Default>(self) -> std::io::Result<P> {
        let payload = self.decompressed()?;
        P::decode(payload).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalMessage {
    pub status: u16,
    pub body: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionMessage {
    Regular(CompressedData),
    Terminal(TerminalMessage),
}

impl From<CompressedData> for SessionMessage {
    fn from(data: CompressedData) -> Self {
        Self::Regular(data)
    }
}

impl From<TerminalMessage> for SessionMessage {
    fn from(msg: TerminalMessage) -> Self {
        Self::Terminal(msg)
    }
}

impl SessionMessage {
    pub fn regular(
        compression: CompressionAlgorithm,
        proto: &impl prost::Message,
    ) -> std::io::Result<Self> {
        Ok(Self::Regular(CompressedData::for_proto(
            compression,
            proto,
        )?))
    }

    pub fn encode(&self) -> Bytes {
        match self {
            Self::Regular(msg) => {
                let encoded_size = FLAG_TOTAL_SIZE + msg.payload.len();
                assert!(
                    encoded_size <= MAX_FRAME_BYTES,
                    "payload exceeds encoder limit"
                );
                let mut buf = BytesMut::with_capacity(LENGTH_PREFIX_SIZE + encoded_size);
                buf.put_uint(encoded_size as u64, 3);
                buf.put_u8(regular_flag(msg.compression, msg.reconnect_advised));
                buf.extend_from_slice(&msg.payload);
                buf.freeze()
            }
            Self::Terminal(msg) => {
                let body = if msg.body.len() <= MAX_TERMINAL_BODY_BYTES {
                    &msg.body[..]
                } else {
                    &msg.body[..MAX_TERMINAL_BODY_BYTES]
                };
                let encoded_size = FLAG_TOTAL_SIZE + STATUS_CODE_SIZE + body.len();
                let mut buf = BytesMut::with_capacity(LENGTH_PREFIX_SIZE + encoded_size);
                buf.put_uint(encoded_size as u64, 3);
                buf.put_u8(FLAG_TERMINAL);
                buf.put_u16(msg.status);
                buf.extend_from_slice(body);
                buf.freeze()
            }
        }
    }

    fn decode_message(mut buf: Bytes) -> std::io::Result<Self> {
        if buf.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "empty frame payload",
            ));
        }
        let flag = buf.get_u8();

        let is_terminal = (flag & FLAG_TERMINAL) != 0;
        if is_terminal {
            if buf.len() < STATUS_CODE_SIZE {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "terminal message missing status code",
                ));
            }
            let status = buf.get_u16();
            return Ok(TerminalMessage { status, body: buf }.into());
        }

        let compression_bits = (flag & FLAG_COMPRESSION_MASK) >> FLAG_COMPRESSION_SHIFT;
        let Some(compression) = CompressionAlgorithm::from_repr(compression_bits) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unknown compression algorithm",
            ));
        };

        Ok(CompressedData {
            compression,
            reconnect_advised: (flag & FLAG_RECONNECT_ADVISED) != 0,
            payload: buf,
        }
        .into())
    }
}

/// Set the reconnect-advised flag on an already encoded frame.
///
/// Terminal frames are returned unchanged.
pub fn advise_reconnect(frame: Bytes) -> Bytes {
    if frame
        .get(LENGTH_PREFIX_SIZE)
        .is_none_or(|flag| flag & FLAG_TERMINAL != 0)
    {
        return frame;
    }

    let mut frame = frame
        .try_into_mut()
        .unwrap_or_else(|frame| BytesMut::from(frame.as_ref()));
    frame[LENGTH_PREFIX_SIZE] |= FLAG_RECONNECT_ADVISED;
    frame.freeze()
}

pub struct FramedMessageStream<S> {
    inner: S,
    compression: CompressionAlgorithm,
    terminated: bool,
}

impl<S> FramedMessageStream<S> {
    pub fn new(compression: CompressionAlgorithm, inner: S) -> Self {
        Self {
            inner,
            compression,
            terminated: false,
        }
    }
}

impl<S, P, E> Stream for FramedMessageStream<S>
where
    S: Stream<Item = Result<P, E>> + Unpin,
    P: prost::Message,
    E: Into<TerminalMessage>,
{
    type Item = std::io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.terminated {
            return Poll::Ready(None);
        }

        match Pin::new(&mut self.inner).poll_next(cx) {
            Poll::Ready(Some(Ok(item))) => match encode_regular_frame(self.compression, &item) {
                Ok(frame) => Poll::Ready(Some(Ok(frame))),
                Err(err) => {
                    self.terminated = true;
                    Poll::Ready(Some(Err(err)))
                }
            },
            Poll::Ready(Some(Err(e))) => {
                self.terminated = true;
                let bytes = SessionMessage::Terminal(e.into()).encode();
                Poll::Ready(Some(Ok(bytes)))
            }
            Poll::Ready(None) => {
                self.terminated = true;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

fn parse_frame_length(src: &[u8]) -> std::io::Result<usize> {
    let length = ((src[0] as usize) << 16) | ((src[1] as usize) << 8) | (src[2] as usize);
    if length > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "frame exceeds decode limit",
        ));
    }
    Ok(length)
}

/// `tokio_util::codec::Decoder` adapter for `BytesMut`-buffered S2S streams.
///
/// For chunked `Bytes` streams, prefer [`ChunkFrameDecoder`], which decodes single-chunk frames
/// zero-copy and drops per-frame reassembly buffers between frames.
pub struct FrameDecoder;

impl tokio_util::codec::Decoder for FrameDecoder {
    type Item = SessionMessage;
    type Error = std::io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        if src.len() < LENGTH_PREFIX_SIZE {
            return Ok(None);
        }

        let length = parse_frame_length(src)?;
        let total_size = LENGTH_PREFIX_SIZE + length;
        if src.len() < total_size {
            return Ok(None);
        }

        src.advance(LENGTH_PREFIX_SIZE);
        let frame_bytes = src.split_to(length).freeze();
        Ok(Some(SessionMessage::decode_message(frame_bytes)?))
    }
}

// Guarantee exhausted chunks release ownership of their backing transport buffer before a stream
// parks (for example, `Bytes::advance(chunk.len())` leaves a zero-length slice retaining the
// backing refcount).
fn advance_or_release(chunk: &mut Bytes, n: usize) {
    if n >= chunk.len() {
        *chunk = Bytes::new();
    } else {
        chunk.advance(n);
    }
}

fn split_or_release(chunk: &mut Bytes, n: usize) -> Bytes {
    if n >= chunk.len() {
        std::mem::take(chunk)
    } else {
        chunk.split_to(n)
    }
}

/// Incremental S2S frame decoder for chunked [`Bytes`] streams.
///
/// Complete frames inside an incoming `Bytes` chunk are decoded zero-copy directly from that
/// chunk. Only frames straddling chunk boundaries are reassembled into an isolated per-frame
/// buffer (taken on completion so idle decoders retain no buffer capacity). Exhausted chunks are
/// replaced with an empty [`Bytes::new`] so parked streams do not retain transport buffers.
///
/// By default ([`Self::new`]), once the 3-byte length prefix is available, partial-frame buffer
/// reservations grow geometrically capped at `2x` bytes received so far (safe for untrusted
/// peers, e.g. server-side request bodies). Trusted streams (such as the SDK client) may enable
/// [`Self::with_pre_reserve`] to make one exact-size reservation once the 3-byte length prefix
/// arrives.
#[derive(Default)]
pub struct ChunkFrameDecoder {
    buffer: Vec<u8>,
    pre_reserve: bool,
}

impl fmt::Debug for ChunkFrameDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChunkFrameDecoder")
            .field("buffered_len", &self.buffer.len())
            .field("buffered_capacity", &self.buffer.capacity())
            .field("pre_reserve", &self.pre_reserve)
            .finish()
    }
}

impl ChunkFrameDecoder {
    /// Create a decoder with bounded geometric partial-frame growth (the default).
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable or disable pre-reserving the full validated frame length once the 3-byte prefix
    /// arrives.
    pub fn with_pre_reserve(mut self, pre_reserve: bool) -> Self {
        self.pre_reserve = pre_reserve;
        self
    }

    /// Number of bytes buffered for an incomplete frame.
    ///
    /// Returns `0` when the decoder is cleanly at a frame boundary.
    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }

    /// Validate that no incomplete trailing frame remains at end of stream.
    pub fn finish(self) -> std::io::Result<()> {
        if !self.buffer.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!(
                    "truncated s2s frame at end of stream ({} bytes remaining)",
                    self.buffer.len()
                ),
            ));
        }
        Ok(())
    }

    fn ensure_capacity(&mut self, capacity: usize) -> std::io::Result<()> {
        if capacity > self.buffer.capacity() {
            self.buffer
                .try_reserve_exact(capacity - self.buffer.len())
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::OutOfMemory))?;
        }
        Ok(())
    }

    fn buffer_partial(&mut self, total_size: usize, chunk: &mut Bytes) -> std::io::Result<()> {
        if self.pre_reserve {
            self.ensure_capacity(total_size)?;
        } else {
            // Grow geometrically capped at 2x received bytes, clamping to exact `total_size` once
            // reached, so a stalled 3-byte prefix cannot trigger a 2.5 MiB pre-allocation.
            let next_len = self.buffer.len() + chunk.len();
            if next_len > self.buffer.capacity() {
                self.ensure_capacity(total_size.min(next_len * 2))?;
            }
        }
        self.buffer.extend_from_slice(chunk);
        *chunk = Bytes::new();
        Ok(())
    }

    fn decode_buffered(&mut self, chunk: &mut Bytes) -> std::io::Result<Option<SessionMessage>> {
        if self.buffer.len() < LENGTH_PREFIX_SIZE {
            self.ensure_capacity(LENGTH_PREFIX_SIZE)?;
            let prefix_needed = (LENGTH_PREFIX_SIZE - self.buffer.len()).min(chunk.len());
            self.buffer.extend_from_slice(&chunk[..prefix_needed]);
            advance_or_release(chunk, prefix_needed);
            if self.buffer.len() < LENGTH_PREFIX_SIZE {
                return Ok(None);
            }
        }

        let length = parse_frame_length(&self.buffer)?;
        let total_size = LENGTH_PREFIX_SIZE + length;
        let needed = total_size - self.buffer.len();
        if chunk.len() < needed {
            self.buffer_partial(total_size, chunk)?;
            return Ok(None);
        }

        self.ensure_capacity(total_size)?;
        self.buffer.extend_from_slice(&chunk[..needed]);
        advance_or_release(chunk, needed);

        let mut frame_bytes = Bytes::from(std::mem::take(&mut self.buffer));
        frame_bytes.advance(LENGTH_PREFIX_SIZE);
        debug_assert_eq!(frame_bytes.len(), length);
        Ok(Some(SessionMessage::decode_message(frame_bytes)?))
    }

    /// Decode the next complete S2S frame from `chunk` (and any partial frame buffered from
    /// earlier chunks).
    ///
    /// Call in a loop until `Ok(None)` is returned; once `Ok(None)` is returned, `chunk` has been
    /// completely consumed and released (with any trailing partial frame buffered internally).
    ///
    /// Discard the decoder after an `Err` is returned; framing errors do not guarantee a
    /// recoverable stream position.
    pub fn decode_next(&mut self, chunk: &mut Bytes) -> std::io::Result<Option<SessionMessage>> {
        if chunk.is_empty() {
            *chunk = Bytes::new();
            return Ok(None);
        }
        if !self.buffer.is_empty() || chunk.len() < LENGTH_PREFIX_SIZE {
            return self.decode_buffered(chunk);
        }

        let length = parse_frame_length(chunk)?;
        let total_size = LENGTH_PREFIX_SIZE + length;
        if chunk.len() >= total_size {
            chunk.advance(LENGTH_PREFIX_SIZE);
            let frame_bytes = split_or_release(chunk, length);
            return Ok(Some(SessionMessage::decode_message(frame_bytes)?));
        }

        self.buffer_partial(total_size, chunk)?;
        Ok(None)
    }
}

#[cfg(test)]
pub(crate) mod test_util {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    use bytes::Bytes;

    struct TrackedOwner {
        data: Vec<u8>,
        dropped: Arc<AtomicBool>,
    }

    impl AsRef<[u8]> for TrackedOwner {
        fn as_ref(&self) -> &[u8] {
            &self.data
        }
    }

    impl Drop for TrackedOwner {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    pub(crate) fn tracked_bytes(slice: &[u8]) -> (Bytes, Arc<AtomicBool>) {
        let dropped = Arc::new(AtomicBool::new(false));
        let bytes = Bytes::from_owner(TrackedOwner {
            data: slice.to_vec(),
            dropped: dropped.clone(),
        });
        (bytes, dropped)
    }
}

#[cfg(test)]
mod test {
    #[cfg(any(feature = "gzip", feature = "zstd"))]
    use std::io::Write as _;
    use std::{
        io,
        pin::Pin,
        task::{Context, Poll},
    };

    use bytes::BytesMut;
    #[cfg(feature = "gzip")]
    use flate2::{Compression, write::GzEncoder};
    use futures::StreamExt;
    use http::HeaderValue;
    use proptest::{collection::vec, prelude::*};
    use prost::Message;
    use tokio_util::codec::Decoder;

    #[cfg(feature = "zstd")]
    use super::compression::ZSTD_MAX_WINDOW_LOG;
    use super::{compression::THRESHOLD_BYTES as COMPRESSION_THRESHOLD_BYTES, *};

    #[derive(Clone, PartialEq, prost::Message)]
    struct TestProto {
        #[prost(bytes, tag = "1")]
        payload: Vec<u8>,
    }

    impl TestProto {
        fn new(payload: Vec<u8>) -> Self {
            Self { payload }
        }
    }

    #[derive(Debug, Clone)]
    struct TestError {
        status: u16,
        body: &'static str,
    }

    impl From<TestError> for TerminalMessage {
        fn from(val: TestError) -> Self {
            TerminalMessage {
                status: val.status,
                body: Bytes::from_static(val.body.as_bytes()),
            }
        }
    }

    fn decode_once(bytes: &Bytes) -> io::Result<SessionMessage> {
        let mut decoder = FrameDecoder;
        let mut buf = BytesMut::from(bytes.as_ref());
        decoder
            .decode(&mut buf)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "frame incomplete"))
    }

    fn enabled_compressed_algos() -> Vec<CompressionAlgorithm> {
        vec![
            #[cfg(feature = "gzip")]
            CompressionAlgorithm::Gzip,
            #[cfg(feature = "zstd")]
            CompressionAlgorithm::Zstd,
        ]
    }

    fn enabled_algos() -> Vec<CompressionAlgorithm> {
        let mut algos = vec![CompressionAlgorithm::None];
        algos.extend(enabled_compressed_algos());
        algos
    }

    fn compression_strategy() -> impl proptest::strategy::Strategy<Value = CompressionAlgorithm> {
        proptest::sample::select(enabled_algos())
    }

    fn chunk_bytes(data: &Bytes, pattern: &[usize]) -> Vec<Bytes> {
        let mut chunks = Vec::new();
        let mut offset = 0;
        for &hint in pattern {
            if offset >= data.len() {
                break;
            }
            let remaining = data.len() - offset;
            let take = (hint % remaining).saturating_add(1).min(remaining);
            chunks.push(data.slice(offset..offset + take));
            offset += take;
        }
        if offset < data.len() {
            chunks.push(data.slice(offset..));
        }
        if chunks.is_empty() {
            chunks.push(data.clone());
        }
        chunks
    }

    proptest! {
        #[test]
        fn regular_session_message_round_trips_proptest(
            algo in compression_strategy(),
            payload in prop_oneof![
                vec(any::<u8>(), 0..=COMPRESSION_THRESHOLD_BYTES * 4),
                vec(0u8..4, 0..=COMPRESSION_THRESHOLD_BYTES * 4),
            ]
        ) {
            let proto = TestProto::new(payload.clone());
            let msg = SessionMessage::regular(algo, &proto).unwrap();
            let encoded = msg.encode();
            prop_assert_eq!(encode_regular_frame(algo, &proto).unwrap(), encoded.clone());
            let decoded = decode_once(&encoded).unwrap();

            prop_assert!(matches!(decoded, SessionMessage::Regular(_)));
            let SessionMessage::Regular(data) = decoded else { unreachable!() };

            let actual_compression = data.compression;
            let wire_payload_len = data.payload.len();
            let encoded_len = proto.encoded_len();

            let restored = data.try_into_proto::<TestProto>().unwrap();
            prop_assert_eq!(restored.payload, payload);
            if algo == CompressionAlgorithm::None || encoded_len < COMPRESSION_THRESHOLD_BYTES {
                prop_assert_eq!(actual_compression, CompressionAlgorithm::None);
                prop_assert_eq!(wire_payload_len, encoded_len);
            } else if actual_compression == CompressionAlgorithm::None {
                prop_assert_eq!(wire_payload_len, encoded_len);
            } else {
                prop_assert_eq!(actual_compression, algo);
                prop_assert!(wire_payload_len < encoded_len);
            }
        }

        #[test]
        fn frame_decoder_handles_chunked_frames(
            algo in compression_strategy(),
            payload in vec(any::<u8>(), 0..=COMPRESSION_THRESHOLD_BYTES * 4),
            chunk_pattern in vec(0usize..=16, 0..=16)
        ) {
            let proto = TestProto::new(payload);
            let encoded = encode_regular_frame(algo, &proto).unwrap();
            let expected = decode_once(&encoded).unwrap();

            let chunks = chunk_bytes(&encoded, &chunk_pattern);
            prop_assert_eq!(chunks.iter().map(|c| c.len()).sum::<usize>(), encoded.len());

            let mut decoder = FrameDecoder;
            let mut buf = BytesMut::new();
            let mut decoded = None;

            for (idx, chunk) in chunks.iter().enumerate() {
                buf.extend_from_slice(chunk.as_ref());
                let result = decoder.decode(&mut buf).expect("decode invocation failed");
                if idx < chunks.len() - 1 {
                    prop_assert!(result.is_none());
                } else {
                    let message = result.expect("final chunk should produce frame");
                    prop_assert!(buf.is_empty());
                    decoded = Some(message);
                }
            }

            let decoded = decoded.expect("decoder never emitted frame");
            prop_assert_eq!(decoded, expected);
        }
    }

    #[test]
    fn from_accept_encoding_prefers_zstd() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip, zstd, br"),
        );

        let algo = CompressionAlgorithm::from_accept_encoding(&headers);
        assert_eq!(algo, CompressionAlgorithm::Zstd);
    }

    #[test]
    fn from_accept_encoding_falls_back_to_gzip() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip;q=0.8, deflate"),
        );

        let algo = CompressionAlgorithm::from_accept_encoding(&headers);
        assert_eq!(algo, CompressionAlgorithm::Gzip);
    }

    #[rstest::rstest]
    #[case("zstd;q=0, gzip", CompressionAlgorithm::Gzip)]
    #[case("zstd; q=0.0, gzip;q=0.5", CompressionAlgorithm::Gzip)]
    #[case("gzip;q=0", CompressionAlgorithm::None)]
    #[case("gzip;Q=0.000, zstd;q=0", CompressionAlgorithm::None)]
    #[case("zstd;q=0.001", CompressionAlgorithm::Zstd)]
    #[case("gzip;q=0.9, zstd;q=0.5", CompressionAlgorithm::Zstd)]
    #[case("x-gzip", CompressionAlgorithm::Gzip)]
    #[case("*", CompressionAlgorithm::None)]
    #[case("zstd;q=0.0000, *", CompressionAlgorithm::None)]
    #[case("identity;q=0", CompressionAlgorithm::None)]
    #[case("*;q=0", CompressionAlgorithm::None)]
    fn from_accept_encoding_skips_refused_codings(
        #[case] accept_encoding: &'static str,
        #[case] expected: CompressionAlgorithm,
    ) {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static(accept_encoding),
        );

        let algo = CompressionAlgorithm::from_accept_encoding(&headers);
        assert_eq!(algo, expected);
    }

    #[test]
    fn from_accept_encoding_defaults_to_none() {
        let headers = http::HeaderMap::new();
        let algo = CompressionAlgorithm::from_accept_encoding(&headers);
        assert_eq!(algo, CompressionAlgorithm::None);
    }

    #[test]
    fn regular_session_message_round_trips() {
        let proto = TestProto::new(vec![1, 2, 3, 4]);
        let msg = SessionMessage::regular(CompressionAlgorithm::None, &proto).unwrap();
        let encoded = msg.encode();
        let decoded = decode_once(&encoded).unwrap();

        match decoded {
            SessionMessage::Regular(data) => {
                assert_eq!(data.compression(), CompressionAlgorithm::None);
                let restored = data.try_into_proto::<TestProto>().unwrap();
                assert_eq!(restored, proto);
            }
            SessionMessage::Terminal(_) => panic!("expected regular message"),
        }
    }

    #[cfg(not(all(feature = "gzip", feature = "zstd")))]
    #[test]
    fn disabled_compression_returns_unsupported() {
        let proto = TestProto::new(vec![b'a'; COMPRESSION_THRESHOLD_BYTES * 2]);
        let disabled = vec![
            #[cfg(not(feature = "gzip"))]
            CompressionAlgorithm::Gzip,
            #[cfg(not(feature = "zstd"))]
            CompressionAlgorithm::Zstd,
        ];
        for algo in disabled {
            let err = encode_regular_frame(algo, &proto).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Unsupported);

            let frame = CompressedData {
                compression: algo,
                reconnect_advised: false,
                payload: Bytes::from_static(b"payload"),
            };
            let err = frame.decompressed().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        }
    }

    #[cfg(any(feature = "gzip", feature = "zstd"))]
    #[test]
    fn regular_session_message_compresses_compressible_payload() {
        let proto = TestProto::new(vec![b'a'; COMPRESSION_THRESHOLD_BYTES * 2]);
        for algo in enabled_compressed_algos() {
            let msg = SessionMessage::regular(algo, &proto).unwrap();
            let decoded = decode_once(&msg.encode()).unwrap();

            match decoded {
                SessionMessage::Regular(data) => {
                    assert_eq!(data.compression, algo);
                    assert!(data.payload.len() < proto.encoded_len());
                    let restored = data.try_into_proto::<TestProto>().unwrap();
                    assert_eq!(restored, proto);
                }
                SessionMessage::Terminal(_) => panic!("expected regular message"),
            }
        }
    }

    #[cfg(any(feature = "gzip", feature = "zstd"))]
    #[test]
    fn regular_session_message_falls_back_when_incompressible() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let payload: Vec<u8> = (0..COMPRESSION_THRESHOLD_BYTES * 2)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 56) as u8
            })
            .collect();
        let proto = TestProto::new(payload);
        for algo in enabled_compressed_algos() {
            let msg = SessionMessage::regular(algo, &proto).unwrap();
            let encoded = msg.encode();
            assert_eq!(encode_regular_frame(algo, &proto).unwrap(), encoded);
            let decoded = decode_once(&encoded).unwrap();

            match decoded {
                SessionMessage::Regular(data) => {
                    assert_eq!(data.compression, CompressionAlgorithm::None);
                    assert_eq!(data.payload.len(), proto.encoded_len());
                    let restored = data.try_into_proto::<TestProto>().unwrap();
                    assert_eq!(restored, proto);
                }
                SessionMessage::Terminal(_) => panic!("expected regular message"),
            }
        }
    }

    #[test]
    fn terminal_session_message_round_trips() {
        let terminal = TerminalMessage {
            status: 418,
            body: Bytes::from_static(b"short-circuit"),
        };
        let msg = SessionMessage::from(terminal.clone());
        let encoded = msg.encode();
        let decoded = decode_once(&encoded).unwrap();

        match decoded {
            SessionMessage::Regular(_) => panic!("expected terminal message"),
            SessionMessage::Terminal(decoded_terminal) => {
                assert_eq!(decoded_terminal, terminal);
            }
        }
    }

    #[test]
    fn frame_decoder_waits_for_complete_frame() {
        let proto = TestProto::new(vec![9, 9, 9]);
        let msg = SessionMessage::regular(CompressionAlgorithm::None, &proto).unwrap();
        let encoded = msg.encode();
        let mut decoder = FrameDecoder;

        let split_idx = encoded.len() - 1;
        let mut buf = BytesMut::from(&encoded[..split_idx]);
        assert!(decoder.decode(&mut buf).unwrap().is_none());
        buf.extend_from_slice(&encoded[split_idx..]);
        let decoded = decoder.decode(&mut buf).unwrap().unwrap();

        match decoded {
            SessionMessage::Regular(data) => {
                let restored = data.try_into_proto::<TestProto>().unwrap();
                assert_eq!(restored, proto);
            }
            SessionMessage::Terminal(_) => panic!("expected regular message"),
        }
        assert!(buf.is_empty());
    }

    #[test]
    fn frame_decoder_rejects_frames_exceeding_decode_limit() {
        let length = MAX_FRAME_BYTES + 1;
        let prefix = [
            ((length >> 16) & 0xFF) as u8,
            ((length >> 8) & 0xFF) as u8,
            (length & 0xFF) as u8,
        ];
        let mut buf = BytesMut::from(prefix.as_slice());
        let mut decoder = FrameDecoder;
        let err = decoder.decode(&mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    #[should_panic(expected = "encoder limit")]
    fn session_message_encode_rejects_frames_over_limit() {
        let data = CompressedData {
            compression: CompressionAlgorithm::None,
            reconnect_advised: false,
            payload: Bytes::from(vec![0u8; MAX_FRAME_BYTES]),
        };
        let msg = SessionMessage::from(data);
        let _ = msg.encode();
    }

    #[test]
    fn frame_decoder_rejects_unknown_compression() {
        let mut raw = vec![0, 0, 1];
        raw.push(0x60);
        let mut decoder = FrameDecoder;
        let mut buf = BytesMut::from(raw.as_slice());
        let err = decoder.decode(&mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn frame_decoder_rejects_terminal_without_status() {
        let mut raw = vec![0, 0, 1];
        raw.push(FLAG_TERMINAL);
        let mut decoder = FrameDecoder;
        let mut buf = BytesMut::from(raw.as_slice());
        let err = decoder.decode(&mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn frame_decoder_handles_empty_payload() {
        let raw = vec![0, 0, 0];
        let mut decoder = FrameDecoder;
        let mut buf = BytesMut::from(raw.as_slice());
        let err = decoder.decode(&mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[cfg(feature = "gzip")]
    #[test]
    fn compressed_data_round_trip_gzip() {
        let payload = vec![42; 1_200_000];
        let proto = TestProto::new(payload.clone());
        let msg = SessionMessage::regular(CompressionAlgorithm::Gzip, &proto).unwrap();
        let encoded = msg.encode();
        let decoded = decode_once(&encoded).unwrap();

        match decoded {
            SessionMessage::Regular(data) => {
                assert_eq!(data.compression, CompressionAlgorithm::Gzip);
                assert!(data.payload.len() < proto.encode_to_vec().len());
                let restored = data.try_into_proto::<TestProto>().unwrap();
                assert_eq!(restored.payload, payload);
            }
            SessionMessage::Terminal(_) => panic!("expected regular message"),
        }
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn compressed_data_round_trip_zstd() {
        let payload = vec![7; 1_100_000];
        let proto = TestProto::new(payload.clone());
        let msg = SessionMessage::regular(CompressionAlgorithm::Zstd, &proto).unwrap();
        let encoded = msg.encode();
        let decoded = decode_once(&encoded).unwrap();

        match decoded {
            SessionMessage::Regular(data) => {
                assert_eq!(data.compression, CompressionAlgorithm::Zstd);
                assert!(data.payload.len() < proto.encode_to_vec().len());
                let restored = data.try_into_proto::<TestProto>().unwrap();
                assert_eq!(restored.payload, payload);
            }
            SessionMessage::Terminal(_) => panic!("expected regular message"),
        }
    }

    #[cfg(any(feature = "gzip", feature = "zstd"))]
    #[test]
    fn decompression_rejects_payloads_exceeding_limit() {
        let payload = vec![0; MAX_DECOMPRESSED_PAYLOAD_BYTES + 1];
        let proto = TestProto::new(payload);
        let encoded = proto.encode_to_vec();

        for algo in enabled_compressed_algos() {
            let compressed = match algo {
                #[cfg(feature = "gzip")]
                CompressionAlgorithm::Gzip => {
                    let mut out = Vec::new();
                    let mut encoder = GzEncoder::new(&mut out, Compression::default());
                    encoder.write_all(encoded.as_slice()).unwrap();
                    encoder.finish().unwrap();
                    out
                }
                #[cfg(feature = "zstd")]
                CompressionAlgorithm::Zstd => {
                    let mut out = Vec::new();
                    zstd::stream::copy_encode(encoded.as_slice(), &mut out, 0).unwrap();
                    out
                }
                _ => unreachable!("only enabled compressed algos are tested"),
            };

            let data = CompressedData {
                compression: algo,
                reconnect_advised: false,
                payload: Bytes::from(compressed),
            };
            assert!(data.payload.len() <= MAX_FRAME_PAYLOAD_BYTES);

            let err = data.try_into_proto::<TestProto>().expect_err("should fail");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(
                err.to_string()
                    .contains("decompressed payload exceeds limit")
            );
        }
    }

    #[test]
    fn compress_rejects_payloads_exceeding_decompressed_limit() {
        let payload = vec![0; MAX_DECOMPRESSED_PAYLOAD_BYTES + 1];
        let proto = TestProto::new(payload);

        let err = CompressedData::compress(CompressionAlgorithm::Gzip, proto.encode_to_vec())
            .expect_err("should fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("payload exceeds decompressed limit")
        );
    }

    #[test]
    fn compress_allows_payload_at_exact_limit_without_encode_panic() {
        let payload = vec![0; MAX_DECOMPRESSED_PAYLOAD_BYTES];
        let data = CompressedData::compress(CompressionAlgorithm::None, payload).unwrap();
        let encoded = SessionMessage::from(data).encode();
        assert_eq!(encoded.len(), LENGTH_PREFIX_SIZE + MAX_FRAME_BYTES);
    }

    #[cfg(any(feature = "gzip", feature = "zstd"))]
    fn incompressible_bytes(len: usize) -> Vec<u8> {
        let mut payload = vec![0u8; len];
        let mut x = 0x1234_5678u32;
        for byte in &mut payload {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *byte = (x & 0xFF) as u8;
        }
        payload
    }

    #[cfg(any(feature = "gzip", feature = "zstd"))]
    #[test]
    fn compress_falls_back_to_uncompressed_when_incompressible_payload_exceeds_frame_limit() {
        let payload = incompressible_bytes(MAX_DECOMPRESSED_PAYLOAD_BYTES);

        for algo in enabled_compressed_algos() {
            let compressed = CompressedData::compress(algo, payload.clone()).unwrap();
            assert_eq!(compressed.compression, CompressionAlgorithm::None);
            assert_eq!(compressed.payload.len(), MAX_DECOMPRESSED_PAYLOAD_BYTES);
            let encoded = SessionMessage::from(compressed.clone()).encode();
            assert_eq!(encoded.len(), LENGTH_PREFIX_SIZE + MAX_FRAME_BYTES);
            assert_eq!(
                compressed.decompressed().unwrap().as_ref(),
                payload.as_slice()
            );
        }
    }

    #[cfg(feature = "gzip")]
    #[test]
    fn decompresses_multi_member_gzip_frame() {
        let mut member1 = GzEncoder::new(Vec::new(), Compression::default());
        member1.write_all(b"hello ").unwrap();
        let mut combined = member1.finish().unwrap();

        let mut member2 = GzEncoder::new(Vec::new(), Compression::default());
        member2.write_all(b"world").unwrap();
        combined.extend_from_slice(&member2.finish().unwrap());

        let frame = CompressedData {
            compression: CompressionAlgorithm::Gzip,
            reconnect_advised: false,
            payload: Bytes::from(combined),
        };
        assert_eq!(frame.decompressed().unwrap().as_ref(), b"hello world");
    }

    #[test]
    fn framed_message_stream_yields_terminal_on_error() {
        let proto = TestProto::new(vec![1, 2, 3]);
        let items = vec![
            Ok(proto.clone()),
            Err(TestError {
                status: 500,
                body: "boom",
            }),
            Ok(proto.clone()),
        ];

        let stream = futures::stream::iter(items);
        let framed = FramedMessageStream::new(CompressionAlgorithm::None, stream);
        let outputs = futures::executor::block_on(async {
            framed.collect::<Vec<std::io::Result<Bytes>>>().await
        });

        assert_eq!(outputs.len(), 2);

        let first = outputs[0].as_ref().expect("first frame ok");
        match decode_once(first).unwrap() {
            SessionMessage::Regular(data) => {
                let restored = data.try_into_proto::<TestProto>().unwrap();
                assert_eq!(restored, proto);
            }
            SessionMessage::Terminal(_) => panic!("expected regular message"),
        }

        let second = outputs[1].as_ref().expect("second frame ok");
        match decode_once(second).unwrap() {
            SessionMessage::Regular(_) => panic!("expected terminal message"),
            SessionMessage::Terminal(term) => {
                assert_eq!(term.status, 500);
                assert_eq!(term.body, "boom");
            }
        }
    }

    #[test]
    fn framed_message_stream_stops_after_termination() {
        let mut stream = FramedMessageStream::new(
            CompressionAlgorithm::None,
            futures::stream::iter(vec![
                Ok(TestProto::new(vec![0])),
                Err(TestError {
                    status: 400,
                    body: "bad",
                }),
            ]),
        );

        let mut cx = Context::from_waker(futures::task::noop_waker_ref());

        match Pin::new(&mut stream).poll_next(&mut cx) {
            Poll::Ready(Some(Ok(bytes))) => match decode_once(&bytes).unwrap() {
                SessionMessage::Regular(_) => {}
                SessionMessage::Terminal(_) => panic!("expected regular message"),
            },
            other => panic!("unexpected poll result: {other:?}"),
        }

        match Pin::new(&mut stream).poll_next(&mut cx) {
            Poll::Ready(Some(Ok(bytes))) => match decode_once(&bytes).unwrap() {
                SessionMessage::Terminal(term) => {
                    assert_eq!(term.status, 400);
                    assert_eq!(term.body, "bad");
                }
                SessionMessage::Regular(_) => panic!("expected terminal message"),
            },
            other => panic!("unexpected poll result: {other:?}"),
        }

        match Pin::new(&mut stream).poll_next(&mut cx) {
            Poll::Ready(None) => {}
            other => panic!("expected stream to terminate, got {other:?}"),
        }
    }

    #[test]
    fn framed_message_stream_terminates_after_encoding_error() {
        let oversized = MAX_DECOMPRESSED_PAYLOAD_BYTES + 1;
        let items: Vec<Result<TestProto, TestError>> = vec![
            Ok(TestProto::new(vec![0u8; oversized])),
            Ok(TestProto::new(vec![1u8; oversized])),
        ];
        let mut stream =
            FramedMessageStream::new(CompressionAlgorithm::None, futures::stream::iter(items));

        let mut cx = Context::from_waker(futures::task::noop_waker_ref());

        match Pin::new(&mut stream).poll_next(&mut cx) {
            Poll::Ready(Some(Err(err))) => {
                assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
                assert!(
                    err.to_string()
                        .contains("payload exceeds decompressed limit")
                );
            }
            other => panic!("expected encoding error, got {other:?}"),
        }

        match Pin::new(&mut stream).poll_next(&mut cx) {
            Poll::Ready(None) => {}
            other => panic!("expected stream to terminate after encoding error, got {other:?}"),
        }
    }

    fn wire_frame_strategy() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
        let regular = (
            compression_strategy(),
            vec(any::<u8>(), 0..=COMPRESSION_THRESHOLD_BYTES * 2),
        )
            .prop_map(|(algo, payload)| {
                SessionMessage::regular(algo, &TestProto::new(payload))
                    .unwrap()
                    .encode()
                    .to_vec()
            });
        let terminal = (any::<u16>(), vec(any::<u8>(), 0..=64)).prop_map(|(status, body)| {
            SessionMessage::Terminal(TerminalMessage {
                status,
                body: Bytes::from(body),
            })
            .encode()
            .to_vec()
        });
        let oversized_len = MAX_FRAME_BYTES + 1;
        let error_frame = prop_oneof![
            // Zero-length frame (empty payload).
            Just(vec![0, 0, 0]),
            // Oversized length prefix (> MAX_FRAME_BYTES).
            Just(vec![
                ((oversized_len >> 16) & 0xFF) as u8,
                ((oversized_len >> 8) & 0xFF) as u8,
                (oversized_len & 0xFF) as u8,
                0x00,
            ]),
            // Unknown compression bits (0b11).
            Just(vec![0, 0, 1, 0x60]),
            // Terminal frame missing 2-byte status code.
            Just(vec![0, 0, 1, FLAG_TERMINAL]),
        ];
        prop_oneof![
            4 => regular,
            2 => terminal,
            1 => error_frame,
        ]
    }

    fn regular_frame(fill: u8, len: usize) -> Bytes {
        SessionMessage::regular(CompressionAlgorithm::None, &TestProto::new(vec![fill; len]))
            .unwrap()
            .encode()
    }

    fn split_wire_with_empties(wire: &[u8], hints: &[usize]) -> Vec<Bytes> {
        if hints.iter().all(|&h| h == 0) {
            let mut chunks: Vec<Bytes> = hints.iter().map(|_| Bytes::new()).collect();
            if !wire.is_empty() {
                chunks.push(Bytes::copy_from_slice(wire));
            }
            return chunks;
        }
        let mut chunks = Vec::new();
        let mut offset = 0;
        for &hint in hints.iter().cycle() {
            if offset >= wire.len() {
                break;
            }
            if hint == 0 {
                chunks.push(Bytes::new());
                continue;
            }
            let remaining = wire.len() - offset;
            let take = hint.min(remaining);
            chunks.push(Bytes::copy_from_slice(&wire[offset..offset + take]));
            offset += take;
        }
        chunks
    }

    proptest! {
        #[test]
        fn chunk_frame_decoder_matches_frame_decoder_across_splits_and_errors(
            frames in vec(wire_frame_strategy(), 1..=5),
            trailing_truncation in proptest::option::of(1usize..=8),
            split_hints in vec(0usize..=64, 0..=24),
        ) {
            let mut wire = Vec::new();
            for frame in &frames {
                wire.extend_from_slice(frame);
            }
            if let Some(trim) = trailing_truncation {
                // Append a valid regular frame prefix missing its last bytes.
                let partial = SessionMessage::regular(
                    CompressionAlgorithm::None,
                    &TestProto::new(vec![0x55; 16]),
                )
                .unwrap()
                .encode();
                let keep = partial.len().saturating_sub(trim).max(1);
                wire.extend_from_slice(&partial[..keep]);
            }

            let chunks = split_wire_with_empties(&wire, &split_hints);

            // Reference: tokio_util::codec::Decoder (FrameDecoder + BytesMut).
            let mut ref_dec = FrameDecoder;
            let mut ref_buf = BytesMut::new();
            let mut ref_msgs = Vec::new();
            let mut ref_err = None;
            'ref_loop: for chunk in &chunks {
                ref_buf.extend_from_slice(chunk);
                loop {
                    match ref_dec.decode(&mut ref_buf) {
                        Ok(Some(msg)) => ref_msgs.push(msg),
                        Ok(None) => break,
                        Err(e) => {
                            ref_err = Some(e.kind());
                            break 'ref_loop;
                        }
                    }
                }
            }

            for pre_reserve in [false, true] {
                let mut dec = ChunkFrameDecoder::new().with_pre_reserve(pre_reserve);
                let mut msgs = Vec::new();
                let mut err = None;
                'dec_loop: for chunk in &chunks {
                    let mut c = chunk.clone();
                    loop {
                        match dec.decode_next(&mut c) {
                            Ok(Some(msg)) => msgs.push(msg),
                            Ok(None) => {
                                prop_assert!(c.is_empty());
                                break;
                            }
                            Err(e) => {
                                err = Some(e.kind());
                                break 'dec_loop;
                            }
                        }
                    }
                }
                prop_assert_eq!(&msgs, &ref_msgs);
                prop_assert_eq!(err, ref_err);
                if ref_err.is_none() {
                    prop_assert_eq!(dec.buffer.len(), ref_buf.len());
                    if dec.buffer.is_empty() {
                        prop_assert_eq!(dec.buffer.capacity(), 0);
                        prop_assert!(dec.finish().is_ok());
                    } else {
                        let eof = dec.finish().expect_err("trailing partial bytes must error");
                        prop_assert_eq!(eof.kind(), io::ErrorKind::UnexpectedEof);
                    }
                }
            }
        }
    }

    // spec: r1 C6
    #[test]
    fn encode_regular_frame_matches_legacy_and_threshold_boundary() {
        // TestProto wraps `bytes` field tag 1 (1 B tag + 2 B varint for lengths 128..=16383), so
        // payload lengths 1020 and 1021 straddle the 1024-byte compression threshold at encoded
        // lengths 1023 (uncompressed) and 1024 (compressed).
        let below = TestProto::new(vec![0x5Au8; 1020]);
        assert_eq!(below.encoded_len(), COMPRESSION_THRESHOLD_BYTES - 1);
        let at_threshold = TestProto::new(vec![0x5Au8; 1021]);
        assert_eq!(at_threshold.encoded_len(), COMPRESSION_THRESHOLD_BYTES);

        for algo in enabled_algos() {
            for (proto, should_compress) in [
                (TestProto::new(vec![]), false),
                (TestProto::new(vec![0x5Au8; 16]), false),
                (below.clone(), false),
                (at_threshold.clone(), true),
                (TestProto::new(vec![0x5Au8; 8192]), true),
            ] {
                let fused = encode_regular_frame(algo, &proto).unwrap();
                let legacy = SessionMessage::regular(algo, &proto).unwrap().encode();
                assert_eq!(fused, legacy);

                let expected_compression = if should_compress {
                    algo
                } else {
                    CompressionAlgorithm::None
                };
                assert_eq!(
                    (fused[LENGTH_PREFIX_SIZE] & FLAG_COMPRESSION_MASK) >> FLAG_COMPRESSION_SHIFT,
                    expected_compression as u8
                );

                let SessionMessage::Regular(data) = decode_once(&fused).unwrap() else {
                    panic!("expected regular frame");
                };
                assert_eq!(data.compression, expected_compression);
                assert_eq!(data.try_into_proto::<TestProto>().unwrap(), proto);
            }
        }
    }

    #[test]
    fn try_into_proto_copies_while_zero_copy_aliases_frame_buffer() {
        #[derive(Clone, PartialEq, prost::Message)]
        struct BytesProto {
            #[prost(bytes = "bytes", tag = "1")]
            payload: Bytes,
        }

        let proto = BytesProto {
            payload: Bytes::from_static(b"small-record-body"),
        };
        let frame = SessionMessage::regular(CompressionAlgorithm::None, &proto)
            .unwrap()
            .encode();
        let frame_start = frame.as_ptr() as usize;
        let frame_end = frame_start + frame.len();

        let mut wire = frame.clone();
        let mut decoder = ChunkFrameDecoder::new();
        let SessionMessage::Regular(data) = decoder.decode_next(&mut wire).unwrap().unwrap() else {
            panic!("expected regular frame");
        };
        assert!(wire.is_empty());

        let copied = data.clone().try_into_proto::<BytesProto>().unwrap();
        assert_eq!(copied, proto);
        let copied_ptr = copied.payload.as_ptr() as usize;
        assert!(
            copied_ptr < frame_start || copied_ptr >= frame_end,
            "try_into_proto must copy out of the frame buffer"
        );

        let zero_copy = data.try_into_proto_zero_copy::<BytesProto>().unwrap();
        assert_eq!(zero_copy, proto);
        let zc_start = zero_copy.payload.as_ptr() as usize;
        let zc_end = zc_start + zero_copy.payload.len();
        assert!(
            zc_start >= frame_start && zc_end <= frame_end,
            "try_into_proto_zero_copy must alias the frame buffer"
        );

        // Compressed frames also round-trip cleanly through `try_into_proto_zero_copy`.
        let large = BytesProto {
            payload: Bytes::from(vec![b'a'; 8192]),
        };
        for algo in enabled_compressed_algos() {
            let mut compressed_wire = SessionMessage::regular(algo, &large).unwrap().encode();
            let SessionMessage::Regular(data) =
                decoder.decode_next(&mut compressed_wire).unwrap().unwrap()
            else {
                panic!("expected regular frame");
            };
            assert_eq!(data.compression, algo);
            assert_eq!(
                data.try_into_proto_zero_copy::<BytesProto>().unwrap(),
                large
            );
        }
    }

    #[test]
    fn chunk_frame_decoder_bounds_default_growth_without_pre_allocating() {
        // Stalled 3-byte prefix claiming 2 MiB (intact or split 1 + 2) must not pre-allocate
        // beyond the 2x bound.
        let mut dec = ChunkFrameDecoder::new();
        assert_eq!(dec.buffered_len(), 0);
        let mut stalled = Bytes::from_static(&[0x20, 0x00, 0x00]); // 2 MiB frame
        assert!(dec.decode_next(&mut stalled).unwrap().is_none());
        assert_eq!(dec.buffered_len(), 3);
        assert!(
            dec.buffer.capacity() <= 6,
            "unexpected pre-allocation on 3-byte prefix: {}",
            dec.buffer.capacity()
        );

        let mut split_dec = ChunkFrameDecoder::new();
        let mut p1 = Bytes::from_static(&[0x20]);
        let mut p2 = Bytes::from_static(&[0x00, 0x00]);
        assert!(split_dec.decode_next(&mut p1).unwrap().is_none());
        assert_eq!(split_dec.buffered_len(), 1);
        assert!(split_dec.decode_next(&mut p2).unwrap().is_none());
        assert_eq!(split_dec.buffered_len(), 3);
        assert!(
            split_dec.buffer.capacity() <= 6,
            "unexpected pre-allocation on 1+2 split prefix: {}",
            split_dec.buffer.capacity()
        );

        // Multi-chunk frames stay within <= 2x received bytes (clamped to total size) and drop
        // idle capacity to 0 on completion.
        for payload_len in [307 * 1024, 1024 * 1024 + 5] {
            let proto = TestProto::new(vec![0xAB; payload_len]);
            let frame = SessionMessage::regular(CompressionAlgorithm::None, &proto)
                .unwrap()
                .encode();
            let mut dec = ChunkFrameDecoder::new();
            let mut decoded = None;
            for piece in frame.chunks(16 * 1024) {
                let mut chunk = Bytes::copy_from_slice(piece);
                while let Some(msg) = dec.decode_next(&mut chunk).unwrap() {
                    decoded = Some(msg);
                }
                if dec.buffer.len() >= LENGTH_PREFIX_SIZE {
                    let bound = frame.len().min(dec.buffer.len().saturating_mul(2));
                    assert!(
                        dec.buffer.capacity() <= bound,
                        "buffer capacity {} exceeded 2x/total bound {} (buffered {})",
                        dec.buffer.capacity(),
                        bound,
                        dec.buffer.len()
                    );
                }
            }
            assert!(dec.buffer.is_empty());
            assert_eq!(dec.buffer.capacity(), 0);
            let SessionMessage::Regular(data) = decoded.expect("frame decoded") else {
                panic!("expected regular frame");
            };
            assert_eq!(data.try_into_proto::<TestProto>().unwrap(), proto);
        }
    }

    #[test]
    fn chunk_frame_decoder_pre_reserves_once_without_reallocation() {
        // 1. Split 3-byte prefix + 512 KiB frame whose final 16 KiB chunk crosses into small Frame
        //    2 + partial Frame 3 pre-reserves once with zero reallocation and drops the large
        //    buffer immediately on Frame 1 completion.
        let f1 = regular_frame(0xEE, 512 * 1024);
        let f2 = regular_frame(0x42, 64);
        let f3 = regular_frame(0x77, 128);
        let mut wire = Vec::with_capacity(f1.len() + f2.len() + 10);
        wire.extend_from_slice(&f1);
        wire.extend_from_slice(&f2);
        wire.extend_from_slice(&f3[..10]);

        let mut chunks = vec![Bytes::copy_from_slice(&wire[..1])];
        for slice in wire[1..].chunks(16 * 1024) {
            chunks.push(Bytes::copy_from_slice(slice));
        }

        let mut dec = ChunkFrameDecoder::new().with_pre_reserve(true);
        let mut reserved_ptr: Option<usize> = None;
        let mut decoded_count = 0usize;
        for mut chunk in chunks {
            while let Some(msg) = dec.decode_next(&mut chunk).unwrap() {
                let SessionMessage::Regular(data) = msg else {
                    panic!("expected regular frame");
                };
                decoded_count += 1;
                if decoded_count == 1 {
                    assert_eq!(
                        data.payload.as_ptr() as usize,
                        reserved_ptr.expect("pre-reserved before completion") + REGULAR_HEADER_SIZE,
                        "Frame 1 completion must transfer the pre-reserved buffer without copying"
                    );
                    assert_eq!(
                        dec.buffer.capacity(),
                        0,
                        "large Frame 1 buffer must be taken immediately"
                    );
                    assert!(
                        !chunk.is_empty(),
                        "Frame 2 and partial Frame 3 must remain in chunk for zero-copy decode"
                    );
                }
            }
            if decoded_count == 0 && dec.buffer.len() >= LENGTH_PREFIX_SIZE {
                assert_eq!(dec.buffer.capacity(), f1.len());
                let ptr = dec.buffer.as_ptr() as usize;
                match reserved_ptr {
                    None => reserved_ptr = Some(ptr),
                    Some(prev) => assert_eq!(
                        ptr, prev,
                        "pre-reserved frame must not reallocate on subsequent chunks"
                    ),
                }
            }
        }
        assert_eq!(decoded_count, 2);
        assert_eq!(dec.buffer.len(), 10);
        assert_eq!(
            dec.buffer.capacity(),
            f3.len(),
            "partial Frame 3 must reserve exact Frame 3 length"
        );
        let err = dec.finish().expect_err("truncated trailing frame");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert!(err.to_string().contains("10 bytes remaining"));

        // 2. Complete small Frame A followed by the intact prefix + partial body of a 512 KiB Frame
        //    B in the same first chunk: Frame B starts via the `decode_next` partial path and still
        //    pre-reserves once without reallocating across subsequent chunks.
        let small_a = regular_frame(0x11, 64);
        let large_b = regular_frame(0x22, 512 * 1024);
        let mut wire2 = Vec::with_capacity(small_a.len() + large_b.len());
        wire2.extend_from_slice(&small_a);
        wire2.extend_from_slice(&large_b);

        let mut dec2 = ChunkFrameDecoder::new().with_pre_reserve(true);
        let mut large_b_ptr: Option<usize> = None;
        let mut decoded2 = 0usize;
        for slice in wire2.chunks(16 * 1024) {
            let mut chunk = Bytes::copy_from_slice(slice);
            while let Some(msg) = dec2.decode_next(&mut chunk).unwrap() {
                decoded2 += 1;
                if decoded2 == 2 {
                    let SessionMessage::Regular(data) = msg else {
                        panic!("expected regular frame");
                    };
                    assert_eq!(
                        data.payload.as_ptr() as usize,
                        large_b_ptr.expect("pre-reserved before completion") + REGULAR_HEADER_SIZE,
                        "Frame B completion must transfer the pre-reserved buffer without copying"
                    );
                }
            }
            if decoded2 == 1 && dec2.buffer.len() >= LENGTH_PREFIX_SIZE {
                assert_eq!(dec2.buffer.capacity(), large_b.len());
                let ptr = dec2.buffer.as_ptr() as usize;
                match large_b_ptr {
                    None => large_b_ptr = Some(ptr),
                    Some(prev) => assert_eq!(
                        ptr, prev,
                        "pre-reserved Frame B must not reallocate on subsequent chunks"
                    ),
                }
            }
        }
        assert_eq!(decoded2, 2);
        assert_eq!(dec2.buffer.capacity(), 0);
        dec2.finish().unwrap();
    }

    #[test]
    fn chunk_frame_decoder_releases_exhausted_chunks_immediately() {
        use std::sync::atomic::Ordering;

        let frame = regular_frame(0x5A, 64);

        // 1. Exact-end single-chunk frame: `chunk` must not pin the backing buffer once `msg`
        //    drops.
        let mut dec = ChunkFrameDecoder::new();
        let (mut chunk, dropped) = test_util::tracked_bytes(&frame);
        let msg = dec.decode_next(&mut chunk).unwrap().expect("decoded frame");
        assert!(chunk.is_empty());
        drop(msg);
        assert!(
            dropped.load(Ordering::SeqCst),
            "exhausted single-frame chunk must not keep backing buffer alive while parked"
        );

        // 2. Straddled frame (split 1 B prefix, middle body, exact-end tail): each consumed chunk
        //    must drop its backing allocation immediately, even while `msg` is still alive.
        let mut dec = ChunkFrameDecoder::new().with_pre_reserve(true);
        let (mut c0, d0) = test_util::tracked_bytes(&frame[..1]);
        assert!(dec.decode_next(&mut c0).unwrap().is_none());
        assert!(d0.load(Ordering::SeqCst), "1-byte prefix chunk must drop");

        let (mut c1, d1) = test_util::tracked_bytes(&frame[1..10]);
        assert!(dec.decode_next(&mut c1).unwrap().is_none());
        assert!(d1.load(Ordering::SeqCst), "partial body chunk must drop");

        let (mut c2, d2) = test_util::tracked_bytes(&frame[10..]);
        let msg = dec.decode_next(&mut c2).unwrap().expect("decoded frame");
        assert!(c2.is_empty());
        assert!(
            d2.load(Ordering::SeqCst),
            "exact-end straddled tail chunk must drop before decoded message is consumed"
        );
        drop(msg);
    }

    // spec: r1 C6
    #[test]
    fn encode_regular_frame_enforces_size_limits() {
        // Exact MAX_DECOMPRESSED_PAYLOAD_BYTES encoded length (1 B tag + 4 B varint = 5 B
        // overhead), tested for both uncompressed and compressed round-trips.
        let exact_max = TestProto::new(vec![0u8; MAX_DECOMPRESSED_PAYLOAD_BYTES - 5]);
        assert_eq!(exact_max.encoded_len(), MAX_DECOMPRESSED_PAYLOAD_BYTES);
        for algo in enabled_algos() {
            let frame = encode_regular_frame(algo, &exact_max).unwrap();
            if algo == CompressionAlgorithm::None {
                assert_eq!(frame.len(), LENGTH_PREFIX_SIZE + MAX_FRAME_BYTES);
            } else {
                assert!(frame.len() < LENGTH_PREFIX_SIZE + MAX_FRAME_BYTES);
            }
            let SessionMessage::Regular(data) = decode_once(&frame).unwrap() else {
                panic!("expected regular frame");
            };
            assert_eq!(data.compression, algo);
            assert_eq!(data.try_into_proto::<TestProto>().unwrap(), exact_max);
        }

        // Over decompressed limit fails before compressing for all algorithms.
        let over_max = TestProto::new(vec![0u8; MAX_DECOMPRESSED_PAYLOAD_BYTES - 4]);
        assert_eq!(over_max.encoded_len(), MAX_DECOMPRESSED_PAYLOAD_BYTES + 1);
        for algo in [
            CompressionAlgorithm::None,
            CompressionAlgorithm::Gzip,
            CompressionAlgorithm::Zstd,
        ] {
            let err = encode_regular_frame(algo, &over_max).expect_err("should fail");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(
                err.to_string()
                    .contains("payload exceeds decompressed limit")
            );
        }

        // Incompressible payload at exact decompressed limit falls back to uncompressed (`C6`)
        // and still fits within the frame limit.
        #[cfg(any(feature = "gzip", feature = "zstd"))]
        {
            let incompressible_proto =
                TestProto::new(incompressible_bytes(MAX_DECOMPRESSED_PAYLOAD_BYTES - 5));
            assert_eq!(
                incompressible_proto.encoded_len(),
                MAX_DECOMPRESSED_PAYLOAD_BYTES
            );
            for algo in enabled_compressed_algos() {
                let fused = encode_regular_frame(algo, &incompressible_proto).unwrap();
                let legacy = SessionMessage::regular(algo, &incompressible_proto)
                    .unwrap()
                    .encode();
                assert_eq!(fused, legacy);
                assert_eq!(fused.len(), LENGTH_PREFIX_SIZE + MAX_FRAME_BYTES);
                let SessionMessage::Regular(data) = decode_once(&fused).unwrap() else {
                    panic!("expected regular frame");
                };
                assert_eq!(data.compression, CompressionAlgorithm::None);
                assert_eq!(
                    data.try_into_proto::<TestProto>().unwrap(),
                    incompressible_proto
                );
            }
        }
    }

    #[cfg(any(feature = "gzip", feature = "zstd"))]
    #[test]
    fn compressed_frames_trim_slack_for_small_and_large_compressible_payloads() {
        for size in [2_000usize, 4_000, 256 * 1024] {
            let proto = TestProto::new(vec![0u8; size]);
            for alg in enabled_compressed_algos() {
                let frame = encode_regular_frame(alg, &proto).unwrap();
                let frame_len = frame.len();
                let frame_cap = frame.try_into_mut().unwrap().capacity();
                assert!(
                    frame_cap <= frame_len + (frame_len / 8).max(FRAME_MIN_SLACK_BYTES),
                    "encode_regular_frame({alg:?}, {size}): len={frame_len} retained cap={frame_cap}"
                );

                let compressed = CompressedData::for_proto(alg, &proto).unwrap();
                let payload_len = compressed.payload.len();
                let payload_cap = compressed.payload.try_into_mut().unwrap().capacity();
                assert!(
                    payload_cap <= payload_len + (payload_len / 8).max(FRAME_MIN_SLACK_BYTES),
                    "CompressedData::for_proto({alg:?}, {size}): len={payload_len} retained cap={payload_cap}"
                );

                let decompressed = CompressedData::for_proto(alg, &proto)
                    .unwrap()
                    .decompressed()
                    .unwrap();
                let decomp_len = decompressed.len();
                let decomp_cap = decompressed.try_into_mut().unwrap().capacity();
                assert!(
                    decomp_cap <= decomp_len + (decomp_len / 8).max(FRAME_MIN_SLACK_BYTES),
                    "CompressedData::decompressed({alg:?}, {size}): len={decomp_len} retained cap={decomp_cap}"
                );
            }
        }
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn zstd_encoded_frames_record_content_size_and_bounded_window() {
        for (size, window_log_max) in [(2_048usize, 12u32), (200 * 1024, 18)] {
            let proto = TestProto::new(vec![0x5Au8; size]);
            let frame = encode_regular_frame(CompressionAlgorithm::Zstd, &proto).unwrap();
            let SessionMessage::Regular(data) = decode_once(&frame).unwrap() else {
                panic!("expected regular frame");
            };
            assert_eq!(data.compression, CompressionAlgorithm::Zstd);
            assert_eq!(
                zstd::zstd_safe::get_frame_content_size(data.payload.as_ref()).unwrap(),
                Some(proto.encoded_len() as u64),
                "expected exact pledged content size for {size}-byte payload"
            );

            // Single-shot `zstd::bulk::Compressor` (`ZSTD_compress2`) writes the exact content
            // size and clamps the frame window to the payload size across all payload sizes.
            let mut decoder = zstd::stream::Decoder::with_buffer(data.payload.as_ref()).unwrap();
            decoder.window_log_max(window_log_max).unwrap();
            let mut out = Vec::new();
            decoder.read_to_end(&mut out).unwrap();
            assert_eq!(TestProto::decode(out.as_slice()).unwrap(), proto);
        }
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn decompressed_decodes_legacy_zstd_frame_without_content_size() {
        let proto = TestProto::new(vec![0x3Cu8; 4_096]);
        let raw = proto.encode_to_vec();
        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 0).unwrap();
        encoder.write_all(raw.as_slice()).unwrap();
        let compressed = encoder.finish().unwrap();
        assert_eq!(
            zstd::zstd_safe::get_frame_content_size(&compressed).unwrap(),
            None,
            "test fixture must omit zstd content size"
        );

        let data = CompressedData {
            compression: CompressionAlgorithm::Zstd,
            reconnect_advised: false,
            payload: Bytes::from(compressed),
        };
        assert_eq!(data.try_into_proto::<TestProto>().unwrap(), proto);
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn decompressed_enforces_zstd_window_log_max() {
        assert_eq!(ZSTD_MAX_WINDOW_LOG, 23);
        let encode_with_window_log = |window_log: u32, payload: &[u8]| -> Bytes {
            let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
            encoder.window_log(window_log).unwrap();
            encoder.write_all(payload).unwrap();
            Bytes::from(encoder.finish().unwrap())
        };

        let payload = b"bounded zstd window test payload";
        let within_limit = CompressedData {
            compression: CompressionAlgorithm::Zstd,
            reconnect_advised: false,
            payload: encode_with_window_log(ZSTD_MAX_WINDOW_LOG, payload),
        };
        assert_eq!(within_limit.decompressed().unwrap().as_ref(), payload);

        let exceeds_limit = CompressedData {
            compression: CompressionAlgorithm::Zstd,
            reconnect_advised: false,
            payload: encode_with_window_log(ZSTD_MAX_WINDOW_LOG + 1, payload),
        };
        exceeds_limit
            .decompressed()
            .expect_err("window_log above ZSTD_MAX_WINDOW_LOG should fail");

        let legacy = compression::tests::legacy_v07_zstd_frame(27, b"{}");
        CompressedData {
            compression: CompressionAlgorithm::Zstd,
            reconnect_advised: false,
            payload: Bytes::from(legacy.clone()),
        }
        .decompressed()
        .expect_err("legacy zstd frame format should fail");

        let mut legacy_after_modern = zstd::bulk::compress(b"", 1).unwrap();
        legacy_after_modern.extend_from_slice(&legacy);
        CompressedData {
            compression: CompressionAlgorithm::Zstd,
            reconnect_advised: false,
            payload: Bytes::from(legacy_after_modern),
        }
        .decompressed()
        .expect_err("concatenated legacy zstd frame should fail");
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn decompressed_zstd_presizes_exact_capacity_and_handles_oversized_and_multiframe() {
        // 1. Choose a size (240 KiB) where doubling from `1 KiB` would land at `256 KiB` (16 KiB
        //    slack <= 30 KiB `len / 8`, so `compression::trim_excess_capacity` would NOT shrink
        //    it). Seeing exact `cap == len` directly from `decompressed()` proves pre-sizing took
        //    effect and that `Read::read_to_end`'s EOF probe did not reallocate.
        let proto = TestProto::new(vec![0x5Au8; 240 * 1024]);
        let compressed = CompressedData::for_proto(CompressionAlgorithm::Zstd, &proto).unwrap();
        assert_eq!(compressed.compression, CompressionAlgorithm::Zstd);
        assert!(compressed.payload.len() < 4096);

        let decompressed = compressed.decompressed().unwrap();
        assert_eq!(decompressed.len(), proto.encoded_len());
        assert_eq!(TestProto::decode(decompressed.as_ref()).unwrap(), proto);
        let cap = decompressed.try_into_mut().unwrap().capacity();
        assert_eq!(
            cap,
            proto.encoded_len(),
            "expected exact pre-sized capacity from zstd frame content size"
        );

        // 2. A truncated header-only zstd frame declaring `content_size >
        //    MAX_DECOMPRESSED_PAYLOAD_BYTES` must fail with the decompressed-limit error (not
        //    EOF/corruption), proving upfront header rejection before allocating or decompressing.
        let oversized_zstd =
            zstd::bulk::compress(&vec![0u8; MAX_DECOMPRESSED_PAYLOAD_BYTES + 1], 1).unwrap();
        let header_only = &oversized_zstd[..14];
        assert_eq!(
            zstd::zstd_safe::get_frame_content_size(header_only).unwrap(),
            Some((MAX_DECOMPRESSED_PAYLOAD_BYTES + 1) as u64)
        );
        let err = CompressedData {
            compression: CompressionAlgorithm::Zstd,
            reconnect_advised: false,
            payload: Bytes::copy_from_slice(header_only),
        }
        .decompressed()
        .expect_err("oversized pledged zstd header should fail before decode");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string()
                .contains("decompressed payload exceeds limit")
        );

        // 3. Concatenated multi-frame zstd whose total output exceeds frame 1's pledged size still
        //    decodes cleanly when within limit and rejects when exceeding the limit.
        let part1 = vec![0x11u8; 4_096];
        let part2 = vec![0x22u8; 8_192];
        let mut combined = zstd::bulk::compress(&part1, 1).unwrap();
        combined.extend_from_slice(&zstd::bulk::compress(&part2, 1).unwrap());
        let decoded = CompressedData {
            compression: CompressionAlgorithm::Zstd,
            reconnect_advised: false,
            payload: Bytes::from(combined),
        }
        .decompressed()
        .unwrap();
        assert_eq!(&decoded[..part1.len()], part1.as_slice());
        assert_eq!(&decoded[part1.len()..], part2.as_slice());

        let half_plus = vec![0u8; (MAX_DECOMPRESSED_PAYLOAD_BYTES / 2) + 1];
        let frame_half = zstd::bulk::compress(&half_plus, 1).unwrap();
        let mut oversized_multi = frame_half.clone();
        oversized_multi.extend_from_slice(&frame_half);
        let err = CompressedData {
            compression: CompressionAlgorithm::Zstd,
            reconnect_advised: false,
            payload: Bytes::from(oversized_multi),
        }
        .decompressed()
        .expect_err("multi-frame zstd exceeding limit should fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string()
                .contains("decompressed payload exceeds limit")
        );
    }
}
