//! End-to-end client-side AEAD encryption for WAL record bodies.
//!
//! Each physical S2 data record is encrypted independently on the client before append and
//! decrypted on read so S2 never receives plaintext `RowEntry` data or key material:
//!
//! - Header `"e"` (`1` byte, omitted when unencrypted): encryption format ID
//!   - `0x01`: AEGIS-256 v1 (`32 B` random nonce, `16 B` tag)
//!   - `0x02`: AES-256-GCM v1 (`12 B` random nonce, `16 B` tag)
//! - Body: `[nonce][ciphertext][tag]`
//!
//! Subkeys are derived per `(format_id, basin, stream, writer_epoch)` via keyed BLAKE3 so
//! multiple databases sharing one master key under [`crate::S2WalAdmin`] and successive writer
//! epochs have cryptographically independent 256-bit keys. AAD authenticates the stream identity
//! alongside `(format_id, writer_epoch, writer_seq_num, part_header)`.

use std::{fmt, sync::Arc};

use aegis::aegis256::Aegis256;
use aes_gcm::{Aes256Gcm, KeyInit, aead::AeadInOut};
use bytes::{BufMut, Bytes, BytesMut};
use rand::random;
use secrecy::{ExposeSecret as _, SecretBox};

use crate::{config::S2WalConfigError, framing::PartHeader};

pub(crate) const HEADER_ENCRYPTION: &[u8] = b"e";
pub(crate) const ENCRYPTION_HEADER_LEN: usize = 1;

/// Metered overhead of the `"e"` S2 header (`2 + name.len() + value.len()`).
const ENCRYPTION_HEADER_METERED_BYTES: usize = 2 + HEADER_ENCRYPTION.len() + ENCRYPTION_HEADER_LEN;

const FORMAT_ID_AEGIS256_V1: u8 = 0x01;
const FORMAT_ID_AES256GCM_V1: u8 = 0x02;

const KEY_DERIVATION_DOMAIN: &[u8] = b"s2-slatedb-wal-e2ee-key-v1";
const AAD_DOMAIN: &[u8] = b"s2-slatedb-wal-e2ee-aad-v1";
const AAD_RECORD_TAIL_LEN: usize = 8 + 8 + 4;

const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;

/// Symmetric AEAD cipher for optional end-to-end client-side WAL encryption.
///
/// Matches the symmetric ciphers supported by S2 (`aegis-256` and `aes-256-gcm`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WalCipher {
    /// AEGIS-256 (256-bit key, 256-bit random nonce, 128-bit authentication tag).
    ///
    /// Recommended default: 256-bit random nonces avoid the `2^32`-part-per-epoch cap of 96-bit
    /// GCM nonces.
    Aegis256,
    /// AES-256-GCM (256-bit key, 96-bit random nonce, 128-bit authentication tag).
    ///
    /// Enforces NIST SP 800-38D's `2^32` random-nonce cap per derived writer-epoch subkey.
    Aes256Gcm,
}

impl WalCipher {
    /// Returns the canonical wire name matching S2 (`"aegis-256"` or `"aes-256-gcm"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aegis256 => "aegis-256",
            Self::Aes256Gcm => "aes-256-gcm",
        }
    }

    pub(crate) const fn format_id(self) -> u8 {
        match self {
            Self::Aegis256 => FORMAT_ID_AEGIS256_V1,
            Self::Aes256Gcm => FORMAT_ID_AES256GCM_V1,
        }
    }

    pub(crate) const fn try_from_format_id(id: u8) -> Result<Self, CryptoError> {
        match id {
            FORMAT_ID_AEGIS256_V1 => Ok(Self::Aegis256),
            FORMAT_ID_AES256GCM_V1 => Ok(Self::Aes256Gcm),
            other => Err(CryptoError::UnsupportedFormatId(other)),
        }
    }

    pub(crate) const fn nonce_len(self) -> usize {
        match self {
            Self::Aegis256 => 32,
            Self::Aes256Gcm => 12,
        }
    }

    pub(crate) const fn tag_len(self) -> usize {
        TAG_LEN
    }

    /// Extra S2 metered bytes added per physical record by this cipher (`"e"` header + nonce +
    /// tag).
    pub(crate) const fn record_overhead_bytes(self) -> usize {
        ENCRYPTION_HEADER_METERED_BYTES + self.nonce_len() + self.tag_len()
    }

    /// Maximum `writer_seq_num` permitted within one derived epoch subkey.
    pub(crate) const fn max_writer_seq_num(self) -> u64 {
        match self {
            Self::Aegis256 => u64::MAX,
            Self::Aes256Gcm => (1u64 << 32) - 1,
        }
    }
}

impl fmt::Display for WalCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configuration for optional end-to-end client-side WAL encryption.
///
/// Key material is held in zeroized memory and never transmitted to S2.
#[derive(Clone)]
pub struct WalEncryption {
    cipher: WalCipher,
    key: Arc<SecretBox<[u8; KEY_LEN]>>,
}

impl fmt::Debug for WalEncryption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalEncryption")
            .field("cipher", &self.cipher)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl WalEncryption {
    /// Creates a client-side encryption config for `cipher` and a 32-byte key.
    #[must_use]
    pub fn new(cipher: WalCipher, key: [u8; KEY_LEN]) -> Self {
        Self {
            cipher,
            key: Arc::new(SecretBox::new(Box::new(key))),
        }
    }

    /// Creates an AEGIS-256 client-side encryption config from a 32-byte key.
    #[must_use]
    pub fn aegis256(key: [u8; KEY_LEN]) -> Self {
        Self::new(WalCipher::Aegis256, key)
    }

    /// Creates an AES-256-GCM client-side encryption config from a 32-byte key.
    #[must_use]
    pub fn aes256_gcm(key: [u8; KEY_LEN]) -> Self {
        Self::new(WalCipher::Aes256Gcm, key)
    }

    /// Creates a client-side encryption config from raw key bytes (must be exactly 32 bytes).
    ///
    /// # Errors
    ///
    /// Returns [`S2WalConfigError`] if `key.len() != 32`.
    pub fn from_bytes(cipher: WalCipher, key: &[u8]) -> Result<Self, S2WalConfigError> {
        if key.len() != KEY_LEN {
            return Err(S2WalConfigError::new(format!(
                "encryption key for {cipher} must be {KEY_LEN} bytes, got {}",
                key.len()
            )));
        }
        let mut buf = Box::new([0u8; KEY_LEN]);
        buf.copy_from_slice(key);
        Ok(Self {
            cipher,
            key: Arc::new(SecretBox::new(buf)),
        })
    }

    /// Returns the configured symmetric cipher.
    #[must_use]
    pub const fn cipher(&self) -> WalCipher {
        self.cipher
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum CryptoError {
    #[error("unsupported WAL encryption format id {0:#x}")]
    UnsupportedFormatId(u8),
    #[error("WAL record is encrypted with {found}, but client-side encryption is not configured")]
    UnexpectedEncryption { found: WalCipher },
    #[error("expected WAL record encrypted with {expected}, but found plaintext record")]
    MissingEncryption { expected: WalCipher },
    #[error("WAL encryption cipher mismatch: expected {expected}, found {found}")]
    CipherMismatch {
        expected: WalCipher,
        found: WalCipher,
    },
    #[error("malformed encrypted WAL record body")]
    MalformedCiphertext,
    #[error("WAL record decryption failed authentication")]
    AuthenticationFailed,
    #[error(
        "{cipher} per-epoch nonce limit exceeded at writer sequence {writer_seq_num}; reopen database or use aegis-256"
    )]
    NonceLimitExceeded {
        cipher: WalCipher,
        writer_seq_num: u64,
    },
}

enum EpochCipher {
    Aegis256(SecretBox<[u8; KEY_LEN]>),
    Aes256Gcm(Box<Aes256Gcm>),
}

/// Stream-scoped AEAD encryptor/decryptor with single-epoch subkey and AAD-prefix caching.
pub(crate) struct StreamCrypto {
    encryption: WalEncryption,
    stream_context: Vec<u8>,
    aad_buf: Vec<u8>,
    cached_epoch: Option<(u64, EpochCipher)>,
}

impl StreamCrypto {
    pub(crate) fn new(encryption: WalEncryption, basin_name: &str, stream_name: &str) -> Self {
        let context_len = 1 + 4 + basin_name.len() + 4 + stream_name.len();
        let mut stream_context = Vec::with_capacity(context_len);
        stream_context.push(encryption.cipher.format_id());
        push_len_prefixed(&mut stream_context, basin_name.as_bytes());
        push_len_prefixed(&mut stream_context, stream_name.as_bytes());

        let mut aad_buf = Vec::with_capacity(AAD_DOMAIN.len() + context_len + AAD_RECORD_TAIL_LEN);
        aad_buf.extend_from_slice(AAD_DOMAIN);
        aad_buf.extend_from_slice(&stream_context);
        aad_buf.resize(aad_buf.len() + AAD_RECORD_TAIL_LEN, 0);

        Self {
            encryption,
            stream_context,
            aad_buf,
            cached_epoch: None,
        }
    }

    pub(crate) const fn cipher(&self) -> WalCipher {
        self.encryption.cipher
    }

    fn fill_aad(&mut self, writer_epoch: u64, writer_seq_num: u64, part: PartHeader) {
        let tail = self.aad_buf.len() - AAD_RECORD_TAIL_LEN;
        self.aad_buf[tail..tail + 8].copy_from_slice(&writer_epoch.to_be_bytes());
        self.aad_buf[tail + 8..tail + 16].copy_from_slice(&writer_seq_num.to_be_bytes());
        self.aad_buf[tail + 16..tail + 20].copy_from_slice(&part.raw().to_be_bytes());
    }

    fn ensure_epoch_cipher(&mut self, writer_epoch: u64) {
        if self
            .cached_epoch
            .as_ref()
            .is_some_and(|(epoch, _)| *epoch == writer_epoch)
        {
            return;
        }

        let mut hasher = blake3::Hasher::new_keyed(self.encryption.key.expose_secret());
        hasher.update(KEY_DERIVATION_DOMAIN);
        hasher.update(&self.stream_context);
        hasher.update(&writer_epoch.to_be_bytes());

        let mut subkey = Box::new([0u8; KEY_LEN]);
        hasher.finalize_xof().fill(subkey.as_mut());
        let subkey = SecretBox::new(subkey);

        let epoch_cipher = match self.encryption.cipher {
            WalCipher::Aegis256 => EpochCipher::Aegis256(subkey),
            WalCipher::Aes256Gcm => {
                let cipher = Aes256Gcm::new_from_slice(subkey.expose_secret())
                    .expect("derived AES-256-GCM subkey is 32 bytes");
                EpochCipher::Aes256Gcm(Box::new(cipher))
            }
        };
        self.cached_epoch = Some((writer_epoch, epoch_cipher));
    }

    /// Encrypts one physical WAL record body into `[nonce][ciphertext][tag]`.
    pub(crate) fn encrypt_part(
        &mut self,
        writer_epoch: u64,
        writer_seq_num: u64,
        part: PartHeader,
        plaintext: &[u8],
    ) -> Result<Bytes, CryptoError> {
        let cipher = self.cipher();
        if writer_seq_num > cipher.max_writer_seq_num() {
            return Err(CryptoError::NonceLimitExceeded {
                cipher,
                writer_seq_num,
            });
        }

        self.fill_aad(writer_epoch, writer_seq_num, part);
        self.ensure_epoch_cipher(writer_epoch);
        let aad = self.aad_buf.as_slice();
        let (_, epoch_cipher) = self.cached_epoch.as_ref().expect("epoch cipher populated");

        let nonce_len = cipher.nonce_len();
        let mut out = BytesMut::with_capacity(nonce_len + plaintext.len() + cipher.tag_len());

        match epoch_cipher {
            EpochCipher::Aegis256(subkey) => {
                let nonce = random::<[u8; 32]>();
                out.put_slice(&nonce);
                out.put_slice(plaintext);
                let tag = Aegis256::<TAG_LEN>::new(subkey.expose_secret(), &nonce)
                    .encrypt_in_place(&mut out[nonce_len..], aad);
                out.put_slice(&tag);
            }
            EpochCipher::Aes256Gcm(aes) => {
                let nonce = random::<[u8; 12]>();
                out.put_slice(&nonce);
                out.put_slice(plaintext);
                let nonce_ref: &aes_gcm::aead::Nonce<Aes256Gcm> = (&nonce).into();
                let tag = aes
                    .encrypt_inout_detached(nonce_ref, aad, (&mut out[nonce_len..]).into())
                    .expect("WAL part size is well below AES-256-GCM maximum");
                out.put_slice(tag.as_ref());
            }
        }

        Ok(out.freeze())
    }

    /// Authenticates and decrypts `[nonce][ciphertext][tag]` in place when uniquely owned.
    pub(crate) fn decrypt_part(
        &mut self,
        writer_epoch: u64,
        writer_seq_num: u64,
        part: PartHeader,
        ciphertext_frame: Bytes,
    ) -> Result<Bytes, CryptoError> {
        let cipher = self.cipher();
        let nonce_len = cipher.nonce_len();
        let tag_len = cipher.tag_len();
        let Some(plaintext_len) = ciphertext_frame.len().checked_sub(nonce_len + tag_len) else {
            return Err(CryptoError::MalformedCiphertext);
        };

        self.fill_aad(writer_epoch, writer_seq_num, part);
        self.ensure_epoch_cipher(writer_epoch);
        let aad = self.aad_buf.as_slice();
        let (_, epoch_cipher) = self.cached_epoch.as_ref().expect("epoch cipher populated");

        let mut buf = ciphertext_frame
            .try_into_mut()
            .unwrap_or_else(|shared| BytesMut::from(shared.as_ref()));
        let (nonce_slice, payload_and_tag) = buf.split_at_mut(nonce_len);
        let (payload, tag_slice) = payload_and_tag.split_at_mut(plaintext_len);
        let nonce_bytes: &[u8] = nonce_slice;
        let tag_bytes: &[u8] = tag_slice;

        match epoch_cipher {
            EpochCipher::Aegis256(subkey) => {
                let nonce: &[u8; 32] = nonce_bytes
                    .try_into()
                    .map_err(|_| CryptoError::MalformedCiphertext)?;
                let tag: &[u8; TAG_LEN] = tag_bytes
                    .try_into()
                    .map_err(|_| CryptoError::MalformedCiphertext)?;
                Aegis256::<TAG_LEN>::new(subkey.expose_secret(), nonce)
                    .decrypt_in_place(payload, tag, aad)
                    .map_err(|_| CryptoError::AuthenticationFailed)?;
            }
            EpochCipher::Aes256Gcm(aes) => {
                let nonce: &aes_gcm::aead::Nonce<Aes256Gcm> = nonce_bytes
                    .try_into()
                    .map_err(|_| CryptoError::MalformedCiphertext)?;
                let tag: &aes_gcm::aead::Tag<Aes256Gcm> = tag_bytes
                    .try_into()
                    .map_err(|_| CryptoError::MalformedCiphertext)?;
                aes.decrypt_inout_detached(nonce, aad, payload.into(), tag)
                    .map_err(|_| CryptoError::AuthenticationFailed)?;
            }
        }

        let _ = buf.split_to(nonce_len);
        buf.truncate(plaintext_len);
        Ok(buf.freeze())
    }
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("S2 name length fits u32");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_A: [u8; 32] = [0x11; 32];
    const KEY_B: [u8; 32] = [0x22; 32];

    #[test]
    fn round_trips_and_authenticates_stream_key_and_framing_aad_for_both_ciphers() {
        for cipher in [WalCipher::Aegis256, WalCipher::Aes256Gcm] {
            let mut enc = StreamCrypto::new(WalEncryption::new(cipher, KEY_A), "basin-a", "wal-1");
            let plaintext = b"super-secret-slatedb-row-entry-payload";
            let part = PartHeader::new(2, true).unwrap();

            let ct = enc.encrypt_part(3, 42, part, plaintext).expect("encrypt");
            assert_eq!(ct.len(), cipher.nonce_len() + plaintext.len() + TAG_LEN);
            assert!(!ct.windows(plaintext.len()).any(|w| w == plaintext));

            // Exact match decrypts cleanly (both shared and uniquely owned buffers).
            let mut dec = StreamCrypto::new(WalEncryption::new(cipher, KEY_A), "basin-a", "wal-1");
            assert_eq!(
                dec.decrypt_part(3, 42, part, ct.clone()).unwrap().as_ref(),
                plaintext
            );

            // Wrong key fails authentication.
            let mut wrong_key =
                StreamCrypto::new(WalEncryption::new(cipher, KEY_B), "basin-a", "wal-1");
            assert_eq!(
                wrong_key.decrypt_part(3, 42, part, ct.clone()),
                Err(CryptoError::AuthenticationFailed)
            );

            // Cross-stream and cross-basin transplants fail authentication.
            let mut other_stream =
                StreamCrypto::new(WalEncryption::new(cipher, KEY_A), "basin-a", "wal-2");
            assert_eq!(
                other_stream.decrypt_part(3, 42, part, ct.clone()),
                Err(CryptoError::AuthenticationFailed)
            );
            let mut other_basin =
                StreamCrypto::new(WalEncryption::new(cipher, KEY_A), "basin-b", "wal-1");
            assert_eq!(
                other_basin.decrypt_part(3, 42, part, ct.clone()),
                Err(CryptoError::AuthenticationFailed)
            );

            // Tampering with writer_epoch, writer_seq_num, or PartHeader fails authentication.
            assert_eq!(
                dec.decrypt_part(4, 42, part, ct.clone()),
                Err(CryptoError::AuthenticationFailed)
            );
            assert_eq!(
                dec.decrypt_part(3, 43, part, ct.clone()),
                Err(CryptoError::AuthenticationFailed)
            );
            assert_eq!(
                dec.decrypt_part(3, 42, PartHeader::unsplit(), ct.clone()),
                Err(CryptoError::AuthenticationFailed)
            );

            // Tampering with ciphertext or tag fails authentication.
            let mut flipped = ct.to_vec();
            let mid = cipher.nonce_len() + 4;
            flipped[mid] ^= 0x01;
            assert_eq!(
                dec.decrypt_part(3, 42, part, Bytes::from(flipped)),
                Err(CryptoError::AuthenticationFailed)
            );
        }
    }

    #[test]
    fn aes256_gcm_enforces_per_epoch_nonce_limit() {
        let mut gcm = StreamCrypto::new(WalEncryption::aes256_gcm(KEY_A), "basin", "stream");
        let max_seq = WalCipher::Aes256Gcm.max_writer_seq_num();
        assert!(
            gcm.encrypt_part(1, max_seq, PartHeader::unsplit(), b"ok")
                .is_ok()
        );
        assert_eq!(
            gcm.encrypt_part(1, max_seq + 1, PartHeader::unsplit(), b"overflow"),
            Err(CryptoError::NonceLimitExceeded {
                cipher: WalCipher::Aes256Gcm,
                writer_seq_num: max_seq + 1,
            })
        );
        // A new epoch starts a fresh subkey and resets writer_seq_num to 0.
        assert!(
            gcm.encrypt_part(2, 0, PartHeader::unsplit(), b"fresh-epoch")
                .is_ok()
        );
    }
}
