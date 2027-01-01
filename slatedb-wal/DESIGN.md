# `s2-slatedb-wal` Design

`s2-slatedb-wal` implements SlateDB's pluggable WAL traits (`slatedb::wal::{WriterInit, WalWriter, WalObserver, WalReader, WalIterator, WalGc, WalAdmin}`) on top of [S2](https://s2.dev) streams via `s2-sdk`.

## Stream Model & ID Mapping

Each SlateDB database maps to one S2 stream inside a configured `S2Basin`.

- **Infinite retention by default**: S2 streams default to 7-day age retention. `S2WalConfig` configures newly created streams with `RetentionPolicy::Infinite` so un-compacted or checkpoint-pinned WAL records are never expired behind SlateDB's back; retention is driven explicitly by `WalGc`.
- **1-based WAL file IDs**: SlateDB initializes `replay_after_wal_id = 0` as an exclusive lower bound (first replayed WAL file is `1`), while S2 sequence numbers are 0-based (`0, 1, 2, ...`, with `tail.seq_num == 0` when empty). We map:

  ```text
  wal_file_id = s2_seq_num + 1
  ```

  Under this bijection, an empty stream (`tail.seq_num == 0`) reports `last_wal_file_id = 0`, a stream containing `0..N` reports `last_wal_file_id = N == tail.seq_num`, and `WalFileRange` bounds translate directly to S2 `ReadStart::SeqNum` ranges.

## Wire Format & Large-Batch Splitting

S2 caps both individual records and append batches at `1 MiB` metered bytes (`8 + sum(2 + name.len() + value.len()) + body.len()`) and `1,000` records per batch. SlateDB write batches (`&[RowEntry]`) can exceed `1 MiB` and must be recovered atomically (all rows sharing a `seq` or none).

### Batch payload (`codec.rs`)

Each write batch is encoded in big-endian binary format (v1) followed by an `xxh3_64` checksum:

```text
version (u8 = 0x01) | flags (u8 = 0x00) | entry_count (u32)
entries[entry_count]:
  value_kind (u8: 0=Value, 1=Merge, 2=Tombstone)
  ts_flags   (u8: bit 0=create_ts, bit 1=expire_ts)
  seq        (u64)
  create_ts? (i64)
  expire_ts? (i64)
  key_len    (u32) | key ([u8; key_len])
  val_len?   (u32) | val? ([u8; val_len])    // omitted for Tombstone
checksum (u64, xxh3_64 over all preceding bytes)
```

Decoding verifies `checksum` before parsing header or entry fields so corrupted data fails fast with `WalError::DataError`. Single-part batches hash and slice directly from one `Bytes`; multi-part batches decode directly through `ChunkedBytes: Buf` without coalescing into a contiguous allocation.

### Record framing & reassembly (`framing.rs`)

Split-record framing follows the same layout used by TSF:

- Header `"w"` (`16 B`, always present): `writer_epoch (u64 BE) || writer_seq_num (u64 BE)`.
- Header `"p"` (`4 B`, omitted when unsplit): packed `PartHeader(u32 BE)` where bit 31 (`0x8000_0000`) is `is_final` and bits 0..30 hold the zero-based `part_index`.
- Header `"e"` (`1 B`, omitted when unencrypted): client-side encryption format ID (`0x01` = AEGIS-256 v1, `0x02` = AES-256-GCM v1).
- Body: raw payload slice (zero-copy `Bytes::slice` of the encoded batch), or `[nonce][ciphertext][tag]` when client-side encryption is enabled.

Total overhead per physical record is at most `34` metered bytes unencrypted, `66` bytes with AES-256-GCM, and `86` bytes with AEGIS-256, so `DEFAULT_MAX_PART_BYTES` is `1 MiB - 128 B` (validated against `producer_config.max_batch_bytes()`).

Every physical part appended by a writer receives a consecutive `writer_seq_num`. On read, `WalRecordAssembler` authenticates and decrypts each data part (when configured) *before* mutating reassembly state, then tracks a single active `(current_epoch, highest_writer_seq, pending)` state:

- **Duplicate suppression**: records with `writer_seq_num <= highest_writer_seq` in the same epoch are skipped (supports `AppendRetryPolicy::All` if configured).
- **Split continuity**: continuation part `k > 0` must match `writer_seq_num - k == pending.start_writer_seq` and `k == pending.next_part_index`. Because continuity keys on `writer_seq_num` rather than S2's physical `seq_num`, concurrent `CommandRecord::trim` appends interleaved between parts never break reassembly.
- **Crash atomicity**: an incomplete trailing split from a crashed writer is discarded on the next `CommandRecord::fence`, higher `writer_epoch`, or end of bounded replay. Broken splits or orphan continuation parts within the same epoch return `WalError::DataError`.
- **Bounded memory**: reassembly fails with `WalError::DataError` if a split batch exceeds `max_reassembly_bytes` (default `64 MiB`).

## Optional Client-Side E2E Encryption (`crypto.rs`)

Client-side encryption is opt-in via `S2WalConfig::with_encryption(WalEncryption)` so deployments that do not want key management can run unencrypted without overhead. It is distinct from S2's server-side encryption header (`S2WalConfig::with_s2_encryption_key`): with `WalEncryption`, key material is held in zeroized client memory (`SecretBox<[u8; 32]>`) and never sent to S2.

Supported ciphers match S2's symmetric AEAD suite:

| Cipher (`WalCipher`) | `"e"` header | Key | Random nonce | Tag | Per-epoch part limit |
|---|---|---|---|---|---|
| `Aegis256` (`aegis-256`) | `0x01` | `32 B` | `32 B` | `16 B` | `u64::MAX` |
| `Aes256Gcm` (`aes-256-gcm`) | `0x02` | `32 B` | `12 B` | `16 B` | `2^32 - 1` (NIST SP 800-38D) |

### Key derivation, AAD, and per-part encryption

Each physical S2 data record is encrypted independently into `[nonce][ciphertext][tag]`:

- **Per-`(format_id, basin, stream, writer_epoch)` subkeys**: Derived via keyed BLAKE3 (`"s2-slatedb-wal-e2ee-key-v1" || format_id || len(basin) || basin || len(stream) || stream || writer_epoch`) and cached per epoch. Multiple databases sharing a master key under `S2WalAdmin` and successive writer epochs receive independent 256-bit subkeys, scoping `Aes256Gcm`'s `2^32` random-nonce cap per epoch rather than across an entire basin or database lifetime.
- **AAD**: Authenticates `"s2-slatedb-wal-e2ee-aad-v1" || format_id || len(basin) || basin || len(stream) || stream || writer_epoch || writer_seq_num || part_header.raw()`. A malicious or faulty S2 server cannot forge epochs, reorder or splice parts across batches, alter `is_final`, or transplant ciphertext between streams or basins.
- **Why per-part rather than per-batch**: Decrypting part-by-part fails immediately on the first tampered part (never buffering up to `64 MiB` of unauthenticated garbage), avoids coalescing multi-part batches into one contiguous buffer, and keeps `clone_wal` partial retries safe even when interrupted mid-split (each resumed part gets a fresh random nonce with deterministic destination AAD).
- **Fail-closed mode checks**: Plaintext readers reject encrypted records, encrypted readers reject plaintext records, and cipher mismatches fail immediately with `WalError::DataError`.
- **What S2 sees**: S2 never sees `RowEntry` keys, values, tombstones, merge operands, SlateDB sequences, timestamps, or entry counts. S2 still sees structural stream metadata: stream names, record arrival timestamps, approximate ciphertext sizes, `fence` / `trim` commands, and `"w"` / `"p"` / `"e"` headers.

## Fencing Protocol (`wal.rs`)

SlateDB fences its manifest first (assigning a unique monotonic `epoch = manifest.epoch()`) and then calls `WriterInit::fence_and_init(&self, manifest)`.

An unguarded `CommandRecord::fence` append in S2 would allow a stale writer (`epoch = 1`) to overwrite a newer live writer's token (`epoch = 2`). Instead, `fence_and_init` executes a server-side monotonic compare-and-swap loop:

1. Format `new_token = "slatedb-e-{epoch}"` (<= 30 bytes, within S2's 36-byte limit).
2. Guess `expected` (`""` for epoch `1`, else `"slatedb-e-{epoch - 1}"`).
3. Append `AppendInput::from(CommandRecord::fence(new_token)).with_fencing_token(expected)` using `AppendRetryPolicy::NoSideEffects`.
4. On `FencingTokenMismatch(e)`, parse `e.current_fencing_token`:
   - If `current_epoch >= epoch`, return `Err(WalError::Fenced)` without clobbering the stream.
   - If `current_epoch < epoch`, update `expected = e.current_fencing_token` and retry.
5. Once accepted at `fence_ack`, return a bounded replay iterator over `(manifest.replay_after_wal_id(), fence_ack.end.seq_num]` and initialize `S2WalWriter` with `fencing_token = new_token` and `last_flushed_wal_id = fence_ack.end.seq_num`.

SlateDB refreshes the manifest after replay to verify epoch ownership before serving traffic.

## Write Path (`writer.rs`)

`S2WalWriter` wraps an `s2_sdk::producer::Producer` configured with the writer's `fencing_token` and **without** `match_seq_num`:

- **Why no `match_seq_num`**: `WalGc` trims by appending `CommandRecord::trim`, which advances S2's tail `seq_num` out-of-band. Using `fencing_token` alone enforces single-writer exclusion while allowing concurrent GC.
- **Why `AppendRetryPolicy::NoSideEffects` by default**: Without `match_seq_num`, retrying an ambiguous failure (`AppendRetryPolicy::All`) could write duplicate physical records, which fresh iterators created across checkpoints or CDC restarts would observe again. `NoSideEffects` retries definite transient errors (`429`, `502 HotServer`, `503 Unprocessed`, pre-send connect failures) and fails closed on ambiguous drops.
- **Ordered durability notifications**: `append()` submits each physical part to `Producer` and sends its `RecordTicket` to a single FIFO ack-watcher task. Only the **final** part of a logical batch advances `last_flushed_wal_id` / `last_flushed_seq` and emits `WalEvent::WalFlushed`, guaranteeing manifests, checkpoints, and `WalStatus` never point mid-split. `ObserverShared` is the single source of truth for terminal errors (first error wins, emitting `WalEvent::WalClosed` once).
- **`request_flush()` vs `flush()`**:
  - `request_flush()` (used by `Db::flush`) triggers `Producer::flush()` asynchronously and completes its `FlushResultFuture` only after the ack-watcher has emitted `WalEvent::WalFlushed` (so `DbStatus::durable_seq` is up to date before callers resume).
  - `flush()` (used by `force_flush` / checkpoints) awaits `Producer::flush()` and the ack-watcher barrier to obtain the exact server-assigned `wal_id`, strictly upholding `WalWriter::flush()`'s cut guarantees in one S2 RTT without racing concurrent GC trims.

## Read Path & Truncation Detection (`reader.rs`)

`ContiguousS2Reader` wraps `S2Stream::read_session` and is shared by `S2WalIterator`, `WalAdmin::is_empty`, and `WalAdmin::clone_wal`:

- **Bounded ranges** set `count = end - start` and `wait_secs = 0`, returning `Ok(None)` when exhausted.
- **Unbounded ranges** omit `count`/`bytes`/`until`/`wait_secs` and set `ReadRetryPolicy::Unbounded`, blocking indefinitely at the tail with automatic reconnection for live CDC.
- **Command records**: `fence` and `trim` records (outside an active split) yield empty `WalRows` that advance `last_consumed_wal_file_id`.
- **Truncation detection**: S2 does not error when reading across a trimmed prefix; it skips forward to the first remaining record or advances past the gap in a heartbeat. Because S2 sequence numbers are strictly contiguous, `ContiguousS2Reader` polls `ReadSession::next_event()` and returns `WalError::WalTruncated(expected_s2_seq + 1)` whenever:
  - `ReadEvent::Record(rec)` has `rec.seq_num > expected_s2_seq`,
  - `ReadEvent::Heartbeat(tail)` has `tail.seq_num > expected_s2_seq`,
  - `ReadError::ReadUnwritten(_)` or `StreamNotFound` (for `expected_s2_seq > 0`) occurs, or
  - a bounded session ends short of `end` with `last_observed_tail.seq_num > expected_s2_seq`.

## Garbage Collection (`wal.rs`)

S2 trims strictly from the head (`CommandRecord::trim(trim_point)` discards `seq_num < trim_point`). `S2Wal::collect`:

1. Computes `min_kept_wal_id` across all non-empty `referenced_ranges`, yielding `trim_point = min_kept_wal_id.saturating_sub(1)`.
2. Short-circuits immediately if `trim_point == 0` or `trim_point <= last_trimmed` (skipping all S2 RPCs on idle GC ticks).
3. If `min_age > 0`, resolves the first record at or after `now - min_age` via `ReadStart::Timestamp(cutoff_ms)` with `clamp = true` and clamps `trim_point`.
4. Probes `ReadStart::SeqNum(0)` with `count = 1, clamp = true` so a freshly restarted GC does not append redundant no-op `trim` records.
5. Unless `dry_run`, appends `CommandRecord::trim(trim_point)` without `fencing_token` or `match_seq_num`.

## Administration & Cloning (`admin.rs`)

`S2WalAdmin` maps SlateDB `Path`s to S2 `StreamName`s via a configurable `StreamNameMapper` (defaulting to normalized path + optional prefix, with UTF-8-safe BLAKE3 suffix truncation when exceeding S2's 253-byte limit):

- `delete_wal`: checks stream existence via `get_stream_config` (treating `StreamNotFound`/`StreamDeletionPending` as absent), deletes unless `dry_run`, and returns `s2://{basin}/{stream}`.
- `is_empty`: reads WAL IDs `(replay_after_wal_id, wal_id_last_seen]` (S2 `seq_num`s `[replay_after_wal_id, wal_id_last_seen)`) through `ContiguousS2Reader` + `WalRecordAssembler` and returns `false` on the first complete logical batch (command records and incomplete crashed partials count as empty).
- `clone_wal`: reads `(replay_after_wal_id, next_wal_sst_id - 1]` from the source stream through `ContiguousS2Reader` + `WalRecordAssembler` (authenticating and decrypting when client-side encryption is enabled) and re-emits complete logical batches' parts into the destination stream under `writer_epoch = 0` with contiguous `writer_seq_num` (zero-copy when unencrypted, or freshly re-encrypted under the destination stream's subkey and AAD when encrypted). Normalizing to epoch `0` drops incomplete splits, deduplicates retries, and prevents epoch regressions on multi-hop clones (clone of a clone). Skipping the first `already_copied = to_stream.check_tail().seq_num` parts and appending with `match_seq_num = already_copied` makes partial and full retries idempotent even when interrupted mid-split. Returns `(0, total_parts)` to remap the clone onto S2's 0-based stream start.
