# Migrating to `s2-sdk` `0.50+` (Spec Revision 1)

Starting in `0.50.0`, `s2-sdk` was aligned with Revision 1 of the [S2 SDK Specification](https://github.com/s2-streamstore/s2-specs/blob/main/sdk/spec.md). This guide highlights the breaking changes and subtle behavioral shifts when upgrading from `0.3x` / `0.4x`.

## Client, Endpoints & Configuration

- **Endpoints**: `AccountEndpoint` and `BasinEndpoint` were removed. Construct endpoints directly via `S2Endpoints::new(account, basin)?`, or `S2Endpoints::single(endpoint)?` when one URL serves both account and basin APIs (such as `s2-lite`).
- **Strict config validation**: `S2::new` validates all bounds eagerly and returns `ValidationError`. In particular:
  - `connection_timeout` and `request_timeout` must be strictly greater than `Duration::ZERO`.
  - `RetryConfig::with_max_attempts` must be at least `1`, and `min_base_delay <= max_base_delay`.
  - Call `.validate()` on config and input types (`S2Config`, `RetryConfig`, `Http2Config`, `TlsConfig`, `ProducerConfig`, `AppendSessionConfig`, `BatchingConfig`, `AppendRecord`, `AppendInput`, `List*Input`, `ListAll*Input`) if you want to fail fast on parsed configuration before opening a handle or making a request.
- **Shared connection pools & per-handle retries**: `S2::with_retry`, `S2Basin::with_retry`, and `S2Stream::with_retry` borrow `&self` and derive a handle sharing the parent client's HTTP/2 pool and lifecycle (including optional `RetryConfig::with_on_retry(...)` callbacks for retry observability). You no longer need separate `S2` clients for different retry profiles.
- **Compression**: `Compression::Zstd` (`zstd`, default-on) and `Compression::Gzip` (`gzip`, optional) are feature-gated Cargo features. `Compression::None` (the default) advertises `Accept-Encoding: identity` and accepts only uncompressed responses and session frames, so builds that do not need compression can disable default codec features.
- **Explicit teardown**: Call `client.close()` on shutdown to abort active sessions and in-flight requests and close pooled connections immediately.
- **TLS**: TLS settings moved into `TlsConfig` (`S2Config::with_tls(...)`). For HTTPS endpoints, `s2-sdk` resolves a rustls `CryptoProvider` automatically (explicit `TlsConfig` provider -> process-global `CryptoProvider::install_default()` -> compile-time feature fallback). Starting in `0.60.0+`, HTTPS requires TLS 1.3 only (with HTTP/2 ALPN `h2`), the deprecated `rustls-ring` feature and `TlsConfig::with_ring_crypto_provider()` were removed (pass a custom `CryptoProvider` via `TlsConfig::with_crypto_provider(...)` or `CryptoProvider::install_default()` if needed), and `TlsConfig::with_insecure_skip_cert_verification(true)` verifies TLS 1.3 handshake signatures (requiring modern X.509 v3 keys).

## Reading & Command Records

- **`read_session` vs `read_batch_session` (now synchronous)**:
  - `S2Stream::read_session` now yields individual `SequencedRecord`s; use `S2Stream::read_batch_session` if you want whole non-empty `ReadBatch`es.
  - Both methods are synchronous, return `Result<_, ReadError>` (validating options and client state without sending a request until the first pull), and expose an inherent `.next().await` method so you do not need `StreamExt`.
  - Both accept `impl Into<ReadInput>` (so a `ReadStart` can be passed directly) and share `ReadInput::with_retry_policy(ReadRetryPolicy::Budgeted | ReadRetryPolicy::Unbounded)`.
  - `ReadSession::next_seq_num()` / `ReadBatchSession::next_seq_num()` track delivered progress cleanly across reconnects and reopens; `.until_caught_up()` replaces out-of-band catch-up futures, and `.next_event()` exposes opt-in heartbeat frames alongside records/batches.
- **Removal of `ReadInput::with_ignore_command_records`**:
  - Server reads always return command records (`fence`, `trim`, and any future commands). Filter them client-side with `!record.is_command()` **after** advancing your resume cursor (`seq_num + 1` or `session.next_seq_num()`). Filtering before advancing your cursor can stall on command-only batches, and skipping the filter can pass command payloads to application decoders.
- **Non-zero read limits (`0.54.0+`)**:
  - Passing `with_count(0)` or `with_bytes(0)` on `ReadInput` now fails client-side validation with `ReadError::Validation` on both unary `read()` and continuous read sessions.

## Appending & `Producer`

- **Infallible `AppendRecord` and no `AppendRecordBatch`**:
  - `AppendRecord::new(body)` and `.with_headers(...)` are infallible; size (`1 MiB`) and fencing-token (`36` bytes) limits are validated on write or eagerly via `record.validate()`.
  - `AppendRecordBatch` was removed. Pass records, arrays, `Vec<AppendRecord>`, or `AppendInput` directly to `stream.append(...)`.
  - `AppendRecord::body()` now returns `&Bytes` (matching `SequencedRecord.body` and `Header`), enabling zero-copy cloning; update byte-array literal assertions such as `assert_eq!(record.body(), b"...")` to `assert_eq!(record.body().as_ref(), b"...")`.
- **`Producer` lifecycle and durability barriers**:
  - `S2Stream::producer(ProducerConfig::new()...)` returns `Result<Producer, AppendError>`.
  - `Producer::flush(&self)` immediately flushes any lingering partial batch (bypassing `linger`) and waits until all previously accepted records are durable, replacing manual `RecordTicket` queues for checkpoint-style sinks.
  - `Producer::close(&self)` drains accepted records cleanly; `Producer::state(&self)` (and `AppendSession::state(&self)`) return an atomic state snapshot (`status`, `unacked_bytes`, `unacked_records` / `unacked_batches`, `acked_records` / `acked_batches`, and `last_ack`) without tracking tickets manually.

## Listing & Resource Types

- **Plain strings for list filters & cursors**:
  - `*Prefix` and `*StartAfter` newtypes (such as `StreamNamePrefix`) were removed from `s2_sdk::types`; `BasinName`, `StreamName`, `AccessTokenId`, and `NetworkPolicySlug` remain strongly typed.
  - Validate user-supplied prefixes or cursors eagerly via `ListStreamsInput::new().with_prefix(p).validate()` (or the corresponding `List*Input::validate()` / `ListAll*Input::validate()`).
  - Single-page listings return `Page<T>` with `.next_start_after()`, and (starting in `0.55.0+`) reject malformed empty pages with `has_more` set as `ProtocolError`.

## Error Types

- `ClientError`, `ProducerError`, and `AppendConditionFailed` (as well as `0.50`–`0.52`'s `AppendSessionError` and `ReadSessionError`) were replaced by four flat error types: `RequestError`, `ReadError`, `AppendError`, and `ValidationError` (all convertible into a unified `S2Error`).
- Use `.is_retryable()`, `.has_no_side_effects()`, `.server_error()`, `.error_code()`, `.has_error_code(...)`, and `.root_cause()` on errors instead of matching transport internals. For downstream test fixtures, use `ServerError::from_error_code(code, message)` to pair recognized `ErrorCode`s with their defined HTTP status automatically.

## `s2-testcontainers`

- Upgraded to `testcontainers 0.28`. Workspaces that also depend directly on `testcontainers 0.27` must bump to `0.28` in lockstep due to `bollard-stubs` exact-version pinning.
- Starting in `0.55.0+`, `S2Lite::client(&self) -> S2` and `S2Lite::config(&self, access_token) -> S2Config` are infallible (no longer return `Result`).
