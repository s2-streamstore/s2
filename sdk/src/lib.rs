/*!
Rust SDK for [S2](https://s2.dev/).

The Rust SDK provides ergonomic wrappers and utilities to interact with the
[S2 API](https://s2.dev/docs/rest/records/overview). It targets conformance with
the [S2 SDK Specification](https://github.com/s2-streamstore/s2-specs/blob/main/sdk/spec.md),
Revision 1 (Draft).

# Getting started

1. Ensure you have added [tokio](https://crates.io/crates/tokio) as a dependency:
   ```bash
   cargo add tokio --features full
   ```

1. Add the `s2-sdk` dependency to your project:

   ```bash
   cargo add s2-sdk
   ```

1. Generate an access token by logging into the web console at [s2.dev](https://s2.dev/dashboard),
   then export `S2_ACCESS_TOKEN`.

1. Perform an operation:

   ```no_run
   use s2_sdk::{S2, types::ListBasinsInput};

   #[tokio::main]
   async fn main() -> Result<(), Box<dyn std::error::Error>> {
       let s2 = S2::from_env()?;
       let page = s2.list_basins(ListBasinsInput::new()).await?;
       println!("My basins: {:?}", page.values);
       Ok(())
   }
   ```

See [`S2`] for account-level operations, [`S2Basin`] for basin-level operations,
and [`S2Stream`] for stream-level operations.

# Architecture & Core Concepts

## Client Handles & Lifecycle

[`S2`], [`S2Basin`], and [`S2Stream`] are lightweight, cheaply cloneable handles backed by a shared
HTTP/2 connection pool:

* Use [`S2::from_env`] (reads `S2_ACCESS_TOKEN` and optional `S2_ACCOUNT_ENDPOINT` /
  `S2_BASIN_ENDPOINT`) or [`S2::new`] with [`S2Config`] to create a client.
* Use `with_retry` on [`S2::with_retry`], [`S2Basin::with_retry`], or [`S2Stream::with_retry`] to
  derive a handle with an overridden [`RetryConfig`](types::RetryConfig) (including
  [`RetryConfig::with_on_retry`](types::RetryConfig::with_on_retry) for structured retry
  notifications) while sharing the parent client's HTTP/2 connection pool and [`S2::close`]
  lifecycle.
* Use `with_timing` on [`S2::with_timing`], [`S2Basin::with_timing`], or
  [`S2Stream::with_timing`] (or [`S2Config::with_timing`]) to register opt-in monotonic timing
  callbacks ([`TimingConfig`](types::TimingConfig),
  [`AppendTimingEvent`](types::AppendTimingEvent), [`ReadTimingEvent`](types::ReadTimingEvent))
  while sharing the parent client's HTTP/2 connection pool and [`S2::close`] lifecycle.
* Use `with_access_token` on [`S2::with_access_token`], [`S2Basin::with_access_token`], or
  [`S2Stream::with_access_token`] to derive a handle authenticating with a different access
  token while sharing the parent client's HTTP/2 connection pool and [`S2::close`] lifecycle.
* Call [`S2::close`] to abort active sessions and in-flight requests and close pooled connections
  immediately. Dropping [`S2`] without calling `close()` keeps the underlying pool alive until all
  derived handles and sessions are dropped.
* Single-page listings (`list_*`) return a [`Page`](types::Page) with a `next_start_after()`
  cursor helper; full listings (`list_all_*`) return a lazy [`Listing`](types::Listing)
  (`Unpin` + `Stream` with an inherent `.next().await` method).
* Configure optional per-stream [`EncryptionKey`](types::EncryptionKey) via
  [`S2Stream::with_encryption_key`] (for appends and reads) and create-on-first-use
  [`StreamConfig`](types::StreamConfig) via [`S2Stream::with_stream_config`] (for appends, reads,
  and [`S2Stream::check_tail`]).
* Basin and stream metrics are available directly via [`S2Basin::get_metrics`] and
  [`S2Stream::get_metrics`] (in addition to [`S2::get_account_metrics`], [`S2::get_basin_metrics`],
  and [`S2::get_stream_metrics`]).

## Appending Records

Choose the append surface that matches your workload:

* **Unary**: [`S2Stream::append`] sends a single [`AppendInput`](types::AppendInput) batch.
* **High-throughput producer**: [`S2Stream::producer`] returns a [`Producer`](producer::Producer)
  that batches individual [`AppendRecord`](types::AppendRecord)s according to
  [`ProducerConfig`](producer::ProducerConfig) (linger, batch size/count limits, backpressure,
  fencing token, and auto-incrementing `match_seq_num`). Call
  [`Producer::flush`](producer::Producer::flush) to wait for previously accepted records, observe
  an atomic snapshot of lifecycle status, queue depth, acks, and any terminal failure via
  [`Producer::state`](producer::Producer::state) ([`ProducerState`](producer::ProducerState)), and
  call [`Producer::close`](producer::Producer::close) before dropping so buffered batches are
  flushed cleanly.
* **Pre-batched pipelining**: [`S2Stream::append_session`] returns an
  [`AppendSession`](session::AppendSession) for submitting pre-formed
  [`AppendInput`](types::AppendInput)s with backpressure ([`reserve`](session::AppendSession::reserve)
  / [`submit`](session::AppendSession::submit)), [`flush`](session::AppendSession::flush), and
  atomic state snapshots via [`AppendSession::state`](session::AppendSession::state)
  ([`AppendSessionState`](session::AppendSessionState)). Standalone batching helpers
  live in [`batching`] ([`BatchAccumulator`](batching::BatchAccumulator),
  [`BatchIter`](batching::BatchIter), [`TryBatchIter`](batching::TryBatchIter),
  [`Batcher`](batching::Batcher), and [`TryBatcher`](batching::TryBatcher)).

## Reading Records

* **Unary**: [`S2Stream::read`] fetches a single [`ReadBatch`](types::ReadBatch) configured via
  [`ReadInput`](types::ReadInput) (or a [`ReadStart`](types::ReadStart) directly).
* **Continuous sessions**: [`S2Stream::read_session`] yields individual
  [`SequencedRecord`](types::SequencedRecord)s via [`ReadSession`](session::ReadSession), and
  [`S2Stream::read_batch_session`] yields server batches via
  [`ReadBatchSession`](session::ReadBatchSession). Both open synchronously, accept the same
  [`ReadInput`](types::ReadInput) (or [`ReadStart`](types::ReadStart)), expose `.next().await`
  (and [`futures_core::Stream`] for records/batches only) alongside `.next_event().await` for
  opt-in heartbeat events ([`ReadEvent`](session::ReadEvent) /
  [`ReadBatchEvent`](session::ReadBatchEvent)), reconnect automatically according to
  [`ReadRetryPolicy`](types::ReadRetryPolicy), expose live state accessors including
  [`is_open`](session::ReadSession::is_open), and provide
  [`until_caught_up`](session::ReadSession::until_caught_up) for pull-driven catch-up before
  switching to live tailing.

## Error Handling

Every operation returns the narrowest flat error enum for its surface:

* [`RequestError`](error::RequestError) — account, basin, stream-management, and metrics ops
* [`ReadError`](error::ReadError) — `check_tail`, unary reads, and opening/iterating continuous read sessions
* [`AppendError`](error::AppendError) — unary appends, and opening/using append sessions and producers
* [`ValidationError`](error::ValidationError) — returned by client constructors, [`with_retry`](S2::with_retry), [`with_access_token`](S2::with_access_token), [`S2Stream::with_stream_config`], standalone batchers, and validated value types

All of these convert into [`S2Error`]; [`S2Error`] and the three operation error enums expose
[`is_retryable`](S2Error::is_retryable),
[`has_no_side_effects`](S2Error::has_no_side_effects),
[`server_error`](S2Error::server_error), [`error_code`](S2Error::error_code), and
[`has_error_code`](S2Error::has_error_code). [`S2Error`] and
[`AppendError`](error::AppendError) also expose
[`final_attempt_error`](S2Error::final_attempt_error) and
[`session_failure`](S2Error::session_failure) (one level) alongside
[`root_cause`](S2Error::root_cause) (recursive) to unwrap nested
[`IndefiniteAppend`](S2Error::IndefiniteAppend) and [`SessionClosed`](S2Error::SessionClosed)
wrappers.

## Reconfiguration

[`BasinReconfiguration`](types::BasinReconfiguration) and
[`StreamReconfiguration`](types::StreamReconfiguration) represent every optional field as
[`Reconfigure<T>`](types::Reconfigure) (`Unchanged`, `Set(T)`, or `Reset`), with `with_*` and
`reset_*` builders so omitted fields are never accidentally cleared.

# Examples

We have curated a bunch of examples in the
[repository](https://github.com/s2-streamstore/s2/tree/main/sdk/examples)
demonstrating how to use the SDK effectively:

* [List all basins](https://github.com/s2-streamstore/s2/blob/main/sdk/examples/list_all_basins.rs)
* [Explicit stream trimming](https://github.com/s2-streamstore/s2/blob/main/sdk/examples/explicit_trim.rs)
* [Producer](https://github.com/s2-streamstore/s2/blob/main/sdk/examples/producer.rs)
* [Consumer](https://github.com/s2-streamstore/s2/blob/main/sdk/examples/consumer.rs)
* [Caught-up read session](https://github.com/s2-streamstore/s2/blob/main/sdk/examples/caught_up.rs)
* and many more...

This documentation is generated using
[`rustdoc-scrape-examples`](https://doc.rust-lang.org/rustdoc/scraped-examples.html),
so you will be able to see snippets from examples right here in the
documentation.

# Compression features

By default, `s2-sdk` enables `zstd` (for `Compression::Zstd`), while the default runtime setting is
[`Compression::None`](types::Compression::None). Because `Compression::None` sends
`Accept-Encoding: identity` and accepts only uncompressed responses and session frames, builds that
do not need compression can drop all codec dependencies with `default-features = false` (enabling
only the TLS features needed).

* `zstd` (default): enables `Compression::Zstd` (`zstd` / `zstd-sys`).
* `gzip`: enables `Compression::Gzip` (`flate2`).

The `Compression::Gzip` and `Compression::Zstd` variants are gated behind those Cargo features, and
parsing a disabled algorithm with [`FromStr`](std::str::FromStr) returns
[`ValidationError`](error::ValidationError).

# TLS features

For TLS, default features enable `rustls-aws-lc-rs` and `rustls-native-roots` (using the host OS
trust store). Optional TLS features:

* `rustls-ring`: use `ring` instead of `aws-lc-rs`
  (`default-features = false, features = ["rustls-ring", "rustls-native-roots"]`).
* `rustls-webpki-roots`: bundle Mozilla's root CA certificates (`webpki-roots`) for minimal
  containers (such as `FROM scratch` or distroless) without system CA bundles. When both
  `rustls-native-roots` and `rustls-webpki-roots` are enabled, the SDK tries native roots first and
  falls back to `webpki-roots` if no native roots are available.
* Provider resolution order for HTTPS endpoints:
  1. An explicit provider set on [`TlsConfig`](types::TlsConfig) via [`S2Config::with_tls`]
     ([`with_crypto_provider`](types::TlsConfig::with_crypto_provider),
     `with_aws_lc_rs_crypto_provider`, or `with_ring_crypto_provider`).
  2. Rustls's process-global default installed via [`CryptoProvider::install_default`](types::CryptoProvider::install_default) (for
     example, a FIPS-validated provider).
  3. Compile-time feature fallback (`rustls-aws-lc-rs`, then `rustls-ring`).

  Plaintext `http://` endpoints do not require a TLS provider. When building with
  `default-features = false`, enable at least one root-store feature (`rustls-native-roots` or
  `rustls-webpki-roots`) or pass a custom [`RootCertStore`](types::RootCertStore) (populated with
  [`CertificateDer`](types::CertificateDer)) via
  [`TlsConfig::with_root_cert_store`](types::TlsConfig::with_root_cert_store) for HTTPS endpoints,
  plus a crypto provider (via feature,
  [`CryptoProvider::install_default`](types::CryptoProvider::install_default), or
  [`TlsConfig::with_crypto_provider`](types::TlsConfig::with_crypto_provider)).

# Integration tests with s2-lite

Use [`s2-testcontainers`](https://docs.rs/s2-testcontainers/latest/s2_testcontainers/)
to start `s2-lite` from the S2 Docker image and get an SDK client/config without
manual Docker port allocation, endpoint plumbing, or health polling. See the
[`s2_lite` example](https://github.com/s2-streamstore/s2/blob/main/testcontainers/examples/s2_lite.rs)
for the canonical setup.

# Feedback

We use [GitHub Issues](https://github.com/s2-streamstore/s2/issues)
to track feature requests and issues with the SDK. If you wish to provide
feedback, report a bug or request a feature, feel free to open a GitHub
issue.

# Quick Links

* [S2 Website](https://s2.dev)
* [S2 Documentation](https://s2.dev/docs)
* [Migration Guide](https://github.com/s2-streamstore/s2/blob/main/sdk/MIGRATION.md)
* [CHANGELOG](https://github.com/s2-streamstore/s2/blob/main/sdk/CHANGELOG.md)
*/

#![doc(
    html_favicon_url = "https://raw.githubusercontent.com/s2-streamstore/s2/main/assets/s2-black.png"
)]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/s2-streamstore/s2/main/assets/s2-black.png"
)]
#![warn(missing_docs)]

mod api;
mod cancel;
mod client;
mod dial;
mod limits;
mod reconnect;
mod timer;

pub mod batching;
pub mod error;
mod ops;
pub mod producer;
mod retry;
pub mod session;
pub mod types;

pub use error::S2Error;
pub use ops::{S2, S2Basin, S2Stream};
pub use types::{S2Config, S2Endpoints};

/// Zero-lock `Sync` wrapper around a `Send` value accessed exclusively via `&mut self`.
///
/// Uses [`std::sync::Mutex::get_mut`] solely to opt into `Sync` (`Mutex<T>: Sync` for `T: Send`)
/// without ever locking at runtime or adding an external crate dependency.
pub(crate) struct SyncCell<T>(std::sync::Mutex<T>);

impl<T> SyncCell<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(std::sync::Mutex::new(value))
    }

    pub(crate) fn get_mut(&mut self) -> &mut T {
        self.0
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// [`tokio::task::JoinHandle`] wrapper that aborts the underlying task when dropped.
pub(crate) struct AbortOnDropHandle<T>(pub(crate) tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDropHandle<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl<T> std::future::Future for AbortOnDropHandle<T> {
    type Output = Result<T, tokio::task::JoinError>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::pin::Pin::new(&mut self.0).poll(cx)
    }
}

/// Conformance test hook for `api/specs/sdk/vectors/retry_after.json` (`T3`).
#[doc(hidden)]
#[cfg(feature = "_hidden")]
pub fn parse_retry_after_ms_values(values: &[&str]) -> Option<std::time::Duration> {
    retry::parse_retry_after_ms_values(values)
}
