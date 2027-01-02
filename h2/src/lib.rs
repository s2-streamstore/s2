//! Direct HTTP/2 client connection and TCP/TLS 1.3 dialer primitives built on [`h2`] and
//! [`tokio_rustls`], designed to sit beneath custom HTTP/2 connection pools.
//!
//! [`h2`], [`rustls`], and [`tokio_rustls`] are re-exported at the crate root because their types
//! appear in `s2-h2`'s public API (breaking releases of those crates are also breaking for
//! `s2-h2`).
//!
//! - [`tls`]: TLS 1.3 `rustls::ClientConfig` builder with `h2` ALPN, crypto provider resolution,
//!   and root-store selection.
//! - [`dial`]: RFC 8305 Happy Eyeballs TCP and TLS (`h2` ALPN) dialer with bounded DNS resolution
//!   (canceling queued lookups on drop), optional per-attempt TCP/TLS timeouts, single-address fast
//!   paths, and TCP socket tuning.
//! - [`conn`]: Single HTTP/2 connection handshake returning a [`conn::Sender`] and
//!   [`conn::Connection`] driver with wire-read-tracked `PING` keep-alive, peer `SETTINGS` ACK
//!   detection, error classification, and `GOAWAY`-redacted errors.
//! - [`stream`]: Flow-controlled request uploads ([`stream::UploadBody`] +
//!   [`stream::ResetOnDrop`]), auto-capacity-releasing receive streams
//!   ([`stream::RecvDataStream`]), bounded collection ([`stream::collect_bounded`]), and RFC 9113
//!   connection-header stripping.
//!
//! # Example
//!
//! ```no_run
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use std::time::Duration;
//!
//! use http::{Method, Request, Uri};
//! use s2_h2::{
//!     conn::{ConnectionConfig, KeepAlive, handshake},
//!     dial::{DialConfig, http_uri},
//!     stream::collect_bounded,
//! };
//!
//! let uri: Uri = "http://127.0.0.1:8080/health".parse()?;
//! let io = http_uri(&uri, &DialConfig::new()).await?;
//! let cfg = ConnectionConfig::new().with_keep_alive(KeepAlive::new(
//!     Duration::from_secs(20),
//!     Duration::from_secs(10),
//! ));
//! let (mut sender, conn) = handshake(io, &cfg).await?;
//! tokio::spawn(conn);
//!
//! sender.ready().await?;
//! let req = Request::builder().method(Method::GET).uri(uri).body(())?;
//! let (resp_fut, _) = sender.send_request(req, true)?;
//! let resp = resp_fut.await?;
//! let body = collect_bounded(resp.into_body(), 1024 * 1024).await?;
//! # let _ = body;
//! # Ok(())
//! # }
//! ```

pub use ::h2;
pub use ::rustls;
pub use ::tokio_rustls;

pub mod conn;
pub mod dial;
pub mod stream;
#[cfg(all(test, feature = "rustls-aws-lc-rs"))]
mod test_certs;
pub mod tls;

/// Format an error and its `source()` chain into a single string, omitting empty or duplicate
/// segments.
pub fn format_error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut out = err.to_string();
    let mut source = err.source();
    while let Some(cur) = source {
        let part = cur.to_string();
        if !part.is_empty() && !out.contains(&part) {
            out.push_str(": ");
            out.push_str(&part);
        }
        source = cur.source();
    }
    out
}

/// `start + delay`, clamped to a far-future deadline if the sum would overflow `Instant`.
pub(crate) fn deadline_after(
    start: tokio::time::Instant,
    delay: std::time::Duration,
) -> tokio::time::Instant {
    const FAR_FUTURE: std::time::Duration = std::time::Duration::from_secs(86_400 * 365 * 30);
    start.checked_add(delay).unwrap_or(start + FAR_FUTURE)
}
