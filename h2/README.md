# `s2-h2`

Direct HTTP/2 client connection and TCP/TLS 1.3 dialer primitives built on [`h2`](https://crates.io/crates/h2) and [`tokio-rustls`](https://crates.io/crates/tokio-rustls), designed to sit beneath custom HTTP/2 connection pools.

## Modules

- `tls`: TLS 1.3 `rustls::ClientConfig` builder with `h2` ALPN, crypto provider resolution, and root-store selection.
- `dial`: RFC 8305 Happy Eyeballs TCP and TLS (`h2` ALPN) dialer with bounded DNS resolution (canceling queued lookups on drop), optional per-attempt TCP/TLS timeouts, single-address fast paths, and TCP socket tuning.
- `conn`: Single HTTP/2 connection handshake returning a `Sender` and `Connection` driver with wire-read-tracked `PING` keep-alive, peer `SETTINGS` ACK detection, error classification, and `GOAWAY`-redacted errors.
- `stream`: Flow-controlled request uploads (`UploadBody` + `ResetOnDrop`), auto-capacity-releasing receive streams (`RecvDataStream`), bounded collection (`collect_bounded`), and RFC 9113 connection-header stripping.

## Features

All features are opt-in (`default = []`):

- `rustls-aws-lc-rs`: enable `rustls/aws-lc-rs` as a crypto provider fallback.
- `rustls-native-roots`: enable loading OS trust-store root CAs via `rustls-native-certs`.
- `rustls-webpki-roots`: enable bundled Mozilla root CAs via `webpki-roots`.
