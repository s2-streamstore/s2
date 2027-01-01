# `s2-h2`

Direct HTTP/2 client connection and TCP/TLS dialer primitives built on [`h2`](https://crates.io/crates/h2) and [`tokio-rustls`](https://crates.io/crates/tokio-rustls), designed to sit beneath custom HTTP/2 connection pools.

## Modules

- `tls`: `rustls::ClientConfig` builder with `h2` ALPN, TLS version policy, crypto provider resolution, and root-store selection.
- `dial`: RFC 8305 Happy Eyeballs TCP and TLS (`h2` ALPN) dialer with optional DNS/TCP/TLS timeouts, single-address fast paths (`tcp_addr` / `tls_addr`), bracketed IPv6 support, and optional TCP socket tuning (`TCP_NODELAY`, keep-alive, Linux `TCP_USER_TIMEOUT`).
- `conn`: Single HTTP/2 connection handshake returning a `Sender` (with synchronous `is_closed()` including graceful `GOAWAY` drain detection) and `Connection` driver with wire-read-tracked `PING` keep-alive, peer `SETTINGS` ACK detection (`peer_ready()`), `h2::Error` classification, and `GOAWAY`-redacted `H2Error` / `ConnectionError`.
- `stream`: Flow-controlled unary request uploads (`UploadBody` + `ResetOnDrop`), auto-capacity-releasing receive streams (`RecvDataStream`, skipping empty `DATA` frames), bounded body collection (`collect_bounded`), and RFC 9113 connection-header stripping.

## Features

All features are opt-in (`default = []`):

- `rustls-aws-lc-rs`: enable `rustls/aws-lc-rs` as a crypto provider fallback.
- `rustls-ring`: enable `rustls/ring` as a crypto provider fallback.
- `rustls-native-roots`: enable loading OS trust-store root CAs via `rustls-native-certs`.
- `rustls-webpki-roots`: enable bundled Mozilla root CAs via `webpki-roots`.
- `tls12`: enable TLS 1.2 support in `rustls` and `tokio-rustls` (TLS 1.3-only by default).
