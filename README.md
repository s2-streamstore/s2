<div align="center">
  <p>
    <!-- Light mode logo -->
    <a href="https://s2.dev#gh-light-mode-only">
      <img src="./assets/s2-black.png" height="60">
    </a>
    <!-- Dark mode logo -->
    <a href="https://s2.dev#gh-dark-mode-only">
      <img src="./assets/s2-white.png" height="60">
    </a>
  </p>

  <h1>S2, the durable streams API</h1>

  <p>
    <!-- Github Actions (CI) -->
    <a href="https://github.com/s2-streamstore/s2/actions?query=branch%3Amain++"><img src="https://github.com/s2-streamstore/s2/actions/workflows/ci.yml/badge.svg" /></a>
    <!-- Discord (chat) -->
    <a href="https://discord.gg/vTCs7kMkAf"><img src="https://img.shields.io/discord/1209937852528599092?logo=discord" /></a>
    <!-- LICENSE -->
    <a href="./LICENSE"><img src="https://img.shields.io/github/license/s2-streamstore/s2" /></a>
  </p>
</div>

[s2.dev](https://s2.dev) is a serverless datastore for real-time, streaming data.

This repository contains:
- **[s2-cli](cli/)** - Command-line interface for S2
- **[s2-lite](lite/)** - Open source, self-hostable server implementation of the [S2 API](https://s2.dev/docs/api)
- **[s2-sdk](sdk/)** - Rust SDK for S2

## Installation

### Homebrew (macOS/Linux)
```bash
brew install s2-streamstore/s2/s2
```

### Cargo
```bash
cargo install --locked s2-cli
```

### Release Binaries (macOS/Linux)
```bash
curl -fsSL https://raw.githubusercontent.com/s2-streamstore/s2/main/install.sh | bash
```
Requires `curl` and `unzip`. Or specify a version with `VERSION=x.y.z` before the command. See all [releases](https://github.com/s2-streamstore/s2/releases).

### Docker
```bash
docker pull ghcr.io/s2-streamstore/s2
```

## Authentication

Store an access token in the OS credential store:

```bash
s2 auth access-token set
```

Or pipe it in from a script or a secret manager:

```bash
op read 'op://S2/CLI/access-token' | s2 auth access-token set --stdin
```

For CI and other ephemeral environments, set `S2_ACCESS_TOKEN` in the environment. On a headless host with no credential store, opt into a private plaintext file instead (mode `0600` on Unix):

```bash
printf '%s' "$S2_ACCESS_TOKEN" |
  s2 auth access-token set --stdin --insecure-storage
unset S2_ACCESS_TOKEN
```

Plaintext `access_token` values in `config.toml` are deprecated.
Migrate one with `s2 auth access-token migrate`, or re-store it with `--insecure-storage` on a
headless host that has no credential store.

## s2-lite

`s2-lite` is embedded as the `s2 lite` subcommand of the CLI. It's a self-hostable server implementation of the S2 API.

It uses [SlateDB](https://slatedb.io) as its storage engine, which relies entirely on object storage for durability.

It is easy to run `s2 lite` against object stores like AWS S3 and Tigris. It is a single-node binary with no other external dependencies. 

You can also simply not specify a `--bucket`, which makes it operate entirely in-memory (or use `--local-root` to persist to local disk instead).

> [!TIP]
> When you point lite at a `--bucket`, data is **always durable** on object storage before being acknowledged or returned to readers — just like [s2.dev](https://s2.dev).
> 
> The _optional_ in-memory mode (no `--bucket` or `--local-root` specified) just makes it an effective S2 emulator for integration tests.

### Quickstart

Here's how you can run in-memory without any external dependency:
```bash
# Using Docker
docker run -p 8080:80 ghcr.io/s2-streamstore/s2 lite

# Or directly with the CLI
s2 lite --port 8080
```

<details>
<summary>AWS S3 bucket example</summary>

```bash
docker run -p 8080:80 \
  -e AWS_PROFILE=${AWS_PROFILE} \
  -v ~/.aws:/home/nonroot/.aws:ro \
  ghcr.io/s2-streamstore/s2 lite \
  --bucket ${S3_BUCKET} \
  --path s2lite
```
</details>

<details>
<summary>Static credentials example (Tigris, R2 etc)</summary>

```bash
docker run -p 8080:80 \
  -e AWS_ACCESS_KEY_ID=${AWS_ACCESS_KEY_ID} \
  -e AWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY} \
  -e AWS_ENDPOINT_URL_S3=${AWS_ENDPOINT_URL_S3} \
  ghcr.io/s2-streamstore/s2 lite \
  --bucket ${S3_BUCKET} \
  --path s2lite
```
</details>

> [!NOTE]
> Point the [S2 CLI](https://s2.dev/docs/quickstart) or [SDKs](https://s2.dev/docs/sdk) at your lite instance like this:
> ```bash
> export S2_ACCOUNT_ENDPOINT="http://localhost:8080"
> export S2_BASIN_ENDPOINT="http://localhost:8080"
> export S2_ACCESS_TOKEN="ignored"
> ```

Let's make sure the server is ready:
```bash
while ! curl -sf ${S2_ACCOUNT_ENDPOINT}/health -o /dev/null; do echo Waiting...; sleep 2; done && echo Up!
```

Install the CLI (see [Installation](#installation) above) or upgrade if `s2 --version` is older than `0.26`

Let's create a [basin](https://s2.dev/docs/concepts) with auto-creation of streams enabled:
```bash
s2 basin create liteness --create-stream-on-append --create-stream-on-read
```

Test your performance:
```bash
s2 bench liteness --target-mibps 10 --duration 5s --catchup-delay 0s
```

![S2 Benchmark](./assets/bench.gif)

Now let's try streaming sessions. In one or more new terminals (make sure you re-export the env vars noted above),
```bash
s2 read s2://liteness/starwars 2> /dev/null
```

Now back from your original terminal, let's write to the stream:
```bash
nc starwars.s2.dev 23 | s2 append s2://liteness/starwars
```

![S2 Star Wars Streaming](./assets/starwars.gif)

### Kubernetes Deployment

Deploy `s2-lite` to Kubernetes using Helm. See the [Helm chart documentation](charts/s2-lite-helm/README.md) for installation instructions and configuration options.

### Storage

Lite persists to an S3-compatible bucket or a local directory, or runs in-memory when neither is given.
The write-ahead log (WAL) shares the main store by default; it can be placed in a separate bucket or
directory to isolate WAL latency from flushes and compaction. `--path` applies to both stores.

| Setting | Main store | WAL store |
| --- | --- | --- |
| S3 bucket | `--bucket` | `--wal-bucket` / `S2LITE_WAL_BUCKET` |
| Local directory | `--local-root` | `--wal-local-root` / `S2LITE_WAL_LOCAL_ROOT` |
| S3 endpoint | `AWS_ENDPOINT_URL_S3` / `AWS_ENDPOINT_URL` / profile `endpoint_url` | `S2LITE_WAL_AWS_ENDPOINT_URL_S3` |
| AWS region | `AWS_REGION` | `S2LITE_WAL_AWS_REGION` |
| Static credentials | `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` | `S2LITE_WAL_AWS_ACCESS_KEY_ID` + `S2LITE_WAL_AWS_SECRET_ACCESS_KEY` |
| Session token | `AWS_SESSION_TOKEN` | `S2LITE_WAL_AWS_SESSION_TOKEN` |

Without static credentials, the standard AWS credential chain (profile, instance role, etc.) is used.
The WAL bucket inherits the main store's S3 settings; each `S2LITE_WAL_AWS_*` variable overrides just
that setting, except that a WAL key pair replaces the main credentials (and session token) as a set.
A WAL store requires a persistent main store.

```bash
# LSM in S3, WAL on local disk
s2 lite --bucket my-bucket --wal-local-root /data/wal

# LSM and WAL in separate buckets
s2 lite --bucket my-bucket --wal-bucket my-wal-bucket
```

### Timeouts

Server timeouts accept human-readable durations (e.g. `10s`, `2m`, `500ms`) or `none` to disable:

| Flag | Environment variable | Default | Applies to |
| --- | --- | --- | --- |
| `--request-timeout` | `S2LITE_REQUEST_TIMEOUT` | `10s` | Unary `/v1` requests (unary long-poll reads automatically add `min(wait, 60s)`), streaming session setup, S2S append batch acks, and streaming read storage catch-up batches. |
| `--append-session-frame-timeout` | `S2LITE_APPEND_SESSION_FRAME_TIMEOUT` | `10s` | Completing a partial S2S append frame once its first byte has arrived. |
| `--append-session-idle-timeout` | `S2LITE_APPEND_SESSION_IDLE_TIMEOUT` | `none` | Idle time between frames on an S2S append session (disabled by default). |
| `--shutdown-timeout` | `S2LITE_SHUTDOWN_TIMEOUT` | `10s` | Draining in-flight requests on graceful shutdown (`none` waits indefinitely). |

### Monitoring

`/health` will return 200 on success for readiness and liveness checks

`/metrics` returns Prometheus text format

### Internals

#### SlateDB settings

[Settings reference](https://docs.rs/slatedb/latest/slatedb/config/struct.Settings.html#fields)

Use `SL8_` prefixed environment variables, e.g.:

```bash
# Defaults to 50ms for S3, 5ms otherwise; follows the WAL store when set
SL8_FLUSH_INTERVAL=10ms
```

#### Design

[Concepts](https://s2.dev/docs/concepts)

- HTTP serving is implemented using [axum](https://github.com/tokio-rs/axum)
- Each stream corresponds to a Tokio task called [`streamer`](lite/src/backend/streamer.rs) that owns the current `tail` position, serializes appends, and broadcasts acknowledged records to followers
- Appends are pipelined to improve performance against high-latency object storage
- [`lite::backend::kv::Key`](lite/src/backend/kv/mod.rs) documents the data modeling in SlateDB

### Compatibility

- [CLI](cli/) ✅ v0.26+
- [TypeScript SDK](https://github.com/s2-streamstore/s2-sdk-typescript) ✅ v0.22+
- [Go SDK](https://github.com/s2-streamstore/s2-sdk-go) ✅ v0.11+
- [Rust SDK](sdk/) ✅ v0.22+
- [Python SDK](https://github.com/s2-streamstore/s2-sdk-python) ✅ v0.1+

### API Coverage

Complete [specs](https://github.com/s2-streamstore/s2-specs/tree/main/s2/v1) are available:
- [OpenAPI](https://s2.dev/docs/api) for the REST-ful core
- [Protobuf](https://buf.build/streamstore/s2/docs/main:s2.v1) definitions
- [S2S](https://s2.dev/docs/api/protocol#sessions), which is the streaming session protocol

> [!IMPORTANT]
> Unlike the cloud service where the basin is implicit as a subdomain, `/streams/*` requests **must** specify the basin using the `S2-Basin` header. The SDKs take care of this automatically.

| Endpoint | Support |
| --- | --- |
| `/basins` | Supported |
| `/streams` | Supported |
| `/streams/{stream}/records` | Supported |
| `/access-tokens` | Not supported https://github.com/s2-streamstore/s2/issues/28 |
| `/metrics` | Not supported |

## Contributing

Bug reports, feature requests, and feedback are welcome via [GitHub Issues](https://github.com/s2-streamstore/s2/issues) or [Discord](https://discord.gg/vTCs7kMkAf).

For pull requests, please read [CONTRIBUTING.md](CONTRIBUTING.md) first. We accept PRs when you want a feature or fix for your own use and want to contribute it; otherwise, please open an issue rather than grabbing existing issues or submitting unsolicited PRs.
