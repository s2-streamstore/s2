use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime},
};

use axum_server::{
    accept::{TcpConfigAcceptor, TcpKeepaliveConfig, TcpSocketConfig},
    tls_rustls::{RustlsAcceptor, RustlsConfig},
};
use bytesize::ByteSize;
use http::header::AUTHORIZATION;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject as _};
use s2_common::encryption::S2_ENCRYPTION_KEY_HEADER;
use slatedb::object_store;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::time::Instant;
use tower_http::{cors::CorsLayer, sensitive_headers::SetSensitiveRequestHeadersLayer};
use tracing::{debug, info, warn};

use crate::{
    backend::Backend,
    dashboard,
    handlers::{self, HandlerTimeouts},
    init,
};

pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// A positive timeout duration, or `None` when disabled with `none`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeoutDuration(Option<Duration>);

impl TimeoutDuration {
    pub const fn get(self) -> Option<Duration> {
        self.0
    }
}

impl std::str::FromStr for TimeoutDuration {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("none") {
            return Ok(Self(None));
        }
        let duration = humantime::parse_duration(trimmed).map_err(|err| {
            format!("invalid timeout `{raw}`: {err} (expected a duration like `10s` or `none`)")
        })?;
        if duration.is_zero() {
            return Err(format!(
                "invalid timeout `{raw}`: duration must be greater than zero (use `none` to disable)"
            ));
        }
        Ok(Self(Some(duration)))
    }
}

#[derive(clap::Args, Debug, Clone)]
pub struct TimeoutConfig {
    /// Maximum duration for API requests, streaming session setup, S2S append
    /// batch acknowledgments, and streaming read storage catch-up batches.
    ///
    /// Unary long-poll reads automatically add `min(wait, 60s)` on top of this
    /// timeout. Accepts a human-readable duration (e.g. `10s`, `500ms`) or
    /// `none` to disable.
    #[arg(
        long,
        env = "S2LITE_REQUEST_TIMEOUT",
        value_name = "DURATION",
        default_value = "10s"
    )]
    pub request_timeout: TimeoutDuration,

    /// Maximum time allowed to finish receiving a partial S2S append frame once
    /// its first byte has arrived.
    ///
    /// Accepts a human-readable duration (e.g. `10s`) or `none` to disable.
    #[arg(
        long,
        env = "S2LITE_APPEND_SESSION_FRAME_TIMEOUT",
        value_name = "DURATION",
        default_value = "10s"
    )]
    pub append_session_frame_timeout: TimeoutDuration,

    /// Maximum idle time allowed between frames on an S2S append session.
    ///
    /// Disabled by default (`none`). Accepts a human-readable duration
    /// (e.g. `2m`, `90s`) or `none` to disable.
    #[arg(
        long,
        env = "S2LITE_APPEND_SESSION_IDLE_TIMEOUT",
        value_name = "DURATION",
        default_value = "none"
    )]
    pub append_session_idle_timeout: TimeoutDuration,

    /// Maximum time to wait for in-flight requests to drain on graceful shutdown.
    ///
    /// Accepts a human-readable duration (e.g. `10s`) or `none` to wait indefinitely.
    #[arg(
        long,
        env = "S2LITE_SHUTDOWN_TIMEOUT",
        value_name = "DURATION",
        default_value = "10s"
    )]
    pub shutdown_timeout: TimeoutDuration,
}

impl TimeoutConfig {
    pub const fn handler_timeouts(&self) -> HandlerTimeouts {
        HandlerTimeouts {
            request: self.request_timeout.get(),
            append_session_frame: self.append_session_frame_timeout.get(),
            append_session_idle: self.append_session_idle_timeout.get(),
        }
    }
}

#[derive(clap::Args, Debug, Clone)]
pub struct TlsConfig {
    /// Use a self-signed certificate for TLS 1.3
    #[arg(long, conflicts_with_all = ["tls_cert", "tls_key"])]
    pub tls_self: bool,

    /// Path to the TLS 1.3 certificate file (e.g., cert.pem)
    /// Must be used together with --tls-key
    #[arg(long, requires = "tls_key")]
    pub tls_cert: Option<PathBuf>,

    /// Path to the TLS 1.3 private key file (e.g., key.pem)
    /// Must be used together with --tls-cert
    #[arg(long, requires = "tls_cert")]
    pub tls_key: Option<PathBuf>,
}

#[derive(clap::Args, Debug, Clone)]
pub struct LiteArgs {
    /// Name of the S3 bucket to back the database.
    ///
    /// If not specified, in-memory storage is used unless --local-root is set.
    /// Uses the standard AWS configuration for the endpoint, region and credentials.
    #[arg(
        long,
        global = true,
        conflicts_with = "local_root",
        group = "main_store"
    )]
    pub bucket: Option<String>,

    /// Root directory to back the database on the local filesystem.
    ///
    /// Conflicts with --bucket.
    #[arg(
        long,
        global = true,
        value_name = "DIR",
        conflicts_with = "bucket",
        group = "main_store"
    )]
    pub local_root: Option<PathBuf>,

    /// Name of the S3 bucket to back the write-ahead log (WAL).
    ///
    /// If not specified, the main store is used unless --wal-local-root is set.
    /// Uses the same AWS configuration as --bucket, with optional
    /// S2LITE_WAL_AWS_* overrides for the profile, endpoint, region and credentials
    /// (when S2LITE_WAL_AWS_PROFILE is set, ambient AWS_* variables can still apply
    /// to nested profile calls such as AssumeRole or container credentials).
    ///
    /// Requires --bucket or --local-root. Conflicts with --wal-local-root.
    #[arg(
        long,
        global = true,
        env = "S2LITE_WAL_BUCKET",
        requires = "main_store",
        conflicts_with = "wal_local_root"
    )]
    pub wal_bucket: Option<String>,

    /// Root directory to back the write-ahead log (WAL) on the local filesystem.
    ///
    /// Requires --bucket or --local-root. Conflicts with --wal-bucket.
    #[arg(
        long,
        global = true,
        env = "S2LITE_WAL_LOCAL_ROOT",
        value_name = "DIR",
        requires = "main_store",
        conflicts_with = "wal_bucket"
    )]
    pub wal_local_root: Option<PathBuf>,

    /// Base path on object storage.
    #[arg(long, global = true, default_value = "")]
    pub path: String,

    /// TLS configuration (defaults to plain HTTP if not specified).
    #[command(flatten)]
    pub tls: TlsConfig,

    /// IP address to listen on [default: ::, or 0.0.0.0 if IPv6 is unavailable]
    ///
    /// :: listens on both IPv4 and IPv6. Use 0.0.0.0 to listen on IPv4 only, or
    /// a specific address such as 127.0.0.1 or ::1 to listen on a single interface.
    #[arg(long, value_name = "IP")]
    pub bind_address: Option<IpAddr>,

    /// Port to listen on [default: 443 if HTTPS configured, otherwise 80 for HTTP]
    #[arg(long)]
    pub port: Option<u16>,

    /// Disable permissive CORS headers.
    ///
    /// By default, Lite sends CORS headers that allow browser-based clients
    /// on any origin to connect (e.g. the S2 console). Pass this flag to
    /// suppress those headers for stricter deployments where browser access
    /// should be denied at the HTTP layer.
    #[arg(long)]
    pub no_cors: bool,

    /// Do not serve the web dashboard at /dashboard.
    ///
    /// Can also be set via S2LITE_NO_DASHBOARD environment variable.
    #[arg(
        long,
        env = "S2LITE_NO_DASHBOARD",
        value_parser = clap::builder::FalseyValueParser::new()
    )]
    pub no_dashboard: bool,

    /// Path to a JSON file defining basins and streams to create at startup.
    ///
    /// Creates missing resources and updates existing configs to match the file,
    /// so it is safe to run on repeated restarts. Can also be set via
    /// S2LITE_INIT_FILE environment variable.
    #[arg(long, env = "S2LITE_INIT_FILE")]
    pub init_file: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<LiteCommand>,

    /// Maximum in-flight append metered bytes across all streams before admission blocks.
    #[arg(long, default_value = "128MiB")]
    pub append_inflight_bytes: ByteSize,

    /// Request, session, and shutdown timeout configuration.
    #[command(flatten)]
    pub timeouts: TimeoutConfig,
}

#[derive(Debug, Clone)]
enum StoreType {
    S3Bucket(String),
    LocalFileSystem(PathBuf),
    InMemory,
}

impl StoreType {
    fn info(&self) -> dashboard::StoreInfo {
        match self {
            StoreType::S3Bucket(bucket) => dashboard::StoreInfo::S3 {
                bucket: bucket.clone(),
            },
            StoreType::LocalFileSystem(root) => dashboard::StoreInfo::Local {
                root: root.display().to_string(),
            },
            StoreType::InMemory => dashboard::StoreInfo::Memory,
        }
    }

    fn default_flush_interval(&self) -> Duration {
        Duration::from_millis(match self {
            StoreType::S3Bucket(_) => 50,
            StoreType::LocalFileSystem(_) | StoreType::InMemory => 5,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerProtocol {
    Http,
    Https { self_signed: bool },
}

impl ServerProtocol {
    fn from_args(args: &LiteArgs) -> Self {
        if args.tls.tls_self {
            Self::Https { self_signed: true }
        } else if args.tls.tls_cert.is_some() {
            Self::Https { self_signed: false }
        } else {
            Self::Http
        }
    }

    fn describe(self) -> &'static str {
        match self {
            Self::Http => "none",
            Self::Https { self_signed: true } => "self_signed",
            Self::Https { self_signed: false } => "certificate",
        }
    }

    fn scheme(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https { .. } => "https",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https { .. } => 443,
        }
    }

    fn requires_ssl_no_verify(self) -> bool {
        matches!(self, Self::Https { self_signed: true })
    }
}

fn cli_endpoint(protocol: ServerProtocol, ip: IpAddr, port: u16) -> String {
    let scheme = protocol.scheme();
    // `localhost` only stands for the wildcards and the two canonical loopback
    // addresses. Any other loopback address (e.g. 127.0.0.2) must be printed as-is,
    // or the hint points at a different address than the one the server bound.
    let uses_localhost = ip.is_unspecified()
        || ip == IpAddr::V4(Ipv4Addr::LOCALHOST)
        || ip == IpAddr::V6(Ipv6Addr::LOCALHOST);
    if uses_localhost {
        format!("{scheme}://localhost:{port}")
    } else {
        // `SocketAddr` formatting brackets IPv6 addresses, e.g. `[2001:db8::1]:8080`.
        format!("{scheme}://{}", SocketAddr::new(ip, port))
    }
}

fn cli_env_hint(protocol: ServerProtocol, ip: IpAddr, port: u16, dashboard: bool) -> String {
    let endpoint = cli_endpoint(protocol, ip, port);
    let mut lines = vec![
        "copy/paste into a new terminal to point the S2 CLI at this server:".to_string(),
        format!("export S2_ACCOUNT_ENDPOINT={endpoint}"),
        format!("export S2_BASIN_ENDPOINT={endpoint}"),
        "export S2_ACCESS_TOKEN=ignored".to_string(),
    ];

    if protocol.requires_ssl_no_verify() {
        lines.push("export S2_SSL_NO_VERIFY=true".to_string());
    }

    if dashboard {
        lines.push(String::new());
        lines.push(format!("or use the dashboard at {endpoint}/dashboard"));
    }

    lines.join("\n")
}

/// The object stores and database settings that `args` selects.
struct Stores {
    store_type: StoreType,
    object_store: Arc<dyn object_store::ObjectStore>,
    wal_store_type: Option<StoreType>,
    wal_object_store: Option<Arc<dyn object_store::ObjectStore>>,
    db_settings: slatedb::Settings,
}

impl LiteArgs {
    /// Enforces mutually exclusive store flags even when split across parent and subcommand
    /// positions (clap does not check `conflicts_with` across global/subcommand boundaries).
    fn validate_store_args(&self) -> eyre::Result<()> {
        eyre::ensure!(
            !(self.bucket.is_some() && self.local_root.is_some()),
            "--bucket and --local-root cannot be used together"
        );
        eyre::ensure!(
            !(self.wal_bucket.is_some() && self.wal_local_root.is_some()),
            "--wal-bucket and --wal-local-root cannot be used together"
        );
        eyre::ensure!(
            (self.wal_bucket.is_none() && self.wal_local_root.is_none())
                || self.bucket.is_some()
                || self.local_root.is_some(),
            "--wal-bucket and --wal-local-root require --bucket or --local-root"
        );
        Ok(())
    }
}

impl Stores {
    async fn open(args: &LiteArgs) -> eyre::Result<Self> {
        args.validate_store_args()?;
        let store_type = if let Some(bucket) = args.bucket.as_deref() {
            StoreType::S3Bucket(parse_s3_bucket_only(bucket, "--bucket")?)
        } else if let Some(local_root) = args.local_root.clone() {
            StoreType::LocalFileSystem(local_root)
        } else {
            StoreType::InMemory
        };

        let object_store = init_object_store(&store_type, None).await?;
        let wal_store_type = if let Some(bucket) = args.wal_bucket.as_deref() {
            Some(StoreType::S3Bucket(parse_s3_bucket_only(
                bucket,
                "--wal-bucket",
            )?))
        } else {
            args.wal_local_root.clone().map(StoreType::LocalFileSystem)
        };
        let wal_object_store = match &wal_store_type {
            Some(wal_store_type) => {
                let s3_overrides = match wal_store_type {
                    StoreType::S3Bucket(_) => Some(S3Overrides::from_env(WAL_S3_OVERRIDE_PREFIX)?),
                    StoreType::LocalFileSystem(_) | StoreType::InMemory => None,
                };
                Some(init_object_store(wal_store_type, s3_overrides).await?)
            }
            None => None,
        };

        let db_settings = slatedb::Settings::from_env_with_default(
            "SL8_",
            slatedb::Settings {
                flush_interval: Some(
                    wal_store_type
                        .as_ref()
                        .unwrap_or(&store_type)
                        .default_flush_interval(),
                ),
                ..Default::default()
            },
        )?;

        Ok(Self {
            store_type,
            object_store,
            wal_store_type,
            wal_object_store,
            db_settings,
        })
    }
}

/// Where an export is read from when inspecting an archive offline.
#[derive(clap::Args, Debug, Clone)]
pub struct InspectArgs {
    /// S3 bucket (or `s3://<bucket>[/<prefix>]` URI) that holds the export.
    ///
    /// Uses the standard AWS configuration for the endpoint, region and credentials, with
    /// optional S2LITE_IMPORT_AWS_* overrides for the profile, endpoint, region and credentials
    /// (when S2LITE_IMPORT_AWS_PROFILE is set, ambient AWS_* variables can still apply to nested
    /// profile calls such as AssumeRole or container credentials).
    #[arg(
        long,
        group = "inspect_source",
        required_unless_present = "from_local_root"
    )]
    pub from_bucket: Option<String>,

    /// Root directory of an export copied to the local filesystem.
    #[arg(long, value_name = "DIR", group = "inspect_source")]
    pub from_local_root: Option<PathBuf>,

    /// Prefix of the exported basin, ending in `<basin>`.
    ///
    /// May be omitted if included in an `s3://<bucket>/<prefix>` URI passed to `--from-bucket`
    /// or if `--from-local-root` points directly at the exported basin directory.
    #[arg(long)]
    pub prefix: Option<String>,

    /// Export generation to inspect (`gen=<generation>`). Omit to inspect the newest generation
    /// found under `--prefix`.
    #[arg(long)]
    pub generation: Option<u64>,

    /// Require finished-export validation even if `status/gen=<gen>/delivered.json` is absent.
    ///
    /// When `status/gen=<gen>/delivered.json` is present, finished-export validation is enabled
    /// automatically and its per-lane object counts are verified against the bucket listing. Pass
    /// `--finished` for exports confirmed delivered out of band (or older v1 exports without
    /// `delivered.json`).
    #[arg(long, conflicts_with = "unconfirmed")]
    pub finished: bool,

    /// Treat the export as unconfirmed even if `status/gen=<gen>/delivered.json` is present.
    ///
    /// Useful for inspecting a partial copy of a delivered export.
    #[arg(long, conflicts_with = "finished")]
    pub unconfirmed: bool,

    /// Leave out the streams that were deleted along with their basin.
    ///
    /// A stream deleted on its own is never restored. A stream that was deleted only because
    /// its basin was is restored through the position it was sealed at, so that an export of a
    /// deleted basin restores what the basin held. With this flag those streams are left out
    /// as well.
    #[arg(long)]
    pub apply_basin_deletion: bool,

    /// Inspect only the named stream(s) (repeatable).
    #[arg(long = "stream", value_name = "STREAM")]
    pub streams: Vec<String>,

    /// Inspect only streams whose names start with one of these prefixes (repeatable).
    #[arg(long = "stream-prefix", value_name = "PREFIX")]
    pub stream_prefixes: Vec<String>,

    /// Include per-stream details in the JSON output (enabled automatically when `--stream` is
    /// set).
    #[arg(long)]
    pub include_streams: bool,

    /// Index files (`catalog/` and `checkpoints/`) to fetch and decode at once.
    #[arg(long, default_value_t = crate::backend::import::DEFAULT_DATA_CONCURRENCY)]
    pub concurrency: usize,
}

/// Where `s2 lite import` reads an export from.
#[derive(clap::Args, Debug, Clone)]
pub struct ImportArgs {
    /// S3 bucket (or `s3://<bucket>[/<prefix>]` URI) that holds the export.
    ///
    /// Uses the standard AWS configuration for the endpoint, region and credentials, with
    /// optional S2LITE_IMPORT_AWS_* overrides for the profile, endpoint, region and credentials
    /// (when S2LITE_IMPORT_AWS_PROFILE is set, ambient AWS_* variables can still apply to nested
    /// profile calls such as AssumeRole or container credentials).
    #[arg(
        long,
        group = "import_source",
        required_unless_present_any = ["from_local_root", "abort"]
    )]
    pub from_bucket: Option<String>,

    /// Root directory of an export copied to the local filesystem.
    #[arg(long, value_name = "DIR", group = "import_source")]
    pub from_local_root: Option<PathBuf>,

    /// Prefix of the exported basin, ending in `<basin>`.
    ///
    /// May be omitted if included in an `s3://<bucket>/<prefix>` URI passed to `--from-bucket`
    /// or if `--from-local-root` points directly at the exported basin directory.
    #[arg(long)]
    pub prefix: Option<String>,

    /// Export generation to import (`gen=<generation>`).
    ///
    /// May be omitted when the prefix holds a single generation; if multiple generations exist,
    /// pass `--generation` explicitly.
    #[arg(long)]
    pub generation: Option<u64>,

    /// Require finished-export validation even if `status/gen=<gen>/delivered.json` is absent.
    ///
    /// When `status/gen=<gen>/delivered.json` is present, finished-export validation is enabled
    /// automatically and its per-lane object counts are verified against the bucket listing. Pass
    /// `--finished` for exports confirmed delivered out of band (or older v1 exports without
    /// `delivered.json`).
    #[arg(long, conflicts_with = "unconfirmed")]
    pub finished: bool,

    /// Treat the export as unconfirmed even if `status/gen=<gen>/delivered.json` is present.
    ///
    /// Each stream is restored to the last position the files certify, and streams without one
    /// are skipped. Useful for salvaging a partial copy of a delivered export.
    #[arg(long, conflicts_with = "finished")]
    pub unconfirmed: bool,

    /// Leave out the streams that were deleted along with their basin.
    ///
    /// A stream deleted on its own is never restored. A stream that was deleted only because
    /// its basin was is restored through the position it was sealed at, so that an export of a
    /// deleted basin restores what the basin held. With this flag those streams are left out
    /// as well.
    #[arg(long)]
    pub apply_basin_deletion: bool,

    /// Name of the basin to create [default: the exported basin's name]
    #[arg(long)]
    pub basin: Option<s2_common::basin::BasinName>,

    /// Restore only the named stream(s) (repeatable).
    ///
    /// Only data files referenced by matching streams' checkpoints are downloaded.
    #[arg(long = "stream", value_name = "STREAM")]
    pub streams: Vec<String>,

    /// Restore only streams whose names start with one of these prefixes (repeatable).
    ///
    /// Only data files referenced by matching streams' checkpoints are downloaded.
    #[arg(long = "stream-prefix", value_name = "PREFIX")]
    pub stream_prefixes: Vec<String>,

    /// Data and index files to fetch and decode at once.
    #[arg(long, default_value_t = crate::backend::import::DEFAULT_DATA_CONCURRENCY)]
    pub concurrency: usize,

    /// Retention age for every restored stream, counted from the import, such as `7d`.
    ///
    /// The imported records expire this long after the import starts, and later appends this
    /// long after they are written. Without this flag the restored streams keep their records
    /// forever, whatever retention they were exported with: to retain less, reconfigure the
    /// stream and trim the imported records. Must be long enough for the import to finish.
    #[arg(long, value_name = "AGE", value_parser = humantime::parse_duration)]
    pub retention: Option<std::time::Duration>,

    /// Inspect and plan the import from `config/`, `catalog/`, and `checkpoints/` without
    /// downloading `data/` files or writing to a database.
    #[arg(long)]
    pub dry_run: bool,

    /// Clean up an incomplete import for `--basin` left by a crashed or killed run, without
    /// importing.
    #[arg(
        long,
        requires = "basin",
        conflicts_with_all = ["from_bucket", "from_local_root", "dry_run"]
    )]
    pub abort: bool,
}

#[derive(clap::Subcommand, Debug, Clone)]
pub enum LiteCommand {
    /// Create a basin from a bucket export, with the exported records at their original
    /// sequence numbers and timestamps.
    ///
    /// Writes to the database selected by --bucket or --local-root, which must not be in use
    /// by a running server and must not already hold the basin. Prints a JSON report of the
    /// position each stream was restored to.
    #[command(hide = true)]
    Import(ImportArgs),
}

/// Output of [`import`]: an actual restore report, a `--dry-run` inspect report, or an `--abort`
/// cleanup result.
#[derive(Debug, Clone)]
pub enum ImportCommandReport {
    Imported(crate::backend::import::ImportReport),
    DryRun(crate::backend::import::InspectReport),
    Aborted {
        basin: s2_common::basin::BasinName,
        cleaned: bool,
    },
}

fn dir_has_direct_file_with_ext(dir: &std::path::Path, ext: &str) -> bool {
    std::fs::read_dir(dir).is_ok_and(|mut entries| {
        entries.any(|entry| {
            entry.ok().is_some_and(|e| {
                let path = e.path();
                path.is_file() && path.extension().and_then(|s| s.to_str()) == Some(ext)
            })
        })
    })
}

fn gen_dirs(parent: &std::path::Path) -> impl Iterator<Item = PathBuf> {
    std::fs::read_dir(parent)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let is_gen = entry.file_name().to_str().is_some_and(|name| {
                name.strip_prefix("gen=")
                    .is_some_and(|rest| rest.parse::<u64>().is_ok())
            });
            let path = entry.path();
            (is_gen && path.is_dir()).then_some(path)
        })
}

/// Returns true only when `root` directly holds export objects at their expected depth
/// (`config/gen=<g>/*.json`, `status/gen=<g>/delivered.json`, or
/// `{catalog,checkpoints,data}/gen=<g>/lane=<lane>/*.parquet`), so an archive nested under an
/// export-shaped custom prefix (e.g. `config/gen=1/<basin>/...`) is not mistaken for a basin root.
fn local_root_is_basin_dir(root: &std::path::Path) -> bool {
    if gen_dirs(&root.join("config")).any(|gen_dir| dir_has_direct_file_with_ext(&gen_dir, "json"))
    {
        return true;
    }
    if gen_dirs(&root.join("status")).any(|gen_dir| gen_dir.join("delivered.json").is_file()) {
        return true;
    }
    ["catalog", "checkpoints", "data"].iter().any(|kind| {
        gen_dirs(&root.join(kind)).any(|gen_dir| {
            std::fs::read_dir(&gen_dir).is_ok_and(|mut lanes| {
                lanes.any(|lane| {
                    lane.ok().is_some_and(|entry| {
                        let is_lane = entry.file_name().to_str().is_some_and(|name| {
                            name.strip_prefix("lane=")
                                .is_some_and(|rest| !rest.is_empty())
                        });
                        let path = entry.path();
                        is_lane && path.is_dir() && dir_has_direct_file_with_ext(&path, "parquet")
                    })
                })
            })
        })
    })
}

fn no_generations_error(prefix: &str) -> eyre::Report {
    if prefix.trim_matches('/').is_empty() {
        eyre::eyre!("no export generations found")
    } else {
        eyre::eyre!(
            "no export generations found under prefix `{prefix}` (hint: --prefix must point to \
             the exported basin directory, `[<prefix>/]<basin>`)"
        )
    }
}

fn no_basin_config_error(prefix: &str) -> eyre::Report {
    if prefix.trim_matches('/').is_empty() {
        crate::backend::import::ImportError::NoBasinConfig.into()
    } else {
        eyre::eyre!(
            "the export has no basin configuration yet (hint: verify --prefix points to the \
             exported basin directory, `[<prefix>/]<basin>`)"
        )
    }
}

fn parse_s3_bucket_and_prefix(raw: &str, flag: &str) -> eyre::Result<(String, Option<String>)> {
    if let Some(rest) = raw
        .get(..5)
        .filter(|scheme| scheme.eq_ignore_ascii_case("s3://"))
        .map(|_| &raw[5..])
    {
        let (bucket, prefix) = match rest.split_once('/') {
            Some((bucket, prefix)) => (bucket, prefix.trim_matches('/')),
            None => (rest, ""),
        };
        eyre::ensure!(
            !bucket.is_empty(),
            "invalid S3 URI for {flag}: missing bucket name in `{raw}`"
        );
        let prefix = (!prefix.is_empty()).then(|| prefix.to_owned());
        return Ok((bucket.to_owned(), prefix));
    }
    if raw.contains("://") {
        eyre::bail!("{flag} expects a bucket name or `s3://<bucket>[/<prefix>]` URI, not `{raw}`");
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.contains('/') {
        eyre::bail!(
            "{flag} expects a bare bucket name or `s3://<bucket>[/<prefix>]` URI (got `{raw}`)"
        );
    }
    eyre::ensure!(!trimmed.is_empty(), "{flag} cannot be empty");
    Ok((trimmed.to_owned(), None))
}

fn parse_s3_bucket_only(raw: &str, flag: &str) -> eyre::Result<String> {
    let (bucket, prefix) = parse_s3_bucket_and_prefix(raw, flag)?;
    eyre::ensure!(
        prefix.is_none(),
        "{flag} does not accept a key prefix in `{raw}`; pass the prefix with --path instead"
    );
    Ok(bucket)
}

fn resolve_export_source(
    from_bucket: Option<String>,
    from_local_root: Option<PathBuf>,
    prefix: Option<String>,
) -> eyre::Result<(StoreType, String)> {
    match (from_bucket, from_local_root) {
        (Some(raw_bucket), _) => {
            let (bucket, uri_prefix) = parse_s3_bucket_and_prefix(&raw_bucket, "--from-bucket")?;
            let arg_prefix = prefix.filter(|p| !p.trim_matches('/').is_empty());
            let resolved_prefix = match (uri_prefix, arg_prefix) {
                (Some(_), Some(_)) => {
                    eyre::bail!(
                        "cannot specify a key prefix in both --from-bucket (`s3://...`) and \
                         --prefix"
                    );
                }
                (Some(p), None) | (None, Some(p)) => p,
                (None, None) => {
                    eyre::bail!(
                        "--prefix is required (e.g. `--prefix <basin>`, or pass \
                         `--from-bucket s3://<bucket>/[<prefix>/]<basin>`)"
                    );
                }
            };
            Ok((StoreType::S3Bucket(bucket), resolved_prefix))
        }
        (None, Some(root)) => {
            if !root.is_dir() {
                eyre::bail!("{} is not a directory", root.display());
            }
            let arg_prefix = prefix.filter(|p| !p.trim_matches('/').is_empty());
            let resolved_prefix = match arg_prefix {
                Some(p) => p,
                None if local_root_is_basin_dir(&root) => String::new(),
                None => {
                    eyre::bail!(
                        "--prefix is required (e.g. `--prefix <basin>`, or point \
                         --from-local-root at the exported basin directory)"
                    );
                }
            };
            Ok((StoreType::LocalFileSystem(root), resolved_prefix))
        }
        (None, None) => unreachable!("clap requires a source"),
    }
}

async fn open_export_source(
    source_type: &StoreType,
) -> eyre::Result<Arc<dyn object_store::ObjectStore>> {
    let source_overrides = match source_type {
        StoreType::S3Bucket(_) => Some(S3Overrides::from_env(IMPORT_S3_OVERRIDE_PREFIX)?),
        StoreType::LocalFileSystem(_) | StoreType::InMemory => None,
    };
    init_object_store(source_type, source_overrides).await
}

/// Inspects an export generation offline without reading `data/` bytes or opening a database.
/// Prints the report to stdout as JSON.
pub async fn inspect(
    args: InspectArgs,
    progress: std::sync::Arc<crate::backend::import::ImportProgress>,
) -> eyre::Result<crate::backend::import::InspectReport> {
    use crate::backend::import::{CatalogMode, ImportError, InspectOptions, StreamFilter};

    let (source_type, prefix) =
        resolve_export_source(args.from_bucket, args.from_local_root, args.prefix)?;
    let source = open_export_source(&source_type).await?;
    let (generation, available_generations) = match args.generation {
        Some(generation) => (generation, Vec::new()),
        None => {
            let generations =
                crate::backend::import::list_generations(source.as_ref(), &prefix).await?;
            let Some(&latest) = generations.last() else {
                return Err(no_generations_error(&prefix));
            };
            (latest, generations)
        }
    };

    let include_streams = args.include_streams || !args.streams.is_empty();
    let options = InspectOptions {
        mode: if args.finished {
            Some(CatalogMode::Finished)
        } else if args.unconfirmed {
            Some(CatalogMode::Unconfirmed)
        } else {
            None
        },
        stream_filter: StreamFilter {
            names: args.streams.into_iter().collect(),
            prefixes: args.stream_prefixes,
        },
        apply_basin_deletion: args.apply_basin_deletion,
        include_streams,
        concurrency: args.concurrency,
        progress,
    };
    let result =
        crate::backend::import::inspect(source.as_ref(), &prefix, generation, options).await;
    let mut report = match result {
        Ok(report) => report,
        Err(ImportError::NoBasinConfig) => return Err(no_basin_config_error(&prefix)),
        Err(err) => return Err(err.into()),
    };
    report.available_generations = available_generations;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(report)
}

async fn resolve_import_generation(
    source: &dyn object_store::ObjectStore,
    prefix: &str,
    requested: Option<u64>,
) -> eyre::Result<u64> {
    if let Some(generation) = requested {
        return Ok(generation);
    }
    let generations = crate::backend::import::list_generations(source, prefix).await?;
    match generations.as_slice() {
        [] => Err(no_generations_error(prefix)),
        [only] => Ok(*only),
        many => {
            let list = many
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            eyre::bail!(
                "multiple export generations found under prefix `{prefix}`: [{list}]; \
                 pass --generation <gen> to choose one"
            );
        }
    }
}

/// Imports an export into the database that `args` selects, then closes it.
///
/// `progress` is updated as the import runs. Prints the report to stdout as JSON.
pub async fn import(
    args: LiteArgs,
    import: ImportArgs,
    progress: std::sync::Arc<crate::backend::import::ImportProgress>,
) -> eyre::Result<ImportCommandReport> {
    use crate::backend::import::{CatalogMode, ImportError, ImportOptions, StreamFilter};

    if import.abort {
        let basin = import
            .basin
            .ok_or_else(|| eyre::eyre!("--basin is required with --abort"))?;
        let Stores {
            store_type,
            object_store,
            wal_object_store,
            db_settings,
            ..
        } = Stores::open(&args).await?;
        if matches!(store_type, StoreType::InMemory) {
            eyre::bail!("import --abort needs a database: pass --bucket or --local-root");
        }
        let mut builder = slatedb::Db::builder(args.path, object_store).with_settings(db_settings);
        if let Some(wal_object_store) = wal_object_store {
            builder = builder.with_wal_object_store(wal_object_store);
        }
        let db = builder.build().await?;
        let result = crate::backend::import::abort_import(&db, &basin).await;
        let close_result = db.close().await;
        let cleaned = match result {
            Ok(cleaned) => {
                close_result?;
                cleaned
            }
            Err(err) => return Err(err.into()),
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "basin": basin,
                "cleaned": cleaned,
            }))?
        );
        return Ok(ImportCommandReport::Aborted { basin, cleaned });
    }

    if let Some(age) = import.retention {
        s2_common::config::RetentionPolicy::Age(age)
            .validate()
            .map_err(|e| eyre::eyre!("invalid --retention: {e}"))?;
    }

    let (source_type, prefix) = resolve_export_source(
        import.from_bucket.clone(),
        import.from_local_root.clone(),
        import.prefix.clone(),
    )?;

    if import.dry_run {
        args.validate_store_args()?;
        let source = open_export_source(&source_type).await?;
        let generation =
            resolve_import_generation(source.as_ref(), &prefix, import.generation).await?;
        let report = inspect(
            InspectArgs {
                from_bucket: import.from_bucket,
                from_local_root: import.from_local_root,
                prefix: import.prefix,
                generation: Some(generation),
                finished: import.finished,
                unconfirmed: import.unconfirmed,
                apply_basin_deletion: import.apply_basin_deletion,
                streams: import.streams,
                stream_prefixes: import.stream_prefixes,
                include_streams: false,
                concurrency: import.concurrency,
            },
            progress,
        )
        .await?;
        return Ok(ImportCommandReport::DryRun(report));
    }

    let Stores {
        store_type,
        object_store,
        wal_object_store,
        db_settings,
        ..
    } = Stores::open(&args).await?;
    if matches!(store_type, StoreType::InMemory) {
        eyre::bail!("import needs a database to write to: pass --bucket or --local-root");
    }
    let source = open_export_source(&source_type).await?;
    let generation = resolve_import_generation(source.as_ref(), &prefix, import.generation).await?;

    let mut builder = slatedb::Db::builder(args.path, object_store).with_settings(db_settings);
    if let Some(wal_object_store) = wal_object_store {
        builder = builder.with_wal_object_store(wal_object_store);
    }
    let db = builder.build().await?;
    let cancel = tokio_util::sync::CancellationToken::new();
    let signal_task = tokio::spawn(import_interrupt_signal(cancel.clone()));
    let options = ImportOptions {
        mode: if import.finished {
            Some(CatalogMode::Finished)
        } else if import.unconfirmed {
            Some(CatalogMode::Unconfirmed)
        } else {
            None
        },
        basin: import.basin,
        stream_filter: StreamFilter {
            names: import.streams.into_iter().collect(),
            prefixes: import.stream_prefixes,
        },
        apply_basin_deletion: import.apply_basin_deletion,
        data_concurrency: import.concurrency,
        retention: import.retention,
        progress,
        cancel,
    };
    let result =
        crate::backend::import::import(&db, source.as_ref(), &prefix, generation, options).await;
    signal_task.abort();
    let close_result = db.close().await;
    let report = match result {
        Ok(report) => {
            close_result?;
            report
        }
        Err(ImportError::NoBasinConfig) => return Err(no_basin_config_error(&prefix)),
        Err(err) => return Err(err.into()),
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(ImportCommandReport::Imported(report))
}

/// How [`run`] exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownOutcome {
    /// Drained HTTP requests and closed SlateDB cleanly.
    Graceful,
    /// Interrupted a second time; aborted HTTP serving or skipped waiting for
    /// SlateDB close. CLI entry points can call [`std::process::exit`] with
    /// `exit_code` before Tokio runtime teardown so stalled blocking I/O does
    /// not block exit.
    Forced { exit_code: i32 },
}

pub async fn run(args: LiteArgs) -> eyre::Result<ShutdownOutcome> {
    info!(?args);

    let protocol = ServerProtocol::from_args(&args);
    let port = args.port.unwrap_or_else(|| protocol.default_port());

    // Bind before opening the database, which fences out any other instance
    // using the same store, so that a bad address or a port already in use fails
    // first. Connections are only accepted once the server is ready to serve.
    let socket = BoundSocket::bind(args.bind_address, port)?;
    let addr = socket.addr;
    let cli_hint = cli_env_hint(protocol, addr.ip(), port, !args.no_dashboard);

    let Stores {
        store_type,
        object_store,
        wal_store_type,
        wal_object_store,
        db_settings,
    } = Stores::open(&args).await?;

    let manifest_poll_interval = db_settings.manifest_poll_interval;

    let server_info = dashboard::ServerInfo {
        version: env!("CARGO_PKG_VERSION"),
        started_at: jiff::Timestamp::now().to_string(),
        store: store_type.info(),
        wal: wal_store_type.as_ref().map(StoreType::info),
        path: args.path.clone(),
        flush_interval_ms: db_settings
            .flush_interval
            .map(|d| d.as_millis().try_into().unwrap_or(u64::MAX)),
        tls: protocol.describe(),
        bind_address: addr.ip(),
        port,
        cors: !args.no_cors,
        init_file: args.init_file.as_ref().map(|p| p.display().to_string()),
        append_inflight_bytes: args.append_inflight_bytes.as_u64(),
    };

    let mut builder = slatedb::Db::builder(args.path, object_store).with_settings(db_settings);
    if let Some(wal_object_store) = wal_object_store {
        info!(store = ?wal_store_type, "using dedicated WAL object store");
        builder = builder.with_wal_object_store(wal_object_store);
    }
    let db = builder.build().await?;

    info!(
        ?manifest_poll_interval,
        "sleeping to ensure prior instance fenced out"
    );

    tokio::time::sleep(manifest_poll_interval).await;

    info!(%args.append_inflight_bytes, "starting backend");
    let backend = Backend::new(db, args.append_inflight_bytes);
    let shutdown_backend = backend.clone();
    crate::backend::bgtasks::spawn(&backend);

    if let Some(init_file) = &args.init_file {
        let spec = init::load(init_file)?;
        init::apply(&backend, spec).await?;
    }

    let mut app = handlers::router(args.timeouts.handler_timeouts());
    if !args.no_dashboard {
        app = app.merge(dashboard::router(&server_info));
    }
    let mut app = app
        .with_state(backend)
        .layer(axum::middleware::from_fn(crate::http_trace::trace_request))
        .layer(SetSensitiveRequestHeadersLayer::new([
            AUTHORIZATION,
            S2_ENCRYPTION_KEY_HEADER.clone(),
        ]));

    if !args.no_cors {
        app = app.layer(CorsLayer::very_permissive());
    }

    let rustls_config = match (
        args.tls.tls_self,
        args.tls.tls_cert.clone(),
        args.tls.tls_key.clone(),
    ) {
        (false, Some(cert_path), Some(key_path)) => {
            info!(
                %addr,
                ?cert_path,
                "starting https server with provided certificate"
            );
            let cert_pem = tokio::fs::read(&cert_path).await?;
            let key_pem = tokio::fs::read(&key_path).await?;
            let certs = CertificateDer::pem_slice_iter(&cert_pem).collect::<Result<Vec<_>, _>>()?;
            let key = private_key_from_pem(&key_pem)?;
            Some(build_tls13_server_config(certs, key)?)
        }
        (true, None, None) => {
            info!(
                %addr,
                "starting https server with self-signed certificate, clients will need to use --insecure"
            );
            let rcgen::CertifiedKey { cert, signing_key } = rcgen::generate_simple_self_signed([
                "localhost".to_string(),
                "127.0.0.1".to_string(),
                "::1".to_string(),
            ])?;
            Some(build_tls13_server_config(
                vec![cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der())),
            )?)
        }
        (false, None, None) => {
            info!(%addr, "starting plain http server");
            None
        }
        _ => {
            // This shouldn't happen due to clap validation...
            return Err(eyre::eyre!("Invalid TLS configuration"));
        }
    };

    let listener = socket.listen()?;
    let server = axum_server::from_tcp(listener)?;
    let server_handle = axum_server::Handle::new();
    let shutdown_timeout = args.timeouts.shutdown_timeout.get();
    let mut signals = InterruptSignals::new();
    let mut graceful_started = false;

    info!("{}", cli_hint);
    let tcp_config = tcp_config_acceptor();
    let serve_fut = async {
        match rustls_config {
            Some(rustls_config) => {
                let acceptor = RustlsAcceptor::new(rustls_config)
                    .handshake_timeout(TLS_HANDSHAKE_TIMEOUT)
                    .acceptor(tcp_config);
                configure_server(server.acceptor(acceptor), server_handle.clone())
                    .serve(app.into_make_service())
                    .await
            }
            None => {
                configure_server(server.acceptor(tcp_config), server_handle.clone())
                    .serve(app.into_make_service())
                    .await
            }
        }
    };
    tokio::pin!(serve_fut);

    let forced_exit = loop {
        tokio::select! {
            biased;
            res = &mut serve_fut => {
                res?;
                break None;
            }
            kind = signals.recv() => {
                if !graceful_started {
                    graceful_started = true;
                    info!(
                        ?shutdown_timeout,
                        "starting graceful shutdown (send another interrupt to force)"
                    );
                    server_handle.graceful_shutdown(shutdown_timeout);
                } else {
                    warn!("second interrupt received; forcing immediate shutdown");
                    server_handle.shutdown();
                    break Some(kind.exit_code());
                }
            }
        }
    };

    if let Some(exit_code) = forced_exit {
        return Ok(ShutdownOutcome::Forced { exit_code });
    }

    info!("http server stopped; closing SlateDB");
    let close_started = Instant::now();
    tokio::select! {
        biased;
        res = shutdown_backend.close() => {
            res.map_err(|error| eyre::eyre!("SlateDB close: {error}"))?;
            info!(
                elapsed_ms = close_started.elapsed().as_millis(),
                "SlateDB closed"
            );
            Ok(ShutdownOutcome::Graceful)
        }
        kind = signals.recv() => {
            warn!("second interrupt received while closing SlateDB; exiting immediately");
            Ok(ShutdownOutcome::Forced {
                exit_code: kind.exit_code(),
            })
        }
    }
}

async fn init_object_store(
    store_type: &StoreType,
    s3_overrides: Option<S3Overrides>,
) -> eyre::Result<Arc<dyn object_store::ObjectStore>> {
    let store: Arc<dyn object_store::ObjectStore> = match store_type {
        StoreType::S3Bucket(bucket) => {
            info!(bucket, "using s3 object store");
            let profile = s3_overrides.as_ref().and_then(|o| o.profile.as_deref());
            let mut builder = s3_builder(profile).await;
            if let Some(overrides) = s3_overrides {
                builder = overrides.apply(builder);
            }
            Arc::new(builder.with_bucket_name(bucket).build()?)
        }
        StoreType::LocalFileSystem(local_root) => {
            std::fs::create_dir_all(local_root)?;
            info!(
                root = %local_root.display(),
                "using local filesystem object store"
            );
            Arc::new(
                // Match the durability contract of remote object stores: an
                // acknowledged SlateDB write must survive a host crash.
                object_store::local::LocalFileSystem::new_with_prefix(local_root)?.with_fsync(true),
            )
        }
        StoreType::InMemory => {
            info!("using in-memory object store");
            Arc::new(object_store::memory::InMemory::new())
        }
    };
    Ok(store)
}

fn is_http_endpoint(endpoint: &str) -> bool {
    endpoint
        .get(..7)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"))
}

// Both buckets start with the same AWS configuration and credential chain unless a distinct
// override profile is supplied.
async fn s3_builder(profile: Option<&str>) -> object_store::aws::AmazonS3Builder {
    match profile {
        Some(profile) => s3_builder_for_profile(profile, None).await,
        None => {
            let builder = object_store::aws::AmazonS3Builder::from_env();
            // Override `retry_config` so `AWS_RETRY_MODE=legacy` or `retry_mode = legacy` in
            // `~/.aws/config` does not panic inside `aws_config` (S3 retries are owned by
            // `object_store`).
            let aws_config = aws_config::defaults(aws_config::BehaviorVersion::latest())
                .retry_config(aws_config::retry::RetryConfig::standard())
                .load()
                .await;

            let static_credentials = match (
                std::env::var_os("AWS_ACCESS_KEY_ID").and_then(|s| s.into_string().ok()),
                std::env::var_os("AWS_SECRET_ACCESS_KEY").and_then(|s| s.into_string().ok()),
            ) {
                (Some(key_id), Some(secret_key)) => {
                    let token =
                        std::env::var_os("AWS_SESSION_TOKEN").and_then(|s| s.into_string().ok());
                    Some(object_store::aws::AwsCredential {
                        key_id,
                        secret_key,
                        token,
                    })
                }
                _ => None,
            };
            apply_aws_config(builder, &aws_config, static_credentials)
        }
    }
}

/// Builds an S3 client from a named AWS profile for its credentials, region, and S3/global
/// `endpoint_url`, ignoring ambient `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
/// `AWS_SESSION_TOKEN`, `AWS_REGION`, `AWS_DEFAULT_REGION`, `AWS_ENDPOINT_URL`, and
/// `AWS_ENDPOINT_URL_S3` on the S3 client itself.
///
/// Ambient `AWS_*` variables (such as `AWS_ENDPOINT_URL_STS` or `AWS_CONTAINER_CREDENTIALS_*`)
/// can still apply to nested AWS SDK calls performed by the profile (for example `AssumeRole`
/// or `credential_source = EcsContainer`).
#[allow(deprecated)]
async fn s3_builder_for_profile(
    profile: &str,
    profile_files: Option<aws_config::profile::profile_file::ProfileFiles>,
) -> object_store::aws::AmazonS3Builder {
    use aws_config::meta::region::ProvideRegion as _;

    let build_region_provider = || {
        let mut builder =
            aws_config::profile::ProfileFileRegionProvider::builder().profile_name(profile);
        if let Some(files) = profile_files.clone() {
            builder = builder.profile_files(files);
        }
        builder.build()
    };
    let region = build_region_provider().region().await;

    let provider_config = aws_config::provider_config::ProviderConfig::without_region()
        .with_behavior_version(Some(aws_config::BehaviorVersion::latest()))
        .with_region(region.clone());
    let mut creds_builder = aws_config::profile::ProfileFileCredentialsProvider::builder()
        .configure(&provider_config)
        .profile_name(profile);
    if let Some(files) = profile_files.clone() {
        creds_builder = creds_builder.profile_files(files);
    }
    let credentials_provider =
        aws_credential_types::provider::SharedCredentialsProvider::new(creds_builder.build());

    // Resolve the profile's S3/global `endpoint_url` via AWS's official profile parser.
    // Using an env key containing `=` guarantees `EnvConfigValue` never matches ambient
    // `AWS_ENDPOINT_URL` or `AWS_ENDPOINT_URL_S3`, while still reading `[services]` S3
    // `endpoint_url` and profile-level `endpoint_url` from the selected profile.
    // Override `retry_config` so `AWS_RETRY_MODE=legacy` or `retry_mode = legacy` in
    // `~/.aws/config` does not panic inside `aws_config`.
    let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest())
        .retry_config(aws_config::retry::RetryConfig::standard())
        .profile_name(profile)
        .region(build_region_provider())
        .credentials_provider(credentials_provider.clone());
    if let Some(files) = profile_files {
        loader = loader.profile_files(files);
    }
    let sdk_config = loader.load().await;
    let endpoint_key = aws_types::service_config::ServiceConfigKey::builder()
        .service_id("s3")
        .profile("endpoint_url")
        .env("=")
        .build()
        .expect("ServiceConfigKey fields are all set");
    let endpoint = sdk_config
        .service_config()
        .and_then(|cfg| cfg.load_config(endpoint_key));

    let mut builder = object_store::aws::AmazonS3Builder::new();
    if let Some(endpoint) = endpoint {
        if is_http_endpoint(&endpoint) {
            builder = builder.with_allow_http(true);
        }
        builder = builder.with_endpoint(endpoint);
    }
    if let Some(region) = region {
        info!(profile, region = region.as_ref());
        builder = builder.with_region(region.to_string());
    }
    info!(profile, "using profile credentials provider");
    builder.with_credentials(Arc::new(S3CredentialProvider {
        aws: credentials_provider,
        cache: tokio::sync::Mutex::new(None),
    }))
}

fn apply_aws_config(
    mut builder: object_store::aws::AmazonS3Builder,
    aws_config: &aws_config::SdkConfig,
    static_credentials: Option<object_store::aws::AwsCredential>,
) -> object_store::aws::AmazonS3Builder {
    // Respect `object_store`'s endpoint precedence (`AWS_ENDPOINT_URL_S3` >
    // `AWS_ENDPOINT_URL` / `AWS_ENDPOINT`) and fall back to the endpoint from
    // `aws-config` (e.g., `endpoint_url` in `~/.aws/config`).
    let endpoint = if let Some(endpoint) = builder
        .get_config_value(&object_store::aws::AmazonS3ConfigKey::S3Endpoint)
        .or_else(|| builder.get_config_value(&object_store::aws::AmazonS3ConfigKey::Endpoint))
    {
        Some(endpoint)
    } else if let Some(endpoint) = aws_config.endpoint_url() {
        builder = builder.with_endpoint(endpoint);
        Some(endpoint.to_owned())
    } else {
        None
    };
    if let Some(endpoint) = endpoint
        && is_http_endpoint(&endpoint)
    {
        builder = builder.with_allow_http(true);
    }

    if let Some(region) = aws_config.region() {
        info!(region = region.as_ref());
        builder = builder.with_region(region.to_string());
    }

    if let Some(credentials) = static_credentials {
        info!(key_id = %credentials.key_id, "using static credentials from env vars");
        builder = builder.with_credentials(Arc::new(object_store::StaticCredentialProvider::new(
            credentials,
        )));
    } else if let Some(credentials_provider) = aws_config.credentials_provider() {
        info!("using aws-config credentials provider");
        builder = builder.with_credentials(Arc::new(S3CredentialProvider {
            aws: credentials_provider.clone(),
            cache: tokio::sync::Mutex::new(None),
        }));
    }

    builder
}

const WAL_S3_OVERRIDE_PREFIX: &str = "S2LITE_WAL_AWS_";
const IMPORT_S3_OVERRIDE_PREFIX: &str = "S2LITE_IMPORT_AWS_";

// Keep credentials out of LiteArgs and its startup Debug log. Only supplied
// fields override the shared AWS configuration; credentials are replaced as a set.
struct S3Overrides {
    profile: Option<String>,
    endpoint: Option<String>,
    region: Option<String>,
    access_key_id: Option<String>,
    secret_access_key: Option<String>,
    session_token: Option<String>,
}

impl S3Overrides {
    fn from_env(prefix: &str) -> eyre::Result<Self> {
        Self::from_getter(prefix, |name| match std::env::var(name) {
            Ok(value) => Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                Err(eyre::eyre!("{name} must contain valid UTF-8"))
            }
        })
    }

    fn from_getter(
        prefix: &str,
        get: impl Fn(&str) -> eyre::Result<Option<String>>,
    ) -> eyre::Result<Self> {
        let key_var = format!("{prefix}ACCESS_KEY_ID");
        let secret_var = format!("{prefix}SECRET_ACCESS_KEY");
        let token_var = format!("{prefix}SESSION_TOKEN");
        let config = Self {
            profile: get(&format!("{prefix}PROFILE"))?,
            endpoint: get(&format!("{prefix}ENDPOINT_URL_S3"))?,
            region: get(&format!("{prefix}REGION"))?,
            access_key_id: get(&key_var)?,
            secret_access_key: get(&secret_var)?,
            session_token: get(&token_var)?,
        };
        eyre::ensure!(
            config.access_key_id.is_some() == config.secret_access_key.is_some(),
            "{key_var} and {secret_var} must be set together"
        );
        eyre::ensure!(
            config.session_token.is_none() || config.access_key_id.is_some(),
            "{token_var} requires {key_var} and {secret_var}"
        );
        Ok(config)
    }

    fn apply(
        self,
        mut builder: object_store::aws::AmazonS3Builder,
    ) -> object_store::aws::AmazonS3Builder {
        if let Some(endpoint) = &self.endpoint {
            // Override the S3-specific endpoint inherited from the main store.
            builder = builder
                .with_allow_http(is_http_endpoint(endpoint))
                .with_config(object_store::aws::AmazonS3ConfigKey::S3Endpoint, endpoint);
        }
        if let Some(region) = self.region {
            builder = builder.with_region(region);
        }
        if let (Some(key_id), Some(secret_key)) = (self.access_key_id, self.secret_access_key) {
            builder = builder.with_credentials(Arc::new(
                object_store::StaticCredentialProvider::new(object_store::aws::AwsCredential {
                    key_id,
                    secret_key,
                    token: self.session_token,
                }),
            ));
        }
        builder
    }
}

/// A TCP socket bound to the server address but not yet listening.
///
/// Until [`BoundSocket::listen`] is called, the kernel does not accept
/// connections for it (Linux refuses them).
#[derive(Debug)]
struct BoundSocket {
    socket: Socket,
    addr: SocketAddr,
}

impl BoundSocket {
    /// Binds `bind_address`, or `::` if not specified, falling back to
    /// `0.0.0.0` when IPv6 is unavailable.
    fn bind(bind_address: Option<IpAddr>, port: u16) -> eyre::Result<Self> {
        let (ip, socket) = match bind_address {
            // An IPv4-mapped address such as `::ffff:127.0.0.1` cannot be bound by
            // an IPv6-only socket (Linux returns EINVAL), so bind it as IPv4.
            Some(ip) => {
                let ip = ip.to_canonical();
                (ip, new_socket(ip))
            }
            None => {
                let ip = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
                match new_socket(ip) {
                    Ok(socket) => (ip, Ok(socket)),
                    Err(error) => {
                        warn!(%error, "IPv6 is unavailable, listening on IPv4 only");
                        let ip = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
                        (ip, new_socket(ip))
                    }
                }
            }
        };
        let addr = SocketAddr::new(ip, port);
        socket
            .and_then(|socket| {
                socket.bind(&addr.into())?;
                Ok(Self { socket, addr })
            })
            .map_err(|error| listen_error(addr, error))
    }

    fn listen(self) -> eyre::Result<std::net::TcpListener> {
        let Self { socket, addr } = self;
        socket
            .listen(1024)
            .map_err(|error| listen_error(addr, error))?;
        Ok(socket.into())
    }
}

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

fn private_key_from_pem(key_pem: &[u8]) -> eyre::Result<PrivateKeyDer<'static>> {
    // Match `axum_server::tls_rustls::RustlsConfig::from_pem_file`: scan the full file so a
    // trailing/preceding bad PEM block does not shadow a valid key, while rejecting files with
    // zero or multiple keys.
    let mut key_result: Option<eyre::Result<PrivateKeyDer<'static>>> = None;
    for item in PrivateKeyDer::pem_slice_iter(key_pem) {
        match (&key_result, item) {
            (Some(Ok(_)), Ok(_)) => {
                eyre::bail!("private key file contains multiple keys (must contain exactly one)");
            }
            (Some(Ok(_)), Err(_)) => {}
            (_, Ok(key)) => key_result = Some(Ok(key)),
            (_, Err(err)) => key_result = Some(Err(err.into())),
        }
    }
    key_result.unwrap_or_else(|| eyre::bail!("private key file contained no keys"))
}

fn build_tls13_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> eyre::Result<RustlsConfig> {
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(RustlsConfig::from_config(Arc::new(config)))
}

const FIRST_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
// Hyper also reuses `header_read_timeout` as the idle timeout between HTTP/1.1
// keep-alive requests, so keep it generous enough for connection pooling.
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
// Fixed HTTP/2 receive windows instead of hyper's `adaptive_window(true)`:
// adaptive mode resets both windows to 64 KiB initially (adding multi-RTT
// cold-start penalties on 1 MiB appends), backs off BDP probing up to 25.6s on
// pooled connections mixing small requests with streaming appends, and still
// grows irreversibly up to 16 MiB anyway. Fixed 4 MiB stream / 16 MiB
// connection windows fit full 1 MiB / 2.5 MiB append batches in 1 RTT and
// sustain 100 MiB/s same-region appends with ample RTT headroom while keeping
// the same 16 MiB worst-case per-connection receive buffer cap under storage
// backpressure (`h2` allocates lazily, so idle connections don't reserve window
// RAM).
const HTTP2_INITIAL_STREAM_WINDOW_SIZE: u32 = 4 * 1024 * 1024;
const HTTP2_INITIAL_CONNECTION_WINDOW_SIZE: u32 = 16 * 1024 * 1024;
// Above hyper's 400 KiB server default so 1 MiB catchup `ReadBatch`es do not
// stall mid-batch.
const HTTP2_MAX_SEND_BUF_SIZE: usize = 2 * 1024 * 1024;
const HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(20);
const HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(30);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
const TCP_KEEPALIVE_RETRIES: u32 = 4;

fn tcp_config_acceptor() -> TcpConfigAcceptor {
    TcpConfigAcceptor::new(
        TcpSocketConfig::new().nodelay(true).keepalive(
            TcpKeepaliveConfig::new()
                .time(TCP_KEEPALIVE_TIME)
                .interval(TCP_KEEPALIVE_INTERVAL)
                .retries(TCP_KEEPALIVE_RETRIES),
        ),
    )
}

fn configure_server<Acc>(
    server: axum_server::Server<SocketAddr, Acc>,
    handle: axum_server::Handle<SocketAddr>,
) -> axum_server::Server<SocketAddr, Acc> {
    let mut server = server
        .handle(handle)
        .first_request_timeout(FIRST_REQUEST_TIMEOUT)
        .accept_error_handler(|remote_addr, error| match remote_addr {
            Some(remote_addr) => debug!(%remote_addr, %error, "failed to accept connection"),
            None => warn!(%error, "failed to accept connection on listener"),
        });
    server
        .http_builder()
        .http1()
        .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT);
    server
        .http_builder()
        .http2()
        .initial_stream_window_size(HTTP2_INITIAL_STREAM_WINDOW_SIZE)
        .initial_connection_window_size(HTTP2_INITIAL_CONNECTION_WINDOW_SIZE)
        .max_send_buf_size(HTTP2_MAX_SEND_BUF_SIZE)
        .keep_alive_interval(HTTP2_KEEP_ALIVE_INTERVAL)
        .keep_alive_timeout(HTTP2_KEEP_ALIVE_TIMEOUT);
    server
}

/// Creates a TCP socket for `ip`.
///
/// For `::`, `IPV6_V6ONLY` is cleared so the socket also accepts IPv4
/// connections regardless of the platform default (such as Linux's
/// `net.ipv6.bindv6only` sysctl).
fn new_socket(ip: IpAddr) -> io::Result<Socket> {
    let domain = if ip.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if ip.is_ipv6() {
        socket.set_only_v6(!ip.is_unspecified())?;
    }
    // Matches what tokio and std do when binding listeners on Unix.
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    Ok(socket)
}

// The CLI only prints the outermost error, so include the OS error: "address
// in use" vs. "cannot assign address" matters to the user.
fn listen_error(addr: SocketAddr, error: io::Error) -> eyre::Report {
    eyre::eyre!("failed to listen on {addr}: {error}")
}

#[derive(Clone, Copy)]
enum InterruptKind {
    CtrlC,
    #[cfg(unix)]
    Terminate,
}

impl InterruptKind {
    const fn exit_code(self) -> i32 {
        match self {
            Self::CtrlC => 130,
            #[cfg(unix)]
            Self::Terminate => 143,
        }
    }
}

struct InterruptSignals {
    #[cfg(unix)]
    sigint: tokio::signal::unix::Signal,
    #[cfg(unix)]
    sigterm: tokio::signal::unix::Signal,
}

impl InterruptSignals {
    fn new() -> Self {
        #[cfg(unix)]
        {
            Self {
                sigint: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                    .expect("SIGINT"),
                sigterm: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("SIGTERM"),
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    async fn recv(&mut self) -> InterruptKind {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = self.sigint.recv() => {
                    info!("received Ctrl+C");
                    InterruptKind::CtrlC
                }
                _ = self.sigterm.recv() => {
                    info!("received SIGTERM");
                    InterruptKind::Terminate
                }
            }
        }
        #[cfg(not(unix))]
        {
            tokio::signal::ctrl_c().await.expect("ctrl-c");
            info!("received Ctrl+C");
            InterruptKind::CtrlC
        }
    }
}

async fn import_interrupt_signal(cancel: tokio_util::sync::CancellationToken) {
    let mut signals = InterruptSignals::new();
    signals.recv().await;
    tracing::warn!(
        "interrupt received; rolling back incomplete import (press Ctrl+C again to exit immediately)"
    );
    cancel.cancel();
    let second = signals.recv().await;
    tracing::warn!(
        "second interrupt received; exiting immediately (clean up with `s2 lite import --abort` \
         or by re-running import)"
    );
    std::process::exit(second.exit_code());
}

#[derive(Debug)]
struct CachedCredential {
    credential: Arc<object_store::aws::AwsCredential>,
    expiry: Option<SystemTime>,
}

impl CachedCredential {
    fn is_valid(&self) -> bool {
        self.expiry
            .is_none_or(|exp| exp > SystemTime::now() + Duration::from_secs(60))
    }
}

#[derive(Debug)]
struct S3CredentialProvider {
    aws: aws_credential_types::provider::SharedCredentialsProvider,
    cache: tokio::sync::Mutex<Option<CachedCredential>>,
}

#[async_trait::async_trait]
impl object_store::CredentialProvider for S3CredentialProvider {
    type Credential = object_store::aws::AwsCredential;

    async fn get_credential(&self) -> object_store::Result<Arc<object_store::aws::AwsCredential>> {
        let mut cached = self.cache.lock().await;
        if let Some(cached) = cached.as_ref().filter(|c| c.is_valid()) {
            return Ok(cached.credential.clone());
        }

        use aws_credential_types::provider::ProvideCredentials as _;

        let start = Instant::now();
        let creds =
            self.aws
                .provide_credentials()
                .await
                .map_err(|e| object_store::Error::Generic {
                    store: "S3",
                    source: Box::new(e),
                })?;
        info!(
            key_id = creds.access_key_id(),
            expiry_s = creds
                .expiry()
                .and_then(|t| t.duration_since(SystemTime::now()).ok())
                .map(|d| d.as_secs()),
            elapsed_ms = start.elapsed().as_millis(),
            "fetched credentials"
        );
        let credential = Arc::new(object_store::aws::AwsCredential {
            key_id: creds.access_key_id().to_owned(),
            secret_key: creds.secret_access_key().to_owned(),
            token: creds.session_token().map(|s| s.to_owned()),
        });
        *cached = Some(CachedCredential {
            credential: credential.clone(),
            expiry: creds.expiry(),
        });
        Ok(credential)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream},
        path::PathBuf,
    };

    use clap::Parser;
    use rstest::rstest;
    use slatedb::object_store::{
        ClientConfigKey,
        aws::{AmazonS3Builder, AmazonS3ConfigKey},
    };

    use super::{
        BoundSocket, DEFAULT_SHUTDOWN_TIMEOUT, IMPORT_S3_OVERRIDE_PREFIX, LiteArgs, LiteCommand,
        S3Overrides, ServerProtocol, StoreType, WAL_S3_OVERRIDE_PREFIX, apply_aws_config,
        cli_endpoint, cli_env_hint, parse_s3_bucket_only, resolve_export_source,
    };
    use crate::handlers::HandlerTimeouts;

    const ANY_V4: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        lite: LiteArgs,
    }

    fn listen_on(bind_address: Option<IpAddr>) -> TcpListener {
        BoundSocket::bind(bind_address, 0)
            .unwrap()
            .listen()
            .unwrap()
    }

    #[test]
    fn bind_address_is_unset_by_default() {
        let cli = TestCli::try_parse_from(["lite"]).unwrap();
        assert_eq!(cli.lite.bind_address, None);
    }

    #[test]
    fn timeout_flags_default_to_handler_and_shutdown_defaults() {
        let cli = TestCli::try_parse_from(["lite"]).unwrap();
        assert_eq!(
            cli.lite.timeouts.handler_timeouts(),
            HandlerTimeouts::default()
        );
        assert_eq!(cli.lite.timeouts.append_session_idle_timeout.get(), None);
        assert_eq!(
            cli.lite.timeouts.shutdown_timeout.get(),
            Some(DEFAULT_SHUTDOWN_TIMEOUT)
        );
    }

    #[test]
    fn timeout_flags_accept_durations_and_none() {
        let custom = TestCli::try_parse_from([
            "lite",
            "--request-timeout",
            "250ms",
            "--append-session-frame-timeout",
            "3s",
            "--append-session-idle-timeout",
            "5m",
            "--shutdown-timeout",
            "30s",
        ])
        .unwrap();
        assert_eq!(
            custom.lite.timeouts.handler_timeouts(),
            HandlerTimeouts {
                request: Some(std::time::Duration::from_millis(250)),
                append_session_frame: Some(std::time::Duration::from_secs(3)),
                append_session_idle: Some(std::time::Duration::from_secs(300)),
            }
        );
        assert_eq!(
            custom.lite.timeouts.shutdown_timeout.get(),
            Some(std::time::Duration::from_secs(30))
        );

        let disabled = TestCli::try_parse_from([
            "lite",
            "--request-timeout",
            "none",
            "--append-session-frame-timeout",
            "NONE",
            "--append-session-idle-timeout",
            " None ",
            "--shutdown-timeout",
            "none",
        ])
        .unwrap();
        assert_eq!(
            disabled.lite.timeouts.handler_timeouts(),
            HandlerTimeouts::disabled()
        );
        assert_eq!(disabled.lite.timeouts.shutdown_timeout.get(), None);
    }

    #[rstest]
    #[case::zero_secs("0s")]
    #[case::zero_millis("0ms")]
    #[case::bare_zero("0")]
    #[case::empty("")]
    #[case::negative("-5s")]
    #[case::missing_unit("10")]
    #[case::garbage("abc")]
    fn timeout_flags_reject_zero_and_invalid_values(#[case] raw: &str) {
        for flag in [
            "--request-timeout",
            "--append-session-frame-timeout",
            "--append-session-idle-timeout",
            "--shutdown-timeout",
        ] {
            assert!(
                TestCli::try_parse_from(["lite", flag, raw]).is_err(),
                "{flag}={raw:?} should be rejected"
            );
        }
    }

    #[rstest]
    #[case::ipv6_unspecified("::")]
    #[case::ipv6_loopback("::1")]
    #[case::ipv4_loopback("127.0.0.1")]
    #[case::ipv6_global("2001:db8::1")]
    fn bind_address_accepts_ip_addresses(#[case] arg: &str) {
        let cli = TestCli::try_parse_from(["lite", "--bind-address", arg]).unwrap();
        assert_eq!(cli.lite.bind_address, Some(arg.parse().unwrap()));
    }

    #[rstest]
    #[case::bracketed("[::1]")]
    #[case::hostname("localhost")]
    #[case::with_port("0.0.0.0:80")]
    #[case::empty("")]
    fn bind_address_rejects_non_ip_values(#[case] arg: &str) {
        assert!(TestCli::try_parse_from(["lite", "--bind-address", arg]).is_err());
    }

    #[rstest]
    #[case::default(None)]
    #[case::explicit(Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)))]
    fn unspecified_ipv6_is_dual_stack(#[case] bind_address: Option<IpAddr>) {
        let listener = listen_on(bind_address);
        let port = listener.local_addr().unwrap().port();
        TcpStream::connect((Ipv6Addr::LOCALHOST, port)).unwrap();
        TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    }

    #[test]
    fn listen_on_ipv4() {
        let listener = listen_on(Some(Ipv4Addr::LOCALHOST.into()));
        TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    }

    #[test]
    fn listen_on_specific_ipv6() {
        let listener = listen_on(Some(Ipv6Addr::LOCALHOST.into()));
        TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    }

    #[test]
    fn listen_on_ipv4_mapped_address_binds_as_ipv4() {
        let listener = listen_on(Some("::ffff:127.0.0.1".parse().unwrap()));
        let addr = listener.local_addr().unwrap();
        assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        TcpStream::connect(addr).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bound_socket_refuses_connections_until_listening() {
        let bound = BoundSocket::bind(Some(Ipv4Addr::LOCALHOST.into()), 0).unwrap();
        let addr = bound.socket.local_addr().unwrap().as_socket().unwrap();
        let error = TcpStream::connect(addr).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
        let _listener = bound.listen().unwrap();
        TcpStream::connect(addr).unwrap();
    }

    #[test]
    fn bind_error_names_the_address() {
        let first = listen_on(Some(Ipv4Addr::LOCALHOST.into()));
        let addr = first.local_addr().unwrap();
        let error = BoundSocket::bind(Some(addr.ip()), addr.port())
            .unwrap_err()
            .to_string();
        assert!(error.starts_with(&format!("failed to listen on {addr}: ")));
    }

    #[rstest]
    #[case::ipv4_unspecified("0.0.0.0")]
    #[case::ipv6_unspecified("::")]
    #[case::ipv4_loopback("127.0.0.1")]
    #[case::ipv6_loopback("::1")]
    fn cli_endpoint_uses_localhost_for_wildcard_and_canonical_loopback(#[case] host: &str) {
        assert_eq!(
            cli_endpoint(ServerProtocol::Http, host.parse().unwrap(), 8080),
            "http://localhost:8080"
        );
    }

    #[test]
    fn cli_endpoint_uses_specific_host_address() {
        // 127.0.0.2 is loopback but not `localhost`; the hint must name it.
        assert_eq!(
            cli_endpoint(ServerProtocol::Http, "127.0.0.2".parse().unwrap(), 8080),
            "http://127.0.0.2:8080"
        );
        assert_eq!(
            cli_endpoint(ServerProtocol::Http, "192.0.2.10".parse().unwrap(), 8080),
            "http://192.0.2.10:8080"
        );
        assert_eq!(
            cli_endpoint(
                ServerProtocol::Https { self_signed: false },
                "2001:db8::1".parse().unwrap(),
                8443
            ),
            "https://[2001:db8::1]:8443"
        );
    }

    fn wal_config(values: &[(&str, &str)]) -> eyre::Result<S3Overrides> {
        S3Overrides::from_getter(WAL_S3_OVERRIDE_PREFIX, |name| {
            Ok(values
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned()))
        })
    }

    #[test]
    fn wal_static_credentials_must_be_complete() {
        for values in [
            vec![("S2LITE_WAL_AWS_ACCESS_KEY_ID", "test-key")],
            vec![("S2LITE_WAL_AWS_SECRET_ACCESS_KEY", "do-not-log-this-secret")],
            vec![("S2LITE_WAL_AWS_SESSION_TOKEN", "do-not-log-this-token")],
        ] {
            let error = wal_config(&values)
                .err()
                .expect("invalid credentials")
                .to_string();
            assert!(error.contains("S2LITE_WAL_AWS_"));
            assert!(!error.contains("do-not-log-this"));
        }
        assert!(wal_config(&[]).is_ok());
    }

    #[test]
    fn apply_aws_config_resolves_profile_and_override_endpoints() {
        let cfg = |b: &AmazonS3Builder, key| b.get_config_value(&key);
        let allow_http =
            |b: &AmazonS3Builder| cfg(b, AmazonS3ConfigKey::Client(ClientConfigKey::AllowHttp));

        // HTTPS profile endpoint_url is applied without enabling allow_http.
        let https_profile = aws_config::SdkConfig::builder()
            .endpoint_url("https://account.r2.cloudflarestorage.com")
            .build();
        let builder = apply_aws_config(AmazonS3Builder::new(), &https_profile, None);
        assert_eq!(
            cfg(&builder, AmazonS3ConfigKey::Endpoint).as_deref(),
            Some("https://account.r2.cloudflarestorage.com")
        );
        assert_eq!(allow_http(&builder).as_deref(), Some("false"));

        // HTTP profile endpoint_url enables allow_http; WAL override replaces it and resets
        // allow_http.
        let http_profile = aws_config::SdkConfig::builder()
            .endpoint_url("http://127.0.0.1:9000")
            .build();
        let builder = apply_aws_config(AmazonS3Builder::new(), &http_profile, None);
        assert_eq!(
            cfg(&builder, AmazonS3ConfigKey::Endpoint).as_deref(),
            Some("http://127.0.0.1:9000")
        );
        assert_eq!(allow_http(&builder).as_deref(), Some("true"));

        let wal_builder = wal_config(&[(
            "S2LITE_WAL_AWS_ENDPOINT_URL_S3",
            "https://wal-r2.example.com",
        )])
        .unwrap()
        .apply(builder);
        assert_eq!(
            cfg(&wal_builder, AmazonS3ConfigKey::S3Endpoint).as_deref(),
            Some("https://wal-r2.example.com")
        );
        assert_eq!(allow_http(&wal_builder).as_deref(), Some("false"));

        // Env S3 endpoint beats an HTTP profile endpoint without leaking allow_http.
        let env_override = apply_aws_config(
            AmazonS3Builder::new()
                .with_config(AmazonS3ConfigKey::S3Endpoint, "https://s3.override.example"),
            &http_profile,
            None,
        );
        assert_eq!(
            cfg(&env_override, AmazonS3ConfigKey::S3Endpoint).as_deref(),
            Some("https://s3.override.example")
        );
        assert_eq!(cfg(&env_override, AmazonS3ConfigKey::Endpoint), None);
        assert_eq!(allow_http(&env_override).as_deref(), Some("false"));
    }

    #[test]
    fn cli_endpoint_uses_localhost_with_explicit_port() {
        assert_eq!(
            cli_endpoint(ServerProtocol::Http, ANY_V4, 80),
            "http://localhost:80"
        );
        assert_eq!(
            cli_endpoint(ServerProtocol::Https { self_signed: false }, ANY_V4, 443),
            "https://localhost:443"
        );
    }

    #[test]
    fn cli_env_hint_includes_exports_for_http() {
        assert_eq!(
            cli_env_hint(ServerProtocol::Http, ANY_V4, 8080, true),
            concat!(
                "copy/paste into a new terminal to point the S2 CLI at this server:\n",
                "export S2_ACCOUNT_ENDPOINT=http://localhost:8080\n",
                "export S2_BASIN_ENDPOINT=http://localhost:8080\n",
                "export S2_ACCESS_TOKEN=ignored\n",
                "\n",
                "or use the dashboard at http://localhost:8080/dashboard",
            )
        );
    }

    #[test]
    fn cli_env_hint_includes_ssl_no_verify_for_self_signed_tls() {
        assert_eq!(
            cli_env_hint(
                ServerProtocol::Https { self_signed: true },
                ANY_V4,
                8443,
                false
            ),
            concat!(
                "copy/paste into a new terminal to point the S2 CLI at this server:\n",
                "export S2_ACCOUNT_ENDPOINT=https://localhost:8443\n",
                "export S2_BASIN_ENDPOINT=https://localhost:8443\n",
                "export S2_ACCESS_TOKEN=ignored\n",
                "export S2_SSL_NO_VERIFY=true",
            )
        );
    }

    #[test]
    fn build_tls13_server_config_supports_pem_and_der_with_h2_and_http11_alpn() {
        use rustls::pki_types::{
            CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject,
        };

        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(["localhost".to_string()]).unwrap();

        let from_der = super::build_tls13_server_config(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der())),
        )
        .unwrap();
        let cfg = from_der.get_inner();
        assert_eq!(
            cfg.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );

        let cert_pem = cert.pem().into_bytes();
        let key_pem = signing_key.serialize_pem().into_bytes();
        let certs = CertificateDer::pem_slice_iter(&cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = super::private_key_from_pem(&key_pem).unwrap();
        let from_pem = super::build_tls13_server_config(certs, key).unwrap();
        assert_eq!(
            from_pem.get_inner().alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );

        // Empty / cert-only key file must be rejected.
        assert!(super::private_key_from_pem(&cert_pem).is_err());

        // Multiple keys in one file must be rejected.
        let mut two_keys = key_pem.clone();
        two_keys.extend_from_slice(&key_pem);
        assert!(super::private_key_from_pem(&two_keys).is_err());

        // A valid key following a malformed PEM section must still load (matching axum-server).
        let mut malformed_then_valid =
            b"-----BEGIN PRIVATE KEY-----\n!!!not-base64!!!\n-----END PRIVATE KEY-----\n".to_vec();
        malformed_then_valid.extend_from_slice(&key_pem);
        assert!(super::private_key_from_pem(&malformed_then_valid).is_ok());
    }

    #[test]
    fn import_accepts_store_flags_before_or_after_subcommand() {
        let before = TestCli::try_parse_from([
            "lite",
            "--local-root",
            "/tmp/db",
            "--path",
            "sub",
            "import",
            "--from-bucket",
            "src-bucket",
            "--prefix",
            "p/b",
            "--generation",
            "7",
            "--stream",
            "s1",
            "--stream",
            "s2",
            "--stream-prefix",
            "app/",
        ])
        .unwrap();
        let after = TestCli::try_parse_from([
            "lite",
            "import",
            "--local-root",
            "/tmp/db",
            "--path",
            "sub",
            "--from-bucket",
            "src-bucket",
            "--prefix",
            "p/b",
            "--generation",
            "7",
            "--stream",
            "s1",
            "--stream",
            "s2",
            "--stream-prefix",
            "app/",
        ])
        .unwrap();

        for cli in [&before, &after] {
            assert_eq!(cli.lite.local_root, Some(PathBuf::from("/tmp/db")));
            assert_eq!(cli.lite.path, "sub");
            let Some(LiteCommand::Import(import)) = &cli.lite.command else {
                panic!("expected import command");
            };
            assert_eq!(import.streams, vec!["s1", "s2"]);
            assert_eq!(import.stream_prefixes, vec!["app/"]);
        }

        // Cross-position conflicts between `--local-root` and `--bucket` must still be rejected
        // (either by clap or by `validate_store_args`).
        let split_conflict = TestCli::try_parse_from([
            "lite",
            "--local-root",
            "/tmp/db",
            "import",
            "--bucket",
            "dest-bucket",
            "--from-bucket",
            "src-bucket",
            "--prefix",
            "b",
            "--generation",
            "7",
        ]);
        match split_conflict {
            Err(err) => assert_eq!(
                err.kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "unexpected clap error: {err}"
            ),
            Ok(cli) => assert!(
                cli.lite.validate_store_args().is_err(),
                "expected store args conflict to be rejected"
            ),
        }
    }

    #[tokio::test]
    #[allow(deprecated)]
    async fn profile_s3_builder_uses_named_profile_config_and_credentials() {
        use aws_config::profile::profile_file::{ProfileFileKind, ProfileFiles};

        let dir = std::env::temp_dir().join(format!("s2-lite-aws-prof-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config");
        let creds_path = dir.join("credentials");
        std::fs::write(
            &config_path,
            "[default]\nregion = us-east-1\nendpoint_url = http://127.0.0.1:9000\n\n\
             [profile export-ro] # trailing comment\nregion = eu-west-1\nretry_mode = legacy\nservices = export-s3\n\n\
             [profile writer] # main\nregion = us-west-2\nendpoint_url = http://127.0.0.1:9001\n\n\
             [profile reader]\nregion = ap-northeast-1\n\n\
             [services export-s3]\ns3 =\n  endpoint_url = http://127.0.0.1:9999\n",
        )
        .unwrap();
        std::fs::write(
            &creds_path,
            "[default]\naws_access_key_id = DEFAULTKEY\naws_secret_access_key = DEFAULTSECRET\n\n\
             [export-ro]\naws_access_key_id = EXPORTKEY\naws_secret_access_key = EXPORTSECRET\n\n\
             [writer]\naws_access_key_id = WRITERKEY\naws_secret_access_key = WRITERSECRET\n\n\
             [reader]\naws_access_key_id = READERKEY\naws_secret_access_key = READERSECRET\n",
        )
        .unwrap();

        let files = ProfileFiles::builder()
            .with_file(ProfileFileKind::Config, &config_path)
            .with_file(ProfileFileKind::Credentials, &creds_path)
            .build();
        let builder = super::s3_builder_for_profile("export-ro", Some(files.clone())).await;
        assert_eq!(
            builder
                .get_config_value(&AmazonS3ConfigKey::Region)
                .as_deref(),
            Some("eu-west-1")
        );
        assert_eq!(
            builder
                .get_config_value(&AmazonS3ConfigKey::Endpoint)
                .as_deref(),
            Some("http://127.0.0.1:9999")
        );
        assert_eq!(
            builder
                .get_config_value(&AmazonS3ConfigKey::Client(ClientConfigKey::AllowHttp))
                .as_deref(),
            Some("true")
        );

        // Trailing comments on a preceding section header must not leak its endpoint into another
        // profile.
        let writer = super::s3_builder_for_profile("writer", Some(files.clone())).await;
        assert_eq!(
            writer
                .get_config_value(&AmazonS3ConfigKey::Endpoint)
                .as_deref(),
            Some("http://127.0.0.1:9001")
        );
        let reader = super::s3_builder_for_profile("reader", Some(files)).await;
        assert_eq!(
            reader
                .get_config_value(&AmazonS3ConfigKey::Region)
                .as_deref(),
            Some("ap-northeast-1")
        );
        assert_eq!(reader.get_config_value(&AmazonS3ConfigKey::Endpoint), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_s3_overrides_validate_and_apply() {
        let parse = |values: &[(&str, &str)]| {
            S3Overrides::from_getter(IMPORT_S3_OVERRIDE_PREFIX, |name| {
                Ok(values
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_owned()))
            })
        };

        let err = parse(&[("S2LITE_IMPORT_AWS_ACCESS_KEY_ID", "key-only")])
            .err()
            .expect("incomplete creds")
            .to_string();
        assert!(err.contains("S2LITE_IMPORT_AWS_"));

        let overrides = parse(&[
            ("S2LITE_IMPORT_AWS_PROFILE", "export-ro"),
            ("S2LITE_IMPORT_AWS_REGION", "eu-west-1"),
            ("S2LITE_IMPORT_AWS_ENDPOINT_URL_S3", "http://127.0.0.1:9001"),
        ])
        .unwrap();
        assert_eq!(overrides.profile.as_deref(), Some("export-ro"));
        let builder = overrides.apply(AmazonS3Builder::new());
        assert_eq!(
            builder
                .get_config_value(&AmazonS3ConfigKey::Region)
                .as_deref(),
            Some("eu-west-1")
        );
        assert_eq!(
            builder
                .get_config_value(&AmazonS3ConfigKey::S3Endpoint)
                .as_deref(),
            Some("http://127.0.0.1:9001")
        );
        assert_eq!(
            builder
                .get_config_value(&AmazonS3ConfigKey::Client(ClientConfigKey::AllowHttp))
                .as_deref(),
            Some("true")
        );
    }

    #[test]
    fn s3_bucket_uris_and_export_source_resolution() {
        // Bare bucket + --prefix, s3://bucket/ + --prefix, and combined s3://bucket/prefix URI.
        for (raw, prefix) in [
            ("my-bucket", Some("p/demo")),
            ("s3://my-bucket/", Some("p/demo")),
            ("S3://my-bucket/p/demo/", None),
        ] {
            let (store, resolved_prefix) =
                resolve_export_source(Some(raw.to_owned()), None, prefix.map(str::to_owned))
                    .unwrap();
            assert!(matches!(store, StoreType::S3Bucket(b) if b == "my-bucket"));
            assert_eq!(resolved_prefix, "p/demo");
        }

        // Rejects conflicting prefixes, missing prefix, unknown schemes, and bare paths.
        assert!(
            resolve_export_source(
                Some("s3://my-bucket/p/demo".to_owned()),
                None,
                Some("other/demo".to_owned()),
            )
            .is_err()
        );
        assert!(resolve_export_source(Some("s3://my-bucket/".to_owned()), None, None).is_err());
        assert!(
            resolve_export_source(
                Some("https://my-bucket".to_owned()),
                None,
                Some("demo".to_owned()),
            )
            .is_err()
        );
        assert!(resolve_export_source(Some("my-bucket/p/demo".to_owned()), None, None).is_err());

        // --bucket / --wal-bucket strip s3:// and trailing slash, but reject a key prefix.
        assert_eq!(
            parse_s3_bucket_only("s3://my-bucket/", "--bucket").unwrap(),
            "my-bucket"
        );
        assert!(parse_s3_bucket_only("s3://my-bucket/sub", "--bucket").is_err());

        // Local root pointing directly at an exported basin directory works without `--prefix`,
        // while a parent directory (even one holding a basin literally named `checkpoints`, or
        // an export nested below an export-shaped custom prefix like `config/gen=1` or
        // `data/gen=1/lane=r0`) still requires `--prefix`.
        let dir = std::env::temp_dir().join(format!("s2-lite-export-src-{}", uuid::Uuid::new_v4()));
        let basin_dir = dir.join("checkpoints");
        std::fs::create_dir_all(basin_dir.join("config/gen=1")).unwrap();
        std::fs::write(basin_dir.join("config/gen=1/fffffffe_rev=1.json"), b"{}").unwrap();
        let (_, prefix) = resolve_export_source(None, Some(basin_dir), None).unwrap();
        assert_eq!(prefix, "");
        assert!(resolve_export_source(None, Some(dir.clone()), None).is_err());
        let (_, prefix) =
            resolve_export_source(None, Some(dir.clone()), Some("checkpoints".to_owned())).unwrap();
        assert_eq!(prefix, "checkpoints");

        let shadowed =
            std::env::temp_dir().join(format!("s2-lite-export-shadow-{}", uuid::Uuid::new_v4()));
        let nested_config_basin = shadowed.join("config/gen=1/orders");
        std::fs::create_dir_all(nested_config_basin.join("config/gen=1")).unwrap();
        std::fs::write(
            nested_config_basin.join("config/gen=1/fffffffe_rev=1.json"),
            b"{}",
        )
        .unwrap();
        let nested_data_basin = shadowed.join("data/gen=1/lane=r0/orders");
        std::fs::create_dir_all(nested_data_basin.join("data/gen=1/lane=r0")).unwrap();
        std::fs::write(
            nested_data_basin.join("data/gen=1/lane=r0/00000001_00000000.parquet"),
            b"",
        )
        .unwrap();
        let nested_status_basin = shadowed.join("status/gen=1/orders");
        std::fs::create_dir_all(nested_status_basin.join("status/gen=1")).unwrap();
        std::fs::write(
            nested_status_basin.join("status/gen=1/delivered.json"),
            b"{}",
        )
        .unwrap();
        assert!(resolve_export_source(None, Some(shadowed.clone()), None).is_err());
        let (_, prefix) = resolve_export_source(
            None,
            Some(shadowed.clone()),
            Some("config/gen=1/orders".to_owned()),
        )
        .unwrap();
        assert_eq!(prefix, "config/gen=1/orders");
        for basin_root in [nested_config_basin, nested_data_basin, nested_status_basin] {
            let (_, prefix) = resolve_export_source(None, Some(basin_root), None).unwrap();
            assert_eq!(prefix, "");
        }

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&shadowed);
    }

    #[test]
    fn import_abort_args_parse_without_source() {
        use clap::Parser;

        #[derive(Parser)]
        struct Wrapper {
            #[command(flatten)]
            lite: LiteArgs,
        }

        let parsed = Wrapper::try_parse_from([
            "s2-lite",
            "--local-root",
            "/tmp/db",
            "import",
            "--abort",
            "--basin",
            "test-basin",
        ])
        .unwrap();
        match parsed.lite.command {
            Some(LiteCommand::Import(import)) => {
                assert!(import.abort);
                assert_eq!(import.basin.as_ref().map(AsRef::as_ref), Some("test-basin"));
                assert!(import.from_bucket.is_none());
                assert!(import.from_local_root.is_none());
            }
            other => panic!("expected Import command, got {other:?}"),
        }

        // `--abort` requires `--basin` and conflicts with `--from-bucket` / `--dry-run`.
        assert!(
            Wrapper::try_parse_from(["s2-lite", "--local-root", "/tmp/db", "import", "--abort"])
                .is_err()
        );
        assert!(
            Wrapper::try_parse_from([
                "s2-lite",
                "--local-root",
                "/tmp/db",
                "import",
                "--abort",
                "--basin",
                "test-basin",
                "--dry-run",
            ])
            .is_err()
        );
        assert!(
            Wrapper::try_parse_from([
                "s2-lite",
                "--local-root",
                "/tmp/db",
                "import",
                "--abort",
                "--basin",
                "test-basin",
                "--from-bucket",
                "b",
            ])
            .is_err()
        );
    }
}
