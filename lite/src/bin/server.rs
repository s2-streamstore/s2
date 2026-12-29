#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use clap::Parser;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

fn install_rustls_crypto_provider() {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("failed to install aws-lc-rs as default rustls crypto provider");
}

#[derive(Parser, Debug)]
#[command(author, version, about = "S2 Lite")]
struct Args {
    #[command(flatten)]
    lite: s2_lite::server::LiteArgs,
}

#[tokio::main]
async fn main() -> eyre::Result<()> {
    install_rustls_crypto_provider();
    let mut args = Args::parse().lite;
    let is_import = matches!(args.command, Some(s2_lite::server::LiteCommand::Import(_)));
    let default_filter = if is_import { "warn" } else { "info" };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| default_filter.into());
    if is_import {
        // Keep stdout strictly JSON for `import` so callers can pipe directly into jq.
        tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
            .init();
    } else {
        tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer())
            .init();
    }

    match args.command.take() {
        Some(s2_lite::server::LiteCommand::Import(import)) => {
            let report = s2_lite::server::import(args, import, Default::default()).await?;
            if let s2_lite::server::ImportCommandReport::DryRun(inspect) = report
                && !inspect.inconsistencies.is_empty()
            {
                eyre::bail!(
                    "export has {} inconsistencies",
                    inspect.inconsistencies.len()
                );
            }
            Ok(())
        }
        None => match s2_lite::server::run(args).await? {
            s2_lite::server::ShutdownOutcome::Graceful => Ok(()),
            s2_lite::server::ShutdownOutcome::Forced { exit_code } => {
                std::process::exit(exit_code);
            }
        },
    }
}
