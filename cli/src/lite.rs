use std::{
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

pub use s2_lite::server::LiteArgs;
use s2_lite::{
    backend::import::{ImportProgress, ImportReport, InspectReport, StreamOutcome},
    server::{ImportCommandReport, InspectArgs, ShutdownOutcome},
};

use crate::error::CliError;

const MIB: f64 = 1024.0 * 1024.0;
const PROGRESS_LOG_INTERVAL: Duration = Duration::from_secs(5);
const PROGRESS_POLL_INTERVAL: Duration = Duration::from_millis(250);

pub async fn run(mut args: LiteArgs) -> Result<(), CliError> {
    let result = match args.command.take() {
        Some(s2_lite::server::LiteCommand::Import(import)) => {
            let progress = Arc::new(ImportProgress::default());
            let ticker =
                (!import.abort).then(|| tokio::spawn(log_import_progress(progress.clone())));
            let result = s2_lite::server::import(args, import, progress).await;
            if let Some(ticker) = ticker {
                ticker.abort();
            }
            match result {
                Ok(ImportCommandReport::Imported(report)) => {
                    eprintln!("{}", import_summary(&report));
                    Ok(())
                }
                Ok(ImportCommandReport::DryRun(report)) => return finish_inspect(report),
                Ok(ImportCommandReport::Aborted { basin, cleaned }) => {
                    if cleaned {
                        eprintln!("Cleaned up incomplete import for basin {basin}");
                    } else {
                        eprintln!("No incomplete import found for basin {basin}");
                    }
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        None => match s2_lite::server::run(args).await {
            Ok(ShutdownOutcome::Graceful) => Ok(()),
            Ok(ShutdownOutcome::Forced { exit_code }) => std::process::exit(exit_code),
            Err(e) => Err(e),
        },
    };
    result.map_err(|e| CliError::LiteServer(e.to_string()))
}

pub async fn run_inspect(args: InspectArgs) -> Result<(), CliError> {
    let progress = Arc::new(ImportProgress::default());
    let ticker = tokio::spawn(log_import_progress(progress.clone()));
    let result = s2_lite::server::inspect(args, progress).await;
    ticker.abort();
    let report = result.map_err(|e| CliError::LiteServer(e.to_string()))?;
    finish_inspect(report)
}

const MAX_STDERR_INCONSISTENCIES: usize = 20;

fn finish_inspect(report: InspectReport) -> Result<(), CliError> {
    eprintln!("{}", inspect_summary(&report));
    if !report.inconsistencies.is_empty() {
        let total = report.inconsistencies.len();
        let shown = report
            .inconsistencies
            .iter()
            .take(MAX_STDERR_INCONSISTENCIES)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n");
        let suffix = if total > MAX_STDERR_INCONSISTENCIES {
            format!(
                "\n... and {} more (see JSON output)",
                total - MAX_STDERR_INCONSISTENCIES
            )
        } else {
            String::new()
        };
        return Err(CliError::LiteServer(format!(
            "export validation failed with {total} inconsistencies:\n{shown}{suffix}"
        )));
    }
    Ok(())
}

fn inspect_summary(report: &InspectReport) -> String {
    let summary = &report.summary;
    let stats = &report.stats;
    let elapsed = stats.elapsed_ms as f64 / 1000.0;
    let basin = &report.basin;
    let mut lines = Vec::new();
    if report.available_generations.len() > 1 {
        let gens = report
            .available_generations
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!(
            "Found {} generations [{gens}]; inspected newest {}. Pass --generation <gen> to \
             inspect another.",
            report.available_generations.len(),
            report.generation
        ));
    }
    let mode = match report.mode {
        s2_lite::backend::import::CatalogMode::Finished => "finished",
        s2_lite::backend::import::CatalogMode::Unconfirmed => "unconfirmed",
    };
    let export_label = match report.export_name.as_deref() {
        Some(name) => format!(" export {name}"),
        None => String::new(),
    };
    let status = if report.inconsistencies.is_empty() {
        "valid"
    } else {
        "INCONSISTENT"
    };
    let encrypted = if summary.streams.encrypted > 0 {
        format!(", {} encrypted", summary.streams.encrypted)
    } else {
        String::new()
    };
    lines.push(format!(
        "Inspected basin {basin}{export_label} gen {} ({mode}, {status}) in {elapsed:.1}s: {} \
         ready, {} pending, {} not covered{encrypted} ({} records); {} catalog + {} checkpoint \
         files; {} referenced data files ({:.2} MiB) of {} total in bucket ({:.2} MiB)",
        report.generation,
        summary.streams.ready,
        summary.streams.pending,
        summary.streams.not_covered,
        summary.records,
        stats.catalog_objects,
        stats.checkpoint_objects,
        stats.data_objects,
        stats.data_bytes as f64 / MIB,
        stats.bucket_data_objects,
        stats.bucket_data_bytes as f64 / MIB,
    ));
    lines.join("\n")
}

/// Logs periodic import/inspect progress via `tracing::info!` until aborted.
async fn log_import_progress(progress: Arc<ImportProgress>) {
    let started = Instant::now();
    let mut last_logged = started;
    let mut loading = false;
    let mut loading_started = started;
    let mut logged_verifying = false;
    let mut ticks = tokio::time::interval(PROGRESS_POLL_INTERVAL);
    ticks.tick().await;
    loop {
        ticks.tick().await;
        let now = Instant::now();
        let data_objects = progress.data_objects.load(Ordering::Relaxed);
        if data_objects > 0 && !loading {
            loading = true;
            loading_started = now;
            let total_bytes = progress.data_bytes.load(Ordering::Relaxed);
            tracing::info!(
                "importing {data_objects} data files ({:.2} MiB)",
                total_bytes as f64 / MIB,
            );
            last_logged = now;
            continue;
        }
        if loading {
            let data_objects_read = progress.data_objects_read.load(Ordering::Relaxed);
            let verifying = data_objects_read == data_objects;
            let due = now.duration_since(last_logged) >= PROGRESS_LOG_INTERVAL
                || (verifying && !logged_verifying);
            if !due {
                continue;
            }
            if verifying {
                logged_verifying = true;
            }
            let data_bytes_read = progress.data_bytes_read.load(Ordering::Relaxed);
            let data_bytes_total = progress.data_bytes.load(Ordering::Relaxed);
            let records = progress.records.load(Ordering::Relaxed);
            let record_bytes = progress.record_bytes.load(Ordering::Relaxed);
            let elapsed = now.duration_since(loading_started).as_secs_f64().max(0.001);
            let eta = if !verifying && data_bytes_read > 0 && data_bytes_total > data_bytes_read {
                let remaining_secs =
                    elapsed * (data_bytes_total - data_bytes_read) as f64 / data_bytes_read as f64;
                format!(", eta {remaining_secs:.0}s")
            } else {
                String::new()
            };
            tracing::info!(
                "{data_objects_read}/{data_objects} data files ({:.2}/{:.2} MiB read), \
                 {records} records written ({:.0} records/s, {:.2} MiB/s){}{eta}",
                data_bytes_read as f64 / MIB,
                data_bytes_total as f64 / MIB,
                records as f64 / elapsed,
                record_bytes as f64 / MIB / elapsed,
                if verifying { ", verifying" } else { "" },
            );
            last_logged = now;
        } else if now.duration_since(last_logged) >= PROGRESS_LOG_INTERVAL {
            let index_objects = progress.index_objects.load(Ordering::Relaxed);
            if index_objects > 0 {
                let index_read = progress.index_objects_read.load(Ordering::Relaxed);
                tracing::info!(
                    "reading export catalog and checkpoints ({index_read}/{index_objects} files)"
                );
            } else {
                tracing::info!("listing export catalog and checkpoints");
            }
            last_logged = now;
        }
    }
}

fn import_summary(report: &ImportReport) -> String {
    let stats = &report.stats;
    let elapsed = stats.elapsed_ms as f64 / 1000.0;
    let rate = |count: u64| count as f64 / elapsed.max(0.001);
    let (mut restored, mut pending, mut not_covered) = (0u64, 0u64, 0u64);
    for stream in &report.streams {
        match stream.outcome {
            StreamOutcome::Restored { .. } => restored += 1,
            StreamOutcome::Pending { .. } => pending += 1,
            StreamOutcome::NotCovered => not_covered += 1,
        }
    }
    let skipped = match (pending, not_covered) {
        (0, 0) => String::new(),
        (p, 0) => format!(", {p} pending skipped"),
        (0, n) => format!(", {n} not covered skipped"),
        (p, n) => format!(", {p} pending and {n} not covered skipped"),
    };
    let retention = match report.retention_secs {
        Some(secs) => format!(
            "Imported records expire {} after the import started",
            humantime::format_duration(std::time::Duration::from_secs(secs))
        ),
        None => {
            let finite = report
                .streams
                .iter()
                .filter(|stream| {
                    matches!(
                        stream.outcome,
                        StreamOutcome::Restored {
                            exported_retention_secs: Some(_),
                            ..
                        }
                    )
                })
                .count();
            format!(
                "Restored streams keep their records forever ({finite} were exported with a \
                 retention age, listed in the report)"
            )
        }
    };
    format!(
        "Imported basin {}: {restored} streams{skipped}, {} records ({:.2} MiB) from {} data files \
         ({:.2} MiB) in {elapsed:.1}s: {:.0} records/s, {:.2} MiB/s, {} duplicate records skipped\n\
         {retention}",
        report.basin,
        stats.records,
        stats.record_bytes as f64 / MIB,
        stats.data_objects,
        stats.data_bytes as f64 / MIB,
        rate(stats.records),
        rate(stats.record_bytes) / MIB,
        stats.duplicate_records,
    )
}
