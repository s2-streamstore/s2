use std::{
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
pub use s2_lite::server::LiteArgs;
use s2_lite::{
    backend::import::{ImportProgress, ImportReport, InspectReport, StreamOutcome},
    server::{ImportCommandReport, InspectArgs},
};

use crate::error::CliError;

const MIB: f64 = 1024.0 * 1024.0;

pub async fn run(mut args: LiteArgs) -> Result<(), CliError> {
    let result = match args.command.take() {
        Some(s2_lite::server::LiteCommand::Import(import)) => {
            let progress = Arc::new(ImportProgress::default());
            // Hidden unless stderr is a terminal.
            let bar = ProgressBar::with_draw_target(None, ProgressDrawTarget::stderr());
            let ticker = tokio::spawn(show_import_progress(bar.clone(), progress.clone()));
            let result = s2_lite::server::import(args, import, progress).await;
            ticker.abort();
            bar.finish_and_clear();
            match result {
                Ok(ImportCommandReport::Imported(report)) => {
                    eprintln!("{}", import_summary(&report));
                    Ok(())
                }
                Ok(ImportCommandReport::DryRun(report)) => return finish_inspect(report),
                Err(e) => Err(e),
            }
        }
        None => s2_lite::server::run(args).await,
    };
    result.map_err(|e| CliError::LiteServer(e.to_string()))
}

pub async fn run_inspect(args: InspectArgs) -> Result<(), CliError> {
    let progress = Arc::new(ImportProgress::default());
    let bar = ProgressBar::with_draw_target(None, ProgressDrawTarget::stderr());
    let ticker = tokio::spawn(show_import_progress(bar.clone(), progress.clone()));
    let result = s2_lite::server::inspect(args, progress).await;
    ticker.abort();
    bar.finish_and_clear();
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
    let status = if report.inconsistencies.is_empty() {
        "valid"
    } else {
        "INCONSISTENT"
    };
    let encrypted = if summary.streams_encrypted > 0 {
        format!(", {} encrypted", summary.streams_encrypted)
    } else {
        String::new()
    };
    lines.push(format!(
        "Inspected basin {basin} gen {} ({status}) in {elapsed:.1}s: {} ready, {} pending, {} not \
         covered{encrypted} ({} records); {} catalog + {} checkpoint files; {} referenced data \
         files ({:.2} MiB) of {} total in bucket ({:.2} MiB)",
        report.generation,
        summary.streams_ready,
        summary.streams_pending,
        summary.streams_not_covered,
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

/// Redraws `bar` from `progress` until aborted.
async fn show_import_progress(bar: ProgressBar, progress: Arc<ImportProgress>) {
    bar.set_style(
        ProgressStyle::default_bar()
            .template("{spinner} {msg}")
            .expect("valid template"),
    );
    bar.set_message("reading the export's catalog and checkpoints");
    let started = Instant::now();
    let mut loading = false;
    let mut ticks = tokio::time::interval(Duration::from_millis(200));
    loop {
        ticks.tick().await;
        let data_objects = progress.data_objects.load(Ordering::Relaxed);
        if data_objects > 0 && !loading {
            loading = true;
            bar.set_length(progress.data_bytes.load(Ordering::Relaxed));
            bar.set_style(
                ProgressStyle::default_bar()
                    .template(
                        "{spinner} [{elapsed_precise}] {wide_bar} {bytes}/{total_bytes} read, \
                         eta {eta}\n  {msg}",
                    )
                    .expect("valid template"),
            );
        }
        if loading {
            let data_objects_read = progress.data_objects_read.load(Ordering::Relaxed);
            bar.set_position(progress.data_bytes_read.load(Ordering::Relaxed));
            let records = progress.records.load(Ordering::Relaxed);
            let record_bytes = progress.record_bytes.load(Ordering::Relaxed);
            let elapsed = started.elapsed().as_secs_f64();
            bar.set_message(format!(
                "{data_objects_read}/{data_objects} data files, {records} records written \
                 ({:.0} records/s, {:.2} MiB/s){}",
                records as f64 / elapsed,
                record_bytes as f64 / MIB / elapsed,
                if data_objects_read == data_objects {
                    ", verifying"
                } else {
                    ""
                },
            ));
        } else {
            let index_objects = progress.index_objects.load(Ordering::Relaxed);
            if index_objects > 0 {
                let index_read = progress.index_objects_read.load(Ordering::Relaxed);
                bar.set_message(format!(
                    "reading the export's catalog and checkpoints ({index_read}/{index_objects} files)"
                ));
            }
        }
        bar.tick();
    }
}

fn import_summary(report: &ImportReport) -> String {
    let stats = &report.stats;
    let elapsed = stats.elapsed_ms as f64 / 1000.0;
    let rate = |count: u64| count as f64 / elapsed.max(0.001);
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
        "Imported basin {}: {} records ({:.2} MiB) from {} data files ({:.2} MiB) in {elapsed:.1}s: \
         {:.0} records/s, {:.2} MiB/s, {} duplicate records skipped\n{retention}",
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
