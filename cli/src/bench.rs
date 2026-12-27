use std::{collections::BTreeMap, num::NonZeroU64, time::Duration};

use bytes::Bytes;
use colored::Colorize;
use futures::{Stream, StreamExt};
use indicatif::{MultiProgress, ProgressBar, ProgressDrawTarget, ProgressStyle};
use rand::{Rng, SeedableRng};
use s2_sdk::{
    S2Stream,
    producer::ProducerConfig,
    types::{
        AppendRecord, AppendTimingEvent, BatchLimits, Header, ReadInput, ReadStart,
        ReadTimingEvent, SequencedRecord, TimingConfig,
    },
};
use tokio::{
    sync::{mpsc, watch},
    time::{Instant, MissedTickBehavior},
};
use xxhash_rust::xxh3::Xxh3Default;

use crate::{
    error::{CliError, OpKind},
    types::LatencyStats,
};

const HASH_HEADER_NAME: &[u8] = b"hash";
const HEADER_VALUE_LEN: usize = 8;
const RECORD_OVERHEAD_BYTES: usize = 8 + 2 + HASH_HEADER_NAME.len() + HEADER_VALUE_LEN;
const LIVE_UI_REFRESH_HZ: u8 = 20;
const LIVE_UI_REFRESH_MS: u64 = 1000 / LIVE_UI_REFRESH_HZ as u64;
const LATENCY_TABLE_COLUMN_WIDTH: usize = 44;
const LATENCY_TABLE_GAP: &str = "    ";
const LATENCY_TABLE_SIDE_BY_SIDE_WIDTH: usize =
    LATENCY_TABLE_COLUMN_WIDTH * 2 + LATENCY_TABLE_GAP.len();
/// Past this, S2 throttles a stream's appends from one connection.
const MAX_BATCHES_PER_SEC: u32 = 200;
/// Cap unmatched per-record correlation entries so writer/reader lag (for example while the live
/// reader is reconnecting) cannot grow memory without bound during long, high-rate benchmarks.
const MAX_PENDING_CORRELATION: usize = 262_144;

/// No linger while each record can be a batch of its own, and otherwise the shortest one that
/// stays within S2's batch rate.
pub fn default_linger(target_mibps: NonZeroU64, record_size: u32) -> Duration {
    let target_bytes_per_sec = u128::from(target_mibps.get()) * 1024 * 1024;
    if target_bytes_per_sec <= u128::from(record_size) * u128::from(MAX_BATCHES_PER_SEC) {
        Duration::ZERO
    } else {
        Duration::from_secs(1) / MAX_BATCHES_PER_SEC
    }
}

struct BenchWriteSample {
    bytes: u64,
    records: u64,
    elapsed: Duration,
    chain_hash: Option<u64>,
}

struct BenchReadSample {
    bytes: u64,
    records: u64,
    elapsed: Duration,
    chain_hash: Option<u64>,
}

trait BenchSample {
    fn bytes(&self) -> u64;
    fn records(&self) -> u64;
    fn elapsed(&self) -> Duration;

    fn mib_per_sec(&self) -> f64 {
        let mib = self.bytes() as f64 / (1024.0 * 1024.0);
        let secs = self.elapsed().as_secs_f64();
        if secs > 0.0 { mib / secs } else { 0.0 }
    }

    fn records_per_sec(&self) -> f64 {
        let secs = self.elapsed().as_secs_f64();
        if secs > 0.0 {
            self.records() as f64 / secs
        } else {
            0.0
        }
    }
}

impl BenchSample for BenchWriteSample {
    fn bytes(&self) -> u64 {
        self.bytes
    }
    fn records(&self) -> u64 {
        self.records
    }
    fn elapsed(&self) -> Duration {
        self.elapsed
    }
}

impl BenchSample for BenchReadSample {
    fn bytes(&self) -> u64 {
        self.bytes
    }
    fn records(&self) -> u64 {
        self.records
    }
    fn elapsed(&self) -> Duration {
        self.elapsed
    }
}

#[derive(Debug, Default)]
struct StreamingLatencyStats {
    count: u64,
    min_nanos: Option<u64>,
    max_nanos: Option<u64>,
    samples: BTreeMap<u64, u64>,
}

#[derive(Debug, Clone)]
struct LiveLatencySnapshot {
    count: u64,
    stats: LatencyStats,
}

impl StreamingLatencyStats {
    #[cfg(test)]
    fn extend(&mut self, samples: impl IntoIterator<Item = Duration>) {
        for sample in samples {
            self.record(sample);
        }
    }

    fn record(&mut self, sample: Duration) {
        self.record_n(sample, 1);
    }

    fn record_n(&mut self, sample: Duration, count: u64) {
        if count == 0 {
            return;
        }
        let nanos = duration_nanos(sample);
        self.min_nanos = Some(self.min_nanos.map_or(nanos, |min| min.min(nanos)));
        self.max_nanos = Some(self.max_nanos.map_or(nanos, |max| max.max(nanos)));
        self.count += count;
        *self.samples.entry(bucket_nanos(nanos)).or_default() += count;
    }

    fn snapshot(&self) -> Option<LiveLatencySnapshot> {
        if self.count == 0 {
            return None;
        }

        let min = Duration::from_nanos(self.min_nanos?);
        let max = Duration::from_nanos(self.max_nanos?);
        let p50_rank = Self::percentile_rank(self.count, 0.50);
        let p90_rank = Self::percentile_rank(self.count, 0.90);
        let p99_rank = Self::percentile_rank(self.count, 0.99);

        let mut seen = 0;
        let mut p50 = None;
        let mut p90 = None;
        let mut p99 = None;

        for (nanos, sample_count) in &self.samples {
            seen += *sample_count;
            if p50.is_none() && seen >= p50_rank {
                p50 = Some(Duration::from_nanos(*nanos).clamp(min, max));
            }
            if p90.is_none() && seen >= p90_rank {
                p90 = Some(Duration::from_nanos(*nanos).clamp(min, max));
            }
            if p99.is_none() && seen >= p99_rank {
                p99 = Some(Duration::from_nanos(*nanos).clamp(min, max));
                break;
            }
        }

        Some(LiveLatencySnapshot {
            count: self.count,
            stats: LatencyStats {
                min,
                p50: p50.unwrap_or(max),
                p90: p90.unwrap_or(max),
                p99: p99.unwrap_or(max),
                max,
            },
        })
    }

    fn percentile_rank(count: u64, percentile: f64) -> u64 {
        ((count as f64) * percentile).ceil().max(1.0) as u64
    }
}

/// Correlates same-process [`AppendTimingEvent`] and [`ReadTimingEvent`] callbacks by sequence
/// number without modifying record payloads or timestamps. Handles either arrival order (a live
/// reader may receive a record before the writer receives its `AppendAck`).
///
/// Warmup records are never retained in `pending_appends` (`max_append_seq` lets later reads skip
/// them in O(1)), and both pending maps are bounded by `max_pending` so writer/reader lag cannot
/// grow memory without bound.
#[derive(Debug)]
struct LatencyCorrelator {
    warmup_until: Option<Instant>,
    max_pending: usize,
    max_append_seq: Option<u64>,
    max_read_seq: Option<u64>,
    dropped_e2e: u64,
    ack_total: StreamingLatencyStats,
    ack_wire: StreamingLatencyStats,
    e2e_total: StreamingLatencyStats,
    e2e_wire: StreamingLatencyStats,
    pending_appends: BTreeMap<u64, AppendRecordInstants>,
    pending_reads: BTreeMap<u64, Instant>,
}

impl Default for LatencyCorrelator {
    fn default() -> Self {
        Self::new(None)
    }
}

#[derive(Debug, Clone, Copy)]
struct AppendRecordInstants {
    submitted_at: Instant,
    sent_at: Instant,
}

#[derive(Debug, Clone)]
struct LatencyPairSnapshot {
    total: LiveLatencySnapshot,
    wire: LiveLatencySnapshot,
}

impl LatencyCorrelator {
    fn new(warmup_until: Option<Instant>) -> Self {
        Self::with_capacity(warmup_until, MAX_PENDING_CORRELATION)
    }

    fn with_capacity(warmup_until: Option<Instant>, max_pending: usize) -> Self {
        Self {
            warmup_until,
            max_pending,
            max_append_seq: None,
            max_read_seq: None,
            dropped_e2e: 0,
            ack_total: StreamingLatencyStats::default(),
            ack_wire: StreamingLatencyStats::default(),
            e2e_total: StreamingLatencyStats::default(),
            e2e_wire: StreamingLatencyStats::default(),
            pending_appends: BTreeMap::new(),
            pending_reads: BTreeMap::new(),
        }
    }

    fn on_append(&mut self, ev: &AppendTimingEvent) {
        let acked_at = ev.acked_at();
        let sent_at = ev.sent_at();
        let Some(records) = ev.records() else {
            return;
        };
        let mut measured_records: u64 = 0;
        for rec in records {
            self.max_append_seq = Some(
                self.max_append_seq
                    .map_or(rec.seq_num, |max| max.max(rec.seq_num)),
            );
            let measured = self
                .warmup_until
                .is_none_or(|cutoff| rec.submitted_at >= cutoff);
            if measured {
                measured_records += 1;
                self.ack_total
                    .record(acked_at.saturating_duration_since(rec.submitted_at));
                if let Some(received_at) = self.pending_reads.remove(&rec.seq_num) {
                    self.e2e_total
                        .record(received_at.saturating_duration_since(rec.submitted_at));
                    self.e2e_wire
                        .record(received_at.saturating_duration_since(sent_at));
                } else if self.max_read_seq.is_some_and(|max| rec.seq_num <= max) {
                    // Reader already passed this sequence number (for example, its early read
                    // entry was evicted when `pending_reads` filled).
                } else if self.max_pending == 0 {
                    self.dropped_e2e += 1;
                } else {
                    if self.pending_appends.len() >= self.max_pending
                        && self.pending_appends.pop_first().is_some()
                    {
                        self.dropped_e2e += 1;
                    }
                    self.pending_appends.insert(
                        rec.seq_num,
                        AppendRecordInstants {
                            submitted_at: rec.submitted_at,
                            sent_at,
                        },
                    );
                }
            } else {
                // Warmup record: clean up any early read entry; `max_append_seq` ensures any
                // subsequent read skips it without storing per-record warmup state.
                self.pending_reads.remove(&rec.seq_num);
            }
        }
        self.ack_wire.record_n(
            acked_at.saturating_duration_since(sent_at),
            measured_records,
        );
    }

    fn on_read(&mut self, ev: &ReadTimingEvent) {
        let received_at = ev.received_at();
        for seq_num in ev.seq_nums() {
            self.max_read_seq = Some(self.max_read_seq.map_or(seq_num, |max| max.max(seq_num)));
            if let Some(append) = self.pending_appends.remove(&seq_num) {
                self.e2e_total
                    .record(received_at.saturating_duration_since(append.submitted_at));
                self.e2e_wire
                    .record(received_at.saturating_duration_since(append.sent_at));
            } else if self.max_append_seq.is_some_and(|max| seq_num <= max) {
                // Already processed by `on_append` (either warmup or evicted from
                // `pending_appends`).
            } else if self.max_pending == 0 {
                self.dropped_e2e += 1;
            } else {
                if self.pending_reads.len() >= self.max_pending
                    && self.pending_reads.pop_first().is_some()
                {
                    self.dropped_e2e += 1;
                }
                self.pending_reads.insert(seq_num, received_at);
            }
        }
    }

    fn dropped_e2e_samples(&self) -> u64 {
        self.dropped_e2e
    }

    fn ack_snapshot(&self) -> Option<LatencyPairSnapshot> {
        Some(LatencyPairSnapshot {
            total: self.ack_total.snapshot()?,
            wire: self.ack_wire.snapshot()?,
        })
    }

    fn e2e_snapshot(&self) -> Option<LatencyPairSnapshot> {
        Some(LatencyPairSnapshot {
            total: self.e2e_total.snapshot()?,
            wire: self.e2e_wire.snapshot()?,
        })
    }
}

fn duration_nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// Quantize nanoseconds to the display precision of [`format_latency_duration`] so the percentile
/// map stays compact across long, high-rate benchmarks while preserving every displayed digit.
fn bucket_nanos(nanos: u64) -> u64 {
    if nanos < 1_000 {
        nanos
    } else if nanos < 1_000_000 {
        (nanos / 100) * 100
    } else if nanos < 1_000_000_000 {
        (nanos / 10_000) * 10_000
    } else {
        (nanos / 1_000_000) * 1_000_000
    }
}

fn format_latency_duration(duration: Duration) -> String {
    let nanos = duration_nanos(duration);
    if nanos < 1_000 {
        format!("{nanos}ns")
    } else if nanos < 1_000_000 {
        format!("{:.1}us", nanos as f64 / 1_000.0)
    } else if nanos < 1_000_000_000 {
        format!("{:.2}ms", nanos as f64 / 1_000_000.0)
    } else {
        format!("{:.2}s", duration.as_secs_f64())
    }
}

fn format_latency_cell(value: Option<Duration>, colored: bool) -> (String, usize) {
    match value {
        Some(value) => {
            let plain = format!("{:>9}", format_latency_duration(value));
            let width = plain.len();
            if colored {
                (plain.green().bold().to_string(), width)
            } else {
                (plain, width)
            }
        }
        None => {
            let plain = format!("{:>9}", "-");
            let width = plain.len();
            (plain, width)
        }
    }
}

fn format_latency_stat_row(
    key: &str,
    total: Option<Duration>,
    wire: Option<Duration>,
    colored: bool,
) -> (String, usize) {
    let (total_str, total_w) = format_latency_cell(total, colored);
    let (wire_str, wire_w) = format_latency_cell(wire, colored);
    let prefix = format!("{key:7}: ");
    let width = prefix.len() + total_w + 2 + wire_w;
    (format!("{prefix}{total_str}  {wire_str}"), width)
}

#[derive(Debug, Clone, Copy)]
enum LatencyTableLayout {
    SideBySide,
    Stacked,
}

fn latency_table_layout() -> LatencyTableLayout {
    let width = terminal_size::terminal_size()
        .map(|(terminal_size::Width(width), _)| width as usize)
        .unwrap_or(usize::MAX);

    if width >= LATENCY_TABLE_SIDE_BY_SIDE_WIDTH {
        LatencyTableLayout::SideBySide
    } else {
        LatencyTableLayout::Stacked
    }
}

fn latency_header(title: &str, snapshot: Option<&LatencyPairSnapshot>) -> String {
    format!(
        "{title} (n={})",
        snapshot.map_or(0, |snapshot| snapshot.total.count)
    )
}

fn latency_subheader() -> (String, usize) {
    let line = format!("{:7}  {:>9}  {:>9}", "", "total", "wire");
    let width = line.len();
    (line, width)
}

fn latency_table_rows(
    snapshot: Option<&LatencyPairSnapshot>,
    colored: bool,
) -> Vec<(String, usize)> {
    let total = snapshot.map(|s| &s.total.stats);
    let wire = snapshot.map(|s| &s.wire.stats);

    vec![
        format_latency_stat_row("min", total.map(|s| s.min), wire.map(|s| s.min), colored),
        format_latency_stat_row("p50", total.map(|s| s.p50), wire.map(|s| s.p50), colored),
        format_latency_stat_row("p90", total.map(|s| s.p90), wire.map(|s| s.p90), colored),
        format_latency_stat_row("p99", total.map(|s| s.p99), wire.map(|s| s.p99), colored),
        format_latency_stat_row("max", total.map(|s| s.max), wire.map(|s| s.max), colored),
    ]
}

fn format_latency_header(line: String) -> String {
    line.yellow().bold().to_string()
}

fn format_latency_header_cell(line: String) -> String {
    format!("{line:<LATENCY_TABLE_COLUMN_WIDTH$}")
        .yellow()
        .bold()
        .to_string()
}

fn pad_column(cell: String, visible_width: usize) -> String {
    let pad = LATENCY_TABLE_COLUMN_WIDTH.saturating_sub(visible_width);
    format!("{cell}{}", " ".repeat(pad))
}

fn format_latency_tables(
    ack: Option<&LatencyPairSnapshot>,
    e2e: Option<&LatencyPairSnapshot>,
    layout: LatencyTableLayout,
    colored: bool,
) -> Vec<String> {
    let ack_header = latency_header("Ack Latency Statistics", ack);
    let e2e_header = latency_header("End-to-End Latency Statistics", e2e);
    let (sub, sub_w) = latency_subheader();
    let ack_rows = latency_table_rows(ack, colored);
    let e2e_rows = latency_table_rows(e2e, colored);

    match layout {
        LatencyTableLayout::SideBySide => {
            let mut lines = Vec::with_capacity(7);
            lines.push(format!(
                "{}{LATENCY_TABLE_GAP}{}",
                format_latency_header_cell(ack_header),
                format_latency_header(e2e_header)
            ));
            let sub_left = if colored {
                sub.dimmed().to_string()
            } else {
                sub.clone()
            };
            let sub_right = if colored {
                sub.dimmed().to_string()
            } else {
                sub
            };
            lines.push(format!(
                "{}{LATENCY_TABLE_GAP}{}",
                pad_column(sub_left, sub_w),
                sub_right
            ));

            for ((ack_row, ack_w), (e2e_row, _)) in ack_rows.into_iter().zip(e2e_rows) {
                lines.push(format!(
                    "{}{LATENCY_TABLE_GAP}{}",
                    pad_column(ack_row, ack_w),
                    e2e_row
                ));
            }

            lines
        }
        LatencyTableLayout::Stacked => {
            let mut lines = Vec::with_capacity(15);
            let sub_styled = if colored {
                sub.dimmed().to_string()
            } else {
                sub
            };
            lines.push(format_latency_header(ack_header));
            lines.push(sub_styled.clone());
            lines.extend(ack_rows.into_iter().map(|(row, _)| row));
            lines.push(String::new());
            lines.push(format_latency_header(e2e_header));
            lines.push(sub_styled);
            lines.extend(e2e_rows.into_iter().map(|(row, _)| row));
            lines
        }
    }
}

struct LiveLatencyTables {
    layout: LatencyTableLayout,
    lines: Vec<ProgressBar>,
}

impl LiveLatencyTables {
    fn new(multi: &MultiProgress, layout: LatencyTableLayout) -> Self {
        let line_count = match layout {
            LatencyTableLayout::SideBySide => 7,
            LatencyTableLayout::Stacked => 15,
        };
        let lines = (0..line_count)
            .map(|_| {
                multi.add(
                    ProgressBar::no_length().with_style(
                        ProgressStyle::default_bar()
                            .template("{msg}")
                            .expect("valid template"),
                    ),
                )
            })
            .collect();

        let tables = Self { layout, lines };
        tables.update(None, None);
        tables
    }

    fn update(&self, ack: Option<&LatencyPairSnapshot>, e2e: Option<&LatencyPairSnapshot>) {
        for (bar, line) in
            self.lines
                .iter()
                .zip(format_latency_tables(ack, e2e, self.layout, false))
        {
            bar.set_message(line);
        }
    }

    fn finish_and_clear(&self) {
        for line in &self.lines {
            line.finish_and_clear();
        }
    }
}

fn body_size(record_size: usize) -> usize {
    record_size.saturating_sub(RECORD_OVERHEAD_BYTES)
}

fn record_body(record_size: usize, rng: &mut rand::rngs::StdRng) -> Bytes {
    let mut body = vec![0u8; body_size(record_size)];
    rng.fill_bytes(&mut body);
    Bytes::from(body)
}

fn new_record(body: Bytes, hash: u64) -> AppendRecord {
    AppendRecord::new(body)
        .with_headers([Header::new(HASH_HEADER_NAME, hash.to_be_bytes().to_vec())])
}

fn record_hash(record: &SequencedRecord) -> Result<u64, String> {
    let header = record
        .headers
        .iter()
        .find(|h| h.name.as_ref() == HASH_HEADER_NAME)
        .ok_or_else(|| "missing bench hash header".to_string())?;
    let value = header.value.as_ref();
    if value.len() != HEADER_VALUE_LEN {
        return Err(format!("invalid bench hash header length: {}", value.len()));
    }
    Ok(u64::from_be_bytes(
        value.try_into().expect("length checked"),
    ))
}

fn chain_hash(prev_hash: u64, body: &[u8]) -> u64 {
    let mut hasher = Xxh3Default::new();
    hasher.update(&prev_hash.to_be_bytes());
    hasher.update(body);
    hasher.digest()
}

fn bench_write(
    stream: S2Stream,
    record_size: usize,
    target_mibps: NonZeroU64,
    linger: Duration,
    mut stop_rx: watch::Receiver<bool>,
    write_done_tx: watch::Sender<Option<u64>>,
) -> impl Stream<Item = Result<BenchWriteSample, CliError>> + Send {
    let metered_size =
        new_record(Bytes::from(vec![0u8; body_size(record_size)]), 0).metered_bytes();
    assert_eq!(metered_size, record_size);

    let producer = stream.producer(ProducerConfig::default().with_linger(linger));

    async_stream::stream! {
        let producer = match producer {
            Ok(producer) => producer,
            Err(e) => {
                yield Err(CliError::op(OpKind::Bench, e));
                return;
            }
        };
        let target_bps = target_mibps.get() as f64 * 1024.0 * 1024.0;

        let throughput_start = Instant::now();
        let mut progress_tick = tokio::time::interval(Duration::from_millis(100));
        progress_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut last_reported_records: u64 = 0;

        let mut rng = rand::rngs::StdRng::seed_from_u64(0);
        let mut prev_hash: u64 = 0;
        let mut bytes_submitted: u64 = 0;

        // Submit until the benchmark duration elapses (or stop is signaled). Latencies are
        // observed asynchronously via `TimingConfig::with_on_append`, so tickets need not be
        // boxed or tracked per record.
        loop {
            if *stop_rx.borrow_and_update() {
                break;
            }
            if let Some(err) = producer.state().status.failure() {
                yield Err(CliError::op(OpKind::Bench, err.clone()));
                return;
            }

            let throttle_delay = if bytes_submitted == 0 {
                None
            } else {
                let expected_elapsed = Duration::from_secs_f64(bytes_submitted as f64 / target_bps);
                expected_elapsed.checked_sub(throughput_start.elapsed())
            };

            tokio::select! {
                biased;

                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow_and_update() {
                        break;
                    }
                }

                _ = progress_tick.tick() => {
                    let st = producer.state();
                    if let Some(err) = st.status.failure() {
                        yield Err(CliError::op(OpKind::Bench, err.clone()));
                        return;
                    }
                    if st.acked_records > last_reported_records {
                        last_reported_records = st.acked_records;
                        yield Ok(BenchWriteSample {
                            bytes: st.acked_records * record_size as u64,
                            records: st.acked_records,
                            elapsed: throughput_start.elapsed(),
                            chain_hash: None,
                        });
                    }
                }

                _ = tokio::time::sleep(throttle_delay.unwrap_or(Duration::ZERO)), if throttle_delay.is_some() => {}

                permit = producer.reserve(record_size), if throttle_delay.is_none() => {
                    match permit {
                        Ok(permit) => {
                            let body = record_body(record_size, &mut rng);
                            let hash = chain_hash(prev_hash, body.as_ref());
                            prev_hash = hash;
                            let record = new_record(body, hash);
                            if let Err(e) = permit.submit(record) {
                                let err = producer.state().status.failure().cloned().unwrap_or(e);
                                yield Err(CliError::op(OpKind::Bench, err));
                                return;
                            }
                            bytes_submitted += record_size as u64;
                        }
                        Err(e) => {
                            let err = producer.state().status.failure().cloned().unwrap_or(e);
                            yield Err(CliError::op(OpKind::Bench, err));
                            return;
                        }
                    }
                }
            }
        }

        // Gracefully close the producer: cuts any lingering partial batch immediately, drains all
        // accepted records, and guarantees every `on_append` callback has returned before `close()`
        // resolves.
        let close_fut = producer.close();
        tokio::pin!(close_fut);
        loop {
            tokio::select! {
                biased;

                res = &mut close_fut => {
                    if let Err(e) = res {
                        yield Err(CliError::op(OpKind::Bench, e));
                        return;
                    }
                    break;
                }

                _ = progress_tick.tick() => {
                    let st = producer.state();
                    if st.acked_records > last_reported_records {
                        last_reported_records = st.acked_records;
                        yield Ok(BenchWriteSample {
                            bytes: st.acked_records * record_size as u64,
                            records: st.acked_records,
                            elapsed: throughput_start.elapsed(),
                            chain_hash: None,
                        });
                    }
                }
            }
        }

        let st = producer.state();
        let total_records = st.acked_records;
        let next_seq_num = st.last_ack.as_ref().map_or(0, |ack| ack.end.seq_num);
        let _ = write_done_tx.send(Some(next_seq_num));
        yield Ok(BenchWriteSample {
            bytes: total_records * record_size as u64,
            records: total_records,
            elapsed: throughput_start.elapsed(),
            chain_hash: Some(prev_hash),
        });
    }
}

fn bench_read(
    stream: S2Stream,
    record_size: usize,
    write_done_rx: watch::Receiver<Option<u64>>,
) -> impl Stream<Item = Result<BenchReadSample, CliError>> + Send {
    bench_read_inner(
        stream,
        record_size,
        ReadInput::new(ReadStart::SeqNum(0)),
        Some(write_done_rx),
    )
}

fn bench_read_catchup(
    stream: S2Stream,
    record_size: usize,
) -> impl Stream<Item = Result<BenchReadSample, CliError>> + Send {
    bench_read_inner(
        stream,
        record_size,
        ReadInput::new(ReadStart::SeqNum(0)).with_wait_secs(0),
        None,
    )
}

fn bench_read_inner(
    stream: S2Stream,
    record_size: usize,
    read_input: ReadInput,
    mut write_done_rx: Option<watch::Receiver<Option<u64>>>,
) -> impl Stream<Item = Result<BenchReadSample, CliError>> + Send {
    async_stream::stream! {
        let mut read_session = stream
            .read_batch_session(read_input)
            .map_err(|e| CliError::op(OpKind::Bench, e))?;

        let mut total_bytes: u64 = 0;
        let mut total_records: u64 = 0;
        let mut expected_records: Option<u64> = None;
        let throughput_start = Instant::now();
        let mut last_yield = Instant::now();
        let mut prev_hash: u64 = 0;

        loop {
            if let Some(expected) = write_done_rx.as_mut().and_then(|rx| *rx.borrow_and_update()) {
                expected_records = Some(expected);
                write_done_rx = None;
            }
            if expected_records.is_some_and(|expected| total_records >= expected) {
                break;
            }

            enum NextStep {
                Batch(Option<Result<s2_sdk::types::ReadBatch, s2_sdk::error::ReadError>>),
                CheckDone,
                SenderClosed,
            }

            let step = match write_done_rx.as_mut() {
                Some(rx) => tokio::select! {
                    changed = rx.changed() => match changed {
                        Ok(()) => NextStep::CheckDone,
                        Err(_) => NextStep::SenderClosed,
                    },
                    batch_result = read_session.next() => NextStep::Batch(batch_result),
                },
                None => NextStep::Batch(read_session.next().await),
            };
            let batch_result = match step {
                NextStep::CheckDone => continue,
                NextStep::SenderClosed => {
                    if let Some(expected) =
                        write_done_rx.as_mut().and_then(|rx| *rx.borrow_and_update())
                    {
                        expected_records = Some(expected);
                        write_done_rx = None;
                        continue;
                    }
                    break;
                }
                NextStep::Batch(batch_result) => batch_result,
            };

            match batch_result {
                Some(Ok(batch)) => {
                    let batch_records = batch.records.len() as u64;
                    let mut batch_bytes: u64 = 0;
                    let expected_body_size = body_size(record_size);
                    for record in &batch.records {
                        if record.body.len() != expected_body_size {
                            yield Err(CliError::BenchVerification(format!(
                                "unexpected record body size at seq_num {}: expected {}, got {}",
                                record.seq_num,
                                expected_body_size,
                                record.body.len()
                            )));
                            return;
                        }

                        let header_hash = match record_hash(record) {
                            Ok(hash) => hash,
                            Err(err) => {
                                yield Err(CliError::BenchVerification(format!(
                                    "invalid bench hash at seq_num {}: {err}",
                                    record.seq_num
                                )));
                                return;
                            }
                        };

                        if record.seq_num > 0 && header_hash == prev_hash {
                            yield Err(CliError::BenchVerification(format!(
                                "duplicate record hash at seq_num {}",
                                record.seq_num
                            )));
                            return;
                        }

                        let computed_hash = chain_hash(prev_hash, record.body.as_ref());
                        if computed_hash != header_hash {
                            yield Err(CliError::BenchVerification(format!(
                                "unexpected record hash at seq_num {}",
                                record.seq_num
                            )));
                            return;
                        }
                        prev_hash = computed_hash;
                        batch_bytes += record_size as u64;
                    }
                    total_bytes += batch_bytes;
                    total_records += batch_records;

                    if last_yield.elapsed() >= Duration::from_millis(100) {
                        last_yield = Instant::now();
                        yield Ok(BenchReadSample {
                            bytes: total_bytes,
                            records: total_records,
                            elapsed: throughput_start.elapsed(),
                            chain_hash: None,
                        });
                    }
                }
                // Compatibility with older servers that still return an initial 416 instead of
                // a tail heartbeat for no-wait reads at the tail.
                Some(Err(s2_sdk::error::ReadError::ReadUnwritten(_)))
                    if total_records == 0 =>
                {
                    break;
                }
                Some(Err(e)) => {
                    yield Err(CliError::op(OpKind::Bench, e));
                    return;
                }
                None => break,
            }
        }

        yield Ok(BenchReadSample {
            bytes: total_bytes,
            records: total_records,
            elapsed: throughput_start.elapsed(),
            chain_hash: Some(prev_hash),
        });
    }
}

pub async fn run(
    stream: S2Stream,
    record_size: usize,
    target_mibps: NonZeroU64,
    linger: Duration,
    duration: Duration,
    warmup: Duration,
    catchup_delay: Duration,
) -> Result<(), CliError> {
    assert!(record_size <= BatchLimits::MAX.bytes);

    let bench_start = Instant::now();
    let warmup_until = (!warmup.is_zero()).then(|| bench_start + warmup);

    let multi =
        MultiProgress::with_draw_target(ProgressDrawTarget::stderr_with_hz(LIVE_UI_REFRESH_HZ));

    let write_bar = multi.add(
        ProgressBar::no_length().with_style(
            ProgressStyle::default_bar()
                .template("{msg}")
                .expect("valid template"),
        ),
    );
    let read_bar = multi.add(
        ProgressBar::no_length().with_style(
            ProgressStyle::default_bar()
                .template("{msg}")
                .expect("valid template"),
        ),
    );
    fn blank_bar(multi: &MultiProgress) -> ProgressBar {
        multi.add(
            ProgressBar::no_length().with_style(
                ProgressStyle::default_bar()
                    .template("{msg}")
                    .expect("valid template"),
            ),
        )
    }

    let latency_gap = blank_bar(&multi);
    let latency_tables = LiveLatencyTables::new(&multi, latency_table_layout());

    fn update_bench_bar<T: BenchSample>(
        bar: &ProgressBar,
        label: impl std::fmt::Display,
        sample: &T,
    ) {
        bar.set_message(format!(
            "{label}: {:.2} MiB/s, {:.0} records/s ({} bytes, {} records in {:.2}s)",
            sample.mib_per_sec(),
            sample.records_per_sec(),
            sample.bytes(),
            sample.records(),
            sample.elapsed().as_secs_f64(),
        ));
    }

    fn finish_live_bars(bars: &[&ProgressBar], latency_tables: &LiveLatencyTables) {
        for bar in bars {
            bar.finish_and_clear();
        }
        latency_tables.finish_and_clear();
    }

    fn update_live_bars(
        write_bar: &ProgressBar,
        read_bar: &ProgressBar,
        latency_tables: &LiveLatencyTables,
        write_sample: Option<&BenchWriteSample>,
        read_sample: Option<&BenchReadSample>,
        correlator: &LatencyCorrelator,
    ) {
        if let Some(sample) = write_sample {
            update_bench_bar(write_bar, "Write".bold().blue(), sample);
        }
        if let Some(sample) = read_sample {
            update_bench_bar(read_bar, "Read".bold().green(), sample);
        }
        let ack_snapshot = correlator.ack_snapshot();
        let e2e_snapshot = correlator.e2e_snapshot();
        latency_tables.update(ack_snapshot.as_ref(), e2e_snapshot.as_ref());
    }

    let mut write_sample: Option<BenchWriteSample> = None;
    let mut read_sample: Option<BenchReadSample> = None;
    let mut correlator = LatencyCorrelator::new(warmup_until);
    let mut write_chain_hash: Option<u64> = None;
    let mut read_chain_hash: Option<u64> = None;

    enum BenchEvent {
        Write(Result<BenchWriteSample, CliError>),
        Read(Result<BenchReadSample, CliError>),
        AppendTiming(AppendTimingEvent),
        ReadTiming(ReadTimingEvent),
        WriteDone,
        ReadDone,
    }

    let (tx, mut rx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = watch::channel(false);
    let (write_done_tx, write_done_rx) = watch::channel(None);

    let observed_write_stream = stream.with_timing(
        TimingConfig::new()
            .with_on_append({
                let tx = tx.clone();
                move |ev| {
                    let _ = tx.send(BenchEvent::AppendTiming(ev.clone()));
                }
            })
            .without_on_read(),
    );
    let observed_read_stream =
        stream.with_timing(TimingConfig::new().without_on_append().with_on_read({
            let tx = tx.clone();
            move |ev| {
                let _ = tx.send(BenchEvent::ReadTiming(ev.clone()));
            }
        }));

    let write_stream = bench_write(
        observed_write_stream,
        record_size,
        target_mibps,
        linger,
        stop_rx,
        write_done_tx,
    );
    let read_stream = bench_read(observed_read_stream, record_size, write_done_rx);

    let write_tx = tx.clone();
    let write_handle = tokio::spawn(async move {
        let mut write_stream = std::pin::pin!(write_stream);
        while let Some(sample) = write_stream.next().await {
            if write_tx.send(BenchEvent::Write(sample)).is_err() {
                return;
            }
        }
        let _ = write_tx.send(BenchEvent::WriteDone);
    });
    let read_tx = tx.clone();
    let read_handle = tokio::spawn(async move {
        let mut read_stream = std::pin::pin!(read_stream);
        while let Some(sample) = read_stream.next().await {
            if read_tx.send(BenchEvent::Read(sample)).is_err() {
                return;
            }
        }
        let _ = read_tx.send(BenchEvent::ReadDone);
    });
    drop(tx);

    let deadline = bench_start + warmup + duration;
    let mut stop_sent = false;
    let mut write_done = false;
    let mut read_done = false;
    let mut interrupted = false;
    let mut ui_tick = tokio::time::interval(Duration::from_millis(LIVE_UI_REFRESH_MS));
    ui_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        if write_done && read_done {
            break;
        }
        tokio::select! {
            _ = ui_tick.tick() => {
                update_live_bars(
                    &write_bar,
                    &read_bar,
                    &latency_tables,
                    write_sample.as_ref(),
                    read_sample.as_ref(),
                    &correlator,
                );
            }
            _ = tokio::time::sleep_until(deadline), if !stop_sent => {
                stop_sent = true;
                let _ = stop_tx.send(true);
            }
            _ = tokio::signal::ctrl_c() => {
                interrupted = true;
                let _ = stop_tx.send(true);
                write_handle.abort();
                read_handle.abort();
                break;
            }
            event = rx.recv() => {
                match event {
                    Some(BenchEvent::AppendTiming(ev)) => {
                        correlator.on_append(&ev);
                    }
                    Some(BenchEvent::ReadTiming(ev)) => {
                        correlator.on_read(&ev);
                    }
                    Some(BenchEvent::Write(Ok(sample))) => {
                        if let Some(hash) = sample.chain_hash {
                            write_chain_hash = Some(hash);
                        }
                        write_sample = Some(sample);
                    }
                    Some(BenchEvent::Write(Err(e))) => {
                        finish_live_bars(
                            &[&write_bar, &read_bar, &latency_gap],
                            &latency_tables,
                        );
                        let _ = stop_tx.send(true);
                        write_handle.abort();
                        read_handle.abort();
                        return Err(e);
                    }
                    Some(BenchEvent::WriteDone) => {
                        write_done = true;
                    }
                    Some(BenchEvent::Read(Ok(sample))) => {
                        if let Some(hash) = sample.chain_hash {
                            read_chain_hash = Some(hash);
                        }
                        read_sample = Some(sample);
                    }
                    Some(BenchEvent::Read(Err(e))) => {
                        finish_live_bars(
                            &[&write_bar, &read_bar, &latency_gap],
                            &latency_tables,
                        );
                        let _ = stop_tx.send(true);
                        write_handle.abort();
                        read_handle.abort();
                        return Err(e);
                    }
                    Some(BenchEvent::ReadDone) => read_done = true,
                    None => {
                        write_done = true;
                        read_done = true;
                    }
                }
            }
        }
    }

    let _ = write_handle.await;
    let _ = read_handle.await;

    // Drain any buffered events emitted right before Ctrl+C cancellation.
    while let Ok(event) = rx.try_recv() {
        match event {
            BenchEvent::AppendTiming(ev) => correlator.on_append(&ev),
            BenchEvent::ReadTiming(ev) => correlator.on_read(&ev),
            BenchEvent::Write(Ok(sample)) => {
                if let Some(hash) = sample.chain_hash {
                    write_chain_hash = Some(hash);
                }
                write_sample = Some(sample);
            }
            BenchEvent::Read(Ok(sample)) => {
                if let Some(hash) = sample.chain_hash {
                    read_chain_hash = Some(hash);
                }
                read_sample = Some(sample);
            }
            _ => {}
        }
    }

    finish_live_bars(&[&write_bar, &read_bar, &latency_gap], &latency_tables);

    if interrupted {
        eprintln!();
        eprintln!(
            "{}",
            "Interrupted by Ctrl+C; showing partial results.".yellow()
        );
    }

    eprintln!();
    if let Some(sample) = &write_sample {
        eprintln!(
            "{}: {:.2} MiB/s, {:.0} records/s ({} bytes, {} records in {:.2}s)",
            "Write".bold().blue(),
            sample.mib_per_sec(),
            sample.records_per_sec(),
            sample.bytes,
            sample.records,
            sample.elapsed.as_secs_f64()
        );
    }
    if let Some(sample) = &read_sample {
        eprintln!(
            "{}: {:.2} MiB/s, {:.0} records/s ({} bytes, {} records in {:.2}s)",
            "Read".bold().green(),
            sample.mib_per_sec(),
            sample.records_per_sec(),
            sample.bytes,
            sample.records,
            sample.elapsed.as_secs_f64()
        );
    }

    let ack_latency_snapshot = correlator.ack_snapshot();
    let e2e_latency_snapshot = correlator.e2e_snapshot();
    if ack_latency_snapshot.is_some() || e2e_latency_snapshot.is_some() {
        eprintln!();
        print_latency_stats(
            ack_latency_snapshot.as_ref(),
            e2e_latency_snapshot.as_ref(),
            latency_tables.layout,
        );
    }
    let dropped_e2e = correlator.dropped_e2e_samples();
    if dropped_e2e > 0 {
        eprintln!(
            "{}",
            format!(
                "Note: dropped {dropped_e2e} end-to-end latency samples because writer/reader lag exceeded the correlation window ({MAX_PENDING_CORRELATION} records)."
            )
            .yellow()
        );
    }

    if interrupted {
        return Ok(());
    }

    if let (Some(write_sample), Some(read_sample)) = (write_sample.as_ref(), read_sample.as_ref())
        && write_sample.records != read_sample.records
    {
        return Err(CliError::BenchVerification(format!(
            "live read record count mismatch: expected {}, got {}",
            write_sample.records, read_sample.records
        )));
    }

    if let (Some(expected), Some(actual)) = (write_chain_hash, read_chain_hash)
        && expected != actual
    {
        return Err(CliError::BenchVerification(format!(
            "live read hash mismatch: expected {expected}, got {actual}"
        )));
    }

    eprintln!();
    eprintln!("Waiting {:?} before catchup read...", catchup_delay);
    tokio::select! {
        _ = tokio::time::sleep(catchup_delay) => {}
        _ = tokio::signal::ctrl_c() => return Ok(()),
    }

    let catchup_bar = ProgressBar::no_length().with_style(
        ProgressStyle::default_bar()
            .template("{msg}")
            .expect("valid template"),
    );
    let mut catchup_sample: Option<BenchReadSample> = None;
    let mut catchup_chain_hash: Option<u64> = None;
    let catchup_stream = bench_read_catchup(
        stream.with_timing(TimingConfig::new().without_on_append().without_on_read()),
        record_size,
    );
    let mut catchup_stream = std::pin::pin!(catchup_stream);
    let catchup_timeout = Duration::from_secs(300);
    let catchup_deadline = tokio::time::Instant::now() + catchup_timeout;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                catchup_bar.finish_and_clear();
                return Ok(());
            }
            next = tokio::time::timeout_at(catchup_deadline, catchup_stream.next()) => {
                match next {
                    Ok(Some(Ok(sample))) => {
                        update_bench_bar(&catchup_bar, "Catchup".bold().cyan(), &sample);
                        if let Some(hash) = sample.chain_hash {
                            catchup_chain_hash = Some(hash);
                        }
                        catchup_sample = Some(sample);
                    }
                    Ok(Some(Err(e))) => {
                        catchup_bar.finish_and_clear();
                        return Err(e);
                    }
                    Ok(None) => break,
                    Err(_) => {
                        catchup_bar.finish_and_clear();
                        return Err(CliError::BenchVerification(
                            "catchup read timed out after 5 minutes".to_string(),
                        ));
                    }
                }
            }
        }
    }

    catchup_bar.finish_and_clear();
    if let Some(sample) = &catchup_sample {
        eprintln!(
            "{}: {:.2} MiB/s, {:.0} records/s ({} bytes, {} records in {:.2}s)",
            "Catchup".bold().cyan(),
            sample.mib_per_sec(),
            sample.records_per_sec(),
            sample.bytes,
            sample.records,
            sample.elapsed.as_secs_f64()
        );
    } else {
        eprintln!(
            "{}: no records available for catchup read",
            "Catchup".bold().cyan()
        );
    }

    match (write_sample.as_ref(), catchup_sample.as_ref()) {
        (Some(write_sample), Some(catchup_sample))
            if write_sample.records != catchup_sample.records =>
        {
            return Err(CliError::BenchVerification(format!(
                "catchup read record count mismatch: expected {}, got {}",
                write_sample.records, catchup_sample.records
            )));
        }
        (Some(write_sample), None) if write_sample.records > 0 => {
            return Err(CliError::BenchVerification(format!(
                "catchup read returned no records but write produced {}",
                write_sample.records
            )));
        }
        _ => {}
    }

    if let (Some(expected), Some(actual)) = (write_chain_hash, catchup_chain_hash)
        && expected != actual
    {
        return Err(CliError::BenchVerification(format!(
            "catchup read hash mismatch: expected {expected}, got {actual}"
        )));
    }

    Ok(())
}

fn print_latency_stats(
    ack: Option<&LatencyPairSnapshot>,
    e2e: Option<&LatencyPairSnapshot>,
    layout: LatencyTableLayout,
) {
    for line in format_latency_tables(ack, e2e, layout, true) {
        eprintln!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use s2_sdk::types::{
        AppendAck, AppendTimingEvent, BasinName, ReadTimingEvent, RecordTiming, StreamName,
        StreamPosition,
    };
    use tokio::time::Instant;

    use super::{
        LatencyCorrelator, LatencyPairSnapshot, LatencyTableLayout, StreamingLatencyStats,
        format_latency_tables,
    };

    #[test]
    fn streaming_latency_stats_tracks_percentiles() {
        let mut stats = StreamingLatencyStats::default();
        stats.extend((1..=10).map(Duration::from_millis));

        let snapshot = stats.snapshot().expect("stats available");

        assert_eq!(snapshot.count, 10);
        assert_eq!(snapshot.stats.min, Duration::from_millis(1));
        assert_eq!(snapshot.stats.p50, Duration::from_millis(5));
        assert_eq!(snapshot.stats.p90, Duration::from_millis(9));
        assert_eq!(snapshot.stats.p99, Duration::from_millis(10));
        assert_eq!(snapshot.stats.max, Duration::from_millis(10));
    }

    #[test]
    fn streaming_latency_stats_counts_duplicate_samples_and_clamps_single_subbucket() {
        let mut stats = StreamingLatencyStats::default();
        stats.extend([
            Duration::from_millis(1),
            Duration::from_millis(5),
            Duration::from_millis(5),
            Duration::from_millis(10),
        ]);

        let snapshot = stats.snapshot().expect("stats available");

        assert_eq!(snapshot.count, 4);
        assert_eq!(snapshot.stats.p50, Duration::from_millis(5));
        assert_eq!(snapshot.stats.p90, Duration::from_millis(10));
        assert_eq!(snapshot.stats.p99, Duration::from_millis(10));

        // Exact min/max and clamped percentiles on a single sub-bucket sample.
        let mut single = StreamingLatencyStats::default();
        let exact = Duration::from_nanos(1_234_567);
        single.record(exact);
        let snap = single.snapshot().expect("single snapshot");
        assert_eq!(snap.stats.min, exact);
        assert_eq!(snap.stats.p50, exact);
        assert_eq!(snap.stats.p90, exact);
        assert_eq!(snap.stats.p99, exact);
        assert_eq!(snap.stats.max, exact);
    }

    #[test]
    fn latency_correlator_handles_both_orders_and_split_batches() {
        let t0 = Instant::now();
        let basin: BasinName = "test-basin".parse().unwrap();
        let stream: StreamName = "bench/test".parse().unwrap();

        let mut corr = LatencyCorrelator::default();

        // Batch 1 (seqs 0..2): read arrives BEFORE append ack (received_at < acked_at), split
        // across two single-record read batches.
        let r0 = ReadTimingEvent::new(
            "read_batch_session",
            basin.clone(),
            stream.clone(),
            0,
            1,
            128,
            t0 + Duration::from_millis(15),
        );
        let r1 = ReadTimingEvent::new(
            "read_batch_session",
            basin.clone(),
            stream.clone(),
            1,
            1,
            128,
            t0 + Duration::from_millis(18),
        );
        corr.on_read(&r0);
        corr.on_read(&r1);
        assert!(corr.ack_snapshot().is_none());
        assert!(corr.e2e_snapshot().is_none());

        let a0 = AppendTimingEvent::new(
            "producer",
            basin.clone(),
            stream.clone(),
            AppendAck::new(
                StreamPosition::new(0, 1),
                StreamPosition::new(2, 1),
                StreamPosition::new(2, 1),
            ),
            256,
            2,
            t0,
        )
        .with_submitted_at(t0 + Duration::from_millis(5))
        .with_accepted_at(t0 + Duration::from_millis(5))
        .with_first_sent_at(t0 + Duration::from_millis(5))
        .with_sent_at(t0 + Duration::from_millis(5))
        .with_acked_at(t0 + Duration::from_millis(20))
        .with_records([
            RecordTiming::new(0, t0, t0),
            RecordTiming::new(
                1,
                t0 + Duration::from_millis(2),
                t0 + Duration::from_millis(2),
            ),
        ]);
        corr.on_append(&a0);

        // Batch 2 (seq 2): append ack arrives BEFORE read.
        let a1 = AppendTimingEvent::new(
            "producer",
            basin.clone(),
            stream.clone(),
            AppendAck::new(
                StreamPosition::new(2, 2),
                StreamPosition::new(3, 2),
                StreamPosition::new(3, 2),
            ),
            128,
            1,
            t0 + Duration::from_millis(30),
        )
        .with_submitted_at(t0 + Duration::from_millis(30))
        .with_accepted_at(t0 + Duration::from_millis(30))
        .with_first_sent_at(t0 + Duration::from_millis(30))
        .with_sent_at(t0 + Duration::from_millis(30))
        .with_acked_at(t0 + Duration::from_millis(40))
        .with_records([RecordTiming::new(
            2,
            t0 + Duration::from_millis(26),
            t0 + Duration::from_millis(26),
        )]);
        corr.on_append(&a1);

        let r2 = ReadTimingEvent::new(
            "read_batch_session",
            basin,
            stream,
            2,
            1,
            128,
            t0 + Duration::from_millis(42),
        );
        corr.on_read(&r2);

        assert!(corr.pending_appends.is_empty());
        assert!(corr.pending_reads.is_empty());

        let ack = corr.ack_snapshot().expect("ack stats");
        assert_eq!(ack.total.count, 3);
        assert_eq!(ack.wire.count, 3);
        // Ack total: [20ms, 18ms, 14ms] -> min 14ms, max 20ms.
        assert_eq!(ack.total.stats.min, Duration::from_millis(14));
        assert_eq!(ack.total.stats.max, Duration::from_millis(20));
        // Ack wire: [15ms, 15ms, 10ms] -> min 10ms, p50 15ms, max 15ms.
        assert_eq!(ack.wire.stats.min, Duration::from_millis(10));
        assert_eq!(ack.wire.stats.p50, Duration::from_millis(15));
        assert_eq!(ack.wire.stats.max, Duration::from_millis(15));

        let e2e = corr.e2e_snapshot().expect("e2e stats");
        assert_eq!(e2e.total.count, 3);
        assert_eq!(e2e.wire.count, 3);
        // E2E total: [15ms, 16ms, 16ms] -> min 15ms, max 16ms.
        assert_eq!(e2e.total.stats.min, Duration::from_millis(15));
        assert_eq!(e2e.total.stats.max, Duration::from_millis(16));
        // E2E wire: [10ms, 13ms, 12ms] -> min 10ms, p50 12ms, max 13ms.
        assert_eq!(e2e.wire.stats.min, Duration::from_millis(10));
        assert_eq!(e2e.wire.stats.p50, Duration::from_millis(12));
        assert_eq!(e2e.wire.stats.max, Duration::from_millis(13));
    }

    #[test]
    fn latency_correlator_excludes_warmup_records_without_leaking() {
        let t0 = Instant::now();
        let warmup_until = t0 + Duration::from_secs(1);
        let basin: BasinName = "test-basin".parse().unwrap();
        let stream: StreamName = "bench/test".parse().unwrap();

        let mut corr = LatencyCorrelator::new(Some(warmup_until));

        // Seq 0 (warmup): read arrives BEFORE append ack.
        corr.on_read(&ReadTimingEvent::new(
            "read_batch_session",
            basin.clone(),
            stream.clone(),
            0,
            1,
            128,
            t0 + Duration::from_millis(250),
        ));
        corr.on_append(
            &AppendTimingEvent::new(
                "producer",
                basin.clone(),
                stream.clone(),
                AppendAck::new(
                    StreamPosition::new(0, 1),
                    StreamPosition::new(1, 1),
                    StreamPosition::new(1, 1),
                ),
                128,
                1,
                t0 + Duration::from_millis(100),
            )
            .with_acked_at(t0 + Duration::from_millis(300))
            .with_records([RecordTiming::new(0, t0, t0)]),
        );

        // Seq 1 (warmup): append ack arrives BEFORE read (even if acked after warmup_until,
        // submitted_at < warmup_until excludes the straggler).
        corr.on_append(
            &AppendTimingEvent::new(
                "producer",
                basin.clone(),
                stream.clone(),
                AppendAck::new(
                    StreamPosition::new(1, 2),
                    StreamPosition::new(2, 2),
                    StreamPosition::new(2, 2),
                ),
                128,
                1,
                t0 + Duration::from_millis(950),
            )
            .with_acked_at(warmup_until + Duration::from_millis(50))
            .with_records([RecordTiming::new(
                1,
                t0 + Duration::from_millis(900),
                t0 + Duration::from_millis(900),
            )]),
        );
        corr.on_read(&ReadTimingEvent::new(
            "read_batch_session",
            basin.clone(),
            stream.clone(),
            1,
            1,
            128,
            warmup_until + Duration::from_millis(60),
        ));

        // Batch straddling warmup_until: seq 2 before cutoff, seq 3 at cutoff.
        corr.on_append(
            &AppendTimingEvent::new(
                "producer",
                basin.clone(),
                stream.clone(),
                AppendAck::new(
                    StreamPosition::new(2, 3),
                    StreamPosition::new(4, 3),
                    StreamPosition::new(4, 3),
                ),
                256,
                2,
                warmup_until + Duration::from_millis(2),
            )
            .with_acked_at(warmup_until + Duration::from_millis(12))
            .with_records([
                RecordTiming::new(
                    2,
                    warmup_until - Duration::from_millis(1),
                    warmup_until - Duration::from_millis(1),
                ),
                RecordTiming::new(3, warmup_until, warmup_until),
            ]),
        );
        corr.on_read(&ReadTimingEvent::new(
            "read_batch_session",
            basin,
            stream,
            2,
            2,
            256,
            warmup_until + Duration::from_millis(15),
        ));

        assert!(corr.pending_appends.is_empty());
        assert!(corr.pending_reads.is_empty());

        let ack = corr.ack_snapshot().expect("ack stats");
        assert_eq!(ack.total.count, 1);
        assert_eq!(ack.wire.count, 1);
        assert_eq!(ack.total.stats.min, Duration::from_millis(12));
        assert_eq!(ack.wire.stats.min, Duration::from_millis(10));

        let e2e = corr.e2e_snapshot().expect("e2e stats");
        assert_eq!(e2e.total.count, 1);
        assert_eq!(e2e.wire.count, 1);
        assert_eq!(e2e.total.stats.min, Duration::from_millis(15));
        assert_eq!(e2e.wire.stats.min, Duration::from_millis(13));
    }

    #[test]
    fn latency_correlator_bounds_pending_memory_and_reports_drops() {
        let t0 = Instant::now();
        let warmup_until = t0 + Duration::from_secs(1);
        let basin: BasinName = "test-basin".parse().unwrap();
        let stream: StreamName = "bench/test".parse().unwrap();

        let mut corr = LatencyCorrelator::with_capacity(Some(warmup_until), 2);

        // Warmup records never occupy `pending_appends`.
        corr.on_append(
            &AppendTimingEvent::new(
                "producer",
                basin.clone(),
                stream.clone(),
                AppendAck::new(
                    StreamPosition::new(0, 1),
                    StreamPosition::new(3, 1),
                    StreamPosition::new(3, 1),
                ),
                384,
                3,
                t0 + Duration::from_millis(5),
            )
            .with_acked_at(t0 + Duration::from_millis(10))
            .with_records([
                RecordTiming::new(0, t0, t0),
                RecordTiming::new(1, t0, t0),
                RecordTiming::new(2, t0, t0),
            ]),
        );
        assert!(corr.pending_appends.is_empty());
        assert_eq!(corr.dropped_e2e_samples(), 0);

        // Writer gets 4 measured records ahead of reader while `max_pending == 2` -> oldest 2
        // (seqs 3, 4) are evicted and counted, keeping only seqs 5, 6.
        corr.on_append(
            &AppendTimingEvent::new(
                "producer",
                basin.clone(),
                stream.clone(),
                AppendAck::new(
                    StreamPosition::new(3, 2),
                    StreamPosition::new(7, 2),
                    StreamPosition::new(7, 2),
                ),
                512,
                4,
                warmup_until + Duration::from_millis(5),
            )
            .with_acked_at(warmup_until + Duration::from_millis(15))
            .with_records([
                RecordTiming::new(3, warmup_until, warmup_until),
                RecordTiming::new(4, warmup_until, warmup_until),
                RecordTiming::new(5, warmup_until, warmup_until),
                RecordTiming::new(6, warmup_until, warmup_until),
            ]),
        );
        assert_eq!(corr.pending_appends.len(), 2);
        assert_eq!(corr.dropped_e2e_samples(), 2);

        // Reader catches up over all 7 records: warmup (0..3) and evicted (3..5) are skipped
        // without re-buffering into `pending_reads`, while 5..7 correlate cleanly.
        corr.on_read(&ReadTimingEvent::new(
            "read_batch_session",
            basin,
            stream,
            0,
            7,
            896,
            warmup_until + Duration::from_millis(20),
        ));
        assert!(corr.pending_appends.is_empty());
        assert!(corr.pending_reads.is_empty());
        assert_eq!(corr.ack_snapshot().expect("ack").total.count, 4);
        assert_eq!(corr.e2e_snapshot().expect("e2e").total.count, 2);
        assert_eq!(corr.dropped_e2e_samples(), 2);
    }

    #[test]
    fn latency_tables_can_render_side_by_side() {
        let mut ack_total = StreamingLatencyStats::default();
        ack_total.extend((1..=10).map(Duration::from_millis));
        let mut ack_wire = StreamingLatencyStats::default();
        ack_wire.extend((1..=10).map(|ms| Duration::from_micros(ms * 500)));
        let ack = LatencyPairSnapshot {
            total: ack_total.snapshot().expect("ack total"),
            wire: ack_wire.snapshot().expect("ack wire"),
        };

        let mut e2e_total = StreamingLatencyStats::default();
        e2e_total.extend((11..=20).map(Duration::from_millis));
        let mut e2e_wire = StreamingLatencyStats::default();
        e2e_wire.extend((6..=15).map(Duration::from_millis));
        let e2e = LatencyPairSnapshot {
            total: e2e_total.snapshot().expect("e2e total"),
            wire: e2e_wire.snapshot().expect("e2e wire"),
        };

        let lines = format_latency_tables(
            Some(&ack),
            Some(&e2e),
            LatencyTableLayout::SideBySide,
            false,
        );

        assert_eq!(lines.len(), 7);
        assert!(lines[0].contains("Ack Latency Statistics (n=10)"));
        assert!(lines[0].contains("End-to-End Latency Statistics (n=10)"));
        assert!(lines[1].contains("total") && lines[1].contains("wire"));
        assert!(lines[2].contains("min"));
        assert!(lines[2].contains("1.00ms"));
        assert!(lines[2].contains("500.0us"));
        assert!(lines[2].contains("11.00ms"));
        assert!(lines[2].contains("6.00ms"));
    }
}
