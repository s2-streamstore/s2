use std::collections::BTreeMap;

use crate::access::AccessTokenId;

#[derive(Clone, Copy, Debug)]
// `Seconds` is a real pre-GA variant, not a manual `#[non_exhaustive]` sentinel.
#[allow(clippy::manual_non_exhaustive)]
pub enum MetricUnit {
    Bytes,
    Operations,
    #[doc(hidden)]
    Seconds,
    Usd,
}

#[derive(Clone, Copy, Debug, strum::IntoStaticStr)]
pub enum TimeseriesInterval {
    #[strum(serialize = "minute")]
    Minute,
    #[strum(serialize = "hour")]
    Hour,
    #[strum(serialize = "day")]
    Day,
}

#[derive(Debug, Clone)]
pub struct ScalarMetric {
    pub name: String,
    pub unit: MetricUnit,
    pub value: f64,
}

#[derive(Debug, Clone)]
pub struct AccumulationMetric {
    pub name: String,
    pub unit: MetricUnit,
    pub interval: TimeseriesInterval,
    pub values: Vec<(u32, f64)>,
}

#[derive(Debug, Clone)]
pub struct GaugeMetric {
    pub name: String,
    pub unit: MetricUnit,
    pub values: Vec<(u32, f64)>,
}

#[derive(Debug, Clone)]
pub struct LabelMetric {
    pub name: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RecordMetric {
    pub name: String,
    pub timestamp: u32,
    pub fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub enum Metric {
    Scalar(ScalarMetric),
    Accumulation(AccumulationMetric),
    Gauge(GaugeMetric),
    Label(LabelMetric),
    Record(RecordMetric),
}

pub enum AccountMetricSet {
    ActiveBasins,
    AccountOps,
    EstimatedBillableUsage,
    TokenActivity,
}

pub struct AccountMetricsRequest {
    pub set: AccountMetricSet,
    pub start: Option<u32>,
    pub end: Option<u32>,
    pub interval: Option<TimeseriesInterval>,
    pub token_ids: Vec<AccessTokenId>,
}

pub enum BasinMetricSet {
    Storage,
    AppendOps,
    BasinOps,
    ReadOps,
    ReadThroughput,
    AppendThroughput,
    #[doc(hidden)]
    ExportThroughput,
    #[doc(hidden)]
    ExportLag,
}

pub struct BasinMetricsRequest {
    pub set: BasinMetricSet,
    pub start: Option<u32>,
    pub end: Option<u32>,
    pub interval: Option<TimeseriesInterval>,
}

pub enum StreamMetricSet {
    Storage,
}

pub struct StreamMetricsRequest {
    pub set: StreamMetricSet,
    pub start: Option<u32>,
    pub end: Option<u32>,
    pub interval: Option<TimeseriesInterval>,
}

// Common response type
pub struct MetricsResponse {
    pub values: Vec<Metric>,
}
