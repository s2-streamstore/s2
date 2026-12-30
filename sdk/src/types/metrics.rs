use std::{collections::BTreeMap, ops::Range};

use jiff::Timestamp;
use s2_api::v1::{self as api, MaybeKnown};
use s2_common::access::AccessTokenId;

use super::{impl_open_string_enum_traits, timestamp_from_epoch_secs, validate_metrics_timestamp};
use crate::error::ValidationError;

/// Interval to accumulate over for timeseries metric sets.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum TimeseriesInterval {
    /// Minute.
    Minute,
    /// Hour.
    Hour,
    /// Day.
    Day,
    /// An interval this version of the SDK does not recognize, by its wire name.
    Unknown(String),
}

impl TimeseriesInterval {
    /// Return the wire name of this timeseries interval.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Minute => "minute",
            Self::Hour => "hour",
            Self::Day => "day",
            Self::Unknown(name) => name,
        }
    }

    fn from_known_str(s: &str) -> Option<Self> {
        match s {
            "minute" => Some(Self::Minute),
            "hour" => Some(Self::Hour),
            "day" => Some(Self::Day),
            _ => None,
        }
    }

    pub(crate) fn from_api(value: MaybeKnown<api::metrics::TimeseriesInterval>) -> Self {
        let value = match value {
            MaybeKnown::Known(value) => value,
            MaybeKnown::Unknown(name) => return Self::Unknown(name),
        };
        match value {
            api::metrics::TimeseriesInterval::Minute => Self::Minute,
            api::metrics::TimeseriesInterval::Hour => Self::Hour,
            api::metrics::TimeseriesInterval::Day => Self::Day,
        }
    }

    pub(crate) fn into_api(self) -> MaybeKnown<api::metrics::TimeseriesInterval> {
        let known = match self {
            Self::Minute => api::metrics::TimeseriesInterval::Minute,
            Self::Hour => api::metrics::TimeseriesInterval::Hour,
            Self::Day => api::metrics::TimeseriesInterval::Day,
            Self::Unknown(name) => return MaybeKnown::Unknown(name),
        };
        MaybeKnown::Known(known)
    }
}

impl_open_string_enum_traits!(TimeseriesInterval);

fn validate_time_range(range: Range<Timestamp>) -> Result<(u32, u32), ValidationError> {
    let start = validate_metrics_timestamp(range.start, "start")?;
    let end = validate_metrics_timestamp(range.end, "end")?;
    Ok((start, end))
}

/// Account metric set to return.
///
/// Time ranges (`start..end`) are inclusive of `start` and exclusive of `end`; sub-second
/// precision is floored to whole Unix seconds and timestamps outside `0..=u32::MAX` fail with
/// [`ValidationError`] in [`S2::get_account_metrics`](crate::S2::get_account_metrics).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AccountMetricSet {
    /// Returns a [`LabelMetric`] representing all basins which had at least one stream within the
    /// specified time range.
    ActiveBasins(Range<Timestamp>),
    /// Returns [`AccumulationMetric`]s, one per account operation type.
    ///
    /// Each metric represents a timeseries of the number of operations, with one accumulated value
    /// per interval over the requested time range.
    ///
    /// The interval defaults to [`TimeseriesInterval::Hour`] when `None`.
    AccountOps(Range<Timestamp>, Option<TimeseriesInterval>),
    /// Returns [`AccumulationMetric`]s of estimated billable usage in US dollars, one per billing
    /// dimension with usage in the requested time range, and one named `total`.
    ///
    /// Only hours whose usage has been finalized are counted, so the most recent values lag and a
    /// daily value may cover part of a day.
    ///
    /// The interval defaults to [`TimeseriesInterval::Hour`] when `None`, and may otherwise only
    /// be [`TimeseriesInterval::Day`].
    EstimatedBillableUsage(Range<Timestamp>, Option<TimeseriesInterval>),
    /// Returns one [`RecordMetric`] per given access token, outcome and source address, describing
    /// the most recent such use. Covers up to 10 most recently used addresses per token and
    /// outcome. Tokens with no recorded use are omitted. May lag by a couple of minutes.
    ///
    /// Between 1 and 50 access token IDs must be given.
    TokenActivity(Vec<AccessTokenId>),
}

impl AccountMetricSet {
    pub(crate) fn try_into_api(
        self,
    ) -> Result<api::metrics::AccountMetricSetRequest, ValidationError> {
        let (set, range, interval, token_ids) = match self {
            Self::ActiveBasins(range) => (
                api::metrics::AccountMetricSet::ActiveBasins,
                Some(range),
                None,
                Vec::new(),
            ),
            Self::AccountOps(range, interval) => (
                api::metrics::AccountMetricSet::AccountOps,
                Some(range),
                interval,
                Vec::new(),
            ),
            Self::EstimatedBillableUsage(range, interval) => (
                api::metrics::AccountMetricSet::EstimatedBillableUsage,
                Some(range),
                interval,
                Vec::new(),
            ),
            Self::TokenActivity(token_ids) => (
                api::metrics::AccountMetricSet::TokenActivity,
                None,
                None,
                token_ids,
            ),
        };
        let (start, end) = range.map(validate_time_range).transpose()?.unzip();
        Ok(api::metrics::AccountMetricSetRequest {
            set,
            start,
            end,
            interval: interval.map(TimeseriesInterval::into_api),
            token_ids,
        })
    }
}

/// Basin metric set to return.
///
/// Time ranges (`start..end`) are inclusive of `start` and exclusive of `end`; sub-second
/// precision is floored to whole Unix seconds and timestamps outside `0..=u32::MAX` fail with
/// [`ValidationError`] in [`S2::get_basin_metrics`](crate::S2::get_basin_metrics).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BasinMetricSet {
    /// Returns a [`GaugeMetric`] representing a timeseries of total stored bytes across all streams
    /// in the basin, with one observed value for each hour over the requested time range.
    Storage(Range<Timestamp>),
    /// Returns [`AccumulationMetric`]s, one per storage class.
    ///
    /// Each metric represents a timeseries of the number of append operations across all streams
    /// in the basin, with one accumulated value per interval over the requested time range.
    ///
    /// The interval defaults to [`TimeseriesInterval::Minute`] when `None`.
    AppendOps(Range<Timestamp>, Option<TimeseriesInterval>),
    /// Returns [`AccumulationMetric`]s, one per read type (unary, streaming).
    ///
    /// Each metric represents a timeseries of the number of read operations across all streams
    /// in the basin, with one accumulated value per interval over the requested time range.
    ///
    /// The interval defaults to [`TimeseriesInterval::Minute`] when `None`.
    ReadOps(Range<Timestamp>, Option<TimeseriesInterval>),
    /// Returns an [`AccumulationMetric`] representing a timeseries of total read bytes
    /// across all streams in the basin, with one accumulated value per interval
    /// over the requested time range.
    ///
    /// The interval defaults to [`TimeseriesInterval::Minute`] when `None`.
    ReadThroughput(Range<Timestamp>, Option<TimeseriesInterval>),
    /// Returns an [`AccumulationMetric`] representing a timeseries of total appended bytes
    /// across all streams in the basin, with one accumulated value per interval
    /// over the requested time range.
    ///
    /// The interval defaults to [`TimeseriesInterval::Minute`] when `None`.
    AppendThroughput(Range<Timestamp>, Option<TimeseriesInterval>),
    /// Returns [`AccumulationMetric`]s, one per basin operation type.
    ///
    /// Each metric represents a timeseries of the number of operations, with one accumulated value
    /// per interval over the requested time range.
    ///
    /// The interval defaults to [`TimeseriesInterval::Hour`] when `None`.
    BasinOps(Range<Timestamp>, Option<TimeseriesInterval>),
    /// Returns an [`AccumulationMetric`] representing a timeseries of delivered export data object
    /// bytes across the basin, with one accumulated value per interval over the requested time
    /// range.
    ///
    /// The interval defaults to [`TimeseriesInterval::Minute`] when `None`.
    #[doc(hidden)]
    ExportThroughput(Range<Timestamp>, Option<TimeseriesInterval>),
    /// Returns [`GaugeMetric`]s representing export lag percentiles (`p50`, `p90`, `max`) in
    /// seconds pooled across capturing exports in the basin, with one summary value per interval
    /// (timestamped at interval start; intervals without valid samples are omitted).
    ///
    /// The interval defaults to [`TimeseriesInterval::Minute`] when `None`.
    #[doc(hidden)]
    ExportLag(Range<Timestamp>, Option<TimeseriesInterval>),
}

impl BasinMetricSet {
    pub(crate) fn try_into_api(
        self,
    ) -> Result<api::metrics::BasinMetricSetRequest, ValidationError> {
        let (set, range, interval) = match self {
            Self::Storage(range) => (api::metrics::BasinMetricSet::Storage, range, None),
            Self::AppendOps(range, interval) => {
                (api::metrics::BasinMetricSet::AppendOps, range, interval)
            }
            Self::ReadOps(range, interval) => {
                (api::metrics::BasinMetricSet::ReadOps, range, interval)
            }
            Self::ReadThroughput(range, interval) => (
                api::metrics::BasinMetricSet::ReadThroughput,
                range,
                interval,
            ),
            Self::AppendThroughput(range, interval) => (
                api::metrics::BasinMetricSet::AppendThroughput,
                range,
                interval,
            ),
            Self::BasinOps(range, interval) => {
                (api::metrics::BasinMetricSet::BasinOps, range, interval)
            }
            Self::ExportThroughput(range, interval) => (
                api::metrics::BasinMetricSet::ExportThroughput,
                range,
                interval,
            ),
            Self::ExportLag(range, interval) => {
                (api::metrics::BasinMetricSet::ExportLag, range, interval)
            }
        };
        let (start, end) = validate_time_range(range)?;
        Ok(api::metrics::BasinMetricSetRequest {
            set,
            start: Some(start),
            end: Some(end),
            interval: interval.map(TimeseriesInterval::into_api),
        })
    }
}

/// Stream metric set to return.
///
/// Time ranges (`start..end`) are inclusive of `start` and exclusive of `end`; sub-second
/// precision is floored to whole Unix seconds and timestamps outside `0..=u32::MAX` fail with
/// [`ValidationError`] in [`S2::get_stream_metrics`](crate::S2::get_stream_metrics).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StreamMetricSet {
    /// Returns a [`GaugeMetric`] representing a timeseries of total stored bytes for the stream,
    /// with one observed value for each minute over the requested time range.
    Storage(Range<Timestamp>),
}

impl StreamMetricSet {
    pub(crate) fn try_into_api(
        self,
    ) -> Result<api::metrics::StreamMetricSetRequest, ValidationError> {
        match self {
            Self::Storage(range) => {
                let (start, end) = validate_time_range(range)?;
                Ok(api::metrics::StreamMetricSetRequest {
                    set: api::metrics::StreamMetricSet::Storage,
                    start: Some(start),
                    end: Some(end),
                    interval: None,
                })
            }
        }
    }
}

/// Unit in which metric values are measured.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum MetricUnit {
    /// Size in bytes.
    Bytes,
    /// Number of operations.
    Operations,
    /// Duration in seconds.
    #[doc(hidden)]
    Seconds,
    /// US dollars.
    Usd,
    /// A unit this version of the SDK does not recognize, by its wire name.
    Unknown(String),
}

impl MetricUnit {
    /// Return the wire name of this metric unit.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Bytes => "bytes",
            Self::Operations => "operations",
            Self::Seconds => "seconds",
            Self::Usd => "usd",
            Self::Unknown(name) => name,
        }
    }

    fn from_known_str(s: &str) -> Option<Self> {
        match s {
            "bytes" => Some(Self::Bytes),
            "operations" => Some(Self::Operations),
            "seconds" => Some(Self::Seconds),
            "usd" => Some(Self::Usd),
            _ => None,
        }
    }

    pub(crate) fn from_api(value: MaybeKnown<api::metrics::MetricUnit>) -> Self {
        let value = match value {
            MaybeKnown::Known(value) => value,
            MaybeKnown::Unknown(name) => return Self::Unknown(name),
        };
        match value {
            api::metrics::MetricUnit::Bytes => Self::Bytes,
            api::metrics::MetricUnit::Operations => Self::Operations,
            api::metrics::MetricUnit::Seconds => Self::Seconds,
            api::metrics::MetricUnit::Usd => Self::Usd,
        }
    }
}

impl_open_string_enum_traits!(MetricUnit);

/// Single named value.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct ScalarMetric {
    /// Metric name.
    pub name: String,
    /// Unit for the metric value.
    pub unit: MetricUnit,
    /// Metric value.
    pub value: f64,
}

impl ScalarMetric {
    /// Construct a [`ScalarMetric`].
    ///
    /// This is intended for building fixtures in downstream tests.
    #[must_use]
    pub fn new(name: impl Into<String>, unit: MetricUnit, value: f64) -> Self {
        Self {
            name: name.into(),
            unit,
            value,
        }
    }
}

/// Named series of `(timestamp, value)` datapoints, each representing an accumulation over a
/// specified interval.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct AccumulationMetric {
    /// Timeseries name.
    pub name: String,
    /// Unit for the accumulated values.
    pub unit: MetricUnit,
    /// The interval at which datapoints are accumulated.
    pub interval: TimeseriesInterval,
    /// Series of `(timestamp, value)` datapoints. Each datapoint represents the accumulated
    /// `value` for the time period starting at the `timestamp`, spanning one `interval`.
    pub values: Vec<(Timestamp, f64)>,
}

impl AccumulationMetric {
    /// Construct an [`AccumulationMetric`].
    ///
    /// This is intended for building fixtures in downstream tests.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        unit: MetricUnit,
        interval: TimeseriesInterval,
        values: Vec<(Timestamp, f64)>,
    ) -> Self {
        Self {
            name: name.into(),
            unit,
            interval,
            values,
        }
    }
}

/// Named series of `(timestamp, value)` datapoints, each representing an instantaneous value.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct GaugeMetric {
    /// Timeseries name.
    pub name: String,
    /// Unit for the instantaneous values.
    pub unit: MetricUnit,
    /// Series of `(timestamp, value)` datapoints. Each datapoint represents the `value` at the
    /// instant of the `timestamp`.
    pub values: Vec<(Timestamp, f64)>,
}

impl GaugeMetric {
    /// Construct a [`GaugeMetric`].
    ///
    /// This is intended for building fixtures in downstream tests.
    #[must_use]
    pub fn new(name: impl Into<String>, unit: MetricUnit, values: Vec<(Timestamp, f64)>) -> Self {
        Self {
            name: name.into(),
            unit,
            values,
        }
    }
}

/// Set of string labels.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct LabelMetric {
    /// Label name.
    pub name: String,
    /// Label values.
    pub values: Vec<String>,
}

impl LabelMetric {
    /// Construct a [`LabelMetric`].
    ///
    /// This is intended for building fixtures in downstream tests.
    #[must_use]
    pub fn new(name: impl Into<String>, values: Vec<String>) -> Self {
        Self {
            name: name.into(),
            values,
        }
    }
}

/// Named set of string attributes observed at a point in time.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RecordMetric {
    /// Record name.
    pub name: String,
    /// Timestamp of the record.
    pub timestamp: Timestamp,
    /// Named string attributes of the record.
    pub fields: BTreeMap<String, String>,
}

impl RecordMetric {
    /// Construct a [`RecordMetric`].
    ///
    /// This is intended for building fixtures in downstream tests.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        timestamp: Timestamp,
        fields: BTreeMap<String, String>,
    ) -> Self {
        Self {
            name: name.into(),
            timestamp,
            fields,
        }
    }
}

/// Individual metric in a returned metric set.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Metric {
    /// Single named value.
    Scalar(ScalarMetric),
    /// Named series of `(timestamp, value)` datapoints, each representing an accumulation over a
    /// specified interval.
    Accumulation(AccumulationMetric),
    /// Named series of `(timestamp, value)` datapoints, each representing an instantaneous value.
    Gauge(GaugeMetric),
    /// Set of string labels.
    Label(LabelMetric),
    /// Named set of string attributes observed at a point in time.
    Record(RecordMetric),
    /// A kind of metric this version of the SDK does not recognize, by its wire name.
    Unknown(String),
}

impl From<ScalarMetric> for Metric {
    fn from(value: ScalarMetric) -> Self {
        Self::Scalar(value)
    }
}

impl From<AccumulationMetric> for Metric {
    fn from(value: AccumulationMetric) -> Self {
        Self::Accumulation(value)
    }
}

impl From<GaugeMetric> for Metric {
    fn from(value: GaugeMetric) -> Self {
        Self::Gauge(value)
    }
}

impl From<LabelMetric> for Metric {
    fn from(value: LabelMetric) -> Self {
        Self::Label(value)
    }
}

impl From<RecordMetric> for Metric {
    fn from(value: RecordMetric) -> Self {
        Self::Record(value)
    }
}

impl Metric {
    pub(crate) fn from_api(value: MaybeKnown<api::metrics::Metric>) -> Self {
        let value = match value {
            MaybeKnown::Known(value) => value,
            MaybeKnown::Unknown(name) => return Self::Unknown(name),
        };
        match value {
            api::metrics::Metric::Scalar(sm) => Self::Scalar(ScalarMetric {
                name: sm.name,
                unit: MetricUnit::from_api(sm.unit),
                value: sm.value,
            }),
            api::metrics::Metric::Accumulation(am) => Self::Accumulation(AccumulationMetric {
                name: am.name,
                unit: MetricUnit::from_api(am.unit),
                interval: TimeseriesInterval::from_api(am.interval),
                values: am
                    .values
                    .into_iter()
                    .map(|(ts, v)| (timestamp_from_epoch_secs(ts), v))
                    .collect(),
            }),
            api::metrics::Metric::Gauge(gm) => Self::Gauge(GaugeMetric {
                name: gm.name,
                unit: MetricUnit::from_api(gm.unit),
                values: gm
                    .values
                    .into_iter()
                    .map(|(ts, v)| (timestamp_from_epoch_secs(ts), v))
                    .collect(),
            }),
            api::metrics::Metric::Label(lm) => Self::Label(LabelMetric {
                name: lm.name,
                values: lm.values,
            }),
            api::metrics::Metric::Record(rm) => Self::Record(RecordMetric {
                name: rm.name,
                timestamp: timestamp_from_epoch_secs(rm.timestamp),
                fields: rm.fields,
            }),
        }
    }
}
