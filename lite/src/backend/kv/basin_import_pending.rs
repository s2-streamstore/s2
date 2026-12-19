use std::str::FromStr;

use bytes::Bytes;
use s2_common::{basin::BasinName, stream::StreamName};
use serde::{Deserialize, Serialize};

use super::{DeserializationError, KeyType, deser_json_value, ser_json_value};

/// Tracks an in-flight export import so a crash or kill leaves enough metadata to clean up
/// every partially written stream (including record keys written before `StreamMeta`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BasinImportPending {
    pub streams: Vec<StreamName>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BasinImportPendingSerde {
    streams: Vec<String>,
}

impl From<BasinImportPending> for BasinImportPendingSerde {
    fn from(pending: BasinImportPending) -> Self {
        Self {
            streams: pending.streams.into_iter().map(|s| s.to_string()).collect(),
        }
    }
}

impl TryFrom<BasinImportPendingSerde> for BasinImportPending {
    type Error = s2_common::ValidationError;

    fn try_from(serde: BasinImportPendingSerde) -> Result<Self, Self::Error> {
        let streams = serde
            .streams
            .into_iter()
            .map(|s| StreamName::from_str(&s))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { streams })
    }
}

pub fn ser_key(basin: &BasinName) -> Bytes {
    super::ser_basin_name_key(KeyType::BasinImportPending, basin)
}

pub fn deser_key(bytes: Bytes) -> Result<BasinName, DeserializationError> {
    super::deser_basin_name_key(KeyType::BasinImportPending, bytes)
}

pub fn ser_value(pending: &BasinImportPending) -> Bytes {
    ser_json_value::<BasinImportPending, BasinImportPendingSerde>(pending, "BasinImportPending")
}

pub fn deser_value(bytes: Bytes) -> Result<BasinImportPending, DeserializationError> {
    deser_json_value::<BasinImportPending, BasinImportPendingSerde>(bytes, "basin_import_pending")
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use crate::backend::kv::proptest_strategies::{basin_name_strategy, stream_name_strategy};

    proptest! {
        #[test]
        fn roundtrip_basin_import_pending_key(basin in basin_name_strategy()) {
            let bytes = super::ser_key(&basin);
            let decoded = super::deser_key(bytes).unwrap();
            prop_assert_eq!(basin.as_ref(), decoded.as_ref());
        }

        #[test]
        fn roundtrip_basin_import_pending_value(
            streams in prop::collection::vec(stream_name_strategy(), 0..8),
        ) {
            let pending = super::BasinImportPending { streams };
            let bytes = super::ser_value(&pending);
            let decoded = super::deser_value(bytes).unwrap();
            prop_assert_eq!(pending, decoded);
        }
    }
}
