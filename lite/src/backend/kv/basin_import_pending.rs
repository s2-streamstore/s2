use bytes::Bytes;
use s2_common::{basin::BasinName, stream::StreamName};
use serde::{Deserialize, Serialize};

use super::{DeserializationError, KeyType};

/// Tracks an in-flight export import so a crash or kill leaves enough metadata to clean up
/// every partially written stream (including record keys written before `StreamMeta`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasinImportPending {
    pub streams: Vec<StreamName>,
}

pub fn ser_key(basin: &BasinName) -> Bytes {
    super::ser_basin_name_key(KeyType::BasinImportPending, basin)
}

pub fn deser_key(bytes: Bytes) -> Result<BasinName, DeserializationError> {
    super::deser_basin_name_key(KeyType::BasinImportPending, bytes)
}

pub fn ser_value(pending: &BasinImportPending) -> Bytes {
    serde_json::to_vec(pending)
        .expect("failed to serialize BasinImportPending")
        .into()
}

pub fn deser_value(bytes: Bytes) -> Result<BasinImportPending, DeserializationError> {
    serde_json::from_slice(&bytes)
        .map_err(|e| DeserializationError::JsonDeserialization(e.to_string()))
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
