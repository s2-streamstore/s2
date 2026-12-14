use bytes::Bytes;
use s2_common::basin::BasinName;

use super::{DeserializationError, KeyType};

pub fn ser_key(basin: &BasinName) -> Bytes {
    super::ser_basin_name_key(KeyType::BasinImportPending, basin)
}

pub fn deser_key(bytes: Bytes) -> Result<BasinName, DeserializationError> {
    super::deser_basin_name_key(KeyType::BasinImportPending, bytes)
}

pub fn ser_value() -> Bytes {
    Bytes::new()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use crate::backend::kv::proptest_strategies::basin_name_strategy;

    proptest! {
        #[test]
        fn roundtrip_basin_import_pending_key(basin in basin_name_strategy()) {
            let bytes = super::ser_key(&basin);
            let decoded = super::deser_key(bytes).unwrap();
            prop_assert_eq!(basin.as_ref(), decoded.as_ref());
        }
    }
}
