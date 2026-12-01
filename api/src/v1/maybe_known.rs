use std::{fmt, marker::PhantomData};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{
        DeserializeOwned, DeserializeSeed, Error as _, IgnoredAny, IntoDeserializer, MapAccess,
        Visitor,
        value::{MapAccessDeserializer, StrDeserializer},
    },
};

/// A value of an enum that can gain variants after this crate version was released.
///
/// A variant that is not recognized deserializes as [`Unknown`](Self::Unknown) holding its wire
/// name, rather than failing the enclosing message, and serializes back as that name. For a
/// variant that carries data, only the name is retained.
///
/// A client can pass an unknown variant along. A service must reject it, using
/// [`known`](Self::known).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaybeKnown<T> {
    Known(T),
    Unknown(String),
}

impl<T: DeserializeOwned> MaybeKnown<T> {
    pub fn known(self) -> Result<T, s2_common::ValidationError> {
        match self {
            Self::Known(value) => Ok(value),
            Self::Unknown(name) => {
                deserialize_variant::<T>(&name).map_err(|err| err.message.into())
            }
        }
    }
}

impl<T> From<T> for MaybeKnown<T> {
    fn from(value: T) -> Self {
        Self::Known(value)
    }
}

impl<T: Serialize> Serialize for MaybeKnown<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Known(value) => value.serialize(serializer),
            Self::Unknown(name) => serializer.serialize_str(name),
        }
    }
}

struct PrependKeyMapAccess<'a, A> {
    key: Option<String>,
    map: &'a mut A,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for PrependKeyMapAccess<'_, A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        match self.key.take() {
            Some(key) => seed.deserialize(key.into_deserializer()).map(Some),
            None => self.map.next_key_seed(seed),
        }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        self.map.next_value_seed(seed)
    }
}

fn deserialize_str_variant<T: DeserializeOwned, E: serde::de::Error>(
    name: impl AsRef<str> + Into<String>,
) -> Result<MaybeKnown<T>, E> {
    match deserialize_variant::<T>(name.as_ref()) {
        Ok(value) => Ok(MaybeKnown::Known(value)),
        Err(err) if err.unknown_variant => Ok(MaybeKnown::Unknown(name.into())),
        Err(err) => Err(E::custom(err)),
    }
}

impl<'de, T: DeserializeOwned> Deserialize<'de> for MaybeKnown<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MaybeKnownVisitor<T>(PhantomData<fn() -> T>);

        impl<'de, T: DeserializeOwned> Visitor<'de> for MaybeKnownVisitor<T> {
            type Value = MaybeKnown<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an enum variant name or single-entry externally tagged object")
            }

            fn visit_str<E: serde::de::Error>(self, name: &str) -> Result<Self::Value, E> {
                deserialize_str_variant(name)
            }

            fn visit_string<E: serde::de::Error>(self, name: String) -> Result<Self::Value, E> {
                deserialize_str_variant(name)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let Some(name) = map.next_key::<String>()? else {
                    return Err(A::Error::invalid_length(
                        0,
                        &"a single-entry externally tagged enum object",
                    ));
                };
                if deserialize_variant::<T>(&name).is_err_and(|err| err.unknown_variant) {
                    let _ = map.next_value::<IgnoredAny>()?;
                    if map.next_key::<IgnoredAny>()?.is_some() {
                        return Err(A::Error::invalid_length(
                            2,
                            &"a single-entry externally tagged enum object",
                        ));
                    }
                    return Ok(MaybeKnown::Unknown(name));
                }
                let value = T::deserialize(MapAccessDeserializer::new(PrependKeyMapAccess {
                    key: Some(name),
                    map: &mut map,
                }))?;
                if map.next_key::<IgnoredAny>()?.is_some() {
                    return Err(A::Error::invalid_length(
                        2,
                        &"a single-entry externally tagged enum object",
                    ));
                }
                Ok(MaybeKnown::Known(value))
            }
        }

        deserializer.deserialize_any(MaybeKnownVisitor(PhantomData))
    }
}

#[derive(Debug)]
struct VariantError {
    unknown_variant: bool,
    message: String,
}

impl std::fmt::Display for VariantError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for VariantError {}

impl serde::de::Error for VariantError {
    fn custom<M: std::fmt::Display>(msg: M) -> Self {
        Self {
            unknown_variant: false,
            message: msg.to_string(),
        }
    }

    fn unknown_variant(variant: &str, expected: &'static [&'static str]) -> Self {
        Self {
            unknown_variant: true,
            message: serde::de::value::Error::unknown_variant(variant, expected).to_string(),
        }
    }
}

/// Deserialize `T` from just a variant name, which tells apart a name `T` does not have.
fn deserialize_variant<T: DeserializeOwned>(name: &str) -> Result<T, VariantError> {
    T::deserialize(StrDeserializer::new(name))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::v1::{access::AccessTokenInfo, config::StreamConfig};

    #[test]
    fn unknown_variants_parse_and_roundtrip_but_do_not_validate() {
        let token = json!({
            "id": "token",
            "auto_prefix_streams": false,
            "scope": {
                "basins": {"regex": "prod-.*"},
                "ops": ["read", "some-future-op"],
            },
        });
        let info: AccessTokenInfo = serde_json::from_value(token).unwrap();
        let wire = serde_json::to_value(&info).unwrap();
        assert_eq!(wire["scope"]["basins"], json!("regex"));
        assert_eq!(wire["scope"]["ops"], json!(["read", "some-future-op"]));

        let err = s2_common::access::AccessTokenScope::try_from(info.scope).unwrap_err();
        assert!(err.to_string().contains("unknown variant `regex`"), "{err}");

        // A recognized variant with a malformed payload is still an error, not an unknown.
        let config = json!({"retention_policy": {"age": "a week"}});
        assert!(serde_json::from_value::<StreamConfig>(config).is_err());

        // Known variant with valid payload deserializes without `serde_json::Value` buffering.
        let valid: StreamConfig =
            serde_json::from_str(r#"{"retention_policy":{"age":60}}"#).unwrap();
        assert_eq!(
            valid.retention_policy,
            Some(super::MaybeKnown::Known(
                crate::v1::config::RetentionPolicy::Age(60)
            ))
        );

        // Multi-key object or empty object is rejected for both unknown and known tags,
        // including when deserialized directly through `MapAccessDeserializer`.
        assert!(
            serde_json::from_str::<StreamConfig>(r#"{"retention_policy":{"future":1,"extra":2}}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<StreamConfig>(r#"{"retention_policy":{"age":60,"extra":2}}"#)
                .is_err()
        );
        let direct_map: serde::de::value::MapDeserializer<_, serde::de::value::Error> =
            serde::de::value::MapDeserializer::new([("age", 60u64), ("extra", 2u64)].into_iter());
        assert!(
            <super::MaybeKnown<crate::v1::config::RetentionPolicy> as serde::Deserialize>::deserialize(
                direct_map,
            )
            .is_err()
        );
        assert!(serde_json::from_str::<StreamConfig>(r#"{"retention_policy":{}}"#).is_err());

        // Deeply nested unknown tagged-union payloads beyond serde_json's 128-level recursion
        // limit are skipped iteratively without failing the enclosing response (`F1`/`F2`).
        let deep_array = format!(
            r#"{{"values":[{{"future_metric":{}{}}}]}}"#,
            "[".repeat(200),
            "]".repeat(200)
        );
        let metrics: crate::v1::metrics::MetricSetResponse =
            serde_json::from_str(&deep_array).unwrap();
        assert!(
            matches!(
                metrics.values.as_slice(),
                [super::MaybeKnown::Unknown(tag)] if tag == "future_metric"
            ),
            "{:?}",
            metrics.values
        );

        let deep_obj = format!(
            r#"{{"values":[{{"future_obj":{}1{}}}]}}"#,
            r#"{"a":"#.repeat(200),
            "}".repeat(200)
        );
        let metrics: crate::v1::metrics::MetricSetResponse =
            serde_json::from_str(&deep_obj).unwrap();
        assert!(
            matches!(
                metrics.values.as_slice(),
                [super::MaybeKnown::Unknown(tag)] if tag == "future_obj"
            ),
            "{:?}",
            metrics.values
        );
    }
}
