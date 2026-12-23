pub trait StrProps: std::fmt::Debug + Clone {
    const IS_PREFIX: bool;
    const FIELD_NAME: &'static str;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NameProps;

impl StrProps for NameProps {
    const IS_PREFIX: bool = false;
    const FIELD_NAME: &'static str = "name";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdProps;

impl StrProps for IdProps {
    const IS_PREFIX: bool = false;
    const FIELD_NAME: &'static str = "id";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrefixProps;

impl StrProps for PrefixProps {
    const IS_PREFIX: bool = true;
    const FIELD_NAME: &'static str = "prefix";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StartAfterProps;

impl StrProps for StartAfterProps {
    const IS_PREFIX: bool = true;
    const FIELD_NAME: &'static str = "start-after";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlugProps;

impl StrProps for SlugProps {
    const IS_PREFIX: bool = false;
    const FIELD_NAME: &'static str = "slug";
}

/// Deserialize a string-parsed value via `FromStr` directly from a borrowed `&str` (or UTF-8
/// bytes) when supported by the deserializer, avoiding a temporary owned string allocation before
/// parsing.
pub(crate) fn deserialize_from_str<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    struct FromStrVisitor<T>(std::marker::PhantomData<fn() -> T>);

    impl<T> serde::de::Visitor<'_> for FromStrVisitor<T>
    where
        T: std::str::FromStr,
        T::Err: std::fmt::Display,
    {
        type Value = T;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a string")
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            v.parse().map_err(E::custom)
        }

        fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            match std::str::from_utf8(v) {
                Ok(s) => s.parse().map_err(E::custom),
                Err(_) => Err(E::invalid_value(serde::de::Unexpected::Bytes(v), &self)),
            }
        }
    }

    deserializer.deserialize_str(FromStrVisitor(std::marker::PhantomData))
}

/// Implement the shared trait suite for a validated `SmolStr` newtype.
///
/// Requires `Self::validate_str(&str) -> Result<(), ValidationError>` on the target type.
macro_rules! impl_validated_str {
    ($name:ident < $t:ident : StrProps >) => {
        impl<$t: $crate::strings::StrProps> ::serde::Serialize for $name<$t> {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: ::serde::Serializer,
            {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de, $t: $crate::strings::StrProps> ::serde::Deserialize<'de> for $name<$t> {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: ::serde::Deserializer<'de>,
            {
                $crate::strings::deserialize_from_str(deserializer)
            }
        }

        impl<$t: $crate::strings::StrProps> ::std::convert::AsRef<str> for $name<$t> {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl<$t: $crate::strings::StrProps> ::std::ops::Deref for $name<$t> {
            type Target = str;

            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl<$t: $crate::strings::StrProps> ::std::convert::TryFrom<String> for $name<$t> {
            type Error = $crate::ValidationError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::validate_str(&value)?;
                Ok(Self(
                    ::smol_str::SmolStr::from(value),
                    ::std::marker::PhantomData,
                ))
            }
        }

        impl<$t: $crate::strings::StrProps> ::std::convert::TryFrom<&str> for $name<$t> {
            type Error = $crate::ValidationError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                value.parse()
            }
        }

        impl<$t: $crate::strings::StrProps> ::std::str::FromStr for $name<$t> {
            type Err = $crate::ValidationError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::validate_str(s)?;
                Ok(Self(
                    ::smol_str::SmolStr::new(s),
                    ::std::marker::PhantomData,
                ))
            }
        }

        impl<$t: $crate::strings::StrProps> ::std::fmt::Debug for $name<$t> {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                ::std::fmt::Debug::fmt(&self.0, f)
            }
        }

        impl<$t: $crate::strings::StrProps> ::std::fmt::Display for $name<$t> {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl<$t: $crate::strings::StrProps> From<$name<$t>> for String {
            fn from(value: $name<$t>) -> Self {
                value.0.into()
            }
        }
    };
    ($name:ident) => {
        impl ::serde::Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: ::serde::Serializer,
            {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: ::serde::Deserializer<'de>,
            {
                $crate::strings::deserialize_from_str(deserializer)
            }
        }

        impl ::std::convert::AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl ::std::ops::Deref for $name {
            type Target = str;

            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl ::std::convert::TryFrom<String> for $name {
            type Error = $crate::ValidationError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::validate_str(&value)?;
                Ok(Self(::smol_str::SmolStr::from(value)))
            }
        }

        impl ::std::convert::TryFrom<&str> for $name {
            type Error = $crate::ValidationError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                value.parse()
            }
        }

        impl ::std::str::FromStr for $name {
            type Err = $crate::ValidationError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::validate_str(s)?;
                Ok(Self(::smol_str::SmolStr::new(s)))
            }
        }

        impl ::std::fmt::Debug for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                ::std::fmt::Debug::fmt(&self.0, f)
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0.into()
            }
        }
    };
}

pub(crate) use impl_validated_str;

#[cfg(test)]
mod tests {
    use crate::{
        network_policy::{Cidr, NetworkPolicyNonce, NetworkPolicyRef, NetworkPolicySelector},
        record::FencingToken,
        resources::RequestToken,
        stream::StreamName,
    };

    #[test]
    fn deserialize_from_str_handles_inline_heap_escaped_and_owned_json() {
        let short_stream: StreamName = serde_json::from_str(r#""short-stream""#).unwrap();
        assert_eq!(short_stream.as_ref(), "short-stream");

        let long_raw = "a/".repeat(20);
        let long_json = serde_json::to_string(&long_raw).unwrap();
        let long_stream: StreamName = serde_json::from_str(&long_json).unwrap();
        assert_eq!(long_stream.as_ref(), long_raw);

        let escaped: StreamName = serde_json::from_str(r#""line1\nline2""#).unwrap();
        assert_eq!(escaped.as_ref(), "line1\nline2");

        let from_value: StreamName =
            serde_json::from_value(serde_json::Value::String(long_raw.clone())).unwrap();
        assert_eq!(from_value, long_stream);

        let v6_cidr: Cidr = serde_json::from_str(r#""2001:db8:85a3::/48""#).unwrap();
        assert_eq!(v6_cidr.to_string(), "2001:db8:85a3::/48");
        let full_v6_cidr: Cidr =
            serde_json::from_str(r#""2001:db8:85a3:1234:5678:9abc:def0:0/112""#).unwrap();
        assert_eq!(full_v6_cidr.prefix_len(), 112);

        let long_ref_str = format!("{}.k3j9x2qa", "long-policy-slug-exceeding-inline");
        let policy_ref: NetworkPolicyRef =
            serde_json::from_str(&serde_json::to_string(&long_ref_str).unwrap()).unwrap();
        assert_eq!(policy_ref.to_string(), long_ref_str);
        let selector: NetworkPolicySelector =
            serde_json::from_str(&serde_json::to_string(&long_ref_str).unwrap()).unwrap();
        assert_eq!(selector, NetworkPolicySelector::Ref(policy_ref));

        let nonce: NetworkPolicyNonce = serde_json::from_str(r#""k3j9x2qa""#).unwrap();
        assert_eq!(nonce.as_ref(), "k3j9x2qa");

        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let fence: FencingToken =
            serde_json::from_str(&serde_json::to_string(uuid).unwrap()).unwrap();
        assert_eq!(fence.as_ref(), uuid);
        let req_tok: RequestToken =
            serde_json::from_str(&serde_json::to_string(uuid).unwrap()).unwrap();
        assert_eq!(req_tok.as_ref(), uuid);
    }

    #[cfg(feature = "rkyv")]
    #[test]
    fn rkyv_roundtrip_and_archived_string_wire_compatibility() {
        use rkyv::rancor;

        use crate::{
            access::{AccessTokenId, BasinResourceSet},
            basin::BasinName,
            export::ExportName,
            location::LocationName,
            network_policy::{
                AwsPrivateNetPolicy, NetworkPolicy, NetworkPolicySlug, PrivateNetPolicy,
                PublicNetPolicy, VpcEndpointId,
            },
        };

        fn assert_matches_string_archive<T>(value: &T)
        where
            T: AsRef<str>
                + PartialEq
                + std::fmt::Debug
                + rkyv::Archive
                + for<'a> rkyv::Serialize<
                    rkyv::api::high::HighSerializer<
                        rkyv::util::AlignedVec,
                        rkyv::ser::allocator::ArenaHandle<'a>,
                        rancor::Error,
                    >,
                >,
            T::Archived: for<'a> rkyv::bytecheck::CheckBytes<
                    rkyv::api::high::HighValidator<'a, rancor::Error>,
                > + rkyv::Deserialize<T, rkyv::api::high::HighDeserializer<rancor::Error>>,
        {
            let bytes = rkyv::to_bytes::<rancor::Error>(value).unwrap();
            let string_bytes = rkyv::to_bytes::<rancor::Error>(&value.as_ref().to_owned()).unwrap();
            assert_eq!(
                bytes.as_slice(),
                string_bytes.as_slice(),
                "archived representation must match ArchivedString for {value:?}"
            );
            let roundtripped = rkyv::from_bytes::<T, rancor::Error>(&bytes).unwrap();
            assert_eq!(&roundtripped, value);
        }

        assert_matches_string_archive(&"my-basin".parse::<BasinName>().unwrap());
        assert_matches_string_archive(
            &"my-longer-basin-name-exceeding-23-bytes"
                .parse::<BasinName>()
                .unwrap(),
        );
        assert_matches_string_archive(&"short-stream".parse::<StreamName>().unwrap());
        assert_matches_string_archive(
            &"tenant/prod/events/partition-0001"
                .parse::<StreamName>()
                .unwrap(),
        );
        assert_matches_string_archive(&"tok-1".parse::<AccessTokenId>().unwrap());
        assert_matches_string_archive(
            &"service-account-token-identifier-exceeding-23-bytes"
                .parse::<AccessTokenId>()
                .unwrap(),
        );
        assert_matches_string_archive(&"aws:us-east-1".parse::<LocationName>().unwrap());
        assert_matches_string_archive(
            &"cloud:custom-private-region-name-exceeding-23-bytes"
                .parse::<LocationName>()
                .unwrap(),
        );
        assert_matches_string_archive(&"archive".parse::<ExportName>().unwrap());
        assert_matches_string_archive(
            &"long_export_name_exceeding_23_bytes"
                .parse::<ExportName>()
                .unwrap(),
        );
        assert_matches_string_archive(&"office".parse::<NetworkPolicySlug>().unwrap());
        assert_matches_string_archive(
            &"long_network_policy_slug_exceeding_23_bytes"
                .parse::<NetworkPolicySlug>()
                .unwrap(),
        );
        assert_matches_string_archive(&"k3j9x2qa".parse::<NetworkPolicyNonce>().unwrap());
        assert_matches_string_archive(&"vpce-0a1b2c3d4e5f67890".parse::<VpcEndpointId>().unwrap());

        let policy = NetworkPolicy::new(
            Some(PublicNetPolicy::Cidrs(vec![
                "203.0.113.0/24".parse().unwrap(),
            ])),
            Some(PrivateNetPolicy::from(
                AwsPrivateNetPolicy::new(vec!["vpce-0a1b2c3d4e5f67890".parse().unwrap()]).unwrap(),
            )),
        )
        .unwrap();
        let policy_bytes = rkyv::to_bytes::<rancor::Error>(&policy).unwrap();
        let decoded_policy =
            rkyv::from_bytes::<NetworkPolicy, rancor::Error>(&policy_bytes).unwrap();
        assert_eq!(decoded_policy, policy);

        let policy_ref: NetworkPolicyRef = "office.k3j9x2qa".parse().unwrap();
        let ref_bytes = rkyv::to_bytes::<rancor::Error>(&policy_ref).unwrap();
        let decoded_ref = rkyv::from_bytes::<NetworkPolicyRef, rancor::Error>(&ref_bytes).unwrap();
        assert_eq!(decoded_ref, policy_ref);

        let resource_set = BasinResourceSet::Exact("my-basin".parse().unwrap());
        let rs_bytes = rkyv::to_bytes::<rancor::Error>(&resource_set).unwrap();
        let decoded_rs = rkyv::from_bytes::<BasinResourceSet, rancor::Error>(&rs_bytes).unwrap();
        assert_eq!(decoded_rs, resource_set);
    }
}
