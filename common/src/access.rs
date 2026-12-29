use std::{fmt, marker::PhantomData};

use smol_str::SmolStr;
use strum::VariantArray;

use super::{
    ValidationError,
    basin::{BasinName, BasinNamePrefix},
    stream::{StreamName, StreamNamePrefix},
    strings::{IdProps, PrefixProps, StartAfterProps, StrProps, impl_validated_str},
};
use crate::{
    caps,
    network_policy::{NetworkPolicyRef, NetworkPolicySelector},
    resources::ListItemsRequest,
};

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct AccessTokenIdStr<T: StrProps>(SmolStr, PhantomData<T>);

impl<T: StrProps> AccessTokenIdStr<T> {
    fn validate_str(id: &str) -> Result<(), ValidationError> {
        if !T::IS_PREFIX && id.is_empty() {
            return Err(format!("access token {} must not be empty", T::FIELD_NAME).into());
        }

        if !T::IS_PREFIX && (id == "." || id == "..") {
            return Err(
                format!("access token {} must not be \".\" or \"..\"", T::FIELD_NAME).into(),
            );
        }

        if id.contains('\0') {
            return Err(
                format!("access token {} must not contain NUL bytes", T::FIELD_NAME).into(),
            );
        }

        if id.len() > caps::MAX_ACCESS_TOKEN_ID_LEN {
            return Err(format!(
                "access token {} must not exceed {} bytes in length",
                T::FIELD_NAME,
                caps::MAX_ACCESS_TOKEN_ID_LEN
            )
            .into());
        }

        Ok(())
    }
}

impl_validated_str!(AccessTokenIdStr<T: StrProps>);

#[cfg(feature = "utoipa")]
impl<T> utoipa::PartialSchema for AccessTokenIdStr<T>
where
    T: StrProps,
{
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        utoipa::openapi::Object::builder()
            .schema_type(utoipa::openapi::Type::String)
            .min_length((!T::IS_PREFIX).then_some(1))
            .max_length(Some(caps::MAX_ACCESS_TOKEN_ID_LEN))
            .into()
    }
}

#[cfg(feature = "utoipa")]
impl<T> utoipa::ToSchema for AccessTokenIdStr<T> where T: StrProps {}

pub type AccessTokenId = AccessTokenIdStr<IdProps>;

pub type AccessTokenIdPrefix = AccessTokenIdStr<PrefixProps>;

impl Default for AccessTokenIdPrefix {
    fn default() -> Self {
        AccessTokenIdStr(SmolStr::default(), PhantomData)
    }
}

impl From<AccessTokenId> for AccessTokenIdPrefix {
    fn from(value: AccessTokenId) -> Self {
        Self(value.0, PhantomData)
    }
}

pub type AccessTokenIdStartAfter = AccessTokenIdStr<StartAfterProps>;

impl Default for AccessTokenIdStartAfter {
    fn default() -> Self {
        AccessTokenIdStr(SmolStr::default(), PhantomData)
    }
}

impl From<AccessTokenId> for AccessTokenIdStartAfter {
    fn from(value: AccessTokenId) -> Self {
        Self(value.0, PhantomData)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, strum::EnumCount, strum::VariantArray)]
#[repr(u8)]
pub enum Operation {
    ListBasins = 1,
    CreateBasin = 2,
    DeleteBasin = 3,
    ReconfigureBasin = 4,
    GetBasinConfig = 5,
    IssueAccessToken = 6,
    RevokeAccessToken = 7,
    ListAccessTokens = 8,
    ListStreams = 9,
    CreateStream = 10,
    DeleteStream = 11,
    GetStreamConfig = 12,
    ReconfigureStream = 13,
    CheckTail = 14,
    Append = 15,
    Read = 16,
    Trim = 17,
    Fence = 18,
    AccountMetrics = 19,
    BasinMetrics = 20,
    StreamMetrics = 21,
    ListLocations = 22,
    GetDefaultLocation = 23,
    SetDefaultLocation = 24,
    ListNetworkPolicies = 25,
    CreateNetworkPolicy = 26,
    GetNetworkPolicy = 27,
    DeleteNetworkPolicy = 28,
    GetBasinExport = 29,
    ConfigureBasinExport = 30,
}

/// Set of [`Operation`]s.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct OperationSet(u64);

impl OperationSet {
    const ALL: Self = {
        let mut bits = 0;
        let mut i = 0;
        while i < Operation::VARIANTS.len() {
            bits |= Self::only(Operation::VARIANTS[i]).0;
            i += 1;
        }
        Self(bits)
    };

    #[inline]
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    #[inline]
    #[must_use]
    pub const fn all() -> Self {
        Self::ALL
    }

    #[inline]
    #[must_use]
    pub const fn only(op: Operation) -> Self {
        Self(1 << op as u64)
    }

    #[inline]
    pub fn iter(self) -> impl Iterator<Item = Operation> {
        Operation::VARIANTS
            .iter()
            .copied()
            .filter(move |&op| self.0 & Self::only(op).0 != 0)
    }
}

// Forces evaluation, which rejects discriminants that do not fit in the mask.
const _: OperationSet = OperationSet::ALL;

impl fmt::Debug for OperationSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl FromIterator<Operation> for OperationSet {
    #[inline]
    fn from_iter<I: IntoIterator<Item = Operation>>(iter: I) -> Self {
        Self(iter.into_iter().fold(0, |bits, op| bits | Self::only(op).0))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub enum ResourceSet<E, P> {
    #[default]
    None,
    Exact(E),
    Prefix(P),
}

pub type BasinResourceSet = ResourceSet<BasinName, BasinNamePrefix>;
pub type StreamResourceSet = ResourceSet<StreamName, StreamNamePrefix>;
pub type AccessTokenResourceSet = ResourceSet<AccessTokenId, AccessTokenIdPrefix>;

#[derive(Debug, Clone, Copy, Default)]
pub struct ReadWritePermissions {
    pub read: bool,
    pub write: bool,
}

#[derive(Debug, Clone, Default)]
pub struct PermittedOperationGroups {
    pub account: ReadWritePermissions,
    pub basin: ReadWritePermissions,
    pub stream: ReadWritePermissions,
}

#[derive(Debug, Clone, Default)]
pub struct AccessTokenScope {
    pub basins: BasinResourceSet,
    pub streams: StreamResourceSet,
    pub access_tokens: AccessTokenResourceSet,
    pub op_groups: PermittedOperationGroups,
    pub ops: OperationSet,
}

#[derive(Debug, Clone)]
pub struct AccessTokenInfo {
    pub id: AccessTokenId,
    pub expires_at: Option<jiff::Timestamp>,
    pub auto_prefix_streams: bool,
    pub scope: AccessTokenScope,
    pub network_policy: Option<NetworkPolicyRef>,
}

#[derive(Debug, Clone)]
pub struct IssueAccessTokenRequest {
    pub id: AccessTokenId,
    pub expires_at: Option<jiff::Timestamp>,
    pub auto_prefix_streams: bool,
    pub scope: AccessTokenScope,
    /// The policy the token is restricted by. A restricted issuer's own policy is inherited
    /// when omitted.
    pub network_policy: Option<NetworkPolicySelector>,
}

pub type ListAccessTokensRequest = ListItemsRequest<AccessTokenIdPrefix, AccessTokenIdStartAfter>;

#[cfg(test)]
mod test {
    use std::collections::BTreeSet;

    use proptest::prelude::*;
    use rstest::rstest;
    use strum::VariantArray;

    use super::{
        super::strings::{IdProps, PrefixProps, StartAfterProps},
        AccessTokenIdStr, Operation, OperationSet,
    };

    #[rstest]
    #[case::normal("my-token".to_owned())]
    #[case::max_len("a".repeat(crate::caps::MAX_ACCESS_TOKEN_ID_LEN))]
    fn validate_id_ok(#[case] id: String) {
        assert_eq!(AccessTokenIdStr::<IdProps>::validate_str(&id), Ok(()));
    }

    #[rstest]
    #[case::empty("".to_owned())]
    #[case::dot(".".to_owned())]
    #[case::dot_dot("..".to_owned())]
    #[case::too_long("a".repeat(crate::caps::MAX_ACCESS_TOKEN_ID_LEN + 1))]
    #[case::nul("a\0b".to_owned())]
    fn validate_id_err(#[case] id: String) {
        AccessTokenIdStr::<IdProps>::validate_str(&id).expect_err("expected validation error");
    }

    #[rstest]
    #[case::empty("".to_owned())]
    #[case::dot(".".to_owned())]
    #[case::dot_dot("..".to_owned())]
    #[case::max_len("a".repeat(crate::caps::MAX_ACCESS_TOKEN_ID_LEN))]
    fn validate_prefix_ok(#[case] prefix: String) {
        assert_eq!(
            AccessTokenIdStr::<PrefixProps>::validate_str(&prefix),
            Ok(())
        );
    }

    #[rstest]
    #[case::too_long("a".repeat(crate::caps::MAX_ACCESS_TOKEN_ID_LEN + 1))]
    #[case::nul("a\0b".to_owned())]
    fn validate_prefix_err(#[case] prefix: String) {
        AccessTokenIdStr::<PrefixProps>::validate_str(&prefix)
            .expect_err("expected validation error");
    }

    #[rstest]
    #[case::empty("".to_owned())]
    #[case::dot(".".to_owned())]
    #[case::dot_dot("..".to_owned())]
    #[case::max_len("a".repeat(crate::caps::MAX_ACCESS_TOKEN_ID_LEN))]
    fn validate_start_after_ok(#[case] start_after: String) {
        assert_eq!(
            AccessTokenIdStr::<StartAfterProps>::validate_str(&start_after),
            Ok(())
        );
    }

    #[rstest]
    #[case::too_long("a".repeat(crate::caps::MAX_ACCESS_TOKEN_ID_LEN + 1))]
    #[case::nul("a\0b".to_owned())]
    fn validate_start_after_err(#[case] start_after: String) {
        AccessTokenIdStr::<StartAfterProps>::validate_str(&start_after)
            .expect_err("expected validation error");
    }

    #[test]
    fn string_conversions_and_serde_roundtrip() {
        let from_str = super::AccessTokenId::try_from("my-token").unwrap();
        let from_string = super::AccessTokenId::try_from("my-token".to_owned()).unwrap();
        assert_eq!(from_str, from_string);
        assert_eq!(String::from(from_string), "my-token");

        let json = serde_json::to_string(&from_str).unwrap();
        assert_eq!(json, r#""my-token""#);
        let decoded: super::AccessTokenId = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, from_str);
        assert!(serde_json::from_str::<super::AccessTokenId>(r#""""#).is_err());
    }

    #[test]
    fn operation_set_constructors() {
        assert_eq!(OperationSet::empty().iter().count(), 0);
        assert_eq!(
            OperationSet::all().iter().collect::<Vec<_>>(),
            Operation::VARIANTS
        );
        for &op in Operation::VARIANTS {
            assert_eq!(OperationSet::only(op).iter().collect::<Vec<_>>(), [op]);
        }
    }

    proptest! {
        #[test]
        fn operation_set_matches_btreeset(
            ops in prop::collection::vec(
                prop::sample::select(Operation::VARIANTS),
                0..=Operation::VARIANTS.len() * 2,
            ),
        ) {
            let set: OperationSet = ops.iter().copied().collect();
            let expected: BTreeSet<u8> = ops.iter().map(|&op| op as u8).collect();
            prop_assert_eq!(
                set.iter().map(|op| op as u8).collect::<Vec<_>>(),
                expected.into_iter().collect::<Vec<_>>()
            );
            prop_assert_eq!(set.iter().collect::<OperationSet>(), set);
        }
    }
}
