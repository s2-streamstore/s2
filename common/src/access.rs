use std::{fmt, marker::PhantomData};

use smol_str::SmolStr;
use strum::{EnumCount, VariantArray};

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

/// Compact bitset of [`Operation`] values.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct OperationSet(u64);

impl OperationSet {
    const BY_BIT: [Option<Operation>; u64::BITS as usize] = {
        assert!(Operation::COUNT <= u64::BITS as usize);
        let mut table = [None; u64::BITS as usize];
        let mut i = 0;
        while i < Operation::VARIANTS.len() {
            let op = Operation::VARIANTS[i];
            let disc = op as u8;
            assert!(
                disc >= 1 && disc <= u64::BITS as u8,
                "Operation discriminants must be in 1..=64 to fit in OperationSet(u64)"
            );
            table[(disc - 1) as usize] = Some(op);
            i += 1;
        }
        table
    };

    const ALL_BITS: u64 = {
        let mut bits = 0u64;
        let mut i = 0;
        while i < Self::BY_BIT.len() {
            if Self::BY_BIT[i].is_some() {
                bits |= 1u64 << i;
            }
            i += 1;
        }
        bits
    };

    #[inline]
    const fn bit(op: Operation) -> u64 {
        1u64 << ((op as u8) - 1)
    }

    /// Create an empty set.
    #[inline]
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Create a set containing every [`Operation`].
    #[inline]
    #[must_use]
    pub const fn all() -> Self {
        Self(Self::ALL_BITS)
    }

    /// Create a set containing only `op`.
    #[inline]
    #[must_use]
    pub const fn only(op: Operation) -> Self {
        Self(Self::bit(op))
    }

    /// Return `true` if the set contains no operations.
    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Return the number of operations in the set.
    #[inline]
    #[must_use]
    pub const fn len(self) -> usize {
        self.0.count_ones() as usize
    }

    /// Return `true` if `op` is in the set.
    #[inline]
    #[must_use]
    pub const fn contains(self, op: Operation) -> bool {
        (self.0 & Self::bit(op)) != 0
    }

    /// Add `op` to the set. Returns `true` if `op` was not previously present.
    #[inline]
    pub const fn insert(&mut self, op: Operation) -> bool {
        let bit = Self::bit(op);
        let inserted = (self.0 & bit) == 0;
        self.0 |= bit;
        inserted
    }

    /// Iterate over the operations in the set in ascending discriminant order.
    #[inline]
    #[must_use]
    pub const fn iter(self) -> OperationSetIter {
        OperationSetIter { bits: self.0 }
    }
}

const _: () = {
    assert!(OperationSet::ALL_BITS.count_ones() as usize == Operation::COUNT);
};

impl fmt::Debug for OperationSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl FromIterator<Operation> for OperationSet {
    #[inline]
    fn from_iter<I: IntoIterator<Item = Operation>>(iter: I) -> Self {
        iter.into_iter()
            .fold(Self::empty(), |acc, op| Self(acc.0 | Self::bit(op)))
    }
}

impl IntoIterator for OperationSet {
    type Item = Operation;
    type IntoIter = OperationSetIter;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Iterator over the [`Operation`]s in an [`OperationSet`].
#[derive(Clone)]
pub struct OperationSetIter {
    bits: u64,
}

impl Iterator for OperationSetIter {
    type Item = Operation;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.bits == 0 {
            return None;
        }
        let bit = self.bits.trailing_zeros() as usize;
        self.bits &= self.bits - 1;
        let op = OperationSet::BY_BIT[bit];
        debug_assert!(op.is_some());
        op
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.bits.count_ones() as usize;
        (len, Some(len))
    }
}

impl ExactSizeIterator for OperationSetIter {}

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
    use std::collections::BTreeMap;

    use proptest::prelude::*;
    use rstest::rstest;
    use strum::{EnumCount, VariantArray};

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
    fn operation_set_all_and_singletons() {
        let all = OperationSet::all();
        assert_eq!(all.len(), Operation::COUNT);

        let mut expected_all: Vec<Operation> = Operation::VARIANTS.to_vec();
        expected_all.sort_by_key(|op| *op as u8);
        assert_eq!(all.iter().collect::<Vec<_>>(), expected_all);

        for &op in Operation::VARIANTS {
            let single = OperationSet::only(op);
            assert_eq!(single.len(), 1);
            assert_eq!(single.iter().collect::<Vec<_>>(), vec![op]);
            for &other in Operation::VARIANTS {
                assert_eq!(single.contains(other), other == op);
            }
        }
    }

    #[rstest]
    #[case::empty(&[], "{}")]
    #[case::single(&[Operation::Read], "{Read}")]
    #[case::dedup_and_ordered(
        &[Operation::ConfigureBasinExport, Operation::ListBasins, Operation::ConfigureBasinExport],
        "{ListBasins, ConfigureBasinExport}"
    )]
    fn operation_set_debug(#[case] ops: &[Operation], #[case] expected: &str) {
        let set: OperationSet = ops.iter().copied().collect();
        assert_eq!(format!("{set:?}"), expected);
    }

    proptest! {
        #[test]
        fn operation_set_matches_reference_set(
            ops in prop::collection::vec(
                prop::sample::select(Operation::VARIANTS),
                0..=Operation::COUNT * 2,
            ),
        ) {
            let mut set = OperationSet::empty();
            let mut expected = BTreeMap::new();
            for &op in &ops {
                prop_assert_eq!(set.insert(op), expected.insert(op as u8, op).is_none());
            }

            let collected: OperationSet = ops.iter().copied().collect();
            prop_assert_eq!(collected, set);
            prop_assert_eq!(set.len(), expected.len());
            prop_assert_eq!(set.is_empty(), expected.is_empty());

            for &op in Operation::VARIANTS {
                prop_assert_eq!(set.contains(op), expected.contains_key(&(op as u8)));
            }

            let expected_ops: Vec<Operation> = expected.values().copied().collect();
            let mut iter = set.iter();
            let mut yielded = Vec::with_capacity(expected_ops.len());
            for remaining in (1..=expected_ops.len()).rev() {
                prop_assert_eq!(iter.len(), remaining);
                prop_assert_eq!(iter.size_hint(), (remaining, Some(remaining)));
                yielded.push(iter.next().unwrap());
            }
            prop_assert_eq!(iter.len(), 0);
            prop_assert_eq!(iter.next(), None);
            prop_assert_eq!(yielded, expected_ops);

            prop_assert_eq!(set.into_iter().collect::<OperationSet>(), set);
        }
    }
}
