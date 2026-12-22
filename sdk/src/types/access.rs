use std::collections::BTreeSet;

use jiff::Timestamp;
use s2_api::v1::{self as api, MaybeKnown};
use s2_common::{
    access::{AccessTokenId, AccessTokenIdPrefix, AccessTokenIdStartAfter},
    basin::{BasinName, BasinNamePrefix},
    network_policy::{NetworkPolicyRef, NetworkPolicySelector},
    stream::{StreamName, StreamNamePrefix},
};

use super::{Page, impl_open_string_enum_traits, validate_rfc3339_timestamp};
use crate::error::ValidationError;

/// Input for [`list_access_tokens`](crate::S2::list_access_tokens) operation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
#[must_use]
pub struct ListAccessTokensInput {
    prefix: String,
    start_after: String,
    limit: Option<usize>,
}

impl ListAccessTokensInput {
    /// Create a new [`ListAccessTokensInput`] with default values.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the prefix filter.
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Return the pagination cursor (`start_after`).
    #[must_use]
    pub fn start_after(&self) -> &str {
        &self.start_after
    }

    /// Return the page size limit, if set.
    #[must_use]
    pub fn limit(&self) -> Option<usize> {
        self.limit
    }

    /// Set the prefix used to filter access tokens whose IDs begin with this value.
    ///
    /// Validated when passed to [`S2::list_access_tokens`](crate::S2::list_access_tokens).
    pub fn with_prefix(self, prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
            ..self
        }
    }

    /// Set the value used to filter access tokens whose IDs are lexicographically greater than this
    /// value.
    ///
    /// Validated when passed to [`S2::list_access_tokens`](crate::S2::list_access_tokens).
    pub fn with_start_after(self, start_after: impl Into<String>) -> Self {
        Self {
            start_after: start_after.into(),
            ..self
        }
    }

    /// Set the limit on number of access tokens to return in a page (default and maximum: 1000).
    pub fn with_limit(self, limit: usize) -> Self {
        Self {
            limit: Some(limit),
            ..self
        }
    }

    pub(crate) fn set_start_after(&mut self, start_after: String) {
        self.start_after = start_after;
    }

    /// Validate `prefix` and `start_after` for this list request.
    ///
    /// Enforces the same filter checks as
    /// [`S2::list_access_tokens`](crate::S2::list_access_tokens). Calling `validate()` directly
    /// lets callers reject invalid filters eagerly.
    ///
    /// `limit` is not validated client-side; values of `0` or above `1000` default to `1000` on
    /// the server.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `prefix` or `start_after` is not a valid access token ID
    /// prefix or cursor.
    pub fn validate(&self) -> Result<(), ValidationError> {
        super::validate_list_filters::<AccessTokenIdPrefix, AccessTokenIdStartAfter>(
            &self.prefix,
            &self.start_after,
        )
    }

    pub(crate) fn try_into_api(
        self,
    ) -> Result<api::access::ListAccessTokensRequest, ValidationError> {
        let prefix = (!self.prefix.is_empty())
            .then(|| AccessTokenIdPrefix::try_from(self.prefix))
            .transpose()?;
        let start_after = (!self.start_after.is_empty())
            .then(|| AccessTokenIdStartAfter::try_from(self.start_after))
            .transpose()?;
        Ok(api::access::ListAccessTokensRequest {
            prefix,
            start_after,
            limit: self.limit,
        })
    }
}

/// Input for [`list_all_access_tokens`](crate::S2::list_all_access_tokens) operation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
#[must_use]
pub struct ListAllAccessTokensInput {
    prefix: String,
    start_after: String,
}

impl ListAllAccessTokensInput {
    /// Create a new [`ListAllAccessTokensInput`] with default values.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the prefix filter.
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Return the pagination cursor (`start_after`).
    #[must_use]
    pub fn start_after(&self) -> &str {
        &self.start_after
    }

    /// Set the prefix used to filter access tokens whose IDs begin with this value.
    ///
    /// Validated lazily on the first page fetch of
    /// [`S2::list_all_access_tokens`](crate::S2::list_all_access_tokens).
    pub fn with_prefix(self, prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
            ..self
        }
    }

    /// Set the value used to filter access tokens whose IDs are lexicographically greater than
    /// this value.
    ///
    /// Validated lazily on the first page fetch of
    /// [`S2::list_all_access_tokens`](crate::S2::list_all_access_tokens).
    pub fn with_start_after(self, start_after: impl Into<String>) -> Self {
        Self {
            start_after: start_after.into(),
            ..self
        }
    }

    /// Validate `prefix` and `start_after` for this list request.
    ///
    /// Enforces the same filter checks as
    /// [`S2::list_all_access_tokens`](crate::S2::list_all_access_tokens), which validates lazily
    /// on the first page fetch. Calling `validate()` directly lets callers reject invalid filters
    /// eagerly.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `prefix` or `start_after` is not a valid access token ID
    /// prefix or cursor.
    pub fn validate(&self) -> Result<(), ValidationError> {
        super::validate_list_filters::<AccessTokenIdPrefix, AccessTokenIdStartAfter>(
            &self.prefix,
            &self.start_after,
        )
    }

    pub(crate) fn into_list_input(self) -> ListAccessTokensInput {
        ListAccessTokensInput::new()
            .with_prefix(self.prefix)
            .with_start_after(self.start_after)
    }
}

/// Access token information.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct AccessTokenInfo {
    /// Access token ID.
    pub id: AccessTokenId,
    /// Expiration time, or `None` if the token does not expire.
    pub expires_at: Option<Timestamp>,
    /// Whether to automatically prefix stream names during creation and strip the prefix during
    /// listing.
    pub auto_prefix_streams: bool,
    /// Scope of the access token.
    pub scope: AccessTokenScope,
    /// Network policy the token is restricted by, if any.
    pub network_policy: Option<NetworkPolicyRef>,
}

impl Page<AccessTokenInfo> {
    /// Return the `start_after` cursor for fetching the next page, if more pages remain.
    ///
    /// Returns `None` when [`has_more`](Self::has_more) is `false` or [`values`](Self::values) is
    /// empty.
    #[must_use]
    pub fn next_start_after(&self) -> Option<String> {
        self.has_more
            .then(|| self.values.last().map(|info| info.id.to_string()))
            .flatten()
    }
}

impl AccessTokenInfo {
    /// Construct an [`AccessTokenInfo`].
    ///
    /// This is intended for building fixtures in downstream tests.
    #[must_use]
    pub fn new(id: AccessTokenId, scope: AccessTokenScope) -> Self {
        Self {
            id,
            expires_at: None,
            auto_prefix_streams: false,
            scope,
            network_policy: None,
        }
    }

    /// Set the expiration timestamp.
    #[must_use]
    pub fn with_expires_at(mut self, expires_at: Timestamp) -> Self {
        self.expires_at = Some(expires_at);
        self
    }

    /// Set whether stream names are auto-prefixed.
    #[must_use]
    pub fn with_auto_prefix_streams(mut self, auto_prefix_streams: bool) -> Self {
        self.auto_prefix_streams = auto_prefix_streams;
        self
    }

    /// Set the bound network policy reference.
    #[must_use]
    pub fn with_network_policy(mut self, network_policy: NetworkPolicyRef) -> Self {
        self.network_policy = Some(network_policy);
        self
    }

    pub(crate) fn from_api(value: api::access::AccessTokenInfo) -> Self {
        Self {
            id: value.id,
            expires_at: value.expires_at,
            auto_prefix_streams: value.auto_prefix_streams,
            scope: AccessTokenScope::from_api(value.scope),
            network_policy: value.network_policy,
        }
    }
}

/// Pattern for matching resources of type `T`.
///
/// See [`AccessTokenScope::basins`], [`AccessTokenScope::streams`], and
/// [`AccessTokenScope::access_tokens`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ResourceSet<T> {
    /// Match no resources.
    #[default]
    None,
    /// Match exactly this resource.
    Exact(T),
    /// Match all resources with this prefix.
    ///
    /// Validated when passed to [`S2::issue_access_token`](crate::S2::issue_access_token).
    Prefix(String),
    /// A kind of pattern this version of the SDK does not recognize, by its wire name.
    ///
    /// Sending an unrecognized variant as input fails with [`ValidationError`].
    Unknown(String),
}

type ApiResourceSet<T, P> = MaybeKnown<api::access::ResourceSet<api::access::MaybeEmpty<T>, P>>;

impl<T> ResourceSet<T> {
    /// Match all resources (equivalent to an empty prefix).
    #[must_use]
    pub fn all() -> Self {
        Self::Prefix(String::new())
    }

    /// Match exactly this resource.
    #[must_use]
    pub fn exact(value: T) -> Self {
        Self::Exact(value)
    }

    /// Match all resources with the given prefix.
    #[must_use]
    pub fn prefix(prefix: impl Into<String>) -> Self {
        Self::Prefix(prefix.into())
    }

    pub(crate) fn from_api<P: Into<String>>(value: ApiResourceSet<T, P>) -> Self {
        use api::access::{MaybeEmpty, ResourceSet as WireResourceSet};
        match value {
            MaybeKnown::Known(WireResourceSet::Exact(MaybeEmpty::NonEmpty(e))) => Self::Exact(e),
            MaybeKnown::Known(WireResourceSet::Exact(MaybeEmpty::Empty)) => Self::None,
            MaybeKnown::Known(WireResourceSet::Prefix(p)) => Self::Prefix(p.into()),
            MaybeKnown::Unknown(name) => Self::Unknown(name),
        }
    }

    pub(crate) fn try_into_api<P>(self) -> Result<Option<ApiResourceSet<T, P>>, ValidationError>
    where
        P: TryFrom<String, Error = ValidationError>,
    {
        use api::access::{MaybeEmpty, ResourceSet as WireResourceSet};
        Ok(match self {
            Self::None => None,
            Self::Exact(e) => Some(WireResourceSet::Exact(MaybeEmpty::NonEmpty(e)).into()),
            Self::Prefix(p) => Some(WireResourceSet::Prefix(P::try_from(p)?).into()),
            Self::Unknown(name) => {
                return Err(ValidationError::new(format!(
                    "unrecognized resource set variant {name:?} cannot be sent"
                )));
            }
        })
    }
}

/// Permissions indicating allowed operations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[must_use]
pub struct ReadWritePermissions {
    read: bool,
    write: bool,
}

impl ReadWritePermissions {
    /// Create a new [`ReadWritePermissions`] with default values (`read = false`, `write = false`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Create read-only permissions.
    pub fn read_only() -> Self {
        Self {
            read: true,
            write: false,
        }
    }

    /// Create write-only permissions.
    pub fn write_only() -> Self {
        Self {
            read: false,
            write: true,
        }
    }

    /// Create read-write permissions.
    pub fn read_write() -> Self {
        Self {
            read: true,
            write: true,
        }
    }

    /// Return whether read permission is granted.
    #[must_use]
    pub fn read(&self) -> bool {
        self.read
    }

    /// Return whether write permission is granted.
    #[must_use]
    pub fn write(&self) -> bool {
        self.write
    }

    /// Set read permission.
    pub fn with_read(self, read: bool) -> Self {
        Self { read, ..self }
    }

    /// Set write permission.
    pub fn with_write(self, write: bool) -> Self {
        Self { write, ..self }
    }

    pub(crate) fn from_api(value: api::access::ReadWritePermissions) -> Self {
        Self {
            read: value.read.unwrap_or_default(),
            write: value.write.unwrap_or_default(),
        }
    }

    pub(crate) fn into_api(self) -> api::access::ReadWritePermissions {
        api::access::ReadWritePermissions {
            read: Some(self.read),
            write: Some(self.write),
        }
    }
}

/// Permissions at the operation group level.
///
/// See [`AccessTokenScope::op_groups`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[must_use]
pub struct OperationGroupPermissions {
    account: Option<ReadWritePermissions>,
    basin: Option<ReadWritePermissions>,
    stream: Option<ReadWritePermissions>,
}

impl OperationGroupPermissions {
    /// Create a new [`OperationGroupPermissions`] with default values.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create read-only permissions for all groups.
    pub fn all_read_only() -> Self {
        Self {
            account: Some(ReadWritePermissions::read_only()),
            basin: Some(ReadWritePermissions::read_only()),
            stream: Some(ReadWritePermissions::read_only()),
        }
    }

    /// Create write-only permissions for all groups.
    pub fn all_write_only() -> Self {
        Self {
            account: Some(ReadWritePermissions::write_only()),
            basin: Some(ReadWritePermissions::write_only()),
            stream: Some(ReadWritePermissions::write_only()),
        }
    }

    /// Create read-write permissions for all groups.
    pub fn all_read_write() -> Self {
        Self {
            account: Some(ReadWritePermissions::read_write()),
            basin: Some(ReadWritePermissions::read_write()),
            stream: Some(ReadWritePermissions::read_write()),
        }
    }

    /// Return account-level access permissions, if set.
    #[must_use]
    pub fn account(&self) -> Option<ReadWritePermissions> {
        self.account
    }

    /// Return basin-level access permissions, if set.
    #[must_use]
    pub fn basin(&self) -> Option<ReadWritePermissions> {
        self.basin
    }

    /// Return stream-level access permissions, if set.
    #[must_use]
    pub fn stream(&self) -> Option<ReadWritePermissions> {
        self.stream
    }

    /// Set account-level access permissions.
    pub fn with_account(self, account: ReadWritePermissions) -> Self {
        Self {
            account: Some(account),
            ..self
        }
    }

    /// Set basin-level access permissions.
    pub fn with_basin(self, basin: ReadWritePermissions) -> Self {
        Self {
            basin: Some(basin),
            ..self
        }
    }

    /// Set stream-level access permissions.
    pub fn with_stream(self, stream: ReadWritePermissions) -> Self {
        Self {
            stream: Some(stream),
            ..self
        }
    }

    pub(crate) fn from_api(value: api::access::PermittedOperationGroups) -> Self {
        Self {
            account: value.account.map(ReadWritePermissions::from_api),
            basin: value.basin.map(ReadWritePermissions::from_api),
            stream: value.stream.map(ReadWritePermissions::from_api),
        }
    }

    pub(crate) fn into_api(self) -> api::access::PermittedOperationGroups {
        api::access::PermittedOperationGroups {
            account: self.account.map(ReadWritePermissions::into_api),
            basin: self.basin.map(ReadWritePermissions::into_api),
            stream: self.stream.map(ReadWritePermissions::into_api),
        }
    }
}

/// Individual operation that can be permitted.
///
/// See [`AccessTokenScope::ops`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Operation {
    /// List basins.
    ListBasins,
    /// Create a basin.
    CreateBasin,
    /// Get basin configuration.
    GetBasinConfig,
    /// Delete a basin.
    DeleteBasin,
    /// Reconfigure a basin.
    ReconfigureBasin,
    /// List access tokens.
    ListAccessTokens,
    /// Issue an access token.
    IssueAccessToken,
    /// Revoke an access token.
    RevokeAccessToken,
    /// Get account metrics.
    GetAccountMetrics,
    /// Get basin metrics.
    GetBasinMetrics,
    /// Get stream metrics.
    GetStreamMetrics,
    /// List streams.
    ListStreams,
    /// Create a stream.
    CreateStream,
    /// Get stream configuration.
    GetStreamConfig,
    /// Delete a stream.
    DeleteStream,
    /// Reconfigure a stream.
    ReconfigureStream,
    /// Check the tail of a stream.
    CheckTail,
    /// Append records to a stream.
    Append,
    /// Read records from a stream.
    Read,
    /// Trim records on a stream.
    Trim,
    /// Set the fencing token on a stream.
    Fence,
    /// List locations.
    ListLocations,
    /// Get the default location.
    GetDefaultLocation,
    /// Set the default location.
    SetDefaultLocation,
    /// List network policies.
    ListNetworkPolicies,
    /// Create a network policy.
    CreateNetworkPolicy,
    /// Get a network policy.
    GetNetworkPolicy,
    /// Delete a network policy.
    DeleteNetworkPolicy,
    /// Get a basin's export and what is needed to set one up.
    #[doc(hidden)]
    GetBasinExport,
    /// Configure or disable a basin's export.
    #[doc(hidden)]
    ConfigureBasinExport,
    /// An operation this version of the SDK does not recognize, by its wire name.
    Unknown(String),
}

macro_rules! map_operations {
    ($($sdk:ident => ($api:ident, $wire:literal)),* $(,)?) => {
        impl Operation {
            /// Return the kebab-case wire name of this operation.
            #[must_use]
            pub fn as_str(&self) -> &str {
                match self {
                    $(Self::$sdk => $wire,)*
                    Self::Unknown(name) => name,
                }
            }

            fn from_known_str(s: &str) -> Option<Self> {
                match s {
                    $($wire => Some(Self::$sdk),)*
                    _ => None,
                }
            }

            pub(crate) fn from_api(value: MaybeKnown<api::access::Operation>) -> Self {
                match value {
                    MaybeKnown::Known(op) => match op {
                        $(api::access::Operation::$api => Self::$sdk,)*
                    },
                    MaybeKnown::Unknown(name) => Self::Unknown(name),
                }
            }

            pub(crate) fn into_api(self) -> MaybeKnown<api::access::Operation> {
                match self {
                    $(Self::$sdk => MaybeKnown::Known(api::access::Operation::$api),)*
                    Self::Unknown(name) => MaybeKnown::Unknown(name),
                }
            }
        }
    };
}

map_operations! {
    ListBasins => (ListBasins, "list-basins"),
    CreateBasin => (CreateBasin, "create-basin"),
    DeleteBasin => (DeleteBasin, "delete-basin"),
    ReconfigureBasin => (ReconfigureBasin, "reconfigure-basin"),
    GetBasinConfig => (GetBasinConfig, "get-basin-config"),
    IssueAccessToken => (IssueAccessToken, "issue-access-token"),
    RevokeAccessToken => (RevokeAccessToken, "revoke-access-token"),
    ListAccessTokens => (ListAccessTokens, "list-access-tokens"),
    ListStreams => (ListStreams, "list-streams"),
    CreateStream => (CreateStream, "create-stream"),
    DeleteStream => (DeleteStream, "delete-stream"),
    GetStreamConfig => (GetStreamConfig, "get-stream-config"),
    ReconfigureStream => (ReconfigureStream, "reconfigure-stream"),
    CheckTail => (CheckTail, "check-tail"),
    Append => (Append, "append"),
    Read => (Read, "read"),
    Trim => (Trim, "trim"),
    Fence => (Fence, "fence"),
    GetAccountMetrics => (AccountMetrics, "account-metrics"),
    GetBasinMetrics => (BasinMetrics, "basin-metrics"),
    GetStreamMetrics => (StreamMetrics, "stream-metrics"),
    ListLocations => (ListLocations, "list-locations"),
    GetDefaultLocation => (GetDefaultLocation, "get-default-location"),
    SetDefaultLocation => (SetDefaultLocation, "set-default-location"),
    ListNetworkPolicies => (ListNetworkPolicies, "list-network-policies"),
    CreateNetworkPolicy => (CreateNetworkPolicy, "create-network-policy"),
    GetNetworkPolicy => (GetNetworkPolicy, "get-network-policy"),
    DeleteNetworkPolicy => (DeleteNetworkPolicy, "delete-network-policy"),
    GetBasinExport => (GetBasinExport, "get-basin-export"),
    ConfigureBasinExport => (ConfigureBasinExport, "configure-basin-export"),
}

impl_open_string_enum_traits!(Operation);

/// Scope of an access token.
///
/// **Note:** When issuing a token, the final set of permitted operations is the union of
/// [`ops`](Self::ops) and the operations permitted by [`op_groups`](Self::op_groups),
/// and must not be empty.
///
/// See [`IssueAccessTokenInput::scope`] and [`AccessTokenInfo::scope`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash)]
#[must_use]
pub struct AccessTokenScope {
    basins: ResourceSet<BasinName>,
    streams: ResourceSet<StreamName>,
    access_tokens: ResourceSet<AccessTokenId>,
    op_groups: Option<OperationGroupPermissions>,
    ops: BTreeSet<Operation>,
}

impl AccessTokenScope {
    /// Create a new empty [`AccessTokenScope`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a new [`AccessTokenScope`] with the given permitted operations.
    pub fn from_ops(ops: impl IntoIterator<Item = Operation>) -> Self {
        Self::new().with_ops(ops)
    }

    /// Create a new [`AccessTokenScope`] with the given operation group permissions.
    pub fn from_op_groups(op_groups: OperationGroupPermissions) -> Self {
        Self::new().with_op_groups(op_groups)
    }

    /// Return the permitted basins resource set (defaults to [`ResourceSet::None`]).
    #[must_use]
    pub fn basins(&self) -> &ResourceSet<BasinName> {
        &self.basins
    }

    /// Return the permitted streams resource set (defaults to [`ResourceSet::None`]).
    #[must_use]
    pub fn streams(&self) -> &ResourceSet<StreamName> {
        &self.streams
    }

    /// Return the permitted access tokens resource set (defaults to [`ResourceSet::None`]).
    #[must_use]
    pub fn access_tokens(&self) -> &ResourceSet<AccessTokenId> {
        &self.access_tokens
    }

    /// Return the operation group permissions, if any.
    #[must_use]
    pub fn op_groups(&self) -> Option<OperationGroupPermissions> {
        self.op_groups
    }

    /// Return the individually permitted operations.
    #[must_use]
    pub fn ops(&self) -> &BTreeSet<Operation> {
        &self.ops
    }

    /// Set the permitted operations.
    pub fn with_ops(self, ops: impl IntoIterator<Item = Operation>) -> Self {
        Self {
            ops: ops.into_iter().collect(),
            ..self
        }
    }

    /// Set the access permissions at the operation group level.
    pub fn with_op_groups(self, op_groups: OperationGroupPermissions) -> Self {
        Self {
            op_groups: Some(op_groups),
            ..self
        }
    }

    /// Set the permitted basins.
    ///
    /// Defaults to [`ResourceSet::None`].
    pub fn with_basins(self, basins: ResourceSet<BasinName>) -> Self {
        Self { basins, ..self }
    }

    /// Set the permitted streams.
    ///
    /// Defaults to [`ResourceSet::None`].
    pub fn with_streams(self, streams: ResourceSet<StreamName>) -> Self {
        Self { streams, ..self }
    }

    /// Set the permitted access tokens.
    ///
    /// Defaults to [`ResourceSet::None`].
    pub fn with_access_tokens(self, access_tokens: ResourceSet<AccessTokenId>) -> Self {
        Self {
            access_tokens,
            ..self
        }
    }

    pub(crate) fn from_api(value: api::access::AccessTokenScope) -> Self {
        Self {
            basins: value.basins.map(ResourceSet::from_api).unwrap_or_default(),
            streams: value.streams.map(ResourceSet::from_api).unwrap_or_default(),
            access_tokens: value
                .access_tokens
                .map(ResourceSet::from_api)
                .unwrap_or_default(),
            op_groups: value.op_groups.map(OperationGroupPermissions::from_api),
            ops: value
                .ops
                .map(|ops| ops.into_iter().map(Operation::from_api).collect())
                .unwrap_or_default(),
        }
    }

    pub(crate) fn try_into_api(self) -> Result<api::access::AccessTokenScope, ValidationError> {
        Ok(api::access::AccessTokenScope {
            basins: self.basins.try_into_api::<BasinNamePrefix>()?,
            streams: self.streams.try_into_api::<StreamNamePrefix>()?,
            access_tokens: self.access_tokens.try_into_api::<AccessTokenIdPrefix>()?,
            op_groups: self.op_groups.map(OperationGroupPermissions::into_api),
            ops: if self.ops.is_empty() {
                None
            } else {
                Some(self.ops.into_iter().map(Operation::into_api).collect())
            },
        })
    }
}

/// Input for [`issue_access_token`](crate::S2::issue_access_token).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[must_use]
pub struct IssueAccessTokenInput {
    id: AccessTokenId,
    expires_at: Option<Timestamp>,
    auto_prefix_streams: bool,
    scope: AccessTokenScope,
    network_policy: Option<NetworkPolicySelector>,
}

impl IssueAccessTokenInput {
    /// Create a new [`IssueAccessTokenInput`] with the given id and scope.
    pub fn new(id: AccessTokenId, scope: AccessTokenScope) -> Self {
        Self {
            id,
            expires_at: None,
            auto_prefix_streams: false,
            scope,
            network_policy: None,
        }
    }

    /// Return the access token ID.
    #[must_use]
    pub fn id(&self) -> &AccessTokenId {
        &self.id
    }

    /// Return the expiration time, if set.
    #[must_use]
    pub fn expires_at(&self) -> Option<Timestamp> {
        self.expires_at
    }

    /// Return whether stream names are automatically prefixed during creation and stripped during
    /// listing.
    #[must_use]
    pub fn auto_prefix_streams(&self) -> bool {
        self.auto_prefix_streams
    }

    /// Return the scope of the token.
    #[must_use]
    pub fn scope(&self) -> &AccessTokenScope {
        &self.scope
    }

    /// Return the network policy restricting this token, if any.
    #[must_use]
    pub fn network_policy(&self) -> Option<&NetworkPolicySelector> {
        self.network_policy.as_ref()
    }

    /// Set the network policy to restrict the token by.
    ///
    /// A slug binds the token to the policy that currently holds it. If the requestor's token is
    /// itself restricted, this must be omitted or name the same policy, which the new token
    /// inherits.
    pub fn with_network_policy(self, network_policy: impl Into<NetworkPolicySelector>) -> Self {
        Self {
            network_policy: Some(network_policy.into()),
            ..self
        }
    }

    /// Set the expiration time.
    ///
    /// Defaults to the expiration time of the requestor's access token passed via
    /// [`S2Config::new`](crate::S2Config::new).
    ///
    /// Accepts timestamps from `0000-01-01T00:00:00Z` through [`Timestamp::MAX`]
    /// (`9999-12-30T22:00:00.999999999Z`); timestamps preceding year `0000` (outside the RFC 3339
    /// year range) fail with [`ValidationError`] in
    /// [`S2::issue_access_token`](crate::S2::issue_access_token).
    pub fn with_expires_at(self, expires_at: Timestamp) -> Self {
        Self {
            expires_at: Some(expires_at),
            ..self
        }
    }

    /// Set whether to automatically prefix stream names during creation and strip the prefix during
    /// listing.
    ///
    /// **Note:** [`scope.streams`](AccessTokenScope::with_streams) must be set with a prefix.
    pub fn with_auto_prefix_streams(self, auto_prefix_streams: bool) -> Self {
        Self {
            auto_prefix_streams,
            ..self
        }
    }

    pub(crate) fn try_into_api(
        self,
    ) -> Result<api::access::IssueAccessTokenRequest, ValidationError> {
        if let Some(expires_at) = self.expires_at {
            validate_rfc3339_timestamp(expires_at)?;
        }
        Ok(api::access::IssueAccessTokenRequest {
            id: self.id,
            expires_at: self.expires_at,
            auto_prefix_streams: self.auto_prefix_streams.then_some(true),
            scope: self.scope.try_into_api()?,
            network_policy: self.network_policy,
        })
    }
}
