use std::{ops::Range, time::Duration};

use futures::{Stream, StreamExt, TryStreamExt, stream::FuturesOrdered};
use s2_common::stream::StreamNamePrefix;
use s2_sdk::{
    self as sdk, S2, S2Stream,
    error::{ErrorCode, StatusCode},
    producer::{ProducerConfig, RecordAck},
    session::ReadBatchSession,
    types::{
        AccessTokenId, AccessTokenInfo, AccessTokenScope, AccountMetricSet, AppendAck, AppendInput,
        AppendRecord, AwsPrivateNetPolicy, BasinInfo, BasinMetricSet, BasinName,
        BasinReconfiguration, CommandRecord, CreateBasinInput, CreateNetworkPolicyInput,
        CreateStreamInput, EncryptionKey, FencingToken, IssueAccessTokenInput,
        ListAccessTokensInput, ListAllAccessTokensInput, ListAllBasinsInput,
        ListAllNetworkPoliciesInput, ListAllStreamsInput, ListBasinsInput,
        ListNetworkPoliciesInput, ListStreamsInput, LocationInfo, LocationName, Metric,
        NetworkPolicy, NetworkPolicyInfo, NetworkPolicySelector, PublicNetPolicy, ReadInput,
        ReadStart, ResourceSet, SequencedRecord, StreamInfo, StreamMetricSet, StreamPosition,
        StreamReconfiguration, TimeseriesInterval, Timestamp,
    },
};

fn stream_with_encryption(
    s2: &S2,
    uri: S2BasinAndStreamUri,
    encryption_key: Option<&EncryptionKey>,
) -> S2Stream {
    let stream = s2.basin(uri.basin).stream(uri.stream);
    match encryption_key {
        Some(encryption_key) => stream.with_encryption_key(encryption_key.clone()),
        None => stream,
    }
}

use crate::{
    cli::{
        CreateBasinArgs, CreateNetworkPolicyArgs, CreateStreamArgs, FenceArgs,
        GetAccountMetricsArgs, GetBasinMetricsArgs, GetStreamMetricsArgs, IssueAccessTokenArgs,
        ListAccessTokensArgs, ListBasinsArgs, ListNetworkPoliciesArgs, ListStreamsArgs, ReadArgs,
        ReconfigureBasinArgs, ReconfigureStreamArgs, TailArgs, TimeRangeArgs, TrimArgs,
    },
    error::{CliError, OpKind, RecordParseError},
    types::{BasinConfig, Interval, PermittedOperationGroups, S2BasinAndStreamUri, StreamConfig},
};

/// List basins, returning items and whether there are more.
/// If `no_auto_paginate` is true, returns a single page.
/// If false, fetches all pages and returns (all_items, false).
pub async fn list_basins(
    s2: &S2,
    args: ListBasinsArgs,
) -> Result<(Vec<BasinInfo>, bool), CliError> {
    let ListBasinsArgs {
        prefix,
        start_after,
        limit,
        no_auto_paginate,
    } = args;

    if no_auto_paginate {
        let mut input = ListBasinsInput::new();
        if let Some(p) = prefix {
            input = input.with_prefix(p);
        }
        if let Some(s) = start_after {
            input = input.with_start_after(s);
        }
        if let Some(l) = limit {
            input = input.with_limit(l);
        }

        let page = s2
            .list_basins(input)
            .await
            .map_err(|e| CliError::op(OpKind::ListBasins, e))?;
        Ok((page.values, page.has_more))
    } else {
        let mut input = ListAllBasinsInput::new().with_include_deleted(true);
        if let Some(p) = prefix {
            input = input.with_prefix(p);
        }
        if let Some(s) = start_after {
            input = input.with_start_after(s);
        }

        let items: Vec<_> = s2
            .list_all_basins(input)
            .take(limit.unwrap_or(usize::MAX))
            .try_collect()
            .await
            .map_err(|e| CliError::op(OpKind::ListBasins, e))?;

        Ok((items, false))
    }
}

pub async fn create_basin(s2: &S2, args: CreateBasinArgs) -> Result<BasinInfo, CliError> {
    let mut input = CreateBasinInput::new(args.basin.into()).with_config(args.config.into());
    if let Some(location) = args.location {
        input = input.with_location(location);
    }
    s2.create_basin(input)
        .await
        .map_err(|e| CliError::op(OpKind::CreateBasin, e))
}

pub async fn delete_basin(s2: &S2, basin: &BasinName) -> Result<(), CliError> {
    s2.delete_basin(basin.clone())
        .await
        .map_err(|e| CliError::op(OpKind::DeleteBasin, e))
}

pub async fn get_basin_config(
    s2: &S2,
    basin: &BasinName,
) -> Result<sdk::types::BasinConfig, CliError> {
    s2.get_basin_config(basin.clone())
        .await
        .map_err(|e| CliError::op(OpKind::GetBasinConfig, e))
}

pub async fn reconfigure_basin(
    s2: &S2,
    args: ReconfigureBasinArgs,
) -> Result<BasinConfig, CliError> {
    let mut reconfig = BasinReconfiguration::new();
    if !args.default_stream_config.is_empty() {
        reconfig = reconfig.with_default_stream_config(args.default_stream_config.into());
    }
    if let Some(algorithm) = args.stream_cipher {
        reconfig = reconfig.with_stream_cipher(algorithm.into());
    }
    if let Some(val) = args.create_stream_on_append {
        reconfig = reconfig.with_create_stream_on_append(val);
    }
    if let Some(val) = args.create_stream_on_read {
        reconfig = reconfig.with_create_stream_on_read(val);
    }

    reconfigure_basin_with(s2, args.basin.into(), reconfig).await
}

pub async fn reconfigure_basin_with(
    s2: &S2,
    basin: BasinName,
    reconfig: BasinReconfiguration,
) -> Result<BasinConfig, CliError> {
    let config = s2
        .reconfigure_basin(basin, reconfig)
        .await
        .map_err(|e| CliError::op(OpKind::ReconfigureBasin, e))?;

    Ok(config.into())
}

/// List access tokens, returning items and whether there are more.
pub async fn list_access_tokens(
    s2: &S2,
    args: ListAccessTokensArgs,
) -> Result<(Vec<AccessTokenInfo>, bool), CliError> {
    let ListAccessTokensArgs {
        prefix,
        start_after,
        limit,
        no_auto_paginate,
    } = args;

    if no_auto_paginate {
        let mut input = ListAccessTokensInput::new();
        if let Some(p) = prefix {
            input = input.with_prefix(p);
        }
        if let Some(s) = start_after {
            input = input.with_start_after(s);
        }
        if let Some(l) = limit {
            input = input.with_limit(l);
        }

        let page = s2
            .list_access_tokens(input)
            .await
            .map_err(|e| CliError::op(OpKind::ListAccessTokens, e))?;

        Ok((page.values, page.has_more))
    } else {
        let mut input = ListAllAccessTokensInput::new();
        if let Some(p) = prefix {
            input = input.with_prefix(p);
        }
        if let Some(s) = start_after {
            input = input.with_start_after(s);
        }

        let items: Vec<_> = s2
            .list_all_access_tokens(input)
            .take(limit.unwrap_or(usize::MAX))
            .try_collect()
            .await
            .map_err(|e| CliError::op(OpKind::ListAccessTokens, e))?;

        Ok((items, false))
    }
}

pub async fn get_access_token(s2: &S2, id: AccessTokenId) -> Result<AccessTokenInfo, CliError> {
    let page = s2
        .list_access_tokens(
            ListAccessTokensInput::new()
                .with_prefix(id.to_string())
                .with_limit(1),
        )
        .await
        .map_err(|e| CliError::op(OpKind::ListAccessTokens, e))?;

    page.values
        .into_iter()
        .find(|info| info.id == id)
        .ok_or_else(|| CliError::AccessTokenNotFound(id.to_string()))
}

/// A preset allows every resource of a kind that no flag names. Without one, the token cannot
/// access that kind at all.
fn access_token_scope(args: &IssueAccessTokenArgs) -> Result<AccessTokenScope, CliError> {
    let op_group_perms = args
        .preset
        .map(PermittedOperationGroups::from)
        .or_else(|| args.op_group_perms.clone());
    if op_group_perms.is_none() && args.ops.is_empty() {
        return Err(CliError::InvalidArgs(miette::miette!(
            help = "Use '--preset full-access' or '--preset read-only', or choose operations with '--op-group-perms' or '--ops'",
            "No permissions given for the access token"
        )));
    }
    let all = args.preset.is_some();

    let mut scope = AccessTokenScope::from_ops(args.ops.iter().cloned().map(|op| op.into()));
    if let Some(v) = args.basins_exact.clone() {
        scope = scope.with_basins(ResourceSet::Exact(v));
    } else if let Some(v) = args.basins_prefix.clone() {
        scope = scope.with_basins(ResourceSet::prefix(v));
    } else if all {
        scope = scope.with_basins(ResourceSet::all());
    }
    if let Some(v) = args.streams_exact.clone() {
        scope = scope.with_streams(ResourceSet::Exact(v));
    } else if let Some(v) = args.streams_prefix.clone() {
        scope = scope.with_streams(ResourceSet::prefix(v));
    } else if all {
        scope = scope.with_streams(ResourceSet::all());
    }
    if let Some(v) = args.access_tokens_exact.clone() {
        scope = scope.with_access_tokens(ResourceSet::Exact(v));
    } else if let Some(v) = args.access_tokens_prefix.clone() {
        scope = scope.with_access_tokens(ResourceSet::prefix(v));
    } else if all {
        scope = scope.with_access_tokens(ResourceSet::all());
    }
    if let Some(op_group_perms) = op_group_perms {
        scope = scope.with_op_groups(op_group_perms.into());
    }
    Ok(scope)
}

pub async fn issue_access_token(s2: &S2, args: IssueAccessTokenArgs) -> Result<String, CliError> {
    let scope = access_token_scope(&args)?;

    let mut input = IssueAccessTokenInput::new(args.id, scope);
    if let Some(expires_in) = args.expires_in {
        let dt = Timestamp::now()
            .checked_add(*expires_in)
            .map_err(|e| CliError::InvalidArgs(miette::miette!("Invalid expiration time: {e}")))?;
        input = input.with_expires_at(dt);
    } else if let Some(expires_at) = args.expires_at {
        let dt: Timestamp = expires_at.parse().map_err(|e| {
            CliError::InvalidArgs(miette::miette!(
                "Invalid expires_at (expected RFC3339 format, e.g., '2024-12-31T23:59:59Z'): {}",
                e
            ))
        })?;
        input = input.with_expires_at(dt);
    }
    if args.auto_prefix_streams {
        input = input.with_auto_prefix_streams(true);
    }
    if let Some(network_policy) = args.network_policy {
        input = input.with_network_policy(network_policy);
    }

    s2.issue_access_token(input)
        .await
        .map_err(|e| CliError::op(OpKind::IssueAccessToken, e))
}

pub async fn revoke_access_token(s2: &S2, id: AccessTokenId) -> Result<(), CliError> {
    s2.revoke_access_token(id)
        .await
        .map_err(|e| CliError::op(OpKind::RevokeAccessToken, e))
}

/// List network policies, returning items and whether there are more.
pub async fn list_network_policies(
    s2: &S2,
    args: ListNetworkPoliciesArgs,
) -> Result<(Vec<NetworkPolicyInfo>, bool), CliError> {
    let ListNetworkPoliciesArgs {
        prefix,
        start_after,
        limit,
        no_auto_paginate,
    } = args;

    if no_auto_paginate {
        let mut input = ListNetworkPoliciesInput::new();
        if let Some(p) = prefix {
            input = input.with_prefix(p);
        }
        if let Some(s) = start_after {
            input = input.with_start_after(s);
        }
        if let Some(l) = limit {
            input = input.with_limit(l);
        }

        let page = s2
            .list_network_policies(input)
            .await
            .map_err(|e| CliError::op(OpKind::ListNetworkPolicies, e))?;

        Ok((page.values, page.has_more))
    } else {
        let mut input = ListAllNetworkPoliciesInput::new();
        if let Some(p) = prefix {
            input = input.with_prefix(p);
        }
        if let Some(s) = start_after {
            input = input.with_start_after(s);
        }

        let items: Vec<_> = s2
            .list_all_network_policies(input)
            .take(limit.unwrap_or(usize::MAX))
            .try_collect()
            .await
            .map_err(|e| CliError::op(OpKind::ListNetworkPolicies, e))?;

        Ok((items, false))
    }
}

pub async fn create_network_policy(
    s2: &S2,
    args: CreateNetworkPolicyArgs,
) -> Result<NetworkPolicyInfo, CliError> {
    let CreateNetworkPolicyArgs {
        slug,
        cidr,
        aws_vpce,
    } = args;

    let mut policy = NetworkPolicy::new();
    if !cidr.is_empty() {
        policy = policy.with_public_net(PublicNetPolicy::Cidrs(cidr));
    }
    if !aws_vpce.is_empty() {
        policy = policy.with_private_net(AwsPrivateNetPolicy::new(aws_vpce));
    }

    s2.create_network_policy(CreateNetworkPolicyInput::new(slug, policy))
        .await
        .map_err(|e| CliError::op(OpKind::CreateNetworkPolicy, e))
}

pub async fn get_network_policy(
    s2: &S2,
    selector: NetworkPolicySelector,
) -> Result<NetworkPolicyInfo, CliError> {
    s2.get_network_policy(selector)
        .await
        .map_err(|e| CliError::op(OpKind::GetNetworkPolicy, e))
}

pub async fn delete_network_policy(s2: &S2, id: NetworkPolicySelector) -> Result<(), CliError> {
    s2.delete_network_policy(id)
        .await
        .map_err(|e| CliError::op(OpKind::DeleteNetworkPolicy, e))
}

/// List locations.
pub async fn list_locations(s2: &S2) -> Result<Vec<LocationInfo>, CliError> {
    s2.list_locations()
        .await
        .map_err(|e| CliError::op(OpKind::ListLocations, e))
}

pub async fn get_default_location(s2: &S2) -> Result<LocationInfo, CliError> {
    s2.get_default_location()
        .await
        .map_err(|e| CliError::op(OpKind::GetDefaultLocation, e))
}

fn is_discovery_unavailable(error: &s2_sdk::error::RequestError) -> bool {
    error.server_error().is_some_and(|error| {
        matches!(
            error.error_code(),
            Some(ErrorCode::NotImplemented | ErrorCode::PermissionDenied)
        ) || error.status == StatusCode::NOT_FOUND
    })
}

/// Returns the location of an existing basin, or `None` when the basin has no location (e.g.
/// `s2-lite`), does not appear in the listing, or basin listing is unavailable for this token.
pub async fn basin_location(s2: &S2, basin: &BasinName) -> Result<Option<LocationName>, CliError> {
    let input = ListBasinsInput::new()
        .with_prefix(basin.to_string())
        .with_limit(1);
    match s2.list_basins(input).await {
        Ok(page) => Ok(page
            .values
            .into_iter()
            .find(|info| info.name == *basin)
            .and_then(|info| info.location)),
        Err(error) if is_discovery_unavailable(&error) => Ok(None),
        Err(error) => Err(CliError::op(OpKind::ListBasins, error)),
    }
}

/// Returns the available locations, or `None` when location discovery is unavailable (for example
/// against `s2-lite` or with a token lacking permission).
pub async fn list_locations_optional(s2: &S2) -> Result<Option<Vec<LocationInfo>>, CliError> {
    match s2.list_locations().await {
        Ok(locations) => Ok(Some(locations)),
        Err(error) if is_discovery_unavailable(&error) => Ok(None),
        Err(error) => Err(CliError::op(OpKind::ListLocations, error)),
    }
}

/// Returns the default storage class for the given basin's location, or `None` when the basin's
/// location or its default storage class cannot be discovered.
pub async fn basin_default_storage_class(
    s2: &S2,
    basin: &BasinName,
) -> Result<Option<String>, CliError> {
    let Some(location) = basin_location(s2, basin).await? else {
        return Ok(None);
    };
    let Some(locations) = list_locations_optional(s2).await? else {
        return Ok(None);
    };
    Ok(locations
        .into_iter()
        .find(|info| info.name == location)
        .and_then(|info| info.default_storage_class))
}

pub async fn set_default_location(
    s2: &S2,
    location: LocationName,
) -> Result<LocationInfo, CliError> {
    s2.set_default_location(location)
        .await
        .map_err(|e| CliError::op(OpKind::SetDefaultLocation, e))
}

/// The time range and optional interval requested for a metrics query.
#[derive(Debug, Clone)]
pub struct MetricsRange {
    pub span: Range<Timestamp>,
    pub interval: Option<TimeseriesInterval>,
}

/// The time range and interval asked for, alongside the metrics, for a metric set that takes them.
pub type MetricsInRange = (Option<MetricsRange>, Vec<Metric>);

fn ranged_span<S>(
    args: &TimeRangeArgs,
    make: impl FnOnce(Range<Timestamp>) -> S,
) -> (MetricsRange, S) {
    let range = resolve_time_range(args, None::<Interval>);
    let set = make(range.span.clone());
    (range, set)
}

fn ranged<S>(
    args: &TimeRangeArgs,
    interval: Option<impl Into<TimeseriesInterval>>,
    make: impl FnOnce(Range<Timestamp>, Option<TimeseriesInterval>) -> S,
) -> (MetricsRange, S) {
    let range = resolve_time_range(args, interval);
    let set = make(range.span.clone(), range.interval.clone());
    (range, set)
}

pub async fn get_account_metrics(
    s2: &S2,
    args: GetAccountMetricsArgs,
) -> Result<MetricsInRange, CliError> {
    use crate::cli::AccountMetricCommand;

    let (range, set) = match args.metric {
        AccountMetricCommand::ActiveBasins(t) => {
            let (r, s) = ranged_span(&t, AccountMetricSet::ActiveBasins);
            (Some(r), s)
        }
        AccountMetricCommand::AccountOps(t) => {
            let (r, s) = ranged(&t.time_range, t.interval, AccountMetricSet::AccountOps);
            (Some(r), s)
        }
        AccountMetricCommand::EstimatedBillableUsage(t) => {
            let (r, s) = ranged(
                &t.time_range,
                t.interval,
                AccountMetricSet::EstimatedBillableUsage,
            );
            (Some(r), s)
        }
        AccountMetricCommand::TokenActivity(t) => {
            (None, AccountMetricSet::TokenActivity(t.token_ids))
        }
    };

    let metrics = s2
        .get_account_metrics(set)
        .await
        .map_err(|e| CliError::op(OpKind::GetAccountMetrics, e))?;
    Ok((range, metrics))
}

pub async fn get_basin_metrics(
    s2: &S2,
    args: GetBasinMetricsArgs,
) -> Result<MetricsInRange, CliError> {
    use crate::cli::BasinMetricCommand;

    let (range, set) = match args.metric {
        BasinMetricCommand::Storage(t) => ranged_span(&t, BasinMetricSet::Storage),
        BasinMetricCommand::AppendOps(t) => {
            ranged(&t.time_range, t.interval, BasinMetricSet::AppendOps)
        }
        BasinMetricCommand::ReadOps(t) => {
            ranged(&t.time_range, t.interval, BasinMetricSet::ReadOps)
        }
        BasinMetricCommand::ReadThroughput(t) => {
            ranged(&t.time_range, t.interval, BasinMetricSet::ReadThroughput)
        }
        BasinMetricCommand::AppendThroughput(t) => {
            ranged(&t.time_range, t.interval, BasinMetricSet::AppendThroughput)
        }
        BasinMetricCommand::BasinOps(t) => {
            ranged(&t.time_range, t.interval, BasinMetricSet::BasinOps)
        }
    };

    let metrics = s2
        .get_basin_metrics(args.basin.into(), set)
        .await
        .map_err(|e| CliError::op(OpKind::GetBasinMetrics, e))?;
    Ok((Some(range), metrics))
}

pub async fn get_stream_metrics(
    s2: &S2,
    args: GetStreamMetricsArgs,
) -> Result<MetricsInRange, CliError> {
    use crate::cli::StreamMetricCommand;

    let (range, set) = match args.metric {
        StreamMetricCommand::Storage(t) => ranged_span(&t, StreamMetricSet::Storage),
    };

    let metrics = s2
        .get_stream_metrics(args.uri.basin, args.uri.stream, set)
        .await
        .map_err(|e| CliError::op(OpKind::GetStreamMetrics, e))?;
    Ok((Some(range), metrics))
}

fn list_streams_prefix(
    uri_prefix: Option<StreamNamePrefix>,
    prefix: Option<StreamNamePrefix>,
) -> Result<Option<StreamNamePrefix>, CliError> {
    match (uri_prefix, prefix) {
        (Some(_), Some(_)) => Err(CliError::InvalidArgs(miette::miette!(
            help = "Make sure to provide the prefix once either using '--prefix' opt or in URI like 's2://basin-name/prefix'",
            "Multiple prefixes provided"
        ))),
        (uri_prefix, prefix) => Ok(uri_prefix.or(prefix)),
    }
}

/// List streams, returning items and whether there are more.
pub async fn list_streams(
    s2: &S2,
    args: ListStreamsArgs,
) -> Result<(Vec<StreamInfo>, bool), CliError> {
    let prefix = list_streams_prefix(args.uri.stream, args.prefix)?;
    let basin = s2.basin(args.uri.basin);

    if args.no_auto_paginate {
        let mut input = ListStreamsInput::new();
        if let Some(p) = prefix {
            input = input.with_prefix(p);
        }
        if let Some(s) = args.start_after {
            input = input.with_start_after(s);
        }
        if let Some(l) = args.limit {
            input = input.with_limit(l);
        }

        let page = basin
            .list_streams(input)
            .await
            .map_err(|e| CliError::op(OpKind::ListStreams, e))?;
        Ok((page.values, page.has_more))
    } else {
        let mut input = ListAllStreamsInput::new().with_include_deleted(true);
        if let Some(p) = prefix {
            input = input.with_prefix(p);
        }
        if let Some(s) = args.start_after {
            input = input.with_start_after(s);
        }

        let items: Vec<_> = basin
            .list_all_streams(input)
            .take(args.limit.unwrap_or(usize::MAX))
            .try_collect()
            .await
            .map_err(|e| CliError::op(OpKind::ListStreams, e))?;

        Ok((items, false))
    }
}

pub async fn create_stream(s2: &S2, args: CreateStreamArgs) -> Result<StreamInfo, CliError> {
    let basin = s2.basin(args.uri.basin);
    let input = CreateStreamInput::new(args.uri.stream).with_config(args.config.into());
    basin
        .create_stream(input)
        .await
        .map_err(|e| CliError::op(OpKind::CreateStream, e))
}

pub async fn delete_stream(s2: &S2, uri: S2BasinAndStreamUri) -> Result<(), CliError> {
    let basin = s2.basin(uri.basin);
    basin
        .delete_stream(uri.stream)
        .await
        .map_err(|e| CliError::op(OpKind::DeleteStream, e))
}

pub async fn get_stream_config(
    s2: &S2,
    uri: S2BasinAndStreamUri,
) -> Result<sdk::types::StreamConfig, CliError> {
    let basin = s2.basin(uri.basin);
    basin
        .get_stream_config(uri.stream)
        .await
        .map_err(|e| CliError::op(OpKind::GetStreamConfig, e))
}

pub async fn reconfigure_stream(
    s2: &S2,
    args: ReconfigureStreamArgs,
) -> Result<StreamConfig, CliError> {
    let reconfig: StreamReconfiguration = args.config.into();
    reconfigure_stream_with(s2, args.uri, reconfig).await
}

pub async fn reconfigure_stream_with(
    s2: &S2,
    uri: S2BasinAndStreamUri,
    reconfig: StreamReconfiguration,
) -> Result<StreamConfig, CliError> {
    let config = s2
        .basin(uri.basin)
        .reconfigure_stream(uri.stream, reconfig)
        .await
        .map_err(|e| CliError::op(OpKind::ReconfigureStream, e))?;

    Ok(config.into())
}

pub async fn check_tail(s2: &S2, uri: S2BasinAndStreamUri) -> Result<StreamPosition, CliError> {
    let stream = s2.basin(uri.basin).stream(uri.stream);
    stream
        .check_tail()
        .await
        .map_err(|e| CliError::op(OpKind::CheckTail, e))
}

pub async fn trim(
    s2: &S2,
    args: TrimArgs,
    encryption_key: Option<&EncryptionKey>,
) -> Result<AppendAck, CliError> {
    let stream = stream_with_encryption(s2, args.uri, encryption_key);
    append_command(
        &stream,
        CommandRecord::trim(args.trim_point),
        args.fencing_token,
        args.match_seq_num,
        OpKind::Trim,
    )
    .await
}

pub async fn fence(
    s2: &S2,
    args: FenceArgs,
    encryption_key: Option<&EncryptionKey>,
) -> Result<AppendAck, CliError> {
    let stream = stream_with_encryption(s2, args.uri, encryption_key);
    append_command(
        &stream,
        CommandRecord::fence(args.new_fencing_token),
        args.fencing_token,
        args.match_seq_num,
        OpKind::Fence,
    )
    .await
}

pub fn read(
    s2: &S2,
    args: &ReadArgs,
    encryption_key: Option<&EncryptionKey>,
) -> Result<ReadBatchSession, CliError> {
    let mut stream = stream_with_encryption(s2, args.uri.clone(), encryption_key);

    let from = match (args.seq_num, args.timestamp, args.tail_offset, args.ago) {
        (Some(seq), None, None, None) => ReadStart::SeqNum(seq),
        (None, Some(ts), None, None) => ReadStart::Timestamp(ts),
        (None, None, Some(offset), None) => ReadStart::TailOffset(offset),
        (None, None, None, Some(ago)) => {
            let now_ms = Timestamp::now().as_millisecond().max(0) as u64;
            let ago_ms = u64::try_from(ago.as_millis()).unwrap_or(u64::MAX);
            ReadStart::Timestamp(now_ms.saturating_sub(ago_ms))
        }
        (None, None, None, None) => ReadStart::TAIL,
        _ => unreachable!("clap ensures only one start option"),
    };

    let mut input = ReadInput::new(from).with_clamp(args.clamp);
    if let Some(count) = args.count {
        input = input.with_count(count);
    }
    if let Some(bytes) = args.bytes {
        input = input.with_bytes(bytes);
    }
    if let Some(until) = args.until {
        input = input.with_until(until);
    }
    if !args.stream_config.is_empty() {
        stream = stream
            .with_stream_config(args.stream_config.clone().into())
            .map_err(|e| CliError::op(OpKind::Read, e))?;
    }

    stream
        .read_batch_session(input)
        .map_err(|e| CliError::op(OpKind::Read, e))
}

/// Options controlling how records are appended.
pub struct AppendOptions {
    pub fencing_token: Option<FencingToken>,
    pub match_seq_num: Option<u64>,
    pub linger: Duration,
    /// Stream configuration to apply if the stream is created on append.
    pub stream_config: Option<sdk::types::StreamConfig>,
}

fn open_producer(
    s2: &S2,
    uri: S2BasinAndStreamUri,
    encryption_key: Option<&EncryptionKey>,
    options: AppendOptions,
) -> Result<sdk::producer::Producer, sdk::error::AppendError> {
    let mut stream = stream_with_encryption(s2, uri, encryption_key);
    if let Some(config) = options.stream_config {
        stream = stream.with_stream_config(config)?;
    }

    let mut producer_config = ProducerConfig::new().with_linger(options.linger);
    if let Some(ft) = options.fencing_token {
        producer_config = producer_config.with_fencing_token(ft);
    }
    if let Some(seq) = options.match_seq_num {
        producer_config = producer_config.with_match_seq_num(seq);
    }

    stream.producer(producer_config)
}

pub fn append<'a, S, F>(
    s2: &'a S2,
    records: S,
    uri: S2BasinAndStreamUri,
    encryption_key: Option<&'a EncryptionKey>,
    options: AppendOptions,
    shutdown: F,
) -> impl Stream<Item = Result<RecordAck, CliError>> + Send + 'a
where
    S: Stream<Item = Result<AppendRecord, RecordParseError>> + Send + Unpin + 'a,
    F: Future<Output = ()> + Send + 'a,
{
    let producer = open_producer(s2, uri, encryption_key, options);

    async_stream::stream! {
        let producer = match producer {
            Ok(producer) => producer,
            Err(e) => {
                yield Err(CliError::op(OpKind::Append, e));
                return;
            }
        };
        let mut records = records;
        let mut pending_acks = FuturesOrdered::new();
        let mut stashed_record: Option<AppendRecord> = None;
        let mut stashed_bytes: usize = 0;
        let mut terminal_err: Option<CliError> = None;
        tokio::pin!(shutdown);

        'inner: loop {
            tokio::select! {
                biased;

                Some(res) = pending_acks.next(), if !pending_acks.is_empty() => {
                    match res {
                        Ok(ack) => yield Ok(ack),
                        Err(e) => {
                            yield Err(CliError::op(OpKind::Append, e));
                            return;
                        }
                    }
                }

                permit = producer.reserve(stashed_bytes), if stashed_record.is_some() => {
                    match permit {
                        Ok(permit) => {
                            let record = stashed_record.take().unwrap();
                            match permit.submit(record) {
                                Ok(ticket) => pending_acks.push_back(ticket),
                                Err(e) => {
                                    terminal_err = Some(CliError::op(OpKind::Append, e));
                                    break 'inner;
                                }
                            }
                        }
                        Err(e) => {
                            terminal_err = Some(CliError::op(OpKind::Append, e));
                            break 'inner;
                        }
                    }
                }

                _ = &mut shutdown => {
                    break 'inner;
                }

                res = records.next(), if stashed_record.is_none() => {
                    match res {
                        Some(Ok(record)) => {
                            if let Err(err) = record.validate() {
                                terminal_err = Some(CliError::op(OpKind::Append, err));
                                break 'inner;
                            }
                            stashed_bytes = record.metered_bytes();
                            stashed_record = Some(record);
                        }
                        Some(Err(e)) => {
                            terminal_err = Some(CliError::RecordParse(e));
                            break 'inner;
                        }
                        None => {
                            break 'inner;
                        }
                    }
                }
            }
        }

        drop(stashed_record);
        drop(records);

        let close_fut = producer.close();
        tokio::pin!(close_fut);
        let close_res = loop {
            tokio::select! {
                biased;

                res = &mut close_fut => break res,
                Some(res) = pending_acks.next(), if !pending_acks.is_empty() => {
                    match res {
                        Ok(ack) => yield Ok(ack),
                        Err(e) => {
                            yield Err(CliError::op(OpKind::Append, e));
                            return;
                        }
                    }
                }
            }
        };

        while let Some(res) = pending_acks.next().await {
            match res {
                Ok(ack) => yield Ok(ack),
                Err(e) => {
                    yield Err(CliError::op(OpKind::Append, e));
                    return;
                }
            }
        }

        if let Err(e) = close_res {
            yield Err(CliError::op(OpKind::Append, e));
            return;
        }

        if let Some(e) = terminal_err {
            yield Err(e);
        }
    }
}

pub fn tail(
    s2: &S2,
    args: &TailArgs,
    encryption_key: Option<&EncryptionKey>,
) -> Result<impl Stream<Item = Result<SequencedRecord, CliError>> + Send + Unpin, CliError> {
    let stream = stream_with_encryption(s2, args.uri.clone(), encryption_key);
    let records = if !args.follow && args.lines == 0 {
        None
    } else {
        // Use clamp to handle empty streams gracefully - if we ask for
        // TailOffset(10) but there are fewer records, clamp to the actual start.
        let mut input = ReadInput::new(ReadStart::TailOffset(args.lines)).with_clamp(true);
        if !args.follow {
            input = input.with_count(args.lines);
        }

        Some(
            stream
                .read_session(input)
                .map_err(|e| CliError::op(OpKind::Tail, e))?,
        )
    };

    let follow = args.follow;
    Ok(Box::pin(async_stream::stream! {
        let Some(mut records) = records else {
            // Use a unary `count = 0` read rather than `check_tail()` so `-n 0` requires the
            // same `read` permission and validates encryption keys and stream existence
            // (matching GNU `tail -n 0`).
            let input = ReadInput::new(ReadStart::TAIL).with_count(0);
            match stream.read(input).await {
                Ok(_) | Err(sdk::error::ReadError::ReadUnwritten(_)) => {}
                Err(e) => yield Err(CliError::op(OpKind::Tail, e)),
            }
            return;
        };
        let mut seen_any = false;
        while let Some(item) = records.next().await {
            match item {
                Ok(record) => {
                    seen_any = true;
                    yield Ok(record);
                }
                // Compatibility with older servers that still return an initial 416 instead of
                // a tail heartbeat for non-follow tail when starting at the tail (e.g. an empty
                // stream).
                Err(sdk::error::ReadError::ReadUnwritten(_)) if !follow && !seen_any => {
                    break;
                }
                Err(e) => {
                    yield Err(CliError::op(OpKind::Tail, e));
                    break;
                }
            }
        }
    }))
}

async fn append_command(
    stream: &S2Stream,
    command: CommandRecord,
    fencing_token: Option<FencingToken>,
    match_seq_num: Option<u64>,
    op_error: OpKind,
) -> Result<AppendAck, CliError> {
    let mut input = AppendInput::from(command);
    if let Some(ft) = fencing_token {
        input = input.with_fencing_token(ft);
    }
    if let Some(seq) = match_seq_num {
        input = input.with_match_seq_num(seq);
    }
    stream
        .append(input)
        .await
        .map_err(|e| CliError::op(op_error, e))
}

fn resolve_time(timestamp: Option<u32>, ago: Option<humantime::Duration>, now: u32) -> Option<u32> {
    match (timestamp, ago) {
        (Some(ts), None) => Some(ts),
        (None, Some(ago)) => {
            let secs = u32::try_from(ago.as_secs()).unwrap_or(u32::MAX);
            Some(now.saturating_sub(secs))
        }
        (None, None) => None,
        (Some(_), Some(_)) => unreachable!("clap group ensures only one is specified"),
    }
}

/// Up to now, where an end is not given, and from 30 days before the end, where a start is not.
/// The start follows the end so that an end in the past alone is still a valid range.
fn resolve_time_range(
    args: &TimeRangeArgs,
    interval: Option<impl Into<TimeseriesInterval>>,
) -> MetricsRange {
    const DEFAULT_SPAN_SECS: u32 = 30 * 24 * 60 * 60;
    let now = u32::try_from(Timestamp::now().as_second().max(0)).unwrap_or(u32::MAX);
    let end = resolve_time(args.end_timestamp, args.end_ago, now).unwrap_or(now);
    let start = resolve_time(args.start_timestamp, args.start_ago, now)
        .unwrap_or_else(|| end.saturating_sub(DEFAULT_SPAN_SECS));
    let start = Timestamp::from_second(i64::from(start)).expect("u32 fits in Timestamp");
    let end = Timestamp::from_second(i64::from(end)).expect("u32 fits in Timestamp");
    MetricsRange {
        span: start..end,
        interval: interval.map(Into::into),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::cli::{AccessTokenCommand, Cli, Command};

    #[test]
    fn access_token_preset_is_all_resources_unless_narrowed() {
        let scope = |flags: &[&str]| {
            let cli = Cli::try_parse_from(["s2", "access-token", "issue", "t"].iter().chain(flags))
                .unwrap();
            let Some(Command::AccessToken(AccessTokenCommand::Issue(args))) = cli.command else {
                panic!("not an issue command");
            };
            access_token_scope(&args).map(|scope| format!("{scope:?}"))
        };
        assert_eq!(
            scope(&["--preset", "full-access"]).unwrap(),
            scope(&[
                "--basins-prefix",
                "",
                "--streams-prefix",
                "",
                "--access-tokens-prefix",
                "",
                "--op-group-perms",
                "account=rw,basin=rw,stream=rw",
            ])
            .unwrap()
        );
        assert_eq!(
            scope(&["--preset", "read-only", "--basins-exact", "my-basin"]).unwrap(),
            scope(&[
                "--basins-exact",
                "my-basin",
                "--streams-prefix",
                "",
                "--access-tokens-prefix",
                "",
                "--op-group-perms",
                "account=r,basin=r,stream=r",
            ])
            .unwrap()
        );
        assert!(matches!(scope(&[]), Err(CliError::InvalidArgs(_))));
    }

    #[test]
    fn list_streams_prefix_rejects_uri_and_flag_prefix() {
        let prefix = |s: &str| Some(s.parse::<StreamNamePrefix>().unwrap());
        assert!(matches!(
            list_streams_prefix(prefix("a"), prefix("b")),
            Err(CliError::InvalidArgs(_))
        ));
        assert_eq!(list_streams_prefix(prefix("a"), None).unwrap(), prefix("a"));
        assert_eq!(list_streams_prefix(None, prefix("b")).unwrap(), prefix("b"));
        assert_eq!(list_streams_prefix(None, None).unwrap(), None);
    }

    #[derive(clap::Parser)]
    struct TestLiteCli {
        #[command(flatten)]
        args: s2_lite::server::LiteArgs,
    }

    fn shared_lite_endpoint() -> &'static str {
        static ENDPOINT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        ENDPOINT.get_or_init(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            for _ in 0..5 {
                let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind free port");
                let addr = listener.local_addr().expect("local addr");
                drop(listener);
                let parsed = TestLiteCli::parse_from([
                    "lite",
                    "--bind-address",
                    "127.0.0.1",
                    "--port",
                    &addr.port().to_string(),
                    "--no-dashboard",
                ]);
                let (failed_tx, failed_rx) = std::sync::mpsc::channel::<()>();
                std::thread::spawn(move || {
                    let rt = tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(2)
                        .enable_all()
                        .build()
                        .expect("lite test runtime");
                    rt.block_on(async move {
                        let _ = s2_lite::server::run(parsed.args).await;
                        let _ = failed_tx.send(());
                    });
                });

                let deadline = std::time::Instant::now() + Duration::from_secs(15);
                while std::time::Instant::now() < deadline {
                    if failed_rx.try_recv().is_ok() {
                        break;
                    }
                    if let Ok(mut stream) =
                        std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(100))
                    {
                        use std::io::{Read, Write};
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                        let mut buf = [0u8; 64];
                        if stream
                            .write_all(
                                b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                            )
                            .is_ok()
                            && let Ok(n) = stream.read(&mut buf)
                            && buf[..n].starts_with(b"HTTP/1.1 200")
                        {
                            return format!("http://{addr}");
                        }
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
            panic!("failed to start in-process s2-lite server");
        })
    }

    fn lite_s2() -> S2 {
        let endpoint = shared_lite_endpoint();
        let endpoints = sdk::types::S2Endpoints::new(endpoint, endpoint).expect("valid endpoints");
        S2::new(sdk::types::S2Config::new("test").with_endpoints(endpoints)).expect("init S2")
    }

    fn unique_basin_name(prefix: &str) -> BasinName {
        let id = uuid::Uuid::new_v4().simple().to_string();
        format!("{prefix}-{}", &id[..12])
            .parse()
            .expect("valid basin")
    }

    async fn create_plain_stream(s2: &S2, prefix: &str) -> S2BasinAndStreamUri {
        let basin = unique_basin_name(prefix);
        let stream: s2_sdk::types::StreamName = "test-stream".parse().expect("valid stream");
        s2.create_basin(CreateBasinInput::new(basin.clone()))
            .await
            .expect("create basin");
        s2.basin(basin.clone())
            .create_stream(CreateStreamInput::new(stream.clone()))
            .await
            .expect("create stream");
        S2BasinAndStreamUri { basin, stream }
    }

    async fn read_all_bodies(
        s2: &S2,
        uri: &S2BasinAndStreamUri,
        encryption_key: Option<&EncryptionKey>,
    ) -> Vec<Vec<u8>> {
        let stream = stream_with_encryption(s2, uri.clone(), encryption_key);
        let batch = stream
            .read(ReadInput::new(ReadStart::SeqNum(0)).with_count(100))
            .await
            .expect("read records");
        batch.records.into_iter().map(|r| r.body.to_vec()).collect()
    }

    #[tokio::test]
    async fn trim_and_fence_use_encryption_key_on_encrypted_stream() {
        let s2 = lite_s2();
        let basin = unique_basin_name("enc-ops");
        let stream_name: s2_sdk::types::StreamName = "enc-stream".parse().expect("valid stream");
        s2.create_basin(
            CreateBasinInput::new(basin.clone()).with_config(
                sdk::types::BasinConfig::new()
                    .with_stream_cipher(sdk::types::EncryptionAlgorithm::Aegis256),
            ),
        )
        .await
        .expect("create encrypted basin");
        s2.basin(basin.clone())
            .create_stream(CreateStreamInput::new(stream_name.clone()))
            .await
            .expect("create encrypted stream");

        let uri = S2BasinAndStreamUri {
            basin,
            stream: stream_name,
        };
        let key = EncryptionKey::from_bytes(&[0x42u8; 32]).expect("valid 32-byte key");

        let records = futures::stream::iter([
            Ok(AppendRecord::new("r0")),
            Ok(AppendRecord::new("r1")),
            Ok(AppendRecord::new("r2")),
        ]);
        let acks: Vec<_> = append(
            &s2,
            records,
            uri.clone(),
            Some(&key),
            AppendOptions {
                fencing_token: None,
                match_seq_num: None,
                linger: Duration::ZERO,
                stream_config: None,
            },
            std::future::pending(),
        )
        .collect()
        .await;
        assert_eq!(acks.len(), 3);
        assert!(acks.iter().all(Result::is_ok));

        // Without encryption key, trim and fence fail.
        let trim_no_key = trim(
            &s2,
            TrimArgs {
                uri: uri.clone(),
                trim_point: 1,
                fencing_token: None,
                match_seq_num: None,
                encryption_key: Default::default(),
            },
            None,
        )
        .await;
        assert!(matches!(
            trim_no_key,
            Err(CliError::Operation(OpKind::Trim, _))
        ));

        let fence_no_key = fence(
            &s2,
            FenceArgs {
                uri: uri.clone(),
                new_fencing_token: "tok-1".parse().expect("valid fencing token"),
                fencing_token: None,
                match_seq_num: None,
                encryption_key: Default::default(),
            },
            None,
        )
        .await;
        assert!(matches!(
            fence_no_key,
            Err(CliError::Operation(OpKind::Fence, _))
        ));

        // With encryption key, fence and trim succeed.
        let fence_ack = fence(
            &s2,
            FenceArgs {
                uri: uri.clone(),
                new_fencing_token: "tok-1".parse().expect("valid fencing token"),
                fencing_token: None,
                match_seq_num: None,
                encryption_key: Default::default(),
            },
            Some(&key),
        )
        .await
        .expect("fence with encryption key succeeds");
        assert_eq!(fence_ack.start.seq_num, 3);

        let trim_ack = trim(
            &s2,
            TrimArgs {
                uri: uri.clone(),
                trim_point: 2,
                fencing_token: Some("tok-1".parse().expect("valid fencing token")),
                match_seq_num: None,
                encryption_key: Default::default(),
            },
            Some(&key),
        )
        .await
        .expect("trim with encryption key succeeds");
        assert_eq!(trim_ack.start.seq_num, 4);
    }

    #[tokio::test]
    async fn append_mid_stream_parse_error_flushes_preceding_records_and_reports_parse_error() {
        use crate::record_format::{JsonFormatter, RecordParser};

        let s2 = lite_s2();
        let uri = create_plain_stream(&s2, "parse-err").await;

        let lines = futures::stream::iter([
            Ok(r#"{"body":"first"}"#.to_owned()),
            Ok(r#"{"body":"second"}"#.to_owned()),
            Ok("not valid json".to_owned()),
            Ok(r#"{"body":"unreachable"}"#.to_owned()),
        ]);
        let record_stream = <JsonFormatter as RecordParser<_>>::parse_records(lines);

        let started = std::time::Instant::now();
        let outcomes: Vec<_> = append(
            &s2,
            record_stream,
            uri.clone(),
            None,
            AppendOptions {
                fencing_token: None,
                match_seq_num: None,
                linger: Duration::from_secs(10),
                stream_config: None,
            },
            std::future::pending(),
        )
        .collect()
        .await;

        assert!(
            started.elapsed() < Duration::from_secs(5),
            "producer.close() should flush lingering records immediately"
        );
        assert_eq!(outcomes.len(), 3, "expected 2 acks + 1 terminal error");
        let ack0 = outcomes[0].as_ref().expect("first record acked");
        let ack1 = outcomes[1].as_ref().expect("second record acked");
        assert_eq!(ack0.seq_num, 0);
        assert_eq!(ack1.seq_num, 1);
        assert!(
            matches!(
                &outcomes[2],
                Err(CliError::RecordParse(RecordParseError::Parse(_)))
            ),
            "expected RecordParse(Parse), got {:?}",
            outcomes[2]
        );

        let bodies = read_all_bodies(&s2, &uri, None).await;
        assert_eq!(bodies, vec![b"first".to_vec(), b"second".to_vec()]);
    }

    #[tokio::test]
    async fn append_mid_stream_io_error_flushes_preceding_records_and_reports_io_error() {
        let s2 = lite_s2();
        let uri = create_plain_stream(&s2, "io-err").await;

        let records = futures::stream::iter([
            Ok(AppendRecord::new("before-io-err")),
            Err(RecordParseError::Io(std::io::Error::other("read broken"))),
        ]);

        let outcomes: Vec<_> = append(
            &s2,
            records,
            uri.clone(),
            None,
            AppendOptions {
                fencing_token: None,
                match_seq_num: None,
                linger: Duration::from_secs(10),
                stream_config: None,
            },
            std::future::pending(),
        )
        .collect()
        .await;

        assert_eq!(outcomes.len(), 2);
        assert_eq!(outcomes[0].as_ref().expect("first record acked").seq_num, 0);
        assert!(
            matches!(
                &outcomes[1],
                Err(CliError::RecordParse(RecordParseError::Io(_)))
            ),
            "expected RecordParse(Io), got {:?}",
            outcomes[1]
        );

        let bodies = read_all_bodies(&s2, &uri, None).await;
        assert_eq!(bodies, vec![b"before-io-err".to_vec()]);
    }

    #[tokio::test]
    async fn append_mid_stream_validation_error_flushes_preceding_records() {
        let s2 = lite_s2();
        let uri = create_plain_stream(&s2, "val-err").await;

        let oversized = AppendRecord::new(vec![b'x'; 2 * 1024 * 1024]);
        let records = futures::stream::iter([Ok(AppendRecord::new("valid-before")), Ok(oversized)]);

        let outcomes: Vec<_> = append(
            &s2,
            records,
            uri.clone(),
            None,
            AppendOptions {
                fencing_token: None,
                match_seq_num: None,
                linger: Duration::from_secs(10),
                stream_config: None,
            },
            std::future::pending(),
        )
        .collect()
        .await;

        assert_eq!(outcomes.len(), 2);
        assert_eq!(outcomes[0].as_ref().expect("valid record acked").seq_num, 0);
        assert!(
            matches!(&outcomes[1], Err(CliError::Operation(OpKind::Append, _))),
            "expected Append validation error, got {:?}",
            outcomes[1]
        );

        let bodies = read_all_bodies(&s2, &uri, None).await;
        assert_eq!(bodies, vec![b"valid-before".to_vec()]);
    }

    #[tokio::test]
    async fn append_graceful_shutdown_flushes_lingered_records_and_stops_reading_input() {
        use std::{
            collections::VecDeque,
            pin::Pin,
            task::{Context, Poll},
        };

        struct SignalingRecords {
            items: VecDeque<Result<AppendRecord, RecordParseError>>,
            on_drained: Option<tokio::sync::oneshot::Sender<()>>,
            extra: tokio::sync::mpsc::UnboundedReceiver<Result<AppendRecord, RecordParseError>>,
        }

        impl Stream for SignalingRecords {
            type Item = Result<AppendRecord, RecordParseError>;

            fn poll_next(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Option<Self::Item>> {
                if let Some(item) = self.items.pop_front() {
                    return Poll::Ready(Some(item));
                }
                if let Some(tx) = self.on_drained.take() {
                    let _ = tx.send(());
                }
                self.extra.poll_recv(cx)
            }
        }

        let s2 = lite_s2();
        let uri = create_plain_stream(&s2, "shutdown").await;

        let (drained_tx, drained_rx) = tokio::sync::oneshot::channel();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let (extra_tx, extra_rx) = tokio::sync::mpsc::unbounded_channel();
        let records = SignalingRecords {
            items: VecDeque::from([
                Ok(AppendRecord::new("lingered-0")),
                Ok(AppendRecord::new("lingered-1")),
            ]),
            on_drained: Some(drained_tx),
            extra: extra_rx,
        };

        let acks = append(
            &s2,
            records,
            uri.clone(),
            None,
            AppendOptions {
                fencing_token: None,
                match_seq_num: None,
                linger: Duration::from_secs(10),
                stream_config: None,
            },
            async move {
                let _ = shutdown_rx.await;
            },
        );

        let trigger = tokio::spawn(async move {
            // Fires only after both records were read AND submitted to the producer.
            drained_rx.await.expect("records accepted");
            let _ = shutdown_tx.send(());
            // Queue another record after shutdown; biased select must not consume it.
            let _ = extra_tx.send(Ok(AppendRecord::new("after-shutdown")));
            // Keep sender alive so channel does not look like EOF.
            extra_tx
        });

        let started = std::time::Instant::now();
        let outcomes: Vec<_> = acks.collect().await;
        let _extra_tx = trigger.await.expect("trigger task");

        assert!(
            started.elapsed() < Duration::from_secs(5),
            "graceful shutdown should flush lingering records immediately"
        );
        assert_eq!(outcomes.len(), 2);
        assert_eq!(outcomes[0].as_ref().expect("ack 0").seq_num, 0);
        assert_eq!(outcomes[1].as_ref().expect("ack 1").seq_num, 1);

        let bodies = read_all_bodies(&s2, &uri, None).await;
        assert_eq!(bodies, vec![b"lingered-0".to_vec(), b"lingered-1".to_vec()]);
    }
}
