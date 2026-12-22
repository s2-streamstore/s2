use std::{ops::Range, time::Duration};

use futures::{
    FutureExt, Stream, StreamExt, TryStreamExt, future::FusedFuture, stream::FuturesOrdered,
};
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
        CreateStreamInput, EncryptionKey, ExportName, FencingToken, IssueAccessTokenInput,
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

pub async fn get_basin_export_setup(
    s2: &S2,
    basin: &BasinName,
) -> Result<sdk::types::export_api::ExportSetupInfo, CliError> {
    s2.get_basin_export_setup(basin.clone())
        .await
        .map_err(|e| CliError::op(OpKind::GetBasinExportSetup, e))
}

pub async fn list_basin_exports(
    s2: &S2,
    basin: &BasinName,
) -> Result<sdk::types::export_api::ListExportsResponse, CliError> {
    s2.list_basin_exports(basin.clone())
        .await
        .map_err(|e| CliError::op(OpKind::ListBasinExports, e))
}

pub async fn get_basin_export(
    s2: &S2,
    basin: &BasinName,
    name: ExportName,
) -> Result<sdk::types::export_api::ExportInfo, CliError> {
    s2.get_basin_export(basin.clone(), name)
        .await
        .map_err(|e| CliError::op(OpKind::GetBasinExport, e))
}

pub async fn configure_basin_export(
    s2: &S2,
    args: crate::cli::ConfigureBasinExportArgs,
) -> Result<sdk::types::export_api::ExportGenerationInfo, CliError> {
    use sdk::types::export_api::{
        AwsS3ExportDestination, ConfigureExportRequest, ExportDestination,
    };

    use crate::cli::ExportDestinationCommand;

    let basin: BasinName = args.basin.into();
    let destination = match args.destination {
        ExportDestinationCommand::AwsS3(s3) => ExportDestination::AwsS3(AwsS3ExportDestination {
            bucket: s3.bucket,
            prefix: s3.prefix,
            role_arn: s3.role_arn,
            bucket_owner: s3.bucket_owner,
        }),
    };
    s2.configure_basin_export(basin, args.name, ConfigureExportRequest { destination })
        .await
        .map_err(|e| CliError::op(OpKind::ConfigureBasinExport, e))
}

pub async fn disable_basin_export(
    s2: &S2,
    basin: &BasinName,
    name: ExportName,
) -> Result<(), CliError> {
    s2.disable_basin_export(basin.clone(), name)
        .await
        .map_err(|e| CliError::op(OpKind::DisableBasinExport, e))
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
    fn append_err(e: impl Into<crate::error::SdkError>) -> CliError {
        CliError::op(OpKind::Append, e)
    }

    let producer = open_producer(s2, uri, encryption_key, options);

    async_stream::try_stream! {
        let producer = producer.map_err(append_err)?;
        let mut records = records;
        let mut pending_acks = FuturesOrdered::new();
        let mut stashed: Option<AppendRecord> = None;
        tokio::pin!(shutdown);

        let terminal_err = loop {
            tokio::select! {
                biased;

                Some(res) = pending_acks.next(), if !pending_acks.is_empty() => match res {
                    Ok(ack) => yield ack,
                    Err(e) => break Err(append_err(e)),
                },

                permit = producer.reserve(stashed.as_ref().map_or(0, AppendRecord::metered_bytes)),
                    if stashed.is_some() =>
                {
                    match permit.and_then(|p| p.submit(stashed.take().unwrap())) {
                        Ok(ticket) => pending_acks.push_back(ticket),
                        Err(e) => break Ok(Some(append_err(e))),
                    }
                }

                _ = &mut shutdown => break Ok(None),

                res = records.next(), if stashed.is_none() => match res {
                    Some(Ok(record)) => match record.validate() {
                        Ok(()) => stashed = Some(record),
                        Err(err) => break Ok(Some(append_err(err))),
                    },
                    Some(Err(e)) => break Ok(Some(CliError::RecordParse(e))),
                    None => break Ok(None),
                },
            }
        }?;

        drop(records);

        let close_fut = producer.close().fuse();
        tokio::pin!(close_fut);
        let mut close_res = None;

        while !close_fut.is_terminated() || !pending_acks.is_empty() {
            let ack = tokio::select! {
                biased;

                res = &mut close_fut, if !close_fut.is_terminated() => {
                    close_res = Some(res);
                    continue;
                }

                Some(res) = pending_acks.next(), if !pending_acks.is_empty() => res,
            };
            yield ack.map_err(append_err)?;
        }

        close_res.transpose().map_err(append_err)?;
        terminal_err.map_or(Ok(()), Err)?;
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
            // Use a unary `until = 0` read at the tail rather than `check_tail()` so `-n 0`
            // requires the same `read` permission and validates encryption keys and stream
            // existence (matching GNU `tail -n 0`), while never returning records (since `until` is
            // exclusive on `u64` timestamps and `wait` defaults to 0).
            let input = ReadInput::new(ReadStart::TAIL).with_until(0);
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
}
