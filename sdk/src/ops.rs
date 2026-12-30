use std::{
    fmt,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use futures_core::Stream;
use http::{
    HeaderValue, Uri,
    header::{ACCEPT, CONTENT_TYPE},
};
use pin_project_lite::pin_project;
use s2_api::v1 as api;
use s2_common::resources::REQUEST_TOKEN_HEADER;
use tokio::time::Instant;

use crate::{
    api::{
        APPLICATION_PROTOBUF, BaseClient, BasinClient, basin_path, metrics_basin_path,
        metrics_stream_path, network_policy_path, stream_path, stream_records_path,
        stream_tail_path, token_path,
    },
    client,
    error::{
        AppendError, ClientClosedError, ErrorCode, ErrorContext, OpScope, ProtocolError, ReadError,
        RequestError, ValidationError,
    },
    producer::{Producer, ProducerConfig},
    session::{AppendSession, AppendSessionConfig, ReadBatchSession, ReadSession, StreamHeaders},
    types::{
        AccessTokenId, AccessTokenInfo, AccountMetricSet, AppendAck, AppendInput, AppendTimer,
        BasinConfig, BasinInfo, BasinMetricSet, BasinName, BasinReconfiguration, CreateBasinInput,
        CreateNetworkPolicyInput, CreateStreamInput, EncryptionKey, EnsureBasinInput, EnsureOutput,
        EnsureStreamInput, IssueAccessTokenInput, ListAccessTokensInput, ListAllAccessTokensInput,
        ListAllBasinsInput, ListAllNetworkPoliciesInput, ListAllStreamsInput, ListBasinsInput,
        ListNetworkPoliciesInput, ListStreamsInput, Listing, LocationInfo, LocationName, Metric,
        NetworkPolicyInfo, NetworkPolicySelector, Page, ReadBatch, ReadInput, ReadTimingEvent,
        RetryConfig, S2Config, S2Endpoints, StreamConfig, StreamInfo, StreamMetricSet, StreamName,
        StreamPosition, StreamReconfiguration, TimingConfig, request_token,
    },
};

fn init_error(err: ValidationError, op: &'static str) -> ValidationError {
    ValidationError::new(format!("{op}: {}", err.message))
}

fn encode_stream_config(config: StreamConfig) -> Result<HeaderValue, ValidationError> {
    Ok(config.try_into_api()?.to_header_value())
}

async fn fetch_metrics(
    base: &BaseClient,
    request: Result<client::Request, client::HttpError>,
    scope: OpScope<'_>,
) -> Result<Vec<Metric>, RequestError> {
    let response: api::metrics::MetricSetResponse = base.unary(request, scope).send_json().await?;
    Ok(response.values.into_iter().map(Metric::from_api).collect())
}

fn validate_list_page<T>(
    page: Page<T>,
    scope: OpScope<'_>,
    attempts: u32,
) -> Result<(Page<T>, u32), RequestError> {
    if page.has_more && page.values.is_empty() {
        return Err(RequestError::Protocol(
            ProtocolError::new_with_context(
                "list page has_more is true with no items",
                scope.context(attempts),
            )
            .into_read_only(),
        ));
    }
    Ok((page, attempts))
}

pin_project! {
    #[project = PaginateStateProj]
    enum PaginateState<Fut> {
        Idle,
        Fetching { #[pin] fut: Fut },
        Done,
    }
}

pin_project! {
    struct PaginateStream<Item, Cursor, Fetch, Fut, Keep> {
        cursor: Cursor,
        context: ErrorContext,
        fetch: Fetch,
        start_after: fn(&Cursor) -> &str,
        set_start_after: fn(&mut Cursor, String),
        item_key: fn(&Item) -> &str,
        keep: Keep,
        pending: std::vec::IntoIter<Item>,
        #[pin]
        state: PaginateState<Fut>,
    }
}

impl<Item, Cursor, Fetch, Fut, Keep> Stream for PaginateStream<Item, Cursor, Fetch, Fut, Keep>
where
    Cursor: Clone,
    Fetch: Fn(Cursor) -> Fut,
    Fut: Future<Output = Result<(Page<Item>, u32), RequestError>>,
    Keep: Fn(&Item) -> bool,
{
    type Item = Result<Item, RequestError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut this = self.project();
        loop {
            if let Some(item) = this.pending.find(|item| (this.keep)(item)) {
                return Poll::Ready(Some(Ok(item)));
            }

            let result = match this.state.as_mut().project() {
                PaginateStateProj::Done => return Poll::Ready(None),
                PaginateStateProj::Idle => {
                    let fut = (this.fetch)(this.cursor.clone());
                    this.state.set(PaginateState::Fetching { fut });
                    continue;
                }
                PaginateStateProj::Fetching { fut } => match fut.poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(result) => {
                        this.state.set(PaginateState::Done);
                        result
                    }
                },
            };

            let (page, attempts) = match result {
                Ok(ok) => ok,
                Err(err) => return Poll::Ready(Some(Err(err))),
            };

            let last_key = page.values.last().map(*this.item_key);
            if let Some(last_key) = last_key {
                if page.has_more && last_key.is_empty() {
                    return Poll::Ready(Some(Err(RequestError::Protocol(
                        ProtocolError::new_with_context(
                            "list page has_more is true with empty last key",
                            this.context.clone().with_attempts(attempts),
                        )
                        .into_read_only(),
                    ))));
                }
                let sent_start_after = (*this.start_after)(this.cursor);
                if !sent_start_after.is_empty() && last_key <= sent_start_after {
                    return Poll::Ready(Some(Err(RequestError::Protocol(
                        ProtocolError::new_with_context(
                            format!(
                                "list page did not advance past start_after {sent_start_after:?} \
                                 (last key {last_key:?})"
                            ),
                            this.context.clone().with_attempts(attempts),
                        )
                        .into_read_only(),
                    ))));
                }
            }

            if page.has_more
                && let Some(next) = last_key.map(str::to_owned)
            {
                (*this.set_start_after)(this.cursor, next);
                this.state.set(PaginateState::Idle);
            }
            *this.pending = page.values.into_iter();
        }
    }
}

fn paginate_list<Item, Cursor, Fetch, Fut, Keep>(
    cursor: Cursor,
    context: ErrorContext,
    fetch: Fetch,
    start_after: fn(&Cursor) -> &str,
    set_start_after: fn(&mut Cursor, String),
    item_key: fn(&Item) -> &str,
    keep: Keep,
) -> Listing<Item>
where
    Item: Send + 'static,
    Cursor: Clone + Send + 'static,
    Fetch: Fn(Cursor) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(Page<Item>, u32), RequestError>> + Send + 'static,
    Keep: Fn(&Item) -> bool + Send + 'static,
{
    Listing::new(PaginateStream {
        cursor,
        context,
        fetch,
        start_after,
        set_start_after,
        item_key,
        keep,
        pending: Vec::new().into_iter(),
        state: PaginateState::Idle,
    })
}

#[derive(Clone)]
/// An S2 account.
pub struct S2 {
    base: BaseClient,
    endpoints: Arc<S2Endpoints>,
    base_url: Uri,
}

impl fmt::Debug for S2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S2")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

impl S2 {
    /// Create a new [`S2`].
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if the configuration (such as the access token, timeouts,
    /// retry settings, HTTP/2 settings, headers, user agent, or TLS setup) is invalid.
    pub fn new(config: S2Config) -> Result<Self, ValidationError> {
        Self::init_with_op(config, "S2::new")
    }

    /// Create a new [`S2`] from environment variables.
    ///
    /// Reads `S2_ACCESS_TOKEN`, and optionally `S2_ACCOUNT_ENDPOINT` and `S2_BASIN_ENDPOINT`
    /// (empty endpoint variables are treated as unset; if one is set, both must be set).
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `S2_ACCESS_TOKEN` is missing/invalid, only one endpoint
    /// variable is set, an endpoint is malformed, or TLS initialization fails.
    pub fn from_env() -> Result<Self, ValidationError> {
        let config = S2Config::from_env().map_err(|e| init_error(e, "S2::from_env"))?;
        Self::init_with_op(config, "S2::from_env")
    }

    fn init_with_op(config: S2Config, op: &'static str) -> Result<Self, ValidationError> {
        let base = BaseClient::init(&config).map_err(|e| init_error(e, op))?;
        Ok(Self::from_parts(config.endpoints, base))
    }

    fn from_parts(endpoints: S2Endpoints, base: BaseClient) -> Self {
        let base_url = endpoints
            .account_endpoint()
            .parse()
            .expect("valid account URI");
        Self {
            base,
            endpoints: Arc::new(endpoints),
            base_url,
        }
    }

    #[doc(hidden)]
    #[cfg(feature = "_hidden")]
    pub fn new_with_connector<F, Fut, Io, E>(
        config: S2Config,
        connector: F,
    ) -> Result<Self, ValidationError>
    where
        F: Fn(http::Uri) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<Io, E>> + Send + 'static,
        Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let base = BaseClient::init_with_connector(&config, connector)
            .map_err(|e| init_error(e, "S2::new_with_connector"))?;
        Ok(Self::from_parts(config.endpoints, base))
    }

    fn uri(&self, path: impl AsRef<str>) -> Uri {
        client::uri_with_path(&self.base_url, path)
    }

    fn get(&self, path: impl AsRef<str>) -> client::RequestBuilder {
        self.base.get(self.uri(path))
    }

    fn post(&self, path: impl AsRef<str>) -> client::RequestBuilder {
        self.base.post(self.uri(path))
    }

    fn put(&self, path: impl AsRef<str>) -> client::RequestBuilder {
        self.base.put(self.uri(path))
    }

    fn patch(&self, path: impl AsRef<str>) -> client::RequestBuilder {
        self.base.patch(self.uri(path))
    }

    fn delete(&self, path: impl AsRef<str>) -> client::RequestBuilder {
        self.base.delete(self.uri(path))
    }

    /// Return a clone of this client configured with a different [`RetryConfig`] while sharing the
    /// same underlying connection pool and [`close`](Self::close) lifecycle.
    ///
    /// Settings left unset in `retry` keep this client's values. Handles and sessions subsequently
    /// opened from the returned client inherit `retry`; sibling handles and already-opened sessions
    /// keep their own retry settings.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if the resulting settings have `max_attempts() == 0` or
    /// `min_base_delay() > max_base_delay()`.
    pub fn with_retry(&self, retry: RetryConfig) -> Result<Self, ValidationError> {
        let base = self
            .base
            .with_retry(retry, OpScope::account("S2::with_retry", true))?;
        Ok(Self {
            base,
            ..self.clone()
        })
    }

    /// Return a clone of this client configured with a different [`TimingConfig`] while sharing
    /// the same underlying connection pool and [`close`](Self::close) lifecycle.
    ///
    /// Callbacks left unset in `timing` keep this client's values; setting a callback replaces
    /// (never chains) any parent callback, and
    /// [`TimingConfig::without_on_append`] / [`TimingConfig::without_on_read`] suppress inherited
    /// callbacks without timing overhead. Handles and sessions subsequently opened from the
    /// returned client inherit the resulting timing settings; sibling handles and already-opened
    /// sessions keep their own settings.
    #[must_use]
    pub fn with_timing(&self, timing: TimingConfig) -> Self {
        Self {
            base: self.base.with_timing(timing),
            ..self.clone()
        }
    }

    /// Return a clone of this client authenticating with a different access token while sharing
    /// the same underlying connection pool and [`close`](Self::close) lifecycle.
    ///
    /// All other settings (such as endpoints, timeouts, compression, and retry settings) keep
    /// this client's values. Handles and sessions subsequently opened from the returned client
    /// inherit the new access token; sibling handles and already-opened sessions keep their own
    /// access tokens.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `access_token` is empty or contains characters invalid in
    /// an HTTP header value.
    pub fn with_access_token(
        &self,
        access_token: impl AsRef<str>,
    ) -> Result<Self, ValidationError> {
        let base = self.base.with_access_token(
            access_token.as_ref(),
            OpScope::account("S2::with_access_token", true),
        )?;
        Ok(Self {
            base,
            ..self.clone()
        })
    }

    /// Close the client, aborting all active sessions and in-flight requests and terminating all
    /// connections without waiting for the server.
    ///
    /// Repeated calls are idempotent. After `close()`, any new operation on this client or handles
    /// derived from it fails immediately with [`ClientClosedError`].
    ///
    /// Dropping an [`S2`] without calling `close()` keeps it alive while any handle or session
    /// opened from it remains open.
    pub fn close(&self) {
        self.base.close();
    }

    /// Get an [`S2Basin`].
    #[must_use]
    pub fn basin(&self, name: BasinName) -> S2Basin {
        S2Basin {
            client: BasinClient::init(
                name,
                &self.endpoints,
                self.base_url.clone(),
                self.base.clone(),
            ),
        }
    }

    /// List a page of basins.
    ///
    /// See [`list_all_basins`](Self::list_all_basins) for automatic pagination.
    pub async fn list_basins(
        &self,
        input: ListBasinsInput,
    ) -> Result<Page<BasinInfo>, RequestError> {
        self.list_basins_with_attempts(input, "list_basins")
            .await
            .map(|(page, _)| page)
    }

    async fn list_basins_with_attempts(
        &self,
        input: ListBasinsInput,
        op: &'static str,
    ) -> Result<(Page<BasinInfo>, u32), RequestError> {
        let scope = OpScope::account(op, true);
        let req = input.try_into_api().map_err(|e| scope.validation(e))?;
        let (response, attempts): (api::basin::ListBasinsResponse, u32) = self
            .base
            .unary(self.get("/v1/basins").query(&req).build(), scope)
            .send_json_with_attempts()
            .await?;
        validate_list_page(
            Page::from_api(response.basins, response.has_more, BasinInfo::from_api),
            scope,
            attempts,
        )
    }

    /// List all basins, paginating automatically.
    ///
    /// Excludes basins that are pending deletion unless
    /// [`ListAllBasinsInput::with_include_deleted`] is set to `true`.
    pub fn list_all_basins(&self, input: ListAllBasinsInput) -> Listing<BasinInfo> {
        const OP: &str = "list_all_basins";
        let s2 = self.clone();
        let (initial, include_deleted) = input.into_parts();
        paginate_list(
            initial,
            OpScope::account(OP, true).context(1),
            move |req| {
                let s2 = s2.clone();
                async move { s2.list_basins_with_attempts(req, OP).await }
            },
            ListBasinsInput::start_after,
            ListBasinsInput::set_start_after,
            |info| info.name.as_ref(),
            move |info| include_deleted || info.deleted_at.is_none(),
        )
    }

    /// Create a basin.
    ///
    /// Accepts a [`CreateBasinInput`] or a [`BasinName`].
    pub async fn create_basin(
        &self,
        input: impl Into<CreateBasinInput>,
    ) -> Result<BasinInfo, RequestError> {
        let input = input.into();
        let basin_name = input.name().clone();
        let scope = OpScope::basin("create_basin", &basin_name, false);
        let req = input.try_into_api().map_err(|e| scope.validation(e))?;
        let info: api::basin::BasinInfo = self
            .base
            .unary(
                self.post("/v1/basins")
                    .header(REQUEST_TOKEN_HEADER.clone(), request_token())
                    .json(&req)
                    .build(),
                scope,
            )
            .send_json()
            .await?;
        Ok(BasinInfo::from_api(info))
    }

    /// Ensure a basin exists with the specified configuration.
    ///
    /// Accepts an [`EnsureBasinInput`] or a [`BasinName`].
    ///
    /// If the basin does not exist, creates it with the specified configuration.
    ///
    /// If the basin already exists, replaces its configuration with the specified configuration
    /// (**omitted fields are reset to defaults**; use
    /// [`reconfigure_basin`](Self::reconfigure_basin) for partial updates) and reports
    /// [`EnsureOutput::Updated`] or [`EnsureOutput::Noop`].
    ///
    /// Because this operation is retried idempotently, a retried creation whose first attempt
    /// succeeded on the server may report [`EnsureOutput::Updated`] or [`EnsureOutput::Noop`].
    pub async fn ensure_basin(
        &self,
        input: impl Into<EnsureBasinInput>,
    ) -> Result<EnsureOutput<BasinInfo>, RequestError> {
        let input = input.into();
        let name = input.name().clone();
        let scope = OpScope::basin("ensure_basin", &name, false);
        let (name, body) = input.try_into_parts().map_err(|e| scope.validation(e))?;
        let path = basin_path(&name);
        let req = match body {
            Some(body) => self.put(path).json(&body).build(),
            None => self.put(path).build(),
        };
        let result = self
            .base
            .unary(req, scope)
            .send_ensure::<api::basin::BasinInfo>()
            .await?;
        Ok(result.map(BasinInfo::from_api))
    }

    /// Get basin configuration.
    pub async fn get_basin_config(&self, name: BasinName) -> Result<BasinConfig, RequestError> {
        let config: api::config::BasinConfig = self
            .base
            .unary(
                self.get(basin_path(&name)).build(),
                OpScope::basin("get_basin_config", &name, true),
            )
            .send_json()
            .await?;
        Ok(BasinConfig::from_api(config))
    }

    /// Delete a basin.
    ///
    /// Succeeds if the basin is already being deleted or does not exist.
    pub async fn delete_basin(&self, name: BasinName) -> Result<(), RequestError> {
        self.base
            .unary(
                self.delete(basin_path(&name)).build(),
                OpScope::basin("delete_basin", &name, false),
            )
            .send_delete(ErrorCode::BasinNotFound)
            .await
    }

    /// Reconfigure a basin.
    pub async fn reconfigure_basin(
        &self,
        name: BasinName,
        config: BasinReconfiguration,
    ) -> Result<BasinConfig, RequestError> {
        let scope = OpScope::basin("reconfigure_basin", &name, false);
        let req = config.try_into_api().map_err(|e| scope.validation(e))?;
        let config: api::config::BasinConfig = self
            .base
            .unary(self.patch(basin_path(&name)).json(&req).build(), scope)
            .send_json()
            .await?;
        Ok(BasinConfig::from_api(config))
    }

    /// Get what is needed to set up an export for a basin.
    #[doc(hidden)]
    #[cfg(feature = "_hidden")]
    pub async fn get_basin_export_setup(
        &self,
        name: BasinName,
    ) -> Result<api::export::ExportSetupInfo, RequestError> {
        self.base
            .unary(
                self.get(crate::api::basin_export_setup_path(&name)).build(),
                OpScope::basin("get_basin_export_setup", &name, true),
            )
            .send_json()
            .await
    }

    /// List a basin's named exports and their generations.
    #[doc(hidden)]
    #[cfg(feature = "_hidden")]
    pub async fn list_basin_exports(
        &self,
        basin: BasinName,
    ) -> Result<api::export::ListExportsResponse, RequestError> {
        self.base
            .unary(
                self.get(crate::api::basin_exports_path(&basin)).build(),
                OpScope::basin("list_basin_exports", &basin, true),
            )
            .send_json()
            .await
    }

    /// Get a named export's generations on a basin.
    #[doc(hidden)]
    #[cfg(feature = "_hidden")]
    pub async fn get_basin_export(
        &self,
        basin: BasinName,
        name: api::export::ExportName,
    ) -> Result<api::export::ExportInfo, RequestError> {
        self.base
            .unary(
                self.get(crate::api::basin_export_path(&basin, &name))
                    .build(),
                OpScope::basin("get_basin_export", &basin, true),
            )
            .send_json()
            .await
    }

    /// Configure or switch a named export's destination on a basin.
    #[doc(hidden)]
    #[cfg(feature = "_hidden")]
    pub async fn configure_basin_export(
        &self,
        basin: BasinName,
        name: api::export::ExportName,
        request: api::export::ConfigureExportRequest,
    ) -> Result<api::export::ExportGenerationInfo, RequestError> {
        // Cloud waits up to 15s for the destination validation probe before returning 202.
        const VALIDATION_WAIT: Duration = Duration::from_secs(15);
        self.base
            .unary(
                self.put(crate::api::basin_export_path(&basin, &name))
                    .timeout(self.base.request_timeout().saturating_add(VALIDATION_WAIT))
                    .json(&request)
                    .build(),
                OpScope::basin("configure_basin_export", &basin, false),
            )
            .definite_retries_only()
            .send_json()
            .await
    }

    /// Stop a named export on a basin and drain pending files.
    #[doc(hidden)]
    #[cfg(feature = "_hidden")]
    pub async fn disable_basin_export(
        &self,
        basin: BasinName,
        name: api::export::ExportName,
    ) -> Result<(), RequestError> {
        self.base
            .unary(
                self.delete(crate::api::basin_export_path(&basin, &name))
                    .build(),
                OpScope::basin("disable_basin_export", &basin, false),
            )
            .send_empty()
            .await
    }

    /// Get operational status for exports across the requested basins.
    #[doc(hidden)]
    #[cfg(feature = "_hidden")]
    pub async fn get_exports_status(
        &self,
        basins: Vec<BasinName>,
    ) -> Result<api::export::ExportStatusResponse, RequestError> {
        if basins.is_empty() {
            return Err(RequestError::Validation(ValidationError::new(
                "at least one basin is required",
            )));
        }
        if basins.len() > s2_common::caps::MAX_EXPORT_STATUS_BASINS {
            return Err(RequestError::Validation(ValidationError::new(format!(
                "at most {} basins may be queried per request",
                s2_common::caps::MAX_EXPORT_STATUS_BASINS
            ))));
        }
        let query = api::export::ExportStatusRequest { basins };
        self.base
            .unary(
                self.get(crate::api::exports_status_path())
                    .query(&query)
                    .build(),
                OpScope::account("get_exports_status", true),
            )
            .send_json()
            .await
    }

    /// List a page of access tokens.
    ///
    /// See [`list_all_access_tokens`](Self::list_all_access_tokens) for automatic pagination.
    pub async fn list_access_tokens(
        &self,
        input: ListAccessTokensInput,
    ) -> Result<Page<AccessTokenInfo>, RequestError> {
        self.list_access_tokens_with_attempts(input, "list_access_tokens")
            .await
            .map(|(page, _)| page)
    }

    async fn list_access_tokens_with_attempts(
        &self,
        input: ListAccessTokensInput,
        op: &'static str,
    ) -> Result<(Page<AccessTokenInfo>, u32), RequestError> {
        let scope = OpScope::account(op, true);
        let req = input.try_into_api().map_err(|e| scope.validation(e))?;
        let (response, attempts): (api::access::ListAccessTokensResponse, u32) = self
            .base
            .unary(self.get("/v1/access-tokens").query(&req).build(), scope)
            .send_json_with_attempts()
            .await?;
        validate_list_page(
            Page::from_api(
                response.access_tokens,
                response.has_more,
                AccessTokenInfo::from_api,
            ),
            scope,
            attempts,
        )
    }

    /// List all access tokens, paginating automatically.
    pub fn list_all_access_tokens(
        &self,
        input: ListAllAccessTokensInput,
    ) -> Listing<AccessTokenInfo> {
        const OP: &str = "list_all_access_tokens";
        let s2 = self.clone();
        let initial = input.into_list_input();
        paginate_list(
            initial,
            OpScope::account(OP, true).context(1),
            move |req| {
                let s2 = s2.clone();
                async move { s2.list_access_tokens_with_attempts(req, OP).await }
            },
            ListAccessTokensInput::start_after,
            ListAccessTokensInput::set_start_after,
            |info| info.id.as_ref(),
            |_| true,
        )
    }

    /// Issue an access token.
    pub async fn issue_access_token(
        &self,
        input: IssueAccessTokenInput,
    ) -> Result<String, RequestError> {
        let scope = OpScope::account("issue_access_token", false);
        let req = input.try_into_api().map_err(|e| scope.validation(e))?;
        if self.base.is_closed() {
            return Err(ClientClosedError::new_with_context(scope.context(1)).into());
        }
        let response: api::access::IssueAccessTokenResponse = self
            .base
            .unary(self.post("/v1/access-tokens").json(&req).build(), scope)
            .definite_retries_only()
            .send_json()
            .await?;
        Ok(response.access_token)
    }

    /// Revoke an access token.
    ///
    /// Succeeds if the access token does not exist.
    pub async fn revoke_access_token(&self, id: AccessTokenId) -> Result<(), RequestError> {
        self.base
            .unary(
                self.delete(token_path(&id)).build(),
                OpScope::account("revoke_access_token", false),
            )
            .send_delete(ErrorCode::AccessTokenNotFound)
            .await
    }

    /// List a page of network policies.
    ///
    /// See [`list_all_network_policies`](Self::list_all_network_policies) for automatic
    /// pagination.
    pub async fn list_network_policies(
        &self,
        input: ListNetworkPoliciesInput,
    ) -> Result<Page<NetworkPolicyInfo>, RequestError> {
        self.list_network_policies_with_attempts(input, "list_network_policies")
            .await
            .map(|(page, _)| page)
    }

    async fn list_network_policies_with_attempts(
        &self,
        input: ListNetworkPoliciesInput,
        op: &'static str,
    ) -> Result<(Page<NetworkPolicyInfo>, u32), RequestError> {
        let scope = OpScope::account(op, true);
        let req = input.try_into_api().map_err(|e| scope.validation(e))?;
        let (response, attempts): (api::network_policy::ListNetworkPoliciesResponse, u32) = self
            .base
            .unary(self.get("/v1/network-policies").query(&req).build(), scope)
            .send_json_with_attempts()
            .await?;
        validate_list_page(
            Page::from_api(
                response.network_policies,
                response.has_more,
                NetworkPolicyInfo::from_api,
            ),
            scope,
            attempts,
        )
    }

    /// List all network policies, paginating automatically.
    pub fn list_all_network_policies(
        &self,
        input: ListAllNetworkPoliciesInput,
    ) -> Listing<NetworkPolicyInfo> {
        const OP: &str = "list_all_network_policies";
        let s2 = self.clone();
        let initial = input.into_list_input();
        paginate_list(
            initial,
            OpScope::account(OP, true).context(1),
            move |req| {
                let s2 = s2.clone();
                async move { s2.list_network_policies_with_attempts(req, OP).await }
            },
            ListNetworkPoliciesInput::start_after,
            ListNetworkPoliciesInput::set_start_after,
            |info| info.id.slug().as_ref(),
            |_| true,
        )
    }

    /// Create a network policy.
    pub async fn create_network_policy(
        &self,
        input: CreateNetworkPolicyInput,
    ) -> Result<NetworkPolicyInfo, RequestError> {
        let scope = OpScope::account("create_network_policy", false);
        let req = input.try_into_api().map_err(|e| scope.validation(e))?;
        let response: api::network_policy::NetworkPolicyInfo = self
            .base
            .unary(self.post("/v1/network-policies").json(&req).build(), scope)
            .definite_retries_only()
            .send_json()
            .await?;
        Ok(NetworkPolicyInfo::from_api(response))
    }

    /// Get a network policy by slug or full reference.
    ///
    /// Accepts a [`NetworkPolicySelector`], [`NetworkPolicySlug`](crate::types::NetworkPolicySlug),
    /// or [`NetworkPolicyRef`](crate::types::NetworkPolicyRef).
    pub async fn get_network_policy(
        &self,
        selector: impl Into<NetworkPolicySelector>,
    ) -> Result<NetworkPolicyInfo, RequestError> {
        let selector = selector.into();
        let response: api::network_policy::NetworkPolicyInfo = self
            .base
            .unary(
                self.get(network_policy_path(&selector)).build(),
                OpScope::account("get_network_policy", true),
            )
            .send_json()
            .await?;
        Ok(NetworkPolicyInfo::from_api(response))
    }

    /// Delete a network policy by slug or full reference. It must not be bound to any access
    /// token.
    ///
    /// Accepts a [`NetworkPolicySelector`], [`NetworkPolicySlug`](crate::types::NetworkPolicySlug),
    /// or [`NetworkPolicyRef`](crate::types::NetworkPolicyRef).
    ///
    /// Succeeds if the network policy does not exist.
    pub async fn delete_network_policy(
        &self,
        selector: impl Into<NetworkPolicySelector>,
    ) -> Result<(), RequestError> {
        let selector = selector.into();
        self.base
            .unary(
                self.delete(network_policy_path(&selector)).build(),
                OpScope::account("delete_network_policy", false),
            )
            .send_delete(ErrorCode::NetworkPolicyNotFound)
            .await
    }

    /// List locations.
    pub async fn list_locations(&self) -> Result<Vec<LocationInfo>, RequestError> {
        let response: Vec<api::location::LocationInfo> = self
            .base
            .unary(
                self.get("/v1/locations").build(),
                OpScope::account("list_locations", true),
            )
            .send_json()
            .await?;
        Ok(response.into_iter().map(LocationInfo::from_api).collect())
    }

    /// Get the default location.
    pub async fn get_default_location(&self) -> Result<LocationInfo, RequestError> {
        let response: api::location::LocationInfo = self
            .base
            .unary(
                self.get("/v1/locations/default").build(),
                OpScope::account("get_default_location", true),
            )
            .send_json()
            .await?;
        Ok(LocationInfo::from_api(response))
    }

    /// Set the default location.
    pub async fn set_default_location(
        &self,
        location: LocationName,
    ) -> Result<LocationInfo, RequestError> {
        let response: api::location::LocationInfo = self
            .base
            .unary(
                self.put("/v1/locations/default").json(&location).build(),
                OpScope::account("set_default_location", false),
            )
            .send_json()
            .await?;
        Ok(LocationInfo::from_api(response))
    }

    /// Get account metrics.
    pub async fn get_account_metrics(
        &self,
        set: AccountMetricSet,
    ) -> Result<Vec<Metric>, RequestError> {
        let scope = OpScope::account("get_account_metrics", true);
        let req = set.try_into_api().map_err(|e| scope.validation(e))?;
        fetch_metrics(
            &self.base,
            self.get("/v1/metrics").query(&req).build(),
            scope,
        )
        .await
    }

    /// Get basin metrics.
    ///
    /// Also available as [`S2Basin::get_metrics`].
    pub async fn get_basin_metrics(
        &self,
        basin: BasinName,
        set: BasinMetricSet,
    ) -> Result<Vec<Metric>, RequestError> {
        let scope = OpScope::basin("get_basin_metrics", &basin, true);
        let req = set.try_into_api().map_err(|e| scope.validation(e))?;
        fetch_metrics(
            &self.base,
            self.get(metrics_basin_path(&basin)).query(&req).build(),
            scope,
        )
        .await
    }

    /// Get stream metrics.
    ///
    /// Also available as [`S2Stream::get_metrics`].
    pub async fn get_stream_metrics(
        &self,
        basin: BasinName,
        stream: StreamName,
        set: StreamMetricSet,
    ) -> Result<Vec<Metric>, RequestError> {
        let scope = OpScope::stream("get_stream_metrics", &basin, &stream, true);
        let req = set.try_into_api().map_err(|e| scope.validation(e))?;
        fetch_metrics(
            &self.base,
            self.get(metrics_stream_path(&basin, &stream))
                .query(&req)
                .build(),
            scope,
        )
        .await
    }
}

#[derive(Clone)]
/// A basin in an S2 account.
///
/// See [`S2::basin`].
pub struct S2Basin {
    client: BasinClient,
}

impl fmt::Debug for S2Basin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S2Basin")
            .field("name", &self.client.name)
            .field("base_url", self.client.base_url())
            .finish_non_exhaustive()
    }
}

impl S2Basin {
    /// Return the name of this basin.
    #[must_use]
    pub fn name(&self) -> &BasinName {
        &self.client.name
    }

    /// Return a clone of this basin handle configured with a different [`RetryConfig`] while
    /// sharing the same underlying connection pool and [`S2::close`] lifecycle.
    ///
    /// Settings left unset in `retry` keep this handle's values. Stream handles and sessions
    /// subsequently opened from the returned handle inherit `retry`; sibling handles and
    /// already-opened sessions keep their own retry settings.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if the resulting settings have `max_attempts() == 0` or
    /// `min_base_delay() > max_base_delay()`.
    pub fn with_retry(&self, retry: RetryConfig) -> Result<Self, ValidationError> {
        let client = self.client.with_retry(retry, "S2Basin::with_retry", None)?;
        Ok(Self { client })
    }

    /// Return a clone of this basin handle configured with a different [`TimingConfig`] while
    /// sharing the same underlying connection pool and [`S2::close`] lifecycle.
    ///
    /// Callbacks left unset in `timing` keep this handle's values; setting a callback replaces
    /// (never chains) any parent callback, and
    /// [`TimingConfig::without_on_append`] / [`TimingConfig::without_on_read`] suppress inherited
    /// callbacks without timing overhead. Stream handles and sessions subsequently opened from the
    /// returned handle inherit the resulting timing settings; sibling handles and already-opened
    /// sessions keep their own settings.
    #[must_use]
    pub fn with_timing(&self, timing: TimingConfig) -> Self {
        Self {
            client: self.client.with_timing(timing),
        }
    }

    /// Return a clone of this basin handle authenticating with a different access token while
    /// sharing the same underlying connection pool and [`S2::close`] lifecycle.
    ///
    /// All other settings (such as endpoints, timeouts, compression, and retry settings) keep
    /// this handle's values. Operations, stream handles, and sessions subsequently opened from
    /// the returned handle use the new access token; sibling handles and already-opened sessions
    /// keep their own access tokens.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `access_token` is empty or contains characters invalid in
    /// an HTTP header value.
    pub fn with_access_token(
        &self,
        access_token: impl AsRef<str>,
    ) -> Result<Self, ValidationError> {
        let client = self.client.with_access_token(
            access_token.as_ref(),
            "S2Basin::with_access_token",
            None,
        )?;
        Ok(Self { client })
    }

    /// Get an [`S2Stream`].
    #[must_use]
    pub fn stream(&self, name: StreamName) -> S2Stream {
        let records_uri = self.client.uri(stream_records_path(&name));
        S2Stream {
            client: self.client.clone(),
            name,
            records_uri,
            headers: StreamHeaders::default(),
        }
    }

    /// Get metrics for this basin.
    ///
    /// Equivalent to [`S2::get_basin_metrics`] using this handle's basin name and retry settings.
    pub async fn get_metrics(&self, set: BasinMetricSet) -> Result<Vec<Metric>, RequestError> {
        let scope = self.client.basin_scope("get_basin_metrics", true);
        let req = set.try_into_api().map_err(|e| scope.validation(e))?;
        fetch_metrics(
            self.client.base(),
            self.client
                .account_get(metrics_basin_path(&self.client.name))
                .query(&req)
                .build(),
            scope,
        )
        .await
    }

    /// List a page of streams.
    ///
    /// See [`list_all_streams`](Self::list_all_streams) for automatic pagination.
    pub async fn list_streams(
        &self,
        input: ListStreamsInput,
    ) -> Result<Page<StreamInfo>, RequestError> {
        self.list_streams_with_attempts(input, "list_streams")
            .await
            .map(|(page, _)| page)
    }

    async fn list_streams_with_attempts(
        &self,
        input: ListStreamsInput,
        op: &'static str,
    ) -> Result<(Page<StreamInfo>, u32), RequestError> {
        let scope = self.client.basin_scope(op, true);
        let req = input.try_into_api().map_err(|e| scope.validation(e))?;
        let (response, attempts): (api::stream::ListStreamsResponse, u32) = self
            .client
            .unary(self.client.get("/v1/streams").query(&req).build(), scope)
            .send_json_with_attempts()
            .await?;
        validate_list_page(
            Page::from_api(response.streams, response.has_more, StreamInfo::from_api),
            scope,
            attempts,
        )
    }

    /// List all streams, paginating automatically.
    ///
    /// Excludes streams that are pending deletion unless
    /// [`ListAllStreamsInput::with_include_deleted`] is set to `true`.
    pub fn list_all_streams(&self, input: ListAllStreamsInput) -> Listing<StreamInfo> {
        const OP: &str = "list_all_streams";
        let basin = self.clone();
        let (initial, include_deleted) = input.into_parts();
        paginate_list(
            initial,
            self.client.basin_scope(OP, true).context(1),
            move |req| {
                let basin = basin.clone();
                async move { basin.list_streams_with_attempts(req, OP).await }
            },
            ListStreamsInput::start_after,
            ListStreamsInput::set_start_after,
            |info| info.name.as_ref(),
            move |info| include_deleted || info.deleted_at.is_none(),
        )
    }

    /// Create a stream.
    ///
    /// Accepts a [`CreateStreamInput`] or a [`StreamName`].
    pub async fn create_stream(
        &self,
        input: impl Into<CreateStreamInput>,
    ) -> Result<StreamInfo, RequestError> {
        let input = input.into();
        let stream_name = input.name().clone();
        let scope = self
            .client
            .stream_scope("create_stream", &stream_name, false);
        let req = input.try_into_api().map_err(|e| scope.validation(e))?;
        let info: api::stream::StreamInfo = self
            .client
            .unary(
                self.client
                    .post("/v1/streams")
                    .header(REQUEST_TOKEN_HEADER.clone(), request_token())
                    .json(&req)
                    .build(),
                scope,
            )
            .send_json()
            .await?;
        Ok(StreamInfo::from_api(info))
    }

    /// Ensure a stream exists with the specified configuration.
    ///
    /// Accepts an [`EnsureStreamInput`] or a [`StreamName`].
    ///
    /// If the stream does not exist, creates it with the specified configuration.
    ///
    /// If the stream already exists, replaces its configuration with the specified configuration
    /// (**omitted fields are reset to defaults**; use
    /// [`reconfigure_stream`](Self::reconfigure_stream) for partial updates) and reports
    /// [`EnsureOutput::Updated`] or [`EnsureOutput::Noop`].
    ///
    /// Because this operation is retried idempotently, a retried creation whose first attempt
    /// succeeded on the server may report [`EnsureOutput::Updated`] or [`EnsureOutput::Noop`].
    pub async fn ensure_stream(
        &self,
        input: impl Into<EnsureStreamInput>,
    ) -> Result<EnsureOutput<StreamInfo>, RequestError> {
        let input = input.into();
        let name = input.name().clone();
        let scope = self.client.stream_scope("ensure_stream", &name, false);
        let (name, config) = input.try_into_parts().map_err(|e| scope.validation(e))?;
        let path = stream_path(&name);
        let req = match config {
            Some(body) => self.client.put(path).json(&body).build(),
            None => self.client.put(path).build(),
        };
        let result = self
            .client
            .unary(req, scope)
            .send_ensure::<api::stream::StreamInfo>()
            .await?;
        Ok(result.map(StreamInfo::from_api))
    }

    /// Get stream configuration.
    pub async fn get_stream_config(&self, name: StreamName) -> Result<StreamConfig, RequestError> {
        let config: api::config::StreamConfig = self
            .client
            .unary(
                self.client.get(stream_path(&name)).build(),
                self.client.stream_scope("get_stream_config", &name, true),
            )
            .send_json()
            .await?;
        Ok(StreamConfig::from_api(config))
    }

    /// Delete a stream.
    ///
    /// Succeeds if the stream is already being deleted or does not exist.
    pub async fn delete_stream(&self, name: StreamName) -> Result<(), RequestError> {
        self.client
            .unary(
                self.client.delete(stream_path(&name)).build(),
                self.client.stream_scope("delete_stream", &name, false),
            )
            .send_delete(ErrorCode::StreamNotFound)
            .await
    }

    /// Reconfigure a stream.
    pub async fn reconfigure_stream(
        &self,
        name: StreamName,
        config: StreamReconfiguration,
    ) -> Result<StreamConfig, RequestError> {
        let scope = self.client.stream_scope("reconfigure_stream", &name, false);
        let req = config.try_into_api().map_err(|e| scope.validation(e))?;
        let config: api::config::StreamConfig = self
            .client
            .unary(
                self.client.patch(stream_path(&name)).json(&req).build(),
                scope,
            )
            .send_json()
            .await?;
        Ok(StreamConfig::from_api(config))
    }
}

#[derive(Clone)]
/// A stream in an S2 basin.
///
/// See [`S2Basin::stream`].
pub struct S2Stream {
    client: BasinClient,
    name: StreamName,
    records_uri: http::Uri,
    headers: StreamHeaders,
}

impl fmt::Debug for S2Stream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S2Stream")
            .field("basin", &self.client.name)
            .field("name", &self.name)
            .field("has_encryption_key", &self.headers.encryption.is_some())
            .field("has_stream_config", &self.headers.stream_config.is_some())
            .finish_non_exhaustive()
    }
}

impl S2Stream {
    /// Return the name of this stream.
    #[must_use]
    pub fn name(&self) -> &StreamName {
        &self.name
    }

    /// Return the name of the basin containing this stream.
    #[must_use]
    pub fn basin_name(&self) -> &BasinName {
        &self.client.name
    }

    /// Return a clone of this stream handle configured with an [`EncryptionKey`] for record
    /// data-plane calls (`append`, `read`, and sessions opened from this handle).
    ///
    /// Sibling handles and already-opened sessions are unaffected. `check_tail` and `get_metrics`
    /// never send an encryption key header.
    #[must_use]
    pub fn with_encryption_key(&self, encryption: EncryptionKey) -> Self {
        let mut stream = self.clone();
        stream.headers.encryption = Some(encryption.to_header_value());
        stream
    }

    /// Return a clone of this stream handle configured with a create-on-first-use [`StreamConfig`]
    /// sent on every `append`, `read`, `check_tail`, and session opened from this handle.
    ///
    /// Unset fields inherit the basin's default stream configuration. Ignored by the server if the
    /// stream already exists. Sibling handles and already-opened sessions are unaffected.
    /// `get_metrics` never sends a stream config header.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `stream_config` contains an unrecognized
    /// [`RetentionPolicy`](crate::types::RetentionPolicy) variant.
    pub fn with_stream_config(&self, stream_config: StreamConfig) -> Result<Self, ValidationError> {
        let encoded = encode_stream_config(stream_config).map_err(|e| {
            self.client
                .stream_scope("S2Stream::with_stream_config", &self.name, false)
                .validation(e)
        })?;
        let mut stream = self.clone();
        stream.headers.stream_config = Some(encoded);
        Ok(stream)
    }

    /// Return a clone of this stream handle configured with a different [`RetryConfig`] while
    /// sharing the same underlying connection pool and [`S2::close`] lifecycle.
    ///
    /// Settings left unset in `retry` keep this handle's values. Operations and sessions
    /// subsequently opened from the returned handle use `retry`; sibling handles and
    /// already-opened sessions keep their own retry settings.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if the resulting settings have `max_attempts() == 0` or
    /// `min_base_delay() > max_base_delay()`.
    pub fn with_retry(&self, retry: RetryConfig) -> Result<Self, ValidationError> {
        let client = self
            .client
            .with_retry(retry, "S2Stream::with_retry", Some(&self.name))?;
        Ok(Self {
            client,
            ..self.clone()
        })
    }

    /// Return a clone of this stream handle configured with a different [`TimingConfig`] while
    /// sharing the same underlying connection pool and [`S2::close`] lifecycle.
    ///
    /// Callbacks left unset in `timing` keep this handle's values; setting a callback replaces
    /// (never chains) any parent callback, and
    /// [`TimingConfig::without_on_append`] / [`TimingConfig::without_on_read`] suppress inherited
    /// callbacks without timing overhead. Operations and sessions subsequently opened from the
    /// returned handle use the resulting timing settings; sibling handles and already-opened
    /// sessions keep their own settings.
    #[must_use]
    pub fn with_timing(&self, timing: TimingConfig) -> Self {
        Self {
            client: self.client.with_timing(timing),
            ..self.clone()
        }
    }

    /// Return a clone of this stream handle authenticating with a different access token while
    /// sharing the same underlying connection pool and [`S2::close`] lifecycle.
    ///
    /// All other settings (including endpoints, timeouts, compression, retry settings, encryption
    /// key, and stream config) keep this handle's values. Operations and sessions subsequently
    /// opened from the returned handle use the new access token; sibling handles and
    /// already-opened sessions keep their own access tokens.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `access_token` is empty or contains characters invalid in
    /// an HTTP header value.
    pub fn with_access_token(
        &self,
        access_token: impl AsRef<str>,
    ) -> Result<Self, ValidationError> {
        let client = self.client.with_access_token(
            access_token.as_ref(),
            "S2Stream::with_access_token",
            Some(&self.name),
        )?;
        Ok(Self {
            client,
            ..self.clone()
        })
    }

    fn ensure_open(&self, op: &'static str) -> Result<(), ClientClosedError> {
        if self.client.is_closed() {
            return Err(ClientClosedError::new_with_context(
                ErrorContext::for_stream(op, &self.client.name, &self.name),
            ));
        }
        Ok(())
    }

    /// Get metrics for this stream.
    ///
    /// Equivalent to [`S2::get_stream_metrics`] using this handle's basin/stream names and retry
    /// settings.
    pub async fn get_metrics(&self, set: StreamMetricSet) -> Result<Vec<Metric>, RequestError> {
        let scope = self
            .client
            .stream_scope("get_stream_metrics", &self.name, true);
        let req = set.try_into_api().map_err(|e| scope.validation(e))?;
        fetch_metrics(
            self.client.base(),
            self.client
                .account_get(metrics_stream_path(&self.client.name, &self.name))
                .query(&req)
                .build(),
            scope,
        )
        .await
    }

    /// Check tail position.
    ///
    /// To supply a create-on-first-use [`StreamConfig`], configure it on the stream handle via
    /// [`with_stream_config`](Self::with_stream_config).
    pub async fn check_tail(&self) -> Result<StreamPosition, ReadError> {
        let req = self
            .client
            .get(stream_tail_path(&self.name))
            .build()
            .map(|mut req| {
                self.headers.apply_stream_config(&mut req);
                req
            });
        let response: api::stream::TailResponse = self
            .client
            .unary(
                req,
                self.client.stream_scope("check_tail", &self.name, true),
            )
            .send_json_as::<_, ReadError>()
            .await?;
        Ok(StreamPosition::from_api(response.tail))
    }

    /// Append records.
    ///
    /// Accepts an [`AppendInput`], [`AppendRecord`](crate::types::AppendRecord),
    /// [`CommandRecord`](crate::types::CommandRecord), array, or [`Vec`] of records.
    ///
    /// To supply a create-on-first-use [`StreamConfig`], configure it on the stream handle via
    /// [`with_stream_config`](Self::with_stream_config).
    pub async fn append(&self, input: impl Into<AppendInput>) -> Result<AppendAck, AppendError> {
        use prost::Message as _;

        let timing = self.client.base().timing_config();
        let mut timer = timing.has_on_append().then(|| {
            let now = Instant::now();
            AppendTimer::new(now, now)
        });
        let input = input.into();
        let scope = self.client.stream_scope("append", &self.name, false);
        // Validate inputs before encoding or sending (`A2`, `C12`).
        input.validate().map_err(|e| scope.validation(e))?;
        self.ensure_open("append")?;
        let metered_bytes = input.metered_bytes();
        let num_records = input.records().len();
        let expected_records = num_records as u64;
        let expected_match_seq = input.match_seq_num();
        let proto_input = input.into_proto();
        let req = self
            .client
            .base()
            .post(self.records_uri.clone())
            .header(CONTENT_TYPE, APPLICATION_PROTOBUF)
            .header(ACCEPT, APPLICATION_PROTOBUF)
            .body(proto_input.encode_to_vec())
            .build()
            .map(|mut req| {
                self.headers.apply(&mut req);
                req
            });
        let (ack, attempts): (api::stream::proto::AppendAck, u32) = self
            .client
            .unary(req, scope)
            .append_retry_policy()
            .with_append_timer(timer.as_mut())
            .send_proto::<_, AppendError>()
            .await?;
        let ack = AppendAck::try_from_proto(ack, expected_records, expected_match_seq)
            .map_err(|e| e.with_context(&scope.context(attempts)))?;
        if let Some(timer) = timer {
            let acked_at = Instant::now();
            timing.notify_append(|| {
                timer.into_event(
                    "append",
                    self.client.name.clone(),
                    self.name.clone(),
                    ack.clone(),
                    metered_bytes,
                    num_records,
                    acked_at,
                    None,
                )
            });
        }
        Ok(ack)
    }

    /// Read records.
    ///
    /// Accepts a [`ReadInput`] or a [`ReadStart`](crate::types::ReadStart).
    pub async fn read(&self, input: impl Into<ReadInput>) -> Result<ReadBatch, ReadError> {
        let input = input.into();
        let scope = self.client.stream_scope("read", &self.name, true);
        // Validate inputs before sending (`R2`, `C12`).
        input.validate().map_err(|e| scope.validation(e))?;
        let retry_policy = input.retry_policy();
        let (start, end) = input.into_api_parts();
        let mut builder = self
            .client
            .base()
            .get(self.records_uri.clone())
            .header(ACCEPT, APPLICATION_PROTOBUF)
            .query(&start)
            .query(&end);
        if let Some(wait) = end.wait {
            builder = builder.timeout(
                self.client
                    .base()
                    .request_timeout()
                    .saturating_add(Duration::from_secs(wait.into())),
            );
        }
        let req = builder.build().map(|mut req| {
            self.headers.apply(&mut req);
            req
        });
        let mut call = self.client.unary(req, scope);
        if matches!(retry_policy, crate::types::ReadRetryPolicy::Unbounded) {
            call = call.unbounded_retries();
        }
        let (batch, attempts): (api::stream::proto::ReadBatch, u32) =
            call.send_proto::<_, ReadError>().await?;
        let batch = ReadBatch::from_proto(batch);
        if batch.records.iter().any(|r| r.seq_num == u64::MAX) {
            return Err(ProtocolError::new_with_context(
                "read batch record seq_num u64::MAX has no representable successor",
                scope.context(attempts),
            )
            .with_no_side_effects(true)
            .into());
        }
        if !batch.records.is_empty() {
            let timing = self.client.base().timing_config();
            if timing.has_on_read() {
                let received_at = Instant::now();
                timing.notify_read(|| {
                    ReadTimingEvent::from_batch(
                        "read",
                        self.client.name.clone(),
                        self.name.clone(),
                        &batch,
                        batch.metered_bytes(),
                        attempts,
                        received_at,
                    )
                });
            }
        }
        Ok(batch)
    }

    /// Create an append session for submitting [`AppendInput`]s.
    ///
    /// # Errors
    ///
    /// Returns [`AppendError::Validation`] if `config` is invalid, or
    /// [`AppendError::ClientClosed`] if [`S2::close`] has already been called.
    pub fn append_session(
        &self,
        config: AppendSessionConfig,
    ) -> Result<AppendSession, AppendError> {
        let scope = self
            .client
            .stream_scope("append_session", &self.name, false);
        config.validate().map_err(|e| scope.validation(e))?;
        self.ensure_open("append_session")?;
        Ok(AppendSession::new(
            self.client.clone(),
            self.name.clone(),
            self.headers.clone(),
            config,
        ))
    }

    /// Create a producer for submitting individual [`AppendRecord`](crate::types::AppendRecord)s.
    ///
    /// # Errors
    ///
    /// Returns [`AppendError::Validation`] if `config` is invalid, or
    /// [`AppendError::ClientClosed`] if [`S2::close`] has already been called.
    pub fn producer(&self, config: ProducerConfig) -> Result<Producer, AppendError> {
        let scope = self.client.stream_scope("producer", &self.name, false);
        config.validate().map_err(|e| scope.validation(e))?;
        self.ensure_open("producer")?;
        Ok(Producer::new(
            self.client.clone(),
            self.name.clone(),
            self.headers.clone(),
            config,
        ))
    }

    /// Create a continuous read session yielding individual
    /// [`SequencedRecord`](crate::types::SequencedRecord)s.
    ///
    /// Accepts a [`ReadInput`] or [`ReadStart`](crate::types::ReadStart).
    /// Reading is on-demand (no session-level read-ahead): opening validates options and sends no
    /// request, and the first request initiates on the first pull. Request errors surface through
    /// iteration.
    ///
    /// Decoded record `body` and header `Bytes` slices may share their backing frame or transport
    /// buffer; see [`SequencedRecord`](crate::types::SequencedRecord) if retaining small records
    /// long-term.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError::Validation`] if `input.count() == Some(0)` or
    /// `input.bytes() == Some(0)`, or [`ReadError::ClientClosed`] if [`S2::close`] has already
    /// been called.
    pub fn read_session(&self, input: impl Into<ReadInput>) -> Result<ReadSession, ReadError> {
        ReadSession::open(
            self.client.clone(),
            self.name.clone(),
            self.headers.clone(),
            input.into(),
        )
    }

    /// Create a continuous read session yielding whole non-empty [`ReadBatch`]es.
    ///
    /// Accepts a [`ReadInput`] or [`ReadStart`](crate::types::ReadStart).
    /// Reading is on-demand (no session-level read-ahead): opening validates options and sends no
    /// request, and the first request initiates on the first pull. Request errors surface through
    /// iteration.
    ///
    /// Decoded record `body` and header `Bytes` slices may share their backing frame or transport
    /// buffer; see [`SequencedRecord`](crate::types::SequencedRecord) if retaining small records
    /// long-term.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError::Validation`] if `input.count() == Some(0)` or
    /// `input.bytes() == Some(0)`, or [`ReadError::ClientClosed`] if [`S2::close`] has already
    /// been called.
    pub fn read_batch_session(
        &self,
        input: impl Into<ReadInput>,
    ) -> Result<ReadBatchSession, ReadError> {
        ReadBatchSession::open(
            self.client.clone(),
            self.name.clone(),
            self.headers.clone(),
            input.into(),
        )
    }
}
