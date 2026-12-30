use std::{
    marker::PhantomData,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use futures_core::Stream;
use http::{
    HeaderMap, HeaderName, HeaderValue, StatusCode, Uri,
    header::{AUTHORIZATION, CONTENT_TYPE},
};
use pin_project_lite::pin_project;
use prost::Message;
use s2_api::v1::stream::{
    ReadEnd, ReadStart,
    proto::{AppendAck, ReadBatch},
    s2s::{ChunkFrameDecoder, CompressionAlgorithm, SessionMessage},
};
use s2_common::{basin::BASIN_HEADER, resources::PROVISION_RESULT_HEADER};
use secrecy::ExposeSecret;
use serde::de::DeserializeOwned;
use tracing::{Instrument, debug, debug_span};

use crate::{
    cancel::CancellationToken,
    client::{self, StreamingResponse, UnaryResponse},
    dial,
    error::{
        AbortedError, AppendError, ClientClosedError, ConnectionLostError, ErrorCode, ErrorContext,
        OpScope, ProtocolError, ReadError, TransportError, ValidationError,
    },
    retry::{RetryBackoff, RetrySleep, apply_retry_after, parse_retry_after_ms_values},
    session::StreamHeaders,
    types::{
        AccessToken, AccessTokenId, AppendRetryPolicy, AppendTimer, BasinName, Compression,
        EnsureOutput, NetworkPolicySelector, RetryConfig, RetryEvent, S2Config, S2Endpoints,
        StreamName, TimingConfig,
    },
};

const CONTENT_TYPE_S2S: HeaderValue = HeaderValue::from_static("s2s/proto");
pub(crate) const APPLICATION_PROTOBUF: HeaderValue =
    HeaderValue::from_static("application/protobuf");
const S2_ATTEMPT: HeaderName = HeaderName::from_static("s2-attempt");
const RETRY_AFTER_MS_HEADER: HeaderName = HeaderName::from_static("retry-after-ms");

fn attempt_header_value(attempt: u32) -> HeaderValue {
    match attempt {
        1 => HeaderValue::from_static("1"),
        2 => HeaderValue::from_static("2"),
        3 => HeaderValue::from_static("3"),
        4 => HeaderValue::from_static("4"),
        5 => HeaderValue::from_static("5"),
        6 => HeaderValue::from_static("6"),
        7 => HeaderValue::from_static("7"),
        8 => HeaderValue::from_static("8"),
        9 => HeaderValue::from_static("9"),
        10 => HeaderValue::from_static("10"),
        n => HeaderValue::from(n),
    }
}

pub(crate) struct S2sFrame<T> {
    pub(crate) msg: T,
    pub(crate) reconnect_advised: bool,
}

pub(crate) struct Streaming<R, E> {
    stream: Pin<Box<dyn Send + Stream<Item = Result<S2sFrame<R>, E>>>>,
    retire_handle: client::RetireHandle,
    chunks_received: Arc<AtomicU64>,
}

impl<R, E> Streaming<R, E> {
    pub(crate) fn retire_connection(&self) {
        self.retire_handle.retire();
    }

    pub(crate) fn chunks_received(&self) -> u64 {
        self.chunks_received.load(Ordering::Relaxed)
    }

    pub(crate) async fn next(&mut self) -> Option<Result<S2sFrame<R>, E>> {
        std::future::poll_fn(|cx| self.stream.as_mut().poll_next(cx)).await
    }

    #[cfg(test)]
    pub(crate) fn from_stream_with_chunks_for_test<S>(
        stream: S,
        chunks_received: Arc<AtomicU64>,
    ) -> Self
    where
        S: Stream<Item = Result<S2sFrame<R>, E>> + Send + 'static,
    {
        Self {
            stream: Box::pin(stream),
            retire_handle: client::RetireHandle::noop(),
            chunks_received,
        }
    }
}

impl<R, E> Stream for Streaming<R, E> {
    type Item = Result<S2sFrame<R>, E>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.stream.as_mut().poll_next(cx)
    }
}

struct S2sDecodeState {
    decoder: ChunkFrameDecoder,
    pending_chunk: Bytes,
}

pin_project! {
    struct S2sDecodeStream<T, E, S> {
        #[pin]
        bytes_stream: S,
        state: Option<S2sDecodeState>,
        client: BaseClient,
        retire_handle: client::RetireHandle,
        chunks_received: Arc<AtomicU64>,
        access_token: Option<String>,
        ctx: ErrorContext,
        _marker: PhantomData<fn() -> (T, E)>,
    }
}

impl<T, E, S> Stream for S2sDecodeStream<T, E, S>
where
    T: Message + Default,
    E: TransportError,
    S: Stream<Item = Result<Bytes, client::HttpError>>,
{
    type Item = Result<S2sFrame<T>, E>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut this = self.project();

        loop {
            let Some(state) = this.state.as_mut() else {
                return Poll::Ready(None);
            };

            if !state.pending_chunk.is_empty() {
                match state.decoder.decode_next(&mut state.pending_chunk) {
                    Ok(Some(msg)) => {
                        let res = this.client.handle_s2s_message::<T, E>(
                            msg,
                            this.retire_handle,
                            this.access_token.as_deref(),
                            this.ctx,
                        );
                        if res.is_err() {
                            *this.state = None;
                        }
                        return Poll::Ready(Some(res));
                    }
                    Ok(None) => {}
                    Err(err) => {
                        *this.state = None;
                        return Poll::Ready(Some(Err(E::from(ProtocolError::new_with_context(
                            format!("s2s frame decode: {err}"),
                            this.ctx.clone(),
                        )))));
                    }
                }
            }

            match this.bytes_stream.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    this.chunks_received.fetch_add(1, Ordering::Relaxed);
                    state.pending_chunk = chunk;
                }
                Poll::Ready(Some(Err(err))) => {
                    *this.state = None;
                    return Poll::Ready(Some(Err(E::from_http(err, this.ctx.clone()))));
                }
                Poll::Ready(None) => {
                    let state = this.state.take().expect("checked above");
                    return match state.decoder.finish() {
                        Ok(()) => Poll::Ready(None),
                        Err(err) => {
                            Poll::Ready(Some(Err(E::from(ConnectionLostError::new_with_context(
                                err.to_string(),
                                this.ctx.clone(),
                            )))))
                        }
                    };
                }
            }
        }
    }
}

struct PercentEncoded<'a>(&'a str);

impl std::fmt::Display for PercentEncoded<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let bytes = self.0.as_bytes();
        let mut flush_from = 0;
        for (i, &b) in bytes.iter().enumerate() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                continue;
            }
            if flush_from < i {
                f.write_str(&self.0[flush_from..i])?;
            }
            write!(f, "%{b:02X}")?;
            flush_from = i + 1;
        }
        if flush_from < bytes.len() {
            f.write_str(&self.0[flush_from..])?;
        }
        Ok(())
    }
}

pub(crate) fn basin_path(name: &BasinName) -> String {
    format!("/v1/basins/{}", PercentEncoded(name))
}

#[cfg(feature = "_hidden")]
pub(crate) fn basin_export_setup_path(name: &BasinName) -> String {
    format!("{}/export/setup", basin_path(name))
}

#[cfg(feature = "_hidden")]
pub(crate) fn basin_exports_path(name: &BasinName) -> String {
    format!("{}/exports", basin_path(name))
}

#[cfg(feature = "_hidden")]
pub(crate) fn basin_export_path(basin: &BasinName, name: &s2_common::export::ExportName) -> String {
    format!("{}/exports/{}", basin_path(basin), PercentEncoded(name))
}

#[cfg(feature = "_hidden")]
pub(crate) fn exports_status_path() -> &'static str {
    "/v1/exports/status"
}

pub(crate) fn stream_path(name: &StreamName) -> String {
    format!("/v1/streams/{}", PercentEncoded(name))
}

pub(crate) fn stream_records_path(name: &StreamName) -> String {
    format!("/v1/streams/{}/records", PercentEncoded(name))
}

pub(crate) fn stream_tail_path(name: &StreamName) -> String {
    format!("/v1/streams/{}/records/tail", PercentEncoded(name))
}

pub(crate) fn token_path(id: &AccessTokenId) -> String {
    format!("/v1/access-tokens/{}", PercentEncoded(id))
}

pub(crate) fn network_policy_path(selector: &NetworkPolicySelector) -> String {
    format!(
        "/v1/network-policies/{}",
        PercentEncoded(&selector.to_string())
    )
}

pub(crate) fn metrics_basin_path(basin: &BasinName) -> String {
    format!("/v1/metrics/{}", PercentEncoded(basin))
}

pub(crate) fn metrics_stream_path(basin: &BasinName, stream: &StreamName) -> String {
    format!(
        "/v1/metrics/{}/{}",
        PercentEncoded(basin),
        PercentEncoded(stream)
    )
}

pub(crate) fn authorization_header(access_token: &str) -> Result<HeaderValue, ValidationError> {
    if access_token.is_empty() {
        return Err(ValidationError::new(
            "invalid access token: must not be empty",
        ));
    }
    let mut header = HeaderValue::try_from(format!("Bearer {access_token}"))
        .map_err(|error| ValidationError::new(format!("invalid access token: {error}")))?;
    header.set_sensitive(true);
    Ok(header)
}

enum Transport {
    Pool(client::Pool),
    #[cfg(all(test, feature = "_hidden"))]
    Mock(Arc<dyn tests::MockTransport>),
}

impl Transport {
    async fn execute_unary(
        &self,
        request: client::Request,
        require_body_before_response: bool,
        on_send: Option<&mut AppendTimer>,
    ) -> Result<UnaryResponse, client::HttpError> {
        match self {
            Self::Pool(pool) => {
                pool.execute_unary_with_timer(request, require_body_before_response, on_send)
                    .await
            }
            #[cfg(all(test, feature = "_hidden"))]
            Self::Mock(mock) => {
                if let Some(timer) = on_send {
                    timer.record_send_at(tokio::time::Instant::now());
                }
                mock.execute_unary(request)
            }
        }
    }

    async fn init_streaming(
        &self,
        request: client::Request,
        bidi: bool,
    ) -> Result<StreamingResponse, client::HttpError> {
        match self {
            Self::Pool(pool) => pool.init_streaming(request, bidi).await,
            #[cfg(all(test, feature = "_hidden"))]
            Self::Mock(mock) => mock.init_streaming(request, bidi),
        }
    }

    fn close(&self) {
        match self {
            Self::Pool(pool) => pool.close(),
            #[cfg(all(test, feature = "_hidden"))]
            Self::Mock(_) => {}
        }
    }
}

#[derive(Clone)]
enum Auth {
    Static(HeaderValue),
    #[cfg(feature = "_hidden")]
    Provider(Arc<dyn crate::types::AccessTokenProvider>),
}

struct BaseClientInner {
    client: Transport,
    shutdown: CancellationToken,
    default_headers: HeaderMap,
    request_timeout: Duration,
    compression: Compression,
}

#[derive(Clone)]
pub(crate) struct BaseClient {
    inner: Arc<BaseClientInner>,
    auth: Auth,
    retry: RetryConfig,
    timing: TimingConfig,
}

impl std::fmt::Debug for BaseClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BaseClient").finish_non_exhaustive()
    }
}

impl BaseClient {
    pub(crate) fn init(config: &S2Config) -> Result<Self, ValidationError> {
        // Validate config and static token BEFORE initializing TLS so invalid configs never get
        // masked by missing TLS providers or native CA errors.
        let (default_headers, auth) = Self::prepare(config)?;
        let shutdown = CancellationToken::new();
        let connection_timeout = config.connection_timeout;
        // `Pool` bounds the full DNS + TCP + TLS + HTTP/2 handshake with
        // `config.connection_timeout`; `dial` only uses `connection_timeout` to pace Happy
        // Eyeballs stagger delays so secondary addresses are still tried under short timeouts.
        if config.endpoints.scheme == http::uri::Scheme::HTTP {
            Ok(Self::from_parts(
                config,
                default_headers,
                auth,
                move |uri| dial::http(uri, connection_timeout),
                shutdown,
            ))
        } else {
            let tls = dial::tls_connector(&config.tls).map_err(|e| {
                ValidationError::new(format!("failed to initialize TLS connector: {e}"))
            })?;
            Ok(Self::from_parts(
                config,
                default_headers,
                auth,
                move |uri| dial::https(tls.clone(), uri, connection_timeout),
                shutdown,
            ))
        }
    }

    #[cfg(feature = "_hidden")]
    pub(crate) fn init_with_connector<F, Fut, Io, E>(
        config: &S2Config,
        connector: F,
    ) -> Result<Self, ValidationError>
    where
        F: Fn(Uri) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<Io, E>> + Send + 'static,
        Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        E: Into<client::BoxError>,
    {
        let (default_headers, auth) = Self::prepare(config)?;
        Ok(Self::from_parts(
            config,
            default_headers,
            auth,
            connector,
            CancellationToken::new(),
        ))
    }

    fn prepare(config: &S2Config) -> Result<(HeaderMap, Auth), ValidationError> {
        let user_agent = config.validate_and_parse_user_agent()?;
        let mut default_headers = config.default_headers.clone();
        // Sanitize caller-supplied default headers before inserting SDK-managed headers so
        // HTTP/1.1 hop-by-hop `Connection: ...` values cannot strip `Authorization`, `s2-basin`,
        // or `Content-Encoding` (`C3`).
        client::strip_connection_headers(&mut default_headers);
        default_headers.remove(AUTHORIZATION);
        default_headers.remove(&BASIN_HEADER);
        let auth = match &config.access_token {
            AccessToken::Static(access_token) => {
                Auth::Static(authorization_header(access_token.expose_secret())?)
            }
            #[cfg(feature = "_hidden")]
            AccessToken::Provider(provider) => Auth::Provider(provider.clone()),
        };
        apply_standard_default_headers(&mut default_headers, user_agent, config.compression);
        Ok((default_headers, auth))
    }

    fn from_parts<F, Fut, Io, E>(
        config: &S2Config,
        default_headers: HeaderMap,
        auth: Auth,
        connector: F,
        shutdown: CancellationToken,
    ) -> Self
    where
        F: Fn(Uri) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<Io, E>> + Send + 'static,
        Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        E: Into<client::BoxError>,
    {
        let pool = client::Pool::new(
            connector,
            config.connection_timeout,
            config.http2,
            config.compression,
            // Give the pool a child token so `S2::close()` cancels both client sessions and pool
            // tasks, while dropping the last client handle (`Pool::drop`) tears down pool tasks
            // without falsely signalling `S2::close()` to a finished session that already
            // released its `BasinClient`.
            shutdown.child_token(),
        );
        Self {
            inner: Arc::new(BaseClientInner {
                client: Transport::Pool(pool),
                shutdown,
                default_headers,
                request_timeout: config.request_timeout,
                compression: config.compression,
            }),
            auth,
            retry: config.retry.clone(),
            timing: config.timing.clone(),
        }
    }

    pub(crate) fn with_retry(
        &self,
        retry: RetryConfig,
        scope: OpScope<'_>,
    ) -> Result<Self, ValidationError> {
        let retry = retry.inherit(&self.retry);
        retry.validate().map_err(|err| scope.validation(err))?;
        Ok(Self {
            retry,
            ..self.clone()
        })
    }

    pub(crate) fn with_timing(&self, timing: TimingConfig) -> Self {
        Self {
            timing: timing.inherit(&self.timing),
            ..self.clone()
        }
    }

    pub(crate) fn with_access_token(
        &self,
        access_token: &str,
        scope: OpScope<'_>,
    ) -> Result<Self, ValidationError> {
        let header = authorization_header(access_token).map_err(|err| scope.validation(err))?;
        Ok(Self {
            auth: Auth::Static(header),
            ..self.clone()
        })
    }

    pub(crate) fn close(&self) {
        // Publish parent cancellation BEFORE evicting/canceling pool connections so active
        // sessions never classify a pool-teardown disconnect as `ConnectionLostError`
        // (`C12`, `A8c`, `R9d`).
        self.inner.shutdown.cancel();
        self.inner.client.close();
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.inner.shutdown.is_cancelled()
    }

    fn shutdown_token(&self) -> CancellationToken {
        self.inner.shutdown.clone()
    }

    pub(crate) fn refreshes_tokens(&self) -> bool {
        match &self.auth {
            Auth::Static(_) => false,
            #[cfg(feature = "_hidden")]
            Auth::Provider(_) => true,
        }
    }

    pub(crate) fn request_timeout(&self) -> Duration {
        self.inner.request_timeout
    }

    pub(crate) fn compression(&self) -> Compression {
        self.inner.compression
    }

    pub(crate) fn retry_config(&self) -> &RetryConfig {
        &self.retry
    }

    pub(crate) fn timing_config(&self) -> &TimingConfig {
        &self.timing
    }

    fn request_builder(&self, builder: client::RequestBuilder) -> client::RequestBuilder {
        let builder = builder
            .timeout(self.inner.request_timeout)
            .headers(&self.inner.default_headers);
        match &self.auth {
            Auth::Static(header) => builder.header(AUTHORIZATION, header.clone()),
            #[cfg(feature = "_hidden")]
            Auth::Provider(_) => builder,
        }
    }

    pub(crate) fn get(&self, uri: Uri) -> client::RequestBuilder {
        self.request_builder(client::RequestBuilder::get(uri))
    }

    pub(crate) fn post(&self, uri: Uri) -> client::RequestBuilder {
        self.request_builder(client::RequestBuilder::post(uri))
    }

    pub(crate) fn patch(&self, uri: Uri) -> client::RequestBuilder {
        self.request_builder(client::RequestBuilder::patch(uri))
    }

    pub(crate) fn put(&self, uri: Uri) -> client::RequestBuilder {
        self.request_builder(client::RequestBuilder::put(uri))
    }

    pub(crate) fn delete(&self, uri: Uri) -> client::RequestBuilder {
        self.request_builder(client::RequestBuilder::delete(uri))
    }

    pub(crate) fn unary<'a>(
        &'a self,
        request: Result<client::Request, client::HttpError>,
        scope: OpScope<'a>,
    ) -> UnaryCall<'a> {
        UnaryCall {
            client: self,
            request,
            scope,
            retry_safety: RetrySafety::All,
            unbounded_retries: false,
            append_timer: None,
        }
    }

    async fn authorize_for_send<E: TransportError>(
        &self,
        request: &mut client::Request,
        make_context: impl Fn() -> ErrorContext,
    ) -> Result<Option<String>, E> {
        if self.refreshes_tokens() {
            tokio::select! {
                biased;
                _ = self.inner.shutdown.cancelled() => {
                    Err(AbortedError::new_with_context("client closed", make_context()).into())
                }
                res = self.authorize::<E>(request, &make_context) => res,
            }
        } else if self.is_closed() {
            Err(AbortedError::new_with_context("client closed", make_context()).into())
        } else {
            Ok(None)
        }
    }

    fn http_err<E: TransportError>(&self, err: client::HttpError, context: ErrorContext) -> E {
        if self.is_closed() {
            AbortedError::new_with_context("client closed", context).into()
        } else {
            E::from_http(err, context)
        }
    }

    async fn init_streaming_authorized<E: TransportError>(
        &self,
        mut request: client::Request,
        bidi: bool,
        context: ErrorContext,
    ) -> Result<(StreamingResponse, Option<String>), E> {
        let access_token = self
            .authorize_for_send::<E>(&mut request, || context.clone())
            .await?;
        let response = self
            .inner
            .client
            .init_streaming(request, bidi)
            .await
            .map_err(|e| self.http_err::<E>(e, context))?;
        Ok((response, access_token))
    }

    async fn send_attempt<E: TransportError>(
        &self,
        mut request: client::Request,
        scope: OpScope<'_>,
        attempts: u32,
        require_body_before_response: bool,
        on_send: Option<&mut AppendTimer>,
    ) -> Result<(UnaryResponse, Option<String>), E> {
        let access_token = self
            .authorize_for_send::<E>(&mut request, || scope.context(attempts))
            .await
            .map_err(|e| e.with_read_only(scope.read_only))?;
        let response = self
            .inner
            .client
            .execute_unary(request, require_body_before_response, on_send)
            .await
            .map_err(|e| {
                self.http_err::<E>(e, scope.context(attempts))
                    .with_read_only(scope.read_only)
            })?;
        Ok((response, access_token))
    }

    async fn authorize<E: TransportError>(
        &self,
        _request: &mut client::Request,
        _make_context: impl FnOnce() -> ErrorContext,
    ) -> Result<Option<String>, E> {
        #[cfg(feature = "_hidden")]
        if let Auth::Provider(provider) = &self.auth {
            let access_token = provider
                .access_token()
                .await
                .map_err(E::from_access_token_provider)?;
            let header = authorization_header(&access_token)
                .map_err(|e| _make_context().format_validation(e))?;
            _request.headers_mut().insert(AUTHORIZATION, header);
            return Ok(Some(access_token));
        }
        Ok(None)
    }

    fn invalidate_access_token(&self, _access_token: Option<&str>) {
        #[cfg(feature = "_hidden")]
        if let (Auth::Provider(provider), Some(access_token)) = (&self.auth, _access_token) {
            provider.invalidate_access_token(access_token);
        }
    }

    fn invalidate_access_token_if_rejected<E: TransportError>(
        &self,
        error: &E,
        access_token: Option<&str>,
    ) {
        if error.is_authentication_error() {
            self.invalidate_access_token(access_token);
        }
    }

    fn decode_s2s_stream<T, E, S>(
        &self,
        bytes_stream: S,
        retire_handle: client::RetireHandle,
        access_token: Option<String>,
        ctx: ErrorContext,
    ) -> Streaming<T, E>
    where
        T: Message + Default + 'static,
        E: TransportError + Send + 'static,
        S: Stream<Item = Result<Bytes, client::HttpError>> + Send + 'static,
    {
        let chunks_received = Arc::new(AtomicU64::new(0));
        let stream = Box::pin(S2sDecodeStream {
            bytes_stream,
            state: Some(S2sDecodeState {
                decoder: ChunkFrameDecoder::new().with_pre_reserve(true),
                pending_chunk: Bytes::new(),
            }),
            client: self.clone(),
            retire_handle: retire_handle.clone(),
            chunks_received: chunks_received.clone(),
            access_token,
            ctx,
            _marker: PhantomData,
        });
        Streaming {
            stream,
            retire_handle,
            chunks_received,
        }
    }

    fn handle_s2s_message<T, E>(
        &self,
        msg: SessionMessage,
        retire_handle: &client::RetireHandle,
        access_token: Option<&str>,
        ctx: &ErrorContext,
    ) -> Result<S2sFrame<T>, E>
    where
        T: Message + Default,
        E: TransportError,
    {
        match msg {
            SessionMessage::Regular(data) => {
                let frame_compression = data.compression();
                if frame_compression != CompressionAlgorithm::None
                    && frame_compression != self.inner.compression.into_api()
                {
                    return Err(E::from(ProtocolError::new_with_context(
                        format!(
                            "unexpected s2s frame compression `{}` for configured compression `{}`",
                            frame_compression.as_str(),
                            self.inner.compression,
                        ),
                        ctx.clone(),
                    )));
                }
                let reconnect_advised = data.reconnect_advised();
                if reconnect_advised {
                    retire_handle.retire();
                }
                let decoded = data.try_into_proto_zero_copy().map_err(|e| {
                    E::from(ProtocolError::new_with_context(
                        format!("protobuf decode: {e}"),
                        ctx.clone(),
                    ))
                })?;
                Ok(S2sFrame {
                    msg: decoded,
                    reconnect_advised,
                })
            }
            SessionMessage::Terminal(terminal) => {
                let error = E::from_terminal_message(terminal, ctx.clone());
                if error.should_retire_connection() {
                    retire_handle.retire();
                }
                self.invalidate_access_token_if_rejected(&error, access_token);
                Err(error)
            }
        }
    }
}

fn apply_standard_default_headers(
    default_headers: &mut HeaderMap,
    user_agent: HeaderValue,
    compression: Compression,
) {
    default_headers.insert(http::header::USER_AGENT, user_agent);
    default_headers.insert(http::header::ACCEPT_ENCODING, compression.accept_encoding());
}

#[derive(Debug, Clone, Copy)]
enum RetrySafety {
    /// Safe to retry any retryable error (reads, idempotent ops, or request-token ops).
    All,
    /// Non-idempotent op without a request token (`T2d`): retry only definite errors.
    DefiniteOnly,
    /// Unary append (`T2c`): obeys `AppendRetryPolicy` and tracks prior uncertainty.
    Append(AppendRetryPolicy),
}

pub(crate) struct UnaryCall<'a> {
    client: &'a BaseClient,
    request: Result<client::Request, client::HttpError>,
    scope: OpScope<'a>,
    retry_safety: RetrySafety,
    unbounded_retries: bool,
    append_timer: Option<&'a mut AppendTimer>,
}

impl<'a> UnaryCall<'a> {
    pub(crate) fn definite_retries_only(mut self) -> Self {
        self.retry_safety = RetrySafety::DefiniteOnly;
        self
    }

    pub(crate) fn append_retry_policy(mut self) -> Self {
        self.retry_safety = RetrySafety::Append(self.client.retry_config().append_retry_policy());
        self
    }

    pub(crate) fn unbounded_retries(mut self) -> Self {
        self.unbounded_retries = true;
        self
    }

    pub(crate) fn with_append_timer(mut self, append_timer: Option<&'a mut AppendTimer>) -> Self {
        self.append_timer = append_timer;
        self
    }

    async fn send_raw<E: TransportError>(self) -> Result<(UnaryResponse, u32), E> {
        let span = debug_span!(
            "unary",
            op = self.scope.operation,
            basin = self.scope.basin.map(AsRef::<str>::as_ref),
            stream = self.scope.stream.map(AsRef::<str>::as_ref),
        );
        self.send_raw_inner::<E>().instrument(span).await
    }

    async fn send_raw_inner<E: TransportError>(mut self) -> Result<(UnaryResponse, u32), E> {
        let request = self.request.map_err(|e| {
            E::from_http(e, self.scope.context(1)).with_read_only(self.scope.read_only)
        })?;
        if self.client.is_closed() {
            return Err(ClientClosedError::new_with_context(self.scope.context(1)).into());
        }

        // Compress the unary request body once before the retry loop so retries clone O(1)
        // `Bytes` without re-compressing.
        let compression = self.client.compression();
        let request = request.compress(compression).map_err(|e| {
            E::from_http(e, self.scope.context(1)).with_read_only(self.scope.read_only)
        })?;

        let mut retry_backoff = if self.unbounded_retries {
            RetryBackoff::unbounded(self.client.retry_config())
        } else {
            RetryBackoff::from_config(self.client.retry_config())
        };
        let mut prior_uncertainty = false;
        let mut request = Some(request);

        loop {
            let attempts = retry_backoff.attempt_number();

            let attempt_request = {
                let mut r = if retry_backoff.is_exhausted() {
                    request.take().expect("request available on final attempt")
                } else {
                    request
                        .as_ref()
                        .expect("request available before final attempt")
                        .clone()
                };
                r.headers_mut()
                    .insert(S2_ATTEMPT, attempt_header_value(attempts));
                r
            };

            if let Some(timer) = self.append_timer.as_deref_mut() {
                timer.start_attempt();
            }
            let require_body_before_response = matches!(self.retry_safety, RetrySafety::Append(_));
            let response = self
                .client
                .send_attempt::<E>(
                    attempt_request,
                    self.scope,
                    attempts,
                    require_body_before_response,
                    self.append_timer.as_deref_mut(),
                )
                .await;

            let (err, retry_after, access_token) = match response {
                Ok((mut resp, access_token)) => {
                    if resp.status().is_success() {
                        // A1: on incremental HTTP/2 transports, reject an early 2xx append
                        // response that arrived before any request body bytes were handed off.
                        if require_body_before_response && !resp.body_sent() {
                            return Err(E::from(ProtocolError::new_with_context(
                                "received append ack before any request body bytes were sent",
                                self.scope.context(attempts),
                            )));
                        }
                        return Ok((resp, attempts));
                    }
                    let retry_after = parse_retry_after_ms(resp.headers());
                    let retire_handle = resp.take_retire_handle();
                    let status = resp.status();
                    let err = E::from_http_response(
                        status,
                        &resp.into_bytes(),
                        self.scope.context(attempts),
                    )
                    .with_read_only(self.scope.read_only);
                    if err.should_retire_connection()
                        && let Some(handle) = retire_handle
                    {
                        handle.retire();
                    }
                    (err, retry_after, access_token)
                }
                Err(err) => (err, None, None),
            };

            self.client
                .invalidate_access_token_if_rejected(&err, access_token.as_deref());
            let is_retryable = err.is_retryable_or_auth_refresh(self.client.refreshes_tokens());

            if is_retryable
                && is_safe_to_retry(&err, self.retry_safety)
                && let Some(backoff) = retry_backoff.next()
            {
                let delay = apply_retry_after(backoff, retry_after);
                debug!(
                    err = %err.log_redacted(),
                    attempt = attempts,
                    ?delay,
                    ?retry_after,
                    retries_remaining = ?retry_backoff.remaining(),
                    "retrying request"
                );
                if matches!(self.retry_safety, RetrySafety::Append(_)) && !err.has_no_side_effects()
                {
                    prior_uncertainty = true;
                }
                let shutdown = self.client.shutdown_token();
                let aborted = if shutdown.is_cancelled() {
                    true
                } else {
                    self.client.retry_config().notify_retry(|| {
                        RetryEvent::from_context(
                            self.scope.context(attempts),
                            attempts,
                            retry_backoff.max_attempts(),
                            delay,
                            err.into_s2_error(),
                        )
                    });
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => true,
                        _ = RetrySleep::new(delay) => false,
                    }
                };
                if aborted {
                    return Err(AbortedError::new_with_context(
                        "client closed",
                        self.scope.context(attempts),
                    )
                    .with_no_side_effects(self.scope.read_only)
                    .into());
                }
            } else {
                debug!(
                    err = %err.log_redacted(),
                    attempt = attempts,
                    is_retryable,
                    retries_exhausted = retry_backoff.is_exhausted(),
                    "not retrying request"
                );
                return Err(err.wrap_if_may_have_been_appended(prior_uncertainty));
            }
        }
    }

    pub(crate) async fn send_json<T: DeserializeOwned>(
        self,
    ) -> Result<T, crate::error::RequestError> {
        self.send_json_as().await
    }

    pub(crate) async fn send_json_with_attempts<T: DeserializeOwned>(
        self,
    ) -> Result<(T, u32), crate::error::RequestError> {
        let scope = self.scope;
        let (response, attempts) = self.send_raw::<crate::error::RequestError>().await?;
        let decoded = response.json::<T>().map_err(|e| {
            crate::error::RequestError::from_http(e, scope.context(attempts))
                .with_read_only(scope.read_only)
        })?;
        Ok((decoded, attempts))
    }

    pub(crate) async fn send_json_as<T: DeserializeOwned, E: TransportError>(self) -> Result<T, E> {
        let scope = self.scope;
        let (response, attempts) = self.send_raw::<E>().await?;
        response
            .json::<T>()
            .map_err(|e| E::from_http(e, scope.context(attempts)).with_read_only(scope.read_only))
    }

    pub(crate) async fn send_proto<T: Message + Default, E: TransportError>(
        self,
    ) -> Result<(T, u32), E> {
        let scope = self.scope;
        let (response, attempts) = self.send_raw::<E>().await?;
        let decoded = T::decode(response.into_bytes()).map_err(|e| {
            E::from(
                ProtocolError::new_with_context(
                    format!("protobuf decode: {e}"),
                    scope.context(attempts),
                )
                .with_no_side_effects(scope.read_only),
            )
        })?;
        Ok((decoded, attempts))
    }

    pub(crate) async fn send_ensure<T: DeserializeOwned>(
        self,
    ) -> Result<EnsureOutput<T>, crate::error::RequestError> {
        let scope = self.scope;
        let (response, attempts) = self.send_raw::<crate::error::RequestError>().await?;
        let status = response.status();
        let header_value = response
            .headers()
            .get(&PROVISION_RESULT_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let info = response.json::<T>().map_err(|e| {
            crate::error::RequestError::from_http(e, scope.context(attempts))
                .with_read_only(scope.read_only)
        })?;
        Ok(ensure_output_from_parts(
            status,
            header_value.as_deref(),
            info,
        ))
    }

    pub(crate) async fn send_delete(
        self,
        ignore_not_found: ErrorCode,
    ) -> Result<(), crate::error::RequestError> {
        match self.send_raw::<crate::error::RequestError>().await {
            Ok(_) => Ok(()),
            Err(err) if err.has_error_code(ignore_not_found) => Ok(()),
            Err(err) => Err(err),
        }
    }

    #[cfg(feature = "_hidden")]
    pub(crate) async fn send_empty(self) -> Result<(), crate::error::RequestError> {
        self.send_raw::<crate::error::RequestError>()
            .await
            .map(|_| ())
    }
}

fn is_safe_to_retry<E: TransportError>(err: &E, safety: RetrySafety) -> bool {
    match safety {
        RetrySafety::All | RetrySafety::Append(AppendRetryPolicy::All) => true,
        // T2d / T2b: retry non-idempotent ops without a request token and `NoSideEffects` appends
        // only after a definite error (pre-send `ConnectionLost` is already classified definite).
        RetrySafety::DefiniteOnly | RetrySafety::Append(AppendRetryPolicy::NoSideEffects) => {
            err.has_no_side_effects()
        }
    }
}

#[derive(Clone)]
pub(crate) struct BasinClient {
    pub(crate) name: BasinName,
    base: BaseClient,
    base_url: Uri,
    account_base_url: Uri,
    basin_header: Option<HeaderValue>,
}

impl std::fmt::Debug for BasinClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BasinClient")
            .field("name", &self.name)
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

impl BasinClient {
    pub(crate) fn init(
        name: BasinName,
        endpoints: &S2Endpoints,
        account_base_url: Uri,
        base: BaseClient,
    ) -> Self {
        let base_url = endpoints
            .basin_origin(&name)
            .parse()
            .expect("valid basin URI");
        let basin_header = endpoints
            .uses_basin_header()
            .then(|| HeaderValue::from_str(&name).expect("valid basin header value"));
        Self {
            name,
            base,
            base_url,
            account_base_url,
            basin_header,
        }
    }

    pub(crate) fn base(&self) -> &BaseClient {
        &self.base
    }

    pub(crate) fn base_url(&self) -> &Uri {
        &self.base_url
    }

    pub(crate) fn account_get(&self, path: impl AsRef<str>) -> client::RequestBuilder {
        self.base
            .get(client::uri_with_path(&self.account_base_url, path))
    }

    pub(crate) fn with_retry(
        &self,
        retry: RetryConfig,
        op: &'static str,
        stream: Option<&StreamName>,
    ) -> Result<Self, ValidationError> {
        let scope = match stream {
            Some(stream) => OpScope::stream(op, &self.name, stream, true),
            None => OpScope::basin(op, &self.name, true),
        };
        let base = self.base.with_retry(retry, scope)?;
        Ok(Self {
            base,
            ..self.clone()
        })
    }

    pub(crate) fn with_timing(&self, timing: TimingConfig) -> Self {
        Self {
            base: self.base.with_timing(timing),
            ..self.clone()
        }
    }

    pub(crate) fn with_access_token(
        &self,
        access_token: &str,
        op: &'static str,
        stream: Option<&StreamName>,
    ) -> Result<Self, ValidationError> {
        let scope = match stream {
            Some(stream) => OpScope::stream(op, &self.name, stream, true),
            None => OpScope::basin(op, &self.name, true),
        };
        let base = self.base.with_access_token(access_token, scope)?;
        Ok(Self {
            base,
            ..self.clone()
        })
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.base.is_closed()
    }

    pub(crate) fn shutdown_token(&self) -> CancellationToken {
        self.base.shutdown_token()
    }

    pub(crate) fn uri(&self, path: impl AsRef<str>) -> Uri {
        client::uri_with_path(&self.base_url, path)
    }

    pub(crate) fn get(&self, path: impl AsRef<str>) -> client::RequestBuilder {
        self.base.get(self.uri(path))
    }

    pub(crate) fn post(&self, path: impl AsRef<str>) -> client::RequestBuilder {
        self.base.post(self.uri(path))
    }

    pub(crate) fn put(&self, path: impl AsRef<str>) -> client::RequestBuilder {
        self.base.put(self.uri(path))
    }

    pub(crate) fn patch(&self, path: impl AsRef<str>) -> client::RequestBuilder {
        self.base.patch(self.uri(path))
    }

    pub(crate) fn delete(&self, path: impl AsRef<str>) -> client::RequestBuilder {
        self.base.delete(self.uri(path))
    }

    pub(crate) fn basin_scope(&self, op: &'static str, read_only: bool) -> OpScope<'_> {
        OpScope::basin(op, &self.name, read_only)
    }

    pub(crate) fn stream_scope<'a>(
        &'a self,
        op: &'static str,
        stream: &'a StreamName,
        read_only: bool,
    ) -> OpScope<'a> {
        OpScope::stream(op, &self.name, stream, read_only)
    }

    fn apply_basin_header(&self, request: &mut client::Request) {
        if let Some(ref header) = self.basin_header {
            request
                .headers_mut()
                .insert(BASIN_HEADER.clone(), header.clone());
        }
    }

    pub(crate) fn unary<'a>(
        &'a self,
        request: Result<client::Request, client::HttpError>,
        scope: OpScope<'a>,
    ) -> UnaryCall<'a> {
        let request = request.map(|mut req| {
            self.apply_basin_header(&mut req);
            req
        });
        self.base.unary(request, scope)
    }

    async fn init_s2s_response<E>(
        &self,
        builder: client::RequestBuilder,
        bidi: bool,
        headers: &StreamHeaders,
        attempt: u32,
        ctx: ErrorContext,
    ) -> Result<(client::StreamingResponse, Option<String>), SessionOpenError<E>>
    where
        E: TransportError + Send + 'static,
    {
        let mut request = builder
            .header(CONTENT_TYPE, CONTENT_TYPE_S2S)
            .header(S2_ATTEMPT, attempt_header_value(attempt))
            .build()
            .map_err(|e| SessionOpenError::without_retry_after(E::from_http(e, ctx.clone())))?;
        self.apply_basin_header(&mut request);
        headers.apply(&mut request);

        let (response, access_token) = self
            .base
            .init_streaming_authorized::<E>(request, bidi, ctx.clone())
            .await
            .map_err(SessionOpenError::without_retry_after)?;

        if !response.status().is_success() {
            let status = response.status();
            let retry_after = parse_retry_after_ms(response.headers());
            let (bytes, retire_handle) = response.into_bytes_with_retire_handle().await;
            let error = E::from_http_response(status, &bytes, ctx);
            if error.should_retire_connection() {
                retire_handle.retire();
            }
            self.base
                .invalidate_access_token_if_rejected(&error, access_token.as_deref());
            return Err(SessionOpenError { error, retry_after });
        }
        if response.status() != StatusCode::OK {
            return Err(SessionOpenError::without_retry_after(
                ProtocolError::new_with_context(
                    format!(
                        "expected 200 OK for s2s session handshake, got {}",
                        response.status().as_u16()
                    ),
                    ctx,
                )
                .into(),
            ));
        }

        Ok((response, access_token))
    }

    pub(crate) async fn append_session(
        &self,
        op: &'static str,
        name: &StreamName,
        headers: &StreamHeaders,
        attempt: u32,
    ) -> Result<
        (Streaming<AppendAck, AppendError>, client::H2SendStream),
        SessionOpenError<AppendError>,
    > {
        // Keep attempts at 1 here; the session task owns retry accounting across budget resets
        // (`T5a`) and attaches the real attempt count when settling an error (`E7`).
        let ctx = self.stream_scope(op, name, false).context(1);
        let builder = self.post(stream_records_path(name));
        let (response, access_token) = self
            .init_s2s_response::<AppendError>(builder, true, headers, attempt, ctx.clone())
            .await?;
        let (bytes_stream, send_stream, retire_handle) = response.into_bidi_stream();
        let streaming = self
            .base
            .decode_s2s_stream(bytes_stream, retire_handle, access_token, ctx);
        Ok((streaming, send_stream))
    }

    pub(crate) async fn read_session(
        &self,
        op: &'static str,
        name: &StreamName,
        start: ReadStart,
        end: ReadEnd,
        headers: &StreamHeaders,
        attempt: u32,
    ) -> Result<Streaming<ReadBatch, ReadError>, SessionOpenError<ReadError>> {
        let ctx = self.stream_scope(op, name, true).context(1);
        let builder = self
            .get(stream_records_path(name))
            .query(&start)
            .query(&end);
        let (response, access_token) = self
            .init_s2s_response::<ReadError>(builder, false, headers, attempt, ctx.clone())
            .await?;
        let (bytes_stream, retire_handle) = response.into_stream();
        Ok(self
            .base
            .decode_s2s_stream(bytes_stream, retire_handle, access_token, ctx))
    }
}

/// Error returned when opening an S2S streaming session fails before the `200 OK` handshake
/// completes, carrying any parsed `retry-after-ms` floor from a non-2xx HTTP response (`T3`).
pub(crate) struct SessionOpenError<E> {
    pub(crate) error: E,
    pub(crate) retry_after: Option<Duration>,
}

impl<E> SessionOpenError<E> {
    fn without_retry_after(error: E) -> Self {
        Self {
            error,
            retry_after: None,
        }
    }
}

fn parse_retry_after_ms(headers: &HeaderMap) -> Option<Duration> {
    let mut iter = headers.get_all(&RETRY_AFTER_MS_HEADER).iter();
    let first = iter.next()?;
    let first_str = match first.to_str() {
        Ok(s) => s,
        Err(err) => {
            debug!(%err, "ignoring non-ASCII {RETRY_AFTER_MS_HEADER} header");
            return None;
        }
    };
    let pair;
    let values: &[&str] = match iter.next() {
        None => std::slice::from_ref(&first_str),
        Some(second) => {
            pair = [first_str, second.to_str().unwrap_or("")];
            &pair
        }
    };
    let parsed = parse_retry_after_ms_values(values);
    if parsed.is_none() {
        debug!(
            count = values.len(),
            "ignoring malformed or repeated {RETRY_AFTER_MS_HEADER} header"
        );
    }
    parsed
}

fn ensure_output_from_parts<T>(
    status: StatusCode,
    header_value: Option<&str>,
    info: T,
) -> EnsureOutput<T> {
    match header_value {
        Some("created") => EnsureOutput::Created(info),
        Some("noop") => EnsureOutput::Noop(info),
        Some("updated") => EnsureOutput::Updated(info),
        _ if status == StatusCode::CREATED => EnsureOutput::Created(info),
        _ => EnsureOutput::Updated(info),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[cfg(feature = "_hidden")]
    use std::sync::{Mutex, atomic::AtomicBool};

    #[cfg(feature = "_hidden")]
    use async_trait::async_trait;

    use super::*;
    #[cfg(any(
        feature = "_hidden",
        feature = "rustls-aws-lc-rs",
        feature = "rustls-ring"
    ))]
    use crate::error::RequestError;
    use crate::error::{AppendError, ServerError};

    #[cfg(feature = "_hidden")]
    pub(super) trait MockTransport: Send + Sync {
        fn execute_unary(
            &self,
            request: client::Request,
        ) -> Result<UnaryResponse, client::HttpError>;

        fn init_streaming(
            &self,
            _request: client::Request,
            _bidi: bool,
        ) -> Result<StreamingResponse, client::HttpError> {
            unreachable!("unary test does not initialize a stream")
        }
    }

    #[cfg(feature = "_hidden")]
    #[derive(Default)]
    struct HeaderCapture {
        unary: Mutex<Vec<HeaderMap>>,
        streaming: Mutex<Vec<HeaderMap>>,
    }

    #[cfg(feature = "_hidden")]
    impl MockTransport for HeaderCapture {
        fn execute_unary(
            &self,
            mut request: client::Request,
        ) -> Result<UnaryResponse, client::HttpError> {
            let mut headers = self.unary.lock().unwrap();
            headers.push(request.headers_mut().clone());
            // Exercise a real retry through UnaryCall::send_raw.
            Ok(if headers.len() == 1 {
                UnaryResponse::new_for_test(
                    StatusCode::SERVICE_UNAVAILABLE,
                    br#"{"code":"unavailable","message":"retry"}"#.to_vec(),
                )
            } else {
                UnaryResponse::new_for_test(
                    StatusCode::OK,
                    br#"{"basins":[],"streams":[],"has_more":false}"#.to_vec(),
                )
            })
        }

        fn init_streaming(
            &self,
            mut request: client::Request,
            _bidi: bool,
        ) -> Result<StreamingResponse, client::HttpError> {
            self.streaming
                .lock()
                .unwrap()
                .push(request.headers_mut().clone());
            // Capturing initiation is sufficient: do not construct a response body.
            Err(client::HttpError::Timeout)
        }
    }

    #[cfg(feature = "_hidden")]
    fn base_with_mock(
        config: &S2Config,
        mock: Arc<dyn MockTransport>,
        retry: RetryConfig,
    ) -> BaseClient {
        let (default_headers, auth) = BaseClient::prepare(config).unwrap();
        BaseClient {
            inner: Arc::new(BaseClientInner {
                client: Transport::Mock(mock),
                shutdown: CancellationToken::new(),
                default_headers,
                request_timeout: config.request_timeout,
                compression: config.compression,
            }),
            auth,
            retry,
            timing: TimingConfig::new(),
        }
    }

    #[cfg(feature = "_hidden")]
    #[tokio::test]
    async fn default_headers_reach_account_basin_streaming_and_retry_requests() {
        let mut session = HeaderValue::from_static("session-1");
        session.set_sensitive(true);
        let headers = HeaderMap::from_iter([
            (
                http::header::HeaderName::from_static("x-origin-session"),
                session,
            ),
            (
                AUTHORIZATION,
                HeaderValue::from_static("Bearer wrong-token"),
            ),
            (
                http::header::USER_AGENT,
                HeaderValue::from_static("wrong-agent"),
            ),
            (
                http::header::ACCEPT_ENCODING,
                HeaderValue::from_static("wrong-encoding"),
            ),
            (
                BASIN_HEADER.clone(),
                HeaderValue::from_static("wrong-basin"),
            ),
        ]);
        let config = S2Config::new("actual-token")
            .with_endpoints(crate::types::S2Endpoints::single("http://example.test").unwrap())
            .with_compression(Compression::None)
            .with_default_headers(headers);
        let executor = Arc::new(HeaderCapture::default());
        let retry = RetryConfig::new()
            .with_min_base_delay(Duration::ZERO)
            .with_max_base_delay(Duration::ZERO)
            .with_max_attempts(2);
        let base = base_with_mock(&config, executor.clone(), retry);

        let account_uri: Uri = "http://example.test/v1/basins".parse().unwrap();
        let _: s2_api::v1::basin::ListBasinsResponse = base
            .unary(
                base.get(account_uri).build(),
                OpScope::account("list_basins", true),
            )
            .send_json()
            .await
            .unwrap();

        let account_base_url = config.endpoints.account_endpoint().parse().unwrap();
        let basin = BasinClient::init(
            "test-basin".parse().unwrap(),
            &config.endpoints,
            account_base_url,
            base,
        );
        let _: s2_api::v1::stream::ListStreamsResponse = basin
            .unary(
                basin.get("v1/streams").build(),
                OpScope::basin("list_streams", &basin.name, true),
            )
            .send_json()
            .await
            .unwrap();

        let stream = "test-stream".parse().unwrap();
        let stream_headers = StreamHeaders::default();
        assert!(
            basin
                .read_session(
                    "read_session",
                    &stream,
                    ReadStart {
                        seq_num: None,
                        timestamp: None,
                        tail_offset: None,
                        clamp: None,
                    },
                    ReadEnd {
                        count: None,
                        bytes: None,
                        until: None,
                        wait: None,
                    },
                    &stream_headers,
                    1,
                )
                .await
                .is_err()
        );
        assert!(
            basin
                .append_session("append_session", &stream, &stream_headers, 1)
                .await
                .is_err()
        );

        let unary = executor.unary.lock().unwrap();
        let streaming = executor.streaming.lock().unwrap();
        assert_eq!(unary.len(), 3); // account, account retry, basin
        assert_eq!(streaming.len(), 2); // read and append
        assert_eq!(unary[0][S2_ATTEMPT], "1");
        assert_eq!(unary[1][S2_ATTEMPT], "2");
        assert_eq!(unary[2][S2_ATTEMPT], "1");
        assert_eq!(streaming[0][S2_ATTEMPT], "1");
        assert_eq!(streaming[1][S2_ATTEMPT], "1");
        for headers in unary.iter().chain(streaming.iter()) {
            assert_eq!(headers["x-origin-session"], "session-1");
            assert!(headers["x-origin-session"].is_sensitive());
            assert_eq!(headers[AUTHORIZATION], "Bearer actual-token");
            assert!(headers[AUTHORIZATION].is_sensitive());
            assert_eq!(headers[http::header::USER_AGENT], &*config.user_agent);
            assert_eq!(headers[http::header::ACCEPT_ENCODING], "identity");
            assert!(!headers.contains_key(http::header::CONTENT_ENCODING));
        }
        assert!(!unary[0].contains_key(&BASIN_HEADER));
        assert!(!unary[1].contains_key(&BASIN_HEADER));
        assert_eq!(unary[2][&BASIN_HEADER], "test-basin");
        for headers in streaming.iter() {
            assert_eq!(headers[&BASIN_HEADER], "test-basin");
            assert_eq!(headers[CONTENT_TYPE], CONTENT_TYPE_S2S);
        }
    }

    #[cfg(feature = "_hidden")]
    #[test]
    fn default_accept_encoding_respects_configured_compression() {
        let cases: Vec<(Compression, Option<&str>, &str)> = vec![
            (Compression::None, None, "identity"),
            #[cfg(feature = "gzip")]
            (Compression::Gzip, Some("gzip"), "gzip"),
            #[cfg(feature = "zstd")]
            (Compression::Zstd, Some("zstd"), "zstd"),
        ];

        for (compression, content_encoding, accept_encoding) in cases {
            let config = S2Config::new("token")
                .with_compression(compression)
                .with_default_headers(HeaderMap::from_iter([(
                    http::header::ACCEPT_ENCODING,
                    HeaderValue::from_static("gzip, zstd"),
                )]));
            let client = BaseClient::init_with_connector(&config, |uri| {
                dial::http(uri, Duration::from_secs(3))
            })
            .unwrap();
            // Below 1 KiB stays uncompressed (`Content-Encoding` omitted) while `Accept-Encoding`
            // still advertises only the configured encoding (`C6`).
            let mut small = client
                .post("http://example.test/v1/basins".parse().unwrap())
                .json(&serde_json::json!({"name": "test-basin"}))
                .build()
                .unwrap()
                .compress(client.compression())
                .unwrap();
            assert_eq!(
                small.headers_mut().get(http::header::CONTENT_ENCODING),
                None
            );
            assert_eq!(
                small.headers_mut()[http::header::ACCEPT_ENCODING],
                accept_encoding
            );

            let mut large = client
                .post("http://example.test/v1/basins".parse().unwrap())
                .json(&serde_json::json!({"name": "a".repeat(2048)}))
                .build()
                .unwrap()
                .compress(client.compression())
                .unwrap();
            let headers = large.headers_mut();
            assert_eq!(
                headers
                    .get(http::header::CONTENT_ENCODING)
                    .map(|value| value.to_str().unwrap()),
                content_encoding
            );
            assert_eq!(headers[http::header::ACCEPT_ENCODING], accept_encoding);
        }
    }

    #[cfg(feature = "_hidden")]
    #[derive(Debug)]
    struct RotatingTokenProvider {
        generation: AtomicUsize,
    }

    #[cfg(feature = "_hidden")]
    #[async_trait]
    impl crate::types::AccessTokenProvider for RotatingTokenProvider {
        async fn access_token(&self) -> Result<String, crate::types::AccessTokenProviderError> {
            let generation = self.generation.fetch_add(1, Ordering::Relaxed);
            Ok(format!("token-{generation}"))
        }
    }

    #[cfg(feature = "_hidden")]
    #[derive(Debug)]
    struct RejectAwareTokenProvider {
        invalidated: AtomicBool,
        rejected: Mutex<Vec<String>>,
    }

    #[cfg(feature = "_hidden")]
    #[async_trait]
    impl crate::types::AccessTokenProvider for RejectAwareTokenProvider {
        async fn access_token(&self) -> Result<String, crate::types::AccessTokenProviderError> {
            Ok(if self.invalidated.load(Ordering::Acquire) {
                "new-token"
            } else {
                "old-token"
            }
            .to_owned())
        }

        fn invalidate_access_token(&self, rejected_access_token: &str) {
            self.rejected
                .lock()
                .expect("rejected token mutex poisoned")
                .push(rejected_access_token.to_owned());
            self.invalidated.store(true, Ordering::Release);
        }
    }

    #[cfg(feature = "_hidden")]
    #[derive(Debug, Default)]
    struct RejectOldTokenExecutor {
        authorization_headers: Mutex<Vec<String>>,
    }

    #[cfg(feature = "_hidden")]
    impl MockTransport for RejectOldTokenExecutor {
        fn execute_unary(
            &self,
            mut request: client::Request,
        ) -> Result<UnaryResponse, client::HttpError> {
            let authorization = request
                .headers_mut()
                .get(AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            self.authorization_headers
                .lock()
                .expect("authorization header mutex poisoned")
                .push(authorization.clone());

            if authorization == "Bearer old-token" {
                Ok(UnaryResponse::new_for_test(
                    StatusCode::UNAUTHORIZED,
                    br#"{"code":"authn","message":"rejected"}"#.to_vec(),
                ))
            } else {
                Ok(UnaryResponse::new_for_test(StatusCode::OK, "ok"))
            }
        }
    }

    fn append_server_error(status: StatusCode, code: &str) -> AppendError {
        AppendError::Server(ServerError::new(status, "test").with_code(code))
    }

    #[test]
    fn safe_to_retry_matrix() {
        let indefinite = append_server_error(StatusCode::INTERNAL_SERVER_ERROR, "internal");
        let definite = append_server_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");

        assert!(is_safe_to_retry(&indefinite, RetrySafety::All));
        assert!(is_safe_to_retry(
            &indefinite,
            RetrySafety::Append(AppendRetryPolicy::All),
        ));
        assert!(!is_safe_to_retry(
            &indefinite,
            RetrySafety::Append(AppendRetryPolicy::NoSideEffects),
        ));
        assert!(!is_safe_to_retry(&indefinite, RetrySafety::DefiniteOnly));

        assert!(is_safe_to_retry(
            &definite,
            RetrySafety::Append(AppendRetryPolicy::NoSideEffects),
        ));
        assert!(is_safe_to_retry(&definite, RetrySafety::DefiniteOnly));
    }

    #[cfg(feature = "_hidden")]
    #[tokio::test]
    async fn dynamic_access_token_is_loaded_for_each_attempt_and_marked_sensitive() {
        let config = S2Config::new("unused")
            .with_default_headers(HeaderMap::from_iter([(
                AUTHORIZATION,
                HeaderValue::from_static("Bearer wrong-token"),
            )]))
            .with_access_token_provider(RotatingTokenProvider {
                generation: AtomicUsize::new(1),
            });
        let client =
            BaseClient::init_with_connector(&config, |uri| dial::http(uri, Duration::from_secs(3)))
                .unwrap();
        let uri = "http://example.test/v1/basins".parse().unwrap();
        let mut request = client.get(uri).build().unwrap();
        assert!(request.headers_mut().get(AUTHORIZATION).is_none());

        client
            .authorize::<RequestError>(&mut request, ErrorContext::default)
            .await
            .unwrap();
        let first = request.headers_mut().get(AUTHORIZATION).unwrap();
        assert_eq!(first, "Bearer token-1");
        assert!(first.is_sensitive());

        client
            .authorize::<RequestError>(&mut request, ErrorContext::default)
            .await
            .unwrap();
        let second = request.headers_mut().get(AUTHORIZATION).unwrap();
        assert_eq!(second, "Bearer token-2");
        assert!(second.is_sensitive());

        // Deriving with a static token switches auth to static without calling the provider.
        let derived = client
            .with_access_token(
                "static-override",
                OpScope::account("with_access_token", true),
            )
            .unwrap();
        assert!(!derived.refreshes_tokens());
        let mut derived_req = derived
            .get("http://example.test/v1/basins".parse().unwrap())
            .build()
            .unwrap();
        let used = derived
            .authorize::<RequestError>(&mut derived_req, ErrorContext::default)
            .await
            .unwrap();
        assert!(used.is_none());
        let hdr = derived_req.headers_mut().get(AUTHORIZATION).unwrap();
        assert_eq!(hdr, "Bearer static-override");
        assert!(hdr.is_sensitive());

        // Parent still uses its provider (generation advances to 3, proving derived didn't call
        // it).
        let mut parent_req = client
            .get("http://example.test/v1/basins".parse().unwrap())
            .build()
            .unwrap();
        client
            .authorize::<RequestError>(&mut parent_req, ErrorContext::default)
            .await
            .unwrap();
        assert_eq!(
            parent_req.headers_mut().get(AUTHORIZATION).unwrap(),
            "Bearer token-3"
        );
    }

    #[cfg(feature = "_hidden")]
    #[tokio::test]
    async fn rejected_token_is_invalidated_and_replaced_on_unary_retry() {
        let provider = Arc::new(RejectAwareTokenProvider {
            invalidated: AtomicBool::new(false),
            rejected: Mutex::new(Vec::new()),
        });
        let executor = Arc::new(RejectOldTokenExecutor::default());
        let retry = RetryConfig::new()
            .with_min_base_delay(Duration::ZERO)
            .with_max_base_delay(Duration::ZERO)
            .with_max_attempts(2);
        let client = BaseClient {
            inner: Arc::new(BaseClientInner {
                client: Transport::Mock(executor.clone()),
                shutdown: CancellationToken::new(),
                default_headers: HeaderMap::new(),
                request_timeout: Duration::from_secs(1),
                compression: Compression::None,
            }),
            auth: Auth::Provider(provider.clone()),
            retry,
            timing: TimingConfig::new(),
        };
        let request = client
            .get("http://example.test/v1/basins".parse().unwrap())
            .build();

        let (response, _) = client
            .unary(request, OpScope::account("list_basins", true))
            .send_raw::<RequestError>()
            .await
            .unwrap();

        assert_eq!(response.into_bytes(), bytes::Bytes::from_static(b"ok"));
        assert_eq!(
            executor
                .authorization_headers
                .lock()
                .expect("authorization header mutex poisoned")
                .as_slice(),
            ["Bearer old-token", "Bearer new-token"]
        );
        assert_eq!(
            provider
                .rejected
                .lock()
                .expect("rejected token mutex poisoned")
                .as_slice(),
            ["old-token"]
        );
    }

    #[cfg(feature = "_hidden")]
    #[test]
    fn transient_provider_failures_are_retryable_without_side_effects() {
        let transient = RequestError::AccessTokenProvider(
            crate::types::AccessTokenProviderError::transient("temporarily unavailable"),
        );
        assert!(transient.is_retryable());
        assert!(transient.has_no_side_effects());

        let permanent = RequestError::AccessTokenProvider(
            crate::types::AccessTokenProviderError::permanent("login required"),
        );
        assert!(!permanent.is_retryable());
        assert!(permanent.has_no_side_effects());
    }

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    #[tokio::test]
    async fn dns_errors_are_classified_as_connect() {
        let config = S2Config::new("test-token".to_owned())
            .with_endpoints(
                crate::types::S2Endpoints::single("https://no-such-basin.invalid").unwrap(),
            )
            // Skip native root CA loading so the test works in sandboxed
            // CI environments without keychain access.
            .with_tls(crate::types::TlsConfig::new().with_insecure_skip_cert_verification(true));
        let client = BaseClient::init(&config).expect("client init");
        let url = "https://no-such-basin.invalid/v1/streams"
            .parse::<Uri>()
            .unwrap();
        let err: RequestError = match client
            .unary(
                client.get(url).build(),
                OpScope::account("list_streams", true),
            )
            .send_raw::<RequestError>()
            .await
        {
            Err(e) => e,
            Ok(_) => panic!("should fail with DNS error"),
        };
        assert!(
            matches!(&err, RequestError::Connect(c) if c.message.contains("dns")),
            "expected a connect error with dns cause, got: {err}"
        );
    }

    // spec: r1 C9
    #[test]
    fn percent_encoded_encodes_non_unreserved_bytes() {
        assert_eq!(PercentEncoded("").to_string(), "");
        assert_eq!(PercentEncoded("azAZ09-_.~").to_string(), "azAZ09-_.~");
        assert_eq!(
            PercentEncoded("a/b?c#d%e+f g").to_string(),
            "a%2Fb%3Fc%23d%25e%2Bf%20g"
        );
        assert_eq!(
            PercentEncoded("café/🚀").to_string(),
            "caf%C3%A9%2F%F0%9F%9A%80"
        );
    }

    // spec: r1 T3, L2
    #[test]
    fn parse_retry_after_ms_handles_header_map_edge_cases() {
        let headers = HeaderMap::new();
        assert_eq!(parse_retry_after_ms(&headers), None);

        for (raw, expected) in [
            (" \t250\t ", Some(Duration::from_millis(250))),
            ("100 ", Some(Duration::from_millis(100))),
            (" 100", Some(Duration::from_millis(100))),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(&RETRY_AFTER_MS_HEADER, HeaderValue::from_str(raw).unwrap());
            assert_eq!(parse_retry_after_ms(&headers), expected, "raw={raw:?}");
        }

        // Bytes rejected by `HeaderValue::to_str` (non-ASCII UTF-8 such as NBSP, and invalid
        // UTF-8) are ignored.
        for raw_bytes in [b"\xc2\xa0250".as_slice(), b"\xff".as_slice()] {
            let mut headers = HeaderMap::new();
            headers.insert(
                &RETRY_AFTER_MS_HEADER,
                HeaderValue::from_bytes(raw_bytes).unwrap(),
            );
            assert_eq!(parse_retry_after_ms(&headers), None);
        }

        // Repeated headers are ignored even when paired with non-ASCII or invalid-UTF-8 bytes.
        for pair in [
            (b"100".as_slice(), b"200".as_slice()),
            (b"\xff".as_slice(), b"100".as_slice()),
            (b"100".as_slice(), b"\xff".as_slice()),
        ] {
            let mut headers = HeaderMap::new();
            headers.append(
                &RETRY_AFTER_MS_HEADER,
                HeaderValue::from_bytes(pair.0).unwrap(),
            );
            headers.append(
                &RETRY_AFTER_MS_HEADER,
                HeaderValue::from_bytes(pair.1).unwrap(),
            );
            assert_eq!(parse_retry_after_ms(&headers), None, "pair={pair:?}");
        }
    }

    // spec: r1 T3
    #[cfg(feature = "_hidden")]
    #[tokio::test(start_paused = true)]
    async fn retry_after_ms_caps_at_60s_without_capping_backoff() {
        struct RetryAfterExecutor {
            headers: Vec<&'static str>,
            attempt_times: Mutex<Vec<tokio::time::Instant>>,
        }

        impl MockTransport for RetryAfterExecutor {
            fn execute_unary(
                &self,
                _request: client::Request,
            ) -> Result<UnaryResponse, client::HttpError> {
                let idx = {
                    let mut times = self.attempt_times.lock().unwrap();
                    times.push(tokio::time::Instant::now());
                    times.len() - 1
                };
                if let Some(&header_val) = self.headers.get(idx) {
                    Ok(UnaryResponse::new_for_test(
                        StatusCode::TOO_MANY_REQUESTS,
                        br#"{"code":"rate_limited","message":"slow down"}"#.to_vec(),
                    )
                    .with_header(RETRY_AFTER_MS_HEADER, HeaderValue::from_static(header_val)))
                } else {
                    Ok(UnaryResponse::new_for_test(
                        StatusCode::OK,
                        br#"{"basins":[],"has_more":false}"#.to_vec(),
                    ))
                }
            }
        }

        let config = S2Config::new("token")
            .with_endpoints(crate::types::S2Endpoints::single("http://example.test").unwrap());
        let account_uri: Uri = "http://example.test/v1/basins".parse().unwrap();

        // 1. retry-after-ms above 60 s (120 s) and overflowing u64 both saturate at exactly 60 s
        //    (uncapped by max_base_delay = 10 ms), and surrounding ASCII spaces/tabs are trimmed.
        let cap_exec = Arc::new(RetryAfterExecutor {
            headers: vec!["120000", "999999999999999999999999999999", " \t250\t "],
            attempt_times: Mutex::new(Vec::new()),
        });
        let cap_retry = RetryConfig::new()
            .with_max_attempts(4)
            .with_min_base_delay(Duration::from_millis(5))
            .with_max_base_delay(Duration::from_millis(10));
        let base = base_with_mock(&config, cap_exec.clone(), cap_retry);
        let _: s2_api::v1::basin::ListBasinsResponse = base
            .unary(
                base.get(account_uri.clone()).build(),
                OpScope::account("list_basins", true),
            )
            .send_json()
            .await
            .unwrap();
        let times = cap_exec.attempt_times.lock().unwrap().clone();
        assert_eq!(times.len(), 4);
        assert_eq!(
            times[1].duration_since(times[0]),
            Duration::from_secs(60),
            "T3: 120000 ms retry-after-ms must saturate at 60 s"
        );
        assert_eq!(
            times[2].duration_since(times[1]),
            Duration::from_secs(60),
            "T3: overflowing retry-after-ms must saturate at 60 s"
        );
        assert_eq!(
            times[3].duration_since(times[2]),
            Duration::from_millis(250),
            "T3: surrounding ASCII spaces/tabs must be trimmed"
        );

        // 2. Capping retry-after-ms at 60 s must not cap configured backoff above 60 s.
        let large_backoff_exec = Arc::new(RetryAfterExecutor {
            headers: vec!["300000"],
            attempt_times: Mutex::new(Vec::new()),
        });
        let large_retry = RetryConfig::new()
            .with_max_attempts(2)
            .with_min_base_delay(Duration::from_secs(120))
            .with_max_base_delay(Duration::from_secs(120));
        let base = base_with_mock(&config, large_backoff_exec.clone(), large_retry);
        let _: s2_api::v1::basin::ListBasinsResponse = base
            .unary(
                base.get(account_uri).build(),
                OpScope::account("list_basins", true),
            )
            .send_json()
            .await
            .unwrap();
        let times = large_backoff_exec.attempt_times.lock().unwrap().clone();
        assert_eq!(times.len(), 2);
        let gap = times[1].duration_since(times[0]);
        assert!(
            gap >= Duration::from_secs(120) && gap <= Duration::from_secs(240),
            "T3: 60 s retry-after-ms cap must not shrink configured 120 s backoff, got {gap:?}"
        );
    }

    // spec: r1 C1, L3
    #[test]
    fn authorization_header_rejects_empty_and_invalid_and_marks_sensitive() {
        assert!(authorization_header("").is_err());
        assert!(authorization_header("bad\ntoken").is_err());
        assert!(authorization_header("bad\rtoken").is_err());

        let valid = authorization_header("secret-token").unwrap();
        assert_eq!(valid, "Bearer secret-token");
        assert!(valid.is_sensitive());
    }

    fn make_read_batch(seq: u64, body: &[u8]) -> ReadBatch {
        use s2_api::v1::stream::proto::{SequencedRecord, StreamPosition};

        ReadBatch {
            records: vec![SequencedRecord {
                seq_num: seq,
                timestamp: seq + 10,
                headers: vec![],
                body: Bytes::copy_from_slice(body),
            }],
            tail: Some(StreamPosition {
                seq_num: seq + 1,
                timestamp: seq + 10,
            }),
        }
    }

    fn encode_read_batch(batch: &ReadBatch) -> Bytes {
        use s2_api::v1::stream::s2s::CompressionAlgorithm;

        SessionMessage::regular(CompressionAlgorithm::None, batch)
            .unwrap()
            .encode()
    }

    // spec: r1 C13, T11
    #[test]
    fn with_retry_keeps_unset_settings_from_the_parent() {
        let parent_hits = Arc::new(AtomicUsize::new(0));
        let parent_hits_cb = Arc::clone(&parent_hits);
        let parent = RetryConfig::new()
            .with_max_attempts(10)
            .with_min_base_delay(Duration::ZERO)
            .with_max_base_delay(Duration::ZERO)
            .with_append_retry_policy(AppendRetryPolicy::NoSideEffects)
            .with_on_retry(move |_| {
                parent_hits_cb.fetch_add(1, Ordering::SeqCst);
            });
        assert!(format!("{parent:?}").contains("on_retry: Some(\"..\")"));
        let config = S2Config::new("test-token")
            .with_endpoints(crate::types::S2Endpoints::single("http://localhost:8080").unwrap())
            .with_retry(parent);
        let client = BaseClient::init(&config).unwrap();
        let scope = OpScope::account("with_retry", true);

        let derived = client
            .with_retry(RetryConfig::new().with_max_attempts(2), scope)
            .unwrap()
            .retry_config()
            .clone();
        assert_eq!(derived.max_attempts(), 2);
        assert_eq!(derived.min_base_delay(), Duration::ZERO);
        assert_eq!(derived.max_base_delay(), Duration::ZERO);
        assert_eq!(
            derived.append_retry_policy(),
            AppendRetryPolicy::NoSideEffects
        );
        let sample_event = || {
            crate::types::RetryEvent::new(
                "with_retry",
                1,
                Duration::ZERO,
                crate::error::ServerError::new(http::StatusCode::SERVICE_UNAVAILABLE, "synthetic"),
            )
            .with_max_attempts(2)
        };
        derived.notify_retry(sample_event);
        assert_eq!(parent_hits.load(Ordering::SeqCst), 1);

        let override_hits = Arc::new(AtomicUsize::new(0));
        let override_hits_cb = Arc::clone(&override_hits);
        let overridden = client
            .with_retry(
                RetryConfig::new().with_on_retry(move |_| {
                    override_hits_cb.fetch_add(1, Ordering::SeqCst);
                }),
                scope,
            )
            .unwrap()
            .retry_config()
            .clone();
        overridden.notify_retry(sample_event);
        assert_eq!(parent_hits.load(Ordering::SeqCst), 1);
        assert_eq!(override_hits.load(Ordering::SeqCst), 1);

        assert!(
            client
                .with_retry(
                    RetryConfig::new().with_min_base_delay(Duration::from_secs(1)),
                    scope
                )
                .is_err()
        );
    }

    fn test_base_client() -> BaseClient {
        let config = S2Config::new("test-token")
            .with_endpoints(crate::types::S2Endpoints::single("http://localhost:8080").unwrap());
        BaseClient::init(&config).unwrap()
    }

    #[tokio::test]
    async fn decode_s2s_stream_handles_splits_zero_copy_and_large_frames() {
        let b0 = make_read_batch(0, b"first-frame");
        let b1 = make_read_batch(1, b"second-frame-direct");
        let b2 = make_read_batch(2, b"third-frame-straddled");
        let (f0, f1, f2) = (
            encode_read_batch(&b0),
            encode_read_batch(&b1),
            encode_read_batch(&b2),
        );

        let client = test_base_client();
        let basin: BasinName = "test-basin".parse().unwrap();
        let stream_name: StreamName = "test-stream".parse().unwrap();
        let ctx = OpScope::stream("read_session", &basin, &stream_name, true).context(1);
        let open_stream = |chunks: Vec<Result<Bytes, client::HttpError>>| {
            client.decode_s2s_stream::<ReadBatch, ReadError, _>(
                futures_util::stream::iter(chunks),
                client::RetireHandle::noop(),
                None,
                ctx.clone(),
            )
        };

        // 1. Split 3-byte prefix of f0 across chunks (1 byte, then 1 byte, empty chunk, then rest
        //    of f0 + complete f1 + 2-byte prefix of f2 in a single chunk, then rest of f2).
        let mut combined = Vec::new();
        combined.extend_from_slice(&f0[2..]);
        combined.extend_from_slice(&f1);
        combined.extend_from_slice(&f2[..2]);
        let combined_bytes = Bytes::from(combined);
        let combined_start = combined_bytes.as_ptr() as usize;
        let combined_end = combined_start + combined_bytes.len();
        let chunks = vec![
            Ok(Bytes::copy_from_slice(&f0[..1])),
            Ok(Bytes::copy_from_slice(&f0[1..2])),
            Ok(Bytes::new()),
            Ok(combined_bytes),
            Ok(Bytes::copy_from_slice(&f2[2..])),
        ];
        let mut stream = open_stream(chunks);
        let mut decoded = Vec::new();
        while let Some(item) = stream.next().await {
            decoded.push(item.unwrap().msg);
        }
        assert_eq!(decoded, vec![b0, b1, b2]);
        // Empty chunk must not increment chunks_received (4 non-empty chunks).
        assert_eq!(stream.chunks_received(), 4);
        // Verify f1 decoded zero-copy directly out of the `combined` chunk.
        let b1_body = &decoded[1].records[0].body;
        let body_start = b1_body.as_ptr() as usize;
        let body_end = body_start + b1_body.len();
        assert!(
            body_start >= combined_start && body_end <= combined_end,
            "expected f1 body to alias incoming chunk"
        );

        // 2. Large multi-chunk straddled frame (exercises pre-reserved multi-chunk reassembly).
        let large_batch = make_read_batch(99, &vec![0x5Au8; 300 * 1024]);
        let large_frame = encode_read_batch(&large_batch);
        let large_chunks: Vec<_> = large_frame
            .chunks(16 * 1024)
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();
        assert!(large_chunks.len() > 10);
        let mut stream = open_stream(large_chunks);
        assert_eq!(stream.next().await.unwrap().unwrap().msg, large_batch);
        assert!(stream.next().await.is_none());
    }

    // spec: r1 T9
    #[tokio::test]
    async fn decode_s2s_stream_reports_connection_lost_on_truncated_eof() {
        let b0 = make_read_batch(0, b"first-frame");
        let b1 = make_read_batch(1, b"second-frame");
        let b2 = make_read_batch(2, b"truncated-trailing-frame");
        let (f0, f1, f2) = (
            encode_read_batch(&b0),
            encode_read_batch(&b1),
            encode_read_batch(&b2),
        );
        let mut wire = Vec::with_capacity(f0.len() + f1.len() + f2.len());
        wire.extend_from_slice(&f0);
        wire.extend_from_slice(&f1);
        wire.extend_from_slice(&f2);

        let client = test_base_client();
        let basin: BasinName = "test-basin".parse().unwrap();
        let stream_name: StreamName = "test-stream".parse().unwrap();
        let ctx = OpScope::stream("read_session", &basin, &stream_name, true).context(1);
        let truncated = vec![Ok(Bytes::copy_from_slice(&wire[..wire.len() - 3]))];
        let mut stream = client.decode_s2s_stream::<ReadBatch, ReadError, _>(
            futures_util::stream::iter(truncated),
            client::RetireHandle::noop(),
            None,
            ctx,
        );
        assert_eq!(stream.next().await.unwrap().unwrap().msg, b0);
        assert_eq!(stream.next().await.unwrap().unwrap().msg, b1);
        let err = stream.next().await.unwrap().err().unwrap();
        assert!(
            matches!(err, ReadError::ConnectionLost(ref c) if c.message.contains(&format!("{} bytes remaining", f2.len() - 3))),
            "unexpected error: {err:?}"
        );
    }

    #[tokio::test]
    async fn decode_s2s_stream_terminates_after_first_error_without_polling_upstream() {
        let b0 = make_read_batch(0, b"before-error");
        let b1 = make_read_batch(1, b"after-error");
        let f0 = encode_read_batch(&b0);
        let f1 = encode_read_batch(&b1);

        // Regular uncompressed frame (flags = 0x00) with a truncated 1-byte varint payload (0xFF).
        let malformed = [0x00, 0x00, 0x02, 0x00, 0xFF];
        let mut combined = Vec::with_capacity(f0.len() + malformed.len() + f1.len());
        combined.extend_from_slice(&f0);
        combined.extend_from_slice(&malformed);
        combined.extend_from_slice(&f1);

        let polls = Arc::new(AtomicUsize::new(0));
        let polls_in_stream = Arc::clone(&polls);
        let mut chunks = [Ok(Bytes::from(combined)), Ok(f1)].into_iter();
        let upstream = futures_util::stream::poll_fn(move |_cx| {
            polls_in_stream.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(chunks.next())
        });

        let client = test_base_client();
        let basin: BasinName = "test-basin".parse().unwrap();
        let stream_name: StreamName = "test-stream".parse().unwrap();
        let ctx = OpScope::stream("read_session", &basin, &stream_name, true).context(1);
        let mut stream = client.decode_s2s_stream::<ReadBatch, ReadError, _>(
            upstream,
            client::RetireHandle::noop(),
            None,
            ctx,
        );

        assert_eq!(stream.next().await.unwrap().unwrap().msg, b0);
        let err = stream.next().await.unwrap().err().unwrap();
        assert!(matches!(err, ReadError::Protocol(_)), "{err:?}");
        assert!(stream.next().await.is_none());
        assert!(stream.next().await.is_none());
        assert_eq!(polls.load(Ordering::SeqCst), 1);
    }

    #[cfg(feature = "_hidden")]
    #[test]
    fn default_headers_connection_does_not_strip_sdk_headers() {
        let mut defaults = HeaderMap::new();
        defaults.insert(
            http::header::CONNECTION,
            HeaderValue::from_static("authorization, content-encoding, s2-basin, x-hop"),
        );
        defaults.insert("x-hop", HeaderValue::from_static("drop-me"));
        defaults.insert(http::header::TE, HeaderValue::from_static("Trailers"));
        defaults.insert("x-keep", HeaderValue::from_static("ok"));

        let config = S2Config::new("secret-token").with_default_headers(defaults);
        let (prepared, auth) = BaseClient::prepare(&config).unwrap();

        assert!(!prepared.contains_key(AUTHORIZATION));
        assert!(matches!(
            auth,
            Auth::Static(ref h) if h == "Bearer secret-token" && h.is_sensitive()
        ));
        assert!(!prepared.contains_key(http::header::CONNECTION));
        assert!(!prepared.contains_key("x-hop"));
        assert_eq!(prepared[http::header::TE], "trailers");
        assert_eq!(prepared["x-keep"], "ok");
    }
}
