//! Axum HTTP REST + WebSocket router, RBAC extractors, CSWSH `Origin` validation, security
//! headers, and graceful shutdown server for `valleyd-api` (`FR-09.1`, `NFR 4.1`, `NFR 4.3`).

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{
    DefaultBodyLimit, FromRequest, FromRequestParts, MatchedPath, Path, Query, Request, State,
};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderName, HeaderValue, ORIGIN, REFERRER_POLICY,
    SEC_WEBSOCKET_PROTOCOL, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, watch};
use tower_http::cors::{AllowHeaders, AllowMethods, AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::trace::TraceLayer;
use tracing::{debug, info, warn};
use valleyd_plugin::validate_plugin_id;
use valleyd_world::{WorldInfo, is_valid_time_of_day};

use crate::auth::{AuthKind, AuthService, ClockFn, Principal, Role, system_clock};
use crate::config::ApiConfig;
use crate::control::{
    ControlClient, ControlReply, ControlRequest, MAX_COMMAND_LINE_BYTES, MAX_KICK_REASON_BYTES,
    MAX_SAVE_REASON_BYTES, StreamHub,
};
use crate::dto::{
    ExecuteCommandRequest, ExecuteCommandResponse, HealthResponse, HealthStatus, KickPlayerRequest,
    KickPlayerResponse, LoginRequest, LoginResponse, LogoutResponse, PlayersResponse,
    PluginsResponse, PrincipalResponse, ReloadPluginResponse, SaveWorldRequest, SaveWorldResponse,
    SetWorldTimeRequest, SetWorldTimeResponse, StatusResponse, StreamServerFrame, StreamTopic,
    WorldSummaryResponse,
};
use crate::error::ApiError;
use crate::metrics_store::{ApiMetrics, PROMETHEUS_CONTENT_TYPE};
use crate::openapi::openapi_document;

/// Canonical WebSocket subprotocol identifier negotiated on `/api/v1/stream`.
pub const WS_SUBPROTOCOL: &str = "valleyd.v1";

/// Prefix for carrying a Bearer token inside `Sec-WebSocket-Protocol` for browser clients without
/// leaking credentials into URL query strings (must be paired with `valleyd.v1`).
pub const WS_AUTH_PROTOCOL_PREFIX: &str = "valleyd.auth.";

/// Shared immutable state wired into the Axum [`Router`].
#[derive(Clone)]
pub struct ApiState {
    config: Arc<ApiConfig>,
    auth: AuthService,
    control: ControlClient,
    stream: StreamHub,
    metrics: ApiMetrics,
    clock: ClockFn,
    started_at_ms: u64,
    ws_semaphore: Arc<Semaphore>,
    active_ws_connections: Arc<AtomicUsize>,
    shutdown_tx: watch::Sender<bool>,
}

impl std::fmt::Debug for ApiState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiState")
            .field("bind_addr", &self.config.bind_addr)
            .field(
                "active_ws",
                &self.active_ws_connections.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl ApiState {
    /// Constructs a validated [`ApiState`] using the system wall clock.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::InvalidConfig`] if `config.validate()` fails.
    pub fn new(
        config: ApiConfig,
        auth: AuthService,
        control: ControlClient,
        stream: StreamHub,
        metrics: ApiMetrics,
    ) -> Result<Self, ApiError> {
        Self::with_clock(config, auth, control, stream, metrics, system_clock())
    }

    /// Constructs a validated [`ApiState`] with an explicit deterministic [`ClockFn`] (for
    /// virtual-time tests without `sleep`).
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::InvalidConfig`] if `config.validate()` fails.
    pub fn with_clock(
        config: ApiConfig,
        auth: AuthService,
        control: ControlClient,
        stream: StreamHub,
        metrics: ApiMetrics,
        clock: ClockFn,
    ) -> Result<Self, ApiError> {
        config.validate()?;
        let started_at_ms = clock();
        let ws_semaphore = Arc::new(Semaphore::new(config.max_ws_connections));
        let (shutdown_tx, _) = watch::channel(false);
        Ok(Self {
            config: Arc::new(config),
            auth,
            control,
            stream,
            metrics,
            clock,
            started_at_ms,
            ws_semaphore,
            active_ws_connections: Arc::new(AtomicUsize::new(0)),
            shutdown_tx,
        })
    }

    /// Returns a reference to the active [`ApiConfig`].
    #[must_use]
    pub fn config(&self) -> &ApiConfig {
        &self.config
    }

    /// Returns a reference to the [`ApiMetrics`] handle.
    #[must_use]
    pub const fn metrics(&self) -> &ApiMetrics {
        &self.metrics
    }

    /// Returns a reference to the [`StreamHub`].
    #[must_use]
    pub const fn stream(&self) -> &StreamHub {
        &self.stream
    }

    /// Returns the number of currently connected WebSocket stream clients.
    #[must_use]
    pub fn active_ws_connections(&self) -> usize {
        self.active_ws_connections.load(Ordering::Relaxed)
    }

    /// Signals all active WebSocket `/api/v1/stream` connections to close promptly during graceful
    /// server shutdown.
    pub fn notify_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    fn now_ms(&self) -> u64 {
        (self.clock)()
    }

    fn request_timeout(&self) -> Duration {
        Duration::from_millis(self.config.request_timeout_ms)
    }
}

/// Builds the complete `valleyd-api` v0.1 [`Router`] with security headers, body size caps,
/// safe tracing, optional explicit CORS, and Prometheus request metrics middleware.
///
/// # Errors
///
/// Returns [`ApiError::InvalidConfig`] if CORS origin parsing or config validation fails.
pub fn build_router(state: ApiState) -> Result<Router, ApiError> {
    state.config.validate()?;
    let cors_origins = state.config.parsed_cors_origins()?;
    let max_body = state.config.max_body_bytes;
    let metrics_state = state.clone();

    let mut router = Router::new()
        .route("/api/v1/health", get(health_handler))
        .route("/api/v1/openapi.json", get(openapi_handler))
        .route("/metrics", get(metrics_handler))
        .route("/api/v1/auth/login", post(login_handler))
        .route("/api/v1/auth/logout", post(logout_handler))
        .route("/api/v1/auth/me", get(me_handler))
        .route("/api/v1/status", get(status_handler))
        .route("/api/v1/players", get(list_players_handler))
        .route("/api/v1/players/{id}/kick", post(kick_player_handler))
        .route("/api/v1/world", get(world_summary_handler))
        .route("/api/v1/world/time", post(set_world_time_handler))
        .route("/api/v1/world/save", post(save_world_handler))
        .route("/api/v1/commands", post(execute_command_handler))
        .route("/api/v1/plugins", get(list_plugins_handler))
        .route("/api/v1/plugins/{id}/reload", post(reload_plugin_handler))
        .route("/api/v1/stream", get(stream_ws_handler))
        // Body size enforcement sits inside metrics/headers so 413 responses are counted and get
        // security headers.
        .layer(DefaultBodyLimit::max(max_body))
        .layer(RequestBodyLimitLayer::new(max_body))
        .layer(middleware::from_fn_with_state(
            metrics_state,
            request_metrics_middleware,
        ))
        .layer(TraceLayer::new_for_http().make_span_with(|req: &Request| {
            let matched = req
                .extensions()
                .get::<MatchedPath>()
                .map_or("unmatched", MatchedPath::as_str);
            tracing::info_span!(
                "control_api_http",
                method = %req.method(),
                route = matched
            )
        }))
        .with_state(state);

    if !cors_origins.is_empty() {
        let cors = CorsLayer::new()
            .allow_origin(AllowOrigin::list(cors_origins))
            .allow_methods(AllowMethods::list([
                Method::GET,
                Method::POST,
                Method::OPTIONS,
            ]))
            .allow_headers(AllowHeaders::list([AUTHORIZATION, CONTENT_TYPE]));
        router = router.layer(cors);
    }

    // Security headers sit outermost so CORS preflight OPTIONS and 413 responses include them too.
    router = router
        .layer(SetResponseHeaderLayer::overriding(
            X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ));

    Ok(router)
}

/// Binds [`ApiConfig::bind_addr`] (after running [`ApiConfig::validate`] and emitting any security
/// warnings) and serves the Control API until `shutdown` resolves.
///
/// # Errors
///
/// Returns [`ApiError::InvalidConfig`] or [`ApiError::Io`] on bind/serve failure.
pub async fn bind_and_serve<F>(state: ApiState, shutdown: F) -> Result<(), ApiError>
where
    F: Future<Output = ()> + Send + 'static,
{
    state.config.validate()?;
    state.config.emit_security_warnings();
    let bind_addr = state.config.bind_addr;
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    info!(%local_addr, "valleyd Control API listening");
    serve_with_listener(listener, state, shutdown).await
}

/// Maximum inbound WebSocket frame/message size on `/api/v1/stream` (4 KiB).
/// The `v0.1` stream is server-to-client push only; clamping inbound frames blocks memory DoS
/// from low-privilege `Viewer` connections.
const MAX_WS_INBOUND_FRAME_BYTES: usize = 4_096;

/// Periodic interval for Prometheus histogram upkeep inside [`serve_with_listener`].
const METRICS_UPKEEP_INTERVAL: Duration = Duration::from_secs(5);

/// Builds the router from `state` and serves it on an existing [`TcpListener`] with graceful
/// shutdown, automatically signaling all open WebSocket streams via [`ApiState::notify_shutdown`]
/// and running periodic Prometheus histogram upkeep so unscraped servers never leak memory.
///
/// # Errors
///
/// Returns [`ApiError::InvalidConfig`] or [`ApiError::Io`] on router/server failure.
pub async fn serve_with_listener<F>(
    listener: TcpListener,
    state: ApiState,
    shutdown: F,
) -> Result<(), ApiError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let shutdown_state = state.clone();
    let upkeep_metrics = state.metrics.clone();
    let mut upkeep_shutdown = state.shutdown_tx.subscribe();
    let router = build_router(state)?;

    let upkeep_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(METRICS_UPKEEP_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let _ = ticker.tick().await;
        loop {
            tokio::select! {
                biased;
                _ = upkeep_shutdown.changed() => break,
                _ = ticker.tick() => upkeep_metrics.run_upkeep(),
            }
        }
    });

    let serve_result = axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            shutdown.await;
            shutdown_state.notify_shutdown();
        })
        .await
        .map_err(ApiError::Io);

    upkeep_task.abort();
    let _ = upkeep_task.await;
    serve_result
}

/// JSON request body extractor converting all Axum deserialization/content-type rejections into
/// structured JSON [`ApiError::BadRequest`] (`400`).
struct ApiJson<T>(T);

impl<T, S> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        Json::<T>::from_request(req, state)
            .await
            .map(|Json(val)| Self(val))
            .map_err(|rej| ApiError::BadRequest(rej.body_text()))
    }
}

/// Optional JSON request body extractor allowing empty bodies while turning malformed JSON bodies
/// into structured JSON [`ApiError::BadRequest`] (`400`).
struct OptionalApiJson<T>(Option<T>);

impl<T, S> FromRequest<S> for OptionalApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = axum::body::Bytes::from_request(req, state)
            .await
            .map_err(|rej| ApiError::BadRequest(rej.body_text()))?;
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(Self(None));
        }
        let parsed = serde_json::from_slice::<T>(&bytes)
            .map_err(|err| ApiError::BadRequest(format!("invalid JSON body: {err}")))?;
        Ok(Self(Some(parsed)))
    }
}

/// Path parameter extractor converting Axum plain-text path rejections into JSON
/// [`ApiError::BadRequest`] (`400`).
struct ApiPath<T>(T);

impl<T, S> FromRequestParts<S> for ApiPath<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Path::<T>::from_request_parts(parts, state)
            .await
            .map(|Path(val)| Self(val))
            .map_err(|rej| ApiError::BadRequest(rej.body_text()))
    }
}

/// Authenticated `Viewer+` extractor executed before path/JSON/WS extractors.
struct AuthViewer(Principal);
/// Authenticated `Moderator+` extractor executed before path/JSON extractors.
struct AuthModerator(Principal);
/// Authenticated `Admin+` extractor executed before path/JSON extractors.
struct AuthAdmin(Principal);
/// Authenticated `Owner` extractor executed before path/JSON extractors.
struct AuthOwner(Principal);

impl FromRequestParts<ApiState> for AuthViewer {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ApiState,
    ) -> Result<Self, Self::Rejection> {
        require_role(state, &parts.headers, Role::Viewer)
            .await
            .map(Self)
    }
}

impl FromRequestParts<ApiState> for AuthModerator {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ApiState,
    ) -> Result<Self, Self::Rejection> {
        require_role(state, &parts.headers, Role::Moderator)
            .await
            .map(Self)
    }
}

impl FromRequestParts<ApiState> for AuthAdmin {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ApiState,
    ) -> Result<Self, Self::Rejection> {
        require_role(state, &parts.headers, Role::Admin)
            .await
            .map(Self)
    }
}

impl FromRequestParts<ApiState> for AuthOwner {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ApiState,
    ) -> Result<Self, Self::Rejection> {
        require_role(state, &parts.headers, Role::Owner)
            .await
            .map(Self)
    }
}

/// Pre-upgrade WebSocket authentication, CSWSH `Origin` validation, and topic parser running
/// strictly before [`WebSocketUpgrade`] so unauthenticated/disallowed requests receive proper JSON
/// `401`/`403`/`400` responses even without `Upgrade: websocket`.
struct AuthWsStream {
    principal: Principal,
    negotiate_subprotocol: bool,
    topics: BTreeSet<StreamTopic>,
}

impl FromRequestParts<ApiState> for AuthWsStream {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ApiState,
    ) -> Result<Self, Self::Rejection> {
        validate_ws_origin(state, &parts.headers)?;
        let ws_auth = match extract_ws_auth(&parts.headers) {
            Ok(parsed) => parsed,
            Err(err) => {
                if let ApiError::Unauthorized { reason } = &err {
                    state.metrics.record_auth_failure(reason);
                }
                return Err(err);
            }
        };
        let principal = authenticate_token_with_role(state, &ws_auth.token, Role::Viewer).await?;
        let Query(query) = Query::<StreamQuery>::from_request_parts(parts, state)
            .await
            .map_err(|rej| ApiError::BadRequest(rej.body_text()))?;
        let topics = parse_stream_topics(query.topics.as_deref())?;
        Ok(Self {
            principal,
            negotiate_subprotocol: ws_auth.offered_valleyd_v1,
            topics,
        })
    }
}

async fn request_metrics_middleware(
    State(state): State<ApiState>,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method().as_str().to_owned();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |p| p.as_str().to_owned());
    let response = next.run(request).await;
    state
        .metrics
        .record_api_request(&method, &route, response.status().as_u16());
    response
}

async fn health_handler(State(state): State<ApiState>) -> Json<HealthResponse> {
    let control_channel_open = state.control.is_open();
    let uptime_secs = state.now_ms().saturating_sub(state.started_at_ms) / 1_000;
    Json(HealthResponse {
        status: if control_channel_open {
            HealthStatus::Ok
        } else {
            HealthStatus::Degraded
        },
        api_version: crate::API_VERSION.to_owned(),
        engine_version: env!("CARGO_PKG_VERSION").to_owned(),
        target_game_version: WorldInfo::default().target_version.to_owned(),
        uptime_secs,
        control_channel_open,
    })
}

async fn openapi_handler(
    State(state): State<ApiState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !state.config.enable_openapi {
        return Err(ApiError::NotFound(
            "OpenAPI endpoint is disabled in configuration".to_owned(),
        ));
    }
    Ok(Json(openapi_document()))
}

async fn metrics_handler(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if state.config.require_auth_for_metrics {
        let _ = require_role(&state, &headers, Role::Viewer).await?;
    }
    let body = state.metrics.render_prometheus();
    let mut response = (StatusCode::OK, body).into_response();
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static(PROMETHEUS_CONTENT_TYPE),
    );
    Ok(response)
}

async fn login_handler(
    State(state): State<ApiState>,
    ApiJson(payload): ApiJson<LoginRequest>,
) -> Result<Json<LoginResponse>, ApiError> {
    let now_ms = state.now_ms();
    match state
        .auth
        .login(&payload.username, &payload.password, now_ms)
        .await
    {
        Ok((access_token, principal)) => {
            let expires_at_ms = principal.expires_at_ms.unwrap_or(now_ms);
            info!(
                subject = %principal.subject,
                role = %principal.role,
                token_id = %principal.token_id,
                "control_api.auth.login"
            );
            Ok(Json(LoginResponse {
                access_token,
                token_type: "Bearer".to_owned(),
                expires_at_ms,
                principal: PrincipalResponse::from(principal),
            }))
        }
        Err(err) => {
            if let ApiError::Unauthorized { reason } = &err {
                state.metrics.record_auth_failure(reason);
            } else if matches!(&err, ApiError::RateLimited { .. }) {
                state.metrics.record_auth_failure("login_rate_limited");
            }
            Err(err)
        }
    }
}

async fn logout_handler(
    AuthViewer(principal): AuthViewer,
    State(state): State<ApiState>,
) -> Result<Json<LogoutResponse>, ApiError> {
    let revoked = if principal.auth_kind == AuthKind::SessionToken {
        state.auth.logout_session(&principal.token_id)
    } else {
        false
    };
    info!(
        subject = %principal.subject,
        token_id = %principal.token_id,
        revoked,
        "control_api.auth.logout"
    );
    Ok(Json(LogoutResponse { revoked }))
}

async fn me_handler(AuthViewer(principal): AuthViewer) -> Json<PrincipalResponse> {
    Json(PrincipalResponse::from(principal))
}

async fn status_handler(
    _auth: AuthViewer,
    State(state): State<ApiState>,
) -> Result<Json<StatusResponse>, ApiError> {
    match state
        .control
        .request(ControlRequest::GetStatus, state.request_timeout())
        .await?
    {
        ControlReply::Status(resp) => Ok(Json(resp)),
        _ => Err(ApiError::Internal(
            "mismatched control reply for GetStatus".to_owned(),
        )),
    }
}

async fn list_players_handler(
    _auth: AuthViewer,
    State(state): State<ApiState>,
) -> Result<Json<PlayersResponse>, ApiError> {
    match state
        .control
        .request(ControlRequest::ListPlayers, state.request_timeout())
        .await?
    {
        ControlReply::Players(resp) => Ok(Json(resp)),
        _ => Err(ApiError::Internal(
            "mismatched control reply for ListPlayers".to_owned(),
        )),
    }
}

async fn kick_player_handler(
    AuthModerator(principal): AuthModerator,
    State(state): State<ApiState>,
    ApiPath(farmer_id): ApiPath<i64>,
    ApiJson(payload): ApiJson<KickPlayerRequest>,
) -> Result<Json<KickPlayerResponse>, ApiError> {
    let reason = match payload.reason {
        Some(raw) => {
            validate_text_field("reason", &raw, MAX_KICK_REASON_BYTES, false)?;
            raw.trim().to_owned()
        }
        None => "Kicked by administrator".to_owned(),
    };
    let req = ControlRequest::KickPlayer {
        farmer_id,
        reason,
        actor: principal.subject,
    };
    match state.control.request(req, state.request_timeout()).await? {
        ControlReply::PlayerKicked(resp) => Ok(Json(resp)),
        _ => Err(ApiError::Internal(
            "mismatched control reply for KickPlayer".to_owned(),
        )),
    }
}

async fn world_summary_handler(
    _auth: AuthViewer,
    State(state): State<ApiState>,
) -> Result<Json<WorldSummaryResponse>, ApiError> {
    match state
        .control
        .request(ControlRequest::GetWorld, state.request_timeout())
        .await?
    {
        ControlReply::World(resp) => Ok(Json(resp)),
        _ => Err(ApiError::Internal(
            "mismatched control reply for GetWorld".to_owned(),
        )),
    }
}

async fn set_world_time_handler(
    AuthAdmin(principal): AuthAdmin,
    State(state): State<ApiState>,
    ApiJson(payload): ApiJson<SetWorldTimeRequest>,
) -> Result<Json<SetWorldTimeResponse>, ApiError> {
    if payload.time_of_day.is_none() && payload.paused.is_none() {
        return Err(ApiError::BadRequest(
            "at least one of `time_of_day` or `paused` must be specified".to_owned(),
        ));
    }
    if let Some(tod) = payload.time_of_day
        && !is_valid_time_of_day(tod)
    {
        return Err(ApiError::BadRequest(format!(
            "invalid time_of_day {tod}: must be 600..=2600 in 10-minute steps"
        )));
    }
    let req = ControlRequest::SetWorldTime {
        time_of_day: payload.time_of_day,
        paused: payload.paused,
        actor: principal.subject,
    };
    match state.control.request(req, state.request_timeout()).await? {
        ControlReply::WorldTimeUpdated(resp) => Ok(Json(resp)),
        _ => Err(ApiError::Internal(
            "mismatched control reply for SetWorldTime".to_owned(),
        )),
    }
}

async fn save_world_handler(
    AuthAdmin(principal): AuthAdmin,
    State(state): State<ApiState>,
    OptionalApiJson(payload): OptionalApiJson<SaveWorldRequest>,
) -> Result<Json<SaveWorldResponse>, ApiError> {
    let reason = match payload.and_then(|body| body.reason) {
        Some(raw) => {
            validate_text_field("reason", &raw, MAX_SAVE_REASON_BYTES, false)?;
            Some(raw.trim().to_owned())
        }
        None => None,
    };
    let req = ControlRequest::SaveWorld {
        reason,
        actor: principal.subject,
    };
    match state.control.request(req, state.request_timeout()).await? {
        ControlReply::WorldSaved(resp) => Ok(Json(resp)),
        _ => Err(ApiError::Internal(
            "mismatched control reply for SaveWorld".to_owned(),
        )),
    }
}

async fn execute_command_handler(
    AuthAdmin(principal): AuthAdmin,
    State(state): State<ApiState>,
    ApiJson(payload): ApiJson<ExecuteCommandRequest>,
) -> Result<Json<ExecuteCommandResponse>, ApiError> {
    validate_text_field("command", &payload.command, MAX_COMMAND_LINE_BYTES, false)?;
    let req = ControlRequest::ExecuteCommand {
        command: payload.command.trim().to_owned(),
        actor: principal.subject,
    };
    match state.control.request(req, state.request_timeout()).await? {
        ControlReply::CommandExecuted(resp) => Ok(Json(resp)),
        _ => Err(ApiError::Internal(
            "mismatched control reply for ExecuteCommand".to_owned(),
        )),
    }
}

async fn list_plugins_handler(
    _auth: AuthViewer,
    State(state): State<ApiState>,
) -> Result<Json<PluginsResponse>, ApiError> {
    match state
        .control
        .request(ControlRequest::ListPlugins, state.request_timeout())
        .await?
    {
        ControlReply::Plugins(resp) => Ok(Json(resp)),
        _ => Err(ApiError::Internal(
            "mismatched control reply for ListPlugins".to_owned(),
        )),
    }
}

async fn reload_plugin_handler(
    AuthOwner(principal): AuthOwner,
    State(state): State<ApiState>,
    ApiPath(plugin_id): ApiPath<String>,
) -> Result<Json<ReloadPluginResponse>, ApiError> {
    validate_plugin_id(&plugin_id).map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let req = ControlRequest::ReloadPlugin {
        plugin_id,
        actor: principal.subject,
    };
    match state.control.request(req, state.request_timeout()).await? {
        ControlReply::PluginReloaded(resp) => Ok(Json(resp)),
        _ => Err(ApiError::Internal(
            "mismatched control reply for ReloadPlugin".to_owned(),
        )),
    }
}

#[derive(Debug, Default, Deserialize)]
struct StreamQuery {
    topics: Option<String>,
}

async fn stream_ws_handler(
    auth_ws: AuthWsStream,
    State(state): State<ApiState>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let Ok(permit) = Arc::clone(&state.ws_semaphore).try_acquire_owned() else {
        warn!(
            subject = %auth_ws.principal.subject,
            limit = state.config.max_ws_connections,
            "rejecting WebSocket stream: max concurrent connections reached"
        );
        return Err(ApiError::RateLimited {
            retry_after_secs: 5,
        });
    };

    let guard = WsConnectionGuard::acquire(
        permit,
        Arc::clone(&state.active_ws_connections),
        state.metrics.clone(),
    );
    let rx = state.stream.subscribe();
    let shutdown_rx = state.shutdown_tx.subscribe();
    let send_timeout = state.request_timeout();
    let subject = auth_ws.principal.subject;
    let topics = auth_ws.topics;

    let bounded_ws = ws
        .max_frame_size(MAX_WS_INBOUND_FRAME_BYTES)
        .max_message_size(MAX_WS_INBOUND_FRAME_BYTES);
    let upgrade = if auth_ws.negotiate_subprotocol {
        bounded_ws.protocols([WS_SUBPROTOCOL])
    } else {
        bounded_ws
    };
    Ok(upgrade.on_upgrade(move |socket| {
        handle_ws_stream(
            socket,
            rx,
            shutdown_rx,
            topics,
            send_timeout,
            subject,
            guard,
        )
    }))
}

struct WsConnectionGuard {
    _permit: OwnedSemaphorePermit,
    counter: Arc<AtomicUsize>,
    metrics: ApiMetrics,
}

impl WsConnectionGuard {
    fn acquire(
        permit: OwnedSemaphorePermit,
        counter: Arc<AtomicUsize>,
        metrics: ApiMetrics,
    ) -> Self {
        let now = counter.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        metrics.set_ws_connections(now);
        Self {
            _permit: permit,
            counter,
            metrics,
        }
    }
}

impl Drop for WsConnectionGuard {
    fn drop(&mut self) {
        let prev = self.counter.fetch_sub(1, Ordering::Relaxed);
        self.metrics.set_ws_connections(prev.saturating_sub(1));
    }
}

async fn handle_ws_stream(
    mut socket: WebSocket,
    mut rx: broadcast::Receiver<crate::dto::StreamEvent>,
    mut shutdown_rx: watch::Receiver<bool>,
    topics: BTreeSet<StreamTopic>,
    send_timeout: Duration,
    subject: String,
    _guard: WsConnectionGuard,
) {
    debug!(%subject, topic_count = topics.len(), "WebSocket stream subscriber connected");
    let subscribed = StreamServerFrame::Subscribed {
        topics: topics.iter().copied().collect(),
    };
    if !send_ws_json_bounded(&mut socket, &subscribed, &mut shutdown_rx, send_timeout).await {
        return;
    }

    while !*shutdown_rx.borrow() {
        let keep_open = step_ws_stream(
            &mut socket,
            &mut rx,
            &mut shutdown_rx,
            &topics,
            send_timeout,
        )
        .await;
        if !keep_open {
            break;
        }
    }
    if *shutdown_rx.borrow() {
        let _ = tokio::time::timeout(
            Duration::from_millis(250),
            socket.send(Message::Close(None)),
        )
        .await;
    }
    debug!(%subject, "WebSocket stream subscriber disconnected");
}

async fn step_ws_stream(
    socket: &mut WebSocket,
    rx: &mut broadcast::Receiver<crate::dto::StreamEvent>,
    shutdown_rx: &mut watch::Receiver<bool>,
    topics: &BTreeSet<StreamTopic>,
    send_timeout: Duration,
) -> bool {
    let mut send_shutdown = shutdown_rx.clone();
    tokio::select! {
        _ = shutdown_rx.changed() => false,
        recv = rx.recv() => {
            handle_ws_broadcast_item(socket, topics, recv, &mut send_shutdown, send_timeout).await
        }
        inbound = socket.recv() => {
            handle_ws_inbound(socket, inbound, &mut send_shutdown, send_timeout).await
        }
    }
}

async fn handle_ws_broadcast_item(
    socket: &mut WebSocket,
    topics: &BTreeSet<StreamTopic>,
    recv: Result<crate::dto::StreamEvent, broadcast::error::RecvError>,
    shutdown_rx: &mut watch::Receiver<bool>,
    send_timeout: Duration,
) -> bool {
    match recv {
        Ok(event) if topics.contains(&event.topic()) => {
            send_ws_json_bounded(
                socket,
                &StreamServerFrame::Event { event },
                shutdown_rx,
                send_timeout,
            )
            .await
        }
        Ok(_) => true,
        Err(broadcast::error::RecvError::Lagged(skipped)) => {
            send_ws_json_bounded(
                socket,
                &StreamServerFrame::Lagged { skipped },
                shutdown_rx,
                send_timeout,
            )
            .await
        }
        Err(broadcast::error::RecvError::Closed) => {
            let _ = tokio::time::timeout(send_timeout, socket.send(Message::Close(None))).await;
            false
        }
    }
}

async fn handle_ws_inbound(
    socket: &mut WebSocket,
    inbound: Option<Result<Message, axum::Error>>,
    shutdown_rx: &mut watch::Receiver<bool>,
    send_timeout: Duration,
) -> bool {
    match inbound {
        Some(Ok(Message::Ping(payload))) => {
            send_ws_message_bounded(socket, Message::Pong(payload), shutdown_rx, send_timeout).await
        }
        Some(Ok(Message::Text(_) | Message::Binary(_) | Message::Pong(_))) => true,
        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => false,
    }
}

async fn send_ws_json_bounded(
    socket: &mut WebSocket,
    frame: &StreamServerFrame,
    shutdown_rx: &mut watch::Receiver<bool>,
    send_timeout: Duration,
) -> bool {
    let Ok(text) = serde_json::to_string(frame) else {
        return false;
    };
    send_ws_message_bounded(
        socket,
        Message::Text(text.into()),
        shutdown_rx,
        send_timeout,
    )
    .await
}

async fn send_ws_message_bounded(
    socket: &mut WebSocket,
    msg: Message,
    shutdown_rx: &mut watch::Receiver<bool>,
    send_timeout: Duration,
) -> bool {
    if *shutdown_rx.borrow() {
        return false;
    }
    tokio::select! {
        _ = shutdown_rx.changed() => false,
        res = tokio::time::timeout(send_timeout, socket.send(msg)) => {
            matches!(res, Ok(Ok(())))
        }
    }
}

async fn require_role(
    state: &ApiState,
    headers: &HeaderMap,
    required: Role,
) -> Result<Principal, ApiError> {
    let token = match extract_bearer_header(headers) {
        Ok(tok) => tok,
        Err(err) => {
            if let ApiError::Unauthorized { reason } = &err {
                state.metrics.record_auth_failure(reason);
            }
            return Err(err);
        }
    };
    authenticate_token_with_role(state, &token, required).await
}

async fn authenticate_token_with_role(
    state: &ApiState,
    token: &str,
    required: Role,
) -> Result<Principal, ApiError> {
    let principal = match state.auth.authenticate_bearer(token, state.now_ms()).await {
        Ok(p) => p,
        Err(err) => {
            if let ApiError::Unauthorized { reason } = &err {
                state.metrics.record_auth_failure(reason);
            } else if matches!(&err, ApiError::RateLimited { .. }) {
                state.metrics.record_auth_failure("auth_rate_limited");
            }
            return Err(err);
        }
    };
    if !principal.role.satisfies(required) {
        state.metrics.record_auth_failure("forbidden");
        return Err(ApiError::Forbidden {
            required,
            actual: principal.role,
        });
    }
    Ok(principal)
}

fn validate_ws_origin(state: &ApiState, headers: &HeaderMap) -> Result<(), ApiError> {
    let mut origins = headers.get_all(&ORIGIN).iter();
    let Some(raw_origin) = origins.next() else {
        return Ok(());
    };
    if origins.next().is_some() {
        state.metrics.record_auth_failure("forbidden_origin");
        return Err(ApiError::ForbiddenOrigin(
            "duplicate WebSocket Origin headers are not permitted".to_owned(),
        ));
    }
    let Ok(origin) = raw_origin.to_str() else {
        state.metrics.record_auth_failure("forbidden_origin");
        return Err(ApiError::ForbiddenOrigin(
            "malformed WebSocket Origin header".to_owned(),
        ));
    };
    if !state.config.is_origin_allowed(origin) {
        state.metrics.record_auth_failure("forbidden_origin");
        return Err(ApiError::ForbiddenOrigin(format!(
            "WebSocket origin `{origin}` is not permitted by `allowed_origins`"
        )));
    }
    Ok(())
}

fn extract_bearer_header(headers: &HeaderMap) -> Result<String, ApiError> {
    extract_header_bearer(headers, &AUTHORIZATION).ok_or(ApiError::Unauthorized {
        reason: "missing_bearer_header",
    })
}

fn extract_header_bearer(headers: &HeaderMap, name: &HeaderName) -> Option<String> {
    let raw = headers.get(name)?.to_str().ok()?;
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_owned())
}

struct ParsedWsAuth {
    token: String,
    offered_valleyd_v1: bool,
}

fn extract_ws_auth(headers: &HeaderMap) -> Result<ParsedWsAuth, ApiError> {
    let mut offered_valleyd_v1 = false;
    let mut subprotocol_token: Option<String> = None;

    for header_val in headers.get_all(&SEC_WEBSOCKET_PROTOCOL) {
        let Ok(proto_header) = header_val.to_str() else {
            continue;
        };
        for part in proto_header.split(',') {
            let trimmed = part.trim();
            if trimmed == WS_SUBPROTOCOL {
                offered_valleyd_v1 = true;
            } else if let Some(tok) = trimmed.strip_prefix(WS_AUTH_PROTOCOL_PREFIX)
                && !tok.is_empty()
                && subprotocol_token.is_none()
            {
                subprotocol_token = Some(tok.to_owned());
            }
        }
    }

    if let Some(token) = extract_header_bearer(headers, &AUTHORIZATION) {
        return Ok(ParsedWsAuth {
            token,
            offered_valleyd_v1,
        });
    }

    if let Some(token) = subprotocol_token {
        if !offered_valleyd_v1 {
            return Err(ApiError::Unauthorized {
                reason: "missing_ws_subprotocol",
            });
        }
        return Ok(ParsedWsAuth {
            token,
            offered_valleyd_v1: true,
        });
    }

    Err(ApiError::Unauthorized {
        reason: "missing_ws_credentials",
    })
}

fn parse_stream_topics(raw: Option<&str>) -> Result<BTreeSet<StreamTopic>, ApiError> {
    let Some(list) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(StreamTopic::ALL.into_iter().collect());
    };
    let mut selected = BTreeSet::new();
    for token in list.split(',') {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(topic) = StreamTopic::parse(trimmed) else {
            return Err(ApiError::BadRequest(format!(
                "unknown stream topic `{trimmed}` (valid: logs, chat, players, metrics, audit, system)"
            )));
        };
        selected.insert(topic);
    }
    if selected.is_empty() {
        return Ok(StreamTopic::ALL.into_iter().collect());
    }
    Ok(selected)
}

fn validate_text_field(
    field: &'static str,
    value: &str,
    max_bytes: usize,
    allow_empty: bool,
) -> Result<(), ApiError> {
    let trimmed = value.trim();
    if !allow_empty && trimmed.is_empty() {
        return Err(ApiError::BadRequest(format!(
            "field `{field}` must not be empty"
        )));
    }
    if value.len() > max_bytes || value.chars().any(char::is_control) {
        return Err(ApiError::BadRequest(format!(
            "field `{field}` must be <= {max_bytes} bytes without control characters"
        )));
    }
    Ok(())
}
