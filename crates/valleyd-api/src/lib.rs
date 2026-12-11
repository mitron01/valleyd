//! Isolated HTTP REST + WebSocket Control API, RBAC authentication (`argon2id` + Bearer tokens),
//! `OpenAPI` 3.1 specification, and Prometheus `/metrics` exporter for `valleyd` (`FR-09.1`).
//!
//! # Architecture (`NFR 4.1`)
//! - **Zero direct access to UDP sockets or world mutexes:** HTTP/WS handlers communicate with the
//!   game loop exclusively through the bounded non-blocking [`ControlClient`] / [`ControlReceiver`]
//!   channel (with immediate backpressure `503` and bounded timeout `504`) and the bounded
//!   [`StreamHub`] broadcast bus.
//! - **Secure defaults (`NFR 4.3`):** binds strictly to `127.0.0.1:8080` unless
//!   `allow_non_loopback = true` is explicitly configured; verifies administrator passwords via
//!   `Argon2id` v19 inside `tokio::task::spawn_blocking`; enforces strict hierarchical RBAC
//!   (`Viewer < Moderator < Admin < Owner`); applies body-size, session, login rate-limit, and
//!   concurrent WebSocket caps.
//! - **Isolated Prometheus metrics:** [`ApiMetrics`] uses a local `PrometheusRecorder` (via
//!   `metrics::with_local_recorder`), exposing `p50`/`p95`/`p99` quantiles on `/metrics` without
//!   mutating process-wide global recorder state.
//!
//! ```
//! use valleyd_api::{ApiConfig, ApiMetrics, AuthConfig, AuthService, Role, StreamHub, control_channel};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let config = ApiConfig::default();
//! assert!(config.bind_addr.ip().is_loopback());
//! config.validate()?;
//!
//! assert!(Role::Owner.satisfies(Role::Admin));
//! assert!(!Role::Viewer.satisfies(Role::Moderator));
//!
//! let _auth = AuthService::new(AuthConfig::default())?;
//! let (_client, _rx) = control_channel(config.control_queue_capacity);
//! let _hub = StreamHub::new(config.stream_capacity);
//! let metrics = ApiMetrics::new()?;
//! assert!(metrics.render_prometheus().contains("valleyd_tps"));
//! # Ok(())
//! # }
//! ```

pub mod auth;
pub mod config;
pub mod control;
pub mod dto;
pub mod error;
pub mod metrics_store;
pub mod openapi;
pub mod router;

/// Control API path version (`"v1"`).
pub const API_VERSION: &str = "v1";

pub use auth::{
    AdminAccount, Argon2Profile, AuthConfig, AuthKind, AuthService, ClockFn,
    DEFAULT_LOGIN_MAX_ATTEMPTS, DEFAULT_LOGIN_WINDOW_SECS, DEFAULT_MAX_ACTIVE_SESSIONS,
    DEFAULT_MAX_CONCURRENT_ARGON2_OPS, DEFAULT_SESSION_TTL_SECS, MAX_CONFIGURABLE_ACTIVE_SESSIONS,
    MAX_CONFIGURABLE_CONCURRENT_ARGON2_OPS, MAX_CREDENTIAL_BYTES, MAX_IDENTITY_BYTES,
    MAX_LOGIN_ATTEMPTS_PER_WINDOW, MAX_LOGIN_WINDOW_SECS, MAX_SESSION_TTL_SECS,
    MIN_LOGIN_WINDOW_SECS, MIN_SESSION_TTL_SECS, MIN_STATIC_TOKEN_BYTES, Principal, Role,
    SESSION_TOKEN_PREFIX, STATIC_HASHED_TOKEN_PREFIX, StaticTokenConfig, StaticTokenSecret,
    constant_time_eq, constant_time_eq_variable, hash_password_argon2id, system_clock,
    validate_argon2id_phc, verify_password_argon2id,
};
pub use config::{
    ApiConfig, DEFAULT_API_PORT, DEFAULT_CONTROL_QUEUE_CAPACITY, DEFAULT_MAX_BODY_BYTES,
    DEFAULT_MAX_WS_CONNECTIONS, DEFAULT_REQUEST_TIMEOUT_MS, DEFAULT_STREAM_CAPACITY,
    MAX_ALLOWED_ORIGINS, MAX_CONFIGURABLE_BODY_BYTES, MAX_CONFIGURABLE_WS_CONNECTIONS,
    MAX_CONTROL_QUEUE_CAPACITY, MAX_REQUEST_TIMEOUT_MS, MAX_STREAM_CAPACITY, MIN_MAX_BODY_BYTES,
    MIN_REQUEST_TIMEOUT_MS,
};
pub use control::{
    AdapterStepOutcome, ControlClient, ControlEnvelope, ControlReceiver, ControlReply,
    ControlRequest, MAX_COMMAND_LINE_BYTES, MAX_KICK_REASON_BYTES, MAX_SAVE_REASON_BYTES,
    RuntimeTelemetrySnapshot, SaveTrigger, SnapshotSaveTrigger, StreamHub, WorldControlAdapter,
    control_channel,
};
pub use dto::{
    ExecuteCommandRequest, ExecuteCommandResponse, HealthResponse, HealthStatus, KickPlayerRequest,
    KickPlayerResponse, LocationSummary, LoginRequest, LoginResponse, LogoutResponse,
    PlayerSummary, PlayersResponse, PluginSummary, PluginTelemetrySummary, PluginsResponse,
    PrincipalResponse, ReloadPluginResponse, SaveStatus, SaveWorldRequest, SaveWorldResponse,
    SetWorldTimeRequest, SetWorldTimeResponse, StatusResponse, StreamEvent, StreamServerFrame,
    StreamTopic, TickDurationSummary, WorldSummaryResponse, WorldTimeSummary,
};
pub use error::{ApiError, ControlError, ErrorBody};
pub use metrics_store::{
    ApiMetrics, METRIC_AOI_BROADCAST_BYTES_TOTAL, METRIC_API_AUTH_FAILURES_TOTAL,
    METRIC_API_REQUESTS_TOTAL, METRIC_API_WS_CONNECTIONS, METRIC_DB_SAVE_DURATION_SECONDS,
    METRIC_LIDGREN_RETRANSMITS_TOTAL, METRIC_LOBBY_SESSIONS, METRIC_PLAYERS_ONLINE,
    METRIC_PLUGIN_ERRORS_TOTAL, METRIC_TICK_DURATION_SECONDS, METRIC_TPS, PROMETHEUS_CONTENT_TYPE,
};
pub use openapi::{DOCUMENTED_ENDPOINTS, openapi_document};
pub use router::{
    ApiState, WS_AUTH_PROTOCOL_PREFIX, WS_SUBPROTOCOL, bind_and_serve, build_router,
    serve_with_listener,
};
