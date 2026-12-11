//! Error types and HTTP JSON error responses for `valleyd-api`.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::auth::Role;

/// Error returned across the non-blocking control channel by the game loop or adapter.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ControlError {
    /// Invalid request parameter rejected by domain logic.
    #[error("invalid control request: {0}")]
    BadRequest(String),
    /// Requested resource (player, plugin, location) was not found.
    #[error("resource not found: {0}")]
    NotFound(String),
    /// Request conflicts with current server/world state.
    #[error("state conflict: {0}")]
    Conflict(String),
    /// Unexpected internal failure while executing the control request.
    #[error("internal control failure: {0}")]
    Internal(String),
}

/// Unified error type for `valleyd-api` configuration, auth, metrics, and HTTP handlers.
#[derive(Debug, Error)]
pub enum ApiError {
    /// Invalid [`crate::ApiConfig`] parameter.
    #[error("invalid API config field `{field}`: {reason}")]
    InvalidConfig {
        /// Field name that failed validation.
        field: &'static str,
        /// Human-readable validation failure reason.
        reason: String,
    },
    /// Invalid [`crate::AuthConfig`] parameter.
    #[error("invalid auth config: {reason}")]
    InvalidAuthConfig {
        /// Human-readable validation failure reason.
        reason: String,
    },
    /// Cryptographic password hashing or entropy generation failure.
    #[error("password hashing failure: {0}")]
    PasswordHash(String),
    /// Prometheus recorder initialization failure.
    #[error("metrics recorder error: {0}")]
    MetricsInit(String),
    /// TCP listener bind or serve I/O failure.
    #[error("HTTP server I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Missing, malformed, unknown, or expired authentication credentials (`401`).
    #[error("unauthorized: {reason}")]
    Unauthorized {
        /// Machine-readable reason code (safe for logs/metrics; never includes secrets).
        reason: &'static str,
    },
    /// Valid authenticated caller lacks the required RBAC role (`403`).
    #[error("forbidden: requires role `{required}`, caller has `{actual}`")]
    Forbidden {
        /// Minimum role required for the endpoint.
        required: Role,
        /// Role of the authenticated caller.
        actual: Role,
    },
    /// Request `Origin` header is not permitted for WebSocket upgrade (`403`).
    #[error("forbidden WebSocket origin: {0}")]
    ForbiddenOrigin(String),
    /// Client sent invalid request input (`400`).
    #[error("bad request: {0}")]
    BadRequest(String),
    /// Target resource does not exist (`404`).
    #[error("not found: {0}")]
    NotFound(String),
    /// State conflict (`409`).
    #[error("conflict: {0}")]
    Conflict(String),
    /// Caller exceeded login or connection rate limits (`429`).
    #[error("rate limit exceeded; retry after {retry_after_secs}s")]
    RateLimited {
        /// Suggested backoff duration in seconds.
        retry_after_secs: u64,
    },
    /// Bounded control channel is full (backpressure protects the game tick, `503`).
    #[error("control queue is full; try again shortly")]
    Backpressure,
    /// Game-loop control receiver is closed/unavailable (`503`).
    #[error("control channel is unavailable")]
    ControlUnavailable,
    /// Game loop did not reply within the configured request timeout (`504`).
    #[error("control request timed out")]
    ControlTimeout,
    /// Unexpected internal error (`500`).
    #[error("internal server error: {0}")]
    Internal(String),
}

impl From<ControlError> for ApiError {
    fn from(value: ControlError) -> Self {
        match value {
            ControlError::BadRequest(msg) => Self::BadRequest(msg),
            ControlError::NotFound(msg) => Self::NotFound(msg),
            ControlError::Conflict(msg) => Self::Conflict(msg),
            ControlError::Internal(msg) => Self::Internal(msg),
        }
    }
}

/// JSON error payload returned by all non-2xx API responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// Stable machine-readable error code.
    pub code: String,
    /// Human-readable error message (never exposes secrets or stack traces).
    pub message: String,
}

impl ApiError {
    /// Maps this error to its HTTP status code and machine-readable code string.
    #[must_use]
    pub const fn http_status_and_code(&self) -> (StatusCode, &'static str) {
        match self {
            Self::Unauthorized { .. } => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Forbidden { .. } => (StatusCode::FORBIDDEN, "forbidden"),
            Self::ForbiddenOrigin(_) => (StatusCode::FORBIDDEN, "forbidden_origin"),
            Self::BadRequest(_) => (StatusCode::BAD_REQUEST, "bad_request"),
            Self::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            Self::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
            Self::RateLimited { .. } => (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
            Self::Backpressure => (StatusCode::SERVICE_UNAVAILABLE, "control_backpressure"),
            Self::ControlUnavailable => (StatusCode::SERVICE_UNAVAILABLE, "control_unavailable"),
            Self::ControlTimeout => (StatusCode::GATEWAY_TIMEOUT, "control_timeout"),
            Self::InvalidConfig { .. }
            | Self::InvalidAuthConfig { .. }
            | Self::PasswordHash(_)
            | Self::MetricsInit(_)
            | Self::Io(_)
            | Self::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = self.http_status_and_code();
        let message = match &self {
            Self::Unauthorized { .. } => "authentication required or token invalid".to_owned(),
            Self::Forbidden { required, actual } => {
                format!(
                    "insufficient permissions: requires role `{}` (caller has `{}`)",
                    required.as_str(),
                    actual.as_str()
                )
            }
            Self::ForbiddenOrigin(msg) => msg.clone(),
            Self::BadRequest(msg) | Self::NotFound(msg) | Self::Conflict(msg) => msg.clone(),
            Self::RateLimited { retry_after_secs } => {
                format!("too many requests; retry after {retry_after_secs}s")
            }
            Self::Backpressure => "server control queue is saturated; retry shortly".to_owned(),
            Self::ControlUnavailable => "server control channel is unavailable".to_owned(),
            Self::ControlTimeout => "server control request timed out".to_owned(),
            Self::InvalidConfig { .. }
            | Self::InvalidAuthConfig { .. }
            | Self::PasswordHash(_)
            | Self::MetricsInit(_)
            | Self::Io(_)
            | Self::Internal(_) => "internal server error".to_owned(),
        };

        let mut response = (
            status,
            Json(ErrorBody {
                code: code.to_owned(),
                message,
            }),
        )
            .into_response();

        if matches!(self, Self::Unauthorized { .. }) {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"valleyd-api\""),
            );
        } else if let Self::RateLimited { retry_after_secs } = self
            && let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string())
        {
            response.headers_mut().insert(header::RETRY_AFTER, val);
        }

        response
    }
}
