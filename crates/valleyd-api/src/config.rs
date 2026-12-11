//! Configuration and security guardrails for `valleyd-api` (`FR-09.1`, `NFR 4.3`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::http::HeaderValue;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::error::ApiError;

/// Default Control API listen port.
pub const DEFAULT_API_PORT: u16 = 8080;

/// Default request timeout for game-loop control channel operations (`5_000 ms`).
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 5_000;

/// Minimum allowed control request timeout (`100 ms`).
pub const MIN_REQUEST_TIMEOUT_MS: u64 = 100;

/// Maximum allowed control request timeout (`60_000 ms`).
pub const MAX_REQUEST_TIMEOUT_MS: u64 = 60_000;

/// Default bounded capacity of the non-blocking control request queue.
pub const DEFAULT_CONTROL_QUEUE_CAPACITY: usize = 256;

/// Upper bound for configurable control queue capacity.
pub const MAX_CONTROL_QUEUE_CAPACITY: usize = 4_096;

/// Default bounded capacity of the live WebSocket broadcast channel.
pub const DEFAULT_STREAM_CAPACITY: usize = 1_024;

/// Upper bound for configurable live WebSocket broadcast channel capacity.
pub const MAX_STREAM_CAPACITY: usize = 16_384;

/// Default HTTP request body size limit (`64 KiB`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024;

/// Minimum allowed HTTP request body size limit (`1 KiB`).
pub const MIN_MAX_BODY_BYTES: usize = 1024;

/// Maximum allowed HTTP request body size limit (`1 MiB`).
pub const MAX_CONFIGURABLE_BODY_BYTES: usize = 1024 * 1024;

/// Default cap on simultaneous WebSocket stream subscribers.
pub const DEFAULT_MAX_WS_CONNECTIONS: usize = 64;

/// Hard upper bound on simultaneous WebSocket stream subscribers.
pub const MAX_CONFIGURABLE_WS_CONNECTIONS: usize = 1_024;

/// Maximum number of explicit CORS / WebSocket allowed origins.
pub const MAX_ALLOWED_ORIGINS: usize = 32;

/// Configuration for the isolated `valleyd-api` HTTP REST + WebSocket Control API (`FR-09.1`).
///
/// Authentication, session TTL, and login rate-limit parameters live canonically in
/// [`crate::AuthConfig`]. Defaults strictly to loopback (`127.0.0.1:8080`), authenticated
/// `/metrics`, disabled CORS/cross-origin WS, and bounded queue/body/WS limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiConfig {
    /// TCP socket address to bind. Defaults to `127.0.0.1:8080`.
    pub bind_addr: SocketAddr,
    /// Must be explicitly set to `true` before binding to any non-loopback interface.
    pub allow_non_loopback: bool,
    /// Timeout (ms) waiting for the game loop to reply to a control request (also used as the
    /// per-frame WebSocket write timeout against stalled peers).
    pub request_timeout_ms: u64,
    /// Bounded queue capacity for the non-blocking control channel.
    pub control_queue_capacity: usize,
    /// Bounded broadcast capacity for the live WebSocket event hub.
    pub stream_capacity: usize,
    /// Hard upper bound on HTTP request body size in bytes.
    pub max_body_bytes: usize,
    /// Maximum concurrent WebSocket connections allowed on `/api/v1/stream`.
    pub max_ws_connections: usize,
    /// Require at least `Viewer` RBAC authentication on `GET /metrics` (default `true`).
    pub require_auth_for_metrics: bool,
    /// Expose `GET /api/v1/openapi.json` (default `true`).
    pub enable_openapi: bool,
    /// Explicit CORS and WebSocket `Origin` allowlist (`http(s)://host[:port]`, empty = disabled).
    pub allowed_origins: Vec<String>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_API_PORT),
            allow_non_loopback: false,
            request_timeout_ms: DEFAULT_REQUEST_TIMEOUT_MS,
            control_queue_capacity: DEFAULT_CONTROL_QUEUE_CAPACITY,
            stream_capacity: DEFAULT_STREAM_CAPACITY,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_ws_connections: DEFAULT_MAX_WS_CONNECTIONS,
            require_auth_for_metrics: true,
            enable_openapi: true,
            allowed_origins: Vec::new(),
        }
    }
}

impl ApiConfig {
    /// Validates all security and resource-limit invariants before starting the API server.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::InvalidConfig`] if a non-loopback `bind_addr` is configured without
    /// `allow_non_loopback = true`, or if any limit or CORS/WS origin is invalid.
    pub fn validate(&self) -> Result<(), ApiError> {
        if !self.bind_addr.ip().is_loopback() && !self.allow_non_loopback {
            return Err(ApiError::InvalidConfig {
                field: "bind_addr",
                reason: format!(
                    "refusing to bind Control API to non-loopback address {} without `allow_non_loopback = true`",
                    self.bind_addr
                ),
            });
        }
        validate_range_u64(
            "request_timeout_ms",
            self.request_timeout_ms,
            MIN_REQUEST_TIMEOUT_MS,
            MAX_REQUEST_TIMEOUT_MS,
        )?;
        validate_range_usize(
            "control_queue_capacity",
            self.control_queue_capacity,
            1,
            MAX_CONTROL_QUEUE_CAPACITY,
        )?;
        validate_range_usize(
            "stream_capacity",
            self.stream_capacity,
            16,
            MAX_STREAM_CAPACITY,
        )?;
        validate_range_usize(
            "max_body_bytes",
            self.max_body_bytes,
            MIN_MAX_BODY_BYTES,
            MAX_CONFIGURABLE_BODY_BYTES,
        )?;
        validate_range_usize(
            "max_ws_connections",
            self.max_ws_connections,
            1,
            MAX_CONFIGURABLE_WS_CONNECTIONS,
        )?;
        self.validate_allowed_origins()?;
        Ok(())
    }

    /// Emits operational security warnings via `tracing` when non-default exposure options are
    /// enabled (e.g. binding outside loopback without TLS termination).
    pub fn emit_security_warnings(&self) {
        if !self.bind_addr.ip().is_loopback() {
            warn!(
                bind_addr = %self.bind_addr,
                "Control API is bound to a non-loopback address (`allow_non_loopback = true`); place it behind a TLS reverse proxy (Nginx/Caddy/Traefik) and restrict firewall access"
            );
        }
        if !self.require_auth_for_metrics {
            warn!(
                bind_addr = %self.bind_addr,
                "Control API `/metrics` endpoint is configured without RBAC authentication (`require_auth_for_metrics = false`)"
            );
        }
    }

    /// Returns `true` if `origin` matches an entry in [`Self::allowed_origins`].
    #[must_use]
    pub fn is_origin_allowed(&self, origin: &str) -> bool {
        self.allowed_origins.iter().any(|allowed| allowed == origin)
    }

    /// Parses validated [`HeaderValue`] origins for `tower-http` CORS configuration.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::InvalidConfig`] if any origin is malformed.
    pub(crate) fn parsed_cors_origins(&self) -> Result<Vec<HeaderValue>, ApiError> {
        self.validate_allowed_origins()?;
        let mut out = Vec::with_capacity(self.allowed_origins.len());
        for origin in &self.allowed_origins {
            let hv = HeaderValue::from_str(origin).map_err(|_| ApiError::InvalidConfig {
                field: "allowed_origins",
                reason: format!("invalid HTTP origin header value `{origin}`"),
            })?;
            out.push(hv);
        }
        Ok(out)
    }

    fn validate_allowed_origins(&self) -> Result<(), ApiError> {
        if self.allowed_origins.len() > MAX_ALLOWED_ORIGINS {
            return Err(ApiError::InvalidConfig {
                field: "allowed_origins",
                reason: format!("at most {MAX_ALLOWED_ORIGINS} CORS origins are permitted"),
            });
        }
        for origin in &self.allowed_origins {
            validate_single_origin(origin)?;
        }
        Ok(())
    }
}

fn validate_single_origin(origin: &str) -> Result<(), ApiError> {
    let authority = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .ok_or_else(|| ApiError::InvalidConfig {
            field: "allowed_origins",
            reason: format!("origin `{origin}` must start with `http://` or `https://`"),
        })?;

    if authority.is_empty()
        || origin.chars().any(|c| c.is_whitespace() || c.is_control())
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
        || authority.contains('*')
        || HeaderValue::from_str(origin).is_err()
    {
        return Err(ApiError::InvalidConfig {
            field: "allowed_origins",
            reason: format!(
                "origin `{origin}` must be a strict `scheme://host[:port]` without path, query, whitespace, or wildcards"
            ),
        });
    }

    let (host, port_opt, is_bracketed) = if let Some(rest) = authority.strip_prefix('[') {
        let (ipv6, tail) = rest
            .split_once(']')
            .ok_or_else(|| ApiError::InvalidConfig {
                field: "allowed_origins",
                reason: format!("origin `{origin}` has unclosed IPv6 host bracket"),
            })?;
        let port = match tail {
            "" => None,
            s => Some(s.strip_prefix(':').ok_or_else(|| ApiError::InvalidConfig {
                field: "allowed_origins",
                reason: format!("origin `{origin}` has invalid port syntax"),
            })?),
        };
        (ipv6, port, true)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h, Some(p), false)
    } else {
        (authority, None, false)
    };

    if is_bracketed {
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(ApiError::InvalidConfig {
                field: "allowed_origins",
                reason: format!("origin `{origin}` has invalid IPv6 host `{host}`"),
            });
        }
    } else if host.is_empty() || host.contains(':') || host.contains('[') || host.contains(']') {
        return Err(ApiError::InvalidConfig {
            field: "allowed_origins",
            reason: format!("origin `{origin}` has invalid host `{host}`"),
        });
    }
    if let Some(port_str) = port_opt {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ApiError::InvalidConfig {
                field: "allowed_origins",
                reason: format!("origin `{origin}` has invalid port `{port_str}`"),
            });
        }
        let port: u16 = port_str.parse().map_err(|_| ApiError::InvalidConfig {
            field: "allowed_origins",
            reason: format!("origin `{origin}` has invalid port `{port_str}`"),
        })?;
        if port == 0 {
            return Err(ApiError::InvalidConfig {
                field: "allowed_origins",
                reason: format!("origin `{origin}` port must be 1..=65535"),
            });
        }
    }
    Ok(())
}

fn validate_range_u64(field: &'static str, value: u64, min: u64, max: u64) -> Result<(), ApiError> {
    if value < min || value > max {
        return Err(ApiError::InvalidConfig {
            field,
            reason: format!("must be within {min}..={max} (got {value})"),
        });
    }
    Ok(())
}

fn validate_range_usize(
    field: &'static str,
    value: usize,
    min: usize,
    max: usize,
) -> Result<(), ApiError> {
    if value < min || value > max {
        return Err(ApiError::InvalidConfig {
            field,
            reason: format!("must be within {min}..={max} (got {value})"),
        });
    }
    Ok(())
}
