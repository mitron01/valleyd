//! Serializable HTTP REST and WebSocket DTOs for `valleyd-api` v0.1 (`FR-09.1`).

use serde::{Deserialize, Serialize};
use valleyd_plugin::{PluginState, PluginTelemetry};

use crate::auth::{AuthKind, Principal, Role};

/// Health status reported by `GET /api/v1/health`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    /// API server and control channel are healthy.
    Ok,
    /// API server is reachable, but the game-loop control channel is closed/degraded.
    Degraded,
}

/// Response body of `GET /api/v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    /// Overall health indicator.
    pub status: HealthStatus,
    /// Control API version string (`"v1"`).
    pub api_version: String,
    /// Engine crate version (`CARGO_PKG_VERSION`).
    pub engine_version: String,
    /// Target Stardew Valley client version (`"1.6.15"`).
    pub target_game_version: String,
    /// Control API uptime in whole seconds.
    pub uptime_secs: u64,
    /// Whether the non-blocking control channel to the game loop is currently open.
    pub control_channel_open: bool,
}

/// Request body of `POST /api/v1/auth/login`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginRequest {
    /// Administrator username.
    pub username: String,
    /// Plaintext password verified against `$argon2id$` PHC hash.
    pub password: String,
}

impl std::fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginRequest")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Response body of `POST /api/v1/auth/login`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginResponse {
    /// Issued Bearer session token (`vd_<id>.<secret>`).
    pub access_token: String,
    /// Token type (`"Bearer"`).
    pub token_type: String,
    /// Token expiration timestamp in milliseconds since UNIX epoch.
    pub expires_at_ms: u64,
    /// Authenticated caller details.
    pub principal: PrincipalResponse,
}

impl std::fmt::Debug for LoginResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginResponse")
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("principal", &self.principal)
            .finish()
    }
}

/// Response body of `GET /api/v1/auth/me` and embedded principal metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalResponse {
    /// Subject username or automation name.
    pub subject: String,
    /// Effective RBAC role.
    pub role: Role,
    /// Session token vs static API token.
    pub auth_kind: AuthKind,
    /// Non-secret token/session identifier.
    pub token_id: String,
    /// Optional token expiration timestamp (ms).
    pub expires_at_ms: Option<u64>,
}

impl From<Principal> for PrincipalResponse {
    fn from(value: Principal) -> Self {
        Self {
            subject: value.subject,
            role: value.role,
            auth_kind: value.auth_kind,
            token_id: value.token_id,
            expires_at_ms: value.expires_at_ms,
        }
    }
}

/// Response body of `POST /api/v1/auth/logout`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoutResponse {
    /// `true` if a dynamic session was revoked; `false` for stateless/static tokens.
    pub revoked: bool,
}

/// Summary of tick duration percentiles in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TickDurationSummary {
    /// 50th percentile tick duration in milliseconds.
    pub p50_ms: f64,
    /// 95th percentile tick duration in milliseconds.
    pub p95_ms: f64,
    /// 99th percentile tick duration in milliseconds.
    pub p99_ms: f64,
}

/// Summary of the authoritative Stardew Valley calendar and clock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldTimeSummary {
    /// In-game calendar year (`>= 1`).
    pub year: i32,
    /// Lowercase season identifier (`spring`, `summer`, `fall`, `winter`).
    pub season: String,
    /// Day of season (`1..=28`).
    pub day_of_month: i32,
    /// Stardew Valley `timeOfDay` (`600..=2600`).
    pub time_of_day: i32,
    /// Formatted `HH:MM` clock display.
    pub formatted_time: String,
    /// Whether the world clock is currently paused (manual or empty-server auto-pause).
    pub paused: bool,
    /// Whether the world clock is manually paused by an administrator.
    pub manually_paused: bool,
}

/// Response body of `GET /api/v1/status`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusResponse {
    /// Current ticks per second.
    pub tps: f64,
    /// Tick duration percentiles in milliseconds.
    pub tick_duration: TickDurationSummary,
    /// Number of active in-world players.
    pub online_players: usize,
    /// Configured maximum concurrent players.
    pub max_players: usize,
    /// Number of pre-join lobby sessions.
    pub lobby_sessions: usize,
    /// Current in-game calendar and clock state.
    pub world_time: WorldTimeSummary,
    /// Process resident set size in bytes (when reported by the runtime, else `0`).
    pub memory_rss_bytes: u64,
    /// Server uptime in seconds.
    pub uptime_secs: u64,
    /// Count of plugins currently in `Enabled` state.
    pub plugins_enabled: usize,
    /// Total registered plugins.
    pub plugins_total: usize,
}

/// Summary of an online in-world player returned by `GET /api/v1/players`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayerSummary {
    /// Transport session identifier.
    pub session_id: u64,
    /// Authoritative `FarmerId` (`UniqueMultiplayerID`).
    pub farmer_id: i64,
    /// Sanitized display name.
    pub name: String,
    /// Current authoritative location identifier.
    pub location_id: String,
    /// Current tile X coordinate.
    pub tile_x: i32,
    /// Current tile Y coordinate.
    pub tile_y: i32,
    /// Whether the player connected with a SMAPI mod context.
    pub is_smapi: bool,
    /// Number of SMAPI mods reported by the client (`0` for vanilla clients).
    pub mods_count: usize,
    /// Virtual timestamp (ms) when the player joined the world.
    pub joined_at_ms: u64,
}

/// Response body of `GET /api/v1/players`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayersResponse {
    /// Active in-world players in deterministic order.
    pub players: Vec<PlayerSummary>,
    /// Total count of active in-world players.
    pub total: usize,
    /// Configured maximum player capacity.
    pub max_players: usize,
}

/// Request body of `POST /api/v1/players/{id}/kick`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KickPlayerRequest {
    /// Human-readable kick reason shown to the player (optional; defaults to `"Kicked by administrator"`).
    #[serde(default)]
    pub reason: Option<String>,
}

/// Response body of `POST /api/v1/players/{id}/kick`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KickPlayerResponse {
    /// Kicked player's `FarmerId`.
    pub farmer_id: i64,
    /// Kicked player's former `SessionId`.
    pub session_id: u64,
    /// Kicked player's display name.
    pub name: String,
    /// Effective kick reason sent in `ForceKick (23)`.
    pub reason: String,
}

/// Summary of a registered world location or dynamic interior instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocationSummary {
    /// Unique location identifier.
    pub location_id: String,
    /// `"persistent"` or `"interior_instance"`.
    pub kind: String,
    /// Whether this location is outdoors.
    pub is_outdoors: bool,
    /// Whether this location represents a building/structure interior.
    pub is_structure: bool,
    /// Number of online players currently in this location.
    pub player_count: usize,
    /// Template ID when `kind == "interior_instance"`.
    pub template_id: Option<String>,
    /// Optional owning `FarmerId` for interior instances.
    pub owner_farmer_id: Option<i64>,
}

/// Response body of `GET /api/v1/world`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldSummaryResponse {
    /// Persistent world identifier.
    pub world_id: String,
    /// Display server/world name.
    pub server_name: String,
    /// Current in-game calendar and clock state.
    pub time: WorldTimeSummary,
    /// Configured real-time duration (ms) per 10-minute in-game tick.
    pub ten_minute_tick_ms: u64,
    /// Current day-transition barrier phase (`idle`, `collecting_ready`, etc.).
    pub day_sync_phase: String,
    /// Monotonic durable world state revision.
    pub state_revision: u64,
    /// Virtual world clock timestamp (ms).
    pub world_now_ms: u64,
    /// Public persistent locations and active interior instances (excludes hidden virtual host location).
    pub locations: Vec<LocationSummary>,
}

/// Request body of `POST /api/v1/world/time`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetWorldTimeRequest {
    /// Optional new `timeOfDay` (`600..=2600`, multiple of `10`, minutes `< 60`).
    #[serde(default)]
    pub time_of_day: Option<i32>,
    /// Optional manual pause toggle.
    #[serde(default)]
    pub paused: Option<bool>,
}

/// Response body of `POST /api/v1/world/time`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetWorldTimeResponse {
    /// Updated world time state.
    pub time: WorldTimeSummary,
}

/// Request body of `POST /api/v1/world/save`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveWorldRequest {
    /// Optional operator reason attached to the save audit event.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Status of a non-blocking manual world save trigger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SaveStatus {
    /// Snapshot was captured and queued onto the background persistence worker.
    Queued,
    /// Snapshot was captured and persisted immediately.
    Completed,
}

/// Response body of `POST /api/v1/world/save`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveWorldResponse {
    /// Whether the save was queued asynchronously or completed.
    pub status: SaveStatus,
    /// World identifier saved.
    pub world_id: String,
    /// Durable state revision captured in the snapshot.
    pub state_revision: u64,
    /// World virtual timestamp (ms) at capture.
    pub captured_at_ms: u64,
}

/// Request body of `POST /api/v1/commands`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteCommandRequest {
    /// Console/plugin command line (leading `/` optional).
    pub command: String,
}

/// Response body of `POST /api/v1/commands`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteCommandResponse {
    /// Whether a registered command handler accepted the command.
    pub handled: bool,
    /// Output lines returned by the command handler.
    pub messages: Vec<String>,
    /// Number of plugin effects queued and applied during command execution.
    pub effects_applied: usize,
}

/// Per-plugin error & invariant counters exposed by `GET /api/v1/plugins`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginTelemetrySummary {
    /// Event handler errors isolated.
    pub event_errors: u64,
    /// Command handler errors isolated.
    pub command_errors: u64,
    /// Scheduled task errors isolated.
    pub scheduler_errors: u64,
    /// Custom SMAPI channel errors isolated.
    pub channel_errors: u64,
    /// Lifecycle hook errors isolated.
    pub lifecycle_errors: u64,
    /// `Monitor`-priority mutation violations blocked.
    pub monitor_violations: u64,
}

impl From<&PluginTelemetry> for PluginTelemetrySummary {
    fn from(value: &PluginTelemetry) -> Self {
        Self {
            event_errors: value.event_errors,
            command_errors: value.command_errors,
            scheduler_errors: value.scheduler_errors,
            channel_errors: value.channel_errors,
            lifecycle_errors: value.lifecycle_errors,
            monitor_violations: value.monitor_violations,
        }
    }
}

/// Summary of a registered plugin returned by `GET /api/v1/plugins`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginSummary {
    /// Unique plugin identifier.
    pub id: String,
    /// Semantic version (`major.minor.patch`).
    pub version: String,
    /// Plugin API compatibility version (`major.minor`).
    pub api_version: String,
    /// Current lifecycle state (`registered`, `loaded`, `enabled`, `disabled`, `failed`).
    pub state: PluginState,
    /// Optional human-readable description.
    pub description: String,
    /// Author list from the plugin manifest.
    pub authors: Vec<String>,
    /// Declared dependency plugin IDs.
    pub dependencies: Vec<String>,
    /// Isolated error and violation counters.
    pub telemetry: PluginTelemetrySummary,
}

/// Response body of `GET /api/v1/plugins`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginsResponse {
    /// All registered plugins in deterministic ID order.
    pub plugins: Vec<PluginSummary>,
    /// Count of enabled plugins.
    pub enabled: usize,
    /// Total registered plugins.
    pub total: usize,
}

/// Response body of `POST /api/v1/plugins/{id}/reload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadPluginResponse {
    /// Reloaded plugin identifier.
    pub plugin_id: String,
    /// Resulting lifecycle state after reload.
    pub state: PluginState,
}

/// Subscription topics for WebSocket `/api/v1/stream?topics=...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamTopic {
    /// Structured server log lines.
    Logs,
    /// In-game player and server chat messages.
    Chat,
    /// Player join, leave, and kick events.
    Players,
    /// Periodic live server metrics snapshots.
    Metrics,
    /// Administrative audit trail events.
    Audit,
    /// System lifecycle events (saves, plugin reloads, time changes).
    System,
}

impl StreamTopic {
    /// All available stream topics.
    pub const ALL: [Self; 6] = [
        Self::Logs,
        Self::Chat,
        Self::Players,
        Self::Metrics,
        Self::Audit,
        Self::System,
    ];

    /// Parses a single lowercase topic token from query parameters.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token.trim().to_ascii_lowercase().as_str() {
            "logs" | "log" => Some(Self::Logs),
            "chat" => Some(Self::Chat),
            "players" | "player" => Some(Self::Players),
            "metrics" | "metric" => Some(Self::Metrics),
            "audit" => Some(Self::Audit),
            "system" => Some(Self::System),
            _ => None,
        }
    }
}

/// Live event broadcast on `GET /api/v1/stream`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StreamEvent {
    /// Structured server log entry.
    Log {
        /// Timestamp in milliseconds.
        timestamp_ms: u64,
        /// Severity level (`trace`, `debug`, `info`, `warn`, `error`).
        level: String,
        /// Logging target/module path.
        target: String,
        /// Human-readable log message.
        message: String,
    },
    /// In-game chat message.
    Chat {
        /// Timestamp in milliseconds.
        timestamp_ms: u64,
        /// Sender `FarmerId` (`None` for server/system announcements).
        farmer_id: Option<i64>,
        /// Sender display name.
        sender: String,
        /// Message text.
        message: String,
    },
    /// Player joined the world.
    PlayerJoin {
        /// Timestamp in milliseconds.
        timestamp_ms: u64,
        /// Session identifier.
        session_id: u64,
        /// Farmer identifier.
        farmer_id: i64,
        /// Display name.
        name: String,
        /// Spawn location.
        location_id: String,
    },
    /// Player left the world.
    PlayerLeave {
        /// Timestamp in milliseconds.
        timestamp_ms: u64,
        /// Session identifier.
        session_id: u64,
        /// Farmer identifier.
        farmer_id: i64,
        /// Last known location.
        location_id: String,
    },
    /// Player was kicked by an administrator or plugin.
    PlayerKick {
        /// Timestamp in milliseconds.
        timestamp_ms: u64,
        /// Farmer identifier.
        farmer_id: i64,
        /// Display name.
        name: String,
        /// Administrator subject who issued the kick.
        actor: String,
        /// Kick reason.
        reason: String,
    },
    /// Periodic live server metrics update.
    Metrics {
        /// Timestamp in milliseconds.
        timestamp_ms: u64,
        /// Current TPS.
        tps: f64,
        /// Tick duration p99 in milliseconds.
        tick_p99_ms: f64,
        /// Online player count.
        online_players: usize,
        /// Memory RSS in bytes.
        memory_rss_bytes: u64,
    },
    /// Audit entry emitted for mutating Control API actions.
    Audit {
        /// Timestamp in milliseconds.
        timestamp_ms: u64,
        /// Authenticated caller subject.
        actor: String,
        /// Action identifier (e.g. `"player.kick"`, `"world.save"`, `"command.execute"`).
        action: String,
        /// Target resource identifier.
        target: String,
        /// Outcome summary (`"ok"` or error code).
        outcome: String,
    },
    /// System lifecycle event (world save, clock change, plugin reload).
    System {
        /// Timestamp in milliseconds.
        timestamp_ms: u64,
        /// Machine-readable event subtype.
        kind: String,
        /// Human-readable detail message.
        detail: String,
    },
}

impl StreamEvent {
    /// Returns the [`StreamTopic`] to which this event belongs.
    #[must_use]
    pub const fn topic(&self) -> StreamTopic {
        match self {
            Self::Log { .. } => StreamTopic::Logs,
            Self::Chat { .. } => StreamTopic::Chat,
            Self::PlayerJoin { .. } | Self::PlayerLeave { .. } | Self::PlayerKick { .. } => {
                StreamTopic::Players
            }
            Self::Metrics { .. } => StreamTopic::Metrics,
            Self::Audit { .. } => StreamTopic::Audit,
            Self::System { .. } => StreamTopic::System,
        }
    }
}

/// Top-level JSON frame sent by the server over WebSocket `/api/v1/stream`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub enum StreamServerFrame {
    /// Initial handshake acknowledgement listing active subscribed topics.
    Subscribed {
        /// Active topic filter for this connection.
        topics: Vec<StreamTopic>,
    },
    /// Live event payload.
    Event {
        /// Event payload.
        event: StreamEvent,
    },
    /// Notice sent when a slow subscriber lagged behind the bounded broadcast ring buffer.
    Lagged {
        /// Number of events skipped to avoid stalling the game loop.
        skipped: u64,
    },
}
