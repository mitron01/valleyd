//! Strongly typed `server.toml` configuration, validation, and `VALLEYD_*` environment
//! overrides (`FR-10.1`).

mod env;

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use lidgren::{
    DEFAULT_CONNECTION_TIMEOUT, DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_PENDING_HANDSHAKES,
    DEFAULT_MTU, DEFAULT_PING_INTERVAL, PeerConfig,
};
use sdv_protocol::compression::DEFAULT_COMPRESSION_THRESHOLD;
use sdv_protocol::handshake::{
    LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS, RequiredMod, SmapiHandshakePolicy,
};
use sdv_protocol::schema::{ProtocolSchema, SchemaLimits};
use sdv_protocol::{APP_IDENTIFIER, DEFAULT_PORT, TARGET_GAME_VERSION};
use serde::{Deserialize, Serialize};
use tracing_subscriber::EnvFilter;
use valleyd_api::{
    AdminAccount, ApiConfig, Argon2Profile, AuthConfig, DEFAULT_API_PORT,
    DEFAULT_CONTROL_QUEUE_CAPACITY, DEFAULT_LOGIN_MAX_ATTEMPTS, DEFAULT_LOGIN_WINDOW_SECS,
    DEFAULT_MAX_ACTIVE_SESSIONS, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_CONCURRENT_ARGON2_OPS,
    DEFAULT_MAX_WS_CONNECTIONS, DEFAULT_REQUEST_TIMEOUT_MS, DEFAULT_SESSION_TTL_SECS,
    DEFAULT_STREAM_CAPACITY, Role, StaticTokenConfig, StaticTokenSecret,
};
use valleyd_world::{
    AutosaveConfig, DEFAULT_DAY_SYNC_TIMEOUT_MS, DEFAULT_MAX_INTERIOR_INSTANCES,
    DEFAULT_MAX_LOBBY_SESSIONS, DEFAULT_MAX_PLAYERS, DEFAULT_POSTGRES_ACQUIRE_TIMEOUT_MS,
    DEFAULT_POSTGRES_MAX_CONNECTIONS, DEFAULT_POSTGRES_MIN_CONNECTIONS, DEFAULT_SERVER_NAME,
    DEFAULT_SLEEP_THRESHOLD_PERCENT, DEFAULT_SPAWN_LOCATION, DEFAULT_SQLITE_BUSY_TIMEOUT_MS,
    DEFAULT_SQLITE_MAX_CONNECTIONS, DEFAULT_TEN_MINUTE_TICK_MS, DEFAULT_WORLD_ID, DaySyncConfig,
    LocationId, PostgresConfig, SlotConfig, SqliteConfig, StarterWorldPreset, StorageConfig,
    TeamWalletConfig, WorldClockConfig, WorldConfig, WorldInitOptions, derive_unique_game_id,
};

pub use self::env::collect_process_env;

/// Default server simulation tick rate in ticks per second (`20` TPS = `50 ms` per tick).
pub const DEFAULT_TICK_RATE_HZ: u32 = 20;

/// Minimum configurable simulation tick rate (`10` TPS).
pub const MIN_TICK_RATE_HZ: u32 = 10;

/// Maximum configurable simulation tick rate (`120` TPS).
pub const MAX_TICK_RATE_HZ: u32 = 120;

/// Default grace period (ms) between broadcasting the shutdown warning and disconnecting peers.
pub const DEFAULT_SHUTDOWN_GRACE_MS: u64 = 1_000;

/// Maximum configurable shutdown grace period (`60_000 ms`).
pub const MAX_SHUTDOWN_GRACE_MS: u64 = 60_000;

/// Default shutdown announcement sent to online players before saving and disconnecting.
pub const DEFAULT_SHUTDOWN_WARNING_MESSAGE: &str = "Server is shutting down. Saving world...";

/// Default SQLite database path relative to the working directory.
pub const DEFAULT_SQLITE_PATH: &str = "data/world.db";

/// Maximum accepted `server.toml` configuration file size (`1 MiB`).
pub const MAX_CONFIG_FILE_BYTES: usize = 1024 * 1024;

/// Root configuration structure loaded from `server.toml` and overridden by `VALLEYD_*` env vars.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    /// Core server identity, schema, tick rate, and shutdown settings.
    pub server: ServerSection,
    /// Lidgren Gen3 UDP socket and application framing settings.
    pub network: NetworkSection,
    /// Authoritative world simulation, capacity, clock, and day-sync settings.
    pub world: WorldSection,
    /// SMAPI client mod admission policy (`vanilla_only`, `allow_smapi`, `require_mods`).
    pub smapi: SmapiSection,
    /// `StorageBackend` (`SQLite` / `PostgreSQL`) and intraday autosave settings.
    pub storage: StorageSection,
    /// Isolated HTTP REST + WebSocket Control API (`valleyd-api`) settings.
    pub api: ControlApiSection,
    /// Structured `tracing` output level and format (`text` / `json`).
    pub logging: LoggingSection,
    /// Interactive stdin administration console settings.
    pub console: ConsoleSection,
}

/// Core `[server]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerSection {
    /// Advertised server display name (shown in `DiscoveryResponse (137)`).
    pub name: String,
    /// Persistent world identifier inside `StorageBackend`.
    pub world_id: String,
    /// Target Stardew Valley `protocolVersion` (default `"1.6.15"`).
    pub protocol_version: String,
    /// Optional path to an extracted `protocol_1.6.15.json` schema (`schema-extractor`).
    pub schema_path: Option<PathBuf>,
    /// Automatically initialize a clean-room starter world on `start` if `world_id` is absent.
    pub auto_init_world: bool,
    /// Starter world location preset used when `auto_init_world = true`.
    pub auto_init_preset: StarterPresetKind,
    /// Authoritative simulation tick rate in Hz (`10..=120`, default `20`).
    pub tick_rate_hz: u32,
    /// System chat announcement broadcast to online players when graceful shutdown starts.
    pub shutdown_warning_message: String,
    /// Grace window (ms) after broadcasting the shutdown warning before disconnecting peers.
    pub shutdown_grace_ms: u64,
}

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            name: DEFAULT_SERVER_NAME.to_owned(),
            world_id: DEFAULT_WORLD_ID.to_owned(),
            protocol_version: TARGET_GAME_VERSION.to_owned(),
            schema_path: None,
            auto_init_world: true,
            auto_init_preset: StarterPresetKind::StandardValley,
            tick_rate_hz: DEFAULT_TICK_RATE_HZ,
            shutdown_warning_message: DEFAULT_SHUTDOWN_WARNING_MESSAGE.to_owned(),
            shutdown_grace_ms: DEFAULT_SHUTDOWN_GRACE_MS,
        }
    }
}

/// Starter world preset selectable in `server.toml` and CLI `valleyd world init`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StarterPresetKind {
    /// Compact 3-location world (`Farm`, `FarmHouse`, `Town`).
    Minimal,
    /// Standard playable Stardew Valley core locations and interior templates.
    #[default]
    StandardValley,
}

impl StarterPresetKind {
    /// Converts this config enum into [`StarterWorldPreset`].
    #[must_use]
    pub const fn to_world_preset(self) -> StarterWorldPreset {
        match self {
            Self::Minimal => StarterWorldPreset::Minimal,
            Self::StandardValley => StarterWorldPreset::StandardValley,
        }
    }
}

/// Network compression strategy selectable in `[network]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionCodecKind {
    /// Disable application-layer payload compression.
    None,
    /// RFC 1950 `zlib` stream (default `PROVISIONAL` strategy).
    #[default]
    Zlib,
    /// RFC 1952 `gzip` stream.
    Gzip,
    /// RFC 1951 raw DEFLATE stream.
    RawDeflate,
}

/// Lidgren UDP transport and framing `[network]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkSection {
    /// Local UDP bind address (default `0.0.0.0:24642`).
    pub bind_addr: SocketAddr,
    /// Initial Lidgren UDP MTU in bytes (default `1200`).
    pub initial_mtu: usize,
    /// Maximum concurrent established Lidgren connections (default `128`).
    pub max_connections: usize,
    /// Maximum concurrent unfinished Lidgren handshakes (default `32`).
    pub max_pending_handshakes: usize,
    /// Heartbeat `Ping` interval in milliseconds (default `4_000`).
    pub ping_interval_ms: u64,
    /// Connection inactivity timeout in milliseconds (default `25_000`).
    pub connection_timeout_ms: u64,
    /// Enable conditional compression for payloads above `compression_threshold_bytes`.
    pub compression_enabled: bool,
    /// Compression strategy applied when `compression_enabled = true`.
    pub compression_codec: CompressionCodecKind,
    /// Byte threshold above which outbound envelopes are compressed (default `1024`).
    pub compression_threshold_bytes: usize,
}

impl Default for NetworkSection {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_PORT),
            initial_mtu: DEFAULT_MTU,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_pending_handshakes: DEFAULT_MAX_PENDING_HANDSHAKES,
            ping_interval_ms: u64::try_from(DEFAULT_PING_INTERVAL.as_millis()).unwrap_or(4_000),
            connection_timeout_ms: u64::try_from(DEFAULT_CONNECTION_TIMEOUT.as_millis())
                .unwrap_or(25_000),
            compression_enabled: true,
            compression_codec: CompressionCodecKind::Zlib,
            compression_threshold_bytes: DEFAULT_COMPRESSION_THRESHOLD,
        }
    }
}

/// Authoritative world simulation `[world]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WorldSection {
    /// Maximum concurrent in-world players (`1..=10_000`, default `100`).
    pub max_players: usize,
    /// Maximum concurrent pre-join lobby sessions (default `200`).
    pub max_lobby_sessions: usize,
    /// Pre-join lobby inactivity timeout in virtual milliseconds (default `45_000`).
    pub lobby_timeout_ms: u64,
    /// Real-time duration (ms) of one 10-minute in-game clock tick (default `7_000`).
    pub ten_minute_tick_ms: u64,
    /// Auto-pause world clock when zero players are online (default `true`).
    pub auto_pause_when_empty: bool,
    /// Percentage of online players required to sleep for early day transition (`1..=100`).
    pub sleep_threshold_percent: u8,
    /// Hard virtual-time deadline (ms) before AFK players are skipped at day sync (`02:00`/sleep).
    pub day_sync_timeout_ms: u64,
    /// Maximum simultaneously active dynamic interior instances.
    pub max_interior_instances: usize,
    /// Default public spawn location identifier (default `"Farm"`).
    pub spawn_location: String,
    /// Enable per-player separate wallets (`true`) or one shared wallet (`false`).
    pub separate_wallets: bool,
    /// Initial shared wallet money balance when `separate_wallets = false`.
    pub starting_money: i32,
}

impl Default for WorldSection {
    fn default() -> Self {
        Self {
            max_players: DEFAULT_MAX_PLAYERS,
            max_lobby_sessions: DEFAULT_MAX_LOBBY_SESSIONS,
            lobby_timeout_ms: LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS,
            ten_minute_tick_ms: DEFAULT_TEN_MINUTE_TICK_MS,
            auto_pause_when_empty: true,
            sleep_threshold_percent: DEFAULT_SLEEP_THRESHOLD_PERCENT,
            day_sync_timeout_ms: DEFAULT_DAY_SYNC_TIMEOUT_MS,
            max_interior_instances: DEFAULT_MAX_INTERIOR_INSTANCES,
            spawn_location: DEFAULT_SPAWN_LOCATION.to_owned(),
            separate_wallets: true,
            starting_money: 500,
        }
    }
}

/// SMAPI lobby admission policy mode (`FR-02.6`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmapiPolicyMode {
    /// Rejects SMAPI clients via `ForceKick (23)` during the lobby handshake.
    VanillaOnly,
    /// Accepts both vanilla and SMAPI clients (default).
    #[default]
    AllowSmapi,
    /// Requires SMAPI with every mod listed in `required_mods`.
    RequireMods,
}

/// Single required SMAPI mod entry in `[smapi]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredModConfig {
    /// Required SMAPI mod unique ID (matched case-insensitively).
    pub id: String,
    /// Optional exact normalized version required (e.g. `"1.2.3"`).
    #[serde(default)]
    pub version: Option<String>,
}

/// SMAPI admission policy `[smapi]` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SmapiSection {
    /// Active SMAPI client admission mode.
    pub policy: SmapiPolicyMode,
    /// Required mods enforced when `policy = "require_mods"`.
    pub required_mods: Vec<RequiredModConfig>,
}

impl SmapiSection {
    /// Validates SMAPI policy invariants and converts into [`SmapiHandshakePolicy`].
    ///
    /// # Errors
    ///
    /// Returns an error if `policy = "require_mods"` has an empty `required_mods` list or any
    /// entry contains an empty/control-character ID or version.
    pub fn to_handshake_policy(&self) -> Result<SmapiHandshakePolicy> {
        let mut parsed = Vec::with_capacity(self.required_mods.len());
        for entry in &self.required_mods {
            let id = entry.id.trim();
            if id.is_empty() || id.chars().any(char::is_control) {
                bail!("smapi.required_mods contains an empty or control-character mod id");
            }
            let version = match &entry.version {
                Some(raw) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                        bail!(
                            "smapi.required_mods entry `{id}` has an empty or invalid version string"
                        );
                    }
                    Some(trimmed.to_owned())
                }
                None => None,
            };
            parsed.push(RequiredMod {
                id: id.to_owned(),
                required_version: version,
            });
        }
        match self.policy {
            SmapiPolicyMode::VanillaOnly => Ok(SmapiHandshakePolicy::VanillaOnly),
            SmapiPolicyMode::AllowSmapi => Ok(SmapiHandshakePolicy::AllowSmapi),
            SmapiPolicyMode::RequireMods => {
                if parsed.is_empty() {
                    bail!(
                        "smapi.policy = \"require_mods\" requires at least one entry in smapi.required_mods"
                    );
                }
                Ok(SmapiHandshakePolicy::RequireMods(parsed))
            }
        }
    }
}

/// Database driver selection in `[storage]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageDriverKind {
    /// Embedded zero-config `SQLite` database (`world.db` with WAL or `:memory:`).
    #[default]
    Sqlite,
    /// Production `PostgreSQL` database pool.
    Postgres,
}

/// Persistence and intraday autosave `[storage]` section.
///
/// Implements a custom [`fmt::Debug`] redacting [`Self::postgres_url`] so credentials never leak
/// into structured logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageSection {
    /// Active persistence driver (`sqlite` or `postgres`).
    pub driver: StorageDriverKind,
    /// File path for embedded `SQLite` (used when `driver = "sqlite"` and `!sqlite_in_memory`).
    pub sqlite_path: PathBuf,
    /// Use ephemeral in-memory `SQLite` (`:memory:`, useful for tests).
    pub sqlite_in_memory: bool,
    /// Maximum pooled `SQLite` connections (`1..=64`, forced to `1` for `:memory:`).
    pub sqlite_max_connections: u32,
    /// `SQLite` `PRAGMA busy_timeout` in milliseconds (`100..=300_000`).
    pub sqlite_busy_timeout_ms: u64,
    /// `PostgreSQL` connection URI (`postgres://user:pass@host:5432/valleyd`).
    pub postgres_url: Option<String>,
    /// Maximum pooled `PostgreSQL` connections (`1..=512`).
    pub postgres_max_connections: u32,
    /// Minimum idle `PostgreSQL` connections (`0..=postgres_max_connections`).
    pub postgres_min_connections: u32,
    /// `PostgreSQL` acquire timeout in milliseconds (`100..=300_000`).
    pub postgres_acquire_timeout_ms: u64,
    /// Non-blocking intraday autosave configuration (`FR-07.2`).
    pub autosave: AutosaveConfig,
}

impl Default for StorageSection {
    fn default() -> Self {
        Self {
            driver: StorageDriverKind::Sqlite,
            sqlite_path: PathBuf::from(DEFAULT_SQLITE_PATH),
            sqlite_in_memory: false,
            sqlite_max_connections: DEFAULT_SQLITE_MAX_CONNECTIONS,
            sqlite_busy_timeout_ms: DEFAULT_SQLITE_BUSY_TIMEOUT_MS,
            postgres_url: None,
            postgres_max_connections: DEFAULT_POSTGRES_MAX_CONNECTIONS,
            postgres_min_connections: DEFAULT_POSTGRES_MIN_CONNECTIONS,
            postgres_acquire_timeout_ms: DEFAULT_POSTGRES_ACQUIRE_TIMEOUT_MS,
            autosave: AutosaveConfig::default(),
        }
    }
}

impl fmt::Debug for StorageSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageSection")
            .field("driver", &self.driver)
            .field("sqlite_path", &self.sqlite_path)
            .field("sqlite_in_memory", &self.sqlite_in_memory)
            .field("sqlite_max_connections", &self.sqlite_max_connections)
            .field("sqlite_busy_timeout_ms", &self.sqlite_busy_timeout_ms)
            .field(
                "postgres_url",
                &self.postgres_url.as_ref().map(|_| "<redacted>"),
            )
            .field("postgres_max_connections", &self.postgres_max_connections)
            .field("postgres_min_connections", &self.postgres_min_connections)
            .field(
                "postgres_acquire_timeout_ms",
                &self.postgres_acquire_timeout_ms,
            )
            .field("autosave", &self.autosave)
            .finish()
    }
}

impl StorageSection {
    /// Builds and validates a [`StorageConfig`] for `valleyd-world`.
    ///
    /// # Errors
    ///
    /// Returns an error if required driver parameters are missing or out of bounds.
    pub fn to_storage_config(&self) -> Result<StorageConfig> {
        let cfg = match self.driver {
            StorageDriverKind::Sqlite => {
                let mut sqlite = if self.sqlite_in_memory {
                    SqliteConfig::in_memory()
                } else {
                    SqliteConfig::file(&self.sqlite_path)
                };
                sqlite.busy_timeout_ms = self.sqlite_busy_timeout_ms;
                sqlite.max_connections = if self.sqlite_in_memory {
                    1
                } else {
                    self.sqlite_max_connections
                };
                StorageConfig::Sqlite(sqlite)
            }
            StorageDriverKind::Postgres => {
                let Some(url) = self
                    .postgres_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    bail!(
                        "storage.driver = \"postgres\" requires `storage.postgres_url` (or `VALLEYD_STORAGE_POSTGRES_URL`)"
                    );
                };
                let pg = PostgresConfig {
                    url: url.to_owned(),
                    max_connections: self.postgres_max_connections,
                    min_connections: self.postgres_min_connections,
                    acquire_timeout_ms: self.postgres_acquire_timeout_ms,
                };
                StorageConfig::Postgres(pg)
            }
        };
        cfg.validate()
            .context("invalid [storage] driver configuration")?;
        Ok(cfg)
    }

    /// Ensures the parent directory exists for a file-backed `SQLite` database.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if creating the parent directory fails.
    pub fn ensure_sqlite_parent_dir(&self) -> Result<()> {
        if self.driver == StorageDriverKind::Sqlite
            && !self.sqlite_in_memory
            && let Some(parent) = self.sqlite_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create SQLite storage directory `{}`",
                    parent.display()
                )
            })?;
        }
        Ok(())
    }
}

/// Administrator account entry in `[api]`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiAdminConfig {
    /// Unique login username.
    pub username: String,
    /// Valid `$argon2id$v=19$` PHC password hash.
    pub password_hash: String,
    /// RBAC role (`viewer`, `moderator`, `admin`, `owner`).
    pub role: Role,
    /// Whether this account is enabled (default `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl fmt::Debug for ApiAdminConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiAdminConfig")
            .field("username", &self.username)
            .field("password_hash", &"<redacted>")
            .field("role", &self.role)
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// Static Bearer token entry in `[api]`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiStaticTokenConfig {
    /// Stable non-secret token identifier.
    pub id: String,
    /// Subject name attributed in audit logs and commands.
    pub subject: String,
    /// RBAC role granted to this token.
    pub role: Role,
    /// Optional high-entropy plaintext token (`>= 24` bytes). Mutually exclusive with `secret_hash`.
    #[serde(default)]
    pub secret: Option<String>,
    /// Optional `$argon2id$v=19$` PHC hash for `vt_<id>.<secret>` tokens.
    #[serde(default)]
    pub secret_hash: Option<String>,
}

impl fmt::Debug for ApiStaticTokenConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiStaticTokenConfig")
            .field("id", &self.id)
            .field("subject", &self.subject)
            .field("role", &self.role)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field(
                "secret_hash",
                &self.secret_hash.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Isolated HTTP REST + WebSocket Control API `[api]` section (`FR-09.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ControlApiSection {
    /// Enable the embedded Control API HTTP/WS server (default `true`).
    pub enabled: bool,
    /// TCP socket bind address (defaults strictly to `127.0.0.1:8080`).
    pub bind_addr: SocketAddr,
    /// Must be explicitly `true` before binding to a non-loopback address.
    pub allow_non_loopback: bool,
    /// Timeout (ms) waiting for the game loop to service a control request.
    pub request_timeout_ms: u64,
    /// Bounded queue capacity for the non-blocking control channel.
    pub control_queue_capacity: usize,
    /// Bounded broadcast capacity for the live WebSocket event hub.
    pub stream_capacity: usize,
    /// Maximum HTTP request body size in bytes.
    pub max_body_bytes: usize,
    /// Maximum simultaneous WebSocket stream connections.
    pub max_ws_connections: usize,
    /// Require at least `Viewer` RBAC authentication on `GET /metrics` (default `true`).
    pub require_auth_for_metrics: bool,
    /// Expose `GET /api/v1/openapi.json` (default `true`).
    pub enable_openapi: bool,
    /// Explicit CORS and WebSocket `Origin` allowlist (`scheme://host[:port]`).
    pub allowed_origins: Vec<String>,
    /// Issued session token lifetime in seconds (`60..=86_400`).
    pub session_ttl_secs: u64,
    /// Maximum concurrent active sessions held in memory.
    pub max_active_sessions: usize,
    /// Maximum failed login attempts per account inside `login_window_secs`.
    pub login_max_attempts_per_window: u32,
    /// Login rate-limit window duration in seconds.
    pub login_window_secs: u64,
    /// Maximum concurrent `Argon2id` verifications in `spawn_blocking`.
    pub max_concurrent_argon2_ops: usize,
    /// Configured administrator accounts (`$argon2id$v=19$` hashes).
    pub admins: Vec<ApiAdminConfig>,
    /// Configured static Bearer tokens.
    pub static_tokens: Vec<ApiStaticTokenConfig>,
}

impl Default for ControlApiSection {
    fn default() -> Self {
        Self {
            enabled: true,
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
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            max_active_sessions: DEFAULT_MAX_ACTIVE_SESSIONS,
            login_max_attempts_per_window: DEFAULT_LOGIN_MAX_ATTEMPTS,
            login_window_secs: DEFAULT_LOGIN_WINDOW_SECS,
            max_concurrent_argon2_ops: DEFAULT_MAX_CONCURRENT_ARGON2_OPS,
            admins: Vec::new(),
            static_tokens: Vec::new(),
        }
    }
}

impl ControlApiSection {
    /// Converts into validated [`ApiConfig`] for `valleyd-api`.
    ///
    /// # Errors
    ///
    /// Returns an error if any [`ApiConfig`] security or resource invariant is violated.
    pub fn to_api_config(&self) -> Result<ApiConfig> {
        let cfg = ApiConfig {
            bind_addr: self.bind_addr,
            allow_non_loopback: self.allow_non_loopback,
            request_timeout_ms: self.request_timeout_ms,
            control_queue_capacity: self.control_queue_capacity,
            stream_capacity: self.stream_capacity,
            max_body_bytes: self.max_body_bytes,
            max_ws_connections: self.max_ws_connections,
            require_auth_for_metrics: self.require_auth_for_metrics,
            enable_openapi: self.enable_openapi,
            allowed_origins: self.allowed_origins.clone(),
        };
        cfg.validate().context("invalid [api] configuration")?;
        Ok(cfg)
    }

    /// Converts into validated [`AuthConfig`] using the supplied [`Argon2Profile`].
    ///
    /// # Errors
    ///
    /// Returns an error if any static token specifies neither or both `secret`/`secret_hash`,
    /// or if [`AuthConfig::validate`] rejects accounts, tokens, or session limits.
    pub fn to_auth_config(&self, argon2_profile: Argon2Profile) -> Result<AuthConfig> {
        let accounts = self
            .admins
            .iter()
            .map(|a| AdminAccount {
                username: a.username.clone(),
                password_hash: a.password_hash.clone(),
                role: a.role,
                enabled: a.enabled,
            })
            .collect();
        let mut static_tokens = Vec::with_capacity(self.static_tokens.len());
        for tok in &self.static_tokens {
            let secret = match (&tok.secret, &tok.secret_hash) {
                (Some(plain), None) => StaticTokenSecret::Plaintext(plain.clone()),
                (None, Some(hash)) => StaticTokenSecret::Argon2Hash(hash.clone()),
                (Some(_), Some(_)) => {
                    bail!(
                        "api.static_tokens `{}` must specify only one of `secret` or `secret_hash`",
                        tok.id
                    );
                }
                (None, None) => {
                    bail!(
                        "api.static_tokens `{}` must specify either `secret` or `secret_hash`",
                        tok.id
                    );
                }
            };
            static_tokens.push(StaticTokenConfig {
                id: tok.id.clone(),
                subject: tok.subject.clone(),
                role: tok.role,
                secret,
            });
        }
        let cfg = AuthConfig {
            accounts,
            static_tokens,
            session_ttl_secs: self.session_ttl_secs,
            max_active_sessions: self.max_active_sessions,
            login_max_attempts_per_window: self.login_max_attempts_per_window,
            login_window_secs: self.login_window_secs,
            max_concurrent_argon2_ops: self.max_concurrent_argon2_ops,
            argon2_profile,
        };
        cfg.validate().context("invalid [api] auth configuration")?;
        Ok(cfg)
    }
}

/// Structured logging output format (`FR-10.3`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    /// Human-readable compact log lines (default for local and interactive use).
    #[default]
    Text,
    /// Structured JSON log lines suitable for log aggregators and containers.
    Json,
}

/// Structured logging `[logging]` section (`FR-10.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingSection {
    /// `tracing_subscriber::EnvFilter` directive string (e.g. `"info"`, `"valleyd_server=debug"`).
    pub level: String,
    /// Output format (`text` or `json`).
    pub format: LogFormat,
}

impl Default for LoggingSection {
    fn default() -> Self {
        Self {
            level: "info".to_owned(),
            format: LogFormat::Text,
        }
    }
}

/// Interactive console `[console]` section (`FR-10.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConsoleSection {
    /// Enable reading interactive operator commands from `stdin` during `valleyd start`.
    pub enabled: bool,
}

impl Default for ConsoleSection {
    fn default() -> Self {
        Self { enabled: true }
    }
}

impl ServerConfig {
    /// Loads a [`ServerConfig`] from TOML string content without reading process env vars.
    ///
    /// # Errors
    ///
    /// Returns an error if TOML parsing fails or unknown keys are present.
    pub fn from_toml_str(raw: &str) -> Result<Self> {
        if raw.len() > MAX_CONFIG_FILE_BYTES {
            bail!(
                "configuration payload length {} exceeds maximum {} bytes",
                raw.len(),
                MAX_CONFIG_FILE_BYTES
            );
        }
        toml::from_str(raw).context("failed to parse server.toml configuration")
    }

    /// Loads a [`ServerConfig`] from `path` (if `Some`), or falls back to `./server.toml` if
    /// present and otherwise [`Self::default()`], then applies `env` (`VALLEYD_*`) overrides and
    /// validates the result.
    ///
    /// # Errors
    ///
    /// Returns an error if an explicit `path` cannot be read, TOML parsing fails, an env override
    /// is malformed, or validation fails.
    pub fn load_with_env(path: Option<&Path>, env: &BTreeMap<String, String>) -> Result<Self> {
        let mut config = match path {
            Some(explicit) => {
                let raw = read_bounded_config_file(explicit)?;
                Self::from_toml_str(&raw).with_context(|| {
                    format!("failed to parse config file `{}`", explicit.display())
                })?
            }
            None => {
                let default_path = Path::new("server.toml");
                if default_path.is_file() {
                    let raw = read_bounded_config_file(default_path)?;
                    Self::from_toml_str(&raw).context("failed to parse default `./server.toml`")?
                } else {
                    Self::default()
                }
            }
        };
        config.apply_env_overrides(env)?;
        config.validate()?;
        Ok(config)
    }

    /// Convenience wrapper loading config from `path` and the current process environment.
    ///
    /// # Errors
    ///
    /// Returns any file, parse, env override, or validation error.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let env = collect_process_env();
        Self::load_with_env(path, &env)
    }

    /// Renders a canonical TOML representation of this configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if TOML serialization fails.
    pub fn to_toml_pretty(&self) -> Result<String> {
        toml::to_string_pretty(self).context("failed to serialize ServerConfig to TOML")
    }

    /// Validates all sections and cross-crate invariants (`WorldConfig`, `PeerConfig`,
    /// `StorageConfig`, `AutosaveConfig`, `ApiConfig`, `AuthConfig`, `SmapiSection`, `EnvFilter`,
    /// and optional `schema_path`).
    ///
    /// # Errors
    ///
    /// Returns a human-readable error naming the failing section/field.
    pub fn validate(&self) -> Result<()> {
        if !(MIN_TICK_RATE_HZ..=MAX_TICK_RATE_HZ).contains(&self.server.tick_rate_hz) {
            bail!(
                "server.tick_rate_hz must be within {MIN_TICK_RATE_HZ}..={MAX_TICK_RATE_HZ} (got {})",
                self.server.tick_rate_hz
            );
        }
        if self.server.shutdown_grace_ms > MAX_SHUTDOWN_GRACE_MS {
            bail!(
                "server.shutdown_grace_ms must be <= {MAX_SHUTDOWN_GRACE_MS} ms (got {})",
                self.server.shutdown_grace_ms
            );
        }
        if self.server.shutdown_warning_message.len() > 256
            || self
                .server
                .shutdown_warning_message
                .chars()
                .any(char::is_control)
        {
            bail!(
                "server.shutdown_warning_message must be <= 256 bytes without control characters"
            );
        }
        EnvFilter::try_new(&self.logging.level).with_context(|| {
            format!(
                "invalid logging.level filter directive `{}`",
                self.logging.level
            )
        })?;
        let _ = self.to_world_config()?;
        let _ = self.to_peer_config()?;
        let _ = self.storage.to_storage_config()?;
        self.storage
            .autosave
            .validate()
            .context("invalid [storage.autosave] configuration")?;
        if self.api.enabled {
            let _ = self.api.to_api_config()?;
            let _ = self.api.to_auth_config(Argon2Profile::Production)?;
        }
        let schema = self.load_protocol_schema()?;
        schema
            .verify_protocol_version(&self.server.protocol_version)
            .with_context(|| {
                format!(
                    "loaded protocol schema is incompatible with server.protocol_version `{}`",
                    self.server.protocol_version
                )
            })?;
        Ok(())
    }

    /// Builds a validated [`WorldConfig`] from `[server]`, `[world]`, and `[smapi]`.
    ///
    /// # Errors
    ///
    /// Returns an error if any world, slot, clock, day-sync, or SMAPI parameter is invalid.
    pub fn to_world_config(&self) -> Result<WorldConfig> {
        let spawn = LocationId::new(&self.world.spawn_location).with_context(|| {
            format!(
                "invalid world.spawn_location `{}`",
                self.world.spawn_location
            )
        })?;
        let smapi_policy = self.smapi.to_handshake_policy()?;
        let unique_game_id = derive_unique_game_id(&self.server.world_id, &self.server.name);
        let clock = WorldClockConfig {
            ten_minute_tick_ms: self.world.ten_minute_tick_ms,
            auto_pause_when_empty: self.world.auto_pause_when_empty,
            unique_id_for_this_game: unique_game_id,
            ..WorldClockConfig::default()
        };
        let slots = SlotConfig {
            max_players: self.world.max_players,
            max_lobby_sessions: self.world.max_lobby_sessions,
            ..SlotConfig::default()
        };
        let day_sync = DaySyncConfig {
            sleep_threshold_percent: self.world.sleep_threshold_percent,
            barrier_timeout_ms: self.world.day_sync_timeout_ms,
            ..DaySyncConfig::default()
        };
        let wallet = TeamWalletConfig {
            use_separate_wallets: self.world.separate_wallets,
            shared_money: self.world.starting_money,
        };
        let cfg = WorldConfig::default()
            .with_world_id(&self.server.world_id)
            .context("invalid server.world_id")?
            .with_server_name(&self.server.name)
            .with_protocol_version(&self.server.protocol_version)
            .with_lobby_timeout_ms(self.world.lobby_timeout_ms)
            .context("invalid world.lobby_timeout_ms")?
            .with_smapi_policy(smapi_policy)
            .with_slots(slots)
            .with_clock(clock)
            .with_wallet(wallet)
            .with_spawn_location(spawn)
            .with_max_interior_instances(self.world.max_interior_instances)
            .context("invalid world.max_interior_instances")?
            .with_day_sync(day_sync);
        cfg.validate().context("invalid [world] configuration")?;
        Ok(cfg)
    }

    /// Builds default [`WorldInitOptions`] aligned with this server configuration for
    /// `auto_init_world` or `valleyd world init`.
    ///
    /// # Errors
    ///
    /// Returns an error if world identity, spawn location, or clock fields fail validation.
    pub fn to_world_init_options(&self) -> Result<WorldInitOptions> {
        let spawn = LocationId::new(&self.world.spawn_location).with_context(|| {
            format!(
                "invalid world.spawn_location `{}`",
                self.world.spawn_location
            )
        })?;
        let opts = WorldInitOptions {
            world_id: self.server.world_id.clone(),
            world_name: self.server.name.clone(),
            protocol_version: self.server.protocol_version.clone(),
            ten_minute_tick_ms: self.world.ten_minute_tick_ms,
            auto_pause_when_empty: self.world.auto_pause_when_empty,
            wallet: TeamWalletConfig {
                use_separate_wallets: self.world.separate_wallets,
                shared_money: self.world.starting_money,
            },
            preset: self.server.auto_init_preset.to_world_preset(),
            spawn_location: spawn,
            ..WorldInitOptions::default()
        };
        opts.validate()
            .context("invalid world init options derived from ServerConfig")?;
        Ok(opts)
    }

    /// Builds a validated Lidgren server [`PeerConfig`] from `[network]`.
    ///
    /// # Errors
    ///
    /// Returns an error if MTU, connection limits, or heartbeat timings are invalid.
    pub fn to_peer_config(&self) -> Result<PeerConfig> {
        let server_uid = derive_unique_game_id(&self.server.world_id, &self.server.name);
        let cfg = PeerConfig::server(APP_IDENTIFIER, server_uid)
            .context("failed to build default Lidgren server PeerConfig")?
            .with_initial_mtu(self.network.initial_mtu)
            .context("invalid network.initial_mtu")?
            .with_max_connections(self.network.max_connections)
            .context("invalid network.max_connections")?
            .with_max_pending_handshakes(self.network.max_pending_handshakes)
            .context("invalid network.max_pending_handshakes")?
            .with_heartbeat(
                Duration::from_millis(self.network.ping_interval_ms),
                Duration::from_millis(self.network.connection_timeout_ms),
            )
            .context("invalid network heartbeat timings")?;
        cfg.validate()
            .context("invalid [network] Lidgren configuration")?;
        Ok(cfg)
    }

    /// Loads [`ProtocolSchema`] from `server.schema_path` if configured, or returns the clean-room
    /// synthetic offline `1.6.15` schema.
    ///
    /// Enforces [`SchemaLimits::default()`] (4 MiB) before reading the file into memory.
    ///
    /// # Errors
    ///
    /// Returns an error if `server.schema_path` is not a regular file, exceeds `SchemaLimits`,
    /// cannot be opened, or fails `ProtocolSchema v1` validation.
    pub fn load_protocol_schema(&self) -> Result<ProtocolSchema> {
        let Some(path) = &self.server.schema_path else {
            return Ok(ProtocolSchema::synthetic_offline_1_6_15());
        };
        let limits = SchemaLimits::default();
        let meta = fs::metadata(path)
            .with_context(|| format!("failed to inspect protocol schema `{}`", path.display()))?;
        if !meta.is_file() {
            bail!(
                "protocol schema path `{}` is not a regular file",
                path.display()
            );
        }
        if meta.len() > limits.max_schema_bytes() as u64 {
            bail!(
                "protocol schema `{}` size {} exceeds maximum {} bytes",
                path.display(),
                meta.len(),
                limits.max_schema_bytes()
            );
        }
        let file = fs::File::open(path)
            .with_context(|| format!("failed to open protocol schema `{}`", path.display()))?;
        ProtocolSchema::from_json_reader(file, limits)
            .with_context(|| format!("invalid protocol schema `{}`", path.display()))
    }

    /// Returns the fixed simulation tick period derived from `server.tick_rate_hz`.
    #[must_use]
    pub fn tick_duration(&self) -> Duration {
        let hz = u64::from(self.server.tick_rate_hz.max(1));
        Duration::from_micros(1_000_000 / hz)
    }
}

fn read_bounded_config_file(path: &Path) -> Result<String> {
    let meta = fs::metadata(path)
        .with_context(|| format!("failed to access config file `{}`", path.display()))?;
    if !meta.is_file() {
        bail!("config path `{}` is not a regular file", path.display());
    }
    if meta.len() > MAX_CONFIG_FILE_BYTES as u64 {
        bail!(
            "config file `{}` size {} exceeds maximum {} bytes",
            path.display(),
            meta.len(),
            MAX_CONFIG_FILE_BYTES
        );
    }
    fs::read_to_string(path)
        .with_context(|| format!("failed to read config file `{}`", path.display()))
}

const fn default_true() -> bool {
    true
}
