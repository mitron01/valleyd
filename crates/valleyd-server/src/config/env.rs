//! Deterministic `VALLEYD_*` environment variable overrides for [`super::ServerConfig`].

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use valleyd_api::Role;

use super::{
    ApiAdminConfig, ApiStaticTokenConfig, CompressionCodecKind, LogFormat, RequiredModConfig,
    ServerConfig, SmapiPolicyMode, StarterPresetKind, StorageDriverKind,
};

/// Collects all `VALLEYD_*` variables from the current process environment into a deterministic map.
#[must_use]
pub fn collect_process_env() -> BTreeMap<String, String> {
    std::env::vars()
        .filter(|(k, _)| k.starts_with("VALLEYD_"))
        .collect()
}

impl ServerConfig {
    /// Applies `VALLEYD_*` environment overrides from `env` onto `self`.
    ///
    /// Accepts an explicit map rather than reading global process state directly so callers and
    /// parallel tests remain 100% deterministic and `unsafe`-free.
    ///
    /// # Errors
    ///
    /// Returns a clear error naming the offending `VALLEYD_*` variable if any value fails parsing.
    pub fn apply_env_overrides(&mut self, env: &BTreeMap<String, String>) -> Result<()> {
        self.apply_server_env(env)?;
        self.apply_network_env(env)?;
        self.apply_world_env(env)?;
        self.apply_smapi_env(env)?;
        self.apply_storage_env(env)?;
        self.apply_api_env(env)?;
        self.apply_logging_and_console_env(env)?;
        Ok(())
    }

    fn apply_server_env(&mut self, env: &BTreeMap<String, String>) -> Result<()> {
        if let Some(v) = env.get("VALLEYD_SERVER_NAME") {
            self.server.name.clone_from(v);
        }
        if let Some(v) = env.get("VALLEYD_WORLD_ID") {
            self.server.world_id.clone_from(v);
        }
        if let Some(v) = env.get("VALLEYD_PROTOCOL_VERSION") {
            self.server.protocol_version.clone_from(v);
        }
        if let Some(v) = env.get("VALLEYD_SCHEMA_PATH") {
            self.server.schema_path = if v.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(v))
            };
        }
        if let Some(v) = parse_opt_bool(env, "VALLEYD_AUTO_INIT_WORLD")? {
            self.server.auto_init_world = v;
        }
        if let Some(v) = env.get("VALLEYD_AUTO_INIT_PRESET") {
            self.server.auto_init_preset = match v.trim().to_ascii_lowercase().as_str() {
                "minimal" => StarterPresetKind::Minimal,
                "standard_valley" | "standard" => StarterPresetKind::StandardValley,
                _ => bail!(
                    "invalid VALLEYD_AUTO_INIT_PRESET `{v}` (expected `minimal` or `standard_valley`)"
                ),
            };
        }
        if let Some(v) = parse_opt_num::<u32>(env, "VALLEYD_TICK_RATE_HZ")? {
            self.server.tick_rate_hz = v;
        }
        if let Some(v) = env.get("VALLEYD_SHUTDOWN_WARNING_MESSAGE") {
            self.server.shutdown_warning_message.clone_from(v);
        }
        if let Some(v) = parse_opt_num::<u64>(env, "VALLEYD_SHUTDOWN_GRACE_MS")? {
            self.server.shutdown_grace_ms = v;
        }
        Ok(())
    }

    fn apply_network_env(&mut self, env: &BTreeMap<String, String>) -> Result<()> {
        if let Some(v) = env.get("VALLEYD_NETWORK_BIND_ADDR") {
            self.network.bind_addr = v
                .trim()
                .parse()
                .with_context(|| format!("invalid VALLEYD_NETWORK_BIND_ADDR `{v}`"))?;
        }
        if let Some(v) = parse_opt_num::<usize>(env, "VALLEYD_NETWORK_INITIAL_MTU")? {
            self.network.initial_mtu = v;
        }
        if let Some(v) = parse_opt_num::<usize>(env, "VALLEYD_NETWORK_MAX_CONNECTIONS")? {
            self.network.max_connections = v;
        }
        if let Some(v) = parse_opt_num::<usize>(env, "VALLEYD_NETWORK_MAX_PENDING_HANDSHAKES")? {
            self.network.max_pending_handshakes = v;
        }
        if let Some(v) = parse_opt_num::<u64>(env, "VALLEYD_NETWORK_PING_INTERVAL_MS")? {
            self.network.ping_interval_ms = v;
        }
        if let Some(v) = parse_opt_num::<u64>(env, "VALLEYD_NETWORK_CONNECTION_TIMEOUT_MS")? {
            self.network.connection_timeout_ms = v;
        }
        if let Some(v) = parse_opt_bool(env, "VALLEYD_NETWORK_COMPRESSION_ENABLED")? {
            self.network.compression_enabled = v;
        }
        if let Some(v) = env.get("VALLEYD_NETWORK_COMPRESSION_CODEC") {
            self.network.compression_codec = match v.trim().to_ascii_lowercase().as_str() {
                "none" => CompressionCodecKind::None,
                "zlib" => CompressionCodecKind::Zlib,
                "gzip" => CompressionCodecKind::Gzip,
                "raw_deflate" | "deflate" => CompressionCodecKind::RawDeflate,
                _ => bail!(
                    "invalid VALLEYD_NETWORK_COMPRESSION_CODEC `{v}` (expected `none`, `zlib`, `gzip`, or `raw_deflate`)"
                ),
            };
        }
        if let Some(v) = parse_opt_num::<usize>(env, "VALLEYD_NETWORK_COMPRESSION_THRESHOLD_BYTES")?
        {
            self.network.compression_threshold_bytes = v;
        }
        Ok(())
    }

    fn apply_world_env(&mut self, env: &BTreeMap<String, String>) -> Result<()> {
        if let Some(v) = parse_opt_num::<usize>(env, "VALLEYD_WORLD_MAX_PLAYERS")? {
            self.world.max_players = v;
        }
        if let Some(v) = parse_opt_num::<usize>(env, "VALLEYD_WORLD_MAX_LOBBY_SESSIONS")? {
            self.world.max_lobby_sessions = v;
        }
        if let Some(v) = parse_opt_num::<u64>(env, "VALLEYD_WORLD_LOBBY_TIMEOUT_MS")? {
            self.world.lobby_timeout_ms = v;
        }
        if let Some(v) = parse_opt_num::<u64>(env, "VALLEYD_WORLD_TEN_MINUTE_TICK_MS")? {
            self.world.ten_minute_tick_ms = v;
        }
        if let Some(v) = parse_opt_bool(env, "VALLEYD_WORLD_AUTO_PAUSE_WHEN_EMPTY")? {
            self.world.auto_pause_when_empty = v;
        }
        if let Some(v) = parse_opt_num::<u8>(env, "VALLEYD_WORLD_SLEEP_THRESHOLD_PERCENT")? {
            self.world.sleep_threshold_percent = v;
        }
        if let Some(v) = parse_opt_num::<u64>(env, "VALLEYD_WORLD_DAY_SYNC_TIMEOUT_MS")? {
            self.world.day_sync_timeout_ms = v;
        }
        if let Some(v) = parse_opt_num::<usize>(env, "VALLEYD_WORLD_MAX_INTERIOR_INSTANCES")? {
            self.world.max_interior_instances = v;
        }
        if let Some(v) = env.get("VALLEYD_WORLD_SPAWN_LOCATION") {
            self.world.spawn_location.clone_from(v);
        }
        if let Some(v) = parse_opt_bool(env, "VALLEYD_WORLD_SEPARATE_WALLETS")? {
            self.world.separate_wallets = v;
        }
        if let Some(v) = parse_opt_num::<i32>(env, "VALLEYD_WORLD_STARTING_MONEY")? {
            self.world.starting_money = v;
        }
        Ok(())
    }

    fn apply_smapi_env(&mut self, env: &BTreeMap<String, String>) -> Result<()> {
        if let Some(v) = env.get("VALLEYD_SMAPI_POLICY") {
            self.smapi.policy = match v.trim().to_ascii_lowercase().as_str() {
                "vanilla_only" => SmapiPolicyMode::VanillaOnly,
                "allow_smapi" => SmapiPolicyMode::AllowSmapi,
                "require_mods" => SmapiPolicyMode::RequireMods,
                _ => bail!(
                    "invalid VALLEYD_SMAPI_POLICY `{v}` (expected `vanilla_only`, `allow_smapi`, or `require_mods`)"
                ),
            };
        }
        if let Some(raw) = env.get("VALLEYD_SMAPI_REQUIRED_MODS") {
            self.smapi.required_mods = parse_required_mods_csv(raw)?;
        }
        Ok(())
    }

    fn apply_storage_env(&mut self, env: &BTreeMap<String, String>) -> Result<()> {
        if let Some(v) = env.get("VALLEYD_STORAGE_DRIVER") {
            self.storage.driver = match v.trim().to_ascii_lowercase().as_str() {
                "sqlite" => StorageDriverKind::Sqlite,
                "postgres" | "postgresql" => StorageDriverKind::Postgres,
                _ => {
                    bail!("invalid VALLEYD_STORAGE_DRIVER `{v}` (expected `sqlite` or `postgres`)")
                }
            };
        }
        if let Some(v) = env.get("VALLEYD_STORAGE_SQLITE_PATH") {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                bail!("VALLEYD_STORAGE_SQLITE_PATH must not be empty");
            }
            self.storage.sqlite_path = PathBuf::from(trimmed);
        }
        if let Some(v) = parse_opt_bool(env, "VALLEYD_STORAGE_SQLITE_IN_MEMORY")? {
            self.storage.sqlite_in_memory = v;
        }
        if let Some(v) = env.get("VALLEYD_STORAGE_POSTGRES_URL") {
            self.storage.postgres_url = if v.trim().is_empty() {
                None
            } else {
                Some(v.clone())
            };
        }
        if let Some(v) = parse_opt_bool(env, "VALLEYD_STORAGE_AUTOSAVE_ENABLED")? {
            self.storage.autosave.enabled = v;
        }
        if let Some(v) = parse_opt_num::<u64>(env, "VALLEYD_STORAGE_AUTOSAVE_INTERVAL_MS")? {
            self.storage.autosave.interval_ms = v;
        }
        if let Some(v) = parse_opt_bool(env, "VALLEYD_STORAGE_AUTOSAVE_SAVE_ON_DAY_CHANGE")? {
            self.storage.autosave.save_on_day_change = v;
        }
        if let Some(v) = parse_opt_bool(env, "VALLEYD_STORAGE_AUTOSAVE_SAVE_ON_SHUTDOWN")? {
            self.storage.autosave.save_on_shutdown = v;
        }
        if let Some(v) = parse_opt_bool(env, "VALLEYD_STORAGE_AUTOSAVE_SKIP_WHEN_CLEAN")? {
            self.storage.autosave.skip_when_clean = v;
        }
        Ok(())
    }

    fn apply_api_env(&mut self, env: &BTreeMap<String, String>) -> Result<()> {
        if let Some(v) = parse_opt_bool(env, "VALLEYD_API_ENABLED")? {
            self.api.enabled = v;
        }
        if let Some(v) = env.get("VALLEYD_API_BIND_ADDR") {
            self.api.bind_addr = v
                .trim()
                .parse()
                .with_context(|| format!("invalid VALLEYD_API_BIND_ADDR `{v}`"))?;
        }
        if let Some(v) = parse_opt_bool(env, "VALLEYD_API_ALLOW_NON_LOOPBACK")? {
            self.api.allow_non_loopback = v;
        }
        if let Some(v) = parse_opt_bool(env, "VALLEYD_API_REQUIRE_AUTH_FOR_METRICS")? {
            self.api.require_auth_for_metrics = v;
        }
        if let Some(v) = parse_opt_bool(env, "VALLEYD_API_ENABLE_OPENAPI")? {
            self.api.enable_openapi = v;
        }
        if let Some(v) = env.get("VALLEYD_API_ALLOWED_ORIGINS") {
            self.api.allowed_origins = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
        }
        self.apply_api_credentials_env(env)?;
        Ok(())
    }

    fn apply_api_credentials_env(&mut self, env: &BTreeMap<String, String>) -> Result<()> {
        if let Some(raw) = env
            .get("VALLEYD_API_STATIC_TOKEN")
            .filter(|s| !s.trim().is_empty())
        {
            let token = parse_env_static_token(raw, false)?;
            upsert_static_token(&mut self.api.static_tokens, token);
        }
        if let Some(raw) = env
            .get("VALLEYD_API_STATIC_TOKEN_HASH")
            .filter(|s| !s.trim().is_empty())
        {
            let token = parse_env_static_token(raw, true)?;
            upsert_static_token(&mut self.api.static_tokens, token);
        }
        let admin_user = env
            .get("VALLEYD_API_ADMIN_USERNAME")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let admin_hash = env
            .get("VALLEYD_API_ADMIN_PASSWORD_HASH")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let admin_role = env
            .get("VALLEYD_API_ADMIN_ROLE")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());

        if admin_user.is_none() && (admin_hash.is_some() || admin_role.is_some()) {
            bail!(
                "VALLEYD_API_ADMIN_PASSWORD_HASH / VALLEYD_API_ADMIN_ROLE require VALLEYD_API_ADMIN_USERNAME to be set"
            );
        }
        if let Some(username) = admin_user {
            let Some(password_hash) = admin_hash else {
                bail!(
                    "VALLEYD_API_ADMIN_USERNAME requires VALLEYD_API_ADMIN_PASSWORD_HASH to be set"
                );
            };
            let role = match admin_role {
                Some(r) => parse_role(r, "VALLEYD_API_ADMIN_ROLE")?,
                None => Role::Owner,
            };
            let admin = ApiAdminConfig {
                username: username.to_owned(),
                password_hash: password_hash.to_owned(),
                role,
                enabled: true,
            };
            if let Some(existing) = self
                .api
                .admins
                .iter_mut()
                .find(|a| a.username == admin.username)
            {
                *existing = admin;
            } else {
                self.api.admins.push(admin);
            }
        }
        Ok(())
    }

    fn apply_logging_and_console_env(&mut self, env: &BTreeMap<String, String>) -> Result<()> {
        if let Some(v) = env.get("VALLEYD_LOG_LEVEL") {
            self.logging.level.clone_from(v);
        }
        if let Some(v) = env.get("VALLEYD_LOG_FORMAT") {
            self.logging.format = match v.trim().to_ascii_lowercase().as_str() {
                "text" => LogFormat::Text,
                "json" => LogFormat::Json,
                _ => bail!("invalid VALLEYD_LOG_FORMAT `{v}` (expected `text` or `json`)"),
            };
        }
        if let Some(v) = parse_opt_bool(env, "VALLEYD_CONSOLE_ENABLED")? {
            self.console.enabled = v;
        }
        Ok(())
    }
}

fn parse_opt_bool(env: &BTreeMap<String, String>, key: &str) -> Result<Option<bool>> {
    let Some(raw) = env.get(key) else {
        return Ok(None);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(Some(true)),
        "0" | "false" | "no" | "off" => Ok(Some(false)),
        _ => bail!("invalid boolean {key} `{raw}` (expected `true` or `false`)"),
    }
}

fn parse_opt_num<T>(env: &BTreeMap<String, String>, key: &str) -> Result<Option<T>>
where
    T: std::str::FromStr,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    let Some(raw) = env.get(key) else {
        return Ok(None);
    };
    let parsed = raw
        .trim()
        .parse::<T>()
        .with_context(|| format!("invalid numeric {key} `{raw}`"))?;
    Ok(Some(parsed))
}

fn parse_required_mods_csv(raw: &str) -> Result<Vec<RequiredModConfig>> {
    let mut mods = Vec::new();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (id, version) = match trimmed.split_once('@') {
            Some((mod_id, ver)) => {
                let id_trimmed = mod_id.trim();
                let ver_trimmed = ver.trim();
                if id_trimmed.is_empty() || ver_trimmed.is_empty() {
                    bail!(
                        "invalid VALLEYD_SMAPI_REQUIRED_MODS entry `{trimmed}` (expected `mod.id` or `mod.id@version`)"
                    );
                }
                (id_trimmed.to_owned(), Some(ver_trimmed.to_owned()))
            }
            None => (trimmed.to_owned(), None),
        };
        mods.push(RequiredModConfig { id, version });
    }
    Ok(mods)
}

fn parse_role(raw: &str, key: &str) -> Result<Role> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "viewer" => Ok(Role::Viewer),
        "moderator" => Ok(Role::Moderator),
        "admin" => Ok(Role::Admin),
        "owner" => Ok(Role::Owner),
        _ => bail!("invalid {key} `{raw}` (expected `viewer`, `moderator`, `admin`, or `owner`)"),
    }
}

fn parse_env_static_token(raw: &str, hashed: bool) -> Result<ApiStaticTokenConfig> {
    let trimmed = raw.trim();
    let (id, subject, role, value) = if let Some((id, rest)) = trimmed.split_once(':')
        && let Some((subject, rest2)) = rest.split_once(':')
        && let Some((role_str, secret_val)) = rest2.split_once(':')
        && !id.starts_with("$argon2")
    {
        let role = parse_role(role_str, "VALLEYD_API_STATIC_TOKEN role")?;
        (
            id.trim().to_owned(),
            subject.trim().to_owned(),
            role,
            secret_val.to_owned(),
        )
    } else {
        let (default_id, default_subject) = if hashed {
            ("env-owner-hash", "env_owner_hash")
        } else {
            ("env-owner", "env_owner")
        };
        (
            default_id.to_owned(),
            default_subject.to_owned(),
            Role::Owner,
            trimmed.to_owned(),
        )
    };

    Ok(ApiStaticTokenConfig {
        id,
        subject,
        role,
        secret: (!hashed).then_some(value.clone()),
        secret_hash: hashed.then_some(value),
    })
}

fn upsert_static_token(tokens: &mut Vec<ApiStaticTokenConfig>, token: ApiStaticTokenConfig) {
    if let Some(existing) = tokens.iter_mut().find(|t| t.id == token.id) {
        *existing = token;
    } else {
        tokens.push(token);
    }
}
