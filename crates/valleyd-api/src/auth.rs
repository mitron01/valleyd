//! RBAC authentication (`argon2id` v19 passwords, 256-bit CSPRNG session tokens, and static API
//! tokens) for `valleyd-api` (`FR-09.1`, `NFR 4.3`).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier, try_generate_salt};
use argon2::{ARGON2ID_IDENT, Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tracing::warn;

use crate::error::ApiError;

/// Prefix of dynamically issued session Bearer tokens (`vd_<32-hex-id>.<64-hex-secret>`).
pub const SESSION_TOKEN_PREFIX: &str = "vd_";

/// Prefix of `Argon2id`-hashed static API tokens (`vt_<token_id>.<secret>`), enabling O(log N)
/// key-ID lookup so unauthenticated traffic cannot trigger a full scan of Argon2 hashes.
pub const STATIC_HASHED_TOKEN_PREFIX: &str = "vt_";

/// Minimum required length (bytes) for plaintext static API tokens.
pub const MIN_STATIC_TOKEN_BYTES: usize = 24;

/// Maximum allowed length (bytes) for passwords or tokens submitted over HTTP.
pub const MAX_CREDENTIAL_BYTES: usize = 256;

/// Maximum UTF-8 byte length of an admin username or static token ID.
pub const MAX_IDENTITY_BYTES: usize = 64;

/// Default session token TTL (`3_600` seconds = 1 hour).
pub const DEFAULT_SESSION_TTL_SECS: u64 = 3_600;

/// Minimum session token TTL (`60` seconds).
pub const MIN_SESSION_TTL_SECS: u64 = 60;

/// Maximum session token TTL (`86_400` seconds = 24 hours).
pub const MAX_SESSION_TTL_SECS: u64 = 86_400;

/// Default maximum concurrent active authenticated sessions.
pub const DEFAULT_MAX_ACTIVE_SESSIONS: usize = 256;

/// Hard upper bound on concurrent active authenticated sessions.
pub const MAX_CONFIGURABLE_ACTIVE_SESSIONS: usize = 4_096;

/// Default failed login attempt budget per rate-limit window.
pub const DEFAULT_LOGIN_MAX_ATTEMPTS: u32 = 10;

/// Maximum configurable failed login attempts per rate-limit window.
pub const MAX_LOGIN_ATTEMPTS_PER_WINDOW: u32 = 1_000;

/// Default login rate-limit window duration in seconds.
pub const DEFAULT_LOGIN_WINDOW_SECS: u64 = 60;

/// Minimum login rate-limit window duration in seconds.
pub const MIN_LOGIN_WINDOW_SECS: u64 = 10;

/// Maximum login rate-limit window duration in seconds.
pub const MAX_LOGIN_WINDOW_SECS: u64 = 3_600;

/// Default cap on concurrent `Argon2id` verification tasks inside `spawn_blocking` (bounds
/// simultaneous CPU & memory usage under auth floods).
pub const DEFAULT_MAX_CONCURRENT_ARGON2_OPS: usize = 4;

/// Hard upper bound on concurrent `Argon2id` verification tasks.
pub const MAX_CONFIGURABLE_CONCURRENT_ARGON2_OPS: usize = 64;

/// Clock abstraction returning current timestamp in milliseconds since UNIX epoch (or virtual ms
/// in deterministic tests).
pub type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Returns the default real-time wall clock in milliseconds since UNIX epoch.
#[must_use]
pub fn system_clock() -> ClockFn {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    })
}

/// Hierarchical RBAC role for Control API callers (`FR-09.1`).
///
/// Strict total ordering: `Viewer < Moderator < Admin < Owner`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Read-only access: `/status`, `/players`, `/world`, `/plugins`, `/stream`, `/metrics`.
    Viewer,
    /// Moderation actions: `Viewer` + `/players/{id}/kick` (and `ban/mute/whitelist` in v0.5).
    Moderator,
    /// World & console operations: `Moderator` + `/world/time`, `/world/save`, `/commands`.
    Admin,
    /// Full server ownership: `Admin` + `/plugins/{id}/reload` and destructive config operations.
    Owner,
}

impl Role {
    /// Returns `true` if `self` satisfies the minimum `required` role.
    #[must_use]
    pub const fn satisfies(self, required: Self) -> bool {
        (self as u8) >= (required as u8)
    }

    /// Returns the canonical lowercase string name of this role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Moderator => "moderator",
            Self::Admin => "admin",
            Self::Owner => "owner",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How an authenticated [`Principal`] authenticated to the Control API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthKind {
    /// Dynamic session Bearer token issued by `POST /api/v1/auth/login`.
    SessionToken,
    /// Static API Bearer token configured for automation/bots/scrapers.
    StaticToken,
}

/// Authenticated caller identity attached to a Control API request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    /// Canonical username or automation subject identifier.
    pub subject: String,
    /// Effective RBAC role.
    pub role: Role,
    /// Authentication mechanism used for this request.
    pub auth_kind: AuthKind,
    /// Stable non-secret token/session identifier (safe for audit logs).
    pub token_id: String,
    /// Expiration timestamp in ms (present for session tokens, `None` for static tokens).
    pub expires_at_ms: Option<u64>,
}

/// Argon2id parameter profile for password hashing (`FR-09.1`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Argon2Profile {
    /// OWASP recommended Argon2id v19 parameters (`19 MiB`, `t=2`, `p=1`).
    #[default]
    Production,
    /// Lightweight valid Argon2id v19 parameters (`1 MiB`, `t=1`, `p=1`) intended for fast
    /// automated test suites without bypassing Argon2id verification.
    FastTest,
}

impl Argon2Profile {
    fn expected_params(self) -> Result<Params, ApiError> {
        match self {
            Self::Production => Ok(Params::default()),
            Self::FastTest => Params::new(1024, 1, 1, Some(32))
                .map_err(|err| ApiError::PasswordHash(err.to_string())),
        }
    }

    fn build_argon2(self) -> Result<Argon2<'static>, ApiError> {
        let params = self.expected_params()?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

/// Hashes `password` into a PHC string using `Argon2id` v19 and an OS CSPRNG salt.
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] if `password` is empty or exceeds [`MAX_CREDENTIAL_BYTES`], or
/// [`ApiError::PasswordHash`] if Argon2id hashing fails.
pub fn hash_password_argon2id(password: &str, profile: Argon2Profile) -> Result<String, ApiError> {
    if password.is_empty() || password.len() > MAX_CREDENTIAL_BYTES {
        return Err(ApiError::BadRequest(format!(
            "password must be 1..={MAX_CREDENTIAL_BYTES} bytes"
        )));
    }
    let argon2 = profile.build_argon2()?;
    let hash = argon2
        .hash_password(password.as_bytes())
        .map_err(|err| ApiError::PasswordHash(err.to_string()))?;
    Ok(hash.to_string())
}

/// Validates that `phc_hash` is a well-formed `$argon2id$v=19$` PHC string with non-empty salt,
/// digest, and safe cost floors (`m >= 1024`, `t >= 1`, `p >= 1`).
///
/// # Errors
///
/// Returns [`ApiError::InvalidAuthConfig`] if parsing fails, the algorithm is not `argon2id`, the
/// version is not `v=19` (`0x13`), or cost parameters are below minimum safe floors.
pub fn validate_argon2id_phc(phc_hash: &str) -> Result<(), ApiError> {
    let parsed = PasswordHash::new(phc_hash).map_err(|err| ApiError::InvalidAuthConfig {
        reason: format!("invalid PHC password hash: {err}"),
    })?;
    if parsed.algorithm != ARGON2ID_IDENT {
        return Err(ApiError::InvalidAuthConfig {
            reason: format!(
                "only `argon2id` PHC hashes are permitted (got `{}`)",
                parsed.algorithm
            ),
        });
    }
    let expected_version: u32 = Version::V0x13.into();
    if parsed.version != Some(expected_version) {
        return Err(ApiError::InvalidAuthConfig {
            reason: format!(
                "only Argon2id version v={expected_version} is permitted (got {:?})",
                parsed.version
            ),
        });
    }
    if parsed.salt.is_none() || parsed.hash.is_none() {
        return Err(ApiError::InvalidAuthConfig {
            reason: "argon2id PHC hash must include both salt and output digest".to_owned(),
        });
    }
    let params = Params::try_from(&parsed).map_err(|err| ApiError::InvalidAuthConfig {
        reason: format!("invalid argon2id PHC parameters: {err}"),
    })?;
    if params.m_cost() < 1024 || params.t_cost() < 1 || params.p_cost() < 1 {
        return Err(ApiError::InvalidAuthConfig {
            reason: format!(
                "argon2id parameters too weak (m={}, t={}, p={}; minimum m>=1024, t>=1, p>=1)",
                params.m_cost(),
                params.t_cost(),
                params.p_cost()
            ),
        });
    }
    Ok(())
}

/// Verifies `password` against an `$argon2id$v=19$` PHC string.
///
/// # Errors
///
/// Returns [`ApiError::InvalidAuthConfig`] if `phc_hash` is not a valid `$argon2id$v=19$` hash.
pub fn verify_password_argon2id(password: &str, phc_hash: &str) -> Result<bool, ApiError> {
    if password.is_empty() || password.len() > MAX_CREDENTIAL_BYTES {
        return Ok(false);
    }
    validate_argon2id_phc(phc_hash)?;
    let parsed = PasswordHash::new(phc_hash).map_err(|err| ApiError::InvalidAuthConfig {
        reason: format!("invalid PHC password hash: {err}"),
    })?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

/// Configured Control API administrator account authenticated via `POST /api/v1/auth/login`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAccount {
    /// Unique case-sensitive username (`1..=64` ASCII `[A-Za-z0-9._-]`).
    pub username: String,
    /// Valid `$argon2id$v=19$` PHC password hash.
    pub password_hash: String,
    /// RBAC role granted to sessions created by this account.
    pub role: Role,
    /// Whether this account is permitted to log in.
    pub enabled: bool,
}

impl fmt::Debug for AdminAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminAccount")
            .field("username", &self.username)
            .field("password_hash", &"[REDACTED]")
            .field("role", &self.role)
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// Secret backing a static API Bearer token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum StaticTokenSecret {
    /// High-entropy plaintext Bearer secret (`>= 24` bytes, compared in constant time).
    Plaintext(String),
    /// `$argon2id$v=19$` PHC hash of the secret portion of a `vt_<token_id>.<secret>` token.
    Argon2Hash(String),
}

impl fmt::Debug for StaticTokenSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plaintext(_) => f.write_str("StaticTokenSecret::Plaintext([REDACTED])"),
            Self::Argon2Hash(_) => f.write_str("StaticTokenSecret::Argon2Hash([REDACTED])"),
        }
    }
}

/// Configured static API Bearer token for bots, scripts, and Prometheus scrapers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticTokenConfig {
    /// Stable non-secret token identifier (logged in audit events; also serves as `<token_id>` in
    /// `vt_<token_id>.<secret>` for [`StaticTokenSecret::Argon2Hash`]).
    pub id: String,
    /// Subject name attributed in audit logs and `CommandSender::ControlApi`.
    pub subject: String,
    /// RBAC role granted to callers presenting this token.
    pub role: Role,
    /// Secret representation (plaintext high-entropy token or `$argon2id$v=19$` PHC hash).
    pub secret: StaticTokenSecret,
}

/// Authentication and RBAC configuration for [`AuthService`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthConfig {
    /// Configured administrator accounts with `$argon2id$v=19$` password hashes.
    pub accounts: Vec<AdminAccount>,
    /// Configured static Bearer tokens.
    pub static_tokens: Vec<StaticTokenConfig>,
    /// Issued session token lifetime in seconds (`60..=86_400`).
    pub session_ttl_secs: u64,
    /// Maximum concurrent active sessions held in memory (`1..=4_096`).
    pub max_active_sessions: usize,
    /// Maximum failed login attempts per known account (or hashed static token ID) within
    /// `login_window_secs` (`1..=1_000`).
    pub login_max_attempts_per_window: u32,
    /// Login rate-limit window duration in seconds (`10..=3_600`).
    pub login_window_secs: u64,
    /// Maximum concurrent `Argon2id` `spawn_blocking` verifications (`1..=64`, default `4`).
    pub max_concurrent_argon2_ops: usize,
    /// Argon2id profile used for dummy anti-enumeration hash generation.
    pub argon2_profile: Argon2Profile,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            accounts: Vec::new(),
            static_tokens: Vec::new(),
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            max_active_sessions: DEFAULT_MAX_ACTIVE_SESSIONS,
            login_max_attempts_per_window: DEFAULT_LOGIN_MAX_ATTEMPTS,
            login_window_secs: DEFAULT_LOGIN_WINDOW_SECS,
            max_concurrent_argon2_ops: DEFAULT_MAX_CONCURRENT_ARGON2_OPS,
            argon2_profile: Argon2Profile::Production,
        }
    }
}

impl AuthConfig {
    /// Validates all accounts, static tokens, and session/rate-limit bounds.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::InvalidAuthConfig`] if any username, token ID, PHC hash, or secret
    /// violates security constraints.
    pub fn validate(&self) -> Result<(), ApiError> {
        if !(MIN_SESSION_TTL_SECS..=MAX_SESSION_TTL_SECS).contains(&self.session_ttl_secs) {
            return Err(ApiError::InvalidAuthConfig {
                reason: format!(
                    "session_ttl_secs must be within {MIN_SESSION_TTL_SECS}..={MAX_SESSION_TTL_SECS}"
                ),
            });
        }
        if self.max_active_sessions == 0
            || self.max_active_sessions > MAX_CONFIGURABLE_ACTIVE_SESSIONS
        {
            return Err(ApiError::InvalidAuthConfig {
                reason: format!(
                    "max_active_sessions must be within 1..={MAX_CONFIGURABLE_ACTIVE_SESSIONS}"
                ),
            });
        }
        if self.login_max_attempts_per_window == 0
            || self.login_max_attempts_per_window > MAX_LOGIN_ATTEMPTS_PER_WINDOW
        {
            return Err(ApiError::InvalidAuthConfig {
                reason: format!(
                    "login_max_attempts_per_window must be within 1..={MAX_LOGIN_ATTEMPTS_PER_WINDOW}"
                ),
            });
        }
        if !(MIN_LOGIN_WINDOW_SECS..=MAX_LOGIN_WINDOW_SECS).contains(&self.login_window_secs) {
            return Err(ApiError::InvalidAuthConfig {
                reason: format!(
                    "login_window_secs must be within {MIN_LOGIN_WINDOW_SECS}..={MAX_LOGIN_WINDOW_SECS}"
                ),
            });
        }
        if self.max_concurrent_argon2_ops == 0
            || self.max_concurrent_argon2_ops > MAX_CONFIGURABLE_CONCURRENT_ARGON2_OPS
        {
            return Err(ApiError::InvalidAuthConfig {
                reason: format!(
                    "max_concurrent_argon2_ops must be within 1..={MAX_CONFIGURABLE_CONCURRENT_ARGON2_OPS}"
                ),
            });
        }

        let mut seen_users = BTreeMap::new();
        for account in &self.accounts {
            validate_identity("username", &account.username)?;
            if seen_users.insert(account.username.as_str(), ()).is_some() {
                return Err(ApiError::InvalidAuthConfig {
                    reason: format!("duplicate admin username `{}`", account.username),
                });
            }
            validate_argon2id_phc(&account.password_hash)?;
        }

        let mut seen_tokens = BTreeMap::new();
        for token in &self.static_tokens {
            validate_identity("static_token.id", &token.id)?;
            validate_identity("static_token.subject", &token.subject)?;
            if seen_tokens.insert(token.id.as_str(), ()).is_some() {
                return Err(ApiError::InvalidAuthConfig {
                    reason: format!("duplicate static token id `{}`", token.id),
                });
            }
            validate_static_token_secret(&token.id, &token.secret)?;
        }
        Ok(())
    }
}

fn validate_static_token_secret(
    token_id: &str,
    secret: &StaticTokenSecret,
) -> Result<(), ApiError> {
    match secret {
        StaticTokenSecret::Plaintext(raw) => {
            if raw.len() < MIN_STATIC_TOKEN_BYTES
                || raw.len() > MAX_CREDENTIAL_BYTES
                || raw.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(ApiError::InvalidAuthConfig {
                    reason: format!(
                        "static token `{token_id}` plaintext secret must be {MIN_STATIC_TOKEN_BYTES}..={MAX_CREDENTIAL_BYTES} non-whitespace bytes"
                    ),
                });
            }
            if raw.starts_with(SESSION_TOKEN_PREFIX) || raw.starts_with(STATIC_HASHED_TOKEN_PREFIX)
            {
                return Err(ApiError::InvalidAuthConfig {
                    reason: format!(
                        "static token `{token_id}` must not use reserved prefixes `{SESSION_TOKEN_PREFIX}` or `{STATIC_HASHED_TOKEN_PREFIX}`"
                    ),
                });
            }
            Ok(())
        }
        StaticTokenSecret::Argon2Hash(hash) => {
            if token_id.contains('.') {
                return Err(ApiError::InvalidAuthConfig {
                    reason: format!(
                        "hashed static token id `{token_id}` must not contain `.` (reserved as `vt_<id>.<secret>` delimiter)"
                    ),
                });
            }
            validate_argon2id_phc(hash)
        }
    }
}

#[derive(Clone)]
struct SessionRecord {
    secret: [u8; 32],
    subject: String,
    role: Role,
    expires_at_ms: u64,
}

#[derive(Debug, Clone, Copy)]
struct AttemptWindow {
    window_start_ms: u64,
    failures: u32,
}

#[derive(Default)]
struct AuthRuntimeState {
    sessions: BTreeMap<String, SessionRecord>,
    account_failures: BTreeMap<String, AttemptWindow>,
    unknown_login_failures: Option<AttemptWindow>,
    hashed_token_failures: BTreeMap<String, AttemptWindow>,
    unknown_hashed_token_failures: Option<AttemptWindow>,
}

/// Thread-safe Control API authentication & RBAC service.
#[derive(Clone)]
pub struct AuthService {
    inner: Arc<AuthServiceInner>,
}

struct AuthServiceInner {
    accounts: BTreeMap<String, AdminAccount>,
    plaintext_tokens: Vec<StaticTokenConfig>,
    hashed_tokens: BTreeMap<String, StaticTokenConfig>,
    dummy_argon2_hash: String,
    session_ttl_ms: u64,
    max_active_sessions: usize,
    login_max_attempts: u32,
    login_window_ms: u64,
    argon2_semaphore: Arc<Semaphore>,
    state: Mutex<AuthRuntimeState>,
}

impl fmt::Debug for AuthService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthService")
            .field("accounts_count", &self.inner.accounts.len())
            .field("plaintext_tokens_count", &self.inner.plaintext_tokens.len())
            .field("hashed_tokens_count", &self.inner.hashed_tokens.len())
            .finish()
    }
}

impl AuthService {
    /// Builds a validated [`AuthService`] from `config`.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::InvalidAuthConfig`] or [`ApiError::PasswordHash`] if configuration
    /// validation or dummy anti-enumeration hash initialization fails.
    pub fn new(config: AuthConfig) -> Result<Self, ApiError> {
        config.validate()?;
        let expected_params = config.argon2_profile.expected_params()?;
        let dummy_argon2_hash =
            hash_password_argon2id("valleyd-dummy-sentinel", config.argon2_profile)?;

        let mut accounts = BTreeMap::new();
        for acc in config.accounts {
            warn_if_cost_mismatch(&acc.username, &acc.password_hash, &expected_params);
            accounts.insert(acc.username.clone(), acc);
        }

        let mut plaintext_tokens = Vec::new();
        let mut hashed_tokens = BTreeMap::new();
        for tok in config.static_tokens {
            match &tok.secret {
                StaticTokenSecret::Plaintext(_) => plaintext_tokens.push(tok),
                StaticTokenSecret::Argon2Hash(hash) => {
                    warn_if_cost_mismatch(&tok.id, hash, &expected_params);
                    hashed_tokens.insert(tok.id.clone(), tok);
                }
            }
        }

        Ok(Self {
            inner: Arc::new(AuthServiceInner {
                accounts,
                plaintext_tokens,
                hashed_tokens,
                dummy_argon2_hash,
                session_ttl_ms: config.session_ttl_secs.saturating_mul(1_000),
                max_active_sessions: config.max_active_sessions,
                login_max_attempts: config.login_max_attempts_per_window,
                login_window_ms: config.login_window_secs.saturating_mul(1_000),
                argon2_semaphore: Arc::new(Semaphore::new(config.max_concurrent_argon2_ops)),
                state: Mutex::new(AuthRuntimeState::default()),
            }),
        })
    }

    /// Authenticates `username` + `password` via `Argon2id` (bounded by `argon2_semaphore` inside
    /// `spawn_blocking`) and issues a fresh 256-bit CSPRNG Bearer session token on success.
    ///
    /// Unknown usernames are rate-limited in an isolated bucket so username-spraying attacks
    /// cannot lock out legitimate known administrator accounts. Only failed logins consume an
    /// account's failure budget.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::BadRequest`], [`ApiError::RateLimited`], [`ApiError::Unauthorized`],
    /// or [`ApiError::Internal`].
    pub async fn login(
        &self,
        username: &str,
        password: &str,
        now_ms: u64,
    ) -> Result<(String, Principal), ApiError> {
        if username.is_empty()
            || username.len() > MAX_IDENTITY_BYTES
            || password.is_empty()
            || password.len() > MAX_CREDENTIAL_BYTES
        {
            return Err(ApiError::BadRequest(
                "username and password must be non-empty and within length bounds".to_owned(),
            ));
        }

        let account = self.inner.accounts.get(username).cloned();
        self.check_login_rate_limit(account.as_ref().map(|a| a.username.as_str()), now_ms)?;

        let target_hash = account.as_ref().map_or_else(
            || self.inner.dummy_argon2_hash.clone(),
            |a| a.password_hash.clone(),
        );
        let verified = self
            .verify_argon2_bounded(password.to_owned(), target_hash)
            .await?;

        let Some(acc) = account else {
            self.record_login_failure(None, now_ms)?;
            return Err(ApiError::Unauthorized {
                reason: "invalid_credentials",
            });
        };
        if !acc.enabled || !verified {
            self.record_login_failure(Some(&acc.username), now_ms)?;
            return Err(ApiError::Unauthorized {
                reason: "invalid_credentials",
            });
        }

        self.clear_login_failures(&acc.username);
        self.issue_session(&acc.username, acc.role, now_ms)
    }

    /// Authenticates an incoming Bearer token:
    /// - `vd_<id>.<secret>`: dynamic session token (`O(log N)` + constant-time 32-byte compare).
    /// - `vt_<id>.<secret>`: `Argon2id`-hashed static token (`O(log N)` key-ID lookup + rate
    ///   limit + bounded `Argon2id` concurrency semaphore).
    /// - Other strings: plaintext static token (constant-time compare, zero `Argon2id` CPU).
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Unauthorized`] or [`ApiError::RateLimited`].
    pub async fn authenticate_bearer(
        &self,
        raw_token: &str,
        now_ms: u64,
    ) -> Result<Principal, ApiError> {
        let token = raw_token.trim();
        if token.is_empty() || token.len() > MAX_CREDENTIAL_BYTES {
            return Err(ApiError::Unauthorized {
                reason: "malformed_token",
            });
        }

        if let Some(rest) = token.strip_prefix(SESSION_TOKEN_PREFIX) {
            return self.authenticate_session_token(rest, now_ms);
        }
        if let Some(rest) = token.strip_prefix(STATIC_HASHED_TOKEN_PREFIX) {
            return self.authenticate_hashed_static_token(rest, now_ms).await;
        }

        self.authenticate_plaintext_static_token(token)
    }

    /// Revokes an active dynamic session by its `token_id`. Returns `true` if a session existed.
    pub fn logout_session(&self, token_id: &str) -> bool {
        let Ok(mut state) = self.inner.state.lock() else {
            return false;
        };
        state.sessions.remove(token_id).is_some()
    }

    /// Returns the number of currently active (non-expired) dynamic sessions at `now_ms`.
    #[must_use]
    pub fn active_session_count(&self, now_ms: u64) -> usize {
        let Ok(mut state) = self.inner.state.lock() else {
            return 0;
        };
        state.sessions.retain(|_, rec| rec.expires_at_ms > now_ms);
        state.sessions.len()
    }

    async fn verify_argon2_bounded(
        &self,
        secret: String,
        target_hash: String,
    ) -> Result<bool, ApiError> {
        let Ok(_permit) = Arc::clone(&self.inner.argon2_semaphore).try_acquire_owned() else {
            return Err(ApiError::RateLimited {
                retry_after_secs: 1,
            });
        };
        tokio::task::spawn_blocking(move || verify_password_argon2id(&secret, &target_hash))
            .await
            .map_err(|err| ApiError::Internal(format!("argon2 task join failure: {err}")))?
    }

    fn issue_session(
        &self,
        subject: &str,
        role: Role,
        now_ms: u64,
    ) -> Result<(String, Principal), ApiError> {
        let id_bytes = try_generate_salt()
            .map_err(|err| ApiError::PasswordHash(format!("CSPRNG entropy error: {err}")))?;
        let secret_hi = try_generate_salt()
            .map_err(|err| ApiError::PasswordHash(format!("CSPRNG entropy error: {err}")))?;
        let secret_lo = try_generate_salt()
            .map_err(|err| ApiError::PasswordHash(format!("CSPRNG entropy error: {err}")))?;

        let mut secret = [0u8; 32];
        secret[..16].copy_from_slice(&secret_hi);
        secret[16..].copy_from_slice(&secret_lo);

        let token_id = hex_encode(&id_bytes);
        let secret_hex = hex_encode(&secret);
        let bearer = format!("{SESSION_TOKEN_PREFIX}{token_id}.{secret_hex}");
        let expires_at_ms = now_ms.saturating_add(self.inner.session_ttl_ms);

        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| ApiError::Internal("auth state lock poisoned".to_owned()))?;
        state.sessions.retain(|_, rec| rec.expires_at_ms > now_ms);
        if state.sessions.len() >= self.inner.max_active_sessions {
            return Err(ApiError::RateLimited {
                retry_after_secs: 60,
            });
        }
        state.sessions.insert(
            token_id.clone(),
            SessionRecord {
                secret,
                subject: subject.to_owned(),
                role,
                expires_at_ms,
            },
        );
        drop(state);

        Ok((
            bearer,
            Principal {
                subject: subject.to_owned(),
                role,
                auth_kind: AuthKind::SessionToken,
                token_id,
                expires_at_ms: Some(expires_at_ms),
            },
        ))
    }

    fn authenticate_session_token(
        &self,
        stripped: &str,
        now_ms: u64,
    ) -> Result<Principal, ApiError> {
        let Some((token_id, secret_hex)) = stripped.split_once('.') else {
            return Err(ApiError::Unauthorized {
                reason: "malformed_session_token",
            });
        };
        let Some(provided_secret) = hex_decode_32(secret_hex) else {
            return Err(ApiError::Unauthorized {
                reason: "malformed_session_token",
            });
        };

        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| ApiError::Internal("auth state lock poisoned".to_owned()))?;
        let Some(record) = state.sessions.get(token_id).cloned() else {
            return Err(ApiError::Unauthorized {
                reason: "unknown_session",
            });
        };
        if record.expires_at_ms <= now_ms {
            state.sessions.remove(token_id);
            return Err(ApiError::Unauthorized {
                reason: "session_expired",
            });
        }
        drop(state);

        if !constant_time_eq(&provided_secret, &record.secret) {
            return Err(ApiError::Unauthorized {
                reason: "invalid_session_secret",
            });
        }

        Ok(Principal {
            subject: record.subject,
            role: record.role,
            auth_kind: AuthKind::SessionToken,
            token_id: token_id.to_owned(),
            expires_at_ms: Some(record.expires_at_ms),
        })
    }

    fn authenticate_plaintext_static_token(&self, token: &str) -> Result<Principal, ApiError> {
        let mut matched: Option<Principal> = None;
        for spec in &self.inner.plaintext_tokens {
            if let StaticTokenSecret::Plaintext(expected) = &spec.secret
                && constant_time_eq_variable(token.as_bytes(), expected.as_bytes())
                && matched.is_none()
            {
                matched = Some(Principal {
                    subject: spec.subject.clone(),
                    role: spec.role,
                    auth_kind: AuthKind::StaticToken,
                    token_id: spec.id.clone(),
                    expires_at_ms: None,
                });
            }
        }
        matched.ok_or(ApiError::Unauthorized {
            reason: "invalid_token",
        })
    }

    async fn authenticate_hashed_static_token(
        &self,
        stripped: &str,
        now_ms: u64,
    ) -> Result<Principal, ApiError> {
        let Some((token_id, secret_part)) = stripped.split_once('.') else {
            return Err(ApiError::Unauthorized {
                reason: "malformed_static_token",
            });
        };
        if token_id.is_empty() || secret_part.is_empty() {
            return Err(ApiError::Unauthorized {
                reason: "malformed_static_token",
            });
        }
        let spec = self.inner.hashed_tokens.get(token_id).cloned();
        self.check_hashed_token_rate_limit(spec.as_ref().map(|s| s.id.as_str()), now_ms)?;

        let Some(token_spec) = spec else {
            self.record_hashed_token_failure(None, now_ms)?;
            return Err(ApiError::Unauthorized {
                reason: "invalid_token",
            });
        };
        let StaticTokenSecret::Argon2Hash(ref hash) = token_spec.secret else {
            return Err(ApiError::Unauthorized {
                reason: "invalid_token",
            });
        };

        let verified = self
            .verify_argon2_bounded(secret_part.to_owned(), hash.clone())
            .await?;
        if !verified {
            self.record_hashed_token_failure(Some(&token_spec.id), now_ms)?;
            return Err(ApiError::Unauthorized {
                reason: "invalid_token",
            });
        }

        self.clear_hashed_token_failures(&token_spec.id);
        Ok(Principal {
            subject: token_spec.subject,
            role: token_spec.role,
            auth_kind: AuthKind::StaticToken,
            token_id: token_spec.id,
            expires_at_ms: None,
        })
    }

    fn check_login_rate_limit(
        &self,
        known_user: Option<&str>,
        now_ms: u64,
    ) -> Result<(), ApiError> {
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| ApiError::Internal("auth state lock poisoned".to_owned()))?;
        let window_ms = self.inner.login_window_ms;
        let max_failures = self.inner.login_max_attempts;

        match known_user {
            Some(user) => check_window_map(
                &mut state.account_failures,
                user,
                now_ms,
                window_ms,
                max_failures,
            ),
            None => check_single_window(
                &mut state.unknown_login_failures,
                now_ms,
                window_ms,
                max_failures.saturating_mul(2),
            ),
        }
    }

    fn record_login_failure(&self, known_user: Option<&str>, now_ms: u64) -> Result<(), ApiError> {
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| ApiError::Internal("auth state lock poisoned".to_owned()))?;
        let window_ms = self.inner.login_window_ms;
        match known_user {
            Some(user) => record_window_map(&mut state.account_failures, user, now_ms, window_ms),
            None => record_single_window(&mut state.unknown_login_failures, now_ms, window_ms),
        }
        Ok(())
    }

    fn clear_login_failures(&self, known_user: &str) {
        if let Ok(mut state) = self.inner.state.lock() {
            state.account_failures.remove(known_user);
        }
    }

    fn check_hashed_token_rate_limit(
        &self,
        known_token_id: Option<&str>,
        now_ms: u64,
    ) -> Result<(), ApiError> {
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| ApiError::Internal("auth state lock poisoned".to_owned()))?;
        let window_ms = self.inner.login_window_ms;
        let max_failures = self.inner.login_max_attempts;

        match known_token_id {
            Some(id) => check_window_map(
                &mut state.hashed_token_failures,
                id,
                now_ms,
                window_ms,
                max_failures,
            ),
            None => check_single_window(
                &mut state.unknown_hashed_token_failures,
                now_ms,
                window_ms,
                max_failures.saturating_mul(2),
            ),
        }
    }

    fn record_hashed_token_failure(
        &self,
        known_token_id: Option<&str>,
        now_ms: u64,
    ) -> Result<(), ApiError> {
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| ApiError::Internal("auth state lock poisoned".to_owned()))?;
        let window_ms = self.inner.login_window_ms;
        match known_token_id {
            Some(id) => {
                record_window_map(&mut state.hashed_token_failures, id, now_ms, window_ms);
            }
            None => {
                record_single_window(&mut state.unknown_hashed_token_failures, now_ms, window_ms);
            }
        }
        Ok(())
    }

    fn clear_hashed_token_failures(&self, known_token_id: &str) {
        if let Ok(mut state) = self.inner.state.lock() {
            state.hashed_token_failures.remove(known_token_id);
        }
    }
}

fn check_single_window(
    slot: &mut Option<AttemptWindow>,
    now_ms: u64,
    window_ms: u64,
    max_failures: u32,
) -> Result<(), ApiError> {
    if let Some(win) = slot.as_mut() {
        if now_ms.saturating_sub(win.window_start_ms) >= window_ms {
            *slot = None;
        } else if win.failures >= max_failures {
            let remaining = window_ms.saturating_sub(now_ms.saturating_sub(win.window_start_ms));
            return Err(ApiError::RateLimited {
                retry_after_secs: remaining.div_ceil(1_000).max(1),
            });
        }
    }
    Ok(())
}

fn record_single_window(slot: &mut Option<AttemptWindow>, now_ms: u64, window_ms: u64) {
    let win = slot.get_or_insert(AttemptWindow {
        window_start_ms: now_ms,
        failures: 0,
    });
    if now_ms.saturating_sub(win.window_start_ms) >= window_ms {
        win.window_start_ms = now_ms;
        win.failures = 0;
    }
    win.failures = win.failures.saturating_add(1);
}

fn check_window_map(
    map: &mut BTreeMap<String, AttemptWindow>,
    key: &str,
    now_ms: u64,
    window_ms: u64,
    max_failures: u32,
) -> Result<(), ApiError> {
    if let Some(win) = map.get(key).copied() {
        if now_ms.saturating_sub(win.window_start_ms) >= window_ms {
            map.remove(key);
        } else if win.failures >= max_failures {
            let remaining = window_ms.saturating_sub(now_ms.saturating_sub(win.window_start_ms));
            return Err(ApiError::RateLimited {
                retry_after_secs: remaining.div_ceil(1_000).max(1),
            });
        }
    }
    Ok(())
}

fn record_window_map(
    map: &mut BTreeMap<String, AttemptWindow>,
    key: &str,
    now_ms: u64,
    window_ms: u64,
) {
    let win = map.entry(key.to_owned()).or_insert(AttemptWindow {
        window_start_ms: now_ms,
        failures: 0,
    });
    if now_ms.saturating_sub(win.window_start_ms) >= window_ms {
        win.window_start_ms = now_ms;
        win.failures = 0;
    }
    win.failures = win.failures.saturating_add(1);
}

fn warn_if_cost_mismatch(identity: &str, phc_hash: &str, expected: &Params) {
    if let Ok(parsed) = PasswordHash::new(phc_hash)
        && let Ok(actual) = Params::try_from(&parsed)
        && (actual.m_cost() != expected.m_cost()
            || actual.t_cost() != expected.t_cost()
            || actual.p_cost() != expected.p_cost())
    {
        warn!(
            identity,
            actual_m = actual.m_cost(),
            actual_t = actual.t_cost(),
            actual_p = actual.p_cost(),
            expected_m = expected.m_cost(),
            expected_t = expected.t_cost(),
            expected_p = expected.p_cost(),
            "Argon2id hash parameters differ from active AuthConfig::argon2_profile"
        );
    }
}

/// Validates an administrator username or token identifier (`1..=64` ASCII `[A-Za-z0-9._-]`).
pub(crate) fn validate_identity(field: &'static str, value: &str) -> Result<(), ApiError> {
    if value.is_empty()
        || value.len() > MAX_IDENTITY_BYTES
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ApiError::InvalidAuthConfig {
            reason: format!(
                "{field} `{value}` must be 1..={MAX_IDENTITY_BYTES} ASCII [A-Za-z0-9._-] characters"
            ),
        });
    }
    Ok(())
}

/// Constant-time comparison for fixed 32-byte secrets.
#[inline(never)]
#[must_use]
pub fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (lhs, rhs) in a.iter().zip(b.iter()) {
        diff |= lhs ^ rhs;
    }
    core::hint::black_box(diff) == 0
}

/// Constant-time comparison for variable-length byte slices (always scans `max(a.len(), b.len())`
/// bytes without short-circuiting on first mismatch).
#[inline(never)]
#[must_use]
pub fn constant_time_eq_variable(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = usize::from(a.len() != b.len());
    for i in 0..max_len {
        let lhs = a.get(i).copied().unwrap_or(0);
        let rhs = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(lhs ^ rhs);
    }
    core::hint::black_box(diff) == 0
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn hex_decode_32(input: &str) -> Option<[u8; 32]> {
    if input.len() != 64 {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = [0u8; 32];
    for (idx, &[hi_byte, lo_byte]) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(hi_byte)?;
        let lo = hex_nibble(lo_byte)?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
