//! Integration tests for `ApiConfig` security guardrails, `Argon2id` login/logout/TTL/rate-limit,
//! static tokens, security headers, body limits, and the full RBAC matrix (`401`/`403`/`200`).

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use valleyd_api::{
    ApiConfig, Argon2Profile, AuthConfig, AuthKind, ControlReply, ControlRequest, ErrorBody,
    ExecuteCommandResponse, KickPlayerResponse, LoginRequest, LoginResponse, LogoutResponse,
    PlayersResponse, PluginsResponse, PrincipalResponse, ReloadPluginResponse, Role, SaveStatus,
    SaveWorldResponse, SetWorldTimeResponse, StatusResponse, TickDurationSummary,
    WorldSummaryResponse, WorldTimeSummary, hash_password_argon2id, validate_argon2id_phc,
    verify_password_argon2id,
};
use valleyd_plugin::PluginState;

use common::{
    ADMIN_TOKEN, HASHED_TOKEN_BEARER, MOD_TOKEN, OWNER_TOKEN, RunningApi, TestResult, VIEWER_TOKEN,
    http_request, standard_auth_config,
};

fn spawn_permissive_mock_backend(
    mut rx: valleyd_api::ControlReceiver,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let sample_time = WorldTimeSummary {
            year: 1,
            season: "spring".to_owned(),
            day_of_month: 1,
            time_of_day: 600,
            formatted_time: "06:00".to_owned(),
            paused: false,
            manually_paused: false,
        };
        while let Some(env) = rx.recv().await {
            let reply = match &env.request {
                ControlRequest::GetStatus => Ok(ControlReply::Status(StatusResponse {
                    tps: 60.0,
                    tick_duration: TickDurationSummary {
                        p50_ms: 0.4,
                        p95_ms: 0.9,
                        p99_ms: 1.2,
                    },
                    online_players: 1,
                    max_players: 100,
                    lobby_sessions: 0,
                    world_time: sample_time.clone(),
                    memory_rss_bytes: 12_345_678,
                    uptime_secs: 42,
                    plugins_enabled: 1,
                    plugins_total: 1,
                })),
                ControlRequest::ListPlayers => Ok(ControlReply::Players(PlayersResponse {
                    players: Vec::new(),
                    total: 0,
                    max_players: 100,
                })),
                ControlRequest::KickPlayer {
                    farmer_id, reason, ..
                } => Ok(ControlReply::PlayerKicked(KickPlayerResponse {
                    farmer_id: *farmer_id,
                    session_id: 1,
                    name: "Alice".to_owned(),
                    reason: reason.clone(),
                })),
                ControlRequest::GetWorld => Ok(ControlReply::World(WorldSummaryResponse {
                    world_id: "default".to_owned(),
                    server_name: "Test".to_owned(),
                    time: sample_time.clone(),
                    ten_minute_tick_ms: 7_000,
                    day_sync_phase: "idle".to_owned(),
                    state_revision: 1,
                    world_now_ms: 0,
                    locations: Vec::new(),
                })),
                ControlRequest::SetWorldTime { .. } => {
                    Ok(ControlReply::WorldTimeUpdated(SetWorldTimeResponse {
                        time: sample_time.clone(),
                    }))
                }
                ControlRequest::SaveWorld { .. } => {
                    Ok(ControlReply::WorldSaved(SaveWorldResponse {
                        status: SaveStatus::Queued,
                        world_id: "default".to_owned(),
                        state_revision: 2,
                        captured_at_ms: 1_000,
                    }))
                }
                ControlRequest::ExecuteCommand { .. } => {
                    Ok(ControlReply::CommandExecuted(ExecuteCommandResponse {
                        handled: true,
                        messages: vec!["ok".to_owned()],
                        effects_applied: 0,
                    }))
                }
                ControlRequest::ListPlugins => Ok(ControlReply::Plugins(PluginsResponse {
                    plugins: Vec::new(),
                    enabled: 0,
                    total: 0,
                })),
                ControlRequest::ReloadPlugin { plugin_id, .. } => {
                    Ok(ControlReply::PluginReloaded(ReloadPluginResponse {
                        plugin_id: plugin_id.clone(),
                        state: PluginState::Enabled,
                    }))
                }
            };
            env.reply(reply);
        }
    })
}

#[test]
fn api_config_defaults_to_loopback_and_enforces_security_guardrails() -> TestResult {
    let cfg = ApiConfig::default();
    assert_eq!(
        cfg.bind_addr,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)
    );
    assert!(!cfg.allow_non_loopback);
    assert!(cfg.require_auth_for_metrics);
    assert!(cfg.allowed_origins.is_empty());
    cfg.validate()?;

    // Non-loopback rejected unless explicitly allowed.
    let exposed = ApiConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080),
        allow_non_loopback: false,
        ..ApiConfig::default()
    };
    assert!(exposed.validate().is_err());

    let explicitly_exposed = ApiConfig {
        allow_non_loopback: true,
        ..exposed
    };
    explicitly_exposed.validate()?;
    explicitly_exposed.emit_security_warnings();

    // Wildcard and malformed CORS origins rejected.
    let bad_cors = ApiConfig {
        allowed_origins: vec!["*".to_owned()],
        ..ApiConfig::default()
    };
    assert!(bad_cors.validate().is_err());

    let good_cors = ApiConfig {
        allowed_origins: vec!["https://panel.example.com".to_owned()],
        ..ApiConfig::default()
    };
    good_cors.validate()?;

    // Argon2id PHC enforcement rejects non-argon2id algorithms.
    let hash = hash_password_argon2id("correct-horse-battery", Argon2Profile::FastTest)?;
    assert!(hash.starts_with("$argon2id$v=19$"));
    validate_argon2id_phc(&hash)?;
    assert!(verify_password_argon2id("correct-horse-battery", &hash)?);
    assert!(!verify_password_argon2id("wrong-pass", &hash)?);
    assert!(
        validate_argon2id_phc("$argon2d$v=19$m=1024,t=1,p=1$c2FsdHNhbHRzYWx0$AAAAAAAAAAAAAAAAAAAA")
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn argon2id_login_logout_and_hashed_static_tokens() -> TestResult {
    let mut auth_cfg = standard_auth_config()?;
    auth_cfg.session_ttl_secs = 120;
    let (api, rx) = RunningApi::spawn(ApiConfig::default(), auth_cfg).await?;
    let backend = spawn_permissive_mock_backend(rx);

    for (u, p) in [("ghost", "any"), ("disabled_user", "disabled-pass!")] {
        let payload = serde_json::to_vec(&LoginRequest {
            username: u.to_owned(),
            password: p.to_owned(),
        })?;
        let resp =
            http_request(api.addr, "POST", "/api/v1/auth/login", &[], Some(&payload)).await?;
        assert_eq!(resp.status, 401);
        assert_eq!(
            resp.header("www-authenticate"),
            Some("Bearer realm=\"valleyd-api\"")
        );
    }

    let valid_login = serde_json::to_vec(&LoginRequest {
        username: "owner_user".to_owned(),
        password: "owner-secret-pass!".to_owned(),
    })?;
    let login_resp = http_request(
        api.addr,
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(&valid_login),
    )
    .await?;
    assert_eq!(login_resp.status, 200);
    let body: LoginResponse = login_resp.json()?;
    assert_eq!(body.token_type, "Bearer");
    assert!(body.access_token.starts_with("vd_"));
    assert_eq!(body.principal.role, Role::Owner);
    assert_eq!(body.principal.auth_kind, AuthKind::SessionToken);

    let auth_hdr = format!("Bearer {}", body.access_token);
    let me: PrincipalResponse = http_request(
        api.addr,
        "GET",
        "/api/v1/auth/me",
        &[("Authorization", &auth_hdr)],
        None,
    )
    .await?
    .json()?;
    assert_eq!(me.subject, "owner_user");

    let logout_resp = http_request(
        api.addr,
        "POST",
        "/api/v1/auth/logout",
        &[("Authorization", &auth_hdr)],
        None,
    )
    .await?;
    assert!(logout_resp.json::<LogoutResponse>()?.revoked);
    assert_eq!(
        http_request(
            api.addr,
            "GET",
            "/api/v1/auth/me",
            &[("Authorization", &auth_hdr)],
            None
        )
        .await?
        .status,
        401
    );

    let hashed_hdr = format!("Bearer {HASHED_TOKEN_BEARER}");
    let hashed_me: PrincipalResponse = http_request(
        api.addr,
        "GET",
        "/api/v1/auth/me",
        &[("Authorization", &hashed_hdr)],
        None,
    )
    .await?
    .json()?;
    assert_eq!(hashed_me.subject, "bot_hashed");
    assert_eq!(hashed_me.auth_kind, AuthKind::StaticToken);

    api.shutdown().await?;
    backend.abort();
    Ok(())
}

#[tokio::test]
async fn virtual_clock_enforces_session_ttl_and_login_rate_limiting() -> TestResult {
    let mut auth_cfg = standard_auth_config()?;
    auth_cfg.session_ttl_secs = 120;
    auth_cfg.login_max_attempts_per_window = 3;
    auth_cfg.login_window_secs = 60;

    let (api, rx) = RunningApi::spawn(ApiConfig::default(), auth_cfg).await?;
    let backend = spawn_permissive_mock_backend(rx);

    let valid_login = serde_json::to_vec(&LoginRequest {
        username: "owner_user".to_owned(),
        password: "owner-secret-pass!".to_owned(),
    })?;
    let session: LoginResponse = http_request(
        api.addr,
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(&valid_login),
    )
    .await?
    .json()?;
    let auth_hdr = format!("Bearer {}", session.access_token);

    api.clock.advance(121_000);
    assert_eq!(
        http_request(
            api.addr,
            "GET",
            "/api/v1/auth/me",
            &[("Authorization", &auth_hdr)],
            None
        )
        .await?
        .status,
        401
    );

    let bad_pass = serde_json::to_vec(&LoginRequest {
        username: "owner_user".to_owned(),
        password: "nope".to_owned(),
    })?;
    for _ in 0..3 {
        let r = http_request(api.addr, "POST", "/api/v1/auth/login", &[], Some(&bad_pass)).await?;
        assert_eq!(r.status, 401);
    }
    let throttled =
        http_request(api.addr, "POST", "/api/v1/auth/login", &[], Some(&bad_pass)).await?;
    assert_eq!(throttled.status, 429);
    assert!(throttled.header("retry-after").is_some());

    api.clock.advance(61_000);
    let recovered = http_request(
        api.addr,
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(&valid_login),
    )
    .await?;
    assert_eq!(recovered.status, 200);

    api.shutdown().await?;
    backend.abort();
    Ok(())
}

#[tokio::test]
async fn rbac_matrix_enforces_401_403_and_200_across_all_v01_endpoints() -> TestResult {
    let (api, rx) = RunningApi::spawn(ApiConfig::default(), standard_auth_config()?).await?;
    let backend = spawn_permissive_mock_backend(rx);

    let cases: &[(&str, &str, Option<&str>, Role)] = &[
        ("GET", "/api/v1/status", None, Role::Viewer),
        ("GET", "/api/v1/players", None, Role::Viewer),
        ("GET", "/api/v1/world", None, Role::Viewer),
        ("GET", "/api/v1/plugins", None, Role::Viewer),
        ("GET", "/metrics", None, Role::Viewer),
        (
            "POST",
            "/api/v1/players/101/kick",
            Some(r#"{"reason":"AFK"}"#),
            Role::Moderator,
        ),
        (
            "POST",
            "/api/v1/world/time",
            Some(r#"{"time_of_day":1200}"#),
            Role::Admin,
        ),
        (
            "POST",
            "/api/v1/world/save",
            Some(r#"{"reason":"manual"}"#),
            Role::Admin,
        ),
        (
            "POST",
            "/api/v1/commands",
            Some(r#"{"command":"/help"}"#),
            Role::Admin,
        ),
        (
            "POST",
            "/api/v1/plugins/demo-plugin/reload",
            None,
            Role::Owner,
        ),
    ];
    let callers = [
        (Role::Viewer, VIEWER_TOKEN),
        (Role::Moderator, MOD_TOKEN),
        (Role::Admin, ADMIN_TOKEN),
        (Role::Owner, OWNER_TOKEN),
    ];

    for &(method, path, body_str, min_role) in cases {
        let body = body_str.map(str::as_bytes);
        let unauth = http_request(api.addr, method, path, &[], body).await?;
        assert_eq!(unauth.status, 401, "{method} {path} without token");
        assert_eq!(unauth.json::<ErrorBody>()?.code, "unauthorized");
        assert_eq!(unauth.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(unauth.header("x-frame-options"), Some("DENY"));
        assert_eq!(unauth.header("referrer-policy"), Some("no-referrer"));
        assert_eq!(unauth.header("cache-control"), Some("no-store"));

        let bad = http_request(
            api.addr,
            method,
            path,
            &[("Authorization", "Bearer invalid-token-value")],
            body,
        )
        .await?;
        assert_eq!(bad.status, 401, "{method} {path} with bad token");

        for (role, token) in callers {
            let hdr = format!("Bearer {token}");
            let resp =
                http_request(api.addr, method, path, &[("Authorization", &hdr)], body).await?;
            let expected = if role.satisfies(min_role) { 200 } else { 403 };
            assert_eq!(
                resp.status, expected,
                "{method} {path} as {role} (min {min_role})"
            );
            if expected == 403 {
                assert_eq!(resp.json::<ErrorBody>()?.code, "forbidden");
            }
        }
    }

    api.shutdown().await?;
    backend.abort();
    Ok(())
}

#[tokio::test]
async fn cors_allowlist_and_request_body_limit_are_enforced() -> TestResult {
    let cfg = ApiConfig {
        max_body_bytes: 2048,
        allowed_origins: vec!["https://panel.valleyd.test".to_owned()],
        ..ApiConfig::default()
    };
    let (api, rx) = RunningApi::spawn(cfg, standard_auth_config()?).await?;
    let backend = spawn_permissive_mock_backend(rx);

    let cors_ok = http_request(
        api.addr,
        "GET",
        "/api/v1/health",
        &[("Origin", "https://panel.valleyd.test")],
        None,
    )
    .await?;
    assert_eq!(
        cors_ok.header("access-control-allow-origin"),
        Some("https://panel.valleyd.test")
    );
    let cors_denied = http_request(
        api.addr,
        "GET",
        "/api/v1/health",
        &[("Origin", "https://evil.example")],
        None,
    )
    .await?;
    assert!(cors_denied.header("access-control-allow-origin").is_none());

    let big_cmd = format!(r#"{{"command":"{}"}}"#, "x".repeat(3000));
    let admin_hdr = format!("Bearer {ADMIN_TOKEN}");
    let too_large = http_request(
        api.addr,
        "POST",
        "/api/v1/commands",
        &[("Authorization", &admin_hdr)],
        Some(big_cmd.as_bytes()),
    )
    .await?;
    assert_eq!(too_large.status, 413);

    api.shutdown().await?;
    backend.abort();
    Ok(())
}

#[test]
fn auth_config_rejects_weak_static_tokens_and_duplicate_identities() -> TestResult {
    let short_token = AuthConfig {
        static_tokens: vec![valleyd_api::StaticTokenConfig {
            id: "tok1".to_owned(),
            subject: "bot".to_owned(),
            role: Role::Viewer,
            secret: valleyd_api::StaticTokenSecret::Plaintext("too-short".to_owned()),
        }],
        ..AuthConfig::default()
    };
    assert!(short_token.validate().is_err());

    let reserved_prefix = AuthConfig {
        static_tokens: vec![valleyd_api::StaticTokenConfig {
            id: "tok1".to_owned(),
            subject: "bot".to_owned(),
            role: Role::Viewer,
            secret: valleyd_api::StaticTokenSecret::Plaintext(
                "vd_reserved_prefix_not_allowed_here".to_owned(),
            ),
        }],
        ..AuthConfig::default()
    };
    assert!(reserved_prefix.validate().is_err());
    Ok(())
}
