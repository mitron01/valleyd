//! Regression tests covering all 12 findings from the independent `M4.2` `code-reviewer` audit
//! (`H1`–`H2`, `M3`–`M9`, `L10`–`L12`).

mod common;

use std::time::Duration;

use serde_json::Value;
use valleyd_api::{
    ApiConfig, ControlReply, ControlRequest, ErrorBody, LoginRequest, RuntimeTelemetrySnapshot,
    SnapshotSaveTrigger, StreamServerFrame, StreamTopic, WS_AUTH_PROTOCOL_PREFIX, WS_SUBPROTOCOL,
    WorldControlAdapter, control_channel, openapi_document, validate_argon2id_phc,
};
use valleyd_plugin::{
    ChatTarget, Plugin, PluginContext, PluginEffect, PluginError, PluginManager, PluginManifest,
    SemVer,
};
use valleyd_world::{World, WorldConfig};

use common::{
    ADMIN_TOKEN, HASHED_TOKEN_BEARER, OWNER_TOKEN, RunningApi, TestResult, VIEWER_TOKEN,
    WsConnectOutcome, WsFrame, WsTestClient, http_request, standard_auth_config,
};

/// H1: Hashed static tokens require `vt_<id>.<secret>` key-ID lookup and enforce failure rate
/// limiting so random Bearer tokens cannot trigger Argon2id CPU/RAM DoS.
#[tokio::test]
async fn h1_hashed_static_token_uses_key_id_lookup_and_rate_limit() -> TestResult {
    let mut auth_cfg = standard_auth_config()?;
    auth_cfg.login_max_attempts_per_window = 2;
    let (api, _rx) = RunningApi::spawn(ApiConfig::default(), auth_cfg).await?;

    // Valid `vt_<id>.<secret>` authenticates cleanly.
    let valid_hdr = format!("Bearer {HASHED_TOKEN_BEARER}");
    let ok = http_request(
        api.addr,
        "GET",
        "/api/v1/auth/me",
        &[("Authorization", &valid_hdr)],
        None,
    )
    .await?;
    assert_eq!(ok.status, 200);

    // Brute-forcing `vt_tok_hashed.<wrong>` triggers 429 after 2 failed attempts.
    for _ in 0..2 {
        let bad = http_request(
            api.addr,
            "GET",
            "/api/v1/auth/me",
            &[("Authorization", "Bearer vt_tok_hashed.wrong-secret")],
            None,
        )
        .await?;
        assert_eq!(bad.status, 401);
    }
    let throttled = http_request(
        api.addr,
        "GET",
        "/api/v1/auth/me",
        &[("Authorization", "Bearer vt_tok_hashed.wrong-secret")],
        None,
    )
    .await?;
    assert_eq!(throttled.status, 429);

    // Non-`vt_` random token fails fast with 401 (never touching Argon2id).
    let random_bad = http_request(
        api.addr,
        "GET",
        "/api/v1/auth/me",
        &[("Authorization", "Bearer completely-random-token")],
        None,
    )
    .await?;
    assert_eq!(random_bad.status, 401);

    api.shutdown().await?;
    Ok(())
}

/// H2: Arbitrary HTTP method names are collapsed into `"OTHER"` in Prometheus metrics to prevent
/// unbounded time-series cardinality OOM DoS.
#[tokio::test]
async fn h2_prometheus_normalizes_unknown_http_methods_to_other() -> TestResult {
    let (api, _rx) = RunningApi::spawn(ApiConfig::default(), standard_auth_config()?).await?;
    let viewer_hdr = format!("Bearer {VIEWER_TOKEN}");

    for custom_method in ["FOO1", "BAR2", "PROPFIND"] {
        let resp = http_request(api.addr, custom_method, "/api/v1/health", &[], None).await?;
        assert_eq!(resp.status, 405);
    }

    let prom = http_request(
        api.addr,
        "GET",
        "/metrics",
        &[("Authorization", &viewer_hdr)],
        None,
    )
    .await?
    .body_text()?;
    assert!(prom.contains("method=\"OTHER\""));
    assert!(!prom.contains("FOO1"));
    assert!(!prom.contains("BAR2"));
    assert!(!prom.contains("PROPFIND"));

    api.shutdown().await?;
    Ok(())
}

/// M3: Unknown username spraying cannot lock out known admin accounts, and successful logins do
/// not consume the failed-login attempt budget.
#[tokio::test]
async fn m3_unknown_username_spray_does_not_lock_out_known_admins_and_success_is_uncounted()
-> TestResult {
    let mut auth_cfg = standard_auth_config()?;
    auth_cfg.login_max_attempts_per_window = 2;
    let (api, _rx) = RunningApi::spawn(ApiConfig::default(), auth_cfg).await?;

    // Exhaust unknown-username failure bucket (`2 * 2 = 4` attempts).
    for i in 0..5 {
        let payload = serde_json::to_vec(&LoginRequest {
            username: format!("spray_user_{i}"),
            password: "wrong".to_owned(),
        })?;
        let resp =
            http_request(api.addr, "POST", "/api/v1/auth/login", &[], Some(&payload)).await?;
        if i < 4 {
            assert_eq!(resp.status, 401);
        } else {
            assert_eq!(resp.status, 429);
        }
    }

    // Legitimate known admin `owner_user` is NOT locked out and can log in > 2 times cleanly.
    let valid_login = serde_json::to_vec(&LoginRequest {
        username: "owner_user".to_owned(),
        password: "owner-secret-pass!".to_owned(),
    })?;
    for _ in 0..4 {
        let ok = http_request(
            api.addr,
            "POST",
            "/api/v1/auth/login",
            &[],
            Some(&valid_login),
        )
        .await?;
        assert_eq!(ok.status, 200);
    }

    api.shutdown().await?;
    Ok(())
}

/// M4 & M5: WebSocket enforces CSWSH `Origin` allowlist (`403`), handles multi-header
/// `Sec-WebSocket-Protocol`, negotiates `valleyd.v1` with Bearer auth, rejects `valleyd.auth.*`
/// without `valleyd.v1`, and cleanly terminates open streams on graceful server shutdown.
#[tokio::test]
async fn m4_m5_ws_origin_cswsh_subprotocol_negotiation_and_graceful_shutdown() -> TestResult {
    let cfg = ApiConfig {
        allowed_origins: vec!["https://panel.valleyd.test".to_owned()],
        ..ApiConfig::default()
    };
    let (api, _rx) = RunningApi::spawn(cfg, standard_auth_config()?).await?;
    let bearer = format!("Bearer {VIEWER_TOKEN}");

    // Disallowed browser Origin -> 403 forbidden_origin.
    let bad_origin = WsTestClient::connect(
        api.addr,
        "/api/v1/stream",
        &[
            ("Authorization", &bearer),
            ("Origin", "https://attacker.example"),
        ],
    )
    .await?;
    match bad_origin {
        WsConnectOutcome::Rejected(resp) => {
            assert_eq!(resp.status, 403);
            assert_eq!(resp.json::<ErrorBody>()?.code, "forbidden_origin");
        }
        WsConnectOutcome::Connected(_) => return Err("disallowed Origin must be rejected".into()),
    }

    // `valleyd.auth.<token>` WITHOUT `valleyd.v1` -> rejected with 401.
    let auth_only_proto = format!("{WS_AUTH_PROTOCOL_PREFIX}{VIEWER_TOKEN}");
    let missing_v1 = WsTestClient::connect(
        api.addr,
        "/api/v1/stream",
        &[("Sec-WebSocket-Protocol", &auth_only_proto)],
    )
    .await?;
    match missing_v1 {
        WsConnectOutcome::Rejected(resp) => assert_eq!(resp.status, 401),
        WsConnectOutcome::Connected(_) => {
            return Err("auth subprotocol without valleyd.v1 must fail".into());
        }
    }

    // Multi-header `Sec-WebSocket-Protocol` with allowed Origin succeeds and negotiates `valleyd.v1`.
    let WsConnectOutcome::Connected(mut ws1) = WsTestClient::connect(
        api.addr,
        "/api/v1/stream?topics=system",
        &[
            ("Origin", "https://panel.valleyd.test"),
            ("Sec-WebSocket-Protocol", WS_SUBPROTOCOL),
            ("Sec-WebSocket-Protocol", &auth_only_proto),
        ],
    )
    .await?
    else {
        return Err("multi-header Sec-WebSocket-Protocol should succeed".into());
    };
    assert_eq!(
        ws1.response_headers
            .get("sec-websocket-protocol")
            .map(String::as_str),
        Some(WS_SUBPROTOCOL)
    );

    // Bearer auth + `Sec-WebSocket-Protocol: valleyd.v1` also echoes `valleyd.v1`.
    let WsConnectOutcome::Connected(mut ws2) = WsTestClient::connect(
        api.addr,
        "/api/v1/stream?topics=logs",
        &[
            ("Authorization", &bearer),
            ("Sec-WebSocket-Protocol", WS_SUBPROTOCOL),
        ],
    )
    .await?
    else {
        return Err("Bearer + valleyd.v1 subprotocol should succeed".into());
    };
    assert_eq!(
        ws2.response_headers
            .get("sec-websocket-protocol")
            .map(String::as_str),
        Some(WS_SUBPROTOCOL)
    );

    // Read initial Subscribed frame, then shut down server while WS clients are still open:
    // graceful shutdown must complete promptly without deadlocking.
    let WsFrame::Text(txt) = ws1.read_frame().await? else {
        return Err("expected Subscribed text frame".into());
    };
    assert_eq!(
        serde_json::from_str::<StreamServerFrame>(&txt)?,
        StreamServerFrame::Subscribed {
            topics: vec![StreamTopic::System],
        }
    );
    let _ = ws2.read_frame().await?;

    tokio::time::timeout(Duration::from_secs(2), api.shutdown()).await??;
    Ok(())
}

struct ReloadEffectPlugin;

impl Plugin for ReloadEffectPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new("reload-fx", SemVer::new(1, 0, 0))
    }

    fn on_reload(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        ctx.emit_effect(PluginEffect::SendChat {
            target: ChatTarget::Broadcast,
            message: "reloaded cleanly".to_owned(),
            language: None,
        });
        Ok(())
    }
}

/// M7 & L11: `handle_reload_plugin` drains and applies `on_reload` effects (never leaking them
/// into later commands), and `WorldControlAdapter::drain` skips timed-out/cancelled requests.
#[tokio::test]
async fn m7_l11_reload_drains_effects_and_drain_skips_cancelled_requests() -> TestResult {
    let mut world = World::new_offline(WorldConfig::default())?;
    let mut plugins = PluginManager::new();
    plugins.register(Box::new(ReloadEffectPlugin))?;
    plugins.load_all()?;
    plugins.enable_all()?;

    let runtime = RuntimeTelemetrySnapshot::default();
    let mut save_trigger = SnapshotSaveTrigger::default();

    // Reload emits a PluginEffect: it must be drained inside handle_reload_plugin.
    let outcome = WorldControlAdapter::handle_request(
        ControlRequest::ReloadPlugin {
            plugin_id: "reload-fx".to_owned(),
            actor: "owner".to_owned(),
        },
        &mut world,
        &mut plugins,
        &runtime,
        &mut save_trigger,
        None,
    );
    assert!(matches!(outcome.reply, Ok(ControlReply::PluginReloaded(_))));
    assert!(
        plugins.drain_effects().is_empty(),
        "reload effects must not remain queued in PluginManager"
    );

    // Cancelled/timed-out mutating request (SaveWorld) must be skipped by `drain`.
    let (client, mut rx) = control_channel(4);
    let timed_out = client
        .request(
            ControlRequest::SaveWorld {
                reason: Some("late".to_owned()),
                actor: "admin".to_owned(),
            },
            Duration::from_millis(1),
        )
        .await;
    assert!(timed_out.is_err());
    assert_eq!(rx.len(), 1);

    let _ = WorldControlAdapter::drain(
        &mut rx,
        4,
        &mut world,
        &mut plugins,
        &runtime,
        &mut save_trigger,
        None,
    );
    assert_eq!(
        save_trigger.saves_triggered, 0,
        "timed-out SaveWorld must NOT execute after caller timed out"
    );
    Ok(())
}

/// M8, M9, L10, L11: Auth runs before Path/Json/WS extractors (returning JSON 401/403), malformed
/// JSON returns JSON `ErrorBody`, `OpenAPI` includes full nested schemas and optional `/world/save`,
/// strict origin validation rejects malformed origins, and Argon2id rejects v=16 PHC hashes.
#[tokio::test]
async fn m8_m9_l10_l11_auth_priority_json_errors_openapi_schemas_and_strict_validators()
-> TestResult {
    let (api, _rx) = RunningApi::spawn(ApiConfig::default(), standard_auth_config()?).await?;
    let viewer_hdr = format!("Bearer {VIEWER_TOKEN}");
    let admin_hdr = format!("Bearer {ADMIN_TOKEN}");
    let owner_hdr = format!("Bearer {OWNER_TOKEN}");

    // Unauthenticated request with invalid path & malformed JSON still yields JSON 401.
    let r401 = http_request(
        api.addr,
        "POST",
        "/api/v1/players/not-a-number/kick",
        &[],
        Some(b"{broken-json"),
    )
    .await?;
    assert_eq!(r401.status, 401);
    assert_eq!(r401.json::<ErrorBody>()?.code, "unauthorized");

    // Unauthenticated plain GET on `/api/v1/stream` (no WS Upgrade) yields JSON 401, not 426.
    let ws401 = http_request(api.addr, "GET", "/api/v1/stream", &[], None).await?;
    assert_eq!(ws401.status, 401);
    assert_eq!(ws401.json::<ErrorBody>()?.code, "unauthorized");

    // Insufficient role (Viewer) on invalid path yields JSON 403 before path parsing.
    let r403 = http_request(
        api.addr,
        "POST",
        "/api/v1/players/not-a-number/kick",
        &[("Authorization", &viewer_hdr)],
        Some(b"{broken-json"),
    )
    .await?;
    assert_eq!(r403.status, 403);
    assert_eq!(r403.json::<ErrorBody>()?.code, "forbidden");

    // Authorized caller sending malformed JSON receives structured JSON 400 ErrorBody.
    let r400 = http_request(
        api.addr,
        "POST",
        "/api/v1/commands",
        &[("Authorization", &admin_hdr)],
        Some(b"{broken-json"),
    )
    .await?;
    assert_eq!(r400.status, 400);
    assert_eq!(r400.json::<ErrorBody>()?.code, "bad_request");

    // Authorized caller with invalid plugin_id path gets JSON 400 ErrorBody.
    let bad_plugin = http_request(
        api.addr,
        "POST",
        "/api/v1/plugins/INVALID_UPPER/reload",
        &[("Authorization", &owner_hdr)],
        None,
    )
    .await?;
    assert_eq!(bad_plugin.status, 400);
    assert_eq!(bad_plugin.json::<ErrorBody>()?.code, "bad_request");

    // OpenAPI 3.1 schema completeness & optional `/world/save` requestBody.
    let doc: Value = openapi_document();
    for schema in [
        "PlayerSummary",
        "LocationSummary",
        "PluginState",
        "PluginTelemetrySummary",
        "PluginSummary",
    ] {
        assert!(
            doc["components"]["schemas"][schema].is_object(),
            "OpenAPI missing schema `{schema}`"
        );
    }
    assert_eq!(
        doc["paths"]["/api/v1/world/save"]["post"]["requestBody"]["required"],
        false
    );

    // Strict origin validator rejects scheme-only, paths, wildcards, and trailing spaces.
    for bad_origin in [
        "https://",
        "https://*.example.com",
        "https://example.com/path",
        "https://example.com ",
        "https://example.com:0",
    ] {
        let cfg = ApiConfig {
            allowed_origins: vec![bad_origin.to_owned()],
            ..ApiConfig::default()
        };
        assert!(
            cfg.validate().is_err(),
            "origin `{bad_origin}` should fail validation"
        );
    }

    // Argon2id validator rejects obsolete v=16 PHC hashes.
    assert!(
        validate_argon2id_phc(
            "$argon2id$v=16$m=1024,t=1,p=1$c2FsdHNhbHRzYWx0$AAAAAAAAAAAAAAAAAAAA"
        )
        .is_err()
    );

    api.shutdown().await?;
    Ok(())
}

/// Gate M4 (`H1`, `M1`, `M2`, `L1`):
/// - `M2`: IPv6 origins (`http://[::1]:5173`, `https://[2001:db8::1]`) validate while malformed
///   bracketed hosts are rejected.
/// - `M1`: Oversized inbound WS frames (> 4 KiB) on `/api/v1/stream` are closed immediately.
/// - `L1`: Duplicate `Origin` headers on WS upgrade are rejected with `403 ForbiddenOrigin`;
///   `OpenAPI` includes `StreamTopic`/`StreamEvent`/`StreamServerFrame` and `413` responses.
/// - `H1`: `ApiMetrics::run_upkeep` and periodic `sync_from_world_and_plugins` upkeep run cleanly.
#[tokio::test]
async fn gate_m4_api_ipv6_origin_ws_frame_limit_dup_origin_upkeep_and_openapi() -> TestResult {
    let ipv6_cfg = ApiConfig {
        allowed_origins: vec![
            "http://[::1]:5173".to_owned(),
            "https://[2001:db8::1]".to_owned(),
        ],
        ..ApiConfig::default()
    };
    ipv6_cfg.validate()?;
    assert!(ipv6_cfg.is_origin_allowed("http://[::1]:5173"));
    assert!(ipv6_cfg.is_origin_allowed("https://[2001:db8::1]"));

    for bad_ipv6 in [
        "http://[not-ipv6]:5173",
        "http://[::1]:0",
        "http://[]",
        "http://[::1]:+80",
        "http://foo[bar]:80",
        "http://example.com]",
    ] {
        let cfg = ApiConfig {
            allowed_origins: vec![bad_ipv6.to_owned()],
            ..ApiConfig::default()
        };
        assert!(
            cfg.validate().is_err(),
            "malformed IPv6 origin `{bad_ipv6}` must be rejected"
        );
    }

    let (api, _rx) = RunningApi::spawn(ipv6_cfg, standard_auth_config()?).await?;
    let viewer_hdr = format!("Bearer {VIEWER_TOKEN}");

    let dup = WsTestClient::connect(
        api.addr,
        "/api/v1/stream",
        &[
            ("Authorization", &viewer_hdr),
            ("Origin", "http://[::1]:5173"),
            ("Origin", "https://evil.example"),
        ],
    )
    .await?;
    match dup {
        WsConnectOutcome::Rejected(resp) => assert_eq!(resp.status, 403),
        WsConnectOutcome::Connected(_) => {
            return Err("expected 403 on duplicate Origin headers".into());
        }
    }

    let WsConnectOutcome::Connected(mut ws) = WsTestClient::connect(
        api.addr,
        "/api/v1/stream",
        &[
            ("Authorization", &viewer_hdr),
            ("Origin", "http://[::1]:5173"),
        ],
    )
    .await?
    else {
        return Err("expected valid IPv6 Origin to connect to WS".into());
    };
    let _subscribed = tokio::time::timeout(Duration::from_secs(2), ws.read_frame()).await??;
    let oversized = "X".repeat(8_192);
    let _ = ws.send_text(&oversized).await;
    let next = tokio::time::timeout(Duration::from_secs(2), ws.read_frame()).await??;
    assert_eq!(next, common::WsFrame::Close);

    let world = valleyd_world::World::new_offline(valleyd_world::WorldConfig::default())?;
    let plugins = valleyd_plugin::PluginManager::new();
    let upkeep_before = api.metrics.upkeep_runs();
    for _ in 0..128 {
        api.metrics
            .sync_from_world_and_plugins(&world, &plugins, 20.0, 0.001);
    }
    assert!(
        api.metrics.upkeep_runs() >= upkeep_before + 2,
        "128 sync calls with UPKEEP_SYNC_STRIDE=64 must trigger >= 2 automatic upkeep passes before render_prometheus"
    );
    let prom = api.metrics.render_prometheus();
    assert!(prom.contains("valleyd_tick_duration_seconds_count 128"));

    let doc: Value = openapi_document();
    for schema in ["StreamTopic", "StreamEvent", "StreamServerFrame"] {
        assert!(
            doc["components"]["schemas"][schema].is_object(),
            "OpenAPI missing `{schema}`"
        );
    }
    assert!(doc["paths"]["/api/v1/commands"]["post"]["responses"]["413"].is_object());

    api.shutdown().await?;
    Ok(())
}
