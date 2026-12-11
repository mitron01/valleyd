//! Integration tests for all `v0.1` Control API endpoints against a real `World` + `PluginManager`
//! via `WorldControlAdapter`, `OpenAPI` 3.1 validation, Prometheus `/metrics` format, and
//! non-blocking backpressure/timeout/unavailable behavior (`FR-09.1`, `NFR 4.1`).

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;
use valleyd_api::{
    ApiConfig, ControlReply, ControlRequest, DOCUMENTED_ENDPOINTS, ErrorBody,
    ExecuteCommandRequest, ExecuteCommandResponse, HealthResponse, HealthStatus, KickPlayerRequest,
    METRIC_AOI_BROADCAST_BYTES_TOTAL, METRIC_API_AUTH_FAILURES_TOTAL, METRIC_API_REQUESTS_TOTAL,
    METRIC_API_WS_CONNECTIONS, METRIC_DB_SAVE_DURATION_SECONDS, METRIC_LIDGREN_RETRANSMITS_TOTAL,
    METRIC_LOBBY_SESSIONS, METRIC_PLAYERS_ONLINE, METRIC_PLUGIN_ERRORS_TOTAL,
    METRIC_TICK_DURATION_SECONDS, METRIC_TPS, PROMETHEUS_CONTENT_TYPE, PlayersResponse,
    PluginsResponse, ReloadPluginResponse, RuntimeTelemetrySnapshot, SaveStatus, SaveWorldRequest,
    SaveWorldResponse, SetWorldTimeRequest, SetWorldTimeResponse, SnapshotSaveTrigger,
    StatusResponse, WorldControlAdapter, WorldSummaryResponse,
};
use valleyd_plugin::{
    ArgSpec, ArgType, ArgValue, CommandInvocation, CommandResponse, CommandSpec, Plugin,
    PluginContext, PluginError, PluginManager, PluginManifest, PluginState, SemVer,
};
use valleyd_world::{World, WorldConfig};

use common::{
    ADMIN_TOKEN, MOD_TOKEN, OWNER_TOKEN, RunningApi, TestResult, VIEWER_TOKEN, http_request,
    standard_auth_config,
};

struct EchoDemoPlugin {
    reloads: Arc<AtomicUsize>,
}

impl Plugin for EchoDemoPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new("echo-demo", SemVer::new(1, 2, 0))
            .with_description("Control API integration test plugin")
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        ctx.register_command(
            CommandSpec::new("echo")
                .with_description("Echoes arguments back to caller")
                .with_arg(ArgSpec::required("text", ArgType::GreedyString)),
        )?;
        ctx.register_command(
            CommandSpec::new("boom").with_description("Intentionally returns a plugin error"),
        )
    }

    fn on_reload(&mut self, _ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        self.reloads.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn on_command(
        &mut self,
        inv: &CommandInvocation,
        _ctx: &mut PluginContext<'_>,
    ) -> Result<CommandResponse, PluginError> {
        if inv.path.first().map(String::as_str) == Some("boom") {
            return Err(PluginError::PluginFailed {
                plugin_id: "echo-demo".to_owned(),
                hook: "on_command",
                message: "simulated command failure".to_owned(),
            });
        }
        let text = match inv.args.get("text") {
            Some(ArgValue::GreedyString(s) | ArgValue::String(s)) => s.as_str(),
            _ => "(empty)",
        };
        Ok(CommandResponse::reply(format!("echo: {text}")))
    }
}

async fn spawn_real_world_api()
-> TestResult<(RunningApi, Arc<AtomicUsize>, tokio::task::JoinHandle<u64>)> {
    let reloads = Arc::new(AtomicUsize::new(0));
    let mut world = World::new_offline(WorldConfig::default().with_server_name("Valley Control"))?;
    let mut plugins = PluginManager::new();
    plugins.register(Box::new(EchoDemoPlugin {
        reloads: Arc::clone(&reloads),
    }))?;
    plugins.load_all()?;
    plugins.enable_all()?;

    let (api, mut rx) = RunningApi::spawn(ApiConfig::default(), standard_auth_config()?).await?;
    let stream_hub = api.stream.clone();
    let metrics_ref = api.metrics.clone();

    let game_loop = tokio::spawn(async move {
        let mut save_trigger = SnapshotSaveTrigger::default();
        let runtime = RuntimeTelemetrySnapshot {
            tps: 59.8,
            tick_p50_ms: 0.42,
            tick_p95_ms: 0.95,
            tick_p99_ms: 1.45,
            memory_rss_bytes: 32 * 1024 * 1024,
            uptime_secs: 120,
        };
        while let Some(env) = rx.recv().await {
            let outcome = WorldControlAdapter::handle_request(
                env.request.clone(),
                &mut world,
                &mut plugins,
                &runtime,
                &mut save_trigger,
                Some(&stream_hub),
            );
            metrics_ref.sync_from_world_and_plugins(&world, &plugins, runtime.tps, 0.00145);
            env.reply(outcome.reply);
        }
        save_trigger.saves_triggered
    });
    Ok((api, reloads, game_loop))
}

#[tokio::test]
async fn real_world_adapter_serves_health_openapi_status_world_and_save() -> TestResult {
    let (api, _reloads, game_loop) = spawn_real_world_api().await?;
    let viewer_hdr = format!("Bearer {VIEWER_TOKEN}");
    let admin_hdr = format!("Bearer {ADMIN_TOKEN}");

    let health: HealthResponse = http_request(api.addr, "GET", "/api/v1/health", &[], None)
        .await?
        .json()?;
    assert_eq!(health.status, HealthStatus::Ok);
    assert!(health.control_channel_open);
    assert_eq!(health.target_game_version, "1.6.15");

    let doc: Value = http_request(api.addr, "GET", "/api/v1/openapi.json", &[], None)
        .await?
        .json()?;
    assert_eq!(doc["openapi"], "3.1.0");
    assert_eq!(doc["info"]["license"]["name"], "MIT");
    assert!(doc["components"]["securitySchemes"]["bearerAuth"].is_object());
    for &(path, method) in DOCUMENTED_ENDPOINTS {
        assert!(
            doc["paths"][path][method].is_object(),
            "OpenAPI missing {method} {path}"
        );
    }

    let status: StatusResponse = http_request(
        api.addr,
        "GET",
        "/api/v1/status",
        &[("Authorization", &viewer_hdr)],
        None,
    )
    .await?
    .json()?;
    assert_eq!(status.online_players, 0);
    assert_eq!(status.plugins_enabled, 1);
    assert_eq!(status.world_time.formatted_time, "06:00");

    let world_summary: WorldSummaryResponse = http_request(
        api.addr,
        "GET",
        "/api/v1/world",
        &[("Authorization", &viewer_hdr)],
        None,
    )
    .await?
    .json()?;
    assert_eq!(world_summary.server_name, "Valley Control");
    assert!(
        world_summary
            .locations
            .iter()
            .all(|l| !l.location_id.contains("SystemHost"))
    );

    let set_time_body = serde_json::to_vec(&SetWorldTimeRequest {
        time_of_day: Some(1230),
        paused: Some(true),
    })?;
    let updated_time: SetWorldTimeResponse = http_request(
        api.addr,
        "POST",
        "/api/v1/world/time",
        &[("Authorization", &admin_hdr)],
        Some(&set_time_body),
    )
    .await?
    .json()?;
    assert_eq!(updated_time.time.time_of_day, 1230);
    assert!(updated_time.time.manually_paused);

    let bad_time = serde_json::to_vec(&SetWorldTimeRequest {
        time_of_day: Some(1275),
        paused: None,
    })?;
    assert_eq!(
        http_request(
            api.addr,
            "POST",
            "/api/v1/world/time",
            &[("Authorization", &admin_hdr)],
            Some(&bad_time),
        )
        .await?
        .status,
        400
    );

    let save_body = serde_json::to_vec(&SaveWorldRequest {
        reason: Some("pre-maintenance".to_owned()),
    })?;
    let saved: SaveWorldResponse = http_request(
        api.addr,
        "POST",
        "/api/v1/world/save",
        &[("Authorization", &admin_hdr)],
        Some(&save_body),
    )
    .await?
    .json()?;
    assert_eq!(saved.status, SaveStatus::Queued);
    assert_eq!(saved.world_id, "default");

    api.shutdown().await?;
    assert_eq!(game_loop.await?, 1);
    Ok(())
}

#[tokio::test]
async fn real_world_adapter_serves_commands_plugins_players_and_prometheus_metrics() -> TestResult {
    let (api, reloads, game_loop) = spawn_real_world_api().await?;
    let viewer_hdr = format!("Bearer {VIEWER_TOKEN}");
    let mod_hdr = format!("Bearer {MOD_TOKEN}");
    let admin_hdr = format!("Bearer {ADMIN_TOKEN}");
    let owner_hdr = format!("Bearer {OWNER_TOKEN}");

    let cmd_body = serde_json::to_vec(&ExecuteCommandRequest {
        command: "/echo Привет, Долина!".to_owned(),
    })?;
    let cmd_out: ExecuteCommandResponse = http_request(
        api.addr,
        "POST",
        "/api/v1/commands",
        &[("Authorization", &admin_hdr)],
        Some(&cmd_body),
    )
    .await?
    .json()?;
    assert!(cmd_out.handled);
    assert_eq!(cmd_out.messages, vec!["echo: Привет, Долина!"]);

    let boom_body = serde_json::to_vec(&ExecuteCommandRequest {
        command: "/boom".to_owned(),
    })?;
    assert_eq!(
        http_request(
            api.addr,
            "POST",
            "/api/v1/commands",
            &[("Authorization", &admin_hdr)],
            Some(&boom_body),
        )
        .await?
        .status,
        400
    );

    let players: PlayersResponse = http_request(
        api.addr,
        "GET",
        "/api/v1/players",
        &[("Authorization", &viewer_hdr)],
        None,
    )
    .await?
    .json()?;
    assert_eq!(players.total, 0);

    let kick_body = serde_json::to_vec(&KickPlayerRequest {
        reason: Some("Rule violation".to_owned()),
    })?;
    assert_eq!(
        http_request(
            api.addr,
            "POST",
            "/api/v1/players/404/kick",
            &[("Authorization", &mod_hdr)],
            Some(&kick_body),
        )
        .await?
        .status,
        404
    );

    let plugins_list: PluginsResponse = http_request(
        api.addr,
        "GET",
        "/api/v1/plugins",
        &[("Authorization", &viewer_hdr)],
        None,
    )
    .await?
    .json()?;
    assert_eq!(plugins_list.plugins[0].id, "echo-demo");
    assert_eq!(plugins_list.plugins[0].telemetry.command_errors, 1);

    let reloaded: ReloadPluginResponse = http_request(
        api.addr,
        "POST",
        "/api/v1/plugins/echo-demo/reload",
        &[("Authorization", &owner_hdr)],
        None,
    )
    .await?
    .json()?;
    assert_eq!(reloaded.state, PluginState::Enabled);
    assert_eq!(reloads.load(Ordering::SeqCst), 1);
    assert_eq!(
        http_request(
            api.addr,
            "POST",
            "/api/v1/plugins/missing-plugin/reload",
            &[("Authorization", &owner_hdr)],
            None,
        )
        .await?
        .status,
        404
    );

    verify_prometheus_metrics(&api, &viewer_hdr).await?;
    api.shutdown().await?;
    let _ = game_loop.await?;
    Ok(())
}

async fn verify_prometheus_metrics(api: &RunningApi, viewer_hdr: &str) -> TestResult {
    api.metrics.add_aoi_broadcast_bytes(4_096);
    api.metrics.add_lidgren_retransmits(7);
    api.metrics.record_db_save_duration_seconds(0.012);
    api.metrics.record_tick_duration_seconds(0.0021);
    api.metrics.record_tick_duration_seconds(0.0045);

    let metrics_resp = http_request(
        api.addr,
        "GET",
        "/metrics",
        &[("Authorization", viewer_hdr)],
        None,
    )
    .await?;
    assert_eq!(metrics_resp.status, 200);
    assert_eq!(
        metrics_resp.header("content-type"),
        Some(PROMETHEUS_CONTENT_TYPE)
    );
    let prom = metrics_resp.body_text()?;
    assert_valid_prometheus_exposition(&prom)?;
    for metric_name in [
        METRIC_TPS,
        METRIC_TICK_DURATION_SECONDS,
        METRIC_PLAYERS_ONLINE,
        METRIC_LOBBY_SESSIONS,
        METRIC_AOI_BROADCAST_BYTES_TOTAL,
        METRIC_LIDGREN_RETRANSMITS_TOTAL,
        METRIC_PLUGIN_ERRORS_TOTAL,
        METRIC_DB_SAVE_DURATION_SECONDS,
        METRIC_API_REQUESTS_TOTAL,
        METRIC_API_WS_CONNECTIONS,
    ] {
        assert!(
            prom.contains(metric_name),
            "Prometheus missing `{metric_name}`:\n{prom}"
        );
    }
    assert!(prom.contains("quantile=\"0.5\""));
    assert!(prom.contains("quantile=\"0.95\""));
    assert!(prom.contains("quantile=\"0.99\""));
    assert!(prom.contains("plugin_id=\"echo-demo\""));

    assert_eq!(
        http_request(api.addr, "GET", "/metrics", &[], None)
            .await?
            .status,
        401
    );
    let prom_after = http_request(
        api.addr,
        "GET",
        "/metrics",
        &[("Authorization", viewer_hdr)],
        None,
    )
    .await?
    .body_text()?;
    assert!(prom_after.contains(METRIC_API_AUTH_FAILURES_TOTAL));
    Ok(())
}

#[tokio::test]
async fn non_blocking_control_channel_handles_backpressure_timeout_and_shutdown() -> TestResult {
    // 1. Backpressure (503) & Timeout (504) when game loop does not drain the queue.
    let cfg = ApiConfig {
        control_queue_capacity: 1,
        request_timeout_ms: 150,
        enable_openapi: false,
        require_auth_for_metrics: false,
        ..ApiConfig::default()
    };
    let (api, rx) = RunningApi::spawn(cfg, standard_auth_config()?).await?;
    let viewer_hdr = format!("Bearer {VIEWER_TOKEN}");

    // OpenAPI disabled -> 404; public metrics enabled -> 200 without auth.
    assert_eq!(
        http_request(api.addr, "GET", "/api/v1/openapi.json", &[], None)
            .await?
            .status,
        404
    );
    assert_eq!(
        http_request(api.addr, "GET", "/metrics", &[], None)
            .await?
            .status,
        200
    );

    // Keep `rx` alive without draining: first request fills capacity=1 and times out (504),
    // second concurrent request immediately hits backpressure (503).
    let addr = api.addr;
    let h1 = viewer_hdr.clone();
    let h2 = viewer_hdr.clone();
    let first = tokio::spawn(async move {
        http_request(
            addr,
            "GET",
            "/api/v1/status",
            &[("Authorization", &h1)],
            None,
        )
        .await
    });
    // Wait deterministically until the first request occupies the single queue slot (no sleep).
    while rx.is_empty() {
        tokio::task::yield_now().await;
    }
    let second_resp = http_request(
        addr,
        "GET",
        "/api/v1/status",
        &[("Authorization", &h2)],
        None,
    )
    .await?;
    assert_eq!(second_resp.status, 503);
    assert_eq!(
        second_resp.json::<ErrorBody>()?.code,
        "control_backpressure"
    );

    let first_resp = first.await??;
    assert_eq!(first_resp.status, 504);
    assert_eq!(first_resp.json::<ErrorBody>()?.code, "control_timeout");

    // 2. Dropping receiver -> immediate 503 control_unavailable and degraded /health.
    drop(rx);
    let closed_resp = http_request(
        api.addr,
        "GET",
        "/api/v1/status",
        &[("Authorization", &viewer_hdr)],
        None,
    )
    .await?;
    assert_eq!(closed_resp.status, 503);
    assert_eq!(closed_resp.json::<ErrorBody>()?.code, "control_unavailable");

    let health: HealthResponse = http_request(api.addr, "GET", "/api/v1/health", &[], None)
        .await?
        .json()?;
    assert_eq!(health.status, HealthStatus::Degraded);
    assert!(!health.control_channel_open);

    api.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn world_control_adapter_drain_enforces_batch_cap_non_blockingly() -> TestResult {
    let mut world = World::new_offline(WorldConfig::default())?;
    let mut plugins = PluginManager::new();
    let (client, mut rx) = valleyd_api::control_channel(8);
    let runtime = RuntimeTelemetrySnapshot::default();
    let mut save_trigger = SnapshotSaveTrigger::default();

    let c1 = client.clone();
    let c2 = client.clone();
    let c3 = client.clone();
    let t1 = tokio::spawn(async move {
        c1.request(ControlRequest::GetStatus, std::time::Duration::from_secs(1))
            .await
    });
    let t2 = tokio::spawn(async move {
        c2.request(
            ControlRequest::ListPlayers,
            std::time::Duration::from_secs(1),
        )
        .await
    });
    let t3 = tokio::spawn(async move {
        c3.request(ControlRequest::GetWorld, std::time::Duration::from_secs(1))
            .await
    });

    // Wait deterministically until all 3 requests are queued (no wall-clock sleep).
    while rx.len() < 3 {
        tokio::task::yield_now().await;
    }

    // Drain batch of 2, then batch of 2 -> all 3 succeed without blocking the tick.
    let _ = WorldControlAdapter::drain(
        &mut rx,
        2,
        &mut world,
        &mut plugins,
        &runtime,
        &mut save_trigger,
        None,
    );
    let _ = WorldControlAdapter::drain(
        &mut rx,
        2,
        &mut world,
        &mut plugins,
        &runtime,
        &mut save_trigger,
        None,
    );

    assert!(matches!(t1.await??, ControlReply::Status(_)));
    assert!(matches!(t2.await??, ControlReply::Players(_)));
    assert!(matches!(t3.await??, ControlReply::World(_)));
    Ok(())
}

fn assert_valid_prometheus_exposition(body: &str) -> TestResult {
    let mut sample_lines = 0usize;
    for raw_line in body.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let metric_and_labels = parts
            .next()
            .ok_or_else(|| format!("malformed prometheus line: {line}"))?;
        let value_str = parts
            .next()
            .ok_or_else(|| format!("missing metric value on line: {line}"))?;
        let metric_name = metric_and_labels
            .split('{')
            .next()
            .unwrap_or(metric_and_labels);
        assert!(
            !metric_name.is_empty()
                && metric_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':')),
            "invalid prometheus metric name `{metric_name}`"
        );
        let parsed: f64 = value_str
            .parse()
            .map_err(|_| format!("invalid prometheus float `{value_str}` on line: {line}"))?;
        assert!(parsed.is_finite() || parsed.is_nan());
        sample_lines += 1;
    }
    assert!(sample_lines >= 6, "expected >= 6 prometheus sample lines");
    Ok(())
}
