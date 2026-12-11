//! Live UDP loopback load & flood benchmark against real [`RunningServer`] (`M4.4`, `NFR 4.1`, `NFR 4.3`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use lidgren::{ChannelId, LidgrenClient, PeerConfig, PeerEvent};
use sdv_protocol::APP_IDENTIFIER;
use sdv_protocol::chat::{ChatMessageCodec, LanguageCode, ProvisionalV16ChatCodec};
use sdv_protocol::envelope::{MessageIdMap, MessageType};
use sdv_protocol::mock_client::{MockClient, MockClientConfig};
use sdv_protocol::packets::FacingDirection;
use sdv_protocol::schema::ProtocolSchema;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use valleyd_api::{Argon2Profile, Role, StatusResponse};
use valleyd_world::{SqliteConfig, SqliteStorage, StorageBackend};

use crate::bench::helpers::{
    BenchObserverPlugin, bootstrap_bench_world, build_position_delta_envelope,
    encode_connect_datagram, encode_discovery_datagram,
};
use crate::bench::{
    SerializablePeerStats, UdpLoopbackBenchConfig, UdpLoopbackBenchReport, duration_ms_u64,
    u64_to_f64,
};
use crate::config::{ApiStaticTokenConfig, ServerConfig, StarterPresetKind};
use crate::runtime::{RunningServer, ServerLaunchOptions};
use crate::telemetry::read_process_rss_bytes;
use crate::wire::WireCodec;

const LOOPBACK_WORLD_ID: &str = "bench_udp_loopback";
const LOOPBACK_OWNER_TOKEN: &str = "bench-loopback-owner-token-0123456789abcdef";

/// Launches a real [`RunningServer`] on ephemeral UDP/HTTP loopback ports, connects
/// `config.bot_count` real [`LidgrenClient`] bots across `config.location_count` locations, runs
/// movement/AOI/chat/intraday-autosave load concurrently with a real UDP flood, verifies Control
/// API `/api/v1/status` and Prometheus `/metrics`, and checks graceful shutdown persistence.
///
/// # Errors
///
/// Returns an error if config validation, `RunningServer` startup, bot handshakes, HTTP checks,
/// or shutdown persistence fail.
pub async fn run_udp_loopback_load_bench(
    config: &UdpLoopbackBenchConfig,
) -> Result<UdpLoopbackBenchReport> {
    config.validate()?;
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let (server_cfg, location_names) = prepare_loopback_server_config(config, &schema).await?;
    let wire =
        WireCodec::from_network_config(&server_cfg.network, MessageIdMap::provisional_1_6_15());

    let cold_begin = Instant::now();
    let plugin_counter = Arc::new(AtomicU64::new(0));
    let server = RunningServer::start_with_options(
        ServerLaunchOptions::new(server_cfg)
            .with_argon2_profile(Argon2Profile::FastTest)
            .with_plugin(Box::new(BenchObserverPlugin::new(plugin_counter))),
    )
    .await
    .context("failed to start RunningServer for UDP loopback benchmark")?;
    let cold_start_ms = duration_ms_u64(cold_begin.elapsed());
    let idle_rss_bytes = read_process_rss_bytes();

    let udp_addr = server.udp_addr();
    let api_addr = server
        .api_addr()
        .ok_or_else(|| anyhow!("Control API must be enabled for UDP loopback benchmark"))?;
    let shutdown = server.shutdown_handle();
    let server_task = tokio::spawn(server.run());

    let (stop_tx, stop_rx) = watch::channel(false);
    let chat_counter = Arc::new(AtomicU64::new(0));
    let completed_bots = Arc::new(AtomicUsize::new(0));
    let all_done = Arc::new(Notify::new());
    let swarm_ctx = LoopbackSwarmContext {
        udp_addr,
        wire,
        schema,
        stop_rx,
        chat_counter: Arc::clone(&chat_counter),
        completed_bots: Arc::clone(&completed_bots),
        all_done: Arc::clone(&all_done),
        total_bots: config.bot_count,
    };
    let bot_handles = spawn_and_join_loopback_bots(config, &location_names, &swarm_ctx).await?;

    let flood_task = tokio::spawn(run_udp_flood_attack(udp_addr, config.flood_packets_total));
    flood_task
        .await
        .context("UDP flood task panicked")?
        .context("UDP flood task failed")?;
    wait_for_all_bots_workload_done(&completed_bots, &all_done, config.bot_count).await?;

    // Query live /api/v1/status and Prometheus /metrics AFTER flood & workload rounds completed
    // while all bots remain online, ensuring p99 reflects real load rather than idle startup.
    let status = fetch_status_with_wait(api_addr, config.bot_count).await?;
    let (aoi_bytes_metric_positive, db_save_metric_observed) =
        wait_for_prometheus_metrics(api_addr).await?;

    let _ = stop_tx.send(true);
    join_all_bots_with_deadline(bot_handles).await?;

    shutdown.trigger();
    let report = tokio::time::timeout(Duration::from_secs(10), server_task)
        .await
        .context("RunningServer graceful shutdown timed out")?
        .context("RunningServer task panicked")??;

    let persisted_players = verify_persisted_players(config).await?;
    let shutdown_tick_p99_ms = u64_to_f64(report.tick_p99_us) / 1_000.0;

    Ok(UdpLoopbackBenchReport {
        bot_count: config.bot_count,
        location_count: location_names.len(),
        cold_start_ms,
        idle_rss_bytes,
        status_online_players: status.online_players,
        status_tick_p99_ms: status.tick_duration.p99_ms,
        shutdown_tick_p99_ms,
        ticks_executed: report.ticks_executed,
        aoi_bytes_metric_positive,
        db_save_metric_observed,
        chat_deliveries_verified: chat_counter.load(Ordering::Relaxed),
        peer_stats: SerializablePeerStats::from(report.peer_stats),
        persisted_players,
        process_rss_bytes: read_process_rss_bytes(),
    })
}

async fn prepare_loopback_server_config(
    config: &UdpLoopbackBenchConfig,
    schema: &ProtocolSchema,
) -> Result<(ServerConfig, Vec<String>)> {
    let mut cfg = ServerConfig::default();
    cfg.server.name = "Valleyd UDP Bench".to_owned();
    cfg.server.world_id = LOOPBACK_WORLD_ID.to_owned();
    cfg.server.auto_init_world = true;
    cfg.server.auto_init_preset = StarterPresetKind::StandardValley;
    cfg.server.tick_rate_hz = config.tick_rate_hz;
    cfg.server.shutdown_grace_ms = 0;

    cfg.network.bind_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.network.max_connections = config.bot_count.saturating_add(32);
    cfg.network.max_pending_handshakes = 32;

    cfg.world.max_players = config.bot_count.saturating_add(20);
    cfg.world.max_lobby_sessions = config.bot_count.saturating_mul(2).max(64);

    cfg.storage.autosave.enabled = true;
    cfg.storage.autosave.interval_ms = config.autosave_interval_ms;
    cfg.storage.autosave.save_on_shutdown = true;

    cfg.api.enabled = true;
    cfg.api.bind_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.api.static_tokens = vec![ApiStaticTokenConfig {
        id: "bench_owner".to_owned(),
        subject: "bench_owner".to_owned(),
        role: Role::Owner,
        secret: Some(LOOPBACK_OWNER_TOKEN.to_owned()),
        secret_hash: None,
    }];
    cfg.console.enabled = false;

    let location_names = if let Some(path) = config.sqlite_path.as_deref() {
        cfg.storage.sqlite_in_memory = false;
        cfg.storage.sqlite_path = path.to_path_buf();
        let world_cfg = cfg.to_world_config()?;
        let (storage, _world, names) = bootstrap_bench_world(
            Some(path),
            LOOPBACK_WORLD_ID,
            config.location_count,
            world_cfg,
            schema.clone(),
        )
        .await?;
        storage.close().await?;
        names
    } else {
        cfg.storage.sqlite_in_memory = true;
        let mut names = vec![
            "Farm".to_owned(),
            "BusStop".to_owned(),
            "Town".to_owned(),
            "Backwoods".to_owned(),
            "Mountain".to_owned(),
            "Forest".to_owned(),
            "Beach".to_owned(),
            "Railroad".to_owned(),
            "FarmHouse".to_owned(),
            "SeedShop".to_owned(),
            "Saloon".to_owned(),
            "Blacksmith".to_owned(),
            "CommunityCenter".to_owned(),
            "Hospital".to_owned(),
            "Cabin".to_owned(),
        ];
        names.truncate(config.location_count);
        names
    };

    Ok((cfg, location_names))
}

struct LoopbackSwarmContext {
    udp_addr: SocketAddr,
    wire: WireCodec,
    schema: ProtocolSchema,
    stop_rx: watch::Receiver<bool>,
    chat_counter: Arc<AtomicU64>,
    completed_bots: Arc<AtomicUsize>,
    all_done: Arc<Notify>,
    total_bots: usize,
}

async fn spawn_and_join_loopback_bots(
    config: &UdpLoopbackBenchConfig,
    location_names: &[String],
    ctx: &LoopbackSwarmContext,
) -> Result<Vec<JoinHandle<Result<()>>>> {
    let mut active_tasks = Vec::with_capacity(config.bot_count);
    let batch_size = 8usize;
    let mut offset = 0usize;

    while offset < config.bot_count {
        let end = (offset + batch_size).min(config.bot_count);
        let mut join_batch = Vec::with_capacity(end - offset);
        for idx in offset..end {
            let params = LoopbackBotParams {
                idx,
                udp_addr: ctx.udp_addr,
                wire: ctx.wire.clone(),
                schema: ctx.schema.clone(),
                target_location: location_names[idx % location_names.len()].clone(),
                workload_rounds: config.workload_rounds,
                stop_rx: ctx.stop_rx.clone(),
                chat_counter: Arc::clone(&ctx.chat_counter),
                completed_bots: Arc::clone(&ctx.completed_bots),
                all_done: Arc::clone(&ctx.all_done),
                total_bots: ctx.total_bots,
            };
            join_batch.push(tokio::spawn(connect_and_spawn_bot(params)));
        }
        for handle in join_batch {
            let runner = handle.await.context("loopback bot join task panicked")??;
            active_tasks.push(runner);
        }
        offset = end;
        if offset < config.bot_count {
            // Pace join waves (~320 joins/sec) so loopback zero-RTT tests don't collapse all 50
            // XML handshakes into a single 20ms tick slot before active gameplay workload starts.
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    Ok(active_tasks)
}

async fn wait_for_all_bots_workload_done(
    completed_bots: &AtomicUsize,
    all_done: &Notify,
    total_bots: usize,
) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(10), async {
        while completed_bots.load(Ordering::Acquire) < total_bots {
            let notified = all_done.notified();
            if completed_bots.load(Ordering::Acquire) >= total_bots {
                break;
            }
            notified.await;
        }
    })
    .await
    .with_context(|| {
        format!(
            "timed out waiting for loopback bots to complete workload rounds ({}/{total_bots})",
            completed_bots.load(Ordering::Acquire)
        )
    })
}

async fn join_all_bots_with_deadline(bot_handles: Vec<JoinHandle<Result<()>>>) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        for (idx, handle) in bot_handles.into_iter().enumerate() {
            handle
                .await
                .with_context(|| format!("loopback bot #{idx} task panicked"))?
                .with_context(|| format!("loopback bot #{idx} workload failed"))?;
        }
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("timed out waiting for loopback bot tasks to shut down")?
}

struct LoopbackBotParams {
    idx: usize,
    udp_addr: SocketAddr,
    wire: WireCodec,
    schema: ProtocolSchema,
    target_location: String,
    workload_rounds: usize,
    stop_rx: watch::Receiver<bool>,
    chat_counter: Arc<AtomicU64>,
    completed_bots: Arc<AtomicUsize>,
    all_done: Arc<Notify>,
    total_bots: usize,
}

async fn connect_and_spawn_bot(params: LoopbackBotParams) -> Result<JoinHandle<Result<()>>> {
    let farmer_id = i64::try_from(params.idx)
        .context("bot idx overflow")?
        .saturating_add(5_000);
    let peer_cfg = PeerConfig::client(APP_IDENTIFIER, farmer_id.saturating_add(50_000))?;
    let bind_addr = loopback_bind_addr(params.idx);
    let mut client = match LidgrenClient::bind(bind_addr, peer_cfg.clone()).await {
        Ok(cli) => cli,
        Err(_) => LidgrenClient::bind(SocketAddr::from(([127, 0, 0, 1], 0)), peer_cfg).await?,
    };
    let mut mock = MockClient::new(MockClientConfig::vanilla(
        farmer_id,
        format!("УдпБот{:03}", params.idx),
    ));

    client.connect(params.udp_addr, Bytes::new()).await?;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(client.next_event().await?, PeerEvent::Connected { .. }) {
                return Ok::<(), anyhow::Error>(());
            }
        }
    })
    .await
    .context("loopback bot Lidgren connect timed out")??;
    mock.on_transport_connected(0)?;

    tokio::time::timeout(Duration::from_secs(5), async {
        while !mock.is_in_world() {
            if let PeerEvent::MessageReceived { payload, .. } = client.next_event().await? {
                for env in params.wire.decode_envelopes(&payload)? {
                    for reply in mock.handle_server_envelope(&env)? {
                        let encoded = params.wire.encode_envelope(&reply)?;
                        client
                            .send_reliable_ordered(params.udp_addr, ChannelId::ZERO, encoded)
                            .await?;
                    }
                }
            }
        }
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("loopback bot SDV join timed out")??;

    if params.target_location != "Farm" {
        let warp = mock.build_warp(&params.target_location, 2, 2, FacingDirection::Down, false)?;
        let encoded = params.wire.encode_envelope(&warp)?;
        client
            .send_reliable_ordered(params.udp_addr, ChannelId::ZERO, encoded)
            .await?;
    }

    Ok(tokio::spawn(run_loopback_bot_workload(
        client, mock, params,
    )))
}

async fn run_loopback_bot_workload(
    mut client: LidgrenClient,
    mut mock: MockClient,
    mut params: LoopbackBotParams,
) -> Result<()> {
    let chat_codec = ProvisionalV16ChatCodec::new();
    let mut pos_x = 128.0_f32;
    let mut round = 0usize;
    let mut step_timer = tokio::time::interval(Duration::from_millis(40));

    loop {
        tokio::select! {
            biased;
            changed = params.stop_rx.changed() => {
                if changed.is_err() || *params.stop_rx.borrow() {
                    break;
                }
            }
            _ = step_timer.tick(), if round < params.workload_rounds => {
                pos_x += if round.is_multiple_of(2) { 16.0 } else { -16.0 };
                let mv = build_position_delta_envelope(&params.schema, &mock, pos_x, 128.0, 2)?;
                let msg = mock.build_location_message(
                    &params.target_location,
                    false,
                    Bytes::from_static(b"udp_step"),
                )?;
                client.queue_reliable_ordered(
                    params.udp_addr,
                    ChannelId::ZERO,
                    params.wire.encode_envelope(&mv)?,
                )?;
                client.queue_reliable_ordered(
                    params.udp_addr,
                    ChannelId::ZERO,
                    params.wire.encode_envelope(&msg)?,
                )?;
                if params.idx == round % 5 {
                    let chat = mock.build_chat(format!("Живой UDP тест, раунд {round}!"))?;
                    client.queue_reliable_ordered(
                        params.udp_addr,
                        ChannelId::ZERO,
                        params.wire.encode_envelope(&chat)?,
                    )?;
                }
                client.flush().await?;
                round += 1;
                if round == params.workload_rounds {
                    let prev = params.completed_bots.fetch_add(1, Ordering::AcqRel);
                    if prev + 1 >= params.total_bots {
                        params.all_done.notify_waiters();
                    }
                }
            }
            ev = client.next_event() => {
                match ev {
                    Ok(PeerEvent::MessageReceived { payload, .. }) => {
                        let envs = params.wire.decode_envelopes(&payload)?;
                        for env in envs {
                            if env.message_type == MessageType::ChatMessage
                                && let Ok(chat) = chat_codec.decode_envelope(&env)
                                && chat.language == LanguageCode::Ru
                            {
                                let _ = params.chat_counter.fetch_add(1, Ordering::Relaxed);
                            }
                            let _ = mock.handle_server_envelope(&env)?;
                        }
                    }
                    Ok(PeerEvent::Disconnected { reason, .. }) => {
                        if round < params.workload_rounds {
                            anyhow::bail!(
                                "loopback bot #{} disconnected early after {round}/{} rounds: {reason:?}",
                                params.idx,
                                params.workload_rounds
                            );
                        }
                        break;
                    }
                    Err(err) => {
                        if round < params.workload_rounds {
                            return Err(err).with_context(|| {
                                format!(
                                    "loopback bot #{} UDP error after {round}/{} rounds",
                                    params.idx, params.workload_rounds
                                )
                            });
                        }
                        break;
                    }
                    _ => {}
                }
            }
        }
    }
    anyhow::ensure!(
        round >= params.workload_rounds,
        "loopback bot #{} exited before completing workload ({round}/{})",
        params.idx,
        params.workload_rounds
    );
    let _ = client.disconnect(params.udp_addr, "bench done").await;
    Ok(())
}

fn loopback_bind_addr(idx: usize) -> SocketAddr {
    let last_octet = u8::try_from((idx % 180) + 2).unwrap_or(2);
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, last_octet)), 0)
}

async fn run_udp_flood_attack(server_addr: SocketAddr, total_packets: usize) -> Result<()> {
    let flood_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 200)), 0);
    let sock = match UdpSocket::bind(flood_bind).await {
        Ok(s) => s,
        Err(_) => UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?,
    };
    let disc = encode_discovery_datagram()?;
    let conn = encode_connect_datagram(APP_IDENTIFIER, 999_888)?;
    let malformed: &[u8] = &[0xFF, 0x01, 0x02];

    for i in 0..total_packets {
        let payload: &[u8] = match i % 3 {
            0 => &disc,
            1 => &conn,
            _ => malformed,
        };
        let _ = sock.send_to(payload, server_addr).await;
        if i % 64 == 63 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    Ok(())
}

async fn fetch_status_with_wait(
    api_addr: SocketAddr,
    expected_bots: usize,
) -> Result<StatusResponse> {
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let (code, body) = send_http_get(api_addr, "/api/v1/status", LOOPBACK_OWNER_TOKEN).await?;
        anyhow::ensure!(code == 200, "/api/v1/status returned HTTP {code}");
        let status: StatusResponse =
            serde_json::from_slice(&body).context("failed to decode /api/v1/status JSON")?;
        if status.online_players >= expected_bots {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            anyhow::bail!(
                "Control API /api/v1/status reported only {}/{expected_bots} online players before timeout",
                status.online_players
            );
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn wait_for_prometheus_metrics(api_addr: SocketAddr) -> Result<(bool, bool)> {
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut aoi_pos = false;
    let mut db_seen = false;
    loop {
        let (code, body) = send_http_get(api_addr, "/metrics", LOOPBACK_OWNER_TOKEN).await?;
        anyhow::ensure!(code == 200, "/metrics returned HTTP {code}");
        let text = String::from_utf8(body).context("non-UTF8 /metrics body")?;
        aoi_pos = aoi_pos || parse_prometheus_positive(&text, "valleyd_aoi_broadcast_bytes_total");
        db_seen =
            db_seen || parse_prometheus_positive(&text, "valleyd_db_save_duration_seconds_count");
        if aoi_pos && db_seen {
            return Ok((true, true));
        }
        if Instant::now() >= deadline {
            anyhow::bail!(
                "timed out waiting for Prometheus metrics (aoi_bytes_pos={aoi_pos}, db_save_count_pos={db_seen})"
            );
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

fn parse_prometheus_positive(text: &str, metric_name: &str) -> bool {
    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix(metric_name)
            && rest.starts_with([' ', '\t', '{'])
            && let Some(val_str) = rest.split_whitespace().last()
            && let Ok(val) = val_str.parse::<f64>()
            && val > 0.0
        {
            return true;
        }
    }
    false
}

async fn send_http_get(addr: SocketAddr, path: &str, token: &str) -> Result<(u16, Vec<u8>)> {
    tokio::time::timeout(
        Duration::from_secs(3),
        send_http_get_inner(addr, path, token),
    )
    .await
    .with_context(|| format!("HTTP GET {path} to {addr} timed out"))?
}

async fn send_http_get_inner(addr: SocketAddr, path: &str, token: &str) -> Result<(u16, Vec<u8>)> {
    let mut stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("failed to connect Control API at {addr}"))?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("missing HTTP header separator"))?;
    let head = std::str::from_utf8(&raw[..sep])?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .ok_or_else(|| anyhow!("missing HTTP status code"))?
        .parse()?;
    let is_chunked = head.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let body = if is_chunked {
        decode_chunked(&raw[sep + 4..])?
    } else {
        raw[sep + 4..].to_vec()
    };
    Ok((status, body))
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow!("truncated chunked HTTP body"))?;
        let size = usize::from_str_radix(std::str::from_utf8(&data[..crlf])?.trim(), 16)?;
        data = &data[crlf + 2..];
        if size == 0 {
            break;
        }
        anyhow::ensure!(data.len() >= size + 2, "chunked HTTP body out of bounds");
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

async fn verify_persisted_players(config: &UdpLoopbackBenchConfig) -> Result<usize> {
    let Some(path) = config.sqlite_path.as_deref() else {
        return Ok(0);
    };
    let storage = SqliteStorage::connect(SqliteConfig::file(path)).await?;
    let snap = storage
        .load_snapshot(LOOPBACK_WORLD_ID)
        .await?
        .ok_or_else(|| anyhow!("missing persisted loopback benchmark snapshot"))?;
    let count = snap.players.len();
    storage.close().await?;
    Ok(count)
}
