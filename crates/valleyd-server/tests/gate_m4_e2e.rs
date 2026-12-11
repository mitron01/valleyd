//! Gate M4 end-to-end tests against a live [`RunningServer`] verifying:
//! - `H2`: `PluginManager` virtual time aligns with restored `world.now_ms()` across restart
//!   (no `PluginScheduler` catch-up burst storm).
//! - `H3` & `M7`: WebSocket `/api/v1/stream` delivers live `StreamEvent::Metrics`,
//!   `StreamEvent::Log`, and public `StreamEvent::Chat`, while withholding private chats and
//!   private `/slash` command replies from `Viewer` subscribers.
//! - `M6`: `POST /api/v1/commands` supports built-in server commands (`say`, `status`, `help`)
//!   while blocking `stop` and `reload` (preventing `Owner` RBAC bypass).
//! - `M3` & `M4`: `PlayerJoin` `join_announcement` broadcasts in live `RunningServer`, and SMAPI
//!   `ModMessage (254)` consumed by `CustomChannel` is handled without relaying to other SMAPI peers.
//! - `M8` & `L6`: Graceful shutdown closes `control_rx` immediately (`503` / `Degraded`), and
//!   console reader exits cleanly on immediate `EOF` without triggering shutdown.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use lidgren::{ChannelId, LidgrenClient, PeerConfig, PeerEvent};
use sdv_protocol::APP_IDENTIFIER;
use sdv_protocol::chat::{ChatMessage, ChatMessageCodec, ProvisionalV16ChatCodec};
use sdv_protocol::envelope::{MessageIdMap, MessageType};
use sdv_protocol::mock_client::{MockClient, MockClientConfig};
use sdv_protocol::smapi::{ProvisionalV16SmapiMessageCodec, SmapiModMessage, SmapiModMessageCodec};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use valleyd_api::{Argon2Profile, Role, StreamEvent, StreamServerFrame};
use valleyd_plugin::{
    ChannelMessage, ChannelSender, ChannelSubscription, CommandInvocation, CommandResponse,
    CommandSpec, DueTask, EventContext, EventKind, EventOutcome, EventPriority, Plugin,
    PluginContext, PluginEffect, PluginError, PluginEvent, PluginManifest, SemVer,
};
use valleyd_server::{
    ApiStaticTokenConfig, LoggingSection, NetworkSection, RunningServer, ServerConfig,
    ServerLaunchOptions, StarterPresetKind, WireCodec, init_logging, spawn_console_io,
};
use valleyd_world::{StorageBackend, WorldInitOptions, init_world_in_storage};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const OWNER_TOKEN: &str = "gate-m4-owner-secret-token-0123456789";
const ADMIN_TOKEN: &str = "gate-m4-admin-secret-token-0123456789";
const VIEWER_TOKEN: &str = "gate-m4-viewer-secret-token-0123456789";

fn test_wire() -> WireCodec {
    WireCodec::from_network_config(
        &NetworkSection::default(),
        MessageIdMap::provisional_1_6_15(),
    )
}

fn test_server_config(sqlite_path: std::path::PathBuf, world_id: &str) -> ServerConfig {
    let mut cfg = ServerConfig::default();
    cfg.server.name = "Gate M4 E2E".to_owned();
    cfg.server.world_id = world_id.to_owned();
    cfg.server.auto_init_world = true;
    cfg.server.auto_init_preset = StarterPresetKind::Minimal;
    cfg.server.tick_rate_hz = 50;
    cfg.server.shutdown_grace_ms = 0;
    cfg.network.bind_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.storage.sqlite_in_memory = false;
    cfg.storage.sqlite_path = sqlite_path;
    cfg.storage.autosave.enabled = true;
    cfg.storage.autosave.save_on_shutdown = true;
    cfg.api.enabled = true;
    cfg.api.bind_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.api.static_tokens = vec![
        ApiStaticTokenConfig {
            id: "owner".to_owned(),
            subject: "owner_bot".to_owned(),
            role: Role::Owner,
            secret: Some(OWNER_TOKEN.to_owned()),
            secret_hash: None,
        },
        ApiStaticTokenConfig {
            id: "admin".to_owned(),
            subject: "admin_bot".to_owned(),
            role: Role::Admin,
            secret: Some(ADMIN_TOKEN.to_owned()),
            secret_hash: None,
        },
        ApiStaticTokenConfig {
            id: "viewer".to_owned(),
            subject: "viewer_bot".to_owned(),
            role: Role::Viewer,
            secret: Some(VIEWER_TOKEN.to_owned()),
            secret_hash: None,
        },
    ];
    cfg.console.enabled = false;
    cfg
}

async fn http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> TestResult<(u16, String)> {
    let mut stream = TcpStream::connect(addr).await?;
    let body_bytes = body.map_or(&[][..], str::as_bytes);
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    if let Some(tok) = token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        ));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await?;
    }
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut raw)).await??;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body_out) = text
        .split_once("\r\n\r\n")
        .ok_or("malformed HTTP response")?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("missing HTTP status")?;
    Ok((status, body_out.to_owned()))
}

struct WsClient {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl WsClient {
    async fn connect(addr: SocketAddr, path: &str, token: &str) -> TestResult<Self> {
        let mut stream = TcpStream::connect(addr).await?;
        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: 127.0.0.1\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Authorization: Bearer {token}\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await?;
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        let split = loop {
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp)).await??;
            if n == 0 {
                return Err("WS handshake closed unexpectedly".into());
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let head = String::from_utf8_lossy(&buf[..split]);
        if !head.starts_with("HTTP/1.1 101") {
            return Err(format!("expected 101 WS upgrade, got: {head}").into());
        }
        let leftover = buf.split_off(split + 4);
        Ok(Self {
            stream,
            buf: leftover,
        })
    }

    async fn read_text_frame(&mut self) -> TestResult<Option<String>> {
        loop {
            if let Some((opcode, payload, consumed)) = parse_ws_frame(&self.buf) {
                self.buf.drain(..consumed);
                if opcode == 0x1 {
                    return Ok(Some(String::from_utf8(payload)?));
                }
                if opcode == 0x8 {
                    return Ok(None);
                }
                continue;
            }
            let mut tmp = [0u8; 4096];
            let n =
                tokio::time::timeout(Duration::from_secs(2), self.stream.read(&mut tmp)).await??;
            if n == 0 {
                return Ok(None);
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }
}

fn parse_ws_frame(buf: &[u8]) -> Option<(u8, Vec<u8>, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let opcode = buf[0] & 0x0f;
    let len_code = buf[1] & 0x7f;
    let (len, hdr) = match len_code {
        0..=125 => (usize::from(len_code), 2),
        126 => {
            if buf.len() < 4 {
                return None;
            }
            (usize::from(u16::from_be_bytes([buf[2], buf[3]])), 4)
        }
        127 => {
            if buf.len() < 10 {
                return None;
            }
            let n = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            (usize::try_from(n).ok()?, 10)
        }
        _ => return None,
    };
    if buf.len() < hdr + len {
        return None;
    }
    Some((opcode, buf[hdr..hdr + len].to_vec(), hdr + len))
}

async fn connect_mock_player(
    udp_addr: SocketAddr,
    bind_ip: [u8; 4],
    mock_cfg: MockClientConfig,
    wire: &WireCodec,
) -> TestResult<(LidgrenClient, MockClient)> {
    let bind = SocketAddr::from((bind_ip, 0));
    let mut client = LidgrenClient::bind(
        bind,
        PeerConfig::client(APP_IDENTIFIER, 7000 + mock_cfg.farmer_id)?,
    )
    .await?;
    let mut mock = MockClient::new(mock_cfg);
    client.send_discovery(udp_addr, Bytes::new()).await?;
    let disc_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let ev = tokio::time::timeout_at(disc_deadline, client.next_event()).await??;
        if let PeerEvent::DiscoveryResponse { payload, .. } = ev {
            let _ = mock.handle_discovery_response(&payload)?;
            break;
        }
    }
    client.connect(udp_addr, Bytes::new()).await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !mock.is_in_world() {
        let ev = tokio::time::timeout_at(deadline, client.next_event()).await??;
        match ev {
            PeerEvent::Connected { .. } => {
                mock.on_transport_connected(0)?;
            }
            PeerEvent::MessageReceived { payload, .. } => {
                for env in wire.decode_envelopes(&payload)? {
                    for reply in mock.handle_server_envelope(&env)? {
                        let bytes = wire.encode_envelope(&reply)?;
                        client
                            .send_reliable_ordered(udp_addr, ChannelId::ZERO, bytes)
                            .await?;
                    }
                }
            }
            PeerEvent::Disconnected { reason, .. } => {
                return Err(format!("disconnected during handshake: {reason:?}").into());
            }
            _ => {}
        }
    }
    Ok((client, mock))
}

struct RestartSchedulerPlugin {
    fires: Arc<AtomicUsize>,
}

impl Plugin for RestartSchedulerPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new("restart-sched", SemVer::new(1, 0, 0))
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        let _ = ctx.schedule_once("delayed_once", 2_000, serde_json::json!(null))?;
        let _ = ctx.schedule_repeating("periodic_tick", 2_000, 2_000, serde_json::json!(null))?;
        Ok(())
    }

    fn on_task(
        &mut self,
        _task: &DueTask,
        _ctx: &mut PluginContext<'_>,
    ) -> Result<(), PluginError> {
        self.fires.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// Gate M4 (`H2`): Restoring a world with high `sim_now_ms` aligns `PluginManager::now_ms()`
/// before `enable_all()` so startup-scheduled tasks do NOT burst-fire on tick #1.
#[tokio::test]
async fn h2_plugin_scheduler_does_not_burst_after_restart_with_high_sim_now_ms() -> TestResult {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("restart.db");
    let storage =
        valleyd_world::SqliteStorage::connect(valleyd_world::SqliteConfig::file(&db_path)).await?;
    storage.migrate().await?;
    let opts = WorldInitOptions::default().with_world_id("restart_world")?;
    let _ = init_world_in_storage(&storage, &opts).await?;
    let mut snap = storage
        .load_snapshot("restart_world")
        .await?
        .ok_or("missing snapshot")?;
    snap.meta.sim_now_ms = 3_600_000;
    snap.meta.snapshot_seq += 1;
    storage.save_snapshot(&snap).await?;
    storage.close().await?;

    let fires = Arc::new(AtomicUsize::new(0));
    let mut cfg = test_server_config(db_path, "restart_world");
    cfg.api.enabled = false;
    let server = RunningServer::start_with_options(
        ServerLaunchOptions::new(cfg)
            .with_argon2_profile(Argon2Profile::FastTest)
            .with_plugin(Box::new(RestartSchedulerPlugin {
                fires: Arc::clone(&fires),
            })),
    )
    .await?;
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        fires.load(Ordering::SeqCst),
        0,
        "startup tasks with 2000ms delay must not burst-fire on restored sim_now_ms=3_600_000"
    );

    shutdown.trigger();
    let report = task.await??;
    assert!(report.ticks_executed >= 2);
    Ok(())
}

struct JoinChannelSlashPlugin {
    channel_hits: Arc<AtomicUsize>,
}

impl Plugin for JoinChannelSlashPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new("gate-m4-plugin", SemVer::new(1, 0, 0))
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        ctx.subscribe_event(EventKind::PlayerJoin, EventPriority::Normal, false);
        ctx.subscribe_channel(ChannelSubscription::exact("Gate.Mod", "ServerPing"))?;
        ctx.register_command(CommandSpec::new("secret"))?;
        ctx.register_command(
            CommandSpec::new("consoleonly").with_permission("gate.console.only")?,
        )?;
        Ok(())
    }

    fn on_event(
        &mut self,
        event: &mut PluginEvent,
        _ctx: &mut EventContext<'_>,
    ) -> Result<EventOutcome, PluginError> {
        if let PluginEvent::PlayerJoin(join) = event {
            join.join_announcement = Some(format!("Приветствуем, {}!", join.name));
            return Ok(EventOutcome::Modified);
        }
        Ok(EventOutcome::Continue)
    }

    fn on_command(
        &mut self,
        _invocation: &CommandInvocation,
        _ctx: &mut PluginContext<'_>,
    ) -> Result<CommandResponse, PluginError> {
        Ok(CommandResponse::reply("PRIVATE_SLASH_TOKEN_42"))
    }

    fn on_channel_message(
        &mut self,
        sender: ChannelSender,
        _message: &ChannelMessage,
        ctx: &mut PluginContext<'_>,
    ) -> Result<(), PluginError> {
        self.channel_hits.fetch_add(1, Ordering::SeqCst);
        ctx.suppress_channel_relay();
        let pong = ChannelMessage::from_json(
            "Gate.Mod",
            "ServerPong",
            &serde_json::json!({ "ok": true }),
        )?
        .with_to_players(vec![sender.farmer_id]);
        ctx.emit_effect(PluginEffect::SendSmapiMessage { message: pong });
        Ok(())
    }
}

async fn collect_ws_expectations(ws: &mut WsClient) -> TestResult {
    let mut saw_metrics = false;
    let mut saw_log = false;
    let mut saw_public_chat = false;
    let mut saw_api_say = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline
        && !(saw_metrics && saw_log && saw_public_chat && saw_api_say)
    {
        let Ok(Ok(Some(raw))) =
            tokio::time::timeout(Duration::from_millis(250), ws.read_text_frame()).await
        else {
            break;
        };
        if let Ok(StreamServerFrame::Event { event }) = serde_json::from_str(&raw) {
            match event {
                StreamEvent::Metrics { .. } => saw_metrics = true,
                StreamEvent::Log { message, .. } if message.contains("gate_m4_ws_log_probe") => {
                    saw_log = true;
                }
                StreamEvent::Chat { message, .. } => {
                    assert!(
                        !message.contains("SECRET_DM_99")
                            && !message.contains("PRIVATE_SLASH_TOKEN_42"),
                        "private chat leaked to public WS stream: {message}"
                    );
                    if message == "PUBLIC_HELLO" {
                        saw_public_chat = true;
                    }
                    if message == "Привет из API" {
                        saw_api_say = true;
                    }
                }
                _ => {}
            }
        }
    }
    assert!(saw_metrics, "WS did not deliver live StreamEvent::Metrics");
    assert!(saw_log, "WS did not deliver live StreamEvent::Log");
    assert!(
        saw_public_chat,
        "WS did not deliver public StreamEvent::Chat"
    );
    assert!(saw_api_say, "WS did not deliver `say` broadcast");
    Ok(())
}

async fn verify_peer_smapi_and_join_packets(
    p1: &mut LidgrenClient,
    p2: &mut LidgrenClient,
    wire: &WireCodec,
) -> TestResult {
    let chat_codec = ProvisionalV16ChatCodec::new();
    let smapi_codec = ProvisionalV16SmapiMessageCodec::new();
    let mut p1_got_pong = false;
    let mut p1_got_join_announce = false;
    let mut p1_got_private_slash_reply = false;
    let mut p2_got_ping_relay = false;
    let mut p2_got_slash_leak = false;
    let drain_deadline = tokio::time::Instant::now() + Duration::from_millis(450);
    while tokio::time::Instant::now() < drain_deadline {
        if let Ok(Ok(PeerEvent::MessageReceived { payload, .. })) =
            tokio::time::timeout(Duration::from_millis(40), p1.next_event()).await
        {
            for env in wire.decode_envelopes(&payload)? {
                if env.message_type == MessageType::SmapiModMessage
                    && smapi_codec.decode_envelope(&env)?.message_type == "ServerPong"
                {
                    p1_got_pong = true;
                } else if env.message_type == MessageType::ChatMessage {
                    let msg = chat_codec.decode_envelope(&env)?.message;
                    if msg.contains("Приветствуем,") {
                        p1_got_join_announce = true;
                    }
                    if msg.contains("PRIVATE_SLASH_TOKEN_42") {
                        p1_got_private_slash_reply = true;
                    }
                }
            }
        }
        if let Ok(Ok(PeerEvent::MessageReceived { payload, .. })) =
            tokio::time::timeout(Duration::from_millis(40), p2.next_event()).await
        {
            for env in wire.decode_envelopes(&payload)? {
                if env.message_type == MessageType::SmapiModMessage
                    && smapi_codec.decode_envelope(&env)?.message_type == "ServerPing"
                {
                    p2_got_ping_relay = true;
                } else if env.message_type == MessageType::ChatMessage {
                    let msg = chat_codec.decode_envelope(&env)?.message;
                    if msg.contains("/secret") || msg.contains("PRIVATE_SLASH_TOKEN_42") {
                        p2_got_slash_leak = true;
                    }
                }
            }
        }
    }
    assert!(p1_got_pong, "p1 did not receive SMAPI ServerPong");
    assert!(
        p1_got_join_announce,
        "p1 did not receive modified join_announcement broadcast"
    );
    assert!(
        p1_got_private_slash_reply,
        "p1 did not receive private /secret reply PRIVATE_SLASH_TOKEN_42"
    );
    assert!(
        !p2_got_ping_relay,
        "consumed SMAPI ServerPing must NOT relay to peer p2"
    );
    assert!(
        !p2_got_slash_leak,
        "player p2 must NOT receive p1's /secret command or PRIVATE_SLASH_TOKEN_42 reply"
    );
    Ok(())
}

/// Gate M4 (`H3`, `M3`, `M4`, `M6`, `M7`): Live `RunningServer` delivers WS `logs`, `metrics`,
/// and public `chat` (filtering private chats & slash replies), executes built-in `/api/v1/commands`
/// without RBAC bypass, broadcasts modified `join_announcement`, and consumes SMAPI `254` server
/// channels without peer relay.
#[tokio::test]
async fn h3_m3_m4_m6_m7_live_ws_logs_metrics_private_chat_builtins_and_smapi_consume() -> TestResult
{
    let _ = init_logging(&LoggingSection::default());
    let dir = TempDir::new()?;
    let cfg = test_server_config(dir.path().join("live.db"), "live_world");
    let wire = test_wire();
    let channel_hits = Arc::new(AtomicUsize::new(0));
    let server = RunningServer::start_with_options(
        ServerLaunchOptions::new(cfg)
            .with_argon2_profile(Argon2Profile::FastTest)
            .with_plugin(Box::new(JoinChannelSlashPlugin {
                channel_hits: Arc::clone(&channel_hits),
            })),
    )
    .await?;
    let udp_addr = server.udp_addr();
    let api_addr = server.api_addr().ok_or("missing api_addr")?;
    let shutdown = server.shutdown_handle();
    let server_task = tokio::spawn(server.run());

    let mut ws = WsClient::connect(
        api_addr,
        "/api/v1/stream?topics=logs,metrics,chat",
        VIEWER_TOKEN,
    )
    .await?;
    let sub_raw = ws.read_text_frame().await?.ok_or("missing subscribed")?;
    assert!(matches!(
        serde_json::from_str::<StreamServerFrame>(&sub_raw)?,
        StreamServerFrame::Subscribed { .. }
    ));

    let (mut p1, _) = connect_mock_player(
        udp_addr,
        [127, 0, 0, 2],
        MockClientConfig::smapi(101, "Иван", "4.1.10", vec![]),
        &wire,
    )
    .await?;
    let (mut p2, _) = connect_mock_player(
        udp_addr,
        [127, 0, 0, 3],
        MockClientConfig::smapi(102, "Мария", "4.1.10", vec![]),
        &wire,
    )
    .await?;

    let chat_codec = ProvisionalV16ChatCodec::new();
    for msg in [
        ChatMessage::private(102, "SECRET_DM_99"),
        ChatMessage::public("/secret"),
        ChatMessage::public("PUBLIC_HELLO"),
    ] {
        let env = chat_codec.encode_envelope(101, &msg)?;
        p1.send_reliable_ordered(udp_addr, ChannelId::ZERO, wire.encode_envelope(&env)?)
            .await?;
    }

    let smapi_codec = ProvisionalV16SmapiMessageCodec::new();
    let ping_env = smapi_codec.encode_envelope(
        101,
        &SmapiModMessage {
            from_mod_id: "Gate.Mod".to_owned(),
            message_type: "ServerPing".to_owned(),
            to_mod_ids: Vec::new(),
            to_player_ids: Vec::new(),
            data: Bytes::from_static(br#"{"seq":1}"#),
        },
    )?;
    p1.send_reliable_ordered(udp_addr, ChannelId::ZERO, wire.encode_envelope(&ping_env)?)
        .await?;

    verify_control_api_command_hardening(api_addr).await?;

    tracing::info!("gate_m4_ws_log_probe");
    collect_ws_expectations(&mut ws).await?;
    verify_peer_smapi_and_join_packets(&mut p1, &mut p2, &wire).await?;
    assert_eq!(channel_hits.load(Ordering::SeqCst), 1);

    let _ = p1.disconnect(udp_addr, "done").await;
    let _ = p2.disconnect(udp_addr, "done").await;
    shutdown.trigger();
    let _ = server_task.await??;
    Ok(())
}

async fn verify_control_api_command_hardening(api_addr: SocketAddr) -> TestResult {
    let (st_say, body_say) = http_call(
        api_addr,
        "POST",
        "/api/v1/commands",
        Some(ADMIN_TOKEN),
        Some(r#"{"command":"say Привет из API"}"#),
    )
    .await?;
    assert_eq!(st_say, 200, "say failed: {body_say}");
    assert!(body_say.contains("Привет из API"));

    // Leading slash + space must resolve cleanly to built-in `status`.
    let (st_status, body_status) = http_call(
        api_addr,
        "POST",
        "/api/v1/commands",
        Some(ADMIN_TOKEN),
        Some(r#"{"command":"/ status"}"#),
    )
    .await?;
    assert_eq!(st_status, 200, "/ status failed: {body_status}");
    assert!(body_status.contains("TPS:"));

    // API `help` must omit forbidden console-only commands and evaluate permissions as
    // `CommandSender::ControlApi` (hiding `consoleonly`), never `CommandSender::Console`.
    let (st_help, body_help) = http_call(
        api_addr,
        "POST",
        "/api/v1/commands",
        Some(ADMIN_TOKEN),
        Some(r#"{"command":"help"}"#),
    )
    .await?;
    assert_eq!(st_help, 200, "help failed: {body_help}");
    assert!(!body_help.contains("stop | shutdown"));
    assert!(!body_help.contains("reload <plugin_id>"));
    assert!(
        !body_help.contains("consoleonly"),
        "API help leaked Console-only permissioned command: {body_help}"
    );

    // Every whitespace/slash/quoting variant of blocked commands must fail closed with 400.
    for blocked in [
        r#"{"command":"stop"}"#,
        r#"{"command":"/ stop"}"#,
        r#"{"command":"\"stop\""}"#,
        r#"{"command":"/\"stop\""}"#,
        r#"{"command":"reload gate-m4-plugin"}"#,
        r#"{"command":"/ reload gate-m4-plugin"}"#,
        r#"{"command":"\"reload\" gate-m4-plugin"}"#,
    ] {
        let (st, body) = http_call(
            api_addr,
            "POST",
            "/api/v1/commands",
            Some(ADMIN_TOKEN),
            Some(blocked),
        )
        .await?;
        assert_eq!(st, 400, "expected 400 for {blocked}, got {st}: {body}");
    }
    Ok(())
}

/// Gate M4 (`M8` & `L6`): Closing `control_rx` immediately on shutdown causes `/api/v1/health`
/// to report `degraded` and `/api/v1/status` to fail fast (`503`) during `shutdown_grace_ms`,
/// while console EOF exits cleanly without requesting shutdown.
#[tokio::test]
async fn m8_graceful_shutdown_closes_control_rx_immediately_and_console_eof_is_clean() -> TestResult
{
    let dir = TempDir::new()?;
    let mut cfg = test_server_config(dir.path().join("shutdown.db"), "shutdown_world");
    cfg.server.shutdown_grace_ms = 2_500;
    let wire = test_wire();
    let server = RunningServer::start_with_options(
        ServerLaunchOptions::new(cfg).with_argon2_profile(Argon2Profile::FastTest),
    )
    .await?;
    let udp_addr = server.udp_addr();
    let api_addr = server.api_addr().ok_or("missing api_addr")?;
    let shutdown = server.shutdown_handle();
    let console_tx = server.console_sender();
    let server_task = tokio::spawn(server.run());

    let eof_reader = tokio::io::BufReader::new(tokio::io::empty());
    let sink_writer = tokio::io::sink();
    let console_task = spawn_console_io(eof_reader, sink_writer, console_tx, shutdown.subscribe());
    tokio::time::timeout(Duration::from_secs(1), console_task).await??;

    let (mut p1, _) = connect_mock_player(
        udp_addr,
        [127, 0, 0, 4],
        MockClientConfig::vanilla(104, "GracePlayer"),
        &wire,
    )
    .await?;

    shutdown.trigger();
    let poll_deadline = tokio::time::Instant::now() + Duration::from_millis(1_000);
    let mut saw_closed = false;
    while tokio::time::Instant::now() < poll_deadline {
        let (health_st, health_body) =
            http_call(api_addr, "GET", "/api/v1/health", None, None).await?;
        assert_eq!(health_st, 200);
        if health_body.contains("\"control_channel_open\":false") {
            saw_closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        saw_closed,
        "expected /api/v1/health to report control_channel_open=false during shutdown grace"
    );

    let started = tokio::time::Instant::now();
    let (status_st, _) =
        http_call(api_addr, "GET", "/api/v1/status", Some(OWNER_TOKEN), None).await?;
    assert_eq!(status_st, 503);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "control API must fail fast with 503 instead of hanging for request_timeout_ms"
    );

    // Disconnect peer so graceful shutdown completes immediately instead of waiting full 2.5 s.
    let _ = p1.disconnect(udp_addr, "bye").await;
    let report = server_task.await??;
    assert!(report.final_save_succeeded);
    Ok(())
}
