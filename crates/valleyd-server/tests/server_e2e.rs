//! Full-stack end-to-end integration tests for `valleyd-server`:
//! real `LidgrenClient` UDP + `MockClient` ↔ `RunningServer` (`lidgren` + `sdv-protocol` +
//! `valleyd-world` + `valleyd-plugin` + `valleyd-api` + `SQLite` persistence + interactive console).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use lidgren::{ChannelId, LidgrenClient, PeerConfig, PeerEvent};
use sdv_protocol::APP_IDENTIFIER;
use sdv_protocol::chat::{ChatMessage, ChatMessageCodec, LanguageCode, ProvisionalV16ChatCodec};
use sdv_protocol::envelope::{MessageIdMap, MessageType, OutgoingMessage};
use sdv_protocol::mock_client::{MockClient, MockClientConfig, MockClientState};
use sdv_protocol::smapi::SmapiModInfo;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use valleyd_api::{
    Argon2Profile, ExecuteCommandRequest, ExecuteCommandResponse, PlayersResponse, Role,
    SaveWorldRequest, SaveWorldResponse, SetWorldTimeRequest, StatusResponse,
};
use valleyd_plugin::{
    CommandInvocation, CommandResponse, CommandSpec, Plugin, PluginContext, PluginError,
    PluginManifest, SemVer, SqlPluginStorage,
};
use valleyd_server::{
    ApiStaticTokenConfig, RequiredModConfig, RunningServer, ServerConfig, ServerLaunchOptions,
    SmapiPolicyMode, StarterPresetKind, WireCodec, spawn_console_io,
};
use valleyd_world::{SqliteConfig, SqliteStorage, StorageBackend};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const OWNER_TOKEN: &str = "server-e2e-owner-token-0123456789abcdef";

/// Demo native plugin testing command execution, private replies, and `PluginStorage` KV persistence.
struct CounterPlugin;

impl Plugin for CounterPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new("e2e-counter", SemVer::new(1, 0, 0))
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        ctx.register_command(
            CommandSpec::new("counter")
                .with_description("Increment persistent KV counter")
                .with_permission("e2e.counter.use")?,
        )?;
        if let Some(p) = ctx.permissions_mut().default_provider_mut() {
            p.set_subject_rule(
                &valleyd_plugin::PermissionSubject::Farmer(valleyd_world::FarmerId(101)),
                "e2e.counter.use",
            )?;
            p.set_subject_rule(
                &valleyd_plugin::PermissionSubject::ControlApi {
                    actor: "e2e_owner".to_owned(),
                },
                "e2e.counter.use",
            )?;
        }
        Ok(())
    }

    fn on_command(
        &mut self,
        inv: &CommandInvocation,
        ctx: &mut PluginContext<'_>,
    ) -> Result<CommandResponse, PluginError> {
        if inv.root_command == "counter" {
            let mut store = ctx.storage()?;
            let prev = store.get_kv_typed::<u64>("hits")?.unwrap_or(0);
            let next = prev.saturating_add(1);
            store.set_kv_typed("hits", &next)?;
            return Ok(CommandResponse::reply(format!("Счётчик: {next}")));
        }
        Ok(CommandResponse::empty())
    }
}

struct UdpMockSession {
    client: LidgrenClient,
    mock: MockClient,
    wire: WireCodec,
    server_addr: SocketAddr,
    received_envelopes: Vec<OutgoingMessage>,
}

impl UdpMockSession {
    async fn connect(
        server_addr: SocketAddr,
        wire: WireCodec,
        mock_cfg: MockClientConfig,
        uid: i64,
    ) -> TestResult<Self> {
        let peer_cfg = PeerConfig::client(APP_IDENTIFIER, uid)?;
        let client = LidgrenClient::bind("127.0.0.1:0".parse()?, peer_cfg).await?;
        let mut session = Self {
            client,
            mock: MockClient::new(mock_cfg),
            wire,
            server_addr,
            received_envelopes: Vec::new(),
        };

        // 1. UDP Discovery probe → DiscoveryResponse
        session
            .client
            .send_discovery(server_addr, Bytes::new())
            .await?;
        let disc_payload = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let PeerEvent::DiscoveryResponse { payload, .. } =
                    session.client.next_event().await?
                {
                    return Ok::<Bytes, Box<dyn std::error::Error + Send + Sync>>(payload);
                }
            }
        })
        .await??;
        let _ = session.mock.handle_discovery_response(&disc_payload)?;

        // 2. Lidgren 3-way handshake
        session.client.connect(server_addr, Bytes::new()).await?;
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if matches!(
                    session.client.next_event().await?,
                    PeerEvent::Connected { .. }
                ) {
                    return Ok::<(), Box<dyn std::error::Error + Send + Sync>>(());
                }
            }
        })
        .await??;
        session.mock.on_transport_connected(0)?;
        Ok(session)
    }

    async fn drive_handshake_until_terminal(&mut self) -> TestResult {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !self.mock.is_in_world()
                && !matches!(self.mock.state(), MockClientState::Kicked { .. })
            {
                match self.client.next_event().await? {
                    PeerEvent::MessageReceived { payload, .. } => {
                        let envs = self.wire.decode_envelopes(&payload)?;
                        for env in envs {
                            self.received_envelopes.push(env.clone());
                            let replies = self.mock.handle_server_envelope(&env)?;
                            for reply in replies {
                                let encoded = self.wire.encode_envelope(&reply)?;
                                self.client
                                    .send_reliable_ordered(
                                        self.server_addr,
                                        ChannelId::ZERO,
                                        encoded,
                                    )
                                    .await?;
                            }
                        }
                    }
                    PeerEvent::Disconnected { .. } => break,
                    _ => {}
                }
            }
            Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
        })
        .await??;
        Ok(())
    }

    async fn send_envelope(&mut self, env: &OutgoingMessage) -> TestResult {
        let encoded = self.wire.encode_envelope(env)?;
        self.client
            .send_reliable_ordered(self.server_addr, ChannelId::ZERO, encoded)
            .await?;
        Ok(())
    }

    async fn wait_for_chat<F>(&mut self, mut predicate: F) -> TestResult<ChatMessage>
    where
        F: FnMut(&ChatMessage) -> bool,
    {
        let codec = ProvisionalV16ChatCodec::new();
        for env in &self.received_envelopes {
            if env.message_type == MessageType::ChatMessage
                && let Ok(chat) = codec.decode_envelope(env)
                && predicate(&chat)
            {
                return Ok(chat);
            }
        }
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                if let PeerEvent::MessageReceived { payload, .. } = self.client.next_event().await?
                {
                    let envs = self.wire.decode_envelopes(&payload)?;
                    for env in envs {
                        self.received_envelopes.push(env.clone());
                        if env.message_type == MessageType::ChatMessage {
                            let chat = codec.decode_envelope(&env)?;
                            if predicate(&chat) {
                                return Ok::<ChatMessage, Box<dyn std::error::Error + Send + Sync>>(
                                    chat,
                                );
                            }
                        }
                    }
                }
            }
        })
        .await?
    }

    async fn wait_for_disconnect(&mut self) -> TestResult<bool> {
        let mut saw_kick = self
            .received_envelopes
            .iter()
            .any(|e| e.message_type == MessageType::ForceKick);
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                match self.client.next_event().await? {
                    PeerEvent::MessageReceived { payload, .. } => {
                        for env in self.wire.decode_envelopes(&payload)? {
                            if env.message_type == MessageType::ForceKick {
                                saw_kick = true;
                            }
                            self.received_envelopes.push(env);
                        }
                    }
                    PeerEvent::Disconnected { .. } => {
                        return Ok::<bool, Box<dyn std::error::Error + Send + Sync>>(saw_kick);
                    }
                    _ => {}
                }
            }
        })
        .await?
    }
}

fn base_test_config(db_path: std::path::PathBuf) -> ServerConfig {
    let mut cfg = ServerConfig::default();
    cfg.server.name = "Valleyd E2E Server".to_owned();
    cfg.server.world_id = "e2e_world".to_owned();
    cfg.server.auto_init_world = true;
    cfg.server.auto_init_preset = StarterPresetKind::Minimal;
    cfg.server.tick_rate_hz = 50;
    cfg.server.shutdown_grace_ms = 0;
    cfg.network.bind_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.storage.sqlite_path = db_path;
    cfg.storage.autosave.interval_ms = 1_000;
    cfg.api.enabled = true;
    cfg.api.bind_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.api.static_tokens = vec![ApiStaticTokenConfig {
        id: "owner1".to_owned(),
        subject: "e2e_owner".to_owned(),
        role: Role::Owner,
        secret: Some(OWNER_TOKEN.to_owned()),
        secret_hash: None,
    }];
    cfg.console.enabled = false;
    cfg
}

async fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&[u8]>,
) -> TestResult<(u16, Vec<u8>)> {
    let mut stream = TcpStream::connect(addr).await?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(tok) = token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if let Some(payload) = body {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    if let Some(payload) = body {
        stream.write_all(payload).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("missing HTTP header terminator")?;
    let head = std::str::from_utf8(&raw[..sep])?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .ok_or("missing HTTP status")?
        .parse()?;
    let mut headers = BTreeMap::new();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let body_bytes = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked(&raw[sep + 4..])?
    } else {
        raw[sep + 4..].to_vec()
    };
    Ok((status, body_bytes))
}

fn decode_chunked(mut data: &[u8]) -> TestResult<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("truncated chunk")?;
        let size = usize::from_str_radix(std::str::from_utf8(&data[..crlf])?.trim(), 16)?;
        data = &data[crlf + 2..];
        if size == 0 {
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

async fn assert_http_control_api_flows(api_addr: SocketAddr) -> TestResult {
    let (h_st, _) = send_http(api_addr, "GET", "/api/v1/health", None, None).await?;
    assert_eq!(h_st, 200);

    let (st_code, st_body) =
        send_http(api_addr, "GET", "/api/v1/status", Some(OWNER_TOKEN), None).await?;
    assert_eq!(st_code, 200);
    let status: StatusResponse = serde_json::from_slice(&st_body)?;
    assert_eq!(status.online_players, 2);
    assert_eq!(status.plugins_enabled, 1);

    let (pl_code, pl_body) =
        send_http(api_addr, "GET", "/api/v1/players", Some(OWNER_TOKEN), None).await?;
    assert_eq!(pl_code, 200);
    let players: PlayersResponse = serde_json::from_slice(&pl_body)?;
    assert_eq!(players.total, 2);

    let exec_req = serde_json::to_vec(&ExecuteCommandRequest {
        command: "/counter".to_owned(),
    })?;
    let (cmd_code, cmd_body) = send_http(
        api_addr,
        "POST",
        "/api/v1/commands",
        Some(OWNER_TOKEN),
        Some(&exec_req),
    )
    .await?;
    assert_eq!(cmd_code, 200);
    let cmd_resp: ExecuteCommandResponse = serde_json::from_slice(&cmd_body)?;
    assert_eq!(cmd_resp.messages, vec!["Счётчик: 2"]);

    let save_req = serde_json::to_vec(&SaveWorldRequest {
        reason: Some("e2e manual checkpoint".to_owned()),
    })?;
    let (sv_code, sv_body) = send_http(
        api_addr,
        "POST",
        "/api/v1/world/save",
        Some(OWNER_TOKEN),
        Some(&save_req),
    )
    .await?;
    assert_eq!(sv_code, 200);
    let save_resp: SaveWorldResponse = serde_json::from_slice(&sv_body)?;
    assert_eq!(save_resp.world_id, "e2e_world");

    let (m_code, m_body) = send_http(api_addr, "GET", "/metrics", Some(OWNER_TOKEN), None).await?;
    assert_eq!(m_code, 200);
    let prom = String::from_utf8(m_body)?;
    assert!(prom.contains("valleyd_tps"));
    assert!(prom.contains("valleyd_players_online"));
    assert!(prom.contains("valleyd_lidgren_retransmits_total"));
    assert!(prom.contains("valleyd_aoi_broadcast_bytes_total"));
    Ok(())
}

async fn assert_console_flows_and_stop(
    console_sender: valleyd_server::ConsoleSender,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ivan: &mut UdpMockSession,
    anna: &mut UdpMockSession,
) -> TestResult {
    let (mut cli_in_tx, cli_in_rx) = tokio::io::duplex(4096);
    let (cli_out_tx, cli_out_rx) = tokio::io::duplex(4096);
    let console_task = spawn_console_io(
        BufReader::new(cli_in_rx),
        cli_out_tx,
        console_sender,
        shutdown_rx,
    );
    let mut out_lines = BufReader::new(cli_out_rx).lines();

    cli_in_tx.write_all(b"status\n").await?;
    let status_line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
        .await??
        .ok_or("missing console status output")?;
    assert!(status_line.contains("Players: 2/"));

    cli_in_tx
        .write_all("say Внимание, тест консоли!\n".as_bytes())
        .await?;
    let say_line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
        .await??
        .ok_or("missing console say output")?;
    assert!(say_line.contains("Внимание, тест консоли!"));
    let ivan_notice = ivan
        .wait_for_chat(|m| m.message == "Внимание, тест консоли!")
        .await?;
    assert_eq!(ivan_notice.language, LanguageCode::Ru);

    cli_in_tx.write_all(b"kick 102 test kick\n").await?;
    let kick_line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
        .await??
        .ok_or("missing console kick output")?;
    assert!(kick_line.contains("Kicked player #102"));
    assert!(anna.wait_for_disconnect().await?);

    cli_in_tx.write_all(b"stop\n").await?;
    let stop_line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
        .await??
        .ok_or("missing console stop output")?;
    assert!(stop_line.contains("graceful shutdown"));
    let _ = console_task.await;
    Ok(())
}

#[tokio::test]
async fn full_stack_udp_clients_commands_rest_api_console_and_restart_persistence() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("full_stack.db");
    let cfg = base_test_config(db_path.clone());
    let wire = WireCodec::from_network_config(&cfg.network, MessageIdMap::provisional_1_6_15());

    let server = RunningServer::start_with_options(
        ServerLaunchOptions::new(cfg.clone())
            .with_argon2_profile(Argon2Profile::FastTest)
            .with_plugin(Box::new(CounterPlugin)),
    )
    .await?;
    let udp_addr = server.udp_addr();
    let api_addr = server.api_addr().ok_or("Control API must be bound")?;
    let console_sender = server.console_sender();
    let shutdown_rx = server.shutdown_handle().subscribe();
    let server_task = tokio::spawn(server.run());

    let mut ivan = UdpMockSession::connect(
        udp_addr,
        wire.clone(),
        MockClientConfig::vanilla(101, "Иван"),
        10_001,
    )
    .await?;
    ivan.drive_handshake_until_terminal().await?;
    assert!(ivan.mock.is_in_world());

    let mut anna = UdpMockSession::connect(
        udp_addr,
        wire,
        MockClientConfig::smapi(
            102,
            "Анна",
            "4.1.10",
            vec![SmapiModInfo {
                id: "valleyd.voice".to_owned(),
                name: Some("Voice".to_owned()),
                version: Some("1.0.0".to_owned()),
            }],
        ),
        10_002,
    )
    .await?;
    anna.drive_handshake_until_terminal().await?;
    assert!(anna.mock.is_in_world());

    let chat_env = ivan.mock.build_chat("Привет, долина!")?;
    ivan.send_envelope(&chat_env).await?;
    let anna_msg = anna
        .wait_for_chat(|m| m.message == "Привет, долина!")
        .await?;
    assert_eq!(anna_msg.language, LanguageCode::Ru);

    let cmd_env = ivan.mock.build_chat("/counter")?;
    ivan.send_envelope(&cmd_env).await?;
    let cmd_reply = ivan.wait_for_chat(|m| m.message == "Счётчик: 1").await?;
    assert_eq!(cmd_reply.language, LanguageCode::Ru);
    assert_eq!(cmd_reply.recipient_farmer_id, 101);

    let denied_env = anna.mock.build_chat("/counter")?;
    anna.send_envelope(&denied_env).await?;
    let denied_reply = anna
        .wait_for_chat(|m| m.message.contains("Command error"))
        .await?;
    assert_eq!(denied_reply.recipient_farmer_id, 102);

    assert_http_control_api_flows(api_addr).await?;
    assert_console_flows_and_stop(console_sender, shutdown_rx, &mut ivan, &mut anna).await?;

    let report = tokio::time::timeout(Duration::from_secs(5), server_task).await???;
    assert!(report.final_save_succeeded);
    assert!(report.last_saved_snapshot_seq.is_some());
    assert!(report.plugin_mutations_flushed >= 1);

    let storage: std::sync::Arc<dyn StorageBackend> =
        std::sync::Arc::new(SqliteStorage::connect(SqliteConfig::file(&db_path)).await?);
    let loaded = storage
        .load_snapshot("e2e_world")
        .await?
        .ok_or("missing saved snapshot after shutdown")?;
    assert_eq!(loaded.players.len(), 2);
    let sql_plugins = SqlPluginStorage::new(std::sync::Arc::clone(&storage), "e2e_world")?;
    assert_eq!(
        sql_plugins.get_kv("e2e-counter", "hits").await?,
        Some(serde_json::json!(2))
    );
    storage.close().await?;

    let restarted = RunningServer::start_with_options(
        ServerLaunchOptions::new(cfg)
            .with_argon2_profile(Argon2Profile::FastTest)
            .with_plugin(Box::new(CounterPlugin)),
    )
    .await?;
    let restarted_console = restarted.console_sender();
    let restarted_shutdown = restarted.shutdown_handle();
    let restarted_task = tokio::spawn(restarted.run());
    let reply = restarted_console
        .execute("/counter")
        .await
        .ok_or("restarted console closed")?;
    assert_eq!(reply.lines, vec!["Счётчик: 3"]);
    restarted_shutdown.trigger();
    let _ = tokio::time::timeout(Duration::from_secs(5), restarted_task).await???;
    Ok(())
}

#[tokio::test]
async fn smapi_policy_vanilla_only_admits_vanilla_and_kicks_smapi() -> TestResult {
    let tmp = TempDir::new()?;
    let mut cfg = base_test_config(tmp.path().join("vanilla_only.db"));
    cfg.api.enabled = false;
    cfg.smapi.policy = SmapiPolicyMode::VanillaOnly;
    let wire = WireCodec::from_network_config(&cfg.network, MessageIdMap::provisional_1_6_15());

    let server = RunningServer::start_with_options(
        ServerLaunchOptions::new(cfg).with_argon2_profile(Argon2Profile::FastTest),
    )
    .await?;
    let udp_addr = server.udp_addr();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());

    let mut vanilla = UdpMockSession::connect(
        udp_addr,
        wire.clone(),
        MockClientConfig::vanilla(201, "Ваниль"),
        20_001,
    )
    .await?;
    vanilla.drive_handshake_until_terminal().await?;
    assert!(vanilla.mock.is_in_world());

    let mut smapi = UdpMockSession::connect(
        udp_addr,
        wire,
        MockClientConfig::smapi(202, "Моддер", "4.1.10", vec![]),
        20_002,
    )
    .await?;
    smapi.drive_handshake_until_terminal().await?;
    assert!(matches!(smapi.mock.state(), MockClientState::Kicked { .. }));

    shutdown.trigger();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await???;
    Ok(())
}

#[tokio::test]
async fn smapi_policy_require_mods_enforces_mod_id_and_version() -> TestResult {
    let tmp = TempDir::new()?;
    let mut cfg = base_test_config(tmp.path().join("require_mods.db"));
    cfg.api.enabled = false;
    cfg.smapi.policy = SmapiPolicyMode::RequireMods;
    cfg.smapi.required_mods = vec![RequiredModConfig {
        id: "valleyd.voice".to_owned(),
        version: Some("1.0.0".to_owned()),
    }];
    let wire = WireCodec::from_network_config(&cfg.network, MessageIdMap::provisional_1_6_15());

    let server = RunningServer::start_with_options(
        ServerLaunchOptions::new(cfg).with_argon2_profile(Argon2Profile::FastTest),
    )
    .await?;
    let udp_addr = server.udp_addr();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());

    let mut vanilla = UdpMockSession::connect(
        udp_addr,
        wire.clone(),
        MockClientConfig::vanilla(301, "БезМодов"),
        30_001,
    )
    .await?;
    vanilla.drive_handshake_until_terminal().await?;
    assert!(matches!(
        vanilla.mock.state(),
        MockClientState::Kicked { .. }
    ));

    let mut wrong_ver = UdpMockSession::connect(
        udp_addr,
        wire.clone(),
        MockClientConfig::smapi(
            302,
            "СтараяВерсия",
            "4.1.10",
            vec![SmapiModInfo {
                id: "valleyd.voice".to_owned(),
                name: Some("Voice".to_owned()),
                version: Some("0.9.0".to_owned()),
            }],
        ),
        30_002,
    )
    .await?;
    wrong_ver.drive_handshake_until_terminal().await?;
    assert!(matches!(
        wrong_ver.mock.state(),
        MockClientState::Kicked { .. }
    ));

    let mut ok_smapi = UdpMockSession::connect(
        udp_addr,
        wire,
        MockClientConfig::smapi(
            303,
            "ПравильныйМод",
            "4.1.10",
            vec![SmapiModInfo {
                id: "valleyd.voice".to_owned(),
                name: Some("Voice".to_owned()),
                version: Some("1.0.0".to_owned()),
            }],
        ),
        30_003,
    )
    .await?;
    ok_smapi.drive_handshake_until_terminal().await?;
    assert!(ok_smapi.mock.is_in_world());

    shutdown.trigger();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await???;
    Ok(())
}

#[tokio::test]
async fn graceful_shutdown_warns_players_saves_updated_world_and_disconnects_peers() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("graceful.db");
    let mut cfg = base_test_config(db_path.clone());
    cfg.server.shutdown_warning_message = "Сервер останавливается, сохраняем мир!".to_owned();
    cfg.server.shutdown_grace_ms = 150;
    let wire = WireCodec::from_network_config(&cfg.network, MessageIdMap::provisional_1_6_15());

    let server = RunningServer::start_with_options(
        ServerLaunchOptions::new(cfg).with_argon2_profile(Argon2Profile::FastTest),
    )
    .await?;
    let udp_addr = server.udp_addr();
    let api_addr = server.api_addr().ok_or("Control API must be bound")?;
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());

    let mut player = UdpMockSession::connect(
        udp_addr,
        wire,
        MockClientConfig::vanilla(401, "Дмитрий"),
        40_001,
    )
    .await?;
    player.drive_handshake_until_terminal().await?;
    assert!(player.mock.is_in_world());

    // Mutate world time via Control API before shutting down.
    let time_req = serde_json::to_vec(&SetWorldTimeRequest {
        time_of_day: Some(1430),
        paused: Some(true),
    })?;
    let (status, _) = send_http(
        api_addr,
        "POST",
        "/api/v1/world/time",
        Some(OWNER_TOKEN),
        Some(&time_req),
    )
    .await?;
    assert_eq!(status, 200);

    // Trigger graceful shutdown and verify player receives Cyrillic warning + Disconnect (135).
    shutdown.trigger();
    let warn_chat = player
        .wait_for_chat(|m| m.message == "Сервер останавливается, сохраняем мир!")
        .await?;
    assert_eq!(warn_chat.language, LanguageCode::Ru);
    let _ = player.wait_for_disconnect().await?;

    let report = tokio::time::timeout(Duration::from_secs(5), task).await???;
    assert!(report.final_save_succeeded);
    assert!(report.disconnected_peers >= 1);

    // Verify updated world clock persisted atomically during shutdown.
    let storage = SqliteStorage::connect(SqliteConfig::file(&db_path)).await?;
    let snap = storage
        .load_snapshot("e2e_world")
        .await?
        .ok_or("missing shutdown snapshot")?;
    assert_eq!(snap.clock.time_of_day, 1430);
    assert!(snap.clock.manual_paused);
    storage.close().await?;
    Ok(())
}

async fn wait_for_db_save_metric(api_addr: SocketAddr) -> TestResult<String> {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let (m_status, m_body) =
                send_http(api_addr, "GET", "/metrics", Some(OWNER_TOKEN), None).await?;
            assert_eq!(m_status, 200);
            let text = String::from_utf8(m_body)?;
            if text.contains("valleyd_db_save_duration_seconds") {
                return Ok::<String, Box<dyn std::error::Error + Send + Sync>>(text);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await?
}

#[tokio::test]
async fn periodic_intraday_autosave_and_aoi_metrics_work_without_shutdown_save() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("intraday_autosave.db");
    let mut cfg = base_test_config(db_path.clone());
    cfg.storage.autosave.enabled = true;
    cfg.storage.autosave.interval_ms = 1_000;
    cfg.storage.autosave.save_on_shutdown = false;
    let wire = WireCodec::from_network_config(&cfg.network, MessageIdMap::provisional_1_6_15());

    let server = RunningServer::start_with_options(
        ServerLaunchOptions::new(cfg).with_argon2_profile(Argon2Profile::FastTest),
    )
    .await?;
    let udp_addr = server.udp_addr();
    let api_addr = server.api_addr().ok_or("Control API must be bound")?;
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());

    let mut p1 = UdpMockSession::connect(
        udp_addr,
        wire.clone(),
        MockClientConfig::vanilla(501, "Олег"),
        50_001,
    )
    .await?;
    p1.drive_handshake_until_terminal().await?;
    assert!(p1.mock.is_in_world());

    let mut p2 = UdpMockSession::connect(
        udp_addr,
        wire,
        MockClientConfig::vanilla(502, "Елена"),
        50_002,
    )
    .await?;
    p2.drive_handshake_until_terminal().await?;
    assert!(p2.mock.is_in_world());

    // Emit an AOI LocationMessage from p1 in Farm so p2 receives it and AOI bytes metric increments.
    let loc_msg =
        p1.mock
            .build_location_message("Farm", false, Bytes::from_static(b"door_open"))?;
    p1.send_envelope(&loc_msg).await?;

    // Wait for p2 to receive the AOI LocationMessage over UDP.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let PeerEvent::MessageReceived { payload, .. } = p2.client.next_event().await? {
                for env in p2.wire.decode_envelopes(&payload)? {
                    if env.message_type == MessageType::LocationMessage {
                        return Ok::<(), Box<dyn std::error::Error + Send + Sync>>(());
                    }
                }
            }
        }
    })
    .await??;

    // Update world time to dirty durable state, then wait for periodic intraday autosave to commit.
    let time_req = serde_json::to_vec(&SetWorldTimeRequest {
        time_of_day: Some(1120),
        paused: Some(true),
    })?;
    let (status, _) = send_http(
        api_addr,
        "POST",
        "/api/v1/world/time",
        Some(OWNER_TOKEN),
        Some(&time_req),
    )
    .await?;
    assert_eq!(status, 200);

    // Poll SQLite read-only until the 1-second intraday autosave commits the new time_of_day.
    let reader = SqliteStorage::connect(SqliteConfig::file(&db_path)).await?;
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if let Some(snap) = reader.load_snapshot("e2e_world").await?
                && snap.clock.time_of_day == 1120
            {
                return Ok::<(), Box<dyn std::error::Error + Send + Sync>>(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await??;
    reader.close().await?;

    let prom = wait_for_db_save_metric(api_addr).await?;
    let aoi_line = prom
        .lines()
        .find(|l| l.starts_with("valleyd_aoi_broadcast_bytes_total "))
        .ok_or("missing valleyd_aoi_broadcast_bytes_total gauge/counter line")?;
    let aoi_bytes: u64 = aoi_line
        .split_whitespace()
        .nth(1)
        .ok_or("missing metric value")?
        .parse()?;
    assert!(
        aoi_bytes > 0,
        "expected AOI broadcast bytes > 0, got {aoi_bytes}"
    );

    // Shut down with `save_on_shutdown = false` to prove intraday autosave persisted the data.
    shutdown.trigger();
    let report = tokio::time::timeout(Duration::from_secs(5), task).await???;
    assert!(report.final_save_succeeded);
    Ok(())
}
