//! Full-stack end-to-end test spanning `sdv-protocol` (`MockClient`), `valleyd-world` (`World`),
//! `valleyd-plugin` (`PluginManager`), and `valleyd-api` (HTTP REST + WebSocket + Prometheus).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use sdv_protocol::envelope::MessageType;
use sdv_protocol::mock_client::{MockClient, MockClientConfig};
use sdv_protocol::schema::ProtocolSchema;
use sdv_protocol::smapi::SmapiModInfo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use valleyd_api::{
    ApiConfig, ApiMetrics, ApiState, Argon2Profile, AuthConfig, AuthService, KickPlayerRequest,
    KickPlayerResponse, PlayersResponse, Role, RuntimeTelemetrySnapshot, SnapshotSaveTrigger,
    StaticTokenConfig, StaticTokenSecret, StreamEvent, StreamHub, WorldControlAdapter,
    control_channel, serve_with_listener,
};
use valleyd_plugin::PluginManager;
use valleyd_world::{SessionId, World, WorldAction, WorldConfig};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn join_client(world: &mut World, sid: SessionId, client: &mut MockClient) -> TestResult {
    let disc = world.build_discovery_response()?;
    let _ = client.handle_discovery_response(&disc)?;
    client.on_transport_connected(world.now_ms())?;
    let conn = world.on_session_connected(sid)?;
    let reqs = client.handle_server_envelope(conn.envelopes_for(sid)[0])?;
    for req in &reqs {
        let out = world.handle_client_envelope(sid, req)?;
        for env in out.envelopes_for(sid) {
            let _ = client.handle_server_envelope(env)?;
        }
    }
    assert!(client.is_in_world());
    Ok(())
}

async fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    body: Option<&[u8]>,
) -> TestResult<(u16, Vec<u8>)> {
    let mut stream = TcpStream::connect(addr).await?;
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n"
    );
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
        .ok_or("missing status code")?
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

fn setup_two_player_world() -> TestResult<World> {
    let mut world = World::new(
        WorldConfig::default().with_server_name("Valley E2E"),
        ProtocolSchema::synthetic_offline_1_6_15(),
    )?;
    let mut vanilla = MockClient::new(MockClientConfig::vanilla(101, "Иван"));
    let mut smapi = MockClient::new(MockClientConfig::smapi(
        102,
        "Анна",
        "4.1.10",
        vec![SmapiModInfo {
            id: "valleyd.voice".to_owned(),
            name: Some("Voice".to_owned()),
            version: Some("1.0.0".to_owned()),
        }],
    ));
    join_client(&mut world, SessionId(1), &mut vanilla)?;
    join_client(&mut world, SessionId(2), &mut smapi)?;
    assert_eq!(world.online_player_count(), 2);
    Ok(world)
}

#[tokio::test]
async fn control_api_lists_and_kicks_real_mock_client_players_end_to_end() -> TestResult {
    let mut world = setup_two_player_world()?;
    let mod_token = "e2e-moderator-token-0123456789abcdef";
    let auth = AuthService::new(AuthConfig {
        static_tokens: vec![StaticTokenConfig {
            id: "mod1".to_owned(),
            subject: "mod_alice".to_owned(),
            role: Role::Moderator,
            secret: StaticTokenSecret::Plaintext(mod_token.to_owned()),
        }],
        argon2_profile: Argon2Profile::FastTest,
        ..AuthConfig::default()
    })?;
    let cfg = ApiConfig::default();
    let (client, mut rx) = control_channel(cfg.control_queue_capacity);
    let stream = StreamHub::new(cfg.stream_capacity);
    let mut stream_rx = stream.subscribe();
    let state = ApiState::new(cfg, auth, client, stream.clone(), ApiMetrics::new()?)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(serve_with_listener(listener, state, async move {
        let _ = shutdown_rx.await;
    }));

    let world_task = tokio::spawn(async move {
        let mut plugins = PluginManager::new();
        let mut save_trigger = SnapshotSaveTrigger::default();
        let runtime = RuntimeTelemetrySnapshot::default();
        let mut all_outputs = Vec::new();
        while let Some(env) = rx.recv().await {
            let outcome = WorldControlAdapter::handle_request(
                env.request.clone(),
                &mut world,
                &mut plugins,
                &runtime,
                &mut save_trigger,
                Some(&stream),
            );
            all_outputs.extend(outcome.world_outputs);
            env.reply(outcome.reply);
        }
        (world.online_player_count(), all_outputs)
    });

    let (status, body) = send_http(addr, "GET", "/api/v1/players", mod_token, None).await?;
    assert_eq!(status, 200);
    let players: PlayersResponse = serde_json::from_slice(&body)?;
    assert_eq!(players.total, 2);
    let ivan = players
        .players
        .iter()
        .find(|p| p.farmer_id == 101)
        .ok_or("missing Ivan")?;
    let anna = players
        .players
        .iter()
        .find(|p| p.farmer_id == 102)
        .ok_or("missing Anna")?;
    assert!(!ivan.is_smapi && ivan.mods_count == 0);
    assert!(anna.is_smapi && anna.mods_count == 1);

    let kick_body = serde_json::to_vec(&KickPlayerRequest {
        reason: Some("Нарушение правил".to_owned()),
    })?;
    let (kick_status, kick_raw) = send_http(
        addr,
        "POST",
        "/api/v1/players/101/kick",
        mod_token,
        Some(&kick_body),
    )
    .await?;
    assert_eq!(kick_status, 200);
    let kicked: KickPlayerResponse = serde_json::from_slice(&kick_raw)?;
    assert_eq!(kicked.farmer_id, 101);
    assert_eq!(kicked.name, "Иван");

    let ev1 = tokio::time::timeout(Duration::from_secs(1), stream_rx.recv()).await??;
    let ev2 = tokio::time::timeout(Duration::from_secs(1), stream_rx.recv()).await??;
    assert!(
        matches!(ev1, StreamEvent::PlayerKick { farmer_id: 101, ref actor, .. } if actor == "mod_alice")
    );
    assert!(
        matches!(ev2, StreamEvent::Audit { ref action, ref target, .. } if action == "player.kick" && target == "101")
    );

    let _ = shutdown_tx.send(());
    server.await??;

    let (remaining_online, outputs) = world_task.await?;
    assert_eq!(remaining_online, 1);
    assert_kick_outputs(&outputs, SessionId(1));
    Ok(())
}

fn assert_kick_outputs(outputs: &[valleyd_world::WorldStepOutput], kicked_session: SessionId) {
    assert!(outputs.iter().any(|o| {
        o.envelopes_for(kicked_session)
            .iter()
            .any(|e| e.message_type == MessageType::ForceKick)
    }));
    assert!(outputs.iter().any(|o| {
        o.actions.iter().any(|a| {
            matches!(
                a,
                WorldAction::DisconnectSession { session_id, .. } if *session_id == kicked_session
            )
        })
    }));
}
