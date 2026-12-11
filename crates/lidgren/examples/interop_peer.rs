//! Loopback UDP peer used by `tools/lidgren-interop/run.sh` to verify wire
//! interoperability against unmodified C# `Lidgren.Network`.

use std::collections::HashMap;
use std::error::Error;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use lidgren::{
    ChannelId, ExpandMtuConfig, ExpandMtuMode, LidgrenClient, LidgrenServer, MAX_EXPAND_MTU_SIZE,
    PeerConfig, PeerEvent,
};
use tokio::time::{Instant, timeout};

const APP_ID: &str = "LidgrenInterop";
const ECHO_PREFIX: &[u8] = b"echo:";

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(String::as_str);
    let port_arg = args.get(1);
    let expand = args.get(2).is_some_and(|arg| arg == "expand");

    let (Some(mode), Some(port_str)) = (mode, port_arg) else {
        return Err(
            "usage: interop_peer <server|client|probe-server|probe-client> <port> [expand]".into(),
        );
    };
    let port: u16 = port_str.parse()?;

    match mode {
        "server" => run_echo_server(port).await,
        "client" => run_echo_client(port).await,
        "probe-server" => run_probe_server(port, expand).await,
        "probe-client" => run_probe_client(port, expand).await,
        other => Err(format!("unknown mode: {other}").into()),
    }
}

async fn run_echo_server(port: u16) -> Result<(), Box<dyn Error>> {
    let cfg = PeerConfig::server(APP_ID, 999_001)?
        .with_local_hail(Bytes::from_static(b"rust-server-hail"))?
        .with_heartbeat(Duration::from_secs(1), Duration::from_secs(10))?;

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
    let mut server = LidgrenServer::bind(addr, cfg).await?;
    server.set_discovery_response(Some(Bytes::from_static(b"rust-server-hello")))?;
    println!("RUST_SERVER_READY port={}", server.local_addr()?.port());

    let mut echoed = 0usize;
    let mut got_disconnect = false;
    let deadline = Instant::now() + Duration::from_secs(15);

    while Instant::now() < deadline && !got_disconnect {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match timeout(remaining, server.next_event()).await {
            Ok(Ok(event)) => {
                handle_echo_server_event(&mut server, event, &mut echoed, &mut got_disconnect)
                    .await?;
            }
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => break,
        }
    }

    let stats = server.peer().stats();
    println!("RUST_SERVER_STATS: {stats:?}");
    println!("RUST_SERVER_DONE echoed={echoed} got_disconnect={got_disconnect}");

    if stats.malformed_control_frames > 0 {
        return Err(format!(
            "unexpected malformed control frames: {}",
            stats.malformed_control_frames
        )
        .into());
    }
    if echoed < 3 || !got_disconnect {
        return Err(format!(
            "echo server incomplete: echoed={echoed}, got_disconnect={got_disconnect}"
        )
        .into());
    }
    Ok(())
}

async fn handle_echo_server_event(
    server: &mut LidgrenServer,
    event: PeerEvent,
    echoed: &mut usize,
    got_disconnect: &mut bool,
) -> Result<(), Box<dyn Error>> {
    match event {
        PeerEvent::DiscoveryRequest { addr, payload } => {
            println!(
                "RUST_SERVER_DISCOVERY_REQ from={addr} len={}",
                payload.len()
            );
        }
        PeerEvent::Connected {
            addr,
            remote_unique_id,
            remote_hail,
        } => {
            println!(
                "RUST_SERVER_CONNECTED from={addr} uid={remote_unique_id} hail_len={} text={}",
                remote_hail.len(),
                String::from_utf8_lossy(&remote_hail)
            );
        }
        PeerEvent::MessageReceived {
            addr,
            channel,
            payload,
            bit_len,
        } => {
            println!(
                "RUST_SERVER_DATA from={addr} ch={} bytes={} bits={bit_len}",
                channel.get(),
                payload.len()
            );
            let mut reply = Vec::with_capacity(ECHO_PREFIX.len() + payload.len());
            reply.extend_from_slice(ECHO_PREFIX);
            reply.extend_from_slice(&payload);
            server
                .send_reliable_ordered(addr, channel, Bytes::from(reply))
                .await?;
            *echoed += 1;
        }
        PeerEvent::Disconnected { addr, reason, .. } => {
            println!("RUST_SERVER_DISCONNECTED from={addr} reason={reason:?}");
            *got_disconnect = true;
        }
        other => println!("RUST_SERVER_EVENT: {other:?}"),
    }
    Ok(())
}

async fn run_echo_client(port: u16) -> Result<(), Box<dyn Error>> {
    let cfg = PeerConfig::client(APP_ID, 777_001)?
        .with_heartbeat(Duration::from_secs(1), Duration::from_secs(10))?;

    let bind_addr: SocketAddr = "127.0.0.1:0".parse()?;
    let server_addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
    let mut client = LidgrenClient::bind(bind_addr, cfg).await?;

    wait_for_discovery(&mut client, server_addr).await?;
    wait_for_connect(
        &mut client,
        server_addr,
        Bytes::from_static(b"rust-client-hail"),
    )
    .await?;
    verify_echo_roundtrip(&mut client, server_addr).await?;

    client
        .disconnect(server_addr, "bye-from-rust".to_owned())
        .await?;
    tokio::time::sleep(Duration::from_millis(250)).await;

    let stats = client.peer().stats();
    println!("RUST_CLIENT_STATS: {stats:?}");
    if stats.malformed_control_frames > 0 {
        return Err(format!(
            "unexpected malformed control frames: {}",
            stats.malformed_control_frames
        )
        .into());
    }
    println!("RUST_CLIENT_ALL_OK");
    Ok(())
}

async fn wait_for_discovery(
    client: &mut LidgrenClient,
    server_addr: SocketAddr,
) -> Result<(), Box<dyn Error>> {
    client.send_discovery(server_addr, Bytes::new()).await?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match timeout(remaining, client.next_event()).await {
            Ok(Ok(PeerEvent::DiscoveryResponse { addr, payload })) => {
                println!(
                    "RUST_CLIENT_DISCOVERY_RESP from={addr} len={} text={}",
                    payload.len(),
                    String::from_utf8_lossy(&payload)
                );
                return Ok(());
            }
            Ok(Ok(other)) => println!("RUST_CLIENT_PRE_EVENT: {other:?}"),
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => break,
        }
    }
    Err("no discovery response received".into())
}

async fn wait_for_connect(
    client: &mut LidgrenClient,
    server_addr: SocketAddr,
    hail: Bytes,
) -> Result<(), Box<dyn Error>> {
    client.connect(server_addr, hail).await?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match timeout(remaining, client.next_event()).await {
            Ok(Ok(PeerEvent::Connected {
                addr,
                remote_unique_id,
                remote_hail,
            })) => {
                println!(
                    "RUST_CLIENT_CONNECTED to={addr} uid={remote_unique_id} hail_len={} text={}",
                    remote_hail.len(),
                    String::from_utf8_lossy(&remote_hail)
                );
                return Ok(());
            }
            Ok(Ok(other)) => println!("RUST_CLIENT_CONN_EVENT: {other:?}"),
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => break,
        }
    }
    Err("failed to complete handshake".into())
}

async fn verify_echo_roundtrip(
    client: &mut LidgrenClient,
    server_addr: SocketAddr,
) -> Result<(), Box<dyn Error>> {
    let p1 = b"hello-from-rust-ch0".to_vec();
    let p2 = b"hello-from-rust-ch5".to_vec();
    let p3: Vec<u8> = (0..(24 * 1024))
        .map(|i| ((i * 29 + 11) & 0xFF) as u8)
        .collect();

    let ch0 = ChannelId::new(0).ok_or("invalid channel 0")?;
    let ch5 = ChannelId::new(5).ok_or("invalid channel 5")?;

    client
        .send_reliable_ordered(server_addr, ch0, Bytes::from(p1.clone()))
        .await?;
    client
        .send_reliable_ordered(server_addr, ch5, Bytes::from(p2.clone()))
        .await?;
    client
        .send_reliable_ordered(server_addr, ch0, Bytes::from(p3.clone()))
        .await?;

    let mut expected: HashMap<(u8, usize), Vec<u8>> = HashMap::new();
    for (ch, payload) in [(0u8, p1), (5u8, p2), (0u8, p3)] {
        let mut want = ECHO_PREFIX.to_vec();
        want.extend_from_slice(&payload);
        expected.insert((ch, want.len()), want);
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && !expected.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match timeout(remaining, client.next_event()).await {
            Ok(Ok(PeerEvent::MessageReceived {
                channel, payload, ..
            })) => {
                let key = (channel.get(), payload.len());
                println!("RUST_CLIENT_DATA ch={} len={}", key.0, key.1);
                match expected.get(&key) {
                    Some(want) if want.as_slice() == payload.as_ref() => {
                        expected.remove(&key);
                        println!("RUST_CLIENT_MATCHED ch={} len={}", key.0, key.1);
                    }
                    _ => {
                        return Err(
                            format!("echo payload mismatch on ch={} len={}", key.0, key.1).into(),
                        );
                    }
                }
            }
            Ok(Ok(other)) => println!("RUST_CLIENT_EVENT: {other:?}"),
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => break,
        }
    }

    if !expected.is_empty() {
        return Err(format!("missing {} echoed messages", expected.len()).into());
    }
    Ok(())
}

async fn run_probe_server(port: u16, expand: bool) -> Result<(), Box<dyn Error>> {
    let mut cfg = PeerConfig::server(APP_ID, 999_002)?
        .with_heartbeat(Duration::from_millis(400), Duration::from_secs(10))?;
    if expand {
        let expand_cfg = ExpandMtuConfig::new(
            ExpandMtuMode::Legacy140_141,
            MAX_EXPAND_MTU_SIZE,
            Duration::from_millis(500),
            5,
            false,
        )?;
        cfg = cfg.with_expand_mtu(expand_cfg)?;
    }

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
    let mut server = LidgrenServer::bind(addr, cfg).await?;
    println!(
        "RUST_PROBE_SERVER_READY port={} expand={expand}",
        server.local_addr()?.port()
    );

    let mut client_addr = None;
    let mut saw_rtt = false;
    let mut got_disconnect = false;
    let deadline = Instant::now() + Duration::from_secs(8);

    while Instant::now() < deadline && !got_disconnect {
        let step =
            Duration::from_millis(200).min(deadline.saturating_duration_since(Instant::now()));
        match timeout(step, server.next_event()).await {
            Ok(Ok(PeerEvent::Connected { addr, .. })) => {
                println!("RUST_PROBE_SERVER_CONNECTED from={addr}");
                client_addr = Some(addr);
            }
            Ok(Ok(PeerEvent::MtuExpanded {
                addr,
                old_mtu,
                new_mtu,
            })) => {
                println!("RUST_PROBE_SERVER_MTU from={addr} {old_mtu}->{new_mtu}");
            }
            Ok(Ok(PeerEvent::Disconnected { addr, reason, .. })) => {
                println!("RUST_PROBE_SERVER_DISCONNECTED from={addr} reason={reason:?}");
                got_disconnect = true;
            }
            Ok(Ok(other)) => println!("RUST_PROBE_SERVER_EVENT: {other:?}"),
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => {}
        }

        if let Some(peer_addr) = client_addr
            && let Some(info) = server.peer().connection_info(peer_addr)
            && info.average_rtt.is_some()
        {
            saw_rtt = true;
        }
    }

    let stats = server.peer().stats();
    println!("RUST_PROBE_SERVER_STATS: {stats:?} saw_rtt={saw_rtt}");
    if stats.malformed_control_frames > 0 {
        return Err(format!(
            "malformed control frames on probe server: {}",
            stats.malformed_control_frames
        )
        .into());
    }
    if client_addr.is_none() || !saw_rtt {
        return Err(format!(
            "probe server incomplete: connected={}, saw_rtt={saw_rtt}",
            client_addr.is_some()
        )
        .into());
    }
    if expand && stats.mtu_expansions == 0 {
        return Err("probe server observed zero ExpandMTU expansions".into());
    }
    Ok(())
}

async fn run_probe_client(port: u16, expand: bool) -> Result<(), Box<dyn Error>> {
    let mut cfg = PeerConfig::client(APP_ID, 777_002)?
        .with_heartbeat(Duration::from_millis(400), Duration::from_secs(10))?;
    if expand {
        let expand_cfg = ExpandMtuConfig::new(
            ExpandMtuMode::Legacy140_141,
            4096,
            Duration::from_millis(400),
            5,
            true,
        )?;
        cfg = cfg.with_expand_mtu(expand_cfg)?;
    }

    let bind_addr: SocketAddr = "127.0.0.1:0".parse()?;
    let server_addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
    let mut client = LidgrenClient::bind(bind_addr, cfg).await?;

    wait_for_connect(&mut client, server_addr, Bytes::new()).await?;

    let mut max_mtu = client
        .peer()
        .connection_info(server_addr)
        .map_or(0, |info| info.current_mtu);
    let mut saw_rtt = false;
    let min_stay = Instant::now() + Duration::from_millis(1000);
    let deadline = Instant::now() + Duration::from_secs(5);

    while Instant::now() < deadline {
        let step =
            Duration::from_millis(200).min(deadline.saturating_duration_since(Instant::now()));
        match timeout(step, client.next_event()).await {
            Ok(Ok(PeerEvent::MtuExpanded {
                old_mtu, new_mtu, ..
            })) => {
                println!("RUST_PROBE_CLIENT_MTU {old_mtu}->{new_mtu}");
                max_mtu = max_mtu.max(new_mtu);
            }
            Ok(Ok(PeerEvent::Disconnected { reason, .. })) => {
                return Err(format!("probe client disconnected unexpectedly: {reason:?}").into());
            }
            Ok(Ok(other)) => println!("RUST_PROBE_CLIENT_EVENT: {other:?}"),
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => {}
        }

        if let Some(info) = client.peer().connection_info(server_addr) {
            max_mtu = max_mtu.max(info.current_mtu);
            if info.average_rtt.is_some() {
                saw_rtt = true;
            }
            if Instant::now() >= min_stay && saw_rtt && (!expand || max_mtu > lidgren::DEFAULT_MTU)
            {
                break;
            }
        }
    }

    let stats = client.peer().stats();
    println!("RUST_PROBE_CLIENT_FINAL mtu={max_mtu} saw_rtt={saw_rtt} stats={stats:?}");

    client.disconnect(server_addr, "bye".to_owned()).await?;
    tokio::time::sleep(Duration::from_millis(200)).await;

    if stats.malformed_control_frames > 0 {
        return Err(format!(
            "malformed control frames on probe client: {}",
            stats.malformed_control_frames
        )
        .into());
    }
    if !saw_rtt {
        return Err("probe client never measured Ping/Pong RTT".into());
    }
    if expand && max_mtu <= lidgren::DEFAULT_MTU {
        return Err(format!(
            "probe client failed to expand MTU above {}",
            lidgren::DEFAULT_MTU
        )
        .into());
    }
    Ok(())
}
