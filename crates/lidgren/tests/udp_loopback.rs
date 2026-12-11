//! Loopback UDP integration tests on ephemeral ports (`127.0.0.1:0`) for the thin async
//! `tokio::net::UdpSocket` adapter (`LidgrenServer` / `LidgrenClient`, `M1.5`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use bytes::Bytes;
use lidgren::{
    ChannelId, ConfigError, DEFAULT_MTU, DisconnectReason, ExpandMtuConfig, ExpandMtuMode,
    LidgrenClient, LidgrenServer, PeerConfig, PeerError, PeerEvent, PeerRole, RateLimitConfig,
    UdpError,
};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const EPHEMERAL_LOOPBACK: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

fn deterministic_bytes(seed: u64, len: usize) -> Bytes {
    let mut state = seed ^ 0x517C_C1B7_2722_0A95;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        out.push((z ^ (z >> 31)) as u8);
    }
    Bytes::from(out)
}

fn loopback_rate_limit() -> Result<RateLimitConfig, ConfigError> {
    RateLimitConfig::new(64, Duration::from_millis(10), 64)
}

struct ServerSummary {
    connected_hails: BTreeMap<i64, Bytes>,
    received_large: BTreeMap<i64, Bytes>,
    received_small: BTreeMap<i64, Bytes>,
    disconnect_reasons: BTreeMap<i64, String>,
    remaining_active: usize,
    remaining_pending: usize,
}

async fn run_ten_client_server(
    mut server: LidgrenServer,
    client_count: usize,
) -> Result<ServerSummary, String> {
    let ch1 = ChannelId::new(1).ok_or_else(|| "invalid channel 1".to_owned())?;
    let ch2 = ChannelId::new(2).ok_or_else(|| "invalid channel 2".to_owned())?;
    let mut addr_to_uid: BTreeMap<SocketAddr, i64> = BTreeMap::new();
    let mut replied: BTreeSet<i64> = BTreeSet::new();
    let mut summary = ServerSummary {
        connected_hails: BTreeMap::new(),
        received_large: BTreeMap::new(),
        received_small: BTreeMap::new(),
        disconnect_reasons: BTreeMap::new(),
        remaining_active: 0,
        remaining_pending: 0,
    };

    while summary.disconnect_reasons.len() < client_count {
        let ev = timeout(TEST_TIMEOUT, server.next_event())
            .await
            .map_err(|_| "server timed out waiting for client event".to_owned())?
            .map_err(|err| format!("server next_event failed: {err}"))?;
        match ev {
            PeerEvent::Connected {
                addr,
                remote_unique_id,
                remote_hail,
            } => {
                addr_to_uid.insert(addr, remote_unique_id);
                summary
                    .connected_hails
                    .insert(remote_unique_id, remote_hail);
            }
            PeerEvent::MessageReceived {
                addr,
                channel,
                payload,
                ..
            } => {
                let uid = *addr_to_uid
                    .get(&addr)
                    .ok_or_else(|| format!("message from unknown peer {addr}"))?;
                if channel == ChannelId::ZERO {
                    summary.received_large.insert(uid, payload);
                } else if channel == ch2 {
                    summary.received_small.insert(uid, payload);
                }
                if summary.received_large.contains_key(&uid)
                    && summary.received_small.contains_key(&uid)
                    && replied.insert(uid)
                {
                    let reply = deterministic_bytes(uid as u64 + 1000, 24 * 1024);
                    server
                        .send_reliable_ordered(addr, ch1, reply)
                        .await
                        .map_err(|err| format!("server reply failed: {err}"))?;
                }
            }
            PeerEvent::Disconnected {
                remote_unique_id: Some(uid),
                reason: DisconnectReason::RemoteGraceful(reason),
                ..
            } => {
                summary.disconnect_reasons.insert(uid, reason);
            }
            PeerEvent::DiscoveryRequest { .. } => {}
            other => return Err(format!("unexpected server event: {other:?}")),
        }
    }

    summary.remaining_active = server.peer().active_connection_count();
    summary.remaining_pending = server.peer().pending_handshake_count();
    Ok(summary)
}

async fn run_one_loopback_client(server_addr: SocketAddr, client_id: usize) -> Result<(), String> {
    let ch1 = ChannelId::new(1).ok_or_else(|| "invalid channel 1".to_owned())?;
    let ch2 = ChannelId::new(2).ok_or_else(|| "invalid channel 2".to_owned())?;
    let uid = 1000 + client_id as i64;
    let cfg =
        PeerConfig::client("loopback-app", uid).map_err(|err| format!("client config: {err}"))?;
    let mut client = LidgrenClient::bind(EPHEMERAL_LOOPBACK, cfg)
        .await
        .map_err(|err| format!("client bind: {err}"))?;

    client
        .send_discovery(server_addr, Bytes::from(format!("probe-{client_id}")))
        .await
        .map_err(|err| format!("send discovery: {err}"))?;
    let disc = timeout(TEST_TIMEOUT, client.next_event())
        .await
        .map_err(|_| "discovery timeout".to_owned())?
        .map_err(|err| format!("discovery event: {err}"))?;
    if disc
        != (PeerEvent::DiscoveryResponse {
            addr: server_addr,
            payload: Bytes::from_static(b"loopback-server-v1"),
        })
    {
        return Err(format!("unexpected discovery response: {disc:?}"));
    }

    let hail = Bytes::from(format!("hail-{client_id}"));
    client
        .connect(server_addr, hail)
        .await
        .map_err(|err| format!("client connect: {err}"))?;
    let connected = timeout(TEST_TIMEOUT, client.next_event())
        .await
        .map_err(|_| "connect timeout".to_owned())?
        .map_err(|err| format!("connect event: {err}"))?;
    if !matches!(
        connected,
        PeerEvent::Connected {
            addr,
            remote_unique_id: 1,
            ref remote_hail,
        } if addr == server_addr && remote_hail.as_ref() == b"srv-welcome"
    ) {
        return Err(format!("unexpected connected event: {connected:?}"));
    }

    let large = deterministic_bytes(uid as u64, 32 * 1024);
    let small = Bytes::from(format!("meta-{client_id}"));
    client
        .send_reliable_ordered(server_addr, ChannelId::ZERO, large)
        .await
        .map_err(|err| format!("send large: {err}"))?;
    client
        .send_reliable_ordered(server_addr, ch2, small)
        .await
        .map_err(|err| format!("send small: {err}"))?;

    let reply_event = timeout(TEST_TIMEOUT, client.next_event())
        .await
        .map_err(|_| "reply timeout".to_owned())?
        .map_err(|err| format!("reply event: {err}"))?;
    let expected_reply = deterministic_bytes(uid as u64 + 1000, 24 * 1024);
    match reply_event {
        PeerEvent::MessageReceived {
            addr,
            channel,
            payload,
            ..
        } if addr == server_addr && channel == ch1 && payload == expected_reply => {}
        other => return Err(format!("unexpected server reply: {other:?}")),
    }

    client
        .flush()
        .await
        .map_err(|err| format!("flush ack: {err}"))?;
    client
        .disconnect(server_addr, format!("client-{client_id}-bye"))
        .await
        .map_err(|err| format!("graceful disconnect: {err}"))?;
    if client.peer().active_connection_count() != 0 {
        return Err("client still reports active connection after disconnect".to_owned());
    }
    Ok(())
}

#[tokio::test]
async fn ten_clients_connect_exchange_large_fragmented_messages_and_gracefully_disconnect() {
    let client_count = 10usize;
    let rate_limit = loopback_rate_limit().unwrap();
    let server_cfg = PeerConfig::server("loopback-app", 1)
        .unwrap()
        .with_local_hail(Bytes::from_static(b"srv-welcome"))
        .unwrap()
        .with_max_connections(32)
        .unwrap()
        .with_max_pending_handshakes(32)
        .unwrap()
        .with_discovery_rate_limit(rate_limit)
        .with_connect_rate_limit(rate_limit)
        .with_global_discovery_response_limit(rate_limit);

    let mut server = LidgrenServer::bind(EPHEMERAL_LOOPBACK, server_cfg)
        .await
        .unwrap();
    server
        .set_discovery_response(Some(Bytes::from_static(b"loopback-server-v1")))
        .unwrap();
    let server_addr = server.local_addr().unwrap();

    let server_task = tokio::spawn(run_ten_client_server(server, client_count));
    let mut client_tasks = Vec::with_capacity(client_count);
    for id in 0..client_count {
        client_tasks.push(tokio::spawn(run_one_loopback_client(server_addr, id)));
    }

    for task in client_tasks {
        task.await.unwrap().unwrap();
    }
    let summary = server_task.await.unwrap().unwrap();

    assert_eq!(summary.connected_hails.len(), client_count);
    assert_eq!(summary.received_large.len(), client_count);
    assert_eq!(summary.received_small.len(), client_count);
    assert_eq!(summary.disconnect_reasons.len(), client_count);
    assert_eq!(summary.remaining_active, 0);
    assert_eq!(summary.remaining_pending, 0);

    for id in 0..client_count {
        let uid = 1000 + id as i64;
        assert_eq!(
            summary.connected_hails.get(&uid),
            Some(&Bytes::from(format!("hail-{id}")))
        );
        assert_eq!(
            summary.received_large.get(&uid),
            Some(&deterministic_bytes(uid as u64, 32 * 1024))
        );
        assert_eq!(
            summary.received_small.get(&uid),
            Some(&Bytes::from(format!("meta-{id}")))
        );
        assert_eq!(
            summary.disconnect_reasons.get(&uid).map(String::as_str),
            Some(format!("client-{id}-bye").as_str())
        );
    }
}

#[tokio::test]
async fn expand_mtu_over_real_loopback_udp_raises_mtu_and_delivers_payload() {
    let srv_expand = ExpandMtuConfig::new(
        ExpandMtuMode::Modern142_143,
        2048,
        Duration::from_millis(50),
        3,
        false,
    )
    .unwrap();
    let cli_expand = ExpandMtuConfig::new(
        ExpandMtuMode::Modern142_143,
        2048,
        Duration::from_millis(50),
        3,
        true,
    )
    .unwrap();

    let mut server = LidgrenServer::bind(
        EPHEMERAL_LOOPBACK,
        PeerConfig::server("mtu-udp", 1)
            .unwrap()
            .with_expand_mtu(srv_expand)
            .unwrap(),
    )
    .await
    .unwrap();
    let server_addr = server.local_addr().unwrap();

    let mut client = LidgrenClient::bind(
        EPHEMERAL_LOOPBACK,
        PeerConfig::client("mtu-udp", 2)
            .unwrap()
            .with_expand_mtu(cli_expand)
            .unwrap(),
    )
    .await
    .unwrap();

    let payload = deterministic_bytes(900, 1800);
    let expected = payload.clone();
    let server_task = tokio::spawn(async move {
        let mut saw_expanded = false;
        let mut got_payload = None;
        while got_payload.is_none() {
            match timeout(TEST_TIMEOUT, server.next_event())
                .await
                .unwrap()
                .unwrap()
            {
                PeerEvent::MtuExpanded {
                    old_mtu: DEFAULT_MTU,
                    new_mtu: 2048,
                    ..
                } => saw_expanded = true,
                PeerEvent::MessageReceived { payload, .. } => got_payload = Some(payload),
                _ => {}
            }
        }
        assert!(saw_expanded);
        assert_eq!(got_payload, Some(expected));
    });

    client.connect(server_addr, Bytes::new()).await.unwrap();
    let mut cli_expanded = false;
    while !cli_expanded {
        if let PeerEvent::MtuExpanded {
            old_mtu: DEFAULT_MTU,
            new_mtu: 2048,
            ..
        } = timeout(TEST_TIMEOUT, client.next_event())
            .await
            .unwrap()
            .unwrap()
        {
            cli_expanded = true;
        }
    }
    client
        .send_reliable_ordered(server_addr, ChannelId::ZERO, payload)
        .await
        .unwrap();
    server_task.await.unwrap();
}

#[tokio::test]
async fn next_event_is_cancel_safe_under_tokio_timeout() {
    let mut server = LidgrenServer::bind(
        EPHEMERAL_LOOPBACK,
        PeerConfig::server("cancel-app", 1).unwrap(),
    )
    .await
    .unwrap();
    let server_addr = server.local_addr().unwrap();
    let mut client = LidgrenClient::bind(
        EPHEMERAL_LOOPBACK,
        PeerConfig::client("cancel-app", 2).unwrap(),
    )
    .await
    .unwrap();

    client.connect(server_addr, Bytes::new()).await.unwrap();
    let server_task = tokio::spawn(async move {
        let mut received = Vec::new();
        while received.len() < 2 {
            if let Ok(res) = timeout(Duration::from_millis(10), server.next_event()).await
                && let PeerEvent::MessageReceived { payload, .. } = res.unwrap()
            {
                received.push(payload);
            }
        }
        received
    });

    assert!(matches!(
        timeout(TEST_TIMEOUT, client.next_event())
            .await
            .unwrap()
            .unwrap(),
        PeerEvent::Connected { .. }
    ));
    tokio::time::sleep(Duration::from_millis(35)).await;
    client
        .send_reliable_ordered(server_addr, ChannelId::ZERO, Bytes::from_static(b"first"))
        .await
        .unwrap();
    client
        .send_reliable_ordered(server_addr, ChannelId::ZERO, Bytes::from_static(b"second"))
        .await
        .unwrap();

    let received = timeout(TEST_TIMEOUT, server_task).await.unwrap().unwrap();
    assert_eq!(
        received,
        vec![Bytes::from_static(b"first"), Bytes::from_static(b"second")]
    );
}

#[tokio::test]
async fn server_absorbs_malformed_and_oversized_raw_udp_without_disrupting_client() {
    let mut server = LidgrenServer::bind(
        EPHEMERAL_LOOPBACK,
        PeerConfig::server("resilience-app", 1).unwrap(),
    )
    .await
    .unwrap();
    let server_addr = server.local_addr().unwrap();
    let mut client = LidgrenClient::bind(
        EPHEMERAL_LOOPBACK,
        PeerConfig::client("resilience-app", 2).unwrap(),
    )
    .await
    .unwrap();
    let raw_attacker = UdpSocket::bind(EPHEMERAL_LOOPBACK).await.unwrap();

    let server_task = tokio::spawn(async move {
        let mut received = None;
        while received.is_none() {
            if let PeerEvent::MessageReceived { payload, .. } =
                timeout(TEST_TIMEOUT, server.next_event())
                    .await
                    .unwrap()
                    .unwrap()
            {
                received = Some(payload);
            }
        }
        (received.unwrap(), server.peer().stats())
    });

    let _ = raw_attacker.send_to(&[], server_addr).await;
    let _ = raw_attacker.send_to(&[131, 0], server_addr).await;
    let _ = raw_attacker
        .send_to(&vec![0xFFu8; DEFAULT_MTU + 128], server_addr)
        .await;

    client.connect(server_addr, Bytes::new()).await.unwrap();
    assert!(matches!(
        timeout(TEST_TIMEOUT, client.next_event())
            .await
            .unwrap()
            .unwrap(),
        PeerEvent::Connected { .. }
    ));
    client
        .send_reliable_ordered(server_addr, ChannelId::ZERO, Bytes::from_static(b"alive"))
        .await
        .unwrap();

    let (payload, stats) = timeout(TEST_TIMEOUT, server_task).await.unwrap().unwrap();
    assert_eq!(payload, Bytes::from_static(b"alive"));
    assert!(stats.malformed_datagrams >= 3);
}

#[tokio::test]
async fn adapter_enforces_role_mismatch_and_graceful_shutdown() {
    let err = LidgrenServer::bind(
        EPHEMERAL_LOOPBACK,
        PeerConfig::client("role-app", 1).unwrap(),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        UdpError::RoleMismatch {
            expected: PeerRole::Server,
            actual: PeerRole::Client
        }
    ));

    let err = LidgrenClient::bind(
        EPHEMERAL_LOOPBACK,
        PeerConfig::server("role-app", 1).unwrap(),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        UdpError::RoleMismatch {
            expected: PeerRole::Client,
            actual: PeerRole::Server
        }
    ));

    let mut server = LidgrenServer::bind(
        EPHEMERAL_LOOPBACK,
        PeerConfig::server("shutdown-app", 1)
            .unwrap()
            .with_connect_rate_limit(loopback_rate_limit().unwrap()),
    )
    .await
    .unwrap();
    let server_addr = server.local_addr().unwrap();

    let mut c1 = LidgrenClient::bind(
        EPHEMERAL_LOOPBACK,
        PeerConfig::client("shutdown-app", 10).unwrap(),
    )
    .await
    .unwrap();
    let mut c2 = LidgrenClient::bind(
        EPHEMERAL_LOOPBACK,
        PeerConfig::client("shutdown-app", 20).unwrap(),
    )
    .await
    .unwrap();

    let c1_task = tokio::spawn(async move {
        c1.connect(server_addr, Bytes::new()).await.unwrap();
        assert!(matches!(
            timeout(TEST_TIMEOUT, c1.next_event())
                .await
                .unwrap()
                .unwrap(),
            PeerEvent::Connected { .. }
        ));
        timeout(TEST_TIMEOUT, c1.next_event())
            .await
            .unwrap()
            .unwrap()
    });
    let c2_task = tokio::spawn(async move {
        c2.connect(server_addr, Bytes::new()).await.unwrap();
        assert!(matches!(
            timeout(TEST_TIMEOUT, c2.next_event())
                .await
                .unwrap()
                .unwrap(),
            PeerEvent::Connected { .. }
        ));
        timeout(TEST_TIMEOUT, c2.next_event())
            .await
            .unwrap()
            .unwrap()
    });

    let mut connected_count = 0usize;
    while connected_count < 2 {
        if matches!(
            timeout(TEST_TIMEOUT, server.next_event())
                .await
                .unwrap()
                .unwrap(),
            PeerEvent::Connected { .. }
        ) {
            connected_count += 1;
        }
    }

    server.shutdown("maintenance").await.unwrap();
    assert_eq!(server.peer().active_connection_count(), 0);

    for ev in [c1_task.await.unwrap(), c2_task.await.unwrap()] {
        assert!(matches!(
            ev,
            PeerEvent::Disconnected {
                reason: DisconnectReason::RemoteGraceful(ref r),
                ..
            } if r == "maintenance"
        ));
    }
}

#[tokio::test]
async fn from_socket_explicit_discovery_bit_len_try_next_event_and_atomic_shutdown() {
    let srv_sock = UdpSocket::bind(EPHEMERAL_LOOPBACK).await.unwrap();
    let cli_sock = UdpSocket::bind(EPHEMERAL_LOOPBACK).await.unwrap();
    let mut server =
        LidgrenServer::from_socket(srv_sock, PeerConfig::server("extra-app", 1).unwrap()).unwrap();
    let mut client =
        LidgrenClient::from_socket(cli_sock, PeerConfig::client("extra-app", 2).unwrap()).unwrap();
    let server_addr = server.local_addr().unwrap();

    // Explicit discovery response (without set_discovery_response).
    client
        .send_discovery(server_addr, Bytes::from_static(b"hi"))
        .await
        .unwrap();
    let req = timeout(TEST_TIMEOUT, server.next_event())
        .await
        .unwrap()
        .unwrap();
    let cli_addr = match req {
        PeerEvent::DiscoveryRequest { addr, payload } => {
            assert_eq!(payload, Bytes::from_static(b"hi"));
            addr
        }
        other => panic!("expected DiscoveryRequest, got {other:?}"),
    };
    assert!(
        server
            .send_discovery_response(cli_addr, Bytes::from_static(b"explicit-reply"))
            .await
            .unwrap()
    );
    assert_eq!(
        timeout(TEST_TIMEOUT, client.next_event())
            .await
            .unwrap()
            .unwrap(),
        PeerEvent::DiscoveryResponse {
            addr: server_addr,
            payload: Bytes::from_static(b"explicit-reply"),
        }
    );

    // Connect and exchange a non-byte-aligned 13-bit message.
    client.connect(server_addr, Bytes::new()).await.unwrap();
    let srv_task = tokio::spawn(async move {
        let mut got = None;
        while got.is_none() {
            if let PeerEvent::MessageReceived {
                bit_len, payload, ..
            } = timeout(TEST_TIMEOUT, server.next_event())
                .await
                .unwrap()
                .unwrap()
            {
                got = Some((bit_len, payload));
            }
        }
        (server, got.unwrap())
    });

    assert!(matches!(
        timeout(TEST_TIMEOUT, client.next_event())
            .await
            .unwrap()
            .unwrap(),
        PeerEvent::Connected { .. }
    ));
    client
        .send_reliable_ordered_with_bit_len(
            server_addr,
            ChannelId::ZERO,
            Bytes::from_static(&[0xAB, 0x1F]),
            13,
        )
        .await
        .unwrap();

    let (mut server, (bit_len, payload)) = timeout(TEST_TIMEOUT, srv_task).await.unwrap().unwrap();
    assert_eq!(bit_len, 13);
    assert_eq!(payload, Bytes::from_static(&[0xAB, 0x1F]));
    assert!(server.try_next_event().is_none());

    // Atomic shutdown validation: oversized reason leaves active connection intact.
    let err = server.shutdown("x".repeat(2000)).await.unwrap_err();
    assert!(matches!(
        err,
        UdpError::Peer(PeerError::DisconnectReasonTooLong { .. })
    ));
    assert_eq!(server.peer().active_connection_count(), 1);

    // Pending client handshake is also closed cleanly by shutdown().
    let mut pending_client = LidgrenClient::bind(
        EPHEMERAL_LOOPBACK,
        PeerConfig::client("extra-app", 99).unwrap(),
    )
    .await
    .unwrap();
    pending_client
        .connect(server_addr, Bytes::new())
        .await
        .unwrap();
    assert_eq!(pending_client.peer().pending_handshake_count(), 1);
    pending_client.shutdown("cancelled").await.unwrap();
    assert_eq!(pending_client.peer().pending_handshake_count(), 0);
    assert!(matches!(
        pending_client.try_next_event(),
        Some(PeerEvent::Disconnected {
            reason: DisconnectReason::LocalGraceful(ref r),
            ..
        }) if r == "cancelled"
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_batch_flush_and_flood_yield_preserve_select_timer_fairness()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut server = LidgrenServer::bind(
        EPHEMERAL_LOOPBACK,
        PeerConfig::server("batch-app", 1)?.with_connect_rate_limit(loopback_rate_limit()?),
    )
    .await?;
    let server_addr = server.local_addr()?;

    let mut client =
        LidgrenClient::bind(EPHEMERAL_LOOPBACK, PeerConfig::client("batch-app", 2)?).await?;
    client.connect(server_addr, Bytes::new()).await?;

    let client_task = tokio::spawn(async move {
        let mut connected = false;
        let mut received = Vec::new();
        while received.len() < 4 {
            match timeout(TEST_TIMEOUT, client.next_event()).await?? {
                PeerEvent::Connected { .. } => connected = true,
                PeerEvent::MessageReceived { payload, .. } => received.push(payload),
                _ => {}
            }
        }
        assert!(connected);
        Ok::<Vec<Bytes>, Box<dyn std::error::Error + Send + Sync>>(received)
    });

    let client_addr = loop {
        if let PeerEvent::Connected { addr, .. } =
            timeout(TEST_TIMEOUT, server.next_event()).await??
        {
            break addr;
        }
    };

    // Enqueue 4 payloads into a single flush so Lidgren packs them without per-message poll().
    for i in 0..4u8 {
        server.queue_reliable_ordered(client_addr, ChannelId::ZERO, Bytes::from(vec![i; 32]))?;
    }
    server.flush().await?;

    let received = timeout(TEST_TIMEOUT, client_task).await???;
    assert_eq!(received.len(), 4);
    for (i, payload) in received.iter().enumerate() {
        let expected = u8::try_from(i)?;
        assert_eq!(payload.as_ref(), vec![expected; 32].as_slice());
    }

    // Flood the server socket with continuous malformed datagrams while verifying a biased select
    // tick timer still fires promptly without starvation.
    let attacker = UdpSocket::bind(EPHEMERAL_LOOPBACK).await?;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flood = std::sync::Arc::clone(&stop);
    let flood_task = tokio::spawn(async move {
        let garbage = [0xFFu8; 3]; // truncated (< 5-byte frame header)
        let mut sent = 0usize;
        while !stop_flood.load(std::sync::atomic::Ordering::Relaxed) && sent < 4_000 {
            let _ = attacker.send_to(&garbage, server_addr).await;
            sent += 1;
        }
    });

    let mut tick_timer = tokio::time::interval(Duration::from_millis(10));
    let mut ticks = 0usize;
    timeout(Duration::from_secs(2), async {
        while ticks < 5 {
            tokio::select! {
                biased;
                _ = tick_timer.tick() => {
                    ticks += 1;
                }
                ev = server.next_event() => {
                    let _ = ev?;
                }
            }
        }
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = flood_task.await;
    assert!(ticks >= 5);
    assert!(server.peer().stats().malformed_datagrams > 0);
    server.shutdown("done").await?;
    Ok(())
}
