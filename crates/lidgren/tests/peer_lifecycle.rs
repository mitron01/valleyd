//! Full Sans-I/O client<->server lifecycle, lossy network simulation, provisional `ExpandMTU`,
//! FR-01.7 transport security, and fuzz tests for `LidgrenPeer` (`M1.4`).

mod common;

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use common::{Direction, LinkProfile, LossyNetwork};
use lidgren::{
    ChannelId, ConfigError, ConnectMessage, ConnectionStatus, ControlCodecConfig, ControlMessage,
    DEFAULT_MTU, DatagramConfig, DisconnectReason, ExpandMtuConfig, ExpandMtuMode,
    ExpandMtuSuccessMessage, FragmentHeader, FragmentReassemblyConfig, Frame, LidgrenPeer,
    NetMessageType, PeerConfig, PeerError, PeerEvent, PeerRole, RateLimitConfig, ReliableError,
    ReliableOrderedConfig, encode_control_frame,
};
use proptest::prelude::*;

const SERVER_ADDR: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 24642));
const CLIENT_ADDR: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40001));

fn client_addr(last_octet: u8, port: u16) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, last_octet), port))
}

fn deterministic_bytes(seed: u64, len: usize) -> Bytes {
    let mut state = seed ^ 0xA076_1D64_78BD_642F;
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

fn received_messages(events: &[PeerEvent]) -> Vec<(ChannelId, Bytes)> {
    events
        .iter()
        .filter_map(|e| match e {
            PeerEvent::MessageReceived {
                channel, payload, ..
            } => Some((*channel, payload.clone())),
            _ => None,
        })
        .collect()
}

fn build_server_client() -> Result<(LidgrenPeer, LidgrenPeer), ConfigError> {
    let server_cfg =
        PeerConfig::server("test-app", 1001)?.with_local_hail(Bytes::from_static(b"srv-hail"))?;
    let client_cfg = PeerConfig::client("test-app", 2002)?;
    Ok((LidgrenPeer::new(server_cfg)?, LidgrenPeer::new(client_cfg)?))
}

fn complete_lossless_handshake(
    server: &mut LidgrenPeer,
    client: &mut LidgrenPeer,
    c_addr: SocketAddr,
    t: Duration,
    hail: Bytes,
) -> Result<(), PeerError> {
    client.connect(t, SERVER_ADDR, hail)?;
    for d in client.poll(t).datagrams {
        server.handle_datagram(t, c_addr, d.payload);
    }
    for d in server.poll(t).datagrams {
        client.handle_datagram(t, SERVER_ADDR, d.payload);
    }
    for d in client.poll(t).datagrams {
        server.handle_datagram(t, c_addr, d.payload);
    }
    let _ = server.poll(t);
    Ok(())
}

struct SimHarness {
    client: LidgrenPeer,
    server: LidgrenPeer,
    net: LossyNetwork,
    now: Duration,
    max_path_mtu: Option<usize>,
    client_events: Vec<PeerEvent>,
    server_events: Vec<PeerEvent>,
    datagrams_client_to_server: usize,
    datagrams_server_to_client: usize,
}

impl SimHarness {
    fn new(client: LidgrenPeer, server: LidgrenPeer, net: LossyNetwork) -> Self {
        Self {
            client,
            server,
            net,
            now: Duration::ZERO,
            max_path_mtu: None,
            client_events: Vec::new(),
            server_events: Vec::new(),
            datagrams_client_to_server: 0,
            datagrams_server_to_client: 0,
        }
    }

    fn with_path_mtu(mut self, path_mtu: usize) -> Self {
        self.max_path_mtu = Some(path_mtu);
        self
    }

    fn poll_both(&mut self) {
        let client_out = self.client.poll(self.now);
        self.client_events.extend(client_out.events);
        for dgram in client_out.datagrams {
            assert_eq!(dgram.addr, SERVER_ADDR);
            self.datagrams_client_to_server += 1;
            if self
                .max_path_mtu
                .is_none_or(|limit| dgram.payload.len() <= limit)
            {
                self.net.send(Direction::AtoB, self.now, dgram.payload);
            }
        }

        let server_out = self.server.poll(self.now);
        self.server_events.extend(server_out.events);
        for dgram in server_out.datagrams {
            assert_eq!(dgram.addr, CLIENT_ADDR);
            self.datagrams_server_to_client += 1;
            if self
                .max_path_mtu
                .is_none_or(|limit| dgram.payload.len() <= limit)
            {
                self.net.send(Direction::BtoA, self.now, dgram.payload);
            }
        }
    }

    fn run_until(&mut self, max_time: Duration, mut stop: impl FnMut(&Self) -> bool) {
        self.poll_both();
        while !stop(self) {
            let next_event = [
                self.net.next_delivery_time(),
                self.client.next_deadline(),
                self.server.next_deadline(),
            ]
            .into_iter()
            .flatten()
            .min();

            let Some(next_at) = next_event else {
                break;
            };
            let target = next_at.max(self.now);
            if target > max_time {
                break;
            }
            self.now = target;

            for delivered in self.net.deliver_due(self.now) {
                match delivered.direction {
                    Direction::AtoB => {
                        self.server
                            .handle_datagram(self.now, CLIENT_ADDR, delivered.payload);
                    }
                    Direction::BtoA => {
                        self.client
                            .handle_datagram(self.now, SERVER_ADDR, delivered.payload);
                    }
                }
            }
            self.poll_both();
        }
    }

    fn run_discovery(&mut self, probe: &'static [u8]) -> bool {
        for attempt in 0..8u64 {
            if self
                .client
                .send_discovery(SERVER_ADDR, Bytes::from_static(probe))
                .is_err()
            {
                return false;
            }
            let deadline = self.now + Duration::from_millis(120 * (attempt + 1));
            self.run_until(deadline, |s| {
                s.client_events
                    .iter()
                    .any(|e| matches!(e, PeerEvent::DiscoveryResponse { .. }))
            });
            if self
                .client_events
                .iter()
                .any(|e| matches!(e, PeerEvent::DiscoveryResponse { .. }))
            {
                return true;
            }
        }
        false
    }
}

// ---------------------------------------------------------------------------
// 1. Discovery, 3-way handshake, fragmented transfer, ACK batching, Ping/Pong, Disconnect
// ---------------------------------------------------------------------------

#[test]
fn discovery_and_handshake_succeed_over_harsh_lossy_network() {
    let (mut server, client) = build_server_client().unwrap();
    assert_eq!(server.next_deadline(), None);
    assert_eq!(client.next_deadline(), None);
    server
        .set_discovery_response(Some(Bytes::from_static(b"opaque-discovery-info")))
        .unwrap();

    let net = LossyNetwork::symmetric(0xDEAD_BEEF_1401, LinkProfile::harsh_20pct_loss());
    let mut sim = SimHarness::new(client, server, net);

    assert!(sim.run_discovery(b"probe"));
    assert!(sim.client_events.iter().any(|e| matches!(
        e,
        PeerEvent::DiscoveryResponse { addr, payload }
            if *addr == SERVER_ADDR && payload.as_ref() == b"opaque-discovery-info"
    )));
    assert!(sim.server_events.iter().any(|e| matches!(
        e,
        PeerEvent::DiscoveryRequest { addr, payload }
            if *addr == CLIENT_ADDR && payload.as_ref() == b"probe"
    )));

    sim.client
        .connect(sim.now, SERVER_ADDR, Bytes::from_static(b"cli-hail"))
        .unwrap();
    let hs_limit = sim.now + Duration::from_secs(5);
    sim.run_until(hs_limit, |s| {
        s.client.active_connection_count() == 1 && s.server.active_connection_count() == 1
    });

    assert_eq!(sim.client.active_connection_count(), 1);
    assert_eq!(sim.server.active_connection_count(), 1);
    assert_eq!(sim.server.pending_handshake_count(), 0);
    assert_eq!(sim.server.connected_addrs(), vec![CLIENT_ADDR]);
    assert!(sim.client_events.iter().any(|e| matches!(
        e,
        PeerEvent::Connected { addr, remote_unique_id, remote_hail }
            if *addr == SERVER_ADDR && *remote_unique_id == 1001 && remote_hail.as_ref() == b"srv-hail"
    )));
    assert!(sim.server_events.iter().any(|e| matches!(
        e,
        PeerEvent::Connected { addr, remote_unique_id, remote_hail }
            if *addr == CLIENT_ADDR && *remote_unique_id == 2002 && remote_hail.as_ref() == b"cli-hail"
    )));
}

#[test]
fn bidirectional_fragmented_transfer_heartbeat_and_graceful_disconnect_over_lossy_link() {
    let (server, client) = build_server_client().unwrap();
    let net = LossyNetwork::symmetric(0xDEAD_BEEF_1402, LinkProfile::harsh_20pct_loss());
    let mut sim = SimHarness::new(client, server, net);

    sim.client
        .connect(sim.now, SERVER_ADDR, Bytes::new())
        .unwrap();
    sim.run_until(Duration::from_secs(5), |s| {
        s.client.active_connection_count() == 1 && s.server.active_connection_count() == 1
    });

    let ch0 = ChannelId::ZERO;
    let ch3 = ChannelId::new(3).unwrap();
    let big_c2s = deterministic_bytes(11, 20_000);
    let small_c2s = deterministic_bytes(12, 300);
    let big_s2c = deterministic_bytes(21, 16_500);

    sim.client
        .send_reliable_ordered(SERVER_ADDR, ch0, big_c2s.clone())
        .unwrap();
    sim.client
        .send_reliable_ordered(SERVER_ADDR, ch3, small_c2s.clone())
        .unwrap();
    sim.server
        .send_reliable_ordered(CLIENT_ADDR, ch0, big_s2c.clone())
        .unwrap();

    let xfer_limit = sim.now + Duration::from_secs(20);
    sim.run_until(xfer_limit, |s| {
        let srv_msgs = s
            .server_events
            .iter()
            .filter(|e| matches!(e, PeerEvent::MessageReceived { .. }))
            .count();
        let cli_msgs = s
            .client_events
            .iter()
            .filter(|e| matches!(e, PeerEvent::MessageReceived { .. }))
            .count();
        let has_rtt = s
            .client
            .connection_info(SERVER_ADDR)
            .and_then(|i| i.average_rtt)
            .is_some()
            && s.server
                .connection_info(CLIENT_ADDR)
                .and_then(|i| i.average_rtt)
                .is_some();
        srv_msgs == 2 && cli_msgs == 1 && has_rtt
    });

    let server_msgs = received_messages(&sim.server_events);
    assert!(server_msgs.contains(&(ch0, big_c2s)));
    assert!(server_msgs.contains(&(ch3, small_c2s)));
    assert_eq!(received_messages(&sim.client_events), vec![(ch0, big_s2c)]);

    let cli_info = sim.client.connection_info(SERVER_ADDR).unwrap();
    let srv_info = sim.server.connection_info(CLIENT_ADDR).unwrap();
    assert_eq!(cli_info.status, ConnectionStatus::Connected);
    assert_eq!(cli_info.active_fragment_groups, 0);
    assert_eq!(srv_info.buffered_fragment_bytes, 0);
    assert!(cli_info.last_rtt.unwrap() >= Duration::from_millis(20));
    assert!(sim.net.stats().dropped > 0);
    assert!(sim.net.stats().duplicated > 0);
    assert!(sim.net.stats().reordered > 0);

    sim.client
        .disconnect(SERVER_ADDR, "session complete")
        .unwrap();
    let disc_out = sim.client.poll(sim.now);
    assert!(disc_out.events.iter().any(|e| matches!(
        e,
        PeerEvent::Disconnected {
            reason: DisconnectReason::LocalGraceful(r),
            ..
        } if r == "session complete"
    )));
    for dgram in disc_out.datagrams {
        sim.server.handle_datagram(
            sim.now + Duration::from_millis(10),
            CLIENT_ADDR,
            dgram.payload,
        );
    }
    let srv_disc = sim.server.poll(sim.now + Duration::from_millis(10));
    assert_eq!(sim.server.active_connection_count(), 0);
    assert!(srv_disc.events.iter().any(|e| matches!(
        e,
        PeerEvent::Disconnected {
            addr,
            remote_unique_id: Some(2002),
            reason: DisconnectReason::RemoteGraceful(r),
        } if *addr == CLIENT_ADDR && r == "session complete"
    )));
}

#[test]
fn handshake_recovers_when_connect_response_or_established_is_dropped_and_handles_duplicates() {
    let (mut server, mut client) = build_server_client().unwrap();
    let mut now = Duration::ZERO;

    client.connect(now, SERVER_ADDR, Bytes::new()).unwrap();
    let first_connect = client.poll(now).datagrams;
    assert_eq!(first_connect.len(), 1);
    assert_eq!(client.next_deadline(), Some(Duration::from_millis(500)));

    now += Duration::from_millis(500);
    let second_connect = client.poll(now).datagrams;
    assert_eq!(second_connect.len(), 1);

    server.handle_datagram(now, CLIENT_ADDR, second_connect[0].payload.clone());
    server.handle_datagram(now, CLIENT_ADDR, second_connect[0].payload.clone());
    assert_eq!(server.pending_handshake_count(), 1);
    let first_resp = server.poll(now).datagrams;
    assert!(!first_resp.is_empty());

    client.handle_datagram(now, SERVER_ADDR, first_resp[0].payload.clone());
    let cli_after_resp = client.poll(now);
    assert_eq!(client.active_connection_count(), 1);
    assert_eq!(
        cli_after_resp
            .events
            .iter()
            .filter(|e| matches!(e, PeerEvent::Connected { .. }))
            .count(),
        1
    );
    assert_eq!(cli_after_resp.datagrams.len(), 1);

    // Drop ConnectionEstablished -> server retries ConnectResponse after 500ms.
    now += Duration::from_millis(500);
    let retried_resp = server.poll(now).datagrams;
    assert_eq!(retried_resp.len(), 1);
    assert_eq!(server.pending_handshake_count(), 1);

    // Client already Connected: duplicate ConnectResponse resends ConnectionEstablished without re-emitting Connected.
    client.handle_datagram(now, SERVER_ADDR, retried_resp[0].payload.clone());
    let cli_dup_resp = client.poll(now);
    assert!(cli_dup_resp.events.is_empty());
    assert_eq!(cli_dup_resp.datagrams.len(), 1);

    server.handle_datagram(now, CLIENT_ADDR, cli_dup_resp.datagrams[0].payload.clone());
    server.handle_datagram(now, CLIENT_ADDR, cli_dup_resp.datagrams[0].payload.clone());
    let srv_after_est = server.poll(now);
    assert_eq!(server.active_connection_count(), 1);
    assert_eq!(server.pending_handshake_count(), 0);
    assert_eq!(
        srv_after_est
            .events
            .iter()
            .filter(|e| matches!(e, PeerEvent::Connected { .. }))
            .count(),
        1
    );
}

#[test]
fn client_handshake_times_out_cleanly_when_server_is_unreachable() {
    let client_cfg = PeerConfig::client("timeout-app", 77)
        .unwrap()
        .with_handshake_timings(Duration::from_millis(200), Duration::from_millis(700), 3)
        .unwrap();
    let mut client = LidgrenPeer::new(client_cfg).unwrap();

    client
        .connect(Duration::ZERO, SERVER_ADDR, Bytes::new())
        .unwrap();
    assert_eq!(client.poll(Duration::ZERO).datagrams.len(), 1);
    assert_eq!(client.poll(Duration::from_millis(200)).datagrams.len(), 1);
    assert_eq!(client.poll(Duration::from_millis(400)).datagrams.len(), 1);
    // Attempts exhausted (3/3), waiting until handshake_timeout at 700ms.
    assert_eq!(client.next_deadline(), Some(Duration::from_millis(700)));

    let out = client.poll(Duration::from_millis(700));
    assert_eq!(client.pending_handshake_count(), 0);
    assert_eq!(client.active_connection_count(), 0);
    assert_eq!(client.next_deadline(), None);
    assert_eq!(client.stats().handshake_timeouts, 1);
    assert!(out.events.iter().any(|e| matches!(
        e,
        PeerEvent::Disconnected {
            addr,
            remote_unique_id: None,
            reason: DisconnectReason::HandshakeTimedOut,
        } if *addr == SERVER_ADDR
    )));
}

#[test]
fn cross_channel_ack_batching_combines_multiple_channels_into_one_ack_frame() {
    let (mut server, mut client) = build_server_client().unwrap();
    let t = Duration::ZERO;
    complete_lossless_handshake(&mut server, &mut client, CLIENT_ADDR, t, Bytes::new()).unwrap();

    for ch in [0u8, 1, 5] {
        client
            .send_reliable_ordered(
                SERVER_ADDR,
                ChannelId::new(ch).unwrap(),
                Bytes::from(vec![ch; 10]),
            )
            .unwrap();
    }
    let burst = client.poll(t).datagrams;
    assert!(!burst.is_empty());
    for dgram in burst {
        server.handle_datagram(t + Duration::from_millis(5), CLIENT_ADDR, dgram.payload);
    }

    let srv_out = server.poll(t + Duration::from_millis(5));
    assert_eq!(srv_out.datagrams.len(), 1);
    let decoded_frames = DatagramConfig::default()
        .decode_datagram(srv_out.datagrams[0].payload.clone())
        .unwrap();
    let ack_frames: Vec<&Frame> = decoded_frames
        .iter()
        .filter(|f| f.header.message_type == NetMessageType::Acknowledge)
        .collect();
    assert_eq!(ack_frames.len(), 1);
    let entries = lidgren::decode_ack_frame(ack_frames[0]).unwrap();
    assert_eq!(entries.len(), 3);
    for ch in [0u8, 1, 5] {
        assert!(
            entries
                .iter()
                .any(|e| e.channel
                    == NetMessageType::UserReliableOrdered(ChannelId::new(ch).unwrap()))
        );
    }
}

#[test]
fn fragmented_send_backpressure_is_atomic_without_partial_chunks() {
    let tight_reliable = ReliableOrderedConfig::default()
        .with_window_size(2)
        .unwrap()
        .with_max_pending_queue(2);
    let client_cfg = PeerConfig::client("bp-app", 2)
        .unwrap()
        .with_reliable_ordered(tight_reliable);
    let server_cfg = PeerConfig::server("bp-app", 1).unwrap();

    let mut server = LidgrenPeer::new(server_cfg).unwrap();
    let mut client = LidgrenPeer::new(client_cfg).unwrap();
    let t = Duration::ZERO;
    complete_lossless_handshake(&mut server, &mut client, CLIENT_ADDR, t, Bytes::new()).unwrap();

    // Capacity is 2 window + 2 pending = 4 chunks; a 10_000-byte payload needs 9 chunks -> atomic reject!
    let too_many_chunks = deterministic_bytes(5, 10_000);
    assert!(matches!(
        client.send_reliable_ordered(SERVER_ADDR, ChannelId::ZERO, too_many_chunks),
        Err(PeerError::Reliable(ReliableError::SendQueueFull {
            capacity: 2
        }))
    ));
    // Verify zero partial chunks were enqueued on client.
    let out = client.poll(t);
    assert!(out.datagrams.is_empty());

    // Smaller 3_000-byte payload (3 chunks <= 4 capacity) still succeeds cleanly.
    client
        .send_reliable_ordered(SERVER_ADDR, ChannelId::ZERO, deterministic_bytes(6, 3_000))
        .unwrap();
    assert!(!client.poll(t).datagrams.is_empty());
}

#[test]
fn ping_pong_calculates_rtt_and_connection_times_out_on_silence() {
    let server_cfg = PeerConfig::server("hb-app", 1)
        .unwrap()
        .with_heartbeat(Duration::from_secs(1), Duration::from_secs(4))
        .unwrap();
    let client_cfg = PeerConfig::client("hb-app", 2)
        .unwrap()
        .with_heartbeat(Duration::from_secs(1), Duration::from_secs(4))
        .unwrap();

    let net = LossyNetwork::symmetric(42, LinkProfile::lossless(Duration::from_millis(25)));
    let mut sim = SimHarness::new(
        LidgrenPeer::new(client_cfg).unwrap(),
        LidgrenPeer::new(server_cfg).unwrap(),
        net,
    );

    sim.client
        .connect(sim.now, SERVER_ADDR, Bytes::new())
        .unwrap();
    sim.run_until(Duration::from_secs(2), |s| {
        s.client
            .connection_info(SERVER_ADDR)
            .and_then(|i| i.last_rtt)
            .is_some()
    });

    let cli_info = sim.client.connection_info(SERVER_ADDR).unwrap();
    assert_eq!(cli_info.last_rtt, Some(Duration::from_millis(50)));
    assert_eq!(cli_info.average_rtt, Some(Duration::from_millis(50)));

    let silent_time = sim.now + Duration::from_secs(5);
    let srv_out = sim.server.poll(silent_time);
    assert_eq!(sim.server.active_connection_count(), 0);
    assert_eq!(sim.server.stats().connection_timeouts, 1);
    assert!(srv_out.events.iter().any(|e| matches!(
        e,
        PeerEvent::Disconnected {
            addr,
            reason: DisconnectReason::TimedOut,
            ..
        } if *addr == CLIENT_ADDR
    )));
}

#[test]
fn reliable_max_retransmits_disconnects_only_offending_connection() {
    let reliable = ReliableOrderedConfig::default()
        .with_resend_delays(Duration::from_millis(50), Duration::from_millis(50))
        .unwrap()
        .with_backoff_multiplier(1)
        .unwrap()
        .with_max_retransmits(Some(2));
    let server_cfg = PeerConfig::server("retx-app", 1)
        .unwrap()
        .with_reliable_ordered(reliable);

    let mut server = LidgrenPeer::new(server_cfg).unwrap();
    let mut client1 = LidgrenPeer::new(PeerConfig::client("retx-app", 2).unwrap()).unwrap();
    let mut client2 = LidgrenPeer::new(PeerConfig::client("retx-app", 3).unwrap()).unwrap();

    let addr1 = client_addr(1, 5001);
    let addr2 = client_addr(2, 5002);
    let t = Duration::ZERO;
    complete_lossless_handshake(&mut server, &mut client1, addr1, t, Bytes::new()).unwrap();
    complete_lossless_handshake(&mut server, &mut client2, addr2, t, Bytes::new()).unwrap();
    assert_eq!(server.active_connection_count(), 2);

    server
        .send_reliable_ordered(addr1, ChannelId::ZERO, Bytes::from_static(b"lost"))
        .unwrap();
    let _ = server.poll(t);
    let _ = server.poll(t + Duration::from_millis(50));
    let _ = server.poll(t + Duration::from_millis(100));
    let out = server.poll(t + Duration::from_millis(150));

    assert!(out.events.iter().any(|e| matches!(
        e,
        PeerEvent::Disconnected {
            addr,
            reason: DisconnectReason::MaxRetransmitsExceeded {
                channel,
                retransmits: 2,
                ..
            },
            ..
        } if *addr == addr1 && *channel == ChannelId::ZERO
    )));
    assert_eq!(server.active_connection_count(), 1);
    assert!(server.connection_info(addr2).is_some());
    assert_eq!(server.stats().reliable_retransmits, 2);
}

// ---------------------------------------------------------------------------
// 2. Provisional ExpandMTU tests (140/141, 142/143, path MTU convergence, Disabled, spoof)
// ---------------------------------------------------------------------------

#[test]
fn provisional_expand_mtu_works_for_both_wire_id_pairs_and_applies_to_fragmentation() {
    for mode in [ExpandMtuMode::Legacy140_141, ExpandMtuMode::Modern142_143] {
        let expand_server =
            ExpandMtuConfig::new(mode, 2048, Duration::from_millis(100), 3, false).unwrap();
        let expand_client =
            ExpandMtuConfig::new(mode, 2048, Duration::from_millis(100), 3, true).unwrap();

        let server_cfg = PeerConfig::server("mtu-app", 10)
            .unwrap()
            .with_expand_mtu(expand_server)
            .unwrap();
        let client_cfg = PeerConfig::client("mtu-app", 20)
            .unwrap()
            .with_expand_mtu(expand_client)
            .unwrap();

        let net = LossyNetwork::symmetric(99, LinkProfile::lossless(Duration::from_millis(10)));
        let mut sim = SimHarness::new(
            LidgrenPeer::new(client_cfg).unwrap(),
            LidgrenPeer::new(server_cfg).unwrap(),
            net,
        );

        sim.client
            .connect(sim.now, SERVER_ADDR, Bytes::new())
            .unwrap();
        sim.run_until(Duration::from_secs(3), |s| {
            s.client
                .connection_info(SERVER_ADDR)
                .is_some_and(|i| i.current_mtu == 2048)
                && s.server
                    .connection_info(CLIENT_ADDR)
                    .is_some_and(|i| i.current_mtu == 2048)
        });

        assert!(sim.client_events.iter().any(|e| matches!(
            e,
            PeerEvent::MtuExpanded {
                old_mtu: DEFAULT_MTU,
                new_mtu: 2048,
                ..
            }
        )));
        assert!(sim.server_events.iter().any(|e| matches!(
            e,
            PeerEvent::MtuExpanded {
                old_mtu: DEFAULT_MTU,
                new_mtu: 2048,
                ..
            }
        )));

        let before_count = sim.datagrams_client_to_server;
        let payload = deterministic_bytes(77, 1800);
        sim.client
            .send_reliable_ordered(SERVER_ADDR, ChannelId::ZERO, payload.clone())
            .unwrap();
        let deadline = sim.now + Duration::from_secs(1);
        sim.run_until(deadline, |s| {
            s.server_events
                .iter()
                .any(|e| matches!(e, PeerEvent::MessageReceived { .. }))
        });
        assert_eq!(sim.datagrams_client_to_server - before_count, 1);
        assert!(sim.server_events.iter().any(|e| matches!(
            e,
            PeerEvent::MessageReceived { payload: p, .. } if *p == payload
        )));
    }
}

#[test]
fn provisional_expand_mtu_binary_search_converges_under_path_mtu_cap() {
    let mode = ExpandMtuMode::Modern142_143;
    let expand_server =
        ExpandMtuConfig::new(mode, 4096, Duration::from_millis(80), 2, false).unwrap();
    let expand_client =
        ExpandMtuConfig::new(mode, 4096, Duration::from_millis(80), 2, true).unwrap();

    let server_cfg = PeerConfig::server("mtu-cap", 1)
        .unwrap()
        .with_expand_mtu(expand_server)
        .unwrap();
    let client_cfg = PeerConfig::client("mtu-cap", 2)
        .unwrap()
        .with_expand_mtu(expand_client)
        .unwrap();

    let net = LossyNetwork::symmetric(123, LinkProfile::lossless(Duration::from_millis(5)));
    let mut sim = SimHarness::new(
        LidgrenPeer::new(client_cfg).unwrap(),
        LidgrenPeer::new(server_cfg).unwrap(),
        net,
    )
    .with_path_mtu(1500);

    sim.client
        .connect(sim.now, SERVER_ADDR, Bytes::new())
        .unwrap();
    sim.run_until(Duration::from_secs(10), |s| {
        s.client
            .connection_info(SERVER_ADDR)
            .is_some_and(|i| i.current_mtu >= 1480)
    });

    let cli_mtu = sim.client.connection_info(SERVER_ADDR).unwrap().current_mtu;
    let srv_mtu = sim.server.connection_info(CLIENT_ADDR).unwrap().current_mtu;
    assert!(
        (1480..=1500).contains(&cli_mtu),
        "unexpected cli_mtu={cli_mtu}"
    );
    assert_eq!(cli_mtu, srv_mtu);
}

#[test]
fn expand_mtu_disabled_and_unsolicited_success_are_safely_ignored() {
    let (mut server, mut client) = build_server_client().unwrap();
    let t = Duration::ZERO;
    complete_lossless_handshake(&mut server, &mut client, CLIENT_ADDR, t, Bytes::new()).unwrap();

    for mode in [ExpandMtuMode::Legacy140_141, ExpandMtuMode::Modern142_143] {
        let cfg = ControlCodecConfig::default()
            .with_expand_mtu_mode(mode)
            .unwrap();
        let frame = encode_control_frame(
            &ControlMessage::ExpandMtuRequest(lidgren::ExpandMtuRequestMessage {
                target_mtu: 1200,
            }),
            &cfg,
        )
        .unwrap();
        let dgram = DatagramConfig::new(frame.wire_len())
            .unwrap()
            .encode_datagram(&[frame])
            .unwrap();
        server.handle_datagram(t, CLIENT_ADDR, dgram);
    }
    assert!(server.poll(t).events.is_empty());
    assert_eq!(server.stats().ignored_unknown_frames, 2);
    assert_eq!(
        server.connection_info(CLIENT_ADDR).unwrap().current_mtu,
        DEFAULT_MTU
    );

    // Server with ExpandMTU enabled (auto_initiate=false) must ignore unsolicited ExpandMTUSuccess.
    let expand_srv = ExpandMtuConfig::new(
        ExpandMtuMode::Modern142_143,
        4096,
        Duration::from_secs(1),
        3,
        false,
    )
    .unwrap();
    let mut srv2 = LidgrenPeer::new(
        PeerConfig::server("test-app", 10)
            .unwrap()
            .with_expand_mtu(expand_srv)
            .unwrap(),
    )
    .unwrap();
    let mut cli2 = LidgrenPeer::new(PeerConfig::client("test-app", 20).unwrap()).unwrap();
    complete_lossless_handshake(&mut srv2, &mut cli2, CLIENT_ADDR, t, Bytes::new()).unwrap();

    let spoof_cfg = ControlCodecConfig::default()
        .with_expand_mtu_mode(ExpandMtuMode::Modern142_143)
        .unwrap();
    let fake_ok = encode_control_frame(
        &ControlMessage::ExpandMtuSuccess(ExpandMtuSuccessMessage {
            confirmed_mtu: 4096,
        }),
        &spoof_cfg,
    )
    .unwrap();
    let dgram = DatagramConfig::default()
        .encode_datagram(&[fake_ok])
        .unwrap();
    srv2.handle_datagram(t, CLIENT_ADDR, dgram);
    assert!(srv2.poll(t).events.is_empty());
    assert_eq!(
        srv2.connection_info(CLIENT_ADDR).unwrap().current_mtu,
        DEFAULT_MTU
    );
}

// ---------------------------------------------------------------------------
// 3. FR-01.7 Network security: rate-limiting, pending limits, anti-amplification, DoS, fuzz
// ---------------------------------------------------------------------------

#[test]
fn discovery_flood_per_ip_and_global_anti_amplification_protection() {
    let server_cfg = PeerConfig::server("sec-app", 1)
        .unwrap()
        .with_max_discovery_response_bytes(64)
        .unwrap()
        .with_discovery_rate_limit(RateLimitConfig::new(2, Duration::from_secs(1), 16).unwrap())
        .with_global_discovery_response_limit(
            RateLimitConfig::new(5, Duration::from_secs(1), 16).unwrap(),
        );
    let mut server = LidgrenPeer::new(server_cfg).unwrap();

    assert!(matches!(
        server.set_discovery_response(Some(Bytes::from(vec![0x55; 65]))),
        Err(PeerError::DiscoveryResponseTooLarge { len: 65, max: 64 })
    ));
    server
        .set_discovery_response(Some(Bytes::from(vec![0x55; 64])))
        .unwrap();

    let disc_frame = Frame::new(NetMessageType::Discovery, 0, false, Bytes::new()).unwrap();
    let disc_dgram = DatagramConfig::default()
        .encode_datagram(&[disc_frame])
        .unwrap();

    let flood_ip = client_addr(10, 9000);
    let t0 = Duration::from_secs(1);
    for _ in 0..10 {
        server.handle_datagram(t0, flood_ip, disc_dgram.clone());
    }
    assert_eq!(server.poll(t0).datagrams.len(), 2);
    assert_eq!(server.stats().rate_limited_discoveries, 8);

    // Distributed spoofed-IP flood capped by global anti-amplification budget (3 remaining of 5).
    for idx in 20..30u8 {
        server.handle_datagram(t0, client_addr(idx, 9000), disc_dgram.clone());
    }
    assert_eq!(server.poll(t0).datagrams.len(), 3);
    assert_eq!(server.stats().rate_limited_discovery_responses, 7);
}

#[test]
fn connect_flood_and_pending_handshake_limit_recover_after_timeout() {
    let server_cfg = PeerConfig::server("sec-app", 1)
        .unwrap()
        .with_max_connections(4)
        .unwrap()
        .with_max_pending_handshakes(2)
        .unwrap()
        .with_handshake_timings(Duration::from_millis(200), Duration::from_millis(500), 2)
        .unwrap()
        .with_connect_rate_limit(RateLimitConfig::new(1, Duration::from_secs(1), 16).unwrap());
    let mut server = LidgrenPeer::new(server_cfg).unwrap();

    let codec_cfg = ControlCodecConfig::default();
    let make_connect = |uid: i64, app_id: &str| {
        let frame = encode_control_frame(
            &ControlMessage::Connect(ConnectMessage {
                app_id: app_id.to_owned(),
                unique_id: uid,
                timestamp: 1.0,
                hail: Bytes::new(),
            }),
            &codec_cfg,
        )
        .unwrap();
        DatagramConfig::default().encode_datagram(&[frame]).unwrap()
    };

    let t0 = Duration::from_secs(1);
    server.handle_datagram(t0, client_addr(1, 5000), make_connect(1, "wrong-app"));
    assert_eq!(server.pending_handshake_count(), 0);
    assert_eq!(server.stats().wrong_app_id_connects, 1);

    server.handle_datagram(t0, client_addr(2, 5001), make_connect(10, "sec-app"));
    server.handle_datagram(t0, client_addr(2, 5002), make_connect(11, "sec-app"));
    assert_eq!(server.pending_handshake_count(), 1);
    assert_eq!(server.stats().rate_limited_connects, 1);

    server.handle_datagram(t0, client_addr(3, 5001), make_connect(12, "sec-app"));
    server.handle_datagram(t0, client_addr(4, 5001), make_connect(13, "sec-app"));
    server.handle_datagram(t0, client_addr(5, 5001), make_connect(14, "sec-app"));
    assert_eq!(server.pending_handshake_count(), 2);
    assert_eq!(server.stats().rejected_pending_handshakes, 2);

    let t_expire = t0 + Duration::from_millis(500);
    let expired_out = server.poll(t_expire);
    assert_eq!(server.pending_handshake_count(), 0);
    assert_eq!(server.stats().handshake_timeouts, 2);
    assert!(expired_out.events.is_empty());

    server.handle_datagram(t_expire, client_addr(6, 5001), make_connect(15, "sec-app"));
    assert_eq!(server.pending_handshake_count(), 1);
}

#[test]
fn max_connections_limit_blocks_new_clients_until_slot_frees() {
    let server_cfg = PeerConfig::server("cap-app", 1)
        .unwrap()
        .with_max_connections(1)
        .unwrap()
        .with_max_pending_handshakes(2)
        .unwrap();
    let mut server = LidgrenPeer::new(server_cfg).unwrap();
    let mut c1 = LidgrenPeer::new(PeerConfig::client("cap-app", 11).unwrap()).unwrap();
    let mut c2 = LidgrenPeer::new(PeerConfig::client("cap-app", 22).unwrap()).unwrap();

    let a1 = client_addr(1, 6001);
    let a2 = client_addr(2, 6002);
    let t = Duration::ZERO;
    complete_lossless_handshake(&mut server, &mut c1, a1, t, Bytes::new()).unwrap();
    assert_eq!(server.active_connection_count(), 1);

    c2.connect(t, SERVER_ADDR, Bytes::new()).unwrap();
    for d in c2.poll(t).datagrams {
        server.handle_datagram(t, a2, d.payload);
    }
    assert_eq!(server.pending_handshake_count(), 0);
    assert_eq!(server.stats().rejected_max_connections, 1);

    server.disconnect(a1, "bye").unwrap();
    assert_eq!(server.active_connection_count(), 0);
    for d in c2.poll(t + Duration::from_millis(600)).datagrams {
        server.handle_datagram(t + Duration::from_millis(600), a2, d.payload);
    }
    assert_eq!(server.pending_handshake_count(), 1);
}

#[test]
fn fragment_dos_bomb_over_connected_peer_is_rejected_without_oom() {
    let frag_cfg = FragmentReassemblyConfig::new(2, 1024, 2048, 32).unwrap();
    let server_cfg = PeerConfig::server("frag-dos", 1)
        .unwrap()
        .with_fragment_reassembly(frag_cfg);
    let client_cfg = PeerConfig::client("frag-dos", 2).unwrap();
    let mut server = LidgrenPeer::new(server_cfg).unwrap();
    let mut client = LidgrenPeer::new(client_cfg).unwrap();
    let t = Duration::ZERO;
    complete_lossless_handshake(&mut server, &mut client, CLIENT_ADDR, t, Bytes::new()).unwrap();

    // Craft a malicious fragment claiming total_bits = u32::MAX (~512 MiB).
    let bomb_hdr = FragmentHeader {
        group: 1,
        total_bits: u32::MAX,
        chunk_byte_size: 100,
        chunk_number: 0,
    };
    let mut payload = BytesMut::new();
    bomb_hdr.encode(&mut payload);
    payload.extend_from_slice(&[0xAA; 100]);
    let bomb_frame = Frame::new(
        NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
        0,
        true,
        payload.freeze(),
    )
    .unwrap();
    let dgram = DatagramConfig::default()
        .encode_datagram(&[bomb_frame])
        .unwrap();

    server.handle_datagram(t, CLIENT_ADDR, dgram);
    assert_eq!(server.stats().invalid_fragments, 1);
    let info = server.connection_info(CLIENT_ADDR).unwrap();
    assert_eq!(info.active_fragment_groups, 0);
    assert_eq!(info.buffered_fragment_bytes, 0);
}

#[test]
fn malformed_truncated_unknown_and_spoofed_datagrams_never_panic_or_corrupt_state() {
    let (mut server, mut client) = build_server_client().unwrap();
    let t = Duration::from_secs(1);

    let garbage: Vec<Bytes> = vec![
        Bytes::new(),
        Bytes::from_static(&[131, 0]),
        Bytes::from_static(&[131, 0, 0, 80, 0, 1, 2]),
        Bytes::from(vec![0xFF; DEFAULT_MTU + 50]),
        Bytes::from_static(&[135, 0, 0, 0, 0]),
        Bytes::from_static(&[133, 0, 0, 32, 0, 0, 0, 0, 0]),
        Bytes::from_static(&[134, 0, 0, 24, 0, 67, 0, 0]),
        Bytes::from_static(&[129, 0, 0, 8, 0, 1]),
        Bytes::from_static(&[67, 0, 0, 8, 0, 0xAB]),
        Bytes::from_static(&[250, 0, 0, 8, 0, 0x01]),
    ];

    for (idx, payload) in garbage.into_iter().enumerate() {
        let spoofed_addr = client_addr((idx % 200) as u8 + 1, 7000 + idx as u16);
        server.handle_datagram(t, spoofed_addr, payload.clone());
        client.handle_datagram(t, spoofed_addr, payload);
    }

    assert_eq!(server.active_connection_count(), 0);
    assert_eq!(server.pending_handshake_count(), 0);
    assert!(server.stats().malformed_datagrams >= 4);
    assert!(server.stats().unknown_peer_frames >= 1);

    assert_eq!(server.role(), PeerRole::Server);
    assert_eq!(client.role(), PeerRole::Client);
    assert!(matches!(
        server.connect(t, CLIENT_ADDR, Bytes::new()),
        Err(PeerError::RoleNotAllowed {
            role: PeerRole::Server,
            ..
        })
    ));
    assert!(matches!(
        client.send_discovery_response(t, SERVER_ADDR, Bytes::new()),
        Err(PeerError::RoleNotAllowed {
            role: PeerRole::Client,
            ..
        })
    ));
    assert!(matches!(
        PeerConfig::server("app", 1)
            .unwrap()
            .with_heartbeat(Duration::from_secs(10), Duration::from_secs(5)),
        Err(ConfigError::InvalidTimeoutOrder { .. })
    ));

    let mut bad_utf8_connect = BytesMut::new();
    bad_utf8_connect.extend_from_slice(&[131, 0, 0, 112, 0]);
    bad_utf8_connect.extend_from_slice(&[2, 0xFF, 0xFE]);
    bad_utf8_connect.extend_from_slice(&[0; 11]);
    server.handle_datagram(t, client_addr(99, 8000), bad_utf8_connect.freeze());
    assert!(server.stats().malformed_control_frames >= 1);
}

#[test]
fn duplicate_connect_flood_on_pending_slot_is_rate_limited_and_deduplicated() {
    let server_cfg = PeerConfig::server("dup-app", 1)
        .unwrap()
        .with_local_hail(Bytes::from(vec![0xAB; 200]))
        .unwrap()
        .with_connect_rate_limit(RateLimitConfig::new(2, Duration::from_secs(1), 16).unwrap());
    let mut server = LidgrenPeer::new(server_cfg).unwrap();

    let connect_frame = encode_control_frame(
        &ControlMessage::Connect(ConnectMessage {
            app_id: "dup-app".to_owned(),
            unique_id: 9001,
            timestamp: 1.0,
            hail: Bytes::new(),
        }),
        &ControlCodecConfig::default(),
    )
    .unwrap();
    let connect_dgram = DatagramConfig::default()
        .encode_datagram(&[connect_frame])
        .unwrap();

    let t = Duration::from_secs(1);
    let attacker = client_addr(44, 5555);
    for _ in 0..12 {
        server.handle_datagram(t, attacker, connect_dgram.clone());
    }

    assert_eq!(server.pending_handshake_count(), 1);
    // Initial Connect consumes 1 token, 1st duplicate consumes 2nd token, remaining 10 are rate-limited.
    assert_eq!(server.stats().rate_limited_connects, 10);
    // Pending ConnectResponse frames are deduplicated into a single outbound datagram before poll.
    let out = server.poll(t);
    assert_eq!(out.datagrams.len(), 1);
}

#[test]
fn jumbo_initial_mtu_enforces_16bit_single_frame_limit_for_hail_and_disconnect() {
    // 9000-byte jumbo MTU still cannot carry a single frame > 8196 bytes (16-bit payload_bit_len).
    let oversized_cfg = PeerConfig::server("jumbo", 1)
        .unwrap()
        .with_initial_mtu(9000)
        .unwrap()
        .with_max_hail_bytes(8191)
        .unwrap()
        .with_local_hail(Bytes::from(vec![0x11; 8190]))
        .unwrap();
    assert!(matches!(
        LidgrenPeer::new(oversized_cfg),
        Err(ConfigError::LocalHailTooLong { .. })
    ));

    let ok_server_cfg = PeerConfig::server("jumbo", 1)
        .unwrap()
        .with_initial_mtu(9000)
        .unwrap()
        .with_max_string_len(9000)
        .unwrap()
        .with_max_hail_bytes(8191)
        .unwrap();
    let ok_client_cfg = PeerConfig::client("jumbo", 2)
        .unwrap()
        .with_initial_mtu(9000)
        .unwrap()
        .with_max_hail_bytes(8191)
        .unwrap();
    let mut server = LidgrenPeer::new(ok_server_cfg).unwrap();
    let mut client = LidgrenPeer::new(ok_client_cfg).unwrap();

    let t = Duration::ZERO;
    assert!(matches!(
        client.connect(t, SERVER_ADDR, Bytes::from(vec![0x22; 8190])),
        Err(PeerError::HailTooLarge { .. })
    ));
    complete_lossless_handshake(&mut server, &mut client, CLIENT_ADDR, t, Bytes::new()).unwrap();
    assert!(matches!(
        server.disconnect(CLIENT_ADDR, "x".repeat(8190)),
        Err(PeerError::DisconnectReasonTooLong { .. })
    ));
}

#[test]
fn pending_handshake_race_for_last_connection_slot_drops_second_without_leak() {
    let server_cfg = PeerConfig::server("race-app", 1)
        .unwrap()
        .with_max_connections(1)
        .unwrap()
        .with_max_pending_handshakes(2)
        .unwrap();
    let mut server = LidgrenPeer::new(server_cfg).unwrap();
    let mut c1 = LidgrenPeer::new(PeerConfig::client("race-app", 10).unwrap()).unwrap();
    let mut c2 = LidgrenPeer::new(PeerConfig::client("race-app", 20).unwrap()).unwrap();

    let a1 = client_addr(1, 6101);
    let a2 = client_addr(2, 6102);
    let t = Duration::ZERO;

    // Both clients initiate Connect concurrently while server has 0 active connections.
    c1.connect(t, SERVER_ADDR, Bytes::new()).unwrap();
    c2.connect(t, SERVER_ADDR, Bytes::new()).unwrap();
    for d in c1.poll(t).datagrams {
        server.handle_datagram(t, a1, d.payload);
    }
    for d in c2.poll(t).datagrams {
        server.handle_datagram(t, a2, d.payload);
    }
    assert_eq!(server.pending_handshake_count(), 2);

    for d in server.poll(t).datagrams {
        if d.addr == a1 {
            c1.handle_datagram(t, SERVER_ADDR, d.payload);
        } else {
            c2.handle_datagram(t, SERVER_ADDR, d.payload);
        }
    }

    // Both send ConnectionEstablished: first wins the only active slot, second is dropped cleanly.
    for d in c1.poll(t).datagrams {
        server.handle_datagram(t, a1, d.payload);
    }
    for d in c2.poll(t).datagrams {
        server.handle_datagram(t, a2, d.payload);
    }
    let _ = server.poll(t);
    assert_eq!(server.active_connection_count(), 1);
    assert_eq!(server.pending_handshake_count(), 0);
    assert_eq!(server.stats().rejected_max_connections, 1);
    assert!(server.connection_info(a1).is_some());
    assert!(server.connection_info(a2).is_none());
}

#[test]
fn bidirectional_auto_initiate_expand_mtu_converges_cleanly_without_idle_probes() {
    let expand_both = ExpandMtuConfig::new(
        ExpandMtuMode::Modern142_143,
        2048,
        Duration::from_millis(100),
        3,
        true,
    )
    .unwrap();
    let server_cfg = PeerConfig::server("bi-mtu", 1)
        .unwrap()
        .with_expand_mtu(expand_both)
        .unwrap();
    let client_cfg = PeerConfig::client("bi-mtu", 2)
        .unwrap()
        .with_expand_mtu(expand_both)
        .unwrap();

    let net = LossyNetwork::symmetric(55, LinkProfile::lossless(Duration::from_millis(10)));
    let mut sim = SimHarness::new(
        LidgrenPeer::new(client_cfg).unwrap(),
        LidgrenPeer::new(server_cfg).unwrap(),
        net,
    );

    sim.client
        .connect(sim.now, SERVER_ADDR, Bytes::new())
        .unwrap();
    sim.run_until(Duration::from_secs(2), |s| {
        s.client
            .connection_info(SERVER_ADDR)
            .is_some_and(|i| i.current_mtu == 2048)
            && s.server
                .connection_info(CLIENT_ADDR)
                .is_some_and(|i| i.current_mtu == 2048)
    });

    // After both peers reached max_mtu=2048, next_deadline must be ping_interval (4s), not 100ms probe!
    let cli_due = sim.client.next_deadline().unwrap();
    let srv_due = sim.server.next_deadline().unwrap();
    assert!(cli_due >= sim.now + Duration::from_secs(3));
    assert!(srv_due >= sim.now + Duration::from_secs(3));
}

proptest! {
    #[test]
    fn peer_handle_datagram_never_panics_on_arbitrary_bytes(
        datagrams in prop::collection::vec(
            (any::<u8>(), prop::collection::vec(any::<u8>(), 0..=512)),
            1..=16,
        ),
    ) {
        let (mut server, mut client) = build_server_client().unwrap();
        let t = Duration::ZERO;
        complete_lossless_handshake(&mut server, &mut client, CLIENT_ADDR, t, Bytes::new()).unwrap();

        for (step, (octet, raw)) in datagrams.into_iter().enumerate() {
            let ts = Duration::from_millis(step as u64 * 10);
            let src = if octet % 3 == 0 {
                CLIENT_ADDR
            } else {
                client_addr(octet.max(1), 9000 + step as u16)
            };
            server.handle_datagram(ts, src, Bytes::from(raw.clone()));
            client.handle_datagram(ts, SERVER_ADDR, Bytes::from(raw));
            let _ = server.poll(ts);
            let _ = client.poll(ts);
        }
        prop_assert!(server.active_connection_count() <= 1);
        prop_assert!(server.pending_handshake_count() <= server.config().max_pending_handshakes());
    }
}
