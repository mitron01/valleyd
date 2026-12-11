//! Offline unit and UDP loopback integration tests for `valleyd-proxy` (`M1.6`).
//!
//! All temporary `.vcap` files live exclusively inside `tempfile::tempdir()` — never inside the
//! git repository tree.

use std::collections::BTreeSet;
use std::io::Cursor;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::Path;
use std::process::Command as ProcessCommand;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bytes::{Bytes, BytesMut};
use clap::Parser;
use lidgren::{
    AckEntry, ChannelId, ConnectMessage, ControlCodecConfig, ControlMessage, DatagramConfig,
    DisconnectMessage, ExpandMtuConfig, ExpandMtuMode, ExpandMtuRequestMessage, FragmentHeader,
    Frame, LidgrenClient, LidgrenServer, NetMessageType, PeerConfig, PeerEvent, RateLimitConfig,
    SequenceNumber, encode_ack_frame, encode_control_frame,
};
use sdv_protocol::capture::{
    CaptureReader, CaptureRecord, CaptureWriter, Direction, SessionMetadata,
};
use sdv_protocol::compression::{
    CompressionLevel, CompressionLimits, Compressor, DetectedCompressionFormat, GzipCompressor,
    ZlibCompressor,
};
use sdv_protocol::envelope::{
    EnvelopeCodec, MessageType, OUTGOING_MESSAGE_HEADER_LEN, OutgoingMessage,
    ProvisionalV16EnvelopeCodec,
};
use tempfile::tempdir;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::timeout;
use valleyd_proxy::analyzer::{
    FrameDetail, ProvisionalExpandMtuHint, analyze_datagram, annotations_for_analysis,
};
use valleyd_proxy::cli::{Cli, Command, DirectionFilter, ReplayDirectionArg, default_capture_path};
use valleyd_proxy::inspector::{
    InspectOptions, InspectReport, format_report_json, format_report_text, inspect_file,
    inspect_reader,
};
use valleyd_proxy::recorder::{
    DEFAULT_MAX_SESSIONS, DEFAULT_SESSION_IDLE_TIMEOUT, ProxyRecorder, RecordSummary,
    RecorderConfig,
};
use valleyd_proxy::replayer::{ReplayConfig, ReplayDirection, replay_file, replay_reader};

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

fn build_mixed_test_datagram() -> Result<Bytes> {
    let cfg = DatagramConfig::new(2048)?;
    let ctrl_cfg =
        ControlCodecConfig::default().with_expand_mtu_mode(ExpandMtuMode::Modern142_143)?;

    let connect_frame = encode_control_frame(
        &ControlMessage::Connect(ConnectMessage {
            app_id: "StardewValley".to_owned(),
            unique_id: 99,
            timestamp: 1.5,
            hail: Bytes::from_static(b"hail"),
        }),
        &ctrl_cfg,
    )?;
    let ack_frame = encode_ack_frame(
        &[AckEntry::reliable_ordered(
            ChannelId::ZERO,
            SequenceNumber::new(7).ok_or_else(|| anyhow!("seq 7"))?,
        )],
        1200,
    )?;

    let mut frag_payload = BytesMut::new();
    FragmentHeader {
        group: 1,
        total_bits: 16_000,
        chunk_byte_size: 1_000,
        chunk_number: 2,
    }
    .encode(&mut frag_payload);
    frag_payload.extend_from_slice(&[0xAA; 12]);
    let frag_frame = Frame::new(
        NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
        3,
        true,
        frag_payload.freeze(),
    )?;

    let expand_frame = encode_control_frame(
        &ControlMessage::ExpandMtuRequest(ExpandMtuRequestMessage { target_mtu: 1400 }),
        &ctrl_cfg,
    )?;
    let unknown_raw = Frame::new(
        NetMessageType::Unknown(199),
        0,
        false,
        Bytes::from_static(&[0xCA, 0xFE]),
    )?;
    let disconnect_frame = encode_control_frame(
        &ControlMessage::Disconnect(DisconnectMessage {
            reason: "done".to_owned(),
        }),
        &ctrl_cfg,
    )?;

    Ok(cfg.encode_datagram(&[
        connect_frame,
        ack_frame,
        frag_frame,
        expand_frame,
        unknown_raw,
        disconnect_frame,
    ])?)
}

#[test]
fn cli_parses_record_inspect_and_replay_flags_matching_live_verification() -> Result<()> {
    let record = Cli::try_parse_from([
        "valleyd-proxy",
        "record",
        "--listen",
        "127.0.0.1:24643",
        "--upstream",
        "127.0.0.1:24642",
        "--out",
        "./captures/session_vanilla_1615.vcap",
    ])?;
    match record.command {
        Command::Record(args) => {
            assert_eq!(args.listen, "127.0.0.1:24643".parse()?);
            assert_eq!(args.upstream, "127.0.0.1:24642".parse()?);
            assert_eq!(
                args.out.as_deref(),
                Some(Path::new("./captures/session_vanilla_1615.vcap"))
            );
        }
        other => bail!("expected Record command, got {other:?}"),
    }

    let inspect = Cli::try_parse_from([
        "valleyd-proxy",
        "inspect",
        "--input",
        "./captures/session_vanilla_1615.vcap",
        "--json",
        "--direction",
        "c2s",
        "--limit",
        "25",
    ])?;
    match inspect.command {
        Command::Inspect(args) => {
            assert_eq!(
                args.input,
                Path::new("./captures/session_vanilla_1615.vcap")
            );
            assert!(args.json);
            assert_eq!(args.direction, DirectionFilter::C2s);
            assert_eq!(args.limit, Some(25));
        }
        other => bail!("expected Inspect command, got {other:?}"),
    }

    let replay = Cli::try_parse_from([
        "valleyd-proxy",
        "replay",
        "--input",
        "./captures/session_vanilla_1615.vcap",
        "--target",
        "127.0.0.1:24642",
        "--direction",
        "both",
        "--speed",
        "2.5",
        "--no-delay",
    ])?;
    match replay.command {
        Command::Replay(args) => {
            assert_eq!(args.target, "127.0.0.1:24642".parse()?);
            assert_eq!(args.direction, ReplayDirectionArg::Both);
            assert!((args.speed - 2.5).abs() < f64::EPSILON);
            assert!(args.no_delay);
        }
        other => bail!("expected Replay command, got {other:?}"),
    }

    let def_path = default_capture_path();
    assert!(def_path.starts_with("captures"));
    assert_eq!(def_path.extension().and_then(|e| e.to_str()), Some("vcap"));
    Ok(())
}

#[test]
fn analyze_datagram_decodes_control_ack_fragment_unknown_and_garbage_without_panics() -> Result<()>
{
    let wire = build_mixed_test_datagram()?;
    let analyzed = analyze_datagram(&wire);
    assert_eq!(analyzed.datagram_error, None);
    assert_eq!(analyzed.frames.len(), 6);
    assert!(matches!(
        &analyzed.frames[0].detail,
        FrameDetail::Connect { app_id, unique_id: 99, hail_len: 4, .. } if app_id == "StardewValley"
    ));
    assert!(matches!(
        &analyzed.frames[1].detail,
        FrameDetail::Acknowledge { entries } if entries.len() == 1 && entries[0].sequence == 7
    ));
    assert!(matches!(
        &analyzed.frames[2].detail,
        FrameDetail::Fragment {
            group: 1,
            total_bits: 16_000,
            chunk_byte_size: 1_000,
            chunk_number: 2,
            chunk_data_len: 12,
            detected_compression: None,
        }
    ));
    assert!(matches!(
        &analyzed.frames[3].detail,
        FrameDetail::Unknown {
            wire_type: 142,
            provisional_expand_mtu: Some(ProvisionalExpandMtuHint::Request {
                target_mtu: 1400,
                ..
            }),
            ..
        }
    ));
    assert!(matches!(
        &analyzed.frames[4].detail,
        FrameDetail::Unknown {
            wire_type: 199,
            payload_bytes: 2,
            provisional_expand_mtu: None,
            ..
        }
    ));
    assert!(matches!(
        &analyzed.frames[5].detail,
        FrameDetail::Disconnect { reason } if reason == "done"
    ));
    assert_eq!(annotations_for_analysis(&analyzed).len(), 6);

    for garbage in [
        &[][..],
        &[0xFF, 0x01, 0x02][..],
        &[67, 0, 0, 0xFF, 0xFF][..],
    ] {
        let bad = analyze_datagram(garbage);
        assert!(bad.datagram_error.is_some());
        let bad_ann = annotations_for_analysis(&bad);
        assert_eq!(bad_ann.len(), 1);
        assert_eq!(bad_ann[0].kind, "lidgren.decode_error");
    }

    Ok(())
}

#[test]
fn inspect_tolerates_truncated_tail_only_when_requested() -> Result<()> {
    let mut writer = CaptureWriter::new(Vec::new(), SessionMetadata::default())?;
    for i in 0..2u64 {
        writer.write_record(&CaptureRecord {
            timestamp_micros: i * 1000,
            direction: Direction::C2S,
            source: "127.0.0.1:50001".parse()?,
            destination: "127.0.0.1:24642".parse()?,
            datagram: Bytes::from_static(&[136, 0, 0, 0, 0]),
            annotations: Vec::new(),
        })?;
    }
    let mut bytes = writer.into_inner();
    bytes.truncate(bytes.len() - 3);

    assert!(inspect_reader(Cursor::new(&bytes), &InspectOptions::default()).is_err());

    let tolerant = InspectOptions {
        allow_truncated: true,
        ..InspectOptions::default()
    };
    let report = inspect_reader(Cursor::new(&bytes), &tolerant)?;
    assert!(report.stats.truncated);
    assert_eq!(report.stats.total_records, 1);
    assert_eq!(report.records.len(), 1);
    Ok(())
}

#[tokio::test]
async fn replay_rejects_invalid_speed_values() -> Result<()> {
    let writer = CaptureWriter::new(Vec::new(), SessionMetadata::default())?;
    let raw = writer.into_inner();

    for bad_speed in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        let cfg = ReplayConfig {
            target: "127.0.0.1:24642".parse()?,
            bind_addr: Some(EPHEMERAL_LOOPBACK),
            direction: ReplayDirection::C2S,
            speed: bad_speed,
            no_delay: false,
            max_delay: None,
        };
        assert!(replay_reader(Cursor::new(&raw), cfg).await.is_err());
    }
    Ok(())
}

async fn run_mock_host(
    mut host: LidgrenServer,
    expected_c2s: Bytes,
    reply_s2c: Bytes,
) -> Result<()> {
    let mut connected_addr: Option<SocketAddr> = None;
    let mut got_large = false;
    let mut saw_disconnect = false;

    while !saw_disconnect {
        let ev = timeout(TEST_TIMEOUT, host.next_event())
            .await
            .context("host timed out waiting for event")??;
        match ev {
            PeerEvent::Connected { addr, .. } => {
                connected_addr = Some(addr);
            }
            PeerEvent::MessageReceived {
                addr,
                channel,
                payload,
                ..
            } if channel == ChannelId::ZERO && payload == expected_c2s => {
                got_large = true;
                host.send_reliable_ordered(addr, ChannelId::ZERO, reply_s2c.clone())
                    .await?;
            }
            PeerEvent::Disconnected { addr, .. } if Some(addr) == connected_addr => {
                saw_disconnect = true;
            }
            _ => {}
        }
    }
    if !got_large {
        bail!("host never received large fragmented C2S payload");
    }
    Ok(())
}

async fn drive_mock_client(
    mut client: LidgrenClient,
    proxy_addr: SocketAddr,
    c2s_large: Bytes,
    expected_s2c: Bytes,
) -> Result<()> {
    client.send_discovery(proxy_addr, Bytes::new()).await?;
    loop {
        let ev = timeout(TEST_TIMEOUT, client.next_event())
            .await
            .context("client timed out waiting for DiscoveryResponse")??;
        if let PeerEvent::DiscoveryResponse { payload, .. } = ev {
            assert_eq!(payload, Bytes::from_static(b"1.6.15|MockHost"));
            break;
        }
    }

    client
        .connect(proxy_addr, Bytes::from_static(b"client-hail"))
        .await?;
    loop {
        let ev = timeout(TEST_TIMEOUT, client.next_event())
            .await
            .context("client timed out waiting for Connected")??;
        if matches!(ev, PeerEvent::Connected { .. }) {
            break;
        }
    }

    client
        .send_reliable_ordered(proxy_addr, ChannelId::ZERO, c2s_large)
        .await?;
    let mut got_reply = false;
    let mut saw_mtu_expanded = false;
    while !got_reply || !saw_mtu_expanded {
        let ev = timeout(TEST_TIMEOUT, client.next_event())
            .await
            .context("client timed out waiting for S2C reply and ExpandMTU")??;
        match ev {
            PeerEvent::MessageReceived {
                channel, payload, ..
            } => {
                assert_eq!(channel, ChannelId::ZERO);
                assert_eq!(payload, expected_s2c);
                got_reply = true;
            }
            PeerEvent::MtuExpanded { new_mtu, .. } => {
                assert!(new_mtu > lidgren::DEFAULT_MTU);
                saw_mtu_expanded = true;
            }
            _ => {}
        }
    }

    client.disconnect(proxy_addr, "loopback complete").await?;
    Ok(())
}

fn verify_inspected_session(vcap_path: &Path, summary: &RecordSummary) -> Result<()> {
    let report = inspect_file(vcap_path, &InspectOptions::default())?;
    assert_eq!(report.format_version, sdv_protocol::VCAP_FORMAT_VERSION);
    assert_eq!(report.stats.total_records, summary.total_records);
    assert_eq!(report.stats.decode_error_datagrams, 0);
    assert!(report.stats.fragment_frames >= 10);
    assert!(report.stats.ack_frames > 0);
    assert!(report.stats.control_frames >= 6);
    assert!(report.stats.unknown_frames >= 2);
    for expected_type in [
        "Discovery",
        "DiscoveryResponse",
        "Connect",
        "ConnectResponse",
        "ConnectionEstablished",
        "Unknown(142)",
        "Unknown(143)",
        "Disconnect",
    ] {
        assert!(
            report.stats.message_type_counts.contains_key(expected_type),
            "missing message type {expected_type} in {:?}",
            report.stats.message_type_counts
        );
    }

    let mut text_out = Vec::new();
    format_report_text(&report, &mut text_out)?;
    let text = String::from_utf8(text_out)?;
    assert!(text.contains("VCAP v1"));
    assert!(text.contains("Discovery"));
    assert!(text.contains("Unknown(142)"));
    assert!(text.contains("Disconnect"));

    let mut json_out = Vec::new();
    format_report_json(&report, &mut json_out)?;
    let parsed_json: InspectReport = serde_json::from_slice(&json_out)?;
    assert_eq!(parsed_json.stats, report.stats);
    assert_eq!(parsed_json.records.len(), report.records.len());

    // Verify direction filter and record limit options.
    let limited = inspect_file(
        vcap_path,
        &InspectOptions {
            direction: DirectionFilter::C2s,
            limit: Some(3),
            full_hex: true,
            allow_truncated: false,
        },
    )?;
    assert_eq!(limited.stats.total_records, summary.total_records);
    assert_eq!(limited.records.len(), 3);
    assert!(
        limited
            .records
            .iter()
            .all(|r| r.direction == Direction::C2S && !r.datagram_hex.ends_with("..."))
    );

    // Verify CLI binary `inspect --json` produces parseable JSON on stdout.
    let bin_out = ProcessCommand::new(env!("CARGO_BIN_EXE_valleyd-proxy"))
        .args(["inspect", "--input"])
        .arg(vcap_path)
        .arg("--json")
        .output()
        .context("execute valleyd-proxy inspect --json")?;
    assert!(bin_out.status.success());
    let cli_report: InspectReport = serde_json::from_slice(&bin_out.stdout)?;
    assert_eq!(cli_report.stats, report.stats);
    Ok(())
}

async fn verify_c2s_replay(vcap_path: &Path, expected_skipped_s2c: u64) -> Result<()> {
    let raw_file = std::fs::File::open(vcap_path)?;
    let expected_c2s: Vec<Bytes> = CaptureReader::new(raw_file)?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|rec| rec.direction == Direction::C2S)
        .map(|rec| rec.datagram)
        .collect();
    assert!(!expected_c2s.is_empty());

    let sink = UdpSocket::bind(EPHEMERAL_LOOPBACK).await?;
    let sink_addr = sink.local_addr()?;
    let expected_count = expected_c2s.len();
    let recv_task = tokio::spawn(async move {
        let mut received = Vec::with_capacity(expected_count);
        let mut buf = vec![0u8; 65_535];
        for _ in 0..expected_count {
            let (len, _) = timeout(TEST_TIMEOUT, sink.recv_from(&mut buf))
                .await
                .context("replay sink timed out")??;
            received.push(Bytes::copy_from_slice(&buf[..len]));
        }
        Ok::<Vec<Bytes>, anyhow::Error>(received)
    });

    let replay_summary = replay_file(
        vcap_path,
        ReplayConfig {
            target: sink_addr,
            bind_addr: Some(EPHEMERAL_LOOPBACK),
            direction: ReplayDirection::C2S,
            speed: 1.0,
            no_delay: true,
            max_delay: None,
        },
    )
    .await?;
    assert_eq!(replay_summary.packets_sent, expected_count as u64);
    assert_eq!(replay_summary.packets_skipped, expected_skipped_s2c);

    let replayed = timeout(TEST_TIMEOUT, recv_task)
        .await
        .context("replay receiver timed out")??
        .context("replay receiver failed")?;
    assert_eq!(replayed, expected_c2s);
    Ok(())
}

#[tokio::test]
async fn loopback_lidgren_client_proxy_host_record_inspect_and_replay() -> Result<()> {
    let dir = tempdir().context("create tempdir for .vcap")?;
    let vcap_path = dir.path().join("nested").join("loopback_session.vcap");

    let server_expand = ExpandMtuConfig::new(
        ExpandMtuMode::Modern142_143,
        1400,
        Duration::from_millis(5),
        2,
        false,
    )?;
    let client_expand = ExpandMtuConfig::new(
        ExpandMtuMode::Modern142_143,
        1400,
        Duration::from_millis(5),
        2,
        true,
    )?;
    let rate_limit = RateLimitConfig::new(64, Duration::from_millis(10), 64)?;

    let server_cfg = PeerConfig::server(sdv_protocol::APP_IDENTIFIER, 7001)?
        .with_expand_mtu(server_expand)?
        .with_discovery_rate_limit(rate_limit)
        .with_connect_rate_limit(rate_limit);
    let mut host = LidgrenServer::bind(EPHEMERAL_LOOPBACK, server_cfg).await?;
    host.set_discovery_response(Some(Bytes::from_static(b"1.6.15|MockHost")))?;
    let host_addr = host.local_addr()?;

    let recorder = ProxyRecorder::bind(RecorderConfig {
        listen_addr: EPHEMERAL_LOOPBACK,
        upstream_addr: host_addr,
        output_path: vcap_path.clone(),
        max_sessions: DEFAULT_MAX_SESSIONS,
        session_idle_timeout: DEFAULT_SESSION_IDLE_TIMEOUT,
        game_version: Some(sdv_protocol::TARGET_GAME_VERSION.to_owned()),
        notes: Some("offline loopback verification".to_owned()),
    })
    .await?;
    let proxy_addr = recorder.local_addr();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let proxy_task = tokio::spawn(async move {
        recorder
            .run_until(async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    let c2s_large = deterministic_bytes(101, 16 * 1024);
    let s2c_large = deterministic_bytes(202, 12 * 1024);
    let host_task = tokio::spawn(run_mock_host(host, c2s_large.clone(), s2c_large.clone()));

    let client_cfg =
        PeerConfig::client(sdv_protocol::APP_IDENTIFIER, 8001)?.with_expand_mtu(client_expand)?;
    let client = LidgrenClient::bind(EPHEMERAL_LOOPBACK, client_cfg).await?;
    drive_mock_client(client, proxy_addr, c2s_large, s2c_large).await?;

    timeout(TEST_TIMEOUT, host_task)
        .await
        .context("host task timed out")??
        .context("host task failed")?;

    let _ = shutdown_tx.send(());
    let summary = timeout(TEST_TIMEOUT, proxy_task)
        .await
        .context("proxy task timed out")??
        .context("proxy recorder failed")?;
    assert!(summary.c2s_records > 0);
    assert!(summary.s2c_records > 0);
    assert_eq!(
        summary.total_records,
        summary.c2s_records + summary.s2c_records
    );
    assert!(vcap_path.is_file());

    verify_inspected_session(&vcap_path, &summary)?;
    verify_c2s_replay(&vcap_path, summary.s2c_records).await?;
    Ok(())
}

async fn send_and_expect_echo(proxy_addr: SocketAddr, payload: &[u8]) -> Result<()> {
    let client = UdpSocket::bind(EPHEMERAL_LOOPBACK).await?;
    client.send_to(payload, proxy_addr).await?;
    let mut buf = vec![0u8; 2048];
    let (len, _) = timeout(TEST_TIMEOUT, client.recv_from(&mut buf))
        .await
        .context("echo client timed out")??;
    assert_eq!(&buf[..len], payload);
    Ok(())
}

async fn collect_udp_packets(sink: UdpSocket, count: usize) -> Result<Vec<Bytes>> {
    let mut out = Vec::with_capacity(count);
    let mut buf = vec![0u8; 2048];
    for _ in 0..count {
        let (len, _) = timeout(TEST_TIMEOUT, sink.recv_from(&mut buf))
            .await
            .context("sink timed out")??;
        out.push(Bytes::copy_from_slice(&buf[..len]));
    }
    Ok(out)
}

#[tokio::test]
async fn loopback_lossless_passthrough_unknown_142_garbage_and_multiple_clients() -> Result<()> {
    let dir = tempdir().context("create tempdir")?;
    let vcap_path = dir.path().join("passthrough.vcap");

    let echo_sock = UdpSocket::bind(EPHEMERAL_LOOPBACK).await?;
    let echo_addr = echo_sock.local_addr()?;
    let echo_task = tokio::spawn(async move {
        let mut seen_peers = BTreeSet::new();
        let mut buf = vec![0u8; 65_535];
        for _ in 0..2 {
            let (len, src) = timeout(TEST_TIMEOUT, echo_sock.recv_from(&mut buf))
                .await
                .context("echo server timed out")??;
            seen_peers.insert(src);
            echo_sock.send_to(&buf[..len], src).await?;
        }
        Ok::<BTreeSet<SocketAddr>, anyhow::Error>(seen_peers)
    });

    let recorder = ProxyRecorder::bind(RecorderConfig {
        listen_addr: EPHEMERAL_LOOPBACK,
        upstream_addr: echo_addr,
        output_path: vcap_path.clone(),
        max_sessions: DEFAULT_MAX_SESSIONS,
        session_idle_timeout: DEFAULT_SESSION_IDLE_TIMEOUT,
        game_version: None,
        notes: Some("lossless passthrough test".to_owned()),
    })
    .await?;
    let proxy_addr = recorder.local_addr();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let proxy_task = tokio::spawn(async move {
        recorder
            .run_until(async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    let unknown_142_frame = Frame::new(
        NetMessageType::Unknown(142),
        0,
        false,
        Bytes::from_static(&[0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22]),
    )?;
    let unknown_142_wire = DatagramConfig::default().encode_datagram(&[unknown_142_frame])?;
    let garbage_wire = Bytes::from_static(&[0xFF, 0x00, 0x42]);

    send_and_expect_echo(proxy_addr, &unknown_142_wire).await?;
    send_and_expect_echo(proxy_addr, &garbage_wire).await?;

    let seen_upstream_peers = timeout(TEST_TIMEOUT, echo_task)
        .await
        .context("echo task timed out")??
        .context("echo task failed")?;
    assert_eq!(seen_upstream_peers.len(), 2);

    let _ = shutdown_tx.send(());
    let summary = timeout(TEST_TIMEOUT, proxy_task)
        .await
        .context("proxy task timed out")??
        .context("proxy recorder failed")?;
    assert_eq!(summary.sessions_created, 2);
    assert_eq!(summary.c2s_records, 2);
    assert_eq!(summary.s2c_records, 2);

    let report = inspect_file(&vcap_path, &InspectOptions::default())?;
    assert_eq!(report.stats.total_records, 4);
    assert_eq!(report.stats.unknown_frames, 2);
    assert_eq!(report.stats.decode_error_datagrams, 2);
    assert_eq!(
        report.stats.message_type_counts.get("Unknown(142)"),
        Some(&2)
    );

    let sink = UdpSocket::bind(EPHEMERAL_LOOPBACK).await?;
    let sink_addr = sink.local_addr()?;
    let sink_task = tokio::spawn(collect_udp_packets(sink, 4));
    let replay_summary = replay_file(
        &vcap_path,
        ReplayConfig {
            target: sink_addr,
            bind_addr: Some(EPHEMERAL_LOOPBACK),
            direction: ReplayDirection::Both,
            speed: 1.0,
            no_delay: true,
            max_delay: None,
        },
    )
    .await?;
    assert_eq!(replay_summary.packets_sent, 4);
    assert_eq!(replay_summary.packets_skipped, 0);

    let replayed = timeout(TEST_TIMEOUT, sink_task)
        .await
        .context("sink task timed out")??
        .context("sink task failed")?;
    assert_eq!(
        replayed,
        vec![
            unknown_142_wire.clone(),
            unknown_142_wire,
            garbage_wire.clone(),
            garbage_wire,
        ]
    );
    Ok(())
}

#[tokio::test]
async fn loopback_shutdown_does_not_deadlock_under_saturated_s2c_channel() -> Result<()> {
    let dir = tempdir().context("create tempdir")?;
    let vcap_path = dir.path().join("saturated_s2c.vcap");

    let flood_sock = UdpSocket::bind(EPHEMERAL_LOOPBACK).await?;
    let flood_addr = flood_sock.local_addr()?;
    let (stop_flood_tx, stop_flood_rx) = tokio::sync::watch::channel(false);
    let flood_task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let Ok(Ok((_, peer))) = timeout(TEST_TIMEOUT, flood_sock.recv_from(&mut buf)).await else {
            return;
        };
        let payload = [136u8, 0, 0, 0, 0];
        for _ in 0..2_500 {
            if *stop_flood_rx.borrow() {
                break;
            }
            let _ = flood_sock.send_to(&payload, peer).await;
            if stop_flood_rx.has_changed().unwrap_or(false) {
                break;
            }
        }
    });

    let recorder = ProxyRecorder::bind(RecorderConfig {
        listen_addr: EPHEMERAL_LOOPBACK,
        upstream_addr: flood_addr,
        output_path: vcap_path.clone(),
        max_sessions: DEFAULT_MAX_SESSIONS,
        session_idle_timeout: DEFAULT_SESSION_IDLE_TIMEOUT,
        game_version: None,
        notes: None,
    })
    .await?;
    let proxy_addr = recorder.local_addr();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let proxy_task = tokio::spawn(async move {
        recorder
            .run_until(async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    let client = UdpSocket::bind(EPHEMERAL_LOOPBACK).await?;
    client.send_to(&[136, 0, 0, 0, 0], proxy_addr).await?;
    let mut one = [0u8; 64];
    let _ = timeout(TEST_TIMEOUT, client.recv_from(&mut one)).await??;
    // Allow S2C flood to saturate the bounded relay channel, then trigger shutdown.
    tokio::time::sleep(Duration::from_millis(25)).await;
    let _ = shutdown_tx.send(());

    let summary = timeout(Duration::from_secs(5), proxy_task)
        .await
        .context("proxy deadlocked on shutdown under S2C flood")??
        .context("proxy failed")?;
    let _ = stop_flood_tx.send(true);
    let _ = timeout(TEST_TIMEOUT, flood_task).await;

    assert!(summary.c2s_records >= 1);
    assert!(summary.s2c_records >= 1);
    let report = inspect_file(&vcap_path, &InspectOptions::default())?;
    assert_eq!(report.stats.total_records, summary.total_records);
    Ok(())
}

#[tokio::test]
async fn loopback_handles_300_frames_long_disconnect_and_record_budget_without_crashing()
-> Result<()> {
    let dir = tempdir().context("create tempdir")?;
    let vcap_path = dir.path().join("many_frames.vcap");

    let echo_sock = UdpSocket::bind(EPHEMERAL_LOOPBACK).await?;
    let echo_addr = echo_sock.local_addr()?;
    let echo_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        for _ in 0..2 {
            let (len, src) = timeout(TEST_TIMEOUT, echo_sock.recv_from(&mut buf))
                .await
                .context("echo timed out")??;
            echo_sock.send_to(&buf[..len], src).await?;
        }
        Ok::<(), anyhow::Error>(())
    });

    let recorder = ProxyRecorder::bind(RecorderConfig {
        listen_addr: EPHEMERAL_LOOPBACK,
        upstream_addr: echo_addr,
        output_path: vcap_path.clone(),
        max_sessions: DEFAULT_MAX_SESSIONS,
        session_idle_timeout: DEFAULT_SESSION_IDLE_TIMEOUT,
        game_version: None,
        notes: None,
    })
    .await?;
    let proxy_addr = recorder.local_addr();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let proxy_task = tokio::spawn(async move {
        recorder
            .run_until(async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    // 1. Single valid datagram with 300 5-byte Discovery frames (> 256 annotation limit).
    let many_frames: Vec<Frame> = (0..300)
        .map(|_| Frame::new(NetMessageType::Discovery, 0, false, Bytes::new()))
        .collect::<Result<Vec<_>, _>>()?;
    let many_wire = DatagramConfig::new(2048)?.encode_datagram(&many_frames)?;

    // 2. Disconnect frame whose escaped `{reason:?}` exceeds 4096 bytes.
    let long_reason = "\0".repeat(1_500);
    let long_disconnect = encode_control_frame(
        &ControlMessage::Disconnect(DisconnectMessage {
            reason: long_reason,
        }),
        &ControlCodecConfig::default(),
    )?;
    let long_wire = DatagramConfig::new(4096)?.encode_datagram(&[long_disconnect])?;

    send_and_expect_echo(proxy_addr, &many_wire).await?;
    send_and_expect_echo(proxy_addr, &long_wire).await?;

    timeout(TEST_TIMEOUT, echo_task).await???;
    let _ = shutdown_tx.send(());
    let summary = timeout(TEST_TIMEOUT, proxy_task).await???;
    assert_eq!(summary.total_records, 4);

    let report = inspect_file(&vcap_path, &InspectOptions::default())?;
    assert_eq!(report.stats.total_records, 4);
    assert!(
        report.records[0]
            .stored_annotations
            .last()
            .is_some_and(|a| a.kind == "lidgren.truncated_annotations")
    );
    assert!(report.records[2].stored_annotations[0].summary.len() <= 512);
    Ok(())
}

#[tokio::test]
async fn loopback_enforces_max_sessions_and_evicts_idle_sessions() -> Result<()> {
    let dir = tempdir().context("create tempdir")?;
    let vcap_path = dir.path().join("max_sessions.vcap");

    let echo_sock = UdpSocket::bind(EPHEMERAL_LOOPBACK).await?;
    let echo_addr = echo_sock.local_addr()?;
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        for _ in 0..2 {
            let (len, src) = timeout(TEST_TIMEOUT, echo_sock.recv_from(&mut buf))
                .await
                .context("echo timed out")??;
            echo_sock.send_to(&buf[..len], src).await?;
        }
        Ok::<(), anyhow::Error>(())
    });

    let recorder = ProxyRecorder::bind(RecorderConfig {
        listen_addr: EPHEMERAL_LOOPBACK,
        upstream_addr: echo_addr,
        output_path: vcap_path,
        max_sessions: 1,
        session_idle_timeout: Duration::from_millis(150),
        game_version: None,
        notes: None,
    })
    .await?;
    let proxy_addr = recorder.local_addr();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let proxy_task = tokio::spawn(async move {
        recorder
            .run_until(async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    let ping = [136u8, 0, 0, 0, 0];
    send_and_expect_echo(proxy_addr, &ping).await?;

    // Second client arrives while session 1 is still active -> dropped by max_sessions=1.
    let client_b = UdpSocket::bind(EPHEMERAL_LOOPBACK).await?;
    client_b.send_to(&ping, proxy_addr).await?;
    let mut recv_buf = [0u8; 64];
    assert!(
        timeout(Duration::from_millis(40), client_b.recv_from(&mut recv_buf))
            .await
            .is_err(),
        "second client must be dropped while max_sessions=1 is active"
    );

    // Wait for idle timeout so session 1 is evicted, then client B succeeds.
    tokio::time::sleep(Duration::from_millis(180)).await;
    client_b.send_to(&ping, proxy_addr).await?;
    let (len, _) = timeout(TEST_TIMEOUT, client_b.recv_from(&mut recv_buf)).await??;
    assert_eq!(&recv_buf[..len], &ping);

    timeout(TEST_TIMEOUT, echo_task).await???;
    let _ = shutdown_tx.send(());
    let summary = timeout(TEST_TIMEOUT, proxy_task).await???;
    assert_eq!(summary.sessions_created, 2);
    assert_eq!(summary.c2s_records, 2);
    assert_eq!(summary.s2c_records, 2);
    Ok(())
}

#[tokio::test]
async fn replay_respects_s2c_direction_and_timed_speed_and_max_delay() -> Result<()> {
    let mut writer = CaptureWriter::new(Vec::new(), SessionMetadata::default())?;
    let records = [
        (0u64, Direction::C2S, Bytes::from_static(b"skip-c2s")),
        (10_000, Direction::S2C, Bytes::from_static(b"s2c-1")),
        (30_000, Direction::S2C, Bytes::from_static(b"s2c-2")),
        (10_000_000, Direction::S2C, Bytes::from_static(b"s2c-3")),
    ];
    for (ts, dir, data) in &records {
        writer.write_record(&CaptureRecord {
            timestamp_micros: *ts,
            direction: *dir,
            source: "127.0.0.1:24642".parse()?,
            destination: "127.0.0.1:50001".parse()?,
            datagram: data.clone(),
            annotations: Vec::new(),
        })?;
    }
    let raw = writer.into_inner();

    let sink = UdpSocket::bind(EPHEMERAL_LOOPBACK).await?;
    let sink_addr = sink.local_addr()?;
    let sink_task = tokio::spawn(collect_udp_packets(sink, 3));

    let started = tokio::time::Instant::now();
    let summary = replay_reader(
        Cursor::new(raw),
        ReplayConfig {
            target: sink_addr,
            bind_addr: Some(EPHEMERAL_LOOPBACK),
            direction: ReplayDirection::S2C,
            speed: 2.0,
            no_delay: false,
            max_delay: Some(Duration::from_millis(15)),
        },
    )
    .await?;
    let elapsed = started.elapsed();

    assert_eq!(summary.total_records_read, 4);
    assert_eq!(summary.packets_sent, 3);
    assert_eq!(summary.packets_skipped, 1);
    assert!(
        elapsed >= Duration::from_millis(20) && elapsed < Duration::from_secs(2),
        "expected ~25ms replay (10ms + capped 15ms), got {elapsed:?}"
    );

    let replayed = timeout(TEST_TIMEOUT, sink_task).await???;
    assert_eq!(
        replayed,
        vec![
            Bytes::from_static(b"s2c-1"),
            Bytes::from_static(b"s2c-2"),
            Bytes::from_static(b"s2c-3"),
        ]
    );
    Ok(())
}

#[test]
fn analyzer_detects_compression_in_user_data_envelopes_and_chunk0_fragments() -> Result<()> {
    let cfg = DatagramConfig::new(2048)?;
    let plain = "Stardew Valley location state ".repeat(60);

    // 1. Direct Zlib payload in UserData (offset 0).
    let zlib_bytes = ZlibCompressor::new().compress(plain.as_bytes())?;
    let f_direct_zlib = Frame::new(
        NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
        1,
        false,
        zlib_bytes,
    )?;

    // 2. Gzip payload inside a provisional OutgoingMessage envelope (offset 13).
    let gzip_bytes = GzipCompressor::new().compress(plain.as_bytes())?;
    let envelope_codec = ProvisionalV16EnvelopeCodec::new();
    let wrapped = envelope_codec.encode_to_bytes(&OutgoingMessage::system(
        MessageType::ServerIntroduction,
        gzip_bytes.clone(),
    ))?;
    let f_envelope_gzip = Frame::new(
        NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
        2,
        false,
        wrapped,
    )?;

    // 3. Truncated Gzip prefix inside chunk 0 of a fragmented frame.
    let mut frag0 = BytesMut::new();
    FragmentHeader {
        group: 9,
        total_bits: 32_000,
        chunk_byte_size: 1_000,
        chunk_number: 0,
    }
    .encode(&mut frag0);
    frag0.extend_from_slice(&gzip_bytes[..12]);
    let f_frag0 = Frame::new(
        NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
        3,
        true,
        frag0.freeze(),
    )?;

    // 4. Zip-bomb payload inside UserData must not OOM and must flag exceeded_probe_limit.
    let bomb_plain = vec![0u8; 512 * 1024];
    let bomb_zlib = ZlibCompressor::with_config(
        CompressionLevel::Best,
        CompressionLimits::default()
            .with_max_input_bytes(1024 * 1024)
            .with_max_decompressed_bytes(1024 * 1024),
    )
    .compress(&bomb_plain)?;
    let f_bomb = Frame::new(
        NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
        4,
        false,
        bomb_zlib,
    )?;

    let dgram = cfg.encode_datagram(&[f_direct_zlib, f_envelope_gzip, f_frag0, f_bomb])?;
    let analyzed = analyze_datagram(&dgram);
    assert!(analyzed.datagram_error.is_none());
    assert_eq!(analyzed.frames.len(), 4);

    assert!(matches!(
        &analyzed.frames[0].detail,
        FrameDetail::UserData {
            detected_compression: Some(det),
            ..
        } if det.format == DetectedCompressionFormat::Zlib
            && det.header_offset == 0
            && det.verified_by_probe
            && !det.exceeded_probe_limit
    ));

    assert!(matches!(
        &analyzed.frames[1].detail,
        FrameDetail::UserData {
            detected_compression: Some(det),
            ..
        } if det.format == DetectedCompressionFormat::Gzip
            && det.header_offset == OUTGOING_MESSAGE_HEADER_LEN
            && det.verified_by_probe
    ));

    assert!(matches!(
        &analyzed.frames[2].detail,
        FrameDetail::Fragment {
            chunk_number: 0,
            detected_compression: Some(det),
            ..
        } if det.format == DetectedCompressionFormat::Gzip
            && det.header_offset == 0
            && !det.verified_by_probe
    ));

    assert!(matches!(
        &analyzed.frames[3].detail,
        FrameDetail::UserData {
            detected_compression: Some(det),
            ..
        } if det.format == DetectedCompressionFormat::Zlib
            && det.verified_by_probe
            && det.exceeded_probe_limit
    ));
    Ok(())
}
