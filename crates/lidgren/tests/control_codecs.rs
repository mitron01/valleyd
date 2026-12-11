//! Unit, edge-case, property-based, and fuzz tests for Lidgren Gen3 control message codecs,
//! provisional `ExpandMTU` wire-ID strategies, and deterministic rate limiters (`M1.4`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use lidgren::{
    ConfigError, ConnectMessage, ConnectResponseMessage, ConnectionEstablishedMessage,
    ControlCodecConfig, ControlMessage, DEFAULT_MAX_DISCOVERY_PAYLOAD_BYTES,
    DEFAULT_MAX_DISCOVERY_RESPONSE_BYTES, DEFAULT_MAX_HAIL_BYTES, DEFAULT_MAX_TRACKED_IPS,
    DecodeError, DisconnectMessage, DiscoveryMessage, DiscoveryResponseMessage,
    EXPAND_MTU_LEGACY_REQUEST_ID, EXPAND_MTU_LEGACY_SUCCESS_ID, EXPAND_MTU_MODERN_REQUEST_ID,
    EXPAND_MTU_MODERN_SUCCESS_ID, EncodeError, ExpandMtuMode, ExpandMtuRequestMessage,
    ExpandMtuSuccessMessage, FRAME_HEADER_LEN, Frame, FrameHeader, GlobalRateLimiter,
    IpRateLimiter, MAX_EXPAND_MTU_SIZE, MIN_EXPAND_MTU_SIZE, NetMessageType, PingMessage,
    PongMessage, RateLimitConfig, decode_control_frame, duration_to_lidgren_time,
    encode_control_frame,
};
use proptest::prelude::*;

// ---------------------------------------------------------------------------
// 1. Control message wire vectors & roundtrip unit tests
// ---------------------------------------------------------------------------

#[test]
fn discovery_and_discovery_response_wire_vectors() {
    let cfg = ControlCodecConfig::default();

    let empty_disc = ControlMessage::Discovery(DiscoveryMessage {
        payload: Bytes::new(),
    });
    let frame = encode_control_frame(&empty_disc, &cfg).unwrap();
    assert_eq!(frame.header.message_type, NetMessageType::Discovery);
    assert_eq!(frame.header.sequence_number, 0);
    assert!(!frame.header.is_fragment);
    assert_eq!(frame.header.payload_bit_len, 0);
    assert!(frame.payload.is_empty());
    assert_eq!(
        decode_control_frame(&frame, &cfg).unwrap(),
        Some(empty_disc)
    );

    let opaque_disc = ControlMessage::Discovery(DiscoveryMessage {
        payload: Bytes::from_static(b"\x01\x02probe"),
    });
    let frame = encode_control_frame(&opaque_disc, &cfg).unwrap();
    assert_eq!(frame.payload, Bytes::from_static(b"\x01\x02probe"));
    assert_eq!(
        decode_control_frame(&frame, &cfg).unwrap(),
        Some(opaque_disc)
    );

    let resp = ControlMessage::DiscoveryResponse(DiscoveryResponseMessage {
        payload: Bytes::from_static(b"\x04demo\x06server"),
    });
    let frame = encode_control_frame(&resp, &cfg).unwrap();
    assert_eq!(frame.header.message_type, NetMessageType::DiscoveryResponse);
    assert_eq!(frame.header.payload_bit_len, 12 * 8);
    assert_eq!(decode_control_frame(&frame, &cfg).unwrap(), Some(resp));
}

#[test]
fn handshake_wire_vectors_connect_response_established() {
    let cfg = ControlCodecConfig::default();

    let connect = ConnectMessage {
        app_id: "sample-app".to_owned(),
        unique_id: 0x0102_0304_0506_0708_i64,
        timestamp: 12.5_f32,
        hail: Bytes::from_static(b"opaque-hail"),
    };
    let frame = encode_control_frame(&ControlMessage::Connect(connect.clone()), &cfg).unwrap();
    assert_eq!(frame.header.message_type, NetMessageType::Connect);
    assert_eq!(frame.header.sequence_number, 0);
    assert!(!frame.header.is_fragment);

    let mut expected = BytesMut::new();
    expected.put_u8(10);
    expected.put_slice(b"sample-app");
    expected.put_i64_le(0x0102_0304_0506_0708_i64);
    expected.put_f32_le(12.5_f32);
    expected.put_slice(b"opaque-hail");
    assert_eq!(frame.payload, expected.freeze());
    assert_eq!(
        decode_control_frame(&frame, &cfg).unwrap(),
        Some(ControlMessage::Connect(connect))
    );

    let response = ConnectResponseMessage {
        app_id: "sample-app".to_owned(),
        unique_id: -42,
        timestamp: 99.25_f32,
        hail: Bytes::new(),
    };
    let frame =
        encode_control_frame(&ControlMessage::ConnectResponse(response.clone()), &cfg).unwrap();
    assert_eq!(frame.header.message_type, NetMessageType::ConnectResponse);
    assert_eq!(
        decode_control_frame(&frame, &cfg).unwrap(),
        Some(ControlMessage::ConnectResponse(response))
    );

    let est = ConnectionEstablishedMessage { timestamp: 100.5 };
    let frame =
        encode_control_frame(&ControlMessage::ConnectionEstablished(est.clone()), &cfg).unwrap();
    assert_eq!(
        frame.header.message_type,
        NetMessageType::ConnectionEstablished
    );
    assert_eq!(frame.payload.as_ref(), &100.5_f32.to_le_bytes());
    assert_eq!(
        decode_control_frame(&frame, &cfg).unwrap(),
        Some(ControlMessage::ConnectionEstablished(est))
    );
}

#[test]
fn ping_pong_and_disconnect_wire_vectors() {
    let cfg = ControlCodecConfig::default();

    let ping = PingMessage { ping_number: 0xAB };
    let frame = encode_control_frame(&ControlMessage::Ping(ping), &cfg).unwrap();
    assert_eq!(frame.header.message_type, NetMessageType::Ping);
    assert_eq!(frame.payload.as_ref(), &[0xAB]);
    assert_eq!(frame.header.payload_bit_len, 8);
    assert_eq!(
        decode_control_frame(&frame, &cfg).unwrap(),
        Some(ControlMessage::Ping(ping))
    );

    let pong = PongMessage {
        ping_number: 0xAB,
        remote_time: 4.75_f32,
    };
    let frame = encode_control_frame(&ControlMessage::Pong(pong), &cfg).unwrap();
    assert_eq!(frame.header.message_type, NetMessageType::Pong);
    let mut expected_pong = BytesMut::new();
    expected_pong.put_u8(0xAB);
    expected_pong.put_f32_le(4.75_f32);
    assert_eq!(frame.payload, expected_pong.freeze());
    assert_eq!(
        decode_control_frame(&frame, &cfg).unwrap(),
        Some(ControlMessage::Pong(pong))
    );

    let empty_disc = DisconnectMessage {
        reason: String::new(),
    };
    let frame =
        encode_control_frame(&ControlMessage::Disconnect(empty_disc.clone()), &cfg).unwrap();
    assert_eq!(frame.header.message_type, NetMessageType::Disconnect);
    assert_eq!(frame.payload.as_ref(), &[0x00]);
    assert_eq!(
        decode_control_frame(&frame, &cfg).unwrap(),
        Some(ControlMessage::Disconnect(empty_disc))
    );

    let utf8_disc = DisconnectMessage {
        reason: "Сервер перезапускается".to_owned(),
    };
    let frame = encode_control_frame(&ControlMessage::Disconnect(utf8_disc.clone()), &cfg).unwrap();
    assert_eq!(
        decode_control_frame(&frame, &cfg).unwrap(),
        Some(ControlMessage::Disconnect(utf8_disc))
    );
}

#[test]
fn provisional_expand_mtu_modes_preserve_unknown_framing_and_wire_ids() {
    assert_eq!(EXPAND_MTU_LEGACY_REQUEST_ID, 140);
    assert_eq!(EXPAND_MTU_LEGACY_SUCCESS_ID, 141);
    assert_eq!(EXPAND_MTU_MODERN_REQUEST_ID, 142);
    assert_eq!(EXPAND_MTU_MODERN_SUCCESS_ID, 143);
    assert_eq!(MIN_EXPAND_MTU_SIZE, FRAME_HEADER_LEN + 4);
    assert_eq!(MAX_EXPAND_MTU_SIZE, 8_191);

    for raw in 140..=143 {
        assert_eq!(NetMessageType::from_wire(raw), NetMessageType::Unknown(raw));
    }

    let cases = [
        (ExpandMtuMode::Legacy140_141, 140u8, 141u8),
        (ExpandMtuMode::Modern142_143, 142u8, 143u8),
        (ExpandMtuMode::custom(200, 201).unwrap(), 200u8, 201u8),
    ];

    for (mode, req_id, ok_id) in cases {
        let cfg = ControlCodecConfig::default()
            .with_expand_mtu_mode(mode)
            .unwrap();
        let req = ControlMessage::ExpandMtuRequest(ExpandMtuRequestMessage { target_mtu: 1472 });
        let req_frame = encode_control_frame(&req, &cfg).unwrap();
        assert_eq!(
            req_frame.header.message_type,
            NetMessageType::Unknown(req_id)
        );
        assert_eq!(req_frame.payload.len(), 1472);
        assert_eq!(req_frame.wire_len(), FRAME_HEADER_LEN + 1472);
        assert!(req_frame.payload.iter().all(|&b| b == 0));
        assert_eq!(decode_control_frame(&req_frame, &cfg).unwrap(), Some(req));

        let ok = ControlMessage::ExpandMtuSuccess(ExpandMtuSuccessMessage {
            confirmed_mtu: 1472,
        });
        let ok_frame = encode_control_frame(&ok, &cfg).unwrap();
        assert_eq!(ok_frame.header.message_type, NetMessageType::Unknown(ok_id));
        assert_eq!(ok_frame.wire_len(), FRAME_HEADER_LEN + 4);
        assert_eq!(ok_frame.payload.as_ref(), &1472u32.to_le_bytes());
        assert_eq!(decode_control_frame(&ok_frame, &cfg).unwrap(), Some(ok));

        let disabled_cfg = ControlCodecConfig::default();
        assert_eq!(
            decode_control_frame(&req_frame, &disabled_cfg).unwrap(),
            None
        );
        assert_eq!(
            decode_control_frame(&ok_frame, &disabled_cfg).unwrap(),
            None
        );
    }

    // Real C# Lidgren.Network Gen3 wire vectors (1760-byte ExpandMTURequest + ExpandMTUSuccess):
    let legacy_cfg = ControlCodecConfig::default()
        .with_expand_mtu_mode(ExpandMtuMode::Legacy140_141)
        .unwrap();
    let mut cs_req_wire = vec![0x8c, 0x00, 0x00, 0x00, 0x37];
    cs_req_wire.resize(5 + 1760, 0x00);
    let cs_req_frames = lidgren::DatagramConfig::new(2048)
        .unwrap()
        .decode_datagram(Bytes::from(cs_req_wire))
        .unwrap();
    assert_eq!(cs_req_frames.len(), 1);
    assert_eq!(
        decode_control_frame(&cs_req_frames[0], &legacy_cfg).unwrap(),
        Some(ControlMessage::ExpandMtuRequest(ExpandMtuRequestMessage {
            target_mtu: 1760
        }))
    );

    let cs_ok_wire = Bytes::from_static(&[0x8d, 0x00, 0x00, 0x20, 0x00, 0xe0, 0x06, 0x00, 0x00]);
    let cs_ok_frames = lidgren::DatagramConfig::new(2048)
        .unwrap()
        .decode_datagram(cs_ok_wire)
        .unwrap();
    assert_eq!(cs_ok_frames.len(), 1);
    assert_eq!(
        decode_control_frame(&cs_ok_frames[0], &legacy_cfg).unwrap(),
        Some(ControlMessage::ExpandMtuSuccess(ExpandMtuSuccessMessage {
            confirmed_mtu: 1760
        }))
    );
}

#[test]
fn provisional_expand_mtu_disabled_and_invalid_ids_rejected() {
    let disabled_cfg = ControlCodecConfig::default();
    let err = encode_control_frame(
        &ControlMessage::ExpandMtuRequest(ExpandMtuRequestMessage { target_mtu: 1400 }),
        &disabled_cfg,
    )
    .unwrap_err();
    assert_eq!(err, EncodeError::ExpandMtuDisabled);

    assert!(matches!(
        ExpandMtuMode::custom(140, 140),
        Err(ConfigError::InvalidExpandMtuIds { .. })
    ));
    assert!(matches!(
        ExpandMtuMode::custom(129, 141),
        Err(ConfigError::InvalidExpandMtuIds { .. })
    ));
    assert!(matches!(
        ExpandMtuMode::custom(140, 67),
        Err(ConfigError::InvalidExpandMtuIds { .. })
    ));
}

#[test]
fn control_codec_rejects_nonfinite_timestamps_fragments_and_wrong_lengths() {
    let cfg = ControlCodecConfig::default();

    for bad_ts in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        let err = encode_control_frame(
            &ControlMessage::ConnectionEstablished(ConnectionEstablishedMessage {
                timestamp: bad_ts,
            }),
            &cfg,
        )
        .unwrap_err();
        assert_eq!(err, EncodeError::NonFiniteTimestamp);

        let frame = Frame::new(
            NetMessageType::ConnectionEstablished,
            0,
            false,
            Bytes::copy_from_slice(&bad_ts.to_le_bytes()),
        )
        .unwrap();
        assert_eq!(
            decode_control_frame(&frame, &cfg).unwrap_err(),
            DecodeError::NonFiniteTimestamp
        );
    }

    let frag_ping = Frame::new(NetMessageType::Ping, 0, true, Bytes::from_static(&[1])).unwrap();
    assert!(matches!(
        decode_control_frame(&frag_ping, &cfg),
        Err(DecodeError::UnexpectedFragment {
            message_type: NetMessageType::Ping
        })
    ));

    let bad_ping = Frame::new(NetMessageType::Ping, 0, false, Bytes::from_static(&[1, 2])).unwrap();
    assert!(matches!(
        decode_control_frame(&bad_ping, &cfg),
        Err(DecodeError::InvalidControlPayloadLength {
            message_type: NetMessageType::Ping,
            expected: 1,
            actual: 2
        })
    ));

    let bad_pong = Frame::new(
        NetMessageType::Pong,
        0,
        false,
        Bytes::from_static(&[1, 0, 0]),
    )
    .unwrap();
    assert!(matches!(
        decode_control_frame(&bad_pong, &cfg),
        Err(DecodeError::InvalidControlPayloadLength {
            message_type: NetMessageType::Pong,
            expected: 5,
            actual: 3
        })
    ));

    let bad_est = Frame::new(
        NetMessageType::ConnectionEstablished,
        0,
        false,
        Bytes::from_static(&[0, 0, 0, 0, 1]),
    )
    .unwrap();
    assert!(matches!(
        decode_control_frame(&bad_est, &cfg),
        Err(DecodeError::InvalidControlPayloadLength {
            message_type: NetMessageType::ConnectionEstablished,
            expected: 4,
            actual: 5
        })
    ));

    let trailing_disc = Frame::new(
        NetMessageType::Disconnect,
        0,
        false,
        Bytes::from_static(&[0x02, b'o', b'k', 0xFF]),
    )
    .unwrap();
    assert!(matches!(
        decode_control_frame(&trailing_disc, &cfg),
        Err(DecodeError::TrailingBytes {
            message_type: NetMessageType::Disconnect,
            trailing: 1
        })
    ));

    let empty_disc = Frame::new(NetMessageType::Disconnect, 0, false, Bytes::new()).unwrap();
    assert!(matches!(
        decode_control_frame(&empty_disc, &cfg),
        Err(DecodeError::UnexpectedEof { .. })
    ));

    let non_aligned_ping =
        Frame::with_bit_len(NetMessageType::Ping, 0, false, 7, Bytes::from_static(&[1])).unwrap();
    assert!(matches!(
        decode_control_frame(&non_aligned_ping, &cfg),
        Err(DecodeError::InvalidControlPayloadLength {
            message_type: NetMessageType::Ping,
            expected: 1,
            actual: 1
        })
    ));
}

#[test]
fn control_codec_enforces_payload_caps_and_expand_mtu_bounds() {
    let cfg = ControlCodecConfig::default()
        .with_max_string_len(16)
        .unwrap()
        .with_max_hail_bytes(8)
        .with_max_discovery_payload_bytes(8)
        .with_max_discovery_response_bytes(16)
        .with_expand_mtu_mode(ExpandMtuMode::Modern142_143)
        .unwrap();

    let huge_resp = ControlMessage::DiscoveryResponse(DiscoveryResponseMessage {
        payload: Bytes::from(vec![0xAA; 17]),
    });
    assert!(matches!(
        encode_control_frame(&huge_resp, &cfg),
        Err(EncodeError::ControlPayloadTooLarge { len: 17, max: 16 })
    ));
    let huge_resp_frame = Frame::new(
        NetMessageType::DiscoveryResponse,
        0,
        false,
        Bytes::from(vec![0xAA; 17]),
    )
    .unwrap();
    assert!(matches!(
        decode_control_frame(&huge_resp_frame, &cfg),
        Err(DecodeError::ControlPayloadTooLarge {
            message_type: NetMessageType::DiscoveryResponse,
            len: 17,
            max: 16
        })
    ));

    let huge_hail_connect = ControlMessage::Connect(ConnectMessage {
        app_id: "app".to_owned(),
        unique_id: 1,
        timestamp: 1.0,
        hail: Bytes::from(vec![0xBB; 9]),
    });
    assert!(matches!(
        encode_control_frame(&huge_hail_connect, &cfg),
        Err(EncodeError::ControlPayloadTooLarge { len: 9, max: 8 })
    ));

    let bad_mtu_frame = Frame::new(
        NetMessageType::Unknown(EXPAND_MTU_MODERN_REQUEST_ID),
        0,
        false,
        Bytes::from(vec![0u8; 8]),
    )
    .unwrap();
    assert!(matches!(
        decode_control_frame(&bad_mtu_frame, &cfg),
        Err(DecodeError::InvalidExpandMtuSize {
            declared: 8,
            frame_wire_len: 13
        })
    ));

    assert!(matches!(
        encode_control_frame(
            &ControlMessage::ExpandMtuRequest(ExpandMtuRequestMessage { target_mtu: 8 }),
            &cfg
        ),
        Err(EncodeError::InvalidExpandMtuTarget { target_mtu: 8, .. })
    ));
    assert!(matches!(
        encode_control_frame(
            &ControlMessage::ExpandMtuRequest(ExpandMtuRequestMessage {
                target_mtu: (MAX_EXPAND_MTU_SIZE + 1) as u32
            }),
            &cfg
        ),
        Err(EncodeError::InvalidExpandMtuTarget { .. })
    ));

    let data_frame = Frame::new(
        NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
        0,
        false,
        Bytes::from_static(b"data"),
    )
    .unwrap();
    assert_eq!(decode_control_frame(&data_frame, &cfg).unwrap(), None);

    assert_eq!(DEFAULT_MAX_HAIL_BYTES, 512);
    assert_eq!(DEFAULT_MAX_DISCOVERY_PAYLOAD_BYTES, 256);
    assert_eq!(DEFAULT_MAX_DISCOVERY_RESPONSE_BYTES, 512);
    assert_eq!(DEFAULT_MAX_TRACKED_IPS, 4096);
    assert!(duration_to_lidgren_time(Duration::from_secs(123_456)).is_finite());
}

// ---------------------------------------------------------------------------
// 2. Deterministic rate limiter unit tests (FR-01.7)
// ---------------------------------------------------------------------------

#[test]
fn ip_and_global_rate_limiters_enforce_burst_refill_and_anti_oom_cap() {
    assert!(matches!(
        RateLimitConfig::new(0, Duration::from_millis(100), 16),
        Err(ConfigError::ZeroLimit { field: "max_burst" })
    ));
    assert!(matches!(
        RateLimitConfig::new(4, Duration::ZERO, 16),
        Err(ConfigError::ZeroDuration {
            field: "refill_interval"
        })
    ));
    assert!(matches!(
        RateLimitConfig::new(4, Duration::from_millis(100), 0),
        Err(ConfigError::ZeroLimit {
            field: "max_tracked_ips"
        })
    ));

    let cfg = RateLimitConfig::new(3, Duration::from_millis(100), 4).unwrap();
    let mut ip_limiter = IpRateLimiter::new(cfg);
    let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let ip_b = IpAddr::V6(Ipv6Addr::LOCALHOST);

    let t0 = Duration::from_secs(1);
    assert!(ip_limiter.check_and_consume(ip_a, t0));
    assert!(ip_limiter.check_and_consume(ip_a, t0));
    assert!(ip_limiter.check_and_consume(ip_a, t0));
    assert!(!ip_limiter.check_and_consume(ip_a, t0));
    assert!(ip_limiter.check_and_consume(ip_b, t0));

    assert!(!ip_limiter.check_and_consume(ip_a, t0 + Duration::from_millis(99)));
    assert!(ip_limiter.check_and_consume(ip_a, t0 + Duration::from_millis(100)));
    assert!(!ip_limiter.check_and_consume(ip_a, t0 + Duration::from_millis(100)));

    for i in 0..50u8 {
        let spoofed = IpAddr::V4(Ipv4Addr::new(192, 0, 2, i));
        let _ =
            ip_limiter.check_and_consume(spoofed, t0 + Duration::from_millis(100 + u64::from(i)));
        assert!(ip_limiter.tracked_ip_count() <= 4);
    }

    ip_limiter.prune_recovered(t0 + Duration::from_secs(10));
    assert_eq!(ip_limiter.tracked_ip_count(), 0);

    let mut global = GlobalRateLimiter::new(2, Duration::from_millis(50)).unwrap();
    assert_eq!(global.available_tokens(t0), 2);
    assert!(global.check_and_consume(t0));
    assert!(global.check_and_consume(t0));
    assert!(!global.check_and_consume(t0));
    assert!(global.check_and_consume(t0 + Duration::from_millis(50)));
    assert!(!global.check_and_consume(t0 + Duration::from_millis(50)));
}

// ---------------------------------------------------------------------------
// 3. Proptest roundtrip & fuzz for control message codecs
// ---------------------------------------------------------------------------

fn arb_finite_f32() -> impl Strategy<Value = f32> {
    prop_oneof![prop::num::f32::NORMAL, Just(0.0f32), Just(-0.0f32)]
}

fn arb_expand_mode() -> impl Strategy<Value = ExpandMtuMode> {
    prop_oneof![
        Just(ExpandMtuMode::Legacy140_141),
        Just(ExpandMtuMode::Modern142_143),
        Just(ExpandMtuMode::Custom {
            request_id: 220,
            success_id: 221,
        }),
    ]
}

fn arb_control_message() -> impl Strategy<Value = ControlMessage> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..=128).prop_map(|v| ControlMessage::Discovery(
            DiscoveryMessage {
                payload: Bytes::from(v)
            }
        )),
        prop::collection::vec(any::<u8>(), 0..=256).prop_map(|v| {
            ControlMessage::DiscoveryResponse(DiscoveryResponseMessage {
                payload: Bytes::from(v),
            })
        }),
        (
            ".{0,48}",
            any::<i64>(),
            arb_finite_f32(),
            prop::collection::vec(any::<u8>(), 0..=128)
        )
            .prop_map(|(app_id, unique_id, timestamp, hail)| {
                ControlMessage::Connect(ConnectMessage {
                    app_id,
                    unique_id,
                    timestamp,
                    hail: Bytes::from(hail),
                })
            }),
        (
            ".{0,48}",
            any::<i64>(),
            arb_finite_f32(),
            prop::collection::vec(any::<u8>(), 0..=128)
        )
            .prop_map(|(app_id, unique_id, timestamp, hail)| {
                ControlMessage::ConnectResponse(ConnectResponseMessage {
                    app_id,
                    unique_id,
                    timestamp,
                    hail: Bytes::from(hail),
                })
            }),
        arb_finite_f32().prop_map(|timestamp| {
            ControlMessage::ConnectionEstablished(ConnectionEstablishedMessage { timestamp })
        }),
        any::<u8>().prop_map(|ping_number| ControlMessage::Ping(PingMessage { ping_number })),
        (any::<u8>(), arb_finite_f32()).prop_map(|(ping_number, remote_time)| {
            ControlMessage::Pong(PongMessage {
                ping_number,
                remote_time,
            })
        }),
        ".{0,64}".prop_map(|reason| ControlMessage::Disconnect(DisconnectMessage { reason })),
        (MIN_EXPAND_MTU_SIZE as u32..=2048u32).prop_map(|target_mtu| {
            ControlMessage::ExpandMtuRequest(ExpandMtuRequestMessage { target_mtu })
        }),
        (MIN_EXPAND_MTU_SIZE as u32..=MAX_EXPAND_MTU_SIZE as u32).prop_map(|confirmed_mtu| {
            ControlMessage::ExpandMtuSuccess(ExpandMtuSuccessMessage { confirmed_mtu })
        }),
    ]
}

proptest! {
    #[test]
    fn control_message_roundtrip(
        msg in arb_control_message(),
        mode in arb_expand_mode(),
    ) {
        let cfg = ControlCodecConfig::default()
            .with_expand_mtu_mode(mode)
            .unwrap();
        let frame = encode_control_frame(&msg, &cfg).unwrap();
        let decoded = decode_control_frame(&frame, &cfg).unwrap();
        prop_assert_eq!(decoded, Some(msg));
    }

    #[test]
    fn control_decoder_never_panics_on_arbitrary_frames(
        raw_type in any::<u8>(),
        seq in 0u16..=0x7FFF,
        is_fragment in any::<bool>(),
        payload in prop::collection::vec(any::<u8>(), 0..=256),
        mode in prop_oneof![Just(ExpandMtuMode::Disabled), arb_expand_mode()],
    ) {
        let cfg = ControlCodecConfig::default()
            .with_expand_mtu_mode(mode)
            .unwrap();
        let frame = Frame {
            header: FrameHeader {
                message_type: NetMessageType::from_wire(raw_type),
                sequence_number: seq,
                is_fragment,
                payload_bit_len: (payload.len() * 8) as u16,
            },
            payload: Bytes::from(payload),
        };
        let _ = decode_control_frame(&frame, &cfg);
    }
}
