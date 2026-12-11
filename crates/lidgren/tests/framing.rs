//! Unit edge-case and property-based tests for Lidgren Gen3 framing (`M1.1`).

use bytes::{Bytes, BytesMut};
use lidgren::{
    ChannelId, ConfigError, DEFAULT_MAX_STRING_LEN, DEFAULT_MTU, DatagramConfig, DecodeError,
    EncodeError, FRAME_HEADER_LEN, Frame, FrameHeader, MAX_BYTE_ALIGNED_PAYLOAD_LEN,
    MAX_CHANNEL_ID, MAX_MTU, MAX_PAYLOAD_BIT_LEN, MAX_PAYLOAD_BYTE_LEN, MAX_SEQUENCE_NUMBER,
    MAX_VARUINT32_LEN, MIN_MTU, NetMessageType, decode_str, decode_string, decode_varuint32,
    encode_string, encode_varuint32, encoded_varuint32_len, payload_byte_len,
};
use proptest::prelude::*;

// ---------------------------------------------------------------------------
// 1. LEB128 varuint32 unit tests
// ---------------------------------------------------------------------------

#[test]
fn varuint32_known_wire_vectors() {
    let cases: &[(u32, &[u8])] = &[
        (0, &[0x00]),
        (1, &[0x01]),
        (127, &[0x7F]),
        (128, &[0x80, 0x01]),
        (16_383, &[0xFF, 0x7F]),
        (16_384, &[0x80, 0x80, 0x01]),
        (2_097_151, &[0xFF, 0xFF, 0x7F]),
        (2_097_152, &[0x80, 0x80, 0x80, 0x01]),
        (268_435_455, &[0xFF, 0xFF, 0xFF, 0x7F]),
        (268_435_456, &[0x80, 0x80, 0x80, 0x80, 0x01]),
        (u32::MAX, &[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]),
    ];

    for &(value, expected) in cases {
        assert_eq!(encoded_varuint32_len(value), expected.len());
        assert!(expected.len() <= MAX_VARUINT32_LEN);

        let mut buf = BytesMut::new();
        encode_varuint32(value, &mut buf);
        assert_eq!(&buf[..], expected, "encode mismatch for {value}");

        let mut cursor = &buf[..];
        let decoded = decode_varuint32(&mut cursor).expect("valid varuint32 must decode");
        assert_eq!(decoded, value);
        assert!(cursor.is_empty());
    }
}

#[test]
fn varuint32_sequential_decode_preserves_remaining_bytes() {
    let mut buf = BytesMut::new();
    encode_varuint32(0, &mut buf);
    encode_varuint32(300, &mut buf);
    encode_varuint32(u32::MAX, &mut buf);
    buf.extend_from_slice(&[0xDE, 0xAD]);

    let mut cursor = &buf[..];
    assert_eq!(decode_varuint32(&mut cursor).unwrap(), 0);
    assert_eq!(decode_varuint32(&mut cursor).unwrap(), 300);
    assert_eq!(decode_varuint32(&mut cursor).unwrap(), u32::MAX);
    assert_eq!(cursor, &[0xDE, 0xAD]);

    // Non-canonical (overlong) 2-byte and 5-byte zero encodings are tolerated safely within 5 bytes.
    let mut overlong_2: &[u8] = &[0x80, 0x00, 0xAA];
    assert_eq!(decode_varuint32(&mut overlong_2).unwrap(), 0);
    assert_eq!(overlong_2, &[0xAA]);

    let mut overlong_5: &[u8] = &[0x80, 0x80, 0x80, 0x80, 0x00];
    assert_eq!(decode_varuint32(&mut overlong_5).unwrap(), 0);
    assert!(overlong_5.is_empty());
}

#[test]
fn varuint32_rejects_truncated_and_overflow_without_advancing_cursor() {
    let truncated_cases: &[&[u8]] = &[
        &[],
        &[0x80],
        &[0x80, 0x80],
        &[0x80, 0x80, 0x80],
        &[0x80, 0x80, 0x80, 0x80],
    ];
    for &input in truncated_cases {
        let mut cursor = input;
        let err = decode_varuint32(&mut cursor).unwrap_err();
        assert!(
            matches!(err, DecodeError::UnexpectedEof { .. }),
            "expected UnexpectedEof for {input:?}, got {err:?}"
        );
        assert_eq!(cursor, input, "cursor must remain unmodified on error");
    }

    let overflow_cases: &[&[u8]] = &[
        &[0x80, 0x80, 0x80, 0x80, 0x10],
        &[0xFF, 0xFF, 0xFF, 0xFF, 0x10],
        &[0xFF, 0xFF, 0xFF, 0xFF, 0x7F],
        &[0x80, 0x80, 0x80, 0x80, 0x80, 0x00],
        &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
    ];
    for &input in overflow_cases {
        let mut cursor = input;
        let err = decode_varuint32(&mut cursor).unwrap_err();
        assert_eq!(
            err,
            DecodeError::VarUintOverflow,
            "expected VarUintOverflow for {input:?}"
        );
        assert_eq!(cursor, input, "cursor must remain unmodified on error");
    }
}

// ---------------------------------------------------------------------------
// 2. Lidgren UTF-8 string unit tests
// ---------------------------------------------------------------------------

#[test]
fn lidgren_string_roundtrip_empty_ascii_and_utf8() {
    let samples = [
        "",
        "LidgrenGen3",
        "Привет, мир! 🌾",
        "a".repeat(200).as_str(),
    ]
    .map(str::to_owned);

    for sample in &samples {
        let mut buf = BytesMut::new();
        encode_string(sample, DEFAULT_MAX_STRING_LEN, &mut buf).unwrap();

        if sample.is_empty() {
            assert_eq!(&buf[..], &[0x00]);
        }

        let mut cursor = &buf[..];
        let borrowed = decode_str(&mut cursor, DEFAULT_MAX_STRING_LEN).unwrap();
        assert_eq!(borrowed, sample);
        assert!(cursor.is_empty());

        let mut cursor2 = &buf[..];
        let owned = decode_string(&mut cursor2, DEFAULT_MAX_STRING_LEN).unwrap();
        assert_eq!(owned, *sample);
        assert!(cursor2.is_empty());
    }
}

#[test]
fn lidgren_string_enforces_hard_limits_and_anti_oom() {
    let mut buf = BytesMut::new();
    encode_string("abcd", 4, &mut buf).unwrap();
    let mut cursor = &buf[..];
    assert_eq!(decode_string(&mut cursor, 4).unwrap(), "abcd");

    let mut enc_buf = BytesMut::new();
    assert_eq!(
        encode_string("abcde", 4, &mut enc_buf).unwrap_err(),
        EncodeError::StringTooLong { len: 5, max: 4 }
    );
    assert!(enc_buf.is_empty());

    // Decode rejects declared length exceeding max_bytes before reading payload.
    let mut cursor_over = &buf[..];
    assert_eq!(
        decode_string(&mut cursor_over, 3).unwrap_err(),
        DecodeError::StringTooLong { len: 4, max: 3 }
    );
    assert_eq!(cursor_over, &buf[..]);

    // Anti-OOM: tiny 5-byte buffer claiming u32::MAX bytes must fail cleanly without allocating.
    let oom_attack: &[u8] = &[0xFF, 0xFF, 0xFF, 0xFF, 0x0F];
    let mut cursor_oom = oom_attack;
    assert_eq!(
        decode_string(&mut cursor_oom, DEFAULT_MAX_STRING_LEN).unwrap_err(),
        DecodeError::StringTooLong {
            len: u32::MAX as usize,
            max: DEFAULT_MAX_STRING_LEN,
        }
    );
    assert_eq!(cursor_oom, oom_attack);

    // Zero max_bytes allows empty string and rejects 1-byte string.
    let mut zero_buf = BytesMut::new();
    encode_string("", 0, &mut zero_buf).unwrap();
    assert_eq!(&zero_buf[..], &[0x00]);
    let mut zero_cursor = &zero_buf[..];
    assert_eq!(decode_string(&mut zero_cursor, 0).unwrap(), "");
    assert_eq!(
        encode_string("a", 0, &mut zero_buf).unwrap_err(),
        EncodeError::StringTooLong { len: 1, max: 0 }
    );
    let mut one_byte: &[u8] = &[0x01, b'a'];
    assert_eq!(
        decode_string(&mut one_byte, 0).unwrap_err(),
        DecodeError::StringTooLong { len: 1, max: 0 }
    );
}

#[test]
fn lidgren_string_rejects_truncated_and_invalid_utf8() {
    let truncated: &[u8] = &[10, b'a', b'b', b'c', b'd'];
    let mut cursor = truncated;
    assert_eq!(
        decode_string(&mut cursor, 64).unwrap_err(),
        DecodeError::UnexpectedEof {
            needed: 10,
            available: 4,
        }
    );
    assert_eq!(cursor, truncated);

    let bad_utf8: &[u8] = &[2, 0xFF, 0xFE];
    let mut cursor_utf8 = bad_utf8;
    assert!(matches!(
        decode_string(&mut cursor_utf8, 64).unwrap_err(),
        DecodeError::InvalidUtf8(_)
    ));
    assert_eq!(cursor_utf8, bad_utf8);
}

// ---------------------------------------------------------------------------
// 3. NetMessageType and ChannelId unit tests
// ---------------------------------------------------------------------------

#[test]
fn channel_id_validates_range_0_to_31() {
    for ch in 0..=MAX_CHANNEL_ID {
        let id = ChannelId::new(ch).expect("0..=31 must be valid");
        assert_eq!(id.get(), ch);
    }
    for ch in (MAX_CHANNEL_ID + 1)..=u8::MAX {
        assert_eq!(ChannelId::new(ch), None);
    }
}

#[test]
fn net_message_type_known_discriminants() {
    let known: &[(u8, NetMessageType)] = &[
        (0, NetMessageType::Unconnected),
        (1, NetMessageType::UserUnreliable),
        (2, NetMessageType::UserSequenced(ChannelId::ZERO)),
        (
            33,
            NetMessageType::UserSequenced(ChannelId::new(31).unwrap()),
        ),
        (34, NetMessageType::UserReliableUnordered),
        (35, NetMessageType::UserReliableSequenced(ChannelId::ZERO)),
        (
            66,
            NetMessageType::UserReliableSequenced(ChannelId::new(31).unwrap()),
        ),
        (67, NetMessageType::RELIABLE_ORDERED_CHANNEL_0),
        (
            98,
            NetMessageType::UserReliableOrdered(ChannelId::new(31).unwrap()),
        ),
        (129, NetMessageType::Ping),
        (130, NetMessageType::Pong),
        (131, NetMessageType::Connect),
        (132, NetMessageType::ConnectResponse),
        (133, NetMessageType::ConnectionEstablished),
        (134, NetMessageType::Acknowledge),
        (135, NetMessageType::Disconnect),
        (136, NetMessageType::Discovery),
        (137, NetMessageType::DiscoveryResponse),
    ];

    for &(raw, expected) in known {
        assert_eq!(NetMessageType::from_wire(raw), expected);
        assert_eq!(expected.to_wire(), raw);
    }
}

#[test]
fn net_message_type_full_u8_roundtrip_and_unknown_preservation() {
    // Revision-dependent ExpandMTU IDs and other unrecognized IDs decode into Unknown(u8).
    for raw in [99u8, 128, 138, 139, 140, 141, 142, 143, 255] {
        assert_eq!(NetMessageType::from_wire(raw), NetMessageType::Unknown(raw));
        assert_eq!(NetMessageType::Unknown(raw).to_wire(), raw);
    }

    for raw in 0u8..=u8::MAX {
        let parsed = NetMessageType::from_wire(raw);
        assert_eq!(parsed.to_wire(), raw);
        assert_eq!(u8::from(NetMessageType::from(raw)), raw);
        assert_eq!(parsed.is_user_channel(), (1..=98).contains(&raw));
        assert_eq!(parsed.is_library_message(), (129..=137).contains(&raw));
    }
}

// ---------------------------------------------------------------------------
// 4. 5-byte FrameHeader & Frame unit tests
// ---------------------------------------------------------------------------

#[test]
fn frame_header_wire_layout_vectors_and_boundary_seq() {
    let cases: &[(NetMessageType, u16, bool, u16, [u8; 5])] = &[
        (
            NetMessageType::Discovery,
            0,
            false,
            0,
            [136, 0x00, 0x00, 0x00, 0x00],
        ),
        (
            NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
            0,
            true,
            1,
            [67, 0x01, 0x00, 0x01, 0x00],
        ),
        (
            NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
            1,
            false,
            8,
            [67, 0x02, 0x00, 0x08, 0x00],
        ),
        (
            NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
            127,
            true,
            13,
            [67, 0xFF, 0x00, 0x0D, 0x00],
        ),
        (
            NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
            128,
            false,
            256,
            [67, 0x00, 0x01, 0x00, 0x01],
        ),
        (
            NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
            1023,
            true,
            8000,
            [67, 0xFF, 0x07, 0x40, 0x1F],
        ),
        (
            NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
            1024,
            false,
            65_528,
            [67, 0x00, 0x08, 0xF8, 0xFF],
        ),
        (
            NetMessageType::Unknown(142),
            MAX_SEQUENCE_NUMBER,
            true,
            MAX_PAYLOAD_BIT_LEN,
            [142, 0xFF, 0xFF, 0xFF, 0xFF],
        ),
    ];

    for &(msg_type, seq, is_frag, bit_len, expected) in cases {
        let header = FrameHeader::new(msg_type, seq, is_frag, bit_len).unwrap();
        let mut buf = BytesMut::new();
        header.encode(&mut buf).unwrap();
        assert_eq!(&buf[..], &expected, "header wire mismatch for seq={seq}");

        let mut cursor = &buf[..];
        let decoded = FrameHeader::decode(&mut cursor).unwrap();
        assert_eq!(decoded, header);
        assert!(cursor.is_empty());
    }
}

#[test]
fn payload_bit_len_to_bytes_handles_u16_max_without_overflow() {
    assert_eq!(payload_byte_len(0), 0);
    assert_eq!(payload_byte_len(1), 1);
    assert_eq!(payload_byte_len(7), 1);
    assert_eq!(payload_byte_len(8), 1);
    assert_eq!(payload_byte_len(9), 2);
    assert_eq!(payload_byte_len(65_528), MAX_BYTE_ALIGNED_PAYLOAD_LEN);
    assert_eq!(payload_byte_len(65_529), MAX_PAYLOAD_BYTE_LEN);
    assert_eq!(payload_byte_len(u16::MAX), MAX_PAYLOAD_BYTE_LEN);
    assert_eq!(MAX_BYTE_ALIGNED_PAYLOAD_LEN, 8_191);
    assert_eq!(MAX_PAYLOAD_BYTE_LEN, 8_192);
}

#[test]
fn frame_and_header_reject_seq_and_bit_length_overflows() {
    for bad_seq in [MAX_SEQUENCE_NUMBER + 1, u16::MAX] {
        assert_eq!(
            FrameHeader::new(NetMessageType::Ping, bad_seq, false, 0).unwrap_err(),
            EncodeError::SequenceNumberOutOfRange {
                sequence_number: bad_seq,
                max: MAX_SEQUENCE_NUMBER,
            }
        );

        let raw_header = FrameHeader {
            message_type: NetMessageType::Ping,
            sequence_number: bad_seq,
            is_fragment: false,
            payload_bit_len: 0,
        };
        let mut buf = BytesMut::new();
        assert_eq!(
            raw_header.encode(&mut buf).unwrap_err(),
            EncodeError::SequenceNumberOutOfRange {
                sequence_number: bad_seq,
                max: MAX_SEQUENCE_NUMBER,
            }
        );
        assert!(buf.is_empty());

        assert_eq!(
            Frame::new(NetMessageType::Ping, bad_seq, false, Bytes::new()).unwrap_err(),
            EncodeError::SequenceNumberOutOfRange {
                sequence_number: bad_seq,
                max: MAX_SEQUENCE_NUMBER,
            }
        );
    }

    // 8191 bytes = 65528 bits fits in u16; 8192 bytes = 65536 bits overflows u16.
    let ok_frame = Frame::new(
        NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
        0,
        false,
        Bytes::from(vec![0xAA; MAX_BYTE_ALIGNED_PAYLOAD_LEN]),
    )
    .unwrap();
    assert_eq!(ok_frame.header.payload_bit_len, 65_528);

    assert_eq!(
        Frame::new(
            NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
            0,
            false,
            Bytes::from(vec![0xAA; MAX_PAYLOAD_BYTE_LEN]),
        )
        .unwrap_err(),
        EncodeError::PayloadTooLarge {
            byte_len: MAX_PAYLOAD_BYTE_LEN,
            max_bytes: MAX_BYTE_ALIGNED_PAYLOAD_LEN,
        }
    );

    // Non-byte-aligned 65535-bit payload with 8192 bytes is valid via with_bit_len.
    let max_bits_frame = Frame::with_bit_len(
        NetMessageType::Unknown(140),
        42,
        true,
        u16::MAX,
        Bytes::from(vec![0x55; MAX_PAYLOAD_BYTE_LEN]),
    )
    .unwrap();
    assert_eq!(max_bits_frame.header.payload_bit_len, u16::MAX);
    assert_eq!(max_bits_frame.wire_len(), FRAME_HEADER_LEN + 8_192);

    // Mismatched byte slice length vs declared bit length must fail on construction and encode.
    assert_eq!(
        Frame::with_bit_len(
            NetMessageType::Ping,
            0,
            false,
            9,
            Bytes::from_static(&[0x01]),
        )
        .unwrap_err(),
        EncodeError::PayloadLengthMismatch {
            payload_bit_len: 9,
            expected_bytes: 2,
            actual_bytes: 1,
        }
    );

    let broken_frame = Frame {
        header: FrameHeader {
            message_type: NetMessageType::Ping,
            sequence_number: 0,
            is_fragment: false,
            payload_bit_len: 16,
        },
        payload: Bytes::from_static(&[0x01]),
    };
    let mut out = BytesMut::new();
    assert_eq!(
        broken_frame.encode(&mut out).unwrap_err(),
        EncodeError::PayloadLengthMismatch {
            payload_bit_len: 16,
            expected_bytes: 2,
            actual_bytes: 1,
        }
    );
    assert!(out.is_empty());
}

#[test]
fn frame_decode_rejects_truncated_buffers_without_consuming() {
    for len in 0..FRAME_HEADER_LEN {
        let mut raw = Bytes::from(vec![0u8; len]);
        assert_eq!(
            Frame::decode(&mut raw).unwrap_err(),
            DecodeError::UnexpectedEof {
                needed: FRAME_HEADER_LEN,
                available: len,
            }
        );
        assert_eq!(raw.len(), len);
    }

    // Header declares 17 bits (3 bytes), only 2 payload bytes present.
    let mut truncated_payload = Bytes::from_static(&[67, 0x00, 0x00, 17, 0x00, 0xAA, 0xBB]);
    assert_eq!(
        Frame::decode(&mut truncated_payload).unwrap_err(),
        DecodeError::UnexpectedEof {
            needed: FRAME_HEADER_LEN + 3,
            available: FRAME_HEADER_LEN + 2,
        }
    );
    assert_eq!(truncated_payload.len(), 7);
}

// ---------------------------------------------------------------------------
// 5. Multi-frame UDP datagram unit tests
// ---------------------------------------------------------------------------

#[test]
fn datagram_config_validates_mtu_bounds() {
    assert_eq!(DatagramConfig::default().max_datagram_size(), DEFAULT_MTU);

    for bad in [0, 1, MIN_MTU - 1, MAX_MTU + 1] {
        assert_eq!(
            DatagramConfig::new(bad).unwrap_err(),
            ConfigError::InvalidMtu {
                mtu: bad,
                min: MIN_MTU,
                max: MAX_MTU,
            }
        );
    }

    for good in [MIN_MTU, DEFAULT_MTU, 4096, MAX_MTU] {
        let cfg = DatagramConfig::new(good).unwrap();
        assert_eq!(cfg.max_datagram_size(), good);
    }
}

#[test]
fn datagram_packing_and_unpacking_multi_frame_and_mtu_boundaries() {
    let cfg = DatagramConfig::default();

    // Empty slice packs into 0 datagrams, while single-datagram encode rejects empty.
    assert!(cfg.pack_datagrams(&[]).unwrap().is_empty());
    assert_eq!(
        cfg.encode_datagram(&[]).unwrap_err(),
        EncodeError::EmptyDatagram
    );

    // Exact MTU boundary: 5B header + 1195B payload = 1200B fits; 1196B payload = 1201B fails.
    let exact_mtu_frame = Frame::new(
        NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
        1,
        false,
        Bytes::from(vec![0x11; DEFAULT_MTU - FRAME_HEADER_LEN]),
    )
    .unwrap();
    let dgram = cfg
        .encode_datagram(std::slice::from_ref(&exact_mtu_frame))
        .unwrap();
    assert_eq!(dgram.len(), DEFAULT_MTU);
    assert_eq!(cfg.decode_datagram(dgram).unwrap(), vec![exact_mtu_frame]);

    let oversized_frame = Frame::new(
        NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
        2,
        false,
        Bytes::from(vec![0x22; DEFAULT_MTU - FRAME_HEADER_LEN + 1]),
    )
    .unwrap();
    assert_eq!(
        cfg.pack_datagrams(std::slice::from_ref(&oversized_frame))
            .unwrap_err(),
        EncodeError::FrameExceedsMtu {
            frame_len: DEFAULT_MTU + 1,
            max_datagram_size: DEFAULT_MTU,
        }
    );

    // Greedy packing: [600, 600] -> 1 datagram; [600, 601] -> 2 datagrams; [500, 500, 500] -> [1000, 500].
    let f600 = Frame::new(NetMessageType::Ping, 0, false, Bytes::from(vec![0x01; 595])).unwrap();
    let f601 = Frame::new(NetMessageType::Pong, 1, false, Bytes::from(vec![0x02; 596])).unwrap();
    let f500 = Frame::with_bit_len(
        NetMessageType::Unknown(141),
        7,
        true,
        495 * 8 - 3,
        Bytes::from(vec![0x03; 495]),
    )
    .unwrap();

    let d1 = cfg.pack_datagrams(&[f600.clone(), f600.clone()]).unwrap();
    assert_eq!(d1.len(), 1);
    assert_eq!(d1[0].len(), 1200);
    assert_eq!(
        cfg.decode_datagram(d1[0].clone()).unwrap(),
        vec![f600.clone(), f600.clone()]
    );

    let d2 = cfg.pack_datagrams(&[f600.clone(), f601.clone()]).unwrap();
    assert_eq!(d2.len(), 2);
    assert_eq!(d2[0].len(), 600);
    assert_eq!(d2[1].len(), 601);
    assert_eq!(
        cfg.encode_datagram(&[f600, f601]).unwrap_err(),
        EncodeError::DatagramTooLarge {
            len: 1201,
            max: DEFAULT_MTU,
        }
    );

    // Invalid manually constructed frames are rejected by datagram encoders.
    let bad_seq_frame = Frame {
        header: FrameHeader {
            message_type: NetMessageType::Ping,
            sequence_number: MAX_SEQUENCE_NUMBER + 1,
            is_fragment: false,
            payload_bit_len: 0,
        },
        payload: Bytes::new(),
    };
    assert_eq!(
        cfg.encode_datagram(std::slice::from_ref(&bad_seq_frame))
            .unwrap_err(),
        EncodeError::SequenceNumberOutOfRange {
            sequence_number: MAX_SEQUENCE_NUMBER + 1,
            max: MAX_SEQUENCE_NUMBER,
        }
    );
    assert_eq!(
        cfg.pack_datagrams(&[bad_seq_frame]).unwrap_err(),
        EncodeError::SequenceNumberOutOfRange {
            sequence_number: MAX_SEQUENCE_NUMBER + 1,
            max: MAX_SEQUENCE_NUMBER,
        }
    );

    let d3 = cfg
        .pack_datagrams(&[f500.clone(), f500.clone(), f500.clone()])
        .unwrap();
    assert_eq!(d3.len(), 2);
    assert_eq!(d3[0].len(), 1000);
    assert_eq!(d3[1].len(), 500);

    let mut decoded_all = Vec::new();
    for raw in d3 {
        decoded_all.extend(cfg.decode_datagram(raw).unwrap());
    }
    assert_eq!(decoded_all, vec![f500.clone(), f500.clone(), f500]);
}

#[test]
fn datagram_supports_expanded_mtu_including_max_bit_len_frame() {
    let expanded = DatagramConfig::new(8_200).unwrap();
    let huge_frame = Frame::with_bit_len(
        NetMessageType::Unknown(143),
        MAX_SEQUENCE_NUMBER,
        true,
        MAX_PAYLOAD_BIT_LEN,
        Bytes::from(vec![0x7A; MAX_PAYLOAD_BYTE_LEN]),
    )
    .unwrap();

    let encoded = expanded
        .encode_datagram(std::slice::from_ref(&huge_frame))
        .unwrap();
    assert_eq!(encoded.len(), FRAME_HEADER_LEN + MAX_PAYLOAD_BYTE_LEN);
    assert_eq!(
        expanded.decode_datagram(encoded.clone()).unwrap(),
        vec![huge_frame]
    );

    // Default 1200-byte MTU rejects the expanded datagram before parsing.
    assert_eq!(
        DatagramConfig::default()
            .decode_datagram(encoded)
            .unwrap_err(),
        DecodeError::DatagramTooLarge {
            len: FRAME_HEADER_LEN + MAX_PAYLOAD_BYTE_LEN,
            max: DEFAULT_MTU,
        }
    );
}

#[test]
fn datagram_decode_rejects_empty_oversized_and_truncated_frames() {
    let cfg = DatagramConfig::default();

    assert_eq!(
        cfg.decode_datagram(Bytes::new()).unwrap_err(),
        DecodeError::EmptyDatagram
    );
    assert_eq!(
        cfg.decode_datagram_slice(&[]).unwrap_err(),
        DecodeError::EmptyDatagram
    );

    let too_big = vec![0u8; DEFAULT_MTU + 1];
    assert_eq!(
        cfg.decode_datagram_slice(&too_big).unwrap_err(),
        DecodeError::DatagramTooLarge {
            len: DEFAULT_MTU + 1,
            max: DEFAULT_MTU,
        }
    );

    // First frame header truncated (3 bytes).
    assert_eq!(
        cfg.decode_datagram_slice(&[136, 0, 0]).unwrap_err(),
        DecodeError::TruncatedFrameHeader {
            offset: 0,
            available: 3,
        }
    );

    // Valid 5-byte Discovery frame followed by 2 stray bytes.
    assert_eq!(
        cfg.decode_datagram_slice(&[136, 0, 0, 0, 0, 0xAA, 0xBB])
            .unwrap_err(),
        DecodeError::TruncatedFrameHeader {
            offset: 5,
            available: 2,
        }
    );

    // Valid 6-byte frame (1 byte payload = 8 bits), then frame declaring 25 bits (4 bytes) with only 2 available.
    let truncated_second_payload = [129, 0, 0, 8, 0, 0xFF, 67, 2, 0, 25, 0, 0x11, 0x22];
    assert_eq!(
        cfg.decode_datagram_slice(&truncated_second_payload)
            .unwrap_err(),
        DecodeError::TruncatedFramePayload {
            offset: 6,
            needed: 4,
            available: 2,
        }
    );
}

// ---------------------------------------------------------------------------
// 6. Property-based tests (proptest)
// ---------------------------------------------------------------------------

fn arb_frame(max_payload_bytes: usize) -> impl Strategy<Value = Frame> {
    (
        any::<u8>(),
        0u16..=MAX_SEQUENCE_NUMBER,
        any::<bool>(),
        proptest::collection::vec(any::<u8>(), 0..=max_payload_bytes),
        0u8..8u8,
    )
        .prop_map(|(raw_type, seq, is_fragment, payload, unused_bits)| {
            let payload_bit_len = if payload.is_empty() {
                0
            } else {
                let full_bits = payload.len() * 8;
                let max_bits = usize::from(MAX_PAYLOAD_BIT_LEN);
                let upper = full_bits.min(max_bits);
                let lower = (payload.len() - 1) * 8 + 1;
                let candidate = full_bits.saturating_sub(usize::from(unused_bits));
                u16::try_from(candidate.clamp(lower, upper)).unwrap_or(MAX_PAYLOAD_BIT_LEN)
            };
            Frame {
                header: FrameHeader {
                    message_type: NetMessageType::from_wire(raw_type),
                    sequence_number: seq,
                    is_fragment,
                    payload_bit_len,
                },
                payload: Bytes::from(payload),
            }
        })
}

proptest! {
    #[test]
    fn prop_varuint32_roundtrip(value in any::<u32>()) {
        let mut buf = BytesMut::new();
        encode_varuint32(value, &mut buf);
        prop_assert_eq!(buf.len(), encoded_varuint32_len(value));
        prop_assert!(buf.len() <= MAX_VARUINT32_LEN);

        let mut cursor = &buf[..];
        let decoded = decode_varuint32(&mut cursor).unwrap();
        prop_assert_eq!(decoded, value);
        prop_assert!(cursor.is_empty());
    }

    #[test]
    fn prop_lidgren_string_roundtrip(
        chars in proptest::collection::vec(any::<char>(), 0..=512),
    ) {
        let text: String = chars.into_iter().collect();
        let mut buf = BytesMut::new();
        encode_string(&text, DEFAULT_MAX_STRING_LEN, &mut buf).unwrap();

        let mut cursor = &buf[..];
        let borrowed = decode_str(&mut cursor, DEFAULT_MAX_STRING_LEN).unwrap();
        prop_assert_eq!(borrowed, text.as_str());
        prop_assert!(cursor.is_empty());

        let mut cursor_owned = &buf[..];
        let owned = decode_string(&mut cursor_owned, DEFAULT_MAX_STRING_LEN).unwrap();
        prop_assert_eq!(owned, text);
    }

    #[test]
    fn prop_frame_header_roundtrip_and_raw_5_byte_bijection(raw in any::<[u8; 5]>()) {
        let mut cursor = &raw[..];
        let decoded = FrameHeader::decode(&mut cursor).unwrap();
        prop_assert!(cursor.is_empty());
        prop_assert!(decoded.sequence_number <= MAX_SEQUENCE_NUMBER);

        let mut reencoded = BytesMut::new();
        decoded.encode(&mut reencoded).unwrap();
        prop_assert_eq!(&reencoded[..], &raw[..]);
    }

    #[test]
    fn prop_frame_roundtrip_preserves_exact_bit_len(frame in arb_frame(512)) {
        let mut buf = BytesMut::new();
        frame.encode(&mut buf).unwrap();
        prop_assert_eq!(buf.len(), frame.wire_len());

        let mut bytes = buf.freeze();
        let decoded = Frame::decode(&mut bytes).unwrap();
        prop_assert_eq!(decoded, frame);
        prop_assert!(bytes.is_empty());
    }

    #[test]
    fn prop_multi_frame_datagrams_roundtrip(
        mtu in 64usize..=4096usize,
        frames in proptest::collection::vec(arb_frame(59), 0..32),
    ) {
        let cfg = DatagramConfig::new(mtu).unwrap();
        let datagrams = cfg.pack_datagrams(&frames).unwrap();

        let mut recovered = Vec::new();
        for datagram in &datagrams {
            prop_assert!(!datagram.is_empty());
            prop_assert!(datagram.len() <= mtu);
            recovered.extend(cfg.decode_datagram(datagram.clone()).unwrap());
        }
        prop_assert_eq!(recovered, frames);
    }

    #[test]
    fn prop_arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..1500)) {
        let mut c1 = &data[..];
        let _ = decode_varuint32(&mut c1);

        let mut c2 = &data[..];
        let _ = decode_string(&mut c2, DEFAULT_MAX_STRING_LEN);

        let mut c3 = &data[..];
        let _ = FrameHeader::decode(&mut c3);

        let mut b = Bytes::from(data.clone());
        let _ = Frame::decode(&mut b);

        let _ = DatagramConfig::default().decode_datagram_slice(&data);
    }
}
