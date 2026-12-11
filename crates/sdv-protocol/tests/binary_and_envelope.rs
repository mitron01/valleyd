//! Integration and property-based tests for `.NET` binary primitives and
//! provisional Stardew Valley 1.6.15 `OutgoingMessage` envelopes (`M2.1`).

use bytes::{Bytes, BytesMut};
use proptest::prelude::*;
use sdv_protocol::binary::{
    BinaryError, BinaryLimits, BinaryReader, BinaryWriter, BitArray, BitArrayLengthEncoding,
    LengthKind, encoded_7bit_u32_len,
};
use sdv_protocol::envelope::{
    EnvelopeCodec, EnvelopeError, EnvelopeLimits, KNOWN_MESSAGE_TYPES, MessageIdMap, MessageType,
    OUTGOING_MESSAGE_HEADER_LEN, OutgoingMessage, ProvisionalV16EnvelopeCodec,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn primitive_le_vectors_match_dotnet_layout() -> TestResult {
    let mut writer = BinaryWriter::new();
    writer.write_bool(false);
    writer.write_bool(true);
    writer.write_u8(0xAB);
    writer.write_i8(-42);
    writer.write_u16(0x1234);
    writer.write_i16(-1234);
    writer.write_u32(0xDEAD_BEEF);
    writer.write_i32(-123_456_789);
    writer.write_u64(0x0123_4567_89AB_CDEF);
    writer.write_i64(-9_000_000_000_000);
    writer.write_f32(1.5);
    writer.write_f64(-2.25);
    writer.write_bytes(b"SDV");

    let encoded = writer.into_bytes();
    assert_eq!(
        &encoded[0..4],
        &[0x00, 0x01, 0xAB, (-42i8).to_le_bytes()[0]]
    );
    assert_eq!(&encoded[4..6], &[0x34, 0x12]);

    let mut reader = BinaryReader::new(&encoded);
    assert!(!reader.read_bool()?);
    assert!(reader.read_bool()?);
    assert_eq!(reader.read_u8()?, 0xAB);
    assert_eq!(reader.read_i8()?, -42);
    assert_eq!(reader.read_u16()?, 0x1234);
    assert_eq!(reader.read_i16()?, -1234);
    assert_eq!(reader.read_u32()?, 0xDEAD_BEEF);
    assert_eq!(reader.read_i32()?, -123_456_789);
    assert_eq!(reader.read_u64()?, 0x0123_4567_89AB_CDEF);
    assert_eq!(reader.read_i64()?, -9_000_000_000_000);
    assert_eq!(reader.read_f32()?.to_bits(), 1.5f32.to_bits());
    assert_eq!(reader.read_f64()?.to_bits(), (-2.25f64).to_bits());
    assert_eq!(reader.read_bytes(3)?, b"SDV");
    reader.ensure_empty()?;
    Ok(())
}

#[test]
fn read_bool_follows_dotnet_nonzero_semantics() -> TestResult {
    let mut reader = BinaryReader::new(&[0x00, 0x01, 0x02, 0xFF]);
    assert!(!reader.read_bool()?);
    assert!(reader.read_bool()?);
    assert!(reader.read_bool()?);
    assert!(reader.read_bool()?);
    reader.ensure_empty()?;
    Ok(())
}

#[test]
fn seven_bit_encoded_int_boundary_vectors() -> TestResult {
    let vectors: &[(i32, &[u8])] = &[
        (0, &[0x00]),
        (127, &[0x7F]),
        (128, &[0x80, 0x01]),
        (16_383, &[0xFF, 0x7F]),
        (16_384, &[0x80, 0x80, 0x01]),
        (2_097_151, &[0xFF, 0xFF, 0x7F]),
        (2_097_152, &[0x80, 0x80, 0x80, 0x01]),
        (268_435_455, &[0xFF, 0xFF, 0xFF, 0x7F]),
        (268_435_456, &[0x80, 0x80, 0x80, 0x80, 0x01]),
        (i32::MAX, &[0xFF, 0xFF, 0xFF, 0xFF, 0x07]),
        (i32::MIN, &[0x80, 0x80, 0x80, 0x80, 0x08]),
        (-1, &[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]),
    ];

    for &(value, expected) in vectors {
        let mut writer = BinaryWriter::new();
        writer.write_7bit_encoded_i32(value);
        let bytes = writer.into_bytes();
        assert_eq!(bytes.as_ref(), expected);
        assert_eq!(encoded_7bit_u32_len(value.cast_unsigned()), expected.len());

        let mut reader = BinaryReader::new(&bytes);
        assert_eq!(reader.read_7bit_encoded_i32()?, value);
        reader.ensure_empty()?;
    }
    Ok(())
}

#[test]
fn seven_bit_encoded_int_rejects_overflow_and_truncation_without_advancing() {
    let overflow_cases: &[&[u8]] = &[
        &[0x80, 0x80, 0x80, 0x80, 0x10],
        &[0xFF, 0xFF, 0xFF, 0xFF, 0x80, 0x00],
        &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
    ];
    for case in overflow_cases {
        let mut reader = BinaryReader::new(case);
        assert_eq!(
            reader.read_7bit_encoded_i32(),
            Err(BinaryError::Invalid7BitInt)
        );
        assert_eq!(reader.position(), 0);
    }

    let truncated_cases: &[&[u8]] = &[&[], &[0x80], &[0x80, 0x80, 0x80, 0x80]];
    for case in truncated_cases {
        let mut reader = BinaryReader::new(case);
        assert!(matches!(
            reader.read_7bit_encoded_i32(),
            Err(BinaryError::UnexpectedEof { .. })
        ));
        assert_eq!(reader.position(), 0);
    }
}

#[test]
fn dotnet_strings_roundtrip_and_reject_invalid_length_and_utf8() -> TestResult {
    let mut writer = BinaryWriter::new();
    writer.write_str("")?;
    writer.write_str("StardewValley")?;
    writer.write_str("Привет, фермер! 🌾")?;
    let bytes = writer.into_bytes();

    let mut reader = BinaryReader::new(&bytes);
    assert_eq!(reader.read_str()?, "");
    assert_eq!(reader.read_str()?, "StardewValley");
    assert_eq!(reader.read_string()?, "Привет, фермер! 🌾");
    reader.ensure_empty()?;

    // Negative 7-bit string length (-1) must fail before reading payload.
    let neg_len = [0xFF, 0xFF, 0xFF, 0xFF, 0x0F];
    let mut reader = BinaryReader::new(&neg_len);
    assert_eq!(
        reader.read_str(),
        Err(BinaryError::NegativeLength {
            kind: LengthKind::String,
            value: -1,
        })
    );
    assert_eq!(reader.position(), 0);

    // Anti-OOM: huge declared length (i32::MAX) with only 5 bytes present fails on limit first.
    let huge_len = [0xFF, 0xFF, 0xFF, 0xFF, 0x07];
    let limits = BinaryLimits::default().with_max_string_bytes(64);
    let mut reader = BinaryReader::with_limits(&huge_len, limits);
    assert_eq!(
        reader.read_str(),
        Err(BinaryError::LengthLimitExceeded {
            kind: LengthKind::String,
            len: i32::MAX as usize,
            max: 64,
        })
    );
    assert_eq!(reader.position(), 0);

    // Writer also enforces max_string_bytes.
    let mut limited_writer = BinaryWriter::with_limits(limits);
    assert!(matches!(
        limited_writer.write_str(&"a".repeat(65)),
        Err(BinaryError::LengthLimitExceeded {
            kind: LengthKind::String,
            len: 65,
            max: 64,
        })
    ));
    assert!(limited_writer.is_empty());

    // Invalid UTF-8 rejects without advancing reader position.
    let bad_utf8 = [0x02, 0xFF, 0xFE];
    let mut reader = BinaryReader::new(&bad_utf8);
    assert!(matches!(
        reader.read_str(),
        Err(BinaryError::InvalidUtf8(_))
    ));
    assert_eq!(reader.position(), 0);

    // Truncated UTF-8 payload rejects without advancing reader position.
    let truncated = [0x05, b'a', b'b'];
    let mut reader = BinaryReader::new(&truncated);
    assert_eq!(
        reader.read_str(),
        Err(BinaryError::UnexpectedEof {
            needed: 5,
            available: 2,
        })
    );
    assert_eq!(reader.position(), 0);
    Ok(())
}

#[test]
fn skippable_supports_nesting_skipping_rollback_and_limits() -> TestResult {
    let mut writer = BinaryWriter::new();
    let outer_len = writer.write_skippable(|outer| {
        outer.write_u32(77);
        outer.write_skippable(|inner| {
            inner.write_str("nested")?;
            inner.write_i64(-99);
            Ok(())
        })?;
        outer.write_u8(0xEE);
        Ok(())
    })?;
    writer.write_u16(0xCAFE);
    let bytes = writer.into_bytes();

    // Verify skipping the whole outer block lands cleanly on trailing 0xCAFE.
    let mut skip_reader = BinaryReader::new(&bytes);
    assert_eq!(skip_reader.skip_skippable()?, outer_len);
    assert_eq!(skip_reader.read_u16()?, 0xCAFE);
    skip_reader.ensure_empty()?;

    // Verify reading inner block as sub-reader isolates forward-compatible trailing bytes.
    let mut reader = BinaryReader::new(&bytes);
    let mut outer_reader = reader.read_skippable_reader()?;
    assert_eq!(outer_reader.read_u32()?, 77);
    let mut inner_reader = outer_reader.read_skippable_reader()?;
    assert_eq!(inner_reader.read_str()?, "nested");
    // Deliberately do not read inner i64: outer_reader must still be positioned right after inner.
    assert_eq!(outer_reader.read_u8()?, 0xEE);
    outer_reader.ensure_empty()?;
    assert_eq!(reader.read_u16()?, 0xCAFE);
    reader.ensure_empty()?;

    // Writer rolls back partial bytes if closure fails or exceeds max_skippable_bytes.
    let limits = BinaryLimits::default().with_max_skippable_bytes(8);
    let mut limited_writer = BinaryWriter::with_limits(limits);
    limited_writer.write_u8(0xAA);
    let err = limited_writer.write_skippable(|w| {
        w.write_bytes(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
        Ok(())
    });
    assert_eq!(
        err,
        Err(BinaryError::LengthLimitExceeded {
            kind: LengthKind::Skippable,
            len: 9,
            max: 8,
        })
    );
    assert_eq!(limited_writer.as_slice(), &[0xAA]);

    // Reader rejects negative and oversized skippable lengths before slicing.
    let neg_skippable = (-5i32).to_le_bytes();
    let mut reader = BinaryReader::new(&neg_skippable);
    assert_eq!(
        reader.read_skippable_slice(),
        Err(BinaryError::NegativeLength {
            kind: LengthKind::Skippable,
            value: -5,
        })
    );
    assert_eq!(reader.position(), 0);

    let huge_skippable = i32::MAX.to_le_bytes();
    let mut reader = BinaryReader::with_limits(&huge_skippable, limits);
    assert_eq!(
        reader.read_skippable_slice(),
        Err(BinaryError::LengthLimitExceeded {
            kind: LengthKind::Skippable,
            len: i32::MAX as usize,
            max: 8,
        })
    );
    assert_eq!(reader.position(), 0);
    Ok(())
}

#[test]
fn bit_array_lsb_order_padding_mask_and_length_encodings() -> TestResult {
    let mut bits = BitArray::new(13);
    bits.set(0, true)?;
    bits.set(3, true)?;
    bits.set(8, true)?;
    bits.set(12, true)?;
    assert_eq!(bits.len(), 13);
    assert_eq!(bits.byte_len(), 2);
    assert_eq!(bits.as_bytes(), &[0b0000_1001, 0b0001_0001]);
    assert_eq!(bits.count_ones(), 4);
    assert_eq!(bits.iter_set_bits().collect::<Vec<_>>(), vec![0, 3, 8, 12]);
    assert_eq!(bits.get(13), None);
    assert_eq!(
        bits.set(13, true),
        Err(BinaryError::BitIndexOutOfBounds {
            index: 13,
            bit_len: 13,
        })
    );

    // Dirty high padding bits in wire data are canonicalized to zero on read.
    let mut dirty_reader = BinaryReader::new(&[0b0000_1001, 0b1111_0001]);
    let decoded = dirty_reader.read_bit_array_fixed(13)?;
    assert_eq!(decoded, bits);

    // All length-prefixed encodings roundtrip.
    for encoding in [
        BitArrayLengthEncoding::ByteCountU8,
        BitArrayLengthEncoding::ByteCount7Bit,
        BitArrayLengthEncoding::BitCount7Bit,
        BitArrayLengthEncoding::BitCountI32,
    ] {
        let mut writer = BinaryWriter::new();
        writer.write_bit_array_len_prefixed(&bits, encoding)?;
        let bytes = writer.into_bytes();
        let mut reader = BinaryReader::new(&bytes);
        let roundtripped = reader.read_bit_array_len_prefixed(encoding)?;
        reader.ensure_empty()?;

        match encoding {
            BitArrayLengthEncoding::ByteCountU8 | BitArrayLengthEncoding::ByteCount7Bit => {
                assert_eq!(roundtripped.len(), 16);
                assert_eq!(roundtripped.as_bytes(), bits.as_bytes());
                assert_eq!(
                    roundtripped.iter_set_bits().collect::<Vec<_>>(),
                    vec![0, 3, 8, 12]
                );
            }
            BitArrayLengthEncoding::BitCount7Bit | BitArrayLengthEncoding::BitCountI32 => {
                assert_eq!(roundtripped, bits);
            }
        }
    }

    // Anti-OOM limit enforced before allocation.
    let limits = BinaryLimits::default().with_max_bit_array_bytes(2);
    let huge_bit_count = 1000i32.to_le_bytes();
    let mut reader = BinaryReader::with_limits(&huge_bit_count, limits);
    assert!(matches!(
        reader.read_bit_array_len_prefixed(BitArrayLengthEncoding::BitCountI32),
        Err(BinaryError::LengthLimitExceeded {
            kind: LengthKind::BitArrayBits,
            ..
        })
    ));
    assert_eq!(reader.position(), 0);

    // ByteCountU8 rejects BitArray larger than 255 bytes on write.
    let wide = BitArray::new(256 * 8);
    let mut writer = BinaryWriter::new();
    assert!(matches!(
        writer.write_bit_array_len_prefixed(&wide, BitArrayLengthEncoding::ByteCountU8),
        Err(BinaryError::LengthLimitExceeded {
            kind: LengthKind::BitArrayBytes,
            len: 256,
            max: 255,
        })
    ));
    Ok(())
}

#[test]
fn message_type_provisional_table_and_overrides() -> TestResult {
    // Every byte value 0..=255 roundtrips through provisional conversion.
    for id in 0u8..=255 {
        let mt = MessageType::from_wire_provisional(id);
        assert_eq!(mt.to_wire_provisional(), id);
    }

    // All 19 documented core IDs are present and distinct.
    assert_eq!(KNOWN_MESSAGE_TYPES.len(), 19);
    for &mt in KNOWN_MESSAGE_TYPES {
        assert!(mt.is_known());
        assert!(mt.canonical_name().is_some());
        let id = mt.to_wire_provisional();
        assert_eq!(MessageType::from_wire_provisional(id), mt);
    }
    assert!(MessageType::SmapiModMessage.is_smapi());
    assert!(MessageType::SmapiModContext.is_smapi());
    assert!(!MessageType::ChatMessage.is_smapi());
    assert!(!MessageType::Unknown(8).is_known());
    assert_eq!(MessageType::Unknown(8).canonical_name(), None);

    // Schema override remaps ID cleanly and guards against conflicts.
    let remapped =
        MessageIdMap::provisional_1_6_15().with_override(MessageType::ChatMessage, 42)?;
    assert_eq!(remapped.decode(42), MessageType::ChatMessage);
    assert_eq!(remapped.encode(MessageType::ChatMessage)?, 42);
    // Old ID 10 is now unmapped -> Unknown(10).
    assert_eq!(remapped.decode(10), MessageType::Unknown(10));
    assert_eq!(remapped.encode(MessageType::Unknown(10))?, 10);
    // Passing Unknown(42) when 42 is mapped to ChatMessage fails to prevent silent corruption.
    assert_eq!(
        remapped.encode(MessageType::Unknown(42)),
        Err(EnvelopeError::AmbiguousUnknownMessageId {
            wire_id: 42,
            mapped_to: MessageType::ChatMessage,
        })
    );

    // Duplicate wire ID override is rejected.
    let dup = MessageIdMap::provisional_1_6_15().with_override(MessageType::ChatMessage, 23);
    assert_eq!(
        dup,
        Err(EnvelopeError::DuplicateWireId {
            wire_id: 23,
            existing: MessageType::ForceKick,
            attempted: MessageType::ChatMessage,
        })
    );

    // Overriding Unknown(_) is rejected.
    assert_eq!(
        MessageIdMap::provisional_1_6_15().with_override(MessageType::Unknown(8), 44),
        Err(EnvelopeError::CannotOverrideUnknown(8))
    );
    Ok(())
}

#[test]
fn outgoing_message_wire_vector_and_security_guards() -> TestResult {
    let codec = ProvisionalV16EnvelopeCodec::new();
    let msg = OutgoingMessage::new(
        MessageType::ChatMessage,
        0x0102_0304_0506_0708,
        Bytes::from_static(b"hello"),
    );

    let encoded = codec.encode_to_bytes(&msg)?;
    assert_eq!(encoded.len(), OUTGOING_MESSAGE_HEADER_LEN + 5);
    assert_eq!(encoded[0], 10);
    assert_eq!(&encoded[1..9], &0x0102_0304_0506_0708i64.to_le_bytes());
    assert_eq!(&encoded[9..13], &5i32.to_le_bytes());
    assert_eq!(&encoded[13..18], b"hello");

    let decoded = codec.decode_exact(&encoded)?;
    assert_eq!(decoded, msg);

    // Trailing bytes rejected by decode_exact.
    let mut with_trailing = BytesMut::from(encoded.as_ref());
    with_trailing.extend_from_slice(&[0x99]);
    assert_eq!(
        codec.decode_exact(&with_trailing),
        Err(EnvelopeError::TrailingBytes(1))
    );

    // Truncated header at every byte offset 0..13 leaves slice untouched.
    for cut in 0..OUTGOING_MESSAGE_HEADER_LEN {
        let mut cursor = &encoded[..cut];
        assert_eq!(
            codec.decode(&mut cursor),
            Err(EnvelopeError::TruncatedHeader {
                needed: OUTGOING_MESSAGE_HEADER_LEN,
                available: cut,
            })
        );
        assert_eq!(cursor.len(), cut);
    }

    // Truncated payload leaves slice untouched.
    let mut truncated_payload = &encoded[..OUTGOING_MESSAGE_HEADER_LEN + 3];
    assert_eq!(
        codec.decode(&mut truncated_payload),
        Err(EnvelopeError::TruncatedPayload {
            needed: 5,
            available: 3,
        })
    );
    assert_eq!(truncated_payload.len(), OUTGOING_MESSAGE_HEADER_LEN + 3);

    // Negative payloadLen rejected.
    let mut neg = BytesMut::new();
    neg.extend_from_slice(&[10]);
    neg.extend_from_slice(&0i64.to_le_bytes());
    neg.extend_from_slice(&(-1i32).to_le_bytes());
    assert_eq!(
        codec.decode_exact(&neg),
        Err(EnvelopeError::NegativePayloadLength(-1))
    );

    // Anti-OOM payloadLen > max_payload_bytes rejected on both decode and encode.
    let strict_codec = ProvisionalV16EnvelopeCodec::with_limits(
        EnvelopeLimits::default().with_max_payload_bytes(4),
    );
    assert_eq!(
        strict_codec.decode_exact(&encoded),
        Err(EnvelopeError::PayloadTooLong { len: 5, max: 4 })
    );
    assert_eq!(
        strict_codec.encode_to_bytes(&msg),
        Err(EnvelopeError::PayloadTooLong { len: 5, max: 4 })
    );

    // Stream of multiple messages + max_messages_per_frame DoS guard.
    let mut stream = BytesMut::new();
    let m1 = OutgoingMessage::system(MessageType::ForceKick, Bytes::from_static(b"k"));
    let m2 = OutgoingMessage::new(MessageType::Unknown(8), -7, Bytes::new());
    codec.encode(&m1, &mut stream)?;
    codec.encode(&m2, &mut stream)?;
    assert_eq!(codec.decode_all(&stream)?, vec![m1, m2]);

    let max_one = ProvisionalV16EnvelopeCodec::with_limits(
        EnvelopeLimits::default().with_max_messages_per_frame(1),
    );
    assert_eq!(
        max_one.decode_all(&stream),
        Err(EnvelopeError::TooManyMessages { max: 1 })
    );
    Ok(())
}

#[test]
fn primitive_truncation_and_slice_limits_do_not_advance_reader() {
    let mut empty = BinaryReader::new(&[]);
    assert!(matches!(
        empty.read_bool(),
        Err(BinaryError::UnexpectedEof {
            needed: 1,
            available: 0
        })
    ));
    assert!(matches!(
        empty.read_i8(),
        Err(BinaryError::UnexpectedEof {
            needed: 1,
            available: 0
        })
    ));
    assert_eq!(empty.position(), 0);

    let mut short = BinaryReader::new(&[1, 2, 3]);
    assert!(matches!(
        short.read_u32(),
        Err(BinaryError::UnexpectedEof {
            needed: 4,
            available: 3
        })
    ));
    assert!(matches!(
        short.read_i64(),
        Err(BinaryError::UnexpectedEof {
            needed: 8,
            available: 3
        })
    ));
    assert!(matches!(
        short.read_f32(),
        Err(BinaryError::UnexpectedEof {
            needed: 4,
            available: 3
        })
    ));
    assert!(matches!(
        short.read_f64(),
        Err(BinaryError::UnexpectedEof {
            needed: 8,
            available: 3
        })
    ));
    assert!(matches!(
        short.read_exact_array::<4>(),
        Err(BinaryError::UnexpectedEof {
            needed: 4,
            available: 3
        })
    ));
    assert_eq!(short.position(), 0);
    assert_eq!(short.ensure_empty(), Err(BinaryError::TrailingBytes(3)));
    assert_eq!(short.read_remaining(), &[1, 2, 3]);
    assert!(short.is_empty());

    let limits = BinaryLimits::default().with_max_bytes_slice(2);
    let mut bounded = BinaryReader::with_limits(&[1, 2, 3], limits);
    assert_eq!(
        bounded.read_bytes(3),
        Err(BinaryError::LengthLimitExceeded {
            kind: LengthKind::Bytes,
            len: 3,
            max: 2,
        })
    );
    assert_eq!(bounded.position(), 0);
}

#[test]
fn skippable_closure_error_rolls_back_writer() {
    let limits = BinaryLimits::default()
        .with_max_string_bytes(4)
        .with_max_skippable_bytes(4);
    let mut writer = BinaryWriter::with_limits(limits);
    writer.write_u8(0x55);
    let err = writer.write_skippable(|w| {
        w.write_u16(0x1122);
        w.write_str("toolong")
    });
    assert!(matches!(
        err,
        Err(BinaryError::LengthLimitExceeded {
            kind: LengthKind::String,
            ..
        })
    ));
    assert_eq!(writer.as_slice(), &[0x55]);

    assert_eq!(
        writer.write_skippable_bytes(&[0u8; 5]),
        Err(BinaryError::LengthLimitExceeded {
            kind: LengthKind::Skippable,
            len: 5,
            max: 4,
        })
    );
    assert_eq!(writer.as_slice(), &[0x55]);
}

#[test]
fn bit_array_empty_negative_and_truncation_edge_cases() -> TestResult {
    // Empty 0-bit BitArray roundtrips cleanly in fixed and all length-prefixed encodings.
    let empty_bits = BitArray::new(0);
    assert!(empty_bits.is_empty());
    assert_eq!(empty_bits.byte_len(), 0);
    assert!(!empty_bits.any());
    assert_eq!(empty_bits.count_ones(), 0);
    assert_eq!(empty_bits.iter_set_bits().next(), None);

    for encoding in [
        BitArrayLengthEncoding::ByteCountU8,
        BitArrayLengthEncoding::ByteCount7Bit,
        BitArrayLengthEncoding::BitCount7Bit,
        BitArrayLengthEncoding::BitCountI32,
    ] {
        let mut w = BinaryWriter::new();
        w.write_bit_array_len_prefixed(&empty_bits, encoding)?;
        let buf = w.into_bytes();
        let mut r = BinaryReader::new(&buf);
        assert_eq!(r.read_bit_array_len_prefixed(encoding)?, empty_bits);
        r.ensure_empty()?;
    }

    // BitArray set(false), mismatch error, negative lengths, and truncation rollback.
    let mut toggle = BitArray::new(4);
    toggle.set(2, true)?;
    assert!(toggle.any());
    toggle.set(2, false)?;
    assert!(!toggle.any());
    assert_eq!(
        BitArray::from_bytes_masked(vec![0u8; 2], 4),
        Err(BinaryError::BitArrayLengthMismatch {
            bit_len: 4,
            expected_bytes: 1,
            actual_bytes: 2,
        })
    );

    let neg_7bit = [0xFF, 0xFF, 0xFF, 0xFF, 0x0F];
    let mut r_neg_bytes = BinaryReader::new(&neg_7bit);
    assert_eq!(
        r_neg_bytes.read_bit_array_len_prefixed(BitArrayLengthEncoding::ByteCount7Bit),
        Err(BinaryError::NegativeLength {
            kind: LengthKind::BitArrayBytes,
            value: -1,
        })
    );
    assert_eq!(r_neg_bytes.position(), 0);

    let mut r_neg_bits = BinaryReader::new(&neg_7bit);
    assert_eq!(
        r_neg_bits.read_bit_array_len_prefixed(BitArrayLengthEncoding::BitCount7Bit),
        Err(BinaryError::NegativeLength {
            kind: LengthKind::BitArrayBits,
            value: -1,
        })
    );
    assert_eq!(r_neg_bits.position(), 0);

    let neg_i32 = (-3i32).to_le_bytes();
    let mut r_neg_i32 = BinaryReader::new(&neg_i32);
    assert_eq!(
        r_neg_i32.read_bit_array_len_prefixed(BitArrayLengthEncoding::BitCountI32),
        Err(BinaryError::NegativeLength {
            kind: LengthKind::BitArrayBits,
            value: -3,
        })
    );
    assert_eq!(r_neg_i32.position(), 0);

    // Declared 2 bytes, only 1 byte present -> UnexpectedEof and position stays 0.
    let mut r_trunc = BinaryReader::new(&[2u8, 0xAA]);
    assert_eq!(
        r_trunc.read_bit_array_len_prefixed(BitArrayLengthEncoding::ByteCountU8),
        Err(BinaryError::UnexpectedEof {
            needed: 2,
            available: 1,
        })
    );
    assert_eq!(r_trunc.position(), 0);

    // Writer rejects oversized BitArray without mutating buffer.
    let mut writer = BinaryWriter::with_limits(BinaryLimits::default().with_max_bit_array_bytes(2));
    writer.write_u8(0x55);
    let too_wide = BitArray::new(24);
    assert_eq!(
        writer.write_bit_array_fixed(&too_wide),
        Err(BinaryError::LengthLimitExceeded {
            kind: LengthKind::BitArrayBytes,
            len: 3,
            max: 2,
        })
    );
    assert_eq!(writer.as_slice(), &[0x55]);
    Ok(())
}

#[test]
fn envelope_codec_uses_custom_id_map_and_preserves_dst_on_error() -> TestResult {
    let custom_map = MessageIdMap::provisional_1_6_15()
        .with_override(MessageType::ChatMessage, 10)?
        .with_override(MessageType::ChatMessage, 99)?;
    let codec = ProvisionalV16EnvelopeCodec::with_config(EnvelopeLimits::default(), custom_map);

    let msg = OutgoingMessage::new(MessageType::ChatMessage, i64::MIN, Bytes::new());
    let encoded = codec.encode_to_bytes(&msg)?;
    assert_eq!(encoded[0], 99);
    assert_eq!(codec.decode_exact(&encoded)?, msg);

    // Empty stream decodes to empty Vec.
    assert!(codec.decode_all(&[])?.is_empty());

    // Error on AmbiguousUnknownMessageId leaves dst untouched.
    let mut dst = BytesMut::from(&[0xAB, 0xCD][..]);
    let bad = OutgoingMessage::system(MessageType::Unknown(99), Bytes::from_static(b"x"));
    assert_eq!(
        codec.encode(&bad, &mut dst),
        Err(EnvelopeError::AmbiguousUnknownMessageId {
            wire_id: 99,
            mapped_to: MessageType::ChatMessage,
        })
    );
    assert_eq!(dst.as_ref(), &[0xAB, 0xCD]);

    // Display and serde JSON roundtrip for MessageType (known and Unknown).
    assert_eq!(MessageType::ChatMessage.to_string(), "ChatMessage");
    assert_eq!(MessageType::Unknown(8).to_string(), "Unknown(8)");
    for mt in [MessageType::ForceKick, MessageType::Unknown(8)] {
        let json = serde_json::to_string(&mt)?;
        let parsed: MessageType = serde_json::from_str(&json)?;
        assert_eq!(parsed, mt);
    }
    Ok(())
}

proptest! {
    #[test]
    fn prop_primitives_and_7bit_roundtrip(
        b in any::<bool>(),
        v_u8 in any::<u8>(),
        v_i8 in any::<i8>(),
        v_u16 in any::<u16>(),
        v_i16 in any::<i16>(),
        v_u32 in any::<u32>(),
        v_i32 in any::<i32>(),
        v_u64 in any::<u64>(),
        v_i64 in any::<i64>(),
        v_f32 in any::<f32>(),
        v_f64 in any::<f64>(),
        s7_u32 in any::<u32>(),
        s7_i32 in any::<i32>(),
    ) {
        let mut writer = BinaryWriter::new();
        writer.write_bool(b);
        writer.write_u8(v_u8);
        writer.write_i8(v_i8);
        writer.write_u16(v_u16);
        writer.write_i16(v_i16);
        writer.write_u32(v_u32);
        writer.write_i32(v_i32);
        writer.write_u64(v_u64);
        writer.write_i64(v_i64);
        writer.write_f32(v_f32);
        writer.write_f64(v_f64);
        writer.write_7bit_encoded_u32(s7_u32);
        writer.write_7bit_encoded_i32(s7_i32);

        let bytes = writer.into_bytes();
        let mut reader = BinaryReader::new(&bytes);

        prop_assert_eq!(reader.read_bool(), Ok(b));
        prop_assert_eq!(reader.read_u8(), Ok(v_u8));
        prop_assert_eq!(reader.read_i8(), Ok(v_i8));
        prop_assert_eq!(reader.read_u16(), Ok(v_u16));
        prop_assert_eq!(reader.read_i16(), Ok(v_i16));
        prop_assert_eq!(reader.read_u32(), Ok(v_u32));
        prop_assert_eq!(reader.read_i32(), Ok(v_i32));
        prop_assert_eq!(reader.read_u64(), Ok(v_u64));
        prop_assert_eq!(reader.read_i64(), Ok(v_i64));
        prop_assert_eq!(reader.read_f32().map(f32::to_bits), Ok(v_f32.to_bits()));
        prop_assert_eq!(reader.read_f64().map(f64::to_bits), Ok(v_f64.to_bits()));
        prop_assert_eq!(reader.read_7bit_encoded_u32(), Ok(s7_u32));
        prop_assert_eq!(reader.read_7bit_encoded_i32(), Ok(s7_i32));
        prop_assert_eq!(reader.ensure_empty(), Ok(()));
    }

    #[test]
    fn prop_strings_and_skippable_roundtrip(
        s1 in ".*",
        s2 in "[\\PC]{0,128}",
        inner_payload in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        let mut writer = BinaryWriter::new();
        prop_assert!(writer.write_str(&s1).is_ok());
        let skippable_res = writer.write_skippable(|w| {
            w.write_str(&s2)?;
            w.write_skippable_bytes(&inner_payload)?;
            Ok(())
        });
        prop_assert!(skippable_res.is_ok());

        let bytes = writer.into_bytes();
        let mut reader = BinaryReader::new(&bytes);
        prop_assert_eq!(reader.read_str(), Ok(s1.as_str()));

        let sub = reader.read_skippable_reader();
        prop_assert!(sub.is_ok());
        if let Ok(mut sub_reader) = sub {
            prop_assert_eq!(sub_reader.read_str(), Ok(s2.as_str()));
            prop_assert_eq!(sub_reader.read_skippable_slice(), Ok(inner_payload.as_slice()));
            prop_assert_eq!(sub_reader.ensure_empty(), Ok(()));
        }
        prop_assert_eq!(reader.ensure_empty(), Ok(()));
    }

    #[test]
    fn prop_bit_array_roundtrip(flags in prop::collection::vec(any::<bool>(), 0..512)) {
        let mut bits = BitArray::new(flags.len());
        for (idx, &flag) in flags.iter().enumerate() {
            prop_assert_eq!(bits.set(idx, flag), Ok(()));
        }

        // Fixed-length roundtrip.
        let mut writer = BinaryWriter::new();
        prop_assert_eq!(writer.write_bit_array_fixed(&bits), Ok(()));
        let fixed_bytes = writer.into_bytes();
        let mut reader = BinaryReader::new(&fixed_bytes);
        prop_assert_eq!(reader.read_bit_array_fixed(flags.len()), Ok(bits.clone()));
        prop_assert_eq!(reader.ensure_empty(), Ok(()));

        // BitCount7Bit and BitCountI32 exact bit-length roundtrip.
        for encoding in [
            BitArrayLengthEncoding::BitCount7Bit,
            BitArrayLengthEncoding::BitCountI32,
        ] {
            let mut w = BinaryWriter::new();
            prop_assert_eq!(w.write_bit_array_len_prefixed(&bits, encoding), Ok(()));
            let buf = w.into_bytes();
            let mut r = BinaryReader::new(&buf);
            prop_assert_eq!(r.read_bit_array_len_prefixed(encoding), Ok(bits.clone()));
            prop_assert_eq!(r.ensure_empty(), Ok(()));
        }

        // ByteCountU8 and ByteCount7Bit preserve all bits and pad bit_len to byte multiple.
        for encoding in [
            BitArrayLengthEncoding::ByteCountU8,
            BitArrayLengthEncoding::ByteCount7Bit,
        ] {
            let mut w = BinaryWriter::new();
            prop_assert_eq!(w.write_bit_array_len_prefixed(&bits, encoding), Ok(()));
            let buf = w.into_bytes();
            let mut r = BinaryReader::new(&buf);
            let decoded = r.read_bit_array_len_prefixed(encoding);
            prop_assert!(decoded.is_ok());
            if let Ok(decoded_bits) = decoded {
                prop_assert_eq!(decoded_bits.len(), bits.byte_len() * 8);
                prop_assert_eq!(decoded_bits.as_bytes(), bits.as_bytes());
                for (idx, &flag) in flags.iter().enumerate() {
                    prop_assert_eq!(decoded_bits.get(idx), Some(flag));
                }
            }
            prop_assert_eq!(r.ensure_empty(), Ok(()));
        }
    }

    #[test]
    fn prop_outgoing_message_roundtrip(
        wire_id in any::<u8>(),
        source_farmer_id in any::<i64>(),
        payload in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        let codec = ProvisionalV16EnvelopeCodec::new();
        let message_type = codec.id_map().decode(wire_id);
        let msg = OutgoingMessage::new(message_type, source_farmer_id, Bytes::from(payload));

        let encoded = codec.encode_to_bytes(&msg);
        prop_assert!(encoded.is_ok());
        if let Ok(bytes) = encoded {
            prop_assert_eq!(bytes.len(), OUTGOING_MESSAGE_HEADER_LEN + msg.payload.len());
            prop_assert_eq!(codec.decode_exact(&bytes), Ok(msg));
        }
    }

    #[test]
    fn prop_arbitrary_bytes_never_panic(raw in prop::collection::vec(any::<u8>(), 0..256)) {
        let mut r1 = BinaryReader::new(&raw);
        let _ = r1.read_7bit_encoded_i32();

        let mut r2 = BinaryReader::new(&raw);
        let _ = r2.read_str();

        let mut r3 = BinaryReader::new(&raw);
        let _ = r3.read_skippable_slice();

        for encoding in [
            BitArrayLengthEncoding::ByteCountU8,
            BitArrayLengthEncoding::ByteCount7Bit,
            BitArrayLengthEncoding::BitCount7Bit,
            BitArrayLengthEncoding::BitCountI32,
        ] {
            let mut r4 = BinaryReader::new(&raw);
            let _ = r4.read_bit_array_len_prefixed(encoding);
        }

        let codec = ProvisionalV16EnvelopeCodec::new();
        let _ = codec.decode_exact(&raw);
        let _ = codec.decode_all(&raw);
    }
}
