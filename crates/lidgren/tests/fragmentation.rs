//! Unit edge-case, DoS-limit, property-based, and lossy `ReliableOrdered` integration tests for `M1.3`:
//! Lidgren Gen3 fragmentation (`is_fragment == 1`, 4x LEB128 `varuint32`) and reassembly.

mod common;

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use common::{Direction, LinkProfile, LossyNetwork};
use lidgren::{
    ChannelId, ConfigError, DEFAULT_MAX_CHUNKS_PER_GROUP, DEFAULT_MAX_FRAGMENT_GROUPS,
    DEFAULT_MAX_FRAGMENT_MESSAGE_BYTES, DEFAULT_MAX_TOTAL_FRAGMENT_BYTES, DEFAULT_MTU,
    DatagramConfig, DecodeError, DeliveredMessage, FRAME_HEADER_LEN, FragmentError, FragmentHeader,
    FragmentReassembler, FragmentReassemblyConfig, Fragmenter, MAX_BYTE_ALIGNED_PAYLOAD_LEN,
    MAX_CHANNEL_ID, MAX_FRAGMENT_HEADER_LEN, MAX_MTU, MAX_PAYLOAD_BIT_LEN, MAX_PAYLOAD_BYTE_LEN,
    MIN_FRAGMENT_HEADER_LEN, ReassembledMessage, ReliableError, ReliableOrderedConfig,
    ReliableOrderedReceiver, ReliableOrderedSender, ReliablePayload, SequenceNumber,
    compute_chunk_byte_size,
};
use proptest::prelude::*;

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

fn delivered_fragment(
    channel: ChannelId,
    seq: u16,
    header: FragmentHeader,
    chunk: &[u8],
    bit_len_override: Option<u16>,
) -> DeliveredMessage {
    let mut buf = BytesMut::with_capacity(header.encoded_len() + chunk.len());
    header.encode(&mut buf);
    buf.extend_from_slice(chunk);
    let payload = buf.freeze();
    let payload_bit_len = bit_len_override.unwrap_or((payload.len() * 8) as u16);
    DeliveredMessage {
        channel,
        sequence: SequenceNumber::from_wrapping(seq),
        is_fragment: true,
        payload_bit_len,
        payload,
    }
}

// ---------------------------------------------------------------------------
// 1. FragmentHeader codec unit tests
// ---------------------------------------------------------------------------

#[test]
fn fragment_header_wire_vectors_and_bounds() {
    assert_eq!(MIN_FRAGMENT_HEADER_LEN, 4);
    assert_eq!(MAX_FRAGMENT_HEADER_LEN, 20);

    let min_hdr = FragmentHeader {
        group: 1,
        total_bits: 8,
        chunk_byte_size: 1,
        chunk_number: 0,
    };
    let mut wire = BytesMut::new();
    min_hdr.encode(&mut wire);
    assert_eq!(&wire[..], &[1, 8, 1, 0]);
    assert_eq!(min_hdr.encoded_len(), 4);
    assert_eq!(min_hdr.total_bytes(), 1);
    let mut cursor = &wire[..];
    assert_eq!(FragmentHeader::decode(&mut cursor).unwrap(), min_hdr);
    assert!(cursor.is_empty());

    let max_hdr = FragmentHeader {
        group: u32::MAX,
        total_bits: u32::MAX,
        chunk_byte_size: u32::MAX,
        chunk_number: u32::MAX,
    };
    wire.clear();
    max_hdr.encode(&mut wire);
    assert_eq!(wire.len(), MAX_FRAGMENT_HEADER_LEN);
    assert_eq!(max_hdr.encoded_len(), MAX_FRAGMENT_HEADER_LEN);
    assert_eq!(max_hdr.total_bytes(), 536_870_912);
    let mut cursor = &wire[..];
    assert_eq!(FragmentHeader::decode(&mut cursor).unwrap(), max_hdr);
    assert!(cursor.is_empty());
}

#[test]
fn fragment_header_rejects_truncated_and_overflow_without_consuming() {
    let bad_inputs: &[&[u8]] = &[
        &[],
        &[1],
        &[1, 8, 1],
        &[1, 8, 1, 0x80],
        &[0xFF, 0xFF, 0xFF, 0xFF, 0x10, 1, 1, 0],
    ];
    for &raw in bad_inputs {
        let mut cursor = raw;
        let err = FragmentHeader::decode(&mut cursor).unwrap_err();
        assert!(
            matches!(
                err,
                DecodeError::UnexpectedEof { .. } | DecodeError::VarUintOverflow
            ),
            "unexpected error for {raw:?}: {err:?}"
        );
        assert_eq!(cursor, raw, "cursor must stay unmodified on error");
    }
}

// ---------------------------------------------------------------------------
// 2. Fragmenter MTU / ExpandMTU / bit-length unit tests
// ---------------------------------------------------------------------------

#[test]
fn fragmenter_mtu_boundaries_and_expand_mtu_cap() {
    let mut frag = Fragmenter::new();
    assert_eq!(frag.next_group(), 1);

    // Empty message never fragments.
    let empty = frag.prepare_payloads(Bytes::new(), DEFAULT_MTU).unwrap();
    assert_eq!(empty.len(), 1);
    assert!(!empty[0].is_fragment());
    assert_eq!(empty[0].payload_bit_len(), 0);

    // Exactly MTU - FRAME_HEADER_LEN (1195 bytes at MTU 1200) stays unfragmented.
    let exact_mtu = deterministic_bytes(1, DEFAULT_MTU - FRAME_HEADER_LEN);
    let single = frag
        .prepare_payloads(exact_mtu.clone(), DEFAULT_MTU)
        .unwrap();
    assert_eq!(single.len(), 1);
    assert!(!single[0].is_fragment());
    assert_eq!(single[0].wire_len(), DEFAULT_MTU);
    assert_eq!(
        frag.next_group(),
        1,
        "unfragmented send must not burn group"
    );

    // 1 byte over MTU (1196 bytes) splits into 2 fragments, each <= DEFAULT_MTU.
    let over_mtu = deterministic_bytes(2, DEFAULT_MTU - FRAME_HEADER_LEN + 1);
    let chunks = frag.prepare_payloads(over_mtu, DEFAULT_MTU).unwrap();
    assert_eq!(chunks.len(), 2);
    assert!(chunks.iter().all(ReliablePayload::is_fragment));
    assert!(chunks.iter().all(|c| c.wire_len() <= DEFAULT_MTU));
    assert_eq!(frag.next_group(), 2);

    // ExpandMTU = MAX_MTU: 8_191 bytes stays unfragmented, 8_192 bytes MUST fragment (16-bit bit_len cap).
    let fit_bitlen = deterministic_bytes(3, MAX_BYTE_ALIGNED_PAYLOAD_LEN);
    let big_single = frag.prepare_payloads(fit_bitlen, MAX_MTU).unwrap();
    assert_eq!(big_single.len(), 1);
    assert!(!big_single[0].is_fragment());

    let exceed_bitlen = deterministic_bytes(4, MAX_PAYLOAD_BYTE_LEN);
    let big_frags = frag.prepare_payloads(exceed_bitlen, MAX_MTU).unwrap();
    assert_eq!(big_frags.len(), 2);
    assert!(big_frags.iter().all(ReliablePayload::is_fragment));
    assert!(
        big_frags
            .iter()
            .all(|c| c.payload().len() <= MAX_BYTE_ALIGNED_PAYLOAD_LEN)
    );
}

#[test]
fn fragmenter_handles_varuint_chunk_number_growth_and_group_wrap() {
    // 256 KiB at DEFAULT_MTU = 1200 produces > 128 chunks (2-byte varuint chunk_number).
    let payload_256k = deterministic_bytes(42, 256 * 1024);
    let mut frag = Fragmenter::with_starting_group(u32::MAX);
    assert_eq!(frag.next_group(), u32::MAX);

    let chunks = frag
        .prepare_payloads(payload_256k.clone(), DEFAULT_MTU)
        .unwrap();
    assert!(chunks.len() > 200);
    // Every chunk (including chunk >= 128 with 2-byte varuint) must strictly fit within MTU.
    for (idx, chunk) in chunks.iter().enumerate() {
        assert!(chunk.is_fragment());
        assert!(
            chunk.wire_len() <= DEFAULT_MTU,
            "chunk {idx} wire_len {} exceeded MTU {DEFAULT_MTU}",
            chunk.wire_len()
        );
    }
    // Group wraps u32::MAX -> 1 (skipping 0).
    assert_eq!(frag.next_group(), 1);

    // Tiny MTU rejection and empty forced fragment rejection.
    assert!(matches!(
        compute_chunk_byte_size(1, 64, 9).unwrap_err(),
        FragmentError::MtuTooSmall { mtu: 9, .. }
    ));
    assert_eq!(
        frag.fragment(Bytes::new(), 0, DEFAULT_MTU).unwrap_err(),
        FragmentError::EmptyFragmentPayload
    );
    assert_eq!(
        frag.prepare_payloads_with_bit_len(Bytes::from_static(&[1, 2]), 24, DEFAULT_MTU)
            .unwrap_err(),
        FragmentError::BitLengthMismatch {
            bit_len: 24,
            expected_bytes: 3,
            actual_bytes: 2,
        }
    );
}

// ---------------------------------------------------------------------------
// 3. Reassembler config, edge-cases, interleaving, and DoS limits
// ---------------------------------------------------------------------------

#[test]
fn reassembly_config_validation() {
    let default_cfg = FragmentReassemblyConfig::default();
    assert_eq!(default_cfg.max_groups(), DEFAULT_MAX_FRAGMENT_GROUPS);
    assert_eq!(
        default_cfg.max_message_bytes(),
        DEFAULT_MAX_FRAGMENT_MESSAGE_BYTES
    );
    assert_eq!(
        default_cfg.max_total_buffered_bytes(),
        DEFAULT_MAX_TOTAL_FRAGMENT_BYTES
    );
    assert_eq!(
        default_cfg.max_chunks_per_group(),
        DEFAULT_MAX_CHUNKS_PER_GROUP
    );

    assert_eq!(
        default_cfg.with_max_groups(0).unwrap_err(),
        ConfigError::ZeroFragmentLimit {
            field: "max_groups"
        }
    );
    assert_eq!(
        default_cfg.with_max_message_bytes(0).unwrap_err(),
        ConfigError::ZeroFragmentLimit {
            field: "max_message_bytes"
        }
    );
    assert_eq!(
        default_cfg.with_max_total_buffered_bytes(0).unwrap_err(),
        ConfigError::ZeroFragmentLimit {
            field: "max_total_buffered_bytes"
        }
    );
    assert_eq!(
        default_cfg.with_max_chunks_per_group(0).unwrap_err(),
        ConfigError::ZeroFragmentLimit {
            field: "max_chunks_per_group"
        }
    );
    assert_eq!(
        FragmentReassemblyConfig::new(4, 1024, 512, 16).unwrap_err(),
        ConfigError::TotalFragmentBudgetTooSmall {
            max_total_buffered_bytes: 512,
            max_message_bytes: 1024,
        }
    );
}

#[test]
fn reassembler_preserves_non_byte_aligned_bits_and_accepts_byte_aligned_last_chunk() {
    let mut frag = Fragmenter::new();
    let mut reassembler = FragmentReassembler::new(FragmentReassemblyConfig::default());

    // Non-byte-aligned 21-bit message (3 bytes) fragmented with tiny MTU=11 -> 1-byte chunks.
    let raw = Bytes::from_static(&[0xAB, 0xCD, 0x1F]);
    let payloads = frag.fragment(raw.clone(), 21, 11).unwrap();
    assert!(payloads.len() >= 2);

    let mut result = None;
    for (i, p) in payloads.into_iter().enumerate() {
        let msg = DeliveredMessage {
            channel: ChannelId::ZERO,
            sequence: SequenceNumber::from_wrapping(i as u16),
            is_fragment: p.is_fragment(),
            payload_bit_len: p.payload_bit_len(),
            payload: p.into_payload(),
        };
        if let Some(done) = reassembler.push_delivered(msg).unwrap() {
            result = Some(done);
        }
    }
    let assembled = result.expect("message must reassemble");
    assert_eq!(assembled.bit_len, 21);
    assert_eq!(assembled.byte_len(), 3);
    assert_eq!(assembled.payload, raw);
    assert_eq!(assembled.group, Some(1));
    assert_eq!(reassembler.active_group_count(), 0);
    assert_eq!(reassembler.total_buffered_bytes(), 0);

    // Compatibility: peer sends byte-aligned payload_bit_len on last chunk while total_bits = 13.
    let h0 = FragmentHeader {
        group: 9,
        total_bits: 13,
        chunk_byte_size: 1,
        chunk_number: 0,
    };
    let h1 = FragmentHeader {
        group: 9,
        total_bits: 13,
        chunk_byte_size: 1,
        chunk_number: 1,
    };
    assert!(
        reassembler
            .push_delivered(delivered_fragment(ChannelId::ZERO, 10, h0, &[0x11], None))
            .unwrap()
            .is_none()
    );
    let done = reassembler
        .push_delivered(delivered_fragment(ChannelId::ZERO, 11, h1, &[0x1F], None))
        .unwrap()
        .expect("byte-aligned last chunk must be accepted");
    assert_eq!(done.bit_len, 13);
    assert_eq!(done.payload, Bytes::from_static(&[0x11, 0x1F]));
}

#[test]
fn reassembler_interleaving_passthrough_duplicates_and_single_chunk_fragment() {
    let mut frag = Fragmenter::new();
    let mut reassembler = FragmentReassembler::new(FragmentReassemblyConfig::default());

    let msg_a = deterministic_bytes(10, 3000);
    let msg_b = deterministic_bytes(20, 2600);
    let chunks_a = frag.prepare_payloads(msg_a.clone(), DEFAULT_MTU).unwrap();
    let chunks_b = frag.prepare_payloads(msg_b.clone(), DEFAULT_MTU).unwrap();
    assert_eq!(chunks_a.len(), 3);
    assert_eq!(chunks_b.len(), 3);

    // Interleave A[0], B[0], plain passthrough, duplicate A[0], A[2], B[2], B[1], A[1].
    let plain = DeliveredMessage {
        channel: ChannelId::ZERO,
        sequence: SequenceNumber::from_wrapping(2),
        is_fragment: false,
        payload_bit_len: 32,
        payload: Bytes::from_static(b"fast"),
    };
    let to_delivered = |seq: u16, p: &ReliablePayload| DeliveredMessage {
        channel: ChannelId::ZERO,
        sequence: SequenceNumber::from_wrapping(seq),
        is_fragment: p.is_fragment(),
        payload_bit_len: p.payload_bit_len(),
        payload: p.payload().clone(),
    };

    assert!(
        reassembler
            .push_delivered(to_delivered(0, &chunks_a[0]))
            .unwrap()
            .is_none()
    );
    assert!(
        reassembler
            .push_delivered(to_delivered(1, &chunks_b[0]))
            .unwrap()
            .is_none()
    );
    assert_eq!(reassembler.active_group_count(), 2);
    assert_eq!(reassembler.total_buffered_bytes(), 3000 + 2600);

    let fast = reassembler.push_delivered(plain).unwrap().unwrap();
    assert_eq!(fast.group, None);
    assert_eq!(fast.payload, Bytes::from_static(b"fast"));

    // Duplicate chunk A[0] is safely ignored and cannot prematurely complete group A.
    assert!(
        reassembler
            .push_delivered(to_delivered(3, &chunks_a[0]))
            .unwrap()
            .is_none()
    );
    assert_eq!(reassembler.stats().duplicate_chunks, 1);

    assert!(
        reassembler
            .push_delivered(to_delivered(4, &chunks_a[2]))
            .unwrap()
            .is_none()
    );
    assert!(
        reassembler
            .push_delivered(to_delivered(5, &chunks_b[2]))
            .unwrap()
            .is_none()
    );
    let done_b = reassembler
        .push_delivered(to_delivered(6, &chunks_b[1]))
        .unwrap()
        .unwrap();
    assert_eq!(done_b.payload, msg_b);
    assert_eq!(reassembler.active_group_count(), 1);
    assert_eq!(reassembler.total_buffered_bytes(), 3000);

    let done_a = reassembler
        .push_delivered(to_delivered(7, &chunks_a[1]))
        .unwrap()
        .unwrap();
    assert_eq!(done_a.payload, msg_a);
    assert_eq!(reassembler.active_group_count(), 0);
    assert_eq!(reassembler.total_buffered_bytes(), 0);

    // Single-chunk fragment completes immediately without leaving an active group.
    let single_hdr = FragmentHeader {
        group: 99,
        total_bits: 24,
        chunk_byte_size: 16,
        chunk_number: 0,
    };
    let single_done = reassembler
        .push_delivered(delivered_fragment(
            ChannelId::ZERO,
            8,
            single_hdr,
            b"abc",
            None,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(single_done.payload, Bytes::from_static(b"abc"));
    assert_eq!(reassembler.active_group_count(), 0);
}

#[test]
fn reassembler_rejects_zero_oob_and_bad_chunk_lengths() {
    let mut reassembler = FragmentReassembler::new(FragmentReassemblyConfig::default());

    let zero_bits = FragmentHeader {
        group: 1,
        total_bits: 0,
        chunk_byte_size: 10,
        chunk_number: 0,
    };
    assert_eq!(
        reassembler
            .push_delivered(delivered_fragment(ChannelId::ZERO, 0, zero_bits, &[], None))
            .unwrap_err(),
        FragmentError::ZeroTotalBits
    );

    let zero_chunk = FragmentHeader {
        group: 1,
        total_bits: 80,
        chunk_byte_size: 0,
        chunk_number: 0,
    };
    assert_eq!(
        reassembler
            .push_delivered(delivered_fragment(
                ChannelId::ZERO,
                1,
                zero_chunk,
                &[1],
                None
            ))
            .unwrap_err(),
        FragmentError::ZeroChunkSize
    );

    let oob_chunk = FragmentHeader {
        group: 2,
        total_bits: 160,
        chunk_byte_size: 10,
        chunk_number: u32::MAX,
    };
    assert_eq!(
        reassembler
            .push_delivered(delivered_fragment(
                ChannelId::ZERO,
                2,
                oob_chunk,
                &[0u8; 10],
                None
            ))
            .unwrap_err(),
        FragmentError::ChunkNumberOutOfRange {
            chunk_number: u32::MAX,
            total_chunks: 2,
        }
    );

    let wrong_len = FragmentHeader {
        group: 3,
        total_bits: 160,
        chunk_byte_size: 10,
        chunk_number: 0,
    };
    assert_eq!(
        reassembler
            .push_delivered(delivered_fragment(
                ChannelId::ZERO,
                3,
                wrong_len,
                &[0u8; 9],
                None
            ))
            .unwrap_err(),
        FragmentError::InvalidChunkLength {
            expected: 10,
            actual: 9,
        }
    );

    // Non-final chunk with truncated payload_bit_len (non-byte-aligned) is rejected.
    let bad_bits = delivered_fragment(
        ChannelId::ZERO,
        4,
        wrong_len,
        &[0u8; 10],
        Some((wrong_len.encoded_len() * 8 + 79) as u16),
    );
    assert_eq!(
        reassembler.push_delivered(bad_bits).unwrap_err(),
        FragmentError::InvalidChunkBitLength {
            declared_bits: 79,
            min_bits: 80,
            max_bits: 80,
        }
    );
    assert_eq!(reassembler.stats().rejected_chunks, 5);
}

#[test]
fn reassembler_rejects_inconsistent_group_and_isolates_channels() {
    let mut reassembler = FragmentReassembler::new(FragmentReassemblyConfig::default());

    let open_hdr = FragmentHeader {
        group: 4,
        total_bits: 160,
        chunk_byte_size: 10,
        chunk_number: 0,
    };
    assert!(
        reassembler
            .push_delivered(delivered_fragment(
                ChannelId::ZERO,
                0,
                open_hdr,
                &[0xAAu8; 10],
                None
            ))
            .unwrap()
            .is_none()
    );

    // Changing total_bits on same (channel, group) fails.
    let spoofed = FragmentHeader {
        group: 4,
        total_bits: 240,
        chunk_byte_size: 10,
        chunk_number: 1,
    };
    assert_eq!(
        reassembler
            .push_delivered(delivered_fragment(
                ChannelId::ZERO,
                1,
                spoofed,
                &[0u8; 10],
                None
            ))
            .unwrap_err(),
        FragmentError::InconsistentGroupHeader {
            group: 4,
            expected_total_bits: 160,
            actual_total_bits: 240,
            expected_chunk_byte_size: 10,
            actual_chunk_byte_size: 10,
        }
    );

    // Single-chunk header reusing an open multi-chunk group ID also fails.
    let single_conflict = FragmentHeader {
        group: 4,
        total_bits: 80,
        chunk_byte_size: 10,
        chunk_number: 0,
    };
    assert!(matches!(
        reassembler
            .push_delivered(delivered_fragment(
                ChannelId::ZERO,
                2,
                single_conflict,
                &[0u8; 10],
                None
            ))
            .unwrap_err(),
        FragmentError::InconsistentGroupHeader { group: 4, .. }
    ));

    // Same group ID (4) on a DIFFERENT channel is completely isolated and succeeds.
    let ch1 = ChannelId::new(1).unwrap();
    let other_ch_hdr = FragmentHeader {
        group: 4,
        total_bits: 24,
        chunk_byte_size: 10,
        chunk_number: 0,
    };
    let done = reassembler
        .push_delivered(delivered_fragment(ch1, 0, other_ch_hdr, b"xyz", None))
        .unwrap()
        .unwrap();
    assert_eq!(done.channel, ch1);
    assert_eq!(done.payload, Bytes::from_static(b"xyz"));
    assert_eq!(reassembler.active_group_count(), 1);
}

#[test]
fn reassembler_rejects_oversized_and_micro_chunk_dos_before_allocation() {
    let cfg = FragmentReassemblyConfig::new(2, 1024, 1500, 16).unwrap();
    let mut reassembler = FragmentReassembler::new(cfg);

    let oom_bomb = FragmentHeader {
        group: 1,
        total_bits: u32::MAX,
        chunk_byte_size: 1000,
        chunk_number: 0,
    };
    assert_eq!(
        reassembler
            .push_delivered(delivered_fragment(
                ChannelId::ZERO,
                0,
                oom_bomb,
                &[0u8; 1000],
                None
            ))
            .unwrap_err(),
        FragmentError::MessageTooLarge {
            bytes: 536_870_912,
            max_bytes: 1024,
        }
    );

    let micro_chunks = FragmentHeader {
        group: 2,
        total_bits: 1000 * 8,
        chunk_byte_size: 1,
        chunk_number: 0,
    };
    assert_eq!(
        reassembler
            .push_delivered(delivered_fragment(
                ChannelId::ZERO,
                1,
                micro_chunks,
                &[0u8; 1],
                None
            ))
            .unwrap_err(),
        FragmentError::TooManyChunks {
            chunks: 1000,
            max_chunks: 16,
        }
    );
    assert_eq!(reassembler.active_group_count(), 0);
    assert_eq!(reassembler.total_buffered_bytes(), 0);
}

#[test]
fn reassembler_enforces_active_group_and_total_buffer_budgets() {
    let cfg = FragmentReassemblyConfig::new(2, 1024, 1500, 16).unwrap();
    let mut reassembler = FragmentReassembler::new(cfg);

    // Open group 10 (900 bytes); group 11 (700 bytes) exceeds remaining 600-byte budget.
    let g10 = FragmentHeader {
        group: 10,
        total_bits: 900 * 8,
        chunk_byte_size: 450,
        chunk_number: 0,
    };
    assert!(
        reassembler
            .push_delivered(delivered_fragment(
                ChannelId::ZERO,
                0,
                g10,
                &[0u8; 450],
                None
            ))
            .unwrap()
            .is_none()
    );
    assert_eq!(reassembler.total_buffered_bytes(), 900);

    let g11 = FragmentHeader {
        group: 11,
        total_bits: 700 * 8,
        chunk_byte_size: 350,
        chunk_number: 0,
    };
    assert_eq!(
        reassembler
            .push_delivered(delivered_fragment(
                ChannelId::ZERO,
                1,
                g11,
                &[0u8; 350],
                None
            ))
            .unwrap_err(),
        FragmentError::TotalBufferLimitExceeded {
            required: 700,
            available: 600,
            max_total_bytes: 1500,
        }
    );

    // Open group 12 (500 bytes -> total 1400, 2/2 groups); group 13 hits max_groups == 2.
    let g12 = FragmentHeader {
        group: 12,
        total_bits: 500 * 8,
        chunk_byte_size: 250,
        chunk_number: 0,
    };
    assert!(
        reassembler
            .push_delivered(delivered_fragment(
                ChannelId::ZERO,
                2,
                g12,
                &[0u8; 250],
                None
            ))
            .unwrap()
            .is_none()
    );
    assert_eq!(reassembler.active_group_count(), 2);

    let g13 = FragmentHeader {
        group: 13,
        total_bits: 50 * 8,
        chunk_byte_size: 25,
        chunk_number: 0,
    };
    assert_eq!(
        reassembler
            .push_delivered(delivered_fragment(
                ChannelId::ZERO,
                3,
                g13,
                &[0u8; 25],
                None
            ))
            .unwrap_err(),
        FragmentError::TooManyActiveGroups { max_groups: 2 }
    );

    assert!(reassembler.abort_group(ChannelId::ZERO, 10));
    assert!(!reassembler.abort_group(ChannelId::ZERO, 10));
    assert_eq!(reassembler.active_group_count(), 1);
    assert_eq!(reassembler.total_buffered_bytes(), 500);

    reassembler.clear();
    assert_eq!(reassembler.active_group_count(), 0);
    assert_eq!(reassembler.total_buffered_bytes(), 0);
}

#[test]
fn fragmenter_small_mtu_bounds_and_3_byte_varuint_chunk_number() {
    // Starting group 0 is normalized to 1 per spec (groups always stay in 1..=u32::MAX).
    let mut frag = Fragmenter::with_starting_group(0);
    assert_eq!(frag.next_group(), 1);

    // Empty message requires at least FRAME_HEADER_LEN (5) bytes.
    for mtu in 0..=4 {
        assert_eq!(
            frag.prepare_payloads(Bytes::new(), mtu).unwrap_err(),
            FragmentError::MtuTooSmall {
                mtu,
                min_required: FRAME_HEADER_LEN,
            }
        );
    }
    assert_eq!(frag.prepare_payloads(Bytes::new(), 5).unwrap().len(), 1);

    // Verify exact `min_required` accuracy across small MTUs 5..=20.
    let bits = 64u32;
    let err = compute_chunk_byte_size(1, bits, 5).unwrap_err();
    let FragmentError::MtuTooSmall { min_required, .. } = err else {
        panic!("expected MtuTooSmall, got {err:?}");
    };
    assert!(compute_chunk_byte_size(1, bits, min_required - 1).is_err());
    for mtu in min_required..=20 {
        let chunk_size = compute_chunk_byte_size(1, bits, mtu).unwrap();
        assert!(chunk_size >= 1);
        let chunks = frag
            .fragment(Bytes::from(vec![0x77; 8]), bits, mtu)
            .unwrap();
        assert!(chunks.iter().all(|c| c.wire_len() <= mtu));
    }

    // 3-byte varuint chunk_number transition (16_383 -> 16_384): 32_770 bytes at MTU 14 -> 32_770 1-byte chunks.
    let big_small_mtu = Bytes::from(vec![0x33u8; 32_770]);
    let mut frag_3b = Fragmenter::new();
    let chunks_3b = frag_3b.fragment(big_small_mtu, 32_770 * 8, 14).unwrap();
    assert_eq!(chunks_3b.len(), 32_770);
    assert!(chunks_3b.iter().all(|c| c.wire_len() <= 14));
    assert_eq!(chunks_3b[16_383].wire_len(), 13);
    assert_eq!(chunks_3b[16_384].wire_len(), 14);
}

#[test]
fn fragmenter_and_reassembler_non_byte_aligned_and_65535_bit_boundary() {
    let mut frag = Fragmenter::new();
    let mut reassembler = FragmentReassembler::new(FragmentReassemblyConfig::default());

    for (bit_len, mtu) in [(1u32, 12usize), (29, 12), (10_005, 256)] {
        let byte_len = bit_len.div_ceil(8) as usize;
        let data = deterministic_bytes(u64::from(bit_len), byte_len);
        let payloads = frag
            .prepare_payloads_with_bit_len(data.clone(), bit_len, mtu)
            .unwrap();
        let mut assembled = None;
        for (idx, p) in payloads.into_iter().enumerate() {
            assert!(p.wire_len() <= mtu);
            let msg = DeliveredMessage {
                channel: ChannelId::ZERO,
                sequence: SequenceNumber::from_wrapping(idx as u16),
                is_fragment: p.is_fragment(),
                payload_bit_len: p.payload_bit_len(),
                payload: p.into_payload(),
            };
            if let Some(done) = reassembler.push_delivered(msg).unwrap() {
                assembled = Some(done);
            }
        }
        let done = assembled.expect("non-byte-aligned message must assemble");
        assert_eq!(done.bit_len, bit_len);
        assert_eq!(done.payload, data);
    }

    // Exact 65_535-bit boundary (8_192 bytes): unfragmented at MAX_MTU, fragmented at MTU 8_196.
    let max_65535 = deterministic_bytes(65_535, MAX_PAYLOAD_BYTE_LEN);
    let single = frag
        .prepare_payloads_with_bit_len(max_65535.clone(), u32::from(MAX_PAYLOAD_BIT_LEN), MAX_MTU)
        .unwrap();
    assert_eq!(single.len(), 1);
    assert!(!single[0].is_fragment());
    assert_eq!(single[0].payload_bit_len(), MAX_PAYLOAD_BIT_LEN);

    let split = frag
        .prepare_payloads_with_bit_len(max_65535.clone(), u32::from(MAX_PAYLOAD_BIT_LEN), 8_196)
        .unwrap();
    assert_eq!(split.len(), 2);
    assert!(
        split
            .iter()
            .all(|c| c.is_fragment() && c.wire_len() <= 8_196)
    );

    let mut out = None;
    for (idx, p) in split.into_iter().enumerate() {
        let msg = DeliveredMessage {
            channel: ChannelId::ZERO,
            sequence: SequenceNumber::from_wrapping(idx as u16),
            is_fragment: true,
            payload_bit_len: p.payload_bit_len(),
            payload: p.into_payload(),
        };
        if let Some(done) = reassembler.push_delivered(msg).unwrap() {
            out = Some(done);
        }
    }
    let done = out.unwrap();
    assert_eq!(done.bit_len, u32::from(MAX_PAYLOAD_BIT_LEN));
    assert_eq!(done.payload, max_65535);
}

#[test]
fn reassembler_rejects_bit_len_mismatch_invalid_header_and_short_last() {
    let mut reassembler = FragmentReassembler::new(FragmentReassemblyConfig::default());

    let bad_plain = DeliveredMessage {
        channel: ChannelId::ZERO,
        sequence: SequenceNumber::ZERO,
        is_fragment: false,
        payload_bit_len: 24,
        payload: Bytes::from_static(&[1, 2]),
    };
    assert_eq!(
        reassembler.push_delivered(bad_plain).unwrap_err(),
        FragmentError::BitLengthMismatch {
            bit_len: 24,
            expected_bytes: 3,
            actual_bytes: 2,
        }
    );

    let bad_frag_len = DeliveredMessage {
        channel: ChannelId::ZERO,
        sequence: SequenceNumber::from_wrapping(1),
        is_fragment: true,
        payload_bit_len: 64,
        payload: Bytes::from_static(&[1, 8, 1, 0]),
    };
    assert!(matches!(
        reassembler.push_delivered(bad_frag_len).unwrap_err(),
        FragmentError::BitLengthMismatch { .. }
    ));

    let trunc_hdr = DeliveredMessage {
        channel: ChannelId::ZERO,
        sequence: SequenceNumber::from_wrapping(2),
        is_fragment: true,
        payload_bit_len: 24,
        payload: Bytes::from_static(&[1, 8, 1]),
    };
    assert!(matches!(
        reassembler.push_delivered(trunc_hdr).unwrap_err(),
        FragmentError::InvalidHeader(DecodeError::UnexpectedEof { .. })
    ));

    // Undersized payload_bit_len on the LAST chunk (declared_bits < min_bits).
    let last_hdr = FragmentHeader {
        group: 1,
        total_bits: 14, // 2 bytes: chunk 0 = 8 bits, chunk 1 = 6 bits min
        chunk_byte_size: 1,
        chunk_number: 1,
    };
    let short_last = delivered_fragment(
        ChannelId::ZERO,
        3,
        last_hdr,
        &[0xFF],
        Some((last_hdr.encoded_len() * 8 + 5) as u16),
    );
    assert_eq!(
        reassembler.push_delivered(short_last).unwrap_err(),
        FragmentError::InvalidChunkBitLength {
            declared_bits: 5,
            min_bits: 6,
            max_bits: 8,
        }
    );
    assert_eq!(reassembler.stats().rejected_chunks, 4);
}

#[test]
fn reassembler_rejects_chunk_size_change_and_recovers_budget_and_stats() {
    let cfg = FragmentReassemblyConfig::new(2, 100, 100, 8).unwrap();
    let mut reassembler = FragmentReassembler::new(cfg);

    // Changing only chunk_byte_size while keeping total_bits identical -> InconsistentGroupHeader.
    let g_open = FragmentHeader {
        group: 7,
        total_bits: 100 * 8,
        chunk_byte_size: 50,
        chunk_number: 0,
    };
    assert!(
        reassembler
            .push_delivered(delivered_fragment(
                ChannelId::ZERO,
                0,
                g_open,
                &[1u8; 50],
                None
            ))
            .unwrap()
            .is_none()
    );
    let g_diff_chunk = FragmentHeader {
        group: 7,
        total_bits: 100 * 8,
        chunk_byte_size: 25,
        chunk_number: 1,
    };
    assert_eq!(
        reassembler
            .push_delivered(delivered_fragment(
                ChannelId::ZERO,
                1,
                g_diff_chunk,
                &[2u8; 25],
                None
            ))
            .unwrap_err(),
        FragmentError::InconsistentGroupHeader {
            group: 7,
            expected_total_bits: 800,
            actual_total_bits: 800,
            expected_chunk_byte_size: 50,
            actual_chunk_byte_size: 25,
        }
    );

    // Completing group 7 (100/100 budget) frees the full budget for group 8.
    let g_finish = FragmentHeader {
        group: 7,
        total_bits: 100 * 8,
        chunk_byte_size: 50,
        chunk_number: 1,
    };
    assert!(
        reassembler
            .push_delivered(delivered_fragment(
                ChannelId::ZERO,
                2,
                g_finish,
                &[2u8; 50],
                None
            ))
            .unwrap()
            .is_some()
    );
    let g_next = FragmentHeader {
        group: 8,
        total_bits: 100 * 8,
        chunk_byte_size: 50,
        chunk_number: 0,
    };
    assert!(
        reassembler
            .push_delivered(delivered_fragment(
                ChannelId::ZERO,
                3,
                g_next,
                &[3u8; 50],
                None
            ))
            .unwrap()
            .is_none()
    );
    assert!(reassembler.abort_group(ChannelId::ZERO, 8));
    assert_eq!(reassembler.total_buffered_bytes(), 0);

    let ok_plain = DeliveredMessage {
        channel: ChannelId::ZERO,
        sequence: SequenceNumber::from_wrapping(4),
        is_fragment: false,
        payload_bit_len: 8,
        payload: Bytes::from_static(&[0x42]),
    };
    assert!(reassembler.push_delivered(ok_plain).unwrap().is_some());

    let stats = reassembler.stats();
    assert_eq!(stats.completed_messages, 1);
    assert_eq!(stats.passthrough_messages, 1);
    assert_eq!(stats.chunks_accepted, 3);
    assert_eq!(stats.duplicate_chunks, 0);
    assert_eq!(stats.rejected_chunks, 1);
}

// ---------------------------------------------------------------------------
// 4. Full pipeline simulation: Fragmenter -> ReliableOrdered -> LossyNetwork -> Reassembler
// ---------------------------------------------------------------------------

struct PipelineOutcome {
    messages: Vec<ReassembledMessage>,
    active_groups_after: usize,
    buffered_bytes_after: usize,
    net_stats: common::NetworkStats,
    retransmits: u64,
}

fn can_enqueue_more(sender: &ReliableOrderedSender, has_more: bool) -> bool {
    if !has_more {
        return false;
    }
    let free_window =
        usize::from(sender.config().window_size()).saturating_sub(sender.window_span());
    let max_buffered = free_window.saturating_add(sender.config().max_pending_queue());
    sender.pending_count() < max_buffered
}

fn next_pipeline_time(
    now: Duration,
    sender: &ReliableOrderedSender,
    net: &LossyNetwork,
    has_more: bool,
) -> Option<Duration> {
    if can_enqueue_more(sender, has_more)
        || sender.next_deadline().is_some_and(|d| d <= now)
        || net.next_delivery_time().is_some_and(|t| t <= now)
    {
        return Some(now);
    }
    match (sender.next_deadline(), net.next_delivery_time()) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn deliver_pipeline_step(
    now: Duration,
    datagram_cfg: DatagramConfig,
    net: &mut LossyNetwork,
    sender: &mut ReliableOrderedSender,
    receiver: &mut ReliableOrderedReceiver,
    reassembler: &mut FragmentReassembler,
    out: &mut Vec<ReassembledMessage>,
) -> Result<(), String> {
    for arrived in net.deliver_due(now) {
        let frames = datagram_cfg
            .decode_datagram(arrived.payload)
            .map_err(|e| format!("decode_datagram failed: {e}"))?;
        match arrived.direction {
            Direction::AtoB => {
                for frame in frames {
                    let ordered = receiver
                        .receive_frame(frame)
                        .map_err(|e| format!("receive_frame failed: {e}"))?;
                    for delivered in ordered {
                        if let Some(msg) = reassembler
                            .push_delivered(delivered)
                            .map_err(|e| format!("push_delivered failed: {e}"))?
                        {
                            out.push(msg);
                        }
                    }
                }
                let ack_frames = receiver
                    .drain_ack_frames(datagram_cfg.max_datagram_size())
                    .map_err(|e| format!("drain_ack_frames failed: {e}"))?;
                let ack_dgrams = datagram_cfg
                    .pack_datagrams(&ack_frames)
                    .map_err(|e| format!("pack ack datagrams failed: {e}"))?;
                for dgram in ack_dgrams {
                    net.send(Direction::BtoA, now, dgram);
                }
            }
            Direction::BtoA => {
                for frame in frames {
                    let _ = sender
                        .on_ack_frame(&frame)
                        .map_err(|e| format!("on_ack_frame failed: {e}"))?;
                }
            }
        }
    }
    Ok(())
}

fn run_fragmented_pipeline(
    channel: ChannelId,
    inputs: &[Bytes],
    mtu: usize,
    net: LossyNetwork,
    reassembly_cfg: FragmentReassemblyConfig,
    max_virtual_time: Duration,
) -> Result<PipelineOutcome, String> {
    let datagram_cfg = DatagramConfig::new(mtu).map_err(|e| format!("invalid MTU: {e}"))?;
    let mut fragmenter = Fragmenter::new();
    let mut payloads = Vec::new();
    for msg in inputs {
        let parts = fragmenter
            .prepare_payloads(msg.clone(), mtu)
            .map_err(|e| format!("prepare_payloads failed: {e}"))?;
        payloads.extend(parts);
    }

    let sender_cfg = ReliableOrderedConfig::default()
        .with_resend_delays(Duration::from_millis(50), Duration::from_millis(400))
        .map_err(|e| format!("config error: {e}"))?
        .with_max_retransmits(Some(50))
        .with_max_pending_queue(32);

    let mut sender = ReliableOrderedSender::new(channel, sender_cfg);
    let mut receiver = ReliableOrderedReceiver::new(channel);
    let mut reassembler = FragmentReassembler::new(reassembly_cfg);
    let mut net = net;
    let mut next_idx = 0usize;
    let mut messages = Vec::with_capacity(inputs.len());
    let mut now = Duration::ZERO;

    while next_idx < payloads.len() || !sender.is_idle() || net.next_delivery_time().is_some() {
        if now > max_virtual_time {
            return Err(format!(
                "pipeline exceeded {max_virtual_time:?}: delivered_msgs={}, next_chunk={}/{}",
                messages.len(),
                next_idx,
                payloads.len()
            ));
        }

        while next_idx < payloads.len() {
            match sender.enqueue_payload(payloads[next_idx].clone()) {
                Ok(()) => next_idx += 1,
                Err(ReliableError::SendQueueFull { .. }) => break,
                Err(other) => return Err(format!("enqueue_payload failed: {other}")),
            }
        }

        let frames = sender
            .poll_transmit(now)
            .map_err(|e| format!("poll_transmit failed: {e}"))?;
        let dgrams = datagram_cfg
            .pack_datagrams(&frames)
            .map_err(|e| format!("pack_datagrams failed: {e}"))?;
        for dgram in dgrams {
            net.send(Direction::AtoB, now, dgram);
        }

        deliver_pipeline_step(
            now,
            datagram_cfg,
            &mut net,
            &mut sender,
            &mut receiver,
            &mut reassembler,
            &mut messages,
        )?;

        let Some(next_now) = next_pipeline_time(now, &sender, &net, next_idx < payloads.len())
        else {
            break;
        };
        now = next_now;
    }

    Ok(PipelineOutcome {
        messages,
        active_groups_after: reassembler.active_group_count(),
        buffered_bytes_after: reassembler.total_buffered_bytes(),
        net_stats: net.stats(),
        retransmits: sender.stats().retransmits,
    })
}

#[test]
fn lossy_sim_256_kib_message_through_reliable_ordered_with_20pct_loss() {
    let inputs = vec![
        Bytes::from_static(b"small-before"),
        deterministic_bytes(0x1111_2222_3333_4444, 256 * 1024),
        Bytes::new(),
        deterministic_bytes(0x5555_6666_7777_8888, 65_537),
        Bytes::from_static(b"small-after"),
    ];

    let net = LossyNetwork::symmetric(0xF00D_CAFE_BEEF_0103, LinkProfile::harsh_20pct_loss());
    let outcome = run_fragmented_pipeline(
        ChannelId::ZERO,
        &inputs,
        DEFAULT_MTU,
        net,
        FragmentReassemblyConfig::default(),
        Duration::from_secs(600),
    )
    .unwrap();

    assert_eq!(outcome.messages.len(), inputs.len());
    for (got, want) in outcome.messages.iter().zip(inputs.iter()) {
        assert_eq!(got.channel, ChannelId::ZERO);
        assert_eq!(got.bit_len, (want.len() * 8) as u32);
        assert_eq!(&got.payload, want);
    }
    assert_eq!(outcome.active_groups_after, 0);
    assert_eq!(outcome.buffered_bytes_after, 0);
    assert!(outcome.net_stats.dropped > 0);
    assert!(outcome.net_stats.duplicated > 0);
    assert!(outcome.net_stats.reordered > 0);
    assert!(outcome.retransmits > 0);

    // Also exercise asymmetric LossyNetwork::new + LinkProfile::lossless on a non-zero channel.
    let asymmetric = LossyNetwork::new(
        7,
        LinkProfile::lossless(Duration::from_millis(2)),
        LinkProfile::lossless(Duration::from_millis(2)),
    );
    let clean = run_fragmented_pipeline(
        ChannelId::new(4).unwrap(),
        &inputs[..2],
        DEFAULT_MTU,
        asymmetric,
        FragmentReassemblyConfig::default(),
        Duration::from_secs(60),
    )
    .unwrap();
    assert_eq!(clean.messages.len(), 2);
    assert_eq!(clean.messages[1].payload, inputs[1]);
}

// ---------------------------------------------------------------------------
// 5. Property-based tests (`proptest`)
// ---------------------------------------------------------------------------

proptest! {
    #[test]
    fn prop_fragment_header_roundtrip(
        group in any::<u32>(),
        total_bits in any::<u32>(),
        chunk_byte_size in any::<u32>(),
        chunk_number in any::<u32>(),
    ) {
        let hdr = FragmentHeader {
            group,
            total_bits,
            chunk_byte_size,
            chunk_number,
        };
        let mut wire = BytesMut::new();
        hdr.encode(&mut wire);
        prop_assert_eq!(wire.len(), hdr.encoded_len());
        prop_assert!((MIN_FRAGMENT_HEADER_LEN..=MAX_FRAGMENT_HEADER_LEN).contains(&wire.len()));

        let mut cursor = &wire[..];
        let decoded = FragmentHeader::decode(&mut cursor).unwrap();
        prop_assert_eq!(decoded, hdr);
        prop_assert!(cursor.is_empty());
    }

    #[test]
    fn prop_fragment_reassembler_never_panics_on_arbitrary_bytes(
        raw in prop::collection::vec(any::<u8>(), 0..512),
        seq in 0u16..1024,
    ) {
        let mut cursor = &raw[..];
        let _ = FragmentHeader::decode(&mut cursor);

        let mut reassembler = FragmentReassembler::new(FragmentReassemblyConfig::default());
        let bit_len = (raw.len() * 8) as u16;
        let msg = DeliveredMessage {
            channel: ChannelId::ZERO,
            sequence: SequenceNumber::from_wrapping(seq),
            is_fragment: true,
            payload_bit_len: bit_len,
            payload: Bytes::from(raw),
        };
        let _ = reassembler.push_delivered(msg);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]
    #[test]
    fn prop_payloads_up_to_256_kib_survive_loss_and_reordering(
        seed in any::<u64>(),
        payload_len in prop_oneof![
            0usize..=2_500,
            2_501usize..=65_536,
            65_537usize..=(256 * 1024),
        ],
        channel_raw in 0u8..=MAX_CHANNEL_ID,
        mtu in prop_oneof![Just(256usize), Just(DEFAULT_MTU), Just(4096usize)],
        drop_pct in 0u8..=25,
        dup_pct in 0u8..=20,
        reorder_pct in 0u8..=30,
    ) {
        let channel = ChannelId::new(channel_raw).unwrap();
        let data = deterministic_bytes(seed, payload_len);
        let profile = LinkProfile {
            drop_rate_pct: drop_pct,
            duplicate_rate_pct: dup_pct,
            reorder_rate_pct: reorder_pct,
            min_latency: Duration::from_millis(5),
            max_jitter: Duration::from_millis(15),
            reorder_extra_delay: Duration::from_millis(20),
        };
        let net = LossyNetwork::symmetric(seed ^ 0xA5A5_5A5A, profile);
        let outcome = run_fragmented_pipeline(
            channel,
            std::slice::from_ref(&data),
            mtu,
            net,
            FragmentReassemblyConfig::default(),
            Duration::from_secs(1200),
        )
        .unwrap();

        prop_assert_eq!(outcome.messages.len(), 1);
        prop_assert_eq!(outcome.messages[0].channel, channel);
        prop_assert_eq!(outcome.messages[0].bit_len, (payload_len * 8) as u32);
        prop_assert_eq!(&outcome.messages[0].payload, &data);
        prop_assert_eq!(outcome.active_groups_after, 0);
        prop_assert_eq!(outcome.buffered_bytes_after, 0);
    }
}
