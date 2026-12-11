//! Unit edge-case, property-based, and deterministic lossy-network tests for `M1.2`:
//! modular sequence numbers, ACK batches, and Sans-I/O `ReliableOrdered` channels.

mod common;

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use common::{Direction, LinkProfile, LossyNetwork};
use lidgren::{
    ACK_ENTRY_LEN, AckEntry, AckStatus, ChannelId, ConfigError, DEFAULT_MTU, DatagramConfig,
    DecodeError, DeliveredMessage, EncodeError, FRAME_HEADER_LEN, Frame, FrameHeader,
    MAX_BYTE_ALIGNED_PAYLOAD_LEN, MAX_CHANNEL_ID, MAX_MTU, MAX_PAYLOAD_BIT_LEN,
    MAX_PAYLOAD_BYTE_LEN, MAX_RELIABLE_SEQUENCE, MIN_MTU, NetMessageType, RELIABLE_WINDOW_SIZE,
    ReliableError, ReliableOrderedConfig, ReliableOrderedReceiver, ReliableOrderedSender,
    ReliablePayload, SEQUENCE_HALF_MODULUS, SEQUENCE_MODULUS, SequenceNumber, decode_ack_frame,
    decode_ack_payload, encode_ack_frame, encode_ack_payload, max_acks_per_frame, pack_ack_frames,
    relative_sequence_number,
};
use proptest::prelude::*;

fn seq(n: u16) -> SequenceNumber {
    assert!(n < SEQUENCE_MODULUS, "test helper seq({n}) out of range");
    SequenceNumber::from_wrapping(n)
}

// ---------------------------------------------------------------------------
// 1. Modular sequence number unit tests
// ---------------------------------------------------------------------------

#[test]
fn sequence_number_bounds_and_wrapping() {
    assert_eq!(SEQUENCE_MODULUS, 1024);
    assert_eq!(RELIABLE_WINDOW_SIZE, 64);
    assert_eq!(MAX_RELIABLE_SEQUENCE, 1023);
    assert_eq!(SEQUENCE_HALF_MODULUS, 512);

    assert_eq!(SequenceNumber::ZERO.get(), 0);
    assert_eq!(SequenceNumber::new(0).map(SequenceNumber::get), Some(0));
    assert_eq!(
        SequenceNumber::new(1023).map(SequenceNumber::get),
        Some(1023)
    );
    assert_eq!(SequenceNumber::new(1024), None);
    assert_eq!(SequenceNumber::new(0x7FFF), None);
    assert_eq!(SequenceNumber::new(u16::MAX), None);

    assert_eq!(SequenceNumber::from_wrapping(1024), SequenceNumber::ZERO);
    assert_eq!(SequenceNumber::from_wrapping(2047), seq(1023));

    assert_eq!(seq(1023).next(), seq(0));
    assert_eq!(seq(0).prev(), seq(1023));
    assert_eq!(seq(1020).wrapping_add(10), seq(6));
    assert_eq!(seq(6).wrapping_sub(10), seq(1020));
    assert_eq!(seq(42).wrapping_add(u16::MAX), seq(41));
    assert_eq!(seq(42).wrapping_sub(u16::MAX), seq(43));
}

#[test]
fn sequence_relative_distance_and_wrap_around_vectors() {
    let cases = [
        (0, 0, 0),
        (1023, 1023, 0),
        (0, 1023, 1),
        (1023, 0, -1),
        (10, 1000, 34),
        (1000, 10, -34),
        (63, 0, 63),
        (64, 0, 64),
        (0, 64, -64),
        (511, 0, 511),
        (512, 0, -512),
        (513, 0, -511),
        (0, 512, -512),
        (511, 1023, -512),
        (510, 1023, 511),
    ];

    for (nr, expected, want) in cases {
        assert_eq!(
            seq(nr).relative_to(seq(expected)),
            want,
            "relative_to({nr}, {expected})"
        );
        assert_eq!(relative_sequence_number(seq(nr), seq(expected)), want);
    }
}

#[test]
fn sequence_window_membership_and_slot_index_across_wrap_around() {
    let start = seq(1000);
    assert!(seq(1000).is_in_window(start, RELIABLE_WINDOW_SIZE));
    assert!(seq(1023).is_in_window(start, RELIABLE_WINDOW_SIZE));
    assert!(seq(0).is_in_window(start, RELIABLE_WINDOW_SIZE));
    assert!(seq(39).is_in_window(start, RELIABLE_WINDOW_SIZE));
    assert!(!seq(40).is_in_window(start, RELIABLE_WINDOW_SIZE));
    assert!(!seq(999).is_in_window(start, RELIABLE_WINDOW_SIZE));

    // Across 1023 -> 0, slot_index wraps seamlessly 63 -> 0 because 1024 % 64 == 0.
    assert_eq!(seq(1023).slot_index(), 63);
    assert_eq!(seq(0).slot_index(), 0);
    assert_eq!(seq(64).slot_index(), 0);

    let mut seen = [false; RELIABLE_WINDOW_SIZE as usize];
    for offset in 0..RELIABLE_WINDOW_SIZE {
        let idx = start.wrapping_add(offset).slot_index();
        assert!(!seen[idx], "duplicate slot index {idx} at offset {offset}");
        seen[idx] = true;
    }
    assert!(seen.iter().all(|&used| used));
}

// ---------------------------------------------------------------------------
// 2. ACK batch codec unit tests (NetMessageType::Acknowledge = 134)
// ---------------------------------------------------------------------------

#[test]
fn ack_wire_layout_and_roundtrip_vectors() {
    assert_eq!(ACK_ENTRY_LEN, 3);
    assert!(NetMessageType::RELIABLE_ORDERED_CHANNEL_0.is_reliable_channel());
    assert!(NetMessageType::UserReliableUnordered.is_reliable_channel());
    assert!(NetMessageType::UserReliableSequenced(ChannelId::ZERO).is_reliable_channel());
    assert!(!NetMessageType::UserUnreliable.is_reliable_channel());
    assert!(!NetMessageType::Acknowledge.is_reliable_channel());

    let entries = [
        AckEntry::reliable_ordered(ChannelId::ZERO, seq(0)),
        AckEntry::reliable_ordered(ChannelId::ZERO, seq(256)),
        AckEntry::reliable_ordered(ChannelId::new(31).unwrap(), seq(1023)),
        AckEntry::new(NetMessageType::UserReliableUnordered, seq(513)),
    ];

    let mut wire = BytesMut::new();
    encode_ack_payload(&entries, &mut wire);
    assert_eq!(
        &wire[..],
        &[
            67, 0x00, 0x00, // channel 67, seq 0
            67, 0x00, 0x01, // channel 67, seq 256 (0x0100 LE)
            98, 0xFF, 0x03, // channel 98, seq 1023 (0x03FF LE)
            34, 0x01, 0x02, // channel 34, seq 513 (0x0201 LE)
        ]
    );

    let decoded = decode_ack_payload(&wire).unwrap();
    assert_eq!(decoded, entries);

    let frame = encode_ack_frame(&entries, DEFAULT_MTU).unwrap();
    assert_eq!(frame.header.message_type, NetMessageType::Acknowledge);
    assert_eq!(frame.header.sequence_number, 0);
    assert!(!frame.header.is_fragment);
    assert_eq!(frame.header.payload_bit_len, 12 * 8);
    assert_eq!(decode_ack_frame(&frame).unwrap(), entries);
}

#[test]
fn ack_codec_rejects_truncated_non_multiple_and_invalid_seq() {
    assert_eq!(decode_ack_payload(&[]).unwrap(), Vec::new());

    for bad_len in [1usize, 2, 4, 5, 7, 8] {
        let buf = vec![67u8; bad_len];
        assert_eq!(
            decode_ack_payload(&buf).unwrap_err(),
            DecodeError::InvalidAckPayloadLength { len: bad_len }
        );
    }

    for bad_seq in [1024u16, 1025, 0x7FFF, 0x8000, u16::MAX] {
        let [lo, hi] = bad_seq.to_le_bytes();
        let raw = [67, lo, hi];
        assert_eq!(
            decode_ack_payload(&raw).unwrap_err(),
            DecodeError::InvalidSequenceNumber {
                sequence_number: bad_seq,
                modulus: SEQUENCE_MODULUS,
            }
        );
    }

    let wrong_type = Frame::new(
        NetMessageType::Ping,
        0,
        false,
        Bytes::from_static(&[67, 0, 0]),
    )
    .unwrap();
    assert_eq!(
        decode_ack_frame(&wrong_type).unwrap_err(),
        DecodeError::UnexpectedMessageType {
            expected: NetMessageType::Acknowledge,
            actual: NetMessageType::Ping,
        }
    );

    let frag_ack = Frame::new(
        NetMessageType::Acknowledge,
        0,
        true,
        Bytes::from_static(&[67, 0, 0]),
    )
    .unwrap();
    assert_eq!(
        decode_ack_frame(&frag_ack).unwrap_err(),
        DecodeError::UnexpectedFragment {
            message_type: NetMessageType::Acknowledge,
        }
    );

    let non_aligned = Frame::with_bit_len(
        NetMessageType::Acknowledge,
        0,
        false,
        23,
        Bytes::from_static(&[67, 0, 0]),
    )
    .unwrap();
    assert_eq!(
        decode_ack_frame(&non_aligned).unwrap_err(),
        DecodeError::InvalidAckBitLength {
            payload_bit_len: 23,
            payload_bytes: 3,
        }
    );
}

#[test]
fn ack_mtu_limits_and_batch_packing() {
    assert_eq!(max_acks_per_frame(0), 0);
    assert_eq!(max_acks_per_frame(MIN_MTU), 0);
    assert_eq!(max_acks_per_frame(7), 0);
    assert_eq!(max_acks_per_frame(8), 1);
    assert_eq!(max_acks_per_frame(10), 1);
    assert_eq!(max_acks_per_frame(11), 2);
    assert_eq!(max_acks_per_frame(DEFAULT_MTU), 398);
    assert_eq!(
        max_acks_per_frame(MAX_MTU),
        MAX_BYTE_ALIGNED_PAYLOAD_LEN / ACK_ENTRY_LEN
    );

    assert_eq!(
        encode_ack_frame(&[], DEFAULT_MTU).unwrap_err(),
        EncodeError::EmptyAckBatch
    );
    assert!(pack_ack_frames(&[], DEFAULT_MTU).unwrap().is_empty());

    let one = [AckEntry::reliable_ordered(ChannelId::ZERO, seq(1))];
    assert_eq!(
        encode_ack_frame(&one, 7).unwrap_err(),
        EncodeError::AckBatchTooLarge {
            count: 1,
            max_acks: 0,
        }
    );
    assert_eq!(
        pack_ack_frames(&one, 7).unwrap_err(),
        EncodeError::AckBatchTooLarge {
            count: 1,
            max_acks: 0,
        }
    );

    // 5 ACKs at MTU=11 (max 2 per frame) split into [2, 2, 1].
    let five: Vec<AckEntry> = (0..5)
        .map(|i| AckEntry::reliable_ordered(ChannelId::ZERO, seq(i)))
        .collect();
    assert_eq!(
        encode_ack_frame(&five, 11).unwrap_err(),
        EncodeError::AckBatchTooLarge {
            count: 5,
            max_acks: 2,
        }
    );

    let frames = pack_ack_frames(&five, 11).unwrap();
    assert_eq!(frames.len(), 3);
    assert!(frames.iter().all(|f| f.wire_len() <= 11));

    let unpacked: Vec<AckEntry> = frames
        .iter()
        .flat_map(|f| decode_ack_frame(f).unwrap())
        .collect();
    assert_eq!(unpacked, five);

    // Large ExpandMTU still caps per-frame payload so payload_bit_len never overflows u16.
    let max_per_frame = max_acks_per_frame(MAX_MTU);
    let oversized: Vec<AckEntry> = (0..=max_per_frame)
        .map(|i| {
            AckEntry::reliable_ordered(ChannelId::ZERO, SequenceNumber::from_wrapping(i as u16))
        })
        .collect();
    let big_frames = pack_ack_frames(&oversized, MAX_MTU).unwrap();
    assert_eq!(big_frames.len(), 2);
    assert_eq!(
        decode_ack_frame(&big_frames[0]).unwrap().len(),
        max_per_frame
    );
    assert_eq!(decode_ack_frame(&big_frames[1]).unwrap().len(), 1);
}

// ---------------------------------------------------------------------------
// 3. ReliableOrderedConfig, Sender, and Receiver unit edge-cases
// ---------------------------------------------------------------------------

#[test]
fn reliable_ordered_config_validation() {
    let default_cfg = ReliableOrderedConfig::default();
    assert_eq!(default_cfg.window_size(), RELIABLE_WINDOW_SIZE);
    assert!(default_cfg.initial_resend_delay() > Duration::ZERO);
    assert!(default_cfg.max_resend_delay() >= default_cfg.initial_resend_delay());
    assert!(default_cfg.backoff_multiplier() >= 1);

    assert_eq!(
        default_cfg.with_window_size(0).unwrap_err(),
        ConfigError::InvalidWindowSize {
            window_size: 0,
            min: 1,
            max: RELIABLE_WINDOW_SIZE,
        }
    );
    assert_eq!(
        default_cfg.with_window_size(65).unwrap_err(),
        ConfigError::InvalidWindowSize {
            window_size: 65,
            min: 1,
            max: RELIABLE_WINDOW_SIZE,
        }
    );
    assert_eq!(
        default_cfg
            .with_resend_delays(Duration::ZERO, Duration::from_secs(1))
            .unwrap_err(),
        ConfigError::ZeroResendDelay
    );
    assert_eq!(
        default_cfg
            .with_resend_delays(Duration::from_millis(200), Duration::from_millis(100))
            .unwrap_err(),
        ConfigError::InvalidMaxResendDelay {
            initial: Duration::from_millis(200),
            max: Duration::from_millis(100),
        }
    );
    assert_eq!(
        default_cfg.with_backoff_multiplier(0).unwrap_err(),
        ConfigError::InvalidBackoffMultiplier { multiplier: 0 }
    );
}

#[test]
fn sender_window_64_and_backpressure_queue() {
    let cfg = ReliableOrderedConfig::default().with_max_pending_queue(2);
    let mut sender = ReliableOrderedSender::new(ChannelId::ZERO, cfg);

    assert!(sender.is_idle());
    assert_eq!(sender.next_deadline(), None);

    // 64 open window slots + 2 backpressure slots = 66 accepted; 67th fails.
    for i in 0u16..66 {
        sender
            .enqueue(Bytes::copy_from_slice(&i.to_le_bytes()))
            .unwrap();
    }
    assert_eq!(
        sender.enqueue(Bytes::from_static(b"overflow")).unwrap_err(),
        ReliableError::SendQueueFull { capacity: 2 }
    );
    assert_eq!(sender.next_deadline(), Some(Duration::ZERO));

    let t0 = Duration::from_millis(10);
    let initial_frames = sender.poll_transmit(t0).unwrap();
    assert_eq!(initial_frames.len(), 64);
    assert_eq!(initial_frames[0].header.sequence_number, 0);
    assert_eq!(initial_frames[63].header.sequence_number, 63);
    assert_eq!(sender.in_flight_count(), 64);
    assert_eq!(sender.window_span(), 64);
    assert_eq!(sender.pending_count(), 2);

    // Window full and pending queue full -> backpressure still rejects new enqueues.
    assert_eq!(
        sender
            .enqueue(Bytes::from_static(b"still-full"))
            .unwrap_err(),
        ReliableError::SendQueueFull { capacity: 2 }
    );
}

#[test]
fn sender_selective_acks_slide_window_and_handle_duplicates() {
    let cfg = ReliableOrderedConfig::default().with_max_pending_queue(4);
    let mut sender = ReliableOrderedSender::new(ChannelId::ZERO, cfg);

    for i in 0u16..66 {
        sender
            .enqueue(Bytes::copy_from_slice(&i.to_le_bytes()))
            .unwrap();
    }
    let t0 = Duration::from_millis(10);
    assert_eq!(sender.poll_transmit(t0).unwrap().len(), 64);

    // Selective ACKs for 1..63 do NOT slide window_start while seq 0 is unacked.
    for i in 1u16..64 {
        assert_eq!(
            sender.on_ack(AckEntry::reliable_ordered(ChannelId::ZERO, seq(i))),
            AckStatus::Acked
        );
    }
    assert_eq!(sender.window_start(), seq(0));
    assert_eq!(sender.in_flight_count(), 1);
    assert_eq!(sender.window_span(), 64);
    assert!(
        sender
            .poll_transmit(t0 + Duration::from_millis(50))
            .unwrap()
            .is_empty()
    );

    // Duplicate ACK for seq 5 and ACK for another channel are handled cleanly.
    assert_eq!(
        sender.on_ack(AckEntry::reliable_ordered(ChannelId::ZERO, seq(5))),
        AckStatus::Duplicate
    );
    assert_eq!(
        sender.on_ack(AckEntry::reliable_ordered(
            ChannelId::new(1).unwrap(),
            seq(0)
        )),
        AckStatus::Ignored
    );

    // ACKing seq 0 slides window_start to 64 and releases queued messages 64 & 65.
    assert_eq!(
        sender.on_ack(AckEntry::reliable_ordered(ChannelId::ZERO, seq(0))),
        AckStatus::Acked
    );
    assert_eq!(sender.window_start(), seq(64));
    assert_eq!(sender.in_flight_count(), 0);
    assert_eq!(sender.window_span(), 0);
    assert_eq!(sender.next_deadline(), Some(Duration::ZERO));

    let released = sender
        .poll_transmit(t0 + Duration::from_millis(60))
        .unwrap();
    assert_eq!(released.len(), 2);
    assert_eq!(released[0].header.sequence_number, 64);
    assert_eq!(released[1].header.sequence_number, 65);
    assert_eq!(sender.pending_count(), 0);
}

#[test]
fn sender_exponential_backoff_cap_and_max_retransmits() {
    let cfg = ReliableOrderedConfig::default()
        .with_resend_delays(Duration::from_millis(100), Duration::from_millis(350))
        .unwrap()
        .with_backoff_multiplier(2)
        .unwrap()
        .with_max_retransmits(Some(3));
    let mut sender = ReliableOrderedSender::new(ChannelId::new(5).unwrap(), cfg);

    sender.enqueue(Bytes::from_static(b"hello")).unwrap();
    let t0 = Duration::from_millis(1000);
    let sent = sender.poll_transmit(t0).unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].header.message_type,
        NetMessageType::UserReliableOrdered(ChannelId::new(5).unwrap())
    );
    assert_eq!(
        sender.next_deadline(),
        Some(t0 + Duration::from_millis(100))
    );

    assert!(
        sender
            .poll_transmit(t0 + Duration::from_millis(99))
            .unwrap()
            .is_empty()
    );

    // Retransmit #1 at t0 + 100ms -> delay doubles to 200ms -> next deadline t1 + 200ms.
    let t1 = t0 + Duration::from_millis(100);
    assert_eq!(sender.poll_transmit(t1).unwrap().len(), 1);
    assert_eq!(
        sender.next_deadline(),
        Some(t1 + Duration::from_millis(200))
    );

    // Retransmit #2 at t1 + 200ms -> delay caps at 350ms (min(400, 350)).
    let t2 = t1 + Duration::from_millis(200);
    assert_eq!(sender.poll_transmit(t2).unwrap().len(), 1);
    assert_eq!(
        sender.next_deadline(),
        Some(t2 + Duration::from_millis(350))
    );

    // Retransmit #3 at t2 + 350ms -> still capped at 350ms.
    let t3 = t2 + Duration::from_millis(350);
    assert_eq!(sender.poll_transmit(t3).unwrap().len(), 1);
    assert_eq!(sender.stats().retransmits, 3);
    assert_eq!(
        sender.next_deadline(),
        Some(t3 + Duration::from_millis(350))
    );

    // At t3 + 350ms, max_retransmits (3) is exhausted -> error without mutating state.
    let t4 = t3 + Duration::from_millis(350);
    assert_eq!(
        sender.poll_transmit(t4).unwrap_err(),
        ReliableError::MaxRetransmitsExceeded {
            sequence: seq(0),
            retransmits: 3,
        }
    );
    assert_eq!(sender.stats().retransmits, 3);
}

#[test]
fn sender_zero_and_unlimited_retransmits_and_virtual_time_saturation() {
    let zero_cfg = ReliableOrderedConfig::default()
        .with_resend_delays(Duration::from_millis(50), Duration::from_millis(50))
        .unwrap()
        .with_max_retransmits(Some(0));
    let mut zero_sender = ReliableOrderedSender::new(ChannelId::ZERO, zero_cfg);
    zero_sender.enqueue(Bytes::from_static(b"once")).unwrap();
    assert_eq!(zero_sender.poll_transmit(Duration::ZERO).unwrap().len(), 1);
    assert_eq!(
        zero_sender
            .poll_transmit(Duration::from_millis(50))
            .unwrap_err(),
        ReliableError::MaxRetransmitsExceeded {
            sequence: seq(0),
            retransmits: 0,
        }
    );

    // Unlimited retransmits (`None`) + saturating virtual timestamps near Duration::MAX never panic.
    let unlim_cfg = ReliableOrderedConfig::default()
        .with_resend_delays(Duration::from_millis(50), Duration::from_secs(1))
        .unwrap()
        .with_max_retransmits(None);
    let mut unlim_sender = ReliableOrderedSender::new(ChannelId::ZERO, unlim_cfg);
    unlim_sender.enqueue(Bytes::from_static(b"sat")).unwrap();
    let near_max = Duration::MAX - Duration::from_millis(10);
    assert_eq!(unlim_sender.poll_transmit(near_max).unwrap().len(), 1);
    assert_eq!(unlim_sender.next_deadline(), Some(Duration::MAX));
    assert_eq!(unlim_sender.poll_transmit(Duration::MAX).unwrap().len(), 1);
    assert_eq!(unlim_sender.stats().retransmits, 1);
}

#[test]
fn receiver_validates_frames_and_drops_out_of_window_without_ack() {
    let mut receiver = ReliableOrderedReceiver::new(ChannelId::ZERO);

    let wrong_ch = Frame::new(
        NetMessageType::UserReliableOrdered(ChannelId::new(2).unwrap()),
        0,
        false,
        Bytes::from_static(b"x"),
    )
    .unwrap();
    assert_eq!(
        receiver.receive_frame(wrong_ch).unwrap_err(),
        ReliableError::WrongChannel {
            expected: NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
            actual: NetMessageType::UserReliableOrdered(ChannelId::new(2).unwrap()),
        }
    );

    let bad_seq = Frame::new(
        NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
        1024,
        false,
        Bytes::from_static(b"x"),
    )
    .unwrap();
    assert_eq!(
        receiver.receive_frame(bad_seq).unwrap_err(),
        ReliableError::InvalidSequenceNumber {
            sequence_number: 1024,
            modulus: SEQUENCE_MODULUS,
        }
    );

    let malformed = Frame {
        header: FrameHeader {
            message_type: NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
            sequence_number: 0,
            is_fragment: false,
            payload_bit_len: 32,
        },
        payload: Bytes::from_static(&[1, 2]),
    };
    assert_eq!(
        receiver.receive_frame(malformed).unwrap_err(),
        ReliableError::MalformedFrame {
            payload_bit_len: 32,
            expected_bytes: 4,
            actual_bytes: 2,
        }
    );

    // Out-of-window (rel == 64) is dropped WITHOUT queueing an ACK.
    let too_far = Frame::new(
        NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
        64,
        false,
        Bytes::from_static(b"far"),
    )
    .unwrap();
    assert!(receiver.receive_frame(too_far).unwrap().is_empty());
    assert_eq!(receiver.pending_ack_count(), 0);
    assert_eq!(receiver.stats().dropped_out_of_window, 1);
}

#[test]
fn receiver_out_of_order_buffering_dedup_and_reack_on_lost_acks() {
    let mut receiver = ReliableOrderedReceiver::new(ChannelId::ZERO);

    let f2 = Frame::new(
        NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
        2,
        false,
        Bytes::from_static(b"two"),
    )
    .unwrap();
    let f1 = Frame::new(
        NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
        1,
        false,
        Bytes::from_static(b"one"),
    )
    .unwrap();
    assert!(receiver.receive_frame(f2.clone()).unwrap().is_empty());
    assert!(receiver.receive_frame(f1).unwrap().is_empty());
    // Duplicate of buffered seq 2 does not grow buffered_count or duplicate pending ACKs.
    assert!(receiver.receive_frame(f2).unwrap().is_empty());
    assert_eq!(receiver.buffered_count(), 2);
    assert_eq!(receiver.stats().duplicates, 1);
    assert_eq!(
        receiver.drain_pending_acks(),
        vec![
            AckEntry::reliable_ordered(ChannelId::ZERO, seq(2)),
            AckEntry::reliable_ordered(ChannelId::ZERO, seq(1)),
        ]
    );

    // Arriving seq 0 releases 0, 1, 2 strictly in order.
    let f0 = Frame::new(
        NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
        0,
        false,
        Bytes::from_static(b"zero"),
    )
    .unwrap();
    let delivered = receiver.receive_frame(f0.clone()).unwrap();
    let payloads: Vec<&[u8]> = delivered.iter().map(|m| m.payload.as_ref()).collect();
    assert_eq!(payloads, vec![b"zero".as_slice(), b"one", b"two"]);
    assert_eq!(receiver.expected_sequence(), seq(3));
    assert_eq!(receiver.buffered_count(), 0);
    assert_eq!(
        receiver.drain_pending_acks(),
        vec![AckEntry::reliable_ordered(ChannelId::ZERO, seq(0))]
    );

    // Duplicate of already-delivered seq 0 (rel < 0) re-queues ACK without re-delivering.
    assert!(receiver.receive_frame(f0.clone()).unwrap().is_empty());
    assert_eq!(
        receiver.drain_pending_acks(),
        vec![AckEntry::reliable_ordered(ChannelId::ZERO, seq(0))]
    );

    // Even if all 64 ACKs were lost (receiver advanced by 64), duplicate seq 0 (rel == -64) gets re-ACKed.
    for s in 3u16..64 {
        let frame = Frame::new(
            NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
            s,
            false,
            Bytes::from_static(b"ok"),
        )
        .unwrap();
        assert_eq!(receiver.receive_frame(frame).unwrap().len(), 1);
    }
    let _ = receiver.drain_pending_acks();
    assert_eq!(receiver.expected_sequence(), seq(64));
    assert!(receiver.receive_frame(f0).unwrap().is_empty());
    assert_eq!(
        receiver.drain_pending_acks(),
        vec![AckEntry::reliable_ordered(ChannelId::ZERO, seq(0))]
    );
}

#[test]
fn receiver_deduplicates_ack_storm_within_bounded_set() {
    let mut receiver = ReliableOrderedReceiver::new(ChannelId::ZERO);
    let f0 = Frame::new(
        NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
        0,
        false,
        Bytes::from_static(b"ok"),
    )
    .unwrap();
    assert_eq!(receiver.receive_frame(f0.clone()).unwrap().len(), 1);
    for _ in 0..5_000 {
        assert!(receiver.receive_frame(f0.clone()).unwrap().is_empty());
    }
    assert_eq!(receiver.pending_ack_count(), 1);
    assert_eq!(receiver.stats().duplicates, 5_000);
}

#[test]
fn sender_and_receiver_wrap_around_1023_to_0_directly() {
    let mut sender = ReliableOrderedSender::new(ChannelId::ZERO, ReliableOrderedConfig::default());
    let mut receiver = ReliableOrderedReceiver::new(ChannelId::ZERO);

    // Advance both ends smoothly to sequence 1020.
    for i in 0u16..1020 {
        sender
            .enqueue(Bytes::copy_from_slice(&i.to_le_bytes()))
            .unwrap();
        let frames = sender
            .poll_transmit(Duration::from_millis(u64::from(i)))
            .unwrap();
        assert_eq!(frames.len(), 1);
        let delivered = receiver.receive_frame(frames[0].clone()).unwrap();
        assert_eq!(delivered.len(), 1);
        assert_eq!(sender.on_ack_batch(&receiver.drain_pending_acks()), 1);
    }
    assert_eq!(sender.window_start(), seq(1020));
    assert_eq!(receiver.expected_sequence(), seq(1020));

    // Send 8 messages straddling 1020..1023 -> 0..3 and deliver them completely reversed.
    for i in 1020u16..1028 {
        sender
            .enqueue(Bytes::copy_from_slice(&i.to_le_bytes()))
            .unwrap();
    }
    let batch = sender.poll_transmit(Duration::from_secs(2)).unwrap();
    let seqs: Vec<u16> = batch.iter().map(|f| f.header.sequence_number).collect();
    assert_eq!(seqs, vec![1020, 1021, 1022, 1023, 0, 1, 2, 3]);

    let mut delivered = Vec::new();
    for frame in batch.into_iter().rev() {
        delivered.extend(receiver.receive_frame(frame).unwrap());
    }
    let delivered_seqs: Vec<u16> = delivered.iter().map(|m| m.sequence.get()).collect();
    assert_eq!(delivered_seqs, vec![1020, 1021, 1022, 1023, 0, 1, 2, 3]);
    assert_eq!(receiver.expected_sequence(), seq(4));

    // Apply ACKs in reverse order (3..0, 1023..1020) so window_start slides only on 1020.
    let acks = receiver.drain_pending_acks();
    assert_eq!(sender.on_ack_batch(&acks), 8);
    assert_eq!(sender.window_start(), seq(4));
    assert!(sender.is_idle());
}

#[test]
fn preserves_is_fragment_and_exact_payload_bit_len_for_m1_3() {
    let channel = ChannelId::new(7).unwrap();
    let mut sender = ReliableOrderedSender::new(channel, ReliableOrderedConfig::default());
    let mut receiver = ReliableOrderedReceiver::new(channel);

    let items = [
        ReliablePayload::new(Bytes::from_static(b"plain")).unwrap(),
        ReliablePayload::fragment(Bytes::from_static(&[0xAA, 0xBB, 0xCC])).unwrap(),
        ReliablePayload::with_bit_len(Bytes::from_static(&[0x12, 0x34]), 13, true).unwrap(),
        ReliablePayload::with_bit_len(Bytes::from_static(&[0x01]), 1, false).unwrap(),
    ];

    for item in &items {
        sender.enqueue_payload(item.clone()).unwrap();
    }
    let frames = sender.poll_transmit(Duration::ZERO).unwrap();
    assert_eq!(frames.len(), items.len());

    let mut delivered: Vec<DeliveredMessage> = Vec::new();
    for frame in frames.into_iter().rev() {
        delivered.extend(receiver.receive_frame(frame).unwrap());
    }

    assert_eq!(delivered.len(), items.len());
    for (i, (got, want)) in delivered.iter().zip(items.iter()).enumerate() {
        assert_eq!(got.channel, channel);
        assert_eq!(got.sequence, seq(i as u16));
        assert_eq!(got.is_fragment, want.is_fragment());
        assert_eq!(got.payload_bit_len, want.payload_bit_len());
        assert_eq!(&got.payload, want.payload());
    }
}

#[test]
fn receiver_drain_ack_frames_preserves_queue_on_too_small_mtu() {
    let mut receiver = ReliableOrderedReceiver::new(ChannelId::ZERO);
    let f0 = Frame::new(
        NetMessageType::RELIABLE_ORDERED_CHANNEL_0,
        0,
        false,
        Bytes::from_static(b"a"),
    )
    .unwrap();
    assert_eq!(receiver.receive_frame(f0).unwrap().len(), 1);
    assert_eq!(receiver.pending_ack_count(), 1);

    assert_eq!(
        receiver.drain_ack_frames(7).unwrap_err(),
        EncodeError::AckBatchTooLarge {
            count: 1,
            max_acks: 0,
        }
    );
    assert_eq!(receiver.pending_ack_count(), 1);
    let ack_frames = receiver.drain_ack_frames(DEFAULT_MTU).unwrap();
    assert_eq!(ack_frames.len(), 1);
    assert_eq!(receiver.pending_ack_count(), 0);
}

#[test]
fn ack_frame_empty_payload_decodes_to_empty_vec() {
    let empty_ack = Frame::new(NetMessageType::Acknowledge, 0, false, Bytes::new()).unwrap();
    assert!(decode_ack_frame(&empty_ack).unwrap().is_empty());
}

#[test]
fn sender_small_window_size_and_ack_slot_collision_ignored() {
    let cfg = ReliableOrderedConfig::new(
        4,
        Duration::from_millis(50),
        Duration::from_millis(200),
        2,
        Some(5),
        2,
    )
    .unwrap();
    assert_eq!(cfg.window_size(), 4);
    assert_eq!(cfg.initial_resend_delay(), Duration::from_millis(50));
    assert_eq!(cfg.max_resend_delay(), Duration::from_millis(200));
    assert_eq!(cfg.backoff_multiplier(), 2);
    assert_eq!(cfg.max_retransmits(), Some(5));
    assert_eq!(cfg.max_pending_queue(), 2);

    let mut sender = ReliableOrderedSender::new(ChannelId::ZERO, cfg);
    for i in 0u8..6 {
        sender.enqueue(Bytes::copy_from_slice(&[i])).unwrap();
    }
    let frames = sender.poll_transmit(Duration::ZERO).unwrap();
    assert_eq!(frames.len(), 4);
    assert_eq!(sender.window_span(), 4);
    assert_eq!(sender.pending_count(), 2);

    // seq 64 shares slot_index() == 0 with window_start (seq 0) but lies outside [0, 4).
    assert_eq!(seq(64).slot_index(), seq(0).slot_index());
    assert_eq!(
        sender.on_ack(AckEntry::reliable_ordered(ChannelId::ZERO, seq(64))),
        AckStatus::Ignored
    );
    // Out-of-window future ACK (seq 4) and stale past ACK (seq 1023, rel = -1) are ignored.
    assert_eq!(
        sender.on_ack(AckEntry::reliable_ordered(ChannelId::ZERO, seq(4))),
        AckStatus::Ignored
    );
    assert_eq!(
        sender.on_ack(AckEntry::reliable_ordered(ChannelId::ZERO, seq(1023))),
        AckStatus::Ignored
    );
    assert_eq!(sender.in_flight_count(), 4);
    assert_eq!(sender.window_start(), seq(0));

    // Real ACK for seq 0 slides the 4-slot window by 1 and admits seq 4.
    assert_eq!(
        sender.on_ack(AckEntry::reliable_ordered(ChannelId::ZERO, seq(0))),
        AckStatus::Acked
    );
    assert_eq!(sender.window_start(), seq(1));
    let next = sender.poll_transmit(Duration::from_millis(10)).unwrap();
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].header.sequence_number, 4);
}

#[test]
fn reliable_payload_validation_getters_and_max_65535_bits_roundtrip() {
    // 8_192 bytes byte-aligned would require 65_536 bits (> u16::MAX) -> rejected.
    let too_big = Bytes::from(vec![0x5Au8; MAX_PAYLOAD_BYTE_LEN]);
    assert_eq!(
        ReliablePayload::new(too_big.clone()).unwrap_err(),
        EncodeError::PayloadTooLarge {
            byte_len: MAX_PAYLOAD_BYTE_LEN,
            max_bytes: MAX_BYTE_ALIGNED_PAYLOAD_LEN,
        }
    );

    // Mismatched bit length -> rejected.
    assert_eq!(
        ReliablePayload::with_bit_len(Bytes::from_static(&[1, 2]), 24, false).unwrap_err(),
        EncodeError::PayloadLengthMismatch {
            payload_bit_len: 24,
            expected_bytes: 3,
            actual_bytes: 2,
        }
    );

    // Exact maximum 65_535 bits (8_192 bytes) roundtrips cleanly through Sender -> Datagram -> Receiver.
    let max_payload =
        ReliablePayload::with_bit_len(too_big.clone(), MAX_PAYLOAD_BIT_LEN, true).unwrap();
    assert_eq!(
        max_payload.wire_len(),
        FRAME_HEADER_LEN + MAX_PAYLOAD_BYTE_LEN
    );
    assert_eq!(max_payload.clone().into_payload(), too_big);

    let mut sender = ReliableOrderedSender::new(ChannelId::ZERO, ReliableOrderedConfig::default());
    let mut receiver = ReliableOrderedReceiver::new(ChannelId::ZERO);
    let expanded_mtu = DatagramConfig::new(MAX_MTU).unwrap();

    sender.enqueue_payload(max_payload).unwrap();
    let frames = sender.poll_transmit(Duration::ZERO).unwrap();
    let wire = expanded_mtu.encode_datagram(&frames).unwrap();
    let decoded_frames = expanded_mtu.decode_datagram(wire).unwrap();
    let delivered = receiver.receive_frame(decoded_frames[0].clone()).unwrap();

    assert_eq!(delivered.len(), 1);
    assert!(delivered[0].is_fragment);
    assert_eq!(delivered[0].payload_bit_len, MAX_PAYLOAD_BIT_LEN);
    assert_eq!(delivered[0].payload, too_big);
}

#[test]
fn sender_max_retransmits_is_transactional_across_multiple_slots_and_pending() {
    let cfg = ReliableOrderedConfig::new(
        3,
        Duration::from_millis(100),
        Duration::from_millis(200),
        2,
        Some(1),
        4,
    )
    .unwrap();
    let mut sender = ReliableOrderedSender::new(ChannelId::ZERO, cfg);

    sender.enqueue(Bytes::from_static(b"m0")).unwrap();
    sender.enqueue(Bytes::from_static(b"m1")).unwrap();
    assert_eq!(sender.poll_transmit(Duration::ZERO).unwrap().len(), 2);

    // Both m0 and m1 perform their 1st (and final allowed) retransmit at t=100ms -> deadline t=300ms.
    assert_eq!(
        sender
            .poll_transmit(Duration::from_millis(100))
            .unwrap()
            .len(),
        2
    );
    assert_eq!(sender.stats().retransmits, 2);

    // Queue m2 while window still has 1 free slot (window_size = 3).
    sender.enqueue(Bytes::from_static(b"m2")).unwrap();
    assert_eq!(sender.pending_count(), 1);

    // At t=300ms, m0 exceeds max_retransmits -> must fail transactionally without mutating m1 or admitting m2.
    assert_eq!(
        sender
            .poll_transmit(Duration::from_millis(300))
            .unwrap_err(),
        ReliableError::MaxRetransmitsExceeded {
            sequence: seq(0),
            retransmits: 1,
        }
    );
    assert_eq!(sender.stats().retransmits, 2);
    assert_eq!(sender.pending_count(), 1);
    assert_eq!(sender.next_sequence(), seq(2));

    // Even after ACKing m0, m1 is still untouched and hits MaxRetransmitsExceeded at t=300ms.
    assert_eq!(
        sender.on_ack(AckEntry::reliable_ordered(ChannelId::ZERO, seq(0))),
        AckStatus::Acked
    );
    assert_eq!(
        sender
            .poll_transmit(Duration::from_millis(300))
            .unwrap_err(),
        ReliableError::MaxRetransmitsExceeded {
            sequence: seq(1),
            retransmits: 1,
        }
    );
    assert_eq!(sender.pending_count(), 1);
    assert_eq!(sender.next_sequence(), seq(2));
}

// ---------------------------------------------------------------------------
// 4. Deterministic lossy-network simulation tests (virtual time, full framing)
// ---------------------------------------------------------------------------

struct SimOutcome {
    delivered: Vec<DeliveredMessage>,
    final_time: Duration,
    net_stats: common::NetworkStats,
    sender_retransmits: u64,
    receiver_duplicates: u64,
}

fn deliver_network_step(
    now: Duration,
    datagram_cfg: DatagramConfig,
    net: &mut LossyNetwork,
    sender: &mut ReliableOrderedSender,
    receiver: &mut ReliableOrderedReceiver,
    delivered: &mut Vec<DeliveredMessage>,
) -> Result<(), String> {
    for arrived in net.deliver_due(now) {
        let frames = datagram_cfg
            .decode_datagram(arrived.payload)
            .map_err(|e| format!("simulated datagram decode failed: {e}"))?;
        match arrived.direction {
            Direction::AtoB => {
                for frame in frames {
                    let msgs = receiver
                        .receive_frame(frame)
                        .map_err(|e| format!("receiver rejected frame: {e}"))?;
                    delivered.extend(msgs);
                }
                let ack_frames = receiver
                    .drain_ack_frames(datagram_cfg.max_datagram_size())
                    .map_err(|e| format!("drain_ack_frames failed: {e}"))?;
                let ack_datagrams = datagram_cfg
                    .pack_datagrams(&ack_frames)
                    .map_err(|e| format!("pack ack datagrams failed: {e}"))?;
                for dgram in ack_datagrams {
                    net.send(Direction::BtoA, now, dgram);
                }
            }
            Direction::BtoA => {
                for frame in frames {
                    let _ = sender
                        .on_ack_frame(&frame)
                        .map_err(|e| format!("sender ACK decode failed: {e}"))?;
                }
            }
        }
    }
    Ok(())
}

fn can_enqueue_more(sender: &ReliableOrderedSender, has_more_to_enqueue: bool) -> bool {
    if !has_more_to_enqueue {
        return false;
    }
    let free_window =
        usize::from(sender.config().window_size()).saturating_sub(sender.window_span());
    let max_buffered = free_window.saturating_add(sender.config().max_pending_queue());
    sender.pending_count() < max_buffered
}

fn next_sim_time(
    now: Duration,
    sender: &ReliableOrderedSender,
    net: &LossyNetwork,
    has_more_to_enqueue: bool,
) -> Option<Duration> {
    if can_enqueue_more(sender, has_more_to_enqueue)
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

fn run_channel_simulation(
    channel: ChannelId,
    messages: &[ReliablePayload],
    sender_cfg: ReliableOrderedConfig,
    datagram_cfg: DatagramConfig,
    mut net: LossyNetwork,
    max_virtual_time: Duration,
) -> Result<SimOutcome, String> {
    let mut sender = ReliableOrderedSender::new(channel, sender_cfg);
    let mut receiver = ReliableOrderedReceiver::new(channel);
    let mut next_enqueue_idx = 0usize;
    let mut delivered = Vec::with_capacity(messages.len());
    let mut now = Duration::ZERO;

    while next_enqueue_idx < messages.len()
        || !sender.is_idle()
        || net.next_delivery_time().is_some()
    {
        if now > max_virtual_time {
            return Err(format!(
                "simulation exceeded {max_virtual_time:?}: delivered={}, next_enqueue={}, in_flight={}, pending={}",
                delivered.len(),
                next_enqueue_idx,
                sender.in_flight_count(),
                sender.pending_count()
            ));
        }

        while next_enqueue_idx < messages.len() {
            match sender.enqueue_payload(messages[next_enqueue_idx].clone()) {
                Ok(()) => next_enqueue_idx += 1,
                Err(ReliableError::SendQueueFull { .. }) => break,
                Err(other) => return Err(format!("unexpected enqueue error: {other}")),
            }
        }

        let out_frames = sender
            .poll_transmit(now)
            .map_err(|e| format!("poll_transmit failed at {now:?}: {e}"))?;
        let out_datagrams = datagram_cfg
            .pack_datagrams(&out_frames)
            .map_err(|e| format!("pack data datagrams failed: {e}"))?;
        for dgram in out_datagrams {
            net.send(Direction::AtoB, now, dgram);
        }

        deliver_network_step(
            now,
            datagram_cfg,
            &mut net,
            &mut sender,
            &mut receiver,
            &mut delivered,
        )?;

        let Some(next_now) = next_sim_time(now, &sender, &net, next_enqueue_idx < messages.len())
        else {
            break;
        };
        now = next_now;
    }

    Ok(SimOutcome {
        delivered,
        final_time: now,
        net_stats: net.stats(),
        sender_retransmits: sender.stats().retransmits,
        receiver_duplicates: receiver.stats().duplicates,
    })
}

#[test]
fn lossy_sim_20pct_loss_duplication_reordering_and_wrap_around() {
    // 1400 messages exercises full 64-slot windows and wrap-around across 1023 -> 0.
    let messages: Vec<ReliablePayload> = (0u32..1400)
        .map(|i| {
            let raw = Bytes::copy_from_slice(&i.to_le_bytes());
            if i % 7 == 0 {
                ReliablePayload::with_bit_len(raw, 29, true).unwrap()
            } else {
                ReliablePayload::new(raw).unwrap()
            }
        })
        .collect();

    let cfg = ReliableOrderedConfig::default()
        .with_resend_delays(Duration::from_millis(60), Duration::from_millis(500))
        .unwrap()
        .with_max_retransmits(Some(32))
        .with_max_pending_queue(32);

    let net = LossyNetwork::symmetric(0xDEAD_BEEF_CAFE_1234, LinkProfile::harsh_20pct_loss());
    let outcome = run_channel_simulation(
        ChannelId::ZERO,
        &messages,
        cfg,
        DatagramConfig::default(),
        net,
        Duration::from_secs(600),
    )
    .unwrap();

    assert_eq!(outcome.delivered.len(), messages.len());
    for (idx, (got, want)) in outcome.delivered.iter().zip(messages.iter()).enumerate() {
        assert_eq!(got.sequence, SequenceNumber::from_wrapping(idx as u16));
        assert_eq!(got.is_fragment, want.is_fragment());
        assert_eq!(got.payload_bit_len, want.payload_bit_len());
        assert_eq!(&got.payload, want.payload());
    }

    assert!(outcome.net_stats.dropped > 0, "expected packet drops");
    assert!(
        outcome.net_stats.duplicated > 0,
        "expected packet duplicates"
    );
    assert!(
        outcome.net_stats.reordered > 0,
        "expected packet reordering"
    );
    assert!(outcome.sender_retransmits > 0, "expected retransmissions");
    assert!(
        outcome.receiver_duplicates > 0,
        "expected receiver dedup hits"
    );
    assert!(outcome.final_time > Duration::ZERO);
}

#[test]
fn lossy_sim_heavy_ack_loss_recovers_without_deadlock() {
    // Data path is 100% reliable; ACK return path drops 60% of datagrams.
    let messages: Vec<ReliablePayload> = (0u32..256)
        .map(|i| ReliablePayload::new(Bytes::copy_from_slice(&i.to_le_bytes())).unwrap())
        .collect();

    let data_link = LinkProfile::lossless(Duration::from_millis(5));
    let ack_link = LinkProfile {
        drop_rate_pct: 60,
        duplicate_rate_pct: 10,
        reorder_rate_pct: 20,
        min_latency: Duration::from_millis(5),
        max_jitter: Duration::from_millis(15),
        reorder_extra_delay: Duration::from_millis(20),
    };

    let cfg = ReliableOrderedConfig::default()
        .with_resend_delays(Duration::from_millis(40), Duration::from_millis(300))
        .unwrap()
        .with_max_retransmits(Some(40))
        .with_max_pending_queue(16);

    let net = LossyNetwork::new(0xA0C0_FFEE_0001, data_link, ack_link);
    let outcome = run_channel_simulation(
        ChannelId::new(3).unwrap(),
        &messages,
        cfg,
        DatagramConfig::default(),
        net,
        Duration::from_secs(300),
    )
    .unwrap();

    assert_eq!(outcome.delivered.len(), messages.len());
    for (idx, (got, want)) in outcome.delivered.iter().zip(messages.iter()).enumerate() {
        assert_eq!(got.channel, ChannelId::new(3).unwrap());
        assert_eq!(got.sequence, SequenceNumber::from_wrapping(idx as u16));
        assert_eq!(&got.payload, want.payload());
    }
    assert!(outcome.net_stats.dropped > 0);
    assert!(outcome.sender_retransmits > 0);
    assert!(outcome.receiver_duplicates > 0);
}

#[test]
fn lossy_sim_zero_pending_queue_and_small_window_completes_all_messages() {
    let messages: Vec<ReliablePayload> = (0u32..120)
        .map(|i| ReliablePayload::new(Bytes::copy_from_slice(&i.to_le_bytes())).unwrap())
        .collect();

    let cfg = ReliableOrderedConfig::default()
        .with_window_size(4)
        .unwrap()
        .with_resend_delays(Duration::from_millis(40), Duration::from_millis(300))
        .unwrap()
        .with_max_retransmits(Some(40))
        .with_max_pending_queue(0);

    // Lossless run exercises the exact (None, None) idle transition between batches.
    let lossless = LossyNetwork::symmetric(1, LinkProfile::lossless(Duration::from_millis(5)));
    let clean = run_channel_simulation(
        ChannelId::ZERO,
        &messages,
        cfg,
        DatagramConfig::default(),
        lossless,
        Duration::from_secs(60),
    )
    .unwrap();
    assert_eq!(clean.delivered.len(), messages.len());

    // Harsh lossy run with max_pending_queue == 0 and window_size == 4.
    let lossy = LossyNetwork::symmetric(0xBADC_0FFE_E001, LinkProfile::harsh_20pct_loss());
    let outcome = run_channel_simulation(
        ChannelId::new(11).unwrap(),
        &messages,
        cfg,
        DatagramConfig::default(),
        lossy,
        Duration::from_secs(600),
    )
    .unwrap();
    assert_eq!(outcome.delivered.len(), messages.len());
    for (idx, (got, want)) in outcome.delivered.iter().zip(messages.iter()).enumerate() {
        assert_eq!(got.sequence, SequenceNumber::from_wrapping(idx as u16));
        assert_eq!(&got.payload, want.payload());
    }
    assert!(outcome.net_stats.dropped > 0);
    assert!(outcome.sender_retransmits > 0);
}

// ---------------------------------------------------------------------------
// 5. Property-based tests (`proptest`)
// ---------------------------------------------------------------------------

fn arb_seq() -> impl Strategy<Value = SequenceNumber> {
    (0u16..SEQUENCE_MODULUS).prop_map(SequenceNumber::from_wrapping)
}

fn arb_ack_entry() -> impl Strategy<Value = AckEntry> {
    (any::<u8>(), arb_seq()).prop_map(|(raw_type, sequence)| {
        AckEntry::new(NetMessageType::from_wire(raw_type), sequence)
    })
}

proptest! {
    #[test]
    fn prop_sequence_modular_arithmetic_laws(a in arb_seq(), b in arb_seq(), delta in any::<u16>()) {
        prop_assert_eq!(a.wrapping_add(delta).wrapping_sub(delta), a);
        prop_assert_eq!(a.wrapping_sub(delta).wrapping_add(delta), a);

        let rel = a.relative_to(b);
        prop_assert!((-SEQUENCE_HALF_MODULUS..SEQUENCE_HALF_MODULUS).contains(&rel));
        if rel >= 0 {
            prop_assert_eq!(b.wrapping_add(rel as u16), a);
        } else {
            prop_assert_eq!(b.wrapping_sub(rel.unsigned_abs()), a);
        }

        if rel != -SEQUENCE_HALF_MODULUS {
            prop_assert_eq!(b.relative_to(a), -rel);
        } else {
            prop_assert_eq!(b.relative_to(a), -SEQUENCE_HALF_MODULUS);
        }

        let mut mask: u64 = 0;
        for offset in 0..RELIABLE_WINDOW_SIZE {
            let s = a.wrapping_add(offset);
            prop_assert!(s.is_in_window(a, RELIABLE_WINDOW_SIZE));
            mask |= 1u64 << s.slot_index();
        }
        prop_assert_eq!(mask, u64::MAX);
    }

    #[test]
    fn prop_ack_payload_and_frame_packing_roundtrip(
        entries in prop::collection::vec(arb_ack_entry(), 0..600),
        mtu in (FRAME_HEADER_LEN + ACK_ENTRY_LEN)..=2048usize,
    ) {
        let mut wire = BytesMut::new();
        encode_ack_payload(&entries, &mut wire);
        prop_assert_eq!(wire.len(), entries.len() * ACK_ENTRY_LEN);
        let decoded = decode_ack_payload(&wire).unwrap();
        prop_assert_eq!(&decoded, &entries);

        let frames = pack_ack_frames(&entries, mtu).unwrap();
        if entries.is_empty() {
            prop_assert!(frames.is_empty());
        } else {
            let mut unpacked = Vec::new();
            for frame in &frames {
                prop_assert!(frame.wire_len() <= mtu);
                prop_assert_eq!(frame.header.message_type, NetMessageType::Acknowledge);
                prop_assert!(!frame.header.is_fragment);
                unpacked.extend(decode_ack_frame(frame).unwrap());
            }
            prop_assert_eq!(unpacked, entries);
        }
    }

    #[test]
    fn prop_decode_ack_never_panics_on_arbitrary_bytes(raw in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = decode_ack_payload(&raw);
        if let Ok(frame) = Frame::new(NetMessageType::Acknowledge, 0, false, Bytes::from(raw)) {
            let _ = decode_ack_frame(&frame);
        }
    }

    #[test]
    fn prop_lossy_sim_always_delivers_all_messages_in_order(
        seed in any::<u64>(),
        count in 1usize..160,
        channel_raw in 0u8..=MAX_CHANNEL_ID,
        window_size in prop_oneof![Just(1u16), Just(4u16), Just(16u16), Just(RELIABLE_WINDOW_SIZE)],
        max_pending_queue in 0usize..=48,
        drop_pct in 0u8..=30,
        dup_pct in 0u8..=25,
        reorder_pct in 0u8..=35,
    ) {
        let channel = ChannelId::new(channel_raw).unwrap();
        let messages: Vec<ReliablePayload> = (0..count)
            .map(|i| {
                let bytes = Bytes::copy_from_slice(&(i as u32).to_le_bytes());
                if i % 5 == 0 {
                    ReliablePayload::fragment(bytes).unwrap()
                } else {
                    ReliablePayload::new(bytes).unwrap()
                }
            })
            .collect();

        let profile = LinkProfile {
            drop_rate_pct: drop_pct,
            duplicate_rate_pct: dup_pct,
            reorder_rate_pct: reorder_pct,
            min_latency: Duration::from_millis(5),
            max_jitter: Duration::from_millis(20),
            reorder_extra_delay: Duration::from_millis(25),
        };
        let cfg = ReliableOrderedConfig::default()
            .with_window_size(window_size)
            .unwrap()
            .with_resend_delays(Duration::from_millis(50), Duration::from_millis(400))
            .unwrap()
            .with_max_retransmits(Some(50))
            .with_max_pending_queue(max_pending_queue);

        let net = LossyNetwork::symmetric(seed, profile);
        let outcome = run_channel_simulation(
            channel,
            &messages,
            cfg,
            DatagramConfig::default(),
            net,
            Duration::from_secs(1200),
        )
        .unwrap();

        prop_assert_eq!(outcome.delivered.len(), messages.len());
        for (idx, (got, want)) in outcome.delivered.iter().zip(messages.iter()).enumerate() {
            prop_assert_eq!(got.channel, channel);
            prop_assert_eq!(got.sequence, SequenceNumber::from_wrapping(idx as u16));
            prop_assert_eq!(got.is_fragment, want.is_fragment());
            prop_assert_eq!(got.payload_bit_len, want.payload_bit_len());
            prop_assert_eq!(&got.payload, want.payload());
        }
    }
}
