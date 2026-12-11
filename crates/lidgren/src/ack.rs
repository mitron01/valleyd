//! Lidgren Gen3 ACK batch codec (`NetMessageType::Acknowledge = 134`).
//!
//! Each ACK entry occupies 3 bytes on the wire: `[channel_type: u8, seq_lo: u8, seq_hi: u8]`
//! where the 16-bit little-endian sequence number must be `< SEQUENCE_MODULUS (1024)`.

use bytes::{BufMut, BytesMut};

use crate::SEQUENCE_MODULUS;
use crate::error::{DecodeError, EncodeError};
use crate::frame::{FRAME_HEADER_LEN, Frame, MAX_BYTE_ALIGNED_PAYLOAD_LEN};
use crate::message_type::{ChannelId, NetMessageType};
use crate::sequence::SequenceNumber;

/// Fixed wire size of one ACK entry (`[channel_type: u8, seq_lo: u8, seq_hi: u8]`).
pub const ACK_ENTRY_LEN: usize = 3;

/// Single reliable delivery acknowledgement carried inside an [`NetMessageType::Acknowledge`] frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AckEntry {
    /// Channel message type being acknowledged (for example `NetMessageType::RELIABLE_ORDERED_CHANNEL_0`).
    pub channel: NetMessageType,
    /// Validated modular sequence number (`0..1024`) within that channel.
    pub sequence: SequenceNumber,
}

impl AckEntry {
    /// Creates an [`AckEntry`] for an arbitrary wire channel type and sequence number.
    #[must_use]
    pub const fn new(channel: NetMessageType, sequence: SequenceNumber) -> Self {
        Self { channel, sequence }
    }

    /// Creates an [`AckEntry`] targeting `ReliableOrdered` delivery on `channel`.
    #[must_use]
    pub const fn reliable_ordered(channel: ChannelId, sequence: SequenceNumber) -> Self {
        Self {
            channel: NetMessageType::UserReliableOrdered(channel),
            sequence,
        }
    }
}

/// Computes the maximum number of 3-byte ACK entries that fit in one [`Frame`] within `max_datagram_size`.
///
/// Caps the payload size at [`MAX_BYTE_ALIGNED_PAYLOAD_LEN`] (`8_191` bytes) so large `ExpandMTU`
/// limits can never overflow the 16-bit `payload_bit_len` frame header field.
#[must_use]
pub const fn max_acks_per_frame(max_datagram_size: usize) -> usize {
    let available = max_datagram_size.saturating_sub(FRAME_HEADER_LEN);
    let capped = if available > MAX_BYTE_ALIGNED_PAYLOAD_LEN {
        MAX_BYTE_ALIGNED_PAYLOAD_LEN
    } else {
        available
    };
    capped / ACK_ENTRY_LEN
}

/// Encodes `acks` as packed 3-byte triples `[channel_type, seq_lo, seq_hi]` into `dst`.
pub fn encode_ack_payload(acks: &[AckEntry], dst: &mut BytesMut) {
    dst.reserve(acks.len().saturating_mul(ACK_ENTRY_LEN));
    for ack in acks {
        let [seq_lo, seq_hi] = ack.sequence.get().to_le_bytes();
        dst.put_slice(&[ack.channel.to_wire(), seq_lo, seq_hi]);
    }
}

/// Decodes packed 3-byte ACK triples from a raw ACK payload slice.
///
/// # Errors
///
/// Returns [`DecodeError::InvalidAckPayloadLength`] if `src.len()` is not a multiple of 3, or
/// [`DecodeError::InvalidSequenceNumber`] if any entry carries `seq >= SEQUENCE_MODULUS`.
pub fn decode_ack_payload(src: &[u8]) -> Result<Vec<AckEntry>, DecodeError> {
    let (triples, remainder) = src.as_chunks::<ACK_ENTRY_LEN>();
    if !remainder.is_empty() {
        return Err(DecodeError::InvalidAckPayloadLength { len: src.len() });
    }

    let mut entries = Vec::with_capacity(triples.len());
    for &[raw_channel, seq_lo, seq_hi] in triples {
        let raw_seq = u16::from_le_bytes([seq_lo, seq_hi]);
        let sequence = SequenceNumber::new(raw_seq).ok_or(DecodeError::InvalidSequenceNumber {
            sequence_number: raw_seq,
            modulus: SEQUENCE_MODULUS,
        })?;
        entries.push(AckEntry {
            channel: NetMessageType::from_wire(raw_channel),
            sequence,
        });
    }
    Ok(entries)
}

/// Encodes a non-empty ACK batch into a single [`Frame`] (`NetMessageType::Acknowledge`), enforcing MTU.
///
/// # Errors
///
/// Returns [`EncodeError::EmptyAckBatch`] if `acks` is empty, or [`EncodeError::AckBatchTooLarge`]
/// if `acks.len()` exceeds [`max_acks_per_frame`]`(max_datagram_size)`.
pub fn encode_ack_frame(acks: &[AckEntry], max_datagram_size: usize) -> Result<Frame, EncodeError> {
    if acks.is_empty() {
        return Err(EncodeError::EmptyAckBatch);
    }

    let max_acks = max_acks_per_frame(max_datagram_size);
    if acks.len() > max_acks {
        return Err(EncodeError::AckBatchTooLarge {
            count: acks.len(),
            max_acks,
        });
    }

    let mut payload = BytesMut::with_capacity(acks.len() * ACK_ENTRY_LEN);
    encode_ack_payload(acks, &mut payload);
    Frame::new(NetMessageType::Acknowledge, 0, false, payload.freeze())
}

/// Splits `acks` into the minimum number of [`Frame`] batches that each fit within `max_datagram_size`.
///
/// Returns an empty `Vec` when `acks` is empty.
///
/// # Errors
///
/// Returns [`EncodeError::AckBatchTooLarge`] with `max_acks: 0` if `acks` is non-empty and
/// `max_datagram_size` is too small to hold even a single 3-byte ACK entry (`< 8` bytes).
pub fn pack_ack_frames(
    acks: &[AckEntry],
    max_datagram_size: usize,
) -> Result<Vec<Frame>, EncodeError> {
    if acks.is_empty() {
        return Ok(Vec::new());
    }

    let max_acks = max_acks_per_frame(max_datagram_size);
    if max_acks == 0 {
        return Err(EncodeError::AckBatchTooLarge {
            count: acks.len(),
            max_acks: 0,
        });
    }

    let mut frames = Vec::with_capacity(acks.len().div_ceil(max_acks));
    for chunk in acks.chunks(max_acks) {
        frames.push(encode_ack_frame(chunk, max_datagram_size)?);
    }
    Ok(frames)
}

/// Validates and decodes an [`NetMessageType::Acknowledge`] frame into its ACK entries.
///
/// # Errors
///
/// Returns [`DecodeError::UnexpectedMessageType`] if the frame is not `Acknowledge`,
/// [`DecodeError::UnexpectedFragment`] if `is_fragment` is set,
/// [`DecodeError::InvalidAckBitLength`] if `payload_bit_len` is not byte-aligned to `payload.len() * 8`,
/// or any [`DecodeError`] from [`decode_ack_payload`].
pub fn decode_ack_frame(frame: &Frame) -> Result<Vec<AckEntry>, DecodeError> {
    if frame.header.message_type != NetMessageType::Acknowledge {
        return Err(DecodeError::UnexpectedMessageType {
            expected: NetMessageType::Acknowledge,
            actual: frame.header.message_type,
        });
    }
    if frame.header.is_fragment {
        return Err(DecodeError::UnexpectedFragment {
            message_type: frame.header.message_type,
        });
    }

    let expected_bits = frame.payload.len().checked_mul(8);
    if expected_bits != Some(usize::from(frame.header.payload_bit_len)) {
        return Err(DecodeError::InvalidAckBitLength {
            payload_bit_len: frame.header.payload_bit_len,
            payload_bytes: frame.payload.len(),
        });
    }

    decode_ack_payload(&frame.payload)
}
