//! Lidgren Gen3 5-byte frame header and zero-copy frame codec.

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::error::{DecodeError, EncodeError};
use crate::message_type::NetMessageType;

/// Fixed byte length of a Lidgren Gen3 frame header.
pub const FRAME_HEADER_LEN: usize = 5;

/// Maximum 15-bit sequence number stored in a Lidgren Gen3 frame header (`0x7FFF`).
pub const MAX_SEQUENCE_NUMBER: u16 = 0x7FFF;

/// Maximum payload bit length representable in the `u16` header field (`65_535`).
pub const MAX_PAYLOAD_BIT_LEN: u16 = u16::MAX;

/// Maximum payload byte length (`ceil(65_535 / 8) = 8_192`).
pub const MAX_PAYLOAD_BYTE_LEN: usize = (u16::MAX as usize).div_ceil(8);

/// Maximum byte-aligned payload length whose bit count fits in `u16` (`8_191` bytes = `65_528` bits).
pub const MAX_BYTE_ALIGNED_PAYLOAD_LEN: usize = (u16::MAX as usize) / 8;

/// Computes the byte count required to hold `payload_bit_len` bits without `u16` overflow.
#[must_use]
pub const fn payload_byte_len(payload_bit_len: u16) -> usize {
    (payload_bit_len as usize).div_ceil(8)
}

/// Decoded 5-byte Lidgren Gen3 frame header.
///
/// Wire layout:
/// - `byte[0]`: [`NetMessageType`]
/// - `byte[1]`: `((sequence_number << 1) as u8) | (is_fragment as u8)`
/// - `byte[2]`: `(sequence_number >> 7) as u8` (`sequence_number <= 0x7FFF`)
/// - `byte[3..5]`: `payload_bit_len` (`u16` little-endian)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// Wire message type discriminant.
    pub message_type: NetMessageType,
    /// 15-bit sequence number (`0..=0x7FFF`).
    pub sequence_number: u16,
    /// Fragment flag bit (`true` when the payload starts with a fragmentation header).
    pub is_fragment: bool,
    /// Exact payload length in bits as encoded on the wire.
    pub payload_bit_len: u16,
}

impl FrameHeader {
    /// Constructs a validated [`FrameHeader`], rejecting `sequence_number > MAX_SEQUENCE_NUMBER`.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::SequenceNumberOutOfRange`] when `sequence_number > 0x7FFF`.
    pub fn new(
        message_type: NetMessageType,
        sequence_number: u16,
        is_fragment: bool,
        payload_bit_len: u16,
    ) -> Result<Self, EncodeError> {
        if sequence_number > MAX_SEQUENCE_NUMBER {
            return Err(EncodeError::SequenceNumberOutOfRange {
                sequence_number,
                max: MAX_SEQUENCE_NUMBER,
            });
        }
        Ok(Self {
            message_type,
            sequence_number,
            is_fragment,
            payload_bit_len,
        })
    }

    /// Returns the number of payload bytes (`ceil(payload_bit_len / 8)`).
    #[must_use]
    pub const fn payload_byte_len(&self) -> usize {
        payload_byte_len(self.payload_bit_len)
    }

    /// Returns the total encoded wire length of a frame with this header (`5 + payload_byte_len`).
    #[must_use]
    pub const fn wire_len(&self) -> usize {
        FRAME_HEADER_LEN + self.payload_byte_len()
    }

    /// Encodes this header into `dst` after validating `sequence_number <= MAX_SEQUENCE_NUMBER`.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::SequenceNumberOutOfRange`] when `sequence_number > 0x7FFF`.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), EncodeError> {
        if self.sequence_number > MAX_SEQUENCE_NUMBER {
            return Err(EncodeError::SequenceNumberOutOfRange {
                sequence_number: self.sequence_number,
                max: MAX_SEQUENCE_NUMBER,
            });
        }

        let seq_and_frag = (self.sequence_number << 1) | u16::from(self.is_fragment);
        let [seq_lo_frag, seq_hi] = seq_and_frag.to_le_bytes();
        let [bits_lo, bits_hi] = self.payload_bit_len.to_le_bytes();
        dst.put_slice(&[
            self.message_type.to_wire(),
            seq_lo_frag,
            seq_hi,
            bits_lo,
            bits_hi,
        ]);
        Ok(())
    }

    /// Decodes a 5-byte [`FrameHeader`] from `src`, advancing `src` only on success.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::UnexpectedEof`] if fewer than 5 bytes remain in `src`.
    pub fn decode(src: &mut &[u8]) -> Result<Self, DecodeError> {
        let Some((&[raw_type, b1, b2, b3, b4], rest)) = src.split_first_chunk::<FRAME_HEADER_LEN>()
        else {
            return Err(DecodeError::UnexpectedEof {
                needed: FRAME_HEADER_LEN,
                available: src.len(),
            });
        };

        let seq_and_frag = u16::from_le_bytes([b1, b2]);
        *src = rest;
        Ok(Self {
            message_type: NetMessageType::from_wire(raw_type),
            sequence_number: seq_and_frag >> 1,
            is_fragment: (seq_and_frag & 1) != 0,
            payload_bit_len: u16::from_le_bytes([b3, b4]),
        })
    }
}

/// Complete Lidgren Gen3 frame consisting of a 5-byte [`FrameHeader`] and zero-copy payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Frame header preserving exact `payload_bit_len`.
    pub header: FrameHeader,
    /// Frame payload bytes (`payload.len() == header.payload_byte_len()`).
    pub payload: Bytes,
}

impl Frame {
    /// Constructs a validated byte-aligned [`Frame`] (`payload_bit_len = payload.len() * 8`).
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::SequenceNumberOutOfRange`] if `sequence_number > 0x7FFF`, or
    /// [`EncodeError::PayloadTooLarge`] if `payload.len() > MAX_BYTE_ALIGNED_PAYLOAD_LEN`.
    pub fn new(
        message_type: NetMessageType,
        sequence_number: u16,
        is_fragment: bool,
        payload: Bytes,
    ) -> Result<Self, EncodeError> {
        if sequence_number > MAX_SEQUENCE_NUMBER {
            return Err(EncodeError::SequenceNumberOutOfRange {
                sequence_number,
                max: MAX_SEQUENCE_NUMBER,
            });
        }

        let payload_bit_len = payload
            .len()
            .checked_mul(8)
            .and_then(|bits| u16::try_from(bits).ok())
            .ok_or(EncodeError::PayloadTooLarge {
                byte_len: payload.len(),
                max_bytes: MAX_BYTE_ALIGNED_PAYLOAD_LEN,
            })?;

        let header = FrameHeader {
            message_type,
            sequence_number,
            is_fragment,
            payload_bit_len,
        };
        Ok(Self { header, payload })
    }

    /// Constructs a validated [`Frame`] with an explicit `payload_bit_len`.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::SequenceNumberOutOfRange`] if `sequence_number > 0x7FFF`, or
    /// [`EncodeError::PayloadLengthMismatch`] if `payload.len() != payload_byte_len(payload_bit_len)`.
    pub fn with_bit_len(
        message_type: NetMessageType,
        sequence_number: u16,
        is_fragment: bool,
        payload_bit_len: u16,
        payload: Bytes,
    ) -> Result<Self, EncodeError> {
        let header = FrameHeader::new(message_type, sequence_number, is_fragment, payload_bit_len)?;
        let expected_bytes = header.payload_byte_len();
        if payload.len() != expected_bytes {
            return Err(EncodeError::PayloadLengthMismatch {
                payload_bit_len,
                expected_bytes,
                actual_bytes: payload.len(),
            });
        }
        Ok(Self { header, payload })
    }

    /// Returns the declared wire length of this frame (`5 + header.payload_byte_len()`).
    #[must_use]
    pub const fn wire_len(&self) -> usize {
        self.header.wire_len()
    }

    /// Validates header/payload invariants and returns the wire byte length.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::SequenceNumberOutOfRange`] or [`EncodeError::PayloadLengthMismatch`]
    /// if the frame fields violate Lidgren wire invariants.
    pub fn validated_wire_len(&self) -> Result<usize, EncodeError> {
        if self.header.sequence_number > MAX_SEQUENCE_NUMBER {
            return Err(EncodeError::SequenceNumberOutOfRange {
                sequence_number: self.header.sequence_number,
                max: MAX_SEQUENCE_NUMBER,
            });
        }
        let expected_bytes = self.header.payload_byte_len();
        if self.payload.len() != expected_bytes {
            return Err(EncodeError::PayloadLengthMismatch {
                payload_bit_len: self.header.payload_bit_len,
                expected_bytes,
                actual_bytes: self.payload.len(),
            });
        }
        Ok(FRAME_HEADER_LEN + expected_bytes)
    }

    /// Validates and encodes this frame (header + payload) into `dst`.
    ///
    /// # Errors
    ///
    /// Propagates any invariant error from [`Frame::validated_wire_len`].
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), EncodeError> {
        let wire_len = self.validated_wire_len()?;
        dst.reserve(wire_len);
        self.header.encode(dst)?;
        dst.put_slice(&self.payload);
        Ok(())
    }

    /// Decodes a single [`Frame`] from `src` with zero-copy payload slicing.
    ///
    /// Leaves `src` untouched on error.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::UnexpectedEof`] if `src` lacks either the 5-byte header or the
    /// payload bytes declared by `payload_bit_len`.
    pub fn decode(src: &mut Bytes) -> Result<Self, DecodeError> {
        let mut hdr_cursor = src.as_ref();
        let header = FrameHeader::decode(&mut hdr_cursor)?;
        let payload_len = header.payload_byte_len();
        let total_len = FRAME_HEADER_LEN + payload_len;
        if src.len() < total_len {
            return Err(DecodeError::UnexpectedEof {
                needed: total_len,
                available: src.len(),
            });
        }
        src.advance(FRAME_HEADER_LEN);
        let payload = src.split_to(payload_len);
        Ok(Self { header, payload })
    }
}
