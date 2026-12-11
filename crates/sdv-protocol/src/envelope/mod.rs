//! Application-layer `OutgoingMessage` envelope and isolated [`EnvelopeCodec`] strategy.
//!
//! Provisional (Stardew Valley 1.6.15): the wire header (`u8 messageType` + `i64 farmerID` LE +
//! `i32 payloadLen` LE `WriteSkippable` + `payload`) and default [`MessageType`] numeric IDs are
//! isolated behind [`EnvelopeCodec`] and [`MessageIdMap`] so any adjustment from live verification
//! (`Gate L1`) touches only one adapter.
//!
//! ```
//! use bytes::Bytes;
//! use sdv_protocol::envelope::{
//!     EnvelopeCodec, MessageType, OutgoingMessage, ProvisionalV16EnvelopeCodec,
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let codec = ProvisionalV16EnvelopeCodec::new();
//! let message = OutgoingMessage::new(MessageType::ChatMessage, 12345, Bytes::from_static(b"hi"));
//! let encoded = codec.encode_to_bytes(&message)?;
//! let decoded = codec.decode_exact(&encoded)?;
//! assert_eq!(decoded, message);
//! # Ok(())
//! # }
//! ```

mod message_type;

use bytes::{BufMut, Bytes, BytesMut};
use thiserror::Error;

pub use self::message_type::{KNOWN_MESSAGE_TYPES, MessageIdMap, MessageType};

/// Fixed byte length of the `PROVISIONAL` `OutgoingMessage` header (`1 + 8 + 4 = 13` bytes).
///
/// Provisional (Stardew Valley 1.6.15): `u8 messageType` + `i64 sourceFarmerId` LE +
/// `i32 payloadLen` LE; requires live verification Gate L1.
pub const OUTGOING_MESSAGE_HEADER_LEN: usize = 13;

/// Default maximum `OutgoingMessage` payload length (`4 MiB`) to prevent OOM allocations.
pub const DEFAULT_MAX_ENVELOPE_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum number of concatenated envelopes accepted by [`ProvisionalV16EnvelopeCodec::decode_all`].
pub const DEFAULT_MAX_MESSAGES_PER_FRAME: usize = 1024;

/// Hard anti-OOM and anti-DoS limits enforced when encoding/decoding [`OutgoingMessage`] envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeLimits {
    max_payload_bytes: usize,
    max_messages_per_frame: usize,
}

impl Default for EnvelopeLimits {
    fn default() -> Self {
        Self {
            max_payload_bytes: DEFAULT_MAX_ENVELOPE_PAYLOAD_BYTES,
            max_messages_per_frame: DEFAULT_MAX_MESSAGES_PER_FRAME,
        }
    }
}

impl EnvelopeLimits {
    /// Returns a copy with an updated maximum `OutgoingMessage` payload byte length.
    #[must_use]
    pub const fn with_max_payload_bytes(mut self, max: usize) -> Self {
        self.max_payload_bytes = max;
        self
    }

    /// Returns a copy with an updated maximum message count for batch decoding.
    #[must_use]
    pub const fn with_max_messages_per_frame(mut self, max: usize) -> Self {
        self.max_messages_per_frame = max;
        self
    }

    /// Maximum permitted payload byte length for a single [`OutgoingMessage`].
    #[must_use]
    pub const fn max_payload_bytes(&self) -> usize {
        self.max_payload_bytes
    }

    /// Maximum permitted number of messages decoded from a single frame buffer.
    #[must_use]
    pub const fn max_messages_per_frame(&self) -> usize {
        self.max_messages_per_frame
    }

    const fn effective_max_payload_bytes(&self) -> usize {
        if self.max_payload_bytes < i32::MAX as usize {
            self.max_payload_bytes
        } else {
            i32::MAX as usize
        }
    }
}

/// Errors produced while configuring [`MessageIdMap`] or encoding/decoding [`OutgoingMessage`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EnvelopeError {
    /// Input buffer was shorter than the fixed envelope header.
    #[error("truncated outgoing message header: needed {needed} bytes, available {available}")]
    TruncatedHeader {
        /// Required fixed header length.
        needed: usize,
        /// Available bytes in the input slice.
        available: usize,
    },

    /// Input buffer contained fewer payload bytes than declared in `payloadLen`.
    #[error("truncated outgoing message payload: needed {needed} bytes, available {available}")]
    TruncatedPayload {
        /// Declared payload byte length.
        needed: usize,
        /// Available bytes remaining after the header.
        available: usize,
    },

    /// Signed `payloadLen` field in the envelope header was negative.
    #[error("negative outgoing message payload length: {0}")]
    NegativePayloadLength(i32),

    /// Envelope payload exceeded the configured maximum length or `i32::MAX`.
    #[error("outgoing message payload length {len} exceeds maximum {max}")]
    PayloadTooLong {
        /// Actual or declared payload byte length.
        len: usize,
        /// Maximum permitted payload byte length.
        max: usize,
    },

    /// Unexpected trailing bytes remained after decoding a single exact envelope.
    #[error("unexpected {0} trailing byte(s) after outgoing message")]
    TrailingBytes(usize),

    /// Batch frame contained more concatenated envelopes than [`EnvelopeLimits::max_messages_per_frame`].
    #[error("frame contains more than {max} outgoing messages")]
    TooManyMessages {
        /// Maximum permitted messages per frame.
        max: usize,
    },

    /// Attempted to assign a wire override to [`MessageType::Unknown`].
    #[error("cannot override wire mapping for unknown message type {0}")]
    CannotOverrideUnknown(u8),

    /// Attempted to map a wire ID that is already assigned to another known [`MessageType`].
    #[error("wire message id {wire_id} is already mapped to {existing} (cannot map {attempted})")]
    DuplicateWireId {
        /// Conflicting wire ID byte.
        wire_id: u8,
        /// Existing known message type owning `wire_id`.
        existing: MessageType,
        /// Message type that attempted to claim `wire_id`.
        attempted: MessageType,
    },

    /// Attempted to encode [`MessageType::Unknown`] with a wire ID already owned by a known variant.
    #[error("unknown wire message id {wire_id} conflicts with mapped message type {mapped_to}")]
    AmbiguousUnknownMessageId {
        /// Conflicting raw wire ID.
        wire_id: u8,
        /// Known message type that owns `wire_id` in the active [`MessageIdMap`].
        mapped_to: MessageType,
    },

    /// The same known [`MessageType`] was assigned two different wire IDs in one override batch.
    #[error(
        "conflicting wire overrides for {message_type}: assigned both {first_wire_id} and {second_wire_id}"
    )]
    ConflictingMessageOverride {
        /// Known message type receiving conflicting overrides.
        message_type: MessageType,
        /// First wire ID assigned to `message_type`.
        first_wire_id: u8,
        /// Second, conflicting wire ID assigned to `message_type`.
        second_wire_id: u8,
    },
}

/// Application-layer Stardew Valley message envelope.
///
/// Provisional (Stardew Valley 1.6.15): models `OutgoingMessage` fields (`messageType`,
/// `sourceFarmerId`, `payload`); exact wire framing is isolated behind [`EnvelopeCodec`] and
/// requires live verification Gate L1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingMessage {
    /// Application message identifier (or lossless [`MessageType::Unknown`]).
    pub message_type: MessageType,
    /// Originating farmer `UniqueMultiplayerID` (`0` for server/system messages).
    pub source_farmer_id: i64,
    /// Raw application payload bytes (uncompressed or compressed depending on layer).
    pub payload: Bytes,
}

impl OutgoingMessage {
    /// Creates a new [`OutgoingMessage`] with an explicit `source_farmer_id`.
    #[must_use]
    pub fn new(
        message_type: MessageType,
        source_farmer_id: i64,
        payload: impl Into<Bytes>,
    ) -> Self {
        Self {
            message_type,
            source_farmer_id,
            payload: payload.into(),
        }
    }

    /// Creates a server/system [`OutgoingMessage`] with `source_farmer_id = 0`.
    #[must_use]
    pub fn system(message_type: MessageType, payload: impl Into<Bytes>) -> Self {
        Self::new(message_type, 0, payload)
    }
}

/// Strategy trait isolating [`OutgoingMessage`] wire framing from upper layers.
///
/// Provisional (Stardew Valley 1.6.15): abstracts the envelope wire layout so any header
/// discrepancy discovered during live verification (`Gate L1`) is fixed in one adapter.
pub trait EnvelopeCodec {
    /// Encodes a single [`OutgoingMessage`] into `dst`.
    ///
    /// Leaves `dst` unchanged on error.
    ///
    /// # Errors
    ///
    /// Returns [`EnvelopeError`] if the message type conflicts with the ID map or if the payload
    /// exceeds configured limits.
    fn encode(&self, message: &OutgoingMessage, dst: &mut BytesMut) -> Result<(), EnvelopeError>;

    /// Decodes a single [`OutgoingMessage`] from the start of `src`, advancing `src` only on
    /// success.
    ///
    /// # Errors
    ///
    /// Returns [`EnvelopeError`] on truncated headers/payloads or invalid/oversized lengths.
    fn decode(&self, src: &mut &[u8]) -> Result<OutgoingMessage, EnvelopeError>;

    /// Encodes a single [`OutgoingMessage`] into a newly allocated [`Bytes`] buffer.
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`EnvelopeCodec::encode`].
    fn encode_to_bytes(&self, message: &OutgoingMessage) -> Result<Bytes, EnvelopeError> {
        let mut dst = BytesMut::new();
        self.encode(message, &mut dst)?;
        Ok(dst.freeze())
    }

    /// Decodes a single [`OutgoingMessage`] and requires that no trailing bytes remain.
    ///
    /// # Errors
    ///
    /// Returns any error from [`EnvelopeCodec::decode`] or [`EnvelopeError::TrailingBytes`] if
    /// unconsumed bytes remain.
    fn decode_exact(&self, mut src: &[u8]) -> Result<OutgoingMessage, EnvelopeError> {
        let message = self.decode(&mut src)?;
        if !src.is_empty() {
            return Err(EnvelopeError::TrailingBytes(src.len()));
        }
        Ok(message)
    }
}

/// Default `PROVISIONAL` Stardew Valley 1.6.15 implementation of [`EnvelopeCodec`].
///
/// Provisional (Stardew Valley 1.6.15): encodes `u8 messageType` + `i64 sourceFarmerId` (LE) +
/// `i32 payloadLen` (LE, `WriteSkippable`) + `payload[payloadLen]`; requires live verification
/// Gate L1.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProvisionalV16EnvelopeCodec {
    limits: EnvelopeLimits,
    id_map: MessageIdMap,
}

impl ProvisionalV16EnvelopeCodec {
    /// Creates a codec with [`EnvelopeLimits::default()`] and [`MessageIdMap::provisional_1_6_15()`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            limits: EnvelopeLimits {
                max_payload_bytes: DEFAULT_MAX_ENVELOPE_PAYLOAD_BYTES,
                max_messages_per_frame: DEFAULT_MAX_MESSAGES_PER_FRAME,
            },
            id_map: MessageIdMap::provisional_1_6_15(),
        }
    }

    /// Creates a codec with custom [`EnvelopeLimits`] and default `PROVISIONAL` ID mappings.
    #[must_use]
    pub const fn with_limits(limits: EnvelopeLimits) -> Self {
        Self {
            limits,
            id_map: MessageIdMap::provisional_1_6_15(),
        }
    }

    /// Creates a codec with custom [`EnvelopeLimits`] and schema-provided [`MessageIdMap`].
    #[must_use]
    pub const fn with_config(limits: EnvelopeLimits, id_map: MessageIdMap) -> Self {
        Self { limits, id_map }
    }

    /// Returns the active [`EnvelopeLimits`].
    #[must_use]
    pub const fn limits(&self) -> EnvelopeLimits {
        self.limits
    }

    /// Returns the active [`MessageIdMap`].
    #[must_use]
    pub const fn id_map(&self) -> &MessageIdMap {
        &self.id_map
    }

    /// Decodes a sequence of zero or more concatenated [`OutgoingMessage`] envelopes from `src`.
    ///
    /// Enforces [`EnvelopeLimits::max_messages_per_frame`] to guard against empty-message floods.
    ///
    /// # Errors
    ///
    /// Returns [`EnvelopeError::TooManyMessages`] if the message count exceeds the configured
    /// limit, or any decoding error from [`EnvelopeCodec::decode`].
    pub fn decode_all(&self, mut src: &[u8]) -> Result<Vec<OutgoingMessage>, EnvelopeError> {
        let max_messages = self.limits.max_messages_per_frame();
        let mut messages = Vec::new();
        while !src.is_empty() {
            if messages.len() >= max_messages {
                return Err(EnvelopeError::TooManyMessages { max: max_messages });
            }
            messages.push(self.decode(&mut src)?);
        }
        Ok(messages)
    }
}

impl EnvelopeCodec for ProvisionalV16EnvelopeCodec {
    fn encode(&self, message: &OutgoingMessage, dst: &mut BytesMut) -> Result<(), EnvelopeError> {
        let wire_id = self.id_map.encode(message.message_type)?;
        let max = self.limits.effective_max_payload_bytes();
        let payload_len = message.payload.len();
        if payload_len > max {
            return Err(EnvelopeError::PayloadTooLong {
                len: payload_len,
                max,
            });
        }
        let len_i32 = i32::try_from(payload_len).map_err(|_| EnvelopeError::PayloadTooLong {
            len: payload_len,
            max,
        })?;

        dst.reserve(OUTGOING_MESSAGE_HEADER_LEN.saturating_add(payload_len));
        dst.put_u8(wire_id);
        dst.put_i64_le(message.source_farmer_id);
        dst.put_i32_le(len_i32);
        dst.put_slice(&message.payload);
        Ok(())
    }

    fn decode(&self, src: &mut &[u8]) -> Result<OutgoingMessage, EnvelopeError> {
        let Some((header, rest)) = src.split_at_checked(OUTGOING_MESSAGE_HEADER_LEN) else {
            return Err(EnvelopeError::TruncatedHeader {
                needed: OUTGOING_MESSAGE_HEADER_LEN,
                available: src.len(),
            });
        };

        let raw_type = header[0];
        let mut farmer_id_bytes = [0u8; 8];
        farmer_id_bytes.copy_from_slice(&header[1..9]);
        let source_farmer_id = i64::from_le_bytes(farmer_id_bytes);

        let mut payload_len_bytes = [0u8; 4];
        payload_len_bytes.copy_from_slice(&header[9..13]);
        let raw_payload_len = i32::from_le_bytes(payload_len_bytes);
        if raw_payload_len < 0 {
            return Err(EnvelopeError::NegativePayloadLength(raw_payload_len));
        }

        let max = self.limits.effective_max_payload_bytes();
        let payload_len =
            usize::try_from(raw_payload_len).map_err(|_| EnvelopeError::PayloadTooLong {
                len: usize::MAX,
                max,
            })?;
        if payload_len > max {
            return Err(EnvelopeError::PayloadTooLong {
                len: payload_len,
                max,
            });
        }

        let Some((payload_slice, remaining)) = rest.split_at_checked(payload_len) else {
            return Err(EnvelopeError::TruncatedPayload {
                needed: payload_len,
                available: rest.len(),
            });
        };

        let payload = Bytes::copy_from_slice(payload_slice);
        *src = remaining;
        Ok(OutgoingMessage {
            message_type: self.id_map.decode(raw_type),
            source_farmer_id,
            payload,
        })
    }
}
