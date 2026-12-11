//! World/location transition and synchronization packets: `WarpFarmer (5)`, `LocationDelta (6)`,
//! and `LocationMessage (7)` with lossless `Raw(Bytes)` fallback.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use super::{PacketError, PacketLimits, cap_binary_limits};
use crate::binary::{BinaryReader, BinaryWriter, encoded_7bit_u32_len};
use crate::envelope::{MessageType, OutgoingMessage};

/// Cardinal farmer facing direction (`0 = Up`, `1 = Right`, `2 = Down`, `3 = Left`) with lossless
/// preservation of unrecognized wire values.
///
/// Provisional (Stardew Valley 1.6.15): wire byte discriminants inside `WarpFarmer (5)` require
/// live verification Gate L1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FacingDirection {
    /// Facing north / up (`0`).
    Up,
    /// Facing east / right (`1`).
    Right,
    /// Facing south / down (`2`).
    Down,
    /// Facing west / left (`3`).
    Left,
    /// Any unrecognized wire direction preserved losslessly.
    Unknown(u8),
}

impl FacingDirection {
    /// Decodes a raw wire facing byte into [`FacingDirection`].
    #[must_use]
    pub const fn from_wire(raw: u8) -> Self {
        match raw {
            0 => Self::Up,
            1 => Self::Right,
            2 => Self::Down,
            3 => Self::Left,
            other => Self::Unknown(other),
        }
    }

    /// Encodes this [`FacingDirection`] back into its raw wire byte.
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Up => 0,
            Self::Right => 1,
            Self::Down => 2,
            Self::Left => 3,
            Self::Unknown(other) => other,
        }
    }
}

/// Player warp / location transition packet (`MessageType::WarpFarmer = 5`).
///
/// Provisional (Stardew Valley 1.6.15): exact wire field order and integer widths are
/// `PENDING_CAPTURE` and isolated behind [`WarpFarmerCodec`]; requires live verification Gate L1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarpFarmer {
    /// Target location unique name (e.g. `"Farm"`, `"Town"`, or an instanced interior ID).
    pub location_name: String,
    /// Destination tile X coordinate.
    pub tile_x: i32,
    /// Destination tile Y coordinate.
    pub tile_y: i32,
    /// Facing direction after arrival.
    pub facing: FacingDirection,
    /// Whether the destination is a building interior / structure instance (`isStructure`).
    pub is_structure: bool,
}

/// Strategy trait isolating the wire encoding of [`WarpFarmer`] (`5`).
///
/// Provisional (Stardew Valley 1.6.15): isolates `WarpFarmer` wire layout (`PENDING_CAPTURE`);
/// requires live verification Gate L1.
pub trait WarpFarmerCodec {
    /// Encodes a [`WarpFarmer`] payload into `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] if `location_name` exceeds configured string limits.
    fn encode_payload(
        &self,
        message: &WarpFarmer,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError>;

    /// Decodes a [`WarpFarmer`] payload from `reader`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] on truncated, invalid UTF-8, or oversized inputs.
    fn decode_payload(&self, reader: &mut BinaryReader<'_>) -> Result<WarpFarmer, PacketError>;

    /// Encodes into an [`OutgoingMessage`] with [`MessageType::WarpFarmer`].
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`WarpFarmerCodec::encode_payload`].
    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &WarpFarmer,
    ) -> Result<OutgoingMessage, PacketError>;

    /// Decodes from an [`OutgoingMessage`], verifying [`MessageType::WarpFarmer`].
    ///
    /// # Errors
    ///
    /// Returns [`PacketError::UnexpectedMessageType`] or any payload decoding error.
    fn decode_envelope(&self, envelope: &OutgoingMessage) -> Result<WarpFarmer, PacketError>;
}

/// Default `PROVISIONAL` Stardew Valley 1.6.15 codec for [`WarpFarmer`] (`5`).
///
/// Provisional (Stardew Valley 1.6.15): encodes `.NET String location_name` + `i32 LE tile_x` +
/// `i32 LE tile_y` + `u8 facing` + `bool is_structure`; requires live verification Gate L1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvisionalV16WarpFarmerCodec {
    limits: PacketLimits,
}

impl ProvisionalV16WarpFarmerCodec {
    /// Creates a codec with [`PacketLimits::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a codec enforcing custom [`PacketLimits`].
    #[must_use]
    pub const fn with_limits(limits: PacketLimits) -> Self {
        Self { limits }
    }

    /// Returns the active [`PacketLimits`].
    #[must_use]
    pub const fn limits(&self) -> PacketLimits {
        self.limits
    }
}

impl WarpFarmerCodec for ProvisionalV16WarpFarmerCodec {
    fn encode_payload(
        &self,
        message: &WarpFarmer,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError> {
        let mut bounded = BinaryWriter::with_limits(cap_binary_limits(
            writer.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        ));
        bounded.write_str(&message.location_name)?;
        bounded.write_i32(message.tile_x);
        bounded.write_i32(message.tile_y);
        bounded.write_u8(message.facing.to_wire());
        bounded.write_bool(message.is_structure);
        writer.write_bytes(bounded.as_slice());
        Ok(())
    }

    fn decode_payload(&self, reader: &mut BinaryReader<'_>) -> Result<WarpFarmer, PacketError> {
        let binary_limits = cap_binary_limits(
            reader.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        let mut bounded = BinaryReader::with_limits(reader.as_slice(), binary_limits);
        let location_name = bounded.read_string()?;
        let tile_x = bounded.read_i32()?;
        let tile_y = bounded.read_i32()?;
        let facing = FacingDirection::from_wire(bounded.read_u8()?);
        let is_structure = bounded.read_bool()?;
        reader.advance(bounded.position());
        Ok(WarpFarmer {
            location_name,
            tile_x,
            tile_y,
            facing,
            is_structure,
        })
    }

    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &WarpFarmer,
    ) -> Result<OutgoingMessage, PacketError> {
        let mut writer = BinaryWriter::with_limits(
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        self.encode_payload(message, &mut writer)?;
        Ok(OutgoingMessage::new(
            MessageType::WarpFarmer,
            source_farmer_id,
            writer.into_bytes(),
        ))
    }

    fn decode_envelope(&self, envelope: &OutgoingMessage) -> Result<WarpFarmer, PacketError> {
        if envelope.message_type != MessageType::WarpFarmer {
            return Err(PacketError::UnexpectedMessageType {
                expected: MessageType::WarpFarmer,
                actual: envelope.message_type,
            });
        }
        let mut reader = BinaryReader::with_limits(
            &envelope.payload,
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        let decoded = self.decode_payload(&mut reader)?;
        reader.ensure_empty()?;
        Ok(decoded)
    }
}

/// Payload representation for [`LocationMessage`] (`MessageType::LocationMessage = 7`).
///
/// Provisional (Stardew Valley 1.6.15): sub-message schemas are `PENDING_CAPTURE`; unrecognized
/// wire payloads degrade losslessly into [`Self::Raw`] without failing decoding; requires live
/// verification Gate L1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocationMessagePayload {
    /// Structured location-scoped payload carrying AOI location routing fields and an opaque body.
    Scoped {
        /// Target location unique name used for AOI routing.
        location_name: String,
        /// Whether the target location is a building interior / structure instance.
        is_structure: bool,
        /// Opaque inner location event/action payload preserved losslessly.
        body: Bytes,
    },
    /// Lossless raw fallback when the payload does not match the provisional structured layout.
    Raw(Bytes),
}

/// Location-scoped action/event packet (`MessageType::LocationMessage = 7`).
///
/// Provisional (Stardew Valley 1.6.15): exact wire layout of location sub-messages is
/// `PENDING_CAPTURE` and isolated behind [`LocationMessageCodec`] with [`LocationMessagePayload::Raw`]
/// fallback; requires live verification Gate L1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationMessage {
    /// Structured or raw fallback payload.
    pub payload: LocationMessagePayload,
}

impl LocationMessage {
    /// Creates a structured location-scoped [`LocationMessage`].
    #[must_use]
    pub fn scoped(
        location_name: impl Into<String>,
        is_structure: bool,
        body: impl Into<Bytes>,
    ) -> Self {
        Self {
            payload: LocationMessagePayload::Scoped {
                location_name: location_name.into(),
                is_structure,
                body: body.into(),
            },
        }
    }

    /// Creates a lossless raw fallback [`LocationMessage`].
    #[must_use]
    pub fn raw(bytes: impl Into<Bytes>) -> Self {
        Self {
            payload: LocationMessagePayload::Raw(bytes.into()),
        }
    }

    /// Returns the target location name if decoded in structured form, or `None` for raw fallback.
    #[must_use]
    pub fn location_name(&self) -> Option<&str> {
        match &self.payload {
            LocationMessagePayload::Scoped { location_name, .. } => Some(location_name.as_str()),
            LocationMessagePayload::Raw(_) => None,
        }
    }

    /// Returns `true` if this message uses the lossless [`LocationMessagePayload::Raw`] fallback.
    #[must_use]
    pub const fn is_raw(&self) -> bool {
        matches!(self.payload, LocationMessagePayload::Raw(_))
    }
}

/// Strategy trait isolating the wire encoding of [`LocationMessage`] (`7`).
///
/// Provisional (Stardew Valley 1.6.15): isolates `LocationMessage` parsing (`PENDING_CAPTURE`)
/// with lossless `Raw(Bytes)` fallback; requires live verification Gate L1.
pub trait LocationMessageCodec {
    /// Encodes a [`LocationMessage`] payload into `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] if string or raw payload limits are exceeded.
    fn encode_payload(
        &self,
        message: &LocationMessage,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError>;

    /// Decodes a [`LocationMessage`] payload from `reader`, degrading losslessly to
    /// [`LocationMessagePayload::Raw`] when the payload does not match the structured layout.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError::PayloadTooLarge`] if the remaining input exceeds
    /// [`PacketLimits::max_raw_payload_bytes`].
    fn decode_payload(&self, reader: &mut BinaryReader<'_>)
    -> Result<LocationMessage, PacketError>;

    /// Encodes into an [`OutgoingMessage`] with [`MessageType::LocationMessage`].
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`LocationMessageCodec::encode_payload`].
    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &LocationMessage,
    ) -> Result<OutgoingMessage, PacketError>;

    /// Decodes from an [`OutgoingMessage`], verifying [`MessageType::LocationMessage`].
    ///
    /// # Errors
    ///
    /// Returns [`PacketError::UnexpectedMessageType`] or [`PacketError::PayloadTooLarge`].
    fn decode_envelope(&self, envelope: &OutgoingMessage) -> Result<LocationMessage, PacketError>;
}

/// Default `PROVISIONAL` Stardew Valley 1.6.15 codec for [`LocationMessage`] (`7`).
///
/// Provisional (Stardew Valley 1.6.15): attempts `.NET String location_name`, `bool is_structure`,
/// and `WriteSkippable body`, falling back losslessly to [`LocationMessagePayload::Raw`] on any
/// mismatch while strictly enforcing [`PacketLimits::max_raw_payload_bytes`]; requires live
/// verification Gate L1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvisionalV16LocationMessageCodec {
    limits: PacketLimits,
}

impl ProvisionalV16LocationMessageCodec {
    /// Creates a codec with [`PacketLimits::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a codec enforcing custom [`PacketLimits`].
    #[must_use]
    pub const fn with_limits(limits: PacketLimits) -> Self {
        Self { limits }
    }

    /// Returns the active [`PacketLimits`].
    #[must_use]
    pub const fn limits(&self) -> PacketLimits {
        self.limits
    }
}

impl LocationMessageCodec for ProvisionalV16LocationMessageCodec {
    fn encode_payload(
        &self,
        message: &LocationMessage,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError> {
        let max_raw = self.limits.max_raw_payload_bytes();
        match &message.payload {
            LocationMessagePayload::Scoped {
                location_name,
                is_structure,
                body,
            } => {
                if body.len() > max_raw {
                    return Err(PacketError::PayloadTooLarge {
                        len: body.len(),
                        max: max_raw,
                    });
                }
                let mut bounded = BinaryWriter::with_limits(cap_binary_limits(
                    writer.limits(),
                    self.limits
                        .binary_limits_for_strings(self.limits.max_string_bytes()),
                ));
                bounded.write_str(location_name)?;
                bounded.write_bool(*is_structure);
                bounded.write_skippable_bytes(body)?;
                if bounded.len() > max_raw {
                    return Err(PacketError::PayloadTooLarge {
                        len: bounded.len(),
                        max: max_raw,
                    });
                }
                writer.write_bytes(bounded.as_slice());
                Ok(())
            }
            LocationMessagePayload::Raw(raw) => {
                if raw.len() > max_raw {
                    return Err(PacketError::PayloadTooLarge {
                        len: raw.len(),
                        max: max_raw,
                    });
                }
                writer.write_bytes(raw);
                Ok(())
            }
        }
    }

    fn decode_payload(
        &self,
        reader: &mut BinaryReader<'_>,
    ) -> Result<LocationMessage, PacketError> {
        let remaining_len = reader.remaining();
        let max_raw = self.limits.max_raw_payload_bytes();
        if remaining_len > max_raw {
            return Err(PacketError::PayloadTooLarge {
                len: remaining_len,
                max: max_raw,
            });
        }

        let binary_limits = cap_binary_limits(
            reader.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        let mut probe = BinaryReader::with_limits(reader.as_slice(), binary_limits);
        if let Ok(location_name) = probe.read_string()
            && let Ok(name_len_u32) = u32::try_from(location_name.len())
            && probe.position()
                == encoded_7bit_u32_len(name_len_u32).saturating_add(location_name.len())
            && let Ok(raw_bool) = probe.read_u8()
            && let Some(is_structure) = match raw_bool {
                0 => Some(false),
                1 => Some(true),
                _ => None,
            }
            && let Ok(body_slice) = probe.read_skippable_slice()
            && probe.ensure_empty().is_ok()
        {
            let body = Bytes::copy_from_slice(body_slice);
            let _ = reader.read_remaining();
            return Ok(LocationMessage::scoped(location_name, is_structure, body));
        }

        let raw = Bytes::copy_from_slice(reader.read_remaining());
        Ok(LocationMessage::raw(raw))
    }

    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &LocationMessage,
    ) -> Result<OutgoingMessage, PacketError> {
        let mut writer = BinaryWriter::with_limits(
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        self.encode_payload(message, &mut writer)?;
        Ok(OutgoingMessage::new(
            MessageType::LocationMessage,
            source_farmer_id,
            writer.into_bytes(),
        ))
    }

    fn decode_envelope(&self, envelope: &OutgoingMessage) -> Result<LocationMessage, PacketError> {
        if envelope.message_type != MessageType::LocationMessage {
            return Err(PacketError::UnexpectedMessageType {
                expected: MessageType::LocationMessage,
                actual: envelope.message_type,
            });
        }
        let mut reader = BinaryReader::with_limits(
            &envelope.payload,
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        self.decode_payload(&mut reader)
    }
}

/// Location-scoped `NetFields` delta packet (`MessageType::LocationDelta = 6`).
///
/// Separates the location routing header (`location_name`, `is_structure`) from the raw
/// `StardewValley.GameLocation` `NetFields` `BitArray` delta bytes so AOI routing and schema
/// delta decoding remain decoupled.
///
/// Provisional (Stardew Valley 1.6.15): exact header field order (`location_name` vs
/// `is_structure`) and `WriteSkippable` vs trailing `NetFields` delta framing are
/// `PENDING_CAPTURE` and isolated behind [`LocationDeltaPacketCodec`]; requires live verification
/// Gate L1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationDeltaPacket {
    /// Target location unique name (e.g. `"Farm"`, `"Town"`, or `"FarmHouse#inst_1"`).
    pub location_name: String,
    /// Whether the target location is a building interior / structure instance (`isStructure`).
    pub is_structure: bool,
    /// Raw `StardewValley.GameLocation` `NetFields` binary delta payload bytes.
    pub delta_payload: Bytes,
}

impl LocationDeltaPacket {
    /// Creates a [`LocationDeltaPacket`] for the specified location and raw `NetFields` delta.
    #[must_use]
    pub fn new(
        location_name: impl Into<String>,
        is_structure: bool,
        delta_payload: impl Into<Bytes>,
    ) -> Self {
        Self {
            location_name: location_name.into(),
            is_structure,
            delta_payload: delta_payload.into(),
        }
    }
}

/// Strategy trait isolating the wire encoding of [`LocationDeltaPacket`] (`6`).
///
/// Provisional (Stardew Valley 1.6.15): isolates `LocationDelta` routing header framing
/// (`PENDING_CAPTURE`); requires live verification Gate L1.
pub trait LocationDeltaPacketCodec {
    /// Encodes a [`LocationDeltaPacket`] payload into `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] if string or payload size limits are exceeded.
    fn encode_payload(
        &self,
        message: &LocationDeltaPacket,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError>;

    /// Decodes a [`LocationDeltaPacket`] payload from `reader`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] on truncated, invalid UTF-8, or oversized inputs.
    fn decode_payload(
        &self,
        reader: &mut BinaryReader<'_>,
    ) -> Result<LocationDeltaPacket, PacketError>;

    /// Encodes into an [`OutgoingMessage`] with [`MessageType::LocationDelta`].
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`LocationDeltaPacketCodec::encode_payload`].
    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &LocationDeltaPacket,
    ) -> Result<OutgoingMessage, PacketError>;

    /// Decodes from an [`OutgoingMessage`], verifying [`MessageType::LocationDelta`].
    ///
    /// # Errors
    ///
    /// Returns [`PacketError::UnexpectedMessageType`] or any payload decoding error.
    fn decode_envelope(
        &self,
        envelope: &OutgoingMessage,
    ) -> Result<LocationDeltaPacket, PacketError>;
}

/// Default `PROVISIONAL` Stardew Valley 1.6.15 codec for [`LocationDeltaPacket`] (`6`).
///
/// Provisional (Stardew Valley 1.6.15): encodes `.NET String location_name`, `bool is_structure`,
/// and `WriteSkippable delta_payload` while enforcing [`PacketLimits::max_raw_payload_bytes`];
/// requires live verification Gate L1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvisionalV16LocationDeltaCodec {
    limits: PacketLimits,
}

impl ProvisionalV16LocationDeltaCodec {
    /// Creates a codec with [`PacketLimits::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a codec enforcing custom [`PacketLimits`].
    #[must_use]
    pub const fn with_limits(limits: PacketLimits) -> Self {
        Self { limits }
    }

    /// Returns the active [`PacketLimits`].
    #[must_use]
    pub const fn limits(&self) -> PacketLimits {
        self.limits
    }
}

impl LocationDeltaPacketCodec for ProvisionalV16LocationDeltaCodec {
    fn encode_payload(
        &self,
        message: &LocationDeltaPacket,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError> {
        let max_raw = self.limits.max_raw_payload_bytes();
        if message.delta_payload.len() > max_raw {
            return Err(PacketError::PayloadTooLarge {
                len: message.delta_payload.len(),
                max: max_raw,
            });
        }
        let mut bounded = BinaryWriter::with_limits(cap_binary_limits(
            writer.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        ));
        bounded.write_str(&message.location_name)?;
        bounded.write_bool(message.is_structure);
        bounded.write_skippable_bytes(&message.delta_payload)?;
        if bounded.len() > max_raw {
            return Err(PacketError::PayloadTooLarge {
                len: bounded.len(),
                max: max_raw,
            });
        }
        writer.write_bytes(bounded.as_slice());
        Ok(())
    }

    fn decode_payload(
        &self,
        reader: &mut BinaryReader<'_>,
    ) -> Result<LocationDeltaPacket, PacketError> {
        let binary_limits = cap_binary_limits(
            reader.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        let mut bounded = BinaryReader::with_limits(reader.as_slice(), binary_limits);
        let location_name = bounded.read_string()?;
        let is_structure = bounded.read_bool()?;
        let delta_slice = bounded.read_skippable_slice()?;
        let max_raw = self.limits.max_raw_payload_bytes();
        if bounded.position() > max_raw || delta_slice.len() > max_raw {
            return Err(PacketError::PayloadTooLarge {
                len: bounded.position().max(delta_slice.len()),
                max: max_raw,
            });
        }
        let delta_payload = Bytes::copy_from_slice(delta_slice);
        reader.advance(bounded.position());
        Ok(LocationDeltaPacket {
            location_name,
            is_structure,
            delta_payload,
        })
    }

    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &LocationDeltaPacket,
    ) -> Result<OutgoingMessage, PacketError> {
        let mut writer = BinaryWriter::with_limits(
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        self.encode_payload(message, &mut writer)?;
        Ok(OutgoingMessage::new(
            MessageType::LocationDelta,
            source_farmer_id,
            writer.into_bytes(),
        ))
    }

    fn decode_envelope(
        &self,
        envelope: &OutgoingMessage,
    ) -> Result<LocationDeltaPacket, PacketError> {
        if envelope.message_type != MessageType::LocationDelta {
            return Err(PacketError::UnexpectedMessageType {
                expected: MessageType::LocationDelta,
                actual: envelope.message_type,
            });
        }
        let max_raw = self.limits.max_raw_payload_bytes();
        if envelope.payload.len() > max_raw {
            return Err(PacketError::PayloadTooLarge {
                len: envelope.payload.len(),
                max: max_raw,
            });
        }
        let mut reader = BinaryReader::with_limits(
            &envelope.payload,
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        let decoded = self.decode_payload(&mut reader)?;
        reader.ensure_empty()?;
        Ok(decoded)
    }
}
