//! Join handshake packet models and isolated `*Codec` traits (`AvailableFarmhands`,
//! `PlayerIntroduction`, `ServerIntroduction`, `LocationIntroduction`).
//!
//! Provisional (Stardew Valley 1.6.15): exact wire field ordering and embedded `NetRoot` framing
//! require live verification Gate L1.

use serde::{Deserialize, Serialize};

use crate::binary::{BinaryReader, BinaryWriter};
use crate::envelope::{MessageType, OutgoingMessage};
use crate::netcode::{NetRootCodec, NetRootDocument, ProvisionalV16NetRootCodec, XmlElement};
use crate::packets::cap_binary_limits;

use super::{HandshakeError, HandshakeLimits};

/// Default maximum farmhand slots accepted in [`AvailableFarmhands`] (`9`).
pub const DEFAULT_MAX_FARMHAND_SLOTS: usize = 64;

/// Stardew Valley in-game season discriminant used in [`AvailableFarmhands`] and world snapshots.
///
/// Provisional (Stardew Valley 1.6.15): models `0 = Spring`, `1 = Summer`, `2 = Fall`, `3 = Winter`
/// while preserving any unexpected `i32` losslessly in [`Self::Unknown`]; requires live
/// verification Gate L1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Season {
    /// `0` — Spring.
    Spring,
    /// `1` — Summer.
    Summer,
    /// `2` — Fall.
    Fall,
    /// `3` — Winter.
    Winter,
    /// Unrecognized wire discriminant preserved losslessly.
    Unknown(i32),
}

impl Season {
    /// Decodes a raw `i32` season discriminant.
    #[must_use]
    pub const fn from_wire(raw: i32) -> Self {
        match raw {
            0 => Self::Spring,
            1 => Self::Summer,
            2 => Self::Fall,
            3 => Self::Winter,
            other => Self::Unknown(other),
        }
    }

    /// Encodes this [`Season`] to its `i32` wire discriminant.
    #[must_use]
    pub const fn to_wire(self) -> i32 {
        match self {
            Self::Spring => 0,
            Self::Summer => 1,
            Self::Fall => 2,
            Self::Winter => 3,
            Self::Unknown(raw) => raw,
        }
    }

    /// Returns the lowercase canonical Stardew Valley season key (e.g. `"spring"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Spring => "spring",
            Self::Summer => "summer",
            Self::Fall => "fall",
            Self::Winter => "winter",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// Lobby farmhand selection list (`MessageType::AvailableFarmhands = 9`).
///
/// Provisional (Stardew Valley 1.6.15): `i32 year`, `i32 season`, `i32 dayOfMonth`, `u8 count`,
/// followed by `count` `NetFarmerRoot` documents; requires live verification Gate L1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvailableFarmhands {
    /// Current world year (`1..`).
    pub year: i32,
    /// Current world season.
    pub season: Season,
    /// Current day of month (`1..=28`).
    pub day_of_month: i32,
    /// Offered `NetFarmerRoot` XML documents (real farmhands or compact virtual login slots).
    pub farmhands: Vec<NetRootDocument>,
}

impl AvailableFarmhands {
    /// Builds an [`AvailableFarmhands`] packet carrying a single clean-room virtual lobby slot so
    /// 50–100+ players can enter without exposing all players or hitting vanilla's 8-cabin cap.
    #[must_use]
    pub fn virtual_lobby_slot(
        year: i32,
        season: Season,
        day_of_month: i32,
        slot_farmer_id: i64,
        slot_label: impl Into<String>,
    ) -> Self {
        let farmer = XmlElement::new("Farmer")
            .with_text_child("name", slot_label)
            .with_text_child("uniqueMultiplayerID", slot_farmer_id.to_string())
            .with_text_child("isCustomized", "false")
            .with_text_child("valleydVirtualSlot", "true");
        Self {
            year,
            season,
            day_of_month,
            farmhands: vec![NetRootDocument::new(farmer)],
        }
    }
}

/// Strategy trait isolating the wire encoding of [`AvailableFarmhands`] (`9`).
///
/// Provisional (Stardew Valley 1.6.15): requires live verification Gate L1.
pub trait AvailableFarmhandsCodec {
    /// Encodes an [`AvailableFarmhands`] payload into `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError`] if slot counts or nested `NetRoot` payloads violate limits.
    fn encode_payload(
        &self,
        message: &AvailableFarmhands,
        writer: &mut BinaryWriter,
    ) -> Result<(), HandshakeError>;

    /// Decodes an [`AvailableFarmhands`] payload from `reader`.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError`] on truncation, slot-count overflow, or invalid `NetRoot` XML.
    fn decode_payload(
        &self,
        reader: &mut BinaryReader<'_>,
    ) -> Result<AvailableFarmhands, HandshakeError>;

    /// Encodes into an [`OutgoingMessage`] with [`MessageType::AvailableFarmhands`].
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`Self::encode_payload`].
    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &AvailableFarmhands,
    ) -> Result<OutgoingMessage, HandshakeError>;

    /// Decodes from an [`OutgoingMessage`], verifying [`MessageType::AvailableFarmhands`].
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::UnexpectedMessageType`] or payload decoding errors.
    fn decode_envelope(
        &self,
        envelope: &OutgoingMessage,
    ) -> Result<AvailableFarmhands, HandshakeError>;
}

/// Default `PROVISIONAL` Stardew Valley 1.6.15 [`AvailableFarmhandsCodec`] parameterized by any
/// [`NetRootCodec`].
///
/// Provisional (Stardew Valley 1.6.15): requires live verification Gate L1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvisionalV16AvailableFarmhandsCodec<R = ProvisionalV16NetRootCodec> {
    root_codec: R,
    limits: HandshakeLimits,
}

impl Default for ProvisionalV16AvailableFarmhandsCodec<ProvisionalV16NetRootCodec> {
    fn default() -> Self {
        Self::new()
    }
}

impl ProvisionalV16AvailableFarmhandsCodec<ProvisionalV16NetRootCodec> {
    /// Creates a codec with default `NetRootCodec` and [`HandshakeLimits::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            root_codec: ProvisionalV16NetRootCodec::new(),
            limits: HandshakeLimits::default(),
        }
    }

    /// Creates a codec enforcing custom [`HandshakeLimits`].
    #[must_use]
    pub const fn with_limits(limits: HandshakeLimits) -> Self {
        Self {
            root_codec: ProvisionalV16NetRootCodec::with_config(
                crate::netcode::NetRootWireFraming::SkippableUtf8,
                limits.xml_limits(),
            ),
            limits,
        }
    }
}

impl<R: NetRootCodec> ProvisionalV16AvailableFarmhandsCodec<R> {
    /// Creates a codec wrapping a custom [`NetRootCodec`] implementation and [`HandshakeLimits`].
    #[must_use]
    pub const fn with_root_codec(root_codec: R, limits: HandshakeLimits) -> Self {
        Self { root_codec, limits }
    }

    /// Returns the active [`HandshakeLimits`].
    #[must_use]
    pub const fn limits(&self) -> HandshakeLimits {
        self.limits
    }
}

impl<R: NetRootCodec> AvailableFarmhandsCodec for ProvisionalV16AvailableFarmhandsCodec<R> {
    fn encode_payload(
        &self,
        message: &AvailableFarmhands,
        writer: &mut BinaryWriter,
    ) -> Result<(), HandshakeError> {
        let max_slots = self.limits.max_farmhand_slots().min(usize::from(u8::MAX));
        if message.farmhands.len() > max_slots {
            return Err(HandshakeError::TooManyFarmhandSlots {
                count: message.farmhands.len(),
                max: max_slots,
            });
        }
        let count_u8 = u8::try_from(message.farmhands.len()).map_err(|_| {
            HandshakeError::TooManyFarmhandSlots {
                count: message.farmhands.len(),
                max: max_slots,
            }
        })?;

        let mut bounded = BinaryWriter::with_limits(cap_binary_limits(
            writer.limits(),
            self.limits.to_binary_limits(),
        ));
        bounded.write_i32(message.year);
        bounded.write_i32(message.season.to_wire());
        bounded.write_i32(message.day_of_month);
        bounded.write_u8(count_u8);
        for slot in &message.farmhands {
            self.root_codec.encode_root(slot, &mut bounded)?;
        }
        writer.write_bytes(bounded.as_slice());
        Ok(())
    }

    fn decode_payload(
        &self,
        reader: &mut BinaryReader<'_>,
    ) -> Result<AvailableFarmhands, HandshakeError> {
        let binary_limits = cap_binary_limits(reader.limits(), self.limits.to_binary_limits());
        let mut bounded = BinaryReader::with_limits(reader.as_slice(), binary_limits);

        let year = bounded.read_i32()?;
        let season = Season::from_wire(bounded.read_i32()?);
        let day_of_month = bounded.read_i32()?;
        let count = usize::from(bounded.read_u8()?);
        let max_slots = self.limits.max_farmhand_slots();
        if count > max_slots {
            return Err(HandshakeError::TooManyFarmhandSlots {
                count,
                max: max_slots,
            });
        }

        let mut farmhands = Vec::with_capacity(count.min(bounded.remaining()));
        for _ in 0..count {
            farmhands.push(self.root_codec.decode_root(&mut bounded)?);
        }

        reader.advance(bounded.position());
        Ok(AvailableFarmhands {
            year,
            season,
            day_of_month,
            farmhands,
        })
    }

    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &AvailableFarmhands,
    ) -> Result<OutgoingMessage, HandshakeError> {
        let mut writer = BinaryWriter::with_limits(self.limits.to_binary_limits());
        self.encode_payload(message, &mut writer)?;
        Ok(OutgoingMessage::new(
            MessageType::AvailableFarmhands,
            source_farmer_id,
            writer.into_bytes(),
        ))
    }

    fn decode_envelope(
        &self,
        envelope: &OutgoingMessage,
    ) -> Result<AvailableFarmhands, HandshakeError> {
        if envelope.message_type != MessageType::AvailableFarmhands {
            return Err(HandshakeError::UnexpectedMessageType {
                expected: MessageType::AvailableFarmhands,
                actual: envelope.message_type,
            });
        }
        let mut reader =
            BinaryReader::with_limits(&envelope.payload, self.limits.to_binary_limits());
        let decoded = self.decode_payload(&mut reader)?;
        reader.ensure_empty()?;
        Ok(decoded)
    }
}

/// Client farmhand selection and introduction (`MessageType::PlayerIntroduction = 2`).
///
/// Provisional (Stardew Valley 1.6.15): carries the client's `NetFarmerRoot` XML document; exact
/// framing is `PENDING_CAPTURE` and requires live verification Gate L1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlayerIntroduction {
    /// Selected/customized `NetFarmerRoot` XML document sent by the connecting client.
    pub farmer_root: NetRootDocument,
}

impl PlayerIntroduction {
    /// Creates a [`PlayerIntroduction`] wrapping `farmer_root`.
    #[must_use]
    pub const fn new(farmer_root: NetRootDocument) -> Self {
        Self { farmer_root }
    }

    /// Extracts `<uniqueMultiplayerID>` as `i64` from [`Self::farmer_root`], if present and valid.
    #[must_use]
    pub fn farmer_id(&self) -> Option<i64> {
        self.farmer_root
            .root
            .child("uniqueMultiplayerID")
            .and_then(|el| el.text_content().trim().parse::<i64>().ok())
    }

    /// Extracts `<name>` text from [`Self::farmer_root`], if present as a direct child element.
    #[must_use]
    pub fn farmer_name(&self) -> Option<&str> {
        let child = self.farmer_root.root.child("name")?;
        child.children.iter().find_map(|node| match node {
            crate::netcode::XmlNode::Text(text) => Some(text.as_str()),
            crate::netcode::XmlNode::Element(_) => None,
        })
    }
}

/// Strategy trait isolating the wire encoding of [`PlayerIntroduction`] (`2`).
///
/// Provisional (Stardew Valley 1.6.15): requires live verification Gate L1.
pub trait PlayerIntroductionCodec {
    /// Encodes a [`PlayerIntroduction`] payload into `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError`] if `NetRoot` encoding fails.
    fn encode_payload(
        &self,
        message: &PlayerIntroduction,
        writer: &mut BinaryWriter,
    ) -> Result<(), HandshakeError>;

    /// Decodes a [`PlayerIntroduction`] payload from `reader`.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError`] if `NetRoot` decoding fails.
    fn decode_payload(
        &self,
        reader: &mut BinaryReader<'_>,
    ) -> Result<PlayerIntroduction, HandshakeError>;

    /// Encodes into an [`OutgoingMessage`] with [`MessageType::PlayerIntroduction`].
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`Self::encode_payload`].
    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &PlayerIntroduction,
    ) -> Result<OutgoingMessage, HandshakeError>;

    /// Decodes from an [`OutgoingMessage`], verifying [`MessageType::PlayerIntroduction`].
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::UnexpectedMessageType`] or payload decoding errors.
    fn decode_envelope(
        &self,
        envelope: &OutgoingMessage,
    ) -> Result<PlayerIntroduction, HandshakeError>;
}

/// Default `PROVISIONAL` Stardew Valley 1.6.15 [`PlayerIntroductionCodec`].
///
/// Provisional (Stardew Valley 1.6.15): requires live verification Gate L1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvisionalV16PlayerIntroductionCodec<R = ProvisionalV16NetRootCodec> {
    root_codec: R,
    limits: HandshakeLimits,
}

impl Default for ProvisionalV16PlayerIntroductionCodec<ProvisionalV16NetRootCodec> {
    fn default() -> Self {
        Self::new()
    }
}

impl ProvisionalV16PlayerIntroductionCodec<ProvisionalV16NetRootCodec> {
    /// Creates a codec with default `NetRootCodec` and [`HandshakeLimits::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            root_codec: ProvisionalV16NetRootCodec::new(),
            limits: HandshakeLimits::default(),
        }
    }

    /// Creates a codec enforcing custom [`HandshakeLimits`].
    #[must_use]
    pub const fn with_limits(limits: HandshakeLimits) -> Self {
        Self {
            root_codec: ProvisionalV16NetRootCodec::with_config(
                crate::netcode::NetRootWireFraming::SkippableUtf8,
                limits.xml_limits(),
            ),
            limits,
        }
    }
}

impl<R: NetRootCodec> ProvisionalV16PlayerIntroductionCodec<R> {
    /// Creates a codec wrapping a custom [`NetRootCodec`] implementation and [`HandshakeLimits`].
    #[must_use]
    pub const fn with_root_codec(root_codec: R, limits: HandshakeLimits) -> Self {
        Self { root_codec, limits }
    }

    /// Returns the active [`HandshakeLimits`].
    #[must_use]
    pub const fn limits(&self) -> HandshakeLimits {
        self.limits
    }
}

impl<R: NetRootCodec> PlayerIntroductionCodec for ProvisionalV16PlayerIntroductionCodec<R> {
    fn encode_payload(
        &self,
        message: &PlayerIntroduction,
        writer: &mut BinaryWriter,
    ) -> Result<(), HandshakeError> {
        let mut bounded = BinaryWriter::with_limits(cap_binary_limits(
            writer.limits(),
            self.limits.to_binary_limits(),
        ));
        self.root_codec
            .encode_root(&message.farmer_root, &mut bounded)?;
        writer.write_bytes(bounded.as_slice());
        Ok(())
    }

    fn decode_payload(
        &self,
        reader: &mut BinaryReader<'_>,
    ) -> Result<PlayerIntroduction, HandshakeError> {
        let binary_limits = cap_binary_limits(reader.limits(), self.limits.to_binary_limits());
        let mut bounded = BinaryReader::with_limits(reader.as_slice(), binary_limits);
        let farmer_root = self.root_codec.decode_root(&mut bounded)?;
        reader.advance(bounded.position());
        Ok(PlayerIntroduction { farmer_root })
    }

    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &PlayerIntroduction,
    ) -> Result<OutgoingMessage, HandshakeError> {
        let mut writer = BinaryWriter::with_limits(self.limits.to_binary_limits());
        self.encode_payload(message, &mut writer)?;
        Ok(OutgoingMessage::new(
            MessageType::PlayerIntroduction,
            source_farmer_id,
            writer.into_bytes(),
        ))
    }

    fn decode_envelope(
        &self,
        envelope: &OutgoingMessage,
    ) -> Result<PlayerIntroduction, HandshakeError> {
        if envelope.message_type != MessageType::PlayerIntroduction {
            return Err(HandshakeError::UnexpectedMessageType {
                expected: MessageType::PlayerIntroduction,
                actual: envelope.message_type,
            });
        }
        let mut reader =
            BinaryReader::with_limits(&envelope.payload, self.limits.to_binary_limits());
        let decoded = self.decode_payload(&mut reader)?;
        reader.ensure_empty()?;
        Ok(decoded)
    }
}

/// Initial server world snapshot (`MessageType::ServerIntroduction = 1`).
///
/// Provisional (Stardew Valley 1.6.15): carries virtual host `NetFarmerRoot`, `FarmerTeam`, and
/// `NetWorldState` XML roots; exact field ordering is `PENDING_CAPTURE` and requires live
/// verification Gate L1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerIntroduction {
    /// Virtual system host `NetFarmerRoot` (hidden from players in an internal location).
    pub host_farmer: NetRootDocument,
    /// Shared/separate wallet and team state (`FarmerTeam`).
    pub farmer_team: NetRootDocument,
    /// Authoritative world calendar, clock, and weather state (`NetWorldState`).
    pub world_state: NetRootDocument,
}

impl ServerIntroduction {
    /// Builds a clean-room synthetic [`ServerIntroduction`] with a virtual system host for
    /// offline tests and clean-room world bootstrap.
    #[must_use]
    pub fn synthetic_virtual_host(
        host_farmer_id: i64,
        host_name: impl Into<String>,
        year: i32,
        season: Season,
        day_of_month: i32,
        time_of_day: i32,
    ) -> Self {
        let host_farmer = NetRootDocument::new(
            XmlElement::new("Farmer")
                .with_text_child("name", host_name)
                .with_text_child("uniqueMultiplayerID", host_farmer_id.to_string())
                .with_text_child("isVirtualSystemHost", "true"),
        );
        let farmer_team = NetRootDocument::new(
            XmlElement::new("FarmerTeam")
                .with_text_child("useSeparateWallets", "true")
                .with_text_child("sharedMoney", "0"),
        );
        let world_state = NetRootDocument::new(
            XmlElement::new("NetWorldState")
                .with_text_child("year", year.to_string())
                .with_text_child("currentSeason", season.as_str())
                .with_text_child("dayOfMonth", day_of_month.to_string())
                .with_text_child("timeOfDay", time_of_day.to_string()),
        );
        Self {
            host_farmer,
            farmer_team,
            world_state,
        }
    }
}

/// Strategy trait isolating the wire encoding of [`ServerIntroduction`] (`1`).
///
/// Provisional (Stardew Valley 1.6.15): requires live verification Gate L1.
pub trait ServerIntroductionCodec {
    /// Encodes a [`ServerIntroduction`] payload into `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError`] if any nested `NetRoot` encoding fails.
    fn encode_payload(
        &self,
        message: &ServerIntroduction,
        writer: &mut BinaryWriter,
    ) -> Result<(), HandshakeError>;

    /// Decodes a [`ServerIntroduction`] payload from `reader`.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError`] if any nested `NetRoot` decoding fails.
    fn decode_payload(
        &self,
        reader: &mut BinaryReader<'_>,
    ) -> Result<ServerIntroduction, HandshakeError>;

    /// Encodes into an [`OutgoingMessage`] with [`MessageType::ServerIntroduction`].
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`Self::encode_payload`].
    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &ServerIntroduction,
    ) -> Result<OutgoingMessage, HandshakeError>;

    /// Decodes from an [`OutgoingMessage`], verifying [`MessageType::ServerIntroduction`].
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::UnexpectedMessageType`] or payload decoding errors.
    fn decode_envelope(
        &self,
        envelope: &OutgoingMessage,
    ) -> Result<ServerIntroduction, HandshakeError>;
}

/// Default `PROVISIONAL` Stardew Valley 1.6.15 [`ServerIntroductionCodec`].
///
/// Provisional (Stardew Valley 1.6.15): requires live verification Gate L1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvisionalV16ServerIntroductionCodec<R = ProvisionalV16NetRootCodec> {
    root_codec: R,
    limits: HandshakeLimits,
}

impl Default for ProvisionalV16ServerIntroductionCodec<ProvisionalV16NetRootCodec> {
    fn default() -> Self {
        Self::new()
    }
}

impl ProvisionalV16ServerIntroductionCodec<ProvisionalV16NetRootCodec> {
    /// Creates a codec with default `NetRootCodec` and [`HandshakeLimits::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            root_codec: ProvisionalV16NetRootCodec::new(),
            limits: HandshakeLimits::default(),
        }
    }

    /// Creates a codec enforcing custom [`HandshakeLimits`].
    #[must_use]
    pub const fn with_limits(limits: HandshakeLimits) -> Self {
        Self {
            root_codec: ProvisionalV16NetRootCodec::with_config(
                crate::netcode::NetRootWireFraming::SkippableUtf8,
                limits.xml_limits(),
            ),
            limits,
        }
    }
}

impl<R: NetRootCodec> ProvisionalV16ServerIntroductionCodec<R> {
    /// Creates a codec wrapping a custom [`NetRootCodec`] implementation and [`HandshakeLimits`].
    #[must_use]
    pub const fn with_root_codec(root_codec: R, limits: HandshakeLimits) -> Self {
        Self { root_codec, limits }
    }

    /// Returns the active [`HandshakeLimits`].
    #[must_use]
    pub const fn limits(&self) -> HandshakeLimits {
        self.limits
    }
}

impl<R: NetRootCodec> ServerIntroductionCodec for ProvisionalV16ServerIntroductionCodec<R> {
    fn encode_payload(
        &self,
        message: &ServerIntroduction,
        writer: &mut BinaryWriter,
    ) -> Result<(), HandshakeError> {
        let mut bounded = BinaryWriter::with_limits(cap_binary_limits(
            writer.limits(),
            self.limits.to_binary_limits(),
        ));
        self.root_codec
            .encode_root(&message.host_farmer, &mut bounded)?;
        self.root_codec
            .encode_root(&message.farmer_team, &mut bounded)?;
        self.root_codec
            .encode_root(&message.world_state, &mut bounded)?;
        writer.write_bytes(bounded.as_slice());
        Ok(())
    }

    fn decode_payload(
        &self,
        reader: &mut BinaryReader<'_>,
    ) -> Result<ServerIntroduction, HandshakeError> {
        let binary_limits = cap_binary_limits(reader.limits(), self.limits.to_binary_limits());
        let mut bounded = BinaryReader::with_limits(reader.as_slice(), binary_limits);
        let host_farmer = self.root_codec.decode_root(&mut bounded)?;
        let farmer_team = self.root_codec.decode_root(&mut bounded)?;
        let world_state = self.root_codec.decode_root(&mut bounded)?;
        reader.advance(bounded.position());
        Ok(ServerIntroduction {
            host_farmer,
            farmer_team,
            world_state,
        })
    }

    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &ServerIntroduction,
    ) -> Result<OutgoingMessage, HandshakeError> {
        let mut writer = BinaryWriter::with_limits(self.limits.to_binary_limits());
        self.encode_payload(message, &mut writer)?;
        Ok(OutgoingMessage::new(
            MessageType::ServerIntroduction,
            source_farmer_id,
            writer.into_bytes(),
        ))
    }

    fn decode_envelope(
        &self,
        envelope: &OutgoingMessage,
    ) -> Result<ServerIntroduction, HandshakeError> {
        if envelope.message_type != MessageType::ServerIntroduction {
            return Err(HandshakeError::UnexpectedMessageType {
                expected: MessageType::ServerIntroduction,
                actual: envelope.message_type,
            });
        }
        let mut reader =
            BinaryReader::with_limits(&envelope.payload, self.limits.to_binary_limits());
        let decoded = self.decode_payload(&mut reader)?;
        reader.ensure_empty()?;
        Ok(decoded)
    }
}

/// Full location snapshot sent during join or warp (`MessageType::LocationIntroduction = 3`).
///
/// Provisional (Stardew Valley 1.6.15): encodes `.NET String location_name`, `bool is_structure`,
/// and `NetRoot` `<GameLocation>` XML; exact wire layout is `PENDING_CAPTURE` and requires live
/// verification Gate L1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationIntroduction {
    /// Target location identifier (e.g. `"Farm"`, `"Town"`, or `"FarmHouse#inst_1"`).
    pub location_name: String,
    /// `true` if the location is an interior building structure.
    pub is_structure: bool,
    /// Serialized `GameLocation` `NetRoot` XML snapshot.
    pub location_root: NetRootDocument,
}

impl LocationIntroduction {
    /// Builds a clean-room synthetic [`LocationIntroduction`] for offline tests.
    #[must_use]
    pub fn synthetic_location(location_name: impl Into<String>, is_structure: bool) -> Self {
        let name = location_name.into();
        let root = NetRootDocument::new(
            XmlElement::new("GameLocation")
                .with_text_child("name", name.clone())
                .with_text_child("isOutdoors", if is_structure { "false" } else { "true" }),
        );
        Self {
            location_name: name,
            is_structure,
            location_root: root,
        }
    }
}

/// Strategy trait isolating the wire encoding of [`LocationIntroduction`] (`3`).
///
/// Provisional (Stardew Valley 1.6.15): requires live verification Gate L1.
pub trait LocationIntroductionCodec {
    /// Encodes a [`LocationIntroduction`] payload into `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError`] on string or `NetRoot` encoding failure.
    fn encode_payload(
        &self,
        message: &LocationIntroduction,
        writer: &mut BinaryWriter,
    ) -> Result<(), HandshakeError>;

    /// Decodes a [`LocationIntroduction`] payload from `reader`.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError`] on truncation, invalid UTF-8, or `NetRoot` decoding failure.
    fn decode_payload(
        &self,
        reader: &mut BinaryReader<'_>,
    ) -> Result<LocationIntroduction, HandshakeError>;

    /// Encodes into an [`OutgoingMessage`] with [`MessageType::LocationIntroduction`].
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`Self::encode_payload`].
    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &LocationIntroduction,
    ) -> Result<OutgoingMessage, HandshakeError>;

    /// Decodes from an [`OutgoingMessage`], verifying [`MessageType::LocationIntroduction`].
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::UnexpectedMessageType`] or payload decoding errors.
    fn decode_envelope(
        &self,
        envelope: &OutgoingMessage,
    ) -> Result<LocationIntroduction, HandshakeError>;
}

/// Default `PROVISIONAL` Stardew Valley 1.6.15 [`LocationIntroductionCodec`].
///
/// Provisional (Stardew Valley 1.6.15): requires live verification Gate L1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvisionalV16LocationIntroductionCodec<R = ProvisionalV16NetRootCodec> {
    root_codec: R,
    limits: HandshakeLimits,
}

impl Default for ProvisionalV16LocationIntroductionCodec<ProvisionalV16NetRootCodec> {
    fn default() -> Self {
        Self::new()
    }
}

impl ProvisionalV16LocationIntroductionCodec<ProvisionalV16NetRootCodec> {
    /// Creates a codec with default `NetRootCodec` and [`HandshakeLimits::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            root_codec: ProvisionalV16NetRootCodec::new(),
            limits: HandshakeLimits::default(),
        }
    }

    /// Creates a codec enforcing custom [`HandshakeLimits`].
    #[must_use]
    pub const fn with_limits(limits: HandshakeLimits) -> Self {
        Self {
            root_codec: ProvisionalV16NetRootCodec::with_config(
                crate::netcode::NetRootWireFraming::SkippableUtf8,
                limits.xml_limits(),
            ),
            limits,
        }
    }
}

impl<R: NetRootCodec> ProvisionalV16LocationIntroductionCodec<R> {
    /// Creates a codec wrapping a custom [`NetRootCodec`] implementation and [`HandshakeLimits`].
    #[must_use]
    pub const fn with_root_codec(root_codec: R, limits: HandshakeLimits) -> Self {
        Self { root_codec, limits }
    }

    /// Returns the active [`HandshakeLimits`].
    #[must_use]
    pub const fn limits(&self) -> HandshakeLimits {
        self.limits
    }
}

impl<R: NetRootCodec> LocationIntroductionCodec for ProvisionalV16LocationIntroductionCodec<R> {
    fn encode_payload(
        &self,
        message: &LocationIntroduction,
        writer: &mut BinaryWriter,
    ) -> Result<(), HandshakeError> {
        let str_limit = writer
            .limits()
            .max_string_bytes()
            .min(self.limits.max_string_bytes());
        let mut header_writer = BinaryWriter::with_limits(
            crate::binary::BinaryLimits::default().with_max_string_bytes(str_limit),
        );
        header_writer.write_str(&message.location_name)?;
        header_writer.write_bool(message.is_structure);

        let mut root_writer = BinaryWriter::with_limits(cap_binary_limits(
            writer.limits(),
            self.limits.to_binary_limits(),
        ));
        self.root_codec
            .encode_root(&message.location_root, &mut root_writer)?;

        writer.write_bytes(header_writer.as_slice());
        writer.write_bytes(root_writer.as_slice());
        Ok(())
    }

    fn decode_payload(
        &self,
        reader: &mut BinaryReader<'_>,
    ) -> Result<LocationIntroduction, HandshakeError> {
        let str_limit = reader
            .limits()
            .max_string_bytes()
            .min(self.limits.max_string_bytes());
        let mut header_reader = BinaryReader::with_limits(
            reader.as_slice(),
            crate::binary::BinaryLimits::default().with_max_string_bytes(str_limit),
        );
        let location_name = header_reader.read_string()?;
        let is_structure = header_reader.read_bool()?;
        let header_len = header_reader.position();

        let binary_limits = cap_binary_limits(reader.limits(), self.limits.to_binary_limits());
        let mut root_reader = BinaryReader::with_limits(header_reader.as_slice(), binary_limits);
        let location_root = self.root_codec.decode_root(&mut root_reader)?;

        reader.advance(header_len.saturating_add(root_reader.position()));
        Ok(LocationIntroduction {
            location_name,
            is_structure,
            location_root,
        })
    }

    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &LocationIntroduction,
    ) -> Result<OutgoingMessage, HandshakeError> {
        let mut writer = BinaryWriter::with_limits(self.limits.to_binary_limits());
        self.encode_payload(message, &mut writer)?;
        Ok(OutgoingMessage::new(
            MessageType::LocationIntroduction,
            source_farmer_id,
            writer.into_bytes(),
        ))
    }

    fn decode_envelope(
        &self,
        envelope: &OutgoingMessage,
    ) -> Result<LocationIntroduction, HandshakeError> {
        if envelope.message_type != MessageType::LocationIntroduction {
            return Err(HandshakeError::UnexpectedMessageType {
                expected: MessageType::LocationIntroduction,
                actual: envelope.message_type,
            });
        }
        let mut reader =
            BinaryReader::with_limits(&envelope.payload, self.limits.to_binary_limits());
        let decoded = self.decode_payload(&mut reader)?;
        reader.ensure_empty()?;
        Ok(decoded)
    }
}
