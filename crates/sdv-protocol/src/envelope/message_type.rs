//! Stardew Valley 1.6.15 `Multiplayer` message IDs and schema-overridable [`MessageIdMap`].

use std::fmt;

use serde::{Deserialize, Serialize};

use super::EnvelopeError;

const KNOWN_MESSAGE_TYPE_COUNT: usize = 19;

/// All currently modeled `PROVISIONAL` Stardew Valley 1.6.15 message variants.
pub const KNOWN_MESSAGE_TYPES: &[MessageType] = &[
    MessageType::FarmerDelta,
    MessageType::ServerIntroduction,
    MessageType::PlayerIntroduction,
    MessageType::LocationIntroduction,
    MessageType::ForceEvent,
    MessageType::WarpFarmer,
    MessageType::LocationDelta,
    MessageType::LocationMessage,
    MessageType::AvailableFarmhands,
    MessageType::ChatMessage,
    MessageType::WorldDelta,
    MessageType::TeamDelta,
    MessageType::NewDaySync,
    MessageType::ServerToClientsMessage,
    MessageType::ForceKick,
    MessageType::StartNewDaySync,
    MessageType::ReadySync,
    MessageType::SmapiModMessage,
    MessageType::SmapiModContext,
];

/// Stardew Valley `Multiplayer` application message identifier.
///
/// Provisional (Stardew Valley 1.6.15): default numeric ID table is based on reference protocol
/// documentation and isolates unconfirmed IDs in [`MessageType::Unknown`]; requires live
/// verification Gate L1 (`tools/schema-extractor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MessageType {
    /// `0` — Farmer state delta (note: wallets are carried in [`Self::TeamDelta`]).
    FarmerDelta,
    /// `1` — Server introduction payload (virtual host, `FarmerTeam`, `NetWorldState`).
    ServerIntroduction,
    /// `2` — Client farmhand selection and introduction (`NetFarmerRoot`).
    PlayerIntroduction,
    /// `3` — Full location snapshot sent to a joining or warping player.
    LocationIntroduction,
    /// `4` — Triggered game event or cutscene.
    ForceEvent,
    /// `5` — Player warp / transition between locations.
    WarpFarmer,
    /// `6` — Incremental location delta.
    LocationDelta,
    /// `7` — Location-scoped action or event message.
    LocationMessage,
    /// `9` — Lobby farmhand slot list sent before client selection.
    AvailableFarmhands,
    /// `10` — Chat message carrying a `LanguageCode` byte.
    ChatMessage,
    /// `12` — World state and clock delta.
    WorldDelta,
    /// `13` — `FarmerTeam` delta (including shared/separate wallets).
    TeamDelta,
    /// `14` — Final new-day synchronization packet.
    NewDaySync,
    /// `18` — Server-to-clients system notification message.
    ServerToClientsMessage,
    /// `23` — Force kick (only valid kick packet in the pre-selection lobby).
    ForceKick,
    /// `30` — Start of end-of-day synchronization barrier.
    StartNewDaySync,
    /// `31` — Player readiness state on the synchronization barrier.
    ReadySync,
    /// `254` — SMAPI custom mod message channel.
    SmapiModMessage,
    /// `255` — SMAPI JSON mod context sent before [`Self::PlayerIntroduction`].
    SmapiModContext,
    /// Unconfirmed or unrecognized wire message ID preserved losslessly.
    Unknown(u8),
}

impl MessageType {
    /// Maps a raw wire ID byte using the default `PROVISIONAL` 1.6.15 mapping.
    ///
    /// Provisional (Stardew Valley 1.6.15): numeric constants require live verification Gate L1.
    #[must_use]
    pub const fn from_wire_provisional(id: u8) -> Self {
        match id {
            0 => Self::FarmerDelta,
            1 => Self::ServerIntroduction,
            2 => Self::PlayerIntroduction,
            3 => Self::LocationIntroduction,
            4 => Self::ForceEvent,
            5 => Self::WarpFarmer,
            6 => Self::LocationDelta,
            7 => Self::LocationMessage,
            9 => Self::AvailableFarmhands,
            10 => Self::ChatMessage,
            12 => Self::WorldDelta,
            13 => Self::TeamDelta,
            14 => Self::NewDaySync,
            18 => Self::ServerToClientsMessage,
            23 => Self::ForceKick,
            30 => Self::StartNewDaySync,
            31 => Self::ReadySync,
            254 => Self::SmapiModMessage,
            255 => Self::SmapiModContext,
            other => Self::Unknown(other),
        }
    }

    /// Returns the raw wire ID byte under the default `PROVISIONAL` 1.6.15 mapping.
    ///
    /// Provisional (Stardew Valley 1.6.15): numeric constants require live verification Gate L1.
    #[must_use]
    pub const fn to_wire_provisional(self) -> u8 {
        match self {
            Self::FarmerDelta => 0,
            Self::ServerIntroduction => 1,
            Self::PlayerIntroduction => 2,
            Self::LocationIntroduction => 3,
            Self::ForceEvent => 4,
            Self::WarpFarmer => 5,
            Self::LocationDelta => 6,
            Self::LocationMessage => 7,
            Self::AvailableFarmhands => 9,
            Self::ChatMessage => 10,
            Self::WorldDelta => 12,
            Self::TeamDelta => 13,
            Self::NewDaySync => 14,
            Self::ServerToClientsMessage => 18,
            Self::ForceKick => 23,
            Self::StartNewDaySync => 30,
            Self::ReadySync => 31,
            Self::SmapiModMessage => 254,
            Self::SmapiModContext => 255,
            Self::Unknown(id) => id,
        }
    }

    /// Returns `true` if this variant is a known modeled message type (not [`Self::Unknown`]).
    #[must_use]
    pub const fn is_known(self) -> bool {
        !matches!(self, Self::Unknown(_))
    }

    /// Returns `true` if this variant is one of the SMAPI extension packets (`254` / `255`).
    #[must_use]
    pub const fn is_smapi(self) -> bool {
        matches!(self, Self::SmapiModMessage | Self::SmapiModContext)
    }

    /// Returns a stable diagnostic name for known variants, or `None` for [`Self::Unknown`].
    #[must_use]
    pub const fn canonical_name(self) -> Option<&'static str> {
        match self {
            Self::FarmerDelta => Some("FarmerDelta"),
            Self::ServerIntroduction => Some("ServerIntroduction"),
            Self::PlayerIntroduction => Some("PlayerIntroduction"),
            Self::LocationIntroduction => Some("LocationIntroduction"),
            Self::ForceEvent => Some("ForceEvent"),
            Self::WarpFarmer => Some("WarpFarmer"),
            Self::LocationDelta => Some("LocationDelta"),
            Self::LocationMessage => Some("LocationMessage"),
            Self::AvailableFarmhands => Some("AvailableFarmhands"),
            Self::ChatMessage => Some("ChatMessage"),
            Self::WorldDelta => Some("WorldDelta"),
            Self::TeamDelta => Some("TeamDelta"),
            Self::NewDaySync => Some("NewDaySync"),
            Self::ServerToClientsMessage => Some("ServerToClientsMessage"),
            Self::ForceKick => Some("ForceKick"),
            Self::StartNewDaySync => Some("StartNewDaySync"),
            Self::ReadySync => Some("ReadySync"),
            Self::SmapiModMessage => Some("SmapiModMessage"),
            Self::SmapiModContext => Some("SmapiModContext"),
            Self::Unknown(_) => None,
        }
    }

    const fn known_index(self) -> Option<usize> {
        match self {
            Self::FarmerDelta => Some(0),
            Self::ServerIntroduction => Some(1),
            Self::PlayerIntroduction => Some(2),
            Self::LocationIntroduction => Some(3),
            Self::ForceEvent => Some(4),
            Self::WarpFarmer => Some(5),
            Self::LocationDelta => Some(6),
            Self::LocationMessage => Some(7),
            Self::AvailableFarmhands => Some(8),
            Self::ChatMessage => Some(9),
            Self::WorldDelta => Some(10),
            Self::TeamDelta => Some(11),
            Self::NewDaySync => Some(12),
            Self::ServerToClientsMessage => Some(13),
            Self::ForceKick => Some(14),
            Self::StartNewDaySync => Some(15),
            Self::ReadySync => Some(16),
            Self::SmapiModMessage => Some(17),
            Self::SmapiModContext => Some(18),
            Self::Unknown(_) => None,
        }
    }
}

impl fmt::Display for MessageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.canonical_name() {
            Some(name) => f.write_str(name),
            None => write!(f, "Unknown({})", self.to_wire_provisional()),
        }
    }
}

/// Overridable bidirectional lookup table between raw wire `u8` IDs and [`MessageType`].
///
/// Provisional (Stardew Valley 1.6.15): allows `ProtocolSchema` (`M2.4`) and live verification
/// (`Gate L1`) to adjust message ID mappings without changing domain code or codec call sites.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageIdMap {
    wire_to_type: [MessageType; 256],
    type_to_wire: [u8; KNOWN_MESSAGE_TYPE_COUNT],
}

impl Default for MessageIdMap {
    fn default() -> Self {
        Self::provisional_1_6_15()
    }
}

impl MessageIdMap {
    /// Constructs the default `PROVISIONAL` Stardew Valley 1.6.15 ID table.
    ///
    /// Provisional (Stardew Valley 1.6.15): numeric IDs require live verification Gate L1.
    #[must_use]
    pub const fn provisional_1_6_15() -> Self {
        let mut wire_to_type = [MessageType::Unknown(0); 256];
        let mut raw = 0usize;
        while raw < 256 {
            wire_to_type[raw] = MessageType::from_wire_provisional(raw as u8);
            raw += 1;
        }

        let mut type_to_wire = [0u8; KNOWN_MESSAGE_TYPE_COUNT];
        let mut idx = 0usize;
        while idx < KNOWN_MESSAGE_TYPE_COUNT {
            type_to_wire[idx] = KNOWN_MESSAGE_TYPES[idx].to_wire_provisional();
            idx += 1;
        }

        Self {
            wire_to_type,
            type_to_wire,
        }
    }

    /// Atomically constructs a [`MessageIdMap`] starting from [`Self::provisional_1_6_15`] and
    /// applying all `(MessageType, wire_id)` overrides simultaneously.
    ///
    /// Unlike repeated [`Self::with_override`] calls, atomic construction allows swapping wire IDs
    /// between two known message types while still rejecting unknown keys, conflicting duplicate
    /// overrides for the same message type, and final wire ID collisions.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`EnvelopeError::CannotOverrideUnknown`] if any entry targets [`MessageType::Unknown`];
    /// - [`EnvelopeError::ConflictingMessageOverride`] if the same [`MessageType`] is given two
    ///   different wire IDs;
    /// - [`EnvelopeError::DuplicateWireId`] if two distinct known [`MessageType`] variants end up
    ///   mapped to the same wire ID.
    pub fn from_provisional_with_overrides<I>(overrides: I) -> Result<Self, EnvelopeError>
    where
        I: IntoIterator<Item = (MessageType, u8)>,
    {
        let mut base = Self::provisional_1_6_15();
        let mut overridden: [Option<u8>; KNOWN_MESSAGE_TYPE_COUNT] =
            [None; KNOWN_MESSAGE_TYPE_COUNT];

        for (message_type, wire_id) in overrides {
            let Some(idx) = message_type.known_index() else {
                return Err(EnvelopeError::CannotOverrideUnknown(
                    message_type.to_wire_provisional(),
                ));
            };
            if let Some(prev) = overridden[idx]
                && prev != wire_id
            {
                return Err(EnvelopeError::ConflictingMessageOverride {
                    message_type,
                    first_wire_id: prev,
                    second_wire_id: wire_id,
                });
            }
            overridden[idx] = Some(wire_id);
            base.type_to_wire[idx] = wire_id;
        }

        let mut wire_to_type = [MessageType::Unknown(0); 256];
        for (raw, slot) in wire_to_type.iter_mut().enumerate() {
            let Ok(byte) = u8::try_from(raw) else {
                continue;
            };
            *slot = MessageType::Unknown(byte);
        }

        for (idx, &known) in KNOWN_MESSAGE_TYPES.iter().enumerate() {
            let wire_id = base.type_to_wire[idx];
            let slot = &mut wire_to_type[usize::from(wire_id)];
            if slot.is_known() {
                return Err(EnvelopeError::DuplicateWireId {
                    wire_id,
                    existing: *slot,
                    attempted: known,
                });
            }
            *slot = known;
        }

        base.wire_to_type = wire_to_type;
        Ok(base)
    }

    /// Reassigns `message_type` to `wire_id`, rejecting unknown keys and duplicate wire IDs.
    ///
    /// # Errors
    ///
    /// Returns [`EnvelopeError::CannotOverrideUnknown`] if `message_type` is
    /// [`MessageType::Unknown`], or [`EnvelopeError::DuplicateWireId`] if `wire_id` is already
    /// assigned to a different known [`MessageType`].
    pub fn with_override(
        mut self,
        message_type: MessageType,
        wire_id: u8,
    ) -> Result<Self, EnvelopeError> {
        let Some(idx) = message_type.known_index() else {
            return Err(EnvelopeError::CannotOverrideUnknown(
                message_type.to_wire_provisional(),
            ));
        };

        let existing = self.wire_to_type[usize::from(wire_id)];
        if existing.is_known() && existing != message_type {
            return Err(EnvelopeError::DuplicateWireId {
                wire_id,
                existing,
                attempted: message_type,
            });
        }

        if let Some(old_slot) = self.type_to_wire.get_mut(idx) {
            let old_wire = *old_slot;
            self.wire_to_type[usize::from(old_wire)] = MessageType::Unknown(old_wire);
            *old_slot = wire_id;
            self.wire_to_type[usize::from(wire_id)] = message_type;
        }

        Ok(self)
    }

    /// Decodes a raw wire ID into a [`MessageType`] in `O(1)` time.
    #[must_use]
    pub const fn decode(&self, wire_id: u8) -> MessageType {
        self.wire_to_type[wire_id as usize]
    }

    /// Encodes a [`MessageType`] into its configured wire ID.
    ///
    /// # Errors
    ///
    /// Returns [`EnvelopeError::AmbiguousUnknownMessageId`] if `message_type` is
    /// [`MessageType::Unknown(raw)`](MessageType::Unknown) while `raw` is already mapped to a
    /// known [`MessageType`] in this table.
    pub fn encode(&self, message_type: MessageType) -> Result<u8, EnvelopeError> {
        if let Some(idx) = message_type.known_index()
            && let Some(&wire_id) = self.type_to_wire.get(idx)
        {
            return Ok(wire_id);
        }

        let raw = message_type.to_wire_provisional();
        let mapped = self.wire_to_type[usize::from(raw)];
        if mapped.is_known() {
            return Err(EnvelopeError::AmbiguousUnknownMessageId {
                wire_id: raw,
                mapped_to: mapped,
            });
        }
        Ok(raw)
    }
}
