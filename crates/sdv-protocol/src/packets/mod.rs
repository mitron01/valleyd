//! Common packet codec errors, anti-OOM limits, and core Stardew Valley 1.6.15 packets
//! (`ForceKick`, `ServerToClientsMessage`, `WarpFarmer`, `LocationDelta`, `LocationMessage`,
//! `StartNewDaySync`, `ReadySync`, `NewDaySync`).
//!
//! Provisional (Stardew Valley 1.6.15): individual packet wire layouts are `PROVISIONAL` or
//! `PENDING_CAPTURE` and isolated behind per-packet `*Codec` traits so live verification
//! (`Gate L1`) updates require editing only the corresponding adapter.

mod day_sync;
mod system;
mod world;

use thiserror::Error;

use crate::binary::{BinaryError, BinaryLimits};
use crate::envelope::MessageType;

pub use self::day_sync::{
    DaySyncCodecs, NewDaySync, NewDaySyncCodec, ProvisionalV16NewDaySyncCodec,
    ProvisionalV16ReadySyncCodec, ProvisionalV16StartNewDaySyncCodec, READY_CHECK_NEW_DAY,
    READY_CHECK_PASS_OUT, READY_CHECK_SAVE, READY_CHECK_SLEEP, ReadySync, ReadySyncCodec,
    ReadySyncKind, StartNewDaySync, StartNewDaySyncCodec,
};
pub use self::system::{
    ForceKick, ForceKickCodec, ProvisionalV16ForceKickCodec, ProvisionalV16ServerToClientsCodec,
    ServerToClientsMessage, ServerToClientsMessageCodec,
};
pub use self::world::{
    FacingDirection, LocationDeltaPacket, LocationDeltaPacketCodec, LocationMessage,
    LocationMessageCodec, LocationMessagePayload, ProvisionalV16LocationDeltaCodec,
    ProvisionalV16LocationMessageCodec, ProvisionalV16WarpFarmerCodec, WarpFarmer, WarpFarmerCodec,
};

/// Default maximum UTF-8 byte length for a single `ChatMessage` (`4 KiB`).
pub const DEFAULT_MAX_CHAT_BYTES: usize = 4 * 1024;

/// Default maximum UTF-8 byte length for general packet strings (location names, kick reasons,
/// localization keys, mod IDs — `4 KiB`).
pub const DEFAULT_MAX_PACKET_STRING_BYTES: usize = 4 * 1024;

/// Default maximum substitution arguments in [`ServerToClientsMessage`].
pub const DEFAULT_MAX_MESSAGE_ARGS: usize = 32;

/// Default maximum payload byte length for [`LocationMessage`] (`Scoped.body` and `Raw`, `256 KiB`).
pub const DEFAULT_MAX_RAW_LOCATION_PAYLOAD_BYTES: usize = 256 * 1024;

/// Default maximum UTF-8 JSON byte length for SMAPI `ModContext (255)` (`256 KiB`).
pub const DEFAULT_MAX_SMAPI_CONTEXT_BYTES: usize = 256 * 1024;

/// Default maximum number of mod entries retained from SMAPI `ModContext (255)`.
pub const DEFAULT_MAX_SMAPI_MODS: usize = 1024;

/// Default maximum payload byte length for SMAPI `ModMessage (254)` (`256 KiB`).
pub const DEFAULT_MAX_SMAPI_MESSAGE_BYTES: usize = 256 * 1024;

/// Default maximum target mod IDs or player IDs in SMAPI `ModMessage (254)`.
pub const DEFAULT_MAX_SMAPI_TARGETS: usize = 256;

/// Hard anti-OOM limits enforced across all application packet codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketLimits {
    max_chat_bytes: usize,
    max_string_bytes: usize,
    max_message_args: usize,
    max_raw_payload_bytes: usize,
    max_smapi_context_bytes: usize,
    max_smapi_mods: usize,
    max_smapi_message_bytes: usize,
    max_smapi_targets: usize,
}

impl Default for PacketLimits {
    fn default() -> Self {
        Self {
            max_chat_bytes: DEFAULT_MAX_CHAT_BYTES,
            max_string_bytes: DEFAULT_MAX_PACKET_STRING_BYTES,
            max_message_args: DEFAULT_MAX_MESSAGE_ARGS,
            max_raw_payload_bytes: DEFAULT_MAX_RAW_LOCATION_PAYLOAD_BYTES,
            max_smapi_context_bytes: DEFAULT_MAX_SMAPI_CONTEXT_BYTES,
            max_smapi_mods: DEFAULT_MAX_SMAPI_MODS,
            max_smapi_message_bytes: DEFAULT_MAX_SMAPI_MESSAGE_BYTES,
            max_smapi_targets: DEFAULT_MAX_SMAPI_TARGETS,
        }
    }
}

impl PacketLimits {
    /// Returns a copy with an updated maximum UTF-8 byte length for chat messages.
    #[must_use]
    pub const fn with_max_chat_bytes(mut self, max: usize) -> Self {
        self.max_chat_bytes = max;
        self
    }

    /// Returns a copy with an updated maximum UTF-8 byte length for general packet strings.
    #[must_use]
    pub const fn with_max_string_bytes(mut self, max: usize) -> Self {
        self.max_string_bytes = max;
        self
    }

    /// Returns a copy with an updated maximum argument count in [`ServerToClientsMessage`].
    #[must_use]
    pub const fn with_max_message_args(mut self, max: usize) -> Self {
        self.max_message_args = max;
        self
    }

    /// Returns a copy with an updated maximum payload byte length for [`LocationMessage`].
    #[must_use]
    pub const fn with_max_raw_payload_bytes(mut self, max: usize) -> Self {
        self.max_raw_payload_bytes = max;
        self
    }

    /// Returns a copy with an updated maximum JSON byte length for SMAPI `ModContext (255)`.
    #[must_use]
    pub const fn with_max_smapi_context_bytes(mut self, max: usize) -> Self {
        self.max_smapi_context_bytes = max;
        self
    }

    /// Returns a copy with an updated maximum parsed mod count in SMAPI `ModContext (255)`.
    #[must_use]
    pub const fn with_max_smapi_mods(mut self, max: usize) -> Self {
        self.max_smapi_mods = max;
        self
    }

    /// Returns a copy with an updated maximum data byte length for SMAPI `ModMessage (254)`.
    #[must_use]
    pub const fn with_max_smapi_message_bytes(mut self, max: usize) -> Self {
        self.max_smapi_message_bytes = max;
        self
    }

    /// Returns a copy with an updated maximum target mod/player count in SMAPI `ModMessage (254)`.
    #[must_use]
    pub const fn with_max_smapi_targets(mut self, max: usize) -> Self {
        self.max_smapi_targets = max;
        self
    }

    /// Maximum UTF-8 byte length for chat messages.
    #[must_use]
    pub const fn max_chat_bytes(&self) -> usize {
        self.max_chat_bytes
    }

    /// Maximum UTF-8 byte length for general packet strings.
    #[must_use]
    pub const fn max_string_bytes(&self) -> usize {
        self.max_string_bytes
    }

    /// Maximum argument count in [`ServerToClientsMessage`].
    #[must_use]
    pub const fn max_message_args(&self) -> usize {
        self.max_message_args
    }

    /// Maximum payload byte length for [`LocationMessage`].
    #[must_use]
    pub const fn max_raw_payload_bytes(&self) -> usize {
        self.max_raw_payload_bytes
    }

    /// Maximum UTF-8 JSON byte length for SMAPI `ModContext (255)`.
    #[must_use]
    pub const fn max_smapi_context_bytes(&self) -> usize {
        self.max_smapi_context_bytes
    }

    /// Maximum parsed mod entries retained from SMAPI `ModContext (255)`.
    #[must_use]
    pub const fn max_smapi_mods(&self) -> usize {
        self.max_smapi_mods
    }

    /// Maximum payload data byte length for SMAPI `ModMessage (254)`.
    #[must_use]
    pub const fn max_smapi_message_bytes(&self) -> usize {
        self.max_smapi_message_bytes
    }

    /// Maximum target mod IDs or player IDs in SMAPI `ModMessage (254)`.
    #[must_use]
    pub const fn max_smapi_targets(&self) -> usize {
        self.max_smapi_targets
    }

    pub(crate) fn binary_limits_for_strings(&self, max_string_bytes: usize) -> BinaryLimits {
        BinaryLimits::default()
            .with_max_string_bytes(max_string_bytes)
            .with_max_skippable_bytes(self.max_raw_payload_bytes)
    }

    pub(crate) fn binary_limits_for_smapi_message(&self) -> BinaryLimits {
        BinaryLimits::default()
            .with_max_string_bytes(self.max_string_bytes)
            .with_max_skippable_bytes(self.max_smapi_message_bytes)
    }
}

pub(crate) fn cap_binary_limits(a: BinaryLimits, b: BinaryLimits) -> BinaryLimits {
    BinaryLimits::default()
        .with_max_string_bytes(a.max_string_bytes().min(b.max_string_bytes()))
        .with_max_skippable_bytes(a.max_skippable_bytes().min(b.max_skippable_bytes()))
        .with_max_bytes_slice(a.max_bytes_slice().min(b.max_bytes_slice()))
        .with_max_bit_array_bytes(a.max_bit_array_bytes().min(b.max_bit_array_bytes()))
}

/// Errors produced when encoding or decoding application-layer Stardew Valley / SMAPI packets.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PacketError {
    /// Underlying `.NET` binary primitive read/write error.
    #[error(transparent)]
    Binary(#[from] BinaryError),

    /// Envelope carried a different [`MessageType`] than expected by the codec.
    #[error("unexpected message type: expected {expected}, got {actual}")]
    UnexpectedMessageType {
        /// Message type required by this codec.
        expected: MessageType,
        /// Actual message type present on the envelope.
        actual: MessageType,
    },

    /// List/collection length in a packet exceeded the configured safety bound.
    #[error("{kind} count {len} exceeds maximum {max}")]
    CollectionTooLarge {
        /// Diagnostic label of the bounded collection.
        kind: &'static str,
        /// Actual or declared item count.
        len: usize,
        /// Maximum permitted item count.
        max: usize,
    },

    /// Opaque packet payload exceeded the configured safety bound.
    #[error("packet payload length {len} exceeds maximum {max}")]
    PayloadTooLarge {
        /// Actual payload byte length.
        len: usize,
        /// Maximum permitted payload byte length.
        max: usize,
    },
}
