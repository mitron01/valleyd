//! Stardew Valley 1.6.15 `DiscoveryResponse` payload, join handshake packet codecs
//! (`AvailableFarmhands`, `PlayerIntroduction`, `ServerIntroduction`, `LocationIntroduction`),
//! and Sans-I/O [`ServerHandshakeMachine`].
//!
//! Provisional (Stardew Valley 1.6.15): wire formats of `DiscoveryResponse` and join packets are
//! `PROVISIONAL` / `PENDING_CAPTURE` and isolated behind per-packet `*Codec` traits; requires live
//! verification Gate L1.
//!
//! ```
//! use sdv_protocol::handshake::{
//!     AvailableFarmhands, DiscoveryPayload, DiscoveryPayloadCodec, ProvisionalV16DiscoveryCodec,
//!     Season, ServerHandshakeConfig, ServerHandshakeMachine,
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut server = ServerHandshakeMachine::new(ServerHandshakeConfig::new("1.6.15", "Valleyd"));
//! let discovery_bytes = server.build_discovery_response()?;
//! let parsed = ProvisionalV16DiscoveryCodec::new().decode_discovery(&discovery_bytes)?;
//! assert_eq!(parsed, DiscoveryPayload::new("1.6.15", "Valleyd"));
//!
//! let avail = AvailableFarmhands::virtual_lobby_slot(1, Season::Spring, 1, 1001, "Join");
//! let env = server.send_available_farmhands(0, &avail)?;
//! assert!(!env.payload.is_empty());
//! # Ok(())
//! # }
//! ```

mod discovery;
mod machine;
mod packets;

use thiserror::Error;

use crate::binary::{BinaryError, BinaryLimits};
use crate::envelope::MessageType;
use crate::netcode::{NetRootWireFraming, NetcodeError, ProvisionalV16NetRootCodec, XmlLimits};
use crate::packets::{PacketError, PacketLimits, ProvisionalV16ForceKickCodec};
use crate::smapi::ProvisionalV16SmapiContextCodec;

pub use self::discovery::{
    DEFAULT_MAX_DISCOVERY_PAYLOAD_BYTES, DEFAULT_MAX_DISCOVERY_PROTOCOL_BYTES,
    DEFAULT_MAX_DISCOVERY_SERVER_NAME_BYTES, DiscoveryLimits, DiscoveryPayload,
    DiscoveryPayloadCodec, ProvisionalV16DiscoveryCodec,
};
pub use self::machine::{
    LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS, RequiredMod, ServerHandshakeAction,
    ServerHandshakeConfig, ServerHandshakeMachine, ServerHandshakeState, SmapiHandshakePolicy,
};
pub use self::packets::{
    AvailableFarmhands, AvailableFarmhandsCodec, DEFAULT_MAX_FARMHAND_SLOTS, LocationIntroduction,
    LocationIntroductionCodec, PlayerIntroduction, PlayerIntroductionCodec,
    ProvisionalV16AvailableFarmhandsCodec, ProvisionalV16LocationIntroductionCodec,
    ProvisionalV16PlayerIntroductionCodec, ProvisionalV16ServerIntroductionCodec, Season,
    ServerIntroduction, ServerIntroductionCodec,
};

/// Default maximum UTF-8 byte length for location names inside `LocationIntroduction (3)` (`4 KiB`).
pub const DEFAULT_MAX_HANDSHAKE_STRING_BYTES: usize = 4 * 1024;

/// Hard anti-OOM limits enforced across handshake packet codecs (`9`, `2`, `1`, `3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeLimits {
    max_farmhand_slots: usize,
    max_string_bytes: usize,
    xml_limits: XmlLimits,
}

impl Default for HandshakeLimits {
    fn default() -> Self {
        Self {
            max_farmhand_slots: DEFAULT_MAX_FARMHAND_SLOTS,
            max_string_bytes: DEFAULT_MAX_HANDSHAKE_STRING_BYTES,
            xml_limits: XmlLimits::default(),
        }
    }
}

impl HandshakeLimits {
    /// Returns a copy with an updated maximum farmhand slot count in [`AvailableFarmhands`].
    #[must_use]
    pub const fn with_max_farmhand_slots(mut self, max: usize) -> Self {
        self.max_farmhand_slots = max;
        self
    }

    /// Returns a copy with an updated maximum UTF-8 string length (e.g. location name).
    #[must_use]
    pub const fn with_max_string_bytes(mut self, max: usize) -> Self {
        self.max_string_bytes = max;
        self
    }

    /// Returns a copy with updated [`XmlLimits`] for nested `NetRoot` payloads.
    #[must_use]
    pub const fn with_xml_limits(mut self, limits: XmlLimits) -> Self {
        self.xml_limits = limits;
        self
    }

    /// Maximum permitted farmhand slots in [`AvailableFarmhands`].
    #[must_use]
    pub const fn max_farmhand_slots(&self) -> usize {
        self.max_farmhand_slots
    }

    /// Maximum permitted UTF-8 string byte length in handshake headers.
    #[must_use]
    pub const fn max_string_bytes(&self) -> usize {
        self.max_string_bytes
    }

    /// Active [`XmlLimits`] for embedded `NetRoot` documents.
    #[must_use]
    pub const fn xml_limits(&self) -> XmlLimits {
        self.xml_limits
    }

    pub(crate) fn to_binary_limits(self) -> BinaryLimits {
        let xml_max = self.xml_limits.max_xml_bytes();
        BinaryLimits::default()
            .with_max_string_bytes(self.max_string_bytes.max(xml_max))
            .with_max_skippable_bytes(xml_max)
            .with_max_bytes_slice(xml_max)
    }
}

/// Bundle of provisional Stardew Valley 1.6.15 codecs used by [`ServerHandshakeMachine`] and
/// [`crate::mock_client::MockClient`].
///
/// Provisional (Stardew Valley 1.6.15): centralizes codec configuration so `Gate L1` wire updates
/// can be injected at one composition boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeCodecs {
    /// Codec for Lidgren `DiscoveryResponse (137)` SDV payload.
    pub discovery: ProvisionalV16DiscoveryCodec,
    /// Codec for `AvailableFarmhands (9)`.
    pub available_farmhands: ProvisionalV16AvailableFarmhandsCodec<ProvisionalV16NetRootCodec>,
    /// Codec for `PlayerIntroduction (2)`.
    pub player_introduction: ProvisionalV16PlayerIntroductionCodec<ProvisionalV16NetRootCodec>,
    /// Codec for `ServerIntroduction (1)`.
    pub server_introduction: ProvisionalV16ServerIntroductionCodec<ProvisionalV16NetRootCodec>,
    /// Codec for `LocationIntroduction (3)`.
    pub location_introduction: ProvisionalV16LocationIntroductionCodec<ProvisionalV16NetRootCodec>,
    /// Codec for `ForceKick (23)`.
    pub force_kick: ProvisionalV16ForceKickCodec,
    /// Codec for `SmapiModContext (255)`.
    pub smapi_context: ProvisionalV16SmapiContextCodec,
}

impl Default for HandshakeCodecs {
    fn default() -> Self {
        Self::new()
    }
}

impl HandshakeCodecs {
    /// Creates the default `PROVISIONAL` 1.6.15 handshake codec bundle.
    #[must_use]
    pub fn new() -> Self {
        Self {
            discovery: ProvisionalV16DiscoveryCodec::new(),
            available_farmhands: ProvisionalV16AvailableFarmhandsCodec::new(),
            player_introduction: ProvisionalV16PlayerIntroductionCodec::new(),
            server_introduction: ProvisionalV16ServerIntroductionCodec::new(),
            location_introduction: ProvisionalV16LocationIntroductionCodec::new(),
            force_kick: ProvisionalV16ForceKickCodec::new(),
            smapi_context: ProvisionalV16SmapiContextCodec::new(),
        }
    }

    /// Creates a bundle applying custom [`DiscoveryLimits`], [`HandshakeLimits`], and
    /// [`PacketLimits`] with default [`NetRootWireFraming::SkippableUtf8`].
    #[must_use]
    pub fn with_limits(
        discovery_limits: DiscoveryLimits,
        handshake_limits: HandshakeLimits,
        packet_limits: PacketLimits,
    ) -> Self {
        Self::with_config(
            discovery_limits,
            handshake_limits,
            packet_limits,
            NetRootWireFraming::SkippableUtf8,
        )
    }

    /// Creates a bundle with custom limits and an explicit [`NetRootWireFraming`] strategy
    /// applied uniformly across all handshake `NetRoot` codecs (`9`, `2`, `1`, `3`).
    #[must_use]
    pub fn with_config(
        discovery_limits: DiscoveryLimits,
        handshake_limits: HandshakeLimits,
        packet_limits: PacketLimits,
        root_framing: NetRootWireFraming,
    ) -> Self {
        let root_codec =
            ProvisionalV16NetRootCodec::with_config(root_framing, handshake_limits.xml_limits());
        Self {
            discovery: ProvisionalV16DiscoveryCodec::with_limits(discovery_limits),
            available_farmhands: ProvisionalV16AvailableFarmhandsCodec::with_root_codec(
                root_codec,
                handshake_limits,
            ),
            player_introduction: ProvisionalV16PlayerIntroductionCodec::with_root_codec(
                root_codec,
                handshake_limits,
            ),
            server_introduction: ProvisionalV16ServerIntroductionCodec::with_root_codec(
                root_codec,
                handshake_limits,
            ),
            location_introduction: ProvisionalV16LocationIntroductionCodec::with_root_codec(
                root_codec,
                handshake_limits,
            ),
            force_kick: ProvisionalV16ForceKickCodec::with_limits(packet_limits),
            smapi_context: ProvisionalV16SmapiContextCodec::with_limits(packet_limits),
        }
    }
}

/// Errors produced by discovery/handshake codecs, [`ServerHandshakeMachine`], or
/// [`crate::mock_client::MockClient`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HandshakeError {
    /// Underlying `.NET` binary read/write failure.
    #[error(transparent)]
    Binary(#[from] BinaryError),

    /// Underlying `NetRoot` XML or `Netcode` codec error.
    #[error(transparent)]
    Netcode(#[from] NetcodeError),

    /// Underlying core packet codec error (`ForceKick`, `ChatMessage`, `SMAPI`, etc.).
    #[error(transparent)]
    Packet(#[from] PacketError),

    /// Total encoded or received `DiscoveryResponse` payload exceeded [`DiscoveryLimits::max_payload_bytes`].
    #[error("SDV DiscoveryResponse payload length {len} exceeds maximum {max} bytes")]
    DiscoveryPayloadTooLarge {
        /// Actual byte length.
        len: usize,
        /// Maximum permitted byte length.
        max: usize,
    },

    /// `AvailableFarmhands (9)` slot count exceeded [`HandshakeLimits::max_farmhand_slots`] or `u8::MAX`.
    #[error("AvailableFarmhands slot count {count} exceeds maximum {max}")]
    TooManyFarmhandSlots {
        /// Actual or declared slot count.
        count: usize,
        /// Maximum permitted slot count.
        max: usize,
    },

    /// Envelope carried a different [`MessageType`] than expected by a handshake codec.
    #[error("unexpected handshake message type: expected {expected}, got {actual}")]
    UnexpectedMessageType {
        /// Expected message type.
        expected: MessageType,
        /// Actual envelope message type.
        actual: MessageType,
    },

    /// Client and server `protocolVersion` strings did not match during `DiscoveryResponse`.
    #[error("protocol version mismatch: expected `{expected}`, server reported `{actual}`")]
    ProtocolVersionMismatch {
        /// Client's expected protocol version (e.g. `"1.6.15"`).
        expected: String,
        /// Server's advertised protocol version.
        actual: String,
    },

    /// Server offered zero farmhand slots in `AvailableFarmhands (9)`.
    #[error("server offered zero available farmhand slots")]
    NoAvailableFarmhandSlots,

    /// Received a packet that is not valid for the current handshake state.
    #[error("unexpected message {message_type} in handshake state `{state}`")]
    UnexpectedPacketInState {
        /// Diagnostic name of the active state.
        state: &'static str,
        /// Message type received out of order.
        message_type: MessageType,
    },

    /// Attempted a state-machine API call that is invalid for the current state.
    #[error("invalid handshake operation `{operation}` in state `{state}`")]
    InvalidState {
        /// Diagnostic name of the active state.
        state: &'static str,
        /// Operation attempted by the caller.
        operation: &'static str,
    },

    /// Failed serializing synthetic SMAPI `ModContext` JSON in `MockClient`.
    #[error("failed serializing SMAPI ModContext JSON: {0}")]
    SmapiJsonSerialization(String),
}
