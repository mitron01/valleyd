//! Deterministic Sans-I/O Stardew Valley 1.6.15 [`MockClient`] (vanilla and SMAPI modes).
//!
//! Designed for offline protocol verification (`M2.5`), full `valleyd-server` integration tests
//! (`M4.3`), and 50–100 virtual bot load testing (`M4.4`) without requiring Steam, GPU, or real
//! timers.
//!
//! ```
//! use sdv_protocol::handshake::{
//!     AvailableFarmhands, LocationIntroduction, Season, ServerHandshakeConfig,
//!     ServerHandshakeMachine, ServerIntroduction,
//! };
//! use sdv_protocol::mock_client::{MockClient, MockClientConfig};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut server = ServerHandshakeMachine::new(ServerHandshakeConfig::new("1.6.15", "Valleyd"));
//! let mut client = MockClient::new(MockClientConfig::vanilla(101, "Иван"));
//!
//! let disc = server.build_discovery_response()?;
//! client.handle_discovery_response(&disc)?;
//! client.on_transport_connected(0)?;
//!
//! let avail = AvailableFarmhands::virtual_lobby_slot(1, Season::Spring, 1, 1, "Join");
//! let avail_env = server.send_available_farmhands(0, &avail)?;
//! let outbound = client.handle_server_envelope(&avail_env)?;
//! for msg in &outbound {
//!     server.handle_client_envelope(msg)?;
//! }
//!
//! let s_env = server.send_server_introduction(&ServerIntroduction::synthetic_virtual_host(
//!     0, "Host", 1, Season::Spring, 1, 600,
//! ))?;
//! let l_env = server.send_location_introduction(&LocationIntroduction::synthetic_location("Farm", false))?;
//! client.handle_server_envelope(&s_env)?;
//! client.handle_server_envelope(&l_env)?;
//! server.complete_join()?;
//! assert!(client.is_in_world());
//! # Ok(())
//! # }
//! ```

use bytes::Bytes;

use crate::TARGET_GAME_VERSION;
use crate::chat::{ChatMessage, ChatMessageCodec, ProvisionalV16ChatCodec};
use crate::envelope::{MessageType, OutgoingMessage};
use crate::handshake::{
    AvailableFarmhandsCodec, DiscoveryPayload, DiscoveryPayloadCodec, HandshakeCodecs,
    HandshakeError, LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS, LocationIntroductionCodec,
    PlayerIntroduction, PlayerIntroductionCodec, ServerIntroduction, ServerIntroductionCodec,
};
use crate::netcode::{NetRootDocument, XmlElement, XmlNode};
use crate::packets::{
    DaySyncCodecs, FacingDirection, ForceKickCodec, LocationDeltaPacket, LocationDeltaPacketCodec,
    LocationMessage, LocationMessageCodec, NewDaySync, NewDaySyncCodec,
    ProvisionalV16LocationDeltaCodec, ProvisionalV16LocationMessageCodec,
    ProvisionalV16ServerToClientsCodec, ProvisionalV16WarpFarmerCodec, READY_CHECK_SLEEP,
    ReadySync, ReadySyncCodec, ReadySyncKind, ServerToClientsMessage, ServerToClientsMessageCodec,
    StartNewDaySync, StartNewDaySyncCodec, WarpFarmer, WarpFarmerCodec,
};
use crate::smapi::{
    ProvisionalV16SmapiMessageCodec, SmapiModContext, SmapiModContextCodec, SmapiModInfo,
    SmapiModMessage, SmapiModMessageCodec,
};

/// Operating mode of [`MockClient`]: pure vanilla 1.6.15 or SMAPI-modded client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockClientMode {
    /// Clean vanilla Stardew Valley 1.6.15 client (never sends `SmapiModContext (255)`).
    Vanilla,
    /// SMAPI client sending `SmapiModContext (255)` before `PlayerIntroduction (2)`.
    Smapi {
        /// Reported SMAPI API version string (e.g. `"4.1.10"`).
        api_version: String,
        /// Installed mods reported in `SmapiModContext (255)`.
        mods: Vec<SmapiModInfo>,
    },
}

/// Configuration for a deterministic [`MockClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockClientConfig {
    /// Client's expected `Multiplayer.protocolVersion` (default `"1.6.15"`).
    pub protocol_version: String,
    /// Desired farmer `UniqueMultiplayerID`.
    pub farmer_id: i64,
    /// Desired farmer display name.
    pub farmer_name: String,
    /// Vanilla or SMAPI mode.
    pub mode: MockClientMode,
    /// Virtual-time timeout (ms) waiting for `AvailableFarmhands (9)` (default `45_000`).
    pub lobby_timeout_ms: u64,
    /// When `true`, automatically replies with a `NewDaySync (14)` client ACK upon receiving
    /// `StartNewDaySync (30)` while `InWorld` (set `false` to simulate AFK/stalled clients).
    pub auto_ack_day_sync: bool,
}

impl MockClientConfig {
    /// Creates a vanilla Stardew Valley 1.6.15 [`MockClientConfig`].
    #[must_use]
    pub fn vanilla(farmer_id: i64, farmer_name: impl Into<String>) -> Self {
        Self {
            protocol_version: TARGET_GAME_VERSION.to_owned(),
            farmer_id,
            farmer_name: farmer_name.into(),
            mode: MockClientMode::Vanilla,
            lobby_timeout_ms: LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS,
            auto_ack_day_sync: false,
        }
    }

    /// Creates a SMAPI Stardew Valley 1.6.15 [`MockClientConfig`].
    #[must_use]
    pub fn smapi(
        farmer_id: i64,
        farmer_name: impl Into<String>,
        api_version: impl Into<String>,
        mods: Vec<SmapiModInfo>,
    ) -> Self {
        Self {
            protocol_version: TARGET_GAME_VERSION.to_owned(),
            farmer_id,
            farmer_name: farmer_name.into(),
            mode: MockClientMode::Smapi {
                api_version: api_version.into(),
                mods,
            },
            lobby_timeout_ms: LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS,
            auto_ack_day_sync: false,
        }
    }

    /// Overrides the client's expected `protocolVersion` string (useful for mismatch tests).
    #[must_use]
    pub fn with_protocol_version(mut self, version: impl Into<String>) -> Self {
        self.protocol_version = version.into();
        self
    }

    /// Overrides the virtual lobby timeout in milliseconds.
    #[must_use]
    pub const fn with_lobby_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.lobby_timeout_ms = timeout_ms;
        self
    }

    /// Enables or disables automatic `NewDaySync (14)` acknowledgement when `StartNewDaySync (30)`
    /// is received while `InWorld`.
    #[must_use]
    pub const fn with_auto_ack_day_sync(mut self, enabled: bool) -> Self {
        self.auto_ack_day_sync = enabled;
        self
    }
}

/// Lifecycle state of [`MockClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockClientState {
    /// Initial state before discovery or transport connect.
    Disconnected,
    /// Valid `DiscoveryResponse (137)` matched the client's `protocolVersion`.
    Discovered {
        /// Server name reported by `DiscoveryResponse`.
        server_name: String,
        /// Matching protocol version reported by `DiscoveryResponse`.
        protocol_version: String,
    },
    /// Server advertised an incompatible `protocolVersion` in `DiscoveryResponse (137)`.
    VersionMismatch {
        /// Client's expected protocol version.
        expected: String,
        /// Server's advertised protocol version.
        actual: String,
    },
    /// Lidgren transport connected; waiting for `AvailableFarmhands (9)` (45s client timer).
    AwaitingAvailableFarmhands {
        /// Virtual timestamp (ms) when transport connected.
        connected_at_ms: u64,
    },
    /// Sent optional `SmapiModContext (255)` + `PlayerIntroduction (2)`; waiting for `ServerIntroduction (1)`.
    AwaitingServerIntroduction {
        /// Selected farmer ID.
        selected_farmer_id: i64,
    },
    /// Received `ServerIntroduction (1)`; waiting for initial `LocationIntroduction (3)`.
    AwaitingLocationIntroduction {
        /// Selected farmer ID.
        farmer_id: i64,
        /// Decoded `ServerIntroduction (1)`.
        server_intro: Box<ServerIntroduction>,
    },
    /// Client has entered the active world.
    InWorld {
        /// Active farmer ID.
        farmer_id: i64,
        /// Current location name.
        current_location: String,
        /// Decoded `ServerIntroduction (1)` received on join.
        server_intro: Box<ServerIntroduction>,
        /// Ordered names of all `LocationIntroduction (3)` snapshots received.
        locations_received: Vec<String>,
    },
    /// Kicked by server via `ForceKick (23)`.
    Kicked {
        /// Optional human-readable kick reason.
        reason: Option<String>,
    },
    /// Timed out waiting for `AvailableFarmhands (9)` past `lobby_timeout_ms`.
    TimedOut,
}

impl MockClientState {
    /// Returns a concise diagnostic label for this state.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Disconnected => "Disconnected",
            Self::Discovered { .. } => "Discovered",
            Self::VersionMismatch { .. } => "VersionMismatch",
            Self::AwaitingAvailableFarmhands { .. } => "AwaitingAvailableFarmhands",
            Self::AwaitingServerIntroduction { .. } => "AwaitingServerIntroduction",
            Self::AwaitingLocationIntroduction { .. } => "AwaitingLocationIntroduction",
            Self::InWorld { .. } => "InWorld",
            Self::Kicked { .. } => "Kicked",
            Self::TimedOut => "TimedOut",
        }
    }
}

/// Deterministic Sans-I/O Stardew Valley 1.6.15 mock client supporting vanilla and SMAPI flows.
#[derive(Debug, Clone)]
pub struct MockClient {
    config: MockClientConfig,
    codecs: HandshakeCodecs,
    chat_codec: ProvisionalV16ChatCodec,
    warp_codec: ProvisionalV16WarpFarmerCodec,
    location_delta_codec: ProvisionalV16LocationDeltaCodec,
    location_msg_codec: ProvisionalV16LocationMessageCodec,
    day_sync_codecs: DaySyncCodecs,
    sys_msg_codec: ProvisionalV16ServerToClientsCodec,
    smapi_msg_codec: ProvisionalV16SmapiMessageCodec,
    state: MockClientState,
    received_chat: Vec<ChatMessage>,
    received_system_messages: Vec<ServerToClientsMessage>,
    received_smapi_messages: Vec<SmapiModMessage>,
    received_ready_sync: Vec<ReadySync>,
    received_start_new_day_sync: Vec<StartNewDaySync>,
    received_new_day_sync: Vec<NewDaySync>,
    delta_packets_received: u64,
}

impl MockClient {
    /// Creates a new [`MockClient`] with default `PROVISIONAL` 1.6.15 codecs.
    #[must_use]
    pub fn new(config: MockClientConfig) -> Self {
        Self::with_codecs(config, HandshakeCodecs::new())
    }

    /// Creates a new [`MockClient`] with custom [`HandshakeCodecs`], propagating
    /// `force_kick.limits()` to post-join chat/warp/system/day-sync codecs and
    /// `smapi_context.limits()` to SMAPI message codecs.
    #[must_use]
    pub fn with_codecs(config: MockClientConfig, codecs: HandshakeCodecs) -> Self {
        let packet_limits = codecs.force_kick.limits();
        let smapi_limits = codecs.smapi_context.limits();
        Self {
            config,
            codecs,
            chat_codec: ProvisionalV16ChatCodec::with_limits(packet_limits),
            warp_codec: ProvisionalV16WarpFarmerCodec::with_limits(packet_limits),
            location_delta_codec: ProvisionalV16LocationDeltaCodec::with_limits(packet_limits),
            location_msg_codec: ProvisionalV16LocationMessageCodec::with_limits(packet_limits),
            day_sync_codecs: DaySyncCodecs::with_limits(packet_limits),
            sys_msg_codec: ProvisionalV16ServerToClientsCodec::with_limits(packet_limits),
            smapi_msg_codec: ProvisionalV16SmapiMessageCodec::with_limits(smapi_limits),
            state: MockClientState::Disconnected,
            received_chat: Vec::new(),
            received_system_messages: Vec::new(),
            received_smapi_messages: Vec::new(),
            received_ready_sync: Vec::new(),
            received_start_new_day_sync: Vec::new(),
            received_new_day_sync: Vec::new(),
            delta_packets_received: 0,
        }
    }

    /// Returns the active [`MockClientState`].
    #[must_use]
    pub const fn state(&self) -> &MockClientState {
        &self.state
    }

    /// Returns the [`MockClientConfig`].
    #[must_use]
    pub const fn config(&self) -> &MockClientConfig {
        &self.config
    }

    /// Returns `true` if the client has completed the handshake and entered the world.
    #[must_use]
    pub const fn is_in_world(&self) -> bool {
        matches!(self.state, MockClientState::InWorld { .. })
    }

    /// Returns all decoded `ChatMessage (10)` packets received while in world.
    #[must_use]
    pub fn received_chat(&self) -> &[ChatMessage] {
        &self.received_chat
    }

    /// Returns all decoded `ServerToClientsMessage (18)` packets received.
    #[must_use]
    pub fn received_system_messages(&self) -> &[ServerToClientsMessage] {
        &self.received_system_messages
    }

    /// Returns all decoded `SmapiModMessage (254)` packets received while in world.
    #[must_use]
    pub fn received_smapi_messages(&self) -> &[SmapiModMessage] {
        &self.received_smapi_messages
    }

    /// Returns all decoded `ReadySync (31)` packets received while in world.
    #[must_use]
    pub fn received_ready_sync(&self) -> &[ReadySync] {
        &self.received_ready_sync
    }

    /// Returns all decoded `StartNewDaySync (30)` packets received while in world.
    #[must_use]
    pub fn received_start_new_day_sync(&self) -> &[StartNewDaySync] {
        &self.received_start_new_day_sync
    }

    /// Returns all decoded `NewDaySync (14)` packets received while in world.
    #[must_use]
    pub fn received_new_day_sync(&self) -> &[NewDaySync] {
        &self.received_new_day_sync
    }

    /// Returns the count of world/farmer/location/team delta envelopes received while in world.
    #[must_use]
    pub const fn delta_packets_received(&self) -> u64 {
        self.delta_packets_received
    }

    /// Processes opaque Lidgren `DiscoveryResponse (137)` payload bytes and verifies
    /// `protocolVersion` compatibility.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::ProtocolVersionMismatch`] if the server's version differs from
    /// [`MockClientConfig::protocol_version`], or decoding/state errors.
    pub fn handle_discovery_response(
        &mut self,
        payload_bytes: &[u8],
    ) -> Result<DiscoveryPayload, HandshakeError> {
        if !matches!(
            self.state,
            MockClientState::Disconnected | MockClientState::Discovered { .. }
        ) {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "handle_discovery_response",
            });
        }

        let payload = self.codecs.discovery.decode_discovery(payload_bytes)?;
        if !payload.matches_protocol_version(&self.config.protocol_version) {
            let expected = self.config.protocol_version.clone();
            let actual = payload.protocol_version;
            self.state = MockClientState::VersionMismatch {
                expected: expected.clone(),
                actual: actual.clone(),
            };
            return Err(HandshakeError::ProtocolVersionMismatch { expected, actual });
        }

        self.state = MockClientState::Discovered {
            server_name: payload.server_name.clone(),
            protocol_version: payload.protocol_version.clone(),
        };
        Ok(payload)
    }

    /// Marks the underlying transport as connected at virtual timestamp `now_ms`, starting the
    /// 45-second lobby timeout waiting for `AvailableFarmhands (9)`.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if the client is already connected, version-mismatched,
    /// kicked, or timed out.
    pub fn on_transport_connected(&mut self, now_ms: u64) -> Result<(), HandshakeError> {
        if !matches!(
            self.state,
            MockClientState::Disconnected | MockClientState::Discovered { .. }
        ) {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "on_transport_connected",
            });
        }
        self.state = MockClientState::AwaitingAvailableFarmhands {
            connected_at_ms: now_ms,
        };
        Ok(())
    }

    /// Advances virtual time (`now_ms`); returns `true` if the client timed out waiting for
    /// `AvailableFarmhands (9)`.
    pub fn tick(&mut self, now_ms: u64) -> bool {
        if let MockClientState::AwaitingAvailableFarmhands { connected_at_ms } = self.state
            && now_ms.saturating_sub(connected_at_ms) >= self.config.lobby_timeout_ms
        {
            self.state = MockClientState::TimedOut;
            return true;
        }
        false
    }

    /// Processes a server-to-client [`OutgoingMessage`] and returns any client-to-server
    /// [`OutgoingMessage`] responses to transmit immediately.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError`] on unexpected packet ordering, empty farmhand slot list, or
    /// malformed wire payload.
    pub fn handle_server_envelope(
        &mut self,
        envelope: &OutgoingMessage,
    ) -> Result<Vec<OutgoingMessage>, HandshakeError> {
        if envelope.message_type == MessageType::ForceKick {
            if matches!(
                self.state,
                MockClientState::Disconnected
                    | MockClientState::Discovered { .. }
                    | MockClientState::VersionMismatch { .. }
                    | MockClientState::Kicked { .. }
                    | MockClientState::TimedOut
            ) {
                return Err(HandshakeError::UnexpectedPacketInState {
                    state: self.state.label(),
                    message_type: envelope.message_type,
                });
            }
            let kick = self.codecs.force_kick.decode_envelope(envelope)?;
            self.state = MockClientState::Kicked {
                reason: kick.reason,
            };
            return Ok(Vec::new());
        }

        if envelope.message_type == MessageType::ServerToClientsMessage
            && !matches!(
                self.state,
                MockClientState::Disconnected
                    | MockClientState::Discovered { .. }
                    | MockClientState::VersionMismatch { .. }
                    | MockClientState::Kicked { .. }
                    | MockClientState::TimedOut
            )
        {
            let sys_msg = self.sys_msg_codec.decode_envelope(envelope)?;
            self.received_system_messages.push(sys_msg);
            return Ok(Vec::new());
        }

        match &self.state {
            MockClientState::AwaitingAvailableFarmhands { .. } => {
                self.handle_available_farmhands(envelope)
            }
            MockClientState::AwaitingServerIntroduction { selected_farmer_id } => {
                let farmer_id = *selected_farmer_id;
                if envelope.message_type != MessageType::ServerIntroduction {
                    return Err(HandshakeError::UnexpectedPacketInState {
                        state: self.state.label(),
                        message_type: envelope.message_type,
                    });
                }
                let intro = self.codecs.server_introduction.decode_envelope(envelope)?;
                self.state = MockClientState::AwaitingLocationIntroduction {
                    farmer_id,
                    server_intro: Box::new(intro),
                };
                Ok(Vec::new())
            }
            MockClientState::AwaitingLocationIntroduction { .. } => {
                self.handle_initial_location_intro(envelope)
            }
            MockClientState::InWorld { .. } => self.handle_in_world_envelope(envelope),
            _ => Err(HandshakeError::UnexpectedPacketInState {
                state: self.state.label(),
                message_type: envelope.message_type,
            }),
        }
    }

    /// Encodes a public `ChatMessage (10)` from this client (automatically enforcing Cyrillic → `Ru`).
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if not `InWorld`, or chat codec errors.
    pub fn build_chat(&self, text: impl Into<String>) -> Result<OutgoingMessage, HandshakeError> {
        let MockClientState::InWorld { farmer_id, .. } = self.state else {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "build_chat",
            });
        };
        let msg = ChatMessage::public(text);
        Ok(self.chat_codec.encode_envelope(farmer_id, &msg)?)
    }

    /// Encodes a `WarpFarmer (5)` transition request from this client (`InWorld` only).
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if not `InWorld`, or packet codec errors.
    pub fn build_warp(
        &self,
        location_name: impl Into<String>,
        tile_x: i32,
        tile_y: i32,
        facing: FacingDirection,
        is_structure: bool,
    ) -> Result<OutgoingMessage, HandshakeError> {
        let MockClientState::InWorld { farmer_id, .. } = self.state else {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "build_warp",
            });
        };
        let warp = WarpFarmer {
            location_name: location_name.into(),
            tile_x,
            tile_y,
            facing,
            is_structure,
        };
        Ok(self.warp_codec.encode_envelope(farmer_id, &warp)?)
    }

    /// Encodes a `FarmerDelta (0)` packet from this client (`InWorld` only).
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if not `InWorld`.
    pub fn build_farmer_delta(
        &self,
        delta_payload: impl Into<Bytes>,
    ) -> Result<OutgoingMessage, HandshakeError> {
        let MockClientState::InWorld { farmer_id, .. } = self.state else {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "build_farmer_delta",
            });
        };
        Ok(OutgoingMessage::new(
            MessageType::FarmerDelta,
            farmer_id,
            delta_payload.into(),
        ))
    }

    /// Encodes a `TeamDelta (13)` packet from this client (`InWorld` only, for negative/anti-tamper
    /// testing).
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if not `InWorld`.
    pub fn build_team_delta(
        &self,
        delta_payload: impl Into<Bytes>,
    ) -> Result<OutgoingMessage, HandshakeError> {
        let MockClientState::InWorld { farmer_id, .. } = self.state else {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "build_team_delta",
            });
        };
        Ok(OutgoingMessage::new(
            MessageType::TeamDelta,
            farmer_id,
            delta_payload.into(),
        ))
    }

    /// Encodes a `WorldDelta (12)` packet from this client (`InWorld` only, for negative/anti-tamper
    /// testing).
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if not `InWorld`.
    pub fn build_world_delta(
        &self,
        delta_payload: impl Into<Bytes>,
    ) -> Result<OutgoingMessage, HandshakeError> {
        let MockClientState::InWorld { farmer_id, .. } = self.state else {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "build_world_delta",
            });
        };
        Ok(OutgoingMessage::new(
            MessageType::WorldDelta,
            farmer_id,
            delta_payload.into(),
        ))
    }

    /// Encodes a `LocationDelta (6)` packet from this client (`InWorld` only).
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if not `InWorld`, or packet codec errors.
    pub fn build_location_delta(
        &self,
        location_name: impl Into<String>,
        is_structure: bool,
        delta_payload: impl Into<Bytes>,
    ) -> Result<OutgoingMessage, HandshakeError> {
        let MockClientState::InWorld { farmer_id, .. } = self.state else {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "build_location_delta",
            });
        };
        let pkt = LocationDeltaPacket::new(location_name, is_structure, delta_payload);
        Ok(self.location_delta_codec.encode_envelope(farmer_id, &pkt)?)
    }

    /// Encodes a structured `LocationMessage (7)` packet from this client (`InWorld` only).
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if not `InWorld`, or packet codec errors.
    pub fn build_location_message(
        &self,
        location_name: impl Into<String>,
        is_structure: bool,
        body: impl Into<Bytes>,
    ) -> Result<OutgoingMessage, HandshakeError> {
        let MockClientState::InWorld { farmer_id, .. } = self.state else {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "build_location_message",
            });
        };
        let msg = LocationMessage::scoped(location_name, is_structure, body);
        Ok(self.location_msg_codec.encode_envelope(farmer_id, &msg)?)
    }

    /// Encodes a raw lossless `LocationMessage (7)` packet from this client (`InWorld` only).
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if not `InWorld`, or packet codec errors.
    pub fn build_raw_location_message(
        &self,
        raw: impl Into<Bytes>,
    ) -> Result<OutgoingMessage, HandshakeError> {
        let MockClientState::InWorld { farmer_id, .. } = self.state else {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "build_raw_location_message",
            });
        };
        let msg = LocationMessage::raw(raw);
        Ok(self.location_msg_codec.encode_envelope(farmer_id, &msg)?)
    }

    /// Encodes a `ReadySync (31)` packet from this client (`InWorld` only).
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if not `InWorld`, or packet codec errors.
    pub fn build_ready_sync(&self, message: &ReadySync) -> Result<OutgoingMessage, HandshakeError> {
        let MockClientState::InWorld { farmer_id, .. } = self.state else {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "build_ready_sync",
            });
        };
        Ok(self
            .day_sync_codecs
            .ready_sync
            .encode_envelope(farmer_id, message)?)
    }

    /// Encodes a `ReadySync (31)` sleep-ready signal (`check_id = "sleep"`, `Ready`) (`InWorld`
    /// only).
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if not `InWorld`, or packet codec errors.
    pub fn build_sleep_ready(&self) -> Result<OutgoingMessage, HandshakeError> {
        self.build_ready_sync(&ReadySync::client_signal(
            READY_CHECK_SLEEP,
            ReadySyncKind::Ready,
        ))
    }

    /// Encodes a `ReadySync (31)` sleep-cancel signal (`check_id = "sleep"`, `Cancel`) (`InWorld`
    /// only).
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if not `InWorld`, or packet codec errors.
    pub fn build_sleep_cancel(&self) -> Result<OutgoingMessage, HandshakeError> {
        self.build_ready_sync(&ReadySync::client_signal(
            READY_CHECK_SLEEP,
            ReadySyncKind::Cancel,
        ))
    }

    /// Encodes a `NewDaySync (14)` client acknowledgement for `day_epoch` (`InWorld` only).
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if not `InWorld`, or packet codec errors.
    pub fn build_new_day_ack(&self, day_epoch: u64) -> Result<OutgoingMessage, HandshakeError> {
        let MockClientState::InWorld { farmer_id, .. } = self.state else {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "build_new_day_ack",
            });
        };
        let ack = NewDaySync::client_ack(day_epoch);
        Ok(self
            .day_sync_codecs
            .new_day_sync
            .encode_envelope(farmer_id, &ack)?)
    }

    /// Encodes a `StartNewDaySync (30)` packet from this client (`InWorld` only, for negative/guard
    /// testing).
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if not `InWorld`, or packet codec errors.
    pub fn build_start_new_day_sync(
        &self,
        message: &StartNewDaySync,
    ) -> Result<OutgoingMessage, HandshakeError> {
        let MockClientState::InWorld { farmer_id, .. } = self.state else {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "build_start_new_day_sync",
            });
        };
        Ok(self
            .day_sync_codecs
            .start_new_day_sync
            .encode_envelope(farmer_id, message)?)
    }

    /// Encodes a broadcast `SmapiModMessage (254)` from this client (SMAPI mode + `InWorld` only).
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if not `InWorld` or not running in SMAPI mode, or
    /// packet codec errors.
    pub fn build_smapi_message(
        &self,
        from_mod_id: impl Into<String>,
        message_type: impl Into<String>,
        data: Bytes,
    ) -> Result<OutgoingMessage, HandshakeError> {
        let MockClientState::InWorld { farmer_id, .. } = self.state else {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "build_smapi_message",
            });
        };
        if !matches!(self.config.mode, MockClientMode::Smapi { .. }) {
            return Err(HandshakeError::InvalidState {
                state: "VanillaMode",
                operation: "build_smapi_message",
            });
        }
        let msg = SmapiModMessage::broadcast(from_mod_id, message_type, data);
        Ok(self.smapi_msg_codec.encode_envelope(farmer_id, &msg)?)
    }

    fn handle_available_farmhands(
        &mut self,
        envelope: &OutgoingMessage,
    ) -> Result<Vec<OutgoingMessage>, HandshakeError> {
        if envelope.message_type != MessageType::AvailableFarmhands {
            return Err(HandshakeError::UnexpectedPacketInState {
                state: self.state.label(),
                message_type: envelope.message_type,
            });
        }
        let avail = self.codecs.available_farmhands.decode_envelope(envelope)?;
        let Some(first_slot) = avail.farmhands.first() else {
            return Err(HandshakeError::NoAvailableFarmhandSlots);
        };

        let customized =
            customize_farmer_slot(first_slot, self.config.farmer_id, &self.config.farmer_name);
        let mut outbound = Vec::with_capacity(2);

        if let MockClientMode::Smapi { api_version, mods } = &self.config.mode {
            let ctx = SmapiModContext::from_mods(
                Some(self.config.protocol_version.clone()),
                Some(api_version.clone()),
                mods.clone(),
            )
            .map_err(|err| HandshakeError::SmapiJsonSerialization(err.to_string()))?;
            outbound.push(
                self.codecs
                    .smapi_context
                    .encode_envelope(self.config.farmer_id, &ctx)?,
            );
        }

        let intro = PlayerIntroduction::new(customized);
        outbound.push(
            self.codecs
                .player_introduction
                .encode_envelope(self.config.farmer_id, &intro)?,
        );

        self.state = MockClientState::AwaitingServerIntroduction {
            selected_farmer_id: self.config.farmer_id,
        };
        Ok(outbound)
    }

    fn handle_initial_location_intro(
        &mut self,
        envelope: &OutgoingMessage,
    ) -> Result<Vec<OutgoingMessage>, HandshakeError> {
        if envelope.message_type != MessageType::LocationIntroduction {
            return Err(HandshakeError::UnexpectedPacketInState {
                state: self.state.label(),
                message_type: envelope.message_type,
            });
        }
        let loc = self
            .codecs
            .location_introduction
            .decode_envelope(envelope)?;
        let prev = std::mem::replace(&mut self.state, MockClientState::Disconnected);
        if let MockClientState::AwaitingLocationIntroduction {
            farmer_id,
            server_intro,
        } = prev
        {
            let name = loc.location_name;
            self.state = MockClientState::InWorld {
                farmer_id,
                current_location: name.clone(),
                server_intro,
                locations_received: vec![name],
            };
        }
        Ok(Vec::new())
    }

    fn handle_in_world_envelope(
        &mut self,
        envelope: &OutgoingMessage,
    ) -> Result<Vec<OutgoingMessage>, HandshakeError> {
        match envelope.message_type {
            MessageType::LocationIntroduction => {
                let loc = self
                    .codecs
                    .location_introduction
                    .decode_envelope(envelope)?;
                if let MockClientState::InWorld {
                    locations_received, ..
                } = &mut self.state
                {
                    locations_received.push(loc.location_name);
                }
            }
            MessageType::ChatMessage => {
                let msg = self.chat_codec.decode_envelope(envelope)?;
                self.received_chat.push(msg);
            }
            MessageType::WarpFarmer => {
                let warp = self.warp_codec.decode_envelope(envelope)?;
                if let MockClientState::InWorld {
                    farmer_id,
                    current_location,
                    ..
                } = &mut self.state
                {
                    if envelope.source_farmer_id == *farmer_id {
                        *current_location = warp.location_name;
                    } else {
                        self.delta_packets_received = self.delta_packets_received.saturating_add(1);
                    }
                }
            }
            MessageType::SmapiModMessage => {
                if matches!(self.config.mode, MockClientMode::Smapi { .. }) {
                    let msg = self.smapi_msg_codec.decode_envelope(envelope)?;
                    self.received_smapi_messages.push(msg);
                }
            }
            MessageType::ReadySync => {
                let msg = self.day_sync_codecs.ready_sync.decode_envelope(envelope)?;
                self.received_ready_sync.push(msg);
            }
            MessageType::StartNewDaySync => {
                let msg = self
                    .day_sync_codecs
                    .start_new_day_sync
                    .decode_envelope(envelope)?;
                let day_epoch = msg.day_epoch;
                self.received_start_new_day_sync.push(msg);
                if self.config.auto_ack_day_sync
                    && let MockClientState::InWorld { farmer_id, .. } = self.state
                {
                    let ack = NewDaySync::client_ack(day_epoch);
                    let ack_env = self
                        .day_sync_codecs
                        .new_day_sync
                        .encode_envelope(farmer_id, &ack)?;
                    return Ok(vec![ack_env]);
                }
            }
            MessageType::NewDaySync => {
                let msg = self
                    .day_sync_codecs
                    .new_day_sync
                    .decode_envelope(envelope)?;
                self.received_new_day_sync.push(msg);
            }
            MessageType::FarmerDelta
            | MessageType::LocationDelta
            | MessageType::WorldDelta
            | MessageType::TeamDelta
            | MessageType::LocationMessage
            | MessageType::ForceEvent
            | MessageType::Unknown(_) => {
                self.delta_packets_received = self.delta_packets_received.saturating_add(1);
            }
            other => {
                return Err(HandshakeError::UnexpectedPacketInState {
                    state: self.state.label(),
                    message_type: other,
                });
            }
        }
        Ok(Vec::new())
    }
}

fn customize_farmer_slot(
    slot: &NetRootDocument,
    farmer_id: i64,
    farmer_name: &str,
) -> NetRootDocument {
    let mut customized = slot.clone();
    set_or_replace_text_child(&mut customized.root, "name", farmer_name);
    set_or_replace_text_child(
        &mut customized.root,
        "uniqueMultiplayerID",
        &farmer_id.to_string(),
    );
    customized
}

fn set_or_replace_text_child(parent: &mut XmlElement, tag: &str, value: &str) {
    for node in &mut parent.children {
        if let XmlNode::Element(elem) = node
            && elem.name == tag
        {
            elem.children.clear();
            if !value.is_empty() {
                elem.children.push(XmlNode::Text(value.to_owned()));
            }
            return;
        }
    }
    parent
        .children
        .push(XmlNode::Element(XmlElement::new(tag).with_text(value)));
}
