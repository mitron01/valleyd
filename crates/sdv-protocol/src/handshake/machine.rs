//! Sans-I/O server-side client connection handshake state machine (`M2.5`).
//!
//! Enforces strict Stardew Valley 1.6.15 join ordering:
//! `DiscoveryResponse` → `AvailableFarmhands (9)` → optional `SmapiModContext (255)` →
//! `PlayerIntroduction (2)` → `ServerIntroduction (1)` → `LocationIntroduction (3)` → `Joined`,
//! with deterministic 45-second virtual lobby timeout and `ForceKick (23)` lobby rejection.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::envelope::{MessageType, OutgoingMessage};
use crate::packets::{ForceKick, ForceKickCodec};
use crate::smapi::{SmapiModContext, SmapiModContextCodec};

use super::discovery::{DiscoveryPayload, DiscoveryPayloadCodec};
use super::packets::{
    AvailableFarmhands, AvailableFarmhandsCodec, LocationIntroduction, LocationIntroductionCodec,
    PlayerIntroduction, PlayerIntroductionCodec, ServerIntroduction, ServerIntroductionCodec,
};
use super::{HandshakeCodecs, HandshakeError};

/// Vanilla Stardew Valley client lobby timeout waiting for `AvailableFarmhands (9)` / selection
/// (`45` seconds, deterministic virtual time in milliseconds).
pub const LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS: u64 = 45_000;

/// Single required SMAPI mod constraint for [`SmapiHandshakePolicy::RequireMods`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredMod {
    /// Required SMAPI mod ID (matched case-insensitively).
    pub id: String,
    /// Optional exact normalized version string required (e.g. `"1.2.3"`).
    pub required_version: Option<String>,
}

impl RequiredMod {
    /// Requires any version of the mod identified by `id`.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            required_version: None,
        }
    }

    /// Requires a specific version string of the mod identified by `id`.
    #[must_use]
    pub fn with_version(id: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            required_version: Some(version.into()),
        }
    }
}

/// Server policy governing SMAPI clients during the pre-join lobby handshake.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SmapiHandshakePolicy {
    /// Rejects SMAPI clients sending `SmapiModContext (255)` via `ForceKick (23)`.
    VanillaOnly,
    /// Accepts both vanilla clients and SMAPI clients (default).
    #[default]
    AllowSmapi,
    /// Requires SMAPI with all listed mods; vanilla clients or clients missing required mods are
    /// kicked in the lobby via `ForceKick (23)`.
    RequireMods(Vec<RequiredMod>),
}

/// Configuration for [`ServerHandshakeMachine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHandshakeConfig {
    /// Advertised and expected `Multiplayer.protocolVersion` (e.g. `"1.6.15"`).
    pub protocol_version: String,
    /// Server name advertised in `DiscoveryResponse (137)`.
    pub server_name: String,
    /// Authoritative `source_farmer_id` stamped onto server-originated handshake envelopes
    /// (`AvailableFarmhands (9)`, `ForceKick (23)`, `ServerIntroduction (1)`,
    /// `LocationIntroduction (3)`), matching the virtual system host's `FarmerId` (default `0`).
    pub host_farmer_id: i64,
    /// Lobby inactivity timeout in virtual milliseconds (default `45_000`).
    pub lobby_timeout_ms: u64,
    /// Policy governing SMAPI `ModContext (255)` during lobby handshake.
    pub smapi_policy: SmapiHandshakePolicy,
}

impl ServerHandshakeConfig {
    /// Creates a [`ServerHandshakeConfig`] with default 45s timeout, `host_farmer_id = 0`, and
    /// [`SmapiHandshakePolicy::AllowSmapi`].
    #[must_use]
    pub fn new(protocol_version: impl Into<String>, server_name: impl Into<String>) -> Self {
        Self {
            protocol_version: protocol_version.into(),
            server_name: server_name.into(),
            host_farmer_id: 0,
            lobby_timeout_ms: LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS,
            smapi_policy: SmapiHandshakePolicy::AllowSmapi,
        }
    }

    /// Configures the authoritative virtual host `source_farmer_id` for handshake envelopes.
    #[must_use]
    pub const fn with_host_farmer_id(mut self, host_farmer_id: i64) -> Self {
        self.host_farmer_id = host_farmer_id;
        self
    }

    /// Configures a custom SMAPI handshake policy and returns `self`.
    #[must_use]
    pub fn with_smapi_policy(mut self, policy: SmapiHandshakePolicy) -> Self {
        self.smapi_policy = policy;
        self
    }

    /// Configures a custom lobby timeout (virtual milliseconds) and returns `self`.
    #[must_use]
    pub const fn with_lobby_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.lobby_timeout_ms = timeout_ms;
        self
    }
}

/// Current phase of a single client connection inside [`ServerHandshakeMachine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerHandshakeState {
    /// Transport connected; waiting for the server to transmit `AvailableFarmhands (9)`.
    Connected,
    /// `AvailableFarmhands (9)` sent; waiting for optional `SmapiModContext (255)` and
    /// `PlayerIntroduction (2)`.
    AwaitingSelection {
        /// Virtual timestamp (ms) when `AvailableFarmhands (9)` was sent.
        farmhands_sent_at_ms: u64,
        /// Optional SMAPI context received prior to `PlayerIntroduction (2)`.
        smapi_context: Option<SmapiModContext>,
    },
    /// `PlayerIntroduction (2)` accepted; waiting for server to emit `ServerIntroduction (1)`.
    ReadyForIntroduction {
        /// Farmer ID extracted from `<uniqueMultiplayerID>` (if present).
        farmer_id: Option<i64>,
        /// Farmer display name extracted from `<name>` (if present).
        farmer_name: Option<String>,
        /// Optional SMAPI context from the lobby phase.
        smapi_context: Option<SmapiModContext>,
    },
    /// `ServerIntroduction (1)` sent; streaming one or more `LocationIntroduction (3)` snapshots.
    IntroducingLocations {
        /// Farmer ID extracted from `PlayerIntroduction`.
        farmer_id: Option<i64>,
        /// Farmer display name extracted from `PlayerIntroduction`.
        farmer_name: Option<String>,
        /// Optional SMAPI context from the lobby phase.
        smapi_context: Option<SmapiModContext>,
        /// Number of `LocationIntroduction (3)` packets sent so far.
        locations_sent: usize,
    },
    /// Handshake complete; client has entered the active game world.
    Joined {
        /// Farmer ID extracted from `PlayerIntroduction`.
        farmer_id: Option<i64>,
        /// Farmer display name extracted from `PlayerIntroduction`.
        farmer_name: Option<String>,
        /// Optional SMAPI context from the lobby phase.
        smapi_context: Option<SmapiModContext>,
    },
    /// Client was kicked via `ForceKick (23)`.
    Kicked {
        /// Optional human-readable kick reason.
        reason: Option<String>,
    },
    /// Client exceeded [`ServerHandshakeConfig::lobby_timeout_ms`] before completing selection.
    TimedOut,
}

impl ServerHandshakeState {
    /// Returns a concise diagnostic state name.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Connected => "Connected",
            Self::AwaitingSelection { .. } => "AwaitingSelection",
            Self::ReadyForIntroduction { .. } => "ReadyForIntroduction",
            Self::IntroducingLocations { .. } => "IntroducingLocations",
            Self::Joined { .. } => "Joined",
            Self::Kicked { .. } => "Kicked",
            Self::TimedOut => "TimedOut",
        }
    }
}

/// Outcome returned by [`ServerHandshakeMachine::handle_client_envelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerHandshakeAction {
    /// Client sent a valid `SmapiModContext (255)` accepted by the active policy.
    SmapiContextAccepted(SmapiModContext),
    /// Client selected a farmhand (`PlayerIntroduction (2)`) and passed lobby policy checks.
    PlayerIntroduced {
        /// Farmer ID extracted from `PlayerIntroduction`, if present.
        farmer_id: Option<i64>,
        /// Farmer name extracted from `PlayerIntroduction`, if present.
        farmer_name: Option<String>,
        /// Full decoded [`PlayerIntroduction`] payload.
        introduction: PlayerIntroduction,
        /// Optional SMAPI context received before `PlayerIntroduction`.
        smapi_context: Option<SmapiModContext>,
    },
    /// Policy rejected the client in the lobby; caller must transmit `envelope` (`ForceKick (23)`).
    KickInLobby {
        /// Encoded `ForceKick (23)` envelope to send to the client.
        envelope: OutgoingMessage,
        /// Human-readable rejection reason.
        reason: Option<String>,
    },
}

/// Deterministic Sans-I/O server-side handshake state machine for one connecting Stardew Valley
/// 1.6.15 client.
#[derive(Debug, Clone)]
pub struct ServerHandshakeMachine {
    config: ServerHandshakeConfig,
    codecs: HandshakeCodecs,
    state: ServerHandshakeState,
}

impl ServerHandshakeMachine {
    /// Creates a new handshake machine in [`ServerHandshakeState::Connected`] using default
    /// `PROVISIONAL` 1.6.15 codecs.
    #[must_use]
    pub fn new(config: ServerHandshakeConfig) -> Self {
        Self::with_codecs(config, HandshakeCodecs::new())
    }

    /// Creates a new handshake machine with custom [`HandshakeCodecs`].
    #[must_use]
    pub const fn with_codecs(config: ServerHandshakeConfig, codecs: HandshakeCodecs) -> Self {
        Self {
            config,
            codecs,
            state: ServerHandshakeState::Connected,
        }
    }

    /// Returns the active [`ServerHandshakeState`].
    #[must_use]
    pub const fn state(&self) -> &ServerHandshakeState {
        &self.state
    }

    /// Returns the active [`ServerHandshakeConfig`].
    #[must_use]
    pub const fn config(&self) -> &ServerHandshakeConfig {
        &self.config
    }

    /// Encodes the SDV `DiscoveryResponse (137)` application payload for this server.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError`] if `protocol_version` or `server_name` exceeds discovery limits.
    pub fn build_discovery_response(&self) -> Result<Bytes, HandshakeError> {
        let payload =
            DiscoveryPayload::new(&self.config.protocol_version, &self.config.server_name);
        self.codecs.discovery.encode_discovery(&payload)
    }

    /// Encodes `AvailableFarmhands (9)` and transitions `Connected → AwaitingSelection`.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if not in `Connected`, or encoding errors.
    pub fn send_available_farmhands(
        &mut self,
        now_ms: u64,
        farmhands: &AvailableFarmhands,
    ) -> Result<OutgoingMessage, HandshakeError> {
        if !matches!(self.state, ServerHandshakeState::Connected) {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "send_available_farmhands",
            });
        }
        let envelope = self
            .codecs
            .available_farmhands
            .encode_envelope(self.config.host_farmer_id, farmhands)?;
        self.state = ServerHandshakeState::AwaitingSelection {
            farmhands_sent_at_ms: now_ms,
            smapi_context: None,
        };
        Ok(envelope)
    }

    /// Kicks the client via `ForceKick (23)` (the only valid kick packet before entering the
    /// world) and transitions to [`ServerHandshakeState::Kicked`].
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if already `Kicked`, `TimedOut`, or `Joined`, or
    /// packet encoding errors if `reason` exceeds string limits.
    pub fn kick_in_lobby(
        &mut self,
        reason: Option<String>,
    ) -> Result<OutgoingMessage, HandshakeError> {
        if matches!(
            self.state,
            ServerHandshakeState::Joined { .. }
                | ServerHandshakeState::Kicked { .. }
                | ServerHandshakeState::TimedOut
        ) {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "kick_in_lobby",
            });
        }
        let kick = ForceKick {
            reason: reason.clone(),
        };
        let envelope = self
            .codecs
            .force_kick
            .encode_envelope(self.config.host_farmer_id, &kick)?;
        self.state = ServerHandshakeState::Kicked { reason };
        Ok(envelope)
    }

    /// Advances virtual time (`now_ms`) and returns `true` if the lobby timeout elapsed.
    pub fn tick(&mut self, now_ms: u64) -> bool {
        if let ServerHandshakeState::AwaitingSelection {
            farmhands_sent_at_ms,
            ..
        } = self.state
            && now_ms.saturating_sub(farmhands_sent_at_ms) >= self.config.lobby_timeout_ms
        {
            self.state = ServerHandshakeState::TimedOut;
            return true;
        }
        false
    }

    /// Processes a client-to-server handshake [`OutgoingMessage`] during `AwaitingSelection`.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::UnexpectedPacketInState`] if the packet is invalid in the current
    /// state, or decoding errors if the wire payload is malformed.
    pub fn handle_client_envelope(
        &mut self,
        envelope: &OutgoingMessage,
    ) -> Result<ServerHandshakeAction, HandshakeError> {
        let ServerHandshakeState::AwaitingSelection {
            farmhands_sent_at_ms,
            smapi_context,
        } = &self.state
        else {
            return Err(HandshakeError::UnexpectedPacketInState {
                state: self.state.label(),
                message_type: envelope.message_type,
            });
        };

        let sent_at = *farmhands_sent_at_ms;
        let existing_smapi = smapi_context.clone();

        match envelope.message_type {
            MessageType::SmapiModContext => {
                if existing_smapi.is_some() {
                    return Err(HandshakeError::UnexpectedPacketInState {
                        state: self.state.label(),
                        message_type: envelope.message_type,
                    });
                }
                let ctx = self.codecs.smapi_context.decode_envelope(envelope)?;
                if let Some(reason) = evaluate_smapi_context_policy(
                    &self.config.smapi_policy,
                    &ctx,
                    self.codecs.force_kick.limits().max_string_bytes(),
                ) {
                    let kick_env = self.kick_in_lobby(Some(reason.clone()))?;
                    return Ok(ServerHandshakeAction::KickInLobby {
                        envelope: kick_env,
                        reason: Some(reason),
                    });
                }
                self.state = ServerHandshakeState::AwaitingSelection {
                    farmhands_sent_at_ms: sent_at,
                    smapi_context: Some(ctx.clone()),
                };
                Ok(ServerHandshakeAction::SmapiContextAccepted(ctx))
            }
            MessageType::PlayerIntroduction => {
                if matches!(
                    self.config.smapi_policy,
                    SmapiHandshakePolicy::RequireMods(_)
                ) && existing_smapi.is_none()
                {
                    let reason = truncate_utf8_reason(
                        "SMAPI is required on this server",
                        self.codecs.force_kick.limits().max_string_bytes(),
                    );
                    let kick_env = self.kick_in_lobby(Some(reason.clone()))?;
                    return Ok(ServerHandshakeAction::KickInLobby {
                        envelope: kick_env,
                        reason: Some(reason),
                    });
                }

                let intro = self.codecs.player_introduction.decode_envelope(envelope)?;
                let farmer_id = intro.farmer_id();
                let farmer_name = intro.farmer_name().map(str::to_owned);
                self.state = ServerHandshakeState::ReadyForIntroduction {
                    farmer_id,
                    farmer_name: farmer_name.clone(),
                    smapi_context: existing_smapi.clone(),
                };
                Ok(ServerHandshakeAction::PlayerIntroduced {
                    farmer_id,
                    farmer_name,
                    introduction: intro,
                    smapi_context: existing_smapi,
                })
            }
            other => Err(HandshakeError::UnexpectedPacketInState {
                state: self.state.label(),
                message_type: other,
            }),
        }
    }

    /// Encodes `ServerIntroduction (1)` and transitions `ReadyForIntroduction → IntroducingLocations`.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if not in `ReadyForIntroduction`, or encoding errors.
    pub fn send_server_introduction(
        &mut self,
        intro: &ServerIntroduction,
    ) -> Result<OutgoingMessage, HandshakeError> {
        let ServerHandshakeState::ReadyForIntroduction {
            farmer_id,
            farmer_name,
            smapi_context,
        } = &self.state
        else {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "send_server_introduction",
            });
        };

        let envelope = self
            .codecs
            .server_introduction
            .encode_envelope(self.config.host_farmer_id, intro)?;
        self.state = ServerHandshakeState::IntroducingLocations {
            farmer_id: *farmer_id,
            farmer_name: farmer_name.clone(),
            smapi_context: smapi_context.clone(),
            locations_sent: 0,
        };
        Ok(envelope)
    }

    /// Encodes `LocationIntroduction (3)` during `IntroducingLocations`.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if not in `IntroducingLocations`, or encoding errors.
    pub fn send_location_introduction(
        &mut self,
        location: &LocationIntroduction,
    ) -> Result<OutgoingMessage, HandshakeError> {
        let ServerHandshakeState::IntroducingLocations { locations_sent, .. } = &mut self.state
        else {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "send_location_introduction",
            });
        };

        let envelope = self
            .codecs
            .location_introduction
            .encode_envelope(self.config.host_farmer_id, location)?;
        *locations_sent = locations_sent.saturating_add(1);
        Ok(envelope)
    }

    /// Completes the handshake once at least one `LocationIntroduction (3)` has been sent,
    /// transitioning `IntroducingLocations → Joined`.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidState`] if not in `IntroducingLocations` or zero locations
    /// were sent.
    pub fn complete_join(&mut self) -> Result<(), HandshakeError> {
        let ServerHandshakeState::IntroducingLocations {
            farmer_id,
            farmer_name,
            smapi_context,
            locations_sent,
        } = &self.state
        else {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "complete_join",
            });
        };
        if *locations_sent == 0 {
            return Err(HandshakeError::InvalidState {
                state: self.state.label(),
                operation: "complete_join_without_location",
            });
        }

        self.state = ServerHandshakeState::Joined {
            farmer_id: *farmer_id,
            farmer_name: farmer_name.clone(),
            smapi_context: smapi_context.clone(),
        };
        Ok(())
    }
}

fn evaluate_smapi_context_policy(
    policy: &SmapiHandshakePolicy,
    ctx: &SmapiModContext,
    max_reason_bytes: usize,
) -> Option<String> {
    match policy {
        SmapiHandshakePolicy::VanillaOnly => Some(truncate_utf8_reason(
            "SMAPI clients are not allowed on this vanilla-only server",
            max_reason_bytes,
        )),
        SmapiHandshakePolicy::AllowSmapi => None,
        SmapiHandshakePolicy::RequireMods(required) => {
            if !ctx.is_valid_json() {
                return Some(truncate_utf8_reason(
                    "Invalid SMAPI mod context JSON",
                    max_reason_bytes,
                ));
            }
            let mut missing = Vec::new();
            for req in required {
                let satisfied = ctx.mods.iter().any(|m| {
                    m.id.eq_ignore_ascii_case(&req.id)
                        && req
                            .required_version
                            .as_ref()
                            .is_none_or(|expected| m.version.as_deref() == Some(expected.as_str()))
                });
                if !satisfied {
                    match &req.required_version {
                        Some(expected_ver) => missing.push(format!("{}=={expected_ver}", req.id)),
                        None => missing.push(req.id.clone()),
                    }
                }
            }
            if missing.is_empty() {
                None
            } else {
                let full = format!("Missing required SMAPI mod(s): {}", missing.join(", "));
                Some(truncate_utf8_reason(&full, max_reason_bytes))
            }
        }
    }
}

fn truncate_utf8_reason(reason: &str, max_bytes: usize) -> String {
    if reason.len() <= max_bytes {
        return reason.to_owned();
    }
    if max_bytes == 0 {
        return String::new();
    }
    let suffix = "...";
    if max_bytes <= suffix.len() {
        let mut end = max_bytes;
        while end > 0 && !reason.is_char_boundary(end) {
            end -= 1;
        }
        return reason[..end].to_owned();
    }
    let mut end = max_bytes - suffix.len();
    while end > 0 && !reason.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + suffix.len());
    out.push_str(&reason[..end]);
    out.push_str(suffix);
    out
}
