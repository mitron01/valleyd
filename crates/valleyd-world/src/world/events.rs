//! Domain events, outbound Sans-I/O actions, and rejection reason types emitted by [`super::World`].

use sdv_protocol::chat::LanguageCode;
use sdv_protocol::envelope::{MessageType, OutgoingMessage};
use sdv_protocol::packets::FacingDirection;
use serde::{Deserialize, Serialize};

use crate::clock::{DayRollover, WorldDate};
use crate::day_sync::{DayTransitionCompletion, DayTransitionTrigger};
use crate::location::InstanceDestroyReason;
use crate::player::LobbyTimeoutPhase;
use crate::types::{FarmerId, LocationId, SessionId};
use crate::validation::DeltaRejectReason;

/// Reason why a client-initiated `WarpFarmer (5)` request was rejected by [`super::World`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WarpRejectReason {
    /// Target `location_name` failed [`LocationId`] syntax or byte-length validation.
    InvalidLocationName,
    /// Target matched the virtual system host's hidden `service_location`.
    ReservedHostLocation,
    /// Target location does not exist or was already destroyed.
    UnknownLocation,
    /// Requested destination tile coordinates fell outside configured map pixel bounds.
    CoordinatesOutOfBounds,
    /// Requested facing direction was outside valid cardinal discriminants (`0..=3`).
    InvalidFacing,
    /// Client attempted a same-location `WarpFarmer (5)` teleport while disallowed by validation
    /// config (anti-speed-bypass guardrail).
    SameLocationWarpDisallowed,
    /// Client sent another `WarpFarmer (5)` before `min_client_warp_interval_ms` elapsed.
    WarpCooldownActive,
    /// Client attempted to warp while a day-transition barrier is active.
    DayTransitionInProgress,
    /// Rejected by an external [`crate::DeltaPolicyHook`].
    RejectedByPolicy,
}

/// Reason why a client-initiated `LocationDelta (6)` or `LocationMessage (7)` was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocationPacketRejectReason {
    /// Target `location_name` failed [`LocationId`] syntax or byte-length validation.
    InvalidLocationName,
    /// Target matched the virtual system host's hidden `service_location`.
    ReservedHostLocation,
    /// Target location differed from the sender's current authoritative AOI location.
    CrossLocationTarget,
    /// Client attempted to send a location message while a day-transition barrier is active.
    DayTransitionInProgress,
    /// Rejected by an external [`crate::DeltaPolicyHook`].
    RejectedByPolicy,
}

/// Outbound Sans-I/O effect produced by [`super::World`] methods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorldAction {
    /// Send a single `OutgoingMessage` envelope to one session.
    SendEnvelope {
        /// Target transport session.
        session_id: SessionId,
        /// Encoded application envelope.
        envelope: OutgoingMessage,
    },
    /// Broadcast the same `OutgoingMessage` envelope to multiple sessions.
    BroadcastEnvelope {
        /// Deterministic ordered list of recipient sessions.
        recipients: Vec<SessionId>,
        /// Shared application envelope to send.
        envelope: OutgoingMessage,
    },
    /// Instruct the transport layer to terminate the session after flushing queued envelopes.
    DisconnectSession {
        /// Target transport session.
        session_id: SessionId,
        /// Diagnostic disconnect reason.
        reason: String,
    },
}

/// Domain event emitted by [`super::World`] for logging, metrics, and future `valleyd-plugin` hooks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorldEvent {
    /// Client entered the lobby and received compact virtual login slots.
    SessionEnteredLobby {
        /// Connecting session identifier.
        session_id: SessionId,
        /// Reserved virtual slot farmer IDs offered to this session.
        reserved_slots: Vec<FarmerId>,
    },
    /// Client submitted a valid `SmapiModContext (255)` accepted by the active SMAPI policy.
    SessionSmapiDetected {
        /// Connecting session identifier.
        session_id: SessionId,
        /// Number of parsed SMAPI mods reported by the client.
        mod_count: usize,
    },
    /// Player completed the handshake and entered the authoritative world.
    PlayerJoined {
        /// Session identifier.
        session_id: SessionId,
        /// Assigned `FarmerId`.
        farmer_id: FarmerId,
        /// Sanitized display name.
        name: String,
        /// Initial location.
        location: LocationId,
        /// `true` if connected via SMAPI.
        is_smapi: bool,
    },
    /// Active in-world player disconnected or was kicked.
    PlayerLeft {
        /// Session identifier.
        session_id: SessionId,
        /// Departing player's `FarmerId`.
        farmer_id: FarmerId,
        /// Last authoritative location occupied by the departing player.
        location: LocationId,
    },
    /// Lobby session was rejected via `ForceKick (23)`.
    SessionKickedInLobby {
        /// Session identifier.
        session_id: SessionId,
        /// Optional human-readable kick reason.
        reason: Option<String>,
    },
    /// Lobby session exceeded the 45-second timeout and was evicted.
    SessionTimedOutInLobby {
        /// Session identifier.
        session_id: SessionId,
        /// Timeout phase.
        phase: LobbyTimeoutPhase,
    },
    /// Virtual `WorldClock` advanced by one or more 10-minute in-game ticks.
    ClockAdvanced {
        /// Previous `timeOfDay`.
        previous_time: i32,
        /// Updated `timeOfDay`.
        current_time: i32,
        /// Count of 10-minute ticks advanced.
        ticks_advanced: u32,
    },
    /// Virtual `WorldClock` reached `2600` (`02:00`) pass-out threshold.
    PassOutTimeReached {
        /// Current world calendar date.
        date: WorldDate,
    },
    /// A new in-game day started (`06:00`).
    DayStarted {
        /// Calendar transition details.
        rollover: DayRollover,
        /// Weather flag (`isRaining`) for the new day.
        is_raining: bool,
    },
    /// A new independent interior location instance was created (`FR-04.4`).
    InteriorInstanceCreated {
        /// Newly allocated unique instance identifier.
        location_id: LocationId,
        /// Base interior template identifier.
        template_id: LocationId,
        /// Optional owning farmer.
        owner: Option<FarmerId>,
        /// Monotonic generation assigned to this instance.
        generation: u64,
    },
    /// A dynamic interior location instance was destroyed (`FR-04.4`).
    InteriorInstanceDestroyed {
        /// Destroyed instance identifier.
        location_id: LocationId,
        /// Base interior template identifier.
        template_id: LocationId,
        /// Whether destruction was explicit or triggered by empty auto-cleanup.
        reason: InstanceDestroyReason,
    },
    /// An online player transitioned via `WarpFarmer (5)`.
    PlayerWarped {
        /// Session identifier.
        session_id: SessionId,
        /// Warping player's `FarmerId`.
        farmer_id: FarmerId,
        /// Previous authoritative location.
        from_location: LocationId,
        /// New authoritative location.
        to_location: LocationId,
        /// Destination tile X coordinate.
        tile_x: i32,
        /// Destination tile Y coordinate.
        tile_y: i32,
        /// Destination facing direction.
        facing: FacingDirection,
        /// Authoritative `is_structure` flag of `to_location`.
        is_structure: bool,
    },
    /// A client-sent `WarpFarmer (5)` request was rejected without moving the player.
    WarpRejected {
        /// Session identifier.
        session_id: SessionId,
        /// Sender's authoritative `FarmerId`.
        farmer_id: FarmerId,
        /// Raw target location string requested by the client.
        target_location: String,
        /// Rejection reason.
        reason: WarpRejectReason,
    },
    /// A valid `LocationDelta (6)` was applied to a location and routed strictly within its AOI.
    LocationDeltaRouted {
        /// Sender session identifier.
        session_id: SessionId,
        /// Sender `FarmerId`.
        farmer_id: FarmerId,
        /// Authoritative target location.
        location: LocationId,
        /// Number of dirty `NetFields` applied.
        field_count: usize,
        /// Number of peer sessions in the same location receiving the broadcast.
        recipient_count: usize,
    },
    /// A valid `LocationMessage (7)` was routed strictly within its AOI.
    LocationMessageRouted {
        /// Sender session identifier.
        session_id: SessionId,
        /// Sender `FarmerId`.
        farmer_id: FarmerId,
        /// Authoritative target location.
        location: LocationId,
        /// `true` if decoded via the lossless `Raw(Bytes)` fallback.
        is_raw: bool,
        /// Number of peer sessions in the same location receiving the broadcast.
        recipient_count: usize,
    },
    /// A client `LocationDelta (6)` or `LocationMessage (7)` was rejected before mutation/routing.
    LocationPacketRejected {
        /// Sender session identifier.
        session_id: SessionId,
        /// Sender `FarmerId`.
        farmer_id: FarmerId,
        /// Offending message type (`LocationDelta` or `LocationMessage`).
        message_type: MessageType,
        /// Sender's current authoritative location.
        player_location: LocationId,
        /// Raw target location string claimed in the packet, if present.
        target_location: Option<String>,
        /// Rejection reason.
        reason: LocationPacketRejectReason,
    },
    /// A player's bed/sleep readiness changed while in daytime (`Idle`).
    PlayerSleepStatusChanged {
        /// Session identifier.
        session_id: SessionId,
        /// Player's `FarmerId`.
        farmer_id: FarmerId,
        /// `true` if entering bed (`Ready`), `false` if leaving bed (`Cancel`).
        is_sleeping: bool,
        /// Updated sleeping player count.
        sleeping_count: usize,
        /// Required sleeping count for the current online population.
        required_count: usize,
    },
    /// A day-transition barrier (`StartNewDaySync (30)`) locked and began awaiting participants.
    DayTransitionStarted {
        /// Monotonic barrier epoch identifier.
        day_epoch: u64,
        /// Reason the barrier was initiated.
        trigger: DayTransitionTrigger,
        /// Number of online participants required to acknowledge before the deadline.
        participant_count: usize,
        /// Hard virtual-time deadline (ms) before unresponsive/AFK participants are skipped.
        deadline_ms: u64,
    },
    /// A participant acknowledged an active day-transition barrier.
    DayTransitionParticipantAcked {
        /// Acknowledging session identifier.
        session_id: SessionId,
        /// Acknowledging player's `FarmerId`.
        farmer_id: FarmerId,
        /// Active barrier epoch identifier.
        day_epoch: u64,
        /// Number of pending participants still remaining after this acknowledgement.
        remaining_pending: usize,
    },
    /// A day-transition barrier completed and released online players into `06:00` of the new day.
    DayTransitionCompleted {
        /// Completed barrier epoch identifier.
        day_epoch: u64,
        /// Original trigger that started the barrier.
        trigger: DayTransitionTrigger,
        /// Whether all participants acknowledged, remaining acknowledged after disconnects, or
        /// timeout skipped AFK sessions.
        completion: DayTransitionCompletion,
        /// Calendar rollover summary.
        rollover: DayRollover,
        /// Weather flag (`isRaining`) for the new day.
        is_raining: bool,
        /// Sessions forcibly skipped at timeout (empty unless `TimedOutSkippingAfk`).
        skipped_afk: Vec<SessionId>,
        /// Pending participants that disconnected mid-barrier.
        disconnected_participants: Vec<SessionId>,
    },
    /// A new player completed handshake during an active day barrier (`AcceptNonBlocking`).
    PlayerJoinedDuringDayTransition {
        /// Joining session identifier.
        session_id: SessionId,
        /// Joining player's `FarmerId`.
        farmer_id: FarmerId,
        /// Active barrier epoch sent to the newly joined player.
        day_epoch: u64,
    },
    /// A stale, mismatched-epoch, or unauthorized client day-sync packet was safely ignored.
    StaleDaySyncIgnored {
        /// Sender session identifier.
        session_id: SessionId,
        /// Sender `FarmerId`.
        farmer_id: FarmerId,
        /// Ignored message type (`StartNewDaySync`, `ReadySync`, or `NewDaySync`).
        message_type: MessageType,
        /// Epoch carried in the packet, if applicable.
        packet_epoch: Option<u64>,
        /// Current authoritative barrier epoch on the server.
        current_epoch: u64,
    },
    /// Validated `FarmerDelta (0)` applied to the sender's record and routed strictly within AOI.
    FarmerDeltaApplied {
        /// Originating session.
        session_id: SessionId,
        /// Originating farmer.
        farmer_id: FarmerId,
        /// Authoritative AOI location where the delta was routed.
        location: LocationId,
        /// Number of dirty `NetFields` applied.
        field_count: usize,
        /// Number of same-location AOI peers that received the delta (`k - 1`).
        recipient_count: usize,
    },
    /// Incoming client delta (`FarmerDelta`, `LocationDelta`, `TeamDelta`, or `WorldDelta`) failed
    /// validation or policy checks; authoritative state was preserved and a corrective rollback
    /// packet was returned to the offending sender.
    DeltaRejected {
        /// Originating session.
        session_id: SessionId,
        /// Originating farmer.
        farmer_id: FarmerId,
        /// Rejected delta message type.
        message_type: MessageType,
        /// Authoritative current location of the originating player.
        location: LocationId,
        /// Structured reason for rejection.
        reason: DeltaRejectReason,
        /// `true` when a corrective rollback envelope was emitted to `session_id`.
        rollback_sent: bool,
    },
    /// Validated `ChatMessage (10)` routed to public or private recipients.
    ChatMessageRouted {
        /// Originating session.
        session_id: SessionId,
        /// Originating farmer.
        farmer_id: FarmerId,
        /// Target farmer ID, or `-1` for public broadcast.
        recipient_farmer_id: i64,
        /// Effective wire [`LanguageCode`] (`Ru` enforced for Cyrillic).
        language: LanguageCode,
        /// Effective chat body (after any plugin modification).
        message: String,
        /// Number of sessions receiving the routed message.
        recipient_count: usize,
    },
    /// Incoming `ChatMessage (10)` rejected by a [`crate::DeltaPolicyHook`].
    ChatMessageRejected {
        /// Originating session.
        session_id: SessionId,
        /// Originating farmer.
        farmer_id: FarmerId,
        /// Policy rejection reason.
        reason: String,
    },
    /// Validated SMAPI `ModMessage (254)` routed to online SMAPI clients.
    SmapiModMessageRouted {
        /// Originating session.
        session_id: SessionId,
        /// Originating farmer.
        farmer_id: FarmerId,
        /// Originating SMAPI mod identifier.
        from_mod_id: String,
        /// SMAPI message type / channel name.
        message_type: String,
        /// Number of online SMAPI sessions receiving the routed message.
        recipient_count: usize,
    },
    /// Incoming SMAPI `ModMessage (254)` rejected or consumed by a [`crate::DeltaPolicyHook`].
    SmapiModMessageRejected {
        /// Originating session.
        session_id: SessionId,
        /// Originating farmer.
        farmer_id: FarmerId,
        /// Originating SMAPI mod identifier.
        from_mod_id: String,
        /// SMAPI message type / channel name.
        message_type: String,
        /// Policy rejection or consumption reason.
        reason: String,
    },
}

/// Combined Sans-I/O output returned by [`super::World`] state transitions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorldStepOutput {
    /// Outbound transport actions.
    pub actions: Vec<WorldAction>,
    /// Emitted domain events.
    pub events: Vec<WorldEvent>,
}

impl WorldStepOutput {
    /// Returns `true` if no actions and no events were produced.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.actions.is_empty() && self.events.is_empty()
    }

    /// Collects references to all envelopes addressed to `session_id` (both direct and broadcast).
    #[must_use]
    pub fn envelopes_for(&self, session_id: SessionId) -> Vec<&OutgoingMessage> {
        let mut out = Vec::new();
        for action in &self.actions {
            match action {
                WorldAction::SendEnvelope {
                    session_id: target,
                    envelope,
                } if *target == session_id => out.push(envelope),
                WorldAction::BroadcastEnvelope {
                    recipients,
                    envelope,
                } if recipients.contains(&session_id) => out.push(envelope),
                _ => {}
            }
        }
        out
    }
}
