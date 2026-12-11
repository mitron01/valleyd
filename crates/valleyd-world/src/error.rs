//! Error types for authoritative world simulation (`valleyd-world`).

use sdv_protocol::handshake::{HandshakeError, Season};
use sdv_protocol::netcode::NetcodeError;
use sdv_protocol::packets::PacketError;
use thiserror::Error;

use crate::bootstrap::BootstrapError;
use crate::storage::StorageError;
use crate::types::{FarmerId, LocationId, SessionId};

/// Errors returned by `valleyd-world` configuration, clock, registry, and simulation operations.
#[derive(Debug, Error)]
pub enum WorldError {
    /// Invalid world, clock, slot, or virtual-host configuration parameter.
    #[error("invalid world configuration for `{field}`: {reason}")]
    InvalidConfig {
        /// Configuration field name.
        field: &'static str,
        /// Human-readable reason why the value is invalid.
        reason: String,
    },

    /// Provided Stardew Valley `timeOfDay` is outside `600..=2600` or has invalid minutes.
    #[error(
        "invalid Stardew Valley time_of_day {0} (expected 600..=2600 in 10-minute increments with minutes < 60)"
    )]
    InvalidTimeOfDay(i32),

    /// Provided `dayOfMonth` is outside `1..=28`.
    #[error("invalid day_of_month {0} (expected 1..=28)")]
    InvalidDayOfMonth(i32),

    /// Provided `year` is `< 1` or overflowed `i32::MAX` on year rollover.
    #[error("invalid year {0} (expected >= 1 without overflow)")]
    InvalidYear(i32),

    /// Provided [`Season`] is [`Season::Unknown`] where a canonical season is required.
    #[error("invalid season {0:?} (expected Spring, Summer, Fall, or Winter)")]
    InvalidSeason(Season),

    /// Invalid or empty location identifier.
    #[error("invalid location identifier: {0}")]
    InvalidLocationId(String),

    /// Provided [`sdv_protocol::packets::FacingDirection`] is not a canonical cardinal direction (`0..=3`).
    #[error("invalid facing direction wire value {0} (expected 0..=3)")]
    InvalidFacing(u8),

    /// Active `ProtocolSchema` does not match expected `protocolVersion` or required types.
    #[error("incompatible protocol schema: {0}")]
    SchemaMismatch(String),

    /// Session identifier is already registered in lobby or in-world state.
    #[error("session {0} is already registered")]
    SessionAlreadyExists(SessionId),

    /// Session identifier does not correspond to a known active or lobby session.
    #[error("unknown session {0}")]
    UnknownSession(SessionId),

    /// Lobby session capacity limit reached (anti-DoS guardrail).
    #[error("lobby is full ({active}/{max} pending sessions)")]
    LobbyFull {
        /// Current number of active lobby sessions.
        active: usize,
        /// Configured maximum lobby sessions.
        max: usize,
    },

    /// Operation is not valid for the session's current lifecycle state.
    #[error("invalid operation `{operation}` for session {session_id} in state `{state}`")]
    InvalidSessionState {
        /// Target session identifier.
        session_id: SessionId,
        /// Current session state label.
        state: &'static str,
        /// Attempted operation name.
        operation: &'static str,
    },

    /// Unable to allocate a unique `FarmerId` slot without collision.
    #[error("unable to allocate a unique virtual farmer slot")]
    SlotAllocationExhausted,

    /// Attempted to use the virtual system host's reserved `FarmerId` for a regular player.
    #[error("farmer_id {0} is reserved for the virtual system host")]
    ReservedHostFarmerId(FarmerId),

    /// Attempted to register, instantiate, or warp into the virtual host's hidden service location.
    #[error("location `{0}` is reserved for the virtual system host")]
    ReservedHostLocation(LocationId),

    /// Referenced location identifier does not exist in the authoritative registry.
    #[error("unknown location `{0}`")]
    UnknownLocation(LocationId),

    /// Attempted to register or instantiate a duplicate location identifier.
    #[error("location `{0}` already exists")]
    LocationAlreadyExists(LocationId),

    /// Template location cannot be used to create an interior instance.
    #[error("location `{location_id}` cannot be instantiated: {reason}")]
    LocationNotInstantiable {
        /// Template location identifier.
        location_id: LocationId,
        /// Reason instantiation was refused.
        reason: String,
    },

    /// Attempted to destroy a persistent world location instead of an interior instance.
    #[error("cannot destroy persistent location `{0}`")]
    CannotDestroyPersistentLocation(LocationId),

    /// Attempted to destroy an interior instance that still contains online players.
    #[error("cannot destroy occupied location `{location_id}` ({occupants} players inside)")]
    LocationOccupied {
        /// Occupied location identifier.
        location_id: LocationId,
        /// Current player count inside the location.
        occupants: usize,
    },

    /// Active dynamic interior instance cap reached (anti-DoS guardrail).
    #[error("interior instance limit reached ({active}/{max})")]
    InstanceLimitReached {
        /// Currently active dynamic interior instances.
        active: usize,
        /// Configured maximum dynamic interior instances.
        max: usize,
    },

    /// Client sent an in-world envelope claiming another player's or the host's `FarmerId`.
    #[error("session {session_id} spoofed source_farmer_id {actual} (expected {expected})")]
    SpoofedFarmerId {
        /// Offending transport session identifier.
        session_id: SessionId,
        /// Authoritative farmer ID bound to the session.
        expected: FarmerId,
        /// Spoofed farmer ID supplied in the inbound envelope.
        actual: FarmerId,
    },

    /// Attempted to start a day transition while another day barrier is already active.
    #[error("day transition barrier for epoch {day_epoch} is already in progress")]
    DayTransitionAlreadyInProgress {
        /// Active barrier epoch identifier.
        day_epoch: u64,
    },

    /// Underlying `sdv-protocol` handshake codec or state-machine error.
    #[error("handshake protocol error: {0}")]
    Handshake(#[from] HandshakeError),

    /// Underlying `sdv-protocol` `Netcode` / `NetFields` delta encoding error.
    #[error("netcode error: {0}")]
    Netcode(#[from] NetcodeError),

    /// Underlying `sdv-protocol` application packet codec error.
    #[error("packet codec error: {0}")]
    Packet(#[from] PacketError),

    /// Snapshot capture, validation, serialization, or restore invariant failed.
    #[error("world snapshot error: {0}")]
    Snapshot(String),

    /// Underlying `StorageBackend` or autosave persistence error.
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),

    /// World bootstrap (`world init` / `world import`) generation or XML import error.
    #[error("world bootstrap error: {0}")]
    Bootstrap(#[from] BootstrapError),
}
