//! Player registry, dynamic virtual login slots (`50–100+` players without vanilla's 8-player
//! cap), and 45-second lobby timeout tracking (`FR-04.2`).

use std::collections::{BTreeMap, HashMap};

use sdv_protocol::handshake::{AvailableFarmhands, ServerHandshakeMachine, ServerHandshakeState};
use sdv_protocol::netcode::{NetFieldValue, NetFieldsDelta, NetRootDocument, XmlElement};
use sdv_protocol::packets::FacingDirection;
use sdv_protocol::smapi::SmapiModContext;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::clock::WorldDate;
use crate::error::WorldError;
use crate::snapshot::{PlayerProfile, persist_field_map, restore_field_map};
use crate::types::{FarmerId, LocationId, SessionId};
use crate::validation::{FarmerDeltaMutationPlan, TILE_SIZE_PIXELS, merge_field_value};

/// Default maximum concurrent in-world players (removes vanilla Stardew Valley's 8-player cap).
pub const DEFAULT_MAX_PLAYERS: usize = 100;

/// Upper safety bound on configurable concurrent players.
pub const MAX_CONFIGURABLE_PLAYERS: usize = 10_000;

/// Default maximum simultaneous pre-join lobby sessions (anti-DoS guardrail).
pub const DEFAULT_MAX_LOBBY_SESSIONS: usize = 200;

/// Default number of compact virtual login slots offered per client in `AvailableFarmhands (9)`.
pub const DEFAULT_VIRTUAL_SLOTS_PER_LOBBY: usize = 1;

/// Maximum number of virtual login slots offered per client in a single `AvailableFarmhands (9)`.
pub const MAX_VIRTUAL_SLOTS_PER_LOBBY: usize = 8;

/// Default label shown for compact virtual login slots in `AvailableFarmhands (9)`.
pub const DEFAULT_VIRTUAL_SLOT_LABEL: &str = "Join / New Farmer";

/// Maximum UTF-8 byte length of a normalized player display name.
pub const MAX_PLAYER_NAME_BYTES: usize = 64;

/// Policy controlling how `PlayerIntroduction (2)` farmer IDs are validated against dynamically
/// allocated lobby slots.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotBindingPolicy {
    /// Accepts a client-supplied `uniqueMultiplayerID` if it is neither the host's reserved ID
    /// nor currently held by another online player or lobby session; falls back to the session's
    /// assigned virtual slot when omitted.
    #[default]
    AcceptUnclaimedOrAssigned,
    /// Strictly requires the client to select one of the virtual slot IDs issued to its own
    /// lobby session in `AvailableFarmhands (9)` (or omit the ID to receive its first slot).
    StrictAssignedSlot,
}

/// Configuration for player capacity and dynamic virtual login slots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotConfig {
    /// Maximum concurrent in-world players (`1..=10_000`, default `100`).
    pub max_players: usize,
    /// Maximum concurrent pre-join lobby sessions (`1..=20_000`, default `200`).
    pub max_lobby_sessions: usize,
    /// Number of compact virtual slots offered to each connecting client (`1..=8`, default `1`).
    pub virtual_slots_per_lobby: usize,
    /// Display label used for generated virtual lobby slots.
    pub virtual_slot_label: String,
    /// Validation policy for farmer IDs received in `PlayerIntroduction (2)`.
    pub binding_policy: SlotBindingPolicy,
    /// Starting seed for dynamically allocated virtual `FarmerId` values (default `1`).
    pub initial_farmer_id_seed: i64,
}

impl Default for SlotConfig {
    fn default() -> Self {
        Self {
            max_players: DEFAULT_MAX_PLAYERS,
            max_lobby_sessions: DEFAULT_MAX_LOBBY_SESSIONS,
            virtual_slots_per_lobby: DEFAULT_VIRTUAL_SLOTS_PER_LOBBY,
            virtual_slot_label: DEFAULT_VIRTUAL_SLOT_LABEL.to_owned(),
            binding_policy: SlotBindingPolicy::AcceptUnclaimedOrAssigned,
            initial_farmer_id_seed: 1,
        }
    }
}

impl SlotConfig {
    /// Sets the maximum concurrent in-world player limit.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `max_players` is `0` or exceeds
    /// [`MAX_CONFIGURABLE_PLAYERS`].
    pub fn with_max_players(mut self, max_players: usize) -> Result<Self, WorldError> {
        if max_players == 0 || max_players > MAX_CONFIGURABLE_PLAYERS {
            return Err(WorldError::InvalidConfig {
                field: "slots.max_players",
                reason: format!(
                    "must be within 1..={MAX_CONFIGURABLE_PLAYERS} (got {max_players})"
                ),
            });
        }
        self.max_players = max_players;
        Ok(self)
    }

    /// Sets the maximum concurrent pre-join lobby session limit.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `max_lobby_sessions == 0`.
    pub fn with_max_lobby_sessions(
        mut self,
        max_lobby_sessions: usize,
    ) -> Result<Self, WorldError> {
        if max_lobby_sessions == 0 || max_lobby_sessions > MAX_CONFIGURABLE_PLAYERS * 2 {
            return Err(WorldError::InvalidConfig {
                field: "slots.max_lobby_sessions",
                reason: format!(
                    "must be within 1..={} (got {max_lobby_sessions})",
                    MAX_CONFIGURABLE_PLAYERS * 2
                ),
            });
        }
        self.max_lobby_sessions = max_lobby_sessions;
        Ok(self)
    }

    /// Sets how many compact virtual slots are offered per client (`1..=8`).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if outside `1..=MAX_VIRTUAL_SLOTS_PER_LOBBY`.
    pub fn with_virtual_slots_per_lobby(mut self, count: usize) -> Result<Self, WorldError> {
        if count == 0 || count > MAX_VIRTUAL_SLOTS_PER_LOBBY {
            return Err(WorldError::InvalidConfig {
                field: "slots.virtual_slots_per_lobby",
                reason: format!("must be within 1..={MAX_VIRTUAL_SLOTS_PER_LOBBY} (got {count})"),
            });
        }
        self.virtual_slots_per_lobby = count;
        Ok(self)
    }

    /// Sets the display label for virtual login slots.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if empty or exceeding [`MAX_PLAYER_NAME_BYTES`].
    pub fn with_virtual_slot_label(mut self, label: impl Into<String>) -> Result<Self, WorldError> {
        let label = label.into();
        if label.trim().is_empty() || label.len() > MAX_PLAYER_NAME_BYTES {
            return Err(WorldError::InvalidConfig {
                field: "slots.virtual_slot_label",
                reason: format!("must be non-empty and <= {MAX_PLAYER_NAME_BYTES} bytes"),
            });
        }
        self.virtual_slot_label = label;
        Ok(self)
    }

    /// Sets the [`SlotBindingPolicy`].
    #[must_use]
    pub const fn with_binding_policy(mut self, policy: SlotBindingPolicy) -> Self {
        self.binding_policy = policy;
        self
    }

    /// Validates all slot configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if any parameter is out of range.
    pub fn validate(&self) -> Result<(), WorldError> {
        if self.max_players == 0 || self.max_players > MAX_CONFIGURABLE_PLAYERS {
            return Err(WorldError::InvalidConfig {
                field: "slots.max_players",
                reason: format!(
                    "must be within 1..={MAX_CONFIGURABLE_PLAYERS} (got {})",
                    self.max_players
                ),
            });
        }
        if self.max_lobby_sessions == 0 || self.max_lobby_sessions > MAX_CONFIGURABLE_PLAYERS * 2 {
            return Err(WorldError::InvalidConfig {
                field: "slots.max_lobby_sessions",
                reason: format!(
                    "must be within 1..={} (got {})",
                    MAX_CONFIGURABLE_PLAYERS * 2,
                    self.max_lobby_sessions
                ),
            });
        }
        if self.virtual_slots_per_lobby == 0
            || self.virtual_slots_per_lobby > MAX_VIRTUAL_SLOTS_PER_LOBBY
        {
            return Err(WorldError::InvalidConfig {
                field: "slots.virtual_slots_per_lobby",
                reason: format!(
                    "must be within 1..={MAX_VIRTUAL_SLOTS_PER_LOBBY} (got {})",
                    self.virtual_slots_per_lobby
                ),
            });
        }
        if self.virtual_slot_label.trim().is_empty()
            || self.virtual_slot_label.len() > MAX_PLAYER_NAME_BYTES
        {
            return Err(WorldError::InvalidConfig {
                field: "slots.virtual_slot_label",
                reason: format!("must be non-empty and <= {MAX_PLAYER_NAME_BYTES} bytes"),
            });
        }
        Ok(())
    }
}

/// Phase in which a pre-join lobby session hit the 45-second timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LobbyTimeoutPhase {
    /// Timed out before `AvailableFarmhands (9)` was sent to the client.
    BeforeAvailableFarmhands,
    /// Timed out waiting for `PlayerIntroduction (2)` after `AvailableFarmhands (9)` was sent.
    AwaitingSelection,
}

/// Authoritative record for an active in-world player.
#[derive(Debug, Clone, PartialEq)]
pub struct PlayerRecord {
    /// Owning transport session identifier.
    pub session_id: SessionId,
    /// Unique in-world `FarmerId` (`UniqueMultiplayerID`).
    pub farmer_id: FarmerId,
    /// Sanitized display name.
    pub name: String,
    /// Current authoritative location identifier.
    pub location: LocationId,
    /// Authoritative [`crate::LocationState::generation`] for [`Self::location`] (guards offline
    /// rejoin against ABA collisions when an interior instance ID is destroyed and recreated).
    pub location_generation: Option<u64>,
    /// Last authoritative tile X coordinate (updated on warp and validated movement).
    pub tile_x: i32,
    /// Last authoritative tile Y coordinate (updated on warp and validated movement).
    pub tile_y: i32,
    /// Authoritative X position in pixels (`NetPosition.position.x`).
    pub position_x: f32,
    /// Authoritative Y position in pixels (`NetPosition.position.y`).
    pub position_y: f32,
    /// Last authoritative `NetPosition.paused` flag.
    pub position_paused: bool,
    /// Virtual timestamp (ms) of the last validated position update, join, or warp.
    pub last_position_update_ms: u64,
    /// Virtual timestamp (ms) of the last accepted client-originated `WarpFarmer (5)` (used to
    /// enforce anti-spam warp cooldowns).
    pub last_client_warp_ms: Option<u64>,
    /// Remaining virtual-time movement token-bucket budget in pixels.
    pub movement_budget_px: f64,
    /// Last authoritative facing direction (updated on warp and validated `FarmerDelta`).
    pub facing: FacingDirection,
    /// Authoritative current farmer health.
    pub health: i32,
    /// Authoritative farmer `maxHealth`.
    pub max_health: i32,
    /// Authoritative farmer `maxStamina`.
    pub max_stamina: i32,
    /// Authoritative farmer `maxItems` (inventory capacity).
    pub max_items: i32,
    /// Authoritative farmer `isSitting` flag.
    pub is_sitting: bool,
    /// Number of validated non-empty `FarmerDelta (0)` mutations applied to this player.
    pub revision: u64,
    /// Virtual timestamp (ms) when the player finished joining the world.
    pub joined_at_ms: u64,
    /// Optional SMAPI mod context reported during lobby handshake.
    pub smapi_context: Option<SmapiModContext>,
    field_values: BTreeMap<usize, NetFieldValue>,
}

/// Parameters used by [`crate::World`] to construct an authoritative spawned [`PlayerRecord`].
pub(crate) struct PlayerSpawnParams {
    pub(crate) session_id: SessionId,
    pub(crate) farmer_id: FarmerId,
    pub(crate) name: String,
    pub(crate) location: LocationId,
    pub(crate) location_generation: Option<u64>,
    pub(crate) joined_at_ms: u64,
    pub(crate) smapi_context: Option<SmapiModContext>,
    pub(crate) initial_health: i32,
    pub(crate) initial_max_health: i32,
    pub(crate) initial_max_stamina: i32,
    pub(crate) initial_max_items: i32,
    pub(crate) initial_budget_px: f64,
}

/// Parameters used by [`crate::World`] to spawn a returning player from a saved [`PlayerProfile`].
pub(crate) struct PlayerRejoinParams {
    pub(crate) session_id: SessionId,
    pub(crate) profile: PlayerProfile,
    pub(crate) spawn_location: LocationId,
    pub(crate) location_generation: Option<u64>,
    pub(crate) reset_position_to_spawn: bool,
    pub(crate) stale_field_indices: Vec<usize>,
    pub(crate) joined_at_ms: u64,
    pub(crate) smapi_context: Option<SmapiModContext>,
    pub(crate) initial_budget_px: f64,
}

/// Parameters for updating a player's authoritative location and movement state after a warp.
pub(crate) struct PlayerWarpUpdate {
    pub(crate) location: LocationId,
    pub(crate) location_generation: Option<u64>,
    pub(crate) tile_x: i32,
    pub(crate) tile_y: i32,
    pub(crate) facing: FacingDirection,
    pub(crate) now_ms: u64,
    pub(crate) new_movement_budget_px: f64,
    pub(crate) is_client_warp: bool,
    pub(crate) stale_field_indices: Vec<usize>,
}

impl PlayerRecord {
    /// Creates an initialized [`PlayerRecord`] with authoritative spawn defaults.
    pub(crate) fn new_spawned(params: PlayerSpawnParams) -> Self {
        Self {
            session_id: params.session_id,
            farmer_id: params.farmer_id,
            name: params.name,
            location: params.location,
            location_generation: params.location_generation,
            tile_x: 0,
            tile_y: 0,
            position_x: 0.0,
            position_y: 0.0,
            position_paused: false,
            last_position_update_ms: params.joined_at_ms,
            last_client_warp_ms: None,
            movement_budget_px: params.initial_budget_px,
            facing: FacingDirection::Down,
            health: params.initial_health,
            max_health: params.initial_max_health,
            max_stamina: params.initial_max_stamina,
            max_items: params.initial_max_items,
            is_sitting: false,
            revision: 0,
            joined_at_ms: params.joined_at_ms,
            smapi_context: params.smapi_context,
            field_values: BTreeMap::new(),
        }
    }

    /// Creates an active [`PlayerRecord`] hydrated from a persisted [`PlayerProfile`].
    pub(crate) fn from_profile(params: PlayerRejoinParams) -> Result<Self, WorldError> {
        let profile = params.profile;
        let mut field_values = restore_field_map(&profile.field_values)?;
        let (tile_x, tile_y, position_x, position_y, position_paused, facing) =
            if params.reset_position_to_spawn {
                for idx in &params.stale_field_indices {
                    let _ = field_values.remove(idx);
                }
                (0, 0, 0.0, 0.0, false, FacingDirection::Down)
            } else {
                (
                    profile.tile_x,
                    profile.tile_y,
                    profile.position_x,
                    profile.position_y,
                    profile.position_paused,
                    profile.facing,
                )
            };
        Ok(Self {
            session_id: params.session_id,
            farmer_id: profile.farmer_id,
            name: profile.name,
            location: params.spawn_location,
            location_generation: params.location_generation,
            tile_x,
            tile_y,
            position_x,
            position_y,
            position_paused,
            last_position_update_ms: params.joined_at_ms,
            last_client_warp_ms: None,
            movement_budget_px: params.initial_budget_px,
            facing,
            health: profile.health,
            max_health: profile.max_health,
            max_stamina: profile.max_stamina,
            max_items: profile.max_items,
            is_sitting: profile.is_sitting,
            revision: profile.revision,
            joined_at_ms: params.joined_at_ms,
            smapi_context: params.smapi_context,
            field_values,
        })
    }

    /// Captures a durable [`PlayerProfile`] from this active player record.
    pub(crate) fn to_profile(
        &self,
        existing_profile_xml: Option<String>,
    ) -> Result<PlayerProfile, WorldError> {
        let field_values = persist_field_map(&self.field_values)?;
        Ok(PlayerProfile {
            farmer_id: self.farmer_id,
            name: self.name.clone(),
            location: self.location.clone(),
            location_generation: self.location_generation,
            tile_x: self.tile_x,
            tile_y: self.tile_y,
            position_x: self.position_x,
            position_y: self.position_y,
            position_paused: self.position_paused,
            facing: self.facing,
            health: self.health,
            max_health: self.max_health,
            max_stamina: self.max_stamina,
            max_items: self.max_items,
            is_sitting: self.is_sitting,
            revision: self.revision,
            field_values,
            profile_xml: existing_profile_xml,
        })
    }

    /// Returns `true` if this player connected using SMAPI (`SmapiModContext (255)` received).
    #[must_use]
    pub const fn is_smapi(&self) -> bool {
        self.smapi_context.is_some()
    }

    /// Returns the last validated [`NetFieldValue`] for schema field `field_index`, if any.
    #[must_use]
    pub fn field_value(&self, field_index: usize) -> Option<&NetFieldValue> {
        self.field_values.get(&field_index)
    }

    /// Returns all validated `NetFields` values applied to this player via `FarmerDelta (0)`.
    #[must_use]
    pub const fn field_values(&self) -> &BTreeMap<usize, NetFieldValue> {
        &self.field_values
    }

    pub(crate) fn apply_farmer_delta(
        &mut self,
        now_ms: u64,
        delta: &NetFieldsDelta,
        plan: FarmerDeltaMutationPlan,
    ) -> usize {
        if delta.is_empty() {
            return 0;
        }
        if let Some((x, y, remaining_budget)) = plan.new_position {
            self.position_x = x;
            self.position_y = y;
            self.tile_x = (x / TILE_SIZE_PIXELS).floor() as i32;
            self.tile_y = (y / TILE_SIZE_PIXELS).floor() as i32;
            self.last_position_update_ms = now_ms;
            self.movement_budget_px = remaining_budget;
        }
        if let Some(paused) = plan.new_position_paused {
            self.position_paused = paused;
        }
        if let Some(facing) = plan.new_facing {
            self.facing = facing;
        }
        if let Some(health) = plan.new_health {
            self.health = health;
        }
        if let Some(is_sitting) = plan.new_is_sitting {
            self.is_sitting = is_sitting;
        }
        if let Some(name) = plan.new_name {
            self.name = name;
        }
        let mut applied = 0;
        for change in &delta.changes {
            merge_field_value(&mut self.field_values, change.index, &change.value);
            applied += 1;
        }
        self.revision = self.revision.saturating_add(1);
        applied
    }
}

/// Pre-join lobby session tracked by [`PlayerRegistry`].
#[derive(Debug, Clone)]
pub(crate) struct LobbySession {
    pub(crate) connected_at_ms: u64,
    pub(crate) machine: ServerHandshakeMachine,
    pub(crate) reserved_slots: Vec<FarmerId>,
}

/// Deterministic registry of lobby sessions, reserved dynamic virtual slots, and online players.
#[derive(Debug, Clone)]
pub struct PlayerRegistry {
    config: SlotConfig,
    host_farmer_id: FarmerId,
    lobby_sessions: BTreeMap<SessionId, LobbySession>,
    players_by_session: BTreeMap<SessionId, PlayerRecord>,
    session_by_farmer: HashMap<FarmerId, SessionId>,
    saved_profiles: BTreeMap<FarmerId, PlayerProfile>,
    reserved_slots: HashMap<FarmerId, SessionId>,
    next_slot_id: i64,
}

impl PlayerRegistry {
    /// Creates an empty validated [`PlayerRegistry`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `config` is invalid.
    pub fn new(config: SlotConfig, host_farmer_id: FarmerId) -> Result<Self, WorldError> {
        config.validate()?;
        let initial_seed = config.initial_farmer_id_seed;
        Ok(Self {
            config,
            host_farmer_id,
            lobby_sessions: BTreeMap::new(),
            players_by_session: BTreeMap::new(),
            session_by_farmer: HashMap::new(),
            saved_profiles: BTreeMap::new(),
            reserved_slots: HashMap::new(),
            next_slot_id: initial_seed,
        })
    }

    /// Returns the active [`SlotConfig`].
    #[must_use]
    pub const fn config(&self) -> &SlotConfig {
        &self.config
    }

    /// Returns the number of active in-world players (excludes virtual host and lobby sessions).
    #[must_use]
    pub fn online_player_count(&self) -> usize {
        self.players_by_session.len()
    }

    /// Returns the number of pending pre-join lobby sessions.
    #[must_use]
    pub fn lobby_session_count(&self) -> usize {
        self.lobby_sessions.len()
    }

    /// Returns `true` if `online_player_count() >= config.max_players`.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.players_by_session.len() >= self.config.max_players
    }

    /// Returns `true` if `session_id` exists in either lobby or in-world state.
    #[must_use]
    pub fn contains_session(&self, session_id: SessionId) -> bool {
        self.lobby_sessions.contains_key(&session_id)
            || self.players_by_session.contains_key(&session_id)
    }

    /// Looks up an active in-world player by [`SessionId`].
    #[must_use]
    pub fn player_by_session(&self, session_id: SessionId) -> Option<&PlayerRecord> {
        self.players_by_session.get(&session_id)
    }

    /// Looks up an active in-world player by [`FarmerId`].
    #[must_use]
    pub fn player_by_farmer(&self, farmer_id: FarmerId) -> Option<&PlayerRecord> {
        let session_id = self.session_by_farmer.get(&farmer_id)?;
        self.players_by_session.get(session_id)
    }

    /// Iterates over all active in-world players in deterministic [`SessionId`] order.
    pub fn online_players(&self) -> impl Iterator<Item = &PlayerRecord> {
        self.players_by_session.values()
    }

    /// Returns all active in-world [`SessionId`]s in deterministic ascending order.
    #[must_use]
    pub fn online_session_ids(&self) -> Vec<SessionId> {
        self.players_by_session.keys().copied().collect()
    }

    /// Returns the number of currently reserved lobby virtual slots.
    #[must_use]
    pub fn reserved_slot_count(&self) -> usize {
        self.reserved_slots.len()
    }

    /// Looks up a persisted offline/last-saved [`PlayerProfile`] by [`FarmerId`].
    #[must_use]
    pub fn saved_profile(&self, farmer_id: FarmerId) -> Option<&PlayerProfile> {
        self.saved_profiles.get(&farmer_id)
    }

    /// Iterates over all persisted [`PlayerProfile`]s in deterministic ascending [`FarmerId`] order.
    pub fn saved_profiles(&self) -> impl Iterator<Item = &PlayerProfile> {
        self.saved_profiles.values()
    }

    /// Returns the number of persisted [`PlayerProfile`]s currently retained in the registry.
    #[must_use]
    pub fn saved_profile_count(&self) -> usize {
        self.saved_profiles.len()
    }

    pub(crate) const fn next_slot_id(&self) -> i64 {
        self.next_slot_id
    }

    pub(crate) fn capture_profiles(&self) -> Result<Vec<PlayerProfile>, WorldError> {
        let mut merged = self.saved_profiles.clone();
        for player in self.players_by_session.values() {
            let existing_xml = merged
                .get(&player.farmer_id)
                .and_then(|p| p.profile_xml.clone());
            let profile = player.to_profile(existing_xml)?;
            merged.insert(player.farmer_id, profile);
        }
        Ok(merged.into_values().collect())
    }

    pub(crate) fn restore_saved_profiles(
        &mut self,
        profiles: &[PlayerProfile],
        next_slot_id: i64,
    ) -> Result<(), WorldError> {
        let mut restored = BTreeMap::new();
        for profile in profiles {
            if profile.farmer_id == self.host_farmer_id {
                return Err(WorldError::ReservedHostFarmerId(profile.farmer_id));
            }
            if restored
                .insert(profile.farmer_id, profile.clone())
                .is_some()
            {
                return Err(WorldError::Snapshot(format!(
                    "duplicate farmer_id {} in snapshot",
                    profile.farmer_id
                )));
            }
        }
        let max_saved_id = restored.keys().next_back().map(|id| id.0);
        self.saved_profiles = restored;
        self.next_slot_id = match max_saved_id {
            Some(max_id) if max_id >= 0 && next_slot_id <= max_id => {
                max_id.checked_add(1).unwrap_or(1)
            }
            _ => next_slot_id,
        };
        Ok(())
    }

    pub(crate) fn register_lobby_session(
        &mut self,
        session_id: SessionId,
        connected_at_ms: u64,
        machine: ServerHandshakeMachine,
    ) -> Result<(), WorldError> {
        if self.contains_session(session_id) {
            return Err(WorldError::SessionAlreadyExists(session_id));
        }
        if self.lobby_sessions.len() >= self.config.max_lobby_sessions {
            return Err(WorldError::LobbyFull {
                active: self.lobby_sessions.len(),
                max: self.config.max_lobby_sessions,
            });
        }
        self.lobby_sessions.insert(
            session_id,
            LobbySession {
                connected_at_ms,
                machine,
                reserved_slots: Vec::new(),
            },
        );
        Ok(())
    }

    pub(crate) fn lobby_session_mut(&mut self, session_id: SessionId) -> Option<&mut LobbySession> {
        self.lobby_sessions.get_mut(&session_id)
    }

    pub(crate) fn allocate_slots_for_lobby_with_saved(
        &mut self,
        session_id: SessionId,
        preferred_saved: &[FarmerId],
    ) -> Result<Vec<FarmerId>, WorldError> {
        let Some(lobby) = self.lobby_sessions.get(&session_id) else {
            return Err(WorldError::UnknownSession(session_id));
        };
        if !lobby.reserved_slots.is_empty() {
            return Err(WorldError::InvalidSessionState {
                session_id,
                state: lobby.machine.state().label(),
                operation: "allocate_slots_for_lobby",
            });
        }

        let target_count = self
            .config
            .virtual_slots_per_lobby
            .max(preferred_saved.len().min(MAX_VIRTUAL_SLOTS_PER_LOBBY));
        let mut allocated = Vec::with_capacity(target_count);
        for &saved_id in preferred_saved.iter().take(MAX_VIRTUAL_SLOTS_PER_LOBBY) {
            if saved_id == self.host_farmer_id
                || !self.saved_profiles.contains_key(&saved_id)
                || self.session_by_farmer.contains_key(&saved_id)
                || self.reserved_slots.contains_key(&saved_id)
                || allocated.contains(&saved_id)
            {
                continue;
            }
            allocated.push(saved_id);
        }
        while allocated.len() < self.config.virtual_slots_per_lobby {
            let slot_id = self.allocate_single_slot_id(&allocated)?;
            allocated.push(slot_id);
        }

        for slot_id in &allocated {
            self.reserved_slots.insert(*slot_id, session_id);
        }
        if let Some(lobby) = self.lobby_sessions.get_mut(&session_id) {
            lobby.reserved_slots.clone_from(&allocated);
        }
        Ok(allocated)
    }

    pub(crate) fn build_available_farmhands(
        &self,
        date: WorldDate,
        slots: &[FarmerId],
    ) -> AvailableFarmhands {
        if let [single] = slots
            && !self.saved_profiles.contains_key(single)
        {
            return AvailableFarmhands::virtual_lobby_slot(
                date.year,
                date.season,
                date.day_of_month,
                single.0,
                self.config.virtual_slot_label.clone(),
            );
        }

        let farmhands = slots
            .iter()
            .enumerate()
            .map(|(idx, slot_id)| {
                if let Some(saved) = self.saved_profiles.get(slot_id) {
                    NetRootDocument::new(
                        XmlElement::new("Farmer")
                            .with_text_child("name", saved.name.clone())
                            .with_text_child("uniqueMultiplayerID", slot_id.0.to_string())
                            .with_text_child("isCustomized", "true"),
                    )
                } else {
                    let label = if slots.len() == 1 {
                        self.config.virtual_slot_label.clone()
                    } else {
                        format!("{} #{}", self.config.virtual_slot_label, idx + 1)
                    };
                    NetRootDocument::new(
                        XmlElement::new("Farmer")
                            .with_text_child("name", label)
                            .with_text_child("uniqueMultiplayerID", slot_id.0.to_string())
                            .with_text_child("isCustomized", "false")
                            .with_text_child("valleydVirtualSlot", "true"),
                    )
                }
            })
            .collect();

        AvailableFarmhands {
            year: date.year,
            season: date.season,
            day_of_month: date.day_of_month,
            farmhands,
        }
    }

    pub(crate) fn resolve_joining_farmer_id(
        &self,
        session_id: SessionId,
        requested: Option<i64>,
    ) -> Result<FarmerId, String> {
        let Some(lobby) = self.lobby_sessions.get(&session_id) else {
            return Err("Lobby session is no longer active".to_owned());
        };

        let candidate = match requested {
            Some(raw) => FarmerId(raw),
            None => {
                let Some(first) = lobby.reserved_slots.first().copied() else {
                    return Err("No virtual login slot was allocated for this session".to_owned());
                };
                return Ok(first);
            }
        };

        if candidate == self.host_farmer_id {
            return Err(format!(
                "Farmer ID {} is reserved for the server host",
                candidate.0
            ));
        }

        if self.config.binding_policy == SlotBindingPolicy::StrictAssignedSlot
            && !lobby.reserved_slots.contains(&candidate)
        {
            return Err("Selected farmhand slot does not belong to this lobby session".to_owned());
        }

        if self.session_by_farmer.contains_key(&candidate) {
            return Err(format!("Farmer ID {} is already online", candidate.0));
        }

        if self
            .reserved_slots
            .get(&candidate)
            .is_some_and(|owner| *owner != session_id)
        {
            return Err(format!(
                "Farmer ID {} is reserved by another connecting session",
                candidate.0
            ));
        }

        Ok(candidate)
    }

    pub(crate) fn promote_to_online(
        &mut self,
        session_id: SessionId,
        record: PlayerRecord,
    ) -> Result<(), WorldError> {
        if record.farmer_id == self.host_farmer_id {
            return Err(WorldError::ReservedHostFarmerId(record.farmer_id));
        }
        let _ = self.remove_lobby_session(session_id);
        let farmer_id = record.farmer_id;
        self.session_by_farmer.insert(farmer_id, session_id);
        self.players_by_session.insert(session_id, record);
        Ok(())
    }

    pub(crate) fn remove_lobby_session(&mut self, session_id: SessionId) -> Option<LobbySession> {
        let removed = self.lobby_sessions.remove(&session_id)?;
        for slot_id in &removed.reserved_slots {
            if self.reserved_slots.get(slot_id) == Some(&session_id) {
                self.reserved_slots.remove(slot_id);
            }
        }
        Some(removed)
    }

    pub(crate) fn remove_online_player(&mut self, session_id: SessionId) -> Option<PlayerRecord> {
        let removed = self.players_by_session.remove(&session_id)?;
        if self.session_by_farmer.get(&removed.farmer_id) == Some(&session_id) {
            self.session_by_farmer.remove(&removed.farmer_id);
        }
        let existing_xml = self
            .saved_profiles
            .get(&removed.farmer_id)
            .and_then(|p| p.profile_xml.clone());
        match removed.to_profile(existing_xml) {
            Ok(profile) => {
                self.saved_profiles.insert(removed.farmer_id, profile);
            }
            Err(err) => {
                warn!(
                    farmer_id = %removed.farmer_id,
                    %err,
                    "failed to snapshot disconnected player profile"
                );
            }
        }
        Some(removed)
    }

    pub(crate) fn update_player_location(
        &mut self,
        session_id: SessionId,
        update: PlayerWarpUpdate,
    ) -> Result<(FarmerId, LocationId), WorldError> {
        let Some(player) = self.players_by_session.get_mut(&session_id) else {
            return Err(WorldError::UnknownSession(session_id));
        };
        let previous = std::mem::replace(&mut player.location, update.location);
        player.location_generation = update.location_generation;
        player.tile_x = update.tile_x;
        player.tile_y = update.tile_y;
        player.position_x = update.tile_x as f32 * TILE_SIZE_PIXELS;
        player.position_y = update.tile_y as f32 * TILE_SIZE_PIXELS;
        player.last_position_update_ms = update.now_ms;
        if update.is_client_warp {
            player.last_client_warp_ms = Some(update.now_ms);
        }
        player.movement_budget_px = update.new_movement_budget_px;
        player.facing = update.facing;
        for idx in update.stale_field_indices {
            let _ = player.field_values.remove(&idx);
        }
        Ok((player.farmer_id, previous))
    }

    pub(crate) fn apply_farmer_delta(
        &mut self,
        session_id: SessionId,
        now_ms: u64,
        delta: &NetFieldsDelta,
        plan: FarmerDeltaMutationPlan,
    ) -> Result<usize, WorldError> {
        let Some(player) = self.players_by_session.get_mut(&session_id) else {
            return Err(WorldError::UnknownSession(session_id));
        };
        Ok(player.apply_farmer_delta(now_ms, delta, plan))
    }

    pub(crate) fn collect_expired_lobby_sessions(
        &mut self,
        now_ms: u64,
        lobby_timeout_ms: u64,
    ) -> Vec<(SessionId, LobbyTimeoutPhase)> {
        let mut expired = Vec::new();
        for (&session_id, lobby) in &mut self.lobby_sessions {
            match lobby.machine.state() {
                ServerHandshakeState::Connected => {
                    if now_ms.saturating_sub(lobby.connected_at_ms) >= lobby_timeout_ms {
                        expired.push((session_id, LobbyTimeoutPhase::BeforeAvailableFarmhands));
                    }
                }
                ServerHandshakeState::AwaitingSelection { .. } => {
                    if lobby.machine.tick(now_ms) {
                        expired.push((session_id, LobbyTimeoutPhase::AwaitingSelection));
                    }
                }
                _ => {
                    if now_ms.saturating_sub(lobby.connected_at_ms) >= lobby_timeout_ms {
                        expired.push((session_id, LobbyTimeoutPhase::AwaitingSelection));
                    }
                }
            }
        }

        for &(session_id, _) in &expired {
            let _ = self.remove_lobby_session(session_id);
        }
        expired
    }

    pub(crate) fn next_lobby_deadline_ms(&self, lobby_timeout_ms: u64) -> Option<u64> {
        self.lobby_sessions
            .values()
            .map(|lobby| match lobby.machine.state() {
                ServerHandshakeState::AwaitingSelection {
                    farmhands_sent_at_ms,
                    ..
                } => farmhands_sent_at_ms.saturating_add(lobby_timeout_ms),
                _ => lobby.connected_at_ms.saturating_add(lobby_timeout_ms),
            })
            .min()
    }

    fn allocate_single_slot_id(&mut self, pending: &[FarmerId]) -> Result<FarmerId, WorldError> {
        let max_attempts = self
            .reserved_slots
            .len()
            .saturating_add(self.session_by_farmer.len())
            .saturating_add(self.saved_profiles.len())
            .saturating_add(pending.len())
            .saturating_add(4);
        let mut cursor = self.next_slot_id;
        for _ in 0..max_attempts {
            let candidate = FarmerId(cursor);
            cursor = cursor.checked_add(1).unwrap_or(1);
            if candidate == self.host_farmer_id
                || self.session_by_farmer.contains_key(&candidate)
                || self.saved_profiles.contains_key(&candidate)
                || self.reserved_slots.contains_key(&candidate)
                || pending.contains(&candidate)
            {
                continue;
            }
            self.next_slot_id = cursor;
            return Ok(candidate);
        }
        Err(WorldError::SlotAllocationExhausted)
    }
}

/// Normalizes a client-provided farmer name, stripping control characters, enforcing UTF-8 byte
/// limits, and falling back to `"Farmer_<id>"` when empty or missing.
#[must_use]
pub fn normalize_farmer_name(raw_name: Option<&str>, farmer_id: FarmerId) -> String {
    let cleaned: String = raw_name
        .unwrap_or_default()
        .chars()
        .filter(|ch| !ch.is_control())
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return format!("Farmer_{}", farmer_id.0);
    }
    let truncated = truncate_utf8(trimmed, MAX_PLAYER_NAME_BYTES);
    let final_trimmed = truncated.trim();
    if final_trimmed.is_empty() {
        return format!("Farmer_{}", farmer_id.0);
    }
    final_trimmed.to_owned()
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}
