//! Authoritative Sans-I/O [`World`] facade (`FR-04.1`–`FR-04.6`, `FR-07.1`–`FR-07.4`).
//!
//! Coordinates the hidden [`VirtualSystemHost`], dynamic [`PlayerRegistry`], 45-second lobby
//! timeouts, configurable [`WorldClock`], `WorldDelta (12)` synchronization, bidirectional
//! [`AoiRouter`], [`LocationRegistry`] with dynamic interior instancing, AFK-resilient
//! [`DaySyncCoordinator`], incoming delta validation/rollbacks, and versioned
//! [`crate::WorldSnapshot`] capture/restore strictly on explicit virtual time (`World::tick(dt_ms)`).

mod aoi_ops;
mod chat_smapi_ops;
mod config;
mod day_sync_ops;
mod events;
mod handshake;
mod snapshot_ops;
mod validation_ops;

use std::collections::{BTreeMap, BTreeSet};

use sdv_protocol::envelope::{MessageType, OutgoingMessage};
use sdv_protocol::packets::{ForceKick, ForceKickCodec};
use sdv_protocol::schema::ProtocolSchema;
use tracing::{debug, info, warn};

use crate::aoi::{AoiRouter, AoiRoutingMetrics};
use crate::bootstrap::WorldProvenanceMetadata;
use crate::clock::{NET_WORLD_STATE_TYPE, PASS_OUT_TIME, WorldClock};
use crate::day_sync::{DaySyncCoordinator, DaySyncMetrics, DayTransitionTrigger};
use crate::error::WorldError;
use crate::host::VirtualSystemHost;
use crate::location::{GAME_LOCATION_TYPE, LocationRegistry, LocationState};
use crate::player::{PlayerRecord, PlayerRegistry};
use crate::snapshot::{PlayerProfile, WorldSourceKind};
use crate::types::{FarmerId, LocationDefinition, LocationId, SessionId};
use crate::validation::{
    DeltaPolicyHook, DeltaValidationMetrics, FARMER_TEAM_TYPE, FARMER_TYPE, NoopDeltaPolicyHook,
};

pub use config::{DEFAULT_SERVER_NAME, DEFAULT_SPAWN_LOCATION, WorldCodecs, WorldConfig};
pub use events::{
    LocationPacketRejectReason, WarpRejectReason, WorldAction, WorldEvent, WorldStepOutput,
};

/// Authoritative Sans-I/O Stardew Valley 1.6.15 world simulation engine.
#[derive(Debug, Clone)]
pub struct World {
    pub(crate) config: WorldConfig,
    pub(crate) schema: ProtocolSchema,
    pub(crate) codecs: WorldCodecs,
    pub(crate) now_ms: u64,
    pub(crate) host: VirtualSystemHost,
    pub(crate) clock: WorldClock,
    pub(crate) registry: PlayerRegistry,
    pub(crate) locations: LocationRegistry,
    pub(crate) aoi: AoiRouter,
    pub(crate) aoi_metrics: AoiRoutingMetrics,
    pub(crate) known_locations_by_session: BTreeMap<SessionId, BTreeMap<LocationId, u64>>,
    pub(crate) known_sessions_by_location: BTreeMap<LocationId, BTreeSet<SessionId>>,
    pub(crate) day_sync: DaySyncCoordinator,
    pub(crate) next_day_is_raining: bool,
    pub(crate) validation_metrics: DeltaValidationMetrics,
    pub(crate) state_revision: u64,
    pub(crate) source_kind: WorldSourceKind,
    pub(crate) metadata_json: String,
}

impl World {
    /// Creates a new validated [`World`] using default `PROVISIONAL` Stardew Valley 1.6.15 codecs.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError`] if configuration invariants fail or `schema` is incompatible with
    /// `config.protocol_version` / missing required `NetFields` types.
    pub fn new(config: WorldConfig, schema: ProtocolSchema) -> Result<Self, WorldError> {
        Self::with_codecs(config, schema, WorldCodecs::new())
    }

    /// Creates a new validated [`World`] using the built-in synthetic offline Stardew Valley
    /// `1.6.15` [`ProtocolSchema`] (convenient for higher-level crates that do not depend on
    /// `sdv-protocol` directly).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError`] if configuration invariants fail.
    pub fn new_offline(config: WorldConfig) -> Result<Self, WorldError> {
        Self::new(config, ProtocolSchema::synthetic_offline_1_6_15())
    }

    /// Creates a new validated [`World`] with explicit bundled `sdv-protocol` [`WorldCodecs`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError`] on invalid configuration or schema mismatch.
    pub fn with_codecs(
        config: WorldConfig,
        schema: ProtocolSchema,
        codecs: WorldCodecs,
    ) -> Result<Self, WorldError> {
        config.validate()?;
        schema
            .verify_protocol_version(&config.protocol_version)
            .map_err(|err| WorldError::SchemaMismatch(err.to_string()))?;

        let host = VirtualSystemHost::new(config.host.clone())?;
        let clock = WorldClock::new(config.clock.clone())?;
        verify_required_schema_types(&schema, &clock, &codecs, host.farmer_id())?;
        let day_sync = DaySyncCoordinator::new(config.day_sync)?;
        let registry = PlayerRegistry::new(config.slots.clone(), host.farmer_id())?;
        let mut locations = LocationRegistry::new(
            host.service_location().clone(),
            config.max_interior_instances,
        )?;
        for def in &config.initial_locations {
            let _ = locations.register_persistent(def.clone(), None)?;
        }

        Ok(Self {
            config,
            schema,
            codecs,
            now_ms: 0,
            host,
            clock,
            registry,
            locations,
            aoi: AoiRouter::new(),
            aoi_metrics: AoiRoutingMetrics::default(),
            known_locations_by_session: BTreeMap::new(),
            known_sessions_by_location: BTreeMap::new(),
            day_sync,
            next_day_is_raining: false,
            validation_metrics: DeltaValidationMetrics::default(),
            state_revision: 0,
            source_kind: WorldSourceKind::Runtime,
            metadata_json: "{}".to_owned(),
        })
    }

    /// Returns the monotonic durable state revision incremented on persistent world mutations.
    #[must_use]
    pub const fn state_revision(&self) -> u64 {
        self.state_revision
    }

    /// Returns how this world originated (`runtime`, `init`, or `import`).
    #[must_use]
    pub const fn source_kind(&self) -> WorldSourceKind {
        self.source_kind
    }

    /// Returns the raw serialized JSON object stored in `worlds.metadata_json`.
    #[must_use]
    pub fn metadata_json(&self) -> &str {
        &self.metadata_json
    }

    /// Decodes structured [`WorldProvenanceMetadata`] from [`Self::metadata_json`], or returns
    /// `Ok(None)` when the world was created directly at runtime without bootstrap provenance.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::Bootstrap`] if `metadata_json` contains malformed provenance metadata.
    pub fn provenance_metadata(&self) -> Result<Option<WorldProvenanceMetadata>, WorldError> {
        Ok(WorldProvenanceMetadata::from_metadata_json(
            &self.metadata_json,
        )?)
    }

    /// Looks up a persisted offline/last-saved [`PlayerProfile`] by [`FarmerId`].
    #[must_use]
    pub fn saved_player_profile(&self, farmer_id: FarmerId) -> Option<&PlayerProfile> {
        self.registry.saved_profile(farmer_id)
    }

    /// Iterates over all persisted [`PlayerProfile`]s in ascending [`FarmerId`] order.
    pub fn saved_player_profiles(&self) -> impl Iterator<Item = &PlayerProfile> {
        self.registry.saved_profiles()
    }

    /// Returns the number of persisted [`PlayerProfile`]s currently retained for rejoin.
    #[must_use]
    pub fn saved_player_profile_count(&self) -> usize {
        self.registry.saved_profile_count()
    }

    /// Returns the active [`WorldConfig`].
    #[must_use]
    pub const fn config(&self) -> &WorldConfig {
        &self.config
    }

    /// Returns the active [`ProtocolSchema`].
    #[must_use]
    pub const fn schema(&self) -> &ProtocolSchema {
        &self.schema
    }

    /// Returns the current virtual simulation timestamp in milliseconds.
    #[must_use]
    pub const fn now_ms(&self) -> u64 {
        self.now_ms
    }

    /// Returns the hidden [`VirtualSystemHost`].
    #[must_use]
    pub const fn host(&self) -> &VirtualSystemHost {
        &self.host
    }

    /// Returns a read-only view of the virtual [`WorldClock`].
    #[must_use]
    pub const fn clock(&self) -> &WorldClock {
        &self.clock
    }

    /// Returns a read-only view of the AFK-resilient [`DaySyncCoordinator`].
    #[must_use]
    pub const fn day_sync(&self) -> &DaySyncCoordinator {
        &self.day_sync
    }

    /// Returns cumulative [`DaySyncMetrics`].
    #[must_use]
    pub const fn day_sync_metrics(&self) -> DaySyncMetrics {
        self.day_sync.metrics()
    }

    /// Returns the weather (`isRaining`) currently scheduled for the next day rollover.
    #[must_use]
    pub const fn next_day_is_raining(&self) -> bool {
        self.next_day_is_raining
    }

    /// Returns the underlying [`PlayerRegistry`].
    #[must_use]
    pub const fn registry(&self) -> &PlayerRegistry {
        &self.registry
    }

    /// Returns the bidirectional [`AoiRouter`] index (`LocationId ↔ BTreeSet<SessionId>`).
    #[must_use]
    pub const fn aoi(&self) -> &AoiRouter {
        &self.aoi
    }

    /// Returns cumulative AOI packet routing metrics.
    #[must_use]
    pub const fn aoi_metrics(&self) -> AoiRoutingMetrics {
        self.aoi_metrics
    }

    /// Returns cumulative incoming delta validation and rollback metrics.
    #[must_use]
    pub const fn validation_metrics(&self) -> DeltaValidationMetrics {
        self.validation_metrics
    }

    /// Returns the authoritative [`LocationRegistry`] (persistent locations and interior instances).
    #[must_use]
    pub const fn locations(&self) -> &LocationRegistry {
        &self.locations
    }

    /// Looks up authoritative state for a registered location or interior instance.
    #[must_use]
    pub fn location_state(&self, location_id: &LocationId) -> Option<&LocationState> {
        self.locations.get(location_id)
    }

    /// Returns all online [`SessionId`]s currently occupying `location_id` in deterministic order.
    #[must_use]
    pub fn players_in_location(&self, location_id: &LocationId) -> Vec<SessionId> {
        self.aoi.recipients_in_location(location_id, None)
    }

    /// Returns the number of locations currently tracked as introduced (`LocationIntroduction (3)`)
    /// for `session_id` (`0` for unknown/disconnected sessions).
    #[must_use]
    pub fn known_location_count(&self, session_id: SessionId) -> usize {
        self.known_locations_by_session
            .get(&session_id)
            .map_or(0, BTreeMap::len)
    }

    /// Returns all active dynamic interior instance IDs cloned from `template_id`.
    #[must_use]
    pub fn interior_instances_of(&self, template_id: &LocationId) -> Vec<LocationId> {
        self.locations.instances_of(template_id)
    }

    /// Returns the number of active in-world players (never includes the virtual host or lobby
    /// sessions).
    #[must_use]
    pub fn online_player_count(&self) -> usize {
        self.registry.online_player_count()
    }

    /// Returns the number of pre-join lobby sessions currently tracked.
    #[must_use]
    pub fn lobby_session_count(&self) -> usize {
        self.registry.lobby_session_count()
    }

    /// Looks up an active in-world player by [`SessionId`].
    #[must_use]
    pub fn player_by_session(&self, session_id: SessionId) -> Option<&PlayerRecord> {
        self.registry.player_by_session(session_id)
    }

    /// Looks up an active in-world player by [`FarmerId`].
    #[must_use]
    pub fn player_by_farmer(&self, farmer_id: FarmerId) -> Option<&PlayerRecord> {
        self.registry.player_by_farmer(farmer_id)
    }

    /// Iterates over all active in-world players in deterministic order.
    pub fn online_players(&self) -> impl Iterator<Item = &PlayerRecord> {
        self.registry.online_players()
    }

    /// Returns the list of public persistent locations (guaranteed never to include the virtual
    /// host's hidden service location).
    #[must_use]
    pub fn public_locations(&self) -> &[LocationDefinition] {
        &self.config.initial_locations
    }

    /// Returns the next virtual timestamp (ms) when either a 45-second lobby timeout, a
    /// 10-minute `WorldClock` tick, or an active day-transition barrier deadline will fire, or
    /// `None` if completely idle.
    #[must_use]
    pub fn next_deadline_ms(&self) -> Option<u64> {
        let lobby_deadline = self
            .registry
            .next_lobby_deadline_ms(self.config.lobby_timeout_ms);
        let clock_deadline = if self.day_sync.is_transitioning() {
            None
        } else {
            self.clock
                .ms_until_next_tick(self.registry.online_player_count())
                .map(|delta| self.now_ms.saturating_add(delta))
        };
        let day_sync_deadline = if self.day_sync.is_transitioning() {
            self.day_sync.deadline_ms()
        } else if self.config.day_sync.auto_trigger_on_pass_out
            && self.clock.time_of_day() >= PASS_OUT_TIME
            && self.registry.online_player_count() > 0
        {
            Some(self.now_ms)
        } else {
            None
        };
        [lobby_deadline, clock_deadline, day_sync_deadline]
            .into_iter()
            .flatten()
            .min()
    }

    /// Processes an inbound client [`OutgoingMessage`] envelope for `session_id` using the default
    /// [`NoopDeltaPolicyHook`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::UnknownSession`], [`WorldError::InvalidSessionState`],
    /// [`WorldError::SpoofedFarmerId`], or packet/delta decoding errors.
    pub fn handle_client_envelope(
        &mut self,
        session_id: SessionId,
        envelope: &OutgoingMessage,
    ) -> Result<WorldStepOutput, WorldError> {
        self.handle_client_envelope_with_hook(session_id, envelope, &mut NoopDeltaPolicyHook)
    }

    /// Processes an inbound client [`OutgoingMessage`] envelope for `session_id` with an external
    /// [`DeltaPolicyHook`] (e.g. `valleyd-plugin` `EventBus`) invoked after core sanity checks and
    /// before mutating authoritative world state.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::UnknownSession`], [`WorldError::InvalidSessionState`],
    /// [`WorldError::SpoofedFarmerId`], or packet/delta decoding errors.
    pub fn handle_client_envelope_with_hook<H: DeltaPolicyHook + ?Sized>(
        &mut self,
        session_id: SessionId,
        envelope: &OutgoingMessage,
        hook: &mut H,
    ) -> Result<WorldStepOutput, WorldError> {
        if self.registry.lobby_session_mut(session_id).is_some() {
            return self.handle_lobby_envelope(session_id, envelope);
        }
        if self.registry.player_by_session(session_id).is_some() {
            return self.handle_in_world_envelope(session_id, envelope, hook);
        }
        Err(WorldError::UnknownSession(session_id))
    }

    /// Removes a disconnected session (lobby or in-world) idempotently, releasing reserved slots,
    /// removing it from [`AoiRouter`], cleaning up empty auto-cleanup interior instances, updating
    /// active sleep votes / day-transition barriers, and emitting [`WorldEvent::PlayerLeft`] for
    /// in-world players.
    pub fn on_session_disconnected(&mut self, session_id: SessionId) -> WorldStepOutput {
        self.on_session_disconnected_with_hook(session_id, &mut NoopDeltaPolicyHook)
    }

    /// Removes a disconnected session (lobby or in-world) idempotently, routing any resulting
    /// sleep-quorum day-transition start through `hook`.
    pub fn on_session_disconnected_with_hook<H: DeltaPolicyHook + ?Sized>(
        &mut self,
        session_id: SessionId,
        hook: &mut H,
    ) -> WorldStepOutput {
        let mut out = WorldStepOutput::default();
        if self.registry.remove_lobby_session(session_id).is_some() {
            debug!(%session_id, "lobby session disconnected and slots reclaimed");
            return out;
        }
        if self.remove_online_player_state(session_id, &mut out) {
            self.handle_day_sync_after_disconnect(session_id, hook, &mut out);
        }
        out
    }

    /// Authoritatively kicks an active in-world player, sending `ForceKick (23)` and
    /// [`WorldAction::DisconnectSession`], snapshotting their [`PlayerProfile`], cleaning up AOI
    /// / auto-cleanup interior instances, and advancing any active sleep vote or day barrier.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::UnknownSession`] if `session_id` is not an active in-world player, or
    /// packet encoding errors if `reason` exceeds string limits.
    pub fn kick_online_player(
        &mut self,
        session_id: SessionId,
        reason: Option<String>,
    ) -> Result<WorldStepOutput, WorldError> {
        self.kick_online_player_with_hook(session_id, reason, &mut NoopDeltaPolicyHook)
    }

    /// Authoritatively kicks an active in-world player, invoking `hook` if removing this player
    /// completes the remaining online players' sleep quorum and starts a day-transition barrier.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::UnknownSession`] if `session_id` is not an active in-world player, or
    /// packet encoding errors if `reason` exceeds string limits.
    pub fn kick_online_player_with_hook<H: DeltaPolicyHook + ?Sized>(
        &mut self,
        session_id: SessionId,
        reason: Option<String>,
        hook: &mut H,
    ) -> Result<WorldStepOutput, WorldError> {
        if self.registry.player_by_session(session_id).is_none() {
            return Err(WorldError::UnknownSession(session_id));
        }
        let kick = ForceKick {
            reason: reason.clone(),
        };
        let kick_env = self
            .codecs
            .handshake
            .force_kick
            .encode_envelope(self.host.farmer_id().0, &kick)?;
        let disconnect_reason = reason.unwrap_or_else(|| "Kicked by server".to_owned());

        let mut out = WorldStepOutput::default();
        out.actions.push(WorldAction::SendEnvelope {
            session_id,
            envelope: kick_env,
        });
        out.actions.push(WorldAction::DisconnectSession {
            session_id,
            reason: disconnect_reason,
        });
        if self.remove_online_player_state(session_id, &mut out) {
            self.handle_day_sync_after_disconnect(session_id, hook, &mut out);
        }
        Ok(out)
    }

    /// Advances the authoritative simulation by `dt_ms` virtual milliseconds (`FR-04.1`).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError`] if delta or day-sync packet encoding fails or calendar year
    /// overflows `i32::MAX`.
    pub fn tick(&mut self, dt_ms: u64) -> Result<WorldStepOutput, WorldError> {
        self.tick_with_hook(dt_ms, &mut NoopDeltaPolicyHook)
    }

    /// Advances the authoritative simulation by `dt_ms` virtual milliseconds, invoking `hook`
    /// before starting any automatic 02:00 day-transition barrier.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError`] if delta or day-sync packet encoding fails or calendar year
    /// overflows `i32::MAX`.
    pub fn tick_with_hook<H: DeltaPolicyHook + ?Sized>(
        &mut self,
        dt_ms: u64,
        hook: &mut H,
    ) -> Result<WorldStepOutput, WorldError> {
        self.now_ms = self.now_ms.saturating_add(dt_ms);
        let mut out = WorldStepOutput::default();

        // 1. Enforce 45-second lobby timeouts deterministically.
        let expired = self
            .registry
            .collect_expired_lobby_sessions(self.now_ms, self.config.lobby_timeout_ms);
        for (session_id, phase) in expired {
            warn!(%session_id, ?phase, "lobby session timed out");
            out.actions.push(WorldAction::DisconnectSession {
                session_id,
                reason: "Lobby timeout elapsed".to_owned(),
            });
            out.events
                .push(WorldEvent::SessionTimedOutInLobby { session_id, phase });
        }

        // 2. While a day barrier is active, freeze WorldClock and enforce hard AFK timeout.
        if self.day_sync.is_transitioning() {
            if self.day_sync.is_timed_out(self.now_ms) {
                self.finalize_day_transition(true, &mut out)?;
            }
            return Ok(out);
        }

        // 3. Advance virtual WorldClock using active in-world players only.
        let active_players = self.registry.online_player_count();
        let clock_step = self.clock.advance(dt_ms, active_players);
        if clock_step.ticks_advanced > 0 {
            self.bump_state_revision();
            out.events.push(WorldEvent::ClockAdvanced {
                previous_time: clock_step.previous_time_of_day,
                current_time: clock_step.current_time_of_day,
                ticks_advanced: clock_step.ticks_advanced,
            });
        }
        if clock_step.reached_pass_out {
            out.events.push(WorldEvent::PassOutTimeReached {
                date: self.clock.date(),
            });
        }

        // 4. Emit WorldDelta (12) if NetWorldState has unsynced changes.
        self.flush_world_delta(&mut out)?;

        // 5. Auto-trigger the 02:00 pass-out barrier if enabled and at least one player is online.
        if self.config.day_sync.auto_trigger_on_pass_out
            && self.clock.time_of_day() >= PASS_OUT_TIME
            && active_players > 0
        {
            let _ = self.start_day_transition_locked(
                DayTransitionTrigger::PassOutTimeReached,
                None,
                None,
                hook,
                &mut out,
            )?;
        }
        Ok(out)
    }

    pub(crate) fn handle_in_world_envelope<H: DeltaPolicyHook + ?Sized>(
        &mut self,
        session_id: SessionId,
        envelope: &OutgoingMessage,
        hook: &mut H,
    ) -> Result<WorldStepOutput, WorldError> {
        if matches!(
            envelope.message_type,
            MessageType::AvailableFarmhands
                | MessageType::PlayerIntroduction
                | MessageType::ServerIntroduction
                | MessageType::LocationIntroduction
                | MessageType::SmapiModContext
        ) {
            return Err(WorldError::InvalidSessionState {
                session_id,
                state: "InWorld",
                operation: "handshake_packet_while_in_world",
            });
        }

        match envelope.message_type {
            MessageType::FarmerDelta => self.handle_client_farmer_delta(session_id, envelope, hook),
            MessageType::WarpFarmer => self.handle_client_warp(session_id, envelope, hook),
            MessageType::LocationDelta => {
                self.handle_client_location_delta(session_id, envelope, hook)
            }
            MessageType::LocationMessage => {
                self.handle_client_location_message(session_id, envelope, hook)
            }
            MessageType::ChatMessage => self.handle_client_chat_message(session_id, envelope, hook),
            MessageType::SmapiModMessage => {
                self.handle_client_smapi_mod_message(session_id, envelope, hook)
            }
            MessageType::WorldDelta => self.handle_client_world_delta(session_id, envelope),
            MessageType::TeamDelta => self.handle_client_team_delta(session_id, envelope),
            MessageType::ReadySync => self.handle_client_ready_sync(session_id, envelope, hook),
            MessageType::NewDaySync => self.handle_client_new_day_sync(session_id, envelope),
            MessageType::StartNewDaySync => {
                self.handle_client_start_new_day_sync(session_id, envelope)
            }
            _ => {
                debug!(
                    %session_id,
                    message_type = ?envelope.message_type,
                    "ignoring unrouted in-world envelope"
                );
                Ok(WorldStepOutput::default())
            }
        }
    }

    pub(crate) fn verify_sender_identity(
        &self,
        session_id: SessionId,
        envelope: &OutgoingMessage,
    ) -> Result<(FarmerId, LocationId), WorldError> {
        let Some(player) = self.registry.player_by_session(session_id) else {
            return Err(WorldError::UnknownSession(session_id));
        };
        let actual = FarmerId(envelope.source_farmer_id);
        if actual != player.farmer_id {
            return Err(WorldError::SpoofedFarmerId {
                session_id,
                expected: player.farmer_id,
                actual,
            });
        }
        Ok((player.farmer_id, player.location.clone()))
    }

    pub(crate) fn remove_online_player_state(
        &mut self,
        session_id: SessionId,
        out: &mut WorldStepOutput,
    ) -> bool {
        let Some(player) = self.registry.remove_online_player(session_id) else {
            return false;
        };
        let _ = self.aoi.remove_session(session_id);
        self.forget_session_known_locations(session_id);
        self.bump_state_revision();
        info!(
            %session_id,
            farmer_id = %player.farmer_id,
            name = %player.name,
            location = %player.location,
            online = self.registry.online_player_count(),
            "player disconnected"
        );
        out.events.push(WorldEvent::PlayerLeft {
            session_id,
            farmer_id: player.farmer_id,
            location: player.location.clone(),
        });
        self.maybe_auto_cleanup_instance(&player.location, out);
        true
    }

    pub(crate) const fn bump_state_revision(&mut self) {
        self.state_revision = self.state_revision.saturating_add(1);
    }
}

pub(crate) fn verify_required_schema_types(
    schema: &ProtocolSchema,
    clock: &WorldClock,
    codecs: &WorldCodecs,
    host_farmer_id: FarmerId,
) -> Result<(), WorldError> {
    for required_type in [
        NET_WORLD_STATE_TYPE,
        GAME_LOCATION_TYPE,
        FARMER_TYPE,
        FARMER_TEAM_TYPE,
    ] {
        if schema.find_net_fields_type(required_type).is_none() {
            return Err(WorldError::SchemaMismatch(format!(
                "ProtocolSchema is missing `{required_type}`"
            )));
        }
    }
    let full = clock.build_full_world_delta(schema)?;
    let _ = clock.encode_world_delta_envelope(schema, &codecs.delta, host_farmer_id, &full)?;
    Ok(())
}
