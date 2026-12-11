//! Discovery, lobby lifecycle, dynamic virtual slots, and atomic player join for [`super::World`].

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use sdv_protocol::envelope::OutgoingMessage;
use sdv_protocol::handshake::{
    DiscoveryPayload, DiscoveryPayloadCodec, ServerHandshakeAction, ServerHandshakeMachine,
    ServerHandshakeState,
};
use sdv_protocol::packets::{ReadySyncKind, StartNewDaySync, StartNewDaySyncCodec};
use tracing::{debug, info};

use crate::day_sync::DayTransitionJoinPolicy;
use crate::error::WorldError;
use crate::location::LocationState;
use crate::player::{PlayerRecord, PlayerRejoinParams, PlayerSpawnParams, normalize_farmer_name};
use crate::types::{FarmerId, LocationId, SessionId};

use super::{World, WorldAction, WorldEvent, WorldStepOutput};

impl World {
    /// Encodes the SDV `DiscoveryResponse (137)` payload for this server.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::Handshake`] if discovery payload limits are exceeded.
    pub fn build_discovery_response(&self) -> Result<Bytes, WorldError> {
        let payload =
            DiscoveryPayload::new(&self.config.protocol_version, &self.config.server_name);
        Ok(self.codecs.handshake.discovery.encode_discovery(&payload)?)
    }

    /// Registers a newly connected transport session in the pre-`AvailableFarmhands` pending
    /// lobby phase, starting the 45-second lobby timer.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::SessionAlreadyExists`] or [`WorldError::LobbyFull`].
    pub fn register_pending_session(&mut self, session_id: SessionId) -> Result<(), WorldError> {
        let machine = ServerHandshakeMachine::with_codecs(
            self.config.handshake_config(),
            self.codecs.handshake,
        );
        self.registry
            .register_lobby_session(session_id, self.now_ms, machine)
    }

    /// Allocates compact virtual login slot(s) and emits `AvailableFarmhands (9)` for a pending
    /// session, or kicks it via `ForceKick (23)` if the server has reached `max_players`.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::UnknownSession`], [`WorldError::InvalidSessionState`],
    /// [`WorldError::SlotAllocationExhausted`], or handshake codec errors.
    pub fn send_available_farmhands(
        &mut self,
        session_id: SessionId,
    ) -> Result<WorldStepOutput, WorldError> {
        self.send_available_farmhands_for_farmers(session_id, &[])
    }

    /// Allocates lobby slots offering specific persisted `preferred_saved` farmer profiles (when
    /// offline and unclaimed) plus virtual slots, enabling controlled rejoin under
    /// [`crate::SlotBindingPolicy::StrictAssignedSlot`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::UnknownSession`], [`WorldError::InvalidSessionState`],
    /// [`WorldError::SlotAllocationExhausted`], or handshake codec errors.
    pub fn send_available_farmhands_for_farmers(
        &mut self,
        session_id: SessionId,
        preferred_saved: &[FarmerId],
    ) -> Result<WorldStepOutput, WorldError> {
        let Some(lobby) = self.registry.lobby_session_mut(session_id) else {
            if self.registry.player_by_session(session_id).is_some() {
                return Err(WorldError::InvalidSessionState {
                    session_id,
                    state: "InWorld",
                    operation: "send_available_farmhands",
                });
            }
            return Err(WorldError::UnknownSession(session_id));
        };
        if !matches!(lobby.machine.state(), ServerHandshakeState::Connected) {
            return Err(WorldError::InvalidSessionState {
                session_id,
                state: lobby.machine.state().label(),
                operation: "send_available_farmhands",
            });
        }

        if self.should_reject_join_during_transition() {
            return self.kick_lobby_session(
                session_id,
                Some("Day transition in progress; please reconnect shortly".to_owned()),
            );
        }
        if self.registry.is_full() {
            return self.kick_lobby_session(session_id, Some(self.server_full_reason()));
        }

        let slots = self
            .registry
            .allocate_slots_for_lobby_with_saved(session_id, preferred_saved)?;
        let avail = self
            .registry
            .build_available_farmhands(self.clock.date(), &slots);
        let now_ms = self.now_ms;

        let envelope = match self.registry.lobby_session_mut(session_id) {
            Some(lobby) => match lobby.machine.send_available_farmhands(now_ms, &avail) {
                Ok(env) => env,
                Err(err) => {
                    let _ = self.registry.remove_lobby_session(session_id);
                    return Err(WorldError::Handshake(err));
                }
            },
            None => return Err(WorldError::UnknownSession(session_id)),
        };

        debug!(%session_id, slot_count = slots.len(), "sent AvailableFarmhands virtual slots");
        Ok(WorldStepOutput {
            actions: vec![WorldAction::SendEnvelope {
                session_id,
                envelope,
            }],
            events: vec![WorldEvent::SessionEnteredLobby {
                session_id,
                reserved_slots: slots,
            }],
        })
    }

    /// Registers a newly connected client and immediately transmits `AvailableFarmhands (9)` with
    /// compact virtual login slot(s), or rejects it cleanly with `ForceKick (23)` when full.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::SessionAlreadyExists`], [`WorldError::LobbyFull`], or codec errors.
    pub fn on_session_connected(
        &mut self,
        session_id: SessionId,
    ) -> Result<WorldStepOutput, WorldError> {
        self.on_session_connected_for_farmers(session_id, &[])
    }

    /// Registers a newly connected client and transmits `AvailableFarmhands (9)` bound to
    /// `preferred_saved` persisted profiles (when available) plus virtual slots.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::SessionAlreadyExists`], [`WorldError::LobbyFull`], or codec errors.
    pub fn on_session_connected_for_farmers(
        &mut self,
        session_id: SessionId,
        preferred_saved: &[FarmerId],
    ) -> Result<WorldStepOutput, WorldError> {
        if self.registry.contains_session(session_id) {
            return Err(WorldError::SessionAlreadyExists(session_id));
        }
        if self.should_reject_join_during_transition() {
            return self.reject_connection_with_reason(
                session_id,
                "Day transition in progress; please reconnect shortly".to_owned(),
            );
        }
        if self.registry.is_full() {
            return self.reject_connection_with_reason(session_id, self.server_full_reason());
        }
        self.register_pending_session(session_id)?;
        self.send_available_farmhands_for_farmers(session_id, preferred_saved)
    }

    /// Explicitly kicks a pre-join lobby session via `ForceKick (23)` and reclaims its slots.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::UnknownSession`] or handshake encoding errors.
    pub fn kick_lobby_session(
        &mut self,
        session_id: SessionId,
        reason: Option<String>,
    ) -> Result<WorldStepOutput, WorldError> {
        let Some(mut lobby) = self.registry.remove_lobby_session(session_id) else {
            return Err(WorldError::UnknownSession(session_id));
        };
        let envelope = lobby.machine.kick_in_lobby(reason.clone())?;
        let disconnect_reason = reason
            .clone()
            .unwrap_or_else(|| "Kicked in lobby".to_owned());
        info!(%session_id, reason = %disconnect_reason, "kicked lobby session via ForceKick");
        Ok(WorldStepOutput {
            actions: vec![
                WorldAction::SendEnvelope {
                    session_id,
                    envelope,
                },
                WorldAction::DisconnectSession {
                    session_id,
                    reason: disconnect_reason,
                },
            ],
            events: vec![WorldEvent::SessionKickedInLobby { session_id, reason }],
        })
    }

    pub(crate) const fn should_reject_join_during_transition(&self) -> bool {
        self.day_sync.is_transitioning()
            && matches!(
                self.config.day_sync.join_policy,
                DayTransitionJoinPolicy::RejectInLobby
            )
    }

    fn server_full_reason(&self) -> String {
        format!(
            "Server is full ({}/{})",
            self.registry.online_player_count(),
            self.config.slots.max_players
        )
    }

    fn reject_connection_with_reason(
        &self,
        session_id: SessionId,
        reason: String,
    ) -> Result<WorldStepOutput, WorldError> {
        let mut temp_machine = ServerHandshakeMachine::with_codecs(
            self.config.handshake_config(),
            self.codecs.handshake,
        );
        let envelope = temp_machine.kick_in_lobby(Some(reason.clone()))?;
        info!(%session_id, reason = %reason, "rejected connection in lobby");
        Ok(WorldStepOutput {
            actions: vec![
                WorldAction::SendEnvelope {
                    session_id,
                    envelope,
                },
                WorldAction::DisconnectSession {
                    session_id,
                    reason: reason.clone(),
                },
            ],
            events: vec![WorldEvent::SessionKickedInLobby {
                session_id,
                reason: Some(reason),
            }],
        })
    }

    pub(crate) fn handle_lobby_envelope(
        &mut self,
        session_id: SessionId,
        envelope: &OutgoingMessage,
    ) -> Result<WorldStepOutput, WorldError> {
        let action = match self.registry.lobby_session_mut(session_id) {
            Some(lobby) => lobby.machine.handle_client_envelope(envelope)?,
            None => return Err(WorldError::UnknownSession(session_id)),
        };

        match action {
            ServerHandshakeAction::SmapiContextAccepted(ctx) => {
                debug!(%session_id, mods = ctx.mods.len(), "accepted SMAPI mod context");
                Ok(WorldStepOutput {
                    actions: Vec::new(),
                    events: vec![WorldEvent::SessionSmapiDetected {
                        session_id,
                        mod_count: ctx.mods.len(),
                    }],
                })
            }
            ServerHandshakeAction::KickInLobby { envelope, reason } => {
                let _ = self.registry.remove_lobby_session(session_id);
                let disconnect_reason = reason
                    .clone()
                    .unwrap_or_else(|| "Rejected by lobby policy".to_owned());
                info!(%session_id, reason = %disconnect_reason, "rejected lobby session");
                Ok(WorldStepOutput {
                    actions: vec![
                        WorldAction::SendEnvelope {
                            session_id,
                            envelope,
                        },
                        WorldAction::DisconnectSession {
                            session_id,
                            reason: disconnect_reason,
                        },
                    ],
                    events: vec![WorldEvent::SessionKickedInLobby { session_id, reason }],
                })
            }
            ServerHandshakeAction::PlayerIntroduced {
                farmer_id,
                farmer_name,
                smapi_context,
                ..
            } => self.complete_player_join(
                session_id,
                farmer_id,
                farmer_name.as_deref(),
                smapi_context,
            ),
        }
    }

    fn complete_player_join(
        &mut self,
        session_id: SessionId,
        requested_farmer_id: Option<i64>,
        requested_name: Option<&str>,
        smapi_context: Option<sdv_protocol::smapi::SmapiModContext>,
    ) -> Result<WorldStepOutput, WorldError> {
        if self.should_reject_join_during_transition() {
            return self.kick_lobby_session(
                session_id,
                Some("Day transition in progress; please reconnect shortly".to_owned()),
            );
        }
        if self.registry.is_full() {
            return self.kick_lobby_session(session_id, Some(self.server_full_reason()));
        }

        let farmer_id = match self
            .registry
            .resolve_joining_farmer_id(session_id, requested_farmer_id)
        {
            Ok(id) => id,
            Err(reason) => return self.kick_lobby_session(session_id, Some(reason)),
        };

        let is_smapi = smapi_context.is_some();
        let record =
            self.build_joining_player_record(session_id, farmer_id, requested_name, smapi_context)?;
        let location = record.location.clone();
        let name = record.name.clone();

        let server_intro = self
            .host
            .build_server_introduction(&self.clock, self.config.wallet);
        let (loc_intros, known_map) = self.build_initial_location_introductions_for(&location);
        let (active_start_env, sleep_update_env) = self.prepare_join_day_sync_envelopes()?;

        // Stage handshake state transitions on a clone so codec failures never wedge lobby state.
        let mut actions = Vec::with_capacity(2 + loc_intros.len());
        let staged_machine = {
            let Some(lobby) = self.registry.lobby_session_mut(session_id) else {
                return Err(WorldError::UnknownSession(session_id));
            };
            let mut staged = lobby.machine.clone();
            let s_env = staged.send_server_introduction(&server_intro)?;
            actions.push(WorldAction::SendEnvelope {
                session_id,
                envelope: s_env,
            });
            for loc in &loc_intros {
                let l_env = staged.send_location_introduction(loc)?;
                actions.push(WorldAction::SendEnvelope {
                    session_id,
                    envelope: l_env,
                });
            }
            staged.complete_join()?;
            staged
        };
        if let Some(lobby) = self.registry.lobby_session_mut(session_id) {
            lobby.machine = staged_machine;
        }

        self.registry.promote_to_online(session_id, record)?;
        let _ = self.aoi.insert_session(session_id, location.clone());
        self.record_session_known_locations(session_id, known_map);
        self.bump_state_revision();

        let mut events = vec![WorldEvent::PlayerJoined {
            session_id,
            farmer_id,
            name: name.clone(),
            location: location.clone(),
            is_smapi,
        }];
        self.apply_join_day_sync_effects(
            session_id,
            farmer_id,
            active_start_env,
            sleep_update_env,
            &mut actions,
            &mut events,
        );

        info!(
            %session_id,
            %farmer_id,
            %name,
            %location,
            is_smapi,
            online = self.registry.online_player_count(),
            "player joined world"
        );
        Ok(WorldStepOutput { actions, events })
    }

    fn prepare_join_day_sync_envelopes(
        &self,
    ) -> Result<(Option<OutgoingMessage>, Option<OutgoingMessage>), WorldError> {
        let active_start_env = self
            .day_sync
            .active_start_packet_params(self.now_ms)
            .map(|(day_epoch, forced_pass_out, remaining_ms)| {
                let pkt = StartNewDaySync::new(day_epoch, forced_pass_out, remaining_ms);
                self.codecs
                    .day_sync
                    .start_new_day_sync
                    .encode_envelope(self.host.farmer_id().0, &pkt)
            })
            .transpose()?;
        let sleep_update_env =
            if !self.day_sync.is_transitioning() && !self.day_sync.sleeping_sessions().is_empty() {
                let online_after = self.registry.online_player_count().saturating_add(1);
                let sleeping = self.day_sync.sleeping_sessions().len();
                let required = self.day_sync.required_sleep_count(online_after);
                Some(self.encode_sleep_ready_sync(ReadySyncKind::Update, sleeping, required)?)
            } else {
                None
            };
        Ok((active_start_env, sleep_update_env))
    }

    fn apply_join_day_sync_effects(
        &mut self,
        session_id: SessionId,
        farmer_id: FarmerId,
        active_start_env: Option<OutgoingMessage>,
        sleep_update_env: Option<OutgoingMessage>,
        actions: &mut Vec<WorldAction>,
        events: &mut Vec<WorldEvent>,
    ) {
        if let Some(start_env) = active_start_env {
            if let Some(day_epoch) = self.day_sync.record_join_during_transition(session_id) {
                actions.push(WorldAction::SendEnvelope {
                    session_id,
                    envelope: start_env,
                });
                events.push(WorldEvent::PlayerJoinedDuringDayTransition {
                    session_id,
                    farmer_id,
                    day_epoch,
                });
            }
        } else if let Some(update_env) = sleep_update_env {
            let recipients = self.registry.online_session_ids();
            if !recipients.is_empty() {
                actions.push(WorldAction::BroadcastEnvelope {
                    recipients,
                    envelope: update_env,
                });
            }
        }
    }

    fn build_joining_player_record(
        &self,
        session_id: SessionId,
        farmer_id: FarmerId,
        requested_name: Option<&str>,
        smapi_context: Option<sdv_protocol::smapi::SmapiModContext>,
    ) -> Result<PlayerRecord, WorldError> {
        let initial_budget_px = f64::from(self.config.validation.position_burst_tolerance_px);
        if let Some(saved) = self.registry.saved_profile(farmer_id).cloned() {
            let saved_loc_state = self
                .locations
                .get(&saved.location)
                .filter(|_| !self.host.is_service_location(&saved.location));
            let generation_matches = saved_loc_state.is_some_and(|state| {
                saved
                    .location_generation
                    .is_none_or(|loc_gen| loc_gen == state.generation())
            });
            let owner_permitted = saved_loc_state.is_some_and(|state| {
                !self.config.validation.enforce_instance_ownership
                    || state.owner().is_none_or(|owner| owner == farmer_id)
            });
            let (spawn_location, reset_position_to_spawn) = if generation_matches && owner_permitted
            {
                (saved.location.clone(), false)
            } else {
                (self.config.spawn_location.clone(), true)
            };
            let location_generation = self
                .locations
                .get(&spawn_location)
                .map(LocationState::generation);
            let stale_field_indices = if reset_position_to_spawn {
                self.collect_warp_stale_farmer_field_indices()
            } else {
                Vec::new()
            };
            return PlayerRecord::from_profile(PlayerRejoinParams {
                session_id,
                profile: saved,
                spawn_location,
                location_generation,
                reset_position_to_spawn,
                stale_field_indices,
                joined_at_ms: self.now_ms,
                smapi_context,
                initial_budget_px,
            });
        }
        let name = normalize_farmer_name(requested_name, farmer_id);
        let location_generation = self
            .locations
            .get(&self.config.spawn_location)
            .map(LocationState::generation);
        Ok(PlayerRecord::new_spawned(PlayerSpawnParams {
            session_id,
            farmer_id,
            name,
            location: self.config.spawn_location.clone(),
            location_generation,
            joined_at_ms: self.now_ms,
            smapi_context,
            initial_health: self.config.validation.default_farmer_health,
            initial_max_health: self.config.validation.default_farmer_max_health,
            initial_max_stamina: self.config.validation.default_farmer_max_stamina,
            initial_max_items: self.config.validation.default_farmer_max_items,
            initial_budget_px,
        }))
    }

    fn build_initial_location_introductions_for(
        &self,
        player_spawn: &LocationId,
    ) -> (
        Vec<sdv_protocol::handshake::LocationIntroduction>,
        BTreeMap<LocationId, u64>,
    ) {
        let mut intros = Vec::with_capacity(self.config.initial_locations.len() + 1);
        let mut known = BTreeMap::new();
        let mut emitted = BTreeSet::new();

        if let Some(state) = self.locations.get(player_spawn) {
            intros.push(state.to_location_introduction());
            known.insert(player_spawn.clone(), state.generation());
            emitted.insert(player_spawn.clone());
        }

        let ordered = self
            .config
            .initial_locations
            .iter()
            .filter(|def| def.id == self.config.spawn_location)
            .chain(
                self.config
                    .initial_locations
                    .iter()
                    .filter(|def| def.id != self.config.spawn_location),
            );
        for def in ordered {
            if !emitted.insert(def.id.clone()) {
                continue;
            }
            if let Some(state) = self.locations.get(&def.id) {
                intros.push(state.to_location_introduction());
                known.insert(def.id.clone(), state.generation());
            } else {
                intros.push(def.to_synthetic_introduction());
            }
        }
        (intros, known)
    }
}
