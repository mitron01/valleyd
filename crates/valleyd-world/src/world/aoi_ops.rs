//! Location registry facade, interior instancing, AOI warp routing, and `LocationMessage (7)`
//! handling for [`super::World`].

use std::collections::BTreeMap;

use sdv_protocol::envelope::{MessageType, OutgoingMessage};
use sdv_protocol::handshake::LocationIntroductionCodec;
use sdv_protocol::netcode::{NetFieldsDelta, NetFieldsDeltaCodec, NetRootDocument};
use sdv_protocol::packets::{
    FacingDirection, LocationDeltaPacket, LocationDeltaPacketCodec, LocationMessage,
    LocationMessageCodec, LocationMessagePayload, WarpFarmer, WarpFarmerCodec,
};
use tracing::{info, warn};

use crate::error::WorldError;
use crate::location::{
    GAME_LOCATION_TYPE, InstanceDestroyReason, InteriorInstanceSpec, LocationState,
};
use crate::player::PlayerWarpUpdate;
use crate::types::{FarmerId, LocationDefinition, LocationId, SessionId};
use crate::validation::{
    DeltaDecision, DeltaPolicyHook, DeltaValidationContext, WarpDecisionTarget,
    compute_post_client_warp_budget, warp_tiles_within_bounds,
};

use super::{
    LocationPacketRejectReason, WarpRejectReason, World, WorldAction, WorldEvent, WorldStepOutput,
};

impl World {
    /// Registers a new persistent location (using a clean-room synthetic `<GameLocation>`
    /// snapshot) so players can warp into it or instantiate interiors from it (`FR-04.4`).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`], [`WorldError::ReservedHostLocation`], or
    /// [`WorldError::LocationAlreadyExists`].
    pub fn register_location(&mut self, definition: LocationDefinition) -> Result<(), WorldError> {
        let _ = self
            .locations
            .register_persistent(definition.clone(), None)?;
        self.record_persistent_definition(definition);
        self.bump_state_revision();
        Ok(())
    }

    /// Registers a new persistent location with an explicit clean-room [`NetRootDocument`]
    /// snapshot (`LocationIntroduction (3)` template).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`], [`WorldError::ReservedHostLocation`], or
    /// [`WorldError::LocationAlreadyExists`].
    pub fn register_location_with_snapshot(
        &mut self,
        definition: LocationDefinition,
        snapshot: NetRootDocument,
    ) -> Result<(), WorldError> {
        let _ = self
            .locations
            .register_persistent(definition.clone(), Some(snapshot))?;
        self.record_persistent_definition(definition);
        self.bump_state_revision();
        Ok(())
    }

    /// Creates an independent dynamic copy of a registered indoor interior template (`FR-04.4`).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::UnknownLocation`], [`WorldError::ReservedHostLocation`],
    /// [`WorldError::LocationNotInstantiable`], [`WorldError::LocationAlreadyExists`],
    /// [`WorldError::InvalidLocationId`], or [`WorldError::InstanceLimitReached`].
    pub fn create_interior_instance(
        &mut self,
        spec: InteriorInstanceSpec,
    ) -> Result<(LocationId, WorldStepOutput), WorldError> {
        let template_id = spec.template_id.clone();
        let owner = spec.owner;
        let (location_id, generation) = self.locations.create_interior_instance(spec)?;
        self.bump_state_revision();
        info!(%location_id, %template_id, generation, "created interior location instance");
        let output = WorldStepOutput {
            actions: Vec::new(),
            events: vec![WorldEvent::InteriorInstanceCreated {
                location_id: location_id.clone(),
                template_id,
                owner,
                generation,
            }],
        };
        Ok((location_id, output))
    }

    /// Explicitly destroys an empty dynamic interior instance (`FR-04.4`).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::UnknownLocation`], [`WorldError::CannotDestroyPersistentLocation`],
    /// or [`WorldError::LocationOccupied`] if one or more players are still inside.
    pub fn destroy_interior_instance(
        &mut self,
        location_id: &LocationId,
    ) -> Result<WorldStepOutput, WorldError> {
        let occupants = self.aoi.location_population(location_id);
        if occupants > 0 {
            return Err(WorldError::LocationOccupied {
                location_id: location_id.clone(),
                occupants,
            });
        }
        let template_id = self.locations.destroy_interior_instance(location_id)?;
        self.forget_location_for_all_sessions(location_id);
        self.bump_state_revision();
        info!(%location_id, %template_id, "destroyed interior location instance");
        Ok(WorldStepOutput {
            actions: Vec::new(),
            events: vec![WorldEvent::InteriorInstanceDestroyed {
                location_id: location_id.clone(),
                template_id,
                reason: InstanceDestroyReason::Explicit,
            }],
        })
    }

    /// Authoritatively warps an online player to `target`, lazily sending `LocationIntroduction (3)`
    /// if the player has not yet seen the target's current generation, updating [`crate::AoiRouter`],
    /// and notifying only AOI peers in the source and destination locations (`O(k)`).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::UnknownSession`], [`WorldError::ReservedHostLocation`],
    /// [`WorldError::UnknownLocation`], [`WorldError::InvalidFacing`], or codec errors.
    pub fn warp_player(
        &mut self,
        session_id: SessionId,
        target: LocationId,
        tile_x: i32,
        tile_y: i32,
        facing: FacingDirection,
    ) -> Result<WorldStepOutput, WorldError> {
        if let FacingDirection::Unknown(raw) = facing {
            return Err(WorldError::InvalidFacing(raw));
        }
        self.execute_warp(session_id, target, tile_x, tile_y, facing, false)
    }

    /// Applies and broadcasts a server-originated `GameLocation` `NetFieldsDelta` (`LocationDelta (6)`)
    /// strictly to all players currently inside `location_id` (`O(k)`).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::ReservedHostLocation`], [`WorldError::UnknownLocation`], or
    /// netcode/packet encoding errors.
    pub fn broadcast_location_delta(
        &mut self,
        location_id: &LocationId,
        delta: &NetFieldsDelta,
    ) -> Result<WorldStepOutput, WorldError> {
        if location_id == self.host.service_location() {
            return Err(WorldError::ReservedHostLocation(location_id.clone()));
        }
        let Some(loc_state) = self.locations.get(location_id) else {
            return Err(WorldError::UnknownLocation(location_id.clone()));
        };
        let resolved_type = self
            .schema
            .find_net_fields_type(&delta.type_name)
            .map(|schema_type| schema_type.type_name.as_str());
        if resolved_type != Some(GAME_LOCATION_TYPE) {
            return Err(WorldError::SchemaMismatch(format!(
                "LocationDelta requires `{GAME_LOCATION_TYPE}` delta, got `{}`",
                delta.type_name
            )));
        }
        if delta.is_empty() {
            return Ok(WorldStepOutput::default());
        }

        let is_structure = loc_state.definition().is_structure;
        let raw_delta = self
            .codecs
            .delta
            .encode_delta_to_bytes(&self.schema, delta)?;
        let packet = LocationDeltaPacket::new(location_id.as_str(), is_structure, raw_delta);
        let envelope = self
            .codecs
            .location_delta
            .encode_envelope(self.host.farmer_id().0, &packet)?;

        if let Some(state_mut) = self.locations.get_mut(location_id) {
            let _ = state_mut.apply_delta(delta);
        }
        self.bump_state_revision();

        let recipients = self.aoi.recipients_in_location(location_id, None);
        let mut out = WorldStepOutput::default();
        if !recipients.is_empty() {
            self.aoi_metrics.recipient_deliveries = self
                .aoi_metrics
                .recipient_deliveries
                .saturating_add(recipients.len() as u64);
            out.actions.push(WorldAction::BroadcastEnvelope {
                recipients,
                envelope,
            });
        }
        self.aoi_metrics.location_deltas_routed =
            self.aoi_metrics.location_deltas_routed.saturating_add(1);
        Ok(out)
    }

    /// Broadcasts a server-originated `LocationMessage (7)` strictly to all players currently
    /// inside `location_id` (`O(k)`).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::ReservedHostLocation`], [`WorldError::UnknownLocation`],
    /// [`WorldError::InvalidLocationId`], or packet encoding errors.
    pub fn broadcast_location_message(
        &mut self,
        location_id: &LocationId,
        message: &LocationMessage,
    ) -> Result<WorldStepOutput, WorldError> {
        if location_id == self.host.service_location() {
            return Err(WorldError::ReservedHostLocation(location_id.clone()));
        }
        let Some(loc_state) = self.locations.get(location_id) else {
            return Err(WorldError::UnknownLocation(location_id.clone()));
        };
        let is_structure = loc_state.definition().is_structure;
        let canonical = match &message.payload {
            LocationMessagePayload::Scoped {
                location_name,
                body,
                ..
            } => {
                if location_name != location_id.as_str() {
                    return Err(WorldError::InvalidLocationId(format!(
                        "scoped LocationMessage target `{location_name}` does not match `{location_id}`"
                    )));
                }
                LocationMessage::scoped(location_id.as_str(), is_structure, body.clone())
            }
            LocationMessagePayload::Raw(raw) => LocationMessage::raw(raw.clone()),
        };

        let envelope = self
            .codecs
            .location_message
            .encode_envelope(self.host.farmer_id().0, &canonical)?;
        if let Some(state_mut) = self.locations.get_mut(location_id) {
            state_mut.record_message();
        }
        self.bump_state_revision();
        let recipients = self.aoi.recipients_in_location(location_id, None);
        let mut out = WorldStepOutput::default();
        if !recipients.is_empty() {
            self.aoi_metrics.recipient_deliveries = self
                .aoi_metrics
                .recipient_deliveries
                .saturating_add(recipients.len() as u64);
            out.actions.push(WorldAction::BroadcastEnvelope {
                recipients,
                envelope,
            });
        }
        self.aoi_metrics.location_messages_routed =
            self.aoi_metrics.location_messages_routed.saturating_add(1);
        if canonical.is_raw() {
            self.aoi_metrics.raw_location_messages_routed = self
                .aoi_metrics
                .raw_location_messages_routed
                .saturating_add(1);
        }
        Ok(out)
    }

    pub(crate) fn handle_client_warp<H: DeltaPolicyHook + ?Sized>(
        &mut self,
        session_id: SessionId,
        envelope: &OutgoingMessage,
        hook: &mut H,
    ) -> Result<WorldStepOutput, WorldError> {
        let (farmer_id, current_location) = self.verify_sender_identity(session_id, envelope)?;
        let warp = self.codecs.warp.decode_envelope(envelope)?;

        if self.day_sync.is_transitioning() {
            return self.reject_client_warp(
                session_id,
                warp.location_name,
                WarpRejectReason::DayTransitionInProgress,
            );
        }
        let target_id =
            match self.validate_client_warp_basics(session_id, &current_location, &warp)? {
                Ok(id) => id,
                Err(reason) => {
                    return self.reject_client_warp(session_id, warp.location_name, reason);
                }
            };

        let mut warp_target = WarpDecisionTarget {
            target_location: target_id.clone(),
            tile_x: warp.tile_x,
            tile_y: warp.tile_y,
            facing: warp.facing,
        };
        let decision = {
            let Some(player) = self.registry.player_by_session(session_id) else {
                return Err(WorldError::UnknownSession(session_id));
            };
            let Some(target_state) = self.locations.get(&target_id) else {
                return Err(WorldError::UnknownLocation(target_id));
            };
            let ctx = DeltaValidationContext {
                now_ms: self.now_ms,
                session_id,
                farmer_id,
                location: &current_location,
                player,
                location_state: self.locations.get(&current_location),
            };
            hook.intercept_warp(&ctx, target_state, &mut warp_target)
        };
        if let DeltaDecision::Reject { reason } = decision {
            self.validation_metrics.policy_rejections =
                self.validation_metrics.policy_rejections.saturating_add(1);
            warn!(%session_id, %farmer_id, target = %target_id, %reason, "policy hook rejected client warp");
            return self.reject_client_warp(
                session_id,
                warp.location_name,
                WarpRejectReason::RejectedByPolicy,
            );
        }
        if !self.validate_plugin_warp_target(&warp_target) {
            self.validation_metrics.policy_rejections =
                self.validation_metrics.policy_rejections.saturating_add(1);
            warn!(
                %session_id,
                %farmer_id,
                target = %warp_target.target_location,
                "plugin-modified warp target violated world invariants"
            );
            return self.reject_client_warp(
                session_id,
                warp_target.target_location.as_str().to_owned(),
                WarpRejectReason::RejectedByPolicy,
            );
        }

        self.execute_warp(
            session_id,
            warp_target.target_location,
            warp_target.tile_x,
            warp_target.tile_y,
            warp_target.facing,
            true,
        )
    }

    fn validate_plugin_warp_target(&self, target: &WarpDecisionTarget) -> bool {
        if target.target_location == *self.host.service_location() {
            return false;
        }
        if !self.locations.contains(&target.target_location) {
            return false;
        }
        if !warp_tiles_within_bounds(&self.config.validation, target.tile_x, target.tile_y) {
            return false;
        }
        !matches!(target.facing, FacingDirection::Unknown(_))
    }

    fn validate_client_warp_basics(
        &self,
        session_id: SessionId,
        current_location: &LocationId,
        warp: &WarpFarmer,
    ) -> Result<Result<LocationId, WarpRejectReason>, WorldError> {
        let Ok(target_id) = LocationId::new(&warp.location_name) else {
            return Ok(Err(WarpRejectReason::InvalidLocationName));
        };
        if target_id == *self.host.service_location() {
            return Ok(Err(WarpRejectReason::ReservedHostLocation));
        }
        if !self.locations.contains(&target_id) {
            return Ok(Err(WarpRejectReason::UnknownLocation));
        }
        if !warp_tiles_within_bounds(&self.config.validation, warp.tile_x, warp.tile_y) {
            return Ok(Err(WarpRejectReason::CoordinatesOutOfBounds));
        }
        if matches!(warp.facing, FacingDirection::Unknown(_)) {
            return Ok(Err(WarpRejectReason::InvalidFacing));
        }
        if target_id == *current_location && !self.config.validation.allow_client_same_location_warp
        {
            return Ok(Err(WarpRejectReason::SameLocationWarpDisallowed));
        }
        let Some(player) = self.registry.player_by_session(session_id) else {
            return Err(WorldError::UnknownSession(session_id));
        };
        if self.config.validation.min_client_warp_interval_ms > 0
            && let Some(prev_warp_ms) = player.last_client_warp_ms
            && self.now_ms.saturating_sub(prev_warp_ms)
                < self.config.validation.min_client_warp_interval_ms
        {
            return Ok(Err(WarpRejectReason::WarpCooldownActive));
        }
        Ok(Ok(target_id))
    }

    fn reject_client_warp(
        &mut self,
        session_id: SessionId,
        target_location: String,
        reason: WarpRejectReason,
    ) -> Result<WorldStepOutput, WorldError> {
        let Some(player) = self.registry.player_by_session(session_id) else {
            return Err(WorldError::UnknownSession(session_id));
        };
        let farmer_id = player.farmer_id;
        let authoritative_loc = player.location.clone();
        let is_structure = self
            .locations
            .get(&authoritative_loc)
            .is_some_and(|loc| loc.definition().is_structure);
        let corrective = WarpFarmer {
            location_name: authoritative_loc.as_str().to_owned(),
            tile_x: player.tile_x,
            tile_y: player.tile_y,
            facing: player.facing,
            is_structure,
        };
        let envelope = self.codecs.warp.encode_envelope(farmer_id.0, &corrective)?;

        self.aoi_metrics.unauthorized_warps_rejected = self
            .aoi_metrics
            .unauthorized_warps_rejected
            .saturating_add(1);
        warn!(%session_id, %farmer_id, %target_location, ?reason, "rejected client warp");
        Ok(WorldStepOutput {
            actions: vec![WorldAction::SendEnvelope {
                session_id,
                envelope,
            }],
            events: vec![WorldEvent::WarpRejected {
                session_id,
                farmer_id,
                target_location,
                reason,
            }],
        })
    }

    fn encode_warp_envelopes(
        &self,
        session_id: SessionId,
        farmer_id: FarmerId,
        target_state: &LocationState,
        tile_x: i32,
        tile_y: i32,
        facing: FacingDirection,
    ) -> Result<(Option<OutgoingMessage>, OutgoingMessage), WorldError> {
        let target_id = &target_state.definition().id;
        let target_generation = target_state.generation();
        let needs_intro = self
            .known_locations_by_session
            .get(&session_id)
            .and_then(|known| known.get(target_id))
            != Some(&target_generation);
        let intro_envelope = if needs_intro {
            let intro = target_state.to_location_introduction();
            Some(
                self.codecs
                    .handshake
                    .location_introduction
                    .encode_envelope(self.host.farmer_id().0, &intro)?,
            )
        } else {
            None
        };
        let canonical_warp = WarpFarmer {
            location_name: target_id.as_str().to_owned(),
            tile_x,
            tile_y,
            facing,
            is_structure: target_state.definition().is_structure,
        };
        let warp_envelope = self
            .codecs
            .warp
            .encode_envelope(farmer_id.0, &canonical_warp)?;
        Ok((intro_envelope, warp_envelope))
    }

    fn execute_warp(
        &mut self,
        session_id: SessionId,
        target_id: LocationId,
        tile_x: i32,
        tile_y: i32,
        facing: FacingDirection,
        is_client_warp: bool,
    ) -> Result<WorldStepOutput, WorldError> {
        let Some(player) = self.registry.player_by_session(session_id) else {
            return Err(WorldError::UnknownSession(session_id));
        };
        let farmer_id = player.farmer_id;
        let from_location = player.location.clone();
        let new_movement_budget_px = if is_client_warp {
            compute_post_client_warp_budget(&self.config.validation, player, self.now_ms)
        } else {
            f64::from(self.config.validation.position_burst_tolerance_px)
        };

        if target_id == *self.host.service_location() {
            return Err(WorldError::ReservedHostLocation(target_id));
        }
        let Some(target_state) = self.locations.get(&target_id) else {
            return Err(WorldError::UnknownLocation(target_id));
        };
        let target_generation = target_state.generation();
        let target_is_structure = target_state.definition().is_structure;
        let (intro_envelope, warp_envelope) = self.encode_warp_envelopes(
            session_id,
            farmer_id,
            target_state,
            tile_x,
            tile_y,
            facing,
        )?;
        let peers = self
            .aoi
            .recipients_for_warp(&from_location, &target_id, session_id);
        let stale_field_indices = self.collect_warp_stale_farmer_field_indices();

        let _ = self.registry.update_player_location(
            session_id,
            PlayerWarpUpdate {
                location: target_id.clone(),
                location_generation: Some(target_generation),
                tile_x,
                tile_y,
                facing,
                now_ms: self.now_ms,
                new_movement_budget_px,
                is_client_warp,
                stale_field_indices,
            },
        )?;
        let _ = self.aoi.insert_session(session_id, target_id.clone());
        if intro_envelope.is_some() {
            self.record_session_known_location(session_id, target_id.clone(), target_generation);
        }
        self.bump_state_revision();

        let mut out = WorldStepOutput::default();
        if let Some(intro_env) = intro_envelope {
            out.actions.push(WorldAction::SendEnvelope {
                session_id,
                envelope: intro_env,
            });
        }
        out.actions.push(WorldAction::SendEnvelope {
            session_id,
            envelope: warp_envelope.clone(),
        });
        let peer_count = peers.len();
        if !peers.is_empty() {
            out.actions.push(WorldAction::BroadcastEnvelope {
                recipients: peers,
                envelope: warp_envelope,
            });
        }

        self.aoi_metrics.warps_processed = self.aoi_metrics.warps_processed.saturating_add(1);
        self.aoi_metrics.recipient_deliveries = self
            .aoi_metrics
            .recipient_deliveries
            .saturating_add((1 + peer_count) as u64);
        out.events.push(WorldEvent::PlayerWarped {
            session_id,
            farmer_id,
            from_location: from_location.clone(),
            to_location: target_id.clone(),
            tile_x,
            tile_y,
            facing,
            is_structure: target_is_structure,
        });

        if from_location != target_id {
            self.maybe_auto_cleanup_instance(&from_location, &mut out);
        }
        Ok(out)
    }

    fn evaluate_location_message_policy<H: DeltaPolicyHook + ?Sized>(
        &self,
        session_id: SessionId,
        farmer_id: FarmerId,
        player_location: &LocationId,
        canonical: &mut LocationMessage,
        hook: &mut H,
    ) -> Result<DeltaDecision, WorldError> {
        let Some(player) = self.registry.player_by_session(session_id) else {
            return Err(WorldError::UnknownSession(session_id));
        };
        let ctx = DeltaValidationContext {
            now_ms: self.now_ms,
            session_id,
            farmer_id,
            location: player_location,
            player,
            location_state: self.locations.get(player_location),
        };
        Ok(hook.intercept_location_message(&ctx, canonical))
    }

    fn canonicalize_client_location_message(
        &self,
        player_location: &LocationId,
        msg: LocationMessage,
    ) -> Result<(LocationMessage, bool), (Option<String>, LocationPacketRejectReason)> {
        let is_structure = self
            .locations
            .get(player_location)
            .is_some_and(|loc| loc.definition().is_structure);
        match msg.payload {
            LocationMessagePayload::Scoped {
                location_name,
                body,
                ..
            } => {
                if let Some(reason) =
                    self.validate_location_packet_target(player_location, &location_name)
                {
                    return Err((Some(location_name), reason));
                }
                Ok((
                    LocationMessage::scoped(player_location.as_str(), is_structure, body),
                    false,
                ))
            }
            LocationMessagePayload::Raw(raw) => Ok((LocationMessage::raw(raw), true)),
        }
    }

    pub(crate) fn handle_client_location_message<H: DeltaPolicyHook + ?Sized>(
        &mut self,
        session_id: SessionId,
        envelope: &OutgoingMessage,
        hook: &mut H,
    ) -> Result<WorldStepOutput, WorldError> {
        let (farmer_id, player_location) = self.verify_sender_identity(session_id, envelope)?;
        let msg = self.codecs.location_message.decode_envelope(envelope)?;

        if self.day_sync.is_transitioning() {
            let claimed = match &msg.payload {
                LocationMessagePayload::Scoped { location_name, .. } => Some(location_name.clone()),
                LocationMessagePayload::Raw(_) => None,
            };
            return Ok(self.reject_location_packet(
                session_id,
                farmer_id,
                MessageType::LocationMessage,
                player_location,
                claimed,
                LocationPacketRejectReason::DayTransitionInProgress,
            ));
        }

        let (mut canonical, _) =
            match self.canonicalize_client_location_message(&player_location, msg) {
                Ok(pair) => pair,
                Err((claimed, reason)) => {
                    return Ok(self.reject_location_packet(
                        session_id,
                        farmer_id,
                        MessageType::LocationMessage,
                        player_location,
                        claimed,
                        reason,
                    ));
                }
            };

        if let DeltaDecision::Reject { reason } = self.evaluate_location_message_policy(
            session_id,
            farmer_id,
            &player_location,
            &mut canonical,
            hook,
        )? {
            self.validation_metrics.policy_rejections =
                self.validation_metrics.policy_rejections.saturating_add(1);
            warn!(%session_id, %farmer_id, %player_location, %reason, "policy hook rejected LocationMessage");
            let claimed = match &canonical.payload {
                LocationMessagePayload::Scoped { location_name, .. } => Some(location_name.clone()),
                LocationMessagePayload::Raw(_) => None,
            };
            return Ok(self.reject_location_packet(
                session_id,
                farmer_id,
                MessageType::LocationMessage,
                player_location,
                claimed,
                LocationPacketRejectReason::RejectedByPolicy,
            ));
        }

        // Re-canonicalize in case a plugin modified `location_name` or switched payload mode.
        let (canonical, is_raw) = match self
            .canonicalize_client_location_message(&player_location, canonical)
        {
            Ok(pair) => pair,
            Err((claimed, _)) => {
                self.validation_metrics.policy_rejections =
                    self.validation_metrics.policy_rejections.saturating_add(1);
                warn!(%session_id, %farmer_id, %player_location, "plugin-modified LocationMessage violated target bounds");
                return Ok(self.reject_location_packet(
                    session_id,
                    farmer_id,
                    MessageType::LocationMessage,
                    player_location,
                    claimed,
                    LocationPacketRejectReason::RejectedByPolicy,
                ));
            }
        };

        self.route_validated_location_message(
            session_id,
            farmer_id,
            player_location,
            &canonical,
            is_raw,
        )
    }

    fn route_validated_location_message(
        &mut self,
        session_id: SessionId,
        farmer_id: FarmerId,
        player_location: LocationId,
        canonical: &LocationMessage,
        is_raw: bool,
    ) -> Result<WorldStepOutput, WorldError> {
        let outbound = match self
            .codecs
            .location_message
            .encode_envelope(farmer_id.0, canonical)
        {
            Ok(env) => env,
            Err(err) => {
                self.validation_metrics.policy_rejections =
                    self.validation_metrics.policy_rejections.saturating_add(1);
                warn!(%session_id, %farmer_id, %player_location, error = %err, "plugin-modified LocationMessage failed wire encoding");
                let claimed = match &canonical.payload {
                    LocationMessagePayload::Scoped { location_name, .. } => {
                        Some(location_name.clone())
                    }
                    LocationMessagePayload::Raw(_) => None,
                };
                return Ok(self.reject_location_packet(
                    session_id,
                    farmer_id,
                    MessageType::LocationMessage,
                    player_location,
                    claimed,
                    LocationPacketRejectReason::RejectedByPolicy,
                ));
            }
        };
        if let Some(state) = self.locations.get_mut(&player_location) {
            state.record_message();
        }
        self.bump_state_revision();
        let recipients = self
            .aoi
            .recipients_in_location(&player_location, Some(session_id));
        let recipient_count = recipients.len();

        let mut out = WorldStepOutput::default();
        if !recipients.is_empty() {
            out.actions.push(WorldAction::BroadcastEnvelope {
                recipients,
                envelope: outbound,
            });
            self.aoi_metrics.recipient_deliveries = self
                .aoi_metrics
                .recipient_deliveries
                .saturating_add(recipient_count as u64);
        }
        self.aoi_metrics.location_messages_routed =
            self.aoi_metrics.location_messages_routed.saturating_add(1);
        if is_raw {
            self.aoi_metrics.raw_location_messages_routed = self
                .aoi_metrics
                .raw_location_messages_routed
                .saturating_add(1);
        }
        out.events.push(WorldEvent::LocationMessageRouted {
            session_id,
            farmer_id,
            location: player_location,
            is_raw,
            recipient_count,
        });
        Ok(out)
    }

    pub(crate) fn validate_location_packet_target(
        &self,
        player_location: &LocationId,
        raw_target: &str,
    ) -> Option<LocationPacketRejectReason> {
        let Ok(target_id) = LocationId::new(raw_target) else {
            return Some(LocationPacketRejectReason::InvalidLocationName);
        };
        if target_id == *self.host.service_location() {
            return Some(LocationPacketRejectReason::ReservedHostLocation);
        }
        if target_id != *player_location {
            return Some(LocationPacketRejectReason::CrossLocationTarget);
        }
        None
    }

    pub(crate) fn reject_location_packet(
        &mut self,
        session_id: SessionId,
        farmer_id: FarmerId,
        message_type: MessageType,
        player_location: LocationId,
        target_location: Option<String>,
        reason: LocationPacketRejectReason,
    ) -> WorldStepOutput {
        if matches!(
            reason,
            LocationPacketRejectReason::InvalidLocationName
                | LocationPacketRejectReason::ReservedHostLocation
                | LocationPacketRejectReason::CrossLocationTarget
        ) {
            self.aoi_metrics.cross_location_mismatches_rejected = self
                .aoi_metrics
                .cross_location_mismatches_rejected
                .saturating_add(1);
        }
        warn!(
            %session_id,
            %farmer_id,
            ?message_type,
            %player_location,
            ?target_location,
            ?reason,
            "rejected location packet"
        );
        WorldStepOutput {
            actions: Vec::new(),
            events: vec![WorldEvent::LocationPacketRejected {
                session_id,
                farmer_id,
                message_type,
                player_location,
                target_location,
                reason,
            }],
        }
    }

    pub(crate) fn maybe_auto_cleanup_instance(
        &mut self,
        location_id: &LocationId,
        out: &mut WorldStepOutput,
    ) {
        let should_cleanup = self.aoi.location_population(location_id) == 0
            && self
                .locations
                .get(location_id)
                .is_some_and(LocationState::auto_cleanup_when_empty);
        if !should_cleanup {
            return;
        }
        if let Ok(template_id) = self.locations.destroy_interior_instance(location_id) {
            self.forget_location_for_all_sessions(location_id);
            self.bump_state_revision();
            info!(%location_id, %template_id, "auto-cleaned empty interior instance");
            out.events.push(WorldEvent::InteriorInstanceDestroyed {
                location_id: location_id.clone(),
                template_id,
                reason: InstanceDestroyReason::AutoCleanupEmpty,
            });
        }
    }

    pub(crate) fn record_session_known_locations(
        &mut self,
        session_id: SessionId,
        known_map: BTreeMap<LocationId, u64>,
    ) {
        for loc_id in known_map.keys() {
            self.known_sessions_by_location
                .entry(loc_id.clone())
                .or_default()
                .insert(session_id);
        }
        self.known_locations_by_session
            .insert(session_id, known_map);
    }

    fn record_session_known_location(
        &mut self,
        session_id: SessionId,
        location_id: LocationId,
        generation: u64,
    ) {
        self.known_sessions_by_location
            .entry(location_id.clone())
            .or_default()
            .insert(session_id);
        self.known_locations_by_session
            .entry(session_id)
            .or_default()
            .insert(location_id, generation);
    }

    pub(crate) fn forget_session_known_locations(&mut self, session_id: SessionId) {
        let Some(known) = self.known_locations_by_session.remove(&session_id) else {
            return;
        };
        for loc_id in known.keys() {
            let remove_bucket =
                if let Some(sessions) = self.known_sessions_by_location.get_mut(loc_id) {
                    let _ = sessions.remove(&session_id);
                    sessions.is_empty()
                } else {
                    false
                };
            if remove_bucket {
                let _ = self.known_sessions_by_location.remove(loc_id);
            }
        }
    }

    pub(crate) fn forget_location_for_all_sessions(&mut self, location_id: &LocationId) {
        let Some(sessions) = self.known_sessions_by_location.remove(location_id) else {
            return;
        };
        for session_id in sessions {
            if let Some(known) = self.known_locations_by_session.get_mut(&session_id) {
                let _ = known.remove(location_id);
            }
        }
    }

    fn record_persistent_definition(&mut self, definition: LocationDefinition) {
        if !self
            .config
            .initial_locations
            .iter()
            .any(|loc| loc.id == definition.id)
        {
            self.config.initial_locations.push(definition);
        }
    }
}
