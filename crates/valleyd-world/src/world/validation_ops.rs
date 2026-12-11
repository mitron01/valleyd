//! Incoming delta validation, policy hook dispatch, and corrective rollback emission for
//! [`super::World`] (`FR-04.6`).

use sdv_protocol::envelope::{MessageType, OutgoingMessage};
use sdv_protocol::netcode::{
    NetFieldChange, NetFieldKind, NetFieldValue, NetFieldsDelta, NetFieldsDeltaCodec,
};
use sdv_protocol::packets::{LocationDeltaPacket, LocationDeltaPacketCodec};
use sdv_protocol::schema::ProtocolSchema;
use tracing::warn;

use crate::clock::NET_WORLD_STATE_TYPE;
use crate::error::WorldError;
use crate::location::GAME_LOCATION_TYPE;
use crate::types::{FarmerId, LocationId, SessionId};
use crate::validation::{
    DeltaDecision, DeltaPolicyHook, DeltaRejectReason, DeltaValidationContext, FARMER_TEAM_TYPE,
    FARMER_TYPE, FarmerDeltaMutationPlan, build_farmer_rollback_delta,
    build_location_rollback_delta, build_team_rollback_delta, build_world_rollback_delta,
    validate_farmer_delta_core, validate_location_delta_core,
};

use super::{World, WorldAction, WorldEvent, WorldStepOutput};

struct AcceptedFarmerDelta {
    delta: NetFieldsDelta,
    encoded_payload: bytes::Bytes,
    plan: FarmerDeltaMutationPlan,
    was_modified: bool,
}

struct AcceptedLocationDelta {
    delta: NetFieldsDelta,
    encoded_payload: bytes::Bytes,
    was_modified: bool,
}

struct PolicyRejection {
    reason: DeltaRejectReason,
    from_policy: bool,
}

fn net_field_value_matches_kind(value: &NetFieldValue, kind: &NetFieldKind) -> bool {
    match (value, kind) {
        (NetFieldValue::Bool(_), NetFieldKind::Bool)
        | (NetFieldValue::Byte(_), NetFieldKind::Byte)
        | (NetFieldValue::Int32(_), NetFieldKind::Int32)
        | (NetFieldValue::Int64(_), NetFieldKind::Int64)
        | (NetFieldValue::Float32(_), NetFieldKind::Float32)
        | (NetFieldValue::Float64(_), NetFieldKind::Float64)
        | (NetFieldValue::String(_), NetFieldKind::String)
        | (NetFieldValue::Vector2 { .. }, NetFieldKind::Vector2)
        | (NetFieldValue::Point { .. }, NetFieldKind::Point)
        | (NetFieldValue::Color(_), NetFieldKind::Color)
        | (NetFieldValue::Opaque(_), NetFieldKind::Opaque) => true,
        (NetFieldValue::Nested(inner), NetFieldKind::NestedFields { type_name }) => {
            inner.type_name == *type_name
        }
        _ => false,
    }
}

/// Strictly verifies that a plugin-modified [`NetFieldsDelta`] matches `schema` (exact non-empty
/// field names, ascending unique indices, and matching field kinds recursively) so a plugin cannot
/// bypass name-based anti-tamper checks by supplying `change.name == ""`.
fn validate_modified_delta_against_schema(
    schema: &ProtocolSchema,
    expected_type: &str,
    delta: &NetFieldsDelta,
    depth: usize,
) -> Result<(), String> {
    if depth > 16 {
        return Err("nested NetFieldsDelta depth exceeded limit 16".to_owned());
    }
    if delta.type_name != expected_type {
        return Err(format!(
            "expected delta type `{expected_type}`, got `{}`",
            delta.type_name
        ));
    }
    let Some(type_schema) = schema.find_net_fields_type(expected_type) else {
        return Err(format!("unknown schema type `{expected_type}`"));
    };
    let mut prev_index: Option<usize> = None;
    for ch in &delta.changes {
        if let Some(prev) = prev_index
            && ch.index <= prev
        {
            return Err(format!(
                "delta indices must be strictly ascending (got {} after {prev})",
                ch.index
            ));
        }
        prev_index = Some(ch.index);
        let Some(entry) = type_schema
            .registered_fields
            .iter()
            .find(|f| f.index == ch.index)
        else {
            return Err(format!(
                "field index {} does not exist in `{expected_type}`",
                ch.index
            ));
        };
        if ch.name.is_empty() || ch.name != entry.name {
            return Err(format!(
                "field index {} name `{}` does not match schema name `{}`",
                ch.index, ch.name, entry.name
            ));
        }
        let expected_kind = NetFieldKind::from_entry_in_type(type_schema, entry, schema);
        if !net_field_value_matches_kind(&ch.value, &expected_kind) {
            return Err(format!(
                "field `{}` has mismatched value variant `{}`",
                entry.name,
                ch.value.variant_name()
            ));
        }
        if let (NetFieldValue::Nested(inner), NetFieldKind::NestedFields { type_name }) =
            (&ch.value, &expected_kind)
        {
            validate_modified_delta_against_schema(schema, type_name, inner, depth + 1)?;
        }
    }
    Ok(())
}

/// Recursively collects fields present in `original` that were dropped from `effective`,
/// including subfields removed inside [`NetFieldValue::Nested`].
fn extract_removed_delta(
    original: &NetFieldsDelta,
    effective: &NetFieldsDelta,
) -> Option<NetFieldsDelta> {
    let mut removed_changes = Vec::new();
    for orig in &original.changes {
        let Some(eff) = effective.changes.iter().find(|e| e.index == orig.index) else {
            removed_changes.push(orig.clone());
            continue;
        };
        if let (NetFieldValue::Nested(orig_inner), NetFieldValue::Nested(eff_inner)) =
            (&orig.value, &eff.value)
            && let Some(removed_inner) = extract_removed_delta(orig_inner, eff_inner)
        {
            removed_changes.push(NetFieldChange {
                index: orig.index,
                name: orig.name.clone(),
                value: NetFieldValue::Nested(Box::new(removed_inner)),
            });
        }
    }
    if removed_changes.is_empty() {
        None
    } else {
        Some(NetFieldsDelta {
            type_name: original.type_name.clone(),
            changes: removed_changes,
        })
    }
}

impl World {
    fn evaluate_farmer_delta<H: DeltaPolicyHook + ?Sized>(
        &self,
        session_id: SessionId,
        farmer_id: FarmerId,
        player_location: &LocationId,
        delta: &NetFieldsDelta,
        hook: &mut H,
    ) -> Result<Result<AcceptedFarmerDelta, PolicyRejection>, WorldError> {
        let Some(player) = self.registry.player_by_session(session_id) else {
            return Err(WorldError::UnknownSession(session_id));
        };
        let plan =
            match validate_farmer_delta_core(&self.config.validation, self.now_ms, player, delta) {
                Ok(plan) => plan,
                Err(reason) => {
                    return Ok(Err(PolicyRejection {
                        reason,
                        from_policy: false,
                    }));
                }
            };
        let ctx = DeltaValidationContext {
            now_ms: self.now_ms,
            session_id,
            farmer_id,
            location: player_location,
            player,
            location_state: self.locations.get(player_location),
        };
        let mut effective = delta.clone();
        match hook.intercept_farmer_delta(&ctx, &mut effective) {
            DeltaDecision::Allow => {
                let was_modified = effective != *delta;
                if was_modified {
                    return Ok(self.revalidate_modified_farmer_delta(player, effective));
                }
                let encoded_payload = self
                    .codecs
                    .delta
                    .encode_delta_to_bytes(&self.schema, &effective)?;
                Ok(Ok(AcceptedFarmerDelta {
                    delta: effective,
                    encoded_payload,
                    plan,
                    was_modified: false,
                }))
            }
            DeltaDecision::Reject { reason } => Ok(Err(PolicyRejection {
                reason: DeltaRejectReason::RejectedByPolicy { reason },
                from_policy: true,
            })),
        }
    }

    fn revalidate_modified_farmer_delta(
        &self,
        player: &crate::player::PlayerRecord,
        effective: NetFieldsDelta,
    ) -> Result<AcceptedFarmerDelta, PolicyRejection> {
        let reject = |reason: String| PolicyRejection {
            reason: DeltaRejectReason::RejectedByPolicy { reason },
            from_policy: true,
        };
        if effective.is_empty() {
            return Err(reject("plugin produced empty FarmerDelta".to_owned()));
        }
        validate_modified_delta_against_schema(&self.schema, FARMER_TYPE, &effective, 0)
            .map_err(|err| reject(format!("plugin-modified FarmerDelta schema error: {err}")))?;
        let new_plan =
            validate_farmer_delta_core(&self.config.validation, self.now_ms, player, &effective)
                .map_err(|err_reason| {
                    reject(format!(
                        "plugin-modified FarmerDelta failed re-validation: {err_reason:?}"
                    ))
                })?;
        let encoded_payload = self
            .codecs
            .delta
            .encode_delta_to_bytes(&self.schema, &effective)
            .map_err(|err| reject(format!("plugin-modified FarmerDelta encode error: {err}")))?;
        Ok(AcceptedFarmerDelta {
            delta: effective,
            encoded_payload,
            plan: new_plan,
            was_modified: true,
        })
    }

    pub(crate) fn handle_client_farmer_delta<H: DeltaPolicyHook + ?Sized>(
        &mut self,
        session_id: SessionId,
        envelope: &OutgoingMessage,
        hook: &mut H,
    ) -> Result<WorldStepOutput, WorldError> {
        let (farmer_id, player_location) = self.verify_sender_identity(session_id, envelope)?;
        let delta = self.codecs.delta.decode_delta_from_bytes(
            &self.schema,
            FARMER_TYPE,
            &envelope.payload,
        )?;
        if delta.is_empty() {
            return Ok(WorldStepOutput::default());
        }
        if self.day_sync.is_transitioning() {
            return self.reject_farmer_delta(
                session_id,
                farmer_id,
                player_location,
                &delta,
                DeltaRejectReason::DayTransitionInProgress,
            );
        }

        let accepted = match self.evaluate_farmer_delta(
            session_id,
            farmer_id,
            &player_location,
            &delta,
            hook,
        )? {
            Ok(accepted) => accepted,
            Err(rej) => {
                if rej.from_policy {
                    self.validation_metrics.policy_rejections =
                        self.validation_metrics.policy_rejections.saturating_add(1);
                }
                return self.reject_farmer_delta(
                    session_id,
                    farmer_id,
                    player_location,
                    &delta,
                    rej.reason,
                );
            }
        };

        self.apply_and_route_farmer_delta(session_id, farmer_id, player_location, &delta, accepted)
    }

    fn apply_and_route_farmer_delta(
        &mut self,
        session_id: SessionId,
        farmer_id: FarmerId,
        player_location: LocationId,
        original_delta: &NetFieldsDelta,
        accepted: AcceptedFarmerDelta,
    ) -> Result<WorldStepOutput, WorldError> {
        let outbound = OutgoingMessage::new(
            MessageType::FarmerDelta,
            farmer_id.0,
            accepted.encoded_payload,
        );
        let removed_rollback = if accepted.was_modified {
            self.encode_removed_farmer_fields_rollback(
                session_id,
                farmer_id,
                original_delta,
                &accepted.delta,
            )?
        } else {
            None
        };

        let field_count = self.registry.apply_farmer_delta(
            session_id,
            self.now_ms,
            &accepted.delta,
            accepted.plan,
        )?;
        self.bump_state_revision();
        let recipients = self
            .aoi
            .recipients_in_location(&player_location, Some(session_id));
        let recipient_count = recipients.len();

        let mut out = WorldStepOutput::default();
        if accepted.was_modified {
            if let Some(rb_env) = removed_rollback {
                out.actions.push(WorldAction::SendEnvelope {
                    session_id,
                    envelope: rb_env,
                });
                self.validation_metrics.rollbacks_sent =
                    self.validation_metrics.rollbacks_sent.saturating_add(1);
            }
            out.actions.push(WorldAction::SendEnvelope {
                session_id,
                envelope: outbound.clone(),
            });
        }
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
        self.validation_metrics.farmer_deltas_accepted = self
            .validation_metrics
            .farmer_deltas_accepted
            .saturating_add(1);
        out.events.push(WorldEvent::FarmerDeltaApplied {
            session_id,
            farmer_id,
            location: player_location,
            field_count,
            recipient_count,
        });
        Ok(out)
    }

    fn encode_removed_farmer_fields_rollback(
        &self,
        session_id: SessionId,
        farmer_id: FarmerId,
        original: &NetFieldsDelta,
        effective: &NetFieldsDelta,
    ) -> Result<Option<OutgoingMessage>, WorldError> {
        let Some(removed_delta) = extract_removed_delta(original, effective) else {
            return Ok(None);
        };
        let Some(player) = self.registry.player_by_session(session_id) else {
            return Err(WorldError::UnknownSession(session_id));
        };
        let rollback = build_farmer_rollback_delta(&self.schema, player, &removed_delta)?;
        if rollback.is_empty() {
            return Ok(None);
        }
        let payload = self
            .codecs
            .delta
            .encode_delta_to_bytes(&self.schema, &rollback)?;
        Ok(Some(OutgoingMessage::new(
            MessageType::FarmerDelta,
            farmer_id.0,
            payload,
        )))
    }

    fn reject_farmer_delta(
        &mut self,
        session_id: SessionId,
        farmer_id: FarmerId,
        location: LocationId,
        rejected_delta: &NetFieldsDelta,
        reason: DeltaRejectReason,
    ) -> Result<WorldStepOutput, WorldError> {
        let Some(player) = self.registry.player_by_session(session_id) else {
            return Err(WorldError::UnknownSession(session_id));
        };
        let rollback = build_farmer_rollback_delta(&self.schema, player, rejected_delta)?;
        let mut actions = Vec::new();
        let rollback_sent = if rollback.is_empty() {
            false
        } else {
            let payload = self
                .codecs
                .delta
                .encode_delta_to_bytes(&self.schema, &rollback)?;
            let envelope = OutgoingMessage::new(MessageType::FarmerDelta, farmer_id.0, payload);
            actions.push(WorldAction::SendEnvelope {
                session_id,
                envelope,
            });
            self.validation_metrics.rollbacks_sent =
                self.validation_metrics.rollbacks_sent.saturating_add(1);
            true
        };

        self.validation_metrics.farmer_deltas_rejected = self
            .validation_metrics
            .farmer_deltas_rejected
            .saturating_add(1);
        warn!(%session_id, %farmer_id, %location, ?reason, rollback_sent, "rejected FarmerDelta");
        Ok(WorldStepOutput {
            actions,
            events: vec![WorldEvent::DeltaRejected {
                session_id,
                farmer_id,
                message_type: MessageType::FarmerDelta,
                location,
                reason,
                rollback_sent,
            }],
        })
    }

    fn evaluate_location_delta<H: DeltaPolicyHook + ?Sized>(
        &self,
        session_id: SessionId,
        farmer_id: FarmerId,
        player_location: &LocationId,
        delta: &NetFieldsDelta,
        hook: &mut H,
    ) -> Result<Result<AcceptedLocationDelta, PolicyRejection>, WorldError> {
        let Some(player) = self.registry.player_by_session(session_id) else {
            return Err(WorldError::UnknownSession(session_id));
        };
        let Some(loc_state) = self.locations.get(player_location) else {
            return Err(WorldError::UnknownLocation(player_location.clone()));
        };
        if let Err(reason) =
            validate_location_delta_core(&self.config.validation, farmer_id, loc_state, delta)
        {
            return Ok(Err(PolicyRejection {
                reason,
                from_policy: false,
            }));
        }
        let ctx = DeltaValidationContext {
            now_ms: self.now_ms,
            session_id,
            farmer_id,
            location: player_location,
            player,
            location_state: Some(loc_state),
        };
        let mut effective = delta.clone();
        match hook.intercept_location_delta(&ctx, &mut effective) {
            DeltaDecision::Allow => {
                let was_modified = effective != *delta;
                if was_modified {
                    return Ok(
                        self.revalidate_modified_location_delta(farmer_id, loc_state, effective)
                    );
                }
                let encoded_payload = self
                    .codecs
                    .delta
                    .encode_delta_to_bytes(&self.schema, &effective)?;
                Ok(Ok(AcceptedLocationDelta {
                    delta: effective,
                    encoded_payload,
                    was_modified: false,
                }))
            }
            DeltaDecision::Reject { reason } => Ok(Err(PolicyRejection {
                reason: DeltaRejectReason::RejectedByPolicy { reason },
                from_policy: true,
            })),
        }
    }

    fn revalidate_modified_location_delta(
        &self,
        farmer_id: FarmerId,
        loc_state: &crate::location::LocationState,
        effective: NetFieldsDelta,
    ) -> Result<AcceptedLocationDelta, PolicyRejection> {
        let reject = |reason: String| PolicyRejection {
            reason: DeltaRejectReason::RejectedByPolicy { reason },
            from_policy: true,
        };
        if effective.is_empty() {
            return Err(reject("plugin produced empty LocationDelta".to_owned()));
        }
        validate_modified_delta_against_schema(&self.schema, GAME_LOCATION_TYPE, &effective, 0)
            .map_err(|err| reject(format!("plugin-modified LocationDelta schema error: {err}")))?;
        validate_location_delta_core(&self.config.validation, farmer_id, loc_state, &effective)
            .map_err(|err_reason| {
                reject(format!(
                    "plugin-modified LocationDelta failed re-validation: {err_reason:?}"
                ))
            })?;
        let encoded_payload = self
            .codecs
            .delta
            .encode_delta_to_bytes(&self.schema, &effective)
            .map_err(|err| reject(format!("plugin-modified LocationDelta encode error: {err}")))?;
        Ok(AcceptedLocationDelta {
            delta: effective,
            encoded_payload,
            was_modified: true,
        })
    }

    pub(crate) fn handle_client_location_delta<H: DeltaPolicyHook + ?Sized>(
        &mut self,
        session_id: SessionId,
        envelope: &OutgoingMessage,
        hook: &mut H,
    ) -> Result<WorldStepOutput, WorldError> {
        let (farmer_id, player_location) = self.verify_sender_identity(session_id, envelope)?;
        let packet = self.codecs.location_delta.decode_envelope(envelope)?;

        if let Some(reason) =
            self.validate_location_packet_target(&player_location, &packet.location_name)
        {
            return Ok(self.reject_location_packet(
                session_id,
                farmer_id,
                MessageType::LocationDelta,
                player_location,
                Some(packet.location_name),
                reason,
            ));
        }

        let delta = self.codecs.delta.decode_delta_from_bytes(
            &self.schema,
            GAME_LOCATION_TYPE,
            &packet.delta_payload,
        )?;
        if delta.is_empty() {
            return Ok(WorldStepOutput::default());
        }
        if self.day_sync.is_transitioning() {
            return self.reject_location_delta_with_rollback(
                session_id,
                farmer_id,
                player_location,
                &delta,
                DeltaRejectReason::DayTransitionInProgress,
            );
        }

        let accepted = match self.evaluate_location_delta(
            session_id,
            farmer_id,
            &player_location,
            &delta,
            hook,
        )? {
            Ok(accepted) => accepted,
            Err(rej) => {
                if rej.from_policy {
                    self.validation_metrics.policy_rejections =
                        self.validation_metrics.policy_rejections.saturating_add(1);
                }
                return self.reject_location_delta_with_rollback(
                    session_id,
                    farmer_id,
                    player_location,
                    &delta,
                    rej.reason,
                );
            }
        };

        self.apply_and_route_location_delta(
            session_id,
            farmer_id,
            player_location,
            &delta,
            accepted,
        )
    }

    fn apply_and_route_location_delta(
        &mut self,
        session_id: SessionId,
        farmer_id: FarmerId,
        player_location: LocationId,
        original_delta: &NetFieldsDelta,
        accepted: AcceptedLocationDelta,
    ) -> Result<WorldStepOutput, WorldError> {
        let is_structure = self
            .locations
            .get(&player_location)
            .is_some_and(|loc| loc.definition().is_structure);
        let canonical = LocationDeltaPacket::new(
            player_location.as_str(),
            is_structure,
            accepted.encoded_payload,
        );
        let outbound = match self
            .codecs
            .location_delta
            .encode_envelope(farmer_id.0, &canonical)
        {
            Ok(env) => env,
            Err(err) if accepted.was_modified => {
                self.validation_metrics.policy_rejections =
                    self.validation_metrics.policy_rejections.saturating_add(1);
                return self.reject_location_delta_with_rollback(
                    session_id,
                    farmer_id,
                    player_location,
                    original_delta,
                    DeltaRejectReason::RejectedByPolicy {
                        reason: format!(
                            "plugin-modified LocationDelta exceeded packet limits: {err}"
                        ),
                    },
                );
            }
            Err(err) => return Err(WorldError::Packet(err)),
        };
        let removed_rollback = if accepted.was_modified {
            self.encode_removed_location_fields_rollback(
                &player_location,
                is_structure,
                original_delta,
                &accepted.delta,
            )?
        } else {
            None
        };

        let field_count = self
            .locations
            .get_mut(&player_location)
            .map_or(0, |state| state.apply_delta(&accepted.delta));
        self.bump_state_revision();
        let recipients = self
            .aoi
            .recipients_in_location(&player_location, Some(session_id));
        let recipient_count = recipients.len();

        let mut out = WorldStepOutput::default();
        if accepted.was_modified {
            if let Some(rb_env) = removed_rollback {
                out.actions.push(WorldAction::SendEnvelope {
                    session_id,
                    envelope: rb_env,
                });
                self.validation_metrics.rollbacks_sent =
                    self.validation_metrics.rollbacks_sent.saturating_add(1);
            }
            out.actions.push(WorldAction::SendEnvelope {
                session_id,
                envelope: outbound.clone(),
            });
        }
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
        self.aoi_metrics.location_deltas_routed =
            self.aoi_metrics.location_deltas_routed.saturating_add(1);
        self.validation_metrics.location_deltas_accepted = self
            .validation_metrics
            .location_deltas_accepted
            .saturating_add(1);
        out.events.push(WorldEvent::LocationDeltaRouted {
            session_id,
            farmer_id,
            location: player_location,
            field_count,
            recipient_count,
        });
        Ok(out)
    }

    fn encode_removed_location_fields_rollback(
        &self,
        location: &LocationId,
        is_structure: bool,
        original: &NetFieldsDelta,
        effective: &NetFieldsDelta,
    ) -> Result<Option<OutgoingMessage>, WorldError> {
        let Some(removed_delta) = extract_removed_delta(original, effective) else {
            return Ok(None);
        };
        let Some(loc_state) = self.locations.get(location) else {
            return Err(WorldError::UnknownLocation(location.clone()));
        };
        let rollback = build_location_rollback_delta(&self.schema, loc_state, &removed_delta)?;
        if rollback.is_empty() {
            return Ok(None);
        }
        let rollback_bytes = self
            .codecs
            .delta
            .encode_delta_to_bytes(&self.schema, &rollback)?;
        let packet = LocationDeltaPacket::new(location.as_str(), is_structure, rollback_bytes);
        let envelope = self
            .codecs
            .location_delta
            .encode_envelope(self.host.farmer_id().0, &packet)?;
        Ok(Some(envelope))
    }

    fn reject_location_delta_with_rollback(
        &mut self,
        session_id: SessionId,
        farmer_id: FarmerId,
        location: LocationId,
        rejected_delta: &NetFieldsDelta,
        reason: DeltaRejectReason,
    ) -> Result<WorldStepOutput, WorldError> {
        let Some(loc_state) = self.locations.get(&location) else {
            return Err(WorldError::UnknownLocation(location));
        };
        let is_structure = loc_state.definition().is_structure;
        let rollback = build_location_rollback_delta(&self.schema, loc_state, rejected_delta)?;
        let mut actions = Vec::new();
        let rollback_sent = if rollback.is_empty() {
            false
        } else {
            let rollback_bytes = self
                .codecs
                .delta
                .encode_delta_to_bytes(&self.schema, &rollback)?;
            let packet = LocationDeltaPacket::new(location.as_str(), is_structure, rollback_bytes);
            let envelope = self
                .codecs
                .location_delta
                .encode_envelope(self.host.farmer_id().0, &packet)?;
            actions.push(WorldAction::SendEnvelope {
                session_id,
                envelope,
            });
            self.validation_metrics.rollbacks_sent =
                self.validation_metrics.rollbacks_sent.saturating_add(1);
            true
        };

        self.validation_metrics.location_deltas_rejected = self
            .validation_metrics
            .location_deltas_rejected
            .saturating_add(1);
        warn!(%session_id, %farmer_id, %location, ?reason, rollback_sent, "rejected LocationDelta");
        Ok(WorldStepOutput {
            actions,
            events: vec![WorldEvent::DeltaRejected {
                session_id,
                farmer_id,
                message_type: MessageType::LocationDelta,
                location,
                reason,
                rollback_sent,
            }],
        })
    }

    pub(crate) fn handle_client_team_delta(
        &mut self,
        session_id: SessionId,
        envelope: &OutgoingMessage,
    ) -> Result<WorldStepOutput, WorldError> {
        let (farmer_id, location) = self.verify_sender_identity(session_id, envelope)?;
        let delta = self.codecs.delta.decode_delta_from_bytes(
            &self.schema,
            FARMER_TEAM_TYPE,
            &envelope.payload,
        )?;
        if delta.is_empty() {
            return Ok(WorldStepOutput::default());
        }
        let field = delta
            .changes
            .first()
            .map_or_else(|| "FarmerTeam".to_owned(), |c| c.name.clone());
        let rollback = build_team_rollback_delta(&self.schema, self.config.wallet, &delta)?;
        let mut actions = Vec::new();
        let rollback_sent = if rollback.is_empty() {
            false
        } else {
            let payload = self
                .codecs
                .delta
                .encode_delta_to_bytes(&self.schema, &rollback)?;
            let rb_env =
                OutgoingMessage::new(MessageType::TeamDelta, self.host.farmer_id().0, payload);
            actions.push(WorldAction::SendEnvelope {
                session_id,
                envelope: rb_env,
            });
            self.validation_metrics.rollbacks_sent =
                self.validation_metrics.rollbacks_sent.saturating_add(1);
            true
        };

        self.validation_metrics.team_deltas_rejected = self
            .validation_metrics
            .team_deltas_rejected
            .saturating_add(1);
        let reason = DeltaRejectReason::DirectMoneyTampering { field };
        warn!(%session_id, %farmer_id, %location, ?reason, rollback_sent, "blocked client TeamDelta");
        Ok(WorldStepOutput {
            actions,
            events: vec![WorldEvent::DeltaRejected {
                session_id,
                farmer_id,
                message_type: MessageType::TeamDelta,
                location,
                reason,
                rollback_sent,
            }],
        })
    }

    pub(crate) fn handle_client_world_delta(
        &mut self,
        session_id: SessionId,
        envelope: &OutgoingMessage,
    ) -> Result<WorldStepOutput, WorldError> {
        let (farmer_id, location) = self.verify_sender_identity(session_id, envelope)?;
        let delta = self.codecs.delta.decode_delta_from_bytes(
            &self.schema,
            NET_WORLD_STATE_TYPE,
            &envelope.payload,
        )?;
        if delta.is_empty() {
            return Ok(WorldStepOutput::default());
        }
        let rollback = build_world_rollback_delta(&self.schema, &self.clock, &delta)?;
        let mut actions = Vec::new();
        let rollback_sent = if rollback.is_empty() {
            false
        } else {
            let rb_env = self.clock.encode_world_delta_envelope(
                &self.schema,
                &self.codecs.delta,
                self.host.farmer_id(),
                &rollback,
            )?;
            actions.push(WorldAction::SendEnvelope {
                session_id,
                envelope: rb_env,
            });
            self.validation_metrics.rollbacks_sent =
                self.validation_metrics.rollbacks_sent.saturating_add(1);
            true
        };

        self.validation_metrics.world_deltas_rejected = self
            .validation_metrics
            .world_deltas_rejected
            .saturating_add(1);
        warn!(%session_id, %farmer_id, %location, rollback_sent, "blocked client WorldDelta");
        Ok(WorldStepOutput {
            actions,
            events: vec![WorldEvent::DeltaRejected {
                session_id,
                farmer_id,
                message_type: MessageType::WorldDelta,
                location,
                reason: DeltaRejectReason::ServerAuthoritativePacket,
                rollback_sent,
            }],
        })
    }

    pub(crate) fn collect_warp_stale_farmer_field_indices(&self) -> Vec<usize> {
        let Some(farmer_schema) = self.schema.find_net_fields_type(FARMER_TYPE) else {
            return Vec::new();
        };
        farmer_schema
            .registered_fields
            .iter()
            .filter(|entry| {
                entry.name.eq_ignore_ascii_case("position")
                    || entry.name.eq_ignore_ascii_case("facingDirection")
            })
            .map(|entry| entry.index)
            .collect()
    }
}
