//! `ChatMessage (10)` and SMAPI `ModMessage (254)` routing and policy interception for
//! [`super::World`].

use sdv_protocol::chat::{
    ChatMessage, ChatMessageCodec, PUBLIC_RECIPIENT_ID, enforce_cyrillic_language,
};
use sdv_protocol::smapi::{SmapiModMessage, SmapiModMessageCodec};
use tracing::warn;

use crate::error::WorldError;
use crate::types::{FarmerId, SessionId};
use crate::validation::{
    DeltaDecision, DeltaPolicyHook, DeltaValidationContext, SmapiChannelDelivery,
};

use super::{World, WorldAction, WorldEvent, WorldStepOutput};

impl World {
    /// Sends a server-originated `ChatMessage (10)` from the virtual system host either to a
    /// specific online session (`Some(session_id)`) or broadcast to all online players (`None`).
    ///
    /// Automatically enforces `LanguageCode::Ru (2)` whenever the text contains Cyrillic.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::UnknownSession`] if `target` is `Some` and not online, or packet
    /// encoding errors if the chat body exceeds wire limits.
    pub fn send_chat_message(
        &self,
        target: Option<SessionId>,
        message: &ChatMessage,
    ) -> Result<WorldStepOutput, WorldError> {
        let mut normalized = message.clone();
        normalized.language = enforce_cyrillic_language(normalized.language, &normalized.message);
        let envelope = self
            .codecs
            .chat
            .encode_envelope(self.host.farmer_id().0, &normalized)?;

        let mut out = WorldStepOutput::default();
        if let Some(session_id) = target {
            if self.registry.player_by_session(session_id).is_none() {
                return Err(WorldError::UnknownSession(session_id));
            }
            out.actions.push(WorldAction::SendEnvelope {
                session_id,
                envelope,
            });
        } else {
            let recipients: Vec<SessionId> = self
                .registry
                .online_players()
                .map(|p| p.session_id)
                .collect();
            if !recipients.is_empty() {
                out.actions.push(WorldAction::BroadcastEnvelope {
                    recipients,
                    envelope,
                });
            }
        }
        Ok(out)
    }

    /// Sends a server-originated SMAPI `ModMessage (254)` from the virtual system host strictly to
    /// online SMAPI clients (`player.is_smapi == true`), respecting `message.to_player_ids`.
    ///
    /// Vanilla clients never receive SMAPI `254` frames.
    ///
    /// # Errors
    ///
    /// Returns packet encoding errors if `message` exceeds SMAPI wire limits.
    pub fn send_smapi_mod_message(
        &self,
        message: &SmapiModMessage,
    ) -> Result<WorldStepOutput, WorldError> {
        let envelope = self
            .codecs
            .smapi_message
            .encode_envelope(self.host.farmer_id().0, message)?;
        let recipients = self.select_smapi_recipients(&message.to_player_ids, None);

        let mut out = WorldStepOutput::default();
        if !recipients.is_empty() {
            out.actions.push(WorldAction::BroadcastEnvelope {
                recipients,
                envelope,
            });
        }
        Ok(out)
    }

    pub(crate) fn handle_client_chat_message<H: DeltaPolicyHook + ?Sized>(
        &mut self,
        session_id: SessionId,
        envelope: &sdv_protocol::envelope::OutgoingMessage,
        hook: &mut H,
    ) -> Result<WorldStepOutput, WorldError> {
        let (farmer_id, player_location) = self.verify_sender_identity(session_id, envelope)?;
        let original = self.codecs.chat.decode_envelope(envelope)?;
        let mut effective = original.clone();

        let decision = {
            let Some(player) = self.registry.player_by_session(session_id) else {
                return Err(WorldError::UnknownSession(session_id));
            };
            let ctx = DeltaValidationContext {
                now_ms: self.now_ms,
                session_id,
                farmer_id,
                location: &player_location,
                player,
                location_state: self.locations.get(&player_location),
            };
            hook.intercept_chat_message(&ctx, &mut effective)
        };
        if let DeltaDecision::Reject { reason } = decision {
            self.validation_metrics.policy_rejections =
                self.validation_metrics.policy_rejections.saturating_add(1);
            warn!(%session_id, %farmer_id, %reason, "policy hook rejected ChatMessage");
            return Ok(WorldStepOutput {
                actions: Vec::new(),
                events: vec![WorldEvent::ChatMessageRejected {
                    session_id,
                    farmer_id,
                    reason,
                }],
            });
        }

        effective.language = enforce_cyrillic_language(effective.language, &effective.message);
        let outbound = match self.codecs.chat.encode_envelope(farmer_id.0, &effective) {
            Ok(env) => env,
            Err(err) => {
                self.validation_metrics.policy_rejections =
                    self.validation_metrics.policy_rejections.saturating_add(1);
                let reason = format!("plugin-modified ChatMessage failed wire encoding: {err}");
                warn!(%session_id, %farmer_id, %reason, "rejected modified ChatMessage");
                return Ok(WorldStepOutput {
                    actions: Vec::new(),
                    events: vec![WorldEvent::ChatMessageRejected {
                        session_id,
                        farmer_id,
                        reason,
                    }],
                });
            }
        };
        let recipients = self.select_chat_recipients(session_id, effective.recipient_farmer_id);
        let recipient_count = recipients.len();

        let mut out = WorldStepOutput::default();
        if !recipients.is_empty() {
            out.actions.push(WorldAction::BroadcastEnvelope {
                recipients,
                envelope: outbound,
            });
        }
        out.events.push(WorldEvent::ChatMessageRouted {
            session_id,
            farmer_id,
            recipient_farmer_id: effective.recipient_farmer_id,
            language: effective.language,
            message: effective.message,
            recipient_count,
        });
        Ok(out)
    }

    pub(crate) fn handle_client_smapi_mod_message<H: DeltaPolicyHook + ?Sized>(
        &mut self,
        session_id: SessionId,
        envelope: &sdv_protocol::envelope::OutgoingMessage,
        hook: &mut H,
    ) -> Result<WorldStepOutput, WorldError> {
        let (farmer_id, player_location) = self.verify_sender_identity(session_id, envelope)?;
        let is_smapi = self
            .registry
            .player_by_session(session_id)
            .ok_or(WorldError::UnknownSession(session_id))?
            .is_smapi();
        let mut effective = self.codecs.smapi_message.decode_envelope(envelope)?;
        if !is_smapi {
            warn!(%session_id, %farmer_id, "blocked SMAPI ModMessage (254) from vanilla session");
            return Ok(self.reject_smapi_message(
                session_id,
                farmer_id,
                effective.from_mod_id,
                effective.message_type,
                "vanilla session cannot send SMAPI ModMessage (254)".to_owned(),
            ));
        }

        let decision = {
            let Some(player) = self.registry.player_by_session(session_id) else {
                return Err(WorldError::UnknownSession(session_id));
            };
            let ctx = DeltaValidationContext {
                now_ms: self.now_ms,
                session_id,
                farmer_id,
                location: &player_location,
                player,
                location_state: self.locations.get(&player_location),
            };
            hook.intercept_smapi_mod_message(&ctx, &mut effective)
        };
        if let DeltaDecision::Reject { reason } = decision {
            return Ok(self.reject_smapi_message(
                session_id,
                farmer_id,
                effective.from_mod_id,
                effective.message_type,
                reason,
            ));
        }

        let outbound = match self
            .codecs
            .smapi_message
            .encode_envelope(farmer_id.0, &effective)
        {
            Ok(env) => env,
            Err(err) => {
                let reason = format!("plugin-modified SmapiModMessage failed wire encoding: {err}");
                warn!(%session_id, %farmer_id, %reason, "rejected modified SmapiModMessage");
                return Ok(self.reject_smapi_message(
                    session_id,
                    farmer_id,
                    effective.from_mod_id,
                    effective.message_type,
                    reason,
                ));
            }
        };
        let delivery = {
            let Some(player) = self.registry.player_by_session(session_id) else {
                return Err(WorldError::UnknownSession(session_id));
            };
            let ctx = DeltaValidationContext {
                now_ms: self.now_ms,
                session_id,
                farmer_id,
                location: &player_location,
                player,
                location_state: self.locations.get(&player_location),
            };
            hook.on_smapi_mod_message_validated(&ctx, &effective)
        };
        let recipients = match delivery {
            SmapiChannelDelivery::Relay => {
                self.select_smapi_recipients(&effective.to_player_ids, Some(session_id))
            }
            SmapiChannelDelivery::Consume => Vec::new(),
        };
        let recipient_count = recipients.len();

        let mut out = WorldStepOutput::default();
        if !recipients.is_empty() {
            out.actions.push(WorldAction::BroadcastEnvelope {
                recipients,
                envelope: outbound,
            });
        }
        out.events.push(WorldEvent::SmapiModMessageRouted {
            session_id,
            farmer_id,
            from_mod_id: effective.from_mod_id,
            message_type: effective.message_type,
            recipient_count,
        });
        Ok(out)
    }

    fn reject_smapi_message(
        &mut self,
        session_id: SessionId,
        farmer_id: FarmerId,
        from_mod_id: String,
        message_type: String,
        reason: String,
    ) -> WorldStepOutput {
        self.validation_metrics.policy_rejections =
            self.validation_metrics.policy_rejections.saturating_add(1);
        WorldStepOutput {
            actions: Vec::new(),
            events: vec![WorldEvent::SmapiModMessageRejected {
                session_id,
                farmer_id,
                from_mod_id,
                message_type,
                reason,
            }],
        }
    }

    fn select_chat_recipients(
        &self,
        sender_session: SessionId,
        recipient_farmer_id: i64,
    ) -> Vec<SessionId> {
        if recipient_farmer_id == PUBLIC_RECIPIENT_ID {
            return self
                .registry
                .online_players()
                .filter(|p| p.session_id != sender_session)
                .map(|p| p.session_id)
                .collect();
        }
        self.registry
            .player_by_farmer(FarmerId(recipient_farmer_id))
            .filter(|p| p.session_id != sender_session)
            .map(|p| vec![p.session_id])
            .unwrap_or_default()
    }

    fn select_smapi_recipients(
        &self,
        to_player_ids: &[i64],
        exclude_session: Option<SessionId>,
    ) -> Vec<SessionId> {
        self.registry
            .online_players()
            .filter(|p| {
                p.is_smapi()
                    && exclude_session != Some(p.session_id)
                    && (to_player_ids.is_empty() || to_player_ids.contains(&p.farmer_id.0))
            })
            .map(|p| p.session_id)
            .collect()
    }
}
