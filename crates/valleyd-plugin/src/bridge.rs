//! Adapter bridging [`PluginManager`] onto `valleyd_world::DeltaPolicyHook`, translating
//! [`valleyd_world::WorldEvent`] notifications, and applying [`PluginEffect`]s back onto
//! [`valleyd_world::World`] (`FR-08.1`).

use bytes::Bytes;
use sdv_protocol::chat::{ChatMessage, PUBLIC_RECIPIENT_ID, enforce_cyrillic_language};
use sdv_protocol::netcode::NetFieldsDelta;
use sdv_protocol::packets::{LocationMessage, LocationMessagePayload};
use sdv_protocol::smapi::SmapiModMessage;
use tracing::warn;
use valleyd_world::{
    DayTransitionStartRequest, DeltaDecision, DeltaPolicyHook, DeltaValidationContext, FarmerId,
    LocationState, PersistedNetFieldsDelta, SmapiChannelDelivery, WarpDecisionTarget, World,
    WorldError, WorldEvent, WorldStepOutput,
};

use crate::channels::{ChannelMessage, ChannelSender};
use crate::events::{
    ChatMessageEvent, DayTransitionEvent, DayTransitionEventPhase, EventDispatchReport,
    FarmerDeltaValidateEvent, LocationDeltaValidateEvent, LocationMessageData,
    LocationMessageEvent, PlayerJoinEvent, PlayerLeaveEvent, PlayerWarpEvent, PluginEvent,
    SmapiModMessageEvent,
};
use crate::manager::{ChatTarget, PluginEffect, PluginManager};

/// Borrowing bridge connecting a [`PluginManager`] to `valleyd_world::World::handle_client_envelope_with_hook`.
pub struct WorldEventBridge<'a> {
    manager: &'a mut PluginManager,
}

impl<'a> WorldEventBridge<'a> {
    /// Creates a new [`WorldEventBridge`] wrapping `manager`.
    #[must_use]
    pub fn new(manager: &'a mut PluginManager) -> Self {
        Self { manager }
    }

    /// Translates post-step [`WorldEvent`] notifications emitted by [`World`] (`PlayerJoined`,
    /// `PlayerLeft`, `DayTransitionCompleted`, and immediate `DayStarted`) into [`PluginEvent`]
    /// dispatches on the manager.
    ///
    /// Side-effect propagation:
    /// - Cancelled `PlayerJoin` enqueues [`PluginEffect::KickPlayer`] with the cancel reason.
    /// - Modified non-empty `join_announcement` / `leave_announcement` enqueues a public
    ///   [`PluginEffect::SendChat`] broadcast.
    pub fn observe_world_step(
        &mut self,
        output: &WorldStepOutput,
        now_ms: u64,
    ) -> Vec<EventDispatchReport> {
        let has_day_transition_completed = output
            .events
            .iter()
            .any(|ev| matches!(ev, WorldEvent::DayTransitionCompleted { .. }));
        let mut reports = Vec::new();
        for ev in &output.events {
            if let Some(plugin_event) = map_world_event(ev, now_ms, has_day_transition_completed) {
                let report = self.manager.dispatch_event(plugin_event);
                self.apply_observed_event_outcome(&report);
                reports.push(report);
            }
        }
        reports
    }

    fn apply_observed_event_outcome(&mut self, report: &EventDispatchReport) {
        match &report.event {
            PluginEvent::PlayerJoin(join) => {
                if report.cancelled {
                    self.manager.enqueue_effect(PluginEffect::KickPlayer {
                        session_id: join.session_id,
                        reason: report.cancel_reason.clone(),
                    });
                } else if report.modified
                    && let Some(msg) = join
                        .join_announcement
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    self.manager.enqueue_effect(PluginEffect::SendChat {
                        target: ChatTarget::Broadcast,
                        message: msg.to_owned(),
                        language: None,
                    });
                }
            }
            PluginEvent::PlayerLeave(leave) => {
                if report.modified
                    && let Some(msg) = leave
                        .leave_announcement
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    self.manager.enqueue_effect(PluginEffect::SendChat {
                        target: ChatTarget::Broadcast,
                        message: msg.to_owned(),
                        language: None,
                    });
                }
            }
            _ => {}
        }
    }
}

fn map_world_event(
    ev: &WorldEvent,
    now_ms: u64,
    has_day_transition_completed: bool,
) -> Option<PluginEvent> {
    match ev {
        WorldEvent::PlayerJoined {
            session_id,
            farmer_id,
            name,
            location,
            is_smapi,
        } => Some(PluginEvent::PlayerJoin(PlayerJoinEvent {
            now_ms,
            session_id: *session_id,
            farmer_id: *farmer_id,
            name: name.clone(),
            location: location.clone(),
            is_smapi: *is_smapi,
            join_announcement: Some(format!("{name} joined the world")),
        })),
        WorldEvent::PlayerLeft {
            session_id,
            farmer_id,
            location,
        } => Some(PluginEvent::PlayerLeave(PlayerLeaveEvent {
            now_ms,
            session_id: *session_id,
            farmer_id: *farmer_id,
            location: location.clone(),
            leave_announcement: None,
        })),
        WorldEvent::DayTransitionCompleted {
            day_epoch,
            trigger,
            rollover,
            is_raining,
            skipped_afk,
            ..
        } => Some(PluginEvent::DayTransition(DayTransitionEvent {
            now_ms,
            phase: DayTransitionEventPhase::Completed,
            day_epoch: *day_epoch,
            trigger: format!("{trigger:?}"),
            from_date: rollover.previous_date,
            to_date: Some(rollover.new_date),
            next_day_is_raining: *is_raining,
            skipped_afk_sessions: skipped_afk.clone(),
        })),
        WorldEvent::DayStarted {
            rollover,
            is_raining,
        } if !has_day_transition_completed => {
            Some(PluginEvent::DayTransition(DayTransitionEvent {
                now_ms,
                phase: DayTransitionEventPhase::Completed,
                day_epoch: 0,
                trigger: "Immediate".to_owned(),
                from_date: rollover.previous_date,
                to_date: Some(rollover.new_date),
                next_day_is_raining: *is_raining,
                skipped_afk_sessions: Vec::new(),
            }))
        }
        _ => None,
    }
}

impl DeltaPolicyHook for WorldEventBridge<'_> {
    fn intercept_farmer_delta(
        &mut self,
        ctx: &DeltaValidationContext<'_>,
        delta: &mut NetFieldsDelta,
    ) -> DeltaDecision {
        let persisted = match PersistedNetFieldsDelta::from_net_fields_delta(delta) {
            Ok(p) => p,
            Err(err) => {
                warn!(error = %err, "failed to convert FarmerDelta for plugin EventBus");
                return DeltaDecision::Reject {
                    reason: format!("invalid FarmerDelta for plugin bridge: {err}"),
                };
            }
        };
        let report = self
            .manager
            .dispatch_event(PluginEvent::FarmerDeltaValidate(FarmerDeltaValidateEvent {
                now_ms: ctx.now_ms,
                session_id: ctx.session_id,
                farmer_id: ctx.farmer_id,
                location: ctx.location.clone(),
                delta: persisted,
            }));
        if report.cancelled {
            return DeltaDecision::Reject {
                reason: report
                    .cancel_reason
                    .unwrap_or_else(|| "rejected by plugin".to_owned()),
            };
        }
        if report.modified
            && let PluginEvent::FarmerDeltaValidate(updated) = report.event
        {
            match updated.delta.to_net_fields_delta() {
                Ok(new_delta) => *delta = new_delta,
                Err(err) => {
                    warn!(error = %err, "plugin produced invalid FarmerDelta payload");
                    return DeltaDecision::Reject {
                        reason: format!("plugin produced invalid FarmerDelta: {err}"),
                    };
                }
            }
        }
        DeltaDecision::Allow
    }

    fn intercept_location_delta(
        &mut self,
        ctx: &DeltaValidationContext<'_>,
        delta: &mut NetFieldsDelta,
    ) -> DeltaDecision {
        let persisted = match PersistedNetFieldsDelta::from_net_fields_delta(delta) {
            Ok(p) => p,
            Err(err) => {
                warn!(error = %err, "failed to convert LocationDelta for plugin EventBus");
                return DeltaDecision::Reject {
                    reason: format!("invalid LocationDelta for plugin bridge: {err}"),
                };
            }
        };
        let report = self
            .manager
            .dispatch_event(PluginEvent::LocationDeltaValidate(
                LocationDeltaValidateEvent {
                    now_ms: ctx.now_ms,
                    session_id: ctx.session_id,
                    farmer_id: ctx.farmer_id,
                    location: ctx.location.clone(),
                    location_owner: ctx.location_state.and_then(LocationState::owner),
                    delta: persisted,
                },
            ));
        if report.cancelled {
            return DeltaDecision::Reject {
                reason: report
                    .cancel_reason
                    .unwrap_or_else(|| "rejected by plugin".to_owned()),
            };
        }
        if report.modified
            && let PluginEvent::LocationDeltaValidate(updated) = report.event
        {
            match updated.delta.to_net_fields_delta() {
                Ok(new_delta) => *delta = new_delta,
                Err(err) => {
                    warn!(error = %err, "plugin produced invalid LocationDelta payload");
                    return DeltaDecision::Reject {
                        reason: format!("plugin produced invalid LocationDelta: {err}"),
                    };
                }
            }
        }
        DeltaDecision::Allow
    }

    fn intercept_location_message(
        &mut self,
        ctx: &DeltaValidationContext<'_>,
        message: &mut LocationMessage,
    ) -> DeltaDecision {
        let (is_structure, payload) = match &message.payload {
            LocationMessagePayload::Scoped {
                is_structure, body, ..
            } => (
                *is_structure,
                LocationMessageData::Scoped {
                    body: body.to_vec(),
                },
            ),
            LocationMessagePayload::Raw(raw) => (
                ctx.location_state
                    .is_some_and(|st| st.definition().is_structure),
                LocationMessageData::Raw {
                    bytes: raw.to_vec(),
                },
            ),
        };
        let report =
            self.manager
                .dispatch_event(PluginEvent::LocationMessage(LocationMessageEvent {
                    now_ms: ctx.now_ms,
                    session_id: ctx.session_id,
                    farmer_id: ctx.farmer_id,
                    location: ctx.location.clone(),
                    is_structure,
                    payload,
                }));
        if report.cancelled {
            return DeltaDecision::Reject {
                reason: report
                    .cancel_reason
                    .unwrap_or_else(|| "rejected by plugin".to_owned()),
            };
        }
        if report.modified
            && let PluginEvent::LocationMessage(updated) = report.event
        {
            *message = match updated.payload {
                LocationMessageData::Scoped { body } => LocationMessage::scoped(
                    updated.location.as_str(),
                    updated.is_structure,
                    Bytes::from(body),
                ),
                LocationMessageData::Raw { bytes } => LocationMessage::raw(Bytes::from(bytes)),
            };
        }
        DeltaDecision::Allow
    }

    fn intercept_warp(
        &mut self,
        ctx: &DeltaValidationContext<'_>,
        target: &LocationState,
        request: &mut WarpDecisionTarget,
    ) -> DeltaDecision {
        let report = self
            .manager
            .dispatch_event(PluginEvent::PlayerWarp(PlayerWarpEvent {
                now_ms: ctx.now_ms,
                session_id: ctx.session_id,
                farmer_id: ctx.farmer_id,
                from_location: ctx.location.clone(),
                to_location: request.target_location.clone(),
                tile_x: request.tile_x,
                tile_y: request.tile_y,
                facing: request.facing,
                target_owner: target.owner(),
            }));
        if report.cancelled {
            return DeltaDecision::Reject {
                reason: report
                    .cancel_reason
                    .unwrap_or_else(|| "warp cancelled by plugin".to_owned()),
            };
        }
        if report.modified
            && let PluginEvent::PlayerWarp(updated) = report.event
        {
            request.target_location = updated.to_location;
            request.tile_x = updated.tile_x;
            request.tile_y = updated.tile_y;
            request.facing = updated.facing;
        }
        DeltaDecision::Allow
    }

    fn intercept_chat_message(
        &mut self,
        ctx: &DeltaValidationContext<'_>,
        message: &mut ChatMessage,
    ) -> DeltaDecision {
        let report = self
            .manager
            .dispatch_event(PluginEvent::ChatMessage(ChatMessageEvent {
                now_ms: ctx.now_ms,
                session_id: ctx.session_id,
                farmer_id: ctx.farmer_id,
                recipient_farmer_id: message.recipient_farmer_id,
                language: message.language,
                message: message.message.clone(),
            }));
        if report.cancelled {
            return DeltaDecision::Reject {
                reason: report
                    .cancel_reason
                    .unwrap_or_else(|| "chat message cancelled by plugin".to_owned()),
            };
        }
        if report.modified
            && let PluginEvent::ChatMessage(updated) = report.event
        {
            message.recipient_farmer_id = updated.recipient_farmer_id;
            message.language = enforce_cyrillic_language(updated.language, &updated.message);
            message.message = updated.message;
        }
        DeltaDecision::Allow
    }

    fn intercept_smapi_mod_message(
        &mut self,
        ctx: &DeltaValidationContext<'_>,
        message: &mut SmapiModMessage,
    ) -> DeltaDecision {
        let report =
            self.manager
                .dispatch_event(PluginEvent::SmapiModMessage(SmapiModMessageEvent {
                    now_ms: ctx.now_ms,
                    session_id: ctx.session_id,
                    sender_farmer_id: ctx.farmer_id,
                    from_mod_id: message.from_mod_id.clone(),
                    message_type: message.message_type.clone(),
                    to_mod_ids: message.to_mod_ids.clone(),
                    to_player_ids: message
                        .to_player_ids
                        .iter()
                        .copied()
                        .map(FarmerId)
                        .collect(),
                    data: message.data.to_vec(),
                }));
        if report.cancelled {
            return DeltaDecision::Reject {
                reason: report
                    .cancel_reason
                    .unwrap_or_else(|| "SMAPI message cancelled by plugin".to_owned()),
            };
        }
        if report.modified
            && let PluginEvent::SmapiModMessage(updated) = report.event
        {
            message.from_mod_id = updated.from_mod_id;
            message.message_type = updated.message_type;
            message.to_mod_ids = updated.to_mod_ids;
            message.to_player_ids = updated.to_player_ids.into_iter().map(|f| f.0).collect();
            message.data = Bytes::from(updated.data);
        }
        DeltaDecision::Allow
    }

    fn on_smapi_mod_message_validated(
        &mut self,
        ctx: &DeltaValidationContext<'_>,
        message: &SmapiModMessage,
    ) -> SmapiChannelDelivery {
        let channel_msg = ChannelMessage::from_smapi_message(message);
        let sender = ChannelSender {
            session_id: ctx.session_id,
            farmer_id: ctx.farmer_id,
            location: ctx.location.clone(),
        };
        let report = self.manager.dispatch_channel_message(sender, &channel_msg);
        if report.consumed {
            SmapiChannelDelivery::Consume
        } else {
            SmapiChannelDelivery::Relay
        }
    }

    fn intercept_day_transition_start(
        &mut self,
        request: &mut DayTransitionStartRequest,
    ) -> DeltaDecision {
        let report = self
            .manager
            .dispatch_event(PluginEvent::DayTransition(DayTransitionEvent {
                now_ms: request.now_ms,
                phase: DayTransitionEventPhase::Starting,
                day_epoch: request.day_epoch,
                trigger: format!("{:?}", request.trigger),
                from_date: request.from_date,
                to_date: None,
                next_day_is_raining: request.next_day_is_raining,
                skipped_afk_sessions: Vec::new(),
            }));
        if report.cancelled {
            return DeltaDecision::Reject {
                reason: report
                    .cancel_reason
                    .unwrap_or_else(|| "day transition cancelled by plugin".to_owned()),
            };
        }
        if report.modified
            && let PluginEvent::DayTransition(updated) = report.event
        {
            request.next_day_is_raining = updated.next_day_is_raining;
        }
        DeltaDecision::Allow
    }
}

/// Applies a slice of queued [`PluginEffect`]s onto an authoritative [`World`], returning each
/// resulting [`WorldStepOutput`] in order.
///
/// # Errors
///
/// Returns [`WorldError`] if a warp, kick, chat encoding, or SMAPI encoding fails.
pub fn apply_plugin_effects(
    world: &mut World,
    effects: &[PluginEffect],
) -> Result<Vec<WorldStepOutput>, WorldError> {
    apply_plugin_effects_with_hook(world, effects, &mut valleyd_world::NoopDeltaPolicyHook)
}

/// Applies a slice of queued [`PluginEffect`]s onto an authoritative [`World`], forwarding `hook`
/// to operations that may start a day-transition barrier (such as [`PluginEffect::KickPlayer`]
/// completing the remaining online players' sleep quorum).
///
/// # Errors
///
/// Returns [`WorldError`] if a warp, kick, chat encoding, or SMAPI encoding fails.
pub fn apply_plugin_effects_with_hook<H: DeltaPolicyHook + ?Sized>(
    world: &mut World,
    effects: &[PluginEffect],
    hook: &mut H,
) -> Result<Vec<WorldStepOutput>, WorldError> {
    let mut outputs = Vec::with_capacity(effects.len());
    for effect in effects {
        match effect {
            PluginEffect::SendChat {
                target,
                message,
                language,
            } => {
                let (session_opt, recipient_id) = match target {
                    ChatTarget::Broadcast => (None, PUBLIC_RECIPIENT_ID),
                    ChatTarget::Player(fid) => {
                        let Some(player) = world.player_by_farmer(*fid) else {
                            continue;
                        };
                        (Some(player.session_id), fid.0)
                    }
                    ChatTarget::Session(sid) => {
                        let Some(player) = world.player_by_session(*sid) else {
                            continue;
                        };
                        (Some(*sid), player.farmer_id.0)
                    }
                };
                let chat = match language {
                    Some(lang) => ChatMessage::with_language(recipient_id, *lang, message),
                    None if recipient_id == PUBLIC_RECIPIENT_ID => ChatMessage::public(message),
                    None => ChatMessage::private(recipient_id, message),
                };
                outputs.push(world.send_chat_message(session_opt, &chat)?);
            }
            PluginEffect::WarpPlayer {
                session_id,
                location,
                tile_x,
                tile_y,
                facing,
            } => {
                if world.player_by_session(*session_id).is_none() {
                    warn!(%session_id, target = %location, "skipping WarpPlayer effect for offline session");
                    continue;
                }
                outputs.push(world.warp_player(
                    *session_id,
                    location.clone(),
                    *tile_x,
                    *tile_y,
                    *facing,
                )?);
            }
            PluginEffect::KickPlayer { session_id, reason } => {
                if world.player_by_session(*session_id).is_none() {
                    warn!(%session_id, "skipping KickPlayer effect for offline session");
                    continue;
                }
                outputs.push(world.kick_online_player_with_hook(
                    *session_id,
                    reason.clone(),
                    hook,
                )?);
            }
            PluginEffect::SendSmapiMessage { message } => {
                outputs.push(world.send_smapi_mod_message(&message.to_smapi_message())?);
            }
            PluginEffect::Custom { .. } => {}
        }
    }
    Ok(outputs)
}
