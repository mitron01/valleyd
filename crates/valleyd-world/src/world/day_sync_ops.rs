//! Virtual clock admin commands and AFK-resilient day-transition barrier coordination for
//! [`super::World`] (`FR-04.3`, `FR-04.5`).

use sdv_protocol::envelope::{MessageType, OutgoingMessage};
use sdv_protocol::packets::{
    NewDaySync, NewDaySyncCodec, READY_CHECK_NEW_DAY, READY_CHECK_PASS_OUT, READY_CHECK_SAVE,
    READY_CHECK_SLEEP, ReadySync, ReadySyncCodec, ReadySyncKind, StartNewDaySync,
    StartNewDaySyncCodec,
};
use tracing::{debug, info, warn};

use crate::clock::WorldDate;
use crate::day_sync::{AckResult, AfkBarrierAction, DayTransitionTrigger, DisconnectOutcome};
use crate::error::WorldError;
use crate::types::{FarmerId, SessionId};
use crate::validation::{
    DayTransitionStartRequest, DeltaDecision, DeltaPolicyHook, NoopDeltaPolicyHook,
};

use super::{World, WorldAction, WorldEvent, WorldStepOutput};

impl World {
    /// Schedules whether the next day transition will be rainy (reset to `false` after rollover).
    pub fn set_next_day_raining(&mut self, is_raining: bool) {
        if self.next_day_is_raining != is_raining {
            self.next_day_is_raining = is_raining;
            self.bump_state_revision();
        }
    }

    /// Admin command: sets `timeOfDay` explicitly and broadcasts `WorldDelta (12)` immediately to
    /// online players.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidTimeOfDay`] or delta encoding errors.
    pub fn set_time_of_day(&mut self, time_of_day: i32) -> Result<WorldStepOutput, WorldError> {
        if self.clock.set_time_of_day(time_of_day)? {
            self.bump_state_revision();
        }
        let mut out = WorldStepOutput::default();
        self.flush_world_delta(&mut out)?;
        Ok(out)
    }

    /// Admin command: sets the world calendar date and broadcasts `WorldDelta (12)` immediately.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError`] on invalid date or delta encoding errors.
    pub fn set_date(&mut self, date: WorldDate) -> Result<WorldStepOutput, WorldError> {
        if self.day_sync.is_transitioning() {
            let mut preview = date;
            let _ = preview.advance_day()?;
        }
        if self.clock.set_date(date)? {
            self.bump_state_revision();
        }
        let mut out = WorldStepOutput::default();
        self.flush_world_delta(&mut out)?;
        Ok(out)
    }

    /// Admin command: sets weather (`isRaining`) and broadcasts `WorldDelta (12)` immediately.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError`] on delta encoding errors.
    pub fn set_raining(&mut self, is_raining: bool) -> Result<WorldStepOutput, WorldError> {
        if self.clock.set_raining(is_raining) {
            self.bump_state_revision();
        }
        let mut out = WorldStepOutput::default();
        self.flush_world_delta(&mut out)?;
        Ok(out)
    }

    /// Admin command: manually pauses or resumes [`crate::WorldClock`]. Returns `true` if state changed.
    pub fn set_clock_paused(&mut self, paused: bool) -> bool {
        let changed = self.clock.set_paused(paused);
        if changed {
            self.bump_state_revision();
        }
        changed
    }

    /// Admin command: updates the real-time duration of a 10-minute in-game tick.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `ms` is outside the valid range.
    pub fn set_ten_minute_tick_ms(&mut self, ms: u64) -> Result<(), WorldError> {
        self.clock.set_ten_minute_tick_ms(ms)?;
        self.bump_state_revision();
        Ok(())
    }

    /// Immediately transitions the world to `06:00` of the next day (bypassing any barrier wait),
    /// resets active day-sync state, and broadcasts `WorldDelta (12)` to online players.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidYear`] on year overflow or delta encoding errors.
    pub fn start_new_day(
        &mut self,
        is_raining_tomorrow: bool,
    ) -> Result<WorldStepOutput, WorldError> {
        let rollover = self.clock.start_new_day(is_raining_tomorrow)?;
        self.day_sync.reset_to_idle();
        self.next_day_is_raining = false;
        self.bump_state_revision();
        let mut out = WorldStepOutput::default();
        out.events.push(WorldEvent::DayStarted {
            rollover,
            is_raining: is_raining_tomorrow,
        });
        self.flush_world_delta(&mut out)?;
        Ok(out)
    }

    /// Initiates a coordinated day-transition barrier (`StartNewDaySync (30)` → participant
    /// `NewDaySync (14)` / `ReadySync (31)` ACKs or AFK timeout → `NewDaySync (14)` +
    /// `WorldDelta (12)`).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::DayTransitionAlreadyInProgress`], [`WorldError::InvalidYear`], or
    /// packet/delta encoding errors.
    pub fn begin_day_transition(
        &mut self,
        is_raining_tomorrow: Option<bool>,
    ) -> Result<WorldStepOutput, WorldError> {
        self.begin_day_transition_with_hook(is_raining_tomorrow, &mut NoopDeltaPolicyHook)
    }

    /// Initiates a coordinated day-transition barrier with an external [`DeltaPolicyHook`] that
    /// may cancel the transition or adjust `next_day_is_raining`.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::DayTransitionAlreadyInProgress`], [`WorldError::InvalidYear`], or
    /// packet/delta encoding errors.
    pub fn begin_day_transition_with_hook<H: DeltaPolicyHook + ?Sized>(
        &mut self,
        is_raining_tomorrow: Option<bool>,
        hook: &mut H,
    ) -> Result<WorldStepOutput, WorldError> {
        if self.day_sync.is_transitioning() {
            return Err(WorldError::DayTransitionAlreadyInProgress {
                day_epoch: self.day_sync.current_epoch(),
            });
        }
        let mut out = WorldStepOutput::default();
        let started = self.start_day_transition_locked(
            DayTransitionTrigger::Manual,
            None,
            is_raining_tomorrow,
            hook,
            &mut out,
        )?;
        if started && self.registry.online_player_count() == 0 {
            self.finalize_day_transition(false, &mut out)?;
        }
        Ok(out)
    }

    pub(crate) fn handle_day_sync_after_disconnect<H: DeltaPolicyHook + ?Sized>(
        &mut self,
        session_id: SessionId,
        hook: &mut H,
        out: &mut WorldStepOutput,
    ) {
        let remaining_online = self.registry.online_player_count();
        let outcome = self
            .day_sync
            .on_session_disconnected(session_id, remaining_online);
        let result = match outcome {
            DisconnectOutcome::None => Ok(()),
            DisconnectOutcome::SleepCounterChanged { sleeping, required } => {
                self.broadcast_sleep_update(sleeping, required, out)
            }
            DisconnectOutcome::SleepQuorumMet {
                trigger,
                sleeping,
                required,
            } => self
                .start_day_transition_locked(trigger, Some((sleeping, required)), None, hook, out)
                .and_then(|started| {
                    if started {
                        Ok(())
                    } else {
                        self.broadcast_sleep_update(sleeping, required, out)
                    }
                }),
            DisconnectOutcome::BarrierReadyToComplete => self.finalize_day_transition(false, out),
        };
        if let Err(err) = result {
            warn!(%err, ?outcome, "day-sync update after disconnect failed");
        }
    }

    pub(crate) fn handle_client_ready_sync<H: DeltaPolicyHook + ?Sized>(
        &mut self,
        session_id: SessionId,
        envelope: &OutgoingMessage,
        hook: &mut H,
    ) -> Result<WorldStepOutput, WorldError> {
        let (farmer_id, _) = self.verify_sender_identity(session_id, envelope)?;
        let msg = self.codecs.day_sync.ready_sync.decode_envelope(envelope)?;

        if self.day_sync.is_transitioning() {
            let forced_pass_out = self
                .day_sync
                .active_trigger()
                .is_some_and(DayTransitionTrigger::is_forced_pass_out);
            let is_barrier_check = msg.check_id == READY_CHECK_NEW_DAY
                || msg.check_id == READY_CHECK_SAVE
                || (forced_pass_out && msg.check_id == READY_CHECK_PASS_OUT);
            let is_ack_kind = matches!(msg.kind, ReadySyncKind::Ready | ReadySyncKind::PassOut);
            if is_barrier_check && is_ack_kind {
                return self.apply_participant_ack(session_id, farmer_id);
            }
            return Ok(self.ignore_stale_day_sync(
                session_id,
                farmer_id,
                MessageType::ReadySync,
                None,
            ));
        }

        if msg.check_id != READY_CHECK_SLEEP {
            return Ok(self.ignore_stale_day_sync(
                session_id,
                farmer_id,
                MessageType::ReadySync,
                None,
            ));
        }
        let desired_sleeping = match msg.kind {
            ReadySyncKind::Ready => true,
            ReadySyncKind::Cancel => false,
            _ => {
                return Ok(self.ignore_stale_day_sync(
                    session_id,
                    farmer_id,
                    MessageType::ReadySync,
                    None,
                ));
            }
        };

        if !self.day_sync.set_sleeping(session_id, desired_sleeping) {
            return Ok(WorldStepOutput::default());
        }
        let online = self.registry.online_player_count();
        let sleeping = self.day_sync.sleeping_sessions().len();
        let required = self.day_sync.required_sleep_count(online);
        let mut out = WorldStepOutput::default();
        out.events.push(WorldEvent::PlayerSleepStatusChanged {
            session_id,
            farmer_id,
            is_sleeping: desired_sleeping,
            sleeping_count: sleeping,
            required_count: required,
        });

        if desired_sleeping
            && let Some((trigger, s_count, req_count)) = self.day_sync.evaluate_sleep_quorum(online)
        {
            match self.start_day_transition_locked(
                trigger,
                Some((s_count, req_count)),
                None,
                hook,
                &mut out,
            ) {
                Ok(true) => {}
                Ok(false) => {
                    if let Err(err) = self.broadcast_sleep_update(sleeping, required, &mut out) {
                        let _ = self.day_sync.set_sleeping(session_id, !desired_sleeping);
                        return Err(err);
                    }
                }
                Err(err) => {
                    let _ = self.day_sync.set_sleeping(session_id, false);
                    return Err(err);
                }
            }
        } else if let Err(err) = self.broadcast_sleep_update(sleeping, required, &mut out) {
            let _ = self.day_sync.set_sleeping(session_id, !desired_sleeping);
            return Err(err);
        }
        Ok(out)
    }

    pub(crate) fn handle_client_new_day_sync(
        &mut self,
        session_id: SessionId,
        envelope: &OutgoingMessage,
    ) -> Result<WorldStepOutput, WorldError> {
        let (farmer_id, _) = self.verify_sender_identity(session_id, envelope)?;
        let msg = self
            .codecs
            .day_sync
            .new_day_sync
            .decode_envelope(envelope)?;

        let current_epoch = self.day_sync.current_epoch();
        if !self.day_sync.is_transitioning()
            || (msg.day_epoch != 0 && msg.day_epoch != current_epoch)
        {
            return Ok(self.ignore_stale_day_sync(
                session_id,
                farmer_id,
                MessageType::NewDaySync,
                Some(msg.day_epoch),
            ));
        }
        self.apply_participant_ack(session_id, farmer_id)
    }

    pub(crate) fn handle_client_start_new_day_sync(
        &mut self,
        session_id: SessionId,
        envelope: &OutgoingMessage,
    ) -> Result<WorldStepOutput, WorldError> {
        let (farmer_id, _) = self.verify_sender_identity(session_id, envelope)?;
        let msg = self
            .codecs
            .day_sync
            .start_new_day_sync
            .decode_envelope(envelope)?;
        Ok(self.ignore_stale_day_sync(
            session_id,
            farmer_id,
            MessageType::StartNewDaySync,
            Some(msg.day_epoch),
        ))
    }

    fn apply_participant_ack(
        &mut self,
        session_id: SessionId,
        farmer_id: FarmerId,
    ) -> Result<WorldStepOutput, WorldError> {
        let mut out = WorldStepOutput::default();
        match self.day_sync.record_ack(session_id) {
            AckResult::AlreadyHandled => {}
            AckResult::Pending {
                day_epoch,
                remaining_pending,
            } => {
                out.events.push(WorldEvent::DayTransitionParticipantAcked {
                    session_id,
                    farmer_id,
                    day_epoch,
                    remaining_pending,
                });
            }
            AckResult::BarrierReadyToComplete { day_epoch } => {
                out.events.push(WorldEvent::DayTransitionParticipantAcked {
                    session_id,
                    farmer_id,
                    day_epoch,
                    remaining_pending: 0,
                });
                self.finalize_day_transition(false, &mut out)?;
            }
        }
        Ok(out)
    }

    fn ignore_stale_day_sync(
        &mut self,
        session_id: SessionId,
        farmer_id: FarmerId,
        message_type: MessageType,
        packet_epoch: Option<u64>,
    ) -> WorldStepOutput {
        self.day_sync.record_stale_packet();
        let current_epoch = self.day_sync.current_epoch();
        debug!(
            %session_id,
            %farmer_id,
            ?message_type,
            ?packet_epoch,
            current_epoch,
            "ignored stale or non-authoritative client day-sync packet"
        );
        WorldStepOutput {
            actions: Vec::new(),
            events: vec![WorldEvent::StaleDaySyncIgnored {
                session_id,
                farmer_id,
                message_type,
                packet_epoch,
                current_epoch,
            }],
        }
    }

    pub(crate) fn encode_sleep_ready_sync(
        &self,
        kind: ReadySyncKind,
        sleeping: usize,
        required: usize,
    ) -> Result<OutgoingMessage, WorldError> {
        let pkt = ReadySync::status(
            READY_CHECK_SLEEP,
            kind,
            sleeping.min(u32::MAX as usize) as u32,
            required.min(u32::MAX as usize) as u32,
        );
        Ok(self
            .codecs
            .day_sync
            .ready_sync
            .encode_envelope(self.host.farmer_id().0, &pkt)?)
    }

    fn broadcast_sleep_update(
        &self,
        sleeping: usize,
        required: usize,
        out: &mut WorldStepOutput,
    ) -> Result<(), WorldError> {
        let recipients = self.registry.online_session_ids();
        if recipients.is_empty() {
            return Ok(());
        }
        let envelope = self.encode_sleep_ready_sync(ReadySyncKind::Update, sleeping, required)?;
        out.actions.push(WorldAction::BroadcastEnvelope {
            recipients,
            envelope,
        });
        Ok(())
    }

    pub(crate) fn start_day_transition_locked<H: DeltaPolicyHook + ?Sized>(
        &mut self,
        trigger: DayTransitionTrigger,
        sleep_lock_counts: Option<(usize, usize)>,
        is_raining_override: Option<bool>,
        hook: &mut H,
        out: &mut WorldStepOutput,
    ) -> Result<bool, WorldError> {
        let mut preview_date = self.clock.date();
        let _ = preview_date.advance_day()?;

        let next_epoch = self.day_sync.current_epoch().saturating_add(1);
        let mut request = DayTransitionStartRequest {
            now_ms: self.now_ms,
            day_epoch: next_epoch,
            trigger,
            from_date: self.clock.date(),
            next_day_is_raining: is_raining_override.unwrap_or(self.next_day_is_raining),
        };
        if let DeltaDecision::Reject { reason } = hook.intercept_day_transition_start(&mut request)
        {
            self.validation_metrics.policy_rejections =
                self.validation_metrics.policy_rejections.saturating_add(1);
            warn!(
                day_epoch = next_epoch,
                ?trigger,
                %reason,
                "policy hook cancelled day-transition start"
            );
            return Ok(false);
        }

        let wait_timeout_ms = self
            .config
            .day_sync
            .barrier_timeout_ms
            .min(u64::from(u32::MAX)) as u32;
        let lock_env = sleep_lock_counts
            .map(|(s, r)| self.encode_sleep_ready_sync(ReadySyncKind::Lock, s, r))
            .transpose()?;
        let start_pkt =
            StartNewDaySync::new(next_epoch, trigger.is_forced_pass_out(), wait_timeout_ms);
        let start_env = self
            .codecs
            .day_sync
            .start_new_day_sync
            .encode_envelope(self.host.farmer_id().0, &start_pkt)?;

        let recipients = self.registry.online_session_ids();
        let is_raining = request.next_day_is_raining;
        let started = self.day_sync.start_barrier(
            self.now_ms,
            trigger,
            is_raining,
            recipients.iter().copied(),
        );

        if !recipients.is_empty() {
            if let Some(lock) = lock_env {
                out.actions.push(WorldAction::BroadcastEnvelope {
                    recipients: recipients.clone(),
                    envelope: lock,
                });
            }
            out.actions.push(WorldAction::BroadcastEnvelope {
                recipients,
                envelope: start_env,
            });
        }

        info!(
            day_epoch = started.day_epoch,
            ?trigger,
            participants = started.participant_count,
            deadline_ms = started.deadline_ms,
            "started day-transition barrier"
        );
        out.events.push(WorldEvent::DayTransitionStarted {
            day_epoch: started.day_epoch,
            trigger: started.trigger,
            participant_count: started.participant_count,
            deadline_ms: started.deadline_ms,
        });
        Ok(true)
    }

    pub(crate) fn finalize_day_transition(
        &mut self,
        timed_out: bool,
        out: &mut WorldStepOutput,
    ) -> Result<(), WorldError> {
        let Some((day_epoch, is_raining)) = self.day_sync.active_completion_preview() else {
            return Ok(());
        };

        // Pre-validate rollover and pre-encode BOTH NewDaySync (14) and WorldDelta (12) on a
        // staged clock clone so encoding errors never leave partial mutations.
        let mut staged_clock = self.clock.clone();
        let rollover = staged_clock.start_new_day(is_raining)?;
        let release_pkt = NewDaySync::release(
            day_epoch,
            rollover.new_date.year,
            rollover.new_date.season,
            rollover.new_date.day_of_month,
            is_raining,
        );
        let release_env = self
            .codecs
            .day_sync
            .new_day_sync
            .encode_envelope(self.host.farmer_id().0, &release_pkt)?;
        let world_delta_env = staged_clock
            .take_world_delta(&self.schema)?
            .map(|delta| {
                staged_clock.encode_world_delta_envelope(
                    &self.schema,
                    &self.codecs.delta,
                    self.host.farmer_id(),
                    &delta,
                )
            })
            .transpose()?;

        if timed_out
            && matches!(
                self.config.day_sync.afk_action,
                AfkBarrierAction::SkipAndDisconnect
            )
        {
            for afk_sid in self.day_sync.pending_afk_list() {
                if self.remove_online_player_state(afk_sid, out) {
                    out.actions.push(WorldAction::DisconnectSession {
                        session_id: afk_sid,
                        reason: "Day transition barrier timeout (AFK/unresponsive)".to_owned(),
                    });
                }
            }
        }

        let Some(info) = self.day_sync.finish_active_barrier(timed_out) else {
            return Ok(());
        };
        self.clock = staged_clock;
        self.next_day_is_raining = false;
        self.bump_state_revision();

        let recipients = self.registry.online_session_ids();
        if !recipients.is_empty() {
            out.actions.push(WorldAction::BroadcastEnvelope {
                recipients: recipients.clone(),
                envelope: release_env,
            });
            if let Some(wd_env) = world_delta_env {
                out.actions.push(WorldAction::BroadcastEnvelope {
                    recipients,
                    envelope: wd_env,
                });
            }
        }

        info!(
            day_epoch = info.day_epoch,
            completion = ?info.completion,
            skipped_afk = info.skipped_afk.len(),
            disconnected = info.disconnected_participants.len(),
            new_date = ?rollover.new_date,
            is_raining = info.is_raining_tomorrow,
            "completed day-transition barrier"
        );
        out.events.push(WorldEvent::DayTransitionCompleted {
            day_epoch: info.day_epoch,
            trigger: info.trigger,
            completion: info.completion,
            rollover,
            is_raining: info.is_raining_tomorrow,
            skipped_afk: info.skipped_afk,
            disconnected_participants: info.disconnected_participants,
        });
        out.events.push(WorldEvent::DayStarted {
            rollover,
            is_raining: info.is_raining_tomorrow,
        });
        Ok(())
    }

    pub(crate) fn flush_world_delta(
        &mut self,
        out: &mut WorldStepOutput,
    ) -> Result<(), WorldError> {
        let Some(delta) = self.clock.take_world_delta(&self.schema)? else {
            return Ok(());
        };
        let recipients = self.registry.online_session_ids();
        if recipients.is_empty() {
            return Ok(());
        }
        let envelope = self.clock.encode_world_delta_envelope(
            &self.schema,
            &self.codecs.delta,
            self.host.farmer_id(),
            &delta,
        )?;
        out.actions.push(WorldAction::BroadcastEnvelope {
            recipients,
            envelope,
        });
        Ok(())
    }
}
