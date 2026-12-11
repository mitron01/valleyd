//! Deterministic AFK-resilient day-transition barrier coordinator (`FR-04.5`, `M3.3`).
//!
//! Coordinates `ReadySync (31)` sleep votes, configurable sleep-percentage thresholds, automatic
//! `02:00` (`PASS_OUT_TIME`) barriers, `StartNewDaySync (30)` / `NewDaySync (14)` handshakes,
//! hard virtual-time timeouts that forcibly skip unresponsive/AFK sessions, mid-barrier
//! disconnects, and new players joining mid-transition without ever deadlocking the world.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::WorldError;
use crate::types::SessionId;

/// Default percentage of online players required to sleep for early day transition (`100%`).
pub const DEFAULT_SLEEP_THRESHOLD_PERCENT: u8 = 100;

/// Default hard virtual-time deadline (ms) waiting for barrier acknowledgements (`15_000 ms`).
pub const DEFAULT_DAY_SYNC_TIMEOUT_MS: u64 = 15_000;

/// Minimum allowed barrier timeout in virtual milliseconds (`100 ms`).
pub const MIN_DAY_SYNC_TIMEOUT_MS: u64 = 100;

/// Maximum allowed barrier timeout in virtual milliseconds (`5 minutes`).
pub const MAX_DAY_SYNC_TIMEOUT_MS: u64 = 300_000;

/// Computes the exact minimum number of sleeping players required to trigger an early day
/// transition (`ceil(online_players * threshold_percent / 100)`, using overflow-free integer math).
///
/// Returns `0` when `online_players == 0`.
#[must_use]
pub fn required_sleep_count(online_players: usize, threshold_percent: u8) -> usize {
    if online_players == 0 {
        return 0;
    }
    let pct = u128::from(threshold_percent.clamp(1, 100));
    let n = online_players as u128;
    let ceil = (n.saturating_mul(pct).saturating_add(99)) / 100;
    ceil.clamp(1, n) as usize
}

/// Server policy when one or more participants fail to acknowledge a day transition before
/// [`DaySyncConfig::barrier_timeout_ms`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AfkBarrierAction {
    /// Forcibly skip unresponsive participants so the world advances to `06:00` next day; skipped
    /// sessions remain connected and receive the broadcast `NewDaySync (14)` + `WorldDelta (12)`.
    #[default]
    SkipAndContinue,
    /// Forcibly skip unresponsive participants, remove them from the world/AOI, and emit
    /// `WorldAction::DisconnectSession` prior to broadcasting the new day.
    SkipAndDisconnect,
}

/// Server policy for new players connecting or completing lobby selection while a day transition
/// barrier is active.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DayTransitionJoinPolicy {
    /// Allow the player to join immediately as a non-blocking observer: send active
    /// `StartNewDaySync (30)`, keep them out of `pending_acks`, and include them in the final
    /// `NewDaySync (14)` + `WorldDelta (12)` release broadcast.
    #[default]
    AcceptNonBlocking,
    /// Reject new connections and in-lobby `PlayerIntroduction (2)` via `ForceKick (23)` until the
    /// active day transition completes.
    RejectInLobby,
}

/// Configuration for [`DaySyncCoordinator`] (`FR-04.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaySyncConfig {
    /// Percentage of online players required to sleep (`1..=100`, default `100`).
    pub sleep_threshold_percent: u8,
    /// Hard virtual-time deadline (ms) before AFK/stalled participants are skipped (default `15_000`).
    pub barrier_timeout_ms: u64,
    /// Automatically initiate the pass-out day barrier when `WorldClock` reaches `02:00` (`2600`)
    /// with at least one online player (default `true`).
    pub auto_trigger_on_pass_out: bool,
    /// Action taken for participants still unacknowledged at `barrier_timeout_ms`.
    pub afk_action: AfkBarrierAction,
    /// Policy governing players joining while a barrier is in progress.
    pub join_policy: DayTransitionJoinPolicy,
}

impl Default for DaySyncConfig {
    fn default() -> Self {
        Self {
            sleep_threshold_percent: DEFAULT_SLEEP_THRESHOLD_PERCENT,
            barrier_timeout_ms: DEFAULT_DAY_SYNC_TIMEOUT_MS,
            auto_trigger_on_pass_out: true,
            afk_action: AfkBarrierAction::SkipAndContinue,
            join_policy: DayTransitionJoinPolicy::AcceptNonBlocking,
        }
    }
}

impl DaySyncConfig {
    /// Sets the sleep percentage threshold (`1..=100`).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `percent` is `0` or `> 100`.
    pub fn with_sleep_threshold_percent(mut self, percent: u8) -> Result<Self, WorldError> {
        validate_sleep_threshold(percent)?;
        self.sleep_threshold_percent = percent;
        Ok(self)
    }

    /// Sets the hard virtual-time barrier timeout in milliseconds.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `timeout_ms` is outside
    /// `[MIN_DAY_SYNC_TIMEOUT_MS, MAX_DAY_SYNC_TIMEOUT_MS]`.
    pub fn with_barrier_timeout_ms(mut self, timeout_ms: u64) -> Result<Self, WorldError> {
        validate_barrier_timeout(timeout_ms)?;
        self.barrier_timeout_ms = timeout_ms;
        Ok(self)
    }

    /// Enables or disables automatic barrier start at `02:00` (`PASS_OUT_TIME`).
    #[must_use]
    pub const fn with_auto_trigger_on_pass_out(mut self, enabled: bool) -> Self {
        self.auto_trigger_on_pass_out = enabled;
        self
    }

    /// Sets the [`AfkBarrierAction`] applied to timed-out participants.
    #[must_use]
    pub const fn with_afk_action(mut self, action: AfkBarrierAction) -> Self {
        self.afk_action = action;
        self
    }

    /// Sets the [`DayTransitionJoinPolicy`] applied when new players join mid-barrier.
    #[must_use]
    pub const fn with_join_policy(mut self, policy: DayTransitionJoinPolicy) -> Self {
        self.join_policy = policy;
        self
    }

    /// Validates all configuration bounds.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if any parameter is out of range.
    pub fn validate(&self) -> Result<(), WorldError> {
        validate_sleep_threshold(self.sleep_threshold_percent)?;
        validate_barrier_timeout(self.barrier_timeout_ms)?;
        Ok(())
    }
}

/// Reason a day-transition barrier was initiated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DayTransitionTrigger {
    /// Every online player entered bed (`100%`).
    AllPlayersAsleep,
    /// Sleeping players reached the configured percentage threshold (`< 100%`).
    SleepThresholdMet {
        /// Number of players sleeping when the barrier locked.
        sleeping: usize,
        /// Total online players when the barrier locked.
        online: usize,
        /// Configured threshold percentage (`1..=100`).
        threshold_percent: u8,
    },
    /// Virtual `WorldClock` reached `02:00` (`2600`) pass-out time.
    PassOutTimeReached,
    /// Initiated explicitly by an administrator or plugin (`World::begin_day_transition`).
    Manual,
}

impl DayTransitionTrigger {
    /// Returns `true` if the transition was forced by `02:00` pass-out time.
    #[must_use]
    pub const fn is_forced_pass_out(self) -> bool {
        matches!(self, Self::PassOutTimeReached)
    }
}

/// How an active day-transition barrier finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DayTransitionCompletion {
    /// Every initial participant acknowledged before the timeout.
    AllAcknowledged,
    /// One or more initial participants disconnected mid-barrier and all remaining participants
    /// acknowledged (or all disconnected).
    AllRemainingAcknowledged,
    /// Hard virtual timeout elapsed and one or more unresponsive/AFK participants were skipped.
    TimedOutSkippingAfk,
}

/// Coarse lifecycle phase of [`DaySyncCoordinator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaySyncPhase {
    /// Normal daytime gameplay; sleep votes may accumulate.
    Idle,
    /// Barrier is locked; waiting for participants to acknowledge `StartNewDaySync (30)` or for
    /// the hard timeout to expire.
    AwaitingParticipants,
}

/// Cumulative telemetry counters for day-transition barriers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaySyncMetrics {
    /// Total day-transition barriers initiated.
    pub transitions_started: u64,
    /// Total day-transition barriers completed.
    pub transitions_completed: u64,
    /// Barriers initiated by all-asleep or sleep-percentage threshold.
    pub sleep_quorum_transitions: u64,
    /// Barriers initiated automatically at `02:00` pass-out time.
    pub pass_out_transitions: u64,
    /// Barriers initiated explicitly via admin/plugin API.
    pub manual_transitions: u64,
    /// Total unresponsive/AFK sessions forcibly skipped across all timeouts.
    pub afk_players_skipped: u64,
    /// Total pending participants that disconnected mid-barrier.
    pub participants_disconnected_mid_barrier: u64,
    /// Total players that joined mid-barrier under [`DayTransitionJoinPolicy::AcceptNonBlocking`].
    pub joins_during_transition: u64,
    /// Total stale, mismatched-epoch, or unauthorized client day-sync packets ignored.
    pub stale_packets_ignored: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveBarrier {
    day_epoch: u64,
    trigger: DayTransitionTrigger,
    started_at_ms: u64,
    deadline_ms: u64,
    is_raining_tomorrow: bool,
    pending_acks: BTreeSet<SessionId>,
    acknowledged: BTreeSet<SessionId>,
    joined_during_transition: BTreeSet<SessionId>,
    disconnected_participants: Vec<SessionId>,
}

/// Snapshot returned when starting an active day barrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StartedBarrierInfo {
    pub day_epoch: u64,
    pub trigger: DayTransitionTrigger,
    pub deadline_ms: u64,
    pub participant_count: usize,
}

/// Snapshot returned when completing an active day barrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FinishedBarrierInfo {
    pub day_epoch: u64,
    pub trigger: DayTransitionTrigger,
    pub completion: DayTransitionCompletion,
    pub is_raining_tomorrow: bool,
    pub skipped_afk: Vec<SessionId>,
    pub disconnected_participants: Vec<SessionId>,
}

/// Outcome of recording a client's barrier acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AckResult {
    /// Participant moved from `pending_acks` to `acknowledged`; barrier still waiting.
    Pending {
        day_epoch: u64,
        remaining_pending: usize,
    },
    /// Final pending participant acknowledged; barrier is ready to complete immediately.
    BarrierReadyToComplete { day_epoch: u64 },
    /// Sender was already acknowledged or joined mid-transition (idempotent no-op).
    AlreadyHandled,
}

/// Outcome of removing a disconnecting session from [`DaySyncCoordinator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DisconnectOutcome {
    /// No day-sync state change required.
    None,
    /// Remaining sleeping players need an updated `ReadySync(sleep, Update)` counter.
    SleepCounterChanged { sleeping: usize, required: usize },
    /// Removing an awake player caused remaining sleeping players to satisfy the sleep quorum.
    SleepQuorumMet {
        trigger: DayTransitionTrigger,
        sleeping: usize,
        required: usize,
    },
    /// Final pending barrier participant disconnected; barrier must complete immediately.
    BarrierReadyToComplete,
}

/// Sans-I/O day-transition barrier state machine (`FR-04.5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaySyncCoordinator {
    config: DaySyncConfig,
    epoch: u64,
    sleeping_sessions: BTreeSet<SessionId>,
    active: Option<ActiveBarrier>,
    metrics: DaySyncMetrics,
}

impl DaySyncCoordinator {
    /// Creates a new validated [`DaySyncCoordinator`] in [`DaySyncPhase::Idle`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `config` violates any bound.
    pub fn new(config: DaySyncConfig) -> Result<Self, WorldError> {
        config.validate()?;
        Ok(Self {
            config,
            epoch: 0,
            sleeping_sessions: BTreeSet::new(),
            active: None,
            metrics: DaySyncMetrics::default(),
        })
    }

    /// Returns the active [`DaySyncConfig`].
    #[must_use]
    pub const fn config(&self) -> &DaySyncConfig {
        &self.config
    }

    /// Returns the coarse [`DaySyncPhase`].
    #[must_use]
    pub const fn phase(&self) -> DaySyncPhase {
        if self.active.is_some() {
            DaySyncPhase::AwaitingParticipants
        } else {
            DaySyncPhase::Idle
        }
    }

    /// Returns `true` while a day-transition barrier is awaiting participants.
    #[must_use]
    pub const fn is_transitioning(&self) -> bool {
        self.active.is_some()
    }

    /// Returns the latest monotonic barrier epoch (`0` before any barrier has started).
    #[must_use]
    pub const fn current_epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns the trigger of the currently active barrier, or `None` if `Idle`.
    #[must_use]
    pub fn active_trigger(&self) -> Option<DayTransitionTrigger> {
        self.active.as_ref().map(|b| b.trigger)
    }

    /// Returns the virtual-time hard deadline (ms) of the currently active barrier, or `None`.
    #[must_use]
    pub fn deadline_ms(&self) -> Option<u64> {
        self.active.as_ref().map(|b| b.deadline_ms)
    }

    /// Returns the deterministic set of sessions currently sleeping (always empty while
    /// transitioning).
    #[must_use]
    pub const fn sleeping_sessions(&self) -> &BTreeSet<SessionId> {
        &self.sleeping_sessions
    }

    /// Returns the set of participants still pending acknowledgement, or `None` if `Idle`.
    #[must_use]
    pub fn pending_acks(&self) -> Option<&BTreeSet<SessionId>> {
        self.active.as_ref().map(|b| &b.pending_acks)
    }

    /// Returns the set of participants that have acknowledged the active barrier, or `None`.
    #[must_use]
    pub fn acknowledged_sessions(&self) -> Option<&BTreeSet<SessionId>> {
        self.active.as_ref().map(|b| &b.acknowledged)
    }

    /// Returns sessions that joined mid-transition under
    /// [`DayTransitionJoinPolicy::AcceptNonBlocking`], or `None` if `Idle`.
    #[must_use]
    pub fn joined_during_transition(&self) -> Option<&BTreeSet<SessionId>> {
        self.active.as_ref().map(|b| &b.joined_during_transition)
    }

    /// Returns cumulative [`DaySyncMetrics`].
    #[must_use]
    pub const fn metrics(&self) -> DaySyncMetrics {
        self.metrics
    }

    /// Computes required sleeping players for `online_players` under the configured threshold.
    #[must_use]
    pub fn required_sleep_count(&self, online_players: usize) -> usize {
        required_sleep_count(online_players, self.config.sleep_threshold_percent)
    }

    /// Returns `true` if an active barrier has reached or exceeded its hard virtual deadline.
    #[must_use]
    pub fn is_timed_out(&self, now_ms: u64) -> bool {
        self.active
            .as_ref()
            .is_some_and(|b| now_ms >= b.deadline_ms)
    }

    /// Returns `(day_epoch, forced_pass_out, remaining_timeout_ms)` for an active barrier so a
    /// late-joining player can receive an accurate `StartNewDaySync (30)`.
    #[must_use]
    pub(crate) fn active_start_packet_params(&self, now_ms: u64) -> Option<(u64, bool, u32)> {
        let b = self.active.as_ref()?;
        let remaining = b
            .deadline_ms
            .saturating_sub(now_ms)
            .min(u64::from(u32::MAX)) as u32;
        Some((b.day_epoch, b.trigger.is_forced_pass_out(), remaining))
    }

    /// Updates sleep status for `session_id` while `Idle`. Returns `true` if membership changed.
    pub(crate) fn set_sleeping(&mut self, session_id: SessionId, sleeping: bool) -> bool {
        if self.active.is_some() {
            return false;
        }
        if sleeping {
            self.sleeping_sessions.insert(session_id)
        } else {
            self.sleeping_sessions.remove(&session_id)
        }
    }

    /// Checks whether the current `sleeping_sessions` satisfy the configured sleep threshold for
    /// `online_players` (`> 0`).
    #[must_use]
    pub(crate) fn evaluate_sleep_quorum(
        &self,
        online_players: usize,
    ) -> Option<(DayTransitionTrigger, usize, usize)> {
        if self.active.is_some() || online_players == 0 {
            return None;
        }
        let sleeping = self.sleeping_sessions.len();
        let required = self.required_sleep_count(online_players);
        if sleeping < required {
            return None;
        }
        let trigger = if sleeping >= online_players {
            DayTransitionTrigger::AllPlayersAsleep
        } else {
            DayTransitionTrigger::SleepThresholdMet {
                sleeping,
                online: online_players,
                threshold_percent: self.config.sleep_threshold_percent,
            }
        };
        Some((trigger, sleeping, required))
    }

    /// Starts a new day-transition barrier for `participants` at `now_ms`.
    pub(crate) fn start_barrier(
        &mut self,
        now_ms: u64,
        trigger: DayTransitionTrigger,
        is_raining_tomorrow: bool,
        participants: impl IntoIterator<Item = SessionId>,
    ) -> StartedBarrierInfo {
        self.epoch = self.epoch.saturating_add(1);
        let day_epoch = self.epoch;
        let deadline_ms = now_ms.saturating_add(self.config.barrier_timeout_ms);
        let pending_acks: BTreeSet<SessionId> = participants.into_iter().collect();
        let participant_count = pending_acks.len();

        self.sleeping_sessions.clear();
        self.active = Some(ActiveBarrier {
            day_epoch,
            trigger,
            started_at_ms: now_ms,
            deadline_ms,
            is_raining_tomorrow,
            pending_acks,
            acknowledged: BTreeSet::new(),
            joined_during_transition: BTreeSet::new(),
            disconnected_participants: Vec::new(),
        });

        self.metrics.transitions_started = self.metrics.transitions_started.saturating_add(1);
        match trigger {
            DayTransitionTrigger::AllPlayersAsleep
            | DayTransitionTrigger::SleepThresholdMet { .. } => {
                self.metrics.sleep_quorum_transitions =
                    self.metrics.sleep_quorum_transitions.saturating_add(1);
            }
            DayTransitionTrigger::PassOutTimeReached => {
                self.metrics.pass_out_transitions =
                    self.metrics.pass_out_transitions.saturating_add(1);
            }
            DayTransitionTrigger::Manual => {
                self.metrics.manual_transitions = self.metrics.manual_transitions.saturating_add(1);
            }
        }

        StartedBarrierInfo {
            day_epoch,
            trigger,
            deadline_ms,
            participant_count,
        }
    }

    /// Records a late-joining non-blocking session during an active barrier.
    pub(crate) fn record_join_during_transition(&mut self, session_id: SessionId) -> Option<u64> {
        let active = self.active.as_mut()?;
        active.joined_during_transition.insert(session_id);
        self.metrics.joins_during_transition =
            self.metrics.joins_during_transition.saturating_add(1);
        Some(active.day_epoch)
    }

    /// Records a barrier acknowledgement for `session_id`.
    pub(crate) fn record_ack(&mut self, session_id: SessionId) -> AckResult {
        let Some(active) = self.active.as_mut() else {
            return AckResult::AlreadyHandled;
        };
        if !active.pending_acks.remove(&session_id) {
            return AckResult::AlreadyHandled;
        }
        active.acknowledged.insert(session_id);
        let remaining_pending = active.pending_acks.len();
        if remaining_pending == 0 {
            AckResult::BarrierReadyToComplete {
                day_epoch: active.day_epoch,
            }
        } else {
            AckResult::Pending {
                day_epoch: active.day_epoch,
                remaining_pending,
            }
        }
    }

    /// Updates sleep or barrier sets when `session_id` disconnects; `remaining_online` is the
    /// online player count AFTER removing `session_id`.
    pub(crate) fn on_session_disconnected(
        &mut self,
        session_id: SessionId,
        remaining_online: usize,
    ) -> DisconnectOutcome {
        if let Some(active) = self.active.as_mut() {
            let was_pending = active.pending_acks.remove(&session_id);
            let _ = active.acknowledged.remove(&session_id);
            let _ = active.joined_during_transition.remove(&session_id);
            if was_pending {
                active.disconnected_participants.push(session_id);
                self.metrics.participants_disconnected_mid_barrier = self
                    .metrics
                    .participants_disconnected_mid_barrier
                    .saturating_add(1);
            }
            if active.pending_acks.is_empty() {
                return DisconnectOutcome::BarrierReadyToComplete;
            }
            return DisconnectOutcome::None;
        }

        let was_sleeping = self.sleeping_sessions.remove(&session_id);
        if remaining_online == 0 {
            self.sleeping_sessions.clear();
            return DisconnectOutcome::None;
        }
        if let Some((trigger, sleeping, required)) = self.evaluate_sleep_quorum(remaining_online) {
            return DisconnectOutcome::SleepQuorumMet {
                trigger,
                sleeping,
                required,
            };
        }
        if !self.sleeping_sessions.is_empty() || was_sleeping {
            return DisconnectOutcome::SleepCounterChanged {
                sleeping: self.sleeping_sessions.len(),
                required: self.required_sleep_count(remaining_online),
            };
        }
        DisconnectOutcome::None
    }

    /// Returns the list of currently unacknowledged (AFK) sessions if an active barrier exists.
    #[must_use]
    pub(crate) fn pending_afk_list(&self) -> Vec<SessionId> {
        self.active
            .as_ref()
            .map(|b| b.pending_acks.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Returns `(day_epoch, is_raining_tomorrow)` for the active barrier without mutating state.
    #[must_use]
    pub(crate) fn active_completion_preview(&self) -> Option<(u64, bool)> {
        self.active
            .as_ref()
            .map(|b| (b.day_epoch, b.is_raining_tomorrow))
    }

    /// Finalizes and clears the active barrier, updating metrics and returning completion metadata.
    pub(crate) fn finish_active_barrier(&mut self, timed_out: bool) -> Option<FinishedBarrierInfo> {
        let active = self.active.take()?;
        let skipped_afk: Vec<SessionId> = if timed_out {
            active.pending_acks.into_iter().collect()
        } else {
            Vec::new()
        };
        let completion = if timed_out && !skipped_afk.is_empty() {
            DayTransitionCompletion::TimedOutSkippingAfk
        } else if !active.disconnected_participants.is_empty() {
            DayTransitionCompletion::AllRemainingAcknowledged
        } else {
            DayTransitionCompletion::AllAcknowledged
        };

        self.metrics.transitions_completed = self.metrics.transitions_completed.saturating_add(1);
        self.metrics.afk_players_skipped = self
            .metrics
            .afk_players_skipped
            .saturating_add(skipped_afk.len() as u64);

        Some(FinishedBarrierInfo {
            day_epoch: active.day_epoch,
            trigger: active.trigger,
            completion,
            is_raining_tomorrow: active.is_raining_tomorrow,
            skipped_afk,
            disconnected_participants: active.disconnected_participants,
        })
    }

    /// Records a stale, wrong-epoch, or unauthorized client day-sync packet.
    pub(crate) fn record_stale_packet(&mut self) {
        self.metrics.stale_packets_ignored = self.metrics.stale_packets_ignored.saturating_add(1);
    }

    /// Resets any pending sleep votes and aborts any active barrier (used by admin
    /// `World::start_new_day`).
    pub(crate) fn reset_to_idle(&mut self) {
        self.sleeping_sessions.clear();
        self.active = None;
    }

    /// Restores the persisted monotonic barrier epoch after loading a [`crate::WorldSnapshot`].
    pub(crate) const fn set_epoch(&mut self, epoch: u64) {
        self.epoch = epoch;
    }

    /// Returns the timestamp when the active barrier started, if any.
    #[must_use]
    pub fn active_started_at_ms(&self) -> Option<u64> {
        self.active.as_ref().map(|b| b.started_at_ms)
    }
}

fn validate_sleep_threshold(percent: u8) -> Result<(), WorldError> {
    if !(1..=100).contains(&percent) {
        return Err(WorldError::InvalidConfig {
            field: "sleep_threshold_percent",
            reason: format!("must be within 1..=100 (got {percent})"),
        });
    }
    Ok(())
}

fn validate_barrier_timeout(timeout_ms: u64) -> Result<(), WorldError> {
    if !(MIN_DAY_SYNC_TIMEOUT_MS..=MAX_DAY_SYNC_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(WorldError::InvalidConfig {
            field: "barrier_timeout_ms",
            reason: format!(
                "must be within {MIN_DAY_SYNC_TIMEOUT_MS}..={MAX_DAY_SYNC_TIMEOUT_MS} ms (got {timeout_ms})"
            ),
        });
    }
    Ok(())
}
