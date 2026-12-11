//! Non-blocking intraday autosave scheduler and background worker (`FR-07.2`, `NFR 4.1`, `NFR 4.2`).
//!
//! Split cleanly into two layers:
//! 1. [`AutosaveScheduler`] — 100% deterministic Sans-I/O scheduler operating strictly on virtual
//!    timestamps (`now_ms`), dirty tracking, day-change events, and graceful shutdown triggers.
//! 2. [`AutosaveWorker`] — thin asynchronous Tokio I/O worker running outside the hot game tick,
//!    providing `O(1)` non-blocking [`AutosaveWorker::submit`] with latest-snapshot coalescing
//!    under load, DB error isolation, telemetry ([`AutosaveMetrics`]), [`AutosaveWorker::flush`],
//!    and [`AutosaveWorker::shutdown`].

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tracing::{debug, error, info};

use crate::error::WorldError;
use crate::snapshot::WorldSnapshot;
use crate::storage::{StorageBackend, StorageError};
use crate::world::{World, WorldEvent, WorldStepOutput};

/// Default intraday autosave interval in virtual milliseconds (`3` minutes = `180_000 ms`).
pub const DEFAULT_AUTOSAVE_INTERVAL_MS: u64 = 180_000;

/// Minimum configurable intraday autosave interval (`1` second = `1_000 ms`).
pub const MIN_AUTOSAVE_INTERVAL_MS: u64 = 1_000;

/// Maximum configurable intraday autosave interval (`1` hour = `3_600_000 ms`).
pub const MAX_AUTOSAVE_INTERVAL_MS: u64 = 3_600_000;

/// Configuration for intraday and lifecycle autosaving (`FR-07.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutosaveConfig {
    /// Master switch enabling automatic periodic and day-change saves (default `true`).
    pub enabled: bool,
    /// Periodic save interval in virtual milliseconds (`1_000..=3_600_000`, default `180_000`).
    pub interval_ms: u64,
    /// Trigger an immediate save whenever a new in-game day begins (default `true`).
    pub save_on_day_change: bool,
    /// Trigger a final save during graceful server shutdown (default `true`).
    pub save_on_shutdown: bool,
    /// Skip periodic interval saves when world state has not changed since the last scheduled save
    /// (default `true`).
    pub skip_when_clean: bool,
}

impl Default for AutosaveConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_ms: DEFAULT_AUTOSAVE_INTERVAL_MS,
            save_on_day_change: true,
            save_on_shutdown: true,
            skip_when_clean: true,
        }
    }
}

impl AutosaveConfig {
    /// Enables or disables automatic scheduled saves.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Sets the periodic save interval in virtual milliseconds (`1_000..=3_600_000`).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `interval_ms` is outside bounds.
    pub fn with_interval_ms(mut self, interval_ms: u64) -> Result<Self, WorldError> {
        validate_interval_ms(interval_ms)?;
        self.interval_ms = interval_ms;
        Ok(self)
    }

    /// Enables or disables automatic saving on day transitions.
    #[must_use]
    pub const fn with_save_on_day_change(mut self, enabled: bool) -> Self {
        self.save_on_day_change = enabled;
        self
    }

    /// Enables or disables final saving on graceful shutdown.
    #[must_use]
    pub const fn with_save_on_shutdown(mut self, enabled: bool) -> Self {
        self.save_on_shutdown = enabled;
        self
    }

    /// Enables or disables skipping periodic saves when no durable state changed.
    #[must_use]
    pub const fn with_skip_when_clean(mut self, skip: bool) -> Self {
        self.skip_when_clean = skip;
        self
    }

    /// Validates all autosave configuration bounds.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `interval_ms` is out of bounds.
    pub fn validate(&self) -> Result<(), WorldError> {
        validate_interval_ms(self.interval_ms)
    }
}

/// Reason why a world snapshot was scheduled for persistence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutosaveTrigger {
    /// Periodic intraday autosave interval elapsed (`FR-07.2`).
    PeriodicInterval,
    /// In-game day rolled over (`DayStarted` / `DayTransitionCompleted`).
    DayChanged,
    /// Explicitly triggered by an administrator, Control API, or plugin.
    Manual,
    /// Final flush triggered during graceful server shutdown.
    Shutdown,
}

/// Deterministic Sans-I/O autosave scheduler driven strictly by virtual timestamps (`now_ms`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutosaveScheduler {
    config: AutosaveConfig,
    last_scheduled_at_ms: u64,
    last_observed_now_ms: u64,
    last_saved_revision: u64,
    dirty: bool,
    pending_day_change: bool,
}

impl AutosaveScheduler {
    /// Creates a new validated [`AutosaveScheduler`] anchored at `initial_now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `config` is invalid.
    pub fn new(config: AutosaveConfig, initial_now_ms: u64) -> Result<Self, WorldError> {
        config.validate()?;
        Ok(Self {
            config,
            last_scheduled_at_ms: initial_now_ms,
            last_observed_now_ms: initial_now_ms,
            last_saved_revision: 0,
            dirty: false,
            pending_day_change: false,
        })
    }

    /// Creates a new [`AutosaveScheduler`] anchored to an existing [`World`]'s `now_ms` and
    /// `state_revision`.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `config` is invalid.
    pub fn for_world(config: AutosaveConfig, world: &World) -> Result<Self, WorldError> {
        let mut sched = Self::new(config, world.now_ms())?;
        sched.last_saved_revision = world.state_revision();
        Ok(sched)
    }

    /// Returns the active [`AutosaveConfig`].
    #[must_use]
    pub const fn config(&self) -> &AutosaveConfig {
        &self.config
    }

    /// Returns `true` if unsaved world mutations have been observed since the last scheduled save.
    #[must_use]
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Returns `true` if a day transition triggered a pending immediate save.
    #[must_use]
    pub const fn has_pending_day_change(&self) -> bool {
        self.pending_day_change
    }

    /// Returns the virtual timestamp (ms) of the last periodic anchor or completed trigger.
    #[must_use]
    pub const fn last_scheduled_at_ms(&self) -> u64 {
        self.last_scheduled_at_ms
    }

    /// Explicitly marks the world state as dirty (needing persistence on the next interval).
    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    /// Re-marks the world as dirty after a background save failure so the next periodic interval
    /// retries persistence even if no new mutations occurred while idle.
    pub fn mark_save_failed(&mut self) {
        self.dirty = true;
    }

    /// Compares `world_revision` against the last saved revision and marks dirty when changed.
    pub fn observe_revision(&mut self, world_revision: u64) {
        if world_revision != self.last_saved_revision {
            self.dirty = true;
        }
    }

    /// Inspects [`WorldStepOutput`] domain events to mark durable changes and day rollovers.
    ///
    /// Note: admin commands that emit no [`WorldEvent`] (such as `set_time_of_day`, `set_date`,
    /// `set_raining`, or server-originated location broadcasts) increment `World::state_revision()`
    /// and are automatically picked up by [`Self::poll_world`] or [`Self::observe_revision`].
    pub fn observe_step_output(&mut self, output: &WorldStepOutput) {
        for event in &output.events {
            match event {
                WorldEvent::DayStarted { .. } | WorldEvent::DayTransitionCompleted { .. } => {
                    self.dirty = true;
                    if self.config.save_on_day_change {
                        self.pending_day_change = true;
                    }
                }
                WorldEvent::PlayerJoined { .. }
                | WorldEvent::PlayerLeft { .. }
                | WorldEvent::ClockAdvanced { .. }
                | WorldEvent::InteriorInstanceCreated { .. }
                | WorldEvent::InteriorInstanceDestroyed { .. }
                | WorldEvent::PlayerWarped { .. }
                | WorldEvent::LocationDeltaRouted { .. }
                | WorldEvent::LocationMessageRouted { .. }
                | WorldEvent::FarmerDeltaApplied { .. } => {
                    self.dirty = true;
                }
                _ => {}
            }
        }
    }

    /// Evaluates whether an automatic save should fire at virtual timestamp `now_ms`.
    pub fn poll(&mut self, now_ms: u64) -> Option<AutosaveTrigger> {
        self.last_observed_now_ms = self.last_observed_now_ms.max(now_ms);
        if !self.config.enabled {
            return None;
        }
        if self.pending_day_change {
            self.pending_day_change = false;
            self.dirty = false;
            self.last_scheduled_at_ms = now_ms;
            return Some(AutosaveTrigger::DayChanged);
        }
        if now_ms.saturating_sub(self.last_scheduled_at_ms) < self.config.interval_ms {
            return None;
        }
        self.last_scheduled_at_ms = now_ms;
        if self.config.skip_when_clean && !self.dirty {
            return None;
        }
        self.dirty = false;
        Some(AutosaveTrigger::PeriodicInterval)
    }

    /// Observes `world.state_revision()` and polls the scheduler at `now_ms`, updating the saved
    /// revision anchor whenever a save trigger fires.
    pub fn poll_world(&mut self, now_ms: u64, world: &World) -> Option<AutosaveTrigger> {
        self.observe_revision(world.state_revision());
        let trigger = self.poll(now_ms);
        if trigger.is_some() {
            self.last_saved_revision = world.state_revision();
        }
        trigger
    }

    /// Records a manual save trigger at `now_ms`, resetting dirty state and interval anchor.
    pub fn request_manual(&mut self, now_ms: u64) -> AutosaveTrigger {
        self.last_observed_now_ms = self.last_observed_now_ms.max(now_ms);
        self.last_scheduled_at_ms = now_ms;
        self.dirty = false;
        self.pending_day_change = false;
        AutosaveTrigger::Manual
    }

    /// Records a manual save trigger at `now_ms` and syncs the saved revision anchor with `world`
    /// so [`Self::poll_world`] skips redundant saves until the world mutates again.
    pub fn request_manual_for_world(&mut self, now_ms: u64, world: &World) -> AutosaveTrigger {
        self.last_saved_revision = world.state_revision();
        self.request_manual(now_ms)
    }

    /// Evaluates whether a final shutdown save should run according to `save_on_shutdown`.
    pub fn request_shutdown(&mut self, now_ms: u64) -> Option<AutosaveTrigger> {
        self.last_observed_now_ms = self.last_observed_now_ms.max(now_ms);
        if !self.config.save_on_shutdown {
            return None;
        }
        self.last_scheduled_at_ms = now_ms;
        self.dirty = false;
        self.pending_day_change = false;
        Some(AutosaveTrigger::Shutdown)
    }

    /// Returns the next virtual timestamp (ms) when an automatic save check becomes due, or `None`
    /// when autosave is disabled.
    #[must_use]
    pub const fn next_deadline_ms(&self) -> Option<u64> {
        if !self.config.enabled {
            return None;
        }
        if self.pending_day_change {
            return Some(self.last_observed_now_ms);
        }
        Some(
            self.last_scheduled_at_ms
                .saturating_add(self.config.interval_ms),
        )
    }
}

/// Immediate non-blocking outcome of [`AutosaveWorker::submit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// Snapshot was queued for the background worker.
    Queued {
        /// Monotonic worker submission generation assigned to this snapshot.
        generation: u64,
    },
    /// Snapshot replaced an older unstarted queued snapshot (overload coalescing).
    Coalesced {
        /// Monotonic worker submission generation assigned to the new snapshot.
        generation: u64,
        /// Generation of the superseded older snapshot that will be skipped.
        replaced_generation: u64,
    },
    /// Worker is already shutting down and rejected the submission.
    RejectedShuttingDown,
}

/// Runtime telemetry snapshot exported by [`AutosaveWorker::metrics`] (`FR-09.1` Prometheus ready).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutosaveMetrics {
    /// Total snapshots accepted via `submit` / `submit_from_world`.
    pub submissions_total: u64,
    /// Number of superseded pending snapshots skipped due to latest-wins coalescing.
    pub coalesced_snapshots: u64,
    /// Total snapshot persistence transactions committed successfully.
    pub saves_succeeded: u64,
    /// Total snapshot persistence attempts that returned a storage error.
    pub saves_failed: u64,
    /// Consecutive storage failures since the last successful save.
    pub consecutive_failures: u64,
    /// Wall-clock duration (ms) of the most recent completed save attempt.
    pub last_save_duration_ms: Option<u64>,
    /// Maximum wall-clock duration (ms) observed across all completed save attempts.
    pub max_save_duration_ms: u64,
    /// Cumulative wall-clock duration (ms) spent inside `StorageBackend::save_snapshot`.
    pub total_save_duration_ms: u64,
    /// `WorldSnapshot.meta.snapshot_seq` of the most recent successfully persisted snapshot.
    pub last_saved_snapshot_seq: Option<u64>,
    /// Trigger associated with the most recent successfully persisted snapshot.
    pub last_saved_trigger: Option<AutosaveTrigger>,
    /// Most recent storage error string if the latest save attempt failed; cleared on recovery.
    pub last_error: Option<String>,
}

struct PendingSave {
    snapshot: WorldSnapshot,
    trigger: AutosaveTrigger,
    generation: u64,
}

#[derive(Default)]
struct WorkerState {
    pending: Option<PendingSave>,
    in_flight_generation: Option<u64>,
    next_generation: u64,
    completed_generation: u64,
    last_succeeded_generation: u64,
    last_error_generation: Option<u64>,
    last_error_message: Option<String>,
    acknowledged_error_generation: Option<u64>,
    shutting_down: bool,
    exited: bool,
    metrics: AutosaveMetrics,
}

#[derive(Debug, Clone, Copy, Default)]
struct WorkerProgress {
    completed_generation: u64,
    exited: bool,
}

struct WorkerShared {
    state: Mutex<WorkerState>,
    wake_worker: Notify,
    progress_tx: watch::Sender<WorkerProgress>,
}

/// Asynchronous background autosave worker isolating all DB I/O from the hot game tick (`FR-07.2`).
///
/// Dropping [`AutosaveWorker`] without calling [`Self::shutdown`] signals the background task to
/// exit cleanly after draining any active save so neither the task nor the `StorageBackend` pool
/// leaks.
#[derive(Debug)]
pub struct AutosaveWorker {
    shared: Arc<WorkerShared>,
    handle: Option<JoinHandle<()>>,
}

impl Drop for AutosaveWorker {
    fn drop(&mut self) {
        {
            let mut st = lock_unpoisoned(&self.shared.state);
            st.shutting_down = true;
        }
        self.shared.wake_worker.notify_one();
    }
}

impl std::fmt::Debug for WorkerShared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let st = lock_unpoisoned(&self.state);
        f.debug_struct("WorkerShared")
            .field("next_generation", &st.next_generation)
            .field("completed_generation", &st.completed_generation)
            .field("shutting_down", &st.shutting_down)
            .field("exited", &st.exited)
            .finish()
    }
}

impl AutosaveWorker {
    /// Spawns a dedicated background Tokio task persisting submitted snapshots into `backend`.
    #[must_use]
    pub fn spawn(backend: Arc<dyn StorageBackend>) -> Self {
        let (progress_tx, _rx) = watch::channel(WorkerProgress::default());
        let shared = Arc::new(WorkerShared {
            state: Mutex::new(WorkerState::default()),
            wake_worker: Notify::new(),
            progress_tx,
        });
        let worker_shared = Arc::clone(&shared);
        let handle = tokio::spawn(async move {
            run_worker_loop(worker_shared, backend).await;
        });
        Self {
            shared,
            handle: Some(handle),
        }
    }

    /// Submits `snapshot` for asynchronous persistence without blocking the caller (`O(1)`).
    ///
    /// If a previously queued snapshot has not yet started writing, it is coalesced (replaced)
    /// with `snapshot` so the worker always persists the freshest world state under load.
    #[must_use]
    pub fn submit(&self, snapshot: WorldSnapshot, trigger: AutosaveTrigger) -> SubmitOutcome {
        let outcome = {
            let mut st = lock_unpoisoned(&self.shared.state);
            if st.shutting_down || st.exited {
                return SubmitOutcome::RejectedShuttingDown;
            }
            st.next_generation = st.next_generation.saturating_add(1);
            let generation = st.next_generation;
            st.metrics.submissions_total = st.metrics.submissions_total.saturating_add(1);

            let job = PendingSave {
                snapshot,
                trigger,
                generation,
            };
            match st.pending.replace(job) {
                Some(old) => {
                    st.metrics.coalesced_snapshots =
                        st.metrics.coalesced_snapshots.saturating_add(1);
                    SubmitOutcome::Coalesced {
                        generation,
                        replaced_generation: old.generation,
                    }
                }
                None => SubmitOutcome::Queued { generation },
            }
        };
        self.shared.wake_worker.notify_one();
        outcome
    }

    /// Captures a snapshot from `world` and submits it non-blockingly to the background worker.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError`] if `world.capture_snapshot()` fails (e.g. XML limit violation).
    pub fn submit_from_world(
        &self,
        world: &World,
        trigger: AutosaveTrigger,
    ) -> Result<SubmitOutcome, WorldError> {
        let snapshot = world.capture_snapshot()?;
        Ok(self.submit(snapshot, trigger))
    }

    /// Returns a point-in-time copy of [`AutosaveMetrics`].
    #[must_use]
    pub fn metrics(&self) -> AutosaveMetrics {
        lock_unpoisoned(&self.shared.state).metrics.clone()
    }

    /// Returns `true` if a snapshot is currently queued or being written to the database.
    #[must_use]
    pub fn has_pending_or_in_flight(&self) -> bool {
        let st = lock_unpoisoned(&self.shared.state);
        st.pending.is_some() || st.in_flight_generation.is_some()
    }

    /// Waits asynchronously until all snapshots submitted prior to this call finish persisting.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::AutosaveFailed`] if the flushed snapshot failed to save or the
    /// worker terminated prematurely.
    pub async fn flush(&self) -> Result<AutosaveMetrics, StorageError> {
        let mut rx = self.shared.progress_tx.subscribe();
        let active_target = {
            let mut st = lock_unpoisoned(&self.shared.state);
            let active = st
                .pending
                .as_ref()
                .map(|p| p.generation)
                .or(st.in_flight_generation);
            if active.is_none() {
                if st.exited && st.completed_generation < st.next_generation {
                    return Err(StorageError::AutosaveFailed(
                        "autosave worker terminated before completing pending snapshot".to_owned(),
                    ));
                }
                if st.completed_generation > 0
                    && st.last_error_generation == Some(st.completed_generation)
                    && st.acknowledged_error_generation != Some(st.completed_generation)
                {
                    st.acknowledged_error_generation = Some(st.completed_generation);
                    let err = st
                        .last_error_message
                        .clone()
                        .unwrap_or_else(|| "autosave snapshot failed".to_owned());
                    return Err(StorageError::AutosaveFailed(err));
                }
                return Ok(st.metrics.clone());
            }
            active
        };

        let Some(target_gen) = active_target else {
            return Ok(self.metrics());
        };

        loop {
            let progress = *rx.borrow_and_update();
            if progress.completed_generation >= target_gen || progress.exited {
                break;
            }
            if rx.changed().await.is_err() {
                break;
            }
        }

        let mut st = lock_unpoisoned(&self.shared.state);
        if st.completed_generation < target_gen {
            return Err(StorageError::AutosaveFailed(
                "autosave worker terminated before flushing pending snapshot".to_owned(),
            ));
        }
        if st.last_succeeded_generation >= target_gen {
            return Ok(st.metrics.clone());
        }
        if let Some(err_gen) = st.last_error_generation {
            st.acknowledged_error_generation = Some(err_gen);
        }
        let err = st
            .last_error_message
            .clone()
            .unwrap_or_else(|| "autosave snapshot failed".to_owned());
        Err(StorageError::AutosaveFailed(err))
    }

    /// Gracefully stops the background worker, optionally persisting `final_snapshot` first.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::AutosaveFailed`] if the worker task aborted, rejected
    /// `final_snapshot`, or a flushed/final shutdown snapshot failed to persist.
    pub async fn shutdown(
        mut self,
        final_snapshot: Option<WorldSnapshot>,
    ) -> Result<AutosaveMetrics, StorageError> {
        let final_gen = if let Some(snapshot) = final_snapshot {
            match self.submit(snapshot, AutosaveTrigger::Shutdown) {
                SubmitOutcome::Queued { generation }
                | SubmitOutcome::Coalesced { generation, .. } => Some(generation),
                SubmitOutcome::RejectedShuttingDown => {
                    return Err(StorageError::AutosaveFailed(
                        "autosave worker already stopped before accepting final snapshot"
                            .to_owned(),
                    ));
                }
            }
        } else {
            None
        };

        let required_target = {
            let mut st = lock_unpoisoned(&self.shared.state);
            st.shutting_down = true;
            final_gen.or_else(|| {
                st.pending
                    .as_ref()
                    .map(|p| p.generation)
                    .or(st.in_flight_generation)
            })
        };
        self.shared.wake_worker.notify_one();

        if let Some(handle) = self.handle.take() {
            handle.await.map_err(|err| {
                StorageError::AutosaveFailed(format!("autosave worker task join error: {err}"))
            })?;
        }

        let st = lock_unpoisoned(&self.shared.state);
        if let Some(target_gen) = required_target {
            if st.completed_generation < target_gen {
                return Err(StorageError::AutosaveFailed(
                    "autosave worker stopped before completing final snapshot".to_owned(),
                ));
            }
            if st.last_succeeded_generation < target_gen {
                let err = st
                    .last_error_message
                    .clone()
                    .unwrap_or_else(|| "final autosave snapshot failed".to_owned());
                return Err(StorageError::AutosaveFailed(err));
            }
        }
        info!(
            saves_succeeded = st.metrics.saves_succeeded,
            saves_failed = st.metrics.saves_failed,
            coalesced = st.metrics.coalesced_snapshots,
            "autosave worker shut down cleanly"
        );
        Ok(st.metrics.clone())
    }
}

struct WorkerExitGuard {
    shared: Arc<WorkerShared>,
}

impl Drop for WorkerExitGuard {
    fn drop(&mut self) {
        let completed_generation = {
            let mut st = lock_unpoisoned(&self.shared.state);
            st.in_flight_generation = None;
            st.exited = true;
            st.completed_generation
        };
        let _ = self.shared.progress_tx.send(WorkerProgress {
            completed_generation,
            exited: true,
        });
    }
}

async fn run_worker_loop(shared: Arc<WorkerShared>, backend: Arc<dyn StorageBackend>) {
    let _exit_guard = WorkerExitGuard {
        shared: Arc::clone(&shared),
    };
    loop {
        let next_job = {
            let mut st = lock_unpoisoned(&shared.state);
            if let Some(job) = st.pending.take() {
                st.in_flight_generation = Some(job.generation);
                Some(job)
            } else if st.shutting_down {
                break;
            } else {
                None
            }
        };

        let Some(job) = next_job else {
            shared.wake_worker.notified().await;
            continue;
        };

        let started = Instant::now();
        let result = backend.save_snapshot(&job.snapshot).await;
        let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;

        let progress = record_save_outcome(&shared.state, &job, result, elapsed_ms);
        let _ = shared.progress_tx.send(progress);
    }
}

fn record_save_outcome(
    state: &Mutex<WorkerState>,
    job: &PendingSave,
    result: Result<(), StorageError>,
    elapsed_ms: u64,
) -> WorkerProgress {
    let mut st = lock_unpoisoned(state);
    st.in_flight_generation = None;
    st.completed_generation = st.completed_generation.max(job.generation);
    st.metrics.last_save_duration_ms = Some(elapsed_ms);
    st.metrics.max_save_duration_ms = st.metrics.max_save_duration_ms.max(elapsed_ms);
    st.metrics.total_save_duration_ms =
        st.metrics.total_save_duration_ms.saturating_add(elapsed_ms);

    match result {
        Ok(()) => {
            st.last_succeeded_generation = st.last_succeeded_generation.max(job.generation);
            st.last_error_generation = None;
            st.last_error_message = None;
            st.acknowledged_error_generation = None;
            st.metrics.saves_succeeded = st.metrics.saves_succeeded.saturating_add(1);
            st.metrics.consecutive_failures = 0;
            st.metrics.last_saved_snapshot_seq = Some(job.snapshot.meta.snapshot_seq);
            st.metrics.last_saved_trigger = Some(job.trigger);
            st.metrics.last_error = None;
            debug!(
                world_id = %job.snapshot.meta.world_id,
                snapshot_seq = job.snapshot.meta.snapshot_seq,
                trigger = ?job.trigger,
                elapsed_ms,
                "autosave snapshot committed"
            );
        }
        Err(err) => {
            let msg = err.to_string();
            st.last_error_generation = Some(job.generation);
            st.last_error_message = Some(msg.clone());
            st.metrics.saves_failed = st.metrics.saves_failed.saturating_add(1);
            st.metrics.consecutive_failures = st.metrics.consecutive_failures.saturating_add(1);
            st.metrics.last_error = Some(msg);
            error!(
                world_id = %job.snapshot.meta.world_id,
                snapshot_seq = job.snapshot.meta.snapshot_seq,
                trigger = ?job.trigger,
                elapsed_ms,
                consecutive_failures = st.metrics.consecutive_failures,
                error = %err,
                "autosave snapshot failed (isolated from game tick)"
            );
        }
    }

    WorkerProgress {
        completed_generation: st.completed_generation,
        exited: false,
    }
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn validate_interval_ms(interval_ms: u64) -> Result<(), WorldError> {
    if !(MIN_AUTOSAVE_INTERVAL_MS..=MAX_AUTOSAVE_INTERVAL_MS).contains(&interval_ms) {
        return Err(WorldError::InvalidConfig {
            field: "autosave.interval_ms",
            reason: format!(
                "must be within {MIN_AUTOSAVE_INTERVAL_MS}..={MAX_AUTOSAVE_INTERVAL_MS} ms (got {interval_ms})"
            ),
        });
    }
    Ok(())
}
