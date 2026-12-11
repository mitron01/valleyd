//! Non-blocking persistence helpers for `valleyd-server`:
//! - [`AutosaveSaveTrigger`] connecting `valleyd-api` `POST /api/v1/world/save` to [`AutosaveWorker`]
//! - [`PluginStorageFlusher`] persisting dirty `plugin_kv` / `entity_pdc` mutations off the hot tick.

use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::task::JoinHandle;
use tracing::{debug, error};
use valleyd_api::{ControlError, SaveStatus, SaveTrigger, SaveWorldResponse};
use valleyd_plugin::InMemoryPluginStorage;
use valleyd_world::{
    AutosaveScheduler, AutosaveWorker, PluginStorageMutation, StorageBackend, StorageError,
    SubmitOutcome, World,
};

/// Non-blocking [`SaveTrigger`] backed by [`AutosaveWorker`] and [`AutosaveScheduler`].
pub struct AutosaveSaveTrigger<'a> {
    worker: &'a AutosaveWorker,
    scheduler: &'a mut AutosaveScheduler,
}

impl<'a> AutosaveSaveTrigger<'a> {
    /// Creates a save trigger targeting `worker` and updating `scheduler`.
    #[must_use]
    pub fn new(worker: &'a AutosaveWorker, scheduler: &'a mut AutosaveScheduler) -> Self {
        Self { worker, scheduler }
    }
}

impl SaveTrigger for AutosaveSaveTrigger<'_> {
    fn trigger_save(
        &mut self,
        world: &World,
        _reason: Option<&str>,
    ) -> Result<SaveWorldResponse, ControlError> {
        let snapshot = world
            .capture_snapshot()
            .map_err(|err| ControlError::Internal(err.to_string()))?;
        let world_id = snapshot.meta.world_id.clone();
        let state_revision = snapshot.meta.snapshot_seq;
        let captured_at_ms = snapshot.meta.sim_now_ms;
        let trigger = self
            .scheduler
            .request_manual_for_world(world.now_ms(), world);

        match self.worker.submit(snapshot, trigger) {
            SubmitOutcome::Queued { .. } | SubmitOutcome::Coalesced { .. } => {
                Ok(SaveWorldResponse {
                    status: SaveStatus::Queued,
                    world_id,
                    state_revision,
                    captured_at_ms,
                })
            }
            SubmitOutcome::RejectedShuttingDown => Err(ControlError::Conflict(
                "server is shutting down; manual save rejected".to_owned(),
            )),
        }
    }
}

type FlushBatchResult = Result<usize, (Vec<PluginStorageMutation>, StorageError)>;

/// Asynchronous background flusher for `plugin_kv` / `entity_pdc` mutations (`FR-08.1`, `NFR 4.1`).
///
/// Ensures game ticks never block on SQLite/PostgreSQL I/O while preserving failed batches for
/// retry and guaranteeing a synchronous final flush on graceful shutdown.
pub struct PluginStorageFlusher {
    backend: Arc<dyn StorageBackend>,
    world_id: String,
    in_flight: Option<JoinHandle<FlushBatchResult>>,
    retry_queue: Vec<PluginStorageMutation>,
    flushed_total: usize,
}

impl PluginStorageFlusher {
    /// Creates a new background flusher bound to `(backend, world_id)`.
    #[must_use]
    pub fn new(backend: Arc<dyn StorageBackend>, world_id: impl Into<String>) -> Self {
        Self {
            backend,
            world_id: world_id.into(),
            in_flight: None,
            retry_queue: Vec::new(),
            flushed_total: 0,
        }
    }

    /// Non-blockingly polls any finished background batch and launches a new flush if dirty
    /// mutations exist and no batch is currently in flight.
    pub fn poll_and_submit(&mut self, mem: &mut InMemoryPluginStorage) {
        self.poll_completed_nonblocking();
        if self.in_flight.is_some() {
            return;
        }
        let batch = self.take_pending_batch(mem);
        if batch.is_empty() {
            return;
        }
        let backend = Arc::clone(&self.backend);
        let world_id = self.world_id.clone();
        self.in_flight = Some(tokio::spawn(async move {
            let count = batch.len();
            match backend
                .apply_plugin_storage_mutations(&world_id, &batch)
                .await
            {
                Ok(()) => Ok(count),
                Err(err) => Err((batch, err)),
            }
        }));
    }

    /// Awaits any active background flush and synchronously commits remaining dirty mutations
    /// during graceful shutdown.
    ///
    /// # Errors
    ///
    /// Returns an error if the final database write fails.
    pub async fn shutdown_flush(&mut self, mem: &mut InMemoryPluginStorage) -> Result<usize> {
        self.await_in_flight_batch().await;
        let final_batch = self.take_pending_batch(mem);
        if final_batch.is_empty() {
            return Ok(self.flushed_total);
        }
        let count = final_batch.len();
        if let Err(err) = self
            .backend
            .apply_plugin_storage_mutations(&self.world_id, &final_batch)
            .await
        {
            prepend_retry(&mut self.retry_queue, final_batch);
            return Err(err).context("failed to flush plugin_kv/entity_pdc on graceful shutdown");
        }
        self.flushed_total = self.flushed_total.saturating_add(count);
        debug!(
            world_id = %self.world_id,
            mutations = count,
            "flushed final plugin storage mutations on shutdown"
        );
        Ok(self.flushed_total)
    }

    async fn await_in_flight_batch(&mut self) {
        let Some(handle) = self.in_flight.take() else {
            return;
        };
        match handle.await {
            Ok(Ok(count)) => {
                self.flushed_total = self.flushed_total.saturating_add(count);
            }
            Ok(Err((failed, err))) => {
                error!(
                    world_id = %self.world_id,
                    error = %err,
                    "in-flight plugin storage flush failed before shutdown; retrying"
                );
                prepend_retry(&mut self.retry_queue, failed);
            }
            Err(err) => {
                error!(
                    world_id = %self.world_id,
                    error = %err,
                    "plugin storage flush task aborted before shutdown"
                );
            }
        }
    }

    fn poll_completed_nonblocking(&mut self) {
        let is_done = self
            .in_flight
            .as_ref()
            .is_some_and(tokio::task::JoinHandle::is_finished);
        if !is_done {
            return;
        }
        let Some(handle) = self.in_flight.take() else {
            return;
        };
        let mut handle = handle;
        if let Some(res) = futures_now_or_never(&mut handle) {
            match res {
                Ok(Ok(count)) => {
                    self.flushed_total = self.flushed_total.saturating_add(count);
                    debug!(
                        world_id = %self.world_id,
                        mutations = count,
                        "flushed plugin storage mutations in background"
                    );
                }
                Ok(Err((failed, err))) => {
                    error!(
                        world_id = %self.world_id,
                        error = %err,
                        "background plugin storage flush failed (isolated from game tick)"
                    );
                    prepend_retry(&mut self.retry_queue, failed);
                }
                Err(err) => {
                    error!(
                        world_id = %self.world_id,
                        error = %err,
                        "background plugin storage flush task failed to join"
                    );
                }
            }
        } else {
            self.in_flight = Some(handle);
        }
    }

    fn take_pending_batch(
        &mut self,
        mem: &mut InMemoryPluginStorage,
    ) -> Vec<PluginStorageMutation> {
        let mut batch = std::mem::take(&mut self.retry_queue);
        if mem.dirty_count() > 0 {
            batch.extend(mem.peek_dirty_mutations());
            mem.clear_dirty();
        }
        batch
    }
}

fn prepend_retry(
    retry_queue: &mut Vec<PluginStorageMutation>,
    mut failed: Vec<PluginStorageMutation>,
) {
    failed.append(retry_queue);
    *retry_queue = failed;
}

fn futures_now_or_never<F: std::future::Future + Unpin>(fut: &mut F) -> Option<F::Output> {
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    match std::pin::Pin::new(fut).poll(&mut cx) {
        std::task::Poll::Ready(val) => Some(val),
        std::task::Poll::Pending => None,
    }
}
