//! Authoritative `valleyd-server` runtime wiring `lidgren`, `sdv-protocol`, `valleyd-world`,
//! `valleyd-plugin`, and `valleyd-api` with non-blocking autosave and graceful shutdown (`FR-10`).

pub mod persistence;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use lidgren::{ChannelId, LidgrenServer, PeerEvent};
use sdv_protocol::chat::{
    ChatMessage, ChatMessageCodec, PUBLIC_RECIPIENT_ID, ProvisionalV16ChatCodec,
};
use sdv_protocol::envelope::{MessageType, OutgoingMessage};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tracing::{debug, error, info, warn};
use valleyd_api::{
    ApiMetrics, ApiState, Argon2Profile, AuthService, ControlReceiver, ControlRequest, StreamEvent,
    StreamHub, WorldControlAdapter, control_channel, serve_with_listener,
};
use valleyd_plugin::{
    CommandSender, Plugin, PluginManager, SqlPluginStorage, WorldEventBridge,
    apply_plugin_effects_with_hook,
};
use valleyd_world::{
    AutosaveScheduler, AutosaveWorker, SessionId, StorageBackend, SubmitOutcome, World,
    WorldAction, WorldEvent, WorldStepOutput, init_world_in_storage,
};

use crate::config::ServerConfig;
use crate::console::{
    ConsoleReceiver, ConsoleSender, build_command_lookup, console_channel, handle_console_line,
    reply_console, try_handle_control_api_builtin_command,
};
use crate::logging::{LogStreamRegistration, register_log_stream_sink};
use crate::telemetry::{RuntimeTelemetry, TickObservation};
use crate::wire::WireCodec;

use self::persistence::{AutosaveSaveTrigger, PluginStorageFlusher};

/// Maximum simulated milliseconds advanced in a single wall-clock tick to avoid burst catch-up
/// spikes after OS suspend or container pause.
const MAX_TICK_DT_MS: u64 = 1_000;

/// Maximum queued Control API envelopes serviced per tick/drain pass.
const MAX_CONTROL_DRAIN_PER_STEP: usize = 64;

/// Maximum buffered Lidgren UDP events drained per event-loop turn before yielding back to
/// simulation ticks and shutdown checks (prevents tick starvation under heavy UDP load).
const MAX_UDP_EVENTS_PER_POLL: usize = 64;

/// Short guaranteed-to-fit fallback Lidgren `Disconnect (135)` reason used when an operator or
/// plugin supplies a reason string exceeding the active connection MTU.
const FALLBACK_DISCONNECT_REASON: &str = "Disconnected by server";

/// Maximum bounded cascade depth when applying follow-up `PluginEffect`s generated from
/// `WorldEventBridge::observe_world_step` (prevents infinite plugin event feedback loops).
const MAX_EFFECT_CASCADE_DEPTH: usize = 3;

/// Interval between live [`StreamEvent::Metrics`] frames published to subscribed WebSocket clients.
const METRICS_STREAM_INTERVAL: Duration = Duration::from_secs(1);

/// Handle allowing callers, OS signal handlers, or tests to trigger graceful shutdown cleanly.
#[derive(Debug, Clone)]
pub struct ShutdownHandle {
    tx: watch::Sender<bool>,
}

impl ShutdownHandle {
    /// Signals the running server to begin graceful shutdown (idempotent).
    pub fn trigger(&self) {
        let _ = self.tx.send(true);
    }

    /// Subscribes to shutdown notifications.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.tx.subscribe()
    }
}

/// Summary returned when [`RunningServer::run`] finishes graceful shutdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShutdownReport {
    /// Persistent world identifier served by this instance.
    pub world_id: String,
    /// `true` if a final shutdown snapshot was saved successfully (or `save_on_shutdown = false`).
    pub final_save_succeeded: bool,
    /// Latest successfully persisted snapshot revision reported by `AutosaveWorker`.
    pub last_saved_snapshot_seq: Option<u64>,
    /// Total `plugin_kv`/`entity_pdc` mutations persisted during the server lifetime.
    pub plugin_mutations_flushed: usize,
    /// Number of connected Lidgren peers notified with `Disconnect (135)` during shutdown.
    pub disconnected_peers: usize,
    /// Total simulation ticks executed before shutdown.
    pub ticks_executed: u64,
    /// Cumulative Lidgren transport security/diagnostic counters observed over the run.
    pub peer_stats: lidgren::PeerStats,
    /// Observed simulation tick p50 duration in microseconds (from the latest sliding window).
    pub tick_p50_us: u64,
    /// Observed simulation tick p95 duration in microseconds (from the latest sliding window).
    pub tick_p95_us: u64,
    /// Observed simulation tick p99 duration in microseconds (from the latest sliding window).
    pub tick_p99_us: u64,
}

/// Builder options for launching [`RunningServer`] programmatically or from the CLI.
pub struct ServerLaunchOptions {
    /// Validated server configuration.
    pub config: ServerConfig,
    /// Native Rust plugins to register, load, and enable before accepting players.
    pub plugins: Vec<Box<dyn Plugin>>,
    /// `Argon2id` cost profile for Control API auth (defaults to [`Argon2Profile::Production`]).
    pub argon2_profile: Argon2Profile,
}

impl ServerLaunchOptions {
    /// Creates default launch options using [`Argon2Profile::Production`] and zero built-in
    /// third-party plugins.
    #[must_use]
    pub fn new(config: ServerConfig) -> Self {
        Self {
            config,
            plugins: Vec::new(),
            argon2_profile: Argon2Profile::Production,
        }
    }

    /// Appends a native Rust [`Plugin`] to be loaded and enabled at startup.
    #[must_use]
    pub fn with_plugin(mut self, plugin: Box<dyn Plugin>) -> Self {
        self.plugins.push(plugin);
        self
    }

    /// Overrides the `Argon2id` profile used by [`AuthService`] (tests may select `FastTest`).
    #[must_use]
    pub const fn with_argon2_profile(mut self, profile: Argon2Profile) -> Self {
        self.argon2_profile = profile;
        self
    }
}

struct ApiRuntime {
    local_addr: SocketAddr,
    control_rx: Option<ControlReceiver>,
    stream: StreamHub,
    metrics: ApiMetrics,
    _log_sink: LogStreamRegistration,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<Result<(), valleyd_api::ApiError>>>,
}

/// Fully initialized `valleyd` server ready to run its authoritative event loop.
pub struct RunningServer {
    config: ServerConfig,
    wire: WireCodec,
    chat_codec: ProvisionalV16ChatCodec,
    storage: Arc<dyn StorageBackend>,
    world: World,
    plugins: PluginManager,
    autosave_scheduler: AutosaveScheduler,
    autosave_worker: AutosaveWorker,
    plugin_flusher: PluginStorageFlusher,
    lidgren: LidgrenServer,
    udp_local_addr: SocketAddr,
    api: Option<ApiRuntime>,
    console_tx: ConsoleSender,
    console_rx: ConsoleReceiver,
    shutdown_handle: ShutdownHandle,
    shutdown_rx: watch::Receiver<bool>,
    telemetry: RuntimeTelemetry,
    udp_work_since_last_tick: Duration,
    defer_udp_flush: bool,
    udp_flush_pending: bool,
    last_metrics_stream_at: Option<Instant>,
    next_session_id: u64,
    addr_to_session: BTreeMap<SocketAddr, SessionId>,
    session_to_addr: BTreeMap<SessionId, SocketAddr>,
}

impl RunningServer {
    /// Initializes all server layers using default [`ServerLaunchOptions`].
    ///
    /// # Errors
    ///
    /// Returns an error if config validation, storage connection/migration, world bootstrap,
    /// plugin loading, UDP bind, or Control API bind fails.
    pub async fn start(config: ServerConfig) -> Result<Self> {
        Self::start_with_options(ServerLaunchOptions::new(config)).await
    }

    /// Initializes all server layers with explicit [`ServerLaunchOptions`].
    ///
    /// # Errors
    ///
    /// Returns an error if any startup step fails; partially opened storage pools are closed cleanly.
    pub async fn start_with_options(options: ServerLaunchOptions) -> Result<Self> {
        let ServerLaunchOptions {
            config,
            plugins: user_plugins,
            argon2_profile,
        } = options;
        config.validate().context("server configuration invalid")?;
        let schema = config.load_protocol_schema()?;
        let wire = WireCodec::from_network_config(&config.network, schema.message_id_map().clone());

        config.storage.ensure_sqlite_parent_dir()?;
        let storage_cfg = config.storage.to_storage_config()?;
        let storage = storage_cfg
            .connect()
            .await
            .context("failed to connect StorageBackend")?;

        match start_after_storage(
            config,
            schema,
            wire,
            Arc::clone(&storage),
            user_plugins,
            argon2_profile,
        )
        .await
        {
            Ok(server) => Ok(server),
            Err(err) => {
                if let Err(close_err) = storage.close().await {
                    warn!(error = %close_err, "failed to close StorageBackend after startup error");
                }
                Err(err)
            }
        }
    }

    /// Returns the actual local UDP address bound by Lidgren (resolves ephemeral `:0` ports).
    #[must_use]
    pub const fn udp_addr(&self) -> SocketAddr {
        self.udp_local_addr
    }

    /// Returns the actual local HTTP/WS address bound by `valleyd-api`, or `None` if disabled.
    #[must_use]
    pub fn api_addr(&self) -> Option<SocketAddr> {
        self.api.as_ref().map(|a| a.local_addr)
    }

    /// Returns a cloneable [`ConsoleSender`] for submitting console commands.
    #[must_use]
    pub fn console_sender(&self) -> ConsoleSender {
        self.console_tx.clone()
    }

    /// Returns a cloneable [`ShutdownHandle`] for triggering graceful shutdown.
    #[must_use]
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        self.shutdown_handle.clone()
    }

    /// Runs the authoritative server event loop until graceful shutdown completes (`FR-10.3`).
    ///
    /// # Errors
    ///
    /// Returns an error if a fatal UDP socket I/O error or final shutdown persistence error occurs.
    pub async fn run(mut self) -> Result<ShutdownReport> {
        self.apply_and_dispatch_plugin_effects().await;

        let tick_period = self.config.tick_duration();
        let mut tick_timer = tokio::time::interval(tick_period);
        tick_timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut last_tick_at = Instant::now();

        loop {
            if *self.shutdown_rx.borrow() {
                break;
            }
            let step_result = self
                .poll_next_event(&mut tick_timer, &mut last_tick_at)
                .await?;
            if step_result == LoopControl::Shutdown {
                break;
            }
        }

        self.perform_graceful_shutdown().await
    }

    async fn poll_next_event(
        &mut self,
        tick_timer: &mut tokio::time::Interval,
        last_tick_at: &mut Instant,
    ) -> Result<LoopControl> {
        let control_enabled = self
            .api
            .as_ref()
            .is_some_and(|api| api.control_rx.is_some());
        tokio::select! {
            biased;
            changed = self.shutdown_rx.changed() => {
                if changed.is_err() || *self.shutdown_rx.borrow() {
                    return Ok(LoopControl::Shutdown);
                }
            }
            // Fixed simulation tick takes priority over inbound UDP/API traffic so high packet
            // rates or UDP floods can never starve World::tick, autosave, or telemetry.
            _ = tick_timer.tick() => {
                if self.run_simulation_tick(last_tick_at).await {
                    return Ok(LoopControl::Shutdown);
                }
            }
            maybe_console = self.console_rx.recv() => {
                if let Some(req) = maybe_console
                    && self.service_console_request(req).await
                {
                    return Ok(LoopControl::Shutdown);
                }
            }
            maybe_ctrl = recv_control_envelope(&mut self.api), if control_enabled => {
                match maybe_ctrl {
                    Some(env) => {
                        self.service_single_control_envelope(env).await;
                        self.drain_control_queue().await;
                    }
                    None => {
                        error!("Control API channel closed unexpectedly; detaching Control API");
                        stop_control_api(self.api.take()).await;
                    }
                }
            }
            udp_res = self.lidgren.next_event() => {
                match udp_res {
                    Ok(event) => {
                        self.process_udp_event_batch(event).await;
                    }
                    Err(err) => {
                        return Err(err).context("fatal Lidgren UDP socket error");
                    }
                }
            }
        }
        Ok(LoopControl::Continue)
    }

    async fn process_udp_event_batch(&mut self, first_event: PeerEvent) {
        let batch_start = Instant::now();
        self.defer_udp_flush = true;
        self.udp_flush_pending = false;

        self.handle_udp_event(first_event).await;
        for _ in 1..MAX_UDP_EVENTS_PER_POLL {
            let Some(queued) = self.lidgren.try_next_event() else {
                break;
            };
            self.handle_udp_event(queued).await;
        }

        self.defer_udp_flush = false;
        if std::mem::take(&mut self.udp_flush_pending)
            && let Err(err) = self.lidgren.flush().await
        {
            debug!(error = %err, "Lidgren batch flush error after UDP event batch");
        }
        self.udp_work_since_last_tick = self
            .udp_work_since_last_tick
            .saturating_add(batch_start.elapsed());
    }

    async fn run_simulation_tick(&mut self, last_tick_at: &mut Instant) -> bool {
        let tick_start = Instant::now();
        let elapsed = tick_start.saturating_duration_since(*last_tick_at);
        *last_tick_at = tick_start;
        let dt_ms = u64::try_from(elapsed.as_millis())
            .unwrap_or(MAX_TICK_DT_MS)
            .min(MAX_TICK_DT_MS);

        let tick_result = {
            let mut bridge = WorldEventBridge::new(&mut self.plugins);
            self.world.tick_with_hook(dt_ms, &mut bridge)
        };
        match tick_result {
            Ok(output) => {
                self.dispatch_world_outputs(vec![output]).await;
            }
            Err(err) => {
                error!(error = %err, "World::tick failed");
            }
        }

        let _ = self.plugins.tick(self.world.now_ms());
        self.apply_and_dispatch_plugin_effects().await;

        self.drain_control_queue().await;
        while let Some(req) = self.console_rx.try_recv() {
            if self.service_console_request(req).await {
                return true;
            }
        }

        self.poll_autosave_and_plugin_storage();

        if let Err(err) = self.lidgren.flush().await {
            warn!(error = %err, "Lidgren flush error during simulation tick");
        }

        self.record_tick_telemetry(tick_start, elapsed);
        false
    }

    fn record_tick_telemetry(&mut self, tick_start: Instant, elapsed: Duration) {
        let tick_body = tick_start.elapsed();
        let udp_work = std::mem::take(&mut self.udp_work_since_last_tick);
        let total_tick_cpu = tick_body.saturating_add(udp_work);
        if total_tick_cpu >= Duration::from_millis(5) {
            debug!(
                tick_body_us = u64::try_from(tick_body.as_micros()).unwrap_or(u64::MAX),
                udp_work_us = u64::try_from(udp_work.as_micros()).unwrap_or(u64::MAX),
                online = self.world.online_player_count(),
                "elevated simulation tick duration"
            );
        }
        let autosave_metrics = self.autosave_worker.metrics();
        let peer_stats = self.lidgren.peer().stats();
        let api_metrics = self.api.as_ref().map(|a| &a.metrics);
        let save_failed = self.telemetry.record_tick(&TickObservation {
            tick_duration: total_tick_cpu,
            interval_since_prev: elapsed,
            world: &self.world,
            plugins: &self.plugins,
            peer_stats,
            autosave_metrics: &autosave_metrics,
            api_metrics,
        });
        if save_failed {
            self.autosave_scheduler.mark_save_failed();
        }
        self.maybe_publish_stream_metrics(tick_start);
    }

    fn maybe_publish_stream_metrics(&mut self, tick_start: Instant) {
        let Some(api) = &self.api else {
            return;
        };
        if api.stream.subscriber_count() == 0 {
            return;
        }
        if self.last_metrics_stream_at.is_some_and(|prev| {
            tick_start.saturating_duration_since(prev) < METRICS_STREAM_INTERVAL
        }) {
            return;
        }
        self.last_metrics_stream_at = Some(tick_start);
        let snap = self.telemetry.snapshot();
        api.stream.publish(StreamEvent::Metrics {
            timestamp_ms: self.world.now_ms(),
            tps: snap.tps,
            tick_p99_ms: snap.tick_p99_ms,
            online_players: self.world.online_player_count(),
            memory_rss_bytes: snap.memory_rss_bytes,
        });
    }

    fn poll_autosave_and_plugin_storage(&mut self) {
        if let Some(trigger) = self
            .autosave_scheduler
            .poll_world(self.world.now_ms(), &self.world)
        {
            match self.world.capture_snapshot() {
                Ok(snapshot) => {
                    let seq = snapshot.meta.snapshot_seq;
                    match self.autosave_worker.submit(snapshot, trigger) {
                        SubmitOutcome::Queued { generation }
                        | SubmitOutcome::Coalesced { generation, .. } => {
                            debug!(
                                ?trigger,
                                generation,
                                snapshot_seq = seq,
                                "submitted non-blocking world snapshot"
                            );
                        }
                        SubmitOutcome::RejectedShuttingDown => {}
                    }
                }
                Err(err) => {
                    error!(error = %err, "failed to capture world snapshot for autosave");
                    self.autosave_scheduler.mark_save_failed();
                }
            }
        }
        self.plugin_flusher
            .poll_and_submit(self.plugins.storage_mut());
    }

    async fn handle_udp_event(&mut self, event: PeerEvent) {
        match event {
            PeerEvent::Connected {
                addr,
                remote_unique_id,
                ..
            } => self.on_peer_connected(addr, remote_unique_id).await,
            PeerEvent::Disconnected { addr, reason, .. } => {
                self.on_peer_disconnected(addr, &reason).await;
            }
            PeerEvent::MessageReceived {
                addr,
                channel,
                payload,
                ..
            } if channel == ChannelId::ZERO => {
                self.on_peer_payload(addr, &payload).await;
            }
            PeerEvent::DiscoveryRequest { .. }
            | PeerEvent::MtuExpanded { .. }
            | PeerEvent::MessageReceived { .. }
            | PeerEvent::DiscoveryResponse { .. } => {}
        }
    }

    async fn on_peer_connected(&mut self, addr: SocketAddr, remote_unique_id: i64) {
        if let Some(existing) = self.addr_to_session.remove(&addr) {
            let _ = self.session_to_addr.remove(&existing);
            let out = {
                let mut bridge = WorldEventBridge::new(&mut self.plugins);
                self.world
                    .on_session_disconnected_with_hook(existing, &mut bridge)
            };
            self.dispatch_world_outputs(vec![out]).await;
        }
        let session_id = SessionId(self.next_session_id);
        self.next_session_id = self.next_session_id.saturating_add(1);
        self.addr_to_session.insert(addr, session_id);
        self.session_to_addr.insert(session_id, addr);
        debug!(%addr, %session_id, remote_unique_id, "Lidgren peer connected");

        match self.world.on_session_connected(session_id) {
            Ok(out) => self.dispatch_world_outputs(vec![out]).await,
            Err(err) => {
                warn!(%addr, %session_id, error = %err, "World rejected new transport session");
                let _ = self.addr_to_session.remove(&addr);
                let _ = self.session_to_addr.remove(&session_id);
                let _ = self.lidgren.disconnect(addr, "Lobby unavailable").await;
            }
        }
    }

    async fn on_peer_disconnected(&mut self, addr: SocketAddr, reason: &lidgren::DisconnectReason) {
        let Some(session_id) = self.addr_to_session.remove(&addr) else {
            return;
        };
        let _ = self.session_to_addr.remove(&session_id);
        debug!(%addr, %session_id, ?reason, "Lidgren peer disconnected");
        let out = {
            let mut bridge = WorldEventBridge::new(&mut self.plugins);
            self.world
                .on_session_disconnected_with_hook(session_id, &mut bridge)
        };
        self.dispatch_world_outputs(vec![out]).await;
    }

    async fn on_peer_payload(&mut self, addr: SocketAddr, payload: &[u8]) {
        let Some(&session_id) = self.addr_to_session.get(&addr) else {
            debug!(%addr, "ignoring payload for unmapped Lidgren address");
            return;
        };
        let envelopes = match self.wire.decode_envelopes(payload) {
            Ok(envs) => envs,
            Err(err) => {
                warn!(%addr, %session_id, error = %err, "dropped malformed wire frame");
                return;
            }
        };
        for envelope in envelopes {
            self.handle_client_envelope(session_id, &envelope).await;
        }
    }

    async fn handle_client_envelope(&mut self, session_id: SessionId, envelope: &OutgoingMessage) {
        if envelope.message_type == MessageType::ChatMessage
            && self
                .try_handle_player_slash_command(session_id, envelope)
                .await
        {
            return;
        }

        let result = {
            let mut bridge = WorldEventBridge::new(&mut self.plugins);
            self.world
                .handle_client_envelope_with_hook(session_id, envelope, &mut bridge)
        };
        match result {
            Ok(output) => {
                self.dispatch_world_outputs(vec![output]).await;
                self.apply_and_dispatch_plugin_effects().await;
            }
            Err(err) => {
                warn!(
                    %session_id,
                    message_type = ?envelope.message_type,
                    error = %err,
                    "client envelope rejected by World"
                );
            }
        }
    }

    async fn try_handle_player_slash_command(
        &mut self,
        session_id: SessionId,
        envelope: &OutgoingMessage,
    ) -> bool {
        let Some(player) = self.world.player_by_session(session_id) else {
            return false;
        };
        if envelope.source_farmer_id != player.farmer_id.0 {
            // Let World::handle_client_envelope_with_hook emit SpoofedFarmerId cleanly.
            return false;
        }
        let Ok(chat) = self.chat_codec.decode_envelope(envelope) else {
            return false;
        };
        let trimmed = chat.message.trim();
        if !trimmed.starts_with('/') {
            return false;
        }

        let sender = CommandSender::Player {
            session_id,
            farmer_id: player.farmer_id,
            name: player.name.clone(),
            location: player.location.clone(),
        };
        let farmer_id = player.farmer_id;
        let lookup = build_command_lookup(&self.world);
        let result = self.plugins.execute_command(sender, trimmed, &lookup);
        self.apply_and_dispatch_plugin_effects().await;

        let reply_lines = match result {
            Ok(resp) => resp.messages,
            Err(err) => vec![format!("Command error: {err}")],
        };
        let mut outputs = Vec::with_capacity(reply_lines.len());
        for line in reply_lines {
            let msg = ChatMessage::private(farmer_id.0, line);
            if let Ok(step) = self.world.send_chat_message(Some(session_id), &msg) {
                outputs.push(step);
            }
        }
        self.dispatch_world_outputs(outputs).await;
        true
    }

    fn apply_effects_list(
        &mut self,
        effects: &[valleyd_plugin::PluginEffect],
    ) -> Vec<WorldStepOutput> {
        let mut outputs = Vec::new();
        for effect in effects {
            let mut bridge = WorldEventBridge::new(&mut self.plugins);
            match apply_plugin_effects_with_hook(
                &mut self.world,
                std::slice::from_ref(effect),
                &mut bridge,
            ) {
                Ok(mut out) => outputs.append(&mut out),
                Err(err) => {
                    warn!(error = %err, "failed to apply PluginEffect onto World");
                }
            }
        }
        outputs
    }

    async fn apply_and_dispatch_plugin_effects(&mut self) {
        let effects = self.plugins.drain_effects();
        if effects.is_empty() {
            return;
        }
        let outputs = self.apply_effects_list(&effects);
        if !outputs.is_empty() {
            self.dispatch_world_outputs(outputs).await;
        }
    }

    async fn dispatch_world_outputs(&mut self, outputs: Vec<WorldStepOutput>) {
        let mut pending_outputs = outputs;
        for depth in 0..=MAX_EFFECT_CASCADE_DEPTH {
            for output in pending_outputs {
                self.autosave_scheduler.observe_step_output(&output);
                if depth < MAX_EFFECT_CASCADE_DEPTH {
                    let mut bridge = WorldEventBridge::new(&mut self.plugins);
                    let _ = bridge.observe_world_step(&output, self.world.now_ms());
                }
                self.publish_stream_events(&output);
                self.execute_world_actions(&output.actions).await;
            }
            let follow_up_effects = self.plugins.drain_effects();
            if follow_up_effects.is_empty() || depth == MAX_EFFECT_CASCADE_DEPTH {
                break;
            }
            pending_outputs = self.apply_effects_list(&follow_up_effects);
        }
    }

    async fn execute_world_actions(&mut self, actions: &[WorldAction]) {
        let mut queued_any = false;
        for action in actions {
            match action {
                WorldAction::SendEnvelope {
                    session_id,
                    envelope,
                } => {
                    queued_any |= self.queue_envelope_to_session(*session_id, envelope, false);
                }
                WorldAction::BroadcastEnvelope {
                    recipients,
                    envelope,
                } => {
                    queued_any |= self.queue_broadcast_envelope(recipients, envelope);
                }
                WorldAction::DisconnectSession { session_id, reason } => {
                    self.execute_disconnect_session(*session_id, reason, &mut queued_any)
                        .await;
                }
            }
        }
        if queued_any {
            if self.defer_udp_flush {
                self.udp_flush_pending = true;
            } else if let Err(err) = self.lidgren.flush().await {
                debug!(error = %err, "Lidgren batch flush error while executing world actions");
            }
        }
    }

    async fn execute_disconnect_session(
        &mut self,
        session_id: SessionId,
        reason: &str,
        queued_any: &mut bool,
    ) {
        if *queued_any || self.udp_flush_pending {
            if let Err(err) = self.lidgren.flush().await {
                debug!(error = %err, "Lidgren pre-disconnect flush error");
            }
            *queued_any = false;
            self.udp_flush_pending = false;
        }
        if let Some(addr) = self.session_to_addr.remove(&session_id) {
            let _ = self.addr_to_session.remove(&addr);
            disconnect_peer_with_fallback(&mut self.lidgren, addr, session_id, reason).await;
        }
    }

    fn queue_broadcast_envelope(
        &mut self,
        recipients: &[SessionId],
        envelope: &OutgoingMessage,
    ) -> bool {
        let Ok(bytes) = self.wire.encode_envelope(envelope) else {
            return false;
        };
        let byte_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let mut sent_count = 0u64;
        for &sid in recipients {
            if let Some(&addr) = self.session_to_addr.get(&sid)
                && self
                    .lidgren
                    .queue_reliable_ordered(addr, ChannelId::ZERO, bytes.clone())
                    .is_ok()
            {
                sent_count = sent_count.saturating_add(1);
            }
        }
        let is_aoi = matches!(
            envelope.message_type,
            MessageType::FarmerDelta
                | MessageType::LocationDelta
                | MessageType::LocationMessage
                | MessageType::WarpFarmer
        );
        if is_aoi
            && sent_count > 0
            && let Some(api) = &self.api
        {
            api.metrics
                .add_aoi_broadcast_bytes(byte_len.saturating_mul(sent_count));
        }
        sent_count > 0
    }

    fn queue_envelope_to_session(
        &mut self,
        session_id: SessionId,
        envelope: &OutgoingMessage,
        count_aoi: bool,
    ) -> bool {
        let Some(&addr) = self.session_to_addr.get(&session_id) else {
            return false;
        };
        let bytes = match self.wire.encode_envelope(envelope) {
            Ok(b) => b,
            Err(err) => {
                warn!(%session_id, error = %err, "failed to encode outbound envelope");
                return false;
            }
        };
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if let Err(err) = self
            .lidgren
            .queue_reliable_ordered(addr, ChannelId::ZERO, bytes)
        {
            debug!(%addr, %session_id, error = %err, "failed to enqueue Lidgren reliable frame");
            false
        } else {
            if count_aoi && let Some(api) = &self.api {
                api.metrics.add_aoi_broadcast_bytes(len);
            }
            true
        }
    }

    fn publish_stream_events(&self, output: &WorldStepOutput) {
        let Some(api) = &self.api else {
            return;
        };
        let ts = self.world.now_ms();
        for ev in &output.events {
            match ev {
                WorldEvent::PlayerJoined {
                    session_id,
                    farmer_id,
                    name,
                    location,
                    ..
                } => api.stream.publish(StreamEvent::PlayerJoin {
                    timestamp_ms: ts,
                    session_id: session_id.0,
                    farmer_id: farmer_id.0,
                    name: name.clone(),
                    location_id: location.as_str().to_owned(),
                }),
                WorldEvent::PlayerLeft {
                    session_id,
                    farmer_id,
                    location,
                } => api.stream.publish(StreamEvent::PlayerLeave {
                    timestamp_ms: ts,
                    session_id: session_id.0,
                    farmer_id: farmer_id.0,
                    location_id: location.as_str().to_owned(),
                }),
                WorldEvent::ChatMessageRouted {
                    farmer_id,
                    recipient_farmer_id,
                    message,
                    ..
                } if *recipient_farmer_id == PUBLIC_RECIPIENT_ID => {
                    let sender = self
                        .world
                        .player_by_farmer(*farmer_id)
                        .map_or_else(|| format!("Farmer#{}", farmer_id.0), |p| p.name.clone());
                    api.stream.publish(StreamEvent::Chat {
                        timestamp_ms: ts,
                        farmer_id: Some(farmer_id.0),
                        sender,
                        message: message.clone(),
                    });
                }
                WorldEvent::DayTransitionCompleted { rollover, .. } => {
                    api.stream.publish(StreamEvent::System {
                        timestamp_ms: ts,
                        kind: "day.transition".to_owned(),
                        detail: format!(
                            "Y{} {:?} D{}",
                            rollover.new_date.year,
                            rollover.new_date.season,
                            rollover.new_date.day_of_month
                        ),
                    });
                }
                _ => {}
            }
        }
    }

    fn execute_control_request(
        &mut self,
        request: ControlRequest,
        runtime: &valleyd_api::RuntimeTelemetrySnapshot,
        stream: Option<&StreamHub>,
    ) -> valleyd_api::AdapterStepOutcome {
        let mut save_trigger =
            AutosaveSaveTrigger::new(&self.autosave_worker, &mut self.autosave_scheduler);
        if let ControlRequest::ExecuteCommand {
            ref command,
            ref actor,
        } = request
            && let Some(builtin_outcome) = try_handle_control_api_builtin_command(
                command,
                actor,
                &mut self.world,
                &mut self.plugins,
                runtime,
                &mut save_trigger,
                stream,
            )
        {
            return builtin_outcome;
        }
        WorldControlAdapter::handle_request(
            request,
            &mut self.world,
            &mut self.plugins,
            runtime,
            &mut save_trigger,
            stream,
        )
    }

    async fn service_single_control_envelope(&mut self, envelope: valleyd_api::ControlEnvelope) {
        if envelope.is_cancelled() {
            return;
        }
        let runtime = *self.telemetry.snapshot();
        let stream = self.api.as_ref().map(|a| a.stream.clone());
        let outcome =
            self.execute_control_request(envelope.request.clone(), &runtime, stream.as_ref());
        envelope.reply(outcome.reply);
        self.dispatch_world_outputs(outcome.world_outputs).await;
    }

    async fn drain_control_queue(&mut self) {
        if self.api.as_ref().is_none_or(|api| {
            api.control_rx
                .as_ref()
                .is_none_or(ControlReceiver::is_empty)
        }) {
            return;
        }
        let Some(mut rx) = self.api.as_mut().and_then(|a| a.control_rx.take()) else {
            return;
        };
        let runtime = *self.telemetry.snapshot();
        let stream = self.api.as_ref().map(|a| a.stream.clone());
        let mut outputs = Vec::new();
        for _ in 0..MAX_CONTROL_DRAIN_PER_STEP {
            let Some(envelope) = rx.try_recv() else {
                break;
            };
            if envelope.is_cancelled() {
                continue;
            }
            let mut outcome =
                self.execute_control_request(envelope.request.clone(), &runtime, stream.as_ref());
            envelope.reply(outcome.reply);
            outputs.append(&mut outcome.world_outputs);
        }
        if let Some(api) = self.api.as_mut() {
            api.control_rx = Some(rx);
        }
        if !outputs.is_empty() {
            self.dispatch_world_outputs(outputs).await;
        }
    }

    async fn service_console_request(&mut self, req: crate::console::ConsoleRequest) -> bool {
        let runtime = *self.telemetry.snapshot();
        let stream = self.api.as_ref().map(|a| a.stream.clone());
        let outcome = {
            let mut save_trigger =
                AutosaveSaveTrigger::new(&self.autosave_worker, &mut self.autosave_scheduler);
            handle_console_line(
                &req.line,
                &mut self.world,
                &mut self.plugins,
                &runtime,
                &mut save_trigger,
                stream.as_ref(),
            )
        };
        let shutdown = outcome.reply.shutdown_requested;
        reply_console(req, outcome.reply);
        if !outcome.world_outputs.is_empty() {
            self.dispatch_world_outputs(outcome.world_outputs).await;
        }
        shutdown
    }

    async fn perform_graceful_shutdown(mut self) -> Result<ShutdownReport> {
        log_shutdown_start(self.world.online_player_count(), self.session_to_addr.len());
        self.shutdown_handle.trigger();
        // Close Control API queue immediately so `/api/v1/health` transitions to `Degraded`
        // and new mutating/status HTTP requests fail fast (`503`) instead of waiting 5s.
        if let Some(api) = self.api.as_mut() {
            api.control_rx = None;
        }
        self.broadcast_shutdown_warning().await;
        self.wait_shutdown_grace().await;

        let mut first_error: Option<anyhow::Error> = None;

        let _ = self.plugins.disable_all();
        let plugin_mutations_flushed = flush_plugins_on_shutdown(
            &mut self.plugin_flusher,
            self.plugins.storage_mut(),
            &mut first_error,
        )
        .await;

        let final_snapshot = match self.capture_shutdown_snapshot() {
            Ok(snap) => snap,
            Err(err) => {
                record_first_error(&mut first_error, err);
                None
            }
        };
        let (final_save_succeeded, last_saved_snapshot_seq) =
            flush_world_on_shutdown(self.autosave_worker, final_snapshot, &mut first_error).await;

        let disconnected_peers = shutdown_lidgren(&mut self.lidgren).await;
        let peer_stats = self.lidgren.peer().stats();
        stop_control_api(self.api.take()).await;
        close_storage_on_shutdown(&*self.storage, &mut first_error).await;

        if let Some(err) = first_error {
            return Err(err);
        }

        let (tick_p50_us, tick_p95_us, tick_p99_us) = self.telemetry.tick_quantiles_us();
        let report = ShutdownReport {
            world_id: self.world.config().world_id.clone(),
            final_save_succeeded,
            last_saved_snapshot_seq,
            plugin_mutations_flushed,
            disconnected_peers,
            ticks_executed: self.telemetry.total_ticks(),
            peer_stats,
            tick_p50_us,
            tick_p95_us,
            tick_p99_us,
        };
        log_shutdown_complete(&report);
        Ok(report)
    }

    async fn broadcast_shutdown_warning(&mut self) {
        let warning = self
            .config
            .server
            .shutdown_warning_message
            .trim()
            .to_owned();
        if warning.is_empty() || self.world.online_player_count() == 0 {
            return;
        }
        let chat = ChatMessage::public(warning);
        if let Ok(step) = self.world.send_chat_message(None, &chat) {
            self.dispatch_world_outputs(vec![step]).await;
            let _ = self.lidgren.flush().await;
        }
    }

    async fn wait_shutdown_grace(&mut self) {
        if self.config.server.shutdown_grace_ms == 0 || self.session_to_addr.is_empty() {
            return;
        }
        let deadline = Instant::now() + Duration::from_millis(self.config.server.shutdown_grace_ms);
        while Instant::now() < deadline && !self.session_to_addr.is_empty() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let slice = remaining.min(Duration::from_millis(50));
            if let Ok(Ok(event)) = tokio::time::timeout(slice, self.lidgren.next_event()).await {
                match event {
                    PeerEvent::Disconnected { addr, reason, .. } => {
                        self.on_peer_disconnected(addr, &reason).await;
                    }
                    PeerEvent::Connected { addr, .. } => {
                        let _ = self.lidgren.disconnect(addr, "Server shutting down").await;
                    }
                    PeerEvent::DiscoveryRequest { .. }
                    | PeerEvent::DiscoveryResponse { .. }
                    | PeerEvent::MtuExpanded { .. }
                    | PeerEvent::MessageReceived { .. } => {}
                }
            }
            let _ = self.lidgren.flush().await;
        }
    }

    fn capture_shutdown_snapshot(&mut self) -> Result<Option<valleyd_world::WorldSnapshot>> {
        if self
            .autosave_scheduler
            .request_shutdown(self.world.now_ms())
            .is_none()
        {
            return Ok(None);
        }
        self.world
            .capture_snapshot()
            .context("failed to capture final world snapshot during shutdown")
            .map(Some)
    }
}

fn log_shutdown_start(online_players: usize, connected_peers: usize) {
    info!(
        online_players,
        connected_peers, "starting graceful shutdown"
    );
}

fn log_shutdown_complete(report: &ShutdownReport) {
    info!(
        world_id = %report.world_id,
        last_saved_snapshot_seq = ?report.last_saved_snapshot_seq,
        plugin_mutations_flushed = report.plugin_mutations_flushed,
        disconnected_peers = report.disconnected_peers,
        ticks_executed = report.ticks_executed,
        "valleyd graceful shutdown complete"
    );
}

async fn shutdown_lidgren(lidgren: &mut LidgrenServer) -> usize {
    let disconnected_peers = lidgren.peer().active_connection_count();
    if let Err(err) = lidgren.shutdown("Server shutting down").await {
        warn!(error = %err, "Lidgren graceful shutdown reported UDP send error");
    }
    disconnected_peers
}

async fn stop_control_api(api: Option<ApiRuntime>) {
    let Some(mut api) = api else {
        return;
    };
    if let Some(tx) = api.shutdown_tx.take() {
        let _ = tx.send(());
    }
    if let Some(task) = api.task.take() {
        match task.await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => warn!(error = %err, "Control API exited with error"),
            Err(err) => warn!(error = %err, "Control API task join error"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoopControl {
    Continue,
    Shutdown,
}

fn record_first_error(slot: &mut Option<anyhow::Error>, err: anyhow::Error) {
    if slot.is_none() {
        *slot = Some(err);
    }
}

async fn disconnect_peer_with_fallback(
    lidgren: &mut LidgrenServer,
    addr: SocketAddr,
    session_id: SessionId,
    reason: &str,
) {
    if let Err(err) = lidgren.disconnect(addr, reason.to_owned()).await {
        debug!(
            %addr,
            %session_id,
            error = %err,
            "Lidgren disconnect failed; retrying with short fallback reason"
        );
        if let Err(fallback_err) = lidgren.disconnect(addr, FALLBACK_DISCONNECT_REASON).await {
            debug!(
                %addr,
                %session_id,
                error = %fallback_err,
                "Lidgren fallback disconnect failed"
            );
        }
    }
}

async fn flush_plugins_on_shutdown(
    flusher: &mut PluginStorageFlusher,
    mem: &mut valleyd_plugin::InMemoryPluginStorage,
    first_error: &mut Option<anyhow::Error>,
) -> usize {
    match flusher.shutdown_flush(mem).await {
        Ok(count) => count,
        Err(err) => {
            error!(error = %err, "failed to flush plugin storage during graceful shutdown");
            record_first_error(first_error, err);
            0
        }
    }
}

async fn flush_world_on_shutdown(
    worker: AutosaveWorker,
    final_snapshot: Option<valleyd_world::WorldSnapshot>,
    first_error: &mut Option<anyhow::Error>,
) -> (bool, Option<u64>) {
    match worker.shutdown(final_snapshot).await {
        Ok(metrics) => (true, metrics.last_saved_snapshot_seq),
        Err(err) => {
            let wrapped = anyhow::Error::from(err)
                .context("failed to flush final world snapshot during shutdown");
            error!(error = %wrapped, "final world snapshot save failed during shutdown");
            record_first_error(first_error, wrapped);
            (false, None)
        }
    }
}

async fn close_storage_on_shutdown(
    storage: &dyn StorageBackend,
    first_error: &mut Option<anyhow::Error>,
) {
    if let Err(err) = storage.close().await {
        record_first_error(
            first_error,
            anyhow::Error::from(err).context("failed to close StorageBackend cleanly"),
        );
    }
}

async fn start_after_storage(
    config: ServerConfig,
    schema: sdv_protocol::schema::ProtocolSchema,
    wire: WireCodec,
    storage: Arc<dyn StorageBackend>,
    user_plugins: Vec<Box<dyn Plugin>>,
    argon2_profile: Argon2Profile,
) -> Result<RunningServer> {
    storage
        .migrate()
        .await
        .context("failed to apply StorageBackend migrations")?;

    let world = load_or_init_world(&config, schema, &*storage).await?;
    let plugins = init_plugins(Arc::clone(&storage), &world, user_plugins).await?;
    let autosave_scheduler = AutosaveScheduler::for_world(config.storage.autosave, &world)
        .context("failed to initialize AutosaveScheduler")?;

    let peer_cfg = config.to_peer_config()?;
    let mut lidgren = LidgrenServer::bind(config.network.bind_addr, peer_cfg)
        .await
        .with_context(|| {
            format!(
                "failed to bind Lidgren UDP socket on {}",
                config.network.bind_addr
            )
        })?;
    let discovery_payload = world
        .build_discovery_response()
        .context("failed to build SDV DiscoveryResponse payload")?;
    lidgren
        .set_discovery_response(Some(discovery_payload))
        .context("failed to install Lidgren DiscoveryResponse payload")?;
    let udp_local_addr = lidgren
        .local_addr()
        .context("failed to inspect bound UDP local address")?;

    let api = if config.api.enabled {
        Some(start_control_api(&config, argon2_profile).await?)
    } else {
        None
    };

    // Spawn background workers only after all fallible bind/init steps succeeded.
    let autosave_worker = AutosaveWorker::spawn(Arc::clone(&storage));
    let plugin_flusher =
        PluginStorageFlusher::new(Arc::clone(&storage), world.config().world_id.clone());

    let (console_tx, console_rx) = console_channel();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let shutdown_handle = ShutdownHandle { tx: shutdown_tx };
    let telemetry = RuntimeTelemetry::new(config.server.tick_rate_hz);

    info!(
        server_name = %world.config().server_name,
        world_id = %world.config().world_id,
        udp_addr = %udp_local_addr,
        api_addr = ?api.as_ref().map(|a| a.local_addr),
        smapi_policy = ?config.smapi.policy,
        storage_driver = ?storage.driver(),
        tick_rate_hz = config.server.tick_rate_hz,
        "valleyd server initialized and listening"
    );

    Ok(RunningServer {
        config,
        wire,
        chat_codec: ProvisionalV16ChatCodec::new(),
        storage,
        world,
        plugins,
        autosave_scheduler,
        autosave_worker,
        plugin_flusher,
        lidgren,
        udp_local_addr,
        api,
        console_tx,
        console_rx,
        shutdown_handle,
        shutdown_rx,
        telemetry,
        udp_work_since_last_tick: Duration::ZERO,
        defer_udp_flush: false,
        udp_flush_pending: false,
        last_metrics_stream_at: None,
        next_session_id: 1,
        addr_to_session: BTreeMap::new(),
        session_to_addr: BTreeMap::new(),
    })
}

async fn recv_control_envelope(
    api: &mut Option<ApiRuntime>,
) -> Option<valleyd_api::ControlEnvelope> {
    match api.as_mut().and_then(|rt| rt.control_rx.as_mut()) {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

async fn load_or_init_world(
    config: &ServerConfig,
    schema: sdv_protocol::schema::ProtocolSchema,
    storage: &dyn StorageBackend,
) -> Result<World> {
    let world_cfg = config.to_world_config()?;
    let world_id = &config.server.world_id;
    let snapshot = match storage
        .load_snapshot(world_id)
        .await
        .with_context(|| format!("failed to load world `{world_id}` from storage"))?
    {
        Some(existing) => {
            info!(
                %world_id,
                snapshot_seq = existing.meta.snapshot_seq,
                players = existing.players.len(),
                locations = existing.locations.len(),
                "loaded existing world snapshot from storage"
            );
            existing
        }
        None => {
            if !config.server.auto_init_world {
                bail!(
                    "world `{world_id}` does not exist in storage and `server.auto_init_world = false`; run `valleyd world init` or `valleyd world import` first"
                );
            }
            let init_opts = config.to_world_init_options()?;
            let report = init_world_in_storage(storage, &init_opts)
                .await
                .context("failed to auto-initialize starter world")?;
            info!(
                world_id = %report.world_id,
                locations = report.location_count,
                "auto-initialized clean-room starter world"
            );
            storage
                .load_snapshot(&report.world_id)
                .await
                .context("failed to reload newly initialized world snapshot")?
                .context("newly initialized world snapshot was missing from storage")?
        }
    };

    World::restore_from_snapshot(world_cfg, schema, &snapshot)
        .context("failed to restore World state from persisted snapshot")
}

async fn init_plugins(
    storage: Arc<dyn StorageBackend>,
    world: &World,
    user_plugins: Vec<Box<dyn Plugin>>,
) -> Result<PluginManager> {
    let sql_storage = SqlPluginStorage::new(storage, &world.config().world_id)
        .context("failed to construct SqlPluginStorage")?;
    let mem = sql_storage
        .load_into_memory()
        .await
        .context("failed to hydrate plugin_kv/entity_pdc from storage")?;
    let mut plugins = PluginManager::with_storage(mem);
    // Align PluginManager virtual clock with restored World timestamp BEFORE `on_load`/`on_enable`
    // so startup-scheduled tasks compute deadlines from `world.now_ms()` rather than `0`.
    plugins.set_now_ms(world.now_ms());
    for plugin in user_plugins {
        plugins
            .register(plugin)
            .context("failed to register startup plugin")?;
    }
    let loaded = plugins
        .load_all()
        .context("failed to resolve plugin dependency order / load_all")?;
    let enabled = plugins
        .enable_all()
        .context("failed to enable registered plugins")?;
    info!(
        loaded = loaded.len(),
        enabled = enabled.len(),
        "plugin subsystem ready"
    );
    Ok(plugins)
}

async fn start_control_api(
    config: &ServerConfig,
    argon2_profile: Argon2Profile,
) -> Result<ApiRuntime> {
    let api_cfg = config.api.to_api_config()?;
    api_cfg.emit_security_warnings();
    let auth_cfg = config.api.to_auth_config(argon2_profile)?;
    let auth =
        AuthService::new(auth_cfg).context("failed to initialize Control API AuthService")?;
    let (control_client, control_rx) = control_channel(api_cfg.control_queue_capacity);
    let stream = StreamHub::new(api_cfg.stream_capacity);
    let log_sink = register_log_stream_sink(stream.clone());
    let metrics = ApiMetrics::new().context("failed to initialize Prometheus ApiMetrics")?;
    let bind_addr = api_cfg.bind_addr;
    let state = ApiState::new(
        api_cfg,
        auth,
        control_client,
        stream.clone(),
        metrics.clone(),
    )
    .context("failed to construct Control API state")?;

    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind Control API on {bind_addr}"))?;
    let local_addr = listener
        .local_addr()
        .context("failed to read Control API bound local address")?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(serve_with_listener(listener, state, async move {
        let _ = shutdown_rx.await;
    }));

    Ok(ApiRuntime {
        local_addr,
        control_rx: Some(control_rx),
        stream,
        metrics,
        _log_sink: log_sink,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    })
}
