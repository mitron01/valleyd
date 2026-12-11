//! Non-blocking control channel, broadcast [`StreamHub`], and [`WorldControlAdapter`] bridging
//! `valleyd-api` to `valleyd-world` + `valleyd-plugin` without touching UDP sockets or holding
//! locks in HTTP handlers (`FR-09.1`, `NFR 4.1`).

use std::time::Duration;

use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::info;
use valleyd_plugin::{
    CommandLookupContext, CommandSender, OnlinePlayerRef, PluginManager, PluginState,
    WorldEventBridge, apply_plugin_effects_with_hook,
};
use valleyd_world::{
    FarmerId, LocationKind, World, WorldStepOutput, format_time_of_day, is_valid_time_of_day,
};

use crate::dto::{
    ExecuteCommandResponse, KickPlayerResponse, LocationSummary, PlayerSummary, PlayersResponse,
    PluginSummary, PluginTelemetrySummary, PluginsResponse, ReloadPluginResponse, SaveStatus,
    SaveWorldResponse, SetWorldTimeResponse, StatusResponse, StreamEvent, TickDurationSummary,
    WorldSummaryResponse, WorldTimeSummary,
};
use crate::error::{ApiError, ControlError};

/// Maximum UTF-8 byte length of a kick reason accepted via Control API.
pub const MAX_KICK_REASON_BYTES: usize = 256;

/// Maximum UTF-8 byte length of a console command line accepted via Control API.
pub const MAX_COMMAND_LINE_BYTES: usize = 1_024;

/// Maximum UTF-8 byte length of an operator save reason.
pub const MAX_SAVE_REASON_BYTES: usize = 128;

/// Typed control command sent from `valleyd-api` HTTP handlers to the game loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlRequest {
    /// Query live server status (`GET /api/v1/status`).
    GetStatus,
    /// Query active in-world players (`GET /api/v1/players`).
    ListPlayers,
    /// Kick an active player by [`FarmerId`] (`POST /api/v1/players/{id}/kick`).
    KickPlayer {
        /// Target farmer identifier.
        farmer_id: i64,
        /// Validated human-readable kick reason.
        reason: String,
        /// Authenticated administrator subject.
        actor: String,
    },
    /// Query authoritative world summary and locations (`GET /api/v1/world`).
    GetWorld,
    /// Adjust world time and/or pause state (`POST /api/v1/world/time`).
    SetWorldTime {
        /// Optional new Stardew Valley `timeOfDay` (`600..=2600`).
        time_of_day: Option<i32>,
        /// Optional manual pause flag.
        paused: Option<bool>,
        /// Authenticated administrator subject.
        actor: String,
    },
    /// Trigger a non-blocking world snapshot save (`POST /api/v1/world/save`).
    SaveWorld {
        /// Optional operator save reason.
        reason: Option<String>,
        /// Authenticated administrator subject.
        actor: String,
    },
    /// Execute a command as `CommandSender::ControlApi` (`POST /api/v1/commands`).
    ExecuteCommand {
        /// Command line to execute.
        command: String,
        /// Authenticated administrator subject.
        actor: String,
    },
    /// Query all registered plugins and their telemetry (`GET /api/v1/plugins`).
    ListPlugins,
    /// Reload a single plugin (`POST /api/v1/plugins/{id}/reload`).
    ReloadPlugin {
        /// Target plugin identifier.
        plugin_id: String,
        /// Authenticated administrator subject.
        actor: String,
    },
}

/// Typed reply returned by the game loop for a [`ControlRequest`].
#[derive(Debug, Clone, PartialEq)]
pub enum ControlReply {
    /// Reply for [`ControlRequest::GetStatus`].
    Status(StatusResponse),
    /// Reply for [`ControlRequest::ListPlayers`].
    Players(PlayersResponse),
    /// Reply for [`ControlRequest::KickPlayer`].
    PlayerKicked(KickPlayerResponse),
    /// Reply for [`ControlRequest::GetWorld`].
    World(WorldSummaryResponse),
    /// Reply for [`ControlRequest::SetWorldTime`].
    WorldTimeUpdated(SetWorldTimeResponse),
    /// Reply for [`ControlRequest::SaveWorld`].
    WorldSaved(SaveWorldResponse),
    /// Reply for [`ControlRequest::ExecuteCommand`].
    CommandExecuted(ExecuteCommandResponse),
    /// Reply for [`ControlRequest::ListPlugins`].
    Plugins(PluginsResponse),
    /// Reply for [`ControlRequest::ReloadPlugin`].
    PluginReloaded(ReloadPluginResponse),
}

/// Envelope delivered over the bounded control queue to the game loop.
#[derive(Debug)]
pub struct ControlEnvelope {
    /// Control request payload.
    pub request: ControlRequest,
    reply_tx: oneshot::Sender<Result<ControlReply, ControlError>>,
}

impl ControlEnvelope {
    /// Returns `true` if the awaiting HTTP caller already timed out or disconnected.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.reply_tx.is_closed()
    }

    /// Completes the control request by delivering `result` to the awaiting HTTP handler.
    pub fn reply(self, result: Result<ControlReply, ControlError>) {
        let _ = self.reply_tx.send(result);
    }
}

/// Non-blocking client side of the control channel held by `valleyd-api`.
#[derive(Debug, Clone)]
pub struct ControlClient {
    tx: mpsc::Sender<ControlEnvelope>,
}

/// Receiver side of the control channel polled non-blockingly by the game loop on each tick.
#[derive(Debug)]
pub struct ControlReceiver {
    rx: mpsc::Receiver<ControlEnvelope>,
}

/// Creates a bounded non-blocking `(ControlClient, ControlReceiver)` channel pair.
#[must_use]
pub fn control_channel(capacity: usize) -> (ControlClient, ControlReceiver) {
    let bounded = capacity.max(1);
    let (tx, rx) = mpsc::channel(bounded);
    (ControlClient { tx }, ControlReceiver { rx })
}

impl ControlClient {
    /// Returns `true` while the game-loop receiver is still alive.
    #[must_use]
    pub fn is_open(&self) -> bool {
        !self.tx.is_closed()
    }

    /// Submits `request` without blocking on backpressure and awaits the game loop's reply up to
    /// `timeout`.
    ///
    /// # Errors
    ///
    /// - [`ApiError::Backpressure`] (`503`) if the bounded queue is full.
    /// - [`ApiError::ControlUnavailable`] (`503`) if the receiver was dropped.
    /// - [`ApiError::ControlTimeout`] (`504`) if `timeout` elapses before a reply arrives.
    /// - Mapped [`ControlError`] variants (`400`/`404`/`409`/`500`).
    pub async fn request(
        &self,
        request: ControlRequest,
        timeout: Duration,
    ) -> Result<ControlReply, ApiError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let envelope = ControlEnvelope { request, reply_tx };

        match self.tx.try_send(envelope) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => return Err(ApiError::Backpressure),
            Err(mpsc::error::TrySendError::Closed(_)) => return Err(ApiError::ControlUnavailable),
        }

        match tokio::time::timeout(timeout, reply_rx).await {
            Ok(Ok(Ok(reply))) => Ok(reply),
            Ok(Ok(Err(err))) => Err(ApiError::from(err)),
            Ok(Err(_)) => Err(ApiError::ControlUnavailable),
            Err(_) => Err(ApiError::ControlTimeout),
        }
    }
}

impl ControlReceiver {
    /// Returns the number of queued control envelopes currently waiting in the channel.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rx.len()
    }

    /// Returns `true` if no control envelopes are currently queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rx.is_empty()
    }

    /// Non-blockingly pops the next pending [`ControlEnvelope`], if any.
    pub fn try_recv(&mut self) -> Option<ControlEnvelope> {
        self.rx.try_recv().ok()
    }

    /// Asynchronously awaits the next [`ControlEnvelope`] (useful in async control-loop tests).
    pub async fn recv(&mut self) -> Option<ControlEnvelope> {
        self.rx.recv().await
    }
}

/// Non-blocking broadcast hub distributing live [`StreamEvent`]s to WebSocket subscribers.
#[derive(Debug, Clone)]
pub struct StreamHub {
    tx: broadcast::Sender<StreamEvent>,
}

impl StreamHub {
    /// Creates a bounded [`StreamHub`] with ring-buffer `capacity` (clamped to `>= 16`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self { tx }
    }

    /// Publishes `event` to all connected WebSocket subscribers without ever blocking the caller.
    pub fn publish(&self, event: StreamEvent) {
        let _ = self.tx.send(event);
    }

    /// Subscribes a new WebSocket consumer to subsequent events.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<StreamEvent> {
        self.tx.subscribe()
    }

    /// Returns the number of active subscribers currently listening on the broadcast channel.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.tx.receiver_count()
    }
}

/// Lightweight runtime performance snapshot passed into [`WorldControlAdapter`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RuntimeTelemetrySnapshot {
    /// Current measured server ticks per second.
    pub tps: f64,
    /// 50th percentile tick duration in milliseconds.
    pub tick_p50_ms: f64,
    /// 95th percentile tick duration in milliseconds.
    pub tick_p95_ms: f64,
    /// 99th percentile tick duration in milliseconds.
    pub tick_p99_ms: f64,
    /// Process resident memory in bytes (`0` when unavailable).
    pub memory_rss_bytes: u64,
    /// Server uptime in seconds.
    pub uptime_secs: u64,
}

impl Default for RuntimeTelemetrySnapshot {
    fn default() -> Self {
        Self {
            tps: 60.0,
            tick_p50_ms: 0.0,
            tick_p95_ms: 0.0,
            tick_p99_ms: 0.0,
            memory_rss_bytes: 0,
            uptime_secs: 0,
        }
    }
}

/// Hook used by [`WorldControlAdapter`] to trigger a non-blocking world save (e.g. submitting a
/// captured [`valleyd_world::WorldSnapshot`] to `AutosaveWorker`).
pub trait SaveTrigger {
    /// Captures and schedules/executes a manual world save without blocking the game tick.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if snapshot capture or submission fails.
    fn trigger_save(
        &mut self,
        world: &World,
        reason: Option<&str>,
    ) -> Result<SaveWorldResponse, ControlError>;
}

/// Default [`SaveTrigger`] that performs an in-memory [`World::capture_snapshot`] validation and
/// reports [`SaveStatus::Queued`] (or lets tests inspect captured snapshots).
#[derive(Debug, Default)]
pub struct SnapshotSaveTrigger {
    /// Number of manual saves captured so far.
    pub saves_triggered: u64,
    /// Revision of the most recently captured snapshot.
    pub last_revision: Option<u64>,
}

impl SaveTrigger for SnapshotSaveTrigger {
    fn trigger_save(
        &mut self,
        world: &World,
        _reason: Option<&str>,
    ) -> Result<SaveWorldResponse, ControlError> {
        let snapshot = world
            .capture_snapshot()
            .map_err(|err| ControlError::Internal(err.to_string()))?;
        self.saves_triggered = self.saves_triggered.saturating_add(1);
        self.last_revision = Some(snapshot.meta.snapshot_seq);
        Ok(SaveWorldResponse {
            status: SaveStatus::Queued,
            world_id: snapshot.meta.world_id,
            state_revision: snapshot.meta.snapshot_seq,
            captured_at_ms: snapshot.meta.sim_now_ms,
        })
    }
}

/// Result of servicing a single [`ControlRequest`] against [`World`] and [`PluginManager`].
#[derive(Debug)]
pub struct AdapterStepOutcome {
    /// Reply payload or domain error to send back to the HTTP caller.
    pub reply: Result<ControlReply, ControlError>,
    /// Outbound world actions/envelopes (e.g. `ForceKick`, `WorldDelta`, plugin chat/warp effects)
    /// to forward to the transport layer.
    pub world_outputs: Vec<WorldStepOutput>,
}

/// Stateless adapter executing [`ControlRequest`]s against [`World`] and [`PluginManager`] inside
/// the authoritative game loop tick (zero locks in HTTP handlers, zero UDP socket access).
#[derive(Debug, Default, Clone, Copy)]
pub struct WorldControlAdapter;

impl WorldControlAdapter {
    /// Drains up to `max_batch` queued control envelopes non-blockingly from `receiver`,
    /// replying to each caller and collecting resulting [`WorldStepOutput`]s.
    pub fn drain(
        receiver: &mut ControlReceiver,
        max_batch: usize,
        world: &mut World,
        plugins: &mut PluginManager,
        runtime: &RuntimeTelemetrySnapshot,
        save_trigger: &mut dyn SaveTrigger,
        stream: Option<&StreamHub>,
    ) -> Vec<WorldStepOutput> {
        let mut outputs = Vec::new();
        for _ in 0..max_batch {
            let Some(envelope) = receiver.try_recv() else {
                break;
            };
            // Skip stale requests whose HTTP caller already timed out (504) or disconnected so
            // mutating operations (`kick`, `save`, `command`, `reload`) never execute late.
            if envelope.is_cancelled() {
                continue;
            }
            let ControlEnvelope { request, reply_tx } = envelope;
            let outcome =
                Self::handle_request(request, world, plugins, runtime, save_trigger, stream);
            let _ = reply_tx.send(outcome.reply);
            outputs.extend(outcome.world_outputs);
        }
        outputs
    }

    /// Executes one [`ControlRequest`] against `world` and `plugins`.
    pub fn handle_request(
        request: ControlRequest,
        world: &mut World,
        plugins: &mut PluginManager,
        runtime: &RuntimeTelemetrySnapshot,
        save_trigger: &mut dyn SaveTrigger,
        stream: Option<&StreamHub>,
    ) -> AdapterStepOutcome {
        match request {
            ControlRequest::GetStatus => AdapterStepOutcome {
                reply: Ok(ControlReply::Status(build_status(world, plugins, runtime))),
                world_outputs: Vec::new(),
            },
            ControlRequest::ListPlayers => AdapterStepOutcome {
                reply: Ok(ControlReply::Players(build_players(world))),
                world_outputs: Vec::new(),
            },
            ControlRequest::KickPlayer {
                farmer_id,
                reason,
                actor,
            } => handle_kick(world, plugins, farmer_id, reason, &actor, stream),
            ControlRequest::GetWorld => AdapterStepOutcome {
                reply: Ok(ControlReply::World(build_world_summary(world))),
                world_outputs: Vec::new(),
            },
            ControlRequest::SetWorldTime {
                time_of_day,
                paused,
                actor,
            } => handle_set_world_time(world, time_of_day, paused, &actor, stream),
            ControlRequest::SaveWorld { reason, actor } => {
                handle_save_world(world, reason.as_deref(), &actor, save_trigger, stream)
            }
            ControlRequest::ExecuteCommand { command, actor } => {
                handle_execute_command(world, plugins, &command, &actor, stream)
            }
            ControlRequest::ListPlugins => AdapterStepOutcome {
                reply: Ok(ControlReply::Plugins(build_plugins(plugins))),
                world_outputs: Vec::new(),
            },
            ControlRequest::ReloadPlugin { plugin_id, actor } => {
                handle_reload_plugin(world, plugins, &plugin_id, &actor, stream)
            }
        }
    }
}

fn build_world_time_summary(world: &World) -> WorldTimeSummary {
    let clock = world.clock();
    let date = clock.date();
    let online = world.online_player_count();
    WorldTimeSummary {
        year: date.year,
        season: format!("{:?}", date.season).to_ascii_lowercase(),
        day_of_month: date.day_of_month,
        time_of_day: clock.time_of_day(),
        formatted_time: format_time_of_day(clock.time_of_day()),
        paused: clock.pause_reason(online).is_some(),
        manually_paused: clock.is_manually_paused(),
    }
}

fn build_status(
    world: &World,
    plugins: &PluginManager,
    runtime: &RuntimeTelemetrySnapshot,
) -> StatusResponse {
    let manifests = plugins.plugin_manifests();
    let plugins_enabled = manifests
        .iter()
        .filter(|m| plugins.plugin_state(&m.id) == Some(PluginState::Enabled))
        .count();

    StatusResponse {
        tps: runtime.tps,
        tick_duration: TickDurationSummary {
            p50_ms: runtime.tick_p50_ms,
            p95_ms: runtime.tick_p95_ms,
            p99_ms: runtime.tick_p99_ms,
        },
        online_players: world.online_player_count(),
        max_players: world.config().slots.max_players,
        lobby_sessions: world.lobby_session_count(),
        world_time: build_world_time_summary(world),
        memory_rss_bytes: runtime.memory_rss_bytes,
        uptime_secs: runtime.uptime_secs,
        plugins_enabled,
        plugins_total: manifests.len(),
    }
}

fn build_players(world: &World) -> PlayersResponse {
    let players: Vec<PlayerSummary> = world
        .online_players()
        .map(|p| PlayerSummary {
            session_id: p.session_id.0,
            farmer_id: p.farmer_id.0,
            name: p.name.clone(),
            location_id: p.location.as_str().to_owned(),
            tile_x: p.tile_x,
            tile_y: p.tile_y,
            is_smapi: p.is_smapi(),
            mods_count: p.smapi_context.as_ref().map_or(0, |ctx| ctx.mods.len()),
            joined_at_ms: p.joined_at_ms,
        })
        .collect();
    let total = players.len();
    PlayersResponse {
        players,
        total,
        max_players: world.config().slots.max_players,
    }
}

fn build_world_summary(world: &World) -> WorldSummaryResponse {
    let service_location = world.host().service_location();
    let locations = world
        .locations()
        .iter()
        .filter(|loc| &loc.definition().id != service_location)
        .map(|loc| {
            let def = loc.definition();
            let (kind, template_id, owner_farmer_id) = match loc.kind() {
                LocationKind::Persistent => ("persistent".to_owned(), None, None),
                LocationKind::InteriorInstance {
                    template_id, owner, ..
                } => (
                    "interior_instance".to_owned(),
                    Some(template_id.as_str().to_owned()),
                    owner.map(|id| id.0),
                ),
            };
            LocationSummary {
                location_id: def.id.as_str().to_owned(),
                kind,
                is_outdoors: def.is_outdoors,
                is_structure: def.is_structure,
                player_count: world.players_in_location(&def.id).len(),
                template_id,
                owner_farmer_id,
            }
        })
        .collect();

    WorldSummaryResponse {
        world_id: world.config().world_id.clone(),
        server_name: world.config().server_name.clone(),
        time: build_world_time_summary(world),
        ten_minute_tick_ms: world.clock().config().ten_minute_tick_ms,
        day_sync_phase: format!("{:?}", world.day_sync().phase()).to_ascii_lowercase(),
        state_revision: world.state_revision(),
        world_now_ms: world.now_ms(),
        locations,
    }
}

fn build_plugins(plugins: &PluginManager) -> PluginsResponse {
    let mut list = Vec::new();
    let mut enabled = 0usize;
    for manifest in plugins.plugin_manifests() {
        let state = plugins
            .plugin_state(&manifest.id)
            .unwrap_or(PluginState::Registered);
        if state == PluginState::Enabled {
            enabled = enabled.saturating_add(1);
        }
        let telemetry = plugins.plugin_telemetry(&manifest.id).map_or(
            PluginTelemetrySummary {
                event_errors: 0,
                command_errors: 0,
                scheduler_errors: 0,
                channel_errors: 0,
                lifecycle_errors: 0,
                monitor_violations: 0,
            },
            PluginTelemetrySummary::from,
        );
        list.push(PluginSummary {
            id: manifest.id.clone(),
            version: manifest.version.to_string(),
            api_version: manifest.api_version.to_string(),
            state,
            description: manifest.description.clone(),
            authors: manifest.authors.clone(),
            dependencies: manifest
                .dependencies
                .iter()
                .map(|d| d.plugin_id.clone())
                .collect(),
            telemetry,
        });
    }
    let total = list.len();
    PluginsResponse {
        plugins: list,
        enabled,
        total,
    }
}

fn handle_kick(
    world: &mut World,
    plugins: &mut PluginManager,
    farmer_id: i64,
    reason: String,
    actor: &str,
    stream: Option<&StreamHub>,
) -> AdapterStepOutcome {
    let Some(player) = world.player_by_farmer(FarmerId(farmer_id)) else {
        return AdapterStepOutcome {
            reply: Err(ControlError::NotFound(format!(
                "online player with farmer_id {farmer_id} not found"
            ))),
            world_outputs: Vec::new(),
        };
    };
    let session_id = player.session_id;
    let name = player.name.clone();
    let kick_result = {
        let mut bridge = WorldEventBridge::new(plugins);
        world.kick_online_player_with_hook(session_id, Some(reason.clone()), &mut bridge)
    };
    match kick_result {
        Ok(step) => {
            info!(
                actor,
                farmer_id,
                session_id = session_id.0,
                player = %name,
                reason = %reason,
                "control_api.player.kick"
            );
            if let Some(hub) = stream {
                let ts = world.now_ms();
                hub.publish(StreamEvent::PlayerKick {
                    timestamp_ms: ts,
                    farmer_id,
                    name: name.clone(),
                    actor: actor.to_owned(),
                    reason: reason.clone(),
                });
                hub.publish(StreamEvent::Audit {
                    timestamp_ms: ts,
                    actor: actor.to_owned(),
                    action: "player.kick".to_owned(),
                    target: farmer_id.to_string(),
                    outcome: "ok".to_owned(),
                });
            }
            AdapterStepOutcome {
                reply: Ok(ControlReply::PlayerKicked(KickPlayerResponse {
                    farmer_id,
                    session_id: session_id.0,
                    name,
                    reason,
                })),
                world_outputs: vec![step],
            }
        }
        Err(err) => AdapterStepOutcome {
            reply: Err(ControlError::Internal(err.to_string())),
            world_outputs: Vec::new(),
        },
    }
}

fn handle_set_world_time(
    world: &mut World,
    time_of_day: Option<i32>,
    paused: Option<bool>,
    actor: &str,
    stream: Option<&StreamHub>,
) -> AdapterStepOutcome {
    if time_of_day.is_none() && paused.is_none() {
        return AdapterStepOutcome {
            reply: Err(ControlError::BadRequest(
                "at least one of `time_of_day` or `paused` must be provided".to_owned(),
            )),
            world_outputs: Vec::new(),
        };
    }
    if let Some(tod) = time_of_day
        && !is_valid_time_of_day(tod)
    {
        return AdapterStepOutcome {
            reply: Err(ControlError::BadRequest(format!(
                "invalid time_of_day {tod}: must be 600..=2600 in 10-minute steps"
            ))),
            world_outputs: Vec::new(),
        };
    }

    let mut outputs = Vec::new();
    if let Some(tod) = time_of_day {
        match world.set_time_of_day(tod) {
            Ok(step) => outputs.push(step),
            Err(err) => {
                return AdapterStepOutcome {
                    reply: Err(ControlError::BadRequest(err.to_string())),
                    world_outputs: Vec::new(),
                };
            }
        }
    }
    if let Some(pause_flag) = paused {
        let _ = world.set_clock_paused(pause_flag);
    }

    let time = build_world_time_summary(world);
    info!(
        actor,
        time_of_day = time.time_of_day,
        manually_paused = time.manually_paused,
        "control_api.world.time"
    );
    if let Some(hub) = stream {
        let ts = world.now_ms();
        hub.publish(StreamEvent::System {
            timestamp_ms: ts,
            kind: "world.time".to_owned(),
            detail: format!(
                "time={} paused={}",
                time.formatted_time, time.manually_paused
            ),
        });
        hub.publish(StreamEvent::Audit {
            timestamp_ms: ts,
            actor: actor.to_owned(),
            action: "world.time".to_owned(),
            target: world.config().world_id.clone(),
            outcome: "ok".to_owned(),
        });
    }

    AdapterStepOutcome {
        reply: Ok(ControlReply::WorldTimeUpdated(SetWorldTimeResponse {
            time,
        })),
        world_outputs: outputs,
    }
}

fn handle_save_world(
    world: &World,
    reason: Option<&str>,
    actor: &str,
    save_trigger: &mut dyn SaveTrigger,
    stream: Option<&StreamHub>,
) -> AdapterStepOutcome {
    match save_trigger.trigger_save(world, reason) {
        Ok(resp) => {
            info!(
                actor,
                world_id = %resp.world_id,
                state_revision = resp.state_revision,
                reason = reason.unwrap_or("manual"),
                "control_api.world.save"
            );
            if let Some(hub) = stream {
                let ts = world.now_ms();
                hub.publish(StreamEvent::System {
                    timestamp_ms: ts,
                    kind: "world.save".to_owned(),
                    detail: format!(
                        "world={} revision={} status={:?}",
                        resp.world_id, resp.state_revision, resp.status
                    ),
                });
                hub.publish(StreamEvent::Audit {
                    timestamp_ms: ts,
                    actor: actor.to_owned(),
                    action: "world.save".to_owned(),
                    target: resp.world_id.clone(),
                    outcome: "ok".to_owned(),
                });
            }
            AdapterStepOutcome {
                reply: Ok(ControlReply::WorldSaved(resp)),
                world_outputs: Vec::new(),
            }
        }
        Err(err) => AdapterStepOutcome {
            reply: Err(err),
            world_outputs: Vec::new(),
        },
    }
}

fn handle_execute_command(
    world: &mut World,
    plugins: &mut PluginManager,
    command: &str,
    actor: &str,
    stream: Option<&StreamHub>,
) -> AdapterStepOutcome {
    let lookup = build_command_lookup(world);
    let sender = CommandSender::ControlApi {
        actor: actor.to_owned(),
    };
    let result = plugins.execute_command(sender, command, &lookup);
    let effects = plugins.drain_effects();
    let (effects_applied, outputs, apply_err) =
        apply_effects_incrementally(world, plugins, &effects);

    match result {
        Ok(response) => {
            if let Some(err) = apply_err {
                return AdapterStepOutcome {
                    reply: Err(ControlError::Internal(err)),
                    world_outputs: outputs,
                };
            }
            info!(
                actor,
                command, effects_applied, "control_api.command.execute"
            );
            if let Some(hub) = stream {
                hub.publish(StreamEvent::Audit {
                    timestamp_ms: world.now_ms(),
                    actor: actor.to_owned(),
                    action: "command.execute".to_owned(),
                    target: command.to_owned(),
                    outcome: "ok".to_owned(),
                });
            }
            AdapterStepOutcome {
                reply: Ok(ControlReply::CommandExecuted(ExecuteCommandResponse {
                    handled: true,
                    messages: response.messages,
                    effects_applied,
                })),
                world_outputs: outputs,
            }
        }
        Err(err) => AdapterStepOutcome {
            reply: Err(ControlError::BadRequest(err.to_string())),
            world_outputs: outputs,
        },
    }
}

fn handle_reload_plugin(
    world: &mut World,
    plugins: &mut PluginManager,
    plugin_id: &str,
    actor: &str,
    stream: Option<&StreamHub>,
) -> AdapterStepOutcome {
    if plugins.plugin_state(plugin_id).is_none() {
        return AdapterStepOutcome {
            reply: Err(ControlError::NotFound(format!(
                "plugin `{plugin_id}` not found"
            ))),
            world_outputs: Vec::new(),
        };
    }
    match plugins.reload_plugin(plugin_id) {
        Ok(()) => {
            let effects = plugins.drain_effects();
            let (_applied, outputs, apply_err) =
                apply_effects_incrementally(world, plugins, &effects);
            if let Some(err) = apply_err {
                return AdapterStepOutcome {
                    reply: Err(ControlError::Internal(err)),
                    world_outputs: outputs,
                };
            }
            let state = plugins
                .plugin_state(plugin_id)
                .unwrap_or(PluginState::Enabled);
            info!(actor, plugin_id, ?state, "control_api.plugin.reload");
            if let Some(hub) = stream {
                let now_ms = world.now_ms();
                hub.publish(StreamEvent::System {
                    timestamp_ms: now_ms,
                    kind: "plugin.reload".to_owned(),
                    detail: format!("plugin={plugin_id} state={state:?}"),
                });
                hub.publish(StreamEvent::Audit {
                    timestamp_ms: now_ms,
                    actor: actor.to_owned(),
                    action: "plugin.reload".to_owned(),
                    target: plugin_id.to_owned(),
                    outcome: "ok".to_owned(),
                });
            }
            AdapterStepOutcome {
                reply: Ok(ControlReply::PluginReloaded(ReloadPluginResponse {
                    plugin_id: plugin_id.to_owned(),
                    state,
                })),
                world_outputs: outputs,
            }
        }
        Err(err) => {
            let _ = plugins.drain_effects();
            AdapterStepOutcome {
                reply: Err(ControlError::Conflict(err.to_string())),
                world_outputs: Vec::new(),
            }
        }
    }
}

fn apply_effects_incrementally(
    world: &mut World,
    plugins: &mut PluginManager,
    effects: &[valleyd_plugin::PluginEffect],
) -> (usize, Vec<WorldStepOutput>, Option<String>) {
    let mut applied = 0usize;
    let mut outputs = Vec::new();
    for effect in effects {
        let mut bridge = WorldEventBridge::new(plugins);
        match apply_plugin_effects_with_hook(world, std::slice::from_ref(effect), &mut bridge) {
            Ok(steps) => {
                applied = applied.saturating_add(1);
                outputs.extend(steps);
            }
            Err(err) => {
                return (applied, outputs, Some(err.to_string()));
            }
        }
    }
    (applied, outputs, None)
}

fn build_command_lookup(world: &World) -> CommandLookupContext {
    let service_location = world.host().service_location();
    let players = world
        .online_players()
        .map(|p| OnlinePlayerRef {
            session_id: p.session_id,
            farmer_id: p.farmer_id,
            name: p.name.clone(),
            location: p.location.clone(),
        })
        .collect();
    let locations = world
        .locations()
        .iter()
        .filter(|loc| &loc.definition().id != service_location)
        .map(|loc| loc.definition().id.clone())
        .collect();
    CommandLookupContext { players, locations }
}
