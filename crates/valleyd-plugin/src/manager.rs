//! Plugin trait, lifecycle orchestration (`PluginManager`), scoped plugin context, outbound
//! Sans-I/O effects, and error-isolated dispatch (`FR-08.1`).

use std::collections::{BTreeMap, BTreeSet};

use sdv_protocol::chat::{LanguageCode, enforce_cyrillic_language};
use sdv_protocol::packets::FacingDirection;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{error, info, warn};
use valleyd_world::{FarmerId, LocationId, SessionId};

use crate::bridge::WorldEventBridge;
use crate::channels::{ChannelMessage, ChannelSender, ChannelSubscription, CustomChannelRegistry};
use crate::commands::{
    CommandInvocation, CommandLookupContext, CommandRegistry, CommandResponse, CommandSender,
    CommandSpec,
};
use crate::error::PluginError;
use crate::events::{
    CommandPreProcessEvent, EventBus, EventDispatchReport, EventKind, EventOutcome, EventPriority,
    PluginEvent,
};
use crate::manifest::{
    PLUGIN_API_VERSION, PluginApiVersion, PluginManifest, PluginState, PluginTelemetry,
    resolve_load_order,
};
use crate::permissions::{PermissionProvider, PermissionService};
use crate::scheduler::{DueTask, PluginScheduler, TaskId};
use crate::storage::{InMemoryPluginStorage, ScopedPluginStorage};

/// Recipient selector for [`PluginEffect::SendChat`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum ChatTarget {
    /// Broadcast to all online players.
    Broadcast,
    /// Send to a specific player identified by durable `FarmerId`.
    Player(FarmerId),
    /// Send to a specific transport session.
    Session(SessionId),
}

/// Outbound Sans-I/O effect requested by a plugin and later applied to `valleyd_world::World`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "effect", rename_all = "snake_case")]
pub enum PluginEffect {
    /// Emit a server-originated `ChatMessage (10)` (Cyrillic automatically uses `LanguageCode::Ru`).
    SendChat {
        /// Recipient scope.
        target: ChatTarget,
        /// UTF-8 message body.
        message: String,
        /// Optional explicit language code (`Ru` is still enforced for Cyrillic).
        language: Option<LanguageCode>,
    },
    /// Authoritatively warp an online session to another location/tile.
    WarpPlayer {
        /// Target online session.
        session_id: SessionId,
        /// Destination location identifier.
        location: LocationId,
        /// Destination tile X coordinate.
        tile_x: i32,
        /// Destination tile Y coordinate.
        tile_y: i32,
        /// Destination cardinal facing direction.
        facing: FacingDirection,
    },
    /// Authoritatively kick an online player with `ForceKick (23)`.
    KickPlayer {
        /// Target online session.
        session_id: SessionId,
        /// Optional human-readable kick reason.
        reason: Option<String>,
    },
    /// Emit a server-originated SMAPI `ModMessage (254)` to online SMAPI clients.
    SendSmapiMessage {
        /// Channel message to encode and send.
        message: ChannelMessage,
    },
    /// Generic structured effect for inter-plugin integration or Control API observability.
    Custom {
        /// Originating plugin identifier.
        plugin_id: String,
        /// Custom effect discriminator.
        kind: String,
        /// Serializable JSON payload.
        payload: Value,
    },
}

/// Summary returned by [`PluginManager::tick`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TickReport {
    /// Virtual timestamp after the tick.
    pub now_ms: u64,
    /// Total scheduled task executions dispatched.
    pub tasks_executed: usize,
    /// Number of task executions that failed with an isolated error.
    pub task_errors: usize,
}

/// Summary returned by [`PluginManager::dispatch_channel_message`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelDispatchReport {
    /// Number of subscribed plugins invoked for the channel message.
    pub handlers_invoked: usize,
    /// Number of channel handlers that failed with an isolated error.
    pub handler_errors: usize,
    /// `true` if at least one successful handler suppressed peer relay via
    /// [`PluginContext::suppress_channel_relay`].
    pub consumed: bool,
}

/// Core Level-1 Rust plugin trait (`FR-08.1`, WIT-friendly contract for future `M6.1`/`M6.2`).
pub trait Plugin: Send {
    /// Returns the plugin's declarative [`PluginManifest`].
    fn manifest(&self) -> PluginManifest;

    /// Invoked during initial loading in topological dependency order (before `on_enable`).
    ///
    /// # Errors
    ///
    /// Returning `Err` quarantines this plugin as [`PluginState::Failed`] without crashing other
    /// plugins.
    fn on_load(&mut self, _ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        Ok(())
    }

    /// Invoked when enabling the plugin after all required dependencies are enabled.
    /// Register event subscriptions, commands, scheduled tasks, and SMAPI channels here.
    ///
    /// # Errors
    ///
    /// Returning `Err` rolls back all resources registered by this plugin and marks it
    /// [`PluginState::Failed`].
    fn on_enable(&mut self, _ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        Ok(())
    }

    /// Invoked before disabling the plugin (dependents are disabled first).
    /// All event subscriptions, commands, scheduler tasks, and channel subscriptions are
    /// automatically released afterwards.
    ///
    /// # Errors
    ///
    /// Errors are logged and counted in telemetry while resource cleanup still completes.
    fn on_disable(&mut self, _ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        Ok(())
    }

    /// Invoked when an administrator or Control API triggers a plugin reload.
    ///
    /// # Errors
    ///
    /// Returning `Err` is logged and counted in telemetry without crashing the server.
    fn on_reload(&mut self, _ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        Ok(())
    }

    /// Handles a subscribed domain [`PluginEvent`] at the subscribed priority.
    ///
    /// # Errors
    ///
    /// Returning `Err` rolls back any partial payload mutation made by this listener, logs the
    /// error, updates telemetry, and continues dispatch to remaining listeners.
    fn on_event(
        &mut self,
        _event: &mut PluginEvent,
        _ctx: &mut EventContext<'_>,
    ) -> Result<EventOutcome, PluginError> {
        Ok(EventOutcome::Continue)
    }

    /// Handles a validated command registered by this plugin.
    ///
    /// # Errors
    ///
    /// Returning `Err` is logged and recorded in command error telemetry.
    fn on_command(
        &mut self,
        _invocation: &CommandInvocation,
        _ctx: &mut PluginContext<'_>,
    ) -> Result<CommandResponse, PluginError> {
        Ok(CommandResponse::empty())
    }

    /// Handles a due virtual-time task scheduled by this plugin.
    ///
    /// # Errors
    ///
    /// Returning `Err` is logged and recorded in scheduler error telemetry without halting other
    /// scheduled tasks.
    fn on_task(
        &mut self,
        _task: &DueTask,
        _ctx: &mut PluginContext<'_>,
    ) -> Result<(), PluginError> {
        Ok(())
    }

    /// Handles an inbound SMAPI `ModMessage (254)` matching a channel subscribed by this plugin.
    ///
    /// # Errors
    ///
    /// Returning `Err` is logged and recorded in channel error telemetry without halting other
    /// channel subscribers.
    fn on_channel_message(
        &mut self,
        _sender: ChannelSender,
        _message: &ChannelMessage,
        _ctx: &mut PluginContext<'_>,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

struct PluginServices {
    now_ms: u64,
    events: EventBus,
    commands: CommandRegistry,
    permissions: PermissionService,
    scheduler: PluginScheduler,
    storage: InMemoryPluginStorage,
    channels: CustomChannelRegistry,
    pending_effects: Vec<PluginEffect>,
}

impl PluginServices {
    fn new(storage: InMemoryPluginStorage) -> Self {
        Self {
            now_ms: 0,
            events: EventBus::new(),
            commands: CommandRegistry::new(),
            permissions: PermissionService::new(),
            scheduler: PluginScheduler::new(),
            storage,
            channels: CustomChannelRegistry::new(),
            pending_effects: Vec::new(),
        }
    }

    fn cleanup_plugin(&mut self, plugin_id: &str) {
        let _ = self.events.unsubscribe_plugin(plugin_id);
        let _ = self.commands.unregister_plugin(plugin_id);
        let _ = self.scheduler.cancel_for_plugin(plugin_id);
        let _ = self.channels.unsubscribe_plugin(plugin_id);
    }
}

/// Scoped host context passed to `Plugin` lifecycle, command, task, and channel callbacks.
pub struct PluginContext<'a> {
    plugin_id: &'a str,
    services: &'a mut PluginServices,
    created_tasks: Vec<TaskId>,
    cancelled_tasks: Vec<TaskId>,
    added_event_subs: Vec<u64>,
    added_commands: Vec<String>,
    added_channels: Vec<ChannelSubscription>,
    pending_due_by_plugin: Option<&'a BTreeMap<TaskId, String>>,
    channel_relay_suppressed: bool,
}

impl<'a> PluginContext<'a> {
    fn new(plugin_id: &'a str, services: &'a mut PluginServices) -> Self {
        Self {
            plugin_id,
            services,
            created_tasks: Vec::new(),
            cancelled_tasks: Vec::new(),
            added_event_subs: Vec::new(),
            added_commands: Vec::new(),
            added_channels: Vec::new(),
            pending_due_by_plugin: None,
            channel_relay_suppressed: false,
        }
    }

    fn for_tick(
        plugin_id: &'a str,
        services: &'a mut PluginServices,
        pending_due_by_plugin: &'a BTreeMap<TaskId, String>,
    ) -> Self {
        Self {
            pending_due_by_plugin: Some(pending_due_by_plugin),
            ..Self::new(plugin_id, services)
        }
    }

    fn rollback_side_effects(self, effects_mark: usize) {
        self.services.pending_effects.truncate(effects_mark);
        for task_id in self.created_tasks {
            let _ = self
                .services
                .scheduler
                .cancel_owned(self.plugin_id, task_id);
        }
        for sub_seq in self.added_event_subs {
            let _ = self.services.events.unsubscribe(self.plugin_id, sub_seq);
        }
        for root_name in self.added_commands {
            let _ = self
                .services
                .commands
                .unregister_command(self.plugin_id, &root_name);
        }
        for sub in self.added_channels {
            let _ = self
                .services
                .channels
                .unsubscribe_single(self.plugin_id, &sub);
        }
    }

    /// Returns the identifier of the plugin currently executing.
    #[must_use]
    pub const fn plugin_id(&self) -> &str {
        self.plugin_id
    }

    /// Returns the current deterministic virtual timestamp in milliseconds.
    #[must_use]
    pub const fn now_ms(&self) -> u64 {
        self.services.now_ms
    }

    /// Subscribes this plugin to `kind` at `priority`.
    pub fn subscribe_event(
        &mut self,
        kind: EventKind,
        priority: EventPriority,
        ignore_cancelled: bool,
    ) -> u64 {
        let seq = self
            .services
            .events
            .subscribe(self.plugin_id, kind, priority, ignore_cancelled);
        self.added_event_subs.push(seq);
        seq
    }

    /// Subscribes this plugin as a read-only [`EventPriority::Monitor`] observer for `kind`.
    pub fn subscribe_monitor(&mut self, kind: EventKind) -> u64 {
        let seq =
            self.services
                .events
                .subscribe(self.plugin_id, kind, EventPriority::Monitor, false);
        self.added_event_subs.push(seq);
        seq
    }

    /// Registers a typed command owned by this plugin.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::CommandRegistration`] on validation error or name/alias collision.
    pub fn register_command(&mut self, spec: CommandSpec) -> Result<(), PluginError> {
        let root_name = spec.name.clone();
        self.services.commands.register(self.plugin_id, spec)?;
        self.added_commands.push(root_name);
        Ok(())
    }

    /// Returns a read-only reference to the active [`PermissionProvider`].
    #[must_use]
    pub fn permissions(&self) -> &dyn PermissionProvider {
        self.services.permissions.provider()
    }

    /// Returns mutable access to [`PermissionService`] (for group management or provider swap).
    pub const fn permissions_mut(&mut self) -> &mut PermissionService {
        &mut self.services.permissions
    }

    /// Schedules a one-shot virtual-time task owned by this plugin.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::InvalidSchedule`] if task name or per-plugin cap is violated.
    pub fn schedule_once(
        &mut self,
        name: impl Into<String>,
        delay_ms: u64,
        payload: Value,
    ) -> Result<TaskId, PluginError> {
        let now_ms = self.services.now_ms;
        let id = self.services.scheduler.schedule_once(
            self.plugin_id,
            name,
            now_ms,
            delay_ms,
            payload,
        )?;
        self.created_tasks.push(id);
        Ok(id)
    }

    /// Schedules a repeating virtual-time task owned by this plugin.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::InvalidSchedule`] if `interval_ms == 0`, name invalid, or cap hit.
    pub fn schedule_repeating(
        &mut self,
        name: impl Into<String>,
        initial_delay_ms: u64,
        interval_ms: u64,
        payload: Value,
    ) -> Result<TaskId, PluginError> {
        let now_ms = self.services.now_ms;
        let id = self.services.scheduler.schedule_repeating(
            self.plugin_id,
            name,
            now_ms,
            initial_delay_ms,
            interval_ms,
            payload,
        )?;
        self.created_tasks.push(id);
        Ok(id)
    }

    /// Cancels a scheduled task owned by this plugin (`false` if missing or owned by another
    /// plugin). When invoked during `on_task`, also prevents any remaining catch-up firings of
    /// `task_id` already queued in the same tick.
    pub fn cancel_task(&mut self, task_id: TaskId) -> bool {
        let removed_from_scheduler = self
            .services
            .scheduler
            .cancel_owned(self.plugin_id, task_id);
        let owned_pending_in_tick = self
            .pending_due_by_plugin
            .is_some_and(|pending| pending.get(&task_id).is_some_and(|p| p == self.plugin_id));
        if removed_from_scheduler || owned_pending_in_tick {
            self.cancelled_tasks.push(task_id);
            true
        } else {
            false
        }
    }

    /// Opens this plugin's strictly namespace-isolated KV/PDC [`ScopedPluginStorage`].
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] only if `plugin_id` is invalid.
    pub fn storage(&mut self) -> Result<ScopedPluginStorage<'_>, PluginError> {
        self.services.storage.scope(self.plugin_id)
    }

    /// Subscribes this plugin to a SMAPI `ModMessage (254)` custom channel.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::ChannelRegistration`] if `mod_id` or `message_type` is invalid.
    pub fn subscribe_channel(
        &mut self,
        subscription: ChannelSubscription,
    ) -> Result<(), PluginError> {
        let already_subscribed = self
            .services
            .channels
            .contains(self.plugin_id, &subscription);
        self.services
            .channels
            .subscribe(self.plugin_id, subscription.clone())?;
        if !already_subscribed {
            self.added_channels.push(subscription);
        }
        Ok(())
    }

    /// Marks the currently handled SMAPI `ModMessage (254)` channel message as consumed by this
    /// server plugin so `World` does not relay it to other online SMAPI clients.
    ///
    /// Ignored if the channel handler subsequently returns `Err`.
    pub const fn suppress_channel_relay(&mut self) {
        self.channel_relay_suppressed = true;
    }

    /// Queues an outbound Sans-I/O [`PluginEffect`] to be applied to the world/transport layer.
    pub fn emit_effect(&mut self, effect: PluginEffect) {
        self.services.pending_effects.push(effect);
    }
}

/// Scoped context passed to `Plugin::on_event`, exposing current cancellation state alongside
/// plugin services.
pub struct EventContext<'a> {
    plugin_id: &'a str,
    priority: EventPriority,
    cancelled: bool,
    cancel_reason: Option<&'a str>,
    services: &'a mut PluginServices,
    created_tasks: Vec<TaskId>,
    monitor_side_effect_violations: usize,
}

impl<'a> EventContext<'a> {
    /// Returns the identifier of the plugin handling the event.
    #[must_use]
    pub const fn plugin_id(&self) -> &str {
        self.plugin_id
    }

    /// Returns the priority level at which this listener is being invoked.
    #[must_use]
    pub const fn priority(&self) -> EventPriority {
        self.priority
    }

    /// Returns the current deterministic virtual timestamp (ms).
    #[must_use]
    pub const fn now_ms(&self) -> u64 {
        self.services.now_ms
    }

    /// Returns `true` if an earlier priority cancelled this event.
    #[must_use]
    pub const fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    /// Returns the cancellation reason supplied by an earlier listener, if cancelled.
    #[must_use]
    pub const fn cancel_reason(&self) -> Option<&str> {
        self.cancel_reason
    }

    /// Returns read-only access to the active [`PermissionProvider`].
    #[must_use]
    pub fn permissions(&self) -> &dyn PermissionProvider {
        self.services.permissions.provider()
    }

    /// Opens this plugin's strictly namespace-isolated KV/PDC [`ScopedPluginStorage`].
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] only if `plugin_id` is invalid.
    pub fn storage(&mut self) -> Result<ScopedPluginStorage<'_>, PluginError> {
        self.services.storage.scope(self.plugin_id)
    }

    /// Schedules a one-shot virtual-time task owned by this plugin (forbidden on
    /// [`EventPriority::Monitor`]).
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::PluginFailed`] if invoked from a `Monitor` listener, or
    /// [`PluginError::InvalidSchedule`] on invalid name or task limit exceeded.
    pub fn schedule_once(
        &mut self,
        name: impl Into<String>,
        delay_ms: u64,
        payload: Value,
    ) -> Result<TaskId, PluginError> {
        if self.priority == EventPriority::Monitor {
            self.monitor_side_effect_violations =
                self.monitor_side_effect_violations.saturating_add(1);
            warn!(plugin_id = %self.plugin_id, "blocked Monitor listener from scheduling task");
            return Err(PluginError::PluginFailed {
                plugin_id: self.plugin_id.to_owned(),
                hook: "on_event",
                message: "Monitor listener cannot schedule tasks".to_owned(),
            });
        }
        let now_ms = self.services.now_ms;
        let id = self.services.scheduler.schedule_once(
            self.plugin_id,
            name,
            now_ms,
            delay_ms,
            payload,
        )?;
        self.created_tasks.push(id);
        Ok(id)
    }

    /// Queues an outbound Sans-I/O [`PluginEffect`] (ignored and counted as a `Monitor` violation
    /// if invoked from an [`EventPriority::Monitor`] listener).
    pub fn emit_effect(&mut self, effect: PluginEffect) {
        if self.priority == EventPriority::Monitor {
            self.monitor_side_effect_violations =
                self.monitor_side_effect_violations.saturating_add(1);
            warn!(plugin_id = %self.plugin_id, "blocked Monitor listener from emitting effect");
            return;
        }
        self.services.pending_effects.push(effect);
    }
}

struct PluginSlot {
    manifest: PluginManifest,
    state: PluginState,
    telemetry: PluginTelemetry,
    instance: Box<dyn Plugin>,
}

/// Central deterministic Sans-I/O host managing plugin lifecycles, events, commands, permissions,
/// scheduled tasks, isolated KV/PDC storage, SMAPI channels, and error telemetry (`FR-08.1`).
pub struct PluginManager {
    host_api_version: PluginApiVersion,
    plugins: BTreeMap<String, PluginSlot>,
    load_order: Vec<String>,
    services: PluginServices,
}

impl Default for PluginManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PluginManager {
    /// Creates an empty [`PluginManager`] targeting [`PLUGIN_API_VERSION`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_storage(InMemoryPluginStorage::new())
    }

    /// Creates a [`PluginManager`] pre-hydrated with `storage` (e.g. from [`crate::SqlPluginStorage`]).
    #[must_use]
    pub fn with_storage(storage: InMemoryPluginStorage) -> Self {
        Self {
            host_api_version: PLUGIN_API_VERSION,
            plugins: BTreeMap::new(),
            load_order: Vec::new(),
            services: PluginServices::new(storage),
        }
    }

    /// Returns the host [`PluginApiVersion`].
    #[must_use]
    pub const fn host_api_version(&self) -> PluginApiVersion {
        self.host_api_version
    }

    /// Registers a plugin after validating its [`PluginManifest`] and API compatibility.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::InvalidManifest`], [`PluginError::IncompatibleApiVersion`], or
    /// [`PluginError::DuplicatePlugin`].
    pub fn register(&mut self, plugin: Box<dyn Plugin>) -> Result<(), PluginError> {
        let manifest = plugin.manifest();
        manifest.validate()?;
        if !manifest
            .api_version
            .is_compatible_with(self.host_api_version)
        {
            return Err(PluginError::IncompatibleApiVersion {
                plugin_id: manifest.id,
                required: manifest.api_version,
                host: self.host_api_version,
            });
        }
        if self.plugins.contains_key(&manifest.id) {
            return Err(PluginError::DuplicatePlugin {
                plugin_id: manifest.id,
            });
        }
        let id = manifest.id.clone();
        self.plugins.insert(
            id,
            PluginSlot {
                manifest,
                state: PluginState::Registered,
                telemetry: PluginTelemetry::default(),
                instance: plugin,
            },
        );
        Ok(())
    }

    /// Resolves topological dependency order and runs `on_load` for all registered plugins.
    ///
    /// Returns the deterministic list of plugin IDs that loaded successfully.
    ///
    /// # Errors
    ///
    /// Returns dependency-resolution errors (`MissingDependency`, `DependencyCycle`,
    /// `IncompatibleDependencyVersion`, etc.). Individual plugin `on_load` failures are isolated
    /// and recorded in telemetry.
    pub fn load_all(&mut self) -> Result<Vec<String>, PluginError> {
        let manifests: Vec<PluginManifest> = self
            .plugins
            .values()
            .map(|slot| slot.manifest.clone())
            .collect();
        let order = resolve_load_order(&manifests, self.host_api_version)?;
        self.load_order.clone_from(&order);

        let mut loaded = Vec::new();
        for id in &order {
            if self.load_single(id) {
                loaded.push(id.clone());
            }
        }
        Ok(loaded)
    }

    fn load_single(&mut self, id: &str) -> bool {
        let missing_loaded_dep = self.find_unloaded_required_dependency(id);
        let Some(slot) = self.plugins.get_mut(id) else {
            return false;
        };
        if slot.state != PluginState::Registered {
            return false;
        }
        if let Some(dep_id) = missing_loaded_dep {
            let msg = format!("required dependency `{dep_id}` failed to load");
            warn!(plugin_id = %id, dependency = %dep_id, "skipping plugin load");
            slot.state = PluginState::Failed;
            slot.telemetry.record_lifecycle_error(msg);
            return false;
        }
        let effects_mark = self.services.pending_effects.len();
        let mut ctx = PluginContext::new(id, &mut self.services);
        match slot.instance.on_load(&mut ctx) {
            Ok(()) => {
                slot.state = PluginState::Loaded;
                info!(plugin_id = %id, version = %slot.manifest.version, "loaded plugin");
                true
            }
            Err(err) => {
                ctx.rollback_side_effects(effects_mark);
                let msg = err.to_string();
                error!(plugin_id = %id, error = %msg, "plugin on_load failed");
                slot.state = PluginState::Failed;
                slot.telemetry.record_lifecycle_error(msg);
                self.services.cleanup_plugin(id);
                false
            }
        }
    }

    /// Enables all loaded (or disabled) plugins in topological dependency order.
    ///
    /// If a plugin's `on_enable` fails, its registered resources are rolled back, it is marked
    /// [`PluginState::Failed`], and plugins with a *required* dependency on it are skipped while
    /// independent plugins continue enabling cleanly.
    ///
    /// # Errors
    ///
    /// Returns dependency-resolution errors if `load_all` was not called yet and manifests have
    /// unresolved dependencies or cycles.
    pub fn enable_all(&mut self) -> Result<Vec<String>, PluginError> {
        if self.load_order.len() != self.plugins.len() {
            let _ = self.load_all()?;
        }
        let order = self.load_order.clone();
        let mut enabled = Vec::new();
        for id in &order {
            if self.enable_single(id) {
                enabled.push(id.clone());
            }
        }
        Ok(enabled)
    }

    fn enable_single(&mut self, id: &str) -> bool {
        let missing_req_dep = self.find_unenabled_required_dependency(id);
        let Some(slot) = self.plugins.get_mut(id) else {
            return false;
        };
        if !matches!(slot.state, PluginState::Loaded | PluginState::Disabled) {
            return false;
        }
        if let Some(dep_id) = missing_req_dep {
            let msg = format!("required dependency `{dep_id}` is not enabled");
            warn!(plugin_id = %id, dependency = %dep_id, "skipping plugin enable");
            slot.state = PluginState::Failed;
            slot.telemetry.record_lifecycle_error(msg);
            return false;
        }
        let effects_mark = self.services.pending_effects.len();
        let mut ctx = PluginContext::new(id, &mut self.services);
        match slot.instance.on_enable(&mut ctx) {
            Ok(()) => {
                slot.state = PluginState::Enabled;
                info!(plugin_id = %id, "enabled plugin");
                true
            }
            Err(err) => {
                ctx.rollback_side_effects(effects_mark);
                let msg = err.to_string();
                error!(plugin_id = %id, error = %msg, "plugin on_enable failed; rolling back resources");
                slot.state = PluginState::Failed;
                slot.telemetry.record_lifecycle_error(msg);
                self.services.cleanup_plugin(id);
                false
            }
        }
    }

    /// Triggers `on_reload` on a single enabled plugin with error isolation.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::UnknownPlugin`], [`PluginError::InvalidStateTransition`], or the
    /// plugin's own reload error (also recorded in telemetry).
    pub fn reload_plugin(&mut self, plugin_id: &str) -> Result<(), PluginError> {
        let Some(slot) = self.plugins.get_mut(plugin_id) else {
            return Err(PluginError::UnknownPlugin {
                plugin_id: plugin_id.to_owned(),
            });
        };
        if slot.state != PluginState::Enabled {
            return Err(PluginError::InvalidStateTransition {
                plugin_id: plugin_id.to_owned(),
                from: slot.state,
                to: PluginState::Enabled,
            });
        }
        let effects_mark = self.services.pending_effects.len();
        let mut ctx = PluginContext::new(plugin_id, &mut self.services);
        match slot.instance.on_reload(&mut ctx) {
            Ok(()) => {
                info!(%plugin_id, "reloaded plugin");
                Ok(())
            }
            Err(err) => {
                ctx.rollback_side_effects(effects_mark);
                let msg = err.to_string();
                error!(%plugin_id, error = %msg, "plugin on_reload failed");
                slot.telemetry.record_lifecycle_error(msg);
                Err(err)
            }
        }
    }

    /// Reloads all enabled plugins in topological order, isolating individual failures.
    pub fn reload_all(&mut self) -> Vec<(String, Result<(), PluginError>)> {
        let ids: Vec<String> = self
            .load_order
            .iter()
            .filter(|id| {
                self.plugins
                    .get(id.as_str())
                    .is_some_and(|s| s.state == PluginState::Enabled)
            })
            .cloned()
            .collect();
        let mut results = Vec::with_capacity(ids.len());
        for id in ids {
            let res = self.reload_plugin(&id);
            results.push((id, res));
        }
        results
    }

    /// Disables `plugin_id` and any active plugins that depend on it in reverse topological order,
    /// releasing all event subscriptions, commands, scheduled tasks, and SMAPI channels.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::UnknownPlugin`] if `plugin_id` is not registered.
    pub fn disable_plugin(&mut self, plugin_id: &str) -> Result<Vec<String>, PluginError> {
        if !self.plugins.contains_key(plugin_id) {
            return Err(PluginError::UnknownPlugin {
                plugin_id: plugin_id.to_owned(),
            });
        }
        let affected = self.collect_active_dependents_and_self(plugin_id);
        let mut disabled = Vec::new();
        for id in self.load_order.clone().into_iter().rev() {
            if affected.contains(&id) && self.disable_single(&id) {
                disabled.push(id);
            }
        }
        if affected.contains(plugin_id)
            && !disabled.iter().any(|id| id == plugin_id)
            && self.disable_single(plugin_id)
        {
            disabled.push(plugin_id.to_owned());
        }
        Ok(disabled)
    }

    /// Disables all currently enabled plugins in reverse topological order.
    pub fn disable_all(&mut self) -> Vec<String> {
        let mut disabled = Vec::new();
        for id in self.load_order.clone().into_iter().rev() {
            if self.disable_single(&id) {
                disabled.push(id);
            }
        }
        disabled
    }

    /// Dispatches `event` through all subscribed listeners sorted by `(EventPriority, seq)`,
    /// enforcing read-only `Monitor` semantics and error isolation with partial-mutation rollback.
    pub fn dispatch_event(&mut self, mut event: PluginEvent) -> EventDispatchReport {
        self.services.now_ms = self.services.now_ms.max(event.now_ms());
        let kind = event.kind();
        let subs: Vec<_> = self.services.events.subscriptions(kind).to_vec();
        let mut state = EventDispatchState::default();

        for sub in subs {
            if sub.ignore_cancelled && state.cancelled {
                continue;
            }
            let Some(slot) = self.plugins.get_mut(&sub.plugin_id) else {
                continue;
            };
            if slot.state != PluginState::Enabled {
                continue;
            }

            let snapshot = event.clone();
            let effects_mark = self.services.pending_effects.len();
            state.handlers_invoked = state.handlers_invoked.saturating_add(1);
            slot.telemetry.events_handled = slot.telemetry.events_handled.saturating_add(1);

            let (outcome, created_tasks, side_effect_violations) = {
                let mut ctx = EventContext {
                    plugin_id: &sub.plugin_id,
                    priority: sub.priority,
                    cancelled: state.cancelled,
                    cancel_reason: state.cancel_reason.as_deref(),
                    services: &mut self.services,
                    created_tasks: Vec::new(),
                    monitor_side_effect_violations: 0,
                };
                let res = slot.instance.on_event(&mut event, &mut ctx);
                (res, ctx.created_tasks, ctx.monitor_side_effect_violations)
            };

            if outcome.is_err() {
                self.services.pending_effects.truncate(effects_mark);
                for task_id in created_tasks {
                    let _ = self
                        .services
                        .scheduler
                        .cancel_owned(&sub.plugin_id, task_id);
                }
            }

            if sub.priority == EventPriority::Monitor {
                apply_monitor_outcome(
                    MonitorOutcomeInput {
                        plugin_id: &sub.plugin_id,
                        kind,
                        outcome,
                        side_effect_violations,
                        snapshot,
                    },
                    &mut event,
                    &mut slot.telemetry,
                    &mut state,
                );
            } else {
                apply_mutable_outcome(
                    &sub.plugin_id,
                    kind,
                    outcome,
                    snapshot,
                    &mut event,
                    &mut slot.telemetry,
                    &mut state,
                );
            }
        }

        EventDispatchReport {
            event,
            cancelled: state.cancelled,
            cancel_reason: state.cancel_reason,
            modified: state.modified,
            handlers_invoked: state.handlers_invoked,
            handler_errors: state.handler_errors,
            monitor_violations: state.monitor_violations,
        }
    }

    /// Executes a command line from `sender`, running `CommandPreProcess`, built-in `/help`,
    /// typed argument parsing, permission checks, and error-isolated `Plugin::on_command`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::UnknownCommand`], [`PluginError::CommandSenderNotAllowed`],
    /// [`PluginError::CommandPermissionDenied`], [`PluginError::CommandParse`], or isolated
    /// plugin execution errors.
    pub fn execute_command(
        &mut self,
        sender: CommandSender,
        raw_input: &str,
        lookup: &CommandLookupContext,
    ) -> Result<CommandResponse, PluginError> {
        let pre = self.dispatch_event(PluginEvent::CommandPreProcess(CommandPreProcessEvent {
            now_ms: self.services.now_ms,
            sender: sender.clone(),
            raw_command: raw_input.to_owned(),
        }));
        if pre.cancelled {
            return Err(PluginError::PluginFailed {
                plugin_id: "event_bus".to_owned(),
                hook: "CommandPreProcess",
                message: pre
                    .cancel_reason
                    .unwrap_or_else(|| "command cancelled by plugin".to_owned()),
            });
        }
        let (effective_sender, effective_input) = match pre.event {
            PluginEvent::CommandPreProcess(ev) => (ev.sender, ev.raw_command),
            _ => (sender, raw_input.to_owned()),
        };

        let trimmed = effective_input
            .trim()
            .strip_prefix('/')
            .unwrap_or(effective_input.trim());
        let is_help_query = trimmed.eq_ignore_ascii_case("help")
            || trimmed
                .get(..4)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("help"))
                && trimmed
                    .get(4..)
                    .is_some_and(|rest| rest.starts_with(char::is_whitespace));
        if is_help_query {
            let query = trimmed.get(4..).map(str::trim).filter(|s| !s.is_empty());
            let plugins_ref = &self.plugins;
            let lines = self.services.commands.render_help_filtered(
                &effective_sender,
                self.services.permissions.provider(),
                query,
                |pid| {
                    plugins_ref
                        .get(pid)
                        .is_some_and(|slot| slot.state == PluginState::Enabled)
                },
            );
            return Ok(CommandResponse::lines(lines));
        }

        let (owner_id, invocation) = self.services.commands.parse_and_resolve(
            effective_sender,
            &effective_input,
            self.services.permissions.provider(),
            lookup,
        )?;
        let Some(slot) = self.plugins.get_mut(&owner_id) else {
            return Err(PluginError::UnknownPlugin {
                plugin_id: owner_id,
            });
        };
        if slot.state != PluginState::Enabled {
            return Err(PluginError::UnknownCommand {
                name: invocation.root_command,
            });
        }
        slot.telemetry.commands_handled = slot.telemetry.commands_handled.saturating_add(1);
        let effects_mark = self.services.pending_effects.len();
        let mut ctx = PluginContext::new(&owner_id, &mut self.services);
        match slot.instance.on_command(&invocation, &mut ctx) {
            Ok(resp) => Ok(resp),
            Err(err) => {
                ctx.rollback_side_effects(effects_mark);
                let msg = err.to_string();
                error!(plugin_id = %owner_id, command = %invocation.root_command, error = %msg, "plugin command failed");
                slot.telemetry.record_command_error(msg);
                Err(err)
            }
        }
    }

    /// Advances virtual time to `now_ms` and executes all due scheduled plugin tasks with error
    /// isolation.
    pub fn tick(&mut self, now_ms: u64) -> TickReport {
        self.services.now_ms = self.services.now_ms.max(now_ms);
        let due_tasks = self.services.scheduler.poll_due(self.services.now_ms);
        let pending_due_by_plugin: BTreeMap<TaskId, String> = due_tasks
            .iter()
            .map(|task| (task.id, task.plugin_id.clone()))
            .collect();
        let mut cancelled_in_tick: BTreeSet<TaskId> = BTreeSet::new();
        let mut tasks_executed = 0usize;
        let mut task_errors = 0usize;

        for task in due_tasks {
            if cancelled_in_tick.contains(&task.id) {
                continue;
            }
            let Some(slot) = self.plugins.get_mut(&task.plugin_id) else {
                continue;
            };
            if slot.state != PluginState::Enabled {
                continue;
            }
            tasks_executed = tasks_executed.saturating_add(1);
            slot.telemetry.tasks_executed = slot.telemetry.tasks_executed.saturating_add(1);
            let effects_mark = self.services.pending_effects.len();
            let mut ctx = PluginContext::for_tick(
                &task.plugin_id,
                &mut self.services,
                &pending_due_by_plugin,
            );
            match slot.instance.on_task(&task, &mut ctx) {
                Ok(()) => {
                    cancelled_in_tick.extend(ctx.cancelled_tasks);
                }
                Err(err) => {
                    ctx.rollback_side_effects(effects_mark);
                    task_errors = task_errors.saturating_add(1);
                    let msg = err.to_string();
                    error!(
                        plugin_id = %task.plugin_id,
                        task_id = %task.id,
                        task_name = %task.name,
                        error = %msg,
                        "scheduled plugin task failed"
                    );
                    slot.telemetry.record_scheduler_error(msg);
                }
            }
        }

        TickReport {
            now_ms: self.services.now_ms,
            tasks_executed,
            task_errors,
        }
    }

    /// Delivers a decoded SMAPI `ModMessage (254)` [`ChannelMessage`] to all subscribed plugins
    /// with error isolation.
    pub fn dispatch_channel_message(
        &mut self,
        sender: ChannelSender,
        message: &ChannelMessage,
    ) -> ChannelDispatchReport {
        let targets = self.services.channels.matching_plugins(message);
        let mut handlers_invoked = 0usize;
        let mut handler_errors = 0usize;
        let mut consumed = false;

        for plugin_id in targets {
            let Some(slot) = self.plugins.get_mut(&plugin_id) else {
                continue;
            };
            if slot.state != PluginState::Enabled {
                continue;
            }
            handlers_invoked = handlers_invoked.saturating_add(1);
            slot.telemetry.channel_messages_handled =
                slot.telemetry.channel_messages_handled.saturating_add(1);
            let effects_mark = self.services.pending_effects.len();
            let mut ctx = PluginContext::new(&plugin_id, &mut self.services);
            match slot
                .instance
                .on_channel_message(sender.clone(), message, &mut ctx)
            {
                Ok(()) => {
                    consumed |= ctx.channel_relay_suppressed;
                }
                Err(err) => {
                    ctx.rollback_side_effects(effects_mark);
                    handler_errors = handler_errors.saturating_add(1);
                    let msg = err.to_string();
                    error!(
                        %plugin_id,
                        from_mod_id = %message.from_mod_id,
                        message_type = %message.message_type,
                        error = %msg,
                        "SMAPI channel handler failed"
                    );
                    slot.telemetry.record_channel_error(msg);
                }
            }
        }

        ChannelDispatchReport {
            handlers_invoked,
            handler_errors,
            consumed,
        }
    }

    /// Cancels a scheduled task directly by [`TaskId`].
    pub fn cancel_task(&mut self, task_id: TaskId) -> bool {
        self.services.scheduler.cancel(task_id)
    }

    /// Returns the earliest virtual deadline (ms) scheduled across all plugins.
    #[must_use]
    pub fn next_deadline_ms(&self) -> Option<u64> {
        self.services.scheduler.next_deadline_ms()
    }

    /// Returns the manager's current virtual clock timestamp (ms).
    #[must_use]
    pub const fn now_ms(&self) -> u64 {
        self.services.now_ms
    }

    /// Explicitly updates the manager's virtual timestamp (monotonic).
    pub fn set_now_ms(&mut self, now_ms: u64) {
        self.services.now_ms = self.services.now_ms.max(now_ms);
    }

    /// Drains all queued outbound [`PluginEffect`]s produced by plugins.
    pub fn drain_effects(&mut self) -> Vec<PluginEffect> {
        std::mem::take(&mut self.services.pending_effects)
    }

    pub(crate) fn enqueue_effect(&mut self, effect: PluginEffect) {
        self.services.pending_effects.push(effect);
    }

    /// Returns the current lifecycle [`PluginState`] for `plugin_id`.
    #[must_use]
    pub fn plugin_state(&self, plugin_id: &str) -> Option<PluginState> {
        self.plugins.get(plugin_id).map(|slot| slot.state)
    }

    /// Returns cumulative [`PluginTelemetry`] counters for `plugin_id`.
    #[must_use]
    pub fn plugin_telemetry(&self, plugin_id: &str) -> Option<&PluginTelemetry> {
        self.plugins.get(plugin_id).map(|slot| &slot.telemetry)
    }

    /// Returns manifests of all registered plugins in deterministic `plugin_id` order.
    #[must_use]
    pub fn plugin_manifests(&self) -> Vec<&PluginManifest> {
        self.plugins.values().map(|slot| &slot.manifest).collect()
    }

    /// Returns read-only access to the host [`PermissionService`].
    #[must_use]
    pub const fn permissions(&self) -> &PermissionService {
        &self.services.permissions
    }

    /// Returns mutable access to the host [`PermissionService`].
    pub const fn permissions_mut(&mut self) -> &mut PermissionService {
        &mut self.services.permissions
    }

    /// Returns read-only access to the host [`InMemoryPluginStorage`].
    #[must_use]
    pub const fn storage(&self) -> &InMemoryPluginStorage {
        &self.services.storage
    }

    /// Returns mutable access to the host [`InMemoryPluginStorage`].
    pub const fn storage_mut(&mut self) -> &mut InMemoryPluginStorage {
        &mut self.services.storage
    }

    /// Returns read-only access to the [`CommandRegistry`].
    #[must_use]
    pub const fn commands(&self) -> &CommandRegistry {
        &self.services.commands
    }

    /// Returns read-only access to the [`PluginScheduler`].
    #[must_use]
    pub const fn scheduler(&self) -> &PluginScheduler {
        &self.services.scheduler
    }

    /// Returns read-only access to the [`CustomChannelRegistry`].
    #[must_use]
    pub const fn channels(&self) -> &CustomChannelRegistry {
        &self.services.channels
    }

    /// Creates a [`WorldEventBridge`] implementing [`valleyd_world::DeltaPolicyHook`] backed by
    /// this [`PluginManager`].
    #[must_use]
    pub fn world_bridge(&mut self) -> WorldEventBridge<'_> {
        WorldEventBridge::new(self)
    }

    fn find_unloaded_required_dependency(&self, plugin_id: &str) -> Option<String> {
        let slot = self.plugins.get(plugin_id)?;
        for dep in &slot.manifest.dependencies {
            if !dep.optional
                && self.plugins.get(&dep.plugin_id).is_none_or(|d| {
                    !matches!(
                        d.state,
                        PluginState::Loaded | PluginState::Enabled | PluginState::Disabled
                    )
                })
            {
                return Some(dep.plugin_id.clone());
            }
        }
        None
    }

    fn find_unenabled_required_dependency(&self, plugin_id: &str) -> Option<String> {
        let slot = self.plugins.get(plugin_id)?;
        for dep in &slot.manifest.dependencies {
            if !dep.optional
                && self
                    .plugins
                    .get(&dep.plugin_id)
                    .is_none_or(|d| d.state != PluginState::Enabled)
            {
                return Some(dep.plugin_id.clone());
            }
        }
        None
    }

    fn collect_active_dependents_and_self(&self, root: &str) -> BTreeSet<String> {
        let mut affected = BTreeSet::new();
        affected.insert(root.to_owned());
        loop {
            let mut added = false;
            for (id, slot) in &self.plugins {
                if affected.contains(id) {
                    continue;
                }
                let depends_on_affected = slot
                    .manifest
                    .dependencies
                    .iter()
                    .any(|dep| !dep.optional && affected.contains(&dep.plugin_id));
                if depends_on_affected && slot.state == PluginState::Enabled {
                    affected.insert(id.clone());
                    added = true;
                }
            }
            if !added {
                break;
            }
        }
        affected
    }

    fn disable_single(&mut self, plugin_id: &str) -> bool {
        let Some(slot) = self.plugins.get_mut(plugin_id) else {
            return false;
        };
        if slot.state != PluginState::Enabled {
            return false;
        }
        let effects_mark = self.services.pending_effects.len();
        let mut ctx = PluginContext::new(plugin_id, &mut self.services);
        if let Err(err) = slot.instance.on_disable(&mut ctx) {
            ctx.rollback_side_effects(effects_mark);
            let msg = err.to_string();
            error!(%plugin_id, error = %msg, "plugin on_disable failed; releasing resources anyway");
            slot.telemetry.record_lifecycle_error(msg);
        }
        slot.state = PluginState::Disabled;
        self.services.cleanup_plugin(plugin_id);
        info!(%plugin_id, "disabled plugin");
        true
    }
}

#[derive(Default)]
struct EventDispatchState {
    cancelled: bool,
    cancel_reason: Option<String>,
    modified: bool,
    handlers_invoked: usize,
    handler_errors: usize,
    monitor_violations: usize,
}

struct MonitorOutcomeInput<'a> {
    plugin_id: &'a str,
    kind: EventKind,
    outcome: Result<EventOutcome, PluginError>,
    side_effect_violations: usize,
    snapshot: PluginEvent,
}

fn apply_monitor_outcome(
    input: MonitorOutcomeInput<'_>,
    event: &mut PluginEvent,
    telemetry: &mut PluginTelemetry,
    state: &mut EventDispatchState,
) {
    let MonitorOutcomeInput {
        plugin_id,
        kind,
        outcome,
        side_effect_violations,
        snapshot,
    } = input;

    if side_effect_violations > 0 {
        state.monitor_violations = state
            .monitor_violations
            .saturating_add(side_effect_violations);
        for _ in 0..side_effect_violations {
            telemetry.record_monitor_violation(format!(
                "Monitor listener for `{kind:?}` attempted illegal side effect (emit_effect/schedule_once)"
            ));
        }
    }

    match outcome {
        Ok(out) => {
            let mutated = *event != snapshot;
            let illegal_action = matches!(
                out,
                EventOutcome::Cancel { .. } | EventOutcome::Uncancel | EventOutcome::Modified
            );
            if mutated || illegal_action {
                *event = snapshot;
                state.monitor_violations = state.monitor_violations.saturating_add(1);
                let msg =
                    format!("Monitor listener for `{kind:?}` attempted illegal cancel/modify");
                warn!(%plugin_id, ?kind, "rejected Monitor mutation");
                telemetry.record_monitor_violation(msg);
            }
        }
        Err(err) => {
            *event = snapshot;
            if side_effect_violations == 0 {
                state.handler_errors = state.handler_errors.saturating_add(1);
                let msg = err.to_string();
                error!(%plugin_id, ?kind, error = %msg, "Monitor listener failed");
                telemetry.record_event_error(msg);
            }
        }
    }
}

fn apply_mutable_outcome(
    plugin_id: &str,
    kind: EventKind,
    outcome: Result<EventOutcome, PluginError>,
    snapshot: PluginEvent,
    event: &mut PluginEvent,
    telemetry: &mut PluginTelemetry,
    state: &mut EventDispatchState,
) {
    match outcome {
        Ok(out) => {
            if let PluginEvent::ChatMessage(chat) = event {
                chat.language = enforce_cyrillic_language(chat.language, &chat.message);
            }
            if *event != snapshot || matches!(out, EventOutcome::Modified) {
                state.modified = true;
            }
            match out {
                EventOutcome::Continue | EventOutcome::Modified => {}
                EventOutcome::Cancel { reason } => {
                    if event.is_cancelable() {
                        state.cancelled = true;
                        state.cancel_reason = Some(reason);
                    } else {
                        warn!(%plugin_id, ?kind, "ignoring Cancel on non-cancelable event");
                    }
                }
                EventOutcome::Uncancel => {
                    state.cancelled = false;
                    state.cancel_reason = None;
                }
            }
        }
        Err(err) => {
            *event = snapshot;
            state.handler_errors = state.handler_errors.saturating_add(1);
            let msg = err.to_string();
            error!(%plugin_id, ?kind, error = %msg, "event listener failed; rolled back mutation");
            telemetry.record_event_error(msg);
        }
    }
}
