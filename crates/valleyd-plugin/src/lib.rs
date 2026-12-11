//! Universal server-side Plugin API v1 for `valleyd` (`FR-08.1`, `FR-08.4`).
//!
//! Provides strictly platform-generic, serializable, WIT-friendly primitives with zero
//! game-mode hardcoding and 100% deterministic Sans-I/O execution on virtual time:
//! - Declarative [`PluginManifest`], semantic versioning, topological dependency resolution, and
//!   error-isolated [`PluginManager`] lifecycle (`on_load`, `on_enable`, `on_reload`, `on_disable`).
//! - Six-level priority [`EventBus`] (`Lowest..=Monitor`) with `Cancel`/`Uncancel`/`Modify`,
//!   strict read-only `Monitor` enforcement, and [`WorldEventBridge`] (`DeltaPolicyHook`).
//! - Typed hierarchical [`CommandRegistry`] with 7 argument types, sender/permission checks, and
//!   permission-filtered `/help` generation.
//! - Hierarchical [`PermissionProvider`] / [`DefaultPermissionProvider`] / [`PermissionService`]
//!   with wildcards, explicit negations, acyclic group inheritance, and hot-swappable providers.
//! - Virtual-time [`PluginScheduler`] with one-shot/repeating tasks, catch-up bounds, and
//!   automatic cleanup on `on_disable`.
//! - Namespace-isolated [`InMemoryPluginStorage`] / [`ScopedPluginStorage`] (KV + PDC) and
//!   [`SqlPluginStorage`] over `valleyd_world::StorageBackend` (`SQLite` + `PostgreSQL`).
//! - Custom SMAPI [`CustomChannelRegistry`] over `SmapiModMessage (254)`.
//!
//! ```
//! use valleyd_plugin::{
//!     CommandLookupContext, CommandResponse, CommandSender, CommandSpec, Plugin, PluginContext,
//!     PluginError, PluginManager, PluginManifest, SemVer,
//! };
//!
//! struct PingPlugin;
//!
//! impl Plugin for PingPlugin {
//!     fn manifest(&self) -> PluginManifest {
//!         PluginManifest::new("ping-demo", SemVer::new(1, 0, 0))
//!     }
//!
//!     fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
//!         ctx.register_command(CommandSpec::new("ping").with_description("Respond with pong"))
//!     }
//!
//!     fn on_command(
//!         &mut self,
//!         _inv: &valleyd_plugin::CommandInvocation,
//!         _ctx: &mut PluginContext<'_>,
//!     ) -> Result<CommandResponse, PluginError> {
//!         Ok(CommandResponse::reply("pong"))
//!     }
//! }
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut mgr = PluginManager::new();
//! mgr.register(Box::new(PingPlugin))?;
//! mgr.load_all()?;
//! mgr.enable_all()?;
//! let resp = mgr.execute_command(
//!     CommandSender::Console,
//!     "/ping",
//!     &CommandLookupContext::default(),
//! )?;
//! assert_eq!(resp.messages, vec!["pong"]);
//! # Ok(())
//! # }
//! ```

pub mod bridge;
pub mod channels;
pub mod commands;
pub mod error;
pub mod events;
pub mod manager;
pub mod manifest;
pub mod permissions;
pub mod scheduler;
pub mod storage;

pub use bridge::{WorldEventBridge, apply_plugin_effects, apply_plugin_effects_with_hook};
pub use channels::{
    ChannelMessage, ChannelSender, ChannelSubscription, CustomChannelRegistry, MAX_CHANNEL_ID_BYTES,
};
pub use commands::{
    ArgSpec, ArgType, ArgValue, CommandInvocation, CommandLookupContext, CommandRegistry,
    CommandResponse, CommandSender, CommandSenderKind, CommandSpec, MAX_COMMAND_DEPTH,
    MAX_COMMAND_NAME_BYTES, OnlinePlayerRef, SenderRestriction, split_command_head,
};
pub use error::PluginError;
pub use events::{
    ChatMessageEvent, CommandPreProcessEvent, DayTransitionEvent, DayTransitionEventPhase,
    EventBus, EventDispatchReport, EventKind, EventOutcome, EventPriority, EventSubscription,
    FarmerDeltaValidateEvent, LocationDeltaValidateEvent, LocationMessageData,
    LocationMessageEvent, MoneyChangeEvent, PlayerAuthEvent, PlayerJoinEvent, PlayerLeaveEvent,
    PlayerWarpEvent, PluginEvent, SmapiModMessageEvent,
};
pub use manager::{
    ChannelDispatchReport, ChatTarget, EventContext, Plugin, PluginContext, PluginEffect,
    PluginManager, TickReport,
};
pub use manifest::{
    MAX_MANIFEST_TEXT_BYTES, MAX_PLUGIN_ID_BYTES, PLUGIN_API_VERSION, PluginApiVersion,
    PluginDependency, PluginManifest, PluginState, PluginTelemetry, SemVer, resolve_load_order,
    validate_plugin_id,
};
pub use permissions::{
    DefaultPermissionProvider, MAX_GROUP_INHERITANCE_DEPTH, MAX_GROUP_NAME_BYTES,
    MAX_PERMISSION_NODE_BYTES, MatchSpecificity, PermissionDecision, PermissionGroup,
    PermissionProvider, PermissionRule, PermissionService, PermissionSubject,
    validate_permission_node,
};
pub use scheduler::{
    DueTask, MAX_REPEATING_FIRES_PER_TICK, MAX_TASK_NAME_BYTES, MAX_TASKS_PER_PLUGIN,
    PluginScheduler, TaskId,
};
pub use storage::{
    InMemoryPluginStorage, MAX_PDC_TARGET_ID_BYTES, MAX_STORAGE_KEY_BYTES,
    MAX_STORAGE_NAMESPACE_BYTES, MAX_STORAGE_VALUE_JSON_BYTES, PdcTarget, ScopedPluginStorage,
    SqlPluginStorage,
};

/// Minimal crate metadata retained for workspace compatibility checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginMeta {
    /// Stable plugin identifier.
    pub id: String,
}

impl PluginMeta {
    /// Creates new plugin metadata.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self { id: id.into() }
    }

    /// Returns the target game version from the underlying world engine.
    #[must_use]
    pub fn target_game_version(&self) -> &'static str {
        valleyd_world::WorldInfo::default().target_version
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_meta_exposes_target_version() {
        let meta = PluginMeta::new("example-plugin");
        assert_eq!(meta.id, "example-plugin");
        assert_eq!(meta.target_game_version(), "1.6.15");
    }
}
