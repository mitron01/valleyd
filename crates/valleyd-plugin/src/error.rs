//! Error types for the universal `valleyd` Plugin API (`crates/valleyd-plugin`).

use thiserror::Error;
use valleyd_world::StorageError;

use crate::commands::CommandSenderKind;
use crate::manifest::{PluginApiVersion, PluginState, SemVer};
use crate::scheduler::TaskId;

/// Unified error type returned by `valleyd-plugin` registries, storage, and lifecycle operations.
#[derive(Debug, Error)]
pub enum PluginError {
    /// Plugin manifest failed syntax or invariant validation.
    #[error("invalid plugin manifest for `{plugin_id}`: {reason}")]
    InvalidManifest {
        /// Plugin identifier from the manifest.
        plugin_id: String,
        /// Human-readable validation failure reason.
        reason: String,
    },

    /// Attempted to register two plugins with the same `plugin_id`.
    #[error("duplicate plugin identifier `{plugin_id}`")]
    DuplicatePlugin {
        /// Conflicting plugin identifier.
        plugin_id: String,
    },

    /// Referenced plugin identifier is not registered in [`crate::PluginManager`].
    #[error("unknown plugin `{plugin_id}`")]
    UnknownPlugin {
        /// Missing plugin identifier.
        plugin_id: String,
    },

    /// Plugin requires an incompatible host [`PluginApiVersion`].
    #[error("plugin `{plugin_id}` requires API v{required}, incompatible with host v{host}")]
    IncompatibleApiVersion {
        /// Plugin identifier.
        plugin_id: String,
        /// API version required by the plugin.
        required: PluginApiVersion,
        /// Host API version provided by the engine.
        host: PluginApiVersion,
    },

    /// Required dependency is not registered.
    #[error("plugin `{plugin_id}` is missing required dependency `{dependency}`")]
    MissingDependency {
        /// Dependent plugin identifier.
        plugin_id: String,
        /// Missing dependency identifier.
        dependency: String,
    },

    /// Dependency is present but older than the plugin's declared `min_version`.
    #[error("plugin `{plugin_id}` requires `{dependency}` >= {required}, found {actual}")]
    IncompatibleDependencyVersion {
        /// Dependent plugin identifier.
        plugin_id: String,
        /// Dependency identifier.
        dependency: String,
        /// Minimum required semantic version.
        required: SemVer,
        /// Actual registered semantic version.
        actual: SemVer,
    },

    /// Cyclic dependency detected during topological load-order resolution.
    #[error("plugin dependency cycle detected: {}", cycle.join(" -> "))]
    DependencyCycle {
        /// Ordered chain of plugin identifiers forming the cycle.
        cycle: Vec<String>,
    },

    /// Lifecycle state transition is not permitted from the plugin's current state.
    #[error("invalid plugin state transition for `{plugin_id}`: {from:?} -> {to:?}")]
    InvalidStateTransition {
        /// Target plugin identifier.
        plugin_id: String,
        /// Current plugin state.
        from: PluginState,
        /// Attempted target state.
        to: PluginState,
    },

    /// Permission node or rule string failed syntax or length validation.
    #[error("invalid permission node `{node}`: {reason}")]
    InvalidPermissionNode {
        /// Offending permission string.
        node: String,
        /// Validation failure explanation.
        reason: String,
    },

    /// Adding a parent group would introduce a cycle in permission inheritance.
    #[error("permission group inheritance cycle detected: {}", cycle.join(" -> "))]
    PermissionGroupCycle {
        /// Ordered group names forming the cycle.
        cycle: Vec<String>,
    },

    /// Referenced permission group does not exist.
    #[error("unknown permission group `{group}`")]
    UnknownPermissionGroup {
        /// Missing group name.
        group: String,
    },

    /// Command specification failed validation or collided with an existing command/alias.
    #[error("invalid command registration `{command}`: {reason}")]
    CommandRegistration {
        /// Root command name.
        command: String,
        /// Registration failure detail.
        reason: String,
    },

    /// Command invocation failed argument parsing or range validation.
    #[error("invalid arguments for `{command}`: {reason} (usage: {usage})")]
    CommandParse {
        /// Resolved command path.
        command: String,
        /// Generated usage signature for the command.
        usage: String,
        /// Detailed parsing failure reason.
        reason: String,
    },

    /// Sender lacks the permission node required to execute a command or subcommand.
    #[error("permission `{permission}` required for command `{command}`")]
    CommandPermissionDenied {
        /// Resolved command path.
        command: String,
        /// Missing permission node.
        permission: String,
    },

    /// Sender kind (`Player`, `Console`, or `ControlApi`) is disallowed for this command.
    #[error("sender kind {sender_kind:?} is not allowed to run `{command}`")]
    CommandSenderNotAllowed {
        /// Resolved command path.
        command: String,
        /// Disallowed sender kind.
        sender_kind: CommandSenderKind,
    },

    /// No registered command or alias matches `name`.
    #[error("unknown command `{name}`")]
    UnknownCommand {
        /// Unrecognized command token.
        name: String,
    },

    /// Invalid scheduler timing or per-plugin task limit reached.
    #[error("invalid schedule request: {reason}")]
    InvalidSchedule {
        /// Explanation of the scheduling violation.
        reason: String,
    },

    /// Referenced scheduled task ID does not exist.
    #[error("unknown scheduled task {task_id}")]
    UnknownTask {
        /// Missing task identifier.
        task_id: TaskId,
    },

    /// Plugin storage key, namespace, or PDC target failed validation.
    #[error("plugin storage validation error: {reason}")]
    StorageValidation {
        /// Validation failure explanation.
        reason: String,
    },

    /// Plugin storage payload or identifier exceeded safety size bounds.
    #[error("plugin storage {kind} size {len} exceeds limit {max}")]
    StorageLimitExceeded {
        /// Limited field label.
        kind: &'static str,
        /// Observed byte length.
        len: usize,
        /// Maximum permitted byte length.
        max: usize,
    },

    /// Underlying persistent `StorageBackend` (SQLite / PostgreSQL) operation failed.
    #[error("plugin storage backend error: {0}")]
    StorageBackend(String),

    /// Custom SMAPI channel subscription failed validation.
    #[error("invalid SMAPI channel registration: {reason}")]
    ChannelRegistration {
        /// Registration error explanation.
        reason: String,
    },

    /// SMAPI channel payload JSON/binary serialization or decoding failed.
    #[error("SMAPI channel payload error: {0}")]
    ChannelPayload(String),

    /// Plugin callback returned a domain failure (isolated from other plugins and world ticks).
    #[error("plugin `{plugin_id}` failed in `{hook}`: {message}")]
    PluginFailed {
        /// Failing plugin identifier.
        plugin_id: String,
        /// Hook name where failure occurred.
        hook: &'static str,
        /// Diagnostic failure message.
        message: String,
    },
}

impl From<StorageError> for PluginError {
    fn from(value: StorageError) -> Self {
        Self::StorageBackend(value.to_string())
    }
}
