//! Typed hierarchical command registry (`CommandRegistry`), argument parser, sender/permission
//! enforcement, and automatic `/help` generation (`FR-08.1`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use valleyd_world::{FarmerId, LocationId, SessionId, World};

use crate::error::PluginError;
use crate::permissions::{PermissionProvider, PermissionSubject, validate_permission_node};

/// Maximum nesting depth permitted in a [`CommandSpec`] subcommand tree.
pub const MAX_COMMAND_DEPTH: usize = 8;

/// Maximum UTF-8 byte length of a command or argument identifier.
pub const MAX_COMMAND_NAME_BYTES: usize = 48;

/// Origin of a command invocation (`Player`, `Console`, or `ControlApi`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CommandSender {
    /// Online Stardew Valley player executing a chat command.
    Player {
        /// Transport session identifier.
        session_id: SessionId,
        /// Verified `FarmerId`.
        farmer_id: FarmerId,
        /// Display name of the player.
        name: String,
        /// Player's current authoritative location.
        location: LocationId,
    },
    /// Interactive server stdin console.
    Console,
    /// Authenticated administrator invoking a command via `valleyd-api` (`M4.2`).
    ControlApi {
        /// Actor identity from RBAC token/session.
        actor: String,
    },
}

impl CommandSender {
    /// Maps this command sender to its [`PermissionSubject`].
    #[must_use]
    pub fn permission_subject(&self) -> PermissionSubject {
        match self {
            Self::Player { farmer_id, .. } => PermissionSubject::Farmer(*farmer_id),
            Self::Console => PermissionSubject::Console,
            Self::ControlApi { actor } => PermissionSubject::ControlApi {
                actor: actor.clone(),
            },
        }
    }

    /// Returns the coarse [`CommandSenderKind`] for sender restriction checks.
    #[must_use]
    pub const fn kind(&self) -> CommandSenderKind {
        match self {
            Self::Player { .. } => CommandSenderKind::Player,
            Self::Console => CommandSenderKind::Console,
            Self::ControlApi { .. } => CommandSenderKind::ControlApi,
        }
    }
}

/// Coarse category of [`CommandSender`] used in [`PluginError::CommandSenderNotAllowed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandSenderKind {
    /// Online player.
    Player,
    /// Server console.
    Console,
    /// Control API actor.
    ControlApi,
}

/// Policy restricting which sender kinds may execute a command node.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SenderRestriction {
    /// Any sender (`Player`, `Console`, or `ControlApi`).
    #[default]
    Any,
    /// Only an in-world [`CommandSender::Player`].
    PlayerOnly,
    /// Only [`CommandSender::Console`] or [`CommandSender::ControlApi`].
    ConsoleOrApiOnly,
}

impl SenderRestriction {
    /// Returns `true` if `kind` satisfies this restriction.
    #[must_use]
    pub const fn allows(self, kind: CommandSenderKind) -> bool {
        match self {
            Self::Any => true,
            Self::PlayerOnly => matches!(kind, CommandSenderKind::Player),
            Self::ConsoleOrApiOnly => {
                matches!(
                    kind,
                    CommandSenderKind::Console | CommandSenderKind::ControlApi
                )
            }
        }
    }
}

/// Typed argument parser specification (`FR-08.1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ArgType {
    /// Single whitespace-delimited or double-quoted UTF-8 token.
    String,
    /// Signed 64-bit integer with optional inclusive `[min, max]` bounds.
    Int {
        /// Optional inclusive minimum bound.
        min: Option<i64>,
        /// Optional inclusive maximum bound.
        max: Option<i64>,
    },
    /// Finite IEEE-754 64-bit float (`NaN`/`±Infinity` rejected) with optional inclusive bounds.
    Float {
        /// Optional inclusive minimum bound.
        min: Option<f64>,
        /// Optional inclusive maximum bound.
        max: Option<f64>,
    },
    /// Boolean (`true`/`false`/`yes`/`no`/`on`/`off`/`1`/`0`).
    Bool,
    /// Player name (case-insensitive) or `#<farmer_id>`, resolved via [`CommandLookupContext`].
    Player,
    /// Validated [`LocationId`] (checked against [`CommandLookupContext::locations`] when non-empty).
    Location,
    /// Consumes the remainder of the command line verbatim (only valid as the final argument).
    GreedyString,
}

/// Positional argument definition attached to a [`CommandSpec`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArgSpec {
    /// Unique argument name within this command node.
    pub name: String,
    /// Expected argument type and bounds.
    pub arg_type: ArgType,
    /// Whether the argument is mandatory (`true`) or optional (`false`).
    pub required: bool,
    /// Short help description for this argument.
    pub description: String,
}

impl ArgSpec {
    /// Creates a required [`ArgSpec`].
    #[must_use]
    pub fn required(name: impl Into<String>, arg_type: ArgType) -> Self {
        Self {
            name: name.into(),
            arg_type,
            required: true,
            description: String::new(),
        }
    }

    /// Creates an optional [`ArgSpec`].
    #[must_use]
    pub fn optional(name: impl Into<String>, arg_type: ArgType) -> Self {
        Self {
            name: name.into(),
            arg_type,
            required: false,
            description: String::new(),
        }
    }

    /// Attaches a human-readable description to this argument.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    fn format_usage(&self) -> String {
        let suffix = if matches!(self.arg_type, ArgType::GreedyString) {
            "..."
        } else {
            ""
        };
        if self.required {
            format!("<{}{suffix}>", self.name)
        } else {
            format!("[{}{suffix}]", self.name)
        }
    }
}

/// Parsed, typed, serializable argument value delivered in [`CommandInvocation`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ArgValue {
    /// Parsed [`ArgType::String`].
    String(String),
    /// Parsed [`ArgType::Int`].
    Int(i64),
    /// Parsed finite [`ArgType::Float`].
    Float(f64),
    /// Parsed [`ArgType::Bool`].
    Bool(bool),
    /// Parsed [`ArgType::Player`] reference.
    Player {
        /// Original raw token provided by the caller.
        raw: String,
        /// Resolved online `FarmerId`, if matched in [`CommandLookupContext`].
        farmer_id: Option<FarmerId>,
        /// Resolved online `SessionId`, if matched in [`CommandLookupContext`].
        session_id: Option<SessionId>,
    },
    /// Parsed validated [`ArgType::Location`].
    Location(LocationId),
    /// Parsed [`ArgType::GreedyString`].
    GreedyString(String),
}

/// Declarative command or subcommand tree node (`FR-08.1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandSpec {
    /// Canonical lowercase command name (without leading `/`).
    pub name: String,
    /// Optional lowercase aliases for this command or subcommand.
    pub aliases: Vec<String>,
    /// Human-readable description shown in `/help`.
    pub description: String,
    /// Optional permission node required to view and execute this command node.
    pub permission: Option<String>,
    /// Allowed [`CommandSenderKind`] policy.
    pub sender_restriction: SenderRestriction,
    /// Ordered positional arguments accepted by this node.
    pub args: Vec<ArgSpec>,
    /// Nested child subcommands.
    pub subcommands: Vec<CommandSpec>,
    /// When `true`, allows invoking this node directly with no subcommand even if [`Self::subcommands`]
    /// is non-empty (e.g. `/motd` alongside `/motd set <text...>`).
    pub allow_bare_invocation: bool,
}

impl CommandSpec {
    /// Creates a new [`CommandSpec`] with default [`SenderRestriction::Any`].
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            aliases: Vec::new(),
            description: String::new(),
            permission: None,
            sender_restriction: SenderRestriction::Any,
            args: Vec::new(),
            subcommands: Vec::new(),
            allow_bare_invocation: false,
        }
    }

    /// Adds a single alias to this command node.
    #[must_use]
    pub fn with_alias(mut self, alias: impl Into<String>) -> Self {
        self.aliases.push(alias.into());
        self
    }

    /// Appends multiple aliases to this command node.
    #[must_use]
    pub fn with_aliases<I, S>(mut self, aliases: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.aliases.extend(aliases.into_iter().map(Into::into));
        self
    }

    /// Sets the help description text.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    /// Sets the required concrete permission node, validating its syntax immediately.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::InvalidPermissionNode`] if `permission` is malformed.
    pub fn with_permission(mut self, permission: impl Into<String>) -> Result<Self, PluginError> {
        let permission = permission.into();
        validate_permission_node(&permission)?;
        self.permission = Some(permission);
        Ok(self)
    }

    /// Sets the [`SenderRestriction`] policy for this node.
    #[must_use]
    pub const fn with_sender_restriction(mut self, restriction: SenderRestriction) -> Self {
        self.sender_restriction = restriction;
        self
    }

    /// Appends a positional [`ArgSpec`] to this node.
    #[must_use]
    pub fn with_arg(mut self, arg: ArgSpec) -> Self {
        self.args.push(arg);
        self
    }

    /// Appends a nested child subcommand [`CommandSpec`].
    #[must_use]
    pub fn with_subcommand(mut self, subcommand: Self) -> Self {
        self.subcommands.push(subcommand);
        self
    }

    /// Permits invoking this command node directly without choosing a child subcommand.
    #[must_use]
    pub const fn with_allow_bare_invocation(mut self, allow: bool) -> Self {
        self.allow_bare_invocation = allow;
        self
    }

    /// Formats a canonical usage signature (e.g. `"/warp <location> [x] [y]"`).
    #[must_use]
    pub fn usage_line(&self, prefix: &str) -> String {
        let mut out = if prefix.is_empty() {
            format!("/{}", self.name)
        } else {
            format!("{prefix} {}", self.name)
        };
        if !self.subcommands.is_empty() {
            let names: Vec<&str> = self.subcommands.iter().map(|s| s.name.as_str()).collect();
            let (open, close) = if self.allow_bare_invocation || !self.args.is_empty() {
                (" [", ']')
            } else {
                (" <", '>')
            };
            out.push_str(open);
            out.push_str(&names.join("|"));
            out.push(close);
        }
        for arg in &self.args {
            out.push(' ');
            out.push_str(&arg.format_usage());
        }
        out
    }

    /// Validates this command node and all child subcommands recursively.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::CommandRegistration`] if names, aliases, permissions, argument
    /// ordering, or recursion depth violate invariants.
    pub fn validate(&self) -> Result<(), PluginError> {
        self.validate_depth(1)
    }

    fn validate_depth(&self, depth: usize) -> Result<(), PluginError> {
        if depth > MAX_COMMAND_DEPTH {
            return Err(PluginError::CommandRegistration {
                command: self.name.clone(),
                reason: format!("command tree depth exceeds limit {MAX_COMMAND_DEPTH}"),
            });
        }
        validate_command_token(&self.name, &self.name)?;
        if let Some(perm) = &self.permission {
            validate_permission_node(perm).map_err(|err| PluginError::CommandRegistration {
                command: self.name.clone(),
                reason: err.to_string(),
            })?;
        }
        let mut seen_aliases = BTreeSet::new();
        seen_aliases.insert(self.name.clone());
        for alias in &self.aliases {
            validate_command_token(&self.name, alias)?;
            if !seen_aliases.insert(alias.clone()) {
                return Err(PluginError::CommandRegistration {
                    command: self.name.clone(),
                    reason: format!("duplicate alias `{alias}`"),
                });
            }
        }
        validate_args(&self.name, &self.args)?;
        let mut seen_sub_tokens = BTreeSet::new();
        for sub in &self.subcommands {
            sub.validate_depth(depth + 1)?;
            for tok in std::iter::once(&sub.name).chain(sub.aliases.iter()) {
                if !seen_sub_tokens.insert(tok.clone()) {
                    return Err(PluginError::CommandRegistration {
                        command: self.name.clone(),
                        reason: format!("duplicate subcommand name/alias `{tok}`"),
                    });
                }
            }
        }
        Ok(())
    }
}

fn validate_command_token(owner: &str, token: &str) -> Result<(), PluginError> {
    if token.is_empty() || token.len() > MAX_COMMAND_NAME_BYTES {
        return Err(PluginError::CommandRegistration {
            command: owner.to_owned(),
            reason: format!("command name `{token}` must be 1..={MAX_COMMAND_NAME_BYTES} bytes"),
        });
    }
    if !token
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err(PluginError::CommandRegistration {
            command: owner.to_owned(),
            reason: format!(
                "command token `{token}` must contain only lowercase ASCII letters, digits, `_`, `-`"
            ),
        });
    }
    Ok(())
}

fn validate_args(command: &str, args: &[ArgSpec]) -> Result<(), PluginError> {
    let mut seen_optional = false;
    let mut seen_names = BTreeSet::new();
    let last_idx = args.len().saturating_sub(1);
    for (idx, arg) in args.iter().enumerate() {
        validate_command_token(command, &arg.name)?;
        if !seen_names.insert(arg.name.as_str()) {
            return Err(PluginError::CommandRegistration {
                command: command.to_owned(),
                reason: format!("duplicate argument `{}`", arg.name),
            });
        }
        if arg.required && seen_optional {
            return Err(PluginError::CommandRegistration {
                command: command.to_owned(),
                reason: format!(
                    "required argument `{}` cannot follow optional argument",
                    arg.name
                ),
            });
        }
        if !arg.required {
            seen_optional = true;
        }
        if matches!(arg.arg_type, ArgType::GreedyString) && idx != last_idx {
            return Err(PluginError::CommandRegistration {
                command: command.to_owned(),
                reason: format!(
                    "GreedyString argument `{}` must be the last argument",
                    arg.name
                ),
            });
        }
        if let ArgType::Float { min, max } = arg.arg_type
            && (min.is_some_and(|v| !v.is_finite()) || max.is_some_and(|v| !v.is_finite()))
        {
            return Err(PluginError::CommandRegistration {
                command: command.to_owned(),
                reason: format!("Float argument `{}` bounds must be finite", arg.name),
            });
        }
    }
    Ok(())
}

/// Lightweight online player descriptor used for resolving [`ArgType::Player`] arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnlinePlayerRef {
    /// Transport session ID.
    pub session_id: SessionId,
    /// Authoritative `FarmerId`.
    pub farmer_id: FarmerId,
    /// Display name.
    pub name: String,
    /// Current authoritative location.
    pub location: LocationId,
}

/// Read-only world lookup context used during typed command parsing (`Player` and `Location`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandLookupContext {
    /// Currently online players.
    pub players: Vec<OnlinePlayerRef>,
    /// Known valid locations (if empty, any syntactically valid [`LocationId`] is accepted).
    pub locations: BTreeSet<LocationId>,
}

impl CommandLookupContext {
    /// Builds a [`CommandLookupContext`] snapshot from an authoritative [`World`].
    #[must_use]
    pub fn from_world(world: &World) -> Self {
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
            .map(|loc| loc.definition().id.clone())
            .collect();
        Self { players, locations }
    }

    fn resolve_player(&self, raw: &str) -> (Option<FarmerId>, Option<SessionId>) {
        if let Some(id_str) = raw.strip_prefix('#')
            && let Ok(fid) = id_str.parse::<i64>()
        {
            let target = FarmerId(fid);
            if let Some(p) = self.players.iter().find(|p| p.farmer_id == target) {
                return (Some(p.farmer_id), Some(p.session_id));
            }
            return (Some(target), None);
        }
        let raw_lower = raw.to_lowercase();
        if let Some(p) = self
            .players
            .iter()
            .find(|p| p.name.to_lowercase() == raw_lower)
        {
            return (Some(p.farmer_id), Some(p.session_id));
        }
        (None, None)
    }
}

/// Resolved and validated command execution payload delivered to `Plugin::on_command`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandInvocation {
    /// Caller identity (`Player`, `Console`, or `ControlApi`).
    pub sender: CommandSender,
    /// Canonical root command name.
    pub root_command: String,
    /// Resolved canonical command path (e.g. `["home", "set"]`).
    pub path: Vec<String>,
    /// Original raw input line.
    pub raw_input: String,
    /// Parsed typed arguments keyed by [`ArgSpec::name`].
    pub args: BTreeMap<String, ArgValue>,
}

impl CommandInvocation {
    /// Returns the first subcommand name (i.e. `path[1]`), if any.
    #[must_use]
    pub fn subcommand(&self) -> Option<&str> {
        self.path.get(1).map(String::as_str)
    }

    /// Retrieves a raw [`ArgValue`] by argument name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&ArgValue> {
        self.args.get(name)
    }

    /// Retrieves a `String` or `GreedyString` argument slice by name.
    #[must_use]
    pub fn get_str(&self, name: &str) -> Option<&str> {
        match self.args.get(name) {
            Some(ArgValue::String(s) | ArgValue::GreedyString(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Retrieves an `Int` argument by name.
    #[must_use]
    pub fn get_i64(&self, name: &str) -> Option<i64> {
        match self.args.get(name) {
            Some(ArgValue::Int(v)) => Some(*v),
            _ => None,
        }
    }

    /// Retrieves a `Float` argument by name.
    #[must_use]
    pub fn get_f64(&self, name: &str) -> Option<f64> {
        match self.args.get(name) {
            Some(ArgValue::Float(v)) => Some(*v),
            _ => None,
        }
    }

    /// Retrieves a `Bool` argument by name.
    #[must_use]
    pub fn get_bool(&self, name: &str) -> Option<bool> {
        match self.args.get(name) {
            Some(ArgValue::Bool(v)) => Some(*v),
            _ => None,
        }
    }

    /// Retrieves a `Location` argument by name.
    #[must_use]
    pub fn get_location(&self, name: &str) -> Option<&LocationId> {
        match self.args.get(name) {
            Some(ArgValue::Location(loc)) => Some(loc),
            _ => None,
        }
    }

    /// Retrieves a `Player` argument tuple `(raw, farmer_id, session_id)` by name.
    #[must_use]
    pub fn get_player(&self, name: &str) -> Option<(&str, Option<FarmerId>, Option<SessionId>)> {
        match self.args.get(name) {
            Some(ArgValue::Player {
                raw,
                farmer_id,
                session_id,
            }) => Some((raw.as_str(), *farmer_id, *session_id)),
            _ => None,
        }
    }
}

/// Output lines returned by a command handler to the invoking sender.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandResponse {
    /// Ordered response messages sent back to the player/console/API caller.
    pub messages: Vec<String>,
}

impl CommandResponse {
    /// Creates an empty [`CommandResponse`].
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            messages: Vec::new(),
        }
    }

    /// Creates a single-line [`CommandResponse`].
    #[must_use]
    pub fn reply(message: impl Into<String>) -> Self {
        Self {
            messages: vec![message.into()],
        }
    }

    /// Creates a multi-line [`CommandResponse`].
    #[must_use]
    pub fn lines(messages: Vec<String>) -> Self {
        Self { messages }
    }
}

#[derive(Debug, Clone)]
struct RegisteredCommand {
    plugin_id: String,
    spec: CommandSpec,
}

/// Registry of plugin commands with typed argument parsing, alias dispatch, permission checks,
/// and permission-filtered `/help` rendering (`FR-08.1`).
#[derive(Debug, Clone, Default)]
pub struct CommandRegistry {
    commands: BTreeMap<String, RegisteredCommand>,
    aliases: BTreeMap<String, String>,
    by_plugin: BTreeMap<String, BTreeSet<String>>,
}

impl CommandRegistry {
    /// Creates an empty [`CommandRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a validated root [`CommandSpec`] owned by `plugin_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::CommandRegistration`] if `spec` is invalid, uses reserved name
    /// `"help"`, or collides with an existing command name or alias.
    pub fn register(&mut self, plugin_id: &str, spec: CommandSpec) -> Result<(), PluginError> {
        spec.validate()?;
        if spec.name == "help" || spec.aliases.iter().any(|a| a == "help") {
            return Err(PluginError::CommandRegistration {
                command: spec.name,
                reason: "command name `help` is reserved for the built-in help generator"
                    .to_owned(),
            });
        }
        for tok in std::iter::once(&spec.name).chain(spec.aliases.iter()) {
            if self.commands.contains_key(tok) || self.aliases.contains_key(tok) {
                let conflicting = tok.clone();
                return Err(PluginError::CommandRegistration {
                    command: spec.name,
                    reason: format!("command or alias `{conflicting}` is already registered"),
                });
            }
        }
        let root_name = spec.name.clone();
        for alias in &spec.aliases {
            self.aliases.insert(alias.clone(), root_name.clone());
        }
        self.commands.insert(
            root_name.clone(),
            RegisteredCommand {
                plugin_id: plugin_id.to_owned(),
                spec,
            },
        );
        self.by_plugin
            .entry(plugin_id.to_owned())
            .or_default()
            .insert(root_name);
        Ok(())
    }

    /// Unregisters a single root command (and its aliases) owned by `plugin_id`.
    pub fn unregister_command(&mut self, plugin_id: &str, root_name: &str) -> bool {
        let key = root_name.to_ascii_lowercase();
        let is_owner = self
            .commands
            .get(&key)
            .is_some_and(|entry| entry.plugin_id == plugin_id);
        if !is_owner {
            return false;
        }
        if let Some(entry) = self.commands.remove(&key) {
            for alias in &entry.spec.aliases {
                self.aliases.remove(alias);
            }
            if let Some(names) = self.by_plugin.get_mut(plugin_id) {
                names.remove(&key);
                if names.is_empty() {
                    self.by_plugin.remove(plugin_id);
                }
            }
            return true;
        }
        false
    }

    /// Unregisters all commands (and their aliases) owned by `plugin_id`.
    pub fn unregister_plugin(&mut self, plugin_id: &str) -> usize {
        let Some(names) = self.by_plugin.remove(plugin_id) else {
            return 0;
        };
        let mut removed = 0usize;
        for name in names {
            if let Some(entry) = self.commands.remove(&name) {
                for alias in &entry.spec.aliases {
                    self.aliases.remove(alias);
                }
                removed = removed.saturating_add(1);
            }
        }
        removed
    }

    /// Returns the number of registered root plugin commands (excluding built-in `/help`).
    #[must_use]
    pub fn command_count(&self) -> usize {
        self.commands.len()
    }

    /// Parses `raw_input`, resolves subcommand path, enforces sender restrictions and permissions,
    /// and validates all typed arguments.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::UnknownCommand`], [`PluginError::CommandSenderNotAllowed`],
    /// [`PluginError::CommandPermissionDenied`], or [`PluginError::CommandParse`].
    pub fn parse_and_resolve(
        &self,
        sender: CommandSender,
        raw_input: &str,
        perms: &dyn PermissionProvider,
        lookup: &CommandLookupContext,
    ) -> Result<(String, CommandInvocation), PluginError> {
        let trimmed = raw_input
            .trim()
            .strip_prefix('/')
            .unwrap_or(raw_input.trim());
        let (first_tok, rest) =
            split_next_token(trimmed).map_err(|reason| PluginError::CommandParse {
                command: String::new(),
                usage: "/help".to_owned(),
                reason,
            })?;
        let Some(root_tok) = first_tok else {
            return Err(PluginError::UnknownCommand {
                name: String::new(),
            });
        };
        let lookup_key = root_tok.to_ascii_lowercase();
        let canonical_root = self
            .aliases
            .get(&lookup_key)
            .map_or(lookup_key.as_str(), String::as_str);
        let Some(registered) = self.commands.get(canonical_root) else {
            return Err(PluginError::UnknownCommand { name: root_tok });
        };

        let mut current = &registered.spec;
        let mut path = vec![current.name.clone()];
        let mut cursor = rest;
        check_node_access(current, &path, &sender, perms)?;

        while !current.subcommands.is_empty() {
            let (peek_tok, after_peek) =
                split_next_token(cursor).map_err(|reason| PluginError::CommandParse {
                    command: path.join(" "),
                    usage: usage_line_for_sender(current, &format_prefix(&path), &sender, perms),
                    reason,
                })?;
            let Some(sub_tok) = peek_tok else {
                break;
            };
            let sub_lower = sub_tok.to_ascii_lowercase();
            let matched_sub = current
                .subcommands
                .iter()
                .find(|s| s.name == sub_lower || s.aliases.iter().any(|a| a == &sub_lower));
            let Some(next_node) = matched_sub else {
                break;
            };
            current = next_node;
            path.push(current.name.clone());
            cursor = after_peek;
            check_node_access(current, &path, &sender, perms)?;
        }

        let usage = usage_line_for_sender(current, &format_prefix(&path), &sender, perms);
        if !current.subcommands.is_empty()
            && current.args.is_empty()
            && !current.allow_bare_invocation
        {
            return Err(PluginError::CommandParse {
                command: path.join(" "),
                usage,
                reason: "missing subcommand".to_owned(),
            });
        }

        let args = parse_node_args(&path.join(" "), &usage, &current.args, cursor, lookup)?;
        Ok((
            registered.plugin_id.clone(),
            CommandInvocation {
                sender,
                root_command: registered.spec.name.clone(),
                path,
                raw_input: raw_input.to_owned(),
                args,
            },
        ))
    }

    /// Generates permission- and sender-filtered `/help` lines for `sender`.
    #[must_use]
    pub fn render_help(
        &self,
        sender: &CommandSender,
        perms: &dyn PermissionProvider,
        query: Option<&str>,
    ) -> Vec<String> {
        self.render_help_filtered(sender, perms, query, |_| true)
    }

    /// Generates permission-, sender-, and plugin-state-filtered `/help` lines for `sender`.
    #[must_use]
    pub fn render_help_filtered<F>(
        &self,
        sender: &CommandSender,
        perms: &dyn PermissionProvider,
        query: Option<&str>,
        mut is_plugin_active: F,
    ) -> Vec<String>
    where
        F: FnMut(&str) -> bool,
    {
        if let Some(q) = query.map(str::trim).filter(|s| !s.is_empty()) {
            let key = q.strip_prefix('/').unwrap_or(q).to_ascii_lowercase();
            let canonical = self.aliases.get(&key).map_or(key.as_str(), String::as_str);
            let Some(entry) = self.commands.get(canonical) else {
                return vec![format!("Unknown command `{q}`.")];
            };
            if !is_plugin_active(&entry.plugin_id)
                || !can_access_any_branch(&entry.spec, sender, perms)
            {
                return vec![format!("No help available for `{q}`.")];
            }
            return render_command_detail(&entry.spec, "", sender, perms);
        }

        let mut lines = vec!["Available commands:".to_owned()];
        lines.push("  /help [command] - Show available commands and usage".to_owned());
        for entry in self.commands.values() {
            if !is_plugin_active(&entry.plugin_id)
                || !can_access_any_branch(&entry.spec, sender, perms)
            {
                continue;
            }
            let usage = usage_line_for_sender(&entry.spec, "", sender, perms);
            let aliases = if entry.spec.aliases.is_empty() {
                String::new()
            } else {
                format!(" [aliases: {}]", entry.spec.aliases.join(", "))
            };
            let desc = if entry.spec.description.is_empty() {
                String::new()
            } else {
                format!(" - {}", entry.spec.description)
            };
            lines.push(format!("  {usage}{aliases}{desc}"));
        }
        lines
    }
}

fn format_prefix(path: &[String]) -> String {
    if path.len() <= 1 {
        return String::new();
    }
    format!("/{}", path[..path.len() - 1].join(" "))
}

fn check_node_access(
    node: &CommandSpec,
    path: &[String],
    sender: &CommandSender,
    perms: &dyn PermissionProvider,
) -> Result<(), PluginError> {
    if !node.sender_restriction.allows(sender.kind()) {
        return Err(PluginError::CommandSenderNotAllowed {
            command: path.join(" "),
            sender_kind: sender.kind(),
        });
    }
    if let Some(perm) = &node.permission
        && !perms.has_permission(&sender.permission_subject(), perm)
    {
        return Err(PluginError::CommandPermissionDenied {
            command: path.join(" "),
            permission: perm.clone(),
        });
    }
    Ok(())
}

fn node_self_accessible(
    node: &CommandSpec,
    sender: &CommandSender,
    perms: &dyn PermissionProvider,
) -> bool {
    if !node.sender_restriction.allows(sender.kind()) {
        return false;
    }
    if let Some(perm) = &node.permission
        && !perms.has_permission(&sender.permission_subject(), perm)
    {
        return false;
    }
    true
}

fn can_access_any_branch(
    node: &CommandSpec,
    sender: &CommandSender,
    perms: &dyn PermissionProvider,
) -> bool {
    if !node_self_accessible(node, sender, perms) {
        return false;
    }
    if node.subcommands.is_empty() || !node.args.is_empty() || node.allow_bare_invocation {
        return true;
    }
    node.subcommands
        .iter()
        .any(|sub| can_access_any_branch(sub, sender, perms))
}

fn usage_line_for_sender(
    node: &CommandSpec,
    prefix: &str,
    sender: &CommandSender,
    perms: &dyn PermissionProvider,
) -> String {
    let mut out = if prefix.is_empty() {
        format!("/{}", node.name)
    } else {
        format!("{prefix} {}", node.name)
    };
    if !node.subcommands.is_empty() {
        let visible_subs: Vec<&str> = node
            .subcommands
            .iter()
            .filter(|sub| can_access_any_branch(sub, sender, perms))
            .map(|sub| sub.name.as_str())
            .collect();
        if !visible_subs.is_empty() {
            let (open, close) = if node.allow_bare_invocation || !node.args.is_empty() {
                (" [", ']')
            } else {
                (" <", '>')
            };
            out.push_str(open);
            out.push_str(&visible_subs.join("|"));
            out.push(close);
        }
    }
    for arg in &node.args {
        out.push(' ');
        out.push_str(&arg.format_usage());
    }
    out
}

fn render_command_detail(
    node: &CommandSpec,
    prefix: &str,
    sender: &CommandSender,
    perms: &dyn PermissionProvider,
) -> Vec<String> {
    let mut lines = Vec::new();
    let usage = usage_line_for_sender(node, prefix, sender, perms);
    let desc = if node.description.is_empty() {
        String::new()
    } else {
        format!(" - {}", node.description)
    };
    lines.push(format!("{usage}{desc}"));
    if !node.aliases.is_empty() {
        lines.push(format!("  Aliases: {}", node.aliases.join(", ")));
    }
    let next_prefix = if prefix.is_empty() {
        format!("/{}", node.name)
    } else {
        format!("{prefix} {}", node.name)
    };
    for sub in &node.subcommands {
        if can_access_any_branch(sub, sender, perms) {
            for sub_line in render_command_detail(sub, &next_prefix, sender, perms) {
                lines.push(format!("  {sub_line}"));
            }
        }
    }
    lines
}

fn parse_node_args(
    command: &str,
    usage: &str,
    specs: &[ArgSpec],
    mut cursor: &str,
    lookup: &CommandLookupContext,
) -> Result<BTreeMap<String, ArgValue>, PluginError> {
    let mut parsed = BTreeMap::new();
    for spec in specs {
        let trimmed = cursor.trim_start();
        if trimmed.is_empty() {
            if spec.required {
                return Err(PluginError::CommandParse {
                    command: command.to_owned(),
                    usage: usage.to_owned(),
                    reason: format!("missing required argument `{}`", spec.name),
                });
            }
            break;
        }
        if matches!(spec.arg_type, ArgType::GreedyString) {
            parsed.insert(
                spec.name.clone(),
                ArgValue::GreedyString(trimmed.to_owned()),
            );
            cursor = "";
            break;
        }
        let (tok_opt, next_cursor) =
            split_next_token(trimmed).map_err(|reason| PluginError::CommandParse {
                command: command.to_owned(),
                usage: usage.to_owned(),
                reason,
            })?;
        let Some(token) = tok_opt else {
            break;
        };
        let value = parse_typed_token(command, usage, spec, &token, lookup)?;
        parsed.insert(spec.name.clone(), value);
        cursor = next_cursor;
    }

    if !cursor.trim().is_empty() {
        return Err(PluginError::CommandParse {
            command: command.to_owned(),
            usage: usage.to_owned(),
            reason: format!("unexpected trailing argument `{}`", cursor.trim()),
        });
    }
    Ok(parsed)
}

fn parse_typed_token(
    command: &str,
    usage: &str,
    spec: &ArgSpec,
    token: &str,
    lookup: &CommandLookupContext,
) -> Result<ArgValue, PluginError> {
    let parse_err = |reason: String| PluginError::CommandParse {
        command: command.to_owned(),
        usage: usage.to_owned(),
        reason,
    };
    match spec.arg_type {
        ArgType::String => Ok(ArgValue::String(token.to_owned())),
        ArgType::GreedyString => Ok(ArgValue::GreedyString(token.to_owned())),
        ArgType::Int { min, max } => {
            let val = token
                .parse::<i64>()
                .map_err(|_| parse_err(format!("argument `{}` expects integer", spec.name)))?;
            if min.is_some_and(|lo| val < lo) || max.is_some_and(|hi| val > hi) {
                return Err(parse_err(format!(
                    "argument `{}` value {val} out of allowed bounds",
                    spec.name
                )));
            }
            Ok(ArgValue::Int(val))
        }
        ArgType::Float { min, max } => {
            let val = token
                .parse::<f64>()
                .map_err(|_| parse_err(format!("argument `{}` expects float", spec.name)))?;
            if !val.is_finite() {
                return Err(parse_err(format!(
                    "argument `{}` must be a finite number",
                    spec.name
                )));
            }
            if min.is_some_and(|lo| val < lo) || max.is_some_and(|hi| val > hi) {
                return Err(parse_err(format!(
                    "argument `{}` value {val} out of allowed bounds",
                    spec.name
                )));
            }
            Ok(ArgValue::Float(val))
        }
        ArgType::Bool => match token.to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" | "1" => Ok(ArgValue::Bool(true)),
            "false" | "no" | "off" | "0" => Ok(ArgValue::Bool(false)),
            _ => Err(parse_err(format!(
                "argument `{}` expects boolean (true/false/yes/no/on/off/1/0)",
                spec.name
            ))),
        },
        ArgType::Player => {
            let (farmer_id, session_id) = lookup.resolve_player(token);
            Ok(ArgValue::Player {
                raw: token.to_owned(),
                farmer_id,
                session_id,
            })
        }
        ArgType::Location => {
            let loc_id = LocationId::new(token)
                .map_err(|err| parse_err(format!("invalid location `{token}`: {err}")))?;
            if !lookup.locations.is_empty() && !lookup.locations.contains(&loc_id) {
                return Err(parse_err(format!("unknown location `{token}`")));
            }
            Ok(ArgValue::Location(loc_id))
        }
    }
}

/// Extracts the canonical lowercased root command token and trimmed remaining argument slice from
/// `raw_input` using the exact same optional-`/` stripping and double-quote tokenization as
/// [`CommandRegistry::parse_and_resolve`].
///
/// Returns `Ok(None)` when `raw_input` is empty or contains only a leading `'/'`.
///
/// # Errors
///
/// Returns a parse error string if the root token has an unterminated double quote or escape
/// sequence.
pub fn split_command_head(raw_input: &str) -> Result<Option<(String, &str)>, String> {
    let trimmed = raw_input.trim();
    let without_slash = trimmed.strip_prefix('/').unwrap_or(trimmed);
    let (first_tok, rest) = split_next_token(without_slash)?;
    Ok(first_tok.map(|tok| (tok.to_ascii_lowercase(), rest.trim())))
}

/// Extracts one whitespace-delimited or double-quoted token from the front of `input`, returning
/// `(Option<token>, remaining_slice)`.
fn split_next_token(input: &str) -> Result<(Option<String>, &str), String> {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return Ok((None, ""));
    }
    if let Some(after_open) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = after_open.char_indices();
        while let Some((idx, ch)) = chars.next() {
            match ch {
                '\\' => {
                    let Some((_, escaped)) = chars.next() else {
                        return Err("unterminated escape sequence in quoted argument".to_owned());
                    };
                    out.push(escaped);
                }
                '"' => {
                    let rest_start = idx + 1;
                    let rest = &after_open[rest_start..];
                    if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
                        return Err(
                            "quoted argument must be followed by whitespace or end of input"
                                .to_owned(),
                        );
                    }
                    return Ok((Some(out), rest));
                }
                other => out.push(other),
            }
        }
        return Err("unterminated double-quoted argument".to_owned());
    }

    match trimmed.find(char::is_whitespace) {
        Some(end) => Ok((Some(trimmed[..end].to_owned()), &trimmed[end..])),
        None => Ok((Some(trimmed.to_owned()), "")),
    }
}
