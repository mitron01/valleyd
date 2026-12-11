//! Declarative plugin manifests, semantic versioning, API compatibility checks, deterministic
//! topological dependency ordering, lifecycle states, and per-plugin telemetry (`FR-08.1`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::PluginError;

/// Current host Plugin API version supported by `valleyd-plugin`.
pub const PLUGIN_API_VERSION: PluginApiVersion = PluginApiVersion::new(1, 0);

/// Maximum UTF-8 byte length of a valid `plugin_id`.
pub const MAX_PLUGIN_ID_BYTES: usize = 64;

/// Maximum UTF-8 byte length of display metadata strings (`name`, `description`, author entries).
pub const MAX_MANIFEST_TEXT_BYTES: usize = 256;

/// Major.Minor compatibility version for the `valleyd` Plugin API contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PluginApiVersion {
    /// Breaking API generation (must match host exactly).
    pub major: u16,
    /// Additive minor feature level (must be `<= host.minor`).
    pub minor: u16,
}

impl PluginApiVersion {
    /// Creates a new [`PluginApiVersion`].
    #[must_use]
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// Returns `true` if a plugin targeting `self` can safely run on `host`.
    #[must_use]
    pub const fn is_compatible_with(self, host: Self) -> bool {
        self.major == host.major && self.minor <= host.minor
    }
}

impl fmt::Display for PluginApiVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Lightweight deterministic `MAJOR.MINOR.PATCH` semantic version (WIT-friendly).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SemVer {
    /// Major version component.
    pub major: u32,
    /// Minor version component.
    pub minor: u32,
    /// Patch version component.
    pub patch: u32,
}

impl SemVer {
    /// Creates a new [`SemVer`].
    #[must_use]
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl FromStr for SemVer {
    type Err = PluginError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut parts = s.split('.');
        let parse_part = |raw: Option<&str>| -> Result<u32, PluginError> {
            let text = raw.ok_or_else(|| PluginError::InvalidManifest {
                plugin_id: String::new(),
                reason: format!("invalid SemVer `{s}` (expected MAJOR.MINOR.PATCH)"),
            })?;
            text.parse::<u32>()
                .map_err(|_| PluginError::InvalidManifest {
                    plugin_id: String::new(),
                    reason: format!("invalid numeric component `{text}` in SemVer `{s}`"),
                })
        };
        let major = parse_part(parts.next())?;
        let minor = parse_part(parts.next())?;
        let patch = parse_part(parts.next())?;
        if parts.next().is_some() {
            return Err(PluginError::InvalidManifest {
                plugin_id: String::new(),
                reason: format!("too many components in SemVer `{s}`"),
            });
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }
}

/// Declarative dependency entry inside [`PluginManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginDependency {
    /// Target dependency plugin identifier.
    pub plugin_id: String,
    /// Optional minimum required semantic version of the dependency.
    pub min_version: Option<SemVer>,
    /// When `true`, the plugin still loads if the dependency is absent; if present, load ordering
    /// and `min_version` are enforced.
    pub optional: bool,
}

impl PluginDependency {
    /// Declares a required dependency on `plugin_id`.
    #[must_use]
    pub fn required(plugin_id: impl Into<String>) -> Self {
        Self {
            plugin_id: plugin_id.into(),
            min_version: None,
            optional: false,
        }
    }

    /// Declares an optional dependency on `plugin_id`.
    #[must_use]
    pub fn optional(plugin_id: impl Into<String>) -> Self {
        Self {
            plugin_id: plugin_id.into(),
            min_version: None,
            optional: true,
        }
    }

    /// Constrains this dependency to at least `min_version`.
    #[must_use]
    pub const fn with_min_version(mut self, min_version: SemVer) -> Self {
        self.min_version = Some(min_version);
        self
    }
}

/// Declarative plugin manifest validated before loading (`FR-08.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    /// Unique lowercase plugin identifier (`[a-z0-9][a-z0-9._-]{0..63}`).
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Plugin semantic version.
    pub version: SemVer,
    /// Required host [`PluginApiVersion`].
    pub api_version: PluginApiVersion,
    /// Short human-readable plugin summary.
    pub description: String,
    /// Optional list of plugin authors.
    pub authors: Vec<String>,
    /// Required and optional plugin dependencies.
    pub dependencies: Vec<PluginDependency>,
}

impl PluginManifest {
    /// Creates a minimal valid [`PluginManifest`] targeting [`PLUGIN_API_VERSION`].
    #[must_use]
    pub fn new(id: impl Into<String>, version: SemVer) -> Self {
        let id = id.into();
        Self {
            name: id.clone(),
            id,
            version,
            api_version: PLUGIN_API_VERSION,
            description: String::new(),
            authors: Vec::new(),
            dependencies: Vec::new(),
        }
    }

    /// Sets the human-readable plugin display name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the required host [`PluginApiVersion`].
    #[must_use]
    pub const fn with_api_version(mut self, api_version: PluginApiVersion) -> Self {
        self.api_version = api_version;
        self
    }

    /// Sets the plugin description string.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    /// Sets the list of plugin authors.
    #[must_use]
    pub fn with_authors(mut self, authors: Vec<String>) -> Self {
        self.authors = authors;
        self
    }

    /// Appends a [`PluginDependency`] to this manifest.
    #[must_use]
    pub fn with_dependency(mut self, dependency: PluginDependency) -> Self {
        self.dependencies.push(dependency);
        self
    }

    /// Validates identifier syntax, text bounds, and dependency declarations.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::InvalidManifest`] if any invariant is violated.
    pub fn validate(&self) -> Result<(), PluginError> {
        validate_plugin_id(&self.id)?;
        validate_manifest_text(&self.id, "name", &self.name, false)?;
        validate_manifest_text(&self.id, "description", &self.description, true)?;
        for author in &self.authors {
            validate_manifest_text(&self.id, "authors", author, false)?;
        }

        let mut seen_deps = BTreeSet::new();
        for dep in &self.dependencies {
            validate_plugin_id(&dep.plugin_id).map_err(|_| PluginError::InvalidManifest {
                plugin_id: self.id.clone(),
                reason: format!("invalid dependency plugin_id `{}`", dep.plugin_id),
            })?;
            if dep.plugin_id == self.id {
                return Err(PluginError::InvalidManifest {
                    plugin_id: self.id.clone(),
                    reason: "plugin cannot depend on itself".to_owned(),
                });
            }
            if !seen_deps.insert(dep.plugin_id.as_str()) {
                return Err(PluginError::InvalidManifest {
                    plugin_id: self.id.clone(),
                    reason: format!("duplicate dependency `{}`", dep.plugin_id),
                });
            }
        }
        Ok(())
    }
}

/// Lifecycle state of a registered plugin managed by [`crate::PluginManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginState {
    /// Registered in the manager but `on_load` has not yet run.
    Registered,
    /// `on_load` succeeded; awaiting `on_enable`.
    Loaded,
    /// Active and receiving events, commands, tasks, and channel messages.
    Enabled,
    /// Cleanly disabled via `on_disable` with all runtime resources released.
    Disabled,
    /// Failed during `on_load` or `on_enable` and quarantined from active dispatch.
    Failed,
}

/// Cumulative per-plugin execution and error-isolation counters (`FR-08.1`, `FR-09.1`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginTelemetry {
    /// Total isolated errors across all plugin hooks (including `Monitor` violations).
    pub errors_total: u64,
    /// Errors encountered in `on_load`, `on_enable`, `on_reload`, or `on_disable`.
    pub lifecycle_errors: u64,
    /// Errors returned by `on_event` handlers.
    pub event_errors: u64,
    /// Rejected cancel/modify attempts by a `Monitor`-priority event listener.
    pub monitor_violations: u64,
    /// Errors returned by `on_command` handlers.
    pub command_errors: u64,
    /// Errors returned by `on_task` handlers.
    pub scheduler_errors: u64,
    /// Errors returned by `on_channel_message` handlers.
    pub channel_errors: u64,
    /// Total event dispatches delivered to this plugin.
    pub events_handled: u64,
    /// Total command executions dispatched to this plugin.
    pub commands_handled: u64,
    /// Total scheduled task firings dispatched to this plugin.
    pub tasks_executed: u64,
    /// Total SMAPI channel messages dispatched to this plugin.
    pub channel_messages_handled: u64,
    /// Most recent isolated error message recorded for diagnostics.
    pub last_error: Option<String>,
}

impl PluginTelemetry {
    pub(crate) fn record_lifecycle_error(&mut self, msg: String) {
        self.lifecycle_errors = self.lifecycle_errors.saturating_add(1);
        self.errors_total = self.errors_total.saturating_add(1);
        self.last_error = Some(msg);
    }

    pub(crate) fn record_event_error(&mut self, msg: String) {
        self.event_errors = self.event_errors.saturating_add(1);
        self.errors_total = self.errors_total.saturating_add(1);
        self.last_error = Some(msg);
    }

    pub(crate) fn record_monitor_violation(&mut self, msg: String) {
        self.monitor_violations = self.monitor_violations.saturating_add(1);
        self.errors_total = self.errors_total.saturating_add(1);
        self.last_error = Some(msg);
    }

    pub(crate) fn record_command_error(&mut self, msg: String) {
        self.command_errors = self.command_errors.saturating_add(1);
        self.errors_total = self.errors_total.saturating_add(1);
        self.last_error = Some(msg);
    }

    pub(crate) fn record_scheduler_error(&mut self, msg: String) {
        self.scheduler_errors = self.scheduler_errors.saturating_add(1);
        self.errors_total = self.errors_total.saturating_add(1);
        self.last_error = Some(msg);
    }

    pub(crate) fn record_channel_error(&mut self, msg: String) {
        self.channel_errors = self.channel_errors.saturating_add(1);
        self.errors_total = self.errors_total.saturating_add(1);
        self.last_error = Some(msg);
    }
}

/// Validates a canonical lowercase `plugin_id`.
///
/// # Errors
///
/// Returns [`PluginError::InvalidManifest`] if empty, oversized, or containing disallowed bytes.
pub fn validate_plugin_id(plugin_id: &str) -> Result<(), PluginError> {
    if plugin_id.is_empty() || plugin_id.len() > MAX_PLUGIN_ID_BYTES {
        return Err(PluginError::InvalidManifest {
            plugin_id: plugin_id.to_owned(),
            reason: format!("plugin_id must be 1..={MAX_PLUGIN_ID_BYTES} ASCII bytes"),
        });
    }
    let bytes = plugin_id.as_bytes();
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(PluginError::InvalidManifest {
            plugin_id: plugin_id.to_owned(),
            reason: "plugin_id must start with lowercase ASCII letter or digit".to_owned(),
        });
    }
    if !bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(PluginError::InvalidManifest {
            plugin_id: plugin_id.to_owned(),
            reason: "plugin_id may contain only lowercase ASCII letters, digits, `.`, `_`, `-`"
                .to_owned(),
        });
    }
    Ok(())
}

fn validate_manifest_text(
    plugin_id: &str,
    field: &str,
    value: &str,
    allow_empty: bool,
) -> Result<(), PluginError> {
    if !allow_empty && value.trim().is_empty() {
        return Err(PluginError::InvalidManifest {
            plugin_id: plugin_id.to_owned(),
            reason: format!("manifest field `{field}` must not be empty"),
        });
    }
    if value.len() > MAX_MANIFEST_TEXT_BYTES {
        return Err(PluginError::InvalidManifest {
            plugin_id: plugin_id.to_owned(),
            reason: format!(
                "manifest field `{field}` length {} exceeds limit {MAX_MANIFEST_TEXT_BYTES}",
                value.len()
            ),
        });
    }
    if value.chars().any(char::is_control) {
        return Err(PluginError::InvalidManifest {
            plugin_id: plugin_id.to_owned(),
            reason: format!("manifest field `{field}` must not contain control characters"),
        });
    }
    Ok(())
}

/// Resolves a deterministic topological load order for `manifests` against `host_api` using
/// Kahn's algorithm with lexicographic tie-breaking (`BTreeSet`).
///
/// # Errors
///
/// Returns [`PluginError::InvalidManifest`], [`PluginError::DuplicatePlugin`],
/// [`PluginError::IncompatibleApiVersion`], [`PluginError::MissingDependency`],
/// [`PluginError::IncompatibleDependencyVersion`], or [`PluginError::DependencyCycle`].
pub fn resolve_load_order(
    manifests: &[PluginManifest],
    host_api: PluginApiVersion,
) -> Result<Vec<String>, PluginError> {
    let mut by_id: BTreeMap<&str, &PluginManifest> = BTreeMap::new();
    for manifest in manifests {
        manifest.validate()?;
        if !manifest.api_version.is_compatible_with(host_api) {
            return Err(PluginError::IncompatibleApiVersion {
                plugin_id: manifest.id.clone(),
                required: manifest.api_version,
                host: host_api,
            });
        }
        if by_id.insert(manifest.id.as_str(), manifest).is_some() {
            return Err(PluginError::DuplicatePlugin {
                plugin_id: manifest.id.clone(),
            });
        }
    }

    let mut in_degree: BTreeMap<&str, usize> = by_id.keys().map(|&id| (id, 0usize)).collect();
    let mut dependents: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut deps_map: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for (&id, manifest) in &by_id {
        for dep in &manifest.dependencies {
            match by_id.get(dep.plugin_id.as_str()) {
                Some(target) => {
                    if let Some(min_ver) = dep.min_version
                        && target.version < min_ver
                    {
                        return Err(PluginError::IncompatibleDependencyVersion {
                            plugin_id: id.to_owned(),
                            dependency: dep.plugin_id.clone(),
                            required: min_ver,
                            actual: target.version,
                        });
                    }
                    dependents.entry(target.id.as_str()).or_default().insert(id);
                    deps_map.entry(id).or_default().push(target.id.as_str());
                    if let Some(deg) = in_degree.get_mut(id) {
                        *deg = deg.saturating_add(1);
                    }
                }
                None if !dep.optional => {
                    return Err(PluginError::MissingDependency {
                        plugin_id: id.to_owned(),
                        dependency: dep.plugin_id.clone(),
                    });
                }
                None => {}
            }
        }
    }

    let mut ready: BTreeSet<&str> = in_degree
        .iter()
        .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
        .collect();
    let mut ordered = Vec::with_capacity(by_id.len());

    while let Some(next_id) = ready.pop_first() {
        ordered.push(next_id.to_owned());
        if let Some(children) = dependents.get(next_id) {
            for &child in children {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(child);
                    }
                }
            }
        }
    }

    if ordered.len() != by_id.len() {
        let unresolved: BTreeSet<&str> = in_degree
            .into_iter()
            .filter_map(|(id, deg)| (deg > 0).then_some(id))
            .collect();
        let cycle = extract_dependency_cycle(&unresolved, &deps_map);
        return Err(PluginError::DependencyCycle { cycle });
    }

    Ok(ordered)
}

fn extract_dependency_cycle(
    unresolved: &BTreeSet<&str>,
    deps_map: &BTreeMap<&str, Vec<&str>>,
) -> Vec<String> {
    let Some(&start) = unresolved.first() else {
        return Vec::new();
    };
    let mut path: Vec<&str> = Vec::new();
    let mut index_by_node: BTreeMap<&str, usize> = BTreeMap::new();
    let mut current = start;

    loop {
        if let Some(&cycle_start) = index_by_node.get(current) {
            let mut cycle: Vec<String> = path[cycle_start..]
                .iter()
                .map(|s| (*s).to_owned())
                .collect();
            cycle.push(current.to_owned());
            return cycle;
        }
        index_by_node.insert(current, path.len());
        path.push(current);

        let next = deps_map
            .get(current)
            .and_then(|deps| deps.iter().copied().find(|d| unresolved.contains(d)));
        match next {
            Some(dep) => current = dep,
            None => return path.into_iter().map(str::to_owned).collect(),
        }
    }
}
