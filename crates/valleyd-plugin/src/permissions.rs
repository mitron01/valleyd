//! Hierarchical permission system with wildcards, explicit negations, acyclic group inheritance,
//! and swappable [`PermissionProvider`] support (`FR-08.1`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use valleyd_world::FarmerId;

use crate::error::PluginError;

/// Maximum UTF-8 byte length of a permission node or rule string.
pub const MAX_PERMISSION_NODE_BYTES: usize = 128;

/// Maximum UTF-8 byte length of a permission group identifier.
pub const MAX_GROUP_NAME_BYTES: usize = 64;

/// Maximum BFS inheritance depth traversed while resolving group permissions.
pub const MAX_GROUP_INHERITANCE_DEPTH: usize = 32;

/// Tri-state outcome of evaluating a permission node for a subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionDecision {
    /// Permission is explicitly granted.
    Allow,
    /// Permission is explicitly denied (overrides equal-specificity allows).
    Deny,
    /// No matching rule exists (defaults to denied for [`PermissionProvider::has_permission`]).
    Unset,
}

/// Entity whose permissions are evaluated (`Player`, `Account`, `Console`, or `ControlApi`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PermissionSubject {
    /// Connected or offline Stardew Valley farmer.
    Farmer(FarmerId),
    /// Authenticated account identifier (prepared for `M5.4` `AuthProvider`).
    Account(String),
    /// Interactive server console (superuser by default in [`DefaultPermissionProvider`]).
    Console,
    /// Authenticated administrator actor from `valleyd-api` (`M4.2`).
    ControlApi {
        /// Stable actor identifier (username or token subject).
        actor: String,
    },
}

/// Single parsed allow or deny permission rule (e.g. `valleyd.admin.*` or `-valleyd.admin.kick`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct PermissionRule {
    /// `true` for grant (`node`), `false` for explicit negation (`-node`).
    pub allow: bool,
    /// Validated lowercase permission pattern (`*`, `prefix.*`, or exact dotted node).
    pub pattern: String,
}

#[derive(Deserialize)]
struct RawPermissionRule {
    allow: bool,
    pattern: String,
}

impl<'de> Deserialize<'de> for PermissionRule {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = RawPermissionRule::deserialize(deserializer)?;
        validate_permission_pattern(&raw.pattern, true).map_err(serde::de::Error::custom)?;
        Ok(Self {
            allow: raw.allow,
            pattern: raw.pattern,
        })
    }
}

impl PermissionRule {
    /// Parses and validates a permission rule string (optional leading `-` for negation).
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::InvalidPermissionNode`] on empty, uppercase, malformed, or
    /// oversized patterns.
    pub fn parse(raw: &str) -> Result<Self, PluginError> {
        let (allow, pattern) = match raw.strip_prefix('-') {
            Some(rest) => (false, rest),
            None => (true, raw),
        };
        validate_permission_pattern(pattern, true)?;
        Ok(Self {
            allow,
            pattern: pattern.to_owned(),
        })
    }

    /// Evaluates whether this rule matches concrete permission `node`, returning its match
    /// specificity if matched (`Exact` > longer wildcard prefix > `*`).
    #[must_use]
    pub fn match_specificity(&self, node: &str) -> Option<MatchSpecificity> {
        if self.pattern == "*" {
            return Some(MatchSpecificity::Wildcard(0));
        }
        if let Some(prefix) = self.pattern.strip_suffix(".*") {
            if let Some(rest) = node.strip_prefix(prefix)
                && rest.starts_with('.')
                && rest.len() > 1
            {
                let fixed_segments = prefix.split('.').count();
                return Some(MatchSpecificity::Wildcard(fixed_segments));
            }
            return None;
        }
        if self.pattern == node {
            return Some(MatchSpecificity::Exact);
        }
        None
    }
}

/// Specificity rank for matching permission rules (`Wildcard(0)` < `Wildcard(n)` < `Exact`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MatchSpecificity {
    /// Prefix wildcard (`*` = `0`, `a.*` = `1`, `a.b.*` = `2`, ...).
    Wildcard(usize),
    /// Exact non-wildcard permission node match.
    Exact,
}

/// Validates a concrete permission node (without negation or wildcard `*`).
///
/// # Errors
///
/// Returns [`PluginError::InvalidPermissionNode`] if syntax or length constraints fail.
pub fn validate_permission_node(node: &str) -> Result<(), PluginError> {
    validate_permission_pattern(node, false)
}

fn validate_permission_pattern(pattern: &str, allow_wildcard: bool) -> Result<(), PluginError> {
    if pattern.is_empty() || pattern.len() > MAX_PERMISSION_NODE_BYTES {
        return Err(PluginError::InvalidPermissionNode {
            node: pattern.to_owned(),
            reason: format!("node length must be 1..={MAX_PERMISSION_NODE_BYTES} ASCII bytes"),
        });
    }
    if pattern == "*" {
        return if allow_wildcard {
            Ok(())
        } else {
            Err(PluginError::InvalidPermissionNode {
                node: pattern.to_owned(),
                reason: "wildcard `*` is not permitted for a concrete permission node".to_owned(),
            })
        };
    }

    let segments: Vec<&str> = pattern.split('.').collect();
    let last_idx = segments.len().saturating_sub(1);
    for (idx, segment) in segments.iter().enumerate() {
        if segment.is_empty() {
            return Err(PluginError::InvalidPermissionNode {
                node: pattern.to_owned(),
                reason: "empty segment in permission node".to_owned(),
            });
        }
        if *segment == "*" {
            if !allow_wildcard || idx != last_idx {
                return Err(PluginError::InvalidPermissionNode {
                    node: pattern.to_owned(),
                    reason: "wildcard `*` is only allowed as the entire node or trailing `.*`"
                        .to_owned(),
                });
            }
            continue;
        }
        if !segment
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
        {
            return Err(PluginError::InvalidPermissionNode {
                node: pattern.to_owned(),
                reason: format!(
                    "segment `{segment}` must contain only lowercase ASCII letters, digits, `_`, `-`"
                ),
            });
        }
    }
    Ok(())
}

fn validate_group_name(name: &str) -> Result<(), PluginError> {
    if name.is_empty() || name.len() > MAX_GROUP_NAME_BYTES {
        return Err(PluginError::InvalidPermissionNode {
            node: name.to_owned(),
            reason: format!("group name length must be 1..={MAX_GROUP_NAME_BYTES} ASCII bytes"),
        });
    }
    if !name
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err(PluginError::InvalidPermissionNode {
            node: name.to_owned(),
            reason: "group name must contain only lowercase ASCII letters, digits, `_`, `-`"
                .to_owned(),
        });
    }
    Ok(())
}

/// Swappable permission backend trait (`FR-08.1`), allowing external plugins to replace the
/// built-in [`DefaultPermissionProvider`].
pub trait PermissionProvider: Send + Sync {
    /// Stable provider identifier for diagnostics and Control API reporting.
    fn provider_id(&self) -> &str;

    /// Evaluates a concrete permission `node` for `subject`.
    fn evaluate(&self, subject: &PermissionSubject, node: &str) -> PermissionDecision;

    /// Convenience boolean check returning `true` iff [`Self::evaluate`] yields
    /// [`PermissionDecision::Allow`].
    fn has_permission(&self, subject: &PermissionSubject, node: &str) -> bool {
        matches!(self.evaluate(subject, node), PermissionDecision::Allow)
    }

    /// Returns the deterministic list of direct groups assigned to `subject`.
    fn subject_groups(&self, subject: &PermissionSubject) -> Vec<String>;
}

/// Persisted permission group definition stored inside [`DefaultPermissionProvider`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionGroup {
    /// Parent group names inherited by this group.
    pub parents: BTreeSet<String>,
    /// Allow/deny rules assigned directly to this group.
    pub rules: BTreeSet<PermissionRule>,
}

/// Built-in deterministic hierarchical [`PermissionProvider`] with wildcard matching, explicit
/// negation, and acyclic group inheritance.
///
/// Resolution precedence:
/// 1. Highest rule specificity (`Exact` > `a.b.*` > `a.*` > `*`).
/// 2. Smallest inheritance distance (`direct subject = 0` < `direct group = 1` < `parent = 2`).
/// 3. Explicit negation (`Deny`) beats `Allow` on ties.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DefaultPermissionProvider {
    groups: BTreeMap<String, PermissionGroup>,
    subject_groups: BTreeMap<PermissionSubject, BTreeSet<String>>,
    subject_rules: BTreeMap<PermissionSubject, BTreeSet<PermissionRule>>,
    console_superuser: bool,
    control_api_default_allow: bool,
}

#[derive(Deserialize)]
struct RawDefaultPermissionProvider {
    groups: BTreeMap<String, PermissionGroup>,
    subject_groups: BTreeMap<PermissionSubject, BTreeSet<String>>,
    subject_rules: BTreeMap<PermissionSubject, BTreeSet<PermissionRule>>,
    console_superuser: bool,
    control_api_default_allow: bool,
}

impl<'de> Deserialize<'de> for DefaultPermissionProvider {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = RawDefaultPermissionProvider::deserialize(deserializer)?;
        let provider = Self {
            groups: raw.groups,
            subject_groups: raw.subject_groups,
            subject_rules: raw.subject_rules,
            console_superuser: raw.console_superuser,
            control_api_default_allow: raw.control_api_default_allow,
        };
        provider.validate().map_err(serde::de::Error::custom)?;
        Ok(provider)
    }
}

impl Default for DefaultPermissionProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultPermissionProvider {
    /// Creates an empty [`DefaultPermissionProvider`] where [`PermissionSubject::Console`] is a
    /// superuser and [`PermissionSubject::ControlApi`] defaults to explicit grant checking.
    #[must_use]
    pub fn new() -> Self {
        Self {
            groups: BTreeMap::new(),
            subject_groups: BTreeMap::new(),
            subject_rules: BTreeMap::new(),
            console_superuser: true,
            control_api_default_allow: false,
        }
    }

    /// Configures whether [`PermissionSubject::Console`] implicitly passes all permission checks.
    pub const fn set_console_superuser(&mut self, enabled: bool) {
        self.console_superuser = enabled;
    }

    /// Configures whether [`PermissionSubject::ControlApi`] implicitly passes unmatched nodes.
    pub const fn set_control_api_default_allow(&mut self, enabled: bool) {
        self.control_api_default_allow = enabled;
    }

    /// Creates a permission group if it does not already exist.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::InvalidPermissionNode`] if `name` is invalid.
    pub fn create_group(&mut self, name: &str) -> Result<(), PluginError> {
        validate_group_name(name)?;
        self.groups.entry(name.to_owned()).or_default();
        Ok(())
    }

    /// Deletes a permission group and detaches it from all child groups and subjects.
    pub fn delete_group(&mut self, name: &str) -> bool {
        let removed = self.groups.remove(name).is_some();
        if removed {
            for group in self.groups.values_mut() {
                group.parents.remove(name);
            }
            for assigned in self.subject_groups.values_mut() {
                assigned.remove(name);
            }
        }
        removed
    }

    /// Declares that `group` inherits permissions from `parent`, rejecting any inheritance cycle.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::UnknownPermissionGroup`] or [`PluginError::PermissionGroupCycle`].
    pub fn add_group_parent(&mut self, group: &str, parent: &str) -> Result<(), PluginError> {
        if !self.groups.contains_key(group) {
            return Err(PluginError::UnknownPermissionGroup {
                group: group.to_owned(),
            });
        }
        if !self.groups.contains_key(parent) {
            return Err(PluginError::UnknownPermissionGroup {
                group: parent.to_owned(),
            });
        }
        if group == parent {
            return Err(PluginError::PermissionGroupCycle {
                cycle: vec![group.to_owned(), parent.to_owned()],
            });
        }
        if let Some(mut path) = self.find_ancestor_path(parent, group) {
            path.insert(0, group.to_owned());
            return Err(PluginError::PermissionGroupCycle { cycle: path });
        }
        if let Some(entry) = self.groups.get_mut(group) {
            entry.parents.insert(parent.to_owned());
        }
        Ok(())
    }

    /// Removes `parent` from `group`'s parent list.
    pub fn remove_group_parent(&mut self, group: &str, parent: &str) -> bool {
        self.groups
            .get_mut(group)
            .is_some_and(|g| g.parents.remove(parent))
    }

    /// Adds a parsed allow or deny rule (e.g. `"valleyd.mod.*"` or `"-valleyd.mod.ban"`) to `group`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::UnknownPermissionGroup`] or [`PluginError::InvalidPermissionNode`].
    pub fn set_group_rule(&mut self, group: &str, rule_expr: &str) -> Result<(), PluginError> {
        let rule = PermissionRule::parse(rule_expr)?;
        let Some(entry) = self.groups.get_mut(group) else {
            return Err(PluginError::UnknownPermissionGroup {
                group: group.to_owned(),
            });
        };
        // Replace any opposite-polarity rule for the exact same pattern within the same group.
        entry
            .rules
            .retain(|existing| existing.pattern != rule.pattern);
        entry.rules.insert(rule);
        Ok(())
    }

    /// Removes a rule matching `rule_expr` from `group`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::UnknownPermissionGroup`] or [`PluginError::InvalidPermissionNode`].
    pub fn revoke_group_rule(&mut self, group: &str, rule_expr: &str) -> Result<bool, PluginError> {
        let rule = PermissionRule::parse(rule_expr)?;
        let Some(entry) = self.groups.get_mut(group) else {
            return Err(PluginError::UnknownPermissionGroup {
                group: group.to_owned(),
            });
        };
        Ok(entry.rules.remove(&rule))
    }

    /// Assigns `subject` to `group`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::UnknownPermissionGroup`] if `group` does not exist.
    pub fn assign_subject_group(
        &mut self,
        subject: &PermissionSubject,
        group: &str,
    ) -> Result<(), PluginError> {
        if !self.groups.contains_key(group) {
            return Err(PluginError::UnknownPermissionGroup {
                group: group.to_owned(),
            });
        }
        self.subject_groups
            .entry(subject.clone())
            .or_default()
            .insert(group.to_owned());
        Ok(())
    }

    /// Detaches `subject` from `group`.
    pub fn remove_subject_group(&mut self, subject: &PermissionSubject, group: &str) -> bool {
        self.subject_groups
            .get_mut(subject)
            .is_some_and(|groups| groups.remove(group))
    }

    /// Sets a direct allow or deny rule on `subject`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::InvalidPermissionNode`] if `rule_expr` is invalid.
    pub fn set_subject_rule(
        &mut self,
        subject: &PermissionSubject,
        rule_expr: &str,
    ) -> Result<(), PluginError> {
        let rule = PermissionRule::parse(rule_expr)?;
        let entry = self.subject_rules.entry(subject.clone()).or_default();
        entry.retain(|existing| existing.pattern != rule.pattern);
        entry.insert(rule);
        Ok(())
    }

    /// Revokes a direct rule from `subject`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::InvalidPermissionNode`] if `rule_expr` is invalid.
    pub fn revoke_subject_rule(
        &mut self,
        subject: &PermissionSubject,
        rule_expr: &str,
    ) -> Result<bool, PluginError> {
        let rule = PermissionRule::parse(rule_expr)?;
        Ok(self
            .subject_rules
            .get_mut(subject)
            .is_some_and(|rules| rules.remove(&rule)))
    }

    /// Validates all group names, parent references, acyclicity, rule syntax, and absence of
    /// conflicting allow/deny duplicates for the same pattern.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::InvalidPermissionNode`], [`PluginError::UnknownPermissionGroup`],
    /// or [`PluginError::PermissionGroupCycle`].
    pub fn validate(&self) -> Result<(), PluginError> {
        for (name, group) in &self.groups {
            validate_group_name(name)?;
            validate_rule_set(&group.rules)?;
            for parent in &group.parents {
                if !self.groups.contains_key(parent) {
                    return Err(PluginError::UnknownPermissionGroup {
                        group: parent.clone(),
                    });
                }
                if parent == name {
                    return Err(PluginError::PermissionGroupCycle {
                        cycle: vec![name.clone(), parent.clone()],
                    });
                }
                if let Some(mut path) = self.find_ancestor_path(parent, name) {
                    path.insert(0, name.clone());
                    return Err(PluginError::PermissionGroupCycle { cycle: path });
                }
            }
        }
        for groups in self.subject_groups.values() {
            for group_name in groups {
                if !self.groups.contains_key(group_name) {
                    return Err(PluginError::UnknownPermissionGroup {
                        group: group_name.clone(),
                    });
                }
            }
        }
        for rules in self.subject_rules.values() {
            validate_rule_set(rules)?;
        }
        Ok(())
    }

    fn find_ancestor_path(&self, start: &str, target: &str) -> Option<Vec<String>> {
        let mut queue: VecDeque<(&str, Vec<String>)> = VecDeque::new();
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        queue.push_back((start, vec![start.to_owned()]));
        visited.insert(start);

        while let Some((curr, path)) = queue.pop_front() {
            if let Some(group) = self.groups.get(curr) {
                for parent in &group.parents {
                    let mut next_path = path.clone();
                    next_path.push(parent.clone());
                    if parent == target {
                        return Some(next_path);
                    }
                    if visited.insert(parent.as_str()) {
                        queue.push_back((parent.as_str(), next_path));
                    }
                }
            }
        }
        None
    }

    fn best_match_for_subject(
        &self,
        subject: &PermissionSubject,
        node: &str,
    ) -> PermissionDecision {
        let mut best: Option<(MatchSpecificity, usize, bool)> = None;

        if let Some(rules) = self.subject_rules.get(subject) {
            consider_rules(rules, node, 0, &mut best);
        }

        if let Some(direct_groups) = self.subject_groups.get(subject) {
            let mut queue: VecDeque<(&str, usize)> = VecDeque::new();
            let mut visited: BTreeSet<&str> = BTreeSet::new();
            for group_name in direct_groups {
                if visited.insert(group_name.as_str()) {
                    queue.push_back((group_name.as_str(), 1));
                }
            }
            while let Some((group_name, dist)) = queue.pop_front() {
                if dist > MAX_GROUP_INHERITANCE_DEPTH {
                    continue;
                }
                if let Some(group) = self.groups.get(group_name) {
                    consider_rules(&group.rules, node, dist, &mut best);
                    for parent in &group.parents {
                        if visited.insert(parent.as_str()) {
                            queue.push_back((parent.as_str(), dist.saturating_add(1)));
                        }
                    }
                }
            }
        }

        match best {
            Some((_, _, true)) => PermissionDecision::Allow,
            Some((_, _, false)) => PermissionDecision::Deny,
            None => PermissionDecision::Unset,
        }
    }
}

fn validate_rule_set(rules: &BTreeSet<PermissionRule>) -> Result<(), PluginError> {
    let mut seen_patterns = BTreeSet::new();
    for rule in rules {
        validate_permission_pattern(&rule.pattern, true)?;
        if !seen_patterns.insert(rule.pattern.as_str()) {
            return Err(PluginError::InvalidPermissionNode {
                node: rule.pattern.clone(),
                reason: "conflicting duplicate allow/deny rules for identical pattern".to_owned(),
            });
        }
    }
    Ok(())
}

fn consider_rules(
    rules: &BTreeSet<PermissionRule>,
    node: &str,
    distance: usize,
    best: &mut Option<(MatchSpecificity, usize, bool)>,
) {
    for rule in rules {
        let Some(spec) = rule.match_specificity(node) else {
            continue;
        };
        let replace = match *best {
            None => true,
            Some((best_spec, best_dist, best_allow)) => {
                if spec != best_spec {
                    spec > best_spec
                } else if distance != best_dist {
                    distance < best_dist
                } else {
                    // Explicit deny wins ties at identical specificity and distance.
                    !rule.allow && best_allow
                }
            }
        };
        if replace {
            *best = Some((spec, distance, rule.allow));
        }
    }
}

impl PermissionProvider for DefaultPermissionProvider {
    fn provider_id(&self) -> &'static str {
        "valleyd.default"
    }

    fn evaluate(&self, subject: &PermissionSubject, node: &str) -> PermissionDecision {
        if validate_permission_node(node).is_err() {
            return PermissionDecision::Deny;
        }
        let decision = self.best_match_for_subject(subject, node);
        if decision != PermissionDecision::Unset {
            return decision;
        }
        match subject {
            PermissionSubject::Console if self.console_superuser => PermissionDecision::Allow,
            PermissionSubject::ControlApi { .. } if self.control_api_default_allow => {
                PermissionDecision::Allow
            }
            _ => PermissionDecision::Unset,
        }
    }

    fn subject_groups(&self, subject: &PermissionSubject) -> Vec<String> {
        self.subject_groups
            .get(subject)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default()
    }
}

enum ActivePermissionProvider {
    Default(DefaultPermissionProvider),
    Custom(Box<dyn PermissionProvider>),
}

/// Host permission service owning either the built-in [`DefaultPermissionProvider`] or a
/// plugin-supplied custom [`PermissionProvider`].
pub struct PermissionService {
    active: ActivePermissionProvider,
}

impl Default for PermissionService {
    fn default() -> Self {
        Self::new()
    }
}

impl PermissionService {
    /// Creates a [`PermissionService`] backed by [`DefaultPermissionProvider`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            active: ActivePermissionProvider::Default(DefaultPermissionProvider::new()),
        }
    }

    /// Returns a read-only reference to the active [`PermissionProvider`].
    #[must_use]
    pub fn provider(&self) -> &dyn PermissionProvider {
        match &self.active {
            ActivePermissionProvider::Default(p) => p,
            ActivePermissionProvider::Custom(p) => p.as_ref(),
        }
    }

    /// Returns a read-only reference to [`DefaultPermissionProvider`] if it is currently active.
    #[must_use]
    pub const fn default_provider(&self) -> Option<&DefaultPermissionProvider> {
        match &self.active {
            ActivePermissionProvider::Default(p) => Some(p),
            ActivePermissionProvider::Custom(_) => None,
        }
    }

    /// Returns a mutable reference to [`DefaultPermissionProvider`] if it is currently active.
    pub const fn default_provider_mut(&mut self) -> Option<&mut DefaultPermissionProvider> {
        match &mut self.active {
            ActivePermissionProvider::Default(p) => Some(p),
            ActivePermissionProvider::Custom(_) => None,
        }
    }

    /// Replaces the active permission backend with an external plugin [`PermissionProvider`].
    pub fn set_provider(&mut self, provider: Box<dyn PermissionProvider>) {
        self.active = ActivePermissionProvider::Custom(provider);
    }

    /// Resets the active permission backend back to a fresh [`DefaultPermissionProvider`].
    pub fn reset_default_provider(&mut self) {
        self.active = ActivePermissionProvider::Default(DefaultPermissionProvider::new());
    }

    /// Evaluates `node` for `subject` using the active [`PermissionProvider`].
    #[must_use]
    pub fn evaluate(&self, subject: &PermissionSubject, node: &str) -> PermissionDecision {
        self.provider().evaluate(subject, node)
    }

    /// Returns `true` if `subject` is granted `node` by the active [`PermissionProvider`].
    #[must_use]
    pub fn has_permission(&self, subject: &PermissionSubject, node: &str) -> bool {
        self.provider().has_permission(subject, node)
    }

    /// Lists direct permission groups assigned to `subject`.
    #[must_use]
    pub fn subject_groups(&self, subject: &PermissionSubject) -> Vec<String> {
        self.provider().subject_groups(subject)
    }
}
