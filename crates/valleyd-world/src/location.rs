//! Authoritative location registry and interior location instancing (`FR-04.4`).
//!
//! Manages persistent world locations and dynamically instantiated copies of standard building
//! interiors (e.g. `FarmHouse#inst_1`, `FarmHouse#inst_2`) with fully independent clean-room
//! `<GameLocation>` snapshots, per-location `NetFields` state, monotonic ABA-safe generations,
//! and optional auto-cleanup when empty.

use std::collections::BTreeMap;

use sdv_protocol::handshake::LocationIntroduction;
use sdv_protocol::netcode::{
    NetFieldValue, NetFieldsDelta, NetRootDocument, XmlElement, XmlLimits, XmlNode,
};
use serde::{Deserialize, Serialize};

use crate::error::WorldError;
use crate::snapshot::{LocationSnapshot, persist_field_map, restore_field_map};
use crate::types::{FarmerId, LocationDefinition, LocationId};
use crate::validation::merge_field_value;

/// Canonical CLR type name of `GameLocation` inside `ProtocolSchema`.
pub const GAME_LOCATION_TYPE: &str = "StardewValley.GameLocation";

/// Default anti-DoS cap on simultaneously active dynamic interior instances.
pub const DEFAULT_MAX_INTERIOR_INSTANCES: usize = 10_000;

/// Hard upper bound for configurable interior instance limits.
pub const MAX_CONFIGURABLE_INTERIOR_INSTANCES: usize = 100_000;

/// Lifecycle classification of a registered world location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocationKind {
    /// Base persistent location registered at bootstrap or via [`crate::World::register_location`].
    Persistent,
    /// Dynamically instantiated independent copy of a base interior template.
    InteriorInstance {
        /// Base persistent interior template identifier (e.g. `"FarmHouse"`).
        template_id: LocationId,
        /// Auto-allocated sequence number if generated automatically (`#inst_<seq>`).
        instance_seq: Option<u64>,
        /// Optional owning farmer identifier (e.g. cabin/house owner).
        owner: Option<FarmerId>,
        /// If `true`, the world automatically destroys this instance once its last occupant leaves.
        auto_cleanup_when_empty: bool,
    },
}

/// Reason why a dynamic interior instance was destroyed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InstanceDestroyReason {
    /// Destroyed explicitly by admin/plugin/server code.
    Explicit,
    /// Destroyed automatically after the last occupant warped out or disconnected.
    AutoCleanupEmpty,
}

/// Request parameters for creating an independent interior instance (`FR-04.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteriorInstanceSpec {
    /// Base persistent indoor template (`!is_outdoors`, e.g. `"FarmHouse"` or `"Cabin"`).
    pub template_id: LocationId,
    /// Optional explicit instance identifier; when `None`, allocates `<template_id>#inst_<seq>`.
    pub custom_id: Option<LocationId>,
    /// Optional owning farmer identifier recorded on the instance.
    pub owner: Option<FarmerId>,
    /// When `true`, automatically destroys the instance once occupancy transitions `1 -> 0`.
    pub auto_cleanup_when_empty: bool,
}

impl InteriorInstanceSpec {
    /// Creates a default [`InteriorInstanceSpec`] for `template_id` (auto-numbered, public,
    /// manual cleanup).
    #[must_use]
    pub const fn new(template_id: LocationId) -> Self {
        Self {
            template_id,
            custom_id: None,
            owner: None,
            auto_cleanup_when_empty: false,
        }
    }

    /// Sets an explicit custom [`LocationId`] for the created instance.
    #[must_use]
    pub fn with_custom_id(mut self, custom_id: LocationId) -> Self {
        self.custom_id = Some(custom_id);
        self
    }

    /// Assigns an optional owning [`FarmerId`] to the interior instance.
    #[must_use]
    pub const fn with_owner(mut self, owner: FarmerId) -> Self {
        self.owner = Some(owner);
        self
    }

    /// Enables or disables automatic destruction when the last occupant leaves.
    #[must_use]
    pub const fn with_auto_cleanup_when_empty(mut self, enabled: bool) -> Self {
        self.auto_cleanup_when_empty = enabled;
        self
    }
}

/// Authoritative per-location state owned by [`LocationRegistry`].
#[derive(Debug, Clone, PartialEq)]
pub struct LocationState {
    definition: LocationDefinition,
    kind: LocationKind,
    generation: u64,
    root_snapshot: NetRootDocument,
    field_values: BTreeMap<usize, NetFieldValue>,
    revision: u64,
    message_count: u64,
}

impl LocationState {
    /// Returns the immutable [`LocationDefinition`] (`id`, `is_outdoors`, `is_structure`).
    #[must_use]
    pub const fn definition(&self) -> &LocationDefinition {
        &self.definition
    }

    /// Returns whether this location is persistent or a dynamic interior instance.
    #[must_use]
    pub const fn kind(&self) -> &LocationKind {
        &self.kind
    }

    /// Returns the monotonically increasing creation generation (prevents ABA snapshot staleness).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the independent clean-room `<GameLocation>` XML `NetRootDocument` snapshot.
    #[must_use]
    pub const fn root_snapshot(&self) -> &NetRootDocument {
        &self.root_snapshot
    }

    /// Returns the last applied [`NetFieldValue`] for schema field `field_index`, if any.
    #[must_use]
    pub fn field_value(&self, field_index: usize) -> Option<&NetFieldValue> {
        self.field_values.get(&field_index)
    }

    /// Returns all authoritative `NetFields` values applied to this location.
    #[must_use]
    pub const fn field_values(&self) -> &BTreeMap<usize, NetFieldValue> {
        &self.field_values
    }

    /// Returns the number of non-empty `LocationDelta (6)` mutations applied to this location.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the number of `LocationMessage (7)` events routed inside this location.
    #[must_use]
    pub const fn message_count(&self) -> u64 {
        self.message_count
    }

    /// Returns `true` if this location is a dynamic interior instance.
    #[must_use]
    pub const fn is_instance(&self) -> bool {
        matches!(self.kind, LocationKind::InteriorInstance { .. })
    }

    /// Returns the source template [`LocationId`] if this location is an interior instance.
    #[must_use]
    pub const fn template_id(&self) -> Option<&LocationId> {
        match &self.kind {
            LocationKind::Persistent => None,
            LocationKind::InteriorInstance { template_id, .. } => Some(template_id),
        }
    }

    /// Returns the owning [`FarmerId`] if this location is a privately owned interior instance.
    #[must_use]
    pub const fn owner(&self) -> Option<FarmerId> {
        match self.kind {
            LocationKind::Persistent => None,
            LocationKind::InteriorInstance { owner, .. } => owner,
        }
    }

    /// Returns `true` if this is a dynamic interior instance configured for empty auto-cleanup.
    #[must_use]
    pub const fn auto_cleanup_when_empty(&self) -> bool {
        matches!(
            self.kind,
            LocationKind::InteriorInstance {
                auto_cleanup_when_empty: true,
                ..
            }
        )
    }

    /// Builds a [`LocationIntroduction`] (`3`) snapshot from this location's independent state.
    ///
    /// Provisional (Stardew Valley 1.6.15): uses clean-room `<GameLocation>` `NetRootDocument`;
    /// full persisted XML serialization is completed in `M3.6` / `Gate L1`.
    #[must_use]
    pub fn to_location_introduction(&self) -> LocationIntroduction {
        LocationIntroduction {
            location_name: self.definition.id.as_str().to_owned(),
            is_structure: self.definition.is_structure,
            location_root: self.root_snapshot.clone(),
        }
    }

    pub(crate) fn apply_delta(&mut self, delta: &NetFieldsDelta) -> usize {
        if delta.is_empty() {
            return 0;
        }
        let mut applied = 0;
        for change in &delta.changes {
            merge_field_value(&mut self.field_values, change.index, &change.value);
            applied += 1;
        }
        self.revision = self.revision.saturating_add(1);
        applied
    }

    pub(crate) const fn record_message(&mut self) {
        self.message_count = self.message_count.saturating_add(1);
    }
}

/// Deterministic registry of persistent locations and dynamic interior instances.
#[derive(Debug, Clone)]
pub struct LocationRegistry {
    host_service_location: LocationId,
    max_interior_instances: usize,
    next_generation: u64,
    next_instance_seq: u64,
    active_instances: usize,
    locations: BTreeMap<LocationId, LocationState>,
}

impl LocationRegistry {
    /// Creates a new [`LocationRegistry`] enforcing isolation of `host_service_location` and
    /// `max_interior_instances`.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `max_interior_instances` is out of bounds.
    pub fn new(
        host_service_location: LocationId,
        max_interior_instances: usize,
    ) -> Result<Self, WorldError> {
        if max_interior_instances == 0
            || max_interior_instances > MAX_CONFIGURABLE_INTERIOR_INSTANCES
        {
            return Err(WorldError::InvalidConfig {
                field: "max_interior_instances",
                reason: format!(
                    "must be within 1..={MAX_CONFIGURABLE_INTERIOR_INSTANCES} (got {max_interior_instances})"
                ),
            });
        }
        Ok(Self {
            host_service_location,
            max_interior_instances,
            next_generation: 1,
            next_instance_seq: 1,
            active_instances: 0,
            locations: BTreeMap::new(),
        })
    }

    /// Looks up a registered location or interior instance by [`LocationId`].
    #[must_use]
    pub fn get(&self, id: &LocationId) -> Option<&LocationState> {
        self.locations.get(id)
    }

    /// Returns `true` if `id` is currently registered.
    #[must_use]
    pub fn contains(&self, id: &LocationId) -> bool {
        self.locations.contains_key(id)
    }

    /// Returns the total count of registered locations (persistent + active interior instances).
    #[must_use]
    pub fn total_location_count(&self) -> usize {
        self.locations.len()
    }

    /// Returns the number of currently active dynamic interior instances.
    #[must_use]
    pub const fn instance_count(&self) -> usize {
        self.active_instances
    }

    /// Returns the configured maximum active interior instance limit.
    #[must_use]
    pub const fn max_interior_instances(&self) -> usize {
        self.max_interior_instances
    }

    /// Returns all active interior instance IDs cloned from `template_id` in deterministic order.
    #[must_use]
    pub fn instances_of(&self, template_id: &LocationId) -> Vec<LocationId> {
        self.locations
            .iter()
            .filter(|(_, state)| state.template_id() == Some(template_id))
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Iterates over all registered locations in deterministic [`LocationId`] order.
    pub fn iter(&self) -> impl Iterator<Item = &LocationState> {
        self.locations.values()
    }

    pub(crate) fn get_mut(&mut self, id: &LocationId) -> Option<&mut LocationState> {
        self.locations.get_mut(id)
    }

    pub(crate) fn register_persistent(
        &mut self,
        definition: LocationDefinition,
        snapshot: Option<NetRootDocument>,
    ) -> Result<u64, WorldError> {
        definition.validate()?;
        if definition.id == self.host_service_location {
            return Err(WorldError::ReservedHostLocation(definition.id));
        }
        if self.locations.contains_key(&definition.id) {
            return Err(WorldError::LocationAlreadyExists(definition.id));
        }

        let generation = self.allocate_generation();
        let root_snapshot =
            snapshot.unwrap_or_else(|| definition.to_synthetic_introduction().location_root);
        let id = definition.id.clone();
        self.locations.insert(
            id,
            LocationState {
                definition,
                kind: LocationKind::Persistent,
                generation,
                root_snapshot,
                field_values: BTreeMap::new(),
                revision: 0,
                message_count: 0,
            },
        );
        Ok(generation)
    }

    pub(crate) fn create_interior_instance(
        &mut self,
        spec: InteriorInstanceSpec,
    ) -> Result<(LocationId, u64), WorldError> {
        if self.active_instances >= self.max_interior_instances {
            return Err(WorldError::InstanceLimitReached {
                active: self.active_instances,
                max: self.max_interior_instances,
            });
        }
        if spec.template_id == self.host_service_location {
            return Err(WorldError::ReservedHostLocation(spec.template_id));
        }

        let Some(template) = self.locations.get(&spec.template_id) else {
            return Err(WorldError::UnknownLocation(spec.template_id));
        };
        if !matches!(template.kind, LocationKind::Persistent) {
            return Err(WorldError::LocationNotInstantiable {
                location_id: spec.template_id,
                reason: "cannot create a nested instance from an existing interior instance"
                    .to_owned(),
            });
        }
        if !template.definition.is_instantiable_interior() {
            return Err(WorldError::LocationNotInstantiable {
                location_id: spec.template_id,
                reason: "template must be an indoor location (is_outdoors = false)".to_owned(),
            });
        }

        let template_snapshot = template.root_snapshot.clone();
        let (instance_id, instance_seq) = match spec.custom_id {
            Some(custom) => {
                if custom == self.host_service_location {
                    return Err(WorldError::ReservedHostLocation(custom));
                }
                if self.locations.contains_key(&custom) {
                    return Err(WorldError::LocationAlreadyExists(custom));
                }
                (custom, None)
            }
            None => {
                let (id, seq) = self.allocate_instance_id(&spec.template_id)?;
                (id, Some(seq))
            }
        };

        let root_snapshot = clone_instance_snapshot(
            &template_snapshot,
            &instance_id,
            &spec.template_id,
            spec.owner,
        );
        let generation = self.allocate_generation();
        let state = LocationState {
            definition: LocationDefinition::structure(instance_id.clone()),
            kind: LocationKind::InteriorInstance {
                template_id: spec.template_id,
                instance_seq,
                owner: spec.owner,
                auto_cleanup_when_empty: spec.auto_cleanup_when_empty,
            },
            generation,
            root_snapshot,
            field_values: BTreeMap::new(),
            revision: 0,
            message_count: 0,
        };
        self.locations.insert(instance_id.clone(), state);
        self.active_instances += 1;
        Ok((instance_id, generation))
    }

    pub(crate) fn destroy_interior_instance(
        &mut self,
        location_id: &LocationId,
    ) -> Result<LocationId, WorldError> {
        let Some(existing) = self.locations.get(location_id) else {
            return Err(WorldError::UnknownLocation(location_id.clone()));
        };
        let template_id = match &existing.kind {
            LocationKind::Persistent => {
                return Err(WorldError::CannotDestroyPersistentLocation(
                    location_id.clone(),
                ));
            }
            LocationKind::InteriorInstance { template_id, .. } => template_id.clone(),
        };
        let _ = self.locations.remove(location_id);
        self.active_instances = self.active_instances.saturating_sub(1);
        Ok(template_id)
    }

    pub(crate) const fn next_generation(&self) -> u64 {
        self.next_generation
    }

    pub(crate) const fn next_instance_seq(&self) -> u64 {
        self.next_instance_seq
    }

    pub(crate) fn to_snapshots(&self) -> Result<Vec<LocationSnapshot>, WorldError> {
        let mut out = Vec::with_capacity(self.locations.len());
        for state in self.locations.values() {
            let root_xml = state.root_snapshot.to_xml_string(XmlLimits::default())?;
            let field_values = persist_field_map(&state.field_values)?;
            out.push(LocationSnapshot {
                definition: state.definition.clone(),
                kind: state.kind.clone(),
                generation: state.generation,
                revision: state.revision,
                message_count: state.message_count,
                root_xml,
                root_clock_tick: state.root_snapshot.clock_tick,
                field_values,
            });
        }
        Ok(out)
    }

    pub(crate) fn prune_unreferenced_auto_cleanup_instances(
        &mut self,
        referenced_locations: &std::collections::BTreeSet<LocationId>,
    ) -> Vec<LocationId> {
        let to_remove: Vec<LocationId> = self
            .locations
            .iter()
            .filter_map(|(id, state)| {
                if state.auto_cleanup_when_empty() && !referenced_locations.contains(id) {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();
        for id in &to_remove {
            let _ = self.locations.remove(id);
            self.active_instances = self.active_instances.saturating_sub(1);
        }
        to_remove
    }

    pub(crate) fn restore_from_snapshots(
        &mut self,
        snapshots: &[LocationSnapshot],
        next_generation: u64,
        next_instance_seq: u64,
    ) -> Result<(), WorldError> {
        let mut restored = BTreeMap::new();
        let mut active_instances = 0usize;
        let mut max_generation = 0u64;
        let mut max_instance_seq = 0u64;

        for snap in snapshots {
            snap.definition.validate()?;
            if snap.definition.id == self.host_service_location {
                return Err(WorldError::ReservedHostLocation(snap.definition.id.clone()));
            }
            if let LocationKind::InteriorInstance {
                template_id,
                instance_seq,
                ..
            } = &snap.kind
            {
                if *template_id == self.host_service_location {
                    return Err(WorldError::ReservedHostLocation(template_id.clone()));
                }
                active_instances += 1;
                if let Some(seq) = instance_seq {
                    max_instance_seq = max_instance_seq.max(*seq);
                }
            }
            if active_instances > self.max_interior_instances {
                return Err(WorldError::InstanceLimitReached {
                    active: active_instances,
                    max: self.max_interior_instances,
                });
            }
            let root_snapshot = snap.to_net_root_document()?;
            let field_values = restore_field_map(&snap.field_values)?;
            max_generation = max_generation.max(snap.generation);
            let id = snap.definition.id.clone();
            if restored
                .insert(
                    id.clone(),
                    LocationState {
                        definition: snap.definition.clone(),
                        kind: snap.kind.clone(),
                        generation: snap.generation,
                        root_snapshot,
                        field_values,
                        revision: snap.revision,
                        message_count: snap.message_count,
                    },
                )
                .is_some()
            {
                return Err(WorldError::LocationAlreadyExists(id));
            }
        }

        self.locations = restored;
        self.active_instances = active_instances;
        self.next_generation = next_generation.max(max_generation.saturating_add(1)).max(1);
        self.next_instance_seq = next_instance_seq
            .max(max_instance_seq.saturating_add(1))
            .max(1);
        Ok(())
    }

    fn allocate_generation(&mut self) -> u64 {
        let generation = self.next_generation;
        self.next_generation = self.next_generation.saturating_add(1);
        generation
    }

    fn allocate_instance_id(
        &mut self,
        template_id: &LocationId,
    ) -> Result<(LocationId, u64), WorldError> {
        let max_attempts = self.locations.len().saturating_add(2);
        for _ in 0..max_attempts {
            let seq = self.next_instance_seq;
            self.next_instance_seq = self.next_instance_seq.saturating_add(1);
            let candidate = LocationId::new(format!("{}#inst_{seq}", template_id.as_str()))?;
            if candidate == self.host_service_location || self.locations.contains_key(&candidate) {
                continue;
            }
            return Ok((candidate, seq));
        }
        Err(WorldError::InstanceLimitReached {
            active: self.active_instances,
            max: self.max_interior_instances,
        })
    }
}

fn clone_instance_snapshot(
    template_snapshot: &NetRootDocument,
    instance_id: &LocationId,
    template_id: &LocationId,
    owner: Option<FarmerId>,
) -> NetRootDocument {
    let mut cloned = template_snapshot.clone();
    set_or_replace_text_child(&mut cloned.root, "name", instance_id.as_str());
    if cloned.root.child("uniqueName").is_some() {
        set_or_replace_text_child(&mut cloned.root, "uniqueName", instance_id.as_str());
    }
    set_or_replace_text_child(&mut cloned.root, "isOutdoors", "false");
    set_or_replace_text_child(&mut cloned.root, "isStructure", "true");
    set_or_replace_text_child(&mut cloned.root, "valleydTemplate", template_id.as_str());
    if let Some(owner_id) = owner {
        set_or_replace_text_child(
            &mut cloned.root,
            "valleydOwnerFarmerId",
            &owner_id.0.to_string(),
        );
    }
    cloned
}

fn set_or_replace_text_child(parent: &mut XmlElement, tag: &str, value: &str) {
    let mut updated = false;
    parent.children.retain_mut(|node| {
        if let XmlNode::Element(elem) = node
            && elem.name == tag
        {
            if !updated {
                elem.children.clear();
                elem.children.push(XmlNode::Text(value.to_owned()));
                updated = true;
                return true;
            }
            return false;
        }
        true
    });
    if !updated {
        parent
            .children
            .push(XmlNode::Element(XmlElement::new(tag).with_text(value)));
    }
}
