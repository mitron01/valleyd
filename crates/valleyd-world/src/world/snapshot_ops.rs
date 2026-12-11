//! Snapshot capture, restoration, and atomic state replacement for [`super::World`].

use std::collections::{BTreeMap, BTreeSet};

use sdv_protocol::schema::ProtocolSchema;
use tracing::info;

use crate::aoi::{AoiRouter, AoiRoutingMetrics};
use crate::clock::WorldClock;
use crate::day_sync::DaySyncCoordinator;
use crate::error::WorldError;
use crate::host::VirtualSystemHost;
use crate::location::LocationRegistry;
use crate::player::PlayerRegistry;
use crate::snapshot::{WORLD_SNAPSHOT_SCHEMA_VERSION, WorldMetadataSnapshot, WorldSnapshot};
use crate::types::{LocationDefinition, LocationId};
use crate::validation::DeltaValidationMetrics;

use super::{World, WorldCodecs, WorldConfig, verify_required_schema_types};

impl World {
    /// Restores an authoritative [`World`] from a validated [`WorldSnapshot`] using default
    /// `PROVISIONAL` Stardew Valley 1.6.15 codecs.
    ///
    /// Active sessions, lobbies, AOI buckets, and in-progress day barriers are never restored as
    /// live network connections; persisted [`crate::PlayerProfile`]s remain ready for player
    /// rejoin. Empty `auto_cleanup_when_empty` interior instances not referenced by any persisted
    /// player profile are pruned automatically on restore.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError`] on invalid config, incompatible schema, corrupted snapshot, or
    /// virtual-host ID/location collisions.
    pub fn restore_from_snapshot(
        config: WorldConfig,
        schema: ProtocolSchema,
        snapshot: &WorldSnapshot,
    ) -> Result<Self, WorldError> {
        Self::restore_from_snapshot_with_codecs(config, schema, WorldCodecs::new(), snapshot)
    }

    /// Restores an authoritative [`World`] from a validated [`WorldSnapshot`] with explicit
    /// [`WorldCodecs`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError`] on invalid config, schema mismatch, corrupted snapshot, or host
    /// isolation violation.
    pub fn restore_from_snapshot_with_codecs(
        mut config: WorldConfig,
        schema: ProtocolSchema,
        codecs: WorldCodecs,
        snapshot: &WorldSnapshot,
    ) -> Result<Self, WorldError> {
        config.validate_runtime_policies()?;
        snapshot.validate()?;
        schema
            .verify_protocol_version(&snapshot.meta.protocol_version)
            .map_err(|err| WorldError::SchemaMismatch(err.to_string()))?;

        if snapshot.meta.spawn_location == config.host.service_location {
            return Err(WorldError::ReservedHostLocation(
                snapshot.meta.spawn_location.clone(),
            ));
        }

        let host = VirtualSystemHost::new(config.host.clone())?;
        let clock =
            WorldClock::from_snapshot(snapshot.clock, snapshot.meta.unique_id_for_this_game)?;
        verify_required_schema_types(&schema, &clock, &codecs, host.farmer_id())?;
        let mut day_sync = DaySyncCoordinator::new(config.day_sync)?;
        day_sync.set_epoch(snapshot.meta.day_epoch);

        let mut registry = PlayerRegistry::new(config.slots.clone(), host.farmer_id())?;
        registry.restore_saved_profiles(&snapshot.players, snapshot.meta.next_slot_id)?;

        let mut locations = LocationRegistry::new(
            host.service_location().clone(),
            config.max_interior_instances,
        )?;
        locations.restore_from_snapshots(
            &snapshot.locations,
            snapshot.meta.next_location_generation,
            snapshot.meta.next_instance_seq,
        )?;

        let referenced_locs: BTreeSet<LocationId> = snapshot
            .players
            .iter()
            .filter(|p| {
                locations.get(&p.location).is_some_and(|loc| {
                    p.location_generation
                        .is_none_or(|loc_gen| loc_gen == loc.generation())
                })
            })
            .map(|p| p.location.clone())
            .collect();
        let pruned = locations.prune_unreferenced_auto_cleanup_instances(&referenced_locs);
        if !pruned.is_empty() {
            info!(
                pruned_count = pruned.len(),
                "pruned unreferenced empty auto_cleanup interior instances on snapshot restore"
            );
        }

        let persistent_defs: Vec<LocationDefinition> = locations
            .iter()
            .filter(|loc| !loc.is_instance())
            .map(|loc| loc.definition().clone())
            .collect();
        config.world_id = snapshot.meta.world_id.clone();
        config.server_name = snapshot.meta.world_name.clone();
        config.protocol_version = snapshot.meta.protocol_version.clone();
        config.spawn_location = snapshot.meta.spawn_location.clone();
        config.wallet = snapshot.wallet;
        config.clock = clock.config().clone();
        config.initial_locations = persistent_defs;
        config.validate()?;

        Ok(Self {
            config,
            schema,
            codecs,
            now_ms: snapshot.meta.sim_now_ms,
            host,
            clock,
            registry,
            locations,
            aoi: AoiRouter::new(),
            aoi_metrics: AoiRoutingMetrics::default(),
            known_locations_by_session: BTreeMap::new(),
            known_sessions_by_location: BTreeMap::new(),
            day_sync,
            next_day_is_raining: snapshot.clock.next_day_is_raining,
            validation_metrics: DeltaValidationMetrics::default(),
            state_revision: snapshot.meta.snapshot_seq,
            source_kind: snapshot.meta.source_kind,
            metadata_json: snapshot.meta.metadata_json.clone(),
        })
    }

    /// Atomically replaces this world's state from `snapshot` (leaves `self` untouched on error).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError`] if `snapshot` fails validation or compatibility checks.
    pub fn apply_snapshot(&mut self, snapshot: &WorldSnapshot) -> Result<(), WorldError> {
        let restored = Self::restore_from_snapshot_with_codecs(
            self.config.clone(),
            self.schema.clone(),
            self.codecs,
            snapshot,
        )?;
        *self = restored;
        Ok(())
    }

    /// Captures a deterministic, validated [`WorldSnapshot`] of all durable world state
    /// (clock, weather, wallet, persistent locations, active interior instances, and merged
    /// online + offline player profiles).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError`] if XML serialization or snapshot validation fails.
    pub fn capture_snapshot(&self) -> Result<WorldSnapshot, WorldError> {
        let locations = self.locations.to_snapshots()?;
        let players = self.registry.capture_profiles()?;
        let snapshot = WorldSnapshot {
            schema_version: WORLD_SNAPSHOT_SCHEMA_VERSION,
            meta: WorldMetadataSnapshot {
                world_id: self.config.world_id.clone(),
                world_name: self.config.server_name.clone(),
                protocol_version: self.config.protocol_version.clone(),
                unique_id_for_this_game: self.clock.unique_id_for_this_game(),
                spawn_location: self.config.spawn_location.clone(),
                sim_now_ms: self.now_ms,
                day_epoch: self.day_sync.current_epoch(),
                next_location_generation: self.locations.next_generation(),
                next_instance_seq: self.locations.next_instance_seq(),
                next_slot_id: self.registry.next_slot_id(),
                snapshot_seq: self.state_revision,
                source_kind: self.source_kind,
                metadata_json: self.metadata_json.clone(),
            },
            clock: self.clock.to_snapshot(self.next_day_is_raining),
            wallet: self.config.wallet,
            locations,
            players,
        };
        snapshot.validate_without_xml_reparse()?;
        Ok(snapshot)
    }
}
