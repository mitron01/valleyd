//! Authoritative Sans-I/O world simulation engine and persistence layer for Stardew Valley 1.6.15
//! (`valleyd-world`).
//!
//! Provides the hidden [`VirtualSystemHost`], dynamic [`PlayerRegistry`] (`50–100+` concurrent
//! players without vanilla's 8-player cap), 45-second lobby timeout enforcement, configurable
//! deterministic [`WorldClock`] with auto-pause and `WorldDelta (12)` generation, bidirectional
//! [`AoiRouter`] + interior instancing, AFK-resilient [`DaySyncCoordinator`], incoming delta
//! validation/rollbacks, versioned [`WorldSnapshot`] capture/restore, dual-driver [`StorageBackend`]
//! (`PostgreSQL` + embedded `SQLite` on `sqlx`), non-blocking intraday autosave
//! ([`AutosaveScheduler`] + [`AutosaveWorker`]), hybrid world initialization (`world init` and
//! `world import` via [`StarterWorldGenerator`] / [`VanillaSaveImporter`]), and the unified
//! [`World`] simulation facade.
//!
//! ```
//! use sdv_protocol::mock_client::{MockClient, MockClientConfig};
//! use sdv_protocol::schema::ProtocolSchema;
//! use valleyd_world::{DEFAULT_TEN_MINUTE_TICK_MS, SessionId, World, WorldConfig};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut world = World::new(WorldConfig::default(), ProtocolSchema::synthetic_offline_1_6_15())?;
//! let mut client = MockClient::new(MockClientConfig::vanilla(101, "Иван"));
//!
//! let disc = world.build_discovery_response()?;
//! client.handle_discovery_response(&disc)?;
//! client.on_transport_connected(world.now_ms())?;
//!
//! let conn = world.on_session_connected(SessionId(1))?;
//! let reqs = client.handle_server_envelope(conn.envelopes_for(SessionId(1))[0])?;
//! for msg in &reqs {
//!     let out = world.handle_client_envelope(SessionId(1), msg)?;
//!     for env in out.envelopes_for(SessionId(1)) {
//!         client.handle_server_envelope(env)?;
//!     }
//! }
//! assert!(client.is_in_world());
//!
//! let tick_out = world.tick(DEFAULT_TEN_MINUTE_TICK_MS)?;
//! assert_eq!(world.clock().time_of_day(), 610);
//! assert_eq!(tick_out.envelopes_for(SessionId(1)).len(), 1);
//! # Ok(())
//! # }
//! ```

pub mod aoi;
pub mod autosave;
pub mod bootstrap;
pub mod clock;
pub mod day_sync;
pub mod error;
pub mod host;
pub mod location;
pub mod player;
pub mod snapshot;
pub mod storage;
pub mod types;
pub mod validation;
pub mod world;

pub use aoi::{AoiRouter, AoiRoutingMetrics};
pub use autosave::{
    AutosaveConfig, AutosaveMetrics, AutosaveScheduler, AutosaveTrigger, AutosaveWorker,
    DEFAULT_AUTOSAVE_INTERVAL_MS, MAX_AUTOSAVE_INTERVAL_MS, MIN_AUTOSAVE_INTERVAL_MS,
    SubmitOutcome,
};
pub use bootstrap::{
    BootstrapError, DEFAULT_FARM_NAME, DEFAULT_MAX_SAVE_BYTES, DEFAULT_MAX_SAVE_LOCATIONS,
    DEFAULT_MAX_SAVE_PLAYERS, DEFAULT_MAX_SAVE_TOTAL_ELEMENTS, DEFAULT_MAX_SAVE_XML_DEPTH,
    FarmType, FarmerIdRemap, ImportPlayersPolicy, MAX_FARM_NAME_BYTES, ProvisionalV16SaveImporter,
    ProvisionalV16StarterWorldGenerator, SaveImportLimits, SaveVersionPolicy, StarterLocationSpec,
    StarterWorldGenerator, StarterWorldPreset, VanillaSaveImporter,
    WORLD_PROVENANCE_SCHEMA_VERSION, WorldImportOptions, WorldImportOutcome, WorldImportReport,
    WorldInitOptions, WorldInitReport, WorldProvenanceMetadata, derive_unique_game_id,
    import_save_file_into_storage, import_save_file_into_storage_with,
    import_save_xml_into_storage, import_save_xml_into_storage_with, init_world_in_storage,
    init_world_in_storage_with, resolve_save_file_path,
};
pub use clock::{
    ClockPauseReason, ClockStepOutcome, DAYS_PER_SEASON, DEFAULT_TEN_MINUTE_TICK_MS, DayRollover,
    MAX_TEN_MINUTE_TICK_MS, MIN_TEN_MINUTE_TICK_MS, NET_WORLD_STATE_TYPE, PASS_OUT_TIME,
    START_OF_DAY_TIME, WorldClock, WorldClockConfig, WorldDate, format_time_of_day,
    is_valid_time_of_day,
};
pub use day_sync::{
    AfkBarrierAction, DEFAULT_DAY_SYNC_TIMEOUT_MS, DEFAULT_SLEEP_THRESHOLD_PERCENT, DaySyncConfig,
    DaySyncCoordinator, DaySyncMetrics, DaySyncPhase, DayTransitionCompletion,
    DayTransitionJoinPolicy, DayTransitionTrigger, MAX_DAY_SYNC_TIMEOUT_MS,
    MIN_DAY_SYNC_TIMEOUT_MS, required_sleep_count,
};
pub use error::WorldError;
pub use host::{
    DEFAULT_VIRTUAL_HOST_FARMER_ID, DEFAULT_VIRTUAL_HOST_LOCATION, DEFAULT_VIRTUAL_HOST_NAME,
    MAX_HOST_NAME_BYTES, TeamWalletConfig, VirtualHostConfig, VirtualSystemHost,
};
pub use location::{
    DEFAULT_MAX_INTERIOR_INSTANCES, GAME_LOCATION_TYPE, InstanceDestroyReason,
    InteriorInstanceSpec, LocationKind, LocationRegistry, LocationState,
    MAX_CONFIGURABLE_INTERIOR_INSTANCES,
};
pub use player::{
    DEFAULT_MAX_LOBBY_SESSIONS, DEFAULT_MAX_PLAYERS, DEFAULT_VIRTUAL_SLOT_LABEL,
    DEFAULT_VIRTUAL_SLOTS_PER_LOBBY, LobbyTimeoutPhase, MAX_CONFIGURABLE_PLAYERS,
    MAX_PLAYER_NAME_BYTES, MAX_VIRTUAL_SLOTS_PER_LOBBY, PlayerRecord, PlayerRegistry,
    SlotBindingPolicy, SlotConfig, normalize_farmer_name,
};
pub use snapshot::{
    DEFAULT_WORLD_ID, LocationSnapshot, MAX_PERSISTED_CHANGES_PER_DELTA,
    MAX_PERSISTED_FIELDS_PER_ENTITY, MAX_PERSISTED_NET_FIELD_DEPTH, MAX_PERSISTED_OPAQUE_BYTES,
    MAX_PERSISTED_STRING_BYTES, MAX_WORLD_ID_BYTES, MAX_WORLD_METADATA_JSON_BYTES,
    MAX_WORLD_NAME_BYTES, PersistedNetFieldChange, PersistedNetFieldValue, PersistedNetFieldsDelta,
    PlayerProfile, WORLD_SNAPSHOT_SCHEMA_VERSION, WorldClockSnapshot, WorldMetadataSnapshot,
    WorldSnapshot, WorldSourceKind, validate_world_id, validate_world_name,
};
pub use storage::{
    DEFAULT_POSTGRES_ACQUIRE_TIMEOUT_MS, DEFAULT_POSTGRES_MAX_CONNECTIONS,
    DEFAULT_POSTGRES_MIN_CONNECTIONS, DEFAULT_SQLITE_BUSY_TIMEOUT_MS,
    DEFAULT_SQLITE_MAX_CONNECTIONS, EntityPdcRow, PluginKvRow, PluginStorageMutation,
    PostgresConfig, PostgresStorage, SqliteConfig, SqliteStorage, SqliteTarget, StorageBackend,
    StorageConfig, StorageDriver, StorageError, StorageFuture, StoredWorldSummary,
    world_migrations,
};
pub use types::{FarmerId, LocationDefinition, LocationId, MAX_LOCATION_ID_BYTES, SessionId};
pub use validation::{
    DEFAULT_FARMER_HEALTH, DEFAULT_FARMER_MAX_HEALTH, DEFAULT_FARMER_MAX_ITEMS,
    DEFAULT_FARMER_MAX_STAMINA, DEFAULT_MAX_COORD_PX, DEFAULT_MAX_FARMER_HEALTH,
    DEFAULT_MAX_SINGLE_STEP_PX, DEFAULT_MAX_SPEED_PX_PER_SEC, DEFAULT_MIN_CLIENT_WARP_INTERVAL_MS,
    DEFAULT_MIN_COORD_PX, DEFAULT_POSITION_BURST_TOLERANCE_PX, DayTransitionStartRequest,
    DeltaDecision, DeltaPolicyHook, DeltaRejectReason, DeltaValidationConfig,
    DeltaValidationContext, DeltaValidationMetrics, FARMER_TEAM_TYPE, FARMER_TYPE,
    MAX_CONFIGURABLE_CLIENT_WARP_INTERVAL_MS, MAX_CONFIGURABLE_COORD_PX,
    MAX_CONFIGURABLE_SPEED_PX_PER_SEC, MAX_CONFIGURABLE_STEP_PX, NET_POSITION_TYPE,
    NoopDeltaPolicyHook, SmapiChannelDelivery, TILE_SIZE_PIXELS, WarpDecisionTarget,
};
pub use world::{
    DEFAULT_SERVER_NAME, DEFAULT_SPAWN_LOCATION, LocationPacketRejectReason, WarpRejectReason,
    World, WorldAction, WorldCodecs, WorldConfig, WorldEvent, WorldStepOutput,
};

/// Minimal crate metadata retained for workspace compatibility checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldInfo {
    /// Target Stardew Valley protocol version.
    pub target_version: &'static str,
}

impl Default for WorldInfo {
    fn default() -> Self {
        Self {
            target_version: sdv_protocol::TARGET_GAME_VERSION,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_world_targets_expected_game_version() {
        assert_eq!(WorldInfo::default().target_version, "1.6.15");
    }
}
