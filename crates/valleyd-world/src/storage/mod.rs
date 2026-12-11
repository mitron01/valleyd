//! Dual-driver asynchronous `StorageBackend` on `sqlx` (`PostgreSQL` + embedded `SQLite`)
//! with unified versioned SQL migrations (`FR-07.1`).

mod codec;
mod plugin_sql;
mod postgres;
mod sqlite;

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sqlx::SqlSafeStr;
use sqlx::migrate::{Migration, MigrationType, Migrator};
use thiserror::Error;

use crate::clock::WorldDate;
use crate::snapshot::WorldSnapshot;

pub use postgres::{
    DEFAULT_POSTGRES_ACQUIRE_TIMEOUT_MS, DEFAULT_POSTGRES_MAX_CONNECTIONS,
    DEFAULT_POSTGRES_MIN_CONNECTIONS, PostgresConfig, PostgresStorage,
};
pub use sqlite::{
    DEFAULT_SQLITE_BUSY_TIMEOUT_MS, DEFAULT_SQLITE_MAX_CONNECTIONS, SqliteConfig, SqliteStorage,
    SqliteTarget,
};

/// Embedded versioned SQL migration `0001_initial_world_storage.sql` shared identically by
/// `SqliteStorage` and `PostgresStorage`.
const MIGRATION_0001_SQL: &str = include_str!("../../migrations/0001_initial_world_storage.sql");

/// Boxed `Send` future returned by dyn-compatible [`StorageBackend`] methods.
pub type StorageFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors returned by [`StorageBackend`] drivers, migrations, and the background autosave worker.
#[derive(Debug, Error)]
pub enum StorageError {
    /// Invalid storage driver or pool configuration.
    #[error("invalid storage configuration for `{field}`: {reason}")]
    InvalidConfig {
        /// Configuration field name.
        field: &'static str,
        /// Human-readable validation failure reason.
        reason: String,
    },

    /// Failed to establish a database connection or initialize the connection pool.
    #[error("storage connection error: {0}")]
    Connection(String),

    /// Failed to execute or validate versioned SQL migrations.
    #[error("storage migration error: {0}")]
    Migration(String),

    /// SQL query or transaction execution failed.
    #[error("storage query error: {0}")]
    Query(String),

    /// Snapshot payload JSON/XML encoding or decoding failed.
    #[error("storage serialization error: {0}")]
    Serialization(String),

    /// Stored database rows violated domain schema, range, or referential integrity invariants.
    #[error("storage integrity error: {0}")]
    Integrity(String),

    /// Background autosave flush or shutdown failed to persist the latest world snapshot.
    #[error("autosave failed: {0}")]
    AutosaveFailed(String),
}

/// Underlying database driver flavor implementing [`StorageBackend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageDriver {
    /// Embedded SQLite (`world.db` with WAL mode and `PRAGMA foreign_keys = ON`, or `:memory:`).
    Sqlite,
    /// Production PostgreSQL connection pool.
    Postgres,
    /// Custom or test storage backend implementation.
    Custom,
}

/// Persisted row in the `plugin_kv` table (`M4.1` `PluginStorage` KV namespace).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginKvRow {
    /// Owning plugin identifier (strict namespace isolation key).
    pub plugin_id: String,
    /// Plugin-local storage key.
    pub key: String,
    /// Canonical JSON value payload.
    pub value_json: String,
    /// Monotonic update sequence number.
    pub updated_seq: u64,
}

/// Persisted row in the `entity_pdc` table (`M4.1` Persistent Data Container).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityPdcRow {
    /// Target kind discriminator (`"world"`, `"location"`, `"player"`, or `"entity"`).
    pub target_kind: String,
    /// Target identifier within `target_kind`.
    pub target_id: String,
    /// Owning plugin namespace.
    pub namespace: String,
    /// Data key within `(target_kind, target_id, namespace)`.
    pub key: String,
    /// Canonical JSON value payload.
    pub value_json: String,
}

/// Atomic persistence mutation applied to `plugin_kv` or `entity_pdc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PluginStorageMutation {
    /// Inserts or updates a row in `plugin_kv`.
    UpsertKv(PluginKvRow),
    /// Deletes a row from `plugin_kv`.
    DeleteKv {
        /// Owning plugin identifier.
        plugin_id: String,
        /// Plugin-local key to remove.
        key: String,
    },
    /// Inserts or updates a row in `entity_pdc`.
    UpsertPdc(EntityPdcRow),
    /// Deletes a row from `entity_pdc`.
    DeletePdc {
        /// Target kind discriminator.
        target_kind: String,
        /// Target identifier.
        target_id: String,
        /// Owning plugin namespace.
        namespace: String,
        /// Data key to remove.
        key: String,
    },
}

/// Lightweight persisted metadata summary for a single world (`FR-07.1`, Control API status).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredWorldSummary {
    /// Persistent world identifier.
    pub world_id: String,
    /// Snapshot schema version stored in the database.
    pub schema_version: u32,
    /// Human-readable world display name.
    pub world_name: String,
    /// Stardew Valley `protocolVersion` targeted by this world.
    pub protocol_version: String,
    /// Monotonic snapshot revision saved in the database.
    pub snapshot_seq: u64,
    /// Persisted calendar date.
    pub date: WorldDate,
    /// Persisted Stardew Valley `timeOfDay` (`600..=2600`).
    pub time_of_day: i32,
    /// Number of stored persistent locations and active interior instances.
    pub location_count: usize,
    /// Number of stored durable player profiles.
    pub player_count: usize,
}

/// Returns the embedded versioned [`Migrator`] shared identically by both `SQLite` and
/// `PostgreSQL` storage drivers.
#[must_use]
pub fn world_migrations() -> Migrator {
    Migrator::with_migrations(vec![Migration::new(
        1,
        "initial_world_storage".into(),
        MigrationType::Simple,
        MIGRATION_0001_SQL.into_sql_str(),
        false,
    )])
}

/// Dyn-compatible asynchronous persistence abstraction (`FR-07.1`).
///
/// Implemented natively by [`SqliteStorage`] and [`PostgresStorage`]. All snapshot writes MUST
/// execute atomically inside a single database transaction so crashes never leave half-written
/// world state.
pub trait StorageBackend: Send + Sync {
    /// Returns the underlying [`StorageDriver`] flavor.
    fn driver(&self) -> StorageDriver;

    /// Applies all embedded versioned SQL migrations idempotently.
    fn migrate(&self) -> StorageFuture<'_, Result<(), StorageError>>;

    /// Atomically persists a full [`WorldSnapshot`] inside a single database transaction,
    /// preserving any child rows in `plugin_kv` and `entity_pdc`.
    fn save_snapshot<'a>(
        &'a self,
        snapshot: &'a WorldSnapshot,
    ) -> StorageFuture<'a, Result<(), StorageError>>;

    /// Atomically replaces an entire world (clearing any cascaded child rows such as `plugin_kv`
    /// and `entity_pdc` belonging to an existing `world_id`) and persists `snapshot` inside a
    /// **single** database transaction (`world init --overwrite` / `world import --overwrite`).
    ///
    /// Built-in [`SqliteStorage`] and [`PostgresStorage`] override this to execute `DELETE` and
    /// `INSERT` inside one atomic SQL transaction after validating and encoding `snapshot`.
    fn replace_world_snapshot<'a>(
        &'a self,
        snapshot: &'a WorldSnapshot,
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            snapshot
                .validate()
                .map_err(|err| StorageError::Integrity(err.to_string()))?;
            let _ = self.delete_world(&snapshot.meta.world_id).await?;
            self.save_snapshot(snapshot).await
        })
    }

    /// Loads the latest persisted [`WorldSnapshot`] for `world_id`, or `Ok(None)` if absent.
    fn load_snapshot<'a>(
        &'a self,
        world_id: &'a str,
    ) -> StorageFuture<'a, Result<Option<WorldSnapshot>, StorageError>>;

    /// Loads lightweight metadata and row counts for `world_id` without decoding full location XML.
    fn world_summary<'a>(
        &'a self,
        world_id: &'a str,
    ) -> StorageFuture<'a, Result<Option<StoredWorldSummary>, StorageError>>;

    /// Lists all stored `world_id` keys in deterministic ascending order.
    fn list_worlds(&self) -> StorageFuture<'_, Result<Vec<String>, StorageError>>;

    /// Atomically deletes `world_id` and all cascaded child rows (`world_locations`,
    /// `world_players`, `plugin_kv`, `entity_pdc`). Returns `true` if a world row existed.
    fn delete_world<'a>(
        &'a self,
        world_id: &'a str,
    ) -> StorageFuture<'a, Result<bool, StorageError>>;

    /// Executes a lightweight connectivity check (`SELECT 1`).
    fn health_check(&self) -> StorageFuture<'_, Result<(), StorageError>>;

    /// Loads all `plugin_kv` rows belonging to `world_id` in deterministic ascending order.
    fn load_plugin_kv_all<'a>(
        &'a self,
        _world_id: &'a str,
    ) -> StorageFuture<'a, Result<Vec<PluginKvRow>, StorageError>> {
        Box::pin(async {
            Err(StorageError::Query(
                "plugin_kv operations are not implemented by this StorageBackend".to_owned(),
            ))
        })
    }

    /// Reads a single `plugin_kv` row for `(world_id, plugin_id, key)`.
    fn get_plugin_kv<'a>(
        &'a self,
        _world_id: &'a str,
        _plugin_id: &'a str,
        _key: &'a str,
    ) -> StorageFuture<'a, Result<Option<PluginKvRow>, StorageError>> {
        Box::pin(async {
            Err(StorageError::Query(
                "plugin_kv operations are not implemented by this StorageBackend".to_owned(),
            ))
        })
    }

    /// Lists all `plugin_kv` rows for `(world_id, plugin_id)` in ascending key order.
    fn list_plugin_kv<'a>(
        &'a self,
        _world_id: &'a str,
        _plugin_id: &'a str,
    ) -> StorageFuture<'a, Result<Vec<PluginKvRow>, StorageError>> {
        Box::pin(async {
            Err(StorageError::Query(
                "plugin_kv operations are not implemented by this StorageBackend".to_owned(),
            ))
        })
    }

    /// Loads all `entity_pdc` rows belonging to `world_id` in deterministic ascending order.
    fn load_entity_pdc_all<'a>(
        &'a self,
        _world_id: &'a str,
    ) -> StorageFuture<'a, Result<Vec<EntityPdcRow>, StorageError>> {
        Box::pin(async {
            Err(StorageError::Query(
                "entity_pdc operations are not implemented by this StorageBackend".to_owned(),
            ))
        })
    }

    /// Reads a single `entity_pdc` row for `(world_id, target_kind, target_id, namespace, key)`.
    fn get_entity_pdc<'a>(
        &'a self,
        _world_id: &'a str,
        _target_kind: &'a str,
        _target_id: &'a str,
        _namespace: &'a str,
        _key: &'a str,
    ) -> StorageFuture<'a, Result<Option<EntityPdcRow>, StorageError>> {
        Box::pin(async {
            Err(StorageError::Query(
                "entity_pdc operations are not implemented by this StorageBackend".to_owned(),
            ))
        })
    }

    /// Lists all `entity_pdc` rows for `(world_id, target_kind, target_id, namespace)` in ascending
    /// key order.
    fn list_entity_pdc<'a>(
        &'a self,
        _world_id: &'a str,
        _target_kind: &'a str,
        _target_id: &'a str,
        _namespace: &'a str,
    ) -> StorageFuture<'a, Result<Vec<EntityPdcRow>, StorageError>> {
        Box::pin(async {
            Err(StorageError::Query(
                "entity_pdc operations are not implemented by this StorageBackend".to_owned(),
            ))
        })
    }

    /// Atomically applies a batch of `plugin_kv` and `entity_pdc` mutations for `world_id` inside
    /// a single database transaction.
    fn apply_plugin_storage_mutations<'a>(
        &'a self,
        _world_id: &'a str,
        _mutations: &'a [PluginStorageMutation],
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        Box::pin(async {
            Err(StorageError::Query(
                "plugin storage mutations are not implemented by this StorageBackend".to_owned(),
            ))
        })
    }

    /// Gracefully closes underlying connection pools.
    fn close(&self) -> StorageFuture<'_, Result<(), StorageError>>;
}

/// Unified driver selection configuration suitable for `server.toml` (`M4.3`) and CLI tools.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "driver", rename_all = "snake_case")]
pub enum StorageConfig {
    /// Embedded SQLite driver (`world.db` or `:memory:`).
    Sqlite(SqliteConfig),
    /// Production PostgreSQL driver.
    Postgres(PostgresConfig),
}

impl fmt::Debug for StorageConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(cfg) => f.debug_tuple("Sqlite").field(cfg).finish(),
            Self::Postgres(cfg) => f.debug_tuple("Postgres").field(cfg).finish(),
        }
    }
}

impl StorageConfig {
    /// Validates the selected driver configuration.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidConfig`] if any driver parameter is out of range.
    pub fn validate(&self) -> Result<(), StorageError> {
        match self {
            Self::Sqlite(cfg) => cfg.validate(),
            Self::Postgres(cfg) => cfg.validate(),
        }
    }

    /// Connects to the configured backend and returns a boxed dyn [`StorageBackend`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidConfig`] or [`StorageError::Connection`].
    pub async fn connect(&self) -> Result<Arc<dyn StorageBackend>, StorageError> {
        match self {
            Self::Sqlite(cfg) => {
                let storage = SqliteStorage::connect(cfg.clone()).await?;
                Ok(Arc::new(storage))
            }
            Self::Postgres(cfg) => {
                let storage = PostgresStorage::connect(cfg.clone()).await?;
                Ok(Arc::new(storage))
            }
        }
    }
}
