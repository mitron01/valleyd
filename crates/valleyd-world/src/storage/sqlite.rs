//! Embedded `SQLite` implementation of [`StorageBackend`] (`FR-07.1`).
//!
//! Configures `WAL` journal mode, `PRAGMA foreign_keys = ON`, and `busy_timeout` for zero-config
//! single-file deployments (`world.db`) and fast deterministic `tempfile` tests.

use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteRow,
    SqliteSynchronous,
};
use sqlx::{Row, Sqlite, Transaction};
use tracing::{debug, info};

use crate::snapshot::WorldSnapshot;

use super::codec::{
    LocationRowData, PlayerRowData, SummaryRowInput, WorldRowData, check_world_id, decode_snapshot,
    decode_summary_row, encode_snapshot,
};
use super::plugin_sql::{
    sqlite_apply_plugin_mutations, sqlite_get_entity_pdc, sqlite_get_plugin_kv,
    sqlite_list_entity_pdc, sqlite_list_plugin_kv, sqlite_load_entity_pdc_all,
    sqlite_load_plugin_kv_all,
};
use super::{
    EntityPdcRow, PluginKvRow, PluginStorageMutation, StorageBackend, StorageDriver, StorageError,
    StorageFuture, StoredWorldSummary, world_migrations,
};

/// Default SQLite `busy_timeout` in milliseconds (`5_000 ms`).
pub const DEFAULT_SQLITE_BUSY_TIMEOUT_MS: u64 = 5_000;

/// Default maximum pooled SQLite connections for file-backed WAL databases.
pub const DEFAULT_SQLITE_MAX_CONNECTIONS: u32 = 4;

const MIN_BUSY_TIMEOUT_MS: u64 = 100;
const MAX_BUSY_TIMEOUT_MS: u64 = 300_000;
const MAX_SQLITE_CONNECTIONS: u32 = 64;

/// Target location for [`SqliteStorage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "path", rename_all = "snake_case")]
pub enum SqliteTarget {
    /// Persistent single-file SQLite database (e.g. `world.db`).
    File(PathBuf),
    /// Ephemeral in-memory SQLite database (`sqlite::memory:`, single pooled connection).
    InMemory,
}

/// Configuration for [`SqliteStorage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteConfig {
    /// File path or in-memory target.
    pub target: SqliteTarget,
    /// Create the database file automatically if missing (default `true`).
    pub create_if_missing: bool,
    /// `PRAGMA busy_timeout` duration in milliseconds (`100..=300_000`, default `5_000`).
    pub busy_timeout_ms: u64,
    /// Maximum pool connections (`1..=64`, default `4` for file, `1` for `:memory:`).
    pub max_connections: u32,
    /// Enable `PRAGMA journal_mode = WAL` for file-backed databases (default `true`).
    pub journal_mode_wal: bool,
    /// Use `PRAGMA synchronous = NORMAL` when `true` (recommended with WAL) or `FULL` when `false`.
    pub synchronous_normal: bool,
}

impl SqliteConfig {
    /// Creates a default file-backed [`SqliteConfig`] with WAL mode and `foreign_keys = ON`.
    #[must_use]
    pub fn file(path: impl Into<PathBuf>) -> Self {
        Self {
            target: SqliteTarget::File(path.into()),
            create_if_missing: true,
            busy_timeout_ms: DEFAULT_SQLITE_BUSY_TIMEOUT_MS,
            max_connections: DEFAULT_SQLITE_MAX_CONNECTIONS,
            journal_mode_wal: true,
            synchronous_normal: true,
        }
    }

    /// Creates an in-memory [`SqliteConfig`] pinned to a single pooled connection.
    #[must_use]
    pub const fn in_memory() -> Self {
        Self {
            target: SqliteTarget::InMemory,
            create_if_missing: true,
            busy_timeout_ms: DEFAULT_SQLITE_BUSY_TIMEOUT_MS,
            max_connections: 1,
            journal_mode_wal: false,
            synchronous_normal: true,
        }
    }

    /// Sets whether a missing database file is created on connect.
    #[must_use]
    pub const fn with_create_if_missing(mut self, create: bool) -> Self {
        self.create_if_missing = create;
        self
    }

    /// Sets `PRAGMA busy_timeout` in milliseconds.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidConfig`] if outside `100..=300_000`.
    pub fn with_busy_timeout_ms(mut self, ms: u64) -> Result<Self, StorageError> {
        if !(MIN_BUSY_TIMEOUT_MS..=MAX_BUSY_TIMEOUT_MS).contains(&ms) {
            return Err(StorageError::InvalidConfig {
                field: "sqlite.busy_timeout_ms",
                reason: format!(
                    "must be within {MIN_BUSY_TIMEOUT_MS}..={MAX_BUSY_TIMEOUT_MS} ms (got {ms})"
                ),
            });
        }
        self.busy_timeout_ms = ms;
        Ok(self)
    }

    /// Sets the maximum connection pool size (`1..=64`).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidConfig`] if out of range or `> 1` for `:memory:`.
    pub fn with_max_connections(mut self, max: u32) -> Result<Self, StorageError> {
        if max == 0 || max > MAX_SQLITE_CONNECTIONS {
            return Err(StorageError::InvalidConfig {
                field: "sqlite.max_connections",
                reason: format!("must be within 1..={MAX_SQLITE_CONNECTIONS} (got {max})"),
            });
        }
        if matches!(self.target, SqliteTarget::InMemory) && max != 1 {
            return Err(StorageError::InvalidConfig {
                field: "sqlite.max_connections",
                reason: "in-memory SQLite must use max_connections = 1".to_owned(),
            });
        }
        self.max_connections = max;
        Ok(self)
    }

    /// Enables or disables WAL journal mode for file-backed databases.
    #[must_use]
    pub const fn with_journal_mode_wal(mut self, enabled: bool) -> Self {
        self.journal_mode_wal = enabled;
        self
    }

    /// Sets `PRAGMA synchronous` (`true` = `NORMAL`, `false` = `FULL`).
    #[must_use]
    pub const fn with_synchronous_normal(mut self, normal: bool) -> Self {
        self.synchronous_normal = normal;
        self
    }

    /// Validates all SQLite configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidConfig`] on invalid path or out-of-range parameters.
    pub fn validate(&self) -> Result<(), StorageError> {
        if let SqliteTarget::File(path) = &self.target {
            let raw = path.to_string_lossy();
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(StorageError::InvalidConfig {
                    field: "sqlite.path",
                    reason: "SQLite file path must not be empty or whitespace".to_owned(),
                });
            }
            if raw.contains('\0') {
                return Err(StorageError::InvalidConfig {
                    field: "sqlite.path",
                    reason: "SQLite file path must not contain NUL bytes".to_owned(),
                });
            }
            let lower = trimmed.to_ascii_lowercase();
            if lower == ":memory:"
                || lower.ends_with(":memory:")
                || lower.starts_with("file:")
                || raw.contains('?')
                || raw.contains('#')
            {
                return Err(StorageError::InvalidConfig {
                    field: "sqlite.path",
                    reason: "SQLite file path must be a plain filesystem path (no URI/query parameters or `:memory:`; use SqliteTarget::InMemory instead)".to_owned(),
                });
            }
        }
        if !(MIN_BUSY_TIMEOUT_MS..=MAX_BUSY_TIMEOUT_MS).contains(&self.busy_timeout_ms) {
            return Err(StorageError::InvalidConfig {
                field: "sqlite.busy_timeout_ms",
                reason: format!(
                    "must be within {MIN_BUSY_TIMEOUT_MS}..={MAX_BUSY_TIMEOUT_MS} ms (got {})",
                    self.busy_timeout_ms
                ),
            });
        }
        if self.max_connections == 0 || self.max_connections > MAX_SQLITE_CONNECTIONS {
            return Err(StorageError::InvalidConfig {
                field: "sqlite.max_connections",
                reason: format!(
                    "must be within 1..={MAX_SQLITE_CONNECTIONS} (got {})",
                    self.max_connections
                ),
            });
        }
        if matches!(self.target, SqliteTarget::InMemory) && self.max_connections != 1 {
            return Err(StorageError::InvalidConfig {
                field: "sqlite.max_connections",
                reason: "in-memory SQLite must use max_connections = 1".to_owned(),
            });
        }
        Ok(())
    }
}

/// Embedded `SQLite` [`StorageBackend`] powered by `sqlx`.
#[derive(Debug, Clone)]
pub struct SqliteStorage {
    config: SqliteConfig,
    pool: SqlitePool,
}

impl SqliteStorage {
    /// Connects to an embedded SQLite database according to `config`.
    ///
    /// Always enables `PRAGMA foreign_keys = ON` and `busy_timeout`; enables `WAL` mode for
    /// file-backed databases when `config.journal_mode_wal` is `true`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidConfig`] or [`StorageError::Connection`].
    pub async fn connect(config: SqliteConfig) -> Result<Self, StorageError> {
        config.validate()?;
        let mut opts = match &config.target {
            SqliteTarget::File(path) => SqliteConnectOptions::new()
                .filename(path)
                .create_if_missing(config.create_if_missing),
            SqliteTarget::InMemory => SqliteConnectOptions::from_str("sqlite::memory:")
                .map_err(|err| StorageError::Connection(err.to_string()))?,
        };
        opts = opts
            .foreign_keys(true)
            .busy_timeout(Duration::from_millis(config.busy_timeout_ms));

        if matches!(config.target, SqliteTarget::File(_)) {
            if config.journal_mode_wal {
                opts = opts.journal_mode(SqliteJournalMode::Wal);
            }
            opts = opts.synchronous(if config.synchronous_normal {
                SqliteSynchronous::Normal
            } else {
                SqliteSynchronous::Full
            });
        }

        let mut pool_opts = SqlitePoolOptions::new().max_connections(config.max_connections);
        if matches!(config.target, SqliteTarget::InMemory) {
            pool_opts = pool_opts
                .min_connections(1)
                .idle_timeout(None)
                .max_lifetime(None);
        }
        let pool = pool_opts
            .connect_with(opts)
            .await
            .map_err(|err| StorageError::Connection(err.to_string()))?;

        info!(target = ?config.target, wal = config.journal_mode_wal, "connected SqliteStorage");
        Ok(Self { config, pool })
    }

    /// Convenience constructor opening a file-backed SQLite database with default WAL settings.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidConfig`] or [`StorageError::Connection`].
    pub async fn connect_file(path: impl Into<PathBuf>) -> Result<Self, StorageError> {
        Self::connect(SqliteConfig::file(path)).await
    }

    /// Convenience constructor opening an isolated in-memory SQLite database.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Connection`].
    pub async fn connect_in_memory() -> Result<Self, StorageError> {
        Self::connect(SqliteConfig::in_memory()).await
    }

    /// Returns the underlying `sqlx` [`SqlitePool`].
    #[must_use]
    pub const fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Returns the active [`SqliteConfig`].
    #[must_use]
    pub const fn config(&self) -> &SqliteConfig {
        &self.config
    }
}

impl StorageBackend for SqliteStorage {
    fn driver(&self) -> StorageDriver {
        StorageDriver::Sqlite
    }

    fn migrate(&self) -> StorageFuture<'_, Result<(), StorageError>> {
        Box::pin(async move {
            world_migrations()
                .run(&self.pool)
                .await
                .map_err(|err| StorageError::Migration(err.to_string()))?;
            debug!("applied SqliteStorage migrations");
            Ok(())
        })
    }

    fn save_snapshot<'a>(
        &'a self,
        snapshot: &'a WorldSnapshot,
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let encoded = encode_snapshot(snapshot)?;
            let mut tx = self
                .pool
                .begin_with("BEGIN IMMEDIATE")
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;

            upsert_world_row(&mut tx, &encoded.world).await?;
            replace_locations(&mut tx, &encoded.world.world_id, &encoded.locations).await?;
            replace_players(&mut tx, &encoded.world.world_id, &encoded.players).await?;

            tx.commit()
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;
            debug!(
                world_id = %encoded.world.world_id,
                snapshot_seq = encoded.world.snapshot_seq,
                locations = encoded.locations.len(),
                players = encoded.players.len(),
                "saved world snapshot to SqliteStorage"
            );
            Ok(())
        })
    }

    fn replace_world_snapshot<'a>(
        &'a self,
        snapshot: &'a WorldSnapshot,
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let encoded = encode_snapshot(snapshot)?;
            let mut tx = self
                .pool
                .begin_with("BEGIN IMMEDIATE")
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;

            sqlx::query("DELETE FROM worlds WHERE world_id = ?")
                .bind(&encoded.world.world_id)
                .execute(&mut *tx)
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;
            upsert_world_row(&mut tx, &encoded.world).await?;
            replace_locations(&mut tx, &encoded.world.world_id, &encoded.locations).await?;
            replace_players(&mut tx, &encoded.world.world_id, &encoded.players).await?;

            tx.commit()
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;
            debug!(
                world_id = %encoded.world.world_id,
                snapshot_seq = encoded.world.snapshot_seq,
                locations = encoded.locations.len(),
                players = encoded.players.len(),
                "atomically replaced world snapshot in SqliteStorage"
            );
            Ok(())
        })
    }

    fn load_snapshot<'a>(
        &'a self,
        world_id: &'a str,
    ) -> StorageFuture<'a, Result<Option<WorldSnapshot>, StorageError>> {
        Box::pin(async move {
            check_world_id(world_id)?;
            // Use DEFERRED read transaction so WAL readers run concurrently with AutosaveWorker.
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;

            let Some(world_row) = fetch_world_row(&mut tx, world_id).await? else {
                tx.commit()
                    .await
                    .map_err(|err| StorageError::Query(err.to_string()))?;
                return Ok(None);
            };
            let location_rows = fetch_location_rows(&mut tx, world_id).await?;
            let player_rows = fetch_player_rows(&mut tx, world_id).await?;
            tx.commit()
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;

            decode_snapshot(world_row, location_rows, player_rows).map(Some)
        })
    }

    fn world_summary<'a>(
        &'a self,
        world_id: &'a str,
    ) -> StorageFuture<'a, Result<Option<StoredWorldSummary>, StorageError>> {
        Box::pin(async move {
            check_world_id(world_id)?;
            let row = sqlx::query(
                "SELECT w.world_id, w.schema_version, w.world_name, w.protocol_version, \
                        w.snapshot_seq, w.year, w.season, w.day_of_month, w.time_of_day, \
                        (SELECT COUNT(*) FROM world_locations l WHERE l.world_id = w.world_id) AS loc_cnt, \
                        (SELECT COUNT(*) FROM world_players p WHERE p.world_id = w.world_id) AS player_cnt \
                 FROM worlds w WHERE w.world_id = ?",
            )
            .bind(world_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|err| StorageError::Query(err.to_string()))?;

            let Some(row) = row else {
                return Ok(None);
            };
            let input = SummaryRowInput {
                world_id: col(&row, 0)?,
                schema_version: col(&row, 1)?,
                world_name: col(&row, 2)?,
                protocol_version: col(&row, 3)?,
                snapshot_seq: col(&row, 4)?,
                year: col(&row, 5)?,
                season: col(&row, 6)?,
                day_of_month: col(&row, 7)?,
                time_of_day: col(&row, 8)?,
                location_count: col(&row, 9)?,
                player_count: col(&row, 10)?,
            };
            decode_summary_row(input).map(Some)
        })
    }

    fn list_worlds(&self) -> StorageFuture<'_, Result<Vec<String>, StorageError>> {
        Box::pin(async move {
            let rows = sqlx::query("SELECT world_id FROM worlds ORDER BY world_id ASC")
                .fetch_all(&self.pool)
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;
            let mut ids = Vec::with_capacity(rows.len());
            for row in rows {
                ids.push(col(&row, 0)?);
            }
            Ok(ids)
        })
    }

    fn delete_world<'a>(
        &'a self,
        world_id: &'a str,
    ) -> StorageFuture<'a, Result<bool, StorageError>> {
        Box::pin(async move {
            check_world_id(world_id)?;
            let mut tx = self
                .pool
                .begin_with("BEGIN IMMEDIATE")
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;
            let res = sqlx::query("DELETE FROM worlds WHERE world_id = ?")
                .bind(world_id)
                .execute(&mut *tx)
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;
            tx.commit()
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;
            Ok(res.rows_affected() > 0)
        })
    }

    fn health_check(&self) -> StorageFuture<'_, Result<(), StorageError>> {
        Box::pin(async move {
            let _ = sqlx::query("SELECT 1")
                .fetch_one(&self.pool)
                .await
                .map_err(|err| StorageError::Connection(err.to_string()))?;
            Ok(())
        })
    }

    fn load_plugin_kv_all<'a>(
        &'a self,
        world_id: &'a str,
    ) -> StorageFuture<'a, Result<Vec<PluginKvRow>, StorageError>> {
        Box::pin(async move { sqlite_load_plugin_kv_all(&self.pool, world_id).await })
    }

    fn get_plugin_kv<'a>(
        &'a self,
        world_id: &'a str,
        plugin_id: &'a str,
        key: &'a str,
    ) -> StorageFuture<'a, Result<Option<PluginKvRow>, StorageError>> {
        Box::pin(async move { sqlite_get_plugin_kv(&self.pool, world_id, plugin_id, key).await })
    }

    fn list_plugin_kv<'a>(
        &'a self,
        world_id: &'a str,
        plugin_id: &'a str,
    ) -> StorageFuture<'a, Result<Vec<PluginKvRow>, StorageError>> {
        Box::pin(async move { sqlite_list_plugin_kv(&self.pool, world_id, plugin_id).await })
    }

    fn load_entity_pdc_all<'a>(
        &'a self,
        world_id: &'a str,
    ) -> StorageFuture<'a, Result<Vec<EntityPdcRow>, StorageError>> {
        Box::pin(async move { sqlite_load_entity_pdc_all(&self.pool, world_id).await })
    }

    fn get_entity_pdc<'a>(
        &'a self,
        world_id: &'a str,
        target_kind: &'a str,
        target_id: &'a str,
        namespace: &'a str,
        key: &'a str,
    ) -> StorageFuture<'a, Result<Option<EntityPdcRow>, StorageError>> {
        Box::pin(async move {
            sqlite_get_entity_pdc(&self.pool, world_id, target_kind, target_id, namespace, key)
                .await
        })
    }

    fn list_entity_pdc<'a>(
        &'a self,
        world_id: &'a str,
        target_kind: &'a str,
        target_id: &'a str,
        namespace: &'a str,
    ) -> StorageFuture<'a, Result<Vec<EntityPdcRow>, StorageError>> {
        Box::pin(async move {
            sqlite_list_entity_pdc(&self.pool, world_id, target_kind, target_id, namespace).await
        })
    }

    fn apply_plugin_storage_mutations<'a>(
        &'a self,
        world_id: &'a str,
        mutations: &'a [PluginStorageMutation],
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        Box::pin(
            async move { sqlite_apply_plugin_mutations(&self.pool, world_id, mutations).await },
        )
    }

    fn close(&self) -> StorageFuture<'_, Result<(), StorageError>> {
        Box::pin(async move {
            self.pool.close().await;
            Ok(())
        })
    }
}

async fn upsert_world_row(
    tx: &mut Transaction<'_, Sqlite>,
    w: &WorldRowData,
) -> Result<(), StorageError> {
    sqlx::query(
        "INSERT INTO worlds ( \
            world_id, schema_version, world_name, protocol_version, unique_id_for_this_game, \
            spawn_location, sim_now_ms, day_epoch, next_location_generation, next_instance_seq, \
            next_slot_id, snapshot_seq, year, season, day_of_month, time_of_day, is_raining, \
            next_day_is_raining, clock_manual_paused, clock_accumulated_ms, \
            clock_ten_minute_tick_ms, clock_auto_pause_when_empty, use_separate_wallets, \
            shared_money, source_kind, metadata_json \
         ) VALUES ( \
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? \
         ) ON CONFLICT(world_id) DO UPDATE SET \
            schema_version = excluded.schema_version, \
            world_name = excluded.world_name, \
            protocol_version = excluded.protocol_version, \
            unique_id_for_this_game = excluded.unique_id_for_this_game, \
            spawn_location = excluded.spawn_location, \
            sim_now_ms = excluded.sim_now_ms, \
            day_epoch = excluded.day_epoch, \
            next_location_generation = excluded.next_location_generation, \
            next_instance_seq = excluded.next_instance_seq, \
            next_slot_id = excluded.next_slot_id, \
            snapshot_seq = excluded.snapshot_seq, \
            year = excluded.year, \
            season = excluded.season, \
            day_of_month = excluded.day_of_month, \
            time_of_day = excluded.time_of_day, \
            is_raining = excluded.is_raining, \
            next_day_is_raining = excluded.next_day_is_raining, \
            clock_manual_paused = excluded.clock_manual_paused, \
            clock_accumulated_ms = excluded.clock_accumulated_ms, \
            clock_ten_minute_tick_ms = excluded.clock_ten_minute_tick_ms, \
            clock_auto_pause_when_empty = excluded.clock_auto_pause_when_empty, \
            use_separate_wallets = excluded.use_separate_wallets, \
            shared_money = excluded.shared_money, \
            source_kind = excluded.source_kind, \
            metadata_json = excluded.metadata_json",
    )
    .bind(&w.world_id)
    .bind(w.schema_version)
    .bind(&w.world_name)
    .bind(&w.protocol_version)
    .bind(w.unique_id_for_this_game)
    .bind(&w.spawn_location)
    .bind(w.sim_now_ms)
    .bind(w.day_epoch)
    .bind(w.next_location_generation)
    .bind(w.next_instance_seq)
    .bind(w.next_slot_id)
    .bind(w.snapshot_seq)
    .bind(w.year)
    .bind(&w.season)
    .bind(w.day_of_month)
    .bind(w.time_of_day)
    .bind(w.is_raining)
    .bind(w.next_day_is_raining)
    .bind(w.clock_manual_paused)
    .bind(w.clock_accumulated_ms)
    .bind(w.clock_ten_minute_tick_ms)
    .bind(w.clock_auto_pause_when_empty)
    .bind(w.use_separate_wallets)
    .bind(w.shared_money)
    .bind(&w.source_kind)
    .bind(&w.metadata_json)
    .execute(&mut **tx)
    .await
    .map_err(|err| StorageError::Query(err.to_string()))?;
    Ok(())
}

async fn replace_locations(
    tx: &mut Transaction<'_, Sqlite>,
    world_id: &str,
    locations: &[LocationRowData],
) -> Result<(), StorageError> {
    sqlx::query("DELETE FROM world_locations WHERE world_id = ?")
        .bind(world_id)
        .execute(&mut **tx)
        .await
        .map_err(|err| StorageError::Query(err.to_string()))?;

    for loc in locations {
        sqlx::query(
            "INSERT INTO world_locations ( \
                world_id, location_id, is_outdoors, is_structure, location_kind, template_id, \
                instance_seq, owner_farmer_id, auto_cleanup_when_empty, generation, revision, \
                message_count, root_xml, root_clock_tick, field_values_json \
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(world_id)
        .bind(&loc.location_id)
        .bind(loc.is_outdoors)
        .bind(loc.is_structure)
        .bind(&loc.location_kind)
        .bind(&loc.template_id)
        .bind(loc.instance_seq)
        .bind(loc.owner_farmer_id)
        .bind(loc.auto_cleanup_when_empty)
        .bind(loc.generation)
        .bind(loc.revision)
        .bind(loc.message_count)
        .bind(&loc.root_xml)
        .bind(loc.root_clock_tick)
        .bind(&loc.field_values_json)
        .execute(&mut **tx)
        .await
        .map_err(|err| StorageError::Query(err.to_string()))?;
    }
    Ok(())
}

async fn replace_players(
    tx: &mut Transaction<'_, Sqlite>,
    world_id: &str,
    players: &[PlayerRowData],
) -> Result<(), StorageError> {
    sqlx::query("DELETE FROM world_players WHERE world_id = ?")
        .bind(world_id)
        .execute(&mut **tx)
        .await
        .map_err(|err| StorageError::Query(err.to_string()))?;

    for p in players {
        sqlx::query(
            "INSERT INTO world_players ( \
                world_id, farmer_id, name, location_id, location_generation, tile_x, tile_y, \
                position_x, position_y, position_paused, facing, health, max_health, max_stamina, \
                max_items, is_sitting, revision, field_values_json, profile_xml \
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(world_id)
        .bind(p.farmer_id)
        .bind(&p.name)
        .bind(&p.location_id)
        .bind(p.location_generation)
        .bind(p.tile_x)
        .bind(p.tile_y)
        .bind(p.position_x)
        .bind(p.position_y)
        .bind(p.position_paused)
        .bind(p.facing)
        .bind(p.health)
        .bind(p.max_health)
        .bind(p.max_stamina)
        .bind(p.max_items)
        .bind(p.is_sitting)
        .bind(p.revision)
        .bind(&p.field_values_json)
        .bind(&p.profile_xml)
        .execute(&mut **tx)
        .await
        .map_err(|err| StorageError::Query(err.to_string()))?;
    }
    Ok(())
}

async fn fetch_world_row(
    tx: &mut Transaction<'_, Sqlite>,
    world_id: &str,
) -> Result<Option<WorldRowData>, StorageError> {
    let row = sqlx::query(
        "SELECT world_id, schema_version, world_name, protocol_version, unique_id_for_this_game, \
                spawn_location, sim_now_ms, day_epoch, next_location_generation, \
                next_instance_seq, next_slot_id, snapshot_seq, year, season, day_of_month, \
                time_of_day, is_raining, next_day_is_raining, clock_manual_paused, \
                clock_accumulated_ms, clock_ten_minute_tick_ms, clock_auto_pause_when_empty, \
                use_separate_wallets, shared_money, source_kind, metadata_json \
         FROM worlds WHERE world_id = ?",
    )
    .bind(world_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|err| StorageError::Query(err.to_string()))?;

    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(WorldRowData {
        world_id: col(&row, 0)?,
        schema_version: col(&row, 1)?,
        world_name: col(&row, 2)?,
        protocol_version: col(&row, 3)?,
        unique_id_for_this_game: col(&row, 4)?,
        spawn_location: col(&row, 5)?,
        sim_now_ms: col(&row, 6)?,
        day_epoch: col(&row, 7)?,
        next_location_generation: col(&row, 8)?,
        next_instance_seq: col(&row, 9)?,
        next_slot_id: col(&row, 10)?,
        snapshot_seq: col(&row, 11)?,
        year: col(&row, 12)?,
        season: col(&row, 13)?,
        day_of_month: col(&row, 14)?,
        time_of_day: col(&row, 15)?,
        is_raining: col(&row, 16)?,
        next_day_is_raining: col(&row, 17)?,
        clock_manual_paused: col(&row, 18)?,
        clock_accumulated_ms: col(&row, 19)?,
        clock_ten_minute_tick_ms: col(&row, 20)?,
        clock_auto_pause_when_empty: col(&row, 21)?,
        use_separate_wallets: col(&row, 22)?,
        shared_money: col(&row, 23)?,
        source_kind: col(&row, 24)?,
        metadata_json: col(&row, 25)?,
    }))
}

async fn fetch_location_rows(
    tx: &mut Transaction<'_, Sqlite>,
    world_id: &str,
) -> Result<Vec<LocationRowData>, StorageError> {
    let rows = sqlx::query(
        "SELECT location_id, is_outdoors, is_structure, location_kind, template_id, instance_seq, \
                owner_farmer_id, auto_cleanup_when_empty, generation, revision, message_count, \
                root_xml, root_clock_tick, field_values_json \
         FROM world_locations WHERE world_id = ? ORDER BY location_id ASC",
    )
    .bind(world_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(|err| StorageError::Query(err.to_string()))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(LocationRowData {
            location_id: col(&row, 0)?,
            is_outdoors: col(&row, 1)?,
            is_structure: col(&row, 2)?,
            location_kind: col(&row, 3)?,
            template_id: col(&row, 4)?,
            instance_seq: col(&row, 5)?,
            owner_farmer_id: col(&row, 6)?,
            auto_cleanup_when_empty: col(&row, 7)?,
            generation: col(&row, 8)?,
            revision: col(&row, 9)?,
            message_count: col(&row, 10)?,
            root_xml: col(&row, 11)?,
            root_clock_tick: col(&row, 12)?,
            field_values_json: col(&row, 13)?,
        });
    }
    Ok(out)
}

async fn fetch_player_rows(
    tx: &mut Transaction<'_, Sqlite>,
    world_id: &str,
) -> Result<Vec<PlayerRowData>, StorageError> {
    let rows = sqlx::query(
        "SELECT farmer_id, name, location_id, location_generation, tile_x, tile_y, position_x, \
                position_y, position_paused, facing, health, max_health, max_stamina, max_items, \
                is_sitting, revision, field_values_json, profile_xml \
         FROM world_players WHERE world_id = ? ORDER BY farmer_id ASC",
    )
    .bind(world_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(|err| StorageError::Query(err.to_string()))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(PlayerRowData {
            farmer_id: col(&row, 0)?,
            name: col(&row, 1)?,
            location_id: col(&row, 2)?,
            location_generation: col(&row, 3)?,
            tile_x: col(&row, 4)?,
            tile_y: col(&row, 5)?,
            position_x: col(&row, 6)?,
            position_y: col(&row, 7)?,
            position_paused: col(&row, 8)?,
            facing: col(&row, 9)?,
            health: col(&row, 10)?,
            max_health: col(&row, 11)?,
            max_stamina: col(&row, 12)?,
            max_items: col(&row, 13)?,
            is_sitting: col(&row, 14)?,
            revision: col(&row, 15)?,
            field_values_json: col(&row, 16)?,
            profile_xml: col(&row, 17)?,
        });
    }
    Ok(out)
}

fn col<'r, T>(row: &'r SqliteRow, index: usize) -> Result<T, StorageError>
where
    T: sqlx::Decode<'r, Sqlite> + sqlx::Type<Sqlite>,
{
    row.try_get(index)
        .map_err(|err| StorageError::Query(format!("SQLite column {index} decode error: {err}")))
}
