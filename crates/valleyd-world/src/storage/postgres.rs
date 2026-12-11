//! Production `PostgreSQL` implementation of [`StorageBackend`] (`FR-07.1`).
//!
//! Uses `sqlx::postgres::PgPoolOptions` and shares the exact same embedded SQL migrations and row
//! serialization contract as [`super::SqliteStorage`]. Connection URLs are redacted in `Debug`
//! output so credentials never leak into logs.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::postgres::{PgPool, PgPoolOptions, PgRow};
use sqlx::{Postgres, Row, Transaction};
use tracing::{debug, info};

use crate::snapshot::WorldSnapshot;

use super::codec::{
    LocationRowData, PlayerRowData, SummaryRowInput, WorldRowData, check_world_id, decode_snapshot,
    decode_summary_row, encode_snapshot,
};
use super::plugin_sql::{
    pg_apply_plugin_mutations, pg_get_entity_pdc, pg_get_plugin_kv, pg_list_entity_pdc,
    pg_list_plugin_kv, pg_load_entity_pdc_all, pg_load_plugin_kv_all,
};
use super::{
    EntityPdcRow, PluginKvRow, PluginStorageMutation, StorageBackend, StorageDriver, StorageError,
    StorageFuture, StoredWorldSummary, world_migrations,
};

/// Default maximum pooled PostgreSQL connections.
pub const DEFAULT_POSTGRES_MAX_CONNECTIONS: u32 = 16;

/// Default minimum idle PostgreSQL connections.
pub const DEFAULT_POSTGRES_MIN_CONNECTIONS: u32 = 1;

/// Default connection acquire timeout in milliseconds (`10_000 ms`).
pub const DEFAULT_POSTGRES_ACQUIRE_TIMEOUT_MS: u64 = 10_000;

const MAX_POSTGRES_CONNECTIONS: u32 = 512;
const MIN_ACQUIRE_TIMEOUT_MS: u64 = 100;
const MAX_ACQUIRE_TIMEOUT_MS: u64 = 300_000;

/// Configuration for [`PostgresStorage`].
///
/// Implements a custom [`fmt::Debug`] that redacts [`Self::url`] so database passwords are never
/// emitted to structured logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostgresConfig {
    /// PostgreSQL connection URI (e.g. `postgres://user:pass@host:5432/valleyd`).
    pub url: String,
    /// Maximum pool connections (`1..=512`, default `16`).
    pub max_connections: u32,
    /// Minimum idle pool connections (`0..=max_connections`, default `1`).
    pub min_connections: u32,
    /// Connection acquire timeout in milliseconds (`100..=300_000`, default `10_000`).
    pub acquire_timeout_ms: u64,
}

impl fmt::Debug for PostgresConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresConfig")
            .field("url", &"<redacted>")
            .field("max_connections", &self.max_connections)
            .field("min_connections", &self.min_connections)
            .field("acquire_timeout_ms", &self.acquire_timeout_ms)
            .finish()
    }
}

impl PostgresConfig {
    /// Creates a [`PostgresConfig`] with production pool defaults.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            max_connections: DEFAULT_POSTGRES_MAX_CONNECTIONS,
            min_connections: DEFAULT_POSTGRES_MIN_CONNECTIONS,
            acquire_timeout_ms: DEFAULT_POSTGRES_ACQUIRE_TIMEOUT_MS,
        }
    }

    /// Sets the maximum pool connections (`1..=512`).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidConfig`] if `max` is `0` or exceeds `512`.
    pub fn with_max_connections(mut self, max: u32) -> Result<Self, StorageError> {
        if max == 0 || max > MAX_POSTGRES_CONNECTIONS {
            return Err(StorageError::InvalidConfig {
                field: "postgres.max_connections",
                reason: format!("must be within 1..={MAX_POSTGRES_CONNECTIONS} (got {max})"),
            });
        }
        self.max_connections = max;
        if self.min_connections > max {
            self.min_connections = max;
        }
        Ok(self)
    }

    /// Sets the minimum idle pool connections (`0..=max_connections`).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidConfig`] if `min > self.max_connections`.
    pub fn with_min_connections(mut self, min: u32) -> Result<Self, StorageError> {
        if min > self.max_connections {
            return Err(StorageError::InvalidConfig {
                field: "postgres.min_connections",
                reason: format!(
                    "min_connections ({min}) exceeds max_connections ({})",
                    self.max_connections
                ),
            });
        }
        self.min_connections = min;
        Ok(self)
    }

    /// Sets the pool connection acquire timeout in milliseconds.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidConfig`] if outside `100..=300_000`.
    pub fn with_acquire_timeout_ms(mut self, ms: u64) -> Result<Self, StorageError> {
        if !(MIN_ACQUIRE_TIMEOUT_MS..=MAX_ACQUIRE_TIMEOUT_MS).contains(&ms) {
            return Err(StorageError::InvalidConfig {
                field: "postgres.acquire_timeout_ms",
                reason: format!(
                    "must be within {MIN_ACQUIRE_TIMEOUT_MS}..={MAX_ACQUIRE_TIMEOUT_MS} ms (got {ms})"
                ),
            });
        }
        self.acquire_timeout_ms = ms;
        Ok(self)
    }

    /// Validates all PostgreSQL pool configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidConfig`] if URL is empty or pool bounds are invalid.
    pub fn validate(&self) -> Result<(), StorageError> {
        if self.url.trim().is_empty() {
            return Err(StorageError::InvalidConfig {
                field: "postgres.url",
                reason: "PostgreSQL connection URL must not be empty".to_owned(),
            });
        }
        if self.max_connections == 0 || self.max_connections > MAX_POSTGRES_CONNECTIONS {
            return Err(StorageError::InvalidConfig {
                field: "postgres.max_connections",
                reason: format!(
                    "must be within 1..={MAX_POSTGRES_CONNECTIONS} (got {})",
                    self.max_connections
                ),
            });
        }
        if self.min_connections > self.max_connections {
            return Err(StorageError::InvalidConfig {
                field: "postgres.min_connections",
                reason: format!(
                    "min_connections ({}) exceeds max_connections ({})",
                    self.min_connections, self.max_connections
                ),
            });
        }
        if !(MIN_ACQUIRE_TIMEOUT_MS..=MAX_ACQUIRE_TIMEOUT_MS).contains(&self.acquire_timeout_ms) {
            return Err(StorageError::InvalidConfig {
                field: "postgres.acquire_timeout_ms",
                reason: format!(
                    "must be within {MIN_ACQUIRE_TIMEOUT_MS}..={MAX_ACQUIRE_TIMEOUT_MS} ms (got {})",
                    self.acquire_timeout_ms
                ),
            });
        }
        Ok(())
    }
}

/// Production `PostgreSQL` [`StorageBackend`] powered by `sqlx`.
#[derive(Debug, Clone)]
pub struct PostgresStorage {
    config: PostgresConfig,
    pool: PgPool,
}

impl PostgresStorage {
    /// Connects to a PostgreSQL database using `config`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidConfig`] or [`StorageError::Connection`].
    pub async fn connect(config: PostgresConfig) -> Result<Self, StorageError> {
        config.validate()?;
        let pool = PgPoolOptions::new()
            .max_connections(config.max_connections)
            .min_connections(config.min_connections)
            .acquire_timeout(Duration::from_millis(config.acquire_timeout_ms))
            .connect(&config.url)
            .await
            .map_err(|err| StorageError::Connection(err.to_string()))?;

        info!(
            max_connections = config.max_connections,
            min_connections = config.min_connections,
            "connected PostgresStorage"
        );
        Ok(Self { config, pool })
    }

    /// Convenience constructor connecting with default pool settings.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidConfig`] or [`StorageError::Connection`].
    pub async fn connect_url(url: impl Into<String>) -> Result<Self, StorageError> {
        Self::connect(PostgresConfig::new(url)).await
    }

    /// Returns the underlying `sqlx` [`PgPool`].
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Returns the active [`PostgresConfig`].
    #[must_use]
    pub const fn config(&self) -> &PostgresConfig {
        &self.config
    }
}

impl StorageBackend for PostgresStorage {
    fn driver(&self) -> StorageDriver {
        StorageDriver::Postgres
    }

    fn migrate(&self) -> StorageFuture<'_, Result<(), StorageError>> {
        Box::pin(async move {
            world_migrations()
                .run(&self.pool)
                .await
                .map_err(|err| StorageError::Migration(err.to_string()))?;
            debug!("applied PostgresStorage migrations");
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
                .begin()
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
                "saved world snapshot to PostgresStorage"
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
                .begin()
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;

            sqlx::query("DELETE FROM worlds WHERE world_id = $1")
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
                "atomically replaced world snapshot in PostgresStorage"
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
            let mut tx = self
                .pool
                .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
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
                 FROM worlds w WHERE w.world_id = $1",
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
                .begin()
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;
            let res = sqlx::query("DELETE FROM worlds WHERE world_id = $1")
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
        Box::pin(async move { pg_load_plugin_kv_all(&self.pool, world_id).await })
    }

    fn get_plugin_kv<'a>(
        &'a self,
        world_id: &'a str,
        plugin_id: &'a str,
        key: &'a str,
    ) -> StorageFuture<'a, Result<Option<PluginKvRow>, StorageError>> {
        Box::pin(async move { pg_get_plugin_kv(&self.pool, world_id, plugin_id, key).await })
    }

    fn list_plugin_kv<'a>(
        &'a self,
        world_id: &'a str,
        plugin_id: &'a str,
    ) -> StorageFuture<'a, Result<Vec<PluginKvRow>, StorageError>> {
        Box::pin(async move { pg_list_plugin_kv(&self.pool, world_id, plugin_id).await })
    }

    fn load_entity_pdc_all<'a>(
        &'a self,
        world_id: &'a str,
    ) -> StorageFuture<'a, Result<Vec<EntityPdcRow>, StorageError>> {
        Box::pin(async move { pg_load_entity_pdc_all(&self.pool, world_id).await })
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
            pg_get_entity_pdc(&self.pool, world_id, target_kind, target_id, namespace, key).await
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
            pg_list_entity_pdc(&self.pool, world_id, target_kind, target_id, namespace).await
        })
    }

    fn apply_plugin_storage_mutations<'a>(
        &'a self,
        world_id: &'a str,
        mutations: &'a [PluginStorageMutation],
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        Box::pin(async move { pg_apply_plugin_mutations(&self.pool, world_id, mutations).await })
    }

    fn close(&self) -> StorageFuture<'_, Result<(), StorageError>> {
        Box::pin(async move {
            self.pool.close().await;
            Ok(())
        })
    }
}

async fn upsert_world_row(
    tx: &mut Transaction<'_, Postgres>,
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
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, \
            $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26 \
         ) ON CONFLICT (world_id) DO UPDATE SET \
            schema_version = EXCLUDED.schema_version, \
            world_name = EXCLUDED.world_name, \
            protocol_version = EXCLUDED.protocol_version, \
            unique_id_for_this_game = EXCLUDED.unique_id_for_this_game, \
            spawn_location = EXCLUDED.spawn_location, \
            sim_now_ms = EXCLUDED.sim_now_ms, \
            day_epoch = EXCLUDED.day_epoch, \
            next_location_generation = EXCLUDED.next_location_generation, \
            next_instance_seq = EXCLUDED.next_instance_seq, \
            next_slot_id = EXCLUDED.next_slot_id, \
            snapshot_seq = EXCLUDED.snapshot_seq, \
            year = EXCLUDED.year, \
            season = EXCLUDED.season, \
            day_of_month = EXCLUDED.day_of_month, \
            time_of_day = EXCLUDED.time_of_day, \
            is_raining = EXCLUDED.is_raining, \
            next_day_is_raining = EXCLUDED.next_day_is_raining, \
            clock_manual_paused = EXCLUDED.clock_manual_paused, \
            clock_accumulated_ms = EXCLUDED.clock_accumulated_ms, \
            clock_ten_minute_tick_ms = EXCLUDED.clock_ten_minute_tick_ms, \
            clock_auto_pause_when_empty = EXCLUDED.clock_auto_pause_when_empty, \
            use_separate_wallets = EXCLUDED.use_separate_wallets, \
            shared_money = EXCLUDED.shared_money, \
            source_kind = EXCLUDED.source_kind, \
            metadata_json = EXCLUDED.metadata_json",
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
    tx: &mut Transaction<'_, Postgres>,
    world_id: &str,
    locations: &[LocationRowData],
) -> Result<(), StorageError> {
    sqlx::query("DELETE FROM world_locations WHERE world_id = $1")
        .bind(world_id)
        .execute(&mut **tx)
        .await
        .map_err(|err| StorageError::Query(err.to_string()))?;

    if locations.is_empty() {
        return Ok(());
    }

    let len = locations.len();
    let mut location_ids = Vec::with_capacity(len);
    let mut is_outdoors_flags = Vec::with_capacity(len);
    let mut is_structures = Vec::with_capacity(len);
    let mut location_kinds = Vec::with_capacity(len);
    let mut template_ids = Vec::with_capacity(len);
    let mut instance_seqs = Vec::with_capacity(len);
    let mut owner_farmer_ids = Vec::with_capacity(len);
    let mut auto_cleanups = Vec::with_capacity(len);
    let mut generations = Vec::with_capacity(len);
    let mut revisions = Vec::with_capacity(len);
    let mut message_counts = Vec::with_capacity(len);
    let mut root_xmls = Vec::with_capacity(len);
    let mut root_clock_ticks = Vec::with_capacity(len);
    let mut field_values_jsons = Vec::with_capacity(len);

    for loc in locations {
        location_ids.push(loc.location_id.as_str());
        is_outdoors_flags.push(loc.is_outdoors);
        is_structures.push(loc.is_structure);
        location_kinds.push(loc.location_kind.as_str());
        template_ids.push(loc.template_id.as_deref());
        instance_seqs.push(loc.instance_seq);
        owner_farmer_ids.push(loc.owner_farmer_id);
        auto_cleanups.push(loc.auto_cleanup_when_empty);
        generations.push(loc.generation);
        revisions.push(loc.revision);
        message_counts.push(loc.message_count);
        root_xmls.push(loc.root_xml.as_str());
        root_clock_ticks.push(loc.root_clock_tick);
        field_values_jsons.push(loc.field_values_json.as_str());
    }

    sqlx::query(
        "INSERT INTO world_locations ( \
            world_id, location_id, is_outdoors, is_structure, location_kind, template_id, \
            instance_seq, owner_farmer_id, auto_cleanup_when_empty, generation, revision, \
            message_count, root_xml, root_clock_tick, field_values_json \
         ) SELECT $1, * FROM UNNEST( \
            $2::text[], $3::boolean[], $4::boolean[], $5::text[], $6::text[], $7::bigint[], \
            $8::bigint[], $9::boolean[], $10::bigint[], $11::bigint[], $12::bigint[], \
            $13::text[], $14::integer[], $15::text[] \
         )",
    )
    .bind(world_id)
    .bind(&location_ids)
    .bind(&is_outdoors_flags)
    .bind(&is_structures)
    .bind(&location_kinds)
    .bind(&template_ids)
    .bind(&instance_seqs)
    .bind(&owner_farmer_ids)
    .bind(&auto_cleanups)
    .bind(&generations)
    .bind(&revisions)
    .bind(&message_counts)
    .bind(&root_xmls)
    .bind(&root_clock_ticks)
    .bind(&field_values_jsons)
    .execute(&mut **tx)
    .await
    .map_err(|err| StorageError::Query(err.to_string()))?;
    Ok(())
}

async fn replace_players(
    tx: &mut Transaction<'_, Postgres>,
    world_id: &str,
    players: &[PlayerRowData],
) -> Result<(), StorageError> {
    sqlx::query("DELETE FROM world_players WHERE world_id = $1")
        .bind(world_id)
        .execute(&mut **tx)
        .await
        .map_err(|err| StorageError::Query(err.to_string()))?;

    if players.is_empty() {
        return Ok(());
    }

    let len = players.len();
    let mut farmer_ids = Vec::with_capacity(len);
    let mut names = Vec::with_capacity(len);
    let mut location_ids = Vec::with_capacity(len);
    let mut location_generations = Vec::with_capacity(len);
    let mut tile_xs = Vec::with_capacity(len);
    let mut tile_ys = Vec::with_capacity(len);
    let mut position_xs = Vec::with_capacity(len);
    let mut position_ys = Vec::with_capacity(len);
    let mut position_paused = Vec::with_capacity(len);
    let mut facings = Vec::with_capacity(len);
    let mut healths = Vec::with_capacity(len);
    let mut max_healths = Vec::with_capacity(len);
    let mut max_staminas = Vec::with_capacity(len);
    let mut max_items = Vec::with_capacity(len);
    let mut is_sittings = Vec::with_capacity(len);
    let mut revisions = Vec::with_capacity(len);
    let mut field_values_jsons = Vec::with_capacity(len);
    let mut profile_xmls = Vec::with_capacity(len);

    for p in players {
        farmer_ids.push(p.farmer_id);
        names.push(p.name.as_str());
        location_ids.push(p.location_id.as_str());
        location_generations.push(p.location_generation);
        tile_xs.push(p.tile_x);
        tile_ys.push(p.tile_y);
        position_xs.push(p.position_x);
        position_ys.push(p.position_y);
        position_paused.push(p.position_paused);
        facings.push(p.facing);
        healths.push(p.health);
        max_healths.push(p.max_health);
        max_staminas.push(p.max_stamina);
        max_items.push(p.max_items);
        is_sittings.push(p.is_sitting);
        revisions.push(p.revision);
        field_values_jsons.push(p.field_values_json.as_str());
        profile_xmls.push(p.profile_xml.as_deref());
    }

    sqlx::query(
        "INSERT INTO world_players ( \
            world_id, farmer_id, name, location_id, location_generation, tile_x, tile_y, \
            position_x, position_y, position_paused, facing, health, max_health, max_stamina, \
            max_items, is_sitting, revision, field_values_json, profile_xml \
         ) SELECT $1, * FROM UNNEST( \
            $2::bigint[], $3::text[], $4::text[], $5::bigint[], $6::integer[], $7::integer[], \
            $8::double precision[], $9::double precision[], $10::boolean[], $11::integer[], \
            $12::integer[], $13::integer[], $14::integer[], $15::integer[], $16::boolean[], \
            $17::bigint[], $18::text[], $19::text[] \
         )",
    )
    .bind(world_id)
    .bind(&farmer_ids)
    .bind(&names)
    .bind(&location_ids)
    .bind(&location_generations)
    .bind(&tile_xs)
    .bind(&tile_ys)
    .bind(&position_xs)
    .bind(&position_ys)
    .bind(&position_paused)
    .bind(&facings)
    .bind(&healths)
    .bind(&max_healths)
    .bind(&max_staminas)
    .bind(&max_items)
    .bind(&is_sittings)
    .bind(&revisions)
    .bind(&field_values_jsons)
    .bind(&profile_xmls)
    .execute(&mut **tx)
    .await
    .map_err(|err| StorageError::Query(err.to_string()))?;
    Ok(())
}

async fn fetch_world_row(
    tx: &mut Transaction<'_, Postgres>,
    world_id: &str,
) -> Result<Option<WorldRowData>, StorageError> {
    let row = sqlx::query(
        "SELECT world_id, schema_version, world_name, protocol_version, unique_id_for_this_game, \
                spawn_location, sim_now_ms, day_epoch, next_location_generation, \
                next_instance_seq, next_slot_id, snapshot_seq, year, season, day_of_month, \
                time_of_day, is_raining, next_day_is_raining, clock_manual_paused, \
                clock_accumulated_ms, clock_ten_minute_tick_ms, clock_auto_pause_when_empty, \
                use_separate_wallets, shared_money, source_kind, metadata_json \
         FROM worlds WHERE world_id = $1",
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
    tx: &mut Transaction<'_, Postgres>,
    world_id: &str,
) -> Result<Vec<LocationRowData>, StorageError> {
    let rows = sqlx::query(
        "SELECT location_id, is_outdoors, is_structure, location_kind, template_id, instance_seq, \
                owner_farmer_id, auto_cleanup_when_empty, generation, revision, message_count, \
                root_xml, root_clock_tick, field_values_json \
         FROM world_locations WHERE world_id = $1 ORDER BY location_id ASC",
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
    tx: &mut Transaction<'_, Postgres>,
    world_id: &str,
) -> Result<Vec<PlayerRowData>, StorageError> {
    let rows = sqlx::query(
        "SELECT farmer_id, name, location_id, location_generation, tile_x, tile_y, position_x, \
                position_y, position_paused, facing, health, max_health, max_stamina, max_items, \
                is_sitting, revision, field_values_json, profile_xml \
         FROM world_players WHERE world_id = $1 ORDER BY farmer_id ASC",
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

fn col<'r, T>(row: &'r PgRow, index: usize) -> Result<T, StorageError>
where
    T: sqlx::Decode<'r, Postgres> + sqlx::Type<Postgres>,
{
    row.try_get(index).map_err(|err| {
        StorageError::Query(format!("PostgreSQL column {index} decode error: {err}"))
    })
}
