//! Shared SQLite and PostgreSQL queries for the `plugin_kv` and `entity_pdc` tables (`M4.1`).

use sqlx::postgres::{PgPool, PgRow};
use sqlx::sqlite::{SqlitePool, SqliteRow};
use sqlx::{Postgres, Row, Sqlite};

use super::codec::check_world_id;
use super::{EntityPdcRow, PluginKvRow, PluginStorageMutation, StorageError};

pub(crate) async fn sqlite_load_plugin_kv_all(
    pool: &SqlitePool,
    world_id: &str,
) -> Result<Vec<PluginKvRow>, StorageError> {
    check_world_id(world_id)?;
    let rows = sqlx::query(
        "SELECT plugin_id, storage_key, value_json, updated_seq \
         FROM plugin_kv WHERE world_id = ? ORDER BY plugin_id ASC, storage_key ASC",
    )
    .bind(world_id)
    .fetch_all(pool)
    .await
    .map_err(|err| StorageError::Query(err.to_string()))?;

    rows.iter().map(decode_sqlite_kv_row).collect()
}

pub(crate) async fn sqlite_get_plugin_kv(
    pool: &SqlitePool,
    world_id: &str,
    plugin_id: &str,
    key: &str,
) -> Result<Option<PluginKvRow>, StorageError> {
    check_world_id(world_id)?;
    let row = sqlx::query(
        "SELECT plugin_id, storage_key, value_json, updated_seq \
         FROM plugin_kv WHERE world_id = ? AND plugin_id = ? AND storage_key = ?",
    )
    .bind(world_id)
    .bind(plugin_id)
    .bind(key)
    .fetch_optional(pool)
    .await
    .map_err(|err| StorageError::Query(err.to_string()))?;

    row.as_ref().map(decode_sqlite_kv_row).transpose()
}

pub(crate) async fn sqlite_list_plugin_kv(
    pool: &SqlitePool,
    world_id: &str,
    plugin_id: &str,
) -> Result<Vec<PluginKvRow>, StorageError> {
    check_world_id(world_id)?;
    let rows = sqlx::query(
        "SELECT plugin_id, storage_key, value_json, updated_seq \
         FROM plugin_kv WHERE world_id = ? AND plugin_id = ? ORDER BY storage_key ASC",
    )
    .bind(world_id)
    .bind(plugin_id)
    .fetch_all(pool)
    .await
    .map_err(|err| StorageError::Query(err.to_string()))?;

    rows.iter().map(decode_sqlite_kv_row).collect()
}

pub(crate) async fn sqlite_load_entity_pdc_all(
    pool: &SqlitePool,
    world_id: &str,
) -> Result<Vec<EntityPdcRow>, StorageError> {
    check_world_id(world_id)?;
    let rows = sqlx::query(
        "SELECT target_kind, target_id, namespace, data_key, value_json \
         FROM entity_pdc WHERE world_id = ? \
         ORDER BY target_kind ASC, target_id ASC, namespace ASC, data_key ASC",
    )
    .bind(world_id)
    .fetch_all(pool)
    .await
    .map_err(|err| StorageError::Query(err.to_string()))?;

    rows.iter().map(decode_sqlite_pdc_row).collect()
}

pub(crate) async fn sqlite_get_entity_pdc(
    pool: &SqlitePool,
    world_id: &str,
    target_kind: &str,
    target_id: &str,
    namespace: &str,
    key: &str,
) -> Result<Option<EntityPdcRow>, StorageError> {
    check_world_id(world_id)?;
    let row = sqlx::query(
        "SELECT target_kind, target_id, namespace, data_key, value_json \
         FROM entity_pdc \
         WHERE world_id = ? AND target_kind = ? AND target_id = ? AND namespace = ? AND data_key = ?",
    )
    .bind(world_id)
    .bind(target_kind)
    .bind(target_id)
    .bind(namespace)
    .bind(key)
    .fetch_optional(pool)
    .await
    .map_err(|err| StorageError::Query(err.to_string()))?;

    row.as_ref().map(decode_sqlite_pdc_row).transpose()
}

pub(crate) async fn sqlite_list_entity_pdc(
    pool: &SqlitePool,
    world_id: &str,
    target_kind: &str,
    target_id: &str,
    namespace: &str,
) -> Result<Vec<EntityPdcRow>, StorageError> {
    check_world_id(world_id)?;
    let rows = sqlx::query(
        "SELECT target_kind, target_id, namespace, data_key, value_json \
         FROM entity_pdc \
         WHERE world_id = ? AND target_kind = ? AND target_id = ? AND namespace = ? \
         ORDER BY data_key ASC",
    )
    .bind(world_id)
    .bind(target_kind)
    .bind(target_id)
    .bind(namespace)
    .fetch_all(pool)
    .await
    .map_err(|err| StorageError::Query(err.to_string()))?;

    rows.iter().map(decode_sqlite_pdc_row).collect()
}

pub(crate) async fn sqlite_apply_plugin_mutations(
    pool: &SqlitePool,
    world_id: &str,
    mutations: &[PluginStorageMutation],
) -> Result<(), StorageError> {
    check_world_id(world_id)?;
    if mutations.is_empty() {
        return Ok(());
    }
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|err| StorageError::Query(err.to_string()))?;

    for mutation in mutations {
        match mutation {
            PluginStorageMutation::UpsertKv(row) => {
                let seq = seq_to_i64(row.updated_seq)?;
                sqlx::query(
                    "INSERT INTO plugin_kv (world_id, plugin_id, storage_key, value_json, updated_seq) \
                     VALUES (?, ?, ?, ?, ?) \
                     ON CONFLICT (world_id, plugin_id, storage_key) DO UPDATE SET \
                        value_json = excluded.value_json, \
                        updated_seq = excluded.updated_seq",
                )
                .bind(world_id)
                .bind(&row.plugin_id)
                .bind(&row.key)
                .bind(&row.value_json)
                .bind(seq)
                .execute(&mut *tx)
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;
            }
            PluginStorageMutation::DeleteKv { plugin_id, key } => {
                sqlx::query(
                    "DELETE FROM plugin_kv WHERE world_id = ? AND plugin_id = ? AND storage_key = ?",
                )
                .bind(world_id)
                .bind(plugin_id)
                .bind(key)
                .execute(&mut *tx)
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;
            }
            PluginStorageMutation::UpsertPdc(row) => {
                sqlx::query(
                    "INSERT INTO entity_pdc (world_id, target_kind, target_id, namespace, data_key, value_json) \
                     VALUES (?, ?, ?, ?, ?, ?) \
                     ON CONFLICT (world_id, target_kind, target_id, namespace, data_key) DO UPDATE SET \
                        value_json = excluded.value_json",
                )
                .bind(world_id)
                .bind(&row.target_kind)
                .bind(&row.target_id)
                .bind(&row.namespace)
                .bind(&row.key)
                .bind(&row.value_json)
                .execute(&mut *tx)
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;
            }
            PluginStorageMutation::DeletePdc {
                target_kind,
                target_id,
                namespace,
                key,
            } => {
                sqlx::query(
                    "DELETE FROM entity_pdc \
                     WHERE world_id = ? AND target_kind = ? AND target_id = ? AND namespace = ? AND data_key = ?",
                )
                .bind(world_id)
                .bind(target_kind)
                .bind(target_id)
                .bind(namespace)
                .bind(key)
                .execute(&mut *tx)
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;
            }
        }
    }

    tx.commit()
        .await
        .map_err(|err| StorageError::Query(err.to_string()))?;
    Ok(())
}

pub(crate) async fn pg_load_plugin_kv_all(
    pool: &PgPool,
    world_id: &str,
) -> Result<Vec<PluginKvRow>, StorageError> {
    check_world_id(world_id)?;
    let rows = sqlx::query(
        "SELECT plugin_id, storage_key, value_json, updated_seq \
         FROM plugin_kv WHERE world_id = $1 \
         ORDER BY plugin_id COLLATE \"C\" ASC, storage_key COLLATE \"C\" ASC",
    )
    .bind(world_id)
    .fetch_all(pool)
    .await
    .map_err(|err| StorageError::Query(err.to_string()))?;

    rows.iter().map(decode_pg_kv_row).collect()
}

pub(crate) async fn pg_get_plugin_kv(
    pool: &PgPool,
    world_id: &str,
    plugin_id: &str,
    key: &str,
) -> Result<Option<PluginKvRow>, StorageError> {
    check_world_id(world_id)?;
    let row = sqlx::query(
        "SELECT plugin_id, storage_key, value_json, updated_seq \
         FROM plugin_kv WHERE world_id = $1 AND plugin_id = $2 AND storage_key = $3",
    )
    .bind(world_id)
    .bind(plugin_id)
    .bind(key)
    .fetch_optional(pool)
    .await
    .map_err(|err| StorageError::Query(err.to_string()))?;

    row.as_ref().map(decode_pg_kv_row).transpose()
}

pub(crate) async fn pg_list_plugin_kv(
    pool: &PgPool,
    world_id: &str,
    plugin_id: &str,
) -> Result<Vec<PluginKvRow>, StorageError> {
    check_world_id(world_id)?;
    let rows = sqlx::query(
        "SELECT plugin_id, storage_key, value_json, updated_seq \
         FROM plugin_kv WHERE world_id = $1 AND plugin_id = $2 \
         ORDER BY storage_key COLLATE \"C\" ASC",
    )
    .bind(world_id)
    .bind(plugin_id)
    .fetch_all(pool)
    .await
    .map_err(|err| StorageError::Query(err.to_string()))?;

    rows.iter().map(decode_pg_kv_row).collect()
}

pub(crate) async fn pg_load_entity_pdc_all(
    pool: &PgPool,
    world_id: &str,
) -> Result<Vec<EntityPdcRow>, StorageError> {
    check_world_id(world_id)?;
    let rows = sqlx::query(
        "SELECT target_kind, target_id, namespace, data_key, value_json \
         FROM entity_pdc WHERE world_id = $1 \
         ORDER BY target_kind COLLATE \"C\" ASC, target_id COLLATE \"C\" ASC, \
                  namespace COLLATE \"C\" ASC, data_key COLLATE \"C\" ASC",
    )
    .bind(world_id)
    .fetch_all(pool)
    .await
    .map_err(|err| StorageError::Query(err.to_string()))?;

    rows.iter().map(decode_pg_pdc_row).collect()
}

pub(crate) async fn pg_get_entity_pdc(
    pool: &PgPool,
    world_id: &str,
    target_kind: &str,
    target_id: &str,
    namespace: &str,
    key: &str,
) -> Result<Option<EntityPdcRow>, StorageError> {
    check_world_id(world_id)?;
    let row = sqlx::query(
        "SELECT target_kind, target_id, namespace, data_key, value_json \
         FROM entity_pdc \
         WHERE world_id = $1 AND target_kind = $2 AND target_id = $3 AND namespace = $4 AND data_key = $5",
    )
    .bind(world_id)
    .bind(target_kind)
    .bind(target_id)
    .bind(namespace)
    .bind(key)
    .fetch_optional(pool)
    .await
    .map_err(|err| StorageError::Query(err.to_string()))?;

    row.as_ref().map(decode_pg_pdc_row).transpose()
}

pub(crate) async fn pg_list_entity_pdc(
    pool: &PgPool,
    world_id: &str,
    target_kind: &str,
    target_id: &str,
    namespace: &str,
) -> Result<Vec<EntityPdcRow>, StorageError> {
    check_world_id(world_id)?;
    let rows = sqlx::query(
        "SELECT target_kind, target_id, namespace, data_key, value_json \
         FROM entity_pdc \
         WHERE world_id = $1 AND target_kind = $2 AND target_id = $3 AND namespace = $4 \
         ORDER BY data_key COLLATE \"C\" ASC",
    )
    .bind(world_id)
    .bind(target_kind)
    .bind(target_id)
    .bind(namespace)
    .fetch_all(pool)
    .await
    .map_err(|err| StorageError::Query(err.to_string()))?;

    rows.iter().map(decode_pg_pdc_row).collect()
}

pub(crate) async fn pg_apply_plugin_mutations(
    pool: &PgPool,
    world_id: &str,
    mutations: &[PluginStorageMutation],
) -> Result<(), StorageError> {
    check_world_id(world_id)?;
    if mutations.is_empty() {
        return Ok(());
    }
    let mut tx = pool
        .begin()
        .await
        .map_err(|err| StorageError::Query(err.to_string()))?;

    for mutation in mutations {
        match mutation {
            PluginStorageMutation::UpsertKv(row) => {
                let seq = seq_to_i64(row.updated_seq)?;
                sqlx::query(
                    "INSERT INTO plugin_kv (world_id, plugin_id, storage_key, value_json, updated_seq) \
                     VALUES ($1, $2, $3, $4, $5) \
                     ON CONFLICT (world_id, plugin_id, storage_key) DO UPDATE SET \
                        value_json = EXCLUDED.value_json, \
                        updated_seq = EXCLUDED.updated_seq",
                )
                .bind(world_id)
                .bind(&row.plugin_id)
                .bind(&row.key)
                .bind(&row.value_json)
                .bind(seq)
                .execute(&mut *tx)
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;
            }
            PluginStorageMutation::DeleteKv { plugin_id, key } => {
                sqlx::query(
                    "DELETE FROM plugin_kv WHERE world_id = $1 AND plugin_id = $2 AND storage_key = $3",
                )
                .bind(world_id)
                .bind(plugin_id)
                .bind(key)
                .execute(&mut *tx)
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;
            }
            PluginStorageMutation::UpsertPdc(row) => {
                sqlx::query(
                    "INSERT INTO entity_pdc (world_id, target_kind, target_id, namespace, data_key, value_json) \
                     VALUES ($1, $2, $3, $4, $5, $6) \
                     ON CONFLICT (world_id, target_kind, target_id, namespace, data_key) DO UPDATE SET \
                        value_json = EXCLUDED.value_json",
                )
                .bind(world_id)
                .bind(&row.target_kind)
                .bind(&row.target_id)
                .bind(&row.namespace)
                .bind(&row.key)
                .bind(&row.value_json)
                .execute(&mut *tx)
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;
            }
            PluginStorageMutation::DeletePdc {
                target_kind,
                target_id,
                namespace,
                key,
            } => {
                sqlx::query(
                    "DELETE FROM entity_pdc \
                     WHERE world_id = $1 AND target_kind = $2 AND target_id = $3 AND namespace = $4 AND data_key = $5",
                )
                .bind(world_id)
                .bind(target_kind)
                .bind(target_id)
                .bind(namespace)
                .bind(key)
                .execute(&mut *tx)
                .await
                .map_err(|err| StorageError::Query(err.to_string()))?;
            }
        }
    }

    tx.commit()
        .await
        .map_err(|err| StorageError::Query(err.to_string()))?;
    Ok(())
}

fn seq_to_i64(seq: u64) -> Result<i64, StorageError> {
    i64::try_from(seq)
        .map_err(|_| StorageError::Integrity(format!("plugin_kv updated_seq {seq} overflows i64")))
}

fn seq_to_u64(seq: i64) -> Result<u64, StorageError> {
    u64::try_from(seq)
        .map_err(|_| StorageError::Integrity(format!("plugin_kv updated_seq {seq} is negative")))
}

fn decode_sqlite_kv_row(row: &SqliteRow) -> Result<PluginKvRow, StorageError> {
    let raw_seq: i64 = sqlite_col(row, 3)?;
    Ok(PluginKvRow {
        plugin_id: sqlite_col(row, 0)?,
        key: sqlite_col(row, 1)?,
        value_json: sqlite_col(row, 2)?,
        updated_seq: seq_to_u64(raw_seq)?,
    })
}

fn decode_sqlite_pdc_row(row: &SqliteRow) -> Result<EntityPdcRow, StorageError> {
    Ok(EntityPdcRow {
        target_kind: sqlite_col(row, 0)?,
        target_id: sqlite_col(row, 1)?,
        namespace: sqlite_col(row, 2)?,
        key: sqlite_col(row, 3)?,
        value_json: sqlite_col(row, 4)?,
    })
}

fn decode_pg_kv_row(row: &PgRow) -> Result<PluginKvRow, StorageError> {
    let raw_seq: i64 = pg_col(row, 3)?;
    Ok(PluginKvRow {
        plugin_id: pg_col(row, 0)?,
        key: pg_col(row, 1)?,
        value_json: pg_col(row, 2)?,
        updated_seq: seq_to_u64(raw_seq)?,
    })
}

fn decode_pg_pdc_row(row: &PgRow) -> Result<EntityPdcRow, StorageError> {
    Ok(EntityPdcRow {
        target_kind: pg_col(row, 0)?,
        target_id: pg_col(row, 1)?,
        namespace: pg_col(row, 2)?,
        key: pg_col(row, 3)?,
        value_json: pg_col(row, 4)?,
    })
}

fn sqlite_col<'r, T>(row: &'r SqliteRow, index: usize) -> Result<T, StorageError>
where
    T: sqlx::Decode<'r, Sqlite> + sqlx::Type<Sqlite>,
{
    row.try_get(index)
        .map_err(|err| StorageError::Query(format!("SQLite column {index} decode error: {err}")))
}

fn pg_col<'r, T>(row: &'r PgRow, index: usize) -> Result<T, StorageError>
where
    T: sqlx::Decode<'r, Postgres> + sqlx::Type<Postgres>,
{
    row.try_get(index).map_err(|err| {
        StorageError::Query(format!("PostgreSQL column {index} decode error: {err}"))
    })
}
