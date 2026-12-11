//! Namespace-isolated plugin key-value (`plugin_kv`) and Persistent Data Container (`entity_pdc`)
//! storage (`FR-08.1`).
//!
//! Provides:
//! - [`InMemoryPluginStorage`] + [`ScopedPluginStorage`] for zero-latency deterministic Sans-I/O
//!   reads/writes during world ticks with dirty-mutation tracking (`NFR 4.1`);
//! - [`SqlPluginStorage`] async persistence adapter over [`valleyd_world::StorageBackend`]
//!   (`SQLite` + `PostgreSQL` parity over `plugin_kv` and `entity_pdc`).

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use valleyd_world::{
    EntityPdcRow, FarmerId, LocationId, PluginKvRow, PluginStorageMutation, StorageBackend,
    validate_world_id,
};

use crate::error::PluginError;
use crate::manifest::validate_plugin_id;

/// Maximum UTF-8 byte length of a KV or PDC storage key.
pub const MAX_STORAGE_KEY_BYTES: usize = 128;

/// Maximum UTF-8 byte length of a storage namespace (`plugin_id`).
pub const MAX_STORAGE_NAMESPACE_BYTES: usize = 64;

/// Maximum UTF-8 byte length of a serialized JSON value stored in KV or PDC (`256 KiB`).
pub const MAX_STORAGE_VALUE_JSON_BYTES: usize = 256 * 1024;

/// Maximum UTF-8 byte length of a PDC `target_id` (or `Entity` kind/id).
pub const MAX_PDC_TARGET_ID_BYTES: usize = 128;

/// Target entity to which Persistent Data Container (`entity_pdc`) entries are attached.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "target_kind", rename_all = "snake_case")]
pub enum PdcTarget {
    /// Global world-scoped persistent data.
    World,
    /// Persistent data bound to a specific location or interior instance.
    Location(LocationId),
    /// Persistent data bound to a player's durable `FarmerId`.
    Player(FarmerId),
    /// Persistent data bound to a custom entity (e.g. chest, sign, building, quest).
    Entity {
        /// Entity category identifier (must not contain `:` or control characters).
        kind: String,
        /// Entity identifier unique within `kind`.
        id: String,
    },
}

impl PdcTarget {
    /// Encodes this target into its canonical `(target_kind, target_id)` database pair.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] or [`PluginError::StorageLimitExceeded`] if an
    /// `Entity` kind/id is malformed or oversized.
    pub fn to_db_pair(&self) -> Result<(String, String), PluginError> {
        match self {
            Self::World => Ok(("world".to_owned(), "world".to_owned())),
            Self::Location(loc) => Ok(("location".to_owned(), loc.as_str().to_owned())),
            Self::Player(farmer_id) => Ok(("player".to_owned(), farmer_id.0.to_string())),
            Self::Entity { kind, id } => {
                validate_entity_kind(kind)?;
                validate_trimmed_identifier("entity_id", id, MAX_PDC_TARGET_ID_BYTES)?;
                let combined = format!("{kind}:{id}");
                if combined.len() > MAX_PDC_TARGET_ID_BYTES {
                    return Err(PluginError::StorageLimitExceeded {
                        kind: "pdc_target_id",
                        len: combined.len(),
                        max: MAX_PDC_TARGET_ID_BYTES,
                    });
                }
                Ok(("entity".to_owned(), combined))
            }
        }
    }

    /// Decodes a `(target_kind, target_id)` database pair back into a [`PdcTarget`].
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] if the stored row has an invalid target format.
    pub fn from_db_pair(target_kind: &str, target_id: &str) -> Result<Self, PluginError> {
        match target_kind {
            "world" => {
                if target_id != "world" {
                    return Err(PluginError::StorageValidation {
                        reason: format!(
                            "invalid persisted world PDC target_id `{target_id}` (expected `world`)"
                        ),
                    });
                }
                Ok(Self::World)
            }
            "location" => {
                let loc =
                    LocationId::new(target_id).map_err(|err| PluginError::StorageValidation {
                        reason: format!("invalid persisted PDC location_id `{target_id}`: {err}"),
                    })?;
                Ok(Self::Location(loc))
            }
            "player" => {
                let id = target_id
                    .parse::<i64>()
                    .map_err(|_| PluginError::StorageValidation {
                        reason: format!("invalid persisted PDC farmer_id `{target_id}`"),
                    })?;
                Ok(Self::Player(FarmerId(id)))
            }
            "entity" => {
                let Some((kind, id)) = target_id.split_once(':') else {
                    return Err(PluginError::StorageValidation {
                        reason: format!(
                            "persisted entity PDC target_id `{target_id}` missing `kind:id` separator"
                        ),
                    });
                };
                validate_entity_kind(kind)?;
                validate_trimmed_identifier("entity_id", id, MAX_PDC_TARGET_ID_BYTES)?;
                Ok(Self::Entity {
                    kind: kind.to_owned(),
                    id: id.to_owned(),
                })
            }
            other => Err(PluginError::StorageValidation {
                reason: format!("unknown persisted PDC target_kind `{other}`"),
            }),
        }
    }
}

fn validate_entity_kind(kind: &str) -> Result<(), PluginError> {
    validate_trimmed_identifier("entity_kind", kind, 48)?;
    if kind.contains(':') {
        return Err(PluginError::StorageValidation {
            reason: "entity kind must not contain `:`".to_owned(),
        });
    }
    Ok(())
}

fn validate_trimmed_identifier(
    label: &'static str,
    value: &str,
    max_bytes: usize,
) -> Result<(), PluginError> {
    if value.is_empty() || value.trim() != value {
        return Err(PluginError::StorageValidation {
            reason: format!("{label} must be non-empty without leading or trailing whitespace"),
        });
    }
    if value.len() > max_bytes {
        return Err(PluginError::StorageLimitExceeded {
            kind: label,
            len: value.len(),
            max: max_bytes,
        });
    }
    if value.chars().any(char::is_control) {
        return Err(PluginError::StorageValidation {
            reason: format!("{label} must not contain control characters"),
        });
    }
    Ok(())
}

fn validate_storage_key(key: &str) -> Result<(), PluginError> {
    validate_trimmed_identifier("storage_key", key, MAX_STORAGE_KEY_BYTES)
}

fn validate_namespace(namespace: &str) -> Result<(), PluginError> {
    if namespace.len() > MAX_STORAGE_NAMESPACE_BYTES {
        return Err(PluginError::StorageLimitExceeded {
            kind: "namespace",
            len: namespace.len(),
            max: MAX_STORAGE_NAMESPACE_BYTES,
        });
    }
    validate_plugin_id(namespace).map_err(|err| PluginError::StorageValidation {
        reason: err.to_string(),
    })
}

fn serialize_bounded_json(value: &Value) -> Result<String, PluginError> {
    let json = serde_json::to_string(value).map_err(|err| PluginError::StorageValidation {
        reason: format!("failed to encode storage JSON: {err}"),
    })?;
    if json.len() > MAX_STORAGE_VALUE_JSON_BYTES {
        return Err(PluginError::StorageLimitExceeded {
            kind: "value_json",
            len: json.len(),
            max: MAX_STORAGE_VALUE_JSON_BYTES,
        });
    }
    Ok(json)
}

fn deserialize_bounded_json(raw: &str) -> Result<Value, PluginError> {
    if raw.len() > MAX_STORAGE_VALUE_JSON_BYTES {
        return Err(PluginError::StorageLimitExceeded {
            kind: "value_json",
            len: raw.len(),
            max: MAX_STORAGE_VALUE_JSON_BYTES,
        });
    }
    serde_json::from_str(raw).map_err(|err| PluginError::StorageValidation {
        reason: format!("failed to parse persisted JSON: {err}"),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredKvEntry {
    value: Value,
    value_json: String,
    updated_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredPdcEntry {
    value: Value,
    value_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum DirtyKey {
    Kv {
        plugin_id: String,
        key: String,
    },
    Pdc {
        target_kind: String,
        target_id: String,
        namespace: String,
        key: String,
    },
}

/// Deterministic in-memory KV + PDC storage with strict namespace isolation and dirty-batch
/// tracking for non-blocking background persistence (`FR-08.1`, `NFR 4.1`).
#[derive(Debug, Clone, Default)]
pub struct InMemoryPluginStorage {
    kv: BTreeMap<(String, String), StoredKvEntry>,
    pdc: BTreeMap<(String, String, String, String), StoredPdcEntry>,
    next_seq: u64,
    dirty: BTreeMap<DirtyKey, PluginStorageMutation>,
}

impl InMemoryPluginStorage {
    /// Creates an empty [`InMemoryPluginStorage`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a strictly namespace-isolated [`ScopedPluginStorage`] view bound to `plugin_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] if `plugin_id` is invalid.
    pub fn scope<'a>(
        &'a mut self,
        plugin_id: &'a str,
    ) -> Result<ScopedPluginStorage<'a>, PluginError> {
        validate_namespace(plugin_id)?;
        Ok(ScopedPluginStorage {
            plugin_id,
            inner: self,
        })
    }

    /// Returns the number of pending unflushed KV/PDC mutations accumulated since the last flush.
    #[must_use]
    pub fn dirty_count(&self) -> usize {
        self.dirty.len()
    }

    /// Snapshots all pending mutations in deterministic key order without clearing the dirty set.
    #[must_use]
    pub fn peek_dirty_mutations(&self) -> Vec<PluginStorageMutation> {
        self.dirty.values().cloned().collect()
    }

    /// Clears the pending dirty mutation journal after a confirmed database commit.
    pub fn clear_dirty(&mut self) {
        self.dirty.clear();
    }

    /// Hydrates an [`InMemoryPluginStorage`] from persisted `plugin_kv` and `entity_pdc` rows.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] or [`PluginError::StorageLimitExceeded`] if any
    /// persisted row contains invalid identifiers or JSON exceeding safety limits.
    pub fn from_persisted_rows(
        kv_rows: Vec<PluginKvRow>,
        pdc_rows: Vec<EntityPdcRow>,
    ) -> Result<Self, PluginError> {
        let mut storage = Self::new();
        for row in kv_rows {
            validate_namespace(&row.plugin_id)?;
            validate_storage_key(&row.key)?;
            if i64::try_from(row.updated_seq).is_err() {
                return Err(PluginError::StorageValidation {
                    reason: format!(
                        "persisted plugin_kv updated_seq {} exceeds i64::MAX",
                        row.updated_seq
                    ),
                });
            }
            let value = deserialize_bounded_json(&row.value_json)?;
            storage.next_seq = storage.next_seq.max(row.updated_seq);
            storage.kv.insert(
                (row.plugin_id, row.key),
                StoredKvEntry {
                    value,
                    value_json: row.value_json,
                    updated_seq: row.updated_seq,
                },
            );
        }
        for row in pdc_rows {
            let _ = PdcTarget::from_db_pair(&row.target_kind, &row.target_id)?;
            validate_namespace(&row.namespace)?;
            validate_storage_key(&row.key)?;
            let value = deserialize_bounded_json(&row.value_json)?;
            storage.pdc.insert(
                (row.target_kind, row.target_id, row.namespace, row.key),
                StoredPdcEntry {
                    value,
                    value_json: row.value_json,
                },
            );
        }
        Ok(storage)
    }

    fn set_kv_internal(
        &mut self,
        plugin_id: &str,
        key: &str,
        value: Value,
    ) -> Result<u64, PluginError> {
        validate_storage_key(key)?;
        let value_json = serialize_bounded_json(&value)?;
        let next = self
            .next_seq
            .checked_add(1)
            .filter(|&seq| i64::try_from(seq).is_ok())
            .ok_or_else(|| PluginError::StorageValidation {
                reason: "plugin_kv updated_seq reached i64::MAX limit".to_owned(),
            })?;
        self.next_seq = next;
        let seq = self.next_seq;
        self.kv.insert(
            (plugin_id.to_owned(), key.to_owned()),
            StoredKvEntry {
                value,
                value_json: value_json.clone(),
                updated_seq: seq,
            },
        );
        self.dirty.insert(
            DirtyKey::Kv {
                plugin_id: plugin_id.to_owned(),
                key: key.to_owned(),
            },
            PluginStorageMutation::UpsertKv(PluginKvRow {
                plugin_id: plugin_id.to_owned(),
                key: key.to_owned(),
                value_json,
                updated_seq: seq,
            }),
        );
        Ok(seq)
    }

    fn delete_kv_internal(&mut self, plugin_id: &str, key: &str) -> Result<bool, PluginError> {
        validate_storage_key(key)?;
        let existed = self
            .kv
            .remove(&(plugin_id.to_owned(), key.to_owned()))
            .is_some();
        self.dirty.insert(
            DirtyKey::Kv {
                plugin_id: plugin_id.to_owned(),
                key: key.to_owned(),
            },
            PluginStorageMutation::DeleteKv {
                plugin_id: plugin_id.to_owned(),
                key: key.to_owned(),
            },
        );
        Ok(existed)
    }

    fn set_pdc_internal(
        &mut self,
        namespace: &str,
        target: &PdcTarget,
        key: &str,
        value: Value,
    ) -> Result<(), PluginError> {
        validate_storage_key(key)?;
        let (target_kind, target_id) = target.to_db_pair()?;
        let value_json = serialize_bounded_json(&value)?;
        self.pdc.insert(
            (
                target_kind.clone(),
                target_id.clone(),
                namespace.to_owned(),
                key.to_owned(),
            ),
            StoredPdcEntry {
                value,
                value_json: value_json.clone(),
            },
        );
        self.dirty.insert(
            DirtyKey::Pdc {
                target_kind: target_kind.clone(),
                target_id: target_id.clone(),
                namespace: namespace.to_owned(),
                key: key.to_owned(),
            },
            PluginStorageMutation::UpsertPdc(EntityPdcRow {
                target_kind,
                target_id,
                namespace: namespace.to_owned(),
                key: key.to_owned(),
                value_json,
            }),
        );
        Ok(())
    }

    fn delete_pdc_internal(
        &mut self,
        namespace: &str,
        target: &PdcTarget,
        key: &str,
    ) -> Result<bool, PluginError> {
        validate_storage_key(key)?;
        let (target_kind, target_id) = target.to_db_pair()?;
        let existed = self
            .pdc
            .remove(&(
                target_kind.clone(),
                target_id.clone(),
                namespace.to_owned(),
                key.to_owned(),
            ))
            .is_some();
        self.dirty.insert(
            DirtyKey::Pdc {
                target_kind: target_kind.clone(),
                target_id: target_id.clone(),
                namespace: namespace.to_owned(),
                key: key.to_owned(),
            },
            PluginStorageMutation::DeletePdc {
                target_kind,
                target_id,
                namespace: namespace.to_owned(),
                key: key.to_owned(),
            },
        );
        Ok(existed)
    }
}

/// Strictly namespace-isolated KV and PDC view handed to a single plugin (`plugin_id`).
///
/// Plugins cannot address another plugin's KV keys or PDC namespace through this view.
pub struct ScopedPluginStorage<'a> {
    plugin_id: &'a str,
    inner: &'a mut InMemoryPluginStorage,
}

impl ScopedPluginStorage<'_> {
    /// Returns the fixed `plugin_id` namespace enforced by this view.
    #[must_use]
    pub const fn plugin_id(&self) -> &str {
        self.plugin_id
    }

    /// Reads a JSON value from this plugin's KV namespace.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] if `key` is invalid.
    pub fn get_kv(&self, key: &str) -> Result<Option<&Value>, PluginError> {
        validate_storage_key(key)?;
        Ok(self
            .inner
            .kv
            .get(&(self.plugin_id.to_owned(), key.to_owned()))
            .map(|entry| &entry.value))
    }

    /// Reads and deserializes a typed value from this plugin's KV namespace.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] on invalid key or JSON schema mismatch.
    pub fn get_kv_typed<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, PluginError> {
        let Some(value) = self.get_kv(key)? else {
            return Ok(None);
        };
        serde_json::from_value(value.clone())
            .map(Some)
            .map_err(|err| PluginError::StorageValidation {
                reason: format!("failed to decode KV `{key}`: {err}"),
            })
    }

    /// Writes a JSON value into this plugin's KV namespace and returns its monotonic `updated_seq`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] or [`PluginError::StorageLimitExceeded`].
    pub fn set_kv(&mut self, key: &str, value: Value) -> Result<u64, PluginError> {
        self.inner.set_kv_internal(self.plugin_id, key, value)
    }

    /// Serializes and writes a typed value into this plugin's KV namespace.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] or [`PluginError::StorageLimitExceeded`].
    pub fn set_kv_typed<T: Serialize>(&mut self, key: &str, value: &T) -> Result<u64, PluginError> {
        let json_val =
            serde_json::to_value(value).map_err(|err| PluginError::StorageValidation {
                reason: format!("failed to serialize KV `{key}`: {err}"),
            })?;
        self.set_kv(key, json_val)
    }

    /// Deletes a key from this plugin's KV namespace. Returns `true` if a value existed.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] if `key` is invalid.
    pub fn delete_kv(&mut self, key: &str) -> Result<bool, PluginError> {
        self.inner.delete_kv_internal(self.plugin_id, key)
    }

    /// Lists keys in this plugin's KV namespace in ascending order, optionally filtered by `prefix`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] if `prefix` contains control characters.
    pub fn list_kv_keys(&self, prefix: Option<&str>) -> Result<Vec<String>, PluginError> {
        if let Some(p) = prefix
            && p.chars().any(char::is_control)
        {
            return Err(PluginError::StorageValidation {
                reason: "KV key prefix must not contain control characters".to_owned(),
            });
        }
        let mut keys = Vec::new();
        for (pid, key) in self.inner.kv.keys() {
            if pid == self.plugin_id && prefix.is_none_or(|p| key.starts_with(p)) {
                keys.push(key.clone());
            }
        }
        Ok(keys)
    }

    /// Reads a JSON value from this plugin's PDC namespace on `target`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] or [`PluginError::StorageLimitExceeded`].
    pub fn get_pdc(&self, target: &PdcTarget, key: &str) -> Result<Option<&Value>, PluginError> {
        validate_storage_key(key)?;
        let (target_kind, target_id) = target.to_db_pair()?;
        Ok(self
            .inner
            .pdc
            .get(&(
                target_kind,
                target_id,
                self.plugin_id.to_owned(),
                key.to_owned(),
            ))
            .map(|entry| &entry.value))
    }

    /// Reads and deserializes a typed value from this plugin's PDC namespace on `target`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] or [`PluginError::StorageLimitExceeded`].
    pub fn get_pdc_typed<T: DeserializeOwned>(
        &self,
        target: &PdcTarget,
        key: &str,
    ) -> Result<Option<T>, PluginError> {
        let Some(value) = self.get_pdc(target, key)? else {
            return Ok(None);
        };
        serde_json::from_value(value.clone())
            .map(Some)
            .map_err(|err| PluginError::StorageValidation {
                reason: format!("failed to decode PDC `{key}`: {err}"),
            })
    }

    /// Writes a JSON value to this plugin's PDC namespace on `target`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] or [`PluginError::StorageLimitExceeded`].
    pub fn set_pdc(
        &mut self,
        target: &PdcTarget,
        key: &str,
        value: Value,
    ) -> Result<(), PluginError> {
        self.inner
            .set_pdc_internal(self.plugin_id, target, key, value)
    }

    /// Serializes and writes a typed value to this plugin's PDC namespace on `target`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] or [`PluginError::StorageLimitExceeded`].
    pub fn set_pdc_typed<T: Serialize>(
        &mut self,
        target: &PdcTarget,
        key: &str,
        value: &T,
    ) -> Result<(), PluginError> {
        let json_val =
            serde_json::to_value(value).map_err(|err| PluginError::StorageValidation {
                reason: format!("failed to serialize PDC `{key}`: {err}"),
            })?;
        self.set_pdc(target, key, json_val)
    }

    /// Deletes a key from this plugin's PDC namespace on `target`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] or [`PluginError::StorageLimitExceeded`].
    pub fn delete_pdc(&mut self, target: &PdcTarget, key: &str) -> Result<bool, PluginError> {
        self.inner.delete_pdc_internal(self.plugin_id, target, key)
    }

    /// Lists all keys stored by this plugin on `target` in ascending order.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] or [`PluginError::StorageLimitExceeded`].
    pub fn list_pdc_keys(&self, target: &PdcTarget) -> Result<Vec<String>, PluginError> {
        let (target_kind, target_id) = target.to_db_pair()?;
        let mut keys = Vec::new();
        for (tk, tid, ns, key) in self.inner.pdc.keys() {
            if tk == &target_kind && tid == &target_id && ns == self.plugin_id {
                keys.push(key.clone());
            }
        }
        Ok(keys)
    }
}

/// Asynchronous persistence adapter bridging [`InMemoryPluginStorage`] and direct KV/PDC queries
/// onto `valleyd_world::StorageBackend` (`SQLite` and `PostgreSQL`, tables `plugin_kv` &
/// `entity_pdc`).
#[derive(Clone)]
pub struct SqlPluginStorage {
    backend: Arc<dyn StorageBackend>,
    world_id: String,
}

impl SqlPluginStorage {
    /// Creates a [`SqlPluginStorage`] scoped to `world_id` on top of `backend`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] if `world_id` violates world ID constraints.
    pub fn new(
        backend: Arc<dyn StorageBackend>,
        world_id: impl Into<String>,
    ) -> Result<Self, PluginError> {
        let world_id = world_id.into();
        validate_world_id(&world_id).map_err(|err| PluginError::StorageValidation {
            reason: err.to_string(),
        })?;
        Ok(Self { backend, world_id })
    }

    /// Returns the bound `world_id`.
    #[must_use]
    pub fn world_id(&self) -> &str {
        &self.world_id
    }

    /// Loads all `plugin_kv` and `entity_pdc` rows for [`Self::world_id`] into a fresh
    /// [`InMemoryPluginStorage`] cache (restoring monotonic `updated_seq`).
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageBackend`] or [`PluginError::StorageValidation`].
    pub async fn load_into_memory(&self) -> Result<InMemoryPluginStorage, PluginError> {
        let kv_rows = self.backend.load_plugin_kv_all(&self.world_id).await?;
        let pdc_rows = self.backend.load_entity_pdc_all(&self.world_id).await?;
        InMemoryPluginStorage::from_persisted_rows(kv_rows, pdc_rows)
    }

    /// Atomically flushes all dirty KV/PDC mutations from `mem` inside a single SQL transaction,
    /// returning the number of persisted mutations. Preserves dirty state if the DB write fails.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageBackend`] on database failure.
    pub async fn flush_dirty(&self, mem: &mut InMemoryPluginStorage) -> Result<usize, PluginError> {
        let mutations = mem.peek_dirty_mutations();
        if mutations.is_empty() {
            return Ok(0);
        }
        let count = mutations.len();
        self.backend
            .apply_plugin_storage_mutations(&self.world_id, &mutations)
            .await?;
        mem.clear_dirty();
        Ok(count)
    }

    /// Reads a single KV JSON value directly from `plugin_kv`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`], [`PluginError::StorageLimitExceeded`], or
    /// [`PluginError::StorageBackend`].
    pub async fn get_kv(&self, plugin_id: &str, key: &str) -> Result<Option<Value>, PluginError> {
        validate_namespace(plugin_id)?;
        validate_storage_key(key)?;
        let row = self
            .backend
            .get_plugin_kv(&self.world_id, plugin_id, key)
            .await?;
        row.map(|r| deserialize_bounded_json(&r.value_json))
            .transpose()
    }

    /// Writes a single KV JSON value directly to `plugin_kv`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`], [`PluginError::StorageLimitExceeded`], or
    /// [`PluginError::StorageBackend`].
    pub async fn set_kv(
        &self,
        plugin_id: &str,
        key: &str,
        value: &Value,
        updated_seq: u64,
    ) -> Result<(), PluginError> {
        validate_namespace(plugin_id)?;
        validate_storage_key(key)?;
        let value_json = serialize_bounded_json(value)?;
        self.backend
            .apply_plugin_storage_mutations(
                &self.world_id,
                &[PluginStorageMutation::UpsertKv(PluginKvRow {
                    plugin_id: plugin_id.to_owned(),
                    key: key.to_owned(),
                    value_json,
                    updated_seq,
                })],
            )
            .await?;
        Ok(())
    }

    /// Deletes a single key from `plugin_kv`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] or [`PluginError::StorageBackend`].
    pub async fn delete_kv(&self, plugin_id: &str, key: &str) -> Result<(), PluginError> {
        validate_namespace(plugin_id)?;
        validate_storage_key(key)?;
        self.backend
            .apply_plugin_storage_mutations(
                &self.world_id,
                &[PluginStorageMutation::DeleteKv {
                    plugin_id: plugin_id.to_owned(),
                    key: key.to_owned(),
                }],
            )
            .await?;
        Ok(())
    }

    /// Lists all KV keys for `plugin_id` in ascending order.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] or [`PluginError::StorageBackend`].
    pub async fn list_kv_keys(&self, plugin_id: &str) -> Result<Vec<String>, PluginError> {
        validate_namespace(plugin_id)?;
        let rows = self
            .backend
            .list_plugin_kv(&self.world_id, plugin_id)
            .await?;
        Ok(rows.into_iter().map(|r| r.key).collect())
    }

    /// Reads a single PDC JSON value directly from `entity_pdc`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`], [`PluginError::StorageLimitExceeded`], or
    /// [`PluginError::StorageBackend`].
    pub async fn get_pdc(
        &self,
        namespace: &str,
        target: &PdcTarget,
        key: &str,
    ) -> Result<Option<Value>, PluginError> {
        validate_namespace(namespace)?;
        validate_storage_key(key)?;
        let (target_kind, target_id) = target.to_db_pair()?;
        let row = self
            .backend
            .get_entity_pdc(&self.world_id, &target_kind, &target_id, namespace, key)
            .await?;
        row.map(|r| deserialize_bounded_json(&r.value_json))
            .transpose()
    }

    /// Writes a single PDC JSON value directly to `entity_pdc`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`], [`PluginError::StorageLimitExceeded`], or
    /// [`PluginError::StorageBackend`].
    pub async fn set_pdc(
        &self,
        namespace: &str,
        target: &PdcTarget,
        key: &str,
        value: &Value,
    ) -> Result<(), PluginError> {
        validate_namespace(namespace)?;
        validate_storage_key(key)?;
        let (target_kind, target_id) = target.to_db_pair()?;
        let value_json = serialize_bounded_json(value)?;
        self.backend
            .apply_plugin_storage_mutations(
                &self.world_id,
                &[PluginStorageMutation::UpsertPdc(EntityPdcRow {
                    target_kind,
                    target_id,
                    namespace: namespace.to_owned(),
                    key: key.to_owned(),
                    value_json,
                })],
            )
            .await?;
        Ok(())
    }

    /// Deletes a single key from `entity_pdc`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] or [`PluginError::StorageBackend`].
    pub async fn delete_pdc(
        &self,
        namespace: &str,
        target: &PdcTarget,
        key: &str,
    ) -> Result<(), PluginError> {
        validate_namespace(namespace)?;
        validate_storage_key(key)?;
        let (target_kind, target_id) = target.to_db_pair()?;
        self.backend
            .apply_plugin_storage_mutations(
                &self.world_id,
                &[PluginStorageMutation::DeletePdc {
                    target_kind,
                    target_id,
                    namespace: namespace.to_owned(),
                    key: key.to_owned(),
                }],
            )
            .await?;
        Ok(())
    }

    /// Lists all PDC keys for `(namespace, target)` in ascending order.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::StorageValidation`] or [`PluginError::StorageBackend`].
    pub async fn list_pdc_keys(
        &self,
        namespace: &str,
        target: &PdcTarget,
    ) -> Result<Vec<String>, PluginError> {
        validate_namespace(namespace)?;
        let (target_kind, target_id) = target.to_db_pair()?;
        let rows = self
            .backend
            .list_entity_pdc(&self.world_id, &target_kind, &target_id, namespace)
            .await?;
        Ok(rows.into_iter().map(|r| r.key).collect())
    }
}
