//! Versioned, serializable [`WorldSnapshot`] model for atomic persistence and restart recovery
//! (`FR-07.1`, `FR-07.2`).
//!
//! Pure Sans-I/O data types with strict validation: rejects unsupported schema versions,
//! non-finite IEEE-754 floats, malformed or `<!DOCTYPE>` XML, invalid dates/times/directions,
//! duplicate location/farmer IDs, oversized opaque payloads, and deep `NetFields` nesting.

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use sdv_protocol::handshake::DEFAULT_MAX_DISCOVERY_SERVER_NAME_BYTES;
use sdv_protocol::netcode::{
    DEFAULT_MAX_CHANGES_PER_DELTA, DEFAULT_MAX_NETCODE_STRING_BYTES, NetFieldChange, NetFieldValue,
    NetFieldsDelta, NetRootDocument, XmlLimits,
};
use sdv_protocol::packets::FacingDirection;
use serde::{Deserialize, Serialize};

use crate::clock::{
    MAX_TEN_MINUTE_TICK_MS, MIN_TEN_MINUTE_TICK_MS, WorldDate, is_valid_time_of_day,
};
use crate::error::WorldError;
use crate::host::TeamWalletConfig;
use crate::location::LocationKind;
use crate::player::MAX_PLAYER_NAME_BYTES;
use crate::types::{FarmerId, LocationDefinition, LocationId};

/// Current supported [`WorldSnapshot`] schema version.
pub const WORLD_SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// Default persistent world identifier used when none is explicitly configured.
pub const DEFAULT_WORLD_ID: &str = "default";

/// Maximum UTF-8 byte length of a persistent `world_id`.
pub const MAX_WORLD_ID_BYTES: usize = 64;

/// Maximum UTF-8 byte length of `world_name` / `server_name` (matches SDV `DiscoveryResponse`).
pub const MAX_WORLD_NAME_BYTES: usize = DEFAULT_MAX_DISCOVERY_SERVER_NAME_BYTES;

/// Maximum UTF-8 byte length of serialized `metadata_json` on [`WorldMetadataSnapshot`].
pub const MAX_WORLD_METADATA_JSON_BYTES: usize = 64 * 1024;

/// Maximum nesting depth permitted inside [`PersistedNetFieldValue::Nested`].
pub const MAX_PERSISTED_NET_FIELD_DEPTH: usize = 16;

/// Maximum UTF-8 byte length permitted inside [`PersistedNetFieldValue::String`].
pub const MAX_PERSISTED_STRING_BYTES: usize = DEFAULT_MAX_NETCODE_STRING_BYTES;

/// Maximum field changes permitted inside a single [`PersistedNetFieldsDelta`].
pub const MAX_PERSISTED_CHANGES_PER_DELTA: usize = DEFAULT_MAX_CHANGES_PER_DELTA;

/// Maximum persisted `NetFields` entries permitted per location or player entity.
pub const MAX_PERSISTED_FIELDS_PER_ENTITY: usize = DEFAULT_MAX_CHANGES_PER_DELTA;

/// Maximum decoded byte length permitted inside [`PersistedNetFieldValue::Opaque`].
pub const MAX_PERSISTED_OPAQUE_BYTES: usize = 1024 * 1024;

/// Maximum UTF-8 byte length of nested `PersistedNetFieldsDelta::type_name` and `change.name`.
const MAX_PERSISTED_FIELD_NAME_BYTES: usize = 256;

/// Validates a world / server display name (non-empty, no control characters, `<= 256` bytes).
///
/// # Errors
///
/// Returns [`WorldError::InvalidConfig`] if `world_name` violates any constraint.
pub fn validate_world_name(world_name: &str) -> Result<(), WorldError> {
    if world_name.trim().is_empty() {
        return Err(WorldError::InvalidConfig {
            field: "server_name",
            reason: "world/server name must not be empty".to_owned(),
        });
    }
    if world_name.len() > MAX_WORLD_NAME_BYTES {
        return Err(WorldError::InvalidConfig {
            field: "server_name",
            reason: format!(
                "world/server name length {} exceeds limit {MAX_WORLD_NAME_BYTES}",
                world_name.len()
            ),
        });
    }
    if world_name.chars().any(char::is_control) {
        return Err(WorldError::InvalidConfig {
            field: "server_name",
            reason: "world/server name must not contain control characters".to_owned(),
        });
    }
    Ok(())
}

/// Validates a persistent `world_id` (non-empty, trimmed, `<= 64` bytes, no control characters).
///
/// # Errors
///
/// Returns [`WorldError::InvalidConfig`] if `world_id` violates any constraint.
pub fn validate_world_id(world_id: &str) -> Result<(), WorldError> {
    if world_id.is_empty() || world_id.trim() != world_id {
        return Err(WorldError::InvalidConfig {
            field: "world_id",
            reason: "world_id must be non-empty without leading or trailing whitespace".to_owned(),
        });
    }
    if world_id.len() > MAX_WORLD_ID_BYTES {
        return Err(WorldError::InvalidConfig {
            field: "world_id",
            reason: format!(
                "world_id length {} exceeds limit {MAX_WORLD_ID_BYTES}",
                world_id.len()
            ),
        });
    }
    if world_id.chars().any(char::is_control) {
        return Err(WorldError::InvalidConfig {
            field: "world_id",
            reason: "world_id must not contain control characters".to_owned(),
        });
    }
    Ok(())
}

/// Provenance label describing how a persisted world was originally created (`M3.5` / `M3.6`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorldSourceKind {
    /// Created and mutated directly by the live runtime simulation.
    #[default]
    Runtime,
    /// Generated programmatically by clean-room `valleyd world init` (`M3.6`).
    Init,
    /// Imported from a local vanilla Stardew Valley 1.6.15 XML save via `valleyd world import`
    /// (`M3.6`).
    Import,
}

impl WorldSourceKind {
    /// Returns the canonical database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Runtime => "runtime",
            Self::Init => "init",
            Self::Import => "import",
        }
    }

    /// Parses a canonical database string label into [`WorldSourceKind`].
    #[must_use]
    pub fn from_str_label(label: &str) -> Option<Self> {
        match label {
            "runtime" => Some(Self::Runtime),
            "init" => Some(Self::Init),
            "import" => Some(Self::Import),
            _ => None,
        }
    }
}

/// Lossless JSON-serializable representation of `sdv_protocol::netcode::NetFieldValue`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum PersistedNetFieldValue {
    /// Boolean value (`NetBool`).
    Bool(bool),
    /// Unsigned byte (`NetByte`).
    Byte(u8),
    /// Signed 32-bit integer (`NetInt`, `NetIntDelta`, `NetEnum`).
    Int32(i32),
    /// Signed 64-bit integer (`NetLong`).
    Int64(i64),
    /// Finite IEEE-754 32-bit float (`NetFloat`).
    Float32(f32),
    /// Finite IEEE-754 64-bit float (`NetDouble`).
    Float64(f64),
    /// UTF-8 string (`NetString`).
    String(String),
    /// Finite 2D floating-point vector (`NetVector2`).
    Vector2 {
        /// Horizontal coordinate.
        x: f32,
        /// Vertical coordinate.
        y: f32,
    },
    /// 2D integer grid point (`NetPoint`).
    Point {
        /// Horizontal grid coordinate.
        x: i32,
        /// Vertical grid coordinate.
        y: i32,
    },
    /// Packed RGBA color (`NetColor`).
    Color(u32),
    /// Nested `NetFields` delta.
    Nested(Box<PersistedNetFieldsDelta>),
    /// Lossless lowercase hex-encoded raw bytes for unmodeled/opaque `Net*` fields.
    Opaque(String),
}

/// Single persisted dirty field entry inside [`PersistedNetFieldsDelta`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedNetFieldChange {
    /// Zero-based `BitArray` schema index.
    pub index: usize,
    /// Schema field name.
    pub name: String,
    /// Persisted field value.
    pub value: PersistedNetFieldValue,
}

/// Serializable nested `NetFieldsDelta` stored inside [`PersistedNetFieldValue::Nested`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedNetFieldsDelta {
    /// Fully qualified CLR type name present in `ProtocolSchema`.
    pub type_name: String,
    /// Dirty field entries in ascending index order.
    pub changes: Vec<PersistedNetFieldChange>,
}

impl PersistedNetFieldsDelta {
    /// Converts a runtime [`NetFieldsDelta`] into a validated, JSON-serializable
    /// [`PersistedNetFieldsDelta`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::Snapshot`] if any field exceeds size/depth limits, has non-ascending
    /// indices, or contains non-finite floats.
    pub fn from_net_fields_delta(delta: &NetFieldsDelta) -> Result<Self, WorldError> {
        validate_persisted_delta_header(&delta.type_name, delta.changes.len())?;
        let mut changes = Vec::with_capacity(delta.changes.len());
        let mut prev_index = None;
        for ch in &delta.changes {
            validate_persisted_change_meta(ch.index, &ch.name, prev_index)?;
            prev_index = Some(ch.index);
            changes.push(PersistedNetFieldChange {
                index: ch.index,
                name: ch.name.clone(),
                value: PersistedNetFieldValue::from_net_field_value(&ch.value)?,
            });
        }
        Ok(Self {
            type_name: delta.type_name.clone(),
            changes,
        })
    }

    /// Converts this validated [`PersistedNetFieldsDelta`] back into a runtime [`NetFieldsDelta`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::Snapshot`] on validation failure (non-finite float, invalid hex,
    /// non-ascending field indices, oversized buffer, or excessive recursion depth).
    pub fn to_net_fields_delta(&self) -> Result<NetFieldsDelta, WorldError> {
        validate_persisted_delta_header(&self.type_name, self.changes.len())?;
        let mut changes = Vec::with_capacity(self.changes.len());
        let mut prev_index = None;
        for ch in &self.changes {
            validate_persisted_change_meta(ch.index, &ch.name, prev_index)?;
            prev_index = Some(ch.index);
            changes.push(NetFieldChange {
                index: ch.index,
                name: ch.name.clone(),
                value: ch.value.to_net_field_value()?,
            });
        }
        Ok(NetFieldsDelta {
            type_name: self.type_name.clone(),
            changes,
        })
    }
}

impl PersistedNetFieldValue {
    /// Converts a runtime [`NetFieldValue`] into a validated [`PersistedNetFieldValue`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::Snapshot`] if any floating-point value is non-finite, nesting depth
    /// exceeds [`MAX_PERSISTED_NET_FIELD_DEPTH`], or an opaque buffer exceeds
    /// [`MAX_PERSISTED_OPAQUE_BYTES`].
    pub fn from_net_field_value(value: &NetFieldValue) -> Result<Self, WorldError> {
        Self::from_net_field_value_inner(value, 0)
    }

    /// Converts this persisted value back into a runtime [`NetFieldValue`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::Snapshot`] on validation failure (non-finite float, invalid hex,
    /// oversized opaque buffer, or excessive recursion depth).
    pub fn to_net_field_value(&self) -> Result<NetFieldValue, WorldError> {
        self.to_net_field_value_inner(0)
    }

    /// Validates finiteness, hex formatting, opaque byte limits, and recursion depth.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::Snapshot`] if any invariant is violated.
    pub fn validate(&self) -> Result<(), WorldError> {
        self.validate_inner(0)
    }

    fn from_net_field_value_inner(value: &NetFieldValue, depth: usize) -> Result<Self, WorldError> {
        if depth > MAX_PERSISTED_NET_FIELD_DEPTH {
            return Err(WorldError::Snapshot(format!(
                "NetFieldValue nesting depth exceeded limit {MAX_PERSISTED_NET_FIELD_DEPTH}"
            )));
        }
        match value {
            NetFieldValue::Bool(v) => Ok(Self::Bool(*v)),
            NetFieldValue::Byte(v) => Ok(Self::Byte(*v)),
            NetFieldValue::Int32(v) => Ok(Self::Int32(*v)),
            NetFieldValue::Int64(v) => Ok(Self::Int64(*v)),
            NetFieldValue::Float32(v) => {
                if !v.is_finite() {
                    return Err(WorldError::Snapshot(
                        "non-finite Float32 cannot be persisted in snapshot".to_owned(),
                    ));
                }
                Ok(Self::Float32(*v))
            }
            NetFieldValue::Float64(v) => {
                if !v.is_finite() {
                    return Err(WorldError::Snapshot(
                        "non-finite Float64 cannot be persisted in snapshot".to_owned(),
                    ));
                }
                Ok(Self::Float64(*v))
            }
            NetFieldValue::String(s) => {
                if s.len() > MAX_PERSISTED_STRING_BYTES {
                    return Err(WorldError::Snapshot(format!(
                        "NetFieldValue::String length {} exceeds limit {MAX_PERSISTED_STRING_BYTES}",
                        s.len()
                    )));
                }
                Ok(Self::String(s.clone()))
            }
            NetFieldValue::Vector2 { x, y } => {
                if !x.is_finite() || !y.is_finite() {
                    return Err(WorldError::Snapshot(
                        "non-finite Vector2 cannot be persisted in snapshot".to_owned(),
                    ));
                }
                Ok(Self::Vector2 { x: *x, y: *y })
            }
            NetFieldValue::Point { x, y } => Ok(Self::Point { x: *x, y: *y }),
            NetFieldValue::Color(v) => Ok(Self::Color(*v)),
            NetFieldValue::Nested(inner) => {
                validate_persisted_delta_header(&inner.type_name, inner.changes.len())?;
                let mut changes = Vec::with_capacity(inner.changes.len());
                let mut prev_index = None;
                for ch in &inner.changes {
                    validate_persisted_change_meta(ch.index, &ch.name, prev_index)?;
                    prev_index = Some(ch.index);
                    changes.push(PersistedNetFieldChange {
                        index: ch.index,
                        name: ch.name.clone(),
                        value: Self::from_net_field_value_inner(&ch.value, depth + 1)?,
                    });
                }
                Ok(Self::Nested(Box::new(PersistedNetFieldsDelta {
                    type_name: inner.type_name.clone(),
                    changes,
                })))
            }
            NetFieldValue::Opaque(raw) => {
                if raw.len() > MAX_PERSISTED_OPAQUE_BYTES {
                    return Err(WorldError::Snapshot(format!(
                        "opaque NetFieldValue size {} exceeds limit {MAX_PERSISTED_OPAQUE_BYTES}",
                        raw.len()
                    )));
                }
                Ok(Self::Opaque(encode_hex(raw)))
            }
        }
    }

    fn to_net_field_value_inner(&self, depth: usize) -> Result<NetFieldValue, WorldError> {
        if depth > MAX_PERSISTED_NET_FIELD_DEPTH {
            return Err(WorldError::Snapshot(format!(
                "PersistedNetFieldValue nesting depth exceeded limit {MAX_PERSISTED_NET_FIELD_DEPTH}"
            )));
        }
        match self {
            Self::Bool(v) => Ok(NetFieldValue::Bool(*v)),
            Self::Byte(v) => Ok(NetFieldValue::Byte(*v)),
            Self::Int32(v) => Ok(NetFieldValue::Int32(*v)),
            Self::Int64(v) => Ok(NetFieldValue::Int64(*v)),
            Self::Float32(v) => {
                if !v.is_finite() {
                    return Err(WorldError::Snapshot(
                        "non-finite Float32 in snapshot".to_owned(),
                    ));
                }
                Ok(NetFieldValue::Float32(*v))
            }
            Self::Float64(v) => {
                if !v.is_finite() {
                    return Err(WorldError::Snapshot(
                        "non-finite Float64 in snapshot".to_owned(),
                    ));
                }
                Ok(NetFieldValue::Float64(*v))
            }
            Self::String(s) => {
                if s.len() > MAX_PERSISTED_STRING_BYTES {
                    return Err(WorldError::Snapshot(format!(
                        "PersistedNetFieldValue::String length {} exceeds limit {MAX_PERSISTED_STRING_BYTES}",
                        s.len()
                    )));
                }
                Ok(NetFieldValue::String(s.clone()))
            }
            Self::Vector2 { x, y } => {
                if !x.is_finite() || !y.is_finite() {
                    return Err(WorldError::Snapshot(
                        "non-finite Vector2 in snapshot".to_owned(),
                    ));
                }
                Ok(NetFieldValue::Vector2 { x: *x, y: *y })
            }
            Self::Point { x, y } => Ok(NetFieldValue::Point { x: *x, y: *y }),
            Self::Color(v) => Ok(NetFieldValue::Color(*v)),
            Self::Nested(inner) => {
                validate_persisted_delta_header(&inner.type_name, inner.changes.len())?;
                let mut changes = Vec::with_capacity(inner.changes.len());
                let mut prev_index: Option<usize> = None;
                for ch in &inner.changes {
                    validate_persisted_change_meta(ch.index, &ch.name, prev_index)?;
                    prev_index = Some(ch.index);
                    changes.push(NetFieldChange {
                        index: ch.index,
                        name: ch.name.clone(),
                        value: ch.value.to_net_field_value_inner(depth + 1)?,
                    });
                }
                Ok(NetFieldValue::Nested(Box::new(NetFieldsDelta {
                    type_name: inner.type_name.clone(),
                    changes,
                })))
            }
            Self::Opaque(hex) => {
                let bytes = decode_hex(hex, MAX_PERSISTED_OPAQUE_BYTES)?;
                Ok(NetFieldValue::Opaque(Bytes::from(bytes)))
            }
        }
    }

    fn validate_inner(&self, depth: usize) -> Result<(), WorldError> {
        if depth > MAX_PERSISTED_NET_FIELD_DEPTH {
            return Err(WorldError::Snapshot(format!(
                "PersistedNetFieldValue nesting depth exceeded limit {MAX_PERSISTED_NET_FIELD_DEPTH}"
            )));
        }
        match self {
            Self::Bool(_)
            | Self::Byte(_)
            | Self::Int32(_)
            | Self::Int64(_)
            | Self::Point { .. }
            | Self::Color(_) => Ok(()),
            Self::Float32(v) if !v.is_finite() => Err(WorldError::Snapshot(
                "non-finite Float32 in snapshot".to_owned(),
            )),
            Self::Float32(_) => Ok(()),
            Self::Float64(v) if !v.is_finite() => Err(WorldError::Snapshot(
                "non-finite Float64 in snapshot".to_owned(),
            )),
            Self::Float64(_) => Ok(()),
            Self::String(s) if s.len() > MAX_PERSISTED_STRING_BYTES => {
                Err(WorldError::Snapshot(format!(
                    "PersistedNetFieldValue::String length {} exceeds limit {MAX_PERSISTED_STRING_BYTES}",
                    s.len()
                )))
            }
            Self::String(_) => Ok(()),
            Self::Vector2 { x, y } if !x.is_finite() || !y.is_finite() => Err(
                WorldError::Snapshot("non-finite Vector2 in snapshot".to_owned()),
            ),
            Self::Vector2 { .. } => Ok(()),
            Self::Nested(inner) => {
                validate_persisted_delta_header(&inner.type_name, inner.changes.len())?;
                let mut prev_index: Option<usize> = None;
                for ch in &inner.changes {
                    validate_persisted_change_meta(ch.index, &ch.name, prev_index)?;
                    prev_index = Some(ch.index);
                    ch.value.validate_inner(depth + 1)?;
                }
                Ok(())
            }
            Self::Opaque(hex) => validate_hex_str(hex, MAX_PERSISTED_OPAQUE_BYTES),
        }
    }
}

/// Converts a runtime `BTreeMap<usize, NetFieldValue>` into its validated persisted form.
pub(crate) fn persist_field_map(
    fields: &BTreeMap<usize, NetFieldValue>,
) -> Result<BTreeMap<usize, PersistedNetFieldValue>, WorldError> {
    let mut out = BTreeMap::new();
    for (&idx, value) in fields {
        out.insert(idx, PersistedNetFieldValue::from_net_field_value(value)?);
    }
    Ok(out)
}

/// Converts a persisted `BTreeMap<usize, PersistedNetFieldValue>` back into runtime values.
pub(crate) fn restore_field_map(
    fields: &BTreeMap<usize, PersistedNetFieldValue>,
) -> Result<BTreeMap<usize, NetFieldValue>, WorldError> {
    let mut out = BTreeMap::new();
    for (&idx, value) in fields {
        out.insert(idx, value.to_net_field_value()?);
    }
    Ok(out)
}

/// Serializable metadata header for a [`WorldSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldMetadataSnapshot {
    /// Stable world identifier (primary key in `StorageBackend`, default `"default"`).
    pub world_id: String,
    /// Human-readable server / world display name.
    pub world_name: String,
    /// Stardew Valley `protocolVersion` this snapshot targets (e.g. `"1.6.15"`).
    pub protocol_version: String,
    /// Stable `NetWorldState.uniqueIdForThisGame` identifier.
    pub unique_id_for_this_game: i64,
    /// Public default spawn location identifier.
    pub spawn_location: LocationId,
    /// Monotonic virtual simulation clock timestamp (ms) at capture time.
    pub sim_now_ms: u64,
    /// Latest monotonic day-transition barrier epoch (`DaySyncCoordinator`).
    pub day_epoch: u64,
    /// Next monotonic location generation counter (`LocationRegistry`).
    pub next_location_generation: u64,
    /// Next monotonic interior instance sequence counter (`LocationRegistry`).
    pub next_instance_seq: u64,
    /// Next dynamic virtual login slot seed (`PlayerRegistry`).
    pub next_slot_id: i64,
    /// Monotonic durable snapshot sequence / state revision.
    pub snapshot_seq: u64,
    /// Provenance marker (`runtime`, `init`, or `import`).
    pub source_kind: WorldSourceKind,
    /// Extensible JSON object string for future `M3.6` import metadata (default `"{}"`).
    pub metadata_json: String,
}

/// Serializable state of [`crate::WorldClock`] and tomorrow's weather schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldClockSnapshot {
    /// Current Stardew Valley calendar date (`year`, `season`, `day_of_month`).
    pub date: WorldDate,
    /// Current Stardew Valley `timeOfDay` (`600..=2600` in 10-minute increments).
    pub time_of_day: i32,
    /// Whether it is currently raining (`NetWorldState.isRaining`).
    pub is_raining: bool,
    /// Whether the next day rollover is scheduled to be rainy.
    pub next_day_is_raining: bool,
    /// Whether manual admin clock pause is currently active.
    pub manual_paused: bool,
    /// Fractional virtual milliseconds accumulated toward the next 10-minute tick.
    pub accumulated_ms: u64,
    /// Real-time duration (ms) of one 10-minute in-game tick.
    pub ten_minute_tick_ms: u64,
    /// Whether clock progression pauses automatically when zero active players are online.
    pub auto_pause_when_empty: bool,
}

/// Serializable durable state of a persistent location or dynamic interior instance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocationSnapshot {
    /// Location identifier and indoor/outdoor structure classification.
    pub definition: LocationDefinition,
    /// Persistent vs dynamic interior instance lifecycle metadata (`template_id`, `owner`,
    /// `auto_cleanup_when_empty`, `instance_seq`).
    pub kind: LocationKind,
    /// Monotonic ABA-safe generation assigned when this location was registered/created.
    pub generation: u64,
    /// Number of non-empty `LocationDelta (6)` mutations applied.
    pub revision: u64,
    /// Number of `LocationMessage (7)` events routed inside this location.
    pub message_count: u64,
    /// Canonical UTF-8 `<GameLocation>` XML `NetRootDocument`.
    pub root_xml: String,
    /// Optional `NetRootDocument.clock_tick` metadata.
    pub root_clock_tick: Option<i32>,
    /// Authoritative `NetFields` values applied to this location.
    pub field_values: BTreeMap<usize, PersistedNetFieldValue>,
}

impl LocationSnapshot {
    /// Parses and validates [`Self::root_xml`] into a runtime [`NetRootDocument`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::Netcode`] if XML parsing or safety limits fail.
    pub fn to_net_root_document(&self) -> Result<NetRootDocument, WorldError> {
        let mut doc = NetRootDocument::parse_xml(&self.root_xml, XmlLimits::default())?;
        doc.clock_tick = self.root_clock_tick;
        Ok(doc)
    }
}

/// Durable player profile persisted across disconnects and server restarts (`FR-07.1`, `FR-07.2`).
///
/// Ephemeral network session identifiers (`SessionId`), lobby reservations, and movement burst
/// timers are intentionally excluded so restored worlds start with zero phantom active sessions
/// while preserving player progress for rejoin.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlayerProfile {
    /// Stable Stardew Valley farmer identifier (`UniqueMultiplayerID`).
    pub farmer_id: FarmerId,
    /// Sanitized display name.
    pub name: String,
    /// Last authoritative location identifier.
    pub location: LocationId,
    /// Authoritative [`crate::LocationState::generation`] at the time the player was last placed in
    /// [`Self::location`] (guards against offline ABA collisions if an interior instance ID is
    /// destroyed and recreated while the player is offline).
    #[serde(default)]
    pub location_generation: Option<u64>,
    /// Last authoritative tile X coordinate.
    pub tile_x: i32,
    /// Last authoritative tile Y coordinate.
    pub tile_y: i32,
    /// Last authoritative pixel X coordinate.
    pub position_x: f32,
    /// Last authoritative pixel Y coordinate.
    pub position_y: f32,
    /// Last authoritative `NetPosition.paused` flag.
    pub position_paused: bool,
    /// Last authoritative facing direction.
    pub facing: FacingDirection,
    /// Authoritative farmer health.
    pub health: i32,
    /// Authoritative farmer `maxHealth`.
    pub max_health: i32,
    /// Authoritative farmer `maxStamina`.
    pub max_stamina: i32,
    /// Authoritative farmer `maxItems`.
    pub max_items: i32,
    /// Authoritative farmer `isSitting` flag.
    pub is_sitting: bool,
    /// Number of validated `FarmerDelta (0)` mutations applied to this farmer.
    pub revision: u64,
    /// Validated `NetFields` values applied to this farmer.
    pub field_values: BTreeMap<usize, PersistedNetFieldValue>,
    /// Optional raw `<Farmer>` XML preserved for `M3.6` vanilla save import fidelity.
    pub profile_xml: Option<String>,
}

/// Complete versioned, deterministic snapshot of durable [`crate::World`] state (`FR-07.1`,
/// `FR-07.2`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorldSnapshot {
    /// Snapshot schema version (must equal [`WORLD_SNAPSHOT_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// World metadata, identifiers, and monotonic counters.
    pub meta: WorldMetadataSnapshot,
    /// Clock, calendar, weather, and next-day weather state.
    pub clock: WorldClockSnapshot,
    /// Shared/separate wallet state (`FarmerTeam`).
    pub wallet: TeamWalletConfig,
    /// Persistent locations and active dynamic interior instances, sorted by `LocationId`.
    pub locations: Vec<LocationSnapshot>,
    /// Durable player profiles (online and offline), sorted by `FarmerId`.
    pub players: Vec<PlayerProfile>,
}

impl WorldSnapshot {
    /// Validates all schema, range, finiteness, XML, and referential invariants of this snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError`] if any field is corrupted, incompatible, or out of bounds.
    pub fn validate(&self) -> Result<(), WorldError> {
        self.validate_with_xml_check(true)
    }

    /// Validates all snapshot invariants without re-parsing `root_xml` (used right after
    /// `World::capture_snapshot` where XML was freshly produced by `NetRootDocument::to_xml_string`).
    pub(crate) fn validate_without_xml_reparse(&self) -> Result<(), WorldError> {
        self.validate_with_xml_check(false)
    }

    fn validate_with_xml_check(&self, parse_xml: bool) -> Result<(), WorldError> {
        if self.schema_version != WORLD_SNAPSHOT_SCHEMA_VERSION {
            return Err(WorldError::Snapshot(format!(
                "unsupported snapshot schema_version {} (expected {WORLD_SNAPSHOT_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        validate_metadata(&self.meta)?;
        validate_clock(&self.clock)?;
        validate_locations(&self.meta, &self.locations, parse_xml)?;
        validate_players(&self.players, parse_xml)?;
        Ok(())
    }

    /// Serializes this validated snapshot to canonical UTF-8 JSON.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::Snapshot`] on validation or JSON serialization error.
    pub fn to_json_string(&self) -> Result<String, WorldError> {
        self.validate()?;
        serde_json::to_string(self).map_err(|err| {
            WorldError::Snapshot(format!("failed to serialize snapshot JSON: {err}"))
        })
    }

    /// Deserializes and validates a [`WorldSnapshot`] from UTF-8 JSON.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError`] if JSON parsing or snapshot invariant validation fails.
    pub fn from_json_str(raw: &str) -> Result<Self, WorldError> {
        let snapshot: Self = serde_json::from_str(raw)
            .map_err(|err| WorldError::Snapshot(format!("failed to parse snapshot JSON: {err}")))?;
        snapshot.validate()?;
        Ok(snapshot)
    }
}

fn validate_metadata(meta: &WorldMetadataSnapshot) -> Result<(), WorldError> {
    validate_world_id(&meta.world_id)?;
    validate_world_name(&meta.world_name)?;
    if meta.protocol_version.trim().is_empty()
        || meta.protocol_version.len() > 64
        || meta.protocol_version.chars().any(char::is_control)
    {
        return Err(WorldError::Snapshot(
            "snapshot protocol_version must be 1..=64 bytes without control characters".to_owned(),
        ));
    }
    if meta.next_location_generation == 0 {
        return Err(WorldError::Snapshot(
            "snapshot next_location_generation must be >= 1".to_owned(),
        ));
    }
    if meta.next_instance_seq == 0 {
        return Err(WorldError::Snapshot(
            "snapshot next_instance_seq must be >= 1".to_owned(),
        ));
    }
    if meta.metadata_json.len() > MAX_WORLD_METADATA_JSON_BYTES {
        return Err(WorldError::Snapshot(format!(
            "metadata_json size {} exceeds limit {MAX_WORLD_METADATA_JSON_BYTES}",
            meta.metadata_json.len()
        )));
    }
    let parsed: serde_json::Value = serde_json::from_str(&meta.metadata_json).map_err(|err| {
        WorldError::Snapshot(format!("snapshot metadata_json is not valid JSON: {err}"))
    })?;
    if !parsed.is_object() {
        return Err(WorldError::Snapshot(
            "snapshot metadata_json must be a JSON object".to_owned(),
        ));
    }
    Ok(())
}

fn validate_clock(clock: &WorldClockSnapshot) -> Result<(), WorldError> {
    let _ = WorldDate::new(clock.date.year, clock.date.season, clock.date.day_of_month)?;
    if !is_valid_time_of_day(clock.time_of_day) {
        return Err(WorldError::InvalidTimeOfDay(clock.time_of_day));
    }
    if !(MIN_TEN_MINUTE_TICK_MS..=MAX_TEN_MINUTE_TICK_MS).contains(&clock.ten_minute_tick_ms) {
        return Err(WorldError::InvalidConfig {
            field: "clock.ten_minute_tick_ms",
            reason: format!(
                "must be within {MIN_TEN_MINUTE_TICK_MS}..={MAX_TEN_MINUTE_TICK_MS} ms (got {})",
                clock.ten_minute_tick_ms
            ),
        });
    }
    if clock.accumulated_ms >= clock.ten_minute_tick_ms {
        return Err(WorldError::Snapshot(format!(
            "clock accumulated_ms ({}) must be < ten_minute_tick_ms ({})",
            clock.accumulated_ms, clock.ten_minute_tick_ms
        )));
    }
    Ok(())
}

fn validate_locations(
    meta: &WorldMetadataSnapshot,
    locations: &[LocationSnapshot],
    parse_xml: bool,
) -> Result<(), WorldError> {
    if locations.is_empty() {
        return Err(WorldError::Snapshot(
            "snapshot must contain at least one persistent location".to_owned(),
        ));
    }
    let mut persistent_indoor = BTreeSet::new();
    let mut persistent_all = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();

    for loc in locations {
        // Re-validate LocationId bounds in case deserialized directly from untrusted JSON/SQL.
        let _ = LocationId::new(loc.definition.id.as_str())?;
        loc.definition.validate()?;
        if !seen_ids.insert(loc.definition.id.clone()) {
            return Err(WorldError::Snapshot(format!(
                "duplicate location `{}` in snapshot",
                loc.definition.id
            )));
        }
        if loc.generation == 0 {
            return Err(WorldError::Snapshot(format!(
                "location `{}` has invalid generation 0",
                loc.definition.id
            )));
        }
        if loc.field_values.len() > MAX_PERSISTED_FIELDS_PER_ENTITY {
            return Err(WorldError::Snapshot(format!(
                "location `{}` field_values count {} exceeds limit {MAX_PERSISTED_FIELDS_PER_ENTITY}",
                loc.definition.id,
                loc.field_values.len()
            )));
        }
        if parse_xml {
            let _ = loc.to_net_root_document()?;
        }
        for val in loc.field_values.values() {
            val.validate()?;
        }
        if matches!(loc.kind, LocationKind::Persistent) {
            persistent_all.insert(loc.definition.id.clone());
            if loc.definition.is_instantiable_interior() {
                persistent_indoor.insert(loc.definition.id.clone());
            }
        }
    }

    if !persistent_all.contains(&meta.spawn_location) {
        return Err(WorldError::Snapshot(format!(
            "spawn_location `{}` is missing or not a persistent location in snapshot",
            meta.spawn_location
        )));
    }

    for loc in locations {
        if let LocationKind::InteriorInstance { template_id, .. } = &loc.kind {
            if loc.definition.is_outdoors || !loc.definition.is_structure {
                return Err(WorldError::Snapshot(format!(
                    "interior instance `{}` must have is_outdoors = false and is_structure = true",
                    loc.definition.id
                )));
            }
            if !persistent_indoor.contains(template_id) {
                return Err(WorldError::Snapshot(format!(
                    "interior instance `{}` references missing or non-indoor template `{template_id}`",
                    loc.definition.id
                )));
            }
        }
    }
    Ok(())
}

fn validate_players(players: &[PlayerProfile], parse_xml: bool) -> Result<(), WorldError> {
    let mut seen_farmers = BTreeSet::new();
    for player in players {
        if !seen_farmers.insert(player.farmer_id) {
            return Err(WorldError::Snapshot(format!(
                "duplicate farmer_id {} in snapshot",
                player.farmer_id
            )));
        }
        let _ = LocationId::new(player.location.as_str())?;
        if player.name.trim().is_empty()
            || player.name.len() > MAX_PLAYER_NAME_BYTES
            || player.name.chars().any(char::is_control)
        {
            return Err(WorldError::Snapshot(format!(
                "invalid player name for {}",
                player.farmer_id
            )));
        }
        if !player.position_x.is_finite() || !player.position_y.is_finite() {
            return Err(WorldError::Snapshot(format!(
                "non-finite coordinates for {}",
                player.farmer_id
            )));
        }
        if matches!(player.facing, FacingDirection::Unknown(_)) {
            return Err(WorldError::Snapshot(format!(
                "invalid facing direction for {}",
                player.farmer_id
            )));
        }
        if player.location_generation == Some(0) {
            return Err(WorldError::Snapshot(format!(
                "invalid location_generation 0 for {}",
                player.farmer_id
            )));
        }
        if player.health < 0
            || player.max_health <= 0
            || player.health > player.max_health
            || player.max_stamina <= 0
            || player.max_items <= 0
        {
            return Err(WorldError::Snapshot(format!(
                "invalid player stats for {}",
                player.farmer_id
            )));
        }
        if player.field_values.len() > MAX_PERSISTED_FIELDS_PER_ENTITY {
            return Err(WorldError::Snapshot(format!(
                "player {} field_values count {} exceeds limit {MAX_PERSISTED_FIELDS_PER_ENTITY}",
                player.farmer_id,
                player.field_values.len()
            )));
        }
        for val in player.field_values.values() {
            val.validate()?;
        }
        if parse_xml && let Some(xml) = &player.profile_xml {
            let _ = NetRootDocument::parse_xml(xml, XmlLimits::default())?;
        }
    }
    Ok(())
}

fn validate_persisted_delta_header(type_name: &str, change_len: usize) -> Result<(), WorldError> {
    if type_name.trim().is_empty()
        || type_name.len() > MAX_PERSISTED_FIELD_NAME_BYTES
        || type_name.chars().any(char::is_control)
    {
        return Err(WorldError::Snapshot(format!(
            "invalid nested PersistedNetFieldsDelta type_name `{type_name}`"
        )));
    }
    if change_len > MAX_PERSISTED_CHANGES_PER_DELTA {
        return Err(WorldError::Snapshot(format!(
            "nested PersistedNetFieldsDelta change count {change_len} exceeds limit {MAX_PERSISTED_CHANGES_PER_DELTA}"
        )));
    }
    Ok(())
}

fn validate_persisted_change_meta(
    index: usize,
    name: &str,
    prev_index: Option<usize>,
) -> Result<(), WorldError> {
    if name.len() > MAX_PERSISTED_FIELD_NAME_BYTES || name.chars().any(char::is_control) {
        return Err(WorldError::Snapshot(format!(
            "invalid nested PersistedNetFieldChange name `{name}`"
        )));
    }
    if let Some(prev) = prev_index
        && index <= prev
    {
        return Err(WorldError::Snapshot(format!(
            "nested PersistedNetFieldsDelta indices must be strictly ascending without duplicates (saw {index} after {prev})"
        )));
    }
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

fn validate_hex_str(hex: &str, max_bytes: usize) -> Result<(), WorldError> {
    if !hex.len().is_multiple_of(2) {
        return Err(WorldError::Snapshot(
            "opaque hex string has odd length".to_owned(),
        ));
    }
    let byte_len = hex.len() / 2;
    if byte_len > max_bytes {
        return Err(WorldError::Snapshot(format!(
            "opaque field length {byte_len} exceeds limit {max_bytes}"
        )));
    }
    for &b in hex.as_bytes() {
        let _ = hex_nibble(b)?;
    }
    Ok(())
}

fn decode_hex(hex: &str, max_bytes: usize) -> Result<Vec<u8>, WorldError> {
    validate_hex_str(hex, max_bytes)?;
    let raw = hex.as_bytes();
    let mut out = Vec::with_capacity(raw.len() / 2);
    let mut idx = 0;
    while idx < raw.len() {
        let hi = hex_nibble(raw[idx])?;
        let lo = hex_nibble(raw[idx + 1])?;
        out.push((hi << 4) | lo);
        idx += 2;
    }
    Ok(out)
}

fn hex_nibble(ch: u8) -> Result<u8, WorldError> {
    match ch {
        b'0'..=b'9' => Ok(ch - b'0'),
        b'a'..=b'f' => Ok(ch - b'a' + 10),
        b'A'..=b'F' => Ok(ch - b'A' + 10),
        _ => Err(WorldError::Snapshot(format!(
            "invalid hex character byte 0x{ch:02x} in opaque NetFieldValue"
        ))),
    }
}
