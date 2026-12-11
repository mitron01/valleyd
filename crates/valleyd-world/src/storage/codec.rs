//! Shared row encoding, checked integer/float conversions, and snapshot assembly used by both
//! `SqliteStorage` and `PostgresStorage` to guarantee strict driver parity.

use std::collections::BTreeMap;

use sdv_protocol::handshake::Season;
use sdv_protocol::packets::FacingDirection;

use crate::clock::WorldDate;
use crate::host::TeamWalletConfig;
use crate::location::LocationKind;
use crate::snapshot::{
    LocationSnapshot, PersistedNetFieldValue, PlayerProfile, WorldClockSnapshot,
    WorldMetadataSnapshot, WorldSnapshot, WorldSourceKind, validate_world_id,
};
use crate::types::{FarmerId, LocationDefinition, LocationId};

use super::{StorageError, StoredWorldSummary};

pub(crate) struct WorldRowData {
    pub(crate) world_id: String,
    pub(crate) schema_version: i32,
    pub(crate) world_name: String,
    pub(crate) protocol_version: String,
    pub(crate) unique_id_for_this_game: i64,
    pub(crate) spawn_location: String,
    pub(crate) sim_now_ms: i64,
    pub(crate) day_epoch: i64,
    pub(crate) next_location_generation: i64,
    pub(crate) next_instance_seq: i64,
    pub(crate) next_slot_id: i64,
    pub(crate) snapshot_seq: i64,
    pub(crate) year: i32,
    pub(crate) season: String,
    pub(crate) day_of_month: i32,
    pub(crate) time_of_day: i32,
    pub(crate) is_raining: bool,
    pub(crate) next_day_is_raining: bool,
    pub(crate) clock_manual_paused: bool,
    pub(crate) clock_accumulated_ms: i64,
    pub(crate) clock_ten_minute_tick_ms: i64,
    pub(crate) clock_auto_pause_when_empty: bool,
    pub(crate) use_separate_wallets: bool,
    pub(crate) shared_money: i32,
    pub(crate) source_kind: String,
    pub(crate) metadata_json: String,
}

pub(crate) struct LocationRowData {
    pub(crate) location_id: String,
    pub(crate) is_outdoors: bool,
    pub(crate) is_structure: bool,
    pub(crate) location_kind: String,
    pub(crate) template_id: Option<String>,
    pub(crate) instance_seq: Option<i64>,
    pub(crate) owner_farmer_id: Option<i64>,
    pub(crate) auto_cleanup_when_empty: bool,
    pub(crate) generation: i64,
    pub(crate) revision: i64,
    pub(crate) message_count: i64,
    pub(crate) root_xml: String,
    pub(crate) root_clock_tick: Option<i32>,
    pub(crate) field_values_json: String,
}

pub(crate) struct PlayerRowData {
    pub(crate) farmer_id: i64,
    pub(crate) name: String,
    pub(crate) location_id: String,
    pub(crate) location_generation: Option<i64>,
    pub(crate) tile_x: i32,
    pub(crate) tile_y: i32,
    pub(crate) position_x: f64,
    pub(crate) position_y: f64,
    pub(crate) position_paused: bool,
    pub(crate) facing: i32,
    pub(crate) health: i32,
    pub(crate) max_health: i32,
    pub(crate) max_stamina: i32,
    pub(crate) max_items: i32,
    pub(crate) is_sitting: bool,
    pub(crate) revision: i64,
    pub(crate) field_values_json: String,
    pub(crate) profile_xml: Option<String>,
}

pub(crate) struct EncodedSnapshotRows {
    pub(crate) world: WorldRowData,
    pub(crate) locations: Vec<LocationRowData>,
    pub(crate) players: Vec<PlayerRowData>,
}

pub(crate) fn encode_snapshot(
    snapshot: &WorldSnapshot,
) -> Result<EncodedSnapshotRows, StorageError> {
    snapshot
        .validate()
        .map_err(|err| StorageError::Integrity(err.to_string()))?;

    let world = WorldRowData {
        world_id: snapshot.meta.world_id.clone(),
        schema_version: u32_to_i32("schema_version", snapshot.schema_version)?,
        world_name: snapshot.meta.world_name.clone(),
        protocol_version: snapshot.meta.protocol_version.clone(),
        unique_id_for_this_game: snapshot.meta.unique_id_for_this_game,
        spawn_location: snapshot.meta.spawn_location.as_str().to_owned(),
        sim_now_ms: u64_to_i64("sim_now_ms", snapshot.meta.sim_now_ms)?,
        day_epoch: u64_to_i64("day_epoch", snapshot.meta.day_epoch)?,
        next_location_generation: u64_to_i64(
            "next_location_generation",
            snapshot.meta.next_location_generation,
        )?,
        next_instance_seq: u64_to_i64("next_instance_seq", snapshot.meta.next_instance_seq)?,
        next_slot_id: snapshot.meta.next_slot_id,
        snapshot_seq: u64_to_i64("snapshot_seq", snapshot.meta.snapshot_seq)?,
        year: snapshot.clock.date.year,
        season: snapshot.clock.date.season.as_str().to_owned(),
        day_of_month: snapshot.clock.date.day_of_month,
        time_of_day: snapshot.clock.time_of_day,
        is_raining: snapshot.clock.is_raining,
        next_day_is_raining: snapshot.clock.next_day_is_raining,
        clock_manual_paused: snapshot.clock.manual_paused,
        clock_accumulated_ms: u64_to_i64("clock_accumulated_ms", snapshot.clock.accumulated_ms)?,
        clock_ten_minute_tick_ms: u64_to_i64(
            "clock_ten_minute_tick_ms",
            snapshot.clock.ten_minute_tick_ms,
        )?,
        clock_auto_pause_when_empty: snapshot.clock.auto_pause_when_empty,
        use_separate_wallets: snapshot.wallet.use_separate_wallets,
        shared_money: snapshot.wallet.shared_money,
        source_kind: snapshot.meta.source_kind.as_str().to_owned(),
        metadata_json: snapshot.meta.metadata_json.clone(),
    };

    let mut locations = Vec::with_capacity(snapshot.locations.len());
    for loc in &snapshot.locations {
        locations.push(encode_location_row(loc)?);
    }

    let mut players = Vec::with_capacity(snapshot.players.len());
    for player in &snapshot.players {
        players.push(encode_player_row(player)?);
    }

    Ok(EncodedSnapshotRows {
        world,
        locations,
        players,
    })
}

fn encode_location_row(loc: &LocationSnapshot) -> Result<LocationRowData, StorageError> {
    let (location_kind, template_id, instance_seq, owner_farmer_id, auto_cleanup_when_empty) =
        match &loc.kind {
            LocationKind::Persistent => ("persistent".to_owned(), None, None, None, false),
            LocationKind::InteriorInstance {
                template_id,
                instance_seq,
                owner,
                auto_cleanup_when_empty,
            } => (
                "interior_instance".to_owned(),
                Some(template_id.as_str().to_owned()),
                instance_seq
                    .map(|seq| u64_to_i64("instance_seq", seq))
                    .transpose()?,
                owner.map(|id| id.0),
                *auto_cleanup_when_empty,
            ),
        };
    Ok(LocationRowData {
        location_id: loc.definition.id.as_str().to_owned(),
        is_outdoors: loc.definition.is_outdoors,
        is_structure: loc.definition.is_structure,
        location_kind,
        template_id,
        instance_seq,
        owner_farmer_id,
        auto_cleanup_when_empty,
        generation: u64_to_i64("generation", loc.generation)?,
        revision: u64_to_i64("revision", loc.revision)?,
        message_count: u64_to_i64("message_count", loc.message_count)?,
        root_xml: loc.root_xml.clone(),
        root_clock_tick: loc.root_clock_tick,
        field_values_json: encode_field_values(&loc.field_values)?,
    })
}

fn encode_player_row(player: &PlayerProfile) -> Result<PlayerRowData, StorageError> {
    let location_generation = player
        .location_generation
        .map(|loc_gen| u64_to_i64("player.location_generation", loc_gen))
        .transpose()?;
    Ok(PlayerRowData {
        farmer_id: player.farmer_id.0,
        name: player.name.clone(),
        location_id: player.location.as_str().to_owned(),
        location_generation,
        tile_x: player.tile_x,
        tile_y: player.tile_y,
        position_x: f64::from(player.position_x),
        position_y: f64::from(player.position_y),
        position_paused: player.position_paused,
        facing: i32::from(player.facing.to_wire()),
        health: player.health,
        max_health: player.max_health,
        max_stamina: player.max_stamina,
        max_items: player.max_items,
        is_sitting: player.is_sitting,
        revision: u64_to_i64("player.revision", player.revision)?,
        field_values_json: encode_field_values(&player.field_values)?,
        profile_xml: player.profile_xml.clone(),
    })
}

pub(crate) fn decode_snapshot(
    world: WorldRowData,
    location_rows: Vec<LocationRowData>,
    player_rows: Vec<PlayerRowData>,
) -> Result<WorldSnapshot, StorageError> {
    let schema_version = i32_to_u32("schema_version", world.schema_version)?;
    let spawn_location = LocationId::new(world.spawn_location)
        .map_err(|err| StorageError::Integrity(err.to_string()))?;
    let season = parse_season(&world.season)?;
    let date = WorldDate::new(world.year, season, world.day_of_month)
        .map_err(|err| StorageError::Integrity(err.to_string()))?;
    let source_kind = WorldSourceKind::from_str_label(&world.source_kind).ok_or_else(|| {
        StorageError::Integrity(format!("unknown world source_kind `{}`", world.source_kind))
    })?;

    let mut locations = Vec::with_capacity(location_rows.len());
    for row in location_rows {
        locations.push(decode_location_row(row)?);
    }

    let mut players = Vec::with_capacity(player_rows.len());
    for row in player_rows {
        players.push(decode_player_row(row)?);
    }

    let snapshot = WorldSnapshot {
        schema_version,
        meta: WorldMetadataSnapshot {
            world_id: world.world_id,
            world_name: world.world_name,
            protocol_version: world.protocol_version,
            unique_id_for_this_game: world.unique_id_for_this_game,
            spawn_location,
            sim_now_ms: i64_to_u64("sim_now_ms", world.sim_now_ms)?,
            day_epoch: i64_to_u64("day_epoch", world.day_epoch)?,
            next_location_generation: i64_to_u64(
                "next_location_generation",
                world.next_location_generation,
            )?,
            next_instance_seq: i64_to_u64("next_instance_seq", world.next_instance_seq)?,
            next_slot_id: world.next_slot_id,
            snapshot_seq: i64_to_u64("snapshot_seq", world.snapshot_seq)?,
            source_kind,
            metadata_json: world.metadata_json,
        },
        clock: WorldClockSnapshot {
            date,
            time_of_day: world.time_of_day,
            is_raining: world.is_raining,
            next_day_is_raining: world.next_day_is_raining,
            manual_paused: world.clock_manual_paused,
            accumulated_ms: i64_to_u64("clock_accumulated_ms", world.clock_accumulated_ms)?,
            ten_minute_tick_ms: i64_to_u64(
                "clock_ten_minute_tick_ms",
                world.clock_ten_minute_tick_ms,
            )?,
            auto_pause_when_empty: world.clock_auto_pause_when_empty,
        },
        wallet: TeamWalletConfig {
            use_separate_wallets: world.use_separate_wallets,
            shared_money: world.shared_money,
        },
        locations,
        players,
    };

    snapshot
        .validate()
        .map_err(|err| StorageError::Integrity(err.to_string()))?;
    Ok(snapshot)
}

fn decode_location_row(row: LocationRowData) -> Result<LocationSnapshot, StorageError> {
    let id =
        LocationId::new(row.location_id).map_err(|err| StorageError::Integrity(err.to_string()))?;
    let kind = match row.location_kind.as_str() {
        "persistent" => LocationKind::Persistent,
        "interior_instance" => {
            let raw_template = row.template_id.ok_or_else(|| {
                StorageError::Integrity(format!(
                    "interior_instance `{id}` is missing template_id column"
                ))
            })?;
            let template_id = LocationId::new(raw_template)
                .map_err(|err| StorageError::Integrity(err.to_string()))?;
            let instance_seq = row
                .instance_seq
                .map(|seq| i64_to_u64("instance_seq", seq))
                .transpose()?;
            LocationKind::InteriorInstance {
                template_id,
                instance_seq,
                owner: row.owner_farmer_id.map(FarmerId),
                auto_cleanup_when_empty: row.auto_cleanup_when_empty,
            }
        }
        other => {
            return Err(StorageError::Integrity(format!(
                "unknown location_kind `{other}` for `{id}`"
            )));
        }
    };
    Ok(LocationSnapshot {
        definition: LocationDefinition {
            id,
            is_outdoors: row.is_outdoors,
            is_structure: row.is_structure,
        },
        kind,
        generation: i64_to_u64("generation", row.generation)?,
        revision: i64_to_u64("revision", row.revision)?,
        message_count: i64_to_u64("message_count", row.message_count)?,
        root_xml: row.root_xml,
        root_clock_tick: row.root_clock_tick,
        field_values: decode_field_values(&row.field_values_json)?,
    })
}

fn decode_player_row(row: PlayerRowData) -> Result<PlayerProfile, StorageError> {
    let location =
        LocationId::new(row.location_id).map_err(|err| StorageError::Integrity(err.to_string()))?;
    let location_generation = row
        .location_generation
        .map(|loc_gen| i64_to_u64("player.location_generation", loc_gen))
        .transpose()?;
    Ok(PlayerProfile {
        farmer_id: FarmerId(row.farmer_id),
        name: row.name,
        location,
        location_generation,
        tile_x: row.tile_x,
        tile_y: row.tile_y,
        position_x: f64_to_f32_finite("position_x", row.position_x)?,
        position_y: f64_to_f32_finite("position_y", row.position_y)?,
        position_paused: row.position_paused,
        facing: parse_facing(row.facing)?,
        health: row.health,
        max_health: row.max_health,
        max_stamina: row.max_stamina,
        max_items: row.max_items,
        is_sitting: row.is_sitting,
        revision: i64_to_u64("player.revision", row.revision)?,
        field_values: decode_field_values(&row.field_values_json)?,
        profile_xml: row.profile_xml,
    })
}

pub(crate) struct SummaryRowInput {
    pub(crate) world_id: String,
    pub(crate) schema_version: i32,
    pub(crate) world_name: String,
    pub(crate) protocol_version: String,
    pub(crate) snapshot_seq: i64,
    pub(crate) year: i32,
    pub(crate) season: String,
    pub(crate) day_of_month: i32,
    pub(crate) time_of_day: i32,
    pub(crate) location_count: i64,
    pub(crate) player_count: i64,
}

pub(crate) fn decode_summary_row(
    input: SummaryRowInput,
) -> Result<StoredWorldSummary, StorageError> {
    let season = parse_season(&input.season)?;
    let date = WorldDate::new(input.year, season, input.day_of_month)
        .map_err(|err| StorageError::Integrity(err.to_string()))?;
    let location_count = usize::try_from(input.location_count).map_err(|_| {
        StorageError::Integrity(format!(
            "invalid negative location_count {}",
            input.location_count
        ))
    })?;
    let player_count = usize::try_from(input.player_count).map_err(|_| {
        StorageError::Integrity(format!(
            "invalid negative player_count {}",
            input.player_count
        ))
    })?;
    Ok(StoredWorldSummary {
        world_id: input.world_id,
        schema_version: i32_to_u32("schema_version", input.schema_version)?,
        world_name: input.world_name,
        protocol_version: input.protocol_version,
        snapshot_seq: i64_to_u64("snapshot_seq", input.snapshot_seq)?,
        date,
        time_of_day: input.time_of_day,
        location_count,
        player_count,
    })
}

pub(crate) fn check_world_id(world_id: &str) -> Result<(), StorageError> {
    validate_world_id(world_id).map_err(|err| StorageError::InvalidConfig {
        field: "world_id",
        reason: err.to_string(),
    })
}

fn u64_to_i64(field: &'static str, value: u64) -> Result<i64, StorageError> {
    i64::try_from(value).map_err(|_| {
        StorageError::Integrity(format!("field `{field}` value {value} overflows i64"))
    })
}

fn i64_to_u64(field: &'static str, value: i64) -> Result<u64, StorageError> {
    u64::try_from(value)
        .map_err(|_| StorageError::Integrity(format!("field `{field}` has negative value {value}")))
}

fn u32_to_i32(field: &'static str, value: u32) -> Result<i32, StorageError> {
    i32::try_from(value).map_err(|_| {
        StorageError::Integrity(format!("field `{field}` value {value} overflows i32"))
    })
}

fn i32_to_u32(field: &'static str, value: i32) -> Result<u32, StorageError> {
    u32::try_from(value)
        .map_err(|_| StorageError::Integrity(format!("field `{field}` has negative value {value}")))
}

fn f64_to_f32_finite(field: &'static str, value: f64) -> Result<f32, StorageError> {
    if !value.is_finite() || value < f64::from(f32::MIN) || value > f64::from(f32::MAX) {
        return Err(StorageError::Integrity(format!(
            "field `{field}` has non-finite or out-of-range f32 value {value}"
        )));
    }
    Ok(value as f32)
}

fn parse_season(raw: &str) -> Result<Season, StorageError> {
    match raw.to_ascii_lowercase().as_str() {
        "spring" => Ok(Season::Spring),
        "summer" => Ok(Season::Summer),
        "fall" => Ok(Season::Fall),
        "winter" => Ok(Season::Winter),
        _ => Err(StorageError::Integrity(format!(
            "invalid persisted season `{raw}`"
        ))),
    }
}

fn parse_facing(raw: i32) -> Result<FacingDirection, StorageError> {
    let byte = u8::try_from(raw)
        .map_err(|_| StorageError::Integrity(format!("invalid persisted facing `{raw}`")))?;
    let dir = FacingDirection::from_wire(byte);
    if matches!(dir, FacingDirection::Unknown(_)) {
        return Err(StorageError::Integrity(format!(
            "invalid persisted facing `{raw}`"
        )));
    }
    Ok(dir)
}

fn encode_field_values(
    fields: &BTreeMap<usize, PersistedNetFieldValue>,
) -> Result<String, StorageError> {
    let json = serde_json::to_string(fields).map_err(|err| {
        StorageError::Serialization(format!("failed to serialize field_values JSON: {err}"))
    })?;
    if json.len() > MAX_FIELD_VALUES_JSON_BYTES {
        return Err(StorageError::Integrity(format!(
            "serialized field_values_json length {} exceeds limit {MAX_FIELD_VALUES_JSON_BYTES}",
            json.len()
        )));
    }
    Ok(json)
}

/// Hard cap on serialized `field_values_json` size prior to JSON deserialization (anti-OOM).
const MAX_FIELD_VALUES_JSON_BYTES: usize = 4 * 1024 * 1024;

fn decode_field_values(raw: &str) -> Result<BTreeMap<usize, PersistedNetFieldValue>, StorageError> {
    if raw.len() > MAX_FIELD_VALUES_JSON_BYTES {
        return Err(StorageError::Integrity(format!(
            "persisted field_values_json length {} exceeds limit {MAX_FIELD_VALUES_JSON_BYTES}",
            raw.len()
        )));
    }
    let map: BTreeMap<usize, PersistedNetFieldValue> =
        serde_json::from_str(raw).map_err(|err| {
            StorageError::Serialization(format!("failed to parse field_values JSON: {err}"))
        })?;
    for val in map.values() {
        val.validate()
            .map_err(|err| StorageError::Integrity(err.to_string()))?;
    }
    Ok(map)
}
