//! Clean-room starter world generator (`world init`, `FR-07.4`).
//!
//! Produces deterministic, validated [`WorldSnapshot`] instances with clean-room `<GameLocation>`
//! XML documents (`NetRootDocument`) suitable for CI, automated testing, and custom servers built
//! from scratch without any game assets or copyrighted save files.

use std::collections::{BTreeMap, BTreeSet};

use sdv_protocol::TARGET_GAME_VERSION;
use sdv_protocol::netcode::{NetRootDocument, XmlElement, XmlLimits, validate_xml_name};
use serde::{Deserialize, Serialize};

use crate::clock::{
    DEFAULT_TEN_MINUTE_TICK_MS, MAX_TEN_MINUTE_TICK_MS, MIN_TEN_MINUTE_TICK_MS, START_OF_DAY_TIME,
    WorldDate, is_valid_time_of_day,
};
use crate::host::{DEFAULT_VIRTUAL_HOST_LOCATION, TeamWalletConfig};
use crate::location::LocationKind;
use crate::snapshot::{
    DEFAULT_WORLD_ID, LocationSnapshot, WORLD_SNAPSHOT_SCHEMA_VERSION, WorldClockSnapshot,
    WorldMetadataSnapshot, WorldSnapshot, WorldSourceKind, validate_world_id, validate_world_name,
};
use crate::types::{LocationDefinition, LocationId};
use crate::world::{DEFAULT_SERVER_NAME, DEFAULT_SPAWN_LOCATION};

use super::{
    BootstrapError, FarmType, StarterWorldGenerator, WORLD_PROVENANCE_SCHEMA_VERSION,
    WorldProvenanceMetadata,
};

/// Default clean-room farm name assigned by `world init`.
pub const DEFAULT_FARM_NAME: &str = "Valley";

/// Maximum UTF-8 byte length of a starter farm display name.
pub const MAX_FARM_NAME_BYTES: usize = 64;

/// XML Schema instance namespace emitted on clean-room `<GameLocation>` elements.
const XSI_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";

/// XML Schema namespace emitted on clean-room `<GameLocation>` elements.
const XSD_NS: &str = "http://www.w3.org/2001/XMLSchema";

/// Declarative location descriptor used by [`StarterWorldPreset::Custom`] and built-in presets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarterLocationSpec {
    /// Public location identifier and outdoor/indoor classification.
    pub definition: LocationDefinition,
    /// Optional `xsi:type` subtype tag (e.g. `"Farm"`, `"FarmHouse"`, `"Town"`).
    pub xsi_type: Option<String>,
    /// Optional Stardew Valley map asset path reference (e.g. `"Maps\\Town"`).
    pub map_path: Option<String>,
    /// Marks `<isFarm>true</isFarm>` on the generated `<GameLocation>` element.
    pub is_farm: bool,
}

impl StarterLocationSpec {
    /// Defines an outdoor public starter location.
    #[must_use]
    pub const fn outdoors(id: LocationId) -> Self {
        Self {
            definition: LocationDefinition::outdoors(id),
            xsi_type: None,
            map_path: None,
            is_farm: false,
        }
    }

    /// Defines a permanent indoor starter location (`is_outdoors = false`, `is_structure = false`,
    /// usable as an interior instancing template, e.g. `"FarmHouse"`, `"Saloon"`).
    #[must_use]
    pub const fn indoors(id: LocationId) -> Self {
        Self {
            definition: LocationDefinition::indoors(id),
            xsi_type: None,
            map_path: None,
            is_farm: false,
        }
    }

    /// Defines a building structure starter location (`is_outdoors = false`, `is_structure = true`,
    /// e.g. `"Cabin"`, `"Shed"`).
    #[must_use]
    pub const fn structure(id: LocationId) -> Self {
        Self {
            definition: LocationDefinition::structure(id),
            xsi_type: None,
            map_path: None,
            is_farm: false,
        }
    }

    /// Sets the `xsi:type` attribute emitted on `<GameLocation>`.
    #[must_use]
    pub fn with_xsi_type(mut self, xsi_type: impl Into<String>) -> Self {
        self.xsi_type = Some(xsi_type.into());
        self
    }

    /// Sets the `<mapPath>` reference emitted inside `<GameLocation>`.
    #[must_use]
    pub fn with_map_path(mut self, map_path: impl Into<String>) -> Self {
        self.map_path = Some(map_path.into());
        self
    }

    /// Marks whether `<isFarm>` is `true` for this location.
    #[must_use]
    pub const fn with_is_farm(mut self, is_farm: bool) -> Self {
        self.is_farm = is_farm;
        self
    }
}

/// Built-in or custom location layout preset for clean-room `world init`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "locations", rename_all = "snake_case")]
pub enum StarterWorldPreset {
    /// Compact 3-location set (`Farm`, `FarmHouse`, `Town`) for CI, tests, and bare-bones servers.
    Minimal,
    /// Standard playable Stardew Valley core locations + instancable indoor templates.
    #[default]
    StandardValley,
    /// Fully custom set of locations defined by the caller.
    Custom(Vec<StarterLocationSpec>),
}

impl StarterWorldPreset {
    /// Returns a canonical snake-case label recorded in [`WorldProvenanceMetadata`].
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::StandardValley => "standard_valley",
            Self::Custom(_) => "custom",
        }
    }

    fn expand(&self) -> Vec<StarterLocationSpec> {
        match self {
            Self::Minimal => vec![
                StarterLocationSpec::outdoors(LocationId::from_static_valid("Farm"))
                    .with_xsi_type("Farm")
                    .with_map_path("Maps\\Farm")
                    .with_is_farm(true),
                StarterLocationSpec::indoors(LocationId::from_static_valid("FarmHouse"))
                    .with_xsi_type("FarmHouse")
                    .with_map_path("Maps\\FarmHouse"),
                StarterLocationSpec::outdoors(LocationId::from_static_valid("Town"))
                    .with_xsi_type("Town")
                    .with_map_path("Maps\\Town"),
            ],
            Self::StandardValley => standard_valley_locations(),
            Self::Custom(specs) => specs.clone(),
        }
    }
}

/// Configuration for clean-room starter world generation (`world init`, `FR-07.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldInitOptions {
    /// Stable database world identifier (default `"default"`).
    pub world_id: String,
    /// Advertised world / server display name (default `"valleyd"`).
    pub world_name: String,
    /// Farm display name recorded in `<Farm>` XML and provenance metadata (default `"Valley"`).
    pub farm_name: String,
    /// Farm layout kind (`<whichFarm>`, default [`FarmType::Standard`]).
    pub farm_type: FarmType,
    /// Target Stardew Valley `protocolVersion` (default `"1.6.15"`).
    pub protocol_version: String,
    /// Optional explicit `NetWorldState.uniqueIdForThisGame`; when `None`, derived deterministically
    /// via [`derive_unique_game_id`].
    pub unique_id_for_this_game: Option<i64>,
    /// Starting calendar date (default `Year 1, Spring 1`).
    pub starting_date: WorldDate,
    /// Starting `timeOfDay` (`600..=2600`, default `600` = `06:00`).
    pub starting_time_of_day: i32,
    /// Starting current weather (`isRaining`, default `false`).
    pub is_raining: bool,
    /// Scheduled weather for the following day (default `false`).
    pub next_day_is_raining: bool,
    /// Real-time duration (ms) of one 10-minute in-game tick (default `7_000 ms`).
    pub ten_minute_tick_ms: u64,
    /// Whether the clock auto-pauses when zero players are online (default `true`).
    pub auto_pause_when_empty: bool,
    /// Initial shared/separate wallet configuration (`FarmerTeam`).
    pub wallet: TeamWalletConfig,
    /// Location preset (`StandardValley` by default).
    pub preset: StarterWorldPreset,
    /// Default public spawn location (default `"Farm"`).
    pub spawn_location: LocationId,
    /// Reserved hidden virtual host service location (default `"__valleyd_host_void__"`).
    pub host_service_location: LocationId,
    /// Whether `init_world_in_storage` runs `StorageBackend::migrate()` automatically (default `true`).
    pub run_migrations: bool,
    /// Whether `init_world_in_storage` may overwrite an existing world with the same `world_id`
    /// (default `false`).
    pub overwrite: bool,
}

impl Default for WorldInitOptions {
    fn default() -> Self {
        Self {
            world_id: DEFAULT_WORLD_ID.to_owned(),
            world_name: DEFAULT_SERVER_NAME.to_owned(),
            farm_name: DEFAULT_FARM_NAME.to_owned(),
            farm_type: FarmType::Standard,
            protocol_version: TARGET_GAME_VERSION.to_owned(),
            unique_id_for_this_game: None,
            starting_date: WorldDate::default(),
            starting_time_of_day: START_OF_DAY_TIME,
            is_raining: false,
            next_day_is_raining: false,
            ten_minute_tick_ms: DEFAULT_TEN_MINUTE_TICK_MS,
            auto_pause_when_empty: true,
            wallet: TeamWalletConfig::default(),
            preset: StarterWorldPreset::StandardValley,
            spawn_location: LocationId::from_static_valid(DEFAULT_SPAWN_LOCATION),
            host_service_location: LocationId::from_static_valid(DEFAULT_VIRTUAL_HOST_LOCATION),
            run_migrations: true,
            overwrite: false,
        }
    }
}

impl WorldInitOptions {
    /// Sets and validates [`Self::world_id`].
    ///
    /// # Errors
    ///
    /// Returns [`BootstrapError::InvalidOption`] if `world_id` fails [`validate_world_id`].
    pub fn with_world_id(mut self, world_id: impl Into<String>) -> Result<Self, BootstrapError> {
        let world_id = world_id.into();
        validate_world_id(&world_id).map_err(|err| BootstrapError::InvalidOption {
            field: "world_id",
            reason: err.to_string(),
        })?;
        self.world_id = world_id;
        Ok(self)
    }

    /// Sets and validates [`Self::world_name`].
    ///
    /// # Errors
    ///
    /// Returns [`BootstrapError::InvalidOption`] if `world_name` fails [`validate_world_name`].
    pub fn with_world_name(
        mut self,
        world_name: impl Into<String>,
    ) -> Result<Self, BootstrapError> {
        let world_name = world_name.into();
        validate_world_name(&world_name).map_err(|err| BootstrapError::InvalidOption {
            field: "world_name",
            reason: err.to_string(),
        })?;
        self.world_name = world_name;
        Ok(self)
    }

    /// Sets and validates [`Self::farm_name`].
    ///
    /// # Errors
    ///
    /// Returns [`BootstrapError::InvalidOption`] if `farm_name` is blank, contains control
    /// characters, or exceeds [`MAX_FARM_NAME_BYTES`].
    pub fn with_farm_name(mut self, farm_name: impl Into<String>) -> Result<Self, BootstrapError> {
        let farm_name = farm_name.into();
        validate_farm_name(&farm_name)?;
        self.farm_name = farm_name;
        Ok(self)
    }

    /// Sets [`Self::farm_type`].
    #[must_use]
    pub fn with_farm_type(mut self, farm_type: FarmType) -> Self {
        self.farm_type = farm_type;
        self
    }

    /// Sets [`Self::protocol_version`].
    #[must_use]
    pub fn with_protocol_version(mut self, version: impl Into<String>) -> Self {
        self.protocol_version = version.into();
        self
    }

    /// Sets an explicit [`Self::unique_id_for_this_game`].
    #[must_use]
    pub const fn with_unique_id_for_this_game(mut self, unique_id: i64) -> Self {
        self.unique_id_for_this_game = Some(unique_id);
        self
    }

    /// Sets [`Self::starting_date`].
    #[must_use]
    pub const fn with_starting_date(mut self, date: WorldDate) -> Self {
        self.starting_date = date;
        self
    }

    /// Sets [`Self::starting_time_of_day`].
    ///
    /// # Errors
    ///
    /// Returns [`BootstrapError::InvalidOption`] if `time_of_day` is not a valid Stardew Valley
    /// 10-minute timestamp (`600..=2600`).
    pub fn with_starting_time_of_day(mut self, time_of_day: i32) -> Result<Self, BootstrapError> {
        if !is_valid_time_of_day(time_of_day) {
            return Err(BootstrapError::InvalidOption {
                field: "starting_time_of_day",
                reason: format!("invalid Stardew Valley time_of_day {time_of_day}"),
            });
        }
        self.starting_time_of_day = time_of_day;
        Ok(self)
    }

    /// Sets initial and next-day rain weather flags.
    #[must_use]
    pub const fn with_weather(mut self, is_raining: bool, next_day_is_raining: bool) -> Self {
        self.is_raining = is_raining;
        self.next_day_is_raining = next_day_is_raining;
        self
    }

    /// Sets [`Self::ten_minute_tick_ms`].
    ///
    /// # Errors
    ///
    /// Returns [`BootstrapError::InvalidOption`] if outside the valid `WorldClock` range.
    pub fn with_ten_minute_tick_ms(mut self, tick_ms: u64) -> Result<Self, BootstrapError> {
        if !(MIN_TEN_MINUTE_TICK_MS..=MAX_TEN_MINUTE_TICK_MS).contains(&tick_ms) {
            return Err(BootstrapError::InvalidOption {
                field: "ten_minute_tick_ms",
                reason: format!(
                    "must be within {MIN_TEN_MINUTE_TICK_MS}..={MAX_TEN_MINUTE_TICK_MS} ms (got {tick_ms})"
                ),
            });
        }
        self.ten_minute_tick_ms = tick_ms;
        Ok(self)
    }

    /// Sets [`Self::auto_pause_when_empty`].
    #[must_use]
    pub const fn with_auto_pause_when_empty(mut self, enabled: bool) -> Self {
        self.auto_pause_when_empty = enabled;
        self
    }

    /// Sets [`Self::wallet`].
    #[must_use]
    pub const fn with_wallet(mut self, wallet: TeamWalletConfig) -> Self {
        self.wallet = wallet;
        self
    }

    /// Sets [`Self::preset`].
    #[must_use]
    pub fn with_preset(mut self, preset: StarterWorldPreset) -> Self {
        self.preset = preset;
        self
    }

    /// Sets [`Self::spawn_location`].
    #[must_use]
    pub fn with_spawn_location(mut self, spawn_location: LocationId) -> Self {
        self.spawn_location = spawn_location;
        self
    }

    /// Sets [`Self::host_service_location`].
    #[must_use]
    pub fn with_host_service_location(mut self, location: LocationId) -> Self {
        self.host_service_location = location;
        self
    }

    /// Sets [`Self::run_migrations`].
    #[must_use]
    pub const fn with_run_migrations(mut self, run: bool) -> Self {
        self.run_migrations = run;
        self
    }

    /// Sets [`Self::overwrite`].
    #[must_use]
    pub const fn with_overwrite(mut self, overwrite: bool) -> Self {
        self.overwrite = overwrite;
        self
    }

    /// Validates all cross-field invariants before generating a starter world.
    ///
    /// # Errors
    ///
    /// Returns [`BootstrapError::InvalidOption`] if any parameter or preset invariant fails.
    pub fn validate(&self) -> Result<(), BootstrapError> {
        validate_world_id(&self.world_id).map_err(|err| BootstrapError::InvalidOption {
            field: "world_id",
            reason: err.to_string(),
        })?;
        validate_world_name(&self.world_name).map_err(|err| BootstrapError::InvalidOption {
            field: "world_name",
            reason: err.to_string(),
        })?;
        validate_farm_name(&self.farm_name)?;
        if self.protocol_version.trim().is_empty()
            || self.protocol_version.chars().any(char::is_control)
        {
            return Err(BootstrapError::InvalidOption {
                field: "protocol_version",
                reason: "protocol_version must be non-empty without control characters".to_owned(),
            });
        }
        let _ = WorldDate::new(
            self.starting_date.year,
            self.starting_date.season,
            self.starting_date.day_of_month,
        )
        .map_err(|err| BootstrapError::InvalidOption {
            field: "starting_date",
            reason: err.to_string(),
        })?;
        if !is_valid_time_of_day(self.starting_time_of_day) {
            return Err(BootstrapError::InvalidOption {
                field: "starting_time_of_day",
                reason: format!("invalid time_of_day {}", self.starting_time_of_day),
            });
        }
        if !(MIN_TEN_MINUTE_TICK_MS..=MAX_TEN_MINUTE_TICK_MS).contains(&self.ten_minute_tick_ms) {
            return Err(BootstrapError::InvalidOption {
                field: "ten_minute_tick_ms",
                reason: format!(
                    "must be within {MIN_TEN_MINUTE_TICK_MS}..={MAX_TEN_MINUTE_TICK_MS} ms"
                ),
            });
        }
        if self.spawn_location == self.host_service_location {
            return Err(BootstrapError::InvalidOption {
                field: "spawn_location",
                reason: "spawn_location must not match host_service_location".to_owned(),
            });
        }
        if let FarmType::Custom(custom) = &self.farm_type
            && (custom.trim().is_empty() || custom.chars().any(char::is_control))
        {
            return Err(BootstrapError::InvalidOption {
                field: "farm_type",
                reason: "custom farm_type must be non-empty without control characters".to_owned(),
            });
        }
        let specs = self.preset.expand();
        validate_starter_location_specs(self, &specs)?;
        Ok(())
    }
}

/// Summary report returned after persisting a generated starter world via `init_world_in_storage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldInitReport {
    /// Persisted `world_id`.
    pub world_id: String,
    /// Advertised world / server name.
    pub world_name: String,
    /// Assigned `NetWorldState.uniqueIdForThisGame`.
    pub unique_id_for_this_game: i64,
    /// Initial calendar date.
    pub date: WorldDate,
    /// Initial public spawn location.
    pub spawn_location: LocationId,
    /// Total persistent locations generated.
    pub location_count: usize,
    /// Count of indoor locations (`!is_outdoors`).
    pub indoor_location_count: usize,
    /// Initial durable snapshot revision.
    pub snapshot_seq: u64,
}

/// Default `PROVISIONAL` clean-room Stardew Valley 1.6.15 [`StarterWorldGenerator`].
///
/// Provisional (Stardew Valley 1.6.15): clean-room starter `<GameLocation>` XML fields, `xsi:type`
/// values, and empty container tags require live verification Gate L1 / `M4.5`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvisionalV16StarterWorldGenerator;

impl ProvisionalV16StarterWorldGenerator {
    /// Creates a new [`ProvisionalV16StarterWorldGenerator`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl StarterWorldGenerator for ProvisionalV16StarterWorldGenerator {
    fn generate(&self, options: &WorldInitOptions) -> Result<WorldSnapshot, BootstrapError> {
        options.validate()?;
        let specs = options.preset.expand();
        if specs.is_empty() {
            return Err(BootstrapError::InvalidOption {
                field: "preset",
                reason: "starter world must define at least one persistent location".to_owned(),
            });
        }

        let unique_id = options
            .unique_id_for_this_game
            .unwrap_or_else(|| derive_unique_game_id(&options.world_id, &options.world_name));
        let locations = build_starter_locations(options, &specs)?;
        let next_generation = u64::try_from(locations.len())
            .unwrap_or(u64::MAX - 1)
            .saturating_add(1);
        let provenance = WorldProvenanceMetadata {
            schema: WORLD_PROVENANCE_SCHEMA_VERSION,
            source: WorldSourceKind::Init,
            farm_name: Some(options.farm_name.clone()),
            farm_type: Some(options.farm_type.clone()),
            preset: Some(options.preset.label().to_owned()),
            source_game_version: Some(options.protocol_version.clone()),
            remapped_farmer_count: 0,
        };

        let snapshot = WorldSnapshot {
            schema_version: WORLD_SNAPSHOT_SCHEMA_VERSION,
            meta: WorldMetadataSnapshot {
                world_id: options.world_id.clone(),
                world_name: options.world_name.clone(),
                protocol_version: options.protocol_version.clone(),
                unique_id_for_this_game: unique_id,
                spawn_location: options.spawn_location.clone(),
                sim_now_ms: 0,
                day_epoch: 0,
                next_location_generation: next_generation,
                next_instance_seq: 1,
                next_slot_id: 1,
                snapshot_seq: 1,
                source_kind: WorldSourceKind::Init,
                metadata_json: provenance.to_metadata_json()?,
            },
            clock: WorldClockSnapshot {
                date: options.starting_date,
                time_of_day: options.starting_time_of_day,
                is_raining: options.is_raining,
                next_day_is_raining: options.next_day_is_raining,
                manual_paused: false,
                accumulated_ms: 0,
                ten_minute_tick_ms: options.ten_minute_tick_ms,
                auto_pause_when_empty: options.auto_pause_when_empty,
            },
            wallet: options.wallet,
            locations,
            players: Vec::new(),
        };

        snapshot
            .validate()
            .map_err(|err| BootstrapError::Snapshot(err.to_string()))?;
        Ok(snapshot)
    }
}

/// Deterministically derives a positive non-zero `uniqueIdForThisGame` (`1..=i64::MAX`) from
/// `world_id` and `world_name` using 64-bit FNV-1a hashing (no randomness or system clock).
#[must_use]
pub fn derive_unique_game_id(world_id: &str, world_name: &str) -> i64 {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;

    let mut hash = FNV_OFFSET_BASIS;
    for byte in world_id
        .as_bytes()
        .iter()
        .chain(std::iter::once(&0xff_u8))
        .chain(world_name.as_bytes().iter())
    {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    let positive = (hash & (i64::MAX as u64)) as i64;
    if positive == 0 { 1 } else { positive }
}

fn validate_farm_name(farm_name: &str) -> Result<(), BootstrapError> {
    if farm_name.trim().is_empty() {
        return Err(BootstrapError::InvalidOption {
            field: "farm_name",
            reason: "farm_name must not be empty".to_owned(),
        });
    }
    if farm_name.len() > MAX_FARM_NAME_BYTES {
        return Err(BootstrapError::InvalidOption {
            field: "farm_name",
            reason: format!(
                "farm_name length {} exceeds limit {MAX_FARM_NAME_BYTES}",
                farm_name.len()
            ),
        });
    }
    if farm_name.chars().any(char::is_control) {
        return Err(BootstrapError::InvalidOption {
            field: "farm_name",
            reason: "farm_name must not contain control characters".to_owned(),
        });
    }
    Ok(())
}

fn validate_starter_location_specs(
    options: &WorldInitOptions,
    specs: &[StarterLocationSpec],
) -> Result<(), BootstrapError> {
    if specs.is_empty() {
        return Err(BootstrapError::InvalidOption {
            field: "preset",
            reason: "starter world must define at least one persistent location".to_owned(),
        });
    }
    let mut seen = BTreeSet::new();
    for spec in specs {
        let _ = LocationId::new(spec.definition.id.as_str()).map_err(|err| {
            BootstrapError::InvalidOption {
                field: "preset",
                reason: err.to_string(),
            }
        })?;
        spec.definition
            .validate()
            .map_err(|err| BootstrapError::InvalidOption {
                field: "preset",
                reason: err.to_string(),
            })?;
        if spec.definition.id == options.host_service_location {
            return Err(BootstrapError::InvalidOption {
                field: "preset",
                reason: format!(
                    "location `{}` collides with virtual host service_location",
                    spec.definition.id
                ),
            });
        }
        if !seen.insert(spec.definition.id.clone()) {
            return Err(BootstrapError::InvalidOption {
                field: "preset",
                reason: format!("duplicate starter location `{}`", spec.definition.id),
            });
        }
        if let Some(xsi_type) = &spec.xsi_type
            && (xsi_type.chars().any(char::is_control) || validate_xml_name(xsi_type).is_err())
        {
            return Err(BootstrapError::InvalidOption {
                field: "preset.xsi_type",
                reason: format!(
                    "invalid xsi:type `{xsi_type}` on location `{}`",
                    spec.definition.id
                ),
            });
        }
        if let Some(map_path) = &spec.map_path
            && (map_path.trim().is_empty() || map_path.chars().any(char::is_control))
        {
            return Err(BootstrapError::InvalidOption {
                field: "preset.map_path",
                reason: format!(
                    "map_path on location `{}` must be non-empty without control characters",
                    spec.definition.id
                ),
            });
        }
    }
    if !seen.contains(&options.spawn_location) {
        return Err(BootstrapError::InvalidOption {
            field: "spawn_location",
            reason: format!(
                "spawn_location `{}` is not present in starter world preset",
                options.spawn_location
            ),
        });
    }
    Ok(())
}

fn build_starter_locations(
    options: &WorldInitOptions,
    specs: &[StarterLocationSpec],
) -> Result<Vec<LocationSnapshot>, BootstrapError> {
    validate_starter_location_specs(options, specs)?;
    let mut sorted_specs: Vec<&StarterLocationSpec> = specs.iter().collect();
    sorted_specs.sort_by(|a, b| a.definition.id.cmp(&b.definition.id));
    let mut locations = Vec::with_capacity(sorted_specs.len());
    for (idx, spec) in sorted_specs.iter().enumerate() {
        let generation = u64::try_from(idx).unwrap_or(0).saturating_add(1);
        let root_doc = build_clean_room_location_document(options, spec);
        let root_xml = root_doc.to_xml_string(XmlLimits::default())?;
        locations.push(LocationSnapshot {
            definition: spec.definition.clone(),
            kind: LocationKind::Persistent,
            generation,
            revision: 0,
            message_count: 0,
            root_xml,
            root_clock_tick: None,
            field_values: BTreeMap::new(),
        });
    }
    Ok(locations)
}

fn build_clean_room_location_document(
    options: &WorldInitOptions,
    spec: &StarterLocationSpec,
) -> NetRootDocument {
    let mut elem = XmlElement::new("GameLocation")
        .with_attr("xmlns:xsi", XSI_NS)
        .with_attr("xmlns:xsd", XSD_NS);
    if let Some(xsi_type) = &spec.xsi_type {
        elem = elem.with_attr("xsi:type", xsi_type.clone());
    }
    elem = elem
        .with_text_child("name", spec.definition.id.as_str())
        .with_text_child(
            "isOutdoors",
            if spec.definition.is_outdoors {
                "true"
            } else {
                "false"
            },
        )
        .with_text_child(
            "isStructure",
            if spec.definition.is_structure {
                "true"
            } else {
                "false"
            },
        );
    if let Some(map_path) = &spec.map_path {
        elem = elem.with_text_child("mapPath", map_path.clone());
    }
    if spec.is_farm {
        elem = elem
            .with_text_child("isFarm", "true")
            .with_text_child("farmName", options.farm_name.clone())
            .with_text_child("whichFarm", options.farm_type.as_xml_value())
            .with_child(XmlElement::new("buildings"));
    }
    elem = elem
        .with_child(XmlElement::new("objects"))
        .with_child(XmlElement::new("terrainFeatures"))
        .with_child(XmlElement::new("largeTerrainFeatures"))
        .with_child(XmlElement::new("furniture"));
    NetRootDocument::new(elem)
}

fn standard_valley_locations() -> Vec<StarterLocationSpec> {
    vec![
        StarterLocationSpec::outdoors(LocationId::from_static_valid("Farm"))
            .with_xsi_type("Farm")
            .with_map_path("Maps\\Farm")
            .with_is_farm(true),
        StarterLocationSpec::outdoors(LocationId::from_static_valid("BusStop"))
            .with_xsi_type("BusStop")
            .with_map_path("Maps\\BusStop"),
        StarterLocationSpec::outdoors(LocationId::from_static_valid("Town"))
            .with_xsi_type("Town")
            .with_map_path("Maps\\Town"),
        StarterLocationSpec::outdoors(LocationId::from_static_valid("Backwoods"))
            .with_map_path("Maps\\Backwoods"),
        StarterLocationSpec::outdoors(LocationId::from_static_valid("Mountain"))
            .with_xsi_type("Mountain")
            .with_map_path("Maps\\Mountain"),
        StarterLocationSpec::outdoors(LocationId::from_static_valid("Forest"))
            .with_xsi_type("Forest")
            .with_map_path("Maps\\Forest"),
        StarterLocationSpec::outdoors(LocationId::from_static_valid("Beach"))
            .with_xsi_type("Beach")
            .with_map_path("Maps\\Beach"),
        StarterLocationSpec::outdoors(LocationId::from_static_valid("Railroad"))
            .with_xsi_type("Railroad")
            .with_map_path("Maps\\Railroad"),
        StarterLocationSpec::indoors(LocationId::from_static_valid("FarmHouse"))
            .with_xsi_type("FarmHouse")
            .with_map_path("Maps\\FarmHouse"),
        StarterLocationSpec::indoors(LocationId::from_static_valid("SeedShop"))
            .with_xsi_type("SeedShop")
            .with_map_path("Maps\\SeedShop"),
        StarterLocationSpec::indoors(LocationId::from_static_valid("Saloon"))
            .with_map_path("Maps\\Saloon"),
        StarterLocationSpec::indoors(LocationId::from_static_valid("Blacksmith"))
            .with_map_path("Maps\\Blacksmith"),
        StarterLocationSpec::indoors(LocationId::from_static_valid("CommunityCenter"))
            .with_xsi_type("CommunityCenter")
            .with_map_path("Maps\\CommunityCenter"),
        StarterLocationSpec::indoors(LocationId::from_static_valid("Hospital"))
            .with_map_path("Maps\\Hospital"),
        StarterLocationSpec::structure(LocationId::from_static_valid("Cabin"))
            .with_xsi_type("Cabin")
            .with_map_path("Maps\\Cabin"),
    ]
}
