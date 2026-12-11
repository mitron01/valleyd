//! Streaming local vanilla Stardew Valley 1.6.15 `<SaveGame>` XML importer (`world import`,
//! `FR-07.4`).
//!
//! Uses iterative, bounded `quick-xml` streaming over any [`std::io::BufRead`] so multi-megabyte
//! saves skip irrelevant subtrees (`<stats>`, `<specialOrders>`, etc.) in `O(1)` memory while
//! strictly enforcing `<!DOCTYPE>` prohibition (anti-XXE), UTF-8 BOM handling, depth/element/byte
//! caps, per-location [`XmlLimits`], and `VirtualSystemHost` isolation.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Read};

use quick_xml::XmlVersion;
use quick_xml::events::{BytesRef, BytesStart, Event};
use quick_xml::reader::Reader;
use sdv_protocol::TARGET_GAME_VERSION;
use sdv_protocol::handshake::Season;
use sdv_protocol::netcode::{
    NetRootDocument, XmlAttribute, XmlElement, XmlLimits, XmlNode, validate_xml_name,
};
use sdv_protocol::packets::FacingDirection;
use serde::{Deserialize, Serialize};

use crate::clock::{
    DEFAULT_TEN_MINUTE_TICK_MS, MAX_TEN_MINUTE_TICK_MS, MIN_TEN_MINUTE_TICK_MS, START_OF_DAY_TIME,
    WorldDate, is_valid_time_of_day,
};
use crate::host::{
    DEFAULT_VIRTUAL_HOST_FARMER_ID, DEFAULT_VIRTUAL_HOST_LOCATION, TeamWalletConfig,
};
use crate::location::LocationKind;
use crate::player::normalize_farmer_name;
use crate::snapshot::{
    DEFAULT_WORLD_ID, LocationSnapshot, PlayerProfile, WORLD_SNAPSHOT_SCHEMA_VERSION,
    WorldClockSnapshot, WorldMetadataSnapshot, WorldSnapshot, WorldSourceKind, validate_world_id,
    validate_world_name,
};
use crate::types::{FarmerId, LocationDefinition, LocationId};
use crate::validation::{
    DEFAULT_FARMER_MAX_HEALTH, DEFAULT_FARMER_MAX_ITEMS, DEFAULT_FARMER_MAX_STAMINA,
    TILE_SIZE_PIXELS,
};
use crate::world::{DEFAULT_SERVER_NAME, DEFAULT_SPAWN_LOCATION};

use super::init::derive_unique_game_id;
use super::{
    BootstrapError, FarmType, VanillaSaveImporter, WORLD_PROVENANCE_SCHEMA_VERSION,
    WorldProvenanceMetadata,
};

/// Default maximum input save XML size (`64 MiB`).
pub const DEFAULT_MAX_SAVE_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum XML element nesting depth enforced across the entire save (including skipped
/// subtrees).
pub const DEFAULT_MAX_SAVE_XML_DEPTH: usize = 64;

/// Default maximum total XML elements scanned across the entire save (anti-CPU-DoS guardrail).
pub const DEFAULT_MAX_SAVE_TOTAL_ELEMENTS: usize = 2_000_000;

/// Default maximum persistent locations imported from a single save file.
pub const DEFAULT_MAX_SAVE_LOCATIONS: usize = 512;

/// Default maximum player profiles imported from a single save file.
pub const DEFAULT_MAX_SAVE_PLAYERS: usize = 512;

/// Maximum UTF-8 byte length accepted for a single scalar `<SaveGame>` field.
const MAX_SCALAR_TEXT_BYTES: usize = 4096;

/// Standard W3C XML Schema Instance namespace URI (`xmlns:xsi`).
const XSI_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";

/// Standard W3C XML Schema namespace URI (`xmlns:xsd`).
const XSD_NS: &str = "http://www.w3.org/2001/XMLSchema";

/// Policy governing `<gameVersion>` validation during `world import`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SaveVersionPolicy {
    /// Requires matching `major.minor` (e.g. `1.6.*` for `1.6.15`); warns if `<gameVersion>` is
    /// absent.
    #[default]
    RequireSameMinor,
    /// Requires `<gameVersion>` to be present and equal to `target_protocol_version`.
    RequireExact,
    /// Accepts any `<gameVersion>` (still emits a diagnostic warning on mismatch).
    AllowAny,
}

/// Policy governing which farmer profiles from a vanilla save are imported as [`PlayerProfile`]s.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportPlayersPolicy {
    /// Imports both `<player>` (remapping `FarmerId` if colliding with `VirtualSystemHost`) and
    /// all `<farmhands>` / cabin `<farmhand>` profiles.
    #[default]
    All,
    /// Imports only co-op `<farmhands>` and cabin `<farmhand>` profiles (skips original `<player>`).
    FarmhandsOnly,
    /// Imports only world state and locations with zero player profiles (ideal for decorated RP
    /// map templates).
    None,
}

/// Hard anti-OOM and anti-DoS limits enforced during streaming `<SaveGame>` XML import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaveImportLimits {
    max_save_bytes: usize,
    max_xml_depth: usize,
    max_total_elements: usize,
    max_locations: usize,
    max_players: usize,
    location_xml_limits: XmlLimits,
    player_xml_limits: XmlLimits,
}

impl Default for SaveImportLimits {
    fn default() -> Self {
        Self {
            max_save_bytes: DEFAULT_MAX_SAVE_BYTES,
            max_xml_depth: DEFAULT_MAX_SAVE_XML_DEPTH,
            max_total_elements: DEFAULT_MAX_SAVE_TOTAL_ELEMENTS,
            max_locations: DEFAULT_MAX_SAVE_LOCATIONS,
            max_players: DEFAULT_MAX_SAVE_PLAYERS,
            location_xml_limits: XmlLimits::default(),
            player_xml_limits: XmlLimits::default(),
        }
    }
}

impl SaveImportLimits {
    /// Sets the maximum total save byte length read from the input stream.
    #[must_use]
    pub const fn with_max_save_bytes(mut self, max: usize) -> Self {
        self.max_save_bytes = max;
        self
    }

    /// Sets the maximum XML nesting depth allowed across the entire save.
    #[must_use]
    pub const fn with_max_xml_depth(mut self, max: usize) -> Self {
        self.max_xml_depth = max;
        self
    }

    /// Sets the maximum total XML elements scanned across the entire save.
    #[must_use]
    pub const fn with_max_total_elements(mut self, max: usize) -> Self {
        self.max_total_elements = max;
        self
    }

    /// Sets the maximum number of imported locations.
    #[must_use]
    pub const fn with_max_locations(mut self, max: usize) -> Self {
        self.max_locations = max;
        self
    }

    /// Sets the maximum number of imported player profiles.
    #[must_use]
    pub const fn with_max_players(mut self, max: usize) -> Self {
        self.max_players = max;
        self
    }

    /// Sets per-location [`XmlLimits`] for extracted `<GameLocation>` subtrees.
    #[must_use]
    pub const fn with_location_xml_limits(mut self, limits: XmlLimits) -> Self {
        self.location_xml_limits = limits;
        self
    }

    /// Sets per-player [`XmlLimits`] for extracted `<Farmer>` subtrees.
    #[must_use]
    pub const fn with_player_xml_limits(mut self, limits: XmlLimits) -> Self {
        self.player_xml_limits = limits;
        self
    }

    /// Returns the maximum allowed input save size in bytes.
    #[must_use]
    pub const fn max_save_bytes(&self) -> usize {
        self.max_save_bytes
    }

    /// Returns the maximum allowed XML depth.
    #[must_use]
    pub const fn max_xml_depth(&self) -> usize {
        self.max_xml_depth
    }

    /// Returns the maximum total XML elements scanned.
    #[must_use]
    pub const fn max_total_elements(&self) -> usize {
        self.max_total_elements
    }

    /// Returns the maximum imported locations.
    #[must_use]
    pub const fn max_locations(&self) -> usize {
        self.max_locations
    }

    /// Returns the maximum imported player profiles.
    #[must_use]
    pub const fn max_players(&self) -> usize {
        self.max_players
    }

    /// Returns per-location [`XmlLimits`].
    #[must_use]
    pub const fn location_xml_limits(&self) -> XmlLimits {
        self.location_xml_limits
    }

    /// Returns per-player [`XmlLimits`].
    #[must_use]
    pub const fn player_xml_limits(&self) -> XmlLimits {
        self.player_xml_limits
    }

    /// Validates that all configured limits are non-zero and that per-location / per-player XML
    /// limits do not exceed [`XmlLimits::default()`] (the ceiling enforced by [`WorldSnapshot`]
    /// validation and `NetRootCodec`).
    ///
    /// # Errors
    ///
    /// Returns [`BootstrapError::InvalidOption`] if any limit is `0` or exceeds the snapshot cap.
    pub fn validate(&self) -> Result<(), BootstrapError> {
        if self.max_save_bytes == 0 {
            return Err(BootstrapError::InvalidOption {
                field: "limits.max_save_bytes",
                reason: "must be >= 1".to_owned(),
            });
        }
        if self.max_xml_depth < 2 {
            return Err(BootstrapError::InvalidOption {
                field: "limits.max_xml_depth",
                reason: "must be >= 2".to_owned(),
            });
        }
        if self.max_total_elements == 0 {
            return Err(BootstrapError::InvalidOption {
                field: "limits.max_total_elements",
                reason: "must be >= 1".to_owned(),
            });
        }
        if self.max_locations == 0 {
            return Err(BootstrapError::InvalidOption {
                field: "limits.max_locations",
                reason: "must be >= 1".to_owned(),
            });
        }
        if self.max_players == 0 {
            return Err(BootstrapError::InvalidOption {
                field: "limits.max_players",
                reason: "must be >= 1".to_owned(),
            });
        }
        validate_xml_limits_within_snapshot_cap(
            self.location_xml_limits,
            "limits.location_xml_limits",
        )?;
        validate_xml_limits_within_snapshot_cap(
            self.player_xml_limits,
            "limits.player_xml_limits",
        )?;
        Ok(())
    }
}

/// Configuration for importing a local Stardew Valley 1.6.15 XML save (`world import`, `FR-07.4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldImportOptions {
    /// Target database `world_id` (default `"default"`).
    pub world_id: String,
    /// Optional explicit world / server display name overriding `<player><farmName>`.
    pub world_name_override: Option<String>,
    /// Target Stardew Valley `protocolVersion` (default `"1.6.15"`).
    pub target_protocol_version: String,
    /// Validation policy for `<gameVersion>` (default [`SaveVersionPolicy::RequireSameMinor`]).
    pub version_policy: SaveVersionPolicy,
    /// Optional explicit public `spawn_location` overriding automatic `"Farm"` selection.
    pub spawn_location_override: Option<LocationId>,
    /// Policy controlling which player profiles are imported (default [`ImportPlayersPolicy::All`]).
    pub players_policy: ImportPlayersPolicy,
    /// Whether `<Building><indoors>` sub-locations are extracted as persistent indoor locations
    /// (default `true`).
    pub include_building_interiors: bool,
    /// Whether raw `<Farmer>` XML is stored in [`PlayerProfile::profile_xml`] (default `true`).
    pub preserve_player_xml: bool,
    /// Real-time duration (ms) of one 10-minute in-game tick for the imported world.
    pub ten_minute_tick_ms: u64,
    /// Whether the clock auto-pauses when zero players are online (default `true`).
    pub auto_pause_when_empty: bool,
    /// Reserved virtual host [`FarmerId`] that imported players may not keep (remapped if equal).
    pub reserved_host_farmer_id: FarmerId,
    /// Reserved hidden virtual host service location (rejected if present in the save).
    pub host_service_location: LocationId,
    /// Streaming XML and anti-DoS bounds.
    pub limits: SaveImportLimits,
    /// Whether storage helpers automatically run `StorageBackend::migrate()` (default `true`).
    pub run_migrations: bool,
    /// Whether storage helpers may overwrite an existing world with the same `world_id`
    /// (default `false`).
    pub overwrite: bool,
}

impl Default for WorldImportOptions {
    fn default() -> Self {
        Self {
            world_id: DEFAULT_WORLD_ID.to_owned(),
            world_name_override: None,
            target_protocol_version: TARGET_GAME_VERSION.to_owned(),
            version_policy: SaveVersionPolicy::RequireSameMinor,
            spawn_location_override: None,
            players_policy: ImportPlayersPolicy::All,
            include_building_interiors: true,
            preserve_player_xml: true,
            ten_minute_tick_ms: DEFAULT_TEN_MINUTE_TICK_MS,
            auto_pause_when_empty: true,
            reserved_host_farmer_id: DEFAULT_VIRTUAL_HOST_FARMER_ID,
            host_service_location: LocationId::from_static_valid(DEFAULT_VIRTUAL_HOST_LOCATION),
            limits: SaveImportLimits::default(),
            run_migrations: true,
            overwrite: false,
        }
    }
}

impl WorldImportOptions {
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

    /// Sets and validates [`Self::world_name_override`].
    ///
    /// # Errors
    ///
    /// Returns [`BootstrapError::InvalidOption`] if `name` fails [`validate_world_name`].
    pub fn with_world_name_override(
        mut self,
        name: impl Into<String>,
    ) -> Result<Self, BootstrapError> {
        let name = name.into();
        validate_world_name(&name).map_err(|err| BootstrapError::InvalidOption {
            field: "world_name_override",
            reason: err.to_string(),
        })?;
        self.world_name_override = Some(name);
        Ok(self)
    }

    /// Sets [`Self::target_protocol_version`].
    #[must_use]
    pub fn with_target_protocol_version(mut self, version: impl Into<String>) -> Self {
        self.target_protocol_version = version.into();
        self
    }

    /// Sets [`Self::version_policy`].
    #[must_use]
    pub const fn with_version_policy(mut self, policy: SaveVersionPolicy) -> Self {
        self.version_policy = policy;
        self
    }

    /// Sets [`Self::spawn_location_override`].
    #[must_use]
    pub fn with_spawn_location_override(mut self, location: LocationId) -> Self {
        self.spawn_location_override = Some(location);
        self
    }

    /// Sets [`Self::players_policy`].
    #[must_use]
    pub const fn with_players_policy(mut self, policy: ImportPlayersPolicy) -> Self {
        self.players_policy = policy;
        self
    }

    /// Enables or disables extraction of `<Building><indoors>` as persistent indoor locations.
    #[must_use]
    pub const fn with_include_building_interiors(mut self, include: bool) -> Self {
        self.include_building_interiors = include;
        self
    }

    /// Enables or disables storing sanitized `<Farmer>` XML in [`PlayerProfile::profile_xml`].
    #[must_use]
    pub const fn with_preserve_player_xml(mut self, preserve: bool) -> Self {
        self.preserve_player_xml = preserve;
        self
    }

    /// Sets [`Self::ten_minute_tick_ms`].
    ///
    /// # Errors
    ///
    /// Returns [`BootstrapError::InvalidOption`] if outside valid `WorldClock` bounds.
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

    /// Sets [`Self::reserved_host_farmer_id`].
    #[must_use]
    pub const fn with_reserved_host_farmer_id(mut self, farmer_id: FarmerId) -> Self {
        self.reserved_host_farmer_id = farmer_id;
        self
    }

    /// Sets [`Self::host_service_location`].
    #[must_use]
    pub fn with_host_service_location(mut self, location: LocationId) -> Self {
        self.host_service_location = location;
        self
    }

    /// Sets [`Self::limits`].
    #[must_use]
    pub const fn with_limits(mut self, limits: SaveImportLimits) -> Self {
        self.limits = limits;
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

    /// Validates all import options before reading or parsing input XML.
    ///
    /// # Errors
    ///
    /// Returns [`BootstrapError::InvalidOption`] if any parameter is invalid.
    pub fn validate(&self) -> Result<(), BootstrapError> {
        validate_world_id(&self.world_id).map_err(|err| BootstrapError::InvalidOption {
            field: "world_id",
            reason: err.to_string(),
        })?;
        if let Some(name) = &self.world_name_override {
            validate_world_name(name).map_err(|err| BootstrapError::InvalidOption {
                field: "world_name_override",
                reason: err.to_string(),
            })?;
        }
        if self.target_protocol_version.trim().is_empty()
            || self.target_protocol_version.chars().any(char::is_control)
        {
            return Err(BootstrapError::InvalidOption {
                field: "target_protocol_version",
                reason: "target_protocol_version must be non-empty without control characters"
                    .to_owned(),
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
        if self.spawn_location_override.as_ref() == Some(&self.host_service_location) {
            return Err(BootstrapError::InvalidOption {
                field: "spawn_location_override",
                reason: "spawn_location_override must not match host_service_location".to_owned(),
            });
        }
        self.limits.validate()?;
        Ok(())
    }
}

/// Diagnostic record of an imported player whose `FarmerId` was deterministically remapped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FarmerIdRemap {
    /// Original `<uniqueMultiplayerID>` from the save XML (`None` if missing).
    pub original: Option<FarmerId>,
    /// Collision-free `FarmerId` assigned in the imported [`WorldSnapshot`].
    pub assigned: FarmerId,
    /// Normalized display name of the remapped farmer.
    pub farmer_name: String,
    /// Human-readable reason for remapping (e.g. virtual host ID collision or duplicate ID).
    pub reason: String,
}

/// Diagnostic summary returned after importing a vanilla Stardew Valley XML save.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldImportReport {
    /// Persisted `world_id`.
    pub world_id: String,
    /// Resolved world / server display name.
    pub world_name: String,
    /// Resolved `NetWorldState.uniqueIdForThisGame`.
    pub unique_id_for_this_game: i64,
    /// Imported calendar date.
    pub date: WorldDate,
    /// Imported `timeOfDay` (`600..=2600`).
    pub time_of_day: i32,
    /// Resolved public spawn location.
    pub spawn_location: LocationId,
    /// Total imported persistent locations (including extracted building interiors).
    pub location_count: usize,
    /// Count of indoor locations (`!is_outdoors`).
    pub indoor_location_count: usize,
    /// Count of indoor locations extracted from `<Building><indoors>`.
    pub building_interior_count: usize,
    /// Count of imported durable [`PlayerProfile`] records.
    pub player_count: usize,
    /// Deterministic `FarmerId` remaps applied to avoid virtual-host or duplicate collisions.
    pub remapped_farmers: Vec<FarmerIdRemap>,
    /// Observed `<gameVersion>` string from the save, if present.
    pub source_game_version: Option<String>,
    /// Observed `<whichFarm>` classification, if present.
    pub farm_type: Option<FarmType>,
    /// Non-fatal diagnostic warnings collected during import.
    pub warnings: Vec<String>,
}

/// Combined result of [`VanillaSaveImporter::import_xml_reader`]: validated [`WorldSnapshot`] plus
/// its diagnostic [`WorldImportReport`].
#[derive(Debug, Clone, PartialEq)]
pub struct WorldImportOutcome {
    /// Validated [`WorldSnapshot`] ready for [`crate::StorageBackend::save_snapshot`] or
    /// [`crate::World::restore_from_snapshot`].
    pub snapshot: WorldSnapshot,
    /// Human- and machine-readable import summary and diagnostics.
    pub report: WorldImportReport,
}

/// Default `PROVISIONAL` streaming Stardew Valley 1.6.15 [`VanillaSaveImporter`].
///
/// Provisional (Stardew Valley 1.6.15): `<SaveGame>` XML tag names (`uniqueIDForThisGame`,
/// `weatherForTomorrow`, `whichFarm`, `farmerTeam` vs `player/team`, `<farmhands>`,
/// `<Building><indoors><farmhand>`) require live verification Gate L1 / `M4.5`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvisionalV16SaveImporter;

impl ProvisionalV16SaveImporter {
    /// Creates a new [`ProvisionalV16SaveImporter`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl VanillaSaveImporter for ProvisionalV16SaveImporter {
    fn import_xml_reader(
        &self,
        reader: &mut dyn BufRead,
        options: &WorldImportOptions,
    ) -> Result<WorldImportOutcome, BootstrapError> {
        options.validate()?;
        let mut bounded = BoundedBomReader::new(reader, options.limits.max_save_bytes());
        let parsed = stream_parse_save_game(&mut bounded, options)?;
        build_import_outcome(parsed, options)
    }
}

// ============================================================================
// Bounded UTF-8 BOM-stripping BufRead wrapper (anti-OOM & encoding guard)
// ============================================================================

struct BoundedBomReader<'a, R: BufRead + ?Sized> {
    inner: &'a mut R,
    max_bytes: usize,
    total_read: usize,
    bom_checked: bool,
    prefix: [u8; 3],
    prefix_filled: usize,
    prefix_pos: usize,
    prefix_len: usize,
    exceeded: Option<usize>,
    utf16_detected: bool,
    nul_detected: bool,
}

impl<'a, R: BufRead + ?Sized> BoundedBomReader<'a, R> {
    fn new(inner: &'a mut R, max_bytes: usize) -> Self {
        Self {
            inner,
            max_bytes,
            total_read: 0,
            bom_checked: false,
            prefix: [0; 3],
            prefix_filled: 0,
            prefix_pos: 0,
            prefix_len: 0,
            exceeded: None,
            utf16_detected: false,
            nul_detected: false,
        }
    }

    fn ensure_bom_checked(&mut self) -> io::Result<()> {
        if self.bom_checked {
            return Ok(());
        }
        while self.prefix_filled < 3 {
            match self.inner.read(&mut self.prefix[self.prefix_filled..3]) {
                Ok(0) => break,
                Ok(n) => {
                    self.prefix_filled += n;
                    self.record_bytes(n)?;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        if self.prefix_filled >= 2
            && ((self.prefix[0] == 0xFF && self.prefix[1] == 0xFE)
                || (self.prefix[0] == 0xFE && self.prefix[1] == 0xFF))
        {
            self.utf16_detected = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "UTF-16 encoded save files are not supported; expected UTF-8",
            ));
        }
        if self.prefix_filled == 3 && self.prefix == [0xEF, 0xBB, 0xBF] {
            self.prefix_pos = 3;
            self.prefix_len = 3;
        } else {
            self.prefix_pos = 0;
            self.prefix_len = self.prefix_filled;
            if self.prefix[..self.prefix_len].contains(&0) {
                self.nul_detected = true;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "XML 1.0 forbids NUL byte (0x00) in save file",
                ));
            }
        }
        self.bom_checked = true;
        Ok(())
    }

    fn record_bytes(&mut self, count: usize) -> io::Result<()> {
        self.total_read = self.total_read.saturating_add(count);
        if self.total_read > self.max_bytes {
            self.exceeded = Some(self.total_read);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "save XML exceeded maximum configured byte limit",
            ));
        }
        Ok(())
    }
}

impl<R: BufRead + ?Sized> Read for BoundedBomReader<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let buf = self.fill_buf()?;
        let copy_len = buf.len().min(out.len());
        out[..copy_len].copy_from_slice(&buf[..copy_len]);
        self.consume(copy_len);
        Ok(copy_len)
    }
}

impl<R: BufRead + ?Sized> BufRead for BoundedBomReader<'_, R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.ensure_bom_checked()?;
        if self.prefix_pos < self.prefix_len {
            return Ok(&self.prefix[self.prefix_pos..self.prefix_len]);
        }
        let available = self.inner.fill_buf()?;
        if available.is_empty() {
            return Ok(available);
        }
        let remaining_budget = self.max_bytes.saturating_sub(self.total_read);
        if remaining_budget == 0 {
            self.exceeded = Some(self.total_read.saturating_add(1));
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "save XML exceeded maximum configured byte limit",
            ));
        }
        let chunk = &available[..available.len().min(remaining_budget.saturating_add(1))];
        if chunk.contains(&0) {
            self.nul_detected = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XML 1.0 forbids NUL byte (0x00) in save file",
            ));
        }
        Ok(chunk)
    }

    fn consume(&mut self, amt: usize) {
        if self.prefix_pos < self.prefix_len {
            let take = amt.min(self.prefix_len - self.prefix_pos);
            self.prefix_pos += take;
            return;
        }
        self.inner.consume(amt);
        self.total_read = self.total_read.saturating_add(amt);
        if self.total_read > self.max_bytes {
            self.exceeded = Some(self.total_read);
        }
    }
}

// ============================================================================
// Streaming <SaveGame> XML parser
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScalarField {
    Year,
    CurrentSeason,
    DayOfMonth,
    TimeOfDay,
    UniqueIdForThisGame,
    GameVersion,
    WhichFarm,
    IsRaining,
    IsRainingTomorrow,
    WeatherForTomorrow,
    UseSeparateWallets,
    SharedMoney,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubtreeTarget {
    HostPlayer,
    GameLocation,
    Farmhand,
}

#[derive(Debug)]
struct ActiveSubtree {
    target: SubtreeTarget,
    limits: XmlLimits,
    element_count: usize,
    approx_bytes: usize,
    stack: Vec<XmlElement>,
}

#[derive(Debug)]
enum StreamFrame {
    SaveGame,
    LocationsList,
    FarmhandsList,
    FarmerTeam,
    Scalar { field: ScalarField, text: String },
    Skip,
}

#[derive(Default)]
struct ParsedSaveAcc {
    root_xmlns: Vec<XmlAttribute>,
    year: Option<String>,
    current_season: Option<String>,
    day_of_month: Option<String>,
    time_of_day: Option<String>,
    unique_id: Option<String>,
    game_version: Option<String>,
    which_farm: Option<String>,
    is_raining: Option<String>,
    is_raining_tomorrow: Option<String>,
    weather_for_tomorrow: Option<String>,
    use_separate_wallets: Option<String>,
    shared_money: Option<String>,
    host_player: Option<XmlElement>,
    farmhands: Vec<XmlElement>,
    cabin_farmhands: Vec<XmlElement>,
    locations: Vec<LocationSnapshot>,
    seen_location_ids: BTreeSet<LocationId>,
    building_interior_count: usize,
    warnings: Vec<String>,
}

struct SaveStreamParser<'a> {
    options: &'a WorldImportOptions,
    limits: SaveImportLimits,
    had_decl: bool,
    seen_root: bool,
    total_elements: usize,
    frames: Vec<StreamFrame>,
    active_subtree: Option<ActiveSubtree>,
    acc: ParsedSaveAcc,
}

impl<'a> SaveStreamParser<'a> {
    fn new(options: &'a WorldImportOptions) -> Self {
        Self {
            options,
            limits: options.limits,
            had_decl: false,
            seen_root: false,
            total_elements: 0,
            frames: Vec::new(),
            active_subtree: None,
            acc: ParsedSaveAcc::default(),
        }
    }

    fn current_depth(&self) -> usize {
        self.frames.len()
            + self
                .active_subtree
                .as_ref()
                .map_or(0, |sub| sub.stack.len())
    }

    fn count_element(&mut self, next_depth: usize) -> Result<(), BootstrapError> {
        if next_depth > self.limits.max_xml_depth() {
            return Err(BootstrapError::LimitExceeded {
                kind: "xml_depth",
                actual: next_depth,
                max: self.limits.max_xml_depth(),
            });
        }
        self.total_elements = self.total_elements.saturating_add(1);
        if self.total_elements > self.limits.max_total_elements() {
            return Err(BootstrapError::LimitExceeded {
                kind: "total_elements",
                actual: self.total_elements,
                max: self.limits.max_total_elements(),
            });
        }
        Ok(())
    }

    fn handle_event(&mut self, event: Event<'_>) -> Result<(), BootstrapError> {
        match event {
            Event::Decl(_) => {
                if self.had_decl || self.seen_root || !self.frames.is_empty() {
                    return Err(BootstrapError::InvalidSaveXml {
                        message: "duplicate or misplaced XML declaration".to_owned(),
                    });
                }
                self.had_decl = true;
            }
            Event::DocType(_) => return Err(BootstrapError::DocTypeForbidden),
            Event::Start(start) => self.handle_open_tag(&start, false)?,
            Event::Empty(start) => self.handle_open_tag(&start, true)?,
            Event::End(_) => self.handle_end_tag()?,
            Event::Text(text) => self.handle_text(text.as_ref())?,
            Event::GeneralRef(entity) => {
                let resolved = resolve_entity_ref(&entity)?;
                self.handle_text(&resolved)?;
            }
            Event::CData(cdata) => self.handle_text(cdata.as_ref())?,
            Event::Comment(_) | Event::PI(_) | Event::Eof => {}
        }
        Ok(())
    }

    fn handle_open_tag(
        &mut self,
        start: &BytesStart<'_>,
        is_empty: bool,
    ) -> Result<(), BootstrapError> {
        let next_depth = self.current_depth().saturating_add(1);
        self.count_element(next_depth)?;

        if let Some(sub) = &mut self.active_subtree {
            let elem = parse_start_element(
                start,
                sub.stack.len() + 1,
                is_empty,
                &mut sub.element_count,
                &mut sub.approx_bytes,
                sub.limits,
            )?;
            if is_empty {
                self.finish_subtree_element(elem)?;
            } else if let Some(active) = &mut self.active_subtree {
                active.stack.push(elem);
            }
            return Ok(());
        }

        let raw_name = start.name();
        let tag_name = raw_name.as_ref();
        validate_xml_name(tag_name)?;

        if self.frames.is_empty() {
            if self.seen_root {
                return Err(BootstrapError::InvalidSaveXml {
                    message: "multiple root elements in save XML".to_owned(),
                });
            }
            if tag_name != "SaveGame" {
                return Err(BootstrapError::UnexpectedRootElement {
                    found: tag_name.to_owned(),
                });
            }
            self.acc.root_xmlns = parse_save_game_xmlns(start)?;
            self.seen_root = true;
            if !is_empty {
                self.frames.push(StreamFrame::SaveGame);
            }
            return Ok(());
        }

        self.route_nested_open_tag(start, tag_name, is_empty)
    }

    fn route_nested_open_tag(
        &mut self,
        start: &BytesStart<'_>,
        tag_name: &str,
        is_empty: bool,
    ) -> Result<(), BootstrapError> {
        let Some(parent) = self.frames.last() else {
            return Err(BootstrapError::InvalidSaveXml {
                message: "unexpected element outside root".to_owned(),
            });
        };

        match parent {
            StreamFrame::SaveGame => self.route_save_game_child(start, tag_name, is_empty),
            StreamFrame::LocationsList => {
                if tag_name == "GameLocation" {
                    self.begin_subtree(
                        SubtreeTarget::GameLocation,
                        self.limits.location_xml_limits(),
                        start,
                        is_empty,
                    )
                } else {
                    if !is_empty {
                        self.frames.push(StreamFrame::Skip);
                    }
                    Ok(())
                }
            }
            StreamFrame::FarmhandsList => {
                if tag_name == "Farmer" && self.options.players_policy != ImportPlayersPolicy::None
                {
                    self.begin_subtree(
                        SubtreeTarget::Farmhand,
                        self.limits.player_xml_limits(),
                        start,
                        is_empty,
                    )
                } else {
                    if !is_empty {
                        self.frames.push(StreamFrame::Skip);
                    }
                    Ok(())
                }
            }
            StreamFrame::FarmerTeam => {
                let next = match tag_name {
                    "useSeparateWallets" => Some(ScalarField::UseSeparateWallets),
                    "sharedMoney" => Some(ScalarField::SharedMoney),
                    _ => None,
                };
                if let Some(field) = next {
                    if !is_empty {
                        self.frames.push(StreamFrame::Scalar {
                            field,
                            text: String::new(),
                        });
                    }
                } else if !is_empty {
                    self.frames.push(StreamFrame::Skip);
                }
                Ok(())
            }
            StreamFrame::Scalar { .. } | StreamFrame::Skip => {
                if !is_empty {
                    self.frames.push(StreamFrame::Skip);
                }
                Ok(())
            }
        }
    }

    fn route_save_game_child(
        &mut self,
        start: &BytesStart<'_>,
        tag_name: &str,
        is_empty: bool,
    ) -> Result<(), BootstrapError> {
        if tag_name == "player" {
            return self.begin_subtree(
                SubtreeTarget::HostPlayer,
                self.limits.player_xml_limits(),
                start,
                is_empty,
            );
        }
        if tag_name == "locations" {
            if !is_empty {
                self.frames.push(StreamFrame::LocationsList);
            }
            return Ok(());
        }
        if tag_name == "farmhands" {
            if !is_empty {
                self.frames.push(StreamFrame::FarmhandsList);
            }
            return Ok(());
        }
        if tag_name == "farmerTeam" {
            if !is_empty {
                self.frames.push(StreamFrame::FarmerTeam);
            }
            return Ok(());
        }
        if let Some(field) = map_save_scalar_field(tag_name) {
            if !is_empty {
                self.frames.push(StreamFrame::Scalar {
                    field,
                    text: String::new(),
                });
            }
            return Ok(());
        }
        if !is_empty {
            self.frames.push(StreamFrame::Skip);
        }
        Ok(())
    }

    fn begin_subtree(
        &mut self,
        target: SubtreeTarget,
        limits: XmlLimits,
        start: &BytesStart<'_>,
        is_empty: bool,
    ) -> Result<(), BootstrapError> {
        let mut element_count = 0usize;
        let mut approx_bytes = 0usize;
        let elem = parse_start_element(
            start,
            1,
            is_empty,
            &mut element_count,
            &mut approx_bytes,
            limits,
        )?;
        if is_empty {
            self.commit_completed_subtree(target, elem)?;
        } else {
            self.active_subtree = Some(ActiveSubtree {
                target,
                limits,
                element_count,
                approx_bytes,
                stack: vec![elem],
            });
        }
        Ok(())
    }

    fn finish_subtree_element(&mut self, elem: XmlElement) -> Result<(), BootstrapError> {
        if let Some(sub) = &mut self.active_subtree
            && let Some(parent) = sub.stack.last_mut()
        {
            parent.children.push(XmlNode::Element(elem));
            return Ok(());
        }
        if let Some(sub) = self.active_subtree.take() {
            self.commit_completed_subtree(sub.target, elem)?;
        }
        Ok(())
    }

    fn handle_end_tag(&mut self) -> Result<(), BootstrapError> {
        if let Some(sub) = &mut self.active_subtree {
            let Some(elem) = sub.stack.pop() else {
                return Err(BootstrapError::InvalidSaveXml {
                    message: "unexpected closing tag inside subtree".to_owned(),
                });
            };
            return self.finish_subtree_element(elem);
        }

        let Some(frame) = self.frames.pop() else {
            return Err(BootstrapError::InvalidSaveXml {
                message: "unexpected closing XML tag".to_owned(),
            });
        };
        if let StreamFrame::Scalar { field, text } = frame {
            store_scalar_field(&mut self.acc, field, text);
        }
        Ok(())
    }

    fn handle_text(&mut self, chunk: &str) -> Result<(), BootstrapError> {
        if chunk.is_empty() {
            return Ok(());
        }
        if let Some(sub) = &mut self.active_subtree {
            charge_subtree_bytes(&mut sub.approx_bytes, chunk.len(), sub.limits)?;
            if let Some(current) = sub.stack.last_mut() {
                append_bounded_text(current, chunk, sub.limits.max_text_bytes())?;
            }
            return Ok(());
        }
        match self.frames.last_mut() {
            Some(StreamFrame::Scalar { text, .. }) => {
                if text.len().saturating_add(chunk.len()) > MAX_SCALAR_TEXT_BYTES {
                    return Err(BootstrapError::InvalidSaveXml {
                        message: format!(
                            "scalar field text exceeded limit {MAX_SCALAR_TEXT_BYTES} bytes"
                        ),
                    });
                }
                text.push_str(chunk);
            }
            None if !chunk.trim().is_empty() => {
                return Err(BootstrapError::InvalidSaveXml {
                    message: "unexpected text outside <SaveGame> root element".to_owned(),
                });
            }
            _ => {}
        }
        Ok(())
    }

    fn commit_completed_subtree(
        &mut self,
        target: SubtreeTarget,
        elem: XmlElement,
    ) -> Result<(), BootstrapError> {
        match target {
            SubtreeTarget::HostPlayer => {
                self.acc.host_player = Some(elem);
            }
            SubtreeTarget::GameLocation => {
                ingest_game_location(&mut self.acc, elem, self.options)?;
            }
            SubtreeTarget::Farmhand => {
                if self.acc.farmhands.len() >= self.limits.max_players() {
                    return Err(BootstrapError::LimitExceeded {
                        kind: "players",
                        actual: self.acc.farmhands.len() + 1,
                        max: self.limits.max_players(),
                    });
                }
                self.acc.farmhands.push(elem);
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<ParsedSaveAcc, BootstrapError> {
        if self.active_subtree.is_some() || !self.frames.is_empty() {
            return Err(BootstrapError::InvalidSaveXml {
                message: "unclosed XML element before end of save document".to_owned(),
            });
        }
        if !self.seen_root {
            return Err(BootstrapError::InvalidSaveXml {
                message: "save XML document contains no <SaveGame> root element".to_owned(),
            });
        }
        Ok(self.acc)
    }
}

fn stream_parse_save_game<R: BufRead + ?Sized>(
    bounded: &mut BoundedBomReader<'_, R>,
    options: &WorldImportOptions,
) -> Result<ParsedSaveAcc, BootstrapError> {
    let max_bytes = bounded.max_bytes;
    let mut xml_reader = Reader::from_reader(bounded);
    xml_reader.config_mut().check_end_names = true;

    let mut parser = SaveStreamParser::new(options);
    let mut buf = Vec::with_capacity(4096);

    loop {
        buf.clear();
        let event = match xml_reader.read_event_into(&mut buf) {
            Ok(ev) => ev,
            Err(err) => {
                let inner = xml_reader.get_ref();
                if let Some(len) = inner.exceeded {
                    return Err(BootstrapError::SaveTooLarge {
                        len,
                        max: max_bytes,
                    });
                }
                if inner.utf16_detected {
                    return Err(BootstrapError::InvalidSaveXml {
                        message: "UTF-16 encoded save files are not supported; expected UTF-8"
                            .to_owned(),
                    });
                }
                if inner.nul_detected {
                    return Err(BootstrapError::InvalidSaveXml {
                        message: "XML 1.0 forbids NUL byte (0x00) in save file".to_owned(),
                    });
                }
                if matches!(err, quick_xml::Error::Io(_)) {
                    return Err(BootstrapError::Io {
                        path: "<xml-stream>".to_owned(),
                        message: err.to_string(),
                    });
                }
                return Err(BootstrapError::InvalidSaveXml {
                    message: err.to_string(),
                });
            }
        };
        if let Some(len) = xml_reader.get_ref().exceeded {
            return Err(BootstrapError::SaveTooLarge {
                len,
                max: max_bytes,
            });
        }
        if matches!(event, Event::Eof) {
            break;
        }
        parser.handle_event(event)?;
    }

    parser.finish()
}

fn map_save_scalar_field(tag: &str) -> Option<ScalarField> {
    match tag {
        "year" => Some(ScalarField::Year),
        "currentSeason" => Some(ScalarField::CurrentSeason),
        "dayOfMonth" => Some(ScalarField::DayOfMonth),
        "timeOfDay" => Some(ScalarField::TimeOfDay),
        "uniqueIDForThisGame" | "uniqueIdForThisGame" => Some(ScalarField::UniqueIdForThisGame),
        "gameVersion" => Some(ScalarField::GameVersion),
        "whichFarm" => Some(ScalarField::WhichFarm),
        "isRaining" => Some(ScalarField::IsRaining),
        "isRainingTomorrow" => Some(ScalarField::IsRainingTomorrow),
        "weatherForTomorrow" => Some(ScalarField::WeatherForTomorrow),
        "useSeparateWallets" => Some(ScalarField::UseSeparateWallets),
        "sharedMoney" => Some(ScalarField::SharedMoney),
        _ => None,
    }
}

fn store_scalar_field(acc: &mut ParsedSaveAcc, field: ScalarField, text: String) {
    match field {
        ScalarField::Year => acc.year = Some(text),
        ScalarField::CurrentSeason => acc.current_season = Some(text),
        ScalarField::DayOfMonth => acc.day_of_month = Some(text),
        ScalarField::TimeOfDay => acc.time_of_day = Some(text),
        ScalarField::UniqueIdForThisGame => acc.unique_id = Some(text),
        ScalarField::GameVersion => acc.game_version = Some(text),
        ScalarField::WhichFarm => acc.which_farm = Some(text),
        ScalarField::IsRaining => acc.is_raining = Some(text),
        ScalarField::IsRainingTomorrow => acc.is_raining_tomorrow = Some(text),
        ScalarField::WeatherForTomorrow => acc.weather_for_tomorrow = Some(text),
        ScalarField::UseSeparateWallets => acc.use_separate_wallets = Some(text),
        ScalarField::SharedMoney => acc.shared_money = Some(text),
    }
}

// ============================================================================
// XML element helpers (matching sdv-protocol safety semantics)
// ============================================================================

fn validate_xml_limits_within_snapshot_cap(
    limits: XmlLimits,
    field: &'static str,
) -> Result<(), BootstrapError> {
    let cap = XmlLimits::default();
    let pairs = [
        ("max_xml_bytes", limits.max_xml_bytes(), cap.max_xml_bytes()),
        ("max_depth", limits.max_depth(), cap.max_depth()),
        ("max_elements", limits.max_elements(), cap.max_elements()),
        (
            "max_attributes_per_element",
            limits.max_attributes_per_element(),
            cap.max_attributes_per_element(),
        ),
        (
            "max_text_bytes",
            limits.max_text_bytes(),
            cap.max_text_bytes(),
        ),
    ];
    for (name, actual, max) in pairs {
        if actual == 0 || actual > max {
            return Err(BootstrapError::InvalidOption {
                field,
                reason: format!(
                    "{name} ({actual}) must be within 1..={max} (WorldSnapshot / NetRootCodec cap)"
                ),
            });
        }
    }
    Ok(())
}

fn charge_subtree_bytes(
    approx_bytes: &mut usize,
    delta: usize,
    limits: XmlLimits,
) -> Result<(), BootstrapError> {
    *approx_bytes = approx_bytes.saturating_add(delta);
    if *approx_bytes > limits.max_xml_bytes() {
        return Err(BootstrapError::LimitExceeded {
            kind: "subtree_xml_bytes",
            actual: *approx_bytes,
            max: limits.max_xml_bytes(),
        });
    }
    Ok(())
}

fn parse_save_game_xmlns(start: &BytesStart<'_>) -> Result<Vec<XmlAttribute>, BootstrapError> {
    let limits = XmlLimits::default();
    let mut seen_names: Vec<String> = Vec::new();
    let mut xmlns = Vec::new();
    for attr_res in start.attributes() {
        let attr = attr_res.map_err(|err| BootstrapError::InvalidSaveXml {
            message: err.to_string(),
        })?;
        if seen_names.len() >= limits.max_attributes_per_element() {
            return Err(BootstrapError::LimitExceeded {
                kind: "xml_attributes",
                actual: seen_names.len() + 1,
                max: limits.max_attributes_per_element(),
            });
        }
        let attr_name = attr.key.as_ref().to_owned();
        validate_xml_name(&attr_name)?;
        if seen_names.iter().any(|prev| prev == &attr_name) {
            return Err(BootstrapError::InvalidSaveXml {
                message: format!("duplicate XML attribute `{attr_name}` on <SaveGame>"),
            });
        }
        let value = attr
            .normalized_value_with(
                XmlVersion::Explicit1_0,
                1,
                quick_xml::escape::resolve_xml_entity,
            )
            .map_err(|err| BootstrapError::InvalidSaveXml {
                message: err.to_string(),
            })?
            .into_owned();
        if value.len() > limits.max_text_bytes() {
            return Err(BootstrapError::LimitExceeded {
                kind: "xml_text_bytes",
                actual: value.len(),
                max: limits.max_text_bytes(),
            });
        }
        seen_names.push(attr_name.clone());
        if attr_name == "xmlns" || attr_name.starts_with("xmlns:") {
            xmlns.push(XmlAttribute {
                name: attr_name,
                value,
            });
        }
    }
    Ok(xmlns)
}

fn ensure_root_xmlns(elem: &mut XmlElement, inherited_xmlns: &[XmlAttribute]) {
    for ns in inherited_xmlns {
        if !elem.attributes.iter().any(|a| a.name == ns.name) {
            elem.attributes.push(ns.clone());
        }
    }
    if element_uses_prefix(elem, "xsi:") && !elem.attributes.iter().any(|a| a.name == "xmlns:xsi") {
        elem.attributes.push(XmlAttribute {
            name: "xmlns:xsi".to_owned(),
            value: XSI_NS.to_owned(),
        });
    }
    if element_uses_prefix(elem, "xsd:") && !elem.attributes.iter().any(|a| a.name == "xmlns:xsd") {
        elem.attributes.push(XmlAttribute {
            name: "xmlns:xsd".to_owned(),
            value: XSD_NS.to_owned(),
        });
    }
}

fn element_uses_prefix(root: &XmlElement, prefix: &str) -> bool {
    let mut stack = vec![root];
    while let Some(elem) = stack.pop() {
        if elem.name.starts_with(prefix)
            || elem
                .attributes
                .iter()
                .any(|attr| attr.name.starts_with(prefix))
        {
            return true;
        }
        for child in &elem.children {
            if let XmlNode::Element(child_elem) = child {
                stack.push(child_elem);
            }
        }
    }
    false
}

fn parse_start_element(
    start: &BytesStart<'_>,
    depth: usize,
    is_empty: bool,
    element_count: &mut usize,
    approx_bytes: &mut usize,
    limits: XmlLimits,
) -> Result<XmlElement, BootstrapError> {
    if depth > limits.max_depth() {
        return Err(BootstrapError::LimitExceeded {
            kind: "xml_depth",
            actual: depth,
            max: limits.max_depth(),
        });
    }
    *element_count = element_count.saturating_add(1);
    if *element_count > limits.max_elements() {
        return Err(BootstrapError::LimitExceeded {
            kind: "subtree_elements",
            actual: *element_count,
            max: limits.max_elements(),
        });
    }

    let name = start.name().as_ref().to_owned();
    validate_xml_name(&name)?;
    let tag_overhead = if is_empty {
        name.len().saturating_add(3)
    } else {
        name.len().saturating_mul(2).saturating_add(5)
    };
    charge_subtree_bytes(approx_bytes, tag_overhead, limits)?;

    let mut attributes: Vec<XmlAttribute> = Vec::new();
    for attr_res in start.attributes() {
        let attr = attr_res.map_err(|err| BootstrapError::InvalidSaveXml {
            message: err.to_string(),
        })?;
        if attributes.len() >= limits.max_attributes_per_element() {
            return Err(BootstrapError::LimitExceeded {
                kind: "xml_attributes",
                actual: attributes.len() + 1,
                max: limits.max_attributes_per_element(),
            });
        }
        let attr_name = attr.key.as_ref().to_owned();
        validate_xml_name(&attr_name)?;
        if attributes.iter().any(|prev| prev.name == attr_name) {
            return Err(BootstrapError::InvalidSaveXml {
                message: format!("duplicate XML attribute `{attr_name}` on <{name}>"),
            });
        }
        let value = attr
            .normalized_value_with(
                XmlVersion::Explicit1_0,
                1,
                quick_xml::escape::resolve_xml_entity,
            )
            .map_err(|err| BootstrapError::InvalidSaveXml {
                message: err.to_string(),
            })?
            .into_owned();
        if value.len() > limits.max_text_bytes() {
            return Err(BootstrapError::LimitExceeded {
                kind: "xml_text_bytes",
                actual: value.len(),
                max: limits.max_text_bytes(),
            });
        }
        let attr_overhead = attr_name
            .len()
            .saturating_add(value.len())
            .saturating_add(4);
        charge_subtree_bytes(approx_bytes, attr_overhead, limits)?;
        attributes.push(XmlAttribute {
            name: attr_name,
            value,
        });
    }

    Ok(XmlElement {
        name,
        attributes,
        children: Vec::new(),
    })
}

fn append_bounded_text(
    element: &mut XmlElement,
    chunk: &str,
    max_text_bytes: usize,
) -> Result<(), BootstrapError> {
    if let Some(XmlNode::Text(existing)) = element.children.last_mut() {
        let new_len = existing.len().saturating_add(chunk.len());
        if new_len > max_text_bytes {
            return Err(BootstrapError::LimitExceeded {
                kind: "xml_text_bytes",
                actual: new_len,
                max: max_text_bytes,
            });
        }
        existing.push_str(chunk);
    } else {
        if chunk.len() > max_text_bytes {
            return Err(BootstrapError::LimitExceeded {
                kind: "xml_text_bytes",
                actual: chunk.len(),
                max: max_text_bytes,
            });
        }
        element.children.push(XmlNode::Text(chunk.to_owned()));
    }
    Ok(())
}

fn resolve_entity_ref(entity: &BytesRef<'_>) -> Result<String, BootstrapError> {
    let raw = entity.as_ref();
    if let Some(standard) = match raw {
        "lt" => Some("<"),
        "gt" => Some(">"),
        "amp" => Some("&"),
        "quot" => Some("\""),
        "apos" => Some("'"),
        _ => None,
    } {
        return Ok(standard.to_owned());
    }
    if raw.starts_with('#') {
        return match entity.resolve_char_ref() {
            Ok(Some('\0')) => Err(BootstrapError::InvalidSaveXml {
                message: "XML 1.0 forbids NUL (&#0;) character references".to_owned(),
            }),
            Ok(Some(ch)) => Ok(ch.to_string()),
            Ok(None) => Err(BootstrapError::InvalidSaveXml {
                message: format!("unsupported XML entity `&{raw};`"),
            }),
            Err(err) => Err(BootstrapError::InvalidSaveXml {
                message: err.to_string(),
            }),
        };
    }
    Err(BootstrapError::InvalidSaveXml {
        message: format!("unsupported XML entity `&{raw};`"),
    })
}

// ============================================================================
// Domain extraction: locations, buildings, players, and WorldSnapshot assembly
// ============================================================================

fn ingest_game_location(
    acc: &mut ParsedSaveAcc,
    mut elem: XmlElement,
    options: &WorldImportOptions,
) -> Result<(), BootstrapError> {
    let location_id = extract_location_id(&elem, "locations.GameLocation")?;
    if location_id == options.host_service_location {
        return Err(BootstrapError::InvalidSaveField {
            field: "locations.GameLocation.name".to_owned(),
            reason: format!(
                "location `{location_id}` collides with reserved virtual host service_location"
            ),
        });
    }
    if !acc.seen_location_ids.insert(location_id.clone()) {
        return Err(BootstrapError::InvalidSaveField {
            field: "locations.GameLocation.name".to_owned(),
            reason: format!("duplicate location `{location_id}` in save"),
        });
    }
    if acc.locations.len() >= options.limits.max_locations() {
        return Err(BootstrapError::LimitExceeded {
            kind: "locations",
            actual: acc.locations.len() + 1,
            max: options.limits.max_locations(),
        });
    }

    let (is_outdoors, is_structure) = determine_location_flags(&elem)?;
    extract_building_interiors_and_cabin_farmhands(acc, &elem, options)?;
    if acc.locations.len() >= options.limits.max_locations() {
        return Err(BootstrapError::LimitExceeded {
            kind: "locations",
            actual: acc.locations.len() + 1,
            max: options.limits.max_locations(),
        });
    }

    ensure_root_xmlns(&mut elem, &acc.root_xmlns);
    let root_xml =
        NetRootDocument::new(elem).to_xml_string(options.limits.location_xml_limits())?;
    acc.locations.push(LocationSnapshot {
        definition: LocationDefinition {
            id: location_id,
            is_outdoors,
            is_structure,
        },
        kind: LocationKind::Persistent,
        generation: 1,
        revision: 0,
        message_count: 0,
        root_xml,
        root_clock_tick: None,
        field_values: BTreeMap::new(),
    });
    Ok(())
}

fn extract_building_interiors_and_cabin_farmhands(
    acc: &mut ParsedSaveAcc,
    loc_elem: &XmlElement,
    options: &WorldImportOptions,
) -> Result<(), BootstrapError> {
    let Some(buildings) = loc_elem.child("buildings") else {
        return Ok(());
    };
    let cabin_buffer_cap = options.limits.max_players().saturating_mul(2);
    for building in buildings.children_named("Building") {
        let Some(indoors) = building.child("indoors") else {
            continue;
        };
        if options.players_policy != ImportPlayersPolicy::None
            && let Some(cabin_farmhand) = indoors.child("farmhand")
            && has_populated_farmhand(cabin_farmhand)
        {
            if acc.cabin_farmhands.len() >= cabin_buffer_cap {
                return Err(BootstrapError::LimitExceeded {
                    kind: "players",
                    actual: acc.cabin_farmhands.len() + 1,
                    max: options.limits.max_players(),
                });
            }
            let mut normalized = cabin_farmhand.clone();
            normalized.name = "Farmer".to_owned();
            acc.cabin_farmhands.push(normalized);
        }

        if !options.include_building_interiors {
            continue;
        }
        let Some(raw_name) = first_non_empty_child_text(indoors, &["uniqueName", "name"]) else {
            acc.warnings
                .push("skipped unnamed <Building><indoors> interior".to_owned());
            continue;
        };
        let interior_id =
            LocationId::new(raw_name).map_err(|err| BootstrapError::InvalidSaveField {
                field: "buildings.Building.indoors.uniqueName".to_owned(),
                reason: err.to_string(),
            })?;
        if interior_id == options.host_service_location {
            return Err(BootstrapError::InvalidSaveField {
                field: "buildings.Building.indoors.uniqueName".to_owned(),
                reason: format!(
                    "building interior `{interior_id}` collides with virtual host service_location"
                ),
            });
        }
        if !acc.seen_location_ids.insert(interior_id.clone()) {
            acc.warnings.push(format!(
                "skipped duplicate building interior `{interior_id}`"
            ));
            continue;
        }
        // Reserve 1 slot for the enclosing parent <GameLocation> pushed right after this loop.
        if acc.locations.len().saturating_add(1) >= options.limits.max_locations() {
            return Err(BootstrapError::LimitExceeded {
                kind: "locations",
                actual: acc.locations.len().saturating_add(2),
                max: options.limits.max_locations(),
            });
        }
        let mut interior_doc_elem = indoors.clone();
        if parse_optional_bool(
            first_non_empty_child_text(&interior_doc_elem, &["isOutdoors"]),
            "Building.indoors.isOutdoors",
        )? == Some(true)
        {
            return Err(BootstrapError::InvalidSaveField {
                field: "Building.indoors.isOutdoors".to_owned(),
                reason: "building interior cannot have <isOutdoors>true</isOutdoors>".to_owned(),
            });
        }
        interior_doc_elem.name = "GameLocation".to_owned();
        set_or_replace_text_child(&mut interior_doc_elem, "isOutdoors", "false");
        set_or_replace_text_child(&mut interior_doc_elem, "isStructure", "true");
        ensure_root_xmlns(&mut interior_doc_elem, &acc.root_xmlns);
        let root_xml = NetRootDocument::new(interior_doc_elem)
            .to_xml_string(options.limits.location_xml_limits())?;
        acc.locations.push(LocationSnapshot {
            definition: LocationDefinition::structure(interior_id),
            kind: LocationKind::Persistent,
            generation: 1,
            revision: 0,
            message_count: 0,
            root_xml,
            root_clock_tick: None,
            field_values: BTreeMap::new(),
        });
        acc.building_interior_count += 1;
    }
    Ok(())
}

struct ImportedWorldHeader {
    source_game_version: Option<String>,
    farm_name: Option<String>,
    farm_type: Option<FarmType>,
    world_name: String,
    unique_id: i64,
    clock: WorldClockSnapshot,
    wallet: TeamWalletConfig,
}

fn parse_world_header(
    acc: &mut ParsedSaveAcc,
    options: &WorldImportOptions,
) -> Result<ImportedWorldHeader, BootstrapError> {
    let source_game_version = acc
        .game_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    validate_save_version(
        source_game_version.as_deref(),
        &options.target_protocol_version,
        options.version_policy,
        &mut acc.warnings,
    )?;

    let date = parse_save_date(acc)?;
    let time_of_day = parse_save_time_of_day(acc.time_of_day.as_deref())?;
    let is_raining = parse_optional_bool(acc.is_raining.as_deref(), "isRaining")?.unwrap_or(false);
    let next_day_is_raining = parse_next_day_weather(
        acc.is_raining_tomorrow.as_deref(),
        acc.weather_for_tomorrow.as_deref(),
        &mut acc.warnings,
    )?;
    let farm_name = acc
        .host_player
        .as_ref()
        .and_then(|p| first_non_empty_child_text(p, &["farmName"]))
        .map(str::to_owned);
    let farm_type = acc
        .which_farm
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(FarmType::from_xml_value);
    let world_name = resolve_world_name(options, farm_name.as_deref())?;
    let unique_id = parse_unique_game_id(
        acc.unique_id.as_deref(),
        &options.world_id,
        &world_name,
        &mut acc.warnings,
    )?;
    let wallet = parse_wallet(acc)?;

    Ok(ImportedWorldHeader {
        source_game_version,
        farm_name,
        farm_type,
        world_name,
        unique_id,
        clock: WorldClockSnapshot {
            date,
            time_of_day,
            is_raining,
            next_day_is_raining,
            manual_paused: false,
            accumulated_ms: 0,
            ten_minute_tick_ms: options.ten_minute_tick_ms,
            auto_pause_when_empty: options.auto_pause_when_empty,
        },
        wallet,
    })
}

fn build_import_outcome(
    mut acc: ParsedSaveAcc,
    options: &WorldImportOptions,
) -> Result<WorldImportOutcome, BootstrapError> {
    if acc.locations.is_empty() {
        return Err(BootstrapError::InvalidSaveField {
            field: "locations".to_owned(),
            reason: "save XML must contain at least one <GameLocation>".to_owned(),
        });
    }

    let header = parse_world_header(&mut acc, options)?;
    acc.locations
        .sort_by(|a, b| a.definition.id.cmp(&b.definition.id));
    for (idx, loc) in acc.locations.iter_mut().enumerate() {
        loc.generation = u64::try_from(idx).unwrap_or(0).saturating_add(1);
    }

    let spawn_location = resolve_spawn_location(&acc.locations, options)?;
    let (players, remapped_farmers, next_slot_id) =
        extract_all_players(&mut acc, &spawn_location, options)?;
    let indoor_location_count = acc
        .locations
        .iter()
        .filter(|loc| !loc.definition.is_outdoors)
        .count();
    let next_location_generation = u64::try_from(acc.locations.len())
        .unwrap_or(u64::MAX - 1)
        .saturating_add(1);
    let provenance = WorldProvenanceMetadata {
        schema: WORLD_PROVENANCE_SCHEMA_VERSION,
        source: WorldSourceKind::Import,
        farm_name: header.farm_name,
        farm_type: header.farm_type.clone(),
        preset: None,
        source_game_version: header.source_game_version.clone(),
        remapped_farmer_count: remapped_farmers.len(),
    };

    let snapshot = WorldSnapshot {
        schema_version: WORLD_SNAPSHOT_SCHEMA_VERSION,
        meta: WorldMetadataSnapshot {
            world_id: options.world_id.clone(),
            world_name: header.world_name.clone(),
            protocol_version: options.target_protocol_version.clone(),
            unique_id_for_this_game: header.unique_id,
            spawn_location: spawn_location.clone(),
            sim_now_ms: 0,
            day_epoch: 0,
            next_location_generation,
            next_instance_seq: 1,
            next_slot_id,
            snapshot_seq: 1,
            source_kind: WorldSourceKind::Import,
            metadata_json: provenance.to_metadata_json()?,
        },
        clock: header.clock,
        wallet: header.wallet,
        locations: acc.locations,
        players,
    };
    snapshot
        .validate()
        .map_err(|err| BootstrapError::Snapshot(err.to_string()))?;

    let report = WorldImportReport {
        world_id: options.world_id.clone(),
        world_name: header.world_name,
        unique_id_for_this_game: header.unique_id,
        date: header.clock.date,
        time_of_day: header.clock.time_of_day,
        spawn_location,
        location_count: snapshot.locations.len(),
        indoor_location_count,
        building_interior_count: acc.building_interior_count,
        player_count: snapshot.players.len(),
        remapped_farmers,
        source_game_version: header.source_game_version,
        farm_type: header.farm_type,
        warnings: acc.warnings,
    };
    Ok(WorldImportOutcome { snapshot, report })
}

fn collect_player_candidates(
    acc: &mut ParsedSaveAcc,
    options: &WorldImportOptions,
) -> Result<Vec<XmlElement>, BootstrapError> {
    let mut candidates: Vec<XmlElement> = Vec::new();
    let mut seen_explicit_ids: BTreeSet<i64> = BTreeSet::new();

    if options.players_policy == ImportPlayersPolicy::All
        && let Some(host) = acc.host_player.take()
    {
        if let Some(id) = parse_optional_farmer_id(&host)? {
            seen_explicit_ids.insert(id);
        }
        candidates.push(host);
    }
    for fh in std::mem::take(&mut acc.farmhands) {
        if let Some(id) = parse_optional_farmer_id(&fh)? {
            seen_explicit_ids.insert(id);
        }
        candidates.push(fh);
    }
    for cabin_fh in std::mem::take(&mut acc.cabin_farmhands) {
        if let Some(id) = parse_optional_farmer_id(&cabin_fh)?
            && id != options.reserved_host_farmer_id.0
            && seen_explicit_ids.contains(&id)
        {
            continue;
        }
        candidates.push(cabin_fh);
    }
    if candidates.len() > options.limits.max_players() {
        return Err(BootstrapError::LimitExceeded {
            kind: "players",
            actual: candidates.len(),
            max: options.limits.max_players(),
        });
    }
    Ok(candidates)
}

fn extract_all_players(
    acc: &mut ParsedSaveAcc,
    spawn_location: &LocationId,
    options: &WorldImportOptions,
) -> Result<(Vec<PlayerProfile>, Vec<FarmerIdRemap>, i64), BootstrapError> {
    if options.players_policy == ImportPlayersPolicy::None {
        let next_slot = options.reserved_host_farmer_id.0.max(0).saturating_add(1);
        return Ok((Vec::new(), Vec::new(), next_slot));
    }

    let candidates = collect_player_candidates(acc, options)?;

    // Reserve all valid non-host explicit IDs first so remaps never steal a later player's ID.
    let mut reserved_ids = BTreeSet::new();
    reserved_ids.insert(options.reserved_host_farmer_id.0);
    for elem in &candidates {
        if let Some(id) = parse_optional_farmer_id(elem)?
            && id != options.reserved_host_farmer_id.0
        {
            reserved_ids.insert(id);
        }
    }

    let mut assigned_ids = BTreeSet::new();
    assigned_ids.insert(options.reserved_host_farmer_id.0);
    let mut next_remap_candidate: i64 = 1;
    let mut profiles = Vec::with_capacity(candidates.len());
    let mut remaps = Vec::new();

    let location_generations: BTreeMap<LocationId, u64> = acc
        .locations
        .iter()
        .map(|loc| (loc.definition.id.clone(), loc.generation))
        .collect();
    for mut elem in candidates {
        let raw_id = parse_optional_farmer_id(&elem)?;
        let (farmer_id, remap_reason) = match raw_id {
            Some(id) if id == options.reserved_host_farmer_id.0 => (
                allocate_free_farmer_id(&mut next_remap_candidate, &reserved_ids, &assigned_ids),
                Some("collided with reserved VirtualSystemHost farmer_id"),
            ),
            Some(id) if assigned_ids.contains(&id) => (
                allocate_free_farmer_id(&mut next_remap_candidate, &reserved_ids, &assigned_ids),
                Some("duplicated another imported farmer_id"),
            ),
            Some(id) => (FarmerId(id), None),
            None => (
                allocate_free_farmer_id(&mut next_remap_candidate, &reserved_ids, &assigned_ids),
                Some("missing <uniqueMultiplayerID>"),
            ),
        };
        assigned_ids.insert(farmer_id.0);
        reserved_ids.insert(farmer_id.0);

        if let Some(reason) = remap_reason {
            set_or_replace_text_child(&mut elem, "uniqueMultiplayerID", &farmer_id.0.to_string());
            let name_preview =
                normalize_farmer_name(first_non_empty_child_text(&elem, &["name"]), farmer_id);
            remaps.push(FarmerIdRemap {
                original: raw_id.map(FarmerId),
                assigned: farmer_id,
                farmer_name: name_preview,
                reason: reason.to_owned(),
            });
        }

        let profile = build_player_profile(
            &elem,
            farmer_id,
            spawn_location,
            &location_generations,
            &acc.root_xmlns,
            options,
            &mut acc.warnings,
        )?;
        profiles.push(profile);
    }

    profiles.sort_by_key(|p| p.farmer_id);
    let next_slot_id = assigned_ids
        .iter()
        .copied()
        .max()
        .unwrap_or(0)
        .max(0)
        .saturating_add(1);
    Ok((profiles, remaps, next_slot_id))
}

fn build_player_profile(
    elem: &XmlElement,
    farmer_id: FarmerId,
    spawn_location: &LocationId,
    location_generations: &BTreeMap<LocationId, u64>,
    inherited_xmlns: &[XmlAttribute],
    options: &WorldImportOptions,
    warnings: &mut Vec<String>,
) -> Result<PlayerProfile, BootstrapError> {
    let name = normalize_farmer_name(first_non_empty_child_text(elem, &["name"]), farmer_id);
    let location =
        resolve_player_location(elem, spawn_location, location_generations, &name, warnings);
    let location_generation = location_generations.get(&location).copied();
    let (position_x, position_y) = parse_player_position(elem)?;
    let (tile_x, tile_y) = parse_player_tiles(elem, position_x, position_y)?;
    let facing = parse_player_facing(elem, &name, warnings);

    let max_health = parse_optional_i32_child(elem, "maxHealth")?
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_FARMER_MAX_HEALTH);
    let health = parse_optional_i32_child(elem, "health")?
        .unwrap_or(max_health)
        .clamp(0, max_health);
    let max_stamina = parse_optional_i32_child(elem, "maxStamina")?
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_FARMER_MAX_STAMINA);
    let max_items = parse_optional_i32_child(elem, "maxItems")?
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_FARMER_MAX_ITEMS);
    let is_sitting = parse_optional_bool(
        first_non_empty_child_text(elem, &["isSitting"]),
        "Farmer.isSitting",
    )?
    .unwrap_or(false);

    let profile_xml = if options.preserve_player_xml {
        let mut normalized = elem.clone();
        normalized.name = "Farmer".to_owned();
        ensure_root_xmlns(&mut normalized, inherited_xmlns);
        Some(NetRootDocument::new(normalized).to_xml_string(options.limits.player_xml_limits())?)
    } else {
        None
    };

    Ok(PlayerProfile {
        farmer_id,
        name,
        location,
        location_generation,
        tile_x,
        tile_y,
        position_x,
        position_y,
        position_paused: false,
        facing,
        health,
        max_health,
        max_stamina,
        max_items,
        is_sitting,
        revision: 0,
        field_values: BTreeMap::new(),
        profile_xml,
    })
}

// ============================================================================
// Focused parsing & validation helpers
// ============================================================================

fn validate_save_version(
    found: Option<&str>,
    expected: &str,
    policy: SaveVersionPolicy,
    warnings: &mut Vec<String>,
) -> Result<(), BootstrapError> {
    match policy {
        SaveVersionPolicy::RequireExact => match found {
            Some(ver) if ver == expected => Ok(()),
            Some(ver) => Err(BootstrapError::IncompatibleSaveVersion {
                found: ver.to_owned(),
                expected: expected.to_owned(),
            }),
            None => Err(BootstrapError::IncompatibleSaveVersion {
                found: "<missing>".to_owned(),
                expected: expected.to_owned(),
            }),
        },
        SaveVersionPolicy::RequireSameMinor => match found {
            Some(ver) if same_major_minor(ver, expected) => Ok(()),
            Some(ver) => Err(BootstrapError::IncompatibleSaveVersion {
                found: ver.to_owned(),
                expected: expected.to_owned(),
            }),
            None => {
                warnings.push(format!(
                    "save XML omitted <gameVersion>; assuming compatibility with {expected}"
                ));
                Ok(())
            }
        },
        SaveVersionPolicy::AllowAny => {
            if let Some(ver) = found
                && !same_major_minor(ver, expected)
            {
                warnings.push(format!(
                    "imported save gameVersion `{ver}` differs from target `{expected}` (allowed by policy)"
                ));
            }
            Ok(())
        }
    }
}

fn same_major_minor(a: &str, b: &str) -> bool {
    let mut pa = a.split('.');
    let mut pb = b.split('.');
    match (pa.next(), pa.next(), pb.next(), pb.next()) {
        (Some(a0), Some(a1), Some(b0), Some(b1)) => a0 == b0 && a1 == b1,
        _ => a == b,
    }
}

fn parse_save_date(acc: &ParsedSaveAcc) -> Result<WorldDate, BootstrapError> {
    let year = match acc.year.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => raw
            .parse::<i32>()
            .map_err(|err| BootstrapError::InvalidSaveField {
                field: "year".to_owned(),
                reason: err.to_string(),
            })?,
        None => 1,
    };
    let season = match acc
        .current_season
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => parse_season(raw)?,
        None => Season::Spring,
    };
    let day_of_month = match acc
        .day_of_month
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => raw
            .parse::<i32>()
            .map_err(|err| BootstrapError::InvalidSaveField {
                field: "dayOfMonth".to_owned(),
                reason: err.to_string(),
            })?,
        None => 1,
    };
    WorldDate::new(year, season, day_of_month).map_err(|err| BootstrapError::InvalidSaveField {
        field: "date".to_owned(),
        reason: err.to_string(),
    })
}

fn parse_season(raw: &str) -> Result<Season, BootstrapError> {
    match raw.to_ascii_lowercase().as_str() {
        "spring" | "0" => Ok(Season::Spring),
        "summer" | "1" => Ok(Season::Summer),
        "fall" | "autumn" | "2" => Ok(Season::Fall),
        "winter" | "3" => Ok(Season::Winter),
        other => Err(BootstrapError::InvalidSaveField {
            field: "currentSeason".to_owned(),
            reason: format!("unrecognized season `{other}`"),
        }),
    }
}

fn parse_save_time_of_day(raw: Option<&str>) -> Result<i32, BootstrapError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(START_OF_DAY_TIME);
    };
    let parsed = trimmed
        .parse::<i32>()
        .map_err(|err| BootstrapError::InvalidSaveField {
            field: "timeOfDay".to_owned(),
            reason: err.to_string(),
        })?;
    if !is_valid_time_of_day(parsed) {
        return Err(BootstrapError::InvalidSaveField {
            field: "timeOfDay".to_owned(),
            reason: format!("invalid Stardew Valley timeOfDay {parsed}"),
        });
    }
    Ok(parsed)
}

fn parse_optional_bool(raw: Option<&str>, field: &str) -> Result<Option<bool>, BootstrapError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match trimmed.to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(Some(true)),
        "false" | "0" => Ok(Some(false)),
        other => Err(BootstrapError::InvalidSaveField {
            field: field.to_owned(),
            reason: format!("invalid boolean `{other}`"),
        }),
    }
}

fn parse_next_day_weather(
    is_raining_tomorrow: Option<&str>,
    weather_for_tomorrow: Option<&str>,
    warnings: &mut Vec<String>,
) -> Result<bool, BootstrapError> {
    if let Some(flag) = parse_optional_bool(is_raining_tomorrow, "isRainingTomorrow")? {
        return Ok(flag);
    }
    let Some(raw) = weather_for_tomorrow
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(false);
    };
    match raw.to_ascii_lowercase().as_str() {
        "rain" | "storm" | "greenrain" | "1" | "3" => Ok(true),
        "sun" | "wind" | "snow" | "festival" | "wedding" | "0" | "2" | "4" | "5" => Ok(false),
        other => {
            warnings.push(format!(
                "unrecognized <weatherForTomorrow> value `{other}`; defaulting next_day_is_raining to false"
            ));
            Ok(false)
        }
    }
}

fn parse_wallet(acc: &ParsedSaveAcc) -> Result<TeamWalletConfig, BootstrapError> {
    let player_team = acc.host_player.as_ref().and_then(|p| p.child("team"));
    let separate_raw = acc.use_separate_wallets.as_deref().or_else(|| {
        player_team.and_then(|t| first_non_empty_child_text(t, &["useSeparateWallets"]))
    });
    let use_separate_wallets =
        parse_optional_bool(separate_raw, "useSeparateWallets")?.unwrap_or(true);

    let shared_raw = acc
        .shared_money
        .as_deref()
        .or_else(|| player_team.and_then(|t| first_non_empty_child_text(t, &["sharedMoney"])));
    let shared_money = match shared_raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => raw
            .parse::<i32>()
            .map_err(|err| BootstrapError::InvalidSaveField {
                field: "sharedMoney".to_owned(),
                reason: err.to_string(),
            })?,
        None if !use_separate_wallets => acc
            .host_player
            .as_ref()
            .and_then(|p| parse_optional_i32_child(p, "money").transpose())
            .transpose()?
            .unwrap_or(0),
        None => 0,
    };

    Ok(TeamWalletConfig {
        use_separate_wallets,
        shared_money,
    })
}

fn parse_unique_game_id(
    raw: Option<&str>,
    world_id: &str,
    world_name: &str,
    warnings: &mut Vec<String>,
) -> Result<i64, BootstrapError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(derive_unique_game_id(world_id, world_name));
    };
    if let Ok(signed) = trimmed.parse::<i64>() {
        return Ok(signed);
    }
    // Stardew Valley's Game1.uniqueIDForThisGame is C# `ulong` (u64); preserve all 64 bits
    // losslessly into i64 (identical LE wire representation in .NET BinaryWriter).
    if let Ok(unsigned) = trimmed.parse::<u64>() {
        let converted = i64::from_ne_bytes(unsigned.to_ne_bytes());
        warnings.push(format!(
            "converted unsigned uniqueIDForThisGame `{unsigned}` (> i64::MAX) via bit-preserving i64 representation `{converted}`"
        ));
        return Ok(converted);
    }
    Err(BootstrapError::InvalidSaveField {
        field: "uniqueIDForThisGame".to_owned(),
        reason: format!("invalid integer `{trimmed}`"),
    })
}

fn resolve_world_name(
    options: &WorldImportOptions,
    farm_name: Option<&str>,
) -> Result<String, BootstrapError> {
    if let Some(override_name) = &options.world_name_override {
        return Ok(override_name.clone());
    }
    if let Some(name) = farm_name
        && validate_world_name(name).is_ok()
    {
        return Ok(name.to_owned());
    }
    Ok(DEFAULT_SERVER_NAME.to_owned())
}

fn resolve_spawn_location(
    locations: &[LocationSnapshot],
    options: &WorldImportOptions,
) -> Result<LocationId, BootstrapError> {
    if let Some(override_loc) = &options.spawn_location_override {
        if locations.iter().any(|l| l.definition.id == *override_loc) {
            return Ok(override_loc.clone());
        }
        return Err(BootstrapError::InvalidSaveField {
            field: "spawn_location_override".to_owned(),
            reason: format!(
                "requested spawn location `{override_loc}` was not found in imported save"
            ),
        });
    }
    if let Some(farm) = locations
        .iter()
        .find(|l| l.definition.id.as_str() == DEFAULT_SPAWN_LOCATION)
    {
        return Ok(farm.definition.id.clone());
    }
    if let Some(outdoor) = locations.iter().find(|l| l.definition.is_outdoors) {
        return Ok(outdoor.definition.id.clone());
    }
    locations
        .first()
        .map(|l| l.definition.id.clone())
        .ok_or_else(|| BootstrapError::InvalidSaveField {
            field: "locations".to_owned(),
            reason: "no locations available to select spawn_location".to_owned(),
        })
}

fn extract_location_id(elem: &XmlElement, field: &str) -> Result<LocationId, BootstrapError> {
    let Some(raw) = first_non_empty_child_text(elem, &["uniqueName", "name"]) else {
        return Err(BootstrapError::InvalidSaveField {
            field: field.to_owned(),
            reason: "missing non-empty <uniqueName> or <name>".to_owned(),
        });
    };
    LocationId::new(raw).map_err(|err| BootstrapError::InvalidSaveField {
        field: field.to_owned(),
        reason: err.to_string(),
    })
}

fn determine_location_flags(elem: &XmlElement) -> Result<(bool, bool), BootstrapError> {
    let parsed_structure = parse_optional_bool(
        first_non_empty_child_text(elem, &["isStructure"]),
        "GameLocation.isStructure",
    )?;
    let parsed_outdoors = parse_optional_bool(
        first_non_empty_child_text(elem, &["isOutdoors"]),
        "GameLocation.isOutdoors",
    )?;

    let is_structure = parsed_structure.unwrap_or(false);
    let is_outdoors = match parsed_outdoors {
        Some(flag) => flag,
        None if is_structure => false,
        None => !infer_is_indoor_from_xsi_type(elem.attr("xsi:type")),
    };
    if is_outdoors && is_structure {
        return Err(BootstrapError::InvalidSaveField {
            field: "GameLocation.isStructure".to_owned(),
            reason: "location cannot be both <isOutdoors>true</isOutdoors> and <isStructure>true</isStructure>".to_owned(),
        });
    }
    Ok((is_outdoors, is_structure))
}

fn infer_is_indoor_from_xsi_type(xsi_type: Option<&str>) -> bool {
    let Some(kind) = xsi_type else {
        return false;
    };
    matches!(
        kind,
        "FarmHouse"
            | "Cabin"
            | "Shed"
            | "AnimalHouse"
            | "SlimeHutch"
            | "Cellar"
            | "Coop"
            | "Barn"
            | "MovieTheater"
            | "Submarine"
            | "ShopLocation"
            | "SeedShop"
            | "CommunityCenter"
            | "LibraryMuseum"
            | "DecoratableLocation"
    )
}

fn has_populated_farmhand(elem: &XmlElement) -> bool {
    if first_non_empty_child_text(elem, &["name"]).is_some() {
        return true;
    }
    first_non_empty_child_text(elem, &["uniqueMultiplayerID"])
        .and_then(|raw| raw.parse::<i64>().ok())
        .is_some_and(|id| id != 0)
}

fn parse_optional_farmer_id(elem: &XmlElement) -> Result<Option<i64>, BootstrapError> {
    let Some(raw) = first_non_empty_child_text(elem, &["uniqueMultiplayerID"]) else {
        return Ok(None);
    };
    let parsed = raw
        .parse::<i64>()
        .map_err(|err| BootstrapError::InvalidSaveField {
            field: "Farmer.uniqueMultiplayerID".to_owned(),
            reason: err.to_string(),
        })?;
    Ok(Some(parsed))
}

fn allocate_free_farmer_id(
    cursor: &mut i64,
    reserved: &BTreeSet<i64>,
    assigned: &BTreeSet<i64>,
) -> FarmerId {
    while reserved.contains(cursor) || assigned.contains(cursor) {
        *cursor = cursor.saturating_add(1);
    }
    let chosen = *cursor;
    *cursor = cursor.saturating_add(1);
    FarmerId(chosen)
}

fn resolve_player_location(
    elem: &XmlElement,
    spawn_location: &LocationId,
    location_generations: &BTreeMap<LocationId, u64>,
    farmer_name: &str,
    warnings: &mut Vec<String>,
) -> LocationId {
    for tag in ["currentLocation", "homeLocation"] {
        if let Some(raw) = first_non_empty_child_text(elem, &[tag])
            && let Ok(loc_id) = LocationId::new(raw)
            && location_generations.contains_key(&loc_id)
        {
            return loc_id;
        }
    }
    if first_non_empty_child_text(elem, &["currentLocation", "homeLocation"]).is_some() {
        warnings.push(format!(
            "farmer `{farmer_name}` referenced unknown location; falling back to `{spawn_location}`"
        ));
    }
    spawn_location.clone()
}

fn parse_player_position(elem: &XmlElement) -> Result<(f32, f32), BootstrapError> {
    let Some(pos) = elem.child("Position").or_else(|| elem.child("position")) else {
        return Ok((0.0, 0.0));
    };
    let x = parse_finite_f32_child(pos, "X", "Farmer.Position.X")?.unwrap_or(0.0);
    let y = parse_finite_f32_child(pos, "Y", "Farmer.Position.Y")?.unwrap_or(0.0);
    Ok((x, y))
}

fn parse_player_tiles(
    elem: &XmlElement,
    pos_x: f32,
    pos_y: f32,
) -> Result<(i32, i32), BootstrapError> {
    let tx = match parse_optional_i32_child(elem, "tileX")? {
        Some(v) => v,
        None => pixel_to_tile(pos_x),
    };
    let ty = match parse_optional_i32_child(elem, "tileY")? {
        Some(v) => v,
        None => pixel_to_tile(pos_y),
    };
    Ok((tx, ty))
}

fn pixel_to_tile(px: f32) -> i32 {
    let tiles = (f64::from(px) / f64::from(TILE_SIZE_PIXELS)).floor();
    let clamped = tiles.clamp(f64::from(i32::MIN), f64::from(i32::MAX));
    clamped as i32
}

fn parse_player_facing(
    elem: &XmlElement,
    farmer_name: &str,
    warnings: &mut Vec<String>,
) -> FacingDirection {
    let Some(raw) = first_non_empty_child_text(elem, &["facingDirection"]) else {
        return FacingDirection::Down;
    };
    match raw.parse::<u8>() {
        Ok(0) => FacingDirection::Up,
        Ok(1) => FacingDirection::Right,
        Ok(2) => FacingDirection::Down,
        Ok(3) => FacingDirection::Left,
        _ => {
            warnings.push(format!(
                "farmer `{farmer_name}` had invalid facingDirection `{raw}`; defaulting to Down"
            ));
            FacingDirection::Down
        }
    }
}

fn parse_finite_f32_child(
    parent: &XmlElement,
    tag: &str,
    field: &str,
) -> Result<Option<f32>, BootstrapError> {
    let Some(raw) = first_non_empty_child_text(parent, &[tag]) else {
        return Ok(None);
    };
    let parsed = raw
        .parse::<f32>()
        .map_err(|err| BootstrapError::InvalidSaveField {
            field: field.to_owned(),
            reason: err.to_string(),
        })?;
    if !parsed.is_finite() {
        return Err(BootstrapError::InvalidSaveField {
            field: field.to_owned(),
            reason: format!("non-finite float `{raw}`"),
        });
    }
    Ok(Some(parsed))
}

fn parse_optional_i32_child(parent: &XmlElement, tag: &str) -> Result<Option<i32>, BootstrapError> {
    let Some(raw) = first_non_empty_child_text(parent, &[tag]) else {
        return Ok(None);
    };
    let parsed = raw
        .parse::<i32>()
        .map_err(|err| BootstrapError::InvalidSaveField {
            field: format!("{}.{tag}", parent.name),
            reason: err.to_string(),
        })?;
    Ok(Some(parsed))
}

fn first_non_empty_child_text<'a>(elem: &'a XmlElement, tags: &[&'a str]) -> Option<&'a str> {
    for tag in tags {
        for child in elem.children_named(tag) {
            for node in &child.children {
                if let XmlNode::Text(text) = node {
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed);
                    }
                }
            }
        }
    }
    None
}

fn set_or_replace_text_child(parent: &mut XmlElement, tag: &str, value: &str) {
    let mut updated = false;
    parent.children.retain_mut(|node| {
        if let XmlNode::Element(elem) = node
            && elem.name == tag
        {
            if updated {
                return false;
            }
            elem.children.clear();
            elem.children.push(XmlNode::Text(value.to_owned()));
            updated = true;
        }
        true
    });
    if !updated {
        parent
            .children
            .push(XmlNode::Element(XmlElement::new(tag).with_text(value)));
    }
}
