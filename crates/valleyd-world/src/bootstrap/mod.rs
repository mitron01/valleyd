//! Hybrid world initialization (`FR-07.4`): clean-room starter world generator (`world init`) and
//! streaming local vanilla Stardew Valley 1.6.15 XML save importer (`world import`).
//!
//! Both provisional Stardew Valley 1.6.15 XML contracts are isolated behind dyn-compatible
//! strategy traits ([`StarterWorldGenerator`] and [`VanillaSaveImporter`]) so adjustments from
//! live `Gate L1` / `M4.5` verification stay localized inside one adapter without impacting
//! `World`, `StorageBackend`, or `valleyd-server`.

mod import;
mod init;

use std::fs;
use std::io::{BufRead, BufReader, Cursor};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sdv_protocol::netcode::NetcodeError;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::info;

use crate::snapshot::{WorldSnapshot, WorldSourceKind};
use crate::storage::{StorageBackend, StorageError};

pub use import::{
    DEFAULT_MAX_SAVE_BYTES, DEFAULT_MAX_SAVE_LOCATIONS, DEFAULT_MAX_SAVE_PLAYERS,
    DEFAULT_MAX_SAVE_TOTAL_ELEMENTS, DEFAULT_MAX_SAVE_XML_DEPTH, FarmerIdRemap,
    ImportPlayersPolicy, ProvisionalV16SaveImporter, SaveImportLimits, SaveVersionPolicy,
    WorldImportOptions, WorldImportOutcome, WorldImportReport,
};
pub use init::{
    DEFAULT_FARM_NAME, MAX_FARM_NAME_BYTES, ProvisionalV16StarterWorldGenerator,
    StarterLocationSpec, StarterWorldPreset, WorldInitOptions, WorldInitReport,
    derive_unique_game_id,
};

/// Current schema version for [`WorldProvenanceMetadata`] stored in
/// [`crate::WorldMetadataSnapshot::metadata_json`].
pub const WORLD_PROVENANCE_SCHEMA_VERSION: u32 = 1;

/// Errors returned by `world init` generation, `world import` XML parsing, file loading, and
/// bootstrap persistence into [`StorageBackend`].
#[derive(Debug, Error)]
pub enum BootstrapError {
    /// Caller-supplied bootstrap option failed validation.
    #[error("invalid bootstrap option `{field}`: {reason}")]
    InvalidOption {
        /// Option field name.
        field: &'static str,
        /// Human-readable validation failure reason.
        reason: String,
    },

    /// Target `world_id` already exists in [`StorageBackend`] and `overwrite` is `false`.
    #[error(
        "world `{world_id}` already exists in storage (pass overwrite = true or pick a different world_id)"
    )]
    WorldAlreadyExists {
        /// Conflicting persistent world identifier.
        world_id: String,
    },

    /// Provided local save path does not point to a readable file or valid Stardew Valley save directory.
    #[error("invalid save path `{path}`: {reason}")]
    InvalidSavePath {
        /// Path supplied by the caller.
        path: String,
        /// Human-readable resolution failure reason.
        reason: String,
    },

    /// Local filesystem or blocking-task I/O failure while reading a save file.
    #[error("I/O error reading save `{path}`: {message}")]
    Io {
        /// Target file or directory path.
        path: String,
        /// Underlying OS/runtime error message.
        message: String,
    },

    /// Input save XML stream exceeded [`SaveImportLimits::max_save_bytes`].
    #[error("save XML length {len} bytes exceeds configured maximum {max} bytes")]
    SaveTooLarge {
        /// Observed or reported byte length.
        len: usize,
        /// Maximum permitted byte length.
        max: usize,
    },

    /// `<!DOCTYPE ...>` declaration encountered (strictly rejected to prevent XXE attacks).
    #[error("save XML <!DOCTYPE> declarations are forbidden")]
    DocTypeForbidden,

    /// Root XML element was not `<SaveGame>`.
    #[error("unexpected save XML root element `<{found}>` (expected `<SaveGame>`)")]
    UnexpectedRootElement {
        /// Observed root tag name.
        found: String,
    },

    /// Save `<gameVersion>` did not satisfy the active [`SaveVersionPolicy`].
    #[error("incompatible save gameVersion `{found}` (expected compatible with `{expected}`)")]
    IncompatibleSaveVersion {
        /// Observed `<gameVersion>` string (or `"<missing>"`).
        found: String,
        /// Target `protocolVersion` string.
        expected: String,
    },

    /// Malformed XML syntax, unsupported encoding/BOM, unknown entity, or broken tag nesting.
    #[error("invalid save XML: {message}")]
    InvalidSaveXml {
        /// Diagnostic description.
        message: String,
    },

    /// Semantic field inside `<SaveGame>` failed domain parsing or invariant checks.
    #[error("invalid save field `{field}`: {reason}")]
    InvalidSaveField {
        /// Logical XML field or section name.
        field: String,
        /// Human-readable validation reason.
        reason: String,
    },

    /// Anti-DoS import limit was exceeded (`xml_depth`, `total_elements`, `locations`, `players`).
    #[error("save import limit `{kind}` exceeded ({actual} > max {max})")]
    LimitExceeded {
        /// Limit category identifier.
        kind: &'static str,
        /// Observed count/depth.
        actual: usize,
        /// Configured hard maximum.
        max: usize,
    },

    /// Underlying `sdv-protocol` XML/netcode validation or serialization failure.
    #[error("netcode XML error: {0}")]
    Netcode(#[from] NetcodeError),

    /// Resulting [`WorldSnapshot`] failed validation or serialization.
    #[error("bootstrap snapshot validation error: {0}")]
    Snapshot(String),

    /// Underlying [`StorageBackend`] migration, lookup, or write error.
    #[error("storage backend error: {0}")]
    Storage(#[from] StorageError),
}

/// Stardew Valley 1.6 farm layout kind (`<whichFarm>`).
///
/// Provisional (Stardew Valley 1.6.15): string identifiers for 1.6 farm types (e.g.
/// `"MeadowlandsFarm"` alongside legacy `"0"`..`"6"`) require live verification Gate L1 / `M4.5`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FarmType {
    /// `0` — Standard Farm.
    #[default]
    Standard,
    /// `1` — Riverland Farm.
    Riverland,
    /// `2` — Forest Farm.
    Forest,
    /// `3` — Hill-top Farm.
    Hilltop,
    /// `4` — Wilderness Farm.
    Wilderness,
    /// `5` — Four Corners Farm.
    FourCorners,
    /// `6` — Beach Farm.
    Beach,
    /// `"MeadowlandsFarm"` — Stardew Valley 1.6 Meadowlands Farm.
    Meadowlands,
    /// Custom/modded `<whichFarm>` identifier preserved losslessly.
    Custom(String),
}

impl FarmType {
    /// Returns the Stardew Valley 1.6 XML `<whichFarm>` representation.
    #[must_use]
    pub fn as_xml_value(&self) -> &str {
        match self {
            Self::Standard => "0",
            Self::Riverland => "1",
            Self::Forest => "2",
            Self::Hilltop => "3",
            Self::Wilderness => "4",
            Self::FourCorners => "5",
            Self::Beach => "6",
            Self::Meadowlands => "MeadowlandsFarm",
            Self::Custom(raw) => raw.as_str(),
        }
    }

    /// Parses a `<whichFarm>` XML value into a canonical [`FarmType`].
    #[must_use]
    pub fn from_xml_value(raw: &str) -> Self {
        let trimmed = raw.trim();
        match trimmed.to_ascii_lowercase().as_str() {
            "0" | "standard" | "standardfarm" => Self::Standard,
            "1" | "riverland" | "riverlandfarm" => Self::Riverland,
            "2" | "forest" | "forestfarm" => Self::Forest,
            "3" | "hilltop" | "hill-top" | "hilltopfarm" => Self::Hilltop,
            "4" | "wilderness" | "wildernessfarm" => Self::Wilderness,
            "5" | "fourcorners" | "four_corners" | "fourcornersfarm" => Self::FourCorners,
            "6" | "beach" | "beachfarm" => Self::Beach,
            "meadowlands" | "meadowlandsfarm" => Self::Meadowlands,
            _ => Self::Custom(trimmed.to_owned()),
        }
    }
}

/// Structured provenance metadata serialized inside [`crate::WorldMetadataSnapshot::metadata_json`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldProvenanceMetadata {
    /// Provenance metadata schema version ([`WORLD_PROVENANCE_SCHEMA_VERSION`]).
    pub schema: u32,
    /// Origin of this world (`runtime`, `init`, or `import`).
    pub source: WorldSourceKind,
    /// Optional farm display name (`<farmName>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub farm_name: Option<String>,
    /// Optional farm layout kind (`<whichFarm>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub farm_type: Option<FarmType>,
    /// Optional starter preset label (e.g. `"minimal"`, `"standard_valley"`, `"custom"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    /// Optional `<gameVersion>` string observed in an imported save or targeted by `world init`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_game_version: Option<String>,
    /// Count of imported players whose `FarmerId` was deterministically remapped during import.
    #[serde(default)]
    pub remapped_farmer_count: usize,
}

impl WorldProvenanceMetadata {
    /// Serializes this metadata to a compact JSON object string suitable for `metadata_json`.
    ///
    /// # Errors
    ///
    /// Returns [`BootstrapError::Snapshot`] if JSON serialization fails.
    pub fn to_metadata_json(&self) -> Result<String, BootstrapError> {
        serde_json::to_string(self).map_err(|err| {
            BootstrapError::Snapshot(format!(
                "failed to serialize provenance metadata JSON: {err}"
            ))
        })
    }

    /// Parses [`WorldProvenanceMetadata`] from `WorldMetadataSnapshot.metadata_json`.
    ///
    /// Returns `Ok(None)` when `raw` is an empty JSON object `{}` or does not carry a `schema`
    /// field (for runtime-created worlds without bootstrap provenance).
    ///
    /// # Errors
    ///
    /// Returns [`BootstrapError::Snapshot`] if `raw` is malformed JSON or has an invalid schema.
    pub fn from_metadata_json(raw: &str) -> Result<Option<Self>, BootstrapError> {
        let value: serde_json::Value = serde_json::from_str(raw).map_err(|err| {
            BootstrapError::Snapshot(format!("invalid metadata_json object: {err}"))
        })?;
        let Some(obj) = value.as_object() else {
            return Err(BootstrapError::Snapshot(
                "metadata_json must be a JSON object".to_owned(),
            ));
        };
        if !obj.contains_key("schema") {
            return Ok(None);
        }
        let parsed: Self = serde_json::from_value(value).map_err(|err| {
            BootstrapError::Snapshot(format!("failed to decode provenance metadata: {err}"))
        })?;
        Ok(Some(parsed))
    }
}

/// Strategy trait for clean-room programmatic starter world generation (`world init`, `FR-07.4`).
///
/// Provisional (Stardew Valley 1.6.15): exact clean-room `<GameLocation>` XML fields accepted by
/// live 1.6.15 clients require live verification Gate L1 / `M4.5`.
pub trait StarterWorldGenerator: Send + Sync {
    /// Deterministically generates and validates a starter [`WorldSnapshot`] for `options`.
    ///
    /// # Errors
    ///
    /// Returns [`BootstrapError`] if `options` are invalid or snapshot validation fails.
    fn generate(&self, options: &WorldInitOptions) -> Result<WorldSnapshot, BootstrapError>;
}

/// Strategy trait for parsing a local vanilla Stardew Valley 1.6.15 `<SaveGame>` XML save into a
/// validated [`WorldSnapshot`] (`world import`, `FR-07.4`).
///
/// Provisional (Stardew Valley 1.6.15): exact `<SaveGame>` XML tag names, weather/season
/// representations, and `<GameLocation>`/`<Farmer>` extraction rules require live verification
/// Gate L1 / `M4.5`.
pub trait VanillaSaveImporter: Send + Sync {
    /// Streams and parses a `<SaveGame>` XML document from `reader` under `options`.
    ///
    /// # Errors
    ///
    /// Returns [`BootstrapError`] on limit violation, `<!DOCTYPE>` detection, malformed XML,
    /// version mismatch, or invalid domain fields.
    fn import_xml_reader(
        &self,
        reader: &mut dyn BufRead,
        options: &WorldImportOptions,
    ) -> Result<WorldImportOutcome, BootstrapError>;

    /// Convenience helper parsing an in-memory UTF-8 XML string.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::import_xml_reader`].
    fn import_xml_str(
        &self,
        xml: &str,
        options: &WorldImportOptions,
    ) -> Result<WorldImportOutcome, BootstrapError> {
        let mut cursor = Cursor::new(xml.as_bytes());
        self.import_xml_reader(&mut cursor, options)
    }
}

/// Resolves a local Stardew Valley save path supplied by an administrator (`--save <path>`).
///
/// Accepts either:
/// - a direct path to the save XML file (e.g. `.../MyFarm_123456789/MyFarm_123456789`), or
/// - a Stardew Valley save directory (`.../MyFarm_123456789/`), automatically resolving the inner
///   save file matching the directory's basename (`<dir>/<dir_name>`).
///
/// # Errors
///
/// Returns [`BootstrapError::InvalidSavePath`] if `path` does not exist or cannot be resolved to a
/// regular file.
pub fn resolve_save_file_path(path: &Path) -> Result<PathBuf, BootstrapError> {
    let display = path.display().to_string();
    let meta = fs::metadata(path).map_err(|err| BootstrapError::InvalidSavePath {
        path: display.clone(),
        reason: err.to_string(),
    })?;
    if meta.is_file() {
        return Ok(path.to_path_buf());
    }
    if meta.is_dir() {
        let Some(dir_name) = path.file_name() else {
            return Err(BootstrapError::InvalidSavePath {
                path: display,
                reason: "directory path has no basename to match inner save file".to_owned(),
            });
        };
        let candidate = path.join(dir_name);
        let candidate_meta =
            fs::metadata(&candidate).map_err(|_| BootstrapError::InvalidSavePath {
                path: display.clone(),
                reason: format!(
                    "directory does not contain expected inner save file `{}`",
                    candidate.display()
                ),
            })?;
        if candidate_meta.is_file() {
            return Ok(candidate);
        }
        return Err(BootstrapError::InvalidSavePath {
            path: display,
            reason: format!(
                "expected inner save file `{}` is not a regular file",
                candidate.display()
            ),
        });
    }
    Err(BootstrapError::InvalidSavePath {
        path: display,
        reason: "path must point to a regular file or a Stardew Valley save directory".to_owned(),
    })
}

/// Generates a clean-room starter world using [`ProvisionalV16StarterWorldGenerator`] and persists
/// it atomically into `storage` (`world init`, `FR-07.4`).
///
/// # Errors
///
/// Returns [`BootstrapError`] if options are invalid, the target `world_id` already exists (when
/// `overwrite == false`), migrations fail, or saving fails.
pub async fn init_world_in_storage(
    storage: &dyn StorageBackend,
    options: &WorldInitOptions,
) -> Result<WorldInitReport, BootstrapError> {
    let generator = ProvisionalV16StarterWorldGenerator::new();
    init_world_in_storage_with(storage, &generator, options).await
}

/// Generates a starter world using an explicit [`StarterWorldGenerator`] strategy and persists it
/// atomically into `storage`.
///
/// # Errors
///
/// Returns [`BootstrapError`] on validation, collision, migration, or storage errors.
pub async fn init_world_in_storage_with(
    storage: &dyn StorageBackend,
    generator: &dyn StarterWorldGenerator,
    options: &WorldInitOptions,
) -> Result<WorldInitReport, BootstrapError> {
    options.validate()?;
    let snapshot = generator.generate(options)?;
    ensure_storage_ready_for_write(
        storage,
        &snapshot.meta.world_id,
        options.run_migrations,
        options.overwrite,
    )
    .await?;
    if options.overwrite {
        storage.replace_world_snapshot(&snapshot).await?;
    } else {
        storage.save_snapshot(&snapshot).await?;
    }

    let indoor_location_count = snapshot
        .locations
        .iter()
        .filter(|loc| !loc.definition.is_outdoors)
        .count();
    let report = WorldInitReport {
        world_id: snapshot.meta.world_id.clone(),
        world_name: snapshot.meta.world_name.clone(),
        unique_id_for_this_game: snapshot.meta.unique_id_for_this_game,
        date: snapshot.clock.date,
        spawn_location: snapshot.meta.spawn_location.clone(),
        location_count: snapshot.locations.len(),
        indoor_location_count,
        snapshot_seq: snapshot.meta.snapshot_seq,
    };
    info!(
        world_id = %report.world_id,
        world_name = %report.world_name,
        locations = report.location_count,
        indoors = report.indoor_location_count,
        "initialized clean-room starter world in storage"
    );
    Ok(report)
}

/// Parses an in-memory `<SaveGame>` XML string using [`ProvisionalV16SaveImporter`] and persists
/// the resulting world atomically into `storage` (`world import`, `FR-07.4`).
///
/// # Errors
///
/// Returns [`BootstrapError`] on option/XML validation, collision (`overwrite == false`),
/// migration, or storage errors.
pub async fn import_save_xml_into_storage(
    storage: &dyn StorageBackend,
    xml: &str,
    options: &WorldImportOptions,
) -> Result<WorldImportReport, BootstrapError> {
    let importer = ProvisionalV16SaveImporter::new();
    import_save_xml_into_storage_with(storage, &importer, xml, options).await
}

/// Parses an in-memory `<SaveGame>` XML string using an explicit [`VanillaSaveImporter`] and
/// persists the resulting world atomically into `storage`.
///
/// # Errors
///
/// Returns [`BootstrapError`] on validation, parsing, collision, migration, or storage errors.
pub async fn import_save_xml_into_storage_with(
    storage: &dyn StorageBackend,
    importer: &dyn VanillaSaveImporter,
    xml: &str,
    options: &WorldImportOptions,
) -> Result<WorldImportReport, BootstrapError> {
    options.validate()?;
    let outcome = importer.import_xml_str(xml, options)?;
    persist_imported_outcome(storage, outcome, options).await
}

/// Reads and streams a local Stardew Valley 1.6.15 XML save file (or save directory) on a blocking
/// thread pool, parses it via [`ProvisionalV16SaveImporter`], and persists it atomically into
/// `storage` (`valleyd world import --save <path>`, `FR-07.4`).
///
/// # Errors
///
/// Returns [`BootstrapError`] on invalid path, oversized file, XML/domain errors, collision
/// (`overwrite == false`), or storage errors.
pub async fn import_save_file_into_storage(
    storage: &dyn StorageBackend,
    save_path: &Path,
    options: &WorldImportOptions,
) -> Result<WorldImportReport, BootstrapError> {
    let importer: Arc<dyn VanillaSaveImporter + Send + Sync> =
        Arc::new(ProvisionalV16SaveImporter::new());
    import_save_file_into_storage_with(storage, importer, save_path, options).await
}

/// Streams a local save file on a blocking thread pool using an explicit [`VanillaSaveImporter`]
/// and persists the resulting world atomically into `storage`.
///
/// # Errors
///
/// Returns [`BootstrapError`] on path/I/O errors, limit violations, XML parsing errors,
/// collision, or storage errors.
pub async fn import_save_file_into_storage_with(
    storage: &dyn StorageBackend,
    importer: Arc<dyn VanillaSaveImporter + Send + Sync>,
    save_path: &Path,
    options: &WorldImportOptions,
) -> Result<WorldImportReport, BootstrapError> {
    options.validate()?;
    let owned_path = save_path.to_path_buf();
    let owned_options = options.clone();
    let path_label = owned_path.display().to_string();

    let outcome =
        tokio::task::spawn_blocking(move || -> Result<WorldImportOutcome, BootstrapError> {
            let resolved = resolve_save_file_path(&owned_path)?;
            let resolved_label = resolved.display().to_string();
            let file = fs::File::open(&resolved).map_err(|err| BootstrapError::Io {
                path: resolved_label.clone(),
                message: err.to_string(),
            })?;
            let meta = file.metadata().map_err(|err| BootstrapError::Io {
                path: resolved_label.clone(),
                message: err.to_string(),
            })?;
            if !meta.is_file() {
                return Err(BootstrapError::InvalidSavePath {
                    path: resolved_label,
                    reason: "opened path is not a regular file".to_owned(),
                });
            }
            let max_bytes = owned_options.limits.max_save_bytes();
            if meta.len() > max_bytes as u64 {
                let reported = usize::try_from(meta.len()).unwrap_or(usize::MAX);
                return Err(BootstrapError::SaveTooLarge {
                    len: reported,
                    max: max_bytes,
                });
            }
            let mut reader = BufReader::new(file);
            importer.import_xml_reader(&mut reader, &owned_options)
        })
        .await
        .map_err(|err| BootstrapError::Io {
            path: path_label,
            message: format!("save import blocking task failed: {err}"),
        })??;

    persist_imported_outcome(storage, outcome, options).await
}

async fn ensure_storage_ready_for_write(
    storage: &dyn StorageBackend,
    world_id: &str,
    run_migrations: bool,
    overwrite: bool,
) -> Result<(), BootstrapError> {
    if run_migrations {
        storage.migrate().await?;
    }
    if storage.world_summary(world_id).await?.is_some() && !overwrite {
        return Err(BootstrapError::WorldAlreadyExists {
            world_id: world_id.to_owned(),
        });
    }
    Ok(())
}

async fn persist_imported_outcome(
    storage: &dyn StorageBackend,
    outcome: WorldImportOutcome,
    options: &WorldImportOptions,
) -> Result<WorldImportReport, BootstrapError> {
    ensure_storage_ready_for_write(
        storage,
        &outcome.snapshot.meta.world_id,
        options.run_migrations,
        options.overwrite,
    )
    .await?;
    if options.overwrite {
        storage.replace_world_snapshot(&outcome.snapshot).await?;
    } else {
        storage.save_snapshot(&outcome.snapshot).await?;
    }
    info!(
        world_id = %outcome.report.world_id,
        world_name = %outcome.report.world_name,
        locations = outcome.report.location_count,
        players = outcome.report.player_count,
        remapped = outcome.report.remapped_farmers.len(),
        warnings = outcome.report.warnings.len(),
        "imported vanilla XML save into storage"
    );
    Ok(outcome.report)
}
