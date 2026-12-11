//! Command-line interface (`clap` derive) for `valleyd` (`FR-10.2`).

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use valleyd_world::{FarmType, ImportPlayersPolicy, SaveVersionPolicy};

use crate::config::StarterPresetKind;

/// Standalone clean-room Stardew Valley 1.6.15 dedicated server (`valleyd`).
#[derive(Debug, Parser)]
#[command(
    name = "valleyd",
    version,
    about = "Clean-room standalone Stardew Valley 1.6.15 dedicated server platform"
)]
pub struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: CliCommand,
}

/// Top-level CLI subcommands (`FR-10.2`).
#[derive(Debug, Subcommand)]
pub enum CliCommand {
    /// Start the authoritative UDP game server, plugins, autosave worker, and Control API.
    Start(StartArgs),
    /// World initialization and vanilla save import utilities (`FR-07.4`).
    World(WorldArgs),
    /// Load and strictly validate `server.toml` + `VALLEYD_*` env overrides without starting.
    CheckConfig(CheckConfigArgs),
}

/// Arguments for `valleyd start`.
#[derive(Debug, Args)]
pub struct StartArgs {
    /// Optional path to `server.toml` (defaults to `./server.toml` if present, else defaults).
    #[arg(short, long)]
    pub config: Option<PathBuf>,
    /// Disable the interactive stdin operator console (recommended for systemd/Docker).
    #[arg(long)]
    pub no_console: bool,
    /// Generate a default `server.toml` at `--config` (or `./server.toml`) if it does not exist.
    #[arg(long)]
    pub generate_config: bool,
}

/// Arguments for `valleyd world <init|import>`.
#[derive(Debug, Args)]
pub struct WorldArgs {
    /// World management subcommand.
    #[command(subcommand)]
    pub command: WorldSubcommand,
}

/// Subcommands under `valleyd world`.
#[derive(Debug, Subcommand)]
pub enum WorldSubcommand {
    /// Generate a clean-room starter world inside the configured `StorageBackend`.
    Init(WorldInitArgs),
    /// Import a local vanilla Stardew Valley 1.6.15 XML save file or directory into storage.
    Import(WorldImportArgs),
}

/// CLI selectable starter world location preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliStarterPreset {
    /// Compact 3-location set (`Farm`, `FarmHouse`, `Town`).
    Minimal,
    /// Full standard Stardew Valley starter locations and indoor templates.
    StandardValley,
}

impl From<CliStarterPreset> for StarterPresetKind {
    fn from(value: CliStarterPreset) -> Self {
        match value {
            CliStarterPreset::Minimal => Self::Minimal,
            CliStarterPreset::StandardValley => Self::StandardValley,
        }
    }
}

/// CLI selectable farm layout kind (`<whichFarm>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliFarmType {
    /// Standard Farm (`0`).
    Standard,
    /// Riverland Farm (`1`).
    Riverland,
    /// Forest Farm (`2`).
    Forest,
    /// Hill-top Farm (`3`).
    Hilltop,
    /// Wilderness Farm (`4`).
    Wilderness,
    /// Four Corners Farm (`5`).
    FourCorners,
    /// Beach Farm (`6`).
    Beach,
    /// Meadowlands Farm (`1.6`).
    Meadowlands,
}

impl From<CliFarmType> for FarmType {
    fn from(value: CliFarmType) -> Self {
        match value {
            CliFarmType::Standard => Self::Standard,
            CliFarmType::Riverland => Self::Riverland,
            CliFarmType::Forest => Self::Forest,
            CliFarmType::Hilltop => Self::Hilltop,
            CliFarmType::Wilderness => Self::Wilderness,
            CliFarmType::FourCorners => Self::FourCorners,
            CliFarmType::Beach => Self::Beach,
            CliFarmType::Meadowlands => Self::Meadowlands,
        }
    }
}

/// Arguments for `valleyd world init`.
#[derive(Debug, Args)]
pub struct WorldInitArgs {
    /// Optional path to `server.toml`.
    #[arg(short, long)]
    pub config: Option<PathBuf>,
    /// Override persistent `world_id` from config.
    #[arg(long)]
    pub world_id: Option<String>,
    /// Override advertised world/server name.
    #[arg(long)]
    pub world_name: Option<String>,
    /// Farm display name recorded in `<Farm>` XML metadata.
    #[arg(long)]
    pub farm_name: Option<String>,
    /// Farm layout kind.
    #[arg(long, value_enum)]
    pub farm_type: Option<CliFarmType>,
    /// Starter location preset.
    #[arg(long, value_enum)]
    pub preset: Option<CliStarterPreset>,
    /// Atomically replace an existing world with the same `world_id`.
    #[arg(long)]
    pub overwrite: bool,
    /// Print the resulting report as JSON to stdout.
    #[arg(long)]
    pub json: bool,
}

/// CLI selectable player import policy for `valleyd world import`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliImportPlayersPolicy {
    /// Import both host `<player>` (remapping on virtual-host collision) and `<farmhands>`.
    All,
    /// Import only `<farmhands>` / cabin farmhands.
    FarmhandsOnly,
    /// Import world and locations only with zero player profiles.
    None,
}

impl From<CliImportPlayersPolicy> for ImportPlayersPolicy {
    fn from(value: CliImportPlayersPolicy) -> Self {
        match value {
            CliImportPlayersPolicy::All => Self::All,
            CliImportPlayersPolicy::FarmhandsOnly => Self::FarmhandsOnly,
            CliImportPlayersPolicy::None => Self::None,
        }
    }
}

/// CLI selectable `<gameVersion>` verification policy for `valleyd world import`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliSaveVersionPolicy {
    /// Require matching `major.minor` (default, e.g. `1.6.*`).
    RequireSameMinor,
    /// Require exact match with `server.protocol_version`.
    RequireExact,
    /// Accept any version while emitting diagnostic warnings.
    AllowAny,
}

impl From<CliSaveVersionPolicy> for SaveVersionPolicy {
    fn from(value: CliSaveVersionPolicy) -> Self {
        match value {
            CliSaveVersionPolicy::RequireSameMinor => Self::RequireSameMinor,
            CliSaveVersionPolicy::RequireExact => Self::RequireExact,
            CliSaveVersionPolicy::AllowAny => Self::AllowAny,
        }
    }
}

/// Arguments for `valleyd world import`.
#[derive(Debug, Args)]
pub struct WorldImportArgs {
    /// Path to a local Stardew Valley 1.6.15 save XML file or save directory.
    #[arg(long)]
    pub save: PathBuf,
    /// Optional path to `server.toml`.
    #[arg(short, long)]
    pub config: Option<PathBuf>,
    /// Override persistent `world_id` from config.
    #[arg(long)]
    pub world_id: Option<String>,
    /// Override advertised world name.
    #[arg(long)]
    pub world_name: Option<String>,
    /// Policy selecting which farmer profiles are imported.
    #[arg(long, value_enum, default_value_t = CliImportPlayersPolicy::All)]
    pub players: CliImportPlayersPolicy,
    /// Policy validating `<gameVersion>` inside `<SaveGame>`.
    #[arg(long, value_enum, default_value_t = CliSaveVersionPolicy::RequireSameMinor)]
    pub version_policy: CliSaveVersionPolicy,
    /// Atomically replace an existing world with the same `world_id`.
    #[arg(long)]
    pub overwrite: bool,
    /// Print the resulting report as JSON to stdout.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `valleyd check-config`.
#[derive(Debug, Args)]
pub struct CheckConfigArgs {
    /// Optional path to `server.toml` (defaults to `./server.toml` if present, else defaults).
    #[arg(short, long)]
    pub config: Option<PathBuf>,
    /// Print validation summary as JSON to stdout.
    #[arg(long)]
    pub json: bool,
}
