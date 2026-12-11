//! High-level CLI subcommand executors (`start`, `world init`, `world import`, `check-config`).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use valleyd_world::{
    WorldImportOptions, WorldImportReport, WorldInitReport, import_save_file_into_storage,
    init_world_in_storage,
};

use crate::cli::{CheckConfigArgs, StartArgs, WorldImportArgs, WorldInitArgs};
use crate::config::{ServerConfig, StarterPresetKind, collect_process_env};
use crate::console::spawn_stdin_console;
use crate::logging::init_logging;
use crate::runtime::{RunningServer, ShutdownReport};

/// Machine-readable summary printed by `valleyd check-config --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigCheckReport {
    /// Whether all config, storage, network, SMAPI, and API validations passed.
    pub valid: bool,
    /// Path loaded (or `None` when using defaults).
    pub config_path: Option<String>,
    /// Advertised server display name.
    pub server_name: String,
    /// Persistent world identifier.
    pub world_id: String,
    /// Target Stardew Valley `protocolVersion`.
    pub protocol_version: String,
    /// Configured UDP bind address.
    pub network_bind_addr: String,
    /// Configured SMAPI admission policy label.
    pub smapi_policy: String,
    /// Configured `StorageBackend` driver (`sqlite` or `postgres`).
    pub storage_driver: String,
    /// Whether the Control API is enabled.
    pub api_enabled: bool,
    /// Configured Control API bind address.
    pub api_bind_addr: String,
}

/// Validates configuration from `args.config` plus `env` and returns a [`ConfigCheckReport`].
///
/// # Errors
///
/// Returns an error if loading, env parsing, or cross-crate validation fails.
pub fn run_check_config_with_env(
    args: &CheckConfigArgs,
    env: &BTreeMap<String, String>,
) -> Result<ConfigCheckReport> {
    let resolved_path = resolve_loaded_config_path(args.config.as_deref());
    let cfg = ServerConfig::load_with_env(args.config.as_deref(), env)?;
    Ok(ConfigCheckReport {
        valid: true,
        config_path: resolved_path.map(|p| p.display().to_string()),
        server_name: cfg.server.name,
        world_id: cfg.server.world_id,
        protocol_version: cfg.server.protocol_version,
        network_bind_addr: cfg.network.bind_addr.to_string(),
        smapi_policy: format!("{:?}", cfg.smapi.policy).to_ascii_lowercase(),
        storage_driver: format!("{:?}", cfg.storage.driver).to_ascii_lowercase(),
        api_enabled: cfg.api.enabled,
        api_bind_addr: cfg.api.bind_addr.to_string(),
    })
}

/// Executes `valleyd world init` against the configured `StorageBackend`.
///
/// # Errors
///
/// Returns an error on invalid config/options, storage failure, or existing world collision when
/// `--overwrite` is not set.
pub async fn run_world_init(args: &WorldInitArgs) -> Result<WorldInitReport> {
    let env = collect_process_env();
    run_world_init_with_env(args, &env).await
}

/// Executes `valleyd world init` with an explicit `VALLEYD_*` env map.
///
/// # Errors
///
/// Returns an error on invalid config/options, storage failure, or world collision.
pub async fn run_world_init_with_env(
    args: &WorldInitArgs,
    env: &BTreeMap<String, String>,
) -> Result<WorldInitReport> {
    let cfg = ServerConfig::load_with_env(args.config.as_deref(), env)?;
    cfg.storage.ensure_sqlite_parent_dir()?;
    let storage = cfg
        .storage
        .to_storage_config()?
        .connect()
        .await
        .context("failed to connect StorageBackend for world init")?;

    let mut opts = cfg.to_world_init_options()?;
    if let Some(world_id) = &args.world_id {
        opts = opts.with_world_id(world_id)?;
    }
    if let Some(world_name) = &args.world_name {
        opts = opts.with_world_name(world_name)?;
    }
    if let Some(farm_name) = &args.farm_name {
        opts = opts.with_farm_name(farm_name)?;
    }
    if let Some(farm_type) = args.farm_type {
        opts.farm_type = farm_type.into();
    }
    if let Some(preset) = args.preset {
        opts.preset = StarterPresetKind::from(preset).to_world_preset();
    }
    opts.overwrite = args.overwrite;

    let result = init_world_in_storage(&*storage, &opts)
        .await
        .context("world init failed");
    let close_res = storage
        .close()
        .await
        .context("failed to close StorageBackend after world init");
    let report = result?;
    close_res?;
    Ok(report)
}

/// Executes `valleyd world import` against the configured `StorageBackend`.
///
/// # Errors
///
/// Returns an error on invalid config/save path, XML/version errors, collision, or storage failure.
pub async fn run_world_import(args: &WorldImportArgs) -> Result<WorldImportReport> {
    let env = collect_process_env();
    run_world_import_with_env(args, &env).await
}

/// Executes `valleyd world import` with an explicit `VALLEYD_*` env map.
///
/// # Errors
///
/// Returns an error on invalid config/save path, XML/version errors, collision, or storage failure.
pub async fn run_world_import_with_env(
    args: &WorldImportArgs,
    env: &BTreeMap<String, String>,
) -> Result<WorldImportReport> {
    let cfg = ServerConfig::load_with_env(args.config.as_deref(), env)?;
    cfg.storage.ensure_sqlite_parent_dir()?;
    let storage = cfg
        .storage
        .to_storage_config()?
        .connect()
        .await
        .context("failed to connect StorageBackend for world import")?;

    let opts = WorldImportOptions {
        world_id: args
            .world_id
            .clone()
            .unwrap_or_else(|| cfg.server.world_id.clone()),
        world_name_override: args.world_name.clone(),
        target_protocol_version: cfg.server.protocol_version.clone(),
        ten_minute_tick_ms: cfg.world.ten_minute_tick_ms,
        auto_pause_when_empty: cfg.world.auto_pause_when_empty,
        players_policy: args.players.into(),
        version_policy: args.version_policy.into(),
        overwrite: args.overwrite,
        ..WorldImportOptions::default()
    };

    let result = import_save_file_into_storage(&*storage, &args.save, &opts)
        .await
        .context("world import failed");
    let close_res = storage
        .close()
        .await
        .context("failed to close StorageBackend after world import");
    let report = result?;
    close_res?;
    Ok(report)
}

/// Writes a default `server.toml` to `target` if it does not already exist.
///
/// # Errors
///
/// Returns an error if creating parent directories or writing the TOML file fails.
pub fn write_default_config_if_missing(target: &Path) -> Result<bool> {
    if target.exists() {
        return Ok(false);
    }
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create config parent directory `{}`",
                parent.display()
            )
        })?;
    }
    let rendered = ServerConfig::default().to_toml_pretty()?;
    fs::write(target, rendered)
        .with_context(|| format!("failed to write default config `{}`", target.display()))?;
    Ok(true)
}

/// Executes `valleyd start`: loads config, initializes `tracing`, starts the server, attaches
/// optional stdin console and OS signal handlers (`SIGINT`/`SIGTERM`), and runs until shutdown.
///
/// # Errors
///
/// Returns an error if config loading, logging init, startup, or graceful shutdown fails.
pub async fn run_start(args: &StartArgs) -> Result<ShutdownReport> {
    if args.generate_config {
        let target = args
            .config
            .clone()
            .unwrap_or_else(|| PathBuf::from("server.toml"));
        let _ = write_default_config_if_missing(&target)?;
    }

    let mut cfg = ServerConfig::load(args.config.as_deref())?;
    if args.no_console {
        cfg.console.enabled = false;
    }
    init_logging(&cfg.logging)?;

    let console_enabled = cfg.console.enabled;
    let server = RunningServer::start(cfg).await?;
    let shutdown = server.shutdown_handle();

    let signal_shutdown = shutdown.clone();
    let signal_task = tokio::spawn(async move {
        wait_for_os_shutdown_signal().await;
        signal_shutdown.trigger();
    });

    let console_task = if console_enabled {
        Some(spawn_stdin_console(
            server.console_sender(),
            shutdown.subscribe(),
        ))
    } else {
        None
    };

    let result = server.run().await;
    signal_task.abort();
    if let Some(task) = console_task {
        task.abort();
    }
    result
}

/// Formats and prints a [`ConfigCheckReport`] to `writer` as text or pretty JSON.
///
/// # Errors
///
/// Returns an I/O or serialization error.
pub fn write_check_config_report<W: Write>(
    report: &ConfigCheckReport,
    json: bool,
    writer: &mut W,
) -> Result<()> {
    if json {
        serde_json::to_writer_pretty(&mut *writer, report)
            .context("failed to serialize check-config report as JSON")?;
        writeln!(writer)?;
    } else {
        writeln!(
            writer,
            "Configuration OK: server='{}' world='{}' protocol='{}' udp={} smapi={} storage={} api={} ({})",
            report.server_name,
            report.world_id,
            report.protocol_version,
            report.network_bind_addr,
            report.smapi_policy,
            report.storage_driver,
            if report.api_enabled { "on" } else { "off" },
            report.api_bind_addr
        )?;
    }
    Ok(())
}

/// Formats and prints a [`WorldInitReport`] to `writer`.
///
/// # Errors
///
/// Returns an I/O or serialization error.
pub fn write_world_init_report<W: Write>(
    report: &WorldInitReport,
    json: bool,
    writer: &mut W,
) -> Result<()> {
    if json {
        serde_json::to_writer_pretty(&mut *writer, report)
            .context("failed to serialize world init report as JSON")?;
        writeln!(writer)?;
    } else {
        writeln!(
            writer,
            "Initialized world '{}' ('{}', game_id={}, spawn={}, locations={}, indoors={})",
            report.world_id,
            report.world_name,
            report.unique_id_for_this_game,
            report.spawn_location,
            report.location_count,
            report.indoor_location_count
        )?;
    }
    Ok(())
}

/// Formats and prints a [`WorldImportReport`] to `writer`.
///
/// # Errors
///
/// Returns an I/O or serialization error.
pub fn write_world_import_report<W: Write>(
    report: &WorldImportReport,
    json: bool,
    writer: &mut W,
) -> Result<()> {
    if json {
        serde_json::to_writer_pretty(&mut *writer, report)
            .context("failed to serialize world import report as JSON")?;
        writeln!(writer)?;
    } else {
        writeln!(
            writer,
            "Imported world '{}' ('{}', locations={}, players={}, remapped={}, warnings={})",
            report.world_id,
            report.world_name,
            report.location_count,
            report.player_count,
            report.remapped_farmers.len(),
            report.warnings.len()
        )?;
    }
    Ok(())
}

fn resolve_loaded_config_path(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    let default_path = Path::new("server.toml");
    default_path.is_file().then(|| default_path.to_path_buf())
}

async fn wait_for_os_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = async {
                if let Some(ref mut s) = sigterm {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
