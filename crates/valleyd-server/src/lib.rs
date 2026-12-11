//! Standalone clean-room Stardew Valley 1.6.15 dedicated server composition library (`FR-10`).
//!
//! Wires together:
//! - [`lidgren::LidgrenServer`] UDP transport (`crates/lidgren`)
//! - `sdv-protocol` envelopes, compression, `ProtocolSchema`, and SMAPI policies (`crates/sdv-protocol`)
//! - [`valleyd_world::World`], `StorageBackend`, and `AutosaveWorker` (`crates/valleyd-world`)
//! - [`valleyd_plugin::PluginManager`] and `SqlPluginStorage` (`crates/valleyd-plugin`)
//! - [`valleyd_api`] isolated HTTP REST + WebSocket Control API & Prometheus metrics (`crates/valleyd-api`)
//!
//! All domain, protocol, transport, and HTTP logic remains in the respective library crates; this
//! crate provides strictly configuration, CLI, logging, interactive console, and runtime wiring.

pub mod bench;
pub mod cli;
pub mod config;
pub mod console;
pub mod logging;
pub mod ops;
pub mod runtime;
pub mod telemetry;
pub mod wire;

pub use bench::{
    AoiTrafficReport, AutosaveBenchReport, DayTransitionReport, LoadBenchConfig, LoadBenchReport,
    SecurityFloodConfig, SecurityFloodReport, SerializablePeerStats, TARGET_MAX_COLD_START_MS,
    TARGET_MAX_IDLE_RSS_BYTES, TARGET_MAX_RSS_BYTES, TARGET_TICK_P99_MS, TickLatencyStats,
    UdpLoopbackBenchConfig, UdpLoopbackBenchReport, run_security_flood_bench,
    run_udp_loopback_load_bench, run_virtual_bot_load_bench,
};
pub use cli::{Cli, CliCommand, WorldSubcommand};
pub use config::{
    ApiAdminConfig, ApiStaticTokenConfig, CompressionCodecKind, ConsoleSection, ControlApiSection,
    DEFAULT_SHUTDOWN_GRACE_MS, DEFAULT_SHUTDOWN_WARNING_MESSAGE, DEFAULT_SQLITE_PATH,
    DEFAULT_TICK_RATE_HZ, LogFormat, LoggingSection, MAX_CONFIG_FILE_BYTES, MAX_SHUTDOWN_GRACE_MS,
    MAX_TICK_RATE_HZ, MIN_TICK_RATE_HZ, NetworkSection, RequiredModConfig, ServerConfig,
    ServerSection, SmapiPolicyMode, SmapiSection, StarterPresetKind, StorageDriverKind,
    StorageSection, WorldSection, collect_process_env,
};
pub use console::{
    CONSOLE_QUEUE_CAPACITY, ConsoleReceiver, ConsoleReply, ConsoleRequest, ConsoleSender,
    ConsoleStepOutcome, MAX_CONSOLE_LINE_BYTES, build_command_lookup, console_channel,
    handle_console_line, spawn_console_io, spawn_stdin_console,
};
pub use logging::{build_env_filter, init_logging};
pub use ops::{
    ConfigCheckReport, run_check_config_with_env, run_start, run_world_import,
    run_world_import_with_env, run_world_init, run_world_init_with_env, write_check_config_report,
    write_default_config_if_missing, write_world_import_report, write_world_init_report,
};
pub use runtime::persistence::PluginStorageFlusher;
pub use runtime::{RunningServer, ServerLaunchOptions, ShutdownHandle, ShutdownReport};
pub use telemetry::{RuntimeTelemetry, TickObservation, read_process_rss_bytes};
pub use wire::WireCodec;
