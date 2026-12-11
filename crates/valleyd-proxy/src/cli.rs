//! Command-line argument definitions for `valleyd-proxy`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::replayer::ReplayDirection;

/// Local Lidgren Gen3 MITM proxy and `.vcap` traffic diagnostic CLI.
#[derive(Debug, Parser)]
#[command(
    name = "valleyd-proxy",
    about = "Local Lidgren MITM proxy and .vcap toolkit"
)]
pub struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Supported `valleyd-proxy` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Record live UDP traffic transparently between client(s) and an upstream host into `.vcap`.
    Record(RecordArgs),
    /// Inspect and decode a `.vcap` capture file as human-readable text or JSON.
    Inspect(InspectArgs),
    /// Replay captured UDP datagrams from a `.vcap` file toward a target address.
    Replay(ReplayArgs),
}

/// Direction filter for `inspect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DirectionFilter {
    /// Include both `C2S` and `S2C` records.
    All,
    /// Include only client-to-server (`C2S`) records.
    C2s,
    /// Include only server-to-client (`S2C`) records.
    S2c,
}

/// Direction filter for `replay`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReplayDirectionArg {
    /// Replay only client-to-server (`C2S`) datagrams.
    C2s,
    /// Replay only server-to-client (`S2C`) datagrams.
    S2c,
    /// Replay both `C2S` and `S2C` datagrams.
    Both,
}

impl From<ReplayDirectionArg> for ReplayDirection {
    fn from(value: ReplayDirectionArg) -> Self {
        match value {
            ReplayDirectionArg::C2s => Self::C2S,
            ReplayDirectionArg::S2c => Self::S2C,
            ReplayDirectionArg::Both => Self::Both,
        }
    }
}

/// Arguments for `valleyd-proxy record`.
#[derive(Debug, Clone, Args)]
pub struct RecordArgs {
    /// Local UDP address to listen on for client traffic.
    #[arg(long, default_value = "127.0.0.1:24643")]
    pub listen: SocketAddr,
    /// Upstream UDP host address to forward client traffic to.
    #[arg(long, default_value = "127.0.0.1:24642")]
    pub upstream: SocketAddr,
    /// Output `.vcap` path (defaults to `./captures/session_<unix_secs>.vcap`).
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Maximum concurrent client UDP sessions tracked by the proxy.
    #[arg(long, default_value_t = 64)]
    pub max_sessions: usize,
    /// Idle timeout in seconds before evicting inactive client UDP sessions.
    #[arg(long, default_value_t = 300)]
    pub session_idle_timeout_secs: u64,
    /// Optional operator notes embedded in the `.vcap` session header.
    #[arg(long)]
    pub notes: Option<String>,
}

/// Arguments for `valleyd-proxy inspect`.
#[derive(Debug, Clone, Args)]
pub struct InspectArgs {
    /// Path to the `.vcap` capture file to inspect.
    #[arg(long)]
    pub input: PathBuf,
    /// Emit machine-readable JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
    /// Include full lowercase hex payload dumps instead of truncated previews.
    #[arg(long)]
    pub hex: bool,
    /// Filter displayed records by direction (`all`, `c2s`, `s2c`).
    #[arg(long, value_enum, default_value_t = DirectionFilter::All)]
    pub direction: DirectionFilter,
    /// Maximum number of records to display (statistics still cover the full stream).
    #[arg(long)]
    pub limit: Option<usize>,
    /// Tolerate a truncated trailing record instead of returning an error.
    #[arg(long)]
    pub allow_truncated: bool,
}

/// Arguments for `valleyd-proxy replay`.
#[derive(Debug, Clone, Args)]
pub struct ReplayArgs {
    /// Path to the `.vcap` capture file to replay.
    #[arg(long)]
    pub input: PathBuf,
    /// Target UDP address receiving replayed datagrams.
    #[arg(long)]
    pub target: SocketAddr,
    /// Optional local UDP bind address (defaults to an ephemeral socket matching `--target` family).
    #[arg(long)]
    pub bind: Option<SocketAddr>,
    /// Which direction(s) to replay (`c2s`, `s2c`, `both`).
    #[arg(long, value_enum, default_value_t = ReplayDirectionArg::C2s)]
    pub direction: ReplayDirectionArg,
    /// Timing speed multiplier (`> 0.0`, e.g. `2.0` replays twice as fast).
    #[arg(long, default_value_t = 1.0)]
    pub speed: f64,
    /// Send datagrams immediately without sleeping between recorded timestamps.
    #[arg(long)]
    pub no_delay: bool,
    /// Optional cap in milliseconds for any single inter-packet delay.
    #[arg(long)]
    pub max_delay_ms: Option<u64>,
    /// Emit the replay summary as JSON.
    #[arg(long)]
    pub json: bool,
}

/// Generates a default gitignored capture output path under `./captures/`.
#[must_use]
pub fn default_capture_path() -> PathBuf {
    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    PathBuf::from(format!("captures/session_{unix_secs}.vcap"))
}
