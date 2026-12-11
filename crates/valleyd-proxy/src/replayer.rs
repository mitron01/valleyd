//! UDP replay engine for `.vcap` capture files.

use std::fs::File;
use std::io::{BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use sdv_protocol::capture::{CaptureReader, Direction};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::time::sleep;

/// Packet direction filter applied when replaying a `.vcap` capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReplayDirection {
    /// Replay only `C2S` datagrams.
    C2S,
    /// Replay only `S2C` datagrams.
    S2C,
    /// Replay both `C2S` and `S2C` datagrams.
    Both,
}

impl ReplayDirection {
    fn matches(self, dir: Direction) -> bool {
        match self {
            Self::C2S => dir == Direction::C2S,
            Self::S2C => dir == Direction::S2C,
            Self::Both => true,
        }
    }
}

/// Configuration for replaying `.vcap` datagrams over UDP.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReplayConfig {
    /// Target UDP address receiving replayed datagrams.
    pub target: SocketAddr,
    /// Optional local bind address; defaults to an ephemeral port matching `target` family.
    pub bind_addr: Option<SocketAddr>,
    /// Direction filter (`C2S`, `S2C`, or `Both`).
    pub direction: ReplayDirection,
    /// Timing speed multiplier (`finite && > 0.0`).
    pub speed: f64,
    /// If `true`, skips inter-packet delays entirely.
    pub no_delay: bool,
    /// Optional upper bound for any individual inter-packet delay.
    pub max_delay: Option<Duration>,
}

/// Summary returned after replaying a `.vcap` stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplaySummary {
    /// Target UDP socket address that received the packets.
    pub target: SocketAddr,
    /// Total records read from the `.vcap` stream.
    pub total_records_read: u64,
    /// Records transmitted over UDP.
    pub packets_sent: u64,
    /// Records skipped by the direction filter.
    pub packets_skipped: u64,
    /// Total raw UDP payload bytes transmitted.
    pub bytes_sent: u64,
}

/// Replays captured datagrams from any [`Read`] `.vcap` stream to `config.target`.
///
/// # Errors
///
/// Returns an error if config validation, `.vcap` decoding, or UDP socket I/O fails.
pub async fn replay_reader<R: Read>(reader: R, config: ReplayConfig) -> Result<ReplaySummary> {
    if !config.speed.is_finite() || config.speed <= 0.0 {
        bail!(
            "invalid replay speed {}: must be finite and > 0.0",
            config.speed
        );
    }

    let mut cap = CaptureReader::new(reader).context("failed to read .vcap header for replay")?;
    let bind_addr = config
        .bind_addr
        .unwrap_or_else(|| default_bind_for(config.target));
    let socket = UdpSocket::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind replay UDP socket on {bind_addr}"))?;

    let mut summary = ReplaySummary {
        target: config.target,
        total_records_read: 0,
        packets_sent: 0,
        packets_skipped: 0,
        bytes_sent: 0,
    };
    let mut prev_sent_ts: Option<u64> = None;

    while let Some(record) = cap.next_record().context("failed to read .vcap record")? {
        summary.total_records_read = summary.total_records_read.saturating_add(1);
        if !config.direction.matches(record.direction) {
            summary.packets_skipped = summary.packets_skipped.saturating_add(1);
            continue;
        }

        if !config.no_delay
            && let Some(prev_ts) = prev_sent_ts
        {
            let delay = scaled_delay(
                record.timestamp_micros.saturating_sub(prev_ts),
                config.speed,
                config.max_delay,
            );
            if !delay.is_zero() {
                sleep(delay).await;
            }
        }
        prev_sent_ts = Some(record.timestamp_micros);

        socket
            .send_to(&record.datagram, config.target)
            .await
            .with_context(|| format!("failed to send replayed datagram to {}", config.target))?;

        summary.packets_sent = summary.packets_sent.saturating_add(1);
        summary.bytes_sent = summary
            .bytes_sent
            .saturating_add(record.datagram.len() as u64);
    }

    tracing::info!(
        target = %summary.target,
        sent = summary.packets_sent,
        skipped = summary.packets_skipped,
        bytes = summary.bytes_sent,
        "replay completed"
    );
    Ok(summary)
}

/// Opens a `.vcap` file at `path` and replays it to `config.target`.
///
/// # Errors
///
/// Returns an error if opening the file, decoding `.vcap`, or UDP socket I/O fails.
pub async fn replay_file(path: &Path, config: ReplayConfig) -> Result<ReplaySummary> {
    let file =
        File::open(path).with_context(|| format!("failed to open capture {}", path.display()))?;
    replay_reader(BufReader::new(file), config).await
}

fn default_bind_for(target: SocketAddr) -> SocketAddr {
    match target {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

fn scaled_delay(delta_micros: u64, speed: f64, max_delay: Option<Duration>) -> Duration {
    if delta_micros == 0 {
        return Duration::ZERO;
    }
    let secs = (delta_micros as f64) / 1_000_000.0 / speed;
    let raw = Duration::try_from_secs_f64(secs).unwrap_or(Duration::MAX);
    match max_delay {
        Some(cap) => raw.min(cap),
        None => raw,
    }
}
