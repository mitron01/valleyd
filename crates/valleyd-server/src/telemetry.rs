//! Runtime tick telemetry (TPS, p50/p95/p99 tick duration, RSS memory) and Prometheus delta sync.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use lidgren::PeerStats;
use valleyd_api::{ApiMetrics, RuntimeTelemetrySnapshot};
use valleyd_plugin::PluginManager;
use valleyd_world::{AutosaveMetrics, World};

/// Sliding window size for tick duration quantile and TPS estimation.
const TICK_WINDOW_SAMPLES: usize = 256;

/// Minimum interval between `/proc/self/status` RSS reads to avoid per-tick procfs syscalls.
const RSS_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

/// Tracks game-loop TPS, tick duration quantiles, process RSS, and monotonic watermarks for
/// Prometheus counter updates.
#[derive(Debug)]
pub struct RuntimeTelemetry {
    started_at: Instant,
    tick_durations_ms: VecDeque<f64>,
    tick_durations_us: VecDeque<u64>,
    tick_intervals_ms: VecDeque<f64>,
    total_ticks: u64,
    last_retransmits: u64,
    last_saves_completed: u64,
    last_saves_failed: u64,
    cached_rss_bytes: u64,
    last_rss_sample_at: Option<Instant>,
    snapshot: RuntimeTelemetrySnapshot,
}

/// Snapshot of inputs observed at the end of one simulation tick.
pub struct TickObservation<'a> {
    /// Wall-clock time spent executing the tick body.
    pub tick_duration: Duration,
    /// Wall-clock interval elapsed since the previous tick.
    pub interval_since_prev: Duration,
    /// Authoritative world reference.
    pub world: &'a World,
    /// Plugin manager reference.
    pub plugins: &'a PluginManager,
    /// Lidgren transport statistics snapshot.
    pub peer_stats: PeerStats,
    /// Background autosave metrics snapshot.
    pub autosave_metrics: &'a AutosaveMetrics,
    /// Optional Prometheus exporter for `valleyd-api`.
    pub api_metrics: Option<&'a ApiMetrics>,
}

impl RuntimeTelemetry {
    /// Creates a new telemetry tracker anchored at `Instant::now()`.
    #[must_use]
    pub fn new(target_tick_rate_hz: u32) -> Self {
        Self {
            started_at: Instant::now(),
            tick_durations_ms: VecDeque::with_capacity(TICK_WINDOW_SAMPLES),
            tick_durations_us: VecDeque::with_capacity(TICK_WINDOW_SAMPLES),
            tick_intervals_ms: VecDeque::with_capacity(TICK_WINDOW_SAMPLES),
            total_ticks: 0,
            last_retransmits: 0,
            last_saves_completed: 0,
            last_saves_failed: 0,
            cached_rss_bytes: read_process_rss_bytes(),
            last_rss_sample_at: None,
            snapshot: RuntimeTelemetrySnapshot {
                tps: f64::from(target_tick_rate_hz),
                ..RuntimeTelemetrySnapshot::default()
            },
        }
    }

    /// Returns the total number of simulation ticks executed since startup.
    #[must_use]
    pub const fn total_ticks(&self) -> u64 {
        self.total_ticks
    }

    /// Returns the latest computed [`RuntimeTelemetrySnapshot`].
    #[must_use]
    pub const fn snapshot(&self) -> &RuntimeTelemetrySnapshot {
        &self.snapshot
    }

    /// Returns exact `(p50, p95, p99)` simulation tick durations in microseconds from the latest
    /// sliding window.
    #[must_use]
    pub fn tick_quantiles_us(&self) -> (u64, u64, u64) {
        if self.tick_durations_us.is_empty() {
            return (0, 0, 0);
        }
        let mut sorted: Vec<u64> = self.tick_durations_us.iter().copied().collect();
        sorted.sort_unstable();
        (
            percentile_u64(&sorted, 50),
            percentile_u64(&sorted, 95),
            percentile_u64(&sorted, 99),
        )
    }

    /// Records one completed simulation tick and refreshes `snapshot` and optional Prometheus
    /// [`ApiMetrics`]. Returns `true` if `autosave_metrics.saves_failed` increased since the last
    /// observation (signaling the caller to re-mark `AutosaveScheduler` dirty).
    pub fn record_tick(&mut self, obs: &TickObservation<'_>) -> bool {
        self.total_ticks = self.total_ticks.saturating_add(1);
        let dur_ms = obs.tick_duration.as_secs_f64() * 1_000.0;
        let dur_us = u64::try_from(obs.tick_duration.as_micros()).unwrap_or(u64::MAX);
        let step_ms = obs.interval_since_prev.as_secs_f64() * 1_000.0;

        push_bounded(&mut self.tick_durations_ms, dur_ms);
        push_bounded_u64(&mut self.tick_durations_us, dur_us);
        if step_ms > 0.0 {
            push_bounded(&mut self.tick_intervals_ms, step_ms);
        }

        let (p50, p95, p99) = compute_quantiles(&self.tick_durations_ms);
        let tps = compute_tps(&self.tick_intervals_ms, self.snapshot.tps);
        let now = Instant::now();
        if self
            .last_rss_sample_at
            .is_none_or(|prev| now.saturating_duration_since(prev) >= RSS_SAMPLE_INTERVAL)
        {
            self.cached_rss_bytes = read_process_rss_bytes();
            self.last_rss_sample_at = Some(now);
        }
        self.snapshot = RuntimeTelemetrySnapshot {
            tps,
            tick_p50_ms: p50,
            tick_p95_ms: p95,
            tick_p99_ms: p99,
            memory_rss_bytes: self.cached_rss_bytes,
            uptime_secs: self.started_at.elapsed().as_secs(),
        };

        let retransmit_delta = obs
            .peer_stats
            .reliable_retransmits
            .saturating_sub(self.last_retransmits);
        self.last_retransmits = obs.peer_stats.reliable_retransmits;

        let saves_completed = obs
            .autosave_metrics
            .saves_succeeded
            .saturating_add(obs.autosave_metrics.saves_failed);
        let new_save_completed = saves_completed > self.last_saves_completed;
        self.last_saves_completed = saves_completed;

        let new_save_failure = obs.autosave_metrics.saves_failed > self.last_saves_failed;
        self.last_saves_failed = obs.autosave_metrics.saves_failed;

        if let Some(metrics) = obs.api_metrics {
            metrics.sync_from_world_and_plugins(
                obs.world,
                obs.plugins,
                tps,
                obs.tick_duration.as_secs_f64(),
            );
            if retransmit_delta > 0 {
                metrics.add_lidgren_retransmits(retransmit_delta);
            }
            if new_save_completed && let Some(ms) = obs.autosave_metrics.last_save_duration_ms {
                let secs = f64::from(u32::try_from(ms).unwrap_or(u32::MAX)) / 1_000.0;
                metrics.record_db_save_duration_seconds(secs);
            }
        }

        new_save_failure
    }
}

fn push_bounded(buf: &mut VecDeque<f64>, sample: f64) {
    if !sample.is_finite() || sample < 0.0 {
        return;
    }
    if buf.len() >= TICK_WINDOW_SAMPLES {
        let _ = buf.pop_front();
    }
    buf.push_back(sample);
}

fn push_bounded_u64(buf: &mut VecDeque<u64>, sample: u64) {
    if buf.len() >= TICK_WINDOW_SAMPLES {
        let _ = buf.pop_front();
    }
    buf.push_back(sample);
}

fn percentile_u64(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = sorted
        .len()
        .saturating_sub(1)
        .saturating_mul(pct)
        .div_ceil(100)
        .min(sorted.len().saturating_sub(1));
    sorted[idx]
}

fn compute_tps(intervals_ms: &VecDeque<f64>, fallback: f64) -> f64 {
    if intervals_ms.is_empty() {
        return fallback;
    }
    let sum: f64 = intervals_ms.iter().sum();
    if sum <= 0.0 || !sum.is_finite() {
        return fallback;
    }
    let count = f64::from(u32::try_from(intervals_ms.len()).unwrap_or(u32::MAX));
    let avg_ms = sum / count;
    if avg_ms <= 0.0 {
        fallback
    } else {
        (1_000.0 / avg_ms).min(1_000.0)
    }
}

fn compute_quantiles(samples: &VecDeque<f64>) -> (f64, f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    let mut sorted: Vec<f64> = samples.iter().copied().collect();
    sorted.sort_by(f64::total_cmp);
    (
        percentile(&sorted, 50),
        percentile(&sorted, 95),
        percentile(&sorted, 99),
    )
}

fn percentile(sorted: &[f64], pct: usize) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = sorted
        .len()
        .saturating_sub(1)
        .saturating_mul(pct)
        .div_ceil(100)
        .min(sorted.len().saturating_sub(1));
    sorted[idx]
}

/// Returns the current process resident set size (RSS) in bytes on Linux, or `0` on other targets.
#[must_use]
#[cfg(target_os = "linux")]
pub fn read_process_rss_bytes() -> u64 {
    // Parse `VmRSS:` (reported in KiB, independent of host OS page size on x86_64/ARM64).
    let Ok(raw) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let Some(kib) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            else {
                return 0;
            };
            return kib.saturating_mul(1024);
        }
    }
    0
}

/// Returns the current process resident set size (RSS) in bytes on Linux, or `0` on other targets.
#[must_use]
#[cfg(not(target_os = "linux"))]
pub fn read_process_rss_bytes() -> u64 {
    0
}
