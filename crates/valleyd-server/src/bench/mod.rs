//! Offline load and security benchmark harness for `valleyd-server` (`M4.4`, `NFR 4.1`, `NFR 4.3`).
//!
//! Provides three complementary verification harnesses without requiring Steam or a live Stardew
//! Valley client:
//! - [`run_virtual_bot_load_bench`]: deterministic full-stack 50–100 virtual bot benchmark across
//!   20 locations exercising `LidgrenPeer`, `WireCodec`, `World`, `PluginManager`, `AutosaveWorker`
//!   (`SQLite`), AFK-resilient day transition, `O(k)` AOI wire traffic measurement, and exact
//!   per-tick CPU latency quantiles (`p50`/`p95`/`p99`).
//! - [`run_security_flood_bench`]: concurrent transport + application security suite verifying
//!   per-IP `Discovery`/`Connect` rate limits, global anti-amplification budget, pending handshake
//!   caps, malformed/oversized datagrams, fragment reassembly DoS, `zlib`/`gzip` zip-bombs,
//!   `source_farmer_id` spoofing, and anti-cheat delta rollbacks while legitimate bots stay active.
//! - [`run_udp_loopback_load_bench`]: live `RunningServer` UDP loopback harness with 50 real
//!   `LidgrenClient` sockets, Control API `/api/v1/status` and Prometheus `/metrics` assertions,
//!   intraday `SQLite` autosave, and concurrent UDP flood packets.

mod helpers;
mod security_flood;
mod udp_loopback;
mod virtual_bots;

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Result, bail};
use lidgren::PeerStats;
use serde::{Deserialize, Serialize};

pub use security_flood::run_security_flood_bench;
pub use udp_loopback::run_udp_loopback_load_bench;
pub use virtual_bots::run_virtual_bot_load_bench;

/// Target maximum p99 simulation tick duration specified by `NFR 4.1` (`16.0 ms`).
pub const TARGET_TICK_P99_MS: f64 = 16.0;

/// Target maximum idle base server resident memory specified by `NFR 4.1` (`64 MiB`).
pub const TARGET_MAX_IDLE_RSS_BYTES: u64 = 64 * 1024 * 1024;

/// Target maximum process resident memory at 100 players specified by `NFR 4.1` (`512 MiB`).
pub const TARGET_MAX_RSS_BYTES: u64 = 512 * 1024 * 1024;

/// Target maximum cold server startup latency specified by `NFR 4.1` (`2_000 ms`).
pub const TARGET_MAX_COLD_START_MS: u64 = 2_000;

/// Configuration for [`run_virtual_bot_load_bench`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadBenchConfig {
    /// Total simultaneous virtual bots to connect (default `100`, proving `> 8` vanilla cap).
    pub bot_count: usize,
    /// Number of persistent world locations to populate (default `20`).
    pub location_count: usize,
    /// Number of active simulation ticks executed after all bots join and warp to buckets.
    pub active_ticks: u64,
    /// Simulated virtual milliseconds per tick (default `50 ms` = `20` TPS).
    pub tick_dt_ms: u64,
    /// How often (in ticks) a rotating subset of bots warps to an adjacent location.
    pub warp_interval_ticks: u64,
    /// How often (in ticks) a bot broadcasts a Cyrillic `ChatMessage (10)`.
    pub chat_interval_ticks: u64,
    /// Virtual-time interval (ms) for intraday `AutosaveScheduler` triggers (default `1_000 ms`).
    pub autosave_interval_ms: u64,
    /// Number of bots configured as AFK during day transition (`auto_ack_day_sync = false`).
    pub afk_bot_count: usize,
    /// Virtual-time timeout (ms) before AFK players are skipped during day transition.
    pub day_sync_timeout_ms: u64,
    /// Enable application-layer `WireCodec` compression (`zlib`, 1024 B threshold).
    pub compression_enabled: bool,
    /// Optional file path for `SQLite` WAL persistence (`None` uses `:memory:`).
    pub sqlite_path: Option<PathBuf>,
}

impl Default for LoadBenchConfig {
    fn default() -> Self {
        Self {
            bot_count: 100,
            location_count: 20,
            active_ticks: 40,
            tick_dt_ms: 50,
            warp_interval_ticks: 10,
            chat_interval_ticks: 10,
            autosave_interval_ms: 1_000,
            afk_bot_count: 5,
            day_sync_timeout_ms: 500,
            compression_enabled: true,
            sqlite_path: None,
        }
    }
}

impl LoadBenchConfig {
    /// Validates benchmark configuration invariants before execution.
    ///
    /// # Errors
    ///
    /// Returns an error if counts, tick durations, or AFK bounds are invalid.
    pub fn validate(&self) -> Result<()> {
        if self.bot_count == 0 || self.bot_count > 500 {
            bail!("bot_count must be within 1..=500 (got {})", self.bot_count);
        }
        if self.location_count == 0 || self.location_count > 200 {
            bail!(
                "location_count must be within 1..=200 (got {})",
                self.location_count
            );
        }
        if self.active_ticks == 0 {
            bail!("active_ticks must be >= 1");
        }
        if self.tick_dt_ms == 0 || self.tick_dt_ms > 1_000 {
            bail!(
                "tick_dt_ms must be within 1..=1000 (got {})",
                self.tick_dt_ms
            );
        }
        if self.afk_bot_count >= self.bot_count {
            bail!(
                "afk_bot_count ({}) must be strictly less than bot_count ({})",
                self.afk_bot_count,
                self.bot_count
            );
        }
        if self.autosave_interval_ms < 1_000 {
            bail!(
                "autosave_interval_ms must be >= 1000 (got {})",
                self.autosave_interval_ms
            );
        }
        if self.day_sync_timeout_ms < 100 {
            bail!(
                "day_sync_timeout_ms must be >= 100 (got {})",
                self.day_sync_timeout_ms
            );
        }
        Ok(())
    }
}

/// Summary statistics for measured server tick CPU durations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct TickLatencyStats {
    /// Number of measured simulation ticks.
    pub sample_count: usize,
    /// Minimum observed tick duration in milliseconds.
    pub min_ms: f64,
    /// 50th percentile (median) tick duration in milliseconds.
    pub p50_ms: f64,
    /// 95th percentile tick duration in milliseconds.
    pub p95_ms: f64,
    /// 99th percentile tick duration in milliseconds (`NFR 4.1` target `<= 16.0 ms`).
    pub p99_ms: f64,
    /// Maximum observed tick duration in milliseconds.
    pub max_ms: f64,
    /// Arithmetic mean tick duration in milliseconds.
    pub mean_ms: f64,
}

impl TickLatencyStats {
    /// Computes exact quantile statistics from a slice of measured tick [`Duration`] samples.
    #[must_use]
    pub fn from_durations(samples: &[Duration]) -> Self {
        if samples.is_empty() {
            return Self::default();
        }
        let mut sorted: Vec<f64> = samples
            .iter()
            .map(|d| d.as_secs_f64() * 1_000.0)
            .filter(|v| v.is_finite() && *v >= 0.0)
            .collect();
        if sorted.is_empty() {
            return Self::default();
        }
        sorted.sort_by(f64::total_cmp);
        let sum: f64 = sorted.iter().sum();
        let count = f64::from(u32::try_from(sorted.len()).unwrap_or(u32::MAX));
        Self {
            sample_count: sorted.len(),
            min_ms: sorted[0],
            p50_ms: percentile_sorted(&sorted, 50),
            p95_ms: percentile_sorted(&sorted, 95),
            p99_ms: percentile_sorted(&sorted, 99),
            max_ms: sorted[sorted.len().saturating_sub(1)],
            mean_ms: sum / count,
        }
    }
}

/// Quantitative comparison of actual `O(k)` AOI wire fan-out versus naive `O(N²)` broadcast.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct AoiTrafficReport {
    /// Number of inbound AOI-scoped packets processed (`FarmerDelta`, `LocationDelta`, `LocationMessage`, `WarpFarmer`).
    pub aoi_packets_sent: u64,
    /// Actual per-recipient wire deliveries emitted by the `O(k)` AOI router.
    pub aoi_deliveries_actual: u64,
    /// Hypothetical per-recipient deliveries under vanilla `O(N²)` global broadcast (`N - 1` per packet).
    pub naive_o_n2_deliveries: u64,
    /// Actual outbound wire payload bytes summed across all AOI recipients.
    pub aoi_wire_bytes_actual: u64,
    /// Hypothetical outbound wire bytes under vanilla `O(N²)` global broadcast.
    pub naive_o_n2_wire_bytes: u64,
    /// Ratio `naive_o_n2_deliveries / aoi_deliveries_actual` (`~24.75x` for 100 bots in 20 buckets).
    pub delivery_reduction_factor: f64,
    /// Ratio `naive_o_n2_wire_bytes / aoi_wire_bytes_actual`.
    pub byte_reduction_factor: f64,
    /// Count of AOI packets ever delivered to a bot outside the packet's location (must be `0`).
    pub cross_location_leaks: u64,
    /// Accepted `FarmerDelta (0)` updates routed via AOI.
    pub farmer_deltas_routed: u64,
    /// Accepted `LocationDelta (6)` updates routed via AOI.
    pub location_deltas_routed: u64,
    /// Accepted `LocationMessage (7)` updates routed via AOI.
    pub location_messages_routed: u64,
    /// Accepted `WarpFarmer (5)` transitions routed via AOI.
    pub warps_processed: u64,
}

impl AoiTrafficReport {
    /// Records one AOI broadcast of `wire_bytes` to `actual_recipients` out of `online_players`.
    pub fn record_broadcast(
        &mut self,
        wire_bytes: u64,
        actual_recipients: u64,
        online_players: u64,
    ) {
        let naive_recipients = online_players.saturating_sub(1);
        self.aoi_packets_sent = self.aoi_packets_sent.saturating_add(1);
        self.aoi_deliveries_actual = self.aoi_deliveries_actual.saturating_add(actual_recipients);
        self.naive_o_n2_deliveries = self.naive_o_n2_deliveries.saturating_add(naive_recipients);
        self.aoi_wire_bytes_actual = self
            .aoi_wire_bytes_actual
            .saturating_add(wire_bytes.saturating_mul(actual_recipients));
        self.naive_o_n2_wire_bytes = self
            .naive_o_n2_wire_bytes
            .saturating_add(wire_bytes.saturating_mul(naive_recipients));
    }

    /// Recomputes [`Self::delivery_reduction_factor`] and [`Self::byte_reduction_factor`].
    pub fn finalize_ratios(&mut self) {
        self.delivery_reduction_factor =
            ratio_u64(self.naive_o_n2_deliveries, self.aoi_deliveries_actual);
        self.byte_reduction_factor =
            ratio_u64(self.naive_o_n2_wire_bytes, self.aoi_wire_bytes_actual);
    }
}

/// Summary of the AFK-resilient day transition phase executed during the load benchmark.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayTransitionReport {
    /// `true` if day transition completed cleanly into the next day (`06:00`).
    pub completed: bool,
    /// Resulting in-game `day_of_month` after rollover.
    pub final_day_of_month: i32,
    /// Resulting in-game `time_of_day` after rollover (`600` = `06:00`).
    pub final_time_of_day: i32,
    /// Total AFK/stalled players skipped by the hard day-sync barrier timeout.
    pub afk_skipped_players: u64,
    /// Number of active (non-AFK) bots that received the server `NewDaySync (14)` completion.
    pub active_bots_synced: usize,
}

/// Summary of asynchronous intraday `SQLite` autosave execution during the load benchmark.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutosaveBenchReport {
    /// Number of intraday autosave snapshots persisted before shutdown.
    pub intraday_saves_succeeded: u64,
    /// Number of failed autosave attempts (must be `0`).
    pub saves_failed: u64,
    /// Latest persisted `snapshot_seq` reported by `AutosaveWorker`.
    pub last_saved_snapshot_seq: Option<u64>,
    /// Number of persisted player profiles verified by reloading the snapshot from storage.
    pub persisted_players_verified: usize,
}

/// Full report returned by [`run_virtual_bot_load_bench`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadBenchReport {
    /// Number of online virtual bots simulated.
    pub bot_count: usize,
    /// Number of active world locations simulated.
    pub location_count: usize,
    /// Cold server initialization duration in milliseconds (`NFR 4.1` target `< 2_000 ms`).
    pub cold_start_ms: u64,
    /// Total wall-clock time to complete `Discovery` + Lidgren + SDV join handshakes for all bots.
    pub handshake_wall_ms: u64,
    /// Per-tick CPU latency statistics across all active workload ticks.
    pub tick_latency: TickLatencyStats,
    /// Quantitative AOI `O(k)` versus `O(N²)` wire traffic report.
    pub aoi_traffic: AoiTrafficReport,
    /// Number of Cyrillic `ChatMessage (10)` broadcasts sent during the run.
    pub chat_messages_broadcast: u64,
    /// Total Cyrillic chat deliveries verified with `LanguageCode::Ru` across bots.
    pub chat_deliveries_verified: u64,
    /// Total plugin events observed via `PluginManager` / `EventBus` during the run.
    pub plugin_events_observed: u64,
    /// AFK-resilient day transition summary.
    pub day_transition: DayTransitionReport,
    /// Asynchronous intraday autosave summary.
    pub autosave: AutosaveBenchReport,
    /// Cumulative `LidgrenPeer` transport statistics on the server.
    pub peer_stats: SerializablePeerStats,
    /// Process resident set size (RSS) in bytes on Linux (`0` on unsupported OSes).
    pub process_rss_bytes: u64,
}

impl fmt::Display for LoadBenchReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "=== Virtual Bot Load Bench ({} bots / {} locations) ===",
            self.bot_count, self.location_count
        )?;
        writeln!(
            f,
            "Cold start: {} ms | Full join handshake: {} ms | RSS: {:.1} MiB",
            self.cold_start_ms,
            self.handshake_wall_ms,
            u64_to_f64(self.process_rss_bytes) / (1024.0 * 1024.0)
        )?;
        writeln!(
            f,
            "Tick CPU (n={}): min={:.3} ms p50={:.3} ms p95={:.3} ms p99={:.3} ms max={:.3} ms",
            self.tick_latency.sample_count,
            self.tick_latency.min_ms,
            self.tick_latency.p50_ms,
            self.tick_latency.p95_ms,
            self.tick_latency.p99_ms,
            self.tick_latency.max_ms
        )?;
        writeln!(
            f,
            "AOI O(k): actual={} deliveries ({} B) vs O(N²)={} deliveries ({} B) | reduction={:.2}x pkts / {:.2}x bytes | leaks={}",
            self.aoi_traffic.aoi_deliveries_actual,
            self.aoi_traffic.aoi_wire_bytes_actual,
            self.aoi_traffic.naive_o_n2_deliveries,
            self.aoi_traffic.naive_o_n2_wire_bytes,
            self.aoi_traffic.delivery_reduction_factor,
            self.aoi_traffic.byte_reduction_factor,
            self.aoi_traffic.cross_location_leaks
        )?;
        writeln!(
            f,
            "Autosave: intraday_ok={} failed={} players_persisted={} | DaySync: completed={} day={} time={} afk_skipped={}",
            self.autosave.intraday_saves_succeeded,
            self.autosave.saves_failed,
            self.autosave.persisted_players_verified,
            self.day_transition.completed,
            self.day_transition.final_day_of_month,
            self.day_transition.final_time_of_day,
            self.day_transition.afk_skipped_players
        )
    }
}

/// Configuration for [`run_security_flood_bench`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityFloodConfig {
    /// Number of legitimate bots connected and playing during the attack (default `50`).
    pub legitimate_bots: usize,
    /// Number of locations shared by the legitimate bots (default `10`).
    pub location_count: usize,
    /// Number of active simulation ticks executed while under sustained attack (default `25`).
    pub attack_ticks: u64,
    /// Simulated virtual milliseconds per tick (default `50 ms`).
    pub tick_dt_ms: u64,
    /// Single-IP `Discovery` flood probes injected per attack tick (default `40`).
    pub discovery_flood_per_tick: usize,
    /// Distinct spoofed IPs sending `Discovery` bursts to saturate global anti-amplification budget.
    pub distributed_discovery_ips: usize,
    /// Single-IP `Connect` flood probes injected per attack tick (default `25`).
    pub connect_flood_per_tick: usize,
    /// Distinct spoofed IPs opening half-open handshakes to trigger `max_pending_handshakes`.
    pub pending_handshake_flood_ips: usize,
    /// Malformed/truncated/oversized UDP datagrams injected per attack tick (default `40`).
    pub malformed_datagrams_per_tick: usize,
    /// Number of incomplete DoS fragment groups injected by a connected attacker (default `24`).
    pub fragment_dos_groups: u32,
}

impl Default for SecurityFloodConfig {
    fn default() -> Self {
        Self {
            legitimate_bots: 50,
            location_count: 10,
            attack_ticks: 25,
            tick_dt_ms: 50,
            discovery_flood_per_tick: 40,
            // Exceeds DEFAULT_MAX_TRACKED_IPS (4096) to prove LRU eviction & anti-OOM cap.
            distributed_discovery_ips: 4_500,
            connect_flood_per_tick: 25,
            pending_handshake_flood_ips: 96,
            malformed_datagrams_per_tick: 40,
            fragment_dos_groups: 24,
        }
    }
}

impl SecurityFloodConfig {
    /// Validates security flood benchmark parameters.
    ///
    /// # Errors
    ///
    /// Returns an error if counts or tick parameters are out of range.
    pub fn validate(&self) -> Result<()> {
        if self.legitimate_bots == 0 || self.legitimate_bots > 250 {
            bail!(
                "legitimate_bots must be within 1..=250 (got {})",
                self.legitimate_bots
            );
        }
        if self.location_count == 0 || self.location_count > 100 {
            bail!(
                "location_count must be within 1..=100 (got {})",
                self.location_count
            );
        }
        if self.attack_ticks == 0 {
            bail!("attack_ticks must be >= 1");
        }
        if self.tick_dt_ms == 0 || self.tick_dt_ms > 1_000 {
            bail!(
                "tick_dt_ms must be within 1..=1000 (got {})",
                self.tick_dt_ms
            );
        }
        Ok(())
    }
}

/// Report returned by [`run_security_flood_bench`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityFloodReport {
    /// Number of legitimate bots kept online throughout the entire attack.
    pub legitimate_bots: usize,
    /// Legitimate in-world actions (`FarmerDelta` / `LocationMessage`) successfully routed during attack.
    pub legitimate_actions_completed: u64,
    /// Measured server tick CPU durations while under simultaneous transport + app attacks.
    pub tick_latency: TickLatencyStats,
    /// Cumulative `LidgrenPeer` security counters proving every transport defense engaged.
    pub peer_stats: SerializablePeerStats,
    /// Total `DiscoveryResponse (137)` datagrams transmitted during the attack.
    pub discovery_responses_sent: u64,
    /// Largest single `DiscoveryResponse (137)` UDP datagram byte size observed (anti-amplification).
    pub max_discovery_response_bytes_seen: usize,
    /// Number of distinct IP buckets retained by the `Discovery` rate limiter after the flood
    /// (must remain `<= DEFAULT_MAX_TRACKED_IPS` to prevent spoofed-IP OOM).
    pub discovery_tracked_ips_after_flood: usize,
    /// Bytes buffered in incomplete fragment groups on the fragment DoS attacker's connection
    /// (must remain `<= DEFAULT_MAX_TOTAL_FRAGMENT_BYTES`).
    pub fragment_attacker_buffered_bytes: usize,
    /// Total `zlib` + `gzip` zip-bomb payloads rejected cleanly by `WireCodec` over `LidgrenPeer`.
    pub zip_bombs_rejected: u64,
    /// Subset of zip-bomb rejections verified specifically over a `CompressionCodecKind::Gzip`
    /// `LidgrenPeer` server pipeline.
    pub gzip_zip_bombs_rejected: u64,
    /// Number of spoofed `source_farmer_id` envelopes rejected before world mutation.
    pub spoofed_envelopes_rejected: u64,
    /// Number of cheated deltas (`FarmerDelta` teleport/`NaN`/protected, `TeamDelta`, `WorldDelta`) rejected.
    pub tampered_deltas_rejected: u64,
    /// Number of corrective rollback packets sent strictly back to the offending attacker.
    pub rollback_envelopes_sent: u64,
    /// `true` if legitimate players' positions, health, wallets, and locations remained uncorrupted.
    pub world_integrity_preserved: bool,
}

impl fmt::Display for SecurityFloodReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "=== Security & Flood Bench ({} legitimate bots) ===",
            self.legitimate_bots
        )?;
        writeln!(
            f,
            "Tick CPU under flood (n={}): p50={:.3} ms p95={:.3} ms p99={:.3} ms max={:.3} ms",
            self.tick_latency.sample_count,
            self.tick_latency.p50_ms,
            self.tick_latency.p95_ms,
            self.tick_latency.p99_ms,
            self.tick_latency.max_ms
        )?;
        writeln!(
            f,
            "UDP defenses: rl_disc={} rl_disc_resp={} tracked_ips={} rl_conn={} rej_pending={} wrong_app={} malformed={} bad_frag={} frag_buf={}B",
            self.peer_stats.rate_limited_discoveries,
            self.peer_stats.rate_limited_discovery_responses,
            self.discovery_tracked_ips_after_flood,
            self.peer_stats.rate_limited_connects,
            self.peer_stats.rejected_pending_handshakes,
            self.peer_stats.wrong_app_id_connects,
            self.peer_stats.malformed_datagrams,
            self.peer_stats.invalid_fragments,
            self.fragment_attacker_buffered_bytes
        )?;
        writeln!(
            f,
            "App defenses: zip_bombs={} (gzip={}) spoofed={} cheats_rejected={} rollbacks={} integrity={}",
            self.zip_bombs_rejected,
            self.gzip_zip_bombs_rejected,
            self.spoofed_envelopes_rejected,
            self.tampered_deltas_rejected,
            self.rollback_envelopes_sent,
            self.world_integrity_preserved
        )
    }
}

/// Configuration for [`run_udp_loopback_load_bench`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpLoopbackBenchConfig {
    /// Number of real `LidgrenClient` UDP bots to connect against `RunningServer` (default `50`).
    pub bot_count: usize,
    /// Number of persistent world locations (default `20`).
    pub location_count: usize,
    /// Number of active workload rounds driven by every bot over real UDP (default `6`).
    pub workload_rounds: usize,
    /// Server simulation tick rate in Hz (default `50` Hz = `20 ms`/tick).
    pub tick_rate_hz: u32,
    /// Intraday autosave interval in virtual ms (default `1_000 ms`).
    pub autosave_interval_ms: u64,
    /// Number of malformed + `Discovery` + `Connect` flood UDP datagrams fired concurrently.
    pub flood_packets_total: usize,
    /// Optional `SQLite` file path (`None` uses `:memory:`).
    pub sqlite_path: Option<PathBuf>,
}

impl Default for UdpLoopbackBenchConfig {
    fn default() -> Self {
        Self {
            bot_count: 50,
            location_count: 20,
            workload_rounds: 6,
            tick_rate_hz: 50,
            autosave_interval_ms: 1_000,
            flood_packets_total: 600,
            sqlite_path: None,
        }
    }
}

impl UdpLoopbackBenchConfig {
    /// Validates live UDP loopback benchmark settings.
    ///
    /// # Errors
    ///
    /// Returns an error if counts or rates are out of range.
    pub fn validate(&self) -> Result<()> {
        if self.bot_count == 0 || self.bot_count > 120 {
            bail!("bot_count must be within 1..=120 (got {})", self.bot_count);
        }
        if self.location_count == 0 || self.location_count > 100 {
            bail!(
                "location_count must be within 1..=100 (got {})",
                self.location_count
            );
        }
        if self.workload_rounds == 0 {
            bail!("workload_rounds must be >= 1");
        }
        if !(10..=120).contains(&self.tick_rate_hz) {
            bail!(
                "tick_rate_hz must be within 10..=120 (got {})",
                self.tick_rate_hz
            );
        }
        if self.autosave_interval_ms < 1_000 {
            bail!(
                "autosave_interval_ms must be >= 1000 (got {})",
                self.autosave_interval_ms
            );
        }
        if self.sqlite_path.is_none() && self.location_count > 15 {
            bail!(
                "in-memory sqlite_path supports at most 15 StandardValley locations (got {}); set sqlite_path for custom location counts",
                self.location_count
            );
        }
        Ok(())
    }
}

/// Report returned by [`run_udp_loopback_load_bench`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UdpLoopbackBenchReport {
    /// Number of real UDP bots connected simultaneously.
    pub bot_count: usize,
    /// Number of persistent locations initialized in `SQLite`.
    pub location_count: usize,
    /// Cold `RunningServer::start_with_options` duration in milliseconds.
    pub cold_start_ms: u64,
    /// Process resident set size (RSS) immediately after idle server startup (before bots connect,
    /// `NFR 4.1` target `< 64 MiB`), or `0` on unsupported OSes.
    pub idle_rss_bytes: u64,
    /// Online player count reported live by `GET /api/v1/status`.
    pub status_online_players: usize,
    /// Live `tick_p99_ms` reported by `GET /api/v1/status`.
    pub status_tick_p99_ms: f64,
    /// Final `tick_p99_ms` reported by `ShutdownReport`.
    pub shutdown_tick_p99_ms: f64,
    /// Total ticks executed by `RunningServer` before graceful shutdown.
    pub ticks_executed: u64,
    /// `true` if `valleyd_aoi_broadcast_bytes_total > 0` was observed in `GET /metrics`.
    pub aoi_bytes_metric_positive: bool,
    /// `true` if `valleyd_db_save_duration_seconds` was observed in `GET /metrics` (intraday autosave).
    pub db_save_metric_observed: bool,
    /// Total Cyrillic chat messages delivered across connected UDP bots.
    pub chat_deliveries_verified: u64,
    /// Cumulative `LidgrenPeer` transport counters from `ShutdownReport`.
    pub peer_stats: SerializablePeerStats,
    /// Number of persisted player profiles verified in `SQLite` after graceful shutdown.
    pub persisted_players: usize,
    /// Process resident set size (RSS) in bytes on Linux.
    pub process_rss_bytes: u64,
}

impl fmt::Display for UdpLoopbackBenchReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "=== Live RunningServer UDP Loopback Bench ({} bots / {} locations) ===",
            self.bot_count, self.location_count
        )?;
        writeln!(
            f,
            "Cold start: {} ms | Idle RSS: {:.1} MiB | Peak RSS: {:.1} MiB | Online(/status): {} | p99(/status)={:.3} ms | p99(shutdown)={:.3} ms | ticks={}",
            self.cold_start_ms,
            u64_to_f64(self.idle_rss_bytes) / (1024.0 * 1024.0),
            u64_to_f64(self.process_rss_bytes) / (1024.0 * 1024.0),
            self.status_online_players,
            self.status_tick_p99_ms,
            self.shutdown_tick_p99_ms,
            self.ticks_executed
        )?;
        writeln!(
            f,
            "Metrics: aoi_bytes_pos={} db_save_seen={} | Flood stats: malformed={} rl_disc={} rl_conn={} | persisted_players={}",
            self.aoi_bytes_metric_positive,
            self.db_save_metric_observed,
            self.peer_stats.malformed_datagrams,
            self.peer_stats.rate_limited_discoveries,
            self.peer_stats.rate_limited_connects,
            self.persisted_players
        )
    }
}

/// Serde-serializable mirror of [`lidgren::PeerStats`] for benchmark reports and JSON output.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializablePeerStats {
    /// Incoming UDP datagrams rejected by framing/MTU validation.
    pub malformed_datagrams: u64,
    /// Incoming control or ACK frames rejected for invalid syntax or limits.
    pub malformed_control_frames: u64,
    /// Frames requiring an existing connection that arrived from an unknown address.
    pub unknown_peer_frames: u64,
    /// Incoming `Connect` frames rejected due to mismatched `app_id`.
    pub wrong_app_id_connects: u64,
    /// Incoming `Discovery` probes dropped by per-IP rate limiting.
    pub rate_limited_discoveries: u64,
    /// Outbound `DiscoveryResponse` replies suppressed by the global anti-amplification budget.
    pub rate_limited_discovery_responses: u64,
    /// Incoming `Connect` requests dropped by per-IP rate limiting.
    pub rate_limited_connects: u64,
    /// Incoming `Connect` requests rejected because `max_pending_handshakes` was full.
    pub rejected_pending_handshakes: u64,
    /// Incoming handshakes rejected because `max_connections` was full.
    pub rejected_max_connections: u64,
    /// Incoming fragments rejected by reassembler validation or DoS limits.
    pub invalid_fragments: u64,
    /// Cumulative `ReliableOrdered` frame retransmissions.
    pub reliable_retransmits: u64,
}

impl From<PeerStats> for SerializablePeerStats {
    fn from(s: PeerStats) -> Self {
        Self {
            malformed_datagrams: s.malformed_datagrams,
            malformed_control_frames: s.malformed_control_frames,
            unknown_peer_frames: s.unknown_peer_frames,
            wrong_app_id_connects: s.wrong_app_id_connects,
            rate_limited_discoveries: s.rate_limited_discoveries,
            rate_limited_discovery_responses: s.rate_limited_discovery_responses,
            rate_limited_connects: s.rate_limited_connects,
            rejected_pending_handshakes: s.rejected_pending_handshakes,
            rejected_max_connections: s.rejected_max_connections,
            invalid_fragments: s.invalid_fragments,
            reliable_retransmits: s.reliable_retransmits,
        }
    }
}

fn percentile_sorted(sorted: &[f64], pct: usize) -> f64 {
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

fn ratio_u64(numerator: u64, denominator: u64) -> f64 {
    if denominator == 0 {
        return 0.0;
    }
    u64_to_f64(numerator) / u64_to_f64(denominator)
}

pub(crate) fn u64_to_f64(val: u64) -> f64 {
    let hi = u32::try_from(val >> 32).unwrap_or(u32::MAX);
    let lo = u32::try_from(val & 0xFFFF_FFFF).unwrap_or(u32::MAX);
    f64::from(hi) * 4_294_967_296.0 + f64::from(lo)
}

pub(crate) fn duration_ms_u64(dur: Duration) -> u64 {
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}
