//! Automated offline load and security benchmark suite (`M4.4`, `NFR 4.1, 4.3`).
//!
//! Verifies:
//! 1. 100 virtual bots across 20 locations (`> 8` vanilla cap) with movement, location deltas &
//!    messages, warps, Cyrillic chat, intraday `SQLite` autosave, and AFK-resilient day transition:
//!    - tick CPU `p99 <= 16.0 ms` (`NFR 4.1`),
//!    - linear `O(k)` AOI wire traffic (`>= 15x` delivery & byte reduction vs `O(N²)`) with `0`
//!      cross-location leaks,
//!    - cold start `< 2_000 ms` and RSS `< 512 MiB`.
//! 2. 50 legitimate bots under simultaneous UDP `Discovery`/`Connect` flood, anti-amplification
//!    saturation, pending handshake flood, malformed/oversized datagrams, fragment DoS,
//!    `zlib`/`gzip` zip-bombs, `source_farmer_id` spoofing, and anti-cheat delta rollbacks:
//!    - every defense counter triggers, world integrity stays intact, and tick `p99 <= 16.0 ms`.
//! 3. Live `RunningServer` UDP loopback with 50 real `LidgrenClient` sockets across 20 locations,
//!    concurrent UDP flood, Control API `/api/v1/status`, Prometheus `/metrics`, intraday autosave,
//!    and graceful shutdown persistence in `SQLite`.
//! 4. Config validation and percentile / AOI math unit checks.

use std::time::Duration;

use lidgren::{DEFAULT_MAX_TOTAL_FRAGMENT_BYTES, DEFAULT_MAX_TRACKED_IPS};
use tempfile::TempDir;
use valleyd_server::{
    AoiTrafficReport, LoadBenchConfig, SecurityFloodConfig, TARGET_MAX_COLD_START_MS,
    TARGET_MAX_IDLE_RSS_BYTES, TARGET_MAX_RSS_BYTES, TARGET_TICK_P99_MS, TickLatencyStats,
    UdpLoopbackBenchConfig, run_security_flood_bench, run_udp_loopback_load_bench,
    run_virtual_bot_load_bench,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Strict `NFR 4.1` tick latency SLA (`<= 16.0 ms`) enforced in optimized (`--release`) builds.
/// Unoptimized debug builds (`opt-level = 0` running concurrently with 370+ tests under
/// `cargo nextest`) use an `80.0 ms` regression guardrail while keeping all deterministic AOI,
/// security, persistence, and RAM caps identical. Run `just bench` to enforce strict `16.0 ms`
/// in release mode.
#[cfg(not(debug_assertions))]
const EFFECTIVE_TICK_P99_LIMIT_MS: f64 = TARGET_TICK_P99_MS;
#[cfg(debug_assertions)]
const EFFECTIVE_TICK_P99_LIMIT_MS: f64 = 80.0;

#[tokio::test]
async fn virtual_load_bench_100_bots_20_locations_meets_p99_aoi_autosave_and_day_sync() -> TestResult
{
    let tmp = TempDir::new()?;
    let cfg = LoadBenchConfig {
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
        sqlite_path: Some(tmp.path().join("virtual_100_bots.db")),
    };

    let report = run_virtual_bot_load_bench(&cfg).await?;

    // NFR 4.1: cold start, 100 simultaneous players (> 8 vanilla cap), p99 <= 16 ms, RSS < 512 MiB.
    assert_eq!(report.bot_count, 100);
    assert_eq!(report.location_count, 20);
    assert!(
        report.cold_start_ms < TARGET_MAX_COLD_START_MS,
        "cold start {} ms exceeded {} ms",
        report.cold_start_ms,
        TARGET_MAX_COLD_START_MS
    );
    assert_eq!(report.tick_latency.sample_count, 40);
    assert!(
        report.tick_latency.p99_ms <= EFFECTIVE_TICK_P99_LIMIT_MS,
        "100-bot tick p99 {:.3} ms exceeded limit {:.1} ms (release SLA {:.1} ms; p50={:.3} ms, p95={:.3} ms, max={:.3} ms)",
        report.tick_latency.p99_ms,
        EFFECTIVE_TICK_P99_LIMIT_MS,
        TARGET_TICK_P99_MS,
        report.tick_latency.p50_ms,
        report.tick_latency.p95_ms,
        report.tick_latency.max_ms
    );
    if report.process_rss_bytes > 0 {
        assert!(
            report.process_rss_bytes < TARGET_MAX_RSS_BYTES,
            "process RSS {} B exceeded 512 MiB target",
            report.process_rss_bytes
        );
    }

    // NFR 4.1 / FR-04.4: O(k) AOI wire traffic vs O(N²) naive broadcast and zero cross-location leaks.
    assert_eq!(report.aoi_traffic.cross_location_leaks, 0);
    assert!(report.aoi_traffic.farmer_deltas_routed >= 3_000);
    assert!(report.aoi_traffic.location_deltas_routed >= 1_500);
    assert!(report.aoi_traffic.location_messages_routed >= 1_500);
    assert!(report.aoi_traffic.warps_processed >= 40);
    assert!(
        report.aoi_traffic.delivery_reduction_factor >= 15.0,
        "expected >= 15x AOI delivery reduction vs O(N²), got {:.2}x (actual={} vs naive={})",
        report.aoi_traffic.delivery_reduction_factor,
        report.aoi_traffic.aoi_deliveries_actual,
        report.aoi_traffic.naive_o_n2_deliveries
    );
    assert!(
        report.aoi_traffic.byte_reduction_factor >= 15.0,
        "expected >= 15x AOI wire byte reduction vs O(N²), got {:.2}x (actual={} B vs naive={} B)",
        report.aoi_traffic.byte_reduction_factor,
        report.aoi_traffic.aoi_wire_bytes_actual,
        report.aoi_traffic.naive_o_n2_wire_bytes
    );

    // Cyrillic chat (4 broadcasts × 99 non-sender peers = 396 deliveries), plugin EventBus
    // observability, intraday SQLite autosave, and AFK day rollover.
    assert_eq!(report.chat_messages_broadcast, 4);
    assert_eq!(report.chat_deliveries_verified, 396);
    assert!(report.plugin_events_observed >= 6_000);
    assert!(
        report.autosave.intraday_saves_succeeded >= 1,
        "expected >= 1 intraday autosave during active load"
    );
    assert_eq!(report.autosave.saves_failed, 0);
    assert!(report.autosave.last_saved_snapshot_seq.is_some());
    assert_eq!(report.autosave.persisted_players_verified, 100);

    assert!(report.day_transition.completed);
    assert_eq!(report.day_transition.final_day_of_month, 2);
    assert_eq!(report.day_transition.final_time_of_day, 600);
    assert_eq!(report.day_transition.afk_skipped_players, 5);
    assert_eq!(report.day_transition.active_bots_synced, 95);
    Ok(())
}

#[test]
fn security_flood_bench_50_bots_resists_udp_fragment_zipbomb_spoof_and_cheats() -> TestResult {
    let cfg = SecurityFloodConfig::default();
    let report = run_security_flood_bench(&cfg)?;

    assert_eq!(report.legitimate_bots, 50);
    assert!(
        report.legitimate_actions_completed >= 2_000,
        "legitimate gameplay actions degraded under flood: {}",
        report.legitimate_actions_completed
    );
    assert!(
        report.tick_latency.p99_ms <= EFFECTIVE_TICK_P99_LIMIT_MS,
        "tick p99 under flood {:.3} ms exceeded limit {:.1} ms (release SLA {:.1} ms; max={:.3} ms)",
        report.tick_latency.p99_ms,
        EFFECTIVE_TICK_P99_LIMIT_MS,
        TARGET_TICK_P99_MS,
        report.tick_latency.max_ms
    );

    // Transport defenses (FR-01.7 / NFR 4.3).
    assert!(report.peer_stats.rate_limited_discoveries > 0);
    assert!(report.peer_stats.rate_limited_discovery_responses > 0);
    assert!(report.peer_stats.rate_limited_connects > 0);
    assert!(report.peer_stats.rejected_pending_handshakes > 0);
    assert!(report.peer_stats.wrong_app_id_connects > 0);
    assert!(report.peer_stats.malformed_datagrams > 0);
    // Wave 1 (2 MessageTooLarge) + Wave 2 (2 TooManyChunks)
    // + Wave 3 (1 TotalBufferLimitExceeded) + Wave 4 (3 TooManyActiveGroups) = 8 rejects.
    assert!(
        report.peer_stats.invalid_fragments >= 8,
        "expected >= 8 rejected DoS fragments across all 4 limits, got {}",
        report.peer_stats.invalid_fragments
    );
    assert!(
        report.fragment_attacker_buffered_bytes >= 3_500_000
            && report.fragment_attacker_buffered_bytes <= DEFAULT_MAX_TOTAL_FRAGMENT_BYTES,
        "fragment attacker buffered {} B must prove real 3.5..=4.0 MiB saturation (cap {})",
        report.fragment_attacker_buffered_bytes,
        DEFAULT_MAX_TOTAL_FRAGMENT_BYTES
    );
    assert!(report.discovery_responses_sent > 0);
    // Anti-OOM LRU eviction: > 4096 distinct spoofed IPs attacked, table stays capped at 4096.
    assert!(
        report.discovery_tracked_ips_after_flood > 0
            && report.discovery_tracked_ips_after_flood <= DEFAULT_MAX_TRACKED_IPS,
        "discovery tracked IPs {} exceeded DEFAULT_MAX_TRACKED_IPS ({})",
        report.discovery_tracked_ips_after_flood,
        DEFAULT_MAX_TRACKED_IPS
    );
    // Anti-amplification: 5-byte Lidgren frame header + <= 512-byte DiscoveryResponse cap.
    assert!(
        report.max_discovery_response_bytes_seen <= 517,
        "DiscoveryResponse datagram {} B exceeded anti-amplification bound",
        report.max_discovery_response_bytes_seen
    );

    // Application defenses (FR-02.2 / FR-04.6 / NFR 4.3): both zlib and gzip over live LidgrenPeer.
    assert!(report.zip_bombs_rejected >= 6);
    assert!(report.gzip_zip_bombs_rejected >= 1);
    assert!(report.spoofed_envelopes_rejected >= 2);
    assert!(report.tampered_deltas_rejected >= 5);
    assert!(report.rollback_envelopes_sent >= 5);
    assert!(report.world_integrity_preserved);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_loopback_50_bots_running_server_with_concurrent_flood_and_autosave() -> TestResult {
    let tmp = TempDir::new()?;
    let cfg = UdpLoopbackBenchConfig {
        bot_count: 50,
        location_count: 20,
        workload_rounds: 6,
        tick_rate_hz: 50,
        autosave_interval_ms: 1_000,
        flood_packets_total: 600,
        sqlite_path: Some(tmp.path().join("udp_loopback_50_bots.db")),
    };

    let report = run_udp_loopback_load_bench(&cfg).await?;

    assert_eq!(report.bot_count, 50);
    assert_eq!(report.location_count, 20);
    assert_eq!(report.status_online_players, 50);
    assert!(report.cold_start_ms < TARGET_MAX_COLD_START_MS);
    assert!(
        report.status_tick_p99_ms <= EFFECTIVE_TICK_P99_LIMIT_MS,
        "live /api/v1/status tick_p99_ms {:.3} ms exceeded limit {:.1} ms (release SLA {:.1} ms)",
        report.status_tick_p99_ms,
        EFFECTIVE_TICK_P99_LIMIT_MS,
        TARGET_TICK_P99_MS
    );
    assert!(
        report.shutdown_tick_p99_ms <= EFFECTIVE_TICK_P99_LIMIT_MS,
        "live ShutdownReport tick_p99_ms {:.3} ms exceeded limit {:.1} ms (release SLA {:.1} ms)",
        report.shutdown_tick_p99_ms,
        EFFECTIVE_TICK_P99_LIMIT_MS,
        TARGET_TICK_P99_MS
    );
    assert!(report.ticks_executed >= 20);
    assert!(report.aoi_bytes_metric_positive);
    assert!(report.db_save_metric_observed);
    assert!(report.chat_deliveries_verified >= 50);

    // Concurrent real UDP flood was absorbed and counted by LidgrenPeer.
    assert!(report.peer_stats.malformed_datagrams > 0);
    assert!(report.peer_stats.rate_limited_discoveries > 0);
    assert!(report.peer_stats.rate_limited_connects > 0);

    // All 50 connected player profiles persisted atomically in SQLite; verify both NFR 4.1 RAM caps.
    assert_eq!(report.persisted_players, 50);
    if report.idle_rss_bytes > 0 {
        assert!(
            report.idle_rss_bytes < TARGET_MAX_IDLE_RSS_BYTES,
            "idle base server RSS {} B exceeded NFR 4.1 64 MiB cap",
            report.idle_rss_bytes
        );
    }
    if report.process_rss_bytes > 0 {
        assert!(report.process_rss_bytes < TARGET_MAX_RSS_BYTES);
    }
    Ok(())
}

#[test]
fn bench_config_validation_and_percentile_aoi_math() {
    let bad_load = LoadBenchConfig {
        bot_count: 0,
        ..LoadBenchConfig::default()
    };
    assert!(bad_load.validate().is_err());

    let bad_afk = LoadBenchConfig {
        afk_bot_count: LoadBenchConfig::default().bot_count,
        ..LoadBenchConfig::default()
    };
    assert!(bad_afk.validate().is_err());

    let bad_sec = SecurityFloodConfig {
        attack_ticks: 0,
        ..SecurityFloodConfig::default()
    };
    assert!(bad_sec.validate().is_err());

    let bad_udp = UdpLoopbackBenchConfig {
        tick_rate_hz: 200,
        ..UdpLoopbackBenchConfig::default()
    };
    assert!(bad_udp.validate().is_err());

    let bad_in_memory_locs = UdpLoopbackBenchConfig {
        location_count: 20,
        sqlite_path: None,
        ..UdpLoopbackBenchConfig::default()
    };
    assert!(bad_in_memory_locs.validate().is_err());

    let samples: Vec<Duration> = (1..=100).map(Duration::from_millis).collect();
    let stats = TickLatencyStats::from_durations(&samples);
    assert_eq!(stats.sample_count, 100);
    assert!((stats.min_ms - 1.0).abs() < 0.01);
    assert!((stats.p50_ms - 51.0).abs() < 0.01);
    assert!((stats.p95_ms - 96.0).abs() < 0.01);
    assert!((stats.p99_ms - 100.0).abs() < 0.01);
    assert!((stats.max_ms - 100.0).abs() < 0.01);

    let mut aoi = AoiTrafficReport::default();
    aoi.record_broadcast(100, 4, 100);
    aoi.finalize_ratios();
    assert_eq!(aoi.aoi_deliveries_actual, 4);
    assert_eq!(aoi.naive_o_n2_deliveries, 99);
    assert!((aoi.delivery_reduction_factor - 24.75).abs() < 0.01);
    assert!((aoi.byte_reduction_factor - 24.75).abs() < 0.01);
}
