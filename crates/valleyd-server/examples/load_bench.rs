//! Standalone offline load and security benchmark runner (`M4.4`, `NFR 4.1`, `NFR 4.3`).
//!
//! Run with:
//! ```bash
//! cargo run --release -p valleyd-server --example load_bench
//! cargo run --release -p valleyd-server --example load_bench -- --json
//! cargo run --release -p valleyd-server --example load_bench -- --check
//! ```

use std::io::Write;

use anyhow::{Result, ensure};
use serde::Serialize;
use tempfile::TempDir;
use valleyd_server::{
    LoadBenchConfig, LoadBenchReport, SecurityFloodConfig, SecurityFloodReport,
    TARGET_MAX_COLD_START_MS, TARGET_MAX_IDLE_RSS_BYTES, TARGET_MAX_RSS_BYTES, TARGET_TICK_P99_MS,
    UdpLoopbackBenchConfig, UdpLoopbackBenchReport, run_security_flood_bench,
    run_udp_loopback_load_bench, run_virtual_bot_load_bench,
};

#[derive(Serialize)]
struct CombinedBenchOutput {
    virtual_load: LoadBenchReport,
    security_flood: SecurityFloodReport,
    udp_loopback: UdpLoopbackBenchReport,
}

fn verify_strict_sla(
    virtual_load: &LoadBenchReport,
    security_flood: &SecurityFloodReport,
    udp_loopback: &UdpLoopbackBenchReport,
) -> Result<()> {
    ensure!(
        virtual_load.tick_latency.p99_ms <= TARGET_TICK_P99_MS,
        "virtual_load tick p99 {:.3} ms > {:.1} ms",
        virtual_load.tick_latency.p99_ms,
        TARGET_TICK_P99_MS
    );
    ensure!(
        virtual_load.aoi_traffic.cross_location_leaks == 0,
        "virtual_load cross-location leaks = {}",
        virtual_load.aoi_traffic.cross_location_leaks
    );
    ensure!(
        security_flood.tick_latency.p99_ms <= TARGET_TICK_P99_MS,
        "security_flood tick p99 {:.3} ms > {:.1} ms",
        security_flood.tick_latency.p99_ms,
        TARGET_TICK_P99_MS
    );
    ensure!(
        security_flood.world_integrity_preserved,
        "security_flood world integrity failed"
    );
    ensure!(
        udp_loopback.cold_start_ms < TARGET_MAX_COLD_START_MS,
        "udp_loopback cold_start {} ms >= {} ms",
        udp_loopback.cold_start_ms,
        TARGET_MAX_COLD_START_MS
    );
    ensure!(
        udp_loopback.status_tick_p99_ms <= TARGET_TICK_P99_MS
            && udp_loopback.shutdown_tick_p99_ms <= TARGET_TICK_P99_MS,
        "udp_loopback tick p99 ({:.3} / {:.3} ms) > {:.1} ms",
        udp_loopback.status_tick_p99_ms,
        udp_loopback.shutdown_tick_p99_ms,
        TARGET_TICK_P99_MS
    );
    ensure!(
        udp_loopback.idle_rss_bytes == 0 || udp_loopback.idle_rss_bytes < TARGET_MAX_IDLE_RSS_BYTES,
        "udp_loopback idle RSS {} B >= {} B",
        udp_loopback.idle_rss_bytes,
        TARGET_MAX_IDLE_RSS_BYTES
    );
    ensure!(
        udp_loopback.process_rss_bytes == 0
            || udp_loopback.process_rss_bytes < TARGET_MAX_RSS_BYTES,
        "udp_loopback peak RSS {} B >= {} B",
        udp_loopback.process_rss_bytes,
        TARGET_MAX_RSS_BYTES
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let as_json = std::env::args().any(|arg| arg == "--json");
    let check_sla = std::env::args().any(|arg| arg == "--check");
    let tmp = TempDir::new()?;

    let virtual_cfg = LoadBenchConfig {
        sqlite_path: Some(tmp.path().join("virtual_100_bots.db")),
        ..LoadBenchConfig::default()
    };
    let virtual_load = run_virtual_bot_load_bench(&virtual_cfg).await?;

    let security_flood = run_security_flood_bench(&SecurityFloodConfig::default())?;

    let udp_cfg = UdpLoopbackBenchConfig {
        sqlite_path: Some(tmp.path().join("udp_loopback_50_bots.db")),
        ..UdpLoopbackBenchConfig::default()
    };
    let udp_loopback = run_udp_loopback_load_bench(&udp_cfg).await?;

    let sla_res = if check_sla {
        verify_strict_sla(&virtual_load, &security_flood, &udp_loopback)
    } else {
        Ok(())
    };

    let mut out = std::io::stdout().lock();
    if as_json {
        let combined = CombinedBenchOutput {
            virtual_load,
            security_flood,
            udp_loopback,
        };
        let rendered = serde_json::to_string_pretty(&combined)?;
        writeln!(out, "{rendered}")?;
    } else {
        write!(out, "{virtual_load}\n{security_flood}\n{udp_loopback}")?;
    }
    sla_res
}
