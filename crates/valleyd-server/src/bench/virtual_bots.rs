//! Deterministic full-stack virtual bot load benchmark (`M4.4`, `NFR 4.1`).

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use lidgren::{DEFAULT_MAX_PENDING_HANDSHAKES, PeerConfig};
use sdv_protocol::APP_IDENTIFIER;
use sdv_protocol::packets::FacingDirection;
use sdv_protocol::schema::ProtocolSchema;
use valleyd_world::{
    AutosaveConfig, DaySyncConfig, SlotConfig, StorageBackend, WorldClockConfig, WorldConfig,
};

use crate::bench::helpers::{
    VirtualBot, VirtualServerRig, bootstrap_bench_world, build_location_delta_envelope,
    build_position_delta_envelope, connect_virtual_bots, pump_network_round,
};
use crate::bench::{
    AutosaveBenchReport, DayTransitionReport, LoadBenchConfig, LoadBenchReport,
    SerializablePeerStats, TickLatencyStats, duration_ms_u64,
};
use crate::config::CompressionCodecKind;
use crate::telemetry::read_process_rss_bytes;

const BENCH_WORLD_ID: &str = "bench_virtual_world";
const TEN_MINUTE_TICK_MS: u64 = 500;

/// Runs a deterministic full-stack 50–100 virtual bot benchmark exercising Lidgren UDP framing,
/// `WireCodec` compression, `World` AOI/validation/clock/day-sync, `PluginManager`, and
/// non-blocking `AutosaveWorker` (`SQLite`).
///
/// # Errors
///
/// Returns an error if config validation, `SQLite` setup, bot handshake, or shutdown fails.
pub async fn run_virtual_bot_load_bench(config: &LoadBenchConfig) -> Result<LoadBenchReport> {
    config.validate()?;
    let cold_start_begin = Instant::now();
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let world_cfg = build_world_config(config)?;
    let (storage, world, location_names) = bootstrap_bench_world(
        config.sqlite_path.as_deref(),
        BENCH_WORLD_ID,
        config.location_count,
        world_cfg,
        schema.clone(),
    )
    .await?;

    let peer_cfg = PeerConfig::server(APP_IDENTIFIER, 44_001)?
        .with_max_connections(config.bot_count.saturating_add(32))?
        .with_max_pending_handshakes(DEFAULT_MAX_PENDING_HANDSHAKES)?;
    let autosave_cfg = AutosaveConfig {
        enabled: true,
        interval_ms: config.autosave_interval_ms,
        save_on_day_change: true,
        save_on_shutdown: true,
        ..AutosaveConfig::default()
    };
    let codec_kind = if config.compression_enabled {
        CompressionCodecKind::Zlib
    } else {
        CompressionCodecKind::None
    };
    let mut rig = VirtualServerRig::new(
        world,
        schema,
        peer_cfg,
        codec_kind,
        Some(autosave_cfg),
        Some(&storage),
    )?;
    let cold_start_ms = duration_ms_u64(cold_start_begin.elapsed());

    let mut bots = create_bots(config)?;
    let mut now = Duration::ZERO;
    let handshake_begin = Instant::now();
    connect_virtual_bots(&mut rig, &mut bots, &mut now, 16)?;
    let handshake_wall_ms = duration_ms_u64(handshake_begin.elapsed());

    distribute_bots_across_locations(&mut rig, &mut bots, &location_names, &mut now)?;

    rig.track_aoi_traffic = true;
    let tick_samples =
        run_active_workload_phase(config, &mut rig, &mut bots, &location_names, &mut now).await?;
    let intraday_saves_succeeded = flush_intraday_autosaves(&rig).await?;
    rig.track_aoi_traffic = false;

    let day_transition = run_afk_day_transition_phase(config, &mut rig, &mut bots, &mut now)?;
    let autosave =
        finalize_autosave_and_verify(&mut rig, &*storage, intraday_saves_succeeded).await?;

    let bot_leaks: u64 = bots.iter().map(|b| b.cross_location_leaks).sum();
    rig.aoi_traffic.cross_location_leaks = rig
        .aoi_traffic
        .cross_location_leaks
        .saturating_add(bot_leaks);
    rig.aoi_traffic.finalize_ratios();

    let chat_deliveries_verified: u64 = bots.iter().map(|b| b.chat_ru_received).sum();
    let plugin_events_observed = rig.plugin_events_counter.load(Ordering::Relaxed);
    let peer_stats = SerializablePeerStats::from(rig.peer.stats());

    Ok(LoadBenchReport {
        bot_count: config.bot_count,
        location_count: config.location_count,
        cold_start_ms,
        handshake_wall_ms,
        tick_latency: TickLatencyStats::from_durations(&tick_samples),
        aoi_traffic: rig.aoi_traffic,
        chat_messages_broadcast: rig.chat_messages_broadcast,
        chat_deliveries_verified,
        plugin_events_observed,
        day_transition,
        autosave,
        peer_stats,
        process_rss_bytes: read_process_rss_bytes(),
    })
}

fn build_world_config(config: &LoadBenchConfig) -> Result<WorldConfig> {
    let slots = SlotConfig::default()
        .with_max_players(config.bot_count.saturating_add(20))?
        .with_max_lobby_sessions(config.bot_count.saturating_mul(2).max(32))?;
    let clock = WorldClockConfig {
        ten_minute_tick_ms: TEN_MINUTE_TICK_MS,
        auto_pause_when_empty: true,
        ..WorldClockConfig::default()
    };
    let day_sync = DaySyncConfig {
        barrier_timeout_ms: config.day_sync_timeout_ms,
        ..DaySyncConfig::default()
    };
    Ok(WorldConfig::default()
        .with_world_id(BENCH_WORLD_ID)?
        .with_server_name("Valleyd Bench Server")
        .with_slots(slots)
        .with_clock(clock)
        .with_day_sync(day_sync))
}

fn create_bots(config: &LoadBenchConfig) -> Result<Vec<VirtualBot>> {
    let active_cutoff = config.bot_count.saturating_sub(config.afk_bot_count);
    let mut bots = Vec::with_capacity(config.bot_count);
    for idx in 0..config.bot_count {
        let farmer_id = i64::try_from(idx)
            .context("bot index overflow")?
            .saturating_add(1_000);
        let auto_ack = idx < active_cutoff;
        bots.push(VirtualBot::new(
            idx,
            farmer_id,
            format!("Бот{idx:03}"),
            auto_ack,
        )?);
    }
    Ok(bots)
}

fn distribute_bots_across_locations(
    rig: &mut VirtualServerRig,
    bots: &mut [VirtualBot],
    location_names: &[String],
    now: &mut Duration,
) -> Result<()> {
    let loc_count = location_names.len().max(1);
    for (idx, bot) in bots.iter_mut().enumerate() {
        let target_idx = idx % loc_count;
        bot.location_idx = target_idx;
        bot.expected_location = location_names[target_idx].clone();
        bot.pos_x = 128.0;
        bot.pos_y = 128.0;
        if target_idx != 0 {
            let warp = bot.mock.build_warp(
                &location_names[target_idx],
                2,
                2,
                FacingDirection::Down,
                false,
            )?;
            bot.queue_envelope(rig.server_addr, &rig.wire, &warp)?;
        }
    }
    for _ in 0..4 {
        *now += Duration::from_millis(50);
        let _ = pump_network_round(rig, bots, *now, 50, Vec::new())?;
    }
    Ok(())
}

async fn run_active_workload_phase(
    config: &LoadBenchConfig,
    rig: &mut VirtualServerRig,
    bots: &mut [VirtualBot],
    location_names: &[String],
    now: &mut Duration,
) -> Result<Vec<Duration>> {
    let mut tick_samples = Vec::with_capacity(usize::try_from(config.active_ticks).unwrap_or(64));

    for tick_idx in 0..config.active_ticks {
        queue_bot_tick_actions(config, rig, bots, location_names, tick_idx)?;
        *now += Duration::from_millis(config.tick_dt_ms);
        let cpu = pump_network_round(rig, bots, *now, config.tick_dt_ms, Vec::new())?;
        tick_samples.push(cpu);

        if tick_idx.is_multiple_of(4) {
            tokio::task::yield_now().await;
        }
    }

    // Drain any in-flight AOI/chat ACKs and envelopes cleanly.
    for _ in 0..2 {
        *now += Duration::from_millis(config.tick_dt_ms);
        let _ = pump_network_round(rig, bots, *now, 0, Vec::new())?;
    }
    Ok(tick_samples)
}

fn queue_bot_tick_actions(
    config: &LoadBenchConfig,
    rig: &VirtualServerRig,
    bots: &mut [VirtualBot],
    location_names: &[String],
    tick_idx: u64,
) -> Result<()> {
    let tick_usize = usize::try_from(tick_idx).unwrap_or(0);
    let step_sign: f32 = if tick_idx.is_multiple_of(2) {
        1.0
    } else {
        -1.0
    };
    let loc_count = location_names.len();
    let do_warp_round = config.warp_interval_ticks > 0
        && tick_idx > 0
        && tick_idx.is_multiple_of(config.warp_interval_ticks)
        && loc_count > 1;
    let bot_len = bots.len();
    let warp_offset = tick_usize % bot_len;
    let warp_count = loc_count.min(bot_len);

    for (idx, bot) in bots.iter_mut().enumerate() {
        bot.previous_location = None;
        let is_rotating = do_warp_round && ((idx + bot_len - warp_offset) % bot_len) < warp_count;
        if is_rotating {
            queue_rotating_warp(rig, bot, location_names)?;
            continue;
        }

        bot.pos_x = (bot.pos_x + step_sign * 16.0).clamp(64.0, 2_048.0);
        bot.pos_y = (bot.pos_y + 8.0).clamp(64.0, 2_048.0);
        let facing = i32::try_from((idx + tick_usize) % 4).unwrap_or(2);
        let move_env =
            build_position_delta_envelope(&rig.schema, &bot.mock, bot.pos_x, bot.pos_y, facing)?;
        bot.queue_envelope(rig.server_addr, &rig.wire, &move_env)?;

        let loc_name = &location_names[bot.location_idx];
        if (idx + tick_usize).is_multiple_of(2) {
            let loc_env = build_location_delta_envelope(
                &rig.schema,
                &bot.mock,
                loc_name,
                tick_idx
                    .saturating_mul(1_000)
                    .saturating_add(u64::try_from(idx).unwrap_or(0)),
            )?;
            bot.queue_envelope(rig.server_addr, &rig.wire, &loc_env)?;
        } else {
            let msg_env = bot.mock.build_location_message(
                loc_name,
                false,
                Bytes::from_static(b"tile_step"),
            )?;
            bot.queue_envelope(rig.server_addr, &rig.wire, &msg_env)?;
        }
    }

    if config.chat_interval_ticks > 0 && tick_idx.is_multiple_of(config.chat_interval_ticks) {
        let speaker_idx = tick_usize % bots.len();
        let chat_env = bots[speaker_idx]
            .mock
            .build_chat(format!("Привет из долины, тик {tick_idx}!"))?;
        bots[speaker_idx].queue_envelope(rig.server_addr, &rig.wire, &chat_env)?;
    }
    Ok(())
}

fn queue_rotating_warp(
    rig: &VirtualServerRig,
    bot: &mut VirtualBot,
    location_names: &[String],
) -> Result<()> {
    let prev = bot.expected_location.clone();
    let next_loc = (bot.location_idx + 1) % location_names.len();
    bot.previous_location = Some(prev);
    bot.location_idx = next_loc;
    bot.expected_location = location_names[next_loc].clone();
    bot.pos_x = 128.0;
    bot.pos_y = 128.0;
    let warp = bot.mock.build_warp(
        &location_names[next_loc],
        2,
        2,
        FacingDirection::Right,
        false,
    )?;
    bot.queue_envelope(rig.server_addr, &rig.wire, &warp)?;
    Ok(())
}

async fn flush_intraday_autosaves(rig: &VirtualServerRig) -> Result<u64> {
    let Some(worker) = rig.autosave_worker.as_ref() else {
        return Ok(0);
    };
    let metrics = worker
        .flush()
        .await
        .context("deterministic intraday autosave flush failed")?;
    Ok(metrics.saves_succeeded)
}

fn run_afk_day_transition_phase(
    config: &LoadBenchConfig,
    rig: &mut VirtualServerRig,
    bots: &mut [VirtualBot],
    now: &mut Duration,
) -> Result<DayTransitionReport> {
    let start_day = rig.world.clock().date().day_of_month;
    let time_out = rig.world.set_time_of_day(2550)?;
    let _ = rig.world.set_clock_paused(false);
    // Dispatch the initial 01:50 WorldDelta to bots before crossing 02:00 pass-out.
    rig.dispatch_world_output(&time_out);

    // Advance virtual time past one 10-minute tick to hit 2600 (02:00) and trigger StartNewDaySync.
    *now += Duration::from_millis(TEN_MINUTE_TICK_MS);
    let _ = pump_network_round(rig, bots, *now, TEN_MINUTE_TICK_MS, Vec::new())?;

    // Drive virtual time past day_sync_timeout_ms so active bots ACK and AFK bots are skipped.
    let total_steps = (config.day_sync_timeout_ms / config.tick_dt_ms).saturating_add(6);
    for _ in 0..total_steps {
        *now += Duration::from_millis(config.tick_dt_ms);
        let _ = pump_network_round(rig, bots, *now, config.tick_dt_ms, Vec::new())?;
        if rig.world.clock().date().day_of_month != start_day {
            break;
        }
    }

    // Two extra delivery rounds so all active bots decode NewDaySync (14).
    for _ in 0..3 {
        *now += Duration::from_millis(25);
        let _ = pump_network_round(rig, bots, *now, 0, Vec::new())?;
    }

    let final_day = rig.world.clock().date().day_of_month;
    let final_time = rig.world.clock().time_of_day();
    let active_cutoff = config.bot_count.saturating_sub(config.afk_bot_count);
    let active_bots_synced = bots[..active_cutoff]
        .iter()
        .filter(|b| !b.mock.received_new_day_sync().is_empty())
        .count();

    Ok(DayTransitionReport {
        completed: final_day != start_day && final_time == 600,
        final_day_of_month: final_day,
        final_time_of_day: final_time,
        afk_skipped_players: rig.world.day_sync_metrics().afk_players_skipped,
        active_bots_synced,
    })
}

async fn finalize_autosave_and_verify(
    rig: &mut VirtualServerRig,
    storage: &dyn StorageBackend,
    intraday_saves_succeeded: u64,
) -> Result<AutosaveBenchReport> {
    let final_snap = rig
        .world
        .capture_snapshot()
        .context("failed to capture final benchmark snapshot")?;
    let worker = rig
        .autosave_worker
        .take()
        .ok_or_else(|| anyhow!("benchmark AutosaveWorker missing"))?;
    let final_metrics = worker
        .shutdown(Some(final_snap))
        .await
        .context("failed to shut down benchmark AutosaveWorker")?;

    let reloaded = storage
        .load_snapshot(BENCH_WORLD_ID)
        .await
        .context("failed to reload persisted benchmark snapshot")?
        .ok_or_else(|| anyhow!("persisted benchmark snapshot missing"))?;
    let persisted_players_verified = reloaded.players.len();
    storage
        .close()
        .await
        .context("failed to close benchmark SQLite storage")?;

    Ok(AutosaveBenchReport {
        intraday_saves_succeeded,
        saves_failed: final_metrics.saves_failed,
        last_saved_snapshot_seq: final_metrics.last_saved_snapshot_seq,
        persisted_players_verified,
    })
}
