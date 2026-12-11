//! Concurrent transport + application security & flood benchmark (`M4.4`, `NFR 4.3`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::Bytes;
use lidgren::{
    ConnectionStatus, DEFAULT_MAX_FRAGMENT_MESSAGE_BYTES, DEFAULT_MAX_PENDING_HANDSHAKES,
    PeerConfig,
};
use sdv_protocol::APP_IDENTIFIER;
use sdv_protocol::chat::{ChatMessage, ChatMessageCodec, ProvisionalV16ChatCodec};
use sdv_protocol::envelope::{MessageType, OutgoingMessage};
use sdv_protocol::packets::FacingDirection;
use sdv_protocol::schema::ProtocolSchema;
use valleyd_world::{
    FarmerId, LocationDefinition, LocationId, SlotConfig, TeamWalletConfig, World, WorldConfig,
};

use crate::bench::helpers::{
    VirtualBot, VirtualServerRig, build_bench_locations, build_cheated_farmer_delta,
    build_cheated_team_delta, build_cheated_world_delta, build_position_delta_envelope,
    build_zip_bomb_payloads, connect_virtual_bots, encode_connect_datagram,
    encode_discovery_datagram, encode_dos_fragment_datagram, pump_network_round,
};
use crate::bench::{
    SecurityFloodConfig, SecurityFloodReport, SerializablePeerStats, TickLatencyStats,
};
use crate::config::CompressionCodecKind;

const SECURITY_STARTING_MONEY: i32 = 500;

/// Runs a full-stack security & flood benchmark combining 50+ active legitimate bots with
/// simultaneous UDP `Discovery`/`Connect` floods, anti-amplification saturation, malformed
/// datagrams, fragment DoS, `zlib`/`gzip` zip-bombs, `source_farmer_id` spoofing, and anti-cheat
/// delta tampering.
///
/// # Errors
///
/// Returns an error if config validation, world setup, or legitimate bot handshakes fail.
pub fn run_security_flood_bench(config: &SecurityFloodConfig) -> Result<SecurityFloodReport> {
    config.validate()?;
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let specs = build_bench_locations(config.location_count)?;
    let location_names: Vec<String> = specs
        .iter()
        .map(|s| s.definition.id.as_str().to_owned())
        .collect();
    let initial_locations: Vec<LocationDefinition> =
        specs.into_iter().map(|s| s.definition).collect();

    let world_cfg = build_security_world_config(config, initial_locations)?;
    let world = World::new(world_cfg, schema.clone())?;
    let peer_cfg = PeerConfig::server(APP_IDENTIFIER, 44_999)?
        .with_max_connections(config.legitimate_bots.saturating_add(16))?
        .with_max_pending_handshakes(DEFAULT_MAX_PENDING_HANDSHAKES)?;
    let mut rig = VirtualServerRig::new(
        world,
        schema.clone(),
        peer_cfg,
        CompressionCodecKind::Zlib,
        None,
        None,
    )?;

    let mut bots = create_legitimate_and_attacker_bots(config)?;
    let mut now = Duration::ZERO;
    connect_virtual_bots(&mut rig, &mut bots, &mut now, 16)?;
    place_legitimate_bots(
        &mut rig,
        &mut bots,
        config.legitimate_bots,
        &location_names,
        &mut now,
    )?;

    // Also open one raw Lidgren connection dedicated strictly to FragmentReassembler DoS frames.
    let frag_attacker_addr = connect_raw_fragment_attacker(&mut rig, &mut bots, &mut now)?;

    let (zlib_bomb, gzip_bomb) = build_zip_bomb_payloads()?;
    let pre_attack_wallet = rig.world.config().wallet.shared_money;
    let tick_samples = run_attack_ticks(
        config,
        &mut rig,
        &mut bots,
        &location_names,
        frag_attacker_addr,
        &zlib_bomb,
        &mut now,
    )?;

    let gzip_zip_bombs_rejected = verify_gzip_zip_bomb_over_lidgren(&schema, &gzip_bomb)?;
    let integrity_ok =
        verify_world_integrity(&rig, &bots, config.legitimate_bots, pre_attack_wallet);
    let legitimate_actions_completed = rig
        .world
        .aoi_metrics()
        .location_messages_routed
        .saturating_add(rig.world.validation_metrics().farmer_deltas_accepted);
    let fragment_attacker_buffered_bytes = rig
        .peer
        .connection_info(frag_attacker_addr)
        .map_or(usize::MAX, |info| info.buffered_fragment_bytes);

    Ok(SecurityFloodReport {
        legitimate_bots: config.legitimate_bots,
        legitimate_actions_completed,
        tick_latency: TickLatencyStats::from_durations(&tick_samples),
        peer_stats: SerializablePeerStats::from(rig.peer.stats()),
        discovery_responses_sent: rig.discovery_responses_sent,
        max_discovery_response_bytes_seen: rig.max_discovery_response_bytes_seen,
        discovery_tracked_ips_after_flood: rig.peer.discovery_tracked_ip_count(),
        fragment_attacker_buffered_bytes,
        zip_bombs_rejected: rig
            .zip_bombs_rejected
            .saturating_add(gzip_zip_bombs_rejected),
        gzip_zip_bombs_rejected,
        spoofed_envelopes_rejected: rig.spoofed_envelopes_rejected,
        tampered_deltas_rejected: rig.tampered_deltas_rejected,
        rollback_envelopes_sent: rig.rollback_envelopes_sent,
        world_integrity_preserved: integrity_ok,
    })
}

fn build_security_world_config(
    config: &SecurityFloodConfig,
    initial_locations: Vec<LocationDefinition>,
) -> Result<WorldConfig> {
    let slots = SlotConfig::default()
        .with_max_players(config.legitimate_bots.saturating_add(16))?
        .with_max_lobby_sessions(config.legitimate_bots.saturating_mul(2).max(32))?;
    let wallet = TeamWalletConfig {
        use_separate_wallets: false,
        shared_money: SECURITY_STARTING_MONEY,
    };
    Ok(WorldConfig::default()
        .with_world_id("bench_security_world")?
        .with_server_name("Valleyd Security Bench")
        .with_slots(slots)
        .with_wallet(wallet)
        .with_initial_locations(initial_locations)
        .with_spawn_location(LocationId::new("Farm")?))
}

fn create_legitimate_and_attacker_bots(config: &SecurityFloodConfig) -> Result<Vec<VirtualBot>> {
    // Indices 0..legitimate_bots are legitimate players; last bot is the in-world app attacker.
    let total = config.legitimate_bots.saturating_add(1);
    let mut bots = Vec::with_capacity(total);
    for idx in 0..total {
        let farmer_id = i64::try_from(idx)
            .context("bot index overflow")?
            .saturating_add(2_000);
        let name = if idx < config.legitimate_bots {
            format!("Игрок{idx:03}")
        } else {
            "AppAttacker".to_owned()
        };
        bots.push(VirtualBot::new(idx, farmer_id, name, true)?);
    }
    Ok(bots)
}

fn place_legitimate_bots(
    rig: &mut VirtualServerRig,
    bots: &mut [VirtualBot],
    legitimate_count: usize,
    location_names: &[String],
    now: &mut Duration,
) -> Result<()> {
    let loc_count = location_names.len().max(1);
    for (idx, bot) in bots.iter_mut().take(legitimate_count).enumerate() {
        let loc_idx = idx % loc_count;
        bot.location_idx = loc_idx;
        bot.expected_location = location_names[loc_idx].clone();
        bot.pos_x = 128.0;
        bot.pos_y = 128.0;
        if loc_idx != 0 {
            let warp = bot.mock.build_warp(
                &location_names[loc_idx],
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

fn connect_raw_fragment_attacker(
    rig: &mut VirtualServerRig,
    bots: &mut [VirtualBot],
    now: &mut Duration,
) -> Result<SocketAddr> {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 40)), 50_005);
    let mut attacker_peer =
        lidgren::LidgrenPeer::new(PeerConfig::client(APP_IDENTIFIER, 999_040)?)?;
    attacker_peer.connect(*now, rig.server_addr, Bytes::new())?;

    for _ in 0..8 {
        *now += Duration::from_millis(10);
        let mut extra = Vec::new();
        for d in attacker_peer.poll(*now).datagrams {
            extra.push((addr, d.payload));
        }
        let outbound = rig.execute_server_tick(*now, 0, extra)?;
        for d in outbound {
            if d.addr == addr {
                attacker_peer.handle_datagram(*now, rig.server_addr, d.payload);
            } else if let Some(bot) = bots.iter_mut().find(|b| b.addr == d.addr) {
                bot.peer.handle_datagram(*now, rig.server_addr, d.payload);
            }
        }
        if rig.addr_to_session.contains_key(&addr) {
            break;
        }
    }
    anyhow::ensure!(
        rig.addr_to_session.contains_key(&addr),
        "raw fragment DoS attacker failed to establish Lidgren connection"
    );
    Ok(addr)
}

fn run_attack_ticks(
    config: &SecurityFloodConfig,
    rig: &mut VirtualServerRig,
    bots: &mut [VirtualBot],
    location_names: &[String],
    frag_attacker_addr: SocketAddr,
    zlib_bomb: &Bytes,
    now: &mut Duration,
) -> Result<Vec<Duration>> {
    let disc_dgram = encode_discovery_datagram()?;
    let valid_conn_dgram = encode_connect_datagram(APP_IDENTIFIER, 700_001)?;
    let wrong_app_dgram = encode_connect_datagram("EvilBot/0.0", 700_002)?;
    let victim_farmer_id = bots[0].farmer_id;

    let mut tick_samples = Vec::with_capacity(usize::try_from(config.attack_ticks).unwrap_or(32));
    for tick_idx in 0..config.attack_ticks {
        queue_legitimate_bot_step(rig, bots, config.legitimate_bots, location_names, tick_idx)?;
        queue_app_layer_attacks(
            rig,
            &mut bots[config.legitimate_bots],
            victim_farmer_id,
            zlib_bomb,
            tick_idx,
        )?;

        let mut flood_datagrams = build_udp_flood_batch(
            config,
            tick_idx,
            &disc_dgram,
            &valid_conn_dgram,
            &wrong_app_dgram,
        )?;
        if tick_idx == 1 {
            append_fragment_dos_frames(
                &mut flood_datagrams,
                frag_attacker_addr,
                config.fragment_dos_groups,
            )?;
        }

        *now += Duration::from_millis(config.tick_dt_ms);
        let cpu = pump_network_round(rig, bots, *now, config.tick_dt_ms, flood_datagrams)?;
        tick_samples.push(cpu);
    }

    // Drain final responses cleanly.
    for _ in 0..2 {
        *now += Duration::from_millis(config.tick_dt_ms);
        let _ = pump_network_round(rig, bots, *now, 0, Vec::new())?;
    }
    Ok(tick_samples)
}

fn queue_legitimate_bot_step(
    rig: &VirtualServerRig,
    bots: &mut [VirtualBot],
    legitimate_count: usize,
    location_names: &[String],
    tick_idx: u64,
) -> Result<()> {
    let step_sign: f32 = if tick_idx.is_multiple_of(2) {
        1.0
    } else {
        -1.0
    };
    for bot in bots.iter_mut().take(legitimate_count) {
        bot.pos_x = (bot.pos_x + step_sign * 16.0).clamp(64.0, 2_048.0);
        let mv = build_position_delta_envelope(&rig.schema, &bot.mock, bot.pos_x, bot.pos_y, 2)?;
        bot.queue_envelope(rig.server_addr, &rig.wire, &mv)?;

        let loc_name = &location_names[bot.location_idx];
        let msg = bot
            .mock
            .build_location_message(loc_name, false, Bytes::from_static(b"ok"))?;
        bot.queue_envelope(rig.server_addr, &rig.wire, &msg)?;
    }
    Ok(())
}

fn queue_app_layer_attacks(
    rig: &VirtualServerRig,
    attacker: &mut VirtualBot,
    victim_farmer_id: i64,
    zlib_bomb: &Bytes,
    tick_idx: u64,
) -> Result<()> {
    match tick_idx % 6 {
        0 => {
            // Live `zlib` zip-bomb sent over ReliableOrdered (`gzip` is verified on its own Gzip rig).
            attacker.queue_raw_payload(rig.server_addr, zlib_bomb.clone())?;
        }
        1 => {
            // Spoofed `source_farmer_id` on FarmerDelta and ChatMessage.
            let fake_pos =
                build_position_delta_envelope(&rig.schema, &attacker.mock, 140.0, 128.0, 1)?;
            let spoofed_delta =
                OutgoingMessage::new(MessageType::FarmerDelta, victim_farmer_id, fake_pos.payload);
            attacker.queue_envelope(rig.server_addr, &rig.wire, &spoofed_delta)?;

            let chat_codec = ProvisionalV16ChatCodec::new();
            let spoofed_chat =
                chat_codec.encode_envelope(victim_farmer_id, &ChatMessage::public("spoofed"))?;
            attacker.queue_envelope(rig.server_addr, &rig.wire, &spoofed_chat)?;
        }
        2 => {
            // Speed/teleport cheat + protected `maxStamina` cheat.
            let teleport =
                build_cheated_farmer_delta(&rig.schema, &attacker.mock, 9_999.0, 9_999.0, None)?;
            attacker.queue_envelope(rig.server_addr, &rig.wire, &teleport)?;
            let stamina =
                build_cheated_farmer_delta(&rig.schema, &attacker.mock, 128.0, 128.0, Some(9_999))?;
            attacker.queue_envelope(rig.server_addr, &rig.wire, &stamina)?;
        }
        3 => {
            // Non-finite `NaN` coordinate cheat.
            let nan_delta =
                build_cheated_farmer_delta(&rig.schema, &attacker.mock, f32::NAN, 128.0, None)?;
            attacker.queue_envelope(rig.server_addr, &rig.wire, &nan_delta)?;
        }
        4 => {
            // Illegal client-originated `TeamDelta (13)` money forgery.
            let money = build_cheated_team_delta(&rig.schema, &attacker.mock, 9_999_999)?;
            attacker.queue_envelope(rig.server_addr, &rig.wire, &money)?;
        }
        _ => {
            // Illegal client-originated `WorldDelta (12)` clock forgery.
            let clock = build_cheated_world_delta(&rig.schema, &attacker.mock, 2_600)?;
            attacker.queue_envelope(rig.server_addr, &rig.wire, &clock)?;
        }
    }
    Ok(())
}

fn build_udp_flood_batch(
    config: &SecurityFloodConfig,
    tick_idx: u64,
    disc_dgram: &Bytes,
    valid_conn_dgram: &Bytes,
    wrong_app_dgram: &Bytes,
) -> Result<Vec<(SocketAddr, Bytes)>> {
    let mut batch = Vec::new();
    let single_disc_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 50_000);
    for _ in 0..config.discovery_flood_per_tick {
        batch.push((single_disc_ip, disc_dgram.clone()));
    }

    let single_conn_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), 50_001);
    for _ in 0..config.connect_flood_per_tick {
        batch.push((single_conn_ip, valid_conn_dgram.clone()));
    }

    let wrong_app_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 21)), 50_002);
    batch.push((wrong_app_ip, wrong_app_dgram.clone()));

    let malformed_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 30)), 50_004);
    let oversized = Bytes::from(vec![0x43u8; 1_500]);
    for i in 0..config.malformed_datagrams_per_tick {
        let payload = match i % 4 {
            0 => Bytes::new(),
            1 => Bytes::from_static(&[0xFF, 0x01, 0x02]),
            2 => Bytes::from_static(&[67, 0x00, 0x00, 0xFF, 0xFF, 0x01]),
            _ => oversized.clone(),
        };
        batch.push((malformed_ip, payload));
    }

    // Spread distributed spoofed-IP Discovery probes across every attack tick so each tick
    // saturates the global anti-amplification budget (64) AND cumulative distinct IPs exceed
    // DEFAULT_MAX_TRACKED_IPS (4096) to verify LRU eviction anti-OOM protection.
    let total_ticks = usize::try_from(config.attack_ticks).unwrap_or(1).max(1);
    let tick_u = usize::try_from(tick_idx).unwrap_or(0);
    let per_tick = config.distributed_discovery_ips.div_ceil(total_ticks);
    let start_ip = tick_u.saturating_mul(per_tick);
    let end_ip = start_ip
        .saturating_add(per_tick)
        .min(config.distributed_discovery_ips);
    for idx in start_ip..end_ip {
        let hi = u8::try_from(1 + (idx / 250)).context("discovery IP overflow")?;
        let lo = u8::try_from((idx % 250) + 1).context("discovery IP overflow")?;
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, hi, lo)), 51_000);
        batch.push((src, disc_dgram.clone()));
    }

    if tick_idx == 0 {
        for idx in 0..config.pending_handshake_flood_ips {
            let hi = u8::try_from(1 + (idx / 250)).context("pending IP overflow")?;
            let lo = u8::try_from((idx % 250) + 1).context("pending IP overflow")?;
            let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 52, hi, lo)), 52_000);
            let conn =
                encode_connect_datagram(APP_IDENTIFIER, 800_000 + i64::try_from(idx).unwrap_or(0))?;
            batch.push((src, conn));
        }
    }
    Ok(batch)
}

fn append_fragment_dos_frames(
    batch: &mut Vec<(SocketAddr, Bytes)>,
    attacker_addr: SocketAddr,
    groups: u32,
) -> Result<()> {
    // Exercise all four FragmentReassembler DoS guardrails within the 64-frame ReliableOrdered
    // window (default groups = 24):
    // - indices 0..2:  > DEFAULT_MAX_FRAGMENT_MESSAGE_BYTES (1 MiB) -> MessageTooLarge (2 rejects)
    // - indices 2..4:  900 KiB with 64 B chunks = 14_400 > 8_192    -> TooManyChunks (2 rejects)
    // - indices 4..9:  5 × 900 KiB with 1024 B chunks (900 chunks <= 8_192; 4 groups = 3.515 MiB
    //                  stored, 5th pushes to 4.39 MiB > 4 MiB)      -> TotalBufferLimitExceeded (1 reject)
    // - indices 9..N:  8 KiB with 1024 B chunks (first 12 fill groups #5..#16 to ~3.61 MiB <= 4 MiB;
    //                  13th+ exceed DEFAULT_MAX_FRAGMENT_GROUPS = 16) -> TooManyActiveGroups (>= 3 rejects)
    let max_msg_bytes = u32::try_from(DEFAULT_MAX_FRAGMENT_MESSAGE_BYTES).unwrap_or(1_048_576);
    let oversized_bits = max_msg_bytes.saturating_add(64).saturating_mul(8);
    let capped_groups = groups.min(60);
    for idx in 0..capped_groups {
        let seq = u16::try_from(idx).context("fragment seq overflow")?;
        let (total_bits, chunk_byte_size) = if idx < 2 {
            (oversized_bits, 1_024)
        } else if idx < 4 {
            (900 * 1024 * 8, 64)
        } else if idx < 9 {
            (900 * 1024 * 8, 1_024)
        } else {
            (8 * 1024 * 8, 1_024)
        };
        let dgram =
            encode_dos_fragment_datagram(seq, idx.saturating_add(1), total_bits, chunk_byte_size)?;
        batch.push((attacker_addr, dgram));
    }
    Ok(())
}

/// Sends a real `gzip` zip-bomb through a `LidgrenPeer` -> `VirtualServerRig(Gzip)` pipeline
/// to confirm `CompressionCodecKind::Gzip` rejects zip-bombs end-to-end without local shortcuts.
fn verify_gzip_zip_bomb_over_lidgren(schema: &ProtocolSchema, gzip_bomb: &Bytes) -> Result<u64> {
    let world_cfg = WorldConfig::default()
        .with_world_id("bench_gzip_guard")?
        .with_server_name("Gzip Guard")
        .with_initial_locations(vec![LocationDefinition::outdoors(LocationId::new("Farm")?)])
        .with_spawn_location(LocationId::new("Farm")?);
    let world = World::new(world_cfg, schema.clone())?;
    let peer_cfg = PeerConfig::server(APP_IDENTIFIER, 44_998)?;
    let mut rig = VirtualServerRig::new(
        world,
        schema.clone(),
        peer_cfg,
        CompressionCodecKind::Gzip,
        None,
        None,
    )?;
    let mut bots = vec![VirtualBot::new(0, 9_901, "GzipAttacker".to_owned(), true)?];
    let mut now = Duration::ZERO;
    connect_virtual_bots(&mut rig, &mut bots, &mut now, 1)?;

    bots[0].queue_raw_payload(rig.server_addr, gzip_bomb.clone())?;
    for _ in 0..4 {
        now += Duration::from_millis(20);
        let _ = pump_network_round(&mut rig, &mut bots, now, 20, Vec::new())?;
    }
    Ok(rig.zip_bombs_rejected)
}

fn verify_world_integrity(
    rig: &VirtualServerRig,
    bots: &[VirtualBot],
    legitimate_count: usize,
    expected_shared_money: i32,
) -> bool {
    if rig.world.config().wallet.shared_money != expected_shared_money {
        return false;
    }
    if rig.world.clock().time_of_day() >= 2_600 {
        return false;
    }
    // All legitimate players + the connected AppAttacker must still be accounted for (no legit drops).
    if rig.world.online_player_count() != legitimate_count.saturating_add(1) {
        return false;
    }
    for bot in bots.iter().take(legitimate_count) {
        if !bot.mock.is_in_world() {
            return false;
        }
        let connected = rig
            .peer
            .connection_info(bot.addr)
            .is_some_and(|info| info.status == ConnectionStatus::Connected);
        if !connected {
            return false;
        }
        let Some(rec) = rig.world.player_by_farmer(FarmerId(bot.farmer_id)) else {
            return false;
        };
        if !rec.position_x.is_finite() || !rec.position_y.is_finite() {
            return false;
        }
    }
    // Victim `bots[0]` was targeted by spoofed FarmerDelta (`x=140.0, facing=Right`) and must
    // match its own legitimate last coordinates and facing (`Down`).
    if let Some(victim) = rig.world.player_by_farmer(FarmerId(bots[0].farmer_id)) {
        if (victim.position_x - bots[0].pos_x).abs() > 0.01
            || (victim.position_y - bots[0].pos_y).abs() > 0.01
            || victim.facing != FacingDirection::Down
        {
            return false;
        }
    } else {
        return false;
    }
    let attacker_fid = FarmerId(bots[legitimate_count].farmer_id);
    if let Some(attacker_rec) = rig.world.player_by_farmer(attacker_fid)
        && (!attacker_rec.position_x.is_finite()
            || !attacker_rec.position_y.is_finite()
            || attacker_rec.position_x > 4_000.0
            || attacker_rec.max_stamina > 270)
    {
        return false;
    }
    true
}
