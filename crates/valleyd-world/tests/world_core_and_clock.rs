//! Deterministic unit, integration, and property-based tests for `M3.1`:
//! virtual system host, dynamic player slots (100+ players), 45-second lobby timeouts,
//! configurable `WorldClock` with auto-pause, and `WorldDelta (12)` generation.

use proptest::prelude::*;
use sdv_protocol::envelope::MessageType;
use sdv_protocol::handshake::{
    AvailableFarmhandsCodec, HandshakeLimits, LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS,
    LocationIntroductionCodec, PlayerIntroduction, PlayerIntroductionCodec,
    ProvisionalV16AvailableFarmhandsCodec, ProvisionalV16LocationIntroductionCodec,
    ProvisionalV16PlayerIntroductionCodec, ProvisionalV16ServerIntroductionCodec, RequiredMod,
    Season, ServerIntroductionCodec, SmapiHandshakePolicy,
};
use sdv_protocol::mock_client::{MockClient, MockClientConfig, MockClientState};
use sdv_protocol::netcode::{
    NetFieldValue, NetFieldsDeltaCodec, NetRootDocument, ProvisionalV16NetFieldsDeltaCodec,
    XmlElement, XmlLimits,
};
use sdv_protocol::schema::{ProtocolSchema, SchemaLimits, synthetic_offline_document_1_6_15};
use sdv_protocol::smapi::SmapiModInfo;

use valleyd_world::{
    ClockPauseReason, DEFAULT_TEN_MINUTE_TICK_MS, DEFAULT_VIRTUAL_HOST_FARMER_ID,
    DEFAULT_VIRTUAL_HOST_LOCATION, FarmerId, LobbyTimeoutPhase, LocationDefinition, LocationId,
    MAX_TEN_MINUTE_TICK_MS, MIN_TEN_MINUTE_TICK_MS, NET_WORLD_STATE_TYPE, PASS_OUT_TIME,
    START_OF_DAY_TIME, SessionId, SlotBindingPolicy, SlotConfig, VirtualHostConfig, World,
    WorldAction, WorldClock, WorldClockConfig, WorldCodecs, WorldConfig, WorldDate, WorldError,
    WorldEvent, format_time_of_day, is_valid_time_of_day, normalize_farmer_name,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Runs a complete deterministic handshake between a `World` and a `MockClient`.
fn join_mock_client(
    world: &mut World,
    session_id: SessionId,
    client: &mut MockClient,
) -> TestResult {
    let discovery = world.build_discovery_response()?;
    client.handle_discovery_response(&discovery)?;
    client.on_transport_connected(world.now_ms())?;

    let connect_out = world.on_session_connected(session_id)?;
    let avail_envelopes = connect_out.envelopes_for(session_id);
    assert_eq!(avail_envelopes.len(), 1);
    let client_responses = client.handle_server_envelope(avail_envelopes[0])?;

    for msg in &client_responses {
        let step_out = world.handle_client_envelope(session_id, msg)?;
        for server_env in step_out.envelopes_for(session_id) {
            let follow_up = client.handle_server_envelope(server_env)?;
            assert!(follow_up.is_empty());
        }
    }
    Ok(())
}

#[test]
fn clock_time_validation_and_formatting() {
    for valid in [600, 650, 700, 2550, 2600] {
        assert!(is_valid_time_of_day(valid));
    }
    for invalid in [590, 605, 660, 2610] {
        assert!(!is_valid_time_of_day(invalid));
    }
    assert_eq!(format_time_of_day(600), "06:00");
    assert_eq!(format_time_of_day(650), "06:50");
    assert_eq!(format_time_of_day(2350), "23:50");
    assert_eq!(format_time_of_day(2400), "00:00");
    assert_eq!(format_time_of_day(2600), "02:00");
}

#[test]
fn clock_ten_minute_ticks_and_pass_out_stop() -> TestResult {
    let mut clock = WorldClock::new(WorldClockConfig::default())?;
    assert_eq!(clock.time_of_day(), START_OF_DAY_TIME);
    assert_eq!(clock.date(), WorldDate::new(1, Season::Spring, 1)?);

    // Partial accumulation: 3500 + 3500 = 7000 ms -> exactly one 10-minute tick.
    assert_eq!(clock.advance(3_500, 1).ticks_advanced, 0);
    assert_eq!(clock.ms_until_next_tick(1), Some(3_500));
    assert_eq!(clock.advance(3_500, 1).ticks_advanced, 1);
    assert_eq!(clock.time_of_day(), 610);

    // Advance 5 more ticks: 610 -> 700 (hour rollover).
    let s3 = clock.advance(5 * DEFAULT_TEN_MINUTE_TICK_MS, 1);
    assert_eq!(s3.ticks_advanced, 5);
    assert_eq!(clock.time_of_day(), 700);
    assert!(!s3.reached_pass_out);

    // O(1) handling of huge dt_ms stops cleanly at 2600 (02:00) with zero leftover accumulator.
    let pass_out = clock.advance(u64::MAX, 1);
    assert_eq!(clock.time_of_day(), PASS_OUT_TIME);
    assert!(pass_out.reached_pass_out);
    assert_eq!(
        pass_out.paused_reason,
        Some(ClockPauseReason::PassOutTimeReached)
    );
    assert_eq!(clock.ms_until_next_tick(1), None);
    assert_eq!(clock.accumulated_ms(), 0);

    // Subsequent advance at 2600 stays frozen and does not re-emit reached_pass_out.
    let frozen = clock.advance(DEFAULT_TEN_MINUTE_TICK_MS, 5);
    assert_eq!(frozen.ticks_advanced, 0);
    assert!(!frozen.reached_pass_out);
    Ok(())
}

#[test]
fn clock_calendar_season_and_year_rollover() -> TestResult {
    let mut clock = WorldClock::new(WorldClockConfig::default())?;

    clock.set_date(WorldDate::new(1, Season::Spring, 28)?)?;
    let spring_to_summer = clock.start_new_day(true)?;
    assert_eq!(
        spring_to_summer.new_date,
        WorldDate::new(1, Season::Summer, 1)?
    );
    assert!(spring_to_summer.season_changed);
    assert!(!spring_to_summer.year_changed);
    assert_eq!(clock.time_of_day(), START_OF_DAY_TIME);
    assert!(clock.is_raining());

    clock.set_date(WorldDate::new(1, Season::Winter, 28)?)?;
    let winter_to_spring = clock.start_new_day(false)?;
    assert_eq!(
        winter_to_spring.new_date,
        WorldDate::new(2, Season::Spring, 1)?
    );
    assert!(winter_to_spring.season_changed);
    assert!(winter_to_spring.year_changed);
    assert!(!clock.is_raining());

    // Year i32::MAX rollover fails cleanly without overflow.
    clock.set_date(WorldDate::new(i32::MAX, Season::Winter, 28)?)?;
    assert!(matches!(
        clock.start_new_day(false),
        Err(WorldError::InvalidYear(i32::MAX))
    ));
    Ok(())
}

#[test]
fn clock_slowdown_and_config_bounds() -> TestResult {
    assert!(matches!(
        WorldClockConfig::default().with_ten_minute_tick_ms(MIN_TEN_MINUTE_TICK_MS - 1),
        Err(WorldError::InvalidConfig { .. })
    ));
    assert!(matches!(
        WorldClockConfig::default().with_ten_minute_tick_ms(MAX_TEN_MINUTE_TICK_MS + 1),
        Err(WorldError::InvalidConfig { .. })
    ));
    assert!(matches!(
        WorldClockConfig::default().with_slowdown_factor(0),
        Err(WorldError::InvalidConfig { .. })
    ));

    // 2x slower RP day: 14 seconds per 10 in-game minutes.
    let cfg = WorldClockConfig::default().with_slowdown_factor(2)?;
    assert_eq!(cfg.ten_minute_tick_ms, 14_000);
    let mut clock = WorldClock::new(cfg)?;
    assert_eq!(clock.advance(12_000, 1).ticks_advanced, 0);
    assert_eq!(clock.accumulated_ms(), 12_000);

    // Dynamic speed change clamps accumulator so it never triggers an unexpected jump.
    clock.set_ten_minute_tick_ms(5_000)?;
    assert!(clock.accumulated_ms() < 5_000);
    Ok(())
}

#[test]
fn clock_auto_pause_and_manual_pause() -> TestResult {
    let cfg = WorldClockConfig::default().with_slowdown_factor(2)?;
    let mut clock = WorldClock::new(cfg)?;

    // Auto-paused with 0 active players: accumulator must stay 0.
    let empty_step = clock.advance(20_000, 0);
    assert_eq!(empty_step.ticks_advanced, 0);
    assert_eq!(
        empty_step.paused_reason,
        Some(ClockPauseReason::NoActivePlayers)
    );
    assert_eq!(clock.accumulated_ms(), 0);
    assert_eq!(clock.ms_until_next_tick(0), None);

    // 1 active player resumes time: 10_000 ms < 14_000 ms -> still 600.
    assert_eq!(clock.advance(10_000, 1).ticks_advanced, 0);
    assert_eq!(clock.accumulated_ms(), 10_000);

    // Manual pause freezes accumulator even with active players.
    assert!(clock.set_paused(true));
    let paused_step = clock.advance(30_000, 10);
    assert_eq!(paused_step.paused_reason, Some(ClockPauseReason::Manual));
    assert_eq!(clock.accumulated_ms(), 10_000);
    assert_eq!(clock.ms_until_next_tick(10), None);

    // Unpause -> remaining 4_000 ms completes the 14_000 ms tick.
    assert!(clock.set_paused(false));
    assert_eq!(clock.advance(4_000, 1).ticks_advanced, 1);
    assert_eq!(clock.time_of_day(), 610);

    // Disabling auto_pause_when_empty lets clock tick with 0 players.
    let mut non_pausing = WorldClock::new(WorldClockConfig::default().with_auto_pause(false))?;
    assert_eq!(
        non_pausing
            .advance(DEFAULT_TEN_MINUTE_TICK_MS, 0)
            .ticks_advanced,
        1
    );
    Ok(())
}

#[test]
fn clock_world_delta_roundtrip_and_enum_season_schema_adaptation() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let delta_codec = ProvisionalV16NetFieldsDeltaCodec::new();
    let mut clock = WorldClock::new(WorldClockConfig::default())?;

    // Fresh clock has no dirty fields.
    assert!(clock.take_world_delta(&schema)?.is_none());

    // Advance one tick -> only `timeOfDay` is dirty.
    let _ = clock.advance(DEFAULT_TEN_MINUTE_TICK_MS, 1);
    let delta = clock
        .take_world_delta(&schema)?
        .ok_or("expected dirty WorldDelta after clock tick")?;
    assert_eq!(delta.type_name, NET_WORLD_STATE_TYPE);
    assert_eq!(delta.changes.len(), 1);
    assert_eq!(
        delta.get_by_name("timeOfDay"),
        Some(&NetFieldValue::Int32(610))
    );

    // Dirty flags cleared after take.
    assert!(clock.take_world_delta(&schema)?.is_none());

    // Encode/decode envelope roundtrip.
    let env = clock.encode_world_delta_envelope(
        &schema,
        &delta_codec,
        DEFAULT_VIRTUAL_HOST_FARMER_ID,
        &delta,
    )?;
    assert_eq!(env.message_type, MessageType::WorldDelta);
    assert_eq!(env.source_farmer_id, DEFAULT_VIRTUAL_HOST_FARMER_ID.0);
    let decoded =
        delta_codec.decode_delta_from_bytes(&schema, NET_WORLD_STATE_TYPE, &env.payload)?;
    assert_eq!(decoded, delta);

    // Day transition marks date/time/weather dirty.
    clock.set_date(WorldDate::new(1, Season::Winter, 28)?)?;
    let _ = clock.take_world_delta(&schema)?;
    let _ = clock.start_new_day(true)?;
    let day_delta = clock
        .take_world_delta(&schema)?
        .ok_or("expected dirty WorldDelta after start_new_day")?;
    assert_eq!(
        day_delta.get_by_name("year"),
        Some(&NetFieldValue::Int32(2))
    );
    assert_eq!(
        day_delta.get_by_name("currentSeason"),
        Some(&NetFieldValue::String("spring".to_owned()))
    );
    assert_eq!(
        day_delta.get_by_name("dayOfMonth"),
        Some(&NetFieldValue::Int32(1))
    );
    assert_eq!(
        day_delta.get_by_name("timeOfDay"),
        Some(&NetFieldValue::Int32(600))
    );
    assert_eq!(
        day_delta.get_by_name("isRaining"),
        Some(&NetFieldValue::Bool(true))
    );

    // Schema adaptation: if Gate L1 reveals `currentSeason` is `NetEnum` (Int32), adapter matches it.
    let mut alt_doc = synthetic_offline_document_1_6_15();
    for ty in &mut alt_doc.net_fields {
        if ty.type_name == NET_WORLD_STATE_TYPE {
            for field in &mut ty.registered_fields {
                if field.name == "currentSeason" {
                    field.net_type = Some("Netcode.NetEnum<StardewValley.Season>".to_owned());
                }
            }
        }
    }
    let alt_schema = ProtocolSchema::from_document(alt_doc, SchemaLimits::default())?;
    clock.set_date(WorldDate::new(2, Season::Fall, 10)?)?;
    let alt_delta = clock
        .take_world_delta(&alt_schema)?
        .ok_or("expected dirty WorldDelta for NetEnum schema")?;
    assert_eq!(
        alt_delta.get_by_name("currentSeason"),
        Some(&NetFieldValue::Int32(Season::Fall.to_wire()))
    );
    let raw = delta_codec.encode_delta_to_bytes(&alt_schema, &alt_delta)?;
    assert_eq!(
        delta_codec.decode_delta_from_bytes(&alt_schema, NET_WORLD_STATE_TYPE, &raw)?,
        alt_delta
    );
    Ok(())
}

#[test]
fn virtual_system_host_is_isolated_and_rejects_host_farmer_id_hijack() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();

    // Config invariant: spawn_location cannot equal host's hidden service location.
    let bad_cfg =
        WorldConfig::default().with_spawn_location(LocationId::new(DEFAULT_VIRTUAL_HOST_LOCATION)?);
    assert!(matches!(
        World::new(bad_cfg, schema.clone()),
        Err(WorldError::InvalidConfig { .. })
    ));

    // Config invariant: initial public locations cannot include host's service location.
    let bad_locs = WorldConfig::default().with_initial_locations(vec![
        LocationDefinition::outdoors(LocationId::new("Farm")?),
        LocationDefinition::indoors(LocationId::new(DEFAULT_VIRTUAL_HOST_LOCATION)?),
    ]);
    assert!(matches!(
        World::new(bad_locs, schema.clone()),
        Err(WorldError::InvalidConfig { .. })
    ));

    let mut world = World::new(WorldConfig::default(), schema)?;
    assert_eq!(world.online_player_count(), 0);
    assert!(
        world
            .host()
            .is_host_farmer_id(DEFAULT_VIRTUAL_HOST_FARMER_ID)
    );
    assert!(
        world
            .host()
            .is_service_location(&LocationId::new(DEFAULT_VIRTUAL_HOST_LOCATION)?)
    );

    // Virtual host must NOT unpause WorldClock when 0 players are online.
    let tick_out = world.tick(30_000)?;
    assert_eq!(world.clock().time_of_day(), START_OF_DAY_TIME);
    assert!(tick_out.actions.is_empty());

    // Client trying to spoof host's reserved FarmerId is kicked via ForceKick (23).
    let mut spoof_client = MockClient::new(MockClientConfig::vanilla(
        DEFAULT_VIRTUAL_HOST_FARMER_ID.0,
        "Spoofer",
    ));
    let discovery = world.build_discovery_response()?;
    spoof_client.handle_discovery_response(&discovery)?;
    spoof_client.on_transport_connected(world.now_ms())?;

    let s_id = SessionId(1);
    let conn_out = world.on_session_connected(s_id)?;
    let responses = spoof_client.handle_server_envelope(conn_out.envelopes_for(s_id)[0])?;
    let intro_out = world.handle_client_envelope(s_id, &responses[0])?;

    assert!(intro_out
        .events
        .iter()
        .any(|ev| matches!(ev, WorldEvent::SessionKickedInLobby { session_id, .. } if *session_id == s_id)));
    assert!(intro_out
        .actions
        .iter()
        .any(|act| matches!(act, WorldAction::DisconnectSession { session_id, .. } if *session_id == s_id)));
    for env in intro_out.envelopes_for(s_id) {
        let _ = spoof_client.handle_server_envelope(env)?;
    }
    assert!(matches!(
        spoof_client.state(),
        MockClientState::Kicked { .. }
    ));
    assert_eq!(world.online_player_count(), 0);
    assert_eq!(world.lobby_session_count(), 0);

    // Valid client receives ServerIntroduction containing virtual host in hidden service location.
    let mut legit = MockClient::new(MockClientConfig::vanilla(501, "Иван"));
    join_mock_client(&mut world, SessionId(2), &mut legit)?;
    assert!(legit.is_in_world());
    if let MockClientState::InWorld {
        server_intro,
        locations_received,
        ..
    } = legit.state()
    {
        assert_eq!(
            server_intro
                .host_farmer
                .root
                .child("uniqueMultiplayerID")
                .map(|c| c.text_content()),
            Some(DEFAULT_VIRTUAL_HOST_FARMER_ID.0.to_string())
        );
        assert_eq!(
            server_intro
                .host_farmer
                .root
                .child("currentLocation")
                .map(|c| c.text_content()),
            Some(DEFAULT_VIRTUAL_HOST_LOCATION.to_owned())
        );
        assert_eq!(
            server_intro
                .host_farmer
                .root
                .child("isVirtualSystemHost")
                .map(|c| c.text_content()),
            Some("true".to_owned())
        );
        assert!(
            !locations_received
                .iter()
                .any(|loc| loc == DEFAULT_VIRTUAL_HOST_LOCATION)
        );
    } else {
        return Err("expected legit client to be InWorld".into());
    }
    Ok(())
}

fn verify_compact_slot_join(
    world: &mut World,
    session_id: SessionId,
    client: &mut MockClient,
) -> TestResult {
    let avail_codec = ProvisionalV16AvailableFarmhandsCodec::new();
    let loc_codec = ProvisionalV16LocationIntroductionCodec::new();
    let srv_codec = ProvisionalV16ServerIntroductionCodec::new();

    let disc = world.build_discovery_response()?;
    client.handle_discovery_response(&disc)?;
    client.on_transport_connected(world.now_ms())?;
    let conn = world.on_session_connected(session_id)?;
    let avail_env = conn.envelopes_for(session_id)[0];
    let avail = avail_codec.decode_envelope(avail_env)?;
    assert_eq!(avail.farmhands.len(), 1);
    assert_eq!(avail.year, 1);
    assert_eq!(avail.season, Season::Spring);
    assert_eq!(avail.day_of_month, 1);

    let reqs = client.handle_server_envelope(avail_env)?;
    for req in &reqs {
        let out = world.handle_client_envelope(session_id, req)?;
        for env in out.envelopes_for(session_id) {
            if env.message_type == MessageType::ServerIntroduction {
                let decoded = srv_codec.decode_envelope(env)?;
                assert_eq!(
                    decoded
                        .world_state
                        .root
                        .child("timeOfDay")
                        .map(|c| c.text_content()),
                    Some("600".to_owned())
                );
            } else if env.message_type == MessageType::LocationIntroduction {
                let decoded = loc_codec.decode_envelope(env)?;
                assert_ne!(decoded.location_name, DEFAULT_VIRTUAL_HOST_LOCATION);
            }
            let _ = client.handle_server_envelope(env)?;
        }
    }
    Ok(())
}

fn build_load_client(idx: usize) -> MockClient {
    let farmer_id = (idx as i64) + 1_000;
    let name = format!("Игрок_{idx}");
    if idx.is_multiple_of(5) {
        MockClient::new(MockClientConfig::smapi(
            farmer_id,
            name,
            "4.1.10",
            vec![SmapiModInfo {
                id: "Example.RP".to_owned(),
                name: Some("RP".to_owned()),
                version: Some("1.0.0".to_owned()),
            }],
        ))
    } else {
        MockClient::new(MockClientConfig::vanilla(farmer_id, name))
    }
}

#[test]
fn hundred_plus_concurrent_players_without_vanilla_eight_cap() -> TestResult {
    let target_players = 105usize;
    let cfg = WorldConfig::default().with_slots(
        SlotConfig::default()
            .with_max_players(target_players)?
            .with_max_lobby_sessions(250)?,
    );
    let mut world = World::new(cfg, ProtocolSchema::synthetic_offline_1_6_15())?;

    let mut clients = Vec::with_capacity(target_players);
    for idx in 0..target_players {
        let session_id = SessionId((idx as u64) + 1);
        let mut client = build_load_client(idx);
        if idx == 0 {
            verify_compact_slot_join(&mut world, session_id, &mut client)?;
        } else {
            join_mock_client(&mut world, session_id, &mut client)?;
        }
        assert!(client.is_in_world());
        clients.push((session_id, client));
    }

    assert_eq!(world.online_player_count(), target_players);
    assert_eq!(world.lobby_session_count(), 0);

    // 106th player is cleanly rejected with ForceKick (23).
    let overflow_session = SessionId(9_999);
    let mut overflow_client = MockClient::new(MockClientConfig::vanilla(99_999, "Extra"));
    overflow_client.on_transport_connected(world.now_ms())?;
    let full_out = world.on_session_connected(overflow_session)?;
    let full_envs = full_out.envelopes_for(overflow_session);
    assert_eq!(full_envs.len(), 1);
    assert_eq!(full_envs[0].message_type, MessageType::ForceKick);
    let _ = overflow_client.handle_server_envelope(full_envs[0])?;
    assert!(matches!(
        overflow_client.state(),
        MockClientState::Kicked { reason: Some(r) } if r.contains("full")
    ));

    // Tick 7_000 ms -> broadcasts one WorldDelta (12) to all 105 clients.
    let tick_out = world.tick(DEFAULT_TEN_MINUTE_TICK_MS)?;
    assert_eq!(world.clock().time_of_day(), 610);
    for (session_id, client) in &mut clients {
        let envs = tick_out.envelopes_for(*session_id);
        assert_eq!(envs.len(), 1);
        assert_eq!(envs[0].message_type, MessageType::WorldDelta);
        let _ = client.handle_server_envelope(envs[0])?;
        assert_eq!(client.delta_packets_received(), 1);
    }

    // Disconnect everyone -> online == 0 -> clock auto-pauses again.
    for (session_id, _) in &clients {
        assert_eq!(world.on_session_disconnected(*session_id).events.len(), 1);
    }
    assert_eq!(world.online_player_count(), 0);
    assert!(
        world
            .tick(DEFAULT_TEN_MINUTE_TICK_MS * 3)?
            .actions
            .is_empty()
    );
    assert_eq!(world.clock().time_of_day(), 610);
    Ok(())
}

#[test]
fn lobby_45_second_timeouts_and_slot_reclamation() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = World::new(WorldConfig::default(), schema)?;

    // Phase 1: Pending session before AvailableFarmhands (9) times out at 45_000 ms.
    let pending_id = SessionId(10);
    world.register_pending_session(pending_id)?;
    assert_eq!(world.lobby_session_count(), 1);
    assert_eq!(
        world.next_deadline_ms(),
        Some(LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS)
    );

    let almost = world.tick(LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS - 1)?;
    assert!(almost.events.is_empty());
    assert_eq!(world.lobby_session_count(), 1);
    // Lobby session must NOT unpause WorldClock.
    assert_eq!(world.clock().time_of_day(), START_OF_DAY_TIME);

    let expired = world.tick(1)?;
    assert_eq!(world.lobby_session_count(), 0);
    assert!(expired.events.iter().any(|e| matches!(
        e,
        WorldEvent::SessionTimedOutInLobby {
            session_id,
            phase: LobbyTimeoutPhase::BeforeAvailableFarmhands
        } if *session_id == pending_id
    )));
    assert!(expired.actions.iter().any(|a| matches!(
        a,
        WorldAction::DisconnectSession { session_id, .. } if *session_id == pending_id
    )));

    // Phase 2: Session awaiting selection after AvailableFarmhands (9) times out at +45_000 ms.
    let lobby_id = SessionId(20);
    let conn_out = world.on_session_connected(lobby_id)?;
    assert_eq!(conn_out.envelopes_for(lobby_id).len(), 1);
    assert_eq!(world.lobby_session_count(), 1);

    let still_waiting = world.tick(LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS - 1)?;
    assert!(still_waiting.events.is_empty());
    assert_eq!(world.lobby_session_count(), 1);

    let timed_out = world.tick(1)?;
    assert_eq!(world.lobby_session_count(), 0);
    assert!(timed_out.events.iter().any(|e| matches!(
        e,
        WorldEvent::SessionTimedOutInLobby {
            session_id,
            phase: LobbyTimeoutPhase::AwaitingSelection
        } if *session_id == lobby_id
    )));

    // Server fills while a lobby session is choosing -> late PlayerIntroduction gets ForceKick (23).
    let tight_world_cfg =
        WorldConfig::default().with_slots(SlotConfig::default().with_max_players(1)?);
    let mut tight = World::new(tight_world_cfg, ProtocolSchema::synthetic_offline_1_6_15())?;
    let mut c1 = MockClient::new(MockClientConfig::vanilla(101, "First"));
    let mut c2 = MockClient::new(MockClientConfig::vanilla(102, "Second"));
    c1.on_transport_connected(0)?;
    c2.on_transport_connected(0)?;

    let o1 = tight.on_session_connected(SessionId(1))?;
    let o2 = tight.on_session_connected(SessionId(2))?;
    let m1 = c1.handle_server_envelope(o1.envelopes_for(SessionId(1))[0])?;
    let m2 = c2.handle_server_envelope(o2.envelopes_for(SessionId(2))[0])?;

    // c1 finishes first -> takes the single slot.
    let j1 = tight.handle_client_envelope(SessionId(1), &m1[0])?;
    for env in j1.envelopes_for(SessionId(1)) {
        let _ = c1.handle_server_envelope(env)?;
    }
    assert!(c1.is_in_world());

    // c2 arrives second -> kicked with ForceKick (23).
    let j2 = tight.handle_client_envelope(SessionId(2), &m2[0])?;
    let kick_envs = j2.envelopes_for(SessionId(2));
    assert_eq!(kick_envs.len(), 1);
    assert_eq!(kick_envs[0].message_type, MessageType::ForceKick);
    let _ = c2.handle_server_envelope(kick_envs[0])?;
    assert!(matches!(c2.state(), MockClientState::Kicked { .. }));
    assert_eq!(tight.online_player_count(), 1);
    assert_eq!(tight.lobby_session_count(), 0);
    Ok(())
}

#[test]
fn duplicate_farmer_protection_strict_slots_smapi_and_empty_name() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = World::new(WorldConfig::default(), schema.clone())?;

    // Join player 777.
    let mut p1 = MockClient::new(MockClientConfig::vanilla(777, "Alice"));
    join_mock_client(&mut world, SessionId(1), &mut p1)?;
    assert_eq!(
        world
            .player_by_farmer(FarmerId(777))
            .map(|p| p.name.as_str()),
        Some("Alice")
    );

    // Second client attempting to join with same FarmerId(777) is kicked via ForceKick (23).
    let mut dup = MockClient::new(MockClientConfig::vanilla(777, "Impostor"));
    dup.on_transport_connected(world.now_ms())?;
    let conn = world.on_session_connected(SessionId(2))?;
    let msgs = dup.handle_server_envelope(conn.envelopes_for(SessionId(2))[0])?;
    let out = world.handle_client_envelope(SessionId(2), &msgs[0])?;
    let _ = dup.handle_server_envelope(out.envelopes_for(SessionId(2))[0])?;
    assert!(matches!(dup.state(), MockClientState::Kicked { .. }));
    assert_eq!(world.online_player_count(), 1);

    // Empty `<name/>` and missing `<uniqueMultiplayerID>` fallback cleanly to assigned slot & default name.
    let conn3 = world.on_session_connected(SessionId(3))?;
    let _ = conn3;
    let empty_intro = PlayerIntroduction::new(NetRootDocument::new(
        XmlElement::new("Farmer").with_child(XmlElement::new("name")),
    ));
    let p_codec = ProvisionalV16PlayerIntroductionCodec::new();
    let env3 = p_codec.encode_envelope(0, &empty_intro)?;
    let out3 = world.handle_client_envelope(SessionId(3), &env3)?;
    assert!(out3.events.iter().any(|ev| matches!(
        ev,
        WorldEvent::PlayerJoined { session_id, name, .. }
            if *session_id == SessionId(3) && name.starts_with("Farmer_")
    )));

    // StrictAssignedSlot rejects mismatched FarmerId.
    let strict_cfg = WorldConfig::default().with_slots(
        SlotConfig::default().with_binding_policy(SlotBindingPolicy::StrictAssignedSlot),
    );
    let mut strict_world = World::new(strict_cfg, schema.clone())?;
    let mut rogue = MockClient::new(MockClientConfig::vanilla(555_555, "Rogue"));
    rogue.on_transport_connected(0)?;
    let sc = strict_world.on_session_connected(SessionId(10))?;
    let rogue_msgs = rogue.handle_server_envelope(sc.envelopes_for(SessionId(10))[0])?;
    let strict_out = strict_world.handle_client_envelope(SessionId(10), &rogue_msgs[0])?;
    let _ = rogue.handle_server_envelope(strict_out.envelopes_for(SessionId(10))[0])?;
    assert!(matches!(rogue.state(), MockClientState::Kicked { .. }));

    // SMAPI RequireMods rejects vanilla clients and accepts compliant SMAPI clients.
    let smapi_cfg =
        WorldConfig::default().with_smapi_policy(SmapiHandshakePolicy::RequireMods(vec![
            RequiredMod::with_version("Example.Core", "1.0.0"),
        ]));
    let mut smapi_world = World::new(smapi_cfg, schema.clone())?;
    let mut vanilla = MockClient::new(MockClientConfig::vanilla(11, "Vanilla"));
    vanilla.on_transport_connected(0)?;
    let vc = smapi_world.on_session_connected(SessionId(1))?;
    let vm = vanilla.handle_server_envelope(vc.envelopes_for(SessionId(1))[0])?;
    let vout = smapi_world.handle_client_envelope(SessionId(1), &vm[0])?;
    let _ = vanilla.handle_server_envelope(vout.envelopes_for(SessionId(1))[0])?;
    assert!(matches!(vanilla.state(), MockClientState::Kicked { .. }));

    let mut modded = MockClient::new(MockClientConfig::smapi(
        12,
        "Modded",
        "4.1.10",
        vec![SmapiModInfo {
            id: "Example.Core".to_owned(),
            name: None,
            version: Some("1.0.0".to_owned()),
        }],
    ));
    join_mock_client(&mut smapi_world, SessionId(2), &mut modded)?;
    assert!(modded.is_in_world());
    assert_eq!(
        smapi_world
            .player_by_session(SessionId(2))
            .map(|p| p.is_smapi()),
        Some(true)
    );

    // Incompatible ProtocolSchema fails fast at World::new.
    let mut bad_doc = synthetic_offline_document_1_6_15();
    bad_doc.source.protocol_version = Some("1.5.6".to_owned());
    let bad_schema = ProtocolSchema::from_document(bad_doc, SchemaLimits::default())?;
    assert!(matches!(
        World::new(WorldConfig::default(), bad_schema),
        Err(WorldError::SchemaMismatch(_))
    ));
    Ok(())
}

#[test]
fn admin_clock_commands_emit_world_delta_immediately_without_duplicates() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let delta_codec = ProvisionalV16NetFieldsDeltaCodec::new();
    let mut world = World::new(WorldConfig::default(), schema.clone())?;

    // Empty world: admin change updates state without emitting broadcast envelopes.
    let empty_set = world.set_time_of_day(900)?;
    assert!(empty_set.actions.is_empty());
    assert_eq!(world.clock().time_of_day(), 900);

    // Join player -> receives updated 900 in ServerIntroduction.
    let mut p1 = MockClient::new(MockClientConfig::vanilla(42, "AdminTester"));
    join_mock_client(&mut world, SessionId(1), &mut p1)?;

    // Admin sets time to 1430 -> immediate WorldDelta (12), no duplicate on next tick(0).
    let set_out = world.set_time_of_day(1430)?;
    let envs = set_out.envelopes_for(SessionId(1));
    assert_eq!(envs.len(), 1);
    assert_eq!(envs[0].message_type, MessageType::WorldDelta);
    let decoded =
        delta_codec.decode_delta_from_bytes(&schema, NET_WORLD_STATE_TYPE, &envs[0].payload)?;
    assert_eq!(
        decoded.get_by_name("timeOfDay"),
        Some(&NetFieldValue::Int32(1430))
    );

    let zero_tick = world.tick(0)?;
    assert!(zero_tick.actions.is_empty());

    // Admin triggers new day with rain -> immediate WorldDelta (12) + DayStarted event.
    let day_out = world.start_new_day(true)?;
    assert!(day_out.events.iter().any(|e| matches!(
        e,
        WorldEvent::DayStarted {
            is_raining: true,
            ..
        }
    )));
    assert_eq!(day_out.envelopes_for(SessionId(1)).len(), 1);
    assert_eq!(world.clock().time_of_day(), START_OF_DAY_TIME);
    assert_eq!(world.clock().date().day_of_month, 2);

    // Custom virtual host config with non-zero host farmer ID.
    let custom_host =
        VirtualHostConfig::new(FarmerId(-100), "SysAdmin", LocationId::new("__sys")?)?;
    let custom_world = World::new(WorldConfig::default().with_host(custom_host), schema)?;
    assert!(custom_world.host().is_host_farmer_id(FarmerId(-100)));
    Ok(())
}

#[test]
fn multi_virtual_slots_lobby_cap_deadlines_and_atomic_dirty_flags() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let cfg = WorldConfig::default().with_slots(
        SlotConfig::default()
            .with_max_players(10)?
            .with_max_lobby_sessions(2)?
            .with_virtual_slots_per_lobby(3)?
            .with_binding_policy(SlotBindingPolicy::StrictAssignedSlot),
    );
    let mut world = World::new(cfg, schema.clone())?;

    // Connecting allocates 3 compact virtual slots in AvailableFarmhands (9).
    let out1 = world.on_session_connected(SessionId(1))?;
    let avail_codec = ProvisionalV16AvailableFarmhandsCodec::new();
    let avail = avail_codec.decode_envelope(out1.envelopes_for(SessionId(1))[0])?;
    assert_eq!(avail.farmhands.len(), 3);
    assert_eq!(world.registry().reserved_slot_count(), 3);

    // Second lobby session fills `max_lobby_sessions == 2`; third hits `LobbyFull`.
    let _ = world.on_session_connected(SessionId(2))?;
    assert_eq!(world.registry().reserved_slot_count(), 6);
    assert!(matches!(
        world.on_session_connected(SessionId(3)),
        Err(WorldError::LobbyFull { active: 2, max: 2 })
    ));

    // Disconnecting session 2 immediately reclaims its 3 reserved slots.
    let _ = world.on_session_disconnected(SessionId(2));
    assert_eq!(world.registry().reserved_slot_count(), 3);

    // Session 1 picks its 2nd offered virtual slot and enters world; all 3 reservations clear.
    let second_slot_root = avail.farmhands[1].clone();
    let p_codec = ProvisionalV16PlayerIntroductionCodec::new();
    let p_env = p_codec.encode_envelope(0, &PlayerIntroduction::new(second_slot_root))?;
    let join_out = world.handle_client_envelope(SessionId(1), &p_env)?;
    assert!(join_out.events.iter().any(|e| matches!(
        e,
        WorldEvent::PlayerJoined { session_id, .. } if *session_id == SessionId(1)
    )));
    assert_eq!(world.registry().reserved_slot_count(), 0);

    // Handshake packet sent while already InWorld is rejected with InvalidSessionState.
    assert!(matches!(
        world.handle_client_envelope(SessionId(1), &p_env),
        Err(WorldError::InvalidSessionState {
            session_id: SessionId(1),
            state: "InWorld",
            ..
        })
    ));

    // `next_deadline_ms` returns minimum of clock tick (7_000) and lobby timeout (45_000).
    let _ = world.on_session_connected(SessionId(4))?;
    assert_eq!(world.next_deadline_ms(), Some(DEFAULT_TEN_MINUTE_TICK_MS));

    // Atomic dirty preservation: failed `take_world_delta` keeps dirty flags intact.
    let mut clock = WorldClock::new(WorldClockConfig::default())?;
    let _ = clock.advance(DEFAULT_TEN_MINUTE_TICK_MS, 1);
    let mut empty_doc = synthetic_offline_document_1_6_15();
    empty_doc.net_fields.clear();
    let empty_schema = ProtocolSchema::from_document(empty_doc, SchemaLimits::default())?;
    assert!(matches!(
        clock.take_world_delta(&empty_schema),
        Err(WorldError::SchemaMismatch(_))
    ));
    assert!(clock.has_dirty_world_state());
    assert!(clock.take_world_delta(&schema)?.is_some());
    assert!(!clock.has_dirty_world_state());
    Ok(())
}

#[test]
fn repeated_send_available_farmhands_rejects_without_leaking_slots_or_session() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = World::new(WorldConfig::default(), schema)?;

    // Session 1 connects and enters AwaitingSelection with reserved slot FarmerId(1).
    let s1 = SessionId(1);
    let out1 = world.on_session_connected(s1)?;
    assert_eq!(world.lobby_session_count(), 1);
    assert_eq!(world.registry().reserved_slot_count(), 1);

    // Repeating `send_available_farmhands` must fail with InvalidSessionState and NOT leak slots
    // or destroy the active lobby session.
    assert!(matches!(
        world.send_available_farmhands(s1),
        Err(WorldError::InvalidSessionState {
            session_id: SessionId(1),
            state: "AwaitingSelection",
            operation: "send_available_farmhands",
        })
    ));
    assert_eq!(world.lobby_session_count(), 1);
    assert_eq!(world.registry().reserved_slot_count(), 1);

    // Session 1 disconnects -> reserved slot FarmerId(1) must be fully reclaimed (count == 0).
    let _ = world.on_session_disconnected(s1);
    assert_eq!(world.lobby_session_count(), 0);
    assert_eq!(world.registry().reserved_slot_count(), 0);

    // Another client can now join with FarmerId(1) without hitting a leaked reservation.
    let mut c2 = MockClient::new(MockClientConfig::vanilla(1, "ReclaimedSlot"));
    join_mock_client(&mut world, SessionId(2), &mut c2)?;
    assert!(c2.is_in_world());
    assert_eq!(world.online_player_count(), 1);

    // Calling `send_available_farmhands` on an InWorld session also returns InvalidSessionState.
    assert!(matches!(
        world.send_available_farmhands(SessionId(2)),
        Err(WorldError::InvalidSessionState {
            session_id: SessionId(2),
            state: "InWorld",
            operation: "send_available_farmhands",
        })
    ));
    assert_eq!(world.online_player_count(), 1);
    let _ = out1;
    Ok(())
}

#[test]
fn m3_m4_m7_custom_host_id_atomic_join_strict_rejoin_and_location_symmetry() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let custom_host = VirtualHostConfig::new(
        FarmerId(-777),
        "SystemBot",
        LocationId::new("__HostHidden")?,
    )?;

    // M4: custom VirtualHostConfig::farmer_id stamps ALL handshake envelopes (AvailableFarmhands,
    // ServerIntroduction, LocationIntroduction, and ForceKick when server is full).
    let cfg = WorldConfig::default()
        .with_host(custom_host.clone())
        .with_slots(SlotConfig::default().with_max_players(1)?)
        .with_spawn_location(LocationId::new("Town")?)
        .with_initial_locations(vec![
            LocationDefinition::outdoors(LocationId::new("Farm")?),
            LocationDefinition::outdoors(LocationId::new("Town")?),
        ]);
    let mut world = World::new(cfg, schema.clone())?;
    world.register_location(LocationDefinition::indoors(LocationId::new("Saloon")?))?;
    assert!(
        world
            .public_locations()
            .iter()
            .any(|l| l.id.as_str() == "Saloon")
    );

    let conn = world.on_session_connected(SessionId(1))?;
    assert_eq!(conn.envelopes_for(SessionId(1))[0].source_farmer_id, -777);
    let mut c1 = MockClient::new(MockClientConfig::vanilla(55, "Alice"));
    let _ = c1.handle_discovery_response(&world.build_discovery_response()?)?;
    c1.on_transport_connected(0)?;
    let reqs = c1.handle_server_envelope(conn.envelopes_for(SessionId(1))[0])?;
    let join_out = world.handle_client_envelope(SessionId(1), &reqs[0])?;
    assert!(!join_out.envelopes_for(SessionId(1)).is_empty());
    for env in join_out.envelopes_for(SessionId(1)) {
        assert_eq!(env.source_farmer_id, -777);
        let _ = c1.handle_server_envelope(env)?;
    }
    assert!(c1.is_in_world());

    // Server full -> ForceKick envelope also stamped with custom host_farmer_id (-777).
    let full_out = world.on_session_connected(SessionId(2))?;
    assert!(
        full_out
            .envelopes_for(SessionId(2))
            .iter()
            .any(|e| { e.message_type == MessageType::ForceKick && e.source_farmer_id == -777 })
    );

    // M7: restore into default WorldConfig (which defaults spawn_location to "Farm") succeeds even
    // though snapshot has spawn_location = "Town", AND supports StrictAssignedSlot controlled rejoin!
    let snap = world.capture_snapshot()?;
    let strict_cfg = WorldConfig::default().with_host(custom_host).with_slots(
        SlotConfig::default().with_binding_policy(SlotBindingPolicy::StrictAssignedSlot),
    );
    let mut restored = World::restore_from_snapshot(strict_cfg, schema.clone(), &snap)?;
    assert_eq!(restored.config().spawn_location.as_str(), "Town");
    assert!(
        restored
            .public_locations()
            .iter()
            .any(|l| l.id.as_str() == "Saloon")
    );
    let r_conn = restored.on_session_connected_for_farmers(SessionId(10), &[FarmerId(55)])?;
    let mut c1_rejoin = MockClient::new(MockClientConfig::vanilla(55, "Ignored"));
    let _ = c1_rejoin.handle_discovery_response(&restored.build_discovery_response()?)?;
    c1_rejoin.on_transport_connected(0)?;
    let r_reqs = c1_rejoin.handle_server_envelope(r_conn.envelopes_for(SessionId(10))[0])?;
    let r_out = restored.handle_client_envelope(SessionId(10), &r_reqs[0])?;
    for env in r_out.envelopes_for(SessionId(10)) {
        let _ = c1_rejoin.handle_server_envelope(env)?;
    }
    assert!(c1_rejoin.is_in_world());
    assert_eq!(
        restored
            .player_by_session(SessionId(10))
            .map(|p| (p.farmer_id, p.name.as_str())),
        Some((FarmerId(55), "Alice"))
    );

    // M3: atomic complete_player_join failure on LocationIntroduction leaves lobby unwedged!
    let mut bad_codecs = WorldCodecs::new();
    bad_codecs.handshake.location_introduction =
        ProvisionalV16LocationIntroductionCodec::with_limits(
            HandshakeLimits::default().with_xml_limits(XmlLimits::default().with_max_xml_bytes(8)),
        );
    let mut fail_world = World::with_codecs(WorldConfig::default(), schema, bad_codecs)?;
    let f_conn = fail_world.on_session_connected(SessionId(1))?;
    let mut cf = MockClient::new(MockClientConfig::vanilla(77, "FailJoin"));
    let _ = cf.handle_discovery_response(&fail_world.build_discovery_response()?)?;
    cf.on_transport_connected(0)?;
    let f_reqs = cf.handle_server_envelope(f_conn.envelopes_for(SessionId(1))[0])?;
    assert!(
        fail_world
            .handle_client_envelope(SessionId(1), &f_reqs[0])
            .is_err()
    );
    assert_eq!(fail_world.online_player_count(), 0);
    assert_eq!(fail_world.lobby_session_count(), 1);
    let _ = fail_world.on_session_disconnected(SessionId(1));
    assert_eq!(fail_world.lobby_session_count(), 0);
    assert_eq!(fail_world.registry().reserved_slot_count(), 0);
    Ok(())
}

#[test]
fn reaudit_h1_m3_normalize_farmer_name_control_chars_and_location_id_deserialize() -> TestResult {
    // H1-R: control characters must be stripped BEFORE trimming so "\x01   " never yields "   "
    // and breaks World::capture_snapshot().
    assert_eq!(
        normalize_farmer_name(Some("\x01   "), FarmerId(7)),
        "Farmer_7"
    );
    assert_eq!(
        normalize_farmer_name(Some("\u{007f}  Alice \x02 "), FarmerId(7)),
        "Alice"
    );

    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = World::new(WorldConfig::default(), schema)?;
    let mut client = MockClient::new(MockClientConfig::vanilla(7, "\x01   "));
    join_mock_client(&mut world, SessionId(1), &mut client)?;
    assert_eq!(
        world
            .player_by_session(SessionId(1))
            .map(|p| p.name.as_str()),
        Some("Farmer_7")
    );
    let snap = world.capture_snapshot()?;
    snap.validate()?;

    // M3-R: LocationId serde::Deserialize enforces LocationId::new invariants.
    assert!(serde_json::from_str::<LocationId>("\"\"").is_err());
    assert!(serde_json::from_str::<LocationId>("\"   \"").is_err());
    assert!(serde_json::from_str::<LocationId>("\"Bad\\u0000Loc\"").is_err());
    let mut bad_cfg_json = serde_json::to_value(WorldConfig::default())?;
    if let Some(obj) = bad_cfg_json.as_object_mut() {
        obj.insert("spawn_location".to_owned(), serde_json::json!("   "));
    }
    assert!(serde_json::from_value::<WorldConfig>(bad_cfg_json).is_err());
    Ok(())
}

proptest! {
    #[test]
    fn proptest_clock_invariants_under_arbitrary_steps(
        tick_ms in MIN_TEN_MINUTE_TICK_MS..=60_000u64,
        auto_pause in any::<bool>(),
        steps in proptest::collection::vec((0u64..=300_000u64, 0usize..=120usize, any::<bool>()), 1..64)
    ) {
        let cfg = WorldClockConfig::default()
            .with_ten_minute_tick_ms(tick_ms)
            .map_err(|e| TestCaseError::fail(e.to_string()))?
            .with_auto_pause(auto_pause);
        let mut clock = WorldClock::new(cfg)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let mut prev_time = clock.time_of_day();
        for (dt_ms, active_players, manual_pause) in steps {
            clock.set_paused(manual_pause);
            let before_acc = clock.accumulated_ms();
            let outcome = clock.advance(dt_ms, active_players);
            let cur_time = clock.time_of_day();

            prop_assert!(is_valid_time_of_day(cur_time));
            prop_assert!(cur_time >= prev_time);
            prop_assert!(cur_time <= PASS_OUT_TIME);
            prop_assert!(clock.accumulated_ms() < tick_ms);

            if manual_pause || (auto_pause && active_players == 0) || prev_time == PASS_OUT_TIME {
                prop_assert_eq!(outcome.ticks_advanced, 0);
                prop_assert_eq!(cur_time, prev_time);
                prop_assert_eq!(clock.accumulated_ms(), before_acc);
            }
            if cur_time == PASS_OUT_TIME {
                prop_assert_eq!(clock.accumulated_ms(), 0);
            }
            prev_time = cur_time;
        }
    }

    #[test]
    fn proptest_calendar_112_days_is_exact_one_year(
        year in 1i32..=10_000i32,
        season_idx in 0i32..=3i32,
        day in 1i32..=28i32,
    ) {
        let season = Season::from_wire(season_idx);
        let start = WorldDate::new(year, season, day)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut date = start;
        for _ in 0..112 {
            let _ = date.advance_day()
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
        }
        prop_assert_eq!(date.year, start.year + 1);
        prop_assert_eq!(date.season, start.season);
        prop_assert_eq!(date.day_of_month, start.day_of_month);
    }
}
