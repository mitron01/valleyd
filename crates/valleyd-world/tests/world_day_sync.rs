//! Deterministic integration and property-based tests for `M3.3` (`FR-02.5`, `FR-04.5`):
//! - All players asleep (`100%` threshold) with bed enter / cancel (`ReadySync`).
//! - Sleep percentage threshold (`sleep_threshold_percent`), including quorum met on awake
//!   disconnect.
//! - `02:00` (`PASS_OUT_TIME = 2600`) hard timeout skipping AFK/stuck clients (`SkipAndContinue`
//!   and `SkipAndDisconnect`) plus stale late `NewDaySync` fencing.
//! - Participant disconnect mid-barrier (immediate completion) and empty-world mid-barrier
//!   disconnect (no `2600` deadlock).
//! - New player joining mid-transition (`AcceptNonBlocking` and `RejectInLobby`).
//! - Anti-spoofing, client authority guards, and stateful `proptest` proving AFK deadlock freedom.

use std::collections::BTreeMap;

use proptest::prelude::*;
use sdv_protocol::envelope::MessageType;
use sdv_protocol::handshake::Season;
use sdv_protocol::mock_client::{MockClient, MockClientConfig, MockClientState};
use sdv_protocol::packets::{
    FacingDirection, NewDaySync, READY_CHECK_NEW_DAY, READY_CHECK_PASS_OUT, READY_CHECK_SAVE,
    READY_CHECK_SLEEP, ReadySync, ReadySyncKind, StartNewDaySync,
};
use sdv_protocol::schema::ProtocolSchema;
use valleyd_world::{
    AfkBarrierAction, DEFAULT_DAY_SYNC_TIMEOUT_MS, DEFAULT_TEN_MINUTE_TICK_MS, DaySyncConfig,
    DaySyncPhase, DayTransitionCompletion, DayTransitionJoinPolicy, DayTransitionTrigger, FarmerId,
    InstanceDestroyReason, InteriorInstanceSpec, LocationDefinition, LocationId,
    MAX_DAY_SYNC_TIMEOUT_MS, MIN_DAY_SYNC_TIMEOUT_MS, PASS_OUT_TIME, START_OF_DAY_TIME, SessionId,
    World, WorldAction, WorldClockConfig, WorldConfig, WorldDate, WorldError, WorldEvent,
    WorldStepOutput, required_sleep_count,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type ClientMap = BTreeMap<SessionId, MockClient>;

fn join_client(
    world: &mut World,
    session_id: SessionId,
    farmer_id: i64,
    name: &str,
    auto_ack_day_sync: bool,
) -> Result<(MockClient, Vec<sdv_protocol::envelope::OutgoingMessage>), Box<dyn std::error::Error>>
{
    let cfg = MockClientConfig::vanilla(farmer_id, name).with_auto_ack_day_sync(auto_ack_day_sync);
    let mut client = MockClient::new(cfg);
    let disc = world.build_discovery_response()?;
    client.handle_discovery_response(&disc)?;
    client.on_transport_connected(world.now_ms())?;

    let mut pending_client_msgs = Vec::new();
    let conn = world.on_session_connected(session_id)?;
    for env in conn.envelopes_for(session_id) {
        let replies = client.handle_server_envelope(env)?;
        for reply in &replies {
            let join_out = world.handle_client_envelope(session_id, reply)?;
            for s_env in join_out.envelopes_for(session_id) {
                let extra = client.handle_server_envelope(s_env)?;
                pending_client_msgs.extend(extra);
            }
        }
    }
    if !client.is_in_world() {
        return Err(format!("client {session_id} failed to enter world").into());
    }
    Ok((client, pending_client_msgs))
}

/// Delivers server actions to mock clients and returns any automatic client replies (e.g.
/// `NewDaySync` ACKs from clients with `auto_ack_day_sync = true`).
fn deliver_to_clients(
    out: &WorldStepOutput,
    clients: &mut ClientMap,
) -> Result<Vec<(SessionId, sdv_protocol::envelope::OutgoingMessage)>, Box<dyn std::error::Error>> {
    let mut replies = Vec::new();
    for (&sid, client) in clients.iter_mut() {
        for env in out.envelopes_for(sid) {
            for reply in client.handle_server_envelope(env)? {
                replies.push((sid, reply));
            }
        }
    }
    Ok(replies)
}

#[test]
fn day_sync_config_validation_and_exact_sleep_threshold_math() -> TestResult {
    assert_eq!(required_sleep_count(0, 100), 0);
    assert_eq!(required_sleep_count(1, 50), 1);
    assert_eq!(required_sleep_count(2, 50), 1);
    assert_eq!(required_sleep_count(3, 50), 2);
    assert_eq!(required_sleep_count(4, 50), 2);
    assert_eq!(required_sleep_count(5, 60), 3);
    assert_eq!(required_sleep_count(5, 100), 5);
    assert_eq!(required_sleep_count(10, 1), 1);
    assert_eq!(required_sleep_count(100, 50), 50);

    assert!(matches!(
        DaySyncConfig::default().with_sleep_threshold_percent(0),
        Err(WorldError::InvalidConfig {
            field: "sleep_threshold_percent",
            ..
        })
    ));
    assert!(matches!(
        DaySyncConfig::default().with_sleep_threshold_percent(101),
        Err(WorldError::InvalidConfig {
            field: "sleep_threshold_percent",
            ..
        })
    ));
    assert!(matches!(
        DaySyncConfig::default().with_barrier_timeout_ms(MIN_DAY_SYNC_TIMEOUT_MS - 1),
        Err(WorldError::InvalidConfig {
            field: "barrier_timeout_ms",
            ..
        })
    ));
    assert!(matches!(
        DaySyncConfig::default().with_barrier_timeout_ms(MAX_DAY_SYNC_TIMEOUT_MS + 1),
        Err(WorldError::InvalidConfig {
            field: "barrier_timeout_ms",
            ..
        })
    ));
    Ok(())
}

fn send_sleep_ready(
    world: &mut World,
    clients: &ClientMap,
    sid: SessionId,
) -> Result<WorldStepOutput, Box<dyn std::error::Error>> {
    let env = clients
        .get(&sid)
        .ok_or("missing client")?
        .build_sleep_ready()?;
    Ok(world.handle_client_envelope(sid, &env)?)
}

fn send_sleep_cancel(
    world: &mut World,
    clients: &ClientMap,
    sid: SessionId,
) -> Result<WorldStepOutput, Box<dyn std::error::Error>> {
    let env = clients
        .get(&sid)
        .ok_or("missing client")?
        .build_sleep_cancel()?;
    Ok(world.handle_client_envelope(sid, &env)?)
}

#[test]
fn all_players_asleep_with_cancel_freeze_clock_and_immediate_release() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let cfg = WorldConfig::default()
        .with_clock(WorldClockConfig::default().with_initial_time_of_day(2000)?)
        .with_day_sync(DaySyncConfig::default());
    let mut world = World::new(cfg, schema)?;
    world.set_next_day_raining(true);

    let mut clients = ClientMap::new();
    for i in 1..=3_u64 {
        let (cli, extra) = join_client(&mut world, SessionId(i), 100 + i as i64, "P", true)?;
        assert!(extra.is_empty());
        clients.insert(SessionId(i), cli);
    }

    // P1 sleeps (1/3) -> broadcast Update, duplicate sleep is a no-op.
    let s1 = send_sleep_ready(&mut world, &clients, SessionId(1))?;
    assert_eq!(world.day_sync().phase(), DaySyncPhase::Idle);
    assert!(deliver_to_clients(&s1, &mut clients)?.is_empty());
    let p3_ready = clients
        .get(&SessionId(3))
        .ok_or("P3")?
        .received_ready_sync();
    assert_eq!(
        p3_ready,
        &[ReadySync::status(
            READY_CHECK_SLEEP,
            ReadySyncKind::Update,
            1,
            3
        )]
    );
    assert!(send_sleep_ready(&mut world, &clients, SessionId(1))?.is_empty());

    // P2 sleeps (2/3), cancels (1/3), sleeps again (2/3); P3 sleeps (3/3) -> lock!
    let _ = send_sleep_ready(&mut world, &clients, SessionId(2))?;
    let cancel_out = send_sleep_cancel(&mut world, &clients, SessionId(2))?;
    assert!(cancel_out.events.iter().any(|ev| matches!(
        ev,
        WorldEvent::PlayerSleepStatusChanged {
            session_id: SessionId(2),
            is_sleeping: false,
            sleeping_count: 1,
            required_count: 3,
            ..
        }
    )));
    let _ = send_sleep_ready(&mut world, &clients, SessionId(2))?;
    let lock_out = send_sleep_ready(&mut world, &clients, SessionId(3))?;
    assert_eq!(world.day_sync().phase(), DaySyncPhase::AwaitingParticipants);
    assert!(lock_out.events.iter().any(|ev| matches!(
        ev,
        WorldEvent::DayTransitionStarted {
            day_epoch: 1,
            trigger: DayTransitionTrigger::AllPlayersAsleep,
            participant_count: 3,
            ..
        }
    )));

    // Clock stays frozen at 2000 while awaiting participants.
    assert!(world.tick(DEFAULT_TEN_MINUTE_TICK_MS)?.actions.is_empty());
    assert_eq!(world.clock().time_of_day(), 2000);

    let replies = deliver_to_clients(&lock_out, &mut clients)?;
    assert_eq!(replies.len(), 3);
    let p1_starts = clients
        .get(&SessionId(1))
        .ok_or("P1")?
        .received_start_new_day_sync();
    assert_eq!(
        p1_starts,
        &[StartNewDaySync::new(
            1,
            false,
            DEFAULT_DAY_SYNC_TIMEOUT_MS as u32
        )]
    );

    verify_all_asleep_completion(&mut world, &mut clients, &replies)
}

fn verify_all_asleep_completion(
    world: &mut World,
    clients: &mut ClientMap,
    replies: &[(SessionId, sdv_protocol::envelope::OutgoingMessage)],
) -> TestResult {
    assert!(
        world
            .handle_client_envelope(replies[0].0, &replies[0].1)?
            .actions
            .is_empty()
    );
    assert!(
        world
            .handle_client_envelope(replies[1].0, &replies[1].1)?
            .actions
            .is_empty()
    );
    let done = world.handle_client_envelope(replies[2].0, &replies[2].1)?;
    assert!(!world.day_sync().is_transitioning());
    assert_eq!(world.clock().time_of_day(), START_OF_DAY_TIME);
    assert_eq!(world.clock().date(), WorldDate::new(1, Season::Spring, 2)?);
    assert!(world.clock().is_raining() && !world.next_day_is_raining());
    assert!(done.events.iter().any(|ev| matches!(
        ev,
        WorldEvent::DayTransitionCompleted {
            day_epoch: 1,
            trigger: DayTransitionTrigger::AllPlayersAsleep,
            completion: DayTransitionCompletion::AllAcknowledged,
            is_raining: true,
            ..
        }
    )));

    let _ = deliver_to_clients(&done, clients)?;
    for cli in clients.values() {
        assert_eq!(
            cli.received_new_day_sync(),
            &[NewDaySync::release(1, 1, Season::Spring, 2, true)]
        );
        assert_eq!(cli.delta_packets_received(), 1);
    }
    Ok(())
}

#[test]
fn sleep_percentage_threshold_triggers_early_and_on_awake_disconnect() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let cfg = WorldConfig::default().with_day_sync(
        DaySyncConfig::default()
            .with_sleep_threshold_percent(60)?
            .with_barrier_timeout_ms(10_000)?,
    );
    let mut world = World::new(cfg, schema)?;

    // 5 players online, 60% -> required = ceil(5 * 60 / 100) = 3.
    let mut clients = ClientMap::new();
    for i in 1..=5_u64 {
        let (cli, _) = join_client(&mut world, SessionId(i), 200 + i as i64, "P", true)?;
        clients.insert(SessionId(i), cli);
    }

    let _ = send_sleep_ready(&mut world, &clients, SessionId(1))?;
    let _ = send_sleep_ready(&mut world, &clients, SessionId(2))?;
    assert!(!world.day_sync().is_transitioning());

    // P3 sleeps (3/3) -> SleepThresholdMet triggers even though P4 and P5 are awake!
    let start_out = send_sleep_ready(&mut world, &clients, SessionId(3))?;
    assert!(world.day_sync().is_transitioning());
    assert!(start_out.events.iter().any(|ev| matches!(
        ev,
        WorldEvent::DayTransitionStarted {
            day_epoch: 1,
            trigger: DayTransitionTrigger::SleepThresholdMet {
                sleeping: 3,
                online: 5,
                threshold_percent: 60,
            },
            participant_count: 5,
            ..
        }
    )));

    // Complete Day 1 -> Day 2 using mix of NewDaySync (14) and ReadySync(new_day/save, Ready).
    let replies = deliver_to_clients(&start_out, &mut clients)?;
    for (sid, env) in &replies[..3] {
        let _ = world.handle_client_envelope(*sid, env)?;
    }
    let r4 =
        clients
            .get(&SessionId(4))
            .ok_or("P4")?
            .build_ready_sync(&ReadySync::client_signal(
                READY_CHECK_NEW_DAY,
                ReadySyncKind::Ready,
            ))?;
    let r5 =
        clients
            .get(&SessionId(5))
            .ok_or("P5")?
            .build_ready_sync(&ReadySync::client_signal(
                READY_CHECK_SAVE,
                ReadySyncKind::Ready,
            ))?;
    let _ = world.handle_client_envelope(SessionId(4), &r4)?;
    let day2_out = world.handle_client_envelope(SessionId(5), &r5)?;
    assert!(!world.day_sync().is_transitioning());
    assert_eq!(world.clock().date().day_of_month, 2);
    let _ = deliver_to_clients(&day2_out, &mut clients)?;

    // Day 2: P1 & P2 sleep; awake P5 leaves (4 online -> req 3); awake P4 leaves (3 online -> req 2 -> triggers!).
    let _ = send_sleep_ready(&mut world, &clients, SessionId(1))?;
    let _ = send_sleep_ready(&mut world, &clients, SessionId(2))?;
    let d5 = world.on_session_disconnected(SessionId(5));
    clients.remove(&SessionId(5));
    assert!(!world.day_sync().is_transitioning());
    assert_eq!(
        d5.envelopes_for(SessionId(1))[0].message_type,
        MessageType::ReadySync
    );

    let d4 = world.on_session_disconnected(SessionId(4));
    clients.remove(&SessionId(4));
    assert!(world.day_sync().is_transitioning());
    assert!(d4.events.iter().any(|ev| matches!(
        ev,
        WorldEvent::DayTransitionStarted {
            day_epoch: 2,
            trigger: DayTransitionTrigger::SleepThresholdMet {
                sleeping: 2,
                online: 3,
                threshold_percent: 60,
            },
            participant_count: 3,
            ..
        }
    )));
    Ok(())
}

#[test]
fn pass_out_0200_hard_timeout_skips_afk_and_fences_stale_ack() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let timeout_ms = 12_000_u64;
    let cfg = WorldConfig::default()
        .with_clock(WorldClockConfig::default().with_initial_time_of_day(2550)?)
        .with_day_sync(
            DaySyncConfig::default()
                .with_barrier_timeout_ms(timeout_ms)?
                .with_afk_action(AfkBarrierAction::SkipAndContinue),
        );
    let mut world = World::new(cfg, schema)?;

    let mut clients = ClientMap::new();
    for i in 1..=3_u64 {
        let (cli, _) = join_client(&mut world, SessionId(i), 300 + i as i64, "Active", true)?;
        clients.insert(SessionId(i), cli);
    }
    let (afk_cli, _) = join_client(&mut world, SessionId(4), 304, "AFK", false)?;
    clients.insert(SessionId(4), afk_cli);

    // Tick 7_000 ms -> 2550 -> 2600 (02:00) -> PassOutTimeReached + StartNewDaySync (30).
    let pass_out = world.tick(DEFAULT_TEN_MINUTE_TICK_MS)?;
    assert_eq!(world.clock().time_of_day(), PASS_OUT_TIME);
    assert!(world.day_sync().is_transitioning());
    assert_eq!(world.next_deadline_ms(), Some(world.now_ms() + timeout_ms));
    assert!(pass_out.events.iter().any(|ev| matches!(
        ev,
        WorldEvent::DayTransitionStarted {
            day_epoch: 1,
            trigger: DayTransitionTrigger::PassOutTimeReached,
            participant_count: 4,
            ..
        }
    )));

    // Active P1..P3 reply immediately; AFK P4 never responds.
    let replies = deliver_to_clients(&pass_out, &mut clients)?;
    assert_eq!(replies.len(), 3);
    for (sid, env) in replies {
        assert!(world.handle_client_envelope(sid, &env)?.actions.is_empty());
    }
    assert_eq!(
        world
            .day_sync()
            .pending_acks()
            .map(|s| s.iter().copied().collect::<Vec<_>>()),
        Some(vec![SessionId(4)])
    );

    // 1 ms before hard timeout -> still waiting; +1 ms -> skips AFK P4 and starts Day 2!
    assert!(world.tick(timeout_ms - 1)?.is_empty());
    let timed_out = world.tick(1)?;
    assert!(!world.day_sync().is_transitioning());
    assert_eq!(world.clock().time_of_day(), START_OF_DAY_TIME);
    assert_eq!(world.clock().date().day_of_month, 2);
    assert_eq!(world.day_sync_metrics().afk_players_skipped, 1);
    assert!(timed_out.events.iter().any(|ev| matches!(
        ev,
        WorldEvent::DayTransitionCompleted {
            day_epoch: 1,
            trigger: DayTransitionTrigger::PassOutTimeReached,
            completion: DayTransitionCompletion::TimedOutSkippingAfk,
            skipped_afk,
            ..
        } if skipped_afk == &vec![SessionId(4)]
    )));

    let _ = deliver_to_clients(&timed_out, &mut clients)?;
    assert!(
        clients
            .values()
            .all(|c| c.received_new_day_sync().len() == 1)
    );

    // AFK P4 wakes up late and sends stale NewDaySync(1) -> safely ignored; clock ticks Day 2.
    let stale_ack = clients
        .get(&SessionId(4))
        .ok_or("P4")?
        .build_new_day_ack(1)?;
    let stale_out = world.handle_client_envelope(SessionId(4), &stale_ack)?;
    assert!(matches!(
        stale_out.events.as_slice(),
        [WorldEvent::StaleDaySyncIgnored {
            session_id: SessionId(4),
            packet_epoch: Some(1),
            current_epoch: 1,
            ..
        }]
    ));
    assert_eq!(
        world
            .tick(DEFAULT_TEN_MINUTE_TICK_MS)?
            .envelopes_for(SessionId(1))
            .len(),
        1
    );
    assert_eq!(world.clock().time_of_day(), 610);
    Ok(())
}

#[test]
fn empty_begin_idle_join_sleep_update_late_auto_ack_and_afk_instance_cleanup() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let cfg = WorldConfig::default()
        .with_initial_locations(vec![
            LocationDefinition::outdoors(LocationId::new("Farm")?),
            LocationDefinition::indoors(LocationId::new("FarmHouse")?),
        ])
        .with_day_sync(
            DaySyncConfig::default()
                .with_barrier_timeout_ms(2_000)?
                .with_afk_action(AfkBarrierAction::SkipAndDisconnect),
        );
    let mut world = World::new(cfg, schema)?;

    // 1. Manual begin_day_transition on empty world completes immediately (Day 1 -> Day 2).
    let empty_day = world.begin_day_transition(Some(false))?;
    assert!(!world.day_sync().is_transitioning());
    assert_eq!(world.clock().date().day_of_month, 2);
    assert!(empty_day.actions.is_empty());

    // 2. P1 joins and sleeps (1/2 after P2 joins) -> joining P3 broadcasts updated 1/3 counter.
    let mut clients = ClientMap::new();
    let (p1, _) = join_client(&mut world, SessionId(1), 911, "P1", false)?;
    let (p2, _) = join_client(&mut world, SessionId(2), 912, "P2", false)?;
    clients.insert(SessionId(1), p1);
    clients.insert(SessionId(2), p2);
    let _ = send_sleep_ready(&mut world, &clients, SessionId(1))?;

    let (p3, _) = join_client(&mut world, SessionId(3), 913, "P3", false)?;
    assert_eq!(
        p3.received_ready_sync(),
        &[ReadySync::status(
            READY_CHECK_SLEEP,
            ReadySyncKind::Update,
            1,
            3
        )]
    );
    clients.insert(SessionId(3), p3);

    // 3. Move AFK P2 into an auto-cleanup interior instance; start barrier; late auto_ack joiner P4
    // sends an ACK that is handled idempotently; timeout evicts AFK P2 & auto-cleans the instance!
    let (inst_id, _) = world.create_interior_instance(
        InteriorInstanceSpec::new(LocationId::new("FarmHouse")?).with_auto_cleanup_when_empty(true),
    )?;
    let _ = world.warp_player(SessionId(2), inst_id.clone(), 1, 1, FacingDirection::Up)?;
    let _ = world.begin_day_transition(None)?;

    let (p4, auto_replies) = join_client(&mut world, SessionId(4), 914, "LateAutoAck", true)?;
    assert_eq!(auto_replies.len(), 1);
    let observer_ack_out = world.handle_client_envelope(SessionId(4), &auto_replies[0])?;
    assert!(observer_ack_out.is_empty());
    clients.insert(SessionId(4), p4);

    let timeout_out = world.tick(2_000)?;
    assert!(!world.day_sync().is_transitioning());
    assert!(world.location_state(&inst_id).is_none());
    assert!(timeout_out.events.iter().any(|ev| matches!(
        ev,
        WorldEvent::InteriorInstanceDestroyed {
            location_id,
            reason: InstanceDestroyReason::AutoCleanupEmpty,
            ..
        } if location_id == &inst_id
    )));
    Ok(())
}

#[test]
fn afk_skip_and_disconnect_evicts_stalled_sessions_cleanly() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let cfg = WorldConfig::default()
        .with_clock(WorldClockConfig::default().with_initial_time_of_day(2550)?)
        .with_day_sync(
            DaySyncConfig::default()
                .with_barrier_timeout_ms(5_000)?
                .with_afk_action(AfkBarrierAction::SkipAndDisconnect),
        );
    let mut world = World::new(cfg, schema)?;

    let mut clients = ClientMap::new();
    let (active, _) = join_client(&mut world, SessionId(1), 401, "Active", true)?;
    let (afk, _) = join_client(&mut world, SessionId(2), 402, "ZombieAFK", false)?;
    clients.insert(SessionId(1), active);
    clients.insert(SessionId(2), afk);

    let pass_out = world.tick(DEFAULT_TEN_MINUTE_TICK_MS)?;
    for (sid, env) in deliver_to_clients(&pass_out, &mut clients)? {
        let _ = world.handle_client_envelope(sid, &env)?;
    }

    let timeout_out = world.tick(5_000)?;
    assert!(!world.day_sync().is_transitioning());
    assert_eq!(world.online_player_count(), 1);
    assert_eq!(world.aoi().tracked_session_count(), 1);
    assert!(world.player_by_session(SessionId(2)).is_none());
    assert!(timeout_out.actions.iter().any(|a| matches!(
        a,
        WorldAction::DisconnectSession {
            session_id: SessionId(2),
            ..
        }
    )));
    // Disconnected AFK session must NOT receive the Day 2 NewDaySync/WorldDelta broadcasts.
    assert!(timeout_out.envelopes_for(SessionId(2)).is_empty());
    assert_eq!(timeout_out.envelopes_for(SessionId(1)).len(), 2);
    Ok(())
}

#[test]
fn disconnect_mid_barrier_completes_immediately_and_handles_empty_world() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let cfg = WorldConfig::default()
        .with_day_sync(DaySyncConfig::default().with_barrier_timeout_ms(20_000)?);
    let mut world = World::new(cfg, schema)?;

    let mut clients = ClientMap::new();
    for i in 1..=3_u64 {
        let (cli, _) = join_client(&mut world, SessionId(i), 500 + i as i64, "P", false)?;
        clients.insert(SessionId(i), cli);
    }

    // Admin initiates manual day transition; P1 & P2 ACK, P3 disconnects mid-barrier.
    let begin = world.begin_day_transition(Some(false))?;
    assert!(world.day_sync().is_transitioning());
    let _ = deliver_to_clients(&begin, &mut clients)?;

    let ack1 = clients
        .get(&SessionId(1))
        .ok_or("P1")?
        .build_new_day_ack(1)?;
    let ack2 = clients
        .get(&SessionId(2))
        .ok_or("P2")?
        .build_new_day_ack(1)?;
    let _ = world.handle_client_envelope(SessionId(1), &ack1)?;
    let _ = world.handle_client_envelope(SessionId(2), &ack2)?;
    assert!(world.day_sync().is_transitioning());

    // P3 disconnects -> pending_acks becomes empty -> completes IMMEDIATELY (0 ms elapsed!).
    let disc_out = world.on_session_disconnected(SessionId(3));
    clients.remove(&SessionId(3));
    assert!(!world.day_sync().is_transitioning());
    assert_eq!(world.clock().date().day_of_month, 2);
    assert!(disc_out.envelopes_for(SessionId(3)).is_empty());
    assert_eq!(disc_out.envelopes_for(SessionId(1)).len(), 2);
    assert_eq!(disc_out.envelopes_for(SessionId(2)).len(), 2);
    assert!(disc_out.events.iter().any(|ev| matches!(
        ev,
        WorldEvent::DayTransitionCompleted {
            day_epoch: 1,
            completion: DayTransitionCompletion::AllRemainingAcknowledged,
            disconnected_participants,
            ..
        } if disconnected_participants == &vec![SessionId(3)]
    )));

    // Now start a second transition and disconnect ALL remaining players -> world rolls cleanly to Day 3!
    let _ = world.begin_day_transition(Some(true))?;
    assert!(world.day_sync().is_transitioning());
    let _ = world.on_session_disconnected(SessionId(1));
    assert!(world.day_sync().is_transitioning());
    let empty_done = world.on_session_disconnected(SessionId(2));
    assert!(!world.day_sync().is_transitioning());
    assert_eq!(world.online_player_count(), 0);
    assert_eq!(world.clock().date().day_of_month, 3);
    assert_eq!(world.clock().time_of_day(), START_OF_DAY_TIME);
    assert!(world.clock().is_raining());
    assert!(empty_done.actions.is_empty());
    assert_eq!(world.next_deadline_ms(), None);
    Ok(())
}

#[test]
fn new_player_join_during_day_transition_accept_non_blocking_and_reject_in_lobby() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();

    // Policy 1: AcceptNonBlocking (default) — late joiner receives active StartNewDaySync,
    // does NOT block pending_acks, and receives the Day 2 release broadcast with everyone else.
    let mut world = World::new(WorldConfig::default(), schema.clone())?;
    let mut clients = ClientMap::new();
    let (p1, _) = join_client(&mut world, SessionId(1), 601, "P1", false)?;
    let (p2, _) = join_client(&mut world, SessionId(2), 602, "P2", false)?;
    clients.insert(SessionId(1), p1);
    clients.insert(SessionId(2), p2);

    let begin = world.begin_day_transition(Some(false))?;
    let _ = deliver_to_clients(&begin, &mut clients)?;
    let ack1 = clients
        .get(&SessionId(1))
        .ok_or("P1")?
        .build_new_day_ack(1)?;
    let _ = world.handle_client_envelope(SessionId(1), &ack1)?;

    // P3 joins mid-transition (AFK / no auto_ack) -> must NOT block completion!
    let (p3, extra3) = join_client(&mut world, SessionId(3), 603, "LateJoiner", false)?;
    assert!(extra3.is_empty());
    assert_eq!(p3.received_start_new_day_sync().len(), 1);
    assert_eq!(p3.received_start_new_day_sync()[0].day_epoch, 1);
    assert_eq!(world.day_sync_metrics().joins_during_transition, 1);
    assert_eq!(
        world
            .day_sync()
            .pending_acks()
            .map(|s| s.iter().copied().collect::<Vec<_>>()),
        Some(vec![SessionId(2)])
    );
    clients.insert(SessionId(3), p3);

    // P2 ACKs -> completes immediately even though P3 never ACKed, and P3 gets Day 2 release!
    let ack2 = clients
        .get(&SessionId(2))
        .ok_or("P2")?
        .build_new_day_ack(1)?;
    let done = world.handle_client_envelope(SessionId(2), &ack2)?;
    assert!(!world.day_sync().is_transitioning());
    assert_eq!(world.clock().date().day_of_month, 2);
    let _ = deliver_to_clients(&done, &mut clients)?;
    for i in 1..=3_u64 {
        let cli = clients.get(&SessionId(i)).ok_or("client")?;
        assert_eq!(
            cli.received_new_day_sync(),
            &[NewDaySync::release(1, 1, Season::Spring, 2, false)]
        );
    }

    // Policy 2: RejectInLobby — new connections and in-lobby PlayerIntroduction are rejected via ForceKick (23).
    let reject_cfg = WorldConfig::default().with_day_sync(
        DaySyncConfig::default().with_join_policy(DayTransitionJoinPolicy::RejectInLobby),
    );
    let mut reject_world = World::new(reject_cfg, schema)?;
    let (host_peer, _) = join_client(&mut reject_world, SessionId(10), 701, "Existing", false)?;

    // Pre-start a lobby session S11 BEFORE transition begins.
    let mut pre_lobby = MockClient::new(MockClientConfig::vanilla(702, "PreLobby"));
    pre_lobby.on_transport_connected(0)?;
    let pre_conn = reject_world.on_session_connected(SessionId(11))?;
    let pre_intro = pre_lobby.handle_server_envelope(pre_conn.envelopes_for(SessionId(11))[0])?;

    let _ = reject_world.begin_day_transition(None)?;
    assert!(reject_world.day_sync().is_transitioning());

    // Brand-new connection S12 -> immediate ForceKick (23).
    let mut late = MockClient::new(MockClientConfig::vanilla(703, "BrandNew"));
    late.on_transport_connected(0)?;
    let late_conn = reject_world.on_session_connected(SessionId(12))?;
    let _ = late.handle_server_envelope(late_conn.envelopes_for(SessionId(12))[0])?;
    assert!(matches!(late.state(), MockClientState::Kicked { .. }));

    // Pre-lobby S11 submits PlayerIntroduction during barrier -> ForceKick (23).
    let pre_out = reject_world.handle_client_envelope(SessionId(11), &pre_intro[0])?;
    let _ = pre_lobby.handle_server_envelope(pre_out.envelopes_for(SessionId(11))[0])?;
    assert!(matches!(pre_lobby.state(), MockClientState::Kicked { .. }));

    // Complete transition -> subsequent join succeeds cleanly.
    let ack10 = host_peer.build_new_day_ack(1)?;
    let _ = reject_world.handle_client_envelope(SessionId(10), &ack10)?;
    assert!(!reject_world.day_sync().is_transitioning());
    let (after_cli, _) = join_client(&mut reject_world, SessionId(13), 704, "AfterBarrier", false)?;
    assert!(after_cli.is_in_world());
    Ok(())
}

#[test]
fn day_sync_security_guards_spoofing_client_authority_and_year_overflow() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = World::new(WorldConfig::default(), schema.clone())?;
    let (p1, _) = join_client(&mut world, SessionId(1), 801, "P1", false)?;
    let (p2, _) = join_client(&mut world, SessionId(2), 802, "P2", false)?;

    // 1. Spoofed source_farmer_id on ReadySync / NewDaySync / StartNewDaySync -> hard error.
    let mut spoof_ready = p1.build_sleep_ready()?;
    spoof_ready.source_farmer_id = 802;
    assert!(matches!(
        world.handle_client_envelope(SessionId(1), &spoof_ready),
        Err(WorldError::SpoofedFarmerId {
            session_id: SessionId(1),
            expected: FarmerId(801),
            actual: FarmerId(802),
        })
    ));

    // 2. Client cannot unilaterally trigger day start via StartNewDaySync (30) or ReadySync(Lock).
    let rogue_start = p1.build_start_new_day_sync(&StartNewDaySync::new(99, true, 1000))?;
    let rogue_out = world.handle_client_envelope(SessionId(1), &rogue_start)?;
    assert!(!world.day_sync().is_transitioning());
    assert!(rogue_out.actions.is_empty());
    assert!(matches!(
        rogue_out.events.as_slice(),
        [WorldEvent::StaleDaySyncIgnored {
            message_type: MessageType::StartNewDaySync,
            ..
        }]
    ));

    let rogue_lock = p1.build_ready_sync(&ReadySync::status(
        READY_CHECK_SLEEP,
        ReadySyncKind::Lock,
        2,
        2,
    ))?;
    let lock_ign = world.handle_client_envelope(SessionId(1), &rogue_lock)?;
    assert!(!world.day_sync().is_transitioning());
    assert!(lock_ign.actions.is_empty());

    // 3. During active barrier: sleep Ready/Cancel cannot forge ACK or cancel transition, and
    // duplicate begin_day_transition returns DayTransitionAlreadyInProgress.
    let _ = world.begin_day_transition(None)?;
    assert!(matches!(
        world.begin_day_transition(None),
        Err(WorldError::DayTransitionAlreadyInProgress { day_epoch: 1 })
    ));
    let _ = world.handle_client_envelope(SessionId(1), &p1.build_sleep_ready()?)?;
    let _ = world.handle_client_envelope(SessionId(1), &p1.build_sleep_cancel()?)?;
    assert_eq!(
        world
            .day_sync()
            .pending_acks()
            .map(std::collections::BTreeSet::len),
        Some(2)
    );

    // Wrong epoch ACK is ignored with StaleDaySyncIgnored.
    let wrong_epoch = world.handle_client_envelope(SessionId(1), &p1.build_new_day_ack(999)?)?;
    assert!(matches!(
        wrong_epoch.events.as_slice(),
        [WorldEvent::StaleDaySyncIgnored {
            packet_epoch: Some(999),
            current_epoch: 1,
            ..
        }]
    ));

    // Admin force start_new_day cleanly resets active barrier and bumps epoch.
    let forced = world.start_new_day(false)?;
    assert!(!world.day_sync().is_transitioning());
    assert_eq!(world.clock().date().day_of_month, 2);
    assert!(
        forced
            .events
            .iter()
            .any(|ev| matches!(ev, WorldEvent::DayStarted { .. }))
    );
    // Late ACK from the aborted barrier is ignored.
    let late_p2 = world.handle_client_envelope(SessionId(2), &p2.build_new_day_ack(1)?)?;
    assert!(late_p2.actions.is_empty());

    // SpoofedFarmerId symmetry for NewDaySync and StartNewDaySync.
    let _ = world.begin_day_transition(None)?;
    let mut spoof_ack = p1.build_new_day_ack(world.day_sync().current_epoch())?;
    spoof_ack.source_farmer_id = 802;
    assert!(matches!(
        world.handle_client_envelope(SessionId(1), &spoof_ack),
        Err(WorldError::SpoofedFarmerId { .. })
    ));
    let mut spoof_start = p1.build_start_new_day_sync(&StartNewDaySync::new(1, false, 1000))?;
    spoof_start.source_farmer_id = 802;
    assert!(matches!(
        world.handle_client_envelope(SessionId(1), &spoof_start),
        Err(WorldError::SpoofedFarmerId { .. })
    ));
    Ok(())
}

#[test]
fn day_sync_year_overflow_and_set_date_atomicity() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();

    // Year i32::MAX Winter 28 overflow fails atomically without entering a wedged barrier or
    // mutating sleeping_sessions.
    let max_cfg = WorldConfig::default().with_clock(
        WorldClockConfig::default().with_initial_date(WorldDate::new(
            i32::MAX,
            Season::Winter,
            28,
        )?),
    );
    let mut max_world = World::new(max_cfg, schema.clone())?;
    let (ancient, _) = join_client(&mut max_world, SessionId(1), 901, "Ancient", false)?;
    assert!(matches!(
        max_world.begin_day_transition(None),
        Err(WorldError::InvalidYear(i32::MAX))
    ));
    assert!(!max_world.day_sync().is_transitioning());
    assert!(matches!(
        max_world.handle_client_envelope(SessionId(1), &ancient.build_sleep_ready()?),
        Err(WorldError::InvalidYear(i32::MAX))
    ));
    assert!(max_world.day_sync().sleeping_sessions().is_empty());
    assert!(!max_world.day_sync().is_transitioning());

    // set_date mid-barrier rejects overflow dates while allowing valid calendar adjustments.
    let mut world = World::new(WorldConfig::default(), schema)?;
    let _ = join_client(&mut world, SessionId(1), 902, "Normal", false)?;
    let _ = world.begin_day_transition(None)?;
    assert!(matches!(
        world.set_date(WorldDate::new(i32::MAX, Season::Winter, 28)?),
        Err(WorldError::InvalidYear(i32::MAX))
    ));
    let _ = world.set_date(WorldDate::new(1, Season::Spring, 5)?)?;
    assert!(world.day_sync().is_transitioning());
    Ok(())
}

#[test]
fn pass_out_ready_sync_wildcard_ack_and_manual_pass_out_mode() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();

    // 1. auto_trigger_on_pass_out = false: reaching 02:00 does not auto-start or loop 0ms deadline.
    let manual_cfg = WorldConfig::default()
        .with_clock(WorldClockConfig::default().with_initial_time_of_day(2550)?)
        .with_day_sync(DaySyncConfig::default().with_auto_trigger_on_pass_out(false));
    let mut manual_world = World::new(manual_cfg, schema.clone())?;
    let (m1, _) = join_client(&mut manual_world, SessionId(1), 951, "NightOwl", false)?;
    let _ = manual_world.tick(DEFAULT_TEN_MINUTE_TICK_MS)?;
    assert_eq!(manual_world.clock().time_of_day(), PASS_OUT_TIME);
    assert!(!manual_world.day_sync().is_transitioning());
    assert_eq!(manual_world.next_deadline_ms(), None);

    // Wildcard NewDaySync(0) and ReadySync(pass_out) are ignored in Idle.
    let idle_wildcard =
        manual_world.handle_client_envelope(SessionId(1), &m1.build_new_day_ack(0)?)?;
    assert!(idle_wildcard.actions.is_empty());
    let idle_pass_out = manual_world.handle_client_envelope(
        SessionId(1),
        &m1.build_ready_sync(&ReadySync::client_signal(
            READY_CHECK_PASS_OUT,
            ReadySyncKind::PassOut,
        ))?,
    )?;
    assert!(idle_pass_out.actions.is_empty());

    // 2. During AllPlayersAsleep: READY_CHECK_PASS_OUT is rejected, while wildcard NewDaySync(0) ACKs.
    let _ = manual_world.handle_client_envelope(SessionId(1), &m1.build_sleep_ready()?)?;
    assert!(manual_world.day_sync().is_transitioning());
    let bad_pass_out = manual_world.handle_client_envelope(
        SessionId(1),
        &m1.build_ready_sync(&ReadySync::client_signal(
            READY_CHECK_PASS_OUT,
            ReadySyncKind::PassOut,
        ))?,
    )?;
    assert!(manual_world.day_sync().is_transitioning());
    assert!(bad_pass_out.actions.is_empty());

    let wildcard_ok =
        manual_world.handle_client_envelope(SessionId(1), &m1.build_new_day_ack(0)?)?;
    assert!(!manual_world.day_sync().is_transitioning());
    assert_eq!(manual_world.clock().date().day_of_month, 2);
    assert!(!wildcard_ok.actions.is_empty());

    // 3. During PassOutTimeReached: ReadySync(pass_out, PassOut) is accepted as participant ACK.
    let po_cfg = WorldConfig::default()
        .with_clock(WorldClockConfig::default().with_initial_time_of_day(2550)?);
    let mut po_world = World::new(po_cfg, schema)?;
    let (p1, _) = join_client(&mut po_world, SessionId(1), 961, "Tired", false)?;
    let _ = po_world.tick(DEFAULT_TEN_MINUTE_TICK_MS)?;
    assert!(po_world.day_sync().is_transitioning());
    let po_ack = po_world.handle_client_envelope(
        SessionId(1),
        &p1.build_ready_sync(&ReadySync::client_signal(
            READY_CHECK_PASS_OUT,
            ReadySyncKind::PassOut,
        ))?,
    )?;
    assert!(!po_world.day_sync().is_transitioning());
    assert_eq!(po_world.clock().date().day_of_month, 2);
    assert!(po_ack.events.iter().any(|e| matches!(
        e,
        WorldEvent::DayTransitionCompleted {
            completion: DayTransitionCompletion::AllAcknowledged,
            ..
        }
    )));
    Ok(())
}

#[derive(Debug, Clone)]
enum DaySyncOp {
    Join { sid: u64 },
    Disconnect { sid: u64 },
    SleepReady { sid: u64 },
    SleepCancel { sid: u64 },
    Ack { sid: u64, stale: bool },
    Tick { dt_ms: u64 },
    ManualBegin,
}

fn day_sync_op_strategy() -> impl Strategy<Value = DaySyncOp> {
    prop_oneof![
        3 => (1_u64..=8).prop_map(|sid| DaySyncOp::Join { sid }),
        2 => (1_u64..=8).prop_map(|sid| DaySyncOp::Disconnect { sid }),
        4 => (1_u64..=8).prop_map(|sid| DaySyncOp::SleepReady { sid }),
        2 => (1_u64..=8).prop_map(|sid| DaySyncOp::SleepCancel { sid }),
        4 => (1_u64..=8, any::<bool>()).prop_map(|(sid, stale)| DaySyncOp::Ack { sid, stale }),
        3 => (100_u64..=8_000).prop_map(|dt_ms| DaySyncOp::Tick { dt_ms }),
        2 => (60_000_u64..=300_000).prop_map(|dt_ms| DaySyncOp::Tick { dt_ms }),
        1 => Just(DaySyncOp::ManualBegin),
    ]
}

#[test]
fn auto_pause_disabled_reaches_2600_with_zero_players_and_subsequent_join() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let cfg = WorldConfig::default().with_clock(
        WorldClockConfig::default()
            .with_auto_pause(false)
            .with_initial_time_of_day(2550)?,
    );
    let mut world = World::new(cfg, schema)?;
    assert_eq!(world.online_player_count(), 0);

    // Reaching 02:00 with 0 players emits PassOutTimeReached and parks cleanly (no runaway
    // multi-year rollover while empty, and next_deadline_ms() == None to avoid 0ms spin loops).
    let out = world.tick(DEFAULT_TEN_MINUTE_TICK_MS)?;
    assert_eq!(world.clock().time_of_day(), PASS_OUT_TIME);
    assert!(!world.day_sync().is_transitioning());
    assert_eq!(world.next_deadline_ms(), None);
    assert!(
        out.events
            .iter()
            .any(|e| matches!(e, WorldEvent::PassOutTimeReached { .. }))
    );

    // Once the first player joins at 02:00, next_deadline_ms() becomes immediate (`now_ms`),
    // tick(0) starts the PassOutTimeReached barrier, and after ACK Day 2 ticks normally.
    let (p1, _) = join_client(&mut world, SessionId(1), 981, "EarlyBird", false)?;
    assert_eq!(world.next_deadline_ms(), Some(world.now_ms()));
    let begin = world.tick(0)?;
    assert!(world.day_sync().is_transitioning());
    assert!(begin.events.iter().any(|e| matches!(
        e,
        WorldEvent::DayTransitionStarted {
            trigger: DayTransitionTrigger::PassOutTimeReached,
            ..
        }
    )));
    let ack_out = world.handle_client_envelope(SessionId(1), &p1.build_new_day_ack(1)?)?;
    assert!(!world.day_sync().is_transitioning());
    assert_eq!(world.clock().date().day_of_month, 2);
    assert_eq!(world.clock().time_of_day(), START_OF_DAY_TIME);
    assert!(ack_out.events.iter().any(|e| matches!(
        e,
        WorldEvent::DayTransitionCompleted {
            trigger: DayTransitionTrigger::PassOutTimeReached,
            ..
        }
    )));

    let _ = world.tick(DEFAULT_TEN_MINUTE_TICK_MS)?;
    assert_eq!(world.clock().time_of_day(), 610);
    Ok(())
}

fn assert_day_sync_invariants(world: &World) -> Result<(), TestCaseError> {
    prop_assert_eq!(
        world.aoi().tracked_session_count(),
        world.online_player_count()
    );
    let ds = world.day_sync();
    for &sid in ds.sleeping_sessions() {
        prop_assert!(world.player_by_session(sid).is_some());
    }
    if ds.is_transitioning() {
        prop_assert!(ds.sleeping_sessions().is_empty());
        let deadline = ds.deadline_ms();
        prop_assert!(deadline.is_some());
        if let Some(dl) = deadline {
            prop_assert!(world.next_deadline_ms().is_some_and(|next| next <= dl));
        }
        if let (Some(pending), Some(acked), Some(joined)) = (
            ds.pending_acks(),
            ds.acknowledged_sessions(),
            ds.joined_during_transition(),
        ) {
            for &sid in pending.iter().chain(acked.iter()).chain(joined.iter()) {
                prop_assert!(world.player_by_session(sid).is_some());
            }
            prop_assert!(pending.is_disjoint(acked));
            prop_assert!(pending.is_disjoint(joined));
            prop_assert!(acked.is_disjoint(joined));
        }
    } else {
        prop_assert!(ds.deadline_ms().is_none());
        prop_assert!(ds.pending_acks().is_none());
    }
    Ok(())
}

proptest! {
    #[test]
    fn prop_day_sync_state_invariants_and_afk_deadlock_freedom(
        threshold in 1_u8..=100,
        disconnect_afk in any::<bool>(),
        reject_joins in any::<bool>(),
        start_time in prop_oneof![Just(600_i32), Just(2300_i32), Just(2500_i32)],
        ops in prop::collection::vec(day_sync_op_strategy(), 1..80),
    ) {
        let timeout_ms = 3_000_u64;
        let ds_cfg = DaySyncConfig::default()
            .with_sleep_threshold_percent(threshold)
            .map_err(|e| TestCaseError::fail(e.to_string()))?
            .with_barrier_timeout_ms(timeout_ms)
            .map_err(|e| TestCaseError::fail(e.to_string()))?
            .with_afk_action(if disconnect_afk {
                AfkBarrierAction::SkipAndDisconnect
            } else {
                AfkBarrierAction::SkipAndContinue
            })
            .with_join_policy(if reject_joins {
                DayTransitionJoinPolicy::RejectInLobby
            } else {
                DayTransitionJoinPolicy::AcceptNonBlocking
            });
        let clock_cfg = WorldClockConfig::default()
            .with_initial_time_of_day(start_time)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let cfg = WorldConfig::default()
            .with_clock(clock_cfg)
            .with_day_sync(ds_cfg);
        let mut world = World::new(cfg, ProtocolSchema::synthetic_offline_1_6_15())
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut clients = ClientMap::new();

        for op in ops {
            match op {
                DaySyncOp::Join { sid } => {
                    let s = SessionId(sid);
                    if world.player_by_session(s).is_none()
                        && let Ok((cli, _)) = join_client(&mut world, s, 1_000 + sid as i64, "Bot", false)
                    {
                        clients.insert(s, cli);
                    }
                }
                DaySyncOp::Disconnect { sid } => {
                    let s = SessionId(sid);
                    let _ = world.on_session_disconnected(s);
                    clients.remove(&s);
                }
                DaySyncOp::SleepReady { sid } => {
                    let s = SessionId(sid);
                    if let Some(cli) = clients.get(&s)
                        && let Ok(env) = cli.build_sleep_ready()
                    {
                        let _ = world.handle_client_envelope(s, &env);
                    }
                }
                DaySyncOp::SleepCancel { sid } => {
                    let s = SessionId(sid);
                    if let Some(cli) = clients.get(&s)
                        && let Ok(env) = cli.build_sleep_cancel()
                    {
                        let _ = world.handle_client_envelope(s, &env);
                    }
                }
                DaySyncOp::Ack { sid, stale } => {
                    let s = SessionId(sid);
                    let epoch = if stale {
                        world.day_sync().current_epoch().saturating_add(7)
                    } else {
                        world.day_sync().current_epoch()
                    };
                    if let Some(cli) = clients.get(&s)
                        && let Ok(env) = cli.build_new_day_ack(epoch)
                    {
                        let _ = world.handle_client_envelope(s, &env);
                    }
                }
                DaySyncOp::Tick { dt_ms } => {
                    let out = world.tick(dt_ms).map_err(|e| TestCaseError::fail(e.to_string()))?;
                    for action in &out.actions {
                        if let WorldAction::DisconnectSession { session_id, .. } = action {
                            clients.remove(session_id);
                        }
                    }
                }
                DaySyncOp::ManualBegin => {
                    let _ = world.begin_day_transition(None);
                }
            }
            assert_day_sync_invariants(&world)?;
        }

        // Formal AFK deadlock-freedom check: if transitioning, ticking `timeout_ms` MUST complete.
        if world.day_sync().is_transitioning() {
            let _ = world.tick(timeout_ms).map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert!(!world.day_sync().is_transitioning());
            assert_day_sync_invariants(&world)?;
        }
    }
}
