//! Deterministic integration and property-based tests for `M3.2` (`FR-04.4`):
//! - Bidirectional AOI location router (`O(k)` routing, zero cross-location leakage across
//!   `100` players in `20` locations).
//! - Strict routing of `LocationDelta (6)`, `LocationMessage (7)` (`Scoped` + `Raw`), and
//!   `WarpFarmer (5)` with lazy `LocationIntroduction (3)` delivery.
//! - Interior location instancing (`FarmHouse#inst_1` vs `FarmHouse#inst_2`) with independent
//!   authoritative state, auto-cleanup, ABA generation tracking, and security guards.

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use proptest::prelude::*;
use sdv_protocol::envelope::MessageType;
use sdv_protocol::mock_client::{MockClient, MockClientConfig, MockClientState};
use sdv_protocol::netcode::{
    NetFieldValue, NetFieldsDelta, NetFieldsDeltaCodec, NetRootDocument,
    ProvisionalV16NetFieldsDeltaCodec, XmlElement,
};
use sdv_protocol::packets::{
    FacingDirection, LocationDeltaPacketCodec, LocationMessage, LocationMessageCodec,
    LocationMessagePayload, ProvisionalV16LocationDeltaCodec, ProvisionalV16LocationMessageCodec,
    ProvisionalV16WarpFarmerCodec, WarpFarmerCodec,
};
use sdv_protocol::schema::{ProtocolSchema, SchemaLimits, synthetic_offline_document_1_6_15};
use valleyd_world::{
    AoiRouter, DeltaValidationConfig, FarmerId, GAME_LOCATION_TYPE, InstanceDestroyReason,
    InteriorInstanceSpec, LocationDefinition, LocationId, LocationPacketRejectReason, SessionId,
    SlotConfig, WarpRejectReason, World, WorldConfig, WorldError, WorldEvent, WorldStepOutput,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type ClientMap = BTreeMap<SessionId, MockClient>;
type TwoInstancesFixture = (LocationId, LocationId, ClientMap);

fn loc_id(name: &str) -> Result<LocationId, WorldError> {
    LocationId::new(name)
}

fn join_client(
    world: &mut World,
    session_id: SessionId,
    farmer_id: i64,
    name: &str,
) -> Result<MockClient, Box<dyn std::error::Error>> {
    let mut client = MockClient::new(MockClientConfig::vanilla(farmer_id, name));
    let disc = world.build_discovery_response()?;
    client.handle_discovery_response(&disc)?;
    client.on_transport_connected(world.now_ms())?;

    let conn = world.on_session_connected(session_id)?;
    for env in conn.envelopes_for(session_id) {
        let replies = client.handle_server_envelope(env)?;
        for reply in &replies {
            let join_out = world.handle_client_envelope(session_id, reply)?;
            for s_env in join_out.envelopes_for(session_id) {
                let _ = client.handle_server_envelope(s_env)?;
            }
        }
    }
    if !client.is_in_world() {
        return Err(format!("client {session_id} failed to enter world").into());
    }
    Ok(client)
}

fn encode_game_location_objects_delta(
    schema: &ProtocolSchema,
    tag: &[u8],
) -> Result<Bytes, Box<dyn std::error::Error>> {
    let mut delta = NetFieldsDelta::new(GAME_LOCATION_TYPE);
    delta.set_field(
        schema,
        "objects",
        NetFieldValue::Opaque(Bytes::copy_from_slice(tag)),
    )?;
    let bytes = ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(schema, &delta)?;
    Ok(bytes)
}

fn deliver_output_to_clients(
    out: &WorldStepOutput,
    clients: &mut BTreeMap<SessionId, MockClient>,
) -> Result<BTreeMap<SessionId, usize>, Box<dyn std::error::Error>> {
    let mut counts = BTreeMap::new();
    for (&sid, client) in clients.iter_mut() {
        let envs = out.envelopes_for(sid);
        if !envs.is_empty() {
            counts.insert(sid, envs.len());
            for env in envs {
                let _ = client.handle_server_envelope(env)?;
            }
        }
    }
    Ok(counts)
}

fn client_current_location(client: &MockClient) -> Option<&str> {
    match client.state() {
        MockClientState::InWorld {
            current_location, ..
        } => Some(current_location.as_str()),
        _ => None,
    }
}

fn client_locations_received(client: &MockClient) -> Option<&[String]> {
    match client.state() {
        MockClientState::InWorld {
            locations_received, ..
        } => Some(locations_received.as_slice()),
        _ => None,
    }
}

fn base_farm_world(schema: ProtocolSchema) -> Result<World, WorldError> {
    let cfg = WorldConfig::default()
        .with_spawn_location(loc_id("Farm")?)
        .with_initial_locations(vec![
            LocationDefinition::outdoors(loc_id("Farm")?),
            LocationDefinition::outdoors(loc_id("Town")?),
            LocationDefinition::outdoors(loc_id("Mountain")?),
            LocationDefinition::indoors(loc_id("FarmHouse")?),
        ]);
    World::new(cfg, schema)
}

#[test]
fn aoi_100_players_across_20_locations_linear_ok_and_zero_leakage() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut initial_locations = Vec::with_capacity(20);
    for idx in 0..20 {
        initial_locations.push(LocationDefinition::outdoors(loc_id(&format!(
            "Loc_{idx:02}"
        ))?));
    }

    let cfg = WorldConfig::default()
        .with_slots(SlotConfig::default().with_max_players(120)?)
        .with_spawn_location(loc_id("Loc_00")?)
        .with_initial_locations(initial_locations);
    let mut world = World::new(cfg, schema.clone())?;

    let mut clients: BTreeMap<SessionId, MockClient> = BTreeMap::new();
    let mut location_of_farmer: BTreeMap<i64, String> = BTreeMap::new();

    for i in 0..100_u64 {
        let sid = SessionId(i + 1);
        let fid = i64::try_from(i + 1_000)?;
        clients.insert(
            sid,
            join_client(&mut world, sid, fid, &format!("Bot_{i:03}"))?,
        );

        let loc_name = format!("Loc_{:02}", i / 5);
        location_of_farmer.insert(fid, loc_name.clone());
        if i >= 5 {
            let warp_env = clients.get(&sid).ok_or("missing client")?.build_warp(
                &loc_name,
                5,
                5,
                FacingDirection::Down,
                false,
            )?;
            let warp_out = world.handle_client_envelope(sid, &warp_env)?;
            let _ = deliver_output_to_clients(&warp_out, &mut clients)?;
        }
    }

    assert_eq!(world.online_player_count(), 100);
    assert_eq!(world.aoi().occupied_location_count(), 20);

    let deliveries_before = world.aoi_metrics().recipient_deliveries;
    let delta_codec = ProvisionalV16LocationDeltaCodec::new();
    let msg_codec = ProvisionalV16LocationMessageCodec::new();

    for i in 0..100_u64 {
        let sid = SessionId(i + 1);
        let expected_loc = format!("Loc_{:02}", i / 5);
        let raw_delta = encode_game_location_objects_delta(&schema, format!("obj_{i}").as_bytes())?;
        let env = clients
            .get(&sid)
            .ok_or("missing client")?
            .build_location_delta(&expected_loc, false, raw_delta)?;
        let out = world.handle_client_envelope(sid, &env)?;

        // Exactly k - 1 = 4 peers in the same location receive the delta; sender and 95 other
        // players receive ZERO packets.
        let delivered = deliver_output_to_clients(&out, &mut clients)?;
        assert_eq!(delivered.len(), 4);
        assert!(!delivered.contains_key(&sid));
        for (&recipient_sid, &count) in &delivered {
            assert_eq!(count, 1);
            let recipient_loc = world
                .player_by_session(recipient_sid)
                .ok_or("missing recipient")?
                .location
                .as_str();
            assert_eq!(recipient_loc, expected_loc);
            let received_env = out.envelopes_for(recipient_sid)[0];
            assert_eq!(
                delta_codec.decode_envelope(received_env)?.location_name,
                expected_loc
            );
            assert_eq!(
                location_of_farmer
                    .get(&received_env.source_farmer_id)
                    .map(String::as_str),
                Some(expected_loc.as_str())
            );
        }

        let msg_env = clients
            .get(&sid)
            .ok_or("missing client")?
            .build_location_message(&expected_loc, false, Bytes::from(format!("act_{i}")))?;
        let msg_out = world.handle_client_envelope(sid, &msg_env)?;
        let msg_delivered = deliver_output_to_clients(&msg_out, &mut clients)?;
        assert_eq!(msg_delivered.len(), 4);
        assert!(!msg_delivered.contains_key(&sid));
        for &recipient_sid in msg_delivered.keys() {
            let received_env = msg_out.envelopes_for(recipient_sid)[0];
            assert_eq!(
                msg_codec.decode_envelope(received_env)?.location_name(),
                Some(expected_loc.as_str())
            );
        }
    }

    // 100 deltas + 100 messages across buckets of k = 5 => 200 * 4 = 800 deliveries (vs 19_800 O(N²)).
    assert_eq!(
        world.aoi_metrics().recipient_deliveries - deliveries_before,
        800
    );
    assert_eq!(world.aoi_metrics().location_deltas_routed, 100);
    assert_eq!(world.aoi_metrics().location_messages_routed, 100);
    Ok(())
}

#[test]
fn aoi_asymmetric_buckets_and_raw_location_message_isolation() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let cfg = WorldConfig::default()
        .with_spawn_location(loc_id("Solo")?)
        .with_initial_locations(vec![
            LocationDefinition::outdoors(loc_id("Solo")?),
            LocationDefinition::outdoors(loc_id("Pair")?),
            LocationDefinition::outdoors(loc_id("Crowd")?),
        ]);
    let mut world = World::new(cfg, schema.clone())?;
    let mut clients = BTreeMap::new();

    let mut next_id = 1_u64;
    for (target, count) in [("Solo", 1_usize), ("Pair", 2), ("Crowd", 10)] {
        for _ in 0..count {
            let sid = SessionId(next_id);
            let fid = i64::try_from(next_id + 100)?;
            next_id += 1;
            clients.insert(sid, join_client(&mut world, sid, fid, &format!("P_{fid}"))?);
            if target != "Solo" {
                let warp = world.warp_player(sid, loc_id(target)?, 3, 4, FacingDirection::Up)?;
                let _ = deliver_output_to_clients(&warp, &mut clients)?;
            }
        }
    }

    // Solo player emits LocationDelta: state updates, 0 outbound broadcasts.
    let solo_delta = encode_game_location_objects_delta(&schema, b"solo_obj")?;
    let solo_env = clients
        .get(&SessionId(1))
        .ok_or("missing solo")?
        .build_location_delta("Solo", false, solo_delta)?;
    let solo_out = world.handle_client_envelope(SessionId(1), &solo_env)?;
    assert!(solo_out.actions.is_empty());
    assert_eq!(
        world
            .location_state(&loc_id("Solo")?)
            .map(valleyd_world::LocationState::revision),
        Some(1)
    );

    // Pair player sends Raw LocationMessage (PENDING_CAPTURE fallback): routed ONLY to the 1 peer.
    let raw_bytes = Bytes::from_static(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01]);
    let raw_env = clients
        .get(&SessionId(2))
        .ok_or("missing pair")?
        .build_raw_location_message(raw_bytes.clone())?;
    let raw_out = world.handle_client_envelope(SessionId(2), &raw_env)?;
    let delivered = deliver_output_to_clients(&raw_out, &mut clients)?;
    assert_eq!(
        delivered.keys().copied().collect::<Vec<_>>(),
        vec![SessionId(3)]
    );
    let decoded_raw = ProvisionalV16LocationMessageCodec::new()
        .decode_envelope(raw_out.envelopes_for(SessionId(3))[0])?;
    assert_eq!(decoded_raw.payload, LocationMessagePayload::Raw(raw_bytes));
    assert_eq!(world.aoi_metrics().raw_location_messages_routed, 1);

    // Crowd player emits LocationDelta: routed to exactly 9 peers in Crowd.
    let crowd_delta = encode_game_location_objects_delta(&schema, b"crowd_obj")?;
    let crowd_env = clients
        .get(&SessionId(4))
        .ok_or("missing crowd")?
        .build_location_delta("Crowd", false, crowd_delta)?;
    let crowd_out = world.handle_client_envelope(SessionId(4), &crowd_env)?;
    let crowd_delivered = deliver_output_to_clients(&crowd_out, &mut clients)?;
    assert_eq!(crowd_delivered.len(), 9);
    for excluded in [SessionId(1), SessionId(2), SessionId(3), SessionId(4)] {
        assert!(!crowd_delivered.contains_key(&excluded));
    }
    Ok(())
}

#[test]
fn warp_routing_same_location_and_cross_location_aoi_isolation() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let cfg = WorldConfig::default()
        .with_spawn_location(loc_id("Farm")?)
        .with_initial_locations(vec![
            LocationDefinition::outdoors(loc_id("Farm")?),
            LocationDefinition::outdoors(loc_id("Town")?),
            LocationDefinition::outdoors(loc_id("Mountain")?),
            LocationDefinition::indoors(loc_id("FarmHouse")?),
        ])
        .with_validation(
            DeltaValidationConfig::default()
                .with_allow_client_same_location_warp(true)
                .with_min_client_warp_interval_ms(0)?,
        );
    let mut world = World::new(cfg, schema)?;
    let mut clients = BTreeMap::new();
    for (sid, fid, name) in [
        (SessionId(1), 201_i64, "P1"),
        (SessionId(2), 202, "P2"),
        (SessionId(3), 203, "P3"),
        (SessionId(4), 204, "P4"),
    ] {
        clients.insert(sid, join_client(&mut world, sid, fid, name)?);
    }

    // Place P3 in Town, P4 in Mountain; P1 & P2 stay in Farm.
    let out3 = world.warp_player(SessionId(3), loc_id("Town")?, 1, 1, FacingDirection::Down)?;
    let _ = deliver_output_to_clients(&out3, &mut clients)?;
    let out4 = world.warp_player(
        SessionId(4),
        loc_id("Mountain")?,
        1,
        1,
        FacingDirection::Down,
    )?;
    let _ = deliver_output_to_clients(&out4, &mut clients)?;

    // Same-location warp (P1 Farm -> Farm): P1 and P2 receive it; P3 (Town) & P4 (Mountain) get 0.
    let local_warp = clients.get(&SessionId(1)).ok_or("missing P1")?.build_warp(
        "Farm",
        15,
        22,
        FacingDirection::Right,
        false,
    )?;
    let local_out = world.handle_client_envelope(SessionId(1), &local_warp)?;
    let local_del = deliver_output_to_clients(&local_out, &mut clients)?;
    assert_eq!(
        local_del.keys().copied().collect::<Vec<_>>(),
        vec![SessionId(1), SessionId(2)]
    );
    assert_eq!(
        world
            .player_by_session(SessionId(1))
            .map(|p| (p.tile_x, p.tile_y)),
        Some((15, 22))
    );

    // Cross-location warp (P1 Farm -> Town): P1 (self), P2 (Farm departure), P3 (Town arrival)
    // receive it; P4 (Mountain) receives ZERO packets; peers' own MockClient locations stay intact.
    let cross_warp = clients.get(&SessionId(1)).ok_or("missing P1")?.build_warp(
        "Town",
        9,
        10,
        FacingDirection::Up,
        false,
    )?;
    let cross_out = world.handle_client_envelope(SessionId(1), &cross_warp)?;
    let cross_del = deliver_output_to_clients(&cross_out, &mut clients)?;
    assert_eq!(
        cross_del.keys().copied().collect::<Vec<_>>(),
        vec![SessionId(1), SessionId(2), SessionId(3)]
    );
    assert!(!cross_del.contains_key(&SessionId(4)));
    assert_eq!(
        client_current_location(clients.get(&SessionId(1)).ok_or("P1")?),
        Some("Town")
    );
    assert_eq!(
        client_current_location(clients.get(&SessionId(2)).ok_or("P2")?),
        Some("Farm")
    );
    assert_eq!(
        client_current_location(clients.get(&SessionId(3)).ok_or("P3")?),
        Some("Town")
    );
    assert_eq!(
        client_current_location(clients.get(&SessionId(4)).ok_or("P4")?),
        Some("Mountain")
    );
    Ok(())
}

fn setup_two_farmhouse_instances(
    world: &mut World,
) -> Result<TwoInstancesFixture, Box<dyn std::error::Error>> {
    let (inst_1, create_1) = world.create_interior_instance(
        InteriorInstanceSpec::new(loc_id("FarmHouse")?).with_owner(FarmerId(101)),
    )?;
    let (inst_2, create_2) = world.create_interior_instance(
        InteriorInstanceSpec::new(loc_id("FarmHouse")?).with_owner(FarmerId(103)),
    )?;
    assert_eq!(inst_1.as_str(), "FarmHouse#inst_1");
    assert_eq!(inst_2.as_str(), "FarmHouse#inst_2");
    assert_eq!(
        world.interior_instances_of(&loc_id("FarmHouse")?),
        vec![inst_1.clone(), inst_2.clone()]
    );
    assert!(matches!(
        create_1.events.as_slice(),
        [WorldEvent::InteriorInstanceCreated { location_id, template_id, .. }]
            if location_id == &inst_1 && template_id.as_str() == "FarmHouse"
    ));
    assert!(matches!(
        create_2.events.as_slice(),
        [WorldEvent::InteriorInstanceCreated { location_id, .. }] if location_id == &inst_2
    ));

    let mut clients = BTreeMap::new();
    for (sid, fid, name) in [
        (SessionId(1), 101_i64, "Alice"),
        (SessionId(2), 102, "Bob"),
        (SessionId(3), 103, "Carol"),
        (SessionId(4), 104, "Dave"),
    ] {
        clients.insert(sid, join_client(world, sid, fid, name)?);
        let received =
            client_locations_received(clients.get(&sid).ok_or("missing")?).ok_or("not in world")?;
        assert!(!received.contains(&inst_1.as_str().to_owned()));
        assert!(!received.contains(&inst_2.as_str().to_owned()));
    }

    for (sid, target) in [
        (SessionId(1), &inst_1),
        (SessionId(2), &inst_1),
        (SessionId(3), &inst_2),
        (SessionId(4), &inst_2),
    ] {
        let out = world.warp_player(sid, target.clone(), 4, 8, FacingDirection::Up)?;
        let self_envs = out.envelopes_for(sid);
        assert_eq!(self_envs.len(), 2);
        assert_eq!(self_envs[0].message_type, MessageType::LocationIntroduction);
        assert_eq!(self_envs[1].message_type, MessageType::WarpFarmer);
        let _ = deliver_output_to_clients(&out, &mut clients)?;
        assert_eq!(
            client_current_location(clients.get(&sid).ok_or("missing")?),
            Some(target.as_str())
        );
    }

    Ok((inst_1, inst_2, clients))
}

#[test]
fn two_isolated_interior_instances_of_same_template() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = base_farm_world(schema.clone())?;
    let (inst_1, inst_2, mut clients) = setup_two_farmhouse_instances(&mut world)?;

    // P1 mutates inst_1 (delta + message) -> only P2 receives them.
    let d1 = encode_game_location_objects_delta(&schema, b"sofa_inst_1")?;
    let out_d1 = world.handle_client_envelope(
        SessionId(1),
        &clients
            .get(&SessionId(1))
            .ok_or("P1")?
            .build_location_delta(inst_1.as_str(), true, d1)?,
    )?;
    assert_eq!(
        deliver_output_to_clients(&out_d1, &mut clients)?
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![SessionId(2)]
    );
    let out_m1 = world.handle_client_envelope(
        SessionId(1),
        &clients
            .get(&SessionId(1))
            .ok_or("P1")?
            .build_location_message(inst_1.as_str(), true, Bytes::from_static(b"door_open"))?,
    )?;
    assert_eq!(
        deliver_output_to_clients(&out_m1, &mut clients)?
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![SessionId(2)]
    );

    // Cross-instance attack: P1 tries to mutate inst_2 -> rejected, zero side effects.
    let d_tamper = encode_game_location_objects_delta(&schema, b"evil")?;
    let out_tamper = world.handle_client_envelope(
        SessionId(1),
        &clients
            .get(&SessionId(1))
            .ok_or("P1")?
            .build_location_delta(inst_2.as_str(), true, d_tamper)?,
    )?;
    assert!(out_tamper.actions.is_empty());
    assert!(matches!(
        out_tamper.events.as_slice(),
        [WorldEvent::LocationPacketRejected {
            reason: LocationPacketRejectReason::CrossLocationTarget,
            ..
        }]
    ));

    // P3 mutates inst_2 independently -> only P4 receives it; states remain completely isolated.
    let d2 = encode_game_location_objects_delta(&schema, b"bed_inst_2")?;
    let out_d2 = world.handle_client_envelope(
        SessionId(3),
        &clients
            .get(&SessionId(3))
            .ok_or("P3")?
            .build_location_delta(inst_2.as_str(), true, d2)?,
    )?;
    assert_eq!(
        deliver_output_to_clients(&out_d2, &mut clients)?
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![SessionId(4)]
    );

    let s1 = world.location_state(&inst_1).ok_or("missing inst_1")?;
    let s2 = world.location_state(&inst_2).ok_or("missing inst_2")?;
    assert_eq!((s1.revision(), s1.message_count()), (1, 1));
    assert_eq!((s2.revision(), s2.message_count()), (1, 0));
    assert_eq!(
        s1.field_value(2),
        Some(&NetFieldValue::Opaque(Bytes::from_static(b"sofa_inst_1")))
    );
    assert_eq!(
        s2.field_value(2),
        Some(&NetFieldValue::Opaque(Bytes::from_static(b"bed_inst_2")))
    );
    Ok(())
}

#[test]
fn interior_instance_auto_cleanup_collision_skip_and_aba_generation() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = base_farm_world(schema)?;

    // Register custom template snapshot to confirm deep cloning and custom-ID collision skipping.
    let cabin_template = NetRootDocument::new(
        XmlElement::new("GameLocation")
            .with_text_child("name", "Cabin")
            .with_text_child("isOutdoors", "false")
            .with_text_child("preset", "log_cabin_v1"),
    );
    world.register_location_with_snapshot(
        LocationDefinition::indoors(loc_id("Cabin")?),
        cabin_template,
    )?;

    // Pre-claim "FarmHouse#inst_1" explicitly; auto-allocator must skip collision cleanly -> #inst_2.
    let (custom_1, _) = world.create_interior_instance(
        InteriorInstanceSpec::new(loc_id("FarmHouse")?)
            .with_custom_id(loc_id("FarmHouse#inst_1")?)
            .with_auto_cleanup_when_empty(true),
    )?;
    let (auto_2, _) = world.create_interior_instance(
        InteriorInstanceSpec::new(loc_id("FarmHouse")?).with_auto_cleanup_when_empty(true),
    )?;
    assert_eq!(custom_1.as_str(), "FarmHouse#inst_1");
    assert_eq!(auto_2.as_str(), "FarmHouse#inst_2");

    let mut clients = BTreeMap::new();
    clients.insert(
        SessionId(1),
        join_client(&mut world, SessionId(1), 101, "P1")?,
    );
    clients.insert(
        SessionId(2),
        join_client(&mut world, SessionId(2), 102, "P2")?,
    );

    let known_before_enter = world.known_location_count(SessionId(1));
    // Move P1 and P2 into custom_1; occupied instance cannot be explicitly destroyed.
    let _ = world.warp_player(SessionId(1), custom_1.clone(), 1, 1, FacingDirection::Up)?;
    let _ = world.warp_player(SessionId(2), custom_1.clone(), 2, 1, FacingDirection::Up)?;
    assert_eq!(
        world.known_location_count(SessionId(1)),
        known_before_enter + 1
    );
    assert!(matches!(
        world.destroy_interior_instance(&custom_1),
        Err(WorldError::LocationOccupied { occupants: 2, .. })
    ));
    // auto_2 was never entered and remains alive while other players warp elsewhere.
    assert!(world.location_state(&auto_2).is_some());

    // P1 leaves (2 -> 1: still alive), P2 disconnects (1 -> 0: auto-cleaned + forgotten for P1!).
    let _ = world.warp_player(SessionId(1), loc_id("Farm")?, 2, 2, FacingDirection::Down)?;
    assert!(world.location_state(&custom_1).is_some());
    let disc = world.on_session_disconnected(SessionId(2));
    assert!(world.location_state(&custom_1).is_none());
    assert_eq!(world.known_location_count(SessionId(1)), known_before_enter);
    assert_eq!(world.known_location_count(SessionId(2)), 0);
    assert!(disc.events.iter().any(|ev| matches!(
        ev,
        WorldEvent::InteriorInstanceDestroyed {
            location_id,
            reason: InstanceDestroyReason::AutoCleanupEmpty,
            ..
        } if location_id == &custom_1
    )));

    // ABA generation test on custom "Cabin#vip": same generation skips LocationIntroduction,
    // recreated generation forces a fresh LocationIntroduction.
    let vip = loc_id("Cabin#vip")?;
    let (_, _) = world.create_interior_instance(
        InteriorInstanceSpec::new(loc_id("Cabin")?).with_custom_id(vip.clone()),
    )?;
    let gen_1 = world.location_state(&vip).ok_or("vip1")?.generation();
    let enter_1 = world.warp_player(SessionId(1), vip.clone(), 1, 1, FacingDirection::Up)?;
    assert_eq!(enter_1.envelopes_for(SessionId(1)).len(), 2);
    let _ = world.warp_player(SessionId(1), loc_id("Farm")?, 1, 1, FacingDirection::Down)?;
    let enter_same = world.warp_player(SessionId(1), vip.clone(), 1, 1, FacingDirection::Up)?;
    assert_eq!(enter_same.envelopes_for(SessionId(1)).len(), 1);
    let _ = world.warp_player(SessionId(1), loc_id("Farm")?, 1, 1, FacingDirection::Down)?;

    let destroy_out = world.destroy_interior_instance(&vip)?;
    assert_eq!(world.known_location_count(SessionId(1)), known_before_enter);
    assert!(matches!(
        destroy_out.events.as_slice(),
        [WorldEvent::InteriorInstanceDestroyed {
            reason: InstanceDestroyReason::Explicit,
            ..
        }]
    ));
    let (_, _) = world.create_interior_instance(
        InteriorInstanceSpec::new(loc_id("Cabin")?).with_custom_id(vip.clone()),
    )?;
    assert!(world.location_state(&vip).ok_or("vip2")?.generation() > gen_1);
    let enter_2 = world.warp_player(SessionId(1), vip, 1, 1, FacingDirection::Up)?;
    assert_eq!(enter_2.envelopes_for(SessionId(1)).len(), 2);
    assert_eq!(
        enter_2.envelopes_for(SessionId(1))[0].message_type,
        MessageType::LocationIntroduction
    );
    Ok(())
}

#[test]
fn config_and_schema_guards_for_locations_and_server_broadcasts() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    assert!(
        WorldConfig::default()
            .with_max_interior_instances(0)
            .is_err()
    );
    let dup_cfg = WorldConfig::default().with_initial_locations(vec![
        LocationDefinition::outdoors(loc_id("Farm")?),
        LocationDefinition::outdoors(loc_id("Farm")?),
    ]);
    assert!(matches!(
        World::new(dup_cfg, schema.clone()),
        Err(WorldError::InvalidConfig {
            field: "initial_locations",
            ..
        })
    ));

    let mut bad_doc = synthetic_offline_document_1_6_15();
    bad_doc
        .net_fields
        .retain(|t| t.type_name != GAME_LOCATION_TYPE);
    let bad_schema = ProtocolSchema::from_document(bad_doc, SchemaLimits::default())?;
    assert!(matches!(
        World::new(WorldConfig::default(), bad_schema),
        Err(WorldError::SchemaMismatch(_))
    ));

    let mut world = base_farm_world(schema.clone())?;
    let _ = join_client(&mut world, SessionId(1), 501, "P1")?;
    let _ = join_client(&mut world, SessionId(2), 502, "P2")?;
    let _ = world.warp_player(SessionId(2), loc_id("Town")?, 2, 2, FacingDirection::Down)?;

    let mut srv_delta = NetFieldsDelta::new(GAME_LOCATION_TYPE);
    srv_delta.set_field(
        &schema,
        "objects",
        NetFieldValue::Opaque(Bytes::from_static(b"s")),
    )?;
    let srv_out = world.broadcast_location_delta(&loc_id("Town")?, &srv_delta)?;
    assert_eq!(srv_out.envelopes_for(SessionId(2)).len(), 1);
    assert!(srv_out.envelopes_for(SessionId(1)).is_empty());

    // Wrong schema type in broadcast_location_delta must fail before encoding or mutating state.
    let mut wrong_type_delta = NetFieldsDelta::new(valleyd_world::NET_WORLD_STATE_TYPE);
    wrong_type_delta.set_field(&schema, "timeOfDay", NetFieldValue::Int32(700))?;
    let rev_before = world
        .location_state(&loc_id("Town")?)
        .ok_or("Town")?
        .revision();
    assert!(matches!(
        world.broadcast_location_delta(&loc_id("Town")?, &wrong_type_delta),
        Err(WorldError::SchemaMismatch(_))
    ));
    assert_eq!(
        world
            .location_state(&loc_id("Town")?)
            .ok_or("Town")?
            .revision(),
        rev_before
    );

    assert!(matches!(
        world.broadcast_location_message(
            &loc_id("Farm")?,
            &LocationMessage::scoped("Town", false, Bytes::from_static(b"bad")),
        ),
        Err(WorldError::InvalidLocationId(_))
    ));
    let srv_msg = world.broadcast_location_message(
        &loc_id("Farm")?,
        &LocationMessage::scoped("Farm", false, Bytes::from_static(b"bell")),
    )?;
    assert_eq!(srv_msg.envelopes_for(SessionId(1)).len(), 1);
    assert!(srv_msg.envelopes_for(SessionId(2)).is_empty());
    Ok(())
}

#[test]
fn server_api_guards_host_isolation_and_instance_limits() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let cfg = WorldConfig::default()
        .with_max_interior_instances(2)?
        .with_spawn_location(loc_id("Farm")?)
        .with_initial_locations(vec![
            LocationDefinition::outdoors(loc_id("Farm")?),
            LocationDefinition::outdoors(loc_id("Town")?),
            LocationDefinition::indoors(loc_id("FarmHouse")?),
        ]);
    let mut world = World::new(cfg, schema)?;
    let host_void = world.host().service_location().clone();
    let _ = join_client(&mut world, SessionId(1), 501, "P1")?;

    assert!(matches!(
        world.register_location(LocationDefinition::indoors(host_void.clone())),
        Err(WorldError::ReservedHostLocation(_))
    ));
    assert!(matches!(
        world.create_interior_instance(InteriorInstanceSpec::new(loc_id("Farm")?)),
        Err(WorldError::LocationNotInstantiable { .. })
    ));
    assert!(matches!(
        world.create_interior_instance(
            InteriorInstanceSpec::new(loc_id("FarmHouse")?).with_custom_id(host_void.clone())
        ),
        Err(WorldError::ReservedHostLocation(_))
    ));
    assert!(matches!(
        world.destroy_interior_instance(&loc_id("FarmHouse")?),
        Err(WorldError::CannotDestroyPersistentLocation(_))
    ));
    assert!(matches!(
        world.warp_player(SessionId(1), host_void, 0, 0, FacingDirection::Down),
        Err(WorldError::ReservedHostLocation(_))
    ));

    let (i1, _) =
        world.create_interior_instance(InteriorInstanceSpec::new(loc_id("FarmHouse")?))?;
    assert!(matches!(
        world.create_interior_instance(InteriorInstanceSpec::new(i1)),
        Err(WorldError::LocationNotInstantiable { .. })
    ));
    let _ = world.create_interior_instance(InteriorInstanceSpec::new(loc_id("FarmHouse")?))?;
    assert!(matches!(
        world.create_interior_instance(InteriorInstanceSpec::new(loc_id("FarmHouse")?)),
        Err(WorldError::InstanceLimitReached { active: 2, max: 2 })
    ));
    Ok(())
}

#[test]
fn client_security_guards_host_warp_spoofing_empty_and_malformed_deltas() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = base_farm_world(schema.clone())?;
    let host_void = world.host().service_location().clone();

    let p1 = join_client(&mut world, SessionId(1), 501, "P1")?;
    let _p2 = join_client(&mut world, SessionId(2), 502, "P2")?;

    // Warp to host service_location -> WarpRejected + unicast corrective warp only to P1.
    let bad_warp = p1.build_warp(host_void.as_str(), 1, 1, FacingDirection::Down, true)?;
    let out_bad = world.handle_client_envelope(SessionId(1), &bad_warp)?;
    assert!(matches!(
        out_bad.events.as_slice(),
        [WorldEvent::WarpRejected {
            reason: WarpRejectReason::ReservedHostLocation,
            ..
        }]
    ));
    assert!(out_bad.envelopes_for(SessionId(2)).is_empty());
    let fix = out_bad.envelopes_for(SessionId(1));
    assert_eq!(fix.len(), 1);
    assert_eq!(
        ProvisionalV16WarpFarmerCodec::new()
            .decode_envelope(fix[0])?
            .location_name,
        "Farm"
    );

    // Warp to unknown and empty location names -> WarpRejected without moving P1.
    let ghost_out = world.handle_client_envelope(
        SessionId(1),
        &p1.build_warp("NoSuchMap", 0, 0, FacingDirection::Down, false)?,
    )?;
    assert!(matches!(
        ghost_out.events.as_slice(),
        [WorldEvent::WarpRejected {
            reason: WarpRejectReason::UnknownLocation,
            ..
        }]
    ));
    let empty_name_out = world.handle_client_envelope(
        SessionId(1),
        &p1.build_warp("   ", 0, 0, FacingDirection::Down, false)?,
    )?;
    assert!(matches!(
        empty_name_out.events.as_slice(),
        [WorldEvent::WarpRejected {
            reason: WarpRejectReason::InvalidLocationName,
            ..
        }]
    ));

    // LocationDelta targeting host service_location & Scoped LocationMessage targeting Town -> rejected.
    let d_void = encode_game_location_objects_delta(&schema, b"probe")?;
    let out_void = world.handle_client_envelope(
        SessionId(1),
        &p1.build_location_delta(host_void.as_str(), true, d_void)?,
    )?;
    assert!(out_void.actions.is_empty());
    assert!(matches!(
        out_void.events.as_slice(),
        [WorldEvent::LocationPacketRejected {
            reason: LocationPacketRejectReason::ReservedHostLocation,
            ..
        }]
    ));
    let out_cross_msg = world.handle_client_envelope(
        SessionId(1),
        &p1.build_location_message("Town", false, Bytes::from_static(b"ping"))?,
    )?;
    assert!(out_cross_msg.actions.is_empty());
    assert!(matches!(
        out_cross_msg.events.as_slice(),
        [WorldEvent::LocationPacketRejected {
            reason: LocationPacketRejectReason::CrossLocationTarget,
            ..
        }]
    ));

    // Spoofed source_farmer_id -> hard error.
    let mut spoofed = p1.build_location_message("Farm", false, Bytes::from_static(b"x"))?;
    spoofed.source_farmer_id = 502;
    assert!(matches!(
        world.handle_client_envelope(SessionId(1), &spoofed),
        Err(WorldError::SpoofedFarmerId {
            session_id: SessionId(1),
            expected: FarmerId(501),
            actual: FarmerId(502),
        })
    ));

    // Empty NetFieldsDelta is a no-op; malformed NetFieldsDelta fails cleanly without mutation.
    let empty_delta = ProvisionalV16NetFieldsDeltaCodec::new()
        .encode_delta_to_bytes(&schema, &NetFieldsDelta::new(GAME_LOCATION_TYPE))?;
    let empty_out = world.handle_client_envelope(
        SessionId(1),
        &p1.build_location_delta("Farm", false, empty_delta)?,
    )?;
    assert!(empty_out.is_empty());
    assert_eq!(
        world
            .location_state(&loc_id("Farm")?)
            .map(valleyd_world::LocationState::revision),
        Some(0)
    );
    let malformed = p1.build_location_delta("Farm", false, Bytes::from_static(&[0xFF, 0xFF]))?;
    assert!(matches!(
        world.handle_client_envelope(SessionId(1), &malformed),
        Err(WorldError::Netcode(_))
    ));
    Ok(())
}

#[test]
fn spawn_location_first_and_post_join_persistent_location_lazy_intro() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let cfg = WorldConfig::default()
        .with_spawn_location(loc_id("Farm")?)
        .with_initial_locations(vec![
            LocationDefinition::outdoors(loc_id("Town")?),
            LocationDefinition::outdoors(loc_id("Farm")?),
        ]);
    let mut world = World::new(cfg, schema)?;

    let mut client = join_client(&mut world, SessionId(1), 701, "Alice")?;
    assert_eq!(client_current_location(&client), Some("Farm"));
    assert_eq!(
        world
            .player_by_session(SessionId(1))
            .map(|p| p.location.as_str()),
        Some("Farm")
    );

    // Register a brand new persistent location after join -> first warp lazily introduces it.
    let beach = loc_id("Beach")?;
    world.register_location(LocationDefinition::outdoors(beach.clone()))?;
    let mut clients = BTreeMap::from([(SessionId(1), client)]);
    let enter_1 = world.warp_player(SessionId(1), beach.clone(), 4, 8, FacingDirection::Down)?;
    let envs_1 = enter_1.envelopes_for(SessionId(1));
    assert_eq!(envs_1.len(), 2);
    assert_eq!(envs_1[0].message_type, MessageType::LocationIntroduction);
    assert_eq!(envs_1[1].message_type, MessageType::WarpFarmer);
    let _ = deliver_output_to_clients(&enter_1, &mut clients)?;
    client = clients.remove(&SessionId(1)).ok_or("client missing")?;
    assert_eq!(client_current_location(&client), Some("Beach"));

    // Leaving and re-entering the same persistent location skips LocationIntroduction.
    let _ = world.warp_player(SessionId(1), loc_id("Farm")?, 1, 1, FacingDirection::Up)?;
    let enter_2 = world.warp_player(SessionId(1), beach, 4, 8, FacingDirection::Down)?;
    assert_eq!(enter_2.envelopes_for(SessionId(1)).len(), 1);
    assert_eq!(
        enter_2.envelopes_for(SessionId(1))[0].message_type,
        MessageType::WarpFarmer
    );
    Ok(())
}

#[derive(Debug, Clone)]
enum AoiOp {
    Insert { sid: u64, loc_idx: usize },
    Remove { sid: u64 },
}

fn aoi_op_strategy() -> impl Strategy<Value = AoiOp> {
    prop_oneof![
        (1_u64..=32, 0_usize..8).prop_map(|(sid, loc_idx)| AoiOp::Insert { sid, loc_idx }),
        (1_u64..=32).prop_map(|sid| AoiOp::Remove { sid }),
    ]
}

#[derive(Debug, Clone)]
enum WorldAoiOp {
    Join {
        sid: u64,
    },
    Warp {
        sid: u64,
        target_idx: usize,
    },
    Delta {
        sid: u64,
        target_idx: usize,
    },
    Message {
        sid: u64,
        target_idx: usize,
        raw: bool,
    },
    CreateInstance {
        auto_cleanup: bool,
    },
    DestroyFirstEmptyInstance,
    Disconnect {
        sid: u64,
    },
}

fn world_aoi_op_strategy() -> impl Strategy<Value = WorldAoiOp> {
    prop_oneof![
        3 => (1_u64..=12).prop_map(|sid| WorldAoiOp::Join { sid }),
        5 => (1_u64..=12, 0_usize..8).prop_map(|(sid, target_idx)| WorldAoiOp::Warp { sid, target_idx }),
        4 => (1_u64..=12, 0_usize..8).prop_map(|(sid, target_idx)| WorldAoiOp::Delta { sid, target_idx }),
        4 => (1_u64..=12, 0_usize..8, any::<bool>()).prop_map(|(sid, target_idx, raw)| {
            WorldAoiOp::Message { sid, target_idx, raw }
        }),
        2 => any::<bool>().prop_map(|auto_cleanup| WorldAoiOp::CreateInstance { auto_cleanup }),
        1 => Just(WorldAoiOp::DestroyFirstEmptyInstance),
        2 => (1_u64..=12).prop_map(|sid| WorldAoiOp::Disconnect { sid }),
    ]
}

fn resolve_proptest_target(world: &World, target_idx: usize) -> String {
    match target_idx {
        0 => "Farm".to_owned(),
        1 => "Town".to_owned(),
        2 => "Mountain".to_owned(),
        3 => "FarmHouse".to_owned(),
        4 => world.host().service_location().as_str().to_owned(),
        5 => "MissingMap".to_owned(),
        other => {
            if let Ok(fh) = LocationId::new("FarmHouse") {
                let instances = world.interior_instances_of(&fh);
                if let Some(inst) = instances.get(other - 6) {
                    return inst.as_str().to_owned();
                }
            }
            "Farm".to_owned()
        }
    }
}

fn assert_world_aoi_invariants(world: &World) -> Result<(), TestCaseError> {
    prop_assert_eq!(
        world.aoi().tracked_session_count(),
        world.online_player_count()
    );
    let host_loc = world.host().service_location();
    prop_assert_eq!(world.aoi().location_population(host_loc), 0);
    for player in world.online_players() {
        prop_assert_eq!(
            world.aoi().session_location(player.session_id),
            Some(&player.location)
        );
        prop_assert!(world.locations().contains(&player.location));
        prop_assert_ne!(&player.location, host_loc);
        prop_assert!(
            world.known_location_count(player.session_id)
                <= world.locations().total_location_count()
        );
    }
    Ok(())
}

proptest! {
    #[test]
    fn prop_aoi_router_bijection_and_exact_ok_recipients(
        ops in prop::collection::vec(aoi_op_strategy(), 1..150),
    ) {
        let mut router = AoiRouter::new();
        let mut model: BTreeMap<SessionId, LocationId> = BTreeMap::new();
        let locs: Vec<LocationId> = (0..8)
            .filter_map(|i| LocationId::new(format!("Zone_{i}")).ok())
            .collect();

        for op in ops {
            match op {
                AoiOp::Insert { sid, loc_idx } => {
                    let s = SessionId(sid);
                    let l = locs[loc_idx].clone();
                    prop_assert_eq!(router.insert_session(s, l.clone()), model.insert(s, l));
                }
                AoiOp::Remove { sid } => {
                    let s = SessionId(sid);
                    prop_assert_eq!(router.remove_session(s), model.remove(&s));
                }
            }

            prop_assert_eq!(router.tracked_session_count(), model.len());
            let mut expected_buckets: BTreeMap<LocationId, BTreeSet<SessionId>> = BTreeMap::new();
            for (&s, l) in &model {
                prop_assert_eq!(router.session_location(s), Some(l));
                expected_buckets.entry(l.clone()).or_default().insert(s);
            }
            prop_assert_eq!(router.occupied_location_count(), expected_buckets.len());

            for loc in &locs {
                let expected: Vec<SessionId> = expected_buckets
                    .get(loc)
                    .map(|set| set.iter().copied().collect())
                    .unwrap_or_default();
                prop_assert_eq!(router.location_population(loc), expected.len());
                prop_assert_eq!(router.recipients_in_location(loc, None), expected.clone());
                if let Some(&first) = expected.first() {
                    let without_first = router.recipients_in_location(loc, Some(first));
                    prop_assert_eq!(without_first.len(), expected.len() - 1);
                    prop_assert!(!without_first.contains(&first));
                }
            }
        }
    }

    #[test]
    fn prop_world_aoi_and_instancing_state_invariants(
        ops in prop::collection::vec(world_aoi_op_strategy(), 1..80),
    ) {
        let schema = ProtocolSchema::synthetic_offline_1_6_15();
        let Ok(mut world) = base_farm_world(schema.clone()) else {
            return Err(TestCaseError::fail("failed to build base world"));
        };
        let Ok(sample_delta) = encode_game_location_objects_delta(&schema, b"p") else {
            return Err(TestCaseError::fail("failed to encode delta"));
        };
        let mut clients: BTreeMap<SessionId, MockClient> = BTreeMap::new();

        for op in ops {
            match op {
                WorldAoiOp::Join { sid } => {
                    let s = SessionId(sid);
                    if !clients.contains_key(&s)
                        && let Ok(cli) = join_client(&mut world, s, sid.cast_signed() + 1_000, "P")
                    {
                        clients.insert(s, cli);
                    }
                }
                WorldAoiOp::Warp { sid, target_idx } => {
                    let s = SessionId(sid);
                    let target = resolve_proptest_target(&world, target_idx);
                    if let Some(cli) = clients.get(&s)
                        && let Ok(env) = cli.build_warp(&target, 1, 2, FacingDirection::Down, false)
                        && let Ok(out) = world.handle_client_envelope(s, &env)
                    {
                        let _ = deliver_output_to_clients(&out, &mut clients);
                    }
                }
                WorldAoiOp::Delta { sid, target_idx } => {
                    let s = SessionId(sid);
                    let target = resolve_proptest_target(&world, target_idx);
                    if let Some(cli) = clients.get(&s)
                        && let Some(sender_loc) = world.player_by_session(s).map(|p| p.location.clone())
                        && let Ok(env) = cli.build_location_delta(&target, false, sample_delta.clone())
                        && let Ok(out) = world.handle_client_envelope(s, &env)
                    {
                        let expected_same = target == sender_loc.as_str();
                        let expected_peers = world.aoi().recipients_in_location(&sender_loc, Some(s));
                        for &other in clients.keys() {
                            let recv = out.envelopes_for(other);
                            if expected_same && expected_peers.contains(&other) {
                                prop_assert_eq!(recv.len(), 1);
                            } else {
                                prop_assert!(recv.is_empty());
                            }
                        }
                    }
                }
                WorldAoiOp::Message { sid, target_idx, raw } => {
                    let s = SessionId(sid);
                    let target = resolve_proptest_target(&world, target_idx);
                    if let Some(cli) = clients.get(&s)
                        && let Some(sender_loc) = world.player_by_session(s).map(|p| p.location.clone())
                    {
                        let env_res = if raw {
                            cli.build_raw_location_message(Bytes::from_static(&[0xFA, 0xFB]))
                        } else {
                            cli.build_location_message(&target, false, Bytes::from_static(b"hi"))
                        };
                        if let Ok(env) = env_res
                            && let Ok(out) = world.handle_client_envelope(s, &env)
                        {
                            let expected_same = raw || target == sender_loc.as_str();
                            let expected_peers = world.aoi().recipients_in_location(&sender_loc, Some(s));
                            for &other in clients.keys() {
                                let recv = out.envelopes_for(other);
                                if expected_same && expected_peers.contains(&other) {
                                    prop_assert_eq!(recv.len(), 1);
                                } else {
                                    prop_assert!(recv.is_empty());
                                }
                            }
                        }
                    }
                }
                WorldAoiOp::CreateInstance { auto_cleanup } => {
                    if let Ok(fh) = LocationId::new("FarmHouse") {
                        let _ = world.create_interior_instance(
                            InteriorInstanceSpec::new(fh).with_auto_cleanup_when_empty(auto_cleanup),
                        );
                    }
                }
                WorldAoiOp::DestroyFirstEmptyInstance => {
                    if let Ok(fh) = LocationId::new("FarmHouse") {
                        let empty_inst = world
                            .interior_instances_of(&fh)
                            .into_iter()
                            .find(|id| world.aoi().location_population(id) == 0);
                        if let Some(inst) = empty_inst {
                            let _ = world.destroy_interior_instance(&inst);
                        }
                    }
                }
                WorldAoiOp::Disconnect { sid } => {
                    let s = SessionId(sid);
                    let _ = world.on_session_disconnected(s);
                    clients.remove(&s);
                }
            }
            assert_world_aoi_invariants(&world)?;
        }
    }
}

#[test]
fn m1_m5_h6_m9_offline_aba_unknown_facing_outdoors_vs_structure_and_unique_name() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = base_farm_world(schema.clone())?;

    // H6: FarmHouse is a permanent indoor location (is_outdoors=false, is_structure=false),
    // still instantiable, while created instances have is_structure=true and updated <uniqueName> (M9).
    let fh_def = world
        .location_state(&loc_id("FarmHouse")?)
        .ok_or("missing FarmHouse")?
        .definition();
    assert!(!fh_def.is_outdoors);
    assert!(!fh_def.is_structure);

    let cabin_doc = NetRootDocument::new(
        XmlElement::new("GameLocation")
            .with_text_child("name", "Cabin")
            .with_text_child("uniqueName", "Cabin_Template")
            .with_text_child("isOutdoors", "false")
            .with_text_child("isStructure", "true"),
    );
    world.register_location_with_snapshot(
        LocationDefinition::structure(loc_id("Cabin_Template")?),
        cabin_doc,
    )?;

    let (vip_v1, _) = world.create_interior_instance(
        InteriorInstanceSpec::new(loc_id("Cabin_Template")?)
            .with_custom_id(loc_id("Cabin#vip")?)
            .with_owner(FarmerId(101)),
    )?;
    let vip_v1_state = world
        .location_state(&vip_v1)
        .ok_or("missing Cabin#vip v1")?;
    assert!(!vip_v1_state.definition().is_outdoors);
    assert!(vip_v1_state.definition().is_structure);
    assert_eq!(
        vip_v1_state
            .root_snapshot()
            .root
            .child("uniqueName")
            .map(XmlElement::text_content)
            .as_deref(),
        Some("Cabin#vip")
    );
    let v1_gen = vip_v1_state.generation();

    // M5: World::warp_player rejects FacingDirection::Unknown(_) so snapshots stay valid.
    let _c1 = join_client(&mut world, SessionId(1), 101, "Owner1")?;
    assert!(matches!(
        world.warp_player(
            SessionId(1),
            vip_v1.clone(),
            4,
            6,
            FacingDirection::Unknown(9)
        ),
        Err(WorldError::InvalidFacing(9))
    ));
    let _ = world.warp_player(SessionId(1), vip_v1.clone(), 4, 6, FacingDirection::Up)?;
    assert_eq!(
        world
            .player_by_session(SessionId(1))
            .and_then(|p| p.location_generation),
        Some(v1_gen)
    );
    let snap = world.capture_snapshot()?;
    snap.validate()?;

    // M1: Offline ABA protection — player 101 disconnects from Cabin#vip (gen=v1_gen),
    // Cabin#vip is destroyed and recreated with the SAME ID for owner 202 (gen > v1_gen).
    // When player 101 reconnects, ABA generation mismatch forces safe fallback to spawn ("Farm").
    let _ = world.on_session_disconnected(SessionId(1));
    let _ = world.destroy_interior_instance(&vip_v1)?;
    let (vip_v2, _) = world.create_interior_instance(
        InteriorInstanceSpec::new(loc_id("Cabin_Template")?)
            .with_custom_id(loc_id("Cabin#vip")?)
            .with_owner(FarmerId(202)),
    )?;
    assert!(
        world
            .location_state(&vip_v2)
            .ok_or("missing Cabin#vip v2")?
            .generation()
            > v1_gen
    );

    let _c1_rejoin = join_client(&mut world, SessionId(2), 101, "Owner1")?;
    let p1_after = world
        .player_by_session(SessionId(2))
        .ok_or("missing Owner1")?;
    assert_eq!(p1_after.location.as_str(), "Farm");
    assert_eq!((p1_after.tile_x, p1_after.tile_y), (0, 0));
    Ok(())
}
