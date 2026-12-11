//! Deterministic integration and property-based tests for `M3.4` (`FR-04.6`):
//! - Validation config invariants and required schema type checks (`Farmer`, `FarmerTeam`).
//! - Legitimate `FarmerDelta (0)` updates, `O(k)` AOI routing, zero cross-location leakage, and
//!   warp position/budget reset.
//! - Anti-cheat sanity checks: non-finite `NaN`/`±Infinity` floats and `Vector2`, coordinate
//!   bounds, single-step teleport, `dt = 0` burst spam, sustained speed-hack, and out-of-bounds
//!   `WarpFarmer`.
//! - Atomic mixed-delta rejection and corrective rollback verification: `uniqueMultiplayerID`
//!   spoofing, `maxStamina`/`name`/`facingDirection`/`health` tampering, and money field tampering.
//! - `LocationDelta (6)` validation and corrective rollback: private interior instance ownership
//!   enforcement, protected location fields (`name`/`isOutdoors`), and non-finite field rejection.
//! - Hard rejection + authoritative rollback for client-sent `TeamDelta (13)` and `WorldDelta (12)`.
//! - Plugin-ready [`DeltaPolicyHook`] interception for `FarmerDelta`, `LocationDelta`, and `WarpFarmer`.
//! - Stateful `proptest` proving coordinate finiteness, state integrity, and panic-freedom.

use std::collections::BTreeMap;

use bytes::Bytes;
use proptest::prelude::*;
use sdv_protocol::envelope::{MessageType, OutgoingMessage};
use sdv_protocol::mock_client::{MockClient, MockClientConfig};
use sdv_protocol::netcode::{
    NetFieldValue, NetFieldsDelta, NetFieldsDeltaCodec, ProvisionalV16NetFieldsDeltaCodec,
};
use sdv_protocol::packets::{
    FacingDirection, LocationDeltaPacketCodec, LocationMessage, ProvisionalV16LocationDeltaCodec,
    ProvisionalV16WarpFarmerCodec, WarpFarmerCodec,
};
use sdv_protocol::schema::{
    ExtractionMethod, FieldResolution, NetFieldEntry, NetFieldsTypeSchema, ProtocolSchema,
    SchemaLimits, synthetic_offline_document_1_6_15,
};
use valleyd_world::{
    DEFAULT_FARMER_MAX_HEALTH, DEFAULT_FARMER_MAX_ITEMS, DeltaDecision, DeltaPolicyHook,
    DeltaRejectReason, DeltaValidationConfig, DeltaValidationContext, FARMER_TEAM_TYPE,
    FARMER_TYPE, FarmerId, GAME_LOCATION_TYPE, InteriorInstanceSpec, LocationDefinition,
    LocationId, LocationPacketRejectReason, LocationState, NET_POSITION_TYPE, NET_WORLD_STATE_TYPE,
    SessionId, TILE_SIZE_PIXELS, TeamWalletConfig, WarpRejectReason, World, WorldAction,
    WorldConfig, WorldError, WorldEvent, WorldStepOutput,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type ClientMap = BTreeMap<SessionId, MockClient>;

fn loc_id(name: &str) -> Result<LocationId, WorldError> {
    LocationId::new(name)
}

fn join_client(
    world: &mut World,
    sid: SessionId,
    farmer_id: i64,
    name: &str,
) -> Result<MockClient, Box<dyn std::error::Error>> {
    let mut client = MockClient::new(MockClientConfig::vanilla(farmer_id, name));
    let disc = world.build_discovery_response()?;
    let _ = client.handle_discovery_response(&disc)?;
    client.on_transport_connected(world.now_ms())?;

    let conn = world.on_session_connected(sid)?;
    let reqs = client.handle_server_envelope(conn.envelopes_for(sid)[0])?;
    for req in &reqs {
        let out = world.handle_client_envelope(sid, req)?;
        for env in out.envelopes_for(sid) {
            let _ = client.handle_server_envelope(env)?;
        }
    }
    assert!(client.is_in_world());
    Ok(client)
}

fn deliver_to_clients(
    output: &WorldStepOutput,
    clients: &mut ClientMap,
) -> Result<BTreeMap<SessionId, usize>, Box<dyn std::error::Error>> {
    let mut counts = BTreeMap::new();
    for action in &output.actions {
        match action {
            WorldAction::SendEnvelope {
                session_id,
                envelope,
            } => {
                if let Some(cli) = clients.get_mut(session_id) {
                    let _ = cli.handle_server_envelope(envelope)?;
                    *counts.entry(*session_id).or_insert(0) += 1;
                }
            }
            WorldAction::BroadcastEnvelope {
                recipients,
                envelope,
            } => {
                for &sid in recipients {
                    if let Some(cli) = clients.get_mut(&sid) {
                        let _ = cli.handle_server_envelope(envelope)?;
                        *counts.entry(sid).or_insert(0) += 1;
                    }
                }
            }
            WorldAction::DisconnectSession { .. } => {}
        }
    }
    Ok(counts)
}

fn build_position_delta(
    schema: &ProtocolSchema,
    x: f32,
    y: f32,
    paused: Option<bool>,
) -> Result<NetFieldsDelta, Box<dyn std::error::Error>> {
    let mut net_pos = NetFieldsDelta::new(NET_POSITION_TYPE);
    net_pos.set_field(schema, "position", NetFieldValue::Vector2 { x, y })?;
    if let Some(p) = paused {
        net_pos.set_field(schema, "paused", NetFieldValue::Bool(p))?;
    }
    let mut farmer = NetFieldsDelta::new(FARMER_TYPE);
    farmer.set_field(schema, "position", NetFieldValue::Nested(Box::new(net_pos)))?;
    Ok(farmer)
}

fn encode_farmer_env(
    schema: &ProtocolSchema,
    client: &MockClient,
    delta: &NetFieldsDelta,
) -> Result<OutgoingMessage, Box<dyn std::error::Error>> {
    let bytes = ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(schema, delta)?;
    Ok(client.build_farmer_delta(bytes)?)
}

fn decode_farmer_delta(
    schema: &ProtocolSchema,
    env: &OutgoingMessage,
) -> Result<NetFieldsDelta, Box<dyn std::error::Error>> {
    assert_eq!(env.message_type, MessageType::FarmerDelta);
    Ok(
        ProvisionalV16NetFieldsDeltaCodec::new().decode_delta_from_bytes(
            schema,
            FARMER_TYPE,
            &env.payload,
        )?,
    )
}

fn decode_location_delta(
    schema: &ProtocolSchema,
    env: &OutgoingMessage,
) -> Result<(String, bool, NetFieldsDelta), Box<dyn std::error::Error>> {
    assert_eq!(env.message_type, MessageType::LocationDelta);
    let pkt = ProvisionalV16LocationDeltaCodec::new().decode_envelope(env)?;
    let delta = ProvisionalV16NetFieldsDeltaCodec::new().decode_delta_from_bytes(
        schema,
        GAME_LOCATION_TYPE,
        &pkt.delta_payload,
    )?;
    Ok((pkt.location_name, pkt.is_structure, delta))
}

fn farm_town_config() -> Result<WorldConfig, WorldError> {
    Ok(WorldConfig::default().with_initial_locations(vec![
        LocationDefinition::outdoors(loc_id("Farm")?),
        LocationDefinition::outdoors(loc_id("Town")?),
        LocationDefinition::indoors(loc_id("FarmHouse")?),
    ]))
}

#[test]
fn validation_config_bounds_and_required_schema_types() -> TestResult {
    assert!(
        DeltaValidationConfig::default()
            .with_max_speed_px_per_sec(0)
            .is_err()
    );
    assert!(
        DeltaValidationConfig::default()
            .with_max_single_step_px(0)
            .is_err()
    );
    assert!(
        DeltaValidationConfig::default()
            .with_coord_bounds(100, 100)
            .is_err()
    );
    assert!(
        DeltaValidationConfig::default()
            .with_position_burst_tolerance_px(10_000)
            .is_err()
    );
    assert!(
        DeltaValidationConfig::default()
            .with_max_farmer_health(0)
            .is_err()
    );

    // ProtocolSchema missing Farmer or FarmerTeam must be rejected at World::new.
    for missing in [FARMER_TYPE, FARMER_TEAM_TYPE] {
        let mut bad_doc = synthetic_offline_document_1_6_15();
        bad_doc.net_fields.retain(|t| t.type_name != missing);
        let bad_schema = ProtocolSchema::from_document(bad_doc, SchemaLimits::default())?;
        assert!(matches!(
            World::new(WorldConfig::default(), bad_schema),
            Err(WorldError::SchemaMismatch(_))
        ));
    }
    Ok(())
}

#[test]
fn legitimate_farmer_delta_updates_state_routes_strictly_by_aoi_and_resets_on_warp() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = World::new(farm_town_config()?, schema.clone())?;
    let mut clients = ClientMap::new();
    for (sid, fid, name) in [
        (SessionId(1), 101_i64, "Alice"),
        (SessionId(2), 102, "Bob"),
        (SessionId(3), 103, "Carol"),
    ] {
        clients.insert(sid, join_client(&mut world, sid, fid, name)?);
    }
    // Move Carol to Town so Farm has {P1, P2} and Town has {P3}.
    let warp_c = world.warp_player(SessionId(3), loc_id("Town")?, 2, 3, FacingDirection::Right)?;
    let _ = deliver_to_clients(&warp_c, &mut clients)?;

    // Advance virtual time by 500ms -> allowed budget up to 512px (192 initial + 320 replenished).
    let _ = world.tick(500)?;
    let mut move_delta = build_position_delta(&schema, 256.0, 128.0, Some(false))?;
    move_delta.set_field(&schema, "facingDirection", NetFieldValue::Int32(1))?;
    move_delta.set_field(&schema, "isSitting", NetFieldValue::Bool(true))?;
    let env = encode_farmer_env(
        &schema,
        clients.get(&SessionId(1)).ok_or("P1")?,
        &move_delta,
    )?;

    let out = world.handle_client_envelope(SessionId(1), &env)?;
    let delivered = deliver_to_clients(&out, &mut clients)?;
    // Strictly AOI: only Bob (SessionId(2)) in Farm receives Alice's FarmerDelta; Carol gets 0.
    assert_eq!(
        delivered.keys().copied().collect::<Vec<_>>(),
        vec![SessionId(2)]
    );
    assert!(out.envelopes_for(SessionId(1)).is_empty());
    assert!(out.envelopes_for(SessionId(3)).is_empty());

    let alice = world.player_by_session(SessionId(1)).ok_or("Alice")?;
    assert_eq!(alice.position_x, 256.0);
    assert_eq!(alice.position_y, 128.0);
    assert_eq!(alice.tile_x, 4);
    assert_eq!(alice.tile_y, 2);
    assert_eq!(alice.facing, FacingDirection::Right);
    assert!(alice.is_sitting);
    assert_eq!(alice.revision, 1);
    assert_eq!(world.validation_metrics().farmer_deltas_accepted, 1);
    assert!(matches!(
        out.events.as_slice(),
        [WorldEvent::FarmerDeltaApplied {
            session_id: SessionId(1),
            farmer_id: FarmerId(101),
            field_count: 3,
            recipient_count: 1,
            ..
        }]
    ));

    // Warp Alice to Town (5, 7) -> authoritative pixel position resets to (320, 448).
    let warp_a = world.warp_player(SessionId(1), loc_id("Town")?, 5, 7, FacingDirection::Up)?;
    let _ = deliver_to_clients(&warp_a, &mut clients)?;
    let alice_after_warp = world.player_by_session(SessionId(1)).ok_or("Alice")?;
    assert_eq!(alice_after_warp.position_x, 5.0 * TILE_SIZE_PIXELS);
    assert_eq!(alice_after_warp.position_y, 7.0 * TILE_SIZE_PIXELS);

    // Small step from new Town warp position succeeds and routes only to Carol (not Bob in Farm).
    let step_delta = build_position_delta(&schema, 352.0, 448.0, None)?;
    let step_env = encode_farmer_env(
        &schema,
        clients.get(&SessionId(1)).ok_or("P1")?,
        &step_delta,
    )?;
    let step_out = world.handle_client_envelope(SessionId(1), &step_env)?;
    let step_delivered = deliver_to_clients(&step_out, &mut clients)?;
    assert_eq!(
        step_delivered.keys().copied().collect::<Vec<_>>(),
        vec![SessionId(3)]
    );
    Ok(())
}

#[test]
fn movement_sanity_rejects_nan_oob_teleport_and_bad_warp() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let cfg = farm_town_config()?.with_validation(
        DeltaValidationConfig::default()
            .with_max_speed_px_per_sec(640)?
            .with_position_burst_tolerance_px(192)?
            .with_max_single_step_px(640)?
            .with_coord_bounds(-64, 4_096)?,
    );
    let mut world = World::new(cfg, schema.clone())?;
    let p1 = join_client(&mut world, SessionId(1), 201, "Runner")?;
    let _p2 = join_client(&mut world, SessionId(2), 202, "Observer")?;

    // 1. Non-finite NaN / +Inf coordinates -> rejected + corrective finite rollback.
    for (x, y) in [
        (f32::NAN, 10.0),
        (10.0, f32::INFINITY),
        (f32::NEG_INFINITY, 0.0),
    ] {
        let bad = build_position_delta(&schema, x, y, None)?;
        let out =
            world.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &p1, &bad)?)?;
        assert!(out.envelopes_for(SessionId(2)).is_empty());
        assert!(matches!(
            out.events.as_slice(),
            [WorldEvent::DeltaRejected {
                reason: DeltaRejectReason::NonFiniteValue { .. },
                rollback_sent: true,
                ..
            }]
        ));
        let rb = decode_farmer_delta(&schema, out.envelopes_for(SessionId(1))[0])?;
        assert_eq!(rb, build_position_delta(&schema, 0.0, 0.0, None)?);
    }

    // 2. Out-of-bounds coordinates (x = 5000 > 4096) -> rejected + rollback to (0, 0).
    let oob = build_position_delta(&schema, 5_000.0, 0.0, None)?;
    let oob_out =
        world.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &p1, &oob)?)?;
    assert!(matches!(
        oob_out.events.as_slice(),
        [WorldEvent::DeltaRejected {
            reason: DeltaRejectReason::CoordinatesOutOfBounds {
                x_px: 5_000,
                y_px: 0
            },
            rollback_sent: true,
            ..
        }]
    ));

    // 3. Long idle (60s) then single-step teleport of 2000px -> rejected (cap = max_single_step_px).
    let _ = world.tick(60_000)?;
    let tp = build_position_delta(&schema, 2_000.0, 0.0, None)?;
    let tp_out =
        world.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &p1, &tp)?)?;
    assert!(matches!(
        tp_out.events.as_slice(),
        [WorldEvent::DeltaRejected {
            reason: DeltaRejectReason::SpeedLimitExceeded { .. },
            rollback_sent: true,
            ..
        }]
    ));
    assert_eq!(
        world
            .player_by_session(SessionId(1))
            .ok_or("P1")?
            .position_x,
        0.0
    );

    // 4. Out-of-bounds WarpFarmer (tile 500 -> 32000px > 4096px) -> WarpRejected + corrective WarpFarmer.
    let bad_warp = p1.build_warp("Farm", 500, 0, FacingDirection::Down, false)?;
    let bad_warp_out = world.handle_client_envelope(SessionId(1), &bad_warp)?;
    assert!(matches!(
        bad_warp_out.events.as_slice(),
        [WorldEvent::WarpRejected {
            reason: WarpRejectReason::CoordinatesOutOfBounds,
            ..
        }]
    ));
    assert_eq!(
        bad_warp_out.envelopes_for(SessionId(1))[0].message_type,
        MessageType::WarpFarmer
    );
    Ok(())
}

#[test]
fn movement_token_bucket_blocks_dt0_spam_and_sustained_speedhack() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let cfg = farm_town_config()?.with_validation(
        DeltaValidationConfig::default()
            .with_max_speed_px_per_sec(640)?
            .with_position_burst_tolerance_px(192)?
            .with_max_single_step_px(640)?,
    );
    let mut world = World::new(cfg, schema.clone())?;
    let p1 = join_client(&mut world, SessionId(1), 211, "Speedy")?;

    // 1. dt = 0 burst spam: consumes 3x64 = 192px initial burst, 4th step rejected with rollback.
    let mut x = 0.0_f32;
    let mut rejected_at = None;
    for step_idx in 1..=5 {
        x += 64.0;
        let step = build_position_delta(&schema, x, 0.0, None)?;
        let out =
            world.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &p1, &step)?)?;
        if out.events.iter().any(|e| {
            matches!(
                e,
                WorldEvent::DeltaRejected {
                    reason: DeltaRejectReason::SpeedLimitExceeded { .. },
                    ..
                }
            )
        }) {
            rejected_at = Some(step_idx);
            let rb = decode_farmer_delta(&schema, out.envelopes_for(SessionId(1))[0])?;
            assert_eq!(rb, build_position_delta(&schema, 192.0, 0.0, None)?);
            break;
        }
    }
    assert_eq!(rejected_at, Some(4));

    // 2. Sustained 2x speed-hack (128px every 100ms = 1280px/s > 640px/s) after fresh warp reset.
    let _ = world.warp_player(SessionId(1), loc_id("Farm")?, 0, 0, FacingDirection::Down)?;
    let mut pos = 0.0_f32;
    let mut caught_speedhack = false;
    for _ in 0..8 {
        let _ = world.tick(100)?;
        pos += 128.0;
        let step = build_position_delta(&schema, pos, 0.0, None)?;
        let out =
            world.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &p1, &step)?)?;
        if out.events.iter().any(|e| {
            matches!(
                e,
                WorldEvent::DeltaRejected {
                    reason: DeltaRejectReason::SpeedLimitExceeded { .. },
                    rollback_sent: true,
                    ..
                }
            )
        }) {
            caught_speedhack = true;
            let auth_x = world
                .player_by_session(SessionId(1))
                .ok_or("P1")?
                .position_x;
            let rb = decode_farmer_delta(&schema, out.envelopes_for(SessionId(1))[0])?;
            assert_eq!(rb, build_position_delta(&schema, auth_x, 0.0, None)?);
            break;
        }
    }
    assert!(caught_speedhack);
    Ok(())
}

#[test]
fn farmer_delta_atomic_rejection_tampering_and_money_field_rollback() -> TestResult {
    // Extend synthetic Farmer schema with a provisional `money` NetInt field to verify direct
    // money-field blocking even if a future schema exposes it on Farmer.
    let mut doc = synthetic_offline_document_1_6_15();
    if let Some(farmer_schema) = doc
        .net_fields
        .iter_mut()
        .find(|t| t.type_name == FARMER_TYPE)
    {
        let next_idx = farmer_schema.registered_fields.len();
        farmer_schema.registered_fields.push(NetFieldEntry {
            index: next_idx,
            name: "money".to_owned(),
            member_name: Some("money".to_owned()),
            declaring_type: Some(FARMER_TYPE.to_owned()),
            net_type: Some("Netcode.NetInt".to_owned()),
            value_type: Some("System.Int32".to_owned()),
            resolution: FieldResolution::Field,
            source_method: "StardewValley.Farmer.initNetFields".to_owned(),
        });
    }
    let schema = ProtocolSchema::from_document(doc, SchemaLimits::default())?;
    let cfg = farm_town_config()?.with_validation(
        DeltaValidationConfig::default().with_disallow_client_health_increase(true),
    );
    let mut world = World::new(cfg, schema.clone())?;
    let p1 = join_client(&mut world, SessionId(1), 301, "Honest")?;
    let _p2 = join_client(&mut world, SessionId(2), 302, "Peer")?;

    // Mixed packet: legitimate `isSitting = true` + forged `uniqueMultiplayerID = 302` -> ENTIRE
    // packet rejected atomically, state untouched, corrective rollback restores BOTH fields!
    let mut mixed = NetFieldsDelta::new(FARMER_TYPE);
    mixed.set_field(&schema, "isSitting", NetFieldValue::Bool(true))?;
    mixed.set_field(&schema, "uniqueMultiplayerID", NetFieldValue::Int64(302))?;
    let out =
        world.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &p1, &mixed)?)?;
    assert!(out.envelopes_for(SessionId(2)).is_empty());
    assert!(matches!(
        out.events.as_slice(),
        [WorldEvent::DeltaRejected {
            reason: DeltaRejectReason::ForeignEntityTampering { .. },
            rollback_sent: true,
            ..
        }]
    ));
    let rec = world.player_by_session(SessionId(1)).ok_or("P1")?;
    assert!(!rec.is_sitting);
    assert_eq!(rec.revision, 0);
    let rb = decode_farmer_delta(&schema, out.envelopes_for(SessionId(1))[0])?;
    assert_eq!(
        rb.get_by_name("isSitting"),
        Some(&NetFieldValue::Bool(false))
    );
    assert_eq!(
        rb.get_by_name("uniqueMultiplayerID"),
        Some(&NetFieldValue::Int64(301))
    );

    // Direct money tampering, protected maxStamina/name, invalid facingDirection, illegal health increase.
    type TamperCase<'a> = (&'a str, NetFieldValue, fn(&DeltaRejectReason) -> bool);
    let cases: Vec<TamperCase<'_>> = vec![
        ("money", NetFieldValue::Int32(999_999), |r| {
            matches!(r, DeltaRejectReason::DirectMoneyTampering { .. })
        }),
        ("maxStamina", NetFieldValue::Int32(9_999), |r| {
            matches!(r, DeltaRejectReason::ProtectedFieldMutation { .. })
        }),
        ("name", NetFieldValue::String("Admin".to_owned()), |r| {
            matches!(r, DeltaRejectReason::ProtectedFieldMutation { .. })
        }),
        ("facingDirection", NetFieldValue::Int32(99), |r| {
            matches!(r, DeltaRejectReason::InvalidFieldValue { .. })
        }),
        ("health", NetFieldValue::Int32(-1), |r| {
            matches!(r, DeltaRejectReason::InvalidFieldValue { .. })
        }),
        ("health", NetFieldValue::Int32(150), |r| {
            matches!(r, DeltaRejectReason::InvalidFieldValue { .. })
        }),
    ];
    for (field, val, check) in cases {
        let mut d = NetFieldsDelta::new(FARMER_TYPE);
        d.set_field(&schema, field, val)?;
        let res =
            world.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &p1, &d)?)?;
        assert!(res.envelopes_for(SessionId(2)).is_empty());
        assert!(res.events.iter().any(|ev| matches!(
            ev,
            WorldEvent::DeltaRejected {
                reason,
                rollback_sent: true,
                ..
            } if check(reason)
        )));
        let rb_delta = decode_farmer_delta(&schema, res.envelopes_for(SessionId(1))[0])?;
        assert!(rb_delta.get_by_name(field).is_some());
    }

    // Spoofed source_farmer_id on FarmerDelta -> hard WorldError::SpoofedFarmerId.
    let mut spoof = encode_farmer_env(
        &schema,
        &p1,
        &build_position_delta(&schema, 16.0, 0.0, None)?,
    )?;
    spoof.source_farmer_id = 302;
    assert!(matches!(
        world.handle_client_envelope(SessionId(1), &spoof),
        Err(WorldError::SpoofedFarmerId { .. })
    ));
    Ok(())
}

#[test]
fn location_delta_ownership_protected_fields_and_corrective_rollback() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = World::new(farm_town_config()?, schema.clone())?;
    let p1 = join_client(&mut world, SessionId(1), 401, "Owner")?;
    let p2 = join_client(&mut world, SessionId(2), 402, "Guest")?;

    // Create private interior instance owned by Owner (401); both warp inside.
    let (house, _) = world.create_interior_instance(
        InteriorInstanceSpec::new(loc_id("FarmHouse")?).with_owner(FarmerId(401)),
    )?;
    let _ = world.warp_player(SessionId(1), house.clone(), 2, 2, FacingDirection::Up)?;
    let _ = world.warp_player(SessionId(2), house.clone(), 3, 2, FacingDirection::Up)?;

    // Owner legitimately places an object -> state updates (rev=1), Guest receives delta.
    let mut owner_d = NetFieldsDelta::new(GAME_LOCATION_TYPE);
    owner_d.set_field(
        &schema,
        "objects",
        NetFieldValue::Opaque(Bytes::from_static(b"owner_chest")),
    )?;
    let owner_bytes =
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(&schema, &owner_d)?;
    let ok_out = world.handle_client_envelope(
        SessionId(1),
        &p1.build_location_delta(house.as_str(), true, owner_bytes)?,
    )?;
    assert_eq!(ok_out.envelopes_for(SessionId(2)).len(), 1);
    assert_eq!(world.location_state(&house).ok_or("house")?.revision(), 1);

    // Guest tries to overwrite objects in Owner's private house -> rejected + rollback restoring
    // `owner_chest` sent ONLY to Guest!
    let mut guest_d = NetFieldsDelta::new(GAME_LOCATION_TYPE);
    guest_d.set_field(
        &schema,
        "objects",
        NetFieldValue::Opaque(Bytes::from_static(b"griefed")),
    )?;
    let guest_bytes =
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(&schema, &guest_d)?;
    let deny_out = world.handle_client_envelope(
        SessionId(2),
        &p2.build_location_delta(house.as_str(), true, guest_bytes)?,
    )?;
    assert!(deny_out.envelopes_for(SessionId(1)).is_empty());
    assert!(matches!(
        deny_out.events.as_slice(),
        [WorldEvent::DeltaRejected {
            message_type: MessageType::LocationDelta,
            reason: DeltaRejectReason::UnauthorizedLocationOwner {
                owner: FarmerId(401)
            },
            rollback_sent: true,
            ..
        }]
    ));
    let (rb_loc, rb_struct, rb_delta) =
        decode_location_delta(&schema, deny_out.envelopes_for(SessionId(2))[0])?;
    assert_eq!(rb_loc, house.as_str());
    assert!(rb_struct);
    assert_eq!(
        rb_delta.get_by_name("objects"),
        Some(&NetFieldValue::Opaque(Bytes::from_static(b"owner_chest")))
    );
    assert_eq!(world.location_state(&house).ok_or("house")?.revision(), 1);

    // Owner tries to mutate protected `name` and `isOutdoors` -> rejected + rollback restoring
    // authoritative name and isOutdoors = false!
    let mut rename_d = NetFieldsDelta::new(GAME_LOCATION_TYPE);
    rename_d.set_field(&schema, "name", NetFieldValue::String("Hacked".to_owned()))?;
    rename_d.set_field(&schema, "isOutdoors", NetFieldValue::Bool(true))?;
    let rename_bytes =
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(&schema, &rename_d)?;
    let rename_out = world.handle_client_envelope(
        SessionId(1),
        &p1.build_location_delta(house.as_str(), true, rename_bytes)?,
    )?;
    assert!(rename_out.envelopes_for(SessionId(2)).is_empty());
    let (_, _, rb_rename) =
        decode_location_delta(&schema, rename_out.envelopes_for(SessionId(1))[0])?;
    assert_eq!(
        rb_rename.get_by_name("name"),
        Some(&NetFieldValue::String(house.as_str().to_owned()))
    );
    assert_eq!(
        rb_rename.get_by_name("isOutdoors"),
        Some(&NetFieldValue::Bool(false))
    );
    assert_eq!(world.location_state(&house).ok_or("house")?.revision(), 1);
    Ok(())
}

#[test]
fn client_team_delta_and_world_delta_are_blocked_with_authoritative_rollbacks() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let cfg = farm_town_config()?.with_wallet(TeamWalletConfig {
        use_separate_wallets: true,
        shared_money: 750,
    });
    let mut world = World::new(cfg, schema.clone())?;
    let p1 = join_client(&mut world, SessionId(1), 501, "Cheater")?;
    let _p2 = join_client(&mut world, SessionId(2), 502, "Innocent")?;

    // 1. Client attempts direct money modification via TeamDelta (13).
    let mut team_cheat = NetFieldsDelta::new(FARMER_TEAM_TYPE);
    team_cheat.set_field(&schema, "sharedMoney", NetFieldValue::Int32(99_999_999))?;
    team_cheat.set_field(&schema, "useSeparateWallets", NetFieldValue::Bool(false))?;
    let team_bytes =
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(&schema, &team_cheat)?;
    let team_out = world.handle_client_envelope(SessionId(1), &p1.build_team_delta(team_bytes)?)?;
    assert!(team_out.envelopes_for(SessionId(2)).is_empty());
    assert!(matches!(
        team_out.events.as_slice(),
        [WorldEvent::DeltaRejected {
            message_type: MessageType::TeamDelta,
            reason: DeltaRejectReason::DirectMoneyTampering { .. },
            rollback_sent: true,
            ..
        }]
    ));
    let rb_team_env = team_out.envelopes_for(SessionId(1))[0];
    assert_eq!(rb_team_env.message_type, MessageType::TeamDelta);
    assert_eq!(rb_team_env.source_farmer_id, world.host().farmer_id().0);
    let rb_team = ProvisionalV16NetFieldsDeltaCodec::new().decode_delta_from_bytes(
        &schema,
        FARMER_TEAM_TYPE,
        &rb_team_env.payload,
    )?;
    assert_eq!(
        rb_team.get_by_name("sharedMoney"),
        Some(&NetFieldValue::Int32(750))
    );
    assert_eq!(
        rb_team.get_by_name("useSeparateWallets"),
        Some(&NetFieldValue::Bool(true))
    );

    // 2. Client attempts direct time/weather modification via WorldDelta (12).
    let mut world_cheat = NetFieldsDelta::new(NET_WORLD_STATE_TYPE);
    world_cheat.set_field(&schema, "timeOfDay", NetFieldValue::Int32(2500))?;
    world_cheat.set_field(&schema, "isRaining", NetFieldValue::Bool(true))?;
    let world_bytes =
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(&schema, &world_cheat)?;
    let world_out =
        world.handle_client_envelope(SessionId(1), &p1.build_world_delta(world_bytes)?)?;
    assert!(world_out.envelopes_for(SessionId(2)).is_empty());
    assert_eq!(world.clock().time_of_day(), 600);
    assert!(!world.clock().is_raining());
    assert!(matches!(
        world_out.events.as_slice(),
        [WorldEvent::DeltaRejected {
            message_type: MessageType::WorldDelta,
            reason: DeltaRejectReason::ServerAuthoritativePacket,
            rollback_sent: true,
            ..
        }]
    ));
    let rb_world_env = world_out.envelopes_for(SessionId(1))[0];
    assert_eq!(rb_world_env.message_type, MessageType::WorldDelta);
    let rb_world = ProvisionalV16NetFieldsDeltaCodec::new().decode_delta_from_bytes(
        &schema,
        NET_WORLD_STATE_TYPE,
        &rb_world_env.payload,
    )?;
    assert_eq!(
        rb_world.get_by_name("timeOfDay"),
        Some(&NetFieldValue::Int32(600))
    );
    assert_eq!(
        rb_world.get_by_name("isRaining"),
        Some(&NetFieldValue::Bool(false))
    );
    assert_eq!(world.validation_metrics().team_deltas_rejected, 1);
    assert_eq!(world.validation_metrics().world_deltas_rejected, 1);
    assert_eq!(world.validation_metrics().rollbacks_sent, 2);
    Ok(())
}

#[derive(Debug)]
struct DenyRegionHook {
    deny_sitting: bool,
    deny_location: String,
    deny_warp_target: String,
    invocations: usize,
}

impl DeltaPolicyHook for DenyRegionHook {
    fn validate_farmer_delta(
        &mut self,
        _ctx: &DeltaValidationContext<'_>,
        delta: &NetFieldsDelta,
    ) -> DeltaDecision {
        self.invocations += 1;
        if self.deny_sitting && delta.get_by_name("isSitting") == Some(&NetFieldValue::Bool(true)) {
            return DeltaDecision::Reject {
                reason: "sitting disabled in arena".to_owned(),
            };
        }
        DeltaDecision::Allow
    }

    fn validate_location_delta(
        &mut self,
        ctx: &DeltaValidationContext<'_>,
        _delta: &NetFieldsDelta,
    ) -> DeltaDecision {
        self.invocations += 1;
        if ctx.location.as_str() == self.deny_location {
            return DeltaDecision::Reject {
                reason: "protected spawn zone".to_owned(),
            };
        }
        DeltaDecision::Allow
    }

    fn validate_warp(
        &mut self,
        _ctx: &DeltaValidationContext<'_>,
        target: &LocationState,
        _tile_x: i32,
        _tile_y: i32,
        _facing: FacingDirection,
    ) -> DeltaDecision {
        self.invocations += 1;
        if target.definition().id.as_str() == self.deny_warp_target
            || target.owner() == Some(FarmerId(999))
        {
            return DeltaDecision::Reject {
                reason: "target locked by policy".to_owned(),
            };
        }
        DeltaDecision::Allow
    }
}

fn assert_hook_location_rollback(
    world: &mut World,
    schema: &ProtocolSchema,
    p1: &MockClient,
    hook: &mut DenyRegionHook,
) -> TestResult {
    let mut loc_d = NetFieldsDelta::new(GAME_LOCATION_TYPE);
    loc_d.set_field(
        schema,
        "objects",
        NetFieldValue::Opaque(Bytes::from_static(b"bomb")),
    )?;
    let loc_bytes =
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(schema, &loc_d)?;

    // 2a. Unhydrated Opaque rejection must NOT fabricate an empty 0-byte rollback.
    let unhydrated = world.handle_client_envelope_with_hook(
        SessionId(1),
        &p1.build_location_delta("Farm", false, loc_bytes.clone())?,
        hook,
    )?;
    assert!(unhydrated.envelopes_for(SessionId(1)).is_empty());
    assert!(unhydrated.envelopes_for(SessionId(2)).is_empty());
    assert_eq!(
        world
            .location_state(&loc_id("Farm")?)
            .ok_or("Farm")?
            .revision(),
        0
    );
    assert!(matches!(
        unhydrated.events.as_slice(),
        [WorldEvent::DeltaRejected {
            message_type: MessageType::LocationDelta,
            reason: DeltaRejectReason::RejectedByPolicy { .. },
            rollback_sent: false,
            ..
        }]
    ));

    // 2b. Once hydrated with authoritative bytes, rejection rolls back to those exact bytes.
    let mut safe_d = NetFieldsDelta::new(GAME_LOCATION_TYPE);
    safe_d.set_field(
        schema,
        "objects",
        NetFieldValue::Opaque(Bytes::from_static(b"safe_crop")),
    )?;
    let safe_bytes =
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(schema, &safe_d)?;
    let _ = world.handle_client_envelope(
        SessionId(1),
        &p1.build_location_delta("Farm", false, safe_bytes)?,
    )?;
    let l_out = world.handle_client_envelope_with_hook(
        SessionId(1),
        &p1.build_location_delta("Farm", false, loc_bytes)?,
        hook,
    )?;
    assert!(l_out.envelopes_for(SessionId(2)).is_empty());
    assert_eq!(
        world
            .location_state(&loc_id("Farm")?)
            .ok_or("Farm")?
            .revision(),
        1
    );
    assert!(matches!(
        l_out.events.as_slice(),
        [WorldEvent::DeltaRejected {
            message_type: MessageType::LocationDelta,
            reason: DeltaRejectReason::RejectedByPolicy { .. },
            rollback_sent: true,
            ..
        }]
    ));
    let (_, _, rb_delta) = decode_location_delta(schema, l_out.envelopes_for(SessionId(1))[0])?;
    assert_eq!(
        rb_delta.get_by_name("objects"),
        Some(&NetFieldValue::Opaque(Bytes::from_static(b"safe_crop")))
    );
    Ok(())
}

#[test]
fn delta_policy_hook_intercepts_farmer_location_and_warp_with_rollbacks() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = World::new(farm_town_config()?, schema.clone())?;
    let p1 = join_client(&mut world, SessionId(1), 601, "Player")?;
    let _p2 = join_client(&mut world, SessionId(2), 602, "Watcher")?;

    let mut hook = DenyRegionHook {
        deny_sitting: true,
        deny_location: "Farm".to_owned(),
        deny_warp_target: "Town".to_owned(),
        invocations: 0,
    };

    // 1. Hook rejects FarmerDelta (isSitting = true) -> rollback sent, state untouched.
    let mut sit = NetFieldsDelta::new(FARMER_TYPE);
    sit.set_field(&schema, "isSitting", NetFieldValue::Bool(true))?;
    let f_out = world.handle_client_envelope_with_hook(
        SessionId(1),
        &encode_farmer_env(&schema, &p1, &sit)?,
        &mut hook,
    )?;
    assert!(f_out.envelopes_for(SessionId(2)).is_empty());
    assert!(
        !world
            .player_by_session(SessionId(1))
            .ok_or("P1")?
            .is_sitting
    );
    assert!(matches!(
        f_out.events.as_slice(),
        [WorldEvent::DeltaRejected {
            reason: DeltaRejectReason::RejectedByPolicy { .. },
            rollback_sent: true,
            ..
        }]
    ));

    // 2. Hook rejects LocationDelta in protected Farm (both unhydrated and hydrated cases).
    assert_hook_location_rollback(&mut world, &schema, &p1, &mut hook)?;

    // 3. Hook rejects WarpFarmer to Town and also inspects private destination owner on LocationState.
    let (vip, _) = world.create_interior_instance(
        InteriorInstanceSpec::new(loc_id("FarmHouse")?).with_owner(FarmerId(999)),
    )?;
    for target in ["Town", vip.as_str()] {
        let w_out = world.handle_client_envelope_with_hook(
            SessionId(1),
            &p1.build_warp(target, 2, 2, FacingDirection::Down, false)?,
            &mut hook,
        )?;
        assert_eq!(
            world
                .player_by_session(SessionId(1))
                .ok_or("P1")?
                .location
                .as_str(),
            "Farm"
        );
        assert!(matches!(
            w_out.events.as_slice(),
            [WorldEvent::WarpRejected {
                reason: WarpRejectReason::RejectedByPolicy,
                ..
            }]
        ));
    }
    assert_eq!(hook.invocations, 5);
    assert_eq!(world.validation_metrics().policy_rejections, 5);
    Ok(())
}

#[derive(Debug, Clone)]
enum DeltaOp {
    Tick(u64),
    MovePx {
        dx: f32,
        dy: f32,
    },
    MoveNan,
    Warp {
        target_idx: u8,
        tile_x: i32,
        tile_y: i32,
        facing_byte: u8,
    },
    TamperStamina(i32),
    TamperId(i64),
    SetHealth(i32),
    MixedInventoryAndInvalidHealth(i32),
    SetFacing(i32),
    LocationMutate {
        target_idx: u8,
        tamper_name: bool,
    },
    TeamCheat(i32),
    WorldCheat(i32),
}

fn delta_op_strategy() -> impl Strategy<Value = DeltaOp> {
    prop_oneof![
        3 => (0_u64..=1_500).prop_map(DeltaOp::Tick),
        5 => (-1_200.0_f32..=1_200.0, -1_200.0_f32..=1_200.0)
            .prop_map(|(dx, dy)| DeltaOp::MovePx { dx, dy }),
        1 => Just(DeltaOp::MoveNan),
        2 => (0_u8..=2, -5_i32..=600, -5_i32..=600, 0_u8..=12).prop_map(
            |(target_idx, tile_x, tile_y, facing_byte)| DeltaOp::Warp {
                target_idx,
                tile_x,
                tile_y,
                facing_byte,
            },
        ),
        2 => (-100_i32..=5_000).prop_map(DeltaOp::TamperStamina),
        1 => (1_i64..=999).prop_map(DeltaOp::TamperId),
        2 => (-50_i32..=15_000).prop_map(DeltaOp::SetHealth),
        1 => (101_i32..=5_000).prop_map(DeltaOp::MixedInventoryAndInvalidHealth),
        2 => (-2_i32..=8).prop_map(DeltaOp::SetFacing),
        3 => (0_u8..=2, any::<bool>()).prop_map(|(target_idx, tamper_name)| {
            DeltaOp::LocationMutate {
                target_idx,
                tamper_name,
            }
        }),
        1 => any::<i32>().prop_map(DeltaOp::TeamCheat),
        1 => (600_i32..=2600).prop_map(DeltaOp::WorldCheat),
    ]
}

fn prop_target_name(target_idx: u8, vip_id: &str) -> &str {
    match target_idx {
        0 => "Farm",
        1 => "Town",
        _ => vip_id,
    }
}

fn verify_prop_step_output(
    schema: &ProtocolSchema,
    out: &WorldStepOutput,
    before_player_rev: u64,
    after_player_rev: u64,
    before_loc_rev: Option<u64>,
    after_loc_rev: Option<u64>,
) -> Result<(), TestCaseError> {
    let rejected = out.events.iter().any(|e| {
        matches!(
            e,
            WorldEvent::DeltaRejected { .. }
                | WorldEvent::WarpRejected { .. }
                | WorldEvent::LocationPacketRejected { .. }
        )
    });
    if rejected {
        // Rejected operations must NEVER leak packets to peers or mutate revisions.
        prop_assert!(out.envelopes_for(SessionId(2)).is_empty());
        prop_assert_eq!(after_player_rev, before_player_rev);
        prop_assert_eq!(after_loc_rev, before_loc_rev);
    }
    let delta_codec = ProvisionalV16NetFieldsDeltaCodec::new();
    let loc_codec = ProvisionalV16LocationDeltaCodec::new();
    let warp_codec = ProvisionalV16WarpFarmerCodec::new();
    for env in out.envelopes_for(SessionId(1)) {
        match env.message_type {
            MessageType::FarmerDelta => {
                let decoded = delta_codec
                    .decode_delta_from_bytes(schema, FARMER_TYPE, &env.payload)
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                prop_assert!(!decoded.is_empty());
                if let Some(NetFieldValue::Opaque(b)) = decoded.get_by_name("inventory") {
                    prop_assert!(!b.is_empty());
                }
            }
            MessageType::LocationDelta => {
                let pkt = loc_codec
                    .decode_envelope(env)
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                let decoded = delta_codec
                    .decode_delta_from_bytes(schema, GAME_LOCATION_TYPE, &pkt.delta_payload)
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                prop_assert!(!decoded.is_empty());
            }
            MessageType::TeamDelta => {
                let decoded = delta_codec
                    .decode_delta_from_bytes(schema, FARMER_TEAM_TYPE, &env.payload)
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                prop_assert!(!decoded.is_empty());
            }
            MessageType::WorldDelta => {
                let decoded = delta_codec
                    .decode_delta_from_bytes(schema, NET_WORLD_STATE_TYPE, &env.payload)
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                prop_assert!(!decoded.is_empty());
            }
            MessageType::WarpFarmer => {
                let _ = warp_codec
                    .decode_envelope(env)
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn prop_send_and_verify(
    world: &mut World,
    schema: &ProtocolSchema,
    env: OutgoingMessage,
    watched_loc: Option<&LocationId>,
) -> Result<(), TestCaseError> {
    let before_player_rev = world
        .player_by_session(SessionId(1))
        .map_or(0, |p| p.revision);
    let before_loc_rev = watched_loc
        .and_then(|id| world.location_state(id))
        .map(LocationState::revision);
    let out = world
        .handle_client_envelope(SessionId(1), &env)
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
    let after_player_rev = world
        .player_by_session(SessionId(1))
        .map_or(0, |p| p.revision);
    let after_loc_rev = watched_loc
        .and_then(|id| world.location_state(id))
        .map(LocationState::revision);
    verify_prop_step_output(
        schema,
        &out,
        before_player_rev,
        after_player_rev,
        before_loc_rev,
        after_loc_rev,
    )
}

fn send_farmer_field_prop(
    world: &mut World,
    schema: &ProtocolSchema,
    client: &MockClient,
    field: &str,
    value: NetFieldValue,
) -> Result<(), TestCaseError> {
    let mut d = NetFieldsDelta::new(FARMER_TYPE);
    let _ = d.set_field(schema, field, value);
    let env =
        encode_farmer_env(schema, client, &d).map_err(|e| TestCaseError::fail(e.to_string()))?;
    prop_send_and_verify(world, schema, env, None)
}

fn send_prop_typed_delta<E: std::fmt::Display>(
    world: &mut World,
    schema: &ProtocolSchema,
    type_and_field: (&str, &str),
    value: NetFieldValue,
    build_env: impl FnOnce(Bytes) -> Result<OutgoingMessage, E>,
    watched_loc: Option<&LocationId>,
) -> Result<(), TestCaseError> {
    let mut d = NetFieldsDelta::new(type_and_field.0);
    let _ = d.set_field(schema, type_and_field.1, value);
    let bytes = ProvisionalV16NetFieldsDeltaCodec::new()
        .encode_delta_to_bytes(schema, &d)
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
    let env = build_env(bytes).map_err(|e| TestCaseError::fail(e.to_string()))?;
    prop_send_and_verify(world, schema, env, watched_loc)
}

fn send_prop_mixed_inventory_health(
    world: &mut World,
    schema: &ProtocolSchema,
    client: &MockClient,
    hp: i32,
) -> Result<(), TestCaseError> {
    let mut d = NetFieldsDelta::new(FARMER_TYPE);
    let _ = d.set_field(
        schema,
        "inventory",
        NetFieldValue::Opaque(Bytes::from_static(b"loot")),
    );
    let _ = d.set_field(schema, "health", NetFieldValue::Int32(hp));
    let env =
        encode_farmer_env(schema, client, &d).map_err(|e| TestCaseError::fail(e.to_string()))?;
    prop_send_and_verify(world, schema, env, None)
}

fn send_prop_position(
    world: &mut World,
    schema: &ProtocolSchema,
    client: &MockClient,
    x: f32,
    y: f32,
) -> Result<(), TestCaseError> {
    let d =
        build_position_delta(schema, x, y, None).map_err(|e| TestCaseError::fail(e.to_string()))?;
    let env =
        encode_farmer_env(schema, client, &d).map_err(|e| TestCaseError::fail(e.to_string()))?;
    prop_send_and_verify(world, schema, env, None)
}

fn apply_prop_delta_op(
    world: &mut World,
    schema: &ProtocolSchema,
    client: &MockClient,
    vip_id: &LocationId,
    op: DeltaOp,
) -> Result<(), TestCaseError> {
    match op {
        DeltaOp::Tick(dt) => {
            let _ = world
                .tick(dt)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
        }
        DeltaOp::MovePx { dx, dy } => {
            let (cx, cy) = world
                .player_by_session(SessionId(1))
                .map_or((0.0, 0.0), |p| (p.position_x, p.position_y));
            send_prop_position(world, schema, client, cx + dx, cy + dy)?;
        }
        DeltaOp::MoveNan => {
            send_prop_position(world, schema, client, f32::NAN, f32::INFINITY)?;
        }
        DeltaOp::Warp {
            target_idx,
            tile_x,
            tile_y,
            facing_byte,
        } => {
            let target = prop_target_name(target_idx, vip_id.as_str());
            let env = client
                .build_warp(
                    target,
                    tile_x,
                    tile_y,
                    FacingDirection::from_wire(facing_byte),
                    false,
                )
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_send_and_verify(world, schema, env, None)?;
        }
        DeltaOp::TamperStamina(v) => {
            send_farmer_field_prop(world, schema, client, "maxStamina", NetFieldValue::Int32(v))?;
        }
        DeltaOp::TamperId(id) => send_farmer_field_prop(
            world,
            schema,
            client,
            "uniqueMultiplayerID",
            NetFieldValue::Int64(id),
        )?,
        DeltaOp::SetHealth(hp) => {
            send_farmer_field_prop(world, schema, client, "health", NetFieldValue::Int32(hp))?;
        }
        DeltaOp::MixedInventoryAndInvalidHealth(hp) => {
            send_prop_mixed_inventory_health(world, schema, client, hp)?;
        }
        DeltaOp::SetFacing(f) => send_farmer_field_prop(
            world,
            schema,
            client,
            "facingDirection",
            NetFieldValue::Int32(f),
        )?,
        DeltaOp::LocationMutate {
            target_idx,
            tamper_name,
        } => {
            let target_str = prop_target_name(target_idx, vip_id.as_str());
            let target_loc =
                LocationId::new(target_str).map_err(|e| TestCaseError::fail(e.to_string()))?;
            let (name, val) = if tamper_name {
                ("name", NetFieldValue::String("Bad".to_owned()))
            } else {
                ("objects", NetFieldValue::Opaque(Bytes::from_static(b"ok")))
            };
            send_prop_typed_delta(
                world,
                schema,
                (GAME_LOCATION_TYPE, name),
                val,
                |b| client.build_location_delta(target_str, false, b),
                Some(&target_loc),
            )?;
        }
        DeltaOp::TeamCheat(m) => send_prop_typed_delta(
            world,
            schema,
            (FARMER_TEAM_TYPE, "sharedMoney"),
            NetFieldValue::Int32(m),
            |b| client.build_team_delta(b),
            None,
        )?,
        DeltaOp::WorldCheat(t) => send_prop_typed_delta(
            world,
            schema,
            (NET_WORLD_STATE_TYPE, "timeOfDay"),
            NetFieldValue::Int32(t),
            |b| client.build_world_delta(b),
            None,
        )?,
    }
    Ok(())
}

#[test]
fn custom_name_change_location_nan_and_spoofed_team_world_deltas() -> TestResult {
    let mut doc = synthetic_offline_document_1_6_15();
    if let Some(loc_schema) = doc
        .net_fields
        .iter_mut()
        .find(|t| t.type_name == GAME_LOCATION_TYPE)
    {
        let next_idx = loc_schema.registered_fields.len();
        loc_schema.registered_fields.push(NetFieldEntry {
            index: next_idx,
            name: "ambientLight".to_owned(),
            member_name: Some("ambientLight".to_owned()),
            declaring_type: Some(GAME_LOCATION_TYPE.to_owned()),
            net_type: Some("Netcode.NetFloat".to_owned()),
            value_type: Some("System.Single".to_owned()),
            resolution: FieldResolution::Field,
            source_method: "StardewValley.GameLocation.initNetFields".to_owned(),
        });
    }
    let schema = ProtocolSchema::from_document(doc, SchemaLimits::default())?;
    let cfg = farm_town_config()?
        .with_validation(DeltaValidationConfig::default().with_allow_client_name_change(true));
    let mut world = World::new(cfg, schema.clone())?;
    let p1 = join_client(&mut world, SessionId(1), 801, "OldName")?;

    // Valid client rename succeeds when allow_client_name_change = true.
    let mut rename = NetFieldsDelta::new(FARMER_TYPE);
    rename.set_field(&schema, "name", NetFieldValue::String("NewName".to_owned()))?;
    let _ =
        world.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &p1, &rename)?)?;
    assert_eq!(
        world.player_by_session(SessionId(1)).ok_or("P1")?.name,
        "NewName"
    );

    // Control-char or blank rename is rejected with rollback restoring "NewName".
    let mut bad_name = NetFieldsDelta::new(FARMER_TYPE);
    bad_name.set_field(
        &schema,
        "name",
        NetFieldValue::String("Bad\nName".to_owned()),
    )?;
    let bad_out =
        world.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &p1, &bad_name)?)?;
    assert_eq!(
        world.player_by_session(SessionId(1)).ok_or("P1")?.name,
        "NewName"
    );
    let rb = decode_farmer_delta(&schema, bad_out.envelopes_for(SessionId(1))[0])?;
    assert_eq!(
        rb.get_by_name("name"),
        Some(&NetFieldValue::String("NewName".to_owned()))
    );

    // LocationDelta with NaN NetFloat -> rejected + finite rollback (0.0).
    let mut nan_loc = NetFieldsDelta::new(GAME_LOCATION_TYPE);
    nan_loc.set_field(&schema, "ambientLight", NetFieldValue::Float32(f32::NAN))?;
    let nan_bytes =
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(&schema, &nan_loc)?;
    let nan_out = world.handle_client_envelope(
        SessionId(1),
        &p1.build_location_delta("Farm", false, nan_bytes)?,
    )?;
    assert!(matches!(
        nan_out.events.as_slice(),
        [WorldEvent::DeltaRejected {
            message_type: MessageType::LocationDelta,
            reason: DeltaRejectReason::NonFiniteValue { .. },
            rollback_sent: true,
            ..
        }]
    ));
    let (_, _, rb_loc) = decode_location_delta(&schema, nan_out.envelopes_for(SessionId(1))[0])?;
    assert_eq!(
        rb_loc.get_by_name("ambientLight"),
        Some(&NetFieldValue::Float32(0.0))
    );

    // Spoofed source_farmer_id on TeamDelta and WorldDelta -> hard SpoofedFarmerId error.
    let mut spoof_team = p1.build_team_delta(Bytes::new())?;
    spoof_team.source_farmer_id = 999;
    assert!(matches!(
        world.handle_client_envelope(SessionId(1), &spoof_team),
        Err(WorldError::SpoofedFarmerId { .. })
    ));
    let mut spoof_world = p1.build_world_delta(Bytes::new())?;
    spoof_world.source_farmer_id = 999;
    assert!(matches!(
        world.handle_client_envelope(SessionId(1), &spoof_world),
        Err(WorldError::SpoofedFarmerId { .. })
    ));
    Ok(())
}

#[test]
fn warp_invalid_facing_negative_coords_and_config_edge_validation() -> TestResult {
    // Config edge validation: spawn origin 0 must be inside bounds, default stats must be >= 1.
    assert!(
        DeltaValidationConfig::default()
            .with_coord_bounds(10, 500)
            .is_err()
    );
    let zero_hp = DeltaValidationConfig {
        default_farmer_health: 0,
        ..Default::default()
    };
    assert!(zero_hp.validate().is_err());
    let zero_items = DeltaValidationConfig {
        default_farmer_max_items: 0,
        ..Default::default()
    };
    assert!(zero_items.validate().is_err());

    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = World::new(farm_town_config()?, schema.clone())?;
    let p1 = join_client(&mut world, SessionId(1), 811, "Explorer")?;

    // WarpFarmer with unknown facing byte (9) -> WarpRejectReason::InvalidFacing + rollback.
    let bad_warp = p1.build_warp("Town", 1, 1, FacingDirection::Unknown(9), false)?;
    let bad_warp_out = world.handle_client_envelope(SessionId(1), &bad_warp)?;
    assert!(matches!(
        bad_warp_out.events.as_slice(),
        [WorldEvent::WarpRejected {
            reason: WarpRejectReason::InvalidFacing,
            ..
        }]
    ));
    let rec = world.player_by_session(SessionId(1)).ok_or("P1")?;
    assert_eq!(rec.facing, FacingDirection::Down);
    assert_eq!(rec.location.as_str(), "Farm");

    // Negative coordinates within [-64, 32768] floor cleanly to tile -1; -65 is rejected.
    let neg_ok = build_position_delta(&schema, -32.0, -64.0, None)?;
    let _ =
        world.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &p1, &neg_ok)?)?;
    let rec_neg = world.player_by_session(SessionId(1)).ok_or("P1")?;
    assert_eq!((rec_neg.tile_x, rec_neg.tile_y), (-1, -1));

    let neg_oob = build_position_delta(&schema, -65.0, 0.0, None)?;
    let neg_out =
        world.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &p1, &neg_oob)?)?;
    assert!(matches!(
        neg_out.events.as_slice(),
        [WorldEvent::DeltaRejected {
            reason: DeltaRejectReason::CoordinatesOutOfBounds { x_px: -65, y_px: 0 },
            rollback_sent: true,
            ..
        }]
    ));
    Ok(())
}

fn schema_with_extended_farmer_stats() -> Result<ProtocolSchema, Box<dyn std::error::Error>> {
    let mut doc = synthetic_offline_document_1_6_15();
    doc.net_fields.push(NetFieldsTypeSchema {
        type_name: "StardewValley.TestWalletNested".to_owned(),
        base_type: None,
        net_fields_member: Some("NetFields".to_owned()),
        extraction_method: ExtractionMethod::IlCtor,
        inheritance_chain: vec!["StardewValley.TestWalletNested".to_owned()],
        registered_fields: vec![NetFieldEntry {
            index: 0,
            name: "money".to_owned(),
            member_name: Some("money".to_owned()),
            declaring_type: Some("StardewValley.TestWalletNested".to_owned()),
            net_type: Some("Netcode.NetInt".to_owned()),
            value_type: Some("System.Int32".to_owned()),
            resolution: FieldResolution::Field,
            source_method: "TestWalletNested.initNetFields".to_owned(),
        }],
        declared_net_fields: Vec::new(),
        warnings: Vec::new(),
    });
    if let Some(farmer) = doc
        .net_fields
        .iter_mut()
        .find(|t| t.type_name == FARMER_TYPE)
    {
        for (name, net_type, val_type) in [
            ("maxHealth", "Netcode.NetInt", Some("System.Int32")),
            ("maxItems", "Netcode.NetInt", Some("System.Int32")),
            ("farmingLevel", "Netcode.NetInt", Some("System.Int32")),
            ("extraDouble", "Netcode.NetDouble", Some("System.Double")),
            ("hiddenWallet", "StardewValley.TestWalletNested", None),
        ] {
            let idx = farmer.registered_fields.len();
            farmer.registered_fields.push(NetFieldEntry {
                index: idx,
                name: name.to_owned(),
                member_name: Some(name.to_owned()),
                declaring_type: Some(FARMER_TYPE.to_owned()),
                net_type: Some(net_type.to_owned()),
                value_type: val_type.map(str::to_owned),
                resolution: FieldResolution::Field,
                source_method: "StardewValley.Farmer.initNetFields".to_owned(),
            });
        }
    }
    Ok(ProtocolSchema::from_document(doc, SchemaLimits::default())?)
}

#[test]
fn protected_farmer_stats_override_and_recursive_money_float64_guards() -> TestResult {
    let schema = schema_with_extended_farmer_stats()?;
    let mut vcfg = DeltaValidationConfig::default();
    vcfg.protected_farmer_fields.push("isSitting".to_owned());
    let mut world = World::new(farm_town_config()?.with_validation(vcfg), schema.clone())?;
    let p1 = join_client(&mut world, SessionId(1), 821, "StatCheck")?;

    // Protected defaults restore real starting values (maxHealth=100, maxItems=12, farmingLevel=0),
    // never zeroing out maxHealth/maxItems!
    let mut stats = NetFieldsDelta::new(FARMER_TYPE);
    stats.set_field(&schema, "maxHealth", NetFieldValue::Int32(999))?;
    stats.set_field(&schema, "maxItems", NetFieldValue::Int32(36))?;
    stats.set_field(&schema, "farmingLevel", NetFieldValue::Int32(10))?;
    let out =
        world.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &p1, &stats)?)?;
    let rb = decode_farmer_delta(&schema, out.envelopes_for(SessionId(1))[0])?;
    assert_eq!(
        rb.get_by_name("maxHealth"),
        Some(&NetFieldValue::Int32(DEFAULT_FARMER_MAX_HEALTH))
    );
    assert_eq!(
        rb.get_by_name("maxItems"),
        Some(&NetFieldValue::Int32(DEFAULT_FARMER_MAX_ITEMS))
    );
    assert_eq!(
        rb.get_by_name("farmingLevel"),
        Some(&NetFieldValue::Int32(0))
    );

    // Custom override in protected_farmer_fields (`isSitting`) is enforced BEFORE mutable branch!
    let mut sit = NetFieldsDelta::new(FARMER_TYPE);
    sit.set_field(&schema, "isSitting", NetFieldValue::Bool(true))?;
    let sit_out =
        world.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &p1, &sit)?)?;
    assert!(matches!(
        sit_out.events.as_slice(),
        [WorldEvent::DeltaRejected {
            reason: DeltaRejectReason::ProtectedFieldMutation { .. },
            rollback_sent: true,
            ..
        }]
    ));

    // Float64 NaN and nested `money` field are caught recursively.
    let mut f64_bad = NetFieldsDelta::new(FARMER_TYPE);
    f64_bad.set_field(&schema, "extraDouble", NetFieldValue::Float64(f64::NAN))?;
    let f64_out =
        world.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &p1, &f64_bad)?)?;
    assert!(matches!(
        f64_out.events.as_slice(),
        [WorldEvent::DeltaRejected {
            reason: DeltaRejectReason::NonFiniteValue { .. },
            ..
        }]
    ));

    let mut nested_money = NetFieldsDelta::new("StardewValley.TestWalletNested");
    nested_money.set_field(&schema, "money", NetFieldValue::Int32(50_000))?;
    let mut wrap = NetFieldsDelta::new(FARMER_TYPE);
    wrap.set_field(
        &schema,
        "hiddenWallet",
        NetFieldValue::Nested(Box::new(nested_money)),
    )?;
    let money_out =
        world.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &p1, &wrap)?)?;
    assert!(matches!(
        money_out.events.as_slice(),
        [WorldEvent::DeltaRejected {
            reason: DeltaRejectReason::DirectMoneyTampering { .. },
            ..
        }]
    ));
    Ok(())
}

fn schema_with_nested_depth_two_and_shadowed_tag()
-> Result<(ProtocolSchema, usize, usize), Box<dyn std::error::Error>> {
    let mut doc = synthetic_offline_document_1_6_15();
    let mk_field = |idx: usize, name: &str, ty: &str, nt: &str| NetFieldEntry {
        index: idx,
        name: name.to_owned(),
        member_name: Some(name.to_owned()),
        declaring_type: Some(ty.to_owned()),
        net_type: Some(nt.to_owned()),
        value_type: None,
        resolution: FieldResolution::Field,
        source_method: format!("{ty}.initNetFields"),
    };
    doc.net_fields.push(NetFieldsTypeSchema {
        type_name: "StardewValley.TestLeaf".to_owned(),
        base_type: None,
        net_fields_member: Some("NetFields".to_owned()),
        extraction_method: ExtractionMethod::IlCtor,
        inheritance_chain: vec!["StardewValley.TestLeaf".to_owned()],
        registered_fields: vec![
            mk_field(0, "a", "StardewValley.TestLeaf", "Netcode.NetInt"),
            mk_field(1, "b", "StardewValley.TestLeaf", "Netcode.NetInt"),
            mk_field(2, "badFloat", "StardewValley.TestLeaf", "Netcode.NetFloat"),
        ],
        declared_net_fields: Vec::new(),
        warnings: Vec::new(),
    });
    doc.net_fields.push(NetFieldsTypeSchema {
        type_name: "StardewValley.TestOuter".to_owned(),
        base_type: None,
        net_fields_member: Some("NetFields".to_owned()),
        extraction_method: ExtractionMethod::IlCtor,
        inheritance_chain: vec!["StardewValley.TestOuter".to_owned()],
        registered_fields: vec![mk_field(
            0,
            "inner",
            "StardewValley.TestOuter",
            "StardewValley.TestLeaf",
        )],
        declared_net_fields: Vec::new(),
        warnings: Vec::new(),
    });
    let mut idx_tag_str = 0;
    let mut idx_tag_int = 0;
    if let Some(loc) = doc
        .net_fields
        .iter_mut()
        .find(|t| t.type_name == GAME_LOCATION_TYPE)
    {
        let idx_outer = loc.registered_fields.len();
        loc.registered_fields.push(mk_field(
            idx_outer,
            "outer",
            GAME_LOCATION_TYPE,
            "StardewValley.TestOuter",
        ));
        idx_tag_str = loc.registered_fields.len();
        loc.registered_fields.push(mk_field(
            idx_tag_str,
            "tag",
            GAME_LOCATION_TYPE,
            "Netcode.NetString",
        ));
        idx_tag_int = loc.registered_fields.len();
        loc.registered_fields.push(mk_field(
            idx_tag_int,
            "tag",
            "StardewValley.DerivedLocation",
            "Netcode.NetInt",
        ));
    }
    Ok((
        ProtocolSchema::from_document(doc, SchemaLimits::default())?,
        idx_tag_str,
        idx_tag_int,
    ))
}

#[test]
fn nested_partial_merge_depth_two_and_shadowed_index_rollback() -> TestResult {
    let (schema, _idx_tag_str, idx_tag_int) = schema_with_nested_depth_two_and_shadowed_tag()?;
    let mut world = World::new(farm_town_config()?, schema.clone())?;
    let p1 = join_client(&mut world, SessionId(1), 831, "Builder")?;
    let codec = ProvisionalV16NetFieldsDeltaCodec::new();

    let send_leaf = |w: &mut World,
                     leaf: NetFieldsDelta|
     -> Result<WorldStepOutput, Box<dyn std::error::Error>> {
        let mut outer = NetFieldsDelta::new("StardewValley.TestOuter");
        outer.set_field(&schema, "inner", NetFieldValue::Nested(Box::new(leaf)))?;
        let mut loc = NetFieldsDelta::new(GAME_LOCATION_TYPE);
        loc.set_field(&schema, "outer", NetFieldValue::Nested(Box::new(outer)))?;
        let bytes = codec.encode_delta_to_bytes(&schema, &loc)?;
        Ok(w.handle_client_envelope(
            SessionId(1),
            &p1.build_location_delta("Farm", false, bytes)?,
        )?)
    };

    // Delta 1 sets outer.inner.a = 10; Delta 2 partially updates ONLY outer.inner.b = 20.
    let mut leaf1 = NetFieldsDelta::new("StardewValley.TestLeaf");
    leaf1.set_field(&schema, "a", NetFieldValue::Int32(10))?;
    let _ = send_leaf(&mut world, leaf1)?;

    let mut leaf2 = NetFieldsDelta::new("StardewValley.TestLeaf");
    leaf2.set_field(&schema, "b", NetFieldValue::Int32(20))?;
    let _ = send_leaf(&mut world, leaf2)?;

    // Delta 3 tries outer.inner.a = 999 + badFloat = NaN -> rejected; rollback MUST restore a = 10!
    let mut leaf3 = NetFieldsDelta::new("StardewValley.TestLeaf");
    leaf3.set_field(&schema, "a", NetFieldValue::Int32(999))?;
    leaf3.set_field(&schema, "badFloat", NetFieldValue::Float32(f32::NAN))?;
    let bad_out = send_leaf(&mut world, leaf3)?;
    let (_, _, rb_loc) = decode_location_delta(&schema, bad_out.envelopes_for(SessionId(1))[0])?;
    let Some(NetFieldValue::Nested(rb_outer)) = rb_loc.get_by_name("outer") else {
        return Err("missing outer rollback".into());
    };
    let Some(NetFieldValue::Nested(rb_leaf)) = rb_outer.get_by_name("inner") else {
        return Err("missing inner rollback".into());
    };
    assert_eq!(rb_leaf.get_by_name("a"), Some(&NetFieldValue::Int32(10)));
    assert_eq!(
        rb_leaf.get_by_name("badFloat"),
        Some(&NetFieldValue::Float32(0.0))
    );

    // Shadowed field name `"tag"`: set index `idx_tag_int` (NetInt) to 42, then reject a follow-up
    // edit via policy hook -> rollback restores `idx_tag_int` as Int32(42) without type mismatch!
    let mut tag_ok = NetFieldsDelta::new(GAME_LOCATION_TYPE);
    tag_ok.set_field_by_index(&schema, idx_tag_int, NetFieldValue::Int32(42))?;
    let _ = world.handle_client_envelope(
        SessionId(1),
        &p1.build_location_delta(
            "Farm",
            false,
            codec.encode_delta_to_bytes(&schema, &tag_ok)?,
        )?,
    )?;
    let mut tag_bad = NetFieldsDelta::new(GAME_LOCATION_TYPE);
    tag_bad.set_field_by_index(&schema, idx_tag_int, NetFieldValue::Int32(99))?;
    let mut deny_farm = DenyRegionHook {
        deny_sitting: false,
        deny_location: "Farm".to_owned(),
        deny_warp_target: String::new(),
        invocations: 0,
    };
    let tag_out = world.handle_client_envelope_with_hook(
        SessionId(1),
        &p1.build_location_delta(
            "Farm",
            false,
            codec.encode_delta_to_bytes(&schema, &tag_bad)?,
        )?,
        &mut deny_farm,
    )?;
    let (_, _, rb_tag) = decode_location_delta(&schema, tag_out.envelopes_for(SessionId(1))[0])?;
    assert_eq!(
        rb_tag.get_by_index(idx_tag_int),
        Some(&NetFieldValue::Int32(42))
    );
    Ok(())
}

#[test]
fn c2_warp_farmer_anti_bypass_same_location_cooldown_and_budget() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = World::new(farm_town_config()?, schema.clone())?;
    let p1 = join_client(&mut world, SessionId(1), 901, "Runner")?;
    let _p2 = join_client(&mut world, SessionId(2), 902, "Peer")?;

    // 1. Default policy rejects client same-location WarpFarmer teleport bypass (C2).
    let tp = p1.build_warp("Farm", 156, 156, FacingDirection::Down, false)?;
    let tp_out = world.handle_client_envelope(SessionId(1), &tp)?;
    assert!(tp_out.envelopes_for(SessionId(2)).is_empty());
    assert!(matches!(
        tp_out.events.as_slice(),
        [WorldEvent::WarpRejected {
            reason: WarpRejectReason::SameLocationWarpDisallowed,
            ..
        }]
    ));
    assert_eq!(
        world
            .player_by_session(SessionId(1))
            .map(|p| (p.tile_x, p.tile_y)),
        Some((0, 0))
    );

    // 2. Cross-location warp succeeds, but immediate follow-up warp at dt=0 hits cooldown.
    let to_town = p1.build_warp("Town", 5, 5, FacingDirection::Right, false)?;
    let ok_out = world.handle_client_envelope(SessionId(1), &to_town)?;
    assert!(
        ok_out
            .events
            .iter()
            .any(|e| matches!(e, WorldEvent::PlayerWarped { .. }))
    );
    let fast_back = p1.build_warp("Farm", 2, 2, FacingDirection::Up, false)?;
    let cd_out = world.handle_client_envelope(SessionId(1), &fast_back)?;
    assert!(cd_out.envelopes_for(SessionId(2)).is_empty());
    assert!(matches!(
        cd_out.events.as_slice(),
        [WorldEvent::WarpRejected {
            reason: WarpRejectReason::WarpCooldownActive,
            ..
        }]
    ));
    let _ = world.tick(250)?;
    let back_out = world.handle_client_envelope(SessionId(1), &fast_back)?;
    assert!(
        back_out
            .events
            .iter()
            .any(|e| matches!(e, WorldEvent::PlayerWarped { .. }))
    );

    // 3. Even with allow_client_same_location_warp = true & cooldown = 0, client WarpFarmer at
    // dt = 0 must NEVER refill depleted movement_budget_px; and warp clears stale field_values (L4).
    let loose_cfg = farm_town_config()?.with_validation(
        DeltaValidationConfig::default()
            .with_allow_client_same_location_warp(true)
            .with_min_client_warp_interval_ms(0)?,
    );
    let mut loose = World::new(loose_cfg, schema.clone())?;
    let c1 = join_client(&mut loose, SessionId(1), 903, "Sprinter")?;
    let move1 = build_position_delta(&schema, 180.0, 0.0, None)?;
    let _ =
        loose.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &c1, &move1)?)?;
    assert!(
        loose
            .player_by_session(SessionId(1))
            .ok_or("missing Sprinter")?
            .field_values()
            .values()
            .any(|v| matches!(v, NetFieldValue::Nested(_)))
    );

    // Client warp at dt=0 leaves budget depleted (~12 px) and clears stale position field_values.
    let w_same = c1.build_warp("Farm", 3, 3, FacingDirection::Left, false)?;
    let _ = loose.handle_client_envelope(SessionId(1), &w_same)?;
    let after_w = loose.player_by_session(SessionId(1)).ok_or("Sprinter")?;
    assert!(after_w.field_values().is_empty());
    let (wx, wy) = (after_w.position_x, after_w.position_y);

    // Attempt 120 px burst at dt=0 after client warp -> MUST still be rejected by SpeedLimitExceeded.
    let move2 = build_position_delta(&schema, wx + 120.0, wy, None)?;
    let cheat_out =
        loose.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &c1, &move2)?)?;
    assert!(matches!(
        cheat_out.events.as_slice(),
        [WorldEvent::DeltaRejected {
            reason: DeltaRejectReason::SpeedLimitExceeded { .. },
            ..
        }]
    ));

    // Server-authoritative warp DOES reset the movement budget cleanly.
    let _ = loose.warp_player(SessionId(1), loc_id("Town")?, 2, 2, FacingDirection::Down)?;
    let (sx, sy) = loose
        .player_by_session(SessionId(1))
        .map(|p| (p.position_x, p.position_y))
        .ok_or("Sprinter")?;
    let move3 = build_position_delta(&schema, sx + 120.0, sy, None)?;
    let ok_after_srv =
        loose.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &c1, &move3)?)?;
    assert!(
        !ok_after_srv
            .events
            .iter()
            .any(|e| matches!(e, WorldEvent::DeltaRejected { .. }))
    );
    Ok(())
}

#[test]
fn h1_h2_health_max_cap_team_money_rollback_and_no_fake_opaque() -> TestResult {
    // Add vanilla `"money"` field on FarmerTeam to verify H2 money rollback.
    let mut doc = synthetic_offline_document_1_6_15();
    if let Some(team) = doc
        .net_fields
        .iter_mut()
        .find(|t| t.type_name == FARMER_TEAM_TYPE)
    {
        let idx = team.registered_fields.len();
        team.registered_fields.push(NetFieldEntry {
            index: idx,
            name: "money".to_owned(),
            member_name: Some("money".to_owned()),
            declaring_type: Some(FARMER_TEAM_TYPE.to_owned()),
            net_type: Some("Netcode.NetInt".to_owned()),
            value_type: Some("System.Int32".to_owned()),
            resolution: FieldResolution::Field,
            source_method: "StardewValley.FarmerTeam.initNetFields".to_owned(),
        });
    }
    let schema = ProtocolSchema::from_document(doc, SchemaLimits::default())?;

    // H1: config rejects default_farmer_health > default_farmer_max_health.
    let bad_health_cfg = DeltaValidationConfig {
        default_farmer_health: 150,
        default_farmer_max_health: 100,
        ..DeltaValidationConfig::default()
    };
    assert!(bad_health_cfg.validate().is_err());

    let cfg = farm_town_config()?.with_wallet(TeamWalletConfig {
        use_separate_wallets: false,
        shared_money: 777,
    });
    let mut world = World::new(cfg, schema.clone())?;
    let p1 = join_client(&mut world, SessionId(1), 911, "Alice")?;
    let _p2 = join_client(&mut world, SessionId(2), 912, "Bob")?;

    // H1 + H2: mixed FarmerDelta sets health=500 (> player.max_health=100) and unhydrated Opaque
    // inventory -> rejected with StatOutOfBounds; rollback restores health=100 and MUST NOT
    // fabricate a 0-byte Opaque inventory entry.
    let mut bad_farmer = NetFieldsDelta::new(FARMER_TYPE);
    bad_farmer.set_field(&schema, "health", NetFieldValue::Int32(500))?;
    bad_farmer.set_field(
        &schema,
        "inventory",
        NetFieldValue::Opaque(Bytes::from_static(b"dupe_sword")),
    )?;
    let f_out = world
        .handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &p1, &bad_farmer)?)?;
    assert!(f_out.envelopes_for(SessionId(2)).is_empty());
    assert!(matches!(
        f_out.events.as_slice(),
        [WorldEvent::DeltaRejected {
            reason: DeltaRejectReason::InvalidFieldValue { field, .. },
            rollback_sent: true,
            ..
        }] if field == "health"
    ));
    let rb_f = decode_farmer_delta(&schema, f_out.envelopes_for(SessionId(1))[0])?;
    assert_eq!(rb_f.get_by_name("health"), Some(&NetFieldValue::Int32(100)));
    assert!(rb_f.get_by_name("inventory").is_none());

    // H2: TeamDelta tampering `"money"` rolls back to authoritative shared_money (777), NOT 0.
    let mut bad_team = NetFieldsDelta::new(FARMER_TEAM_TYPE);
    bad_team.set_field(&schema, "money", NetFieldValue::Int32(999_999))?;
    let team_bytes =
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(&schema, &bad_team)?;
    let t_out = world.handle_client_envelope(SessionId(1), &p1.build_team_delta(team_bytes)?)?;
    let rb_t = ProvisionalV16NetFieldsDeltaCodec::new().decode_delta_from_bytes(
        &schema,
        FARMER_TEAM_TYPE,
        &t_out.envelopes_for(SessionId(1))[0].payload,
    )?;
    assert_eq!(rb_t.get_by_name("money"), Some(&NetFieldValue::Int32(777)));
    Ok(())
}

#[derive(Debug)]
struct DenyLocationMsgHook;

impl DeltaPolicyHook for DenyLocationMsgHook {
    fn validate_location_message(
        &mut self,
        _ctx: &DeltaValidationContext<'_>,
        _message: &LocationMessage,
    ) -> DeltaDecision {
        DeltaDecision::Reject {
            reason: "chat/emote blocked in zone".to_owned(),
        }
    }
}

#[test]
fn h3_m8_day_transition_blocks_warps_deltas_messages_and_kick_and_msg_hook() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = World::new(farm_town_config()?, schema.clone())?;
    let p1 = join_client(&mut world, SessionId(1), 921, "One")?;
    let p2 = join_client(&mut world, SessionId(2), 922, "Two")?;

    // M8: DeltaPolicyHook::validate_location_message rejects LocationMessage without peer leak.
    let mut msg_hook = DenyLocationMsgHook;
    let loc_msg = p1.build_location_message("Farm", false, Bytes::from_static(b"hi"))?;
    let hook_out = world.handle_client_envelope_with_hook(SessionId(1), &loc_msg, &mut msg_hook)?;
    assert!(hook_out.envelopes_for(SessionId(2)).is_empty());
    assert!(matches!(
        hook_out.events.as_slice(),
        [WorldEvent::LocationPacketRejected {
            reason: LocationPacketRejectReason::RejectedByPolicy,
            ..
        }]
    ));

    // H3: start day-transition barrier -> WarpFarmer, FarmerDelta, LocationDelta, LocationMessage
    // are ALL rejected with DayTransitionInProgress while AwaitingParticipants.
    let _ = world.begin_day_transition(Some(false))?;
    assert!(world.day_sync().is_transitioning());

    let warp_out = world.handle_client_envelope(
        SessionId(1),
        &p1.build_warp("Town", 2, 2, FacingDirection::Down, false)?,
    )?;
    assert!(matches!(
        warp_out.events.as_slice(),
        [WorldEvent::WarpRejected {
            reason: WarpRejectReason::DayTransitionInProgress,
            ..
        }]
    ));

    let f_delta = build_position_delta(&schema, 20.0, 20.0, None)?;
    let f_out =
        world.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &p1, &f_delta)?)?;
    assert!(matches!(
        f_out.events.as_slice(),
        [WorldEvent::DeltaRejected {
            message_type: MessageType::FarmerDelta,
            reason: DeltaRejectReason::DayTransitionInProgress,
            ..
        }]
    ));

    let mut l_delta = NetFieldsDelta::new(GAME_LOCATION_TYPE);
    l_delta.set_field(
        &schema,
        "objects",
        NetFieldValue::Opaque(Bytes::from_static(b"x")),
    )?;
    let l_bytes =
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(&schema, &l_delta)?;
    let l_out = world.handle_client_envelope(
        SessionId(1),
        &p1.build_location_delta("Farm", false, l_bytes)?,
    )?;
    assert!(matches!(
        l_out.events.as_slice(),
        [WorldEvent::DeltaRejected {
            message_type: MessageType::LocationDelta,
            reason: DeltaRejectReason::DayTransitionInProgress,
            ..
        }]
    ));

    let m_out = world.handle_client_envelope(SessionId(1), &loc_msg)?;
    assert!(matches!(
        m_out.events.as_slice(),
        [WorldEvent::LocationPacketRejected {
            reason: LocationPacketRejectReason::DayTransitionInProgress,
            ..
        }]
    ));

    // M8: P1 ACKs; kicking online P2 sends ForceKick(23) + DisconnectSession, evicts from AOI,
    // and immediately completes the day-transition barrier.
    let _ = world.handle_client_envelope(SessionId(1), &p1.build_new_day_ack(1)?)?;
    assert!(world.day_sync().is_transitioning());
    let kick_out = world.kick_online_player(SessionId(2), Some("moderator kick".to_owned()))?;
    assert!(kick_out.envelopes_for(SessionId(2)).iter().any(|e| {
        e.message_type == MessageType::ForceKick && e.source_farmer_id == world.host().farmer_id().0
    }));
    assert!(kick_out.actions.iter().any(|a| matches!(
        a,
        WorldAction::DisconnectSession {
            session_id: SessionId(2),
            ..
        }
    )));
    assert!(world.player_by_session(SessionId(2)).is_none());
    assert_eq!(world.aoi().tracked_session_count(), 1);
    assert!(!world.day_sync().is_transitioning());
    assert_eq!(world.clock().date().day_of_month, 2);
    let _ = p2;
    Ok(())
}

proptest! {
    #[test]
    fn prop_delta_validation_preserves_state_invariants_under_mixed_and_malicious_ops(
        ops in prop::collection::vec(delta_op_strategy(), 1..60),
    ) {
        let schema = ProtocolSchema::synthetic_offline_1_6_15();
        let cfg = DeltaValidationConfig::default();
        let world_cfg = farm_town_config()
            .map_err(|e| TestCaseError::fail(e.to_string()))?
            .with_validation(cfg.clone());
        let mut world = World::new(world_cfg, schema.clone())
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let client = join_client(&mut world, SessionId(1), 777, "Fuzzer")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let _peer = join_client(&mut world, SessionId(2), 778, "Observer")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let (vip_id, _) = world
            .create_interior_instance(
                InteriorInstanceSpec::new(LocationId::new("FarmHouse").map_err(|e| TestCaseError::fail(e.to_string()))?)
                    .with_owner(FarmerId(999)),
            )
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        for op in ops {
            apply_prop_delta_op(&mut world, &schema, &client, &vip_id, op)?;
            let p = world
                .player_by_session(SessionId(1))
                .ok_or_else(|| TestCaseError::fail("player vanished"))?;
            prop_assert!(p.position_x.is_finite());
            prop_assert!(p.position_y.is_finite());
            prop_assert!(p.position_x >= cfg.min_coord_px as f32);
            prop_assert!(p.position_x <= cfg.max_coord_px as f32);
            prop_assert!(p.position_y >= cfg.min_coord_px as f32);
            prop_assert!(p.position_y <= cfg.max_coord_px as f32);
            prop_assert_eq!(p.farmer_id, FarmerId(777));
            prop_assert_eq!(p.max_stamina, cfg.default_farmer_max_stamina);
            prop_assert_eq!(p.name.as_str(), "Fuzzer");
            prop_assert!((0..=p.max_health).contains(&p.health));
            prop_assert!(p.facing.to_wire() <= 3);
            prop_assert!(
                p.movement_budget_px.is_finite()
                    && (0.0..=f64::from(cfg.max_single_step_px)).contains(&p.movement_budget_px)
            );
            // Guest (FarmerId 777) must NEVER be able to mutate private instance owned by 999.
            prop_assert_eq!(
                world.location_state(&vip_id).map(LocationState::revision),
                Some(0)
            );
        }
    }
}

fn schema_with_is_structure_and_int64_team() -> Result<ProtocolSchema, Box<dyn std::error::Error>> {
    let mut doc = synthetic_offline_document_1_6_15();
    if let Some(loc) = doc
        .net_fields
        .iter_mut()
        .find(|t| t.type_name == GAME_LOCATION_TYPE)
    {
        let idx = loc.registered_fields.len();
        loc.registered_fields.push(NetFieldEntry {
            index: idx,
            name: "isStructure".to_owned(),
            member_name: Some("isStructure".to_owned()),
            declaring_type: Some(GAME_LOCATION_TYPE.to_owned()),
            net_type: Some("Netcode.NetBool".to_owned()),
            value_type: Some("System.Boolean".to_owned()),
            resolution: FieldResolution::Field,
            source_method: "StardewValley.GameLocation.initNetFields".to_owned(),
        });
    }
    if let Some(team) = doc
        .net_fields
        .iter_mut()
        .find(|t| t.type_name == FARMER_TEAM_TYPE)
    {
        team.registered_fields
            .retain(|f| f.name != "sharedMoney" && f.name != "useSeparateWallets");
        let idx0 = team.registered_fields.len();
        team.registered_fields.push(NetFieldEntry {
            index: idx0,
            name: "money".to_owned(),
            member_name: Some("money".to_owned()),
            declaring_type: Some(FARMER_TEAM_TYPE.to_owned()),
            net_type: Some("Netcode.NetLong".to_owned()),
            value_type: Some("System.Int64".to_owned()),
            resolution: FieldResolution::Field,
            source_method: "StardewValley.FarmerTeam.initNetFields".to_owned(),
        });
        team.registered_fields.push(NetFieldEntry {
            index: idx0 + 1,
            name: "individualMoney".to_owned(),
            member_name: Some("individualMoney".to_owned()),
            declaring_type: Some(FARMER_TEAM_TYPE.to_owned()),
            net_type: Some("Netcode.NetLongDictionary<System.Int64>".to_owned()),
            value_type: Some("System.Int64".to_owned()),
            resolution: FieldResolution::Field,
            source_method: "StardewValley.FarmerTeam.initNetFields".to_owned(),
        });
        for (i, f) in team.registered_fields.iter_mut().enumerate() {
            f.index = i;
        }
    }
    Ok(ProtocolSchema::from_document(doc, SchemaLimits::default())?)
}

#[test]
fn reaudit_low_is_structure_protected_msg_metrics_int64_team_and_rejoin_reset() -> TestResult {
    let schema = schema_with_is_structure_and_int64_team()?;
    let cfg = farm_town_config()?.with_wallet(TeamWalletConfig {
        use_separate_wallets: false,
        shared_money: 321,
    });
    let mut world = World::new(cfg, schema.clone())?;
    let p1 = join_client(&mut world, SessionId(1), 951, "Tester")?;

    // Low 1: GameLocation.isStructure is rejected as ProtectedFieldMutation and rolled back.
    let mut bad_loc = NetFieldsDelta::new(GAME_LOCATION_TYPE);
    bad_loc.set_field(&schema, "isStructure", NetFieldValue::Bool(true))?;
    let l_bytes =
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(&schema, &bad_loc)?;
    let l_out = world.handle_client_envelope(
        SessionId(1),
        &p1.build_location_delta("Farm", false, l_bytes)?,
    )?;
    assert!(matches!(
        l_out.events.as_slice(),
        [WorldEvent::DeltaRejected {
            reason: DeltaRejectReason::ProtectedFieldMutation { field },
            rollback_sent: true,
            ..
        }] if field == "isStructure"
    ));

    // Low 4: TeamDelta with unhydrated Opaque individualMoney triggers Int64 money fallback (321).
    let mut bad_team = NetFieldsDelta::new(FARMER_TEAM_TYPE);
    bad_team.set_field(
        &schema,
        "individualMoney",
        NetFieldValue::Opaque(Bytes::from_static(b"hack")),
    )?;
    let t_bytes =
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(&schema, &bad_team)?;
    let t_out = world.handle_client_envelope(SessionId(1), &p1.build_team_delta(t_bytes)?)?;
    let rb_team = ProvisionalV16NetFieldsDeltaCodec::new().decode_delta_from_bytes(
        &schema,
        FARMER_TEAM_TYPE,
        &t_out.envelopes_for(SessionId(1))[0].payload,
    )?;
    assert_eq!(
        rb_team.get_by_name("money"),
        Some(&NetFieldValue::Int64(321))
    );

    // Low 2: RejectedByPolicy preserves Scoped target_location and does NOT bump cross_location_mismatches_rejected.
    let mut msg_hook = DenyLocationMsgHook;
    let loc_msg = p1.build_location_message("Farm", false, Bytes::from_static(b"hi"))?;
    let m_out = world.handle_client_envelope_with_hook(SessionId(1), &loc_msg, &mut msg_hook)?;
    assert_eq!(world.aoi_metrics().cross_location_mismatches_rejected, 0);
    assert!(matches!(
        m_out.events.as_slice(),
        [WorldEvent::LocationPacketRejected {
            target_location: Some(target),
            reason: LocationPacketRejectReason::RejectedByPolicy,
            ..
        }] if target == "Farm"
    ));

    // Low 3: Rejoin with reset_position_to_spawn clears stale position/facingDirection in field_values.
    let (inst, _) = world.create_interior_instance(
        InteriorInstanceSpec::new(loc_id("FarmHouse")?).with_auto_cleanup_when_empty(true),
    )?;
    let _ = world.warp_player(SessionId(1), inst, 3, 3, FacingDirection::Left)?;
    let move_d = build_position_delta(&schema, 210.0, 210.0, None)?;
    let _ =
        world.handle_client_envelope(SessionId(1), &encode_farmer_env(&schema, &p1, &move_d)?)?;
    assert!(
        !world
            .player_by_session(SessionId(1))
            .ok_or("P1")?
            .field_values()
            .is_empty()
    );
    let _ = world.on_session_disconnected(SessionId(1)); // auto-cleans inst
    let _p1_re = join_client(&mut world, SessionId(2), 951, "Tester")?;
    let re = world.player_by_session(SessionId(2)).ok_or("P1 rejoin")?;
    assert_eq!(re.location.as_str(), "Farm");
    assert!(re.field_values().is_empty());
    Ok(())
}
