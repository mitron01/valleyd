//! Integration, end-to-end, and property-based tests for Stardew Valley 1.6.15
//! `DiscoveryResponse` payload, handshake packets (`9`, `2`, `1`, `3`), Sans-I/O
//! `ServerHandshakeMachine`, and deterministic `MockClient` (`M2.5`).

use bytes::Bytes;
use proptest::prelude::*;
use sdv_protocol::binary::{BinaryError, BinaryReader, BinaryWriter};
use sdv_protocol::chat::{ChatMessage, ChatMessageCodec, LanguageCode, ProvisionalV16ChatCodec};
use sdv_protocol::envelope::{
    EnvelopeCodec, EnvelopeLimits, MessageType, OutgoingMessage, ProvisionalV16EnvelopeCodec,
};
use sdv_protocol::handshake::{
    AvailableFarmhands, AvailableFarmhandsCodec, DiscoveryLimits, DiscoveryPayload,
    DiscoveryPayloadCodec, HandshakeCodecs, HandshakeError, HandshakeLimits,
    LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS, LocationIntroduction, LocationIntroductionCodec,
    PlayerIntroduction, PlayerIntroductionCodec, ProvisionalV16AvailableFarmhandsCodec,
    ProvisionalV16DiscoveryCodec, ProvisionalV16LocationIntroductionCodec,
    ProvisionalV16PlayerIntroductionCodec, ProvisionalV16ServerIntroductionCodec, RequiredMod,
    Season, ServerHandshakeAction, ServerHandshakeConfig, ServerHandshakeMachine,
    ServerHandshakeState, ServerIntroduction, ServerIntroductionCodec, SmapiHandshakePolicy,
};
use sdv_protocol::mock_client::{MockClient, MockClientConfig, MockClientState};
use sdv_protocol::netcode::{
    NetRootDocument, NetRootWireFraming, ProvisionalV16NetRootCodec, XmlElement, XmlLimits,
};
use sdv_protocol::packets::{
    FacingDirection, ForceKick, ForceKickCodec, PacketLimits, ProvisionalV16ForceKickCodec,
    ProvisionalV16ServerToClientsCodec, ServerToClientsMessage, ServerToClientsMessageCodec,
};
use sdv_protocol::schema::ProtocolSchema;
use sdv_protocol::smapi::{
    ProvisionalV16SmapiContextCodec, ProvisionalV16SmapiMessageCodec, SmapiModContext,
    SmapiModContextCodec, SmapiModInfo, SmapiModMessageCodec,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Roundtrips an `OutgoingMessage` through wire envelope bytes using `ProtocolSchema`'s ID map.
fn wire_roundtrip(
    envelope_codec: &ProvisionalV16EnvelopeCodec,
    msg: &OutgoingMessage,
) -> Result<OutgoingMessage, Box<dyn std::error::Error>> {
    let raw = envelope_codec.encode_to_bytes(msg)?;
    Ok(envelope_codec.decode_exact(&raw)?)
}

#[test]
fn discovery_payload_codec_roundtrip_and_limits() -> TestResult {
    let disc_codec = ProvisionalV16DiscoveryCodec::new();
    let payload = DiscoveryPayload::new("1.6.15", "Долина — Тестовый Сервер");
    assert!(payload.matches_protocol_version("1.6.15"));
    assert!(!payload.matches_protocol_version("1.6.14"));

    let disc_bytes = disc_codec.encode_discovery(&payload)?;
    assert_eq!(disc_codec.decode_discovery(&disc_bytes)?, payload);

    let tight_disc = ProvisionalV16DiscoveryCodec::with_limits(
        DiscoveryLimits::default().with_max_payload_bytes(10),
    );
    assert!(matches!(
        tight_disc.encode_discovery(&payload),
        Err(HandshakeError::DiscoveryPayloadTooLarge { max: 10, .. })
    ));
    assert!(matches!(
        tight_disc.decode_discovery(&disc_bytes),
        Err(HandshakeError::DiscoveryPayloadTooLarge { max: 10, .. })
    ));

    // Trailing byte and truncated input on DiscoveryResponse rejected cleanly.
    let mut disc_with_tail = disc_bytes.to_vec();
    disc_with_tail.push(0x99);
    assert!(matches!(
        disc_codec.decode_discovery(&disc_with_tail),
        Err(HandshakeError::Binary(BinaryError::TrailingBytes(1)))
    ));
    assert!(matches!(
        disc_codec.decode_discovery(&disc_bytes[..3]),
        Err(HandshakeError::Binary(BinaryError::UnexpectedEof { .. }))
    ));
    Ok(())
}

#[test]
fn handshake_packet_codecs_roundtrip_and_enforce_limits() -> TestResult {
    for raw_season in [-1, 0, 1, 2, 3, 99] {
        assert_eq!(Season::from_wire(raw_season).to_wire(), raw_season);
    }
    let avail = AvailableFarmhands::virtual_lobby_slot(1, Season::Spring, 1, 1001, "Войти");
    let avail_codec = ProvisionalV16AvailableFarmhandsCodec::new();
    let avail_env = avail_codec.encode_envelope(0, &avail)?;
    assert_eq!(avail_env.message_type, MessageType::AvailableFarmhands);
    assert_eq!(avail_codec.decode_envelope(&avail_env)?, avail);

    let zero_slots = ProvisionalV16AvailableFarmhandsCodec::with_limits(
        HandshakeLimits::default().with_max_farmhand_slots(0),
    );
    assert!(matches!(
        zero_slots.encode_envelope(0, &avail),
        Err(HandshakeError::TooManyFarmhandSlots { count: 1, max: 0 })
    ));
    assert!(matches!(
        zero_slots.decode_envelope(&avail_env),
        Err(HandshakeError::TooManyFarmhandSlots { count: 1, max: 0 })
    ));

    let player_intro = PlayerIntroduction::new(avail.farmhands[0].clone());
    assert_eq!(player_intro.farmer_id(), Some(1001));
    assert_eq!(player_intro.farmer_name(), Some("Войти"));
    let p_codec = ProvisionalV16PlayerIntroductionCodec::new();
    let p_env = p_codec.encode_envelope(1001, &player_intro)?;
    assert_eq!(p_env.message_type, MessageType::PlayerIntroduction);
    assert_eq!(p_codec.decode_envelope(&p_env)?, player_intro);

    let server_intro =
        ServerIntroduction::synthetic_virtual_host(0, "SystemHost", 1, Season::Summer, 15, 900);
    let s_codec = ProvisionalV16ServerIntroductionCodec::new();
    let s_env = s_codec.encode_envelope(0, &server_intro)?;
    assert_eq!(s_env.message_type, MessageType::ServerIntroduction);
    assert_eq!(s_codec.decode_envelope(&s_env)?, server_intro);

    let loc_intro = LocationIntroduction::synthetic_location("Town", false);
    let l_codec = ProvisionalV16LocationIntroductionCodec::new();
    let l_env = l_codec.encode_envelope(0, &loc_intro)?;
    assert_eq!(l_env.message_type, MessageType::LocationIntroduction);
    assert_eq!(l_codec.decode_envelope(&l_env)?, loc_intro);

    // Sequential cursor advance across multiple handshake payloads in one shared stream.
    let mut stream = BinaryWriter::new();
    avail_codec.encode_payload(&avail, &mut stream)?;
    let after_avail = stream.len();
    l_codec.encode_payload(&loc_intro, &mut stream)?;
    let raw = stream.into_bytes();
    let mut reader = BinaryReader::new(&raw);
    assert_eq!(avail_codec.decode_payload(&mut reader)?, avail);
    assert_eq!(reader.position(), after_avail);
    assert_eq!(l_codec.decode_payload(&mut reader)?, loc_intro);
    reader.ensure_empty()?;
    Ok(())
}

#[test]
fn end_to_end_vanilla_handshake_virtual_slot_host_chat_and_warp() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let env_codec = ProvisionalV16EnvelopeCodec::with_config(
        EnvelopeLimits::default(),
        schema.message_id_map().clone(),
    );

    let mut server =
        ServerHandshakeMachine::new(ServerHandshakeConfig::new("1.6.15", "Valleyd LAN"));
    let mut client = MockClient::new(MockClientConfig::vanilla(42_001, "Фермер Иван"));

    // Step 1: DiscoveryResponse check.
    let discovery_bytes = server.build_discovery_response()?;
    let discovered = client.handle_discovery_response(&discovery_bytes)?;
    assert_eq!(discovered.protocol_version, "1.6.15");
    assert_eq!(discovered.server_name, "Valleyd LAN");

    // Step 2: Transport connected -> server sends AvailableFarmhands (9) with 1 virtual slot.
    client.on_transport_connected(1_000)?;
    let avail =
        AvailableFarmhands::virtual_lobby_slot(1, Season::Spring, 1, 9_999, "Создать / Войти");
    let avail_env = wire_roundtrip(&env_codec, &server.send_available_farmhands(1_050, &avail)?)?;

    // Step 3: Vanilla client sends ONLY PlayerIntroduction (2) (no SMAPI ModContext).
    let client_msgs = client.handle_server_envelope(&avail_env)?;
    assert_eq!(client_msgs.len(), 1);
    assert_eq!(client_msgs[0].message_type, MessageType::PlayerIntroduction);

    let p_env = wire_roundtrip(&env_codec, &client_msgs[0])?;
    let action = server.handle_client_envelope(&p_env)?;
    assert!(matches!(
        action,
        ServerHandshakeAction::PlayerIntroduced {
            farmer_id: Some(42_001),
            ref farmer_name,
            smapi_context: None,
            ..
        } if farmer_name.as_deref() == Some("Фермер Иван")
    ));

    // Step 4: Server sends ServerIntroduction (1) with virtual host + LocationIntroduction (3).
    let server_intro =
        ServerIntroduction::synthetic_virtual_host(0, "SystemHost", 1, Season::Spring, 1, 600);
    let s_env = wire_roundtrip(&env_codec, &server.send_server_introduction(&server_intro)?)?;
    assert!(client.handle_server_envelope(&s_env)?.is_empty());

    let farm_intro = LocationIntroduction::synthetic_location("Farm", false);
    let l_env = wire_roundtrip(&env_codec, &server.send_location_introduction(&farm_intro)?)?;
    assert!(client.handle_server_envelope(&l_env)?.is_empty());
    server.complete_join()?;

    assert!(client.is_in_world());
    assert!(matches!(
        server.state(),
        ServerHandshakeState::Joined {
            farmer_id: Some(42_001),
            smapi_context: None,
            ..
        }
    ));
    assert!(matches!(
        client.state(),
        MockClientState::InWorld {
            farmer_id: 42_001,
            current_location,
            ..
        } if current_location == "Farm"
    ));

    // Step 5: Post-join Russian chat + WarpFarmer roundtrip through MockClient.
    let chat_env = wire_roundtrip(&env_codec, &client.build_chat("Привет из долины!")?)?;
    let decoded_chat = ProvisionalV16ChatCodec::new().decode_envelope(&chat_env)?;
    assert_eq!(decoded_chat.language, LanguageCode::Ru);
    client.handle_server_envelope(&chat_env)?;
    assert_eq!(
        client.received_chat(),
        &[ChatMessage::public("Привет из долины!")]
    );

    let warp_env = wire_roundtrip(
        &env_codec,
        &client.build_warp("Town", 12, 34, FacingDirection::Down, false)?,
    )?;
    client.handle_server_envelope(&warp_env)?;
    assert!(matches!(
        client.state(),
        MockClientState::InWorld {
            current_location,
            ..
        } if current_location == "Town"
    ));

    // Verify HandshakeCodecs::with_config switches NetRootWireFraming uniformly across all codecs
    // and MockClient::with_codecs propagates independent PacketLimits.
    let custom_codecs = HandshakeCodecs::with_config(
        DiscoveryLimits::default(),
        HandshakeLimits::default(),
        PacketLimits::default().with_max_chat_bytes(8),
        NetRootWireFraming::ClockAndSkippableUtf8,
    );
    assert_eq!(
        custom_codecs.player_introduction.limits(),
        HandshakeLimits::default()
    );
    let mut custom_srv = ServerHandshakeMachine::with_codecs(
        ServerHandshakeConfig::new("1.6.15", "C"),
        custom_codecs,
    );
    let mut custom_cli = MockClient::with_codecs(MockClientConfig::vanilla(77, "C"), custom_codecs);
    custom_cli.on_transport_connected(0)?;
    let a_env = custom_srv.send_available_farmhands(0, &avail)?;
    let out = custom_cli.handle_server_envelope(&a_env)?;
    custom_srv.handle_client_envelope(&out[0])?;
    let s2 = custom_srv.send_server_introduction(&server_intro)?;
    let l2 = custom_srv.send_location_introduction(&farm_intro)?;
    custom_cli.handle_server_envelope(&s2)?;
    custom_cli.handle_server_envelope(&l2)?;
    assert!(custom_cli.build_chat("0123456789").is_err());
    Ok(())
}

#[test]
fn end_to_end_smapi_handshake_require_mods_and_mod_message_channel() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let env_codec = ProvisionalV16EnvelopeCodec::with_config(
        EnvelopeLimits::default(),
        schema.message_id_map().clone(),
    );

    let policy = SmapiHandshakePolicy::RequireMods(vec![
        RequiredMod::new("Pathoschild.ContentPatcher"),
        RequiredMod::with_version("Author.VoiceChat", "1.2.3"),
    ]);
    let mut server = ServerHandshakeMachine::new(
        ServerHandshakeConfig::new("1.6.15", "RP Server").with_smapi_policy(policy),
    );
    let mut client = MockClient::new(MockClientConfig::smapi(
        50_002,
        "SmapiPlayer",
        "4.1.10",
        vec![
            SmapiModInfo {
                id: "pathoschild.contentpatcher".to_owned(),
                name: Some("Content Patcher".to_owned()),
                version: Some("2.4.0".to_owned()),
            },
            SmapiModInfo {
                id: "Author.VoiceChat".to_owned(),
                name: Some("Voice".to_owned()),
                version: Some("1.2.3".to_owned()),
            },
        ],
    ));

    let disc = server.build_discovery_response()?;
    client.handle_discovery_response(&disc)?;
    client.on_transport_connected(0)?;

    let avail = AvailableFarmhands::virtual_lobby_slot(1, Season::Fall, 3, 1, "Join");
    let avail_env = wire_roundtrip(&env_codec, &server.send_available_farmhands(10, &avail)?)?;

    // SMAPI client emits [SmapiModContext (255), PlayerIntroduction (2)] in strict order.
    let outbound = client.handle_server_envelope(&avail_env)?;
    assert_eq!(outbound.len(), 2);
    assert_eq!(outbound[0].message_type, MessageType::SmapiModContext);
    assert_eq!(outbound[1].message_type, MessageType::PlayerIntroduction);

    let ctx_env = wire_roundtrip(&env_codec, &outbound[0])?;
    assert!(matches!(
        server.handle_client_envelope(&ctx_env)?,
        ServerHandshakeAction::SmapiContextAccepted(ref ctx)
            if ctx.has_mod("Pathoschild.ContentPatcher")
    ));

    let intro_env = wire_roundtrip(&env_codec, &outbound[1])?;
    assert!(matches!(
        server.handle_client_envelope(&intro_env)?,
        ServerHandshakeAction::PlayerIntroduced {
            farmer_id: Some(50_002),
            smapi_context: Some(_),
            ..
        }
    ));

    let s_env = wire_roundtrip(
        &env_codec,
        &server.send_server_introduction(&ServerIntroduction::synthetic_virtual_host(
            0,
            "Host",
            1,
            Season::Fall,
            3,
            600,
        ))?,
    )?;
    let l_env = wire_roundtrip(
        &env_codec,
        &server
            .send_location_introduction(&LocationIntroduction::synthetic_location("Town", false))?,
    )?;
    client.handle_server_envelope(&s_env)?;
    client.handle_server_envelope(&l_env)?;
    server.complete_join()?;
    assert!(client.is_in_world());

    // Exchange SMAPI ModMessage (254) once in world.
    let smapi_env = wire_roundtrip(
        &env_codec,
        &client.build_smapi_message(
            "Author.VoiceChat",
            "hello",
            Bytes::from_static(b"{\"ok\":true}"),
        )?,
    )?;
    let decoded_mod_msg = ProvisionalV16SmapiMessageCodec::new().decode_envelope(&smapi_env)?;
    assert_eq!(decoded_mod_msg.from_mod_id, "Author.VoiceChat");
    client.handle_server_envelope(&smapi_env)?;
    assert_eq!(client.received_smapi_messages(), &[decoded_mod_msg]);
    Ok(())
}

#[test]
fn lobby_force_kick_smapi_policy_rejections_protocol_mismatch_and_45s_timeout() -> TestResult {
    // 1. Protocol version mismatch detected immediately in DiscoveryResponse.
    let server_v17 = ServerHandshakeMachine::new(ServerHandshakeConfig::new("1.7.0", "Future"));
    let disc_v17 = server_v17.build_discovery_response()?;
    let mut client_v16 = MockClient::new(MockClientConfig::vanilla(1, "Alex"));
    assert_eq!(
        client_v16.handle_discovery_response(&disc_v17),
        Err(HandshakeError::ProtocolVersionMismatch {
            expected: "1.6.15".to_owned(),
            actual: "1.7.0".to_owned(),
        })
    );
    assert_eq!(
        client_v16.state(),
        &MockClientState::VersionMismatch {
            expected: "1.6.15".to_owned(),
            actual: "1.7.0".to_owned(),
        }
    );

    // 2. Manual lobby kick via ForceKick (23) transitions both server and client to Kicked.
    let mut server_kick = ServerHandshakeMachine::new(ServerHandshakeConfig::new("1.6.15", "S"));
    let mut client_kick = MockClient::new(MockClientConfig::vanilla(2, "Bob"));
    client_kick.on_transport_connected(0)?;
    let kick_env = server_kick.kick_in_lobby(Some("Server is full".to_owned()))?;
    assert_eq!(kick_env.message_type, MessageType::ForceKick);
    client_kick.handle_server_envelope(&kick_env)?;
    assert_eq!(
        client_kick.state(),
        &MockClientState::Kicked {
            reason: Some("Server is full".to_owned()),
        }
    );
    assert_eq!(
        server_kick.state(),
        &ServerHandshakeState::Kicked {
            reason: Some("Server is full".to_owned()),
        }
    );

    // 3. VanillaOnly rejects SMAPI client with ForceKick (23).
    let mut vanilla_srv = ServerHandshakeMachine::new(
        ServerHandshakeConfig::new("1.6.15", "Vanilla")
            .with_smapi_policy(SmapiHandshakePolicy::VanillaOnly),
    );
    let avail = AvailableFarmhands::virtual_lobby_slot(1, Season::Spring, 1, 1, "Join");
    let avail_env = vanilla_srv.send_available_farmhands(0, &avail)?;
    let mut smapi_client = MockClient::new(MockClientConfig::smapi(3, "Modder", "4.1.10", vec![]));
    smapi_client.on_transport_connected(0)?;
    let smapi_out = smapi_client.handle_server_envelope(&avail_env)?;
    let reject = vanilla_srv.handle_client_envelope(&smapi_out[0])?;
    let ServerHandshakeAction::KickInLobby { envelope, .. } = reject else {
        return Err("expected KickInLobby for SMAPI client on VanillaOnly server".into());
    };
    assert_eq!(envelope.message_type, MessageType::ForceKick);
    smapi_client.handle_server_envelope(&envelope)?;
    assert!(matches!(
        smapi_client.state(),
        MockClientState::Kicked { .. }
    ));

    // 4. RequireMods rejects vanilla client (skipped ModContext) AND SMAPI client missing mod.
    let req_policy = SmapiHandshakePolicy::RequireMods(vec![RequiredMod::new("Required.Mod")]);
    let mut req_srv = ServerHandshakeMachine::new(
        ServerHandshakeConfig::new("1.6.15", "Modded").with_smapi_policy(req_policy.clone()),
    );
    let req_avail = req_srv.send_available_farmhands(0, &avail)?;
    let mut van_client = MockClient::new(MockClientConfig::vanilla(4, "NoMods"));
    van_client.on_transport_connected(0)?;
    let van_out = van_client.handle_server_envelope(&req_avail)?;
    let ServerHandshakeAction::KickInLobby {
        envelope: van_kick, ..
    } = req_srv.handle_client_envelope(&van_out[0])?
    else {
        return Err("expected KickInLobby for vanilla client on RequireMods server".into());
    };
    assert!(
        ProvisionalV16ForceKickCodec::new()
            .decode_envelope(&van_kick)?
            .reason
            .is_some()
    );

    // Malformed SMAPI JSON on RequireMods server also triggers ForceKick cleanly (no crash).
    let mut req_srv2 = ServerHandshakeMachine::new(
        ServerHandshakeConfig::new("1.6.15", "Modded").with_smapi_policy(req_policy),
    );
    let _ = req_srv2.send_available_farmhands(0, &avail)?;
    let bad_ctx = ProvisionalV16SmapiContextCodec::new()
        .encode_envelope(5, &SmapiModContext::from_raw_json("{broken", 8))?;
    assert!(matches!(
        req_srv2.handle_client_envelope(&bad_ctx)?,
        ServerHandshakeAction::KickInLobby { .. }
    ));

    // 5. Deterministic 45s lobby timeout on virtual time (both client and server).
    let mut slow_client = MockClient::new(MockClientConfig::vanilla(6, "Waiter"));
    slow_client.on_transport_connected(1_000)?;
    assert!(!slow_client.tick(1_000 + LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS - 1));
    assert!(slow_client.tick(1_000 + LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS));
    assert_eq!(slow_client.state(), &MockClientState::TimedOut);

    let mut slow_server = ServerHandshakeMachine::new(ServerHandshakeConfig::new("1.6.15", "S"));
    let _ = slow_server.send_available_farmhands(500, &avail)?;
    assert!(!slow_server.tick(500 + LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS - 1));
    assert!(slow_server.tick(500 + LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS));
    assert_eq!(slow_server.state(), &ServerHandshakeState::TimedOut);
    Ok(())
}

#[test]
fn handshake_codecs_reject_wrong_message_type_and_trailing_bytes() -> TestResult {
    let wrong = OutgoingMessage::system(MessageType::ChatMessage, Bytes::new());
    assert!(matches!(
        ProvisionalV16AvailableFarmhandsCodec::new().decode_envelope(&wrong),
        Err(HandshakeError::UnexpectedMessageType {
            expected: MessageType::AvailableFarmhands,
            actual: MessageType::ChatMessage,
        })
    ));
    assert!(matches!(
        ProvisionalV16PlayerIntroductionCodec::new().decode_envelope(&wrong),
        Err(HandshakeError::UnexpectedMessageType {
            expected: MessageType::PlayerIntroduction,
            actual: MessageType::ChatMessage,
        })
    ));
    assert!(matches!(
        ProvisionalV16ServerIntroductionCodec::new().decode_envelope(&wrong),
        Err(HandshakeError::UnexpectedMessageType {
            expected: MessageType::ServerIntroduction,
            actual: MessageType::ChatMessage,
        })
    ));
    assert!(matches!(
        ProvisionalV16LocationIntroductionCodec::new().decode_envelope(&wrong),
        Err(HandshakeError::UnexpectedMessageType {
            expected: MessageType::LocationIntroduction,
            actual: MessageType::ChatMessage,
        })
    ));

    // Trailing byte rejected on handshake packet envelopes.
    let loc_codec = ProvisionalV16LocationIntroductionCodec::new();
    let mut loc_env =
        loc_codec.encode_envelope(0, &LocationIntroduction::synthetic_location("Mine", true))?;
    let mut bytes = loc_env.payload.to_vec();
    bytes.push(0xFF);
    loc_env.payload = Bytes::from(bytes);
    assert!(matches!(
        loc_codec.decode_envelope(&loc_env),
        Err(HandshakeError::Binary(BinaryError::TrailingBytes(1)))
    ));

    // Direct ForceKick roundtrip sanity in lobby.
    let kick = ProvisionalV16ForceKickCodec::new().encode_envelope(0, &ForceKick::new())?;
    let mut client = MockClient::new(MockClientConfig::vanilla(7, "K"));
    assert!(matches!(
        client.handle_server_envelope(&kick),
        Err(HandshakeError::UnexpectedPacketInState { .. })
    ));
    client.on_transport_connected(0)?;
    client.handle_server_envelope(&kick)?;
    assert_eq!(client.state(), &MockClientState::Kicked { reason: None });
    Ok(())
}

#[test]
fn handshake_machine_and_mock_client_edge_guards() -> TestResult {
    // 1. RequireMods rejects SMAPI client with wrong mod version.
    let req_ver = SmapiHandshakePolicy::RequireMods(vec![RequiredMod::with_version(
        "Author.VoiceChat",
        "2.0.0",
    )]);
    let mut srv = ServerHandshakeMachine::new(
        ServerHandshakeConfig::new("1.6.15", "S").with_smapi_policy(req_ver),
    );
    let avail = AvailableFarmhands::virtual_lobby_slot(1, Season::Winter, 28, 1, "Join");
    let avail_env = srv.send_available_farmhands(0, &avail)?;
    let mut old_mod_client = MockClient::new(MockClientConfig::smapi(
        8,
        "OldMod",
        "4.1.10",
        vec![SmapiModInfo {
            id: "Author.VoiceChat".to_owned(),
            name: None,
            version: Some("1.2.3".to_owned()),
        }],
    ));
    old_mod_client.on_transport_connected(0)?;
    let out = old_mod_client.handle_server_envelope(&avail_env)?;
    assert!(matches!(
        srv.handle_client_envelope(&out[0])?,
        ServerHandshakeAction::KickInLobby { .. }
    ));

    // 2. Duplicate SmapiModContext and complete_join without any LocationIntroduction rejected.
    let mut srv2 = ServerHandshakeMachine::new(ServerHandshakeConfig::new("1.6.15", "S"));
    let _ = srv2.send_available_farmhands(0, &avail)?;
    assert!(matches!(
        srv2.handle_client_envelope(&out[0])?,
        ServerHandshakeAction::SmapiContextAccepted(_)
    ));
    assert!(matches!(
        srv2.handle_client_envelope(&out[0]),
        Err(HandshakeError::UnexpectedPacketInState {
            message_type: MessageType::SmapiModContext,
            ..
        })
    ));
    let _ = srv2.handle_client_envelope(&out[1])?;
    let _ = srv2.send_server_introduction(&ServerIntroduction::synthetic_virtual_host(
        0,
        "Host",
        1,
        Season::Winter,
        28,
        600,
    ))?;
    assert!(matches!(
        srv2.complete_join(),
        Err(HandshakeError::InvalidState {
            operation: "complete_join_without_location",
            ..
        })
    ));

    // 3. Empty AvailableFarmhands rejected cleanly by MockClient.
    let empty_avail = AvailableFarmhands {
        year: 1,
        season: Season::Spring,
        day_of_month: 1,
        farmhands: Vec::new(),
    };
    let empty_env =
        ProvisionalV16AvailableFarmhandsCodec::new().encode_envelope(0, &empty_avail)?;
    let mut client = MockClient::new(MockClientConfig::vanilla(9, "Empty"));
    client.on_transport_connected(0)?;
    assert_eq!(
        client.handle_server_envelope(&empty_env),
        Err(HandshakeError::NoAvailableFarmhandSlots)
    );
    assert!(matches!(
        client.build_chat("hi"),
        Err(HandshakeError::InvalidState {
            operation: "build_chat",
            ..
        })
    ));
    Ok(())
}

#[test]
fn smapi_require_mods_empty_duplicates_and_reason_truncation() -> TestResult {
    let avail = AvailableFarmhands::virtual_lobby_slot(1, Season::Spring, 1, 1, "Join");

    // 1. RequireMods(vec![]) strictly requires valid SMAPI (kicks vanilla & malformed JSON).
    let mut srv_empty_req = ServerHandshakeMachine::new(
        ServerHandshakeConfig::new("1.6.15", "S")
            .with_smapi_policy(SmapiHandshakePolicy::RequireMods(Vec::new())),
    );
    let avail_env = srv_empty_req.send_available_farmhands(0, &avail)?;
    let mut van = MockClient::new(MockClientConfig::vanilla(10, "Van"));
    van.on_transport_connected(0)?;
    let van_out = van.handle_server_envelope(&avail_env)?;
    assert!(matches!(
        srv_empty_req.handle_client_envelope(&van_out[0])?,
        ServerHandshakeAction::KickInLobby { .. }
    ));

    let mut srv_empty_bad_json = ServerHandshakeMachine::new(
        ServerHandshakeConfig::new("1.6.15", "S")
            .with_smapi_policy(SmapiHandshakePolicy::RequireMods(Vec::new())),
    );
    let _ = srv_empty_bad_json.send_available_farmhands(0, &avail)?;
    let bad_ctx = ProvisionalV16SmapiContextCodec::new()
        .encode_envelope(10, &SmapiModContext::from_raw_json("{bad", 8))?;
    assert!(matches!(
        srv_empty_bad_json.handle_client_envelope(&bad_ctx)?,
        ServerHandshakeAction::KickInLobby { .. }
    ));

    // 2. Duplicate mod IDs in JSON match order-independently.
    let dup_policy =
        SmapiHandshakePolicy::RequireMods(vec![RequiredMod::with_version("A.Mod", "2.0")]);
    let mut srv_dup = ServerHandshakeMachine::new(
        ServerHandshakeConfig::new("1.6.15", "S").with_smapi_policy(dup_policy),
    );
    let _ = srv_dup.send_available_farmhands(0, &avail)?;
    let dup_ctx = SmapiModContext::from_raw_json(
        r#"{"Mods":[{"ID":"A.Mod","Version":"1.0"},{"ID":"A.Mod","Version":"2.0"}]}"#,
        16,
    );
    let dup_env = ProvisionalV16SmapiContextCodec::new().encode_envelope(11, &dup_ctx)?;
    assert!(matches!(
        srv_dup.handle_client_envelope(&dup_env)?,
        ServerHandshakeAction::SmapiContextAccepted(_)
    ));

    // 3. Huge list of missing required mods safely truncates kick reason under max_string_bytes.
    let many_required: Vec<RequiredMod> = (0..60)
        .map(|i| RequiredMod::new(format!("Author.VeryLongRequiredModNameNumber{i:03}")))
        .collect();
    let tight_codecs = HandshakeCodecs::with_limits(
        DiscoveryLimits::default(),
        HandshakeLimits::default(),
        PacketLimits::default().with_max_string_bytes(64),
    );
    let mut srv_many = ServerHandshakeMachine::with_codecs(
        ServerHandshakeConfig::new("1.6.15", "S")
            .with_smapi_policy(SmapiHandshakePolicy::RequireMods(many_required)),
        tight_codecs,
    );
    let _ = srv_many.send_available_farmhands(0, &avail)?;
    let empty_smapi = ProvisionalV16SmapiContextCodec::new()
        .encode_envelope(12, &SmapiModContext::from_raw_json(r#"{"Mods":[]}"#, 8))?;
    let ServerHandshakeAction::KickInLobby {
        envelope,
        reason: Some(reason),
    } = srv_many.handle_client_envelope(&empty_smapi)?
    else {
        return Err("expected truncated KickInLobby".into());
    };
    assert!(reason.len() <= 64);
    assert!(reason.ends_with("..."));
    assert_eq!(envelope.message_type, MessageType::ForceKick);
    Ok(())
}

#[test]
fn handshake_streaming_large_xml_boundaries_and_terminal_states() -> TestResult {
    // 1. 300 KiB LocationIntroduction (> 256 KiB default string limit, <= 2 MiB) composes cleanly
    //    with BinaryWriter::new() / BinaryReader::new() under LengthPrefixedString.
    let blob = "z".repeat(300 * 1024);
    let xml_limits = XmlLimits::default().with_max_text_bytes(350 * 1024);
    let root_codec = ProvisionalV16NetRootCodec::with_config(
        NetRootWireFraming::LengthPrefixedString,
        xml_limits,
    );
    let loc_codec = ProvisionalV16LocationIntroductionCodec::with_root_codec(
        root_codec,
        HandshakeLimits::default().with_xml_limits(xml_limits),
    );
    let big_loc = LocationIntroduction {
        location_name: "Town".to_owned(),
        is_structure: false,
        location_root: NetRootDocument::new(
            XmlElement::new("GameLocation").with_text_child("data", &blob),
        ),
    };
    let mut bw = BinaryWriter::new();
    loc_codec.encode_payload(&big_loc, &mut bw)?;
    let wire = bw.into_bytes();
    let mut br = BinaryReader::new(&wire);
    let decoded_loc = loc_codec.decode_payload(&mut br)?;
    br.ensure_empty()?;
    assert_eq!(decoded_loc, big_loc);

    // 2. Exact DiscoveryLimits boundary (512 ok, 513 rejected) and TrailingBytes on 9/2/1.
    let disc_codec = ProvisionalV16DiscoveryCodec::new();
    let exact_512 = DiscoveryPayload::new("1.6.15", "a".repeat(256));
    let exact_bytes = disc_codec.encode_discovery(&exact_512)?;
    assert_eq!(disc_codec.decode_discovery(&exact_bytes)?, exact_512);
    let tight_exact = ProvisionalV16DiscoveryCodec::with_limits(
        DiscoveryLimits::default().with_max_payload_bytes(exact_bytes.len()),
    );
    assert_eq!(tight_exact.decode_discovery(&exact_bytes)?, exact_512);
    let too_tight = ProvisionalV16DiscoveryCodec::with_limits(
        DiscoveryLimits::default().with_max_payload_bytes(exact_bytes.len() - 1),
    );
    assert!(matches!(
        too_tight.encode_discovery(&exact_512),
        Err(HandshakeError::DiscoveryPayloadTooLarge { .. })
    ));

    let with_tail = |mut env: OutgoingMessage| -> OutgoingMessage {
        let mut buf = env.payload.to_vec();
        buf.push(0xAA);
        env.payload = Bytes::from(buf);
        env
    };
    let avail = AvailableFarmhands::virtual_lobby_slot(1, Season::Spring, 1, 1, "J");
    let avail_tail =
        with_tail(ProvisionalV16AvailableFarmhandsCodec::new().encode_envelope(0, &avail)?);
    assert!(matches!(
        ProvisionalV16AvailableFarmhandsCodec::new().decode_envelope(&avail_tail),
        Err(HandshakeError::Binary(BinaryError::TrailingBytes(1)))
    ));
    let p_tail = with_tail(
        ProvisionalV16PlayerIntroductionCodec::new()
            .encode_envelope(1, &PlayerIntroduction::new(avail.farmhands[0].clone()))?,
    );
    assert!(matches!(
        ProvisionalV16PlayerIntroductionCodec::new().decode_envelope(&p_tail),
        Err(HandshakeError::Binary(BinaryError::TrailingBytes(1)))
    ));
    let s_tail = with_tail(
        ProvisionalV16ServerIntroductionCodec::new().encode_envelope(
            0,
            &ServerIntroduction::synthetic_virtual_host(0, "H", 1, Season::Spring, 1, 600),
        )?,
    );
    assert!(matches!(
        ProvisionalV16ServerIntroductionCodec::new().decode_envelope(&s_tail),
        Err(HandshakeError::Binary(BinaryError::TrailingBytes(1)))
    ));
    Ok(())
}

#[test]
fn mock_client_discovered_and_terminal_state_guards() -> TestResult {
    let avail = AvailableFarmhands::virtual_lobby_slot(1, Season::Spring, 1, 1, "J");
    // ServerToClientsMessage rejected in Discovered (before transport connect) & ForceKick in
    // AwaitingServerIntroduction transitions to Kicked.
    let mut client = MockClient::new(MockClientConfig::vanilla(20, "C"));
    let disc = ProvisionalV16DiscoveryCodec::new()
        .encode_discovery(&DiscoveryPayload::new("1.6.15", "S"))?;
    client.handle_discovery_response(&disc)?;
    let sys_env = ProvisionalV16ServerToClientsCodec::new()
        .encode_envelope(0, &ServerToClientsMessage::new("notice"))?;
    assert!(matches!(
        client.handle_server_envelope(&sys_env),
        Err(HandshakeError::UnexpectedPacketInState {
            state: "Discovered",
            ..
        })
    ));

    client.on_transport_connected(0)?;
    assert!(matches!(
        client.on_transport_connected(1),
        Err(HandshakeError::InvalidState {
            operation: "on_transport_connected",
            ..
        })
    ));
    let avail_env = ProvisionalV16AvailableFarmhandsCodec::new().encode_envelope(0, &avail)?;
    let _ = client.handle_server_envelope(&avail_env)?;
    let kick_env = ProvisionalV16ForceKickCodec::new()
        .encode_envelope(0, &ForceKick::with_reason("kicked mid-handshake"))?;
    client.handle_server_envelope(&kick_env)?;
    assert_eq!(
        client.state(),
        &MockClientState::Kicked {
            reason: Some("kicked mid-handshake".to_owned()),
        }
    );
    assert!(matches!(
        client.handle_server_envelope(&kick_env),
        Err(HandshakeError::UnexpectedPacketInState {
            state: "Kicked",
            ..
        })
    ));
    Ok(())
}

proptest! {
    #[test]
    fn prop_discovery_available_farmhands_and_location_intro_roundtrip(
        version in "[0-9.a-zA-Z_-]{0,24}",
        server_name in "[a-zA-Z0-9а-яА-Я _-]{0,48}",
        loc_name in "[A-Za-z0-9_#]{1,32}",
        is_structure in any::<bool>(),
        year in 1i32..100,
        season_raw in 0i32..6,
        day in 1i32..=28,
        slot_id in any::<i64>(),
        slot_label in "[a-zA-Z0-9а-яА-Я ]{1,24}",
    ) {
        let disc = DiscoveryPayload::new(version, server_name);
        let disc_codec = ProvisionalV16DiscoveryCodec::new();
        let encoded = disc_codec.encode_discovery(&disc);
        prop_assert!(encoded.is_ok());
        if let Ok(bytes) = encoded {
            prop_assert_eq!(disc_codec.decode_discovery(&bytes), Ok(disc));
        }

        let avail = AvailableFarmhands::virtual_lobby_slot(
            year,
            Season::from_wire(season_raw),
            day,
            slot_id,
            slot_label,
        );
        let avail_codec = ProvisionalV16AvailableFarmhandsCodec::new();
        let avail_env = avail_codec.encode_envelope(0, &avail);
        prop_assert!(avail_env.is_ok());
        if let Ok(env) = avail_env {
            prop_assert_eq!(avail_codec.decode_envelope(&env), Ok(avail));
        }

        let loc = LocationIntroduction::synthetic_location(loc_name, is_structure);
        let loc_codec = ProvisionalV16LocationIntroductionCodec::new();
        let loc_env = loc_codec.encode_envelope(0, &loc);
        prop_assert!(loc_env.is_ok());
        if let Ok(env) = loc_env {
            prop_assert_eq!(loc_codec.decode_envelope(&env), Ok(loc));
        }
    }

    #[test]
    fn prop_handshake_decoders_never_panic_on_arbitrary_bytes(
        raw in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        let _ = ProvisionalV16DiscoveryCodec::new().decode_discovery(&raw);

        let mut r1 = BinaryReader::new(&raw);
        let _ = ProvisionalV16AvailableFarmhandsCodec::new().decode_payload(&mut r1);

        let mut r2 = BinaryReader::new(&raw);
        let _ = ProvisionalV16PlayerIntroductionCodec::new().decode_payload(&mut r2);

        let mut r3 = BinaryReader::new(&raw);
        let _ = ProvisionalV16ServerIntroductionCodec::new().decode_payload(&mut r3);

        let mut r4 = BinaryReader::new(&raw);
        let _ = ProvisionalV16LocationIntroductionCodec::new().decode_payload(&mut r4);
    }
}
