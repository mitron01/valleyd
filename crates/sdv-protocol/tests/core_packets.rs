//! Integration and property-based tests for core Stardew Valley 1.6.15 packets and
//! SMAPI (`254`/`255`) codecs (`M2.3`).

use bytes::Bytes;
use proptest::prelude::*;
use sdv_protocol::binary::{BinaryError, BinaryReader, BinaryWriter};
use sdv_protocol::chat::{
    ChatMessage, ChatMessageCodec, LanguageCode, PUBLIC_RECIPIENT_ID, ProvisionalV16ChatCodec,
    contains_cyrillic, detect_chat_language,
};
use sdv_protocol::envelope::{MessageType, OutgoingMessage};
use sdv_protocol::handshake::Season;
use sdv_protocol::packets::{
    DaySyncCodecs, FacingDirection, ForceKick, ForceKickCodec, LocationDeltaPacket,
    LocationDeltaPacketCodec, LocationMessage, LocationMessageCodec, LocationMessagePayload,
    NewDaySync, NewDaySyncCodec, PacketError, PacketLimits, ProvisionalV16ForceKickCodec,
    ProvisionalV16LocationDeltaCodec, ProvisionalV16LocationMessageCodec,
    ProvisionalV16NewDaySyncCodec, ProvisionalV16ReadySyncCodec,
    ProvisionalV16ServerToClientsCodec, ProvisionalV16StartNewDaySyncCodec,
    ProvisionalV16WarpFarmerCodec, READY_CHECK_NEW_DAY, READY_CHECK_SLEEP, ReadySync,
    ReadySyncCodec, ReadySyncKind, ServerToClientsMessage, ServerToClientsMessageCodec,
    StartNewDaySync, StartNewDaySyncCodec, WarpFarmer, WarpFarmerCodec,
};
use sdv_protocol::smapi::{
    ProvisionalV16SmapiContextCodec, ProvisionalV16SmapiMessageCodec, SmapiContextParseStatus,
    SmapiModContext, SmapiModContextCodec, SmapiModInfo, SmapiModMessage, SmapiModMessageCodec,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn chat_language_detector_handles_cyrillic_latin_mixed_and_japanese() {
    // Pure Latin, numbers, punctuation, emoji, empty -> En (0).
    for text in [
        "",
        "Hello, Stardew Valley!",
        "/help 12345 !@#",
        "Farm #1 🌾",
    ] {
        assert!(!contains_cyrillic(text));
        assert_eq!(detect_chat_language(text), LanguageCode::En);
    }

    // Pure Cyrillic and mixed Latin/digits/emoji + Cyrillic -> Ru (2).
    for text in [
        "Привет, мир!",
        "Ёж и ёлка",
        "Hello, привет!",
        "/msg Ivan Привет 123",
        "Farm 🌾 долина",
        "ІіЇїЄєЎў",
        "и\u{0306} е\u{0308}",                       // NFD Cyrillic
        "\u{0500}\u{1C80}\u{2DE0}\u{A640}\u{1E030}", // Extended Cyrillic blocks
    ] {
        assert!(contains_cyrillic(text));
        assert_eq!(detect_chat_language(text), LanguageCode::Ru);
    }

    // Japanese kana without Cyrillic -> Ja (1).
    assert_eq!(detect_chat_language("こんにちは"), LanguageCode::Ja);
    assert_eq!(detect_chat_language("スターデューバレー"), LanguageCode::Ja);

    // Mixed Cyrillic + Japanese prioritizes Ru so Cyrillic never renders as boxes.
    assert_eq!(detect_chat_language("こんにちは привет"), LanguageCode::Ru);

    // Every wire byte 0..=255 roundtrips losslessly.
    for byte in 0u8..=255 {
        assert_eq!(LanguageCode::from_wire(byte).to_wire(), byte);
    }
    assert_eq!(LanguageCode::En.to_wire(), 0);
    assert_eq!(LanguageCode::Ja.to_wire(), 1);
    assert_eq!(LanguageCode::Ru.to_wire(), 2);
}

#[test]
fn chat_message_codec_enforces_cyrillic_ru_and_limits() -> TestResult {
    let codec = ProvisionalV16ChatCodec::new();

    // Auto-constructor picks Ru for Cyrillic and En for Latin.
    let ru_msg = ChatMessage::public("Привет, фермеры!");
    assert_eq!(ru_msg.recipient_farmer_id, PUBLIC_RECIPIENT_ID);
    assert_eq!(ru_msg.language, LanguageCode::Ru);

    let env = codec.encode_envelope(77, &ru_msg)?;
    assert_eq!(env.message_type, MessageType::ChatMessage);
    assert_eq!(env.source_farmer_id, 77);
    assert_eq!(codec.decode_envelope(&env)?, ru_msg);

    // Even if a caller mistakenly sets LanguageCode::En with Cyrillic text, encoding enforces Ru.
    let misconfigured = ChatMessage::with_language(99, LanguageCode::En, "Hello, мир!");
    let enforced_env = codec.encode_envelope(10, &misconfigured)?;
    let decoded = codec.decode_envelope(&enforced_env)?;
    assert_eq!(decoded.language, LanguageCode::Ru);
    assert_eq!(decoded.recipient_farmer_id, 99);
    assert_eq!(decoded.message, "Hello, мир!");

    // Wrong envelope MessageType is rejected.
    let wrong_env = OutgoingMessage::system(MessageType::ForceKick, env.payload);
    assert_eq!(
        codec.decode_envelope(&wrong_env),
        Err(PacketError::UnexpectedMessageType {
            expected: MessageType::ChatMessage,
            actual: MessageType::ForceKick,
        })
    );

    // Oversized chat message rejected by limits.
    let tight =
        ProvisionalV16ChatCodec::with_limits(PacketLimits::default().with_max_chat_bytes(8));
    let long_msg = ChatMessage::public("0123456789");
    assert!(matches!(
        tight.encode_envelope(1, &long_msg),
        Err(PacketError::Binary(BinaryError::LengthLimitExceeded { .. }))
    ));
    Ok(())
}

#[test]
fn force_kick_and_server_to_clients_roundtrip_and_limits() -> TestResult {
    let kick_codec = ProvisionalV16ForceKickCodec::new();

    // Vanilla empty ForceKick (0 payload bytes).
    let empty_kick = ForceKick::new();
    let empty_env = kick_codec.encode_envelope(0, &empty_kick)?;
    assert_eq!(empty_env.message_type, MessageType::ForceKick);
    assert!(empty_env.payload.is_empty());
    assert_eq!(kick_codec.decode_envelope(&empty_env)?, empty_kick);

    // ForceKick with human-readable reason (e.g. require_mods lobby rejection).
    let reason_kick = ForceKick::with_reason("Missing required SMAPI mod: Example.Mod");
    let reason_env = kick_codec.encode_envelope(0, &reason_kick)?;
    assert_eq!(kick_codec.decode_envelope(&reason_env)?, reason_kick);

    // ServerToClientsMessage with and without arguments.
    let sys_codec = ProvisionalV16ServerToClientsCodec::new();
    let simple = ServerToClientsMessage::new("Strings\\UI:Chat_PlayerJoined");
    let simple_env = sys_codec.encode_envelope(0, &simple)?;
    assert_eq!(simple_env.message_type, MessageType::ServerToClientsMessage);
    assert_eq!(sys_codec.decode_envelope(&simple_env)?, simple);

    let with_args = ServerToClientsMessage::with_args(
        "Strings\\UI:Chat_PlayerJoined",
        vec!["Иван".to_owned(), "Ферма".to_owned()],
    );
    let args_env = sys_codec.encode_envelope(0, &with_args)?;
    assert_eq!(sys_codec.decode_envelope(&args_env)?, with_args);

    // Anti-OOM arg_count guard on encode and decode.
    let tight = ProvisionalV16ServerToClientsCodec::with_limits(
        PacketLimits::default().with_max_message_args(1),
    );
    assert!(matches!(
        tight.encode_envelope(0, &with_args),
        Err(PacketError::CollectionTooLarge { len: 2, max: 1, .. })
    ));
    assert!(matches!(
        tight.decode_envelope(&args_env),
        Err(PacketError::CollectionTooLarge { len: 2, max: 1, .. })
    ));
    Ok(())
}

#[test]
fn warp_farmer_and_location_message_with_raw_fallback() -> TestResult {
    for byte in 0u8..=255 {
        assert_eq!(FacingDirection::from_wire(byte).to_wire(), byte);
    }

    let warp_codec = ProvisionalV16WarpFarmerCodec::new();
    let warp = WarpFarmer {
        location_name: "FarmHouse#inst_42".to_owned(),
        tile_x: -3,
        tile_y: 18,
        facing: FacingDirection::Down,
        is_structure: true,
    };
    let warp_env = warp_codec.encode_envelope(55, &warp)?;
    assert_eq!(warp_env.message_type, MessageType::WarpFarmer);
    assert_eq!(warp_codec.decode_envelope(&warp_env)?, warp);

    // Structured LocationMessage roundtrip.
    let loc_codec = ProvisionalV16LocationMessageCodec::new();
    let scoped = LocationMessage::scoped("Town", false, Bytes::from_static(&[1, 2, 3, 4]));
    assert_eq!(scoped.location_name(), Some("Town"));
    assert!(!scoped.is_raw());
    let scoped_env = loc_codec.encode_envelope(55, &scoped)?;
    assert_eq!(scoped_env.message_type, MessageType::LocationMessage);
    assert_eq!(loc_codec.decode_envelope(&scoped_env)?, scoped);

    // Unrecognized binary layout falls back losslessly to Raw(Bytes) without failing.
    let unknown_wire = Bytes::from_static(&[0xFF, 0xFE, 0x01, 0x02, 0x99]);
    let raw_env = OutgoingMessage::new(MessageType::LocationMessage, 55, unknown_wire.clone());
    let decoded_raw = loc_codec.decode_envelope(&raw_env)?;
    assert!(decoded_raw.is_raw());
    assert_eq!(decoded_raw.location_name(), None);
    assert_eq!(
        decoded_raw.payload,
        LocationMessagePayload::Raw(unknown_wire.clone())
    );
    let reencoded = loc_codec.encode_envelope(55, &decoded_raw)?;
    assert_eq!(reencoded.payload, unknown_wire);

    // Anti-OOM still rejects oversized raw LocationMessage payloads.
    let tight = ProvisionalV16LocationMessageCodec::with_limits(
        PacketLimits::default().with_max_raw_payload_bytes(4),
    );
    assert_eq!(
        tight.decode_envelope(&raw_env),
        Err(PacketError::PayloadTooLarge { len: 5, max: 4 })
    );
    Ok(())
}

#[test]
fn smapi_mod_context_tolerant_json_parsing_never_crashes() -> TestResult {
    let codec = ProvisionalV16SmapiContextCodec::new();

    // Valid SMAPI 4.x JSON mixing SemanticVersion object, string version, and camelCase/PascalCase.
    let rich_json = r#"{
        "IsHost": false,
        "Platform": 1,
        "GameVersion": "1.6.15",
        "ApiVersion": {"MajorVersion": 4, "MinorVersion": 1, "PatchVersion": 10, "PrereleaseTag": "beta.1"},
        "Mods": [
            {"ID": "Pathoschild.ContentPatcher", "Name": "Content Patcher", "Version": {"MajorVersion": 2, "MinorVersion": 4, "PatchVersion": 0}},
            {"id": "Author.VoiceChat", "name": "Proximity Voice", "version": "1.2.3"},
            {"broken_entry_without_id": 123}
        ]
    }"#;

    let mut w = BinaryWriter::new();
    w.write_str(rich_json)?;
    let env = OutgoingMessage::new(MessageType::SmapiModContext, 12, w.into_bytes());
    let ctx = codec.decode_envelope(&env)?;

    assert!(ctx.is_valid_json());
    assert_eq!(
        ctx.parse_status,
        SmapiContextParseStatus::ParsedWithWarnings {
            skipped_mod_entries: 1,
            truncated_mods: false,
        }
    );
    assert_eq!(ctx.is_host, Some(false));
    assert_eq!(ctx.platform.as_deref(), Some("1"));
    assert_eq!(ctx.game_version.as_deref(), Some("1.6.15"));
    assert_eq!(ctx.api_version.as_deref(), Some("4.1.10-beta.1"));
    assert_eq!(ctx.mods.len(), 2);
    assert!(ctx.has_mod("pathoschild.contentpatcher"));
    assert_eq!(ctx.mods[0].version.as_deref(), Some("2.4.0"));
    assert_eq!(ctx.mods[1].version.as_deref(), Some("1.2.3"));

    // Malformed JSON must NOT return Err; preserves raw_json and reports MalformedJson.
    for broken in ["{broken json", "", "[[[[", "{\"Mods\": [}"] {
        let mut bw = BinaryWriter::new();
        bw.write_str(broken)?;
        let broken_env = OutgoingMessage::new(MessageType::SmapiModContext, 12, bw.into_bytes());
        let parsed = codec.decode_envelope(&broken_env)?;
        assert!(!parsed.is_valid_json());
        assert_eq!(parsed.raw_json, broken);
        assert!(parsed.mods.is_empty());
        assert!(matches!(
            parsed.parse_status,
            SmapiContextParseStatus::MalformedJson { .. }
        ));
    }

    // Valid JSON but non-object root (array/null/number) degrades cleanly.
    let mut arr_w = BinaryWriter::new();
    arr_w.write_str("[1, 2, 3]")?;
    let arr_env = OutgoingMessage::new(MessageType::SmapiModContext, 12, arr_w.into_bytes());
    let parsed_arr = codec.decode_envelope(&arr_env)?;
    assert_eq!(
        parsed_arr.parse_status,
        SmapiContextParseStatus::UnexpectedJsonRoot
    );

    // Deeply nested JSON hits serde_json recursion limit cleanly without stack overflow.
    let deep = format!("{}{}", "[".repeat(512), "]".repeat(512));
    let deep_ctx = SmapiModContext::from_raw_json(deep, 64);
    assert!(matches!(
        deep_ctx.parse_status,
        SmapiContextParseStatus::MalformedJson { .. }
    ));

    // Max mods cap truncates safely without OOM.
    let tight = ProvisionalV16SmapiContextCodec::with_limits(
        PacketLimits::default()
            .with_max_smapi_mods(1)
            .with_max_smapi_context_bytes(1024),
    );
    let capped = tight.decode_envelope(&env)?;
    assert_eq!(capped.mods.len(), 1);
    assert_eq!(
        capped.parse_status,
        SmapiContextParseStatus::ParsedWithWarnings {
            skipped_mod_entries: 0,
            truncated_mods: true,
        }
    );

    // Canonical JSON builder roundtrips cleanly.
    let synthetic = SmapiModContext::from_mods(
        Some("1.6.15".to_owned()),
        Some("4.1.10".to_owned()),
        vec![SmapiModInfo {
            id: "Valley.Example".to_owned(),
            name: Some("Example".to_owned()),
            version: Some("0.1.0".to_owned()),
        }],
    )?;
    let synth_env = codec.encode_envelope(12, &synthetic)?;
    assert_eq!(codec.decode_envelope(&synth_env)?, synthetic);
    Ok(())
}

#[test]
fn smapi_mod_message_roundtrip_and_limits() -> TestResult {
    let codec = ProvisionalV16SmapiMessageCodec::new();
    let msg = SmapiModMessage {
        from_mod_id: "Author.VoiceChat".to_owned(),
        message_type: "voice_handshake".to_owned(),
        to_mod_ids: vec!["Author.VoiceChat".to_owned()],
        to_player_ids: vec![1001, 2002],
        data: Bytes::from_static(br#"{"codec":"opus","port":24644}"#),
    };

    let env = codec.encode_envelope(1001, &msg)?;
    assert_eq!(env.message_type, MessageType::SmapiModMessage);
    let decoded = codec.decode_envelope(&env)?;
    assert_eq!(decoded, msg);
    assert_eq!(decoded.data_as_str()?, r#"{"codec":"opus","port":24644}"#);
    assert_eq!(decoded.data_as_json()?["codec"], "opus");

    // Non-JSON opaque binary data in ModMessage still roundtrips losslessly.
    let bin_msg = SmapiModMessage::broadcast(
        "Author.BinaryMod",
        "raw_blob",
        Bytes::from_static(&[0xFF, 0x00, 0xFE, 0x01]),
    );
    let bin_env = codec.encode_envelope(5, &bin_msg)?;
    let bin_decoded = codec.decode_envelope(&bin_env)?;
    assert_eq!(bin_decoded, bin_msg);
    assert!(bin_decoded.data_as_json().is_err());

    // Limits on targets (both to_player_ids and to_mod_ids) and payload bytes are enforced
    // independently.
    let tight_targets = ProvisionalV16SmapiMessageCodec::with_limits(
        PacketLimits::default().with_max_smapi_targets(1),
    );
    assert!(matches!(
        tight_targets.encode_envelope(1, &msg),
        Err(PacketError::CollectionTooLarge {
            kind: "smapi_to_player_ids",
            len: 2,
            max: 1,
        })
    ));
    assert!(matches!(
        tight_targets.decode_envelope(&env),
        Err(PacketError::CollectionTooLarge {
            kind: "smapi_to_player_ids",
            len: 2,
            max: 1,
        })
    ));

    let multi_mods = SmapiModMessage {
        from_mod_id: "Author.Mod".to_owned(),
        message_type: "ping".to_owned(),
        to_mod_ids: vec!["Target.A".to_owned(), "Target.B".to_owned()],
        to_player_ids: vec![],
        data: Bytes::from_static(b"ok"),
    };
    let multi_mods_env = codec.encode_envelope(1, &multi_mods)?;
    assert!(matches!(
        tight_targets.encode_envelope(1, &multi_mods),
        Err(PacketError::CollectionTooLarge {
            kind: "smapi_to_mod_ids",
            len: 2,
            max: 1,
        })
    ));
    assert!(matches!(
        tight_targets.decode_envelope(&multi_mods_env),
        Err(PacketError::CollectionTooLarge {
            kind: "smapi_to_mod_ids",
            len: 2,
            max: 1,
        })
    ));

    let tight_bytes = ProvisionalV16SmapiMessageCodec::with_limits(
        PacketLimits::default().with_max_smapi_message_bytes(8),
    );
    assert!(matches!(
        tight_bytes.encode_envelope(1, &msg),
        Err(PacketError::Binary(BinaryError::LengthLimitExceeded {
            len: 29,
            max: 8,
            ..
        }))
    ));
    assert!(matches!(
        tight_bytes.decode_envelope(&env),
        Err(PacketError::Binary(BinaryError::LengthLimitExceeded {
            len: 29,
            max: 8,
            ..
        }))
    ));
    Ok(())
}

#[test]
fn location_message_enforces_symmetric_wire_limit_and_canonical_bool_probe() -> TestResult {
    // Scoped payload whose body fits in 10 bytes, but full wire frame ("Town"=5 + bool=1 +
    // skippable header=4 + body=4 = 14 bytes) exceeds max_raw_payload_bytes(10).
    let scoped = LocationMessage::scoped("Town", true, Bytes::from_static(&[1, 2, 3, 4]));
    let tight = ProvisionalV16LocationMessageCodec::with_limits(
        PacketLimits::default().with_max_raw_payload_bytes(10),
    );
    assert_eq!(
        tight.encode_envelope(1, &scoped),
        Err(PacketError::PayloadTooLarge { len: 14, max: 10 })
    );

    // Exact boundary (14 bytes) succeeds on both encode and decode symmetrically.
    let exact = ProvisionalV16LocationMessageCodec::with_limits(
        PacketLimits::default().with_max_raw_payload_bytes(14),
    );
    let exact_env = exact.encode_envelope(1, &scoped)?;
    assert_eq!(exact_env.payload.len(), 14);
    assert_eq!(exact.decode_envelope(&exact_env)?, scoped);

    // Non-canonical bool byte (0x02) in a Scoped-shaped payload must fall back to Raw losslessly
    // so re-encoding preserves byte 0x02 instead of rewriting it to 0x01.
    let mut non_canonical = BinaryWriter::new();
    non_canonical.write_str("Town")?;
    non_canonical.write_u8(0x02);
    non_canonical.write_skippable_bytes(&[0xAA, 0xBB])?;
    let wire = non_canonical.into_bytes();
    let env = OutgoingMessage::new(MessageType::LocationMessage, 1, wire.clone());

    let codec = ProvisionalV16LocationMessageCodec::new();
    let decoded = codec.decode_envelope(&env)?;
    assert_eq!(decoded.payload, LocationMessagePayload::Raw(wire.clone()));
    assert_eq!(codec.encode_envelope(1, &decoded)?.payload, wire);

    // Non-canonical overlong 7-bit string length prefix ([0x80, 0x00] for "") must also fall back
    // to Raw losslessly instead of normalizing to [0x00].
    let overlong_wire = Bytes::from_static(&[0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
    let overlong_env = OutgoingMessage::new(MessageType::LocationMessage, 1, overlong_wire.clone());
    let decoded_overlong = codec.decode_envelope(&overlong_env)?;
    assert_eq!(
        decoded_overlong.payload,
        LocationMessagePayload::Raw(overlong_wire.clone())
    );
    assert_eq!(
        codec.encode_envelope(1, &decoded_overlong)?.payload,
        overlong_wire
    );
    Ok(())
}

#[test]
fn smapi_context_enforces_byte_limit_and_warns_on_non_array_mods() -> TestResult {
    // Blank "ID" falls through to non-empty "UniqueID".
    let fallback_uid = SmapiModContext::from_raw_json(
        r#"{"Mods":[{"ID":"  ","UniqueID":"Author.FallbackMod","Version":"1.0.0"}]}"#,
        8,
    );
    assert_eq!(fallback_uid.parse_status, SmapiContextParseStatus::Parsed);
    assert!(fallback_uid.has_mod("Author.FallbackMod"));

    let broken_mods = SmapiModContext::from_raw_json(r#"{"GameVersion":"1.6.15","Mods":"bad"}"#, 8);
    assert!(broken_mods.is_valid_json());
    assert!(broken_mods.mods.is_empty());
    assert_eq!(
        broken_mods.parse_status,
        SmapiContextParseStatus::ParsedWithWarnings {
            skipped_mod_entries: 1,
            truncated_mods: false,
        }
    );

    let full_codec = ProvisionalV16SmapiContextCodec::new();
    let env = full_codec.encode_envelope(5, &broken_mods)?;
    let tight = ProvisionalV16SmapiContextCodec::with_limits(
        PacketLimits::default().with_max_smapi_context_bytes(16),
    );
    assert!(matches!(
        tight.encode_envelope(5, &broken_mods),
        Err(PacketError::Binary(BinaryError::LengthLimitExceeded { .. }))
    ));
    assert!(matches!(
        tight.decode_envelope(&env),
        Err(PacketError::Binary(BinaryError::LengthLimitExceeded { .. }))
    ));
    Ok(())
}

#[test]
fn all_codecs_reject_wrong_message_type() {
    let wrong = OutgoingMessage::system(MessageType::FarmerDelta, Bytes::new());

    assert!(matches!(
        ProvisionalV16ChatCodec::new().decode_envelope(&wrong),
        Err(PacketError::UnexpectedMessageType {
            expected: MessageType::ChatMessage,
            actual: MessageType::FarmerDelta,
        })
    ));
    assert!(matches!(
        ProvisionalV16ForceKickCodec::new().decode_envelope(&wrong),
        Err(PacketError::UnexpectedMessageType {
            expected: MessageType::ForceKick,
            actual: MessageType::FarmerDelta,
        })
    ));
    assert!(matches!(
        ProvisionalV16ServerToClientsCodec::new().decode_envelope(&wrong),
        Err(PacketError::UnexpectedMessageType {
            expected: MessageType::ServerToClientsMessage,
            actual: MessageType::FarmerDelta,
        })
    ));
    assert!(matches!(
        ProvisionalV16WarpFarmerCodec::new().decode_envelope(&wrong),
        Err(PacketError::UnexpectedMessageType {
            expected: MessageType::WarpFarmer,
            actual: MessageType::FarmerDelta,
        })
    ));
    assert!(matches!(
        ProvisionalV16LocationMessageCodec::new().decode_envelope(&wrong),
        Err(PacketError::UnexpectedMessageType {
            expected: MessageType::LocationMessage,
            actual: MessageType::FarmerDelta,
        })
    ));
    assert!(matches!(
        ProvisionalV16SmapiContextCodec::new().decode_envelope(&wrong),
        Err(PacketError::UnexpectedMessageType {
            expected: MessageType::SmapiModContext,
            actual: MessageType::FarmerDelta,
        })
    ));
    assert!(matches!(
        ProvisionalV16SmapiMessageCodec::new().decode_envelope(&wrong),
        Err(PacketError::UnexpectedMessageType {
            expected: MessageType::SmapiModMessage,
            actual: MessageType::FarmerDelta,
        })
    ));
}

#[test]
fn all_codecs_reject_trailing_bytes() -> TestResult {
    let with_extra = |mut env: OutgoingMessage| -> OutgoingMessage {
        let mut bytes = env.payload.to_vec();
        bytes.push(0xEE);
        env.payload = Bytes::from(bytes);
        env
    };

    let chat_env =
        with_extra(ProvisionalV16ChatCodec::new().encode_envelope(1, &ChatMessage::public("hi"))?);
    assert!(matches!(
        ProvisionalV16ChatCodec::new().decode_envelope(&chat_env),
        Err(PacketError::Binary(BinaryError::TrailingBytes(1)))
    ));

    let kick_env = with_extra(
        ProvisionalV16ForceKickCodec::new().encode_envelope(0, &ForceKick::with_reason("bye"))?,
    );
    assert!(matches!(
        ProvisionalV16ForceKickCodec::new().decode_envelope(&kick_env),
        Err(PacketError::Binary(BinaryError::TrailingBytes(1)))
    ));

    let sys_env = with_extra(
        ProvisionalV16ServerToClientsCodec::new()
            .encode_envelope(0, &ServerToClientsMessage::new("k"))?,
    );
    assert!(matches!(
        ProvisionalV16ServerToClientsCodec::new().decode_envelope(&sys_env),
        Err(PacketError::Binary(BinaryError::TrailingBytes(1)))
    ));

    let warp_env = with_extra(ProvisionalV16WarpFarmerCodec::new().encode_envelope(
        1,
        &WarpFarmer {
            location_name: "Farm".to_owned(),
            tile_x: 1,
            tile_y: 2,
            facing: FacingDirection::Up,
            is_structure: false,
        },
    )?);
    assert!(matches!(
        ProvisionalV16WarpFarmerCodec::new().decode_envelope(&warp_env),
        Err(PacketError::Binary(BinaryError::TrailingBytes(1)))
    ));

    let ctx_env = with_extra(
        ProvisionalV16SmapiContextCodec::new()
            .encode_envelope(1, &SmapiModContext::from_raw_json("{}", 8))?,
    );
    assert!(matches!(
        ProvisionalV16SmapiContextCodec::new().decode_envelope(&ctx_env),
        Err(PacketError::Binary(BinaryError::TrailingBytes(1)))
    ));

    let msg_env = with_extra(ProvisionalV16SmapiMessageCodec::new().encode_envelope(
        1,
        &SmapiModMessage::broadcast("A.Mod", "t", Bytes::from_static(b"x")),
    )?);
    assert!(matches!(
        ProvisionalV16SmapiMessageCodec::new().decode_envelope(&msg_env),
        Err(PacketError::Binary(BinaryError::TrailingBytes(1)))
    ));
    Ok(())
}

#[test]
fn all_codecs_reject_truncated_invalid_utf8_malicious_lengths_and_advance_cursor() -> TestResult {
    // 1. Truncated buffers -> UnexpectedEof.
    let mut trunc_chat = BinaryReader::new(&[0u8; 4]);
    assert!(matches!(
        ProvisionalV16ChatCodec::new().decode_payload(&mut trunc_chat),
        Err(PacketError::Binary(BinaryError::UnexpectedEof { .. }))
    ));

    let mut trunc_warp = BinaryReader::new(&[0x04, b'F', b'a', b'r', b'm', 0x01]);
    assert!(matches!(
        ProvisionalV16WarpFarmerCodec::new().decode_payload(&mut trunc_warp),
        Err(PacketError::Binary(BinaryError::UnexpectedEof { .. }))
    ));

    let mut trunc_sys = BinaryReader::new(&[0x01, b'k', 0x01]);
    assert!(matches!(
        ProvisionalV16ServerToClientsCodec::new().decode_payload(&mut trunc_sys),
        Err(PacketError::Binary(BinaryError::UnexpectedEof { .. }))
    ));

    // 2. Invalid UTF-8 string bytes -> InvalidUtf8.
    let invalid_utf8 = [0x02, 0xFF, 0xFE];
    let mut bad_kick = BinaryReader::new(&invalid_utf8);
    assert!(matches!(
        ProvisionalV16ForceKickCodec::new().decode_payload(&mut bad_kick),
        Err(PacketError::Binary(BinaryError::InvalidUtf8(_)))
    ));

    // 3. Malicious u16::MAX collection count on tiny buffer rejected without OOM.
    let mut giant_args = BinaryWriter::new();
    giant_args.write_str("k")?;
    giant_args.write_u16(u16::MAX);
    let mut giant_sys_r = BinaryReader::new(giant_args.as_slice());
    assert!(matches!(
        ProvisionalV16ServerToClientsCodec::new().decode_payload(&mut giant_sys_r),
        Err(PacketError::CollectionTooLarge { len: 65535, .. })
    ));

    // 4. Negative WriteSkippable length in SmapiModMessage rejected cleanly.
    let mut neg_smapi = BinaryWriter::new();
    neg_smapi.write_str("A.Mod")?;
    neg_smapi.write_str("t")?;
    neg_smapi.write_u16(0);
    neg_smapi.write_u16(0);
    neg_smapi.write_i32(-42);
    let mut neg_r = BinaryReader::new(neg_smapi.as_slice());
    assert!(matches!(
        ProvisionalV16SmapiMessageCodec::new().decode_payload(&mut neg_r),
        Err(PacketError::Binary(BinaryError::NegativeLength {
            value: -42,
            ..
        }))
    ));

    // 5. Sequential decoding from a shared BinaryReader advances cursor accurately.
    let mut stream = BinaryWriter::new();
    let chat = ChatMessage::public("Привет");
    let warp = WarpFarmer {
        location_name: "Town".to_owned(),
        tile_x: 10,
        tile_y: 20,
        facing: FacingDirection::Right,
        is_structure: false,
    };
    ProvisionalV16ChatCodec::new().encode_payload(&chat, &mut stream)?;
    let boundary = stream.len();
    ProvisionalV16WarpFarmerCodec::new().encode_payload(&warp, &mut stream)?;

    let mut reader = BinaryReader::new(stream.as_slice());
    let decoded_chat = ProvisionalV16ChatCodec::new().decode_payload(&mut reader)?;
    assert_eq!(decoded_chat, chat);
    assert_eq!(reader.position(), boundary);
    let decoded_warp = ProvisionalV16WarpFarmerCodec::new().decode_payload(&mut reader)?;
    assert_eq!(decoded_warp, warp);
    assert!(reader.ensure_empty().is_ok());
    Ok(())
}

#[test]
fn location_delta_packet_roundtrip_limits_and_malformed_inputs() -> TestResult {
    let codec = ProvisionalV16LocationDeltaCodec::new();
    let pkt = LocationDeltaPacket::new("FarmHouse#inst_1", true, Bytes::from_static(&[1, 2, 3, 4]));
    let env = codec.encode_envelope(42, &pkt)?;
    assert_eq!(env.message_type, MessageType::LocationDelta);
    assert_eq!(env.source_farmer_id, 42);
    assert_eq!(codec.decode_envelope(&env)?, pkt);

    // Wrong message type must be rejected.
    let wrong = OutgoingMessage::new(MessageType::LocationMessage, 42, env.payload.clone());
    assert!(matches!(
        codec.decode_envelope(&wrong),
        Err(PacketError::UnexpectedMessageType {
            expected: MessageType::LocationDelta,
            actual: MessageType::LocationMessage,
        })
    ));

    // Trailing bytes must be rejected.
    let mut extra = env.payload.to_vec();
    extra.push(0xFF);
    let with_trailing = OutgoingMessage::new(MessageType::LocationDelta, 42, Bytes::from(extra));
    assert!(codec.decode_envelope(&with_trailing).is_err());

    // Truncated payload must fail cleanly.
    let mut trunc = BinaryReader::new(&env.payload[..env.payload.len().saturating_sub(2)]);
    assert!(codec.decode_payload(&mut trunc).is_err());

    // Anti-OOM max_raw_payload_bytes enforcement on encode and decode.
    let tight = ProvisionalV16LocationDeltaCodec::with_limits(
        PacketLimits::default().with_max_raw_payload_bytes(8),
    );
    let oversized = LocationDeltaPacket::new("Farm", false, Bytes::from(vec![0xAA; 16]));
    assert!(matches!(
        tight.encode_envelope(1, &oversized),
        Err(PacketError::PayloadTooLarge { .. })
    ));
    let wide_env = codec.encode_envelope(1, &oversized)?;
    assert!(matches!(
        tight.decode_envelope(&wide_env),
        Err(PacketError::PayloadTooLarge { .. })
    ));
    Ok(())
}

#[test]
fn day_sync_packets_roundtrip_and_wrong_message_type_guards() -> TestResult {
    let codecs = DaySyncCodecs::new();

    // 1. ReadySync (31) roundtrip including Unknown kind preservation.
    let ready = ReadySync::status(READY_CHECK_SLEEP, ReadySyncKind::Update, 3, 5);
    let ready_env = codecs.ready_sync.encode_envelope(0, &ready)?;
    assert_eq!(ready_env.message_type, MessageType::ReadySync);
    assert_eq!(codecs.ready_sync.decode_envelope(&ready_env)?, ready);

    let unknown_ready = ReadySync::status(READY_CHECK_NEW_DAY, ReadySyncKind::Unknown(77), 1, 2);
    let unknown_env = codecs.ready_sync.encode_envelope(10, &unknown_ready)?;
    assert_eq!(
        codecs.ready_sync.decode_envelope(&unknown_env)?,
        unknown_ready
    );

    // 2. StartNewDaySync (30) roundtrip with optional payload.
    let start = StartNewDaySync::new(7, true, 15_000).with_payload(Bytes::from_static(b"meta"));
    let start_env = codecs.start_new_day_sync.encode_envelope(0, &start)?;
    assert_eq!(start_env.message_type, MessageType::StartNewDaySync);
    assert_eq!(
        codecs.start_new_day_sync.decode_envelope(&start_env)?,
        start
    );

    // 3. NewDaySync (14) roundtrip (both server release and client ACK).
    let release = NewDaySync::release(7, 2, Season::Winter, 28, true);
    let release_env = codecs.new_day_sync.encode_envelope(0, &release)?;
    assert_eq!(release_env.message_type, MessageType::NewDaySync);
    assert_eq!(codecs.new_day_sync.decode_envelope(&release_env)?, release);

    let ack = NewDaySync::client_ack(7);
    let ack_env = codecs.new_day_sync.encode_envelope(101, &ack)?;
    assert_eq!(codecs.new_day_sync.decode_envelope(&ack_env)?, ack);

    // 4. Wrong message types rejected.
    let wrong = OutgoingMessage::system(MessageType::ChatMessage, Bytes::new());
    assert!(matches!(
        codecs.ready_sync.decode_envelope(&wrong),
        Err(PacketError::UnexpectedMessageType {
            expected: MessageType::ReadySync,
            ..
        })
    ));
    assert!(matches!(
        codecs.start_new_day_sync.decode_envelope(&wrong),
        Err(PacketError::UnexpectedMessageType {
            expected: MessageType::StartNewDaySync,
            ..
        })
    ));
    assert!(matches!(
        codecs.new_day_sync.decode_envelope(&wrong),
        Err(PacketError::UnexpectedMessageType {
            expected: MessageType::NewDaySync,
            ..
        })
    ));
    Ok(())
}

#[test]
fn day_sync_packets_enforce_limits_and_reject_malformed_inputs() -> TestResult {
    let codecs = DaySyncCodecs::new();
    let start_env = codecs
        .start_new_day_sync
        .encode_envelope(0, &StartNewDaySync::new(7, true, 15_000))?;
    let release_env = codecs
        .new_day_sync
        .encode_envelope(0, &NewDaySync::release(7, 2, Season::Winter, 28, true))?;

    // Trailing bytes & truncation rejected.
    let mut extra = release_env.payload.to_vec();
    extra.push(0xAA);
    let trailing_new_day = OutgoingMessage::new(MessageType::NewDaySync, 0, Bytes::from(extra));
    assert!(matches!(
        codecs.new_day_sync.decode_envelope(&trailing_new_day),
        Err(PacketError::Binary(BinaryError::TrailingBytes(1)))
    ));
    let mut trunc_start = BinaryReader::new(&start_env.payload[..4]);
    assert!(
        codecs
            .start_new_day_sync
            .decode_payload(&mut trunc_start)
            .is_err()
    );

    // Anti-OOM limits enforced symmetrically on encode and decode.
    let tight = DaySyncCodecs::with_limits(
        PacketLimits::default()
            .with_max_string_bytes(4)
            .with_max_raw_payload_bytes(16),
    );
    let long_check = ReadySync::client_signal("very_long_check_id", ReadySyncKind::Ready);
    assert!(tight.ready_sync.encode_envelope(1, &long_check).is_err());
    let wide_ready_env = codecs.ready_sync.encode_envelope(1, &long_check)?;
    assert!(tight.ready_sync.decode_envelope(&wide_ready_env).is_err());

    let big_start = StartNewDaySync::new(1, false, 1000).with_payload(Bytes::from(vec![0xBB; 32]));
    assert!(matches!(
        tight.start_new_day_sync.encode_envelope(0, &big_start),
        Err(PacketError::PayloadTooLarge { .. })
    ));
    let wide_start_env = codecs.start_new_day_sync.encode_envelope(0, &big_start)?;
    assert!(matches!(
        tight.start_new_day_sync.decode_envelope(&wide_start_env),
        Err(PacketError::PayloadTooLarge { .. })
    ));

    let big_new = NewDaySync::release(1, 1, Season::Spring, 2, false)
        .with_payload(Bytes::from(vec![0xCC; 32]));
    assert!(matches!(
        tight.new_day_sync.encode_envelope(0, &big_new),
        Err(PacketError::PayloadTooLarge { .. })
    ));
    let wide_new_env = codecs.new_day_sync.encode_envelope(0, &big_new)?;
    assert!(matches!(
        tight.new_day_sync.decode_envelope(&wide_new_env),
        Err(PacketError::PayloadTooLarge { .. })
    ));
    Ok(())
}

proptest! {
    #[test]
    fn prop_chat_cyrillic_always_encodes_as_ru(
        prefix in "[a-zA-Z0-9 ]{0,32}",
        cyrillic in "[а-яА-ЯёЁ]{1,32}",
        suffix in "[a-zA-Z0-9 !?]{0,32}",
        recipient in any::<i64>(),
        initial_lang in any::<u8>(),
    ) {
        let text = format!("{prefix}{cyrillic}{suffix}");
        prop_assert_eq!(detect_chat_language(&text), LanguageCode::Ru);

        let codec = ProvisionalV16ChatCodec::new();
        let msg = ChatMessage::with_language(recipient, LanguageCode::from_wire(initial_lang), text.clone());
        let env = codec.encode_envelope(1, &msg);
        prop_assert!(env.is_ok());
        if let Ok(env) = env {
            let decoded = codec.decode_envelope(&env);
            prop_assert_eq!(
                decoded,
                Ok(ChatMessage {
                    recipient_farmer_id: recipient,
                    language: LanguageCode::Ru,
                    message: text,
                })
            );
        }
    }

    #[test]
    fn prop_core_packets_roundtrip(
        loc in "[A-Za-z0-9_#]{0,40}",
        tile_x in any::<i32>(),
        tile_y in any::<i32>(),
        facing_byte in any::<u8>(),
        is_structure in any::<bool>(),
        body in prop::collection::vec(any::<u8>(), 0..128),
        args in prop::collection::vec("[a-zA-Z0-9а-яА-Я ]{0,24}", 0..8),
    ) {
        let warp = WarpFarmer {
            location_name: loc.clone(),
            tile_x,
            tile_y,
            facing: FacingDirection::from_wire(facing_byte),
            is_structure,
        };
        let warp_codec = ProvisionalV16WarpFarmerCodec::new();
        let warp_env = warp_codec.encode_envelope(1, &warp);
        prop_assert!(warp_env.is_ok());
        if let Ok(env) = warp_env {
            prop_assert_eq!(warp_codec.decode_envelope(&env), Ok(warp));
        }

        let loc_msg = LocationMessage::scoped(loc.clone(), is_structure, Bytes::from(body.clone()));
        let loc_codec = ProvisionalV16LocationMessageCodec::new();
        let loc_env = loc_codec.encode_envelope(1, &loc_msg);
        prop_assert!(loc_env.is_ok());
        if let Ok(env) = loc_env {
            prop_assert_eq!(loc_codec.decode_envelope(&env), Ok(loc_msg));
        }

        let loc_delta = LocationDeltaPacket::new(loc.clone(), is_structure, Bytes::from(body.clone()));
        let delta_codec = ProvisionalV16LocationDeltaCodec::new();
        let delta_env = delta_codec.encode_envelope(7, &loc_delta);
        prop_assert!(delta_env.is_ok());
        if let Ok(env) = delta_env {
            prop_assert_eq!(delta_codec.decode_envelope(&env), Ok(loc_delta));
        }

        let ready = ReadySync::status(
            loc.clone(),
            ReadySyncKind::from_wire(facing_byte),
            tile_x.unsigned_abs(),
            tile_y.unsigned_abs(),
        );
        let ready_codec = ProvisionalV16ReadySyncCodec::new();
        let ready_env = ready_codec.encode_envelope(1, &ready);
        prop_assert!(ready_env.is_ok());
        if let Ok(env) = ready_env {
            prop_assert_eq!(ready_codec.decode_envelope(&env), Ok(ready));
        }

        let start = StartNewDaySync::new(
            u64::from(tile_x.unsigned_abs()),
            is_structure,
            tile_y.unsigned_abs(),
        )
        .with_payload(Bytes::from(body.clone()));
        let start_codec = ProvisionalV16StartNewDaySyncCodec::new();
        let start_env = start_codec.encode_envelope(0, &start);
        prop_assert!(start_env.is_ok());
        if let Ok(env) = start_env {
            prop_assert_eq!(start_codec.decode_envelope(&env), Ok(start));
        }

        let new_day = NewDaySync::release(
            u64::from(tile_x.unsigned_abs()),
            tile_x,
            Season::from_wire(i32::from(facing_byte % 5)),
            tile_y,
            is_structure,
        )
        .with_payload(Bytes::from(body));
        let new_day_codec = ProvisionalV16NewDaySyncCodec::new();
        let new_day_env = new_day_codec.encode_envelope(0, &new_day);
        prop_assert!(new_day_env.is_ok());
        if let Ok(env) = new_day_env {
            prop_assert_eq!(new_day_codec.decode_envelope(&env), Ok(new_day));
        }

        let sys_msg = ServerToClientsMessage::with_args(loc, args);
        let sys_codec = ProvisionalV16ServerToClientsCodec::new();
        let sys_env = sys_codec.encode_envelope(0, &sys_msg);
        prop_assert!(sys_env.is_ok());
        if let Ok(env) = sys_env {
            prop_assert_eq!(sys_codec.decode_envelope(&env), Ok(sys_msg));
        }
    }

    #[test]
    fn prop_all_packet_decoders_never_panic_on_arbitrary_bytes(
        raw in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        let mut r1 = BinaryReader::new(&raw);
        let _ = ProvisionalV16ChatCodec::new().decode_payload(&mut r1);

        let mut r2 = BinaryReader::new(&raw);
        let _ = ProvisionalV16ForceKickCodec::new().decode_payload(&mut r2);

        let mut r3 = BinaryReader::new(&raw);
        let _ = ProvisionalV16ServerToClientsCodec::new().decode_payload(&mut r3);

        let mut r4 = BinaryReader::new(&raw);
        let _ = ProvisionalV16WarpFarmerCodec::new().decode_payload(&mut r4);

        let mut r5 = BinaryReader::new(&raw);
        let loc_res = ProvisionalV16LocationMessageCodec::new().decode_payload(&mut r5);
        // Within limits, LocationMessage always succeeds (Structured or Raw fallback).
        prop_assert!(loc_res.is_ok());

        let mut r6 = BinaryReader::new(&raw);
        let _ = ProvisionalV16SmapiContextCodec::new().decode_payload(&mut r6);

        let mut r7 = BinaryReader::new(&raw);
        let _ = ProvisionalV16SmapiMessageCodec::new().decode_payload(&mut r7);

        let mut r8 = BinaryReader::new(&raw);
        let _ = ProvisionalV16LocationDeltaCodec::new().decode_payload(&mut r8);

        let mut r9 = BinaryReader::new(&raw);
        let _ = ProvisionalV16ReadySyncCodec::new().decode_payload(&mut r9);

        let mut r10 = BinaryReader::new(&raw);
        let _ = ProvisionalV16StartNewDaySyncCodec::new().decode_payload(&mut r10);

        let mut r11 = BinaryReader::new(&raw);
        let _ = ProvisionalV16NewDaySyncCodec::new().decode_payload(&mut r11);
    }
}
