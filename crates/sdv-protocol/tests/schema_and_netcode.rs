//! Integration and property-based tests for `ProtocolSchema` v1, schema-driven `NetFields`
//! `BitArray` deltas, and `NetRoot` XML (`quick-xml`) codecs (`M2.4`).

use std::io::Cursor;

use bytes::Bytes;
use proptest::prelude::*;
use sdv_protocol::binary::{BinaryError, BinaryReader, BinaryWriter, BitArrayLengthEncoding};
use sdv_protocol::compression::{CompressedPayload, Compressor, ZlibCompressor};
use sdv_protocol::envelope::{EnvelopeError, MessageIdMap, MessageType};
use sdv_protocol::netcode::{
    NetFieldChange, NetFieldFraming, NetFieldKind, NetFieldValue, NetFieldsDelta,
    NetFieldsDeltaCodec, NetRootCodec, NetRootDocument, NetRootWireFraming, NetcodeError,
    NetcodeLimits, ProvisionalV16NetFieldsDeltaCodec, ProvisionalV16NetRootCodec, XmlAttribute,
    XmlElement, XmlLimits, XmlNode,
};
use sdv_protocol::schema::{
    DeclaredNetFieldInfo, ExtractionMethod, FieldResolution, NetFieldEntry, NetFieldsTypeSchema,
    ProtocolSchema, SUPPORTED_SCHEMA_VERSION, SchemaError, SchemaLimits,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn synthetic_offline_schema_roundtrips_and_indexes_types_and_ids() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    assert_eq!(schema.schema_version(), SUPPORTED_SCHEMA_VERSION);
    assert!(schema.is_synthetic_offline());
    assert_eq!(schema.protocol_version(), Some("1.6.15"));
    assert_eq!(schema.game_version(), Some("1.6.15"));
    schema.verify_protocol_version("1.6.15")?;

    // JSON serialization roundtrip matches strict ProtocolSchema v1 contract.
    let json = schema.to_json_string()?;
    let reloaded = ProtocolSchema::from_json_str(&json)?;
    assert_eq!(reloaded.document(), schema.document());
    assert_eq!(reloaded.message_id_map(), schema.message_id_map());

    // Reader loader with bounded limits succeeds and rejects oversized payloads cleanly.
    let from_reader =
        ProtocolSchema::from_json_reader(Cursor::new(json.as_bytes()), SchemaLimits::default())?;
    assert_eq!(from_reader.document(), schema.document());

    let too_small = SchemaLimits::default().with_max_schema_bytes(32);
    assert!(matches!(
        ProtocolSchema::from_json_reader(Cursor::new(json.as_bytes()), too_small),
        Err(SchemaError::SchemaTooLarge { max: 32, .. })
    ));

    // MessageIdMap & LanguageCode projections work out of the box.
    assert_eq!(schema.message_id_map().decode(0), MessageType::FarmerDelta);
    assert_eq!(schema.message_id_map().decode(10), MessageType::ChatMessage);
    assert_eq!(schema.message_id_map().decode(23), MessageType::ForceKick);
    assert_eq!(
        schema.message_id_map().decode(254),
        MessageType::SmapiModMessage
    );
    assert_eq!(
        schema.message_id_map().decode(255),
        MessageType::SmapiModContext
    );
    assert_eq!(schema.language_code("en"), Some(0));
    assert_eq!(schema.language_code("ja"), Some(1));
    assert_eq!(schema.language_code("ru"), Some(2));

    // Core NetFields types are addressable by FQN and unambiguous short name.
    for (fqn, short) in [
        ("StardewValley.Character", "Character"),
        ("StardewValley.Farmer", "Farmer"),
        ("StardewValley.GameLocation", "GameLocation"),
        ("StardewValley.Network.NetWorldState", "NetWorldState"),
        ("StardewValley.FarmerTeam", "FarmerTeam"),
        ("StardewValley.Network.NetMutex", "NetMutex"),
        ("StardewValley.Network.NetPosition", "NetPosition"),
    ] {
        let by_fqn = schema.net_fields_type(fqn);
        assert!(by_fqn.is_some(), "missing FQN {fqn}");
        assert_eq!(schema.find_net_fields_type(short), by_fqn);
    }
    Ok(())
}

#[test]
fn schema_loader_rejects_incompatible_versions_and_corrupted_indices() -> TestResult {
    // 1. Future schemaVersion (with unknown top-level field!) must report UnsupportedSchemaVersion.
    let future_v2 = r#"{
        "schemaVersion": 2,
        "futureFieldAddedInV2": true
    }"#;
    assert_eq!(
        ProtocolSchema::from_json_str(future_v2),
        Err(SchemaError::UnsupportedSchemaVersion {
            supported: 1,
            actual: 2,
        })
    );

    // 2. Zero / negative schemaVersion rejected cleanly.
    let zero_v = r#"{"schemaVersion": 0}"#;
    assert_eq!(
        ProtocolSchema::from_json_str(zero_v),
        Err(SchemaError::UnsupportedSchemaVersion {
            supported: 1,
            actual: 0,
        })
    );

    // 3. Incompatible protocolVersion detected by verify_protocol_version.
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    assert_eq!(
        schema.verify_protocol_version("1.7.0"),
        Err(SchemaError::IncompatibleProtocolVersion {
            expected: "1.7.0".to_owned(),
            actual: Some("1.6.15".to_owned()),
        })
    );

    // 4. Shifted/non-sequential NetFields index is rejected so BitArray masks never silently shift.
    let mut doc = schema.document().clone();
    if let Some(farmer) = doc
        .net_fields
        .iter_mut()
        .find(|t| t.type_name == "StardewValley.Farmer")
        && let Some(second) = farmer.registered_fields.get_mut(1)
    {
        second.index = 99;
    }
    assert!(matches!(
        ProtocolSchema::from_document(doc, SchemaLimits::default()),
        Err(SchemaError::NonSequentialFieldIndex {
            expected: 1,
            actual: 99,
            ..
        })
    ));

    // 5. Duplicate typeName is rejected.
    let mut dup_doc = schema.document().clone();
    if let Some(first) = dup_doc.net_fields.first().cloned() {
        dup_doc.net_fields.push(first);
    }
    assert!(matches!(
        ProtocolSchema::from_document(dup_doc, SchemaLimits::default()),
        Err(SchemaError::DuplicateNetFieldsType { .. })
    ));

    // 6. MessageIdMap supports atomic ID swaps in future schema versions and rejects duplicates.
    let swapped = MessageIdMap::from_provisional_with_overrides([
        (MessageType::ChatMessage, 18),
        (MessageType::ServerToClientsMessage, 10),
    ])?;
    assert_eq!(swapped.decode(18), MessageType::ChatMessage);
    assert_eq!(swapped.decode(10), MessageType::ServerToClientsMessage);
    assert_eq!(swapped.encode(MessageType::ChatMessage)?, 18);
    assert_eq!(swapped.encode(MessageType::ServerToClientsMessage)?, 10);

    assert!(matches!(
        MessageIdMap::from_provisional_with_overrides([
            (MessageType::ChatMessage, 50),
            (MessageType::ForceKick, 50),
        ]),
        Err(EnvelopeError::DuplicateWireId { wire_id: 50, .. })
    ));

    // 7. Non-packet constants in Multiplayer are ignored while valid swaps load cleanly.
    let mut swap_doc = schema.document().clone();
    for entry in &mut swap_doc.multiplayer.constants {
        if entry.name == "chatMessage" {
            entry.value = 18;
        } else if entry.name == "serverToClientsMessage" {
            entry.value = 10;
        }
    }
    let swapped_schema = ProtocolSchema::from_document(swap_doc, SchemaLimits::default())?;
    assert_eq!(
        swapped_schema.message_id_map().decode(18),
        MessageType::ChatMessage
    );
    assert_eq!(
        swapped_schema.message_id_map().decode(10),
        MessageType::ServerToClientsMessage
    );
    Ok(())
}

#[test]
fn net_fields_delta_roundtrips_primitives_nested_and_opaque_across_all_strategies() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();

    // Build a rich Farmer delta with primitives, nested NetPosition, and Opaque fallback field.
    let mut pos_delta = NetFieldsDelta::new("StardewValley.Network.NetPosition");
    pos_delta.set_field(
        &schema,
        "position",
        NetFieldValue::Vector2 {
            x: 128.5,
            y: 256.25,
        },
    )?;
    pos_delta.set_field(&schema, "paused", NetFieldValue::Bool(false))?;

    let mut farmer_delta = NetFieldsDelta::new("StardewValley.Farmer");
    farmer_delta.set_field(&schema, "name", NetFieldValue::String("Иван".to_owned()))?;
    farmer_delta.set_field(
        &schema,
        "position",
        NetFieldValue::Nested(Box::new(pos_delta)),
    )?;
    farmer_delta.set_field(&schema, "maxStamina", NetFieldValue::Int32(270))?;
    farmer_delta.set_field(&schema, "isSitting", NetFieldValue::Bool(true))?;
    farmer_delta.set_field(
        &schema,
        "inventory",
        NetFieldValue::Opaque(Bytes::from_static(&[0xDE, 0xAD, 0xBE, 0xEF])),
    )?;

    assert_eq!(
        farmer_delta.get_by_name("maxStamina"),
        Some(&NetFieldValue::Int32(270))
    );

    // Roundtrip across every combination of BitArrayLengthEncoding x NetFieldFraming.
    for bit_enc in [
        BitArrayLengthEncoding::ByteCountU8,
        BitArrayLengthEncoding::ByteCount7Bit,
        BitArrayLengthEncoding::BitCount7Bit,
        BitArrayLengthEncoding::BitCountI32,
    ] {
        for framing in [NetFieldFraming::SkippablePerField, NetFieldFraming::Direct] {
            let codec = ProvisionalV16NetFieldsDeltaCodec::with_config(
                bit_enc,
                framing,
                NetcodeLimits::default(),
            );
            let encoded = codec.encode_delta_to_bytes(&schema, &farmer_delta)?;
            let decoded =
                codec.decode_delta_from_bytes(&schema, "StardewValley.Farmer", &encoded)?;
            assert_eq!(decoded, farmer_delta);
        }
    }

    // Empty delta (zero dirty bits) also roundtrips cleanly.
    let empty = NetFieldsDelta::new("StardewValley.Network.NetWorldState");
    let codec = ProvisionalV16NetFieldsDeltaCodec::new();
    let encoded_empty = codec.encode_delta_to_bytes(&schema, &empty)?;
    let decoded_empty = codec.decode_delta_from_bytes(
        &schema,
        "StardewValley.Network.NetWorldState",
        &encoded_empty,
    )?;
    assert_eq!(decoded_empty, empty);
    assert!(decoded_empty.is_empty());
    Ok(())
}

#[test]
fn net_fields_delta_rejects_oob_bits_type_mismatch_unsorted_and_depth_limit() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let codec = ProvisionalV16NetFieldsDeltaCodec::new();

    // 1. Out-of-schema bit set in BitArray mask -> FieldIndexOutOfSchema.
    let mut bad_mask = BinaryWriter::new();
    bad_mask.write_u8(2); // 2 backing bytes = 16 bits, bit 15 is out of schema for NetMutex
    bad_mask.write_bytes(&[0x00, 0x80]);
    let raw = bad_mask.into_bytes();
    assert!(matches!(
        codec.decode_delta_from_bytes(&schema, "StardewValley.Network.NetMutex", &raw),
        Err(NetcodeError::FieldIndexOutOfSchema { index: 15, .. })
    ));

    // 2. Type mismatch rejected before wire encoding.
    let mut wrong_type = NetFieldsDelta::new("StardewValley.Farmer");
    assert!(matches!(
        wrong_type.set_field(&schema, "maxStamina", NetFieldValue::Bool(true)),
        Err(NetcodeError::FieldTypeMismatch {
            expected: NetFieldKind::Int32,
            ..
        })
    ));

    // 3. Unsorted or duplicate indices rejected.
    let unsorted = NetFieldsDelta {
        type_name: "StardewValley.GameLocation".to_owned(),
        changes: vec![
            NetFieldChange {
                index: 1,
                name: "isOutdoors".to_owned(),
                value: NetFieldValue::Bool(true),
            },
            NetFieldChange {
                index: 0,
                name: "name".to_owned(),
                value: NetFieldValue::String("Farm".to_owned()),
            },
        ],
    };
    assert!(matches!(
        codec.encode_delta_to_bytes(&schema, &unsorted),
        Err(NetcodeError::UnsortedOrDuplicateFieldIndex {
            previous: 1,
            current: 0,
            ..
        })
    ));

    // 4. Max nesting depth enforced on nested NetFields (encode and decode).
    let mut pos_delta = NetFieldsDelta::new("StardewValley.Network.NetPosition");
    pos_delta.set_field(&schema, "paused", NetFieldValue::Bool(true))?;
    let mut farmer = NetFieldsDelta::new("StardewValley.Farmer");
    farmer.set_field(
        &schema,
        "position",
        NetFieldValue::Nested(Box::new(pos_delta)),
    )?;

    let depth_zero = ProvisionalV16NetFieldsDeltaCodec::with_config(
        BitArrayLengthEncoding::ByteCountU8,
        NetFieldFraming::SkippablePerField,
        NetcodeLimits::default().with_max_nesting_depth(0),
    );
    assert!(matches!(
        depth_zero.encode_delta_to_bytes(&schema, &farmer),
        Err(NetcodeError::NestingDepthExceeded { depth: 1, max: 0 })
    ));
    let valid_wire = codec.encode_delta_to_bytes(&schema, &farmer)?;
    assert!(matches!(
        depth_zero.decode_delta_from_bytes(&schema, "StardewValley.Farmer", &valid_wire),
        Err(NetcodeError::NestingDepthExceeded { depth: 1, max: 0 })
    ));

    // 5. Trailing bytes rejected by decode_delta_from_bytes.
    let mut with_tail = valid_wire.to_vec();
    with_tail.push(0xAA);
    assert!(matches!(
        codec.decode_delta_from_bytes(&schema, "StardewValley.Farmer", &with_tail),
        Err(NetcodeError::Binary(BinaryError::TrailingBytes(1)))
    ));
    Ok(())
}

#[test]
fn net_root_xml_roundtrips_all_framings_escaping_cyrillic_and_compression() -> TestResult {
    let farmer_xml = XmlElement::new("Farmer")
        .with_attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance")
        .with_text_child("name", "Иван & <Фермер> \"1\"")
        .with_text_child("uniqueMultiplayerID", "420001")
        .with_child(
            XmlElement::new("position")
                .with_text_child("X", "64")
                .with_text_child("Y", "128"),
        )
        .with_child(XmlElement::new("emptyTag"));

    let doc = NetRootDocument::new(farmer_xml.clone()).with_clock_tick(17);
    assert_eq!(doc.root_tag(), "Farmer");
    assert_eq!(
        doc.root.child("name").map(XmlElement::text_content),
        Some("Иван & <Фермер> \"1\"".to_owned())
    );
    assert_eq!(
        doc.root.attr("xmlns:xsi"),
        Some("http://www.w3.org/2001/XMLSchema-instance")
    );

    // Roundtrip across all provisional wire framing strategies.
    for framing in [
        NetRootWireFraming::SkippableUtf8,
        NetRootWireFraming::LengthPrefixedString,
        NetRootWireFraming::ClockAndSkippableUtf8,
    ] {
        let codec = ProvisionalV16NetRootCodec::with_config(framing, XmlLimits::default());
        let wire = codec.encode_root_to_bytes(&doc)?;
        let decoded = codec.decode_root_from_bytes(&wire)?;
        assert_eq!(decoded.root, farmer_xml);
        assert_eq!(decoded.include_xml_declaration, doc.include_xml_declaration);
        if framing == NetRootWireFraming::ClockAndSkippableUtf8 {
            assert_eq!(decoded.clock_tick, Some(17));
        } else {
            assert_eq!(decoded.clock_tick, None);
        }
    }

    // Compose large synthetic GameLocation NetRoot (> 1024 bytes) with ZlibCompressor.
    let mut location = XmlElement::new("GameLocation").with_text_child("name", "Town");
    for idx in 0..40 {
        location = location.with_child(
            XmlElement::new("Tile")
                .with_attr("x", idx.to_string())
                .with_attr("y", (idx * 2).to_string())
                .with_text_child("kind", "SyntheticPathTile"),
        );
    }
    let loc_doc = NetRootDocument::new(location);
    let root_codec = ProvisionalV16NetRootCodec::new();
    let raw_wire = root_codec.encode_root_to_bytes(&loc_doc)?;
    assert!(raw_wire.len() > 1024);

    let zlib = ZlibCompressor::new();
    let compressed = zlib.compress_above_default(&raw_wire)?;
    assert!(matches!(compressed, CompressedPayload::Compressed(_)));
    let decompressed = zlib.decompress(compressed.as_bytes())?;
    let restored = root_codec.decode_root_from_bytes(&decompressed)?;
    assert_eq!(restored.root, loc_doc.root);
    Ok(())
}

#[test]
fn net_root_xml_blocks_xxe_doctype_depth_element_and_malformed_attacks() -> TestResult {
    // 1. <!DOCTYPE> (XXE / billion laughs) strictly forbidden.
    let xxe = r#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x "boom">]><Farmer><name>&x;</name></Farmer>"#;
    assert_eq!(
        NetRootDocument::parse_xml(xxe, XmlLimits::default()),
        Err(NetcodeError::XmlDocTypeForbidden)
    );

    // 2. Unknown custom entity reference rejected cleanly.
    let unknown_ent = r#"<Farmer><name>&customEntity;</name></Farmer>"#;
    assert_eq!(
        NetRootDocument::parse_xml(unknown_ent, XmlLimits::default()),
        Err(NetcodeError::XmlUnknownEntity {
            entity: "customEntity".to_owned(),
        })
    );

    // 3. Valid numeric character references decode properly.
    let char_refs = r#"<Farmer><name>&#x41F;&#1088;</name></Farmer>"#;
    let parsed_refs = NetRootDocument::parse_xml(char_refs, XmlLimits::default())?;
    assert_eq!(
        parsed_refs.root.child("name").map(XmlElement::text_content),
        Some("Пр".to_owned())
    );

    // 4. Excessive XML nesting depth rejected iteratively without stack overflow.
    let deep = format!("{}{}", "<a>".repeat(120), "</a>".repeat(120));
    assert!(matches!(
        NetRootDocument::parse_xml(&deep, XmlLimits::default().with_max_depth(32)),
        Err(NetcodeError::XmlDepthExceeded { max: 32, .. })
    ));

    // 5. Element count, attribute count, and total byte limits enforced.
    let many_elems = format!("<R>{}</R>", "<a/>".repeat(20));
    assert!(matches!(
        NetRootDocument::parse_xml(&many_elems, XmlLimits::default().with_max_elements(10)),
        Err(NetcodeError::XmlTooManyElements { max: 10, .. })
    ));
    assert!(matches!(
        NetRootDocument::parse_xml(
            r#"<R a="1" b="2" c="3"/>"#,
            XmlLimits::default().with_max_attributes_per_element(2),
        ),
        Err(NetcodeError::XmlTooManyAttributes { count: 3, max: 2 })
    ));
    assert!(matches!(
        NetRootDocument::parse_xml(
            "<R>0123456789</R>",
            XmlLimits::default().with_max_xml_bytes(8),
        ),
        Err(NetcodeError::XmlTooLarge { max: 8, .. })
    ));

    // 6. Multiple roots, missing root, mismatched tags, and invalid tag names on encode.
    assert_eq!(
        NetRootDocument::parse_xml("   ", XmlLimits::default()),
        Err(NetcodeError::XmlMissingRoot)
    );
    assert_eq!(
        NetRootDocument::parse_xml("<A/><B/>", XmlLimits::default()),
        Err(NetcodeError::XmlMultipleRoots)
    );
    assert!(matches!(
        NetRootDocument::parse_xml("<A></B>", XmlLimits::default()),
        Err(NetcodeError::XmlMalformed { .. })
    ));
    let invalid_doc = NetRootDocument::new(XmlElement::new("Bad Tag>"));
    assert!(matches!(
        invalid_doc.to_xml_string(XmlLimits::default()),
        Err(NetcodeError::XmlInvalidName { .. })
    ));

    // Unknown entity in an XML attribute value is also rejected.
    assert!(matches!(
        NetRootDocument::parse_xml(r#"<Farmer name="&customAttr;"/>"#, XmlLimits::default()),
        Err(NetcodeError::XmlMalformed { .. } | NetcodeError::XmlUnknownEntity { .. })
    ));
    Ok(())
}

#[test]
fn netcode_boundary_limits_and_sequential_stream_cursor_advance() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();

    // Exact boundary for max_opaque_field_bytes and max_string_bytes must succeed in BOTH
    // SkippablePerField and Direct framings, while +1 byte is rejected symmetrically.
    let tight = NetcodeLimits::default()
        .with_max_opaque_field_bytes(16)
        .with_max_string_bytes(12);
    let mut exact = NetFieldsDelta::new("StardewValley.Farmer");
    exact.set_field(&schema, "name", NetFieldValue::String("a".repeat(12)))?;
    exact.set_field(
        &schema,
        "inventory",
        NetFieldValue::Opaque(Bytes::from(vec![0x5A; 16])),
    )?;

    for framing in [NetFieldFraming::SkippablePerField, NetFieldFraming::Direct] {
        let codec = ProvisionalV16NetFieldsDeltaCodec::with_config(
            BitArrayLengthEncoding::ByteCountU8,
            framing,
            tight,
        );
        let wire = codec.encode_delta_to_bytes(&schema, &exact)?;
        let decoded = codec.decode_delta_from_bytes(&schema, "StardewValley.Farmer", &wire)?;
        assert_eq!(decoded, exact);

        let mut too_big_opaque = NetFieldsDelta::new("StardewValley.Farmer");
        too_big_opaque.set_field(
            &schema,
            "inventory",
            NetFieldValue::Opaque(Bytes::from(vec![0x5A; 17])),
        )?;
        assert_eq!(
            codec.encode_delta_to_bytes(&schema, &too_big_opaque),
            Err(NetcodeError::OpaqueFieldTooLarge { len: 17, max: 16 })
        );
    }

    // Sequential decoding of two NetFieldsDeltas and two NetRootDocuments from one shared stream.
    let delta_codec = ProvisionalV16NetFieldsDeltaCodec::new();
    let root_codec = ProvisionalV16NetRootCodec::new();
    let mut stream = BinaryWriter::new();

    let mut d1 = NetFieldsDelta::new("StardewValley.Network.NetWorldState");
    d1.set_field(&schema, "year", NetFieldValue::Int32(3))?;
    let r1 = NetRootDocument::new(XmlElement::new("Farmer").with_text_child("name", "A"));
    let r2 = NetRootDocument::new(XmlElement::new("GameLocation").with_text_child("name", "Farm"));

    delta_codec.encode_delta(&schema, &d1, &mut stream)?;
    let pos_after_d1 = stream.len();
    root_codec.encode_root(&r1, &mut stream)?;
    let pos_after_r1 = stream.len();
    root_codec.encode_root(&r2, &mut stream)?;

    let bytes = stream.into_bytes();
    let mut reader = BinaryReader::new(&bytes);
    assert_eq!(
        delta_codec.decode_delta(&schema, "StardewValley.Network.NetWorldState", &mut reader)?,
        d1
    );
    assert_eq!(reader.position(), pos_after_d1);
    assert_eq!(root_codec.decode_root(&mut reader)?, r1);
    assert_eq!(reader.position(), pos_after_r1);
    assert_eq!(root_codec.decode_root(&mut reader)?, r2);
    reader.ensure_empty()?;

    // Conflicting duplicate MessageType override rejected cleanly.
    assert!(matches!(
        MessageIdMap::from_provisional_with_overrides([
            (MessageType::ChatMessage, 10),
            (MessageType::ChatMessage, 11),
        ]),
        Err(EnvelopeError::ConflictingMessageOverride {
            message_type: MessageType::ChatMessage,
            first_wire_id: 10,
            second_wire_id: 11,
        })
    ));
    Ok(())
}

#[test]
fn schema_extractor_nested_net_fields_and_all_primitive_kinds_roundtrip() -> TestResult {
    let mut doc = ProtocolSchema::synthetic_offline_1_6_15()
        .document()
        .clone();

    // Synthetic type mirroring exact schema-extractor output:
    // - NestedField where `netType == "Netcode.NetFields"` and `declaringType` is an interface,
    //   forcing resolution through `declaredNetFields`.
    // - All primitive Net* kinds (Byte, Int64, Float32, Float64, Point, Color).
    let field = |index: usize, name: &str, net_type: &str| NetFieldEntry {
        index,
        name: name.to_owned(),
        member_name: Some(name.to_owned()),
        declaring_type: Some("Synthetic.AllKinds".to_owned()),
        net_type: Some(net_type.to_owned()),
        value_type: None,
        resolution: FieldResolution::Field,
        source_method: "Synthetic.AllKinds.initNetFields".to_owned(),
    };
    doc.net_fields.push(NetFieldsTypeSchema {
        type_name: "Synthetic.AllKinds".to_owned(),
        base_type: None,
        net_fields_member: Some("NetFields".to_owned()),
        extraction_method: ExtractionMethod::IlInitNetFields,
        inheritance_chain: vec!["Synthetic.AllKinds".to_owned()],
        registered_fields: vec![
            field(0, "b", "Netcode.NetByte"),
            field(1, "l", "Netcode.NetLong"),
            field(2, "f", "Netcode.NetFloat"),
            field(3, "d", "Netcode.NetDouble"),
            field(4, "pt", "Netcode.NetPoint"),
            field(5, "col", "Netcode.NetColor"),
            NetFieldEntry {
                index: 6,
                name: "pos".to_owned(),
                member_name: Some("pos.NetFields".to_owned()),
                declaring_type: Some("Netcode.INetObject".to_owned()),
                net_type: Some("Netcode.NetFields".to_owned()),
                value_type: None,
                resolution: FieldResolution::NestedField,
                source_method: "Synthetic.AllKinds.initNetFields".to_owned(),
            },
        ],
        declared_net_fields: vec![DeclaredNetFieldInfo {
            member_name: "pos".to_owned(),
            declaring_type: "Synthetic.AllKinds".to_owned(),
            net_type: "StardewValley.Network.NetPosition".to_owned(),
            value_type: None,
        }],
        warnings: Vec::new(),
    });

    let schema = ProtocolSchema::from_document(doc, SchemaLimits::default())?;

    // Short type name "NetPosition" is accepted inside NetFieldValue::Nested and canonicalizes.
    let mut nested = NetFieldsDelta::new("NetPosition");
    nested.set_field(
        &schema,
        "position",
        NetFieldValue::Vector2 { x: -3.5, y: 42.25 },
    )?;
    nested.set_field(&schema, "paused", NetFieldValue::Bool(true))?;

    let mut delta = NetFieldsDelta::new("Synthetic.AllKinds");
    delta.set_field(&schema, "b", NetFieldValue::Byte(0xAB))?;
    delta.set_field(&schema, "l", NetFieldValue::Int64(-9_000_000_000))?;
    delta.set_field(&schema, "f", NetFieldValue::Float32(1.5))?;
    delta.set_field(&schema, "d", NetFieldValue::Float64(-123.456_789))?;
    delta.set_field(&schema, "pt", NetFieldValue::Point { x: -10, y: 20 })?;
    delta.set_field(&schema, "col", NetFieldValue::Color(0xFF11_2233))?;
    delta.set_field(&schema, "pos", NetFieldValue::Nested(Box::new(nested)))?;

    // Tight opaque/string limits must NOT choke nested NetFields blocks!
    let tight = NetcodeLimits::default()
        .with_max_opaque_field_bytes(4)
        .with_max_string_bytes(4);
    for framing in [NetFieldFraming::SkippablePerField, NetFieldFraming::Direct] {
        let codec = ProvisionalV16NetFieldsDeltaCodec::with_config(
            BitArrayLengthEncoding::ByteCountU8,
            framing,
            tight,
        );
        let wire = codec.encode_delta_to_bytes(&schema, &delta)?;
        let decoded = codec.decode_delta_from_bytes(&schema, "Synthetic.AllKinds", &wire)?;
        assert_eq!(decoded.get_by_name("b"), Some(&NetFieldValue::Byte(0xAB)));
        assert_eq!(
            decoded.get_by_name("l"),
            Some(&NetFieldValue::Int64(-9_000_000_000))
        );
        assert_eq!(decoded.get_by_name("f"), Some(&NetFieldValue::Float32(1.5)));
        assert_eq!(
            decoded.get_by_name("d"),
            Some(&NetFieldValue::Float64(-123.456_789))
        );
        assert_eq!(
            decoded.get_by_name("pt"),
            Some(&NetFieldValue::Point { x: -10, y: 20 })
        );
        assert_eq!(
            decoded.get_by_name("col"),
            Some(&NetFieldValue::Color(0xFF11_2233))
        );
        assert!(matches!(
            decoded.get_by_name("pos"),
            Some(NetFieldValue::Nested(inner))
                if inner.type_name == "StardewValley.Network.NetPosition"
                    && inner.get_by_name("paused") == Some(&NetFieldValue::Bool(true))
        ));
    }
    Ok(())
}

#[test]
fn streaming_large_net_root_xml_and_schema_xml_error_edge_cases() -> TestResult {
    // 1. Streaming 300 KiB NetRoot (> 256 KiB default string cap, <= 2 MiB max_xml_bytes) must
    //    succeed with default BinaryWriter::new() / BinaryReader::new() under LengthPrefixedString.
    let big_payload = "x".repeat(300 * 1024);
    let big_root = NetRootDocument::new(
        XmlElement::new("GameLocation")
            .with_text_child("name", "Town")
            .with_text_child("blob", &big_payload),
    );
    let limits_350k = XmlLimits::default().with_max_text_bytes(350 * 1024);
    let str_codec = ProvisionalV16NetRootCodec::with_config(
        NetRootWireFraming::LengthPrefixedString,
        limits_350k,
    );
    let mut writer = BinaryWriter::new();
    str_codec.encode_root(&big_root, &mut writer)?;
    let wire = writer.into_bytes();
    assert!(wire.len() > 300 * 1024);
    let mut reader = BinaryReader::new(&wire);
    let decoded = str_codec.decode_root(&mut reader)?;
    reader.ensure_empty()?;
    assert_eq!(
        decoded.root.child("blob").map(XmlElement::text_content),
        Some(big_payload)
    );

    // 2. Duplicate XML declaration, duplicate attributes, HTML entity in attr, and max_text_bytes.
    assert!(matches!(
        NetRootDocument::parse_xml(
            r#"<?xml version="1.0"?><?xml version="1.0"?><A/>"#,
            XmlLimits::default(),
        ),
        Err(NetcodeError::XmlMalformed { .. })
    ));
    let dup_attr = NetRootDocument::new(
        XmlElement::new("Farmer")
            .with_attr("id", "1")
            .with_attr("id", "2"),
    );
    assert!(matches!(
        dup_attr.to_xml_string(XmlLimits::default()),
        Err(NetcodeError::XmlMalformed { .. })
    ));
    assert!(matches!(
        NetRootDocument::parse_xml(r#"<Farmer name="&nbsp;"/>"#, XmlLimits::default()),
        Err(NetcodeError::XmlMalformed { .. })
    ));
    assert!(matches!(
        NetRootDocument::parse_xml(
            "<Farmer>123456789</Farmer>",
            XmlLimits::default().with_max_text_bytes(4),
        ),
        Err(NetcodeError::XmlTextTooLarge { len: 9, max: 4 })
    ));

    // 3. SchemaError edge cases: MissingSchemaVersion, InvalidMessageId, EmptyField, TooManyEntries.
    assert_eq!(
        ProtocolSchema::from_json_str("{}"),
        Err(SchemaError::MissingSchemaVersion)
    );
    let mut bad_doc = ProtocolSchema::synthetic_offline_1_6_15()
        .document()
        .clone();
    bad_doc.extractor_version = "   ".to_owned();
    assert_eq!(
        ProtocolSchema::from_document(bad_doc, SchemaLimits::default()),
        Err(SchemaError::EmptyField {
            field: "extractorVersion",
        })
    );
    let mut bad_id_doc = ProtocolSchema::synthetic_offline_1_6_15()
        .document()
        .clone();
    if let Some(chat) = bad_id_doc
        .multiplayer
        .constants
        .iter_mut()
        .find(|c| c.name == "chatMessage")
    {
        chat.value = 300;
    }
    assert_eq!(
        ProtocolSchema::from_document(bad_id_doc, SchemaLimits::default()),
        Err(SchemaError::InvalidMessageId {
            name: "chatMessage".to_owned(),
            value: 300,
        })
    );
    let tight_schema_limits = SchemaLimits::default().with_max_types(2);
    assert!(matches!(
        ProtocolSchema::from_document(
            ProtocolSchema::synthetic_offline_1_6_15()
                .document()
                .clone(),
            tight_schema_limits,
        ),
        Err(SchemaError::TooManyEntries {
            kind: "netFields",
            max: 2,
            ..
        })
    ));
    Ok(())
}

fn build_complex_schema_type() -> NetFieldsTypeSchema {
    NetFieldsTypeSchema {
        type_name: "Synthetic.Complex".to_owned(),
        base_type: Some("Synthetic.Base".to_owned()),
        net_fields_member: Some("NetFields".to_owned()),
        extraction_method: ExtractionMethod::IlInitNetFields,
        inheritance_chain: vec!["Synthetic.Base".to_owned(), "Synthetic.Complex".to_owned()],
        registered_fields: vec![
            NetFieldEntry {
                index: 0,
                name: "deepPos".to_owned(),
                member_name: Some("subObj.position.NetFields".to_owned()),
                declaring_type: Some("StardewValley.Network.NetPosition".to_owned()),
                net_type: Some("Netcode.NetFields".to_owned()),
                value_type: None,
                resolution: FieldResolution::NestedField,
                source_method: "Synthetic.Complex.initNetFields".to_owned(),
            },
            NetFieldEntry {
                index: 1,
                name: "shadowed".to_owned(),
                member_name: Some("state.NetFields".to_owned()),
                declaring_type: Some("Netcode.INetObject".to_owned()),
                net_type: Some("Netcode.NetFields".to_owned()),
                value_type: None,
                resolution: FieldResolution::NestedField,
                source_method: "Synthetic.Complex.initNetFields".to_owned(),
            },
            NetFieldEntry {
                index: 2,
                name: "unknownSlot".to_owned(),
                member_name: None,
                declaring_type: None,
                net_type: Some("Netcode.NetInt".to_owned()),
                value_type: None,
                resolution: FieldResolution::Unresolved,
                source_method: "Synthetic.Complex.initNetFields".to_owned(),
            },
            NetFieldEntry {
                index: 3,
                name: "propInt".to_owned(),
                member_name: Some("PropInt".to_owned()),
                declaring_type: Some("Synthetic.Complex".to_owned()),
                net_type: Some("Netcode.NetInt".to_owned()),
                value_type: Some("System.Int32".to_owned()),
                resolution: FieldResolution::PropertyGetter,
                source_method: "Synthetic.Complex.initNetFields".to_owned(),
            },
        ],
        declared_net_fields: vec![
            DeclaredNetFieldInfo {
                member_name: "subObj".to_owned(),
                declaring_type: "Synthetic.Complex".to_owned(),
                net_type: "StardewValley.FarmerTeam".to_owned(),
                value_type: None,
            },
            DeclaredNetFieldInfo {
                member_name: "state".to_owned(),
                declaring_type: "Synthetic.Base".to_owned(),
                net_type: "StardewValley.Network.NetWorldState".to_owned(),
                value_type: None,
            },
            DeclaredNetFieldInfo {
                member_name: "state".to_owned(),
                declaring_type: "Synthetic.Complex".to_owned(),
                net_type: "StardewValley.Network.NetMutex".to_owned(),
                value_type: None,
            },
        ],
        warnings: Vec::new(),
    }
}

#[test]
fn nested_multi_segment_and_shadowed_fields_resolve_via_json() -> TestResult {
    let mut doc = ProtocolSchema::synthetic_offline_1_6_15()
        .document()
        .clone();
    doc.lidgren.assembly_found = true;
    doc.lidgren
        .net_message_types
        .push(sdv_protocol::schema::EnumEntry {
            name: "ExpandMTURequest".to_owned(),
            value: 142,
        });
    doc.net_fields.push(build_complex_schema_type());

    let json = serde_json::to_string(&doc)?;
    let schema = ProtocolSchema::from_json_str(&json)?;
    let complex = schema
        .net_fields_type("Synthetic.Complex")
        .ok_or("missing Synthetic.Complex")?;
    assert_eq!(
        NetFieldKind::from_entry_in_type(complex, &complex.registered_fields[0], &schema),
        NetFieldKind::NestedFields {
            type_name: "StardewValley.Network.NetPosition".to_owned(),
        }
    );
    assert_eq!(
        NetFieldKind::from_entry_in_type(complex, &complex.registered_fields[1], &schema),
        NetFieldKind::NestedFields {
            type_name: "StardewValley.Network.NetMutex".to_owned(),
        }
    );
    assert_eq!(
        NetFieldKind::from_entry_in_type(complex, &complex.registered_fields[2], &schema),
        NetFieldKind::Opaque
    );
    assert_eq!(
        NetFieldKind::from_entry_in_type(complex, &complex.registered_fields[3], &schema),
        NetFieldKind::Int32
    );
    Ok(())
}

#[test]
fn cyclic_schema_depth_limit_and_duplicate_xml_attribute_parse() -> TestResult {
    // Duplicate XML attributes rejected during parsing as well as serialization.
    assert!(matches!(
        NetRootDocument::parse_xml(r#"<Farmer id="1" id="2"/>"#, XmlLimits::default()),
        Err(NetcodeError::XmlMalformed { .. })
    ));

    // Cyclic schema (`TypeA -> TypeA`) bounded cleanly by `max_nesting_depth`.
    let mut cyc_doc = ProtocolSchema::synthetic_offline_1_6_15()
        .document()
        .clone();
    cyc_doc.net_fields.push(NetFieldsTypeSchema {
        type_name: "Synthetic.Cyclic".to_owned(),
        base_type: None,
        net_fields_member: Some("NetFields".to_owned()),
        extraction_method: ExtractionMethod::IlCtor,
        inheritance_chain: vec!["Synthetic.Cyclic".to_owned()],
        registered_fields: vec![NetFieldEntry {
            index: 0,
            name: "child".to_owned(),
            member_name: Some("child".to_owned()),
            declaring_type: Some("Synthetic.Cyclic".to_owned()),
            net_type: Some("Synthetic.Cyclic".to_owned()),
            value_type: None,
            resolution: FieldResolution::Field,
            source_method: "Synthetic.Cyclic..ctor".to_owned(),
        }],
        declared_net_fields: Vec::new(),
        warnings: Vec::new(),
    });
    let cyc_schema = ProtocolSchema::from_document(cyc_doc, SchemaLimits::default())?;
    let mut nested = NetFieldsDelta::new("Synthetic.Cyclic");
    for _ in 0..3 {
        let mut outer = NetFieldsDelta::new("Synthetic.Cyclic");
        outer.set_field(
            &cyc_schema,
            "child",
            NetFieldValue::Nested(Box::new(nested)),
        )?;
        nested = outer;
    }
    let shallow = ProvisionalV16NetFieldsDeltaCodec::with_config(
        BitArrayLengthEncoding::ByteCountU8,
        NetFieldFraming::SkippablePerField,
        NetcodeLimits::default().with_max_nesting_depth(2),
    );
    assert!(matches!(
        shallow.encode_delta_to_bytes(&cyc_schema, &nested),
        Err(NetcodeError::NestingDepthExceeded { depth: 3, max: 2 })
    ));
    Ok(())
}

proptest! {
    #[test]
    fn prop_net_fields_delta_roundtrip(
        year in any::<i32>(),
        day_of_month in any::<i32>(),
        time_of_day in any::<i32>(),
        season in "[a-z]{1,12}",
        is_raining in any::<bool>(),
        include_year in any::<bool>(),
        include_season in any::<bool>(),
        include_day in any::<bool>(),
        include_time in any::<bool>(),
        include_rain in any::<bool>(),
        framing_idx in 0usize..2,
        bit_enc_idx in 0usize..4,
    ) {
        let schema = ProtocolSchema::synthetic_offline_1_6_15();
        let mut delta = NetFieldsDelta::new("StardewValley.Network.NetWorldState");
        if include_year {
            prop_assert!(delta.set_field(&schema, "year", NetFieldValue::Int32(year)).is_ok());
        }
        if include_season {
            prop_assert!(delta.set_field(&schema, "currentSeason", NetFieldValue::String(season)).is_ok());
        }
        if include_day {
            prop_assert!(delta.set_field(&schema, "dayOfMonth", NetFieldValue::Int32(day_of_month)).is_ok());
        }
        if include_time {
            prop_assert!(delta.set_field(&schema, "timeOfDay", NetFieldValue::Int32(time_of_day)).is_ok());
        }
        if include_rain {
            prop_assert!(delta.set_field(&schema, "isRaining", NetFieldValue::Bool(is_raining)).is_ok());
        }

        let bit_enc = [
            BitArrayLengthEncoding::ByteCountU8,
            BitArrayLengthEncoding::ByteCount7Bit,
            BitArrayLengthEncoding::BitCount7Bit,
            BitArrayLengthEncoding::BitCountI32,
        ][bit_enc_idx];
        let framing = [NetFieldFraming::SkippablePerField, NetFieldFraming::Direct][framing_idx];
        let codec = ProvisionalV16NetFieldsDeltaCodec::with_config(
            bit_enc,
            framing,
            NetcodeLimits::default(),
        );

        let wire = codec.encode_delta_to_bytes(&schema, &delta);
        prop_assert!(wire.is_ok());
        if let Ok(bytes) = wire {
            let decoded = codec.decode_delta_from_bytes(
                &schema,
                "StardewValley.Network.NetWorldState",
                &bytes,
            );
            prop_assert_eq!(decoded, Ok(delta));
        }
    }

    #[test]
    fn prop_net_root_xml_roundtrip(
        tag in "[A-Za-z][A-Za-z0-9_]{0,12}",
        attr_key in "[A-Za-z][A-Za-z0-9_]{0,8}",
        attr_val in "[a-zA-Z0-9а-яА-Я <>&\"']{0,24}",
        text_val in "[a-zA-Z0-9а-яА-Я <>&\"']{1,32}",
        include_decl in any::<bool>(),
        clock_tick in any::<i32>(),
    ) {
        let root = XmlElement {
            name: tag,
            attributes: vec![XmlAttribute {
                name: attr_key,
                value: attr_val,
            }],
            children: vec![XmlNode::Element(
                XmlElement::new("field").with_text(text_val),
            )],
        };
        let mut doc = if include_decl {
            NetRootDocument::new(root)
        } else {
            NetRootDocument::without_declaration(root)
        };
        doc = doc.with_clock_tick(clock_tick);

        let codec = ProvisionalV16NetRootCodec::with_config(
            NetRootWireFraming::ClockAndSkippableUtf8,
            XmlLimits::default(),
        );
        let wire = codec.encode_root_to_bytes(&doc);
        prop_assert!(wire.is_ok());
        if let Ok(bytes) = wire {
            let decoded = codec.decode_root_from_bytes(&bytes);
            prop_assert_eq!(decoded, Ok(doc));
        }
    }

    #[test]
    fn prop_schema_and_netcode_decoders_never_panic_on_arbitrary_bytes(
        raw in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        let schema = ProtocolSchema::synthetic_offline_1_6_15();
        let _ = ProtocolSchema::from_json_bytes(&raw);

        let delta_codec = ProvisionalV16NetFieldsDeltaCodec::new();
        let mut r1 = BinaryReader::new(&raw);
        let _ = delta_codec.decode_delta(&schema, "StardewValley.Farmer", &mut r1);

        let root_codec = ProvisionalV16NetRootCodec::new();
        let mut r2 = BinaryReader::new(&raw);
        let _ = root_codec.decode_root(&mut r2);
        let _ = NetRootDocument::parse_xml_bytes(&raw, XmlLimits::default());
    }
}
