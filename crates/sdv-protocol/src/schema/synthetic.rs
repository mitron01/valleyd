//! Clean-room synthetic fallback `ProtocolSchema v1` for offline development and tests.
//!
//! Provisional (Stardew Valley 1.6.15): field orderings and types in this synthetic schema are
//! strictly clean-room offline placeholders for deterministic tests (`M2.4`–`M4.4`); replace with
//! a locally extracted `protocol_1.6.15.json` from `tools/schema-extractor` at `Gate L1`.

use super::SUPPORTED_SCHEMA_VERSION;
use super::model::{
    CompressionImplementationInfo, CompressionMethodInfo, ConstantEntry, ConstantSource,
    DeclaredNetFieldInfo, DiagnosticsInfo, EnumEntry, ExtractionMethod, FieldResolution,
    LidgrenInfo, MultiplayerInfo, NetCompressionInfo, NetFieldEntry, NetFieldsTypeSchema,
    ProtocolSchemaDocument, SourceInfo,
};
use crate::TARGET_GAME_VERSION;

/// Extractor version marker identifying the clean-room synthetic offline fallback schema.
pub const SYNTHETIC_OFFLINE_EXTRACTOR_VERSION: &str = "0.1.0-synthetic-offline";

/// Builds the clean-room synthetic `ProtocolSchemaDocument` for offline Stardew Valley 1.6.15
/// development and testing.
///
/// Provisional (Stardew Valley 1.6.15): field indices in `net_fields` are synthetic clean-room
/// placeholders and do NOT represent extracted game assembly metadata; requires live verification
/// Gate L1 (`tools/schema-extractor`).
#[must_use]
pub fn synthetic_offline_document_1_6_15() -> ProtocolSchemaDocument {
    ProtocolSchemaDocument {
        schema_version: SUPPORTED_SCHEMA_VERSION,
        extractor_version: SYNTHETIC_OFFLINE_EXTRACTOR_VERSION.to_owned(),
        extracted_at_utc: "2026-01-01T00:00:00Z".to_owned(),
        source: SourceInfo {
            assembly_name: "SyntheticCleanRoom".to_owned(),
            assembly_version: Some("1.6.15.0".to_owned()),
            target_framework: Some(".NETCoreApp,Version=v6.0".to_owned()),
            game_version: Some(TARGET_GAME_VERSION.to_owned()),
            protocol_version: Some(TARGET_GAME_VERSION.to_owned()),
            protocol_version_source: Some("synthetic:offline_fallback".to_owned()),
        },
        lidgren: LidgrenInfo {
            assembly_found: false,
            assembly_version: None,
            net_message_types: Vec::new(),
        },
        multiplayer: synthetic_multiplayer_info(),
        net_compression: synthetic_compression_info(),
        net_fields: synthetic_net_fields(),
        diagnostics: DiagnosticsInfo {
            warnings: vec![
                "Synthetic clean-room offline fallback schema; extract real protocol_1.6.15.json at Gate L1."
                    .to_owned(),
            ],
            assemblies_loaded: 0,
        },
    }
}

fn synthetic_multiplayer_info() -> MultiplayerInfo {
    let byte_const = |name: &str, value: i64| ConstantEntry {
        name: name.to_owned(),
        value,
        clr_type: "System.Byte".to_owned(),
        source: ConstantSource::Literal,
    };

    MultiplayerInfo {
        type_name: Some("StardewValley.Multiplayer".to_owned()),
        constants: vec![
            byte_const("playerMotion", 0),
            byte_const("serverIntroduction", 1),
            byte_const("playerIntroduction", 2),
            byte_const("locationIntroduction", 3),
            byte_const("forceEvent", 4),
            byte_const("warpFarmer", 5),
            byte_const("locationDelta", 6),
            byte_const("locationMessage", 7),
            byte_const("availableFarmhands", 9),
            byte_const("chatMessage", 10),
            byte_const("worldDelta", 12),
            byte_const("teamDelta", 13),
            byte_const("newDaySync", 14),
            byte_const("serverToClientsMessage", 18),
            byte_const("forceKick", 23),
            byte_const("startNewDaySync", 30),
            byte_const("readySync", 31),
            byte_const("smapiModMessage", 254),
            byte_const("smapiModContext", 255),
            ConstantEntry {
                name: "defaultInterpolationTicks".to_owned(),
                value: 15,
                clr_type: "System.Int32".to_owned(),
                source: ConstantSource::Literal,
            },
        ],
        language_codes: vec![
            EnumEntry {
                name: "en".to_owned(),
                value: 0,
            },
            EnumEntry {
                name: "ja".to_owned(),
                value: 1,
            },
            EnumEntry {
                name: "ru".to_owned(),
                value: 2,
            },
        ],
    }
}

fn synthetic_compression_info() -> NetCompressionInfo {
    NetCompressionInfo {
        field_owner: Some("StardewValley.Program".to_owned()),
        field_name: Some("netCompression".to_owned()),
        declared_type: Some("StardewValley.Network.Compress.INetCompression".to_owned()),
        assigned_concrete_type: Some(
            "StardewValley.Network.Compress.ProvisionalZlibCompression".to_owned(),
        ),
        implementations: vec![CompressionImplementationInfo {
            type_name: "StardewValley.Network.Compress.ProvisionalZlibCompression".to_owned(),
            base_type: Some("System.Object".to_owned()),
            interfaces: vec!["StardewValley.Network.Compress.INetCompression".to_owned()],
            constants: vec![ConstantEntry {
                name: "DefaultThreshold".to_owned(),
                value: 1024,
                clr_type: "System.Int32".to_owned(),
                source: ConstantSource::Literal,
            }],
            methods: vec![CompressionMethodInfo {
                name: "CompressAbove".to_owned(),
                signature: "System.Byte[] CompressAbove(System.Byte[], System.Int32)".to_owned(),
                called_members: vec!["System.IO.Compression.ZLibStream..ctor".to_owned()],
                int_literals: vec![1024],
                string_literals: Vec::new(),
            }],
        }],
    }
}

fn field_entry(
    index: usize,
    name: &str,
    declaring_type: &str,
    net_type: &str,
    value_type: Option<&str>,
) -> NetFieldEntry {
    NetFieldEntry {
        index,
        name: name.to_owned(),
        member_name: Some(name.to_owned()),
        declaring_type: Some(declaring_type.to_owned()),
        net_type: Some(net_type.to_owned()),
        value_type: value_type.map(str::to_owned),
        resolution: FieldResolution::Field,
        source_method: format!("{declaring_type}.initNetFields"),
    }
}

fn nested_field_entry(
    index: usize,
    name: &str,
    member_path: &str,
    target_type: &str,
    source_type: &str,
) -> NetFieldEntry {
    NetFieldEntry {
        index,
        name: name.to_owned(),
        member_name: Some(member_path.to_owned()),
        declaring_type: Some(target_type.to_owned()),
        net_type: Some("Netcode.NetFields".to_owned()),
        value_type: None,
        resolution: FieldResolution::NestedField,
        source_method: format!("{source_type}.initNetFields"),
    }
}

fn build_type_schema(
    type_name: &str,
    base_type: Option<&str>,
    extraction_method: ExtractionMethod,
    inheritance_chain: &[&str],
    registered_fields: Vec<NetFieldEntry>,
) -> NetFieldsTypeSchema {
    let declared_net_fields = registered_fields
        .iter()
        .filter_map(|entry| {
            let member = entry.member_name.as_deref()?;
            if entry.resolution == FieldResolution::NestedField {
                let root_member = member.split('.').next()?;
                return Some(DeclaredNetFieldInfo {
                    member_name: root_member.to_owned(),
                    declaring_type: entry
                        .source_method
                        .strip_suffix(".initNetFields")
                        .unwrap_or(type_name)
                        .to_owned(),
                    net_type: entry.declaring_type.clone()?,
                    value_type: None,
                });
            }
            Some(DeclaredNetFieldInfo {
                member_name: member.to_owned(),
                declaring_type: entry.declaring_type.clone()?,
                net_type: entry.net_type.clone()?,
                value_type: entry.value_type.clone(),
            })
        })
        .collect();

    NetFieldsTypeSchema {
        type_name: type_name.to_owned(),
        base_type: base_type.map(str::to_owned),
        net_fields_member: Some("NetFields".to_owned()),
        extraction_method,
        inheritance_chain: inheritance_chain.iter().map(|s| (*s).to_owned()).collect(),
        registered_fields,
        declared_net_fields,
        warnings: Vec::new(),
    }
}

fn synthetic_net_fields() -> Vec<NetFieldsTypeSchema> {
    vec![
        synthetic_character_schema(),
        synthetic_farmer_schema(),
        synthetic_game_location_schema(),
        synthetic_world_state_schema(),
        synthetic_farmer_team_schema(),
        synthetic_net_mutex_schema(),
        synthetic_net_position_schema(),
    ]
}

fn synthetic_net_position_schema() -> NetFieldsTypeSchema {
    build_type_schema(
        "StardewValley.Network.NetPosition",
        None,
        ExtractionMethod::IlCtor,
        &["StardewValley.Network.NetPosition"],
        vec![
            field_entry(
                0,
                "position",
                "StardewValley.Network.NetPosition",
                "Netcode.NetVector2",
                Some("Microsoft.Xna.Framework.Vector2"),
            ),
            field_entry(
                1,
                "paused",
                "StardewValley.Network.NetPosition",
                "Netcode.NetBool",
                Some("System.Boolean"),
            ),
        ],
    )
}

fn synthetic_character_schema() -> NetFieldsTypeSchema {
    build_type_schema(
        "StardewValley.Character",
        None,
        ExtractionMethod::IlInitNetFields,
        &["StardewValley.Character"],
        vec![
            field_entry(
                0,
                "name",
                "StardewValley.Character",
                "Netcode.NetString",
                Some("System.String"),
            ),
            nested_field_entry(
                1,
                "position",
                "position.NetFields",
                "StardewValley.Network.NetPosition",
                "StardewValley.Character",
            ),
            field_entry(
                2,
                "facingDirection",
                "StardewValley.Character",
                "Netcode.NetInt",
                Some("System.Int32"),
            ),
        ],
    )
}

fn synthetic_farmer_schema() -> NetFieldsTypeSchema {
    build_type_schema(
        "StardewValley.Farmer",
        Some("StardewValley.Character"),
        ExtractionMethod::IlInitNetFields,
        &["StardewValley.Character", "StardewValley.Farmer"],
        vec![
            field_entry(
                0,
                "name",
                "StardewValley.Character",
                "Netcode.NetString",
                Some("System.String"),
            ),
            nested_field_entry(
                1,
                "position",
                "position.NetFields",
                "StardewValley.Network.NetPosition",
                "StardewValley.Character",
            ),
            field_entry(
                2,
                "facingDirection",
                "StardewValley.Character",
                "Netcode.NetInt",
                Some("System.Int32"),
            ),
            field_entry(
                3,
                "uniqueMultiplayerID",
                "StardewValley.Farmer",
                "Netcode.NetLong",
                Some("System.Int64"),
            ),
            field_entry(
                4,
                "maxStamina",
                "StardewValley.Farmer",
                "Netcode.NetInt",
                Some("System.Int32"),
            ),
            field_entry(
                5,
                "health",
                "StardewValley.Farmer",
                "Netcode.NetInt",
                Some("System.Int32"),
            ),
            field_entry(
                6,
                "isSitting",
                "StardewValley.Farmer",
                "Netcode.NetBool",
                Some("System.Boolean"),
            ),
            field_entry(
                7,
                "inventory",
                "StardewValley.Farmer",
                "Netcode.NetObjectList<StardewValley.Item>",
                Some("StardewValley.Item"),
            ),
        ],
    )
}

fn synthetic_game_location_schema() -> NetFieldsTypeSchema {
    build_type_schema(
        "StardewValley.GameLocation",
        None,
        ExtractionMethod::IlInitNetFields,
        &["StardewValley.GameLocation"],
        vec![
            field_entry(
                0,
                "name",
                "StardewValley.GameLocation",
                "Netcode.NetString",
                Some("System.String"),
            ),
            field_entry(
                1,
                "isOutdoors",
                "StardewValley.GameLocation",
                "Netcode.NetBool",
                Some("System.Boolean"),
            ),
            field_entry(
                2,
                "objects",
                "StardewValley.GameLocation",
                "Netcode.NetVector2Dictionary<StardewValley.Object>",
                Some("StardewValley.Object"),
            ),
        ],
    )
}

fn synthetic_world_state_schema() -> NetFieldsTypeSchema {
    build_type_schema(
        "StardewValley.Network.NetWorldState",
        None,
        ExtractionMethod::IlCtor,
        &["StardewValley.Network.NetWorldState"],
        vec![
            field_entry(
                0,
                "year",
                "StardewValley.Network.NetWorldState",
                "Netcode.NetInt",
                Some("System.Int32"),
            ),
            field_entry(
                1,
                "currentSeason",
                "StardewValley.Network.NetWorldState",
                "Netcode.NetString",
                Some("System.String"),
            ),
            field_entry(
                2,
                "dayOfMonth",
                "StardewValley.Network.NetWorldState",
                "Netcode.NetInt",
                Some("System.Int32"),
            ),
            field_entry(
                3,
                "timeOfDay",
                "StardewValley.Network.NetWorldState",
                "Netcode.NetInt",
                Some("System.Int32"),
            ),
            field_entry(
                4,
                "isRaining",
                "StardewValley.Network.NetWorldState",
                "Netcode.NetBool",
                Some("System.Boolean"),
            ),
            field_entry(
                5,
                "uniqueIdForThisGame",
                "StardewValley.Network.NetWorldState",
                "Netcode.NetLong",
                Some("System.Int64"),
            ),
        ],
    )
}

fn synthetic_farmer_team_schema() -> NetFieldsTypeSchema {
    build_type_schema(
        "StardewValley.FarmerTeam",
        None,
        ExtractionMethod::IlCtor,
        &["StardewValley.FarmerTeam"],
        vec![
            field_entry(
                0,
                "useSeparateWallets",
                "StardewValley.FarmerTeam",
                "Netcode.NetBool",
                Some("System.Boolean"),
            ),
            field_entry(
                1,
                "sharedMoney",
                "StardewValley.FarmerTeam",
                "Netcode.NetIntDelta",
                Some("System.Int32"),
            ),
            field_entry(
                2,
                "individualMoney",
                "StardewValley.FarmerTeam",
                "Netcode.NetLongDictionary<System.Int32>",
                Some("System.Int32"),
            ),
        ],
    )
}

fn synthetic_net_mutex_schema() -> NetFieldsTypeSchema {
    build_type_schema(
        "StardewValley.Network.NetMutex",
        None,
        ExtractionMethod::IlCtor,
        &["StardewValley.Network.NetMutex"],
        vec![
            field_entry(
                0,
                "owner",
                "StardewValley.Network.NetMutex",
                "Netcode.NetLong",
                Some("System.Int64"),
            ),
            field_entry(
                1,
                "lockRequest",
                "StardewValley.Network.NetMutex",
                "Netcode.NetEvent1Field<System.Int64>",
                Some("System.Int64"),
            ),
        ],
    )
}
