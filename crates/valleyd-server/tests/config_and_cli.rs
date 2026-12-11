//! Tests for `ServerConfig` TOML/env parsing, validation, secret redaction, `WireCodec`, and
//! real `valleyd` CLI subcommands (`check-config`, `world init`, `world import`).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use bytes::Bytes;
use sdv_protocol::envelope::{MessageIdMap, MessageType, OutgoingMessage};
use sdv_protocol::handshake::{RequiredMod, SmapiHandshakePolicy};
use tempfile::TempDir;
use valleyd_server::{
    CompressionCodecKind, ConfigCheckReport, LogFormat, NetworkSection, ServerConfig,
    SmapiPolicyMode, StorageDriverKind, WireCodec,
};
use valleyd_world::{SqliteConfig, SqliteStorage, StorageBackend};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

#[test]
fn server_toml_example_is_valid_and_roundtrips() -> TestResult {
    let example_path = workspace_root().join("server.toml.example");
    let raw = fs::read_to_string(&example_path)?;
    let cfg = ServerConfig::from_toml_str(&raw)?;
    cfg.validate()?;
    assert_eq!(cfg.server.name, "valleyd");
    assert_eq!(cfg.server.protocol_version, "1.6.15");
    assert_eq!(cfg.smapi.policy, SmapiPolicyMode::AllowSmapi);
    assert!(cfg.api.bind_addr.ip().is_loopback());

    let serialized = cfg.to_toml_pretty()?;
    let reparsed = ServerConfig::from_toml_str(&serialized)?;
    assert_eq!(cfg, reparsed);
    Ok(())
}

#[test]
fn server_toml_rejects_unknown_fields() -> TestResult {
    let raw = r#"
[server]
name = "demo"
unknown_future_knob = true
"#;
    let Err(err) = ServerConfig::from_toml_str(raw) else {
        return Err("unknown field must fail".into());
    };
    assert!(err.to_string().contains("failed to parse"));
    Ok(())
}

#[test]
fn env_overrides_and_validation_guardrails_work() -> TestResult {
    let mut cfg = ServerConfig::default();
    let env: BTreeMap<String, String> = [
        ("VALLEYD_SERVER_NAME", "Pelican Prod"),
        ("VALLEYD_WORLD_ID", "pelican_main"),
        ("VALLEYD_TICK_RATE_HZ", "30"),
        ("VALLEYD_NETWORK_BIND_ADDR", "127.0.0.1:25000"),
        ("VALLEYD_NETWORK_COMPRESSION_CODEC", "gzip"),
        ("VALLEYD_WORLD_MAX_PLAYERS", "80"),
        ("VALLEYD_WORLD_TEN_MINUTE_TICK_MS", "14000"),
        ("VALLEYD_SMAPI_POLICY", "require_mods"),
        (
            "VALLEYD_SMAPI_REQUIRED_MODS",
            "valleyd.voice@1.2.0, Pathoschild.ContentPatcher",
        ),
        ("VALLEYD_STORAGE_DRIVER", "postgres"),
        (
            "VALLEYD_STORAGE_POSTGRES_URL",
            "postgres://valleyd:super-secret-db-pass@127.0.0.1:5432/valleyd",
        ),
        ("VALLEYD_API_BIND_ADDR", "0.0.0.0:9090"),
        ("VALLEYD_API_ALLOW_NON_LOOPBACK", "true"),
        (
            "VALLEYD_API_STATIC_TOKEN",
            "ops:ops_bot:admin:very-long-static-token-value-123456",
        ),
        ("VALLEYD_LOG_LEVEL", "valleyd_server=debug,info"),
        ("VALLEYD_LOG_FORMAT", "json"),
        ("VALLEYD_CONSOLE_ENABLED", "false"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();

    cfg.apply_env_overrides(&env)?;
    cfg.validate()?;

    assert_eq!(cfg.server.name, "Pelican Prod");
    assert_eq!(cfg.server.world_id, "pelican_main");
    assert_eq!(cfg.server.tick_rate_hz, 30);
    assert_eq!(cfg.network.compression_codec, CompressionCodecKind::Gzip);
    assert_eq!(cfg.world.max_players, 80);
    assert_eq!(cfg.world.ten_minute_tick_ms, 14_000);
    assert_eq!(cfg.storage.driver, StorageDriverKind::Postgres);
    assert_eq!(cfg.logging.format, LogFormat::Json);
    assert!(!cfg.console.enabled);
    assert_eq!(
        cfg.smapi.to_handshake_policy()?,
        SmapiHandshakePolicy::RequireMods(vec![
            RequiredMod::with_version("valleyd.voice", "1.2.0"),
            RequiredMod::new("Pathoschild.ContentPatcher"),
        ])
    );

    // Secrets must never appear in Debug output.
    let debug_str = format!("{cfg:?}");
    assert!(!debug_str.contains("super-secret-db-pass"));
    assert!(!debug_str.contains("very-long-static-token-value-123456"));
    assert!(debug_str.contains("<redacted>"));
    Ok(())
}

#[test]
fn invalid_configs_are_rejected_with_clear_errors() {
    let mut non_loopback = ServerConfig::default();
    non_loopback.api.bind_addr = std::net::SocketAddr::from(([0, 0, 0, 0], 8080));
    non_loopback.api.allow_non_loopback = false;
    assert!(non_loopback.validate().is_err());

    let mut empty_mods = ServerConfig::default();
    empty_mods.smapi.policy = SmapiPolicyMode::RequireMods;
    assert!(empty_mods.validate().is_err());

    let mut pg_no_url = ServerConfig::default();
    pg_no_url.storage.driver = StorageDriverKind::Postgres;
    pg_no_url.storage.postgres_url = None;
    assert!(pg_no_url.validate().is_err());

    let mut bad_tick = ServerConfig::default();
    bad_tick.server.tick_rate_hz = 2;
    assert!(bad_tick.validate().is_err());

    let mut bad_log = ServerConfig::default();
    bad_log.logging.level = "info,[invalid=".to_owned();
    assert!(bad_log.validate().is_err());
}

#[test]
fn wire_codec_roundtrips_small_and_compressed_envelopes() -> TestResult {
    let small = OutgoingMessage::new(MessageType::ChatMessage, 42, Bytes::from_static(b"hello"));
    let large = OutgoingMessage::new(
        MessageType::LocationIntroduction,
        0,
        Bytes::from(vec![b'A'; 4_096]),
    );

    for codec_kind in [
        CompressionCodecKind::None,
        CompressionCodecKind::Zlib,
        CompressionCodecKind::Gzip,
        CompressionCodecKind::RawDeflate,
    ] {
        let net = NetworkSection {
            compression_enabled: codec_kind != CompressionCodecKind::None,
            compression_codec: codec_kind,
            compression_threshold_bytes: 1024,
            ..NetworkSection::default()
        };
        let wire = WireCodec::from_network_config(&net, MessageIdMap::provisional_1_6_15());

        let small_bytes = wire.encode_envelope(&small)?;
        assert_eq!(wire.decode_envelopes(&small_bytes)?, vec![small.clone()]);

        let large_bytes = wire.encode_envelope(&large)?;
        if codec_kind != CompressionCodecKind::None {
            assert!(
                large_bytes.len() < large.payload.len(),
                "expected {codec_kind:?} compression to shrink repetitive 4KiB payload"
            );
        }
        assert_eq!(wire.decode_envelopes(&large_bytes)?, vec![large.clone()]);
    }
    Ok(())
}

#[tokio::test]
async fn cli_check_config_world_init_and_world_import_work_end_to_end() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("world.db");
    let config_path = tmp.path().join("server.toml");
    let mut cfg = ServerConfig::default();
    cfg.server.name = "CLI Valley".to_owned();
    cfg.server.world_id = "cli_world".to_owned();
    cfg.storage.sqlite_path = db_path.clone();
    fs::write(&config_path, cfg.to_toml_pretty()?)?;

    let bin = env!("CARGO_BIN_EXE_valleyd");

    // 1. `valleyd check-config --json`
    let check_out = Command::new(bin)
        .args(["check-config", "--config"])
        .arg(&config_path)
        .arg("--json")
        .output()?;
    assert!(
        check_out.status.success(),
        "check-config failed: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );
    let report: ConfigCheckReport = serde_json::from_slice(&check_out.stdout)?;
    assert!(report.valid);
    assert_eq!(report.server_name, "CLI Valley");
    assert_eq!(report.world_id, "cli_world");

    // 2. `valleyd world init`
    let init_out = Command::new(bin)
        .args(["world", "init", "--config"])
        .arg(&config_path)
        .args(["--preset", "minimal", "--farm-name", "Greenfield", "--json"])
        .output()?;
    assert!(
        init_out.status.success(),
        "world init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json: serde_json::Value = serde_json::from_slice(&init_out.stdout)?;
    assert_eq!(init_json["world_id"], "cli_world");
    assert_eq!(init_json["location_count"], 3);

    // Repeating without --overwrite must fail cleanly with non-zero exit status.
    let dup_out = Command::new(bin)
        .args(["world", "init", "--config"])
        .arg(&config_path)
        .output()?;
    assert!(!dup_out.status.success());

    // 3. `valleyd world import` using a clean-room synthetic <SaveGame> fixture.
    let save_path = tmp.path().join("SyntheticFarm_777");
    let synthetic_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<SaveGame xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <gameVersion>1.6.15</gameVersion>
  <uniqueIDForThisGame>999888777</uniqueIDForThisGame>
  <year>2</year>
  <currentSeason>summer</currentSeason>
  <dayOfMonth>14</dayOfMonth>
  <whichFarm>0</whichFarm>
  <player>
    <name>Алексей</name>
    <farmName>Синтетика</farmName>
    <UniqueMultiplayerID>501</UniqueMultiplayerID>
    <money>1250</money>
  </player>
  <locations>
    <GameLocation xsi:type="Farm">
      <name>Farm</name>
      <isOutdoors>true</isOutdoors>
      <isFarm>true</isFarm>
    </GameLocation>
    <GameLocation xsi:type="Town">
      <name>Town</name>
      <isOutdoors>true</isOutdoors>
    </GameLocation>
  </locations>
</SaveGame>"#;
    fs::write(&save_path, synthetic_xml)?;

    let import_out = Command::new(bin)
        .args(["world", "import", "--config"])
        .arg(&config_path)
        .arg("--save")
        .arg(&save_path)
        .args(["--world-id", "imported_world", "--json"])
        .output()?;
    assert!(
        import_out.status.success(),
        "world import failed: {}",
        String::from_utf8_lossy(&import_out.stderr)
    );
    let import_json: serde_json::Value = serde_json::from_slice(&import_out.stdout)?;
    assert_eq!(import_json["world_id"], "imported_world");
    assert_eq!(import_json["location_count"], 2);
    assert_eq!(import_json["player_count"], 1);

    // Verify both worlds exist in the SQLite database.
    let storage = SqliteStorage::connect(SqliteConfig::file(&db_path)).await?;
    let worlds = storage.list_worlds().await?;
    assert_eq!(
        worlds,
        vec!["cli_world".to_owned(), "imported_world".to_owned()]
    );
    storage.close().await?;
    Ok(())
}

#[test]
fn generate_default_config_and_custom_schema_path_validation() -> TestResult {
    let tmp = TempDir::new()?;
    let generated = tmp.path().join("nested").join("server.toml");
    assert!(valleyd_server::write_default_config_if_missing(&generated)?);
    assert!(!valleyd_server::write_default_config_if_missing(
        &generated
    )?);

    let loaded = ServerConfig::load_with_env(Some(&generated), &BTreeMap::new())?;
    assert_eq!(loaded, ServerConfig::default());

    // Valid custom ProtocolSchema JSON file passes validation.
    let schema_path = tmp.path().join("custom_schema.json");
    let valid_json =
        sdv_protocol::schema::ProtocolSchema::synthetic_offline_1_6_15().to_json_string()?;
    fs::write(&schema_path, valid_json)?;

    let mut cfg = ServerConfig::default();
    cfg.server.schema_path = Some(schema_path.clone());
    cfg.validate()?;

    // Protocol version mismatch against loaded schema fails validation cleanly.
    cfg.server.protocol_version = "1.7.0".to_owned();
    assert!(cfg.validate().is_err());

    // Missing schema file fails validation cleanly.
    cfg.server.protocol_version = "1.6.15".to_owned();
    cfg.server.schema_path = Some(tmp.path().join("does_not_exist.json"));
    assert!(cfg.validate().is_err());
    Ok(())
}
