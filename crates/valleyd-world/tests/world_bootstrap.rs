//! Integration, security, and property-based tests for `M3.6` hybrid world initialization
//! (`FR-07.4`): clean-room starter world generator (`world init`) and local vanilla 1.6.15 XML
//! save importer (`world import`) persisted into `StorageBackend` and booted into `World` with
//! `MockClient`.
//!
//! All XML fixtures below are compact synthetic clean-room documents constructed strictly in test
//! code; no real game saves or assets are ever stored in this repository.

use std::fs;
use std::io::{self, BufRead, Cursor, Read};
use std::sync::Arc;

use proptest::prelude::*;
use sdv_protocol::handshake::{
    LocationIntroduction, LocationIntroductionCodec, ProvisionalV16LocationIntroductionCodec,
    ProvisionalV16ServerIntroductionCodec, Season, ServerIntroduction, ServerIntroductionCodec,
};
use sdv_protocol::mock_client::{MockClient, MockClientConfig, MockClientState};
use sdv_protocol::netcode::{
    NetFieldValue, NetFieldsDelta, NetFieldsDeltaCodec, NetRootDocument,
    ProvisionalV16NetFieldsDeltaCodec, XmlElement, XmlLimits,
};
use sdv_protocol::packets::FacingDirection;
use sdv_protocol::schema::ProtocolSchema;
use tempfile::TempDir;
use valleyd_world::{
    AutosaveConfig, AutosaveScheduler, AutosaveTrigger, AutosaveWorker, BootstrapError,
    DEFAULT_VIRTUAL_HOST_LOCATION, FARMER_TYPE, FarmType, FarmerId, ImportPlayersPolicy,
    InteriorInstanceSpec, LocationId, NET_POSITION_TYPE, ProvisionalV16SaveImporter,
    ProvisionalV16StarterWorldGenerator, SaveImportLimits, SaveVersionPolicy, SessionId,
    SqliteConfig, SqliteStorage, StarterLocationSpec, StarterWorldGenerator, StarterWorldPreset,
    StorageBackend, TeamWalletConfig, VanillaSaveImporter, World, WorldConfig, WorldDate,
    WorldImportOptions, WorldInitOptions, WorldSourceKind, derive_unique_game_id,
    import_save_file_into_storage, import_save_xml_into_storage, init_world_in_storage,
    resolve_save_file_path,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const CLEAN_ROOM_SAVE_XML_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<SaveGame xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <player>
    <name>Алексей</name>
    <farmName>Рассвет</farmName>
    <uniqueMultiplayerID>0</uniqueMultiplayerID>
    <currentLocation>Farm</currentLocation>
    <homeLocation>FarmHouse</homeLocation>
    <Position><X>512.0</X><Y>768.0</Y></Position>
    <facingDirection>1</facingDirection>
    <health>85</health>
    <maxHealth>115</maxHealth>
    <maxStamina>304</maxStamina>
    <maxItems>24</maxItems>
    <isSitting>false</isSitting>
    <money>12500</money>
  </player>
  <locations>
    <GameLocation xsi:type="Farm">
      <name>Farm</name>
      <isOutdoors>true</isOutdoors>
      <isFarm>true</isFarm>
      <objects>
        <item><key><Vector2><X>10</X><Y>12</Y></Vector2></key><value><Object><name>Chest</name></Object></value></item>
      </objects>
      <buildings>
        <Building>
          <buildingType>Cabin</buildingType>
          <indoors xsi:type="Cabin">
            <uniqueName>Cabin_North_1</uniqueName>
            <name>Cabin</name>
            <isOutdoors>false</isOutdoors>
            <isStructure>true</isStructure>
            <farmhand>
              <name>Мария</name>
              <uniqueMultiplayerID>5502</uniqueMultiplayerID>
              <currentLocation>Cabin_North_1</currentLocation>
              <Position><X>192.0</X><Y>256.0</Y></Position>
              <facingDirection>0</facingDirection>
              <health>95</health>
              <maxHealth>100</maxHealth>
              <maxStamina>270</maxStamina>
              <maxItems>12</maxItems>
            </farmhand>
          </indoors>
        </Building>
        <Building>
          <buildingType>Shed</buildingType>
          <indoors xsi:type="Shed">
            <uniqueName>Shed_Workshop_1</uniqueName>
            <name>Shed</name>
            <isOutdoors>false</isOutdoors>
            <isStructure>true</isStructure>
          </indoors>
        </Building>
      </buildings>
    </GameLocation>
    <GameLocation xsi:type="FarmHouse">
      <name>FarmHouse</name>
      <isOutdoors>false</isOutdoors>
      <isStructure>true</isStructure>
      <upgradeLevel>2</upgradeLevel>
    </GameLocation>
    <GameLocation xsi:type="Town">
      <name>Town</name>
      <isOutdoors>true</isOutdoors>
      <mapPath>Maps\Town</mapPath>
    </GameLocation>
  </locations>
  <farmhands>
    <Farmer>
      <name>Дмитрий</name>
      <uniqueMultiplayerID>5501</uniqueMultiplayerID>
      <currentLocation>Town</currentLocation>
      <Position><X>640.0</X><Y>320.0</Y></Position>
      <facingDirection>3</facingDirection>
      <health>100</health>
      <maxHealth>120</maxHealth>
      <maxStamina>280</maxStamina>
      <maxItems>36</maxItems>
    </Farmer>
  </farmhands>
  <year>2</year>
  <currentSeason>fall</currentSeason>
  <dayOfMonth>14</dayOfMonth>
  <isRaining>true</isRaining>
  <weatherForTomorrow>Storm</weatherForTomorrow>
  <whichFarm>MeadowlandsFarm</whichFarm>
  <uniqueIDForThisGame>9876543210</uniqueIDForThisGame>
  <gameVersion>1.6.15</gameVersion>
  <useSeparateWallets>false</useSeparateWallets>
  <sharedMoney>42000</sharedMoney>
  <stats>
    <Values>
      <item><key><string>seedsSown</string></key><value><unsignedInt>340</unsignedInt></value></item>
    </Values>
  </stats>
  <specialOrders>
    <SpecialOrder><questKey>SyntheticOrder1</questKey></SpecialOrder>
  </specialOrders>
</SaveGame>
"#;

/// Synthetic clean-room Stardew Valley `<SaveGame>` XML fixture prefixed with a UTF-8 BOM.
fn synthetic_clean_room_save_xml() -> String {
    format!("\u{FEFF}{CLEAN_ROOM_SAVE_XML_BODY}")
}

fn join_client_and_collect_introductions(
    world: &mut World,
    session: SessionId,
    client: &mut MockClient,
) -> TestResult<(ServerIntroduction, Vec<LocationIntroduction>)> {
    let disc = world.build_discovery_response()?;
    client.handle_discovery_response(&disc)?;
    client.on_transport_connected(world.now_ms())?;

    let conn = world.on_session_connected(session)?;
    let mut outbound = Vec::new();
    for env in conn.envelopes_for(session) {
        outbound.extend(client.handle_server_envelope(env)?);
    }

    let server_codec = ProvisionalV16ServerIntroductionCodec::new();
    let loc_codec = ProvisionalV16LocationIntroductionCodec::new();
    let mut decoded_server = None;
    let mut decoded_locations = Vec::new();

    for req in &outbound {
        let out = world.handle_client_envelope(session, req)?;
        for env in out.envelopes_for(session) {
            match env.message_type {
                sdv_protocol::envelope::MessageType::ServerIntroduction => {
                    decoded_server = Some(server_codec.decode_envelope(env)?);
                }
                sdv_protocol::envelope::MessageType::LocationIntroduction => {
                    decoded_locations.push(loc_codec.decode_envelope(env)?);
                }
                _ => {}
            }
            let _ = client.handle_server_envelope(env)?;
        }
    }

    let server_intro = decoded_server.ok_or("missing ServerIntroduction envelope")?;
    Ok((server_intro, decoded_locations))
}

fn assert_xml_child_text(
    root: &sdv_protocol::netcode::XmlElement,
    tag: &str,
    expected: &str,
) -> TestResult {
    let actual = root
        .child(tag)
        .map(sdv_protocol::netcode::XmlElement::text_content);
    assert_eq!(actual.as_deref(), Some(expected));
    Ok(())
}

/// One-byte-at-a-time `BufRead` adapter used to verify UTF-8 BOM and byte-cap boundary handling
/// under worst-case fragmented streaming reads.
struct OneByteBufReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Read for OneByteBufReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        buf[0] = self.data[self.pos];
        self.pos += 1;
        Ok(1)
    }
}

impl BufRead for OneByteBufReader<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos >= self.data.len() {
            return Ok(&[]);
        }
        Ok(&self.data[self.pos..=self.pos])
    }

    fn consume(&mut self, amt: usize) {
        self.pos = (self.pos + amt).min(self.data.len());
    }
}

#[tokio::test]
async fn world_init_standard_valley_persists_to_sqlite_and_serves_introductions() -> TestResult {
    let temp = TempDir::new()?;
    let db_path = temp.path().join("init_world.db");
    let storage = SqliteStorage::connect(SqliteConfig::file(&db_path)).await?;

    let expected_game_id = derive_unique_game_id("rp_main", "Долина Надежды");
    assert!(expected_game_id > 0);
    assert_eq!(
        expected_game_id,
        derive_unique_game_id("rp_main", "Долина Надежды")
    );

    let init_opts = WorldInitOptions::default()
        .with_world_id("rp_main")?
        .with_world_name("Долина Надежды")?
        .with_farm_name("Звезда")?
        .with_farm_type(FarmType::Meadowlands)
        .with_starting_date(WorldDate::new(1, Season::Spring, 1)?)
        .with_wallet(TeamWalletConfig {
            use_separate_wallets: true,
            shared_money: 500,
        })
        .with_preset(StarterWorldPreset::StandardValley);

    let report = init_world_in_storage(&storage, &init_opts).await?;
    assert_eq!(report.world_id, "rp_main");
    assert_eq!(report.unique_id_for_this_game, expected_game_id);
    assert!(report.location_count >= 10 && report.indoor_location_count >= 5);

    // Overwrite protection rejects a duplicate init unless explicitly forced.
    assert!(matches!(
        init_world_in_storage(&storage, &init_opts).await,
        Err(BootstrapError::WorldAlreadyExists { .. })
    ));

    let loaded = storage
        .load_snapshot("rp_main")
        .await?
        .ok_or("expected initialized world snapshot")?;
    assert_eq!(loaded.meta.source_kind, WorldSourceKind::Init);

    let mut world = World::restore_from_snapshot(
        WorldConfig::default(),
        ProtocolSchema::synthetic_offline_1_6_15(),
        &loaded,
    )?;
    let prov = world
        .provenance_metadata()?
        .ok_or("expected provenance metadata")?;
    assert_eq!(prov.source, WorldSourceKind::Init);
    assert_eq!(prov.farm_name.as_deref(), Some("Звезда"));
    assert_eq!(prov.farm_type, Some(FarmType::Meadowlands));
    assert_eq!(prov.preset.as_deref(), Some("standard_valley"));

    // Dynamic interior instancing works directly on initialized indoor templates.
    let (inst_id, _) =
        world.create_interior_instance(InteriorInstanceSpec::new(LocationId::new("FarmHouse")?))?;
    assert!(world.locations().contains(&inst_id));

    let mut client = MockClient::new(MockClientConfig::vanilla(101, "Иван"));
    let (server_intro, loc_intros) =
        join_client_and_collect_introductions(&mut world, SessionId(1), &mut client)?;
    assert!(client.is_in_world());
    assert_xml_child_text(
        &server_intro.world_state.root,
        "uniqueIdForThisGame",
        &expected_game_id.to_string(),
    )?;
    assert_xml_child_text(&server_intro.farmer_team.root, "sharedMoney", "500")?;
    assert_eq!(loc_intros[0].location_name, "Farm");
    let farmhouse_intro = loc_intros
        .iter()
        .find(|l| l.location_name == "FarmHouse")
        .ok_or("expected FarmHouse introduction")?;
    assert!(!farmhouse_intro.is_structure);
    assert_xml_child_text(&farmhouse_intro.location_root.root, "isOutdoors", "false")?;
    assert_xml_child_text(&farmhouse_intro.location_root.root, "isStructure", "false")?;
    let cabin_intro = loc_intros
        .iter()
        .find(|l| l.location_name == "Cabin")
        .ok_or("expected Cabin introduction")?;
    assert!(cabin_intro.is_structure);
    assert_xml_child_text(&cabin_intro.location_root.root, "isOutdoors", "false")?;
    assert_xml_child_text(&cabin_intro.location_root.root, "isStructure", "true")?;
    assert!(
        loc_intros
            .iter()
            .any(|l| l.location_name == "Town" && !l.is_structure)
    );
    assert!(loc_intros[0].location_root.root.child("objects").is_some());

    storage.close().await?;
    Ok(())
}

#[tokio::test]
async fn world_init_minimal_custom_and_validation_guards() -> TestResult {
    let storage = SqliteStorage::connect(SqliteConfig::in_memory()).await?;
    let minimal_opts = WorldInitOptions::default()
        .with_world_id("ci_minimal")?
        .with_world_name("CI World")?
        .with_preset(StarterWorldPreset::Minimal);
    let report = init_world_in_storage(&storage, &minimal_opts).await?;
    assert_eq!(report.location_count, 3);
    assert_eq!(report.indoor_location_count, 1);

    // Overwrite succeeds when explicitly enabled.
    let forced = init_world_in_storage(&storage, &minimal_opts.with_overwrite(true)).await?;
    assert_eq!(forced.world_id, "ci_minimal");

    let generator = ProvisionalV16StarterWorldGenerator::new();
    let custom_opts = WorldInitOptions::default()
        .with_world_id("custom_rp")?
        .with_world_name("Custom RP")?
        .with_spawn_location(LocationId::new("Town")?)
        .with_preset(StarterWorldPreset::Custom(vec![
            StarterLocationSpec::outdoors(LocationId::new("Town")?).with_xsi_type("Town"),
            StarterLocationSpec::indoors(LocationId::new("Saloon")?).with_map_path("Maps\\Saloon"),
        ]));
    let custom_snap = generator.generate(&custom_opts)?;
    assert_eq!(custom_snap.locations.len(), 2);
    assert_eq!(custom_snap.meta.spawn_location, LocationId::new("Town")?);

    // Reject empty custom preset, missing spawn_location, duplicate location, and host collision.
    let empty_custom = WorldInitOptions::default().with_preset(StarterWorldPreset::Custom(vec![]));
    assert!(matches!(
        generator.generate(&empty_custom),
        Err(BootstrapError::InvalidOption {
            field: "preset",
            ..
        })
    ));

    let missing_spawn = WorldInitOptions::default()
        .with_spawn_location(LocationId::new("Desert")?)
        .with_preset(StarterWorldPreset::Minimal);
    assert!(matches!(
        generator.generate(&missing_spawn),
        Err(BootstrapError::InvalidOption {
            field: "spawn_location",
            ..
        })
    ));

    let host_loc = LocationId::new(DEFAULT_VIRTUAL_HOST_LOCATION)?;
    let host_collision = WorldInitOptions::default().with_preset(StarterWorldPreset::Custom(vec![
        StarterLocationSpec::outdoors(LocationId::new("Farm")?),
        StarterLocationSpec::outdoors(host_loc),
    ]));
    assert!(matches!(
        generator.generate(&host_collision),
        Err(BootstrapError::InvalidOption {
            field: "preset",
            ..
        })
    ));

    storage.close().await?;
    Ok(())
}

#[tokio::test]
async fn world_import_xml_persists_to_sqlite_boots_world_and_serves_introductions() -> TestResult {
    let temp = TempDir::new()?;
    let db_path = temp.path().join("imported_world.db");
    let storage = SqliteStorage::connect(SqliteConfig::file(&db_path)).await?;

    let xml = synthetic_clean_room_save_xml();
    let opts = WorldImportOptions::default().with_world_id("imported_valley")?;
    let report = import_save_xml_into_storage(&storage, &xml, &opts).await?;

    assert_eq!(report.world_name, "Рассвет");
    assert_eq!(report.unique_id_for_this_game, 9_876_543_210);
    assert_eq!(report.date, WorldDate::new(2, Season::Fall, 14)?);
    assert_eq!(report.time_of_day, 600);
    assert_eq!(report.location_count, 5);
    assert_eq!(report.indoor_location_count, 3);
    assert_eq!(report.building_interior_count, 2);
    assert_eq!(report.player_count, 3);
    assert_eq!(report.remapped_farmers.len(), 1);
    assert_eq!(report.remapped_farmers[0].original, Some(FarmerId(0)));
    assert_ne!(report.remapped_farmers[0].assigned, FarmerId(0));
    assert_eq!(report.source_game_version.as_deref(), Some("1.6.15"));
    assert_eq!(report.farm_type, Some(FarmType::Meadowlands));

    let loaded = storage
        .load_snapshot("imported_valley")
        .await?
        .ok_or("expected imported snapshot in SQLite")?;
    assert_eq!(loaded.meta.source_kind, WorldSourceKind::Import);
    assert!(loaded.clock.is_raining && loaded.clock.next_day_is_raining);
    assert!(!loaded.wallet.use_separate_wallets && loaded.wallet.shared_money == 42_000);

    let mut world = World::restore_from_snapshot(
        WorldConfig::default(),
        ProtocolSchema::synthetic_offline_1_6_15(),
        &loaded,
    )?;
    assert_imported_world_and_client_join(&mut world)?;
    storage.close().await?;
    Ok(())
}

fn assert_imported_world_and_client_join(world: &mut World) -> TestResult {
    assert_eq!(world.source_kind(), WorldSourceKind::Import);
    assert_eq!(world.saved_player_profile_count(), 3);
    let dmitry = world
        .saved_player_profile(FarmerId(5501))
        .ok_or("expected Dmitry profile")?;
    assert_eq!(dmitry.name, "Дмитрий");
    assert_eq!(dmitry.location, LocationId::new("Town")?);
    assert_eq!((dmitry.tile_x, dmitry.tile_y), (10, 5));
    assert_eq!(dmitry.facing, FacingDirection::Left);
    assert_eq!((dmitry.max_health, dmitry.max_items), (120, 36));
    assert!(
        dmitry
            .profile_xml
            .as_deref()
            .is_some_and(|x| x.contains("xmlns:xsi="))
    );

    let maria = world
        .saved_player_profile(FarmerId(5502))
        .ok_or("expected Maria cabin profile")?;
    assert_eq!(maria.location, LocationId::new("Cabin_North_1")?);

    let mut client = MockClient::new(MockClientConfig::vanilla(5501, "IgnoredAlias"));
    let (server_intro, loc_intros) =
        join_client_and_collect_introductions(world, SessionId(10), &mut client)?;
    assert!(client.is_in_world());
    if let MockClientState::InWorld {
        current_location,
        locations_received,
        ..
    } = client.state()
    {
        assert_eq!(current_location, "Town");
        assert_eq!(locations_received.len(), 5);
    } else {
        return Err("expected MockClient InWorld state".into());
    }

    assert_xml_child_text(&server_intro.world_state.root, "year", "2")?;
    assert_xml_child_text(&server_intro.world_state.root, "currentSeason", "fall")?;
    assert_xml_child_text(&server_intro.world_state.root, "dayOfMonth", "14")?;
    assert_xml_child_text(&server_intro.world_state.root, "isRaining", "true")?;
    assert_xml_child_text(
        &server_intro.farmer_team.root,
        "useSeparateWallets",
        "false",
    )?;
    assert_xml_child_text(&server_intro.farmer_team.root, "sharedMoney", "42000")?;

    let farm_intro = loc_intros
        .iter()
        .find(|l| l.location_name == "Farm")
        .ok_or("missing Farm LocationIntroduction")?;
    assert!(!farm_intro.is_structure);
    assert_eq!(farm_intro.location_root.root.attr("xsi:type"), Some("Farm"));
    assert_eq!(
        farm_intro.location_root.root.attr("xmlns:xsi"),
        Some("http://www.w3.org/2001/XMLSchema-instance")
    );
    assert_eq!(
        farm_intro.location_root.root.attr("xmlns:xsd"),
        Some("http://www.w3.org/2001/XMLSchema")
    );
    assert!(farm_intro.location_root.root.child("objects").is_some());

    let cabin_intro = loc_intros
        .iter()
        .find(|l| l.location_name == "Cabin_North_1")
        .ok_or("missing Cabin_North_1 LocationIntroduction")?;
    assert!(cabin_intro.is_structure);
    assert_eq!(
        cabin_intro.location_root.root.attr("xsi:type"),
        Some("Cabin")
    );
    assert_eq!(
        cabin_intro.location_root.root.attr("xmlns:xsi"),
        Some("http://www.w3.org/2001/XMLSchema-instance")
    );

    let active_dmitry = world
        .player_by_session(SessionId(10))
        .ok_or("expected online Dmitry record")?;
    assert_eq!(active_dmitry.name, "Дмитрий");
    assert_eq!(active_dmitry.location, LocationId::new("Town")?);
    assert_eq!(active_dmitry.max_health, 120);
    Ok(())
}

#[tokio::test]
async fn world_import_file_and_directory_resolution_and_policies() -> TestResult {
    let temp = TempDir::new()?;
    let save_dir = temp.path().join("Rassvet_9876543210");
    fs::create_dir_all(&save_dir)?;
    let save_file = save_dir.join("Rassvet_9876543210");
    fs::write(&save_file, synthetic_clean_room_save_xml())?;

    let db_path = temp.path().join("file_import.db");
    let storage = SqliteStorage::connect(SqliteConfig::file(&db_path)).await?;

    // 1. Save directory resolves `<dir>/<dir_name>` automatically.
    let dir_opts = WorldImportOptions::default()
        .with_world_id("from_dir")?
        .with_players_policy(ImportPlayersPolicy::None)
        .with_include_building_interiors(false);
    let dir_report = import_save_file_into_storage(&storage, &save_dir, &dir_opts).await?;
    assert_eq!(dir_report.player_count, 0);
    assert_eq!(dir_report.location_count, 3);
    assert_eq!(dir_report.building_interior_count, 0);

    // 2. Direct file import with `FarmhandsOnly` excludes `<player>`.
    let file_opts = WorldImportOptions::default()
        .with_world_id("from_file")?
        .with_players_policy(ImportPlayersPolicy::FarmhandsOnly)
        .with_world_name_override("Custom Imported Name")?;
    let file_report = import_save_file_into_storage(&storage, &save_file, &file_opts).await?;
    assert_eq!(file_report.world_name, "Custom Imported Name");
    assert_eq!(file_report.player_count, 2);
    assert!(file_report.remapped_farmers.is_empty());

    // 3. Overwrite guard blocks re-import unless overwrite = true.
    assert!(matches!(
        import_save_file_into_storage(&storage, &save_file, &file_opts).await,
        Err(BootstrapError::WorldAlreadyExists { .. })
    ));
    let forced =
        import_save_file_into_storage(&storage, &save_file, &file_opts.with_overwrite(true))
            .await?;
    assert_eq!(forced.world_id, "from_file");

    // 4. Empty directory without inner save file and oversized file are rejected cleanly.
    let empty_dir = temp.path().join("EmptySave_1");
    fs::create_dir_all(&empty_dir)?;
    assert!(matches!(
        resolve_save_file_path(&empty_dir),
        Err(BootstrapError::InvalidSavePath { .. })
    ));
    let tiny_opts = WorldImportOptions::default()
        .with_world_id("too_big")?
        .with_limits(SaveImportLimits::default().with_max_save_bytes(32));
    assert!(matches!(
        import_save_file_into_storage(&storage, &save_file, &tiny_opts).await,
        Err(BootstrapError::SaveTooLarge { .. })
    ));

    storage.close().await?;
    Ok(())
}

#[test]
fn importer_deduplicates_cabin_farmhand_remaps_duplicates_and_falls_back_fields() -> TestResult {
    let xml = r#"<SaveGame>
      <player>
        <name>HostOne</name>
        <uniqueMultiplayerID>700</uniqueMultiplayerID>
        <currentLocation>DeletedModLocation</currentLocation>
        <money>9999</money>
      </player>
      <locations>
        <GameLocation xsi:type="Farm">
          <name>Farm</name>
          <buildings>
            <Building>
              <indoors xsi:type="Cabin">
                <uniqueName>Cabin_1</uniqueName>
                <farmhand>
                  <name>DmitryDup</name>
                  <uniqueMultiplayerID>701</uniqueMultiplayerID>
                </farmhand>
              </indoors>
            </Building>
          </buildings>
        </GameLocation>
      </locations>
      <farmhands>
        <Farmer><name>DmitryPrimary</name><uniqueMultiplayerID>701</uniqueMultiplayerID></Farmer>
        <Farmer><name>DupOf701</name><uniqueMultiplayerID>701</uniqueMultiplayerID></Farmer>
        <Farmer><name>MissingId</name></Farmer>
      </farmhands>
      <year>3</year>
      <currentSeason>3</currentSeason>
      <dayOfMonth>28</dayOfMonth>
      <timeOfDay>930</timeOfDay>
      <weatherForTomorrow>VolcanoAsh</weatherForTomorrow>
      <useSeparateWallets>false</useSeparateWallets>
    </SaveGame>"#;

    let outcome =
        ProvisionalV16SaveImporter::new().import_xml_str(xml, &WorldImportOptions::default())?;
    // Cabin copy of 701 was deduplicated -> 4 players total (700, 701, remapped DupOf701, remapped MissingId).
    assert_eq!(outcome.report.player_count, 4);
    assert_eq!(outcome.report.remapped_farmers.len(), 2);
    assert_eq!(outcome.report.date, WorldDate::new(3, Season::Winter, 28)?);
    assert_eq!(outcome.report.time_of_day, 930);
    // Shared wallet falls back to `<player><money>` when `<sharedMoney>` is absent.
    assert!(!outcome.snapshot.wallet.use_separate_wallets);
    assert_eq!(outcome.snapshot.wallet.shared_money, 9999);
    // Unknown location fell back to `Farm` with a warning, plus unknown weather warning & missing gameVersion warning.
    let host = outcome
        .snapshot
        .players
        .iter()
        .find(|p| p.farmer_id == FarmerId(700))
        .ok_or("expected player 700")?;
    assert_eq!(host.location, LocationId::new("Farm")?);
    assert!(outcome.report.warnings.len() >= 3);

    // Remapped player's preserved XML reflects the newly assigned `<uniqueMultiplayerID>`.
    let remapped_id = outcome.report.remapped_farmers[0].assigned;
    let remapped_profile = outcome
        .snapshot
        .players
        .iter()
        .find(|p| p.farmer_id == remapped_id)
        .ok_or("expected remapped profile")?;
    let xml_str = remapped_profile
        .profile_xml
        .as_deref()
        .ok_or("expected profile_xml")?;
    assert!(xml_str.contains(&format!(
        "<uniqueMultiplayerID>{}</uniqueMultiplayerID>",
        remapped_id.0
    )));
    Ok(())
}

#[test]
fn importer_handles_one_byte_chunked_bom_and_exact_size_boundary() -> TestResult {
    let raw = "\u{FEFF}<SaveGame><gameVersion>1.6.15</gameVersion><locations><GameLocation><name>Farm</name></GameLocation></locations></SaveGame>";
    let exact_len = raw.len();
    let importer = ProvisionalV16SaveImporter::new();

    // Exact byte budget succeeds under 1-byte chunked streaming with UTF-8 BOM.
    let exact_opts = WorldImportOptions::default()
        .with_limits(SaveImportLimits::default().with_max_save_bytes(exact_len));
    let mut reader_ok = OneByteBufReader {
        data: raw.as_bytes(),
        pos: 0,
    };
    let ok = importer.import_xml_reader(&mut reader_ok, &exact_opts)?;
    assert_eq!(ok.report.location_count, 1);

    // One byte below triggers SaveTooLarge cleanly.
    let short_opts = WorldImportOptions::default()
        .with_limits(SaveImportLimits::default().with_max_save_bytes(exact_len - 1));
    let mut reader_err = OneByteBufReader {
        data: raw.as_bytes(),
        pos: 0,
    };
    assert!(matches!(
        importer.import_xml_reader(&mut reader_err, &short_opts),
        Err(BootstrapError::SaveTooLarge { .. })
    ));
    Ok(())
}

#[test]
fn importer_enforces_security_anti_xxe_limits_and_version_policies() -> TestResult {
    let importer = ProvisionalV16SaveImporter::new();
    let default_opts = WorldImportOptions::default();

    let xxe = r#"<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE SaveGame [<!ENTITY secret SYSTEM "file:///etc/passwd">]>
<SaveGame><locations><GameLocation><name>Farm</name></GameLocation></locations></SaveGame>"#;
    assert!(matches!(
        importer.import_xml_str(xxe, &default_opts),
        Err(BootstrapError::DocTypeForbidden)
    ));

    let bad_entity = r#"<SaveGame><gameVersion>&evil;</gameVersion><locations><GameLocation><name>Farm</name></GameLocation></locations></SaveGame>"#;
    assert!(matches!(
        importer.import_xml_str(bad_entity, &default_opts),
        Err(BootstrapError::InvalidSaveXml { .. })
    ));

    let utf16 = [0xFFu8, 0xFE, b'<', 0, b'S', 0];
    let mut cursor = Cursor::new(utf16.as_slice());
    assert!(matches!(
        importer.import_xml_reader(&mut cursor, &default_opts),
        Err(BootstrapError::InvalidSaveXml { .. })
    ));
    assert!(matches!(
        importer.import_xml_str("<NotASave/>", &default_opts),
        Err(BootstrapError::UnexpectedRootElement { .. })
    ));

    let deep_skipped = r#"<SaveGame><stats><a><b><c><d><e/></d></c></b></a></stats><locations><GameLocation><name>Farm</name></GameLocation></locations></SaveGame>"#;
    let tight_depth = WorldImportOptions::default()
        .with_limits(SaveImportLimits::default().with_max_xml_depth(4));
    assert!(matches!(
        importer.import_xml_str(deep_skipped, &tight_depth),
        Err(BootstrapError::LimitExceeded {
            kind: "xml_depth",
            ..
        })
    ));

    let tight_elems = WorldImportOptions::default()
        .with_limits(SaveImportLimits::default().with_max_total_elements(5));
    assert!(matches!(
        importer.import_xml_str(deep_skipped, &tight_elems),
        Err(BootstrapError::LimitExceeded {
            kind: "total_elements",
            ..
        })
    ));

    let tight_locs = WorldImportOptions::default()
        .with_limits(SaveImportLimits::default().with_max_locations(1));
    let two_locs = r#"<SaveGame><locations><GameLocation><name>Farm</name></GameLocation><GameLocation><name>Town</name></GameLocation></locations></SaveGame>"#;
    assert!(matches!(
        importer.import_xml_str(two_locs, &tight_locs),
        Err(BootstrapError::LimitExceeded {
            kind: "locations",
            ..
        })
    ));
    Ok(())
}

#[test]
fn importer_enforces_version_and_field_invariants() -> TestResult {
    let importer = ProvisionalV16SaveImporter::new();
    let default_opts = WorldImportOptions::default();

    let old_save = r#"<SaveGame><gameVersion>1.5.6</gameVersion><locations><GameLocation><name>Farm</name></GameLocation></locations></SaveGame>"#;
    assert!(matches!(
        importer.import_xml_str(old_save, &default_opts),
        Err(BootstrapError::IncompatibleSaveVersion { .. })
    ));

    let exact_opts =
        WorldImportOptions::default().with_version_policy(SaveVersionPolicy::RequireExact);
    let minor_save = r#"<SaveGame><gameVersion>1.6.8</gameVersion><locations><GameLocation><name>Farm</name></GameLocation></locations></SaveGame>"#;
    assert!(matches!(
        importer.import_xml_str(minor_save, &exact_opts),
        Err(BootstrapError::IncompatibleSaveVersion { .. })
    ));

    let allow_any = WorldImportOptions::default().with_version_policy(SaveVersionPolicy::AllowAny);
    let imported_old = importer.import_xml_str(old_save, &allow_any)?;
    assert_eq!(
        imported_old.report.source_game_version.as_deref(),
        Some("1.5.6")
    );
    assert!(!imported_old.report.warnings.is_empty());

    let host_collision = format!(
        "<SaveGame><locations><GameLocation><name>{DEFAULT_VIRTUAL_HOST_LOCATION}</name></GameLocation></locations></SaveGame>"
    );
    assert!(matches!(
        importer.import_xml_str(&host_collision, &default_opts),
        Err(BootstrapError::InvalidSaveField { .. })
    ));

    let dup_loc = r#"<SaveGame><locations><GameLocation><name>Farm</name></GameLocation><GameLocation><name>Farm</name></GameLocation></locations></SaveGame>"#;
    assert!(matches!(
        importer.import_xml_str(dup_loc, &default_opts),
        Err(BootstrapError::InvalidSaveField { .. })
    ));

    let nan_player = r#"<SaveGame><player><name>Bad</name><uniqueMultiplayerID>10</uniqueMultiplayerID><Position><X>NaN</X><Y>0</Y></Position></player><locations><GameLocation><name>Farm</name></GameLocation></locations></SaveGame>"#;
    assert!(matches!(
        importer.import_xml_str(nan_player, &default_opts),
        Err(BootstrapError::InvalidSaveField { .. })
    ));
    Ok(())
}

proptest! {
    #[test]
    fn prop_save_importer_never_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let importer = ProvisionalV16SaveImporter::new();
        let opts = WorldImportOptions::default().with_limits(
            SaveImportLimits::default()
                .with_max_save_bytes(256)
                .with_max_xml_depth(16)
                .with_max_total_elements(256),
        );
        let mut cursor = Cursor::new(bytes.as_slice());
        let _ = importer.import_xml_reader(&mut cursor, &opts);
    }
}

struct InterruptedOncePerByteReader<'a> {
    data: &'a [u8],
    pos: usize,
    interrupt_next: bool,
}

impl Read for InterruptedOncePerByteReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.interrupt_next {
            self.interrupt_next = false;
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "simulated EINTR",
            ));
        }
        if self.pos >= self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        self.interrupt_next = true;
        buf[0] = self.data[self.pos];
        self.pos += 1;
        Ok(1)
    }
}

impl BufRead for InterruptedOncePerByteReader<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.interrupt_next {
            self.interrupt_next = false;
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "simulated EINTR",
            ));
        }
        if self.pos >= self.data.len() {
            return Ok(&[]);
        }
        self.interrupt_next = true;
        Ok(&self.data[self.pos..=self.pos])
    }

    fn consume(&mut self, amt: usize) {
        self.pos = (self.pos + amt).min(self.data.len());
    }
}

#[test]
fn review_regressions_xmlns_limits_interrupted_bom_and_edge_validation() -> TestResult {
    let importer = ProvisionalV16SaveImporter::new();

    // 1. Interrupted reads during UTF-8 BOM prefix preserve all bytes and detect UTF-16 BOM.
    let bom_xml = "\u{FEFF}<SaveGame><gameVersion>1.6.15</gameVersion><locations><GameLocation xsi:type=\"Farm\"><name>Farm</name></GameLocation></locations></SaveGame>";
    let mut intr = InterruptedOncePerByteReader {
        data: bom_xml.as_bytes(),
        pos: 0,
        interrupt_next: true,
    };
    let res = importer.import_xml_reader(&mut intr, &WorldImportOptions::default())?;
    assert!(res.snapshot.locations[0].root_xml.contains("xmlns:xsi="));

    let utf16 = [0xFFu8, 0xFE, b'<', 0];
    let mut intr_u16 = InterruptedOncePerByteReader {
        data: &utf16,
        pos: 0,
        interrupt_next: true,
    };
    assert!(matches!(
        importer.import_xml_reader(&mut intr_u16, &WorldImportOptions::default()),
        Err(BootstrapError::InvalidSaveXml { .. })
    ));

    // 2. Per-location/player XmlLimits cannot exceed WorldSnapshot ceiling, and tighter caps trip incrementally.
    let over_cap =
        WorldImportOptions::default()
            .with_limits(SaveImportLimits::default().with_location_xml_limits(
                XmlLimits::default().with_max_xml_bytes(4 * 1024 * 1024),
            ));
    assert!(matches!(
        over_cap.validate(),
        Err(BootstrapError::InvalidOption {
            field: "limits.location_xml_limits",
            ..
        })
    ));

    let tight_player = WorldImportOptions::default()
        .with_preserve_player_xml(false)
        .with_limits(
            SaveImportLimits::default()
                .with_player_xml_limits(XmlLimits::default().with_max_xml_bytes(64)),
        );
    let big_player = "<SaveGame><player><name>LongPlayerName</name><bio>01234567890123456789012345678901234567890123456789</bio></player><locations><GameLocation><name>Farm</name></GameLocation></locations></SaveGame>";
    assert!(matches!(
        importer.import_xml_str(big_player, &tight_player),
        Err(BootstrapError::LimitExceeded {
            kind: "subtree_xml_bytes",
            ..
        })
    ));

    // 3. Duplicate attributes rejected even with preserve_player_xml = false and on <SaveGame>.
    let dup_player_attr = "<SaveGame><player a=\"1\" a=\"2\"><name>X</name></player><locations><GameLocation><name>Farm</name></GameLocation></locations></SaveGame>";
    assert!(matches!(
        importer.import_xml_str(
            dup_player_attr,
            &WorldImportOptions::default().with_preserve_player_xml(false)
        ),
        Err(BootstrapError::InvalidSaveXml { .. })
    ));
    let dup_root_attr = "<SaveGame xmlns:a=\"1\" xmlns:a=\"2\"><locations><GameLocation><name>Farm</name></GameLocation></locations></SaveGame>";
    assert!(matches!(
        importer.import_xml_str(dup_root_attr, &WorldImportOptions::default()),
        Err(BootstrapError::InvalidSaveXml { .. })
    ));

    // 4. WorldInitOptions::validate catches empty preset, bad xsi_type, map_path, and protocol_version.
    assert!(
        WorldInitOptions::default()
            .with_preset(StarterWorldPreset::Custom(vec![]))
            .validate()
            .is_err()
    );
    assert!(
        WorldInitOptions::default()
            .with_protocol_version("1.6.15\n")
            .validate()
            .is_err()
    );
    assert!(
        WorldInitOptions::default()
            .with_preset(StarterWorldPreset::Custom(vec![
                StarterLocationSpec::outdoors(LocationId::new("Farm")?).with_xsi_type("")
            ]))
            .validate()
            .is_err()
    );
    assert!(
        WorldInitOptions::default()
            .with_preset(StarterWorldPreset::Custom(vec![
                StarterLocationSpec::outdoors(LocationId::new("Farm")?).with_map_path("Maps\0Farm")
            ]))
            .validate()
            .is_err()
    );
    Ok(())
}

#[test]
fn review_regressions_custom_host_id_cabin_order_and_duplicate_id_tag() -> TestResult {
    let importer = ProvisionalV16SaveImporter::new();

    // Custom reserved_host_farmer_id = 42: both <player> and cabin <farmhand> with ID 42 are kept and remapped.
    // Also <farmhands> appears BEFORE <locations> with a duplicate cabin farmhand under max_players = 3.
    let xml = r#"<SaveGame>
      <player>
        <name>Host42</name>
        <uniqueMultiplayerID/>
        <uniqueMultiplayerID>42</uniqueMultiplayerID>
      </player>
      <farmhands>
        <Farmer><name>Ally</name><uniqueMultiplayerID>90</uniqueMultiplayerID></Farmer>
      </farmhands>
      <locations>
        <GameLocation xsi:type="Farm">
          <name>Farm</name>
          <buildings>
            <Building>
              <indoors xsi:type="Cabin">
                <uniqueName>Cabin_A</uniqueName>
                <farmhand><name>Cabin42</name><uniqueMultiplayerID>42</uniqueMultiplayerID></farmhand>
              </indoors>
            </Building>
            <Building>
              <indoors xsi:type="Cabin">
                <uniqueName>Cabin_B</uniqueName>
                <farmhand><name>AllyCopy</name><uniqueMultiplayerID>90</uniqueMultiplayerID></farmhand>
              </indoors>
            </Building>
          </buildings>
        </GameLocation>
      </locations>
    </SaveGame>"#;

    let opts = WorldImportOptions::default()
        .with_reserved_host_farmer_id(FarmerId(42))
        .with_limits(SaveImportLimits::default().with_max_players(3));
    let out = importer.import_xml_str(xml, &opts)?;
    assert_eq!(out.report.player_count, 3);
    assert_eq!(out.report.remapped_farmers.len(), 2);

    // Repeated `<uniqueMultiplayerID>` tags on Host42 collapsed to a single canonical tag,
    // and first_non_empty_child_text resolved original == Some(FarmerId(42)) past the empty tag.
    assert_eq!(out.report.remapped_farmers[0].original, Some(FarmerId(42)));
    let host_remapped_id = out.report.remapped_farmers[0].assigned;
    let host_profile = out
        .snapshot
        .players
        .iter()
        .find(|p| p.farmer_id == host_remapped_id)
        .ok_or("expected remapped Host42 profile")?;
    let host_xml = host_profile
        .profile_xml
        .as_deref()
        .ok_or("expected profile_xml")?;
    assert_eq!(host_xml.matches("<uniqueMultiplayerID>").count(), 1);
    assert!(!host_xml.contains("<uniqueMultiplayerID/>"));
    Ok(())
}

struct FailingReader;

impl Read for FailingReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "disk read failed",
        ))
    }
}

impl BufRead for FailingReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "disk read failed",
        ))
    }

    fn consume(&mut self, _amt: usize) {}
}

#[tokio::test]
async fn h4_h6_m9_l5_bootstrap_limits_ulong_io_nul_and_overwrite_cleanup() -> TestResult {
    let importer = ProvisionalV16SaveImporter::new();

    // H4: max_locations = 1 with <GameLocation> containing <Building><indoors> hits LimitExceeded.
    let nested_loc_xml = r#"<SaveGame><locations>
      <GameLocation xsi:type="Farm"><name>Farm</name>
        <buildings><Building><indoors xsi:type="Cabin"><uniqueName>C1</uniqueName></indoors></Building></buildings>
      </GameLocation>
    </locations></SaveGame>"#;
    let max1 = WorldImportOptions::default()
        .with_limits(SaveImportLimits::default().with_max_locations(1));
    assert!(matches!(
        importer.import_xml_str(nested_loc_xml, &max1),
        Err(BootstrapError::LimitExceeded {
            kind: "locations",
            ..
        })
    ));

    // H6 + M9: FarmHouse with isOutdoors=false, isStructure=false is instantiable;
    // uniqueIDForThisGame > i64::MAX (C# ulong) imports cleanly with warning.
    let ulong_val: u64 = 12_000_000_000_000_000_000;
    let ulong_xml = format!(
        r#"<SaveGame>
          <uniqueIDForThisGame>{ulong_val}</uniqueIDForThisGame>
          <locations>
            <GameLocation xsi:type="Farm"><name>Farm</name><isOutdoors>true</isOutdoors><isStructure>false</isStructure></GameLocation>
            <GameLocation xsi:type="FarmHouse"><name>FarmHouse</name><isOutdoors>false</isOutdoors><isStructure>false</isStructure></GameLocation>
          </locations>
        </SaveGame>"#
    );
    let out = importer.import_xml_str(&ulong_xml, &WorldImportOptions::default())?;
    assert_eq!(
        out.snapshot.meta.unique_id_for_this_game,
        ulong_val.cast_signed()
    );
    assert!(out.report.warnings.iter().any(|w| w.contains("unsigned")));
    let fh = out
        .snapshot
        .locations
        .iter()
        .find(|l| l.definition.id.as_str() == "FarmHouse")
        .ok_or("missing FarmHouse")?;
    assert!(!fh.definition.is_outdoors);
    assert!(!fh.definition.is_structure);
    let mut w = World::restore_from_snapshot(
        WorldConfig::default(),
        ProtocolSchema::synthetic_offline_1_6_15(),
        &out.snapshot,
    )?;
    let (inst, _) =
        w.create_interior_instance(InteriorInstanceSpec::new(LocationId::new("FarmHouse")?))?;
    assert!(
        w.location_state(&inst)
            .is_some_and(|s| s.definition().is_structure)
    );

    // L5: NUL character reference `&#0;` rejected; io::Error maps to BootstrapError::Io.
    let nul_xml = "<SaveGame><player><name>A&#0;B</name></player><locations><GameLocation><name>Farm</name></GameLocation></locations></SaveGame>";
    assert!(matches!(
        importer.import_xml_str(nul_xml, &WorldImportOptions::default()),
        Err(BootstrapError::InvalidSaveXml { .. })
    ));
    assert!(matches!(
        importer.import_xml_reader(&mut FailingReader, &WorldImportOptions::default()),
        Err(BootstrapError::Io { .. })
    ));

    // L5: overwrite = true clears stale plugin_kv rows belonging to the overwritten world_id.
    let storage = SqliteStorage::connect(SqliteConfig::in_memory()).await?;
    let init_opts = WorldInitOptions::default().with_world_id("wipe_me")?;
    let _ = init_world_in_storage(&storage, &init_opts).await?;
    sqlx::query(
        "INSERT INTO plugin_kv (world_id, plugin_id, storage_key, value_json, updated_seq) \
         VALUES ('wipe_me', 'p', 'k', '{}', 1)",
    )
    .execute(storage.pool())
    .await?;
    let _ = init_world_in_storage(&storage, &init_opts.with_overwrite(true)).await?;
    let (count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM plugin_kv WHERE world_id = 'wipe_me'")
            .fetch_one(storage.pool())
            .await?;
    assert_eq!(count, 0);
    storage.close().await?;
    Ok(())
}

#[tokio::test]
async fn e2e_import_storage_world_join_move_warp_autosave_and_restart() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("e2e_valley.db");
    let schema = ProtocolSchema::synthetic_offline_1_6_15();

    // 1. Import synthetic vanilla 1.6.15 XML save into embedded SQLite.
    let storage = Arc::new(SqliteStorage::connect(SqliteConfig::file(&db_path)).await?);
    let import_opts = WorldImportOptions::default()
        .with_world_id("e2e_world")?
        .with_world_name_override("E2E Valley")?;
    let report =
        import_save_xml_into_storage(storage.as_ref(), CLEAN_ROOM_SAVE_XML_BODY, &import_opts)
            .await?;
    let remapped_host_id = report.remapped_farmers[0].assigned;

    // 2. Boot World from SQLite snapshot and arm AutosaveScheduler at startup.
    let loaded1 = storage
        .load_snapshot("e2e_world")
        .await?
        .ok_or("expected imported snapshot")?;
    let mut world = World::restore_from_snapshot(WorldConfig::default(), schema.clone(), &loaded1)?;
    let mut sched =
        AutosaveScheduler::for_world(AutosaveConfig::default().with_interval_ms(5_000)?, &world)?;

    // 3. Join imported remapped player AND a brand-new player (verifies next_slot_id > max saved ID).
    let mut imported_cli =
        MockClient::new(MockClientConfig::vanilla(remapped_host_id.0, "Ignored"));
    let _ = join_client_and_collect_introductions(&mut world, SessionId(1), &mut imported_cli)?;
    let new_slot_id = FarmerId(loaded1.meta.next_slot_id);
    let mut newcomer_cli = MockClient::new(MockClientConfig::vanilla(new_slot_id.0, "Новичок"));
    let _ = join_client_and_collect_introductions(&mut world, SessionId(2), &mut newcomer_cli)?;
    assert_ne!(
        world.player_by_session(SessionId(1)).map(|p| p.farmer_id),
        world.player_by_session(SessionId(2)).map(|p| p.farmer_id)
    );

    // 4. Imported player moves via FarmerDelta, then warps into imported Building.indoors (`Cabin_North_1`).
    let mut net_pos = NetFieldsDelta::new(NET_POSITION_TYPE);
    net_pos.set_field(
        &schema,
        "position",
        NetFieldValue::Vector2 { x: 540.0, y: 780.0 },
    )?;
    let mut f_delta = NetFieldsDelta::new(FARMER_TYPE);
    f_delta.set_field(
        &schema,
        "position",
        NetFieldValue::Nested(Box::new(net_pos)),
    )?;
    let f_bytes =
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(&schema, &f_delta)?;
    let _ =
        world.handle_client_envelope(SessionId(1), &imported_cli.build_farmer_delta(f_bytes)?)?;
    assert_eq!(world.validation_metrics().farmer_deltas_accepted, 1);
    assert_eq!(
        world.player_by_session(SessionId(1)).map(|p| p.position_x),
        Some(540.0)
    );
    let _ = world.handle_client_envelope(
        SessionId(1),
        &imported_cli.build_warp("Cabin_North_1", 5, 7, FacingDirection::Up, false)?,
    )?;
    assert_eq!(
        world
            .player_by_session(SessionId(1))
            .map(|p| p.location.as_str()),
        Some("Cabin_North_1")
    );

    // 5. Run AutosaveScheduler + AutosaveWorker to persist updated state non-blockingly.
    let _ = world.tick(5_000)?;
    let trigger = sched
        .poll_world(world.now_ms(), &world)
        .ok_or("expected periodic autosave trigger")?;
    assert_eq!(trigger, AutosaveTrigger::PeriodicInterval);
    let worker = AutosaveWorker::spawn(Arc::clone(&storage) as Arc<dyn StorageBackend>);
    let _ = worker.submit_from_world(&world, trigger)?;
    let metrics = worker.shutdown(None).await?;
    assert_eq!(metrics.saves_succeeded, 1);
    drop(storage);

    // 6. Reopen SQLite from disk, restart World, verify provenance/wallet/calendar and rejoin both players.
    let reopened = SqliteStorage::connect(SqliteConfig::file(&db_path)).await?;
    let loaded2 = reopened
        .load_snapshot("e2e_world")
        .await?
        .ok_or("expected autosaved snapshot after restart")?;
    let mut restarted = World::restore_from_snapshot(WorldConfig::default(), schema, &loaded2)?;
    assert_eq!(
        restarted.provenance_metadata()?.map(|p| p.source),
        Some(WorldSourceKind::Import)
    );
    assert_eq!(restarted.config().wallet.shared_money, 42_000);
    let mut rejoin1 = MockClient::new(MockClientConfig::vanilla(remapped_host_id.0, "Ignored"));
    let _ = join_client_and_collect_introductions(&mut restarted, SessionId(11), &mut rejoin1)?;
    let p1 = restarted
        .player_by_session(SessionId(11))
        .ok_or("missing rejoin1")?;
    assert_eq!(p1.name, "Алексей");
    assert_eq!(p1.location.as_str(), "Cabin_North_1");
    assert_eq!((p1.tile_x, p1.tile_y), (5, 7));

    let mut rejoin2 = MockClient::new(MockClientConfig::vanilla(new_slot_id.0, "Ignored"));
    let _ = join_client_and_collect_introductions(&mut restarted, SessionId(12), &mut rejoin2)?;
    assert_eq!(
        restarted
            .player_by_session(SessionId(12))
            .map(|p| p.name.as_str()),
        Some("Новичок")
    );
    reopened.close().await?;
    Ok(())
}

#[test]
fn reaudit_m4_low_raw_nul_xml_attr_nul_building_indoors_seedshop_and_dedup() -> TestResult {
    let importer = ProvisionalV16SaveImporter::new();

    // M4-R: raw 0x00 NUL byte rejected everywhere (gameVersion, farmName, preserve_player_xml=false)
    // as well as hex NUL character references &#x0; / &#x00;.
    let nul_cases = [
        "<SaveGame><gameVersion>1.6.15\0</gameVersion><locations><GameLocation><name>Farm</name></GameLocation></locations></SaveGame>",
        "<SaveGame><player><farmName>MyFarm\0</farmName></player><locations><GameLocation><name>Farm</name></GameLocation></locations></SaveGame>",
        "<SaveGame><player a=\"x\0y\"><name>A\0B</name></player><locations><GameLocation><name>Farm</name></GameLocation></locations></SaveGame>",
        "<SaveGame><player><name>A&#x0;B</name></player><locations><GameLocation><name>Farm</name></GameLocation></locations></SaveGame>",
        "<SaveGame><player><name>A&#x00;B</name></player><locations><GameLocation><name>Farm</name></GameLocation></locations></SaveGame>",
    ];
    let loose_opts = WorldImportOptions::default()
        .with_version_policy(SaveVersionPolicy::AllowAny)
        .with_preserve_player_xml(false);
    for xml in nul_cases {
        assert!(matches!(
            importer.import_xml_str(xml, &loose_opts),
            Err(BootstrapError::InvalidSaveXml { .. })
        ));
    }
    // M4-R: NetRootDocument::to_xml_string rejects NUL byte in XML attribute values.
    let bad_attr_doc = NetRootDocument::new(XmlElement::new("GameLocation").with_attr("k", "a\0b"));
    assert!(bad_attr_doc.to_xml_string(XmlLimits::default()).is_err());

    // Low 7 + Low 9: <Building><indoors> rejects <isOutdoors>true</isOutdoors>, canonicalizes
    // <isOutdoors>false</isOutdoors>/<isStructure>true</isStructure>, and SeedShop infers indoor.
    let bad_indoors = r#"<SaveGame><locations><GameLocation xsi:type="Farm"><name>Farm</name>
      <buildings><Building><indoors xsi:type="Cabin"><uniqueName>C1</uniqueName><isOutdoors>true</isOutdoors></indoors></Building></buildings>
    </GameLocation></locations></SaveGame>"#;
    assert!(matches!(
        importer.import_xml_str(bad_indoors, &WorldImportOptions::default()),
        Err(BootstrapError::InvalidSaveField { .. })
    ));

    let canon_and_seedshop = r#"<SaveGame><locations>
      <GameLocation xsi:type="Farm"><name>Farm</name>
        <buildings><Building><indoors xsi:type="Cabin"><uniqueName/><uniqueName>CabinDup</uniqueName><isStructure>false</isStructure></indoors></Building></buildings>
      </GameLocation>
      <GameLocation xsi:type="SeedShop"><name>SeedShop</name></GameLocation>
    </locations></SaveGame>"#;
    let out = importer.import_xml_str(canon_and_seedshop, &WorldImportOptions::default())?;
    let seedshop = out
        .snapshot
        .locations
        .iter()
        .find(|l| l.definition.id.as_str() == "SeedShop")
        .ok_or("missing SeedShop")?;
    assert!(!seedshop.definition.is_outdoors);
    let cabin = out
        .snapshot
        .locations
        .iter()
        .find(|l| l.definition.id.as_str() == "CabinDup")
        .ok_or("missing CabinDup")?;
    assert!(cabin.root_xml.contains("<isOutdoors>false</isOutdoors>"));
    assert!(cabin.root_xml.contains("<isStructure>true</isStructure>"));

    // Low 8: clone_instance_snapshot deduplicates repeated <uniqueName> tags cleanly.
    let mut world = World::restore_from_snapshot(
        WorldConfig::default(),
        ProtocolSchema::synthetic_offline_1_6_15(),
        &out.snapshot,
    )?;
    let (inst_id, _) =
        world.create_interior_instance(InteriorInstanceSpec::new(LocationId::new("CabinDup")?))?;
    let inst_xml = world
        .location_state(&inst_id)
        .ok_or("missing inst")?
        .root_snapshot()
        .to_xml_string(XmlLimits::default())?;
    assert_eq!(inst_xml.matches("<uniqueName>").count(), 1);
    assert!(!inst_xml.contains("<uniqueName/>"));
    assert!(inst_xml.contains(&format!("<uniqueName>{inst_id}</uniqueName>")));
    Ok(())
}
