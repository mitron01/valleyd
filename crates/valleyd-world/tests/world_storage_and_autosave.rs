//! Deterministic integration tests for `M3.5` (`FR-07.1`, `FR-07.2`):
//! - `WorldSnapshot` capture/restore fidelity (clock, weather, `next_day_is_raining`, wallet,
//!   persistent locations & dynamic interior instances with `NetFields`/`generation`/`revision`,
//!   online + offline player profiles with coordinates/stats/`field_values`/`revision`, and
//!   ephemeral session/lobby non-restoration + clean rejoin).
//! - Shared `StorageBackend` parity suite (`save -> crash/restart -> load`, idempotent migrations,
//!   atomic SQL transactions, `plugin_kv` / `entity_pdc` preservation across saves and cascade on
//!   `delete_world`, validation against corrupted snapshots):
//!   - runs against embedded `SqliteStorage` in `tempfile::TempDir` by default (zero `.db` files
//!     ever created inside the repository);
//!   - runs against `PostgresStorage` when `VALLEYD_TEST_POSTGRES_URL` is set.
//! - Deterministic Sans-I/O `AutosaveScheduler` (virtual interval, `skip_when_clean`, day-change
//!   trigger, manual/shutdown triggers, `next_deadline_ms`).
//! - Asynchronous non-blocking `AutosaveWorker` (`submit` without blocking, latest-snapshot
//!   coalescing under slow backend, DB fault isolation & recovery, `flush()` and `shutdown()`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bytes::Bytes;
use sdv_protocol::envelope::{MessageType, OutgoingMessage};
use sdv_protocol::handshake::Season;
use sdv_protocol::mock_client::{MockClient, MockClientConfig};
use sdv_protocol::netcode::{
    NetFieldValue, NetFieldsDelta, NetFieldsDeltaCodec, NetRootDocument,
    ProvisionalV16NetFieldsDeltaCodec, XmlElement,
};
use sdv_protocol::packets::{
    FacingDirection, LocationDeltaPacket, LocationDeltaPacketCodec,
    ProvisionalV16LocationDeltaCodec,
};
use sdv_protocol::schema::ProtocolSchema;
use sqlx::Row;
use tempfile::TempDir;
use tokio::sync::{Mutex, Notify};
use valleyd_world::{
    AutosaveConfig, AutosaveScheduler, AutosaveTrigger, AutosaveWorker, DEFAULT_TEN_MINUTE_TICK_MS,
    DEFAULT_WORLD_ID, FARMER_TYPE, FarmerId, GAME_LOCATION_TYPE, InteriorInstanceSpec,
    LocationDefinition, LocationId, MAX_PERSISTED_NET_FIELD_DEPTH, MAX_PERSISTED_OPAQUE_BYTES,
    MAX_PERSISTED_STRING_BYTES, MAX_WORLD_NAME_BYTES, NET_POSITION_TYPE, PersistedNetFieldChange,
    PersistedNetFieldValue, PersistedNetFieldsDelta, PostgresConfig, PostgresStorage, SessionId,
    SqliteConfig, SqliteStorage, StorageBackend, StorageConfig, StorageDriver, StorageError,
    StorageFuture, StoredWorldSummary, SubmitOutcome, TeamWalletConfig,
    WORLD_SNAPSHOT_SCHEMA_VERSION, World, WorldClockConfig, WorldConfig, WorldDate, WorldError,
    WorldSnapshot, WorldSourceKind, world_migrations,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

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

fn build_farmer_delta_envelope(
    schema: &ProtocolSchema,
    farmer_id: FarmerId,
    pos: Option<(f32, f32, bool)>,
    facing: Option<FacingDirection>,
    health: Option<i32>,
    is_sitting: Option<bool>,
) -> Result<OutgoingMessage, Box<dyn std::error::Error>> {
    let mut delta = NetFieldsDelta::new(FARMER_TYPE);
    if let Some((x, y, paused)) = pos {
        let mut net_pos = NetFieldsDelta::new(NET_POSITION_TYPE);
        net_pos.set_field(schema, "position", NetFieldValue::Vector2 { x, y })?;
        net_pos.set_field(schema, "paused", NetFieldValue::Bool(paused))?;
        delta.set_field(schema, "position", NetFieldValue::Nested(Box::new(net_pos)))?;
    }
    if let Some(dir) = facing {
        delta.set_field(
            schema,
            "facingDirection",
            NetFieldValue::Int32(i32::from(dir.to_wire())),
        )?;
    }
    if let Some(hp) = health {
        delta.set_field(schema, "health", NetFieldValue::Int32(hp))?;
    }
    if let Some(sitting) = is_sitting {
        delta.set_field(schema, "isSitting", NetFieldValue::Bool(sitting))?;
    }
    let payload = ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(schema, &delta)?;
    Ok(OutgoingMessage::new(
        MessageType::FarmerDelta,
        farmer_id.0,
        payload,
    ))
}

fn build_location_delta_envelope(
    schema: &ProtocolSchema,
    farmer_id: FarmerId,
    location: &LocationId,
    is_structure: bool,
    opaque_payload: &[u8],
) -> Result<OutgoingMessage, Box<dyn std::error::Error>> {
    let mut delta = NetFieldsDelta::new(GAME_LOCATION_TYPE);
    delta.set_field(
        schema,
        "objects",
        NetFieldValue::Opaque(Bytes::copy_from_slice(opaque_payload)),
    )?;
    let raw = ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(schema, &delta)?;
    let packet = LocationDeltaPacket::new(location.as_str(), is_structure, raw);
    Ok(ProvisionalV16LocationDeltaCodec::new().encode_envelope(farmer_id.0, &packet)?)
}

fn build_populated_world(
    world_id: &str,
) -> Result<(World, LocationId, LocationId), Box<dyn std::error::Error>> {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let farm = loc_id("Farm")?;
    let town = loc_id("Town")?;
    let farmhouse = loc_id("FarmHouse")?;
    let config = WorldConfig::default()
        .with_world_id(world_id)?
        .with_server_name("ValleyRP")
        .with_clock(
            WorldClockConfig::default()
                .with_ten_minute_tick_ms(14_000)?
                .with_initial_date(WorldDate::new(2, Season::Fall, 17)?)
                .with_initial_time_of_day(830)?
                .with_initial_is_raining(true)
                .with_unique_id_for_this_game(987_654_321),
        )
        .with_wallet(TeamWalletConfig {
            use_separate_wallets: false,
            shared_money: 42_500,
        })
        .with_initial_locations(vec![
            LocationDefinition::outdoors(farm.clone()),
            LocationDefinition::outdoors(town.clone()),
            LocationDefinition::indoors(farmhouse.clone()),
        ]);
    let mut world = World::new(config, schema.clone())?;
    world.set_next_day_raining(true);

    // Register a custom persistent location with custom XML snapshot & clock tick.
    let plaza = loc_id("MarketSquare")?;
    let plaza_doc = NetRootDocument::new(
        XmlElement::new("GameLocation")
            .with_text_child("name", "MarketSquare")
            .with_text_child("isOutdoors", "true")
            .with_text_child("customBanner", "Ярмарка"),
    )
    .with_clock_tick(77);
    world.register_location_with_snapshot(LocationDefinition::outdoors(plaza), plaza_doc)?;

    // Create two interior instances: one owned persistent-style, one auto-cleanup.
    let (house_inst, _) = world.create_interior_instance(
        InteriorInstanceSpec::new(farmhouse.clone())
            .with_owner(FarmerId(101))
            .with_auto_cleanup_when_empty(false),
    )?;
    let (temp_inst, _) = world.create_interior_instance(
        InteriorInstanceSpec::new(farmhouse)
            .with_owner(FarmerId(202))
            .with_auto_cleanup_when_empty(true),
    )?;

    // Join player 101 (stays online at snapshot time) and player 202 (disconnects before snapshot).
    let _c1 = join_client(&mut world, SessionId(1), 101, "Алексей")?;
    let _c2 = join_client(&mut world, SessionId(2), 202, "Мария")?;
    // Leave an active lobby session to prove lobby sessions are never persisted as active.
    let _ = world.on_session_connected(SessionId(99))?;

    // Advance virtual clock partially into the next 10-minute tick (e.g. 1 full tick + 3_500 ms).
    let _ = world.tick(17_500)?;

    // Warp player 101 to their owned interior instance and mutate both location and farmer state.
    let _ = world.warp_player(SessionId(1), house_inst.clone(), 4, 7, FacingDirection::Up)?;
    let f1_delta = build_farmer_delta_envelope(
        &schema,
        FarmerId(101),
        Some((280.0, 460.0, true)),
        Some(FacingDirection::Left),
        Some(82),
        Some(true),
    )?;
    let _ = world.handle_client_envelope(SessionId(1), &f1_delta)?;
    let loc_delta = build_location_delta_envelope(
        &schema,
        FarmerId(101),
        &house_inst,
        true,
        &[0xDE, 0xAD, 0xBE, 0xEF],
    )?;
    let _ = world.handle_client_envelope(SessionId(1), &loc_delta)?;

    // Warp player 202 to Town, mutate stats, then disconnect so 202 lives in saved_profiles.
    let _ = world.warp_player(SessionId(2), town, 12, 9, FacingDirection::Right)?;
    let f2_delta = build_farmer_delta_envelope(
        &schema,
        FarmerId(202),
        Some((780.0, 590.0, false)),
        Some(FacingDirection::Down),
        Some(65),
        Some(false),
    )?;
    let _ = world.handle_client_envelope(SessionId(2), &f2_delta)?;
    let _ = world.on_session_disconnected(SessionId(2));

    // Also bump day_epoch via one full manual day transition and then pause clock manually.
    let _ = world.set_clock_paused(true);

    Ok((world, house_inst, temp_inst))
}

async fn run_storage_parity_suite(backend: &dyn StorageBackend, world_id: &str) -> TestResult {
    // 1. Idempotent migrations and health check.
    backend.migrate().await?;
    backend.migrate().await?;
    backend.health_check().await?;

    // Clean start for this world_id (important for repeatable Postgres runs).
    let _ = backend.delete_world(world_id).await?;
    assert!(backend.load_snapshot(world_id).await?.is_none());
    assert!(backend.world_summary(world_id).await?.is_none());

    // 2. Capture rich world snapshot and save atomically.
    let (original_world, house_inst, temp_inst) = build_populated_world(world_id)?;
    let snapshot = original_world.capture_snapshot()?;
    snapshot.validate()?;
    assert_eq!(snapshot.schema_version, WORLD_SNAPSHOT_SCHEMA_VERSION);
    assert_eq!(snapshot.meta.world_id, world_id);
    assert_eq!(snapshot.players.len(), 2);

    backend.save_snapshot(&snapshot).await?;
    assert_saved_summary(backend, world_id, &original_world, &snapshot).await?;

    // 3. Simulate crash/restart: load snapshot from DB and restore into a brand new World.
    let loaded = backend
        .load_snapshot(world_id)
        .await?
        .ok_or("expected saved snapshot on reload")?;
    assert_eq!(loaded, snapshot);

    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut restored = World::restore_from_snapshot(
        WorldConfig::default().with_world_id(world_id)?,
        schema,
        &loaded,
    )?;
    assert_restored_world_clock_and_wallet(&original_world, &restored);
    let new_inst = assert_restored_locations_and_allocation(
        &original_world,
        &mut restored,
        &house_inst,
        &temp_inst,
    )?;
    assert_rejoined_players(&mut restored, &house_inst)?;

    // 4. Destroy instances, re-save, verify rejected corrupt snapshot, and delete cleanly.
    verify_resave_atomicity_and_delete(backend, world_id, &mut restored, &temp_inst, &new_inst)
        .await
}

async fn assert_saved_summary(
    backend: &dyn StorageBackend,
    world_id: &str,
    original_world: &World,
    snapshot: &WorldSnapshot,
) -> TestResult {
    let worlds = backend.list_worlds().await?;
    assert!(worlds.contains(&world_id.to_owned()));
    let summary = backend
        .world_summary(world_id)
        .await?
        .ok_or("expected world summary after save")?;
    assert_eq!(summary.world_id, world_id);
    assert_eq!(summary.schema_version, WORLD_SNAPSHOT_SCHEMA_VERSION);
    assert_eq!(summary.world_name, "ValleyRP");
    assert_eq!(summary.date, original_world.clock().date());
    assert_eq!(summary.time_of_day, original_world.clock().time_of_day());
    assert_eq!(summary.location_count, snapshot.locations.len());
    assert_eq!(summary.player_count, 2);
    Ok(())
}

fn assert_restored_world_clock_and_wallet(original_world: &World, restored: &World) {
    assert_eq!(restored.online_player_count(), 0);
    assert_eq!(restored.lobby_session_count(), 0);
    assert_eq!(restored.aoi().tracked_session_count(), 0);
    assert_eq!(restored.saved_player_profile_count(), 2);

    assert_eq!(restored.now_ms(), original_world.now_ms());
    assert_eq!(restored.clock().date(), original_world.clock().date());
    assert_eq!(
        restored.clock().time_of_day(),
        original_world.clock().time_of_day()
    );
    assert_eq!(
        restored.clock().is_raining(),
        original_world.clock().is_raining()
    );
    assert_eq!(
        restored.clock().is_manually_paused(),
        original_world.clock().is_manually_paused()
    );
    assert_eq!(
        restored.clock().accumulated_ms(),
        original_world.clock().accumulated_ms()
    );
    assert_eq!(
        restored.clock().config().ten_minute_tick_ms,
        original_world.clock().config().ten_minute_tick_ms
    );
    assert_eq!(
        restored.clock().unique_id_for_this_game(),
        original_world.clock().unique_id_for_this_game()
    );
    assert!(restored.next_day_is_raining());
    assert_eq!(restored.config().wallet, original_world.config().wallet);
}

fn assert_restored_locations_and_allocation(
    original_world: &World,
    restored: &mut World,
    house_inst: &LocationId,
    temp_inst: &LocationId,
) -> Result<LocationId, Box<dyn std::error::Error>> {
    let orig_plaza = original_world
        .location_state(&loc_id("MarketSquare")?)
        .ok_or("missing original MarketSquare")?;
    let rest_plaza = restored
        .location_state(&loc_id("MarketSquare")?)
        .ok_or("missing restored MarketSquare")?;
    assert_eq!(rest_plaza.generation(), orig_plaza.generation());
    assert_eq!(rest_plaza.root_snapshot(), orig_plaza.root_snapshot());

    let orig_house = original_world
        .location_state(house_inst)
        .ok_or("missing original house instance")?;
    let rest_house = restored
        .location_state(house_inst)
        .ok_or("missing restored house instance")?;
    assert_eq!(rest_house.kind(), orig_house.kind());
    assert_eq!(rest_house.generation(), orig_house.generation());
    assert_eq!(rest_house.revision(), orig_house.revision());
    assert_eq!(rest_house.owner(), Some(FarmerId(101)));
    assert!(!rest_house.auto_cleanup_when_empty());
    assert_eq!(rest_house.field_values(), orig_house.field_values());

    // Unreferenced empty auto_cleanup_when_empty instances are pruned on restore (M6),
    // while their generation remains reserved so new instances never reuse a lower generation.
    let orig_temp_gen = original_world
        .location_state(temp_inst)
        .ok_or("missing original temp instance")?
        .generation();
    assert!(restored.location_state(temp_inst).is_none());

    let (new_inst, _) =
        restored.create_interior_instance(InteriorInstanceSpec::new(loc_id("FarmHouse")?))?;
    assert_ne!(&new_inst, house_inst);
    assert_ne!(&new_inst, temp_inst);
    let new_inst_state = restored
        .location_state(&new_inst)
        .ok_or("missing new interior instance")?;
    assert!(new_inst_state.generation() > orig_temp_gen);
    Ok(new_inst)
}

fn assert_rejoined_players(restored: &mut World, house_inst: &LocationId) -> TestResult {
    let _rejoined_1 = join_client(restored, SessionId(500), 101, "DifferentNameIgnored")?;
    let p1 = restored
        .player_by_farmer(FarmerId(101))
        .ok_or("player 101 should be online after rejoin")?;
    assert_eq!(p1.name, "Алексей");
    assert_eq!(&p1.location, house_inst);
    assert_eq!(p1.position_x, 280.0);
    assert_eq!(p1.position_y, 460.0);
    assert!(p1.position_paused);
    assert_eq!(p1.facing, FacingDirection::Left);
    assert_eq!(p1.health, 82);
    assert!(p1.is_sitting);
    assert_eq!(p1.revision, 1);
    assert!(!p1.field_values().is_empty());
    assert_eq!(
        restored.aoi().session_location(SessionId(500)),
        Some(house_inst)
    );

    let _rejoined_2 = join_client(restored, SessionId(501), 202, "Мария")?;
    let p2 = restored
        .player_by_farmer(FarmerId(202))
        .ok_or("player 202 should be online after rejoin")?;
    assert_eq!(p2.location, loc_id("Town")?);
    assert_eq!(p2.position_x, 780.0);
    assert_eq!(p2.position_y, 590.0);
    assert_eq!(p2.health, 65);
    assert_eq!(p2.revision, 1);
    Ok(())
}

async fn verify_resave_atomicity_and_delete(
    backend: &dyn StorageBackend,
    world_id: &str,
    restored: &mut World,
    temp_inst: &LocationId,
    new_inst: &LocationId,
) -> TestResult {
    let _ = restored.destroy_interior_instance(new_inst)?;
    let updated_snapshot = restored.capture_snapshot()?;
    backend.save_snapshot(&updated_snapshot).await?;
    let reloaded_2 = backend
        .load_snapshot(world_id)
        .await?
        .ok_or("expected second snapshot")?;
    assert!(
        reloaded_2
            .locations
            .iter()
            .all(|l| &l.definition.id != temp_inst && &l.definition.id != new_inst)
    );

    let mut bad_snapshot = updated_snapshot.clone();
    bad_snapshot.schema_version = 999;
    let err = backend.save_snapshot(&bad_snapshot).await;
    assert!(err.is_err());
    let still_intact = backend
        .load_snapshot(world_id)
        .await?
        .ok_or("committed snapshot must survive rejected save")?;
    assert_eq!(still_intact, updated_snapshot);

    // H2-R: atomic replace_world_snapshot rejects invalid snapshot without deleting existing world,
    // and replaces valid snapshot cleanly in one transaction.
    assert!(backend.replace_world_snapshot(&bad_snapshot).await.is_err());
    assert_eq!(
        backend.load_snapshot(world_id).await?,
        Some(updated_snapshot.clone())
    );
    backend.replace_world_snapshot(&updated_snapshot).await?;
    assert_eq!(
        backend.load_snapshot(world_id).await?,
        Some(updated_snapshot)
    );

    assert!(backend.delete_world(world_id).await?);
    assert!(!backend.delete_world(world_id).await?);
    assert!(backend.load_snapshot(world_id).await?.is_none());
    Ok(())
}

#[tokio::test]
async fn sqlite_file_storage_parity_pragmas_and_plugin_table_preservation() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("world.db");

    let storage = SqliteStorage::connect(SqliteConfig::file(&db_path)).await?;
    assert_eq!(storage.driver(), StorageDriver::Sqlite);
    storage.migrate().await?;

    // Verify SQLite WAL mode and PRAGMA foreign_keys = ON.
    let journal_mode: String = sqlx::query("PRAGMA journal_mode")
        .fetch_one(storage.pool())
        .await?
        .try_get(0)?;
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");

    let foreign_keys: i64 = sqlx::query("PRAGMA foreign_keys")
        .fetch_one(storage.pool())
        .await?
        .try_get(0)?;
    assert_eq!(foreign_keys, 1);

    // Run full shared parity suite.
    run_storage_parity_suite(&storage, DEFAULT_WORLD_ID).await?;

    // Verify M4.1 plugin_kv and entity_pdc rows survive repeated save_snapshot UPSERTs
    // and cascade-delete cleanly on delete_world.
    let (world, _, _) = build_populated_world("plugin_compat")?;
    let snap1 = world.capture_snapshot()?;
    storage.save_snapshot(&snap1).await?;

    sqlx::query(
        "INSERT INTO plugin_kv (world_id, plugin_id, storage_key, value_json, updated_seq) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind("plugin_compat")
    .bind("example.economy")
    .bind("tax_rate")
    .bind("{\"percent\":5}")
    .bind(1_i64)
    .execute(storage.pool())
    .await?;

    sqlx::query(
        "INSERT INTO entity_pdc (world_id, target_kind, target_id, namespace, data_key, value_json) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind("plugin_compat")
    .bind("player")
    .bind("101")
    .bind("example.rp")
    .bind("title")
    .bind("\"Mayor\"")
    .execute(storage.pool())
    .await?;

    // Re-saving world snapshot MUST NOT cascade-delete plugin_kv / entity_pdc!
    let mut snap2 = snap1.clone();
    snap2.meta.snapshot_seq += 1;
    storage.save_snapshot(&snap2).await?;

    let kv_count: i64 = sqlx::query("SELECT COUNT(*) FROM plugin_kv WHERE world_id = ?")
        .bind("plugin_compat")
        .fetch_one(storage.pool())
        .await?
        .try_get(0)?;
    let pdc_count: i64 = sqlx::query("SELECT COUNT(*) FROM entity_pdc WHERE world_id = ?")
        .bind("plugin_compat")
        .fetch_one(storage.pool())
        .await?
        .try_get(0)?;
    assert_eq!(kv_count, 1);
    assert_eq!(pdc_count, 1);

    // Explicitly deleting the world cascades to plugin_kv & entity_pdc via ON DELETE CASCADE.
    assert!(storage.delete_world("plugin_compat").await?);
    let kv_after: i64 = sqlx::query("SELECT COUNT(*) FROM plugin_kv WHERE world_id = ?")
        .bind("plugin_compat")
        .fetch_one(storage.pool())
        .await?
        .try_get(0)?;
    let pdc_after: i64 = sqlx::query("SELECT COUNT(*) FROM entity_pdc WHERE world_id = ?")
        .bind("plugin_compat")
        .fetch_one(storage.pool())
        .await?
        .try_get(0)?;
    assert_eq!(kv_after, 0);
    assert_eq!(pdc_after, 0);

    // Verify full reopen from disk (true process restart simulation).
    let (reopen_world, _, _) = build_populated_world("disk_restart")?;
    let reopen_snap = reopen_world.capture_snapshot()?;
    storage.save_snapshot(&reopen_snap).await?;
    storage.close().await?;

    let reopened = SqliteStorage::connect_file(&db_path).await?;
    let from_disk = reopened
        .load_snapshot("disk_restart")
        .await?
        .ok_or("expected snapshot persisted on disk after reopening SQLite file")?;
    assert_eq!(from_disk, reopen_snap);
    reopened.close().await?;

    Ok(())
}

#[tokio::test]
async fn sqlite_transaction_rolls_back_atomically_on_mid_write_sql_failure() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("atomic.db");
    let storage = SqliteStorage::connect_file(&db_path).await?;
    storage.migrate().await?;

    let (world, _, _) = build_populated_world("atomic_world")?;
    let initial = world.capture_snapshot()?;
    storage.save_snapshot(&initial).await?;

    // Install a temporary SQLite trigger that aborts INSERT into `world_players`
    // AFTER `worlds` and `world_locations` have already been modified inside the transaction.
    sqlx::query(
        "CREATE TRIGGER fail_player_insert \
         BEFORE INSERT ON world_players \
         WHEN NEW.world_id = 'atomic_world' \
         BEGIN \
             SELECT RAISE(ABORT, 'simulated mid-transaction crash'); \
         END;",
    )
    .execute(storage.pool())
    .await?;

    let mut mutated = initial.clone();
    mutated.meta.world_name = "CorruptedHalfWrite".to_owned();
    mutated.clock.time_of_day = 2500;
    mutated.wallet.shared_money = 999_999;

    let save_err = storage.save_snapshot(&mutated).await;
    assert!(
        save_err.is_err(),
        "mid-transaction trigger must fail save_snapshot"
    );

    // Drop trigger and confirm the DB STILL holds the exact pre-failure snapshot (no half-write!).
    sqlx::query("DROP TRIGGER fail_player_insert")
        .execute(storage.pool())
        .await?;

    let after_rollback = storage
        .load_snapshot("atomic_world")
        .await?
        .ok_or("original snapshot must remain completely intact after rollback")?;
    assert_eq!(after_rollback, initial);
    assert_eq!(after_rollback.meta.world_name, "ValleyRP");
    assert_eq!(after_rollback.wallet.shared_money, 42_500);

    storage.close().await?;
    Ok(())
}

#[tokio::test]
async fn postgres_storage_parity_suite_when_env_configured() -> TestResult {
    let Ok(url) = std::env::var("VALLEYD_TEST_POSTGRES_URL") else {
        // Env-gated for offline CI environments without a live PostgreSQL daemon.
        return Ok(());
    };
    if url.trim().is_empty() {
        return Ok(());
    }

    let cfg = PostgresConfig::new(url);
    // Security invariant: Debug output MUST redact database credentials.
    let debug_str = format!("{cfg:?}");
    assert!(debug_str.contains("<redacted>"));

    let storage = PostgresStorage::connect(cfg).await?;
    assert_eq!(storage.driver(), StorageDriver::Postgres);
    run_storage_parity_suite(&storage, "valleyd_pg_parity_test").await?;
    storage.close().await?;
    Ok(())
}

#[test]
fn postgres_config_debug_redacts_url_and_validates_bounds() -> TestResult {
    let cfg = PostgresConfig::new("postgres://admin:super_secret_password@localhost:5432/valleyd");
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("super_secret_password"));
    assert!(dbg.contains("<redacted>"));

    let wrapped = StorageConfig::Postgres(cfg);
    let wrapped_dbg = format!("{wrapped:?}");
    assert!(!wrapped_dbg.contains("super_secret_password"));

    assert!(PostgresConfig::new("   ").validate().is_err());
    assert!(
        PostgresConfig::new("postgres://localhost/db")
            .with_max_connections(0)
            .is_err()
    );
    Ok(())
}

#[test]
fn rejoin_falls_back_to_spawn_location_when_saved_interior_was_destroyed() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let farm = loc_id("Farm")?;
    let farmhouse = loc_id("FarmHouse")?;
    let config = WorldConfig::default().with_initial_locations(vec![
        LocationDefinition::outdoors(farm.clone()),
        LocationDefinition::indoors(farmhouse.clone()),
    ]);
    let mut world = World::new(config.clone(), schema.clone())?;

    let (ephemeral_inst, _) = world.create_interior_instance(
        InteriorInstanceSpec::new(farmhouse)
            .with_owner(FarmerId(303))
            .with_auto_cleanup_when_empty(true),
    )?;

    let _c = join_client(&mut world, SessionId(1), 303, "Путешественник")?;
    let _ = world.warp_player(
        SessionId(1),
        ephemeral_inst.clone(),
        5,
        5,
        FacingDirection::Up,
    )?;
    let delta =
        build_farmer_delta_envelope(&schema, FarmerId(303), None, None, Some(77), Some(true))?;
    let _ = world.handle_client_envelope(SessionId(1), &delta)?;

    // Snapshot while player 303 is inside ephemeral_inst, then remove ephemeral_inst from snapshot
    // (or player disconnects triggering auto-cleanup).
    let _ = world.on_session_disconnected(SessionId(1));
    assert!(world.location_state(&ephemeral_inst).is_none());

    let snapshot = world.capture_snapshot()?;
    let mut restored = World::restore_from_snapshot(config, schema, &snapshot)?;

    let _rejoined = join_client(&mut restored, SessionId(2), 303, "Ignored")?;
    let p = restored
        .player_by_farmer(FarmerId(303))
        .ok_or("player 303 should rejoin")?;
    assert_eq!(p.location, farm);
    assert_eq!(p.tile_x, 0);
    assert_eq!(p.tile_y, 0);
    assert_eq!(p.position_x, 0.0);
    assert_eq!(p.position_y, 0.0);
    assert_eq!(p.name, "Путешественник");
    assert_eq!(p.health, 77);
    assert!(p.is_sitting);
    Ok(())
}

#[test]
fn snapshot_validation_rejects_corrupted_versions_nan_xml_and_host_collisions() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let (world, _, _) = build_populated_world("validation_world")?;
    let base = world.capture_snapshot()?;

    // 1. JSON roundtrip matches identically.
    let json = base.to_json_string()?;
    let from_json = WorldSnapshot::from_json_str(&json)?;
    assert_eq!(from_json, base);

    // 2. Unsupported schema_version.
    let mut bad_ver = base.clone();
    bad_ver.schema_version = 2;
    assert!(bad_ver.validate().is_err());

    // 3. Non-finite coordinate.
    let mut bad_nan = base.clone();
    bad_nan.players[0].position_x = f32::NAN;
    assert!(bad_nan.validate().is_err());

    // 4. Malformed / DOCTYPE XML in location snapshot.
    let mut bad_xml = base.clone();
    bad_xml.locations[0].root_xml =
        "<!DOCTYPE x><GameLocation><name>Farm</name></GameLocation>".to_owned();
    assert!(bad_xml.validate().is_err());

    // 5. Missing spawn_location.
    let mut bad_spawn = base.clone();
    bad_spawn.meta.spawn_location = loc_id("NonExistentMap")?;
    assert!(bad_spawn.validate().is_err());

    // 6. Host FarmerId collision rejected on World::restore_from_snapshot.
    let mut bad_host_farmer = base.clone();
    bad_host_farmer.players[0].farmer_id = world.host().farmer_id();
    assert!(
        World::restore_from_snapshot(WorldConfig::default(), schema.clone(), &bad_host_farmer)
            .is_err()
    );

    // 7. WorldSourceKind roundtrip.
    for kind in [
        WorldSourceKind::Runtime,
        WorldSourceKind::Init,
        WorldSourceKind::Import,
    ] {
        assert_eq!(WorldSourceKind::from_str_label(kind.as_str()), Some(kind));
    }

    // 8. PersistedNetFieldValue handles Opaque bytes and rejects invalid hex / NaN.
    let mut fields = BTreeMap::new();
    fields.insert(0, PersistedNetFieldValue::Float32(f32::INFINITY));
    let mut bad_field = base.clone();
    bad_field.players[0].field_values = fields;
    assert!(bad_field.validate().is_err());

    // 9. apply_snapshot is atomic: invalid snapshot leaves existing World untouched.
    let mut live_world = World::new(WorldConfig::default(), schema)?;
    let _ = live_world.set_time_of_day(1200)?;
    assert!(live_world.apply_snapshot(&bad_ver).is_err());
    assert_eq!(live_world.clock().time_of_day(), 1200);

    Ok(())
}

#[test]
fn deterministic_autosave_scheduler_handles_interval_clean_skip_day_change_and_shutdown()
-> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = World::new(WorldConfig::default(), schema)?;

    let cfg = AutosaveConfig::default()
        .with_interval_ms(10_000)?
        .with_save_on_day_change(true)
        .with_save_on_shutdown(true)
        .with_skip_when_clean(true);
    let mut scheduler = AutosaveScheduler::new(cfg, world.now_ms())?;
    assert_eq!(scheduler.next_deadline_ms(), Some(10_000));

    // World idle & clean -> interval elapses without triggering redundant save.
    let _ = world.tick(10_000)?;
    assert_eq!(scheduler.poll_world(world.now_ms(), &world), None);
    assert_eq!(scheduler.next_deadline_ms(), Some(20_000));

    // Player joins -> world becomes dirty -> next interval triggers PeriodicInterval.
    let _c = join_client(&mut world, SessionId(1), 501, "Alice")?;
    let tick1 = world.tick(DEFAULT_TEN_MINUTE_TICK_MS)?;
    scheduler.observe_step_output(&tick1);
    assert!(scheduler.is_dirty());
    assert_eq!(scheduler.poll_world(world.now_ms(), &world), None);

    let tick2 = world.tick(3_000)?;
    scheduler.observe_step_output(&tick2);
    assert_eq!(
        scheduler.poll_world(world.now_ms(), &world),
        Some(AutosaveTrigger::PeriodicInterval)
    );
    assert!(!scheduler.is_dirty());

    // Day change immediately triggers DayChanged without waiting for the next interval.
    let day_out = world.start_new_day(false)?;
    scheduler.observe_step_output(&day_out);
    assert!(scheduler.has_pending_day_change());
    assert_eq!(scheduler.next_deadline_ms(), Some(world.now_ms()));
    assert_eq!(
        scheduler.poll_world(world.now_ms(), &world),
        Some(AutosaveTrigger::DayChanged)
    );

    // Manual and graceful shutdown triggers.
    assert_eq!(
        scheduler.request_manual(world.now_ms()),
        AutosaveTrigger::Manual
    );
    assert_eq!(
        scheduler.request_shutdown(world.now_ms()),
        Some(AutosaveTrigger::Shutdown)
    );

    Ok(())
}

/// Controllable mock `StorageBackend` for deterministic coalescing & fault-isolation tests.
struct ControlledStorage {
    inner: Arc<SqliteStorage>,
    gate_enabled: AtomicBool,
    save_started: Notify,
    release_gate: Notify,
    fail_next_saves: AtomicUsize,
    saved_seqs: Mutex<Vec<u64>>,
}

impl ControlledStorage {
    fn new(inner: Arc<SqliteStorage>) -> Self {
        Self {
            inner,
            gate_enabled: AtomicBool::new(false),
            save_started: Notify::new(),
            release_gate: Notify::new(),
            fail_next_saves: AtomicUsize::new(0),
            saved_seqs: Mutex::new(Vec::new()),
        }
    }

    fn set_gate(&self, blocked: bool) {
        self.gate_enabled.store(blocked, Ordering::SeqCst);
    }

    fn set_fail_next_saves(&self, count: usize) {
        self.fail_next_saves.store(count, Ordering::SeqCst);
    }
}

impl StorageBackend for ControlledStorage {
    fn driver(&self) -> StorageDriver {
        StorageDriver::Custom
    }

    fn migrate(&self) -> StorageFuture<'_, Result<(), StorageError>> {
        self.inner.migrate()
    }

    fn save_snapshot<'a>(
        &'a self,
        snapshot: &'a WorldSnapshot,
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            if self.gate_enabled.load(Ordering::SeqCst) {
                self.save_started.notify_one();
                self.release_gate.notified().await;
            }
            if self
                .fail_next_saves
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(StorageError::Query(
                    "injected transient DB error".to_owned(),
                ));
            }
            self.inner.save_snapshot(snapshot).await?;
            self.saved_seqs
                .lock()
                .await
                .push(snapshot.meta.snapshot_seq);
            Ok(())
        })
    }

    fn load_snapshot<'a>(
        &'a self,
        world_id: &'a str,
    ) -> StorageFuture<'a, Result<Option<WorldSnapshot>, StorageError>> {
        self.inner.load_snapshot(world_id)
    }

    fn world_summary<'a>(
        &'a self,
        world_id: &'a str,
    ) -> StorageFuture<'a, Result<Option<StoredWorldSummary>, StorageError>> {
        self.inner.world_summary(world_id)
    }

    fn list_worlds(&self) -> StorageFuture<'_, Result<Vec<String>, StorageError>> {
        self.inner.list_worlds()
    }

    fn delete_world<'a>(
        &'a self,
        world_id: &'a str,
    ) -> StorageFuture<'a, Result<bool, StorageError>> {
        self.inner.delete_world(world_id)
    }

    fn health_check(&self) -> StorageFuture<'_, Result<(), StorageError>> {
        self.inner.health_check()
    }

    fn close(&self) -> StorageFuture<'_, Result<(), StorageError>> {
        self.inner.close()
    }
}

#[tokio::test]
async fn autosave_worker_coalesces_under_load_isolates_db_errors_and_shuts_down_cleanly()
-> TestResult {
    let tmp = TempDir::new()?;
    let sqlite = Arc::new(SqliteStorage::connect_file(tmp.path().join("autosave.db")).await?);
    sqlite.migrate().await?;
    let controlled = Arc::new(ControlledStorage::new(Arc::clone(&sqlite)));
    let backend: Arc<dyn StorageBackend> = controlled.clone();

    let worker = AutosaveWorker::spawn(backend);
    let (world, _, _) = build_populated_world("autosave_world")?;
    let base_snap = world.capture_snapshot()?;

    // 1. Block first save in flight, submit 4 more snapshots non-blockingly -> middle 3 coalesce!
    controlled.set_gate(true);
    let mut s1 = base_snap.clone();
    s1.meta.snapshot_seq = 1;
    let out1 = worker.submit(s1, AutosaveTrigger::PeriodicInterval);
    assert_eq!(out1, SubmitOutcome::Queued { generation: 1 });

    // Wait until worker actually starts saving generation 1.
    controlled.save_started.notified().await;

    let mut s2 = base_snap.clone();
    s2.meta.snapshot_seq = 2;
    let out2 = worker.submit(s2, AutosaveTrigger::PeriodicInterval);
    assert_eq!(out2, SubmitOutcome::Queued { generation: 2 });

    let mut s3 = base_snap.clone();
    s3.meta.snapshot_seq = 3;
    let out3 = worker.submit(s3, AutosaveTrigger::PeriodicInterval);
    assert_eq!(
        out3,
        SubmitOutcome::Coalesced {
            generation: 3,
            replaced_generation: 2,
        }
    );

    let mut s4 = base_snap.clone();
    s4.meta.snapshot_seq = 4;
    let out4 = worker.submit(s4, AutosaveTrigger::DayChanged);
    assert_eq!(
        out4,
        SubmitOutcome::Coalesced {
            generation: 4,
            replaced_generation: 3,
        }
    );

    // Unblock worker and flush -> only seq 1 and latest seq 4 are written!
    controlled.set_gate(false);
    controlled.release_gate.notify_one();
    let metrics_after_coalesce = worker.flush().await?;
    assert_eq!(metrics_after_coalesce.submissions_total, 4);
    assert_eq!(metrics_after_coalesce.coalesced_snapshots, 2);
    assert_eq!(metrics_after_coalesce.saves_succeeded, 2);
    assert_eq!(metrics_after_coalesce.saves_failed, 0);
    assert_eq!(metrics_after_coalesce.last_saved_snapshot_seq, Some(4));
    assert_eq!(
        metrics_after_coalesce.last_saved_trigger,
        Some(AutosaveTrigger::DayChanged)
    );
    assert_eq!(*controlled.saved_seqs.lock().await, vec![1, 4]);

    // 2. Inject a transient DB error -> isolated inside worker without crashing or dropping state.
    controlled.set_fail_next_saves(1);
    let mut s5 = base_snap.clone();
    s5.meta.snapshot_seq = 5;
    let _ = worker.submit(s5, AutosaveTrigger::PeriodicInterval);
    let err_flush = worker.flush().await;
    assert!(err_flush.is_err());
    // A second flush with no new submissions must NOT stay permanently stuck on the old error.
    let second_flush = worker.flush().await?;
    assert_eq!(second_flush.saves_failed, 1);
    let metrics_after_err = worker.metrics();
    assert_eq!(metrics_after_err.saves_failed, 1);
    assert_eq!(metrics_after_err.consecutive_failures, 1);
    assert!(metrics_after_err.last_error.is_some());

    // 3. Subsequent save after DB recovery succeeds and clears consecutive_failures.
    let mut s6 = base_snap.clone();
    s6.meta.snapshot_seq = 6;
    let _ = worker.submit(s6, AutosaveTrigger::Manual);
    let metrics_recovered = worker.flush().await?;
    assert_eq!(metrics_recovered.saves_succeeded, 3);
    assert_eq!(metrics_recovered.saves_failed, 1);
    assert_eq!(metrics_recovered.consecutive_failures, 0);
    assert!(metrics_recovered.last_error.is_none());
    assert_eq!(metrics_recovered.last_saved_snapshot_seq, Some(6));

    // 4. Graceful shutdown with final snapshot persists seq 7 and terminates worker cleanly.
    let mut s7 = base_snap;
    s7.meta.snapshot_seq = 7;
    s7.clock.time_of_day = 2130;
    let final_metrics = worker.shutdown(Some(s7.clone())).await?;
    assert_eq!(final_metrics.saves_succeeded, 4);
    assert_eq!(final_metrics.last_saved_snapshot_seq, Some(7));
    assert_eq!(
        final_metrics.last_saved_trigger,
        Some(AutosaveTrigger::Shutdown)
    );

    let on_disk = sqlite
        .load_snapshot("autosave_world")
        .await?
        .ok_or("final shutdown snapshot must be on disk")?;
    assert_eq!(on_disk, s7);
    sqlite.close().await?;

    Ok(())
}

#[tokio::test]
async fn storage_config_connect_opens_sqlite_in_memory_and_file() -> TestResult {
    let mem_cfg = StorageConfig::Sqlite(SqliteConfig::in_memory());
    let backend = mem_cfg.connect().await?;
    backend.migrate().await?;
    backend.health_check().await?;
    backend.close().await?;

    let tmp = TempDir::new()?;
    let file_cfg = StorageConfig::Sqlite(SqliteConfig::file(tmp.path().join("cfg.db")));
    let file_backend = file_cfg.connect().await?;
    file_backend.migrate().await?;
    file_backend.health_check().await?;
    file_backend.close().await?;
    Ok(())
}

#[tokio::test]
async fn end_to_end_intraday_autosave_preserves_day_epoch_and_avoids_saved_slot_collisions()
-> TestResult {
    let tmp = TempDir::new()?;
    let storage: Arc<dyn StorageBackend> =
        Arc::new(SqliteStorage::connect_file(tmp.path().join("e2e.db")).await?);
    storage.migrate().await?;

    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = World::new(
        WorldConfig::default().with_world_id("e2e_world")?,
        schema.clone(),
    )?;
    let mut scheduler = AutosaveScheduler::for_world(
        AutosaveConfig::default()
            .with_interval_ms(14_000)?
            .with_save_on_day_change(true),
        &world,
    )?;
    let worker = AutosaveWorker::spawn(Arc::clone(&storage));

    // Player joins with FarmerId(1) (matches default initial_farmer_id_seed = 1).
    let mut c1 = join_client(&mut world, SessionId(1), 1, "Основатель")?;
    let tick1 = world.tick(DEFAULT_TEN_MINUTE_TICK_MS)?;
    scheduler.observe_step_output(&tick1);
    assert_eq!(scheduler.poll_world(world.now_ms(), &world), None);

    let tick2 = world.tick(DEFAULT_TEN_MINUTE_TICK_MS)?;
    scheduler.observe_step_output(&tick2);
    let trig = scheduler
        .poll_world(world.now_ms(), &world)
        .ok_or("expected periodic autosave trigger")?;
    assert_eq!(trig, AutosaveTrigger::PeriodicInterval);
    let _ = worker.submit_from_world(&world, trig)?;

    // Run a coordinated day transition to increment day_epoch -> 1.
    let begin_out = world.begin_day_transition(Some(true))?;
    for env in begin_out.envelopes_for(SessionId(1)) {
        let _ = c1.handle_server_envelope(env)?;
    }
    let ack = c1.build_new_day_ack(world.day_sync().current_epoch())?;
    let ack_out = world.handle_client_envelope(SessionId(1), &ack)?;
    scheduler.observe_step_output(&ack_out);
    assert!(!world.day_sync().is_transitioning());
    assert_eq!(world.day_sync().current_epoch(), 1);
    let day_trig = scheduler
        .poll_world(world.now_ms(), &world)
        .ok_or("expected day-change autosave trigger")?;
    assert_eq!(day_trig, AutosaveTrigger::DayChanged);
    let _ = worker.submit_from_world(&world, day_trig)?;
    let _ = worker.shutdown(None).await?;

    // Restart from SQLite: day_epoch is preserved and newly allocated virtual slots skip FarmerId(1).
    let loaded = storage
        .load_snapshot("e2e_world")
        .await?
        .ok_or("missing e2e_world snapshot")?;
    let mut restarted = World::restore_from_snapshot(
        WorldConfig::default().with_world_id("e2e_world")?,
        schema,
        &loaded,
    )?;
    assert_eq!(restarted.day_sync().current_epoch(), 1);
    assert_eq!(restarted.clock().date().day_of_month, 2);
    assert!(restarted.clock().is_raining());
    assert!(restarted.saved_player_profile(FarmerId(1)).is_some());

    // Connecting a new lobby session must NOT allocate FarmerId(1) (already owned by saved profile).
    let conn = restarted.on_session_connected(SessionId(10))?;
    let reserved = conn.events.iter().find_map(|ev| match ev {
        valleyd_world::WorldEvent::SessionEnteredLobby { reserved_slots, .. } => {
            Some(reserved_slots.clone())
        }
        _ => None,
    });
    let reserved = reserved.ok_or("expected SessionEnteredLobby event")?;
    assert!(!reserved.contains(&FarmerId(1)));

    storage.close().await?;
    Ok(())
}

#[test]
fn persisted_net_field_variants_and_config_edge_cases() -> TestResult {
    // Roundtrip all PersistedNetFieldValue variants including Nested + Opaque.
    let mut nested = NetFieldsDelta::new(NET_POSITION_TYPE);
    nested.changes.push(sdv_protocol::netcode::NetFieldChange {
        index: 0,
        name: "position".to_owned(),
        value: NetFieldValue::Vector2 { x: 12.5, y: -3.25 },
    });
    let samples = vec![
        NetFieldValue::Bool(true),
        NetFieldValue::Byte(0xAB),
        NetFieldValue::Int32(-42),
        NetFieldValue::Int64(9_000_000_000),
        NetFieldValue::Float32(3.5),
        NetFieldValue::Float64(-123.456),
        NetFieldValue::String("Привет".to_owned()),
        NetFieldValue::Vector2 { x: 64.0, y: 128.0 },
        NetFieldValue::Point { x: -4, y: 9 },
        NetFieldValue::Color(0xAABB_CCDD),
        NetFieldValue::Nested(Box::new(nested)),
        NetFieldValue::Opaque(Bytes::from_static(&[0x00, 0x0F, 0xA5, 0xFF])),
    ];
    for sample in samples {
        let persisted = PersistedNetFieldValue::from_net_field_value(&sample)?;
        let json = serde_json::to_string(&persisted)?;
        let decoded: PersistedNetFieldValue = serde_json::from_str(&json)?;
        let restored = decoded.to_net_field_value()?;
        assert_eq!(restored, sample);
    }

    // Invalid hex strings in Opaque fail cleanly.
    assert!(
        PersistedNetFieldValue::Opaque("abc".to_owned())
            .validate()
            .is_err()
    );
    assert!(
        PersistedNetFieldValue::Opaque("zz".to_owned())
            .validate()
            .is_err()
    );
    assert!(
        PersistedNetFieldValue::from_net_field_value(&NetFieldValue::Float64(f64::NAN)).is_err()
    );

    // AutosaveConfig & SqliteConfig edge validations.
    assert!(AutosaveConfig::default().with_interval_ms(500).is_err());
    let disabled_cfg = AutosaveConfig::default()
        .with_enabled(false)
        .with_save_on_shutdown(false);
    let mut disabled_sched = AutosaveScheduler::new(disabled_cfg, 0)?;
    disabled_sched.mark_dirty();
    assert_eq!(disabled_sched.next_deadline_ms(), None);
    assert_eq!(disabled_sched.poll(1_000_000), None);
    assert_eq!(disabled_sched.request_shutdown(1_000_000), None);

    assert!(SqliteConfig::in_memory().with_max_connections(2).is_err());
    assert!(SqliteConfig::file("").validate().is_err());
    assert!(SqliteConfig::in_memory().with_busy_timeout_ms(10).is_err());
    Ok(())
}

#[tokio::test]
async fn dropping_autosave_worker_without_shutdown_exits_and_releases_backend() -> TestResult {
    let sqlite = Arc::new(SqliteStorage::connect_in_memory().await?);
    sqlite.migrate().await?;
    let backend: Arc<dyn StorageBackend> = sqlite.clone();
    let initial_refs = Arc::strong_count(&sqlite);

    {
        let worker = AutosaveWorker::spawn(Arc::clone(&backend));
        assert!(Arc::strong_count(&sqlite) >= initial_refs);
        drop(worker);
    }
    drop(backend);

    let mut released = false;
    for _ in 0..200 {
        if Arc::strong_count(&sqlite) == 1 {
            released = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        released,
        "dropped AutosaveWorker must terminate background task and release StorageBackend"
    );
    sqlite.close().await?;
    Ok(())
}

#[tokio::test]
async fn sqlite_load_snapshot_rejects_corrupted_database_rows() -> TestResult {
    let storage = SqliteStorage::connect_in_memory().await?;
    storage.migrate().await?;

    let (world, _, _) = build_populated_world("corrupt_test")?;
    let snap = world.capture_snapshot()?;
    storage.save_snapshot(&snap).await?;

    // 1. Negative u64 column (`sim_now_ms = -5`).
    sqlx::query("UPDATE worlds SET sim_now_ms = -5 WHERE world_id = 'corrupt_test'")
        .execute(storage.pool())
        .await?;
    assert!(matches!(
        storage.load_snapshot("corrupt_test").await,
        Err(StorageError::Integrity(_))
    ));
    storage.save_snapshot(&snap).await?;

    // 2. Unknown season string.
    sqlx::query("UPDATE worlds SET season = 'monsoon' WHERE world_id = 'corrupt_test'")
        .execute(storage.pool())
        .await?;
    assert!(matches!(
        storage.load_snapshot("corrupt_test").await,
        Err(StorageError::Integrity(_))
    ));
    storage.save_snapshot(&snap).await?;

    // 3. Unknown source_kind string.
    sqlx::query("UPDATE worlds SET source_kind = 'alien' WHERE world_id = 'corrupt_test'")
        .execute(storage.pool())
        .await?;
    assert!(matches!(
        storage.load_snapshot("corrupt_test").await,
        Err(StorageError::Integrity(_))
    ));
    storage.save_snapshot(&snap).await?;

    // 4. Unknown location_kind string.
    sqlx::query(
        "UPDATE world_locations SET location_kind = 'portal' \
         WHERE world_id = 'corrupt_test' AND location_id = 'Farm'",
    )
    .execute(storage.pool())
    .await?;
    assert!(matches!(
        storage.load_snapshot("corrupt_test").await,
        Err(StorageError::Integrity(_))
    ));
    storage.save_snapshot(&snap).await?;

    // 5. Out-of-range f32 position stored in DOUBLE PRECISION.
    sqlx::query("UPDATE world_players SET position_x = 1e300 WHERE world_id = 'corrupt_test'")
        .execute(storage.pool())
        .await?;
    assert!(matches!(
        storage.load_snapshot("corrupt_test").await,
        Err(StorageError::Integrity(_))
    ));
    storage.save_snapshot(&snap).await?;

    // 6. Malformed JSON in field_values_json.
    sqlx::query(
        "UPDATE world_players SET field_values_json = '{not-json' WHERE world_id = 'corrupt_test'",
    )
    .execute(storage.pool())
    .await?;
    assert!(matches!(
        storage.load_snapshot("corrupt_test").await,
        Err(StorageError::Serialization(_))
    ));

    storage.close().await?;
    Ok(())
}

#[test]
fn snapshot_dos_limits_world_name_host_service_collision_and_scheduler_retry() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let (world, _, _) = build_populated_world("dos_world")?;
    let base = world.capture_snapshot()?;

    // 1. world_name validation (empty, control chars, > MAX_WORLD_NAME_BYTES).
    let mut bad_name = base.clone();
    bad_name.meta.world_name = "   ".to_owned();
    assert!(bad_name.validate().is_err());
    bad_name.meta.world_name = "bad\nname".to_owned();
    assert!(bad_name.validate().is_err());
    bad_name.meta.world_name = "x".repeat(MAX_WORLD_NAME_BYTES + 1);
    assert!(bad_name.validate().is_err());

    // 2. PersistedNetFieldValue DoS limits: depth > 16, String > 64 KiB, Opaque > 1 MiB.
    let mut deep = PersistedNetFieldValue::Bool(true);
    for _ in 0..=(MAX_PERSISTED_NET_FIELD_DEPTH + 1) {
        deep = PersistedNetFieldValue::Nested(Box::new(PersistedNetFieldsDelta {
            type_name: NET_POSITION_TYPE.to_owned(),
            changes: vec![PersistedNetFieldChange {
                index: 0,
                name: "x".to_owned(),
                value: deep,
            }],
        }));
    }
    assert!(deep.validate().is_err());
    assert!(
        PersistedNetFieldValue::String("a".repeat(MAX_PERSISTED_STRING_BYTES + 1))
            .validate()
            .is_err()
    );
    assert!(
        PersistedNetFieldValue::Opaque("00".repeat(MAX_PERSISTED_OPAQUE_BYTES + 1))
            .validate()
            .is_err()
    );

    // 3. World::restore_from_snapshot rejects collision with host.service_location.
    let host_loc = world.host().service_location().clone();
    let mut bad_spawn_host = base.clone();
    bad_spawn_host.meta.spawn_location = host_loc.clone();
    bad_spawn_host.locations[0].definition.id = host_loc;
    assert!(
        World::restore_from_snapshot(WorldConfig::default(), schema.clone(), &bad_spawn_host)
            .is_err()
    );

    // 4. AutosaveScheduler::mark_save_failed retries in idle world & request_manual_for_world syncs.
    let mut live = World::new(WorldConfig::default(), schema)?;
    let _ = live.set_time_of_day(900)?;
    let mut sched =
        AutosaveScheduler::for_world(AutosaveConfig::default().with_interval_ms(5_000)?, &live)?;
    let _ = live.set_time_of_day(1000)?;
    assert_eq!(
        sched.request_manual_for_world(live.now_ms(), &live),
        AutosaveTrigger::Manual
    );
    assert_eq!(sched.poll_world(5_000, &live), None);
    sched.mark_save_failed();
    assert_eq!(
        sched.poll_world(10_000, &live),
        Some(AutosaveTrigger::PeriodicInterval)
    );
    Ok(())
}

#[derive(Debug)]
struct PanickingBackend;

impl StorageBackend for PanickingBackend {
    fn driver(&self) -> StorageDriver {
        StorageDriver::Sqlite
    }

    fn migrate(&self) -> StorageFuture<'_, Result<(), StorageError>> {
        Box::pin(async { Ok(()) })
    }

    fn health_check(&self) -> StorageFuture<'_, Result<(), StorageError>> {
        Box::pin(async { Ok(()) })
    }

    fn save_snapshot<'a>(
        &'a self,
        _snapshot: &'a WorldSnapshot,
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        Box::pin(async {
            std::panic::resume_unwind(Box::new("simulated storage backend panic"));
        })
    }

    fn load_snapshot<'a>(
        &'a self,
        _world_id: &'a str,
    ) -> StorageFuture<'a, Result<Option<WorldSnapshot>, StorageError>> {
        Box::pin(async { Ok(None) })
    }

    fn world_summary<'a>(
        &'a self,
        _world_id: &'a str,
    ) -> StorageFuture<'a, Result<Option<StoredWorldSummary>, StorageError>> {
        Box::pin(async { Ok(None) })
    }

    fn list_worlds(&self) -> StorageFuture<'_, Result<Vec<String>, StorageError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn delete_world<'a>(
        &'a self,
        _world_id: &'a str,
    ) -> StorageFuture<'a, Result<bool, StorageError>> {
        Box::pin(async { Ok(false) })
    }

    fn close(&self) -> StorageFuture<'_, Result<(), StorageError>> {
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn m2_h5_m6_l5_validation_wal_concurrency_migrations_sync_and_worker_panic() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let (mut world, _house_inst, _temp_inst) = build_populated_world("m3_audit_checks")?;

    // M6: an auto_cleanup instance occupied at crash/snapshot time (referenced by a saved player
    // profile) survives restore_from_snapshot so the player can return cleanly.
    let (ref_temp, _) = world.create_interior_instance(
        InteriorInstanceSpec::new(loc_id("FarmHouse")?)
            .with_owner(FarmerId(303))
            .with_auto_cleanup_when_empty(true),
    )?;
    let _c3 = join_client(&mut world, SessionId(3), 303, "Guest")?;
    let _ = world.warp_player(SessionId(3), ref_temp.clone(), 2, 2, FacingDirection::Down)?;

    let base = world.capture_snapshot()?;
    let restored = World::restore_from_snapshot(WorldConfig::default(), schema, &base)?;
    assert!(restored.location_state(&ref_temp).is_some());

    // M2 + H1 + M10 + L5: validation rejects unsorted/duplicate indices, health > max_health,
    // location_generation == Some(0), NUL byte in protocol_version, and SqliteConfig::file(":memory:").
    let mut bad_idx = base.clone();
    bad_idx.players[0].field_values.insert(
        0,
        PersistedNetFieldValue::Nested(Box::new(PersistedNetFieldsDelta {
            type_name: NET_POSITION_TYPE.to_owned(),
            changes: vec![
                PersistedNetFieldChange {
                    index: 2,
                    name: "b".to_owned(),
                    value: PersistedNetFieldValue::Int32(1),
                },
                PersistedNetFieldChange {
                    index: 1,
                    name: "a".to_owned(),
                    value: PersistedNetFieldValue::Int32(2),
                },
            ],
        })),
    );
    assert!(bad_idx.validate().is_err());

    let mut bad_hp = base.clone();
    bad_hp.players[0].health = bad_hp.players[0].max_health + 1;
    assert!(bad_hp.validate().is_err());

    let mut bad_gen = base.clone();
    bad_gen.players[0].location_generation = Some(0);
    assert!(bad_gen.validate().is_err());

    let mut bad_nul = base.clone();
    bad_nul.meta.protocol_version = "1.6.15\0".to_owned();
    assert!(bad_nul.validate().is_err());

    assert!(SqliteConfig::file(":memory:").validate().is_err());
    assert!(SqliteConfig::file("file:x?mode=memory").validate().is_err());

    // L5: every SQL file in crates/valleyd-world/migrations/ is registered in world_migrations().
    let mig_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    let mut sql_files = Vec::new();
    for entry in std::fs::read_dir(&mig_dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name.ends_with(".sql") {
            sql_files.push(name);
        }
    }
    sql_files.sort();
    assert_eq!(sql_files.len(), world_migrations().migrations.len());

    // H5: concurrent SQLite WAL load_snapshot + save_snapshot succeeds without SQLITE_BUSY.
    let tmp = TempDir::new()?;
    let sqlite = Arc::new(
        SqliteStorage::connect(SqliteConfig::file(tmp.path().join("wal_concurrent.db"))).await?,
    );
    sqlite.migrate().await?;
    sqlite.save_snapshot(&base).await?;
    let w_db = Arc::clone(&sqlite);
    let w_snap = base.clone();
    let writer = tokio::spawn(async move {
        for _ in 0..15 {
            w_db.save_snapshot(&w_snap).await?;
        }
        Ok::<(), StorageError>(())
    });
    let r_db = Arc::clone(&sqlite);
    let reader = tokio::spawn(async move {
        for _ in 0..15 {
            let loaded = r_db.load_snapshot("m3_audit_checks").await?;
            assert!(loaded.is_some());
        }
        Ok::<(), StorageError>(())
    });
    let (w_res, r_res) = tokio::join!(writer, reader);
    w_res??;
    r_res??;
    sqlite.close().await?;

    // M11: panicking StorageBackend inside AutosaveWorker wakes flush() & shutdown() cleanly.
    let worker = AutosaveWorker::spawn(Arc::new(PanickingBackend));
    let _ = worker.submit(base, AutosaveTrigger::Manual);
    assert!(matches!(
        worker.flush().await,
        Err(StorageError::AutosaveFailed(_))
    ));
    assert!(matches!(
        worker.shutdown(None).await,
        Err(StorageError::AutosaveFailed(_))
    ));
    Ok(())
}

#[tokio::test]
async fn reaudit_h2_m1_m2_low_atomic_replace_4mib_cap_sqlite_uri_and_nested_meta() -> TestResult {
    // M2-R: SqliteConfig::validate rejects whitespace, NUL, URI prefixes, and query/fragment params.
    for bad in [
        "   ",
        "bad\0path.db",
        "file::memory:?cache=private",
        "file:mem?vfs=memdb",
        "world.db?mode=ro",
        "world.db#frag",
    ] {
        assert!(
            SqliteConfig::file(bad).validate().is_err(),
            "expected SqliteConfig::file({bad:?}) to be rejected"
        );
    }

    // Low 5: PersistedNetFieldValue::from_net_field_value validates nested metadata eagerly.
    let bad_nested = NetFieldValue::Nested(Box::new(NetFieldsDelta {
        type_name: String::new(),
        changes: Vec::new(),
    }));
    assert!(PersistedNetFieldValue::from_net_field_value(&bad_nested).is_err());

    // H2-R + M1-R: atomic replace_world_snapshot rolls back both DELETE and INSERT on SQL failure,
    // preserving existing world + plugin_kv; encode_field_values enforces 4 MiB JSON cap.
    let storage = SqliteStorage::connect_in_memory().await?;
    storage.migrate().await?;
    let (world, _, _) = build_populated_world("atomic_replace_w")?;
    let snap = world.capture_snapshot()?;
    storage.save_snapshot(&snap).await?;
    sqlx::query(
        "INSERT INTO plugin_kv (world_id, plugin_id, storage_key, value_json, updated_seq) \
         VALUES ('atomic_replace_w', 'p1', 'k1', '{\"v\":1}', 1)",
    )
    .execute(storage.pool())
    .await?;

    // M1-R: > 4 MiB serialized field_values_json is rejected before writing unreadable DB rows.
    let mut huge_snap = snap.clone();
    let one_mib_hex = "ab".repeat(MAX_PERSISTED_OPAQUE_BYTES);
    for idx in 0..3 {
        huge_snap.players[0]
            .field_values
            .insert(idx, PersistedNetFieldValue::Opaque(one_mib_hex.clone()));
    }
    assert!(matches!(
        storage.save_snapshot(&huge_snap).await,
        Err(StorageError::Integrity(_))
    ));
    assert_eq!(
        storage.load_snapshot("atomic_replace_w").await?,
        Some(snap.clone())
    );

    // H2-R: mid-transaction SQL failure during replace_world_snapshot leaves old world & plugin_kv intact.
    sqlx::query(
        "CREATE TEMP TRIGGER fail_player_insert BEFORE INSERT ON world_players \
         BEGIN SELECT RAISE(ABORT, 'simulated disk full'); END;",
    )
    .execute(storage.pool())
    .await?;
    assert!(storage.replace_world_snapshot(&snap).await.is_err());
    assert_eq!(
        storage.load_snapshot("atomic_replace_w").await?,
        Some(snap.clone())
    );
    let (kv_before,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM plugin_kv WHERE world_id = 'atomic_replace_w'")
            .fetch_one(storage.pool())
            .await?;
    assert_eq!(kv_before, 1);

    // Drop trigger -> replace_world_snapshot atomically clears old plugin_kv and saves new snapshot.
    sqlx::query("DROP TRIGGER fail_player_insert")
        .execute(storage.pool())
        .await?;
    storage.replace_world_snapshot(&snap).await?;
    let (kv_after,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM plugin_kv WHERE world_id = 'atomic_replace_w'")
            .fetch_one(storage.pool())
            .await?;
    assert_eq!(kv_after, 0);

    // Low 6: stale player location_generation does not pin a newly recreated empty auto_cleanup instance.
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut stale_gen_snap = snap.clone();
    if let Some(loc) = stale_gen_snap
        .locations
        .iter_mut()
        .find(|l| l.definition.id.as_str().starts_with("FarmHouse#"))
    {
        if let valleyd_world::LocationKind::InteriorInstance {
            ref mut auto_cleanup_when_empty,
            ..
        } = loc.kind
        {
            *auto_cleanup_when_empty = true;
        }
        let target_id = loc.definition.id.clone();
        loc.generation += 5;
        stale_gen_snap.meta.next_location_generation = stale_gen_snap
            .meta
            .next_location_generation
            .max(loc.generation + 1);
        for p in &mut stale_gen_snap.players {
            if p.location == target_id {
                p.location_generation = Some(1);
            }
        }
        let restored =
            World::restore_from_snapshot(WorldConfig::default(), schema, &stale_gen_snap)?;
        assert!(restored.location_state(&target_id).is_none());
    }
    storage.close().await?;
    Ok(())
}
