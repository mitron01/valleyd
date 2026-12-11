//! End-to-end integration tests for both reference plugins in `examples/` (`FR-08.4`):
//! - `examples/example-greeter`
//! - `examples/example-essentials`
//!
//! Ensures both example plugins stay compiled, tested, and verified in CI alongside `World`,
//! `MockClient` (vanilla + SMAPI), `WorldEventBridge`, `PluginScheduler`, and `SqlPluginStorage`.

#[path = "../../../examples/example-greeter/plugin.rs"]
mod example_greeter;

#[path = "../../../examples/example-essentials/plugin.rs"]
mod example_essentials;

use std::collections::BTreeSet;
use std::sync::Arc;

use bytes::Bytes;
use sdv_protocol::chat::{ChatMessage, ChatMessageCodec, LanguageCode, ProvisionalV16ChatCodec};
use sdv_protocol::handshake::Season;
use sdv_protocol::mock_client::{MockClient, MockClientConfig};
use sdv_protocol::netcode::{
    NetFieldValue, NetFieldsDelta, NetFieldsDeltaCodec, ProvisionalV16NetFieldsDeltaCodec,
};
use sdv_protocol::packets::{
    FacingDirection, LocationDeltaPacket, LocationDeltaPacketCodec,
    ProvisionalV16LocationDeltaCodec, ProvisionalV16WarpFarmerCodec, WarpFarmer, WarpFarmerCodec,
};
use sdv_protocol::schema::ProtocolSchema;
use sdv_protocol::smapi::{
    ProvisionalV16SmapiMessageCodec, SmapiModInfo, SmapiModMessage, SmapiModMessageCodec,
};
use tempfile::TempDir;
use valleyd_plugin::{
    CommandLookupContext, CommandSender, DayTransitionEvent, DayTransitionEventPhase, PdcTarget,
    PermissionSubject, PluginError, PluginEvent, PluginManager, SqlPluginStorage,
    apply_plugin_effects,
};
use valleyd_world::{
    FarmerId, GAME_LOCATION_TYPE, LocationDefinition, LocationId, SessionId, SqliteStorage,
    StorageBackend, World, WorldConfig, WorldDate, WorldEvent,
};

use example_essentials::{
    ESSENTIALS_PING_TYPE, ESSENTIALS_SMAPI_MOD_ID, EssentialsClientPing, EssentialsConfig,
    EssentialsServerPong, ExampleEssentialsPlugin,
};
use example_greeter::{ExampleGreeterPlugin, GreeterConfig};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn loc(name: &str) -> Result<LocationId, Box<dyn std::error::Error>> {
    Ok(LocationId::new(name)?)
}

fn join_player(
    world: &mut World,
    manager: &mut PluginManager,
    sid: SessionId,
    cfg: MockClientConfig,
) -> Result<MockClient, Box<dyn std::error::Error>> {
    let mut client = MockClient::new(cfg);
    let disc = world.build_discovery_response()?;
    let _ = client.handle_discovery_response(&disc)?;
    client.on_transport_connected(world.now_ms())?;
    let conn = world.on_session_connected(sid)?;
    let reqs = client.handle_server_envelope(conn.envelopes_for(sid)[0])?;
    for req in &reqs {
        let out = world.handle_client_envelope(sid, req)?;
        let _ = manager
            .world_bridge()
            .observe_world_step(&out, world.now_ms());
        for env in out.envelopes_for(sid) {
            let _ = client.handle_server_envelope(env)?;
        }
    }
    assert!(client.is_in_world());
    Ok(client)
}

fn build_examples_world() -> Result<(World, ProtocolSchema), Box<dyn std::error::Error>> {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let config = WorldConfig::default()
        .with_world_id("examples_world")?
        .with_initial_locations(vec![
            LocationDefinition::outdoors(loc("Farm")?),
            LocationDefinition::outdoors(loc("Town")?),
            LocationDefinition::outdoors(loc("Vault")?),
        ]);
    Ok((World::new(config, schema.clone())?, schema))
}

#[tokio::test]
async fn example_greeter_and_essentials_work_together_with_world_and_sqlite() -> TestResult {
    let dir = TempDir::new()?;
    let storage = Arc::new(SqliteStorage::connect_file(dir.path().join("examples.db")).await?);
    storage.migrate().await?;

    let (mut world, schema) = build_examples_world()?;
    storage
        .replace_world_snapshot(&world.capture_snapshot()?)
        .await?;
    let sql_store = SqlPluginStorage::new(storage.clone(), "examples_world")?;
    let mem_storage = sql_store.load_into_memory().await?;

    let mut manager = PluginManager::with_storage(mem_storage);
    // Register essentials before greeter to prove topological sort loads greeter first.
    let essentials_cfg = EssentialsConfig {
        home_teleport_delay_ms: 2_000,
        protected_locations: BTreeSet::from(["Vault".to_owned()]),
        unauthorized_warp_redirect: Some(loc("Town")?),
    };
    manager.register(Box::new(ExampleEssentialsPlugin::new(
        essentials_cfg.clone(),
    )))?;
    manager.register(Box::new(ExampleGreeterPlugin::new(GreeterConfig {
        default_motd: "Привет, фермеры!".to_owned(),
        announce_interval_ms: Some(10_000),
        blocked_word: Some("spam".to_owned()),
    })))?;

    let loaded = manager.load_all()?;
    assert_eq!(loaded, vec!["example-greeter", "example-essentials"]);
    let enabled = manager.enable_all()?;
    assert_eq!(enabled, vec!["example-greeter", "example-essentials"]);

    configure_example_permissions(&mut manager)?;
    mark_town_readonly(&mut manager)?;

    let _alice = join_player(
        &mut world,
        &mut manager,
        SessionId(1),
        MockClientConfig::smapi(
            101,
            "Иван",
            "4.1.10",
            vec![SmapiModInfo {
                id: ESSENTIALS_SMAPI_MOD_ID.to_owned(),
                name: Some("EssentialsClient".to_owned()),
                version: Some("1.0.0".to_owned()),
            }],
        ),
    )?;
    let _bob = join_player(
        &mut world,
        &mut manager,
        SessionId(2),
        MockClientConfig::vanilla(102, "Мария"),
    )?;

    // Greeter emitted Russian MOTD + modified join_announcement for both players -> LanguageCode::Ru (2).
    let join_effects = manager.drain_effects();
    let join_outputs = apply_plugin_effects(&mut world, &join_effects)?;
    assert_eq!(join_outputs.len(), 4);
    let alice_welcome = ProvisionalV16ChatCodec::new()
        .decode_envelope(join_outputs[0].envelopes_for(SessionId(1))[0])?;
    assert_eq!(alice_welcome.language, LanguageCode::Ru);
    assert!(alice_welcome.message.contains("Привет, фермеры!"));
    let alice_announce = ProvisionalV16ChatCodec::new()
        .decode_envelope(join_outputs[1].envelopes_for(SessionId(1))[0])?;
    assert_eq!(alice_announce.language, LanguageCode::Ru);
    assert!(alice_announce.message.contains("Игрок Иван зашёл в мир"));

    verify_greeter_commands_and_timer(&mut world, &mut manager)?;
    verify_essentials_commands_warps_and_readonly(&mut world, &schema, &mut manager)?;
    verify_essentials_smapi_channel_and_monitor(&mut world, &mut manager)?;

    // Flush dirty plugin KV/PDC to SQLite, restart manager, and verify persistence!
    let flushed = sql_store.flush_dirty(manager.storage_mut()).await?;
    assert!(flushed > 0);
    let _ = manager.disable_all();

    let reloaded_mem = sql_store.load_into_memory().await?;
    let mut restarted = PluginManager::with_storage(reloaded_mem);
    restarted.register(Box::new(
        ExampleGreeterPlugin::new(GreeterConfig::default()),
    ))?;
    restarted.register(Box::new(ExampleEssentialsPlugin::new(essentials_cfg)))?;
    let _ = restarted.load_all()?;
    let _ = restarted.enable_all()?;

    let lookup = CommandLookupContext::from_world(&world);
    let motd_after_restart = restarted.execute_command(CommandSender::Console, "/motd", &lookup)?;
    assert_eq!(
        motd_after_restart.messages,
        vec!["MOTD: Новое сообщение дня!"]
    );
    storage.close().await?;
    Ok(())
}

fn configure_example_permissions(manager: &mut PluginManager) -> Result<(), PluginError> {
    if let Some(perms) = manager.permissions_mut().default_provider_mut() {
        perms.create_group("player")?;
        perms.create_group("admin")?;
        perms.add_group_parent("admin", "player")?;
        perms.set_group_rule("player", "example.greeter.motd")?;
        perms.set_group_rule("player", "example.greeter.greet")?;
        perms.set_group_rule("player", "example.essentials.home.*")?;
        perms.set_group_rule("player", "example.essentials.warp")?;
        perms.set_group_rule("admin", "example.*")?;

        perms.assign_subject_group(&PermissionSubject::Farmer(FarmerId(101)), "admin")?;
        perms.assign_subject_group(&PermissionSubject::Farmer(FarmerId(102)), "player")?;
    }
    Ok(())
}

fn mark_town_readonly(manager: &mut PluginManager) -> Result<(), Box<dyn std::error::Error>> {
    let mut scope = manager.storage_mut().scope("example-essentials")?;
    scope.set_pdc(
        &PdcTarget::Location(loc("Town")?),
        "readonly",
        serde_json::json!(true),
    )?;
    Ok(())
}

fn verify_greeter_commands_and_timer(world: &mut World, manager: &mut PluginManager) -> TestResult {
    let lookup = CommandLookupContext::from_world(world);
    let bob_sender = CommandSender::Player {
        session_id: SessionId(2),
        farmer_id: FarmerId(102),
        name: "Мария".to_owned(),
        location: loc("Farm")?,
    };
    // Bob can read /motd and /help, but cannot /motd set or /kick.
    let motd = manager.execute_command(bob_sender.clone(), "/motd", &lookup)?;
    assert_eq!(motd.messages, vec!["MOTD: Привет, фермеры!"]);
    assert!(matches!(
        manager.execute_command(bob_sender.clone(), "/motd set hack", &lookup),
        Err(PluginError::CommandPermissionDenied { .. })
    ));
    let bob_help = manager
        .execute_command(bob_sender.clone(), "/help", &lookup)?
        .messages
        .join("\n");
    assert!(bob_help.contains("/ping"));
    assert!(bob_help.contains("/motd"));
    assert!(!bob_help.contains("/kick"));

    // Console updates MOTD; chat filter blocks "spam".
    let _ = manager.execute_command(
        CommandSender::Console,
        "/motd set Новое сообщение дня!",
        &lookup,
    )?;
    let spam_env = ProvisionalV16ChatCodec::new()
        .encode_envelope(102, &ChatMessage::public("buy SPAM now"))?;
    let spam_out = {
        let mut bridge = manager.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(2), &spam_env, &mut bridge)?
    };
    assert!(spam_out.envelopes_for(SessionId(1)).is_empty());

    // Periodic announcement fires at 10_000 ms virtual time.
    let tick_rep = manager.tick(10_000);
    assert_eq!(tick_rep.tasks_executed, 1);
    let ann_effects = manager.drain_effects();
    let ann_outputs = apply_plugin_effects(world, &ann_effects)?;
    let ann_chat = ProvisionalV16ChatCodec::new()
        .decode_envelope(ann_outputs[0].envelopes_for(SessionId(2))[0])?;
    assert_eq!(ann_chat.language, LanguageCode::Ru);
    assert!(ann_chat.message.contains("Новое сообщение дня!"));
    Ok(())
}

fn verify_essentials_commands_warps_and_readonly(
    world: &mut World,
    schema: &ProtocolSchema,
    manager: &mut PluginManager,
) -> TestResult {
    let lookup = CommandLookupContext::from_world(world);
    let bob_farm = CommandSender::Player {
        session_id: SessionId(2),
        farmer_id: FarmerId(102),
        name: "Мария".to_owned(),
        location: loc("Farm")?,
    };

    // Bob sets home at Farm, warps to protected Vault -> redirected to Town (Modify)!
    let _ = manager.execute_command(bob_farm.clone(), "/home set myfarm", &lookup)?;
    let list = manager.execute_command(bob_farm.clone(), "/h list", &lookup)?;
    assert!(list.messages[0].contains("myfarm (Farm)"));

    let warp_vault = ProvisionalV16WarpFarmerCodec::new().encode_envelope(
        102,
        &WarpFarmer {
            location_name: "Vault".to_owned(),
            tile_x: 1,
            tile_y: 1,
            facing: FacingDirection::Down,
            is_structure: false,
        },
    )?;
    let _ = {
        let mut bridge = manager.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(2), &warp_vault, &mut bridge)?
    };
    assert_eq!(
        world
            .player_by_session(SessionId(2))
            .map(|p| p.location.as_str()),
        Some("Town")
    );

    // Town is read-only in Location PDC: Bob's LocationDelta is cancelled!
    let mut ldelta = NetFieldsDelta::new(GAME_LOCATION_TYPE);
    ldelta.set_field(
        schema,
        "objects",
        NetFieldValue::Opaque(Bytes::from_static(&[0x01])),
    )?;
    let lpkt = LocationDeltaPacket::new(
        "Town",
        false,
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(schema, &ldelta)?,
    );
    let lenv = ProvisionalV16LocationDeltaCodec::new().encode_envelope(102, &lpkt)?;
    let ro_out = {
        let mut bridge = manager.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(2), &lenv, &mut bridge)?
    };
    assert!(
        ro_out
            .events
            .iter()
            .any(|e| matches!(e, WorldEvent::DeltaRejected { .. }))
    );

    // Bob requests delayed `/home tp myfarm` -> fires after +2000 ms virtual time.
    let bob_town = CommandSender::Player {
        session_id: SessionId(2),
        farmer_id: FarmerId(102),
        name: "Мария".to_owned(),
        location: loc("Town")?,
    };
    let _ = manager.execute_command(bob_town, "/home tp myfarm", &lookup)?;
    let tp_time = manager.now_ms() + 2_000;
    let _ = manager.tick(tp_time);
    let tp_effects = manager.drain_effects();
    let _ = apply_plugin_effects(world, &tp_effects)?;
    assert_eq!(
        world
            .player_by_session(SessionId(2))
            .map(|p| p.location.as_str()),
        Some("Farm")
    );
    Ok(())
}

fn verify_essentials_smapi_channel_and_monitor(
    world: &mut World,
    manager: &mut PluginManager,
) -> TestResult {
    // SMAPI client Alice sends ClientPing -> receives ServerPong; vanilla Bob receives nothing.
    let ping = SmapiModMessage {
        from_mod_id: ESSENTIALS_SMAPI_MOD_ID.to_owned(),
        message_type: ESSENTIALS_PING_TYPE.to_owned(),
        to_mod_ids: vec![ESSENTIALS_SMAPI_MOD_ID.to_owned()],
        to_player_ids: Vec::new(),
        data: serde_json::to_vec(&EssentialsClientPing { seq: 99 })?.into(),
    };
    let ping_env = ProvisionalV16SmapiMessageCodec::new().encode_envelope(101, &ping)?;
    let _ = {
        let mut bridge = manager.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(1), &ping_env, &mut bridge)?
    };
    let smapi_effects = manager.drain_effects();
    let smapi_outputs = apply_plugin_effects(world, &smapi_effects)?;
    assert_eq!(smapi_outputs[0].envelopes_for(SessionId(1)).len(), 1);
    assert!(smapi_outputs[0].envelopes_for(SessionId(2)).is_empty());
    let decoded = ProvisionalV16SmapiMessageCodec::new()
        .decode_envelope(smapi_outputs[0].envelopes_for(SessionId(1))[0])?;
    let pong: EssentialsServerPong = serde_json::from_slice(&decoded.data)?;
    assert_eq!(
        pong,
        EssentialsServerPong {
            seq: 99,
            plugin: "example-essentials".to_owned(),
        }
    );

    // DayTransition Monitor updates World PDC without violating read-only invariant.
    let day_rep = manager.dispatch_event(PluginEvent::DayTransition(DayTransitionEvent {
        now_ms: manager.now_ms(),
        phase: DayTransitionEventPhase::Completed,
        day_epoch: 1,
        trigger: "sleep".to_owned(),
        from_date: WorldDate::new(1, Season::Spring, 1)?,
        to_date: Some(WorldDate::new(1, Season::Spring, 2)?),
        next_day_is_raining: false,
        skipped_afk_sessions: Vec::new(),
    }));
    assert_eq!(day_rep.monitor_violations, 0);
    let days: Option<u64> = manager
        .storage_mut()
        .scope("example-essentials")?
        .get_pdc_typed(&PdcTarget::World, "days_completed")?;
    assert_eq!(days, Some(1));
    Ok(())
}
