//! Regression tests covering all 14 findings from the independent `M4.1` `code-reviewer` audit
//! (`C1`–`C2`, `H3`–`H6`, `M7`–`M11`, `L12`–`L14`).

#[path = "../../../examples/example-greeter/plugin.rs"]
mod example_greeter;

#[path = "../../../examples/example-essentials/plugin.rs"]
mod example_essentials;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use sdv_protocol::chat::{ChatMessage, ChatMessageCodec, ProvisionalV16ChatCodec};
use sdv_protocol::envelope::{MessageType, OutgoingMessage};
use sdv_protocol::handshake::Season;
use sdv_protocol::mock_client::{MockClient, MockClientConfig};
use sdv_protocol::netcode::{
    NetFieldValue, NetFieldsDelta, NetFieldsDeltaCodec, ProvisionalV16NetFieldsDeltaCodec,
};
use sdv_protocol::packets::FacingDirection;
use sdv_protocol::schema::ProtocolSchema;
use sdv_protocol::smapi::{ProvisionalV16SmapiMessageCodec, SmapiModMessage, SmapiModMessageCodec};
use valleyd_plugin::{
    ArgSpec, ArgType, ChannelMessage, ChannelSubscription, ChatMessageEvent, ChatTarget,
    CommandInvocation, CommandLookupContext, CommandResponse, CommandSender, CommandSpec,
    CustomChannelRegistry, DayTransitionEvent, DayTransitionEventPhase, DefaultPermissionProvider,
    EventContext, EventKind, EventOutcome, EventPriority, MAX_REPEATING_FIRES_PER_TICK,
    OnlinePlayerRef, PdcTarget, PermissionSubject, Plugin, PluginContext, PluginDependency,
    PluginEffect, PluginError, PluginEvent, PluginManager, PluginManifest, PluginScheduler,
    PluginState, SemVer, SenderRestriction, TaskId, apply_plugin_effects,
};
use valleyd_world::{
    DeltaRejectReason, FARMER_TYPE, FarmerId, LocationDefinition, LocationId, NET_POSITION_TYPE,
    PersistedNetFieldChange, PersistedNetFieldValue, SessionId, World, WorldConfig, WorldDate,
    WorldEvent,
};

use example_essentials::{EssentialsConfig, ExampleEssentialsPlugin};
use example_greeter::{ExampleGreeterPlugin, GreeterConfig};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn loc(name: &str) -> Result<LocationId, Box<dyn std::error::Error>> {
    Ok(LocationId::new(name)?)
}

fn join_vanilla(world: &mut World, sid: SessionId, fid: i64, name: &str) -> TestResult {
    let mut client = MockClient::new(MockClientConfig::vanilla(fid, name));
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
    Ok(())
}

/// C1: `poll_due(u64::MAX)` on repeating tasks terminates in bounded steps without spinning/OOM.
#[test]
fn c1_scheduler_poll_due_u64_max_terminates_without_infinite_loop() -> TestResult {
    let mut sched = PluginScheduler::new();
    let id = sched.schedule_repeating("p", "tick", 0, 100, 100, serde_json::json!({}))?;
    let due = sched.poll_due(u64::MAX);
    assert_eq!(due.len(), MAX_REPEATING_FIRES_PER_TICK);
    assert_eq!(sched.active_task_count(), 1);
    assert_eq!(sched.next_deadline_ms(), Some(u64::MAX));
    // Re-polling while already saturated at `u64::MAX` also terminates cleanly in 1 bounded fire.
    let saturated_due = sched.poll_due(u64::MAX);
    assert_eq!(saturated_due.len(), 1);
    assert_eq!(sched.active_task_count(), 1);
    assert!(sched.cancel_owned("p", id));
    Ok(())
}

struct TaskOwnerPlugin {
    id: String,
    recorded_id: Arc<Mutex<Option<TaskId>>>,
    try_cancel: Arc<Mutex<Option<TaskId>>>,
    cancel_result: Arc<Mutex<Option<bool>>>,
}

impl Plugin for TaskOwnerPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new(&self.id, SemVer::new(1, 0, 0))
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        if let Some(target_id) = self.try_cancel.lock().ok().and_then(|g| *g) {
            let cancelled = ctx.cancel_task(target_id);
            if let Ok(mut out) = self.cancel_result.lock() {
                *out = Some(cancelled);
            }
            return Ok(());
        }
        let tid = ctx.schedule_once("mine", 5_000, serde_json::json!({}))?;
        if let Ok(mut out) = self.recorded_id.lock() {
            *out = Some(tid);
        }
        Ok(())
    }
}

/// H3: A plugin cannot cancel another plugin's scheduled task via `PluginContext::cancel_task`.
#[test]
fn h3_plugin_context_cancel_task_enforces_ownership() -> TestResult {
    let owner_task = Arc::new(Mutex::new(None));
    let thief_result = Arc::new(Mutex::new(None));
    let mut mgr = PluginManager::new();
    mgr.register(Box::new(TaskOwnerPlugin {
        id: "a-owner".to_owned(),
        recorded_id: Arc::clone(&owner_task),
        try_cancel: Arc::new(Mutex::new(None)),
        cancel_result: Arc::new(Mutex::new(None)),
    }))?;
    mgr.register(Box::new(TaskOwnerPlugin {
        id: "b-thief".to_owned(),
        recorded_id: Arc::new(Mutex::new(None)),
        try_cancel: Arc::clone(&owner_task),
        cancel_result: Arc::clone(&thief_result),
    }))?;
    mgr.load_all()?;
    mgr.enable_all()?;

    assert_eq!(thief_result.lock().ok().and_then(|g| *g), Some(false));
    assert_eq!(mgr.scheduler().plugin_task_count("a-owner"), 1);
    Ok(())
}

struct SideEffectProbePlugin {
    id: String,
    priority: EventPriority,
    fail: bool,
}

impl Plugin for SideEffectProbePlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new(&self.id, SemVer::new(1, 0, 0))
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        ctx.subscribe_event(EventKind::ChatMessage, self.priority, false);
        Ok(())
    }

    fn on_event(
        &mut self,
        _event: &mut PluginEvent,
        ctx: &mut EventContext<'_>,
    ) -> Result<EventOutcome, PluginError> {
        ctx.emit_effect(PluginEffect::SendChat {
            target: ChatTarget::Broadcast,
            message: "leaked".to_owned(),
            language: None,
        });
        let _ = ctx.schedule_once("leaked_task", 100, serde_json::json!({}));
        if self.fail {
            return Err(PluginError::PluginFailed {
                plugin_id: self.id.clone(),
                hook: "on_event",
                message: "failed after side effects".to_owned(),
            });
        }
        Ok(EventOutcome::Continue)
    }
}

/// H4: `Monitor` blocks `emit_effect`/`schedule_once` as violations, and `Err` rolls back side
/// effects and tasks queued by failing mutable listeners.
#[test]
fn h4_monitor_blocks_side_effects_and_errors_roll_back_effects_and_tasks() -> TestResult {
    let mut mgr = PluginManager::new();
    mgr.register(Box::new(SideEffectProbePlugin {
        id: "a-failing-normal".to_owned(),
        priority: EventPriority::Normal,
        fail: true,
    }))?;
    mgr.register(Box::new(SideEffectProbePlugin {
        id: "b-illegal-monitor".to_owned(),
        priority: EventPriority::Monitor,
        fail: false,
    }))?;
    mgr.load_all()?;
    mgr.enable_all()?;

    let rep = mgr.dispatch_event(PluginEvent::ChatMessage(ChatMessageEvent {
        now_ms: 10,
        session_id: SessionId(1),
        farmer_id: FarmerId(101),
        recipient_farmer_id: -1,
        language: sdv_protocol::chat::LanguageCode::En,
        message: "hello".to_owned(),
    }));
    assert_eq!(rep.handler_errors, 1);
    assert_eq!(rep.monitor_violations, 2);
    assert!(mgr.drain_effects().is_empty());
    assert_eq!(mgr.scheduler().active_task_count(), 0);
    Ok(())
}

struct MaliciousDeltaModifier {
    mode: &'static str,
}

impl Plugin for MaliciousDeltaModifier {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new("delta-mod", SemVer::new(1, 0, 0))
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        ctx.subscribe_event(EventKind::FarmerDeltaValidate, EventPriority::Normal, false);
        ctx.subscribe_event(EventKind::ChatMessage, EventPriority::Normal, false);
        Ok(())
    }

    fn on_event(
        &mut self,
        event: &mut PluginEvent,
        _ctx: &mut EventContext<'_>,
    ) -> Result<EventOutcome, PluginError> {
        match (self.mode, event) {
            ("empty_name_bypass", PluginEvent::FarmerDeltaValidate(f)) => {
                // Attempt to mutate field index 0 (`uniqueMultiplayerID`) with empty name `""`.
                f.delta.changes = vec![PersistedNetFieldChange {
                    index: 0,
                    name: String::new(),
                    value: PersistedNetFieldValue::Int64(999_999),
                }];
                Ok(EventOutcome::Modified)
            }
            ("drop_nested_position", PluginEvent::FarmerDeltaValidate(f)) => {
                // Keep `position` wrapper & `paused`, drop nested `position` Vector2 subfield.
                for ch in &mut f.delta.changes {
                    if ch.name == "position"
                        && let PersistedNetFieldValue::Nested(inner) = &mut ch.value
                    {
                        inner.changes.retain(|sub| sub.name != "position");
                    }
                }
                Ok(EventOutcome::Modified)
            }
            ("oversized_chat", PluginEvent::ChatMessage(c)) => {
                c.message = "x".repeat(50_000);
                Ok(EventOutcome::Modified)
            }
            _ => Ok(EventOutcome::Continue),
        }
    }
}

/// C2, H5, M7, L14: Empty `change.name` bypass is blocked by schema revalidation; nested subfield
/// removal triggers a nested rollback with `rollbacks_sent` metric; vanilla SMAPI `254` and
/// oversized modified chat are rejected without failing the tick.
#[test]
fn c2_h5_m7_l14_delta_schema_revalidation_nested_rollback_and_packet_guards() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = World::new(WorldConfig::default(), schema.clone())?;
    join_vanilla(&mut world, SessionId(1), 101, "Alice")?;

    // C2: Empty `change.name` targeting protected index 0 is rejected cleanly (no Err, state intact).
    let mut mgr_bypass = PluginManager::new();
    mgr_bypass.register(Box::new(MaliciousDeltaModifier {
        mode: "empty_name_bypass",
    }))?;
    mgr_bypass.load_all()?;
    mgr_bypass.enable_all()?;

    let mut valid_delta = NetFieldsDelta::new(FARMER_TYPE);
    valid_delta.set_field(&schema, "isSitting", NetFieldValue::Bool(true))?;
    let env = OutgoingMessage::new(
        MessageType::FarmerDelta,
        101,
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(&schema, &valid_delta)?,
    );
    let out = {
        let mut bridge = mgr_bypass.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(1), &env, &mut bridge)?
    };
    assert!(out.events.iter().any(|e| matches!(
        e,
        WorldEvent::DeltaRejected {
            reason: DeltaRejectReason::RejectedByPolicy { .. },
            ..
        }
    )));
    assert_eq!(
        world.player_by_session(SessionId(1)).map(|p| p.farmer_id),
        Some(FarmerId(101))
    );

    // H5 & L14: Removing nested `NetPosition.position` emits corrective rollback & bumps metric.
    let mut mgr_nested = PluginManager::new();
    mgr_nested.register(Box::new(MaliciousDeltaModifier {
        mode: "drop_nested_position",
    }))?;
    mgr_nested.load_all()?;
    mgr_nested.enable_all()?;

    let mut net_pos = NetFieldsDelta::new(NET_POSITION_TYPE);
    net_pos.set_field(
        &schema,
        "position",
        NetFieldValue::Vector2 { x: 32.0, y: 0.0 },
    )?;
    net_pos.set_field(&schema, "paused", NetFieldValue::Bool(true))?;
    let mut pos_delta = NetFieldsDelta::new(FARMER_TYPE);
    pos_delta.set_field(
        &schema,
        "position",
        NetFieldValue::Nested(Box::new(net_pos)),
    )?;
    let pos_env = OutgoingMessage::new(
        MessageType::FarmerDelta,
        101,
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(&schema, &pos_delta)?,
    );
    let before_rb = world.validation_metrics().rollbacks_sent;
    let nested_out = {
        let mut bridge = mgr_nested.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(1), &pos_env, &mut bridge)?
    };
    assert_eq!(world.validation_metrics().rollbacks_sent, before_rb + 1);
    // Sender receives 2 envelopes: rollback of dropped nested `position` + modified `paused`.
    assert_eq!(nested_out.envelopes_for(SessionId(1)).len(), 2);

    // M7a: Vanilla client sending SMAPI ModMessage (254) is rejected without reaching plugins.
    let smapi_env = ProvisionalV16SmapiMessageCodec::new().encode_envelope(
        101,
        &SmapiModMessage::broadcast("Spoof.Mod", "Ping", r#"{}"#),
    )?;
    let smapi_out = {
        let mut bridge = mgr_nested.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(1), &smapi_env, &mut bridge)?
    };
    assert!(
        smapi_out
            .events
            .iter()
            .any(|e| matches!(e, WorldEvent::SmapiModMessageRejected { .. }))
    );

    // M7b: Oversized plugin-modified ChatMessage is rejected cleanly instead of returning Err.
    let mut mgr_chat = PluginManager::new();
    mgr_chat.register(Box::new(MaliciousDeltaModifier {
        mode: "oversized_chat",
    }))?;
    mgr_chat.load_all()?;
    mgr_chat.enable_all()?;
    let chat_env =
        ProvisionalV16ChatCodec::new().encode_envelope(101, &ChatMessage::public("ok"))?;
    let chat_out = {
        let mut bridge = mgr_chat.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(1), &chat_env, &mut bridge)?
    };
    assert!(
        chat_out
            .events
            .iter()
            .any(|e| matches!(e, WorldEvent::ChatMessageRejected { .. }))
    );
    Ok(())
}

/// H6: Offline sessions in `WarpPlayer` / `KickPlayer` are skipped instead of aborting the batch.
#[test]
fn h6_apply_plugin_effects_skips_offline_sessions_without_aborting_batch() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = World::new(
        WorldConfig::default().with_initial_locations(vec![
            LocationDefinition::outdoors(loc("Farm")?),
            LocationDefinition::outdoors(loc("Town")?),
        ]),
        schema,
    )?;
    join_vanilla(&mut world, SessionId(1), 101, "Alice")?;

    let effects = vec![
        PluginEffect::WarpPlayer {
            session_id: SessionId(999),
            location: loc("Town")?,
            tile_x: 1,
            tile_y: 1,
            facing: FacingDirection::Down,
        },
        PluginEffect::KickPlayer {
            session_id: SessionId(998),
            reason: None,
        },
        PluginEffect::WarpPlayer {
            session_id: SessionId(1),
            location: loc("Town")?,
            tile_x: 2,
            tile_y: 2,
            facing: FacingDirection::Down,
        },
    ];
    let outputs = apply_plugin_effects(&mut world, &effects)?;
    assert_eq!(outputs.len(), 1);
    assert_eq!(
        world
            .player_by_session(SessionId(1))
            .map(|p| p.location.as_str()),
        Some("Town")
    );
    Ok(())
}

/// M8, M10, L13: Deep group cycle > 32, Deserialize validation, `to_mod_ids` channel filtering,
/// and strict `world` PDC `target_id` check.
#[test]
fn m8_m10_l13_permissions_channels_and_storage_edge_cases() -> TestResult {
    // M8: Cycle of length 35 (> MAX_GROUP_INHERITANCE_DEPTH) must still be caught.
    let mut perms = DefaultPermissionProvider::new();
    for i in 0..35 {
        perms.create_group(&format!("g{i}"))?;
    }
    for i in 0..34 {
        perms.add_group_parent(&format!("g{i}"), &format!("g{}", i + 1))?;
    }
    assert!(matches!(
        perms.add_group_parent("g34", "g0"),
        Err(PluginError::PermissionGroupCycle { .. })
    ));
    let invalid_json = r#"{"groups":{"a":{"parents":["a"],"rules":[]}},"subject_groups":{},"subject_rules":{},"console_superuser":true,"control_api_default_allow":false}"#;
    assert!(serde_json::from_str::<DefaultPermissionProvider>(invalid_json).is_err());

    // M10: `to_mod_ids` restricts delivery away from `from_mod_id` when non-empty.
    let mut channels = CustomChannelRegistry::new();
    channels.subscribe(
        "voice-plugin",
        ChannelSubscription::exact("Author.Voice", "Msg"),
    )?;
    channels.subscribe(
        "other-plugin",
        ChannelSubscription::exact("Other.Mod", "Msg"),
    )?;
    let targeted = ChannelMessage::new("Author.Voice", "Msg", b"{}".to_vec())
        .with_to_mods(vec!["Other.Mod".to_owned()]);
    assert_eq!(channels.matching_plugins(&targeted), vec!["other-plugin"]);

    // L13: Non-"world" target_id for `target_kind = "world"` rejected.
    assert!(PdcTarget::from_db_pair("world", "corrupted").is_err());
    Ok(())
}

/// M9, L12: No hidden subcommand leak in `CommandParse` usage, tab `/help`, Cyrillic player
/// lookup, and `on_load` dependency failure propagation.
#[test]
fn m9_l12_command_usage_leak_tab_help_cyrillic_lookup_and_load_dependency_skip() -> TestResult {
    struct HiddenSubPlugin;
    impl Plugin for HiddenSubPlugin {
        fn manifest(&self) -> PluginManifest {
            PluginManifest::new("hidden-sub", SemVer::new(1, 0, 0))
        }
        fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
            ctx.register_command(
                CommandSpec::new("zone")
                    .with_subcommand(
                        CommandSpec::new("create")
                            .with_sender_restriction(SenderRestriction::PlayerOnly),
                    )
                    .with_subcommand(
                        CommandSpec::new("purge")
                            .with_sender_restriction(SenderRestriction::ConsoleOrApiOnly),
                    ),
            )?;
            ctx.register_command(
                CommandSpec::new("who").with_arg(ArgSpec::required("target", ArgType::Player)),
            )
        }
        fn on_command(
            &mut self,
            inv: &CommandInvocation,
            _ctx: &mut PluginContext<'_>,
        ) -> Result<CommandResponse, PluginError> {
            let (_, fid, _) = inv.get_player("target").unwrap_or(("", None, None));
            Ok(CommandResponse::reply(format!("{fid:?}")))
        }
    }

    let mut mgr = PluginManager::new();
    mgr.register(Box::new(HiddenSubPlugin))?;
    mgr.load_all()?;
    mgr.enable_all()?;

    let player = CommandSender::Player {
        session_id: SessionId(1),
        farmer_id: FarmerId(101),
        name: "Иван".to_owned(),
        location: loc("Farm")?,
    };
    let lookup = CommandLookupContext {
        players: vec![OnlinePlayerRef {
            session_id: SessionId(1),
            farmer_id: FarmerId(101),
            name: "Иван".to_owned(),
            location: loc("Farm")?,
        }],
        locations: BTreeSet::from([loc("Farm")?]),
    };

    let err = mgr.execute_command(player.clone(), "/zone", &lookup);
    assert!(
        matches!(err, Err(PluginError::CommandParse { ref usage, .. }) if !usage.contains("purge"))
    );

    let tab_help = mgr
        .execute_command(player.clone(), "/help\tzone", &lookup)?
        .messages
        .join("\n");
    assert!(tab_help.contains("create"));
    assert!(!tab_help.contains("purge"));

    let cyrillic_lookup = mgr.execute_command(player, "/who иван", &lookup)?;
    assert_eq!(cyrillic_lookup.messages, vec!["Some(FarmerId(101))"]);

    // L12: If required dependency fails `on_load`, dependent does not run `on_load`.
    let child_loaded = Arc::new(Mutex::new(false));
    struct FailLoadBase;
    impl Plugin for FailLoadBase {
        fn manifest(&self) -> PluginManifest {
            PluginManifest::new("fail-base", SemVer::new(1, 0, 0))
        }
        fn on_load(&mut self, _ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
            Err(PluginError::PluginFailed {
                plugin_id: "fail-base".to_owned(),
                hook: "on_load",
                message: "init failed".to_owned(),
            })
        }
    }
    struct DependentChild(Arc<Mutex<bool>>);
    impl Plugin for DependentChild {
        fn manifest(&self) -> PluginManifest {
            PluginManifest::new("dep-child", SemVer::new(1, 0, 0))
                .with_dependency(PluginDependency::required("fail-base"))
        }
        fn on_load(&mut self, _ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
            if let Ok(mut g) = self.0.lock() {
                *g = true;
            }
            Ok(())
        }
    }
    let mut load_mgr = PluginManager::new();
    load_mgr.register(Box::new(FailLoadBase))?;
    load_mgr.register(Box::new(DependentChild(Arc::clone(&child_loaded))))?;
    let loaded = load_mgr.load_all()?;
    assert!(loaded.is_empty());
    assert_eq!(child_loaded.lock().ok().map(|g| *g), Some(false));
    assert_eq!(
        load_mgr.plugin_state("dep-child"),
        Some(PluginState::Failed)
    );
    Ok(())
}

/// M11: Example plugins enforce `/warp` protection, `DayTransition(Completed)`-only counting,
/// `/greet` offline check, and `/motd set` length bounds.
#[test]
fn m11_example_plugins_enforce_warp_protection_day_phase_and_command_bounds() -> TestResult {
    let mut mgr = PluginManager::new();
    mgr.register(Box::new(
        ExampleGreeterPlugin::new(GreeterConfig::default()),
    ))?;
    mgr.register(Box::new(ExampleEssentialsPlugin::new(EssentialsConfig {
        home_teleport_delay_ms: 1_000,
        protected_locations: BTreeSet::from(["Vault".to_owned()]),
        unauthorized_warp_redirect: None,
    })))?;
    mgr.load_all()?;
    mgr.enable_all()?;

    let player = CommandSender::Player {
        session_id: SessionId(1),
        farmer_id: FarmerId(101),
        name: "Мария".to_owned(),
        location: loc("Farm")?,
    };
    if let Some(perms) = mgr.permissions_mut().default_provider_mut() {
        perms.set_subject_rule(
            &PermissionSubject::Farmer(FarmerId(101)),
            "example.essentials.warp",
        )?;
        perms.set_subject_rule(
            &PermissionSubject::Farmer(FarmerId(101)),
            "example.greeter.greet",
        )?;
    }
    let lookup = CommandLookupContext {
        players: Vec::new(),
        locations: BTreeSet::from([loc("Farm")?, loc("Vault")?]),
    };

    // `/warp Vault` must NOT bypass `protected_locations`.
    let warp_resp = mgr.execute_command(player.clone(), "/warp Vault", &lookup)?;
    assert!(warp_resp.messages[0].contains("Access denied"));
    assert!(mgr.drain_effects().is_empty());

    // `/greet nonexistent` must NOT broadcast to whole server.
    let greet_resp = mgr.execute_command(player, "/greet ghost hi", &lookup)?;
    assert!(greet_resp.messages[0].contains("not online"));
    assert!(mgr.drain_effects().is_empty());

    // `/motd set` rejects > 256 bytes.
    let long_motd = format!("/motd set {}", "a".repeat(300));
    let motd_resp = mgr.execute_command(CommandSender::Console, &long_motd, &lookup)?;
    assert!(motd_resp.messages[0].contains("1..=256"));

    // `DayTransition(Starting)` does not increment `days_completed`, only `Completed` does.
    let _ = mgr.dispatch_event(PluginEvent::DayTransition(DayTransitionEvent {
        now_ms: 100,
        phase: DayTransitionEventPhase::Starting,
        day_epoch: 1,
        trigger: "sleep".to_owned(),
        from_date: WorldDate::new(1, Season::Spring, 1)?,
        to_date: Some(WorldDate::new(1, Season::Spring, 2)?),
        next_day_is_raining: false,
        skipped_afk_sessions: Vec::new(),
    }));
    let days_after_start: Option<u64> = mgr
        .storage_mut()
        .scope("example-essentials")?
        .get_pdc_typed(&PdcTarget::World, "days_completed")?;
    assert_eq!(days_after_start, None);
    Ok(())
}
