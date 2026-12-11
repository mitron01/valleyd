//! Gate M4 regression tests covering `M3`, `M4`, `M5`, and `L2` findings across
//! `valleyd-plugin`, `valleyd-world`, and `examples/`.

#[path = "../../../examples/example-essentials/plugin.rs"]
mod example_essentials;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use sdv_protocol::chat::LanguageCode;
use sdv_protocol::mock_client::{MockClient, MockClientConfig};
use sdv_protocol::packets::{
    ProvisionalV16ReadySyncCodec, READY_CHECK_SLEEP, ReadySync, ReadySyncCodec, ReadySyncKind,
};
use sdv_protocol::schema::ProtocolSchema;
use sdv_protocol::smapi::{ProvisionalV16SmapiMessageCodec, SmapiModMessage, SmapiModMessageCodec};
use valleyd_plugin::{
    ChannelMessage, ChannelSender, ChannelSubscription, ChatMessageEvent, ChatTarget,
    CommandInvocation, CommandLookupContext, CommandResponse, CommandSender, CommandSpec,
    DayTransitionEventPhase, DueTask, EventContext, EventKind, EventOutcome, EventPriority,
    PermissionSubject, Plugin, PluginContext, PluginDependency, PluginEffect, PluginError,
    PluginEvent, PluginManager, PluginManifest, PluginState, SemVer, TaskId,
    apply_plugin_effects_with_hook,
};
use valleyd_world::{FarmerId, LocationId, SessionId, World, WorldConfig, WorldEvent};

use example_essentials::{EssentialsConfig, ExampleEssentialsPlugin};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn loc(name: &str) -> Result<LocationId, Box<dyn std::error::Error>> {
    Ok(LocationId::new(name)?)
}

fn join_vanilla_observed(
    world: &mut World,
    mgr: &mut PluginManager,
    sid: SessionId,
    fid: i64,
    name: &str,
) -> TestResult {
    let mut client = MockClient::new(MockClientConfig::vanilla(fid, name));
    let disc = world.build_discovery_response()?;
    let _ = client.handle_discovery_response(&disc)?;
    client.on_transport_connected(world.now_ms())?;
    let conn = world.on_session_connected(sid)?;
    let reqs = client.handle_server_envelope(conn.envelopes_for(sid)[0])?;
    for req in &reqs {
        let out = {
            let mut bridge = mgr.world_bridge();
            world.handle_client_envelope_with_hook(sid, req, &mut bridge)?
        };
        let _ = mgr.world_bridge().observe_world_step(&out, world.now_ms());
    }
    Ok(())
}

fn join_smapi(world: &mut World, sid: SessionId, fid: i64, name: &str) -> TestResult {
    let mut client = MockClient::new(MockClientConfig::smapi(fid, name, "4.1.10", vec![]));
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

struct DayAndJoinPolicy {
    cancel_join: bool,
    cancel_day: bool,
}

impl Plugin for DayAndJoinPolicy {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new("day-join-policy", SemVer::new(1, 0, 0))
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        ctx.subscribe_event(EventKind::PlayerJoin, EventPriority::High, false);
        ctx.subscribe_event(EventKind::DayTransition, EventPriority::High, false);
        Ok(())
    }

    fn on_event(
        &mut self,
        event: &mut PluginEvent,
        _ctx: &mut EventContext<'_>,
    ) -> Result<EventOutcome, PluginError> {
        match event {
            PluginEvent::PlayerJoin(join) => {
                if self.cancel_join {
                    Ok(EventOutcome::Cancel {
                        reason: "maintenance mode".to_owned(),
                    })
                } else {
                    join.join_announcement = Some(format!("Добро пожаловать, {}!", join.name));
                    Ok(EventOutcome::Modified)
                }
            }
            PluginEvent::DayTransition(day)
                if matches!(day.phase, DayTransitionEventPhase::Starting) =>
            {
                if self.cancel_day {
                    Ok(EventOutcome::Cancel {
                        reason: "festival active".to_owned(),
                    })
                } else {
                    day.next_day_is_raining = true;
                    Ok(EventOutcome::Modified)
                }
            }
            _ => Ok(EventOutcome::Continue),
        }
    }
}

/// Gate M4 (M3): `PlayerJoin` cancel/announce and `DayTransition(Starting)` cancel/modify flow
/// cleanly through `WorldEventBridge` and `World`.
#[test]
fn m3_player_join_outcomes_and_day_transition_starting_hook() -> TestResult {
    let mut world = World::new(
        WorldConfig::default(),
        ProtocolSchema::synthetic_offline_1_6_15(),
    )?;
    let mut mgr = PluginManager::new();
    mgr.register(Box::new(DayAndJoinPolicy {
        cancel_join: false,
        cancel_day: true,
    }))?;
    mgr.enable_all()?;
    join_vanilla_observed(&mut world, &mut mgr, SessionId(1), 101, "Иван")?;

    let effects = mgr.drain_effects();
    assert!(effects.iter().any(|eff| matches!(
        eff,
        PluginEffect::SendChat { target: ChatTarget::Broadcast, message, .. }
            if message.contains("Добро пожаловать, Иван!")
    )));

    let blocked = {
        let mut bridge = mgr.world_bridge();
        world.begin_day_transition_with_hook(Some(false), &mut bridge)?
    };
    assert!(blocked.events.is_empty());
    assert!(!world.day_sync().is_transitioning());

    let mut mgr2 = PluginManager::new();
    mgr2.register(Box::new(DayAndJoinPolicy {
        cancel_join: true,
        cancel_day: false,
    }))?;
    mgr2.enable_all()?;
    let mut w2 = World::new(
        WorldConfig::default(),
        ProtocolSchema::synthetic_offline_1_6_15(),
    )?;
    join_vanilla_observed(&mut w2, &mut mgr2, SessionId(2), 202, "Петр")?;
    let kick_effects = mgr2.drain_effects();
    assert!(kick_effects.iter().any(|eff| matches!(
        eff,
        PluginEffect::KickPlayer { session_id: SessionId(2), reason: Some(r) }
            if r == "maintenance mode"
    )));

    let day_out = {
        let mut bridge = mgr2.world_bridge();
        w2.begin_day_transition_with_hook(Some(false), &mut bridge)?
    };
    assert!(
        day_out
            .events
            .iter()
            .any(|e| matches!(e, WorldEvent::DayTransitionStarted { .. }))
    );
    let timeout_ms = w2.config().day_sync.barrier_timeout_ms;
    let finish_out = w2.tick(timeout_ms)?;
    assert!(finish_out.events.iter().any(|e| matches!(
        e,
        WorldEvent::DayTransitionCompleted {
            is_raining: true,
            ..
        }
    )));
    assert!(w2.clock().is_raining());
    Ok(())
}

struct InvalidMutatorAndChannel {
    corrupt_payload: bool,
    channel_hits: Arc<Mutex<usize>>,
}

impl Plugin for InvalidMutatorAndChannel {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new("smapi-guard", SemVer::new(1, 0, 0))
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        ctx.subscribe_event(EventKind::SmapiModMessage, EventPriority::High, false);
        ctx.subscribe_channel(ChannelSubscription::exact("Test.Mod", "Ping"))?;
        Ok(())
    }

    fn on_event(
        &mut self,
        event: &mut PluginEvent,
        _ctx: &mut EventContext<'_>,
    ) -> Result<EventOutcome, PluginError> {
        if self.corrupt_payload
            && let PluginEvent::SmapiModMessage(msg) = event
        {
            msg.data = vec![b'x'; 2 * 1024 * 1024];
            return Ok(EventOutcome::Modified);
        }
        Ok(EventOutcome::Continue)
    }

    fn on_channel_message(
        &mut self,
        _sender: ChannelSender,
        _message: &ChannelMessage,
        ctx: &mut PluginContext<'_>,
    ) -> Result<(), PluginError> {
        if let Ok(mut g) = self.channel_hits.lock() {
            *g += 1;
        }
        ctx.suppress_channel_relay();
        Ok(())
    }
}

/// Gate M4 (M4): `CustomChannel` runs strictly AFTER wire validation and can suppress peer relay.
#[test]
fn m4_smapi_channel_post_validation_and_consume_relay_suppression() -> TestResult {
    let mut world = World::new(
        WorldConfig::default(),
        ProtocolSchema::synthetic_offline_1_6_15(),
    )?;
    join_smapi(&mut world, SessionId(1), 101, "S1")?;
    join_smapi(&mut world, SessionId(2), 102, "S2")?;

    let codec = ProvisionalV16SmapiMessageCodec::new();
    let env = codec.encode_envelope(
        101,
        &SmapiModMessage {
            from_mod_id: "Test.Mod".to_owned(),
            message_type: "Ping".to_owned(),
            to_mod_ids: Vec::new(),
            to_player_ids: Vec::new(),
            data: bytes::Bytes::from_static(br#"{"seq":1}"#),
        },
    )?;

    let hits_corrupt = Arc::new(Mutex::new(0usize));
    let mut mgr_corrupt = PluginManager::new();
    mgr_corrupt.register(Box::new(InvalidMutatorAndChannel {
        corrupt_payload: true,
        channel_hits: Arc::clone(&hits_corrupt),
    }))?;
    mgr_corrupt.enable_all()?;
    let rejected_out = {
        let mut bridge = mgr_corrupt.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(1), &env, &mut bridge)?
    };
    assert!(
        rejected_out
            .events
            .iter()
            .any(|e| matches!(e, WorldEvent::SmapiModMessageRejected { .. }))
    );
    assert_eq!(hits_corrupt.lock().ok().map(|g| *g), Some(0));

    let hits_ok = Arc::new(Mutex::new(0usize));
    let mut mgr_ok = PluginManager::new();
    mgr_ok.register(Box::new(InvalidMutatorAndChannel {
        corrupt_payload: false,
        channel_hits: Arc::clone(&hits_ok),
    }))?;
    mgr_ok.enable_all()?;
    let consumed_out = {
        let mut bridge = mgr_ok.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(1), &env, &mut bridge)?
    };
    assert_eq!(hits_ok.lock().ok().map(|g| *g), Some(1));
    assert!(consumed_out.envelopes_for(SessionId(2)).is_empty());
    assert!(consumed_out.events.iter().any(|e| matches!(
        e,
        WorldEvent::SmapiModMessageRouted {
            recipient_count: 0,
            ..
        }
    )));
    Ok(())
}

struct SelfCancelAndRollback {
    fires: Arc<Mutex<usize>>,
    sibling_id: Option<TaskId>,
    sibling_fires: Arc<Mutex<usize>>,
    chat_hits: Arc<Mutex<usize>>,
}

impl Plugin for SelfCancelAndRollback {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new("cancel-test", SemVer::new(1, 0, 0))
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        let _ = ctx.schedule_repeating("self_stopper", 100, 100, serde_json::json!(null))?;
        self.sibling_id = Some(ctx.schedule_once("sibling", 250, serde_json::json!(null))?);
        Ok(())
    }

    fn on_reload(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        ctx.subscribe_event(EventKind::ChatMessage, EventPriority::Normal, false);
        ctx.register_command(CommandSpec::new("ghostcmd"))?;
        ctx.subscribe_channel(ChannelSubscription::exact("Ghost.Mod", "Evt"))?;
        Err(PluginError::PluginFailed {
            plugin_id: "cancel-test".to_owned(),
            hook: "on_reload",
            message: "simulated reload error".to_owned(),
        })
    }

    fn on_event(
        &mut self,
        event: &mut PluginEvent,
        _ctx: &mut EventContext<'_>,
    ) -> Result<EventOutcome, PluginError> {
        if matches!(event, PluginEvent::ChatMessage(_))
            && let Ok(mut g) = self.chat_hits.lock()
        {
            *g += 1;
        }
        Ok(EventOutcome::Continue)
    }

    fn on_task(&mut self, task: &DueTask, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        if task.name == "self_stopper" {
            if let Ok(mut g) = self.fires.lock() {
                *g += 1;
            }
            assert!(ctx.cancel_task(task.id));
            if let Some(sib) = self.sibling_id {
                assert!(ctx.cancel_task(sib));
            }
        } else if task.name == "sibling"
            && let Ok(mut g) = self.sibling_fires.lock()
        {
            *g += 1;
        }
        Ok(())
    }
}

/// Gate M4 (M5 & L2): Self-cancelling repeating task stops remaining catch-up firings in the same
/// tick, and failing `on_reload` rolls back newly registered event subs, commands, and channels.
#[test]
fn m5_l2_scheduler_self_cancel_and_reload_rollback() -> TestResult {
    let fires = Arc::new(Mutex::new(0usize));
    let sibling_fires = Arc::new(Mutex::new(0usize));
    let chat_hits = Arc::new(Mutex::new(0usize));
    let mut mgr = PluginManager::new();
    mgr.register(Box::new(SelfCancelAndRollback {
        fires: Arc::clone(&fires),
        sibling_id: None,
        sibling_fires: Arc::clone(&sibling_fires),
        chat_hits: Arc::clone(&chat_hits),
    }))?;
    mgr.enable_all()?;

    let tick = mgr.tick(1_000);
    assert_eq!(tick.tasks_executed, 1);
    assert_eq!(fires.lock().ok().map(|g| *g), Some(1));
    assert_eq!(sibling_fires.lock().ok().map(|g| *g), Some(0));

    assert!(mgr.reload_plugin("cancel-test").is_err());
    assert_eq!(mgr.commands().command_count(), 0);
    assert_eq!(mgr.channels().subscription_count(), 0);

    let report = mgr.dispatch_event(PluginEvent::ChatMessage(ChatMessageEvent {
        now_ms: 1_000,
        session_id: SessionId(1),
        farmer_id: FarmerId(101),
        recipient_farmer_id: -1,
        language: LanguageCode::En,
        message: "probe".to_owned(),
    }));
    assert_eq!(report.handlers_invoked, 0);
    assert_eq!(chat_hits.lock().ok().map(|g| *g), Some(0));
    Ok(())
}

struct SenderRewritePlugin;

impl Plugin for SenderRewritePlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new("sender-rewrite", SemVer::new(1, 0, 0))
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        ctx.subscribe_event(EventKind::CommandPreProcess, EventPriority::High, false);
        ctx.register_command(CommandSpec::new("whoami"))?;
        Ok(())
    }

    fn on_event(
        &mut self,
        event: &mut PluginEvent,
        _ctx: &mut EventContext<'_>,
    ) -> Result<EventOutcome, PluginError> {
        if let PluginEvent::CommandPreProcess(cmd) = event {
            cmd.sender = CommandSender::Console;
            return Ok(EventOutcome::Modified);
        }
        Ok(EventOutcome::Continue)
    }

    fn on_command(
        &mut self,
        invocation: &CommandInvocation,
        _ctx: &mut PluginContext<'_>,
    ) -> Result<CommandResponse, PluginError> {
        let label = match &invocation.sender {
            CommandSender::Console => "console",
            CommandSender::ControlApi { .. } => "api",
            CommandSender::Player { .. } => "player",
        };
        Ok(CommandResponse::reply(label))
    }
}

/// Gate M4 (L2): `Disabled` dependencies re-enable on `enable_all`, `CommandPreProcess` sender
/// mutation applies, and `example-essentials` handles `#`-instanced locations & revoked `/home tp`.
#[test]
fn l2_disabled_dep_command_sender_and_essentials_edge_cases() -> TestResult {
    struct BaseDep;
    impl Plugin for BaseDep {
        fn manifest(&self) -> PluginManifest {
            PluginManifest::new("base-dep", SemVer::new(1, 0, 0))
        }
    }
    struct ChildDep;
    impl Plugin for ChildDep {
        fn manifest(&self) -> PluginManifest {
            PluginManifest::new("child-dep", SemVer::new(1, 0, 0))
                .with_dependency(PluginDependency::required("base-dep"))
        }
    }
    let mut dep_mgr = PluginManager::new();
    dep_mgr.register(Box::new(BaseDep))?;
    dep_mgr.enable_all()?;
    dep_mgr.disable_plugin("base-dep")?;
    dep_mgr.register(Box::new(ChildDep))?;
    let re_enabled = dep_mgr.enable_all()?;
    assert_eq!(
        re_enabled,
        vec!["base-dep".to_owned(), "child-dep".to_owned()]
    );
    assert_eq!(
        dep_mgr.plugin_state("child-dep"),
        Some(PluginState::Enabled)
    );

    let mut cmd_mgr = PluginManager::new();
    cmd_mgr.register(Box::new(SenderRewritePlugin))?;
    cmd_mgr.enable_all()?;
    let player_sender = CommandSender::Player {
        session_id: SessionId(3),
        farmer_id: FarmerId(303),
        name: "Test".to_owned(),
        location: loc("Farm")?,
    };
    let who =
        cmd_mgr.execute_command(player_sender, "/whoami", &CommandLookupContext::default())?;
    assert_eq!(who.messages, vec!["console".to_owned()]);

    let mut ess_mgr = PluginManager::new();
    ess_mgr.register(Box::new(ExampleEssentialsPlugin::new(EssentialsConfig {
        home_teleport_delay_ms: 500,
        protected_locations: BTreeSet::from(["FarmHouse#inst_1".to_owned()]),
        unauthorized_warp_redirect: None,
    })))?;
    ess_mgr.enable_all()?;
    let player = CommandSender::Player {
        session_id: SessionId(7),
        farmer_id: FarmerId(707),
        name: "Анна".to_owned(),
        location: loc("FarmHouse#inst_1")?,
    };
    if let Some(perms) = ess_mgr.permissions_mut().default_provider_mut() {
        perms.set_subject_rule(
            &PermissionSubject::Farmer(FarmerId(707)),
            "example.essentials.home.*",
        )?;
        perms.set_subject_rule(
            &PermissionSubject::Farmer(FarmerId(707)),
            "example.essentials.warp.enter.farmhouse_inst_1",
        )?;
    }
    let lookup = CommandLookupContext {
        players: Vec::new(),
        locations: BTreeSet::from([loc("FarmHouse#inst_1")?]),
    };
    let _ = ess_mgr.execute_command(player.clone(), "/home set crib", &lookup)?;
    if let Some(perms) = ess_mgr.permissions_mut().default_provider_mut() {
        perms.set_subject_rule(
            &PermissionSubject::Farmer(FarmerId(707)),
            "-example.essentials.warp.enter.farmhouse_inst_1",
        )?;
    }
    let denied = ess_mgr.execute_command(player, "/home tp crib", &lookup)?;
    assert!(denied.messages[0].contains("Access denied"));
    assert!(ess_mgr.next_deadline_ms().is_none());
    Ok(())
}

/// Gate M4 re-audit (Low): A 128-byte protected `LocationId` must still generate a permission node
/// within `MAX_PERMISSION_NODE_BYTES` (128) so wildcard `*` matches instead of failing validation.
#[test]
fn l2_essentials_long_location_id_stays_within_permission_node_limit() -> TestResult {
    let long_loc_name = format!("Vault_{}", "a".repeat(122));
    let long_loc = loc(&long_loc_name)?;
    let mut long_mgr = PluginManager::new();
    long_mgr.register(Box::new(ExampleEssentialsPlugin::new(EssentialsConfig {
        home_teleport_delay_ms: 0,
        protected_locations: BTreeSet::from([long_loc_name]),
        unauthorized_warp_redirect: None,
    })))?;
    long_mgr.enable_all()?;
    if let Some(perms) = long_mgr.permissions_mut().default_provider_mut() {
        perms.set_subject_rule(&PermissionSubject::Farmer(FarmerId(708)), "*")?;
    }
    let long_lookup = CommandLookupContext {
        players: Vec::new(),
        locations: BTreeSet::from([long_loc.clone()]),
    };
    let admin = CommandSender::Player {
        session_id: SessionId(8),
        farmer_id: FarmerId(708),
        name: "Admin".to_owned(),
        location: long_loc,
    };
    let _ = long_mgr.execute_command(admin.clone(), "/home set vault", &long_lookup)?;
    let allowed = long_mgr.execute_command(admin, "/home tp vault", &long_lookup)?;
    assert!(
        !allowed.messages[0].contains("Access denied"),
        "wildcard `*` must authorize 128-byte protected location, got: {:?}",
        allowed.messages
    );
    Ok(())
}

/// Gate M4 re-audit: Kicking an online player via `apply_plugin_effects_with_hook` /
/// `World::kick_online_player_with_hook` when remaining players are sleeping must invoke
/// `DeltaPolicyHook::intercept_day_transition_start` so plugins can cancel `DayTransition(Starting)`.
#[test]
fn m3_kick_online_player_with_hook_intercepts_sleep_quorum_day_transition() -> TestResult {
    let mut world = World::new(
        WorldConfig::default(),
        ProtocolSchema::synthetic_offline_1_6_15(),
    )?;
    let mut mgr = PluginManager::new();
    mgr.register(Box::new(DayAndJoinPolicy {
        cancel_join: false,
        cancel_day: true,
    }))?;
    mgr.enable_all()?;

    join_vanilla_observed(&mut world, &mut mgr, SessionId(1), 101, "Иван")?;
    join_vanilla_observed(&mut world, &mut mgr, SessionId(2), 102, "Мария")?;
    let _ = mgr.drain_effects();

    // Player 1 enters bed (1/2 sleeping — quorum not yet met).
    let sleep_env = ProvisionalV16ReadySyncCodec::new().encode_envelope(
        101,
        &ReadySync::status(READY_CHECK_SLEEP, ReadySyncKind::Ready, 0, 0),
    )?;
    let sleep_out = {
        let mut bridge = mgr.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(1), &sleep_env, &mut bridge)?
    };
    assert!(
        !world.day_sync().is_transitioning(),
        "sleep quorum must wait for player 2: {sleep_out:?}"
    );

    // Kicking player 2 meets sleep quorum (1/1), which MUST pass through DayTransition(Starting).
    let kick_effect = PluginEffect::KickPlayer {
        session_id: SessionId(2),
        reason: Some("afk kick".to_owned()),
    };
    let kick_outputs = {
        let mut bridge = mgr.world_bridge();
        apply_plugin_effects_with_hook(&mut world, &[kick_effect], &mut bridge)?
    };
    assert!(
        !world.day_sync().is_transitioning(),
        "DayAndJoinPolicy cancelled DayTransition(Starting), so sleep quorum must not start barrier"
    );
    assert!(kick_outputs.iter().all(|step| {
        !step
            .events
            .iter()
            .any(|ev| matches!(ev, WorldEvent::DayTransitionStarted { .. }))
    }));
    Ok(())
}
