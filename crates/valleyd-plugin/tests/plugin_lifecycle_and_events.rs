//! TDD integration tests for `M4.1`:
//! - Plugin manifest validation, API version checks, topological dependency resolution & cycle
//!   detection, full lifecycle (`on_load`/`on_enable`/`on_reload`/`on_disable`), reverse-order
//!   shutdown, cascading disable, error isolation, and automatic resource cleanup.
//! - `EventBus` 6-level priority chain (`Lowest..=Monitor`), `ignore_cancelled`, `Cancel`,
//!   `Uncancel`, `Modify`, strict read-only `Monitor` invariant (mutation/cancel rollback +
//!   telemetry), and mid-chain error isolation with partial-mutation rollback.
//! - End-to-end integration with `valleyd_world::World` via `WorldEventBridge` (`DeltaPolicyHook`)
//!   for `FarmerDelta`, `LocationDelta`, `LocationMessage`, `WarpFarmer`, `ChatMessage` (Cyrillic
//!   `LanguageCode::Ru`), `MoneyChange`, `DayTransition`, and `apply_plugin_effects`.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use sdv_protocol::chat::{
    ChatMessage, ChatMessageCodec, LanguageCode, PUBLIC_RECIPIENT_ID, ProvisionalV16ChatCodec,
};
use sdv_protocol::envelope::{MessageType, OutgoingMessage};
use sdv_protocol::handshake::Season;
use sdv_protocol::mock_client::{MockClient, MockClientConfig};
use sdv_protocol::netcode::{
    NetFieldValue, NetFieldsDelta, NetFieldsDeltaCodec, ProvisionalV16NetFieldsDeltaCodec,
};
use sdv_protocol::packets::{
    FacingDirection, LocationDeltaPacket, LocationDeltaPacketCodec, LocationMessage,
    LocationMessageCodec, LocationMessagePayload, ProvisionalV16LocationDeltaCodec,
    ProvisionalV16LocationMessageCodec, ProvisionalV16WarpFarmerCodec, WarpFarmer, WarpFarmerCodec,
};
use sdv_protocol::schema::ProtocolSchema;
use valleyd_plugin::{
    ChannelSubscription, ChatMessageEvent, ChatTarget, CommandSpec, DayTransitionEvent,
    DayTransitionEventPhase, EventContext, EventKind, EventOutcome, EventPriority,
    LocationMessageData, MoneyChangeEvent, PLUGIN_API_VERSION, Plugin, PluginApiVersion,
    PluginContext, PluginDependency, PluginEffect, PluginError, PluginEvent, PluginManager,
    PluginManifest, PluginState, SemVer, apply_plugin_effects, resolve_load_order,
};
use valleyd_world::{
    DEFAULT_VIRTUAL_HOST_LOCATION, DeltaRejectReason, FARMER_TYPE, FarmerId, GAME_LOCATION_TYPE,
    LocationDefinition, LocationId, PersistedNetFieldValue, SessionId, WarpRejectReason, World,
    WorldConfig, WorldDate, WorldEvent,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn loc(name: &str) -> Result<LocationId, Box<dyn std::error::Error>> {
    Ok(LocationId::new(name)?)
}

fn push_log(log: &Arc<Mutex<Vec<String>>>, entry: impl Into<String>) {
    if let Ok(mut guard) = log.lock() {
        guard.push(entry.into());
    }
}

fn read_log(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    log.lock().map(|g| g.clone()).unwrap_or_default()
}

struct LifecycleProbePlugin {
    manifest: PluginManifest,
    log: Arc<Mutex<Vec<String>>>,
    fail_on_enable: bool,
    fail_on_reload: bool,
    register_resources: bool,
}

impl LifecycleProbePlugin {
    fn new(manifest: PluginManifest, log: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            manifest,
            log,
            fail_on_enable: false,
            fail_on_reload: false,
            register_resources: false,
        }
    }
}

impl Plugin for LifecycleProbePlugin {
    fn manifest(&self) -> PluginManifest {
        self.manifest.clone()
    }

    fn on_load(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        push_log(&self.log, format!("load:{}", ctx.plugin_id()));
        Ok(())
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        push_log(&self.log, format!("enable:{}", ctx.plugin_id()));
        if self.register_resources {
            ctx.subscribe_event(EventKind::ChatMessage, EventPriority::Normal, false);
            ctx.register_command(CommandSpec::new(format!("cmd_{}", self.manifest.id)))?;
            let _ = ctx.schedule_repeating("heartbeat", 1_000, 1_000, serde_json::json!({}))?;
            ctx.subscribe_channel(ChannelSubscription::exact("Demo.Mod", "Ping"))?;
        }
        if self.fail_on_enable {
            return Err(PluginError::PluginFailed {
                plugin_id: self.manifest.id.clone(),
                hook: "on_enable",
                message: "simulated enable failure".to_owned(),
            });
        }
        Ok(())
    }

    fn on_reload(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        push_log(&self.log, format!("reload:{}", ctx.plugin_id()));
        if self.fail_on_reload {
            return Err(PluginError::PluginFailed {
                plugin_id: self.manifest.id.clone(),
                hook: "on_reload",
                message: "simulated reload failure".to_owned(),
            });
        }
        Ok(())
    }

    fn on_disable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        push_log(&self.log, format!("disable:{}", ctx.plugin_id()));
        Ok(())
    }
}

#[test]
fn manifest_dependency_resolution_handles_topology_cycles_and_api_versions() -> TestResult {
    let base = PluginManifest::new("core-lib", SemVer::new(1, 2, 0));
    let mid = PluginManifest::new("mid-plugin", SemVer::new(1, 0, 0)).with_dependency(
        PluginDependency::required("core-lib").with_min_version(SemVer::new(1, 1, 0)),
    );
    let top = PluginManifest::new("top-plugin", SemVer::new(0, 5, 0))
        .with_dependency(PluginDependency::required("mid-plugin"))
        .with_dependency(PluginDependency::optional("absent-optional"));

    let order = resolve_load_order(&[top, base, mid], PLUGIN_API_VERSION)?;
    assert_eq!(order, vec!["core-lib", "mid-plugin", "top-plugin"]);

    let bad_major = PluginManifest::new("future-plugin", SemVer::new(1, 0, 0))
        .with_api_version(PluginApiVersion::new(2, 0));
    assert!(matches!(
        resolve_load_order(&[bad_major], PLUGIN_API_VERSION),
        Err(PluginError::IncompatibleApiVersion { .. })
    ));

    let bad_minor = PluginManifest::new("newer-minor", SemVer::new(1, 0, 0))
        .with_api_version(PluginApiVersion::new(1, 5));
    assert!(matches!(
        resolve_load_order(&[bad_minor], PLUGIN_API_VERSION),
        Err(PluginError::IncompatibleApiVersion { .. })
    ));

    let missing_dep = PluginManifest::new("orphan", SemVer::new(1, 0, 0))
        .with_dependency(PluginDependency::required("ghost"));
    assert!(matches!(
        resolve_load_order(&[missing_dep], PLUGIN_API_VERSION),
        Err(PluginError::MissingDependency { .. })
    ));

    let old_base = PluginManifest::new("base", SemVer::new(1, 0, 0));
    let needy = PluginManifest::new("needy", SemVer::new(1, 0, 0))
        .with_dependency(PluginDependency::required("base").with_min_version(SemVer::new(2, 0, 0)));
    assert!(matches!(
        resolve_load_order(&[old_base, needy], PLUGIN_API_VERSION),
        Err(PluginError::IncompatibleDependencyVersion { .. })
    ));

    let a = PluginManifest::new("a", SemVer::new(1, 0, 0))
        .with_dependency(PluginDependency::required("c"));
    let b = PluginManifest::new("b", SemVer::new(1, 0, 0))
        .with_dependency(PluginDependency::required("a"));
    let c = PluginManifest::new("c", SemVer::new(1, 0, 0))
        .with_dependency(PluginDependency::required("b"));
    assert!(matches!(
        resolve_load_order(&[a, b, c], PLUGIN_API_VERSION),
        Err(PluginError::DependencyCycle { .. })
    ));
    Ok(())
}

#[test]
fn lifecycle_order_cascading_disable_resource_cleanup_and_error_isolation() -> TestResult {
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut manager = PluginManager::new();

    let mut base = LifecycleProbePlugin::new(
        PluginManifest::new("base", SemVer::new(1, 0, 0)),
        Arc::clone(&log),
    );
    base.register_resources = true;

    let dependent = LifecycleProbePlugin::new(
        PluginManifest::new("dependent", SemVer::new(1, 0, 0))
            .with_dependency(PluginDependency::required("base")),
        Arc::clone(&log),
    );

    let mut flaky = LifecycleProbePlugin::new(
        PluginManifest::new("flaky", SemVer::new(1, 0, 0)),
        Arc::clone(&log),
    );
    flaky.fail_on_enable = true;
    flaky.register_resources = true;

    let mut healthy_reload = LifecycleProbePlugin::new(
        PluginManifest::new("reloader", SemVer::new(1, 0, 0)),
        Arc::clone(&log),
    );
    healthy_reload.fail_on_reload = true;

    manager.register(Box::new(dependent))?;
    manager.register(Box::new(flaky))?;
    manager.register(Box::new(base))?;
    manager.register(Box::new(healthy_reload))?;

    assert_eq!(
        manager.load_all()?,
        vec!["base", "dependent", "flaky", "reloader"]
    );
    assert_eq!(manager.enable_all()?, vec!["base", "dependent", "reloader"]);
    assert_eq!(manager.plugin_state("flaky"), Some(PluginState::Failed));
    assert_eq!(
        manager
            .plugin_telemetry("flaky")
            .map(|t| t.lifecycle_errors),
        Some(1)
    );
    assert_eq!(manager.scheduler().plugin_task_count("flaky"), 0);
    assert_eq!(manager.scheduler().plugin_task_count("base"), 1);

    assert!(manager.reload_plugin("reloader").is_err());
    manager.reload_plugin("base")?;

    let disabled = manager.disable_plugin("base")?;
    assert_eq!(disabled, vec!["dependent", "base"]);
    assert_eq!(manager.scheduler().plugin_task_count("base"), 0);
    assert_eq!(manager.commands().command_count(), 0);
    assert_eq!(manager.channels().subscription_count(), 0);

    let trace = read_log(&log);
    assert!(
        trace.iter().position(|e| e == "disable:dependent")
            < trace.iter().position(|e| e == "disable:base")
    );
    Ok(())
}

type EventActionFn = Box<
    dyn FnMut(&mut PluginEvent, &mut EventContext<'_>) -> Result<EventOutcome, PluginError> + Send,
>;

struct EventProbePlugin {
    id: String,
    kind: EventKind,
    priority: EventPriority,
    ignore_cancelled: bool,
    action: EventActionFn,
}

impl Plugin for EventProbePlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new(&self.id, SemVer::new(1, 0, 0))
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        ctx.subscribe_event(self.kind, self.priority, self.ignore_cancelled);
        Ok(())
    }

    fn on_event(
        &mut self,
        event: &mut PluginEvent,
        ctx: &mut EventContext<'_>,
    ) -> Result<EventOutcome, PluginError> {
        (self.action)(event, ctx)
    }
}

fn register_chat_probe(
    manager: &mut PluginManager,
    id: &str,
    priority: EventPriority,
    ignore_cancelled: bool,
    action: EventActionFn,
) -> Result<(), PluginError> {
    manager.register(Box::new(EventProbePlugin {
        id: id.to_owned(),
        kind: EventKind::ChatMessage,
        priority,
        ignore_cancelled,
        action,
    }))
}

fn register_early_priorities(
    manager: &mut PluginManager,
    order: &Arc<Mutex<Vec<String>>>,
) -> Result<(), PluginError> {
    let l1 = Arc::clone(order);
    register_chat_probe(
        manager,
        "p-lowest",
        EventPriority::Lowest,
        false,
        Box::new(move |ev, _| {
            push_log(&l1, "lowest");
            if let PluginEvent::ChatMessage(chat) = ev {
                chat.message.push_str(" [lowest]");
            }
            Ok(EventOutcome::Modified)
        }),
    )?;
    let l2 = Arc::clone(order);
    register_chat_probe(
        manager,
        "p-low-crash",
        EventPriority::Low,
        false,
        Box::new(move |ev, _| {
            push_log(&l2, "low-crash");
            if let PluginEvent::ChatMessage(chat) = ev {
                chat.message = "CORRUPTED".to_owned();
            }
            Err(PluginError::PluginFailed {
                plugin_id: "p-low-crash".to_owned(),
                hook: "on_event",
                message: "boom".to_owned(),
            })
        }),
    )?;
    let l3 = Arc::clone(order);
    register_chat_probe(
        manager,
        "p-normal-cancel",
        EventPriority::Normal,
        false,
        Box::new(move |_, _| {
            push_log(&l3, "normal-cancel");
            Ok(EventOutcome::Cancel {
                reason: "muted".to_owned(),
            })
        }),
    )
}

fn register_late_priorities(
    manager: &mut PluginManager,
    order: &Arc<Mutex<Vec<String>>>,
) -> Result<(), PluginError> {
    let l4 = Arc::clone(order);
    register_chat_probe(
        manager,
        "p-high-skip",
        EventPriority::High,
        true,
        Box::new(move |_, _| {
            push_log(&l4, "high-skip-SHOULD-NOT-RUN");
            Ok(EventOutcome::Continue)
        }),
    )?;
    let l5 = Arc::clone(order);
    register_chat_probe(
        manager,
        "p-highest-override",
        EventPriority::Highest,
        false,
        Box::new(move |ev, ctx| {
            push_log(&l5, format!("highest:cancelled={}", ctx.is_cancelled()));
            if let PluginEvent::ChatMessage(chat) = ev {
                chat.message = format!("Привет: {}", chat.message);
                chat.language = LanguageCode::En;
            }
            Ok(EventOutcome::Uncancel)
        }),
    )?;
    let l6 = Arc::clone(order);
    register_chat_probe(
        manager,
        "p-monitor-bad",
        EventPriority::Monitor,
        false,
        Box::new(move |ev, _| {
            push_log(&l6, "monitor-bad");
            if let PluginEvent::ChatMessage(chat) = ev {
                chat.message = "HACKED_BY_MONITOR".to_owned();
            }
            Ok(EventOutcome::Cancel {
                reason: "illegal monitor cancel".to_owned(),
            })
        }),
    )?;
    let l7 = Arc::clone(order);
    register_chat_probe(
        manager,
        "p-monitor-good",
        EventPriority::Monitor,
        false,
        Box::new(move |ev, ctx| {
            if let PluginEvent::ChatMessage(chat) = ev {
                push_log(
                    &l7,
                    format!(
                        "monitor-good:cancelled={}:lang={:?}:msg={}",
                        ctx.is_cancelled(),
                        chat.language,
                        chat.message
                    ),
                );
            }
            Ok(EventOutcome::Continue)
        }),
    )
}

#[test]
fn event_bus_enforces_six_priorities_cancel_modify_monitor_invariant_and_error_isolation()
-> TestResult {
    let order = Arc::new(Mutex::new(Vec::<String>::new()));
    let mut manager = PluginManager::new();
    register_early_priorities(&mut manager, &order)?;
    register_late_priorities(&mut manager, &order)?;
    manager.load_all()?;
    manager.enable_all()?;

    let report = manager.dispatch_event(PluginEvent::ChatMessage(ChatMessageEvent {
        now_ms: 100,
        session_id: SessionId(1),
        farmer_id: FarmerId(101),
        recipient_farmer_id: PUBLIC_RECIPIENT_ID,
        language: LanguageCode::En,
        message: "hello".to_owned(),
    }));

    assert!(!report.cancelled);
    assert!(report.modified);
    assert_eq!(report.handler_errors, 1);
    assert_eq!(report.monitor_violations, 1);

    let PluginEvent::ChatMessage(final_chat) = report.event else {
        return Err("expected ChatMessage event".into());
    };
    assert_eq!(final_chat.message, "Привет: hello [lowest]");
    assert_eq!(final_chat.language, LanguageCode::Ru);
    assert_eq!(
        manager
            .plugin_telemetry("p-low-crash")
            .map(|t| t.event_errors),
        Some(1)
    );
    assert_eq!(
        manager
            .plugin_telemetry("p-monitor-bad")
            .map(|t| t.monitor_violations),
        Some(1)
    );
    assert_eq!(
        read_log(&order),
        vec![
            "lowest",
            "low-crash",
            "normal-cancel",
            "highest:cancelled=true",
            "monitor-bad",
            "monitor-good:cancelled=false:lang=Ru:msg=Привет: hello [lowest]",
        ]
    );
    Ok(())
}

fn setup_two_player_world() -> Result<(World, ProtocolSchema), Box<dyn std::error::Error>> {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let config = WorldConfig::default().with_initial_locations(vec![
        LocationDefinition::outdoors(loc("Farm")?),
        LocationDefinition::outdoors(loc("Town")?),
        LocationDefinition::outdoors(loc("Beach")?),
    ]);
    let mut world = World::new(config, schema.clone())?;
    for (sid, fid, name) in [(SessionId(1), 101, "Alice"), (SessionId(2), 102, "Bob")] {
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
    }
    Ok((world, schema))
}

fn build_location_delta_env(
    schema: &ProtocolSchema,
    farmer_id: i64,
    bytes: &'static [u8],
) -> Result<OutgoingMessage, Box<dyn std::error::Error>> {
    let mut ldelta = NetFieldsDelta::new(GAME_LOCATION_TYPE);
    ldelta.set_field(
        schema,
        "objects",
        NetFieldValue::Opaque(Bytes::from_static(bytes)),
    )?;
    let lpkt = LocationDeltaPacket::new(
        "Farm",
        false,
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(schema, &ldelta)?,
    );
    Ok(ProvisionalV16LocationDeltaCodec::new().encode_envelope(farmer_id, &lpkt)?)
}

#[test]
fn world_bridge_handles_farmer_and_location_delta_cancel_and_modify() -> TestResult {
    let (mut world, schema) = setup_two_player_world()?;
    let mut manager = PluginManager::new();
    manager.register(Box::new(EventProbePlugin {
        id: "no-sit-modifier".to_owned(),
        kind: EventKind::FarmerDeltaValidate,
        priority: EventPriority::Normal,
        ignore_cancelled: false,
        action: Box::new(|ev, _| {
            if let PluginEvent::FarmerDeltaValidate(f) = ev {
                for ch in &mut f.delta.changes {
                    if ch.name.eq_ignore_ascii_case("isSitting") {
                        ch.value = PersistedNetFieldValue::Bool(false);
                    }
                }
            }
            Ok(EventOutcome::Modified)
        }),
    }))?;
    manager.register(Box::new(EventProbePlugin {
        id: "loc-guard".to_owned(),
        kind: EventKind::LocationDeltaValidate,
        priority: EventPriority::Normal,
        ignore_cancelled: false,
        action: Box::new(|ev, _| {
            if let PluginEvent::LocationDeltaValidate(l) = ev {
                for ch in &mut l.delta.changes {
                    if let PersistedNetFieldValue::Opaque(hex) = &mut ch.value {
                        if hex.starts_with("de") {
                            return Ok(EventOutcome::Cancel {
                                reason: "protected tile".to_owned(),
                            });
                        }
                        if hex == "aa" {
                            *hex = "bb".to_owned();
                            return Ok(EventOutcome::Modified);
                        }
                    }
                }
            }
            Ok(EventOutcome::Continue)
        }),
    }))?;
    manager.load_all()?;
    manager.enable_all()?;

    let mut fdelta = NetFieldsDelta::new(FARMER_TYPE);
    fdelta.set_field(&schema, "isSitting", NetFieldValue::Bool(true))?;
    let f_env = OutgoingMessage::new(
        MessageType::FarmerDelta,
        101,
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(&schema, &fdelta)?,
    );
    let out = {
        let mut bridge = manager.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(1), &f_env, &mut bridge)?
    };
    assert_eq!(
        world.player_by_session(SessionId(1)).map(|p| p.is_sitting),
        Some(false)
    );
    assert!(!out.envelopes_for(SessionId(1)).is_empty());
    assert!(!out.envelopes_for(SessionId(2)).is_empty());

    let lenv_bad = build_location_delta_env(&schema, 101, &[0xde])?;
    let out_bad = {
        let mut bridge = manager.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(1), &lenv_bad, &mut bridge)?
    };
    assert!(out_bad.events.iter().any(|e| matches!(
        e,
        WorldEvent::DeltaRejected {
            reason: DeltaRejectReason::RejectedByPolicy { reason },
            ..
        } if reason == "protected tile"
    )));

    let lenv_mod = build_location_delta_env(&schema, 101, &[0xaa])?;
    let out_mod = {
        let mut bridge = manager.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(1), &lenv_mod, &mut bridge)?
    };
    let peer_pkt = ProvisionalV16LocationDeltaCodec::new()
        .decode_envelope(out_mod.envelopes_for(SessionId(2))[0])?;
    let peer_delta = ProvisionalV16NetFieldsDeltaCodec::new().decode_delta_from_bytes(
        &schema,
        GAME_LOCATION_TYPE,
        &peer_pkt.delta_payload,
    )?;
    assert_eq!(
        peer_delta.changes[0].value,
        NetFieldValue::Opaque(Bytes::from_static(&[0xbb]))
    );
    Ok(())
}

#[test]
fn world_bridge_handles_location_message_and_chat_modify_cancel() -> TestResult {
    let (mut world, _schema) = setup_two_player_world()?;
    let mut manager = PluginManager::new();
    manager.register(Box::new(EventProbePlugin {
        id: "chat-prefix".to_owned(),
        kind: EventKind::ChatMessage,
        priority: EventPriority::Normal,
        ignore_cancelled: false,
        action: Box::new(|ev, _| {
            if let PluginEvent::ChatMessage(c) = ev {
                if c.message == "forbidden" {
                    return Ok(EventOutcome::Cancel {
                        reason: "blocked word".to_owned(),
                    });
                }
                c.message = format!("[Чат] {}", c.message);
                return Ok(EventOutcome::Modified);
            }
            Ok(EventOutcome::Continue)
        }),
    }))?;
    manager.register(Box::new(EventProbePlugin {
        id: "loc-msg-mod".to_owned(),
        kind: EventKind::LocationMessage,
        priority: EventPriority::Normal,
        ignore_cancelled: false,
        action: Box::new(|ev, _| {
            if let PluginEvent::LocationMessage(m) = ev
                && let LocationMessageData::Scoped { body } = &mut m.payload
            {
                if body.as_slice() == b"deny" {
                    return Ok(EventOutcome::Cancel {
                        reason: "denied loc msg".to_owned(),
                    });
                }
                *body = b"rewritten".to_vec();
                return Ok(EventOutcome::Modified);
            }
            Ok(EventOutcome::Continue)
        }),
    }))?;
    manager.load_all()?;
    manager.enable_all()?;

    let lm_mod = ProvisionalV16LocationMessageCodec::new().encode_envelope(
        101,
        &LocationMessage::scoped("Farm", false, Bytes::from_static(b"orig")),
    )?;
    let lm_out = {
        let mut bridge = manager.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(1), &lm_mod, &mut bridge)?
    };
    let routed_lm = ProvisionalV16LocationMessageCodec::new()
        .decode_envelope(lm_out.envelopes_for(SessionId(2))[0])?;
    assert_eq!(
        routed_lm.payload,
        LocationMessagePayload::Scoped {
            location_name: "Farm".to_owned(),
            is_structure: false,
            body: Bytes::from_static(b"rewritten"),
        }
    );

    let chat_env = ProvisionalV16ChatCodec::new().encode_envelope(
        101,
        &ChatMessage::with_language(PUBLIC_RECIPIENT_ID, LanguageCode::En, "hi"),
    )?;
    let chat_out = {
        let mut bridge = manager.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(1), &chat_env, &mut bridge)?
    };
    let bob_chat =
        ProvisionalV16ChatCodec::new().decode_envelope(chat_out.envelopes_for(SessionId(2))[0])?;
    assert_eq!(bob_chat.message, "[Чат] hi");
    assert_eq!(bob_chat.language, LanguageCode::Ru);

    let blocked_chat =
        ProvisionalV16ChatCodec::new().encode_envelope(101, &ChatMessage::public("forbidden"))?;
    let blocked_out = {
        let mut bridge = manager.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(1), &blocked_chat, &mut bridge)?
    };
    assert!(blocked_out.envelopes_for(SessionId(2)).is_empty());
    Ok(())
}

#[test]
fn world_bridge_handles_warp_redirect_and_cancel() -> TestResult {
    let (mut world, _schema) = setup_two_player_world()?;
    let mut manager = PluginManager::new();
    manager.register(Box::new(EventProbePlugin {
        id: "warp-director".to_owned(),
        kind: EventKind::PlayerWarp,
        priority: EventPriority::Normal,
        ignore_cancelled: false,
        action: Box::new(|ev, _| {
            if let PluginEvent::PlayerWarp(w) = ev {
                if w.to_location.as_str() == "Town"
                    && let Ok(beach) = LocationId::new("Beach")
                {
                    w.to_location = beach;
                    w.tile_x = 5;
                    w.tile_y = 7;
                    w.facing = FacingDirection::Right;
                    return Ok(EventOutcome::Modified);
                }
                if w.to_location.as_str() == "Beach" {
                    return Ok(EventOutcome::Cancel {
                        reason: "beach closed".to_owned(),
                    });
                }
            }
            Ok(EventOutcome::Continue)
        }),
    }))?;
    manager.load_all()?;
    manager.enable_all()?;

    let warp_town = ProvisionalV16WarpFarmerCodec::new().encode_envelope(
        101,
        &WarpFarmer {
            location_name: "Town".to_owned(),
            tile_x: 1,
            tile_y: 2,
            facing: FacingDirection::Down,
            is_structure: false,
        },
    )?;
    let _ = {
        let mut bridge = manager.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(1), &warp_town, &mut bridge)?
    };
    let alice = world
        .player_by_session(SessionId(1))
        .ok_or("alice missing")?;
    assert_eq!(alice.location.as_str(), "Beach");
    assert_eq!((alice.tile_x, alice.tile_y), (5, 7));
    assert_eq!(alice.facing, FacingDirection::Right);

    let _ = world.tick(1_000)?;
    let warp_beach = ProvisionalV16WarpFarmerCodec::new().encode_envelope(
        102,
        &WarpFarmer {
            location_name: "Beach".to_owned(),
            tile_x: 2,
            tile_y: 2,
            facing: FacingDirection::Down,
            is_structure: false,
        },
    )?;
    let beach_out = {
        let mut bridge = manager.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(2), &warp_beach, &mut bridge)?
    };
    assert_eq!(
        world
            .player_by_session(SessionId(2))
            .map(|p| p.location.as_str()),
        Some("Farm")
    );
    assert!(beach_out.events.iter().any(|e| matches!(
        e,
        WorldEvent::WarpRejected {
            reason: WarpRejectReason::RejectedByPolicy,
            ..
        }
    )));
    Ok(())
}

#[test]
fn world_bridge_blocks_unsafe_plugin_warp_redirect_and_applies_effects() -> TestResult {
    let (mut world, _schema) = setup_two_player_world()?;
    let mut bad_mgr = PluginManager::new();
    bad_mgr.register(Box::new(EventProbePlugin {
        id: "bad-redirect".to_owned(),
        kind: EventKind::PlayerWarp,
        priority: EventPriority::Normal,
        ignore_cancelled: false,
        action: Box::new(|ev, _| {
            if let PluginEvent::PlayerWarp(w) = ev
                && let Ok(hidden) = LocationId::new(DEFAULT_VIRTUAL_HOST_LOCATION)
            {
                w.to_location = hidden;
            }
            Ok(EventOutcome::Modified)
        }),
    }))?;
    bad_mgr.load_all()?;
    bad_mgr.enable_all()?;

    let bob_warp = ProvisionalV16WarpFarmerCodec::new().encode_envelope(
        102,
        &WarpFarmer {
            location_name: "Town".to_owned(),
            tile_x: 3,
            tile_y: 3,
            facing: FacingDirection::Down,
            is_structure: false,
        },
    )?;
    let bad_warp_out = {
        let mut bridge = bad_mgr.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(2), &bob_warp, &mut bridge)?
    };
    assert_eq!(
        world
            .player_by_session(SessionId(2))
            .map(|p| p.location.as_str()),
        Some("Farm")
    );
    assert!(bad_warp_out.events.iter().any(|e| matches!(
        e,
        WorldEvent::WarpRejected {
            reason: WarpRejectReason::RejectedByPolicy,
            ..
        }
    )));

    let money_rep = bad_mgr.dispatch_event(PluginEvent::MoneyChange(MoneyChangeEvent {
        now_ms: 2_000,
        farmer_id: Some(FarmerId(101)),
        previous_balance: 500,
        delta: 250,
        reason: "harvest".to_owned(),
    }));
    let PluginEvent::MoneyChange(m) = money_rep.event else {
        return Err("expected MoneyChange".into());
    };
    assert_eq!(m.new_balance(), 750);

    let day_rep = bad_mgr.dispatch_event(PluginEvent::DayTransition(DayTransitionEvent {
        now_ms: 3_000,
        phase: DayTransitionEventPhase::Starting,
        day_epoch: 1,
        trigger: "sleep_threshold".to_owned(),
        from_date: WorldDate::new(1, Season::Spring, 1)?,
        to_date: Some(WorldDate::new(1, Season::Spring, 2)?),
        next_day_is_raining: true,
        skipped_afk_sessions: Vec::new(),
    }));
    assert!(!day_rep.cancelled);

    let effects = vec![
        PluginEffect::SendChat {
            target: ChatTarget::Broadcast,
            message: "Добро пожаловать на сервер!".to_owned(),
            language: None,
        },
        PluginEffect::WarpPlayer {
            session_id: SessionId(2),
            location: loc("Town")?,
            tile_x: 4,
            tile_y: 4,
            facing: FacingDirection::Up,
        },
        PluginEffect::KickPlayer {
            session_id: SessionId(1),
            reason: Some("Maintenance".to_owned()),
        },
    ];
    let step_outputs = apply_plugin_effects(&mut world, &effects)?;
    assert_eq!(step_outputs.len(), 3);
    let broadcast_chat = ProvisionalV16ChatCodec::new()
        .decode_envelope(step_outputs[0].envelopes_for(SessionId(2))[0])?;
    assert_eq!(broadcast_chat.language, LanguageCode::Ru);
    assert_eq!(
        world
            .player_by_session(SessionId(2))
            .map(|p| p.location.as_str()),
        Some("Town")
    );
    assert!(world.player_by_session(SessionId(1)).is_none());
    Ok(())
}
