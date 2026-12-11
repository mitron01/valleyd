//! TDD integration tests for `M4.1`:
//! - Deterministic virtual-time `PluginScheduler` (one-shot & repeating tasks, `next_deadline_ms`,
//!   cancellation, catch-up cap, auto-cancel on `on_disable`, and task error isolation).
//! - Isolated `PluginStorage` (KV + PDC on World/Location/Player/Entity, namespace isolation,
//!   validation/size limits, dirty-batch flush) + shared SQLite/PostgreSQL persistence parity
//!   suite over `valleyd_world::StorageBackend` (`plugin_kv` and `entity_pdc`).
//! - `CustomChannelRegistry` over `sdv_protocol::smapi::SmapiModMessage (254)` (subscription,
//!   filtering, typed JSON roundtrip, SMAPI-only isolation from vanilla clients, auto-unsubscribe,
//!   and error isolation).

use std::sync::{Arc, Mutex};

use proptest::prelude::*;
use sdv_protocol::mock_client::{MockClient, MockClientConfig};
use sdv_protocol::schema::ProtocolSchema;
use sdv_protocol::smapi::{
    ProvisionalV16SmapiMessageCodec, SmapiModInfo, SmapiModMessage, SmapiModMessageCodec,
};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use valleyd_plugin::{
    ChannelMessage, ChannelSender, ChannelSubscription, DueTask, InMemoryPluginStorage,
    MAX_REPEATING_FIRES_PER_TICK, MAX_STORAGE_VALUE_JSON_BYTES, PdcTarget, Plugin, PluginContext,
    PluginEffect, PluginError, PluginManager, PluginManifest, SemVer, SqlPluginStorage, TaskId,
    apply_plugin_effects,
};
use valleyd_world::{
    FarmerId, LocationId, PostgresStorage, SessionId, SqliteStorage, StorageBackend, World,
    WorldConfig,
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

struct SchedulerProbePlugin {
    id: String,
    log: Arc<Mutex<Vec<String>>>,
    fail_on_task: bool,
    once_id: Arc<Mutex<Option<TaskId>>>,
    repeat_id: Arc<Mutex<Option<TaskId>>>,
}

impl Plugin for SchedulerProbePlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new(&self.id, SemVer::new(1, 0, 0))
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        let once = ctx.schedule_once("welcome", 500, serde_json::json!({"step": 1}))?;
        let rep = ctx.schedule_repeating("pulse", 1_000, 1_000, serde_json::json!({}))?;
        if let Ok(mut g) = self.once_id.lock() {
            *g = Some(once);
        }
        if let Ok(mut g) = self.repeat_id.lock() {
            *g = Some(rep);
        }
        Ok(())
    }

    fn on_task(&mut self, task: &DueTask, _ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        push_log(
            &self.log,
            format!(
                "{}:{}:sched={}:run={}",
                self.id, task.name, task.scheduled_at_ms, task.run_count
            ),
        );
        if self.fail_on_task {
            return Err(PluginError::PluginFailed {
                plugin_id: self.id.clone(),
                hook: "on_task",
                message: "task exploded".to_owned(),
            });
        }
        Ok(())
    }
}

#[test]
fn virtual_scheduler_fires_deterministically_isolates_errors_and_cleans_on_disable() -> TestResult {
    let log = Arc::new(Mutex::new(Vec::new()));
    let good_once = Arc::new(Mutex::new(None));
    let good_rep = Arc::new(Mutex::new(None));
    let mut manager = PluginManager::new();

    manager.register(Box::new(SchedulerProbePlugin {
        id: "alpha".to_owned(),
        log: Arc::clone(&log),
        fail_on_task: false,
        once_id: Arc::clone(&good_once),
        repeat_id: Arc::clone(&good_rep),
    }))?;
    manager.register(Box::new(SchedulerProbePlugin {
        id: "beta-bad".to_owned(),
        log: Arc::clone(&log),
        fail_on_task: true,
        once_id: Arc::new(Mutex::new(None)),
        repeat_id: Arc::new(Mutex::new(None)),
    }))?;

    manager.load_all()?;
    manager.enable_all()?;

    assert_eq!(manager.next_deadline_ms(), Some(500));

    // Tick to 499: nothing fires yet.
    let rep0 = manager.tick(499);
    assert_eq!(rep0.tasks_executed, 0);
    assert_eq!(manager.next_deadline_ms(), Some(500));

    // Tick to 500: both one-shot tasks fire deterministically; beta-bad error does not stop alpha.
    let rep1 = manager.tick(500);
    assert_eq!(rep1.tasks_executed, 2);
    assert_eq!(rep1.task_errors, 1);
    assert_eq!(
        manager
            .plugin_telemetry("beta-bad")
            .map(|t| t.scheduler_errors),
        Some(1)
    );
    assert_eq!(manager.next_deadline_ms(), Some(1_000));

    // Disable beta-bad -> its repeating task is cancelled automatically.
    let _ = manager.disable_plugin("beta-bad")?;
    assert_eq!(manager.scheduler().plugin_task_count("beta-bad"), 0);
    assert_eq!(manager.scheduler().plugin_task_count("alpha"), 1);

    // Tick to 2500: alpha's repeating task fires twice (at 1000 and 2000), next deadline 3000.
    let rep2 = manager.tick(2_500);
    assert_eq!(rep2.tasks_executed, 2);
    assert_eq!(rep2.task_errors, 0);
    assert_eq!(manager.next_deadline_ms(), Some(3_000));

    // Huge time jump: capped by MAX_REPEATING_FIRES_PER_TICK (no freeze / catch-up storm).
    let rep3 = manager.tick(10_000_000);
    assert_eq!(rep3.tasks_executed, MAX_REPEATING_FIRES_PER_TICK);
    assert_eq!(manager.next_deadline_ms(), Some(10_001_000));

    // Manual cancel by TaskId.
    let rep_task_id = good_rep
        .lock()
        .ok()
        .and_then(|g| *g)
        .ok_or("missing repeat task id")?;
    assert!(manager.cancel_task(rep_task_id));
    assert_eq!(manager.next_deadline_ms(), None);

    let entries = read_log(&log);
    assert!(entries.iter().any(|e| e == "alpha:welcome:sched=500:run=1"));
    assert!(entries.iter().any(|e| e == "alpha:pulse:sched=1000:run=1"));
    assert!(entries.iter().any(|e| e == "alpha:pulse:sched=2000:run=2"));
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SampleRecord {
    visits: u32,
    note: String,
}

#[test]
fn in_memory_plugin_storage_enforces_strict_namespace_isolation_and_limits() -> TestResult {
    let mut mem = InMemoryPluginStorage::new();
    let world_target = PdcTarget::World;
    let loc_target = PdcTarget::Location(loc("Farm")?);
    let player_target = PdcTarget::Player(FarmerId(101));
    let entity_target = PdcTarget::Entity {
        kind: "chest".to_owned(),
        id: "farm_12_8".to_owned(),
    };

    {
        let mut alpha = mem.scope("plugin-alpha")?;
        let seq1 = alpha.set_kv_typed(
            "stats",
            &SampleRecord {
                visits: 3,
                note: "привет".to_owned(),
            },
        )?;
        assert_eq!(seq1, 1);
        alpha.set_pdc(&world_target, "motd", serde_json::json!("Welcome"))?;
        alpha.set_pdc(&loc_target, "readonly", serde_json::json!(true))?;
        alpha.set_pdc(&player_target, "visits", serde_json::json!(7))?;
        alpha.set_pdc(&entity_target, "locked", serde_json::json!(true))?;

        // Invalid keys / oversized values rejected.
        assert!(matches!(
            alpha.set_kv("", serde_json::json!(1)),
            Err(PluginError::StorageValidation { .. })
        ));
        assert!(matches!(
            alpha.set_pdc(
                &PdcTarget::Entity {
                    kind: "bad:kind".to_owned(),
                    id: "1".to_owned()
                },
                "k",
                serde_json::json!(1)
            ),
            Err(PluginError::StorageValidation { .. })
        ));
        let huge = "x".repeat(MAX_STORAGE_VALUE_JSON_BYTES + 16);
        assert!(matches!(
            alpha.set_kv("huge", serde_json::json!(huge)),
            Err(PluginError::StorageLimitExceeded { .. })
        ));
    }

    // Plugin beta cannot see or overwrite plugin alpha's KV or PDC!
    {
        let mut beta = mem.scope("plugin-beta")?;
        assert!(beta.get_kv("stats")?.is_none());
        assert!(beta.get_pdc(&player_target, "visits")?.is_none());
        assert!(beta.get_pdc(&world_target, "motd")?.is_none());
        let seq2 = beta.set_kv("stats", serde_json::json!({"beta": true}))?;
        assert_eq!(seq2, 2);
        beta.set_pdc(&player_target, "visits", serde_json::json!(99))?;
        assert_eq!(beta.list_kv_keys(None)?, vec!["stats"]);
        assert_eq!(beta.list_pdc_keys(&player_target)?, vec!["visits"]);
    }

    // Verify alpha's data remained completely intact.
    {
        let alpha = mem.scope("plugin-alpha")?;
        let rec: Option<SampleRecord> = alpha.get_kv_typed("stats")?;
        assert_eq!(
            rec,
            Some(SampleRecord {
                visits: 3,
                note: "привет".to_owned(),
            })
        );
        assert_eq!(
            alpha.get_pdc(&player_target, "visits")?,
            Some(&serde_json::json!(7))
        );
        assert_eq!(
            alpha.get_pdc(&entity_target, "locked")?,
            Some(&serde_json::json!(true))
        );
    }

    Ok(())
}

async fn run_sql_plugin_storage_parity_suite(
    backend: Arc<dyn StorageBackend>,
    world_id: &str,
) -> TestResult {
    backend.migrate().await?;
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let world = World::new(WorldConfig::default().with_world_id(world_id)?, schema)?;
    let snapshot = world.capture_snapshot()?;
    backend.replace_world_snapshot(&snapshot).await?;

    let sql_store = SqlPluginStorage::new(Arc::clone(&backend), world_id)?;
    let player_target = PdcTarget::Player(FarmerId(101));
    let entity_target = PdcTarget::Entity {
        kind: "sign".to_owned(),
        id: "town_4_9".to_owned(),
    };

    populate_and_flush_storage(&sql_store, &player_target, &entity_target).await?;
    verify_direct_sql_queries(&sql_store, &player_target).await?;

    // Re-saving world snapshot preserves plugin_kv and entity_pdc rows.
    backend.save_snapshot(&snapshot).await?;
    verify_restart_hydration_and_cascade(
        &backend,
        &sql_store,
        world_id,
        &player_target,
        &entity_target,
    )
    .await
}

async fn populate_and_flush_storage(
    sql_store: &SqlPluginStorage,
    player_target: &PdcTarget,
    entity_target: &PdcTarget,
) -> TestResult {
    let mut mem = sql_store.load_into_memory().await?;
    assert_eq!(mem.dirty_count(), 0);
    {
        let mut alpha = mem.scope("alpha")?;
        let _ = alpha.set_kv("greeting", serde_json::json!("Добро пожаловать"))?;
        let _ = alpha.set_kv("temp", serde_json::json!(123))?;
        let _ = alpha.delete_kv("temp")?;
        alpha.set_pdc(&PdcTarget::World, "banner", serde_json::json!("v1"))?;
        alpha.set_pdc(player_target, "home", serde_json::json!({"x": 4, "y": 8}))?;
        alpha.set_pdc(entity_target, "label", serde_json::json!("Market"))?;
    }
    {
        let mut beta = mem.scope("beta")?;
        let _ = beta.set_kv("greeting", serde_json::json!("Isolated"))?;
    }
    let flushed = sql_store.flush_dirty(&mut mem).await?;
    assert!(flushed >= 5);
    assert_eq!(mem.dirty_count(), 0);
    Ok(())
}

async fn verify_direct_sql_queries(
    sql_store: &SqlPluginStorage,
    player_target: &PdcTarget,
) -> TestResult {
    assert_eq!(
        sql_store.get_kv("alpha", "greeting").await?,
        Some(serde_json::json!("Добро пожаловать"))
    );
    assert_eq!(
        sql_store.get_kv("beta", "greeting").await?,
        Some(serde_json::json!("Isolated"))
    );
    assert_eq!(sql_store.get_kv("alpha", "temp").await?, None);
    assert_eq!(sql_store.list_kv_keys("alpha").await?, vec!["greeting"]);
    assert_eq!(
        sql_store.get_pdc("alpha", player_target, "home").await?,
        Some(serde_json::json!({"x": 4, "y": 8}))
    );
    assert_eq!(
        sql_store.get_pdc("beta", player_target, "home").await?,
        None
    );
    Ok(())
}

async fn verify_restart_hydration_and_cascade(
    backend: &Arc<dyn StorageBackend>,
    sql_store: &SqlPluginStorage,
    world_id: &str,
    player_target: &PdcTarget,
    entity_target: &PdcTarget,
) -> TestResult {
    let mut restored = sql_store.load_into_memory().await?;
    {
        let mut alpha = restored.scope("alpha")?;
        assert_eq!(
            alpha.get_kv("greeting")?,
            Some(&serde_json::json!("Добро пожаловать"))
        );
        assert_eq!(
            alpha.get_pdc(entity_target, "label")?,
            Some(&serde_json::json!("Market"))
        );
        let next_seq = alpha.set_kv("greeting", serde_json::json!("Обновлено"))?;
        assert!(next_seq > 2);
    }
    let _ = sql_store.flush_dirty(&mut restored).await?;
    assert_eq!(
        sql_store.get_kv("alpha", "greeting").await?,
        Some(serde_json::json!("Обновлено"))
    );

    assert!(backend.delete_world(world_id).await?);
    assert_eq!(sql_store.get_kv("alpha", "greeting").await?, None);
    assert_eq!(
        sql_store.get_pdc("alpha", player_target, "home").await?,
        None
    );
    Ok(())
}

#[tokio::test]
async fn sql_plugin_storage_sqlite_file_parity_and_cascade() -> TestResult {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("plugin_test.db");
    let storage = Arc::new(SqliteStorage::connect_file(&db_path).await?);
    run_sql_plugin_storage_parity_suite(storage.clone(), "plugin_sqlite_world").await?;
    storage.close().await?;
    Ok(())
}

#[tokio::test]
async fn sql_plugin_storage_postgres_parity_when_env_configured() -> TestResult {
    let Ok(url) = std::env::var("VALLEYD_TEST_POSTGRES_URL") else {
        return Ok(());
    };
    let storage = Arc::new(PostgresStorage::connect_url(url).await?);
    run_sql_plugin_storage_parity_suite(storage.clone(), "plugin_pg_world").await?;
    storage.close().await?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VoicePing {
    nonce: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VoicePong {
    nonce: u32,
    server: String,
}

struct SmapiChannelPlugin {
    id: String,
    fail: bool,
    received: Arc<Mutex<Vec<u32>>>,
}

impl Plugin for SmapiChannelPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new(&self.id, SemVer::new(1, 0, 0))
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        ctx.subscribe_channel(ChannelSubscription::exact("Author.Voice", "VoicePing"))?;
        Ok(())
    }

    fn on_channel_message(
        &mut self,
        sender: ChannelSender,
        message: &ChannelMessage,
        ctx: &mut PluginContext<'_>,
    ) -> Result<(), PluginError> {
        if self.fail {
            return Err(PluginError::PluginFailed {
                plugin_id: self.id.clone(),
                hook: "on_channel_message",
                message: "channel crash".to_owned(),
            });
        }
        let ping: VoicePing = message.payload_as_typed()?;
        if let Ok(mut g) = self.received.lock() {
            g.push(ping.nonce);
        }
        let reply = ChannelMessage::from_typed(
            "Author.Voice",
            "VoicePong",
            &VoicePong {
                nonce: ping.nonce,
                server: "valleyd".to_owned(),
            },
        )?
        .with_to_mods(vec!["Author.Voice".to_owned()])
        .with_to_players(vec![sender.farmer_id]);
        ctx.emit_effect(PluginEffect::SendSmapiMessage { message: reply });
        Ok(())
    }
}

#[test]
fn custom_channel_smapi_254_routes_typed_json_and_isolates_vanilla_and_errors() -> TestResult {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = World::new(WorldConfig::default(), schema)?;

    // Join 1 SMAPI client (session 1, farmer 101) and 1 pure vanilla client (session 2, farmer 102).
    for (sid, cfg) in [
        (
            SessionId(1),
            MockClientConfig::smapi(
                101,
                "SmapiPlayer",
                "4.1.10",
                vec![SmapiModInfo {
                    id: "Author.Voice".to_owned(),
                    name: Some("Voice".to_owned()),
                    version: Some("1.0.0".to_owned()),
                }],
            ),
        ),
        (
            SessionId(2),
            MockClientConfig::vanilla(102, "VanillaPlayer"),
        ),
    ] {
        let mut client = MockClient::new(cfg);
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

    let received = Arc::new(Mutex::new(Vec::new()));
    let mut manager = PluginManager::new();
    manager.register(Box::new(SmapiChannelPlugin {
        id: "a-failing-listener".to_owned(),
        fail: true,
        received: Arc::new(Mutex::new(Vec::new())),
    }))?;
    manager.register(Box::new(SmapiChannelPlugin {
        id: "b-voice-bridge".to_owned(),
        fail: false,
        received: Arc::clone(&received),
    }))?;
    manager.load_all()?;
    manager.enable_all()?;

    // SMAPI client sends ModMessage (254) for ("author.voice", "VoicePing") (case-insensitive mod_id!).
    let ping_msg = SmapiModMessage {
        from_mod_id: "author.voice".to_owned(),
        message_type: "VoicePing".to_owned(),
        to_mod_ids: vec!["Author.Voice".to_owned()],
        to_player_ids: Vec::new(),
        data: serde_json::to_vec(&VoicePing { nonce: 77 })?.into(),
    };
    let ping_env = ProvisionalV16SmapiMessageCodec::new().encode_envelope(101, &ping_msg)?;
    let _ = {
        let mut bridge = manager.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(1), &ping_env, &mut bridge)?
    };

    // Failing listener recorded telemetry error, healthy listener processed nonce 77 and queued reply.
    assert_eq!(
        manager
            .plugin_telemetry("a-failing-listener")
            .map(|t| t.channel_errors),
        Some(1)
    );
    assert_eq!(
        received.lock().map(|g| g.clone()).unwrap_or_default(),
        vec![77]
    );

    let effects = manager.drain_effects();
    assert_eq!(effects.len(), 1);
    let outputs = apply_plugin_effects(&mut world, &effects)?;
    // SMAPI player receives Pong (254); pure vanilla player receives NOTHING.
    assert_eq!(outputs[0].envelopes_for(SessionId(1)).len(), 1);
    assert!(outputs[0].envelopes_for(SessionId(2)).is_empty());

    let decoded_reply = ProvisionalV16SmapiMessageCodec::new()
        .decode_envelope(outputs[0].envelopes_for(SessionId(1))[0])?;
    let pong: VoicePong = serde_json::from_slice(&decoded_reply.data)?;
    assert_eq!(
        pong,
        VoicePong {
            nonce: 77,
            server: "valleyd".to_owned(),
        }
    );

    // Unrelated message type is ignored by channel subscription.
    let other_msg = SmapiModMessage::broadcast("Author.Voice", "OtherType", r#"{"x":1}"#);
    let other_env = ProvisionalV16SmapiMessageCodec::new().encode_envelope(101, &other_msg)?;
    let _ = {
        let mut bridge = manager.world_bridge();
        world.handle_client_envelope_with_hook(SessionId(1), &other_env, &mut bridge)?
    };
    assert!(manager.drain_effects().is_empty());

    // Disable unsubscribes automatically.
    let _ = manager.disable_plugin("b-voice-bridge")?;
    assert_eq!(manager.channels().subscription_count(), 1);
    Ok(())
}

proptest! {
    #[test]
    fn prop_scheduler_maintains_deadline_invariants_under_random_ops(
        delays in proptest::collection::vec(0u64..5_000, 1..25),
        steps in proptest::collection::vec(0u64..2_000, 1..15),
    ) {
        let mut sched = valleyd_plugin::PluginScheduler::new();
        let mut scheduled_ids = Vec::new();
        for (idx, delay) in delays.iter().enumerate() {
            let res = if idx % 3 == 0 {
                sched.schedule_repeating("p", format!("rep_{idx}"), 0, *delay, (*delay).max(1), serde_json::json!(idx))
            } else {
                sched.schedule_once("p", format!("once_{idx}"), 0, *delay, serde_json::json!(idx))
            };
            prop_assert!(res.is_ok());
            if let Ok(id) = res {
                scheduled_ids.push(id);
            }
        }
        let mut now_ms = 0u64;
        for (step_idx, dt) in steps.iter().enumerate() {
            now_ms = now_ms.saturating_add(*dt);
            let due = sched.poll_due(now_ms);
            for task in &due {
                prop_assert!(task.scheduled_at_ms <= now_ms);
                prop_assert_eq!(task.now_ms, now_ms);
            }
            if let Some(next_dl) = sched.next_deadline_ms() {
                prop_assert!(next_dl > now_ms);
            }
            if step_idx % 4 == 0 && let Some(id) = scheduled_ids.pop() {
                let _ = sched.cancel(id);
            }
        }
        let _ = sched.cancel_for_plugin("p");
        prop_assert_eq!(sched.active_task_count(), 0);
        prop_assert_eq!(sched.next_deadline_ms(), None);
    }
}
