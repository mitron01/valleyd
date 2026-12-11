//! Regression tests for every finding from the M4.3 independent code review:
//! - `WireCodec` zip-bomb propagation, corrupt stream rejection, and `ReadySync (0x1F)`/`Gzip`
//!   magic collision handling (M3)
//! - `DisconnectReasonTooLong` fallback disconnect preventing Lidgren peer leaks (M4)
//! - Bounded `schema_path` metadata/size checks (M6)
//! - `VALLEYD_API_STATIC_TOKEN_HASH`, `VALLEYD_API_ADMIN_*`, trimmed `sqlite_path`, and
//!   `RUST_LOG` validation (`build_env_filter`) (L9)
//! - Spoofed `source_farmer_id` in player `/slash` commands rejected before plugin execution (L12)
//! - `PluginStorageFlusher` retry preservation across transient DB failures (L12)

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use lidgren::{ChannelId, LidgrenClient, PeerConfig, PeerEvent};
use sdv_protocol::APP_IDENTIFIER;
use sdv_protocol::chat::{ChatMessage, ChatMessageCodec, ProvisionalV16ChatCodec};
use sdv_protocol::compression::{
    CompressionLevel, CompressionLimits, Compressor, GzipCompressor, ZlibCompressor,
};
use sdv_protocol::envelope::{MessageIdMap, MessageType, OutgoingMessage};
use sdv_protocol::mock_client::{MockClient, MockClientConfig};
use tempfile::TempDir;
use valleyd_api::{Argon2Profile, hash_password_argon2id};
use valleyd_plugin::{
    CommandInvocation, CommandResponse, CommandSpec, InMemoryPluginStorage, Plugin, PluginContext,
    PluginError, PluginManifest, SemVer,
};
use valleyd_server::{
    CompressionCodecKind, NetworkSection, PluginStorageFlusher, RunningServer, ServerConfig,
    ServerLaunchOptions, StarterPresetKind, WireCodec, build_env_filter,
};
use valleyd_world::{
    PluginStorageMutation, SqliteConfig, SqliteStorage, StorageBackend, StorageDriver,
    StorageError, StorageFuture, StoredWorldSummary, WorldSnapshot,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[test]
fn env_hashed_tokens_admin_accounts_validation_and_redaction() -> TestResult {
    let admin_hash = hash_password_argon2id("admin-pass-strong-1234", Argon2Profile::FastTest)?;
    let token_hash =
        hash_password_argon2id("secret-part-0123456789abcdef", Argon2Profile::FastTest)?;

    let mut cfg = ServerConfig::default();
    let env: BTreeMap<String, String> = [
        ("VALLEYD_STORAGE_SQLITE_PATH", "  data/custom.db  "),
        (
            "VALLEYD_API_STATIC_TOKEN",
            "plain-owner-secret-token-value-123456",
        ),
        ("VALLEYD_API_STATIC_TOKEN_HASH", token_hash.as_str()),
        ("VALLEYD_API_ADMIN_USERNAME", "root_admin"),
        ("VALLEYD_API_ADMIN_PASSWORD_HASH", admin_hash.as_str()),
        ("VALLEYD_API_ADMIN_ROLE", "admin"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();

    cfg.apply_env_overrides(&env)?;
    // Validate with FastTest profile via to_auth_config + check distinct token IDs.
    let auth = cfg.api.to_auth_config(Argon2Profile::FastTest)?;
    assert_eq!(cfg.storage.sqlite_path.to_string_lossy(), "data/custom.db");
    assert_eq!(auth.static_tokens.len(), 2);
    assert_eq!(auth.static_tokens[0].id, "env-owner");
    assert_eq!(auth.static_tokens[1].id, "env-owner-hash");
    assert_eq!(auth.accounts.len(), 1);
    assert_eq!(auth.accounts[0].username, "root_admin");

    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains(&admin_hash));
    assert!(!dbg.contains(&token_hash));
    assert!(!dbg.contains("plain-owner-secret-token-value-123456"));

    // Orphaned password hash or role without username must fail explicitly.
    let mut bad_admin_cfg = ServerConfig::default();
    let orphan_env: BTreeMap<String, String> = [(
        "VALLEYD_API_ADMIN_PASSWORD_HASH".to_owned(),
        admin_hash.clone(),
    )]
    .into_iter()
    .collect();
    assert!(bad_admin_cfg.apply_env_overrides(&orphan_env).is_err());

    // Blank sqlite_path override must fail explicitly.
    let mut blank_db_cfg = ServerConfig::default();
    let blank_env: BTreeMap<String, String> =
        [("VALLEYD_STORAGE_SQLITE_PATH".to_owned(), "   ".to_owned())]
            .into_iter()
            .collect();
    assert!(blank_db_cfg.apply_env_overrides(&blank_env).is_err());
    Ok(())
}

#[test]
fn build_env_filter_rejects_malformed_rust_log() {
    assert!(build_env_filter(None, "info").is_ok());
    assert!(build_env_filter(Some("valleyd_server=debug,info"), "warn").is_ok());
    assert!(build_env_filter(Some("valleyd_server=[invalid="), "info").is_err());
}

#[test]
fn wire_codec_propagates_zip_bomb_handles_gzip_magic_collision_and_rejects_corrupt() -> TestResult {
    let strict_limits = CompressionLimits::default().with_max_decompressed_bytes(512);
    let zeros = vec![0u8; 32_768];

    // 1. Zlib zip-bomb must fail loudly rather than falling through.
    let zlib_bomb =
        ZlibCompressor::with_config(CompressionLevel::Best, CompressionLimits::default())
            .compress(&zeros)?;
    let zlib_wire = WireCodec::with_compression_limits(
        &NetworkSection {
            compression_enabled: true,
            compression_codec: CompressionCodecKind::Zlib,
            ..NetworkSection::default()
        },
        MessageIdMap::provisional_1_6_15(),
        strict_limits,
    );
    let err = zlib_wire
        .decode_envelopes(&zlib_bomb)
        .err()
        .ok_or("expected zlib zip-bomb rejection")?;
    assert!(err.to_string().contains("rejected zlib-compressed"));

    // 2. Gzip zip-bomb must also fail loudly.
    let gzip_bomb =
        GzipCompressor::with_config(CompressionLevel::Best, CompressionLimits::default())
            .compress(&zeros)?;
    let gzip_wire = WireCodec::with_compression_limits(
        &NetworkSection {
            compression_enabled: true,
            compression_codec: CompressionCodecKind::Gzip,
            ..NetworkSection::default()
        },
        MessageIdMap::provisional_1_6_15(),
        strict_limits,
    );
    let err = gzip_wire
        .decode_envelopes(&gzip_bomb)
        .err()
        .ok_or("expected gzip zip-bomb rejection")?;
    assert!(err.to_string().contains("rejected gzip-compressed"));

    // 3. Uncompressed ReadySync (31 = 0x1F) with source_farmer_id LE starting `[0x8B, 0x08, ...]`
    // collides with 3-byte Gzip magic `1F 8B 08` and MUST still decode cleanly as ReadySync!
    let colliding_farmer_id = i64::from_le_bytes([0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    let ready_sync = OutgoingMessage::new(
        MessageType::ReadySync,
        colliding_farmer_id,
        Bytes::from_static(b"ready"),
    );
    let encoded_ready = gzip_wire.encode_envelope(&ready_sync)?;
    assert_eq!(&encoded_ready[..3], &[0x1F, 0x8B, 0x08]);
    let decoded_ready = gzip_wire.decode_envelopes(&encoded_ready)?;
    assert_eq!(decoded_ready, vec![ready_sync]);

    // 4. Truncated/corrupt zlib stream must return an error.
    assert!(
        zlib_wire
            .decode_envelopes(&[0x78, 0x9C, 0x01, 0xFF])
            .is_err()
    );
    Ok(())
}

#[test]
fn oversized_or_directory_schema_path_is_rejected() -> TestResult {
    let tmp = TempDir::new()?;

    // Directory path rejected before reading.
    let mut dir_cfg = ServerConfig::default();
    dir_cfg.server.schema_path = Some(tmp.path().to_path_buf());
    assert!(dir_cfg.load_protocol_schema().is_err());

    // File larger than 4 MiB SchemaLimits rejected before reading.
    let big_path = tmp.path().join("oversized_schema.json");
    let big_file = fs::File::create(&big_path)?;
    big_file.set_len(5 * 1024 * 1024)?;
    drop(big_file);

    let mut big_cfg = ServerConfig::default();
    big_cfg.server.schema_path = Some(big_path);
    let err = big_cfg
        .load_protocol_schema()
        .err()
        .ok_or("expected oversized schema error")?;
    assert!(err.to_string().contains("exceeds maximum"));
    Ok(())
}

struct CountingPlugin;

impl Plugin for CountingPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new("spoof-guard-test", SemVer::new(1, 0, 0))
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        ctx.register_command(CommandSpec::new("bump").with_description("Bump counter"))
    }

    fn on_command(
        &mut self,
        inv: &CommandInvocation,
        ctx: &mut PluginContext<'_>,
    ) -> Result<CommandResponse, PluginError> {
        if inv.root_command == "bump" {
            let mut store = ctx.storage()?;
            let next = store.get_kv_typed::<u64>("n")?.unwrap_or(0) + 1;
            store.set_kv_typed("n", &next)?;
            return Ok(CommandResponse::reply(format!("count={next}")));
        }
        Ok(CommandResponse::empty())
    }
}

#[tokio::test]
async fn spoofed_slash_command_rejected_and_long_kick_reason_disconnects_cleanly() -> TestResult {
    let tmp = TempDir::new()?;
    let mut cfg = ServerConfig::default();
    cfg.server.world_id = "reg_world".to_owned();
    cfg.server.auto_init_preset = StarterPresetKind::Minimal;
    cfg.server.tick_rate_hz = 50;
    cfg.server.shutdown_grace_ms = 0;
    cfg.network.bind_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.network.initial_mtu = 540;
    cfg.storage.sqlite_path = tmp.path().join("reg.db");
    cfg.api.enabled = false;
    cfg.console.enabled = false;

    let wire = WireCodec::from_network_config(&cfg.network, MessageIdMap::provisional_1_6_15());
    let server = RunningServer::start_with_options(
        ServerLaunchOptions::new(cfg)
            .with_argon2_profile(Argon2Profile::FastTest)
            .with_plugin(Box::new(CountingPlugin)),
    )
    .await?;
    let udp_addr = server.udp_addr();
    let console = server.console_sender();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());

    let mut client = LidgrenClient::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        PeerConfig::client(APP_IDENTIFIER, 77_001)?.with_initial_mtu(540)?,
    )
    .await?;
    client.connect(udp_addr, Bytes::new()).await?;
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if matches!(client.next_event().await?, PeerEvent::Connected { .. }) {
                return Ok::<(), Box<dyn std::error::Error + Send + Sync>>(());
            }
        }
    })
    .await??;

    let mut mock = MockClient::new(MockClientConfig::vanilla(101, "Игрок"));
    mock.on_transport_connected(0)?;
    tokio::time::timeout(Duration::from_secs(4), async {
        while !mock.is_in_world() {
            if let PeerEvent::MessageReceived { payload, .. } = client.next_event().await? {
                for env in wire.decode_envelopes(&payload)? {
                    for reply in mock.handle_server_envelope(&env)? {
                        client
                            .send_reliable_ordered(
                                udp_addr,
                                ChannelId::ZERO,
                                wire.encode_envelope(&reply)?,
                            )
                            .await?;
                    }
                }
            }
        }
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;

    // Send a `/bump` chat envelope with a SPOOFED `source_farmer_id = 999` (actual is 101).
    let chat_codec = ProvisionalV16ChatCodec::new();
    let spoofed = chat_codec.encode_envelope(999, &ChatMessage::public("/bump"))?;
    client
        .send_reliable_ordered(udp_addr, ChannelId::ZERO, wire.encode_envelope(&spoofed)?)
        .await?;
    // Allow the UDP packet to be processed, then verify `/bump` via console sees count=1 (never 2).
    tokio::time::sleep(Duration::from_millis(60)).await;
    let first = console
        .execute("/bump")
        .await
        .ok_or("console channel closed")?;
    assert_eq!(first.lines, vec!["count=1"]);

    // Issue a console kick with a 600-byte reason (exceeds 540-byte MTU → triggers M4 fallback).
    let long_reason = "R".repeat(600);
    let kick_reply = console
        .execute(format!("kick 101 {long_reason}"))
        .await
        .ok_or("console channel closed")?;
    assert!(kick_reply.lines[0].contains("Kicked player #101"));

    // Client MUST receive Lidgren Disconnect (135) promptly instead of lingering until 25s timeout.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if matches!(client.next_event().await?, PeerEvent::Disconnected { .. }) {
                return Ok::<(), Box<dyn std::error::Error + Send + Sync>>(());
            }
        }
    })
    .await??;

    shutdown.trigger();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await???;
    Ok(())
}

struct FlakyPluginBackend {
    inner: Arc<SqliteStorage>,
    fail_remaining: AtomicUsize,
}

impl StorageBackend for FlakyPluginBackend {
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
        self.inner.save_snapshot(snapshot)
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

    fn apply_plugin_storage_mutations<'a>(
        &'a self,
        world_id: &'a str,
        mutations: &'a [PluginStorageMutation],
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        if self.fail_remaining.load(Ordering::SeqCst) > 0
            && self.fail_remaining.fetch_sub(1, Ordering::SeqCst) > 0
        {
            return Box::pin(async {
                Err(StorageError::Query(
                    "injected transient DB error for retry test".to_owned(),
                ))
            });
        }
        self.inner
            .apply_plugin_storage_mutations(world_id, mutations)
    }

    fn close(&self) -> StorageFuture<'_, Result<(), StorageError>> {
        self.inner.close()
    }
}

#[tokio::test]
async fn plugin_storage_flusher_retries_failed_batch_and_persists_on_shutdown() -> TestResult {
    let sqlite = Arc::new(SqliteStorage::connect(SqliteConfig::in_memory()).await?);
    sqlite.migrate().await?;
    let init_opts = valleyd_world::WorldInitOptions::default().with_world_id("retry_world")?;
    let _ = valleyd_world::init_world_in_storage(&*sqlite, &init_opts).await?;

    let flaky = Arc::new(FlakyPluginBackend {
        inner: Arc::clone(&sqlite),
        fail_remaining: AtomicUsize::new(1),
    });
    let mut flusher = PluginStorageFlusher::new(flaky, "retry_world");
    let mut mem = InMemoryPluginStorage::new();
    mem.scope("retry-plugin")?
        .set_kv("k1", serde_json::json!("v1"))?;

    // First background attempt fails; flusher must retain the failed batch for retry.
    flusher.poll_and_submit(&mut mem);
    tokio::time::sleep(Duration::from_millis(50)).await;
    // Also add a second dirty key while the first batch is queued for retry.
    mem.scope("retry-plugin")?
        .set_kv("k2", serde_json::json!("v2"))?;

    let total_flushed = flusher.shutdown_flush(&mut mem).await?;
    assert_eq!(total_flushed, 2);

    let rows = sqlite.list_plugin_kv("retry_world", "retry-plugin").await?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].key, "k1");
    assert_eq!(rows[1].key, "k2");
    sqlite.close().await?;
    Ok(())
}
