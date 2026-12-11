//! Shared deterministic helpers for virtual-bot load, security flood, and UDP loopback benchmarks.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use bytes::{Bytes, BytesMut};
use lidgren::{
    ChannelId, ConnectMessage, ControlCodecConfig, ControlMessage, DatagramConfig,
    DiscoveryMessage, FragmentHeader, Frame, LidgrenPeer, NetMessageType, OutboundDatagram,
    PeerConfig, PeerEvent, encode_control_frame,
};
use sdv_protocol::APP_IDENTIFIER;
use sdv_protocol::chat::{ChatMessageCodec, LanguageCode, ProvisionalV16ChatCodec};
use sdv_protocol::compression::{
    CompressionLevel, CompressionLimits, Compressor, GzipCompressor, ZlibCompressor,
};
use sdv_protocol::envelope::{MessageType, OutgoingMessage};
use sdv_protocol::mock_client::{MockClient, MockClientConfig};
use sdv_protocol::netcode::{
    NetFieldValue, NetFieldsDelta, NetFieldsDeltaCodec, ProvisionalV16NetFieldsDeltaCodec,
};
use sdv_protocol::packets::{
    LocationDeltaPacketCodec, LocationMessageCodec, ProvisionalV16LocationDeltaCodec,
    ProvisionalV16LocationMessageCodec, ProvisionalV16WarpFarmerCodec, WarpFarmerCodec,
};
use sdv_protocol::schema::ProtocolSchema;
use tracing::debug;
use valleyd_plugin::{
    EventContext, EventKind, EventOutcome, Plugin, PluginContext, PluginError, PluginEvent,
    PluginManager, PluginManifest, SemVer, WorldEventBridge, apply_plugin_effects,
};
use valleyd_world::{
    AutosaveConfig, AutosaveScheduler, AutosaveWorker, FARMER_TEAM_TYPE, FARMER_TYPE, FarmerId,
    GAME_LOCATION_TYPE, LocationId, NET_POSITION_TYPE, NET_WORLD_STATE_TYPE, SessionId,
    SqliteConfig, SqliteStorage, StarterLocationSpec, StarterWorldPreset, StorageBackend,
    SubmitOutcome, World, WorldAction, WorldConfig, WorldEvent, WorldInitOptions, WorldStepOutput,
    init_world_in_storage,
};

use crate::bench::AoiTrafficReport;
use crate::config::{CompressionCodecKind, NetworkSection};
use crate::wire::WireCodec;

/// Standard public location names used first when generating clean-room benchmark worlds.
const BASE_BENCH_LOCATIONS: &[&str] = &[
    "Farm",
    "BusStop",
    "Town",
    "Backwoods",
    "Mountain",
    "Forest",
    "Beach",
    "Railroad",
    "FarmHouse",
    "SeedShop",
    "Saloon",
    "Blacksmith",
    "CommunityCenter",
    "Hospital",
    "Cabin",
];

/// Builds `count` deterministic clean-room [`StarterLocationSpec`] entries starting with `"Farm"`.
pub(crate) fn build_bench_locations(count: usize) -> Result<Vec<StarterLocationSpec>> {
    let mut specs = Vec::with_capacity(count);
    for idx in 0..count {
        let name = if let Some(base) = BASE_BENCH_LOCATIONS.get(idx) {
            (*base).to_owned()
        } else {
            format!("Zone{idx:02}")
        };
        let id =
            LocationId::new(&name).with_context(|| format!("invalid bench location {name}"))?;
        let spec = if idx == 0 {
            StarterLocationSpec::outdoors(id)
                .with_xsi_type("Farm")
                .with_map_path("Maps\\Farm")
                .with_is_farm(true)
        } else if !(8..15).contains(&idx) {
            StarterLocationSpec::outdoors(id).with_map_path(format!("Maps\\{name}"))
        } else {
            StarterLocationSpec::indoors(id).with_map_path(format!("Maps\\{name}"))
        };
        specs.push(spec);
    }
    Ok(specs)
}

/// Initializes a clean-room starter world with `location_count` locations inside `SQLite`
/// (`sqlite_path = None` uses `:memory:`) and returns `(storage, world, location_names)`.
pub(crate) async fn bootstrap_bench_world(
    sqlite_path: Option<&Path>,
    world_id: &str,
    location_count: usize,
    world_cfg: WorldConfig,
    schema: ProtocolSchema,
) -> Result<(Arc<dyn StorageBackend>, World, Vec<String>)> {
    let sqlite_cfg = match sqlite_path {
        Some(path) => SqliteConfig::file(path),
        None => SqliteConfig::in_memory(),
    };
    let storage: Arc<dyn StorageBackend> = Arc::new(
        SqliteStorage::connect(sqlite_cfg)
            .await
            .context("failed to connect benchmark SQLite storage")?,
    );
    storage
        .migrate()
        .await
        .context("failed to apply SQLite migrations for benchmark")?;

    let specs = build_bench_locations(location_count)?;
    let location_names: Vec<String> = specs
        .iter()
        .map(|s| s.definition.id.as_str().to_owned())
        .collect();
    let mut init_opts = WorldInitOptions::default()
        .with_world_id(world_id)
        .context("invalid benchmark world_id")?;
    init_opts.world_name = "Valleyd Bench Server".to_owned();
    init_opts.ten_minute_tick_ms = world_cfg.clock.ten_minute_tick_ms;
    init_opts.auto_pause_when_empty = world_cfg.clock.auto_pause_when_empty;
    init_opts.preset = StarterWorldPreset::Custom(specs);
    init_opts.overwrite = true;
    let _ = init_world_in_storage(&*storage, &init_opts)
        .await
        .context("failed to initialize benchmark world in SQLite")?;

    let snap = storage
        .load_snapshot(world_id)
        .await
        .context("failed to reload benchmark world snapshot")?
        .ok_or_else(|| anyhow!("benchmark world snapshot missing after init"))?;
    let world = World::restore_from_snapshot(world_cfg, schema, &snap)
        .context("failed to restore benchmark World from snapshot")?;
    Ok((storage, world, location_names))
}

/// Platform-generic monitor plugin verifying `PluginManager` + `EventBus` run on every tick.
pub(crate) struct BenchObserverPlugin {
    counter: Arc<AtomicU64>,
}

impl BenchObserverPlugin {
    pub(crate) fn new(counter: Arc<AtomicU64>) -> Self {
        Self { counter }
    }
}

impl Plugin for BenchObserverPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new("bench-observer", SemVer::new(1, 0, 0))
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        for kind in [
            EventKind::PlayerJoin,
            EventKind::PlayerLeave,
            EventKind::ChatMessage,
            EventKind::PlayerWarp,
            EventKind::FarmerDeltaValidate,
            EventKind::LocationDeltaValidate,
            EventKind::LocationMessage,
            EventKind::DayTransition,
        ] {
            let _sub_id = ctx.subscribe_monitor(kind);
        }
        Ok(())
    }

    fn on_event(
        &mut self,
        _event: &mut PluginEvent,
        _ctx: &mut EventContext<'_>,
    ) -> Result<EventOutcome, PluginError> {
        let _ = self.counter.fetch_add(1, Ordering::Relaxed);
        Ok(EventOutcome::Continue)
    }
}

/// Builds a valid `FarmerDelta (0)` updating `NetPosition.position` and `facingDirection`.
pub(crate) fn build_position_delta_envelope(
    schema: &ProtocolSchema,
    client: &MockClient,
    x: f32,
    y: f32,
    facing: i32,
) -> Result<OutgoingMessage> {
    let mut net_pos = NetFieldsDelta::new(NET_POSITION_TYPE);
    net_pos.set_field(schema, "position", NetFieldValue::Vector2 { x, y })?;
    let mut farmer = NetFieldsDelta::new(FARMER_TYPE);
    farmer.set_field(schema, "position", NetFieldValue::Nested(Box::new(net_pos)))?;
    farmer.set_field(schema, "facingDirection", NetFieldValue::Int32(facing))?;
    let payload =
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(schema, &farmer)?;
    Ok(client.build_farmer_delta(payload)?)
}

/// Builds a valid `LocationDelta (6)` mutating `GameLocation.objects` inside `location_name`.
pub(crate) fn build_location_delta_envelope(
    schema: &ProtocolSchema,
    client: &MockClient,
    location_name: &str,
    seq_tag: u64,
) -> Result<OutgoingMessage> {
    let mut loc = NetFieldsDelta::new(GAME_LOCATION_TYPE);
    let tag_bytes = seq_tag.to_le_bytes();
    loc.set_field(
        schema,
        "objects",
        NetFieldValue::Opaque(Bytes::copy_from_slice(&tag_bytes)),
    )?;
    let payload = ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(schema, &loc)?;
    Ok(client.build_location_delta(location_name, false, payload)?)
}

/// Builds a cheated `FarmerDelta (0)` attempting an illegal `maxStamina` or teleport/`NaN` mutation.
pub(crate) fn build_cheated_farmer_delta(
    schema: &ProtocolSchema,
    client: &MockClient,
    x: f32,
    y: f32,
    tamper_stamina: Option<i32>,
) -> Result<OutgoingMessage> {
    let mut net_pos = NetFieldsDelta::new(NET_POSITION_TYPE);
    net_pos.set_field(schema, "position", NetFieldValue::Vector2 { x, y })?;
    let mut farmer = NetFieldsDelta::new(FARMER_TYPE);
    farmer.set_field(schema, "position", NetFieldValue::Nested(Box::new(net_pos)))?;
    if let Some(stamina) = tamper_stamina {
        farmer.set_field(schema, "maxStamina", NetFieldValue::Int32(stamina))?;
    }
    let payload =
        ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(schema, &farmer)?;
    Ok(client.build_farmer_delta(payload)?)
}

/// Builds an illegal client-originated `TeamDelta (13)` attempting to forge `sharedMoney`.
pub(crate) fn build_cheated_team_delta(
    schema: &ProtocolSchema,
    client: &MockClient,
    forged_money: i32,
) -> Result<OutgoingMessage> {
    let mut team = NetFieldsDelta::new(FARMER_TEAM_TYPE);
    team.set_field(schema, "sharedMoney", NetFieldValue::Int32(forged_money))?;
    let payload = ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(schema, &team)?;
    Ok(client.build_team_delta(payload)?)
}

/// Builds an illegal client-originated `WorldDelta (12)` attempting to forge `timeOfDay`.
pub(crate) fn build_cheated_world_delta(
    schema: &ProtocolSchema,
    client: &MockClient,
    forged_time: i32,
) -> Result<OutgoingMessage> {
    let mut ws = NetFieldsDelta::new(NET_WORLD_STATE_TYPE);
    ws.set_field(schema, "timeOfDay", NetFieldValue::Int32(forged_time))?;
    let payload = ProvisionalV16NetFieldsDeltaCodec::new().encode_delta_to_bytes(schema, &ws)?;
    Ok(client.build_world_delta(payload)?)
}

/// Encodes a Lidgren `Discovery (136)` UDP datagram for flood testing.
pub(crate) fn encode_discovery_datagram() -> Result<Bytes> {
    let frame = encode_control_frame(
        &ControlMessage::Discovery(DiscoveryMessage {
            payload: Bytes::new(),
        }),
        &ControlCodecConfig::default(),
    )?;
    Ok(DatagramConfig::default().encode_datagram(&[frame])?)
}

/// Encodes a Lidgren `Connect (131)` UDP datagram with explicit `app_id` and `unique_id`.
pub(crate) fn encode_connect_datagram(app_id: &str, unique_id: i64) -> Result<Bytes> {
    let frame = encode_control_frame(
        &ControlMessage::Connect(ConnectMessage {
            app_id: app_id.to_owned(),
            unique_id,
            timestamp: 1.0,
            hail: Bytes::new(),
        }),
        &ControlCodecConfig::default(),
    )?;
    Ok(DatagramConfig::default().encode_datagram(&[frame])?)
}

/// Encodes an incomplete Lidgren `ReliableOrdered` fragment datagram with configurable
/// `total_bits` and `chunk_byte_size` to exercise all `FragmentReassembler` DoS defenses.
pub(crate) fn encode_dos_fragment_datagram(
    seq: u16,
    group: u32,
    total_bits: u32,
    chunk_byte_size: u32,
) -> Result<Bytes> {
    let hdr = FragmentHeader {
        group,
        total_bits,
        chunk_byte_size,
        chunk_number: 0,
    };
    let chunk_len = usize::try_from(chunk_byte_size).context("chunk_byte_size overflow")?;
    let mut payload = BytesMut::with_capacity(chunk_len.saturating_add(24));
    hdr.encode(&mut payload);
    payload.resize(payload.len().saturating_add(chunk_len), 0xABu8);
    let frame = Frame::new(
        NetMessageType::UserReliableOrdered(ChannelId::ZERO),
        seq,
        true,
        payload.freeze(),
    )?;
    Ok(DatagramConfig::default().encode_datagram(&[frame])?)
}

/// Builds compressed `zlib` and `gzip` zip-bomb payloads (`9 MiB` inflated → `~9 KiB` on wire)
/// exceeding `DEFAULT_MAX_DECOMPRESSED_BYTES` (`8 MiB`).
pub(crate) fn build_zip_bomb_payloads() -> Result<(Bytes, Bytes)> {
    let zeros = vec![0u8; 9 * 1024 * 1024];
    let permissive = CompressionLimits::default()
        .with_max_input_bytes(10 * 1024 * 1024)
        .with_max_decompressed_bytes(10 * 1024 * 1024)
        .with_max_expansion_ratio(None);
    let zlib = ZlibCompressor::with_config(CompressionLevel::Best, permissive).compress(&zeros)?;
    let gzip = GzipCompressor::with_config(CompressionLevel::Best, permissive).compress(&zeros)?;
    Ok((zlib, gzip))
}

/// Deterministic virtual bot holding its own Sans-I/O `LidgrenPeer` and `MockClient`.
pub(crate) struct VirtualBot {
    pub(crate) addr: SocketAddr,
    pub(crate) peer: LidgrenPeer,
    pub(crate) mock: MockClient,
    pub(crate) farmer_id: i64,
    pub(crate) location_idx: usize,
    pub(crate) expected_location: String,
    pub(crate) previous_location: Option<String>,
    pub(crate) pos_x: f32,
    pub(crate) pos_y: f32,
    pub(crate) aoi_envelopes_received: u64,
    pub(crate) chat_ru_received: u64,
    pub(crate) cross_location_leaks: u64,
    pub(crate) pending_tx: Vec<Bytes>,
}

impl VirtualBot {
    pub(crate) fn new(
        idx: usize,
        farmer_id: i64,
        name: String,
        auto_ack_day_sync: bool,
    ) -> Result<Self> {
        let octet_hi = u8::try_from((idx / 250) + 1).context("bot IP overflow")?;
        let octet_lo = u8::try_from((idx % 250) + 1).context("bot IP overflow")?;
        let addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 44, octet_hi, octet_lo)),
            40_000,
        );
        let peer_cfg = PeerConfig::client(APP_IDENTIFIER, farmer_id.saturating_add(10_000))?;
        let peer = LidgrenPeer::new(peer_cfg)?;
        let mock_cfg =
            MockClientConfig::vanilla(farmer_id, name).with_auto_ack_day_sync(auto_ack_day_sync);
        Ok(Self {
            addr,
            peer,
            mock: MockClient::new(mock_cfg),
            farmer_id,
            location_idx: 0,
            expected_location: "Farm".to_owned(),
            previous_location: None,
            pos_x: 0.0,
            pos_y: 0.0,
            aoi_envelopes_received: 0,
            chat_ru_received: 0,
            cross_location_leaks: 0,
            pending_tx: Vec::new(),
        })
    }

    fn matches_expected_location(&self, loc: &str) -> bool {
        loc == self.expected_location
            || self
                .previous_location
                .as_deref()
                .is_some_and(|prev| prev == loc)
    }

    pub(crate) fn queue_envelope(
        &mut self,
        server_addr: SocketAddr,
        wire: &WireCodec,
        env: &OutgoingMessage,
    ) -> Result<()> {
        let encoded = wire.encode_envelope(env)?;
        self.peer
            .send_reliable_ordered(server_addr, ChannelId::ZERO, encoded)?;
        Ok(())
    }

    pub(crate) fn queue_raw_payload(&mut self, server_addr: SocketAddr, raw: Bytes) -> Result<()> {
        self.peer
            .send_reliable_ordered(server_addr, ChannelId::ZERO, raw)?;
        Ok(())
    }

    pub(crate) fn poll_and_handle(
        &mut self,
        now: Duration,
        server_addr: SocketAddr,
        wire: &WireCodec,
    ) -> Result<()> {
        let out = self.peer.poll(now);
        for d in out.datagrams {
            self.pending_tx.push(d.payload);
        }
        let now_ms = u64::try_from(now.as_millis()).unwrap_or(u64::MAX);
        for event in out.events {
            self.handle_peer_event(event, now_ms, server_addr, wire)?;
        }
        let follow = self.peer.poll(now);
        for d in follow.datagrams {
            self.pending_tx.push(d.payload);
        }
        Ok(())
    }

    pub(crate) fn drain_pending_tx(&mut self) -> Vec<Bytes> {
        std::mem::take(&mut self.pending_tx)
    }

    fn handle_peer_event(
        &mut self,
        event: PeerEvent,
        now_ms: u64,
        server_addr: SocketAddr,
        wire: &WireCodec,
    ) -> Result<()> {
        match event {
            PeerEvent::DiscoveryResponse { payload, .. } => {
                let _ = self.mock.handle_discovery_response(&payload)?;
            }
            PeerEvent::Connected { .. } => {
                self.mock.on_transport_connected(now_ms)?;
            }
            PeerEvent::MessageReceived {
                channel, payload, ..
            } if channel == ChannelId::ZERO => {
                let envs = wire.decode_envelopes(&payload)?;
                for env in envs {
                    self.inspect_inbound_envelope(&env);
                    let replies = self.mock.handle_server_envelope(&env)?;
                    for reply in replies {
                        self.queue_envelope(server_addr, wire, &reply)?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn inspect_inbound_envelope(&mut self, env: &OutgoingMessage) {
        if !self.mock.is_in_world() {
            return;
        }
        match env.message_type {
            MessageType::LocationDelta => {
                self.aoi_envelopes_received = self.aoi_envelopes_received.saturating_add(1);
                match ProvisionalV16LocationDeltaCodec::new().decode_envelope(env) {
                    Ok(pkt) if !self.matches_expected_location(&pkt.location_name) => {
                        self.cross_location_leaks = self.cross_location_leaks.saturating_add(1);
                    }
                    Ok(_) => {}
                    Err(_) => {
                        self.cross_location_leaks = self.cross_location_leaks.saturating_add(1);
                    }
                }
            }
            MessageType::LocationMessage => {
                self.aoi_envelopes_received = self.aoi_envelopes_received.saturating_add(1);
                match ProvisionalV16LocationMessageCodec::new().decode_envelope(env) {
                    Ok(msg) => {
                        if let Some(location_name) = msg.location_name()
                            && !self.matches_expected_location(location_name)
                        {
                            self.cross_location_leaks = self.cross_location_leaks.saturating_add(1);
                        }
                    }
                    Err(_) => {
                        self.cross_location_leaks = self.cross_location_leaks.saturating_add(1);
                    }
                }
            }
            MessageType::WarpFarmer => {
                self.aoi_envelopes_received = self.aoi_envelopes_received.saturating_add(1);
                if ProvisionalV16WarpFarmerCodec::new()
                    .decode_envelope(env)
                    .is_err()
                {
                    self.cross_location_leaks = self.cross_location_leaks.saturating_add(1);
                }
            }
            MessageType::FarmerDelta => {
                self.aoi_envelopes_received = self.aoi_envelopes_received.saturating_add(1);
            }
            MessageType::ChatMessage => {
                if let Ok(chat) = ProvisionalV16ChatCodec::new().decode_envelope(env)
                    && chat.language == LanguageCode::Ru
                {
                    self.chat_ru_received = self.chat_ru_received.saturating_add(1);
                }
            }
            _ => {}
        }
    }
}

/// Full-stack in-process server harness pairing Sans-I/O `LidgrenPeer` + `WireCodec` + `World` +
/// `PluginManager` + non-blocking `AutosaveWorker` (`SQLite`).
pub(crate) struct VirtualServerRig {
    pub(crate) server_addr: SocketAddr,
    pub(crate) schema: ProtocolSchema,
    pub(crate) wire: WireCodec,
    pub(crate) peer: LidgrenPeer,
    pub(crate) world: World,
    pub(crate) plugins: PluginManager,
    pub(crate) plugin_events_counter: Arc<AtomicU64>,
    pub(crate) autosave_scheduler: Option<AutosaveScheduler>,
    pub(crate) autosave_worker: Option<AutosaveWorker>,
    pub(crate) next_session_id: u64,
    pub(crate) addr_to_session: BTreeMap<SocketAddr, SessionId>,
    pub(crate) session_to_addr: BTreeMap<SessionId, SocketAddr>,
    pub(crate) aoi_traffic: AoiTrafficReport,
    pub(crate) chat_messages_broadcast: u64,
    pub(crate) zip_bombs_rejected: u64,
    pub(crate) spoofed_envelopes_rejected: u64,
    pub(crate) tampered_deltas_rejected: u64,
    pub(crate) rollback_envelopes_sent: u64,
    pub(crate) discovery_responses_sent: u64,
    pub(crate) max_discovery_response_bytes_seen: usize,
    pub(crate) track_aoi_traffic: bool,
}

impl VirtualServerRig {
    pub(crate) fn new(
        world: World,
        schema: ProtocolSchema,
        peer_cfg: PeerConfig,
        compression_codec: CompressionCodecKind,
        autosave_cfg: Option<AutosaveConfig>,
        storage: Option<&Arc<dyn StorageBackend>>,
    ) -> Result<Self> {
        let mut peer = LidgrenPeer::new(peer_cfg)?;
        let disc = world.build_discovery_response()?;
        peer.set_discovery_response(Some(disc))?;

        let net_cfg = NetworkSection {
            compression_enabled: compression_codec != CompressionCodecKind::None,
            compression_codec,
            ..NetworkSection::default()
        };
        let wire = WireCodec::from_network_config(&net_cfg, schema.message_id_map().clone());

        let counter = Arc::new(AtomicU64::new(0));
        let mut plugins = PluginManager::new();
        plugins.register(Box::new(BenchObserverPlugin::new(Arc::clone(&counter))))?;
        let _ = plugins.load_all()?;
        let _ = plugins.enable_all()?;

        let (autosave_scheduler, autosave_worker) = match (autosave_cfg, storage) {
            (Some(cfg), Some(st)) => (
                Some(AutosaveScheduler::for_world(cfg, &world)?),
                Some(AutosaveWorker::spawn(Arc::clone(st))),
            ),
            _ => (None, None),
        };

        Ok(Self {
            server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 44, 255, 1)), 24_642),
            schema,
            wire,
            peer,
            world,
            plugins,
            plugin_events_counter: counter,
            autosave_scheduler,
            autosave_worker,
            next_session_id: 1,
            addr_to_session: BTreeMap::new(),
            session_to_addr: BTreeMap::new(),
            aoi_traffic: AoiTrafficReport::default(),
            chat_messages_broadcast: 0,
            zip_bombs_rejected: 0,
            spoofed_envelopes_rejected: 0,
            tampered_deltas_rejected: 0,
            rollback_envelopes_sent: 0,
            discovery_responses_sent: 0,
            max_discovery_response_bytes_seen: 0,
            track_aoi_traffic: false,
        })
    }

    /// Processes a batch of inbound UDP datagrams plus one simulation tick of `dt_ms` and returns
    /// all outbound server UDP datagrams generated during that tick.
    pub(crate) fn execute_server_tick(
        &mut self,
        now: Duration,
        dt_ms: u64,
        inbound: Vec<(SocketAddr, Bytes)>,
    ) -> Result<Vec<OutboundDatagram>> {
        for (src, payload) in inbound {
            self.peer.handle_datagram(now, src, payload);
        }
        let first_poll = self.peer.poll(now);
        let mut outbound = first_poll.datagrams;
        self.observe_outbound_discovery(&outbound);

        for event in first_poll.events {
            self.handle_peer_event(event)?;
        }

        if dt_ms > 0 {
            let step = self.world.tick(dt_ms)?;
            self.dispatch_world_output(&step);
            let _ = self.plugins.tick(self.world.now_ms());
            self.apply_plugin_effects();
            self.poll_autosave();
        }

        let second_poll = self.peer.poll(now);
        self.observe_outbound_discovery(&second_poll.datagrams);
        outbound.extend(second_poll.datagrams);
        Ok(outbound)
    }

    fn observe_outbound_discovery(&mut self, datagrams: &[OutboundDatagram]) {
        for d in datagrams {
            if d.payload.first().copied() == Some(137) {
                self.discovery_responses_sent = self.discovery_responses_sent.saturating_add(1);
                if d.payload.len() > self.max_discovery_response_bytes_seen {
                    self.max_discovery_response_bytes_seen = d.payload.len();
                }
            }
        }
    }

    fn handle_peer_event(&mut self, event: PeerEvent) -> Result<()> {
        match event {
            PeerEvent::Connected { addr, .. } => {
                let sid = SessionId(self.next_session_id);
                self.next_session_id = self.next_session_id.saturating_add(1);
                self.addr_to_session.insert(addr, sid);
                self.session_to_addr.insert(sid, addr);
                let out = self.world.on_session_connected(sid)?;
                self.dispatch_world_output(&out);
            }
            PeerEvent::Disconnected { addr, .. } => {
                if let Some(sid) = self.addr_to_session.remove(&addr) {
                    let _ = self.session_to_addr.remove(&sid);
                    let out = self.world.on_session_disconnected(sid);
                    self.dispatch_world_output(&out);
                }
            }
            PeerEvent::MessageReceived {
                addr,
                channel,
                payload,
                ..
            } if channel == ChannelId::ZERO => {
                self.handle_inbound_payload(addr, &payload);
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_inbound_payload(&mut self, addr: SocketAddr, payload: &[u8]) {
        let Some(&sid) = self.addr_to_session.get(&addr) else {
            return;
        };
        let envelopes = match self.wire.decode_envelopes(payload) {
            Ok(envs) => envs,
            Err(err) => {
                let msg = err.to_string();
                if msg.contains("rejected zlib-compressed")
                    || msg.contains("rejected gzip-compressed")
                    || msg.contains("expansion ratio")
                    || msg.contains("decompressed")
                {
                    self.zip_bombs_rejected = self.zip_bombs_rejected.saturating_add(1);
                }
                return;
            }
        };
        for env in envelopes {
            let result = {
                let mut bridge = WorldEventBridge::new(&mut self.plugins);
                self.world
                    .handle_client_envelope_with_hook(sid, &env, &mut bridge)
            };
            match result {
                Ok(output) => {
                    self.dispatch_world_output(&output);
                    self.apply_plugin_effects();
                }
                Err(valleyd_world::WorldError::SpoofedFarmerId { .. }) => {
                    self.spoofed_envelopes_rejected =
                        self.spoofed_envelopes_rejected.saturating_add(1);
                }
                Err(_) => {}
            }
        }
    }

    pub(crate) fn dispatch_world_output(&mut self, output: &WorldStepOutput) {
        if let Some(sched) = self.autosave_scheduler.as_mut() {
            sched.observe_step_output(output);
        }
        {
            let mut bridge = WorldEventBridge::new(&mut self.plugins);
            let _ = bridge.observe_world_step(output, self.world.now_ms());
        }
        self.observe_world_events(&output.events);
        self.execute_world_actions(&output.actions, &output.events);
    }

    fn observe_world_events(&mut self, events: &[WorldEvent]) {
        for ev in events {
            match ev {
                WorldEvent::ChatMessageRouted { .. } => {
                    self.chat_messages_broadcast = self.chat_messages_broadcast.saturating_add(1);
                }
                WorldEvent::DeltaRejected { reason, .. } => {
                    if format!("{reason:?}").contains("SpoofedFarmerId") {
                        self.spoofed_envelopes_rejected =
                            self.spoofed_envelopes_rejected.saturating_add(1);
                    } else {
                        self.tampered_deltas_rejected =
                            self.tampered_deltas_rejected.saturating_add(1);
                    }
                }
                WorldEvent::LocationPacketRejected { reason, .. } => {
                    if format!("{reason:?}").contains("SpoofedFarmerId") {
                        self.spoofed_envelopes_rejected =
                            self.spoofed_envelopes_rejected.saturating_add(1);
                    } else {
                        self.tampered_deltas_rejected =
                            self.tampered_deltas_rejected.saturating_add(1);
                    }
                }
                WorldEvent::ChatMessageRejected { reason, .. }
                    if reason.contains("spoof") || reason.contains("farmer") =>
                {
                    self.spoofed_envelopes_rejected =
                        self.spoofed_envelopes_rejected.saturating_add(1);
                }
                _ => {}
            }
        }
    }

    fn execute_world_actions(&mut self, actions: &[WorldAction], events: &[WorldEvent]) {
        let online = u64::try_from(self.world.online_player_count()).unwrap_or(0);
        for action in actions {
            match action {
                WorldAction::SendEnvelope {
                    session_id,
                    envelope,
                } => self.send_single_envelope(*session_id, envelope),
                WorldAction::BroadcastEnvelope {
                    recipients,
                    envelope,
                } => self.broadcast_envelope(recipients, envelope, events, online),
                WorldAction::DisconnectSession { session_id, reason } => {
                    if let Some(addr) = self.session_to_addr.remove(session_id) {
                        let _ = self.addr_to_session.remove(&addr);
                        if let Err(err) = self.peer.disconnect(addr, reason.clone()) {
                            debug!(%addr, error = %err, "virtual rig failed to disconnect session");
                        }
                    }
                }
            }
        }
    }

    fn send_single_envelope(&mut self, session_id: SessionId, envelope: &OutgoingMessage) {
        if matches!(
            envelope.message_type,
            MessageType::FarmerDelta
                | MessageType::LocationDelta
                | MessageType::TeamDelta
                | MessageType::WorldDelta
        ) {
            self.rollback_envelopes_sent = self.rollback_envelopes_sent.saturating_add(1);
        }
        if let Some(&addr) = self.session_to_addr.get(&session_id)
            && let Ok(bytes) = self.wire.encode_envelope(envelope)
            && let Err(err) = self
                .peer
                .send_reliable_ordered(addr, ChannelId::ZERO, bytes)
        {
            debug!(%addr, error = %err, "virtual rig failed to queue SendEnvelope");
        }
    }

    fn broadcast_envelope(
        &mut self,
        recipients: &[SessionId],
        envelope: &OutgoingMessage,
        events: &[WorldEvent],
        online: u64,
    ) {
        if self.track_aoi_traffic {
            self.check_server_side_aoi_leaks(recipients, envelope, events);
        }
        let Ok(bytes) = self.wire.encode_envelope(envelope) else {
            return;
        };
        let byte_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let mut sent = 0u64;
        for &sid in recipients {
            if let Some(&addr) = self.session_to_addr.get(&sid) {
                match self
                    .peer
                    .send_reliable_ordered(addr, ChannelId::ZERO, bytes.clone())
                {
                    Ok(()) => sent = sent.saturating_add(1),
                    Err(err) => {
                        debug!(%addr, error = %err, "virtual rig failed to queue BroadcastEnvelope");
                    }
                }
            }
        }
        if self.track_aoi_traffic && is_aoi_message_type(envelope.message_type) {
            self.aoi_traffic.record_broadcast(byte_len, sent, online);
            self.bump_aoi_kind(envelope.message_type);
        }
    }

    fn check_server_side_aoi_leaks(
        &mut self,
        recipients: &[SessionId],
        envelope: &OutgoingMessage,
        events: &[WorldEvent],
    ) {
        if !is_aoi_message_type(envelope.message_type) {
            return;
        }
        let Some((loc_a, loc_b)) = self.resolve_allowed_aoi_locations(envelope, events) else {
            self.aoi_traffic.cross_location_leaks =
                self.aoi_traffic.cross_location_leaks.saturating_add(1);
            return;
        };
        for &sid in recipients {
            match self.world.player_by_session(sid) {
                Some(player) => {
                    let actual = player.location.as_str();
                    let in_a = actual == loc_a;
                    let in_b = loc_b.as_deref().is_some_and(|b| actual == b);
                    if !in_a && !in_b {
                        self.aoi_traffic.cross_location_leaks =
                            self.aoi_traffic.cross_location_leaks.saturating_add(1);
                    }
                }
                None => {
                    self.aoi_traffic.cross_location_leaks =
                        self.aoi_traffic.cross_location_leaks.saturating_add(1);
                }
            }
        }
    }

    fn resolve_allowed_aoi_locations(
        &self,
        envelope: &OutgoingMessage,
        events: &[WorldEvent],
    ) -> Option<(String, Option<String>)> {
        match envelope.message_type {
            MessageType::FarmerDelta => self
                .world
                .player_by_farmer(FarmerId(envelope.source_farmer_id))
                .map(|p| (p.location.as_str().to_owned(), None)),
            MessageType::LocationDelta => ProvisionalV16LocationDeltaCodec::new()
                .decode_envelope(envelope)
                .ok()
                .map(|pkt| (pkt.location_name, None)),
            MessageType::LocationMessage => ProvisionalV16LocationMessageCodec::new()
                .decode_envelope(envelope)
                .ok()
                .and_then(|msg| msg.location_name().map(|s| (s.to_owned(), None))),
            MessageType::WarpFarmer => {
                let warp = ProvisionalV16WarpFarmerCodec::new()
                    .decode_envelope(envelope)
                    .ok()?;
                let from_loc = events.iter().find_map(|ev| match ev {
                    WorldEvent::PlayerWarped {
                        farmer_id,
                        from_location,
                        to_location,
                        ..
                    } if farmer_id.0 == envelope.source_farmer_id
                        && to_location.as_str() == warp.location_name =>
                    {
                        Some(from_location.as_str().to_owned())
                    }
                    _ => None,
                })?;
                Some((from_loc, Some(warp.location_name)))
            }
            _ => None,
        }
    }

    fn bump_aoi_kind(&mut self, msg_type: MessageType) {
        match msg_type {
            MessageType::FarmerDelta => {
                self.aoi_traffic.farmer_deltas_routed =
                    self.aoi_traffic.farmer_deltas_routed.saturating_add(1);
            }
            MessageType::LocationDelta => {
                self.aoi_traffic.location_deltas_routed =
                    self.aoi_traffic.location_deltas_routed.saturating_add(1);
            }
            MessageType::LocationMessage => {
                self.aoi_traffic.location_messages_routed =
                    self.aoi_traffic.location_messages_routed.saturating_add(1);
            }
            MessageType::WarpFarmer => {
                self.aoi_traffic.warps_processed =
                    self.aoi_traffic.warps_processed.saturating_add(1);
            }
            _ => {}
        }
    }

    fn apply_plugin_effects(&mut self) {
        let effects = self.plugins.drain_effects();
        if effects.is_empty() {
            return;
        }
        if let Ok(outputs) = apply_plugin_effects(&mut self.world, &effects) {
            for out in &outputs {
                self.dispatch_world_output(out);
            }
        }
    }

    fn poll_autosave(&mut self) {
        let Some(sched) = self.autosave_scheduler.as_mut() else {
            return;
        };
        let Some(worker) = self.autosave_worker.as_ref() else {
            return;
        };
        if let Some(trigger) = sched.poll_world(self.world.now_ms(), &self.world)
            && let Ok(snap) = self.world.capture_snapshot()
        {
            match worker.submit(snap, trigger) {
                SubmitOutcome::Queued { .. }
                | SubmitOutcome::Coalesced { .. }
                | SubmitOutcome::RejectedShuttingDown => {}
            }
        }
    }
}

const fn is_aoi_message_type(msg_type: MessageType) -> bool {
    matches!(
        msg_type,
        MessageType::FarmerDelta
            | MessageType::LocationDelta
            | MessageType::LocationMessage
            | MessageType::WarpFarmer
    )
}

/// Connects `bots` sequentially in bounded batches so `max_pending_handshakes` is never exceeded
/// while exercising full `Discovery (136)` + Lidgren 3-way handshake + SDV join flow.
pub(crate) fn connect_virtual_bots(
    rig: &mut VirtualServerRig,
    bots: &mut [VirtualBot],
    now: &mut Duration,
    batch_size: usize,
) -> Result<()> {
    let step = batch_size.max(1);
    let mut offset = 0usize;
    while offset < bots.len() {
        let end = (offset + step).min(bots.len());
        for bot in &mut bots[offset..end] {
            bot.peer.send_discovery(rig.server_addr, Bytes::new())?;
            bot.peer.connect(*now, rig.server_addr, Bytes::new())?;
        }
        let mut rounds = 0usize;
        while !bots[offset..end].iter().all(|b| b.mock.is_in_world()) {
            *now += Duration::from_millis(5);
            let _ = pump_network_round(rig, bots, *now, 0, Vec::new())?;
            rounds += 1;
            if rounds > 64 {
                anyhow::bail!(
                    "virtual bots batch {offset}..{end} failed to complete join handshake within 64 rounds"
                );
            }
        }
        offset = end;
    }
    Ok(())
}

/// Pumps datagrams between `rig` and `bots` for one virtual step at `now`, advancing server
/// virtual time by `dt_ms` and returning the CPU duration spent inside `rig.execute_server_tick`.
pub(crate) fn pump_network_round(
    rig: &mut VirtualServerRig,
    bots: &mut [VirtualBot],
    now: Duration,
    dt_ms: u64,
    extra_inbound: Vec<(SocketAddr, Bytes)>,
) -> Result<Duration> {
    let mut inbound = extra_inbound;
    for bot in bots.iter_mut() {
        bot.poll_and_handle(now, rig.server_addr, &rig.wire)?;
        for payload in bot.drain_pending_tx() {
            inbound.push((bot.addr, payload));
        }
    }

    let tick_start = std::time::Instant::now();
    let outbound = rig.execute_server_tick(now, dt_ms, inbound)?;
    let tick_cpu = tick_start.elapsed();

    let mut addr_index: BTreeMap<SocketAddr, usize> = BTreeMap::new();
    for (idx, bot) in bots.iter().enumerate() {
        addr_index.insert(bot.addr, idx);
    }
    for d in outbound {
        if let Some(&idx) = addr_index.get(&d.addr) {
            bots[idx]
                .peer
                .handle_datagram(now, rig.server_addr, d.payload);
        }
    }

    for bot in bots.iter_mut() {
        bot.poll_and_handle(now, rig.server_addr, &rig.wire)?;
    }
    Ok(tick_cpu)
}
