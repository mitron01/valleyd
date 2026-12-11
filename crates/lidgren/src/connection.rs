//! Per-connection Sans-I/O state machine for Lidgren Gen3 UDP peers.
//!
//! Manages 3-way handshake retries/timeouts, `Ping`/`Pong` heartbeat and RTT smoothing,
//! provisional `ExpandMTU` probing, multi-channel `ReliableOrdered` delivery with cross-channel
//! ACK batching, and post-ordering fragment reassembly strictly on virtual time (`Duration`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;

use crate::DEFAULT_MTU;
use crate::ack::{AckEntry, decode_ack_frame, pack_ack_frames};
use crate::control::{
    ConnectMessage, ConnectResponseMessage, ConnectionEstablishedMessage, ControlCodecConfig,
    ControlMessage, ExpandMtuMode, ExpandMtuRequestMessage, ExpandMtuSuccessMessage,
    MAX_EXPAND_MTU_SIZE, MIN_EXPAND_MTU_SIZE, PingMessage, PongMessage, duration_to_lidgren_time,
    encode_control_frame,
};
use crate::datagram::DatagramConfig;
use crate::error::{ConfigError, PeerError, ReliableError};
use crate::fragment::{FragmentReassembler, Fragmenter};
use crate::frame::Frame;
use crate::message_type::{ChannelId, NetMessageType};
use crate::peer::{OutboundDatagram, PeerConfig, PeerEvent, PeerStats};
use crate::reliable_ordered::{
    ReliableOrderedConfig, ReliableOrderedReceiver, ReliableOrderedSender,
};
use crate::sequence::SequenceNumber;

/// Default interval between provisional `ExpandMTU` probe attempts (`2 s`).
pub const DEFAULT_EXPAND_MTU_FREQUENCY: Duration = Duration::from_secs(2);

/// Default failed probe attempts at a given size before narrowing the binary search (`5`).
pub const DEFAULT_EXPAND_MTU_FAIL_ATTEMPTS: u32 = 5;

const EXPAND_MTU_CONVERGENCE_STEP: usize = 16;

/// Lifecycle state of a Lidgren Gen3 connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionStatus {
    /// Client sent `Connect (131)` and awaits `ConnectResponse (132)`.
    InitiatedConnect,
    /// Server received `Connect (131)`, replied `ConnectResponse (132)`, and awaits `ConnectionEstablished (133)`.
    RespondedConnect,
    /// 3-way handshake completed; reliable channels, heartbeats, and `ExpandMTU` are active.
    Connected,
    /// Connection has been terminated.
    Disconnected,
}

/// Structured reason explaining why a connection terminated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisconnectReason {
    /// Remote peer sent a graceful `Disconnect (135)` with a UTF-8 reason string.
    RemoteGraceful(String),
    /// Local peer initiated a graceful `Disconnect (135)` with a UTF-8 reason string.
    LocalGraceful(String),
    /// Connection exceeded inactivity timeout without receiving valid traffic.
    TimedOut,
    /// Handshake failed to complete before the configured handshake deadline.
    HandshakeTimedOut,
    /// A `ReliableOrdered` channel exhausted its configured retransmission cap.
    MaxRetransmitsExceeded {
        /// Channel whose in-flight frame timed out.
        channel: ChannelId,
        /// Sequence number that exceeded the retransmission limit.
        sequence: SequenceNumber,
        /// Number of retransmissions attempted before terminating.
        retransmits: u32,
    },
    /// Handshake was explicitly rejected.
    HandshakeRejected(String),
}

/// Provisional (Lidgren Gen3 revision-dependent): configuration for `ExpandMTU` negotiation.
///
/// Defaults to [`ExpandMtuMode::Disabled`] so unverified wire IDs (`140`/`141` vs `142`/`143`)
/// are never transmitted unless explicitly enabled; requires live verification (`Gate L1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpandMtuConfig {
    mode: ExpandMtuMode,
    max_mtu: usize,
    frequency: Duration,
    fail_attempts: u32,
    auto_initiate: bool,
}

impl Default for ExpandMtuConfig {
    fn default() -> Self {
        Self {
            mode: ExpandMtuMode::Disabled,
            max_mtu: DEFAULT_MTU,
            frequency: DEFAULT_EXPAND_MTU_FREQUENCY,
            fail_attempts: DEFAULT_EXPAND_MTU_FAIL_ATTEMPTS,
            auto_initiate: false,
        }
    }
}

impl ExpandMtuConfig {
    /// Provisional: creates a validated [`ExpandMtuConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if custom wire IDs are invalid, `max_mtu` lies outside
    /// `MIN_EXPAND_MTU_SIZE..=MAX_EXPAND_MTU_SIZE`, `frequency` is zero, or `fail_attempts == 0`.
    pub fn new(
        mode: ExpandMtuMode,
        max_mtu: usize,
        frequency: Duration,
        fail_attempts: u32,
        auto_initiate: bool,
    ) -> Result<Self, ConfigError> {
        mode.validate()?;
        if !(MIN_EXPAND_MTU_SIZE..=MAX_EXPAND_MTU_SIZE).contains(&max_mtu) {
            return Err(ConfigError::InvalidExpandMtuLimit {
                max_mtu,
                min: MIN_EXPAND_MTU_SIZE,
                max: MAX_EXPAND_MTU_SIZE,
            });
        }
        if frequency.is_zero() {
            return Err(ConfigError::ZeroDuration { field: "frequency" });
        }
        if fail_attempts == 0 {
            return Err(ConfigError::ZeroLimit {
                field: "fail_attempts",
            });
        }
        Ok(Self {
            mode,
            max_mtu,
            frequency,
            fail_attempts,
            auto_initiate,
        })
    }

    /// Returns a copy with an updated provisional [`ExpandMtuMode`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidExpandMtuIds`] for invalid custom wire IDs.
    pub fn with_mode(mut self, mode: ExpandMtuMode) -> Result<Self, ConfigError> {
        mode.validate()?;
        self.mode = mode;
        Ok(self)
    }

    /// Returns a copy with an updated maximum target MTU (`MIN_EXPAND_MTU_SIZE..=MAX_EXPAND_MTU_SIZE`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidExpandMtuLimit`] if `max_mtu` is out of range.
    pub fn with_max_mtu(mut self, max_mtu: usize) -> Result<Self, ConfigError> {
        if !(MIN_EXPAND_MTU_SIZE..=MAX_EXPAND_MTU_SIZE).contains(&max_mtu) {
            return Err(ConfigError::InvalidExpandMtuLimit {
                max_mtu,
                min: MIN_EXPAND_MTU_SIZE,
                max: MAX_EXPAND_MTU_SIZE,
            });
        }
        self.max_mtu = max_mtu;
        Ok(self)
    }

    /// Returns a copy with an updated probe interval (`> 0`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ZeroDuration`] if `frequency` is zero.
    pub fn with_frequency(mut self, frequency: Duration) -> Result<Self, ConfigError> {
        if frequency.is_zero() {
            return Err(ConfigError::ZeroDuration { field: "frequency" });
        }
        self.frequency = frequency;
        Ok(self)
    }

    /// Returns a copy with an updated per-size failure threshold (`>= 1`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ZeroLimit`] if `fail_attempts == 0`.
    pub fn with_fail_attempts(mut self, fail_attempts: u32) -> Result<Self, ConfigError> {
        if fail_attempts == 0 {
            return Err(ConfigError::ZeroLimit {
                field: "fail_attempts",
            });
        }
        self.fail_attempts = fail_attempts;
        Ok(self)
    }

    /// Returns a copy enabling or disabling automatic outbound `ExpandMTU` probing upon connect.
    #[must_use]
    pub const fn with_auto_initiate(mut self, auto_initiate: bool) -> Self {
        self.auto_initiate = auto_initiate;
        self
    }

    /// Returns the configured provisional [`ExpandMtuMode`].
    #[must_use]
    pub const fn mode(&self) -> ExpandMtuMode {
        self.mode
    }

    /// Returns the maximum target MTU in bytes.
    #[must_use]
    pub const fn max_mtu(&self) -> usize {
        self.max_mtu
    }

    /// Returns the probe retry interval.
    #[must_use]
    pub const fn frequency(&self) -> Duration {
        self.frequency
    }

    /// Returns the failed-attempts threshold before narrowing the probe size.
    #[must_use]
    pub const fn fail_attempts(&self) -> u32 {
        self.fail_attempts
    }

    /// Returns whether this peer automatically initiates `ExpandMTU` probes after handshake.
    #[must_use]
    pub const fn auto_initiate(&self) -> bool {
        self.auto_initiate
    }
}

/// Read-only diagnostic snapshot of a connection managed by [`crate::LidgrenPeer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionInfo {
    /// Current lifecycle state of the connection.
    pub status: ConnectionStatus,
    /// Remote peer 64-bit unique identifier once learned during handshake.
    pub remote_unique_id: Option<i64>,
    /// Currently active confirmed MTU in bytes used for outbound datagrams and fragmentation.
    pub current_mtu: usize,
    /// Most recent measured round-trip time from `Ping`/`Pong`.
    pub last_rtt: Option<Duration>,
    /// Exponentially weighted moving average round-trip time from `Ping`/`Pong`.
    pub average_rtt: Option<Duration>,
    /// Number of incomplete fragment reassembly groups currently held for this connection.
    pub active_fragment_groups: usize,
    /// Total buffered bytes reserved by incomplete fragment reassembly groups.
    pub buffered_fragment_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpandStatus {
    Idle,
    InProgress,
    Finished,
}

#[derive(Debug, Clone)]
struct ExpandMtuState {
    status: ExpandStatus,
    last_confirmed_mtu: usize,
    highest_failed_mtu: Option<usize>,
    current_probe_mtu: usize,
    attempts_on_probe: u32,
    next_probe_at: Option<Duration>,
}

impl ExpandMtuState {
    fn new(initial_mtu: usize) -> Self {
        Self {
            status: ExpandStatus::Idle,
            last_confirmed_mtu: initial_mtu,
            highest_failed_mtu: None,
            current_probe_mtu: initial_mtu,
            attempts_on_probe: 0,
            next_probe_at: None,
        }
    }

    fn start(&mut self, now: Duration, current_mtu: usize, cfg: ExpandMtuConfig) {
        self.last_confirmed_mtu = current_mtu;
        if cfg.mode.is_enabled() && cfg.auto_initiate && cfg.max_mtu > current_mtu {
            self.status = ExpandStatus::InProgress;
            self.highest_failed_mtu = None;
            self.current_probe_mtu = cfg.max_mtu;
            self.attempts_on_probe = 0;
            self.next_probe_at = Some(now);
        } else {
            self.status = ExpandStatus::Finished;
            self.next_probe_at = None;
        }
    }

    fn poll_probe(
        &mut self,
        now: Duration,
        cfg: ExpandMtuConfig,
        codec_cfg: &ControlCodecConfig,
        special_out: &mut Vec<Bytes>,
    ) {
        if self.status != ExpandStatus::InProgress || !cfg.mode.is_enabled() {
            return;
        }
        let Some(due_at) = self.next_probe_at else {
            return;
        };
        if now < due_at {
            return;
        }

        if self.attempts_on_probe >= cfg.fail_attempts {
            self.highest_failed_mtu = Some(self.current_probe_mtu);
            let gap = self
                .current_probe_mtu
                .saturating_sub(self.last_confirmed_mtu);
            if gap <= EXPAND_MTU_CONVERGENCE_STEP {
                self.status = ExpandStatus::Finished;
                self.next_probe_at = None;
                return;
            }
            self.current_probe_mtu = self.last_confirmed_mtu + gap / 2;
            self.attempts_on_probe = 0;
        }

        if let Ok(target_u32) = u32::try_from(self.current_probe_mtu)
            && let Ok(frame) = encode_control_frame(
                &ControlMessage::ExpandMtuRequest(ExpandMtuRequestMessage {
                    target_mtu: target_u32,
                }),
                codec_cfg,
            )
            && let Ok(dgram_cfg) = DatagramConfig::new(self.current_probe_mtu)
            && let Ok(wire) = dgram_cfg.encode_datagram(&[frame])
        {
            special_out.push(wire);
        }

        self.attempts_on_probe = self.attempts_on_probe.saturating_add(1);
        self.next_probe_at = Some(now.saturating_add(cfg.frequency));
    }

    fn on_confirmed(&mut self, now: Duration, confirmed: usize, cfg: ExpandMtuConfig) {
        self.last_confirmed_mtu = self.last_confirmed_mtu.max(confirmed);
        if self.status != ExpandStatus::InProgress {
            return;
        }
        if self.last_confirmed_mtu >= cfg.max_mtu {
            self.status = ExpandStatus::Finished;
            self.next_probe_at = None;
            return;
        }
        if let Some(high) = self.highest_failed_mtu {
            let gap = high.saturating_sub(self.last_confirmed_mtu);
            if gap <= EXPAND_MTU_CONVERGENCE_STEP {
                self.status = ExpandStatus::Finished;
                self.next_probe_at = None;
            } else {
                self.current_probe_mtu = self.last_confirmed_mtu + gap / 2;
                self.attempts_on_probe = 0;
                self.next_probe_at = Some(now);
            }
        } else {
            self.current_probe_mtu = cfg.max_mtu;
            self.attempts_on_probe = 0;
            self.next_probe_at = Some(now);
        }
    }
}

pub(crate) enum ConnectionPollOutcome {
    Keep,
    Terminate {
        reason: DisconnectReason,
        emit_event: bool,
    },
}

#[derive(Debug)]
pub(crate) struct Connection {
    pub(crate) addr: SocketAddr,
    pub(crate) status: ConnectionStatus,
    pub(crate) remote_unique_id: Option<i64>,
    pub(crate) remote_hail: Bytes,
    pub(crate) local_hail: Bytes,
    pub(crate) current_mtu: usize,
    pub(crate) last_received_at: Duration,
    next_handshake_at: Option<Duration>,
    handshake_deadline: Option<Duration>,
    handshake_attempts: u32,
    next_ping_at: Option<Duration>,
    sent_ping_number: u8,
    pending_ping: Option<(u8, Duration)>,
    last_rtt: Option<Duration>,
    average_rtt: Option<Duration>,
    expand_mtu: ExpandMtuState,
    senders: BTreeMap<ChannelId, ReliableOrderedSender>,
    receivers: BTreeMap<ChannelId, ReliableOrderedReceiver>,
    fragmenter: Fragmenter,
    reassembler: FragmentReassembler,
    pending_control_frames: Vec<Frame>,
    pending_special_datagrams: Vec<Bytes>,
}

impl Connection {
    pub(crate) fn new_client_initiated(
        addr: SocketAddr,
        now: Duration,
        local_hail: Bytes,
        config: &PeerConfig,
        codec_cfg: &ControlCodecConfig,
    ) -> Result<Self, PeerError> {
        let mut conn = Self::base(
            addr,
            ConnectionStatus::InitiatedConnect,
            None,
            Bytes::new(),
            local_hail,
            now,
            config,
        );
        conn.queue_connect(now, config, codec_cfg)?;
        conn.init_handshake_timers(now, config);
        Ok(conn)
    }

    pub(crate) fn new_server_pending(
        addr: SocketAddr,
        now: Duration,
        remote_unique_id: i64,
        remote_hail: Bytes,
        config: &PeerConfig,
        codec_cfg: &ControlCodecConfig,
    ) -> Option<Self> {
        let mut conn = Self::base(
            addr,
            ConnectionStatus::RespondedConnect,
            Some(remote_unique_id),
            remote_hail,
            config.local_hail().clone(),
            now,
            config,
        );
        if conn.queue_connect_response(now, config, codec_cfg).is_err() {
            return None;
        }
        conn.init_handshake_timers(now, config);
        Some(conn)
    }

    fn base(
        addr: SocketAddr,
        status: ConnectionStatus,
        remote_unique_id: Option<i64>,
        remote_hail: Bytes,
        local_hail: Bytes,
        now: Duration,
        config: &PeerConfig,
    ) -> Self {
        Self {
            addr,
            status,
            remote_unique_id,
            remote_hail,
            local_hail,
            current_mtu: config.initial_mtu(),
            last_received_at: now,
            next_handshake_at: None,
            handshake_deadline: None,
            handshake_attempts: 0,
            next_ping_at: None,
            sent_ping_number: 0,
            pending_ping: None,
            last_rtt: None,
            average_rtt: None,
            expand_mtu: ExpandMtuState::new(config.initial_mtu()),
            senders: BTreeMap::new(),
            receivers: BTreeMap::new(),
            fragmenter: Fragmenter::new(),
            reassembler: FragmentReassembler::new(*config.fragment_reassembly()),
            pending_control_frames: Vec::new(),
            pending_special_datagrams: Vec::new(),
        }
    }

    fn init_handshake_timers(&mut self, now: Duration, config: &PeerConfig) {
        self.handshake_attempts = 1;
        self.handshake_deadline = Some(now.saturating_add(config.handshake_timeout()));
        self.next_handshake_at = if config.max_handshake_attempts() > 1 {
            Some(now.saturating_add(config.handshake_retry_interval()))
        } else {
            None
        };
    }

    pub(crate) fn info(&self) -> ConnectionInfo {
        ConnectionInfo {
            status: self.status,
            remote_unique_id: self.remote_unique_id,
            current_mtu: self.current_mtu,
            last_rtt: self.last_rtt,
            average_rtt: self.average_rtt,
            active_fragment_groups: self.reassembler.active_group_count(),
            buffered_fragment_bytes: self.reassembler.total_buffered_bytes(),
        }
    }

    pub(crate) fn queue_connect(
        &mut self,
        now: Duration,
        config: &PeerConfig,
        codec_cfg: &ControlCodecConfig,
    ) -> Result<(), PeerError> {
        let frame = encode_control_frame(
            &ControlMessage::Connect(ConnectMessage {
                app_id: config.app_id().to_owned(),
                unique_id: config.local_unique_id(),
                timestamp: duration_to_lidgren_time(now),
                hail: self.local_hail.clone(),
            }),
            codec_cfg,
        )?;
        self.pending_control_frames.push(frame);
        Ok(())
    }

    pub(crate) fn queue_connect_response(
        &mut self,
        now: Duration,
        config: &PeerConfig,
        codec_cfg: &ControlCodecConfig,
    ) -> Result<(), PeerError> {
        let frame = encode_control_frame(
            &ControlMessage::ConnectResponse(ConnectResponseMessage {
                app_id: config.app_id().to_owned(),
                unique_id: config.local_unique_id(),
                timestamp: duration_to_lidgren_time(now),
                hail: self.local_hail.clone(),
            }),
            codec_cfg,
        )?;
        self.push_or_replace_control_frame(frame);
        Ok(())
    }

    pub(crate) fn queue_connection_established(
        &mut self,
        now: Duration,
        codec_cfg: &ControlCodecConfig,
    ) {
        if let Ok(frame) = encode_control_frame(
            &ControlMessage::ConnectionEstablished(ConnectionEstablishedMessage {
                timestamp: duration_to_lidgren_time(now),
            }),
            codec_cfg,
        ) {
            self.push_or_replace_control_frame(frame);
        }
    }

    fn push_or_replace_control_frame(&mut self, frame: Frame) {
        if let Some(existing) = self
            .pending_control_frames
            .iter_mut()
            .find(|f| f.header.message_type == frame.header.message_type)
        {
            *existing = frame;
        } else {
            self.pending_control_frames.push(frame);
        }
    }

    pub(crate) fn mark_connected(
        &mut self,
        now: Duration,
        remote_unique_id: i64,
        remote_hail: Bytes,
        config: &PeerConfig,
    ) {
        self.status = ConnectionStatus::Connected;
        self.remote_unique_id = Some(remote_unique_id);
        self.remote_hail = remote_hail;
        self.last_received_at = now;
        self.next_handshake_at = None;
        self.handshake_deadline = None;
        self.next_ping_at = Some(now.saturating_add(config.ping_interval()));
        self.expand_mtu
            .start(now, self.current_mtu, *config.expand_mtu());
    }

    pub(crate) fn send_reliable_ordered_with_bit_len(
        &mut self,
        channel: ChannelId,
        payload: Bytes,
        bit_len: u32,
        reliable_cfg: ReliableOrderedConfig,
    ) -> Result<(), PeerError> {
        let chunks =
            self.fragmenter
                .prepare_payloads_with_bit_len(payload, bit_len, self.current_mtu)?;

        let sender = self
            .senders
            .entry(channel)
            .or_insert_with(|| ReliableOrderedSender::new(channel, reliable_cfg));
        let free_window =
            usize::from(sender.config().window_size()).saturating_sub(sender.window_span());
        let max_buffered = free_window.saturating_add(sender.config().max_pending_queue());
        let available = max_buffered.saturating_sub(sender.pending_count());
        if chunks.len() > available {
            return Err(PeerError::Reliable(ReliableError::SendQueueFull {
                capacity: sender.config().max_pending_queue(),
            }));
        }
        for chunk in chunks {
            sender.enqueue_payload(chunk)?;
        }
        Ok(())
    }

    pub(crate) fn on_ping(
        &mut self,
        now: Duration,
        ping: PingMessage,
        codec_cfg: &ControlCodecConfig,
    ) {
        self.last_received_at = now;
        if let Ok(frame) = encode_control_frame(
            &ControlMessage::Pong(PongMessage {
                ping_number: ping.ping_number,
                remote_time: duration_to_lidgren_time(now),
            }),
            codec_cfg,
        ) {
            self.pending_control_frames.push(frame);
        }
    }

    pub(crate) fn on_pong(&mut self, now: Duration, pong: PongMessage) {
        self.last_received_at = now;
        if let Some((expected_num, sent_at)) = self.pending_ping
            && expected_num == pong.ping_number
        {
            let sample = now.saturating_sub(sent_at);
            self.last_rtt = Some(sample);
            self.average_rtt = Some(match self.average_rtt {
                None => sample,
                Some(prev) => smooth_rtt(prev, sample),
            });
            self.pending_ping = None;
        }
    }

    pub(crate) fn on_expand_mtu_request(
        &mut self,
        now: Duration,
        req: ExpandMtuRequestMessage,
        config: &PeerConfig,
        codec_cfg: &ControlCodecConfig,
        events: &mut Vec<PeerEvent>,
        stats: &mut PeerStats,
    ) {
        let target = usize::try_from(req.target_mtu).unwrap_or(usize::MAX);
        if target < config.initial_mtu() || target > config.expand_mtu().max_mtu() {
            return;
        }
        self.last_received_at = now;

        if target > self.current_mtu {
            let old_mtu = self.current_mtu;
            self.current_mtu = target;
            self.expand_mtu
                .on_confirmed(now, target, *config.expand_mtu());
            stats.mtu_expansions += 1;
            events.push(PeerEvent::MtuExpanded {
                addr: self.addr,
                old_mtu,
                new_mtu: target,
            });
        }

        if let Ok(frame) = encode_control_frame(
            &ControlMessage::ExpandMtuSuccess(ExpandMtuSuccessMessage {
                confirmed_mtu: req.target_mtu,
            }),
            codec_cfg,
        ) {
            self.pending_control_frames.push(frame);
        }
    }

    pub(crate) fn on_expand_mtu_success(
        &mut self,
        now: Duration,
        ok: ExpandMtuSuccessMessage,
        config: &PeerConfig,
        events: &mut Vec<PeerEvent>,
        stats: &mut PeerStats,
    ) {
        if self.expand_mtu.status != ExpandStatus::InProgress {
            return;
        }
        let confirmed = usize::try_from(ok.confirmed_mtu).unwrap_or(usize::MAX);
        if confirmed <= self.current_mtu
            || confirmed > self.expand_mtu.current_probe_mtu
            || confirmed > config.expand_mtu().max_mtu()
            || self
                .expand_mtu
                .highest_failed_mtu
                .is_some_and(|failed| confirmed >= failed)
        {
            return;
        }
        self.last_received_at = now;
        let old_mtu = self.current_mtu;
        self.current_mtu = confirmed;
        self.expand_mtu
            .on_confirmed(now, confirmed, *config.expand_mtu());
        stats.mtu_expansions += 1;
        events.push(PeerEvent::MtuExpanded {
            addr: self.addr,
            old_mtu,
            new_mtu: confirmed,
        });
    }

    pub(crate) fn on_ack_frame(&mut self, now: Duration, frame: &Frame, stats: &mut PeerStats) {
        let Ok(entries) = decode_ack_frame(frame) else {
            stats.malformed_control_frames += 1;
            return;
        };
        self.last_received_at = now;
        for entry in entries {
            if let NetMessageType::UserReliableOrdered(channel) = entry.channel
                && let Some(sender) = self.senders.get_mut(&channel)
            {
                let _ = sender.on_ack(entry);
            }
        }
    }

    pub(crate) fn on_reliable_ordered_frame(
        &mut self,
        now: Duration,
        channel: ChannelId,
        frame: Frame,
        events: &mut Vec<PeerEvent>,
        stats: &mut PeerStats,
    ) {
        let receiver = self
            .receivers
            .entry(channel)
            .or_insert_with(|| ReliableOrderedReceiver::new(channel));
        let delivered = match receiver.receive_frame(frame) {
            Ok(msgs) => msgs,
            Err(_) => {
                stats.invalid_reliable_frames += 1;
                return;
            }
        };
        self.last_received_at = now;

        for msg in delivered {
            match self.reassembler.push_delivered(msg) {
                Ok(Some(assembled)) => events.push(PeerEvent::MessageReceived {
                    addr: self.addr,
                    channel: assembled.channel,
                    bit_len: assembled.bit_len,
                    payload: assembled.payload,
                }),
                Ok(None) => {}
                Err(_) => stats.invalid_fragments += 1,
            }
        }
    }

    pub(crate) fn next_deadline(&self, config: &PeerConfig) -> Option<Duration> {
        if !self.pending_control_frames.is_empty()
            || !self.pending_special_datagrams.is_empty()
            || self.receivers.values().any(|r| r.pending_ack_count() > 0)
        {
            return Some(Duration::ZERO);
        }

        match self.status {
            ConnectionStatus::InitiatedConnect | ConnectionStatus::RespondedConnect => {
                min_opt(self.next_handshake_at, self.handshake_deadline)
            }
            ConnectionStatus::Connected => self.connected_deadline(config),
            ConnectionStatus::Disconnected => None,
        }
    }

    fn connected_deadline(&self, config: &PeerConfig) -> Option<Duration> {
        let inactivity_at = self
            .last_received_at
            .saturating_add(config.connection_timeout());
        let mut earliest = Some(inactivity_at);
        earliest = min_opt(earliest, self.next_ping_at);
        earliest = min_opt(earliest, self.expand_mtu.next_probe_at);

        for sender in self.senders.values() {
            let sender_due = sender.next_deadline();
            if sender_due == Some(Duration::ZERO) {
                return Some(Duration::ZERO);
            }
            earliest = min_opt(earliest, sender_due);
        }
        earliest
    }

    pub(crate) fn poll(
        &mut self,
        now: Duration,
        config: &PeerConfig,
        codec_cfg: &ControlCodecConfig,
        datagrams_out: &mut Vec<OutboundDatagram>,
        stats: &mut PeerStats,
    ) -> ConnectionPollOutcome {
        match self.status {
            ConnectionStatus::InitiatedConnect | ConnectionStatus::RespondedConnect => {
                self.poll_handshake(now, config, codec_cfg, datagrams_out, stats)
            }
            ConnectionStatus::Connected => {
                self.poll_connected(now, config, codec_cfg, datagrams_out, stats)
            }
            ConnectionStatus::Disconnected => ConnectionPollOutcome::Keep,
        }
    }

    fn poll_handshake(
        &mut self,
        now: Duration,
        config: &PeerConfig,
        codec_cfg: &ControlCodecConfig,
        datagrams_out: &mut Vec<OutboundDatagram>,
        stats: &mut PeerStats,
    ) -> ConnectionPollOutcome {
        if let Some(deadline) = self.handshake_deadline
            && now >= deadline
        {
            stats.handshake_timeouts += 1;
            let emit_event = self.status == ConnectionStatus::InitiatedConnect;
            return ConnectionPollOutcome::Terminate {
                reason: DisconnectReason::HandshakeTimedOut,
                emit_event,
            };
        }

        if let Some(retry_at) = self.next_handshake_at
            && now >= retry_at
            && self.handshake_attempts < config.max_handshake_attempts()
        {
            let _ = match self.status {
                ConnectionStatus::InitiatedConnect => self.queue_connect(now, config, codec_cfg),
                ConnectionStatus::RespondedConnect => {
                    self.queue_connect_response(now, config, codec_cfg)
                }
                ConnectionStatus::Connected | ConnectionStatus::Disconnected => Ok(()),
            };
            self.handshake_attempts = self.handshake_attempts.saturating_add(1);
            self.next_handshake_at = if self.handshake_attempts < config.max_handshake_attempts() {
                Some(now.saturating_add(config.handshake_retry_interval()))
            } else {
                None
            };
        }

        self.flush_frames(Vec::new(), datagrams_out);
        ConnectionPollOutcome::Keep
    }

    fn poll_connected(
        &mut self,
        now: Duration,
        config: &PeerConfig,
        codec_cfg: &ControlCodecConfig,
        datagrams_out: &mut Vec<OutboundDatagram>,
        stats: &mut PeerStats,
    ) -> ConnectionPollOutcome {
        let inactivity_at = self
            .last_received_at
            .saturating_add(config.connection_timeout());
        if now >= inactivity_at {
            stats.connection_timeouts += 1;
            return ConnectionPollOutcome::Terminate {
                reason: DisconnectReason::TimedOut,
                emit_event: true,
            };
        }

        self.poll_ping(now, config, codec_cfg);
        self.expand_mtu.poll_probe(
            now,
            *config.expand_mtu(),
            codec_cfg,
            &mut self.pending_special_datagrams,
        );

        let mut frames = Vec::new();
        self.collect_batched_acks(&mut frames);
        if let Err(outcome) = self.collect_reliable_frames(now, &mut frames, stats) {
            return outcome;
        }
        self.flush_frames(frames, datagrams_out);
        ConnectionPollOutcome::Keep
    }

    fn poll_ping(&mut self, now: Duration, config: &PeerConfig, codec_cfg: &ControlCodecConfig) {
        if let Some(ping_at) = self.next_ping_at
            && now >= ping_at
        {
            self.sent_ping_number = self.sent_ping_number.wrapping_add(1);
            self.pending_ping = Some((self.sent_ping_number, now));
            if let Ok(frame) = encode_control_frame(
                &ControlMessage::Ping(PingMessage {
                    ping_number: self.sent_ping_number,
                }),
                codec_cfg,
            ) {
                self.pending_control_frames.push(frame);
            }
            self.next_ping_at = Some(now.saturating_add(config.ping_interval()));
        }
    }

    fn collect_batched_acks(&mut self, out: &mut Vec<Frame>) {
        let mut all_acks: Vec<AckEntry> = Vec::new();
        for receiver in self.receivers.values_mut() {
            receiver.drain_pending_acks_into(&mut all_acks);
        }
        if !all_acks.is_empty()
            && let Ok(ack_frames) = pack_ack_frames(&all_acks, self.current_mtu)
        {
            out.extend(ack_frames);
        }
    }

    fn collect_reliable_frames(
        &mut self,
        now: Duration,
        out: &mut Vec<Frame>,
        stats: &mut PeerStats,
    ) -> Result<(), ConnectionPollOutcome> {
        for (&channel, sender) in &mut self.senders {
            let retransmits_before = sender.stats().retransmits;
            match sender.poll_transmit(now) {
                Ok(frames) => {
                    let delta = sender
                        .stats()
                        .retransmits
                        .saturating_sub(retransmits_before);
                    stats.reliable_retransmits = stats.reliable_retransmits.saturating_add(delta);
                    out.extend(frames);
                }
                Err(ReliableError::MaxRetransmitsExceeded {
                    sequence,
                    retransmits,
                }) => {
                    return Err(ConnectionPollOutcome::Terminate {
                        reason: DisconnectReason::MaxRetransmitsExceeded {
                            channel,
                            sequence,
                            retransmits,
                        },
                        emit_event: true,
                    });
                }
                Err(_) => {}
            }
        }
        Ok(())
    }

    fn flush_frames(
        &mut self,
        extra_frames: Vec<Frame>,
        datagrams_out: &mut Vec<OutboundDatagram>,
    ) {
        if !self.pending_control_frames.is_empty() || !extra_frames.is_empty() {
            let mut frames = std::mem::take(&mut self.pending_control_frames);
            frames.extend(extra_frames);
            if let Ok(dgram_cfg) = DatagramConfig::new(self.current_mtu)
                && let Ok(packed) = dgram_cfg.pack_datagrams(&frames)
            {
                for payload in packed {
                    datagrams_out.push(OutboundDatagram {
                        addr: self.addr,
                        payload,
                    });
                }
            }
        }

        for payload in self.pending_special_datagrams.drain(..) {
            datagrams_out.push(OutboundDatagram {
                addr: self.addr,
                payload,
            });
        }
    }
}

fn min_opt(a: Option<Duration>, b: Option<Duration>) -> Option<Duration> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn smooth_rtt(previous: Duration, sample: Duration) -> Duration {
    let weighted = previous
        .as_nanos()
        .saturating_mul(3)
        .saturating_add(sample.as_nanos())
        / 4;
    const NANOS_PER_SEC: u128 = 1_000_000_000;
    let secs = u64::try_from(weighted / NANOS_PER_SEC).unwrap_or(u64::MAX);
    let subsec = (weighted % NANOS_PER_SEC) as u32;
    Duration::new(secs, subsec)
}
