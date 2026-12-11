//! Sans-I/O Lidgren Gen3 peer state machine supporting server and client roles on virtual time.
//!
//! Integrates control message codecs, 3-way handshake, heartbeats/RTT, provisional `ExpandMTU`,
//! multi-channel `ReliableOrdered` + `Fragmenter`/`FragmentReassembler`, and FR-01.7 transport
//! defenses (per-IP rate limits, pending handshake caps, and `DiscoveryResponse` anti-amplification).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;

use crate::connection::{
    Connection, ConnectionInfo, ConnectionPollOutcome, ConnectionStatus, DisconnectReason,
    ExpandMtuConfig,
};
use crate::control::{
    ConnectMessage, ConnectResponseMessage, ControlCodecConfig, ControlMessage,
    DEFAULT_MAX_DISCOVERY_PAYLOAD_BYTES, DEFAULT_MAX_DISCOVERY_RESPONSE_BYTES,
    DEFAULT_MAX_HAIL_BYTES, DisconnectMessage, DiscoveryMessage, DiscoveryResponseMessage,
    MAX_EXPAND_MTU_SIZE, decode_control_frame, encode_control_frame, handshake_frame_wire_len,
};
use crate::datagram::{DatagramConfig, MAX_MTU};
use crate::error::{ConfigError, PeerError};
use crate::fragment::FragmentReassemblyConfig;
use crate::frame::{FRAME_HEADER_LEN, Frame, MAX_BYTE_ALIGNED_PAYLOAD_LEN};
use crate::message_type::{ChannelId, NetMessageType};
use crate::rate_limit::{
    DEFAULT_MAX_TRACKED_IPS, GlobalRateLimiter, IpRateLimiter, RateLimitConfig,
};
use crate::reliable_ordered::ReliableOrderedConfig;
use crate::wire::{DEFAULT_MAX_STRING_LEN, encoded_varuint32_len};
use crate::{DEFAULT_MAX_RECEIVE_MTU, DEFAULT_MTU};

/// Minimum valid initial MTU for a Lidgren peer (must fit standard control frames).
pub const MIN_PEER_MTU: usize = 64;

const MAX_SINGLE_FRAME_WIRE_LEN: usize = FRAME_HEADER_LEN + MAX_BYTE_ALIGNED_PAYLOAD_LEN;

/// Default maximum concurrent established connections allowed by a peer.
pub const DEFAULT_MAX_CONNECTIONS: usize = 128;

/// Default maximum concurrent unfinished handshakes retained by a server peer.
pub const DEFAULT_MAX_PENDING_HANDSHAKES: usize = 32;

/// Default interval between handshake retransmission attempts (`500 ms`).
pub const DEFAULT_HANDSHAKE_RETRY_INTERVAL: Duration = Duration::from_millis(500);

/// Default maximum time allowed for a 3-way handshake to complete before expiring (`5 s`).
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default maximum handshake transmission attempts (`5`).
pub const DEFAULT_MAX_HANDSHAKE_ATTEMPTS: u32 = 5;

/// Default Lidgren Gen3 heartbeat `Ping` interval (`4 s`).
pub const DEFAULT_PING_INTERVAL: Duration = Duration::from_secs(4);

/// Default Lidgren Gen3 connection inactivity timeout (`25 s`).
pub const DEFAULT_CONNECTION_TIMEOUT: Duration = Duration::from_secs(25);

/// Operating role of a [`LidgrenPeer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRole {
    /// Accepts incoming `Connect` handshakes and responds to `Discovery` probes.
    Server,
    /// Initiates outbound `Connect` handshakes and `Discovery` probes.
    Client,
}

/// Validated configuration for [`LidgrenPeer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerConfig {
    role: PeerRole,
    app_id: String,
    local_unique_id: i64,
    local_hail: Bytes,
    initial_mtu: usize,
    max_receive_mtu: Option<usize>,
    max_connections: usize,
    max_pending_handshakes: usize,
    handshake_retry_interval: Duration,
    handshake_timeout: Duration,
    max_handshake_attempts: u32,
    ping_interval: Duration,
    connection_timeout: Duration,
    max_string_len: usize,
    max_hail_bytes: usize,
    max_discovery_payload_bytes: usize,
    max_discovery_response_bytes: usize,
    reliable_ordered: ReliableOrderedConfig,
    fragment_reassembly: FragmentReassemblyConfig,
    expand_mtu: ExpandMtuConfig,
    discovery_rate_limit: RateLimitConfig,
    connect_rate_limit: RateLimitConfig,
    global_discovery_response_limit: RateLimitConfig,
}

impl PeerConfig {
    /// Creates a server [`PeerConfig`] with safe defaults for `app_id` and `local_unique_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::AppIdTooLong`] if `app_id` exceeds the default control frame limits.
    pub fn server(app_id: impl Into<String>, local_unique_id: i64) -> Result<Self, ConfigError> {
        Self::with_role(PeerRole::Server, app_id.into(), local_unique_id)
    }

    /// Creates a client [`PeerConfig`] with safe defaults for `app_id` and `local_unique_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::AppIdTooLong`] if `app_id` exceeds the default control frame limits.
    pub fn client(app_id: impl Into<String>, local_unique_id: i64) -> Result<Self, ConfigError> {
        Self::with_role(PeerRole::Client, app_id.into(), local_unique_id)
    }

    fn with_role(
        role: PeerRole,
        app_id: String,
        local_unique_id: i64,
    ) -> Result<Self, ConfigError> {
        let discovery_rate_limit =
            RateLimitConfig::new(5, Duration::from_millis(200), DEFAULT_MAX_TRACKED_IPS)?;
        let connect_rate_limit =
            RateLimitConfig::new(4, Duration::from_millis(500), DEFAULT_MAX_TRACKED_IPS)?;
        let global_discovery_response_limit =
            RateLimitConfig::new(64, Duration::from_millis(10), 1)?;

        let cfg = Self {
            role,
            app_id,
            local_unique_id,
            local_hail: Bytes::new(),
            initial_mtu: DEFAULT_MTU,
            max_receive_mtu: None,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_pending_handshakes: DEFAULT_MAX_PENDING_HANDSHAKES,
            handshake_retry_interval: DEFAULT_HANDSHAKE_RETRY_INTERVAL,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            max_handshake_attempts: DEFAULT_MAX_HANDSHAKE_ATTEMPTS,
            ping_interval: DEFAULT_PING_INTERVAL,
            connection_timeout: DEFAULT_CONNECTION_TIMEOUT,
            max_string_len: DEFAULT_MAX_STRING_LEN,
            max_hail_bytes: DEFAULT_MAX_HAIL_BYTES,
            max_discovery_payload_bytes: DEFAULT_MAX_DISCOVERY_PAYLOAD_BYTES,
            max_discovery_response_bytes: DEFAULT_MAX_DISCOVERY_RESPONSE_BYTES,
            reliable_ordered: ReliableOrderedConfig::default(),
            fragment_reassembly: FragmentReassemblyConfig::default(),
            expand_mtu: ExpandMtuConfig::default(),
            discovery_rate_limit,
            connect_rate_limit,
            global_discovery_response_limit,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all cross-field invariants (MTU fit, timeout ordering, `ExpandMTU` bounds).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if any invariant is violated.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(MIN_PEER_MTU..=MAX_MTU).contains(&self.initial_mtu) {
            return Err(ConfigError::InvalidMtu {
                mtu: self.initial_mtu,
                min: MIN_PEER_MTU,
                max: MAX_MTU,
            });
        }
        self.validate_limits()?;
        self.validate_control_fits()?;
        self.validate_expand_mtu()
    }

    fn validate_limits(&self) -> Result<(), ConfigError> {
        if self.max_connections == 0 {
            return Err(ConfigError::ZeroLimit {
                field: "max_connections",
            });
        }
        if self.max_pending_handshakes == 0 {
            return Err(ConfigError::ZeroLimit {
                field: "max_pending_handshakes",
            });
        }
        if self.max_string_len == 0 {
            return Err(ConfigError::ZeroLimit {
                field: "max_string_len",
            });
        }
        if self.handshake_retry_interval.is_zero() {
            return Err(ConfigError::ZeroDuration {
                field: "handshake_retry_interval",
            });
        }
        if self.handshake_timeout < self.handshake_retry_interval {
            return Err(ConfigError::InvalidTimeoutOrder {
                smaller_field: "handshake_retry_interval",
                smaller: self.handshake_retry_interval,
                larger_field: "handshake_timeout",
                larger: self.handshake_timeout,
            });
        }
        if self.max_handshake_attempts == 0 {
            return Err(ConfigError::ZeroLimit {
                field: "max_handshake_attempts",
            });
        }
        if self.ping_interval.is_zero() {
            return Err(ConfigError::ZeroDuration {
                field: "ping_interval",
            });
        }
        if self.connection_timeout <= self.ping_interval {
            return Err(ConfigError::InvalidTimeoutOrder {
                smaller_field: "ping_interval",
                smaller: self.ping_interval,
                larger_field: "connection_timeout",
                larger: self.connection_timeout,
            });
        }
        Ok(())
    }

    fn validate_control_fits(&self) -> Result<(), ConfigError> {
        let single_frame_mtu = self.initial_mtu.min(MAX_SINGLE_FRAME_WIRE_LEN);
        let single_frame_cap = single_frame_mtu.saturating_sub(FRAME_HEADER_LEN);

        if self.app_id.len() > self.max_string_len {
            return Err(ConfigError::AppIdTooLong {
                len: self.app_id.len(),
                max: self.max_string_len,
            });
        }
        if handshake_frame_wire_len(&self.app_id, 0) > single_frame_mtu {
            return Err(ConfigError::AppIdTooLong {
                len: self.app_id.len(),
                max: single_frame_cap.saturating_sub(17),
            });
        }
        if self.local_hail.len() > self.max_hail_bytes
            || handshake_frame_wire_len(&self.app_id, self.local_hail.len()) > single_frame_mtu
        {
            let max_fit = single_frame_mtu
                .saturating_sub(handshake_frame_wire_len(&self.app_id, 0))
                .min(self.max_hail_bytes);
            return Err(ConfigError::LocalHailTooLong {
                len: self.local_hail.len(),
                max: max_fit,
            });
        }
        if self.max_discovery_response_bytes > single_frame_cap {
            return Err(ConfigError::ControlPayloadLimitExceedsMtu {
                field: "max_discovery_response_bytes",
                limit: self.max_discovery_response_bytes,
                max: single_frame_cap,
            });
        }
        if self.max_discovery_payload_bytes > single_frame_cap {
            return Err(ConfigError::ControlPayloadLimitExceedsMtu {
                field: "max_discovery_payload_bytes",
                limit: self.max_discovery_payload_bytes,
                max: single_frame_cap,
            });
        }
        Ok(())
    }

    fn validate_expand_mtu(&self) -> Result<(), ConfigError> {
        self.expand_mtu.mode().validate()?;
        if self.expand_mtu.mode().is_enabled()
            && (self.expand_mtu.max_mtu() < self.initial_mtu
                || self.expand_mtu.max_mtu() > MAX_EXPAND_MTU_SIZE)
        {
            return Err(ConfigError::InvalidExpandMtuLimit {
                max_mtu: self.expand_mtu.max_mtu(),
                min: self.initial_mtu,
                max: MAX_EXPAND_MTU_SIZE,
            });
        }
        Ok(())
    }

    /// Sets the initial outbound UDP MTU (`MIN_PEER_MTU..=MAX_MTU`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidMtu`] if `mtu` is out of range.
    pub fn with_initial_mtu(mut self, mtu: usize) -> Result<Self, ConfigError> {
        if !(MIN_PEER_MTU..=MAX_MTU).contains(&mtu) {
            return Err(ConfigError::InvalidMtu {
                mtu,
                min: MIN_PEER_MTU,
                max: MAX_MTU,
            });
        }
        self.initial_mtu = mtu;
        Ok(self)
    }

    /// Sets an explicit maximum incoming UDP datagram size (`MIN_PEER_MTU..=MAX_MTU`).
    ///
    /// When unset, [`LidgrenPeer`] accepts incoming datagrams up to at least
    /// [`DEFAULT_MAX_RECEIVE_MTU`] (`1408` bytes, matching upstream C# `Lidgren.Network`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidMtu`] if `max_receive_mtu` is out of range.
    pub fn with_max_receive_mtu(mut self, max_receive_mtu: usize) -> Result<Self, ConfigError> {
        if !(MIN_PEER_MTU..=MAX_MTU).contains(&max_receive_mtu) {
            return Err(ConfigError::InvalidMtu {
                mtu: max_receive_mtu,
                min: MIN_PEER_MTU,
                max: MAX_MTU,
            });
        }
        self.max_receive_mtu = Some(max_receive_mtu);
        Ok(self)
    }

    /// Sets the maximum number of concurrent established connections (`>= 1`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ZeroLimit`] if `max == 0`.
    pub fn with_max_connections(mut self, max: usize) -> Result<Self, ConfigError> {
        if max == 0 {
            return Err(ConfigError::ZeroLimit {
                field: "max_connections",
            });
        }
        self.max_connections = max;
        Ok(self)
    }

    /// Sets the maximum number of concurrent unfinished handshakes (`>= 1`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ZeroLimit`] if `max == 0`.
    pub fn with_max_pending_handshakes(mut self, max: usize) -> Result<Self, ConfigError> {
        if max == 0 {
            return Err(ConfigError::ZeroLimit {
                field: "max_pending_handshakes",
            });
        }
        self.max_pending_handshakes = max;
        Ok(self)
    }

    /// Sets handshake retry interval, total handshake timeout, and maximum attempt count.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `retry_interval` is zero, `timeout < retry_interval`, or
    /// `max_attempts == 0`.
    pub fn with_handshake_timings(
        mut self,
        retry_interval: Duration,
        timeout: Duration,
        max_attempts: u32,
    ) -> Result<Self, ConfigError> {
        if retry_interval.is_zero() {
            return Err(ConfigError::ZeroDuration {
                field: "handshake_retry_interval",
            });
        }
        if timeout < retry_interval {
            return Err(ConfigError::InvalidTimeoutOrder {
                smaller_field: "handshake_retry_interval",
                smaller: retry_interval,
                larger_field: "handshake_timeout",
                larger: timeout,
            });
        }
        if max_attempts == 0 {
            return Err(ConfigError::ZeroLimit {
                field: "max_handshake_attempts",
            });
        }
        self.handshake_retry_interval = retry_interval;
        self.handshake_timeout = timeout;
        self.max_handshake_attempts = max_attempts;
        Ok(self)
    }

    /// Sets heartbeat `Ping` interval and connection inactivity timeout (`connection_timeout > ping_interval`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `ping_interval` is zero or `connection_timeout <= ping_interval`.
    pub fn with_heartbeat(
        mut self,
        ping_interval: Duration,
        connection_timeout: Duration,
    ) -> Result<Self, ConfigError> {
        if ping_interval.is_zero() {
            return Err(ConfigError::ZeroDuration {
                field: "ping_interval",
            });
        }
        if connection_timeout <= ping_interval {
            return Err(ConfigError::InvalidTimeoutOrder {
                smaller_field: "ping_interval",
                smaller: ping_interval,
                larger_field: "connection_timeout",
                larger: connection_timeout,
            });
        }
        self.ping_interval = ping_interval;
        self.connection_timeout = connection_timeout;
        Ok(self)
    }

    /// Sets the maximum Lidgren control string length (`>= 1`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ZeroLimit`] if `max_len == 0`.
    pub fn with_max_string_len(mut self, max_len: usize) -> Result<Self, ConfigError> {
        if max_len == 0 {
            return Err(ConfigError::ZeroLimit {
                field: "max_string_len",
            });
        }
        self.max_string_len = max_len;
        Ok(self)
    }

    /// Sets the maximum opaque handshake `hail` byte length.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ControlPayloadLimitExceedsMtu`] if `max_bytes > MAX_BYTE_ALIGNED_PAYLOAD_LEN`.
    pub fn with_max_hail_bytes(mut self, max_bytes: usize) -> Result<Self, ConfigError> {
        if max_bytes > MAX_BYTE_ALIGNED_PAYLOAD_LEN {
            return Err(ConfigError::ControlPayloadLimitExceedsMtu {
                field: "max_hail_bytes",
                limit: max_bytes,
                max: MAX_BYTE_ALIGNED_PAYLOAD_LEN,
            });
        }
        self.max_hail_bytes = max_bytes;
        Ok(self)
    }

    /// Sets the maximum opaque `Discovery (136)` payload byte length.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ControlPayloadLimitExceedsMtu`] if `max_bytes > MAX_BYTE_ALIGNED_PAYLOAD_LEN`.
    pub fn with_max_discovery_payload_bytes(
        mut self,
        max_bytes: usize,
    ) -> Result<Self, ConfigError> {
        if max_bytes > MAX_BYTE_ALIGNED_PAYLOAD_LEN {
            return Err(ConfigError::ControlPayloadLimitExceedsMtu {
                field: "max_discovery_payload_bytes",
                limit: max_bytes,
                max: MAX_BYTE_ALIGNED_PAYLOAD_LEN,
            });
        }
        self.max_discovery_payload_bytes = max_bytes;
        Ok(self)
    }

    /// Sets the anti-amplification maximum `DiscoveryResponse (137)` byte cap.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ControlPayloadLimitExceedsMtu`] if `max_bytes > MAX_BYTE_ALIGNED_PAYLOAD_LEN`.
    pub fn with_max_discovery_response_bytes(
        mut self,
        max_bytes: usize,
    ) -> Result<Self, ConfigError> {
        if max_bytes > MAX_BYTE_ALIGNED_PAYLOAD_LEN {
            return Err(ConfigError::ControlPayloadLimitExceedsMtu {
                field: "max_discovery_response_bytes",
                limit: max_bytes,
                max: MAX_BYTE_ALIGNED_PAYLOAD_LEN,
            });
        }
        self.max_discovery_response_bytes = max_bytes;
        Ok(self)
    }

    /// Sets default opaque hail bytes sent by this peer in `ConnectResponse` (server role).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::LocalHailTooLong`] if `hail` exceeds `max_hail_bytes`.
    pub fn with_local_hail(mut self, hail: Bytes) -> Result<Self, ConfigError> {
        if hail.len() > self.max_hail_bytes {
            return Err(ConfigError::LocalHailTooLong {
                len: hail.len(),
                max: self.max_hail_bytes,
            });
        }
        self.local_hail = hail;
        Ok(self)
    }

    /// Sets the `ReliableOrdered` channel configuration applied to every connection.
    #[must_use]
    pub const fn with_reliable_ordered(mut self, config: ReliableOrderedConfig) -> Self {
        self.reliable_ordered = config;
        self
    }

    /// Sets the DoS-bounded [`FragmentReassemblyConfig`] applied to every connection.
    #[must_use]
    pub const fn with_fragment_reassembly(mut self, config: FragmentReassemblyConfig) -> Self {
        self.fragment_reassembly = config;
        self
    }

    /// Sets the provisional [`ExpandMtuConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the mode or MTU limit is invalid.
    pub fn with_expand_mtu(mut self, config: ExpandMtuConfig) -> Result<Self, ConfigError> {
        config.mode().validate()?;
        self.expand_mtu = config;
        self.validate_expand_mtu()?;
        Ok(self)
    }

    /// Sets the per-IP rate limit for incoming `Discovery (136)` probes.
    #[must_use]
    pub const fn with_discovery_rate_limit(mut self, config: RateLimitConfig) -> Self {
        self.discovery_rate_limit = config;
        self
    }

    /// Sets the per-IP rate limit for incoming `Connect (131)` handshake requests.
    #[must_use]
    pub const fn with_connect_rate_limit(mut self, config: RateLimitConfig) -> Self {
        self.connect_rate_limit = config;
        self
    }

    /// Sets the global anti-amplification rate limit for outbound `DiscoveryResponse (137)` replies.
    #[must_use]
    pub const fn with_global_discovery_response_limit(mut self, config: RateLimitConfig) -> Self {
        self.global_discovery_response_limit = config;
        self
    }

    /// Returns the peer's operating [`PeerRole`].
    #[must_use]
    pub const fn role(&self) -> PeerRole {
        self.role
    }

    /// Returns the opaque Lidgren `app_id` string.
    #[must_use]
    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    /// Returns the local 64-bit unique identifier advertised during handshakes.
    #[must_use]
    pub const fn local_unique_id(&self) -> i64 {
        self.local_unique_id
    }

    /// Returns the local default hail bytes (used by servers in `ConnectResponse`).
    #[must_use]
    pub fn local_hail(&self) -> &Bytes {
        &self.local_hail
    }

    /// Returns the configured initial MTU in bytes.
    #[must_use]
    pub const fn initial_mtu(&self) -> usize {
        self.initial_mtu
    }

    /// Returns the maximum number of concurrent established connections.
    #[must_use]
    pub const fn max_connections(&self) -> usize {
        self.max_connections
    }

    /// Returns the maximum number of concurrent unfinished handshakes.
    #[must_use]
    pub const fn max_pending_handshakes(&self) -> usize {
        self.max_pending_handshakes
    }

    /// Returns the handshake retransmission interval.
    #[must_use]
    pub const fn handshake_retry_interval(&self) -> Duration {
        self.handshake_retry_interval
    }

    /// Returns the handshake completion timeout.
    #[must_use]
    pub const fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    /// Returns the maximum handshake transmission attempts.
    #[must_use]
    pub const fn max_handshake_attempts(&self) -> u32 {
        self.max_handshake_attempts
    }

    /// Returns the heartbeat `Ping` interval.
    #[must_use]
    pub const fn ping_interval(&self) -> Duration {
        self.ping_interval
    }

    /// Returns the connection inactivity timeout.
    #[must_use]
    pub const fn connection_timeout(&self) -> Duration {
        self.connection_timeout
    }

    /// Returns the maximum control string byte length.
    #[must_use]
    pub const fn max_string_len(&self) -> usize {
        self.max_string_len
    }

    /// Returns the maximum opaque handshake `hail` byte length.
    #[must_use]
    pub const fn max_hail_bytes(&self) -> usize {
        self.max_hail_bytes
    }

    /// Returns the maximum opaque `Discovery` payload byte length.
    #[must_use]
    pub const fn max_discovery_payload_bytes(&self) -> usize {
        self.max_discovery_payload_bytes
    }

    /// Returns the anti-amplification maximum `DiscoveryResponse` byte length.
    #[must_use]
    pub const fn max_discovery_response_bytes(&self) -> usize {
        self.max_discovery_response_bytes
    }

    /// Returns the `ReliableOrdered` configuration.
    #[must_use]
    pub const fn reliable_ordered(&self) -> &ReliableOrderedConfig {
        &self.reliable_ordered
    }

    /// Returns the fragment reassembly DoS-protection configuration.
    #[must_use]
    pub const fn fragment_reassembly(&self) -> &FragmentReassemblyConfig {
        &self.fragment_reassembly
    }

    /// Returns the provisional [`ExpandMtuConfig`].
    #[must_use]
    pub const fn expand_mtu(&self) -> &ExpandMtuConfig {
        &self.expand_mtu
    }

    fn control_codec_config(&self) -> Result<ControlCodecConfig, ConfigError> {
        ControlCodecConfig::default()
            .with_max_string_len(self.max_string_len)?
            .with_max_hail_bytes(self.max_hail_bytes)
            .with_max_discovery_payload_bytes(self.max_discovery_payload_bytes)
            .with_max_discovery_response_bytes(self.max_discovery_response_bytes)
            .with_expand_mtu_mode(self.expand_mtu.mode())
    }

    /// Returns the effective maximum incoming UDP datagram size accepted by this peer.
    #[must_use]
    pub fn max_receive_mtu(&self) -> usize {
        let base = self
            .max_receive_mtu
            .unwrap_or_else(|| self.initial_mtu.max(DEFAULT_MAX_RECEIVE_MTU));
        let expanded = if self.expand_mtu.mode().is_enabled() {
            self.expand_mtu
                .max_mtu()
                .saturating_add(FRAME_HEADER_LEN)
                .min(MAX_MTU)
        } else {
            0
        };
        base.max(self.initial_mtu).max(expanded)
    }

    fn receive_datagram_config(&self) -> Result<DatagramConfig, ConfigError> {
        DatagramConfig::new(self.max_receive_mtu())
    }
}

/// Outbound UDP datagram produced by [`LidgrenPeer::poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundDatagram {
    /// Destination remote socket address.
    pub addr: SocketAddr,
    /// Encoded Lidgren Gen3 UDP datagram bytes.
    pub payload: Bytes,
}

/// Domain event emitted by [`LidgrenPeer::poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerEvent {
    /// Server received a rate-limit-permitted `Discovery (136)` probe.
    DiscoveryRequest {
        /// Probing peer socket address.
        addr: SocketAddr,
        /// Optional opaque payload carried in the `Discovery` frame.
        payload: Bytes,
    },
    /// Client received a `DiscoveryResponse (137)` reply.
    DiscoveryResponse {
        /// Responding server socket address.
        addr: SocketAddr,
        /// Opaque payload carried in the `DiscoveryResponse` frame.
        payload: Bytes,
    },
    /// A 3-way handshake completed and the connection is now active.
    Connected {
        /// Remote peer socket address.
        addr: SocketAddr,
        /// Remote peer 64-bit unique identifier.
        remote_unique_id: i64,
        /// Opaque hail bytes received from the remote peer during handshake.
        remote_hail: Bytes,
    },
    /// An established (or client-initiated) connection terminated.
    Disconnected {
        /// Remote peer socket address.
        addr: SocketAddr,
        /// Remote peer 64-bit unique identifier if learned before termination.
        remote_unique_id: Option<i64>,
        /// Structured reason explaining the termination.
        reason: DisconnectReason,
    },
    /// A complete, ordered, and reassembled message arrived on a `ReliableOrdered` channel.
    MessageReceived {
        /// Remote sender socket address.
        addr: SocketAddr,
        /// Zero-based `ReliableOrdered` channel (`0..=31`).
        channel: ChannelId,
        /// Exact payload length in bits.
        bit_len: u32,
        /// Complete assembled payload bytes.
        payload: Bytes,
    },
    /// Provisional `ExpandMTU` negotiation succeeded and increased the connection MTU.
    MtuExpanded {
        /// Remote peer socket address.
        addr: SocketAddr,
        /// Previous MTU in bytes.
        old_mtu: usize,
        /// Confirmed new MTU in bytes.
        new_mtu: usize,
    },
}

/// Combined output of [`LidgrenPeer::poll`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PeerOutput {
    /// Outbound UDP datagrams ready to be transmitted over the network.
    pub datagrams: Vec<OutboundDatagram>,
    /// Domain events generated since the previous `poll`.
    pub events: Vec<PeerEvent>,
}

/// Diagnostic and security defense counters for [`LidgrenPeer`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PeerStats {
    /// Incoming UDP datagrams rejected by framing/MTU validation.
    pub malformed_datagrams: u64,
    /// Incoming control or ACK frames rejected for invalid syntax or limits.
    pub malformed_control_frames: u64,
    /// Frames requiring an existing connection that arrived from an unknown address.
    pub unknown_peer_frames: u64,
    /// Unrecognized `NetMessageType::Unknown(u8)` frames safely ignored.
    pub ignored_unknown_frames: u64,
    /// Valid frames of unsupported channel families safely ignored.
    pub ignored_unsupported_frames: u64,
    /// Incoming `Connect` frames rejected due to mismatched `app_id`.
    pub wrong_app_id_connects: u64,
    /// Incoming `Discovery` probes dropped by per-IP rate limiting.
    pub rate_limited_discoveries: u64,
    /// Outbound `DiscoveryResponse` replies suppressed by the global anti-amplification budget.
    pub rate_limited_discovery_responses: u64,
    /// Incoming `Connect` requests dropped by per-IP rate limiting.
    pub rate_limited_connects: u64,
    /// Incoming `Connect` requests rejected because `max_pending_handshakes` was full.
    pub rejected_pending_handshakes: u64,
    /// Incoming handshakes rejected because `max_connections` was full.
    pub rejected_max_connections: u64,
    /// Handshakes expired after exceeding `handshake_timeout`.
    pub handshake_timeouts: u64,
    /// Established connections closed after exceeding `connection_timeout`.
    pub connection_timeouts: u64,
    /// Incoming `ReliableOrdered` frames rejected by channel validation.
    pub invalid_reliable_frames: u64,
    /// Incoming fragments rejected by reassembler validation or DoS limits.
    pub invalid_fragments: u64,
    /// Successful provisional `ExpandMTU` transitions applied.
    pub mtu_expansions: u64,
    /// Cumulative `ReliableOrdered` frame retransmissions across all connections and channels.
    pub reliable_retransmits: u64,
}

/// Sans-I/O Lidgren Gen3 peer driving connections, discovery, heartbeats, fragmentation, and DoS limits.
///
/// ```
/// use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
/// use std::time::Duration;
/// use bytes::Bytes;
/// use lidgren::{ChannelId, LidgrenPeer, PeerConfig, PeerEvent};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let server_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 24642));
/// let client_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40000));
///
/// let mut server = LidgrenPeer::new(PeerConfig::server("demo", 1)?)?;
/// let mut client = LidgrenPeer::new(PeerConfig::client("demo", 2)?)?;
///
/// let t = Duration::ZERO;
/// client.connect(t, server_addr, Bytes::new())?;
/// for d in client.poll(t).datagrams {
///     server.handle_datagram(t, client_addr, d.payload);
/// }
/// for d in server.poll(t).datagrams {
///     client.handle_datagram(t, server_addr, d.payload);
/// }
/// for d in client.poll(t).datagrams {
///     server.handle_datagram(t, client_addr, d.payload);
/// }
/// let srv_out = server.poll(t);
/// assert!(srv_out.events.iter().any(|e| matches!(e, PeerEvent::Connected { .. })));
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct LidgrenPeer {
    config: PeerConfig,
    codec_config: ControlCodecConfig,
    rx_datagram_config: DatagramConfig,
    connections: BTreeMap<SocketAddr, Connection>,
    discovery_limiter: IpRateLimiter,
    connect_limiter: IpRateLimiter,
    global_discovery_response_limiter: GlobalRateLimiter,
    auto_discovery_response: Option<Bytes>,
    queued_datagrams: Vec<OutboundDatagram>,
    queued_events: Vec<PeerEvent>,
    stats: PeerStats,
}

impl LidgrenPeer {
    /// Creates a new Sans-I/O [`LidgrenPeer`] after validating `config`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if any field or cross-field invariant in `config` is invalid.
    pub fn new(config: PeerConfig) -> Result<Self, ConfigError> {
        config.validate()?;
        let codec_config = config.control_codec_config()?;
        let rx_datagram_config = config.receive_datagram_config()?;
        let discovery_limiter = IpRateLimiter::new(config.discovery_rate_limit);
        let connect_limiter = IpRateLimiter::new(config.connect_rate_limit);
        let global_discovery_response_limiter =
            GlobalRateLimiter::from_config(config.global_discovery_response_limit);

        Ok(Self {
            config,
            codec_config,
            rx_datagram_config,
            connections: BTreeMap::new(),
            discovery_limiter,
            connect_limiter,
            global_discovery_response_limiter,
            auto_discovery_response: None,
            queued_datagrams: Vec::new(),
            queued_events: Vec::new(),
            stats: PeerStats::default(),
        })
    }

    /// Returns this peer's [`PeerRole`].
    #[must_use]
    pub const fn role(&self) -> PeerRole {
        self.config.role
    }

    /// Returns the validated [`PeerConfig`].
    #[must_use]
    pub const fn config(&self) -> &PeerConfig {
        &self.config
    }

    /// Returns accumulated diagnostic and security counters.
    #[must_use]
    pub const fn stats(&self) -> PeerStats {
        self.stats
    }

    /// Returns the number of currently established (`Connected`) connections.
    #[must_use]
    pub fn active_connection_count(&self) -> usize {
        self.connections
            .values()
            .filter(|c| c.status == ConnectionStatus::Connected)
            .count()
    }

    /// Returns the number of unfinished handshakes (`InitiatedConnect` or `RespondedConnect`).
    #[must_use]
    pub fn pending_handshake_count(&self) -> usize {
        self.connections
            .values()
            .filter(|c| {
                matches!(
                    c.status,
                    ConnectionStatus::InitiatedConnect | ConnectionStatus::RespondedConnect
                )
            })
            .count()
    }

    /// Returns the current number of distinct IP entries retained by the `Discovery` rate limiter.
    #[must_use]
    pub fn discovery_tracked_ip_count(&self) -> usize {
        self.discovery_limiter.tracked_ip_count()
    }

    /// Returns the current number of distinct IP entries retained by the `Connect` rate limiter.
    #[must_use]
    pub fn connect_tracked_ip_count(&self) -> usize {
        self.connect_limiter.tracked_ip_count()
    }

    /// Returns a diagnostic snapshot of the connection for `addr`, if present.
    #[must_use]
    pub fn connection_info(&self, addr: SocketAddr) -> Option<ConnectionInfo> {
        self.connections.get(&addr).map(Connection::info)
    }

    /// Returns a deterministic list of all established (`Connected`) remote socket addresses.
    #[must_use]
    pub fn connected_addrs(&self) -> Vec<SocketAddr> {
        self.connections
            .iter()
            .filter_map(|(&addr, conn)| {
                (conn.status == ConnectionStatus::Connected).then_some(addr)
            })
            .collect()
    }

    /// Configures an automatic opaque `DiscoveryResponse (137)` payload for server peers.
    ///
    /// # Errors
    ///
    /// Returns [`PeerError::RoleNotAllowed`] on client peers, or
    /// [`PeerError::DiscoveryResponseTooLarge`] if `payload` exceeds `max_discovery_response_bytes`.
    pub fn set_discovery_response(&mut self, payload: Option<Bytes>) -> Result<(), PeerError> {
        if self.config.role != PeerRole::Server {
            return Err(PeerError::RoleNotAllowed {
                role: self.config.role,
                action: "set_discovery_response",
            });
        }
        if let Some(ref bytes) = payload
            && bytes.len() > self.config.max_discovery_response_bytes
        {
            return Err(PeerError::DiscoveryResponseTooLarge {
                len: bytes.len(),
                max: self.config.max_discovery_response_bytes,
            });
        }
        self.auto_discovery_response = payload;
        Ok(())
    }

    /// Enqueues an outbound `Discovery (136)` probe to `addr` (client role).
    ///
    /// # Errors
    ///
    /// Returns [`PeerError::RoleNotAllowed`] on server peers or
    /// [`PeerError::DiscoveryPayloadTooLarge`] if `payload` exceeds `max_discovery_payload_bytes`.
    pub fn send_discovery(&mut self, addr: SocketAddr, payload: Bytes) -> Result<(), PeerError> {
        if self.config.role != PeerRole::Client {
            return Err(PeerError::RoleNotAllowed {
                role: self.config.role,
                action: "send_discovery",
            });
        }
        if payload.len() > self.config.max_discovery_payload_bytes {
            return Err(PeerError::DiscoveryPayloadTooLarge {
                len: payload.len(),
                max: self.config.max_discovery_payload_bytes,
            });
        }
        let frame = encode_control_frame(
            &ControlMessage::Discovery(DiscoveryMessage { payload }),
            &self.codec_config,
        )?;
        let wire = self.initial_datagram_config().encode_datagram(&[frame])?;
        self.queued_datagrams.push(OutboundDatagram {
            addr,
            payload: wire,
        });
        Ok(())
    }

    /// Enqueues an explicit `DiscoveryResponse (137)` to `addr` subject to anti-amplification limits.
    ///
    /// Returns `Ok(true)` if the reply was queued, or `Ok(false)` if suppressed by the global
    /// anti-amplification rate limiter at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`PeerError::RoleNotAllowed`] on client peers or
    /// [`PeerError::DiscoveryResponseTooLarge`] if `payload` exceeds `max_discovery_response_bytes`.
    pub fn send_discovery_response(
        &mut self,
        now: Duration,
        addr: SocketAddr,
        payload: Bytes,
    ) -> Result<bool, PeerError> {
        if self.config.role != PeerRole::Server {
            return Err(PeerError::RoleNotAllowed {
                role: self.config.role,
                action: "send_discovery_response",
            });
        }
        if payload.len() > self.config.max_discovery_response_bytes {
            return Err(PeerError::DiscoveryResponseTooLarge {
                len: payload.len(),
                max: self.config.max_discovery_response_bytes,
            });
        }
        Ok(self.enqueue_discovery_response(now, addr, payload))
    }

    /// Initiates an outbound 3-way handshake with `addr` carrying optional opaque `hail` (client role).
    ///
    /// # Errors
    ///
    /// Returns [`PeerError::RoleNotAllowed`] on server peers, [`PeerError::AlreadyConnected`] if
    /// `addr` is already tracked, [`PeerError::MaxConnectionsReached`] if at capacity, or
    /// [`PeerError::HailTooLarge`] if `hail` exceeds `max_hail_bytes` or `initial_mtu`.
    pub fn connect(
        &mut self,
        now: Duration,
        addr: SocketAddr,
        hail: Bytes,
    ) -> Result<(), PeerError> {
        if self.config.role != PeerRole::Client {
            return Err(PeerError::RoleNotAllowed {
                role: self.config.role,
                action: "connect",
            });
        }
        if self.connections.contains_key(&addr) {
            return Err(PeerError::AlreadyConnected(addr));
        }
        if self.connections.len() >= self.config.max_connections {
            return Err(PeerError::MaxConnectionsReached {
                max: self.config.max_connections,
            });
        }
        let single_frame_mtu = self.config.initial_mtu.min(MAX_SINGLE_FRAME_WIRE_LEN);
        let max_fit = single_frame_mtu
            .saturating_sub(handshake_frame_wire_len(&self.config.app_id, 0))
            .min(self.config.max_hail_bytes);
        if hail.len() > max_fit {
            return Err(PeerError::HailTooLarge {
                len: hail.len(),
                max: max_fit,
            });
        }

        let conn =
            Connection::new_client_initiated(addr, now, hail, &self.config, &self.codec_config)?;
        self.connections.insert(addr, conn);
        Ok(())
    }

    /// Gracefully disconnects `addr`, enqueueing a `Disconnect (135)` frame with `reason`.
    ///
    /// # Errors
    ///
    /// Returns [`PeerError::ConnectionNotFound`] if `addr` is unknown, or
    /// [`PeerError::DisconnectReasonTooLong`] if `reason` exceeds string or MTU limits.
    pub fn disconnect(
        &mut self,
        addr: SocketAddr,
        reason: impl Into<String>,
    ) -> Result<(), PeerError> {
        let reason = reason.into();
        let Some(conn_mtu) = self.connections.get(&addr).map(|c| c.current_mtu) else {
            return Err(PeerError::ConnectionNotFound(addr));
        };

        let single_frame_mtu = conn_mtu.min(MAX_SINGLE_FRAME_WIRE_LEN);
        let reason_len = u32::try_from(reason.len()).unwrap_or(u32::MAX);
        let wire_len = FRAME_HEADER_LEN
            .saturating_add(encoded_varuint32_len(reason_len))
            .saturating_add(reason.len());
        if reason.len() > self.config.max_string_len || wire_len > single_frame_mtu {
            let max_fit = single_frame_mtu
                .saturating_sub(FRAME_HEADER_LEN + 2)
                .min(self.config.max_string_len);
            return Err(PeerError::DisconnectReasonTooLong {
                len: reason.len(),
                max: max_fit,
            });
        }

        let frame = encode_control_frame(
            &ControlMessage::Disconnect(DisconnectMessage {
                reason: reason.clone(),
            }),
            &self.codec_config,
        )?;
        let dgram_cfg =
            DatagramConfig::new(conn_mtu).unwrap_or_else(|_| self.initial_datagram_config());
        let wire = dgram_cfg.encode_datagram(&[frame])?;

        if let Some(removed) = self.connections.remove(&addr) {
            self.queued_datagrams.push(OutboundDatagram {
                addr,
                payload: wire,
            });
            if matches!(
                removed.status,
                ConnectionStatus::Connected | ConnectionStatus::InitiatedConnect
            ) {
                self.queued_events.push(PeerEvent::Disconnected {
                    addr,
                    remote_unique_id: removed.remote_unique_id,
                    reason: DisconnectReason::LocalGraceful(reason),
                });
            }
        }
        Ok(())
    }

    /// Atomically validates `reason` against every tracked connection (established and pending)
    /// and gracefully disconnects them all, returning the number of closed entries.
    ///
    /// If `reason` does not fit within the smallest active MTU or `max_string_len`, returns
    /// [`PeerError::DisconnectReasonTooLong`] without modifying any connection.
    ///
    /// # Errors
    ///
    /// Returns [`PeerError::DisconnectReasonTooLong`] or [`PeerError::Encode`].
    pub fn disconnect_all(&mut self, reason: impl Into<String>) -> Result<usize, PeerError> {
        let reason = reason.into();
        if self.connections.is_empty() {
            return Ok(0);
        }

        let min_mtu = self
            .connections
            .values()
            .map(|c| c.current_mtu)
            .min()
            .unwrap_or(self.config.initial_mtu);
        let single_frame_mtu = min_mtu.min(MAX_SINGLE_FRAME_WIRE_LEN);
        let reason_len = u32::try_from(reason.len()).unwrap_or(u32::MAX);
        let wire_len = FRAME_HEADER_LEN
            .saturating_add(encoded_varuint32_len(reason_len))
            .saturating_add(reason.len());
        if reason.len() > self.config.max_string_len || wire_len > single_frame_mtu {
            let max_fit = single_frame_mtu
                .saturating_sub(FRAME_HEADER_LEN + 2)
                .min(self.config.max_string_len);
            return Err(PeerError::DisconnectReasonTooLong {
                len: reason.len(),
                max: max_fit,
            });
        }

        let frame = encode_control_frame(
            &ControlMessage::Disconnect(DisconnectMessage {
                reason: reason.clone(),
            }),
            &self.codec_config,
        )?;
        let dgram_cfg =
            DatagramConfig::new(min_mtu).unwrap_or_else(|_| self.initial_datagram_config());
        let wire = dgram_cfg.encode_datagram(&[frame])?;

        let drained = std::mem::take(&mut self.connections);
        let count = drained.len();
        for (addr, removed) in drained {
            self.queued_datagrams.push(OutboundDatagram {
                addr,
                payload: wire.clone(),
            });
            if matches!(
                removed.status,
                ConnectionStatus::Connected | ConnectionStatus::InitiatedConnect
            ) {
                self.queued_events.push(PeerEvent::Disconnected {
                    addr,
                    remote_unique_id: removed.remote_unique_id,
                    reason: DisconnectReason::LocalGraceful(reason.clone()),
                });
            }
        }
        Ok(count)
    }

    /// Enqueues a byte-aligned message on `ReliableOrdered` `channel` for an established connection.
    ///
    /// Automatically fragments payloads larger than the connection's active MTU and validates
    /// backpressure capacity atomically before mutating the channel queue.
    ///
    /// # Errors
    ///
    /// Returns [`PeerError::ConnectionNotFound`], [`PeerError::NotConnected`],
    /// [`PeerError::Fragment`], or [`PeerError::Reliable`].
    pub fn send_reliable_ordered(
        &mut self,
        addr: SocketAddr,
        channel: ChannelId,
        payload: Bytes,
    ) -> Result<(), PeerError> {
        let bit_len = payload
            .len()
            .checked_mul(8)
            .and_then(|bits| u32::try_from(bits).ok())
            .ok_or(crate::error::FragmentError::MessageTooLarge {
                bytes: payload.len(),
                max_bytes: (u32::MAX as usize) / 8,
            })?;
        self.send_reliable_ordered_with_bit_len(addr, channel, payload, bit_len)
    }

    /// Enqueues a message with an explicit bit length on `ReliableOrdered` `channel`.
    ///
    /// # Errors
    ///
    /// Returns [`PeerError::ConnectionNotFound`], [`PeerError::NotConnected`],
    /// [`PeerError::Fragment`], or [`PeerError::Reliable`].
    pub fn send_reliable_ordered_with_bit_len(
        &mut self,
        addr: SocketAddr,
        channel: ChannelId,
        payload: Bytes,
        bit_len: u32,
    ) -> Result<(), PeerError> {
        let Some(conn) = self.connections.get_mut(&addr) else {
            return Err(PeerError::ConnectionNotFound(addr));
        };
        if conn.status != ConnectionStatus::Connected {
            return Err(PeerError::NotConnected(addr));
        }
        conn.send_reliable_ordered_with_bit_len(
            channel,
            payload,
            bit_len,
            self.config.reliable_ordered,
        )
    }

    /// Processes a single incoming UDP datagram from `addr` at virtual time `now`.
    ///
    /// Safely absorbs malformed, truncated, oversized, spoofed, or unknown datagrams without
    /// panicking or unbounded allocation.
    pub fn handle_datagram(&mut self, now: Duration, addr: SocketAddr, datagram: Bytes) {
        let Ok(frames) = self.rx_datagram_config.decode_datagram(datagram) else {
            self.stats.malformed_datagrams += 1;
            return;
        };

        for frame in frames {
            self.handle_frame(now, addr, frame);
        }
    }

    /// Advances all virtual-time timers, batches ACKs across active channels, packs outbound
    /// datagrams per connection MTU, and drains pending [`PeerEvent`]s.
    pub fn poll(&mut self, now: Duration) -> PeerOutput {
        let mut datagrams = std::mem::take(&mut self.queued_datagrams);
        let mut events = std::mem::take(&mut self.queued_events);
        let mut to_remove: Vec<(SocketAddr, Option<i64>, DisconnectReason, bool)> = Vec::new();

        for (&addr, conn) in &mut self.connections {
            match conn.poll(
                now,
                &self.config,
                &self.codec_config,
                &mut datagrams,
                &mut self.stats,
            ) {
                ConnectionPollOutcome::Keep => {}
                ConnectionPollOutcome::Terminate { reason, emit_event } => {
                    to_remove.push((addr, conn.remote_unique_id, reason, emit_event));
                }
            }
        }

        for (addr, remote_unique_id, reason, emit_event) in to_remove {
            self.connections.remove(&addr);
            if emit_event {
                events.push(PeerEvent::Disconnected {
                    addr,
                    remote_unique_id,
                    reason,
                });
            }
        }

        PeerOutput { datagrams, events }
    }

    /// Returns the earliest virtual timestamp at which [`poll`](Self::poll) should be invoked next.
    ///
    /// Returns `Some(Duration::ZERO)` when immediate outbound datagrams, events, or ACKs are
    /// ready, `Some(deadline)` for the earliest active timer, or `None` when completely idle.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Duration> {
        if !self.queued_datagrams.is_empty() || !self.queued_events.is_empty() {
            return Some(Duration::ZERO);
        }

        let mut earliest: Option<Duration> = None;
        for conn in self.connections.values() {
            let due = conn.next_deadline(&self.config);
            if due == Some(Duration::ZERO) {
                return Some(Duration::ZERO);
            }
            if let Some(ts) = due {
                earliest = Some(match earliest {
                    Some(prev) => prev.min(ts),
                    None => ts,
                });
            }
        }
        earliest
    }

    fn initial_datagram_config(&self) -> DatagramConfig {
        DatagramConfig::new(self.config.initial_mtu).unwrap_or_default()
    }

    fn enqueue_discovery_response(
        &mut self,
        now: Duration,
        addr: SocketAddr,
        payload: Bytes,
    ) -> bool {
        if !self
            .global_discovery_response_limiter
            .check_and_consume(now)
        {
            self.stats.rate_limited_discovery_responses += 1;
            return false;
        }
        let Ok(frame) = encode_control_frame(
            &ControlMessage::DiscoveryResponse(DiscoveryResponseMessage { payload }),
            &self.codec_config,
        ) else {
            return false;
        };
        let Ok(wire) = self.initial_datagram_config().encode_datagram(&[frame]) else {
            return false;
        };
        self.queued_datagrams.push(OutboundDatagram {
            addr,
            payload: wire,
        });
        true
    }

    fn handle_frame(&mut self, now: Duration, addr: SocketAddr, frame: Frame) {
        match frame.header.message_type {
            NetMessageType::Acknowledge => self.handle_ack(now, addr, &frame),
            NetMessageType::UserReliableOrdered(channel) => {
                self.handle_reliable_ordered(now, addr, channel, frame);
            }
            NetMessageType::Unconnected
            | NetMessageType::UserUnreliable
            | NetMessageType::UserSequenced(_)
            | NetMessageType::UserReliableUnordered
            | NetMessageType::UserReliableSequenced(_) => {
                self.stats.ignored_unsupported_frames += 1;
            }
            _ => match decode_control_frame(&frame, &self.codec_config) {
                Ok(Some(control)) => self.handle_control_message(now, addr, control),
                Ok(None) => self.stats.ignored_unknown_frames += 1,
                Err(_) => self.stats.malformed_control_frames += 1,
            },
        }
    }

    fn handle_control_message(&mut self, now: Duration, addr: SocketAddr, msg: ControlMessage) {
        match msg {
            ControlMessage::Discovery(disc) => self.on_discovery(now, addr, disc),
            ControlMessage::DiscoveryResponse(resp) => self.on_discovery_response(addr, resp),
            ControlMessage::Connect(conn_msg) => self.on_connect(now, addr, conn_msg),
            ControlMessage::ConnectResponse(resp) => self.on_connect_response(now, addr, resp),
            ControlMessage::ConnectionEstablished(_) => self.on_connection_established(now, addr),
            ControlMessage::Ping(ping) => self.on_ping(now, addr, ping),
            ControlMessage::Pong(pong) => self.on_pong(now, addr, pong),
            ControlMessage::Disconnect(disc) => self.on_disconnect(addr, disc),
            ControlMessage::ExpandMtuRequest(req) => self.on_expand_mtu_request(now, addr, req),
            ControlMessage::ExpandMtuSuccess(ok) => self.on_expand_mtu_success(now, addr, ok),
        }
    }

    fn on_discovery(&mut self, now: Duration, addr: SocketAddr, disc: DiscoveryMessage) {
        if self.config.role != PeerRole::Server {
            return;
        }
        if !self.discovery_limiter.check_and_consume(addr.ip(), now) {
            self.stats.rate_limited_discoveries += 1;
            return;
        }
        if let Some(auto_payload) = self.auto_discovery_response.clone()
            && !self.enqueue_discovery_response(now, addr, auto_payload)
        {
            return;
        }
        self.queued_events.push(PeerEvent::DiscoveryRequest {
            addr,
            payload: disc.payload,
        });
    }

    fn on_discovery_response(&mut self, addr: SocketAddr, resp: DiscoveryResponseMessage) {
        if self.config.role != PeerRole::Client {
            return;
        }
        self.queued_events.push(PeerEvent::DiscoveryResponse {
            addr,
            payload: resp.payload,
        });
    }

    fn on_connect(&mut self, now: Duration, addr: SocketAddr, msg: ConnectMessage) {
        if self.config.role != PeerRole::Server {
            return;
        }
        if msg.app_id != self.config.app_id {
            self.stats.wrong_app_id_connects += 1;
            return;
        }

        if let Some(existing) = self.connections.get_mut(&addr) {
            if existing.status == ConnectionStatus::RespondedConnect
                && existing.remote_unique_id == Some(msg.unique_id)
            {
                if !self.connect_limiter.check_and_consume(addr.ip(), now) {
                    self.stats.rate_limited_connects += 1;
                    return;
                }
                existing.last_received_at = now;
                let _ = existing.queue_connect_response(now, &self.config, &self.codec_config);
            }
            return;
        }

        if !self.connect_limiter.check_and_consume(addr.ip(), now) {
            self.stats.rate_limited_connects += 1;
            return;
        }
        if self.active_connection_count() >= self.config.max_connections {
            self.stats.rejected_max_connections += 1;
            return;
        }
        if self.pending_handshake_count() >= self.config.max_pending_handshakes {
            self.stats.rejected_pending_handshakes += 1;
            return;
        }

        if let Some(conn) = Connection::new_server_pending(
            addr,
            now,
            msg.unique_id,
            msg.hail,
            &self.config,
            &self.codec_config,
        ) {
            self.connections.insert(addr, conn);
        }
    }

    fn on_connect_response(
        &mut self,
        now: Duration,
        addr: SocketAddr,
        msg: ConnectResponseMessage,
    ) {
        if self.config.role != PeerRole::Client {
            return;
        }
        if msg.app_id != self.config.app_id {
            self.stats.wrong_app_id_connects += 1;
            return;
        }
        let Some(conn) = self.connections.get_mut(&addr) else {
            self.stats.unknown_peer_frames += 1;
            return;
        };

        match conn.status {
            ConnectionStatus::InitiatedConnect => {
                conn.mark_connected(now, msg.unique_id, msg.hail.clone(), &self.config);
                conn.queue_connection_established(now, &self.codec_config);
                self.queued_events.push(PeerEvent::Connected {
                    addr,
                    remote_unique_id: msg.unique_id,
                    remote_hail: msg.hail,
                });
            }
            ConnectionStatus::Connected if conn.remote_unique_id == Some(msg.unique_id) => {
                conn.last_received_at = now;
                conn.queue_connection_established(now, &self.codec_config);
            }
            _ => {}
        }
    }

    fn on_connection_established(&mut self, now: Duration, addr: SocketAddr) {
        if self.config.role != PeerRole::Server {
            return;
        }
        let Some(status) = self.connections.get(&addr).map(|c| c.status) else {
            self.stats.unknown_peer_frames += 1;
            return;
        };

        match status {
            ConnectionStatus::RespondedConnect => {
                if self.active_connection_count() >= self.config.max_connections {
                    self.connections.remove(&addr);
                    self.stats.rejected_max_connections += 1;
                    return;
                }
                if let Some(conn) = self.connections.get_mut(&addr) {
                    let remote_unique_id = conn.remote_unique_id.unwrap_or_default();
                    let remote_hail = conn.remote_hail.clone();
                    conn.mark_connected(now, remote_unique_id, remote_hail.clone(), &self.config);
                    self.queued_events.push(PeerEvent::Connected {
                        addr,
                        remote_unique_id,
                        remote_hail,
                    });
                }
            }
            ConnectionStatus::Connected => {
                if let Some(conn) = self.connections.get_mut(&addr) {
                    conn.last_received_at = now;
                }
            }
            _ => {}
        }
    }

    fn on_ping(&mut self, now: Duration, addr: SocketAddr, ping: crate::control::PingMessage) {
        let Some(conn) = self.connections.get_mut(&addr) else {
            self.stats.unknown_peer_frames += 1;
            return;
        };
        if conn.status == ConnectionStatus::Connected {
            conn.on_ping(now, ping, &self.codec_config);
        }
    }

    fn on_pong(&mut self, now: Duration, addr: SocketAddr, pong: crate::control::PongMessage) {
        let Some(conn) = self.connections.get_mut(&addr) else {
            self.stats.unknown_peer_frames += 1;
            return;
        };
        if conn.status == ConnectionStatus::Connected {
            conn.on_pong(now, pong);
        }
    }

    fn on_disconnect(&mut self, addr: SocketAddr, disc: DisconnectMessage) {
        let Some(removed) = self.connections.remove(&addr) else {
            self.stats.unknown_peer_frames += 1;
            return;
        };
        if matches!(
            removed.status,
            ConnectionStatus::Connected | ConnectionStatus::InitiatedConnect
        ) {
            self.queued_events.push(PeerEvent::Disconnected {
                addr,
                remote_unique_id: removed.remote_unique_id,
                reason: DisconnectReason::RemoteGraceful(disc.reason),
            });
        }
    }

    fn on_expand_mtu_request(
        &mut self,
        now: Duration,
        addr: SocketAddr,
        req: crate::control::ExpandMtuRequestMessage,
    ) {
        let Some(conn) = self.connections.get_mut(&addr) else {
            self.stats.unknown_peer_frames += 1;
            return;
        };
        if conn.status == ConnectionStatus::Connected {
            conn.on_expand_mtu_request(
                now,
                req,
                &self.config,
                &self.codec_config,
                &mut self.queued_events,
                &mut self.stats,
            );
        }
    }

    fn on_expand_mtu_success(
        &mut self,
        now: Duration,
        addr: SocketAddr,
        ok: crate::control::ExpandMtuSuccessMessage,
    ) {
        let Some(conn) = self.connections.get_mut(&addr) else {
            self.stats.unknown_peer_frames += 1;
            return;
        };
        if conn.status == ConnectionStatus::Connected {
            conn.on_expand_mtu_success(
                now,
                ok,
                &self.config,
                &mut self.queued_events,
                &mut self.stats,
            );
        }
    }

    fn handle_ack(&mut self, now: Duration, addr: SocketAddr, frame: &Frame) {
        let Some(conn) = self.connections.get_mut(&addr) else {
            self.stats.unknown_peer_frames += 1;
            return;
        };
        if conn.status == ConnectionStatus::Connected {
            conn.on_ack_frame(now, frame, &mut self.stats);
        }
    }

    fn handle_reliable_ordered(
        &mut self,
        now: Duration,
        addr: SocketAddr,
        channel: ChannelId,
        frame: Frame,
    ) {
        let Some(conn) = self.connections.get_mut(&addr) else {
            self.stats.unknown_peer_frames += 1;
            return;
        };
        if conn.status == ConnectionStatus::Connected {
            conn.on_reliable_ordered_frame(
                now,
                channel,
                frame,
                &mut self.queued_events,
                &mut self.stats,
            );
        }
    }
}
