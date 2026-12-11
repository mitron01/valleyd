//! Clean-room Lidgren.Network Gen3 UDP transport crate.
//!
//! This crate is intentionally game-agnostic and implements Sans-I/O framing,
//! reliable-ordered channels, fragmentation, ACKs, control messages, handshakes,
//! provisional `ExpandMTU` negotiation, and transport-level DoS protections.
//!
//! Enable the default `tokio-udp` feature for the thin async `LidgrenServer` /
//! `LidgrenClient` adapter over `tokio::net::UdpSocket`, or disable default features
//! for a pure Sans-I/O dependency with zero Tokio requirement.

#![forbid(unsafe_code)]

pub mod ack;
pub mod connection;
pub mod control;
pub mod datagram;
pub mod error;
pub mod fragment;
pub mod frame;
pub mod message_type;
pub mod peer;
pub mod rate_limit;
pub mod reliable_ordered;
pub mod sequence;
#[cfg(feature = "tokio-udp")]
pub mod udp;
pub mod wire;

pub use ack::{
    ACK_ENTRY_LEN, AckEntry, decode_ack_frame, decode_ack_payload, encode_ack_frame,
    encode_ack_payload, max_acks_per_frame, pack_ack_frames,
};
pub use connection::{
    ConnectionInfo, ConnectionStatus, DEFAULT_EXPAND_MTU_FAIL_ATTEMPTS,
    DEFAULT_EXPAND_MTU_FREQUENCY, DisconnectReason, ExpandMtuConfig,
};
pub use control::{
    ConnectMessage, ConnectResponseMessage, ConnectionEstablishedMessage, ControlCodecConfig,
    ControlMessage, DEFAULT_MAX_DISCOVERY_PAYLOAD_BYTES, DEFAULT_MAX_DISCOVERY_RESPONSE_BYTES,
    DEFAULT_MAX_HAIL_BYTES, DisconnectMessage, DiscoveryMessage, DiscoveryResponseMessage,
    EXPAND_MTU_LEGACY_REQUEST_ID, EXPAND_MTU_LEGACY_SUCCESS_ID, EXPAND_MTU_MODERN_REQUEST_ID,
    EXPAND_MTU_MODERN_SUCCESS_ID, ExpandMtuMode, ExpandMtuRequestMessage, ExpandMtuSuccessMessage,
    MAX_EXPAND_MTU_SIZE, MIN_EXPAND_MTU_SIZE, PingMessage, PongMessage, decode_control_frame,
    duration_to_lidgren_time, encode_control_frame,
};
pub use datagram::{DatagramConfig, MAX_MTU, MIN_MTU};
#[cfg(feature = "tokio-udp")]
pub use error::UdpError;
pub use error::{ConfigError, DecodeError, EncodeError, FragmentError, PeerError, ReliableError};
pub use fragment::{
    DEFAULT_MAX_CHUNKS_PER_GROUP, DEFAULT_MAX_FRAGMENT_GROUPS, DEFAULT_MAX_FRAGMENT_MESSAGE_BYTES,
    DEFAULT_MAX_TOTAL_FRAGMENT_BYTES, FragmentHeader, FragmentReassembler,
    FragmentReassemblyConfig, Fragmenter, MAX_FRAGMENT_HEADER_LEN, MIN_FRAGMENT_HEADER_LEN,
    ReassembledMessage, ReassemblerStats, compute_chunk_byte_size,
};
pub use frame::{
    FRAME_HEADER_LEN, Frame, FrameHeader, MAX_BYTE_ALIGNED_PAYLOAD_LEN, MAX_PAYLOAD_BIT_LEN,
    MAX_PAYLOAD_BYTE_LEN, MAX_SEQUENCE_NUMBER, payload_byte_len,
};
pub use message_type::{CHANNEL_COUNT, ChannelId, MAX_CHANNEL_ID, NetMessageType};
pub use peer::{
    DEFAULT_CONNECTION_TIMEOUT, DEFAULT_HANDSHAKE_RETRY_INTERVAL, DEFAULT_HANDSHAKE_TIMEOUT,
    DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_HANDSHAKE_ATTEMPTS, DEFAULT_MAX_PENDING_HANDSHAKES,
    DEFAULT_PING_INTERVAL, LidgrenPeer, MIN_PEER_MTU, OutboundDatagram, PeerConfig, PeerEvent,
    PeerOutput, PeerRole, PeerStats,
};
pub use rate_limit::{DEFAULT_MAX_TRACKED_IPS, GlobalRateLimiter, IpRateLimiter, RateLimitConfig};
pub use reliable_ordered::{
    AckStatus, DEFAULT_BACKOFF_MULTIPLIER, DEFAULT_INITIAL_RESEND_DELAY, DEFAULT_MAX_PENDING_QUEUE,
    DEFAULT_MAX_RESEND_DELAY, DEFAULT_MAX_RETRANSMITS, DeliveredMessage, ReceiverStats,
    ReliableOrderedConfig, ReliableOrderedReceiver, ReliableOrderedSender, ReliablePayload,
    SenderStats,
};
pub use sequence::{
    MAX_RELIABLE_SEQUENCE, SEQUENCE_HALF_MODULUS, SequenceNumber, relative_sequence_number,
};
#[cfg(feature = "tokio-udp")]
pub use udp::{LidgrenClient, LidgrenServer};
pub use wire::{
    DEFAULT_MAX_STRING_LEN, MAX_VARUINT32_LEN, decode_str, decode_string, decode_varuint32,
    encode_string, encode_varuint32, encoded_varuint32_len,
};

/// Default conservative outbound MTU used by Lidgren Gen3 peers (`1200` bytes).
pub const DEFAULT_MTU: usize = 1200;

/// Default maximum incoming UDP datagram size accepted by [`LidgrenPeer`] (`1408` bytes),
/// matching upstream C# `Lidgren.Network` `kDefaultMTU` for out-of-the-box interop.
pub const DEFAULT_MAX_RECEIVE_MTU: usize = 1408;

/// Sequence number modulus (`mod 1024`, 15-bit header field) for reliable channels.
pub const SEQUENCE_MODULUS: u16 = 1024;

/// Size of the reliable sliding window.
pub const RELIABLE_WINDOW_SIZE: u16 = 64;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_lidgren_gen3_defaults() {
        assert_eq!(DEFAULT_MTU, 1200);
        assert_eq!(SEQUENCE_MODULUS, 1024);
        assert_eq!(RELIABLE_WINDOW_SIZE, 64);
    }
}
