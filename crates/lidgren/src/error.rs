//! Error types for Lidgren Gen3 framing, wire codecs, ACK batches, reliable channels,
//! fragmentation, control messages, and the Sans-I/O peer state machine.

use std::net::SocketAddr;
use std::time::Duration;

use thiserror::Error;

use crate::message_type::NetMessageType;
use crate::peer::PeerRole;
use crate::sequence::SequenceNumber;

/// Configuration validation errors for Lidgren transport primitives.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfigError {
    /// Requested maximum datagram size (MTU) is outside `[min, max]`.
    #[error("invalid datagram MTU {mtu}: expected value in {min}..={max}")]
    InvalidMtu {
        /// Rejected MTU value in bytes.
        mtu: usize,
        /// Minimum allowed MTU in bytes.
        min: usize,
        /// Maximum allowed MTU in bytes.
        max: usize,
    },
    /// Requested reliable sliding window size is outside `[min, max]`.
    #[error("invalid reliable window size {window_size}: expected value in {min}..={max}")]
    InvalidWindowSize {
        /// Rejected window size.
        window_size: u16,
        /// Minimum allowed window size (`1`).
        min: u16,
        /// Maximum allowed window size (`64`).
        max: u16,
    },
    /// Initial resend delay must be strictly positive to guarantee forward virtual-time progress.
    #[error("initial resend delay must be greater than zero")]
    ZeroResendDelay,
    /// Maximum resend delay cannot be smaller than the initial resend delay.
    #[error("max resend delay {max:?} is smaller than initial resend delay {initial:?}")]
    InvalidMaxResendDelay {
        /// Configured initial resend delay.
        initial: Duration,
        /// Rejected maximum resend delay.
        max: Duration,
    },
    /// Exponential backoff multiplier must be at least `1`.
    #[error("invalid backoff multiplier {multiplier}: expected value >= 1")]
    InvalidBackoffMultiplier {
        /// Rejected backoff multiplier.
        multiplier: u32,
    },
    /// Fragment reassembly configuration limit must be strictly positive (`>= 1`).
    #[error("fragment reassembly limit '{field}' must be greater than zero")]
    ZeroFragmentLimit {
        /// Name of the rejected configuration limit field.
        field: &'static str,
    },
    /// Total fragment buffer budget cannot be smaller than the single-message size limit.
    #[error(
        "total fragment buffer budget {max_total_buffered_bytes} bytes is smaller than max_message_bytes {max_message_bytes} bytes"
    )]
    TotalFragmentBudgetTooSmall {
        /// Configured total buffered byte cap across all incomplete groups.
        max_total_buffered_bytes: usize,
        /// Configured maximum byte size of a single reassembled message.
        max_message_bytes: usize,
    },
    /// Provisional `ExpandMTU` custom wire IDs were identical or collided with a known message type.
    #[error(
        "invalid ExpandMTU wire IDs (request={request_id}, success={success_id}): IDs must be distinct and unrecognized by base framing"
    )]
    InvalidExpandMtuIds {
        /// Rejected `ExpandMTURequest` wire byte.
        request_id: u8,
        /// Rejected `ExpandMTUSuccess` wire byte.
        success_id: u8,
    },
    /// Configured `ExpandMTU` upper MTU limit is outside `[min, max]`.
    #[error("invalid ExpandMTU max_mtu {max_mtu}: expected value in {min}..={max}")]
    InvalidExpandMtuLimit {
        /// Rejected upper MTU limit in bytes.
        max_mtu: usize,
        /// Minimum allowed value (at least `initial_mtu` or `MIN_EXPAND_MTU_SIZE`).
        min: usize,
        /// Maximum representable single-frame probe MTU (`MAX_EXPAND_MTU_SIZE`).
        max: usize,
    },
    /// A duration-based configuration parameter must be strictly greater than zero.
    #[error("configuration duration '{field}' must be greater than zero")]
    ZeroDuration {
        /// Name of the rejected duration field.
        field: &'static str,
    },
    /// A count/capacity configuration parameter must be strictly greater than zero.
    #[error("configuration limit '{field}' must be greater than zero")]
    ZeroLimit {
        /// Name of the rejected limit field.
        field: &'static str,
    },
    /// A timeout ordering invariant (`smaller < larger` or `<=`) was violated.
    #[error(
        "invalid timeout ordering: '{larger_field}' ({larger:?}) must exceed '{smaller_field}' ({smaller:?})"
    )]
    InvalidTimeoutOrder {
        /// Name of the shorter interval field.
        smaller_field: &'static str,
        /// Value of the shorter interval.
        smaller: Duration,
        /// Name of the longer timeout field.
        larger_field: &'static str,
        /// Value of the longer timeout.
        larger: Duration,
    },
    /// Configured `app_id` exceeds the maximum string limit or does not fit in `initial_mtu`.
    #[error("app_id byte length {len} exceeds maximum allowed {max}")]
    AppIdTooLong {
        /// Actual `app_id` UTF-8 byte length.
        len: usize,
        /// Maximum allowed byte length.
        max: usize,
    },
    /// A control payload size limit exceeds what fits in a single datagram at `initial_mtu`.
    #[error(
        "control payload limit '{field}' ({limit} bytes) exceeds maximum fitting MTU ({max} bytes)"
    )]
    ControlPayloadLimitExceedsMtu {
        /// Name of the rejected limit field.
        field: &'static str,
        /// Configured limit in bytes.
        limit: usize,
        /// Maximum payload bytes fitting inside `initial_mtu`.
        max: usize,
    },
    /// Configured `local_hail` exceeds `max_hail_bytes` or does not fit in `initial_mtu`.
    #[error("local hail length {len} bytes exceeds maximum allowed {max} bytes")]
    LocalHailTooLong {
        /// Actual `local_hail` length in bytes.
        len: usize,
        /// Maximum permitted length in bytes.
        max: usize,
    },
}

/// Errors produced while encoding Lidgren wire primitives, frames, ACK batches, or datagrams.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EncodeError {
    /// String UTF-8 byte length exceeds the configured safety limit or `u32::MAX`.
    #[error("string byte length {len} exceeds maximum allowed {max}")]
    StringTooLong {
        /// Actual UTF-8 byte length.
        len: usize,
        /// Maximum permitted byte length.
        max: usize,
    },
    /// Frame sequence number does not fit into the 15-bit header field (`0..=0x7FFF`).
    #[error("sequence number {sequence_number} exceeds 15-bit maximum {max}")]
    SequenceNumberOutOfRange {
        /// Supplied sequence number.
        sequence_number: u16,
        /// Maximum valid 15-bit sequence number (`0x7FFF`).
        max: u16,
    },
    /// Byte-aligned payload bit count exceeds `u16::MAX` (`65_535` bits).
    #[error("byte-aligned payload length {byte_len} exceeds maximum {max_bytes} bytes")]
    PayloadTooLarge {
        /// Actual payload length in bytes.
        byte_len: usize,
        /// Maximum byte-aligned payload length (`8_191` bytes).
        max_bytes: usize,
    },
    /// Frame payload byte slice does not match `ceil(payload_bit_len / 8)`.
    #[error(
        "payload length mismatch for {payload_bit_len} bits: expected {expected_bytes} bytes, got {actual_bytes}"
    )]
    PayloadLengthMismatch {
        /// Header bit length.
        payload_bit_len: u16,
        /// Byte count required by `payload_bit_len`.
        expected_bytes: usize,
        /// Actual byte count stored in the frame.
        actual_bytes: usize,
    },
    /// Attempted to encode a single UDP datagram with zero frames.
    #[error("cannot encode an empty UDP datagram with zero frames")]
    EmptyDatagram,
    /// A single encoded frame is larger than the configured maximum datagram size.
    #[error("single frame wire length {frame_len} exceeds MTU {max_datagram_size}")]
    FrameExceedsMtu {
        /// Encoded wire size of the frame (header + payload).
        frame_len: usize,
        /// Configured maximum datagram size in bytes.
        max_datagram_size: usize,
    },
    /// Combined encoded size of all frames exceeds the configured single-datagram limit.
    #[error("encoded datagram length {len} exceeds MTU {max}")]
    DatagramTooLarge {
        /// Required total wire length in bytes.
        len: usize,
        /// Configured maximum datagram size in bytes.
        max: usize,
    },
    /// Attempted to encode a single ACK frame with zero entries.
    #[error("cannot encode an empty ACK frame with zero entries")]
    EmptyAckBatch,
    /// ACK batch exceeds the maximum number of 3-byte entries fitting within MTU and frame limits.
    #[error("ACK batch of {count} entries exceeds per-frame limit {max_acks}")]
    AckBatchTooLarge {
        /// Number of ACK entries requested.
        count: usize,
        /// Maximum entries allowed in a single ACK frame under the configured MTU.
        max_acks: usize,
    },
    /// Control message carried a `NaN` or infinite `f32` timestamp.
    #[error("control message timestamp must be finite (not NaN or infinity)")]
    NonFiniteTimestamp,
    /// Control message opaque payload exceeded the configured safety or anti-amplification limit.
    #[error("control message payload length {len} exceeds maximum allowed {max}")]
    ControlPayloadTooLarge {
        /// Actual payload length in bytes.
        len: usize,
        /// Configured maximum byte length.
        max: usize,
    },
    /// `ExpandMTU` target size lies outside `[min, max]`.
    #[error("invalid ExpandMTU target size {target_mtu}: expected value in {min}..={max}")]
    InvalidExpandMtuTarget {
        /// Supplied target MTU in bytes.
        target_mtu: u32,
        /// Minimum valid `ExpandMTU` frame size (`FRAME_HEADER_LEN + 4`).
        min: usize,
        /// Maximum single-frame `ExpandMTU` size (`MAX_EXPAND_MTU_SIZE`).
        max: usize,
    },
    /// Attempted to encode an `ExpandMTU` frame while [`crate::ExpandMtuMode::Disabled`] is active.
    #[error("cannot encode ExpandMTU frame while ExpandMtuMode::Disabled is configured")]
    ExpandMtuDisabled,
}

/// Errors produced while decoding Lidgren wire primitives, frames, ACK batches, or datagrams.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DecodeError {
    /// Input buffer ended before the required bytes could be read.
    #[error("unexpected end of buffer: needed {needed} bytes, available {available}")]
    UnexpectedEof {
        /// Minimum number of bytes required.
        needed: usize,
        /// Remaining bytes in the input buffer.
        available: usize,
    },
    /// Unsigned LEB128 value exceeded 32 bits (more than 5 bytes or 5th byte `> 0x0F`).
    #[error("LEB128 varuint32 overflowed 32 bits")]
    VarUintOverflow,
    /// Decoded string byte length exceeds the configured anti-OOM limit.
    #[error("string byte length {len} exceeds maximum allowed {max}")]
    StringTooLong {
        /// Declared byte length from the wire.
        len: usize,
        /// Configured maximum allowed byte length.
        max: usize,
    },
    /// Decoded string payload is not valid UTF-8.
    #[error("string payload is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),
    /// Incoming UDP datagram had zero bytes.
    #[error("cannot decode an empty UDP datagram")]
    EmptyDatagram,
    /// Incoming UDP datagram exceeded the configured maximum datagram size.
    #[error("datagram length {len} exceeds maximum allowed {max}")]
    DatagramTooLarge {
        /// Actual datagram length in bytes.
        len: usize,
        /// Configured maximum datagram size in bytes.
        max: usize,
    },
    /// Datagram ended with fewer than 5 bytes remaining for the next frame header.
    #[error("truncated frame header at byte offset {offset}: only {available} bytes remaining")]
    TruncatedFrameHeader {
        /// Byte offset within the datagram where the truncated header begins.
        offset: usize,
        /// Remaining bytes at that offset (`1..=4`).
        available: usize,
    },
    /// Datagram ended before all payload bytes declared by a frame header were present.
    #[error(
        "truncated frame payload at byte offset {offset}: header declared {needed} bytes, only {available} remaining"
    )]
    TruncatedFramePayload {
        /// Byte offset within the datagram where the frame header began.
        offset: usize,
        /// Byte count declared by the frame header.
        needed: usize,
        /// Payload bytes actually available after the 5-byte header.
        available: usize,
    },
    /// Sequence number falls outside the reliable channel modulus `0..modulus`.
    #[error("invalid reliable sequence number {sequence_number}: expected value < {modulus}")]
    InvalidSequenceNumber {
        /// Raw sequence number read from the wire.
        sequence_number: u16,
        /// Reliable channel modulus (`1024`).
        modulus: u16,
    },
    /// ACK payload byte length is not a multiple of 3 bytes.
    #[error("invalid ACK payload length {len}: must be a multiple of 3 bytes")]
    InvalidAckPayloadLength {
        /// Actual ACK payload length in bytes.
        len: usize,
    },
    /// ACK frame declared a non-byte-aligned or mismatched `payload_bit_len`.
    #[error(
        "invalid ACK frame bit length {payload_bit_len} for {payload_bytes} payload bytes: expected byte-aligned length (payload_bytes * 8)"
    )]
    InvalidAckBitLength {
        /// Declared bit length from the frame header.
        payload_bit_len: u16,
        /// Actual payload length in bytes.
        payload_bytes: usize,
    },
    /// Frame had a different [`NetMessageType`] than required by the decoder.
    #[error("unexpected message type {actual:?}: expected {expected:?}")]
    UnexpectedMessageType {
        /// Expected message type discriminant.
        expected: NetMessageType,
        /// Actual message type found in the frame header.
        actual: NetMessageType,
    },
    /// Fragment flag was set on a frame type that must never be fragmented (such as ACK).
    #[error("unexpected fragment flag on non-fragmentable message type {message_type:?}")]
    UnexpectedFragment {
        /// Message type of the offending frame.
        message_type: NetMessageType,
    },
    /// Control message carried a `NaN` or infinite `f32` timestamp on the wire.
    #[error("control message timestamp on the wire was non-finite")]
    NonFiniteTimestamp,
    /// Fixed-size control message carried an unexpected payload byte length.
    #[error("invalid payload length for {message_type:?}: expected {expected} bytes, got {actual}")]
    InvalidControlPayloadLength {
        /// Control message type.
        message_type: NetMessageType,
        /// Required exact byte length.
        expected: usize,
        /// Actual byte length present in the frame.
        actual: usize,
    },
    /// Control message carried unexpected trailing bytes after its last field.
    #[error("unexpected {trailing} trailing bytes in {message_type:?} control frame")]
    TrailingBytes {
        /// Control message type.
        message_type: NetMessageType,
        /// Count of unexpected leftover bytes.
        trailing: usize,
    },
    /// Control message opaque payload exceeded the configured maximum length.
    #[error("{message_type:?} payload length {len} bytes exceeds configured maximum {max} bytes")]
    ControlPayloadTooLarge {
        /// Control message type.
        message_type: NetMessageType,
        /// Actual payload byte length.
        len: usize,
        /// Configured safety limit in bytes.
        max: usize,
    },
    /// `ExpandMTURequest` declared a target MTU that disagrees with the actual received wire length.
    #[error(
        "ExpandMTURequest declared size {declared} bytes, but frame wire length was {frame_wire_len} bytes"
    )]
    InvalidExpandMtuSize {
        /// Target MTU encoded in the first 4 bytes of the payload.
        declared: u32,
        /// Actual wire length (`FRAME_HEADER_LEN + payload.len()`) of the received frame.
        frame_wire_len: usize,
    },
}

/// Errors produced by Sans-I/O `ReliableOrdered` sender and receiver channels.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReliableError {
    /// Outbound payload violated frame wire invariants (e.g. exceeded byte-aligned payload limit).
    #[error("invalid reliable payload: {0}")]
    InvalidPayload(#[from] EncodeError),
    /// Outbound backpressure queue is full and cannot accept additional messages until ACKs arrive.
    #[error("reliable send queue is full (backpressure capacity {capacity})")]
    SendQueueFull {
        /// Configured backpressure queue capacity beyond open window slots.
        capacity: usize,
    },
    /// An in-flight message exceeded the configured retransmission limit without being acknowledged.
    #[error("sequence {sequence} exceeded maximum retransmits ({retransmits})")]
    MaxRetransmitsExceeded {
        /// Unacknowledged sequence number that timed out.
        sequence: SequenceNumber,
        /// Number of retransmissions already performed before failing.
        retransmits: u32,
    },
    /// Incoming frame targeted a different channel or message type than this receiver.
    #[error("wrong channel message type {actual:?}: expected {expected:?}")]
    WrongChannel {
        /// Expected `ReliableOrdered` channel message type.
        expected: NetMessageType,
        /// Actual frame message type.
        actual: NetMessageType,
    },
    /// Incoming frame carried a sequence number outside `0..SEQUENCE_MODULUS`.
    #[error("invalid reliable sequence number {sequence_number}: expected value < {modulus}")]
    InvalidSequenceNumber {
        /// Raw sequence number from the frame header.
        sequence_number: u16,
        /// Reliable channel modulus (`1024`).
        modulus: u16,
    },
    /// Incoming frame violated the invariant `payload.len() == ceil(payload_bit_len / 8)`.
    #[error(
        "malformed frame payload for {payload_bit_len} bits: expected {expected_bytes} bytes, got {actual_bytes}"
    )]
    MalformedFrame {
        /// Declared bit length in the frame header.
        payload_bit_len: u16,
        /// Required byte count for `payload_bit_len`.
        expected_bytes: usize,
        /// Actual payload byte count attached to the frame.
        actual_bytes: usize,
    },
}

/// Errors produced by Lidgren Gen3 fragmentation and DoS-bounded fragment reassembly.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FragmentError {
    /// Failed to decode the 4x LEB128 `varuint32` fragment header prefix.
    #[error("invalid fragment header: {0}")]
    InvalidHeader(#[from] DecodeError),
    /// Failed to construct an outbound [`crate::ReliablePayload`] for a fragment chunk.
    #[error("failed to encode fragment payload: {0}")]
    Encode(#[from] EncodeError),
    /// Forced fragmentation was requested for an empty (`0`-bit) message.
    #[error("cannot fragment an empty 0-bit payload")]
    EmptyFragmentPayload,
    /// Incoming fragment header declared `total_bits == 0`.
    #[error("fragment header declared zero total_bits")]
    ZeroTotalBits,
    /// Incoming fragment header declared `chunk_byte_size == 0`.
    #[error("fragment header declared zero chunk_byte_size")]
    ZeroChunkSize,
    /// Incoming fragment `chunk_number` is outside `0..total_chunks`.
    #[error("fragment chunk number {chunk_number} out of range for {total_chunks} total chunks")]
    ChunkNumberOutOfRange {
        /// Supplied zero-based chunk index.
        chunk_number: u32,
        /// Total chunk count implied by `total_bits` and `chunk_byte_size`.
        total_chunks: u32,
    },
    /// Incoming fragment data slice length did not match the expected chunk byte count.
    #[error("invalid fragment chunk byte length: expected {expected} bytes, got {actual}")]
    InvalidChunkLength {
        /// Expected byte length for this chunk index.
        expected: usize,
        /// Actual byte length following the 4x `varuint32` fragment header.
        actual: usize,
    },
    /// Frame `payload_bit_len` disagreed with the bit length of the fragment header and chunk data.
    #[error(
        "invalid fragment chunk bit length {declared_bits}: expected value in {min_bits}..={max_bits}"
    )]
    InvalidChunkBitLength {
        /// Data bit length remaining after subtracting the fragment header bits.
        declared_bits: u32,
        /// Minimum valid data bit length for this chunk.
        min_bits: u32,
        /// Maximum valid data bit length for this chunk.
        max_bits: u32,
    },
    /// Subsequent fragment for an open group changed `total_bits` or `chunk_byte_size`.
    #[error(
        "inconsistent fragment header for group {group}: expected (total_bits={expected_total_bits}, chunk_byte_size={expected_chunk_byte_size}), got ({actual_total_bits}, {actual_chunk_byte_size})"
    )]
    InconsistentGroupHeader {
        /// Conflicting fragment group identifier.
        group: u32,
        /// `total_bits` recorded when the group was opened.
        expected_total_bits: u32,
        /// Conflicting `total_bits` in the new fragment.
        actual_total_bits: u32,
        /// `chunk_byte_size` recorded when the group was opened.
        expected_chunk_byte_size: u32,
        /// Conflicting `chunk_byte_size` in the new fragment.
        actual_chunk_byte_size: u32,
    },
    /// Configured MTU is too small to hold the frame header, fragment header, and at least 1 byte.
    #[error("MTU {mtu} bytes is too small for fragmentation (minimum required {min_required})")]
    MtuTooSmall {
        /// Configured maximum datagram size in bytes.
        mtu: usize,
        /// Minimum MTU required to emit at least one byte per fragment.
        min_required: usize,
    },
    /// Declared message size exceeds the configured `max_message_bytes` (or 32-bit bit count limit).
    #[error("fragmented message size {bytes} bytes exceeds maximum allowed {max_bytes} bytes")]
    MessageTooLarge {
        /// Declared or supplied message size in bytes.
        bytes: usize,
        /// Configured upper bound in bytes.
        max_bytes: usize,
    },
    /// Group requires more chunks than `max_chunks_per_group` (micro-chunk DoS protection).
    #[error("fragment group requires {chunks} chunks, exceeding maximum {max_chunks}")]
    TooManyChunks {
        /// Total chunk count implied by the fragment header.
        chunks: usize,
        /// Configured maximum chunks per group.
        max_chunks: usize,
    },
    /// Reassembler already holds `max_groups` incomplete fragment groups.
    #[error("maximum active fragment groups ({max_groups}) reached")]
    TooManyActiveGroups {
        /// Configured maximum number of concurrent incomplete groups.
        max_groups: usize,
    },
    /// Opening a new fragment group would exceed `max_total_buffered_bytes`.
    #[error(
        "fragment group requires {required} bytes but only {available} of {max_total_bytes} bytes remain in reassembly budget"
    )]
    TotalBufferLimitExceeded {
        /// Byte buffer required for the new group.
        required: usize,
        /// Remaining unallocated bytes in the global reassembly budget.
        available: usize,
        /// Configured total buffered byte limit across all incomplete groups.
        max_total_bytes: usize,
    },
    /// Payload byte length disagreed with its declared bit length (`ceil(bit_len / 8)`).
    #[error(
        "payload byte length mismatch for {bit_len} bits: expected {expected_bytes} bytes, got {actual_bytes}"
    )]
    BitLengthMismatch {
        /// Declared total bit length.
        bit_len: u32,
        /// Required byte count (`ceil(bit_len / 8)`).
        expected_bytes: usize,
        /// Actual byte count provided.
        actual_bytes: usize,
    },
}

/// Errors produced by high-level Sans-I/O [`crate::LidgrenPeer`] operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PeerError {
    /// Operation is not permitted for the peer's configured [`PeerRole`].
    #[error("action '{action}' is not allowed for peer role {role:?}")]
    RoleNotAllowed {
        /// Active peer role.
        role: PeerRole,
        /// Rejected action name.
        action: &'static str,
    },
    /// Connection to the target address already exists (pending or connected).
    #[error("connection to {0} already exists")]
    AlreadyConnected(SocketAddr),
    /// No connection (pending or active) exists for the target address.
    #[error("no connection found for {0}")]
    ConnectionNotFound(SocketAddr),
    /// Connection exists for the address but has not finished the 3-way handshake yet.
    #[error("connection to {0} is not yet established")]
    NotConnected(SocketAddr),
    /// Peer reached its configured `max_connections` capacity.
    #[error("maximum active connections ({max}) reached")]
    MaxConnectionsReached {
        /// Configured maximum active connections.
        max: usize,
    },
    /// Supplied handshake hail exceeded `max_hail_bytes` or did not fit in `initial_mtu`.
    #[error("handshake hail length {len} bytes exceeds maximum allowed {max} bytes")]
    HailTooLarge {
        /// Actual hail length in bytes.
        len: usize,
        /// Maximum permitted hail length in bytes.
        max: usize,
    },
    /// Supplied `Discovery` payload exceeded `max_discovery_payload_bytes`.
    #[error("discovery payload length {len} bytes exceeds maximum allowed {max} bytes")]
    DiscoveryPayloadTooLarge {
        /// Actual payload length in bytes.
        len: usize,
        /// Maximum permitted byte length.
        max: usize,
    },
    /// Supplied `DiscoveryResponse` payload exceeded `max_discovery_response_bytes` (anti-amplification).
    #[error("discovery response length {len} bytes exceeds anti-amplification limit {max} bytes")]
    DiscoveryResponseTooLarge {
        /// Actual response payload length in bytes.
        len: usize,
        /// Configured anti-amplification cap in bytes.
        max: usize,
    },
    /// Supplied graceful disconnect reason exceeded `max_string_len` or did not fit in MTU.
    #[error("disconnect reason length {len} bytes exceeds maximum allowed {max} bytes")]
    DisconnectReasonTooLong {
        /// Actual reason UTF-8 byte length.
        len: usize,
        /// Maximum permitted UTF-8 byte length.
        max: usize,
    },
    /// Frame encoding failed.
    #[error("frame encode error: {0}")]
    Encode(#[from] EncodeError),
    /// Reliable channel send queue failed (e.g. backpressure limit reached).
    #[error("reliable channel error: {0}")]
    Reliable(#[from] ReliableError),
    /// Outbound fragmentation failed.
    #[error("fragmentation error: {0}")]
    Fragment(#[from] FragmentError),
}

/// Errors produced by the thin async `tokio::net::UdpSocket` adapter ([`crate::LidgrenServer`]
/// and [`crate::LidgrenClient`]).
#[cfg(feature = "tokio-udp")]
#[derive(Debug, Error)]
pub enum UdpError {
    /// Peer configuration validation failed.
    #[error("invalid peer configuration: {0}")]
    Config(#[from] ConfigError),
    /// Supplied [`crate::PeerConfig`] had a role incompatible with this adapter type.
    #[error("peer role mismatch: expected {expected:?}, got {actual:?}")]
    RoleMismatch {
        /// Role required by the adapter constructor.
        expected: PeerRole,
        /// Role configured on the supplied [`crate::PeerConfig`].
        actual: PeerRole,
    },
    /// High-level Sans-I/O peer error.
    #[error("peer error: {0}")]
    Peer(#[from] PeerError),
    /// Underlying UDP socket I/O error.
    #[error("UDP socket I/O error: {0}")]
    Io(#[from] std::io::Error),
}
