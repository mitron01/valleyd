//! Lidgren Gen3 fragmentation (`is_fragment == 1`, 4x LEB128 `varuint32`) and DoS-bounded reassembly.
//!
//! Reassembly is designed to run strictly **after** ordered delivery from [`crate::ReliableOrderedReceiver`],
//! consuming [`DeliveredMessage`] values while enforcing hard pre-allocation memory and group limits.

use std::collections::BTreeMap;

use bytes::{BufMut, Bytes, BytesMut};

use crate::error::{ConfigError, DecodeError, FragmentError};
use crate::frame::{FRAME_HEADER_LEN, MAX_BYTE_ALIGNED_PAYLOAD_LEN, payload_byte_len};
use crate::message_type::ChannelId;
use crate::reliable_ordered::{DeliveredMessage, ReliablePayload};
use crate::wire::{MAX_VARUINT32_LEN, decode_varuint32, encode_varuint32, encoded_varuint32_len};

/// Minimum encoded byte length of a Lidgren Gen3 fragment header (4 single-byte `varuint32` fields).
pub const MIN_FRAGMENT_HEADER_LEN: usize = 4;

/// Maximum encoded byte length of a Lidgren Gen3 fragment header (`4 * MAX_VARUINT32_LEN = 20`).
pub const MAX_FRAGMENT_HEADER_LEN: usize = 4 * MAX_VARUINT32_LEN;

/// Default maximum number of concurrent incomplete fragment groups retained by [`FragmentReassembler`].
pub const DEFAULT_MAX_FRAGMENT_GROUPS: usize = 16;

/// Default maximum size in bytes of a single reassembled fragmented message (`1 MiB`).
pub const DEFAULT_MAX_FRAGMENT_MESSAGE_BYTES: usize = 1024 * 1024;

/// Default total memory budget in bytes across all incomplete fragment groups (`4 MiB`).
pub const DEFAULT_MAX_TOTAL_FRAGMENT_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum chunk count permitted within a single fragment group (`8_192`).
pub const DEFAULT_MAX_CHUNKS_PER_GROUP: usize = 8192;

const MAX_U32_BYTE_ALIGNED_LEN: usize = (u32::MAX as usize) / 8;

/// Decoded 4x LEB128 `varuint32` header prefix of a Lidgren Gen3 fragment frame (`is_fragment == 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FragmentHeader {
    /// Identifier shared by all chunks belonging to the same fragmented message.
    pub group: u32,
    /// Full unfragmented message length in bits.
    pub total_bits: u32,
    /// Byte size of every non-final chunk in this fragment group.
    pub chunk_byte_size: u32,
    /// Zero-based index of this chunk (`0..total_chunks`).
    pub chunk_number: u32,
}

impl FragmentHeader {
    /// Returns the exact encoded wire length (`4..=20` bytes) of this fragment header.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        encoded_varuint32_len(self.group)
            + encoded_varuint32_len(self.total_bits)
            + encoded_varuint32_len(self.chunk_byte_size)
            + encoded_varuint32_len(self.chunk_number)
    }

    /// Returns the total assembled byte length (`ceil(total_bits / 8)`) without `u32` overflow.
    #[must_use]
    pub const fn total_bytes(&self) -> usize {
        self.total_bits.div_ceil(8) as usize
    }

    /// Encodes all 4 LEB128 `varuint32` fields into `dst`.
    pub fn encode(&self, dst: &mut BytesMut) {
        dst.reserve(self.encoded_len());
        encode_varuint32(self.group, dst);
        encode_varuint32(self.total_bits, dst);
        encode_varuint32(self.chunk_byte_size, dst);
        encode_varuint32(self.chunk_number, dst);
    }

    /// Decodes a 4x LEB128 `varuint32` [`FragmentHeader`] from `src`.
    ///
    /// Leaves `src` untouched on error.
    ///
    /// # Errors
    ///
    /// Propagates [`DecodeError::UnexpectedEof`] or [`DecodeError::VarUintOverflow`] if any field
    /// cannot be decoded.
    pub fn decode(src: &mut &[u8]) -> Result<Self, DecodeError> {
        let mut cursor = *src;
        let group = decode_varuint32(&mut cursor)?;
        let total_bits = decode_varuint32(&mut cursor)?;
        let chunk_byte_size = decode_varuint32(&mut cursor)?;
        let chunk_number = decode_varuint32(&mut cursor)?;
        *src = cursor;
        Ok(Self {
            group,
            total_bits,
            chunk_byte_size,
            chunk_number,
        })
    }
}

/// Computes the largest `chunk_byte_size` fitting all chunks (including the widest `chunk_number`)
/// inside both `max_datagram_size` and the 16-bit frame `payload_bit_len` ceiling.
///
/// # Errors
///
/// Returns [`FragmentError::EmptyFragmentPayload`] if `total_bits == 0`, or
/// [`FragmentError::MtuTooSmall`] if `max_datagram_size` cannot fit even 1 byte of chunk data
/// alongside the frame and fragment headers.
pub fn compute_chunk_byte_size(
    group: u32,
    total_bits: u32,
    max_datagram_size: usize,
) -> Result<u32, FragmentError> {
    if total_bits == 0 {
        return Err(FragmentError::EmptyFragmentPayload);
    }

    let total_bytes = total_bits.div_ceil(8) as usize;
    let frame_payload_budget = max_datagram_size
        .saturating_sub(FRAME_HEADER_LEN)
        .min(MAX_BYTE_ALIGNED_PAYLOAD_LEN);

    let base_header = encoded_varuint32_len(group) + encoded_varuint32_len(total_bits);
    let max_one_byte_chunk_num = u32::try_from(total_bytes.saturating_sub(1)).unwrap_or(u32::MAX);
    let exact_min_required =
        FRAME_HEADER_LEN + base_header + 1 + encoded_varuint32_len(max_one_byte_chunk_num) + 1;

    let min_possible_header = base_header + 2;
    if frame_payload_budget <= min_possible_header {
        return Err(FragmentError::MtuTooSmall {
            mtu: max_datagram_size,
            min_required: exact_min_required,
        });
    }

    let mut chunk_size = (frame_payload_budget - min_possible_header).min(total_bytes);
    for _ in 0..8 {
        if chunk_size == 0 {
            return Err(FragmentError::MtuTooSmall {
                mtu: max_datagram_size,
                min_required: exact_min_required,
            });
        }

        let total_chunks = total_bytes.div_ceil(chunk_size);
        let max_chunk_num = u32::try_from(total_chunks.saturating_sub(1)).unwrap_or(u32::MAX);
        let chunk_size_u32 = u32::try_from(chunk_size).unwrap_or(u32::MAX);
        let max_header_len = base_header
            + encoded_varuint32_len(chunk_size_u32)
            + encoded_varuint32_len(max_chunk_num);

        if max_header_len + chunk_size <= frame_payload_budget {
            return Ok(chunk_size_u32);
        }

        let Some(candidate) = frame_payload_budget.checked_sub(max_header_len) else {
            return Err(FragmentError::MtuTooSmall {
                mtu: max_datagram_size,
                min_required: exact_min_required,
            });
        };
        chunk_size = candidate.min(chunk_size.saturating_sub(1)).min(total_bytes);
    }

    Err(FragmentError::MtuTooSmall {
        mtu: max_datagram_size,
        min_required: exact_min_required,
    })
}

/// Stateful outbound Lidgren Gen3 message fragmenter tracking outgoing group identifiers.
///
/// ```
/// use bytes::Bytes;
/// use lidgren::{
///     ChannelId, DEFAULT_MTU, DeliveredMessage, FragmentReassembler, FragmentReassemblyConfig,
///     Fragmenter, SequenceNumber,
/// };
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut fragmenter = Fragmenter::new();
/// let mut reassembler = FragmentReassembler::new(FragmentReassemblyConfig::default());
///
/// let big = Bytes::from(vec![0x42u8; 3000]);
/// let chunks = fragmenter.prepare_payloads(big.clone(), DEFAULT_MTU)?;
/// assert!(chunks.len() > 1);
///
/// let mut assembled = None;
/// for (idx, chunk) in chunks.into_iter().enumerate() {
///     let delivered = DeliveredMessage {
///         channel: ChannelId::ZERO,
///         sequence: SequenceNumber::from_wrapping(idx as u16),
///         is_fragment: chunk.is_fragment(),
///         payload_bit_len: chunk.payload_bit_len(),
///         payload: chunk.into_payload(),
///     };
///     if let Some(msg) = reassembler.push_delivered(delivered)? {
///         assembled = Some(msg);
///     }
/// }
/// assert_eq!(assembled.map(|m| m.payload), Some(big));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Fragmenter {
    next_group: u32,
}

impl Default for Fragmenter {
    fn default() -> Self {
        Self::new()
    }
}

impl Fragmenter {
    /// Creates a new [`Fragmenter`] starting outgoing fragment group IDs at `1` (Lidgren default).
    #[must_use]
    pub const fn new() -> Self {
        Self { next_group: 1 }
    }

    /// Creates a [`Fragmenter`] starting at `start_group` (normalizing `0` to `1`; wraps `u32::MAX -> 1`).
    #[must_use]
    pub const fn with_starting_group(start_group: u32) -> Self {
        Self {
            next_group: if start_group == 0 { 1 } else { start_group },
        }
    }

    /// Returns the group identifier that will be assigned to the next fragmented message.
    #[must_use]
    pub const fn next_group(&self) -> u32 {
        self.next_group
    }

    /// Prepares a byte-aligned message for transmission over `ReliableOrdered`: returns a single
    /// unfragmented [`ReliablePayload`] if it fits within `max_datagram_size` and `u16` bit limits,
    /// or fragments it across multiple `is_fragment = true` payloads otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`FragmentError::MessageTooLarge`] if `payload.len() * 8 > u32::MAX`, or
    /// [`FragmentError::MtuTooSmall`] / [`FragmentError::Encode`] if `max_datagram_size` is too small.
    pub fn prepare_payloads(
        &mut self,
        payload: Bytes,
        max_datagram_size: usize,
    ) -> Result<Vec<ReliablePayload>, FragmentError> {
        let bit_len = payload
            .len()
            .checked_mul(8)
            .and_then(|bits| u32::try_from(bits).ok())
            .ok_or(FragmentError::MessageTooLarge {
                bytes: payload.len(),
                max_bytes: MAX_U32_BYTE_ALIGNED_LEN,
            })?;
        self.prepare_payloads_with_bit_len(payload, bit_len, max_datagram_size)
    }

    /// Prepares a message with an explicit `bit_len` (`payload.len() == ceil(bit_len / 8)`):
    /// emits either a single unfragmented [`ReliablePayload`] or a sequence of fragment chunks.
    ///
    /// # Errors
    ///
    /// Returns [`FragmentError::BitLengthMismatch`] if `payload.len() != ceil(bit_len / 8)`,
    /// [`FragmentError::MtuTooSmall`] if `max_datagram_size` cannot carry the message, or
    /// [`FragmentError::Encode`] if frame construction fails.
    pub fn prepare_payloads_with_bit_len(
        &mut self,
        payload: Bytes,
        bit_len: u32,
        max_datagram_size: usize,
    ) -> Result<Vec<ReliablePayload>, FragmentError> {
        let expected_bytes = bit_len.div_ceil(8) as usize;
        if payload.len() != expected_bytes {
            return Err(FragmentError::BitLengthMismatch {
                bit_len,
                expected_bytes,
                actual_bytes: payload.len(),
            });
        }

        let single_wire_len = FRAME_HEADER_LEN.saturating_add(payload.len());
        if single_wire_len <= max_datagram_size
            && let Ok(bit_len_u16) = u16::try_from(bit_len)
        {
            return Ok(vec![ReliablePayload::with_bit_len(
                payload,
                bit_len_u16,
                false,
            )?]);
        }

        if bit_len == 0 {
            return Err(FragmentError::MtuTooSmall {
                mtu: max_datagram_size,
                min_required: FRAME_HEADER_LEN,
            });
        }

        self.fragment(payload, bit_len, max_datagram_size)
    }

    /// Splits a non-empty message (`bit_len > 0`) into Lidgren Gen3 fragment [`ReliablePayload`]s
    /// sized to fit within `max_datagram_size`.
    ///
    /// # Errors
    ///
    /// Returns [`FragmentError::EmptyFragmentPayload`] if `bit_len == 0`,
    /// [`FragmentError::BitLengthMismatch`] if `payload.len() != ceil(bit_len / 8)`,
    /// [`FragmentError::MtuTooSmall`] if `max_datagram_size` cannot hold a fragment, or
    /// [`FragmentError::Encode`] if chunk bit length exceeds `u16::MAX`.
    pub fn fragment(
        &mut self,
        payload: Bytes,
        bit_len: u32,
        max_datagram_size: usize,
    ) -> Result<Vec<ReliablePayload>, FragmentError> {
        if bit_len == 0 {
            return Err(FragmentError::EmptyFragmentPayload);
        }

        let expected_bytes = bit_len.div_ceil(8) as usize;
        if payload.len() != expected_bytes {
            return Err(FragmentError::BitLengthMismatch {
                bit_len,
                expected_bytes,
                actual_bytes: payload.len(),
            });
        }

        let group = self.next_group;
        let chunk_byte_size = compute_chunk_byte_size(group, bit_len, max_datagram_size)?;
        let chunk_size_usize = chunk_byte_size as usize;
        let total_chunks = expected_bytes.div_ceil(chunk_size_usize);

        let mut out = Vec::with_capacity(total_chunks);
        for (idx, chunk) in payload.chunks(chunk_size_usize).enumerate() {
            let chunk_number = u32::try_from(idx).map_err(|_| FragmentError::TooManyChunks {
                chunks: total_chunks,
                max_chunks: u32::MAX as usize,
            })?;
            let header = FragmentHeader {
                group,
                total_bits: bit_len,
                chunk_byte_size,
                chunk_number,
            };
            let header_len = header.encoded_len();
            let mut buf = BytesMut::with_capacity(header_len + chunk.len());
            header.encode(&mut buf);
            buf.put_slice(chunk);

            let chunk_data_bits = if idx + 1 == total_chunks {
                let preceding_bits = u64::from(chunk_number)
                    .saturating_mul(u64::from(chunk_byte_size))
                    .saturating_mul(8);
                u64::from(bit_len).saturating_sub(preceding_bits)
            } else {
                u64::from(chunk_byte_size).saturating_mul(8)
            };

            let total_frame_bits = (header_len as u64)
                .saturating_mul(8)
                .saturating_add(chunk_data_bits);
            let frame_bit_len =
                u16::try_from(total_frame_bits).map_err(|_| FragmentError::MtuTooSmall {
                    mtu: max_datagram_size,
                    min_required: FRAME_HEADER_LEN + header_len + 1,
                })?;

            out.push(ReliablePayload::with_bit_len(
                buf.freeze(),
                frame_bit_len,
                true,
            )?);
        }

        self.advance_group();
        Ok(out)
    }

    fn advance_group(&mut self) {
        let next = self.next_group.wrapping_add(1);
        self.next_group = if next == 0 { 1 } else { next };
    }
}

/// Hard DoS-protection limits for [`FragmentReassembler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentReassemblyConfig {
    max_groups: usize,
    max_message_bytes: usize,
    max_total_buffered_bytes: usize,
    max_chunks_per_group: usize,
}

impl Default for FragmentReassemblyConfig {
    fn default() -> Self {
        Self {
            max_groups: DEFAULT_MAX_FRAGMENT_GROUPS,
            max_message_bytes: DEFAULT_MAX_FRAGMENT_MESSAGE_BYTES,
            max_total_buffered_bytes: DEFAULT_MAX_TOTAL_FRAGMENT_BYTES,
            max_chunks_per_group: DEFAULT_MAX_CHUNKS_PER_GROUP,
        }
    }
}

impl FragmentReassemblyConfig {
    /// Creates a validated [`FragmentReassemblyConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ZeroFragmentLimit`] if any limit is `0`, or
    /// [`ConfigError::TotalFragmentBudgetTooSmall`] if `max_total_buffered_bytes < max_message_bytes`.
    pub fn new(
        max_groups: usize,
        max_message_bytes: usize,
        max_total_buffered_bytes: usize,
        max_chunks_per_group: usize,
    ) -> Result<Self, ConfigError> {
        if max_groups == 0 {
            return Err(ConfigError::ZeroFragmentLimit {
                field: "max_groups",
            });
        }
        if max_message_bytes == 0 {
            return Err(ConfigError::ZeroFragmentLimit {
                field: "max_message_bytes",
            });
        }
        if max_total_buffered_bytes == 0 {
            return Err(ConfigError::ZeroFragmentLimit {
                field: "max_total_buffered_bytes",
            });
        }
        if max_chunks_per_group == 0 {
            return Err(ConfigError::ZeroFragmentLimit {
                field: "max_chunks_per_group",
            });
        }
        if max_total_buffered_bytes < max_message_bytes {
            return Err(ConfigError::TotalFragmentBudgetTooSmall {
                max_total_buffered_bytes,
                max_message_bytes,
            });
        }
        Ok(Self {
            max_groups,
            max_message_bytes,
            max_total_buffered_bytes,
            max_chunks_per_group,
        })
    }

    /// Returns a copy with an updated concurrent incomplete group cap (`>= 1`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ZeroFragmentLimit`] if `max_groups == 0`.
    pub fn with_max_groups(self, max_groups: usize) -> Result<Self, ConfigError> {
        Self::new(
            max_groups,
            self.max_message_bytes,
            self.max_total_buffered_bytes,
            self.max_chunks_per_group,
        )
    }

    /// Returns a copy with an updated per-message byte cap (`1..=max_total_buffered_bytes`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ZeroFragmentLimit`] or [`ConfigError::TotalFragmentBudgetTooSmall`].
    pub fn with_max_message_bytes(self, max_message_bytes: usize) -> Result<Self, ConfigError> {
        Self::new(
            self.max_groups,
            max_message_bytes,
            self.max_total_buffered_bytes,
            self.max_chunks_per_group,
        )
    }

    /// Returns a copy with an updated global buffered byte budget (`>= max_message_bytes`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ZeroFragmentLimit`] or [`ConfigError::TotalFragmentBudgetTooSmall`].
    pub fn with_max_total_buffered_bytes(
        self,
        max_total_buffered_bytes: usize,
    ) -> Result<Self, ConfigError> {
        Self::new(
            self.max_groups,
            self.max_message_bytes,
            max_total_buffered_bytes,
            self.max_chunks_per_group,
        )
    }

    /// Returns a copy with an updated per-group chunk count cap (`>= 1`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ZeroFragmentLimit`] if `max_chunks_per_group == 0`.
    pub fn with_max_chunks_per_group(
        self,
        max_chunks_per_group: usize,
    ) -> Result<Self, ConfigError> {
        Self::new(
            self.max_groups,
            self.max_message_bytes,
            self.max_total_buffered_bytes,
            max_chunks_per_group,
        )
    }

    /// Returns the maximum number of concurrent incomplete fragment groups.
    #[must_use]
    pub const fn max_groups(&self) -> usize {
        self.max_groups
    }

    /// Returns the maximum assembled byte size of a single fragmented message.
    #[must_use]
    pub const fn max_message_bytes(&self) -> usize {
        self.max_message_bytes
    }

    /// Returns the global buffered byte cap across all incomplete groups.
    #[must_use]
    pub const fn max_total_buffered_bytes(&self) -> usize {
        self.max_total_buffered_bytes
    }

    /// Returns the maximum allowed chunks per fragment group.
    #[must_use]
    pub const fn max_chunks_per_group(&self) -> usize {
        self.max_chunks_per_group
    }
}

/// Complete message emitted by [`FragmentReassembler`] after ordered delivery and fragment reassembly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassembledMessage {
    /// Zero-based `ReliableOrdered` channel identifier (`0..=31`).
    pub channel: ChannelId,
    /// Fragment group ID if the message was reassembled from fragments, or `None` for pass-through.
    pub group: Option<u32>,
    /// Exact payload length in bits.
    pub bit_len: u32,
    /// Zero-copy assembled payload bytes (`payload.len() == ceil(bit_len / 8)`).
    pub payload: Bytes,
}

impl ReassembledMessage {
    /// Returns the payload byte length (`payload.len()`).
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.payload.len()
    }
}

/// Diagnostic counters for [`FragmentReassembler`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReassemblerStats {
    /// Number of fragmented messages completely reassembled and emitted.
    pub completed_messages: u64,
    /// Number of non-fragmented messages passed through untouched.
    pub passthrough_messages: u64,
    /// Number of unique valid fragment chunks accepted.
    pub chunks_accepted: u64,
    /// Number of duplicate chunk indices suppressed within open groups.
    pub duplicate_chunks: u64,
    /// Number of invalid, hostile, or over-limit fragments rejected.
    pub rejected_chunks: u64,
}

#[derive(Debug)]
struct ActiveGroup {
    total_bits: u32,
    chunk_byte_size: u32,
    total_chunks: usize,
    received_count: usize,
    received_bitmap: Vec<u64>,
    buffer: Vec<u8>,
}

impl ActiveGroup {
    fn new(total_bits: u32, chunk_byte_size: u32, total_chunks: usize, total_bytes: usize) -> Self {
        Self {
            total_bits,
            chunk_byte_size,
            total_chunks,
            received_count: 0,
            received_bitmap: vec![0u64; total_chunks.div_ceil(64)],
            buffer: vec![0u8; total_bytes],
        }
    }

    fn has_chunk(&self, chunk_index: usize) -> bool {
        let word = chunk_index / 64;
        let mask = 1u64 << (chunk_index % 64);
        self.received_bitmap
            .get(word)
            .is_some_and(|bits| (*bits & mask) != 0)
    }

    fn mark_chunk(&mut self, chunk_index: usize) {
        let word = chunk_index / 64;
        let mask = 1u64 << (chunk_index % 64);
        if let Some(bits) = self.received_bitmap.get_mut(word) {
            *bits |= mask;
        }
    }
}

struct ValidatedChunk {
    header: FragmentHeader,
    header_len: usize,
    total_bytes: usize,
    total_chunks: usize,
    chunk_index: usize,
    offset: usize,
}

/// Sans-I/O DoS-bounded Lidgren Gen3 fragment reassembler operating on ordered [`DeliveredMessage`]s.
#[derive(Debug)]
pub struct FragmentReassembler {
    config: FragmentReassemblyConfig,
    groups: BTreeMap<(ChannelId, u32), ActiveGroup>,
    total_buffered_bytes: usize,
    stats: ReassemblerStats,
}

impl FragmentReassembler {
    /// Creates a new [`FragmentReassembler`] enforcing `config` memory and group limits.
    #[must_use]
    pub fn new(config: FragmentReassemblyConfig) -> Self {
        Self {
            config,
            groups: BTreeMap::new(),
            total_buffered_bytes: 0,
            stats: ReassemblerStats::default(),
        }
    }

    /// Returns the active DoS-protection configuration.
    #[must_use]
    pub const fn config(&self) -> &FragmentReassemblyConfig {
        &self.config
    }

    /// Returns the current count of incomplete fragment groups held in memory.
    #[must_use]
    pub fn active_group_count(&self) -> usize {
        self.groups.len()
    }

    /// Returns the total buffer bytes currently reserved by incomplete fragment groups.
    #[must_use]
    pub const fn total_buffered_bytes(&self) -> usize {
        self.total_buffered_bytes
    }

    /// Returns accumulated diagnostic counters.
    #[must_use]
    pub const fn stats(&self) -> ReassemblerStats {
        self.stats
    }

    /// Feeds one ordered [`DeliveredMessage`] from [`crate::ReliableOrderedReceiver`].
    ///
    /// Non-fragmented messages (`is_fragment == false`) pass through immediately without copying.
    /// Fragmented messages (`is_fragment == true`) are validated against all DoS limits before
    /// allocation and return `Ok(Some(ReassembledMessage))` once all chunks of a group arrive.
    ///
    /// # Errors
    ///
    /// Returns [`FragmentError`] on malformed headers, inconsistent group metadata, invalid chunk
    /// sizing, or DoS limit violations (`MessageTooLarge`, `TooManyChunks`, `TooManyActiveGroups`,
    /// `TotalBufferLimitExceeded`).
    pub fn push_delivered(
        &mut self,
        msg: DeliveredMessage,
    ) -> Result<Option<ReassembledMessage>, FragmentError> {
        if !msg.is_fragment {
            return self.passthrough(msg);
        }

        match self.push_fragment_inner(msg) {
            Ok(done) => Ok(done),
            Err(err) => {
                self.stats.rejected_chunks += 1;
                Err(err)
            }
        }
    }

    /// Drops an incomplete fragment group and releases its reserved byte budget.
    ///
    /// Returns `true` if the group existed and was removed.
    pub fn abort_group(&mut self, channel: ChannelId, group: u32) -> bool {
        if let Some(removed) = self.groups.remove(&(channel, group)) {
            self.total_buffered_bytes = self
                .total_buffered_bytes
                .saturating_sub(removed.buffer.len());
            true
        } else {
            false
        }
    }

    /// Drops all incomplete fragment groups and resets reserved buffer bytes to `0`.
    pub fn clear(&mut self) {
        self.groups.clear();
        self.total_buffered_bytes = 0;
    }

    fn passthrough(
        &mut self,
        msg: DeliveredMessage,
    ) -> Result<Option<ReassembledMessage>, FragmentError> {
        let expected_bytes = payload_byte_len(msg.payload_bit_len);
        if msg.payload.len() != expected_bytes {
            self.stats.rejected_chunks += 1;
            return Err(FragmentError::BitLengthMismatch {
                bit_len: u32::from(msg.payload_bit_len),
                expected_bytes,
                actual_bytes: msg.payload.len(),
            });
        }
        self.stats.passthrough_messages += 1;
        Ok(Some(ReassembledMessage {
            channel: msg.channel,
            group: None,
            bit_len: u32::from(msg.payload_bit_len),
            payload: msg.payload,
        }))
    }

    fn push_fragment_inner(
        &mut self,
        msg: DeliveredMessage,
    ) -> Result<Option<ReassembledMessage>, FragmentError> {
        let validated = self.validate_chunk(&msg)?;
        let chunk_data = &msg.payload[validated.header_len..];
        let key = (msg.channel, validated.header.group);

        if validated.total_chunks == 1 {
            if let Some(existing) = self.groups.get(&key) {
                return Err(FragmentError::InconsistentGroupHeader {
                    group: validated.header.group,
                    expected_total_bits: existing.total_bits,
                    actual_total_bits: validated.header.total_bits,
                    expected_chunk_byte_size: existing.chunk_byte_size,
                    actual_chunk_byte_size: validated.header.chunk_byte_size,
                });
            }
            self.stats.chunks_accepted += 1;
            self.stats.completed_messages += 1;
            return Ok(Some(ReassembledMessage {
                channel: msg.channel,
                group: Some(validated.header.group),
                bit_len: validated.header.total_bits,
                payload: msg.payload.slice(validated.header_len..),
            }));
        }

        self.insert_multi_chunk(key, &validated, chunk_data)
    }

    fn validate_chunk(&self, msg: &DeliveredMessage) -> Result<ValidatedChunk, FragmentError> {
        let expected_frame_bytes = payload_byte_len(msg.payload_bit_len);
        if msg.payload.len() != expected_frame_bytes {
            return Err(FragmentError::BitLengthMismatch {
                bit_len: u32::from(msg.payload_bit_len),
                expected_bytes: expected_frame_bytes,
                actual_bytes: msg.payload.len(),
            });
        }

        let mut cursor = msg.payload.as_ref();
        let header = FragmentHeader::decode(&mut cursor)?;
        let header_len = msg.payload.len() - cursor.len();
        let chunk_data = cursor;

        if header.total_bits == 0 {
            return Err(FragmentError::ZeroTotalBits);
        }
        if header.chunk_byte_size == 0 {
            return Err(FragmentError::ZeroChunkSize);
        }

        let total_bytes = header.total_bytes();
        if total_bytes > self.config.max_message_bytes {
            return Err(FragmentError::MessageTooLarge {
                bytes: total_bytes,
                max_bytes: self.config.max_message_bytes,
            });
        }

        let chunk_size = header.chunk_byte_size as usize;
        let total_chunks = total_bytes.div_ceil(chunk_size);
        if total_chunks > self.config.max_chunks_per_group {
            return Err(FragmentError::TooManyChunks {
                chunks: total_chunks,
                max_chunks: self.config.max_chunks_per_group,
            });
        }

        let chunk_index = header.chunk_number as usize;
        let total_chunks_u32 = u32::try_from(total_chunks).unwrap_or(u32::MAX);
        if chunk_index >= total_chunks {
            return Err(FragmentError::ChunkNumberOutOfRange {
                chunk_number: header.chunk_number,
                total_chunks: total_chunks_u32,
            });
        }

        let offset =
            chunk_index
                .checked_mul(chunk_size)
                .ok_or(FragmentError::ChunkNumberOutOfRange {
                    chunk_number: header.chunk_number,
                    total_chunks: total_chunks_u32,
                })?;
        let is_last = chunk_index + 1 == total_chunks;
        let expected_chunk_bytes = if is_last {
            total_bytes.saturating_sub(offset)
        } else {
            chunk_size
        };

        if chunk_data.len() != expected_chunk_bytes {
            return Err(FragmentError::InvalidChunkLength {
                expected: expected_chunk_bytes,
                actual: chunk_data.len(),
            });
        }

        validate_chunk_bit_len(
            msg.payload_bit_len,
            header_len,
            header,
            is_last,
            expected_chunk_bytes,
        )?;

        Ok(ValidatedChunk {
            header,
            header_len,
            total_bytes,
            total_chunks,
            chunk_index,
            offset,
        })
    }

    fn insert_multi_chunk(
        &mut self,
        key: (ChannelId, u32),
        validated: &ValidatedChunk,
        chunk_data: &[u8],
    ) -> Result<Option<ReassembledMessage>, FragmentError> {
        if let Some(group) = self.groups.get_mut(&key) {
            if group.total_bits != validated.header.total_bits
                || group.chunk_byte_size != validated.header.chunk_byte_size
            {
                return Err(FragmentError::InconsistentGroupHeader {
                    group: validated.header.group,
                    expected_total_bits: group.total_bits,
                    actual_total_bits: validated.header.total_bits,
                    expected_chunk_byte_size: group.chunk_byte_size,
                    actual_chunk_byte_size: validated.header.chunk_byte_size,
                });
            }

            if group.has_chunk(validated.chunk_index) {
                self.stats.duplicate_chunks += 1;
                return Ok(None);
            }

            let end = validated.offset + chunk_data.len();
            if let Some(dest) = group.buffer.get_mut(validated.offset..end) {
                dest.copy_from_slice(chunk_data);
            }
            group.mark_chunk(validated.chunk_index);
            group.received_count += 1;
            self.stats.chunks_accepted += 1;

            if group.received_count == group.total_chunks
                && let Some(done) = self.groups.remove(&key)
            {
                self.total_buffered_bytes =
                    self.total_buffered_bytes.saturating_sub(done.buffer.len());
                self.stats.completed_messages += 1;
                return Ok(Some(ReassembledMessage {
                    channel: key.0,
                    group: Some(key.1),
                    bit_len: done.total_bits,
                    payload: Bytes::from(done.buffer),
                }));
            }
            return Ok(None);
        }

        if self.groups.len() >= self.config.max_groups {
            return Err(FragmentError::TooManyActiveGroups {
                max_groups: self.config.max_groups,
            });
        }
        let next_total = self.total_buffered_bytes.checked_add(validated.total_bytes);
        if next_total.is_none_or(|total| total > self.config.max_total_buffered_bytes) {
            return Err(FragmentError::TotalBufferLimitExceeded {
                required: validated.total_bytes,
                available: self
                    .config
                    .max_total_buffered_bytes
                    .saturating_sub(self.total_buffered_bytes),
                max_total_bytes: self.config.max_total_buffered_bytes,
            });
        }

        let mut group = ActiveGroup::new(
            validated.header.total_bits,
            validated.header.chunk_byte_size,
            validated.total_chunks,
            validated.total_bytes,
        );
        let end = validated.offset + chunk_data.len();
        if let Some(dest) = group.buffer.get_mut(validated.offset..end) {
            dest.copy_from_slice(chunk_data);
        }
        group.mark_chunk(validated.chunk_index);
        group.received_count = 1;
        self.total_buffered_bytes += validated.total_bytes;
        self.groups.insert(key, group);
        self.stats.chunks_accepted += 1;
        Ok(None)
    }
}

fn validate_chunk_bit_len(
    payload_bit_len: u16,
    header_len: usize,
    header: FragmentHeader,
    is_last: bool,
    expected_chunk_bytes: usize,
) -> Result<(), FragmentError> {
    let header_bits = (header_len as u32).saturating_mul(8);
    let max_bits = (expected_chunk_bytes as u32).saturating_mul(8);
    let min_bits = if is_last {
        let offset_bits = u64::from(header.chunk_number)
            .saturating_mul(u64::from(header.chunk_byte_size))
            .saturating_mul(8);
        u32::try_from(u64::from(header.total_bits).saturating_sub(offset_bits)).unwrap_or(max_bits)
    } else {
        max_bits
    };

    let Some(declared_bits) = u32::from(payload_bit_len).checked_sub(header_bits) else {
        return Err(FragmentError::InvalidChunkBitLength {
            declared_bits: 0,
            min_bits,
            max_bits,
        });
    };

    if declared_bits < min_bits || declared_bits > max_bits {
        return Err(FragmentError::InvalidChunkBitLength {
            declared_bits,
            min_bits,
            max_bits,
        });
    }
    Ok(())
}
