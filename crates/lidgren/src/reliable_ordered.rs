//! Sans-I/O `ReliableOrdered` sender and receiver channels for Lidgren Gen3 UDP.
//!
//! All timers and deadlines operate strictly on caller-supplied virtual timestamps (`Duration`
//! elapsed since an arbitrary monotonic epoch), with zero socket I/O or system clock access.

use std::collections::VecDeque;
use std::time::Duration;

use bytes::Bytes;

use crate::ack::{AckEntry, decode_ack_frame, max_acks_per_frame, pack_ack_frames};
use crate::error::{ConfigError, DecodeError, EncodeError, ReliableError};
use crate::frame::{
    FRAME_HEADER_LEN, Frame, FrameHeader, MAX_BYTE_ALIGNED_PAYLOAD_LEN, payload_byte_len,
};
use crate::message_type::{ChannelId, NetMessageType};
use crate::sequence::SequenceNumber;
use crate::{RELIABLE_WINDOW_SIZE, SEQUENCE_MODULUS};

const WINDOW_SLOTS: usize = RELIABLE_WINDOW_SIZE as usize;
const ACK_BITMAP_WORDS: usize = (SEQUENCE_MODULUS as usize) / 64;

/// Default initial delay before retransmitting an unacknowledged message (`100 ms`).
pub const DEFAULT_INITIAL_RESEND_DELAY: Duration = Duration::from_millis(100);

/// Default upper bound for exponential retransmit backoff (`2 s`).
pub const DEFAULT_MAX_RESEND_DELAY: Duration = Duration::from_secs(2);

/// Default exponential backoff multiplier applied after each retransmission (`2x`).
pub const DEFAULT_BACKOFF_MULTIPLIER: u32 = 2;

/// Default maximum retransmissions allowed per message before signalling timeout (`Some(10)`).
pub const DEFAULT_MAX_RETRANSMITS: Option<u32> = Some(10);

/// Default maximum backpressure queue capacity beyond free sliding-window slots (`1024`).
pub const DEFAULT_MAX_PENDING_QUEUE: usize = 1024;

/// Validated outbound payload for a `ReliableOrdered` channel.
///
/// Preserves `is_fragment` and exact `payload_bit_len` so upper-layer fragmentation (`M1.3`)
/// can transmit fragment chunks strictly over the ordered stream without losing bit-level sizing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReliablePayload {
    payload: Bytes,
    payload_bit_len: u16,
    is_fragment: bool,
}

impl ReliablePayload {
    /// Creates a byte-aligned non-fragment payload (`is_fragment = false`).
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::PayloadTooLarge`] if `payload.len() > MAX_BYTE_ALIGNED_PAYLOAD_LEN`.
    pub fn new(payload: Bytes) -> Result<Self, EncodeError> {
        Self::byte_aligned(payload, false)
    }

    /// Creates a byte-aligned fragment payload (`is_fragment = true`).
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::PayloadTooLarge`] if `payload.len() > MAX_BYTE_ALIGNED_PAYLOAD_LEN`.
    pub fn fragment(payload: Bytes) -> Result<Self, EncodeError> {
        Self::byte_aligned(payload, true)
    }

    /// Creates a payload with an explicit bit length and fragment flag.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::PayloadLengthMismatch`] if `payload.len() != payload_byte_len(payload_bit_len)`.
    pub fn with_bit_len(
        payload: Bytes,
        payload_bit_len: u16,
        is_fragment: bool,
    ) -> Result<Self, EncodeError> {
        let expected_bytes = payload_byte_len(payload_bit_len);
        if payload.len() != expected_bytes {
            return Err(EncodeError::PayloadLengthMismatch {
                payload_bit_len,
                expected_bytes,
                actual_bytes: payload.len(),
            });
        }
        Ok(Self {
            payload,
            payload_bit_len,
            is_fragment,
        })
    }

    /// Borrows the underlying zero-copy payload bytes.
    #[must_use]
    pub fn payload(&self) -> &Bytes {
        &self.payload
    }

    /// Consumes this wrapper and returns the underlying payload bytes.
    #[must_use]
    pub fn into_payload(self) -> Bytes {
        self.payload
    }

    /// Returns the exact payload length in bits to encode in the Lidgren frame header.
    #[must_use]
    pub const fn payload_bit_len(&self) -> u16 {
        self.payload_bit_len
    }

    /// Returns `true` if this payload carries a fragment chunk (`is_fragment == 1`).
    #[must_use]
    pub const fn is_fragment(&self) -> bool {
        self.is_fragment
    }

    /// Returns the encoded wire size of a frame carrying this payload (`5 + payload.len()`).
    #[must_use]
    pub fn wire_len(&self) -> usize {
        FRAME_HEADER_LEN + self.payload.len()
    }

    fn byte_aligned(payload: Bytes, is_fragment: bool) -> Result<Self, EncodeError> {
        let payload_bit_len = payload
            .len()
            .checked_mul(8)
            .and_then(|bits| u16::try_from(bits).ok())
            .ok_or(EncodeError::PayloadTooLarge {
                byte_len: payload.len(),
                max_bytes: MAX_BYTE_ALIGNED_PAYLOAD_LEN,
            })?;
        Ok(Self {
            payload,
            payload_bit_len,
            is_fragment,
        })
    }
}

/// Ordered message delivered by [`ReliableOrderedReceiver`].
///
/// Preserves `is_fragment` and exact `payload_bit_len` for downstream fragment reassembly (`M1.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveredMessage {
    /// Zero-based `ReliableOrdered` channel identifier (`0..=31`).
    pub channel: ChannelId,
    /// Validated modular sequence number (`0..1024`) of the delivered frame.
    pub sequence: SequenceNumber,
    /// Fragment flag bit from the frame header.
    pub is_fragment: bool,
    /// Exact payload bit length preserved from the wire header.
    pub payload_bit_len: u16,
    /// Zero-copy payload bytes (`payload.len() == payload_byte_len(payload_bit_len)`).
    pub payload: Bytes,
}

/// Validated configuration for [`ReliableOrderedSender`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReliableOrderedConfig {
    window_size: u16,
    initial_resend_delay: Duration,
    max_resend_delay: Duration,
    backoff_multiplier: u32,
    max_retransmits: Option<u32>,
    max_pending_queue: usize,
}

impl Default for ReliableOrderedConfig {
    fn default() -> Self {
        Self {
            window_size: RELIABLE_WINDOW_SIZE,
            initial_resend_delay: DEFAULT_INITIAL_RESEND_DELAY,
            max_resend_delay: DEFAULT_MAX_RESEND_DELAY,
            backoff_multiplier: DEFAULT_BACKOFF_MULTIPLIER,
            max_retransmits: DEFAULT_MAX_RETRANSMITS,
            max_pending_queue: DEFAULT_MAX_PENDING_QUEUE,
        }
    }
}

impl ReliableOrderedConfig {
    /// Constructs a validated [`ReliableOrderedConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `window_size` is outside `1..=64`, `initial_resend_delay` is
    /// zero, `max_resend_delay < initial_resend_delay`, or `backoff_multiplier == 0`.
    pub fn new(
        window_size: u16,
        initial_resend_delay: Duration,
        max_resend_delay: Duration,
        backoff_multiplier: u32,
        max_retransmits: Option<u32>,
        max_pending_queue: usize,
    ) -> Result<Self, ConfigError> {
        Self::default()
            .with_window_size(window_size)?
            .with_resend_delays(initial_resend_delay, max_resend_delay)?
            .with_backoff_multiplier(backoff_multiplier)
            .map(|cfg| {
                cfg.with_max_retransmits(max_retransmits)
                    .with_max_pending_queue(max_pending_queue)
            })
    }

    /// Returns a copy with an updated sliding window size (`1..=RELIABLE_WINDOW_SIZE`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidWindowSize`] if `window_size` is `0` or `> 64`.
    pub fn with_window_size(mut self, window_size: u16) -> Result<Self, ConfigError> {
        if !(1..=RELIABLE_WINDOW_SIZE).contains(&window_size) {
            return Err(ConfigError::InvalidWindowSize {
                window_size,
                min: 1,
                max: RELIABLE_WINDOW_SIZE,
            });
        }
        self.window_size = window_size;
        Ok(self)
    }

    /// Returns a copy with updated initial and maximum retransmission delays.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ZeroResendDelay`] if `initial` is zero, or
    /// [`ConfigError::InvalidMaxResendDelay`] if `max < initial`.
    pub fn with_resend_delays(
        mut self,
        initial: Duration,
        max: Duration,
    ) -> Result<Self, ConfigError> {
        if initial.is_zero() {
            return Err(ConfigError::ZeroResendDelay);
        }
        if max < initial {
            return Err(ConfigError::InvalidMaxResendDelay { initial, max });
        }
        self.initial_resend_delay = initial;
        self.max_resend_delay = max;
        Ok(self)
    }

    /// Returns a copy with an updated integer exponential backoff multiplier (`>= 1`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidBackoffMultiplier`] if `multiplier == 0`.
    pub fn with_backoff_multiplier(mut self, multiplier: u32) -> Result<Self, ConfigError> {
        if multiplier == 0 {
            return Err(ConfigError::InvalidBackoffMultiplier { multiplier });
        }
        self.backoff_multiplier = multiplier;
        Ok(self)
    }

    /// Returns a copy with an updated per-message retransmission limit (`None` = unlimited).
    #[must_use]
    pub const fn with_max_retransmits(mut self, max_retransmits: Option<u32>) -> Self {
        self.max_retransmits = max_retransmits;
        self
    }

    /// Returns a copy with an updated backpressure queue limit beyond open window slots.
    #[must_use]
    pub const fn with_max_pending_queue(mut self, max_pending_queue: usize) -> Self {
        self.max_pending_queue = max_pending_queue;
        self
    }

    /// Returns the configured sliding window size (`1..=64`).
    #[must_use]
    pub const fn window_size(&self) -> u16 {
        self.window_size
    }

    /// Returns the initial retransmission delay.
    #[must_use]
    pub const fn initial_resend_delay(&self) -> Duration {
        self.initial_resend_delay
    }

    /// Returns the maximum retransmission delay cap.
    #[must_use]
    pub const fn max_resend_delay(&self) -> Duration {
        self.max_resend_delay
    }

    /// Returns the exponential backoff multiplier.
    #[must_use]
    pub const fn backoff_multiplier(&self) -> u32 {
        self.backoff_multiplier
    }

    /// Returns the optional maximum retransmission count per message.
    #[must_use]
    pub const fn max_retransmits(&self) -> Option<u32> {
        self.max_retransmits
    }

    /// Returns the backpressure queue capacity beyond free sliding-window slots.
    #[must_use]
    pub const fn max_pending_queue(&self) -> usize {
        self.max_pending_queue
    }
}

/// Result of feeding a single [`AckEntry`] into [`ReliableOrderedSender::on_ack`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckStatus {
    /// Entry acknowledged an unconfirmed in-flight message in this channel.
    Acked,
    /// Entry matched a sequence number inside the active window that was already acknowledged.
    Duplicate,
    /// Entry targeted a different channel or fell outside `[window_start, next_sequence)`.
    Ignored,
}

/// Diagnostic counters for [`ReliableOrderedSender`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SenderStats {
    /// Number of initial transmissions placed on the wire.
    pub initial_sends: u64,
    /// Number of timeout-triggered retransmissions placed on the wire.
    pub retransmits: u64,
    /// Number of unique messages confirmed via ACK.
    pub acked: u64,
    /// Number of duplicate ACKs observed within the active window.
    pub duplicate_acks: u64,
    /// Number of ACKs ignored (other channel or outside active window).
    pub ignored_acks: u64,
}

/// Diagnostic counters for [`ReliableOrderedReceiver`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReceiverStats {
    /// Number of unique messages delivered in strict sequence order.
    pub delivered: u64,
    /// Number of out-of-order messages buffered in the receive window.
    pub buffered: u64,
    /// Number of duplicate frames suppressed (both already-delivered and already-buffered).
    pub duplicates: u64,
    /// Number of frames dropped because they fell ahead of the 64-slot receive window.
    pub dropped_out_of_window: u64,
}

#[derive(Debug, Clone)]
struct InFlightMessage {
    sequence: SequenceNumber,
    payload: ReliablePayload,
    next_resend_at: Duration,
    resend_delay: Duration,
    retransmits: u32,
}

#[derive(Debug, Clone)]
enum SenderSlot {
    Empty,
    InFlight(InFlightMessage),
    Acked,
}

/// Sans-I/O `ReliableOrdered` sender maintaining a 64-slot sliding window and retransmit timers.
///
/// ```
/// use std::time::Duration;
/// use bytes::Bytes;
/// use lidgren::{
///     ChannelId, ReliableOrderedConfig, ReliableOrderedReceiver, ReliableOrderedSender,
/// };
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut sender = ReliableOrderedSender::new(ChannelId::ZERO, ReliableOrderedConfig::default());
/// let mut receiver = ReliableOrderedReceiver::new(ChannelId::ZERO);
///
/// sender.enqueue(Bytes::from_static(b"ping"))?;
/// let frames = sender.poll_transmit(Duration::ZERO)?;
/// let delivered = receiver.receive_frame(frames[0].clone())?;
/// assert_eq!(delivered.len(), 1);
/// assert_eq!(delivered[0].payload, Bytes::from_static(b"ping"));
///
/// let acks = receiver.drain_pending_acks();
/// assert_eq!(sender.on_ack_batch(&acks), 1);
/// assert!(sender.is_idle());
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct ReliableOrderedSender {
    channel: ChannelId,
    config: ReliableOrderedConfig,
    window_start: SequenceNumber,
    next_seq: SequenceNumber,
    in_flight_count: usize,
    slots: [SenderSlot; WINDOW_SLOTS],
    pending: VecDeque<ReliablePayload>,
    stats: SenderStats,
}

impl ReliableOrderedSender {
    /// Creates a new `ReliableOrdered` sender on `channel` starting at sequence `0`.
    #[must_use]
    pub fn new(channel: ChannelId, config: ReliableOrderedConfig) -> Self {
        Self {
            channel,
            config,
            window_start: SequenceNumber::ZERO,
            next_seq: SequenceNumber::ZERO,
            in_flight_count: 0,
            slots: std::array::from_fn(|_| SenderSlot::Empty),
            pending: VecDeque::new(),
            stats: SenderStats::default(),
        }
    }

    /// Returns the zero-based channel identifier (`0..=31`).
    #[must_use]
    pub const fn channel(&self) -> ChannelId {
        self.channel
    }

    /// Returns the wire [`NetMessageType`] emitted by this sender (`67..=98`).
    #[must_use]
    pub const fn message_type(&self) -> NetMessageType {
        NetMessageType::UserReliableOrdered(self.channel)
    }

    /// Returns the active sender configuration.
    #[must_use]
    pub const fn config(&self) -> &ReliableOrderedConfig {
        &self.config
    }

    /// Returns the oldest unacknowledged sequence number at the left edge of the window.
    #[must_use]
    pub const fn window_start(&self) -> SequenceNumber {
        self.window_start
    }

    /// Returns the next sequence number to be assigned to a newly transmitted message.
    #[must_use]
    pub const fn next_sequence(&self) -> SequenceNumber {
        self.next_seq
    }

    /// Returns the count of currently unacknowledged in-flight messages.
    #[must_use]
    pub const fn in_flight_count(&self) -> usize {
        self.in_flight_count
    }

    /// Returns the distance from `window_start` to `next_sequence` (`0..=window_size`),
    /// including selectively acknowledged messages waiting behind `window_start`.
    #[must_use]
    pub fn window_span(&self) -> usize {
        usize::try_from(self.next_seq.relative_to(self.window_start)).unwrap_or(0)
    }

    /// Returns the number of queued messages waiting for transmission or window capacity.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Returns `true` when there are no in-flight messages and no queued outbound messages.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.window_span() == 0 && self.pending.is_empty()
    }

    /// Returns accumulated diagnostic counters.
    #[must_use]
    pub const fn stats(&self) -> SenderStats {
        self.stats
    }

    /// Enqueues a byte-aligned non-fragment payload (`is_fragment = false`).
    ///
    /// # Errors
    ///
    /// Returns [`ReliableError::InvalidPayload`] if `payload` exceeds `MAX_BYTE_ALIGNED_PAYLOAD_LEN`,
    /// or [`ReliableError::SendQueueFull`] if the backpressure limit is reached.
    pub fn enqueue(&mut self, payload: Bytes) -> Result<(), ReliableError> {
        let validated = ReliablePayload::new(payload)?;
        self.enqueue_payload(validated)
    }

    /// Enqueues a pre-validated [`ReliablePayload`] preserving `is_fragment` and `payload_bit_len`.
    ///
    /// # Errors
    ///
    /// Returns [`ReliableError::SendQueueFull`] if the backpressure queue has reached capacity.
    pub fn enqueue_payload(&mut self, payload: ReliablePayload) -> Result<(), ReliableError> {
        let free_window = usize::from(self.config.window_size).saturating_sub(self.window_span());
        let max_buffered = free_window.saturating_add(self.config.max_pending_queue);
        if self.pending.len() >= max_buffered {
            return Err(ReliableError::SendQueueFull {
                capacity: self.config.max_pending_queue,
            });
        }
        self.pending.push_back(payload);
        Ok(())
    }

    /// Processes a single incoming [`AckEntry`], sliding `window_start` across contiguous ACKs.
    pub fn on_ack(&mut self, ack: AckEntry) -> AckStatus {
        if ack.channel != self.message_type() {
            self.stats.ignored_acks += 1;
            return AckStatus::Ignored;
        }

        let span = self.next_seq.relative_to(self.window_start);
        let rel = ack.sequence.relative_to(self.window_start);
        if rel < 0 || rel >= span {
            self.stats.ignored_acks += 1;
            return AckStatus::Ignored;
        }

        let idx = ack.sequence.slot_index();
        let status = match self.slots.get_mut(idx) {
            Some(slot @ SenderSlot::InFlight(_)) => {
                *slot = SenderSlot::Acked;
                self.in_flight_count = self.in_flight_count.saturating_sub(1);
                self.stats.acked += 1;
                AckStatus::Acked
            }
            Some(SenderSlot::Acked) => {
                self.stats.duplicate_acks += 1;
                AckStatus::Duplicate
            }
            Some(SenderSlot::Empty) | None => {
                self.stats.ignored_acks += 1;
                AckStatus::Ignored
            }
        };

        if status == AckStatus::Acked {
            self.advance_window();
        }
        status
    }

    /// Applies a slice of ACK entries and returns how many unique in-flight messages were newly confirmed.
    pub fn on_ack_batch(&mut self, acks: &[AckEntry]) -> usize {
        let mut newly_acked = 0usize;
        for &ack in acks {
            if self.on_ack(ack) == AckStatus::Acked {
                newly_acked += 1;
            }
        }
        newly_acked
    }

    /// Decodes an incoming [`NetMessageType::Acknowledge`] frame and applies all its entries.
    ///
    /// # Errors
    ///
    /// Propagates any [`DecodeError`] returned by [`decode_ack_frame`].
    pub fn on_ack_frame(&mut self, frame: &Frame) -> Result<usize, DecodeError> {
        let entries = decode_ack_frame(frame)?;
        Ok(self.on_ack_batch(&entries))
    }

    /// Returns the earliest virtual timestamp at which [`poll_transmit`](Self::poll_transmit)
    /// should be called next.
    ///
    /// Returns `Some(Duration::ZERO)` when queued messages can enter the open window immediately,
    /// `Some(deadline)` for the earliest in-flight retransmission timeout, or `None` when idle.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Duration> {
        if !self.pending.is_empty() && self.window_span() < usize::from(self.config.window_size) {
            return Some(Duration::ZERO);
        }

        let mut earliest: Option<Duration> = None;
        for slot in &self.slots {
            if let SenderSlot::InFlight(msg) = slot {
                earliest = Some(match earliest {
                    Some(prev) => prev.min(msg.next_resend_at),
                    None => msg.next_resend_at,
                });
            }
        }
        earliest
    }

    /// Emits due retransmissions (with exponential backoff) and newly admitted window frames at `now`.
    ///
    /// Transactional on timeout failure: if any overdue in-flight message has exhausted
    /// `max_retransmits`, returns [`ReliableError::MaxRetransmitsExceeded`] without mutating slot state.
    ///
    /// # Errors
    ///
    /// Returns [`ReliableError::MaxRetransmitsExceeded`] if an overdue message has already
    /// reached `config.max_retransmits()`.
    pub fn poll_transmit(&mut self, now: Duration) -> Result<Vec<Frame>, ReliableError> {
        self.check_retransmit_limits(now)?;

        let mut out = Vec::new();
        self.collect_retransmits(now, &mut out);
        self.admit_pending(now, &mut out);
        Ok(out)
    }

    fn advance_window(&mut self) {
        while self.window_start != self.next_seq {
            let idx = self.window_start.slot_index();
            if let Some(slot @ SenderSlot::Acked) = self.slots.get_mut(idx) {
                *slot = SenderSlot::Empty;
                self.window_start = self.window_start.next();
            } else {
                break;
            }
        }
    }

    fn check_retransmit_limits(&self, now: Duration) -> Result<(), ReliableError> {
        let Some(max_retransmits) = self.config.max_retransmits else {
            return Ok(());
        };
        let span = self.window_span();
        for offset in 0..span {
            let seq = self.window_start.wrapping_add(offset as u16);
            if let Some(SenderSlot::InFlight(msg)) = self.slots.get(seq.slot_index())
                && now >= msg.next_resend_at
                && msg.retransmits >= max_retransmits
            {
                return Err(ReliableError::MaxRetransmitsExceeded {
                    sequence: msg.sequence,
                    retransmits: msg.retransmits,
                });
            }
        }
        Ok(())
    }

    fn collect_retransmits(&mut self, now: Duration, out: &mut Vec<Frame>) {
        let span = self.window_span();
        let msg_type = self.message_type();
        for offset in 0..span {
            let seq = self.window_start.wrapping_add(offset as u16);
            if let Some(SenderSlot::InFlight(msg)) = self.slots.get_mut(seq.slot_index())
                && now >= msg.next_resend_at
            {
                out.push(build_frame(msg_type, msg.sequence, &msg.payload));
                msg.retransmits = msg.retransmits.saturating_add(1);
                msg.resend_delay = msg
                    .resend_delay
                    .saturating_mul(self.config.backoff_multiplier)
                    .min(self.config.max_resend_delay);
                msg.next_resend_at = now.saturating_add(msg.resend_delay);
                self.stats.retransmits += 1;
            }
        }
    }

    fn admit_pending(&mut self, now: Duration, out: &mut Vec<Frame>) {
        let msg_type = self.message_type();
        let window_limit = usize::from(self.config.window_size);
        while self.window_span() < window_limit {
            let Some(payload) = self.pending.pop_front() else {
                break;
            };
            let seq = self.next_seq;
            out.push(build_frame(msg_type, seq, &payload));
            let next_resend_at = now.saturating_add(self.config.initial_resend_delay);
            if let Some(slot) = self.slots.get_mut(seq.slot_index()) {
                *slot = SenderSlot::InFlight(InFlightMessage {
                    sequence: seq,
                    payload,
                    next_resend_at,
                    resend_delay: self.config.initial_resend_delay,
                    retransmits: 0,
                });
            }
            self.next_seq = self.next_seq.next();
            self.in_flight_count += 1;
            self.stats.initial_sends += 1;
        }
    }
}

fn build_frame(
    message_type: NetMessageType,
    seq: SequenceNumber,
    payload: &ReliablePayload,
) -> Frame {
    Frame {
        header: FrameHeader {
            message_type,
            sequence_number: seq.get(),
            is_fragment: payload.is_fragment(),
            payload_bit_len: payload.payload_bit_len(),
        },
        payload: payload.payload().clone(),
    }
}

/// Deduplicated pending-ACK queue bounded to at most [`SEQUENCE_MODULUS`] (`1024`) unique entries.
#[derive(Debug, Clone)]
struct PendingAckSet {
    present: [u64; ACK_BITMAP_WORDS],
    order: Vec<SequenceNumber>,
}

impl Default for PendingAckSet {
    fn default() -> Self {
        Self {
            present: [0; ACK_BITMAP_WORDS],
            order: Vec::new(),
        }
    }
}

impl PendingAckSet {
    fn len(&self) -> usize {
        self.order.len()
    }

    fn insert(&mut self, seq: SequenceNumber) {
        let raw = usize::from(seq.get());
        let word_idx = raw / 64;
        let bit_mask = 1u64 << (raw % 64);
        if let Some(word) = self.present.get_mut(word_idx)
            && (*word & bit_mask) == 0
        {
            *word |= bit_mask;
            self.order.push(seq);
        }
    }

    fn drain_into(&mut self, channel: NetMessageType, dst: &mut Vec<AckEntry>) {
        if self.order.is_empty() {
            return;
        }
        self.present = [0; ACK_BITMAP_WORDS];
        dst.reserve(self.order.len());
        for seq in self.order.drain(..) {
            dst.push(AckEntry::new(channel, seq));
        }
    }
}

/// Sans-I/O `ReliableOrdered` receiver enforcing strict ordered delivery, deduplication, and ACK batching.
#[derive(Debug)]
pub struct ReliableOrderedReceiver {
    channel: ChannelId,
    window_start: SequenceNumber,
    withheld: [Option<DeliveredMessage>; WINDOW_SLOTS],
    withheld_count: usize,
    pending_acks: PendingAckSet,
    stats: ReceiverStats,
}

impl ReliableOrderedReceiver {
    /// Creates a new `ReliableOrdered` receiver on `channel` expecting sequence `0`.
    #[must_use]
    pub fn new(channel: ChannelId) -> Self {
        Self {
            channel,
            window_start: SequenceNumber::ZERO,
            withheld: std::array::from_fn(|_| None),
            withheld_count: 0,
            pending_acks: PendingAckSet::default(),
            stats: ReceiverStats::default(),
        }
    }

    /// Returns the zero-based channel identifier (`0..=31`).
    #[must_use]
    pub const fn channel(&self) -> ChannelId {
        self.channel
    }

    /// Returns the wire [`NetMessageType`] expected by this receiver (`67..=98`).
    #[must_use]
    pub const fn message_type(&self) -> NetMessageType {
        NetMessageType::UserReliableOrdered(self.channel)
    }

    /// Returns the next sequence number required to advance ordered delivery.
    #[must_use]
    pub const fn expected_sequence(&self) -> SequenceNumber {
        self.window_start
    }

    /// Returns the number of out-of-order messages currently buffered in the 64-slot window.
    #[must_use]
    pub const fn buffered_count(&self) -> usize {
        self.withheld_count
    }

    /// Returns the number of deduplicated ACK entries queued to be sent back to the sender.
    #[must_use]
    pub fn pending_ack_count(&self) -> usize {
        self.pending_acks.len()
    }

    /// Returns accumulated diagnostic counters.
    #[must_use]
    pub const fn stats(&self) -> ReceiverStats {
        self.stats
    }

    /// Processes an incoming `ReliableOrdered` frame and returns zero or more strictly ordered messages.
    ///
    /// Duplicates (`rel < 0` or already-buffered out-of-order frames) are suppressed from delivery
    /// while re-queueing an ACK so the sender can recover from lost ACK datagrams. Frames beyond
    /// the 64-slot receive window (`rel >= 64`) are dropped without acknowledging.
    ///
    /// # Errors
    ///
    /// Returns [`ReliableError::WrongChannel`] if `frame` does not target this channel,
    /// [`ReliableError::MalformedFrame`] if `frame.payload.len()` disagrees with `payload_bit_len`,
    /// or [`ReliableError::InvalidSequenceNumber`] if `sequence_number >= SEQUENCE_MODULUS`.
    pub fn receive_frame(&mut self, frame: Frame) -> Result<Vec<DeliveredMessage>, ReliableError> {
        let expected_type = self.message_type();
        if frame.header.message_type != expected_type {
            return Err(ReliableError::WrongChannel {
                expected: expected_type,
                actual: frame.header.message_type,
            });
        }

        let expected_bytes = frame.header.payload_byte_len();
        if frame.payload.len() != expected_bytes {
            return Err(ReliableError::MalformedFrame {
                payload_bit_len: frame.header.payload_bit_len,
                expected_bytes,
                actual_bytes: frame.payload.len(),
            });
        }

        let seq = SequenceNumber::new(frame.header.sequence_number).ok_or(
            ReliableError::InvalidSequenceNumber {
                sequence_number: frame.header.sequence_number,
                modulus: SEQUENCE_MODULUS,
            },
        )?;

        let rel = seq.relative_to(self.window_start);
        if rel < 0 {
            self.pending_acks.insert(seq);
            self.stats.duplicates += 1;
            return Ok(Vec::new());
        }

        if rel == 0 {
            self.pending_acks.insert(seq);
            let mut delivered = Vec::with_capacity(1);
            delivered.push(DeliveredMessage {
                channel: self.channel,
                sequence: seq,
                is_fragment: frame.header.is_fragment,
                payload_bit_len: frame.header.payload_bit_len,
                payload: frame.payload,
            });
            self.window_start = self.window_start.next();
            self.release_contiguous_buffered(&mut delivered);
            self.stats.delivered += delivered.len() as u64;
            return Ok(delivered);
        }

        if seq.is_in_window(self.window_start, RELIABLE_WINDOW_SIZE) {
            self.pending_acks.insert(seq);
            self.buffer_out_of_order(seq, frame);
            return Ok(Vec::new());
        }

        self.stats.dropped_out_of_window += 1;
        Ok(Vec::new())
    }

    /// Drains all queued ACK entries into a freshly allocated `Vec`.
    #[must_use]
    pub fn drain_pending_acks(&mut self) -> Vec<AckEntry> {
        let mut acks = Vec::with_capacity(self.pending_acks.len());
        self.drain_pending_acks_into(&mut acks);
        acks
    }

    /// Drains all queued ACK entries by appending them to `dst` (for cross-channel ACK batching).
    pub fn drain_pending_acks_into(&mut self, dst: &mut Vec<AckEntry>) {
        self.pending_acks.drain_into(self.message_type(), dst);
    }

    /// Drains queued ACK entries and packs them into [`NetMessageType::Acknowledge`] frames within MTU.
    ///
    /// Preserves the pending ACK queue untouched if `max_datagram_size` is too small (`< 8` bytes).
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::AckBatchTooLarge`] if pending ACKs exist and `max_datagram_size < 8`.
    pub fn drain_ack_frames(
        &mut self,
        max_datagram_size: usize,
    ) -> Result<Vec<Frame>, EncodeError> {
        let count = self.pending_acks.len();
        if count == 0 {
            return Ok(Vec::new());
        }
        if max_acks_per_frame(max_datagram_size) == 0 {
            return Err(EncodeError::AckBatchTooLarge { count, max_acks: 0 });
        }
        let acks = self.drain_pending_acks();
        pack_ack_frames(&acks, max_datagram_size)
    }

    fn buffer_out_of_order(&mut self, seq: SequenceNumber, frame: Frame) {
        if let Some(slot) = self.withheld.get_mut(seq.slot_index()) {
            if slot.is_some() {
                self.stats.duplicates += 1;
            } else {
                *slot = Some(DeliveredMessage {
                    channel: self.channel,
                    sequence: seq,
                    is_fragment: frame.header.is_fragment,
                    payload_bit_len: frame.header.payload_bit_len,
                    payload: frame.payload,
                });
                self.withheld_count += 1;
                self.stats.buffered += 1;
            }
        }
    }

    fn release_contiguous_buffered(&mut self, delivered: &mut Vec<DeliveredMessage>) {
        loop {
            let expected = self.window_start;
            let idx = expected.slot_index();
            let matches_expected = self
                .withheld
                .get(idx)
                .and_then(Option::as_ref)
                .is_some_and(|msg| msg.sequence == expected);
            if !matches_expected {
                break;
            }
            if let Some(slot) = self.withheld.get_mut(idx)
                && let Some(msg) = slot.take()
            {
                self.withheld_count = self.withheld_count.saturating_sub(1);
                self.window_start = self.window_start.next();
                delivered.push(msg);
            }
        }
    }
}
