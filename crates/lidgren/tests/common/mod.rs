//! Deterministic in-memory lossy UDP network simulator on virtual time for Lidgren tests.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::time::Duration;

use bytes::Bytes;

/// Direction of a simulated UDP datagram between two endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Direction {
    /// From sender / client endpoint A to receiver / server endpoint B.
    AtoB,
    /// From receiver / server endpoint B back to sender / client endpoint A.
    BtoA,
}

/// Network impairment profile for one direction of a simulated UDP link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkProfile {
    /// Probability `[0..=100]` of dropping a datagram.
    pub drop_rate_pct: u8,
    /// Probability `[0..=100]` of scheduling an extra duplicate copy of a surviving datagram.
    pub duplicate_rate_pct: u8,
    /// Probability `[0..=100]` of injecting an extra reordering delay spike.
    pub reorder_rate_pct: u8,
    /// Minimum one-way propagation latency.
    pub min_latency: Duration,
    /// Maximum uniform random jitter added on top of `min_latency`.
    pub max_jitter: Duration,
    /// Extra delay applied when a datagram is selected for reordering or duplication.
    pub reorder_extra_delay: Duration,
}

impl LinkProfile {
    /// Reliable zero-drop link with fixed latency.
    pub const fn lossless(latency: Duration) -> Self {
        Self {
            drop_rate_pct: 0,
            duplicate_rate_pct: 0,
            reorder_rate_pct: 0,
            min_latency: latency,
            max_jitter: Duration::ZERO,
            reorder_extra_delay: Duration::ZERO,
        }
    }

    /// Standard harsh profile: 20% packet loss, duplicates, jitter, and explicit reordering.
    pub const fn harsh_20pct_loss() -> Self {
        Self {
            drop_rate_pct: 20,
            duplicate_rate_pct: 15,
            reorder_rate_pct: 25,
            min_latency: Duration::from_millis(10),
            max_jitter: Duration::from_millis(30),
            reorder_extra_delay: Duration::from_millis(45),
        }
    }
}

/// Telemetry collected by [`LossyNetwork`] to assert impairments actually occurred.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NetworkStats {
    /// Total datagrams submitted to the network.
    pub submitted: u64,
    /// Datagrams dropped according to `drop_rate_pct`.
    pub dropped: u64,
    /// Extra duplicate datagrams injected.
    pub duplicated: u64,
    /// Datagrams delivered out of their original submission order (per direction).
    pub reordered: u64,
    /// Total datagrams delivered (including duplicates).
    pub delivered: u64,
}

/// Deterministic `SplitMix64` PRNG (zero external dependencies, platform-independent).
#[derive(Debug, Clone)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn chance_pct(&mut self, pct: u8) -> bool {
        if pct == 0 {
            return false;
        }
        if pct >= 100 {
            return true;
        }
        (self.next_u64() % 100) < u64::from(pct)
    }

    fn uniform_duration(&mut self, max_inclusive: Duration) -> Duration {
        let max_nanos = max_inclusive.as_nanos();
        if max_nanos == 0 {
            return Duration::ZERO;
        }
        let bound = u64::try_from(max_nanos).unwrap_or(u64::MAX);
        let sample = if bound == u64::MAX {
            self.next_u64()
        } else {
            self.next_u64() % (bound + 1)
        };
        Duration::from_nanos(sample)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ScheduledDatagram {
    deliver_at: Duration,
    tie_breaker: u64,
    direction: Direction,
    send_order: u64,
    is_duplicate: bool,
    payload: Bytes,
}

impl Ord for ScheduledDatagram {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.deliver_at
            .cmp(&other.deliver_at)
            .then_with(|| self.tie_breaker.cmp(&other.tie_breaker))
    }
}

impl PartialOrd for ScheduledDatagram {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Delivered datagram popped from [`LossyNetwork`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveredDatagram {
    /// Virtual arrival timestamp.
    pub delivered_at: Duration,
    /// Link direction.
    pub direction: Direction,
    /// Raw UDP datagram bytes.
    pub payload: Bytes,
}

/// Deterministic virtual-time UDP network simulator supporting asymmetric impairments.
#[derive(Debug)]
pub struct LossyNetwork {
    rng: SplitMix64,
    a_to_b: LinkProfile,
    b_to_a: LinkProfile,
    queue: BinaryHeap<Reverse<ScheduledDatagram>>,
    next_tie_breaker: u64,
    send_seq_a_to_b: u64,
    send_seq_b_to_a: u64,
    max_delivered_order_a_to_b: u64,
    max_delivered_order_b_to_a: u64,
    stats: NetworkStats,
}

impl LossyNetwork {
    /// Creates a new simulator with independent directional link profiles and deterministic seed.
    pub fn new(seed: u64, a_to_b: LinkProfile, b_to_a: LinkProfile) -> Self {
        Self {
            rng: SplitMix64::new(seed),
            a_to_b,
            b_to_a,
            queue: BinaryHeap::new(),
            next_tie_breaker: 0,
            send_seq_a_to_b: 0,
            send_seq_b_to_a: 0,
            max_delivered_order_a_to_b: 0,
            max_delivered_order_b_to_a: 0,
            stats: NetworkStats::default(),
        }
    }

    /// Creates a symmetric network with the same profile in both directions.
    pub fn symmetric(seed: u64, profile: LinkProfile) -> Self {
        Self::new(seed, profile, profile)
    }

    /// Returns accumulated network impairment statistics.
    pub const fn stats(&self) -> NetworkStats {
        self.stats
    }

    /// Returns the earliest virtual timestamp of an in-flight datagram, if any.
    pub fn next_delivery_time(&self) -> Option<Duration> {
        self.queue.peek().map(|Reverse(item)| item.deliver_at)
    }

    /// Submits a raw UDP datagram at virtual time `now`.
    pub fn send(&mut self, direction: Direction, now: Duration, payload: Bytes) {
        self.stats.submitted += 1;
        let profile = match direction {
            Direction::AtoB => self.a_to_b,
            Direction::BtoA => self.b_to_a,
        };

        let send_order = match direction {
            Direction::AtoB => {
                self.send_seq_a_to_b += 1;
                self.send_seq_a_to_b
            }
            Direction::BtoA => {
                self.send_seq_b_to_a += 1;
                self.send_seq_b_to_a
            }
        };

        if self.rng.chance_pct(profile.drop_rate_pct) {
            self.stats.dropped += 1;
            return;
        }

        let mut delay = profile
            .min_latency
            .saturating_add(self.rng.uniform_duration(profile.max_jitter));
        if self.rng.chance_pct(profile.reorder_rate_pct) {
            delay = delay.saturating_add(profile.reorder_extra_delay);
        }

        self.schedule(
            now.saturating_add(delay),
            direction,
            send_order,
            false,
            payload.clone(),
        );

        if self.rng.chance_pct(profile.duplicate_rate_pct) {
            self.stats.duplicated += 1;
            let dup_extra = self
                .rng
                .uniform_duration(
                    profile
                        .max_jitter
                        .saturating_add(profile.reorder_extra_delay),
                )
                .saturating_add(Duration::from_millis(1));
            self.schedule(
                now.saturating_add(delay).saturating_add(dup_extra),
                direction,
                send_order,
                true,
                payload,
            );
        }
    }

    /// Pops all datagrams scheduled for arrival at or before `now` in deterministic order.
    pub fn deliver_due(&mut self, now: Duration) -> Vec<DeliveredDatagram> {
        let mut ready = Vec::new();
        while let Some(Reverse(top)) = self.queue.peek() {
            if top.deliver_at > now {
                break;
            }
            if let Some(Reverse(item)) = self.queue.pop() {
                self.record_delivery(&item);
                ready.push(DeliveredDatagram {
                    delivered_at: item.deliver_at,
                    direction: item.direction,
                    payload: item.payload,
                });
            }
        }
        ready
    }

    fn schedule(
        &mut self,
        deliver_at: Duration,
        direction: Direction,
        send_order: u64,
        is_duplicate: bool,
        payload: Bytes,
    ) {
        let tie_breaker = self.next_tie_breaker;
        self.next_tie_breaker += 1;
        self.queue.push(Reverse(ScheduledDatagram {
            deliver_at,
            tie_breaker,
            direction,
            send_order,
            is_duplicate,
            payload,
        }));
    }

    fn record_delivery(&mut self, item: &ScheduledDatagram) {
        self.stats.delivered += 1;
        if item.is_duplicate {
            return;
        }
        let max_seen = match item.direction {
            Direction::AtoB => &mut self.max_delivered_order_a_to_b,
            Direction::BtoA => &mut self.max_delivered_order_b_to_a,
        };
        if item.send_order < *max_seen {
            self.stats.reordered += 1;
        } else {
            *max_seen = item.send_order;
        }
    }
}
