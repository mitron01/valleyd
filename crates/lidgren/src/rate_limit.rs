//! Deterministic virtual-time rate limiters for transport-level DoS and anti-amplification defense.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::time::Duration;

use crate::error::ConfigError;

/// Default maximum number of distinct IP buckets tracked simultaneously to prevent IP-spoof OOM.
pub const DEFAULT_MAX_TRACKED_IPS: usize = 4096;

/// Validated token-bucket configuration operating strictly on virtual `Duration` timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitConfig {
    max_burst: u32,
    refill_interval: Duration,
    max_tracked_ips: usize,
}

impl RateLimitConfig {
    /// Creates a validated [`RateLimitConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ZeroLimit`] if `max_burst == 0` or `max_tracked_ips == 0`, or
    /// [`ConfigError::ZeroDuration`] if `refill_interval` is zero.
    pub fn new(
        max_burst: u32,
        refill_interval: Duration,
        max_tracked_ips: usize,
    ) -> Result<Self, ConfigError> {
        if max_burst == 0 {
            return Err(ConfigError::ZeroLimit { field: "max_burst" });
        }
        if refill_interval.is_zero() {
            return Err(ConfigError::ZeroDuration {
                field: "refill_interval",
            });
        }
        if max_tracked_ips == 0 {
            return Err(ConfigError::ZeroLimit {
                field: "max_tracked_ips",
            });
        }
        Ok(Self {
            max_burst,
            refill_interval,
            max_tracked_ips,
        })
    }

    /// Returns the maximum burst capacity in tokens.
    #[must_use]
    pub const fn max_burst(&self) -> u32 {
        self.max_burst
    }

    /// Returns the virtual-time interval required to recover one token.
    #[must_use]
    pub const fn refill_interval(&self) -> Duration {
        self.refill_interval
    }

    /// Returns the maximum number of per-IP entries retained before eviction.
    #[must_use]
    pub const fn max_tracked_ips(&self) -> usize {
        self.max_tracked_ips
    }
}

#[derive(Debug, Clone, Copy)]
struct TokenBucket {
    tokens: u32,
    last_refill: Duration,
    last_seen: Duration,
    touch_seq: u64,
}

impl TokenBucket {
    fn new(max_burst: u32, now: Duration, touch_seq: u64) -> Self {
        Self {
            tokens: max_burst,
            last_refill: now,
            last_seen: now,
            touch_seq,
        }
    }

    fn refill(&mut self, now: Duration, max_burst: u32, refill_interval: Duration) {
        if self.tokens >= max_burst {
            self.tokens = max_burst;
            self.last_refill = now;
            return;
        }
        if now <= self.last_refill {
            return;
        }
        let step_ns = refill_interval.as_nanos();
        if step_ns == 0 {
            self.tokens = max_burst;
            self.last_refill = now;
            return;
        }
        let elapsed_ns = now.saturating_sub(self.last_refill).as_nanos();
        let recovered = elapsed_ns / step_ns;
        if recovered == 0 {
            return;
        }

        let added = u32::try_from(recovered).unwrap_or(u32::MAX);
        self.tokens = self.tokens.saturating_add(added).min(max_burst);
        if self.tokens >= max_burst {
            self.last_refill = now;
        } else {
            let advance_ns = recovered.saturating_mul(step_ns);
            self.last_refill = add_nanos_saturating(self.last_refill, advance_ns);
        }
    }

    fn is_fully_recovered(&self, now: Duration, max_burst: u32, refill_interval: Duration) -> bool {
        let mut copy = *self;
        copy.refill(now, max_burst, refill_interval);
        copy.tokens >= max_burst
    }
}

/// Deterministic global token bucket used to cap aggregate outbound traffic (e.g. `DiscoveryResponse`).
#[derive(Debug, Clone)]
pub struct GlobalRateLimiter {
    max_burst: u32,
    refill_interval: Duration,
    bucket: Option<TokenBucket>,
}

impl GlobalRateLimiter {
    /// Creates a validated [`GlobalRateLimiter`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ZeroLimit`] if `max_burst == 0`, or [`ConfigError::ZeroDuration`]
    /// if `refill_interval` is zero.
    pub fn new(max_burst: u32, refill_interval: Duration) -> Result<Self, ConfigError> {
        let cfg = RateLimitConfig::new(max_burst, refill_interval, 1)?;
        Ok(Self::from_config(cfg))
    }

    /// Creates a [`GlobalRateLimiter`] from a pre-validated [`RateLimitConfig`].
    #[must_use]
    pub const fn from_config(config: RateLimitConfig) -> Self {
        Self {
            max_burst: config.max_burst,
            refill_interval: config.refill_interval,
            bucket: None,
        }
    }

    /// Consumes one token if available at virtual time `now`, returning `true` when permitted.
    pub fn check_and_consume(&mut self, now: Duration) -> bool {
        let bucket = self
            .bucket
            .get_or_insert_with(|| TokenBucket::new(self.max_burst, now, 0));
        bucket.refill(now, self.max_burst, self.refill_interval);
        bucket.last_seen = now;
        if bucket.tokens == 0 {
            return false;
        }
        bucket.tokens -= 1;
        true
    }

    /// Returns the number of tokens available at virtual time `now` without consuming any.
    #[must_use]
    pub fn available_tokens(&self, now: Duration) -> u32 {
        match self.bucket {
            None => self.max_burst,
            Some(mut copy) => {
                copy.refill(now, self.max_burst, self.refill_interval);
                copy.tokens
            }
        }
    }
}

/// Deterministic per-IP token-bucket rate limiter with a hard cap on tracked IP addresses.
#[derive(Debug, Clone)]
pub struct IpRateLimiter {
    config: RateLimitConfig,
    buckets: HashMap<IpAddr, TokenBucket>,
    lru: BTreeMap<(Duration, u64), IpAddr>,
    next_touch_seq: u64,
}

impl IpRateLimiter {
    /// Creates a new [`IpRateLimiter`] enforcing `config`.
    #[must_use]
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            config,
            buckets: HashMap::new(),
            lru: BTreeMap::new(),
            next_touch_seq: 0,
        }
    }

    /// Returns the active [`RateLimitConfig`].
    #[must_use]
    pub const fn config(&self) -> RateLimitConfig {
        self.config
    }

    /// Returns the number of IP addresses currently stored in the rate-limit table.
    #[must_use]
    pub fn tracked_ip_count(&self) -> usize {
        self.buckets.len()
    }

    /// Checks and consumes one token for `ip` at virtual time `now`.
    ///
    /// Evicts oldest entries in `O(log N)` when `max_tracked_ips` is reached to guard against
    /// IP-spoofing memory exhaustion and algorithmic complexity DoS.
    pub fn check_and_consume(&mut self, ip: IpAddr, now: Duration) -> bool {
        let touch = self.next_touch_seq;
        self.next_touch_seq = self.next_touch_seq.wrapping_add(1);

        if let Some(bucket) = self.buckets.get_mut(&ip) {
            let old_key = (bucket.last_seen, bucket.touch_seq);
            self.lru.remove(&old_key);
            bucket.refill(now, self.config.max_burst, self.config.refill_interval);
            bucket.last_seen = now;
            bucket.touch_seq = touch;
            self.lru.insert((now, touch), ip);
            if bucket.tokens == 0 {
                return false;
            }
            bucket.tokens -= 1;
            return true;
        }

        if self.buckets.len() >= self.config.max_tracked_ips {
            self.evict_oldest();
        }

        let mut bucket = TokenBucket::new(self.config.max_burst, now, touch);
        bucket.tokens = bucket.tokens.saturating_sub(1);
        self.buckets.insert(ip, bucket);
        self.lru.insert((now, touch), ip);
        true
    }

    /// Removes all IP buckets that have fully recovered to `max_burst` at virtual time `now`.
    pub fn prune_recovered(&mut self, now: Duration) {
        let max_burst = self.config.max_burst;
        let refill_interval = self.config.refill_interval;
        let lru = &mut self.lru;
        self.buckets.retain(|_, bucket| {
            let keep = !bucket.is_fully_recovered(now, max_burst, refill_interval);
            if !keep {
                lru.remove(&(bucket.last_seen, bucket.touch_seq));
            }
            keep
        });
    }

    fn evict_oldest(&mut self) {
        while let Some((_, oldest_ip)) = self.lru.pop_first() {
            if self.buckets.remove(&oldest_ip).is_some() {
                break;
            }
        }
    }
}

fn add_nanos_saturating(base: Duration, nanos: u128) -> Duration {
    const NANOS_PER_SEC: u128 = 1_000_000_000;
    let secs = u64::try_from(nanos / NANOS_PER_SEC).unwrap_or(u64::MAX);
    let subsec_nanos = (nanos % NANOS_PER_SEC) as u32;
    base.saturating_add(Duration::new(secs, subsec_nanos))
}
