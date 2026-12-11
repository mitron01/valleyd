//! Deterministic bidirectional Area-of-Interest (AOI) location router (`FR-04.4`).
//!
//! Maintains a strict bijection between active [`SessionId`]s and their current [`LocationId`],
//! enabling linear `O(k)` per-location packet fan-out (`LocationDelta (6)`, `LocationMessage (7)`,
//! `WarpFarmer (5)`) instead of vanilla's quadratic `O(N²)` global broadcast.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::types::{LocationId, SessionId};

/// Lightweight deterministic telemetry counters for AOI packet routing (`FR-04.4`, `FR-09.1`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AoiRoutingMetrics {
    /// Total accepted `LocationDelta (6)` packets routed through the AOI index.
    pub location_deltas_routed: u64,
    /// Total accepted `LocationMessage (7)` packets routed through the AOI index.
    pub location_messages_routed: u64,
    /// Subset of `LocationMessage (7)` packets received in lossless `Raw(Bytes)` fallback form.
    pub raw_location_messages_routed: u64,
    /// Total accepted `WarpFarmer (5)` transitions processed.
    pub warps_processed: u64,
    /// Cumulative number of per-session recipient deliveries produced by AOI routing.
    pub recipient_deliveries: u64,
    /// Number of inbound `LocationDelta`/`LocationMessage` packets rejected due to cross-location
    /// targeting, invalid names, or virtual-host isolation violations.
    pub cross_location_mismatches_rejected: u64,
    /// Number of inbound `WarpFarmer` requests rejected due to invalid, unknown, or reserved
    /// virtual-host target locations.
    pub unauthorized_warps_rejected: u64,
}

/// Bidirectional deterministic index mapping `LocationId ↔ BTreeSet<SessionId>`.
///
/// Invariants preserved across every mutation:
/// - Every tracked [`SessionId`] exists in `location_by_session` and in exactly one non-empty
///   bucket of `sessions_by_location`.
/// - Empty location buckets are immediately pruned on move or removal.
/// - Recipient lists are returned in deterministic ascending [`SessionId`] order in `O(log L + k)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AoiRouter {
    sessions_by_location: BTreeMap<LocationId, BTreeSet<SessionId>>,
    location_by_session: BTreeMap<SessionId, LocationId>,
}

impl AoiRouter {
    /// Creates an empty [`AoiRouter`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sessions_by_location: BTreeMap::new(),
            location_by_session: BTreeMap::new(),
        }
    }

    /// Inserts `session_id` into `location` (or atomically moves it from its previous location),
    /// returning the previous [`LocationId`] if the session was already tracked.
    pub fn insert_session(
        &mut self,
        session_id: SessionId,
        location: LocationId,
    ) -> Option<LocationId> {
        let previous = self
            .location_by_session
            .insert(session_id, location.clone());
        if let Some(ref prev_loc) = previous {
            if prev_loc == &location {
                return previous;
            }
            self.remove_from_bucket(prev_loc, session_id);
        }
        self.sessions_by_location
            .entry(location)
            .or_default()
            .insert(session_id);
        previous
    }

    /// Removes `session_id` from the index, pruning any newly emptied location bucket and
    /// returning the session's previous [`LocationId`].
    pub fn remove_session(&mut self, session_id: SessionId) -> Option<LocationId> {
        let prev_loc = self.location_by_session.remove(&session_id)?;
        self.remove_from_bucket(&prev_loc, session_id);
        Some(prev_loc)
    }

    /// Returns the authoritative [`LocationId`] of `session_id`, if tracked.
    #[must_use]
    pub fn session_location(&self, session_id: SessionId) -> Option<&LocationId> {
        self.location_by_session.get(&session_id)
    }

    /// Returns the exact number of tracked sessions currently occupying `location`.
    #[must_use]
    pub fn location_population(&self, location: &LocationId) -> usize {
        self.sessions_by_location
            .get(location)
            .map_or(0, BTreeSet::len)
    }

    /// Returns the total number of sessions tracked across all locations.
    #[must_use]
    pub fn tracked_session_count(&self) -> usize {
        self.location_by_session.len()
    }

    /// Returns the number of locations currently occupied by at least one session.
    #[must_use]
    pub fn occupied_location_count(&self) -> usize {
        self.sessions_by_location.len()
    }

    /// Collects all [`SessionId`]s currently inside `location`, optionally excluding `exclude`,
    /// in deterministic ascending order in `O(log L + k)` time.
    #[must_use]
    pub fn recipients_in_location(
        &self,
        location: &LocationId,
        exclude: Option<SessionId>,
    ) -> Vec<SessionId> {
        let Some(bucket) = self.sessions_by_location.get(location) else {
            return Vec::new();
        };
        let cap = match exclude {
            Some(excluded) if bucket.contains(&excluded) => bucket.len().saturating_sub(1),
            _ => bucket.len(),
        };
        let mut out = Vec::with_capacity(cap);
        for &sid in bucket {
            if Some(sid) != exclude {
                out.push(sid);
            }
        }
        out
    }

    /// Collects deduplicated sorted AOI peer recipients across `from_location` and `to_location`
    /// excluding `exclude`, strictly in `O(log L + k_from + k_to)` time.
    #[must_use]
    pub fn recipients_for_warp(
        &self,
        from_location: &LocationId,
        to_location: &LocationId,
        exclude: SessionId,
    ) -> Vec<SessionId> {
        if from_location == to_location {
            return self.recipients_in_location(to_location, Some(exclude));
        }

        let mut merged = BTreeSet::new();
        if let Some(from_bucket) = self.sessions_by_location.get(from_location) {
            for &sid in from_bucket {
                if sid != exclude {
                    merged.insert(sid);
                }
            }
        }
        if let Some(to_bucket) = self.sessions_by_location.get(to_location) {
            for &sid in to_bucket {
                if sid != exclude {
                    merged.insert(sid);
                }
            }
        }
        merged.into_iter().collect()
    }

    /// Iterates over occupied `(LocationId, population)` pairs in deterministic order.
    pub fn location_populations(&self) -> impl Iterator<Item = (&LocationId, usize)> {
        self.sessions_by_location
            .iter()
            .map(|(loc, set)| (loc, set.len()))
    }

    fn remove_from_bucket(&mut self, location: &LocationId, session_id: SessionId) {
        let should_prune = if let Some(bucket) = self.sessions_by_location.get_mut(location) {
            bucket.remove(&session_id);
            bucket.is_empty()
        } else {
            false
        };
        if should_prune {
            self.sessions_by_location.remove(location);
        }
    }
}
