//! Incoming delta interception, sanity validation, anti-tamper policies, plugin hook interface,
//! and corrective rollback delta generation (`FR-04.6`).
//!
//! Validates client-submitted `FarmerDelta (0)`, `LocationDelta (6)`, `TeamDelta (13)`,
//! `WorldDelta (12)`, and `WarpFarmer (5)` packets **before** any authoritative world state is
//! mutated or broadcast to AOI peers. Every rejected delta leaves server state untouched and
//! produces a targeted corrective rollback packet sent exclusively back to the offending sender.

use std::collections::BTreeMap;

use sdv_protocol::chat::ChatMessage;
use sdv_protocol::netcode::{NetFieldKind, NetFieldValue, NetFieldsDelta};
use sdv_protocol::packets::{FacingDirection, LocationMessage};
use sdv_protocol::schema::{NetFieldEntry, NetFieldsTypeSchema, ProtocolSchema};
use sdv_protocol::smapi::SmapiModMessage;
use serde::{Deserialize, Serialize};

use crate::clock::{NET_WORLD_STATE_TYPE, WorldClock, WorldDate};
use crate::day_sync::DayTransitionTrigger;
use crate::error::WorldError;
use crate::host::TeamWalletConfig;
use crate::location::{GAME_LOCATION_TYPE, LocationState};
use crate::player::{MAX_PLAYER_NAME_BYTES, PlayerRecord};
use crate::types::{FarmerId, LocationId, SessionId};

/// Canonical CLR type name of `Farmer` inside `ProtocolSchema`.
pub const FARMER_TYPE: &str = "StardewValley.Farmer";

/// Canonical CLR type name of `NetPosition` inside `ProtocolSchema`.
pub const NET_POSITION_TYPE: &str = "StardewValley.Network.NetPosition";

/// Canonical CLR type name of `FarmerTeam` inside `ProtocolSchema`.
pub const FARMER_TEAM_TYPE: &str = "StardewValley.FarmerTeam";

/// Size of a single Stardew Valley tile in pixel coordinates (`64 × 64` px).
pub const TILE_SIZE_PIXELS: f32 = 64.0;

/// Default maximum permitted player movement speed in pixels per second (`10` tiles/s).
pub const DEFAULT_MAX_SPEED_PX_PER_SEC: u32 = 640;

/// Default initial movement token-bucket burst tolerance in pixels (`3` tiles).
pub const DEFAULT_POSITION_BURST_TOLERANCE_PX: u32 = 192;

/// Default maximum distance allowed in a single `FarmerDelta` update (`10` tiles).
pub const DEFAULT_MAX_SINGLE_STEP_PX: u32 = 640;

/// Default minimum valid pixel coordinate (`-1` tile).
pub const DEFAULT_MIN_COORD_PX: i32 = -64;

/// Default maximum valid pixel coordinate (`512` tiles).
pub const DEFAULT_MAX_COORD_PX: i32 = 32_768;

/// Default sanity ceiling for farmer health.
pub const DEFAULT_MAX_FARMER_HEALTH: i32 = 9_999;

/// Default initial authoritative farmer health.
pub const DEFAULT_FARMER_HEALTH: i32 = 100;

/// Default initial authoritative farmer `maxHealth`.
pub const DEFAULT_FARMER_MAX_HEALTH: i32 = 100;

/// Default initial authoritative farmer `maxStamina`.
pub const DEFAULT_FARMER_MAX_STAMINA: i32 = 270;

/// Default initial authoritative farmer `maxItems` (vanilla starting backpack capacity).
pub const DEFAULT_FARMER_MAX_ITEMS: i32 = 12;

/// Upper safety bound for configurable speed limit (`px/s`).
pub const MAX_CONFIGURABLE_SPEED_PX_PER_SEC: u32 = 65_536;

/// Upper safety bound for configurable single-step distance (`px`).
pub const MAX_CONFIGURABLE_STEP_PX: u32 = 65_536;

/// Symmetric absolute safety bound for configurable map coordinates (`px`).
pub const MAX_CONFIGURABLE_COORD_PX: i32 = 1_048_576;

/// Default minimum virtual-time interval (ms) between accepted client-originated `WarpFarmer (5)`
/// requests (anti-warp-spam guardrail).
pub const DEFAULT_MIN_CLIENT_WARP_INTERVAL_MS: u64 = 250;

/// Upper safety bound for [`DeltaValidationConfig::min_client_warp_interval_ms`] (`60` seconds).
pub const MAX_CONFIGURABLE_CLIENT_WARP_INTERVAL_MS: u64 = 60_000;

const DEFAULT_MONEY_FIELD_NAMES: &[&str] = &[
    "money",
    "totalMoneyEarned",
    "individualMoney",
    "sharedMoney",
    "useSeparateWallets",
    "wallet",
    "bankBalance",
];

const DEFAULT_PROTECTED_FARMER_FIELDS: &[&str] = &[
    "maxStamina",
    "maxHealth",
    "maxItems",
    "farmingLevel",
    "miningLevel",
    "combatLevel",
    "foragingLevel",
    "fishingLevel",
    "luckLevel",
];

const DEFAULT_PROTECTED_LOCATION_FIELDS: &[&str] = &["name", "isOutdoors", "isStructure"];

/// Configuration governing incoming delta sanity validation and anti-tamper guards (`FR-04.6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaValidationConfig {
    /// Maximum sustained movement speed in pixels per second (`1..=65_536`, default `640`).
    pub max_speed_px_per_sec: u32,
    /// Initial / post-warp token-bucket burst allowance in pixels (`0..=max_single_step_px`,
    /// default `192`).
    pub position_burst_tolerance_px: u32,
    /// Maximum movement distance allowed in one `FarmerDelta` and upper token-bucket capacity
    /// (`1..=65_536`, default `640`).
    pub max_single_step_px: u32,
    /// Minimum permitted pixel coordinate on X and Y axes (default `-64`).
    pub min_coord_px: i32,
    /// Maximum permitted pixel coordinate on X and Y axes (default `32_768`).
    pub max_coord_px: i32,
    /// Upper sanity bound on client-reported farmer `health` (`>= 1`, default `9_999`).
    pub max_farmer_health: i32,
    /// Authoritative initial farmer `health` assigned on join (`1..=max_farmer_health`, default
    /// `100`).
    pub default_farmer_health: i32,
    /// Authoritative initial farmer `maxHealth` assigned on join (`1..=max_farmer_health`, default
    /// `100`).
    pub default_farmer_max_health: i32,
    /// Authoritative initial farmer `maxStamina` assigned on join (`>= 1`, default `270`).
    pub default_farmer_max_stamina: i32,
    /// Authoritative initial farmer `maxItems` assigned on join (`>= 1`, default `12`).
    pub default_farmer_max_items: i32,
    /// Whether clients may rename themselves via `FarmerDelta` `name` field (default `false`).
    pub allow_client_name_change: bool,
    /// When `true`, rejects client-initiated upward changes to `Farmer.health` (default `false`).
    pub disallow_client_health_increase: bool,
    /// When `true`, blocks guests from mutating private interior instances owned by another farmer
    /// (`LocationKind::InteriorInstance { owner: Some(other), .. }`, default `true`).
    pub enforce_instance_ownership: bool,
    /// When `false` (default), blocks client-originated same-location `WarpFarmer (5)` teleports
    /// to prevent speed-limit bypass inside the active map (server-authoritative
    /// `World::warp_player` is always allowed).
    #[serde(default)]
    pub allow_client_same_location_warp: bool,
    /// Minimum virtual-time interval in milliseconds between accepted client-originated
    /// `WarpFarmer (5)` packets (`0..=60_000`, default `250`).
    #[serde(default = "default_min_client_warp_interval_ms")]
    pub min_client_warp_interval_ms: u64,
    /// Case-insensitive field names unconditionally rejected as direct money tampering.
    pub money_field_names: Vec<String>,
    /// Case-insensitive `Farmer` field names clients may not mutate away from authoritative values.
    pub protected_farmer_fields: Vec<String>,
    /// Case-insensitive `GameLocation` field names clients may not mutate away from authoritative
    /// values.
    pub protected_location_fields: Vec<String>,
}

impl Default for DeltaValidationConfig {
    fn default() -> Self {
        Self {
            max_speed_px_per_sec: DEFAULT_MAX_SPEED_PX_PER_SEC,
            position_burst_tolerance_px: DEFAULT_POSITION_BURST_TOLERANCE_PX,
            max_single_step_px: DEFAULT_MAX_SINGLE_STEP_PX,
            min_coord_px: DEFAULT_MIN_COORD_PX,
            max_coord_px: DEFAULT_MAX_COORD_PX,
            max_farmer_health: DEFAULT_MAX_FARMER_HEALTH,
            default_farmer_health: DEFAULT_FARMER_HEALTH,
            default_farmer_max_health: DEFAULT_FARMER_MAX_HEALTH,
            default_farmer_max_stamina: DEFAULT_FARMER_MAX_STAMINA,
            default_farmer_max_items: DEFAULT_FARMER_MAX_ITEMS,
            allow_client_name_change: false,
            disallow_client_health_increase: false,
            enforce_instance_ownership: true,
            allow_client_same_location_warp: false,
            min_client_warp_interval_ms: DEFAULT_MIN_CLIENT_WARP_INTERVAL_MS,
            money_field_names: DEFAULT_MONEY_FIELD_NAMES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            protected_farmer_fields: DEFAULT_PROTECTED_FARMER_FIELDS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            protected_location_fields: DEFAULT_PROTECTED_LOCATION_FIELDS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }
}

impl DeltaValidationConfig {
    /// Sets [`Self::max_speed_px_per_sec`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `0` or exceeding
    /// [`MAX_CONFIGURABLE_SPEED_PX_PER_SEC`].
    pub fn with_max_speed_px_per_sec(mut self, speed: u32) -> Result<Self, WorldError> {
        if speed == 0 || speed > MAX_CONFIGURABLE_SPEED_PX_PER_SEC {
            return Err(WorldError::InvalidConfig {
                field: "validation.max_speed_px_per_sec",
                reason: format!(
                    "must be within 1..={MAX_CONFIGURABLE_SPEED_PX_PER_SEC} (got {speed})"
                ),
            });
        }
        self.max_speed_px_per_sec = speed;
        Ok(self)
    }

    /// Sets [`Self::position_burst_tolerance_px`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if exceeding [`Self::max_single_step_px`].
    pub fn with_position_burst_tolerance_px(mut self, burst: u32) -> Result<Self, WorldError> {
        if burst > self.max_single_step_px {
            return Err(WorldError::InvalidConfig {
                field: "validation.position_burst_tolerance_px",
                reason: format!(
                    "burst tolerance {burst} exceeds max_single_step_px {}",
                    self.max_single_step_px
                ),
            });
        }
        self.position_burst_tolerance_px = burst;
        Ok(self)
    }

    /// Sets [`Self::max_single_step_px`], clamping validation against `burst` in [`Self::validate`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `0` or exceeding [`MAX_CONFIGURABLE_STEP_PX`].
    pub fn with_max_single_step_px(mut self, step: u32) -> Result<Self, WorldError> {
        if step == 0 || step > MAX_CONFIGURABLE_STEP_PX {
            return Err(WorldError::InvalidConfig {
                field: "validation.max_single_step_px",
                reason: format!("must be within 1..={MAX_CONFIGURABLE_STEP_PX} (got {step})"),
            });
        }
        self.max_single_step_px = step;
        Ok(self)
    }

    /// Sets [`Self::min_coord_px`] and [`Self::max_coord_px`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if bounds exceed `±MAX_CONFIGURABLE_COORD_PX` or
    /// `min_coord_px >= max_coord_px`.
    pub fn with_coord_bounds(mut self, min_px: i32, max_px: i32) -> Result<Self, WorldError> {
        if !(-MAX_CONFIGURABLE_COORD_PX..=MAX_CONFIGURABLE_COORD_PX).contains(&min_px)
            || !(-MAX_CONFIGURABLE_COORD_PX..=MAX_CONFIGURABLE_COORD_PX).contains(&max_px)
            || min_px >= max_px
            || min_px > 0
            || max_px < 0
        {
            return Err(WorldError::InvalidConfig {
                field: "validation.coord_bounds",
                reason: format!(
                    "requires -{MAX_CONFIGURABLE_COORD_PX} <= min ({min_px}) <= 0 <= max ({max_px}) <= {MAX_CONFIGURABLE_COORD_PX} and min < max"
                ),
            });
        }
        self.min_coord_px = min_px;
        self.max_coord_px = max_px;
        Ok(self)
    }

    /// Sets [`Self::max_farmer_health`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `max_health <= 0`.
    pub fn with_max_farmer_health(mut self, max_health: i32) -> Result<Self, WorldError> {
        if max_health <= 0 {
            return Err(WorldError::InvalidConfig {
                field: "validation.max_farmer_health",
                reason: format!("must be >= 1 (got {max_health})"),
            });
        }
        self.max_farmer_health = max_health;
        Ok(self)
    }

    /// Sets [`Self::allow_client_name_change`].
    #[must_use]
    pub const fn with_allow_client_name_change(mut self, allow: bool) -> Self {
        self.allow_client_name_change = allow;
        self
    }

    /// Sets [`Self::disallow_client_health_increase`].
    #[must_use]
    pub const fn with_disallow_client_health_increase(mut self, disallow: bool) -> Self {
        self.disallow_client_health_increase = disallow;
        self
    }

    /// Sets [`Self::enforce_instance_ownership`].
    #[must_use]
    pub const fn with_enforce_instance_ownership(mut self, enforce: bool) -> Self {
        self.enforce_instance_ownership = enforce;
        self
    }

    /// Sets [`Self::allow_client_same_location_warp`].
    #[must_use]
    pub const fn with_allow_client_same_location_warp(mut self, allow: bool) -> Self {
        self.allow_client_same_location_warp = allow;
        self
    }

    /// Sets [`Self::min_client_warp_interval_ms`] (`0..=60_000`).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if exceeding
    /// [`MAX_CONFIGURABLE_CLIENT_WARP_INTERVAL_MS`].
    pub fn with_min_client_warp_interval_ms(
        mut self,
        interval_ms: u64,
    ) -> Result<Self, WorldError> {
        if interval_ms > MAX_CONFIGURABLE_CLIENT_WARP_INTERVAL_MS {
            return Err(WorldError::InvalidConfig {
                field: "validation.min_client_warp_interval_ms",
                reason: format!(
                    "must be <= {MAX_CONFIGURABLE_CLIENT_WARP_INTERVAL_MS} ms (got {interval_ms})"
                ),
            });
        }
        self.min_client_warp_interval_ms = interval_ms;
        Ok(self)
    }

    /// Validates all delta-validation configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if any field or cross-field invariant is violated.
    pub fn validate(&self) -> Result<(), WorldError> {
        if self.max_speed_px_per_sec == 0
            || self.max_speed_px_per_sec > MAX_CONFIGURABLE_SPEED_PX_PER_SEC
        {
            return Err(WorldError::InvalidConfig {
                field: "validation.max_speed_px_per_sec",
                reason: format!(
                    "must be within 1..={MAX_CONFIGURABLE_SPEED_PX_PER_SEC} (got {})",
                    self.max_speed_px_per_sec
                ),
            });
        }
        if self.max_single_step_px == 0 || self.max_single_step_px > MAX_CONFIGURABLE_STEP_PX {
            return Err(WorldError::InvalidConfig {
                field: "validation.max_single_step_px",
                reason: format!(
                    "must be within 1..={MAX_CONFIGURABLE_STEP_PX} (got {})",
                    self.max_single_step_px
                ),
            });
        }
        if self.position_burst_tolerance_px > self.max_single_step_px {
            return Err(WorldError::InvalidConfig {
                field: "validation.position_burst_tolerance_px",
                reason: format!(
                    "burst {} exceeds max_single_step_px {}",
                    self.position_burst_tolerance_px, self.max_single_step_px
                ),
            });
        }
        if !(-MAX_CONFIGURABLE_COORD_PX..=MAX_CONFIGURABLE_COORD_PX).contains(&self.min_coord_px)
            || !(-MAX_CONFIGURABLE_COORD_PX..=MAX_CONFIGURABLE_COORD_PX)
                .contains(&self.max_coord_px)
            || self.min_coord_px >= self.max_coord_px
            || self.min_coord_px > 0
            || self.max_coord_px < 0
        {
            return Err(WorldError::InvalidConfig {
                field: "validation.coord_bounds",
                reason: format!(
                    "invalid pixel bounds {}..={} (must contain spawn origin 0)",
                    self.min_coord_px, self.max_coord_px
                ),
            });
        }
        self.validate_stat_and_warp_limits()
    }

    fn validate_stat_and_warp_limits(&self) -> Result<(), WorldError> {
        if self.max_farmer_health <= 0 {
            return Err(WorldError::InvalidConfig {
                field: "validation.max_farmer_health",
                reason: format!("must be >= 1 (got {})", self.max_farmer_health),
            });
        }
        if self.default_farmer_health <= 0 || self.default_farmer_health > self.max_farmer_health {
            return Err(WorldError::InvalidConfig {
                field: "validation.default_farmer_health",
                reason: format!(
                    "must be within 1..={} (got {})",
                    self.max_farmer_health, self.default_farmer_health
                ),
            });
        }
        if self.default_farmer_max_health <= 0
            || self.default_farmer_max_health > self.max_farmer_health
        {
            return Err(WorldError::InvalidConfig {
                field: "validation.default_farmer_max_health",
                reason: format!(
                    "must be within 1..={} (got {})",
                    self.max_farmer_health, self.default_farmer_max_health
                ),
            });
        }
        if self.default_farmer_health > self.default_farmer_max_health {
            return Err(WorldError::InvalidConfig {
                field: "validation.default_farmer_health",
                reason: format!(
                    "default_farmer_health ({}) exceeds default_farmer_max_health ({})",
                    self.default_farmer_health, self.default_farmer_max_health
                ),
            });
        }
        if self.min_client_warp_interval_ms > MAX_CONFIGURABLE_CLIENT_WARP_INTERVAL_MS {
            return Err(WorldError::InvalidConfig {
                field: "validation.min_client_warp_interval_ms",
                reason: format!(
                    "must be <= {MAX_CONFIGURABLE_CLIENT_WARP_INTERVAL_MS} ms (got {})",
                    self.min_client_warp_interval_ms
                ),
            });
        }
        if self.default_farmer_max_stamina <= 0 {
            return Err(WorldError::InvalidConfig {
                field: "validation.default_farmer_max_stamina",
                reason: format!("must be >= 1 (got {})", self.default_farmer_max_stamina),
            });
        }
        if self.default_farmer_max_items <= 0 {
            return Err(WorldError::InvalidConfig {
                field: "validation.default_farmer_max_items",
                reason: format!("must be >= 1 (got {})", self.default_farmer_max_items),
            });
        }
        Ok(())
    }

    fn is_money_field(&self, field_name: &str) -> bool {
        self.money_field_names
            .iter()
            .any(|name| name.eq_ignore_ascii_case(field_name))
    }

    fn is_protected_farmer_field(&self, field_name: &str) -> bool {
        self.protected_farmer_fields
            .iter()
            .any(|name| name.eq_ignore_ascii_case(field_name))
    }

    fn is_protected_location_field(&self, field_name: &str) -> bool {
        self.protected_location_fields
            .iter()
            .any(|name| name.eq_ignore_ascii_case(field_name))
    }
}

/// Structured reason why an incoming client delta packet was rejected and rolled back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeltaRejectReason {
    /// Delta contained a non-finite IEEE-754 value (`NaN`, `+Infinity`, or `-Infinity`).
    NonFiniteValue {
        /// Dotted schema field path containing the non-finite float.
        field: String,
    },
    /// Coordinates fell outside the configured `[min_coord_px, max_coord_px]` map bounds.
    CoordinatesOutOfBounds {
        /// Truncated X pixel coordinate reported by the client.
        x_px: i64,
        /// Truncated Y pixel coordinate reported by the client.
        y_px: i64,
    },
    /// Movement exceeded the per-step cap or virtual-time token-bucket speed limit.
    SpeedLimitExceeded {
        /// Requested movement distance in pixels (rounded up).
        distance_px: u32,
        /// Maximum permitted movement budget in pixels (rounded down).
        allowed_px: u32,
        /// Elapsed virtual time since the last valid position update in milliseconds.
        dt_ms: u64,
    },
    /// Client attempted to directly mutate a money or wallet field (`TeamDelta` or money field).
    DirectMoneyTampering {
        /// Offending field or packet label.
        field: String,
    },
    /// Client attempted to mutate identity or ownership of a foreign entity (e.g.
    /// `uniqueMultiplayerID`).
    ForeignEntityTampering {
        /// Offending field name.
        field: String,
    },
    /// Guest attempted to mutate a private interior instance owned by another farmer.
    UnauthorizedLocationOwner {
        /// Authoritative owner of the interior instance.
        owner: FarmerId,
    },
    /// Client attempted to mutate a server-protected `Farmer` or `GameLocation` field.
    ProtectedFieldMutation {
        /// Protected field name.
        field: String,
    },
    /// Field carried an out-of-range or malformed domain value (e.g. invalid facing/health/name).
    InvalidFieldValue {
        /// Offending field name.
        field: String,
        /// Human-readable reason for rejection.
        detail: String,
    },
    /// Client sent a strictly server-authoritative delta packet (e.g. `WorldDelta (12)`).
    ServerAuthoritativePacket,
    /// Client attempted to mutate world/farmer state while a day-transition barrier is active.
    DayTransitionInProgress,
    /// Rejected by an external [`DeltaPolicyHook`] (e.g. `valleyd-plugin` `EventBus` listener).
    RejectedByPolicy {
        /// Reason supplied by the policy hook.
        reason: String,
    },
}

/// Decision returned by a [`DeltaPolicyHook`] callback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeltaDecision {
    /// Permit the validated mutation to proceed.
    Allow,
    /// Reject the mutation atomically and send a corrective rollback packet to the sender.
    Reject {
        /// Diagnostic rejection reason recorded in [`DeltaRejectReason::RejectedByPolicy`].
        reason: String,
    },
}

/// Read-only snapshot passed to [`DeltaPolicyHook`] callbacks prior to world state mutation.
#[derive(Debug, Clone, Copy)]
pub struct DeltaValidationContext<'a> {
    /// Current virtual simulation timestamp in milliseconds.
    pub now_ms: u64,
    /// Originating transport session.
    pub session_id: SessionId,
    /// Verified originating farmer identifier.
    pub farmer_id: FarmerId,
    /// Authoritative current location of the originating player.
    pub location: &'a LocationId,
    /// Authoritative player record prior to applying the delta.
    pub player: &'a PlayerRecord,
    /// Authoritative state of the player's current location, if registered.
    pub location_state: Option<&'a LocationState>,
}

/// Mutable destination target passed to [`DeltaPolicyHook::intercept_warp`] so plugins may
/// inspect or redirect an incoming client warp request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarpDecisionTarget {
    /// Destination authoritative [`LocationId`].
    pub target_location: LocationId,
    /// Destination tile X coordinate.
    pub tile_x: i32,
    /// Destination tile Y coordinate.
    pub tile_y: i32,
    /// Destination cardinal facing direction.
    pub facing: FacingDirection,
}

/// Routing disposition returned by [`DeltaPolicyHook::on_smapi_mod_message_validated`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SmapiChannelDelivery {
    /// Relay the validated message to matching online SMAPI peers (default).
    #[default]
    Relay,
    /// Message was consumed by a server-side custom channel; suppress peer relay.
    Consume,
}

/// Mutable metadata passed to [`DeltaPolicyHook::intercept_day_transition_start`] before a
/// coordinated day-transition barrier begins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayTransitionStartRequest {
    /// Current virtual simulation timestamp in milliseconds.
    pub now_ms: u64,
    /// Upcoming day-transition epoch identifier.
    pub day_epoch: u64,
    /// Cause of the transition (sleep threshold, 02:00 pass-out, or manual).
    pub trigger: DayTransitionTrigger,
    /// Current world calendar date prior to rollover.
    pub from_date: WorldDate,
    /// Whether the upcoming day is scheduled to be rainy (mutable by plugins).
    pub next_day_is_raining: bool,
}

/// Extension hook allowing higher layers (such as `M4.1` `valleyd-plugin` `EventBus`) to enforce
/// custom permission checks, region guards, or payload modifications before client packets mutate
/// [`crate::World`].
///
/// Core sanity checks (identity verification, finiteness, coordinate bounds, speed limits, and
/// anti-tamper guards) always run **before** this hook so plugins never observe malformed inputs.
/// Any mutation performed by `intercept_*` methods is re-validated against core world invariants
/// before being applied or broadcast.
pub trait DeltaPolicyHook {
    /// Inspects a sanity-validated incoming `FarmerDelta (0)` before application and AOI broadcast.
    fn validate_farmer_delta(
        &mut self,
        _ctx: &DeltaValidationContext<'_>,
        _delta: &NetFieldsDelta,
    ) -> DeltaDecision {
        DeltaDecision::Allow
    }

    /// Inspects or modifies a sanity-validated incoming `FarmerDelta (0)` before application and
    /// AOI broadcast. Defaults to calling [`Self::validate_farmer_delta`].
    fn intercept_farmer_delta(
        &mut self,
        ctx: &DeltaValidationContext<'_>,
        delta: &mut NetFieldsDelta,
    ) -> DeltaDecision {
        self.validate_farmer_delta(ctx, delta)
    }

    /// Inspects a sanity-validated incoming `LocationDelta (6)` before application and AOI
    /// broadcast.
    fn validate_location_delta(
        &mut self,
        _ctx: &DeltaValidationContext<'_>,
        _delta: &NetFieldsDelta,
    ) -> DeltaDecision {
        DeltaDecision::Allow
    }

    /// Inspects or modifies a sanity-validated incoming `LocationDelta (6)` before application and
    /// AOI broadcast. Defaults to calling [`Self::validate_location_delta`].
    fn intercept_location_delta(
        &mut self,
        ctx: &DeltaValidationContext<'_>,
        delta: &mut NetFieldsDelta,
    ) -> DeltaDecision {
        self.validate_location_delta(ctx, delta)
    }

    /// Inspects a sanity-validated incoming `LocationMessage (7)` before application and AOI
    /// broadcast.
    fn validate_location_message(
        &mut self,
        _ctx: &DeltaValidationContext<'_>,
        _message: &LocationMessage,
    ) -> DeltaDecision {
        DeltaDecision::Allow
    }

    /// Inspects or modifies a sanity-validated incoming `LocationMessage (7)` before application
    /// and AOI broadcast. Defaults to calling [`Self::validate_location_message`].
    fn intercept_location_message(
        &mut self,
        ctx: &DeltaValidationContext<'_>,
        message: &mut LocationMessage,
    ) -> DeltaDecision {
        self.validate_location_message(ctx, message)
    }

    /// Inspects a sanity-validated incoming `WarpFarmer (5)` before executing the warp.
    ///
    /// Receives the authoritative destination [`LocationState`] (exposing `definition()`,
    /// `owner()`, `template_id()`, and `is_structure`) alongside the requested tile and facing.
    fn validate_warp(
        &mut self,
        _ctx: &DeltaValidationContext<'_>,
        _target: &LocationState,
        _tile_x: i32,
        _tile_y: i32,
        _facing: FacingDirection,
    ) -> DeltaDecision {
        DeltaDecision::Allow
    }

    /// Inspects or redirects a sanity-validated incoming `WarpFarmer (5)` before executing the
    /// warp. Defaults to calling [`Self::validate_warp`].
    fn intercept_warp(
        &mut self,
        ctx: &DeltaValidationContext<'_>,
        target: &LocationState,
        request: &mut WarpDecisionTarget,
    ) -> DeltaDecision {
        self.validate_warp(ctx, target, request.tile_x, request.tile_y, request.facing)
    }

    /// Inspects, modifies, or rejects an incoming `ChatMessage (10)` before routing to recipients.
    fn intercept_chat_message(
        &mut self,
        _ctx: &DeltaValidationContext<'_>,
        _message: &mut ChatMessage,
    ) -> DeltaDecision {
        DeltaDecision::Allow
    }

    /// Inspects, modifies, or rejects an incoming SMAPI `ModMessage (254)` before routing to SMAPI
    /// clients.
    fn intercept_smapi_mod_message(
        &mut self,
        _ctx: &DeltaValidationContext<'_>,
        _message: &mut SmapiModMessage,
    ) -> DeltaDecision {
        DeltaDecision::Allow
    }

    /// Invoked **after** an incoming SMAPI `ModMessage (254)` has passed both
    /// [`Self::intercept_smapi_mod_message`] and wire-limit encoding validation.
    ///
    /// Return [`SmapiChannelDelivery::Consume`] to mark the message as consumed by a server-side
    /// custom channel without relaying it to other SMAPI peers.
    fn on_smapi_mod_message_validated(
        &mut self,
        _ctx: &DeltaValidationContext<'_>,
        _message: &SmapiModMessage,
    ) -> SmapiChannelDelivery {
        SmapiChannelDelivery::Relay
    }

    /// Inspects, modifies (`next_day_is_raining`), or rejects a day-transition barrier right before
    /// `StartNewDaySync (30)` is emitted.
    fn intercept_day_transition_start(
        &mut self,
        _request: &mut DayTransitionStartRequest,
    ) -> DeltaDecision {
        DeltaDecision::Allow
    }
}

/// Zero-overhead default [`DeltaPolicyHook`] that allows all sanity-validated deltas and warps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoopDeltaPolicyHook;

impl DeltaPolicyHook for NoopDeltaPolicyHook {}

/// Cumulative telemetry counters for incoming delta validation and corrective rollbacks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaValidationMetrics {
    /// Valid `FarmerDelta (0)` packets applied and routed.
    pub farmer_deltas_accepted: u64,
    /// Invalid or denied `FarmerDelta (0)` packets rejected and rolled back.
    pub farmer_deltas_rejected: u64,
    /// Valid `LocationDelta (6)` packets applied and routed.
    pub location_deltas_accepted: u64,
    /// Invalid or denied `LocationDelta (6)` packets rejected and rolled back.
    pub location_deltas_rejected: u64,
    /// Client-sent `TeamDelta (13)` packets blocked and rolled back.
    pub team_deltas_rejected: u64,
    /// Client-sent `WorldDelta (12)` packets blocked and rolled back.
    pub world_deltas_rejected: u64,
    /// Total corrective rollback packets sent back to offending senders.
    pub rollbacks_sent: u64,
    /// Rejections initiated by a [`DeltaPolicyHook`] (including policy-rejected warps).
    pub policy_rejections: u64,
}

/// Pre-validated mutation plan applied atomically to [`PlayerRecord`] once all checks and outbound
/// encoding succeed.
#[derive(Debug, Clone, Default)]
pub(crate) struct FarmerDeltaMutationPlan {
    pub(crate) new_position: Option<(f32, f32, f64)>,
    pub(crate) new_position_paused: Option<bool>,
    pub(crate) new_facing: Option<FacingDirection>,
    pub(crate) new_health: Option<i32>,
    pub(crate) new_is_sitting: Option<bool>,
    pub(crate) new_name: Option<String>,
}

/// Checks whether a `WarpFarmer (5)` tile coordinate pair lies within the configured pixel bounds.
#[must_use]
pub(crate) fn warp_tiles_within_bounds(
    config: &DeltaValidationConfig,
    tile_x: i32,
    tile_y: i32,
) -> bool {
    let px_x = i64::from(tile_x) * 64;
    let px_y = i64::from(tile_y) * 64;
    let min_px = i64::from(config.min_coord_px);
    let max_px = i64::from(config.max_coord_px);
    (min_px..=max_px).contains(&px_x) && (min_px..=max_px).contains(&px_y)
}

/// Recursively verifies that every IEEE-754 floating-point field inside `delta` is finite.
pub(crate) fn validate_finite_recursive(
    prefix: &str,
    delta: &NetFieldsDelta,
) -> Result<(), DeltaRejectReason> {
    for change in &delta.changes {
        let path = join_field_path(prefix, &change.name);
        match &change.value {
            NetFieldValue::Float32(v) if !v.is_finite() => {
                return Err(DeltaRejectReason::NonFiniteValue { field: path });
            }
            NetFieldValue::Float64(v) if !v.is_finite() => {
                return Err(DeltaRejectReason::NonFiniteValue { field: path });
            }
            NetFieldValue::Vector2 { x, y } if !x.is_finite() || !y.is_finite() => {
                return Err(DeltaRejectReason::NonFiniteValue { field: path });
            }
            NetFieldValue::Nested(inner) => validate_finite_recursive(&path, inner)?,
            _ => {}
        }
    }
    Ok(())
}

/// Recursively checks whether any dirty field name matches the configured money-tampering list.
fn validate_no_money_fields_recursive(
    config: &DeltaValidationConfig,
    prefix: &str,
    delta: &NetFieldsDelta,
) -> Result<(), DeltaRejectReason> {
    for change in &delta.changes {
        let path = join_field_path(prefix, &change.name);
        if config.is_money_field(&change.name) {
            return Err(DeltaRejectReason::DirectMoneyTampering { field: path });
        }
        if let NetFieldValue::Nested(inner) = &change.value {
            validate_no_money_fields_recursive(config, &path, inner)?;
        }
    }
    Ok(())
}

/// Core deterministic validation pipeline for incoming `FarmerDelta (0)`.
pub(crate) fn validate_farmer_delta_core(
    config: &DeltaValidationConfig,
    now_ms: u64,
    player: &PlayerRecord,
    delta: &NetFieldsDelta,
) -> Result<FarmerDeltaMutationPlan, DeltaRejectReason> {
    validate_finite_recursive("", delta)?;
    validate_no_money_fields_recursive(config, "", delta)?;

    let mut plan = FarmerDeltaMutationPlan::default();
    for change in &delta.changes {
        validate_farmer_change(
            config,
            now_ms,
            player,
            &change.name,
            change.index,
            &change.value,
            &mut plan,
        )?;
    }
    Ok(plan)
}

fn validate_farmer_change(
    config: &DeltaValidationConfig,
    now_ms: u64,
    player: &PlayerRecord,
    name: &str,
    index: usize,
    value: &NetFieldValue,
    plan: &mut FarmerDeltaMutationPlan,
) -> Result<(), DeltaRejectReason> {
    if name.eq_ignore_ascii_case("uniqueMultiplayerID") {
        if *value != NetFieldValue::Int64(player.farmer_id.0) {
            return Err(DeltaRejectReason::ForeignEntityTampering {
                field: name.to_owned(),
            });
        }
        return Ok(());
    }
    if name.eq_ignore_ascii_case("name") {
        return validate_farmer_name_change(config, player, name, value, plan);
    }
    if config.is_protected_farmer_field(name) {
        if !matches_authoritative_farmer_field(player, name, index, value) {
            return Err(DeltaRejectReason::ProtectedFieldMutation {
                field: name.to_owned(),
            });
        }
        return Ok(());
    }
    if name.eq_ignore_ascii_case("position") {
        return validate_farmer_position_change(config, now_ms, player, value, plan);
    }
    if name.eq_ignore_ascii_case("facingDirection") {
        return validate_facing_change(name, value, plan);
    }
    if name.eq_ignore_ascii_case("health") {
        return validate_health_change(config, player, name, value, plan);
    }
    if name.eq_ignore_ascii_case("isSitting") {
        let NetFieldValue::Bool(sitting) = value else {
            return Err(DeltaRejectReason::InvalidFieldValue {
                field: name.to_owned(),
                detail: format!("expected Bool for isSitting, got {}", value.variant_name()),
            });
        };
        plan.new_is_sitting = Some(*sitting);
        return Ok(());
    }
    Ok(())
}

fn validate_farmer_name_change(
    config: &DeltaValidationConfig,
    player: &PlayerRecord,
    field: &str,
    value: &NetFieldValue,
    plan: &mut FarmerDeltaMutationPlan,
) -> Result<(), DeltaRejectReason> {
    let NetFieldValue::String(new_name) = value else {
        return Err(DeltaRejectReason::InvalidFieldValue {
            field: field.to_owned(),
            detail: "expected String value for farmer name".to_owned(),
        });
    };
    if !config.allow_client_name_change || config.is_protected_farmer_field(field) {
        if new_name != &player.name {
            return Err(DeltaRejectReason::ProtectedFieldMutation {
                field: field.to_owned(),
            });
        }
        return Ok(());
    }
    if new_name.trim().is_empty()
        || new_name.len() > MAX_PLAYER_NAME_BYTES
        || new_name.chars().any(char::is_control)
    {
        return Err(DeltaRejectReason::InvalidFieldValue {
            field: field.to_owned(),
            detail: format!(
                "farmer name must be non-empty, <= {MAX_PLAYER_NAME_BYTES} bytes, and contain no control characters"
            ),
        });
    }
    plan.new_name = Some(new_name.clone());
    Ok(())
}

fn validate_farmer_position_change(
    config: &DeltaValidationConfig,
    now_ms: u64,
    player: &PlayerRecord,
    value: &NetFieldValue,
    plan: &mut FarmerDeltaMutationPlan,
) -> Result<(), DeltaRejectReason> {
    let coords = match value {
        NetFieldValue::Vector2 { x, y } => Some((*x, *y)),
        NetFieldValue::Nested(inner) => {
            let mut extracted = None;
            for sub in &inner.changes {
                if sub.name.eq_ignore_ascii_case("position") {
                    let NetFieldValue::Vector2 { x, y } = sub.value else {
                        return Err(DeltaRejectReason::InvalidFieldValue {
                            field: "position.position".to_owned(),
                            detail: format!(
                                "expected Vector2 for NetPosition.position, got {}",
                                sub.value.variant_name()
                            ),
                        });
                    };
                    extracted = Some((x, y));
                }
                if sub.name.eq_ignore_ascii_case("paused") {
                    let NetFieldValue::Bool(paused) = sub.value else {
                        return Err(DeltaRejectReason::InvalidFieldValue {
                            field: "position.paused".to_owned(),
                            detail: format!(
                                "expected Bool for NetPosition.paused, got {}",
                                sub.value.variant_name()
                            ),
                        });
                    };
                    plan.new_position_paused = Some(paused);
                }
            }
            extracted
        }
        other => {
            return Err(DeltaRejectReason::InvalidFieldValue {
                field: "position".to_owned(),
                detail: format!(
                    "expected Vector2 or Nested NetPosition, got {}",
                    other.variant_name()
                ),
            });
        }
    };

    let Some((new_x, new_y)) = coords else {
        return Ok(());
    };

    let min_px = f64::from(config.min_coord_px);
    let max_px = f64::from(config.max_coord_px);
    let x_f64 = f64::from(new_x);
    let y_f64 = f64::from(new_y);
    if !(min_px..=max_px).contains(&x_f64) || !(min_px..=max_px).contains(&y_f64) {
        return Err(DeltaRejectReason::CoordinatesOutOfBounds {
            x_px: saturating_f64_to_i64(x_f64),
            y_px: saturating_f64_to_i64(y_f64),
        });
    }

    let dt_ms = now_ms.saturating_sub(player.last_position_update_ms);
    let replenished = (dt_ms as f64 / 1000.0) * f64::from(config.max_speed_px_per_sec);
    let max_step = f64::from(config.max_single_step_px);
    let available_budget = (player.movement_budget_px + replenished).min(max_step);
    let distance =
        (x_f64 - f64::from(player.position_x)).hypot(y_f64 - f64::from(player.position_y));

    if distance > max_step || distance > available_budget {
        let allowed = available_budget.min(max_step);
        return Err(DeltaRejectReason::SpeedLimitExceeded {
            distance_px: saturating_f64_to_u32(distance.ceil()),
            allowed_px: saturating_f64_to_u32(allowed.floor()),
            dt_ms,
        });
    }

    plan.new_position = Some((new_x, new_y, (available_budget - distance).max(0.0)));
    Ok(())
}

fn validate_facing_change(
    field: &str,
    value: &NetFieldValue,
    plan: &mut FarmerDeltaMutationPlan,
) -> Result<(), DeltaRejectReason> {
    let raw = match *value {
        NetFieldValue::Int32(v) => v,
        NetFieldValue::Byte(b) => i32::from(b),
        _ => {
            return Err(DeltaRejectReason::InvalidFieldValue {
                field: field.to_owned(),
                detail: format!(
                    "expected Int32 or Byte for facingDirection, got {}",
                    value.variant_name()
                ),
            });
        }
    };
    if !(0..=3).contains(&raw) {
        return Err(DeltaRejectReason::InvalidFieldValue {
            field: field.to_owned(),
            detail: format!("facingDirection must be within 0..=3 (got {raw})"),
        });
    }
    plan.new_facing = Some(FacingDirection::from_wire(u8::try_from(raw).unwrap_or(2)));
    Ok(())
}

fn validate_health_change(
    config: &DeltaValidationConfig,
    player: &PlayerRecord,
    field: &str,
    value: &NetFieldValue,
    plan: &mut FarmerDeltaMutationPlan,
) -> Result<(), DeltaRejectReason> {
    let NetFieldValue::Int32(hp) = *value else {
        return Err(DeltaRejectReason::InvalidFieldValue {
            field: field.to_owned(),
            detail: format!("expected Int32 for health, got {}", value.variant_name()),
        });
    };
    let upper = player.max_health.min(config.max_farmer_health);
    if hp < 0 || hp > upper {
        return Err(DeltaRejectReason::InvalidFieldValue {
            field: field.to_owned(),
            detail: format!("health must be within 0..={upper} (got {hp})"),
        });
    }
    if config.disallow_client_health_increase && hp > player.health {
        return Err(DeltaRejectReason::InvalidFieldValue {
            field: field.to_owned(),
            detail: format!(
                "client health increase disallowed ({} -> {hp})",
                player.health
            ),
        });
    }
    plan.new_health = Some(hp);
    Ok(())
}

/// Core deterministic validation pipeline for incoming `LocationDelta (6)`.
pub(crate) fn validate_location_delta_core(
    config: &DeltaValidationConfig,
    farmer_id: FarmerId,
    location_state: &LocationState,
    delta: &NetFieldsDelta,
) -> Result<(), DeltaRejectReason> {
    validate_finite_recursive("", delta)?;
    validate_no_money_fields_recursive(config, "", delta)?;

    if config.enforce_instance_ownership
        && let Some(owner) = location_state.owner()
        && owner != farmer_id
    {
        return Err(DeltaRejectReason::UnauthorizedLocationOwner { owner });
    }

    for change in &delta.changes {
        if config.is_protected_location_field(&change.name) {
            let current = authoritative_location_field(location_state, &change.name, change.index);
            if current.as_ref() != Some(&change.value) {
                return Err(DeltaRejectReason::ProtectedFieldMutation {
                    field: change.name.clone(),
                });
            }
        }
    }
    Ok(())
}

/// Computes remaining movement token-bucket budget after a client-originated `WarpFarmer (5)`
/// without granting free burst refill at `dt == 0`.
pub(crate) fn compute_post_client_warp_budget(
    config: &DeltaValidationConfig,
    player: &PlayerRecord,
    now_ms: u64,
) -> f64 {
    let dt_ms = now_ms.saturating_sub(player.last_position_update_ms);
    let replenished = (dt_ms as f64 / 1000.0) * f64::from(config.max_speed_px_per_sec);
    (player.movement_budget_px + replenished)
        .min(f64::from(config.position_burst_tolerance_px))
        .max(0.0)
}

/// Builds a corrective `StardewValley.Farmer` rollback [`NetFieldsDelta`] restoring authoritative
/// values for every dirty field in `rejected_delta` (omitting unstored `Opaque` fields so clients
/// never receive fabricated 0-byte payloads).
pub(crate) fn build_farmer_rollback_delta(
    schema: &ProtocolSchema,
    player: &PlayerRecord,
    rejected_delta: &NetFieldsDelta,
) -> Result<NetFieldsDelta, WorldError> {
    let type_schema = require_type_schema(schema, FARMER_TYPE)?;
    let mut rollback = NetFieldsDelta::new(type_schema.type_name.clone());

    for change in &rejected_delta.changes {
        let Some(entry) = type_schema.registered_fields.get(change.index) else {
            continue;
        };
        if let Some(value) =
            authoritative_farmer_rollback_value(schema, type_schema, entry, player, &change.value)?
        {
            rollback.set_field_by_index(schema, entry.index, value)?;
        }
    }
    Ok(rollback)
}

fn authoritative_farmer_rollback_value(
    schema: &ProtocolSchema,
    owner_schema: &NetFieldsTypeSchema,
    entry: &NetFieldEntry,
    player: &PlayerRecord,
    rejected_value: &NetFieldValue,
) -> Result<Option<NetFieldValue>, WorldError> {
    let kind = NetFieldKind::from_entry_in_type(owner_schema, entry, schema);
    if entry.name.eq_ignore_ascii_case("position") {
        return build_position_rollback_value(schema, &kind, player, entry.index, rejected_value);
    }
    if let (NetFieldValue::Nested(inner), NetFieldKind::NestedFields { type_name }) =
        (rejected_value, &kind)
    {
        let stored = match player.field_value(entry.index) {
            Some(NetFieldValue::Nested(prev)) => Some(prev.as_ref()),
            _ => None,
        };
        let nested = build_generic_nested_rollback(schema, type_name, inner, stored)?;
        return Ok((!nested.is_empty()).then(|| NetFieldValue::Nested(Box::new(nested))));
    }
    let candidate = authoritative_known_farmer_field(player, &entry.name, entry.index);
    if let Some(val) = candidate
        && value_matches_kind(&val, &kind)
    {
        return Ok(Some(val));
    }
    if entry.name.eq_ignore_ascii_case("facingDirection") && kind == NetFieldKind::Byte {
        return Ok(Some(NetFieldValue::Byte(player.facing.to_wire())));
    }
    Ok(safe_default_rollback_value(&kind))
}

fn build_position_rollback_value(
    schema: &ProtocolSchema,
    kind: &NetFieldKind,
    player: &PlayerRecord,
    field_index: usize,
    rejected_value: &NetFieldValue,
) -> Result<Option<NetFieldValue>, WorldError> {
    match kind {
        NetFieldKind::Vector2 => Ok(Some(NetFieldValue::Vector2 {
            x: player.position_x,
            y: player.position_y,
        })),
        NetFieldKind::NestedFields { type_name } => {
            let nested_schema = require_type_schema(schema, type_name)?;
            let stored_nested = match player.field_value(field_index) {
                Some(NetFieldValue::Nested(prev)) => Some(prev.as_ref()),
                _ => None,
            };
            let mut inner_rb = NetFieldsDelta::new(nested_schema.type_name.clone());
            let mut restored_position = false;
            if let NetFieldValue::Nested(rejected_inner) = rejected_value {
                for sub in &rejected_inner.changes {
                    let Some(sub_entry) = nested_schema.registered_fields.get(sub.index) else {
                        continue;
                    };
                    let sub_kind =
                        NetFieldKind::from_entry_in_type(nested_schema, sub_entry, schema);
                    let maybe_val = if sub_entry.name.eq_ignore_ascii_case("position")
                        && sub_kind == NetFieldKind::Vector2
                    {
                        restored_position = true;
                        Some(NetFieldValue::Vector2 {
                            x: player.position_x,
                            y: player.position_y,
                        })
                    } else if sub_entry.name.eq_ignore_ascii_case("paused")
                        && sub_kind == NetFieldKind::Bool
                    {
                        Some(NetFieldValue::Bool(player.position_paused))
                    } else if let (
                        NetFieldValue::Nested(deep),
                        NetFieldKind::NestedFields { type_name: dn },
                    ) = (&sub.value, &sub_kind)
                    {
                        let deep_stored =
                            stored_nested.and_then(|d| match d.get_by_index(sub_entry.index) {
                                Some(NetFieldValue::Nested(prev)) => Some(prev.as_ref()),
                                _ => None,
                            });
                        let nested = build_generic_nested_rollback(schema, dn, deep, deep_stored)?;
                        (!nested.is_empty()).then(|| NetFieldValue::Nested(Box::new(nested)))
                    } else if let Some(existing) =
                        stored_nested.and_then(|d| d.get_by_index(sub_entry.index))
                        && value_matches_kind(existing, &sub_kind)
                    {
                        Some(existing.clone())
                    } else {
                        safe_default_rollback_value(&sub_kind)
                    };
                    if let Some(val) = maybe_val {
                        inner_rb.set_field_by_index(schema, sub_entry.index, val)?;
                    }
                }
            }
            if !restored_position
                && let Some(pos_entry) = nested_schema
                    .registered_fields
                    .iter()
                    .find(|f| f.name.eq_ignore_ascii_case("position"))
                && NetFieldKind::from_entry_in_type(nested_schema, pos_entry, schema)
                    == NetFieldKind::Vector2
            {
                inner_rb.set_field_by_index(
                    schema,
                    pos_entry.index,
                    NetFieldValue::Vector2 {
                        x: player.position_x,
                        y: player.position_y,
                    },
                )?;
            }
            Ok((!inner_rb.is_empty()).then(|| NetFieldValue::Nested(Box::new(inner_rb))))
        }
        _ => Ok(safe_default_rollback_value(kind)),
    }
}

/// Builds a corrective `StardewValley.GameLocation` rollback [`NetFieldsDelta`] restoring
/// authoritative values for every dirty field in `rejected_delta` (omitting unstored `Opaque`
/// fields so clients never receive fabricated 0-byte payloads).
pub(crate) fn build_location_rollback_delta(
    schema: &ProtocolSchema,
    location_state: &LocationState,
    rejected_delta: &NetFieldsDelta,
) -> Result<NetFieldsDelta, WorldError> {
    let type_schema = require_type_schema(schema, GAME_LOCATION_TYPE)?;
    let mut rollback = NetFieldsDelta::new(type_schema.type_name.clone());

    for change in &rejected_delta.changes {
        let Some(entry) = type_schema.registered_fields.get(change.index) else {
            continue;
        };
        let kind = NetFieldKind::from_entry_in_type(type_schema, entry, schema);
        let maybe_val =
            if let (NetFieldValue::Nested(inner), NetFieldKind::NestedFields { type_name }) =
                (&change.value, &kind)
            {
                let stored = match location_state.field_value(entry.index) {
                    Some(NetFieldValue::Nested(prev)) => Some(prev.as_ref()),
                    _ => None,
                };
                let nested = build_generic_nested_rollback(schema, type_name, inner, stored)?;
                (!nested.is_empty()).then(|| NetFieldValue::Nested(Box::new(nested)))
            } else if let Some(val) =
                authoritative_location_field(location_state, &entry.name, entry.index)
                && value_matches_kind(&val, &kind)
            {
                Some(val)
            } else {
                safe_default_rollback_value(&kind)
            };
        if let Some(value) = maybe_val {
            rollback.set_field_by_index(schema, entry.index, value)?;
        }
    }
    Ok(rollback)
}

/// Builds a corrective `StardewValley.FarmerTeam` rollback [`NetFieldsDelta`] restoring
/// authoritative wallet settings and balances (supporting both `"sharedMoney"` and `"money"`, and
/// never fabricating 0-byte `Opaque` payloads).
pub(crate) fn build_team_rollback_delta(
    schema: &ProtocolSchema,
    wallet: TeamWalletConfig,
    rejected_delta: &NetFieldsDelta,
) -> Result<NetFieldsDelta, WorldError> {
    let type_schema = require_type_schema(schema, FARMER_TEAM_TYPE)?;
    let mut rollback = NetFieldsDelta::new(type_schema.type_name.clone());

    for change in &rejected_delta.changes {
        let Some(entry) = type_schema.registered_fields.get(change.index) else {
            continue;
        };
        let kind = NetFieldKind::from_entry_in_type(type_schema, entry, schema);
        let maybe_val = if entry.name.eq_ignore_ascii_case("useSeparateWallets")
            && kind == NetFieldKind::Bool
        {
            Some(NetFieldValue::Bool(wallet.use_separate_wallets))
        } else if (entry.name.eq_ignore_ascii_case("sharedMoney")
            || entry.name.eq_ignore_ascii_case("money"))
            && kind == NetFieldKind::Int32
        {
            Some(NetFieldValue::Int32(wallet.shared_money))
        } else if (entry.name.eq_ignore_ascii_case("sharedMoney")
            || entry.name.eq_ignore_ascii_case("money"))
            && kind == NetFieldKind::Int64
        {
            Some(NetFieldValue::Int64(i64::from(wallet.shared_money)))
        } else if let (NetFieldValue::Nested(inner), NetFieldKind::NestedFields { type_name }) =
            (&change.value, &kind)
        {
            let nested = build_generic_nested_rollback(schema, type_name, inner, None)?;
            (!nested.is_empty()).then(|| NetFieldValue::Nested(Box::new(nested)))
        } else {
            safe_default_rollback_value(&kind)
        };
        if let Some(value) = maybe_val {
            rollback.set_field_by_index(schema, entry.index, value)?;
        }
    }

    if rollback.is_empty() {
        for entry in &type_schema.registered_fields {
            let kind = NetFieldKind::from_entry_in_type(type_schema, entry, schema);
            if entry.name.eq_ignore_ascii_case("useSeparateWallets") && kind == NetFieldKind::Bool {
                rollback.set_field_by_index(
                    schema,
                    entry.index,
                    NetFieldValue::Bool(wallet.use_separate_wallets),
                )?;
            } else if (entry.name.eq_ignore_ascii_case("sharedMoney")
                || entry.name.eq_ignore_ascii_case("money"))
                && kind == NetFieldKind::Int32
            {
                rollback.set_field_by_index(
                    schema,
                    entry.index,
                    NetFieldValue::Int32(wallet.shared_money),
                )?;
            } else if (entry.name.eq_ignore_ascii_case("sharedMoney")
                || entry.name.eq_ignore_ascii_case("money"))
                && kind == NetFieldKind::Int64
            {
                rollback.set_field_by_index(
                    schema,
                    entry.index,
                    NetFieldValue::Int64(i64::from(wallet.shared_money)),
                )?;
            }
        }
    }
    Ok(rollback)
}

/// Builds a corrective `StardewValley.Network.NetWorldState` rollback [`NetFieldsDelta`] restoring
/// authoritative clock, calendar, weather, and game ID fields.
pub(crate) fn build_world_rollback_delta(
    schema: &ProtocolSchema,
    clock: &WorldClock,
    rejected_delta: &NetFieldsDelta,
) -> Result<NetFieldsDelta, WorldError> {
    let type_schema = require_type_schema(schema, NET_WORLD_STATE_TYPE)?;
    let full = clock.build_full_world_delta(schema)?;
    let full_by_index: BTreeMap<usize, NetFieldValue> = full
        .changes
        .into_iter()
        .map(|c| (c.index, c.value))
        .collect();

    let mut rollback = NetFieldsDelta::new(type_schema.type_name.clone());
    for change in &rejected_delta.changes {
        let Some(entry) = type_schema.registered_fields.get(change.index) else {
            continue;
        };
        let kind = NetFieldKind::from_entry_in_type(type_schema, entry, schema);
        let maybe_val = if let Some(val) = full_by_index.get(&entry.index) {
            Some(val.clone())
        } else if let (NetFieldValue::Nested(inner), NetFieldKind::NestedFields { type_name }) =
            (&change.value, &kind)
        {
            let nested = build_generic_nested_rollback(schema, type_name, inner, None)?;
            (!nested.is_empty()).then(|| NetFieldValue::Nested(Box::new(nested)))
        } else {
            safe_default_rollback_value(&kind)
        };
        if let Some(value) = maybe_val {
            rollback.set_field_by_index(schema, entry.index, value)?;
        }
    }
    Ok(rollback)
}

fn build_generic_nested_rollback(
    schema: &ProtocolSchema,
    type_name: &str,
    rejected_inner: &NetFieldsDelta,
    stored: Option<&NetFieldsDelta>,
) -> Result<NetFieldsDelta, WorldError> {
    let nested_schema = require_type_schema(schema, type_name)?;
    let mut rb = NetFieldsDelta::new(nested_schema.type_name.clone());
    for sub in &rejected_inner.changes {
        let Some(sub_entry) = nested_schema.registered_fields.get(sub.index) else {
            continue;
        };
        let sub_kind = NetFieldKind::from_entry_in_type(nested_schema, sub_entry, schema);
        let maybe_val =
            if let (NetFieldValue::Nested(deep), NetFieldKind::NestedFields { type_name: dn }) =
                (&sub.value, &sub_kind)
            {
                let deep_stored = stored.and_then(|d| match d.get_by_index(sub_entry.index) {
                    Some(NetFieldValue::Nested(prev)) => Some(prev.as_ref()),
                    _ => None,
                });
                let nested = build_generic_nested_rollback(schema, dn, deep, deep_stored)?;
                (!nested.is_empty()).then(|| NetFieldValue::Nested(Box::new(nested)))
            } else if let Some(existing) = stored.and_then(|d| d.get_by_index(sub_entry.index))
                && value_matches_kind(existing, &sub_kind)
            {
                Some(existing.clone())
            } else {
                safe_default_rollback_value(&sub_kind)
            };
        if let Some(val) = maybe_val {
            rb.set_field_by_index(schema, sub_entry.index, val)?;
        }
    }
    Ok(rb)
}

/// Recursively merges an incoming validated [`NetFieldValue`] into an authoritative field map so
/// partial updates to nested [`NetFieldsDelta`] structures never erase sibling nested fields.
pub(crate) fn merge_field_value(
    target: &mut BTreeMap<usize, NetFieldValue>,
    index: usize,
    incoming: &NetFieldValue,
) {
    if let (Some(NetFieldValue::Nested(existing)), NetFieldValue::Nested(inc)) =
        (target.get_mut(&index), incoming)
        && existing.type_name == inc.type_name
    {
        merge_nested_delta(existing, inc);
        return;
    }
    target.insert(index, incoming.clone());
}

fn merge_nested_delta(existing: &mut NetFieldsDelta, incoming: &NetFieldsDelta) {
    for change in &incoming.changes {
        match existing
            .changes
            .binary_search_by_key(&change.index, |c| c.index)
        {
            Ok(pos) => {
                if let Some(slot) = existing.changes.get_mut(pos) {
                    if let (NetFieldValue::Nested(ex_inner), NetFieldValue::Nested(inc_inner)) =
                        (&mut slot.value, &change.value)
                        && ex_inner.type_name == inc_inner.type_name
                    {
                        merge_nested_delta(ex_inner, inc_inner);
                    } else {
                        slot.value = change.value.clone();
                    }
                }
            }
            Err(pos) => existing.changes.insert(pos, change.clone()),
        }
    }
}

fn matches_authoritative_farmer_field(
    player: &PlayerRecord,
    name: &str,
    index: usize,
    value: &NetFieldValue,
) -> bool {
    if name.eq_ignore_ascii_case("facingDirection") {
        let expected = player.facing.to_wire();
        return matches!(
            *value,
            NetFieldValue::Int32(v) if v == i32::from(expected)
        ) || matches!(*value, NetFieldValue::Byte(b) if b == expected);
    }
    if name.eq_ignore_ascii_case("position") {
        return match value {
            NetFieldValue::Vector2 { x, y } => {
                x.to_bits() == player.position_x.to_bits()
                    && y.to_bits() == player.position_y.to_bits()
            }
            NetFieldValue::Nested(inner) => inner.changes.iter().all(|sub| {
                if sub.name.eq_ignore_ascii_case("position") {
                    matches!(
                        sub.value,
                        NetFieldValue::Vector2 { x, y }
                            if x.to_bits() == player.position_x.to_bits()
                                && y.to_bits() == player.position_y.to_bits()
                    )
                } else if sub.name.eq_ignore_ascii_case("paused") {
                    sub.value == NetFieldValue::Bool(player.position_paused)
                } else {
                    false
                }
            }),
            _ => false,
        };
    }
    authoritative_known_farmer_field(player, name, index).as_ref() == Some(value)
}

fn authoritative_known_farmer_field(
    player: &PlayerRecord,
    name: &str,
    index: usize,
) -> Option<NetFieldValue> {
    if name.eq_ignore_ascii_case("name") {
        return Some(NetFieldValue::String(player.name.clone()));
    }
    if name.eq_ignore_ascii_case("facingDirection") {
        return Some(NetFieldValue::Int32(i32::from(player.facing.to_wire())));
    }
    if name.eq_ignore_ascii_case("uniqueMultiplayerID") {
        return Some(NetFieldValue::Int64(player.farmer_id.0));
    }
    if name.eq_ignore_ascii_case("maxStamina") {
        return Some(NetFieldValue::Int32(player.max_stamina));
    }
    if name.eq_ignore_ascii_case("maxHealth") {
        return Some(NetFieldValue::Int32(player.max_health));
    }
    if name.eq_ignore_ascii_case("maxItems") {
        return Some(NetFieldValue::Int32(player.max_items));
    }
    if name.eq_ignore_ascii_case("health") {
        return Some(NetFieldValue::Int32(player.health));
    }
    if name.eq_ignore_ascii_case("isSitting") {
        return Some(NetFieldValue::Bool(player.is_sitting));
    }
    if is_default_zero_skill_level_field(name) {
        return Some(
            player
                .field_value(index)
                .cloned()
                .unwrap_or(NetFieldValue::Int32(0)),
        );
    }
    player.field_value(index).cloned()
}

fn is_default_zero_skill_level_field(name: &str) -> bool {
    name.eq_ignore_ascii_case("farmingLevel")
        || name.eq_ignore_ascii_case("miningLevel")
        || name.eq_ignore_ascii_case("combatLevel")
        || name.eq_ignore_ascii_case("foragingLevel")
        || name.eq_ignore_ascii_case("fishingLevel")
        || name.eq_ignore_ascii_case("luckLevel")
}

fn authoritative_location_field(
    location_state: &LocationState,
    name: &str,
    index: usize,
) -> Option<NetFieldValue> {
    if name.eq_ignore_ascii_case("name") {
        return Some(NetFieldValue::String(
            location_state.definition().id.as_str().to_owned(),
        ));
    }
    if name.eq_ignore_ascii_case("isOutdoors") {
        return Some(NetFieldValue::Bool(location_state.definition().is_outdoors));
    }
    if name.eq_ignore_ascii_case("isStructure") {
        return Some(NetFieldValue::Bool(
            location_state.definition().is_structure,
        ));
    }
    location_state.field_value(index).cloned()
}

fn require_type_schema<'a>(
    schema: &'a ProtocolSchema,
    type_name: &str,
) -> Result<&'a NetFieldsTypeSchema, WorldError> {
    schema.find_net_fields_type(type_name).ok_or_else(|| {
        WorldError::SchemaMismatch(format!("ProtocolSchema is missing `{type_name}`"))
    })
}

/// Returns a safe zero-value rollback for scalar primitives, returning `None` for unstored
/// `Opaque` / `NestedFields` so the server never sends fabricated 0-byte payloads to clients.
fn safe_default_rollback_value(kind: &NetFieldKind) -> Option<NetFieldValue> {
    match kind {
        NetFieldKind::Bool => Some(NetFieldValue::Bool(false)),
        NetFieldKind::Byte => Some(NetFieldValue::Byte(0)),
        NetFieldKind::Int32 => Some(NetFieldValue::Int32(0)),
        NetFieldKind::Int64 => Some(NetFieldValue::Int64(0)),
        NetFieldKind::Float32 => Some(NetFieldValue::Float32(0.0)),
        NetFieldKind::Float64 => Some(NetFieldValue::Float64(0.0)),
        NetFieldKind::String => Some(NetFieldValue::String(String::new())),
        NetFieldKind::Vector2 => Some(NetFieldValue::Vector2 { x: 0.0, y: 0.0 }),
        NetFieldKind::Point => Some(NetFieldValue::Point { x: 0, y: 0 }),
        NetFieldKind::Color => Some(NetFieldValue::Color(0)),
        NetFieldKind::NestedFields { .. } | NetFieldKind::Opaque => None,
    }
}

const fn value_matches_kind(val: &NetFieldValue, kind: &NetFieldKind) -> bool {
    matches!(
        (val, kind),
        (NetFieldValue::Bool(_), NetFieldKind::Bool)
            | (NetFieldValue::Byte(_), NetFieldKind::Byte)
            | (NetFieldValue::Int32(_), NetFieldKind::Int32)
            | (NetFieldValue::Int64(_), NetFieldKind::Int64)
            | (NetFieldValue::Float32(_), NetFieldKind::Float32)
            | (NetFieldValue::Float64(_), NetFieldKind::Float64)
            | (NetFieldValue::String(_), NetFieldKind::String)
            | (NetFieldValue::Vector2 { .. }, NetFieldKind::Vector2)
            | (NetFieldValue::Point { .. }, NetFieldKind::Point)
            | (NetFieldValue::Color(_), NetFieldKind::Color)
            | (NetFieldValue::Nested(_), NetFieldKind::NestedFields { .. })
            | (NetFieldValue::Opaque(_), NetFieldKind::Opaque)
    )
}

const fn default_min_client_warp_interval_ms() -> u64 {
    DEFAULT_MIN_CLIENT_WARP_INTERVAL_MS
}

fn join_field_path(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}.{name}")
    }
}

fn saturating_f64_to_i64(val: f64) -> i64 {
    if val >= i64::MAX as f64 {
        i64::MAX
    } else if val <= i64::MIN as f64 {
        i64::MIN
    } else {
        val.trunc() as i64
    }
}

fn saturating_f64_to_u32(val: f64) -> u32 {
    if !val.is_finite() || val <= 0.0 {
        0
    } else if val >= f64::from(u32::MAX) {
        u32::MAX
    } else {
        val as u32
    }
}
