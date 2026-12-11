//! Priority-ordered event bus (`EventBus`) with 6 priorities (`Lowest..=Monitor`), cancellation,
//! payload modification, and strict read-only `Monitor` enforcement (`FR-08.1`).

use std::collections::BTreeMap;

use sdv_protocol::chat::LanguageCode;
use sdv_protocol::packets::FacingDirection;
use serde::{Deserialize, Serialize};
use valleyd_world::{FarmerId, LocationId, PersistedNetFieldsDelta, SessionId, WorldDate};

use crate::commands::CommandSender;

/// Six-level event dispatch priority matching `FR-08.1` (`Lowest` runs first, `Monitor` runs
/// last strictly as a read-only observer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventPriority {
    /// Earliest priority — runs first (e.g. pre-filtering, command interception).
    Lowest = 0,
    /// Low priority.
    Low = 1,
    /// Default priority for most plugins.
    Normal = 2,
    /// High priority.
    High = 3,
    /// Highest mutable priority — final authority to cancel, uncancel, or modify payload.
    Highest = 4,
    /// Strictly read-only observer running after all mutations; cancel/modify is forbidden.
    Monitor = 5,
}

/// Discriminant identifying each domain event channel inside [`EventBus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// Player authentication check prior to entering world state.
    PlayerAuth,
    /// Player completed handshake and joined the world.
    PlayerJoin,
    /// Player disconnected or was kicked from the world.
    PlayerLeave,
    /// Inbound `ChatMessage (10)`.
    ChatMessage,
    /// Inbound `WarpFarmer (5)` location transition request.
    PlayerWarp,
    /// Sanity-validated inbound `FarmerDelta (0)` prior to world mutation.
    FarmerDeltaValidate,
    /// Sanity-validated inbound `LocationDelta (6)` prior to world mutation.
    LocationDeltaValidate,
    /// Sanity-validated inbound `LocationMessage (7)` prior to AOI broadcast.
    LocationMessage,
    /// Authoritative player or shared wallet balance change.
    MoneyChange,
    /// Day transition lifecycle (`Starting` or `Completed`).
    DayTransition,
    /// Inbound SMAPI `ModMessage (254)`.
    SmapiModMessage,
    /// Command pre-processing before command lookup and argument parsing.
    CommandPreProcess,
}

/// Control action returned by `Plugin::on_event`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum EventOutcome {
    /// Leave cancellation state unchanged and proceed.
    Continue,
    /// Explicitly signals that the plugin modified the event payload.
    Modified,
    /// Cancels a cancelable event with a diagnostic reason (forbidden on [`EventPriority::Monitor`]).
    Cancel {
        /// Human-readable cancellation reason.
        reason: String,
    },
    /// Clears a previous cancellation set by an earlier priority (forbidden on `Monitor`).
    Uncancel,
}

/// Authentication hook payload (`EventKind::PlayerAuth`, cancelable & modifiable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayerAuthEvent {
    /// Current virtual timestamp (ms).
    pub now_ms: u64,
    /// Connecting transport session.
    pub session_id: SessionId,
    /// Target `FarmerId`.
    pub farmer_id: FarmerId,
    /// Optional authenticated account identifier.
    pub account_id: Option<String>,
    /// Requested display name.
    pub player_name: String,
    /// `true` if connected with SMAPI.
    pub is_smapi: bool,
    /// Reported SMAPI mod IDs (empty for vanilla clients).
    pub smapi_mod_ids: Vec<String>,
}

/// Player join payload (`EventKind::PlayerJoin`, cancelable & modifiable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayerJoinEvent {
    /// Current virtual timestamp (ms).
    pub now_ms: u64,
    /// Joined session ID.
    pub session_id: SessionId,
    /// Joined `FarmerId`.
    pub farmer_id: FarmerId,
    /// Sanitized display name.
    pub name: String,
    /// Initial authoritative location.
    pub location: LocationId,
    /// `true` if connected with SMAPI.
    pub is_smapi: bool,
    /// Optional join announcement message customizable by plugins.
    pub join_announcement: Option<String>,
}

/// Player leave notification (`EventKind::PlayerLeave`, non-cancelable, announcement modifiable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayerLeaveEvent {
    /// Current virtual timestamp (ms).
    pub now_ms: u64,
    /// Departed session ID.
    pub session_id: SessionId,
    /// Departed `FarmerId`.
    pub farmer_id: FarmerId,
    /// Last authoritative location occupied by the player.
    pub location: LocationId,
    /// Optional leave announcement message customizable by plugins.
    pub leave_announcement: Option<String>,
}

/// Inbound `ChatMessage (10)` payload (`EventKind::ChatMessage`, cancelable & modifiable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessageEvent {
    /// Current virtual timestamp (ms).
    pub now_ms: u64,
    /// Sender session ID.
    pub session_id: SessionId,
    /// Sender `FarmerId`.
    pub farmer_id: FarmerId,
    /// Target farmer ID, or `-1` (`PUBLIC_RECIPIENT_ID`) for broadcast.
    pub recipient_farmer_id: i64,
    /// Font/language code (`LanguageCode::Ru` is automatically enforced for Cyrillic).
    pub language: LanguageCode,
    /// Chat text body.
    pub message: String,
}

/// Inbound `WarpFarmer (5)` payload (`EventKind::PlayerWarp`, cancelable & modifiable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayerWarpEvent {
    /// Current virtual timestamp (ms).
    pub now_ms: u64,
    /// Warping session ID.
    pub session_id: SessionId,
    /// Warping `FarmerId`.
    pub farmer_id: FarmerId,
    /// Authoritative current location prior to warp.
    pub from_location: LocationId,
    /// Requested (or plugin-redirected) target location.
    pub to_location: LocationId,
    /// Destination tile X coordinate.
    pub tile_x: i32,
    /// Destination tile Y coordinate.
    pub tile_y: i32,
    /// Destination cardinal facing direction.
    pub facing: FacingDirection,
    /// Owner of the target interior instance, if any.
    pub target_owner: Option<FarmerId>,
}

/// Sanity-validated inbound `FarmerDelta (0)` (`EventKind::FarmerDeltaValidate`, cancelable &
/// modifiable).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FarmerDeltaValidateEvent {
    /// Current virtual timestamp (ms).
    pub now_ms: u64,
    /// Originating session ID.
    pub session_id: SessionId,
    /// Originating `FarmerId`.
    pub farmer_id: FarmerId,
    /// Authoritative current location.
    pub location: LocationId,
    /// Serializable lossless `NetFields` delta for `StardewValley.Farmer`.
    pub delta: PersistedNetFieldsDelta,
}

/// Sanity-validated inbound `LocationDelta (6)` (`EventKind::LocationDeltaValidate`, cancelable &
/// modifiable).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocationDeltaValidateEvent {
    /// Current virtual timestamp (ms).
    pub now_ms: u64,
    /// Originating session ID.
    pub session_id: SessionId,
    /// Originating `FarmerId`.
    pub farmer_id: FarmerId,
    /// Target authoritative location.
    pub location: LocationId,
    /// Optional owner of the target interior instance.
    pub location_owner: Option<FarmerId>,
    /// Serializable lossless `NetFields` delta for `StardewValley.GameLocation`.
    pub delta: PersistedNetFieldsDelta,
}

/// WIT-friendly representation of `sdv_protocol::packets::LocationMessagePayload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum LocationMessageData {
    /// Scoped location message body bound to the player's current location.
    Scoped {
        /// Payload bytes inside the scoped message.
        body: Vec<u8>,
    },
    /// Lossless raw fallback bytes.
    Raw {
        /// Raw wire bytes.
        bytes: Vec<u8>,
    },
}

/// Sanity-validated inbound `LocationMessage (7)` (`EventKind::LocationMessage`, cancelable &
/// modifiable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocationMessageEvent {
    /// Current virtual timestamp (ms).
    pub now_ms: u64,
    /// Originating session ID.
    pub session_id: SessionId,
    /// Originating `FarmerId`.
    pub farmer_id: FarmerId,
    /// Authoritative target location.
    pub location: LocationId,
    /// `is_structure` flag of the location.
    pub is_structure: bool,
    /// Scoped or raw payload bytes.
    pub payload: LocationMessageData,
}

/// Wallet balance mutation event (`EventKind::MoneyChange`, cancelable & modifiable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoneyChangeEvent {
    /// Current virtual timestamp (ms).
    pub now_ms: u64,
    /// Specific farmer wallet (`Some`) or shared team wallet (`None`).
    pub farmer_id: Option<FarmerId>,
    /// Balance prior to applying [`Self::delta`].
    pub previous_balance: i64,
    /// Signed balance change (may be modified by plugins).
    pub delta: i64,
    /// Domain reason label (e.g. `"shipping_bin"`, `"shop"`, `"plugin"`).
    pub reason: String,
}

impl MoneyChangeEvent {
    /// Computes the resulting balance `previous_balance.saturating_add(delta)`.
    #[must_use]
    pub const fn new_balance(&self) -> i64 {
        self.previous_balance.saturating_add(self.delta)
    }
}

/// Phase discriminator for [`DayTransitionEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DayTransitionEventPhase {
    /// Day barrier is about to lock (cancelable; `next_day_is_raining` modifiable).
    Starting,
    /// Day rollover completed and world advanced to `06:00` (notification only).
    Completed,
}

/// Day-transition lifecycle event (`EventKind::DayTransition`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayTransitionEvent {
    /// Current virtual timestamp (ms).
    pub now_ms: u64,
    /// Lifecycle phase (`Starting` or `Completed`).
    pub phase: DayTransitionEventPhase,
    /// Monotonic day barrier epoch.
    pub day_epoch: u64,
    /// Trigger reason label (e.g. `"pass_out"`, `"sleep_threshold"`, `"manual"`).
    pub trigger: String,
    /// Calendar date prior to rollover.
    pub from_date: WorldDate,
    /// New calendar date after rollover, if known.
    pub to_date: Option<WorldDate>,
    /// Weather flag (`isRaining`) scheduled for the new day.
    pub next_day_is_raining: bool,
    /// Sessions forcibly skipped at AFK timeout during completion.
    pub skipped_afk_sessions: Vec<SessionId>,
}

/// Inbound SMAPI `ModMessage (254)` event (`EventKind::SmapiModMessage`, cancelable & modifiable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmapiModMessageEvent {
    /// Current virtual timestamp (ms).
    pub now_ms: u64,
    /// Originating session ID.
    pub session_id: SessionId,
    /// Verified sender `FarmerId`.
    pub sender_farmer_id: FarmerId,
    /// Originating SMAPI mod identifier.
    pub from_mod_id: String,
    /// SMAPI channel / message type identifier.
    pub message_type: String,
    /// Target mod identifiers.
    pub to_mod_ids: Vec<String>,
    /// Target farmer identifiers.
    pub to_player_ids: Vec<FarmerId>,
    /// Opaque payload bytes.
    pub data: Vec<u8>,
}

/// Command pre-processing event (`EventKind::CommandPreProcess`, cancelable & modifiable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandPreProcessEvent {
    /// Current virtual timestamp (ms).
    pub now_ms: u64,
    /// Invoking sender.
    pub sender: CommandSender,
    /// Raw command string (may be rewritten by plugins prior to parsing).
    pub raw_command: String,
}

/// Unified serializable, WIT-friendly domain event dispatched across [`EventBus`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event_kind", content = "payload", rename_all = "snake_case")]
pub enum PluginEvent {
    /// [`PlayerAuthEvent`].
    PlayerAuth(PlayerAuthEvent),
    /// [`PlayerJoinEvent`].
    PlayerJoin(PlayerJoinEvent),
    /// [`PlayerLeaveEvent`].
    PlayerLeave(PlayerLeaveEvent),
    /// [`ChatMessageEvent`].
    ChatMessage(ChatMessageEvent),
    /// [`PlayerWarpEvent`].
    PlayerWarp(PlayerWarpEvent),
    /// [`FarmerDeltaValidateEvent`].
    FarmerDeltaValidate(FarmerDeltaValidateEvent),
    /// [`LocationDeltaValidateEvent`].
    LocationDeltaValidate(LocationDeltaValidateEvent),
    /// [`LocationMessageEvent`].
    LocationMessage(LocationMessageEvent),
    /// [`MoneyChangeEvent`].
    MoneyChange(MoneyChangeEvent),
    /// [`DayTransitionEvent`].
    DayTransition(DayTransitionEvent),
    /// [`SmapiModMessageEvent`].
    SmapiModMessage(SmapiModMessageEvent),
    /// [`CommandPreProcessEvent`].
    CommandPreProcess(CommandPreProcessEvent),
}

impl PluginEvent {
    /// Returns the [`EventKind`] discriminant of this event.
    #[must_use]
    pub const fn kind(&self) -> EventKind {
        match self {
            Self::PlayerAuth(_) => EventKind::PlayerAuth,
            Self::PlayerJoin(_) => EventKind::PlayerJoin,
            Self::PlayerLeave(_) => EventKind::PlayerLeave,
            Self::ChatMessage(_) => EventKind::ChatMessage,
            Self::PlayerWarp(_) => EventKind::PlayerWarp,
            Self::FarmerDeltaValidate(_) => EventKind::FarmerDeltaValidate,
            Self::LocationDeltaValidate(_) => EventKind::LocationDeltaValidate,
            Self::LocationMessage(_) => EventKind::LocationMessage,
            Self::MoneyChange(_) => EventKind::MoneyChange,
            Self::DayTransition(_) => EventKind::DayTransition,
            Self::SmapiModMessage(_) => EventKind::SmapiModMessage,
            Self::CommandPreProcess(_) => EventKind::CommandPreProcess,
        }
    }

    /// Returns `true` if listeners on `Lowest..=Highest` may cancel this event.
    #[must_use]
    pub const fn is_cancelable(&self) -> bool {
        match self {
            Self::PlayerLeave(_) => false,
            Self::DayTransition(d) => matches!(d.phase, DayTransitionEventPhase::Starting),
            Self::PlayerAuth(_)
            | Self::PlayerJoin(_)
            | Self::ChatMessage(_)
            | Self::PlayerWarp(_)
            | Self::FarmerDeltaValidate(_)
            | Self::LocationDeltaValidate(_)
            | Self::LocationMessage(_)
            | Self::MoneyChange(_)
            | Self::SmapiModMessage(_)
            | Self::CommandPreProcess(_) => true,
        }
    }

    /// Returns the virtual timestamp `now_ms` carried by this event.
    #[must_use]
    pub const fn now_ms(&self) -> u64 {
        match self {
            Self::PlayerAuth(e) => e.now_ms,
            Self::PlayerJoin(e) => e.now_ms,
            Self::PlayerLeave(e) => e.now_ms,
            Self::ChatMessage(e) => e.now_ms,
            Self::PlayerWarp(e) => e.now_ms,
            Self::FarmerDeltaValidate(e) => e.now_ms,
            Self::LocationDeltaValidate(e) => e.now_ms,
            Self::LocationMessage(e) => e.now_ms,
            Self::MoneyChange(e) => e.now_ms,
            Self::DayTransition(e) => e.now_ms,
            Self::SmapiModMessage(e) => e.now_ms,
            Self::CommandPreProcess(e) => e.now_ms,
        }
    }
}

/// Single registered event subscription stored in [`EventBus`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventSubscription {
    /// Owning plugin identifier.
    pub plugin_id: String,
    /// Subscribed event kind.
    pub kind: EventKind,
    /// Dispatch priority (`Lowest..=Monitor`).
    pub priority: EventPriority,
    /// When `true`, skipped if an earlier listener already cancelled the event.
    pub ignore_cancelled: bool,
    /// Monotonic registration sequence ensuring deterministic ordering within one priority.
    pub registration_seq: u64,
}

/// Summary report returned after dispatching a [`PluginEvent`] through [`crate::PluginManager`].
#[derive(Debug, Clone, PartialEq)]
pub struct EventDispatchReport {
    /// Final event payload (including any accepted mutations from `Lowest..=Highest`).
    pub event: PluginEvent,
    /// `true` if the event ended in a cancelled state.
    pub cancelled: bool,
    /// Cancellation reason supplied by the cancelling plugin, if cancelled.
    pub cancel_reason: Option<String>,
    /// `true` if at least one `Lowest..=Highest` listener modified the event payload.
    pub modified: bool,
    /// Number of listener callbacks actually invoked.
    pub handlers_invoked: usize,
    /// Number of listener callbacks that returned an isolated `Err`.
    pub handler_errors: usize,
    /// Number of `Monitor`-priority listeners whose illegal cancel/modify attempts were rejected.
    pub monitor_violations: usize,
}

/// Deterministic subscription table backing [`crate::PluginManager`] event dispatch (`FR-08.1`).
#[derive(Debug, Clone, Default)]
pub struct EventBus {
    next_seq: u64,
    by_kind: BTreeMap<EventKind, Vec<EventSubscription>>,
}

impl EventBus {
    /// Creates an empty [`EventBus`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an event listener for `plugin_id` at `(kind, priority)` in deterministic order.
    pub fn subscribe(
        &mut self,
        plugin_id: &str,
        kind: EventKind,
        priority: EventPriority,
        ignore_cancelled: bool,
    ) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        let effective_ignore = if priority == EventPriority::Monitor {
            false
        } else {
            ignore_cancelled
        };
        let list = self.by_kind.entry(kind).or_default();
        list.push(EventSubscription {
            plugin_id: plugin_id.to_owned(),
            kind,
            priority,
            ignore_cancelled: effective_ignore,
            registration_seq: seq,
        });
        list.sort_by_key(|sub| (sub.priority, sub.registration_seq));
        seq
    }

    /// Removes a single event subscription owned by `plugin_id` with `registration_seq`.
    pub fn unsubscribe(&mut self, plugin_id: &str, registration_seq: u64) -> bool {
        for list in self.by_kind.values_mut() {
            let before = list.len();
            list.retain(|sub| {
                !(sub.plugin_id == plugin_id && sub.registration_seq == registration_seq)
            });
            if list.len() != before {
                return true;
            }
        }
        false
    }

    /// Removes all event subscriptions owned by `plugin_id`.
    pub fn unsubscribe_plugin(&mut self, plugin_id: &str) -> usize {
        let mut removed = 0usize;
        for list in self.by_kind.values_mut() {
            let before = list.len();
            list.retain(|sub| sub.plugin_id != plugin_id);
            removed = removed.saturating_add(before.saturating_sub(list.len()));
        }
        removed
    }

    /// Returns an ordered slice of subscriptions for `kind` sorted by `(priority, registration_seq)`.
    #[must_use]
    pub fn subscriptions(&self, kind: EventKind) -> &[EventSubscription] {
        self.by_kind.get(&kind).map_or(&[], Vec::as_slice)
    }

    /// Returns total number of active subscriptions across all event kinds.
    #[must_use]
    pub fn subscription_count(&self) -> usize {
        self.by_kind.values().map(Vec::len).sum()
    }
}
