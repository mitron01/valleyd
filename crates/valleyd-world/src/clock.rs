//! Deterministic virtual [`WorldClock`] and Stardew Valley calendar (`FR-04.3`).
//!
//! Operates strictly on explicit virtual time (`dt_ms: u64`) with zero system clock calls.
//! Supports configurable 10-minute tick duration (for slower RP days), auto-pause when zero
//! active players are online, manual admin pause, day rollover (`28 -> 1` across seasons/years),
//! and `WorldDelta (12)` emission via [`ProtocolSchema`] and [`NetFieldsDeltaCodec`].

use sdv_protocol::envelope::{MessageType, OutgoingMessage};
use sdv_protocol::handshake::Season;
use sdv_protocol::netcode::{NetFieldKind, NetFieldValue, NetFieldsDelta, NetFieldsDeltaCodec};
use sdv_protocol::schema::ProtocolSchema;
use serde::{Deserialize, Serialize};

use crate::error::WorldError;
use crate::snapshot::WorldClockSnapshot;
use crate::types::FarmerId;

/// Vanilla Stardew Valley real-time duration of one 10-minute in-game tick (`7_000 ms`).
pub const DEFAULT_TEN_MINUTE_TICK_MS: u64 = 7_000;

/// Minimum allowed real-time duration of a 10-minute in-game tick (`100 ms`).
pub const MIN_TEN_MINUTE_TICK_MS: u64 = 100;

/// Maximum allowed real-time duration of a 10-minute in-game tick (`1` hour).
pub const MAX_TEN_MINUTE_TICK_MS: u64 = 3_600_000;

/// Start-of-day Stardew Valley `timeOfDay` (`06:00`).
pub const START_OF_DAY_TIME: i32 = 600;

/// Pass-out Stardew Valley `timeOfDay` (`02:00` / `2600`), where the clock pauses awaiting new-day
/// coordination.
pub const PASS_OUT_TIME: i32 = 2600;

/// Number of days in every Stardew Valley season (`1..=28`).
pub const DAYS_PER_SEASON: i32 = 28;

/// Fully qualified CLR type name for `NetWorldState` in [`ProtocolSchema`].
pub const NET_WORLD_STATE_TYPE: &str = "StardewValley.Network.NetWorldState";

/// Total 10-minute ticks between `06:00` (`600`) and `02:00` (`2600`): `20 hours * 6 = 120`.
const TOTAL_TICKS_PER_DAY: u32 = 120;

/// Returns `true` if `time_of_day` is a valid Stardew Valley `HHMM` timestamp (`600..=2600`,
/// multiple of `10`, minutes in `00..=50`).
#[must_use]
pub const fn is_valid_time_of_day(time_of_day: i32) -> bool {
    time_of_day >= START_OF_DAY_TIME
        && time_of_day <= PASS_OUT_TIME
        && time_of_day % 10 == 0
        && (time_of_day % 100) < 60
}

/// Formats a Stardew Valley `timeOfDay` value into `HH:MM` (24-hour wrap for `2400..=2600`, e.g.
/// `600 -> "06:00"`, `2400 -> "00:00"`, `2600 -> "02:00"`).
#[must_use]
pub fn format_time_of_day(time_of_day: i32) -> String {
    let clamped = time_of_day.clamp(0, 2959);
    let hours = (clamped / 100) % 24;
    let minutes = (clamped % 100).clamp(0, 59);
    format!("{hours:02}:{minutes:02}")
}

/// Converts a valid `time_of_day` (`600..=2600`) into its zero-based 10-minute tick index
/// (`0..=120`).
const fn time_to_tick_index(time_of_day: i32) -> u32 {
    let hours_since_six = (time_of_day / 100) - 6;
    let ten_min_slot = (time_of_day % 100) / 10;
    (hours_since_six * 6 + ten_min_slot) as u32
}

/// Converts a zero-based 10-minute tick index (`0..=120`) back to Stardew Valley `timeOfDay`.
const fn tick_index_to_time(tick_index: u32) -> i32 {
    let clamped = if tick_index > TOTAL_TICKS_PER_DAY {
        TOTAL_TICKS_PER_DAY
    } else {
        tick_index
    };
    let hours = 6 + (clamped / 6) as i32;
    let minutes = (clamped % 6) as i32 * 10;
    hours * 100 + minutes
}

/// Canonical Stardew Valley calendar date (`year >= 1`, canonical [`Season`], `day_of_month 1..=28`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WorldDate {
    /// Current year (`1..`).
    pub year: i32,
    /// Current canonical season (`Spring`, `Summer`, `Fall`, or `Winter`).
    pub season: Season,
    /// Current day of season (`1..=28`).
    pub day_of_month: i32,
}

impl Default for WorldDate {
    fn default() -> Self {
        Self {
            year: 1,
            season: Season::Spring,
            day_of_month: 1,
        }
    }
}

impl WorldDate {
    /// Validates and constructs a [`WorldDate`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidYear`], [`WorldError::InvalidSeason`], or
    /// [`WorldError::InvalidDayOfMonth`] if any component is out of range.
    pub fn new(year: i32, season: Season, day_of_month: i32) -> Result<Self, WorldError> {
        if year < 1 {
            return Err(WorldError::InvalidYear(year));
        }
        if matches!(season, Season::Unknown(_)) {
            return Err(WorldError::InvalidSeason(season));
        }
        if !(1..=DAYS_PER_SEASON).contains(&day_of_month) {
            return Err(WorldError::InvalidDayOfMonth(day_of_month));
        }
        Ok(Self {
            year,
            season,
            day_of_month,
        })
    }

    /// Advances the calendar by one day, rolling over seasons (`28 -> 1`) and years
    /// (`Winter 28 -> Spring 1`).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidYear`] if advancing past `Winter 28` would overflow `i32::MAX`.
    pub fn advance_day(&mut self) -> Result<DayRollover, WorldError> {
        let previous_date = *self;
        if self.day_of_month < DAYS_PER_SEASON {
            self.day_of_month += 1;
            return Ok(DayRollover {
                previous_date,
                new_date: *self,
                season_changed: false,
                year_changed: false,
            });
        }

        let (next_season, year_changed) = match self.season {
            Season::Spring => (Season::Summer, false),
            Season::Summer => (Season::Fall, false),
            Season::Fall => (Season::Winter, false),
            Season::Winter => (Season::Spring, true),
            Season::Unknown(raw) => return Err(WorldError::InvalidSeason(Season::Unknown(raw))),
        };

        let next_year = if year_changed {
            self.year
                .checked_add(1)
                .ok_or(WorldError::InvalidYear(self.year))?
        } else {
            self.year
        };

        self.year = next_year;
        self.season = next_season;
        self.day_of_month = 1;

        Ok(DayRollover {
            previous_date,
            new_date: *self,
            season_changed: true,
            year_changed,
        })
    }
}

/// Summary returned by [`WorldDate::advance_day`] and [`WorldClock::start_new_day`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayRollover {
    /// Calendar date before transitioning.
    pub previous_date: WorldDate,
    /// Calendar date after transitioning.
    pub new_date: WorldDate,
    /// `true` if the transition moved to a new season.
    pub season_changed: bool,
    /// `true` if the transition rolled over from `Winter 28` to `Spring 1` of the next year.
    pub year_changed: bool,
}

/// Configuration for [`WorldClock`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldClockConfig {
    /// Real-time duration (ms) of one 10-minute in-game tick (default `7_000 ms`).
    pub ten_minute_tick_ms: u64,
    /// Automatically pause clock progression when zero active players are online (default `true`).
    pub auto_pause_when_empty: bool,
    /// Initial world calendar date (default `Year 1, Spring, Day 1`).
    pub initial_date: WorldDate,
    /// Initial Stardew Valley `timeOfDay` (default `600` = `06:00`).
    pub initial_time_of_day: i32,
    /// Initial weather flag (`isRaining`, default `false`).
    pub initial_is_raining: bool,
    /// Stable world identifier (`NetWorldState.uniqueIdForThisGame`, default `1`).
    pub unique_id_for_this_game: i64,
}

impl Default for WorldClockConfig {
    fn default() -> Self {
        Self {
            ten_minute_tick_ms: DEFAULT_TEN_MINUTE_TICK_MS,
            auto_pause_when_empty: true,
            initial_date: WorldDate::default(),
            initial_time_of_day: START_OF_DAY_TIME,
            initial_is_raining: false,
            unique_id_for_this_game: 1,
        }
    }
}

impl WorldClockConfig {
    /// Sets a custom real-time duration (ms) for each 10-minute in-game tick.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `ms` is outside
    /// `[MIN_TEN_MINUTE_TICK_MS, MAX_TEN_MINUTE_TICK_MS]`.
    pub fn with_ten_minute_tick_ms(mut self, ms: u64) -> Result<Self, WorldError> {
        validate_ten_minute_tick_ms(ms)?;
        self.ten_minute_tick_ms = ms;
        Ok(self)
    }

    /// Sets the 10-minute tick duration as an integer slowdown multiplier over vanilla `7_000 ms`
    /// (e.g. `2` → `14_000 ms`, `4` → `28_000 ms`).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `factor == 0` or the resulting duration exceeds
    /// [`MAX_TEN_MINUTE_TICK_MS`].
    pub fn with_slowdown_factor(self, factor: u32) -> Result<Self, WorldError> {
        if factor == 0 {
            return Err(WorldError::InvalidConfig {
                field: "slowdown_factor",
                reason: "slowdown factor must be >= 1".to_owned(),
            });
        }
        let ms = DEFAULT_TEN_MINUTE_TICK_MS
            .checked_mul(u64::from(factor))
            .ok_or_else(|| WorldError::InvalidConfig {
                field: "slowdown_factor",
                reason: "slowdown factor overflowed u64".to_owned(),
            })?;
        self.with_ten_minute_tick_ms(ms)
    }

    /// Enables or disables automatic pausing when zero active players are online.
    #[must_use]
    pub const fn with_auto_pause(mut self, enabled: bool) -> Self {
        self.auto_pause_when_empty = enabled;
        self
    }

    /// Overrides the initial calendar date.
    #[must_use]
    pub const fn with_initial_date(mut self, date: WorldDate) -> Self {
        self.initial_date = date;
        self
    }

    /// Overrides the initial `timeOfDay`.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidTimeOfDay`] if `time_of_day` is invalid.
    pub fn with_initial_time_of_day(mut self, time_of_day: i32) -> Result<Self, WorldError> {
        if !is_valid_time_of_day(time_of_day) {
            return Err(WorldError::InvalidTimeOfDay(time_of_day));
        }
        self.initial_time_of_day = time_of_day;
        Ok(self)
    }

    /// Overrides the initial `isRaining` state.
    #[must_use]
    pub const fn with_initial_is_raining(mut self, is_raining: bool) -> Self {
        self.initial_is_raining = is_raining;
        self
    }

    /// Overrides `uniqueIdForThisGame`.
    #[must_use]
    pub const fn with_unique_id_for_this_game(mut self, id: i64) -> Self {
        self.unique_id_for_this_game = id;
        self
    }

    /// Validates all configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError`] on invalid tick duration, date, or time of day.
    pub fn validate(&self) -> Result<(), WorldError> {
        validate_ten_minute_tick_ms(self.ten_minute_tick_ms)?;
        let _ = WorldDate::new(
            self.initial_date.year,
            self.initial_date.season,
            self.initial_date.day_of_month,
        )?;
        if !is_valid_time_of_day(self.initial_time_of_day) {
            return Err(WorldError::InvalidTimeOfDay(self.initial_time_of_day));
        }
        Ok(())
    }
}

/// Reason why [`WorldClock`] did not advance during a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClockPauseReason {
    /// Paused explicitly by an administrator or plugin.
    Manual,
    /// Auto-paused because zero active players are online (`auto_pause_when_empty == true`).
    NoActivePlayers,
    /// Reached `2600` (`02:00`); waiting for explicit day transition (`start_new_day`).
    PassOutTimeReached,
}

/// Deterministic outcome of a single [`WorldClock::advance`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockStepOutcome {
    /// Number of 10-minute in-game ticks advanced during this call.
    pub ticks_advanced: u32,
    /// In-game `timeOfDay` prior to this step.
    pub previous_time_of_day: i32,
    /// In-game `timeOfDay` after this step.
    pub current_time_of_day: i32,
    /// `true` iff this step transitioned into `PASS_OUT_TIME` (`2600`).
    pub reached_pass_out: bool,
    /// Active pause reason after this step, if the clock is currently paused.
    pub paused_reason: Option<ClockPauseReason>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct WorldStateDirty {
    year: bool,
    current_season: bool,
    day_of_month: bool,
    time_of_day: bool,
    is_raining: bool,
    unique_id_for_this_game: bool,
}

impl WorldStateDirty {
    const fn is_empty(self) -> bool {
        !self.year
            && !self.current_season
            && !self.day_of_month
            && !self.time_of_day
            && !self.is_raining
            && !self.unique_id_for_this_game
    }

    const fn all() -> Self {
        Self {
            year: true,
            current_season: true,
            day_of_month: true,
            time_of_day: true,
            is_raining: true,
            unique_id_for_this_game: true,
        }
    }
}

/// Deterministic Stardew Valley virtual clock and `NetWorldState` dirty tracker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldClock {
    config: WorldClockConfig,
    date: WorldDate,
    time_of_day: i32,
    is_raining: bool,
    unique_id_for_this_game: i64,
    manual_paused: bool,
    accumulated_ms: u64,
    dirty: WorldStateDirty,
}

impl WorldClock {
    /// Creates a new validated [`WorldClock`] with clean initial dirty flags.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError`] if `config` violates any clock or calendar invariant.
    pub fn new(config: WorldClockConfig) -> Result<Self, WorldError> {
        config.validate()?;
        Ok(Self {
            date: config.initial_date,
            time_of_day: config.initial_time_of_day,
            is_raining: config.initial_is_raining,
            unique_id_for_this_game: config.unique_id_for_this_game,
            manual_paused: false,
            accumulated_ms: 0,
            dirty: WorldStateDirty::default(),
            config,
        })
    }

    /// Returns the active [`WorldClockConfig`].
    #[must_use]
    pub const fn config(&self) -> &WorldClockConfig {
        &self.config
    }

    /// Returns the current [`WorldDate`].
    #[must_use]
    pub const fn date(&self) -> WorldDate {
        self.date
    }

    /// Returns the current Stardew Valley `timeOfDay` (`600..=2600`).
    #[must_use]
    pub const fn time_of_day(&self) -> i32 {
        self.time_of_day
    }

    /// Returns whether it is currently raining (`NetWorldState.isRaining`).
    #[must_use]
    pub const fn is_raining(&self) -> bool {
        self.is_raining
    }

    /// Returns `NetWorldState.uniqueIdForThisGame`.
    #[must_use]
    pub const fn unique_id_for_this_game(&self) -> i64 {
        self.unique_id_for_this_game
    }

    /// Returns `true` if manual admin pause is active.
    #[must_use]
    pub const fn is_manually_paused(&self) -> bool {
        self.manual_paused
    }

    /// Returns accumulated virtual milliseconds toward the next 10-minute tick.
    #[must_use]
    pub const fn accumulated_ms(&self) -> u64 {
        self.accumulated_ms
    }

    /// Returns the active [`ClockPauseReason`] given `active_players`, or `None` if ticking.
    #[must_use]
    pub const fn pause_reason(&self, active_players: usize) -> Option<ClockPauseReason> {
        if self.manual_paused {
            Some(ClockPauseReason::Manual)
        } else if self.config.auto_pause_when_empty && active_players == 0 {
            Some(ClockPauseReason::NoActivePlayers)
        } else if self.time_of_day >= PASS_OUT_TIME {
            Some(ClockPauseReason::PassOutTimeReached)
        } else {
            None
        }
    }

    /// Returns the remaining virtual milliseconds until the next 10-minute tick, or `None` if the
    /// clock is currently paused.
    #[must_use]
    pub const fn ms_until_next_tick(&self, active_players: usize) -> Option<u64> {
        if self.pause_reason(active_players).is_some() {
            return None;
        }
        Some(
            self.config
                .ten_minute_tick_ms
                .saturating_sub(self.accumulated_ms),
        )
    }

    /// Advances the clock by `dt_ms` virtual milliseconds in `O(1)` time.
    ///
    /// Does not accumulate time while paused (manual pause, `auto_pause_when_empty` with
    /// `active_players == 0`, or already at `PASS_OUT_TIME`).
    pub fn advance(&mut self, dt_ms: u64, active_players: usize) -> ClockStepOutcome {
        let previous_time_of_day = self.time_of_day;
        if let Some(reason) = self.pause_reason(active_players) {
            return ClockStepOutcome {
                ticks_advanced: 0,
                previous_time_of_day,
                current_time_of_day: self.time_of_day,
                reached_pass_out: false,
                paused_reason: Some(reason),
            };
        }

        let tick_ms = self.config.ten_minute_tick_ms;
        let current_idx = time_to_tick_index(self.time_of_day);
        let remaining_ticks = TOTAL_TICKS_PER_DAY.saturating_sub(current_idx);

        // Compute ticks in O(1) without overflowing `accumulated_ms + dt_ms`.
        let dt_ticks = dt_ms / tick_ms;
        let dt_rem = dt_ms % tick_ms;
        let (carry_tick, rem_after_carry) = match self.accumulated_ms.checked_add(dt_rem) {
            Some(sum) if sum >= tick_ms => (1u64, sum - tick_ms),
            Some(sum) => (0u64, sum),
            None => (1u64, 0u64),
        };
        let total_ticks = dt_ticks.saturating_add(carry_tick);
        let actual_steps = total_ticks.min(u64::from(remaining_ticks)) as u32;

        if actual_steps > 0 {
            let new_idx = current_idx + actual_steps;
            self.time_of_day = tick_index_to_time(new_idx);
            self.dirty.time_of_day = true;
        }

        let reached_pass_out =
            self.time_of_day >= PASS_OUT_TIME && previous_time_of_day < PASS_OUT_TIME;
        if self.time_of_day >= PASS_OUT_TIME {
            self.accumulated_ms = 0;
        } else {
            self.accumulated_ms = rem_after_carry;
        }

        ClockStepOutcome {
            ticks_advanced: actual_steps,
            previous_time_of_day,
            current_time_of_day: self.time_of_day,
            reached_pass_out,
            paused_reason: self.pause_reason(active_players),
        }
    }

    /// Manually pauses or resumes the clock. Returns `true` if the pause state changed.
    pub fn set_paused(&mut self, paused: bool) -> bool {
        if self.manual_paused == paused {
            return false;
        }
        self.manual_paused = paused;
        true
    }

    /// Dynamically updates the 10-minute tick duration, clamping `accumulated_ms` below the new
    /// interval to prevent an immediate unexpected jump.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `ms` is out of the valid range.
    pub fn set_ten_minute_tick_ms(&mut self, ms: u64) -> Result<(), WorldError> {
        validate_ten_minute_tick_ms(ms)?;
        self.config.ten_minute_tick_ms = ms;
        self.accumulated_ms = self.accumulated_ms.min(ms.saturating_sub(1));
        Ok(())
    }

    /// Sets `timeOfDay` explicitly (admin command), resetting the fractional tick accumulator.
    /// Returns `true` if `timeOfDay` changed.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidTimeOfDay`] if `time_of_day` is invalid.
    pub fn set_time_of_day(&mut self, time_of_day: i32) -> Result<bool, WorldError> {
        if !is_valid_time_of_day(time_of_day) {
            return Err(WorldError::InvalidTimeOfDay(time_of_day));
        }
        self.accumulated_ms = 0;
        if self.time_of_day == time_of_day {
            return Ok(false);
        }
        self.time_of_day = time_of_day;
        self.dirty.time_of_day = true;
        Ok(true)
    }

    /// Sets the calendar date explicitly (admin command). Returns `true` if any date field changed.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError`] if `date` violates calendar invariants.
    pub fn set_date(&mut self, date: WorldDate) -> Result<bool, WorldError> {
        let validated = WorldDate::new(date.year, date.season, date.day_of_month)?;
        let mut changed = false;
        if self.date.year != validated.year {
            self.date.year = validated.year;
            self.dirty.year = true;
            changed = true;
        }
        if self.date.season != validated.season {
            self.date.season = validated.season;
            self.dirty.current_season = true;
            changed = true;
        }
        if self.date.day_of_month != validated.day_of_month {
            self.date.day_of_month = validated.day_of_month;
            self.dirty.day_of_month = true;
            changed = true;
        }
        Ok(changed)
    }

    /// Sets weather (`isRaining`). Returns `true` if the value changed.
    pub fn set_raining(&mut self, is_raining: bool) -> bool {
        if self.is_raining == is_raining {
            return false;
        }
        self.is_raining = is_raining;
        self.dirty.is_raining = true;
        true
    }

    /// Transitions the clock to `06:00` of the next day with `is_raining_tomorrow`, rolling over
    /// seasons and years as needed.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidYear`] on `i32::MAX` year overflow.
    pub fn start_new_day(&mut self, is_raining_tomorrow: bool) -> Result<DayRollover, WorldError> {
        let rollover = self.date.advance_day()?;
        self.dirty.day_of_month = true;
        if rollover.season_changed {
            self.dirty.current_season = true;
        }
        if rollover.year_changed {
            self.dirty.year = true;
        }
        if self.time_of_day != START_OF_DAY_TIME {
            self.time_of_day = START_OF_DAY_TIME;
            self.dirty.time_of_day = true;
        }
        if self.is_raining != is_raining_tomorrow {
            self.is_raining = is_raining_tomorrow;
            self.dirty.is_raining = true;
        }
        self.accumulated_ms = 0;
        Ok(rollover)
    }

    /// Returns `true` if any `NetWorldState` field has unsynced changes.
    #[must_use]
    pub const fn has_dirty_world_state(&self) -> bool {
        !self.dirty.is_empty()
    }

    /// Builds a [`NetFieldsDelta`] containing only dirty `NetWorldState` fields and clears dirty
    /// flags atomically on success.
    ///
    /// Provisional (Stardew Valley 1.6.15): field names (`year`, `currentSeason`, `dayOfMonth`,
    /// `timeOfDay`, `isRaining`, `uniqueIdForThisGame`) follow `ProtocolSchema` (`NetWorldState`)
    /// and adapt `currentSeason` to either `NetString` or `NetInt`/`NetEnum`; requires live
    /// verification Gate L1.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::Netcode`] or [`WorldError::SchemaMismatch`] if `schema` lacks
    /// `NetWorldState` or expected fields. Dirty flags remain set on error.
    pub fn take_world_delta(
        &mut self,
        schema: &ProtocolSchema,
    ) -> Result<Option<NetFieldsDelta>, WorldError> {
        if self.dirty.is_empty() {
            return Ok(None);
        }
        let delta = self.build_delta_for_mask(schema, self.dirty)?;
        self.dirty = WorldStateDirty::default();
        Ok(Some(delta))
    }

    /// Builds a full [`NetFieldsDelta`] containing every modeled `NetWorldState` field.
    ///
    /// Provisional (Stardew Valley 1.6.15): requires live verification Gate L1.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::Netcode`] or [`WorldError::SchemaMismatch`] on schema mismatch.
    pub fn build_full_world_delta(
        &self,
        schema: &ProtocolSchema,
    ) -> Result<NetFieldsDelta, WorldError> {
        self.build_delta_for_mask(schema, WorldStateDirty::all())
    }

    /// Encodes a `NetWorldState` [`NetFieldsDelta`] into a `WorldDelta (12)` [`OutgoingMessage`].
    ///
    /// Provisional (Stardew Valley 1.6.15): wire framing is delegated to `delta_codec`; requires
    /// live verification Gate L1.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::Netcode`] if encoding fails.
    pub fn encode_world_delta_envelope(
        &self,
        schema: &ProtocolSchema,
        delta_codec: &impl NetFieldsDeltaCodec,
        source_farmer_id: FarmerId,
        delta: &NetFieldsDelta,
    ) -> Result<OutgoingMessage, WorldError> {
        let payload = delta_codec.encode_delta_to_bytes(schema, delta)?;
        Ok(OutgoingMessage::new(
            MessageType::WorldDelta,
            source_farmer_id.0,
            payload,
        ))
    }

    pub(crate) const fn to_snapshot(&self, next_day_is_raining: bool) -> WorldClockSnapshot {
        WorldClockSnapshot {
            date: self.date,
            time_of_day: self.time_of_day,
            is_raining: self.is_raining,
            next_day_is_raining,
            manual_paused: self.manual_paused,
            accumulated_ms: self.accumulated_ms,
            ten_minute_tick_ms: self.config.ten_minute_tick_ms,
            auto_pause_when_empty: self.config.auto_pause_when_empty,
        }
    }

    pub(crate) fn from_snapshot(
        snap: WorldClockSnapshot,
        unique_id_for_this_game: i64,
    ) -> Result<Self, WorldError> {
        let config = WorldClockConfig {
            ten_minute_tick_ms: snap.ten_minute_tick_ms,
            auto_pause_when_empty: snap.auto_pause_when_empty,
            initial_date: snap.date,
            initial_time_of_day: snap.time_of_day,
            initial_is_raining: snap.is_raining,
            unique_id_for_this_game,
        };
        config.validate()?;
        if snap.accumulated_ms >= snap.ten_minute_tick_ms {
            return Err(WorldError::Snapshot(format!(
                "clock accumulated_ms ({}) must be < ten_minute_tick_ms ({})",
                snap.accumulated_ms, snap.ten_minute_tick_ms
            )));
        }
        Ok(Self {
            date: snap.date,
            time_of_day: snap.time_of_day,
            is_raining: snap.is_raining,
            unique_id_for_this_game,
            manual_paused: snap.manual_paused,
            accumulated_ms: snap.accumulated_ms,
            dirty: WorldStateDirty::default(),
            config,
        })
    }

    fn build_delta_for_mask(
        &self,
        schema: &ProtocolSchema,
        mask: WorldStateDirty,
    ) -> Result<NetFieldsDelta, WorldError> {
        let type_schema = schema
            .find_net_fields_type(NET_WORLD_STATE_TYPE)
            .ok_or_else(|| {
                WorldError::SchemaMismatch(format!(
                    "ProtocolSchema is missing `{NET_WORLD_STATE_TYPE}`"
                ))
            })?;

        let mut delta = NetFieldsDelta::new(type_schema.type_name.clone());
        if mask.year {
            delta.set_field(schema, "year", NetFieldValue::Int32(self.date.year))?;
        }
        if mask.current_season {
            let season_val = season_field_value(schema, type_schema, self.date.season)?;
            delta.set_field(schema, "currentSeason", season_val)?;
        }
        if mask.day_of_month {
            delta.set_field(
                schema,
                "dayOfMonth",
                NetFieldValue::Int32(self.date.day_of_month),
            )?;
        }
        if mask.time_of_day {
            delta.set_field(schema, "timeOfDay", NetFieldValue::Int32(self.time_of_day))?;
        }
        if mask.is_raining {
            delta.set_field(schema, "isRaining", NetFieldValue::Bool(self.is_raining))?;
        }
        if mask.unique_id_for_this_game {
            delta.set_field(
                schema,
                "uniqueIdForThisGame",
                NetFieldValue::Int64(self.unique_id_for_this_game),
            )?;
        }
        Ok(delta)
    }
}

fn season_field_value(
    schema: &ProtocolSchema,
    type_schema: &sdv_protocol::schema::NetFieldsTypeSchema,
    season: Season,
) -> Result<NetFieldValue, WorldError> {
    let Some(entry) = type_schema
        .registered_fields
        .iter()
        .find(|f| f.name == "currentSeason")
    else {
        return Err(WorldError::SchemaMismatch(format!(
            "`{NET_WORLD_STATE_TYPE}` is missing `currentSeason` field"
        )));
    };
    match NetFieldKind::from_entry_in_type(type_schema, entry, schema) {
        NetFieldKind::Int32 => Ok(NetFieldValue::Int32(season.to_wire())),
        NetFieldKind::String => Ok(NetFieldValue::String(season.as_str().to_owned())),
        other => Err(WorldError::SchemaMismatch(format!(
            "unsupported `currentSeason` NetFieldKind: {other:?}"
        ))),
    }
}

fn validate_ten_minute_tick_ms(ms: u64) -> Result<(), WorldError> {
    if !(MIN_TEN_MINUTE_TICK_MS..=MAX_TEN_MINUTE_TICK_MS).contains(&ms) {
        return Err(WorldError::InvalidConfig {
            field: "ten_minute_tick_ms",
            reason: format!(
                "must be within {MIN_TEN_MINUTE_TICK_MS}..={MAX_TEN_MINUTE_TICK_MS} ms (got {ms})"
            ),
        });
    }
    Ok(())
}
