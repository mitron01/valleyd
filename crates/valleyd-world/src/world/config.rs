//! Configuration and bundled wire codecs for [`super::World`].

use std::collections::BTreeSet;

use sdv_protocol::TARGET_GAME_VERSION;
use sdv_protocol::chat::ProvisionalV16ChatCodec;
use sdv_protocol::handshake::{
    DEFAULT_MAX_DISCOVERY_PROTOCOL_BYTES, HandshakeCodecs, LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS,
    ServerHandshakeConfig, SmapiHandshakePolicy,
};
use sdv_protocol::netcode::ProvisionalV16NetFieldsDeltaCodec;
use sdv_protocol::packets::{
    DaySyncCodecs, ProvisionalV16LocationDeltaCodec, ProvisionalV16LocationMessageCodec,
    ProvisionalV16WarpFarmerCodec,
};
use sdv_protocol::smapi::ProvisionalV16SmapiMessageCodec;
use serde::{Deserialize, Serialize};

use crate::clock::WorldClockConfig;
use crate::day_sync::DaySyncConfig;
use crate::error::WorldError;
use crate::host::{TeamWalletConfig, VirtualHostConfig};
use crate::location::{DEFAULT_MAX_INTERIOR_INSTANCES, MAX_CONFIGURABLE_INTERIOR_INSTANCES};
use crate::player::SlotConfig;
use crate::snapshot::{DEFAULT_WORLD_ID, validate_world_id, validate_world_name};
use crate::types::{LocationDefinition, LocationId};
use crate::validation::DeltaValidationConfig;

/// Default public spawn location name for newly joining players.
pub const DEFAULT_SPAWN_LOCATION: &str = "Farm";

/// Default server display name advertised in `DiscoveryResponse (137)`.
pub const DEFAULT_SERVER_NAME: &str = "valleyd";

/// Full configuration for creating an authoritative [`super::World`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldConfig {
    /// Stable persistent world identifier in `StorageBackend` (default `"default"`).
    #[serde(default = "default_world_id")]
    pub world_id: String,
    /// Expected and advertised Stardew Valley `protocolVersion` (default `"1.6.15"`).
    pub protocol_version: String,
    /// Server name advertised in `DiscoveryResponse (137)`.
    pub server_name: String,
    /// Lobby inactivity timeout in virtual milliseconds (default `45_000 ms`).
    pub lobby_timeout_ms: u64,
    /// Policy governing SMAPI clients in the lobby (`AllowSmapi` by default).
    pub smapi_policy: SmapiHandshakePolicy,
    /// Hidden virtual system host configuration.
    pub host: VirtualHostConfig,
    /// Player capacity and dynamic virtual slot configuration.
    pub slots: SlotConfig,
    /// Virtual world clock and calendar configuration.
    pub clock: WorldClockConfig,
    /// Initial wallet configuration (`FarmerTeam`).
    pub wallet: TeamWalletConfig,
    /// Default public spawn location for joining players.
    pub spawn_location: LocationId,
    /// Initial public locations sent as `LocationIntroduction (3)` during join.
    pub initial_locations: Vec<LocationDefinition>,
    /// Maximum number of active dynamic interior instances (anti-DoS guardrail).
    pub max_interior_instances: usize,
    /// AFK-resilient day-transition barrier configuration (`FR-04.5`).
    pub day_sync: DaySyncConfig,
    /// Incoming delta sanity validation and anti-tamper policy configuration (`FR-04.6`).
    pub validation: DeltaValidationConfig,
}

impl Default for WorldConfig {
    fn default() -> Self {
        let farm = LocationId::from_static_valid(DEFAULT_SPAWN_LOCATION);
        Self {
            world_id: DEFAULT_WORLD_ID.to_owned(),
            protocol_version: TARGET_GAME_VERSION.to_owned(),
            server_name: DEFAULT_SERVER_NAME.to_owned(),
            lobby_timeout_ms: LOBBY_AVAILABLE_FARMHANDS_TIMEOUT_MS,
            smapi_policy: SmapiHandshakePolicy::AllowSmapi,
            host: VirtualHostConfig::default(),
            slots: SlotConfig::default(),
            clock: WorldClockConfig::default(),
            wallet: TeamWalletConfig::default(),
            spawn_location: farm.clone(),
            initial_locations: vec![LocationDefinition::outdoors(farm)],
            max_interior_instances: DEFAULT_MAX_INTERIOR_INSTANCES,
            day_sync: DaySyncConfig::default(),
            validation: DeltaValidationConfig::default(),
        }
    }
}

impl WorldConfig {
    /// Sets the persistent world identifier stored in `StorageBackend`.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `world_id` is empty, padded, contains control
    /// characters, or exceeds [`crate::MAX_WORLD_ID_BYTES`].
    pub fn with_world_id(mut self, world_id: impl Into<String>) -> Result<Self, WorldError> {
        let world_id = world_id.into();
        validate_world_id(&world_id)?;
        self.world_id = world_id;
        Ok(self)
    }

    /// Sets the advertised server name.
    #[must_use]
    pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = name.into();
        self
    }

    /// Sets the expected `protocolVersion`.
    #[must_use]
    pub fn with_protocol_version(mut self, version: impl Into<String>) -> Self {
        self.protocol_version = version.into();
        self
    }

    /// Sets the lobby timeout in virtual milliseconds.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `timeout_ms == 0`.
    pub fn with_lobby_timeout_ms(mut self, timeout_ms: u64) -> Result<Self, WorldError> {
        if timeout_ms == 0 {
            return Err(WorldError::InvalidConfig {
                field: "lobby_timeout_ms",
                reason: "lobby timeout must be >= 1 ms".to_owned(),
            });
        }
        self.lobby_timeout_ms = timeout_ms;
        Ok(self)
    }

    /// Sets the SMAPI lobby handshake policy.
    #[must_use]
    pub fn with_smapi_policy(mut self, policy: SmapiHandshakePolicy) -> Self {
        self.smapi_policy = policy;
        self
    }

    /// Sets the hidden virtual system host configuration.
    #[must_use]
    pub fn with_host(mut self, host: VirtualHostConfig) -> Self {
        self.host = host;
        self
    }

    /// Sets the dynamic slot and capacity configuration.
    #[must_use]
    pub fn with_slots(mut self, slots: SlotConfig) -> Self {
        self.slots = slots;
        self
    }

    /// Sets the [`WorldClockConfig`].
    #[must_use]
    pub const fn with_clock(mut self, clock: WorldClockConfig) -> Self {
        self.clock = clock;
        self
    }

    /// Sets the [`TeamWalletConfig`].
    #[must_use]
    pub const fn with_wallet(mut self, wallet: TeamWalletConfig) -> Self {
        self.wallet = wallet;
        self
    }

    /// Sets the spawn location and ensures `initial_locations` starts with it if empty or
    /// previously containing only the default spawn.
    #[must_use]
    pub fn with_spawn_location(mut self, spawn: LocationId) -> Self {
        if self.initial_locations.len() == 1 && self.initial_locations[0].id == self.spawn_location
        {
            self.initial_locations = vec![LocationDefinition::outdoors(spawn.clone())];
        }
        self.spawn_location = spawn;
        self
    }

    /// Sets the list of initial public locations transmitted on player join.
    #[must_use]
    pub fn with_initial_locations(mut self, locations: Vec<LocationDefinition>) -> Self {
        self.initial_locations = locations;
        self
    }

    /// Sets the maximum number of simultaneously active dynamic interior instances.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `max` is `0` or exceeds
    /// [`MAX_CONFIGURABLE_INTERIOR_INSTANCES`].
    pub fn with_max_interior_instances(mut self, max: usize) -> Result<Self, WorldError> {
        if max == 0 || max > MAX_CONFIGURABLE_INTERIOR_INSTANCES {
            return Err(WorldError::InvalidConfig {
                field: "max_interior_instances",
                reason: format!(
                    "must be within 1..={MAX_CONFIGURABLE_INTERIOR_INSTANCES} (got {max})"
                ),
            });
        }
        self.max_interior_instances = max;
        Ok(self)
    }

    /// Sets the [`DaySyncConfig`] governing sleep thresholds and `02:00` AFK-resilient barriers.
    #[must_use]
    pub const fn with_day_sync(mut self, day_sync: DaySyncConfig) -> Self {
        self.day_sync = day_sync;
        self
    }

    /// Sets the [`DeltaValidationConfig`] governing incoming delta sanity checks and rollbacks.
    #[must_use]
    pub fn with_validation(mut self, validation: DeltaValidationConfig) -> Self {
        self.validation = validation;
        self
    }

    /// Validates runtime-only policies (`lobby_timeout_ms`, `host`, `slots`, `day_sync`,
    /// `validation`, `max_interior_instances`) before snapshot metadata hydration.
    pub(crate) fn validate_runtime_policies(&self) -> Result<(), WorldError> {
        if self.lobby_timeout_ms == 0 {
            return Err(WorldError::InvalidConfig {
                field: "lobby_timeout_ms",
                reason: "lobby_timeout_ms must be >= 1".to_owned(),
            });
        }
        self.host.validate()?;
        self.slots.validate()?;
        self.day_sync.validate()?;
        self.validation.validate()?;
        if self.max_interior_instances == 0
            || self.max_interior_instances > MAX_CONFIGURABLE_INTERIOR_INSTANCES
        {
            return Err(WorldError::InvalidConfig {
                field: "max_interior_instances",
                reason: format!(
                    "must be within 1..={MAX_CONFIGURABLE_INTERIOR_INSTANCES} (got {})",
                    self.max_interior_instances
                ),
            });
        }
        Ok(())
    }

    /// Validates all cross-field invariants (host isolation, non-empty public locations, etc.).
    ///
    /// # Errors
    ///
    /// Returns [`WorldError`] if any sub-configuration or cross-field invariant fails.
    pub fn validate(&self) -> Result<(), WorldError> {
        validate_world_id(&self.world_id)?;
        validate_world_name(&self.server_name)?;
        if self.protocol_version.trim().is_empty()
            || self.protocol_version.len() > DEFAULT_MAX_DISCOVERY_PROTOCOL_BYTES
            || self.protocol_version.chars().any(char::is_control)
        {
            return Err(WorldError::InvalidConfig {
                field: "protocol_version",
                reason: format!(
                    "protocol_version must be 1..={DEFAULT_MAX_DISCOVERY_PROTOCOL_BYTES} bytes without control characters"
                ),
            });
        }
        self.validate_runtime_policies()?;
        self.clock.validate()?;

        if self.spawn_location == self.host.service_location {
            return Err(WorldError::InvalidConfig {
                field: "spawn_location",
                reason: "spawn_location must not match virtual host's hidden service_location"
                    .to_owned(),
            });
        }
        if self.initial_locations.is_empty() {
            return Err(WorldError::InvalidConfig {
                field: "initial_locations",
                reason: "at least one public initial location is required".to_owned(),
            });
        }
        let mut seen = BTreeSet::new();
        for loc in &self.initial_locations {
            loc.validate()?;
            if loc.id == self.host.service_location {
                return Err(WorldError::InvalidConfig {
                    field: "initial_locations",
                    reason:
                        "virtual host's hidden service_location must never appear in initial_locations"
                            .to_owned(),
                });
            }
            if !seen.insert(&loc.id) {
                return Err(WorldError::InvalidConfig {
                    field: "initial_locations",
                    reason: format!("duplicate initial location `{}`", loc.id),
                });
            }
        }
        if !seen.contains(&self.spawn_location) {
            return Err(WorldError::InvalidConfig {
                field: "initial_locations",
                reason: format!(
                    "initial_locations must include spawn_location `{}`",
                    self.spawn_location
                ),
            });
        }
        Ok(())
    }

    pub(crate) fn handshake_config(&self) -> ServerHandshakeConfig {
        ServerHandshakeConfig::new(&self.protocol_version, &self.server_name)
            .with_host_farmer_id(self.host.farmer_id.0)
            .with_lobby_timeout_ms(self.lobby_timeout_ms)
            .with_smapi_policy(self.smapi_policy.clone())
    }
}

/// Bundled `PROVISIONAL` Stardew Valley 1.6.15 wire codecs used by [`super::World`].
///
/// Provisional (Stardew Valley 1.6.15): isolates handshake, `NetFields` delta, warp, location
/// delta, and location message wire adapters behind `sdv-protocol` traits so `Gate L1` format
/// updates remain localized.
#[derive(Debug, Clone, Copy, Default)]
pub struct WorldCodecs {
    /// Discovery, lobby, introduction, and SMAPI handshake codecs.
    pub handshake: HandshakeCodecs,
    /// Schema-driven `NetFields` `BitArray` delta codec.
    pub delta: ProvisionalV16NetFieldsDeltaCodec,
    /// `WarpFarmer (5)` codec.
    pub warp: ProvisionalV16WarpFarmerCodec,
    /// `LocationDelta (6)` routing header codec.
    pub location_delta: ProvisionalV16LocationDeltaCodec,
    /// `LocationMessage (7)` codec (with lossless `Raw(Bytes)` fallback).
    pub location_message: ProvisionalV16LocationMessageCodec,
    /// `StartNewDaySync (30)`, `ReadySync (31)`, and `NewDaySync (14)` day-barrier codecs.
    pub day_sync: DaySyncCodecs,
    /// `ChatMessage (10)` codec enforcing `LanguageCode::Ru (2)` for Cyrillic text.
    pub chat: ProvisionalV16ChatCodec,
    /// SMAPI `ModMessage (254)` codec for custom mod/plugin messaging channels.
    pub smapi_message: ProvisionalV16SmapiMessageCodec,
}

impl WorldCodecs {
    /// Creates the default bundle of `PROVISIONAL` Stardew Valley 1.6.15 codecs.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

fn default_world_id() -> String {
    DEFAULT_WORLD_ID.to_owned()
}
