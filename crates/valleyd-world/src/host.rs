//! Hidden virtual system host (`FR-04.2`).
//!
//! Vanilla Stardew Valley 1.6.15 clients require a host `Farmer` in `ServerIntroduction (1)`.
//! `valleyd` synthesizes a headless [`VirtualSystemHost`] isolated in a hidden internal service
//! location so it never appears to players, never consumes a player slot, and never prevents
//! `WorldClock` auto-pause when zero real players are connected.

use sdv_protocol::handshake::ServerIntroduction;
use sdv_protocol::netcode::{NetRootDocument, XmlElement};
use serde::{Deserialize, Serialize};

use crate::clock::WorldClock;
use crate::error::WorldError;
use crate::types::{FarmerId, LocationId};

/// Default reserved `FarmerId` for the virtual system host.
pub const DEFAULT_VIRTUAL_HOST_FARMER_ID: FarmerId = FarmerId(0);

/// Default display name for the virtual system host.
pub const DEFAULT_VIRTUAL_HOST_NAME: &str = "ValleydHost";

/// Default hidden internal service location where the virtual system host resides.
pub const DEFAULT_VIRTUAL_HOST_LOCATION: &str = "__valleyd_host_void__";

/// Maximum UTF-8 byte length of the virtual host display name.
pub const MAX_HOST_NAME_BYTES: usize = 64;

/// Configuration for [`VirtualSystemHost`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualHostConfig {
    /// Reserved `UniqueMultiplayerID` that no regular player may claim.
    pub farmer_id: FarmerId,
    /// Display name embedded in the host `<Farmer>` XML.
    pub display_name: String,
    /// Hidden internal service location (must never be exposed to players).
    pub service_location: LocationId,
}

impl Default for VirtualHostConfig {
    fn default() -> Self {
        Self {
            farmer_id: DEFAULT_VIRTUAL_HOST_FARMER_ID,
            display_name: DEFAULT_VIRTUAL_HOST_NAME.to_owned(),
            service_location: default_service_location(),
        }
    }
}

impl VirtualHostConfig {
    /// Constructs and validates a custom [`VirtualHostConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `display_name` is empty, contains control
    /// characters, or exceeds [`MAX_HOST_NAME_BYTES`].
    pub fn new(
        farmer_id: FarmerId,
        display_name: impl Into<String>,
        service_location: LocationId,
    ) -> Result<Self, WorldError> {
        let cfg = Self {
            farmer_id,
            display_name: display_name.into(),
            service_location,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all virtual host invariants.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] on invalid display name.
    pub fn validate(&self) -> Result<(), WorldError> {
        if self.display_name.trim().is_empty() {
            return Err(WorldError::InvalidConfig {
                field: "host.display_name",
                reason: "virtual host name must not be empty".to_owned(),
            });
        }
        if self.display_name.len() > MAX_HOST_NAME_BYTES {
            return Err(WorldError::InvalidConfig {
                field: "host.display_name",
                reason: format!(
                    "virtual host name length {} exceeds limit {}",
                    self.display_name.len(),
                    MAX_HOST_NAME_BYTES
                ),
            });
        }
        if self.display_name.chars().any(char::is_control) {
            return Err(WorldError::InvalidConfig {
                field: "host.display_name",
                reason: "virtual host name must not contain control characters".to_owned(),
            });
        }
        let _ = LocationId::new(self.service_location.as_str())?;
        Ok(())
    }
}

/// Wallet configuration embedded in `ServerIntroduction (1)` (`FarmerTeam`).
///
/// Full runtime wallet mutations (`TeamDelta (13)`) are implemented in `M5.2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamWalletConfig {
    /// `true` for per-player separate wallets, `false` for one shared server wallet.
    pub use_separate_wallets: bool,
    /// Shared wallet balance (`FarmerTeam.sharedMoney`).
    pub shared_money: i32,
}

impl Default for TeamWalletConfig {
    fn default() -> Self {
        Self {
            use_separate_wallets: true,
            shared_money: 0,
        }
    }
}

/// Authoritative hidden virtual system host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualSystemHost {
    config: VirtualHostConfig,
}

impl VirtualSystemHost {
    /// Creates a validated [`VirtualSystemHost`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `config` is invalid.
    pub fn new(config: VirtualHostConfig) -> Result<Self, WorldError> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Returns the reserved [`FarmerId`] owned by the virtual system host.
    #[must_use]
    pub const fn farmer_id(&self) -> FarmerId {
        self.config.farmer_id
    }

    /// Returns the virtual host display name.
    #[must_use]
    pub fn display_name(&self) -> &str {
        &self.config.display_name
    }

    /// Returns the hidden internal service [`LocationId`].
    #[must_use]
    pub const fn service_location(&self) -> &LocationId {
        &self.config.service_location
    }

    /// Returns `true` if `farmer_id` matches the reserved host farmer ID.
    #[must_use]
    pub const fn is_host_farmer_id(&self, farmer_id: FarmerId) -> bool {
        self.config.farmer_id.0 == farmer_id.0
    }

    /// Returns `true` if `location` is the virtual host's hidden service location.
    #[must_use]
    pub fn is_service_location(&self, location: &LocationId) -> bool {
        self.config.service_location == *location
    }

    /// Builds a clean-room `NetFarmerRoot` XML document for the hidden virtual system host.
    ///
    /// Provisional (Stardew Valley 1.6.15): clean-room `<Farmer>` XML fields for the virtual
    /// system host require live verification Gate L1 / `M4.5`.
    #[must_use]
    pub fn build_farmer_root(&self) -> NetRootDocument {
        NetRootDocument::new(
            XmlElement::new("Farmer")
                .with_text_child("name", self.config.display_name.clone())
                .with_text_child("uniqueMultiplayerID", self.config.farmer_id.0.to_string())
                .with_text_child(
                    "currentLocation",
                    self.config.service_location.as_str().to_owned(),
                )
                .with_text_child("isVirtualSystemHost", "true")
                .with_text_child("isHidden", "true"),
        )
    }

    /// Builds a complete [`ServerIntroduction`] (`1`) snapshot reflecting the virtual host,
    /// wallet configuration, and current [`WorldClock`] state.
    ///
    /// Provisional (Stardew Valley 1.6.15): exact XML element schema of `ServerIntroduction (1)`
    /// (`Farmer`, `FarmerTeam`, `NetWorldState`) requires live verification Gate L1 / `M4.5`.
    #[must_use]
    pub fn build_server_introduction(
        &self,
        clock: &WorldClock,
        wallet: TeamWalletConfig,
    ) -> ServerIntroduction {
        let host_farmer = self.build_farmer_root();
        let farmer_team = NetRootDocument::new(
            XmlElement::new("FarmerTeam")
                .with_text_child(
                    "useSeparateWallets",
                    if wallet.use_separate_wallets {
                        "true"
                    } else {
                        "false"
                    },
                )
                .with_text_child("sharedMoney", wallet.shared_money.to_string()),
        );
        let date = clock.date();
        let world_state = NetRootDocument::new(
            XmlElement::new("NetWorldState")
                .with_text_child("year", date.year.to_string())
                .with_text_child("currentSeason", date.season.as_str())
                .with_text_child("dayOfMonth", date.day_of_month.to_string())
                .with_text_child("timeOfDay", clock.time_of_day().to_string())
                .with_text_child(
                    "isRaining",
                    if clock.is_raining() { "true" } else { "false" },
                )
                .with_text_child(
                    "uniqueIdForThisGame",
                    clock.unique_id_for_this_game().to_string(),
                ),
        );
        ServerIntroduction {
            host_farmer,
            farmer_team,
            world_state,
        }
    }
}

fn default_service_location() -> LocationId {
    LocationId::from_static_valid(DEFAULT_VIRTUAL_HOST_LOCATION)
}
