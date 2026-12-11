//! Core domain identifiers and location metadata shared across `valleyd-world`.

use std::fmt;

use sdv_protocol::handshake::LocationIntroduction;
use serde::{Deserialize, Serialize};

use crate::error::WorldError;

/// Maximum UTF-8 byte length of a [`LocationId`].
pub const MAX_LOCATION_ID_BYTES: usize = 128;

/// Unique transport/connection session identifier assigned by the server host layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SessionId(pub u64);

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "session:{}", self.0)
    }
}

/// Unique Stardew Valley farmer identifier (`Farmer.UniqueMultiplayerID`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FarmerId(pub i64);

impl fmt::Display for FarmerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "farmer:{}", self.0)
    }
}

/// Validated Stardew Valley location identifier (e.g. `"Farm"`, `"Town"`, `"FarmHouse#inst_1"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct LocationId(String);

impl TryFrom<String> for LocationId {
    type Error = WorldError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl LocationId {
    /// Validates and constructs a [`LocationId`].
    ///
    /// Rejects empty or whitespace-only names, control characters, and names exceeding
    /// [`MAX_LOCATION_ID_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidLocationId`] if validation fails.
    pub fn new(name: impl Into<String>) -> Result<Self, WorldError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(WorldError::InvalidLocationId(
                "location name must not be empty or whitespace".to_owned(),
            ));
        }
        if name.len() > MAX_LOCATION_ID_BYTES {
            return Err(WorldError::InvalidLocationId(format!(
                "location name length {} exceeds limit {}",
                name.len(),
                MAX_LOCATION_ID_BYTES
            )));
        }
        if name.chars().any(char::is_control) {
            return Err(WorldError::InvalidLocationId(
                "location name must not contain control characters".to_owned(),
            ));
        }
        Ok(Self(name))
    }

    /// Returns the location name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Internal constructor for statically verified non-empty ASCII constants.
    pub(crate) fn from_static_valid(name: &'static str) -> Self {
        Self(name.to_owned())
    }
}

impl fmt::Display for LocationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Public location definition used to emit initial `LocationIntroduction (3)` snapshots.
///
/// Separates outdoor/indoor classification ([`Self::is_outdoors`], which governs whether a
/// persistent location can serve as an interior instancing template) from Stardew Valley's wire
/// `isStructure` flag ([`Self::is_structure`], which is `true` for `Building.indoors` such as
/// `Cabin`/`Shed` and dynamic interior instances, and `false` for permanent `Game1.locations`
/// including both outdoor maps and permanent interiors like `FarmHouse`/`Saloon`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocationDefinition {
    /// Unique location identifier.
    pub id: LocationId,
    /// `true` for outdoor public maps (`Farm`, `Town`); `false` for indoor locations and structures.
    #[serde(default)]
    pub is_outdoors: bool,
    /// Wire `isStructure` flag (`true` for `Building.indoors` and dynamic interior instances;
    /// `false` for permanent `Game1.locations`).
    pub is_structure: bool,
}

impl LocationDefinition {
    /// Defines an outdoor public location (e.g. `"Farm"`, `"Town"`).
    #[must_use]
    pub const fn outdoors(id: LocationId) -> Self {
        Self {
            id,
            is_outdoors: true,
            is_structure: false,
        }
    }

    /// Defines a permanent indoor public location in `Game1.locations` (e.g. `"FarmHouse"`,
    /// `"Saloon"`, `"SeedShop"`): `is_outdoors = false`, wire `is_structure = false`.
    #[must_use]
    pub const fn indoors(id: LocationId) -> Self {
        Self {
            id,
            is_outdoors: false,
            is_structure: false,
        }
    }

    /// Defines a building interior / dynamic structure location (e.g. `"Cabin_North_1"`,
    /// `"Shed"`, `"FarmHouse#inst_1"`): `is_outdoors = false`, wire `is_structure = true`.
    #[must_use]
    pub const fn structure(id: LocationId) -> Self {
        Self {
            id,
            is_outdoors: false,
            is_structure: true,
        }
    }

    /// Returns `true` if this location is an indoor map eligible as an interior instancing template.
    #[must_use]
    pub const fn is_instantiable_interior(&self) -> bool {
        !self.is_outdoors
    }

    /// Validates cross-field invariants on this definition.
    ///
    /// # Errors
    ///
    /// Returns [`WorldError::InvalidConfig`] if `is_outdoors && is_structure` (a building interior
    /// cannot simultaneously be an outdoor map).
    pub fn validate(&self) -> Result<(), WorldError> {
        let _ = LocationId::new(self.id.as_str())?;
        if self.is_outdoors && self.is_structure {
            return Err(WorldError::InvalidConfig {
                field: "location.is_structure",
                reason: format!(
                    "location `{}` cannot be both is_outdoors = true and is_structure = true",
                    self.id
                ),
            });
        }
        Ok(())
    }

    /// Builds a clean-room synthetic [`LocationIntroduction`] snapshot for this location.
    ///
    /// Provisional (Stardew Valley 1.6.15): uses synthetic clean-room `<GameLocation>` XML until
    /// `M3.6` world persistence/import and `Gate L1` verification supply full location snapshots.
    #[must_use]
    pub fn to_synthetic_introduction(&self) -> LocationIntroduction {
        let mut intro =
            LocationIntroduction::synthetic_location(self.id.as_str(), self.is_structure);
        let outdoors_val = if self.is_outdoors { "true" } else { "false" };
        let mut updated = false;
        for node in &mut intro.location_root.root.children {
            if let sdv_protocol::netcode::XmlNode::Element(elem) = node
                && elem.name == "isOutdoors"
            {
                elem.children.clear();
                elem.children.push(sdv_protocol::netcode::XmlNode::Text(
                    outdoors_val.to_owned(),
                ));
                updated = true;
                break;
            }
        }
        if !updated {
            intro.location_root.root = intro
                .location_root
                .root
                .with_text_child("isOutdoors", outdoors_val);
        }
        intro
    }
}
