//! Stardew Valley 1.6.15 `DiscoveryResponse (137)` application payload codec.
//!
//! Provisional (Stardew Valley 1.6.15): encodes two Lidgren / `.NET` 7-bit length-prefixed UTF-8
//! strings (`protocolVersion` followed by `serverName`); requires live verification Gate L1.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::binary::{BinaryLimits, BinaryReader, BinaryWriter};

use super::HandshakeError;

/// Default maximum UTF-8 byte length for `protocolVersion` in `DiscoveryResponse`.
pub const DEFAULT_MAX_DISCOVERY_PROTOCOL_BYTES: usize = 64;

/// Default maximum UTF-8 byte length for `serverName` in `DiscoveryResponse`.
pub const DEFAULT_MAX_DISCOVERY_SERVER_NAME_BYTES: usize = 256;

/// Default maximum total byte length for `DiscoveryResponse` payload (`512` bytes, aligned with
/// `lidgren` anti-amplification budget).
pub const DEFAULT_MAX_DISCOVERY_PAYLOAD_BYTES: usize = 512;

/// Hard anti-OOM and anti-amplification limits for [`DiscoveryPayloadCodec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryLimits {
    max_protocol_version_bytes: usize,
    max_server_name_bytes: usize,
    max_payload_bytes: usize,
}

impl Default for DiscoveryLimits {
    fn default() -> Self {
        Self {
            max_protocol_version_bytes: DEFAULT_MAX_DISCOVERY_PROTOCOL_BYTES,
            max_server_name_bytes: DEFAULT_MAX_DISCOVERY_SERVER_NAME_BYTES,
            max_payload_bytes: DEFAULT_MAX_DISCOVERY_PAYLOAD_BYTES,
        }
    }
}

impl DiscoveryLimits {
    /// Returns a copy with an updated maximum `protocolVersion` UTF-8 byte length.
    #[must_use]
    pub const fn with_max_protocol_version_bytes(mut self, max: usize) -> Self {
        self.max_protocol_version_bytes = max;
        self
    }

    /// Returns a copy with an updated maximum `serverName` UTF-8 byte length.
    #[must_use]
    pub const fn with_max_server_name_bytes(mut self, max: usize) -> Self {
        self.max_server_name_bytes = max;
        self
    }

    /// Returns a copy with an updated maximum total payload byte length.
    #[must_use]
    pub const fn with_max_payload_bytes(mut self, max: usize) -> Self {
        self.max_payload_bytes = max;
        self
    }

    /// Maximum allowed `protocolVersion` byte length.
    #[must_use]
    pub const fn max_protocol_version_bytes(&self) -> usize {
        self.max_protocol_version_bytes
    }

    /// Maximum allowed `serverName` byte length.
    #[must_use]
    pub const fn max_server_name_bytes(&self) -> usize {
        self.max_server_name_bytes
    }

    /// Maximum allowed total `DiscoveryResponse` payload byte length.
    #[must_use]
    pub const fn max_payload_bytes(&self) -> usize {
        self.max_payload_bytes
    }
}

/// Stardew Valley application payload carried inside Lidgren `DiscoveryResponse (137)`.
///
/// Provisional (Stardew Valley 1.6.15): assumes `protocolVersion` + `serverName` string pair;
/// requires live verification Gate L1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryPayload {
    /// Advertised `Multiplayer.protocolVersion` (e.g. `"1.6.15"`).
    pub protocol_version: String,
    /// Display name shown to players in the LAN server list.
    pub server_name: String,
}

impl DiscoveryPayload {
    /// Constructs a new [`DiscoveryPayload`].
    #[must_use]
    pub fn new(protocol_version: impl Into<String>, server_name: impl Into<String>) -> Self {
        Self {
            protocol_version: protocol_version.into(),
            server_name: server_name.into(),
        }
    }

    /// Returns `true` if [`Self::protocol_version`] equals `expected`.
    #[must_use]
    pub fn matches_protocol_version(&self, expected: &str) -> bool {
        self.protocol_version == expected
    }
}

/// Strategy trait isolating the wire encoding of Stardew Valley `DiscoveryResponse (137)` bytes.
///
/// Provisional (Stardew Valley 1.6.15): isolated behind a trait for `Gate L1` verification.
pub trait DiscoveryPayloadCodec {
    /// Encodes a [`DiscoveryPayload`] into opaque Lidgren `DiscoveryResponse` payload bytes.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError`] if string or total payload limits are exceeded.
    fn encode_discovery(&self, payload: &DiscoveryPayload) -> Result<Bytes, HandshakeError>;

    /// Decodes a [`DiscoveryPayload`] from opaque Lidgren `DiscoveryResponse` payload bytes.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError`] on oversized, truncated, trailing, or invalid UTF-8 input.
    fn decode_discovery(&self, bytes: &[u8]) -> Result<DiscoveryPayload, HandshakeError>;
}

/// Default `PROVISIONAL` Stardew Valley 1.6.15 [`DiscoveryPayloadCodec`].
///
/// Provisional (Stardew Valley 1.6.15): encodes two consecutive 7-bit length-prefixed UTF-8
/// strings (`protocolVersion`, `serverName`) bounded by [`DiscoveryLimits`]; requires live
/// verification Gate L1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvisionalV16DiscoveryCodec {
    limits: DiscoveryLimits,
}

impl ProvisionalV16DiscoveryCodec {
    /// Creates a codec with [`DiscoveryLimits::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a codec enforcing custom [`DiscoveryLimits`].
    #[must_use]
    pub const fn with_limits(limits: DiscoveryLimits) -> Self {
        Self { limits }
    }

    /// Returns the active [`DiscoveryLimits`].
    #[must_use]
    pub const fn limits(&self) -> DiscoveryLimits {
        self.limits
    }
}

impl DiscoveryPayloadCodec for ProvisionalV16DiscoveryCodec {
    fn encode_discovery(&self, payload: &DiscoveryPayload) -> Result<Bytes, HandshakeError> {
        let mut proto_writer = BinaryWriter::with_limits(
            BinaryLimits::default().with_max_string_bytes(self.limits.max_protocol_version_bytes()),
        );
        proto_writer.write_str(&payload.protocol_version)?;

        let mut name_writer = BinaryWriter::with_limits(
            BinaryLimits::default().with_max_string_bytes(self.limits.max_server_name_bytes()),
        );
        name_writer.write_str(&payload.server_name)?;

        let total_len = proto_writer.len().saturating_add(name_writer.len());
        if total_len > self.limits.max_payload_bytes() {
            return Err(HandshakeError::DiscoveryPayloadTooLarge {
                len: total_len,
                max: self.limits.max_payload_bytes(),
            });
        }

        let mut out = BinaryWriter::new();
        out.write_bytes(proto_writer.as_slice());
        out.write_bytes(name_writer.as_slice());
        Ok(out.into_bytes())
    }

    fn decode_discovery(&self, bytes: &[u8]) -> Result<DiscoveryPayload, HandshakeError> {
        if bytes.len() > self.limits.max_payload_bytes() {
            return Err(HandshakeError::DiscoveryPayloadTooLarge {
                len: bytes.len(),
                max: self.limits.max_payload_bytes(),
            });
        }

        let mut proto_reader = BinaryReader::with_limits(
            bytes,
            BinaryLimits::default().with_max_string_bytes(self.limits.max_protocol_version_bytes()),
        );
        let protocol_version = proto_reader.read_string()?;

        let mut name_reader = BinaryReader::with_limits(
            proto_reader.as_slice(),
            BinaryLimits::default().with_max_string_bytes(self.limits.max_server_name_bytes()),
        );
        let server_name = name_reader.read_string()?;
        name_reader.ensure_empty()?;

        Ok(DiscoveryPayload {
            protocol_version,
            server_name,
        })
    }
}
