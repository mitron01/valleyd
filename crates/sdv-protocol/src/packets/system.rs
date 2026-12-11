//! System-level Stardew Valley 1.6.15 packets: `ForceKick (23)` and `ServerToClientsMessage (18)`.

use serde::{Deserialize, Serialize};

use super::{PacketError, PacketLimits, cap_binary_limits};
use crate::binary::{BinaryReader, BinaryWriter};
use crate::envelope::{MessageType, OutgoingMessage};

/// Force-kick packet (`MessageType::ForceKick = 23`), the only valid way to kick a client in the
/// lobby before farmhand selection.
///
/// Provisional (Stardew Valley 1.6.15): supports both empty vanilla payload (`reason: None`) and
/// an optional UTF-8 reason string; exact wire format requires live verification Gate L1.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForceKick {
    /// Optional human-readable kick reason (empty payload when `None`).
    pub reason: Option<String>,
}

impl ForceKick {
    /// Creates an empty [`ForceKick`] packet (vanilla lobby kick).
    #[must_use]
    pub const fn new() -> Self {
        Self { reason: None }
    }

    /// Creates a [`ForceKick`] packet carrying a human-readable reason string.
    #[must_use]
    pub fn with_reason(reason: impl Into<String>) -> Self {
        Self {
            reason: Some(reason.into()),
        }
    }
}

/// Strategy trait isolating the wire encoding of [`ForceKick`] (`23`).
///
/// Provisional (Stardew Valley 1.6.15): isolates `ForceKick` payload framing; requires live
/// verification Gate L1.
pub trait ForceKickCodec {
    /// Encodes a [`ForceKick`] payload into `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] if the reason string exceeds configured limits.
    fn encode_payload(
        &self,
        message: &ForceKick,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError>;

    /// Decodes a [`ForceKick`] payload from `reader`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] if the payload is truncated, invalid UTF-8, or oversized.
    fn decode_payload(&self, reader: &mut BinaryReader<'_>) -> Result<ForceKick, PacketError>;

    /// Encodes a [`ForceKick`] into an [`OutgoingMessage`] with [`MessageType::ForceKick`].
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`ForceKickCodec::encode_payload`].
    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &ForceKick,
    ) -> Result<OutgoingMessage, PacketError>;

    /// Decodes a [`ForceKick`] from an [`OutgoingMessage`], verifying [`MessageType::ForceKick`].
    ///
    /// # Errors
    ///
    /// Returns [`PacketError::UnexpectedMessageType`] or any payload decoding error.
    fn decode_envelope(&self, envelope: &OutgoingMessage) -> Result<ForceKick, PacketError>;
}

/// Default `PROVISIONAL` Stardew Valley 1.6.15 codec for [`ForceKick`] (`23`).
///
/// Provisional (Stardew Valley 1.6.15): encodes `0` bytes for `None`, or a `.NET` length-prefixed
/// UTF-8 string for `Some(reason)`; requires live verification Gate L1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvisionalV16ForceKickCodec {
    limits: PacketLimits,
}

impl ProvisionalV16ForceKickCodec {
    /// Creates a codec with [`PacketLimits::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a codec enforcing custom [`PacketLimits`].
    #[must_use]
    pub const fn with_limits(limits: PacketLimits) -> Self {
        Self { limits }
    }

    /// Returns the active [`PacketLimits`].
    #[must_use]
    pub const fn limits(&self) -> PacketLimits {
        self.limits
    }
}

impl ForceKickCodec for ProvisionalV16ForceKickCodec {
    fn encode_payload(
        &self,
        message: &ForceKick,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError> {
        let Some(reason) = &message.reason else {
            return Ok(());
        };
        let mut bounded = BinaryWriter::with_limits(cap_binary_limits(
            writer.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        ));
        bounded.write_str(reason)?;
        writer.write_bytes(bounded.as_slice());
        Ok(())
    }

    fn decode_payload(&self, reader: &mut BinaryReader<'_>) -> Result<ForceKick, PacketError> {
        if reader.is_empty() {
            return Ok(ForceKick::new());
        }
        let binary_limits = cap_binary_limits(
            reader.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        let mut bounded = BinaryReader::with_limits(reader.as_slice(), binary_limits);
        let reason = bounded.read_string()?;
        reader.advance(bounded.position());
        Ok(ForceKick::with_reason(reason))
    }

    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &ForceKick,
    ) -> Result<OutgoingMessage, PacketError> {
        let mut writer = BinaryWriter::with_limits(
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        self.encode_payload(message, &mut writer)?;
        Ok(OutgoingMessage::new(
            MessageType::ForceKick,
            source_farmer_id,
            writer.into_bytes(),
        ))
    }

    fn decode_envelope(&self, envelope: &OutgoingMessage) -> Result<ForceKick, PacketError> {
        if envelope.message_type != MessageType::ForceKick {
            return Err(PacketError::UnexpectedMessageType {
                expected: MessageType::ForceKick,
                actual: envelope.message_type,
            });
        }
        let mut reader = BinaryReader::with_limits(
            &envelope.payload,
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        let decoded = self.decode_payload(&mut reader)?;
        reader.ensure_empty()?;
        Ok(decoded)
    }
}

/// Server-to-clients system notification (`MessageType::ServerToClientsMessage = 18`).
///
/// Provisional (Stardew Valley 1.6.15): carries a localization key or system text plus optional
/// substitution arguments; exact wire format requires live verification Gate L1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerToClientsMessage {
    /// Localization key (e.g. `"Strings\\UI:Chat_PlayerJoined"`) or system message text.
    pub message: String,
    /// Optional formatting arguments passed to the client.
    pub args: Vec<String>,
}

impl ServerToClientsMessage {
    /// Creates a notification without formatting arguments.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            args: Vec::new(),
        }
    }

    /// Creates a notification with substitution arguments.
    #[must_use]
    pub fn with_args(message: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            message: message.into(),
            args,
        }
    }
}

/// Strategy trait isolating the wire encoding of [`ServerToClientsMessage`] (`18`).
///
/// Provisional (Stardew Valley 1.6.15): isolates `ServerToClientsMessage` wire layout; requires
/// live verification Gate L1.
pub trait ServerToClientsMessageCodec {
    /// Encodes a [`ServerToClientsMessage`] payload into `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] if the message, argument count, or any argument exceeds limits.
    fn encode_payload(
        &self,
        message: &ServerToClientsMessage,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError>;

    /// Decodes a [`ServerToClientsMessage`] payload from `reader`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] on truncated, invalid UTF-8, or oversized inputs.
    fn decode_payload(
        &self,
        reader: &mut BinaryReader<'_>,
    ) -> Result<ServerToClientsMessage, PacketError>;

    /// Encodes into an [`OutgoingMessage`] with [`MessageType::ServerToClientsMessage`].
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`ServerToClientsMessageCodec::encode_payload`].
    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &ServerToClientsMessage,
    ) -> Result<OutgoingMessage, PacketError>;

    /// Decodes from an [`OutgoingMessage`], verifying [`MessageType::ServerToClientsMessage`].
    ///
    /// # Errors
    ///
    /// Returns [`PacketError::UnexpectedMessageType`] or any payload decoding error.
    fn decode_envelope(
        &self,
        envelope: &OutgoingMessage,
    ) -> Result<ServerToClientsMessage, PacketError>;
}

/// Default `PROVISIONAL` Stardew Valley 1.6.15 codec for [`ServerToClientsMessage`] (`18`).
///
/// Provisional (Stardew Valley 1.6.15): encodes `.NET String message` + `u16 LE arg_count` +
/// `arg_count` `.NET String` values; requires live verification Gate L1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvisionalV16ServerToClientsCodec {
    limits: PacketLimits,
}

impl ProvisionalV16ServerToClientsCodec {
    /// Creates a codec with [`PacketLimits::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a codec enforcing custom [`PacketLimits`].
    #[must_use]
    pub const fn with_limits(limits: PacketLimits) -> Self {
        Self { limits }
    }

    /// Returns the active [`PacketLimits`].
    #[must_use]
    pub const fn limits(&self) -> PacketLimits {
        self.limits
    }
}

impl ServerToClientsMessageCodec for ProvisionalV16ServerToClientsCodec {
    fn encode_payload(
        &self,
        message: &ServerToClientsMessage,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError> {
        let max_args = self.limits.max_message_args().min(usize::from(u16::MAX));
        if message.args.len() > max_args {
            return Err(PacketError::CollectionTooLarge {
                kind: "server_to_clients_args",
                len: message.args.len(),
                max: max_args,
            });
        }
        let arg_count =
            u16::try_from(message.args.len()).map_err(|_| PacketError::CollectionTooLarge {
                kind: "server_to_clients_args",
                len: message.args.len(),
                max: max_args,
            })?;

        let mut bounded = BinaryWriter::with_limits(cap_binary_limits(
            writer.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        ));
        bounded.write_str(&message.message)?;
        bounded.write_u16(arg_count);
        for arg in &message.args {
            bounded.write_str(arg)?;
        }
        writer.write_bytes(bounded.as_slice());
        Ok(())
    }

    fn decode_payload(
        &self,
        reader: &mut BinaryReader<'_>,
    ) -> Result<ServerToClientsMessage, PacketError> {
        let binary_limits = cap_binary_limits(
            reader.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        let mut bounded = BinaryReader::with_limits(reader.as_slice(), binary_limits);
        let message = bounded.read_string()?;
        let arg_count = usize::from(bounded.read_u16()?);
        let max_args = self.limits.max_message_args();
        if arg_count > max_args {
            return Err(PacketError::CollectionTooLarge {
                kind: "server_to_clients_args",
                len: arg_count,
                max: max_args,
            });
        }
        let mut args = Vec::with_capacity(arg_count.min(bounded.remaining()));
        for _ in 0..arg_count {
            args.push(bounded.read_string()?);
        }
        reader.advance(bounded.position());
        Ok(ServerToClientsMessage { message, args })
    }

    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &ServerToClientsMessage,
    ) -> Result<OutgoingMessage, PacketError> {
        let mut writer = BinaryWriter::with_limits(
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        self.encode_payload(message, &mut writer)?;
        Ok(OutgoingMessage::new(
            MessageType::ServerToClientsMessage,
            source_farmer_id,
            writer.into_bytes(),
        ))
    }

    fn decode_envelope(
        &self,
        envelope: &OutgoingMessage,
    ) -> Result<ServerToClientsMessage, PacketError> {
        if envelope.message_type != MessageType::ServerToClientsMessage {
            return Err(PacketError::UnexpectedMessageType {
                expected: MessageType::ServerToClientsMessage,
                actual: envelope.message_type,
            });
        }
        let mut reader = BinaryReader::with_limits(
            &envelope.payload,
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        let decoded = self.decode_payload(&mut reader)?;
        reader.ensure_empty()?;
        Ok(decoded)
    }
}
