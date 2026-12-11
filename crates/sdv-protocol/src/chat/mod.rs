//! `ChatMessage (10)` codec and deterministic alphabet auto-detection (`LanguageCode`).
//!
//! Vanilla Stardew Valley 1.6.15 renders Cyrillic text as missing-glyph boxes (`□□□`) whenever
//! a `ChatMessage` carries `LanguageCode::En (0)`. [`detect_chat_language`] guarantees that any
//! text containing Cyrillic characters maps to [`LanguageCode::Ru`] (`2`), and
//! [`ProvisionalV16ChatCodec`] enforces this invariant at wire-encoding time.
//!
//! ```
//! use sdv_protocol::chat::{
//!     ChatMessage, ChatMessageCodec, LanguageCode, ProvisionalV16ChatCodec, detect_chat_language,
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! assert_eq!(detect_chat_language("Hello, привет!"), LanguageCode::Ru);
//!
//! let codec = ProvisionalV16ChatCodec::new();
//! let msg = ChatMessage::public("Привет, ферма!");
//! let env = codec.encode_envelope(42, &msg)?;
//! assert_eq!(codec.decode_envelope(&env)?, msg);
//! # Ok(())
//! # }
//! ```

use serde::{Deserialize, Serialize};

use crate::binary::{BinaryReader, BinaryWriter};
use crate::envelope::{MessageType, OutgoingMessage};
use crate::packets::{PacketError, PacketLimits, cap_binary_limits};

/// Sentinel recipient farmer ID representing a public broadcast chat message (`-1`).
pub const PUBLIC_RECIPIENT_ID: i64 = -1;

/// Stardew Valley `LocalizedContentManager.LanguageCode` byte carried in `ChatMessage (10)`.
///
/// Provisional (Stardew Valley 1.6.15): core codes `En = 0`, `Ja = 1`, `Ru = 2` are documented
/// for font selection; additional language enum ordinals are preserved losslessly in
/// [`Self::Other`] until verified by `tools/schema-extractor` (`Gate L1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LanguageCode {
    /// English / Latin default font (`0`).
    En,
    /// Japanese font (`1`).
    Ja,
    /// Russian / Cyrillic font (`2`) — required whenever chat text contains Cyrillic.
    Ru,
    /// Any other `LanguageCode` wire byte preserved losslessly.
    Other(u8),
}

impl LanguageCode {
    /// Decodes a raw wire `LanguageCode` byte.
    #[must_use]
    pub const fn from_wire(raw: u8) -> Self {
        match raw {
            0 => Self::En,
            1 => Self::Ja,
            2 => Self::Ru,
            other => Self::Other(other),
        }
    }

    /// Encodes this [`LanguageCode`] into its wire byte representation.
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::En => 0,
            Self::Ja => 1,
            Self::Ru => 2,
            Self::Other(other) => other,
        }
    }
}

/// Returns `true` if `text` contains at least one Unicode Cyrillic character
/// (Cyrillic, Cyrillic Supplement, and Cyrillic Extended A/B/C blocks).
#[must_use]
pub fn contains_cyrillic(text: &str) -> bool {
    text.chars().any(is_cyrillic_char)
}

/// Deterministically selects the safest [`LanguageCode`] for `text` so vanilla clients render
/// glyphs without missing-character boxes (`□□□`).
///
/// Priority:
/// 1. Any Cyrillic character (even in mixed Latin/digits/emoji text) -> [`LanguageCode::Ru`] (`2`).
/// 2. Otherwise, any Japanese Hiragana or Katakana character -> [`LanguageCode::Ja`] (`1`).
/// 3. Otherwise -> [`LanguageCode::En`] (`0`).
#[must_use]
pub fn detect_chat_language(text: &str) -> LanguageCode {
    if contains_cyrillic(text) {
        return LanguageCode::Ru;
    }
    if text.chars().any(is_japanese_kana) {
        return LanguageCode::Ja;
    }
    LanguageCode::En
}

/// Enforces the Cyrillic domain invariant: if `text` contains any Cyrillic character, returns
/// [`LanguageCode::Ru`] regardless of the caller-provided `language`.
#[must_use]
pub fn enforce_cyrillic_language(language: LanguageCode, text: &str) -> LanguageCode {
    if contains_cyrillic(text) {
        LanguageCode::Ru
    } else {
        language
    }
}

/// Application chat message (`MessageType::ChatMessage = 10`).
///
/// Provisional (Stardew Valley 1.6.15): exact wire field order (`recipient_farmer_id` +
/// `language` + `message`) is isolated behind [`ChatMessageCodec`]; requires live verification
/// Gate L1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    /// Target farmer `UniqueMultiplayerID`, or [`PUBLIC_RECIPIENT_ID`] (`-1`) for broadcast.
    pub recipient_farmer_id: i64,
    /// Font / language code byte (`Ru = 2` for Cyrillic text).
    pub language: LanguageCode,
    /// UTF-8 chat text body.
    pub message: String,
}

impl ChatMessage {
    /// Creates a public chat message with automatically detected [`LanguageCode`].
    #[must_use]
    pub fn public(message: impl Into<String>) -> Self {
        let message = message.into();
        let language = detect_chat_language(&message);
        Self {
            recipient_farmer_id: PUBLIC_RECIPIENT_ID,
            language,
            message,
        }
    }

    /// Creates a private chat message to `recipient_farmer_id` with automatically detected
    /// [`LanguageCode`].
    #[must_use]
    pub fn private(recipient_farmer_id: i64, message: impl Into<String>) -> Self {
        let message = message.into();
        let language = detect_chat_language(&message);
        Self {
            recipient_farmer_id,
            language,
            message,
        }
    }

    /// Creates a chat message with an explicit [`LanguageCode`] (note: codecs still enforce
    /// [`LanguageCode::Ru`] when encoding Cyrillic text).
    #[must_use]
    pub fn with_language(
        recipient_farmer_id: i64,
        language: LanguageCode,
        message: impl Into<String>,
    ) -> Self {
        Self {
            recipient_farmer_id,
            language,
            message: message.into(),
        }
    }
}

/// Strategy trait isolating the wire encoding of [`ChatMessage`] (`10`).
///
/// Provisional (Stardew Valley 1.6.15): isolates `ChatMessage` wire layout; requires live
/// verification Gate L1.
pub trait ChatMessageCodec {
    /// Encodes a [`ChatMessage`] payload into `writer`, enforcing [`LanguageCode::Ru`] for
    /// Cyrillic text.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] if `message` exceeds [`PacketLimits::max_chat_bytes`].
    fn encode_payload(
        &self,
        message: &ChatMessage,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError>;

    /// Decodes a [`ChatMessage`] payload from `reader`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] on truncated, invalid UTF-8, or oversized inputs.
    fn decode_payload(&self, reader: &mut BinaryReader<'_>) -> Result<ChatMessage, PacketError>;

    /// Encodes into an [`OutgoingMessage`] with [`MessageType::ChatMessage`].
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`ChatMessageCodec::encode_payload`].
    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &ChatMessage,
    ) -> Result<OutgoingMessage, PacketError>;

    /// Decodes from an [`OutgoingMessage`], verifying [`MessageType::ChatMessage`].
    ///
    /// # Errors
    ///
    /// Returns [`PacketError::UnexpectedMessageType`] or any payload decoding error.
    fn decode_envelope(&self, envelope: &OutgoingMessage) -> Result<ChatMessage, PacketError>;
}

/// Default `PROVISIONAL` Stardew Valley 1.6.15 codec for [`ChatMessage`] (`10`).
///
/// Provisional (Stardew Valley 1.6.15): encodes `i64 LE recipient_farmer_id` + `u8 language` +
/// `.NET String message`, enforcing [`LanguageCode::Ru`] whenever `message` contains Cyrillic;
/// requires live verification Gate L1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvisionalV16ChatCodec {
    limits: PacketLimits,
}

impl ProvisionalV16ChatCodec {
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

impl ChatMessageCodec for ProvisionalV16ChatCodec {
    fn encode_payload(
        &self,
        message: &ChatMessage,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError> {
        let effective_language = enforce_cyrillic_language(message.language, &message.message);
        let mut bounded = BinaryWriter::with_limits(cap_binary_limits(
            writer.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_chat_bytes()),
        ));
        bounded.write_i64(message.recipient_farmer_id);
        bounded.write_u8(effective_language.to_wire());
        bounded.write_str(&message.message)?;
        writer.write_bytes(bounded.as_slice());
        Ok(())
    }

    fn decode_payload(&self, reader: &mut BinaryReader<'_>) -> Result<ChatMessage, PacketError> {
        let binary_limits = cap_binary_limits(
            reader.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_chat_bytes()),
        );
        let mut bounded = BinaryReader::with_limits(reader.as_slice(), binary_limits);
        let recipient_farmer_id = bounded.read_i64()?;
        let language = LanguageCode::from_wire(bounded.read_u8()?);
        let message = bounded.read_string()?;
        reader.advance(bounded.position());
        Ok(ChatMessage {
            recipient_farmer_id,
            language,
            message,
        })
    }

    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &ChatMessage,
    ) -> Result<OutgoingMessage, PacketError> {
        let mut writer = BinaryWriter::with_limits(
            self.limits
                .binary_limits_for_strings(self.limits.max_chat_bytes()),
        );
        self.encode_payload(message, &mut writer)?;
        Ok(OutgoingMessage::new(
            MessageType::ChatMessage,
            source_farmer_id,
            writer.into_bytes(),
        ))
    }

    fn decode_envelope(&self, envelope: &OutgoingMessage) -> Result<ChatMessage, PacketError> {
        if envelope.message_type != MessageType::ChatMessage {
            return Err(PacketError::UnexpectedMessageType {
                expected: MessageType::ChatMessage,
                actual: envelope.message_type,
            });
        }
        let mut reader = BinaryReader::with_limits(
            &envelope.payload,
            self.limits
                .binary_limits_for_strings(self.limits.max_chat_bytes()),
        );
        let decoded = self.decode_payload(&mut reader)?;
        reader.ensure_empty()?;
        Ok(decoded)
    }
}

const fn is_cyrillic_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{0400}'..='\u{04FF}'
            | '\u{0500}'..='\u{052F}'
            | '\u{1C80}'..='\u{1C8F}'
            | '\u{1D2B}'
            | '\u{1D78}'
            | '\u{2DE0}'..='\u{2DFF}'
            | '\u{A640}'..='\u{A69F}'
            | '\u{FE2E}'..='\u{FE2F}'
            | '\u{1E030}'..='\u{1E08F}'
    )
}

const fn is_japanese_kana(ch: char) -> bool {
    matches!(
        ch,
        '\u{3040}'..='\u{309F}'
            | '\u{30A0}'..='\u{30FF}'
            | '\u{31F0}'..='\u{31FF}'
            | '\u{FF65}'..='\u{FF9F}'
    )
}
