//! SMAPI extension packets: `ModContext (255)` (tolerant JSON parser) and `ModMessage (254)`.
//!
//! Provisional (Stardew Valley 1.6.15 / SMAPI): wire framing for both packets is isolated behind
//! [`SmapiModContextCodec`] and [`SmapiModMessageCodec`]; requires live verification Gate L1
//! (scenario 7 with SMAPI client and an active multiplayer mod).
//!
//! ```
//! use sdv_protocol::smapi::{SmapiContextParseStatus, SmapiModContext};
//!
//! let broken = SmapiModContext::from_raw_json("{not valid json", 64);
//! assert!(!broken.is_valid_json());
//! assert!(matches!(broken.parse_status, SmapiContextParseStatus::MalformedJson { .. }));
//! ```

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::binary::{BinaryReader, BinaryWriter};
use crate::envelope::{MessageType, OutgoingMessage};
use crate::packets::{PacketError, PacketLimits, cap_binary_limits};

/// Metadata for a single client mod extracted from SMAPI `ModContext (255)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmapiModInfo {
    /// Unique SMAPI mod ID (e.g. `"Pathoschild.ContentPatcher"`).
    pub id: String,
    /// Optional display name reported by the mod manifest.
    pub name: Option<String>,
    /// Optional normalized semantic version string (e.g. `"2.4.0"` or `"4.1.10-beta.1"`).
    pub version: Option<String>,
}

/// Outcome of tolerantly parsing the raw JSON carried in [`SmapiModContext`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SmapiContextParseStatus {
    /// JSON object parsed cleanly with no skipped or truncated mod entries.
    Parsed,
    /// JSON object parsed with non-fatal warnings (malformed `Mods` value/entries skipped or capped).
    ParsedWithWarnings {
        /// Count of malformed `Mods` entries skipped (or `1` if `Mods` itself was non-array/non-null).
        skipped_mod_entries: usize,
        /// `true` if `Mods` contained more entries than `max_smapi_mods`.
        truncated_mods: bool,
    },
    /// Payload was not valid JSON (or exceeded recursion limits); raw JSON preserved losslessly.
    MalformedJson {
        /// Diagnostic `serde_json` error message.
        error: String,
    },
    /// Payload was valid JSON, but its root value was not a JSON object.
    UnexpectedJsonRoot,
}

/// Client SMAPI environment and mod list sent in `MessageType::SmapiModContext` (`255`) before
/// `PlayerIntroduction (2)`.
///
/// Provisional (Stardew Valley 1.6.15 / SMAPI): wire string/JSON envelope requires live
/// verification Gate L1; tolerant JSON extraction never crashes on malformed JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmapiModContext {
    /// Original raw JSON text preserved losslessly (even when malformed).
    pub raw_json: String,
    /// Parsing status detailing whether extraction succeeded cleanly or degraded gracefully.
    pub parse_status: SmapiContextParseStatus,
    /// Optional `IsHost` flag reported by SMAPI.
    pub is_host: Option<bool>,
    /// Optional platform identifier (string or numeric enum serialized as string).
    pub platform: Option<String>,
    /// Optional reported Stardew Valley version string.
    pub game_version: Option<String>,
    /// Optional reported SMAPI version string.
    pub api_version: Option<String>,
    /// Parsed list of installed client mods (bounded by `max_smapi_mods`).
    pub mods: Vec<SmapiModInfo>,
}

impl SmapiModContext {
    /// Tolerantly parses raw SMAPI `ModContext` JSON without ever failing or panicking.
    ///
    /// Supports both `PascalCase` and `camelCase` field names, scalar or string `Platform` values,
    /// and both string and SMAPI `SemanticVersion` object representations for versions.
    #[must_use]
    pub fn from_raw_json(raw_json: impl Into<String>, max_mods: usize) -> Self {
        let raw_json = raw_json.into();
        let value: Value = match serde_json::from_str(&raw_json) {
            Ok(val) => val,
            Err(err) => {
                return Self {
                    raw_json,
                    parse_status: SmapiContextParseStatus::MalformedJson {
                        error: err.to_string(),
                    },
                    is_host: None,
                    platform: None,
                    game_version: None,
                    api_version: None,
                    mods: Vec::new(),
                };
            }
        };

        let Some(obj) = value.as_object() else {
            return Self {
                raw_json,
                parse_status: SmapiContextParseStatus::UnexpectedJsonRoot,
                is_host: None,
                platform: None,
                game_version: None,
                api_version: None,
                mods: Vec::new(),
            };
        };

        let is_host = find_field_ci(obj, &["IsHost"]).and_then(Value::as_bool);
        let platform = find_field_ci(obj, &["Platform"]).and_then(extract_scalar_string);
        let game_version = find_field_ci(obj, &["GameVersion"]).and_then(extract_version);
        let api_version = find_field_ci(obj, &["ApiVersion"]).and_then(extract_version);

        let (mods, skipped_mod_entries, truncated_mods) = match find_field_ci(obj, &["Mods"]) {
            None | Some(Value::Null) => (Vec::new(), 0, false),
            Some(Value::Array(entries)) => parse_mods_array(entries, max_mods),
            Some(_) => (Vec::new(), 1, false),
        };

        let parse_status = if skipped_mod_entries == 0 && !truncated_mods {
            SmapiContextParseStatus::Parsed
        } else {
            SmapiContextParseStatus::ParsedWithWarnings {
                skipped_mod_entries,
                truncated_mods,
            }
        };

        Self {
            raw_json,
            parse_status,
            is_host,
            platform,
            game_version,
            api_version,
            mods,
        }
    }

    /// Constructs a canonical valid [`SmapiModContext`] from structured fields (useful for
    /// `MockClient` and synthetic tests).
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if JSON serialization fails.
    pub fn from_mods(
        game_version: Option<String>,
        api_version: Option<String>,
        mods: Vec<SmapiModInfo>,
    ) -> Result<Self, serde_json::Error> {
        let mut root = Map::new();
        if let Some(ver) = &game_version {
            root.insert("GameVersion".to_owned(), Value::String(ver.clone()));
        }
        if let Some(api) = &api_version {
            root.insert("ApiVersion".to_owned(), Value::String(api.clone()));
        }
        let mod_values: Vec<Value> = mods
            .iter()
            .map(|m| {
                let mut entry = Map::new();
                entry.insert("ID".to_owned(), Value::String(m.id.clone()));
                if let Some(name) = &m.name {
                    entry.insert("Name".to_owned(), Value::String(name.clone()));
                }
                if let Some(ver) = &m.version {
                    entry.insert("Version".to_owned(), Value::String(ver.clone()));
                }
                Value::Object(entry)
            })
            .collect();
        root.insert("Mods".to_owned(), Value::Array(mod_values));

        let raw_json = serde_json::to_string(&Value::Object(root))?;
        Ok(Self::from_raw_json(raw_json, mods.len().max(1)))
    }

    /// Returns `true` if `raw_json` parsed as a JSON object (`Parsed` or `ParsedWithWarnings`).
    #[must_use]
    pub const fn is_valid_json(&self) -> bool {
        matches!(
            self.parse_status,
            SmapiContextParseStatus::Parsed | SmapiContextParseStatus::ParsedWithWarnings { .. }
        )
    }

    /// Case-insensitively checks whether `mod_id` is listed in [`Self::mods`].
    #[must_use]
    pub fn has_mod(&self, mod_id: &str) -> bool {
        self.mods
            .iter()
            .any(|entry| entry.id.eq_ignore_ascii_case(mod_id))
    }
}

/// Strategy trait isolating the wire encoding of [`SmapiModContext`] (`255`).
///
/// Provisional (Stardew Valley 1.6.15 / SMAPI): isolates `ModContext` framing; requires live
/// verification Gate L1.
pub trait SmapiModContextCodec {
    /// Encodes a [`SmapiModContext`] payload into `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] if `raw_json` exceeds [`PacketLimits::max_smapi_context_bytes`].
    fn encode_payload(
        &self,
        message: &SmapiModContext,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError>;

    /// Decodes a [`SmapiModContext`] payload from `reader` with tolerant JSON parsing.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] only on binary wire errors (truncated string, invalid UTF-8, or
    /// exceeding `max_smapi_context_bytes`), never on malformed JSON content.
    fn decode_payload(&self, reader: &mut BinaryReader<'_>)
    -> Result<SmapiModContext, PacketError>;

    /// Encodes into an [`OutgoingMessage`] with [`MessageType::SmapiModContext`].
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`SmapiModContextCodec::encode_payload`].
    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &SmapiModContext,
    ) -> Result<OutgoingMessage, PacketError>;

    /// Decodes from an [`OutgoingMessage`], verifying [`MessageType::SmapiModContext`].
    ///
    /// # Errors
    ///
    /// Returns [`PacketError::UnexpectedMessageType`] or binary framing errors.
    fn decode_envelope(&self, envelope: &OutgoingMessage) -> Result<SmapiModContext, PacketError>;
}

/// Default `PROVISIONAL` SMAPI codec for [`SmapiModContext`] (`255`).
///
/// Provisional (Stardew Valley 1.6.15 / SMAPI): encodes `raw_json` as a `.NET` UTF-8 string and
/// parses it tolerantly via [`SmapiModContext::from_raw_json`]; requires live verification Gate L1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvisionalV16SmapiContextCodec {
    limits: PacketLimits,
}

impl ProvisionalV16SmapiContextCodec {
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

impl SmapiModContextCodec for ProvisionalV16SmapiContextCodec {
    fn encode_payload(
        &self,
        message: &SmapiModContext,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError> {
        let mut bounded = BinaryWriter::with_limits(cap_binary_limits(
            writer.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_smapi_context_bytes()),
        ));
        bounded.write_str(&message.raw_json)?;
        writer.write_bytes(bounded.as_slice());
        Ok(())
    }

    fn decode_payload(
        &self,
        reader: &mut BinaryReader<'_>,
    ) -> Result<SmapiModContext, PacketError> {
        let binary_limits = cap_binary_limits(
            reader.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_smapi_context_bytes()),
        );
        let mut bounded = BinaryReader::with_limits(reader.as_slice(), binary_limits);
        let raw_json = bounded.read_string()?;
        reader.advance(bounded.position());
        Ok(SmapiModContext::from_raw_json(
            raw_json,
            self.limits.max_smapi_mods(),
        ))
    }

    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &SmapiModContext,
    ) -> Result<OutgoingMessage, PacketError> {
        let mut writer = BinaryWriter::with_limits(
            self.limits
                .binary_limits_for_strings(self.limits.max_smapi_context_bytes()),
        );
        self.encode_payload(message, &mut writer)?;
        Ok(OutgoingMessage::new(
            MessageType::SmapiModContext,
            source_farmer_id,
            writer.into_bytes(),
        ))
    }

    fn decode_envelope(&self, envelope: &OutgoingMessage) -> Result<SmapiModContext, PacketError> {
        if envelope.message_type != MessageType::SmapiModContext {
            return Err(PacketError::UnexpectedMessageType {
                expected: MessageType::SmapiModContext,
                actual: envelope.message_type,
            });
        }
        let mut reader = BinaryReader::with_limits(
            &envelope.payload,
            self.limits
                .binary_limits_for_strings(self.limits.max_smapi_context_bytes()),
        );
        let decoded = self.decode_payload(&mut reader)?;
        reader.ensure_empty()?;
        Ok(decoded)
    }
}

/// Custom SMAPI mod-to-mod or plugin-to-mod message (`MessageType::SmapiModMessage = 254`).
///
/// Provisional (Stardew Valley 1.6.15 / SMAPI): wire header framing requires live verification
/// Gate L1 (scenario 7 with an active multiplayer SMAPI mod).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmapiModMessage {
    /// Sender unique mod ID (e.g. `"Author.ProximityVoice"`).
    pub from_mod_id: String,
    /// Mod-defined channel / message type identifier.
    pub message_type: String,
    /// Target mod IDs (empty broadcasts to all listening mods).
    pub to_mod_ids: Vec<String>,
    /// Target farmer IDs (empty broadcasts to all connected players).
    pub to_player_ids: Vec<i64>,
    /// Opaque payload bytes (typically UTF-8 JSON, preserved losslessly even if non-JSON).
    pub data: Bytes,
}

impl SmapiModMessage {
    /// Creates a broadcast [`SmapiModMessage`] targeting all listening mods and players.
    #[must_use]
    pub fn broadcast(
        from_mod_id: impl Into<String>,
        message_type: impl Into<String>,
        data: impl Into<Bytes>,
    ) -> Self {
        Self {
            from_mod_id: from_mod_id.into(),
            message_type: message_type.into(),
            to_mod_ids: Vec::new(),
            to_player_ids: Vec::new(),
            data: data.into(),
        }
    }

    /// Interprets [`Self::data`] as a borrowed UTF-8 string slice.
    ///
    /// # Errors
    ///
    /// Returns [`std::str::Utf8Error`] if `data` is not valid UTF-8.
    pub fn data_as_str(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.data)
    }

    /// Parses [`Self::data`] as a [`serde_json::Value`].
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if `data` is not valid JSON.
    pub fn data_as_json(&self) -> Result<Value, serde_json::Error> {
        serde_json::from_slice(&self.data)
    }
}

/// Strategy trait isolating the wire encoding of [`SmapiModMessage`] (`254`).
///
/// Provisional (Stardew Valley 1.6.15 / SMAPI): isolates `ModMessage` framing; requires live
/// verification Gate L1.
pub trait SmapiModMessageCodec {
    /// Encodes a [`SmapiModMessage`] payload into `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] if any string, target list, or data payload exceeds limits.
    fn encode_payload(
        &self,
        message: &SmapiModMessage,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError>;

    /// Decodes a [`SmapiModMessage`] payload from `reader`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] on truncated, invalid UTF-8, or oversized inputs.
    fn decode_payload(&self, reader: &mut BinaryReader<'_>)
    -> Result<SmapiModMessage, PacketError>;

    /// Encodes into an [`OutgoingMessage`] with [`MessageType::SmapiModMessage`].
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`SmapiModMessageCodec::encode_payload`].
    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &SmapiModMessage,
    ) -> Result<OutgoingMessage, PacketError>;

    /// Decodes from an [`OutgoingMessage`], verifying [`MessageType::SmapiModMessage`].
    ///
    /// # Errors
    ///
    /// Returns [`PacketError::UnexpectedMessageType`] or any payload decoding error.
    fn decode_envelope(&self, envelope: &OutgoingMessage) -> Result<SmapiModMessage, PacketError>;
}

/// Default `PROVISIONAL` SMAPI codec for [`SmapiModMessage`] (`254`).
///
/// Provisional (Stardew Valley 1.6.15 / SMAPI): encodes `from_mod_id` + `message_type` +
/// `u16 LE to_mod_ids` + `u16 LE to_player_ids` + `WriteSkippable data`; requires live
/// verification Gate L1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvisionalV16SmapiMessageCodec {
    limits: PacketLimits,
}

impl ProvisionalV16SmapiMessageCodec {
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

impl SmapiModMessageCodec for ProvisionalV16SmapiMessageCodec {
    fn encode_payload(
        &self,
        message: &SmapiModMessage,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError> {
        let max_targets = self.limits.max_smapi_targets().min(usize::from(u16::MAX));
        let mod_count = checked_u16_len(message.to_mod_ids.len(), max_targets, "smapi_to_mod_ids")?;
        let player_count = checked_u16_len(
            message.to_player_ids.len(),
            max_targets,
            "smapi_to_player_ids",
        )?;

        let mut bounded = BinaryWriter::with_limits(cap_binary_limits(
            writer.limits(),
            self.limits.binary_limits_for_smapi_message(),
        ));
        bounded.write_str(&message.from_mod_id)?;
        bounded.write_str(&message.message_type)?;
        bounded.write_u16(mod_count);
        for target_mod in &message.to_mod_ids {
            bounded.write_str(target_mod)?;
        }
        bounded.write_u16(player_count);
        for &player_id in &message.to_player_ids {
            bounded.write_i64(player_id);
        }
        bounded.write_skippable_bytes(&message.data)?;
        writer.write_bytes(bounded.as_slice());
        Ok(())
    }

    fn decode_payload(
        &self,
        reader: &mut BinaryReader<'_>,
    ) -> Result<SmapiModMessage, PacketError> {
        let binary_limits = cap_binary_limits(
            reader.limits(),
            self.limits.binary_limits_for_smapi_message(),
        );
        let mut bounded = BinaryReader::with_limits(reader.as_slice(), binary_limits);
        let from_mod_id = bounded.read_string()?;
        let message_type = bounded.read_string()?;

        let max_targets = self.limits.max_smapi_targets();
        let mod_count = usize::from(bounded.read_u16()?);
        if mod_count > max_targets {
            return Err(PacketError::CollectionTooLarge {
                kind: "smapi_to_mod_ids",
                len: mod_count,
                max: max_targets,
            });
        }
        let mut to_mod_ids = Vec::with_capacity(mod_count.min(bounded.remaining()));
        for _ in 0..mod_count {
            to_mod_ids.push(bounded.read_string()?);
        }

        let player_count = usize::from(bounded.read_u16()?);
        if player_count > max_targets {
            return Err(PacketError::CollectionTooLarge {
                kind: "smapi_to_player_ids",
                len: player_count,
                max: max_targets,
            });
        }
        let mut to_player_ids = Vec::with_capacity(player_count.min(bounded.remaining() / 8));
        for _ in 0..player_count {
            to_player_ids.push(bounded.read_i64()?);
        }

        let data = Bytes::copy_from_slice(bounded.read_skippable_slice()?);
        reader.advance(bounded.position());
        Ok(SmapiModMessage {
            from_mod_id,
            message_type,
            to_mod_ids,
            to_player_ids,
            data,
        })
    }

    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &SmapiModMessage,
    ) -> Result<OutgoingMessage, PacketError> {
        let mut writer = BinaryWriter::with_limits(self.limits.binary_limits_for_smapi_message());
        self.encode_payload(message, &mut writer)?;
        Ok(OutgoingMessage::new(
            MessageType::SmapiModMessage,
            source_farmer_id,
            writer.into_bytes(),
        ))
    }

    fn decode_envelope(&self, envelope: &OutgoingMessage) -> Result<SmapiModMessage, PacketError> {
        if envelope.message_type != MessageType::SmapiModMessage {
            return Err(PacketError::UnexpectedMessageType {
                expected: MessageType::SmapiModMessage,
                actual: envelope.message_type,
            });
        }
        let mut reader = BinaryReader::with_limits(
            &envelope.payload,
            self.limits.binary_limits_for_smapi_message(),
        );
        let decoded = self.decode_payload(&mut reader)?;
        reader.ensure_empty()?;
        Ok(decoded)
    }
}

fn checked_u16_len(len: usize, max: usize, kind: &'static str) -> Result<u16, PacketError> {
    if len > max {
        return Err(PacketError::CollectionTooLarge { kind, len, max });
    }
    u16::try_from(len).map_err(|_| PacketError::CollectionTooLarge { kind, len, max })
}

fn find_field_ci<'a>(map: &'a Map<String, Value>, names: &[&str]) -> Option<&'a Value> {
    for &name in names {
        if let Some(val) = map.get(name) {
            return Some(val);
        }
    }
    for (key, val) in map {
        if names
            .iter()
            .any(|candidate| key.eq_ignore_ascii_case(candidate))
        {
            return Some(val);
        }
    }
    None
}

fn extract_scalar_string(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn extract_version(value: &Value) -> Option<String> {
    if let Some(s) = value.as_str() {
        return Some(s.to_owned());
    }
    let obj = value.as_object()?;
    let major = find_field_ci(obj, &["MajorVersion", "Major"])?.as_i64()?;
    let minor = find_field_ci(obj, &["MinorVersion", "Minor"]).and_then(Value::as_i64)?;
    let patch = find_field_ci(obj, &["PatchVersion", "Patch"])
        .and_then(Value::as_i64)
        .unwrap_or(0);

    let mut out = format!("{major}.{minor}.{patch}");
    if let Some(pre) = find_field_ci(obj, &["PrereleaseTag", "Prerelease"]).and_then(Value::as_str)
        && !pre.is_empty()
    {
        out.push('-');
        out.push_str(pre);
    }
    if let Some(build) = find_field_ci(obj, &["BuildMetadata", "Build"]).and_then(Value::as_str)
        && !build.is_empty()
    {
        out.push('+');
        out.push_str(build);
    }
    Some(out)
}

fn parse_mods_array(entries: &[Value], max_mods: usize) -> (Vec<SmapiModInfo>, usize, bool) {
    let mut mods = Vec::with_capacity(entries.len().min(max_mods));
    let mut skipped = 0usize;
    let mut truncated = false;

    for entry in entries {
        if mods.len() >= max_mods {
            truncated = true;
            break;
        }
        let Some(obj) = entry.as_object() else {
            skipped = skipped.saturating_add(1);
            continue;
        };
        let Some(id) = find_field_ci(obj, &["ID"])
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                find_field_ci(obj, &["UniqueID"])
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
            })
        else {
            skipped = skipped.saturating_add(1);
            continue;
        };
        let name = find_field_ci(obj, &["Name"])
            .and_then(Value::as_str)
            .map(str::to_owned);
        let version = find_field_ci(obj, &["Version"]).and_then(extract_version);
        mods.push(SmapiModInfo {
            id: id.to_owned(),
            name,
            version,
        });
    }

    (mods, skipped, truncated)
}
