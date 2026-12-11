//! `NetRoot` XML full-state wrapper and isolated [`NetRootCodec`] trait.
//!
//! Provisional (Stardew Valley 1.6.15): exact `NetRoot.WriteFull` / `ReadFull` binary framing and
//! XML envelope metadata are `PENDING_CAPTURE` and isolated behind [`NetRootCodec`]; requires live
//! verification Gate L1.

use bytes::Bytes;

use crate::binary::{BinaryError, BinaryLimits, BinaryReader, BinaryWriter, LengthKind};
use crate::packets::cap_binary_limits;

use super::xml::{XmlElement, parse_xml_document, write_xml_document};
use super::{NetcodeError, XmlLimits};

/// Parsed full-state `NetRoot` XML document (`AvailableFarmhands`, `ServerIntroduction`,
/// `LocationIntroduction`).
///
/// Provisional (Stardew Valley 1.6.15): optional `clock_tick` metadata and exact XML declaration
/// conventions require live verification Gate L1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetRootDocument {
    /// Root XML element (e.g. `<Farmer>`, `<GameLocation>`, `<NetWorldState>`).
    pub root: XmlElement,
    /// Whether an XML declaration (`<?xml version="1.0" encoding="utf-8"?>`) is emitted/present.
    pub include_xml_declaration: bool,
    /// Optional root clock tick carried by `NetRootWireFraming::ClockAndSkippableUtf8`.
    pub clock_tick: Option<i32>,
}

impl NetRootDocument {
    /// Creates a [`NetRootDocument`] that emits an XML UTF-8 declaration (`include_xml_declaration = true`).
    #[must_use]
    pub const fn new(root: XmlElement) -> Self {
        Self {
            root,
            include_xml_declaration: true,
            clock_tick: None,
        }
    }

    /// Creates a [`NetRootDocument`] without a leading XML declaration.
    #[must_use]
    pub const fn without_declaration(root: XmlElement) -> Self {
        Self {
            root,
            include_xml_declaration: false,
            clock_tick: None,
        }
    }

    /// Attaches an optional root clock tick and returns `self`.
    #[must_use]
    pub const fn with_clock_tick(mut self, tick: i32) -> Self {
        self.clock_tick = Some(tick);
        self
    }

    /// Returns the tag name of the root element.
    #[must_use]
    pub fn root_tag(&self) -> &str {
        &self.root.name
    }

    /// Parses a [`NetRootDocument`] directly from a UTF-8 XML string under `limits`.
    ///
    /// # Errors
    ///
    /// Returns [`NetcodeError`] if the XML violates size/depth/element limits, contains
    /// `<!DOCTYPE>` or unknown entities, or is malformed.
    pub fn parse_xml(xml: &str, limits: XmlLimits) -> Result<Self, NetcodeError> {
        let (root, include_xml_declaration) = parse_xml_document(xml, limits)?;
        Ok(Self {
            root,
            include_xml_declaration,
            clock_tick: None,
        })
    }

    /// Parses a [`NetRootDocument`] directly from UTF-8 XML bytes under `limits`.
    ///
    /// # Errors
    ///
    /// Returns [`NetcodeError`] on oversized input, invalid UTF-8, or XML validation/parse error.
    pub fn parse_xml_bytes(bytes: &[u8], limits: XmlLimits) -> Result<Self, NetcodeError> {
        if bytes.len() > limits.max_xml_bytes() {
            return Err(NetcodeError::XmlTooLarge {
                len: bytes.len(),
                max: limits.max_xml_bytes(),
            });
        }
        let xml = std::str::from_utf8(bytes)?;
        Self::parse_xml(xml, limits)
    }

    /// Serializes this document to canonical UTF-8 XML under `limits`.
    ///
    /// # Errors
    ///
    /// Returns [`NetcodeError`] on invalid XML names or limit violations.
    pub fn to_xml_string(&self, limits: XmlLimits) -> Result<String, NetcodeError> {
        write_xml_document(&self.root, self.include_xml_declaration, limits)
    }
}

/// Wire framing strategy used around `NetRoot` XML payloads.
///
/// Provisional (Stardew Valley 1.6.15): exact binary envelope used by `NetRoot.WriteFull` /
/// `ReadFull` is `PENDING_CAPTURE`; requires live verification Gate L1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NetRootWireFraming {
    /// `WriteSkippable` block (`i32 LE` byte length + UTF-8 XML bytes).
    #[default]
    SkippableUtf8,
    /// `.NET` 7-bit length-prefixed UTF-8 string (`BinaryWriter.Write(string)`).
    LengthPrefixedString,
    /// Leading `i32 LE` root clock tick followed by a `WriteSkippable` UTF-8 XML payload.
    ClockAndSkippableUtf8,
}

/// Wire codec for Stardew Valley `NetRoot` XML full-state snapshots.
///
/// Provisional (Stardew Valley 1.6.15): isolated behind a trait so live verification (`Gate L1`)
/// changes affect only this adapter and never leak into `valleyd-world` or `valleyd-server`.
pub trait NetRootCodec {
    /// Encodes `document` into `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`NetcodeError`] on XML serialization or binary limit failure.
    fn encode_root(
        &self,
        document: &NetRootDocument,
        writer: &mut BinaryWriter,
    ) -> Result<(), NetcodeError>;

    /// Decodes a [`NetRootDocument`] from `reader`.
    ///
    /// # Errors
    ///
    /// Returns [`NetcodeError`] on binary truncation, invalid UTF-8, or XML validation/parse error.
    fn decode_root(&self, reader: &mut BinaryReader<'_>) -> Result<NetRootDocument, NetcodeError>;

    /// Convenience helper encoding `document` into standalone [`Bytes`].
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::encode_root`].
    fn encode_root_to_bytes(&self, document: &NetRootDocument) -> Result<Bytes, NetcodeError> {
        let mut writer = BinaryWriter::new();
        self.encode_root(document, &mut writer)?;
        Ok(writer.into_bytes())
    }

    /// Convenience helper decoding a complete `NetRoot` buffer (rejecting trailing bytes).
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::decode_root`] plus [`crate::binary::BinaryError::TrailingBytes`].
    fn decode_root_from_bytes(&self, bytes: &[u8]) -> Result<NetRootDocument, NetcodeError> {
        let mut reader = BinaryReader::new(bytes);
        let doc = self.decode_root(&mut reader)?;
        reader.ensure_empty()?;
        Ok(doc)
    }
}

/// Configurable `PROVISIONAL` Stardew Valley 1.6.15 [`NetRootCodec`].
///
/// Provisional (Stardew Valley 1.6.15): defaults to [`NetRootWireFraming::SkippableUtf8`] and
/// [`XmlLimits::default()`]; requires live verification Gate L1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvisionalV16NetRootCodec {
    framing: NetRootWireFraming,
    limits: XmlLimits,
}

impl ProvisionalV16NetRootCodec {
    /// Creates a codec with default `PROVISIONAL` framing and [`XmlLimits::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a codec with explicit wire framing and [`XmlLimits`].
    #[must_use]
    pub const fn with_config(framing: NetRootWireFraming, limits: XmlLimits) -> Self {
        Self { framing, limits }
    }

    /// Returns the configured [`NetRootWireFraming`].
    #[must_use]
    pub const fn framing(&self) -> NetRootWireFraming {
        self.framing
    }

    /// Returns the active [`XmlLimits`].
    #[must_use]
    pub const fn limits(&self) -> XmlLimits {
        self.limits
    }

    fn binary_limits(&self) -> BinaryLimits {
        self.limits.to_binary_limits()
    }
}

impl NetRootCodec for ProvisionalV16NetRootCodec {
    fn encode_root(
        &self,
        document: &NetRootDocument,
        writer: &mut BinaryWriter,
    ) -> Result<(), NetcodeError> {
        let xml = document.to_xml_string(self.limits)?;
        let binary_limits = cap_binary_limits(writer.limits(), self.binary_limits());
        let mut bounded = BinaryWriter::with_limits(binary_limits);

        match self.framing {
            NetRootWireFraming::SkippableUtf8 => {
                bounded.write_skippable_bytes(xml.as_bytes())?;
            }
            NetRootWireFraming::LengthPrefixedString => {
                // Frame as `.NET` 7-bit length + UTF-8 bytes bounded by `max_xml_bytes` and
                // `max_bytes_slice` (4 MiB default) rather than `max_string_bytes` (256 KiB), so
                // streaming composition with `BinaryWriter::new()` supports full 2 MiB `NetRoot` XML.
                let max_len = binary_limits
                    .max_bytes_slice()
                    .min(self.limits.max_xml_bytes())
                    .min(i32::MAX as usize);
                if xml.len() > max_len {
                    return Err(NetcodeError::XmlTooLarge {
                        len: xml.len(),
                        max: max_len,
                    });
                }
                let len_u32 = u32::try_from(xml.len()).map_err(|_| NetcodeError::XmlTooLarge {
                    len: xml.len(),
                    max: max_len,
                })?;
                bounded.write_7bit_encoded_u32(len_u32);
                bounded.write_bytes(xml.as_bytes());
            }
            NetRootWireFraming::ClockAndSkippableUtf8 => {
                bounded.write_i32(document.clock_tick.unwrap_or(0));
                bounded.write_skippable_bytes(xml.as_bytes())?;
            }
        }

        writer.write_bytes(bounded.as_slice());
        Ok(())
    }

    fn decode_root(&self, reader: &mut BinaryReader<'_>) -> Result<NetRootDocument, NetcodeError> {
        let binary_limits = cap_binary_limits(reader.limits(), self.binary_limits());
        let mut bounded = BinaryReader::with_limits(reader.as_slice(), binary_limits);

        let (clock_tick, xml_bytes) = match self.framing {
            NetRootWireFraming::SkippableUtf8 => (None, bounded.read_skippable_slice()?),
            NetRootWireFraming::LengthPrefixedString => {
                let raw_len = bounded.read_7bit_encoded_i32()?;
                if raw_len < 0 {
                    return Err(NetcodeError::Binary(BinaryError::NegativeLength {
                        kind: LengthKind::String,
                        value: raw_len,
                    }));
                }
                let max_len = binary_limits
                    .max_bytes_slice()
                    .min(self.limits.max_xml_bytes());
                let len = usize::try_from(raw_len).map_err(|_| NetcodeError::XmlTooLarge {
                    len: usize::MAX,
                    max: max_len,
                })?;
                if len > max_len {
                    return Err(NetcodeError::XmlTooLarge { len, max: max_len });
                }
                (None, bounded.read_bytes(len)?)
            }
            NetRootWireFraming::ClockAndSkippableUtf8 => {
                let tick = bounded.read_i32()?;
                let slice = bounded.read_skippable_slice()?;
                (Some(tick), slice)
            }
        };

        let mut doc = NetRootDocument::parse_xml_bytes(xml_bytes, self.limits)?;
        doc.clock_tick = clock_tick;
        reader.advance(bounded.position());
        Ok(doc)
    }

    fn encode_root_to_bytes(&self, document: &NetRootDocument) -> Result<Bytes, NetcodeError> {
        let mut writer = BinaryWriter::with_limits(self.binary_limits());
        self.encode_root(document, &mut writer)?;
        Ok(writer.into_bytes())
    }

    fn decode_root_from_bytes(&self, bytes: &[u8]) -> Result<NetRootDocument, NetcodeError> {
        let mut reader = BinaryReader::with_limits(bytes, self.binary_limits());
        let doc = self.decode_root(&mut reader)?;
        reader.ensure_empty()?;
        Ok(doc)
    }
}
