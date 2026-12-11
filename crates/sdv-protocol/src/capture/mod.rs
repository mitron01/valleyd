//! Versioned streaming `.vcap` traffic capture format (`VCAP v1`, `VERIFIED`).
//!
//! Operates strictly over [`std::io::Read`] and [`std::io::Write`] with hard pre-allocation
//! safety limits, IEEE `CRC32` integrity checks, monotonic microsecond timestamps, and zero
//! dependency on sockets or transport crates.
//!
//! ```
//! use std::io::Cursor;
//! use std::net::{IpAddr, Ipv4Addr, SocketAddr};
//! use bytes::Bytes;
//! use sdv_protocol::capture::{
//!     CaptureReader, CaptureRecord, CaptureWriter, Direction, SessionMetadata,
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let meta = SessionMetadata {
//!     game_version: Some("1.6.15".to_owned()),
//!     ..SessionMetadata::default()
//! };
//! let mut writer = CaptureWriter::new(Vec::new(), meta.clone())?;
//! let record = CaptureRecord {
//!     timestamp_micros: 42,
//!     direction: Direction::C2S,
//!     source: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000),
//!     destination: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24642),
//!     datagram: Bytes::from_static(&[136, 0, 0, 0, 0]),
//!     annotations: Vec::new(),
//! };
//! writer.write_record(&record)?;
//! let raw = writer.into_inner();
//!
//! let mut reader = CaptureReader::new(Cursor::new(raw))?;
//! assert_eq!(reader.header(), &meta);
//! assert_eq!(reader.next_record()?, Some(record));
//! assert_eq!(reader.next_record()?, None);
//! # Ok(())
//! # }
//! ```

mod crc32;
mod wire;

use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::SocketAddr;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use self::crc32::crc32_ieee;
use self::wire::{decode_metadata, decode_record_body, encode_metadata, encode_record_body};

/// Four-byte file magic prefix identifying a `.vcap` capture stream (`"VCAP"`).
pub const VCAP_MAGIC: [u8; 4] = *b"VCAP";

/// Current supported `.vcap` format version (`1`).
pub const VCAP_FORMAT_VERSION: u16 = 1;

/// Fixed prefix size of a `.vcap` file header before variable metadata bytes (`16` bytes).
pub const VCAP_HEADER_FIXED_LEN: usize = 16;

/// Fixed envelope prefix size of every `.vcap` record (`record_len: u32` + `record_crc32: u32`).
pub const VCAP_RECORD_ENVELOPE_LEN: usize = 8;

/// Default maximum encoded byte size of [`SessionMetadata`] (`64 KiB`).
pub const DEFAULT_MAX_METADATA_BYTES: usize = 64 * 1024;

/// Default maximum encoded byte size of a single record body (`128 KiB`).
pub const DEFAULT_MAX_RECORD_BYTES: usize = 128 * 1024;

/// Default maximum raw UDP datagram payload length (`65_507` bytes, IPv4 UDP max).
pub const DEFAULT_MAX_DATAGRAM_BYTES: usize = 65_507;

/// Default maximum diagnostic annotations attached to a single record.
pub const DEFAULT_MAX_ANNOTATIONS_PER_RECORD: usize = 256;

/// Default maximum UTF-8 byte length for any text field in metadata or annotations.
pub const DEFAULT_MAX_TEXT_BYTES: usize = 4096;

/// Hard anti-OOM and structural limits enforced by [`CaptureWriter`] and [`CaptureReader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureLimits {
    max_metadata_bytes: usize,
    max_record_bytes: usize,
    max_datagram_bytes: usize,
    max_annotations_per_record: usize,
    max_text_bytes: usize,
}

impl Default for CaptureLimits {
    fn default() -> Self {
        Self {
            max_metadata_bytes: DEFAULT_MAX_METADATA_BYTES,
            max_record_bytes: DEFAULT_MAX_RECORD_BYTES,
            max_datagram_bytes: DEFAULT_MAX_DATAGRAM_BYTES,
            max_annotations_per_record: DEFAULT_MAX_ANNOTATIONS_PER_RECORD,
            max_text_bytes: DEFAULT_MAX_TEXT_BYTES,
        }
    }
}

impl CaptureLimits {
    /// Returns a copy with an updated maximum encoded [`SessionMetadata`] byte length.
    #[must_use]
    pub const fn with_max_metadata_bytes(mut self, max: usize) -> Self {
        self.max_metadata_bytes = max;
        self
    }

    /// Returns a copy with an updated maximum encoded record body byte length.
    #[must_use]
    pub const fn with_max_record_bytes(mut self, max: usize) -> Self {
        self.max_record_bytes = max;
        self
    }

    /// Returns a copy with an updated maximum raw UDP datagram byte length.
    #[must_use]
    pub const fn with_max_datagram_bytes(mut self, max: usize) -> Self {
        self.max_datagram_bytes = max;
        self
    }

    /// Returns a copy with an updated maximum number of annotations per record.
    #[must_use]
    pub const fn with_max_annotations_per_record(mut self, max: usize) -> Self {
        self.max_annotations_per_record = max;
        self
    }

    /// Returns a copy with an updated maximum UTF-8 byte length for metadata/annotation strings.
    #[must_use]
    pub const fn with_max_text_bytes(mut self, max: usize) -> Self {
        self.max_text_bytes = max;
        self
    }

    /// Returns the configured maximum encoded metadata length in bytes.
    #[must_use]
    pub const fn max_metadata_bytes(&self) -> usize {
        self.max_metadata_bytes
    }

    /// Returns the configured maximum encoded record body length in bytes.
    #[must_use]
    pub const fn max_record_bytes(&self) -> usize {
        self.max_record_bytes
    }

    /// Returns the configured maximum raw UDP datagram length in bytes.
    #[must_use]
    pub const fn max_datagram_bytes(&self) -> usize {
        self.max_datagram_bytes
    }

    /// Returns the configured maximum annotation count per record.
    #[must_use]
    pub const fn max_annotations_per_record(&self) -> usize {
        self.max_annotations_per_record
    }

    /// Returns the configured maximum UTF-8 text field length in bytes.
    #[must_use]
    pub const fn max_text_bytes(&self) -> usize {
        self.max_text_bytes
    }

    /// Validates that all configured limits are non-zero and fit wire integer widths.
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError::InvalidLimit`] if any limit is zero or exceeds wire bounds.
    pub fn validate(&self) -> Result<(), CaptureError> {
        if self.max_metadata_bytes == 0 || u32::try_from(self.max_metadata_bytes).is_err() {
            return Err(CaptureError::InvalidLimit {
                field: "max_metadata_bytes",
            });
        }
        if self.max_record_bytes == 0 || u32::try_from(self.max_record_bytes).is_err() {
            return Err(CaptureError::InvalidLimit {
                field: "max_record_bytes",
            });
        }
        if u32::try_from(self.max_datagram_bytes).is_err() {
            return Err(CaptureError::InvalidLimit {
                field: "max_datagram_bytes",
            });
        }
        if self.max_annotations_per_record > usize::from(u16::MAX) {
            return Err(CaptureError::InvalidLimit {
                field: "max_annotations_per_record",
            });
        }
        if self.max_text_bytes == 0 || self.max_text_bytes > usize::from(u16::MAX) {
            return Err(CaptureError::InvalidLimit {
                field: "max_text_bytes",
            });
        }
        Ok(())
    }
}

/// Optional session-level metadata stored in the `.vcap` file header.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMetadata {
    /// Session start wall-clock timestamp in Unix microseconds, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_unix_micros: Option<u64>,
    /// Local UDP socket address listened on by the capturing proxy, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_addr: Option<SocketAddr>,
    /// Upstream UDP socket address forwarded to by the capturing proxy, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_addr: Option<SocketAddr>,
    /// Optional game version tag (for example `"1.6.15"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_version: Option<String>,
    /// Optional operator notes describing the capture scenario.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Packet flow direction relative to the proxied client and upstream server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    /// Client-to-server datagram (`C2S`, wire discriminant `0`).
    C2S,
    /// Server-to-client datagram (`S2C`, wire discriminant `1`).
    S2C,
}

impl Direction {
    /// Encodes the direction into its single-byte `.vcap` wire discriminant.
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::C2S => 0,
            Self::S2C => 1,
        }
    }

    /// Decodes a single-byte `.vcap` wire discriminant into [`Direction`].
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError::InvalidDirection`] if `raw` is neither `0` nor `1`.
    pub const fn from_wire(raw: u8) -> Result<Self, CaptureError> {
        match raw {
            0 => Ok(Self::C2S),
            1 => Ok(Self::S2C),
            other => Err(CaptureError::InvalidDirection { raw: other }),
        }
    }
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::C2S => f.write_str("C2S"),
            Self::S2C => f.write_str("S2C"),
        }
    }
}

/// Optional decoded diagnostic annotation attached to a [`CaptureRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureAnnotation {
    /// Short category identifier (for example `"lidgren.control"`, `"lidgren.unknown"`).
    pub kind: String,
    /// Human-readable one-line summary for inspection logs.
    pub summary: String,
    /// Optional wire type discriminant associated with the annotated frame/message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_type: Option<u8>,
    /// Optional 15-bit sequence number associated with the annotated frame.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u16>,
    /// Optional byte length of the annotated payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_len: Option<u32>,
}

/// Single captured UDP datagram record in a `.vcap` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureRecord {
    /// Monotonic microsecond timestamp elapsed since session start.
    pub timestamp_micros: u64,
    /// Packet direction (`C2S` or `S2C`).
    pub direction: Direction,
    /// UDP source address observed by the recorder.
    pub source: SocketAddr,
    /// UDP destination address observed by the recorder.
    pub destination: SocketAddr,
    /// Exact raw UDP datagram bytes preserved without modification.
    pub datagram: Bytes,
    /// Optional diagnostic annotations recorded alongside the raw datagram.
    pub annotations: Vec<CaptureAnnotation>,
}

/// Errors produced while encoding, writing, reading, or validating `.vcap` streams.
#[derive(Debug, Error)]
pub enum CaptureError {
    /// Underlying `std::io` failure.
    #[error("capture I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Invalid [`CaptureLimits`] configuration.
    #[error("invalid capture limit for `{field}`")]
    InvalidLimit {
        /// Name of the invalid limit field.
        field: &'static str,
    },
    /// File does not begin with [`VCAP_MAGIC`].
    #[error("invalid .vcap magic bytes: {found:02X?}")]
    InvalidMagic {
        /// First 4 bytes read from the stream.
        found: [u8; 4],
    },
    /// File declares an unsupported `.vcap` format version.
    #[error("unsupported .vcap format version {found} (supported: {supported})")]
    UnsupportedVersion {
        /// Version declared in the file header.
        found: u16,
        /// Version supported by this reader.
        supported: u16,
    },
    /// File header contains unrecognized non-zero flags.
    #[error("unsupported .vcap header flags: 0x{flags:04X}")]
    UnsupportedFlags {
        /// Raw 16-bit header flags value.
        flags: u16,
    },
    /// Stream ended prematurely while reading the file header or metadata.
    #[error("truncated .vcap header (expected {expected} bytes, got {available})")]
    TruncatedHeader {
        /// Expected byte count.
        expected: usize,
        /// Bytes actually available before EOF.
        available: usize,
    },
    /// Stream ended prematurely inside a record envelope or body.
    #[error("truncated .vcap record #{record_index}: {detail}")]
    TruncatedRecord {
        /// Zero-based index of the truncated record.
        record_index: u64,
        /// Description of the truncated section.
        detail: &'static str,
    },
    /// CRC32 integrity verification failed for metadata or a record.
    #[error(
        ".vcap checksum mismatch in {section}: expected 0x{expected:08X}, computed 0x{actual:08X}"
    )]
    ChecksumMismatch {
        /// Section name (`"header"` or `"record"`).
        section: &'static str,
        /// Expected checksum stored in the stream.
        expected: u32,
        /// Checksum computed over the received bytes.
        actual: u32,
    },
    /// Encoded metadata exceeds [`CaptureLimits::max_metadata_bytes`].
    #[error(".vcap metadata length {len} exceeds maximum {max}")]
    MetadataTooLarge {
        /// Encoded byte length.
        len: usize,
        /// Configured upper bound.
        max: usize,
    },
    /// Encoded record body exceeds [`CaptureLimits::max_record_bytes`].
    #[error(".vcap record length {len} exceeds maximum {max}")]
    RecordTooLarge {
        /// Encoded record body byte length.
        len: usize,
        /// Configured upper bound.
        max: usize,
    },
    /// Raw datagram exceeds [`CaptureLimits::max_datagram_bytes`].
    #[error(".vcap datagram length {len} exceeds maximum {max}")]
    DatagramTooLarge {
        /// Raw datagram length in bytes.
        len: usize,
        /// Configured upper bound.
        max: usize,
    },
    /// Record annotation count exceeds [`CaptureLimits::max_annotations_per_record`].
    #[error(".vcap annotation count {count} exceeds maximum {max}")]
    TooManyAnnotations {
        /// Number of annotations in the record.
        count: usize,
        /// Configured upper bound.
        max: usize,
    },
    /// UTF-8 text field exceeds [`CaptureLimits::max_text_bytes`] or `u16::MAX`.
    #[error(".vcap text field `{field}` length {len} exceeds maximum {max}")]
    TextTooLarge {
        /// Field name.
        field: &'static str,
        /// Byte length of the string.
        len: usize,
        /// Configured upper bound.
        max: usize,
    },
    /// Unknown wire direction discriminant byte.
    #[error("invalid .vcap direction discriminant: {raw}")]
    InvalidDirection {
        /// Raw wire byte.
        raw: u8,
    },
    /// Unknown wire address family tag byte.
    #[error("invalid .vcap address family tag: {raw}")]
    InvalidAddressFamily {
        /// Raw wire byte.
        raw: u8,
    },
    /// Reserved bits set in a metadata or annotation presence bitmask.
    #[error("invalid reserved flags in `{field}`: 0x{flags:02X}")]
    InvalidFlags {
        /// Name of the bitmask field.
        field: &'static str,
        /// Raw bitmask byte.
        flags: u8,
    },
    /// Text field contained invalid UTF-8 bytes.
    #[error("invalid UTF-8 in .vcap field `{field}`")]
    InvalidUtf8 {
        /// Field name.
        field: &'static str,
    },
    /// Unconsumed trailing bytes remained after decoding a metadata or record body.
    #[error("unexpected {trailing} trailing bytes in .vcap {section}")]
    TrailingBytes {
        /// Section name.
        section: &'static str,
        /// Number of unread trailing bytes.
        trailing: usize,
    },
    /// Record timestamp decreased relative to the preceding record.
    #[error(
        "non-monotonic timestamp at record #{record_index}: previous {previous}us > current {current}us"
    )]
    NonMonotonicTimestamp {
        /// Zero-based index of the offending record.
        record_index: u64,
        /// Timestamp of the previous record.
        previous: u64,
        /// Timestamp of the current record.
        current: u64,
    },
    /// Record body was structurally malformed.
    #[error("malformed .vcap record: {detail}")]
    MalformedRecord {
        /// Static description of the structural defect.
        detail: &'static str,
    },
}

/// Streaming writer for versioned `.vcap` capture files over any [`Write`].
#[derive(Debug)]
pub struct CaptureWriter<W> {
    writer: W,
    header: SessionMetadata,
    limits: CaptureLimits,
    record_count: u64,
    last_timestamp_micros: Option<u64>,
}

impl<W: Write> CaptureWriter<W> {
    /// Creates a new `.vcap` writer with default [`CaptureLimits`] and immediately writes the header.
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError`] if metadata validation fails or writing the header fails.
    pub fn new(writer: W, header: SessionMetadata) -> Result<Self, CaptureError> {
        Self::with_limits(writer, header, CaptureLimits::default())
    }

    /// Creates a new `.vcap` writer with custom [`CaptureLimits`] and immediately writes the header.
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError`] if limits/metadata validation fails or writing the header fails.
    pub fn with_limits(
        mut writer: W,
        header: SessionMetadata,
        limits: CaptureLimits,
    ) -> Result<Self, CaptureError> {
        limits.validate()?;
        let meta_body = encode_metadata(&header, &limits)?;
        let meta_len =
            u32::try_from(meta_body.len()).map_err(|_| CaptureError::MetadataTooLarge {
                len: meta_body.len(),
                max: limits.max_metadata_bytes(),
            })?;
        let meta_crc = crc32_ieee(&meta_body);

        let mut prefix = [0u8; VCAP_HEADER_FIXED_LEN];
        prefix[0..4].copy_from_slice(&VCAP_MAGIC);
        prefix[4..6].copy_from_slice(&VCAP_FORMAT_VERSION.to_le_bytes());
        prefix[6..8].copy_from_slice(&0u16.to_le_bytes());
        prefix[8..12].copy_from_slice(&meta_len.to_le_bytes());
        prefix[12..16].copy_from_slice(&meta_crc.to_le_bytes());

        writer.write_all(&prefix)?;
        writer.write_all(&meta_body)?;

        Ok(Self {
            writer,
            header,
            limits,
            record_count: 0,
            last_timestamp_micros: None,
        })
    }

    /// Appends one [`CaptureRecord`] to the `.vcap` stream while enforcing monotonicity and limits.
    ///
    /// All limits and timestamp monotonicity are validated before writing to the underlying sink.
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError`] if the record violates limits/monotonicity or writing fails.
    pub fn write_record(&mut self, record: &CaptureRecord) -> Result<(), CaptureError> {
        if let Some(prev) = self.last_timestamp_micros
            && record.timestamp_micros < prev
        {
            return Err(CaptureError::NonMonotonicTimestamp {
                record_index: self.record_count,
                previous: prev,
                current: record.timestamp_micros,
            });
        }

        let body = encode_record_body(record, &self.limits)?;
        let body_len = u32::try_from(body.len()).map_err(|_| CaptureError::RecordTooLarge {
            len: body.len(),
            max: self.limits.max_record_bytes(),
        })?;
        let body_crc = crc32_ieee(&body);

        let mut envelope = [0u8; VCAP_RECORD_ENVELOPE_LEN];
        envelope[0..4].copy_from_slice(&body_len.to_le_bytes());
        envelope[4..8].copy_from_slice(&body_crc.to_le_bytes());

        self.writer.write_all(&envelope)?;
        self.writer.write_all(&body)?;

        self.record_count = self.record_count.saturating_add(1);
        self.last_timestamp_micros = Some(record.timestamp_micros);
        Ok(())
    }

    /// Flushes the underlying writer.
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError::Io`] if flushing fails.
    pub fn flush(&mut self) -> Result<(), CaptureError> {
        self.writer.flush()?;
        Ok(())
    }

    /// Returns the session metadata written to the header.
    #[must_use]
    pub const fn header(&self) -> &SessionMetadata {
        &self.header
    }

    /// Returns the active [`CaptureLimits`].
    #[must_use]
    pub const fn limits(&self) -> CaptureLimits {
        self.limits
    }

    /// Returns the number of records successfully written so far.
    #[must_use]
    pub const fn record_count(&self) -> u64 {
        self.record_count
    }

    /// Consumes the writer and returns the underlying [`Write`] sink.
    #[must_use]
    pub fn into_inner(self) -> W {
        self.writer
    }
}

/// Streaming reader for versioned `.vcap` capture files over any [`Read`].
#[derive(Debug)]
pub struct CaptureReader<R> {
    reader: R,
    format_version: u16,
    header: SessionMetadata,
    limits: CaptureLimits,
    records_read: u64,
    last_timestamp_micros: Option<u64>,
}

impl<R: Read> CaptureReader<R> {
    /// Opens a `.vcap` stream with default [`CaptureLimits`] and validates its file header.
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError`] on invalid magic, unsupported version, checksum failure, or I/O error.
    pub fn new(reader: R) -> Result<Self, CaptureError> {
        Self::with_limits(reader, CaptureLimits::default())
    }

    /// Opens a `.vcap` stream with custom [`CaptureLimits`] and validates its file header.
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError`] on invalid limits, magic, version, checksum, truncation, or I/O error.
    pub fn with_limits(mut reader: R, limits: CaptureLimits) -> Result<Self, CaptureError> {
        limits.validate()?;

        let mut prefix = [0u8; VCAP_HEADER_FIXED_LEN];
        let filled = read_full_or_short(&mut reader, &mut prefix)?;
        if filled < VCAP_HEADER_FIXED_LEN {
            return Err(CaptureError::TruncatedHeader {
                expected: VCAP_HEADER_FIXED_LEN,
                available: filled,
            });
        }

        let magic = [prefix[0], prefix[1], prefix[2], prefix[3]];
        if magic != VCAP_MAGIC {
            return Err(CaptureError::InvalidMagic { found: magic });
        }

        let format_version = u16::from_le_bytes([prefix[4], prefix[5]]);
        if format_version != VCAP_FORMAT_VERSION {
            return Err(CaptureError::UnsupportedVersion {
                found: format_version,
                supported: VCAP_FORMAT_VERSION,
            });
        }

        let flags = u16::from_le_bytes([prefix[6], prefix[7]]);
        if flags != 0 {
            return Err(CaptureError::UnsupportedFlags { flags });
        }

        let raw_meta_len = u32::from_le_bytes([prefix[8], prefix[9], prefix[10], prefix[11]]);
        let meta_len =
            usize::try_from(raw_meta_len).map_err(|_| CaptureError::MetadataTooLarge {
                len: usize::MAX,
                max: limits.max_metadata_bytes(),
            })?;
        if meta_len > limits.max_metadata_bytes() {
            return Err(CaptureError::MetadataTooLarge {
                len: meta_len,
                max: limits.max_metadata_bytes(),
            });
        }
        let expected_crc = u32::from_le_bytes([prefix[12], prefix[13], prefix[14], prefix[15]]);

        let mut meta_buf = vec![0u8; meta_len];
        let meta_filled = read_full_or_short(&mut reader, &mut meta_buf)?;
        if meta_filled < meta_len {
            return Err(CaptureError::TruncatedHeader {
                expected: VCAP_HEADER_FIXED_LEN.saturating_add(meta_len),
                available: VCAP_HEADER_FIXED_LEN.saturating_add(meta_filled),
            });
        }

        let actual_crc = crc32_ieee(&meta_buf);
        if actual_crc != expected_crc {
            return Err(CaptureError::ChecksumMismatch {
                section: "header",
                expected: expected_crc,
                actual: actual_crc,
            });
        }

        let header = decode_metadata(&meta_buf, &limits)?;
        Ok(Self {
            reader,
            format_version,
            header,
            limits,
            records_read: 0,
            last_timestamp_micros: None,
        })
    }

    /// Reads and validates the next [`CaptureRecord`], returning `Ok(None)` on clean EOF.
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError`] on truncated records, checksum mismatch, limit violation,
    /// non-monotonic timestamp, or I/O failure.
    pub fn next_record(&mut self) -> Result<Option<CaptureRecord>, CaptureError> {
        let mut envelope = [0u8; VCAP_RECORD_ENVELOPE_LEN];
        let env_filled = read_full_or_short(&mut self.reader, &mut envelope)?;
        if env_filled == 0 {
            return Ok(None);
        }
        if env_filled < VCAP_RECORD_ENVELOPE_LEN {
            return Err(CaptureError::TruncatedRecord {
                record_index: self.records_read,
                detail: "incomplete record envelope",
            });
        }

        let raw_len = u32::from_le_bytes([envelope[0], envelope[1], envelope[2], envelope[3]]);
        let record_len = usize::try_from(raw_len).map_err(|_| CaptureError::RecordTooLarge {
            len: usize::MAX,
            max: self.limits.max_record_bytes(),
        })?;
        if record_len > self.limits.max_record_bytes() {
            return Err(CaptureError::RecordTooLarge {
                len: record_len,
                max: self.limits.max_record_bytes(),
            });
        }
        let expected_crc = u32::from_le_bytes([envelope[4], envelope[5], envelope[6], envelope[7]]);

        let mut body = vec![0u8; record_len];
        let body_filled = read_full_or_short(&mut self.reader, &mut body)?;
        if body_filled < record_len {
            return Err(CaptureError::TruncatedRecord {
                record_index: self.records_read,
                detail: "incomplete record body",
            });
        }

        let actual_crc = crc32_ieee(&body);
        if actual_crc != expected_crc {
            return Err(CaptureError::ChecksumMismatch {
                section: "record",
                expected: expected_crc,
                actual: actual_crc,
            });
        }

        let record = decode_record_body(&body, &self.limits)?;
        if let Some(prev) = self.last_timestamp_micros
            && record.timestamp_micros < prev
        {
            return Err(CaptureError::NonMonotonicTimestamp {
                record_index: self.records_read,
                previous: prev,
                current: record.timestamp_micros,
            });
        }

        self.records_read = self.records_read.saturating_add(1);
        self.last_timestamp_micros = Some(record.timestamp_micros);
        Ok(Some(record))
    }

    /// Returns the `.vcap` format version parsed from the file header.
    #[must_use]
    pub const fn format_version(&self) -> u16 {
        self.format_version
    }

    /// Returns the validated [`SessionMetadata`] parsed from the file header.
    #[must_use]
    pub const fn header(&self) -> &SessionMetadata {
        &self.header
    }

    /// Returns the active [`CaptureLimits`].
    #[must_use]
    pub const fn limits(&self) -> CaptureLimits {
        self.limits
    }

    /// Returns the number of records successfully decoded so far.
    #[must_use]
    pub const fn records_read(&self) -> u64 {
        self.records_read
    }

    /// Consumes the reader and returns the underlying [`Read`] source.
    #[must_use]
    pub fn into_inner(self) -> R {
        self.reader
    }
}

impl<R: Read> Iterator for CaptureReader<R> {
    type Item = Result<CaptureRecord, CaptureError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.next_record() {
            Ok(Some(record)) => Some(Ok(record)),
            Ok(None) => None,
            Err(err) => Some(Err(err)),
        }
    }
}

fn read_full_or_short<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, std::io::Error> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(filled)
}
