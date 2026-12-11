//! Payload compression abstraction (`Compressor`), strategies, zip-bomb defenses, and
//! magic-byte auto-detection (`M2.2`).
//!
//! Provisional (Stardew Valley 1.6.15): while the `1024`-byte compression threshold
//! (`Program.netCompression.CompressAbove(data, 1024)`) is documented, the exact wire framing
//! (`Zlib` vs `Gzip` vs custom magic/length prefix) is `PENDING_CAPTURE` and isolated behind
//! [`Compressor`], [`CodecCompressor`], and [`CustomPrefixSpec`]; requires live verification
//! Gate L1.
//!
//! ```
//! use sdv_protocol::compression::{
//!     CompressionLimits, Compressor, DetectedCompressionFormat, ZlibCompressor, detect_compression,
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let compressor = ZlibCompressor::new();
//! let big_payload = vec![b'x'; 2048];
//! let result = compressor.compress_above_default(&big_payload)?;
//! assert!(result.is_compressed());
//!
//! let detected = detect_compression(result.as_bytes(), CompressionLimits::default());
//! assert_eq!(detected.format, DetectedCompressionFormat::Zlib);
//!
//! let restored = compressor.decompress(result.as_bytes())?;
//! assert_eq!(restored.as_ref(), big_payload.as_slice());
//! # Ok(())
//! # }
//! ```

mod codecs;
mod detect;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use self::codecs::{
    CodecCompressor, CustomPrefixedCompressor, GzipCompressor, NoopCompressor,
    RawDeflateCompressor, ZlibCompressor,
};
pub use self::detect::{
    CompressionDetection, CustomMagicSignature, DetectedCompressionFormat, detect_compression,
    detect_compression_prefix, detect_compression_with_custom,
};

/// Default payload byte size threshold above which `Program.netCompression.CompressAbove`
/// compresses payloads (`1024` bytes).
///
/// Provisional (Stardew Valley 1.6.15): exact strict (`>`) vs inclusive (`>=`) threshold check
/// and wire wrapper require live verification Gate L1.
pub const DEFAULT_COMPRESSION_THRESHOLD: usize = 1024;

/// Default maximum input byte length accepted by [`Compressor::compress`] and
/// [`Compressor::decompress`] (`4 MiB`).
pub const DEFAULT_MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum decompressed output byte length (`8 MiB`) to prevent zip-bomb OOM attacks.
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: usize = 8 * 1024 * 1024;

/// Default diagnostic probe decompression cap (`64 KiB`) used by `valleyd-proxy inspect`.
pub const DEFAULT_PROBE_MAX_DECOMPRESSED_BYTES: usize = 64 * 1024;

/// Maximum allowed byte length of a custom compression magic prefix (`16` bytes).
pub const MAX_CUSTOM_MAGIC_BYTES: usize = 16;

/// Encapsulated compression effort level (`0..=9`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawCompressionLevel")]
pub enum CompressionLevel {
    /// Fastest compression effort (level `1`).
    Fast,
    /// Balanced default compression effort (level `6`).
    #[default]
    Default,
    /// Maximum compression ratio (level `9`).
    Best,
    /// Explicit numeric deflate level (`0..=9`).
    Custom(u32),
}

#[derive(Deserialize)]
enum RawCompressionLevel {
    Fast,
    Default,
    Best,
    Custom(u32),
}

impl TryFrom<RawCompressionLevel> for CompressionLevel {
    type Error = CompressionError;

    fn try_from(raw: RawCompressionLevel) -> Result<Self, Self::Error> {
        match raw {
            RawCompressionLevel::Fast => Ok(Self::Fast),
            RawCompressionLevel::Default => Ok(Self::Default),
            RawCompressionLevel::Best => Ok(Self::Best),
            RawCompressionLevel::Custom(level) => Self::custom(level),
        }
    }
}

impl CompressionLevel {
    /// Creates an explicit compression level after validating `level <= 9`.
    ///
    /// # Errors
    ///
    /// Returns [`CompressionError::InvalidCompressionLevel`] if `level > 9`.
    pub const fn custom(level: u32) -> Result<Self, CompressionError> {
        if level > 9 {
            return Err(CompressionError::InvalidCompressionLevel(level));
        }
        Ok(Self::Custom(level))
    }

    pub(crate) fn to_flate2(self) -> Result<flate2::Compression, CompressionError> {
        match self {
            Self::Fast => Ok(flate2::Compression::fast()),
            Self::Default => Ok(flate2::Compression::default()),
            Self::Best => Ok(flate2::Compression::best()),
            Self::Custom(level) if level <= 9 => Ok(flate2::Compression::new(level)),
            Self::Custom(level) => Err(CompressionError::InvalidCompressionLevel(level)),
        }
    }
}

/// Anti-OOM and zip-bomb safety limits enforced during compression, decompression, and probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressionLimits {
    max_input_bytes: usize,
    max_decompressed_bytes: usize,
    max_expansion_ratio: Option<usize>,
}

impl Default for CompressionLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_decompressed_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES,
            max_expansion_ratio: None,
        }
    }
}

impl CompressionLimits {
    /// Returns a copy with an updated maximum input byte length.
    #[must_use]
    pub const fn with_max_input_bytes(mut self, max: usize) -> Self {
        self.max_input_bytes = max;
        self
    }

    /// Returns a copy with an updated maximum decompressed output byte length (zip-bomb guard).
    #[must_use]
    pub const fn with_max_decompressed_bytes(mut self, max: usize) -> Self {
        self.max_decompressed_bytes = max;
        self
    }

    /// Returns a copy with an optional maximum expansion ratio (`decompressed / compressed`).
    #[must_use]
    pub const fn with_max_expansion_ratio(mut self, ratio: Option<usize>) -> Self {
        self.max_expansion_ratio = ratio;
        self
    }

    /// Maximum permitted input byte length.
    #[must_use]
    pub const fn max_input_bytes(&self) -> usize {
        self.max_input_bytes
    }

    /// Maximum permitted decompressed output byte length.
    #[must_use]
    pub const fn max_decompressed_bytes(&self) -> usize {
        self.max_decompressed_bytes
    }

    /// Optional maximum permitted expansion ratio (`decompressed / compressed`).
    #[must_use]
    pub const fn max_expansion_ratio(&self) -> Option<usize> {
        self.max_expansion_ratio
    }
}

/// Underlying RFC DEFLATE family codec used directly or inside a [`CustomPrefixSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StandardCompressionCodec {
    /// RFC 1950 zlib stream (`CMF`/`FLG` header + DEFLATE + Adler-32).
    Zlib,
    /// RFC 1952 gzip stream (`1F 8B 08` header + DEFLATE + CRC32 + ISIZE).
    Gzip,
    /// RFC 1951 raw DEFLATE stream (no header or checksum).
    RawDeflate,
}

/// Optional uncompressed length prefix carried inside a [`CustomPrefixSpec`] wrapper.
///
/// Provisional (Stardew Valley 1.6.15): supports custom `Program.netCompression` headers that
/// prepend an uncompressed length before the DEFLATE stream; requires live verification Gate L1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LengthPrefix {
    /// No uncompressed length field in the custom wrapper.
    None,
    /// Unsigned 32-bit little-endian uncompressed length (`4` bytes).
    U32Le,
    /// Unsigned 32-bit big-endian uncompressed length (`4` bytes).
    U32Be,
    /// Signed 32-bit little-endian uncompressed length (`4` bytes, must be `>= 0`).
    I32Le,
}

impl LengthPrefix {
    pub(crate) const fn byte_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::U32Le | Self::U32Be | Self::I32Le => 4,
        }
    }
}

/// Declarative wrapper specification for custom prefixed compression formats.
///
/// Provisional (Stardew Valley 1.6.15): isolates custom magic and/or uncompressed length headers
/// discovered for `Program.netCompression` during live verification (`Gate L1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawCustomPrefixSpec")]
pub struct CustomPrefixSpec {
    name: String,
    magic: Vec<u8>,
    length_prefix: LengthPrefix,
    inner: StandardCompressionCodec,
}

#[derive(Deserialize)]
struct RawCustomPrefixSpec {
    name: String,
    magic: Vec<u8>,
    length_prefix: LengthPrefix,
    inner: StandardCompressionCodec,
}

impl TryFrom<RawCustomPrefixSpec> for CustomPrefixSpec {
    type Error = CompressionError;

    fn try_from(raw: RawCustomPrefixSpec) -> Result<Self, Self::Error> {
        Self::new(raw.name, raw.magic, raw.length_prefix, raw.inner)
    }
}

impl CustomPrefixSpec {
    /// Validates and constructs a [`CustomPrefixSpec`].
    ///
    /// Requires a non-empty `name`, `magic.len() <= MAX_CUSTOM_MAGIC_BYTES`, and at least one
    /// framing element (either non-empty `magic` or `length_prefix != LengthPrefix::None`).
    ///
    /// # Errors
    ///
    /// Returns [`CompressionError::InvalidCustomSpec`] if any invariant is violated.
    pub fn new(
        name: impl Into<String>,
        magic: Vec<u8>,
        length_prefix: LengthPrefix,
        inner: StandardCompressionCodec,
    ) -> Result<Self, CompressionError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(CompressionError::InvalidCustomSpec(
                "custom compression name must not be empty".to_owned(),
            ));
        }
        if magic.len() > MAX_CUSTOM_MAGIC_BYTES {
            return Err(CompressionError::InvalidCustomSpec(format!(
                "custom magic length {} exceeds maximum {MAX_CUSTOM_MAGIC_BYTES}",
                magic.len()
            )));
        }
        if magic.is_empty() && length_prefix == LengthPrefix::None {
            return Err(CompressionError::InvalidCustomSpec(
                "custom prefix spec must define a non-empty magic or a length prefix".to_owned(),
            ));
        }
        Ok(Self {
            name,
            magic,
            length_prefix,
            inner,
        })
    }

    /// Diagnostic name of this custom compression specification.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Leading magic bytes (may be empty if [`LengthPrefix`] is present).
    #[must_use]
    pub fn magic(&self) -> &[u8] {
        &self.magic
    }

    /// Optional uncompressed length prefix encoding.
    #[must_use]
    pub const fn length_prefix(&self) -> LengthPrefix {
        self.length_prefix
    }

    /// Underlying standard DEFLATE codec.
    #[must_use]
    pub const fn inner(&self) -> StandardCompressionCodec {
        self.inner
    }
}

/// Output of [`Compressor::compress_above`] indicating whether compression was applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompressedPayload {
    /// Input length was `<= threshold`, so raw uncompressed bytes were preserved.
    Uncompressed(Bytes),
    /// Input length exceeded `threshold` and was compressed by the strategy.
    Compressed(Bytes),
}

impl CompressedPayload {
    /// Returns `true` if the payload was compressed.
    #[must_use]
    pub const fn is_compressed(&self) -> bool {
        matches!(self, Self::Compressed(_))
    }

    /// Returns the underlying payload byte slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Uncompressed(bytes) | Self::Compressed(bytes) => bytes.as_ref(),
        }
    }

    /// Consumes the wrapper and returns the underlying [`Bytes`].
    #[must_use]
    pub fn into_bytes(self) -> Bytes {
        match self {
            Self::Uncompressed(bytes) | Self::Compressed(bytes) => bytes,
        }
    }
}

/// Errors produced by [`Compressor`] implementations and custom specifications.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CompressionError {
    /// Input buffer exceeded [`CompressionLimits::max_input_bytes`] or header integer range.
    #[error("compression input length {len} exceeds maximum {max}")]
    InputTooLarge {
        /// Actual input byte length.
        len: usize,
        /// Maximum permitted input byte length.
        max: usize,
    },

    /// Decompressed stream exceeded [`CompressionLimits::max_decompressed_bytes`] (zip-bomb guard).
    #[error("decompressed output exceeds maximum safety limit of {max} bytes")]
    DecompressedLimitExceeded {
        /// Configured decompressed output cap in bytes.
        max: usize,
    },

    /// Decompressed stream exceeded [`CompressionLimits::max_expansion_ratio`] (zip-bomb guard).
    #[error(
        "decompressed output ({decompressed_len}B) exceeds {max_ratio}x expansion ratio for {compressed_len}B input"
    )]
    ExpansionRatioExceeded {
        /// Input compressed byte length.
        compressed_len: usize,
        /// Observed decompressed byte count when aborted.
        decompressed_len: usize,
        /// Configured maximum expansion ratio.
        max_ratio: usize,
    },

    /// Explicit compression level was outside `0..=9`.
    #[error("invalid compression level {0} (expected 0..=9)")]
    InvalidCompressionLevel(u32),

    /// Invalid [`CustomPrefixSpec`] or [`CustomMagicSignature`] configuration.
    #[error("invalid custom compression specification: {0}")]
    InvalidCustomSpec(String),

    /// Input did not start with the expected custom magic prefix.
    #[error("compressed payload does not start with expected custom magic prefix")]
    InvalidMagicPrefix,

    /// Input ended before the custom prefix header (magic + optional length) completed.
    #[error("truncated custom compression prefix: needed {needed} bytes, available {available}")]
    TruncatedPrefix {
        /// Required prefix byte length.
        needed: usize,
        /// Available input byte length.
        available: usize,
    },

    /// Signed `i32` declared uncompressed length was negative.
    #[error("negative declared uncompressed length: {0}")]
    NegativeDeclaredLength(i32),

    /// Declared uncompressed length exceeded [`CompressionLimits::max_decompressed_bytes`].
    #[error("declared uncompressed length {declared} exceeds maximum {max}")]
    DeclaredLengthExceeded {
        /// Uncompressed length declared in the custom header.
        declared: usize,
        /// Configured maximum decompressed output length.
        max: usize,
    },

    /// Actual decompressed length differed from the declared uncompressed length in the header.
    #[error("declared uncompressed length {declared} does not match actual {actual} bytes")]
    DeclaredLengthMismatch {
        /// Uncompressed length declared in the custom header.
        declared: usize,
        /// Actual decompressed byte length.
        actual: usize,
    },

    /// Unconsumed trailing bytes remained after the end of the compressed stream.
    #[error("unexpected {0} trailing byte(s) after compressed stream")]
    TrailingBytes(usize),

    /// Underlying compressed stream was empty, truncated, or corrupted.
    #[error("invalid compressed stream: {0}")]
    InvalidStream(String),
}

/// Strategy trait isolating Stardew Valley 1.6.15 network compression behind a clean interface.
///
/// Provisional (Stardew Valley 1.6.15): isolates `Program.netCompression` so swapping to the
/// confirmed 1.6.15 wire format after live verification (`Gate L1`) requires changing only the
/// configured [`Compressor`] implementation.
pub trait Compressor {
    /// Returns a stable diagnostic name for this compression strategy.
    fn format_name(&self) -> &str;

    /// Returns the active [`CompressionLimits`] enforced by this compressor.
    fn limits(&self) -> CompressionLimits;

    /// Unconditionally compresses `input` according to this strategy.
    ///
    /// # Errors
    ///
    /// Returns [`CompressionError::InputTooLarge`] if `input.len()` exceeds limits, or
    /// [`CompressionError::InvalidStream`] if the underlying encoder fails.
    fn compress(&self, input: &[u8]) -> Result<Bytes, CompressionError>;

    /// Unconditionally decompresses `input`, enforcing anti-zip-bomb limits and rejecting trailing
    /// garbage bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CompressionError`] on oversized inputs, zip-bomb limit violations, header
    /// mismatches, trailing bytes, or corrupted streams.
    fn decompress(&self, input: &[u8]) -> Result<Bytes, CompressionError>;

    /// Compresses `input` only when `input.len() > threshold`, otherwise returns it uncompressed.
    ///
    /// # Errors
    ///
    /// Returns [`CompressionError::InputTooLarge`] if `input.len()` exceeds
    /// [`CompressionLimits::max_input_bytes`], or any error from [`Compressor::compress`].
    fn compress_above(
        &self,
        input: &[u8],
        threshold: usize,
    ) -> Result<CompressedPayload, CompressionError> {
        let max_in = self.limits().max_input_bytes();
        if input.len() > max_in {
            return Err(CompressionError::InputTooLarge {
                len: input.len(),
                max: max_in,
            });
        }
        if input.len() > threshold {
            Ok(CompressedPayload::Compressed(self.compress(input)?))
        } else {
            Ok(CompressedPayload::Uncompressed(Bytes::copy_from_slice(
                input,
            )))
        }
    }

    /// Convenience wrapper calling [`Compressor::compress_above`] with
    /// [`DEFAULT_COMPRESSION_THRESHOLD`] (`1024` bytes).
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Compressor::compress_above`].
    fn compress_above_default(&self, input: &[u8]) -> Result<CompressedPayload, CompressionError> {
        self.compress_above(input, DEFAULT_COMPRESSION_THRESHOLD)
    }
}
