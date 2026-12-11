//! Concrete [`Compressor`] strategies (`Noop`, `Zlib`, `Gzip`, `RawDeflate`, `Custom`) and
//! streaming zip-bomb-safe decompression.

use std::io::{ErrorKind, Read, Write};

use bytes::Bytes;
use flate2::bufread::{DeflateDecoder, GzDecoder, ZlibDecoder};
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};

use super::{
    CompressedPayload, CompressionError, CompressionLevel, CompressionLimits, Compressor,
    CustomPrefixSpec, LengthPrefix, StandardCompressionCodec,
};

const DECOMPRESS_CHUNK_BYTES: usize = 8 * 1024;
const PREALLOC_CAP_BYTES: usize = 64 * 1024;

/// Pass-through [`Compressor`] that performs no compression while enforcing safety limits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoopCompressor {
    limits: CompressionLimits,
}

impl NoopCompressor {
    /// Creates a no-op compressor with [`CompressionLimits::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a no-op compressor enforcing custom [`CompressionLimits`].
    #[must_use]
    pub const fn with_limits(limits: CompressionLimits) -> Self {
        Self { limits }
    }
}

impl Compressor for NoopCompressor {
    fn format_name(&self) -> &str {
        "none"
    }

    fn limits(&self) -> CompressionLimits {
        self.limits
    }

    fn compress(&self, input: &[u8]) -> Result<Bytes, CompressionError> {
        check_input_limit(input.len(), self.limits)?;
        Ok(Bytes::copy_from_slice(input))
    }

    fn decompress(&self, input: &[u8]) -> Result<Bytes, CompressionError> {
        check_input_limit(input.len(), self.limits)?;
        let max_out = self.limits.max_decompressed_bytes();
        if input.len() > max_out {
            return Err(CompressionError::DecompressedLimitExceeded { max: max_out });
        }
        Ok(Bytes::copy_from_slice(input))
    }

    fn compress_above(
        &self,
        input: &[u8],
        _threshold: usize,
    ) -> Result<CompressedPayload, CompressionError> {
        check_input_limit(input.len(), self.limits)?;
        Ok(CompressedPayload::Uncompressed(Bytes::copy_from_slice(
            input,
        )))
    }
}

/// RFC 1950 zlib [`Compressor`] (`CMF`/`FLG` + DEFLATE + Adler-32).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ZlibCompressor {
    level: CompressionLevel,
    limits: CompressionLimits,
}

impl ZlibCompressor {
    /// Creates a zlib compressor with default level and limits.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a zlib compressor with explicit [`CompressionLevel`] and [`CompressionLimits`].
    #[must_use]
    pub const fn with_config(level: CompressionLevel, limits: CompressionLimits) -> Self {
        Self { level, limits }
    }
}

impl Compressor for ZlibCompressor {
    fn format_name(&self) -> &str {
        "zlib"
    }

    fn limits(&self) -> CompressionLimits {
        self.limits
    }

    fn compress(&self, input: &[u8]) -> Result<Bytes, CompressionError> {
        compress_standard(
            StandardCompressionCodec::Zlib,
            input,
            self.level,
            self.limits,
        )
    }

    fn decompress(&self, input: &[u8]) -> Result<Bytes, CompressionError> {
        decompress_standard(StandardCompressionCodec::Zlib, input, self.limits)
    }
}

/// RFC 1952 gzip [`Compressor`] (`1F 8B 08` + DEFLATE + CRC32 + ISIZE).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GzipCompressor {
    level: CompressionLevel,
    limits: CompressionLimits,
}

impl GzipCompressor {
    /// Creates a gzip compressor with default level and limits.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a gzip compressor with explicit [`CompressionLevel`] and [`CompressionLimits`].
    #[must_use]
    pub const fn with_config(level: CompressionLevel, limits: CompressionLimits) -> Self {
        Self { level, limits }
    }
}

impl Compressor for GzipCompressor {
    fn format_name(&self) -> &str {
        "gzip"
    }

    fn limits(&self) -> CompressionLimits {
        self.limits
    }

    fn compress(&self, input: &[u8]) -> Result<Bytes, CompressionError> {
        compress_standard(
            StandardCompressionCodec::Gzip,
            input,
            self.level,
            self.limits,
        )
    }

    fn decompress(&self, input: &[u8]) -> Result<Bytes, CompressionError> {
        decompress_standard(StandardCompressionCodec::Gzip, input, self.limits)
    }
}

/// RFC 1951 raw DEFLATE [`Compressor`] without container headers or checksums.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RawDeflateCompressor {
    level: CompressionLevel,
    limits: CompressionLimits,
}

impl RawDeflateCompressor {
    /// Creates a raw DEFLATE compressor with default level and limits.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a raw DEFLATE compressor with explicit [`CompressionLevel`] and [`CompressionLimits`].
    #[must_use]
    pub const fn with_config(level: CompressionLevel, limits: CompressionLimits) -> Self {
        Self { level, limits }
    }
}

impl Compressor for RawDeflateCompressor {
    fn format_name(&self) -> &str {
        "raw_deflate"
    }

    fn limits(&self) -> CompressionLimits {
        self.limits
    }

    fn compress(&self, input: &[u8]) -> Result<Bytes, CompressionError> {
        compress_standard(
            StandardCompressionCodec::RawDeflate,
            input,
            self.level,
            self.limits,
        )
    }

    fn decompress(&self, input: &[u8]) -> Result<Bytes, CompressionError> {
        decompress_standard(StandardCompressionCodec::RawDeflate, input, self.limits)
    }
}

/// Custom prefixed [`Compressor`] supporting arbitrary magic bytes and optional uncompressed length
/// headers around a standard DEFLATE codec.
///
/// Provisional (Stardew Valley 1.6.15): ready-made adapter for custom `Program.netCompression`
/// wire wrappers discovered during live verification (`Gate L1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomPrefixedCompressor {
    spec: CustomPrefixSpec,
    level: CompressionLevel,
    limits: CompressionLimits,
}

impl CustomPrefixedCompressor {
    /// Creates a custom prefixed compressor from a validated [`CustomPrefixSpec`].
    #[must_use]
    pub const fn new(
        spec: CustomPrefixSpec,
        level: CompressionLevel,
        limits: CompressionLimits,
    ) -> Self {
        Self {
            spec,
            level,
            limits,
        }
    }

    /// Returns the underlying [`CustomPrefixSpec`].
    #[must_use]
    pub const fn spec(&self) -> &CustomPrefixSpec {
        &self.spec
    }
}

impl Compressor for CustomPrefixedCompressor {
    fn format_name(&self) -> &str {
        self.spec.name()
    }

    fn limits(&self) -> CompressionLimits {
        self.limits
    }

    fn compress(&self, input: &[u8]) -> Result<Bytes, CompressionError> {
        check_input_limit(input.len(), self.limits)?;
        let len_header = encode_length_prefix(input.len(), self.spec.length_prefix(), self.limits)?;
        let inner = compress_standard(self.spec.inner(), input, self.level, self.limits)?;

        let total_len = self
            .spec
            .magic()
            .len()
            .saturating_add(self.spec.length_prefix().byte_len())
            .saturating_add(inner.len());
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(self.spec.magic());
        if let Some(bytes) = len_header {
            out.extend_from_slice(&bytes);
        }
        out.extend_from_slice(&inner);
        Ok(Bytes::from(out))
    }

    fn decompress(&self, input: &[u8]) -> Result<Bytes, CompressionError> {
        check_input_limit(input.len(), self.limits)?;

        let magic = self.spec.magic();
        if !input.starts_with(magic) {
            if !magic.is_empty() && input.len() < magic.len() && magic.starts_with(input) {
                return Err(CompressionError::TruncatedPrefix {
                    needed: magic.len(),
                    available: input.len(),
                });
            }
            return Err(CompressionError::InvalidMagicPrefix);
        }

        let after_magic = &input[magic.len()..];
        let (declared_len, body) =
            decode_length_prefix(after_magic, self.spec.length_prefix(), self.limits)?;

        let decompressed = decompress_standard_with_hint(
            self.spec.inner(),
            body,
            self.limits,
            declared_len.unwrap_or_else(|| body.len().saturating_mul(2)),
        )?;

        if let Some(expected) = declared_len
            && decompressed.len() != expected
        {
            return Err(CompressionError::DeclaredLengthMismatch {
                declared: expected,
                actual: decompressed.len(),
            });
        }

        Ok(decompressed)
    }
}

/// Runtime-configurable [`Compressor`] enum dispatching across all built-in strategies without
/// heap-allocated trait objects.
///
/// Provisional (Stardew Valley 1.6.15): allows selecting the confirmed `Program.netCompression`
/// strategy from `ProtocolSchema` (`M2.4` / `Gate L1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecCompressor {
    /// Compression disabled (pass-through).
    None(NoopCompressor),
    /// RFC 1950 zlib strategy.
    Zlib(ZlibCompressor),
    /// RFC 1952 gzip strategy.
    Gzip(GzipCompressor),
    /// RFC 1951 raw DEFLATE strategy.
    RawDeflate(RawDeflateCompressor),
    /// Custom magic/length-prefixed strategy.
    Custom(CustomPrefixedCompressor),
}

impl CodecCompressor {
    /// Creates a no-op strategy.
    #[must_use]
    pub const fn none(limits: CompressionLimits) -> Self {
        Self::None(NoopCompressor::with_limits(limits))
    }

    /// Creates a zlib strategy.
    #[must_use]
    pub const fn zlib(level: CompressionLevel, limits: CompressionLimits) -> Self {
        Self::Zlib(ZlibCompressor::with_config(level, limits))
    }

    /// Creates a gzip strategy.
    #[must_use]
    pub const fn gzip(level: CompressionLevel, limits: CompressionLimits) -> Self {
        Self::Gzip(GzipCompressor::with_config(level, limits))
    }

    /// Creates a raw DEFLATE strategy.
    #[must_use]
    pub const fn raw_deflate(level: CompressionLevel, limits: CompressionLimits) -> Self {
        Self::RawDeflate(RawDeflateCompressor::with_config(level, limits))
    }

    /// Creates a custom prefixed strategy.
    #[must_use]
    pub const fn custom(
        spec: CustomPrefixSpec,
        level: CompressionLevel,
        limits: CompressionLimits,
    ) -> Self {
        Self::Custom(CustomPrefixedCompressor::new(spec, level, limits))
    }
}

impl Compressor for CodecCompressor {
    fn format_name(&self) -> &str {
        match self {
            Self::None(c) => c.format_name(),
            Self::Zlib(c) => c.format_name(),
            Self::Gzip(c) => c.format_name(),
            Self::RawDeflate(c) => c.format_name(),
            Self::Custom(c) => c.format_name(),
        }
    }

    fn limits(&self) -> CompressionLimits {
        match self {
            Self::None(c) => c.limits(),
            Self::Zlib(c) => c.limits(),
            Self::Gzip(c) => c.limits(),
            Self::RawDeflate(c) => c.limits(),
            Self::Custom(c) => c.limits(),
        }
    }

    fn compress(&self, input: &[u8]) -> Result<Bytes, CompressionError> {
        match self {
            Self::None(c) => c.compress(input),
            Self::Zlib(c) => c.compress(input),
            Self::Gzip(c) => c.compress(input),
            Self::RawDeflate(c) => c.compress(input),
            Self::Custom(c) => c.compress(input),
        }
    }

    fn decompress(&self, input: &[u8]) -> Result<Bytes, CompressionError> {
        match self {
            Self::None(c) => c.decompress(input),
            Self::Zlib(c) => c.decompress(input),
            Self::Gzip(c) => c.decompress(input),
            Self::RawDeflate(c) => c.decompress(input),
            Self::Custom(c) => c.decompress(input),
        }
    }

    fn compress_above(
        &self,
        input: &[u8],
        threshold: usize,
    ) -> Result<CompressedPayload, CompressionError> {
        match self {
            Self::None(c) => c.compress_above(input, threshold),
            Self::Zlib(c) => c.compress_above(input, threshold),
            Self::Gzip(c) => c.compress_above(input, threshold),
            Self::RawDeflate(c) => c.compress_above(input, threshold),
            Self::Custom(c) => c.compress_above(input, threshold),
        }
    }
}

pub(crate) fn check_input_limit(
    len: usize,
    limits: CompressionLimits,
) -> Result<(), CompressionError> {
    let max = limits.max_input_bytes();
    if len > max {
        return Err(CompressionError::InputTooLarge { len, max });
    }
    Ok(())
}

pub(crate) fn compress_standard(
    codec: StandardCompressionCodec,
    input: &[u8],
    level: CompressionLevel,
    limits: CompressionLimits,
) -> Result<Bytes, CompressionError> {
    check_input_limit(input.len(), limits)?;
    let flate_level = level.to_flate2()?;
    let encoded = match codec {
        StandardCompressionCodec::Zlib => {
            let mut enc = ZlibEncoder::new(Vec::new(), flate_level);
            enc.write_all(input)
                .map_err(|err| CompressionError::InvalidStream(err.to_string()))?;
            enc.finish()
                .map_err(|err| CompressionError::InvalidStream(err.to_string()))?
        }
        StandardCompressionCodec::Gzip => {
            let mut enc = GzEncoder::new(Vec::new(), flate_level);
            enc.write_all(input)
                .map_err(|err| CompressionError::InvalidStream(err.to_string()))?;
            enc.finish()
                .map_err(|err| CompressionError::InvalidStream(err.to_string()))?
        }
        StandardCompressionCodec::RawDeflate => {
            let mut enc = DeflateEncoder::new(Vec::new(), flate_level);
            enc.write_all(input)
                .map_err(|err| CompressionError::InvalidStream(err.to_string()))?;
            enc.finish()
                .map_err(|err| CompressionError::InvalidStream(err.to_string()))?
        }
    };
    Ok(Bytes::from(encoded))
}

pub(crate) fn decompress_standard(
    codec: StandardCompressionCodec,
    input: &[u8],
    limits: CompressionLimits,
) -> Result<Bytes, CompressionError> {
    decompress_standard_with_hint(codec, input, limits, input.len().saturating_mul(2))
}

pub(crate) fn decompress_standard_with_hint(
    codec: StandardCompressionCodec,
    input: &[u8],
    limits: CompressionLimits,
    initial_hint: usize,
) -> Result<Bytes, CompressionError> {
    check_input_limit(input.len(), limits)?;
    if input.is_empty() {
        return Err(CompressionError::InvalidStream(
            "empty compressed stream".to_owned(),
        ));
    }

    let (out, remaining) = match codec {
        StandardCompressionCodec::Zlib => {
            let mut dec = ZlibDecoder::new(input);
            let out = read_bounded_stream(&mut dec, input.len(), limits, initial_hint)?;
            (out, dec.into_inner())
        }
        StandardCompressionCodec::Gzip => {
            let mut dec = GzDecoder::new(input);
            let out = read_bounded_stream(&mut dec, input.len(), limits, initial_hint)?;
            (out, dec.into_inner())
        }
        StandardCompressionCodec::RawDeflate => {
            let mut dec = DeflateDecoder::new(input);
            let out = read_bounded_stream(&mut dec, input.len(), limits, initial_hint)?;
            (out, dec.into_inner())
        }
    };

    if !remaining.is_empty() {
        return Err(CompressionError::TrailingBytes(remaining.len()));
    }
    Ok(Bytes::from(out))
}

fn read_bounded_stream<R: Read>(
    reader: &mut R,
    compressed_len: usize,
    limits: CompressionLimits,
    initial_hint: usize,
) -> Result<Vec<u8>, CompressionError> {
    let max_out = limits.max_decompressed_bytes();
    let mut out = Vec::with_capacity(initial_hint.min(max_out).min(PREALLOC_CAP_BYTES));
    let mut chunk = [0u8; DECOMPRESS_CHUNK_BYTES];

    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let next_len = out.len().saturating_add(n);
                if next_len > max_out {
                    return Err(CompressionError::DecompressedLimitExceeded { max: max_out });
                }
                if let Some(max_ratio) = limits.max_expansion_ratio() {
                    let ratio_cap = compressed_len.saturating_mul(max_ratio);
                    if next_len > ratio_cap {
                        return Err(CompressionError::ExpansionRatioExceeded {
                            compressed_len,
                            decompressed_len: next_len,
                            max_ratio,
                        });
                    }
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(CompressionError::InvalidStream(err.to_string())),
        }
    }

    Ok(out)
}

fn encode_length_prefix(
    len: usize,
    prefix: LengthPrefix,
    limits: CompressionLimits,
) -> Result<Option<[u8; 4]>, CompressionError> {
    match prefix {
        LengthPrefix::None => Ok(None),
        LengthPrefix::U32Le => {
            let val = u32::try_from(len).map_err(|_| CompressionError::InputTooLarge {
                len,
                max: limits.max_input_bytes().min(u32::MAX as usize),
            })?;
            Ok(Some(val.to_le_bytes()))
        }
        LengthPrefix::U32Be => {
            let val = u32::try_from(len).map_err(|_| CompressionError::InputTooLarge {
                len,
                max: limits.max_input_bytes().min(u32::MAX as usize),
            })?;
            Ok(Some(val.to_be_bytes()))
        }
        LengthPrefix::I32Le => {
            let val = i32::try_from(len).map_err(|_| CompressionError::InputTooLarge {
                len,
                max: limits.max_input_bytes().min(i32::MAX as usize),
            })?;
            Ok(Some(val.to_le_bytes()))
        }
    }
}

fn decode_length_prefix(
    src: &[u8],
    prefix: LengthPrefix,
    limits: CompressionLimits,
) -> Result<(Option<usize>, &[u8]), CompressionError> {
    let needed = prefix.byte_len();
    if needed == 0 {
        return Ok((None, src));
    }

    let Some((raw_len, rest)) = src.split_at_checked(needed) else {
        return Err(CompressionError::TruncatedPrefix {
            needed,
            available: src.len(),
        });
    };

    let mut buf = [0u8; 4];
    buf.copy_from_slice(raw_len);
    let max_out = limits.max_decompressed_bytes();

    let declared = match prefix {
        LengthPrefix::None => return Ok((None, src)),
        LengthPrefix::U32Le => u32::from_le_bytes(buf) as usize,
        LengthPrefix::U32Be => u32::from_be_bytes(buf) as usize,
        LengthPrefix::I32Le => {
            let signed = i32::from_le_bytes(buf);
            if signed < 0 {
                return Err(CompressionError::NegativeDeclaredLength(signed));
            }
            usize::try_from(signed).map_err(|_| CompressionError::DeclaredLengthExceeded {
                declared: usize::MAX,
                max: max_out,
            })?
        }
    };

    if declared > max_out {
        return Err(CompressionError::DeclaredLengthExceeded {
            declared,
            max: max_out,
        });
    }

    Ok((Some(declared), rest))
}
