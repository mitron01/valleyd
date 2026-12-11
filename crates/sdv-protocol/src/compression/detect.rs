//! Magic-byte and bounded-probe compression format auto-detector for `valleyd-proxy inspect`
//! and `Gate L1` traffic reconnaissance.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::codecs::decompress_standard;
use super::{
    CompressionError, CompressionLimits, CustomPrefixSpec, MAX_CUSTOM_MAGIC_BYTES,
    StandardCompressionCodec,
};

const MIN_GZIP_HEADER_LEN: usize = 10;
const MIN_ZLIB_HEADER_LEN: usize = 2;
const LENGTH_PREFIX_LEN: usize = 4;

/// Registered custom magic-byte signature recognized by [`detect_compression_with_custom`] and
/// [`detect_compression_prefix`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomMagicSignature {
    name: String,
    magic: Vec<u8>,
}

impl CustomMagicSignature {
    /// Creates a validated custom magic-byte signature (`1..=16` bytes, non-empty name).
    ///
    /// # Errors
    ///
    /// Returns [`CompressionError::InvalidCustomSpec`] if `name` is empty or `magic` is empty or
    /// exceeds [`MAX_CUSTOM_MAGIC_BYTES`].
    pub fn new(name: impl Into<String>, magic: Vec<u8>) -> Result<Self, CompressionError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(CompressionError::InvalidCustomSpec(
                "custom magic signature name must not be empty".to_owned(),
            ));
        }
        if magic.is_empty() || magic.len() > MAX_CUSTOM_MAGIC_BYTES {
            return Err(CompressionError::InvalidCustomSpec(format!(
                "custom magic signature length {} must be in 1..={MAX_CUSTOM_MAGIC_BYTES}",
                magic.len()
            )));
        }
        Ok(Self { name, magic })
    }

    /// Extracts a [`CustomMagicSignature`] from a [`CustomPrefixSpec`] if it defines magic bytes.
    #[must_use]
    pub fn from_spec(spec: &CustomPrefixSpec) -> Option<Self> {
        if spec.magic().is_empty() {
            return None;
        }
        Some(Self {
            name: spec.name().to_owned(),
            magic: spec.magic().to_vec(),
        })
    }

    /// Signature diagnostic name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Leading magic byte sequence.
    #[must_use]
    pub fn magic(&self) -> &[u8] {
        &self.magic
    }
}

/// Compression format identified by the magic-byte / bounded-probe detector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DetectedCompressionFormat {
    /// Matched a registered [`CustomMagicSignature`].
    Custom {
        /// Name of the matched custom signature.
        name: String,
    },
    /// RFC 1952 gzip stream (`1F 8B 08`).
    Gzip,
    /// RFC 1950 zlib stream (`CMF`/`FLG` + `FCHECK % 31 == 0`).
    Zlib,
    /// 4-byte little-endian uncompressed length prefix followed by RFC 1952 gzip.
    LengthPrefixedGzip {
        /// Declared uncompressed byte length from bytes `0..4` (`u32` LE).
        declared_len: u32,
    },
    /// 4-byte little-endian uncompressed length prefix followed by RFC 1950 zlib.
    LengthPrefixedZlib {
        /// Declared uncompressed byte length from bytes `0..4` (`u32` LE).
        declared_len: u32,
    },
    /// RFC 1951 raw DEFLATE stream verified by full-buffer bounded probe.
    RawDeflate,
    /// No recognized compressed stream was detected.
    Uncompressed,
}

impl fmt::Display for DetectedCompressionFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Custom { name } => write!(f, "custom:{name}"),
            Self::Gzip => f.write_str("gzip"),
            Self::Zlib => f.write_str("zlib"),
            Self::LengthPrefixedGzip { declared_len } => {
                write!(f, "length_prefixed_gzip(len={declared_len})")
            }
            Self::LengthPrefixedZlib { declared_len } => {
                write!(f, "length_prefixed_zlib(len={declared_len})")
            }
            Self::RawDeflate => f.write_str("raw_deflate"),
            Self::Uncompressed => f.write_str("uncompressed"),
        }
    }
}

/// Detailed result returned by [`detect_compression`] and [`detect_compression_prefix`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressionDetection {
    /// Identified format (or [`DetectedCompressionFormat::Uncompressed`]).
    pub format: DetectedCompressionFormat,
    /// Byte offset where the compressed stream header starts (`0` or `4` for length-prefixed).
    pub header_offset: usize,
    /// `true` if a bounded decompression probe confirmed the stream structure.
    pub verified_by_probe: bool,
    /// `true` if the stream was valid up to the probe limit and stopped early to prevent zip-bomb OOM.
    pub exceeded_probe_limit: bool,
}

impl CompressionDetection {
    /// Returns `true` if a compressed format was detected.
    #[must_use]
    pub const fn is_compressed(&self) -> bool {
        !matches!(self.format, DetectedCompressionFormat::Uncompressed)
    }

    const fn uncompressed() -> Self {
        Self {
            format: DetectedCompressionFormat::Uncompressed,
            header_offset: 0,
            verified_by_probe: false,
            exceeded_probe_limit: false,
        }
    }
}

/// Detects the compression format of a complete payload buffer using magic checks and bounded
/// decompression probes (zip-bomb safe).
#[must_use]
pub fn detect_compression(data: &[u8], limits: CompressionLimits) -> CompressionDetection {
    detect_compression_with_custom(data, &[], limits)
}

/// Detects the compression format of a complete payload buffer, giving priority to registered
/// [`CustomMagicSignature`] prefixes before probing standard formats.
#[must_use]
pub fn detect_compression_with_custom(
    data: &[u8],
    custom_signatures: &[CustomMagicSignature],
    limits: CompressionLimits,
) -> CompressionDetection {
    if data.is_empty() {
        return CompressionDetection::uncompressed();
    }

    if let Some(custom) = match_custom_signature(data, custom_signatures) {
        return custom;
    }

    if is_gzip_header(data)
        && let Some(det) =
            probe_to_detection(StandardCompressionCodec::Gzip, data, 0, limits, |_| {
                DetectedCompressionFormat::Gzip
            })
    {
        return det;
    }

    if is_zlib_header(data)
        && let Some(det) =
            probe_to_detection(StandardCompressionCodec::Zlib, data, 0, limits, |_| {
                DetectedCompressionFormat::Zlib
            })
    {
        return det;
    }

    if let Some(prefixed) = detect_length_prefixed(data, limits) {
        return prefixed;
    }

    if is_plausible_raw_deflate_start(data)
        && let Some(det) = probe_to_detection(
            StandardCompressionCodec::RawDeflate,
            data,
            0,
            limits,
            |_| DetectedCompressionFormat::RawDeflate,
        )
    {
        return det;
    }

    CompressionDetection::uncompressed()
}

/// Fast, zero-decompression magic-byte check suitable for truncated prefixes (such as chunk `0`
/// of a fragmented Lidgren message in `valleyd-proxy inspect`).
///
/// Returns `None` if no recognized magic header is present.
#[must_use]
pub fn detect_compression_prefix(
    data: &[u8],
    custom_signatures: &[CustomMagicSignature],
) -> Option<CompressionDetection> {
    if data.is_empty() {
        return None;
    }

    if let Some(custom) = match_custom_signature(data, custom_signatures) {
        return Some(custom);
    }

    if is_gzip_header(data) {
        return Some(CompressionDetection {
            format: DetectedCompressionFormat::Gzip,
            header_offset: 0,
            verified_by_probe: false,
            exceeded_probe_limit: false,
        });
    }

    if is_standard_zlib_header(data) {
        return Some(CompressionDetection {
            format: DetectedCompressionFormat::Zlib,
            header_offset: 0,
            verified_by_probe: false,
            exceeded_probe_limit: false,
        });
    }

    if let Some((prefix_bytes, rest)) = data.split_at_checked(LENGTH_PREFIX_LEN) {
        let mut len_buf = [0u8; 4];
        len_buf.copy_from_slice(prefix_bytes);
        let declared_len = u32::from_le_bytes(len_buf);
        if declared_len > 0 {
            if is_gzip_header(rest) {
                return Some(CompressionDetection {
                    format: DetectedCompressionFormat::LengthPrefixedGzip { declared_len },
                    header_offset: LENGTH_PREFIX_LEN,
                    verified_by_probe: false,
                    exceeded_probe_limit: false,
                });
            }
            if is_standard_zlib_header(rest) {
                return Some(CompressionDetection {
                    format: DetectedCompressionFormat::LengthPrefixedZlib { declared_len },
                    header_offset: LENGTH_PREFIX_LEN,
                    verified_by_probe: false,
                    exceeded_probe_limit: false,
                });
            }
        }
    }

    None
}

enum ProbeOutcome {
    Valid { decompressed_len: usize },
    ValidExceededLimit,
    Invalid,
}

fn match_custom_signature(
    data: &[u8],
    custom_signatures: &[CustomMagicSignature],
) -> Option<CompressionDetection> {
    for sig in custom_signatures {
        if data.starts_with(sig.magic()) {
            return Some(CompressionDetection {
                format: DetectedCompressionFormat::Custom {
                    name: sig.name().to_owned(),
                },
                header_offset: 0,
                verified_by_probe: false,
                exceeded_probe_limit: false,
            });
        }
    }
    None
}

fn detect_length_prefixed(data: &[u8], limits: CompressionLimits) -> Option<CompressionDetection> {
    let (prefix_bytes, rest) = data.split_at_checked(LENGTH_PREFIX_LEN)?;
    let mut len_buf = [0u8; 4];
    len_buf.copy_from_slice(prefix_bytes);
    let declared_len = u32::from_le_bytes(len_buf);
    let declared_usize = declared_len as usize;

    if is_gzip_header(rest) {
        return match probe_standard(StandardCompressionCodec::Gzip, rest, limits) {
            ProbeOutcome::Valid { decompressed_len } if decompressed_len == declared_usize => {
                Some(CompressionDetection {
                    format: DetectedCompressionFormat::LengthPrefixedGzip { declared_len },
                    header_offset: LENGTH_PREFIX_LEN,
                    verified_by_probe: true,
                    exceeded_probe_limit: false,
                })
            }
            ProbeOutcome::ValidExceededLimit
                if declared_exceeds_probe_limits(declared_usize, rest.len(), limits) =>
            {
                Some(CompressionDetection {
                    format: DetectedCompressionFormat::LengthPrefixedGzip { declared_len },
                    header_offset: LENGTH_PREFIX_LEN,
                    verified_by_probe: true,
                    exceeded_probe_limit: true,
                })
            }
            _ => None,
        };
    }

    if is_zlib_header(rest) {
        return match probe_standard(StandardCompressionCodec::Zlib, rest, limits) {
            ProbeOutcome::Valid { decompressed_len } if decompressed_len == declared_usize => {
                Some(CompressionDetection {
                    format: DetectedCompressionFormat::LengthPrefixedZlib { declared_len },
                    header_offset: LENGTH_PREFIX_LEN,
                    verified_by_probe: true,
                    exceeded_probe_limit: false,
                })
            }
            ProbeOutcome::ValidExceededLimit
                if declared_exceeds_probe_limits(declared_usize, rest.len(), limits) =>
            {
                Some(CompressionDetection {
                    format: DetectedCompressionFormat::LengthPrefixedZlib { declared_len },
                    header_offset: LENGTH_PREFIX_LEN,
                    verified_by_probe: true,
                    exceeded_probe_limit: true,
                })
            }
            _ => None,
        };
    }

    None
}

fn declared_exceeds_probe_limits(
    declared_len: usize,
    compressed_len: usize,
    limits: CompressionLimits,
) -> bool {
    declared_len > limits.max_decompressed_bytes()
        || limits
            .max_expansion_ratio()
            .is_some_and(|ratio| declared_len > compressed_len.saturating_mul(ratio))
}

fn probe_to_detection(
    codec: StandardCompressionCodec,
    stream: &[u8],
    header_offset: usize,
    limits: CompressionLimits,
    build_format: impl FnOnce(usize) -> DetectedCompressionFormat,
) -> Option<CompressionDetection> {
    match probe_standard(codec, stream, limits) {
        ProbeOutcome::Valid { decompressed_len } => Some(CompressionDetection {
            format: build_format(decompressed_len),
            header_offset,
            verified_by_probe: true,
            exceeded_probe_limit: false,
        }),
        ProbeOutcome::ValidExceededLimit => Some(CompressionDetection {
            format: build_format(limits.max_decompressed_bytes()),
            header_offset,
            verified_by_probe: true,
            exceeded_probe_limit: true,
        }),
        ProbeOutcome::Invalid => None,
    }
}

fn probe_standard(
    codec: StandardCompressionCodec,
    stream: &[u8],
    limits: CompressionLimits,
) -> ProbeOutcome {
    match decompress_standard(codec, stream, limits) {
        Ok(out) => ProbeOutcome::Valid {
            decompressed_len: out.len(),
        },
        Err(
            CompressionError::DecompressedLimitExceeded { .. }
            | CompressionError::ExpansionRatioExceeded { .. },
        ) => ProbeOutcome::ValidExceededLimit,
        Err(_) => ProbeOutcome::Invalid,
    }
}

/// Checks RFC 1952 gzip 10-byte header magic (`1F 8B 08`) and zero reserved flags.
fn is_gzip_header(data: &[u8]) -> bool {
    data.len() >= MIN_GZIP_HEADER_LEN
        && data[0] == 0x1F
        && data[1] == 0x8B
        && data[2] == 0x08
        && (data[3] & 0xE0) == 0
}

/// Checks RFC 1950 zlib header (`CM == 8`, `CINFO <= 7`, and `FCHECK % 31 == 0`).
fn is_zlib_header(data: &[u8]) -> bool {
    if data.len() < MIN_ZLIB_HEADER_LEN {
        return false;
    }
    let cmf = data[0];
    let flg = data[1];
    let cm = cmf & 0x0F;
    let cinfo = cmf >> 4;
    let header_word = (u16::from(cmf) << 8) | u16::from(flg);
    cm == 8 && cinfo <= 7 && header_word % 31 == 0
}

/// Stricter RFC 1950 header check (`CMF == 0x78`, 32 KiB window) for probe-free prefix matching.
fn is_standard_zlib_header(data: &[u8]) -> bool {
    is_zlib_header(data) && data[0] == 0x78
}

/// Checks RFC 1951 first-block `BTYPE != 0b11` (reserved invalid block type).
fn is_plausible_raw_deflate_start(data: &[u8]) -> bool {
    data.first()
        .is_some_and(|&first| ((first >> 1) & 0b11) != 0b11)
}
