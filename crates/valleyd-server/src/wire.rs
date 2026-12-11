//! Isolated `PROVISIONAL` wire adapter bridging Lidgren `ReliableOrdered` byte payloads to
//! `sdv-protocol` [`OutgoingMessage`] envelopes and conditional [`Compressor`] framing.
//!
//! Provisional (Stardew Valley 1.6.15): exact compression wire wrapper (`Zlib` vs `Gzip` vs
//! `RawDeflate` vs custom header) and compression boundary (full frame vs envelope payload)
//! remain `PENDING_CAPTURE` until live verification (`Gate L1`) and are localized strictly here.

use anyhow::{Context, Result};
use bytes::Bytes;
use sdv_protocol::compression::{
    CodecCompressor, CompressionError, CompressionLevel, CompressionLimits, Compressor,
    DetectedCompressionFormat, detect_compression_prefix,
};
use sdv_protocol::envelope::{
    EnvelopeCodec, EnvelopeLimits, MessageIdMap, OutgoingMessage, ProvisionalV16EnvelopeCodec,
};

use crate::config::{CompressionCodecKind, NetworkSection};

/// Isolated `PROVISIONAL` wire codec pairing [`ProvisionalV16EnvelopeCodec`] with conditional
/// payload compression above `compression_threshold_bytes`.
#[derive(Debug, Clone)]
pub struct WireCodec {
    envelope: ProvisionalV16EnvelopeCodec,
    compression_enabled: bool,
    codec_kind: CompressionCodecKind,
    compressor: CodecCompressor,
    threshold_bytes: usize,
}

impl WireCodec {
    /// Constructs a [`WireCodec`] from `[network]` config and a schema-derived [`MessageIdMap`].
    #[must_use]
    pub fn from_network_config(network: &NetworkSection, id_map: MessageIdMap) -> Self {
        Self::with_compression_limits(network, id_map, CompressionLimits::default())
    }

    /// Constructs a [`WireCodec`] with explicit [`CompressionLimits`] (e.g. custom zip-bomb caps).
    #[must_use]
    pub fn with_compression_limits(
        network: &NetworkSection,
        id_map: MessageIdMap,
        limits: CompressionLimits,
    ) -> Self {
        let (compression_enabled, codec_kind, compressor) = if !network.compression_enabled {
            (
                false,
                CompressionCodecKind::None,
                CodecCompressor::none(limits),
            )
        } else {
            match network.compression_codec {
                CompressionCodecKind::None => (
                    false,
                    CompressionCodecKind::None,
                    CodecCompressor::none(limits),
                ),
                CompressionCodecKind::Zlib => (
                    true,
                    CompressionCodecKind::Zlib,
                    CodecCompressor::zlib(CompressionLevel::Fast, limits),
                ),
                CompressionCodecKind::Gzip => (
                    true,
                    CompressionCodecKind::Gzip,
                    CodecCompressor::gzip(CompressionLevel::Fast, limits),
                ),
                CompressionCodecKind::RawDeflate => (
                    true,
                    CompressionCodecKind::RawDeflate,
                    CodecCompressor::raw_deflate(CompressionLevel::Fast, limits),
                ),
            }
        };

        Self {
            envelope: ProvisionalV16EnvelopeCodec::with_config(EnvelopeLimits::default(), id_map),
            compression_enabled,
            codec_kind,
            compressor,
            threshold_bytes: network.compression_threshold_bytes,
        }
    }

    /// Returns the byte threshold above which outbound envelopes are compressed.
    #[must_use]
    pub const fn threshold_bytes(&self) -> usize {
        self.threshold_bytes
    }

    /// Encodes a single [`OutgoingMessage`] into bytes ready for Lidgren `ReliableOrdered`
    /// `ChannelId(0)`, applying conditional compression above [`Self::threshold_bytes`].
    ///
    /// # Errors
    ///
    /// Returns an error if envelope serialization or compression fails.
    pub fn encode_envelope(&self, message: &OutgoingMessage) -> Result<Bytes> {
        let encoded = self
            .envelope
            .encode_to_bytes(message)
            .context("failed to encode OutgoingMessage envelope")?;
        if !self.compression_enabled {
            return Ok(encoded);
        }
        let payload = self
            .compressor
            .compress_above(&encoded, self.threshold_bytes)
            .context("failed to compress outbound wire frame")?;
        Ok(payload.into_bytes())
    }

    /// Decodes one or more [`OutgoingMessage`] envelopes from a reassembled Lidgren
    /// `ReliableOrdered` payload, transparently decompressing frames matching the active codec.
    ///
    /// Uses zero-decompression magic-byte inspection for `Zlib`/`Gzip` so uncompressed frames
    /// incur zero `DeflateDecoder` overhead and compressed frames are never decompressed twice.
    /// Hard zip-bomb / input-size rejections are propagated immediately without fallback.
    ///
    /// # Errors
    ///
    /// Returns an error on corrupted streams, zip-bomb limit violations, or malformed envelopes.
    pub fn decode_envelopes(&self, raw: &[u8]) -> Result<Vec<OutgoingMessage>> {
        if !self.compression_enabled {
            return self
                .envelope
                .decode_all(raw)
                .context("failed to decode uncompressed OutgoingMessage frame");
        }

        match self.codec_kind {
            CompressionCodecKind::None => self
                .envelope
                .decode_all(raw)
                .context("failed to decode OutgoingMessage frame"),
            CompressionCodecKind::Zlib => self.decode_with_magic(
                raw,
                DetectedCompressionFormat::Zlib,
                "zlib-compressed OutgoingMessage frame",
            ),
            CompressionCodecKind::Gzip => self.decode_with_magic(
                raw,
                DetectedCompressionFormat::Gzip,
                "gzip-compressed OutgoingMessage frame",
            ),
            CompressionCodecKind::RawDeflate => match self.envelope.decode_all(raw) {
                Ok(msgs) => Ok(msgs),
                Err(_) => {
                    let inflated = self
                        .compressor
                        .decompress(raw)
                        .context("failed to decompress raw-deflate OutgoingMessage frame")?;
                    self.envelope
                        .decode_all(&inflated)
                        .context("failed to decode inflated OutgoingMessage frame")
                }
            },
        }
    }

    fn decode_with_magic(
        &self,
        raw: &[u8],
        expected: DetectedCompressionFormat,
        label: &str,
    ) -> Result<Vec<OutgoingMessage>> {
        let prefix_matches =
            detect_compression_prefix(raw, &[]).is_some_and(|det| det.format == expected);
        if prefix_matches {
            match self.compressor.decompress(raw) {
                Ok(inflated) => {
                    if let Ok(msgs) = self.envelope.decode_all(&inflated) {
                        return Ok(msgs);
                    }
                }
                Err(err) if is_hard_compression_guardrail(&err) => {
                    return Err(err).with_context(|| format!("rejected {label}"));
                }
                Err(_) => {
                    // Header bytes collided with an uncompressed envelope (e.g. ReadySync `0x1F`);
                    // fall through to decode raw envelopes.
                }
            }
        }
        self.envelope
            .decode_all(raw)
            .with_context(|| format!("failed to decode {label}"))
    }
}

const fn is_hard_compression_guardrail(err: &CompressionError) -> bool {
    matches!(
        err,
        CompressionError::InputTooLarge { .. }
            | CompressionError::DecompressedLimitExceeded { .. }
            | CompressionError::ExpansionRatioExceeded { .. }
            | CompressionError::DeclaredLengthExceeded { .. }
    )
}
