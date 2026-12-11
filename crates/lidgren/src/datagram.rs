//! Multi-frame Lidgren Gen3 UDP datagram packing and unpacking with configurable MTU.

use bytes::{Buf, Bytes, BytesMut};

use crate::DEFAULT_MTU;
use crate::error::{ConfigError, DecodeError, EncodeError};
use crate::frame::{FRAME_HEADER_LEN, Frame, FrameHeader};

/// Minimum configurable UDP datagram MTU (one 5-byte empty-payload frame header).
pub const MIN_MTU: usize = FRAME_HEADER_LEN;

/// Maximum IPv4 UDP datagram payload size (`65_535 - 20 - 8`).
pub const MAX_MTU: usize = 65_507;

/// Configurable UDP datagram sizing and framing codec (supports `ExpandMTU` adjustments).
///
/// ```
/// use bytes::Bytes;
/// use lidgren::{DatagramConfig, Frame, NetMessageType};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let cfg = DatagramConfig::default();
/// let frames = vec![
///     Frame::new(NetMessageType::Ping, 0, false, Bytes::from_static(&[1]))?,
///     Frame::new(NetMessageType::Discovery, 0, false, Bytes::new())?,
/// ];
/// let wire = cfg.encode_datagram(&frames)?;
/// let decoded = cfg.decode_datagram(wire)?;
/// assert_eq!(decoded, frames);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatagramConfig {
    max_datagram_size: usize,
}

impl Default for DatagramConfig {
    fn default() -> Self {
        Self {
            max_datagram_size: DEFAULT_MTU,
        }
    }
}

impl DatagramConfig {
    /// Creates a [`DatagramConfig`] enforcing `MIN_MTU <= max_datagram_size <= MAX_MTU`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidMtu`] if `max_datagram_size` lies outside `MIN_MTU..=MAX_MTU`.
    pub fn new(max_datagram_size: usize) -> Result<Self, ConfigError> {
        if !(MIN_MTU..=MAX_MTU).contains(&max_datagram_size) {
            return Err(ConfigError::InvalidMtu {
                mtu: max_datagram_size,
                min: MIN_MTU,
                max: MAX_MTU,
            });
        }
        Ok(Self { max_datagram_size })
    }

    /// Returns the configured maximum UDP datagram size in bytes.
    #[must_use]
    pub const fn max_datagram_size(&self) -> usize {
        self.max_datagram_size
    }

    /// Encodes `frames` into a single UDP datagram bounded by `max_datagram_size`.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::EmptyDatagram`] if `frames` is empty,
    /// [`EncodeError::DatagramTooLarge`] if the combined size exceeds `max_datagram_size`,
    /// or any frame validation error.
    pub fn encode_datagram(&self, frames: &[Frame]) -> Result<Bytes, EncodeError> {
        if frames.is_empty() {
            return Err(EncodeError::EmptyDatagram);
        }

        let mut total_len = 0usize;
        for frame in frames {
            let frame_len = frame.validated_wire_len()?;
            total_len = total_len
                .checked_add(frame_len)
                .ok_or(EncodeError::DatagramTooLarge {
                    len: usize::MAX,
                    max: self.max_datagram_size,
                })?;
        }

        if total_len > self.max_datagram_size {
            return Err(EncodeError::DatagramTooLarge {
                len: total_len,
                max: self.max_datagram_size,
            });
        }

        let mut buf = BytesMut::with_capacity(total_len);
        for frame in frames {
            frame.encode(&mut buf)?;
        }
        Ok(buf.freeze())
    }

    /// Greedily packs `frames` in order into the minimum number of UDP datagrams within MTU.
    ///
    /// Returns an empty `Vec` when `frames` is empty.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FrameExceedsMtu`] if any single frame exceeds `max_datagram_size`,
    /// or any frame validation error.
    pub fn pack_datagrams(&self, frames: &[Frame]) -> Result<Vec<Bytes>, EncodeError> {
        if frames.is_empty() {
            return Ok(Vec::new());
        }

        let mut datagrams = Vec::new();
        let mut current = BytesMut::new();

        for frame in frames {
            let frame_len = frame.validated_wire_len()?;
            if frame_len > self.max_datagram_size {
                return Err(EncodeError::FrameExceedsMtu {
                    frame_len,
                    max_datagram_size: self.max_datagram_size,
                });
            }

            if !current.is_empty() && current.len() + frame_len > self.max_datagram_size {
                datagrams.push(current.split().freeze());
            }
            frame.encode(&mut current)?;
        }

        if !current.is_empty() {
            datagrams.push(current.freeze());
        }

        Ok(datagrams)
    }

    /// Unpacks all concatenated frames from a single UDP datagram (zero-copy payload slicing).
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::EmptyDatagram`], [`DecodeError::DatagramTooLarge`],
    /// [`DecodeError::TruncatedFrameHeader`], or [`DecodeError::TruncatedFramePayload`].
    pub fn decode_datagram(&self, mut datagram: Bytes) -> Result<Vec<Frame>, DecodeError> {
        if datagram.is_empty() {
            return Err(DecodeError::EmptyDatagram);
        }
        if datagram.len() > self.max_datagram_size {
            return Err(DecodeError::DatagramTooLarge {
                len: datagram.len(),
                max: self.max_datagram_size,
            });
        }

        let mut frames = Vec::new();
        let mut offset = 0usize;

        while !datagram.is_empty() {
            if datagram.len() < FRAME_HEADER_LEN {
                return Err(DecodeError::TruncatedFrameHeader {
                    offset,
                    available: datagram.len(),
                });
            }

            let mut hdr_cursor = datagram.as_ref();
            let header = FrameHeader::decode(&mut hdr_cursor)?;
            let payload_len = header.payload_byte_len();
            let available_payload = datagram.len() - FRAME_HEADER_LEN;
            if available_payload < payload_len {
                return Err(DecodeError::TruncatedFramePayload {
                    offset,
                    needed: payload_len,
                    available: available_payload,
                });
            }

            datagram.advance(FRAME_HEADER_LEN);
            let payload = datagram.split_to(payload_len);
            offset += FRAME_HEADER_LEN + payload_len;
            frames.push(Frame { header, payload });
        }

        Ok(frames)
    }

    /// Unpacks all concatenated frames from a borrowed UDP datagram slice.
    ///
    /// Validates datagram size and all frame boundaries before copying into a [`Bytes`] buffer,
    /// avoiding heap allocation on malformed or truncated inputs.
    ///
    /// # Errors
    ///
    /// Propagates any [`DecodeError`] from [`DatagramConfig::decode_datagram`].
    pub fn decode_datagram_slice(&self, datagram: &[u8]) -> Result<Vec<Frame>, DecodeError> {
        self.validate_datagram_slice(datagram)?;
        self.decode_datagram(Bytes::copy_from_slice(datagram))
    }

    fn validate_datagram_slice(&self, mut cursor: &[u8]) -> Result<(), DecodeError> {
        if cursor.is_empty() {
            return Err(DecodeError::EmptyDatagram);
        }
        if cursor.len() > self.max_datagram_size {
            return Err(DecodeError::DatagramTooLarge {
                len: cursor.len(),
                max: self.max_datagram_size,
            });
        }

        let mut offset = 0usize;
        while !cursor.is_empty() {
            if cursor.len() < FRAME_HEADER_LEN {
                return Err(DecodeError::TruncatedFrameHeader {
                    offset,
                    available: cursor.len(),
                });
            }

            let header = FrameHeader::decode(&mut cursor)?;
            let payload_len = header.payload_byte_len();
            let Some((_, rest)) = cursor.split_at_checked(payload_len) else {
                return Err(DecodeError::TruncatedFramePayload {
                    offset,
                    needed: payload_len,
                    available: cursor.len(),
                });
            };
            cursor = rest;
            offset += FRAME_HEADER_LEN + payload_len;
        }
        Ok(())
    }
}
