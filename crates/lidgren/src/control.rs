//! Strictly game-agnostic Lidgren Gen3 control message codecs and provisional `ExpandMTU` profiles.
//!
//! Covers `Discovery (136)`, `DiscoveryResponse (137)`, 3-way handshake (`Connect (131)`,
//! `ConnectResponse (132)`, `ConnectionEstablished (133)`), heartbeat (`Ping (129)`, `Pong (130)`),
//! `Disconnect (135)`, and revision-isolated `ExpandMTU` (`PROVISIONAL`).

use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};

use crate::error::{ConfigError, DecodeError, EncodeError};
use crate::frame::{FRAME_HEADER_LEN, Frame, MAX_BYTE_ALIGNED_PAYLOAD_LEN};
use crate::message_type::NetMessageType;
use crate::wire::{DEFAULT_MAX_STRING_LEN, decode_string, encode_string, encoded_varuint32_len};

/// Default maximum opaque handshake `hail` byte length.
pub const DEFAULT_MAX_HAIL_BYTES: usize = 512;

/// Default maximum opaque `Discovery (136)` payload byte length.
pub const DEFAULT_MAX_DISCOVERY_PAYLOAD_BYTES: usize = 256;

/// Default anti-amplification maximum `DiscoveryResponse (137)` payload byte length.
pub const DEFAULT_MAX_DISCOVERY_RESPONSE_BYTES: usize = 512;

/// Provisional (Lidgren Gen3 revision-dependent): legacy `ExpandMTURequest` wire ID (`140`).
///
/// Requires live verification (`Gate L1`). Base framing keeps this byte in [`NetMessageType::Unknown`].
pub const EXPAND_MTU_LEGACY_REQUEST_ID: u8 = 140;

/// Provisional (Lidgren Gen3 revision-dependent): legacy `ExpandMTUSuccess` wire ID (`141`).
///
/// Requires live verification (`Gate L1`). Base framing keeps this byte in [`NetMessageType::Unknown`].
pub const EXPAND_MTU_LEGACY_SUCCESS_ID: u8 = 141;

/// Provisional (Lidgren Gen3 revision-dependent): modern `ExpandMTURequest` wire ID (`142`).
///
/// Requires live verification (`Gate L1`). Base framing keeps this byte in [`NetMessageType::Unknown`].
pub const EXPAND_MTU_MODERN_REQUEST_ID: u8 = 142;

/// Provisional (Lidgren Gen3 revision-dependent): modern `ExpandMTUSuccess` wire ID (`143`).
///
/// Requires live verification (`Gate L1`). Base framing keeps this byte in [`NetMessageType::Unknown`].
pub const EXPAND_MTU_MODERN_SUCCESS_ID: u8 = 143;

/// Minimum wire size of an `ExpandMTURequest` frame (`FRAME_HEADER_LEN + 4` = `9` bytes).
pub const MIN_EXPAND_MTU_SIZE: usize = FRAME_HEADER_LEN + 4;

/// Maximum single-frame `ExpandMTU` target size representable by 16-bit `payload_bit_len` (`8_196` bytes).
pub const MAX_EXPAND_MTU_SIZE: usize = FRAME_HEADER_LEN + MAX_BYTE_ALIGNED_PAYLOAD_LEN;

/// Provisional (Lidgren Gen3 revision-dependent wire IDs): strategy isolating `ExpandMTU` wire IDs
/// (`140`/`141` vs `142`/`143` or custom) without altering [`NetMessageType::Unknown`];
/// requires live verification (`Gate L1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ExpandMtuMode {
    /// Disables `ExpandMTU` encoding and treats `140..=143` frames as ignored passthrough unknowns.
    #[default]
    Disabled,
    /// Provisional: uses wire IDs `140` (`ExpandMTURequest`) and `141` (`ExpandMTUSuccess`).
    Legacy140_141,
    /// Provisional: uses wire IDs `142` (`ExpandMTURequest`) and `143` (`ExpandMTUSuccess`).
    Modern142_143,
    /// Provisional: uses caller-supplied distinct wire IDs unrecognized by base framing.
    Custom {
        /// Wire discriminant byte for `ExpandMTURequest`.
        request_id: u8,
        /// Wire discriminant byte for `ExpandMTUSuccess`.
        success_id: u8,
    },
}

impl ExpandMtuMode {
    /// Provisional: constructs a validated [`ExpandMtuMode::Custom`] ensuring both IDs are distinct
    /// and decode to [`NetMessageType::Unknown`] in base framing.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidExpandMtuIds`] if the IDs are equal or collide with a known
    /// [`NetMessageType`] discriminant.
    pub fn custom(request_id: u8, success_id: u8) -> Result<Self, ConfigError> {
        let mode = Self::Custom {
            request_id,
            success_id,
        };
        mode.validate()?;
        Ok(mode)
    }

    /// Validates that any custom wire IDs are distinct and map to [`NetMessageType::Unknown`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidExpandMtuIds`] on invalid custom wire IDs.
    pub fn validate(self) -> Result<(), ConfigError> {
        if let Self::Custom {
            request_id,
            success_id,
        } = self
        {
            let both_unknown = matches!(
                NetMessageType::from_wire(request_id),
                NetMessageType::Unknown(_)
            ) && matches!(
                NetMessageType::from_wire(success_id),
                NetMessageType::Unknown(_)
            );
            if request_id == success_id || !both_unknown {
                return Err(ConfigError::InvalidExpandMtuIds {
                    request_id,
                    success_id,
                });
            }
        }
        Ok(())
    }

    /// Returns `Some((request_id, success_id))` when `ExpandMTU` is enabled, or `None` if disabled.
    #[must_use]
    pub const fn wire_ids(self) -> Option<(u8, u8)> {
        match self {
            Self::Disabled => None,
            Self::Legacy140_141 => {
                Some((EXPAND_MTU_LEGACY_REQUEST_ID, EXPAND_MTU_LEGACY_SUCCESS_ID))
            }
            Self::Modern142_143 => {
                Some((EXPAND_MTU_MODERN_REQUEST_ID, EXPAND_MTU_MODERN_SUCCESS_ID))
            }
            Self::Custom {
                request_id,
                success_id,
            } => Some((request_id, success_id)),
        }
    }

    /// Returns `true` when `ExpandMTU` negotiation is enabled.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Disabled)
    }
}

/// Safety limits and provisional `ExpandMTU` profile for Lidgren control frame codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlCodecConfig {
    max_string_len: usize,
    max_hail_bytes: usize,
    max_discovery_payload_bytes: usize,
    max_discovery_response_bytes: usize,
    expand_mtu_mode: ExpandMtuMode,
}

impl Default for ControlCodecConfig {
    fn default() -> Self {
        Self {
            max_string_len: DEFAULT_MAX_STRING_LEN,
            max_hail_bytes: DEFAULT_MAX_HAIL_BYTES,
            max_discovery_payload_bytes: DEFAULT_MAX_DISCOVERY_PAYLOAD_BYTES,
            max_discovery_response_bytes: DEFAULT_MAX_DISCOVERY_RESPONSE_BYTES,
            expand_mtu_mode: ExpandMtuMode::Disabled,
        }
    }
}

impl ControlCodecConfig {
    /// Returns a copy with an updated maximum Lidgren string UTF-8 byte length (`>= 1`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ZeroLimit`] if `max_string_len == 0`.
    pub fn with_max_string_len(mut self, max_string_len: usize) -> Result<Self, ConfigError> {
        if max_string_len == 0 {
            return Err(ConfigError::ZeroLimit {
                field: "max_string_len",
            });
        }
        self.max_string_len = max_string_len;
        Ok(self)
    }

    /// Returns a copy with an updated maximum opaque handshake `hail` byte length.
    #[must_use]
    pub const fn with_max_hail_bytes(mut self, max_hail_bytes: usize) -> Self {
        self.max_hail_bytes = max_hail_bytes;
        self
    }

    /// Returns a copy with an updated maximum opaque `Discovery (136)` payload byte length.
    #[must_use]
    pub const fn with_max_discovery_payload_bytes(mut self, max_bytes: usize) -> Self {
        self.max_discovery_payload_bytes = max_bytes;
        self
    }

    /// Returns a copy with an updated maximum `DiscoveryResponse (137)` byte cap (anti-amplification).
    #[must_use]
    pub const fn with_max_discovery_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_discovery_response_bytes = max_bytes;
        self
    }

    /// Returns a copy with an updated provisional [`ExpandMtuMode`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidExpandMtuIds`] if a custom mode uses colliding or equal IDs.
    pub fn with_expand_mtu_mode(mut self, mode: ExpandMtuMode) -> Result<Self, ConfigError> {
        mode.validate()?;
        self.expand_mtu_mode = mode;
        Ok(self)
    }

    /// Returns the configured maximum Lidgren string byte length.
    #[must_use]
    pub const fn max_string_len(&self) -> usize {
        self.max_string_len
    }

    /// Returns the configured maximum handshake `hail` byte length.
    #[must_use]
    pub const fn max_hail_bytes(&self) -> usize {
        self.max_hail_bytes
    }

    /// Returns the configured maximum `Discovery` payload byte length.
    #[must_use]
    pub const fn max_discovery_payload_bytes(&self) -> usize {
        self.max_discovery_payload_bytes
    }

    /// Returns the configured anti-amplification maximum `DiscoveryResponse` byte length.
    #[must_use]
    pub const fn max_discovery_response_bytes(&self) -> usize {
        self.max_discovery_response_bytes
    }

    /// Returns the active provisional [`ExpandMtuMode`].
    #[must_use]
    pub const fn expand_mtu_mode(&self) -> ExpandMtuMode {
        self.expand_mtu_mode
    }
}

/// Decoded `Discovery (136)` probe with optional opaque payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryMessage {
    /// Empty or optional opaque discovery probe payload.
    pub payload: Bytes,
}

/// Decoded `DiscoveryResponse (137)` reply carrying an opaque upper-layer payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryResponseMessage {
    /// Opaque payload supplied by the upper layer (strictly game-agnostic).
    pub payload: Bytes,
}

/// Decoded `Connect (131)` handshake request.
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectMessage {
    /// Opaque Lidgren application identifier string.
    pub app_id: String,
    /// Remote peer 64-bit unique identifier (`i64` LE).
    pub unique_id: i64,
    /// Remote peer virtual timestamp in seconds (`f32` LE, finite).
    pub timestamp: f32,
    /// Optional trailing opaque handshake hail bytes.
    pub hail: Bytes,
}

/// Decoded `ConnectResponse (132)` handshake acceptance response.
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectResponseMessage {
    /// Opaque Lidgren application identifier string.
    pub app_id: String,
    /// Responder peer 64-bit unique identifier (`i64` LE).
    pub unique_id: i64,
    /// Responder peer virtual timestamp in seconds (`f32` LE, finite).
    pub timestamp: f32,
    /// Optional trailing opaque handshake hail bytes.
    pub hail: Bytes,
}

/// Decoded `ConnectionEstablished (133)` 3-way handshake completion confirmation.
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectionEstablishedMessage {
    /// Sender peer virtual timestamp in seconds (`f32` LE, finite).
    pub timestamp: f32,
}

/// Decoded `Ping (129)` heartbeat request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingMessage {
    /// Wrapping 8-bit ping sequence number echoed back in `Pong`.
    pub ping_number: u8,
}

/// Decoded `Pong (130)` heartbeat reply.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PongMessage {
    /// Echoed 8-bit ping sequence number from `Ping`.
    pub ping_number: u8,
    /// Responder virtual timestamp in seconds (`f32` LE, finite).
    pub remote_time: f32,
}

/// Decoded `Disconnect (135)` graceful termination message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisconnectMessage {
    /// UTF-8 Lidgren string describing the disconnect reason.
    pub reason: String,
}

/// Provisional (Lidgren Gen3 revision-dependent): decoded `ExpandMTURequest` probe.
///
/// Wire layout: `target_mtu: u32` LE followed by zero padding so `frame.wire_len() == target_mtu`;
/// requires live verification (`Gate L1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpandMtuRequestMessage {
    /// Probed full UDP datagram MTU size in bytes (`MIN_EXPAND_MTU_SIZE..=MAX_EXPAND_MTU_SIZE`).
    pub target_mtu: u32,
}

/// Provisional (Lidgren Gen3 revision-dependent): decoded `ExpandMTUSuccess` confirmation.
///
/// Wire layout: `confirmed_mtu: u32` LE (4 bytes, no padding / no amplification);
/// requires live verification (`Gate L1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpandMtuSuccessMessage {
    /// Confirmed MTU size in bytes (`MIN_EXPAND_MTU_SIZE..=MAX_EXPAND_MTU_SIZE`).
    pub confirmed_mtu: u32,
}

/// Unified decoded Lidgren Gen3 control frame.
#[derive(Debug, Clone, PartialEq)]
pub enum ControlMessage {
    /// `Discovery (136)` probe.
    Discovery(DiscoveryMessage),
    /// `DiscoveryResponse (137)` reply.
    DiscoveryResponse(DiscoveryResponseMessage),
    /// `Connect (131)` handshake request.
    Connect(ConnectMessage),
    /// `ConnectResponse (132)` handshake reply.
    ConnectResponse(ConnectResponseMessage),
    /// `ConnectionEstablished (133)` handshake completion.
    ConnectionEstablished(ConnectionEstablishedMessage),
    /// `Ping (129)` heartbeat probe.
    Ping(PingMessage),
    /// `Pong (130)` heartbeat reply.
    Pong(PongMessage),
    /// `Disconnect (135)` graceful close.
    Disconnect(DisconnectMessage),
    /// Provisional `ExpandMTURequest` probe (`140` / `142` / custom).
    ExpandMtuRequest(ExpandMtuRequestMessage),
    /// Provisional `ExpandMTUSuccess` reply (`141` / `143` / custom).
    ExpandMtuSuccess(ExpandMtuSuccessMessage),
}

/// Converts a monotonic virtual-time [`Duration`] into a guaranteed-finite Lidgren `f32` timestamp.
#[must_use]
pub fn duration_to_lidgren_time(duration: Duration) -> f32 {
    let secs = duration.as_secs_f64() as f32;
    if secs.is_finite() { secs } else { f32::MAX }
}

/// Encodes a [`ControlMessage`] into a validated non-fragmented Lidgren [`Frame`].
///
/// # Errors
///
/// Returns [`EncodeError`] if timestamps are non-finite, strings/payloads exceed configured limits,
/// `ExpandMTU` is disabled or out of range, or the resulting frame exceeds 16-bit bit-length limits.
pub fn encode_control_frame(
    msg: &ControlMessage,
    cfg: &ControlCodecConfig,
) -> Result<Frame, EncodeError> {
    match msg {
        ControlMessage::Discovery(m) => {
            ensure_payload_limit(m.payload.len(), cfg.max_discovery_payload_bytes)?;
            Frame::new(NetMessageType::Discovery, 0, false, m.payload.clone())
        }
        ControlMessage::DiscoveryResponse(m) => {
            ensure_payload_limit(m.payload.len(), cfg.max_discovery_response_bytes)?;
            Frame::new(
                NetMessageType::DiscoveryResponse,
                0,
                false,
                m.payload.clone(),
            )
        }
        ControlMessage::Connect(m) => encode_handshake_pair(
            NetMessageType::Connect,
            &m.app_id,
            m.unique_id,
            m.timestamp,
            &m.hail,
            cfg,
        ),
        ControlMessage::ConnectResponse(m) => encode_handshake_pair(
            NetMessageType::ConnectResponse,
            &m.app_id,
            m.unique_id,
            m.timestamp,
            &m.hail,
            cfg,
        ),
        ControlMessage::ConnectionEstablished(m) => {
            ensure_finite_encode(m.timestamp)?;
            Frame::new(
                NetMessageType::ConnectionEstablished,
                0,
                false,
                Bytes::copy_from_slice(&m.timestamp.to_le_bytes()),
            )
        }
        ControlMessage::Ping(m) => Frame::new(
            NetMessageType::Ping,
            0,
            false,
            Bytes::copy_from_slice(&[m.ping_number]),
        ),
        ControlMessage::Pong(m) => {
            ensure_finite_encode(m.remote_time)?;
            let mut buf = BytesMut::with_capacity(5);
            buf.put_u8(m.ping_number);
            buf.put_f32_le(m.remote_time);
            Frame::new(NetMessageType::Pong, 0, false, buf.freeze())
        }
        ControlMessage::Disconnect(m) => {
            let mut buf = BytesMut::new();
            encode_string(&m.reason, cfg.max_string_len, &mut buf)?;
            Frame::new(NetMessageType::Disconnect, 0, false, buf.freeze())
        }
        ControlMessage::ExpandMtuRequest(m) => encode_expand_mtu_request(m.target_mtu, cfg),
        ControlMessage::ExpandMtuSuccess(m) => encode_expand_mtu_success(m.confirmed_mtu, cfg),
    }
}

/// Decodes a Lidgren control [`Frame`] into a [`ControlMessage`], returning `Ok(None)` for user
/// channel frames, `Acknowledge`, and unrecognized `Unknown(u8)` frames outside `ExpandMtuMode`.
///
/// # Errors
///
/// Returns [`DecodeError`] on fragmented control frames, non-finite timestamps, truncated or
/// oversized payloads, trailing garbage, invalid UTF-8, or mismatched `ExpandMTURequest` sizes.
pub fn decode_control_frame(
    frame: &Frame,
    cfg: &ControlCodecConfig,
) -> Result<Option<ControlMessage>, DecodeError> {
    match frame.header.message_type {
        NetMessageType::Discovery => {
            validate_control_frame_header(frame)?;
            ensure_decode_payload_limit(
                frame.header.message_type,
                frame.payload.len(),
                cfg.max_discovery_payload_bytes,
            )?;
            Ok(Some(ControlMessage::Discovery(DiscoveryMessage {
                payload: frame.payload.clone(),
            })))
        }
        NetMessageType::DiscoveryResponse => {
            validate_control_frame_header(frame)?;
            ensure_decode_payload_limit(
                frame.header.message_type,
                frame.payload.len(),
                cfg.max_discovery_response_bytes,
            )?;
            Ok(Some(ControlMessage::DiscoveryResponse(
                DiscoveryResponseMessage {
                    payload: frame.payload.clone(),
                },
            )))
        }
        NetMessageType::Connect => {
            let (app_id, unique_id, timestamp, hail) = decode_handshake_pair(frame, cfg)?;
            Ok(Some(ControlMessage::Connect(ConnectMessage {
                app_id,
                unique_id,
                timestamp,
                hail,
            })))
        }
        NetMessageType::ConnectResponse => {
            let (app_id, unique_id, timestamp, hail) = decode_handshake_pair(frame, cfg)?;
            Ok(Some(ControlMessage::ConnectResponse(
                ConnectResponseMessage {
                    app_id,
                    unique_id,
                    timestamp,
                    hail,
                },
            )))
        }
        NetMessageType::ConnectionEstablished => {
            validate_control_frame_header(frame)?;
            let bytes = expect_exact_len::<4>(frame)?;
            let timestamp = f32::from_le_bytes(bytes);
            ensure_finite_decode(timestamp)?;
            Ok(Some(ControlMessage::ConnectionEstablished(
                ConnectionEstablishedMessage { timestamp },
            )))
        }
        NetMessageType::Ping => {
            validate_control_frame_header(frame)?;
            let [ping_number] = expect_exact_len::<1>(frame)?;
            Ok(Some(ControlMessage::Ping(PingMessage { ping_number })))
        }
        NetMessageType::Pong => {
            validate_control_frame_header(frame)?;
            let [ping_number, t0, t1, t2, t3] = expect_exact_len::<5>(frame)?;
            let remote_time = f32::from_le_bytes([t0, t1, t2, t3]);
            ensure_finite_decode(remote_time)?;
            Ok(Some(ControlMessage::Pong(PongMessage {
                ping_number,
                remote_time,
            })))
        }
        NetMessageType::Disconnect => {
            validate_control_frame_header(frame)?;
            let mut cursor = frame.payload.as_ref();
            let reason = decode_string(&mut cursor, cfg.max_string_len)?;
            if !cursor.is_empty() {
                return Err(DecodeError::TrailingBytes {
                    message_type: NetMessageType::Disconnect,
                    trailing: cursor.len(),
                });
            }
            Ok(Some(ControlMessage::Disconnect(DisconnectMessage {
                reason,
            })))
        }
        NetMessageType::Unknown(raw) => decode_provisional_expand_mtu(raw, frame, cfg),
        _ => Ok(None),
    }
}

/// Computes the exact wire length of a `Connect` / `ConnectResponse` frame for config validation.
#[must_use]
pub(crate) fn handshake_frame_wire_len(app_id: &str, hail_len: usize) -> usize {
    let app_len = u32::try_from(app_id.len()).unwrap_or(u32::MAX);
    FRAME_HEADER_LEN
        .saturating_add(encoded_varuint32_len(app_len))
        .saturating_add(app_id.len())
        .saturating_add(8)
        .saturating_add(4)
        .saturating_add(hail_len)
}

fn ensure_finite_encode(value: f32) -> Result<(), EncodeError> {
    if value.is_finite() {
        Ok(())
    } else {
        Err(EncodeError::NonFiniteTimestamp)
    }
}

fn ensure_finite_decode(value: f32) -> Result<(), DecodeError> {
    if value.is_finite() {
        Ok(())
    } else {
        Err(DecodeError::NonFiniteTimestamp)
    }
}

fn ensure_payload_limit(len: usize, max: usize) -> Result<(), EncodeError> {
    if len > max {
        return Err(EncodeError::ControlPayloadTooLarge { len, max });
    }
    Ok(())
}

fn ensure_decode_payload_limit(
    message_type: NetMessageType,
    len: usize,
    max: usize,
) -> Result<(), DecodeError> {
    if len > max {
        return Err(DecodeError::ControlPayloadTooLarge {
            message_type,
            len,
            max,
        });
    }
    Ok(())
}

fn validate_control_frame_header(frame: &Frame) -> Result<(), DecodeError> {
    if frame.header.is_fragment {
        return Err(DecodeError::UnexpectedFragment {
            message_type: frame.header.message_type,
        });
    }
    let expected_bytes = frame.header.payload_byte_len();
    if frame.payload.len() != expected_bytes {
        return Err(DecodeError::InvalidControlPayloadLength {
            message_type: frame.header.message_type,
            expected: expected_bytes,
            actual: frame.payload.len(),
        });
    }
    Ok(())
}

fn expect_exact_len<const N: usize>(frame: &Frame) -> Result<[u8; N], DecodeError> {
    let slice = frame.payload.as_ref();
    let Some((&chunk, rest)) = slice.split_first_chunk::<N>() else {
        return Err(DecodeError::InvalidControlPayloadLength {
            message_type: frame.header.message_type,
            expected: N,
            actual: slice.len(),
        });
    };
    if !rest.is_empty() || usize::from(frame.header.payload_bit_len) != N * 8 {
        return Err(DecodeError::InvalidControlPayloadLength {
            message_type: frame.header.message_type,
            expected: N,
            actual: slice.len(),
        });
    }
    Ok(chunk)
}

fn encode_handshake_pair(
    message_type: NetMessageType,
    app_id: &str,
    unique_id: i64,
    timestamp: f32,
    hail: &Bytes,
    cfg: &ControlCodecConfig,
) -> Result<Frame, EncodeError> {
    ensure_finite_encode(timestamp)?;
    ensure_payload_limit(hail.len(), cfg.max_hail_bytes)?;
    let mut buf = BytesMut::with_capacity(app_id.len() + 17 + hail.len());
    encode_string(app_id, cfg.max_string_len, &mut buf)?;
    buf.put_i64_le(unique_id);
    buf.put_f32_le(timestamp);
    buf.put_slice(hail);
    Frame::new(message_type, 0, false, buf.freeze())
}

fn decode_handshake_pair(
    frame: &Frame,
    cfg: &ControlCodecConfig,
) -> Result<(String, i64, f32, Bytes), DecodeError> {
    validate_control_frame_header(frame)?;
    let mut cursor = frame.payload.as_ref();
    let app_id = decode_string(&mut cursor, cfg.max_string_len)?;

    let Some((&uid_bytes, rest)) = cursor.split_first_chunk::<8>() else {
        return Err(DecodeError::UnexpectedEof {
            needed: 8,
            available: cursor.len(),
        });
    };
    cursor = rest;
    let unique_id = i64::from_le_bytes(uid_bytes);

    let Some((&ts_bytes, rest)) = cursor.split_first_chunk::<4>() else {
        return Err(DecodeError::UnexpectedEof {
            needed: 4,
            available: cursor.len(),
        });
    };
    cursor = rest;
    let timestamp = f32::from_le_bytes(ts_bytes);
    ensure_finite_decode(timestamp)?;

    ensure_decode_payload_limit(frame.header.message_type, cursor.len(), cfg.max_hail_bytes)?;
    let hail_offset = frame.payload.len().saturating_sub(cursor.len());
    let hail = frame.payload.slice(hail_offset..);
    Ok((app_id, unique_id, timestamp, hail))
}

fn encode_expand_mtu_request(
    target_mtu: u32,
    cfg: &ControlCodecConfig,
) -> Result<Frame, EncodeError> {
    let Some((request_id, _)) = cfg.expand_mtu_mode.wire_ids() else {
        return Err(EncodeError::ExpandMtuDisabled);
    };
    let target_usize = usize::try_from(target_mtu).unwrap_or(usize::MAX);
    if !(MIN_EXPAND_MTU_SIZE..=MAX_EXPAND_MTU_SIZE).contains(&target_usize) {
        return Err(EncodeError::InvalidExpandMtuTarget {
            target_mtu,
            min: MIN_EXPAND_MTU_SIZE,
            max: MAX_EXPAND_MTU_SIZE,
        });
    }

    let payload_len = target_usize - FRAME_HEADER_LEN;
    let mut buf = BytesMut::with_capacity(payload_len);
    buf.put_u32_le(target_mtu);
    buf.put_bytes(0, payload_len - 4);
    Frame::new(NetMessageType::Unknown(request_id), 0, false, buf.freeze())
}

fn encode_expand_mtu_success(
    confirmed_mtu: u32,
    cfg: &ControlCodecConfig,
) -> Result<Frame, EncodeError> {
    let Some((_, success_id)) = cfg.expand_mtu_mode.wire_ids() else {
        return Err(EncodeError::ExpandMtuDisabled);
    };
    let confirmed_usize = usize::try_from(confirmed_mtu).unwrap_or(usize::MAX);
    if !(MIN_EXPAND_MTU_SIZE..=MAX_EXPAND_MTU_SIZE).contains(&confirmed_usize) {
        return Err(EncodeError::InvalidExpandMtuTarget {
            target_mtu: confirmed_mtu,
            min: MIN_EXPAND_MTU_SIZE,
            max: MAX_EXPAND_MTU_SIZE,
        });
    }

    Frame::new(
        NetMessageType::Unknown(success_id),
        0,
        false,
        Bytes::copy_from_slice(&confirmed_mtu.to_le_bytes()),
    )
}

fn decode_provisional_expand_mtu(
    raw: u8,
    frame: &Frame,
    cfg: &ControlCodecConfig,
) -> Result<Option<ControlMessage>, DecodeError> {
    let Some((request_id, success_id)) = cfg.expand_mtu_mode.wire_ids() else {
        return Ok(None);
    };

    if raw == request_id {
        validate_control_frame_header(frame)?;
        if usize::from(frame.header.payload_bit_len) != frame.payload.len().saturating_mul(8) {
            return Err(DecodeError::InvalidControlPayloadLength {
                message_type: frame.header.message_type,
                expected: frame.payload.len(),
                actual: frame.payload.len(),
            });
        }
        let Some((&size_bytes, _)) = frame.payload.as_ref().split_first_chunk::<4>() else {
            return Err(DecodeError::UnexpectedEof {
                needed: 4,
                available: frame.payload.len(),
            });
        };
        let declared = u32::from_le_bytes(size_bytes);
        let wire_len = frame.wire_len();
        let declared_usize = usize::try_from(declared).unwrap_or(usize::MAX);
        if declared_usize != wire_len
            || !(MIN_EXPAND_MTU_SIZE..=MAX_EXPAND_MTU_SIZE).contains(&declared_usize)
        {
            return Err(DecodeError::InvalidExpandMtuSize {
                declared,
                frame_wire_len: wire_len,
            });
        }
        return Ok(Some(ControlMessage::ExpandMtuRequest(
            ExpandMtuRequestMessage {
                target_mtu: declared,
            },
        )));
    }

    if raw == success_id {
        validate_control_frame_header(frame)?;
        let size_bytes = expect_exact_len::<4>(frame)?;
        let confirmed = u32::from_le_bytes(size_bytes);
        let confirmed_usize = usize::try_from(confirmed).unwrap_or(usize::MAX);
        if !(MIN_EXPAND_MTU_SIZE..=MAX_EXPAND_MTU_SIZE).contains(&confirmed_usize) {
            return Err(DecodeError::InvalidExpandMtuSize {
                declared: confirmed,
                frame_wire_len: frame.wire_len(),
            });
        }
        return Ok(Some(ControlMessage::ExpandMtuSuccess(
            ExpandMtuSuccessMessage {
                confirmed_mtu: confirmed,
            },
        )));
    }

    Ok(None)
}
