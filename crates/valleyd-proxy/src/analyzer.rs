//! Lossless Lidgren Gen3 datagram analyzer for `.vcap` annotations and inspection.

use std::fmt::Write as _;

use lidgren::{
    ControlCodecConfig, ControlMessage, DatagramConfig, ExpandMtuMode, FragmentHeader, Frame,
    MAX_MTU, NetMessageType, decode_ack_frame, decode_control_frame,
};
use sdv_protocol::capture::{
    CaptureAnnotation, CaptureLimits, DEFAULT_MAX_ANNOTATIONS_PER_RECORD, DEFAULT_MAX_RECORD_BYTES,
};
use sdv_protocol::compression::{
    CompressionDetection, CompressionLimits, DEFAULT_PROBE_MAX_DECOMPRESSED_BYTES,
    detect_compression, detect_compression_prefix,
};
use sdv_protocol::envelope::{
    EnvelopeCodec, OUTGOING_MESSAGE_HEADER_LEN, ProvisionalV16EnvelopeCodec,
};
use serde::{Deserialize, Serialize};

const DEFAULT_HEX_PREVIEW_BYTES: usize = 16;
const DIAGNOSTIC_MAX_CONTROL_PAYLOAD: usize = 8_191;
const MAX_ANNOTATION_SUMMARY_BYTES: usize = 512;
const MAX_ANNOTATION_KIND_BYTES: usize = 64;
/// Fixed record body overhead (`ts:8 + dir:1 + 2*ipv6:38 + dgram_len:4 + ann_count:2` = 53B, rounded up).
const RECORD_FIXED_OVERHEAD_BYTES: usize = 64;
/// Maximum fixed wire overhead of one `CaptureAnnotation` (`kind_len:2 + summary_len:2 + flags:1 + opt:7`).
const ANNOTATION_FIXED_OVERHEAD_BYTES: usize = 12;

/// Single decoded entry inside an `Acknowledge (134)` frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckSummary {
    /// Raw wire byte of the acknowledged channel.
    pub channel_wire: u8,
    /// Human-readable channel name.
    pub channel_name: String,
    /// Validated modular sequence number (`0..1024`).
    pub sequence: u16,
}

/// Provisional (Lidgren Gen3 revision-dependent) `ExpandMTU` diagnostic hint for `Unknown(u8)` frames.
///
/// Provisional (Stardew Valley 1.6.15): probes whether an unrecognized wire ID (`140`/`141` or
/// `142`/`143`) matches the expected `ExpandMTU` payload layout without mutating raw bytes;
/// requires live verification (`Gate L1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProvisionalExpandMtuHint {
    /// Provisional `ExpandMTURequest` (`140` legacy or `142` modern) probe.
    Request {
        /// Profile label (`"legacy_140_141"` or `"modern_142_143"`).
        profile: String,
        /// Probed full UDP datagram MTU in bytes.
        target_mtu: u32,
    },
    /// Provisional `ExpandMTUSuccess` (`141` legacy or `143` modern) reply.
    Success {
        /// Profile label (`"legacy_140_141"` or `"modern_142_143"`).
        profile: String,
        /// Confirmed full UDP datagram MTU in bytes.
        confirmed_mtu: u32,
    },
}

/// Decoded payload detail for one Lidgren Gen3 frame inside an analyzed datagram.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FrameDetail {
    /// `Discovery (136)` probe.
    Discovery {
        /// Opaque discovery payload byte length.
        payload_len: usize,
        /// Hex preview of the opaque discovery payload.
        payload_hex: String,
    },
    /// `DiscoveryResponse (137)` reply.
    DiscoveryResponse {
        /// Opaque discovery response payload byte length.
        payload_len: usize,
        /// Hex preview of the opaque discovery response payload.
        payload_hex: String,
    },
    /// `Connect (131)` handshake request.
    Connect {
        /// Lidgren application identifier string.
        app_id: String,
        /// Peer 64-bit unique ID.
        unique_id: i64,
        /// Peer virtual timestamp (`f32` seconds).
        timestamp: f32,
        /// Opaque handshake hail byte length.
        hail_len: usize,
    },
    /// `ConnectResponse (132)` handshake acceptance.
    ConnectResponse {
        /// Lidgren application identifier string.
        app_id: String,
        /// Peer 64-bit unique ID.
        unique_id: i64,
        /// Peer virtual timestamp (`f32` seconds).
        timestamp: f32,
        /// Opaque handshake hail byte length.
        hail_len: usize,
    },
    /// `ConnectionEstablished (133)` handshake completion.
    ConnectionEstablished {
        /// Sender virtual timestamp (`f32` seconds).
        timestamp: f32,
    },
    /// `Ping (129)` heartbeat probe.
    Ping {
        /// Wrapping 8-bit ping number.
        ping_number: u8,
    },
    /// `Pong (130)` heartbeat reply.
    Pong {
        /// Echoed 8-bit ping number.
        ping_number: u8,
        /// Responder virtual timestamp (`f32` seconds).
        remote_time: f32,
    },
    /// `Disconnect (135)` graceful termination.
    Disconnect {
        /// UTF-8 disconnect reason string.
        reason: String,
    },
    /// `Acknowledge (134)` ACK batch.
    Acknowledge {
        /// Decoded ACK entries in wire order.
        entries: Vec<AckSummary>,
    },
    /// Fragmented payload (`is_fragment == 1`) with decoded 4x LEB128 header.
    Fragment {
        /// Fragment group identifier.
        group: u32,
        /// Total unfragmented payload length in bits.
        total_bits: u32,
        /// Chunk payload byte size for non-final chunks.
        chunk_byte_size: u32,
        /// Zero-based chunk index.
        chunk_number: u32,
        /// Byte length of the fragment payload slice following the header.
        chunk_data_len: usize,
        /// Optional magic-byte compression hint detected at the start of chunk `0`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detected_compression: Option<CompressionDetection>,
    },
    /// Non-fragmented `Unconnected (0)` or user channel data frame (`1..=98`).
    UserData {
        /// Payload byte length.
        payload_bytes: usize,
        /// Payload bit length from the 5-byte frame header.
        payload_bits: u16,
        /// Short hex preview of the payload.
        payload_hex: String,
        /// Optional detected compression format hint (`M2.2` / `Gate L1`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detected_compression: Option<CompressionDetection>,
    },
    /// Unrecognized wire `NetMessageType` preserved losslessly.
    Unknown {
        /// Raw `byte[0]` wire type discriminant.
        wire_type: u8,
        /// Payload byte length.
        payload_bytes: usize,
        /// Short hex preview of the payload.
        payload_hex: String,
        /// Optional provisional `ExpandMTU` diagnostic interpretation (`Gate L1`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provisional_expand_mtu: Option<ProvisionalExpandMtuHint>,
    },
    /// Frame header decoded, but inner payload decoding failed without crashing.
    DecodeError {
        /// Human-readable decode failure description.
        error: String,
    },
}

/// Decoded diagnostic representation of a single Lidgren Gen3 frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalyzedFrame {
    /// Raw wire `NetMessageType` byte (`byte[0]`).
    pub wire_type: u8,
    /// Canonical display name of `NetMessageType`.
    pub message_type: String,
    /// 15-bit sequence number from the 5-byte frame header.
    pub sequence_number: u16,
    /// Whether `is_fragment` bit was set in the 5-byte frame header.
    pub is_fragment: bool,
    /// Exact `payload_bit_len` from the 5-byte frame header.
    pub payload_bit_len: u16,
    /// Payload byte length (`ceil(payload_bit_len / 8)`).
    pub payload_byte_len: usize,
    /// Decoded frame detail.
    pub detail: FrameDetail,
}

/// Result of analyzing one raw UDP datagram without ever mutating or dropping bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalyzedDatagram {
    /// Decoded Lidgren Gen3 frames, if datagram framing succeeded.
    pub frames: Vec<AnalyzedFrame>,
    /// Datagram-level framing error if the UDP payload is not a valid Lidgren datagram.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datagram_error: Option<String>,
}

/// Returns a stable, human-readable label for any Lidgren [`NetMessageType`].
#[must_use]
pub fn message_type_label(kind: NetMessageType) -> String {
    match kind {
        NetMessageType::Unconnected => "Unconnected".to_owned(),
        NetMessageType::UserUnreliable => "Unreliable".to_owned(),
        NetMessageType::UserSequenced(ch) => format!("Sequenced(ch{})", ch.get()),
        NetMessageType::UserReliableUnordered => "ReliableUnordered".to_owned(),
        NetMessageType::UserReliableSequenced(ch) => format!("ReliableSequenced(ch{})", ch.get()),
        NetMessageType::UserReliableOrdered(ch) => format!("ReliableOrdered(ch{})", ch.get()),
        NetMessageType::Ping => "Ping".to_owned(),
        NetMessageType::Pong => "Pong".to_owned(),
        NetMessageType::Connect => "Connect".to_owned(),
        NetMessageType::ConnectResponse => "ConnectResponse".to_owned(),
        NetMessageType::ConnectionEstablished => "ConnectionEstablished".to_owned(),
        NetMessageType::Acknowledge => "Acknowledge".to_owned(),
        NetMessageType::Disconnect => "Disconnect".to_owned(),
        NetMessageType::Discovery => "Discovery".to_owned(),
        NetMessageType::DiscoveryResponse => "DiscoveryResponse".to_owned(),
        NetMessageType::Unknown(raw) => format!("Unknown({raw})"),
    }
}

/// Analyzes a raw UDP datagram into Lidgren Gen3 frames without ever panicking on malformed data.
#[must_use]
pub fn analyze_datagram(raw: &[u8]) -> AnalyzedDatagram {
    let cfg = match DatagramConfig::new(MAX_MTU) {
        Ok(cfg) => cfg,
        Err(err) => {
            return AnalyzedDatagram {
                frames: Vec::new(),
                datagram_error: Some(err.to_string()),
            };
        }
    };

    let frames = match cfg.decode_datagram_slice(raw) {
        Ok(frames) => frames,
        Err(err) => {
            return AnalyzedDatagram {
                frames: Vec::new(),
                datagram_error: Some(err.to_string()),
            };
        }
    };

    let control_cfg = diagnostic_control_config(ExpandMtuMode::Disabled);
    let analyzed_frames = frames
        .iter()
        .map(|frame| analyze_frame(frame, &control_cfg))
        .collect();

    AnalyzedDatagram {
        frames: analyzed_frames,
        datagram_error: None,
    }
}

/// Builds compact, [`CaptureLimits`]-safe `.vcap` [`CaptureAnnotation`] entries from an
/// [`AnalyzedDatagram`] for a datagram of `datagram_len` bytes.
///
/// Enforces per-text byte caps, maximum annotation counts, and the total encoded record byte
/// budget so oversized multi-frame or long-string datagrams never fail `.vcap` serialization.
#[must_use]
pub fn annotations_for_record(
    analysis: &AnalyzedDatagram,
    datagram_len: usize,
    limits: CaptureLimits,
) -> Vec<CaptureAnnotation> {
    let max_text = limits.max_text_bytes().min(MAX_ANNOTATION_SUMMARY_BYTES);
    let max_kind = limits.max_text_bytes().min(MAX_ANNOTATION_KIND_BYTES);
    let max_annotations = limits.max_annotations_per_record();
    let max_budget = limits
        .max_record_bytes()
        .saturating_sub(RECORD_FIXED_OVERHEAD_BYTES.saturating_add(datagram_len));

    if max_annotations == 0 || max_budget == 0 {
        return Vec::new();
    }

    if let Some(error) = &analysis.datagram_error {
        let ann = CaptureAnnotation {
            kind: truncate_utf8("lidgren.decode_error", max_kind),
            summary: truncate_utf8(error, max_text),
            wire_type: None,
            sequence: None,
            payload_len: None,
        };
        return if annotation_wire_len(&ann) <= max_budget {
            vec![ann]
        } else {
            Vec::new()
        };
    }

    collect_bounded_frame_annotations(
        &analysis.frames,
        max_annotations,
        max_kind,
        max_text,
        max_budget,
    )
}

/// Builds compact `.vcap` [`CaptureAnnotation`] entries from an [`AnalyzedDatagram`] using default
/// `.vcap` safety limits.
#[must_use]
pub fn annotations_for_analysis(analysis: &AnalyzedDatagram) -> Vec<CaptureAnnotation> {
    let default_limits = CaptureLimits::default()
        .with_max_annotations_per_record(DEFAULT_MAX_ANNOTATIONS_PER_RECORD)
        .with_max_record_bytes(DEFAULT_MAX_RECORD_BYTES);
    annotations_for_record(analysis, 0, default_limits)
}

/// Formats `bytes` as lowercase hex, optionally truncated to `max_bytes` with a `...` suffix.
#[must_use]
pub fn hex_preview(bytes: &[u8], max_bytes: Option<usize>) -> String {
    let limit = max_bytes.unwrap_or(bytes.len()).min(bytes.len());
    let mut out = String::with_capacity(limit * 2 + 3);
    for byte in &bytes[..limit] {
        let _ = write!(out, "{byte:02x}");
    }
    if limit < bytes.len() {
        out.push_str("...");
    }
    out
}

/// Formats a compact one-line summary for a decoded [`AnalyzedFrame`].
#[must_use]
pub fn summarize_frame(frame: &AnalyzedFrame) -> String {
    match &frame.detail {
        FrameDetail::Discovery { payload_len, .. } => format!("Discovery ({payload_len}B)"),
        FrameDetail::DiscoveryResponse { payload_len, .. } => {
            format!("DiscoveryResponse ({payload_len}B)")
        }
        FrameDetail::Connect {
            app_id,
            unique_id,
            hail_len,
            ..
        } => format!("Connect app={app_id:?} uid={unique_id} hail={hail_len}B"),
        FrameDetail::ConnectResponse {
            app_id,
            unique_id,
            hail_len,
            ..
        } => format!("ConnectResponse app={app_id:?} uid={unique_id} hail={hail_len}B"),
        FrameDetail::ConnectionEstablished { timestamp } => {
            format!("ConnectionEstablished t={timestamp:.3}s")
        }
        FrameDetail::Ping { ping_number } => format!("Ping #{ping_number}"),
        FrameDetail::Pong {
            ping_number,
            remote_time,
        } => format!("Pong #{ping_number} remote_t={remote_time:.3}s"),
        FrameDetail::Disconnect { reason } => format!("Disconnect reason={reason:?}"),
        FrameDetail::Acknowledge { entries } => summarize_ack_entries(entries),
        FrameDetail::Fragment {
            group,
            total_bits,
            chunk_byte_size,
            chunk_number,
            chunk_data_len,
            detected_compression,
        } => {
            let suffix = format_compression_suffix(detected_compression.as_ref());
            format!(
                "{} seq={} frag group={group} chunk={chunk_number} data={chunk_data_len}B chunk_size={chunk_byte_size}B total_bits={total_bits}{suffix}",
                frame.message_type, frame.sequence_number
            )
        }
        FrameDetail::UserData {
            payload_bytes,
            payload_bits,
            detected_compression,
            ..
        } => {
            let suffix = format_compression_suffix(detected_compression.as_ref());
            format!(
                "{} seq={} {payload_bytes}B ({payload_bits}b){suffix}",
                frame.message_type, frame.sequence_number
            )
        }
        FrameDetail::Unknown {
            wire_type,
            payload_bytes,
            provisional_expand_mtu,
            ..
        } => summarize_unknown(*wire_type, *payload_bytes, provisional_expand_mtu.as_ref()),
        FrameDetail::DecodeError { error } => {
            format!("{} decode_error: {error}", frame.message_type)
        }
    }
}

fn diagnostic_control_config(expand_mode: ExpandMtuMode) -> ControlCodecConfig {
    let base = ControlCodecConfig::default()
        .with_max_hail_bytes(DIAGNOSTIC_MAX_CONTROL_PAYLOAD)
        .with_max_discovery_payload_bytes(DIAGNOSTIC_MAX_CONTROL_PAYLOAD)
        .with_max_discovery_response_bytes(DIAGNOSTIC_MAX_CONTROL_PAYLOAD);
    base.with_expand_mtu_mode(expand_mode).unwrap_or(base)
}

fn analyze_frame(frame: &Frame, control_cfg: &ControlCodecConfig) -> AnalyzedFrame {
    let kind = frame.header.message_type;
    let detail = match kind {
        NetMessageType::Acknowledge => analyze_ack_frame(frame),
        NetMessageType::Unknown(raw_id) => analyze_unknown_frame(raw_id, frame),
        _ if frame.header.is_fragment => analyze_fragment_frame(frame),
        _ if kind.is_library_message() => analyze_control_frame(frame, control_cfg),
        _ => FrameDetail::UserData {
            payload_bytes: frame.payload.len(),
            payload_bits: frame.header.payload_bit_len,
            payload_hex: hex_preview(&frame.payload, Some(DEFAULT_HEX_PREVIEW_BYTES)),
            detected_compression: detect_user_payload_compression(&frame.payload),
        },
    };

    AnalyzedFrame {
        wire_type: kind.to_wire(),
        message_type: message_type_label(kind),
        sequence_number: frame.header.sequence_number,
        is_fragment: frame.header.is_fragment,
        payload_bit_len: frame.header.payload_bit_len,
        payload_byte_len: frame.payload.len(),
        detail,
    }
}

fn analyze_ack_frame(frame: &Frame) -> FrameDetail {
    match decode_ack_frame(frame) {
        Ok(entries) => FrameDetail::Acknowledge {
            entries: entries
                .into_iter()
                .map(|entry| AckSummary {
                    channel_wire: entry.channel.to_wire(),
                    channel_name: message_type_label(entry.channel),
                    sequence: entry.sequence.get(),
                })
                .collect(),
        },
        Err(err) => FrameDetail::DecodeError {
            error: err.to_string(),
        },
    }
}

fn analyze_fragment_frame(frame: &Frame) -> FrameDetail {
    let mut cursor = frame.payload.as_ref();
    match FragmentHeader::decode(&mut cursor) {
        Ok(hdr) => {
            let detected_compression = if hdr.chunk_number == 0 {
                detect_fragment_prefix_compression(cursor)
            } else {
                None
            };
            FrameDetail::Fragment {
                group: hdr.group,
                total_bits: hdr.total_bits,
                chunk_byte_size: hdr.chunk_byte_size,
                chunk_number: hdr.chunk_number,
                chunk_data_len: cursor.len(),
                detected_compression,
            }
        }
        Err(err) => FrameDetail::DecodeError {
            error: err.to_string(),
        },
    }
}

fn diagnostic_compression_limits() -> CompressionLimits {
    CompressionLimits::default().with_max_decompressed_bytes(DEFAULT_PROBE_MAX_DECOMPRESSED_BYTES)
}

fn detect_user_payload_compression(payload: &[u8]) -> Option<CompressionDetection> {
    let limits = diagnostic_compression_limits();
    let direct = detect_compression(payload, limits);
    if direct.is_compressed() {
        return Some(direct);
    }

    let envelope_codec = ProvisionalV16EnvelopeCodec::new();
    let mut cursor = payload;
    let mut cursor_offset = 0usize;
    while !cursor.is_empty() {
        let before_len = cursor.len();
        let Ok(msg) = envelope_codec.decode(&mut cursor) else {
            break;
        };
        let consumed = before_len.saturating_sub(cursor.len());
        if !msg.payload.is_empty() {
            let inner = detect_compression(&msg.payload, limits);
            if inner.is_compressed() {
                return Some(CompressionDetection {
                    header_offset: cursor_offset
                        .saturating_add(OUTGOING_MESSAGE_HEADER_LEN)
                        .saturating_add(inner.header_offset),
                    ..inner
                });
            }
        }
        cursor_offset = cursor_offset.saturating_add(consumed);
    }

    None
}

fn detect_fragment_prefix_compression(chunk_data: &[u8]) -> Option<CompressionDetection> {
    if let Some(direct) = detect_compression_prefix(chunk_data, &[]) {
        return Some(direct);
    }

    if let Some((header, inner_slice)) = chunk_data.split_at_checked(OUTGOING_MESSAGE_HEADER_LEN) {
        let mut len_bytes = [0u8; 4];
        len_bytes.copy_from_slice(&header[9..13]);
        if i32::from_le_bytes(len_bytes) > 0
            && let Some(inner) = detect_compression_prefix(inner_slice, &[])
        {
            return Some(CompressionDetection {
                header_offset: OUTGOING_MESSAGE_HEADER_LEN.saturating_add(inner.header_offset),
                ..inner
            });
        }
    }

    None
}

fn format_compression_suffix(det: Option<&CompressionDetection>) -> String {
    let Some(det) = det else {
        return String::new();
    };
    let capped = if det.exceeded_probe_limit {
        " probe_capped"
    } else {
        ""
    };
    if det.header_offset == 0 {
        format!(" [compression={}{capped}]", det.format)
    } else {
        format!(
            " [compression={} offset={}{capped}]",
            det.format, det.header_offset
        )
    }
}

fn analyze_control_frame(frame: &Frame, control_cfg: &ControlCodecConfig) -> FrameDetail {
    match decode_control_frame(frame, control_cfg) {
        Ok(Some(msg)) => control_message_to_detail(msg),
        Ok(None) => FrameDetail::DecodeError {
            error: "unhandled control frame variant".to_owned(),
        },
        Err(err) => FrameDetail::DecodeError {
            error: err.to_string(),
        },
    }
}

fn control_message_to_detail(msg: ControlMessage) -> FrameDetail {
    match msg {
        ControlMessage::Discovery(m) => FrameDetail::Discovery {
            payload_len: m.payload.len(),
            payload_hex: hex_preview(&m.payload, Some(DEFAULT_HEX_PREVIEW_BYTES)),
        },
        ControlMessage::DiscoveryResponse(m) => FrameDetail::DiscoveryResponse {
            payload_len: m.payload.len(),
            payload_hex: hex_preview(&m.payload, Some(DEFAULT_HEX_PREVIEW_BYTES)),
        },
        ControlMessage::Connect(m) => FrameDetail::Connect {
            app_id: m.app_id,
            unique_id: m.unique_id,
            timestamp: m.timestamp,
            hail_len: m.hail.len(),
        },
        ControlMessage::ConnectResponse(m) => FrameDetail::ConnectResponse {
            app_id: m.app_id,
            unique_id: m.unique_id,
            timestamp: m.timestamp,
            hail_len: m.hail.len(),
        },
        ControlMessage::ConnectionEstablished(m) => FrameDetail::ConnectionEstablished {
            timestamp: m.timestamp,
        },
        ControlMessage::Ping(m) => FrameDetail::Ping {
            ping_number: m.ping_number,
        },
        ControlMessage::Pong(m) => FrameDetail::Pong {
            ping_number: m.ping_number,
            remote_time: m.remote_time,
        },
        ControlMessage::Disconnect(m) => FrameDetail::Disconnect { reason: m.reason },
        ControlMessage::ExpandMtuRequest(_) | ControlMessage::ExpandMtuSuccess(_) => {
            FrameDetail::DecodeError {
                error: "unexpected ExpandMTU in non-unknown branch".to_owned(),
            }
        }
    }
}

fn analyze_unknown_frame(raw_id: u8, frame: &Frame) -> FrameDetail {
    let provisional_expand_mtu = probe_provisional_expand_mtu(raw_id, frame);
    FrameDetail::Unknown {
        wire_type: raw_id,
        payload_bytes: frame.payload.len(),
        payload_hex: hex_preview(&frame.payload, Some(DEFAULT_HEX_PREVIEW_BYTES)),
        provisional_expand_mtu,
    }
}

fn probe_provisional_expand_mtu(raw_id: u8, frame: &Frame) -> Option<ProvisionalExpandMtuHint> {
    let (mode, profile) = match raw_id {
        140 | 141 => (ExpandMtuMode::Legacy140_141, "legacy_140_141"),
        142 | 143 => (ExpandMtuMode::Modern142_143, "modern_142_143"),
        _ => return None,
    };

    let cfg = diagnostic_control_config(mode);
    match decode_control_frame(frame, &cfg) {
        Ok(Some(ControlMessage::ExpandMtuRequest(m))) => Some(ProvisionalExpandMtuHint::Request {
            profile: profile.to_owned(),
            target_mtu: m.target_mtu,
        }),
        Ok(Some(ControlMessage::ExpandMtuSuccess(m))) => Some(ProvisionalExpandMtuHint::Success {
            profile: profile.to_owned(),
            confirmed_mtu: m.confirmed_mtu,
        }),
        _ => None,
    }
}

fn annotation_for_frame(
    frame: &AnalyzedFrame,
    max_kind: usize,
    max_summary: usize,
) -> CaptureAnnotation {
    let kind = match &frame.detail {
        FrameDetail::Acknowledge { .. } => "lidgren.ack",
        FrameDetail::Fragment { .. } => "lidgren.fragment",
        FrameDetail::UserData { .. } => "lidgren.user",
        FrameDetail::Unknown { .. } => "lidgren.unknown",
        FrameDetail::DecodeError { .. } => "lidgren.decode_error",
        _ => "lidgren.control",
    };

    CaptureAnnotation {
        kind: truncate_utf8(kind, max_kind),
        summary: truncate_utf8(&summarize_frame(frame), max_summary),
        wire_type: Some(frame.wire_type),
        sequence: Some(frame.sequence_number),
        payload_len: u32::try_from(frame.payload_byte_len).ok(),
    }
}

fn collect_bounded_frame_annotations(
    frames: &[AnalyzedFrame],
    max_annotations: usize,
    max_kind: usize,
    max_summary: usize,
    max_budget: usize,
) -> Vec<CaptureAnnotation> {
    let mut out = Vec::with_capacity(frames.len().min(max_annotations));
    let mut used_bytes = 0usize;
    let total = frames.len();

    for (idx, frame) in frames.iter().enumerate() {
        let ann = annotation_for_frame(frame, max_kind, max_summary);
        let remaining_after = total - idx - 1;
        let need_marker_if_stop = remaining_after > 0;
        let marker_reserve = if need_marker_if_stop {
            truncation_marker_len(total - idx, max_kind, max_summary)
        } else {
            0
        };

        let at_count_limit = out.len() + usize::from(need_marker_if_stop) >= max_annotations;
        let ann_len = annotation_wire_len(&ann);
        let exceeds_budget = used_bytes
            .saturating_add(ann_len)
            .saturating_add(marker_reserve)
            > max_budget;

        if at_count_limit || exceeds_budget {
            let omitted = total - idx;
            let marker = make_truncation_marker(omitted, max_kind, max_summary);
            if out.len() < max_annotations
                && used_bytes.saturating_add(annotation_wire_len(&marker)) <= max_budget
            {
                out.push(marker);
            }
            break;
        }

        used_bytes = used_bytes.saturating_add(ann_len);
        out.push(ann);
    }

    out
}

fn make_truncation_marker(
    omitted: usize,
    max_kind: usize,
    max_summary: usize,
) -> CaptureAnnotation {
    CaptureAnnotation {
        kind: truncate_utf8("lidgren.truncated_annotations", max_kind),
        summary: truncate_utf8(
            &format!("omitted {omitted} additional frame annotations to stay within .vcap limits"),
            max_summary,
        ),
        wire_type: None,
        sequence: None,
        payload_len: None,
    }
}

fn truncation_marker_len(omitted: usize, max_kind: usize, max_summary: usize) -> usize {
    annotation_wire_len(&make_truncation_marker(omitted, max_kind, max_summary))
}

fn annotation_wire_len(ann: &CaptureAnnotation) -> usize {
    ANNOTATION_FIXED_OVERHEAD_BYTES
        .saturating_add(ann.kind.len())
        .saturating_add(ann.summary.len())
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    if max_bytes <= 3 {
        let mut end = max_bytes;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        return text[..end].to_owned();
    }
    let mut end = max_bytes - 3;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 3);
    out.push_str(&text[..end]);
    out.push_str("...");
    out
}

fn summarize_ack_entries(entries: &[AckSummary]) -> String {
    let mut out = format!("Acknowledge ({}): [", entries.len());
    for (idx, entry) in entries.iter().take(6).enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{}:{}", entry.channel_name, entry.sequence);
    }
    if entries.len() > 6 {
        let _ = write!(out, ", +{} more", entries.len() - 6);
    }
    out.push(']');
    out
}

fn summarize_unknown(
    wire_type: u8,
    payload_bytes: usize,
    hint: Option<&ProvisionalExpandMtuHint>,
) -> String {
    match hint {
        Some(ProvisionalExpandMtuHint::Request {
            profile,
            target_mtu,
        }) => format!(
            "Unknown({wire_type}) {payload_bytes}B [provisional ExpandMTURequest {profile} target_mtu={target_mtu}]"
        ),
        Some(ProvisionalExpandMtuHint::Success {
            profile,
            confirmed_mtu,
        }) => format!(
            "Unknown({wire_type}) {payload_bytes}B [provisional ExpandMTUSuccess {profile} confirmed_mtu={confirmed_mtu}]"
        ),
        None => format!("Unknown({wire_type}) {payload_bytes}B"),
    }
}
