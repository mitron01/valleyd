//! Binary wire encoding and decoding helpers for `.vcap` (`VCAP v1`) metadata and records.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::Bytes;

use super::{
    CaptureAnnotation, CaptureError, CaptureLimits, CaptureRecord, Direction, SessionMetadata,
};

const META_FLAG_STARTED_AT: u8 = 1 << 0;
const META_FLAG_LISTEN_ADDR: u8 = 1 << 1;
const META_FLAG_UPSTREAM_ADDR: u8 = 1 << 2;
const META_FLAG_GAME_VERSION: u8 = 1 << 3;
const META_FLAG_NOTES: u8 = 1 << 4;
const META_FLAGS_MASK: u8 = META_FLAG_STARTED_AT
    | META_FLAG_LISTEN_ADDR
    | META_FLAG_UPSTREAM_ADDR
    | META_FLAG_GAME_VERSION
    | META_FLAG_NOTES;

const ANN_FLAG_WIRE_TYPE: u8 = 1 << 0;
const ANN_FLAG_SEQUENCE: u8 = 1 << 1;
const ANN_FLAG_PAYLOAD_LEN: u8 = 1 << 2;
const ANN_FLAGS_MASK: u8 = ANN_FLAG_WIRE_TYPE | ANN_FLAG_SEQUENCE | ANN_FLAG_PAYLOAD_LEN;

const ADDR_TAG_IPV4: u8 = 4;
const ADDR_TAG_IPV6: u8 = 6;

pub(super) fn encode_metadata(
    meta: &SessionMetadata,
    limits: &CaptureLimits,
) -> Result<Vec<u8>, CaptureError> {
    let mut flags = 0u8;
    if meta.started_at_unix_micros.is_some() {
        flags |= META_FLAG_STARTED_AT;
    }
    if meta.listen_addr.is_some() {
        flags |= META_FLAG_LISTEN_ADDR;
    }
    if meta.upstream_addr.is_some() {
        flags |= META_FLAG_UPSTREAM_ADDR;
    }
    if meta.game_version.is_some() {
        flags |= META_FLAG_GAME_VERSION;
    }
    if meta.notes.is_some() {
        flags |= META_FLAG_NOTES;
    }

    let mut out = Vec::with_capacity(64);
    out.push(flags);
    if let Some(ts) = meta.started_at_unix_micros {
        out.extend_from_slice(&ts.to_le_bytes());
    }
    if let Some(addr) = meta.listen_addr {
        encode_socket_addr(addr, &mut out);
    }
    if let Some(addr) = meta.upstream_addr {
        encode_socket_addr(addr, &mut out);
    }
    if let Some(ver) = meta.game_version.as_deref() {
        encode_string_u16(ver, "game_version", limits.max_text_bytes(), &mut out)?;
    }
    if let Some(notes) = meta.notes.as_deref() {
        encode_string_u16(notes, "notes", limits.max_text_bytes(), &mut out)?;
    }

    if out.len() > limits.max_metadata_bytes() {
        return Err(CaptureError::MetadataTooLarge {
            len: out.len(),
            max: limits.max_metadata_bytes(),
        });
    }
    Ok(out)
}

pub(super) fn decode_metadata(
    src: &[u8],
    limits: &CaptureLimits,
) -> Result<SessionMetadata, CaptureError> {
    let mut cursor = src;
    let flags = read_u8(&mut cursor, "metadata presence flags")?;
    if flags & !META_FLAGS_MASK != 0 {
        return Err(CaptureError::InvalidFlags {
            field: "metadata",
            flags,
        });
    }

    let started_at_unix_micros = if flags & META_FLAG_STARTED_AT != 0 {
        Some(read_u64_le(&mut cursor, "started_at_unix_micros")?)
    } else {
        None
    };
    let listen_addr = if flags & META_FLAG_LISTEN_ADDR != 0 {
        Some(decode_socket_addr(&mut cursor)?)
    } else {
        None
    };
    let upstream_addr = if flags & META_FLAG_UPSTREAM_ADDR != 0 {
        Some(decode_socket_addr(&mut cursor)?)
    } else {
        None
    };
    let game_version = if flags & META_FLAG_GAME_VERSION != 0 {
        Some(decode_string_u16(
            &mut cursor,
            "game_version",
            limits.max_text_bytes(),
        )?)
    } else {
        None
    };
    let notes = if flags & META_FLAG_NOTES != 0 {
        Some(decode_string_u16(
            &mut cursor,
            "notes",
            limits.max_text_bytes(),
        )?)
    } else {
        None
    };

    if !cursor.is_empty() {
        return Err(CaptureError::TrailingBytes {
            section: "header",
            trailing: cursor.len(),
        });
    }

    Ok(SessionMetadata {
        started_at_unix_micros,
        listen_addr,
        upstream_addr,
        game_version,
        notes,
    })
}

pub(super) fn encode_record_body(
    record: &CaptureRecord,
    limits: &CaptureLimits,
) -> Result<Vec<u8>, CaptureError> {
    if record.datagram.len() > limits.max_datagram_bytes() {
        return Err(CaptureError::DatagramTooLarge {
            len: record.datagram.len(),
            max: limits.max_datagram_bytes(),
        });
    }
    if record.annotations.len() > limits.max_annotations_per_record() {
        return Err(CaptureError::TooManyAnnotations {
            count: record.annotations.len(),
            max: limits.max_annotations_per_record(),
        });
    }
    let datagram_len =
        u32::try_from(record.datagram.len()).map_err(|_| CaptureError::DatagramTooLarge {
            len: record.datagram.len(),
            max: limits.max_datagram_bytes(),
        })?;
    let ann_count =
        u16::try_from(record.annotations.len()).map_err(|_| CaptureError::TooManyAnnotations {
            count: record.annotations.len(),
            max: limits.max_annotations_per_record(),
        })?;

    let initial_cap = 64usize
        .saturating_add(record.datagram.len())
        .min(limits.max_record_bytes());
    let mut out = Vec::with_capacity(initial_cap);
    out.extend_from_slice(&record.timestamp_micros.to_le_bytes());
    out.push(record.direction.to_wire());
    encode_socket_addr(record.source, &mut out);
    encode_socket_addr(record.destination, &mut out);
    out.extend_from_slice(&datagram_len.to_le_bytes());
    out.extend_from_slice(&record.datagram);
    out.extend_from_slice(&ann_count.to_le_bytes());

    for ann in &record.annotations {
        encode_annotation(ann, limits.max_text_bytes(), &mut out)?;
        if out.len() > limits.max_record_bytes() {
            return Err(CaptureError::RecordTooLarge {
                len: out.len(),
                max: limits.max_record_bytes(),
            });
        }
    }

    if out.len() > limits.max_record_bytes() {
        return Err(CaptureError::RecordTooLarge {
            len: out.len(),
            max: limits.max_record_bytes(),
        });
    }
    Ok(out)
}

pub(super) fn decode_record_body(
    src: &[u8],
    limits: &CaptureLimits,
) -> Result<CaptureRecord, CaptureError> {
    let mut cursor = src;
    let timestamp_micros = read_u64_le(&mut cursor, "timestamp_micros")?;
    let direction = Direction::from_wire(read_u8(&mut cursor, "direction")?)?;
    let source = decode_socket_addr(&mut cursor)?;
    let destination = decode_socket_addr(&mut cursor)?;

    let raw_dgram_len = read_u32_le(&mut cursor, "datagram_len")?;
    let dgram_len = usize::try_from(raw_dgram_len).map_err(|_| CaptureError::DatagramTooLarge {
        len: usize::MAX,
        max: limits.max_datagram_bytes(),
    })?;
    if dgram_len > limits.max_datagram_bytes() {
        return Err(CaptureError::DatagramTooLarge {
            len: dgram_len,
            max: limits.max_datagram_bytes(),
        });
    }
    let dgram_slice = read_slice(&mut cursor, dgram_len, "datagram bytes")?;
    let datagram = Bytes::copy_from_slice(dgram_slice);

    let ann_count = usize::from(read_u16_le(&mut cursor, "annotation_count")?);
    if ann_count > limits.max_annotations_per_record() {
        return Err(CaptureError::TooManyAnnotations {
            count: ann_count,
            max: limits.max_annotations_per_record(),
        });
    }

    // Minimum encoded annotation size is 5 bytes (u16 kind_len + u16 summary_len + u8 flags).
    let mut annotations = Vec::with_capacity(ann_count.min(cursor.len() / 5));
    for _ in 0..ann_count {
        annotations.push(decode_annotation(&mut cursor, limits.max_text_bytes())?);
    }

    if !cursor.is_empty() {
        return Err(CaptureError::TrailingBytes {
            section: "record",
            trailing: cursor.len(),
        });
    }

    Ok(CaptureRecord {
        timestamp_micros,
        direction,
        source,
        destination,
        datagram,
        annotations,
    })
}

fn encode_annotation(
    ann: &CaptureAnnotation,
    max_text_bytes: usize,
    out: &mut Vec<u8>,
) -> Result<(), CaptureError> {
    encode_string_u16(&ann.kind, "annotation.kind", max_text_bytes, out)?;
    encode_string_u16(&ann.summary, "annotation.summary", max_text_bytes, out)?;

    let mut flags = 0u8;
    if ann.wire_type.is_some() {
        flags |= ANN_FLAG_WIRE_TYPE;
    }
    if ann.sequence.is_some() {
        flags |= ANN_FLAG_SEQUENCE;
    }
    if ann.payload_len.is_some() {
        flags |= ANN_FLAG_PAYLOAD_LEN;
    }
    out.push(flags);

    if let Some(wt) = ann.wire_type {
        out.push(wt);
    }
    if let Some(seq) = ann.sequence {
        out.extend_from_slice(&seq.to_le_bytes());
    }
    if let Some(len) = ann.payload_len {
        out.extend_from_slice(&len.to_le_bytes());
    }
    Ok(())
}

fn decode_annotation(
    cursor: &mut &[u8],
    max_text_bytes: usize,
) -> Result<CaptureAnnotation, CaptureError> {
    let kind = decode_string_u16(cursor, "annotation.kind", max_text_bytes)?;
    let summary = decode_string_u16(cursor, "annotation.summary", max_text_bytes)?;
    let flags = read_u8(cursor, "annotation flags")?;
    if flags & !ANN_FLAGS_MASK != 0 {
        return Err(CaptureError::InvalidFlags {
            field: "annotation",
            flags,
        });
    }

    let wire_type = if flags & ANN_FLAG_WIRE_TYPE != 0 {
        Some(read_u8(cursor, "annotation.wire_type")?)
    } else {
        None
    };
    let sequence = if flags & ANN_FLAG_SEQUENCE != 0 {
        Some(read_u16_le(cursor, "annotation.sequence")?)
    } else {
        None
    };
    let payload_len = if flags & ANN_FLAG_PAYLOAD_LEN != 0 {
        Some(read_u32_le(cursor, "annotation.payload_len")?)
    } else {
        None
    };

    Ok(CaptureAnnotation {
        kind,
        summary,
        wire_type,
        sequence,
        payload_len,
    })
}

fn encode_socket_addr(addr: SocketAddr, out: &mut Vec<u8>) {
    match addr {
        SocketAddr::V4(v4) => {
            out.push(ADDR_TAG_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_le_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(ADDR_TAG_IPV6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_le_bytes());
        }
    }
}

fn decode_socket_addr(cursor: &mut &[u8]) -> Result<SocketAddr, CaptureError> {
    let family = read_u8(cursor, "address family")?;
    match family {
        ADDR_TAG_IPV4 => {
            let octets = read_array::<4>(cursor, "IPv4 address")?;
            let port = read_u16_le(cursor, "IPv4 port")?;
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        ADDR_TAG_IPV6 => {
            let octets = read_array::<16>(cursor, "IPv6 address")?;
            let port = read_u16_le(cursor, "IPv6 port")?;
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        other => Err(CaptureError::InvalidAddressFamily { raw: other }),
    }
}

fn encode_string_u16(
    value: &str,
    field: &'static str,
    max_text_bytes: usize,
    out: &mut Vec<u8>,
) -> Result<(), CaptureError> {
    let max = max_text_bytes.min(usize::from(u16::MAX));
    if value.len() > max {
        return Err(CaptureError::TextTooLarge {
            field,
            len: value.len(),
            max,
        });
    }
    let len = u16::try_from(value.len()).map_err(|_| CaptureError::TextTooLarge {
        field,
        len: value.len(),
        max,
    })?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

fn decode_string_u16(
    cursor: &mut &[u8],
    field: &'static str,
    max_text_bytes: usize,
) -> Result<String, CaptureError> {
    let len = usize::from(read_u16_le(cursor, field)?);
    if len > max_text_bytes {
        return Err(CaptureError::TextTooLarge {
            field,
            len,
            max: max_text_bytes,
        });
    }
    let bytes = read_slice(cursor, len, field)?;
    let text = std::str::from_utf8(bytes).map_err(|_| CaptureError::InvalidUtf8 { field })?;
    Ok(text.to_owned())
}

fn read_slice<'a>(
    cursor: &mut &'a [u8],
    len: usize,
    detail: &'static str,
) -> Result<&'a [u8], CaptureError> {
    let Some((head, tail)) = cursor.split_at_checked(len) else {
        return Err(CaptureError::MalformedRecord { detail });
    };
    *cursor = tail;
    Ok(head)
}

fn read_array<const N: usize>(
    cursor: &mut &[u8],
    detail: &'static str,
) -> Result<[u8; N], CaptureError> {
    let slice = read_slice(cursor, N, detail)?;
    let mut buf = [0u8; N];
    buf.copy_from_slice(slice);
    Ok(buf)
}

fn read_u8(cursor: &mut &[u8], detail: &'static str) -> Result<u8, CaptureError> {
    let [b] = read_array::<1>(cursor, detail)?;
    Ok(b)
}

fn read_u16_le(cursor: &mut &[u8], detail: &'static str) -> Result<u16, CaptureError> {
    Ok(u16::from_le_bytes(read_array::<2>(cursor, detail)?))
}

fn read_u32_le(cursor: &mut &[u8], detail: &'static str) -> Result<u32, CaptureError> {
    Ok(u32::from_le_bytes(read_array::<4>(cursor, detail)?))
}

fn read_u64_le(cursor: &mut &[u8], detail: &'static str) -> Result<u64, CaptureError> {
    Ok(u64::from_le_bytes(read_array::<8>(cursor, detail)?))
}
