//! Low-level Lidgren Gen3 wire primitives: LEB128 `varuint32` and length-prefixed UTF-8 strings.

use bytes::{BufMut, BytesMut};

use crate::error::{DecodeError, EncodeError};

/// Maximum encoded byte length of an unsigned 32-bit LEB128 integer (`varuint32`).
pub const MAX_VARUINT32_LEN: usize = 5;

/// Default maximum UTF-8 byte length for a Lidgren string to guard against OOM.
pub const DEFAULT_MAX_STRING_LEN: usize = 4096;

/// Returns the canonical encoded byte length (`1..=5`) of `value` as LEB128 `varuint32`.
#[must_use]
pub const fn encoded_varuint32_len(value: u32) -> usize {
    if value < (1 << 7) {
        1
    } else if value < (1 << 14) {
        2
    } else if value < (1 << 21) {
        3
    } else if value < (1 << 28) {
        4
    } else {
        5
    }
}

/// Encodes a `u32` using Lidgren Gen3 7-bit LEB128 (`varuint32`) into `dst`.
pub fn encode_varuint32(mut value: u32, dst: &mut BytesMut) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        dst.put_u8(byte);
        if value == 0 {
            break;
        }
    }
}

/// Decodes a 7-bit LEB128 `varuint32` from `src`.
///
/// Advances `src` only on success; leaves `src` unmodified on error.
///
/// # Errors
///
/// Returns [`DecodeError::UnexpectedEof`] if the buffer ends before the terminating byte,
/// or [`DecodeError::VarUintOverflow`] if the encoded value exceeds 32 bits.
pub fn decode_varuint32(src: &mut &[u8]) -> Result<u32, DecodeError> {
    let mut cursor = *src;
    let mut result: u32 = 0;

    for shift in [0u32, 7, 14, 21] {
        let Some((&byte, rest)) = cursor.split_first() else {
            return Err(DecodeError::UnexpectedEof {
                needed: src.len().saturating_add(1),
                available: src.len(),
            });
        };
        cursor = rest;
        result |= u32::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            *src = cursor;
            return Ok(result);
        }
    }

    let Some((&last_byte, rest)) = cursor.split_first() else {
        return Err(DecodeError::UnexpectedEof {
            needed: MAX_VARUINT32_LEN,
            available: src.len(),
        });
    };
    if last_byte > 0x0F {
        return Err(DecodeError::VarUintOverflow);
    }
    result |= u32::from(last_byte) << 28;
    *src = rest;
    Ok(result)
}

/// Encodes a Lidgren string (`varuint32` byte length + UTF-8 bytes) enforcing `max_bytes`.
///
/// # Errors
///
/// Returns [`EncodeError::StringTooLong`] if `value.len()` exceeds `max_bytes` or `u32::MAX`.
pub fn encode_string(value: &str, max_bytes: usize, dst: &mut BytesMut) -> Result<(), EncodeError> {
    let effective_max = max_bytes.min(u32::MAX as usize);
    let byte_len = value.len();
    if byte_len > effective_max {
        return Err(EncodeError::StringTooLong {
            len: byte_len,
            max: effective_max,
        });
    }

    let len_u32 = u32::try_from(byte_len).map_err(|_| EncodeError::StringTooLong {
        len: byte_len,
        max: effective_max,
    })?;
    dst.reserve(encoded_varuint32_len(len_u32) + byte_len);
    encode_varuint32(len_u32, dst);
    dst.put_slice(value.as_bytes());
    Ok(())
}

/// Decodes a borrowed UTF-8 Lidgren string (`varuint32` length + UTF-8 bytes) without allocation.
///
/// Enforces `max_bytes` before reading payload bytes and leaves `src` unchanged on error.
///
/// # Errors
///
/// Returns [`DecodeError::UnexpectedEof`] or [`DecodeError::VarUintOverflow`] if the length
/// prefix is invalid, [`DecodeError::StringTooLong`] if the declared length exceeds `max_bytes`,
/// [`DecodeError::UnexpectedEof`] if fewer payload bytes remain than declared, or
/// [`DecodeError::InvalidUtf8`] if the payload bytes are not valid UTF-8.
pub fn decode_str<'a>(src: &mut &'a [u8], max_bytes: usize) -> Result<&'a str, DecodeError> {
    let mut cursor = *src;
    let len_u32 = decode_varuint32(&mut cursor)?;
    let len = usize::try_from(len_u32).map_err(|_| DecodeError::StringTooLong {
        len: usize::MAX,
        max: max_bytes,
    })?;
    if len > max_bytes {
        return Err(DecodeError::StringTooLong {
            len,
            max: max_bytes,
        });
    }

    let Some((raw_bytes, rest)) = cursor.split_at_checked(len) else {
        return Err(DecodeError::UnexpectedEof {
            needed: len,
            available: cursor.len(),
        });
    };
    let decoded = std::str::from_utf8(raw_bytes)?;
    *src = rest;
    Ok(decoded)
}

/// Decodes an owned UTF-8 Lidgren string (`varuint32` length + UTF-8 bytes) enforcing `max_bytes`.
///
/// Leaves `src` unchanged on error.
///
/// # Errors
///
/// Propagates any [`DecodeError`] returned by [`decode_str`].
pub fn decode_string(src: &mut &[u8], max_bytes: usize) -> Result<String, DecodeError> {
    decode_str(src, max_bytes).map(str::to_owned)
}
