//! Zero-copy `.NET` little-endian `BinaryReader` over `&[u8]` with hard anti-OOM limits.

use super::{
    BinaryError, BinaryLimits, BitArray, BitArrayLengthEncoding, LengthKind,
    MAX_7BIT_ENCODED_INT_LEN,
};

/// Bounds-checked `.NET` little-endian binary reader over an in-memory byte slice.
///
/// Every `read_*` method is atomic: if an error is returned, the reader's [`position`](Self::position)
/// remains unchanged.
#[derive(Debug, Clone)]
pub struct BinaryReader<'a> {
    input: &'a [u8],
    offset: usize,
    limits: BinaryLimits,
}

impl<'a> BinaryReader<'a> {
    /// Creates a new reader with [`BinaryLimits::default()`].
    #[must_use]
    pub fn new(input: &'a [u8]) -> Self {
        Self::with_limits(input, BinaryLimits::default())
    }

    /// Creates a new reader enforcing custom [`BinaryLimits`].
    #[must_use]
    pub const fn with_limits(input: &'a [u8], limits: BinaryLimits) -> Self {
        Self {
            input,
            offset: 0,
            limits,
        }
    }

    /// Returns the active [`BinaryLimits`].
    #[must_use]
    pub const fn limits(&self) -> BinaryLimits {
        self.limits
    }

    /// Returns the current byte offset from the start of the input slice.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.offset
    }

    /// Returns the number of unread bytes remaining.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.offset)
    }

    /// Returns `true` if no unread bytes remain.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Returns the remaining unread slice without advancing the reader.
    #[must_use]
    pub fn as_slice(&self) -> &'a [u8] {
        self.input.get(self.offset..).unwrap_or(&[])
    }

    /// Ensures that no trailing unread bytes remain.
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::TrailingBytes`] if one or more unread bytes remain.
    pub const fn ensure_empty(&self) -> Result<(), BinaryError> {
        let rem = self.remaining();
        if rem == 0 {
            Ok(())
        } else {
            Err(BinaryError::TrailingBytes(rem))
        }
    }

    /// Reads a `.NET` `Boolean` (`0` is `false`, any non-zero byte is `true`).
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::UnexpectedEof`] if fewer than 1 byte remains.
    pub fn read_bool(&mut self) -> Result<bool, BinaryError> {
        Ok(self.read_u8()? != 0)
    }

    /// Reads an unsigned 8-bit integer (`Byte`).
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::UnexpectedEof`] if fewer than 1 byte remains.
    pub fn read_u8(&mut self) -> Result<u8, BinaryError> {
        let [byte] = self.read_exact_array::<1>()?;
        Ok(byte)
    }

    /// Reads a signed 8-bit integer (`SByte`).
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::UnexpectedEof`] if fewer than 1 byte remains.
    pub fn read_i8(&mut self) -> Result<i8, BinaryError> {
        let [byte] = self.read_exact_array::<1>()?;
        Ok(i8::from_le_bytes([byte]))
    }

    /// Reads a little-endian unsigned 16-bit integer (`UInt16`).
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::UnexpectedEof`] if fewer than 2 bytes remain.
    pub fn read_u16(&mut self) -> Result<u16, BinaryError> {
        Ok(u16::from_le_bytes(self.read_exact_array::<2>()?))
    }

    /// Reads a little-endian signed 16-bit integer (`Int16`).
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::UnexpectedEof`] if fewer than 2 bytes remain.
    pub fn read_i16(&mut self) -> Result<i16, BinaryError> {
        Ok(i16::from_le_bytes(self.read_exact_array::<2>()?))
    }

    /// Reads a little-endian unsigned 32-bit integer (`UInt32`).
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::UnexpectedEof`] if fewer than 4 bytes remain.
    pub fn read_u32(&mut self) -> Result<u32, BinaryError> {
        Ok(u32::from_le_bytes(self.read_exact_array::<4>()?))
    }

    /// Reads a little-endian signed 32-bit integer (`Int32`).
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::UnexpectedEof`] if fewer than 4 bytes remain.
    pub fn read_i32(&mut self) -> Result<i32, BinaryError> {
        Ok(i32::from_le_bytes(self.read_exact_array::<4>()?))
    }

    /// Reads a little-endian unsigned 64-bit integer (`UInt64`).
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::UnexpectedEof`] if fewer than 8 bytes remain.
    pub fn read_u64(&mut self) -> Result<u64, BinaryError> {
        Ok(u64::from_le_bytes(self.read_exact_array::<8>()?))
    }

    /// Reads a little-endian signed 64-bit integer (`Int64`).
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::UnexpectedEof`] if fewer than 8 bytes remain.
    pub fn read_i64(&mut self) -> Result<i64, BinaryError> {
        Ok(i64::from_le_bytes(self.read_exact_array::<8>()?))
    }

    /// Reads a little-endian IEEE-754 32-bit float (`Single`).
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::UnexpectedEof`] if fewer than 4 bytes remain.
    pub fn read_f32(&mut self) -> Result<f32, BinaryError> {
        Ok(f32::from_le_bytes(self.read_exact_array::<4>()?))
    }

    /// Reads a little-endian IEEE-754 64-bit float (`Double`).
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::UnexpectedEof`] if fewer than 8 bytes remain.
    pub fn read_f64(&mut self) -> Result<f64, BinaryError> {
        Ok(f64::from_le_bytes(self.read_exact_array::<8>()?))
    }

    /// Reads a fixed-size byte array `[u8; N]`.
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::UnexpectedEof`] if fewer than `N` bytes remain.
    pub fn read_exact_array<const N: usize>(&mut self) -> Result<[u8; N], BinaryError> {
        let slice = self.take_unchecked_limit(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    /// Reads a borrowed slice of `len` bytes, enforcing [`BinaryLimits::max_bytes_slice`].
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::LengthLimitExceeded`] if `len` exceeds `max_bytes_slice`, or
    /// [`BinaryError::UnexpectedEof`] if fewer than `len` bytes remain.
    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], BinaryError> {
        let max = self.limits.max_bytes_slice();
        if len > max {
            return Err(BinaryError::LengthLimitExceeded {
                kind: LengthKind::Bytes,
                len,
                max,
            });
        }
        self.take_unchecked_limit(len)
    }

    /// Consumes and returns all remaining unread bytes.
    #[must_use]
    pub fn read_remaining(&mut self) -> &'a [u8] {
        let slice = self.as_slice();
        self.offset = self.input.len();
        slice
    }

    pub(crate) fn advance(&mut self, delta: usize) {
        self.offset = self.offset.saturating_add(delta).min(self.input.len());
    }

    /// Reads a `.NET` 7-bit LEB128 unsigned 32-bit integer (`1..=5` bytes).
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::UnexpectedEof`] if the buffer ends before the terminating byte, or
    /// [`BinaryError::Invalid7BitInt`] if the 5th byte exceeds `0x0F` (overflow or > 5 bytes).
    pub fn read_7bit_encoded_u32(&mut self) -> Result<u32, BinaryError> {
        self.atomic(|reader| {
            let mut result: u32 = 0;
            for shift in [0u32, 7, 14, 21] {
                let byte = reader.read_u8()?;
                result |= u32::from(byte & 0x7F) << shift;
                if (byte & 0x80) == 0 {
                    return Ok(result);
                }
            }

            let last_byte = reader.read_u8().map_err(|_| BinaryError::UnexpectedEof {
                needed: MAX_7BIT_ENCODED_INT_LEN,
                available: MAX_7BIT_ENCODED_INT_LEN - 1,
            })?;
            if last_byte > 0x0F {
                return Err(BinaryError::Invalid7BitInt);
            }
            result |= u32::from(last_byte) << 28;
            Ok(result)
        })
    }

    /// Reads a `.NET` `BinaryReader.Read7BitEncodedInt` signed 32-bit integer (`1..=5` bytes).
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::UnexpectedEof`] or [`BinaryError::Invalid7BitInt`] on truncated or
    /// overflowing input.
    pub fn read_7bit_encoded_i32(&mut self) -> Result<i32, BinaryError> {
        Ok(self.read_7bit_encoded_u32()?.cast_signed())
    }

    /// Reads a borrowed `.NET` length-prefixed UTF-8 string (`7-bit int` byte length + UTF-8 bytes).
    ///
    /// Validates sign and [`BinaryLimits::max_string_bytes`] before slicing and verifies UTF-8.
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::UnexpectedEof`], [`BinaryError::Invalid7BitInt`],
    /// [`BinaryError::NegativeLength`], [`BinaryError::LengthLimitExceeded`], or
    /// [`BinaryError::InvalidUtf8`].
    pub fn read_str(&mut self) -> Result<&'a str, BinaryError> {
        self.atomic(|reader| {
            let raw_len = reader.read_7bit_encoded_i32()?;
            let len = validate_non_negative_len(
                raw_len,
                LengthKind::String,
                reader.limits.effective_max_string_bytes(),
            )?;
            let slice = reader.take_unchecked_limit(len)?;
            std::str::from_utf8(slice).map_err(BinaryError::InvalidUtf8)
        })
    }

    /// Reads an owned `.NET` length-prefixed UTF-8 [`String`].
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`BinaryReader::read_str`].
    pub fn read_string(&mut self) -> Result<String, BinaryError> {
        Ok(self.read_str()?.to_owned())
    }

    /// Reads a `WriteSkippable` block (`i32` LE payload length + payload bytes) as a borrowed slice.
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::UnexpectedEof`], [`BinaryError::NegativeLength`], or
    /// [`BinaryError::LengthLimitExceeded`].
    pub fn read_skippable_slice(&mut self) -> Result<&'a [u8], BinaryError> {
        self.atomic(|reader| {
            let raw_len = reader.read_i32()?;
            let len = validate_non_negative_len(
                raw_len,
                LengthKind::Skippable,
                reader.limits.effective_max_skippable_bytes(),
            )?;
            reader.take_unchecked_limit(len)
        })
    }

    /// Reads a `WriteSkippable` block and returns a bounded sub-[`BinaryReader`] over its payload.
    ///
    /// Even if the caller reads fewer bytes from the sub-reader, the outer reader advances past the
    /// entire skippable block, preserving forward compatibility.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`BinaryReader::read_skippable_slice`].
    pub fn read_skippable_reader(&mut self) -> Result<BinaryReader<'a>, BinaryError> {
        let slice = self.read_skippable_slice()?;
        Ok(BinaryReader::with_limits(slice, self.limits))
    }

    /// Skips a `WriteSkippable` block without parsing its contents, returning its payload length.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`BinaryReader::read_skippable_slice`].
    pub fn skip_skippable(&mut self) -> Result<usize, BinaryError> {
        Ok(self.read_skippable_slice()?.len())
    }

    /// Reads a fixed-width LSB-first [`BitArray`] of `bit_len` bits (`ceil(bit_len / 8)` bytes).
    ///
    /// Unused high padding bits in the final byte are canonicalized to `0`.
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::LengthLimitExceeded`] if `bit_len` exceeds the configured bit-array
    /// bound, or [`BinaryError::UnexpectedEof`] if fewer than `ceil(bit_len / 8)` bytes remain.
    pub fn read_bit_array_fixed(&mut self, bit_len: usize) -> Result<BitArray, BinaryError> {
        self.atomic(|reader| {
            let max_bits = reader.limits.effective_max_bit_array_bits();
            if bit_len > max_bits {
                return Err(BinaryError::LengthLimitExceeded {
                    kind: LengthKind::BitArrayBits,
                    len: bit_len,
                    max: max_bits,
                });
            }
            let byte_len = bit_len.div_ceil(8);
            let slice = reader.take_unchecked_limit(byte_len)?;
            BitArray::from_bytes_masked(slice.to_vec(), bit_len)
        })
    }

    /// Reads a length-prefixed [`BitArray`] using an explicit `PROVISIONAL` wire encoding.
    ///
    /// Provisional (Stardew Valley 1.6.15): wire prefix strategy is isolated behind
    /// [`BitArrayLengthEncoding`]; requires live verification Gate L1.
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::UnexpectedEof`], [`BinaryError::Invalid7BitInt`],
    /// [`BinaryError::NegativeLength`], or [`BinaryError::LengthLimitExceeded`].
    pub fn read_bit_array_len_prefixed(
        &mut self,
        encoding: BitArrayLengthEncoding,
    ) -> Result<BitArray, BinaryError> {
        self.atomic(|reader| match encoding {
            BitArrayLengthEncoding::ByteCountU8 => {
                let byte_len = usize::from(reader.read_u8()?);
                reader.read_bit_array_by_byte_len(byte_len)
            }
            BitArrayLengthEncoding::ByteCount7Bit => {
                let raw_len = reader.read_7bit_encoded_i32()?;
                let byte_len = validate_non_negative_len(
                    raw_len,
                    LengthKind::BitArrayBytes,
                    reader.limits.effective_max_bit_array_bytes(),
                )?;
                reader.read_bit_array_by_byte_len(byte_len)
            }
            BitArrayLengthEncoding::BitCount7Bit => {
                let raw_bits = reader.read_7bit_encoded_i32()?;
                let bit_len = validate_non_negative_len(
                    raw_bits,
                    LengthKind::BitArrayBits,
                    reader.limits.effective_max_bit_array_bits(),
                )?;
                reader.read_bit_array_fixed(bit_len)
            }
            BitArrayLengthEncoding::BitCountI32 => {
                let raw_bits = reader.read_i32()?;
                let bit_len = validate_non_negative_len(
                    raw_bits,
                    LengthKind::BitArrayBits,
                    reader.limits.effective_max_bit_array_bits(),
                )?;
                reader.read_bit_array_fixed(bit_len)
            }
        })
    }

    fn read_bit_array_by_byte_len(&mut self, byte_len: usize) -> Result<BitArray, BinaryError> {
        let max_bytes = self.limits.effective_max_bit_array_bytes();
        if byte_len > max_bytes || byte_len.checked_mul(8).is_none() {
            return Err(BinaryError::LengthLimitExceeded {
                kind: LengthKind::BitArrayBytes,
                len: byte_len,
                max: max_bytes,
            });
        }
        let slice = self.take_unchecked_limit(byte_len)?;
        Ok(BitArray::from_bytes_exact(slice.to_vec()))
    }

    fn take_unchecked_limit(&mut self, len: usize) -> Result<&'a [u8], BinaryError> {
        let available = self.remaining();
        if available < len {
            return Err(BinaryError::UnexpectedEof {
                needed: len,
                available,
            });
        }
        let end = self.offset.saturating_add(len);
        let Some(slice) = self.input.get(self.offset..end) else {
            return Err(BinaryError::UnexpectedEof {
                needed: len,
                available,
            });
        };
        self.offset = end;
        Ok(slice)
    }

    fn atomic<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, BinaryError>,
    ) -> Result<T, BinaryError> {
        let saved = self.offset;
        let result = f(self);
        if result.is_err() {
            self.offset = saved;
        }
        result
    }
}

fn validate_non_negative_len(raw: i32, kind: LengthKind, max: usize) -> Result<usize, BinaryError> {
    if raw < 0 {
        return Err(BinaryError::NegativeLength { kind, value: raw });
    }
    let len = usize::try_from(raw).map_err(|_| BinaryError::LengthLimitExceeded {
        kind,
        len: usize::MAX,
        max,
    })?;
    if len > max {
        return Err(BinaryError::LengthLimitExceeded { kind, len, max });
    }
    Ok(len)
}
