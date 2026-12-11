//! `.NET` little-endian `BinaryWriter` over `BytesMut` with rollback-safe `WriteSkippable`.

use bytes::{BufMut, Bytes, BytesMut};

use super::{
    BinaryError, BinaryLimits, BitArray, BitArrayLengthEncoding, LengthKind, encoded_7bit_u32_len,
};

/// `.NET` little-endian binary writer enforcing [`BinaryLimits`].
///
/// Composite writes (`write_str`, `write_skippable`, `write_bit_array_*`) validate bounds and
/// roll back partial bytes on error so the output buffer never retains corrupt fragments.
#[derive(Debug, Clone)]
pub struct BinaryWriter {
    buf: BytesMut,
    limits: BinaryLimits,
}

impl Default for BinaryWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl BinaryWriter {
    /// Creates an empty writer with [`BinaryLimits::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(BinaryLimits::default())
    }

    /// Creates an empty writer with preallocated buffer capacity and default limits.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: BytesMut::with_capacity(capacity),
            limits: BinaryLimits::default(),
        }
    }

    /// Creates an empty writer enforcing custom [`BinaryLimits`].
    #[must_use]
    pub fn with_limits(limits: BinaryLimits) -> Self {
        Self {
            buf: BytesMut::new(),
            limits,
        }
    }

    /// Wraps an existing [`BytesMut`] buffer with custom [`BinaryLimits`].
    #[must_use]
    pub const fn from_bytes_mut(buf: BytesMut, limits: BinaryLimits) -> Self {
        Self { buf, limits }
    }

    /// Returns the active [`BinaryLimits`].
    #[must_use]
    pub const fn limits(&self) -> BinaryLimits {
        self.limits
    }

    /// Returns the current written byte length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` if no bytes have been written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Returns a shared slice view of all bytes written so far.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Freezes and returns the written bytes as immutable [`Bytes`].
    #[must_use]
    pub fn into_bytes(self) -> Bytes {
        self.buf.freeze()
    }

    /// Returns the underlying [`BytesMut`] buffer.
    #[must_use]
    pub fn into_inner(self) -> BytesMut {
        self.buf
    }

    /// Writes a `.NET` `Boolean` (`1` for `true`, `0` for `false`).
    pub fn write_bool(&mut self, value: bool) {
        self.buf.put_u8(u8::from(value));
    }

    /// Writes an unsigned 8-bit integer (`Byte`).
    pub fn write_u8(&mut self, value: u8) {
        self.buf.put_u8(value);
    }

    /// Writes a signed 8-bit integer (`SByte`).
    pub fn write_i8(&mut self, value: i8) {
        self.buf.put_i8(value);
    }

    /// Writes a little-endian unsigned 16-bit integer (`UInt16`).
    pub fn write_u16(&mut self, value: u16) {
        self.buf.put_u16_le(value);
    }

    /// Writes a little-endian signed 16-bit integer (`Int16`).
    pub fn write_i16(&mut self, value: i16) {
        self.buf.put_i16_le(value);
    }

    /// Writes a little-endian unsigned 32-bit integer (`UInt32`).
    pub fn write_u32(&mut self, value: u32) {
        self.buf.put_u32_le(value);
    }

    /// Writes a little-endian signed 32-bit integer (`Int32`).
    pub fn write_i32(&mut self, value: i32) {
        self.buf.put_i32_le(value);
    }

    /// Writes a little-endian unsigned 64-bit integer (`UInt64`).
    pub fn write_u64(&mut self, value: u64) {
        self.buf.put_u64_le(value);
    }

    /// Writes a little-endian signed 64-bit integer (`Int64`).
    pub fn write_i64(&mut self, value: i64) {
        self.buf.put_i64_le(value);
    }

    /// Writes a little-endian IEEE-754 32-bit float (`Single`).
    pub fn write_f32(&mut self, value: f32) {
        self.buf.put_f32_le(value);
    }

    /// Writes a little-endian IEEE-754 64-bit float (`Double`).
    pub fn write_f64(&mut self, value: f64) {
        self.buf.put_f64_le(value);
    }

    /// Appends raw bytes without a length prefix.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.buf.put_slice(bytes);
    }

    /// Writes a `.NET` 7-bit LEB128 unsigned 32-bit integer (`1..=5` bytes).
    pub fn write_7bit_encoded_u32(&mut self, mut value: u32) {
        while value > 0x7F {
            self.buf.put_u8(((value & 0x7F) as u8) | 0x80);
            value >>= 7;
        }
        self.buf.put_u8(value as u8);
    }

    /// Writes a `.NET` `BinaryWriter.Write7BitEncodedInt` signed 32-bit integer (`1..=5` bytes).
    pub fn write_7bit_encoded_i32(&mut self, value: i32) {
        self.write_7bit_encoded_u32(value.cast_unsigned());
    }

    /// Writes a `.NET` length-prefixed UTF-8 string (`7-bit int` byte length + UTF-8 bytes).
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::LengthLimitExceeded`] if `value.len()` exceeds
    /// [`BinaryLimits::max_string_bytes`] or `i32::MAX`.
    pub fn write_str(&mut self, value: &str) -> Result<(), BinaryError> {
        let max = self.limits.effective_max_string_bytes();
        let len = value.len();
        if len > max {
            return Err(BinaryError::LengthLimitExceeded {
                kind: LengthKind::String,
                len,
                max,
            });
        }
        let len_u32 = u32::try_from(len).map_err(|_| BinaryError::LengthLimitExceeded {
            kind: LengthKind::String,
            len,
            max,
        })?;
        self.buf
            .reserve(encoded_7bit_u32_len(len_u32).saturating_add(len));
        self.write_7bit_encoded_u32(len_u32);
        self.buf.put_slice(value.as_bytes());
        Ok(())
    }

    /// Writes a `WriteSkippable` block (`i32` LE payload length + closure output), returning the
    /// payload length in bytes.
    ///
    /// Supports arbitrary nesting without intermediate allocations. If `write_fn` fails or produces
    /// more than [`BinaryLimits::max_skippable_bytes`], the buffer is rolled back to its original
    /// length.
    ///
    /// # Errors
    ///
    /// Returns any error returned by `write_fn` or [`BinaryError::LengthLimitExceeded`] if the
    /// encoded payload exceeds `max_skippable_bytes` or `i32::MAX`.
    pub fn write_skippable<F>(&mut self, write_fn: F) -> Result<usize, BinaryError>
    where
        F: FnOnce(&mut Self) -> Result<(), BinaryError>,
    {
        let len_pos = self.buf.len();
        self.buf.put_i32_le(0);
        let payload_start = self.buf.len();

        if let Err(err) = write_fn(self) {
            self.buf.truncate(len_pos);
            return Err(err);
        }

        let payload_len = self.buf.len().saturating_sub(payload_start);
        let max = self.limits.effective_max_skippable_bytes();
        if payload_len > max {
            self.buf.truncate(len_pos);
            return Err(BinaryError::LengthLimitExceeded {
                kind: LengthKind::Skippable,
                len: payload_len,
                max,
            });
        }

        let Ok(len_i32) = i32::try_from(payload_len) else {
            self.buf.truncate(len_pos);
            return Err(BinaryError::LengthLimitExceeded {
                kind: LengthKind::Skippable,
                len: payload_len,
                max,
            });
        };

        if let Some(header_slot) = self.buf.get_mut(len_pos..payload_start) {
            header_slot.copy_from_slice(&len_i32.to_le_bytes());
        }
        Ok(payload_len)
    }

    /// Writes a pre-encoded slice as a `WriteSkippable` block (`i32` LE length + `payload`).
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::LengthLimitExceeded`] if `payload.len()` exceeds
    /// [`BinaryLimits::max_skippable_bytes`] or `i32::MAX`.
    pub fn write_skippable_bytes(&mut self, payload: &[u8]) -> Result<(), BinaryError> {
        let max = self.limits.effective_max_skippable_bytes();
        let len = payload.len();
        if len > max {
            return Err(BinaryError::LengthLimitExceeded {
                kind: LengthKind::Skippable,
                len,
                max,
            });
        }
        let len_i32 = i32::try_from(len).map_err(|_| BinaryError::LengthLimitExceeded {
            kind: LengthKind::Skippable,
            len,
            max,
        })?;
        self.buf.reserve(4usize.saturating_add(len));
        self.buf.put_i32_le(len_i32);
        self.buf.put_slice(payload);
        Ok(())
    }

    /// Writes the raw canonical LSB-first backing bytes of a [`BitArray`] without a length prefix.
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::LengthLimitExceeded`] if `bits.byte_len()` exceeds
    /// [`BinaryLimits::max_bit_array_bytes`].
    pub fn write_bit_array_fixed(&mut self, bits: &BitArray) -> Result<(), BinaryError> {
        let max = self.limits.effective_max_bit_array_bytes();
        let byte_len = bits.byte_len();
        if byte_len > max {
            return Err(BinaryError::LengthLimitExceeded {
                kind: LengthKind::BitArrayBytes,
                len: byte_len,
                max,
            });
        }
        self.buf.put_slice(bits.as_bytes());
        Ok(())
    }

    /// Writes a length-prefixed [`BitArray`] using an explicit `PROVISIONAL` wire encoding.
    ///
    /// Provisional (Stardew Valley 1.6.15): wire prefix strategy is isolated behind
    /// [`BitArrayLengthEncoding`]; requires live verification Gate L1.
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::LengthLimitExceeded`] if the bit or byte count exceeds the
    /// configured limits or the wire prefix capacity (`u8::MAX` for [`BitArrayLengthEncoding::ByteCountU8`]).
    pub fn write_bit_array_len_prefixed(
        &mut self,
        bits: &BitArray,
        encoding: BitArrayLengthEncoding,
    ) -> Result<(), BinaryError> {
        match encoding {
            BitArrayLengthEncoding::ByteCountU8 => {
                let max = self
                    .limits
                    .effective_max_bit_array_bytes()
                    .min(usize::from(u8::MAX));
                let byte_len = check_limit(bits.byte_len(), max, LengthKind::BitArrayBytes)?;
                let prefix =
                    u8::try_from(byte_len).map_err(|_| BinaryError::LengthLimitExceeded {
                        kind: LengthKind::BitArrayBytes,
                        len: byte_len,
                        max,
                    })?;
                self.buf.put_u8(prefix);
            }
            BitArrayLengthEncoding::ByteCount7Bit => {
                let max = self.limits.effective_max_bit_array_bytes();
                let byte_len = check_limit(bits.byte_len(), max, LengthKind::BitArrayBytes)?;
                let prefix =
                    u32::try_from(byte_len).map_err(|_| BinaryError::LengthLimitExceeded {
                        kind: LengthKind::BitArrayBytes,
                        len: byte_len,
                        max,
                    })?;
                self.write_7bit_encoded_u32(prefix);
            }
            BitArrayLengthEncoding::BitCount7Bit => {
                let max = self.limits.effective_max_bit_array_bits();
                let bit_len = check_limit(bits.len(), max, LengthKind::BitArrayBits)?;
                let prefix =
                    u32::try_from(bit_len).map_err(|_| BinaryError::LengthLimitExceeded {
                        kind: LengthKind::BitArrayBits,
                        len: bit_len,
                        max,
                    })?;
                self.write_7bit_encoded_u32(prefix);
            }
            BitArrayLengthEncoding::BitCountI32 => {
                let max = self.limits.effective_max_bit_array_bits();
                let bit_len = check_limit(bits.len(), max, LengthKind::BitArrayBits)?;
                let prefix =
                    i32::try_from(bit_len).map_err(|_| BinaryError::LengthLimitExceeded {
                        kind: LengthKind::BitArrayBits,
                        len: bit_len,
                        max,
                    })?;
                self.buf.put_i32_le(prefix);
            }
        }
        self.buf.put_slice(bits.as_bytes());
        Ok(())
    }
}

const fn check_limit(len: usize, max: usize, kind: LengthKind) -> Result<usize, BinaryError> {
    if len > max {
        Err(BinaryError::LengthLimitExceeded { kind, len, max })
    } else {
        Ok(len)
    }
}
