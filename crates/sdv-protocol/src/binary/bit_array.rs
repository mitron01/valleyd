//! LSB-first `.NET` [`BitArray`] model and isolated wire length-prefix strategies.

use super::BinaryError;

/// Wire length-prefix strategy for serializing [`BitArray`] masks.
///
/// Provisional (Stardew Valley 1.6.15): exact length prefix used by `Netcode`
/// `BinaryReaderExtensions.ReadBitArray` / `WriteBitArray` (`ByteCountU8` vs `ByteCount7Bit` vs
/// bit-count prefix); requires live verification Gate L1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitArrayLengthEncoding {
    /// One-byte (`u8`) backing byte count followed by `bytes[n]`; decoded `bit_len = n * 8`.
    ByteCountU8,
    /// `.NET` 7-bit encoded backing byte count followed by `bytes[n]`; decoded `bit_len = n * 8`.
    ByteCount7Bit,
    /// `.NET` 7-bit encoded bit count followed by `bytes[ceil(bits / 8)]`.
    BitCount7Bit,
    /// Little-endian `i32` bit count followed by `bytes[ceil(bits / 8)]`.
    BitCountI32,
}

/// LSB-first bit vector compatible with `.NET` `System.Collections.BitArray.CopyTo(byte[], 0)`.
///
/// Bit `i` is stored in `bytes[i / 8]` at mask `1 << (i % 8)`. Any unused high padding bits in the
/// final backing byte are always canonicalized to `0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitArray {
    bit_len: usize,
    bytes: Vec<u8>,
}

impl BitArray {
    /// Creates a zero-initialized [`BitArray`] with `bit_len` bits.
    #[must_use]
    pub fn new(bit_len: usize) -> Self {
        Self {
            bit_len,
            bytes: vec![0u8; bit_len.div_ceil(8)],
        }
    }

    /// Creates a [`BitArray`] from raw LSB-first bytes where every bit (`bytes.len() * 8`) is live.
    #[must_use]
    pub fn from_bytes_exact(bytes: Vec<u8>) -> Self {
        let bit_len = bytes.len().saturating_mul(8);
        Self { bit_len, bytes }
    }

    /// Creates a [`BitArray`] of `bit_len` bits from LSB-first bytes, masking unused padding bits.
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::BitArrayLengthMismatch`] if `bytes.len() != bit_len.div_ceil(8)`.
    pub fn from_bytes_masked(mut bytes: Vec<u8>, bit_len: usize) -> Result<Self, BinaryError> {
        let expected_bytes = bit_len.div_ceil(8);
        if bytes.len() != expected_bytes {
            return Err(BinaryError::BitArrayLengthMismatch {
                bit_len,
                expected_bytes,
                actual_bytes: bytes.len(),
            });
        }
        mask_padding_bits(&mut bytes, bit_len);
        Ok(Self { bit_len, bytes })
    }

    /// Returns the number of bits in the array.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.bit_len
    }

    /// Returns the number of backing bytes (`ceil(len / 8)`).
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` if the bit array contains zero bits.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bit_len == 0
    }

    /// Returns the canonical LSB-first backing bytes (unused high bits are guaranteed to be `0`).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the value of bit `index`, or `None` if `index >= self.len()`.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<bool> {
        if index >= self.bit_len {
            return None;
        }
        let byte = self.bytes.get(index / 8)?;
        Some((byte & (1u8 << (index % 8))) != 0)
    }

    /// Sets bit `index` to `value`.
    ///
    /// # Errors
    ///
    /// Returns [`BinaryError::BitIndexOutOfBounds`] if `index >= self.len()`.
    pub fn set(&mut self, index: usize, value: bool) -> Result<(), BinaryError> {
        if index >= self.bit_len {
            return Err(BinaryError::BitIndexOutOfBounds {
                index,
                bit_len: self.bit_len,
            });
        }
        let Some(slot) = self.bytes.get_mut(index / 8) else {
            return Err(BinaryError::BitIndexOutOfBounds {
                index,
                bit_len: self.bit_len,
            });
        };
        let mask = 1u8 << (index % 8);
        if value {
            *slot |= mask;
        } else {
            *slot &= !mask;
        }
        Ok(())
    }

    /// Returns the total number of bits set to `true`.
    #[must_use]
    pub fn count_ones(&self) -> usize {
        self.bytes.iter().map(|b| b.count_ones() as usize).sum()
    }

    /// Returns `true` if at least one bit is set.
    #[must_use]
    pub fn any(&self) -> bool {
        self.bytes.iter().any(|&b| b != 0)
    }

    /// Returns an iterator yielding the ascending indices of all set (`true`) bits.
    #[must_use]
    pub fn iter_set_bits(&self) -> SetBitsIter<'_> {
        SetBitsIter {
            bits: self,
            next_index: 0,
        }
    }
}

/// Iterator over the ascending indices of set bits in a [`BitArray`].
#[derive(Debug, Clone)]
pub struct SetBitsIter<'a> {
    bits: &'a BitArray,
    next_index: usize,
}

impl Iterator for SetBitsIter<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<Self::Item> {
        while self.next_index < self.bits.bit_len {
            let idx = self.next_index;
            self.next_index += 1;
            if self.bits.get(idx) == Some(true) {
                return Some(idx);
            }
        }
        None
    }
}

fn mask_padding_bits(bytes: &mut [u8], bit_len: usize) {
    let rem = bit_len % 8;
    if rem != 0
        && let Some(last) = bytes.last_mut()
    {
        *last &= (1u8 << rem) - 1;
    }
}
