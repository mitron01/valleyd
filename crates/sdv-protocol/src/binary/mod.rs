//! `.NET` `BinaryReader` / `BinaryWriter` primitives, `WriteSkippable` blocks, and [`BitArray`].
//!
//! All standard `.NET` little-endian numeric primitives, 7-bit LEB128 integers, UTF-8 strings,
//! `WriteSkippable` blocks, and LSB-first [`BitArray`] bit packing are `VERIFIED`. The exact
//! length prefix used for [`BitArray`] on the Stardew Valley 1.6.15 wire is `PROVISIONAL` and
//! isolated behind [`BitArrayLengthEncoding`].
//!
//! ```
//! use sdv_protocol::binary::{BinaryReader, BinaryWriter, BitArray};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut writer = BinaryWriter::new();
//! writer.write_i32(42);
//! writer.write_str("Привет")?;
//! writer.write_skippable(|nested| {
//!     nested.write_u16(1024);
//!     Ok(())
//! })?;
//!
//! let mut bits = BitArray::new(10);
//! bits.set(1, true)?;
//! bits.set(9, true)?;
//! writer.write_bit_array_fixed(&bits)?;
//!
//! let encoded = writer.into_bytes();
//! let mut reader = BinaryReader::new(&encoded);
//! assert_eq!(reader.read_i32()?, 42);
//! assert_eq!(reader.read_str()?, "Привет");
//! let mut nested = reader.read_skippable_reader()?;
//! assert_eq!(nested.read_u16()?, 1024);
//! nested.ensure_empty()?;
//! assert_eq!(reader.read_bit_array_fixed(10)?, bits);
//! reader.ensure_empty()?;
//! # Ok(())
//! # }
//! ```

mod bit_array;
mod reader;
mod writer;

use std::fmt;

use thiserror::Error;

pub use self::bit_array::{BitArray, BitArrayLengthEncoding, SetBitsIter};
pub use self::reader::BinaryReader;
pub use self::writer::BinaryWriter;

/// Maximum encoded byte length of a `.NET` 7-bit encoded 32-bit integer.
pub const MAX_7BIT_ENCODED_INT_LEN: usize = 5;

/// Default maximum UTF-8 byte length for a `.NET` string (`256 KiB`).
pub const DEFAULT_MAX_STRING_BYTES: usize = 256 * 1024;

/// Default maximum payload byte length for a `WriteSkippable` block (`4 MiB`).
pub const DEFAULT_MAX_SKIPPABLE_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum byte slice length accepted by [`BinaryReader::read_bytes`] (`4 MiB`).
pub const DEFAULT_MAX_BYTES_SLICE: usize = 4 * 1024 * 1024;

/// Default maximum backing byte length for a [`BitArray`] (`4 KiB`, i.e., `32_768` bits).
pub const DEFAULT_MAX_BIT_ARRAY_BYTES: usize = 4 * 1024;

/// Returns the canonical encoded byte length (`1..=5`) of `value` in `.NET` 7-bit encoding.
#[must_use]
pub const fn encoded_7bit_u32_len(value: u32) -> usize {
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

/// Identifies which length-prefixed field triggered a length validation error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LengthKind {
    /// UTF-8 string byte length.
    String,
    /// `WriteSkippable` block payload length.
    Skippable,
    /// Raw byte slice length.
    Bytes,
    /// [`BitArray`] backing byte count.
    BitArrayBytes,
    /// [`BitArray`] bit count.
    BitArrayBits,
}

impl fmt::Display for LengthKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::String => f.write_str("string"),
            Self::Skippable => f.write_str("skippable block"),
            Self::Bytes => f.write_str("byte slice"),
            Self::BitArrayBytes => f.write_str("bit array bytes"),
            Self::BitArrayBits => f.write_str("bit array bits"),
        }
    }
}

/// Hard anti-OOM limits enforced by [`BinaryReader`] and [`BinaryWriter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BinaryLimits {
    max_string_bytes: usize,
    max_skippable_bytes: usize,
    max_bytes_slice: usize,
    max_bit_array_bytes: usize,
}

impl Default for BinaryLimits {
    fn default() -> Self {
        Self {
            max_string_bytes: DEFAULT_MAX_STRING_BYTES,
            max_skippable_bytes: DEFAULT_MAX_SKIPPABLE_BYTES,
            max_bytes_slice: DEFAULT_MAX_BYTES_SLICE,
            max_bit_array_bytes: DEFAULT_MAX_BIT_ARRAY_BYTES,
        }
    }
}

impl BinaryLimits {
    /// Returns a copy with an updated maximum UTF-8 string byte length.
    #[must_use]
    pub const fn with_max_string_bytes(mut self, max: usize) -> Self {
        self.max_string_bytes = max;
        self
    }

    /// Returns a copy with an updated maximum `WriteSkippable` payload byte length.
    #[must_use]
    pub const fn with_max_skippable_bytes(mut self, max: usize) -> Self {
        self.max_skippable_bytes = max;
        self
    }

    /// Returns a copy with an updated maximum byte slice length for [`BinaryReader::read_bytes`].
    #[must_use]
    pub const fn with_max_bytes_slice(mut self, max: usize) -> Self {
        self.max_bytes_slice = max;
        self
    }

    /// Returns a copy with an updated maximum [`BitArray`] backing byte length.
    #[must_use]
    pub const fn with_max_bit_array_bytes(mut self, max: usize) -> Self {
        self.max_bit_array_bytes = max;
        self
    }

    /// Maximum allowed UTF-8 string byte length.
    #[must_use]
    pub const fn max_string_bytes(&self) -> usize {
        self.max_string_bytes
    }

    /// Maximum allowed `WriteSkippable` payload byte length.
    #[must_use]
    pub const fn max_skippable_bytes(&self) -> usize {
        self.max_skippable_bytes
    }

    /// Maximum allowed byte slice length for [`BinaryReader::read_bytes`].
    #[must_use]
    pub const fn max_bytes_slice(&self) -> usize {
        self.max_bytes_slice
    }

    /// Maximum allowed [`BitArray`] backing byte length.
    #[must_use]
    pub const fn max_bit_array_bytes(&self) -> usize {
        self.max_bit_array_bytes
    }

    pub(crate) const fn effective_max_string_bytes(&self) -> usize {
        min_usize(self.max_string_bytes, i32::MAX as usize)
    }

    pub(crate) const fn effective_max_skippable_bytes(&self) -> usize {
        min_usize(self.max_skippable_bytes, i32::MAX as usize)
    }

    pub(crate) const fn effective_max_bit_array_bytes(&self) -> usize {
        min_usize(self.max_bit_array_bytes, i32::MAX as usize)
    }

    pub(crate) const fn effective_max_bit_array_bits(&self) -> usize {
        min_usize(
            self.effective_max_bit_array_bytes().saturating_mul(8),
            i32::MAX as usize,
        )
    }
}

const fn min_usize(a: usize, b: usize) -> usize {
    if a < b { a } else { b }
}

/// Errors produced by [`BinaryReader`], [`BinaryWriter`], and [`BitArray`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BinaryError {
    /// Input buffer ended before the required number of bytes could be read.
    #[error("unexpected end of buffer: needed {needed} bytes, available {available}")]
    UnexpectedEof {
        /// Number of bytes required by the operation.
        needed: usize,
        /// Number of bytes remaining in the buffer.
        available: usize,
    },

    /// A `.NET` 7-bit encoded integer overflowed 32 bits or exceeded 5 bytes.
    #[error("invalid 7-bit encoded 32-bit integer (overflow or > 5 bytes)")]
    Invalid7BitInt,

    /// A signed length prefix was negative.
    #[error("negative {kind} length: {value}")]
    NegativeLength {
        /// Which field carried the negative length.
        kind: LengthKind,
        /// Raw negative length read from the stream.
        value: i32,
    },

    /// A declared or written length exceeded the configured safety or wire limit.
    #[error("{kind} length {len} exceeds maximum {max}")]
    LengthLimitExceeded {
        /// Which field exceeded its bound.
        kind: LengthKind,
        /// Actual or declared length.
        len: usize,
        /// Maximum permitted length.
        max: usize,
    },

    /// A `.NET` string payload did not contain valid UTF-8 bytes.
    #[error("invalid UTF-8 string payload: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),

    /// Backing byte slice length did not match `ceil(bit_len / 8)`.
    #[error(
        "bit array byte length mismatch for {bit_len} bits: expected {expected_bytes}, got {actual_bytes}"
    )]
    BitArrayLengthMismatch {
        /// Declared bit count.
        bit_len: usize,
        /// Expected backing byte length `ceil(bit_len / 8)`.
        expected_bytes: usize,
        /// Actual byte vector length supplied.
        actual_bytes: usize,
    },

    /// Bit index was outside `0..bit_len`.
    #[error("bit index {index} out of bounds for bit array of length {bit_len}")]
    BitIndexOutOfBounds {
        /// Requested bit index.
        index: usize,
        /// Total bit length of the [`BitArray`].
        bit_len: usize,
    },

    /// Unexpected trailing bytes remained after decoding a complete structure.
    #[error("unexpected {0} trailing byte(s) in binary buffer")]
    TrailingBytes(usize),
}
