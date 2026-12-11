//! Modular 15-bit sequence number arithmetic (`mod 1024`) for Lidgren Gen3 reliable channels.

use std::fmt;

use crate::{RELIABLE_WINDOW_SIZE, SEQUENCE_MODULUS};

/// Maximum valid sequence number in a Lidgren Gen3 reliable channel (`1023`).
pub const MAX_RELIABLE_SEQUENCE: u16 = SEQUENCE_MODULUS - 1;

/// Half of [`SEQUENCE_MODULUS`] (`512`), defining the signed relative distance range `[-512, +511]`.
pub const SEQUENCE_HALF_MODULUS: i16 = (SEQUENCE_MODULUS / 2) as i16;

/// Validated Lidgren Gen3 reliable channel sequence number in `0..SEQUENCE_MODULUS` (`0..=1023`).
///
/// Although a Lidgren frame header allocates 15 bits for the sequence field (`0..=0x7FFF`),
/// reliable channels wrap modulo [`SEQUENCE_MODULUS`] (`1024`) with a sliding window of
/// [`RELIABLE_WINDOW_SIZE`] (`64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SequenceNumber(u16);

impl SequenceNumber {
    /// Initial sequence number (`0`).
    pub const ZERO: Self = Self(0);

    /// Creates a [`SequenceNumber`] if `raw < SEQUENCE_MODULUS` (`0..=1023`).
    #[must_use]
    pub const fn new(raw: u16) -> Option<Self> {
        if raw < SEQUENCE_MODULUS {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// Creates a [`SequenceNumber`] by reducing `raw` modulo [`SEQUENCE_MODULUS`] (`1024`).
    #[must_use]
    pub const fn from_wrapping(raw: u16) -> Self {
        Self(raw % SEQUENCE_MODULUS)
    }

    /// Returns the raw sequence value in `0..=1023`.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }

    /// Returns the next sequence number modulo `1024` (`1023 -> 0`).
    #[must_use]
    pub const fn next(self) -> Self {
        self.wrapping_add(1)
    }

    /// Returns the previous sequence number modulo `1024` (`0 -> 1023`).
    #[must_use]
    pub const fn prev(self) -> Self {
        self.wrapping_sub(1)
    }

    /// Adds `delta` modulo [`SEQUENCE_MODULUS`] (`1024`) without overflow.
    #[must_use]
    pub const fn wrapping_add(self, delta: u16) -> Self {
        let sum = ((self.0 as u32) + (delta as u32)) % (SEQUENCE_MODULUS as u32);
        Self(sum as u16)
    }

    /// Subtracts `delta` modulo [`SEQUENCE_MODULUS`] (`1024`) without underflow.
    #[must_use]
    pub const fn wrapping_sub(self, delta: u16) -> Self {
        let modulus = SEQUENCE_MODULUS as u32;
        let reduced_delta = (delta as u32) % modulus;
        let diff = ((self.0 as u32) + modulus - reduced_delta) % modulus;
        Self(diff as u16)
    }

    /// Computes the signed Lidgren Gen3 modular distance `self - expected` in `[-512, +511]`.
    ///
    /// Positive values mean `self` is ahead of `expected` (e.g. `0.relative_to(1023) == 1`);
    /// negative values mean `self` is behind `expected` (e.g. `1023.relative_to(0) == -1`);
    /// the exact half-modulus antipode yields `-512`.
    #[must_use]
    pub const fn relative_to(self, expected: Self) -> i16 {
        let modulus = SEQUENCE_MODULUS as i32;
        let half = SEQUENCE_HALF_MODULUS as i32;
        let shifted = (self.0 as i32) - (expected.0 as i32) + modulus + half;
        ((shifted % modulus) - half) as i16
    }

    /// Returns `true` if `self` lies within `[window_start, window_start + window_size)` modulo `1024`.
    ///
    /// Window sizes larger than [`SEQUENCE_HALF_MODULUS`] (`512`) are clamped to `512` to preserve
    /// unambiguous modular ordering.
    #[must_use]
    pub const fn is_in_window(self, window_start: Self, window_size: u16) -> bool {
        let limit = if window_size > (SEQUENCE_HALF_MODULUS as u16) {
            SEQUENCE_HALF_MODULUS
        } else {
            window_size as i16
        };
        let rel = self.relative_to(window_start);
        rel >= 0 && rel < limit
    }

    /// Maps this sequence number to a slot index in `0..RELIABLE_WINDOW_SIZE` (`0..64`).
    ///
    /// Because `SEQUENCE_MODULUS (1024)` is an exact multiple of `RELIABLE_WINDOW_SIZE (64)`,
    /// any contiguous 64-element window maps bijectively onto `0..64`, even across `1023 -> 0`.
    #[must_use]
    pub const fn slot_index(self) -> usize {
        (self.0 % RELIABLE_WINDOW_SIZE) as usize
    }
}

impl fmt::Display for SequenceNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Computes the signed Lidgren Gen3 modular distance `sequence - expected` in `[-512, +511]`.
#[must_use]
pub const fn relative_sequence_number(sequence: SequenceNumber, expected: SequenceNumber) -> i16 {
    sequence.relative_to(expected)
}
