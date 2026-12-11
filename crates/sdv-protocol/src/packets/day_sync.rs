//! Day-transition synchronization packets: `StartNewDaySync (30)`, `ReadySync (31)`, and
//! `NewDaySync (14)` (`FR-02.5`, `M3.3`).
//!
//! Provisional (Stardew Valley 1.6.15): exact wire layouts and field sequences for all three
//! day-barrier packets are `PENDING_CAPTURE` and strictly isolated behind [`StartNewDaySyncCodec`],
//! [`ReadySyncCodec`], and [`NewDaySyncCodec`]; requires live verification Gate L1.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use super::{PacketError, PacketLimits, cap_binary_limits};
use crate::binary::{BinaryReader, BinaryWriter};
use crate::envelope::{MessageType, OutgoingMessage};
use crate::handshake::Season;

/// Standard [`ReadySync`] barrier check identifier for going to bed before `02:00`.
pub const READY_CHECK_SLEEP: &str = "sleep";

/// Standard [`ReadySync`] barrier check identifier for `02:00` pass-out synchronization.
pub const READY_CHECK_PASS_OUT: &str = "pass_out";

/// Standard [`ReadySync`] barrier check identifier for post-`StartNewDaySync` new-day readiness.
pub const READY_CHECK_NEW_DAY: &str = "new_day";

/// Standard [`ReadySync`] barrier check identifier for overnight save/shipping screen completion.
pub const READY_CHECK_SAVE: &str = "save";

/// Action kind carried inside [`ReadySync`] (`MessageType::ReadySync = 31`).
///
/// Provisional (Stardew Valley 1.6.15): wire byte discriminants are `PENDING_CAPTURE` with
/// lossless [`Self::Unknown`] preservation; requires live verification Gate L1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReadySyncKind {
    /// Client signals readiness for the named barrier (`0`).
    Ready,
    /// Client cancels prior readiness before the barrier locks (`1`).
    Cancel,
    /// Client signals `02:00` pass-out readiness (`2`).
    PassOut,
    /// Server announces the barrier has locked and transition is starting (`3`).
    Lock,
    /// Server releases the barrier (`4`).
    Release,
    /// Server broadcasts updated ready progress (`ready_count / required_count`) (`5`).
    Update,
    /// Any unrecognized wire discriminant preserved losslessly.
    Unknown(u8),
}

impl ReadySyncKind {
    /// Decodes a raw wire discriminant into [`ReadySyncKind`].
    #[must_use]
    pub const fn from_wire(raw: u8) -> Self {
        match raw {
            0 => Self::Ready,
            1 => Self::Cancel,
            2 => Self::PassOut,
            3 => Self::Lock,
            4 => Self::Release,
            5 => Self::Update,
            other => Self::Unknown(other),
        }
    }

    /// Encodes this [`ReadySyncKind`] back into its raw wire byte.
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Ready => 0,
            Self::Cancel => 1,
            Self::PassOut => 2,
            Self::Lock => 3,
            Self::Release => 4,
            Self::Update => 5,
            Self::Unknown(other) => other,
        }
    }
}

/// Ready-barrier synchronization packet (`MessageType::ReadySync = 31`).
///
/// Provisional (Stardew Valley 1.6.15): exact wire field layout is `PENDING_CAPTURE` and isolated
/// behind [`ReadySyncCodec`]; requires live verification Gate L1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadySync {
    /// Named barrier/checkpoint identifier (e.g. `"sleep"`, `"new_day"`, `"save"`).
    pub check_id: String,
    /// Readiness action or server progress status.
    pub kind: ReadySyncKind,
    /// Current number of ready participants reported by the server (`0` for client signals).
    pub ready_count: u32,
    /// Number of participants required to satisfy the barrier (`0` for client signals).
    pub required_count: u32,
}

impl ReadySync {
    /// Creates a client-originated readiness signal (`ready_count = 0`, `required_count = 0`).
    #[must_use]
    pub fn client_signal(check_id: impl Into<String>, kind: ReadySyncKind) -> Self {
        Self {
            check_id: check_id.into(),
            kind,
            ready_count: 0,
            required_count: 0,
        }
    }

    /// Creates a server-originated barrier status/progress update.
    #[must_use]
    pub fn status(
        check_id: impl Into<String>,
        kind: ReadySyncKind,
        ready_count: u32,
        required_count: u32,
    ) -> Self {
        Self {
            check_id: check_id.into(),
            kind,
            ready_count,
            required_count,
        }
    }
}

/// Strategy trait isolating the wire encoding of [`ReadySync`] (`31`).
///
/// Provisional (Stardew Valley 1.6.15): isolates `ReadySync` wire framing (`PENDING_CAPTURE`);
/// requires live verification Gate L1.
pub trait ReadySyncCodec {
    /// Encodes a [`ReadySync`] payload into `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] if `check_id` exceeds configured string limits.
    fn encode_payload(
        &self,
        message: &ReadySync,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError>;

    /// Decodes a [`ReadySync`] payload from `reader`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] on truncated, invalid UTF-8, or oversized inputs.
    fn decode_payload(&self, reader: &mut BinaryReader<'_>) -> Result<ReadySync, PacketError>;

    /// Encodes into an [`OutgoingMessage`] with [`MessageType::ReadySync`].
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`ReadySyncCodec::encode_payload`].
    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &ReadySync,
    ) -> Result<OutgoingMessage, PacketError>;

    /// Decodes from an [`OutgoingMessage`], verifying [`MessageType::ReadySync`].
    ///
    /// # Errors
    ///
    /// Returns [`PacketError::UnexpectedMessageType`] or any payload decoding error.
    fn decode_envelope(&self, envelope: &OutgoingMessage) -> Result<ReadySync, PacketError>;
}

/// Default `PROVISIONAL` Stardew Valley 1.6.15 codec for [`ReadySync`] (`31`).
///
/// Provisional (Stardew Valley 1.6.15): encodes `.NET String check_id` + `u8 kind` +
/// `u32 LE ready_count` + `u32 LE required_count`; requires live verification Gate L1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvisionalV16ReadySyncCodec {
    limits: PacketLimits,
}

impl ProvisionalV16ReadySyncCodec {
    /// Creates a codec with [`PacketLimits::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a codec enforcing custom [`PacketLimits`].
    #[must_use]
    pub const fn with_limits(limits: PacketLimits) -> Self {
        Self { limits }
    }

    /// Returns the active [`PacketLimits`].
    #[must_use]
    pub const fn limits(&self) -> PacketLimits {
        self.limits
    }
}

impl ReadySyncCodec for ProvisionalV16ReadySyncCodec {
    fn encode_payload(
        &self,
        message: &ReadySync,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError> {
        let mut bounded = BinaryWriter::with_limits(cap_binary_limits(
            writer.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        ));
        bounded.write_str(&message.check_id)?;
        bounded.write_u8(message.kind.to_wire());
        bounded.write_u32(message.ready_count);
        bounded.write_u32(message.required_count);
        writer.write_bytes(bounded.as_slice());
        Ok(())
    }

    fn decode_payload(&self, reader: &mut BinaryReader<'_>) -> Result<ReadySync, PacketError> {
        let binary_limits = cap_binary_limits(
            reader.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        let mut bounded = BinaryReader::with_limits(reader.as_slice(), binary_limits);
        let check_id = bounded.read_string()?;
        let kind = ReadySyncKind::from_wire(bounded.read_u8()?);
        let ready_count = bounded.read_u32()?;
        let required_count = bounded.read_u32()?;
        reader.advance(bounded.position());
        Ok(ReadySync {
            check_id,
            kind,
            ready_count,
            required_count,
        })
    }

    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &ReadySync,
    ) -> Result<OutgoingMessage, PacketError> {
        let mut writer = BinaryWriter::with_limits(
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        self.encode_payload(message, &mut writer)?;
        Ok(OutgoingMessage::new(
            MessageType::ReadySync,
            source_farmer_id,
            writer.into_bytes(),
        ))
    }

    fn decode_envelope(&self, envelope: &OutgoingMessage) -> Result<ReadySync, PacketError> {
        if envelope.message_type != MessageType::ReadySync {
            return Err(PacketError::UnexpectedMessageType {
                expected: MessageType::ReadySync,
                actual: envelope.message_type,
            });
        }
        let mut reader = BinaryReader::with_limits(
            &envelope.payload,
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        let decoded = self.decode_payload(&mut reader)?;
        reader.ensure_empty()?;
        Ok(decoded)
    }
}

/// Server-to-client day-transition start packet (`MessageType::StartNewDaySync = 30`).
///
/// Provisional (Stardew Valley 1.6.15): exact wire payload (including whether vanilla sends an
/// empty body or epoch/metadata fields) is `PENDING_CAPTURE` and isolated behind
/// [`StartNewDaySyncCodec`]; requires live verification Gate L1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartNewDaySync {
    /// Monotonic barrier transition epoch assigned by the server to fence stale acknowledgements.
    pub day_epoch: u64,
    /// `true` if triggered by `02:00` pass-out timeout rather than sleep quorum.
    pub forced_pass_out: bool,
    /// Server wait deadline hint in virtual milliseconds before AFK participants are skipped.
    pub wait_timeout_ms: u32,
    /// Optional opaque trailing payload reserved for extra 1.6.15 fields discovered in Gate L1.
    pub payload: Bytes,
}

impl StartNewDaySync {
    /// Creates a [`StartNewDaySync`] packet with an empty extension payload.
    #[must_use]
    pub const fn new(day_epoch: u64, forced_pass_out: bool, wait_timeout_ms: u32) -> Self {
        Self {
            day_epoch,
            forced_pass_out,
            wait_timeout_ms,
            payload: Bytes::new(),
        }
    }

    /// Attaches an opaque extension payload to this [`StartNewDaySync`] packet.
    #[must_use]
    pub fn with_payload(mut self, payload: impl Into<Bytes>) -> Self {
        self.payload = payload.into();
        self
    }
}

/// Strategy trait isolating the wire encoding of [`StartNewDaySync`] (`30`).
///
/// Provisional (Stardew Valley 1.6.15): isolates `StartNewDaySync` wire framing
/// (`PENDING_CAPTURE`); requires live verification Gate L1.
pub trait StartNewDaySyncCodec {
    /// Encodes a [`StartNewDaySync`] payload into `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] if the serialized payload exceeds configured limits.
    fn encode_payload(
        &self,
        message: &StartNewDaySync,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError>;

    /// Decodes a [`StartNewDaySync`] payload from `reader`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] on truncated or oversized inputs.
    fn decode_payload(&self, reader: &mut BinaryReader<'_>)
    -> Result<StartNewDaySync, PacketError>;

    /// Encodes into an [`OutgoingMessage`] with [`MessageType::StartNewDaySync`].
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`StartNewDaySyncCodec::encode_payload`].
    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &StartNewDaySync,
    ) -> Result<OutgoingMessage, PacketError>;

    /// Decodes from an [`OutgoingMessage`], verifying [`MessageType::StartNewDaySync`].
    ///
    /// # Errors
    ///
    /// Returns [`PacketError::UnexpectedMessageType`] or any payload decoding error.
    fn decode_envelope(&self, envelope: &OutgoingMessage) -> Result<StartNewDaySync, PacketError>;
}

/// Default `PROVISIONAL` Stardew Valley 1.6.15 codec for [`StartNewDaySync`] (`30`).
///
/// Provisional (Stardew Valley 1.6.15): encodes `u64 LE day_epoch` + `bool forced_pass_out` +
/// `u32 LE wait_timeout_ms` + `WriteSkippable payload` while enforcing
/// [`PacketLimits::max_raw_payload_bytes`]; requires live verification Gate L1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvisionalV16StartNewDaySyncCodec {
    limits: PacketLimits,
}

impl ProvisionalV16StartNewDaySyncCodec {
    /// Creates a codec with [`PacketLimits::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a codec enforcing custom [`PacketLimits`].
    #[must_use]
    pub const fn with_limits(limits: PacketLimits) -> Self {
        Self { limits }
    }

    /// Returns the active [`PacketLimits`].
    #[must_use]
    pub const fn limits(&self) -> PacketLimits {
        self.limits
    }
}

impl StartNewDaySyncCodec for ProvisionalV16StartNewDaySyncCodec {
    fn encode_payload(
        &self,
        message: &StartNewDaySync,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError> {
        let max_raw = self.limits.max_raw_payload_bytes();
        if message.payload.len() > max_raw {
            return Err(PacketError::PayloadTooLarge {
                len: message.payload.len(),
                max: max_raw,
            });
        }
        let mut bounded = BinaryWriter::with_limits(cap_binary_limits(
            writer.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        ));
        bounded.write_u64(message.day_epoch);
        bounded.write_bool(message.forced_pass_out);
        bounded.write_u32(message.wait_timeout_ms);
        bounded.write_skippable_bytes(&message.payload)?;
        if bounded.len() > max_raw {
            return Err(PacketError::PayloadTooLarge {
                len: bounded.len(),
                max: max_raw,
            });
        }
        writer.write_bytes(bounded.as_slice());
        Ok(())
    }

    fn decode_payload(
        &self,
        reader: &mut BinaryReader<'_>,
    ) -> Result<StartNewDaySync, PacketError> {
        let binary_limits = cap_binary_limits(
            reader.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        let mut bounded = BinaryReader::with_limits(reader.as_slice(), binary_limits);
        let day_epoch = bounded.read_u64()?;
        let forced_pass_out = bounded.read_bool()?;
        let wait_timeout_ms = bounded.read_u32()?;
        let payload_slice = bounded.read_skippable_slice()?;
        let max_raw = self.limits.max_raw_payload_bytes();
        if bounded.position() > max_raw || payload_slice.len() > max_raw {
            return Err(PacketError::PayloadTooLarge {
                len: bounded.position().max(payload_slice.len()),
                max: max_raw,
            });
        }
        let payload = Bytes::copy_from_slice(payload_slice);
        reader.advance(bounded.position());
        Ok(StartNewDaySync {
            day_epoch,
            forced_pass_out,
            wait_timeout_ms,
            payload,
        })
    }

    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &StartNewDaySync,
    ) -> Result<OutgoingMessage, PacketError> {
        let mut writer = BinaryWriter::with_limits(
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        self.encode_payload(message, &mut writer)?;
        Ok(OutgoingMessage::new(
            MessageType::StartNewDaySync,
            source_farmer_id,
            writer.into_bytes(),
        ))
    }

    fn decode_envelope(&self, envelope: &OutgoingMessage) -> Result<StartNewDaySync, PacketError> {
        if envelope.message_type != MessageType::StartNewDaySync {
            return Err(PacketError::UnexpectedMessageType {
                expected: MessageType::StartNewDaySync,
                actual: envelope.message_type,
            });
        }
        let max_raw = self.limits.max_raw_payload_bytes();
        if envelope.payload.len() > max_raw {
            return Err(PacketError::PayloadTooLarge {
                len: envelope.payload.len(),
                max: max_raw,
            });
        }
        let mut reader = BinaryReader::with_limits(
            &envelope.payload,
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        let decoded = self.decode_payload(&mut reader)?;
        reader.ensure_empty()?;
        Ok(decoded)
    }
}

/// Day-transition acknowledgement / release packet (`MessageType::NewDaySync = 14`).
///
/// Sent by clients to confirm overnight screen/save completion for `day_epoch`, and broadcast by
/// the server when releasing all online players into `06:00` of the new day.
///
/// Provisional (Stardew Valley 1.6.15): exact wire layout is `PENDING_CAPTURE` and isolated behind
/// [`NewDaySyncCodec`]; requires live verification Gate L1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDaySync {
    /// Barrier epoch matching [`StartNewDaySync::day_epoch`] (`0` allowed as wildcard client ACK).
    pub day_epoch: u64,
    /// Target calendar year (`0` on minimal client ACKs).
    pub year: i32,
    /// Target calendar season.
    pub season: Season,
    /// Target day of season (`1..=28`, or `0` on minimal client ACKs).
    pub day_of_month: i32,
    /// Weather flag (`isRaining`) for the new day.
    pub is_raining: bool,
    /// Optional opaque trailing payload reserved for extra 1.6.15 fields discovered in Gate L1.
    pub payload: Bytes,
}

impl NewDaySync {
    /// Creates a minimal client-to-server barrier acknowledgement for `day_epoch`.
    #[must_use]
    pub const fn client_ack(day_epoch: u64) -> Self {
        Self {
            day_epoch,
            year: 0,
            season: Season::Spring,
            day_of_month: 0,
            is_raining: false,
            payload: Bytes::new(),
        }
    }

    /// Creates a server-to-client new-day release packet carrying the authoritative next morning
    /// date and weather.
    #[must_use]
    pub const fn release(
        day_epoch: u64,
        year: i32,
        season: Season,
        day_of_month: i32,
        is_raining: bool,
    ) -> Self {
        Self {
            day_epoch,
            year,
            season,
            day_of_month,
            is_raining,
            payload: Bytes::new(),
        }
    }

    /// Attaches an opaque extension payload to this [`NewDaySync`] packet.
    #[must_use]
    pub fn with_payload(mut self, payload: impl Into<Bytes>) -> Self {
        self.payload = payload.into();
        self
    }
}

/// Strategy trait isolating the wire encoding of [`NewDaySync`] (`14`).
///
/// Provisional (Stardew Valley 1.6.15): isolates `NewDaySync` wire framing (`PENDING_CAPTURE`);
/// requires live verification Gate L1.
pub trait NewDaySyncCodec {
    /// Encodes a [`NewDaySync`] payload into `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] if the serialized payload exceeds configured limits.
    fn encode_payload(
        &self,
        message: &NewDaySync,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError>;

    /// Decodes a [`NewDaySync`] payload from `reader`.
    ///
    /// # Errors
    ///
    /// Returns [`PacketError`] on truncated or oversized inputs.
    fn decode_payload(&self, reader: &mut BinaryReader<'_>) -> Result<NewDaySync, PacketError>;

    /// Encodes into an [`OutgoingMessage`] with [`MessageType::NewDaySync`].
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`NewDaySyncCodec::encode_payload`].
    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &NewDaySync,
    ) -> Result<OutgoingMessage, PacketError>;

    /// Decodes from an [`OutgoingMessage`], verifying [`MessageType::NewDaySync`].
    ///
    /// # Errors
    ///
    /// Returns [`PacketError::UnexpectedMessageType`] or any payload decoding error.
    fn decode_envelope(&self, envelope: &OutgoingMessage) -> Result<NewDaySync, PacketError>;
}

/// Default `PROVISIONAL` Stardew Valley 1.6.15 codec for [`NewDaySync`] (`14`).
///
/// Provisional (Stardew Valley 1.6.15): encodes `u64 LE day_epoch` + `i32 LE year` +
/// `i32 LE season` + `i32 LE day_of_month` + `bool is_raining` + `WriteSkippable payload` while
/// enforcing [`PacketLimits::max_raw_payload_bytes`]; requires live verification Gate L1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvisionalV16NewDaySyncCodec {
    limits: PacketLimits,
}

impl ProvisionalV16NewDaySyncCodec {
    /// Creates a codec with [`PacketLimits::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a codec enforcing custom [`PacketLimits`].
    #[must_use]
    pub const fn with_limits(limits: PacketLimits) -> Self {
        Self { limits }
    }

    /// Returns the active [`PacketLimits`].
    #[must_use]
    pub const fn limits(&self) -> PacketLimits {
        self.limits
    }
}

impl NewDaySyncCodec for ProvisionalV16NewDaySyncCodec {
    fn encode_payload(
        &self,
        message: &NewDaySync,
        writer: &mut BinaryWriter,
    ) -> Result<(), PacketError> {
        let max_raw = self.limits.max_raw_payload_bytes();
        if message.payload.len() > max_raw {
            return Err(PacketError::PayloadTooLarge {
                len: message.payload.len(),
                max: max_raw,
            });
        }
        let mut bounded = BinaryWriter::with_limits(cap_binary_limits(
            writer.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        ));
        bounded.write_u64(message.day_epoch);
        bounded.write_i32(message.year);
        bounded.write_i32(message.season.to_wire());
        bounded.write_i32(message.day_of_month);
        bounded.write_bool(message.is_raining);
        bounded.write_skippable_bytes(&message.payload)?;
        if bounded.len() > max_raw {
            return Err(PacketError::PayloadTooLarge {
                len: bounded.len(),
                max: max_raw,
            });
        }
        writer.write_bytes(bounded.as_slice());
        Ok(())
    }

    fn decode_payload(&self, reader: &mut BinaryReader<'_>) -> Result<NewDaySync, PacketError> {
        let binary_limits = cap_binary_limits(
            reader.limits(),
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        let mut bounded = BinaryReader::with_limits(reader.as_slice(), binary_limits);
        let day_epoch = bounded.read_u64()?;
        let year = bounded.read_i32()?;
        let season = Season::from_wire(bounded.read_i32()?);
        let day_of_month = bounded.read_i32()?;
        let is_raining = bounded.read_bool()?;
        let payload_slice = bounded.read_skippable_slice()?;
        let max_raw = self.limits.max_raw_payload_bytes();
        if bounded.position() > max_raw || payload_slice.len() > max_raw {
            return Err(PacketError::PayloadTooLarge {
                len: bounded.position().max(payload_slice.len()),
                max: max_raw,
            });
        }
        let payload = Bytes::copy_from_slice(payload_slice);
        reader.advance(bounded.position());
        Ok(NewDaySync {
            day_epoch,
            year,
            season,
            day_of_month,
            is_raining,
            payload,
        })
    }

    fn encode_envelope(
        &self,
        source_farmer_id: i64,
        message: &NewDaySync,
    ) -> Result<OutgoingMessage, PacketError> {
        let mut writer = BinaryWriter::with_limits(
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        self.encode_payload(message, &mut writer)?;
        Ok(OutgoingMessage::new(
            MessageType::NewDaySync,
            source_farmer_id,
            writer.into_bytes(),
        ))
    }

    fn decode_envelope(&self, envelope: &OutgoingMessage) -> Result<NewDaySync, PacketError> {
        if envelope.message_type != MessageType::NewDaySync {
            return Err(PacketError::UnexpectedMessageType {
                expected: MessageType::NewDaySync,
                actual: envelope.message_type,
            });
        }
        let max_raw = self.limits.max_raw_payload_bytes();
        if envelope.payload.len() > max_raw {
            return Err(PacketError::PayloadTooLarge {
                len: envelope.payload.len(),
                max: max_raw,
            });
        }
        let mut reader = BinaryReader::with_limits(
            &envelope.payload,
            self.limits
                .binary_limits_for_strings(self.limits.max_string_bytes()),
        );
        let decoded = self.decode_payload(&mut reader)?;
        reader.ensure_empty()?;
        Ok(decoded)
    }
}

/// Bundled `PROVISIONAL` Stardew Valley 1.6.15 codecs for the day-transition barrier protocol
/// (`StartNewDaySync (30)`, `ReadySync (31)`, and `NewDaySync (14)`).
///
/// Provisional (Stardew Valley 1.6.15): isolates all three day-barrier wire adapters so `Gate L1`
/// updates stay localized inside `sdv-protocol`; requires live verification Gate L1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DaySyncCodecs {
    /// `StartNewDaySync (30)` codec.
    pub start_new_day_sync: ProvisionalV16StartNewDaySyncCodec,
    /// `ReadySync (31)` codec.
    pub ready_sync: ProvisionalV16ReadySyncCodec,
    /// `NewDaySync (14)` codec.
    pub new_day_sync: ProvisionalV16NewDaySyncCodec,
}

impl DaySyncCodecs {
    /// Creates a [`DaySyncCodecs`] bundle with [`PacketLimits::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`DaySyncCodecs`] bundle applying shared [`PacketLimits`] to all three codecs.
    #[must_use]
    pub const fn with_limits(limits: PacketLimits) -> Self {
        Self {
            start_new_day_sync: ProvisionalV16StartNewDaySyncCodec::with_limits(limits),
            ready_sync: ProvisionalV16ReadySyncCodec::with_limits(limits),
            new_day_sync: ProvisionalV16NewDaySyncCodec::with_limits(limits),
        }
    }
}
