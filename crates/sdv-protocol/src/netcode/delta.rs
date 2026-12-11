//! Schema-driven `NetFields` `BitArray` delta model and isolated wire codec.
//!
//! Provisional (Stardew Valley 1.6.15): wire `BitArray` prefix strategy and per-field framing are
//! `PENDING_CAPTURE` and isolated behind [`NetFieldsDeltaCodec`]; requires live verification
//! Gate L1.

use bytes::Bytes;

use crate::binary::{BinaryLimits, BinaryReader, BinaryWriter, BitArray, BitArrayLengthEncoding};
use crate::packets::cap_binary_limits;
use crate::schema::{FieldResolution, NetFieldEntry, NetFieldsTypeSchema, ProtocolSchema};

use super::{NetcodeError, NetcodeLimits};

/// Wire kind inferred for a single [`NetFieldEntry`] from [`ProtocolSchema`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetFieldKind {
    /// `Netcode.NetBool` (`bool`, 1 byte).
    Bool,
    /// `Netcode.NetByte` (`u8`, 1 byte).
    Byte,
    /// `Netcode.NetInt` / `NetIntDelta` / `NetEnum<T>` (`i32` LE).
    Int32,
    /// `Netcode.NetLong` (`i64` LE).
    Int64,
    /// `Netcode.NetFloat` (`f32` LE).
    Float32,
    /// `Netcode.NetDouble` (`f64` LE).
    Float64,
    /// `Netcode.NetString` (`.NET` 7-bit length-prefixed UTF-8 string).
    String,
    /// `Netcode.NetVector2` (two `f32` LE coordinates).
    Vector2,
    /// `Netcode.NetPoint` (two `i32` LE coordinates).
    Point,
    /// `Netcode.NetColor` (packed `u32` LE RGBA).
    Color,
    /// Nested `NetFields` type resolved in the active [`ProtocolSchema`].
    NestedFields {
        /// Fully qualified CLR type name of the nested `NetFields` schema.
        type_name: String,
    },
    /// Unmodeled, complex (`NetRef`/`NetList`/`NetDictionary`), or unresolved field preserved
    /// losslessly as opaque bytes.
    Opaque,
}

impl NetFieldKind {
    /// Infers the [`NetFieldKind`] for a schema [`NetFieldEntry`] using `schema` to resolve nested
    /// `NetFields` types (including `schema-extractor` `NestedField` entries whose `net_type` is
    /// `"Netcode.NetFields"`).
    #[must_use]
    pub fn from_entry(entry: &NetFieldEntry, schema: &ProtocolSchema) -> Self {
        Self::resolve_entry(None, entry, schema)
    }

    /// Infers the [`NetFieldKind`] for a [`NetFieldEntry`] inside its owning
    /// [`NetFieldsTypeSchema`], resolving `Netcode.NetFields` nested registrations against both
    /// `declared_net_fields` (root member before `.`) and `entry.declaring_type`.
    #[must_use]
    pub fn from_entry_in_type(
        owner: &NetFieldsTypeSchema,
        entry: &NetFieldEntry,
        schema: &ProtocolSchema,
    ) -> Self {
        Self::resolve_entry(Some(owner), entry, schema)
    }

    fn resolve_entry(
        owner: Option<&NetFieldsTypeSchema>,
        entry: &NetFieldEntry,
        schema: &ProtocolSchema,
    ) -> Self {
        if entry.resolution == FieldResolution::Unresolved {
            return Self::Opaque;
        }
        let Some(net_type) = entry.net_type.as_deref() else {
            return Self::Opaque;
        };

        if let Some(nested) = schema.net_fields_type(net_type) {
            return Self::NestedFields {
                type_name: nested.type_name.clone(),
            };
        }

        let short = net_type
            .split('<')
            .next()
            .unwrap_or(net_type)
            .rsplit(['.', '+'])
            .next()
            .unwrap_or(net_type);

        if short == "NetFields" {
            if let Some(target_type) = resolve_nested_net_fields_type(owner, entry, schema) {
                return Self::NestedFields {
                    type_name: target_type,
                };
            }
            return Self::Opaque;
        }

        match short {
            "NetBool" => Self::Bool,
            "NetByte" => Self::Byte,
            "NetInt" | "NetIntDelta" | "NetEnum" => Self::Int32,
            "NetLong" => Self::Int64,
            "NetFloat" => Self::Float32,
            "NetDouble" => Self::Float64,
            "NetString" => Self::String,
            "NetVector2" => Self::Vector2,
            "NetPoint" => Self::Point,
            "NetColor" => Self::Color,
            _ => Self::Opaque,
        }
    }
}

fn resolve_nested_net_fields_type(
    owner: Option<&NetFieldsTypeSchema>,
    entry: &NetFieldEntry,
    schema: &ProtocolSchema,
) -> Option<String> {
    let segment_count = entry
        .member_name
        .as_deref()
        .map_or(0, |path| path.split('.').count());

    // For direct 2-segment nested paths (e.g. `position.NetFields`), consult `declared_net_fields`
    // first so interface-typed `declaringType` (e.g. `INetObject`) still resolves cleanly.
    // Prefer the declaration owned by `entry.source_method`'s declaring class when base/derived
    // classes shadow a private field name.
    if segment_count == 2
        && let Some(owner_schema) = owner
        && let Some(member_path) = entry.member_name.as_deref()
        && let Some(root_member) = member_path.split('.').next()
    {
        let source_owner = entry
            .source_method
            .rsplit_once('.')
            .map(|(declaring, _)| declaring);
        let matched_decl = source_owner
            .and_then(|src_ty| {
                owner_schema
                    .declared_net_fields
                    .iter()
                    .find(|decl| decl.member_name == root_member && decl.declaring_type == src_ty)
            })
            .or_else(|| {
                owner_schema
                    .declared_net_fields
                    .iter()
                    .find(|decl| decl.member_name == root_member)
            });
        if let Some(declared) = matched_decl
            && let Some(target) = schema.find_net_fields_type(&declared.net_type)
        {
            return Some(target.type_name.clone());
        }
    }

    // For multi-segment chains (`a.b.NetFields`) or when `declared_net_fields` has no entry
    // (e.g. auto-properties), rely directly on the target `entry.declaring_type`.
    if let Some(declaring) = entry.declaring_type.as_deref()
        && owner.is_none_or(|o| o.type_name != declaring)
        && let Some(target) = schema.net_fields_type(declaring)
    {
        return Some(target.type_name.clone());
    }

    None
}

/// Typed value carried for a single dirty field inside a [`NetFieldsDelta`].
#[derive(Debug, Clone, PartialEq)]
pub enum NetFieldValue {
    /// Boolean value (`NetBool`).
    Bool(bool),
    /// Unsigned byte (`NetByte`).
    Byte(u8),
    /// Signed 32-bit integer (`NetInt`, `NetIntDelta`, `NetEnum`).
    Int32(i32),
    /// Signed 64-bit integer (`NetLong`).
    Int64(i64),
    /// IEEE-754 32-bit float (`NetFloat`).
    Float32(f32),
    /// IEEE-754 64-bit float (`NetDouble`).
    Float64(f64),
    /// UTF-8 string (`NetString`).
    String(String),
    /// 2D floating-point vector (`NetVector2`).
    Vector2 {
        /// Horizontal coordinate.
        x: f32,
        /// Vertical coordinate.
        y: f32,
    },
    /// 2D integer grid point (`NetPoint`).
    Point {
        /// Horizontal grid coordinate.
        x: i32,
        /// Vertical grid coordinate.
        y: i32,
    },
    /// Packed RGBA color (`NetColor`).
    Color(u32),
    /// Nested `NetFields` delta.
    Nested(Box<NetFieldsDelta>),
    /// Lossless raw bytes for unmodeled, complex, or unresolved `Net*` fields.
    Opaque(Bytes),
}

impl NetFieldValue {
    /// Returns a stable diagnostic label for this value variant.
    #[must_use]
    pub const fn variant_name(&self) -> &'static str {
        match self {
            Self::Bool(_) => "Bool",
            Self::Byte(_) => "Byte",
            Self::Int32(_) => "Int32",
            Self::Int64(_) => "Int64",
            Self::Float32(_) => "Float32",
            Self::Float64(_) => "Float64",
            Self::String(_) => "String",
            Self::Vector2 { .. } => "Vector2",
            Self::Point { .. } => "Point",
            Self::Color(_) => "Color",
            Self::Nested(_) => "Nested",
            Self::Opaque(_) => "Opaque",
        }
    }

    fn matches_kind_in_schema(&self, kind: &NetFieldKind, schema: &ProtocolSchema) -> bool {
        match (self, kind) {
            (Self::Bool(_), NetFieldKind::Bool)
            | (Self::Byte(_), NetFieldKind::Byte)
            | (Self::Int32(_), NetFieldKind::Int32)
            | (Self::Int64(_), NetFieldKind::Int64)
            | (Self::Float32(_), NetFieldKind::Float32)
            | (Self::Float64(_), NetFieldKind::Float64)
            | (Self::String(_), NetFieldKind::String)
            | (Self::Vector2 { .. }, NetFieldKind::Vector2)
            | (Self::Point { .. }, NetFieldKind::Point)
            | (Self::Color(_), NetFieldKind::Color)
            | (Self::Opaque(_), NetFieldKind::Opaque) => true,
            (Self::Nested(inner), NetFieldKind::NestedFields { type_name }) => schema
                .find_net_fields_type(&inner.type_name)
                .is_some_and(|resolved| resolved.type_name == *type_name),
            _ => false,
        }
    }
}

/// Single dirty field update inside a [`NetFieldsDelta`].
#[derive(Debug, Clone, PartialEq)]
pub struct NetFieldChange {
    /// Zero-based `BitArray` index matching [`NetFieldEntry::index`].
    pub index: usize,
    /// Schema field name matching [`NetFieldEntry::name`].
    pub name: String,
    /// Updated field value.
    pub value: NetFieldValue,
}

/// Schema-driven incremental update for a `NetFields` object (e.g. `Farmer`, `GameLocation`,
/// `NetWorldState`, `FarmerTeam`, `NetMutex`).
#[derive(Debug, Clone, PartialEq)]
pub struct NetFieldsDelta {
    /// Fully qualified CLR type name present in [`ProtocolSchema`].
    pub type_name: String,
    /// Dirty field changes in strictly ascending unique [`NetFieldChange::index`] order.
    pub changes: Vec<NetFieldChange>,
}

impl NetFieldsDelta {
    /// Creates an empty delta for `type_name`.
    #[must_use]
    pub fn new(type_name: impl Into<String>) -> Self {
        Self {
            type_name: type_name.into(),
            changes: Vec::new(),
        }
    }

    /// Returns `true` if no fields are marked dirty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// Inserts or replaces a dirty field change by logical schema field name, validating its
    /// [`NetFieldKind`] against `schema` and keeping [`Self::changes`] sorted by ascending index.
    ///
    /// # Errors
    ///
    /// Returns [`NetcodeError::UnknownSchemaType`], [`NetcodeError::UnknownFieldName`], or
    /// [`NetcodeError::FieldTypeMismatch`].
    pub fn set_field(
        &mut self,
        schema: &ProtocolSchema,
        field_name: &str,
        value: NetFieldValue,
    ) -> Result<(), NetcodeError> {
        let type_schema = resolve_type_schema(schema, &self.type_name)?;
        let Some(entry) = type_schema
            .registered_fields
            .iter()
            .find(|f| f.name == field_name)
        else {
            return Err(NetcodeError::UnknownFieldName {
                type_name: self.type_name.clone(),
                field_name: field_name.to_owned(),
            });
        };
        self.insert_validated_entry(schema, type_schema, entry, value)
    }

    /// Inserts or replaces a dirty field change by exact zero-based schema `BitArray` `index`,
    /// avoiding name-shadowing ambiguity across inheritance hierarchies while validating its
    /// [`NetFieldKind`] against `schema`.
    ///
    /// # Errors
    ///
    /// Returns [`NetcodeError::UnknownSchemaType`], [`NetcodeError::FieldIndexOutOfSchema`], or
    /// [`NetcodeError::FieldTypeMismatch`].
    pub fn set_field_by_index(
        &mut self,
        schema: &ProtocolSchema,
        index: usize,
        value: NetFieldValue,
    ) -> Result<(), NetcodeError> {
        let type_schema = resolve_type_schema(schema, &self.type_name)?;
        let Some(entry) = type_schema.registered_fields.get(index) else {
            return Err(NetcodeError::FieldIndexOutOfSchema {
                type_name: self.type_name.clone(),
                index,
                field_count: type_schema.registered_fields.len(),
            });
        };
        self.insert_validated_entry(schema, type_schema, entry, value)
    }

    fn insert_validated_entry(
        &mut self,
        schema: &ProtocolSchema,
        type_schema: &NetFieldsTypeSchema,
        entry: &NetFieldEntry,
        value: NetFieldValue,
    ) -> Result<(), NetcodeError> {
        let expected = NetFieldKind::from_entry_in_type(type_schema, entry, schema);
        if !value.matches_kind_in_schema(&expected, schema) {
            return Err(NetcodeError::FieldTypeMismatch {
                type_name: self.type_name.clone(),
                field_name: entry.name.clone(),
                expected,
                actual: value.variant_name(),
            });
        }

        let change = NetFieldChange {
            index: entry.index,
            name: entry.name.clone(),
            value,
        };
        match self.changes.binary_search_by_key(&entry.index, |c| c.index) {
            Ok(pos) => {
                if let Some(slot) = self.changes.get_mut(pos) {
                    *slot = change;
                }
            }
            Err(pos) => self.changes.insert(pos, change),
        }
        Ok(())
    }

    /// Looks up a dirty field value by schema field name.
    #[must_use]
    pub fn get_by_name(&self, name: &str) -> Option<&NetFieldValue> {
        self.changes
            .iter()
            .find(|c| c.name == name)
            .map(|c| &c.value)
    }

    /// Looks up a dirty field value by bit index.
    #[must_use]
    pub fn get_by_index(&self, index: usize) -> Option<&NetFieldValue> {
        let pos = self
            .changes
            .binary_search_by_key(&index, |c| c.index)
            .ok()?;
        self.changes.get(pos).map(|c| &c.value)
    }
}

/// Strategy controlling how individual dirty fields are framed after the `BitArray` mask.
///
/// Provisional (Stardew Valley 1.6.15): exact per-field `WriteSkippable` framing inside `NetFields`
/// binary deltas is `PENDING_CAPTURE`; requires live verification Gate L1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NetFieldFraming {
    /// Each dirty field value is wrapped in its own `WriteSkippable` block (`i32 LE` length +
    /// field payload), allowing forward-compatible skipping of individual fields.
    #[default]
    SkippablePerField,
    /// Primitive dirty fields are written directly without per-field length prefixes; `Opaque` and
    /// `Nested` values still use `WriteSkippable` framing.
    Direct,
}

/// Wire codec for schema-driven `NetFields` `BitArray` deltas (`FarmerDelta`, `LocationDelta`,
/// `WorldDelta`, `TeamDelta`).
///
/// Provisional (Stardew Valley 1.6.15): exact binary wire framing is `PENDING_CAPTURE`; requires
/// live verification Gate L1.
pub trait NetFieldsDeltaCodec {
    /// Encodes `delta` into `writer` according to `schema`.
    ///
    /// # Errors
    ///
    /// Returns [`NetcodeError`] on schema mismatch, unsorted/duplicate indices, depth/size limit
    /// violations, or binary encoding failure.
    fn encode_delta(
        &self,
        schema: &ProtocolSchema,
        delta: &NetFieldsDelta,
        writer: &mut BinaryWriter,
    ) -> Result<(), NetcodeError>;

    /// Decodes a [`NetFieldsDelta`] for `type_name` from `reader` according to `schema`.
    ///
    /// # Errors
    ///
    /// Returns [`NetcodeError`] on unknown type, out-of-schema dirty bits, depth/size limit
    /// violations, or truncated/malformed input.
    fn decode_delta(
        &self,
        schema: &ProtocolSchema,
        type_name: &str,
        reader: &mut BinaryReader<'_>,
    ) -> Result<NetFieldsDelta, NetcodeError>;

    /// Convenience helper encoding `delta` into standalone [`Bytes`].
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::encode_delta`].
    fn encode_delta_to_bytes(
        &self,
        schema: &ProtocolSchema,
        delta: &NetFieldsDelta,
    ) -> Result<Bytes, NetcodeError> {
        let mut writer = BinaryWriter::new();
        self.encode_delta(schema, delta, &mut writer)?;
        Ok(writer.into_bytes())
    }

    /// Convenience helper decoding a complete `delta` buffer (rejecting trailing bytes).
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::decode_delta`] plus [`crate::binary::BinaryError::TrailingBytes`].
    fn decode_delta_from_bytes(
        &self,
        schema: &ProtocolSchema,
        type_name: &str,
        bytes: &[u8],
    ) -> Result<NetFieldsDelta, NetcodeError> {
        let mut reader = BinaryReader::new(bytes);
        let delta = self.decode_delta(schema, type_name, &mut reader)?;
        reader.ensure_empty()?;
        Ok(delta)
    }
}

/// Configurable `PROVISIONAL` Stardew Valley 1.6.15 [`NetFieldsDeltaCodec`].
///
/// Provisional (Stardew Valley 1.6.15): defaults to [`BitArrayLengthEncoding::ByteCountU8`] and
/// [`NetFieldFraming::SkippablePerField`]; requires live verification Gate L1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvisionalV16NetFieldsDeltaCodec {
    bit_array_encoding: BitArrayLengthEncoding,
    field_framing: NetFieldFraming,
    limits: NetcodeLimits,
}

impl Default for ProvisionalV16NetFieldsDeltaCodec {
    fn default() -> Self {
        Self {
            bit_array_encoding: BitArrayLengthEncoding::ByteCountU8,
            field_framing: NetFieldFraming::SkippablePerField,
            limits: NetcodeLimits::default(),
        }
    }
}

impl ProvisionalV16NetFieldsDeltaCodec {
    /// Creates a codec with default `PROVISIONAL` settings and [`NetcodeLimits::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a codec with explicit `BitArray` length encoding, per-field framing, and limits.
    #[must_use]
    pub const fn with_config(
        bit_array_encoding: BitArrayLengthEncoding,
        field_framing: NetFieldFraming,
        limits: NetcodeLimits,
    ) -> Self {
        Self {
            bit_array_encoding,
            field_framing,
            limits,
        }
    }

    /// Returns the configured [`BitArrayLengthEncoding`].
    #[must_use]
    pub const fn bit_array_encoding(&self) -> BitArrayLengthEncoding {
        self.bit_array_encoding
    }

    /// Returns the configured [`NetFieldFraming`].
    #[must_use]
    pub const fn field_framing(&self) -> NetFieldFraming {
        self.field_framing
    }

    /// Returns the active [`NetcodeLimits`].
    #[must_use]
    pub const fn limits(&self) -> NetcodeLimits {
        self.limits
    }

    fn encode_at_depth(
        &self,
        schema: &ProtocolSchema,
        delta: &NetFieldsDelta,
        writer: &mut BinaryWriter,
        depth: usize,
    ) -> Result<(), NetcodeError> {
        if depth > self.limits.max_nesting_depth() {
            return Err(NetcodeError::NestingDepthExceeded {
                depth,
                max: self.limits.max_nesting_depth(),
            });
        }
        let type_schema = resolve_type_schema(schema, &delta.type_name)?;
        if delta.changes.len() > self.limits.max_changes_per_delta() {
            return Err(NetcodeError::TooManyFieldChanges {
                len: delta.changes.len(),
                max: self.limits.max_changes_per_delta(),
            });
        }

        let field_count = type_schema.registered_fields.len();
        let mut mask = BitArray::new(field_count);
        let mut previous_index: Option<usize> = None;

        for change in &delta.changes {
            if let Some(prev) = previous_index
                && change.index <= prev
            {
                return Err(NetcodeError::UnsortedOrDuplicateFieldIndex {
                    type_name: delta.type_name.clone(),
                    previous: prev,
                    current: change.index,
                });
            }
            previous_index = Some(change.index);

            let Some(entry) = type_schema.registered_fields.get(change.index) else {
                return Err(NetcodeError::FieldIndexOutOfSchema {
                    type_name: delta.type_name.clone(),
                    index: change.index,
                    field_count,
                });
            };
            if !change.name.is_empty() && change.name != entry.name {
                return Err(NetcodeError::FieldNameMismatch {
                    type_name: delta.type_name.clone(),
                    index: change.index,
                    expected: entry.name.clone(),
                    actual: change.name.clone(),
                });
            }
            let expected_kind = NetFieldKind::from_entry_in_type(type_schema, entry, schema);
            if !change.value.matches_kind_in_schema(&expected_kind, schema) {
                return Err(NetcodeError::FieldTypeMismatch {
                    type_name: delta.type_name.clone(),
                    field_name: entry.name.clone(),
                    expected: expected_kind,
                    actual: change.value.variant_name(),
                });
            }
            mask.set(change.index, true)?;
        }

        let binary_limits = cap_binary_limits(writer.limits(), self.limits.to_binary_limits());
        let mut bounded = BinaryWriter::with_limits(binary_limits);
        bounded.write_bit_array_len_prefixed(&mask, self.bit_array_encoding)?;

        for change in &delta.changes {
            self.write_framed_value(schema, &change.value, &mut bounded, depth)?;
        }

        writer.write_bytes(bounded.as_slice());
        Ok(())
    }

    fn write_framed_value(
        &self,
        schema: &ProtocolSchema,
        value: &NetFieldValue,
        writer: &mut BinaryWriter,
        depth: usize,
    ) -> Result<(), NetcodeError> {
        match self.field_framing {
            NetFieldFraming::SkippablePerField => {
                // Opaque and Nested already occupy a single dedicated skippable field block; avoid
                // double-wrapping so `max_opaque_field_bytes` stays exact to the byte.
                match value {
                    NetFieldValue::Opaque(bytes) => {
                        let max = self.limits.max_opaque_field_bytes();
                        if bytes.len() > max {
                            return Err(NetcodeError::OpaqueFieldTooLarge {
                                len: bytes.len(),
                                max,
                            });
                        }
                        writer.write_skippable_bytes(bytes)?;
                    }
                    NetFieldValue::Nested(nested) => {
                        let mut nested_writer = BinaryWriter::with_limits(writer.limits());
                        self.encode_at_depth(schema, nested, &mut nested_writer, depth + 1)?;
                        writer.write_skippable_bytes(nested_writer.as_slice())?;
                    }
                    _ => {
                        let mut field_writer = BinaryWriter::with_limits(writer.limits());
                        self.write_raw_value(schema, value, &mut field_writer, depth)?;
                        writer.write_skippable_bytes(field_writer.as_slice())?;
                    }
                }
                Ok(())
            }
            NetFieldFraming::Direct => self.write_raw_value(schema, value, writer, depth),
        }
    }

    fn write_raw_value(
        &self,
        schema: &ProtocolSchema,
        value: &NetFieldValue,
        writer: &mut BinaryWriter,
        depth: usize,
    ) -> Result<(), NetcodeError> {
        match value {
            NetFieldValue::Bool(v) => writer.write_bool(*v),
            NetFieldValue::Byte(v) => writer.write_u8(*v),
            NetFieldValue::Int32(v) => writer.write_i32(*v),
            NetFieldValue::Int64(v) => writer.write_i64(*v),
            NetFieldValue::Float32(v) => writer.write_f32(*v),
            NetFieldValue::Float64(v) => writer.write_f64(*v),
            NetFieldValue::String(s) => writer.write_str(s)?,
            NetFieldValue::Vector2 { x, y } => {
                writer.write_f32(*x);
                writer.write_f32(*y);
            }
            NetFieldValue::Point { x, y } => {
                writer.write_i32(*x);
                writer.write_i32(*y);
            }
            NetFieldValue::Color(rgba) => writer.write_u32(*rgba),
            NetFieldValue::Nested(nested) => {
                let mut nested_writer = BinaryWriter::with_limits(writer.limits());
                self.encode_at_depth(schema, nested, &mut nested_writer, depth + 1)?;
                writer.write_skippable_bytes(nested_writer.as_slice())?;
            }
            NetFieldValue::Opaque(bytes) => {
                let max = self.limits.max_opaque_field_bytes();
                if bytes.len() > max {
                    return Err(NetcodeError::OpaqueFieldTooLarge {
                        len: bytes.len(),
                        max,
                    });
                }
                writer.write_skippable_bytes(bytes)?;
            }
        }
        Ok(())
    }

    fn decode_at_depth(
        &self,
        schema: &ProtocolSchema,
        type_name: &str,
        reader: &mut BinaryReader<'_>,
        depth: usize,
    ) -> Result<NetFieldsDelta, NetcodeError> {
        if depth > self.limits.max_nesting_depth() {
            return Err(NetcodeError::NestingDepthExceeded {
                depth,
                max: self.limits.max_nesting_depth(),
            });
        }
        let type_schema = resolve_type_schema(schema, type_name)?;
        let field_count = type_schema.registered_fields.len();

        let binary_limits = cap_binary_limits(reader.limits(), self.limits.to_binary_limits());
        let mut bounded = BinaryReader::with_limits(reader.as_slice(), binary_limits);
        let mask = bounded.read_bit_array_len_prefixed(self.bit_array_encoding)?;

        let dirty_count = mask.count_ones();
        if dirty_count > self.limits.max_changes_per_delta() {
            return Err(NetcodeError::TooManyFieldChanges {
                len: dirty_count,
                max: self.limits.max_changes_per_delta(),
            });
        }

        let mut changes = Vec::with_capacity(dirty_count.min(field_count));
        for bit_idx in mask.iter_set_bits() {
            let Some(entry) = type_schema.registered_fields.get(bit_idx) else {
                return Err(NetcodeError::FieldIndexOutOfSchema {
                    type_name: type_schema.type_name.clone(),
                    index: bit_idx,
                    field_count,
                });
            };
            let kind = NetFieldKind::from_entry_in_type(type_schema, entry, schema);
            let value = self.read_framed_value(schema, &kind, &mut bounded, depth)?;
            changes.push(NetFieldChange {
                index: bit_idx,
                name: entry.name.clone(),
                value,
            });
        }

        reader.advance(bounded.position());
        Ok(NetFieldsDelta {
            type_name: type_schema.type_name.clone(),
            changes,
        })
    }

    fn read_framed_value(
        &self,
        schema: &ProtocolSchema,
        kind: &NetFieldKind,
        reader: &mut BinaryReader<'_>,
        depth: usize,
    ) -> Result<NetFieldValue, NetcodeError> {
        match self.field_framing {
            NetFieldFraming::SkippablePerField => match kind {
                NetFieldKind::Opaque => self.read_raw_value(schema, kind, reader, depth),
                NetFieldKind::NestedFields { .. } => {
                    self.read_raw_value(schema, kind, reader, depth)
                }
                _ => {
                    let mut field_reader = reader.read_skippable_reader()?;
                    let value = self.read_raw_value(schema, kind, &mut field_reader, depth)?;
                    field_reader.ensure_empty()?;
                    Ok(value)
                }
            },
            NetFieldFraming::Direct => self.read_raw_value(schema, kind, reader, depth),
        }
    }

    fn read_raw_value(
        &self,
        schema: &ProtocolSchema,
        kind: &NetFieldKind,
        reader: &mut BinaryReader<'_>,
        depth: usize,
    ) -> Result<NetFieldValue, NetcodeError> {
        let value = match kind {
            NetFieldKind::Bool => NetFieldValue::Bool(reader.read_bool()?),
            NetFieldKind::Byte => NetFieldValue::Byte(reader.read_u8()?),
            NetFieldKind::Int32 => NetFieldValue::Int32(reader.read_i32()?),
            NetFieldKind::Int64 => NetFieldValue::Int64(reader.read_i64()?),
            NetFieldKind::Float32 => NetFieldValue::Float32(reader.read_f32()?),
            NetFieldKind::Float64 => NetFieldValue::Float64(reader.read_f64()?),
            NetFieldKind::String => NetFieldValue::String(reader.read_string()?),
            NetFieldKind::Vector2 => {
                let x = reader.read_f32()?;
                let y = reader.read_f32()?;
                NetFieldValue::Vector2 { x, y }
            }
            NetFieldKind::Point => {
                let x = reader.read_i32()?;
                let y = reader.read_i32()?;
                NetFieldValue::Point { x, y }
            }
            NetFieldKind::Color => NetFieldValue::Color(reader.read_u32()?),
            NetFieldKind::NestedFields { type_name } => {
                let mut nested_reader = reader.read_skippable_reader()?;
                let nested =
                    self.decode_at_depth(schema, type_name, &mut nested_reader, depth + 1)?;
                nested_reader.ensure_empty()?;
                NetFieldValue::Nested(Box::new(nested))
            }
            NetFieldKind::Opaque => {
                let slice = reader.read_skippable_slice()?;
                let max = self.limits.max_opaque_field_bytes();
                if slice.len() > max {
                    return Err(NetcodeError::OpaqueFieldTooLarge {
                        len: slice.len(),
                        max,
                    });
                }
                NetFieldValue::Opaque(Bytes::copy_from_slice(slice))
            }
        };
        Ok(value)
    }

    fn binary_limits(&self) -> BinaryLimits {
        self.limits.to_binary_limits()
    }
}

impl NetFieldsDeltaCodec for ProvisionalV16NetFieldsDeltaCodec {
    fn encode_delta(
        &self,
        schema: &ProtocolSchema,
        delta: &NetFieldsDelta,
        writer: &mut BinaryWriter,
    ) -> Result<(), NetcodeError> {
        self.encode_at_depth(schema, delta, writer, 0)
    }

    fn decode_delta(
        &self,
        schema: &ProtocolSchema,
        type_name: &str,
        reader: &mut BinaryReader<'_>,
    ) -> Result<NetFieldsDelta, NetcodeError> {
        self.decode_at_depth(schema, type_name, reader, 0)
    }

    fn encode_delta_to_bytes(
        &self,
        schema: &ProtocolSchema,
        delta: &NetFieldsDelta,
    ) -> Result<Bytes, NetcodeError> {
        let mut writer = BinaryWriter::with_limits(self.binary_limits());
        self.encode_delta(schema, delta, &mut writer)?;
        Ok(writer.into_bytes())
    }

    fn decode_delta_from_bytes(
        &self,
        schema: &ProtocolSchema,
        type_name: &str,
        bytes: &[u8],
    ) -> Result<NetFieldsDelta, NetcodeError> {
        let mut reader = BinaryReader::with_limits(bytes, self.binary_limits());
        let delta = self.decode_delta(schema, type_name, &mut reader)?;
        reader.ensure_empty()?;
        Ok(delta)
    }
}

fn resolve_type_schema<'a>(
    schema: &'a ProtocolSchema,
    type_name: &str,
) -> Result<&'a NetFieldsTypeSchema, NetcodeError> {
    schema
        .find_net_fields_type(type_name)
        .ok_or_else(|| NetcodeError::UnknownSchemaType {
            type_name: type_name.to_owned(),
        })
}
