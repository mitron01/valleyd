//! Stardew Valley 1.6.15 `Netcode` codecs: schema-driven `NetFields` `BitArray` deltas and
//! `NetRoot` XML full-state wrappers (`quick-xml`).
//!
//! Provisional (Stardew Valley 1.6.15): both `NetFields` binary delta wire framing and
//! `NetRoot.WriteFull` XML framing have status `PENDING_CAPTURE` and are isolated behind
//! [`NetFieldsDeltaCodec`] and [`NetRootCodec`]; requires live verification Gate L1.
//!
//! ```
//! use sdv_protocol::netcode::{
//!     NetFieldValue, NetFieldsDelta, NetFieldsDeltaCodec, NetRootCodec, NetRootDocument,
//!     ProvisionalV16NetFieldsDeltaCodec, ProvisionalV16NetRootCodec, XmlElement,
//! };
//! use sdv_protocol::schema::ProtocolSchema;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let schema = ProtocolSchema::synthetic_offline_1_6_15();
//! let mut delta = NetFieldsDelta::new("StardewValley.Network.NetWorldState");
//! delta.set_field(&schema, "year", NetFieldValue::Int32(2))?;
//! delta.set_field(&schema, "timeOfDay", NetFieldValue::Int32(930))?;
//!
//! let delta_codec = ProvisionalV16NetFieldsDeltaCodec::new();
//! let bytes = delta_codec.encode_delta_to_bytes(&schema, &delta)?;
//! let decoded =
//!     delta_codec.decode_delta_from_bytes(&schema, "StardewValley.Network.NetWorldState", &bytes)?;
//! assert_eq!(decoded, delta);
//!
//! let root = NetRootDocument::new(XmlElement::new("Farmer").with_text_child("name", "Иван"));
//! let root_codec = ProvisionalV16NetRootCodec::new();
//! let root_bytes = root_codec.encode_root_to_bytes(&root)?;
//! assert_eq!(root_codec.decode_root_from_bytes(&root_bytes)?, root);
//! # Ok(())
//! # }
//! ```

mod delta;
mod root;
mod xml;

use thiserror::Error;

use crate::binary::{
    BinaryError, BinaryLimits, DEFAULT_MAX_BIT_ARRAY_BYTES, DEFAULT_MAX_SKIPPABLE_BYTES,
};

pub use self::delta::{
    NetFieldChange, NetFieldFraming, NetFieldKind, NetFieldValue, NetFieldsDelta,
    NetFieldsDeltaCodec, ProvisionalV16NetFieldsDeltaCodec,
};
pub use self::root::{
    NetRootCodec, NetRootDocument, NetRootWireFraming, ProvisionalV16NetRootCodec,
};
pub use self::xml::{XmlAttribute, XmlElement, XmlNode, validate_xml_name};

/// Default maximum nesting depth for nested `NetFields` deltas.
pub const DEFAULT_MAX_NETCODE_NESTING_DEPTH: usize = 16;

/// Default maximum dirty field changes accepted in a single `NetFieldsDelta`.
pub const DEFAULT_MAX_CHANGES_PER_DELTA: usize = 1024;

/// Default maximum byte length of an opaque unmodeled `NetFieldValue::Opaque` payload (`256 KiB`).
pub const DEFAULT_MAX_OPAQUE_FIELD_BYTES: usize = 256 * 1024;

/// Default maximum UTF-8 byte length of a `NetString` inside a `NetFieldsDelta` (`64 KiB`).
pub const DEFAULT_MAX_NETCODE_STRING_BYTES: usize = 64 * 1024;

/// Default maximum XML byte length accepted by [`NetRootDocument`] / [`NetRootCodec`] (`2 MiB`).
pub const DEFAULT_MAX_XML_BYTES: usize = 2 * 1024 * 1024;

/// Default maximum element nesting depth in `NetRoot` XML.
pub const DEFAULT_MAX_XML_DEPTH: usize = 64;

/// Default maximum total XML elements parsed or written in a single `NetRootDocument`.
pub const DEFAULT_MAX_XML_ELEMENTS: usize = 100_000;

/// Default maximum attributes allowed on a single XML element.
pub const DEFAULT_MAX_XML_ATTRIBUTES_PER_ELEMENT: usize = 64;

/// Default maximum UTF-8 byte length of a single XML text node (`256 KiB`).
pub const DEFAULT_MAX_XML_TEXT_BYTES: usize = 256 * 1024;

/// Hard anti-OOM and recursion limits enforced by [`NetFieldsDeltaCodec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetcodeLimits {
    max_nesting_depth: usize,
    max_changes_per_delta: usize,
    max_opaque_field_bytes: usize,
    max_string_bytes: usize,
    max_bit_array_bytes: usize,
}

impl Default for NetcodeLimits {
    fn default() -> Self {
        Self {
            max_nesting_depth: DEFAULT_MAX_NETCODE_NESTING_DEPTH,
            max_changes_per_delta: DEFAULT_MAX_CHANGES_PER_DELTA,
            max_opaque_field_bytes: DEFAULT_MAX_OPAQUE_FIELD_BYTES,
            max_string_bytes: DEFAULT_MAX_NETCODE_STRING_BYTES,
            max_bit_array_bytes: DEFAULT_MAX_BIT_ARRAY_BYTES,
        }
    }
}

impl NetcodeLimits {
    /// Returns a copy with an updated maximum nesting depth for nested `NetFields` deltas.
    #[must_use]
    pub const fn with_max_nesting_depth(mut self, max: usize) -> Self {
        self.max_nesting_depth = max;
        self
    }

    /// Returns a copy with an updated maximum field changes per delta.
    #[must_use]
    pub const fn with_max_changes_per_delta(mut self, max: usize) -> Self {
        self.max_changes_per_delta = max;
        self
    }

    /// Returns a copy with an updated maximum opaque field payload size in bytes.
    #[must_use]
    pub const fn with_max_opaque_field_bytes(mut self, max: usize) -> Self {
        self.max_opaque_field_bytes = max;
        self
    }

    /// Returns a copy with an updated maximum `NetString` UTF-8 byte length.
    #[must_use]
    pub const fn with_max_string_bytes(mut self, max: usize) -> Self {
        self.max_string_bytes = max;
        self
    }

    /// Returns a copy with an updated maximum `BitArray` backing byte length.
    #[must_use]
    pub const fn with_max_bit_array_bytes(mut self, max: usize) -> Self {
        self.max_bit_array_bytes = max;
        self
    }

    /// Maximum nesting depth for nested `NetFields` deltas.
    #[must_use]
    pub const fn max_nesting_depth(&self) -> usize {
        self.max_nesting_depth
    }

    /// Maximum dirty field changes in a single delta.
    #[must_use]
    pub const fn max_changes_per_delta(&self) -> usize {
        self.max_changes_per_delta
    }

    /// Maximum byte length of an opaque `NetFieldValue::Opaque` payload.
    #[must_use]
    pub const fn max_opaque_field_bytes(&self) -> usize {
        self.max_opaque_field_bytes
    }

    /// Maximum UTF-8 byte length of a `NetString` field.
    #[must_use]
    pub const fn max_string_bytes(&self) -> usize {
        self.max_string_bytes
    }

    /// Maximum backing byte length of a `BitArray` mask.
    #[must_use]
    pub const fn max_bit_array_bytes(&self) -> usize {
        self.max_bit_array_bytes
    }

    pub(crate) fn to_binary_limits(self) -> BinaryLimits {
        let min_skippable_for_string = self
            .max_string_bytes
            .saturating_add(crate::binary::MAX_7BIT_ENCODED_INT_LEN);
        // Keep container-level skippable headroom (`DEFAULT_MAX_SKIPPABLE_BYTES`) so nested
        // `NetFields` blocks are never choked by a tight single-field `max_opaque_field_bytes`;
        // `Opaque` fields enforce `max_opaque_field_bytes` directly before copying.
        let container_skippable_cap = DEFAULT_MAX_SKIPPABLE_BYTES
            .max(self.max_opaque_field_bytes)
            .max(min_skippable_for_string);
        BinaryLimits::default()
            .with_max_string_bytes(self.max_string_bytes)
            .with_max_skippable_bytes(container_skippable_cap)
            .with_max_bit_array_bytes(self.max_bit_array_bytes)
    }
}

/// Hard anti-OOM and anti-DoS limits enforced when parsing or serializing `NetRoot` XML.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlLimits {
    max_xml_bytes: usize,
    max_depth: usize,
    max_elements: usize,
    max_attributes_per_element: usize,
    max_text_bytes: usize,
}

impl Default for XmlLimits {
    fn default() -> Self {
        Self {
            max_xml_bytes: DEFAULT_MAX_XML_BYTES,
            max_depth: DEFAULT_MAX_XML_DEPTH,
            max_elements: DEFAULT_MAX_XML_ELEMENTS,
            max_attributes_per_element: DEFAULT_MAX_XML_ATTRIBUTES_PER_ELEMENT,
            max_text_bytes: DEFAULT_MAX_XML_TEXT_BYTES,
        }
    }
}

impl XmlLimits {
    /// Returns a copy with an updated maximum serialized XML byte length.
    #[must_use]
    pub const fn with_max_xml_bytes(mut self, max: usize) -> Self {
        self.max_xml_bytes = max;
        self
    }

    /// Returns a copy with an updated maximum element nesting depth.
    #[must_use]
    pub const fn with_max_depth(mut self, max: usize) -> Self {
        self.max_depth = max;
        self
    }

    /// Returns a copy with an updated maximum total element count.
    #[must_use]
    pub const fn with_max_elements(mut self, max: usize) -> Self {
        self.max_elements = max;
        self
    }

    /// Returns a copy with an updated maximum attributes per element.
    #[must_use]
    pub const fn with_max_attributes_per_element(mut self, max: usize) -> Self {
        self.max_attributes_per_element = max;
        self
    }

    /// Returns a copy with an updated maximum text node byte length.
    #[must_use]
    pub const fn with_max_text_bytes(mut self, max: usize) -> Self {
        self.max_text_bytes = max;
        self
    }

    /// Maximum allowed UTF-8 XML payload size in bytes.
    #[must_use]
    pub const fn max_xml_bytes(&self) -> usize {
        self.max_xml_bytes
    }

    /// Maximum allowed element nesting depth.
    #[must_use]
    pub const fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// Maximum allowed total XML elements in one document.
    #[must_use]
    pub const fn max_elements(&self) -> usize {
        self.max_elements
    }

    /// Maximum allowed attributes on a single element.
    #[must_use]
    pub const fn max_attributes_per_element(&self) -> usize {
        self.max_attributes_per_element
    }

    /// Maximum allowed UTF-8 byte length of a single text node.
    #[must_use]
    pub const fn max_text_bytes(&self) -> usize {
        self.max_text_bytes
    }

    pub(crate) fn to_binary_limits(self) -> BinaryLimits {
        BinaryLimits::default()
            .with_max_string_bytes(self.max_xml_bytes)
            .with_max_skippable_bytes(self.max_xml_bytes)
            .with_max_bytes_slice(self.max_xml_bytes)
    }
}

/// Errors produced when encoding or decoding `NetFields` deltas or `NetRoot` XML payloads.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum NetcodeError {
    /// Underlying `.NET` binary primitive read/write error.
    #[error(transparent)]
    Binary(#[from] BinaryError),

    /// Target `NetFields` CLR type was not present in the active [`crate::schema::ProtocolSchema`].
    #[error("unknown NetFields schema type `{type_name}`")]
    UnknownSchemaType {
        /// Requested CLR type name.
        type_name: String,
    },

    /// A `BitArray` bit or field change index fell outside `0..field_count`.
    #[error(
        "field index {index} out of bounds for `{type_name}` (schema has {field_count} fields)"
    )]
    FieldIndexOutOfSchema {
        /// Target CLR type name.
        type_name: String,
        /// Out-of-range bit/field index.
        index: usize,
        /// Total registered fields in the schema for `type_name`.
        field_count: usize,
    },

    /// Named field did not exist in the schema definition for `type_name`.
    #[error("unknown field `{field_name}` on NetFields schema type `{type_name}`")]
    UnknownFieldName {
        /// Target CLR type name.
        type_name: String,
        /// Requested field name.
        field_name: String,
    },

    /// Field changes in a [`NetFieldsDelta`] were not strictly ascending by unique index.
    #[error(
        "NetFields delta for `{type_name}` has unsorted or duplicate field index {current} after {previous}"
    )]
    UnsortedOrDuplicateFieldIndex {
        /// Target CLR type name.
        type_name: String,
        /// Previous change index.
        previous: usize,
        /// Current non-ascending or duplicate change index.
        current: usize,
    },

    /// Explicit field change name disagreed with the schema entry at `index`.
    #[error(
        "field name mismatch on `{type_name}`[{index}]: schema expects `{expected}`, got `{actual}`"
    )]
    FieldNameMismatch {
        /// Target CLR type name.
        type_name: String,
        /// Field bit index.
        index: usize,
        /// Schema field name.
        expected: String,
        /// Caller-supplied field name.
        actual: String,
    },

    /// Field value variant did not match the schema field's [`NetFieldKind`].
    #[error(
        "field type mismatch on `{type_name}.{field_name}`: expected {expected:?}, got {actual}"
    )]
    FieldTypeMismatch {
        /// Target CLR type name.
        type_name: String,
        /// Field name.
        field_name: String,
        /// Expected kind inferred from `ProtocolSchema`.
        expected: NetFieldKind,
        /// Variant name actually supplied.
        actual: &'static str,
    },

    /// Number of field changes exceeded [`NetcodeLimits::max_changes_per_delta`].
    #[error("NetFields delta contains {len} field changes, exceeding maximum {max}")]
    TooManyFieldChanges {
        /// Actual change count.
        len: usize,
        /// Maximum permitted change count.
        max: usize,
    },

    /// Nested `NetFields` recursion exceeded [`NetcodeLimits::max_nesting_depth`].
    #[error("NetFields nesting depth {depth} exceeds maximum {max}")]
    NestingDepthExceeded {
        /// Observed nesting depth.
        depth: usize,
        /// Maximum permitted nesting depth.
        max: usize,
    },

    /// An opaque field payload exceeded [`NetcodeLimits::max_opaque_field_bytes`].
    #[error("opaque NetField payload length {len} exceeds maximum {max} bytes")]
    OpaqueFieldTooLarge {
        /// Actual byte length.
        len: usize,
        /// Maximum permitted byte length.
        max: usize,
    },

    /// XML payload exceeded [`XmlLimits::max_xml_bytes`].
    #[error("NetRoot XML size {len} exceeds maximum {max} bytes")]
    XmlTooLarge {
        /// Actual byte length.
        len: usize,
        /// Maximum permitted XML byte length.
        max: usize,
    },

    /// XML element nesting exceeded [`XmlLimits::max_depth`].
    #[error("NetRoot XML depth {depth} exceeds maximum {max}")]
    XmlDepthExceeded {
        /// Observed element depth.
        depth: usize,
        /// Maximum permitted depth.
        max: usize,
    },

    /// XML document contained more elements than [`XmlLimits::max_elements`].
    #[error("NetRoot XML element count {count} exceeds maximum {max}")]
    XmlTooManyElements {
        /// Observed element count.
        count: usize,
        /// Maximum permitted element count.
        max: usize,
    },

    /// Single XML element had more attributes than [`XmlLimits::max_attributes_per_element`].
    #[error("NetRoot XML element has {count} attributes, exceeding maximum {max}")]
    XmlTooManyAttributes {
        /// Observed attribute count.
        count: usize,
        /// Maximum permitted attributes per element.
        max: usize,
    },

    /// Single XML text node exceeded [`XmlLimits::max_text_bytes`].
    #[error("NetRoot XML text length {len} exceeds maximum {max} bytes")]
    XmlTextTooLarge {
        /// Actual text byte length.
        len: usize,
        /// Maximum permitted text byte length.
        max: usize,
    },

    /// `<!DOCTYPE ...>` declaration encountered (strictly rejected to prevent XXE/entity attacks).
    #[error("NetRoot XML <!DOCTYPE> declarations are forbidden")]
    XmlDocTypeForbidden,

    /// Unrecognized XML entity reference encountered.
    #[error("NetRoot XML contains unsupported entity reference `&{entity};`")]
    XmlUnknownEntity {
        /// Entity name without `&` and `;`.
        entity: String,
    },

    /// Element or attribute name was not a valid XML name token.
    #[error("invalid XML name `{name}`")]
    XmlInvalidName {
        /// Invalid XML tag or attribute name.
        name: String,
    },

    /// Malformed XML syntax, mismatched tags, or unclosed elements.
    #[error("malformed NetRoot XML: {message}")]
    XmlMalformed {
        /// Diagnostic error description.
        message: String,
    },

    /// XML document did not contain a root element.
    #[error("NetRoot XML document contains no root element")]
    XmlMissingRoot,

    /// XML document contained more than one root element.
    #[error("NetRoot XML document contains multiple root elements")]
    XmlMultipleRoots,

    /// XML bytes were not valid UTF-8.
    #[error("NetRoot XML is not valid UTF-8: {0}")]
    XmlInvalidUtf8(#[from] std::str::Utf8Error),
}
