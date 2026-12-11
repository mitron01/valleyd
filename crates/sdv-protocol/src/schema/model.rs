//! Serde data model for `ProtocolSchema v1` (`tools/schema-extractor/schema/protocol-schema.v1.json`).

use serde::{Deserialize, Serialize};

/// Declarative `ProtocolSchema v1` JSON document produced by `tools/schema-extractor` or the
/// synthetic offline fallback generator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtocolSchemaDocument {
    /// Schema format version (must equal [`super::SUPPORTED_SCHEMA_VERSION`], currently `1`).
    pub schema_version: u32,
    /// Version identifier of the extractor or generator that emitted this document.
    pub extractor_version: String,
    /// ISO-8601 UTC timestamp describing when this schema was generated.
    pub extracted_at_utc: String,
    /// Source assembly metadata, game version, and protocol version.
    pub source: SourceInfo,
    /// Optional `Lidgren.Network.NetMessageType` enum metadata from `Lidgren.Network.dll`.
    pub lidgren: LidgrenInfo,
    /// `StardewValley.Multiplayer` constants and `LanguageCode` enum values.
    pub multiplayer: MultiplayerInfo,
    /// Metadata for `Program.netCompression` and its concrete implementations.
    pub net_compression: NetCompressionInfo,
    /// Ordered `NetFields` registration schemas for target game types.
    pub net_fields: Vec<NetFieldsTypeSchema>,
    /// Extractor diagnostics and loaded assembly count.
    pub diagnostics: DiagnosticsInfo,
}

/// Metadata identifying the source assembly and extracted protocol version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceInfo {
    /// Assembly simple name (never a local filesystem path).
    pub assembly_name: String,
    /// Optional CLR assembly version string.
    pub assembly_version: Option<String>,
    /// Optional CLR target framework attribute value.
    pub target_framework: Option<String>,
    /// Optional extracted `Game1.version` string (e.g. `"1.6.15"`).
    pub game_version: Option<String>,
    /// Optional extracted `Multiplayer.protocolVersion` string (e.g. `"1.6.15"`).
    pub protocol_version: Option<String>,
    /// Diagnostic description of where `protocol_version` was resolved from.
    pub protocol_version_source: Option<String>,
}

/// Optional `Lidgren.Network.dll` reflection metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LidgrenInfo {
    /// Whether `Lidgren.Network.dll` was present alongside the game assembly.
    pub assembly_found: bool,
    /// Optional `Lidgren.Network` assembly version string.
    pub assembly_version: Option<String>,
    /// Extracted `Lidgren.Network.NetMessageType` enum entries.
    pub net_message_types: Vec<EnumEntry>,
}

/// `StardewValley.Multiplayer` constants and `LocalizedContentManager.LanguageCode` values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MultiplayerInfo {
    /// Fully qualified CLR name of the `Multiplayer` type, if found.
    pub type_name: Option<String>,
    /// Numeric constants and `static readonly` fields declared on `Multiplayer`.
    pub constants: Vec<ConstantEntry>,
    /// `LanguageCode` enum entries (`en`, `ja`, `ru`, ...).
    pub language_codes: Vec<EnumEntry>,
}

/// Reflection summary of `Program.netCompression` and its concrete implementations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetCompressionInfo {
    /// Owning CLR type of the compression field (typically `"StardewValley.Program"`).
    pub field_owner: Option<String>,
    /// Field name (typically `"netCompression"`).
    pub field_name: Option<String>,
    /// Declared CLR field/interface type.
    pub declared_type: Option<String>,
    /// Concrete type observed being assigned during static initialization / `Main`.
    pub assigned_concrete_type: Option<String>,
    /// Discovered concrete implementations of the compression interface.
    pub implementations: Vec<CompressionImplementationInfo>,
}

/// Summary of one concrete `INetCompression` implementation class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompressionImplementationInfo {
    /// Fully qualified CLR type name.
    pub type_name: String,
    /// Optional base CLR type name.
    pub base_type: Option<String>,
    /// Implemented interface names.
    pub interfaces: Vec<String>,
    /// Numeric constants declared on this implementation.
    pub constants: Vec<ConstantEntry>,
    /// Summarized method signatures and IL call/literal metadata.
    pub methods: Vec<CompressionMethodInfo>,
}

/// IL call and literal summary for a single method on a compression implementation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompressionMethodInfo {
    /// Simple method name.
    pub name: String,
    /// Normalized method signature string.
    pub signature: String,
    /// Member names invoked via IL `call` / `callvirt` / `newobj`.
    pub called_members: Vec<String>,
    /// Integer literals observed in the method IL body.
    pub int_literals: Vec<i64>,
    /// String literals observed in the method IL body.
    pub string_literals: Vec<String>,
}

/// Strategy used by `tools/schema-extractor` to derive `registered_fields` order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExtractionMethod {
    /// Extracted via IL analysis of `initNetFields()`.
    #[serde(rename = "il:initNetFields")]
    IlInitNetFields,
    /// Extracted via IL analysis of `.ctor` constructors.
    #[serde(rename = "il:ctor")]
    IlCtor,
    /// No `NetFields` registration calls were discovered.
    #[serde(rename = "none")]
    None,
}

/// How an `AddField` / `AddFields` argument was resolved during IL analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FieldResolution {
    /// Direct CLR field reference (`ldfld`).
    Field,
    /// Chained nested CLR field reference (e.g. `position.NetFields`).
    NestedField,
    /// Property getter call returning a `Net*` field.
    PropertyGetter,
    /// Unresolved argument preserved at its exact `BitArray` index with a warning.
    Unresolved,
}

/// How a [`ConstantEntry`] value was extracted from CLR metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConstantSource {
    /// Compile-time CLR `const` metadata literal.
    #[serde(rename = "literal")]
    Literal,
    /// `static readonly` field initialized in `.cctor` IL.
    #[serde(rename = "static_init_il")]
    StaticInitIl,
}

/// Ordered `NetFields` registration schema for one Stardew Valley CLR type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetFieldsTypeSchema {
    /// Fully qualified CLR type name (e.g. `"StardewValley.Farmer"`).
    pub type_name: String,
    /// Optional base CLR type name.
    pub base_type: Option<String>,
    /// Name of the `NetFields` member on this type (typically `"NetFields"`).
    pub net_fields_member: Option<String>,
    /// Extraction strategy used to populate [`Self::registered_fields`].
    pub extraction_method: ExtractionMethod,
    /// Ordered base-to-derived inheritance chain participating in registration.
    pub inheritance_chain: Vec<String>,
    /// Fields in exact `BitArray` index order (`0..N-1`).
    pub registered_fields: Vec<NetFieldEntry>,
    /// Audit inventory of all `Net*` / `INetSerializable` fields declared on the type hierarchy.
    pub declared_net_fields: Vec<DeclaredNetFieldInfo>,
    /// Per-type extractor warnings.
    pub warnings: Vec<String>,
}

/// Single registered field entry mapped to one bit in a `NetFields` `BitArray` mask.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetFieldEntry {
    /// Exact zero-based bit index in the `NetFields` `BitArray` (`0..N-1`).
    pub index: usize,
    /// Logical field name passed to `AddField` or inferred from the member name.
    pub name: String,
    /// Optional CLR field or property name.
    pub member_name: Option<String>,
    /// Optional declaring CLR class name.
    pub declaring_type: Option<String>,
    /// Optional `Netcode` wrapper CLR type (e.g. `"Netcode.NetInt"`).
    pub net_type: Option<String>,
    /// Optional unwrapped inner value CLR type (e.g. `"System.Int32"`).
    pub value_type: Option<String>,
    /// Resolution classification from IL analysis.
    pub resolution: FieldResolution,
    /// Fully qualified method signature where registration occurred.
    pub source_method: String,
}

/// Audit entry describing a `Net*` field declared on a type (registered or not).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeclaredNetFieldInfo {
    /// CLR field/property name.
    pub member_name: String,
    /// Declaring CLR type name.
    pub declaring_type: String,
    /// `Netcode` wrapper CLR type name.
    pub net_type: String,
    /// Optional unwrapped value type name.
    pub value_type: Option<String>,
}

/// Extracted numeric constant or `static readonly` field entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConstantEntry {
    /// CLR field name.
    pub name: String,
    /// Numeric value.
    pub value: i64,
    /// CLR primitive type name (e.g. `"System.Byte"`, `"System.Int32"`).
    pub clr_type: String,
    /// Metadata extraction source.
    pub source: ConstantSource,
}

/// Extracted CLR enum member name/value pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnumEntry {
    /// Enum variant identifier.
    pub name: String,
    /// Underlying integer discriminant.
    pub value: i64,
}

/// Top-level extraction diagnostics emitted by `tools/schema-extractor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DiagnosticsInfo {
    /// Non-fatal warnings encountered during metadata inspection.
    pub warnings: Vec<String>,
    /// Count of CLR assemblies loaded into `MetadataLoadContext`.
    pub assemblies_loaded: usize,
}
