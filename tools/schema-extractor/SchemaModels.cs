using System.Text.Json;
using System.Text.Json.Serialization;

namespace Valleyd.SchemaExtractor;

/// <summary>
/// Declarative protocol schema document (<c>schemaVersion = 1</c>) aligned with
/// <c>tools/schema-extractor/schema/protocol-schema.v1.json</c> and <c>crates/sdv-protocol</c>.
/// </summary>
public sealed record ProtocolSchemaDocument(
    int SchemaVersion,
    string ExtractorVersion,
    string ExtractedAtUtc,
    SourceInfo Source,
    LidgrenInfo Lidgren,
    MultiplayerInfo Multiplayer,
    NetCompressionInfo NetCompression,
    IReadOnlyList<NetFieldsTypeSchema> NetFields,
    DiagnosticsInfo Diagnostics)
{
    public const int CurrentSchemaVersion = 1;
    public const string CurrentExtractorVersion = "0.1.0";
}

public sealed record SourceInfo(
    string AssemblyName,
    string? AssemblyVersion,
    string? TargetFramework,
    string? GameVersion,
    string? ProtocolVersion,
    string? ProtocolVersionSource);

public sealed record LidgrenInfo(
    bool AssemblyFound,
    string? AssemblyVersion,
    IReadOnlyList<EnumEntry> NetMessageTypes);

public sealed record MultiplayerInfo(
    string? TypeName,
    IReadOnlyList<ConstantEntry> Constants,
    IReadOnlyList<EnumEntry> LanguageCodes);

public sealed record NetCompressionInfo(
    string? FieldOwner,
    string? FieldName,
    string? DeclaredType,
    string? AssignedConcreteType,
    IReadOnlyList<CompressionImplementationInfo> Implementations);

public sealed record CompressionImplementationInfo(
    string TypeName,
    string? BaseType,
    IReadOnlyList<string> Interfaces,
    IReadOnlyList<ConstantEntry> Constants,
    IReadOnlyList<CompressionMethodInfo> Methods);

public sealed record CompressionMethodInfo(
    string Name,
    string Signature,
    IReadOnlyList<string> CalledMembers,
    IReadOnlyList<long> IntLiterals,
    IReadOnlyList<string> StringLiterals);

public sealed record NetFieldsTypeSchema(
    string TypeName,
    string? BaseType,
    string? NetFieldsMember,
    string ExtractionMethod,
    IReadOnlyList<string> InheritanceChain,
    IReadOnlyList<NetFieldEntry> RegisteredFields,
    IReadOnlyList<DeclaredNetFieldInfo> DeclaredNetFields,
    IReadOnlyList<string> Warnings);

public sealed record NetFieldEntry(
    int Index,
    string Name,
    string? MemberName,
    string? DeclaringType,
    string? NetType,
    string? ValueType,
    string Resolution,
    string SourceMethod);

public sealed record DeclaredNetFieldInfo(
    string MemberName,
    string DeclaringType,
    string NetType,
    string? ValueType);

public sealed record ConstantEntry(
    string Name,
    long Value,
    string ClrType,
    string Source);

public sealed record EnumEntry(
    string Name,
    long Value);

public sealed record DiagnosticsInfo(
    IReadOnlyList<string> Warnings,
    int AssembliesLoaded);

public static class SchemaJson
{
    public static JsonSerializerOptions CreateOptions(bool indented) => new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = indented,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
    };

    public static string Serialize(ProtocolSchemaDocument document, bool indented = true) =>
        JsonSerializer.Serialize(document, CreateOptions(indented));
}
