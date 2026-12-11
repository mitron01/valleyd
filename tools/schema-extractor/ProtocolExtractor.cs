using System.Globalization;
using System.Reflection;

namespace Valleyd.SchemaExtractor;

/// <summary>
/// Orchestrates clean-room protocol metadata extraction from a local <c>Stardew Valley.dll</c>
/// using <see cref="MetadataLoadContext"/> and emits a <see cref="ProtocolSchemaDocument"/>.
/// </summary>
public static class ProtocolExtractor
{
    public static readonly IReadOnlyList<string> DefaultNetFieldTypes =
    [
        "StardewValley.Character",
        "StardewValley.Farmer",
        "StardewValley.GameLocation",
        "StardewValley.Network.NetWorldState",
        "StardewValley.FarmerTeam",
        "StardewValley.Network.NetMutex",
        "StardewValley.Object",
        "StardewValley.Objects.Chest",
        "StardewValley.Network.NetPosition",
    ];

    public static ProtocolSchemaDocument Extract(
        string gameDir,
        string assemblyPath,
        IReadOnlyList<string>? extraTypes = null)
    {
        using var loaded = LoadedGameContext.Open(gameDir, assemblyPath);
        var warnings = new List<string>();

        var source = ExtractSourceInfo(loaded, warnings);
        var lidgren = ExtractLidgrenInfo(loaded, warnings);
        var multiplayer = ExtractMultiplayerInfo(loaded, warnings);
        var compression = ExtractNetCompressionInfo(loaded, warnings);
        var netFields = ExtractNetFieldsSchemas(loaded, extraTypes ?? [], warnings);

        warnings.AddRange(loaded.Warnings);

        return new ProtocolSchemaDocument(
            SchemaVersion: ProtocolSchemaDocument.CurrentSchemaVersion,
            ExtractorVersion: ProtocolSchemaDocument.CurrentExtractorVersion,
            ExtractedAtUtc: DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            Source: source,
            Lidgren: lidgren,
            Multiplayer: multiplayer,
            NetCompression: compression,
            NetFields: netFields,
            Diagnostics: new DiagnosticsInfo(warnings, loaded.AssembliesLoaded));
    }

    private static SourceInfo ExtractSourceInfo(LoadedGameContext loaded, List<string> warnings)
    {
        var asmName = loaded.MainAssembly.GetName();
        var targetFramework = ReadTargetFrameworkAttribute(loaded.MainAssembly);

        var game1 = loaded.FindType("StardewValley.Game1");
        var gameVersion = game1 is not null
            ? ReadStringField(game1, "version", loaded)?.Value
            : null;

        string? protocolVersion = null;
        string? protocolSource = null;
        var multiplayer = loaded.FindType("StardewValley.Multiplayer");
        if (multiplayer is not null)
        {
            var found = ReadStringField(multiplayer, "protocolVersion", loaded);
            if (found is not null)
            {
                protocolVersion = found.Value.Value;
                protocolSource = $"{multiplayer.FullName}.protocolVersion ({found.Value.Source})";
            }
        }

        if (protocolVersion is null && gameVersion is not null)
        {
            protocolVersion = gameVersion;
            protocolSource = "fallback:StardewValley.Game1.version";
            warnings.Add("Multiplayer.protocolVersion was not found; fell back to Game1.version.");
        }
        else if (protocolVersion is null)
        {
            warnings.Add("Neither Multiplayer.protocolVersion nor Game1.version could be resolved.");
        }

        return new SourceInfo(
            AssemblyName: asmName.Name ?? "Stardew Valley",
            AssemblyVersion: asmName.Version?.ToString(),
            TargetFramework: targetFramework,
            GameVersion: gameVersion,
            ProtocolVersion: protocolVersion,
            ProtocolVersionSource: protocolSource);
    }

    private static LidgrenInfo ExtractLidgrenInfo(LoadedGameContext loaded, List<string> warnings)
    {
        if (loaded.LidgrenAssembly is null)
        {
            warnings.Add("Lidgren.Network.dll was not found in --game-dir; NetMessageType enum skipped.");
            return new LidgrenInfo(AssemblyFound: false, AssemblyVersion: null, NetMessageTypes: []);
        }

        var version = loaded.LidgrenAssembly.GetName().Version?.ToString();
        var enumType = loaded.LidgrenAssembly.GetType("Lidgren.Network.NetMessageType", throwOnError: false);
        if (enumType is null)
        {
            warnings.Add("Lidgren.Network.dll loaded, but Lidgren.Network.NetMessageType was not found.");
            return new LidgrenInfo(AssemblyFound: true, AssemblyVersion: version, NetMessageTypes: []);
        }

        return new LidgrenInfo(
            AssemblyFound: true,
            AssemblyVersion: version,
            NetMessageTypes: ExtractEnumEntries(enumType));
    }

    private static MultiplayerInfo ExtractMultiplayerInfo(LoadedGameContext loaded, List<string> warnings)
    {
        var multiplayer = loaded.FindType("StardewValley.Multiplayer");
        if (multiplayer is null)
        {
            warnings.Add("Type StardewValley.Multiplayer was not found in the main assembly.");
        }

        var constants = multiplayer is not null
            ? ExtractIntegerConstants(multiplayer, loaded)
            : [];

        var langEnum = loaded.FindType("StardewValley.LocalizedContentManager+LanguageCode")
            ?? loaded.FindType("LanguageCode");
        var languageCodes = langEnum is not null && langEnum.IsEnum
            ? ExtractEnumEntries(langEnum)
            : [];

        if (languageCodes.Count == 0)
        {
            warnings.Add("LocalizedContentManager+LanguageCode enum was not found.");
        }

        return new MultiplayerInfo(
            TypeName: multiplayer?.FullName,
            Constants: constants,
            LanguageCodes: languageCodes);
    }

    private static NetCompressionInfo ExtractNetCompressionInfo(LoadedGameContext loaded, List<string> warnings)
    {
        var programType = loaded.FindType("StardewValley.Program");
        var field = programType?.GetField(
            "netCompression",
            BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);

        if (programType is null || field is null)
        {
            warnings.Add("Static field StardewValley.Program.netCompression was not found.");
            return new NetCompressionInfo(null, null, null, null, []);
        }

        var declaredType = TypeFormatting.SafeGetFieldType(field);
        var assignedConcrete = IlStackAnalyzer.ExtractAssignedConcreteType(programType, field.Name, loaded);

        var implTypes = FindCompressionImplementations(loaded, declaredType, assignedConcrete);
        var implementations = implTypes
            .OrderBy(t => t.FullName, StringComparer.Ordinal)
            .Select(t => BuildCompressionImplementation(t, loaded))
            .ToList();

        return new NetCompressionInfo(
            FieldOwner: programType.FullName,
            FieldName: field.Name,
            DeclaredType: declaredType is not null ? TypeFormatting.FormatTypeName(declaredType) : null,
            AssignedConcreteType: assignedConcrete,
            Implementations: implementations);
    }

    private static List<Type> FindCompressionImplementations(
        LoadedGameContext loaded,
        Type? declaredType,
        string? assignedConcreteName)
    {
        var found = new Dictionary<string, Type>(StringComparer.Ordinal);
        var targetName = declaredType?.FullName;

        foreach (var type in loaded.GetAllSearchTypes())
        {
            if (type.IsInterface || type.IsAbstract)
            {
                continue;
            }

            var matchesConcrete = assignedConcreteName is not null
                && string.Equals(type.FullName, assignedConcreteName, StringComparison.Ordinal);
            var matchesDirect = targetName is not null
                && string.Equals(type.FullName, targetName, StringComparison.Ordinal);
            var matchesInterface = targetName is not null
                && TypeFormatting.SafeGetInterfaces(type).Any(i => string.Equals(i.FullName, targetName, StringComparison.Ordinal));
            var matchesBase = targetName is not null && InheritsFrom(type, targetName);

            if ((matchesConcrete || matchesDirect || matchesInterface || matchesBase)
                && type.FullName is not null)
            {
                found[type.FullName] = type;
            }
        }

        return [.. found.Values];
    }

    private static CompressionImplementationInfo BuildCompressionImplementation(
        Type implType,
        LoadedGameContext loaded)
    {
        var interfaces = TypeFormatting.SafeGetInterfaces(implType)
            .Select(TypeFormatting.FormatTypeName)
            .OrderBy(s => s, StringComparer.Ordinal)
            .ToList();

        var constants = ExtractIntegerConstants(implType, loaded);

        var methods = implType
            .GetMethods(BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly)
            .Where(m => !m.IsSpecialName)
            .Select(m => IlStackAnalyzer.ExtractMethodSummary(m, loaded))
            .OrderBy(m => m.Name, StringComparer.Ordinal)
            .ThenBy(m => m.Signature, StringComparer.Ordinal)
            .ToList();

        var baseType = TypeFormatting.SafeGetBaseType(implType);
        return new CompressionImplementationInfo(
            TypeName: TypeFormatting.FormatTypeName(implType),
            BaseType: baseType is not null ? TypeFormatting.FormatTypeName(baseType) : null,
            Interfaces: interfaces,
            Constants: constants,
            Methods: methods);
    }

    private static List<NetFieldsTypeSchema> ExtractNetFieldsSchemas(
        LoadedGameContext loaded,
        IReadOnlyList<string> extraTypes,
        List<string> globalWarnings)
    {
        var requested = new List<string>(DefaultNetFieldTypes);
        foreach (var extra in extraTypes)
        {
            if (!requested.Contains(extra, StringComparer.Ordinal))
            {
                requested.Add(extra);
            }
        }

        var schemas = new List<NetFieldsTypeSchema>();
        var processed = new HashSet<string>(StringComparer.Ordinal);

        foreach (var typeName in requested)
        {
            var type = loaded.FindType(typeName);
            if (type is null)
            {
                globalWarnings.Add($"Requested NetFields type '{typeName}' was not found.");
                continue;
            }

            var canonicalName = TypeFormatting.FormatTypeName(type);
            if (!processed.Add(canonicalName))
            {
                continue;
            }

            schemas.Add(BuildNetFieldsTypeSchema(type, loaded));
        }

        return schemas;
    }

    private static NetFieldsTypeSchema BuildNetFieldsTypeSchema(Type type, LoadedGameContext loaded)
    {
        var netFieldsMember = FindNetFieldsMemberName(type);
        var extraction = IlStackAnalyzer.ExtractNetFieldsRegistrations(type, loaded);
        var declared = CollectDeclaredNetFields(type);

        var warnings = new List<string>(extraction.Warnings);
        var registeredMembers = new HashSet<string>(
            extraction.RegisteredFields
                .Where(f => !string.IsNullOrWhiteSpace(f.MemberName))
                .Select(f => f.MemberName!),
            StringComparer.Ordinal);

        foreach (var decl in declared)
        {
            if (!registeredMembers.Contains(decl.MemberName)
                && !registeredMembers.Any(m => m.StartsWith(decl.MemberName + ".", StringComparison.Ordinal)))
            {
                warnings.Add(
                    $"Declared Net field '{decl.DeclaringType}.{decl.MemberName}' ({decl.NetType}) was not observed in registeredFields.");
            }
        }

        var baseType = TypeFormatting.SafeGetBaseType(type);
        return new NetFieldsTypeSchema(
            TypeName: TypeFormatting.FormatTypeName(type),
            BaseType: baseType is not null ? TypeFormatting.FormatTypeName(baseType) : null,
            NetFieldsMember: netFieldsMember,
            ExtractionMethod: extraction.ExtractionMethod,
            InheritanceChain: extraction.InheritanceChain,
            RegisteredFields: extraction.RegisteredFields,
            DeclaredNetFields: declared,
            Warnings: warnings);
    }

    private static string? FindNetFieldsMemberName(Type type)
    {
        const BindingFlags flags = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;
        for (var cur = type; cur is not null; cur = TypeFormatting.SafeGetBaseType(cur))
        {
            if (cur.GetProperties(flags).Any(p => string.Equals(p.Name, "NetFields", StringComparison.Ordinal)))
            {
                return "NetFields";
            }
            if (cur.GetFields(flags).Any(f => string.Equals(f.Name, "NetFields", StringComparison.Ordinal)))
            {
                return "NetFields";
            }
        }

        const BindingFlags allFlags = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
        var prop = type.GetProperties(allFlags)
            .FirstOrDefault(p => string.Equals(
                TypeFormatting.SafeGetPropertyType(p)?.Name,
                "NetFields",
                StringComparison.Ordinal));
        return prop?.Name;
    }

    private static List<DeclaredNetFieldInfo> CollectDeclaredNetFields(Type type)
    {
        var items = new List<DeclaredNetFieldInfo>();
        for (var cur = type;
            cur is not null && !string.Equals(cur.FullName, "System.Object", StringComparison.Ordinal);
            cur = TypeFormatting.SafeGetBaseType(cur))
        {
            var fields = cur.GetFields(
                BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly);
            foreach (var field in fields)
            {
                if (field.Name.Contains("k__BackingField", StringComparison.Ordinal))
                {
                    continue;
                }

                var fieldType = TypeFormatting.SafeGetFieldType(field);
                if (fieldType is null)
                {
                    continue;
                }
                if (string.Equals(fieldType.Name, "NetFields", StringComparison.Ordinal))
                {
                    continue;
                }
                if (!IsNetSerializableType(fieldType))
                {
                    continue;
                }

                items.Add(new DeclaredNetFieldInfo(
                    MemberName: field.Name,
                    DeclaringType: TypeFormatting.FormatTypeName(cur),
                    NetType: TypeFormatting.FormatTypeName(fieldType),
                    ValueType: TypeFormatting.ExtractNetValueType(fieldType)));
            }
        }

        return items
            .OrderBy(f => f.DeclaringType, StringComparer.Ordinal)
            .ThenBy(f => f.MemberName, StringComparer.Ordinal)
            .ToList();
    }

    private static bool IsNetSerializableType(Type type)
    {
        if (TypeFormatting.SafeGetInterfaces(type).Any(i => string.Equals(i.Name, "INetSerializable", StringComparison.Ordinal)))
        {
            return true;
        }

        return type.Namespace is not null
            && type.Namespace.StartsWith("Netcode", StringComparison.Ordinal)
            && !string.Equals(type.Name, "NetFields", StringComparison.Ordinal);
    }

    private static List<ConstantEntry> ExtractIntegerConstants(Type type, LoadedGameContext loaded)
    {
        var entries = new Dictionary<string, ConstantEntry>(StringComparer.Ordinal);
        var fields = type.GetFields(
            BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly);

        foreach (var field in fields)
        {
            if (!field.IsLiteral || field.IsInitOnly)
            {
                continue;
            }

            object? raw;
            try
            {
                raw = field.GetRawConstantValue();
            }
            catch (InvalidOperationException)
            {
                continue;
            }

            if (raw is char or string or bool or float or double or decimal)
            {
                continue;
            }

            if (TypeFormatting.TryConvertToInt64(raw, out var numericValue))
            {
                var fieldType = TypeFormatting.SafeGetFieldType(field);
                entries[field.Name] = new ConstantEntry(
                    field.Name,
                    numericValue,
                    fieldType is not null ? TypeFormatting.FormatTypeName(fieldType) : "<unresolved>",
                    "literal");
            }
        }

        foreach (var (name, (val, clrType)) in IlStackAnalyzer.ExtractStaticIntInits(type, loaded))
        {
            entries.TryAdd(name, new ConstantEntry(name, val, clrType, "static_init_il"));
        }

        return entries.Values
            .OrderBy(c => c.Value)
            .ThenBy(c => c.Name, StringComparer.Ordinal)
            .ToList();
    }

    private static List<EnumEntry> ExtractEnumEntries(Type enumType)
    {
        var entries = new List<EnumEntry>();
        var fields = enumType.GetFields(BindingFlags.Static | BindingFlags.Public | BindingFlags.DeclaredOnly);
        foreach (var field in fields)
        {
            if (!field.IsLiteral)
            {
                continue;
            }

            object? raw;
            try
            {
                raw = field.GetRawConstantValue();
            }
            catch (InvalidOperationException)
            {
                continue;
            }

            if (TypeFormatting.TryConvertToInt64(raw, out var value))
            {
                entries.Add(new EnumEntry(field.Name, value));
            }
        }

        return entries
            .OrderBy(e => e.Value)
            .ThenBy(e => e.Name, StringComparer.Ordinal)
            .ToList();
    }

    private static (string Value, string Source)? ReadStringField(
        Type type,
        string fieldName,
        LoadedGameContext loaded)
    {
        var field = type.GetField(
            fieldName,
            BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly);
        if (field is not null && field.IsLiteral)
        {
            try
            {
                if (field.GetRawConstantValue() is string literal)
                {
                    return (literal, "literal");
                }
            }
            catch (InvalidOperationException)
            {
                // Fall through to .cctor IL scan.
            }
        }

        var staticInits = IlStackAnalyzer.ExtractStaticStringInits(type, loaded);
        return staticInits.TryGetValue(fieldName, out var ilValue)
            ? (ilValue, "static_init_il")
            : null;
    }

    private static string? ReadTargetFrameworkAttribute(Assembly assembly)
    {
        IList<CustomAttributeData> attrs;
        try
        {
            attrs = assembly.GetCustomAttributesData();
        }
        catch (Exception ex) when (TypeFormatting.IsMetadataResolutionError(ex))
        {
            return null;
        }

        foreach (var attr in attrs)
        {
            try
            {
                if (string.Equals(
                        attr.AttributeType.FullName,
                        "System.Runtime.Versioning.TargetFrameworkAttribute",
                        StringComparison.Ordinal)
                    && attr.ConstructorArguments.Count > 0
                    && attr.ConstructorArguments[0].Value is string tfm)
                {
                    return tfm;
                }
            }
            catch (Exception ex) when (TypeFormatting.IsMetadataResolutionError(ex))
            {
                // Skip individual attributes referencing missing assemblies.
            }
        }

        return null;
    }

    private static bool InheritsFrom(Type type, string baseFullName)
    {
        for (var cur = TypeFormatting.SafeGetBaseType(type); cur is not null; cur = TypeFormatting.SafeGetBaseType(cur))
        {
            if (string.Equals(cur.FullName, baseFullName, StringComparison.Ordinal))
            {
                return true;
            }
        }
        return false;
    }
}
