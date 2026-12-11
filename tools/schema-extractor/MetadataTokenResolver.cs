using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;

namespace Valleyd.SchemaExtractor;

/// <summary>
/// Resolved CIL member metadata safe under <see cref="MetadataLoadContext"/> where
/// <c>Module.ResolveMember</c> / <c>Module.ResolveString</c> are unsupported and third-party
/// assemblies (MonoGame, xTile, Steamworks) may be absent.
/// </summary>
internal sealed record ResolvedMember(
    string DeclaringTypeName,
    string MemberName,
    bool IsField,
    bool IsConstructor,
    bool IsStatic,
    int ParameterCount,
    bool ReturnsVoid,
    MemberInfo? ClrMember);

/// <summary>
/// Resolves ECMA-335 metadata tokens (UserString, TypeDef/Ref, FieldDef, MethodDef, MemberRef,
/// MethodSpec) directly from PE metadata tables without throwing on missing external assemblies.
/// </summary>
internal sealed class AssemblyTokenResolver : IDisposable
{
    private readonly FileStream _stream;
    private readonly PEReader _peReader;
    private readonly MetadataReader _reader;
    private readonly Dictionary<int, MemberInfo> _localTokenMap;
    private readonly LoadedGameContext _gameContext;

    public AssemblyTokenResolver(Assembly assembly, LoadedGameContext gameContext)
    {
        _gameContext = gameContext;
        _stream = File.OpenRead(assembly.Location);
        try
        {
            _peReader = new PEReader(_stream);
            _reader = _peReader.GetMetadataReader();
            _localTokenMap = BuildLocalTokenMap(assembly, gameContext);
        }
        catch
        {
            _peReader?.Dispose();
            _stream.Dispose();
            throw;
        }
    }

    public string? ResolveUserString(int token)
    {
        try
        {
            var handle = MetadataTokens.Handle(token);
            if (handle.Kind != HandleKind.UserString)
            {
                return null;
            }
            return _reader.GetUserString((UserStringHandle)handle);
        }
        catch (Exception ex) when (ex is BadImageFormatException or ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    public ResolvedMember? ResolveMember(int token)
    {
        try
        {
            var handle = MetadataTokens.EntityHandle(token);
            return ResolveEntityHandle(handle);
        }
        catch (Exception ex) when (
            ex is BadImageFormatException or ArgumentOutOfRangeException
            || TypeFormatting.IsMetadataResolutionError(ex))
        {
            return null;
        }
    }

    private ResolvedMember? ResolveEntityHandle(EntityHandle handle)
    {
        if (handle.IsNil)
        {
            return null;
        }

        return handle.Kind switch
        {
            HandleKind.FieldDefinition => ResolveFieldDefinition((FieldDefinitionHandle)handle),
            HandleKind.MethodDefinition => ResolveMethodDefinition((MethodDefinitionHandle)handle),
            HandleKind.MethodSpecification => ResolveMethodSpec((MethodSpecificationHandle)handle),
            HandleKind.MemberReference => ResolveMemberReference((MemberReferenceHandle)handle),
            HandleKind.TypeReference => ResolveTypeReference((TypeReferenceHandle)handle),
            HandleKind.TypeDefinition => ResolveTypeDefinition((TypeDefinitionHandle)handle),
            HandleKind.TypeSpecification => new ResolvedMember(
                FormatTypeSpecification((TypeSpecificationHandle)handle),
                "<TypeSpec>",
                false,
                false,
                true,
                0,
                true,
                null),
            _ => null,
        };
    }

    private ResolvedMember ResolveFieldDefinition(FieldDefinitionHandle handle)
    {
        var fd = _reader.GetFieldDefinition(handle);
        var name = _reader.GetString(fd.Name);
        var isStatic = (fd.Attributes & FieldAttributes.Static) != 0;
        var token = MetadataTokens.GetToken(handle);
        _localTokenMap.TryGetValue(token, out var clrMember);
        var declaringType = clrMember?.DeclaringType is not null
            ? TypeFormatting.FormatTypeName(clrMember.DeclaringType)
            : FormatTypeDefinition(fd.GetDeclaringType());

        return new ResolvedMember(
            declaringType,
            name,
            IsField: true,
            IsConstructor: false,
            IsStatic: isStatic,
            ParameterCount: 0,
            ReturnsVoid: false,
            ClrMember: clrMember);
    }

    private ResolvedMember ResolveMethodDefinition(MethodDefinitionHandle handle)
    {
        var md = _reader.GetMethodDefinition(handle);
        var name = _reader.GetString(md.Name);
        var isStatic = (md.Attributes & MethodAttributes.Static) != 0;
        var isCtor = string.Equals(name, ".ctor", StringComparison.Ordinal)
            || string.Equals(name, ".cctor", StringComparison.Ordinal);
        // Decode signature directly from PE blob so missing external parameter/return types never throw.
        var (_, paramCount, returnsVoid) = DecodeMethodSignature(md.Signature);

        var token = MetadataTokens.GetToken(handle);
        _localTokenMap.TryGetValue(token, out var clrMember);
        var declaringType = clrMember?.DeclaringType is not null
            ? TypeFormatting.FormatTypeName(clrMember.DeclaringType)
            : FormatTypeDefinition(md.GetDeclaringType());

        return new ResolvedMember(
            declaringType,
            name,
            IsField: false,
            IsConstructor: isCtor,
            IsStatic: isStatic,
            ParameterCount: paramCount,
            ReturnsVoid: isCtor || returnsVoid,
            ClrMember: clrMember);
    }

    private ResolvedMember? ResolveMethodSpec(MethodSpecificationHandle handle)
    {
        var spec = _reader.GetMethodSpecification(handle);
        return ResolveEntityHandle(spec.Method);
    }

    private ResolvedMember ResolveMemberReference(MemberReferenceHandle handle)
    {
        var mr = _reader.GetMemberReference(handle);
        var memberName = _reader.GetString(mr.Name);
        var parentTypeName = FormatEntityTypeName(mr.Parent);
        var kind = mr.GetKind();

        if (kind == MemberReferenceKind.Field)
        {
            var clrField = TryResolveClrField(parentTypeName, memberName);
            return new ResolvedMember(
                parentTypeName,
                memberName,
                IsField: true,
                IsConstructor: false,
                IsStatic: clrField?.IsStatic ?? false,
                ParameterCount: 0,
                ReturnsVoid: false,
                ClrMember: clrField);
        }

        var (hasThis, paramCount, returnsVoid) = DecodeMethodSignature(mr.Signature);
        var isCtor = string.Equals(memberName, ".ctor", StringComparison.Ordinal)
            || string.Equals(memberName, ".cctor", StringComparison.Ordinal);
        var clrMethod = TryResolveClrMethod(parentTypeName, memberName, paramCount, isCtor);

        return new ResolvedMember(
            parentTypeName,
            memberName,
            IsField: false,
            IsConstructor: isCtor,
            IsStatic: !hasThis,
            ParameterCount: paramCount,
            ReturnsVoid: isCtor || returnsVoid,
            ClrMember: clrMethod);
    }

    private ResolvedMember ResolveTypeReference(TypeReferenceHandle handle)
    {
        var fullName = FormatTypeReference(handle);
        var clrType = _gameContext.FindTypeExact(fullName);
        return new ResolvedMember(fullName, fullName, false, false, true, 0, true, clrType);
    }

    private ResolvedMember ResolveTypeDefinition(TypeDefinitionHandle handle)
    {
        var fullName = FormatTypeDefinition(handle);
        var token = MetadataTokens.GetToken(handle);
        _localTokenMap.TryGetValue(token, out var clrType);
        clrType ??= _gameContext.FindTypeExact(fullName);
        return new ResolvedMember(fullName, fullName, false, false, true, 0, true, clrType);
    }

    private FieldInfo? TryResolveClrField(string declaringTypeName, string fieldName)
    {
        var owner = _gameContext.FindTypeExact(StripGenericArgs(declaringTypeName));
        if (owner is null)
        {
            return null;
        }

        const BindingFlags flags = BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic;
        try
        {
            return owner.GetField(fieldName, flags);
        }
        catch (Exception ex) when (ex is AmbiguousMatchException || TypeFormatting.IsMetadataResolutionError(ex))
        {
            return null;
        }
    }

    private MethodBase? TryResolveClrMethod(
        string declaringTypeName,
        string methodName,
        int paramCount,
        bool isCtor)
    {
        var owner = _gameContext.FindTypeExact(StripGenericArgs(declaringTypeName));
        if (owner is null)
        {
            return null;
        }

        const BindingFlags flags = BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic;
        try
        {
            if (isCtor)
            {
                return owner.GetConstructors(flags)
                    .FirstOrDefault(c => TypeFormatting.SafeGetParameters(c)?.Length == paramCount);
            }

            return owner.GetMethods(flags)
                .FirstOrDefault(m =>
                    string.Equals(m.Name, methodName, StringComparison.Ordinal)
                    && TypeFormatting.SafeGetParameters(m)?.Length == paramCount);
        }
        catch (Exception ex) when (ex is AmbiguousMatchException || TypeFormatting.IsMetadataResolutionError(ex))
        {
            return null;
        }
    }

    private (bool HasThis, int ParamCount, bool ReturnsVoid) DecodeMethodSignature(BlobHandle sigHandle)
    {
        var blob = _reader.GetBlobReader(sigHandle);
        if (blob.RemainingBytes < 3)
        {
            return (true, 0, true);
        }

        var callingConvention = blob.ReadByte();
        var hasThis = (callingConvention & 0x20) != 0;
        var isGeneric = (callingConvention & 0x10) != 0;
        if (isGeneric)
        {
            _ = blob.ReadCompressedInteger();
        }

        var paramCount = blob.ReadCompressedInteger();
        var returnsVoid = false;
        while (blob.RemainingBytes > 0)
        {
            var elemType = blob.ReadByte();
            // Skip custom modifiers (ELEMENT_TYPE_CMOD_REQD = 0x1F, ELEMENT_TYPE_CMOD_OPT = 0x20).
            if (elemType is 0x1F or 0x20)
            {
                _ = blob.ReadCompressedInteger();
                continue;
            }
            returnsVoid = elemType == 0x01;
            break;
        }

        return (hasThis, paramCount, returnsVoid);
    }

    private string FormatEntityTypeName(EntityHandle handle) =>
        handle.Kind switch
        {
            HandleKind.TypeDefinition => FormatTypeDefinition((TypeDefinitionHandle)handle),
            HandleKind.TypeReference => FormatTypeReference((TypeReferenceHandle)handle),
            HandleKind.TypeSpecification => FormatTypeSpecification((TypeSpecificationHandle)handle),
            HandleKind.MethodDefinition => FormatMethodOwner((MethodDefinitionHandle)handle),
            _ => "<unknown>",
        };

    private string FormatMethodOwner(MethodDefinitionHandle handle)
    {
        var md = _reader.GetMethodDefinition(handle);
        return FormatTypeDefinition(md.GetDeclaringType());
    }

    private string FormatTypeDefinition(TypeDefinitionHandle handle)
    {
        if (handle.IsNil)
        {
            return "<global>";
        }

        var td = _reader.GetTypeDefinition(handle);
        var name = _reader.GetString(td.Name);
        var ns = _reader.GetString(td.Namespace);
        var declaring = td.GetDeclaringType();
        if (!declaring.IsNil)
        {
            return $"{FormatTypeDefinition(declaring)}+{name}";
        }
        return string.IsNullOrEmpty(ns) ? name : $"{ns}.{name}";
    }

    private string FormatTypeReference(TypeReferenceHandle handle)
    {
        var tr = _reader.GetTypeReference(handle);
        var name = _reader.GetString(tr.Name);
        var ns = _reader.GetString(tr.Namespace);
        if (tr.ResolutionScope.Kind == HandleKind.TypeReference)
        {
            return $"{FormatTypeReference((TypeReferenceHandle)tr.ResolutionScope)}+{name}";
        }
        return string.IsNullOrEmpty(ns) ? name : $"{ns}.{name}";
    }

    private string FormatTypeSpecification(TypeSpecificationHandle handle)
    {
        var ts = _reader.GetTypeSpecification(handle);
        var blob = _reader.GetBlobReader(ts.Signature);
        if (blob.RemainingBytes < 2)
        {
            return "<TypeSpec>";
        }

        var elem = blob.ReadByte();
        // ELEMENT_TYPE_GENERICINST (0x15) followed by CLASS/VALUETYPE (0x12/0x11) + TypeDefOrRefCodedIndex
        if (elem == 0x15 && blob.RemainingBytes >= 2)
        {
            _ = blob.ReadByte();
            var target = blob.ReadTypeHandle();
            return FormatEntityTypeName(target);
        }

        return "<TypeSpec>";
    }

    private static string StripGenericArgs(string typeName)
    {
        var idx = typeName.IndexOf('<', StringComparison.Ordinal);
        return idx >= 0 ? typeName[..idx] : typeName;
    }

    private static Dictionary<int, MemberInfo> BuildLocalTokenMap(
        Assembly assembly,
        LoadedGameContext gameContext)
    {
        var map = new Dictionary<int, MemberInfo>();
        const BindingFlags allDeclared = BindingFlags.Instance
            | BindingFlags.Static
            | BindingFlags.Public
            | BindingFlags.NonPublic
            | BindingFlags.DeclaredOnly;

        foreach (var type in gameContext.GetTypesSafe(assembly))
        {
            map[type.MetadataToken] = type;
            foreach (var field in SafeGetMembers(() => type.GetFields(allDeclared)))
            {
                map[field.MetadataToken] = field;
            }
            foreach (var ctor in SafeGetMembers(() => type.GetConstructors(allDeclared)))
            {
                map[ctor.MetadataToken] = ctor;
            }
            foreach (var method in SafeGetMembers(() => type.GetMethods(allDeclared)))
            {
                map[method.MetadataToken] = method;
            }
        }

        return map;
    }

    private static T[] SafeGetMembers<T>(Func<T[]> getter)
    {
        try
        {
            return getter();
        }
        catch (Exception ex) when (TypeFormatting.IsMetadataResolutionError(ex))
        {
            return [];
        }
    }

    public void Dispose()
    {
        _peReader.Dispose();
        _stream.Dispose();
    }
}
