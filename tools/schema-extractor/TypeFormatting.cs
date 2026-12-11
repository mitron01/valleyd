using System.Globalization;
using System.Reflection;

namespace Valleyd.SchemaExtractor;

/// <summary>
/// Fault-tolerant CLR reflection and formatting helpers safe under <see cref="MetadataLoadContext"/>
/// even when third-party assemblies (MonoGame, xTile, Steamworks) are missing.
/// </summary>
internal static class TypeFormatting
{
    public static Type? SafeGetBaseType(Type type)
    {
        try
        {
            return type.BaseType;
        }
        catch (Exception ex) when (IsMetadataResolutionError(ex))
        {
            return null;
        }
    }

    public static Type? SafeGetFieldType(FieldInfo field)
    {
        try
        {
            return field.FieldType;
        }
        catch (Exception ex) when (IsMetadataResolutionError(ex))
        {
            return null;
        }
    }

    public static Type? SafeGetPropertyType(PropertyInfo property)
    {
        try
        {
            return property.PropertyType;
        }
        catch (Exception ex) when (IsMetadataResolutionError(ex))
        {
            return null;
        }
    }

    public static Type? SafeGetReturnType(MethodInfo method)
    {
        try
        {
            return method.ReturnType;
        }
        catch (Exception ex) when (IsMetadataResolutionError(ex))
        {
            return null;
        }
    }

    public static ParameterInfo[]? SafeGetParameters(MethodBase method)
    {
        try
        {
            return method.GetParameters();
        }
        catch (Exception ex) when (IsMetadataResolutionError(ex))
        {
            return null;
        }
    }

    public static Type[] SafeGetInterfaces(Type type)
    {
        try
        {
            return type.GetInterfaces();
        }
        catch (Exception ex) when (IsMetadataResolutionError(ex))
        {
            return [];
        }
    }

    public static string FormatTypeName(Type type)
    {
        try
        {
            if (type.IsByRef && type.GetElementType() is { } byRefElem)
            {
                return FormatTypeName(byRefElem) + "&";
            }

            if (type.IsArray && type.GetElementType() is { } arrayElem)
            {
                return FormatTypeName(arrayElem) + "[]";
            }

            if (type.IsGenericParameter)
            {
                return type.Name;
            }

            var rawName = type.FullName ?? type.Name;
            if (!type.IsGenericType)
            {
                return rawName;
            }

            var defName = type.GetGenericTypeDefinition().FullName ?? type.Name;
            var tickIdx = defName.IndexOf('`', StringComparison.Ordinal);
            if (tickIdx >= 0)
            {
                defName = defName[..tickIdx];
            }

            var args = string.Join(", ", type.GetGenericArguments().Select(FormatTypeName));
            return $"{defName}<{args}>";
        }
        catch (Exception ex) when (IsMetadataResolutionError(ex))
        {
            return type.FullName ?? type.Name;
        }
    }

    public static string FormatMethodSignature(MethodInfo method)
    {
        var retType = SafeGetReturnType(method);
        var ret = retType is not null ? FormatTypeName(retType) : "<unresolved>";
        var parameters = SafeGetParameters(method);
        var paramList = parameters is not null
            ? string.Join(", ", parameters.Select(p => FormatParameterTypeSafe(p)))
            : "...";
        return $"{ret} {method.Name}({paramList})";
    }

    public static string FormatMethodReference(MethodBase method)
    {
        var owner = method.DeclaringType is not null ? FormatTypeName(method.DeclaringType) : "<global>";
        var parameters = SafeGetParameters(method);
        var paramList = parameters is not null
            ? string.Join(", ", parameters.Select(FormatParameterTypeSafe))
            : "...";
        return $"{owner}.{method.Name}({paramList})";
    }

    public static string? ExtractNetValueType(Type? fieldType)
    {
        if (fieldType is null)
        {
            return null;
        }

        try
        {
            for (var cur = fieldType; cur is not null; cur = SafeGetBaseType(cur))
            {
                if (!cur.IsGenericType)
                {
                    continue;
                }

                var genericDef = cur.GetGenericTypeDefinition().Name;
                var args = cur.GetGenericArguments();
                if (args.Length == 0)
                {
                    continue;
                }

                if (genericDef.StartsWith("NetFieldBase`", StringComparison.Ordinal)
                    || genericDef.StartsWith("NetRefBase`", StringComparison.Ordinal)
                    || genericDef.StartsWith("NetRef`", StringComparison.Ordinal)
                    || genericDef.StartsWith("NetList`", StringComparison.Ordinal)
                    || genericDef.StartsWith("NetArray`", StringComparison.Ordinal)
                    || genericDef.StartsWith("NetHashSet`", StringComparison.Ordinal))
                {
                    return FormatTypeName(args[0]);
                }

                if (genericDef.StartsWith("NetDictionary`", StringComparison.Ordinal) && args.Length >= 2)
                {
                    return $"{FormatTypeName(args[0])} -> {FormatTypeName(args[1])}";
                }
            }
        }
        catch (Exception ex) when (IsMetadataResolutionError(ex))
        {
            return null;
        }

        return null;
    }

    public static bool TryConvertToInt64(object? raw, out long value)
    {
        if (raw is null)
        {
            value = 0;
            return false;
        }

        try
        {
            value = Convert.ToInt64(raw, CultureInfo.InvariantCulture);
            return true;
        }
        catch (Exception ex) when (ex is InvalidCastException or OverflowException or FormatException)
        {
            value = 0;
            return false;
        }
    }

    public static bool IsMetadataResolutionError(Exception ex) =>
        ex is FileNotFoundException
            or FileLoadException
            or TypeLoadException
            or BadImageFormatException
            or NotSupportedException
            or InvalidOperationException;

    private static string FormatParameterTypeSafe(ParameterInfo parameter)
    {
        try
        {
            return FormatTypeName(parameter.ParameterType);
        }
        catch (Exception ex) when (IsMetadataResolutionError(ex))
        {
            return "<unresolved>";
        }
    }
}
