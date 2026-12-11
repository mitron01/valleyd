using System.Buffers.Binary;
using System.Reflection;
using System.Reflection.Emit;

namespace Valleyd.SchemaExtractor;

/// <summary>
/// Single decoded ECMA-335 CIL instruction from a <see cref="MethodBase"/> body.
/// </summary>
internal sealed record IlInstruction(
    int Offset,
    int NextOffset,
    OpCode OpCode,
    int IntOperand,
    long LongOperand,
    int Token,
    string? StringOperand,
    ResolvedMember? MemberOperand,
    int[]? SwitchTargets);

/// <summary>
/// Minimal, dependency-free ECMA-335 IL byte decoder compatible with <see cref="MetadataLoadContext"/>.
/// </summary>
internal static class IlReader
{
    private static readonly OpCode[] SingleByteOpCodes = new OpCode[256];
    private static readonly OpCode[] MultiByteOpCodes = new OpCode[256];

    static IlReader()
    {
        foreach (var field in typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static))
        {
            if (field.FieldType != typeof(OpCode))
            {
                continue;
            }

            if (field.GetValue(null) is not OpCode op)
            {
                continue;
            }

            var value = unchecked((ushort)op.Value);
            if (value < 0x100)
            {
                SingleByteOpCodes[value] = op;
            }
            else if ((value & 0xFF00) == 0xFE00)
            {
                MultiByteOpCodes[value & 0xFF] = op;
            }
        }
    }

    public static IReadOnlyList<IlInstruction> ReadMethodBody(MethodBase method, LoadedGameContext context)
    {
        MethodBody? body;
        try
        {
            body = method.GetMethodBody();
        }
        catch (Exception ex) when (TypeFormatting.IsMetadataResolutionError(ex))
        {
            return [];
        }

        var il = body?.GetILAsByteArray();
        if (il is null || il.Length == 0)
        {
            return [];
        }

        var tokenResolver = context.GetTokenResolver(method.Module.Assembly);
        return DecodeBytes(il, tokenResolver);
    }

    internal static IReadOnlyList<IlInstruction> DecodeBytes(byte[] il, AssemblyTokenResolver? tokenResolver)
    {
        var result = new List<IlInstruction>();
        var pos = 0;

        while (pos < il.Length)
        {
            var offset = pos;
            var opByte = il[pos++];
            OpCode op;
            if (opByte == 0xFE)
            {
                if (pos >= il.Length)
                {
                    break;
                }
                op = MultiByteOpCodes[il[pos++]];
            }
            else
            {
                op = SingleByteOpCodes[opByte];
            }

            if (op.Size == 0)
            {
                break;
            }

            var intOperand = 0;
            var longOperand = 0L;
            var token = 0;
            string? strOperand = null;
            ResolvedMember? memberOperand = null;
            int[]? switchTargets = null;

            switch (op.OperandType)
            {
                case OperandType.InlineNone:
                    break;

                case OperandType.ShortInlineI:
                case OperandType.ShortInlineBrTarget:
                    if (pos >= il.Length)
                    {
                        return result;
                    }
                    intOperand = unchecked((sbyte)il[pos++]);
                    longOperand = intOperand;
                    break;

                case OperandType.ShortInlineVar:
                    if (pos >= il.Length)
                    {
                        return result;
                    }
                    intOperand = il[pos++];
                    break;

                case OperandType.InlineVar:
                    if (pos + 2 > il.Length)
                    {
                        return result;
                    }
                    intOperand = BinaryPrimitives.ReadUInt16LittleEndian(il.AsSpan(pos, 2));
                    pos += 2;
                    break;

                case OperandType.InlineI:
                case OperandType.InlineBrTarget:
                    if (pos + 4 > il.Length)
                    {
                        return result;
                    }
                    intOperand = BinaryPrimitives.ReadInt32LittleEndian(il.AsSpan(pos, 4));
                    longOperand = intOperand;
                    pos += 4;
                    break;

                case OperandType.ShortInlineR:
                case OperandType.InlineSig:
                    if (pos + 4 > il.Length)
                    {
                        return result;
                    }
                    intOperand = BinaryPrimitives.ReadInt32LittleEndian(il.AsSpan(pos, 4));
                    pos += 4;
                    break;

                case OperandType.InlineI8:
                case OperandType.InlineR:
                    if (pos + 8 > il.Length)
                    {
                        return result;
                    }
                    longOperand = BinaryPrimitives.ReadInt64LittleEndian(il.AsSpan(pos, 8));
                    pos += 8;
                    break;

                case OperandType.InlineString:
                    if (pos + 4 > il.Length)
                    {
                        return result;
                    }
                    token = BinaryPrimitives.ReadInt32LittleEndian(il.AsSpan(pos, 4));
                    pos += 4;
                    strOperand = tokenResolver?.ResolveUserString(token);
                    break;

                case OperandType.InlineField:
                case OperandType.InlineMethod:
                case OperandType.InlineTok:
                case OperandType.InlineType:
                    if (pos + 4 > il.Length)
                    {
                        return result;
                    }
                    token = BinaryPrimitives.ReadInt32LittleEndian(il.AsSpan(pos, 4));
                    pos += 4;
                    memberOperand = tokenResolver?.ResolveMember(token);
                    break;

                case OperandType.InlineSwitch:
                    if (pos + 4 > il.Length)
                    {
                        return result;
                    }
                    var count = BinaryPrimitives.ReadUInt32LittleEndian(il.AsSpan(pos, 4));
                    pos += 4;
                    var tableBytes = (long)count * 4;
                    if (tableBytes > il.Length - pos)
                    {
                        return result;
                    }
                    var nextAfterSwitch = pos + (int)tableBytes;
                    switchTargets = new int[count];
                    for (var i = 0; i < count; i++)
                    {
                        var rel = BinaryPrimitives.ReadInt32LittleEndian(il.AsSpan(pos + (i * 4), 4));
                        switchTargets[i] = nextAfterSwitch + rel;
                    }
                    pos = nextAfterSwitch;
                    break;
            }

            result.Add(new IlInstruction(
                offset,
                pos,
                op,
                intOperand,
                longOperand,
                token,
                strOperand,
                memberOperand,
                switchTargets));
        }

        return result;
    }
}
