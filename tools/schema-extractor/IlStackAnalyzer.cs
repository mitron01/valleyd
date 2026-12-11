using System.Reflection;
using System.Reflection.Emit;

namespace Valleyd.SchemaExtractor;

/// <summary>
/// Symbolic IL stack analyzer with branch-target stack snapshots extracting static initializers,
/// compression call summaries, and exact <c>NetFields</c> registration order without executing code.
/// </summary>
internal static class IlStackAnalyzer
{
    private const int MaxRecursionDepth = 16;

    private abstract record SymValue;
    private sealed record SymThis : SymValue;
    private sealed record SymNull : SymValue;
    private sealed record SymString(string Value) : SymValue;
    private sealed record SymInt(long Value) : SymValue;
    private sealed record SymTypeInstance(string ConcreteTypeName) : SymValue;
    private sealed record SymField(FieldInfo Field, SymValue? Receiver) : SymValue;
    private sealed record SymExternalField(string DeclaringType, string FieldName, SymValue? Receiver) : SymValue;
    private sealed record SymProperty(MethodInfo Getter, SymValue? Receiver) : SymValue;
    private sealed record SymExternalProperty(string DeclaringType, string PropertyName, SymValue? Receiver) : SymValue;
    private sealed record SymNetFieldsRef : SymValue;
    private sealed record SymUnknown(string Hint) : SymValue;

    private sealed record SymArray : SymValue
    {
        public SymArray(int length)
        {
            Elements = new SymValue?[Math.Clamp(length, 0, 4096)];
        }

        public SymValue?[] Elements { get; }
    }

    public sealed record NetFieldsExtractionResult(
        string ExtractionMethod,
        IReadOnlyList<string> InheritanceChain,
        IReadOnlyList<NetFieldEntry> RegisteredFields,
        IReadOnlyList<string> Warnings);

    public static IReadOnlyDictionary<string, string> ExtractStaticStringInits(
        Type type,
        LoadedGameContext context)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        if (type.TypeInitializer is null)
        {
            return result;
        }

        var ownerName = TypeFormatting.FormatTypeName(type);
        var instructions = IlReader.ReadMethodBody(type.TypeInitializer, context);
        string? lastString = null;
        foreach (var ins in instructions)
        {
            if (ins.OpCode == OpCodes.Ldstr && ins.StringOperand is not null)
            {
                lastString = ins.StringOperand;
            }
            else if (ins.OpCode == OpCodes.Stsfld
                && ins.MemberOperand is { IsField: true } fieldRef
                && string.Equals(fieldRef.DeclaringTypeName, ownerName, StringComparison.Ordinal)
                && lastString is not null)
            {
                result[fieldRef.MemberName] = lastString;
                lastString = null;
            }
            else if (ins.OpCode != OpCodes.Nop)
            {
                lastString = null;
            }
        }

        return result;
    }

    public static IReadOnlyDictionary<string, (long Value, string ClrType)> ExtractStaticIntInits(
        Type type,
        LoadedGameContext context)
    {
        var result = new Dictionary<string, (long, string)>(StringComparer.Ordinal);
        if (type.TypeInitializer is null)
        {
            return result;
        }

        var ownerName = TypeFormatting.FormatTypeName(type);
        var instructions = IlReader.ReadMethodBody(type.TypeInitializer, context);
        long? lastInt = null;
        foreach (var ins in instructions)
        {
            if (TryDecodeIntConstant(ins, out var intVal))
            {
                lastInt = intVal;
            }
            else if (ins.OpCode == OpCodes.Stsfld
                && ins.MemberOperand is { IsField: true, ClrMember: FieldInfo field } fieldRef
                && string.Equals(fieldRef.DeclaringTypeName, ownerName, StringComparison.Ordinal)
                && lastInt is not null)
            {
                var fieldType = TypeFormatting.SafeGetFieldType(field);
                if (fieldType is not null && IsIntegerClrType(fieldType))
                {
                    result[field.Name] = (lastInt.Value, TypeFormatting.FormatTypeName(fieldType));
                }
                lastInt = null;
            }
            else if (IsConversionOp(ins.OpCode) || ins.OpCode == OpCodes.Nop)
            {
                // Preserve numeric literal across widening/narrowing conv.* opcodes.
            }
            else
            {
                lastInt = null;
            }
        }

        return result;
    }

    public static string? ExtractAssignedConcreteType(
        Type ownerType,
        string fieldName,
        LoadedGameContext context)
    {
        var candidates = new List<MethodBase>();
        if (ownerType.TypeInitializer is not null)
        {
            candidates.Add(ownerType.TypeInitializer);
        }

        var methods = ownerType.GetMethods(
            BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly);
        foreach (var method in methods)
        {
            if (string.Equals(method.Name, "Main", StringComparison.Ordinal)
                || method.Name.Contains("Compression", StringComparison.OrdinalIgnoreCase))
            {
                candidates.Add(method);
            }
        }

        var ownerName = TypeFormatting.FormatTypeName(ownerType);
        foreach (var method in candidates)
        {
            var found = FindNewObjAssignedToStaticField(method, ownerName, fieldName, context);
            if (found is not null)
            {
                return found;
            }
        }

        return null;
    }

    public static CompressionMethodInfo ExtractMethodSummary(MethodInfo method, LoadedGameContext context)
    {
        var instructions = IlReader.ReadMethodBody(method, context);
        var called = new SortedSet<string>(StringComparer.Ordinal);
        var intLiterals = new SortedSet<long>();
        var strLiterals = new SortedSet<string>(StringComparer.Ordinal);

        foreach (var ins in instructions)
        {
            if ((ins.OpCode == OpCodes.Call || ins.OpCode == OpCodes.Callvirt || ins.OpCode == OpCodes.Newobj)
                && ins.MemberOperand is { } target)
            {
                var label = target.ClrMember is MethodBase mb
                    ? TypeFormatting.FormatMethodReference(mb)
                    : $"{target.DeclaringTypeName}.{target.MemberName}(/*{target.ParameterCount} args*/)";
                called.Add(label);
            }
            else if (ins.OpCode == OpCodes.Ldstr && ins.StringOperand is not null)
            {
                strLiterals.Add(ins.StringOperand);
            }
            else if (TryDecodeIntConstant(ins, out var literal))
            {
                intLiterals.Add(literal);
            }
        }

        return new CompressionMethodInfo(
            method.Name,
            TypeFormatting.FormatMethodSignature(method),
            [.. called],
            [.. intLiterals],
            [.. strLiterals]);
    }

    public static NetFieldsExtractionResult ExtractNetFieldsRegistrations(
        Type targetType,
        LoadedGameContext context)
    {
        var warnings = new List<string>();
        var registered = new List<NetFieldEntry>();
        var chain = new List<string>();
        var visited = new HashSet<string>(StringComparer.Ordinal);

        var initMethod = FindInitNetFieldsMethod(targetType);
        if (initMethod is not null)
        {
            AnalyzeMethodForNetFields(
                initMethod,
                context,
                registered,
                chain,
                visited,
                warnings,
                depth: 0,
                followBaseCtor: false);
            return new NetFieldsExtractionResult("il:initNetFields", chain, registered, warnings);
        }

        var bestCtor = ChooseBestNetFieldsConstructor(targetType, context);
        if (bestCtor is not null)
        {
            AnalyzeMethodForNetFields(
                bestCtor,
                context,
                registered,
                chain,
                visited,
                warnings,
                depth: 0,
                followBaseCtor: true);
            return new NetFieldsExtractionResult("il:ctor", chain, registered, warnings);
        }

        warnings.Add($"Neither initNetFields() nor a NetFields-registering constructor was found on {targetType.FullName}.");
        return new NetFieldsExtractionResult("none", chain, registered, warnings);
    }

    private static string? FindNewObjAssignedToStaticField(
        MethodBase method,
        string ownerTypeName,
        string fieldName,
        LoadedGameContext context)
    {
        var instructions = IlReader.ReadMethodBody(method, context);
        var stack = new List<SymValue>();
        var locals = new Dictionary<int, SymValue>();

        foreach (var ins in instructions)
        {
            if (ins.OpCode == OpCodes.Newobj && ins.MemberOperand is { } ctorRef)
            {
                PopMany(stack, ctorRef.ParameterCount);
                stack.Add(new SymTypeInstance(ctorRef.DeclaringTypeName));
                continue;
            }

            if (ins.OpCode == OpCodes.Stsfld && ins.MemberOperand is { IsField: true } fieldRef)
            {
                var value = PopOrUnknown(stack, "stsfld");
                if (string.Equals(fieldRef.DeclaringTypeName, ownerTypeName, StringComparison.Ordinal)
                    && string.Equals(fieldRef.MemberName, fieldName, StringComparison.Ordinal)
                    && value is SymTypeInstance inst)
                {
                    return inst.ConcreteTypeName;
                }
                continue;
            }

            if (TryGetStoreLocalIndex(ins, out var stIdx))
            {
                locals[stIdx] = PopOrUnknown(stack, "stloc");
                continue;
            }

            if (TryGetLoadLocalIndex(ins, out var ldIdx))
            {
                stack.Add(locals.TryGetValue(ldIdx, out var val) ? val : new SymUnknown($"loc.{ldIdx}"));
                continue;
            }

            if (ins.OpCode == OpCodes.Dup && stack.Count > 0)
            {
                stack.Add(stack[^1]);
            }
            else if (ins.OpCode == OpCodes.Pop && stack.Count > 0)
            {
                stack.RemoveAt(stack.Count - 1);
            }
        }

        return null;
    }

    private static MethodInfo? FindInitNetFieldsMethod(Type type)
    {
        for (var cur = type; cur is not null; cur = TypeFormatting.SafeGetBaseType(cur))
        {
            try
            {
                var found = cur.GetMethod(
                    "initNetFields",
                    BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly,
                    binder: null,
                    types: Type.EmptyTypes,
                    modifiers: null);
                if (found is not null)
                {
                    return found;
                }
            }
            catch (Exception ex) when (TypeFormatting.IsMetadataResolutionError(ex))
            {
                // Ignore overloads referencing missing external assemblies.
            }
        }
        return null;
    }

    private static ConstructorInfo? ChooseBestNetFieldsConstructor(Type type, LoadedGameContext context)
    {
        var ctors = type.GetConstructors(
            BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly);
        ConstructorInfo? best = null;
        var bestScore = 0;
        var bestParamCount = int.MaxValue;

        foreach (var ctor in ctors)
        {
            var score = CountNetFieldCalls(ctor, context);
            var paramCount = TypeFormatting.SafeGetParameters(ctor)?.Length ?? int.MaxValue;
            if (score > bestScore || (score > 0 && score == bestScore && paramCount < bestParamCount))
            {
                best = ctor;
                bestScore = score;
                bestParamCount = paramCount;
            }
        }

        return best ?? ctors.FirstOrDefault(c => TypeFormatting.SafeGetParameters(c)?.Length == 0);
    }

    private static int CountNetFieldCalls(MethodBase method, LoadedGameContext context)
    {
        var count = 0;
        foreach (var ins in IlReader.ReadMethodBody(method, context))
        {
            if ((ins.OpCode == OpCodes.Call || ins.OpCode == OpCodes.Callvirt)
                && ins.MemberOperand is { } target
                && (IsAddFieldMember(target) || IsAddFieldsMember(target)
                    || string.Equals(target.MemberName, "initNetFields", StringComparison.Ordinal)))
            {
                count++;
            }
        }
        return count;
    }

    private static void AnalyzeMethodForNetFields(
        MethodBase method,
        LoadedGameContext context,
        List<NetFieldEntry> registered,
        List<string> chain,
        HashSet<string> visited,
        List<string> warnings,
        int depth,
        bool followBaseCtor)
    {
        var methodKey = TypeFormatting.FormatMethodReference(method);
        if (depth > MaxRecursionDepth || !visited.Add(methodKey))
        {
            return;
        }

        var declaringName = method.DeclaringType is not null
            ? TypeFormatting.FormatTypeName(method.DeclaringType)
            : "<unknown>";
        var instructions = IlReader.ReadMethodBody(method, context);
        var stack = new List<SymValue>();
        var locals = new Dictionary<int, SymValue>();
        var branchStacks = new Dictionary<int, List<SymValue>>();
        var afterUnconditional = false;
        var recordedSelfInChain = false;

        void EnsureSelfInChain()
        {
            if (!recordedSelfInChain && !chain.Contains(declaringName, StringComparer.Ordinal))
            {
                chain.Add(declaringName);
                recordedSelfInChain = true;
            }
        }

        foreach (var ins in instructions)
        {
            ApplyBranchMergeAtOffset(ins.Offset, branchStacks, ref stack, afterUnconditional);
            afterUnconditional = false;

            if (HandleControlFlowAndStack(ins, stack, locals, branchStacks, ref afterUnconditional))
            {
                continue;
            }

            if ((ins.OpCode == OpCodes.Ldfld || ins.OpCode == OpCodes.Ldflda)
                && ins.MemberOperand is { IsField: true } instFieldRef)
            {
                var receiver = PopOrUnknown(stack, "ldfld");
                stack.Add(instFieldRef.ClrMember is FieldInfo fi
                    ? new SymField(fi, receiver)
                    : new SymExternalField(instFieldRef.DeclaringTypeName, instFieldRef.MemberName, receiver));
                continue;
            }

            if ((ins.OpCode == OpCodes.Ldsfld || ins.OpCode == OpCodes.Ldsflda)
                && ins.MemberOperand is { IsField: true } staticFieldRef)
            {
                stack.Add(staticFieldRef.ClrMember is FieldInfo fi
                    ? new SymField(fi, Receiver: null)
                    : new SymExternalField(staticFieldRef.DeclaringTypeName, staticFieldRef.MemberName, Receiver: null));
                continue;
            }

            if (ins.OpCode == OpCodes.Newarr)
            {
                var lenVal = PopOrUnknown(stack, "newarr");
                var len = lenVal is SymInt i ? (int)Math.Clamp(i.Value, 0, 4096) : 0;
                stack.Add(new SymArray(len));
                continue;
            }

            if (IsStoreElemOp(ins.OpCode))
            {
                var elemVal = PopOrUnknown(stack, "stelem.val");
                var idxVal = PopOrUnknown(stack, "stelem.idx");
                var arrVal = PopOrUnknown(stack, "stelem.arr");
                if (arrVal is SymArray arr && idxVal is SymInt idx && idx.Value >= 0 && idx.Value < arr.Elements.Length)
                {
                    arr.Elements[(int)idx.Value] = elemVal;
                }
                continue;
            }

            if (ins.OpCode == OpCodes.Newobj && ins.MemberOperand is { } ctorRef)
            {
                PopMany(stack, ctorRef.ParameterCount);
                stack.Add(new SymTypeInstance(ctorRef.DeclaringTypeName));
                continue;
            }

            if ((ins.OpCode == OpCodes.Call || ins.OpCode == OpCodes.Callvirt)
                && ins.MemberOperand is { } target)
            {
                HandleCallInstruction(
                    method,
                    target,
                    context,
                    stack,
                    registered,
                    chain,
                    visited,
                    warnings,
                    depth,
                    followBaseCtor,
                    EnsureSelfInChain);
            }
        }

        EnsureSelfInChain();
    }

    private static void ApplyBranchMergeAtOffset(
        int offset,
        Dictionary<int, List<SymValue>> branchStacks,
        ref List<SymValue> stack,
        bool afterUnconditional)
    {
        if (!branchStacks.TryGetValue(offset, out var incoming))
        {
            return;
        }

        if (afterUnconditional)
        {
            stack = [.. incoming];
            return;
        }

        if (stack.Count == incoming.Count)
        {
            for (var i = 0; i < stack.Count; i++)
            {
                if (!Equals(stack[i], incoming[i]))
                {
                    stack[i] = new SymUnknown("conditional_branch");
                }
            }
        }
    }

    private static void SaveBranchSnapshot(
        Dictionary<int, List<SymValue>> branchStacks,
        int targetOffset,
        List<SymValue> currentStack)
    {
        if (targetOffset < 0)
        {
            return;
        }

        if (!branchStacks.TryGetValue(targetOffset, out var existing))
        {
            branchStacks[targetOffset] = [.. currentStack];
            return;
        }

        if (existing.Count == currentStack.Count)
        {
            for (var i = 0; i < existing.Count; i++)
            {
                if (!Equals(existing[i], currentStack[i]))
                {
                    existing[i] = new SymUnknown("conditional_branch");
                }
            }
        }
    }

    private static bool HandleControlFlowAndStack(
        IlInstruction ins,
        List<SymValue> stack,
        Dictionary<int, SymValue> locals,
        Dictionary<int, List<SymValue>> branchStacks,
        ref bool afterUnconditional)
    {
        if (ins.OpCode == OpCodes.Br || ins.OpCode == OpCodes.Br_S)
        {
            SaveBranchSnapshot(branchStacks, ins.NextOffset + ins.IntOperand, stack);
            stack.Clear();
            afterUnconditional = true;
            return true;
        }

        if (ins.OpCode == OpCodes.Leave || ins.OpCode == OpCodes.Leave_S)
        {
            stack.Clear();
            SaveBranchSnapshot(branchStacks, ins.NextOffset + ins.IntOperand, stack);
            afterUnconditional = true;
            return true;
        }

        if (ins.OpCode == OpCodes.Ret
            || ins.OpCode == OpCodes.Throw
            || ins.OpCode == OpCodes.Rethrow
            || ins.OpCode == OpCodes.Endfinally
            || ins.OpCode == OpCodes.Endfilter)
        {
            stack.Clear();
            afterUnconditional = true;
            return true;
        }

        if (ins.OpCode == OpCodes.Brtrue || ins.OpCode == OpCodes.Brtrue_S
            || ins.OpCode == OpCodes.Brfalse || ins.OpCode == OpCodes.Brfalse_S)
        {
            PopMany(stack, 1);
            SaveBranchSnapshot(branchStacks, ins.NextOffset + ins.IntOperand, stack);
            return true;
        }

        if (ins.OpCode == OpCodes.Switch)
        {
            PopMany(stack, 1);
            if (ins.SwitchTargets is not null)
            {
                foreach (var target in ins.SwitchTargets)
                {
                    SaveBranchSnapshot(branchStacks, target, stack);
                }
            }
            return true;
        }

        if (IsBinaryBranchOp(ins.OpCode))
        {
            PopMany(stack, 2);
            SaveBranchSnapshot(branchStacks, ins.NextOffset + ins.IntOperand, stack);
            return true;
        }

        return HandleStackLoadAndStore(ins, stack, locals);
    }

    private static bool HandleStackLoadAndStore(
        IlInstruction ins,
        List<SymValue> stack,
        Dictionary<int, SymValue> locals)
    {
        if (ins.OpCode == OpCodes.Ldarg_0)
        {
            stack.Add(new SymThis());
            return true;
        }

        if (ins.OpCode == OpCodes.Ldarg_1 || ins.OpCode == OpCodes.Ldarg_2 || ins.OpCode == OpCodes.Ldarg_3
            || ins.OpCode == OpCodes.Ldarg_S || ins.OpCode == OpCodes.Ldarg)
        {
            stack.Add(new SymUnknown($"arg.{ins.IntOperand}"));
            return true;
        }

        if (ins.OpCode == OpCodes.Ldstr)
        {
            stack.Add(ins.StringOperand is not null
                ? new SymString(ins.StringOperand)
                : new SymUnknown("ldstr"));
            return true;
        }

        if (TryDecodeIntConstant(ins, out var intVal))
        {
            stack.Add(new SymInt(intVal));
            return true;
        }

        if (ins.OpCode == OpCodes.Ldc_R4 || ins.OpCode == OpCodes.Ldc_R8 || ins.OpCode == OpCodes.Sizeof)
        {
            stack.Add(new SymUnknown(ins.OpCode.Name ?? "const"));
            return true;
        }

        if (ins.OpCode == OpCodes.Ldnull)
        {
            stack.Add(new SymNull());
            return true;
        }

        if (ins.OpCode == OpCodes.Dup)
        {
            if (stack.Count > 0)
            {
                stack.Add(stack[^1]);
            }
            return true;
        }

        if (ins.OpCode == OpCodes.Pop)
        {
            if (stack.Count > 0)
            {
                stack.RemoveAt(stack.Count - 1);
            }
            return true;
        }

        if (TryGetStoreLocalIndex(ins, out var stLoc))
        {
            locals[stLoc] = PopOrUnknown(stack, "stloc");
            return true;
        }

        if (TryGetLoadLocalIndex(ins, out var ldLoc))
        {
            stack.Add(locals.TryGetValue(ldLoc, out var v) ? v : new SymUnknown($"loc.{ldLoc}"));
            return true;
        }

        if (ins.OpCode == OpCodes.Stfld)
        {
            PopMany(stack, 2);
            return true;
        }

        if (ins.OpCode == OpCodes.Stsfld
            || ins.OpCode == OpCodes.Initobj
            || ins.OpCode == OpCodes.Starg
            || ins.OpCode == OpCodes.Starg_S)
        {
            PopMany(stack, 1);
            return true;
        }

        if (ins.OpCode == OpCodes.Ldftn)
        {
            stack.Add(new SymUnknown("ldftn"));
            return true;
        }

        if (ins.OpCode == OpCodes.Ldvirtftn)
        {
            PopMany(stack, 1);
            stack.Add(new SymUnknown("ldvirtftn"));
            return true;
        }

        if (ins.OpCode == OpCodes.Nop
            || ins.OpCode == OpCodes.Castclass
            || ins.OpCode == OpCodes.Isinst
            || ins.OpCode == OpCodes.Box
            || ins.OpCode == OpCodes.Unbox
            || ins.OpCode == OpCodes.Unbox_Any
            || IsConversionOp(ins.OpCode))
        {
            return true;
        }

        if (IsBinaryExprOp(ins.OpCode))
        {
            PopMany(stack, 2);
            stack.Add(new SymUnknown($"bin:{ins.OpCode.Name}"));
            return true;
        }

        if (ins.OpCode == OpCodes.Neg || ins.OpCode == OpCodes.Not || ins.OpCode == OpCodes.Ldlen)
        {
            PopMany(stack, 1);
            stack.Add(new SymUnknown($"un:{ins.OpCode.Name}"));
            return true;
        }

        if (ins.OpCode == OpCodes.Ldloca || ins.OpCode == OpCodes.Ldloca_S
            || ins.OpCode == OpCodes.Ldarga || ins.OpCode == OpCodes.Ldarga_S
            || ins.OpCode == OpCodes.Ldtoken)
        {
            stack.Add(new SymUnknown(ins.OpCode.Name ?? "addr"));
            return true;
        }

        if (IsLoadElemOp(ins.OpCode))
        {
            PopMany(stack, 2);
            stack.Add(new SymUnknown("ldelem"));
            return true;
        }

        if (IsLoadIndirectOp(ins.OpCode))
        {
            PopMany(stack, 1);
            stack.Add(new SymUnknown("ldind"));
            return true;
        }

        if (IsStoreIndirectOp(ins.OpCode))
        {
            PopMany(stack, 2);
            return true;
        }

        return false;
    }

    private static void HandleCallInstruction(
        MethodBase caller,
        ResolvedMember target,
        LoadedGameContext context,
        List<SymValue> stack,
        List<NetFieldEntry> registered,
        List<string> chain,
        HashSet<string> visited,
        List<string> warnings,
        int depth,
        bool followBaseCtor,
        Action ensureSelfInChain)
    {
        var args = PopArgs(stack, target.ParameterCount);
        var receiver = target.IsStatic ? null : PopOrUnknown(stack, "call.this");

        var sourceMethod = caller.DeclaringType is not null
            ? $"{TypeFormatting.FormatTypeName(caller.DeclaringType)}.{caller.Name}"
            : caller.Name;

        if (target.ClrMember is MethodBase targetMethod
            && ShouldRecurseIntoMethod(caller, targetMethod, target.ParameterCount, followBaseCtor))
        {
            AnalyzeMethodForNetFields(
                targetMethod,
                context,
                registered,
                chain,
                visited,
                warnings,
                depth + 1,
                followBaseCtor: targetMethod is ConstructorInfo);
        }
        else if (IsAddFieldMember(target))
        {
            ensureSelfInChain();
            var fieldArg = args.Length > 0 ? args[0] : new SymUnknown("missing_arg");
            var explicitName = args.Length > 1 && args[1] is SymString s ? s.Value : null;
            registered.Add(BuildNetFieldEntry(registered.Count, fieldArg, explicitName, sourceMethod, warnings));
        }
        else if (IsAddFieldsMember(target))
        {
            ensureSelfInChain();
            RegisterAddFieldsArgument(args.Length > 0 ? args[0] : null, registered, sourceMethod, warnings);
        }

        if (!target.ReturnsVoid)
        {
            stack.Add(ClassifyReturnValue(target, receiver));
        }
    }

    private static bool ShouldRecurseIntoMethod(
        MethodBase caller,
        MethodBase target,
        int targetParamCount,
        bool followBaseCtor)
    {
        if (string.Equals(target.Name, "initNetFields", StringComparison.Ordinal)
            && targetParamCount == 0)
        {
            return true;
        }

        if (followBaseCtor && target is ConstructorInfo && target.DeclaringType is not null)
        {
            var callerBase = caller.DeclaringType is not null
                ? TypeFormatting.SafeGetBaseType(caller.DeclaringType)
                : null;
            if (callerBase is not null
                && string.Equals(target.DeclaringType.FullName, callerBase.FullName, StringComparison.Ordinal)
                && !string.Equals(target.DeclaringType.FullName, "System.Object", StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static void RegisterAddFieldsArgument(
        SymValue? arg,
        List<NetFieldEntry> registered,
        string sourceMethod,
        List<string> warnings)
    {
        if (arg is SymArray arr)
        {
            foreach (var elem in arr.Elements)
            {
                registered.Add(BuildNetFieldEntry(
                    registered.Count,
                    elem ?? new SymUnknown("null_array_slot"),
                    explicitName: null,
                    sourceMethod,
                    warnings));
            }
            return;
        }

        var idx = registered.Count;
        warnings.Add($"Unresolved AddFields(...) argument at index {idx} in {sourceMethod}: non-array expression.");
        registered.Add(new NetFieldEntry(
            Index: idx,
            Name: $"<unresolved_addfields_{idx}>",
            MemberName: null,
            DeclaringType: null,
            NetType: null,
            ValueType: null,
            Resolution: "Unresolved",
            SourceMethod: sourceMethod));
    }

    private static NetFieldEntry BuildNetFieldEntry(
        int index,
        SymValue arg,
        string? explicitName,
        string sourceMethod,
        List<string> warnings)
    {
        switch (arg)
        {
            case SymField { Field: var field, Receiver: SymThis or null }:
            {
                var fieldType = TypeFormatting.SafeGetFieldType(field);
                var netType = fieldType is not null ? TypeFormatting.FormatTypeName(fieldType) : null;
                var valueType = TypeFormatting.ExtractNetValueType(fieldType);
                var decl = field.DeclaringType is not null ? TypeFormatting.FormatTypeName(field.DeclaringType) : null;
                return new NetFieldEntry(
                    index,
                    explicitName ?? field.Name,
                    field.Name,
                    decl,
                    netType,
                    valueType,
                    "Field",
                    sourceMethod);
            }

            case SymField nested:
            {
                var path = BuildFieldPath(nested);
                var fieldType = TypeFormatting.SafeGetFieldType(nested.Field);
                var netType = fieldType is not null ? TypeFormatting.FormatTypeName(fieldType) : null;
                var valueType = TypeFormatting.ExtractNetValueType(fieldType);
                var decl = nested.Field.DeclaringType is not null
                    ? TypeFormatting.FormatTypeName(nested.Field.DeclaringType)
                    : null;
                return new NetFieldEntry(
                    index,
                    explicitName ?? path,
                    path,
                    decl,
                    netType,
                    valueType,
                    "NestedField",
                    sourceMethod);
            }

            case SymExternalField ext:
            {
                var path = BuildFieldPath(ext);
                var resolution = ext.Receiver is SymThis or null ? "Field" : "NestedField";
                return new NetFieldEntry(
                    index,
                    explicitName ?? path,
                    path,
                    ext.DeclaringType,
                    NetType: null,
                    ValueType: null,
                    resolution,
                    sourceMethod);
            }

            case SymProperty prop:
            {
                var propName = StripGetPrefix(prop.Getter.Name);
                var retType = TypeFormatting.SafeGetReturnType(prop.Getter);
                var netType = retType is not null ? TypeFormatting.FormatTypeName(retType) : null;
                var valueType = TypeFormatting.ExtractNetValueType(retType);
                var decl = prop.Getter.DeclaringType is not null
                    ? TypeFormatting.FormatTypeName(prop.Getter.DeclaringType)
                    : null;
                var isNested = prop.Receiver is not null and not SymThis;
                var memberPath = isNested ? BuildFieldPath(prop) : propName;
                var resolution = isNested ? "NestedField" : "PropertyGetter";
                return new NetFieldEntry(
                    index,
                    explicitName ?? memberPath,
                    memberPath,
                    decl,
                    netType,
                    valueType,
                    resolution,
                    sourceMethod);
            }

            case SymExternalProperty extProp:
            {
                var isNested = extProp.Receiver is not null and not SymThis;
                var memberPath = isNested ? BuildFieldPath(extProp) : extProp.PropertyName;
                var resolution = isNested ? "NestedField" : "PropertyGetter";
                return new NetFieldEntry(
                    index,
                    explicitName ?? memberPath,
                    memberPath,
                    extProp.DeclaringType,
                    NetType: null,
                    ValueType: null,
                    resolution,
                    sourceMethod);
            }

            default:
            {
                var hint = arg is SymUnknown u ? u.Hint : arg.GetType().Name;
                warnings.Add($"Unresolved AddField(...) expression at index {index} in {sourceMethod} ({hint}).");
                return new NetFieldEntry(
                    index,
                    explicitName ?? $"<unresolved_{index}>",
                    MemberName: null,
                    DeclaringType: null,
                    NetType: null,
                    ValueType: null,
                    Resolution: "Unresolved",
                    SourceMethod: sourceMethod);
            }
        }
    }

    private static string BuildFieldPath(SymValue leaf)
    {
        var parts = new Stack<string>();
        SymValue? current = leaf;
        var guard = 0;
        while (current is not null && guard++ < 8)
        {
            switch (current)
            {
                case SymField f:
                    parts.Push(f.Field.Name);
                    current = f.Receiver;
                    break;
                case SymExternalField ef:
                    parts.Push(ef.FieldName);
                    current = ef.Receiver;
                    break;
                case SymProperty p:
                    parts.Push(StripGetPrefix(p.Getter.Name));
                    current = p.Receiver;
                    break;
                case SymExternalProperty ep:
                    parts.Push(ep.PropertyName);
                    current = ep.Receiver;
                    break;
                default:
                    current = null;
                    break;
            }
        }
        return string.Join('.', parts);
    }

    private static SymValue ClassifyReturnValue(ResolvedMember target, SymValue? receiver)
    {
        // Fluent NetFields builder calls (SetOwner/AddField/AddFields) always yield a NetFields builder ref.
        if (target.DeclaringTypeName.EndsWith("NetFields", StringComparison.Ordinal))
        {
            return new SymNetFieldsRef();
        }

        if (target.MemberName.StartsWith("get_", StringComparison.Ordinal) && target.ParameterCount == 0)
        {
            // Keep `this.NetFields` as builder ref, but preserve `this.position.NetFields` / `this.mutex.NetFields`
            // with their receiver so Stardew Valley 1.6 sub-object NetFields registrations resolve accurately.
            if (string.Equals(target.MemberName, "get_NetFields", StringComparison.Ordinal)
                && receiver is SymThis or null)
            {
                return new SymNetFieldsRef();
            }

            if (target.ClrMember is MethodInfo mi)
            {
                return new SymProperty(mi, receiver);
            }

            return new SymExternalProperty(target.DeclaringTypeName, StripGetPrefix(target.MemberName), receiver);
        }

        return new SymUnknown($"call:{target.MemberName}");
    }

    private static string StripGetPrefix(string name) =>
        name.StartsWith("get_", StringComparison.Ordinal) ? name[4..] : name;

    private static bool IsAddFieldMember(ResolvedMember member) =>
        string.Equals(member.MemberName, "AddField", StringComparison.Ordinal)
        && member.DeclaringTypeName.EndsWith("NetFields", StringComparison.Ordinal);

    private static bool IsAddFieldsMember(ResolvedMember member) =>
        string.Equals(member.MemberName, "AddFields", StringComparison.Ordinal)
        && member.DeclaringTypeName.EndsWith("NetFields", StringComparison.Ordinal);

    private static bool TryDecodeIntConstant(IlInstruction ins, out long value)
    {
        if (ins.OpCode == OpCodes.Ldc_I4_M1)
        {
            value = -1;
            return true;
        }
        if (ins.OpCode == OpCodes.Ldc_I4_0)
        {
            value = 0;
            return true;
        }
        if (ins.OpCode == OpCodes.Ldc_I4_1)
        {
            value = 1;
            return true;
        }
        if (ins.OpCode == OpCodes.Ldc_I4_2)
        {
            value = 2;
            return true;
        }
        if (ins.OpCode == OpCodes.Ldc_I4_3)
        {
            value = 3;
            return true;
        }
        if (ins.OpCode == OpCodes.Ldc_I4_4)
        {
            value = 4;
            return true;
        }
        if (ins.OpCode == OpCodes.Ldc_I4_5)
        {
            value = 5;
            return true;
        }
        if (ins.OpCode == OpCodes.Ldc_I4_6)
        {
            value = 6;
            return true;
        }
        if (ins.OpCode == OpCodes.Ldc_I4_7)
        {
            value = 7;
            return true;
        }
        if (ins.OpCode == OpCodes.Ldc_I4_8)
        {
            value = 8;
            return true;
        }
        if (ins.OpCode == OpCodes.Ldc_I4_S || ins.OpCode == OpCodes.Ldc_I4)
        {
            value = ins.IntOperand;
            return true;
        }
        if (ins.OpCode == OpCodes.Ldc_I8)
        {
            value = ins.LongOperand;
            return true;
        }

        value = 0;
        return false;
    }

    private static bool TryGetStoreLocalIndex(IlInstruction ins, out int index)
    {
        if (ins.OpCode == OpCodes.Stloc_0)
        {
            index = 0;
            return true;
        }
        if (ins.OpCode == OpCodes.Stloc_1)
        {
            index = 1;
            return true;
        }
        if (ins.OpCode == OpCodes.Stloc_2)
        {
            index = 2;
            return true;
        }
        if (ins.OpCode == OpCodes.Stloc_3)
        {
            index = 3;
            return true;
        }
        if (ins.OpCode == OpCodes.Stloc_S || ins.OpCode == OpCodes.Stloc)
        {
            index = ins.IntOperand;
            return true;
        }
        index = -1;
        return false;
    }

    private static bool TryGetLoadLocalIndex(IlInstruction ins, out int index)
    {
        if (ins.OpCode == OpCodes.Ldloc_0)
        {
            index = 0;
            return true;
        }
        if (ins.OpCode == OpCodes.Ldloc_1)
        {
            index = 1;
            return true;
        }
        if (ins.OpCode == OpCodes.Ldloc_2)
        {
            index = 2;
            return true;
        }
        if (ins.OpCode == OpCodes.Ldloc_3)
        {
            index = 3;
            return true;
        }
        if (ins.OpCode == OpCodes.Ldloc_S || ins.OpCode == OpCodes.Ldloc)
        {
            index = ins.IntOperand;
            return true;
        }
        index = -1;
        return false;
    }

    private static bool IsConversionOp(OpCode op) =>
        op == OpCodes.Conv_I1 || op == OpCodes.Conv_I2 || op == OpCodes.Conv_I4 || op == OpCodes.Conv_I8
        || op == OpCodes.Conv_U1 || op == OpCodes.Conv_U2 || op == OpCodes.Conv_U4 || op == OpCodes.Conv_U8
        || op == OpCodes.Conv_R4 || op == OpCodes.Conv_R8 || op == OpCodes.Conv_R_Un
        || op == OpCodes.Conv_I || op == OpCodes.Conv_U
        || op == OpCodes.Conv_Ovf_I1 || op == OpCodes.Conv_Ovf_I2 || op == OpCodes.Conv_Ovf_I4 || op == OpCodes.Conv_Ovf_I8
        || op == OpCodes.Conv_Ovf_U1 || op == OpCodes.Conv_Ovf_U2 || op == OpCodes.Conv_Ovf_U4 || op == OpCodes.Conv_Ovf_U8
        || op == OpCodes.Conv_Ovf_I || op == OpCodes.Conv_Ovf_U
        || op == OpCodes.Conv_Ovf_I1_Un || op == OpCodes.Conv_Ovf_I2_Un || op == OpCodes.Conv_Ovf_I4_Un || op == OpCodes.Conv_Ovf_I8_Un
        || op == OpCodes.Conv_Ovf_U1_Un || op == OpCodes.Conv_Ovf_U2_Un || op == OpCodes.Conv_Ovf_U4_Un || op == OpCodes.Conv_Ovf_U8_Un
        || op == OpCodes.Conv_Ovf_I_Un || op == OpCodes.Conv_Ovf_U_Un;

    private static bool IsBinaryBranchOp(OpCode op) =>
        op == OpCodes.Beq || op == OpCodes.Beq_S
        || op == OpCodes.Bne_Un || op == OpCodes.Bne_Un_S
        || op == OpCodes.Bge || op == OpCodes.Bge_S || op == OpCodes.Bge_Un || op == OpCodes.Bge_Un_S
        || op == OpCodes.Bgt || op == OpCodes.Bgt_S || op == OpCodes.Bgt_Un || op == OpCodes.Bgt_Un_S
        || op == OpCodes.Ble || op == OpCodes.Ble_S || op == OpCodes.Ble_Un || op == OpCodes.Ble_Un_S
        || op == OpCodes.Blt || op == OpCodes.Blt_S || op == OpCodes.Blt_Un || op == OpCodes.Blt_Un_S;

    private static bool IsBinaryExprOp(OpCode op) =>
        op == OpCodes.Ceq || op == OpCodes.Cgt || op == OpCodes.Cgt_Un || op == OpCodes.Clt || op == OpCodes.Clt_Un
        || op == OpCodes.Add || op == OpCodes.Add_Ovf || op == OpCodes.Add_Ovf_Un
        || op == OpCodes.Sub || op == OpCodes.Sub_Ovf || op == OpCodes.Sub_Ovf_Un
        || op == OpCodes.Mul || op == OpCodes.Mul_Ovf || op == OpCodes.Mul_Ovf_Un
        || op == OpCodes.Div || op == OpCodes.Div_Un
        || op == OpCodes.Rem || op == OpCodes.Rem_Un
        || op == OpCodes.And || op == OpCodes.Or || op == OpCodes.Xor
        || op == OpCodes.Shl || op == OpCodes.Shr || op == OpCodes.Shr_Un;

    private static bool IsStoreElemOp(OpCode op) =>
        op == OpCodes.Stelem_Ref || op == OpCodes.Stelem
        || op == OpCodes.Stelem_I1 || op == OpCodes.Stelem_I2 || op == OpCodes.Stelem_I4 || op == OpCodes.Stelem_I8
        || op == OpCodes.Stelem_R4 || op == OpCodes.Stelem_R8 || op == OpCodes.Stelem_I;

    private static bool IsLoadElemOp(OpCode op) =>
        op == OpCodes.Ldelem_Ref || op == OpCodes.Ldelem || op == OpCodes.Ldelema
        || op == OpCodes.Ldelem_I1 || op == OpCodes.Ldelem_U1
        || op == OpCodes.Ldelem_I2 || op == OpCodes.Ldelem_U2
        || op == OpCodes.Ldelem_I4 || op == OpCodes.Ldelem_U4
        || op == OpCodes.Ldelem_I8 || op == OpCodes.Ldelem_I
        || op == OpCodes.Ldelem_R4 || op == OpCodes.Ldelem_R8;

    private static bool IsLoadIndirectOp(OpCode op) =>
        op == OpCodes.Ldobj || op == OpCodes.Ldind_Ref
        || op == OpCodes.Ldind_I1 || op == OpCodes.Ldind_U1
        || op == OpCodes.Ldind_I2 || op == OpCodes.Ldind_U2
        || op == OpCodes.Ldind_I4 || op == OpCodes.Ldind_U4
        || op == OpCodes.Ldind_I8 || op == OpCodes.Ldind_I
        || op == OpCodes.Ldind_R4 || op == OpCodes.Ldind_R8;

    private static bool IsStoreIndirectOp(OpCode op) =>
        op == OpCodes.Stobj || op == OpCodes.Stind_Ref
        || op == OpCodes.Stind_I1 || op == OpCodes.Stind_I2 || op == OpCodes.Stind_I4 || op == OpCodes.Stind_I8
        || op == OpCodes.Stind_I || op == OpCodes.Stind_R4 || op == OpCodes.Stind_R8;

    private static bool IsIntegerClrType(Type t) =>
        t.FullName is "System.Byte" or "System.SByte" or "System.Int16" or "System.UInt16"
            or "System.Int32" or "System.UInt32" or "System.Int64" or "System.UInt64";

    private static SymValue PopOrUnknown(List<SymValue> stack, string hint)
    {
        if (stack.Count == 0)
        {
            return new SymUnknown(hint);
        }
        var top = stack[^1];
        stack.RemoveAt(stack.Count - 1);
        return top;
    }

    private static void PopMany(List<SymValue> stack, int count)
    {
        var remove = Math.Min(count, stack.Count);
        if (remove > 0)
        {
            stack.RemoveRange(stack.Count - remove, remove);
        }
    }

    private static SymValue[] PopArgs(List<SymValue> stack, int paramCount)
    {
        if (paramCount <= 0)
        {
            return [];
        }

        var args = new SymValue[paramCount];
        for (var i = paramCount - 1; i >= 0; i--)
        {
            args[i] = PopOrUnknown(stack, $"arg{i}");
        }
        return args;
    }
}
