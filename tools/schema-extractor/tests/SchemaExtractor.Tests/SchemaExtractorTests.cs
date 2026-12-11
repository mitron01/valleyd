using System.Buffers.Binary;
using System.Reflection.Emit;
using System.Text.Json;
using Xunit;

namespace Valleyd.SchemaExtractor.Tests;

public sealed class SchemaExtractorTests
{
    [Fact]
    public void CliOptions_ParsesLiveVerificationFlagsAndRejectsInvalidUsage()
    {
        var ok = CliOptions.TryParse(
            [
                "--game-dir", "/tmp/fake-game",
                "--out", "./protocol_1.6.15.json",
                "--extra-type", "StardewValley.CustomBuilding",
                "--compact",
            ],
            out var opts,
            out var error);

        Assert.True(ok, error);
        Assert.NotNull(opts);
        Assert.Equal("/tmp/fake-game", opts!.GameDir);
        Assert.Equal("./protocol_1.6.15.json", opts.OutputPath);
        Assert.Equal(["StardewValley.CustomBuilding"], opts.ExtraTypes);
        Assert.True(opts.Compact);
        Assert.False(opts.ShowHelp);

        Assert.False(CliOptions.TryParse(["--game-dir", "/tmp/only-dir"], out _, out var missingOut));
        Assert.Contains("--out", missingOut, StringComparison.OrdinalIgnoreCase);

        Assert.False(CliOptions.TryParse(["--unknown-flag"], out _, out var unknownErr));
        Assert.Contains("unknown", unknownErr, StringComparison.OrdinalIgnoreCase);

        Assert.True(CliOptions.TryParse(["--help"], out var helpOpts, out _));
        Assert.True(helpOpts!.ShowHelp);
    }

    [Fact]
    public void EndToEnd_ExtractsVersionConstantsCompressionLidgrenAndNetFieldsFromSyntheticAssembly()
    {
        using var fixture = SyntheticGameFixture.Create();
        var outPath = Path.Combine(fixture.GameDir, "nested", "protocol_1.6.15.json");
        var stdout = new StringWriter();
        var stderr = new StringWriter();

        var exitCode = Program.Run(
            [
                "--game-dir", fixture.GameDir,
                "--out", outPath,
                "--extra-type", "StardewValley.CustomBuilding",
            ],
            stdout,
            stderr);

        Assert.Equal(0, exitCode);
        Assert.True(File.Exists(outPath), $"Expected output schema at {outPath}; stderr={stderr}");

        var jsonText = File.ReadAllText(outPath);
        // Clean-room & privacy invariant: local filesystem path must never leak into output JSON.
        Assert.DoesNotContain(fixture.GameDir, jsonText, StringComparison.OrdinalIgnoreCase);

        var doc = JsonSerializer.Deserialize<ProtocolSchemaDocument>(
            jsonText,
            SchemaJson.CreateOptions(indented: false));
        Assert.NotNull(doc);

        // 1. Source & protocolVersion.
        Assert.Equal(ProtocolSchemaDocument.CurrentSchemaVersion, doc!.SchemaVersion);
        Assert.Equal("Stardew Valley", doc.Source.AssemblyName);
        Assert.Equal("1.6.15.24356", doc.Source.AssemblyVersion);
        Assert.Equal("1.6.15", doc.Source.GameVersion);
        Assert.Equal("1.6.15", doc.Source.ProtocolVersion);
        Assert.Contains("protocolVersion", doc.Source.ProtocolVersionSource ?? string.Empty);

        // 2. Lidgren enum extraction (verifies ExpandMTU IDs on Gate L1).
        Assert.True(doc.Lidgren.AssemblyFound);
        Assert.Contains(doc.Lidgren.NetMessageTypes, e => e.Name == "UserReliableOrdered1" && e.Value == 67);
        Assert.Contains(doc.Lidgren.NetMessageTypes, e => e.Name == "ExpandMTURequest" && e.Value == 142);
        Assert.Contains(doc.Lidgren.NetMessageTypes, e => e.Name == "ExpandMTUSuccess" && e.Value == 143);

        // 3. Multiplayer constants (const + static readonly) and LanguageCode enum.
        Assert.Equal("StardewValley.Multiplayer", doc.Multiplayer.TypeName);
        Assert.Contains(doc.Multiplayer.Constants, c => c.Name == "playerMotion" && c.Value == 0 && c.Source == "literal");
        Assert.Contains(doc.Multiplayer.Constants, c => c.Name == "availableFarmhands" && c.Value == 9);
        Assert.Contains(doc.Multiplayer.Constants, c => c.Name == "forceKick" && c.Value == 23);
        Assert.Contains(doc.Multiplayer.Constants, c => c.Name == "readySync" && c.Value == 31);
        Assert.Contains(
            doc.Multiplayer.Constants,
            c => c.Name == "customStaticMessage" && c.Value == 42 && c.Source == "static_init_il");
        Assert.Contains(doc.Multiplayer.LanguageCodes, l => l.Name == "en" && l.Value == 0);
        Assert.Contains(doc.Multiplayer.LanguageCodes, l => l.Name == "ja" && l.Value == 1);
        Assert.Contains(doc.Multiplayer.LanguageCodes, l => l.Name == "ru" && l.Value == 2);

        // 4. Program.netCompression discovery + IL call summary.
        Assert.Equal("StardewValley.Program", doc.NetCompression.FieldOwner);
        Assert.Equal("netCompression", doc.NetCompression.FieldName);
        Assert.Equal("StardewValley.Network.Compress.INetCompression", doc.NetCompression.DeclaredType);
        Assert.Equal("StardewValley.Network.Compress.SyntheticZlibCompression", doc.NetCompression.AssignedConcreteType);
        var impl = Assert.Single(doc.NetCompression.Implementations);
        Assert.Contains(impl.Constants, c => c.Name == "DefaultThreshold" && c.Value == 1024);
        var compressMethod = Assert.Single(impl.Methods, m => m.Name == "CompressAbove");
        Assert.Contains(compressMethod.CalledMembers, m => m.Contains("ZLibStream", StringComparison.Ordinal));
        Assert.Contains(0x78L, compressMethod.IntLiterals);

        // 5. NetFields exact BitArray registration order (inheritance, fluent, getter, params array, nested, ctor).
        var farmer = Assert.Single(doc.NetFields, t => t.TypeName == "StardewValley.Farmer");
        Assert.Equal("il:initNetFields", farmer.ExtractionMethod);
        Assert.Equal(["StardewValley.Character", "StardewValley.Farmer"], farmer.InheritanceChain);
        Assert.Equal(6, farmer.RegisteredFields.Count);
        Assert.Equal(
            [
                (0, "name", "Field", "name", "Netcode.NetString", "System.String"),
                (1, "position", "NestedField", "position.NetFields", "Netcode.NetFields", (string?)null),
                (2, "maxStamina", "Field", "maxStamina", "Netcode.NetInt", "System.Int32"),
                (3, "health", "PropertyGetter", "HealthProperty", "Netcode.NetInt", "System.Int32"),
                (4, "isSitting", "Field", "isSitting", "Netcode.NetBool", "System.Boolean"),
                (5, "mutex.owner", "NestedField", "mutex.owner", "Netcode.NetLong", "System.Int64"),
            ],
            farmer.RegisteredFields.Select(f => (f.Index, f.Name, f.Resolution, f.MemberName, f.NetType, f.ValueType)).ToArray());
        Assert.Contains(farmer.Warnings, w => w.Contains("unregisteredHelper", StringComparison.Ordinal));
        // `position.NetFields` must satisfy declaredNetFields cross-check without a false warning.
        Assert.DoesNotContain(farmer.Warnings, w => w.Contains("position", StringComparison.Ordinal));

        var netMutex = Assert.Single(doc.NetFields, t => t.TypeName == "StardewValley.Network.NetMutex");
        Assert.Equal("il:ctor", netMutex.ExtractionMethod);
        Assert.Equal(["owner", "lockRequest"], netMutex.RegisteredFields.Select(f => f.Name).ToArray());

        var worldState = Assert.Single(doc.NetFields, t => t.TypeName == "StardewValley.Network.NetWorldState");
        Assert.Equal(["currentSeason", "dayOfMonth"], worldState.RegisteredFields.Select(f => f.Name).ToArray());

        var team = Assert.Single(doc.NetFields, t => t.TypeName == "StardewValley.FarmerTeam");
        Assert.Equal(["useSeparateWallets", "money"], team.RegisteredFields.Select(f => f.Name).ToArray());

        var chest = Assert.Single(doc.NetFields, t => t.TypeName == "StardewValley.Objects.Chest");
        Assert.Equal(
            [
                (0, "parentSheetIndex", "Field", "parentSheetIndex"),
                (1, "stack", "Field", "stack"),
                (2, "mutex", "NestedField", "mutex.NetFields"),
            ],
            chest.RegisteredFields.Select(f => (f.Index, f.Name, f.Resolution, f.MemberName)).ToArray());
        Assert.Empty(chest.Warnings);

        var extra = Assert.Single(doc.NetFields, t => t.TypeName == "StardewValley.CustomBuilding");
        Assert.Equal(
            [
                (0, "buildingType", "Field"),
                (1, "condSlot", "Unresolved"),
                (2, "afterCond", "Field"),
            ],
            extra.RegisteredFields.Select(f => (f.Index, f.Name, f.Resolution)).ToArray());
        Assert.Contains(extra.Warnings, w => w.Contains("Unresolved", StringComparison.Ordinal));

        // 6. Verify root JSON keys strictly match protocol-schema.v1.json.
        using var parsedRoot = JsonDocument.Parse(jsonText);
        var rootProps = parsedRoot.RootElement.EnumerateObject().Select(p => p.Name).OrderBy(n => n).ToArray();
        Assert.Equal(
            [
                "diagnostics",
                "extractedAtUtc",
                "extractorVersion",
                "lidgren",
                "multiplayer",
                "netCompression",
                "netFields",
                "schemaVersion",
                "source",
            ],
            rootProps);
    }

    [Fact]
    public void ProgramRun_ReturnsNonZeroForMissingGameDirectory()
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();

        var exitCode = Program.Run(
            ["--game-dir", "/tmp/definitely-missing-sdv-dir-999999", "--out", "/tmp/out.json"],
            stdout,
            stderr);

        Assert.NotEqual(0, exitCode);
        Assert.False(string.IsNullOrWhiteSpace(stderr.ToString()));
    }

    [Fact]
    public void ReleaseOptimization_SeparateNetcode_AndMissingThirdPartyAssembly_SucceedWithoutCrashing()
    {
        using var fixture = SyntheticGameFixture.Create(
            optimization: Microsoft.CodeAnalysis.OptimizationLevel.Release,
            separateNetcodeAssembly: true,
            includeLidgren: false,
            dropExternalDependency: true);

        var outPath = Path.Combine(fixture.GameDir, "compact.json");
        var stdout = new StringWriter();
        var stderr = new StringWriter();

        var exitCode = Program.Run(
            [
                "--assembly", fixture.MainAssemblyPath,
                "--out", outPath,
                "--extra-type", "CustomBuilding",
                "--extra-type", "DerivedWorldState",
                "--compact",
            ],
            stdout,
            stderr);

        Assert.Equal(0, exitCode);
        var jsonText = File.ReadAllText(outPath).Trim();
        Assert.DoesNotContain('\n', jsonText);

        var doc = JsonSerializer.Deserialize<ProtocolSchemaDocument>(
            jsonText,
            SchemaJson.CreateOptions(indented: false));
        Assert.NotNull(doc);

        Assert.False(doc!.Lidgren.AssemblyFound);
        Assert.Empty(doc.Lidgren.NetMessageTypes);
        Assert.Contains(doc.Diagnostics.Warnings, w => w.Contains("Lidgren.Network.dll", StringComparison.Ordinal));

        var farmer = Assert.Single(doc.NetFields, t => t.TypeName == "StardewValley.Farmer");
        Assert.Equal(
            ["name", "position", "maxStamina", "health", "isSitting", "mutex.owner"],
            farmer.RegisteredFields.Select(f => f.Name).ToArray());
        Assert.Equal([0, 1, 2, 3, 4, 5], farmer.RegisteredFields.Select(f => f.Index).ToArray());

        var chest = Assert.Single(doc.NetFields, t => t.TypeName == "StardewValley.Objects.Chest");
        Assert.Equal(["parentSheetIndex", "stack", "mutex"], chest.RegisteredFields.Select(f => f.Name).ToArray());

        var building = Assert.Single(doc.NetFields, t => t.TypeName == "StardewValley.CustomBuilding");
        Assert.Equal(
            [(0, "buildingType", "Field"), (1, "condSlot", "Unresolved"), (2, "afterCond", "Field")],
            building.RegisteredFields.Select(f => (f.Index, f.Name, f.Resolution)).ToArray());

        // Verify constructor-based base..ctor() inheritance traversal.
        var derivedWorld = Assert.Single(doc.NetFields, t => t.TypeName == "StardewValley.Network.DerivedWorldState");
        Assert.Equal("il:ctor", derivedWorld.ExtractionMethod);
        Assert.Equal(
            ["StardewValley.Network.NetWorldState", "StardewValley.Network.DerivedWorldState"],
            derivedWorld.InheritanceChain);
        Assert.Equal(
            ["currentSeason", "dayOfMonth", "year"],
            derivedWorld.RegisteredFields.Select(f => f.Name).ToArray());

        // Verify System.Object is never falsely resolved to StardewValley.Object.
        var compImpl = Assert.Single(doc.NetCompression.Implementations);
        Assert.Equal("System.Object", compImpl.BaseType);
        Assert.DoesNotContain(
            compImpl.Methods.SelectMany(m => m.CalledMembers),
            c => c.StartsWith("StardewValley.Object.", StringComparison.Ordinal));
    }

    [Fact]
    public void IlReader_DecodesSingleByte_TwoByte0xFE_SignedShortBranch_LongBranch_Int64_AndSwitch()
    {
        var bytes = new List<byte>();

        // 0: ldc.i4.s -3  (0x1F, 0xFD)
        bytes.Add(0x1F);
        bytes.Add(unchecked((byte)(sbyte)-3));

        // 2: ldc.i8 0x0102030405060708  (0x21 + 8 bytes LE)
        bytes.Add(0x21);
        var i8Buf = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(i8Buf, 0x0102_0304_0506_0708L);
        bytes.AddRange(i8Buf);

        // 11: ceq (2-byte 0xFE 0x01)
        bytes.Add(0xFE);
        bytes.Add(0x01);

        // 13: brtrue.s -5 (0x2D, 0xFB) -> NextOffset=15, target = 15 + (-5) = 10
        bytes.Add(0x2D);
        bytes.Add(unchecked((byte)(sbyte)-5));

        // 15: switch [2 targets: +4, +8] (0x45 + count=2 + rel0=4 + rel1=8) -> NextOffset = 15 + 1 + 4 + 8 = 28
        bytes.Add(0x45);
        var swBuf = new byte[12];
        BinaryPrimitives.WriteUInt32LittleEndian(swBuf.AsSpan(0, 4), 2);
        BinaryPrimitives.WriteInt32LittleEndian(swBuf.AsSpan(4, 4), 4);
        BinaryPrimitives.WriteInt32LittleEndian(swBuf.AsSpan(8, 4), 8);
        bytes.AddRange(swBuf);

        // 28: br -28 (0x38 + -28 LE) -> NextOffset=33, target = 33 - 28 = 5
        bytes.Add(0x38);
        var brBuf = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(brBuf, -28);
        bytes.AddRange(brBuf);

        // 33: ret (0x2A)
        bytes.Add(0x2A);

        var decoded = IlReader.DecodeBytes([.. bytes], tokenResolver: null);
        Assert.Equal(7, decoded.Count);

        Assert.Equal(OpCodes.Ldc_I4_S, decoded[0].OpCode);
        Assert.Equal(-3, decoded[0].IntOperand);

        Assert.Equal(OpCodes.Ldc_I8, decoded[1].OpCode);
        Assert.Equal(0x0102_0304_0506_0708L, decoded[1].LongOperand);

        Assert.Equal(OpCodes.Ceq, decoded[2].OpCode);

        Assert.Equal(OpCodes.Brtrue_S, decoded[3].OpCode);
        Assert.Equal(-5, decoded[3].IntOperand);
        Assert.Equal(15, decoded[3].NextOffset);

        Assert.Equal(OpCodes.Switch, decoded[4].OpCode);
        Assert.NotNull(decoded[4].SwitchTargets);
        Assert.Equal([32, 36], decoded[4].SwitchTargets!);

        Assert.Equal(OpCodes.Br, decoded[5].OpCode);
        Assert.Equal(-28, decoded[5].IntOperand);

        Assert.Equal(OpCodes.Ret, decoded[6].OpCode);
    }

    [Fact]
    public void PublishedJsonSchemaDocument_IsValidJsonAndMatchesCurrentSchemaVersion()
    {
        var schemaPath = FindSchemaPath(AppContext.BaseDirectory);
        Assert.NotNull(schemaPath);

        using var doc = JsonDocument.Parse(File.ReadAllText(schemaPath!));
        var versionConst = doc.RootElement
            .GetProperty("properties")
            .GetProperty("schemaVersion")
            .GetProperty("const")
            .GetInt32();
        Assert.Equal(ProtocolSchemaDocument.CurrentSchemaVersion, versionConst);
    }

    private static string? FindSchemaPath(string startDir)
    {
        var dir = new DirectoryInfo(startDir);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "schema", "protocol-schema.v1.json");
            if (File.Exists(candidate))
            {
                return candidate;
            }
            dir = dir.Parent;
        }
        return null;
    }
}
