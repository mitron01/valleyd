using System.IO.Compression;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;

namespace Valleyd.SchemaExtractor.Tests;

/// <summary>
/// Compiles clean-room synthetic mock assemblies (<c>Lidgren.Network.dll</c> and
/// <c>Stardew Valley.dll</c>) into an isolated OS temp directory for offline TDD verification.
/// </summary>
internal sealed class SyntheticGameFixture : IDisposable
{
    public string GameDir { get; }
    public string MainAssemblyPath { get; }
    public string LidgrenAssemblyPath { get; }

    private SyntheticGameFixture(string gameDir, string mainAssemblyPath, string lidgrenAssemblyPath)
    {
        GameDir = gameDir;
        MainAssemblyPath = mainAssemblyPath;
        LidgrenAssemblyPath = lidgrenAssemblyPath;
    }

    public static SyntheticGameFixture Create(
        OptimizationLevel optimization = OptimizationLevel.Debug,
        bool separateNetcodeAssembly = false,
        bool includeLidgren = true,
        bool dropExternalDependency = false)
    {
        var dir = Path.Combine(
            Path.GetTempPath(),
            "valleyd-schema-extractor-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);

        var extraRefs = new List<MetadataReference>();
        var externalPath = Path.Combine(dir, "ExternalGameDeps.dll");
        CompileAssembly("ExternalGameDeps", ExternalDepsSource, externalPath, [], optimization);
        extraRefs.Add(MetadataReference.CreateFromFile(externalPath));

        var lidgrenPath = Path.Combine(dir, "Lidgren.Network.dll");
        if (includeLidgren)
        {
            CompileAssembly("Lidgren.Network", LidgrenSource, lidgrenPath, [], optimization);
            extraRefs.Add(MetadataReference.CreateFromFile(lidgrenPath));
        }

        var mainSource = SyntheticGameSource;
        if (separateNetcodeAssembly)
        {
            var netcodePath = Path.Combine(dir, "Netcode.dll");
            CompileAssembly("Netcode", NetcodeOnlySource, netcodePath, [], optimization);
            extraRefs.Add(MetadataReference.CreateFromFile(netcodePath));
            mainSource = SyntheticGameWithoutNetcodeSource;
        }

        var mainPath = Path.Combine(dir, "Stardew Valley.dll");
        CompileAssembly("Stardew Valley", mainSource, mainPath, extraRefs, optimization);

        if (dropExternalDependency && File.Exists(externalPath))
        {
            File.Delete(externalPath);
        }

        return new SyntheticGameFixture(dir, mainPath, lidgrenPath);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(GameDir))
            {
                Directory.Delete(GameDir, recursive: true);
            }
        }
        catch (IOException)
        {
            // Best-effort cleanup in OS temp directory.
        }
    }

    private static void CompileAssembly(
        string assemblyName,
        string sourceCode,
        string outputPath,
        IReadOnlyList<MetadataReference> extraReferences,
        OptimizationLevel optimization)
    {
        var syntaxTree = CSharpSyntaxTree.ParseText(
            sourceCode,
            new CSharpParseOptions(LanguageVersion.CSharp12));

        var runtimeDir = Path.GetDirectoryName(typeof(object).Assembly.Location)
            ?? throw new InvalidOperationException("Cannot locate runtime assembly directory.");

        var references = new List<MetadataReference>
        {
            MetadataReference.CreateFromFile(typeof(object).Assembly.Location),
            MetadataReference.CreateFromFile(Path.Combine(runtimeDir, "System.Runtime.dll")),
            MetadataReference.CreateFromFile(typeof(Console).Assembly.Location),
            MetadataReference.CreateFromFile(typeof(ZLibStream).Assembly.Location),
            MetadataReference.CreateFromFile(typeof(Enumerable).Assembly.Location),
        };
        references.AddRange(extraReferences);

        var compilation = CSharpCompilation.Create(
            assemblyName,
            [syntaxTree],
            references,
            new CSharpCompilationOptions(
                OutputKind.DynamicallyLinkedLibrary,
                optimizationLevel: optimization));

        var result = compilation.Emit(outputPath);
        if (!result.Success)
        {
            var diagnostics = string.Join(
                Environment.NewLine,
                result.Diagnostics.Where(d => d.Severity == DiagnosticSeverity.Error));
            throw new InvalidOperationException(
                $"Failed to emit synthetic assembly {assemblyName}:{Environment.NewLine}{diagnostics}");
        }
    }

    private const string ExternalDepsSource = """
        namespace ExternalGameDeps
        {
            public struct ExternalVector2
            {
                public float X;
                public float Y;
            }

            public sealed class ExternalMap
            {
                public string Id { get; set; } = string.Empty;
            }
        }
        """;

    private const string LidgrenSource = """
        namespace Lidgren.Network
        {
            public enum NetMessageType : byte
            {
                Unconnected = 0,
                UserUnreliable = 1,
                UserReliableOrdered1 = 67,
                Ping = 129,
                Pong = 130,
                Connect = 131,
                ConnectResponse = 132,
                ConnectionEstablished = 133,
                Acknowledge = 134,
                Disconnect = 135,
                Discovery = 136,
                DiscoveryResponse = 137,
                ExpandMTURequest = 142,
                ExpandMTUSuccess = 143,
            }
        }
        """;

    private static readonly string SyntheticGameSource =
        SyntheticGameWithoutNetcodeSource + Environment.NewLine + NetcodeOnlySource;

    private const string NetcodeOnlySource = """
        namespace Netcode
        {
            public interface INetSerializable { }

            public interface INetObject<T> where T : INetSerializable
            {
                T NetFields { get; }
            }

            public abstract class NetFieldBase<T, TSelf> : INetSerializable
                where TSelf : NetFieldBase<T, TSelf>
            {
                public T? Value { get; set; }
            }

            public sealed class NetInt : NetFieldBase<int, NetInt> { }
            public sealed class NetString : NetFieldBase<string, NetString> { }
            public sealed class NetBool : NetFieldBase<bool, NetBool> { }
            public sealed class NetLong : NetFieldBase<long, NetLong> { }
            public sealed class NetRef<T> : INetSerializable where T : class { }

            public sealed class NetFields : INetSerializable
            {
                public string Name { get; }
                public NetFields(string name) => Name = name;
                public NetFields SetOwner(object owner) => this;
                public NetFields AddField(INetSerializable field) => this;
                public NetFields AddField(INetSerializable field, string name) => this;
                public NetFields AddFields(params INetSerializable[] fields) => this;
            }
        }
        """;

    private const string SyntheticGameWithoutNetcodeSource = """
        using System;
        using System.IO;
        using System.IO.Compression;
        using Netcode;
        using StardewValley.Network;
        using StardewValley.Network.Compress;

        [assembly: System.Reflection.AssemblyVersion("1.6.15.24356")]

        namespace StardewValley.Network.Compress
        {
            public interface INetCompression
            {
                byte[] CompressAbove(byte[] data, int minSizeToCompress = 1024);
                bool TryDecompressStream(Stream input, out byte[] output);
            }

            public sealed class SyntheticZlibCompression : INetCompression
            {
                public const int DefaultThreshold = 1024;
                public const int HeaderMagic = 0x789C;

                public byte[] CompressAbove(byte[] data, int minSizeToCompress = 1024)
                {
                    if (data.Length < minSizeToCompress)
                    {
                        return data;
                    }

                    using var ms = new MemoryStream();
                    ms.WriteByte(0x78);
                    using (var zlib = new ZLibStream(ms, CompressionLevel.Optimal, leaveOpen: true))
                    {
                        zlib.Write(data, 0, data.Length);
                    }
                    return ms.ToArray();
                }

                public bool TryDecompressStream(Stream input, out byte[] output)
                {
                    output = Array.Empty<byte>();
                    return input.Length > 0;
                }
            }
        }

        namespace StardewValley
        {
            public static class Game1
            {
                public const string version = "1.6.15";
            }

            public static class Program
            {
                public static INetCompression netCompression = new SyntheticZlibCompression();
            }

            public sealed class LocalizedContentManager
            {
                public enum LanguageCode
                {
                    en = 0,
                    ja = 1,
                    ru = 2,
                    zh = 3,
                }
            }

            public class Multiplayer
            {
                public static readonly string protocolVersion = "1.6.15";
                public const byte playerMotion = 0;
                public const byte serverIntroduction = 1;
                public const byte playerIntroduction = 2;
                public const byte locationIntroduction = 3;
                public const byte forceEvent = 4;
                public const byte warpFarmer = 5;
                public const byte locationDelta = 6;
                public const byte locationMessage = 7;
                public const byte availableFarmhands = 9;
                public const byte chatMessage = 10;
                public const byte worldDelta = 12;
                public const byte teamDelta = 13;
                public const byte newDaySync = 14;
                public const byte serverToClientsMessage = 18;
                public const byte forceKick = 23;
                public const byte startNewDaySync = 30;
                public const byte readySync = 31;
                public static readonly byte customStaticMessage = 42;
            }

            public class Character : INetObject<NetFields>
            {
                public NetFields NetFields { get; } = new("Character");
                public readonly NetString name = new();
                public readonly NetPosition position = new();
                public ExternalGameDeps.ExternalMap? externalMap;
                public event Action? OnChanged;

                private void HandleChanged() { }

                protected virtual void initNetFields()
                {
                    // Exercise ldc.r4/ldc.r8 float/double literals before fluent NetFields registration.
                    var scale = 1.5f;
                    var factor = 0.25d;
                    if (scale + (float)factor > 0.0f)
                    {
                        OnChanged += HandleChanged;
                    }
                    NetFields.SetOwner(this)
                        .AddField(name, "name")
                        .AddField(position.NetFields, "position");
                }
            }

            public sealed class Farmer : Character
            {
                public readonly NetInt maxStamina = new();
                private readonly NetInt healthField = new();
                public readonly NetBool isSitting = new();
                public readonly NetMutex mutex = new();
                public readonly NetInt unregisteredHelper = new();

                public NetInt HealthProperty => healthField;

                protected override void initNetFields()
                {
                    base.initNetFields();
                    NetFields
                        .AddField(maxStamina, "maxStamina")
                        .AddField(HealthProperty, "health")
                        .AddFields(isSitting, mutex.owner);
                }
            }

            public class GameLocation : INetObject<NetFields>
            {
                public NetFields NetFields { get; } = new("GameLocation");
                public readonly NetString name = new();
                public readonly NetBool isOutdoors = new();

                protected virtual void initNetFields()
                {
                    NetFields.SetOwner(this)
                        .AddField(name, "name")
                        .AddField(isOutdoors, "isOutdoors");
                }
            }

            public sealed class FarmerTeam : INetObject<NetFields>
            {
                public NetFields NetFields { get; } = new("FarmerTeam");
                public readonly NetBool useSeparateWallets = new();
                public readonly NetInt money = new();

                public FarmerTeam()
                {
                    NetFields.SetOwner(this)
                        .AddField(useSeparateWallets, "useSeparateWallets")
                        .AddField(money, "money");
                }
            }

            public class Object : INetObject<NetFields>
            {
                public NetFields NetFields { get; } = new("Object");
                public readonly NetInt parentSheetIndex = new();
                public readonly NetInt stack = new();

                public Object() { }
                public Object(ExternalGameDeps.ExternalVector2 tile)
                {
                    _ = tile.X;
                }

                protected virtual void initNetFields()
                {
                    NetFields.SetOwner(this)
                        .AddField(parentSheetIndex, "parentSheetIndex")
                        .AddField(stack, "stack");
                }
            }

            public sealed class CustomBuilding : INetObject<NetFields>
            {
                public NetFields NetFields { get; } = new("CustomBuilding");
                public readonly NetString buildingType = new();
                public readonly NetInt branchA = new();
                public readonly NetInt branchB = new();
                public readonly NetInt afterCond = new();
                public bool flag;

                public CustomBuilding()
                {
                    var label = base.ToString();
                    _ = label;

                    NetFields.SetOwner(this)
                        .AddField(buildingType, "buildingType")
                        .AddField(flag ? branchA : branchB, "condSlot")
                        .AddField(afterCond, "afterCond");
                }
            }
        }

        namespace StardewValley.Objects
        {
            public sealed class Chest : StardewValley.Object
            {
                public readonly NetMutex mutex = new();

                public Chest() { }
                public Chest(ExternalGameDeps.ExternalVector2 tile) : base(tile) { }

                protected override void initNetFields()
                {
                    base.initNetFields();
                    NetFields.AddField(mutex.NetFields, "mutex");
                }
            }
        }

        namespace StardewValley.Network
        {
            public sealed class NetMutex : INetObject<NetFields>, INetSerializable
            {
                public NetFields NetFields { get; } = new("NetMutex");
                public readonly NetLong owner = new();
                public readonly NetLong lockRequest = new();

                public NetMutex()
                {
                    NetFields.SetOwner(this)
                        .AddField(owner, "owner")
                        .AddField(lockRequest, "lockRequest");
                }
            }

            public sealed class NetPosition : INetObject<NetFields>, INetSerializable
            {
                public NetFields NetFields { get; } = new("NetPosition");
                public readonly NetInt x = new();
                public readonly NetInt y = new();

                public NetPosition()
                {
                    NetFields.SetOwner(this)
                        .AddField(x, "x")
                        .AddField(y, "y");
                }
            }

            public class NetWorldState : INetObject<NetFields>
            {
                public NetFields NetFields { get; } = new("NetWorldState");
                public readonly NetString currentSeason = new();
                public readonly NetInt dayOfMonth = new();

                public NetWorldState()
                {
                    NetFields.SetOwner(this)
                        .AddField(currentSeason, "currentSeason")
                        .AddField(dayOfMonth, "dayOfMonth");
                }
            }

            public sealed class DerivedWorldState : NetWorldState
            {
                public readonly NetInt year = new();

                public DerivedWorldState() : base()
                {
                    NetFields.AddField(year, "year");
                }
            }
        }
        """;
}
