namespace Valleyd.SchemaExtractor;

public sealed record CliOptions(
    string? GameDir,
    string? AssemblyPath,
    string OutputPath,
    IReadOnlyList<string> ExtraTypes,
    bool Compact,
    bool ShowHelp,
    bool ShowVersion)
{
    public const string HelpText = """
        valleyd schema-extractor — clean-room .NET 8 MetadataLoadContext protocol extractor

        Usage:
          dotnet run --project tools/schema-extractor -- --game-dir <DIR> --out <PATH> [options]

        Options:
          --game-dir <DIR>       Path to a licensed Stardew Valley 1.6.15 installation directory
          --out <PATH>           Destination JSON path (e.g. ./protocol_1.6.15.json, gitignored)
          --assembly <PATH>      Optional explicit path to Stardew Valley.dll (overrides --game-dir search)
          --extra-type <NAME>    Additional NetFields type FQN or short name to extract (repeatable)
          --compact              Emit compact single-line JSON instead of indented JSON
          -h, --help             Show this help message
          --version              Show extractor and schema version
        """;

    public static bool TryParse(string[] args, out CliOptions? options, out string? error)
    {
        options = null;
        error = null;

        string? gameDir = null;
        string? assemblyPath = null;
        string? outputPath = null;
        var extraTypes = new List<string>();
        var compact = false;

        for (var i = 0; i < args.Length; i++)
        {
            var raw = args[i];
            if (raw is "-h" or "--help")
            {
                options = new CliOptions(null, null, string.Empty, [], false, ShowHelp: true, ShowVersion: false);
                return true;
            }

            if (raw == "--version")
            {
                options = new CliOptions(null, null, string.Empty, [], false, ShowHelp: false, ShowVersion: true);
                return true;
            }

            if (raw == "--compact")
            {
                compact = true;
                continue;
            }

            var (flag, inlineValue) = SplitFlag(raw);
            switch (flag)
            {
                case "--game-dir":
                    if (!TryReadValue(args, ref i, flag, inlineValue, out gameDir, out error))
                    {
                        return false;
                    }
                    break;
                case "--assembly":
                    if (!TryReadValue(args, ref i, flag, inlineValue, out assemblyPath, out error))
                    {
                        return false;
                    }
                    break;
                case "--out":
                    if (!TryReadValue(args, ref i, flag, inlineValue, out outputPath, out error))
                    {
                        return false;
                    }
                    break;
                case "--extra-type":
                    if (!TryReadValue(args, ref i, flag, inlineValue, out var extraType, out error))
                    {
                        return false;
                    }
                    extraTypes.Add(extraType!);
                    break;
                default:
                    error = $"Unknown argument: '{raw}'. Pass --help for usage.";
                    return false;
            }
        }

        if (string.IsNullOrWhiteSpace(gameDir) && string.IsNullOrWhiteSpace(assemblyPath))
        {
            error = "Missing required option --game-dir <DIR> (or --assembly <PATH>).";
            return false;
        }

        if (string.IsNullOrWhiteSpace(outputPath))
        {
            error = "Missing required option --out <PATH>.";
            return false;
        }

        options = new CliOptions(
            gameDir,
            assemblyPath,
            outputPath,
            extraTypes,
            compact,
            ShowHelp: false,
            ShowVersion: false);
        return true;
    }

    public string ResolveGameDirectory()
    {
        if (!string.IsNullOrWhiteSpace(GameDir))
        {
            var full = Path.GetFullPath(GameDir);
            if (!Directory.Exists(full))
            {
                throw new DirectoryNotFoundException($"Game directory does not exist: {full}");
            }
            return full;
        }

        var assemblyFull = ResolveAssemblyPath();
        var parent = Path.GetDirectoryName(assemblyFull);
        if (string.IsNullOrWhiteSpace(parent) || !Directory.Exists(parent))
        {
            throw new DirectoryNotFoundException($"Cannot determine directory for assembly: {assemblyFull}");
        }
        return parent;
    }

    public string ResolveAssemblyPath()
    {
        if (!string.IsNullOrWhiteSpace(AssemblyPath))
        {
            var full = Path.GetFullPath(AssemblyPath);
            if (!File.Exists(full))
            {
                throw new FileNotFoundException($"Assembly file does not exist: {full}", full);
            }
            return full;
        }

        var gameDir = ResolveGameDirectory();
        string[] candidates = ["Stardew Valley.dll", "StardewValley.dll"];
        foreach (var candidate in candidates)
        {
            var path = Path.Combine(gameDir, candidate);
            if (File.Exists(path))
            {
                return path;
            }
        }

        throw new FileNotFoundException(
            $"Could not locate 'Stardew Valley.dll' (or 'StardewValley.dll') inside game directory: {gameDir}");
    }

    private static (string Flag, string? InlineValue) SplitFlag(string raw)
    {
        var eqIdx = raw.IndexOf('=', StringComparison.Ordinal);
        return eqIdx > 0
            ? (raw[..eqIdx], raw[(eqIdx + 1)..])
            : (raw, null);
    }

    private static bool TryReadValue(
        string[] args,
        ref int index,
        string flag,
        string? inlineValue,
        out string? value,
        out string? error)
    {
        error = null;
        if (inlineValue is not null)
        {
            if (string.IsNullOrWhiteSpace(inlineValue))
            {
                value = null;
                error = $"Option '{flag}' requires a non-empty value.";
                return false;
            }
            value = inlineValue;
            return true;
        }

        if (index + 1 >= args.Length)
        {
            value = null;
            error = $"Option '{flag}' requires a value.";
            return false;
        }

        var next = args[++index];
        if (string.IsNullOrWhiteSpace(next))
        {
            value = null;
            error = $"Option '{flag}' requires a non-empty value.";
            return false;
        }

        value = next;
        return true;
    }
}
