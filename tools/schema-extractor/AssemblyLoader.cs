using System.Reflection;
using System.Runtime.InteropServices;

namespace Valleyd.SchemaExtractor;

/// <summary>
/// Read-only <see cref="MetadataAssemblyResolver"/> prioritizing assemblies in the game directory
/// and falling back to the local .NET 8 runtime directory without duplicate-name conflicts.
/// </summary>
internal sealed class GameAssemblyResolver : MetadataAssemblyResolver
{
    private readonly Dictionary<string, string> _assemblyPaths = new(StringComparer.OrdinalIgnoreCase);

    public int LoadedCount { get; private set; }

    public GameAssemblyResolver(string gameDir, string mainAssemblyPath)
    {
        AddDirectory(gameDir, overwriteExisting: true);
        var assemblyDir = Path.GetDirectoryName(mainAssemblyPath);
        if (!string.IsNullOrWhiteSpace(assemblyDir)
            && !string.Equals(assemblyDir, gameDir, StringComparison.OrdinalIgnoreCase))
        {
            AddDirectory(assemblyDir, overwriteExisting: true);
        }

        var mainKey = Path.GetFileNameWithoutExtension(mainAssemblyPath);
        _assemblyPaths[mainKey] = mainAssemblyPath;

        var runtimeDir = RuntimeEnvironment.GetRuntimeDirectory();
        if (!string.IsNullOrWhiteSpace(runtimeDir))
        {
            AddDirectory(runtimeDir, overwriteExisting: false);
        }
    }

    public bool TryGetPath(string simpleName, out string? path) =>
        _assemblyPaths.TryGetValue(simpleName, out path);

    public override Assembly? Resolve(MetadataLoadContext context, AssemblyName assemblyName)
    {
        var name = assemblyName.Name;
        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        if (_assemblyPaths.TryGetValue(name, out var directPath))
        {
            LoadedCount++;
            return context.LoadFromAssemblyPath(directPath);
        }

        // Core library fallback across .NET Framework / .NET 6 / .NET 8 references.
        if ((string.Equals(name, "mscorlib", StringComparison.OrdinalIgnoreCase)
                || string.Equals(name, "netstandard", StringComparison.OrdinalIgnoreCase))
            && _assemblyPaths.TryGetValue("System.Private.CoreLib", out var coreLibPath))
        {
            LoadedCount++;
            return context.LoadFromAssemblyPath(coreLibPath);
        }

        return null;
    }

    private void AddDirectory(string directory, bool overwriteExisting)
    {
        if (!Directory.Exists(directory))
        {
            return;
        }

        foreach (var file in Directory.EnumerateFiles(directory, "*.dll", SearchOption.TopDirectoryOnly))
        {
            var simpleName = Path.GetFileNameWithoutExtension(file);
            if (overwriteExisting || !_assemblyPaths.ContainsKey(simpleName))
            {
                _assemblyPaths[simpleName] = file;
            }
        }
    }
}

/// <summary>
/// Wraps <see cref="MetadataLoadContext"/> and provides fault-tolerant type discovery across
/// <c>Stardew Valley.dll</c> and optional companion assemblies (<c>Lidgren.Network.dll</c>, <c>Netcode.dll</c>).
/// </summary>
internal sealed class LoadedGameContext : IDisposable
{
    private readonly GameAssemblyResolver _resolver;
    private readonly List<string> _warnings;
    private readonly List<Assembly> _searchAssemblies = [];
    private readonly Dictionary<string, AssemblyTokenResolver> _tokenResolvers = new(StringComparer.OrdinalIgnoreCase);
    private List<Type>? _cachedTypes;

    public MetadataLoadContext Context { get; }
    public Assembly MainAssembly { get; }
    public Assembly? LidgrenAssembly { get; }
    public IReadOnlyList<string> Warnings => _warnings;
    public int AssembliesLoaded => _resolver.LoadedCount + _searchAssemblies.Count;

    private LoadedGameContext(
        MetadataLoadContext context,
        GameAssemblyResolver resolver,
        Assembly mainAssembly,
        Assembly? lidgrenAssembly,
        List<Assembly> extraSearchAssemblies,
        List<string> warnings)
    {
        Context = context;
        _resolver = resolver;
        MainAssembly = mainAssembly;
        LidgrenAssembly = lidgrenAssembly;
        _warnings = warnings;
        _searchAssemblies.Add(mainAssembly);
        _searchAssemblies.AddRange(extraSearchAssemblies);
    }

    public static LoadedGameContext Open(string gameDir, string mainAssemblyPath)
    {
        var warnings = new List<string>();
        var resolver = new GameAssemblyResolver(gameDir, mainAssemblyPath);
        var coreName = resolver.TryGetPath("System.Private.CoreLib", out _)
            ? "System.Private.CoreLib"
            : "mscorlib";

        var mlc = new MetadataLoadContext(resolver, coreAssemblyName: coreName);
        try
        {
            var mainAssembly = mlc.LoadFromAssemblyPath(mainAssemblyPath);
            Assembly? lidgrenAssembly = TryLoadCompanion(mlc, resolver, "Lidgren.Network", warnings);

            var extraSearch = new List<Assembly>();
            foreach (var companionName in new[] { "Netcode", "StardewValley.Netcode", "StardewValley.GameData" })
            {
                var companion = TryLoadCompanion(mlc, resolver, companionName, warnings);
                if (companion is not null)
                {
                    extraSearch.Add(companion);
                }
            }

            return new LoadedGameContext(mlc, resolver, mainAssembly, lidgrenAssembly, extraSearch, warnings);
        }
        catch
        {
            mlc.Dispose();
            throw;
        }
    }

    public IReadOnlyList<Type> GetAllSearchTypes()
    {
        if (_cachedTypes is not null)
        {
            return _cachedTypes;
        }

        var types = new List<Type>();
        foreach (var asm in _searchAssemblies)
        {
            types.AddRange(GetTypesSafe(asm));
        }

        _cachedTypes = types;
        return _cachedTypes;
    }

    public IReadOnlyList<Type> GetTypesSafe(Assembly assembly)
    {
        try
        {
            return assembly.GetTypes();
        }
        catch (ReflectionTypeLoadException ex)
        {
            var loaded = ex.Types.Where(t => t is not null).Cast<Type>().ToList();
            var failedCount = ex.Types.Length - loaded.Count;
            _warnings.Add(
                $"Partial type load for '{assembly.GetName().Name}': loaded {loaded.Count}, skipped {failedCount} unresolved types.");
            return loaded;
        }
    }

    /// <summary>
    /// Looks up a type strictly by its exact namespace-qualified <see cref="Type.FullName"/> across
    /// loaded game assemblies without falling back to short names (prevents e.g. <c>System.Object</c>
    /// from colliding with <c>StardewValley.Object</c>).
    /// </summary>
    public Type? FindTypeExact(string fullName)
    {
        foreach (var asm in _searchAssemblies)
        {
            var exact = asm.GetType(fullName, throwOnError: false, ignoreCase: false);
            if (exact is not null)
            {
                return exact;
            }
        }

        return GetAllSearchTypes().FirstOrDefault(t =>
            string.Equals(t.FullName, fullName, StringComparison.Ordinal));
    }

    /// <summary>
    /// Resolves a game type by FQN or short name, falling back to short-name search only for
    /// unqualified names or <c>StardewValley.*</c>/<c>Netcode.*</c> namespaces.
    /// </summary>
    public Type? FindType(string fqnOrShortName)
    {
        var exact = FindTypeExact(fqnOrShortName);
        if (exact is not null)
        {
            return exact;
        }

        var dotIdx = fqnOrShortName.LastIndexOf('.');
        if (dotIdx >= 0
            && !fqnOrShortName.StartsWith("StardewValley.", StringComparison.Ordinal)
            && !fqnOrShortName.StartsWith("Netcode.", StringComparison.Ordinal))
        {
            return null;
        }

        var shortName = dotIdx >= 0 ? fqnOrShortName[(dotIdx + 1)..] : fqnOrShortName;
        var matches = GetAllSearchTypes()
            .Where(t => string.Equals(t.Name, shortName, StringComparison.Ordinal))
            .ToList();
        if (matches.Count == 1)
        {
            return matches[0];
        }

        var preferred = matches.FirstOrDefault(t =>
            t.Namespace is not null
            && t.Namespace.StartsWith("StardewValley", StringComparison.Ordinal));
        return preferred ?? matches.FirstOrDefault();
    }

    public AssemblyTokenResolver? GetTokenResolver(Assembly assembly)
    {
        var location = assembly.Location;
        if (string.IsNullOrWhiteSpace(location) || !File.Exists(location))
        {
            return null;
        }

        if (_tokenResolvers.TryGetValue(location, out var existing))
        {
            return existing;
        }

        try
        {
            var resolver = new AssemblyTokenResolver(assembly, this);
            _tokenResolvers[location] = resolver;
            return resolver;
        }
        catch (Exception ex) when (ex is IOException or BadImageFormatException or InvalidOperationException)
        {
            _warnings.Add($"Failed to open PE metadata for '{assembly.GetName().Name}': {ex.Message}");
            return null;
        }
    }

    public void Dispose()
    {
        foreach (var resolver in _tokenResolvers.Values)
        {
            resolver.Dispose();
        }
        _tokenResolvers.Clear();
        Context.Dispose();
    }

    private static Assembly? TryLoadCompanion(
        MetadataLoadContext mlc,
        GameAssemblyResolver resolver,
        string simpleName,
        List<string> warnings)
    {
        if (!resolver.TryGetPath(simpleName, out var path) || string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        try
        {
            return mlc.LoadFromAssemblyPath(path);
        }
        catch (Exception ex) when (ex is IOException or BadImageFormatException or FileLoadException)
        {
            warnings.Add($"Failed to load companion assembly '{simpleName}': {ex.Message}");
            return null;
        }
    }
}
