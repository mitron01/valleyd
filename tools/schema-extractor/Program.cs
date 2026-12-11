using System.Text;

namespace Valleyd.SchemaExtractor;

public static class Program
{
    public static int Main(string[] args) => Run(args, Console.Out, Console.Error);

    public static int Run(string[] args, TextWriter stdout, TextWriter stderr)
    {
        if (!CliOptions.TryParse(args, out var options, out var parseError) || options is null)
        {
            stderr.WriteLine(parseError ?? "Invalid command-line arguments.");
            stderr.WriteLine(CliOptions.HelpText);
            return 2;
        }

        if (options.ShowHelp)
        {
            stdout.WriteLine(CliOptions.HelpText);
            return 0;
        }

        if (options.ShowVersion)
        {
            stdout.WriteLine(
                $"schema-extractor {ProtocolSchemaDocument.CurrentExtractorVersion} (schemaVersion={ProtocolSchemaDocument.CurrentSchemaVersion})");
            return 0;
        }

        try
        {
            var gameDir = options.ResolveGameDirectory();
            var assemblyPath = options.ResolveAssemblyPath();
            var document = ProtocolExtractor.Extract(gameDir, assemblyPath, options.ExtraTypes);

            var outFull = Path.GetFullPath(options.OutputPath);
            var outParent = Path.GetDirectoryName(outFull);
            if (!string.IsNullOrWhiteSpace(outParent))
            {
                Directory.CreateDirectory(outParent);
            }

            var json = SchemaJson.Serialize(document, indented: !options.Compact);
            File.WriteAllText(outFull, json + Environment.NewLine, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

            stdout.WriteLine(
                $"Extracted ProtocolSchema v{document.SchemaVersion} (protocolVersion={document.Source.ProtocolVersion ?? "unknown"}, " +
                $"multiplayerConstants={document.Multiplayer.Constants.Count}, " +
                $"netFieldsTypes={document.NetFields.Count}, " +
                $"warnings={document.Diagnostics.Warnings.Count}) -> {options.OutputPath}");
            return 0;
        }
        catch (Exception ex) when (
            ex is IOException
            or UnauthorizedAccessException
            or BadImageFormatException
            or TypeLoadException
            or System.Reflection.AmbiguousMatchException
            or InvalidOperationException)
        {
            stderr.WriteLine($"Error: {ex.Message}");
            return 1;
        }
    }
}
