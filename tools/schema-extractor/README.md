# schema-extractor

Standalone clean-room C# (.NET 8) metadata inspection tool (`System.Reflection.MetadataLoadContext` + `System.Reflection.Metadata`) for extracting protocol metadata from a locally installed licensed copy of **Stardew Valley 1.6.15** (`Stardew Valley.dll`) **without executing game code** and without C# decompilation.

## Usage

```bash
dotnet run --project tools/schema-extractor -- \
  --game-dir "<PATH_TO_STARDEW_VALLEY>" \
  --out ./protocol_1.6.15.json
```

Additional CLI flags:
- `--assembly <PATH>` — explicit path to `Stardew Valley.dll` (when different from `<game-dir>/Stardew Valley.dll`);
- `--extra-type <NAME>` — additional type containing `NetFields` (repeatable);
- `--compact` — emit compact single-line JSON;
- `--help` / `--version`.

## Extracted Schema (`ProtocolSchema v1`, `schema/protocol-schema.v1.json`)

- **`source`**: assembly metadata, `Game1.version`, and `Multiplayer.protocolVersion` (`const` and `static readonly` from IL `.cctor`, without leaking local filesystem paths);
- **`lidgren`**: `enum Lidgren.Network.NetMessageType` table from the adjacent `Lidgren.Network.dll` (including `ExpandMTURequest`/`ExpandMTUSuccess` wire IDs);
- **`multiplayer`**: numeric constants from `StardewValley.Multiplayer` (`0..31`, etc.) and `LocalizedContentManager+LanguageCode`;
- **`netCompression`**: declared and concrete type of `Program.netCompression`, implementations, constants, methods, and IL summary of referenced types/literals (`ZLibStream`, `1024`, magic bytes);
- **`netFields`**: exact `NetFields` registration order (`BitArray` indices `0..N-1`) via symbolic IL analysis of `initNetFields()` and constructors (`.ctor`) for `Character`, `Farmer`, `GameLocation`, `NetWorldState`, `FarmerTeam`, `NetMutex`, `Object`, `Chest`, and `NetPosition` (plus `declaredNetFields`).

## Offline Tests

```bash
dotnet test tools/schema-extractor/tests/SchemaExtractor.Tests/SchemaExtractor.Tests.csproj
```

Tests compile synthetic clean-room mock assemblies via Roslyn strictly inside the OS temporary directory (`Path.GetTempPath()`), while build outputs go to `tools/schema-extractor/{bin,obj}/tests/`.

## Clean-Room Policy

Build artifacts (`bin/`, `obj/`, `out/`), any `.dll`/`.xnb` binaries, and generated `protocol_*.json` files are excluded via `.gitignore` and verified by `workspace_invariants.rs` — never commit them to the repository.
