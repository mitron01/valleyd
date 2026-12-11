# C# `Lidgren.Network` Wire Interop Harness

Reproducible loopback UDP interoperability test suite between `crates/lidgren` (Rust) and unmodified C# `Lidgren.Network.Core2 1.0.0` (MIT, NuGet).

## What is verified

`run.sh` builds `crates/lidgren/examples/interop_peer.rs` and `csharp/InteropPeer.csproj`, then runs four real UDP loopback sessions:

1. **C# `NetServer` <-> Rust `LidgrenClient`:** `Discovery` (`136`) / `DiscoveryResponse` (`137`), 3-way handshake (`131`/`132`/`133`) with `hail`, `ReliableOrdered` on channels 0 and 5, 24 KiB fragmented payload (`4x LEB128`), and graceful `Disconnect` (`135`).
2. **Rust `LidgrenServer` <-> C# `NetClient`:** same suite in reverse, verifying default Rust outbound MTU (`1200`) and receive MTU (`1408`) against C# `Lidgren.Network` defaults (`1408`).
3. **Rust `LidgrenServer` <-> C# `NetClient` (`ExpandMTU` + RTT):** verifies `Ping` (`129`) / `Pong` (`130`) RTT measurement and `ExpandMTURequest` (`140`) / `ExpandMTUSuccess` (`141`) initiated by C#.
4. **C# `NetServer` <-> Rust `LidgrenClient` (`ExpandMTU` + RTT):** verifies `Ping`/`Pong` RTT and `ExpandMTU` initiated by Rust.

Every case checks zero malformed control frames on the Rust side and clean exit codes on both peers.

## Running

With either a local `.NET 8 SDK` (`dotnet`) or Docker (`mcr.microsoft.com/dotnet/sdk:8.0`):

```bash
./tools/lidgren-interop/run.sh
```

To force Docker even when `dotnet` is installed locally:

```bash
./tools/lidgren-interop/run.sh --docker
```

The C# project is built in a temporary directory and NuGet packages are cached under `${XDG_CACHE_HOME:-$HOME/.cache}/valleyd-lidgren-interop-nuget`, so running the script leaves the repository working tree clean.
