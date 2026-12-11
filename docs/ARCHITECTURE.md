# valleyd Architecture

This document summarizes the workspace crate graph, dependency boundaries, Sans-I/O execution model, and repository safety invariants enforced across `valleyd`.

## Crate Graph & Dependency Boundaries

```mermaid
flowchart TD
    server["valleyd-server (bin)"] --> api["valleyd-api (lib)"]
    server --> plugin["valleyd-plugin (lib)"]
    server --> world["valleyd-world (lib)"]
    server --> sdv["sdv-protocol (lib)"]
    server --> lidgren["lidgren (lib)"]
    api --> world
    api --> plugin
    plugin --> world
    plugin --> sdv
    world --> sdv
    proxy["valleyd-proxy (bin)"] --> sdv
    proxy --> lidgren
```

The workspace dependency DAG is enforced automatically by [`crates/valleyd-server/tests/workspace_invariants.rs`](../crates/valleyd-server/tests/workspace_invariants.rs) using `cargo metadata --no-deps`:

| Crate | Allowed Internal Dependencies | Responsibility |
| :--- | :--- | :--- |
| `lidgren` | *(none)* | Game-agnostic Lidgren.Network Gen3 UDP transport (`DEFAULT_MTU = 1200`, `DEFAULT_MAX_RECEIVE_MTU = 1408`, 5-byte frame header, all 32 `ReliableOrdered` channels with `seq mod 1024` and window 64, ACK batches, 4x LEB128 fragmentation, handshake, `ExpandMTU` `140`/`141`, per-IP rate limits, anti-amplification). |
| `sdv-protocol` | *(none)* | Pure byte-level Stardew Valley 1.6.15 wire codecs: `OutgoingMessage` envelopes, `.NET BinaryReader`/`BinaryWriter` primitives, `Compressor` abstraction (`flate2`, zip-bomb limits), `ProtocolSchema`-driven `NetFields` `BitArray` deltas, `NetRoot` XML DOM (`quick-xml`, anti-XXE), `ChatMessage` (automatic Cyrillic → `LanguageCode::Ru`), SMAPI `ModContext (255)` / `ModMessage (254)`, `.vcap` capture format, and `MockClient`. |
| `valleyd-world` | `sdv-protocol` | Authoritative world state, virtual system host, dynamic lobby/session management, `O(k)` per-location AOI router and interior instances, `WorldClock`, AFK-resilient day-sync coordinator, incoming delta validation and corrective rollbacks, `StorageBackend` (`sqlx`: SQLite + PostgreSQL), intraday autosave, starter world generator, and local `<SaveGame>` XML importer. |
| `valleyd-plugin` | `valleyd-world`, `sdv-protocol` | Universal server-side Plugin API v1: declarative manifests, dependency-ordered lifecycle, 6-priority `EventBus` (`Cancel`/`Modify`/`Monitor`), `WorldEventBridge`, typed `CommandRegistry`, hierarchical `PermissionProvider`, virtual-time `PluginScheduler`, isolated KV/PDC `PluginStorage`, and post-validation SMAPI `CustomChannelRegistry`. |
| `valleyd-api` | `valleyd-world`, `valleyd-plugin` | Isolated HTTP REST + WebSocket Control API (`axum`), Argon2id + hierarchical RBAC auth, OpenAPI 3.1 generation, and local-recorder Prometheus `/metrics`. Loopback-only (`127.0.0.1`) by default. |
| `valleyd-proxy` | `lidgren`, `sdv-protocol` | Local Lidgren MITM proxy and `.vcap` inspector/replayer (`record`, `inspect`, `replay`) for protocol diagnostics. |
| `valleyd-server` | `lidgren`, `sdv-protocol`, `valleyd-world`, `valleyd-plugin`, `valleyd-api` | Standalone server binary composing all runtime layers (`server.toml` + `VALLEYD_*` env, CLI, interactive operator console, SMAPI policy enforcement, structured logging, graceful shutdown, and offline load/security benchmark harness). Must **not** depend on `valleyd-proxy`. |

## Core Design Principles

### 1. Universal Engine Core (No Hardcoded Game Modes)

`valleyd` separates reusable engine mechanics (transport, protocol, world state, AOI routing, persistence, events, commands, permissions, Control API) from server-specific gameplay modes. Custom gameplay rules and utilities are built as plugins on top of `valleyd-plugin` (see `examples/example-greeter` and `examples/example-essentials`).

### 2. Sans-I/O Core + Thin Async Adapters

Network, protocol, world, and plugin state machines follow a **Sans-I/O** design so core logic stays deterministic and testable without real sockets or wall-clock sleeps:

- **`lidgren`** processes `(timestamp, incoming_datagram)` inputs and emits outbound datagrams, peer events, and timers. A thin `tokio::net::UdpSocket` adapter handles real I/O, while an in-memory lossy network simulator exercises retransmission, reordering, fragmentation, and DoS limits deterministically.
- **`sdv-protocol`** operates strictly on `&[u8]` / `Bytes` slices with explicit allocation and nesting bounds.
- **`valleyd-world`** and **`valleyd-plugin`** advance simulation ticks and scheduled tasks on virtual time (`Duration`), keeping database I/O and HTTP/WebSocket handling isolated outside the simulation tick hot path via bounded async channels.

### 3. Trait-Isolated Provisional Codecs

Wire-level Stardew Valley 1.6.15 details that still require confirmation against a live client (such as `netCompression` framing, `NetFields` registration indices, `NetRoot.WriteFull` wrappers, and day-sync payloads) are isolated behind Rust traits (`EnvelopeCodec`, `Compressor`, `NetRootCodec`, `NetFieldsDeltaCodec`, `*Codec`) and schema tables (`ProtocolSchema`). Adjusting a codec after live verification requires updating a single adapter without changing world or transport logic.

### 4. Isolation of the Control API

`valleyd-api` has no direct access to UDP sockets or world locks. Requests flow through a bounded `ControlClient` / `ControlReceiver` channel with explicit backpressure (`503`) and timeouts (`504`), while telemetry and logs fan out through a bounded `StreamHub` broadcast channel.

## Asset & Safety Invariants

- **No game assets or decompiled code:** no copyrighted game binaries (`.dll`, `.xnb`, `.exe`, `.pdb`), decompiled source code, save files, local databases (`.sqlite`, `.db`), raw packet captures (`.pcap`, `.vcap`), or extracted `protocol_*.json` files may exist in the repository. Local schema extraction is performed on the user's own licensed installation via `tools/schema-extractor` into gitignored paths.
- **Automated enforcement:** `crates/valleyd-server/tests/workspace_invariants.rs` verifies the crate dependency graph, `[lints] workspace = true` inheritance for every workspace crate, and clean-room filesystem/git rules on every test run.
- **Memory & panic safety:** `#![forbid(unsafe_code)]` is enabled workspace-wide, and `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, `unreachable!()`, `dbg!()`, and `std::process::exit()` are denied outside tests via `[workspace.lints.clippy]`.
