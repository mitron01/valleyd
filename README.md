# valleyd

[![CI](https://github.com/mitron01/valleyd/actions/workflows/ci.yml/badge.svg)](https://github.com/mitron01/valleyd/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Rust 2024](https://img.shields.io/badge/Rust-2024%20edition-orange.svg)](./rust-toolchain.toml)
[![Status: Pre-Alpha](https://img.shields.io/badge/status-pre--alpha-yellow.svg)](#status)

<a id="status"></a>
> **Status: Pre-Alpha / WIP — wire codecs pending live Stardew Valley 1.6.15 verification.**
> The transport layer (`lidgren`), world simulation, storage backends, plugin API, Control API, and standalone server runtime are implemented and verified with offline unit, property, loopback, and load tests. Stardew Valley 1.6.15 wire codecs are provisional, isolated behind codec traits, and pending live client capture verification.

Clean-room (**MIT**) standalone multiplayer server **engine & platform** for **Stardew Valley 1.6.15**, written in pure **Rust** from scratch — including a custom Sans-I/O Lidgren Gen3 UDP transport.

## Highlights

- **Vanilla Stardew Valley 1.6.15 first:** targets standard LAN UDP (`24642`) connections without requiring client-side mods.
- **Universal server platform:** clean authoritative core without hardcoded game modes, supporting both small friend servers (single binary + embedded SQLite) and larger public servers (PostgreSQL + Docker Compose + Control REST/WebSocket API + Prometheus `/metrics`).
- **Extensible server-side Plugin API:** Sans-I/O Rust Plugin API v1 with lifecycle management, 6-priority `EventBus` (`Cancel`/`Modify`/`Monitor`), typed hierarchical commands, hierarchical permissions, virtual-time scheduler, isolated KV/PDC storage, and custom SMAPI channels (planned future WebAssembly Component Model and Lua adapters).
- **Optional SMAPI support:** configurable admission policy (`vanilla_only`, `allow_smapi`, `require_mods`) with `ModContext (255)` and `ModMessage (254)` routing.
- **Safety & determinism:** `#![forbid(unsafe_code)]`, strict Clippy lints, Sans-I/O state machines, `O(k)` per-location AOI routing, delta validation/rollback, and transport-level rate limiting and anti-amplification guards.

## Workspace Layout

| Path | Description |
| :--- | :--- |
| `crates/lidgren` | Reusable, game-agnostic clean-room **Lidgren.Network Gen3** Sans-I/O + async UDP transport (`MTU = 1200`, `ReliableOrdered`, fragmentation, handshake, rate limiting). |
| `crates/sdv-protocol` | Stardew Valley 1.6.15 wire envelopes, `.NET` binary codecs, compression (`flate2`), `Netcode` (`NetRoot` XML & `NetFields` `BitArray` deltas), chat with Cyrillic `LanguageCode::Ru` detection, SMAPI `254`/`255`, `.vcap` capture format, and `MockClient`. |
| `crates/valleyd-proxy` | Local Lidgren MITM proxy and `.vcap` capture utility (`record`, `inspect`, `replay`). |
| `crates/valleyd-world` | Authoritative world simulation, `O(k)` location AOI router and interior instances, `WorldClock`, AFK-resilient day-sync barriers, delta validation/rollback, `StorageBackend` (SQLite + PostgreSQL), autosave, starter world generator, and local XML save importer. |
| `crates/valleyd-plugin` | Universal server-side Plugin API v1 (`Plugin`, `EventBus`, `CommandRegistry`, `PermissionProvider`, `PluginScheduler`, `PluginStorage`, `CustomChannelRegistry`). |
| `crates/valleyd-api` | Isolated HTTP REST + WebSocket Control API (`axum`), RBAC + Argon2id authentication, OpenAPI 3.1 spec, and Prometheus `/metrics` (loopback-only by default). |
| `crates/valleyd-server` | Standalone `valleyd` server binary (`server.toml` + `VALLEYD_*` env, CLI, interactive console, graceful shutdown, offline load & security benchmark harness). |
| `examples/` | Reference plugins built on `valleyd-plugin` (`example-greeter`, `example-essentials`). |
| `tools/schema-extractor` | Standalone .NET 8 metadata inspection utility (`MetadataLoadContext`) to extract `protocol_1.6.15.json` from a local licensed Stardew Valley installation without executing or decompiling game code (see [`tools/schema-extractor/README.md`](./tools/schema-extractor/README.md)). |

For crate dependency boundaries and design details, see [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md).

## Plugin Examples

Two reference plugins demonstrate the Rust Plugin API v1 offline without requiring a live game client:

- **`example-greeter`** ([`examples/example-greeter/`](./examples/example-greeter/)): lifecycle hooks, `PlayerJoin` / `ChatMessage` event handling, `/motd` and `/greet` commands, KV + player PDC persistence, and periodic announcements via `PluginScheduler`.
- **`example-essentials`** ([`examples/example-essentials/`](./examples/example-essentials/)): plugin dependency ordering, multi-priority `EventBus` hooks (`PlayerWarp`, `LocationDeltaValidate`, `DayTransition`), `/ping`, `/warp`, `/home`, `/kick` commands, delayed teleports, and a typed JSON SMAPI `CustomChannel`.

Run them with Cargo:

```bash
cargo run -p valleyd-plugin --example example-greeter
cargo run -p valleyd-plugin --example example-essentials
```

## Build & Run

### Prerequisites

- Rust toolchain (`stable`, edition 2024 — see [`rust-toolchain.toml`](./rust-toolchain.toml))
- Optional developer tooling: [`just`](https://github.com/casey/just), [`cargo-nextest`](https://nexte.st/), [`cargo-deny`](https://embarkstudios.github.io/cargo-deny/), [`gitleaks`](https://github.com/gitleaks/gitleaks), [`lefthook`](https://github.com/evilmartians/lefthook)

### Building and Running with Cargo

```bash
# Build the standalone server binary
cargo build --release -p valleyd-server

# Validate the example configuration
cargo run -p valleyd-server -- check-config --config server.toml.example

# Initialize a starter world and run with SQLite
cp server.toml.example server.toml
cargo run -p valleyd-server -- world init --config server.toml
cargo run -p valleyd-server -- start --config server.toml
```

Every setting in [`server.toml.example`](./server.toml.example) can also be overridden through `VALLEYD_*` environment variables.

### Development Tasks (`just`)

```bash
just --list        # list available recipes
just setup-hooks   # install git hooks via lefthook
just quick         # fmt-check + clippy (-D warnings) + nextest
just check         # quick + doctests + rustdoc (-D warnings)
just bench         # run release-mode offline load & security benchmark suite
just ci            # check + cargo-deny + gitleaks
```

Without `just`, run the Cargo equivalents directly:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
```

### Docker Compose (PostgreSQL + `valleyd`)

```bash
cp .env.example .env
# Edit .env and set a strong POSTGRES_PASSWORD
docker compose up -d
```

By default, [`docker-compose.yml`](./docker-compose.yml) exposes Stardew Valley LAN UDP on port `24642/udp` and binds the Control API strictly to host loopback (`127.0.0.1:8080`).

## How to Help

`valleyd` is actively looking for early contributors and reviewers:

- **Verify 1.6.15 wire codecs:** if you own a licensed copy of Stardew Valley 1.6.15, you can run `tools/schema-extractor` and `valleyd-proxy` locally and share clean-room observations (compression codec, wire IDs, `NetRoot` framing) without uploading any game files or raw captures.
- **Review `crates/lidgren`:** feedback on the game-agnostic Lidgren.Network Gen3 Sans-I/O API ahead of publishing `lidgren` as a standalone crate on `crates.io`.
- **Test builds & benchmarks:** run the offline test suite and 100-bot benchmark (`just bench`) on Linux, Windows, or macOS and report results.

Check open [`help wanted` issues](https://github.com/mitron01/valleyd/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22) or join [GitHub Discussions](https://github.com/mitron01/valleyd/discussions).

## Clean-Room Policy

This repository is strictly clean-room and contains **zero** copyrighted game assets, `.dll`/`.xnb`/`.exe`/`.pdb` binaries, decompiled source code, save files, local databases, raw traffic captures (`.pcap`/`.vcap`), or extracted `protocol_*.json` schemas. All such files are excluded by `.gitignore` and enforced by automated tests in [`crates/valleyd-server/tests/workspace_invariants.rs`](./crates/valleyd-server/tests/workspace_invariants.rs).

See [`CONTRIBUTING.md`](./CONTRIBUTING.md) before opening a pull request.

## License

Licensed under the [MIT License](./LICENSE).

*Stardew Valley is a trademark of ConcernedApe LLC. `valleyd` is an independent, unofficial clean-room project and is not affiliated with or endorsed by ConcernedApe LLC.*
