# valleyd

[![CI](https://github.com/mitron01/valleyd/actions/workflows/ci.yml/badge.svg)](https://github.com/mitron01/valleyd/actions/workflows/ci.yml)
[![crates.io (lidgren)](https://img.shields.io/crates/v/lidgren.svg)](https://crates.io/crates/lidgren)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Status: Pre-Alpha](https://img.shields.io/badge/status-pre--alpha-yellow.svg)](#status)

<a id="status"></a>
> **Status: Pre-Alpha (WIP).**
> - `crates/lidgren` (Lidgren.Network Gen3 UDP) is wire-tested in both directions against unmodified C# `Lidgren.Network.Core2 1.0.0` (handshake, `ReliableOrdered`, 24 KiB fragmentation, `Ping`/`Pong`, `ExpandMTU`, disconnect).
> - Stardew Valley 1.6.15 game-layer codecs (`crates/sdv-protocol`) are **provisional and NOT yet verified against a live 1.6.15 client**. Live `NetFields` / `SaveSerializer` XML compatibility is the next major milestone.

Experimental MIT-licensed standalone multiplayer server engine for **Stardew Valley 1.6.15**, written in Rust (`unsafe_code = "forbid"`). No copyrighted game binaries, assets, or decompiled code are included in this repository.

## Workspace layout

| Path | Description |
| :--- | :--- |
| `crates/lidgren` | Game-agnostic Lidgren.Network Gen3 UDP transport (Sans-I/O core + optional `tokio-udp` adapter). Also published on [crates.io](https://crates.io/crates/lidgren). |
| `crates/sdv-protocol` | Provisional Stardew Valley 1.6.15 wire envelopes, `.NET` binary codecs, compression (`flate2`), `Netcode` (`NetRoot` XML & `NetFields` `BitArray` deltas), chat (`LanguageCode::Ru` detection), SMAPI `254`/`255`, `.vcap` capture format, and `MockClient`. |
| `crates/valleyd-proxy` | Local Lidgren MITM proxy and `.vcap` inspector/replayer (`record`, `inspect`, `replay`). |
| `crates/valleyd-world` | Authoritative world state, per-location `O(k)` AOI router and interior instances, `WorldClock`, day-sync barriers, delta validation/rollback, `StorageBackend` (`sqlx`: SQLite + PostgreSQL), autosave, starter world generator, and local XML save importer. |
| `crates/valleyd-plugin` | Server-side Rust Plugin API v1 (`Plugin`, 6-priority `EventBus`, typed `CommandRegistry`, `PermissionProvider`, virtual-time `PluginScheduler`, isolated KV/PDC `PluginStorage`, SMAPI `CustomChannelRegistry`). |
| `crates/valleyd-api` | Isolated HTTP REST + WebSocket Control API (`axum`), Argon2id + RBAC auth, OpenAPI 3.1, and Prometheus `/metrics` (loopback-only by default). |
| `crates/valleyd-server` | Standalone `valleyd` binary (`server.toml` + `VALLEYD_*` env, CLI, interactive console, graceful shutdown, offline synthetic bot load & flood benchmark harness). |
| `examples/` | Runnable offline examples built on `valleyd-plugin` (`example-greeter`, `example-essentials`). |
| `tools/schema-extractor` | Local .NET 8 `MetadataLoadContext` inspector to extract `protocol_1.6.15.json` from a local licensed Stardew Valley install without running or decompiling game code (outputs gitignored). |

See [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) for crate dependency boundaries.

## Plugin examples

```bash
cargo run -p valleyd-plugin --example example-greeter
cargo run -p valleyd-plugin --example example-essentials
```

## Build & test

Requires Rust stable (edition 2024, see [`rust-toolchain.toml`](./rust-toolchain.toml)).

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
```

With [`just`](https://github.com/casey/just), `cargo-nextest`, `cargo-deny`, and `gitleaks`:

```bash
just quick   # fmt-check + clippy + nextest
just check   # quick + doctest + rustdoc
just bench   # release-mode offline synthetic bot load & flood benchmark
just ci      # check + cargo-deny + gitleaks
```

### Running the server locally

```bash
cp server.toml.example server.toml
cargo run -p valleyd-server -- check-config --config server.toml
cargo run -p valleyd-server -- world init --config server.toml
cargo run -p valleyd-server -- start --config server.toml
```

### Docker Compose (PostgreSQL + `valleyd`)

```bash
cp .env.example .env
# Edit .env and set POSTGRES_PASSWORD
docker compose up -d
```

[`docker-compose.yml`](./docker-compose.yml) exposes `24642/udp` and binds the Control API to `127.0.0.1:8080`.

## Repository asset policy

This repository contains no copyrighted game assets, `.dll`/`.xnb`/`.exe`/`.pdb` binaries, decompiled game code, save files, local databases, raw traffic captures (`.pcap`/`.vcap`), or extracted `protocol_*.json` files. These exclusions are enforced by `.gitignore` and [`crates/valleyd-server/tests/workspace_invariants.rs`](./crates/valleyd-server/tests/workspace_invariants.rs).

See [`CONTRIBUTING.md`](./CONTRIBUTING.md) before opening a pull request.

## License

MIT License ([LICENSE](./LICENSE)).

*Unofficial project, not affiliated with or endorsed by ConcernedApe LLC. Stardew Valley is a trademark of ConcernedApe LLC.*
