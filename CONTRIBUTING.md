# Contributing to `valleyd`

Thank you for your interest in contributing to `valleyd`!

## Clean-Room Policy (Mandatory)

`valleyd` is a strictly **clean-room** open-source project under the MIT License. All contributions must comply with the following rules:

- **Never commit or submit** copyrighted game assets or binaries (`.dll`, `.xnb`, `.exe`, `.pdb`), decompiled game code, save files (`.sav`), local databases (`.db`, `.sqlite*`), raw traffic dumps (`.pcap`, `.pcapng`, `.vcap`), or extracted `protocol_*.json` schemas.
- **Never copy** decompiled C# code or proprietary data tables from Stardew Valley into code, comments, or tests.
- Protocol behavior must be implemented from clean-room specifications, black-box observation, or locally extracted metadata schemas that stay strictly outside version control.
- Automated checks in `crates/valleyd-server/tests/workspace_invariants.rs` reject forbidden extensions, filenames, and directories.

## Architecture & Code Standards

- **Rust toolchain:** Rust `stable`, edition `2024` (see `rust-toolchain.toml`).
- **Workspace lints:** every workspace crate must inherit `[lints] workspace = true` from the root `Cargo.toml`.
  - `unsafe_code = "forbid"`
  - `missing_docs = "warn"` and `doc_markdown = "warn"` (all `pub` items require rustdoc comments, built with `RUSTDOCFLAGS="-D warnings"`)
  - No `.unwrap()`, `.expect()`, `panic!()`, `dbg!()`, `todo!()`, `unimplemented!()`, `unreachable!()`, or `process::exit()` outside tests
  - Respect `clippy.toml` thresholds (`too_many_lines = 100`, `cognitive_complexity = 25`) without suppressing warnings with `#[allow(clippy::...)]`
- **Crate boundaries:** preserve the workspace dependency DAG documented in [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) and enforced by `workspace_invariants.rs` (for example, `lidgren` must remain completely game-agnostic).
- **Determinism:** prefer Sans-I/O state machines and virtual time over wall-clock `sleep` calls in tests; bind integration tests to ephemeral loopback ports (`127.0.0.1:0`).

## Local Verification

Before opening a pull request, run the full check suite:

```bash
just check   # cargo fmt --check + clippy (-D warnings) + nextest + doctest + rustdoc (-D warnings)
just ci      # check + cargo-deny + gitleaks secret scan
```

If you prefer running tools without `just`:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo nextest run --workspace --all-features --no-tests=warn
cargo test --workspace --all-features --doc
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo deny check -A license-not-encountered
```

Optional git hooks can be installed locally via `just setup-hooks` (`lefthook install`).

## Submitting Changes

1. Keep pull requests focused on a single logical change with clear tests (unit, property, or integration tests).
2. Ensure all CI jobs (Linux check/deny/secrets and Windows lint/test/doc) pass cleanly.
3. By submitting a contribution, you agree that it is your original clean-room work licensed under the [MIT License](./LICENSE).
