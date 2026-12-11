set shell := ["bash", "-euo", "pipefail", "-c"]
set windows-shell := ["powershell.exe", "-NoLogo", "-Command"]
export RUSTDOCFLAGS := env("RUSTDOCFLAGS", "-D warnings")

default:
    @just --list

setup-hooks:
    lefthook install

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all -- --check

lint:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

test *args:
    cargo nextest run --workspace --all-features --no-tests=warn --hide-progress-bar {{args}}

test-pkg crate *args:
    cargo nextest run -p {{crate}} --all-features --no-tests=warn --hide-progress-bar {{args}}

arch:
    cargo nextest run -p valleyd-server --test workspace_invariants --hide-progress-bar

bench:
    cargo nextest run --release -p valleyd-server --test load_and_security_bench --hide-progress-bar

doctest:
    cargo test --workspace --all-features --doc

doc:
    cargo doc --workspace --no-deps --all-features

quick: fmt-check lint test

check: fmt-check lint test doctest doc

deny:
    cargo deny check -A license-not-encountered

secrets:
    gitleaks git --redact --verbose --no-banner
    gitleaks git --pre-commit --redact --verbose --no-banner

ci: check deny secrets
