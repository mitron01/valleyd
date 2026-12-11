//! Automated architecture and clean-room invariant tests for the `valleyd` workspace.
//!
//! Runs cross-platform (Linux, Windows, macOS) as part of `just test` / `just check`.
//! Uses `cargo metadata --no-deps` and the `toml` crate so Cargo dependency aliases,
//! target-specific dependency tables, and alternative `[lints]` forms cannot bypass checks.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

const WORKSPACE_CRATES: &[&str] = &[
    "lidgren",
    "sdv-protocol",
    "valleyd-world",
    "valleyd-plugin",
    "valleyd-api",
    "valleyd-proxy",
    "valleyd-server",
];

const FORBIDDEN_EXTENSIONS: &[&str] = &[
    "dll",
    "xnb",
    "exe",
    "pdb",
    "pcap",
    "pcapng",
    "vcap",
    "dmp",
    "sav",
    "sqlite",
    "sqlite3",
    "sqlite-wal",
    "sqlite-shm",
    "sqlite-journal",
    "db",
    "db-wal",
    "db-shm",
];

const FORBIDDEN_DIRS: &[&str] = &[
    "dumps",
    "captures",
    "saves",
    "decompiled",
    "extracted",
    "local-data",
];

/// Exact relative directory prefixes ignored during filesystem walks (gitignored build outputs).
const IGNORED_WALK_PREFIXES: &[&str] = &[
    "tools/schema-extractor/bin",
    "tools/schema-extractor/obj",
    "tools/schema-extractor/out",
    "tools/lidgren-interop/csharp/bin",
    "tools/lidgren-interop/csharp/obj",
];

struct WorkspacePackage {
    name: String,
    manifest_path: PathBuf,
    dependencies: BTreeSet<String>,
}

fn workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            format!(
                "failed to resolve workspace root from {}",
                manifest_dir.display()
            )
        })
}

fn allowed_internal_deps(crate_name: &str) -> Option<&'static [&'static str]> {
    match crate_name {
        "lidgren" | "sdv-protocol" => Some(&[]),
        "valleyd-world" => Some(&["sdv-protocol"]),
        "valleyd-plugin" => Some(&["valleyd-world", "sdv-protocol"]),
        "valleyd-api" => Some(&["valleyd-world", "valleyd-plugin"]),
        "valleyd-proxy" => Some(&["lidgren", "sdv-protocol"]),
        "valleyd-server" => Some(&[
            "lidgren",
            "sdv-protocol",
            "valleyd-world",
            "valleyd-plugin",
            "valleyd-api",
        ]),
        _ => None,
    }
}

fn load_workspace_packages(root: &Path) -> Result<Vec<WorkspacePackage>, String> {
    let cargo_bin = env!("CARGO");
    let manifest = root.join("Cargo.toml");
    let output = Command::new(cargo_bin)
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(&manifest)
        .output()
        .map_err(|err| format!("failed to execute cargo metadata: {err}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("cargo metadata failed: {stderr}"));
    }

    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|err| format!("failed to parse cargo metadata JSON: {err}"))?;

    let packages = metadata
        .get("packages")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "cargo metadata missing 'packages' array".to_owned())?;

    let mut result = Vec::with_capacity(packages.len());
    for pkg in packages {
        let name = pkg
            .get("name")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "cargo metadata package missing 'name'".to_owned())?
            .to_owned();

        let manifest_path = pkg
            .get("manifest_path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("package '{name}' missing 'manifest_path'"))?;

        let mut dependencies = BTreeSet::new();
        if let Some(deps) = pkg
            .get("dependencies")
            .and_then(serde_json::Value::as_array)
        {
            for dep in deps {
                if let Some(dep_name) = dep.get("name").and_then(serde_json::Value::as_str) {
                    dependencies.insert(dep_name.to_owned());
                }
            }
        }

        result.push(WorkspacePackage {
            name,
            manifest_path: PathBuf::from(manifest_path),
            dependencies,
        });
    }

    Ok(result)
}

fn has_workspace_lints_inheritance(manifest_toml: &str) -> Result<bool, String> {
    let parsed: toml::Table = manifest_toml
        .parse()
        .map_err(|err| format!("invalid Cargo.toml: {err}"))?;

    Ok(parsed
        .get("lints")
        .and_then(|lints| lints.get("workspace"))
        .and_then(toml::Value::as_bool)
        == Some(true))
}

fn check_forbidden_path(rel_path: &str, violations: &mut Vec<String>) {
    let normalized = rel_path.replace('\\', "/");
    let path = Path::new(&normalized);

    for component in path.components() {
        if let Component::Normal(part) = component {
            let lower = part.to_string_lossy().to_ascii_lowercase();
            if FORBIDDEN_DIRS.contains(&lower.as_str()) {
                violations.push(format!(
                    "forbidden clean-room directory component '{lower}': {normalized}"
                ));
                return;
            }
        }
    }

    if let Some(file_name) = path.file_name().and_then(|s| s.to_str()) {
        let lower_name = file_name.to_ascii_lowercase();
        if lower_name.starts_with("protocol_")
            && Path::new(&lower_name)
                .extension()
                .is_some_and(|ext| ext == "json")
        {
            violations.push(format!(
                "forbidden extracted schema file found: {normalized}"
            ));
            return;
        }
    }

    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if FORBIDDEN_EXTENSIONS.contains(&lower.as_str()) {
            violations.push(format!(
                "forbidden clean-room file extension '.{lower}': {normalized}"
            ));
        }
    }
}

fn is_ignored_walk_dir(root: &Path, dir: &Path) -> bool {
    let Ok(rel) = dir.strip_prefix(root) else {
        return false;
    };
    let normalized = rel
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    IGNORED_WALK_PREFIXES
        .iter()
        .any(|prefix| normalized == *prefix)
}

fn walk_for_forbidden_files(
    root: &Path,
    dir: &Path,
    violations: &mut Vec<String>,
) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed to read {}: {err}", dir.display()))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| format!("failed to read entry in {}: {err}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            if is_ignored_walk_dir(root, &path) {
                continue;
            }
            walk_for_forbidden_files(root, &path, violations)?;
        } else if let Ok(rel) = path.strip_prefix(root) {
            check_forbidden_path(&rel.to_string_lossy(), violations);
        }
    }
    Ok(())
}

#[test]
fn crate_dependency_boundaries_are_respected() -> Result<(), String> {
    let root = workspace_root()?;
    let packages = load_workspace_packages(&root)?;
    let internal_names: BTreeSet<&str> = WORKSPACE_CRATES.iter().copied().collect();

    for pkg in &packages {
        let allowed = allowed_internal_deps(&pkg.name).ok_or_else(|| {
            format!(
                "unregistered workspace crate '{}': update docs/ARCHITECTURE.md and workspace_invariants.rs",
                pkg.name
            )
        })?;
        let allowed_set: BTreeSet<&str> = allowed.iter().copied().collect();

        for dep in &pkg.dependencies {
            if internal_names.contains(dep.as_str()) && !allowed_set.contains(dep.as_str()) {
                return Err(format!(
                    "crate boundary violation: '{}' must NOT depend on '{}' (allowed internal deps: {allowed:?})",
                    pkg.name, dep
                ));
            }
        }
    }

    Ok(())
}

#[test]
fn all_workspace_crates_inherit_workspace_lints() -> Result<(), String> {
    let root = workspace_root()?;
    let packages = load_workspace_packages(&root)?;

    for pkg in &packages {
        let manifest = fs::read_to_string(&pkg.manifest_path)
            .map_err(|err| format!("failed to read {}: {err}", pkg.manifest_path.display()))?;
        if !has_workspace_lints_inheritance(&manifest)? {
            return Err(format!(
                "crate '{}' is missing `lints.workspace = true` in {}",
                pkg.name,
                pkg.manifest_path.display()
            ));
        }
    }

    Ok(())
}

#[test]
fn clean_room_guardrails_no_forbidden_files() -> Result<(), String> {
    let root = workspace_root()?;
    let mut violations = Vec::new();

    // 1. Always scan source/doc/tool/example directories regardless of git availability.
    for dir_name in ["crates", "docs", "tools", "examples"] {
        let dir = root.join(dir_name);
        if dir.is_dir() {
            walk_for_forbidden_files(&root, &dir, &mut violations)?;
        }
    }

    // 2. If inside a git repository, verify all tracked files obey clean-room rules
    // using NUL-delimited output without quoting so non-ASCII/spaced names work reliably.
    if root.join(".git").exists()
        && let Ok(output) = Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(["-c", "core.quotepath=false", "ls-files", "-z"])
            .output()
        && output.status.success()
    {
        for raw_entry in output.stdout.split(|b| *b == 0) {
            if raw_entry.is_empty() {
                continue;
            }
            let rel_path = String::from_utf8_lossy(raw_entry);
            check_forbidden_path(&rel_path, &mut violations);
        }
    }

    if !violations.is_empty() {
        return Err(format!(
            "clean-room violations detected:\n- {}",
            violations.join("\n- ")
        ));
    }

    Ok(())
}

#[test]
fn invariant_helpers_detect_violations_and_valid_lint_forms() -> Result<(), String> {
    assert!(has_workspace_lints_inheritance(
        "[lints]\nworkspace = true\n"
    )?);
    assert!(has_workspace_lints_inheritance("lints.workspace = true\n")?);
    assert!(has_workspace_lints_inheritance(
        "lints = { workspace = true }\n"
    )?);
    assert!(has_workspace_lints_inheritance(
        "[\"lints\"]\nworkspace = true\n"
    )?);
    assert!(!has_workspace_lints_inheritance(
        "[package]\nname = \"x\"\n"
    )?);

    let mut violations = Vec::new();
    check_forbidden_path("Protocol_1.6.15.JSON", &mut violations);
    check_forbidden_path("captures/session.vcap", &mut violations);
    check_forbidden_path("crates/sdv-protocol/decompiled/Farmer.cs", &mut violations);
    check_forbidden_path("Dumps/raw.bin", &mut violations);
    check_forbidden_path("crates/sdv-protocol/Stardew Valley.dll", &mut violations);
    check_forbidden_path("crates/valleyd-world/world.sqlite-wal", &mut violations);
    check_forbidden_path("crates/lidgren/src/bin/demo.rs", &mut violations);
    check_forbidden_path("docs/normal.md", &mut violations);
    assert_eq!(violations.len(), 6);

    Ok(())
}
