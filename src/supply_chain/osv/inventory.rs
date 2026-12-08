//! Build a bounded manifest inventory from a registered project root.

use crate::persist::canonicalize_repository;
use crate::supply_chain::{Dependency, Ecosystem, SupplyChainAnalyzer};
use anyhow::{ensure, Context, Result};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

mod workspaces;

pub(crate) struct Inventory {
    pub(crate) deps: Vec<Dependency>,
    pub(crate) gaps: Vec<String>,
}

/// Discover manifests under the registered root with the same exclusions as indexing.
pub(crate) fn project_inventory(
    root: &Path,
    limits: crate::ignore::IndexLimits,
) -> Result<Inventory> {
    ensure!(
        root.symlink_metadata()?.is_dir() && canonicalize_repository(root)? == root,
        "Project root changed"
    );
    let walker = ignore::WalkBuilder::new(root)
        .require_git(false)
        .follow_links(false)
        .add_custom_ignore_filename(".narsilignore")
        .filter_entry(|entry| {
            entry.depth() == 0
                || !entry.file_type().is_some_and(|kind| kind.is_dir())
                || !entry
                    .file_name()
                    .to_str()
                    .is_some_and(crate::ignore::is_denied_dir_name)
        })
        .sort_by_file_path(|a, b| a.cmp(b))
        .build();
    let mut manifests = BTreeSet::new();
    let mut gaps = Vec::new();
    for (i, item) in walker.enumerate() {
        if i > limits.max_index_files {
            gaps.push(format!(
                "Dependency discovery stopped after {} entries",
                limits.max_index_files
            ));
            break;
        }
        let entry = match item {
            Ok(entry) => entry,
            Err(error) => {
                gaps.push(error.to_string());
                continue;
            }
        };
        let Some(name) = entry.file_name().to_str() else {
            continue;
        };
        if Ecosystem::from_file(name) != Ecosystem::Unknown
            || matches!(
                name,
                "pnpm-lock.yaml"
                    | "npm-shrinkwrap.json"
                    | "uv.lock"
                    | "poetry.lock"
                    | "Pipfile.lock"
                    | "bun.lock"
                    | "bun.lockb"
                    | "packages.lock.json"
            )
        {
            manifests.insert(entry.into_path());
        }
    }

    inventory_from_manifests(root, limits, manifests, gaps)
}

/// Isolate discovery from reads, so a concurrently removed manifest only reduces coverage.
pub(super) fn inventory_from_manifests(
    root: &Path,
    limits: crate::ignore::IndexLimits,
    manifests: BTreeSet<PathBuf>,
    mut gaps: Vec<String>,
) -> Result<Inventory> {
    let analyzer = SupplyChainAnalyzer::new();
    let mut deps = Vec::new();
    if manifests.is_empty() {
        gaps.push("No dependency manifests were found in the scanned project".into());
    }
    let mut paths: Vec<_> = manifests.iter().collect();
    // A manifest can inherit coverage only from a successfully read lock.
    paths.sort_by_key(|p| match p.file_name().and_then(|n| n.to_str()) {
        Some("Cargo.lock" | "npm-shrinkwrap.json") => 0,
        Some("package-lock.json") => 1,
        _ => 2,
    });
    let mut locked_npm = HashSet::new();
    let mut locked_locals: HashMap<&Path, HashSet<(String, String)>> = HashMap::new();
    let members = workspaces::members(root, &manifests, limits.max_file_size, &mut gaps)
        .unwrap_or_else(|error| {
            gaps.push(error.to_string());
            HashMap::new()
        });
    for path in paths {
        let label = path.strip_prefix(root)?.display();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        let directory = path.parent().context("Manifest has no parent directory")?;
        if name == "Cargo.toml"
            && (locked_locals.contains_key(directory)
                || members.get(directory).is_some_and(|m| {
                    locked_locals
                        .get(m.root.as_path())
                        .is_some_and(|packages| packages.contains(&m.identity))
                }))
        {
            continue;
        }
        if (matches!(name, "package.json" | "package-lock.json") && locked_npm.contains(directory))
            || (name == "go.sum" && manifests.contains(&path.with_file_name("go.mod")))
        {
            continue;
        }
        if !matches!(
            name,
            "Cargo.toml"
                | "Cargo.lock"
                | "package-lock.json"
                | "npm-shrinkwrap.json"
                | "package.json"
                | "requirements.txt"
                | "go.mod"
        ) {
            gaps.push(format!("{label}: unsupported dependency manifest"));
            continue;
        }
        let contents = match read_manifest(path, limits.max_file_size) {
            Ok(contents) => contents,
            Err(error) => {
                gaps.push(format!("{label}: {error:#}"));
                continue;
            }
        };
        let parsed = match name {
            "Cargo.lock" => analyzer
                .parse_cargo_lock_content(&contents)
                .inspect(|deps| {
                    locked_locals.insert(
                        directory,
                        deps.iter()
                            .filter(|d| d.source.is_none())
                            .map(|d| (d.name.clone(), d.version.clone()))
                            .collect(),
                    );
                }),
            "package-lock.json" | "npm-shrinkwrap.json" => {
                analyzer.parse_package_lock_content(&contents).inspect(|_| {
                    locked_npm.insert(directory);
                })
            }
            "Cargo.toml" => {
                let manifest = match toml::from_str::<toml::Value>(&contents) {
                    Ok(manifest) => manifest,
                    Err(error) => {
                        gaps.push(format!("{label}: {error}"));
                        continue;
                    }
                };
                gaps.push(format!("{label}: no resolved lockfile covers this manifest; transitive versions are unverified"));
                analyzer.parse_cargo_manifest(&manifest)
            }
            "package.json" => {
                gaps.push(format!("{label}: no resolved lockfile in this directory; transitive versions are unverified"));
                analyzer.parse_package_json_content(&contents)
            }
            "requirements.txt" => {
                if contents
                    .lines()
                    .any(|line| line.trim_start().starts_with('-'))
                {
                    gaps.push(format!(
                        "{label}: included requirements and pip options are unresolved"
                    ));
                }
                gaps.push(format!(
                    "{label}: only explicitly listed versions can be checked"
                ));
                analyzer.parse_requirements_content(&contents)
            }
            "go.mod" => {
                if contents
                    .lines()
                    .any(|line| line.split_whitespace().next() == Some("replace"))
                {
                    gaps.push(format!(
                        "{label}: Go replacements require a resolved module inventory"
                    ));
                    continue;
                }
                Ok(analyzer.parse_go_mod_content(&contents))
            }
            _ => unreachable!("only supported manifests are read"),
        };
        match parsed {
            Ok(found) => {
                let available = limits.max_index_files.saturating_sub(deps.len());
                if found.len() > available {
                    deps.extend(found.into_iter().take(available));
                    gaps.push(format!("{label}: dependency limit reached; additional packages and manifests were not checked"));
                    break;
                }
                deps.extend(found);
            }
            Err(error) => gaps.push(format!("{label}: {error}")),
        }
    }
    Ok(Inventory { deps, gaps })
}

fn read_manifest(path: &Path, max_bytes: u64) -> Result<String> {
    let metadata = path.symlink_metadata().context("manifest is unavailable")?;
    ensure!(
        metadata.is_file() && metadata.len() <= max_bytes && canonicalize_repository(path)? == path,
        "manifest is linked, unavailable or exceeds the file-size limit"
    );
    let file = std::fs::File::open(path)?;
    let mut contents = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut contents)?;
    ensure!(
        contents.len() as u64 <= max_bytes && canonicalize_repository(path)? == path,
        "manifest changed or exceeds the file-size limit"
    );
    Ok(contents)
}
