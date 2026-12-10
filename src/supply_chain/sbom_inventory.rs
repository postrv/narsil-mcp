//! Discover manifest evidence for offline SBOMs without invoking package managers.

use super::{
    manifests, npm_scopes, workspaces, Dependency, Ecosystem, SbomCoverage, SupplyChainAnalyzer,
};
use crate::{ignore::IndexLimits, inventory_files};
use anyhow::{ensure, Context, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

pub(crate) struct Package {
    pub dep: Dependency,
    pub locked: bool,
    pub manifests: BTreeSet<String>,
}

pub(crate) struct Inventory {
    pub packages: Vec<Package>,
    pub coverage: SbomCoverage,
}

pub(crate) fn recognizes(name: &str) -> bool {
    Ecosystem::from_file(name) != Ecosystem::Unknown
}

fn is_lockfile(name: &str) -> bool {
    matches!(
        name,
        "Cargo.lock"
            | "pnpm-lock.yaml"
            | "npm-shrinkwrap.json"
            | "package-lock.json"
            | "yarn.lock"
            | "bun.lock"
            | "composer.lock"
            | "uv.lock"
            | "poetry.lock"
            | "Pipfile.lock"
            | "packages.lock.json"
            | "Gemfile.lock"
            | "gradle.lockfile"
            | "Package.resolved"
            | "pubspec.lock"
            | "mix.lock"
            | "Podfile.lock"
            | "conan.lock"
    )
}

fn parse(
    analyzer: &SupplyChainAnalyzer,
    name: &str,
    text: &str,
    partial_manifest: &mut bool,
    importers: &mut BTreeMap<String, HashSet<String>>,
) -> Result<Vec<Dependency>> {
    let parsed = match name {
        "Cargo.lock" => analyzer.parse_cargo_lock_content(text),
        "Cargo.toml" => analyzer.parse_cargo_manifest(&toml::from_str(text)?),
        "package-lock.json" | "npm-shrinkwrap.json" => analyzer.parse_package_lock_content(text),
        "package.json" => analyzer.parse_package_json_content(text),
        "yarn.lock" => return manifests::yarn_lock(text, importers, partial_manifest),
        "bun.lock" => return manifests::bun_lock(text, importers, partial_manifest),
        "go.mod" => Ok(analyzer.parse_go_mod_content(text)),
        "requirements.txt" => {
            *partial_manifest |= text.lines().any(|l| l.trim_start().starts_with('-'));
            return Ok(text
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with(['#', '-']))
                .filter_map(|line| match manifests::python_requirement(line) {
                    Ok(dep) => Some(dep),
                    Err(_) => {
                        *partial_manifest = true;
                        None
                    }
                })
                .collect());
        }
        "pyproject.toml" => return manifests::pyproject(text, partial_manifest),
        "uv.lock" | "poetry.lock" => return manifests::python_lock(text),
        "Pipfile.lock" => return manifests::pipfile_lock(text, partial_manifest),
        "Pipfile" => return manifests::pipfile(text),
        "composer.json" | "composer.lock" => return manifests::composer(text, is_lockfile(name)),
        "Gemfile.lock" => return manifests::bundler(text),
        "Gemfile" => return manifests::gemfile(text),
        "pom.xml" => return manifests::pom(text),
        "gradle.lockfile" => return manifests::gradle_lockfile(text),
        "libs.versions.toml" => return manifests::gradle_version_catalog(text),
        "build.gradle" | "build.gradle.kts" => {
            return manifests::gradle_build(text, name.ends_with(".kts"))
        }
        "packages.lock.json" => return manifests::nuget_lock(text),
        "packages.config" => return manifests::nuget_xml(text, true),
        name if Ecosystem::from_file(name) == Ecosystem::NuGet => {
            return manifests::nuget_xml(text, false)
        }
        "Package.resolved" => return manifests::swift_resolved(text),
        "Package.swift" => return manifests::swift_manifest(text),
        "pubspec.lock" => return manifests::pubspec_lock(text),
        "pubspec.yaml" => return manifests::pubspec_yaml(text),
        "mix.lock" => return manifests::mix_lock(text, partial_manifest),
        "Podfile.lock" => return manifests::podfile_lock(text),
        "vcpkg.json" => return manifests::vcpkg_json(text),
        "conan.lock" => return manifests::conan_lock(text),
        _ => anyhow::bail!("unsupported dependency manifest"),
    };
    parsed.map_err(anyhow::Error::msg)
}

fn name_of(path: &Path) -> &str {
    path.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
}

fn requirements_only(name: &str) -> Option<&'static str> {
    match name {
        "Cargo.toml" | "package.json" | "composer.json" | "pyproject.toml" | "Pipfile"
        | "Gemfile" | "pubspec.yaml" | "Package.swift" | "vcpkg.json" => {
            Some("manifest declarations only; transitive versions are unresolved")
        }
        "pom.xml" => Some("direct Maven declarations only; inheritance, profiles, and dependency management are unresolved"),
        "build.gradle" | "build.gradle.kts" | "libs.versions.toml" => Some("static Gradle declarations only; dynamic plugins, BOMs, and transitive resolution are unresolved"),
        "requirements.txt" => Some("listed Python requirements only; includes, pip options, and environment selection are unresolved"),
        "go.mod" => Some("listed Go requirements only; replacements and module graph selection are unresolved"),
        name if Ecosystem::from_file(name) == Ecosystem::NuGet && !is_lockfile(name) => Some("NuGet declarations only; MSBuild imports, conditions, and central versions are unresolved"),
        _ => None,
    }
}

pub(super) fn collect(
    root: &Path,
    limits: IndexLimits,
    analyzer: &SupplyChainAnalyzer,
) -> Result<Inventory> {
    ensure!(
        root.symlink_metadata()?.is_dir(),
        "expected a repository directory"
    );
    ensure!(
        root.canonicalize()? == root,
        "registered repository path changed"
    );
    let mut coverage = SbomCoverage::default();
    let mut paths = BTreeSet::new();
    for (count, entry) in inventory_files::walker(root).enumerate() {
        if count > limits.max_index_files {
            coverage.gaps.push(format!(
                "Discovery reached the {} entry limit",
                limits.max_index_files
            ));
            break;
        }
        match entry {
            Ok(e)
                if e.file_type().is_some_and(|f| f.is_file()) && recognizes(name_of(e.path())) =>
            {
                paths.insert(e.into_path());
            }
            Err(_) => coverage
                .gaps
                .push("Unable to traverse a repository entry".into()),
            _ => (),
        }
    }
    let inventory = collect_paths(root, limits, analyzer, paths, coverage)?;
    ensure!(
        root.canonicalize()? == root,
        "registered repository path changed"
    );
    Ok(inventory)
}

/// Parse the bounded set of manifest paths collected by a repository inventory.
pub(crate) fn collect_paths(
    root: &Path,
    limits: IndexLimits,
    analyzer: &SupplyChainAnalyzer,
    paths: BTreeSet<PathBuf>,
    mut coverage: SbomCoverage,
) -> Result<Inventory> {
    if paths.is_empty() {
        coverage
            .gaps
            .push("No recognized dependency manifests found".into());
    }
    let members = workspaces::members(
        root,
        &paths,
        limits.max_file_size,
        &mut coverage.gaps,
        |path, max| inventory_files::read_text(root, path, max),
    )
    .unwrap_or_else(|e| {
        coverage.gaps.push(e.to_string());
        HashMap::new()
    });
    let mut sorted: Vec<_> = paths.iter().collect();
    sorted.sort_by_key(|p| match name_of(p) {
        "npm-shrinkwrap.json" => 0,
        name if is_lockfile(name) => 1,
        _ => 2,
    });
    let mut locks = HashSet::new();
    let mut cargo_locals = HashMap::new();
    let mut npm_scopes = npm_scopes::Scopes::new(
        paths
            .iter()
            .filter(|p| {
                matches!(
                    name_of(p),
                    "npm-shrinkwrap.json"
                        | "package-lock.json"
                        | "pnpm-lock.yaml"
                        | "yarn.lock"
                        | "bun.lock"
                        | "bun.lockb"
                )
            })
            .filter_map(|p| p.parent().map(Path::to_path_buf))
            .collect(),
    );
    let mut nuget_projects = HashMap::new();
    for path in &paths {
        if matches!(
            path.extension().and_then(|s| s.to_str()),
            Some("csproj" | "fsproj" | "vbproj")
        ) {
            *nuget_projects.entry(path.parent()).or_insert(0) += 1;
        }
    }
    let mut packages = BTreeMap::new();
    let mut occurrences = 0;
    let mut bytes_left = 64 * 1024 * 1024;
    for path in sorted {
        let name = name_of(path);
        let dir = path.parent().context("missing manifest directory")?;
        let label = path
            .strip_prefix(root)?
            .iter()
            .map(|p| p.to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        let eco = Ecosystem::from_file(name);
        let locked = is_lockfile(name);
        // Precedence is local to a single resolver. Independent lockfiles for
        // different Python package managers describe separate installations.
        let covered = match name {
            "Cargo.toml" => members.get(dir).is_some_and(|m| {
                cargo_locals
                    .get(&m.root)
                    .is_some_and(|s: &HashSet<_>| s.contains(&m.identity))
            }),
            "go.sum" => paths.contains(&dir.join("go.mod")),
            _ => false,
        };
        let covering_locks: &[&str] = match name {
            "Cargo.toml" => &["Cargo.lock"],
            "package-lock.json" => &["npm-shrinkwrap.json"],
            "composer.json" => &["composer.lock"],
            "Gemfile" => &["Gemfile.lock"],
            "Pipfile" => &["Pipfile.lock"],
            "pyproject.toml" => &["poetry.lock", "uv.lock"],
            "build.gradle" | "build.gradle.kts" => &["gradle.lockfile"],
            "Package.swift" => &["Package.resolved"],
            "pubspec.yaml" => &["pubspec.lock"],
            _ if eco == Ecosystem::NuGet
                && name != "packages.config"
                && !locked
                && nuget_projects.get(&Some(dir)) == Some(&1) =>
            {
                &["packages.lock.json"]
            }
            _ => &[],
        };
        if covered
            || covering_locks
                .iter()
                .any(|lock| locks.contains(&(dir, *lock)))
        {
            continue;
        }
        if !locked && requirements_only(name).is_none() {
            coverage
                .gaps
                .push(format!("{label}: unsupported dependency manifest"));
            continue;
        }
        let content =
            match inventory_files::read_text(root, path, limits.max_file_size.min(bytes_left)) {
                Ok(content) => content,
                Err(e) => {
                    coverage
                        .gaps
                        .push(format!("{label}: could not read manifest ({e})"));
                    continue;
                }
            };
        bytes_left = bytes_left.saturating_sub(content.len() as u64);
        let mut complete = true;
        let mut partial_manifest = false;
        let mut importers = BTreeMap::new();
        let parsed = if name == "pnpm-lock.yaml" {
            manifests::pnpm(&content).map(|parsed| {
                complete = !parsed.incomplete;
                if complete {
                    for (importer, names) in parsed.importers {
                        npm_scopes.record(dir, &importer, names);
                    }
                } else {
                    coverage.gaps.push(format!(
                        "{label}: unresolved pnpm package records or importer versions"
                    ));
                }
                parsed.packages
            })
        } else {
            parse(
                analyzer,
                name,
                &content,
                &mut partial_manifest,
                &mut importers,
            )
        };
        let mut deps = match parsed {
            Ok(deps) => deps,
            Err(_) => {
                coverage
                    .gaps
                    .push(format!("{label}: invalid or unsupported manifest contents"));
                continue;
            }
        };
        if partial_manifest {
            complete = false;
            let reason = if eco == Ecosystem::PyPI {
                "unsupported Python requirement entries or dynamic dependencies were skipped"
            } else {
                "unsupported package sources or entries were skipped"
            };
            coverage.gaps.push(format!("{label}: {reason}"));
        }
        if eco == Ecosystem::Npm {
            npm_scopes::normalize_aliases(&mut deps);
        }
        if locked && eco == Ecosystem::Npm && name != "pnpm-lock.yaml" {
            let count = deps.len();
            deps.retain(|d| {
                semver::Version::parse(d.version.strip_prefix('v').unwrap_or(&d.version)).is_ok()
            });
            if deps.len() != count {
                complete = false;
                coverage.gaps.push(format!(
                    "{label}: unresolved npm installations without exact package versions"
                ));
            }
        }
        if locked {
            if complete && name != "pnpm-lock.yaml" {
                locks.insert((dir, name));
            }
            if eco == Ecosystem::Cargo {
                cargo_locals.insert(
                    dir.to_path_buf(),
                    deps.iter()
                        .filter(|d| d.source.is_none())
                        .map(|d| (d.name.clone(), d.version.clone()))
                        .collect(),
                );
            }
            if complete && eco == Ecosystem::Npm && name != "pnpm-lock.yaml" {
                if matches!(name, "yarn.lock" | "bun.lock") {
                    if !importers.contains_key(".") && !importers.contains_key("") {
                        npm_scopes.record_installed(dir, &deps);
                    }
                    let installed: HashSet<_> = deps.iter().map(|d| d.name.as_str()).collect();
                    for (path, mut names) in importers {
                        names.retain(|name| installed.contains(name.as_str()));
                        npm_scopes.record(dir, &path, names);
                    }
                } else {
                    npm_scopes.record_npm(&content, dir, &deps);
                }
            }
        } else if let Some(reason) = requirements_only(name) {
            if let Some(covered) = (name == "package.json")
                .then(|| npm_scopes.names(dir))
                .flatten()
            {
                deps.retain(|dep| !covered.contains(&dep.name));
                if !deps.is_empty() {
                    coverage.gaps.push(format!("{label}: declarations absent from the covering lockfile; versions are unresolved"));
                }
            } else if !deps.is_empty() {
                coverage.gaps.push(format!("{label}: {reason}"));
            }
        }
        // Cargo readers also power the historical license report, which enriches by
        // package name. An SBOM may only assert package-specific license evidence.
        if eco == Ecosystem::Cargo {
            for dep in &mut deps {
                dep.license = None;
            }
        }
        coverage.manifests.push(label.clone());
        let room = limits.max_index_files.saturating_sub(occurrences);
        let truncated = deps.len() > room;
        for dep in deps.into_iter().take(room) {
            occurrences += 1;
            let key = (dep.purl(), dep.source.clone(), dep.checksum.clone(), locked);
            packages
                .entry(key)
                .or_insert_with(|| Package {
                    dep,
                    locked,
                    manifests: BTreeSet::new(),
                })
                .manifests
                .insert(label.clone());
        }
        if truncated {
            coverage.gaps.push(format!(
                "{label}: reached the {} package occurrence limit",
                limits.max_index_files
            ));
            break;
        }
        if bytes_left == 0 {
            coverage
                .gaps
                .push("Reached the 64 MiB manifest read limit".into());
            break;
        }
    }
    coverage.gaps.sort();
    coverage.gaps.dedup();
    coverage.manifests.sort();
    Ok(Inventory {
        packages: packages.into_values().collect(),
        coverage,
    })
}
