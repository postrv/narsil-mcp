//! Offline readers for declarative manifests and resolved package records.

use super::{Dependency, Ecosystem};
use anyhow::{bail, ensure, Context, Result};
use roxmltree::Node;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

fn field<'a>(item: &'a Value, key: &str) -> Result<&'a str> {
    item.get(key)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .with_context(|| format!("missing package {key}"))
}

pub(super) fn composer(content: &str, locked: bool) -> Result<Vec<Dependency>> {
    let doc: Value = serde_json::from_str(content)?;
    ensure!(doc.is_object(), "expected Composer object");
    let mut deps = Vec::new();
    if locked {
        ensure!(doc.get("packages").is_some(), "missing Composer packages");
        for key in ["packages", "packages-dev"] {
            if let Some(list) = doc.get(key) {
                for p in list.as_array().context("expected Composer package list")? {
                    deps.push(Dependency::new(
                        field(p, "name")?,
                        field(p, "version")?,
                        Ecosystem::Composer,
                    ));
                }
            }
        }
    } else {
        for key in ["require", "require-dev"] {
            if let Some(map) = doc.get(key) {
                for (name, version) in map.as_object().context("expected Composer requirements")? {
                    // Platform requirements (php, ext-json, lib-*, composer-plugin-api)
                    // have no vendor/package coordinate.
                    if name.contains('/') {
                        deps.push(Dependency::new(
                            name,
                            version.as_str().context("invalid Composer constraint")?,
                            Ecosystem::Composer,
                        ));
                    }
                }
            }
        }
    }
    Ok(deps)
}

pub(super) fn python_lock(content: &str) -> Result<Vec<Dependency>> {
    #[derive(Deserialize)]
    struct Lock {
        package: Vec<Package>,
    }
    #[derive(Deserialize)]
    struct Package {
        name: String,
        version: Option<String>,
        source: Option<toml::Value>,
    }
    let lock: Lock = toml::from_str(content)?;
    lock.package
        .into_iter()
        .filter(|p| {
            p.version.is_some() || p.source.as_ref().and_then(|s| s.get("virtual")).is_none()
        })
        .map(|p| {
            let version = p
                .version
                .context("missing Python lockfile package version")?;
            Ok(Dependency::new(&p.name, &version, Ecosystem::PyPI))
        })
        .collect()
}

pub(super) fn python_requirement(spec: &str) -> Result<Dependency> {
    use std::sync::LazyLock;
    static REQUIREMENT: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\s*\[[^\]]*\])?\s*(.*)$")
            .expect("valid PEP 508 name pattern")
    });
    let spec = spec.split([';', '#']).next().unwrap_or_default().trim();
    let parts = REQUIREMENT
        .captures(spec)
        .context("unsupported Python requirement")?;
    let version = parts[2]
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .trim();
    if version.starts_with('@') {
        return Ok(Dependency::new(
            &parts[1],
            "source reference",
            Ecosystem::PyPI,
        ));
    }
    ensure!(
        version.is_empty() || version.starts_with(['=', '>', '<', '!', '~']),
        "unsupported Python version or direct reference"
    );
    Ok(Dependency::new(
        &parts[1],
        if version.is_empty() { "*" } else { version },
        Ecosystem::PyPI,
    ))
}

pub(super) fn pyproject(content: &str, incomplete: &mut bool) -> Result<Vec<Dependency>> {
    let doc: toml::Value = toml::from_str(content)?;
    let mut deps = Vec::new();
    if let Some(project) = doc.get("project") {
        if project
            .get("dynamic")
            .and_then(toml::Value::as_array)
            .is_some_and(|a| {
                a.iter()
                    .any(|v| matches!(v.as_str(), Some("dependencies" | "optional-dependencies")))
            })
        {
            *incomplete = true;
        }
        let optional = project.get("optional-dependencies");
        *incomplete |= optional.is_some_and(|v| !v.is_table());
        for list in project.get("dependencies").into_iter().chain(
            optional
                .and_then(toml::Value::as_table)
                .into_iter()
                .flat_map(|t| t.values()),
        ) {
            let Some(items) = list.as_array() else {
                *incomplete = true;
                continue;
            };
            for value in items {
                if let Some(dep) = value.as_str().and_then(|s| python_requirement(s).ok()) {
                    deps.push(dep);
                } else {
                    *incomplete = true;
                }
            }
        }
    }
    // PEP 735 dependency-groups (used by uv and modern pip).
    if let Some(groups) = doc.get("dependency-groups").and_then(toml::Value::as_table) {
        for items in groups.values().filter_map(toml::Value::as_array) {
            for value in items {
                if let Some(spec) = value.as_str() {
                    if let Ok(mut dep) = python_requirement(spec) {
                        dep.dev_dependency = true;
                        deps.push(dep);
                    } else {
                        *incomplete = true;
                    }
                } else if value.get("include-group").is_none() {
                    *incomplete = true;
                }
            }
        }
    }
    // Poetry [tool.poetry.dependencies], [tool.poetry.dev-dependencies] and [tool.poetry.group.*.dependencies].
    if let Some(poetry) = doc.get("tool").and_then(|t| t.get("poetry")) {
        let mut tables: Vec<(&toml::map::Map<String, toml::Value>, bool)> = Vec::new();
        if let Some(t) = poetry.get("dependencies").and_then(toml::Value::as_table) {
            tables.push((t, false));
        }
        if let Some(t) = poetry
            .get("dev-dependencies")
            .and_then(toml::Value::as_table)
        {
            tables.push((t, true));
        }
        if let Some(groups) = poetry.get("group").and_then(toml::Value::as_table) {
            for (group_name, group) in groups {
                if let Some(t) = group.get("dependencies").and_then(toml::Value::as_table) {
                    tables.push((t, group_name != "main"));
                }
            }
        }
        for (table, dev) in tables {
            for (name, spec) in table {
                if name.eq_ignore_ascii_case("python") {
                    continue;
                }
                let version = match spec {
                    toml::Value::String(s) => s.as_str(),
                    toml::Value::Table(t) => t
                        .get("version")
                        .and_then(toml::Value::as_str)
                        .unwrap_or_else(|| {
                            if t.get("git").is_some()
                                || t.get("url").is_some()
                                || t.get("path").is_some()
                            {
                                "source reference"
                            } else {
                                "*"
                            }
                        }),
                    toml::Value::Array(items) => items
                        .first()
                        .and_then(|v| v.get("version"))
                        .and_then(toml::Value::as_str)
                        .unwrap_or("*"),
                    _ => {
                        *incomplete = true;
                        continue;
                    }
                };
                let mut dep = Dependency::new(name, version, Ecosystem::PyPI);
                dep.dev_dependency = dev;
                deps.push(dep);
            }
        }
    }
    Ok(deps)
}

pub(super) fn pipfile_lock(content: &str, partial: &mut bool) -> Result<Vec<Dependency>> {
    let doc: Value = serde_json::from_str(content)?;
    ensure!(doc.is_object(), "expected Pipfile.lock object");
    ensure!(
        doc.get("default").is_some() || doc.get("develop").is_some() || doc.get("_meta").is_some(),
        "missing Pipfile.lock sections"
    );
    let mut deps = Vec::new();
    for (section, dev) in [("default", false), ("develop", true)] {
        let Some(entries) = doc.get(section) else {
            continue;
        };
        for (name, spec) in entries
            .as_object()
            .context("invalid Pipfile.lock section")?
        {
            let version = spec
                .get("version")
                .and_then(Value::as_str)
                .and_then(|v| v.strip_prefix("=="))
                .filter(|v| {
                    !v.is_empty()
                        && v.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b".-+!_".contains(&b))
                });
            let Some(version) = version else {
                *partial = true;
                continue;
            };
            let mut dep = Dependency::new(name, version, Ecosystem::PyPI);
            dep.dev_dependency = dev;
            // For a wheel/sdist matrix Pipenv lists alternative hashes. Only
            // one hash can be attributed to a particular unresolved artifact.
            dep.checksum = spec
                .get("hashes")
                .and_then(Value::as_array)
                .filter(|a| a.len() == 1)
                .and_then(|a| a[0].as_str())
                .filter(|h| super::parse_sbom_hash(h).is_some())
                .map(str::to_owned);
            deps.push(dep);
        }
    }
    Ok(deps)
}

pub(super) fn pipfile(content: &str) -> Result<Vec<Dependency>> {
    let doc: toml::Value = toml::from_str(content)?;
    ensure!(
        doc.get("packages").is_some()
            || doc.get("dev-packages").is_some()
            || doc.get("source").is_some(),
        "missing Pipfile sections"
    );
    let mut deps = Vec::new();
    for (section, dev) in [("packages", false), ("dev-packages", true)] {
        if let Some(table) = doc.get(section).and_then(toml::Value::as_table) {
            for (name, spec) in table {
                let version = match spec {
                    toml::Value::String(v) => v.as_str(),
                    toml::Value::Table(t) => t
                        .get("version")
                        .and_then(toml::Value::as_str)
                        .unwrap_or_else(|| {
                            if t.get("git").is_some()
                                || t.get("path").is_some()
                                || t.get("file").is_some()
                            {
                                "source reference"
                            } else {
                                "*"
                            }
                        }),
                    _ => "*",
                };
                let mut dep = Dependency::new(name, version, Ecosystem::PyPI);
                dep.dev_dependency = dev;
                deps.push(dep);
            }
        }
    }
    Ok(deps)
}

pub(super) fn bundler(content: &str) -> Result<Vec<Dependency>> {
    let mut in_specs = false;
    let mut source = false;
    let mut recognized = false;
    let mut deps = Vec::new();
    for line in content.lines() {
        if !line.starts_with(' ') && !line.is_empty() {
            source = matches!(line, "GEM" | "GIT" | "PATH" | "PLUGIN SOURCE");
            recognized |= source || line == "DEPENDENCIES";
            in_specs = false;
        } else if source && line == "  specs:" {
            in_specs = true;
        } else if in_specs {
            if let Some(spec) = line.strip_prefix("    ").filter(|s| !s.starts_with(' ')) {
                let (name, version) = spec
                    .strip_suffix(')')
                    .and_then(|s| s.rsplit_once(" ("))
                    .context("invalid Bundler spec")?;
                ensure!(
                    !name.is_empty() && !version.is_empty(),
                    "empty Bundler spec"
                );
                deps.push(Dependency::new(name, version, Ecosystem::RubyGems));
            }
        }
    }
    ensure!(recognized, "missing Bundler lockfile sections");
    Ok(deps)
}

fn child_text<'a>(node: Node<'a, 'a>, name: &str) -> Option<&'a str> {
    node.children()
        .find(|c| c.has_tag_name(name))?
        .text()
        .map(str::trim)
}

fn xml(content: &str) -> Result<roxmltree::Document<'_>> {
    Ok(roxmltree::Document::parse_with_options(
        content,
        roxmltree::ParsingOptions {
            nodes_limit: 200_000,
            ..Default::default()
        },
    )?)
}

pub(super) fn pom(content: &str) -> Result<Vec<Dependency>> {
    let doc = xml(content)?;
    let project = doc.root_element();
    ensure!(project.has_tag_name("project"), "expected Maven project");
    let mut properties: BTreeMap<_, _> = project
        .children()
        .filter(|c| c.has_tag_name("properties"))
        .flat_map(|t| t.children().filter(Node::is_element))
        .filter_map(|p| Some((p.tag_name().name(), p.text()?.trim())))
        .collect();
    if let Some(project_version) = child_text(project, "version").or_else(|| {
        project
            .children()
            .find(|c| c.has_tag_name("parent"))
            .and_then(|p| child_text(p, "version"))
    }) {
        properties
            .entry("project.version")
            .or_insert(project_version);
    }
    let resolve = |v: &str| -> String {
        v.strip_prefix("${")
            .and_then(|s| s.strip_suffix('}'))
            .and_then(|key| properties.get(key).copied())
            .unwrap_or(v)
            .to_owned()
    };
    let managed: BTreeMap<(String, String), String> = project
        .children()
        .filter(|c| c.has_tag_name("dependencyManagement"))
        .flat_map(|dm| dm.children().filter(|c| c.has_tag_name("dependencies")))
        .flat_map(|t| t.children().filter(|c| c.has_tag_name("dependency")))
        .filter_map(|dep| {
            let group = resolve(child_text(dep, "groupId")?);
            let artifact = resolve(child_text(dep, "artifactId")?);
            let version = resolve(child_text(dep, "version")?);
            Some(((group, artifact), version))
        })
        .collect();
    let mut deps = Vec::new();
    for dep in project
        .children()
        .filter(|c| c.has_tag_name("dependencies"))
        .flat_map(|t| t.children().filter(|c| c.has_tag_name("dependency")))
    {
        let group = resolve(child_text(dep, "groupId").context("missing Maven groupId")?);
        let artifact = resolve(child_text(dep, "artifactId").context("missing Maven artifactId")?);
        let version = child_text(dep, "version")
            .map(resolve)
            .or_else(|| managed.get(&(group.clone(), artifact.clone())).cloned())
            .unwrap_or_else(|| "*".to_owned());
        deps.push(Dependency::new(
            &format!("{group}:{artifact}"),
            &version,
            Ecosystem::Maven,
        ));
    }
    Ok(deps)
}

pub(super) fn nuget_xml(content: &str, legacy: bool) -> Result<Vec<Dependency>> {
    let doc = xml(content)?;
    let root = doc.root_element();
    let mut deps = Vec::new();
    if legacy {
        ensure!(root.has_tag_name("packages"), "expected NuGet packages");
        for package in root.children().filter(|p| p.has_tag_name("package")) {
            deps.push(Dependency::new(
                package.attribute("id").context("missing NuGet id")?,
                package
                    .attribute("version")
                    .context("missing NuGet version")?,
                Ecosystem::NuGet,
            ));
        }
    } else {
        ensure!(root.has_tag_name("Project"), "expected MSBuild Project");
        for item in root.descendants().filter(|p| {
            p.has_tag_name("PackageReference")
                && p.parent().is_some_and(|g| g.has_tag_name("ItemGroup"))
        }) {
            if let Some(name) = item.attribute("Include") {
                let version = item
                    .attribute("VersionOverride")
                    .or_else(|| child_text(item, "VersionOverride"))
                    .or_else(|| item.attribute("Version"))
                    .or_else(|| child_text(item, "Version"))
                    .unwrap_or("*");
                deps.push(Dependency::new(name, version, Ecosystem::NuGet));
            }
        }
    }
    Ok(deps)
}

pub(super) fn nuget_lock(content: &str) -> Result<Vec<Dependency>> {
    let doc: Value = serde_json::from_str(content)?;
    let mut deps = Vec::new();
    for framework in doc["dependencies"]
        .as_object()
        .context("missing NuGet dependency groups")?
        .values()
    {
        for (name, package) in framework
            .as_object()
            .context("invalid NuGet target framework")?
        {
            if field(package, "type")?.eq_ignore_ascii_case("project") {
                continue;
            }
            deps.push(Dependency::new(
                name,
                field(package, "resolved")?,
                Ecosystem::NuGet,
            ));
        }
    }
    Ok(deps)
}

pub(super) struct PnpmPackages {
    pub packages: Vec<Dependency>,
    pub importers: BTreeMap<String, HashSet<String>>,
    pub incomplete: bool,
}

/// Read package identities independently of the peer-context keys in snapshots.
/// Supports pnpm v6 and v9 lockfiles. Unknown source forms keep manifest fallback active.
pub(super) fn pnpm(content: &str) -> Result<PnpmPackages> {
    #[derive(Deserialize)]
    struct Lock {
        #[serde(rename = "lockfileVersion")]
        version: Value,
        #[serde(default)]
        importers: BTreeMap<String, BTreeMap<String, Value>>,
        #[serde(default)]
        dependencies: BTreeMap<String, Value>,
        #[serde(default, rename = "devDependencies")]
        dev_dependencies: BTreeMap<String, Value>,
        #[serde(default, rename = "optionalDependencies")]
        optional_dependencies: BTreeMap<String, Value>,
        #[serde(default)]
        packages: BTreeMap<String, PackageMetadata>,
        #[serde(default)]
        snapshots: BTreeMap<String, Snapshot>,
    }
    #[derive(Deserialize)]
    struct PackageMetadata {
        resolution: Option<Value>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Snapshot {
        #[serde(default)]
        dependencies: BTreeMap<String, String>,
        #[serde(default)]
        optional_dependencies: BTreeMap<String, String>,
    }
    use std::sync::LazyLock;
    static COORDINATE: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"^/?((?:@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]+)@(\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?)$").expect("valid npm registry coordinate pattern")
    });
    let lock: Lock = serde_saphyr::from_str(content)?;
    let version_str = match &lock.version {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => bail!("invalid pnpm lockfileVersion"),
    };
    let is_v9 = version_str == "9.0" || version_str == "9";
    let is_v6 = version_str.starts_with("6.");
    ensure!(is_v9 || is_v6, "expected pnpm v6 or v9 lockfile");
    if is_v9 {
        ensure!(
            !lock.importers.is_empty(),
            "expected pnpm v9 lockfile with importers"
        );
    }
    let base_key = |key: &str| {
        key.trim_start_matches('/')
            .split('(')
            .next()
            .unwrap_or_default()
            .to_owned()
    };
    let identities: HashSet<_> = lock.packages.keys().map(|k| base_key(k)).collect();
    let has_record = |name: &str, version: &str| {
        let base = base_key(version);
        base.starts_with("link:")
            || if base.contains('@') {
                identities.contains(&base)
            } else {
                identities.contains(&format!("{name}@{base}"))
            }
    };
    let mut incomplete = is_v9 && !lock.packages.is_empty() && lock.snapshots.is_empty();
    for (key, snapshot) in &lock.snapshots {
        incomplete |= !identities.contains(&base_key(key));
        incomplete |= snapshot
            .dependencies
            .iter()
            .chain(&snapshot.optional_dependencies)
            .any(|(name, version)| !has_record(name, version));
    }
    let mut packages = Vec::new();
    for (key, metadata) in &lock.packages {
        let base = key.split('(').next().unwrap_or(key);
        if let Some(parts) = COORDINATE.captures(base) {
            let mut dep = Dependency::new(&parts[1], &parts[2], Ecosystem::Npm);
            dep.checksum = metadata
                .resolution
                .as_ref()
                .and_then(|r| r["integrity"].as_str())
                .and_then(super::decode_sri_hex);
            packages.push(dep);
        } else {
            incomplete = true;
        }
    }
    let mut importers = BTreeMap::new();
    for (path, importer) in &lock.importers {
        let mut names = HashSet::new();
        for (section, dependencies) in importer {
            if !section.to_ascii_lowercase().ends_with("dependencies") {
                continue;
            }
            let deps = dependencies
                .as_object()
                .context("invalid pnpm importer dependencies")?;
            for (name, reference) in deps {
                let version = reference["version"]
                    .as_str()
                    .context("missing pnpm importer version")?;
                incomplete |= !has_record(name, version);
                let actual = reference["specifier"]
                    .as_str()
                    .and_then(super::npm_scopes::alias)
                    .map_or(name.as_str(), |(actual, _)| actual);
                names.insert(actual.to_string());
            }
        }
        importers.insert(path.clone(), names);
    }
    if is_v6 && importers.is_empty() {
        let mut root_names = HashSet::new();
        for group in [
            &lock.dependencies,
            &lock.dev_dependencies,
            &lock.optional_dependencies,
        ] {
            for (name, reference) in group {
                if let Some(version) = reference.get("version").and_then(Value::as_str) {
                    incomplete |= !has_record(name, version);
                }
                let actual = reference
                    .get("specifier")
                    .and_then(Value::as_str)
                    .and_then(super::npm_scopes::alias)
                    .map_or(name.as_str(), |(actual, _)| actual);
                root_names.insert(actual.to_string());
            }
        }
        if !root_names.is_empty() || !packages.is_empty() {
            importers.insert(".".to_owned(), root_names);
        }
    }
    Ok(PnpmPackages {
        packages,
        importers,
        incomplete,
    })
}

fn npm_name_from_descriptor(descriptor: &str) -> Option<&str> {
    let trimmed = descriptor.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() {
        return None;
    }
    let (name, _rest) = if let Some(scoped) = trimmed.strip_prefix('@') {
        let slash = scoped.find('/')?;
        let after_scope = &scoped[slash + 1..];
        let at = after_scope.find('@')?;
        (&trimmed[..1 + slash + 1 + at], &after_scope[at + 1..])
    } else {
        trimmed.split_once('@')?
    };
    (!name.is_empty()).then_some(name)
}

/// Parse Yarn Classic (v1) and Yarn Berry (v2+/YAML) lockfiles.
pub(super) fn yarn_lock(
    content: &str,
    importers: &mut BTreeMap<String, HashSet<String>>,
    partial: &mut bool,
) -> Result<Vec<Dependency>> {
    if content.contains("__metadata:") {
        let doc: BTreeMap<String, Value> = serde_saphyr::from_str(content)?;
        let mut deps = Vec::new();
        let mut seen = HashSet::new();
        for (key, value) in doc {
            if key == "__metadata" {
                continue;
            }
            if let Some((_, path)) = value["resolution"]
                .as_str()
                .and_then(|r| r.split_once("@workspace:"))
            {
                importers.insert(
                    path.to_owned(),
                    super::npm_scopes::declared_names(&value, true),
                );
                continue;
            }
            let resolution = value["resolution"].as_str();
            let registry_name = resolution
                .and_then(|r| r.split_once("@npm:"))
                .map(|(name, _)| name);
            let Some(name) = registry_name else {
                *partial = true;
                continue;
            };
            let Some(version) = value["version"].as_str().filter(|v| !v.is_empty()) else {
                *partial = true;
                continue;
            };
            if seen.insert((name.to_owned(), version.to_owned())) {
                deps.push(Dependency::new(name, version, Ecosystem::Npm));
            }
        }
        return Ok(deps);
    }

    let mut deps = Vec::new();
    let mut seen = HashSet::new();
    let mut current_name: Option<String> = None;
    let mut current_version: Option<String> = None;
    let mut current_integrity: Option<String> = None;
    let mut saw_entry = false;

    let flush = |name: &mut Option<String>,
                 version: &mut Option<String>,
                 integrity: &mut Option<String>,
                 seen: &mut HashSet<(String, String)>,
                 deps: &mut Vec<Dependency>| {
        if let (Some(n), Some(v)) = (name.take(), version.take()) {
            let checksum = integrity.take().and_then(|i| super::decode_sri_hex(&i));
            if seen.insert((n.clone(), v.clone())) {
                let mut dep = Dependency::new(&n, &v, Ecosystem::Npm);
                dep.checksum = checksum;
                deps.push(dep);
            }
        } else {
            *name = None;
            *version = None;
            *integrity = None;
        }
    };

    for raw_line in content.lines() {
        let line = raw_line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            flush(
                &mut current_name,
                &mut current_version,
                &mut current_integrity,
                &mut seen,
                &mut deps,
            );
            if let Some(header) = line.strip_suffix(':') {
                let first = header.split(',').next().unwrap_or(header);
                if let Some(name) = npm_name_from_descriptor(first) {
                    let descriptor = first.trim().trim_matches('"').trim_matches('\'');
                    let canonical = descriptor
                        .strip_prefix(name)
                        .and_then(|s| s.strip_prefix('@'))
                        .and_then(super::npm_scopes::alias)
                        .map_or(name, |(real, _)| real);
                    current_name = Some(canonical.to_owned());
                    saw_entry = true;
                }
            }
        } else if current_name.is_some()
            && line.starts_with("  ")
            && !line[2..].starts_with(char::is_whitespace)
        {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("version ") {
                current_version = Some(rest.trim().trim_matches('"').to_owned());
            } else if let Some(rest) = trimmed.strip_prefix("integrity ") {
                current_integrity = Some(rest.trim().trim_matches('"').to_owned());
            }
        }
    }
    flush(
        &mut current_name,
        &mut current_version,
        &mut current_integrity,
        &mut seen,
        &mut deps,
    );
    ensure!(
        saw_entry || content.contains("yarn lockfile v1"),
        "expected Yarn lockfile entries"
    );
    Ok(deps)
}

/// Preserve UTF-8 and string literals while blanking JSONC comments and trailing commas.
fn strip_jsonc(input: &str) -> Result<Vec<u8>> {
    let mut bytes = input.as_bytes().to_vec();
    let mut i = 0;
    let mut comma = None;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                comma = None;
                i += 1;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => i += 2,
                        b'"' => {
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                let start = i;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                bytes[start..i].fill(b' ');
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                let start = i;
                i += 2;
                while i + 1 < bytes.len() && (bytes[i], bytes[i + 1]) != (b'*', b'/') {
                    i += 1;
                }
                ensure!(i + 1 < bytes.len(), "unterminated JSONC comment");
                i += 2;
                bytes[start..i].fill(b' ');
            }
            b',' => {
                comma = Some(i);
                i += 1;
            }
            b'}' | b']' => {
                if let Some(pos) = comma.take() {
                    bytes[pos] = b' ';
                }
                i += 1;
            }
            byte => {
                if !byte.is_ascii_whitespace() {
                    comma = None;
                }
                i += 1;
            }
        }
    }
    Ok(bytes)
}

/// Parse Bun 1.2+ text lockfile (`bun.lock`, JSONC format).
pub(super) fn bun_lock(
    content: &str,
    importers: &mut BTreeMap<String, HashSet<String>>,
    partial: &mut bool,
) -> Result<Vec<Dependency>> {
    let doc: Value = serde_json::from_slice(&strip_jsonc(content)?)?;
    if let Some(scopes) = doc["workspaces"].as_object() {
        for (path, descriptor) in scopes {
            importers.insert(
                path.clone(),
                super::npm_scopes::declared_names(descriptor, false),
            );
        }
    }
    ensure!(
        matches!(doc["lockfileVersion"].as_u64(), Some(0 | 1)),
        "unsupported bun.lock lockfileVersion"
    );
    let packages = doc
        .get("packages")
        .and_then(Value::as_object)
        .context("missing bun.lock packages")?;
    let mut deps = Vec::new();
    let mut seen = HashSet::new();
    for entry in packages.values() {
        let Some(tuple) = entry.as_array() else {
            *partial = true;
            continue;
        };
        let Some(ident) = tuple.first().and_then(Value::as_str) else {
            *partial = true;
            continue;
        };
        if ident.contains("@workspace:") {
            continue;
        }
        let Some(name) = npm_name_from_descriptor(ident) else {
            *partial = true;
            continue;
        };
        let Some(version) = ident
            .strip_prefix(name)
            .and_then(|suffix| suffix.strip_prefix('@'))
        else {
            *partial = true;
            continue;
        };
        if semver::Version::parse(version.trim_start_matches('v')).is_err() {
            *partial = true;
            continue;
        }
        if seen.insert((name.to_owned(), version.to_owned())) {
            let mut dep = Dependency::new(name, version, Ecosystem::Npm);
            dep.checksum = tuple
                .get(3)
                .and_then(Value::as_str)
                .and_then(super::decode_sri_hex);
            deps.push(dep);
        }
    }
    Ok(deps)
}

/// Parse Gradle `gradle.lockfile` (`group:artifact:version=configs`).
pub(super) fn gradle_lockfile(content: &str) -> Result<Vec<Dependency>> {
    let mut deps = Vec::new();
    let mut recognized = false;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            if line.contains("Gradle") {
                recognized = true;
            }
            continue;
        }
        if line.starts_with("empty=") {
            recognized = true;
            continue;
        }
        let Some((coord, _configs)) = line.split_once('=') else {
            bail!("invalid gradle.lockfile line");
        };
        let parts: Vec<&str> = coord.split(':').collect();
        ensure!(parts.len() == 3, "expected group:artifact:version");
        recognized = true;
        deps.push(Dependency::new(
            &format!("{}:{}", parts[0], parts[1]),
            parts[2],
            Ecosystem::Maven,
        ));
    }
    ensure!(recognized, "missing Gradle lockfile entries");
    Ok(deps)
}

/// Parse Gradle version catalog (`libs.versions.toml`).
pub(super) fn gradle_version_catalog(content: &str) -> Result<Vec<Dependency>> {
    let doc: toml::Value = toml::from_str(content)?;
    let versions: BTreeMap<&str, &str> = doc
        .get("versions")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((k.as_str(), v.as_str()?)))
        .collect();
    let libraries = doc
        .get("libraries")
        .and_then(toml::Value::as_table)
        .context("missing [libraries] in Gradle version catalog")?;
    let mut deps = Vec::new();
    for spec in libraries.values() {
        match spec {
            toml::Value::String(coord) => {
                let parts: Vec<&str> = coord.split(':').collect();
                if parts.len() >= 2 {
                    let version = parts.get(2).copied().unwrap_or("*");
                    deps.push(Dependency::new(
                        &format!("{}:{}", parts[0], parts[1]),
                        version,
                        Ecosystem::Maven,
                    ));
                }
            }
            toml::Value::Table(t) => {
                let coord = if let Some(module) = t.get("module").and_then(toml::Value::as_str) {
                    module.to_owned()
                } else if let (Some(group), Some(name)) = (
                    t.get("group").and_then(toml::Value::as_str),
                    t.get("name").and_then(toml::Value::as_str),
                ) {
                    format!("{group}:{name}")
                } else {
                    continue;
                };
                let version = if let Some(v) = t.get("version").and_then(toml::Value::as_str) {
                    v
                } else if let Some(vref) = t
                    .get("version")
                    .and_then(toml::Value::as_table)
                    .and_then(|vt| vt.get("ref"))
                    .and_then(toml::Value::as_str)
                {
                    versions.get(vref).copied().unwrap_or("*")
                } else if let Some(vref) = t.get("version.ref").and_then(toml::Value::as_str) {
                    versions.get(vref).copied().unwrap_or("*")
                } else {
                    "*"
                };
                deps.push(Dependency::new(&coord, version, Ecosystem::Maven));
            }
            _ => {}
        }
    }
    Ok(deps)
}

fn parse_script(content: &str, language: tree_sitter::Language) -> Result<tree_sitter::Tree> {
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&language)?;
    parser
        .parse(content, None)
        .context("could not parse build script")
}

/// A declaration marker must be code. Documentation, multiline strings and
/// heredocs often contain verbatim examples of the very same declarations.
fn is_code(tree: &tree_sitter::Tree, occurrence: regex::Match<'_>) -> bool {
    let start = occurrence.end() - occurrence.as_str().trim_start().len();
    let mut node = tree.root_node().descendant_for_byte_range(start, start + 1);
    while let Some(current) = node {
        let kind = current.kind();
        if kind.contains("comment") || kind.contains("string") || kind.contains("heredoc") {
            return false;
        }
        node = current.parent();
    }
    true
}
/// Static extraction of literal Maven coordinates in `build.gradle` / `build.gradle.kts`.
pub(super) fn gradle_build(content: &str, kotlin: bool) -> Result<Vec<Dependency>> {
    use std::sync::LazyLock;
    static GRADLE_DEP: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r#"(?m)^\s*(?:implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly|testCompileOnly|annotationProcessor|kapt|ksp|classpath)\s*[\(\s]\s*["']([A-Za-z0-9._-]+:[A-Za-z0-9._-]+)(?::([^"'\s$]+))?["']"#,
        )
        .expect("valid Gradle dependency regex")
    });
    let mut deps = Vec::new();
    let tree = parse_script(
        content,
        if kotlin {
            tree_sitter_kotlin_sg::LANGUAGE.into()
        } else {
            tree_sitter_groovy::LANGUAGE.into()
        },
    )?;
    for cap in GRADLE_DEP
        .captures_iter(content)
        .filter(|c| c.get(0).is_some_and(|m| is_code(&tree, m)))
    {
        let coord = &cap[1];
        let version = cap.get(2).map_or("*", |m| m.as_str());
        deps.push(Dependency::new(coord, version, Ecosystem::Maven));
    }
    Ok(deps)
}

/// Static extraction of literal gem declarations in a Ruby `Gemfile`.
pub(super) fn gemfile(content: &str) -> Result<Vec<Dependency>> {
    use std::sync::LazyLock;
    static GEM: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r#"(?m)^\s*gem\s+["']([A-Za-z0-9._-]+)["'](?:\s*,\s*["']([^"']+)["'])?"#)
            .expect("valid Gemfile regex")
    });
    let mut deps = Vec::new();
    let tree = parse_script(content, tree_sitter_ruby::LANGUAGE.into())?;
    for cap in GEM
        .captures_iter(content)
        .filter(|c| c.get(0).is_some_and(|m| is_code(&tree, m)))
    {
        let version = cap.get(2).map_or("*", |m| m.as_str());
        deps.push(Dependency::new(&cap[1], version, Ecosystem::RubyGems));
    }
    Ok(deps)
}

fn swift_package_name(location: Option<&str>, fallback: Option<&str>) -> Option<String> {
    if let Some(raw) = location {
        // Only persist the package coordinate. Userinfo, query parameters and fragments
        // on Git clone URLs may contain credentials.
        let parsed = url::Url::parse(raw).ok().or_else(|| {
            let (host, path) = raw.split_once(':')?;
            if host.contains('/') || !host.contains('@') {
                return None;
            }
            url::Url::parse(&format!("ssh://{host}/{path}")).ok()
        });
        if let Some(url) = parsed.filter(|u| matches!(u.scheme(), "http" | "https" | "git" | "ssh"))
        {
            let host = url.host_str()?;
            let path = url.path().trim_matches('/').trim_end_matches(".git");
            if !path.is_empty() {
                return Some(format!("{host}/{path}"));
            }
        }
    }
    fallback
        .filter(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
        .map(str::to_owned)
}

/// Parse SwiftPM `Package.resolved` (v1, v2, v3).
pub(super) fn swift_resolved(content: &str) -> Result<Vec<Dependency>> {
    let doc: Value = serde_json::from_str(content)?;
    let pins = doc
        .get("pins")
        .or_else(|| doc.get("object").and_then(|o| o.get("pins")))
        .and_then(Value::as_array)
        .context("missing Swift Package.resolved pins")?;
    let mut deps = Vec::new();
    for pin in pins {
        let location = pin
            .get("location")
            .or_else(|| pin.get("repositoryURL"))
            .and_then(Value::as_str);
        let identity = pin
            .get("identity")
            .or_else(|| pin.get("package"))
            .and_then(Value::as_str);
        let Some(name) = swift_package_name(location, identity) else {
            continue;
        };
        let state = pin.get("state").context("missing Swift pin state")?;
        let version = state
            .get("version")
            .and_then(Value::as_str)
            .or_else(|| state.get("revision").and_then(Value::as_str))
            .context("missing Swift pin version or revision")?;
        deps.push(Dependency::new(&name, version, Ecosystem::Swift));
    }
    Ok(deps)
}

/// Static extraction of literal `.package(url: ..., from/exact: ...)` declarations in `Package.swift`.
pub(super) fn swift_manifest(content: &str) -> Result<Vec<Dependency>> {
    use std::sync::LazyLock;
    static SWIFT_PKG: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r#"\.package\s*\([^)]*url\s*:\s*"([^"]+)"[^)]*(?:from|exact)\s*:\s*"([^"]+)""#,
        )
        .expect("valid Package.swift regex")
    });
    let mut deps = Vec::new();
    let tree = parse_script(content, tree_sitter_swift::LANGUAGE.into())?;
    for cap in SWIFT_PKG
        .captures_iter(content)
        .filter(|c| c.get(0).is_some_and(|m| is_code(&tree, m)))
    {
        if let Some(name) = swift_package_name(Some(&cap[1]), None) {
            deps.push(Dependency::new(&name, &cap[2], Ecosystem::Swift));
        }
    }
    Ok(deps)
}

/// Parse Dart/Flutter `pubspec.lock`.
pub(super) fn pubspec_lock(content: &str) -> Result<Vec<Dependency>> {
    let doc: Value = serde_saphyr::from_str(content)?;
    let packages = doc
        .get("packages")
        .and_then(Value::as_object)
        .context("missing pubspec.lock packages")?;
    let mut deps = Vec::new();
    for (name, pkg) in packages {
        if pkg
            .get("source")
            .and_then(Value::as_str)
            .is_some_and(|s| s == "sdk")
        {
            continue;
        }
        let version = field(pkg, "version")?;
        deps.push(Dependency::new(name, version, Ecosystem::Pub));
    }
    Ok(deps)
}

/// Parse Dart/Flutter `pubspec.yaml`.
pub(super) fn pubspec_yaml(content: &str) -> Result<Vec<Dependency>> {
    let doc: Value = serde_saphyr::from_str(content)?;
    ensure!(doc.is_object(), "expected pubspec.yaml object");
    let mut deps = Vec::new();
    for (section, dev) in [("dependencies", false), ("dev_dependencies", true)] {
        if let Some(map) = doc.get(section).and_then(Value::as_object) {
            for (name, spec) in map {
                if spec.get("sdk").is_some() {
                    continue;
                }
                let version = spec.as_str().unwrap_or_else(|| {
                    if spec.get("git").is_some() || spec.get("path").is_some() {
                        "source reference"
                    } else {
                        "*"
                    }
                });
                let mut dep = Dependency::new(name, version, Ecosystem::Pub);
                dep.dev_dependency = dev;
                deps.push(dep);
            }
        }
    }
    Ok(deps)
}

/// Parse Elixir `mix.lock` Hex entries.
pub(super) fn mix_lock(content: &str, incomplete: &mut bool) -> Result<Vec<Dependency>> {
    let tree = parse_script(content, tree_sitter_elixir::LANGUAGE.into())?;
    let source = tree.root_node();
    ensure!(!source.has_error(), "invalid Elixir lockfile");
    let mut cursor = source.walk();
    let map = source
        .named_children(&mut cursor)
        .find(|n| n.kind() == "map")
        .context("expected Elixir map")?;
    let mut cursor = map.walk();
    let Some(entries) = map
        .named_children(&mut cursor)
        .find(|n| n.kind() == "map_content")
    else {
        return Ok(Vec::new());
    };
    let mut deps = Vec::new();
    let mut cursor = entries.walk();
    for group in entries.named_children(&mut cursor) {
        if group.kind() == "comment" {
            continue;
        }
        if group.kind() != "keywords" {
            *incomplete = true;
            continue;
        }
        let mut cursor = group.walk();
        for pair in group
            .named_children(&mut cursor)
            .filter(|n| n.kind() != "comment")
        {
            let Some(tuple) = pair
                .child_by_field_name("value")
                .filter(|n| n.kind() == "tuple")
            else {
                *incomplete = true;
                continue;
            };
            let mut cursor = tuple.walk();
            let fields: Vec<_> = tuple
                .named_children(&mut cursor)
                .filter(|n| n.kind() != "comment")
                .map(|n| &content[n.byte_range()])
                .collect();
            let [":hex", atom, quoted_version, ..] = fields.as_slice() else {
                *incomplete = true;
                continue;
            };
            let Some(name) = atom.strip_prefix(':').filter(|n| {
                !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            }) else {
                *incomplete = true;
                continue;
            };
            let Some(version) = quoted_version
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .filter(|s| !s.is_empty())
            else {
                *incomplete = true;
                continue;
            };
            let mut dep = Dependency::new(name, version, Ecosystem::Hex);
            // Field 3 is the inner contents checksum. Field 7 is the checksum
            // of the complete Hex archive, available on modern lockfiles.
            dep.checksum = fields
                .get(7)
                .map(|h| h.trim_matches('"'))
                .filter(|h| h.len() == 64 && h.bytes().all(|c| c.is_ascii_hexdigit()))
                .map(str::to_ascii_lowercase);
            deps.push(dep);
        }
    }
    Ok(deps)
}

/// Parse CocoaPods `Podfile.lock`.
pub(super) fn podfile_lock(content: &str) -> Result<Vec<Dependency>> {
    let doc: Value = serde_saphyr::from_str(content)?;
    let pods = doc
        .get("PODS")
        .and_then(Value::as_array)
        .context("missing Podfile.lock PODS section")?;
    let mut deps = Vec::new();
    let mut seen = HashSet::new();
    for item in pods {
        let spec = if let Some(s) = item.as_str() {
            s
        } else if let Some(map) = item.as_object() {
            let Some(k) = map.keys().next() else {
                continue;
            };
            k.as_str()
        } else {
            continue;
        };
        let Some((name, version)) = spec
            .strip_suffix(')')
            .and_then(|s| s.rsplit_once(" ("))
            .filter(|(n, v)| !n.is_empty() && !v.is_empty())
        else {
            continue;
        };
        // Subspecs share the root pod version (e.g. "Firebase/Core" -> "Firebase").
        let root_pod = name.split('/').next().unwrap_or(name);
        if seen.insert((root_pod.to_owned(), version.to_owned())) {
            deps.push(Dependency::new(root_pod, version, Ecosystem::CocoaPods));
        }
    }
    Ok(deps)
}

/// Parse C/C++ `vcpkg.json` manifest.
pub(super) fn vcpkg_json(content: &str) -> Result<Vec<Dependency>> {
    let doc: Value = serde_json::from_str(content)?;
    ensure!(doc.is_object(), "expected vcpkg.json object");
    let mut deps = Vec::new();
    let features = doc
        .get("features")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|f| f.values());
    for section in std::iter::once(&doc).chain(features) {
        if let Some(items) = section.get("dependencies") {
            for item in items.as_array().context("expected vcpkg dependencies")? {
                let name = if let Some(n) = item.as_str() {
                    n
                } else {
                    field(item, "name")?
                };
                let version = item
                    .get("version>=")
                    .and_then(Value::as_str)
                    .map_or_else(|| "*".to_owned(), |v| format!(">={v}"));
                deps.push(Dependency::new(name, &version, Ecosystem::Vcpkg));
            }
        }
    }
    Ok(deps)
}

pub(super) struct ConanReference<'a> {
    pub name: &'a str,
    pub version: &'a str,
    user_channel: Option<(&'a str, &'a str)>,
    revision: Option<&'a str>,
}

impl<'a> ConanReference<'a> {
    pub fn parse(raw: &'a str) -> Option<Self> {
        let valid = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b))
        };
        let recipe = raw.split('%').next()?;
        let (base, revision) = recipe
            .split_once('#')
            .map_or((recipe, None), |(b, r)| (b, Some(r)));
        let (id, user_channel) = match base.split_once('@') {
            Some((id, suffix)) if !suffix.is_empty() => {
                let (user, channel) = suffix.split_once('/')?;
                if !valid(user) || !valid(channel) {
                    return None;
                }
                (id, Some((user, channel)))
            }
            Some((id, _)) => (id, None),
            None => (base, None),
        };
        let (name, version) = id.split_once('/')?;
        (valid(name) && valid(version) && revision.is_none_or(valid)).then_some(Self {
            name,
            version,
            user_channel,
            revision,
        })
    }

    pub fn qualifiers(&self) -> Vec<String> {
        let mut params = Vec::new();
        if let Some((_, channel)) = self.user_channel {
            params.push(format!("channel={}", super::encode_segment(channel)));
        }
        if let Some(rev) = self.revision {
            params.push(format!("rrev={}", super::encode_segment(rev)));
        }
        if let Some((user, _)) = self.user_channel {
            params.push(format!("user={}", super::encode_segment(user)));
        }
        params
    }
}

/// Parse C/C++ Conan v1 and v2 `conan.lock`.
pub(super) fn conan_lock(content: &str) -> Result<Vec<Dependency>> {
    let doc: Value = serde_json::from_str(content)?;
    ensure!(doc.is_object(), "expected conan.lock object");
    let mut deps = Vec::new();
    let mut seen = HashSet::new();
    let mut push_ref = |raw: &str| {
        let reference = raw.split('%').next().unwrap_or(raw);
        if let Some(coord) = ConanReference::parse(reference) {
            if seen.insert(reference.to_owned()) {
                let mut dep = Dependency::new(coord.name, coord.version, Ecosystem::Conan);
                dep.source = Some(reference.to_owned());
                deps.push(dep);
            }
        }
    };
    let mut recognized = false;
    for section in ["requires", "build_requires", "python_requires"] {
        if let Some(list) = doc.get(section).and_then(Value::as_array) {
            recognized = true;
            for entry in list.iter().filter_map(Value::as_str) {
                push_ref(entry);
            }
        }
    }
    if let Some(nodes) = doc
        .get("graph_lock")
        .and_then(|g| g.get("nodes"))
        .and_then(Value::as_object)
    {
        recognized = true;
        for node in nodes.values() {
            if let Some(reference) = node.get("ref").and_then(Value::as_str) {
                push_ref(reference);
            }
        }
    }
    ensure!(recognized, "missing Conan lockfile sections");
    Ok(deps)
}
