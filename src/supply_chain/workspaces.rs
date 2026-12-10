//! Identify Cargo workspace members without executing Cargo or following paths
//! outside the manifest inventory.

use anyhow::{ensure, Context, Result};
use glob::{MatchOptions, Pattern};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use toml::Value;

struct Workspace {
    members: Vec<Pattern>,
    exclude: Vec<Pattern>,
    inherited_paths: HashMap<String, PathBuf>,
    version: Option<String>,
}

struct Project {
    name: Option<String>,
    version: Option<String>,
    owner: Option<PathBuf>,
    workspace: Option<Workspace>,
    path_deps: Vec<PathBuf>,
    inherited: Vec<String>,
}

pub(super) struct Member {
    pub(super) root: PathBuf,
    pub(super) identity: (String, String),
}

fn relative_to(dir: &Path, root: &Path) -> Option<PathBuf> {
    let common = root.ancestors().find(|p| dir.starts_with(p))?;
    let mut relative: PathBuf = root
        .strip_prefix(common)
        .ok()?
        .components()
        .map(|_| "..")
        .collect();
    relative.push(dir.strip_prefix(common).ok()?);
    Some(relative)
}

fn resolve(dir: &Path, reference: &str) -> Option<PathBuf> {
    let mut path = dir.to_path_buf();
    for part in Path::new(reference).components() {
        match part {
            Component::CurDir => (),
            Component::ParentDir if path.pop() => (),
            Component::Normal(name) => path.push(name),
            _ => return None,
        }
    }
    Some(path)
}

fn patterns(workspace: &Value, key: &str) -> Result<Vec<Pattern>> {
    let Some(value) = workspace.get(key) else {
        return Ok(Vec::new());
    };
    value
        .as_array()
        .with_context(|| format!("workspace.{key} must be an array"))?
        .iter()
        .map(|value| {
            let pattern = value
                .as_str()
                .with_context(|| format!("workspace.{key} must contain strings"))?;
            Pattern::new(pattern.trim_start_matches("./").trim_end_matches('/'))
                .with_context(|| format!("invalid workspace.{key} glob"))
        })
        .collect()
}

impl Project {
    fn from_manifest(dir: &Path, manifest: &Value) -> Result<Self> {
        let workspace = manifest
            .get("workspace")
            .map(|w| -> Result<Workspace> {
                let inherited_paths = w
                    .get("dependencies")
                    .and_then(Value::as_table)
                    .into_iter()
                    .flatten()
                    .filter_map(|(name, spec)| {
                        Some((name.clone(), resolve(dir, spec.get("path")?.as_str()?)?))
                    })
                    .collect();
                Ok(Workspace {
                    members: patterns(w, "members")?,
                    exclude: patterns(w, "exclude")?,
                    inherited_paths,
                    version: w
                        .get("package")
                        .and_then(|p| p.get("version"))
                        .and_then(Value::as_str)
                        .map(String::from),
                })
            })
            .transpose()?;
        let package = manifest.get("package");
        let mut path_deps = Vec::new();
        let mut inherited = Vec::new();
        let targets = manifest
            .get("target")
            .and_then(Value::as_table)
            .into_iter()
            .flat_map(|t| t.values());
        for table in std::iter::once(manifest).chain(targets) {
            for key in [
                "dependencies",
                "dev-dependencies",
                "build-dependencies",
                "dev_dependencies",
                "build_dependencies",
            ] {
                for (name, spec) in table
                    .get(key)
                    .and_then(Value::as_table)
                    .into_iter()
                    .flatten()
                {
                    if let Some(path) = spec
                        .get("path")
                        .and_then(Value::as_str)
                        .and_then(|s| resolve(dir, s))
                    {
                        path_deps.push(path);
                    } else if spec.get("workspace").and_then(Value::as_bool) == Some(true) {
                        inherited.push(name.clone());
                    }
                }
            }
        }
        let version = match package.and_then(|p| p.get("version")) {
            None => Some("0.0.0".into()),
            Some(v) => v.as_str().map(String::from),
        };
        let owner = package
            .and_then(|p| p.get("workspace"))
            .and_then(Value::as_str)
            .map(|s| resolve(dir, s).unwrap_or_default());
        Ok(Self {
            name: package
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .map(String::from),
            version,
            owner,
            workspace,
            path_deps,
            inherited,
        })
    }
}

pub(super) fn members(
    root: &Path,
    manifests: &BTreeSet<PathBuf>,
    max_size: u64,
    gaps: &mut Vec<String>,
    read_manifest: impl Fn(&Path, u64) -> Result<String>,
) -> Result<HashMap<PathBuf, Member>> {
    let mut covered = HashMap::new();
    if !manifests.iter().any(|path| path.ends_with("Cargo.lock"))
        || !manifests.iter().any(|path| {
            path.ends_with("Cargo.toml") && !manifests.contains(&path.with_file_name("Cargo.lock"))
        })
    {
        return Ok(covered);
    }
    let mut projects = HashMap::new();
    let mut workspace_roots = HashSet::new();
    let mut remaining = 16 * 1024 * 1024;
    for path in manifests.iter().filter(|p| p.ends_with("Cargo.toml")) {
        let Some(dir) = path.parent() else { continue };
        let Ok(contents) = read_manifest(path, max_size) else {
            continue;
        };
        ensure!(
            contents.len() <= remaining,
            "Cargo workspace discovery exceeded the manifest byte limit"
        );
        remaining -= contents.len();
        let Ok(manifest) = toml::from_str::<Value>(&contents) else {
            continue;
        };
        // A malformed workspace still separates its children from any enclosing workspace.
        if manifest.get("workspace").is_some() {
            workspace_roots.insert(dir);
        }
        match Project::from_manifest(dir, &manifest) {
            Ok(project) => {
                projects.insert(dir, project);
            }
            Err(error) => gaps.push(format!("{}: {error:#}", path.strip_prefix(root)?.display())),
        }
    }
    let options = MatchOptions {
        require_literal_separator: true,
        ..MatchOptions::new()
    };
    let mut owner = HashMap::new();
    let mut pending = Vec::new();
    for (&dir, project) in &projects {
        let root = project
            .owner
            .as_deref()
            .or_else(|| dir.ancestors().find(|p| workspace_roots.contains(p)));
        let Some(root) = root else { continue };
        let Some(workspace) = projects.get(root).and_then(|p| p.workspace.as_ref()) else {
            continue;
        };
        if !manifests.contains(&root.join("Cargo.lock")) {
            continue;
        }
        let Some(relative) = relative_to(dir, root) else {
            continue;
        };
        if workspace.exclude.iter().any(|pattern| {
            relative
                .ancestors()
                .any(|p| pattern.matches_path_with(p, options))
        }) {
            continue;
        }
        owner.insert(dir, (root, workspace));
        if dir == root
            || workspace
                .members
                .iter()
                .any(|p| p.matches_path_with(&relative, options))
        {
            pending.push(dir);
        }
    }
    let mut visited = HashSet::new();
    while let Some(dir) = pending.pop() {
        if !visited.insert(dir) {
            continue;
        }
        let (root, workspace) = owner[dir];
        let project = &projects[dir];
        if let (Some(name), Some(version)) = (
            &project.name,
            project.version.as_ref().or(workspace.version.as_ref()),
        ) {
            covered.insert(
                dir.to_path_buf(),
                Member {
                    root: root.to_path_buf(),
                    identity: (name.clone(), version.clone()),
                },
            );
        }
        let inherited = project
            .inherited
            .iter()
            .filter_map(|name| workspace.inherited_paths.get(name));
        for dep in project.path_deps.iter().chain(inherited) {
            if dep.starts_with(root) && owner.get(dep.as_path()).is_some_and(|(r, _)| *r == root) {
                pending.push(dep.as_path());
            }
        }
    }
    Ok(covered)
}
