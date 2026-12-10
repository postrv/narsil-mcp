//! Match npm declarations to successful lockfile evidence for the owning project.

use super::Dependency;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

const GROUPS: [&str; 4] = [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
];

pub(super) fn alias(spec: &str) -> Option<(&str, &str)> {
    let target = spec.strip_prefix("npm:")?;
    let (name, version) = target
        .rsplit_once('@')
        .filter(|(name, _)| !name.is_empty())
        .unwrap_or((target, "*"));
    let valid = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c))
    };
    let valid_name = if let Some(scoped) = name.strip_prefix('@') {
        scoped
            .split_once('/')
            .is_some_and(|(scope, pkg)| valid(scope) && valid(pkg))
    } else {
        valid(name)
    };
    valid_name.then_some((name, if version.is_empty() { "*" } else { version }))
}

pub(super) fn normalize_aliases(deps: &mut [Dependency]) {
    for dep in deps {
        if let Some((name, version)) = alias(&dep.version) {
            dep.name = name.to_string();
            dep.version = version.to_string();
        }
    }
}

pub(super) struct Scopes {
    local: HashSet<PathBuf>,
    evidence: HashMap<PathBuf, HashSet<String>>,
}

impl Scopes {
    pub(super) fn new(local: HashSet<PathBuf>) -> Self {
        Self {
            local,
            evidence: HashMap::new(),
        }
    }

    pub(super) fn record(&mut self, directory: &Path, importer: &str, names: HashSet<String>) {
        let importer = importer.strip_prefix("./").unwrap_or(importer);
        let path = Path::new(importer);
        let dest = if importer == "." || importer.is_empty() {
            directory.to_path_buf()
        } else if path.components().all(|c| matches!(c, Component::Normal(_))) {
            directory.join(path)
        } else {
            return;
        };
        if dest
            .ancestors()
            .take_while(|p| *p != directory)
            .any(|p| self.local.contains(p))
        {
            return;
        }
        self.evidence.entry(dest).or_default().extend(names);
    }

    pub(super) fn names(&self, directory: &Path) -> Option<&HashSet<String>> {
        self.evidence.get(directory)
    }

    pub(super) fn record_installed(&mut self, directory: &Path, deps: &[Dependency]) {
        let installed: HashSet<_> = deps.iter().map(|d| d.name.clone()).collect();
        self.record(directory, ".", installed);
    }

    pub(super) fn record_npm(&mut self, content: &str, directory: &Path, deps: &[Dependency]) {
        let Ok(doc) = serde_json::from_str::<Value>(content) else {
            return;
        };
        let installed: HashSet<_> = deps.iter().map(|d| d.name.clone()).collect();
        let packages = doc["packages"].as_object();
        if let Some(packages) = packages {
            for link in packages.values().filter(|p| p["link"] == true) {
                if let Some(dest) = link["resolved"].as_str() {
                    if let Some(descriptor) = packages.get(dest.trim_start_matches("./")) {
                        self.record(
                            directory,
                            dest,
                            declared_names(descriptor, false)
                                .into_iter()
                                .filter(|n| installed.contains(n))
                                .collect(),
                        );
                    }
                }
            }
        }
        let covered = packages
            .and_then(|p| p.get(""))
            .map(|d| {
                declared_names(d, false)
                    .into_iter()
                    .filter(|n| installed.contains(n))
                    .collect()
            })
            .unwrap_or(installed);
        self.record(directory, ".", covered);
    }
}

/// Resolve package aliases while keeping Berry's registry selector (npm:1.2.3)
/// distinct from a package alias (npm:package@1.2.3).
pub(super) fn declared_names(descriptor: &Value, berry: bool) -> HashSet<String> {
    GROUPS
        .iter()
        .filter_map(|key| descriptor[key].as_object())
        .flatten()
        .map(|(name, spec)| {
            spec.as_str()
                .filter(|v| {
                    !berry
                        || v.strip_prefix("npm:")
                            .is_some_and(|s| s.rfind('@').is_some_and(|i| i > 0))
                })
                .and_then(alias)
                .map_or(name.as_str(), |(canonical, _)| canonical)
                .to_owned()
        })
        .collect()
}
