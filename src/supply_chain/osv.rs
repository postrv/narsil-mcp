//! Batched OSV lookups for exact package versions.

use super::{Dependency, DependencyVuln, Ecosystem, VulnSeverity, Vulnerability};
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

/// Result of a completed live OSV lookup. Unresolved entries are listed separately.
#[derive(Debug)]
pub struct AdvisoryScan {
    /// Packages with at least one known advisory.
    pub findings: Vec<DependencyVuln>,
    /// Number of entries submitted with exact package identities.
    pub queried: usize,
    /// Entries without a supported registry identity or exact version.
    pub skipped: Vec<String>,
}

const API: &str = "https://api.osv.dev/v1";

pub(crate) struct Inventory {
    pub(crate) deps: Vec<Dependency>,
    pub(crate) gaps: Vec<String>,
}

/// Discover manifests under the registered root with the same exclusions as indexing.
pub(crate) fn project_inventory(
    root: &Path,
    limits: crate::ignore::IndexLimits,
) -> Result<Inventory> {
    use super::SupplyChainAnalyzer;

    ensure!(
        root.symlink_metadata()?.is_dir() && root.canonicalize()? == root,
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
        if super::Ecosystem::from_file(name) != Ecosystem::Unknown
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

    let analyzer = SupplyChainAnalyzer::new();
    let mut deps = Vec::new();
    if manifests.is_empty() {
        gaps.push("No dependency manifests were found in the scanned project".into());
    }
    for path in &manifests {
        let label = path.strip_prefix(root)?.display();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        let beside = |name| manifests.contains(&path.with_file_name(name));
        // Prefer each manager's resolved dependency graph, per workspace directory.
        if (name == "Cargo.toml" && beside("Cargo.lock"))
            || (name == "package.json"
                && (beside("package-lock.json") || beside("npm-shrinkwrap.json")))
            || (name == "package-lock.json" && beside("npm-shrinkwrap.json"))
            || (name == "go.sum" && beside("go.mod"))
        {
            continue;
        }
        let meta = path.symlink_metadata()?;
        if !meta.is_file() || meta.len() > limits.max_file_size || path.canonicalize()? != *path {
            gaps.push(format!(
                "{label}: manifest is linked, unavailable or exceeds the file-size limit"
            ));
            continue;
        }
        let parsed = match name {
            "Cargo.lock" => analyzer.parse_cargo_lock(path),
            "package-lock.json" | "npm-shrinkwrap.json" => {
                analyzer.parse_package_lock_content(&std::fs::read_to_string(path)?)
            }
            "Cargo.toml" | "package.json" => {
                gaps.push(format!("{label}: no resolved lockfile in this directory; transitive versions are unverified"));
                if name == "Cargo.toml" {
                    analyzer.parse_cargo_toml(path)
                } else {
                    analyzer.parse_package_json(path)
                }
            }
            "requirements.txt" => {
                let contents = std::fs::read_to_string(path)?;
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
                let contents = std::fs::read_to_string(path)?;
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
            _ => {
                gaps.push(format!("{label}: unsupported dependency manifest"));
                continue;
            }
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

impl AdvisoryScan {
    pub(crate) fn upgrade_summary(&self) -> String {
        if self.queried == 0 {
            return "No exact package versions were checked.\n".into();
        }
        if self.findings.is_empty() {
            return "No advisories found for the checked versions.\n".into();
        }
        self.findings
            .iter()
            .filter(|finding| finding.upgrade_to.is_none())
            .map(|finding| {
                format!(
                    "- {} {}: no verified upgrade for {}.\n",
                    finding.dependency.name,
                    finding.dependency.version,
                    finding
                        .vulnerabilities
                        .iter()
                        .map(|v| v.id.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })
            .collect()
    }

    pub(crate) fn coverage(&self) -> String {
        let mut text = if self.queried == 0 {
            "**Advisory source**: OSV, no queries submitted\n".to_owned()
        } else {
            format!(
                "**Advisory source**: OSV, queried {} UTC\n",
                chrono::Utc::now().format("%Y-%m-%d %H:%M:%S")
            )
        };
        text.push_str(&format!("**Dependencies checked**: {}\n", self.queried));
        if !self.skipped.is_empty() {
            text.push_str(&format!(
                "**Incomplete coverage**: {} unresolved dependencies or inventory limitations.\n",
                self.skipped.len()
            ));
            for name in self.skipped.iter().take(100) {
                text.push_str(&format!("- {name}\n"));
            }
            if self.skipped.len() > 100 {
                text.push_str(&format!(
                    "- {} more unverified entries\n",
                    self.skipped.len() - 100
                ));
            }
        }
        text
    }
}

#[derive(Deserialize)]
struct Batch {
    results: Vec<Page>,
}

#[derive(Deserialize)]
struct Page {
    #[serde(default)]
    vulns: Vec<AdvisoryId>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct AdvisoryId {
    id: String,
}

fn ecosystem_name(ecosystem: Ecosystem) -> Option<&'static str> {
    Some(match ecosystem {
        Ecosystem::Cargo => "crates.io",
        Ecosystem::Npm => "npm",
        Ecosystem::PyPI => "PyPI",
        Ecosystem::Go => "Go",
        Ecosystem::Maven => "Maven",
        Ecosystem::NuGet => "NuGet",
        Ecosystem::Unknown => return None,
    })
}

fn query(dep: &Dependency) -> Option<Value> {
    let ecosystem = ecosystem_name(dep.ecosystem)?;
    if dep.ecosystem == Ecosystem::Cargo {
        match dep.source.as_deref() {
            Some(
                "registry+https://github.com/rust-lang/crates.io-index"
                | "sparse+https://index.crates.io/",
            ) => (),
            Some("https://crates.io") if dep.version.starts_with('=') => (),
            _ => return None,
        }
    }
    let version = dep.version.strip_prefix("==").unwrap_or(&dep.version);
    let version = version.strip_prefix('=').unwrap_or(version);
    if matches!(dep.ecosystem, Ecosystem::Npm | Ecosystem::Cargo)
        && semver::Version::parse(version.strip_prefix('v').unwrap_or(version)).is_err()
    {
        return None;
    }
    if dep.ecosystem == Ecosystem::Npm
        && dep.source.as_deref().is_some_and(|source| {
            reqwest::Url::parse(source).ok().is_none_or(|url| {
                !matches!(url.scheme(), "https" | "http")
                    || !matches!(
                        url.host_str(),
                        Some("registry.npmjs.org" | "registry.yarnpkg.com")
                    )
            })
        })
    {
        return None;
    }
    if version.is_empty()
        || !version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".+-_!".contains(c))
    {
        return None;
    }
    Some(json!({"package":{"ecosystem":ecosystem,"name":dep.name},"version":version}))
}

async fn query_ids(
    client: &reqwest::Client,
    base: &str,
    queries: &[Value],
) -> Result<Vec<Vec<String>>> {
    let mut matches = vec![Vec::new(); queries.len()];
    for start in (0..queries.len()).step_by(100) {
        let end = (start + 100).min(queries.len());
        let mut pending: Vec<_> = (start..end).map(|i| (i, queries[i].clone())).collect();
        let mut seen = HashSet::new();
        while !pending.is_empty() {
            let body: Vec<_> = pending.iter().map(|(_, q)| q).collect();
            let batch: Batch = client
                .post(format!("{base}/querybatch"))
                .json(&json!({"queries": body}))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            ensure!(
                batch.results.len() == pending.len(),
                "OSV returned an incomplete batch"
            );
            let mut next = Vec::new();
            for ((i, mut q), page) in pending.into_iter().zip(batch.results) {
                matches[i].extend(page.vulns.into_iter().map(|v| v.id));
                if let Some(token) = page.next_page_token.filter(|s| !s.is_empty()) {
                    ensure!(seen.insert((i, token.clone())), "OSV repeated a page token");
                    q["page_token"] = token.into();
                    next.push((i, q));
                }
            }
            pending = next;
        }
    }
    Ok(matches)
}

#[derive(Deserialize)]
struct Record {
    id: String,
    summary: Option<String>,
    details: Option<String>,
    published: Option<String>,
    modified: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    affected: Vec<Affected>,
    #[serde(default)]
    references: Vec<Link>,
    #[serde(default)]
    database_specific: Value,
}

#[derive(Deserialize)]
struct Affected {
    package: Package,
    #[serde(default)]
    ranges: Vec<Range>,
    #[serde(default)]
    ecosystem_specific: Value,
}
#[derive(Deserialize)]
struct Package {
    name: String,
    ecosystem: String,
}
#[derive(Deserialize)]
struct Range {
    #[serde(rename = "type")]
    kind: String,
    events: Vec<Event>,
}
#[derive(Deserialize)]
struct Event {
    fixed: Option<String>,
}
#[derive(Deserialize)]
struct Link {
    url: String,
}

impl Record {
    fn finding(&self, dep: &Dependency) -> Vulnerability {
        let relevant: Vec<_> = self
            .affected
            .iter()
            .filter(|a| {
                a.package.name.eq_ignore_ascii_case(&dep.name)
                    && Some(a.package.ecosystem.as_str()) == ecosystem_name(dep.ecosystem)
            })
            .collect();
        let severity = std::iter::once(&self.database_specific)
            .chain(relevant.iter().map(|a| &a.ecosystem_specific))
            .filter_map(|v| v["severity"].as_str())
            .map(|s| match s.to_ascii_uppercase().as_str() {
                "CRITICAL" => VulnSeverity::Critical,
                "HIGH" => VulnSeverity::High,
                "MODERATE" | "MEDIUM" => VulnSeverity::Medium,
                "LOW" => VulnSeverity::Low,
                _ => VulnSeverity::Unknown,
            })
            .max()
            .unwrap_or(VulnSeverity::Unknown);
        let fixed_versions = relevant
            .iter()
            .flat_map(|a| &a.ranges)
            .filter(|r| r.kind != "GIT")
            .flat_map(|r| &r.events)
            .filter_map(|e| e.fixed.clone())
            .collect();
        Vulnerability {
            id: self.id.clone(),
            aliases: self.aliases.clone(),
            summary: self.summary.clone().unwrap_or_else(|| self.id.clone()),
            details: self.details.clone(),
            severity,
            cvss_score: None,
            affected_versions: vec![dep.version.clone()],
            fixed_versions,
            references: self.references.iter().map(|r| r.url.clone()).collect(),
            published: self.published.clone(),
            modified: self.modified.clone(),
        }
    }
}

pub(crate) async fn scan(deps: &[Dependency]) -> Result<AdvisoryScan> {
    tokio::time::timeout(Duration::from_secs(120), lookup(API, deps))
        .await
        .context("OSV scan timed out; advisory coverage is incomplete")?
        .context("OSV scan unavailable; advisory coverage is incomplete")
}

async fn lookup(base: &str, deps: &[Dependency]) -> Result<AdvisoryScan> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;
    let mut selected = Vec::new();
    let mut queries = Vec::new();
    let mut skipped = BTreeSet::new();
    let mut seen = HashSet::new();
    for dep in deps {
        if let Some(q) = query(dep) {
            let key = (
                dep.ecosystem,
                dep.name.as_str(),
                q["version"].as_str().unwrap_or_default().to_owned(),
            );
            if seen.insert(key) {
                selected.push(dep);
                queries.push(q);
            }
        } else {
            skipped.insert(format!("{:?}: {} {}", dep.ecosystem, dep.name, dep.version));
        }
    }
    let matches = query_ids(&client, base, &queries).await?;
    let mut records = HashMap::<String, Record>::new();
    let mut findings = Vec::new();
    for (dep, ids) in selected.iter().copied().zip(matches) {
        let mut vulnerabilities = Vec::new();
        for id in ids {
            if !records.contains_key(&id) {
                ensure!(
                    !id.is_empty()
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b":-_.".contains(&b)),
                    "Invalid OSV advisory ID"
                );
                let record: Record = client
                    .get(format!("{base}/vulns/{id}"))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                ensure!(record.id == id, "OSV returned a mismatched advisory");
                records.insert(id.clone(), record);
            }
            vulnerabilities.push(records[&id].finding(dep));
        }
        if let Some(risk_level) = vulnerabilities.iter().map(|v| v.severity).max() {
            findings.push(DependencyVuln {
                dependency: dep.clone(),
                vulnerabilities,
                risk_level,
                upgrade_to: None,
            });
        }
    }
    Ok(AdvisoryScan {
        findings,
        queried: selected.len(),
        skipped: skipped.into_iter().collect(),
    })
}

/// Verify candidate versions against all current OSV records for the package.
pub(crate) async fn upgrades(deps: &[Dependency]) -> Result<AdvisoryScan> {
    let mut result = scan(deps).await?;
    let mut candidates = Vec::new();
    for (index, found) in result.findings.iter().enumerate() {
        let current = semver::Version::parse(
            found
                .dependency
                .version
                .trim_start_matches('=')
                .trim_start_matches('v'),
        );
        let Ok(current) = current else { continue };
        let mut versions: Vec<_> = found
            .vulnerabilities
            .iter()
            .flat_map(|v| &v.fixed_versions)
            .filter_map(|s| semver::Version::parse(s.trim_start_matches('v')).ok())
            .filter(|v| v > &current)
            .collect();
        versions.sort();
        versions.dedup();
        for version in versions {
            let mut dep = found.dependency.clone();
            dep.version = version.to_string();
            if let Some(q) = query(&dep) {
                candidates.push((index, dep.version, q));
            }
        }
    }
    let queries: Vec<_> = candidates.iter().map(|(_, _, q)| q.clone()).collect();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;
    let checks = tokio::time::timeout(Duration::from_secs(120), query_ids(&client, API, &queries))
        .await
        .context("OSV upgrade verification timed out")?
        .context("OSV upgrade verification incomplete")?;
    for ((index, version, _), ids) in candidates.into_iter().zip(checks) {
        if ids.is_empty() {
            result.findings[index].upgrade_to.get_or_insert(version);
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        routing::{get, post},
        Json, Router,
    };

    #[test]
    fn project_inventory_includes_nested_v1_lock_and_reports_unsupported_inputs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        std::fs::create_dir(root.join("web"))?;
        std::fs::create_dir(root.join("vendor"))?;
        std::fs::write(
            root.join("web/package-lock.json"),
            r#"{"lockfileVersion":1,"dependencies":{"first":{"version":"1.2.3","dependencies":{"nested":{"version":"2.3.4"}}},"tagged":{"version":"latest"}}}"#,
        )?;
        std::fs::write(
            root.join("web/package.json"),
            r#"{"dependencies":{"first":"^1"}}"#,
        )?;
        std::fs::write(root.join("vendor/package-lock.json"), "invalid")?;
        std::fs::write(root.join("pnpm-lock.yaml"), "packages: {}")?;
        let inventory = project_inventory(&root, crate::ignore::IndexLimits::default())?;
        assert_eq!(inventory.deps.len(), 3);
        assert!(inventory
            .deps
            .iter()
            .any(|d| d.name == "nested" && d.version == "2.3.4"));
        assert!(inventory
            .deps
            .iter()
            .filter(|d| d.name == "tagged")
            .all(|d| query(d).is_none()));
        assert!(inventory.gaps.iter().any(|s| s.contains("pnpm-lock.yaml")));
        assert!(!inventory.gaps.iter().any(|s| s.contains("vendor")));
        Ok(())
    }

    #[test]
    fn inventory_marks_limits_and_rejects_unresolved_registry_names() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        std::fs::write(root.join("Cargo.lock"), "version = 4")?;
        std::fs::write(
            root.join("package-lock.json"),
            r#"{"packages":{
            "node_modules/one":{"version":"1.0.0","resolved":"file:../local"},
            "node_modules/two":{"version":"1.2"},
            "node_modules/three":{"version":"2.x"}
        }}"#,
        )?;
        let inventory = project_inventory(&root, crate::ignore::IndexLimits::default())?;
        assert!(inventory
            .gaps
            .iter()
            .any(|s| s.contains("Invalid Cargo.lock")));
        assert_eq!(inventory.deps.len(), 3);
        assert!(inventory.deps.iter().all(|dep| query(dep).is_none()));
        let limited = project_inventory(
            &root,
            crate::ignore::IndexLimits {
                max_index_files: 1,
                ..Default::default()
            },
        )?;
        assert!(limited.gaps.iter().any(|s| s.contains("stopped after")));
        Ok(())
    }

    #[test]
    fn cargo_manifest_queries_only_public_exact_versions_using_the_registry_name() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        std::fs::write(
            root.join("Cargo.toml"),
            r#"[dependencies]
            alias = { package = "public-crate", version = "=1.2.3" }
            floating = "1.2.3"
            local = { path = "../local", version = "=1.0.0" }
            private = { registry = "private", version = "=1.0.0" }
        "#,
        )?;
        let inventory = project_inventory(&root, crate::ignore::IndexLimits::default())?;
        let selected: Vec<_> = inventory.deps.iter().filter_map(query).collect();
        assert_eq!(
            selected,
            vec![
                json!({"package":{"ecosystem":"crates.io","name":"public-crate"},"version":"1.2.3"})
            ]
        );
        assert!(!inventory.gaps.is_empty());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn manifest_symlinks_are_reported_without_reading_their_targets() -> Result<()> {
        let project = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        let root = project.path().canonicalize()?;
        let path = outside.path().join("package-lock.json");
        std::fs::write(
            &path,
            r#"{"packages":{"node_modules/private":{"version":"1.2.3"}}}"#,
        )?;
        std::os::unix::fs::symlink(path, root.join("package-lock.json"))?;
        let inventory = project_inventory(&root, crate::ignore::IndexLimits::default())?;
        assert!(inventory.deps.is_empty());
        assert!(inventory
            .gaps
            .iter()
            .any(|s| s.contains("package-lock.json: manifest is linked")));
        Ok(())
    }

    #[test]
    fn reports_unfixed_advisories_and_distinguishes_empty_or_partial_coverage() {
        let dep = Dependency::new("example", "1.0.0", Ecosystem::Npm);
        let record: Record = serde_json::from_value(json!({"id":"OSV-1"})).unwrap();
        let mut scan = AdvisoryScan {
            queried: 1,
            skipped: vec![],
            findings: vec![DependencyVuln {
                vulnerabilities: vec![record.finding(&dep)],
                dependency: dep,
                risk_level: VulnSeverity::Unknown,
                upgrade_to: None,
            }],
        };
        assert!(scan.upgrade_summary().contains("OSV-1"));
        assert!(scan.upgrade_summary().contains("no verified upgrade"));
        scan.findings.clear();
        scan.skipped.push("unsupported manifest".into());
        assert!(scan.upgrade_summary().contains("checked versions"));
        scan.queried = 0;
        assert!(scan
            .upgrade_summary()
            .contains("No exact package versions were checked"));
    }

    #[tokio::test]
    async fn queries_live_records_with_pagination_and_reports_unresolved_versions() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let app = Router::new().route("/querybatch", post(|Json(body): Json<Value>| async move {
            let query = &body["queries"][0];
            assert_eq!(query["package"]["ecosystem"], "crates.io");
            assert_eq!(query["package"]["name"], "example");
            assert_eq!(query["version"], "2.0.0");
            if query["page_token"].is_null() {
                Json(json!({"results":[{"vulns":[{"id":"OSV-1"}],"next_page_token":"second"}]}))
            } else {
                assert_eq!(query["page_token"], "second");
                Json(json!({"results":[{"vulns":[{"id":"OSV-2"}]}]}))
            }
        })).route("/vulns/:id", get(|axum::extract::Path(id): axum::extract::Path<String>| async move {
            Json(json!({"id":id,"summary":"reported record","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"example","ecosystem":"crates.io"},"ranges":[{"type":"SEMVER","events":[{"fixed":"3.0.0"}]}]}]}))
        }));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let mut dep = Dependency::new("example", "2.0.0", Ecosystem::Cargo);
        dep.source = Some("registry+https://github.com/rust-lang/crates.io-index".into());
        let mut unresolved = dep.clone();
        unresolved.version = "^2".into();
        let scan = lookup(&base, &[dep, unresolved]).await?;
        assert_eq!(scan.queried, 1);
        assert_eq!(scan.skipped.len(), 1);
        assert_eq!(scan.findings[0].vulnerabilities.len(), 2);
        assert_eq!(scan.findings[0].risk_level, VulnSeverity::High);
        assert_eq!(
            scan.findings[0].vulnerabilities[0].fixed_versions,
            ["3.0.0"]
        );
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn an_incomplete_batch_is_an_error() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let app = Router::new().route(
            "/querybatch",
            post(|| async { Json(json!({"results":[]})) }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let dep = Dependency::new("example", "1.0.0", Ecosystem::Npm);
        assert!(lookup(&base, &[dep]).await.is_err());
        server.abort();
        Ok(())
    }
}
