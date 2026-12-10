//! Batched OSV lookups for exact package versions.

use super::{Dependency, DependencyVuln, Ecosystem, VulnSeverity, Vulnerability};
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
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
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_LOOKUP_BYTES: usize = 64 * 1024 * 1024;
const MAX_PAGES_PER_BATCH: usize = 32;

mod inventory;
pub(crate) use inventory::project_inventory;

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
        Ecosystem::Unknown
        | Ecosystem::Composer
        | Ecosystem::RubyGems
        | Ecosystem::Swift
        | Ecosystem::Pub
        | Ecosystem::Hex
        | Ecosystem::CocoaPods
        | Ecosystem::Conan
        | Ecosystem::Vcpkg => return None,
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
    let version = match dep.ecosystem {
        Ecosystem::Npm | Ecosystem::Go => version.strip_prefix('v').unwrap_or(version),
        _ => version,
    };
    if matches!(
        dep.ecosystem,
        Ecosystem::Npm | Ecosystem::Cargo | Ecosystem::Go
    ) && semver::Version::parse(version).is_err()
    {
        return None;
    }
    if dep.ecosystem == Ecosystem::Npm
        && dep.source.as_deref().is_none_or(|source| {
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
    let name = if dep.ecosystem == Ecosystem::PyPI {
        normalized_name(dep.ecosystem, &dep.name)
    } else {
        dep.name.clone()
    };
    Some(json!({"package":{"ecosystem":ecosystem,"name":name},"version":version}))
}

fn normalized_name(ecosystem: Ecosystem, name: &str) -> String {
    match ecosystem {
        Ecosystem::Cargo => name.replace('_', "-").to_ascii_lowercase(),
        Ecosystem::PyPI => name
            .split(['-', '_', '.'])
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("-")
            .to_ascii_lowercase(),
        Ecosystem::NuGet => name.to_ascii_lowercase(),
        _ => name.to_owned(),
    }
}

/// Bound both chunked and length-delimited responses, including the aggregate
/// retained by a lookup containing many valid pages or records.
async fn bounded_json<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    remaining: &mut usize,
) -> Result<T> {
    let mut response = response.error_for_status()?;
    let limit = MAX_RESPONSE_BYTES.min(*remaining);
    ensure!(
        response
            .content_length()
            .is_none_or(|len| len <= limit as u64),
        "OSV response size limit exceeded"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            chunk.len() <= limit - bytes.len(),
            "OSV response size limit exceeded"
        );
        bytes.extend_from_slice(&chunk);
    }
    *remaining -= bytes.len();
    Ok(serde_json::from_slice(&bytes)?)
}

async fn query_ids(
    client: &reqwest::Client,
    base: &str,
    queries: &[Value],
    remaining: &mut usize,
) -> Result<Vec<Vec<String>>> {
    let mut matches = vec![Vec::new(); queries.len()];
    for start in (0..queries.len()).step_by(100) {
        let end = (start + 100).min(queries.len());
        let mut pending: Vec<_> = (start..end).map(|i| (i, queries[i].clone())).collect();
        let mut seen = HashSet::new();
        let mut pages = 0;
        while !pending.is_empty() {
            ensure!(pages < MAX_PAGES_PER_BATCH, "OSV page limit exceeded");
            pages += 1;
            let body: Vec<_> = pending.iter().map(|(_, q)| q).collect();
            let response = client
                .post(format!("{base}/querybatch"))
                .json(&json!({"queries": body}))
                .send()
                .await?;
            let batch: Batch = bounded_json(response, remaining).await?;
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
    severity: Vec<Severity>,
    #[serde(default)]
    references: Vec<Link>,
    #[serde(default)]
    database_specific: Value,
}

#[derive(Deserialize)]
struct Affected {
    package: Option<Package>,
    #[serde(default)]
    ranges: Vec<Range>,
    #[serde(default)]
    severity: Vec<Severity>,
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

#[derive(Deserialize)]
struct Severity {
    #[serde(rename = "type")]
    kind: String,
    score: String,
}

impl Severity {
    fn cvss_score(&self) -> Option<f64> {
        match self.kind.as_str() {
            "CVSS_V3" => Some(self.score.parse::<cvss::v3::Vector>().ok()?.score().value()),
            "CVSS_V4" => Some(self.score.parse::<cvss::v4::Vector>().ok()?.score().value()),
            _ => None,
        }
    }
}

impl Record {
    fn finding(&self, dep: &Dependency) -> Vulnerability {
        let name = normalized_name(dep.ecosystem, &dep.name);
        let relevant: Vec<_> = self
            .affected
            .iter()
            .filter(|a| {
                a.package.as_ref().is_some_and(|p| {
                    Some(p.ecosystem.as_str()) == ecosystem_name(dep.ecosystem)
                        && normalized_name(dep.ecosystem, &p.name) == name
                })
            })
            .collect();
        let cvss_score = relevant
            .iter()
            .flat_map(|a| &a.severity)
            .chain(&self.severity)
            .filter_map(Severity::cvss_score)
            .reduce(f64::max);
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
            .chain(cvss_score.map(VulnSeverity::from_cvss))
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
            cvss_score,
            affected_versions: vec![dep.version.clone()],
            fixed_versions,
            references: self.references.iter().map(|r| r.url.clone()).collect(),
            published: self.published.clone(),
            modified: self.modified.clone(),
        }
    }
}

pub(crate) async fn scan(deps: &[Dependency]) -> Result<AdvisoryScan> {
    tokio::time::timeout(
        Duration::from_secs(120),
        lookup(API, deps, MAX_LOOKUP_BYTES),
    )
    .await
    .context("OSV scan timed out; advisory coverage is incomplete")?
    .context("OSV scan unavailable; advisory coverage is incomplete")
}

async fn lookup(base: &str, deps: &[Dependency], byte_limit: usize) -> Result<AdvisoryScan> {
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
                normalized_name(dep.ecosystem, &dep.name),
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
    let mut remaining = byte_limit;
    let matches = query_ids(&client, base, &queries, &mut remaining).await?;
    let mut records = HashMap::new();
    let mut finding_budget = byte_limit;
    let mut findings = Vec::new();
    for (dep, mut ids) in selected.iter().copied().zip(matches) {
        let mut vulnerabilities = Vec::new();
        ids.sort_unstable();
        ids.dedup();
        for id in ids {
            let entry = records.entry(id);
            let (record, size) = match entry {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let id = entry.key();
                    ensure!(
                        !matches!(id.as_str(), "" | "." | "..")
                            && id
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b":-_.".contains(&b)),
                        "Invalid OSV advisory ID"
                    );
                    let response = client.get(format!("{base}/vulns/{id}")).send().await?;
                    let before = remaining;
                    let record: Record = bounded_json(response, &mut remaining).await?;
                    ensure!(record.id == *id, "OSV returned a mismatched advisory");
                    entry.insert((record, before - remaining))
                }
            };
            // A single cached advisory may be expanded for many package versions.
            finding_budget = finding_budget
                .checked_sub(*size)
                .context("OSV findings exceed the size limit")?;
            vulnerabilities.push(record.finding(dep));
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
    tokio::time::timeout(Duration::from_secs(120), lookup_upgrades(API, deps))
        .await
        .context("OSV upgrade verification timed out")?
        .context("OSV upgrade verification incomplete")
}

async fn lookup_upgrades(base: &str, deps: &[Dependency]) -> Result<AdvisoryScan> {
    let mut result = lookup(base, deps, MAX_LOOKUP_BYTES).await?;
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
            dep.version = if dep.ecosystem == Ecosystem::Cargo
                && dep.source.as_deref() == Some("https://crates.io")
            {
                format!("={version}")
            } else {
                version.to_string()
            };
            if let Some(q) = query(&dep) {
                candidates.push((index, version.to_string(), q));
            }
        }
    }
    let queries: Vec<_> = candidates.iter().map(|(_, _, q)| q.clone()).collect();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;
    let mut remaining = MAX_LOOKUP_BYTES;
    let checks = query_ids(&client, base, &queries, &mut remaining).await?;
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
    fn resolves_only_workspace_members_in_the_locked_workspace() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = crate::persist::canonicalize_repository(dir.path())?;
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers=['crates/*']\nexclude=['crates/separate']",
        )?;
        std::fs::write(
            root.join("Cargo.lock"),
            "[[package]]\nname='app'\nversion='1.0.0'",
        )?;
        for project in ["app", "separate", "new"] {
            std::fs::create_dir_all(root.join("crates").join(project))?;
            let name = if project == "new" { "new" } else { "app" };
            std::fs::write(root.join("crates").join(project).join("Cargo.toml"),
                format!("[package]\nname='{name}'\nversion='1.0.0'\n[dependencies]\n{project}-dep='=1.0.0'"))?;
        }
        let standalone = root.join("standalone");
        std::fs::create_dir_all(&standalone)?;
        std::fs::write(
            standalone.join("Cargo.toml"),
            "[package]\nname='app'\nversion='1.0.0'\n[dependencies]\nstandalone_dep='=1.0.0'",
        )?;
        let inherited = root.join("crates").join("inherited");
        std::fs::create_dir_all(&inherited)?;
        std::fs::write(
            inherited.join("Cargo.toml"),
            "[package]\nname='app'\nversion='1.0.0'\nworkspace='../another-workspace'",
        )?;
        let inventory = project_inventory(&root, crate::ignore::IndexLimits::default())?;
        assert!(inventory.gaps.iter().any(|g| g.contains("inherited")));
        assert!(inventory.gaps.iter().any(|g| g.contains("standalone")));
        assert!(inventory.deps.iter().any(|d| d.name == "standalone_dep"));
        assert!(!inventory
            .gaps
            .iter()
            .any(|g| g.replace('\\', "/").contains("crates/app/Cargo.toml")));
        assert!(inventory.gaps.iter().any(|g| g.contains("separate")));
        assert!(inventory.gaps.iter().any(|g| g.contains("new")));
        assert!(!inventory.deps.iter().any(|d| d.name == "app-dep"));
        Ok(())
    }

    #[test]
    fn malformed_workspace_globs_preserve_sibling_coverage_and_workspace_boundaries() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let root = crate::persist::canonicalize_repository(dir.path())?;
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers=['app','bad-*/child']",
        )?;
        let lock = "[[package]]\nname='app'\nversion='1.0.0'";
        std::fs::write(root.join("Cargo.lock"), lock)?;
        let fixtures = [
            ("bad-members", "members", "['[']"),
            ("bad-exclude", "exclude", "['[']"),
            ("bad-array", "exclude", "'child'"),
            ("bad-element", "members", "[5]"),
        ];
        for (fixture, key, value) in fixtures {
            let path = root.join(fixture);
            std::fs::create_dir_all(path.join("child"))?;
            std::fs::write(
                path.join("Cargo.toml"),
                format!("[workspace]\n{key}={value}"),
            )?;
            std::fs::write(path.join("Cargo.lock"), lock)?;
            std::fs::write(path.join("child/Cargo.toml"),
                format!("[package]\nname='app'\nversion='1.0.0'\n[dependencies]\n{fixture}-dep='=0.1.0'"))?;
        }
        std::fs::create_dir(root.join("app"))?;
        std::fs::write(
            root.join("app/Cargo.toml"),
            "[package]\nname='app'\nversion='1.0.0'",
        )?;
        let inventory = project_inventory(&root, crate::ignore::IndexLimits::default())?;
        let gaps: Vec<_> = inventory
            .gaps
            .iter()
            .map(|g| g.replace('\\', "/"))
            .collect();
        assert!(
            !gaps.iter().any(|g| g.starts_with("app/Cargo.toml:")),
            "{gaps:?}"
        );
        for (fixture, key, _) in fixtures {
            assert!(
                gaps.iter()
                    .any(|g| g.starts_with(&format!("{fixture}/Cargo.toml:")) && g.contains(key)),
                "{gaps:?}"
            );
            assert!(
                gaps.iter()
                    .any(|g| g.starts_with(&format!("{fixture}/child/Cargo.toml:"))),
                "{gaps:?}"
            );
            assert!(inventory
                .deps
                .iter()
                .any(|d| d.name == format!("{fixture}-dep")));
        }
        Ok(())
    }

    #[test]
    fn workspace_lock_covers_inherited_and_transitive_path_members() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = crate::persist::canonicalize_repository(dir.path())?;
        std::fs::write(root.join("Cargo.toml"), "[workspace]\nmembers=['./app']\n[workspace.package]\nversion='1.0.0'\n[workspace.dependencies]\nlib={path='libs/lib'}")?;
        std::fs::write(
            root.join("Cargo.lock"),
            ["app", "lib", "inner"]
                .map(|n| format!("[[package]]\nname='{n}'\nversion='1.0.0'\n"))
                .join(""),
        )?;
        for (path, name, deps) in [
            (
                "app",
                "app",
                "[target.'cfg(unix)'.dependencies]\nlib.workspace=true",
            ),
            ("libs/lib", "lib", "[dependencies]\ninner={path='../inner'}"),
            ("libs/inner", "inner", ""),
        ] {
            std::fs::create_dir_all(root.join(path))?;
            std::fs::write(
                root.join(path).join("Cargo.toml"),
                format!("[package]\nname='{name}'\nversion.workspace=true\n{deps}"),
            )?;
        }
        let inventory = project_inventory(&root, crate::ignore::IndexLimits::default())?;
        assert!(inventory.gaps.is_empty(), "{:?}", inventory.gaps);
        Ok(())
    }

    #[test]
    fn canonicalizes_registry_versions_and_requires_npm_lock_provenance() -> Result<()> {
        let deps = super::super::SupplyChainAnalyzer::new().parse_package_lock_content(
            r#"{"packages":{"node_modules/private":{"version":"1.2.3"},"node_modules/public":{"version":"v1.2.3","resolved":"https://registry.npmjs.org/public/-/public-1.2.3.tgz"}}}"#
        ).map_err(anyhow::Error::msg)?;
        assert!(query(&deps[0]).is_none());
        assert_eq!(query(&deps[1]).unwrap()["version"], "1.2.3");
        assert_eq!(
            query(&Dependency::new(
                "example.org/module",
                "v1.2.3",
                Ecosystem::Go
            ))
            .unwrap()["version"],
            "1.2.3"
        );
        Ok(())
    }

    #[test]
    fn matches_ecosystem_names_and_scores_cvss_vectors() -> Result<()> {
        for (ecosystem, package, affected, score_type, vector, score) in [
            (
                Ecosystem::Cargo,
                "my_crate",
                "MY-crate",
                "CVSS_V3",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                9.8,
            ),
            (
                Ecosystem::PyPI,
                "My..Python_Pkg",
                "my-python-pkg",
                "CVSS_V4",
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
                10.0,
            ),
        ] {
            let record: Record = serde_json::from_value(json!({"id":"OSV-1",
                "severity":[{"type":score_type,"score":vector}],
                "affected":[{"package":{"name":affected,"ecosystem":ecosystem_name(ecosystem)},
                "ranges":[{"type":"SEMVER","events":[{"fixed":"2.0.0"}]}]}]}))?;
            let finding = record.finding(&Dependency::new(package, "1.0.0", ecosystem));
            assert_eq!(finding.fixed_versions, ["2.0.0"]);
            assert_eq!(finding.cvss_score, Some(score));
            assert_eq!(finding.severity, VulnSeverity::Critical);
        }
        Ok(())
    }

    #[test]
    fn mixed_git_and_registry_records_use_only_the_matching_package() -> Result<()> {
        let record: Record = serde_json::from_value(json!({"id":"OSV-1","affected":[
            {"ranges":[{"type":"GIT","events":[{"fixed":"abc123"}]}]},
            {"package":{"ecosystem":"Go","name":"example.org/module"},
             "ecosystem_specific":{"severity":"LOW"}},
            {"package":{"ecosystem":"Go","name":"example.org/Module"},
             "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
             "ranges":[{"type":"SEMVER","events":[{"fixed":"1.2.0"}]}]}]}))?;
        let finding = record.finding(&Dependency::new(
            "example.org/module",
            "v1.1.0",
            Ecosystem::Go,
        ));
        assert_eq!(finding.severity, VulnSeverity::Low);
        assert!(finding.cvss_score.is_none());
        assert!(finding.fixed_versions.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn rejects_dot_segments_in_advisory_ids() -> Result<()> {
        for id in [".", ".."] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let base = format!("http://{}", listener.local_addr()?);
            let app = Router::new()
                .route(
                    "/querybatch",
                    post(move || async move { Json(json!({"results":[{"vulns":[{"id":id}]}]})) }),
                )
                .fallback(get(move || async move { Json(json!({"id":id})) }));
            let server = tokio::spawn(async move { axum::serve(listener, app).await });
            let dep = Dependency::new("example", "1.0.0", Ecosystem::Go);
            let scan = lookup(&base, &[dep], MAX_LOOKUP_BYTES).await;
            server.abort();
            assert!(scan
                .unwrap_err()
                .to_string()
                .contains("Invalid OSV advisory ID"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn verifies_fixes_for_exact_cargo_manifest_versions() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let app = Router::new().route("/querybatch", post(|Json(body): Json<Value>| async move {
            let queries = body["queries"].as_array().unwrap();
            let results: Vec<_> = queries.iter().map(|q| match q["version"].as_str() {
                Some("1.0.0" | "1.1.0") => json!({"vulns":[{"id":"OSV-1"}]}),
                Some("2.0.0") => json!({}),
                other => panic!("unexpected version {other:?}")
            }).collect();
            Json(json!({"results":results}))
        })).route("/vulns/OSV-1", get(|| async {
            Json(json!({"id":"OSV-1","affected":[{"package":{"name":"example","ecosystem":"crates.io"},
                "ranges":[{"type":"SEMVER","events":[{"fixed":"1.1.0"},{"fixed":"2.0.0"}]}]}]}))
        }));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let mut dep = Dependency::new("example", "=1.0.0", Ecosystem::Cargo);
        dep.source = Some("https://crates.io".into());
        let result = lookup_upgrades(&base, &[dep]).await?;
        assert_eq!(result.findings[0].upgrade_to.as_deref(), Some("2.0.0"));
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn rejects_excessive_osv_pages_and_responses() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let app = Router::new()
            .route(
                "/querybatch",
                post(|Json(body): Json<Value>| async move {
                    let n: usize = body["queries"][0]["page_token"]
                        .as_str()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_default();
                    Json(json!({"results":[{"next_page_token":(n + 1).to_string()}]}))
                }),
            )
            .route(
                "/oversize",
                get(|| async { " ".repeat(MAX_RESPONSE_BYTES + 1) }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let dep = Dependency::new("example", "1.0.0", Ecosystem::Go);
        assert!(lookup(&base, &[dep], MAX_LOOKUP_BYTES)
            .await
            .unwrap_err()
            .to_string()
            .contains("page limit"));
        let response = reqwest::get(format!("{base}/oversize")).await?;
        let mut remaining = MAX_LOOKUP_BYTES;
        let err = bounded_json::<Value>(response, &mut remaining)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("size limit"));
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn cached_records_cannot_expand_past_the_findings_budget() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let app = Router::new()
            .route(
                "/querybatch",
                post(|| async {
                    Json(json!({"results":vec![json!({"vulns":[{"id":"OSV-1"}]}); 5]}))
                }),
            )
            .route(
                "/vulns/OSV-1",
                get(|| async { Json(json!({"id":"OSV-1","details":"a".repeat(900)})) }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let deps: Vec<_> = (1..=5)
            .map(|v| Dependency::new("example", &format!("1.0.{v}"), Ecosystem::Go))
            .collect();
        let err = lookup(&base, &deps, 2048).await.unwrap_err();
        server.abort();
        assert!(err.to_string().contains("OSV findings exceed"));
        Ok(())
    }

    #[test]
    fn missing_manifest_does_not_discard_other_results() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = crate::persist::canonicalize_repository(dir.path())?;
        let requirements = root.join("requirements.txt");
        std::fs::write(&requirements, "requests==2.0.0")?;
        let manifests = BTreeSet::from([root.join("package-lock.json"), requirements]);
        let inventory = inventory::inventory_from_manifests(
            &root,
            crate::ignore::IndexLimits::default(),
            manifests,
            Vec::new(),
        )?;
        assert_eq!(inventory.deps[0].name, "requests");
        assert!(inventory
            .gaps
            .iter()
            .any(|s| s.contains("package-lock.json")));
        Ok(())
    }

    #[test]
    fn project_inventory_includes_nested_v1_lock_and_reports_unsupported_inputs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = crate::persist::canonicalize_repository(dir.path())?;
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
        let root = crate::persist::canonicalize_repository(dir.path())?;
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
        let root = crate::persist::canonicalize_repository(dir.path())?;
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
        let root = crate::persist::canonicalize_repository(project.path())?;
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
                Json(json!({"results":[{"vulns":[{"id":"OSV-1"},{"id":"OSV-2"}]}]}))
            }
        })).route("/vulns/:id", get(|axum::extract::Path(id): axum::extract::Path<String>| async move {
            Json(json!({"id":id,"summary":"reported record","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"example","ecosystem":"crates.io"},"ranges":[{"type":"SEMVER","events":[{"fixed":"3.0.0"}]}]}]}))
        }));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let mut dep = Dependency::new("example", "2.0.0", Ecosystem::Cargo);
        dep.source = Some("registry+https://github.com/rust-lang/crates.io-index".into());
        let mut unresolved = dep.clone();
        unresolved.version = "^2".into();
        let scan = lookup(&base, &[dep, unresolved], MAX_LOOKUP_BYTES).await?;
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
        let dep = Dependency::new("example", "1.0.0", Ecosystem::Go);
        assert!(lookup(&base, &[dep], MAX_LOOKUP_BYTES).await.is_err());
        server.abort();
        Ok(())
    }
}
