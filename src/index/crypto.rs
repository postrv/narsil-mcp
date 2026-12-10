//! On-demand scans include infrastructure files outside the symbol index.

use super::CodeIntelEngine;
use crate::crypto_inventory::{scan_file_checked, supports_path, CryptoInventory};
use crate::crypto_libraries::from_packages;
use crate::ignore::IndexLimits;
use crate::inventory_files::{read_text, walker};
use crate::security_rules::{is_test_file, strip_inline_test_code};
use crate::supply_chain::{sbom_inventory, SupplyChainAnalyzer};
use anyhow::{Context, Result};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::Path;

impl CodeIntelEngine {
    /// Scan a registered directory and render its inventory on the blocking pool.
    pub(crate) async fn crypto_report(
        &self,
        repo: &str,
        exclude_tests: bool,
        compact: bool,
        render: fn(&str, &CryptoInventory) -> Value,
    ) -> Result<String> {
        let registered = self.get_repo_path(repo)?;
        let limits = self.limits;
        tokio::task::spawn_blocking(move || {
            let root = super::inventory_root(&registered)?;
            let inventory = scan(&root, limits, exclude_tests)?;
            let name = root
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("project");
            let document = render(name, &inventory);
            Ok(if compact {
                serde_json::to_string(&document)?
            } else {
                serde_json::to_string_pretty(&document)?
            })
        })
        .await?
    }
}

fn scan(root: &Path, limits: IndexLimits, exclude_tests: bool) -> Result<CryptoInventory> {
    let mut inventory = CryptoInventory::default();
    let mut manifests = BTreeSet::new();
    let mut source_manifests = BTreeSet::new();
    let mut source_bytes_left = 256_u64 * 1024 * 1024;
    let mut source_limit_reached = false;
    for (index, entry) in walker(root).enumerate() {
        if index > limits.max_index_files {
            inventory.coverage.push(format!(
                "Discovery stopped at the {} entry limit",
                limits.max_index_files
            ));
            break;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                inventory
                    .coverage
                    .push("Unable to traverse a repository entry".to_owned());
                continue;
            }
        };
        if !entry.file_type().is_some_and(|ty| ty.is_file()) {
            continue;
        }
        let path = entry.path();
        let relative = path
            .strip_prefix(root)
            .context("File outside scan root")?
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");
        if exclude_tests && is_test_file(&relative) {
            continue;
        }
        let name = entry.file_name().to_str().unwrap_or_default();
        let is_manifest = sbom_inventory::recognizes(name);
        if is_manifest {
            manifests.insert(path.to_owned());
            if !matches!(name, "Package.swift" | "build.gradle.kts") {
                continue;
            }
        }
        if source_limit_reached || !supports_path(&relative) {
            continue;
        }
        if source_bytes_left == 0 {
            inventory
                .coverage
                .push("Reached the 256 MiB source and configuration read limit".into());
            source_limit_reached = true;
            continue;
        }
        let text = match read_text(root, path, limits.max_file_size.min(source_bytes_left)) {
            Ok(text) => text,
            Err(error) => {
                inventory.coverage.push(format!("{relative}: {error}"));
                continue;
            }
        };
        source_bytes_left -= text.len() as u64;
        let source = if exclude_tests {
            strip_inline_test_code(&relative, &text)
        } else {
            Cow::Borrowed(&*text)
        };
        let (findings, incomplete) = scan_file_checked(&relative, &source);
        if incomplete {
            inventory.coverage.push(format!(
                "{relative}: parser could not inspect the complete file"
            ));
        }
        inventory.files_scanned += 1;
        if is_manifest {
            source_manifests.insert(relative.clone());
        }
        let available = limits
            .max_index_files
            .saturating_sub(inventory.findings.len());
        if findings.len() > available {
            inventory
                .findings
                .extend(findings.into_iter().take(available));
            inventory.coverage.push(format!(
                "{relative}: stopped at the {} evidence occurrence limit",
                limits.max_index_files
            ));
            source_limit_reached = true;
            continue;
        }
        inventory.findings.extend(findings);
    }
    if !manifests.is_empty() {
        let packages = sbom_inventory::collect_paths(
            root,
            limits,
            &SupplyChainAnalyzer::new(),
            manifests,
            Default::default(),
        )?;
        inventory.files_scanned += packages
            .coverage
            .manifests
            .iter()
            .filter(|path| !source_manifests.contains(*path))
            .count();
        inventory.coverage.extend(packages.coverage.gaps);
        inventory.libraries = from_packages(packages.packages);
    }
    if inventory.files_scanned == 0 {
        inventory
            .coverage
            .push("No eligible files were scanned".to_owned());
    }
    Ok(inventory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn discovery_honors_scope_and_coverage_limits() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().canonicalize()?;
        for name in [
            "app",
            "vendor",
            ".terraform",
            ".github/workflows",
            "tests",
            "ignored",
        ] {
            fs::create_dir_all(root.join(name))?;
            fs::write(root.join(name).join("key.py"), "hashlib.sha256(data)")?;
        }
        fs::write(root.join(".narsilignore"), "ignored/\n")?;
        fs::write(root.join("large.py"), " ".repeat(100))?;
        fs::write(root.join("binary.py"), [0xff])?;
        let limits = IndexLimits {
            max_file_size: 50,
            ..IndexLimits::default()
        };
        let inventory = scan(&root, limits, true)?;
        assert_eq!(inventory.files_scanned, 2);
        assert_eq!(inventory.findings.len(), 2);
        assert!(inventory.coverage.iter().any(|s| s.contains("large.py")));
        assert!(inventory.coverage.iter().any(|s| s.contains("binary.py")));
        assert_eq!(scan(&root, limits, false)?.files_scanned, 3);
        let limited = scan(
            &root,
            IndexLimits {
                max_index_files: 0,
                ..limits
            },
            false,
        )?;
        assert_eq!(limited.files_scanned, 0);
        assert!(limited.coverage.iter().any(|s| s.contains("entry limit")));
        Ok(())
    }

    #[test]
    fn executable_manifests_contribute_source_and_count_once() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        fs::write(
            root.join("build.gradle.kts"),
            "fun configureKey() { Cipher.getInstance(\"RSA/ECB/OAEPWithSHA-256AndMGF1Padding\") }\n",
        )?;
        let result = scan(&root, IndexLimits::default(), true)?;
        assert!(result.findings.iter().any(|f| f.algorithm == "RSA"));
        assert_eq!(result.files_scanned, 1);
        Ok(())
    }

    #[test]
    fn source_evidence_cap_preserves_later_manifest_discovery() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        fs::write(root.join("a.py"), "hashlib.sha256(data)\n".repeat(3))?;
        fs::write(
            root.join("package.json"),
            r#"{"dependencies":{"tweetnacl":"1.0.3"}}"#,
        )?;
        let result = scan(
            &root,
            IndexLimits {
                max_index_files: 2,
                ..IndexLimits::default()
            },
            true,
        )?;
        assert_eq!(result.findings.len(), 2);
        assert!(result
            .coverage
            .iter()
            .any(|s| s.contains("occurrence limit")));
        assert_eq!(result.libraries.len(), 1);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn linked_files_and_directories_are_excluded() -> Result<()> {
        use std::os::unix::fs::symlink;
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().canonicalize()?.join("app");
        fs::create_dir(&root)?;
        let outside = fixture.path().join("external.py");
        fs::write(&outside, "hashlib.sha256(data)")?;
        symlink(&outside, root.join("key.py"))?;
        symlink(fixture.path(), root.join("cycle"))?;
        let inventory = scan(&root, IndexLimits::default(), false)?;
        assert_eq!(inventory.files_scanned, 0);
        assert!(inventory.findings.is_empty());
        assert!(!inventory.coverage.is_empty());
        Ok(())
    }
}
