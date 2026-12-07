//! Security decisions must describe the entire published project.
use anyhow::Result;
use narsil_mcp::index::{CodeIntelEngine, SecurityScanOptions};
use std::fs;
use tempfile::tempdir;

#[tokio::test]
async fn clean_gate_passes_and_unavailable_scans_are_incomplete() -> Result<()> {
    let workspace = tempdir()?;
    let root = workspace.path().join("project");
    fs::create_dir(&root)?;
    fs::write(root.join("one.rs"), "pub fn one() {}")?;
    let engine = CodeIntelEngine::new(workspace.path().join("cache"), vec![root]).await?;
    engine.complete_initialization().await?;
    let verdict = engine.security_gate("project", None, None).await?;
    assert!(verdict.contains("**Verdict**: PASS"), "{verdict}");
    let unavailable = engine.security_gate("missing", None, None).await?;
    assert!(
        unavailable.contains("**Verdict**: INCOMPLETE"),
        "{unavailable}"
    );
    Ok(())
}

#[tokio::test]
async fn scanners_cover_the_index_with_one_retained_file() -> Result<()> {
    // Isolate the process-wide cache limit from other tests.
    const CHILD: &str = "NARSIL_COVERAGE_FIXTURE";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "scanners_cover_the_index_with_one_retained_file"])
            .env(CHILD, "1")
            .env("NARSIL_MAX_CACHED_FILES", "1")
            .status()?;
        assert!(status.success());
        return Ok(());
    }
    let workspace = tempdir()?;
    let root = workspace.path().join("project");
    fs::create_dir(&root)?;
    for name in ["alpha", "bravo", "charlie"] {
        fs::write(root.join(format!("{name}.rs")), format!("fn {name}() {{}}"))?;
    }
    let engine = CodeIntelEngine::new(workspace.path().join("cache"), vec![root]).await?;
    engine.complete_initialization().await?;
    let scan = engine
        .scan_security("project", SecurityScanOptions::default())
        .await?;
    let injection = engine
        .find_injection_vulnerabilities("project", None, None, &[])
        .await?;
    assert!(scan.contains("**Files Scanned**: 3"), "{scan}");
    assert!(injection.contains("**Files Analyzed**: 3"), "{injection}");
    Ok(())
}

#[tokio::test]
async fn security_gate_distinguishes_findings_and_unreadable_source() -> Result<()> {
    let workspace = tempdir()?;
    let root = workspace.path().join("project");
    fs::create_dir(&root)?;
    fs::write(
        root.join("hash.py"),
        "import hashlib\ndigest = hashlib.md5(b'fixture').hexdigest()\n",
    )?;
    let engine = CodeIntelEngine::new(workspace.path().join("cache"), vec![root.clone()]).await?;
    engine.complete_initialization().await?;
    let found = engine.security_gate("project", None, Some("low")).await?;
    assert!(found.contains("**Verdict**: FAIL"), "{found}");
    fs::write(root.join("broken.py"), [0xff])?;
    engine.reindex_all().await?;
    let partial = engine.security_gate("project", None, Some("low")).await?;
    assert!(
        partial.contains("**Verdict**: INCOMPLETE") && partial.contains("broken.py"),
        "{partial}"
    );
    Ok(())
}

#[tokio::test]
async fn an_empty_project_does_not_pass_the_security_gate() -> Result<()> {
    let workspace = tempdir()?;
    let root = workspace.path().join("project");
    fs::create_dir(&root)?;
    fs::write(root.join("README.txt"), "No source files")?;
    let engine = CodeIntelEngine::new(workspace.path().join("cache"), vec![root]).await?;
    engine.complete_initialization().await?;
    let verdict = engine.security_gate("project", None, None).await?;
    assert!(verdict.contains("**Verdict**: INCOMPLETE"), "{verdict}");
    Ok(())
}

#[tokio::test]
async fn rule_scans_and_visualization_use_the_published_kotlin_source() -> Result<()> {
    let workspace = tempdir()?;
    let root = workspace.path().join("project");
    fs::create_dir(&root)?;
    let source = root.join("Example.kt");
    fs::write(&source, "fun check(value: String?) = value!!.length")?;
    let engine = CodeIntelEngine::new(workspace.path().join("cache"), vec![root]).await?;
    engine.complete_initialization().await?;
    fs::write(&source, "fun check(value: String?) = value?.length")?;
    let scan = engine
        .scan_security("project", SecurityScanOptions::default())
        .await?;
    assert!(scan.contains("KOTLIN-006"), "{scan}");
    let overlay = engine
        .get_security_for_viz("project", &["Example.kt".into()])
        .await?;
    assert!(!overlay.vulnerabilities.is_empty());
    engine.reindex_all().await?;
    let updated = engine
        .scan_security("project", SecurityScanOptions::default())
        .await?;
    assert!(!updated.contains("KOTLIN-006"), "{updated}");
    Ok(())
}
