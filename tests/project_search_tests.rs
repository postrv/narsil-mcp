//! A scope selects a repository before ranking or caching search results.

use anyhow::Result;
use narsil_mcp::index::{CodeIntelEngine, EngineOptions};
use std::fs;
use tempfile::tempdir;

#[tokio::test]
async fn scoped_search_never_returns_documents_from_a_sibling() -> Result<()> {
    let workspace = tempdir()?;
    let first = workspace.path().join("first");
    let second = workspace.path().join("second");
    fs::create_dir(&first)?;
    fs::create_dir(&second)?;
    fs::write(first.join("lib.rs"), "pub fn alpha_marker() {}")?;
    fs::write(second.join("lib.rs"), "pub fn copperbird() {}")?;
    let engine = CodeIntelEngine::new(workspace.path().join("cache"), vec![first, second]).await?;
    engine.complete_initialization().await?;
    let search = engine
        .semantic_search(Some("first"), "copperbird", 5, None, None)
        .await?;
    assert!(search.contains("Found 0 results"), "{search}");
    let similar = engine
        .find_similar_code(Some("first"), "copperbird", 5, None)
        .await?;
    assert!(!similar.contains("fn copperbird"), "{similar}");
    let status = engine.get_incremental_status("first").await?;
    assert!(status.contains("**Cached Files**: 1\n"), "{status}");
    let all = engine
        .semantic_search(None, "copperbird", 5, None, None)
        .await?;
    assert!(all.contains("fn copperbird"), "{all}");
    Ok(())
}

#[tokio::test]
async fn duplicate_method_names_and_absolute_repository_scopes() -> Result<()> {
    let workspace = tempdir()?;
    let project = workspace.path().join("project");
    fs::create_dir(&project)?;
    fs::write(project.join("api.py"), "class First:\n    def fetch(self, hummingbird):\n        return hummingbird\nclass Second:\n    def fetch(self, starling):\n        return starling\n")?;
    let engine =
        CodeIntelEngine::new(workspace.path().join("cache"), vec![project.clone()]).await?;
    engine.complete_initialization().await?;
    let scoped = project.to_str().unwrap();
    let result = engine
        .find_similar_code(Some(scoped), "fetch", 10, None)
        .await?;
    assert!(
        result.contains("hummingbird") && result.contains("starling"),
        "{result}"
    );
    engine.find_similar_to_symbol(scoped, "fetch", 5).await?;
    let status = engine.get_index_status(Some(scoped)).await?;
    assert!(status.contains("**Total Documents**: 1"), "{status}");
    assert!(engine
        .hybrid_search("fetch", Some("missing"), 3, "bm25", None)
        .await
        .is_err());
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn changes_arriving_through_a_repository_alias_refresh_the_canonical_file() -> Result<()> {
    use narsil_mcp::persist::{ChangeType, FileChange};
    let workspace = tempdir()?;
    let root = workspace.path().join("project");
    let alias = workspace.path().join("alias");
    fs::create_dir(&root)?;
    std::os::unix::fs::symlink(&root, &alias)?;
    let source = alias.join("lib.rs");
    fs::write(&source, "pub fn magpie() {}")?;
    let engine = CodeIntelEngine::new(workspace.path().join("cache"), vec![alias]).await?;
    engine.complete_initialization().await?;
    fs::write(&source, "pub fn curlew() {}")?;
    let changed = engine
        .process_file_changes(&[FileChange {
            path: source.clone(),
            change_type: ChangeType::Modified,
        }])
        .await?;
    assert_eq!(changed, 1);
    let result = engine
        .search_code(Some("project"), "curlew", None, 1, None)
        .await?;
    assert!(result.contains("pub fn curlew"), "{result}");
    fs::remove_file(&source)?;
    assert_eq!(
        engine
            .process_file_changes(&[FileChange {
                path: source,
                change_type: ChangeType::Deleted
            }])
            .await?,
        1
    );
    Ok(())
}

#[tokio::test]
async fn one_project_reader_allows_a_sibling_to_publish() -> Result<()> {
    let workspace = tempdir()?;
    let roots: Vec<_> = ["one", "two"]
        .iter()
        .map(|name| workspace.path().join(name))
        .collect();
    for root in &roots {
        fs::create_dir(root)?;
        fs::write(root.join("lib.rs"), "pub fn bluejay() {}")?;
    }
    let engine = CodeIntelEngine::new(workspace.path().join("cache"), roots.clone()).await?;
    engine.complete_initialization().await?;
    let read = engine.read_generations(Some("one")).await;
    fs::write(roots[1].join("lib.rs"), "pub fn kingfisher() {}")?;
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        engine.reindex(Some("two")),
    )
    .await??;
    let result = engine
        .find_symbols("two", Some("kingfisher"), None, None, None)
        .await?;
    assert!(result.contains("kingfisher"), "{result}");
    drop(read);
    Ok(())
}

#[tokio::test]
async fn filters_are_applied_before_the_search_limit() -> Result<()> {
    let workspace = tempdir()?;
    let root = workspace.path().join("project");
    fs::create_dir_all(root.join("tests"))?;
    for n in 0..8 {
        fs::write(
            root.join("tests").join(format!("magpie{n}.py")),
            format!("def magpie(magpie{n}):\n    return magpie{n}\n"),
        )?;
    }
    fs::write(
        root.join("production.py"),
        "def other(magpie, x, y, z):\n    return 0\n",
    )?;
    let engine = CodeIntelEngine::new(workspace.path().join("cache"), vec![root]).await?;
    engine.complete_initialization().await?;
    for result in [
        engine
            .semantic_search(Some("project"), "magpie", 1, None, Some(true))
            .await?,
        engine
            .find_similar_code(Some("project"), "magpie", 1, Some(true))
            .await?,
        engine
            .hybrid_search("magpie", Some("project"), 1, "hybrid", Some(true))
            .await?,
    ] {
        assert!(
            result.contains("production.py") && !result.contains("tests/magpie"),
            "{result}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn file_resource_uri_preserves_encoded_source_names() -> Result<()> {
    let root = tempdir()?;
    let cache = tempdir()?;
    let source = root.path().join("notes %1.rs");
    fs::write(&source, "fn amber() {}")?;
    let engine = CodeIntelEngine::new(cache.path().into(), vec![root.path().into()]).await?;
    engine.complete_initialization().await?;
    let uri = url::Url::from_file_path(&source).unwrap();
    assert_eq!(engine.read_resource(uri.as_str()).await?, "fn amber() {}");
    Ok(())
}

#[tokio::test]
async fn git_history_for_a_subdirectory_uses_the_selected_file() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("checkout");
    let scope = root.join("nested");
    fs::create_dir_all(&scope)?;
    let git = |args: &[&str]| -> Result<()> {
        let output = std::process::Command::new("git")
            .current_dir(&root)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "-c",
                "commit.gpgSign=false",
                "-c",
                "core.hooksPath=unused-test-hooks",
            ])
            .args(args)
            .output()?;
        anyhow::ensure!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    };
    git(&["init", "-q"])?;
    fs::write(root.join("bird.rs"), "fn outside() {}")?;
    git(&["add", "bird.rs"])?;
    git(&["commit", "-qm", "Outside file"])?;
    fs::write(scope.join("bird.rs"), "fn inside() {}")?;
    git(&["add", "nested/bird.rs"])?;
    git(&["commit", "-qm", "Inside file"])?;
    let engine = CodeIntelEngine::with_options(
        fixture.path().join("cache"),
        vec![root.clone()],
        EngineOptions {
            git_enabled: true,
            ..Default::default()
        },
    )
    .await?;
    engine.complete_initialization().await?;
    let history = engine
        .get_file_history(scope.to_str().unwrap(), "bird.rs", 10)
        .await?;
    assert!(
        history.contains("Inside file") && !history.contains("Outside file"),
        "{history}"
    );
    Ok(())
}

#[tokio::test]
async fn repository_path_aliases_reach_the_same_analysis_indexes() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("project");
    fs::create_dir(&root)?;
    fs::write(
        root.join("birds.py"),
        "def bluejay(wing):\n    return wing\n\ndef magpie(wing):\n    return bluejay(wing)\n",
    )?;
    fs::write(root.join("unused.rs"), "pub fn unused_bird() {}")?;
    let engine = CodeIntelEngine::with_options(
        fixture.path().join("cache"),
        vec![root.clone()],
        EngineOptions {
            call_graph_enabled: true,
            ..Default::default()
        },
    )
    .await?;
    engine.complete_initialization().await?;
    #[cfg(unix)]
    let alias = {
        let alias = fixture.path().join("alias");
        std::os::unix::fs::symlink(&root, &alias)?;
        alias
    };
    #[cfg(not(unix))]
    let alias = root;
    let path = alias.to_str().unwrap();
    assert_eq!(
        engine.get_symbol_definition("project", "magpie", 0).await?,
        engine.get_symbol_definition(path, "magpie", 0).await?
    );
    assert_eq!(
        engine
            .get_callers("project", "bluejay", false, 1, None)
            .await?,
        engine.get_callers(path, "bluejay", false, 1, None).await?
    );
    assert_eq!(
        engine
            .get_control_flow("project", "birds.py", "magpie")
            .await?,
        engine.get_control_flow(path, "birds.py", "magpie").await?
    );
    assert_eq!(
        engine.get_export_map("project", "unused.rs").await?,
        engine.get_export_map(path, "unused.rs").await?
    );
    let unused = engine.find_unused_exports(path, false, vec![]).await?;
    assert!(unused.contains("unused_bird"), "{unused}");
    Ok(())
}

#[tokio::test]
async fn a_single_similar_symbol_is_reported_as_a_match() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("project");
    fs::create_dir(&root)?;
    fs::write(root.join("birds.py"), "def bluejay(wing, feathers):\n    return feathers\n\ndef magpie(wing, feathers):\n    return wing\n")?;
    let engine = CodeIntelEngine::new(fixture.path().join("cache"), vec![root]).await?;
    engine.complete_initialization().await?;
    let report = engine
        .find_similar_to_symbol("project", "bluejay", 1)
        .await?;
    assert!(report.contains("Found 1 similar snippets"), "{report}");
    assert!(!report.contains("No similar code found"), "{report}");
    Ok(())
}
