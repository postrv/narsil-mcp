//! A scope selects a repository before ranking or caching search results.

use anyhow::Result;
use narsil_mcp::index::CodeIntelEngine;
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
