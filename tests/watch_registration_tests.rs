//! A shared owner may advertise watch mode only after subscribing to every root.
use anyhow::Result;
use narsil_mcp::index::{CodeIntelEngine, EngineOptions};
use std::sync::Arc;

#[tokio::test]
async fn partial_watcher_registration_fails() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let first = fixture.path().join("first");
    let second = fixture.path().join("second");
    std::fs::create_dir(&first)?;
    std::fs::create_dir(&second)?;
    let engine = Arc::new(
        CodeIntelEngine::with_options(
            fixture.path().join("cache"),
            vec![first, second.clone()],
            EngineOptions {
                watch_enabled: true,
                ..Default::default()
            },
        )
        .await?,
    );
    std::fs::remove_dir(&second)?;
    assert!(
        engine.create_async_file_watcher().is_none(),
        "partial registration reported success"
    );
    let error = narsil_mcp::persist::try_spawn_watch_mode(Arc::clone(&engine))
        .expect_err("partial registration must return a diagnostic");
    assert!(error.to_string().contains("second"), "{error:#}");
    std::fs::create_dir(&second)?;
    let _live = narsil_mcp::persist::try_spawn_watch_mode(engine)?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn replaced_root_symlink_is_rejected_until_a_directory_returns() -> Result<()> {
    use std::fs;
    use std::os::unix::fs::symlink;

    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("project");
    let alias = fixture.path().join("alias");
    let outside = fixture.path().join("outside");
    fs::create_dir(&root)?;
    fs::create_dir(&outside)?;
    fs::write(root.join("lib.rs"), "pub fn original() {}")?;
    fs::write(outside.join("lib.rs"), "pub fn outside_only() {}")?;
    symlink(&root, &alias)?;
    let engine = CodeIntelEngine::new(fixture.path().join("cache"), vec![alias]).await?;
    engine.complete_initialization().await?;

    let saved = fixture.path().join("saved");
    fs::rename(&root, &saved)?;
    symlink(&outside, &root)?;
    assert!(engine.reindex(Some("project")).await.is_err());
    let symbols = engine
        .find_symbols("project", None, None, None, None)
        .await?;
    assert!(
        symbols.contains("original") && !symbols.contains("outside_only"),
        "{symbols}"
    );

    fs::remove_file(&root)?;
    fs::rename(saved, &root)?;
    fs::write(root.join("lib.rs"), "pub fn restored() {}")?;
    engine.reindex(Some("project")).await?;
    let symbols = engine
        .find_symbols("project", None, None, None, None)
        .await?;
    assert!(
        symbols.contains("restored") && !symbols.contains("original"),
        "{symbols}"
    );
    Ok(())
}
