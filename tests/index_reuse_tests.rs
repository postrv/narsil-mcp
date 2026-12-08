//! Persisted and refreshed indexes must agree with the current repository bytes.

use anyhow::Result;
use narsil_mcp::index::{CodeIntelEngine, EngineOptions};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

async fn engine(repo: &Path, cache: &Path) -> Result<CodeIntelEngine> {
    let engine = CodeIntelEngine::with_options(
        cache.to_path_buf(),
        vec![repo.to_path_buf()],
        EngineOptions {
            persist_enabled: true,
            call_graph_enabled: true,
            ..Default::default()
        },
    )
    .await?;
    engine.complete_initialization().await?;
    Ok(engine)
}

fn repo_name(repo: &TempDir) -> &str {
    repo.path().file_name().unwrap().to_str().unwrap()
}

#[tokio::test]
async fn persisted_restart_restores_search_and_callers() -> Result<()> {
    let repo = TempDir::new()?;
    let cache = TempDir::new()?;
    fs::write(
        repo.path().join("lib.rs"),
        "pub fn index_marker() {}\npub fn caller() { index_marker(); }\n",
    )?;
    drop(engine(repo.path(), cache.path()).await?);
    assert!(fs::read_dir(cache.path())?.any(|entry| {
        entry
            .unwrap()
            .path()
            .extension()
            .is_some_and(|ext| ext == "idx")
    }));

    let restarted = engine(repo.path(), cache.path()).await?;
    let search = restarted
        .search_code(Some(repo_name(&repo)), "index_marker", None, 10, None)
        .await?;
    assert!(search.contains("pub fn index_marker"), "{search}");
    let callers = restarted
        .get_callers(repo_name(&repo), "index_marker", false, 2, None)
        .await?;
    assert!(callers.contains("caller"), "{callers}");
    let status = restarted.get_index_status(None).await?;
    assert!(status.contains("**Total Documents**: 1\n"), "{status}");
    Ok(())
}

#[tokio::test]
async fn reindex_replaces_documents_and_removes_deleted_file_context() -> Result<()> {
    let repo = TempDir::new()?;
    let cache = TempDir::new()?;
    fs::write(repo.path().join("keep.rs"), "pub fn retained_marker() {}\n")?;
    fs::write(
        repo.path().join("remove.rs"),
        "pub fn removed_marker() {}\n",
    )?;
    let indexed = engine(repo.path(), cache.path()).await?;
    indexed.reindex(Some(repo_name(&repo))).await?;
    let status = indexed.get_index_status(None).await?;
    assert!(status.contains("**Total Documents**: 2\n"), "{status}");

    fs::remove_file(repo.path().join("remove.rs"))?;
    indexed.reindex(Some(repo_name(&repo))).await?;
    let search = indexed
        .search_code(Some(repo_name(&repo)), "removed_marker", None, 10, None)
        .await?;
    assert!(!search.contains("pub fn removed_marker"), "{search}");
    let status = indexed.get_index_status(None).await?;
    assert!(status.contains("**Total Documents**: 1\n"), "{status}");
    Ok(())
}

#[tokio::test]
async fn persisted_restart_removes_deleted_symbols() -> Result<()> {
    let repo = TempDir::new()?;
    let cache = TempDir::new()?;
    fs::write(repo.path().join("keep.rs"), "pub fn retained_marker() {}\n")?;
    fs::write(
        repo.path().join("remove.rs"),
        "pub fn removed_marker() {}\n",
    )?;
    drop(engine(repo.path(), cache.path()).await?);
    fs::remove_file(repo.path().join("remove.rs"))?;
    let restarted = engine(repo.path(), cache.path()).await?;
    let symbols = restarted
        .find_symbols(repo_name(&repo), None, None, None, None)
        .await?;
    assert!(symbols.contains("retained_marker"), "{symbols}");
    assert!(!symbols.contains("removed_marker"), "{symbols}");
    Ok(())
}

#[tokio::test]
async fn persisted_restart_checks_same_size_and_mtime_content() -> Result<()> {
    let repo = TempDir::new()?;
    let cache = TempDir::new()?;
    let source = repo.path().join("lib.rs");
    fs::write(&source, "pub fn old_name() {}\n")?;
    let original_modified = fs::metadata(&source)?.modified()?;
    drop(engine(repo.path(), cache.path()).await?);
    fs::write(&source, "pub fn new_name() {}\n")?;
    fs::File::options()
        .write(true)
        .open(&source)?
        .set_times(fs::FileTimes::new().set_modified(original_modified))?;
    let restarted = engine(repo.path(), cache.path()).await?;
    let symbols = restarted
        .find_symbols(repo_name(&repo), None, None, None, None)
        .await?;
    assert!(symbols.contains("new_name"), "{symbols}");
    assert!(!symbols.contains("old_name"), "{symbols}");
    Ok(())
}

#[tokio::test]
async fn refreshing_one_repository_preserves_other_repository_results() -> Result<()> {
    let first = TempDir::new()?;
    let second = TempDir::new()?;
    let cache = TempDir::new()?;
    fs::write(first.path().join("first.rs"), "pub fn first_marker() {}\n")?;
    fs::write(second.path().join("second.rs"), "pub fn old_marker() {}\n")?;
    let paths = vec![first.path().to_path_buf(), second.path().to_path_buf()];
    let options = EngineOptions {
        persist_enabled: true,
        ..Default::default()
    };
    let initial =
        CodeIntelEngine::with_options(cache.path().to_path_buf(), paths.clone(), options.clone())
            .await?;
    initial.complete_initialization().await?;
    drop(initial);
    fs::write(second.path().join("second.rs"), "pub fn new_marker() {}\n")?;
    let restarted =
        CodeIntelEngine::with_options(cache.path().to_path_buf(), paths, options).await?;
    restarted.complete_initialization().await?;
    restarted.reindex(Some(repo_name(&first))).await?;
    let first_symbols = restarted
        .find_symbols(repo_name(&first), None, None, None, None)
        .await?;
    let second_symbols = restarted
        .find_symbols(repo_name(&second), None, None, None, None)
        .await?;
    assert!(first_symbols.contains("first_marker"), "{first_symbols}");
    assert!(second_symbols.contains("new_marker"), "{second_symbols}");
    assert!(!second_symbols.contains("old_marker"), "{second_symbols}");
    let status = restarted.get_index_status(None).await?;
    assert!(status.contains("**Total Documents**: 2\n"), "{status}");
    Ok(())
}

#[tokio::test]
async fn unchanged_refresh_keeps_the_published_snapshot() -> Result<()> {
    let repo = TempDir::new()?;
    let cache = TempDir::new()?;
    fs::write(repo.path().join("lib.rs"), "pub fn same() {}\n")?;
    let indexed = engine(repo.path(), cache.path()).await?;
    let store = narsil_mcp::persist::IndexStore::new(cache.path().to_path_buf())?;
    let snapshot = store.index_path(&repo.path().canonicalize()?);
    let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1);
    fs::File::options()
        .write(true)
        .open(&snapshot)?
        .set_times(fs::FileTimes::new().set_modified(old))?;
    indexed.reindex(Some(repo_name(&repo))).await?;
    assert_eq!(fs::metadata(&snapshot)?.modified()?, old);
    drop(indexed);
    drop(engine(repo.path(), cache.path()).await?);
    assert_eq!(fs::metadata(snapshot)?.modified()?, old);
    Ok(())
}

#[tokio::test]
async fn scoped_refresh_leaves_other_project_generations_alone() -> Result<()> {
    let first = TempDir::new()?;
    let second = TempDir::new()?;
    let cache = TempDir::new()?;
    fs::write(first.path().join("lib.rs"), "pub fn first() {}\n")?;
    fs::write(second.path().join("lib.rs"), "pub fn old_second() {}\n")?;
    let indexed = CodeIntelEngine::new(
        cache.path().into(),
        vec![first.path().into(), second.path().into()],
    )
    .await?;
    indexed.complete_initialization().await?;
    fs::write(second.path().join("lib.rs"), "pub fn new_second() {}\n")?;
    indexed.reindex(Some(repo_name(&first))).await?;
    let symbols = indexed
        .find_symbols(repo_name(&second), None, None, None, None)
        .await?;
    assert!(symbols.contains("old_second"), "{symbols}");
    assert!(!symbols.contains("new_second"), "{symbols}");
    Ok(())
}

#[tokio::test]
async fn identical_basenames_keep_separate_symbols_and_snapshots() -> Result<()> {
    let checkout = TempDir::new()?;
    let cache = TempDir::new()?;
    let first = checkout.path().join("team_a/api");
    let second = checkout.path().join("team_b/api");
    fs::create_dir_all(&first)?;
    fs::create_dir_all(&second)?;
    fs::write(first.join("lib.rs"), "pub fn team_a_api() {}\n")?;
    fs::write(second.join("lib.rs"), "pub fn team_b_api() {}\n")?;
    let paths = vec![
        narsil_mcp::persist::canonicalize_repository(&first)?,
        narsil_mcp::persist::canonicalize_repository(&second)?,
    ];
    for _ in 0..2 {
        let indexed = CodeIntelEngine::with_options(
            cache.path().into(),
            paths.clone(),
            EngineOptions {
                persist_enabled: true,
                ..Default::default()
            },
        )
        .await?;
        indexed.complete_initialization().await?;
        for (path, own, other) in [
            (&paths[0], "team_a_api", "team_b_api"),
            (&paths[1], "team_b_api", "team_a_api"),
        ] {
            let symbols = indexed
                .find_symbols(path.to_str().unwrap(), None, None, None, None)
                .await?;
            assert!(symbols.contains(own), "{symbols}");
            assert!(!symbols.contains(other), "{symbols}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn warm_checkout_relinks_cross_file_calls_without_reparsing() -> Result<()> {
    let repo = TempDir::new()?;
    let cache = TempDir::new()?;
    fs::write(
        repo.path().join("caller.rs"),
        "pub fn call_it() { target(); }\n",
    )?;
    fs::write(repo.path().join("target.rs"), "pub fn target() {}\n")?;
    fs::write(
        repo.path().join("empty.rs"),
        "// module with no declarations\n",
    )?;
    drop(engine(repo.path(), cache.path()).await?);
    let indexed = engine(repo.path(), cache.path()).await?;
    assert_eq!(indexed.metrics.get_file_parse_stats().count, 0);
    let callers = indexed
        .get_callers(repo_name(&repo), "target", false, 2, None)
        .await?;
    assert!(callers.contains("call_it"), "{callers}");
    let store = narsil_mcp::persist::IndexStore::new(cache.path().into())?;
    let saved = store.load(&repo.path().canonicalize()?).unwrap();
    assert_eq!(saved.files.len(), 3);
    fs::write(repo.path().join("target.rs"), "pub fn replacement() {}\n")?;
    indexed.reindex(Some(repo_name(&repo))).await?;
    assert_eq!(indexed.metrics.get_file_parse_stats().count, 1);
    let callees = indexed
        .get_callees(repo_name(&repo), "call_it", false, 1, None)
        .await?;
    assert!(!callees.contains("target.rs::target"), "{callees}");
    Ok(())
}

#[tokio::test]
async fn rebuilds_a_snapshot_with_damaged_symbol_data() -> Result<()> {
    let repo = TempDir::new()?;
    let cache = TempDir::new()?;
    fs::write(
        repo.path().join("lib.rs"),
        "pub fn unique_snapshot_name() {}\n",
    )?;
    drop(engine(repo.path(), cache.path()).await?);
    let store = narsil_mcp::persist::IndexStore::new(cache.path().into())?;
    let path = store.index_path(repo.path());
    let mut bytes = fs::read(&path)?;
    let pattern = b"unique_snapshot_name";
    let offset = bytes
        .windows(pattern.len())
        .position(|w| w == pattern)
        .unwrap();
    bytes[offset] = b'x';
    fs::write(&path, bytes)?;
    let recovered = engine(repo.path(), cache.path()).await?;
    assert_eq!(recovered.metrics.get_file_parse_stats().count, 1);
    let symbols = recovered
        .find_symbols(repo_name(&repo), None, None, None, None)
        .await?;
    assert!(symbols.contains("unique_snapshot_name"), "{symbols}");
    Ok(())
}

#[cfg(feature = "graph")]
#[tokio::test]
async fn independent_graph_owners_can_use_the_same_cache_directory() -> Result<()> {
    let first = TempDir::new()?;
    let second = TempDir::new()?;
    let cache = TempDir::new()?;
    let options = EngineOptions {
        graph_enabled: true,
        ..Default::default()
    };
    let a = CodeIntelEngine::with_options(
        cache.path().into(),
        vec![first.path().into()],
        options.clone(),
    )
    .await?;
    let b = CodeIntelEngine::with_options(cache.path().into(), vec![second.path().into()], options)
        .await?;
    assert!(a.knowledge_graph().is_some());
    assert!(b.knowledge_graph().is_some());
    Ok(())
}

#[cfg(feature = "graph")]
#[tokio::test]
async fn graph_storage_survives_project_regrouping() -> Result<()> {
    let fixture = TempDir::new()?;
    let cache = fixture.path().join("cache");
    let a = fixture.path().join("a");
    let b = fixture.path().join("b");
    fs::create_dir_all(&a)?;
    fs::create_dir_all(&b)?;
    fs::write(a.join("a.rs"), "pub fn amber() {}")?;
    fs::write(b.join("b.rs"), "pub fn violet() {}")?;
    let options = EngineOptions {
        graph_enabled: true,
        ..Default::default()
    };
    {
        let single =
            CodeIntelEngine::with_options(cache.clone(), vec![a.clone()], options.clone()).await?;
        single.complete_initialization().await?;
        single
            .knowledge_graph()
            .unwrap()
            .import_turtle("<urn:custom> <urn:note> \"remember me\" .")?;
    }
    let second_cache = fixture.path().join("other-cache");
    let group = CodeIntelEngine::with_options_and_directories(
        cache.clone(),
        vec![a.clone(), b.clone()],
        options.clone(),
        std::collections::HashMap::from([(b.clone(), second_cache.clone())]),
    )
    .await?;
    group.complete_initialization().await?;
    let graph = group.knowledge_graph().unwrap();
    assert!(graph.ask("ASK { <urn:custom> <urn:note> \"remember me\" }")?);
    assert!(graph.ask("PREFIX n: <https://narsilmcp.com/ontology/v1#> ASK { ?s n:name 'amber' . ?t n:name 'violet' }")?);
    drop(graph);
    drop(group);
    drop(CodeIntelEngine::with_options(second_cache.clone(), vec![b], options).await?);
    for routed in [cache, second_cache] {
        assert_eq!(fs::read_dir(routed.join("graphs"))?.count(), 1);
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn migrated_snapshot_uses_the_same_slot_as_ordinary_windows_paths() -> Result<()> {
    use narsil_mcp::persist::{IndexStore, PersistedIndex};
    use sha2::{Digest, Sha256};
    let fixture = TempDir::new()?;
    let root = fixture.path().join("project");
    fs::create_dir_all(&root)?;
    let cache = fixture.path().join("cache");
    let store = IndexStore::new(cache.clone())?;
    let verbatim = root.canonicalize()?;
    let hash = format!(
        "{:x}",
        Sha256::digest(verbatim.as_os_str().as_encoded_bytes())
    );
    let old = cache.join(format!("{}.idx", &hash[..16]));
    PersistedIndex::new(verbatim.clone()).save(&old)?;
    let migrated = store
        .load(&root)
        .expect("preview snapshot should be migrated");
    assert!(!migrated.repo_root.to_string_lossy().starts_with(r"\\?\"));
    assert_eq!(store.index_path(&root), store.index_path(&verbatim));
    assert!(store.index_path(&root).exists());
    assert!(!old.exists());
    // Simulate interruption after publishing the new slot and before retiring the old.
    PersistedIndex::new(verbatim).save(&old)?;
    assert!(store.load(&root).is_some());
    assert!(!old.exists());
    Ok(())
}

#[cfg(feature = "graph")]
#[tokio::test]
async fn migrates_legacy_annotations_without_restoring_removed_code() -> Result<()> {
    use narsil_mcp::persistence::KnowledgeGraph;
    let fixture = TempDir::new()?;
    let cache = fixture.path().join("cache");
    let root = fixture.path().join("project");
    fs::create_dir_all(cache.join("graph"))?;
    fs::create_dir_all(&root)?;
    fs::write(root.join("new.rs"), "pub fn violet() {}")?;
    {
        let legacy = KnowledgeGraph::open(&cache.join("graph"))?;
        legacy.replace_project_index("project", "old", &[], std::iter::once("missing.rs"))?;
        legacy.import_turtle("<urn:my-project> <urn:my-note> 'reviewed' .")?;
    }
    let engine = CodeIntelEngine::with_options(
        cache.clone(),
        vec![root],
        EngineOptions {
            graph_enabled: true,
            ..Default::default()
        },
    )
    .await?;
    engine.complete_initialization().await?;
    let active = engine.knowledge_graph().unwrap();
    assert!(active.ask("ASK { <urn:my-project> <urn:my-note> 'reviewed' }")?);
    let obsolete =
        "PREFIX n: <https://narsilmcp.com/ontology/v1#> ASK { ?f n:filePath 'missing.rs' }";
    assert!(!active.ask(obsolete)?);
    assert!(KnowledgeGraph::open(&cache.join("graph"))?.ask(obsolete)?);
    Ok(())
}

#[cfg(feature = "graph")]
#[tokio::test]
async fn explicit_graph_keeps_independent_projects_with_the_same_basename() -> Result<()> {
    let fixture = TempDir::new()?;
    let cache = fixture.path().join("cache");
    let options = EngineOptions {
        graph_enabled: true,
        graph_path: Some(fixture.path().join("shared")),
        ..Default::default()
    };
    for (team, name) in [("one", "amber"), ("two", "violet"), ("one", "revised")] {
        let root = fixture.path().join(team).join("api");
        fs::create_dir_all(&root)?;
        fs::write(root.join("lib.rs"), format!("pub fn {name}() {{}}"))?;
        let engine =
            CodeIntelEngine::with_options(cache.clone(), vec![root], options.clone()).await?;
        engine.complete_initialization().await?;
        if name == "revised" {
            let graph = engine.knowledge_graph().unwrap();
            assert!(graph.ask("PREFIX n: <https://narsilmcp.com/ontology/v1#> ASK { ?a n:name 'violet' . ?b n:name 'revised' }")?);
            assert!(!graph
                .ask("PREFIX n: <https://narsilmcp.com/ontology/v1#> ASK { ?a n:name 'amber' }")?);
        }
    }
    Ok(())
}

#[cfg(feature = "graph")]
#[tokio::test]
async fn federation_and_migration_keep_blank_nodes_local_to_each_source() -> Result<()> {
    use narsil_mcp::persistence::KnowledgeGraph;
    use oxigraph::model::{BlankNode, GraphName, Literal, NamedNode};

    fn record(graph: &KnowledgeGraph, source: &str) -> Result<()> {
        // Recreate previously persisted imports. Blank node labels are scoped to the dataset.
        let person = BlankNode::new("person")?;
        graph.add_quad(
            person.clone(),
            NamedNode::new("urn:tag")?,
            Literal::new_simple_literal(source),
            GraphName::DefaultGraph,
        )?;
        graph.add_quad(
            NamedNode::new(format!("urn:doc:{source}"))?,
            NamedNode::new("urn:person")?,
            person,
            GraphName::BlankNode(BlankNode::new("source")?),
        )?;
        Ok(())
    }

    let fixture = TempDir::new()?;
    let cache = fixture.path().join("cache");
    let a = fixture.path().join("a");
    let b = fixture.path().join("b");
    let options = EngineOptions {
        graph_enabled: true,
        ..Default::default()
    };
    for (path, source) in [(&a, "a"), (&b, "b")] {
        fs::create_dir_all(path)?;
        let single =
            CodeIntelEngine::with_options(cache.clone(), vec![path.clone()], options.clone())
                .await?;
        record(&single.knowledge_graph().unwrap(), source)?;
    }
    fs::create_dir_all(cache.join("graph"))?;
    record(&KnowledgeGraph::open(&cache.join("graph"))?, "legacy")?;
    let group = CodeIntelEngine::with_options(cache, vec![a, b], options).await?;
    let graph = group.knowledge_graph().unwrap();
    assert_eq!(
        graph
            .query("SELECT DISTINCT ?s WHERE { ?s <urn:tag> ?tag }")?
            .len(),
        3
    );
    assert_eq!(
        graph
            .query("SELECT DISTINCT ?g WHERE { GRAPH ?g { ?d <urn:person> ?p } }")?
            .len(),
        3
    );
    for source in ["a", "b", "legacy"] {
        assert!(graph.ask(&format!(
            "ASK {{ GRAPH ?g {{ <urn:doc:{source}> <urn:person> ?p }} ?p <urn:tag> '{source}' }}"
        ))?);
    }
    Ok(())
}
