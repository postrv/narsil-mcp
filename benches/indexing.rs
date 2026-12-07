//! Benchmark the same indexing and refresh paths used by the native server.

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use narsil_mcp::index::{CodeIntelEngine, EngineOptions};
use narsil_mcp::persist::{ChangeType, FileChange};
use std::{fs, path::Path};
use tempfile::tempdir;
use tokio::runtime::Runtime;

async fn open(repo: &Path, cache: &Path, persist: bool) -> CodeIntelEngine {
    let engine = CodeIntelEngine::with_options(
        cache.to_owned(),
        vec![repo.to_owned()],
        EngineOptions {
            persist_enabled: persist,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    engine.complete_initialization().await.unwrap();
    engine
}

fn indexing(c: &mut Criterion) {
    let runtime = Runtime::new().unwrap();
    let mut group = c.benchmark_group("indexing");
    for count in [10, 100, 500] {
        let workspace = tempdir().unwrap();
        let repo = workspace.path().join("project");
        fs::create_dir(&repo).unwrap();
        for number in 0..count {
            fs::write(
                repo.join(format!("module_{number}.rs")),
                format!("pub fn marker_{number}() -> usize {{ {number} }}"),
            )
            .unwrap();
        }
        let cache = workspace.path().join("cache");
        group.throughput(Throughput::Elements(count));
        group.bench_function(BenchmarkId::new("cold", count), |b| {
            b.iter(|| runtime.block_on(open(&repo, &cache, false)));
        });
        let engine = runtime.block_on(open(&repo, &cache, true));
        group.bench_function(BenchmarkId::new("persisted_restart", count), |b| {
            b.iter(|| runtime.block_on(open(&repo, &cache, true)));
        });
        group.bench_function(BenchmarkId::new("unchanged_refresh", count), |b| {
            b.iter(|| runtime.block_on(engine.reindex(Some("project"))).unwrap());
        });
        let edit = FileChange {
            path: repo.join("module_0.rs"),
            change_type: ChangeType::Modified,
        };
        let mut revision = 0;
        group.throughput(Throughput::Elements(1));
        group.bench_function(BenchmarkId::new("single_file_edit", count), |b| {
            b.iter(|| {
                revision += 1;
                fs::write(
                    &edit.path,
                    format!("pub fn marker_0() -> usize {{ {revision} }}"),
                )
                .unwrap();
                runtime
                    .block_on(engine.process_file_changes(std::slice::from_ref(&edit)))
                    .unwrap()
            });
        });
    }
    group.finish();
}

criterion_group!(benches, indexing);
criterion_main!(benches);
