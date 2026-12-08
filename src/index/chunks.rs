//! AST chunks and their search postings, built on demand from one project's published files.
use super::CodeIntelEngine;
use crate::chunking::{AstChunker, ChunkType, ChunkingStats, CodeChunk};
use crate::embeddings::EmbeddingEngine;
use crate::hybrid_search::{HybridResult, HybridSearchEngine};
use crate::search::{ConcurrentSearchIndex, SearchIndex};
use crate::security_rules::is_test_file;
use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

pub(super) struct ProjectChunks {
    pending: HashSet<String>,
    files: HashMap<String, Vec<String>>,
    chunks: HashMap<String, CodeChunk>,
    keywords: Arc<ConcurrentSearchIndex>,
    hybrid: HybridSearchEngine,
    #[cfg(test)]
    pub(super) files_chunked: usize,
}

impl ProjectChunks {
    fn new(source: &SearchIndex) -> Self {
        let keywords = Arc::new(ConcurrentSearchIndex::new());
        Self {
            pending: source
                .file_contents()
                .map(|(path, _)| path.to_owned())
                .collect(),
            files: HashMap::new(),
            chunks: HashMap::new(),
            hybrid: HybridSearchEngine::new(keywords.clone(), Arc::new(EmbeddingEngine::new(1000))),
            keywords,
            #[cfg(test)]
            files_chunked: 0,
        }
    }

    pub(super) fn invalidate(&mut self, path: &str) {
        self.pending.insert(path.to_owned());
    }

    fn refresh(&mut self, source: &SearchIndex, chunker: &AstChunker) {
        for path in self.pending.drain() {
            if let Some(ids) = self.files.remove(&path) {
                for id in ids {
                    self.hybrid.remove_chunk(&id);
                    self.chunks.remove(&id);
                }
            }
            let Some(content) = source.file_content(&path) else {
                continue;
            };
            let chunks = chunker.chunk_file(content, &path);
            let mut ids = Vec::with_capacity(chunks.len());
            for chunk in chunks {
                self.hybrid.index_chunk(&chunk);
                ids.push(chunk.id.clone());
                self.chunks.insert(chunk.id.clone(), chunk);
            }
            self.files.insert(path, ids);
            #[cfg(test)]
            {
                self.files_chunked += 1;
            }
        }
    }

    pub(super) fn hybrid_search(
        &self,
        query: &str,
        limit: usize,
        mode: &str,
        exclude_tests: bool,
    ) -> Vec<HybridResult> {
        self.hybrid.search_matching(query, limit, mode, |path| {
            !exclude_tests || !is_test_file(path)
        })
    }

    pub(super) fn search(
        &self,
        terms: &HashSet<String>,
        kind: Option<ChunkType>,
        exclude_tests: bool,
        limit: usize,
    ) -> Vec<(CodeChunk, f64)> {
        let index = self.keywords.inner.read();
        let mut hits: Vec<_> = index
            .matching_terms(terms)
            .into_iter()
            .filter_map(|(id, count)| self.chunks.get(id).map(|chunk| (chunk, count)))
            .filter(|(chunk, _)| {
                kind.is_none_or(|k| k == chunk.chunk_type)
                    && (!exclude_tests || !is_test_file(&chunk.file_path))
            })
            .collect();
        hits.sort_unstable_by(|(a, n), (b, m)| m.cmp(n).then_with(|| a.id.cmp(&b.id)));
        hits.into_iter()
            .take(limit)
            .map(|(chunk, count)| (chunk.clone(), count as f64 / terms.len() as f64))
            .collect()
    }

    pub(super) fn stats(&self) -> (usize, ChunkingStats) {
        (
            self.files.len(),
            ChunkingStats::from_chunks_iter(self.chunks.values()),
        )
    }
}

impl CodeIntelEngine {
    pub(super) fn with_project_chunks<T>(
        &self,
        root: &Path,
        read: impl FnOnce(&ProjectChunks) -> T,
    ) -> Result<T> {
        let slot = &self.projects[root].chunks;
        let current = slot.read();
        if let Some(cache) = current.as_ref().filter(|cache| cache.pending.is_empty()) {
            return Ok(read(cache));
        }
        drop(current);
        let mut current = slot.write();
        let source = self
            .search_indexes
            .get(&self.repo_key(root))
            .context("Project source index is unavailable")?
            .clone();
        let source = source.inner.read();
        let cache = current.get_or_insert_with(|| ProjectChunks::new(&source));
        if !cache.pending.is_empty() {
            cache.refresh(&source, &AstChunker::with_parser(self.parser.clone()));
        }
        drop(source);
        let current = parking_lot::RwLockWriteGuard::downgrade(current);
        Ok(read(
            current
                .as_ref()
                .context("Project chunk index is unavailable")?,
        ))
    }
}
