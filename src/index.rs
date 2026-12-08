//! Code Intelligence Engine - main indexing and query implementation
//!
//! This is the core engine that powers all MCP tool operations.

use anyhow::{anyhow, Context, Result};
use dashmap::DashMap;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::SystemTime;
use tracing::{info, warn};

use crate::cache::query_cache::{QueryCache, QueryCacheKey, QueryCacheStats, SearchOptions};
use crate::cache::{AnalysisCache, AnalysisCacheKey, CacheStats};
use crate::callgraph::CallGraph;
use crate::cfg;
use crate::compile_commands::CompileCommandsScope;
use crate::dfg;
use crate::embeddings::EmbeddingEngine;
use crate::git::GitRepo;
use crate::ignore::{IgnoreService, IndexLimits};
use crate::lsp::{LspConfig, LspManager};
use crate::metrics::Metrics;
use crate::neural::{NeuralConfig, NeuralEngine};
use crate::parser::LanguageParser;
use crate::persist::{FileMetadata, IndexStore, PersistedIndex};
use crate::remote::RemoteRepoManager;
use crate::search::{ConcurrentSearchIndex, SearchDocument};
use crate::streaming::StreamingConfig;
use crate::symbols::{Symbol, SymbolKind};
use crate::type_inference::{TypeError, TypeInferencer};

mod chunks;

/// Metadata about an indexed repository
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoMetadata {
    pub name: String,
    pub path: PathBuf,
    pub file_count: usize,
    pub total_lines: usize,
    pub languages: HashMap<String, LanguageStats>,
    pub last_indexed: SystemTime,
    /// True when the file cap truncated the walk (issue #27).
    #[serde(default)]
    pub truncated: bool,
    /// Files that passed ignore before the cap.
    #[serde(default)]
    pub walked_files: usize,
    /// True when a compile_commands.json allowlist scoped C/C++.
    #[serde(default)]
    pub compile_commands_scoped: bool,
    /// Eligible source paths omitted because their bytes could not be decoded as text.
    #[serde(default)]
    pub skipped_files: Vec<PathBuf>,
    /// Diagnostic from the most recent unsuccessful refresh of this project.
    #[serde(default)]
    pub last_refresh_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LanguageStats {
    pub file_count: usize,
    pub line_count: usize,
    pub byte_count: usize,
}

/// A code excerpt with context
#[derive(Debug, Clone, Serialize)]
pub struct CodeExcerpt {
    pub file_path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub content: String,
    pub language: String,
    pub relevance_score: f32,
}

/// Options for security scanning operations
///
/// Consolidates parameters for `scan_security` to avoid too-many-arguments.
#[derive(Debug, Clone, Default)]
pub struct SecurityScanOptions<'a> {
    /// Optional path filter to scan only matching files
    pub path: Option<&'a str>,
    /// Minimum severity threshold (critical, high, medium, low, info)
    pub severity_threshold: Option<&'a str>,
    /// Comma-separated ruleset tags to filter by
    pub ruleset: Option<&'a str>,
    /// Whether to exclude test files from scanning
    pub exclude_tests: Option<bool>,
    /// Maximum number of findings to return (for pagination)
    pub max_findings: Option<usize>,
    /// Number of findings to skip (for pagination)
    pub offset: Option<usize>,
}

/// Findings and coverage from one pass over the published project.
struct ScanReport {
    output: String,
    highest: Option<crate::taint::Severity>,
    complete: bool,
}

/// Options for configuring the CodeIntelEngine
#[derive(Debug, Clone)]
pub struct EngineOptions {
    /// Enable git integration (blame, history, etc.)
    pub git_enabled: bool,
    /// Enable call graph analysis
    pub call_graph_enabled: bool,
    /// Enable index persistence to disk
    pub persist_enabled: bool,
    /// Enable file watching for incremental updates
    pub watch_enabled: bool,
    /// Enable remote GitHub repository support (gates Remote-category tools).
    /// Mirrors `--remote` so `ToolFilter::convert_engine_options` can surface
    /// `FeatureFlag::Remote` and the Remote tools become visible in
    /// `tools/list`.
    pub remote_enabled: bool,
    /// Streaming configuration
    pub streaming_config: StreamingConfig,
    /// LSP configuration
    pub lsp_config: LspConfig,
    /// Neural embedding configuration
    pub neural_config: NeuralConfig,
    /// Enable analysis caching for expensive operations
    pub cache_enabled: bool,
    /// Cache TTL in seconds (default: 1800 = 30 minutes)
    pub cache_ttl_seconds: u64,
    /// Enable RDF knowledge graph storage (requires graph feature)
    #[cfg(feature = "graph")]
    pub graph_enabled: bool,
    /// Explicit shared graph path. The default uses one database per canonical project.
    #[cfg(feature = "graph")]
    pub graph_path: Option<std::path::PathBuf>,
}

impl Default for EngineOptions {
    fn default() -> Self {
        Self {
            git_enabled: false,
            call_graph_enabled: false,
            persist_enabled: false,
            watch_enabled: false,
            remote_enabled: false,
            streaming_config: StreamingConfig::default(),
            lsp_config: LspConfig::default(),
            neural_config: NeuralConfig::default(),
            cache_enabled: true,
            cache_ttl_seconds: 1800,
            #[cfg(feature = "graph")]
            graph_enabled: false,
            #[cfg(feature = "graph")]
            graph_path: None,
        }
    }
}

#[derive(Default)]
struct ProjectIndex {
    published: tokio::sync::RwLock<()>,
    generation: AtomicU64,
    chunks: parking_lot::RwLock<Option<chunks::ProjectChunks>>,
    state: tokio::sync::Mutex<ProjectState>,
    /// Identifies the full scan in progress or the last one that started.
    started_scan: AtomicUsize,
    /// Last successfully published full scan. Watch batches never advance either ID.
    completed_scan: AtomicUsize,
}

#[derive(Default)]
struct ProjectState {
    manifest: Option<PersistedIndex>,
    dirty: bool,
    pending_neural: HashSet<PathBuf>,
}

struct IndexScope {
    files: Vec<PathBuf>,
    walked: usize,
    truncated: bool,
    compile_commands_scoped: bool,
}

enum FileUpdate {
    Unchanged,
    Skipped(PathBuf),
    Remove(PathBuf),
    Install {
        path: PathBuf,
        content: String,
        metadata: Box<FileMetadata>,
        changed: bool,
    },
}

/// The main code intelligence engine
pub struct CodeIntelEngine {
    /// Base path for index storage (stored for potential future use)
    _index_path: PathBuf,
    /// Registered repository paths
    repo_paths: Vec<PathBuf>,
    /// One serialization point for simultaneous watch and manual refreshes per root.
    projects: HashMap<PathBuf, ProjectIndex>,
    initialization_lock: tokio::sync::Mutex<()>,
    initialization_error: parking_lot::RwLock<Option<String>>,
    /// Cached repo metadata
    repos: DashMap<String, RepoMetadata>,
    /// Symbol index: repo -> symbols
    symbols: DashMap<String, Vec<Symbol>>,
    /// Language parser
    parser: Arc<LanguageParser>,
    /// Git repository handles (when git is enabled)
    git_repos: DashMap<String, GitRepo>,
    /// Call graphs per repository (when call_graph is enabled)
    call_graphs: DashMap<String, CallGraph>,
    /// Semantic search index
    search_indexes: DashMap<String, Arc<ConcurrentSearchIndex>>,
    /// Embedding engine for semantic similarity (TF-IDF)
    embedding_engines: DashMap<String, Arc<EmbeddingEngine>>,
    /// Neural embedding engine for semantic search (when neural is enabled)
    neural_engine: Option<Arc<NeuralEngine>>,
    /// Engine options (feature flags)
    options: EngineOptions,
    /// Index store for persistence (when persist is enabled)
    /// Performance metrics
    pub metrics: Arc<Metrics>,
    index_store: Option<IndexStore>,
    /// LSP manager for enhanced code analysis (when lsp is enabled)
    lsp_manager: Option<Arc<LspManager>>,
    /// Remote repository manager for GitHub integration
    remote_manager: Option<Arc<tokio::sync::Mutex<RemoteRepoManager>>>,
    /// Cached security rules engine (avoids reloading rules on each scan)
    security_engine: Arc<crate::security_rules::SecurityRulesEngine>,
    /// Analysis cache for expensive operations (security scans, call graphs, etc.)
    analysis_cache: Arc<AnalysisCache<AnalysisCacheKey, String>>,
    /// Query result cache for symbol lookups and search operations
    query_cache: Arc<QueryCache>,
    /// Tracks whether background initialization has completed
    initialization_complete: AtomicBool,
    watch_enabled: AtomicBool,
    /// Number of repositories that have been fully indexed
    indexed_repos_count: AtomicUsize,
    /// Total number of repositories to index
    total_repos_count: AtomicUsize,
    /// RDF knowledge graph for persistent code intelligence data (when graph is enabled)
    #[cfg(feature = "graph")]
    knowledge_graph: Option<Arc<crate::persistence::KnowledgeGraph>>,
    /// Index size and watch-burst caps
    limits: IndexLimits,
    /// Files finished in the current (or last) indexing pass
    indexing_files_done: AtomicUsize,
    /// Files queued in the current indexing pass
    indexing_files_total: AtomicUsize,
}

impl CodeIntelEngine {
    /// Create a new engine with default options (no git, no call graphs, no persistence)
    ///
    /// # Arguments
    /// * `index_path` - Directory path for storing index data
    /// * `repo_paths` - List of repository paths to index
    pub async fn new(index_path: PathBuf, repo_paths: Vec<PathBuf>) -> Result<Self> {
        Self::with_options(index_path, repo_paths, EngineOptions::default()).await
    }

    /// Create a new engine with the specified options
    pub async fn with_options(
        index_path: PathBuf,
        repo_paths: Vec<PathBuf>,
        options: EngineOptions,
    ) -> Result<Self> {
        Self::with_options_and_directories(index_path, repo_paths, options, HashMap::new()).await
    }

    /// Open project snapshots and graphs at their previously registered cache locations.
    ///
    /// # Errors
    /// Returns an error when a required project store or configured path cannot be opened.
    pub async fn with_options_and_directories(
        index_path: PathBuf,
        repo_paths: Vec<PathBuf>,
        options: EngineOptions,
        directories: HashMap<PathBuf, PathBuf>,
    ) -> Result<Self> {
        let directories = IndexStore::resolve_directories(directories)?;
        let expanded_index = expand_path(&index_path)?;
        std::fs::create_dir_all(&expanded_index)?;

        let mut expanded_repos = Vec::new();
        for root in repo_paths {
            let expanded = expand_path(&root)?;
            let resolved = crate::persist::canonicalize_repository(&expanded).unwrap_or(expanded);
            if !expanded_repos.contains(&resolved) {
                expanded_repos.push(resolved);
            }
        }

        // Initialize index store for persistence if enabled
        let index_store = if options.persist_enabled {
            Some(IndexStore::for_projects(
                expanded_index.clone(),
                directories.clone(),
            )?)
        } else {
            None
        };

        // Initialize LSP manager if enabled
        let lsp_manager = if options.lsp_config.enabled {
            info!("LSP integration enabled");
            Some(Arc::new(LspManager::new(
                options.lsp_config.clone(),
                expanded_repos.clone(),
            )))
        } else {
            None
        };
        // Initialize neural engine if enabled
        let neural_engine = if options.neural_config.enabled {
            match NeuralEngine::new(options.neural_config.clone()) {
                Ok(engine) => {
                    info!(
                        "Neural embedding engine initialized (backend={}, model={:?})",
                        options.neural_config.backend, options.neural_config.model_name
                    );
                    Some(Arc::new(engine))
                }
                Err(e) => {
                    warn!(
                        "Failed to initialize neural engine: {}. Run 'narsil-mcp config init --neural' to set up your API key.",
                        e
                    );
                    None
                }
            }
        } else {
            None
        };

        // Pre-initialize security rules engine (caches compiled patterns)
        let security_engine = Arc::new(crate::security_rules::SecurityRulesEngine::new());

        // Initialize analysis cache for expensive operations
        let analysis_cache = if options.cache_enabled {
            let ttl = std::time::Duration::from_secs(options.cache_ttl_seconds);
            info!(
                "Analysis cache enabled (TTL: {}s, capacity: 1000)",
                options.cache_ttl_seconds
            );
            Arc::new(AnalysisCache::new(1000, ttl))
        } else {
            // Create a minimal cache even when disabled (0 TTL means immediate expiry)
            Arc::new(AnalysisCache::new(1, std::time::Duration::from_secs(0)))
        };

        // Initialize query cache for symbol lookups and search operations
        let query_cache = if options.cache_enabled {
            let ttl = std::time::Duration::from_secs(options.cache_ttl_seconds);
            info!(
                "Query cache enabled (TTL: {}s, capacity: 2000)",
                options.cache_ttl_seconds
            );
            Arc::new(QueryCache::new(2000, ttl))
        } else {
            // Create a minimal cache even when disabled (0 TTL means immediate expiry)
            Arc::new(QueryCache::new(1, std::time::Duration::from_secs(0)))
        };

        // Initialize knowledge graph if graph feature is enabled
        #[cfg(feature = "graph")]
        let knowledge_graph = if options.graph_enabled {
            let graph = if let Some(path) = &options.graph_path {
                std::fs::create_dir_all(path)?;
                let graph = crate::persistence::KnowledgeGraph::open(path).with_context(|| {
                    format!("Cannot open project knowledge graph at {}", path.display())
                })?;
                if graph.is_empty() {
                    graph.load_ontology()?;
                }
                graph
            } else {
                crate::persistence::KnowledgeGraph::open_projects(
                    &expanded_index,
                    &expanded_repos,
                    &directories,
                )?
            };
            Some(Arc::new(graph))
        } else {
            None
        };

        let total_repos = expanded_repos.len();

        let engine = Self {
            _index_path: expanded_index,
            repo_paths: expanded_repos.clone(),
            projects: expanded_repos
                .iter()
                .map(|root| (root.clone(), ProjectIndex::default()))
                .collect(),
            initialization_lock: tokio::sync::Mutex::new(()),
            initialization_error: parking_lot::RwLock::new(None),
            repos: DashMap::new(),
            symbols: DashMap::new(),
            parser: Arc::new(LanguageParser::new()?),
            git_repos: DashMap::new(),
            call_graphs: DashMap::new(),
            search_indexes: DashMap::new(),
            embedding_engines: DashMap::new(),
            neural_engine,
            options: options.clone(),
            index_store,
            metrics: Arc::new(Metrics::new()),
            lsp_manager,
            remote_manager: None,
            security_engine,
            analysis_cache,
            query_cache,
            initialization_complete: AtomicBool::new(false),
            watch_enabled: AtomicBool::new(options.watch_enabled),
            indexed_repos_count: AtomicUsize::new(0),
            total_repos_count: AtomicUsize::new(total_repos),
            #[cfg(feature = "graph")]
            knowledge_graph,
            limits: IndexLimits::from_env(),
            indexing_files_done: AtomicUsize::new(0),
            indexing_files_total: AtomicUsize::new(0),
        };

        // Persistent symbols are loaded and validated inside index_repo during
        // deferred initialization, together with all transient query indexes.

        // Initialize watch mode if enabled
        if options.watch_enabled {
            info!("Watch mode enabled - monitoring for file changes");
            // Note: Watch mode runs asynchronously. Use process_watch_events() to handle changes.
        }

        // NOTE: We now return the engine IMMEDIATELY without blocking on indexing.
        // This allows the MCP server to respond to initialize requests quickly.
        // Call complete_initialization() to finish indexing in the background.
        info!(
            "Engine created (initialization deferred for {} repos)",
            total_repos
        );

        Ok(engine)
    }

    /// Complete the deferred initialization by indexing all repositories
    /// and initializing git. This should be called in the background after
    /// the engine is created to allow the MCP server to respond quickly.
    pub async fn complete_initialization(&self) -> Result<()> {
        let _init = self.initialization_lock.lock().await;
        if self.initialization_complete.load(Ordering::Acquire) {
            info!("Initialization already complete, skipping");
            return Ok(());
        }

        info!("Starting background initialization");

        self.indexed_repos_count.store(0, Ordering::Release);
        for repo_path in &self.repo_paths {
            if let Err(error) = self.refresh_project(repo_path, None).await {
                *self.initialization_error.write() =
                    Some(format!("{}: {error:#}", repo_path.display()));
                return Err(error);
            }
            self.indexed_repos_count.fetch_add(1, Ordering::Release);
        }

        // Initialize git repos if enabled
        if self.options.git_enabled {
            for repo_path in &self.repo_paths {
                if repo_path.exists() {
                    let repo_name = self.repo_key(repo_path);

                    match GitRepo::new(repo_path) {
                        Ok(git_repo) => {
                            info!("Git enabled for repository: {}", repo_name);
                            self.git_repos.insert(repo_name, git_repo);
                        }
                        Err(e) => {
                            warn!("Failed to initialize git for {}: {}", repo_name, e);
                        }
                    }
                }
            }
        }

        *self.initialization_error.write() = None;
        self.initialization_complete.store(true, Ordering::Release);
        info!("Background initialization complete");

        Ok(())
    }

    /// Check if background initialization has completed
    pub fn is_fully_initialized(&self) -> bool {
        self.initialization_complete.load(Ordering::Acquire)
    }

    /// Enable file subscriptions for an editor joining this engine after startup.
    pub fn enable_watch(&self) {
        self.watch_enabled.store(true, Ordering::Release);
    }

    /// Whether a file subscription has been requested for this engine.
    #[must_use]
    pub fn watch_enabled(&self) -> bool {
        self.watch_enabled.load(Ordering::Acquire)
    }

    /// Get detailed initialization status
    pub fn get_initialization_status(&self) -> HashMap<String, serde_json::Value> {
        let mut status = HashMap::new();
        if let Some(error) = self.initialization_error.read().as_ref() {
            status.insert(
                "last_error".into(),
                serde_json::Value::String(error.clone()),
            );
        }
        status.insert(
            "is_initialized".to_string(),
            serde_json::Value::Bool(self.is_fully_initialized()),
        );
        status.insert(
            "indexed_repos".to_string(),
            serde_json::Value::Number(self.indexed_repos_count.load(Ordering::Acquire).into()),
        );
        status.insert(
            "total_repos".to_string(),
            serde_json::Value::Number(self.total_repos_count.load(Ordering::Acquire).into()),
        );
        status.insert(
            "progress_percentage".to_string(),
            serde_json::Value::Number(
                if self.total_repos_count.load(Ordering::Acquire) > 0 {
                    ((self.indexed_repos_count.load(Ordering::Acquire) as f64
                        / self.total_repos_count.load(Ordering::Acquire) as f64)
                        * 100.0) as i64
                } else {
                    100
                }
                .into(),
            ),
        );
        let files_done = self.indexing_files_done.load(Ordering::Acquire);
        let files_total = self.indexing_files_total.load(Ordering::Acquire);
        status.insert(
            "indexing_files_done".to_string(),
            serde_json::Value::Number(files_done.into()),
        );
        status.insert(
            "indexing_files_total".to_string(),
            serde_json::Value::Number(files_total.into()),
        );
        status
    }

    /// Human-readable indexing progress for MCP clients that raced startup.
    ///
    /// Returns `None` when background initialization has finished.
    #[must_use]
    pub fn indexing_progress_message(&self) -> Option<String> {
        if self.is_fully_initialized() {
            return None;
        }
        if let Some(error) = self.initialization_error.read().as_ref() {
            return Some(format!(
                "Index initialization failed: {error}. Call reindex to retry."
            ));
        }
        let files_done = self.indexing_files_done.load(Ordering::Acquire);
        let files_total = self.indexing_files_total.load(Ordering::Acquire);
        let repos_done = self.indexed_repos_count.load(Ordering::Acquire);
        let repos_total = self.total_repos_count.load(Ordering::Acquire);
        let file_pct = files_done
            .saturating_mul(100)
            .checked_div(files_total)
            .unwrap_or(0);
        Some(format!(
            "EAGAIN: indexing in progress — {files_done}/{files_total} files ({file_pct}%), {repos_done}/{repos_total} repos. Retry shortly or call get_index_status."
        ))
    }

    fn repo_key(&self, root: &Path) -> String {
        let basename = root.file_name().and_then(|name| name.to_str());
        if let Some(name) = basename {
            if self
                .repo_paths
                .iter()
                .filter(|other| other.file_name() == root.file_name())
                .count()
                == 1
            {
                return name.to_owned();
            }
        }
        root.to_string_lossy().into_owned()
    }

    fn project_key(&self, repo: &str) -> Result<String> {
        let path = self.get_repo_path(repo)?;
        let root = self.owning_root(&path).context("Unknown project")?;
        Ok(self.repo_key(root))
    }

    fn owning_root(&self, path: &Path) -> Option<&PathBuf> {
        self.repo_paths
            .iter()
            .filter(|root| path.starts_with(root))
            .max_by_key(|root| root.components().count())
    }

    fn project_generation(&self, repo: &str) -> u64 {
        self.get_repo_path(repo)
            .ok()
            .and_then(|path| self.owning_root(&path))
            .map_or(0, |root| {
                self.projects[root].generation.load(Ordering::Acquire)
            })
    }

    /// Hold a consistent generation for the selected project, or for all projects in registration order.
    pub async fn read_generations(
        &self,
        repo: Option<&str>,
    ) -> Vec<tokio::sync::RwLockReadGuard<'_, ()>> {
        if let Some(name) = repo.filter(|name| !name.is_empty()) {
            if let Ok(path) = self.get_repo_path(name) {
                if let Some(root) = self.owning_root(&path) {
                    return vec![self.projects[root].published.read().await];
                }
            }
            return Vec::new();
        }
        let mut guards = Vec::with_capacity(self.projects.len());
        for root in &self.repo_paths {
            guards.push(self.projects[root].published.read().await);
        }
        guards
    }

    /// Visit every relative path and its source bytes in the published search generation.
    fn for_each_indexed_file(&self, repo_path: &Path, mut visit: impl FnMut(&Path, &str)) {
        let Some(root) = self.owning_root(repo_path) else {
            return;
        };
        let Some(index) = self
            .search_indexes
            .get(&self.repo_key(root))
            .map(|v| v.clone())
        else {
            return;
        };
        let prefix = repo_path
            .strip_prefix(root)
            .expect("selected containing root");
        for (path, text) in index.inner.read().file_contents() {
            if let Ok(relative) = Path::new(path).strip_prefix(prefix) {
                visit(relative, text);
            }
        }
    }

    fn discover_index_files(&self, path: &Path) -> Result<IndexScope> {
        let ignore = IgnoreService::for_repo(path)
            .with_extra_patterns(&crate::repo::RepoConfig::default().exclude_patterns);
        let limits = self.limits;

        // Use ignore crate to respect .gitignore, plus the hard vendor denylist
        let walker = ignore::WalkBuilder::new(path)
            .hidden(true)
            .git_ignore(true)
            .git_global(true)
            .git_exclude(true)
            .require_git(false)
            .follow_links(false)
            .add_custom_ignore_filename(".narsilignore")
            .filter_entry(|entry| {
                if entry.depth() == 0 {
                    return true;
                }
                if entry.path_is_symlink() {
                    return false;
                }
                entry
                    .file_name()
                    .to_str()
                    .map(|name| !crate::ignore::is_denied_dir_name(name))
                    .unwrap_or(true)
            })
            .build();

        let mut files = Vec::new();
        for entry in walker {
            let entry = entry?;
            if entry.file_type().is_some_and(|kind| kind.is_file())
                && self.parser.language_for_path(entry.path()).is_some()
                && ignore
                    .check_index_file(entry.path(), limits.max_file_size)
                    .with_context(|| format!("Cannot inspect {}", entry.path().display()))?
            {
                files.push(entry.into_path());
            }
        }

        let compile_scope = CompileCommandsScope::discover(path);
        let compile_commands_scoped = compile_scope.is_some();
        if let Some(ref scope) = compile_scope {
            let before = files.len();
            files.retain(|file_path| !scope.should_skip_c_file(file_path));
            info!(
                "compile_commands.json scoped C/C++ in {:?}: {} -> {} files",
                path,
                before,
                files.len()
            );
        }

        let walked = files.len();
        let truncated = files.len() > limits.max_index_files;
        if truncated {
            warn!(
                "INDEX INCOMPLETE: {:?} has {} files after ignore/scope; indexing first {} (NARSIL_MAX_INDEX_FILES). Raise the cap or add compile_commands.json / .narsilignore.",
                path,
                files.len(),
                limits.max_index_files
            );
            files.sort();
            files.truncate(limits.max_index_files);
        }

        Ok(IndexScope {
            files,
            walked,
            truncated,
            compile_commands_scoped,
        })
    }

    fn flush_snapshot(&self, state: &mut ProjectState) -> Result<bool> {
        if state.dirty {
            if let (Some(store), Some(manifest)) = (&self.index_store, &state.manifest) {
                store.save(manifest)?;
                state.dirty = false;
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn prepare_neural<'a>(
        &self,
        repo: &str,
        files: impl Iterator<Item = &'a FileMetadata>,
    ) -> Option<crate::neural::PreparedEmbeddings> {
        let neural = self.neural_engine.clone()?;
        let documents = files
            .flat_map(|file| file.symbols.iter().enumerate())
            .filter_map(|(ordinal, symbol)| {
                Some(crate::neural::NeuralDocument {
                    id: NeuralEngine::document_id(repo, &symbol_document_id(symbol, ordinal)),
                    file_path: symbol.file_path.clone(),
                    content: symbol.signature.clone()?,
                    start_line: symbol.start_line,
                    end_line: symbol.end_line,
                    symbol_name: Some(symbol.name.clone()),
                })
            })
            .collect::<Vec<_>>();
        if documents.is_empty() {
            return Some(Vec::new());
        }
        match tokio::task::spawn_blocking(move || neural.prepare_batch(documents))
            .await
            .map_err(anyhow::Error::from)
            .and_then(|result| result)
        {
            Ok(prepared) => Some(prepared),
            Err(error) => {
                warn!("Neural indexing for {repo} will retry on refresh: {error}");
                None
            }
        }
    }

    fn prepare_file(
        &self,
        root: &Path,
        path: &Path,
        cached: Option<&FileMetadata>,
        cold: bool,
    ) -> Result<FileUpdate> {
        use sha2::{Digest, Sha256};

        if self.parser.language_for_path(path).is_none() {
            return Ok(FileUpdate::Unchanged);
        }
        let content = match std::fs::read_to_string(path) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                return Ok(FileUpdate::Skipped(path.to_owned()));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(FileUpdate::Remove(path.to_owned()));
            }
            Err(error) => {
                return Err(error).with_context(|| format!("Cannot read {}", path.display()))
            }
        };
        let hash = format!("{:x}", Sha256::digest(content.as_bytes()));
        let reusable = cached.filter(|old| {
            old.content_hash == hash
                && old.document.is_some()
                && (!self.options.call_graph_enabled || old.call_nodes.is_some())
        });
        if let Some(cached) = reusable {
            if !cold {
                return Ok(FileUpdate::Unchanged);
            }
            return Ok(FileUpdate::Install {
                path: path.to_owned(),
                content,
                metadata: Box::new(cached.clone()),
                changed: false,
            });
        }
        let start = std::time::Instant::now();
        let relative = path.strip_prefix(root)?.to_string_lossy();
        let parsed = self.parser.parse_file(path, &content)?;
        self.metrics.record_file_parse(start.elapsed());
        let mut symbols = parsed.symbols;
        for symbol in &mut symbols {
            symbol.file_path = relative.to_string();
        }
        let call_nodes = if self.options.call_graph_enabled {
            parsed
                .tree
                .as_ref()
                .map(|tree| CallGraph::extract_file_nodes(&relative, &content, tree))
                .transpose()?
        } else {
            None
        };
        let document = SearchDocument::file_metadata(&relative, &content);
        let modified_time = std::fs::metadata(path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map_or(0, |t| t.as_secs());
        let metadata = FileMetadata {
            path: path.to_owned(),
            content_hash: hash,
            modified_time,
            size: content.len() as u64,
            symbols,
            document: Some(document),
            call_nodes,
        };
        Ok(FileUpdate::Install {
            path: path.to_owned(),
            content,
            metadata: Box::new(metadata),
            changed: true,
        })
    }

    async fn refresh_repo_paths(&self, root: &Path, changed_paths: &[PathBuf]) -> Result<usize> {
        self.refresh_project(root, Some(changed_paths)).await
    }

    async fn refresh_project(&self, root: &Path, paths: Option<&[PathBuf]>) -> Result<usize> {
        let project = self
            .projects
            .get(root)
            .with_context(|| format!("Unknown project root {}", root.display()))?;
        let started_at_request = project.started_scan.load(Ordering::Acquire);
        let mut state = project.state.lock().await;
        let key = self.repo_key(root);
        let recovering = self
            .repos
            .get(&key)
            .is_some_and(|repo| repo.last_refresh_error.is_some());
        let paths = paths.filter(|_| !recovering);
        // Only a full pass started after this request can satisfy a queued scan.
        if paths.is_none()
            && !recovering
            && project.completed_scan.load(Ordering::Acquire) > started_at_request
        {
            return Ok(0);
        }
        let scan = paths
            .is_none()
            .then(|| project.started_scan.fetch_add(1, Ordering::AcqRel) + 1);
        let result = self.reconcile_project(root, paths, &mut state).await;
        match &result {
            Ok(_) => {
                if let Some(scan) = scan {
                    project.completed_scan.store(scan, Ordering::Release);
                }
            }
            Err(error) => {
                let _publish = project.published.write().await;
                if let Some(mut repo) = self.repos.get_mut(&key) {
                    let error = format!("{error:#}");
                    if repo.last_refresh_error.as_ref() != Some(&error) {
                        repo.last_refresh_error = Some(error);
                        project.generation.fetch_add(1, Ordering::Release);
                    }
                }
            }
        }
        result
    }

    async fn reconcile_project(
        &self,
        root: &Path,
        paths: Option<&[PathBuf]>,
        state: &mut ProjectState,
    ) -> Result<usize> {
        let started = std::time::Instant::now();
        let repo_name = self.repo_key(root);
        let metadata = root
            .symlink_metadata()
            .with_context(|| format!("Project root is unavailable: {}", root.display()))?;
        anyhow::ensure!(
            metadata.is_dir() && crate::persist::canonicalize_repository(root)? == root,
            "Project root must remain a directory: {}",
            root.display()
        );
        let cold = !self.repos.contains_key(&repo_name);
        if state.manifest.is_none() {
            let saved = self.index_store.as_ref().and_then(|store| store.load(root));
            state.dirty = saved.is_none() && self.index_store.is_some();
            state.manifest = Some(saved.unwrap_or_else(|| PersistedIndex::new(root.to_owned())));
        }
        let manifest = state
            .manifest
            .as_ref()
            .context("Project manifest is unavailable")?;
        // New paths must pass the same nested ignore rules, compile scope and file cap as startup.
        let previous = self.repos.get(&repo_name).map(|repo| repo.clone());
        let targeted = paths.filter(|paths| {
            !cold
                && previous.as_ref().is_some_and(|repo| !repo.truncated)
                && paths.iter().all(|p| {
                    manifest.files.contains_key(p)
                        && p.symlink_metadata().is_ok_and(|m| m.is_file())
                        && crate::persist::canonicalize_repository(p).is_ok_and(|c| c == *p)
                })
        });
        let mut skipped: HashSet<_> = previous
            .iter()
            .flat_map(|repo| repo.skipped_files.iter().cloned())
            .collect();
        let mut removed = HashSet::new();
        let mut scope = if let (Some(paths), Some(previous)) = (targeted, previous.as_ref()) {
            let ignore = self.ignore_for_repo(root);
            let mut files = Vec::new();
            for path in paths {
                if ignore
                    .check_index_file(path, self.limits.max_file_size)
                    .with_context(|| format!("Cannot inspect {}", path.display()))?
                {
                    files.push(path.clone());
                } else {
                    removed.insert(path.clone());
                }
            }
            IndexScope {
                files,
                walked: previous.walked_files.saturating_sub(removed.len()),
                truncated: false,
                compile_commands_scoped: previous.compile_commands_scoped,
            }
        } else {
            let mut scope = self.discover_index_files(root)?;
            let present: HashSet<_> = scope.files.iter().collect();
            skipped.retain(|relative| present.contains(&root.join(relative)));
            removed.extend(
                manifest
                    .files
                    .keys()
                    .filter(|path| !present.contains(path))
                    .cloned(),
            );
            if let Some(events) = paths.filter(|_| !cold) {
                let events: HashSet<_> = events.iter().collect();
                scope
                    .files
                    .retain(|path| events.contains(path) || !manifest.files.contains_key(path));
            }
            scope
        };
        scope.files.sort_unstable();
        scope.files.dedup();
        self.indexing_files_total
            .store(scope.files.len(), Ordering::Release);
        self.indexing_files_done.store(0, Ordering::Release);
        let updates: Vec<_> = scope
            .files
            .par_iter()
            .map(|path| {
                let result = self.prepare_file(root, path, manifest.files.get(path), cold);
                self.indexing_files_done.fetch_add(1, Ordering::Release);
                result
            })
            .collect::<Result<_>>()?;
        for path in &scope.files {
            skipped.remove(path.strip_prefix(root)?);
        }
        let mut installs = Vec::new();
        let mut changes = 0;
        for update in updates {
            match update {
                FileUpdate::Install {
                    path,
                    content,
                    metadata,
                    changed,
                } => {
                    changes += usize::from(changed);
                    installs.push((path, content, metadata));
                }
                FileUpdate::Skipped(path) => {
                    skipped.insert(path.strip_prefix(root)?.to_owned());
                    if manifest.files.contains_key(&path) {
                        removed.insert(path);
                    }
                }
                FileUpdate::Remove(path) if manifest.files.contains_key(&path) => {
                    removed.insert(path);
                }
                _ => {}
            }
        }
        changes += removed.len();
        let mut skipped_files: Vec<_> = skipped.into_iter().collect();
        skipped_files.sort_unstable();
        if !cold && changes == 0 {
            if previous.as_ref().is_some_and(|repo| {
                repo.truncated != scope.truncated
                    || repo.walked_files != scope.walked
                    || repo.compile_commands_scoped != scope.compile_commands_scoped
                    || repo.skipped_files != skipped_files
                    || repo.last_refresh_error.is_some()
            }) {
                let _publish = self.projects[root].published.write().await;
                if let Some(mut metadata) = self.repos.get_mut(&repo_name) {
                    metadata.truncated = scope.truncated;
                    metadata.walked_files = scope.walked;
                    metadata.compile_commands_scoped = scope.compile_commands_scoped;
                    metadata.skipped_files = skipped_files;
                    metadata.last_refresh_error = None;
                    self.projects[root]
                        .generation
                        .fetch_add(1, Ordering::Release);
                }
            }
            if !state.pending_neural.is_empty() {
                let pending = state
                    .pending_neural
                    .iter()
                    .filter_map(|path| manifest.files.get(path));
                if let Some(batch) = self.prepare_neural(&repo_name, pending).await {
                    let _publish = self.projects[root].published.write().await;
                    if let Some(neural) = &self.neural_engine {
                        neural.install_batch(batch);
                    }
                    state.pending_neural.clear();
                }
            }
            self.flush_snapshot(state)?;
            return Ok(0);
        }
        // Stage the new membership and links before touching any query-visible objects.
        let replacing: HashSet<_> = installs.iter().map(|(path, _, _)| path).collect();
        let records: Vec<_> = manifest
            .files
            .iter()
            .filter(|(path, _)| !removed.contains(*path) && !replacing.contains(*path))
            .map(|(_, file)| file)
            .chain(installs.iter().map(|(_, _, file)| file.as_ref()))
            .collect();
        let mut symbols = Vec::new();
        let mut languages = HashMap::<String, LanguageStats>::new();
        for file in &records {
            symbols.extend(file.symbols.iter().cloned());
            let language = self
                .parser
                .language_for_path(&file.path)
                .unwrap_or("unknown");
            let stats = languages.entry(language.to_owned()).or_default();
            stats.file_count += 1;
            stats.line_count += file.document.as_ref().map_or(0, |d| d.end_line);
            stats.byte_count += file.size as usize;
        }
        let call_graph = self.options.call_graph_enabled.then(|| {
            let nodes = records
                .iter()
                .filter_map(|file| file.call_nodes.as_deref())
                .flatten();
            CallGraph::from_file_nodes(nodes)
        });
        #[cfg(feature = "graph")]
        let generation = self.knowledge_graph.as_ref().map(|_| {
            use sha2::{Digest, Sha256};
            let mut files = records.clone();
            files.sort_unstable_by(|left, right| left.path.cmp(&right.path));
            let mut digest = Sha256::new();
            digest.update(concat!("symbol-graph-v1:", env!("CARGO_PKG_VERSION")));
            for file in files {
                let path = file.path.as_os_str().as_encoded_bytes();
                digest.update((path.len() as u64).to_le_bytes());
                digest.update(path);
                digest.update(file.content_hash.as_bytes());
            }
            format!("{:x}", digest.finalize())
        });
        let pending_files = records.iter().copied().filter(|file| {
            replacing.contains(&file.path) || state.pending_neural.contains(&file.path)
        });
        let prepared_neural = self.prepare_neural(&repo_name, pending_files).await;
        let _publish = self.projects[root].published.write().await;
        #[cfg(feature = "graph")]
        if let (Some(graph), Some(generation)) = (&self.knowledge_graph, generation) {
            graph.replace_root_index(
                root,
                &repo_name,
                &generation,
                &symbols,
                records
                    .iter()
                    .filter_map(|file| file.path.strip_prefix(root).ok()?.to_str()),
            )?;
        }
        let ProjectState {
            manifest,
            pending_neural,
            ..
        } = state;
        let manifest = manifest
            .as_mut()
            .context("Project manifest is unavailable")?;
        let search = self
            .search_indexes
            .entry(repo_name.clone())
            .or_insert_with(|| Arc::new(ConcurrentSearchIndex::new()))
            .clone();
        let embeddings = self
            .embedding_engines
            .entry(repo_name.clone())
            .or_insert_with(|| Arc::new(EmbeddingEngine::new(1000)))
            .clone();
        let mut chunks = self.projects[root].chunks.write();
        if !cold {
            let changed_files = removed
                .iter()
                .chain(installs.iter().map(|(path, _, _)| path));
            for old in changed_files.filter_map(|path| manifest.files.get(path)) {
                for (ordinal, symbol) in old
                    .symbols
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| s.signature.is_some())
                {
                    let id = symbol_document_id(symbol, ordinal);
                    embeddings.remove_document(&id);
                    if let Some(neural) = &self.neural_engine {
                        neural.remove_document(&NeuralEngine::document_id(&repo_name, &id));
                    }
                }
            }
        }
        for path in removed {
            pending_neural.remove(&path);
            manifest.files.remove(&path);
            let relative = path.strip_prefix(root)?.to_string_lossy();
            if let Some(cache) = chunks.as_mut() {
                cache.invalidate(&relative);
            }
            search.remove_file(&relative);
        }
        for (path, content, entry) in installs {
            let relative = path.strip_prefix(root)?.to_string_lossy();
            if let Some(cache) = chunks.as_mut() {
                cache.invalidate(&relative);
            }
            for (ordinal, symbol) in entry.symbols.iter().enumerate() {
                if let Some(signature) = &symbol.signature {
                    let id = symbol_document_id(symbol, ordinal);
                    embeddings.index_snippet(
                        id,
                        relative.to_string(),
                        signature.clone(),
                        symbol.start_line,
                        symbol.end_line,
                    );
                }
            }
            if let Some(mut document) = entry.document.clone() {
                document.content = content;
                search.add_document(document);
            }
            if self.neural_engine.is_some() {
                pending_neural.insert(path.clone());
            }
            manifest.files.insert(path, *entry);
        }
        drop(chunks);
        if let Some(graph) = call_graph {
            self.call_graphs.insert(repo_name.clone(), graph);
        }
        let file_count = manifest.files.len();
        self.metrics.record_repo_index(
            repo_name.clone(),
            started.elapsed(),
            file_count,
            symbols.len(),
        );
        self.repos.insert(
            repo_name.clone(),
            RepoMetadata {
                name: repo_name.clone(),
                path: root.to_owned(),
                file_count,
                total_lines: languages.values().map(|stats| stats.line_count).sum(),
                languages,
                last_indexed: SystemTime::now(),
                truncated: scope.truncated,
                walked_files: scope.walked,
                compile_commands_scoped: scope.compile_commands_scoped,
                skipped_files,
                last_refresh_error: None,
            },
        );
        self.symbols.insert(repo_name.clone(), symbols);
        self.projects[root]
            .generation
            .fetch_add(1, Ordering::Release);
        self.query_cache.invalidate_matching(|key| {
            key.repo == "*" || key.repo == repo_name || Path::new(&key.repo).starts_with(root)
        });
        self.invalidate_cache_for_repo(&repo_name);
        if changes != 0 {
            manifest.updated_at = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_secs();
            state.dirty = self.index_store.is_some();
        }
        if let (Some(neural), Some(batch)) = (&self.neural_engine, prepared_neural) {
            neural.install_batch(batch);
            state.pending_neural.clear();
        }
        drop(_publish);
        self.flush_snapshot(state)?;
        Ok(changes)
    }

    /// Refresh registered roots, retaining each current generation until its replacement is ready.
    pub async fn reindex_all(&self) -> Result<()> {
        if !self.is_fully_initialized() {
            return self.complete_initialization().await;
        }
        for root in &self.repo_paths {
            self.refresh_project(root, None).await?;
        }
        Ok(())
    }

    /// Reconcile the selected project, or all registered roots when omitted.
    pub async fn reindex(&self, repo: Option<&str>) -> Result<String> {
        if !self.is_fully_initialized() {
            self.complete_initialization().await?;
            return match repo {
                Some(name) => {
                    self.get_repo_path(name)?;
                    Ok(format!("Re-indexed repository: {name}"))
                }
                None => Ok("Re-indexed all repositories".into()),
            };
        }
        if let Some(name) = repo {
            let path = self.get_repo_path(name)?;
            let root = self
                .repo_paths
                .iter()
                .filter(|root| path.starts_with(root))
                .max_by_key(|root| root.components().count())
                .context("Cannot resolve project for refresh")?;
            self.refresh_project(root, None).await?;
            Ok(format!("Re-indexed repository: {name}"))
        } else {
            self.reindex_all().await?;
            Ok("Re-indexed all repositories".to_string())
        }
    }

    fn get_repo_path(&self, name: &str) -> Result<PathBuf> {
        if name.is_empty() {
            return Err(self.repo_not_found_error(name));
        }
        if let Some((root, _)) = self.projects.get_key_value(Path::new(name)) {
            return Ok(root.clone());
        }
        // A registered name is available even before its first publication.
        if let Some(repo) = self.repos.get(name) {
            return Ok(repo.path.clone());
        }
        let mut named_roots = self
            .repo_paths
            .iter()
            .filter(|root| root.file_name() == Some(name.as_ref()));
        if let (Some(root), None) = (named_roots.next(), named_roots.next()) {
            return Ok(root.clone());
        }
        // Prefer registered names. Relative paths, symlinks and subdirectories
        // must resolve inside a registered checkout before an index is selected.
        if let Ok(path) = crate::persist::canonicalize_repository(Path::new(name)) {
            if self.owning_root(&path).is_some() {
                return Ok(path);
            }
        }
        Err(self.repo_not_found_error(name))
    }

    /// Get a reference to the engine options
    pub fn options(&self) -> &EngineOptions {
        &self.options
    }

    /// Indexing and watch-burst caps currently in effect.
    #[must_use]
    pub fn index_limits(&self) -> IndexLimits {
        self.limits
    }

    fn ignore_for_repo(&self, repo_path: &Path) -> IgnoreService {
        IgnoreService::for_repo(repo_path)
            .with_extra_patterns(&crate::repo::RepoConfig::default().exclude_patterns)
    }

    /// Get a reference to the knowledge graph (if enabled).
    ///
    /// Returns `None` if the graph feature is disabled or if graph initialization failed.
    #[cfg(feature = "graph")]
    #[must_use]
    pub fn knowledge_graph(&self) -> Option<Arc<crate::persistence::KnowledgeGraph>> {
        self.knowledge_graph.clone()
    }

    /// Finish language-server sessions and reap their child processes at owner shutdown.
    ///
    /// # Errors
    /// Returns an error if an unresponsive child cannot be terminated.
    pub async fn shutdown_language_servers(&self) -> Result<()> {
        if let Some(manager) = &self.lsp_manager {
            manager.shutdown_all().await?;
        }
        Ok(())
    }

    /// Get cache statistics for metrics reporting
    #[must_use]
    pub fn cache_stats(&self) -> CacheStats {
        self.analysis_cache.stats()
    }

    /// Get query cache statistics for metrics reporting
    #[must_use]
    pub fn query_cache_stats(&self) -> QueryCacheStats {
        self.query_cache.stats()
    }

    /// Check if analysis caching is enabled
    #[must_use]
    pub fn is_cache_enabled(&self) -> bool {
        self.options.cache_enabled
    }

    /// Clear cache entries for a specific repository (e.g., after reindexing)
    pub fn invalidate_cache_for_repo(&self, repo_name: &str) {
        let repo_prefix = repo_name.to_string();
        self.analysis_cache
            .invalidate_where(|key| key.repo == repo_prefix);
    }

    /// Helper to create a helpful error message for missing/invalid repo parameter
    fn repo_not_found_error(&self, repo: &str) -> anyhow::Error {
        if repo.is_empty() {
            let repo_names: Vec<_> = self.repos.iter().map(|r| r.key().clone()).collect();
            if repo_names.is_empty() {
                anyhow!(
                    "Missing required 'repo' parameter. No repositories are indexed yet. \
                     Use --repos flag when starting the server."
                )
            } else {
                anyhow!(
                    "Missing required 'repo' parameter. Available repositories: {}. \
                     Use list_repos to see all indexed repositories.",
                    repo_names.join(", ")
                )
            }
        } else {
            let repo_names: Vec<_> = self.repos.iter().map(|r| r.key().clone()).collect();
            anyhow!(
                "Repository '{}' not found. Available repositories: {}. \
                 Use list_repos to see all indexed repositories.",
                repo,
                repo_names.join(", ")
            )
        }
    }

    pub async fn list_repos(&self) -> Result<String> {
        let mut output = String::new();
        output.push_str("# Indexed Repositories\n\n");

        for entry in self.repos.iter() {
            let repo = entry.value();
            output.push_str(&format!("## {}\n", repo.name));
            output.push_str(&format!("- **Path**: {}\n", repo.path.display()));
            output.push_str(&format!("- **Files**: {}\n", repo.file_count));
            output.push_str(&format!("- **Total Lines**: {}\n", repo.total_lines));
            output.push_str("- **Languages**:\n");

            let mut langs: Vec<_> = repo.languages.iter().collect();
            langs.sort_by_key(|(_, stats)| std::cmp::Reverse(stats.line_count));

            for (lang, stats) in langs {
                output.push_str(&format!(
                    "  - {}: {} files, {} lines\n",
                    lang, stats.file_count, stats.line_count
                ));
            }
            output.push('\n');
        }

        if self.repos.is_empty() {
            output.push_str("*No repositories indexed yet.*\n");
        }

        Ok(output)
    }

    pub async fn get_project_structure(&self, repo: &str, max_depth: usize) -> Result<String> {
        let path = self.get_repo_path(repo)?;
        let mut output = String::new();
        output.push_str(&format!("# Project Structure: {}\n\n```\n", repo));

        let walker = ignore::WalkBuilder::new(&path)
            .max_depth(Some(max_depth))
            .require_git(false)
            .hidden(false)
            .follow_links(false)
            .add_custom_ignore_filename(".narsilignore")
            .filter_entry(|entry| {
                if entry.path_is_symlink() {
                    return false;
                }
                let is_dir = entry.file_type().is_some_and(|kind| kind.is_dir());
                let name = entry.file_name().to_string_lossy();
                entry.depth() == 0
                    || !is_dir
                    || !(name.starts_with('.') || crate::ignore::is_denied_dir_name(&name))
            })
            .sort_by_file_path(|a, b| b.is_dir().cmp(&a.is_dir()).then_with(|| a.cmp(b)))
            .build();
        for entry in walker {
            let entry = entry?;
            let indent = "  ".repeat(entry.depth());
            let name = entry.file_name().to_string_lossy();
            if entry.file_type().is_some_and(|kind| kind.is_dir()) {
                output.push_str(&format!("{indent}📁 {name}/\n"));
            } else {
                let size = format_size(entry.metadata()?.len());
                output.push_str(&format!(
                    "{indent}{} {name} ({size})\n",
                    get_file_icon(&name)
                ));
            }
        }

        output.push_str("```\n");
        Ok(output)
    }

    pub async fn find_symbols(
        &self,
        repo: &str,
        symbol_type: Option<&str>,
        pattern: Option<&str>,
        file_pattern: Option<&str>,
        exclude_tests: Option<bool>,
    ) -> Result<String> {
        use crate::security_rules::is_test_file;

        let path = self.get_repo_path(repo)?;
        let name = self.repo_key(self.owning_root(&path).context("Unknown project")?);
        let repo = name.as_str();
        // Build cache key from query parameters
        let cache_key = {
            let options = SearchOptions {
                file_pattern: file_pattern.map(String::from),
                max_results: None,
                exclude_tests,
            };
            let query = format!(
                "{}|{}",
                pattern.unwrap_or("*"),
                symbol_type.unwrap_or("all")
            );
            QueryCacheKey::code_search_with_options(Some(repo), query, &options)
        };

        // Check cache first
        if self.options.cache_enabled {
            if let Some(cached) = self.query_cache.get(&cache_key) {
                return Ok(cached);
            }
        }

        let symbols = self
            .symbols
            .get(repo)
            .ok_or_else(|| self.repo_not_found_error(repo))?;

        let exclude_tests = exclude_tests.unwrap_or(false); // Default false for symbol search

        let type_filter: Option<SymbolKind> = symbol_type.and_then(|t| match t {
            "struct" => Some(SymbolKind::Struct),
            "class" => Some(SymbolKind::Class),
            "enum" => Some(SymbolKind::Enum),
            "interface" => Some(SymbolKind::Interface),
            "function" => Some(SymbolKind::Function),
            "method" => Some(SymbolKind::Method),
            "trait" => Some(SymbolKind::Trait),
            "type" => Some(SymbolKind::TypeAlias),
            _ => None,
        });

        let glob_pattern = file_pattern.and_then(|p| glob::Pattern::new(p).ok());

        let filtered: Vec<_> = symbols
            .iter()
            .filter(|s| {
                // Test file filter
                if exclude_tests && is_test_file(&s.file_path) {
                    return false;
                }
                // Type filter
                if let Some(ref kind) = type_filter {
                    if &s.kind != kind {
                        return false;
                    }
                }
                // Name pattern filter
                if let Some(pat) = pattern {
                    if !s.name.to_lowercase().contains(&pat.to_lowercase()) {
                        return false;
                    }
                }
                // File pattern filter
                if let Some(ref glob) = glob_pattern {
                    if !glob.matches(&s.file_path) {
                        return false;
                    }
                }
                true
            })
            .collect();

        // Collect dependent files for smart invalidation
        let dependent_files: Vec<String> = filtered.iter().map(|s| s.file_path.clone()).collect();

        let mut output = String::new();
        output.push_str(&format!("# Symbols in {}\n\n", repo));
        output.push_str(&format!("Found {} symbols\n\n", filtered.len()));

        // Group by kind
        let mut by_kind: HashMap<SymbolKind, Vec<&Symbol>> = HashMap::new();
        for symbol in &filtered {
            by_kind.entry(symbol.kind.clone()).or_default().push(symbol);
        }

        for (kind, syms) in by_kind {
            output.push_str(&format!("## {:?}s\n\n", kind));
            for sym in syms {
                output.push_str(&format!(
                    "- **{}** (`{}:{}`) {}\n",
                    sym.name,
                    sym.file_path,
                    sym.start_line,
                    sym.signature.as_deref().unwrap_or("")
                ));
            }
            output.push('\n');
        }

        // Cache the result with file dependencies for smart invalidation
        if self.options.cache_enabled {
            self.query_cache
                .insert_with_files(cache_key, output.clone(), dependent_files);
        }

        Ok(output)
    }

    pub async fn get_symbol_definition(
        &self,
        repo: &str,
        symbol_name: &str,
        context_lines: usize,
    ) -> Result<String> {
        Ok(self
            .prepare_symbol_definition(repo, symbol_name, context_lines)?
            .await)
    }

    /// Capture the symbol and source before the optional language server request.
    fn prepare_symbol_definition(
        &self,
        repo: &str,
        symbol_name: &str,
        context_lines: usize,
    ) -> Result<impl std::future::Future<Output = String> + '_> {
        let repo_path = self.get_repo_path(repo)?;
        let owner = self.owning_root(&repo_path).context("Unknown project")?;
        let prefix = repo_path.strip_prefix(owner)?;
        let symbol = {
            let symbols = self
                .symbols
                .get(&self.repo_key(owner))
                .ok_or_else(|| self.repo_not_found_error(repo))?;

            // Find matching symbol
            symbols
                .iter()
                .filter(|symbol| Path::new(&symbol.file_path).starts_with(prefix))
                .find(|s| s.name == symbol_name || s.qualified_name.as_deref() == Some(symbol_name))
                .cloned()
                .ok_or_else(|| {
                    anyhow!(
                        "Symbol '{}' not found in repository '{}'",
                        symbol_name,
                        repo
                    )
                })?
        };

        let file_path = validate_path(owner, &symbol.file_path)?;
        let content = std::fs::read_to_string(&file_path).context("Failed to read file")?;

        Ok(self.render_symbol_definition(symbol, file_path, content, context_lines))
    }

    async fn render_symbol_definition(
        &self,
        symbol: Symbol,
        file_path: PathBuf,
        content: String,
        context_lines: usize,
    ) -> String {
        let lines: Vec<&str> = content.lines().collect();
        let start = symbol
            .start_line
            .saturating_sub(1)
            .saturating_sub(context_lines)
            .min(lines.len());
        let end = symbol
            .end_line
            .saturating_add(context_lines)
            .min(lines.len());

        let mut output = String::new();
        output.push_str(&format!("# {}\n\n", symbol.name));
        output.push_str(&format!("**File**: `{}`\n", symbol.file_path));
        output.push_str(&format!(
            "**Lines**: {}-{}\n",
            symbol.start_line, symbol.end_line
        ));
        output.push_str(&format!("**Kind**: {:?}\n\n", symbol.kind));

        output.push_str("```");
        output.push_str(get_language_id(&symbol.file_path));
        output.push('\n');

        // Try to get LSP hover info for enhanced information
        if let Some(ref lsp) = self.lsp_manager {
            let language = get_language_from_path(&symbol.file_path);
            if let Ok(Some(hover)) = lsp
                .get_hover(&language, &file_path, symbol.start_line as u32, 0)
                .await
            {
                output.push_str("\n## Type Information (LSP enhanced)\n\n");
                output.push_str(&crate::lsp::hover_to_markdown(&hover));
                output.push('\n');
            }
        }
        for (i, line) in lines[start..end].iter().enumerate() {
            let line_num = start + i + 1;
            let marker = if line_num >= symbol.start_line && line_num <= symbol.end_line {
                "â†’"
            } else {
                " "
            };
            output.push_str(&format!("{} {:4} â”‚ {}\n", marker, line_num, line));
        }

        output.push_str("```\n");

        output
    }

    pub async fn search_code(
        &self,
        repo: Option<&str>,
        query: &str,
        file_pattern: Option<&str>,
        max_results: usize,
        exclude_tests: Option<bool>,
    ) -> Result<String> {
        use crate::security_rules::is_test_file;

        let scope = repo
            .filter(|s| !s.is_empty())
            .map(|name| self.get_repo_path(name))
            .transpose()?;
        let repo = scope.as_ref().map(|path| path.to_string_lossy());
        let repo = repo.as_deref();
        // Build cache key from query parameters
        let cache_key = {
            let options = SearchOptions {
                file_pattern: file_pattern.map(String::from),
                max_results: Some(max_results),
                exclude_tests,
            };
            QueryCacheKey::code_search_with_options(repo, query, &options)
        };

        // Check cache first
        if self.options.cache_enabled {
            if let Some(cached) = self.query_cache.get(&cache_key) {
                return Ok(cached);
            }
        }

        let query_lower = query.to_lowercase();
        let exclude_tests = exclude_tests.unwrap_or(false); // Default false for search
        let mut results: Vec<CodeExcerpt> = Vec::new();

        let repos_to_search: Vec<String> = match repo {
            Some(r) => vec![r.to_string()],
            None => self.repos.iter().map(|r| r.key().clone()).collect(),
        };

        let glob = file_pattern.and_then(|p| glob::Pattern::new(p).ok());

        for repo_name in repos_to_search {
            let repo_path = match self.get_repo_path(&repo_name) {
                Ok(p) => p,
                Err(_) => continue,
            };

            let Some(root) = self
                .repo_paths
                .iter()
                .filter(|root| repo_path.starts_with(root))
                .max_by_key(|root| root.components().count())
            else {
                continue;
            };
            let Some(index) = self.search_indexes.get(&self.repo_key(root)) else {
                continue;
            };
            let subdirectory = repo_path.strip_prefix(root)?;
            let documents = index.inner.read();
            for (path, content) in documents.file_contents() {
                let Ok(rel_path) = Path::new(path).strip_prefix(subdirectory) else {
                    continue;
                };
                let rel_path = rel_path.to_string_lossy();

                // Skip test files if exclude_tests is enabled
                if exclude_tests && is_test_file(path) {
                    continue;
                }

                // Apply file pattern filter
                if let Some(ref g) = glob {
                    if !g.matches(&rel_path) {
                        continue;
                    }
                }

                let lines: Vec<&str> = content.lines().collect();

                // Simple text search with scoring
                for (line_num, line) in lines.iter().enumerate() {
                    if line.to_lowercase().contains(&query_lower) {
                        let start = line_num.saturating_sub(3);
                        let end = (line_num + 4).min(lines.len());

                        let excerpt_content: String = lines[start..end]
                            .iter()
                            .enumerate()
                            .map(|(i, l)| format!("{:4} | {}", start + i + 1, l))
                            .collect::<Vec<_>>()
                            .join("\n");

                        // Calculate relevance score
                        let score = calculate_relevance(line, &query_lower);

                        results.push(CodeExcerpt {
                            file_path: rel_path.to_string(),
                            start_line: start + 1,
                            end_line: end,
                            content: excerpt_content,
                            language: get_language_id(&rel_path).to_string(),
                            relevance_score: score,
                        });
                    }
                }
            }
        }

        // Sort by relevance and take top results
        results.sort_by(|a, b| {
            b.relevance_score
                .partial_cmp(&a.relevance_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        results.truncate(max_results);

        // Collect dependent files for smart invalidation
        let dependent_files: Vec<String> = results.iter().map(|r| r.file_path.clone()).collect();

        let mut output = String::new();
        output.push_str(&format!("# Search Results for: `{}`\n\n", query));
        output.push_str(&format!("Found {} results\n\n", results.len()));

        for (i, result) in results.iter().enumerate() {
            output.push_str(&format!("## {}. `{}`\n", i + 1, result.file_path));
            output.push_str(&format!(
                "Lines {}-{} | Score: {:.2}\n\n",
                result.start_line, result.end_line, result.relevance_score
            ));
            output.push_str("```");
            output.push_str(&result.language);
            output.push('\n');
            output.push_str(&result.content);
            output.push_str("\n```\n\n");
        }

        // Cache the result with file dependencies for smart invalidation
        if self.options.cache_enabled {
            self.query_cache
                .insert_with_files(cache_key, output.clone(), dependent_files);
        }

        Ok(output)
    }

    pub async fn get_file(
        &self,
        repo: &str,
        path: &str,
        start_line: Option<usize>,
        end_line: Option<usize>,
    ) -> Result<String> {
        let repo_path = self.get_repo_path(repo)?;
        let file_path = validate_path(&repo_path, path)?;

        let content = std::fs::read_to_string(&file_path).context("Failed to read file")?;

        let lines: Vec<&str> = content.lines().collect();
        let start = start_line.unwrap_or(1).saturating_sub(1);
        let end = end_line.unwrap_or(lines.len()).min(lines.len());
        if start_line == Some(0)
            || end_line == Some(0)
            || start > end
            || (start_line.is_some() && start >= lines.len())
            || start_line.zip(end_line).is_some_and(|(from, to)| from > to)
        {
            anyhow::bail!("Invalid line range for {path} ({} lines)", lines.len());
        }

        let mut output = String::new();
        output.push_str(&format!("# {}\n\n", path));
        output.push_str(&format!(
            "Lines {}-{} of {}\n\n",
            start + 1,
            end,
            lines.len()
        ));

        output.push_str("```");
        output.push_str(get_language_id(path));
        output.push('\n');

        for (i, line) in lines[start..end].iter().enumerate() {
            output.push_str(&format!("{:4} â”‚ {}\n", start + i + 1, line));
        }

        output.push_str("```\n");

        Ok(output)
    }

    pub async fn find_references(
        &self,
        repo: &str,
        symbol: &str,
        _include_definition: bool,
        exclude_tests: Option<bool>,
    ) -> Result<String> {
        let pending = {
            let _generation = self.read_generations(Some(repo)).await;
            self.prepare_reference_search(repo, symbol, exclude_tests)?
        };
        Ok(pending.await)
    }

    /// Capture both the text fallback and the LSP position in the same published generation.
    fn prepare_reference_search<'a>(
        &'a self,
        repo: &str,
        symbol: &'a str,
        exclude_tests: Option<bool>,
    ) -> Result<impl std::future::Future<Output = String> + 'a> {
        let repo_path = self.get_repo_path(repo)?;
        let exclude_tests = exclude_tests.unwrap_or(false);
        let filter_tests = move |refs: &mut Vec<(String, usize, String)>| {
            if exclude_tests {
                refs.retain(|(path, _, _)| !crate::security_rules::is_test_file(path));
            }
        };
        let mut text_refs = self.text_search_references(&repo_path, symbol);
        filter_tests(&mut text_refs);
        let target = self.lsp_manager.as_ref().and_then(|lsp| {
            let (file, language, line) = self.reference_position(&repo_path, symbol)?;
            Some((lsp, file, language, line))
        });

        Ok(async move {
            if let Some((lsp, file, language, line)) = target {
                let lookup = Self::lsp_search_references(lsp, &repo_path, &file, &language, line);
                if let Ok(Some(mut refs)) =
                    tokio::time::timeout(std::time::Duration::from_millis(500), lookup).await
                {
                    filter_tests(&mut refs);
                    if !refs.is_empty() {
                        return self.format_references(&refs, true, symbol);
                    }
                }
            }
            self.format_references(&text_refs, false, symbol)
        })
    }

    /// Text-based reference search (fast, synchronous)
    fn text_search_references(
        &self,
        repo_path: &Path,
        symbol: &str,
    ) -> Vec<(String, usize, String)> {
        let mut references = Vec::new();

        self.for_each_indexed_file(repo_path, |path, content| {
            let rel_path = path.to_string_lossy();
            for (line_num, line) in content.lines().enumerate() {
                if line.contains(symbol) {
                    references.push((rel_path.to_string(), line_num + 1, line.trim().to_owned()));
                }
            }
        });

        references
    }

    fn reference_position(&self, repo_path: &Path, symbol: &str) -> Option<(PathBuf, String, u32)> {
        let owner = self.owning_root(repo_path)?;
        let prefix = repo_path.strip_prefix(owner).ok()?;
        self.symbols
            .get(&self.repo_key(owner))?
            .iter()
            .filter(|s| {
                Path::new(&s.file_path).starts_with(prefix)
                    && (s.name == symbol || s.qualified_name.as_deref() == Some(symbol))
            })
            .find_map(|s| {
                let file = validate_path(owner, &s.file_path).ok()?;
                Some((
                    file,
                    get_language_from_path(&s.file_path),
                    s.start_line as u32,
                ))
            })
    }

    async fn lsp_search_references(
        lsp: &LspManager,
        repo_path: &Path,
        file: &Path,
        language: &str,
        line: u32,
    ) -> Option<Vec<(String, usize, String)>> {
        let locations = lsp
            .find_references(language, file, line, 0, true)
            .await
            .ok()??;
        Some(
            locations
                .into_iter()
                .filter_map(|loc| {
                    let path = loc.uri.to_file_path().ok()?;
                    let content = std::fs::read_to_string(&path).ok()?;
                    let line = loc.range.start.line as usize;
                    let text = content.lines().nth(line)?.trim().to_owned();
                    let relative = path.strip_prefix(repo_path).unwrap_or(&path);
                    Some((relative.to_string_lossy().into_owned(), line + 1, text))
                })
                .collect(),
        )
    }

    /// Format references into output string
    fn format_references(
        &self,
        references: &[(String, usize, String)],
        lsp_enhanced: bool,
        symbol: &str,
    ) -> String {
        let mut output = String::new();
        output.push_str(&format!(
            "# References to `{}`{}\n\n",
            symbol,
            if lsp_enhanced { " (LSP enhanced)" } else { "" }
        ));
        output.push_str(&format!("Found {} references\n\n", references.len()));

        for (path, line, content) in references {
            output.push_str(&format!(
                "- `{}:{}` - `{}`\n",
                path,
                line,
                &content[..content.floor_char_boundary(80)]
            ));
        }

        output
    }

    pub async fn get_dependencies(
        &self,
        repo: &str,
        path: &str,
        direction: &str,
    ) -> Result<String> {
        let repo_path = self.get_repo_path(repo)?;
        let file_path = validate_path(&repo_path, path)?;

        let content = std::fs::read_to_string(&file_path).context("Failed to read file")?;

        let mut output = String::new();
        output.push_str(&format!("# Dependencies for `{}`\n\n", path));

        // Extract imports based on language
        let imports = extract_imports(&content, path);

        if direction == "imports" || direction == "both" {
            output.push_str("## Imports\n\n");
            for import in &imports {
                output.push_str(&format!("- `{}`\n", import));
            }
            output.push('\n');
        }

        if direction == "imported_by" || direction == "both" {
            output.push_str("## Imported By\n\n");

            // Search for files that import this module
            let module_name = Path::new(path)
                .file_stem()
                .and_then(|n| n.to_str())
                .unwrap_or("");

            self.for_each_indexed_file(&repo_path, |relative, content| {
                if repo_path.join(relative) != file_path && content.contains(module_name) {
                    output.push_str(&format!("- `{}`\n", relative.display()));
                }
            });
        }

        Ok(output)
    }

    pub async fn read_resource(&self, uri: &str) -> Result<String> {
        let requested_path = if uri.starts_with("file://") {
            url::Url::parse(uri)?
                .to_file_path()
                .map_err(|()| anyhow!("Invalid file URI"))?
        } else {
            PathBuf::from(uri)
        };
        let canonical_requested = crate::persist::canonicalize_repository(&requested_path)
            .context("Path does not exist or cannot be accessed")?;
        if self
            .owning_root(&canonical_requested)
            .is_some_and(|root| self.repos.contains_key(&self.repo_key(root)))
        {
            return std::fs::read_to_string(&canonical_requested)
                .context("Failed to read resource");
        }
        Err(anyhow!(
            "Access denied: path '{}' is outside all indexed repositories",
            requested_path.display()
        ))
    }

    // === Persistence Methods ===

    /// Flush pending repository snapshots. An unchanged generation requires no writes.
    pub async fn save_index(&self) -> Result<String> {
        if self.index_store.is_none() {
            return Ok(
                "Persistence is not enabled. Start with --persist flag to enable.".to_string(),
            );
        }
        let mut saved = 0;
        for project in self.projects.values() {
            if self.flush_snapshot(&mut *project.state.lock().await)? {
                saved += 1;
            }
        }
        Ok(format!(
            "Saved {saved} repository index(es) to disk successfully."
        ))
    }

    /// Create a file watcher for the indexed repositories.
    /// The caller is responsible for managing the watcher lifecycle.
    /// Returns None if watch mode is not enabled.
    #[cfg(feature = "native")]
    pub fn create_file_watcher(&self) -> Option<crate::persist::FileWatcher> {
        if !self.watch_enabled() {
            return None;
        }

        match crate::persist::FileWatcher::new() {
            Ok(mut watcher) => {
                for repo_path in &self.repo_paths {
                    if repo_path.exists() {
                        if let Err(e) = watcher.watch(repo_path) {
                            warn!("Failed to watch {:?}: {}", repo_path, e);
                        }
                    }
                }
                Some(watcher)
            }
            Err(e) => {
                warn!("Failed to create file watcher: {}", e);
                None
            }
        }
    }

    /// Create an async file watcher for the indexed repositories.
    /// Returns the watcher and a receiver for batched file change events.
    /// Returns None if watch mode is not enabled.
    #[cfg(feature = "native")]
    pub fn create_async_file_watcher(&self) -> Option<crate::persist::WatchRegistration> {
        if !self.watch_enabled() {
            return None;
        }
        match self.register_async_file_watcher() {
            Ok(registration) => Some(registration),
            Err(error) => {
                warn!("Failed to register file watcher: {error:#}");
                None
            }
        }
    }

    /// Subscribe to every configured project or release the partial subscription.
    pub(crate) fn register_async_file_watcher(&self) -> Result<crate::persist::WatchRegistration> {
        anyhow::ensure!(!self.repo_paths.is_empty(), "No project roots to watch");
        let (mut watcher, rx) = crate::persist::AsyncFileWatcher::new()?;
        for root in &self.repo_paths {
            watcher
                .watch(root)
                .with_context(|| format!("Cannot watch project {}", root.display()))?;
        }
        Ok((watcher, rx))
    }

    /// Process file changes detected by the watcher.
    /// Returns the number of files re-indexed.
    pub async fn process_file_changes(
        &self,
        changes: &[crate::persist::FileChange],
    ) -> Result<usize> {
        use crate::persist::ChangeType;

        let mut changed_count = 0;
        let mut failures = Vec::new();
        for root in &self.repo_paths {
            let mut paths = Vec::new();
            let mut reconcile = false;
            for change in changes {
                if let Some(path) = watch_path_in_root(&change.path, root) {
                    if change.change_type == ChangeType::Reconcile {
                        reconcile = true;
                    } else {
                        paths.push(path);
                    }
                }
            }
            if !reconcile && paths.is_empty() {
                continue;
            }
            let result = if reconcile {
                self.refresh_project(root, None).await
            } else {
                paths.sort();
                paths.dedup();
                self.refresh_repo_paths(root, &paths).await
            };
            match result {
                Ok(count) => changed_count += count,
                Err(error) => failures.push(format!("{}: {error:#}", root.display())),
            }
        }
        if !failures.is_empty() {
            return Err(anyhow!(
                "Unable to refresh changed files: {}",
                failures.join(", ")
            ));
        }
        Ok(changed_count)
    }

    // === Git Integration Methods ===

    fn git_for_project(
        &self,
        repo: &str,
    ) -> Result<dashmap::mapref::one::Ref<'_, String, GitRepo>> {
        self.git_repos
            .get(&self.project_key(repo)?)
            .ok_or_else(|| anyhow!("Git not available for {}. Enable with --git flag.", repo))
    }

    /// Get git blame for a file
    pub async fn get_blame(
        &self,
        repo: &str,
        path: &str,
        start_line: Option<usize>,
        end_line: Option<usize>,
    ) -> Result<String> {
        let repo_path = self.get_repo_path(repo)?;
        let git_repo = self.git_for_project(repo)?;
        let path = git_file_argument(&git_repo, &repo_path, path)?;

        let blame = match (start_line, end_line) {
            (Some(start), Some(end)) => git_repo.blame_range(&path, start, end)?,
            _ => git_repo.blame(&path)?,
        };

        Ok(git_repo.blame_markdown(&blame))
    }

    /// Get git history for a file
    pub async fn get_file_history(
        &self,
        repo: &str,
        path: &str,
        max_commits: usize,
    ) -> Result<String> {
        let repo_path = self.get_repo_path(repo)?;
        let git_repo = self.git_for_project(repo)?;
        let path = git_file_argument(&git_repo, &repo_path, path)?;

        let history = git_repo.file_history(&path, max_commits)?;
        Ok(git_repo.history_markdown(&history))
    }

    /// Get commits that modified a specific symbol/function
    pub async fn get_symbol_history(
        &self,
        repo: &str,
        path: &str,
        symbol: &str,
        max_commits: usize,
    ) -> Result<String> {
        let repo_path = self.get_repo_path(repo)?;
        let git_repo = self.git_for_project(repo)?;
        let path = git_file_argument(&git_repo, &repo_path, path)?;

        let history = git_repo.symbol_history(&path, symbol, max_commits)?;
        Ok(git_repo.history_markdown(&history))
    }

    /// Get the diff for a specific commit
    pub async fn get_commit_diff(
        &self,
        repo: &str,
        commit: &str,
        path: Option<&str>,
    ) -> Result<String> {
        let repo_path = self.get_repo_path(repo)?;
        let git_repo = self.git_for_project(repo)?;

        let selected = path
            .map(|p| git_file_argument(&git_repo, &repo_path, p))
            .transpose()?;
        let diff = git_repo.commit_diff(commit, selected.as_deref())?;

        let mut output = String::new();
        output.push_str(&format!("# Commit Diff: `{}`\n\n", commit));
        if let Some(p) = path {
            output.push_str(&format!("**File**: `{}`\n\n", p));
        }
        output.push_str("```diff\n");
        output.push_str(&diff);
        output.push_str("\n```\n");

        Ok(output)
    }

    /// Get current branch and repository status
    pub async fn get_branch_info(&self, repo: &str) -> Result<String> {
        let git_repo = self.git_for_project(repo)?;

        let branch = git_repo.current_branch()?;
        let modified = git_repo.modified_files()?;

        let mut output = String::new();
        output.push_str(&format!("# Git Status: {}\n\n", repo));
        output.push_str(&format!("**Current Branch**: `{}`\n", branch));
        output.push_str(&format!("**Modified Files**: {}\n\n", modified.len()));

        if !modified.is_empty() {
            output.push_str("## Working Tree Changes\n\n");
            for file in &modified {
                output.push_str(&format!("- `{}`\n", file));
            }
        } else {
            output.push_str("*No changes in working tree*\n");
        }

        Ok(output)
    }

    /// Get list of modified files in working tree
    pub async fn get_modified_files(&self, repo: &str) -> Result<String> {
        let git_repo = self.git_for_project(repo)?;

        let modified = git_repo.modified_files()?;

        let mut output = String::new();
        output.push_str(&format!("# Modified Files in {}\n\n", repo));
        output.push_str(&format!("Found {} modified files\n\n", modified.len()));

        if !modified.is_empty() {
            for file in &modified {
                output.push_str(&format!("- `{}`\n", file));
            }
        } else {
            output.push_str("*No changes in working tree*\n");
        }

        Ok(output)
    }

    /// Review working-tree changes (or a specific path) with a bounded security scan.
    ///
    /// Composes git status and `scan_security` without changing those tools.
    pub async fn review_change(
        &self,
        repo: &str,
        path: Option<&str>,
        max_files: Option<usize>,
    ) -> Result<String> {
        let cap = max_files.unwrap_or(20).clamp(1, 50);
        let mut output = format!("# Change Review: {}\n\n", repo);

        let files: Vec<String> = if let Some(specific) = path {
            if specific.is_empty() {
                Vec::new()
            } else {
                vec![specific.to_string()]
            }
        } else if let Some(git_repo) = self.git_repos.get(&self.project_key(repo)?) {
            let scope = self.get_repo_path(repo)?;
            let prefix = scope.strip_prefix(git_repo.worktree())?;
            git_repo
                .modified_files()?
                .iter()
                .filter_map(|file| {
                    Path::new(file)
                        .strip_prefix(prefix)
                        .ok()
                        .map(|path| path.to_string_lossy().into_owned())
                })
                .collect()
        } else {
            output.push_str(
                "Git is not enabled. Pass `path` to review a file, or start with `--git`.\n",
            );
            return Ok(output);
        };

        let files: Vec<String> = files
            .into_iter()
            .filter(|file| !crate::ignore::path_has_denied_component(Path::new(file)))
            .take(cap)
            .collect();

        if files.is_empty() {
            output.push_str("*No first-party modified files to review.*\n");
            return Ok(output);
        }

        output.push_str(&format!(
            "Reviewing {} file(s) (cap {}).\n\n",
            files.len(),
            cap
        ));

        for file in &files {
            output.push_str(&format!("## `{}`\n\n", file));
            match self
                .scan_security(
                    repo,
                    SecurityScanOptions {
                        path: Some(file),
                        severity_threshold: Some("medium"),
                        max_findings: Some(15),
                        exclude_tests: Some(true),
                        ..Default::default()
                    },
                )
                .await
            {
                Ok(scan) => output.push_str(&scan),
                Err(err) => output.push_str(&format!("Security scan failed: {}\n", err)),
            }
            output.push('\n');
        }

        Ok(output)
    }

    /// Summarize blast radius for a symbol: definition, references, and callers.
    pub async fn impact_of(
        &self,
        repo: &str,
        symbol: &str,
        max_depth: Option<usize>,
    ) -> Result<String> {
        if symbol.is_empty() {
            return Err(anyhow!("Missing required 'symbol' parameter"));
        }
        let depth = max_depth.unwrap_or(3).clamp(1, 8);
        let mut output = format!("# Impact of `{}` in {}\n\n", symbol, repo);

        let (definition, references, callers) = {
            let _generation = self.read_generations(Some(repo)).await;
            let callers = if self.options.call_graph_enabled {
                Some(
                    self.get_callers(repo, symbol, true, depth, Some(false))
                        .await,
                )
            } else {
                None
            };
            (
                self.prepare_symbol_definition(repo, symbol, 8),
                self.prepare_reference_search(repo, symbol, Some(false)),
                callers,
            )
        };

        match definition {
            Ok(pending) => {
                output.push_str("## Definition\n\n");
                output.push_str(&pending.await);
                output.push('\n');
            }
            Err(err) => output.push_str(&format!("## Definition\n\n{}\n\n", err)),
        }

        match references {
            Ok(pending) => {
                output.push_str("## References\n\n");
                output.push_str(&pending.await);
                output.push('\n');
            }
            Err(err) => output.push_str(&format!("## References\n\n{}\n\n", err)),
        }

        match callers {
            Some(Ok(callers)) => {
                output.push_str("## Callers\n\n");
                output.push_str(&callers);
            }
            Some(Err(err)) => output.push_str(&format!("## Callers\n\n{}\n\n", err)),
            None => output.push_str(
                "## Callers\n\nCall graph is disabled. Start the server with `--call-graph` for caller impact.\n",
            ),
        }

        Ok(output)
    }

    /// Combine rule and injection scans into a PASS, FAIL or INCOMPLETE verdict.
    pub async fn security_gate(
        &self,
        repo: &str,
        path: Option<&str>,
        severity_threshold: Option<&str>,
    ) -> Result<String> {
        let threshold = severity_threshold.unwrap_or("high");
        let scan = self.security_report(
            repo,
            &SecurityScanOptions {
                path,
                severity_threshold: Some(threshold),
                max_findings: Some(40),
                exclude_tests: Some(true),
                ..Default::default()
            },
        );
        let injections = self.injection_report(repo, path, Some(true), &[]);
        let reports = [scan, injections];
        let minimum = parse_severity_threshold(Some(threshold));
        let incomplete = reports
            .iter()
            .any(|result| result.as_ref().map_or(true, |report| !report.complete));
        let failed = reports
            .iter()
            .flatten()
            .any(|report| report.highest >= Some(minimum));
        let verdict = if incomplete {
            "INCOMPLETE"
        } else if failed {
            "FAIL"
        } else {
            "PASS"
        };
        let mut output = format!(
            "# Security Gate: {repo}\n\n**Verdict**: {verdict}\n**Threshold**: {threshold}\n"
        );
        for report in reports {
            output.push_str("\n---\n\n");
            match report {
                Ok(report) => output.push_str(&report.output),
                Err(error) => output.push_str(&format!("Scan unavailable: {error}\n")),
            }
        }
        Ok(output)
    }

    /// Get recent changes across the repository
    pub async fn get_recent_changes(&self, repo: &str, days: u32) -> Result<String> {
        let git_repo = self.git_for_project(repo)?;

        let changes = git_repo.recent_changes(days)?;

        let mut output = String::new();
        output.push_str(&format!("# Recent Changes (last {} days)\n\n", days));
        output.push_str(&format!("Found {} commits\n\n", changes.len()));

        for commit in changes.iter().take(20) {
            output.push_str(&format!(
                "- `{}` {} - {} (+{} -{})\n",
                commit.short_hash,
                commit.subject,
                commit.author,
                commit.insertions,
                commit.deletions
            ));
        }

        Ok(output)
    }

    /// Get code hotspots (complex + frequently changed)
    pub async fn get_hotspots(
        &self,
        repo: &str,
        days: u32,
        _min_complexity: Option<usize>,
    ) -> Result<String> {
        let git_repo = self.git_for_project(repo)?;

        let freq = git_repo.change_frequency(days)?;

        let mut output = String::new();
        output.push_str(&format!("# Code Hotspots (last {} days)\n\n", days));
        output.push_str("Files with high change frequency (potential maintenance burden):\n\n");

        output.push_str("| File | Commits | Authors | Churn Score |\n");
        output.push_str("|------|---------|---------|-------------|\n");

        for item in freq.iter().take(20) {
            output.push_str(&format!(
                "| `{}` | {} | {} | {:.2} |\n",
                item.file_path, item.total_commits, item.unique_authors, item.churn_score
            ));
        }

        Ok(output)
    }

    /// Get contributors to a file or repository
    pub async fn get_contributors(&self, repo: &str, path: Option<&str>) -> Result<String> {
        let repo_path = self.get_repo_path(repo)?;
        let git_repo = self.git_for_project(repo)?;

        let mut output = String::new();

        match path {
            Some(p) => {
                output.push_str(&format!("# Contributors to `{}`\n\n", p));
                let path = git_file_argument(&git_repo, &repo_path, p)?;
                let contributors = git_repo.file_contributors(&path)?;

                if contributors.is_empty() {
                    output.push_str("*No contributors found for this file.*\n");
                } else {
                    for (name, count) in contributors {
                        output.push_str(&format!("- {} ({} commits)\n", name, count));
                    }
                }
            }
            None => {
                output.push_str(&format!("# Repository Contributors: {}\n\n", repo));
                let contributors = git_repo.repo_contributors()?;

                if contributors.is_empty() {
                    output.push_str("*No contributors found.*\n");
                } else {
                    output.push_str(&format!(
                        "**Total contributors**: {}\n\n",
                        contributors.len()
                    ));
                    for (name, count) in contributors {
                        output.push_str(&format!("- {} ({} commits)\n", name, count));
                    }
                }
            }
        }

        Ok(output)
    }

    // === Repository Discovery ===

    /// Discover repositories in a directory
    pub async fn discover_repos(&self, base_path: &str, max_depth: usize) -> Result<String> {
        let path = std::path::Path::new(base_path);
        let repos = crate::repo::discover_repos(path, max_depth)?;

        let mut output = String::new();
        output.push_str(&format!("# Discovered Repositories in `{}`\n\n", base_path));
        output.push_str(&format!(
            "Found {} repositories (max depth: {})\n\n",
            repos.len(),
            max_depth
        ));

        for repo_path in &repos {
            let name = crate::repo::repo_name_from_path(repo_path);
            output.push_str(&format!("- **{}** - `{}`\n", name, repo_path.display()));
        }

        if repos.is_empty() {
            output.push_str("*No repositories found.*\n");
        }

        Ok(output)
    }

    /// Validate a repository path
    pub async fn validate_repo(&self, path: &str) -> Result<String> {
        let repo_path = std::path::Path::new(path);

        match crate::repo::validate_repo_path(repo_path) {
            Ok(_) => {
                let is_repo = crate::repo::is_repository(repo_path);
                let name = crate::repo::repo_name_from_path(repo_path);

                let mut output = String::new();
                output.push_str(&format!("# Repository Validation: `{}`\n\n", path));
                output.push_str(&format!("**Name**: {}\n", name));
                output.push_str(&format!("**Path**: {}\n", repo_path.display()));
                output.push_str(&format!(
                    "**Is Repository**: {}\n",
                    if is_repo {
                        "Yes"
                    } else {
                        "No (no VCS or project markers detected)"
                    }
                ));
                output.push_str("**Readable**: Yes\n");

                if is_repo {
                    output.push_str("\nThis path can be indexed with `--repos` flag.\n");
                } else {
                    output.push_str("\nWarning: No VCS (.git) or project markers detected. It may still be indexable but might not be a proper repository.\n");
                }

                Ok(output)
            }
            Err(e) => {
                let mut output = String::new();
                output.push_str(&format!("# Repository Validation: `{}`\n\n", path));
                output.push_str("**Status**: Invalid\n\n");
                output.push_str(&format!("**Error**: {}\n", e));
                Ok(output)
            }
        }
    }

    fn search_stats(&self, repo: Option<&str>) -> crate::search::IndexStats {
        use crate::search::IndexStats;
        let mut total = IndexStats::default();
        for index in project_indexes(&self.search_indexes, repo) {
            let stats = index.stats();
            total.total_documents += stats.total_documents;
            total.total_terms += stats.total_terms;
            total.avg_doc_length += stats.avg_doc_length * stats.total_documents as f64;
            for (kind, count) in stats.doc_types {
                *total.doc_types.entry(kind).or_default() += count;
            }
        }
        total.avg_doc_length /= total.total_documents.max(1) as f64;
        total
    }

    fn search_roots<'a>(&'a self, scope: Option<&'a str>) -> impl Iterator<Item = &'a PathBuf> {
        self.repo_paths.iter().filter(move |root| {
            let name = self.repo_key(root);
            scope.is_none_or(|s| s == name) && self.repos.contains_key(&name)
        })
    }

    fn import_resolver(
        &self,
        root: &Path,
        exclude_tests: bool,
    ) -> crate::incremental::SymbolResolver {
        let mut resolver = crate::incremental::SymbolResolver::new();
        self.for_each_indexed_file(root, |relative, content| {
            let path = relative.to_string_lossy();
            if !exclude_tests || !crate::security_rules::is_test_file(&path) {
                resolver.register_imports(
                    &root.join(relative),
                    parse_imports_from_content(content, &path),
                );
            }
        });
        resolver
    }

    fn search_scope(&self, repo: Option<&str>) -> Result<Option<String>> {
        repo.filter(|name| !name.is_empty())
            .map(|name| self.project_key(name))
            .transpose()
    }

    /// Get status of the search index
    pub async fn get_index_status(&self, repo: Option<&str>) -> Result<String> {
        let mut output = String::new();
        output.push_str("# Index Status\n\n");

        // Initialization status (critical for editors like Zed)
        let init_status = self.get_initialization_status();
        let is_initialized = init_status
            .get("is_initialized")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let indexed_repos = init_status
            .get("indexed_repos")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let total_repos = init_status
            .get("total_repos")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let progress = init_status
            .get("progress_percentage")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);

        output.push_str("## Initialization Status\n\n");
        output.push_str(&format!(
            "- **Status**: {}\n",
            if is_initialized {
                "✓ Complete"
            } else {
                "⏳ In Progress"
            }
        ));
        if let Some(error) = init_status.get("last_error").and_then(|v| v.as_str()) {
            output.push_str(&format!("- **Last initialization error**: {error}\n"));
        }
        output.push_str(&format!(
            "- **Progress**: {}/{} repositories ({}%)\n\n",
            indexed_repos, total_repos, progress
        ));

        let scope = self.search_scope(repo)?;
        let repo = scope.as_deref();
        let stats = self.search_stats(repo);
        output.push_str(&format!("**Total Documents**: {}\n", stats.total_documents));
        output.push_str(&format!("**Total Terms**: {}\n", stats.total_terms));
        output.push_str(&format!(
            "**Avg Document Length**: {:.1} tokens\n\n",
            stats.avg_doc_length
        ));

        // Feature flags section
        output.push_str("## Enabled Features\n\n");
        output.push_str(&format!(
            "- **Git integration**: {}\n",
            if self.options.git_enabled {
                "enabled"
            } else {
                "disabled"
            }
        ));
        output.push_str(&format!(
            "- **Call graph analysis**: {}\n",
            if self.options.call_graph_enabled {
                "enabled"
            } else {
                "disabled"
            }
        ));
        output.push_str(&format!(
            "- **Index persistence**: {}\n",
            if self.options.persist_enabled {
                "enabled"
            } else {
                "disabled"
            }
        ));
        output.push_str(&format!(
            "- **Watch mode**: {}\n",
            if self.watch_enabled() {
                "enabled"
            } else {
                "disabled"
            }
        ));
        output.push_str(&format!(
            "- **Neural embeddings**: {}\n\n",
            if self.neural_engine.is_some() {
                format!(
                    "enabled (backend={}, model={:?})",
                    self.options.neural_config.backend, self.options.neural_config.model_name
                )
            } else {
                "disabled".to_string()
            }
        ));

        output.push_str("\n## Ignore and Scale Limits\n\n");
        output.push_str(&format!(
            "- **Max file size**: {} bytes\n",
            self.limits.max_file_size
        ));
        output.push_str(&format!(
            "- **Max index files**: {}\n",
            self.limits.max_index_files
        ));
        output.push_str(&format!(
            "- **Cached source files**: {} (shared with search)\n",
            stats.total_documents
        ));
        output.push_str(&format!(
            "- **Legacy file cache limit**: {} (deprecated)\n",
            self.limits.max_cached_files
        ));
        output.push_str(&format!(
            "- **Watch burst limit**: {}\n",
            self.limits.watch_burst_limit
        ));
        output.push_str(
            "- **Vendor denylist**: node_modules, .pnpm, target, vendor, dist, build, and peers\n",
        );
        output.push_str("- **Custom ignore file**: `.narsilignore` (gitignore syntax)\n\n");

        output.push_str("## Document Types\n\n");
        for (doc_type, count) in &stats.doc_types {
            output.push_str(&format!("- {:?}: {}\n", doc_type, count));
        }

        output.push_str("\n## Repositories\n\n");
        for entry in self.repos.iter() {
            let meta = entry.value();
            if repo.is_none() || repo == Some(entry.key()) {
                output.push_str(&format!("### {}\n", meta.name));
                output.push_str(&format!("- Files: {}\n", meta.file_count));
                output.push_str(&format!(
                    "- Symbols: {}\n",
                    self.symbols.get(&meta.name).map(|s| s.len()).unwrap_or(0)
                ));
                output.push_str(&format!(
                    "- Git: {}\n",
                    if self.git_repos.contains_key(&meta.name) {
                        "enabled"
                    } else {
                        "disabled"
                    }
                ));
                if meta.compile_commands_scoped {
                    output.push_str(
                        "- **compile_commands.json**: C/C++ scoped to the compilation database\n",
                    );
                }
                if meta.truncated {
                    output.push_str(&format!(
                        "- **INDEX INCOMPLETE**: walked {} files, indexed {} (cap {}). Raise NARSIL_MAX_INDEX_FILES or add compile_commands.json / .narsilignore.\n",
                        meta.walked_files, meta.file_count, self.limits.max_index_files
                    ));
                }
                output.push('\n');
            }
        }

        Ok(output)
    }

    // === Semantic Search ===

    /// Perform semantic code search using BM25 ranking
    pub async fn semantic_search(
        &self,
        repo: Option<&str>,
        query: &str,
        max_results: usize,
        _doc_type: Option<&str>,
        exclude_tests: Option<bool>,
    ) -> Result<String> {
        use crate::security_rules::is_test_file;

        let scope = self.search_scope(repo)?;
        let repo_name = scope.as_deref();
        // Build cache key from query parameters
        let cache_key = {
            let options = SearchOptions {
                file_pattern: None,
                max_results: Some(max_results),
                exclude_tests,
            };
            QueryCacheKey::code_search_with_options(
                repo_name,
                format!("semantic:{}", query),
                &options,
            )
        };

        // Check cache first
        if self.options.cache_enabled {
            if let Some(cached) = self.query_cache.get(&cache_key) {
                return Ok(cached);
            }
        }

        let exclude_tests = exclude_tests.unwrap_or(false); // Default false for search

        let mut results: Vec<_> = project_indexes(&self.search_indexes, repo_name)
            .into_iter()
            .flat_map(|index| {
                index
                    .inner
                    .read()
                    .search_matching(query, max_results, |path| {
                        !exclude_tests || !is_test_file(path)
                    })
            })
            .collect();
        results.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.document.file_path.cmp(&b.document.file_path))
        });
        results.truncate(max_results);

        // Collect dependent files for smart invalidation
        let dependent_files: Vec<String> = results
            .iter()
            .map(|r| r.document.file_path.clone())
            .collect();

        let mut output = String::new();
        output.push_str(&format!("# Semantic Search: `{}`\n\n", query));
        if let Some(r) = repo_name {
            output.push_str(&format!("Repository: {}\n", r));
        }
        output.push_str(&format!("Found {} results\n\n", results.len()));

        for (i, result) in results.iter().enumerate() {
            output.push_str(&format!(
                "## {}. {} (score: {:.2})\n",
                i + 1,
                result.document.file_path,
                result.score
            ));
            output.push_str(&format!(
                "Lines {}-{}\n\n",
                result.document.start_line, result.document.end_line
            ));
            output.push_str("```\n");
            output.push_str(&result.snippet);
            output.push_str("\n```\n\n");
        }

        if results.is_empty() {
            output.push_str("*No results found.*\n");
        }

        // Cache the result with file dependencies for smart invalidation
        if self.options.cache_enabled {
            self.query_cache
                .insert_with_files(cache_key, output.clone(), dependent_files);
        }

        Ok(output)
    }

    // === Similarity Search Methods ===

    /// Find code similar to a given code snippet using embeddings
    pub async fn find_similar_code(
        &self,
        repo: Option<&str>,
        query: &str,
        max_results: usize,
        exclude_tests: Option<bool>,
    ) -> Result<String> {
        use crate::security_rules::is_test_file;

        let exclude_tests = exclude_tests.unwrap_or(false); // Default false for search

        let scope = self.search_scope(repo)?;
        let repo_name = scope.as_deref();
        let mut results: Vec<_> = project_indexes(&self.embedding_engines, repo_name)
            .into_iter()
            .flat_map(|index| {
                index.find_similar_matching(query, max_results, |path| {
                    !exclude_tests || !is_test_file(path)
                })
            })
            .collect();
        results.sort_by(|a, b| {
            b.similarity
                .total_cmp(&a.similarity)
                .then_with(|| a.document.id.cmp(&b.document.id))
        });
        results.truncate(max_results);

        let mut output = String::new();
        output.push_str(&format!("# Similar Code Search: `{}`\n\n", query));
        if let Some(r) = repo_name {
            output.push_str(&format!("Repository: {}\n", r));
        }
        output.push_str(&format!(
            "Found {} similar code snippets\n\n",
            results.len()
        ));

        for (i, result) in results.iter().enumerate() {
            output.push_str(&format!(
                "## {}. {} (similarity: {:.3})\n",
                i + 1,
                result.document.file_path,
                result.similarity
            ));
            output.push_str(&format!(
                "Lines {}-{}\n\n",
                result.document.start_line, result.document.end_line
            ));
            output.push_str("```\n");
            output.push_str(&result.document.content);
            output.push_str("\n```\n\n");
        }

        if results.is_empty() {
            output.push_str("*No similar code found.*\n");
        }

        Ok(output)
    }

    /// Find code similar to a specific symbol
    pub async fn find_similar_to_symbol(
        &self,
        repo: &str,
        symbol_name: &str,
        max_results: usize,
    ) -> Result<String> {
        // First find the symbol to get its ID
        let path = self.get_repo_path(repo)?;
        let repo_key = self.repo_key(self.owning_root(&path).context("Unknown project")?);
        let repo = repo_key.as_str();
        let symbols = self
            .symbols
            .get(repo)
            .ok_or_else(|| self.repo_not_found_error(repo))?;

        let symbol = symbols
            .iter()
            .find(|s| s.name == symbol_name || s.qualified_name.as_deref() == Some(symbol_name))
            .ok_or_else(|| {
                anyhow!(
                    "Symbol '{}' not found in repository '{}'",
                    symbol_name,
                    repo
                )
            })?;

        // Create symbol ID
        let ordinal = symbols
            .iter()
            .filter(|s| s.file_path == symbol.file_path)
            .position(|s| std::ptr::eq(s, symbol))
            .expect("symbol belongs to this project");
        let symbol_id = symbol_document_id(symbol, ordinal);

        // Find similar code to this symbol
        let results = self
            .embedding_engines
            .get(repo)
            .ok_or_else(|| self.repo_not_found_error(repo))?
            .find_similar_to_doc(&symbol_id, max_results.saturating_add(1))
            .into_iter()
            .filter(|r| r.document.id != symbol_id)
            .take(max_results)
            .collect::<Vec<_>>();

        let mut output = String::new();
        output.push_str(&format!("# Code Similar to Symbol: `{}`\n\n", symbol_name));
        output.push_str(&format!(
            "Reference: `{}:{}` ({:?})\n\n",
            symbol.file_path, symbol.start_line, symbol.kind
        ));
        output.push_str(&format!("Found {} similar snippets\n\n", results.len()));

        for (i, result) in results.iter().enumerate() {
            output.push_str(&format!(
                "## {}. {} (similarity: {:.3})\n",
                i + 1,
                result.document.file_path,
                result.similarity
            ));
            output.push_str(&format!(
                "Lines {}-{}\n\n",
                result.document.start_line, result.document.end_line
            ));
            output.push_str("```\n");
            output.push_str(&result.document.content);
            output.push_str("\n```\n\n");
        }

        if results.is_empty() {
            output.push_str("*No similar code found.*\n");
        }

        Ok(output)
    }

    // === Call Graph Methods ===

    fn call_graph_for_project(
        &self,
        repo: &str,
    ) -> Result<dashmap::mapref::one::Ref<'_, String, CallGraph>> {
        self.call_graphs
            .get(&self.project_key(repo)?)
            .ok_or_else(|| {
                anyhow!(
                    "Call graph not available for {}. Enable with --call-graph flag.",
                    repo
                )
            })
    }

    /// Get the call graph for a function
    ///
    /// Results are cached for performance. Cache is invalidated when files change.
    pub async fn get_call_graph(
        &self,
        repo: &str,
        function: &str,
        _depth: usize,
        _exclude_tests: Option<bool>,
    ) -> Result<String> {
        let project = self.project_key(repo)?;
        let repo = project.as_str();
        // Note: exclude_tests filtering would require call graph regeneration
        // For now, the parameter is accepted but filtering happens at source

        // Build cache key with function as discriminator
        let cache_key = AnalysisCacheKey::with_discriminator(repo, "call_graph", function);

        // Compute repo hash for invalidation
        let repo_hash = self.project_generation(repo).to_string();

        // Check cache first
        if self.options.cache_enabled {
            if let Some(cached) = self
                .analysis_cache
                .get_if_hash_matches(&cache_key, &repo_hash)
            {
                return Ok(cached);
            }
        }

        let call_graph = self.call_graph_for_project(repo)?;

        // Empty string means show summary (None), otherwise look up specific function
        let func_option = if function.is_empty() {
            None
        } else {
            Some(function)
        };
        let result = call_graph.to_markdown(func_option);

        // Cache the result
        if self.options.cache_enabled {
            self.analysis_cache
                .insert_with_hash(cache_key, result.clone(), Some(repo_hash));
        }

        Ok(result)
    }

    /// Get callers of a function
    pub async fn get_callers(
        &self,
        repo: &str,
        function: &str,
        transitive: bool,
        max_depth: usize,
        _exclude_tests: Option<bool>,
    ) -> Result<String> {
        let call_graph = self.call_graph_for_project(repo)?;

        let mut output = String::new();
        output.push_str(&format!("# Callers of `{}`\n\n", function));

        if transitive {
            let callers = call_graph.get_transitive_callers(function, max_depth);
            output.push_str(&format!(
                "Found {} transitive callers (max depth: {})\n\n",
                callers.len(),
                max_depth
            ));

            for (name, depth) in &callers {
                output.push_str(&format!("- `{}` (depth: {})\n", name, depth));
            }
        } else {
            let callers = call_graph.get_callers(function);
            output.push_str(&format!("Found {} direct callers\n\n", callers.len()));

            for caller in &callers {
                output.push_str(&format!(
                    "- `{}` at `{}:{}` ({:?})\n",
                    caller.target, caller.file_path, caller.line, caller.call_type
                ));
            }
        }

        if output.ends_with("\n\n") {
            output.push_str("*No callers found.*\n");
        }

        Ok(output)
    }

    /// Get callees of a function
    pub async fn get_callees(
        &self,
        repo: &str,
        function: &str,
        transitive: bool,
        max_depth: usize,
        _exclude_tests: Option<bool>,
    ) -> Result<String> {
        let call_graph = self.call_graph_for_project(repo)?;

        let mut output = String::new();
        output.push_str(&format!("# Callees of `{}`\n\n", function));

        if transitive {
            let callees = call_graph.get_transitive_callees(function, max_depth);
            output.push_str(&format!(
                "Found {} transitive callees (max depth: {})\n\n",
                callees.len(),
                max_depth
            ));

            for (name, depth) in &callees {
                output.push_str(&format!("- `{}` (depth: {})\n", name, depth));
            }
        } else {
            let callees = call_graph.get_callees(function);
            output.push_str(&format!("Found {} direct callees\n\n", callees.len()));

            for callee in &callees {
                output.push_str(&format!(
                    "- `{}` at `{}:{}` ({:?})\n",
                    callee.target, callee.file_path, callee.line, callee.call_type
                ));
            }
        }

        if output.ends_with("\n\n") {
            output.push_str("*No callees found.*\n");
        }

        Ok(output)
    }

    /// Find the call path between two functions
    pub async fn find_call_path(&self, repo: &str, from: &str, to: &str) -> Result<String> {
        let call_graph = self.call_graph_for_project(repo)?;

        let mut output = String::new();
        output.push_str(&format!("# Call Path: `{}` â†’ `{}`\n\n", from, to));

        match call_graph.find_call_path(from, to) {
            Some(path) => {
                output.push_str(&format!("Found path with {} steps:\n\n", path.len() - 1));
                for (i, func) in path.iter().enumerate() {
                    if i > 0 {
                        output.push_str("  â†“\n");
                    }
                    output.push_str(&format!("{}. `{}`\n", i + 1, func));
                }
            }
            None => {
                output.push_str("*No path found between these functions.*\n");
            }
        }

        Ok(output)
    }

    /// Get complexity metrics for a function
    pub async fn get_complexity(&self, repo: &str, function: &str) -> Result<String> {
        let call_graph = self.call_graph_for_project(repo)?;

        let mut output = String::new();
        output.push_str(&format!("# Complexity Metrics: `{}`\n\n", function));

        match call_graph.get_metrics(function) {
            Some(metrics) => {
                output.push_str("| Metric | Value |\n");
                output.push_str("|--------|-------|\n");
                output.push_str(&format!("| Lines of Code | {} |\n", metrics.loc));
                output.push_str(&format!(
                    "| Cyclomatic Complexity | {} |\n",
                    metrics.cyclomatic
                ));
                output.push_str(&format!("| Max Nesting Depth | {} |\n", metrics.max_depth));
                output.push_str(&format!("| Parameters | {} |\n", metrics.params));
                output.push_str(&format!("| Return Points | {} |\n", metrics.returns));
                output.push_str(&format!(
                    "| Cognitive Complexity | {} |\n",
                    metrics.cognitive
                ));

                // Add health assessment
                output.push_str("\n## Health Assessment\n\n");
                if metrics.cyclomatic > 10 {
                    output.push_str("âš ï¸ **High cyclomatic complexity** - Consider refactoring into smaller functions.\n");
                } else if metrics.cyclomatic > 5 {
                    output.push_str("âš¡ **Moderate complexity** - Function is manageable but could be simplified.\n");
                } else {
                    output.push_str("âœ… **Low complexity** - Function is well-structured.\n");
                }

                if metrics.max_depth > 4 {
                    output.push_str("âš ï¸ **Deep nesting** - Consider early returns or extracting nested logic.\n");
                }
            }
            None => {
                output.push_str("*Function not found in call graph.*\n");
            }
        }

        Ok(output)
    }

    /// Get function hotspots (highly connected functions)
    pub async fn get_function_hotspots(
        &self,
        repo: &str,
        min_connections: usize,
        _exclude_tests: Option<bool>,
    ) -> Result<String> {
        let call_graph = self.call_graph_for_project(repo)?;

        let default_limit = 50;
        let hotspots = call_graph.get_hotspots_limited(min_connections, default_limit);
        let total_count = call_graph.get_hotspots(min_connections).len();

        let mut output = String::new();
        output.push_str(&format!(
            "# Function Hotspots in {} (min {} connections)\n\n",
            repo, min_connections
        ));

        if hotspots.is_empty() {
            output.push_str("*No hotspots found matching the criteria.*\n");
        } else {
            if total_count > hotspots.len() {
                output.push_str(&format!(
                    "Showing top {} of {} highly connected functions (generic trait methods filtered):\n\n",
                    hotspots.len(),
                    total_count
                ));
            } else {
                output.push_str(&format!(
                    "Found {} highly connected functions (generic trait methods filtered):\n\n",
                    hotspots.len()
                ));
            }
            output.push_str("| Function | Incoming | Outgoing | Total |\n");
            output.push_str("|----------|----------|----------|-------|\n");

            for (name, incoming, outgoing) in &hotspots {
                output.push_str(&format!(
                    "| `{}` | {} | {} | {} |\n",
                    name,
                    incoming,
                    outgoing,
                    incoming + outgoing
                ));
            }

            output.push_str("\n## Analysis\n\n");
            output.push_str(
                "Functions with many connections are potential refactoring candidates:\n",
            );
            output.push_str("- **High incoming**: Widely used, changes have broad impact\n");
            output.push_str("- **High outgoing**: Complex, depends on many other functions\n");
            output
                .push_str("- **High both**: Central to the codebase, requires careful attention\n");
        }

        Ok(output)
    }

    // === Excerpt Extraction ===

    /// Get an intelligent code excerpt with context
    pub async fn get_excerpt(
        &self,
        repo: &str,
        path: &str,
        match_lines: &[usize],
        config: crate::extract::ExcerptConfig,
    ) -> Result<String> {
        let repo_path = self.get_repo_path(repo)?;
        let file_path = validate_path(&repo_path, path)?;

        let content = std::fs::read_to_string(&file_path).context("Failed to read file")?;

        let excerpts = crate::extract::extract_excerpts(&content, match_lines, &config);
        let best = crate::extract::select_best_excerpt(&excerpts, 3);

        let mut output = String::new();
        output.push_str(&format!("# Code Excerpt: `{}`\n\n", path));
        output.push_str(&format!(
            "Extracted {} excerpt(s) from {} match line(s)\n\n",
            best.len(),
            match_lines.len()
        ));

        for (i, excerpt) in best.iter().enumerate() {
            output.push_str(&format!("## Excerpt {}\n", i + 1));
            output.push_str(&format!(
                "Lines {}-{} | Relevance: {:.2}\n\n",
                excerpt.start_line, excerpt.end_line, excerpt.relevance
            ));
            output.push_str("```");
            output.push_str(get_language_id(path));
            output.push('\n');
            output.push_str(&excerpt.content);
            output.push_str("\n```\n\n");
        }

        if best.is_empty() {
            output.push_str("*No excerpts could be extracted.*\n");
        }

        Ok(output)
    }

    // === Performance Metrics Methods ===

    /// Get performance metrics report including cache statistics
    pub async fn get_metrics(&self, format: &str) -> Result<String> {
        let cache_stats = self.cache_stats();

        if format == "json" {
            let mut json = self.metrics.report_json();
            // Add cache statistics to JSON
            json["cache"] = serde_json::json!({
                "enabled": self.options.cache_enabled,
                "ttl_seconds": self.options.cache_ttl_seconds,
                "hits": cache_stats.hits,
                "misses": cache_stats.misses,
                "hit_rate_percent": cache_stats.hit_rate(),
                "evictions": cache_stats.evictions,
                "expirations": cache_stats.expirations,
                "size": cache_stats.size,
                "capacity": cache_stats.capacity,
            });
            Ok(json.to_string())
        } else {
            let mut output = self.metrics.report();

            // Add cache statistics section
            output.push_str("\n## Analysis Cache\n\n");
            output.push_str(&format!(
                "**Status**: {}\n",
                if self.options.cache_enabled {
                    "enabled"
                } else {
                    "disabled"
                }
            ));
            output.push_str(&format!(
                "**TTL**: {} seconds\n\n",
                self.options.cache_ttl_seconds
            ));

            output.push_str("| Metric | Value |\n");
            output.push_str("|--------|-------|\n");
            output.push_str(&format!("| Hits | {} |\n", cache_stats.hits));
            output.push_str(&format!("| Misses | {} |\n", cache_stats.misses));
            output.push_str(&format!("| Hit Rate | {:.2}% |\n", cache_stats.hit_rate()));
            output.push_str(&format!("| Evictions | {} |\n", cache_stats.evictions));
            output.push_str(&format!("| Expirations | {} |\n", cache_stats.expirations));
            output.push_str(&format!(
                "| Size | {} / {} |\n",
                cache_stats.size, cache_stats.capacity
            ));

            Ok(output)
        }
    }

    // === LSP Integration Methods ===

    /// Get hover information from LSP (type info, documentation, etc.)
    pub async fn get_hover_info(
        &self,
        repo: &str,
        path: &str,
        line: usize,
        character: usize,
    ) -> Result<String> {
        let repo_path = self.get_repo_path(repo)?;
        let file_path = validate_path(&repo_path, path)?;

        // Detect language from file extension
        let language = get_language_from_path(path);

        let mut output = String::new();
        output.push_str(&format!("# Hover Info: `{}`\n\n", path));
        output.push_str(&format!("**Position**: {}:{}\n\n", line, character));

        // Try LSP first if available
        if let Some(ref lsp) = self.lsp_manager {
            match lsp
                .get_hover(&language, &file_path, line as u32, character as u32)
                .await
            {
                Ok(Some(hover)) => {
                    output.push_str("## LSP Hover Information (LSP enhanced)\n\n");
                    output.push_str(&crate::lsp::hover_to_markdown(&hover));
                    output.push_str("\n\n");
                    return Ok(output);
                }
                Ok(None) => {
                    output.push_str("*No hover information available from LSP*\n\n");
                }
                Err(e) => {
                    output.push_str(&format!("*LSP error: {}*\n\n", e));
                }
            }
        }

        // Fallback to tree-sitter symbols
        output.push_str("## Symbol Information (tree-sitter)\n\n");
        let owner = self.owning_root(&repo_path).context("Unknown project")?;
        let relative = file_path.strip_prefix(owner)?;
        let symbols = self
            .symbols
            .get(&self.repo_key(owner))
            .ok_or_else(|| self.repo_not_found_error(repo))?;

        // Find symbol at this location
        for symbol in symbols.iter() {
            if Path::new(&symbol.file_path) == relative
                && line >= symbol.start_line
                && line <= symbol.end_line
            {
                output.push_str(&format!("**Symbol**: {}\n", symbol.name));
                output.push_str(&format!("**Kind**: {:?}\n", symbol.kind));
                if let Some(sig) = &symbol.signature {
                    output.push_str(&format!("**Signature**: `{}`\n", sig));
                }
                if let Some(doc) = &symbol.doc_comment {
                    output.push_str(&format!("\n{}\n", doc));
                }
                break;
            }
        }

        Ok(output)
    }

    /// Get type information for a symbol (requires LSP)
    pub async fn get_type_info(
        &self,
        repo: &str,
        path: &str,
        line: usize,
        character: usize,
    ) -> Result<String> {
        let repo_path = self.get_repo_path(repo)?;
        let file_path = validate_path(&repo_path, path)?;
        let language = get_language_from_path(path);

        let mut output = String::new();
        output.push_str(&format!("# Type Information: `{}`\n\n", path));
        output.push_str(&format!("**Position**: {}:{}\n\n", line, character));

        if let Some(ref lsp) = self.lsp_manager {
            match lsp
                .get_hover(&language, &file_path, line as u32, character as u32)
                .await
            {
                Ok(Some(hover)) => {
                    output.push_str("## Type Information (LSP enhanced)\n\n");
                    output.push_str(&crate::lsp::hover_to_markdown(&hover));
                    return Ok(output);
                }
                Ok(None) => {
                    output.push_str("*No type information available from LSP*\n");
                }
                Err(e) => {
                    output.push_str(&format!("*LSP error: {}*\n", e));
                }
            }
        } else {
            output.push_str("*LSP not enabled. Use --lsp flag to enable type information.*\n");
        }

        Ok(output)
    }

    // === Go to Definition (LSP) ===

    /// Get definition location using LSP
    pub async fn go_to_definition(
        &self,
        repo: &str,
        path: &str,
        line: usize,
        character: usize,
    ) -> Result<String> {
        let repo_path = self.get_repo_path(repo)?;
        let file_path = validate_path(&repo_path, path)?;
        let language = get_language_from_path(path);

        let mut output = String::new();
        output.push_str(&format!("# Go to Definition: `{}`\n\n", path));
        output.push_str(&format!("**Position**: {}:{}\n\n", line, character));

        if let Some(ref lsp) = self.lsp_manager {
            match lsp
                .get_definition(&language, &file_path, line as u32, character as u32)
                .await
            {
                Ok(Some(locations)) => {
                    if locations.is_empty() {
                        output.push_str("*No definition found*\n");
                    } else {
                        output.push_str(&format!("Found {} definition(s):\n\n", locations.len()));
                        for loc in locations {
                            if let Ok(def_path) = loc.uri.to_file_path() {
                                let rel_path = def_path
                                    .strip_prefix(&repo_path)
                                    .unwrap_or(&def_path)
                                    .to_string_lossy();
                                output.push_str(&format!(
                                    "- `{}:{}:{}`\n",
                                    rel_path,
                                    loc.range.start.line + 1,
                                    loc.range.start.character
                                ));
                            } else {
                                output.push_str(&format!(
                                    "- `{}:{}:{}`\n",
                                    loc.uri,
                                    loc.range.start.line + 1,
                                    loc.range.start.character
                                ));
                            }
                        }
                    }
                    return Ok(output);
                }
                Ok(None) => {
                    output.push_str("*No definition found from LSP*\n");
                }
                Err(e) => {
                    output.push_str(&format!("*LSP error: {}*\n", e));
                }
            }
        } else {
            output.push_str("*LSP not enabled. Use --lsp flag to enable go-to-definition.*\n");
        }

        // Fallback: try to find in our symbol index
        output.push_str("\n## Symbol Index Fallback\n\n");

        // Read the file to find what symbol is at this position
        let content = std::fs::read_to_string(&file_path)?;
        let lines: Vec<&str> = content.lines().collect();

        if line > 0 && line <= lines.len() {
            let source_line = lines[line - 1];
            // Try to find a symbol at or near the character position
            let owner = self.owning_root(&repo_path).context("Unknown project")?;
            let prefix = repo_path.strip_prefix(owner)?;
            if let Some(symbols) = self.symbols.get(&self.repo_key(owner)) {
                for symbol in symbols
                    .iter()
                    .filter(|s| Path::new(&s.file_path).starts_with(prefix))
                {
                    if source_line.contains(&symbol.name) {
                        output.push_str(&format!(
                            "Possible match: **{}** at `{}:{}` ({:?})\n",
                            symbol.name, symbol.file_path, symbol.start_line, symbol.kind
                        ));
                    }
                }
            }
        }

        Ok(output)
    }

    // === Remote Repository Methods ===

    /// Initialize the remote repository manager
    pub fn init_remote_manager(&mut self) -> Result<()> {
        if self.remote_manager.is_none() {
            let manager = RemoteRepoManager::new()?;
            self.remote_manager = Some(Arc::new(tokio::sync::Mutex::new(manager)));
            info!("Remote repository manager initialized");
        }
        Ok(())
    }

    /// Add a remote GitHub repository for indexing
    pub async fn add_remote_repo(
        &self,
        url: &str,
        sparse_paths: Option<&[String]>,
    ) -> Result<String> {
        // Initialize manager if needed
        let manager = match &self.remote_manager {
            Some(m) => m.clone(),
            None => {
                return Err(anyhow!(
                    "Remote repository support not initialized. Use init_remote_manager() first."
                ));
            }
        };

        let remote = crate::remote::RemoteRepo::from_url(url)?;

        let mut output = String::new();
        output.push_str(&format!(
            "# Adding Remote Repository: {}\n\n",
            remote.identifier()
        ));
        output.push_str(&format!("**URL**: {}\n", remote.url));
        if let Some(branch) = &remote.branch {
            output.push_str(&format!("**Branch**: {}\n", branch));
        }
        output.push('\n');

        let local_path = {
            let mut mgr = manager.lock().await;
            if let Some(paths) = sparse_paths {
                let path_refs: Vec<&str> = paths.iter().map(|s| s.as_str()).collect();
                output.push_str(&format!(
                    "Performing sparse checkout of {} paths...\n\n",
                    paths.len()
                ));
                mgr.sparse_checkout(&remote, &path_refs).await?
            } else {
                output.push_str("Cloning repository...\n\n");
                mgr.clone_repo(&remote).await?
            }
        };

        output.push_str(&format!("**Local Path**: `{}`\n\n", local_path.display()));
        output.push_str("Open a Narsil client with this local path as its `--repos` argument. ");
        output.push_str(
            "That client indexes the checkout and shares its project owner with other clients. ",
        );
        output.push_str("The checkout remains available after this session ends.\n");

        Ok(output)
    }

    /// List files in a remote GitHub repository via API
    pub async fn list_remote_files(&self, url: &str, path: Option<&str>) -> Result<String> {
        let manager = match &self.remote_manager {
            Some(m) => m.clone(),
            None => {
                // Try to create a temporary manager for API-only operation
                let mgr = RemoteRepoManager::new()?;
                let remote = crate::remote::RemoteRepo::from_url(url)?;
                let files = mgr.list_files(&remote, path).await?;

                let mut output = String::new();
                output.push_str(&format!("# Files in {}\n\n", remote.identifier()));
                if let Some(p) = path {
                    output.push_str(&format!("**Path**: `{}`\n\n", p));
                }
                output.push_str(&format!("Found {} files:\n\n", files.len()));
                for file in files {
                    output.push_str(&format!("- `{}`\n", file));
                }
                return Ok(output);
            }
        };

        let remote = crate::remote::RemoteRepo::from_url(url)?;

        let files = {
            let mgr = manager.lock().await;
            mgr.list_files(&remote, path).await?
        };

        let mut output = String::new();
        output.push_str(&format!("# Files in {}\n\n", remote.identifier()));
        if let Some(p) = path {
            output.push_str(&format!("**Path**: `{}`\n\n", p));
        }
        output.push_str(&format!("Found {} files:\n\n", files.len()));
        for file in &files {
            output.push_str(&format!("- `{}`\n", file));
        }

        if files.is_empty() {
            output.push_str("*No files found (directory may be empty or not exist)*\n");
        }

        Ok(output)
    }

    /// Fetch a specific file from a remote GitHub repository
    pub async fn get_remote_file(&self, url: &str, path: &str) -> Result<String> {
        let manager = match &self.remote_manager {
            Some(m) => m.clone(),
            None => {
                // Try to create a temporary manager for API-only operation
                let mgr = RemoteRepoManager::new()?;
                let remote = crate::remote::RemoteRepo::from_url(url)?;
                let content = mgr.get_file(&remote, path).await?;

                let mut output = String::new();
                output.push_str(&format!("# {} from {}\n\n", path, remote.identifier()));
                output.push_str("```");
                output.push_str(get_language_id(path));
                output.push('\n');
                output.push_str(&content);
                output.push_str("\n```\n");
                return Ok(output);
            }
        };

        let remote = crate::remote::RemoteRepo::from_url(url)?;

        let content = {
            let mgr = manager.lock().await;
            mgr.get_file(&remote, path).await?
        };

        let mut output = String::new();
        output.push_str(&format!("# {} from {}\n\n", path, remote.identifier()));

        let lines: Vec<&str> = content.lines().collect();
        output.push_str(&format!("**Lines**: {}\n\n", lines.len()));

        output.push_str("```");
        output.push_str(get_language_id(path));
        output.push('\n');
        output.push_str(&content);
        output.push_str("\n```\n");

        Ok(output)
    }

    // ==================== Control Flow Graph (CFG) Tools ====================

    /// Get control flow graph for a specific function
    pub async fn get_control_flow(&self, repo: &str, path: &str, function: &str) -> Result<String> {
        let repo_path = self.get_repo_path(repo)?;
        let full_path = validate_path(&repo_path, path)?;
        let content = std::fs::read_to_string(&full_path).context("Failed to read file")?;

        // Parse the file
        let parsed = self.parser.parse_file(&full_path, &content)?;

        // Get the tree (required for CFG analysis)
        let tree = parsed
            .tree
            .as_ref()
            .ok_or_else(|| anyhow!("Failed to parse file"))?;

        // Build CFGs for all functions
        let cfgs = cfg::analyze_function(tree, &content, path)?;

        // Find the requested function
        let cfg = cfgs
            .iter()
            .find(|c| c.function_name == function)
            .ok_or_else(|| anyhow!("Function '{}' not found in {}", function, path))?;

        Ok(cfg.to_markdown())
    }

    /// Find dead code including unreachable blocks, dead stores, and unused imports
    ///
    /// # Arguments
    /// * `repo` - Repository name
    /// * `path` - File path relative to repository root
    /// * `function` - Optional function name to focus analysis on
    /// * `exclude_tests` - Whether to skip test files (default: true)
    ///
    /// # Returns
    /// Markdown-formatted dead code analysis report
    ///
    /// # Errors
    /// Returns an error if the repository or file is not found, or if parsing fails
    pub async fn find_dead_code(
        &self,
        repo: &str,
        path: &str,
        function: Option<&str>,
        exclude_tests: Option<bool>,
    ) -> Result<String> {
        use crate::dead_code;
        use crate::security_rules::is_test_file;

        let exclude_tests = exclude_tests.unwrap_or(true);
        if exclude_tests && is_test_file(path) {
            return Ok(format!("# Dead Code Analysis: `{}`\n\nSkipped: test file (use exclude_tests=false to include)", path));
        }

        let repo_path = self.get_repo_path(repo)?;
        let full_path = validate_path(&repo_path, path)?;
        let content = std::fs::read_to_string(&full_path).context("Failed to read file")?;

        let parsed = self.parser.parse_file(&full_path, &content)?;
        let tree = parsed
            .tree
            .as_ref()
            .ok_or_else(|| anyhow!("Failed to parse file"))?;

        // Use the comprehensive dead code analysis
        let mut report = dead_code::analyze_dead_code(tree, &content, path)?;

        // Filter by function if specified
        if let Some(func_name) = function {
            report
                .unreachable_blocks
                .retain(|b| b.function_name == func_name);
            report.dead_stores.retain(|d| d.function_name == func_name);
            // Note: unused_imports are file-level, not function-level
        }

        Ok(report.to_markdown())
    }

    // ==================== Data Flow Graph (DFG) Tools ====================

    /// Get data flow analysis for a specific function
    pub async fn get_data_flow(&self, repo: &str, path: &str, function: &str) -> Result<String> {
        let repo_path = self.get_repo_path(repo)?;
        let full_path = validate_path(&repo_path, path)?;
        let content = std::fs::read_to_string(&full_path).context("Failed to read file")?;

        let parsed = self.parser.parse_file(&full_path, &content)?;
        let tree = parsed
            .tree
            .as_ref()
            .ok_or_else(|| anyhow!("Failed to parse file"))?;
        let analyses = dfg::analyze_file(tree, &content, path)?;

        // Find the requested function
        let analysis = analyses
            .iter()
            .find(|a| a.function_name == function)
            .ok_or_else(|| anyhow!("Function '{}' not found in {}", function, path))?;

        Ok(analysis.to_markdown())
    }

    /// Get reaching definitions analysis for a function
    pub async fn get_reaching_definitions(
        &self,
        repo: &str,
        path: &str,
        function: &str,
    ) -> Result<String> {
        let repo_path = self.get_repo_path(repo)?;
        let full_path = validate_path(&repo_path, path)?;
        let content = std::fs::read_to_string(&full_path).context("Failed to read file")?;

        let parsed = self.parser.parse_file(&full_path, &content)?;
        let tree = parsed
            .tree
            .as_ref()
            .ok_or_else(|| anyhow!("Failed to parse file"))?;
        let cfgs = cfg::analyze_function(tree, &content, path)?;

        let cfg = cfgs
            .iter()
            .find(|c| c.function_name == function)
            .ok_or_else(|| anyhow!("Function '{}' not found in {}", function, path))?;

        let mut analyzer = dfg::DfgAnalyzer::new(cfg);
        let analysis = analyzer.analyze();

        let mut output = String::new();
        output.push_str(&format!("# Reaching Definitions: `{}`\n\n", function));
        output.push_str(&format!("**File**: `{}`\n\n", path));

        output.push_str("## Def-Use Chains\n\n");
        for chain in &analysis.def_use_chains {
            output.push_str(&format!(
                "### `{}` (line {})\n\n",
                chain.definition.variable, chain.definition.line
            ));

            if chain.uses.is_empty() {
                output.push_str("*No uses found (dead store)*\n\n");
            } else {
                output.push_str("**Reaches**:\n");
                for use_ in &chain.uses {
                    output.push_str(&format!("- Line {}: {:?}\n", use_.line, use_.kind));
                }
                output.push('\n');
            }
        }

        Ok(output)
    }

    /// Find variables that may be used before initialization
    pub async fn find_uninitialized(
        &self,
        repo: &str,
        path: &str,
        function: Option<&str>,
        exclude_tests: Option<bool>,
    ) -> Result<String> {
        use crate::security_rules::is_test_file;

        let exclude_tests = exclude_tests.unwrap_or(true);
        if exclude_tests && is_test_file(path) {
            return Ok(format!("# Uninitialized Variable Analysis: `{}`\n\nSkipped: test file (use exclude_tests=false to include)", path));
        }

        let repo_path = self.get_repo_path(repo)?;
        let full_path = validate_path(&repo_path, path)?;
        let content = std::fs::read_to_string(&full_path).context("Failed to read file")?;

        let parsed = self.parser.parse_file(&full_path, &content)?;
        let tree = parsed
            .tree
            .as_ref()
            .ok_or_else(|| anyhow!("Failed to parse file"))?;
        let analyses = dfg::analyze_file(tree, &content, path)?;

        let mut output = String::new();
        output.push_str(&format!(
            "# Uninitialized Variable Analysis: `{}`\n\n",
            path
        ));

        let mut total_issues = 0;

        for analysis in &analyses {
            if let Some(func_name) = function {
                if analysis.function_name != func_name {
                    continue;
                }
            }

            if !analysis.uninitialized_uses.is_empty() {
                output.push_str(&format!("## Function: `{}`\n\n", analysis.function_name));
                output.push_str("⚠️ **Potentially uninitialized variables:**\n\n");

                for use_ in &analysis.uninitialized_uses {
                    output.push_str(&format!(
                        "- `{}` at line {} ({:?})\n",
                        use_.variable, use_.line, use_.kind
                    ));
                    total_issues += 1;
                }
                output.push('\n');
            }
        }

        if total_issues == 0 {
            output.push_str("✅ No potentially uninitialized variables detected.\n");
        } else {
            output.push_str(&format!(
                "\n**Total**: {} potential issue(s) found.\n",
                total_issues
            ));
        }

        Ok(output)
    }

    /// Find dead stores (assignments that are never read)
    pub async fn find_dead_stores(
        &self,
        repo: &str,
        path: &str,
        function: Option<&str>,
        exclude_tests: Option<bool>,
    ) -> Result<String> {
        use crate::security_rules::is_test_file;

        let exclude_tests = exclude_tests.unwrap_or(true);
        if exclude_tests && is_test_file(path) {
            return Ok(format!("# Dead Store Analysis: `{}`\n\nSkipped: test file (use exclude_tests=false to include)", path));
        }

        let repo_path = self.get_repo_path(repo)?;
        let full_path = validate_path(&repo_path, path)?;
        let content = std::fs::read_to_string(&full_path).context("Failed to read file")?;

        let parsed = self.parser.parse_file(&full_path, &content)?;
        let tree = parsed
            .tree
            .as_ref()
            .ok_or_else(|| anyhow!("Failed to parse file"))?;
        let analyses = dfg::analyze_file(tree, &content, path)?;

        let mut output = String::new();
        output.push_str(&format!("# Dead Store Analysis: `{}`\n\n", path));

        let mut total_dead = 0;

        for analysis in &analyses {
            if let Some(func_name) = function {
                if analysis.function_name != func_name {
                    continue;
                }
            }

            if !analysis.dead_stores.is_empty() {
                output.push_str(&format!("## Function: `{}`\n\n", analysis.function_name));
                output.push_str("⚠️ **Dead stores (assignments never read):**\n\n");

                for def in &analysis.dead_stores {
                    output.push_str(&format!(
                        "- `{}` at line {} (block {})\n",
                        def.variable, def.line, def.block
                    ));
                    total_dead += 1;
                }
                output.push('\n');
            }
        }

        if total_dead == 0 {
            output.push_str("✅ No dead stores detected.\n");
        } else {
            output.push_str(&format!(
                "\n**Total**: {} dead store(s) found.\n",
                total_dead
            ));
        }

        Ok(output)
    }

    // Phase 2: Enhanced Search & Embeddings

    /// Perform hybrid search combining BM25 and TF-IDF
    pub async fn hybrid_search(
        &self,
        query: &str,
        repo: Option<&str>,
        max_results: usize,
        mode: &str,
        exclude_tests: Option<bool>,
    ) -> Result<String> {
        let scope = self.search_scope(repo)?;
        let mut results = Vec::new();
        for root in self.search_roots(scope.as_deref()) {
            let mut hits = self.with_project_chunks(root, |chunks| {
                chunks.hybrid_search(query, max_results, mode, exclude_tests.unwrap_or(false))
            })?;
            for hit in &mut hits {
                hit.file_path = root.join(&hit.file_path).display().to_string();
            }
            results.extend(hits);
        }
        results.sort_unstable_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.file_path.cmp(&b.file_path))
                .then(a.start_line.cmp(&b.start_line))
        });
        results.truncate(max_results);

        // Format results
        let mut output = String::new();
        output.push_str(&format!("# Hybrid Search Results for: `{}`\n\n", query));
        output.push_str(&format!("**Mode**: {}\n", mode));
        output.push_str(&format!("**Results**: {}\n\n", results.len()));

        for (i, result) in results.iter().enumerate() {
            output.push_str(&format!("## {}. {}\n", i + 1, result.file_path));
            output.push_str(&format!("- **Score**: {:.4}\n", result.score));
            output.push_str(&format!(
                "- **Lines**: {}-{}\n",
                result.start_line, result.end_line
            ));

            if let Some(bm25) = result.bm25_rank {
                output.push_str(&format!("- **BM25 rank**: {}\n", bm25 + 1));
            }
            if let Some(tfidf) = result.tfidf_rank {
                output.push_str(&format!("- **TF-IDF rank**: {}\n", tfidf + 1));
            }

            if !result.matched_terms.is_empty() {
                output.push_str(&format!(
                    "- **Matched terms**: {}\n",
                    result.matched_terms.join(", ")
                ));
            }

            // Show snippet
            output.push_str("\n```\n");
            let snippet_lines: Vec<&str> = result.content.lines().take(10).collect();
            output.push_str(&snippet_lines.join("\n"));
            if result.content.lines().count() > 10 {
                output.push_str("\n... (truncated)");
            }
            output.push_str("\n```\n\n");
        }

        if results.is_empty() {
            output.push_str("No results found.\n");
        }

        Ok(output)
    }

    /// Search over AST-aware code chunks
    pub async fn search_chunks(
        &self,
        query: &str,
        repo: Option<&str>,
        chunk_type: Option<&str>,
        max_results: usize,
        exclude_tests: Option<bool>,
    ) -> Result<String> {
        use crate::chunking::ChunkType;
        let query_tokens = crate::search::tokenize_code(query).into_iter().collect();
        let mut all_chunks = Vec::new();

        let target_type = chunk_type.and_then(|t| match t {
            "function" => Some(ChunkType::Function),
            "method" => Some(ChunkType::Method),
            "class" => Some(ChunkType::Class),
            "trait" => Some(ChunkType::Trait),
            "module" => Some(ChunkType::Module),
            _ => None,
        });

        let scope = self.search_scope(repo)?;
        for root in self.search_roots(scope.as_deref()) {
            let mut hits = self.with_project_chunks(root, |chunks| {
                chunks.search(
                    &query_tokens,
                    target_type,
                    exclude_tests.unwrap_or(false),
                    max_results,
                )
            })?;
            for (chunk, _) in &mut hits {
                chunk.file_path = root.join(&chunk.file_path).display().to_string();
                chunk.id = root.join(&chunk.id).display().to_string();
            }
            all_chunks.extend(hits);
        }
        all_chunks.sort_unstable_by(|(a, n), (b, m)| m.total_cmp(n).then_with(|| a.id.cmp(&b.id)));
        all_chunks.truncate(max_results);

        // Format results
        let mut output = String::new();
        output.push_str(&format!("# Chunk Search Results for: `{}`\n\n", query));
        if let Some(ct) = chunk_type {
            output.push_str(&format!("**Filter**: {} chunks only\n", ct));
        }
        output.push_str(&format!("**Results**: {}\n\n", all_chunks.len()));

        for (i, (chunk, score)) in all_chunks.iter().enumerate() {
            output.push_str(&format!("## {}. {}\n", i + 1, chunk.id));
            output.push_str(&format!("- **File**: {}\n", chunk.file_path));
            output.push_str(&format!(
                "- **Lines**: {}-{}\n",
                chunk.start_line, chunk.end_line
            ));
            output.push_str(&format!("- **Type**: {}\n", chunk.chunk_type));
            output.push_str(&format!("- **Score**: {:.2}\n", score));

            if let Some(ref ctx) = chunk.symbol_context {
                output.push_str(&format!("- **Symbol**: `{}` ({:?})\n", ctx.name, ctx.kind));
                if let Some(ref sig) = ctx.signature {
                    output.push_str(&format!(
                        "- **Signature**: `{}`\n",
                        sig.chars().take(100).collect::<String>()
                    ));
                }
            }

            if let Some(ref doc) = chunk.doc_comment {
                let doc_preview: String = doc.lines().take(2).collect::<Vec<_>>().join(" ");
                output.push_str(&format!(
                    "- **Doc**: {}\n",
                    doc_preview.chars().take(80).collect::<String>()
                ));
            }

            output.push_str("\n```\n");
            let snippet_lines: Vec<&str> = chunk.content.lines().take(15).collect();
            output.push_str(&snippet_lines.join("\n"));
            if chunk.content.lines().count() > 15 {
                output.push_str("\n... (truncated)");
            }
            output.push_str("\n```\n\n");
        }

        if all_chunks.is_empty() {
            output.push_str("No matching chunks found.\n");
        }

        Ok(output)
    }

    /// Get AST-aware chunks for a file
    pub async fn get_chunks(
        &self,
        repo: &str,
        path: &str,
        include_imports: bool,
    ) -> Result<String> {
        use crate::chunking::{AstChunker, ChunkerConfig, ChunkingStats};

        let repo_path = self.get_repo_path(repo)?;
        let full_path = validate_path(&repo_path, path)?;
        let content = std::fs::read_to_string(&full_path).context("Failed to read file")?;

        let config = ChunkerConfig {
            include_context: include_imports,
            ..Default::default()
        };
        let chunker = AstChunker::with_config(config);
        let chunks = chunker.chunk_file(&content, path);
        let stats = ChunkingStats::from_chunks(&chunks);

        let mut output = String::new();
        output.push_str(&format!("# Code Chunks: `{}`\n\n", path));
        output.push_str(&format!("**Total chunks**: {}\n", stats.total_chunks));
        output.push_str(&format!(
            "**Avg lines/chunk**: {:.1}\n",
            stats.avg_chunk_lines
        ));
        output.push_str(&format!("**Max chunk lines**: {}\n", stats.max_chunk_lines));
        output.push_str(&format!(
            "**Min chunk lines**: {}\n\n",
            stats.min_chunk_lines
        ));

        output.push_str("## Chunk Types:\n");
        for (chunk_type, count) in &stats.by_type {
            output.push_str(&format!("- {}: {}\n", chunk_type, count));
        }
        output.push('\n');

        for (i, chunk) in chunks.iter().enumerate() {
            output.push_str(&format!(
                "---\n\n## Chunk {} ({})\n",
                i + 1,
                chunk.chunk_type
            ));
            output.push_str(&format!(
                "**Lines**: {}-{}\n",
                chunk.start_line, chunk.end_line
            ));

            if let Some(ref ctx) = chunk.symbol_context {
                output.push_str(&format!("**Symbol**: `{}` ({:?})\n", ctx.name, ctx.kind));
            }

            if !chunk.imports.is_empty() && include_imports {
                output.push_str(&format!(
                    "**Imports**: {} statements\n",
                    chunk.imports.len()
                ));
            }

            output.push_str("\n```\n");
            output.push_str(&chunk.content);
            output.push_str("\n```\n\n");
        }

        Ok(output)
    }

    /// Get statistics about code chunks in a repository
    pub async fn get_chunk_stats(&self, repo: &str) -> Result<String> {
        let repo_path = self.get_repo_path(repo)?;
        let root = self.owning_root(&repo_path).context("Unknown project")?;
        let (file_count, stats) = self.with_project_chunks(root, |chunks| chunks.stats())?;

        let mut output = String::new();
        output.push_str(&format!("# Chunk Statistics: `{}`\n\n", repo));
        output.push_str(&format!("**Files processed**: {}\n", file_count));
        output.push_str(&format!("**Total chunks**: {}\n", stats.total_chunks));
        output.push_str(&format!(
            "**Avg lines/chunk**: {:.1}\n",
            stats.avg_chunk_lines
        ));
        output.push_str(&format!("**Max chunk lines**: {}\n", stats.max_chunk_lines));
        output.push_str(&format!(
            "**Min chunk lines**: {}\n\n",
            stats.min_chunk_lines
        ));

        output.push_str("## Chunks by Type:\n\n");
        output.push_str("| Type | Count | Percentage |\n");
        output.push_str("|------|-------|------------|\n");

        let mut types: Vec<_> = stats.by_type.into_iter().collect();
        types.sort_by_key(|(_, count)| std::cmp::Reverse(*count));

        for (chunk_type, count) in types {
            let pct = if stats.total_chunks > 0 {
                count as f64 / stats.total_chunks as f64 * 100.0
            } else {
                0.0
            };
            output.push_str(&format!("| {} | {} | {:.1}% |\n", chunk_type, count, pct));
        }

        Ok(output)
    }

    /// Get statistics about the embedding index
    pub async fn get_embedding_stats(&self) -> Result<String> {
        let mut doc_count = 0;
        let mut total_docs = 0;
        let mut vocab_size = 0;
        let mut dimension = 0;
        for engine in self.embedding_engines.iter() {
            let (stats, count) = engine.stats();
            doc_count += count;
            total_docs += stats.total_docs;
            vocab_size += stats.vocab_size;
            dimension = stats.dimension;
        }
        let search_stats = self.search_stats(None);

        let mut output = String::new();
        output.push_str("# Embedding & Search Index Statistics\n\n");

        output.push_str("## TF-IDF Embeddings\n\n");
        output.push_str(&format!("- **Documents indexed**: {}\n", doc_count));
        output.push_str(&format!("- **Total docs in IDF**: {}\n", total_docs));
        output.push_str(&format!("- **Vocabulary size**: {}\n", vocab_size));
        output.push_str(&format!("- **Embedding dimension**: {}\n", dimension));

        output.push_str("\n## BM25 Search Index\n\n");
        output.push_str(&format!(
            "- **Documents indexed**: {}\n",
            search_stats.total_documents
        ));
        output.push_str(&format!(
            "- **Total terms**: {}\n",
            search_stats.total_terms
        ));
        output.push_str(&format!(
            "- **Avg doc length**: {:.1} tokens\n",
            search_stats.avg_doc_length
        ));

        output.push_str("\n## Document Types:\n\n");
        output.push_str("| Type | Count |\n");
        output.push_str("|------|-------|\n");
        for (doc_type, count) in &search_stats.doc_types {
            output.push_str(&format!("| {:?} | {} |\n", doc_type, count));
        }

        Ok(output)
    }

    // Phase 3: Taint Analysis & Security Tools

    /// Find injection vulnerabilities using taint analysis
    pub async fn find_injection_vulnerabilities(
        &self,
        repo_name: &str,
        path: Option<&str>,
        exclude_tests: Option<bool>,
        vuln_types: &[String],
    ) -> Result<String> {
        Ok(self
            .injection_report(repo_name, path, exclude_tests, vuln_types)?
            .output)
    }

    fn injection_report(
        &self,
        repo_name: &str,
        path: Option<&str>,
        exclude_tests: Option<bool>,
        vuln_types: &[String],
    ) -> Result<ScanReport> {
        let mut all_results = Vec::new();
        let include_all = vuln_types.iter().any(|kind| kind == "all") || vuln_types.is_empty();
        let (files_analyzed, coverage) = self.visit_security_sources(
            repo_name,
            path,
            exclude_tests.unwrap_or(true),
            is_taint_scannable,
            |file, content| all_results.push(crate::taint::analyze_code(content, file)),
        )?;

        // Filter and aggregate results
        let mut output = String::new();
        output.push_str(&format!(
            "# Injection Vulnerability Analysis: {}\n\n",
            repo_name
        ));

        // Collect all vulnerabilities first
        let mut all_vulns: Vec<crate::taint::TaintFlow> = Vec::new();

        for result in &all_results {
            for vuln in &result.vulnerabilities {
                if let Some(ref vuln_kind) = vuln.vulnerability {
                    let type_key = match vuln_kind {
                        crate::taint::VulnerabilityKind::SqlInjection => "sql",
                        crate::taint::VulnerabilityKind::Xss => "xss",
                        crate::taint::VulnerabilityKind::CommandInjection => "command",
                        crate::taint::VulnerabilityKind::PathTraversal => "path",
                        _ => "other",
                    };

                    if include_all || vuln_types.iter().any(|t| t == type_key) {
                        all_vulns.push(vuln.clone());
                    }
                }
            }
        }

        // Sort by severity (highest first) then by confidence
        all_vulns.sort_by(|a, b| {
            let sev_a = a.severity.unwrap_or(crate::taint::Severity::Low);
            let sev_b = b.severity.unwrap_or(crate::taint::Severity::Low);
            sev_b
                .cmp(&sev_a)
                .then_with(|| b.confidence.cmp(&a.confidence))
        });

        let highest = all_vulns
            .iter()
            .map(|v| v.severity.unwrap_or(crate::taint::Severity::Low))
            .max();
        let total_vulns = all_vulns.len();

        // Apply pagination to prevent overwhelming responses
        const MAX_FINDINGS_PER_REQUEST: usize = 50;
        let findings_to_show = if total_vulns > MAX_FINDINGS_PER_REQUEST {
            info!(
                "Limiting output to top {} of {} findings (sorted by severity)",
                MAX_FINDINGS_PER_REQUEST, total_vulns
            );
            &all_vulns[..MAX_FINDINGS_PER_REQUEST]
        } else {
            &all_vulns[..]
        };

        // Aggregate by type
        let mut by_type: std::collections::HashMap<String, Vec<crate::taint::TaintFlow>> =
            std::collections::HashMap::new();

        for vuln in findings_to_show {
            if let Some(ref vuln_kind) = vuln.vulnerability {
                let type_name = vuln_kind.display_name().to_string();
                by_type.entry(type_name).or_default().push(vuln.clone());
            }
        }

        // Summary
        output.push_str("## Summary\n\n");
        output.push_str(&format!("- **Files Analyzed**: {}\n", files_analyzed));
        output.push_str(&format!("- **Vulnerabilities Found**: {}\n", total_vulns));

        if total_vulns > MAX_FINDINGS_PER_REQUEST {
            output.push_str(&format!(
                "- **⚠️ Results Truncated**: Showing top {} most severe findings (sorted by severity and confidence)\n",
                MAX_FINDINGS_PER_REQUEST
            ));
            output.push_str("- **Note**: Many findings may be false positives. Focus on high-severity issues first.\n");
        }
        output.push('\n');

        output.push_str(&coverage);
        if total_vulns == 0 {
            output.push_str("No injection vulnerabilities detected.\n");
            return Ok(ScanReport {
                output,
                highest,
                complete: coverage.is_empty(),
            });
        }

        // By type breakdown
        output.push_str("## Vulnerabilities by Type\n\n");
        for (type_name, vulns) in &by_type {
            output.push_str(&format!("### {} ({})\n\n", type_name, vulns.len()));

            for vuln in vulns {
                let severity_icon = match vuln.severity {
                    Some(crate::taint::Severity::Critical) => "🔴",
                    Some(crate::taint::Severity::High) => "🟠",
                    Some(crate::taint::Severity::Medium) => "🟡",
                    Some(crate::taint::Severity::Low) => "🔵",
                    _ => "⚪",
                };

                output.push_str(&format!(
                    "{} **{}:{} → {}:{}**\n",
                    severity_icon,
                    vuln.source.file_path,
                    vuln.source.line,
                    vuln.sink.file_path,
                    vuln.sink.line
                ));
                output.push_str(&format!("  - Source: `{}`\n", vuln.source.code));
                output.push_str(&format!("  - Sink: `{}`\n", vuln.sink.code));

                if let Some(ref vk) = vuln.vulnerability {
                    if let Some(cwe) = vk.cwe_id() {
                        output.push_str(&format!("  - CWE: {}\n", cwe));
                    }
                }
                output.push('\n');
            }
        }

        Ok(ScanReport {
            output,
            highest,
            complete: coverage.is_empty(),
        })
    }

    /// Trace taint flow from a specific source location
    pub async fn trace_taint(&self, repo_name: &str, path: &str, line: usize) -> Result<String> {
        let repo_path = self.get_repo_path(repo_name)?;
        let full_path = validate_path(&repo_path, path)?;

        let content = std::fs::read_to_string(&full_path)
            .with_context(|| format!("Could not read source: {path}"))?;

        let result = crate::taint::analyze_code(&content, path);

        let mut output = String::new();
        output.push_str(&format!("# Taint Trace: {}:{}\n\n", path, line));

        // Find flows that start near this line
        let relevant_flows: Vec<_> = result
            .flows
            .iter()
            .filter(|f| f.source.line == line || (f.source.line as i64 - line as i64).abs() <= 3)
            .collect();

        if relevant_flows.is_empty() {
            output.push_str(&format!(
                "No taint sources found at or near line {}.\n\n",
                line
            ));

            // Show nearby sources
            if !result.sources.is_empty() {
                output.push_str("## Nearby Taint Sources\n\n");
                for source in result.sources.iter().take(5) {
                    output.push_str(&format!(
                        "- Line {}: `{}` ({})\n",
                        source.line,
                        source.variable,
                        source.kind.display_name()
                    ));
                }
            }
            return Ok(output);
        }

        output.push_str(&format!(
            "Found {} taint flows from this location:\n\n",
            relevant_flows.len()
        ));

        for (i, flow) in relevant_flows.iter().enumerate() {
            output.push_str(&format!("## Flow {}\n\n", i + 1));
            output.push_str(&flow.to_markdown());
            output.push_str("\n---\n\n");
        }

        Ok(output)
    }

    /// Get all taint sources in a repository or file
    pub async fn get_taint_sources(
        &self,
        repo_name: &str,
        path: Option<&str>,
        exclude_tests: Option<bool>,
        source_types: &[String],
    ) -> Result<String> {
        let include_all = source_types.iter().any(|kind| kind == "all") || source_types.is_empty();
        let mut all_sources = Vec::new();
        let (_, coverage) = self.visit_security_sources(
            repo_name,
            path,
            exclude_tests.unwrap_or(true),
            is_taint_scannable,
            |file, content| {
                let result = crate::taint::analyze_code(content, file);
                for source in result.sources {
                    // Filter by type
                    let type_match = match &source.kind {
                        crate::taint::SourceKind::UserInput { .. } => {
                            source_types.contains(&"user_input".to_string())
                        }
                        crate::taint::SourceKind::FileRead => {
                            source_types.contains(&"file_read".to_string())
                        }
                        crate::taint::SourceKind::DatabaseQuery => {
                            source_types.contains(&"database".to_string())
                        }
                        crate::taint::SourceKind::Environment => {
                            source_types.contains(&"environment".to_string())
                        }
                        crate::taint::SourceKind::Network => {
                            source_types.contains(&"network".to_string())
                        }
                        _ => true,
                    };

                    if include_all || type_match {
                        all_sources.push(source);
                    }
                }
            },
        )?;
        let mut output = String::new();
        output.push_str(&format!("# Taint Sources: {}\n\n", repo_name));
        output.push_str(&format!(
            "**Total sources found**: {}\n\n",
            all_sources.len()
        ));

        output.push_str(&coverage);
        if all_sources.is_empty() {
            output.push_str("No taint sources found matching the criteria.\n");
            return Ok(output);
        }

        // Group by type
        let mut by_type: std::collections::HashMap<String, Vec<&crate::taint::TaintSource>> =
            std::collections::HashMap::new();
        for source in &all_sources {
            let type_name = source.kind.display_name();
            by_type.entry(type_name).or_default().push(source);
        }

        for (type_name, sources) in &by_type {
            output.push_str(&format!("## {} ({})\n\n", type_name, sources.len()));
            output.push_str("| File | Line | Variable | Code |\n");
            output.push_str("|------|------|----------|------|\n");

            for source in sources {
                let code_preview: String = source.code.chars().take(50).collect();
                output.push_str(&format!(
                    "| `{}` | {} | `{}` | `{}` |\n",
                    source.file_path, source.line, source.variable, code_preview
                ));
            }
            output.push('\n');
        }

        Ok(output)
    }

    /// Get a comprehensive security summary for a repository
    ///
    /// Results are cached for performance. Cache is invalidated when files change.
    pub async fn get_security_summary(
        &self,
        repo_name: &str,
        exclude_tests: Option<bool>,
    ) -> Result<String> {
        let exclude_tests = exclude_tests.unwrap_or(true);

        // Build cache key with discriminator for exclude_tests option
        let cache_key = AnalysisCacheKey::with_discriminator(
            repo_name,
            "security_summary",
            format!("exclude_tests={}", exclude_tests),
        );

        // Compute repo hash for invalidation
        let repo_hash = self.project_generation(repo_name).to_string();

        // Check cache first
        if self.options.cache_enabled {
            if let Some(cached) = self
                .analysis_cache
                .get_if_hash_matches(&cache_key, &repo_hash)
            {
                return Ok(cached);
            }
        }

        let mut total_sources = 0;
        let mut total_sinks = 0;
        let mut total_vulns = 0;
        let mut total_sanitized = 0;

        let mut vuln_by_severity: std::collections::HashMap<crate::taint::Severity, usize> =
            std::collections::HashMap::new();
        let mut vuln_by_type: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();

        let (total_files, coverage) = self.visit_security_sources(
            repo_name,
            None,
            exclude_tests,
            is_taint_scannable,
            |file, content| {
                let result = crate::taint::analyze_code(content, file);
                total_sources += result.sources.len();
                total_sinks += result.sinks.len();

                for flow in &result.flows {
                    if flow.is_sanitized {
                        total_sanitized += 1;
                    } else if flow.vulnerability.is_some() {
                        total_vulns += 1;

                        if let Some(sev) = flow.severity {
                            *vuln_by_severity.entry(sev).or_insert(0) += 1;
                        }

                        if let Some(ref vuln_kind) = flow.vulnerability {
                            *vuln_by_type
                                .entry(vuln_kind.display_name().to_string())
                                .or_insert(0) += 1;
                        }
                    }
                }
            },
        )?;

        let mut output = String::new();
        output.push_str(&format!("# Security Summary: {}\n\n", repo_name));

        output.push_str(&coverage);
        // Risk assessment
        let risk_level = if !coverage.is_empty() {
            "INCOMPLETE"
        } else if vuln_by_severity
            .get(&crate::taint::Severity::Critical)
            .unwrap_or(&0)
            > &0
        {
            "🔴 CRITICAL"
        } else if vuln_by_severity
            .get(&crate::taint::Severity::High)
            .unwrap_or(&0)
            > &0
        {
            "🟠 HIGH"
        } else if total_vulns > 0 {
            "🟡 MEDIUM"
        } else {
            "🟢 LOW"
        };

        output.push_str(&format!("## Risk Level: {}\n\n", risk_level));

        // Statistics
        output.push_str("## Analysis Statistics\n\n");
        output.push_str(&format!("- **Files Analyzed**: {}\n", total_files));
        output.push_str(&format!("- **Taint Sources**: {}\n", total_sources));
        output.push_str(&format!("- **Taint Sinks**: {}\n", total_sinks));
        output.push_str(&format!("- **Vulnerabilities Found**: {}\n", total_vulns));
        output.push_str(&format!("- **Sanitized Flows**: {}\n\n", total_sanitized));

        // Vulnerability breakdown by severity
        if total_vulns > 0 {
            output.push_str("## Vulnerabilities by Severity\n\n");
            for sev in [
                crate::taint::Severity::Critical,
                crate::taint::Severity::High,
                crate::taint::Severity::Medium,
                crate::taint::Severity::Low,
            ] {
                let count = vuln_by_severity.get(&sev).unwrap_or(&0);
                if *count > 0 {
                    let icon = match sev {
                        crate::taint::Severity::Critical => "🔴",
                        crate::taint::Severity::High => "🟠",
                        crate::taint::Severity::Medium => "🟡",
                        crate::taint::Severity::Low => "🔵",
                        crate::taint::Severity::Info => "⚪",
                    };
                    output.push_str(&format!("- {} {:?}: {}\n", icon, sev, count));
                }
            }
            output.push('\n');

            // Vulnerability breakdown by type
            output.push_str("## Vulnerabilities by Type\n\n");
            output.push_str("| Type | Count |\n");
            output.push_str("|------|-------|\n");
            for (vuln_type, count) in &vuln_by_type {
                output.push_str(&format!("| {} | {} |\n", vuln_type, count));
            }
            output.push('\n');

            // Recommendations
            output.push_str("## Recommendations\n\n");
            if vuln_by_type.contains_key("SQL Injection") {
                output.push_str(
                    "- **SQL Injection**: Use parameterized queries or prepared statements\n",
                );
            }
            if vuln_by_type.contains_key("Cross-Site Scripting (XSS)") {
                output.push_str(
                    "- **XSS**: Sanitize user input and use proper encoding for HTML output\n",
                );
            }
            if vuln_by_type.contains_key("Command Injection") {
                output.push_str("- **Command Injection**: Avoid shell execution or use strict input validation\n");
            }
            if vuln_by_type.contains_key("Path Traversal") {
                output.push_str("- **Path Traversal**: Validate file paths and use basename/realpath functions\n");
            }
        } else {
            output.push_str("## No vulnerabilities detected\n\n");
            output.push_str("Taint analysis found no vulnerabilities in the scanned sources.\n");
        }

        // Cache the result for future requests
        if self.options.cache_enabled && coverage.is_empty() {
            self.analysis_cache
                .insert_with_hash(cache_key, output.clone(), Some(repo_hash));
        }

        Ok(output)
    }

    // ========================================================================
    // Phase 4: Security Rules Engine
    // ========================================================================

    /// Scan repository for security issues using the security rules engine
    ///
    /// Phase C2: Added `max_findings` and `offset` parameters for pagination.
    /// This helps bound output size for large codebases.
    ///
    /// Results are cached when no pagination is used (offset=None, max_findings=None).
    pub async fn scan_security(
        &self,
        repo_name: &str,
        opts: SecurityScanOptions<'_>,
    ) -> Result<String> {
        let SecurityScanOptions {
            path,
            severity_threshold,
            ruleset,
            max_findings,
            offset,
            exclude_tests,
        } = opts;
        let exclude_tests = exclude_tests.unwrap_or(true);
        // Only cache when no pagination is used
        let use_cache = self.options.cache_enabled && offset.is_none() && max_findings.is_none();

        // Build cache key with all parameters that affect output
        let cache_key = if use_cache {
            Some(AnalysisCacheKey::with_discriminator(
                repo_name,
                "scan_security",
                format!(
                    "path={:?},severity={:?},ruleset={:?},exclude_tests={}",
                    path, severity_threshold, ruleset, exclude_tests
                ),
            ))
        } else {
            None
        };

        // Compute repo hash for invalidation
        let repo_hash = if use_cache {
            Some(self.project_generation(repo_name).to_string())
        } else {
            None
        };

        // Check cache first (only for non-paginated requests)
        if let (Some(ref key), Some(ref hash)) = (&cache_key, &repo_hash) {
            if let Some(cached) = self.analysis_cache.get_if_hash_matches(key, hash) {
                return Ok(cached);
            }
        }

        let report = self.security_report(repo_name, &opts)?;
        if report.complete {
            if let (Some(key), Some(hash)) = (cache_key, repo_hash) {
                self.analysis_cache
                    .insert_with_hash(key, report.output.clone(), Some(hash));
            }
        }
        Ok(report.output)
    }

    fn visit_security_sources(
        &self,
        repo: &str,
        path: Option<&str>,
        exclude_tests: bool,
        eligible: fn(&str) -> bool,
        mut visit: impl FnMut(&str, &str),
    ) -> Result<(usize, String)> {
        use crate::security_rules::{
            is_security_exemplar_file, is_test_file, strip_inline_test_code,
        };
        let root = self.get_repo_path(repo)?;
        let owner = self.owning_root(&root).context("Unknown project")?;
        let prefix = root.strip_prefix(owner)?;
        let key = self.repo_key(owner);
        let metadata = self
            .repos
            .get(&key)
            .ok_or_else(|| anyhow!("Project has no published index: {repo}"))?;
        let filter = path
            .map(Path::new)
            .map(|p| p.strip_prefix(&root).unwrap_or(p));
        let in_scope = |relative: &Path, file: &str| {
            if !eligible(file) || filter.is_some_and(|filter| !relative.starts_with(filter)) {
                return false;
            }
            let project_path = if prefix.as_os_str().is_empty() {
                std::borrow::Cow::Borrowed(file)
            } else {
                std::borrow::Cow::Owned(prefix.join(relative).to_string_lossy().replace('\\', "/"))
            };
            !(exclude_tests && is_test_file(&project_path)
                || is_security_exemplar_file(&project_path))
        };
        let mut coverage = String::new();
        if metadata.truncated {
            coverage.push_str("Coverage incomplete: indexed-file limit reached.\n");
        }
        if let Some(error) = &metadata.last_refresh_error {
            coverage.push_str(&format!(
                "Coverage incomplete: last refresh failed: {error}\n"
            ));
        }
        for path in metadata
            .skipped_files
            .iter()
            .filter_map(|p| p.strip_prefix(prefix).ok())
        {
            let file = path.to_string_lossy().replace('\\', "/");
            if in_scope(path, &file) {
                coverage.push_str(&format!(
                    "Coverage incomplete: could not index source `{file}`.\n"
                ));
            }
        }
        drop(metadata);
        let mut count = 0;
        self.for_each_indexed_file(&root, |relative, content| {
            let file = relative.to_string_lossy().replace('\\', "/");
            if in_scope(relative, &file) {
                count += 1;
                let source = if exclude_tests {
                    strip_inline_test_code(&file, content)
                } else {
                    std::borrow::Cow::Borrowed(content)
                };
                visit(&file, &source);
            }
        });
        if count == 0 {
            coverage.push_str(
                "Coverage incomplete: no eligible source files in the requested scope.\n",
            );
        }
        Ok((count, coverage))
    }

    fn security_language(&self, file: &str) -> &str {
        match self.parser.language_for_path(Path::new(file)) {
            Some("tsx") => "typescript",
            Some(language) => language,
            None => "unknown",
        }
    }

    fn security_report(
        &self,
        repo_name: &str,
        opts: &SecurityScanOptions<'_>,
    ) -> Result<ScanReport> {
        let exclude_tests = opts.exclude_tests.unwrap_or(true);
        let min_severity = parse_severity_threshold(opts.severity_threshold);
        let ruleset_tags: Option<Vec<&str>> =
            opts.ruleset.map(|s| s.split(',').map(str::trim).collect());
        let mut findings = Vec::new();
        let (file_count, coverage) = self.visit_security_sources(
            repo_name,
            opts.path,
            exclude_tests,
            |_| true,
            |file, content| {
                let language = self.security_language(file);
                let matches = match &ruleset_tags {
                    Some(tags) => self
                        .security_engine
                        .scan_with_tags(content, file, language, tags),
                    None => self.security_engine.scan(content, file, language),
                };
                findings.extend(matches.into_iter().filter(|f| f.severity >= min_severity));
            },
        )?;
        let highest = findings.iter().map(|f| f.severity).max();
        let offset = opts.offset;
        let max_findings = opts.max_findings;
        findings.sort_by_key(|finding| std::cmp::Reverse(finding.severity));

        // Phase C2: Apply pagination (offset and limit)
        let total_findings = findings.len();
        let offset = offset.unwrap_or(0);
        let findings = if offset > 0 || max_findings.is_some() {
            let start = offset.min(findings.len());
            let end = match max_findings {
                Some(limit) => start.saturating_add(limit).min(findings.len()),
                None => findings.len(),
            };
            findings[start..end].to_vec()
        } else {
            findings
        };
        let truncated = findings.len() < total_findings;

        // Build output
        let mut output = format!("# Security Scan: {}\n\n", repo_name);
        output.push_str(&format!("**Files Scanned**: {}\n", file_count));
        output.push_str(&format!(
            "**Test Files**: {}\n",
            if exclude_tests {
                "excluded"
            } else {
                "included"
            }
        ));
        if let Some(ref tags) = ruleset_tags {
            output.push_str(&format!("**Ruleset Filter**: {}\n", tags.join(", ")));
        }

        // Phase C2: Show pagination info
        if truncated {
            output.push_str(&format!(
                "**Findings**: {} (showing {} of {}, offset: {})\n\n",
                findings.len(),
                findings.len(),
                total_findings,
                offset
            ));
        } else {
            output.push_str(&format!("**Findings**: {}\n\n", findings.len()));
        }

        if findings.is_empty() {
            if truncated && offset >= total_findings {
                output.push_str(&format!(
                    "Offset {} exceeds total findings {}. Try a smaller offset.\n",
                    offset, total_findings
                ));
            } else {
                output.push_str("No security issues found above the severity threshold.\n");
            }
        } else {
            output.push_str(&format_findings_by_severity(&findings));

            // Phase C2: Add pagination hint
            if truncated {
                output.push_str(&format!(
                    "\n---\n*Results truncated. Use `offset: {}` to see more findings.*\n",
                    offset + findings.len()
                ));
            }
        }

        output.push_str(&coverage);
        Ok(ScanReport {
            output,
            highest,
            complete: coverage.is_empty(),
        })
    }

    /// Scan for OWASP Top 10 vulnerabilities
    pub async fn check_owasp_top10(
        &self,
        repo_name: &str,
        path: Option<&str>,
        exclude_tests: Option<bool>,
    ) -> Result<String> {
        let mut findings = Vec::new();
        let (file_count, coverage) = self.visit_security_sources(
            repo_name,
            path,
            exclude_tests.unwrap_or(true),
            |_| true,
            |file, content| {
                findings.extend(self.security_engine.scan_owasp_top10(
                    content,
                    file,
                    self.security_language(file),
                ));
            },
        )?;
        findings.sort_by_key(|finding| std::cmp::Reverse(finding.severity));

        let mut output = format!("# OWASP Top 10 2021 Scan: {}\n\n", repo_name);
        output.push_str(&format!("**Files Scanned**: {}\n", file_count));
        output.push_str(&format!("**Findings**: {}\n\n", findings.len()));

        if findings.is_empty() {
            output.push_str("No OWASP Top 10 issues detected.\n");
        } else {
            output.push_str(&format_findings_by_category(
                &findings,
                OWASP_TOP10_CATEGORIES,
                |f| &f.owasp,
            ));
        }

        output.push_str(&coverage);
        Ok(output)
    }

    /// Scan for CWE Top 25 vulnerabilities
    pub async fn check_cwe_top25(
        &self,
        repo_name: &str,
        path: Option<&str>,
        exclude_tests: Option<bool>,
    ) -> Result<String> {
        let mut findings = Vec::new();
        let (file_count, coverage) = self.visit_security_sources(
            repo_name,
            path,
            exclude_tests.unwrap_or(true),
            |_| true,
            |file, content| {
                findings.extend(self.security_engine.scan_cwe_top25(
                    content,
                    file,
                    self.security_language(file),
                ));
            },
        )?;
        findings.sort_by_key(|finding| std::cmp::Reverse(finding.severity));

        let mut output = format!("# CWE Top 25 Scan: {}\n\n", repo_name);
        output.push_str(&format!("**Files Scanned**: {}\n", file_count));
        output.push_str(&format!("**Findings**: {}\n\n", findings.len()));

        if findings.is_empty() {
            output.push_str("No CWE Top 25 issues detected.\n");
        } else {
            output.push_str(&format_findings_by_category(
                &findings,
                CWE_TOP25_TYPES,
                |f| &f.cwe,
            ));
        }

        output.push_str(&coverage);
        Ok(output)
    }

    /// Get explanation of a vulnerability type
    pub async fn explain_vulnerability(
        &self,
        rule_id: Option<&str>,
        cwe: Option<&str>,
    ) -> Result<String> {
        let engine = &self.security_engine;
        let mut output = String::new();

        // Look up by rule ID first
        if let Some(id) = rule_id {
            if let Some(explanation) = engine.explain_vulnerability(id) {
                output.push_str(&format!("# {}\n\n", explanation.name));
                output.push_str(&format!("**Rule ID**: {}\n", explanation.rule_id));
                output.push_str(&format!("**Severity**: {:?}\n\n", explanation.severity));

                if !explanation.cwe.is_empty() {
                    output.push_str("**CWE IDs**: ");
                    output.push_str(&explanation.cwe.join(", "));
                    output.push_str("\n\n");
                }

                if !explanation.owasp.is_empty() {
                    output.push_str("**OWASP Categories**: ");
                    output.push_str(&explanation.owasp.join(", "));
                    output.push_str("\n\n");
                }

                output.push_str("## Description\n\n");
                output.push_str(&explanation.description);
                output.push_str("\n\n");

                output.push_str("## Remediation\n\n");
                output.push_str(&explanation.remediation);
                output.push_str("\n\n");

                if !explanation.examples.is_empty() {
                    output.push_str("## Examples\n\n");
                    for example in &explanation.examples {
                        output.push_str(&format!("### {} Example\n\n", example.language));
                        output.push_str("**Vulnerable Code:**\n```\n");
                        output.push_str(&example.vulnerable);
                        output.push_str("\n```\n\n**Fixed Code:**\n```\n");
                        output.push_str(&example.fixed);
                        output.push_str("\n```\n\n");
                        output.push_str(&example.explanation);
                        output.push_str("\n\n");
                    }
                }

                if !explanation.references.is_empty() {
                    output.push_str("## References\n\n");
                    for ref_url in &explanation.references {
                        output.push_str(&format!("- {}\n", ref_url));
                    }
                }

                return Ok(output);
            }
        }

        // Look up by CWE
        if let Some(cwe_id) = cwe {
            // Find rules that match this CWE
            let matching_rules: Vec<_> = engine
                .get_rules()
                .into_iter()
                .filter(|r| r.cwe.iter().any(|c| c.contains(cwe_id)))
                .collect();

            if !matching_rules.is_empty() {
                output.push_str(&format!("# {} Vulnerabilities\n\n", cwe_id));

                // Add CWE reference
                let cwe_num = cwe_id.trim_start_matches("CWE-");
                output.push_str(&format!(
                    "**Reference**: https://cwe.mitre.org/data/definitions/{}.html\n\n",
                    cwe_num
                ));

                output.push_str("## Related Rules\n\n");
                for rule in &matching_rules {
                    output.push_str(&format!("### {} - {}\n\n", rule.id, rule.name));
                    output.push_str(&format!("**Severity**: {:?}\n\n", rule.severity));
                    output.push_str(&format!("{}\n\n", rule.message));
                    output.push_str(&format!("**Remediation**: {}\n\n", rule.remediation));
                }

                return Ok(output);
            }
        }

        output.push_str("# Vulnerability Not Found\n\n");
        output.push_str("The specified vulnerability type was not found in the rules engine.\n\n");
        output.push_str("Try one of these common rule IDs:\n");
        output.push_str("- OWASP-A03-001 (SQL Injection)\n");
        output.push_str("- OWASP-A03-003 (XSS)\n");
        output.push_str("- OWASP-A07-001 (Hardcoded Credentials)\n");
        output.push_str("- CWE-787-001 (Buffer Overflow)\n\n");
        output.push_str("Or search by CWE ID (e.g., CWE-89, CWE-79).\n");

        Ok(output)
    }

    /// Suggest fixes for a security finding
    pub async fn suggest_fix(
        &self,
        repo_name: &str,
        path: &str,
        line: usize,
        rule_id: Option<&str>,
    ) -> Result<String> {
        let repo_path = self.get_repo_path(repo_name)?;
        let full_path = validate_path(&repo_path, path)?;
        let engine = &self.security_engine;

        // Get file content
        let content = std::fs::read_to_string(&full_path)
            .with_context(|| format!("Could not read source: {path}"))?;

        let file_str = full_path.to_string_lossy();
        let lang = detect_language_from_path(&file_str);

        // Scan the file
        let findings = engine.scan(&content, &file_str, &lang);

        // Find the finding at or near the specified line
        let finding = findings.iter().find(|f| {
            if let Some(rid) = rule_id {
                f.rule_id == rid && (f.line == line || (f.line <= line && f.end_line >= line))
            } else {
                f.line == line || (f.line <= line && f.end_line >= line)
            }
        });

        let mut output = String::new();

        if let Some(f) = finding {
            output.push_str(&format!("# Fix Suggestions for {}\n\n", f.rule_name));
            output.push_str(&format!("**Location**: {}:{}\n", path, f.line));
            output.push_str(&format!("**Rule**: {} - {}\n", f.rule_id, f.rule_name));
            output.push_str(&format!("**Severity**: {:?}\n\n", f.severity));

            output.push_str("## Issue\n\n");
            output.push_str(&f.message);
            output.push_str("\n\n");

            output.push_str("## Affected Code\n\n```\n");
            output.push_str(&f.snippet);
            output.push_str("\n```\n\n");

            // Get suggested fixes
            let fixes = engine.suggest_fix(f, &content);

            output.push_str("## Suggested Fixes\n\n");

            if fixes.is_empty() {
                output.push_str(&format!("**General Guidance**: {}\n", f.remediation));
            } else {
                for (i, fix) in fixes.iter().enumerate() {
                    output.push_str(&format!(
                        "### Option {} (Confidence: {:?})\n\n",
                        i + 1,
                        fix.confidence
                    ));
                    output.push_str(&fix.description);
                    output.push_str("\n\n");

                    if !fix.diff.is_empty() {
                        output.push_str("```diff\n");
                        output.push_str(&fix.diff);
                        output.push_str("\n```\n\n");
                    }
                }
            }

            // Add references
            if !f.cwe.is_empty() || !f.owasp.is_empty() {
                output.push_str("## References\n\n");
                for cwe in &f.cwe {
                    let cwe_num = cwe.trim_start_matches("CWE-");
                    output.push_str(&format!(
                        "- {}: https://cwe.mitre.org/data/definitions/{}.html\n",
                        cwe, cwe_num
                    ));
                }
                for owasp in &f.owasp {
                    output.push_str(&format!(
                        "- {}: https://owasp.org/Top10/{}\n",
                        owasp,
                        owasp.replace(":", "_")
                    ));
                }
            }
        } else {
            output.push_str("# No Finding at Specified Location\n\n");
            output.push_str(&format!(
                "No security finding found at {}:{}.\n\n",
                path, line
            ));

            if !findings.is_empty() {
                output.push_str("## Other findings in this file\n\n");
                for f in findings.iter().take(5) {
                    output.push_str(&format!(
                        "- Line {}: {} ({})\n",
                        f.line, f.rule_name, f.rule_id
                    ));
                }
            }
        }

        Ok(output)
    }

    // ========================================================================
    // Phase 5: Supply Chain Security
    // ========================================================================

    /// Generate Software Bill of Materials (SBOM) in CycloneDX or SPDX format
    ///
    /// Phase C1: Added `compact` parameter to output minified JSON (~25% smaller).
    pub async fn generate_sbom(
        &self,
        repo_name: &str,
        format: &str,
        compact: bool,
    ) -> Result<String> {
        use crate::supply_chain::{SbomFormat, SupplyChainAnalyzer};

        let repo_path = self.get_repo_path(repo_name)?;
        let analyzer = SupplyChainAnalyzer::new();

        // Get project name and version from manifest if available
        let (project_name, project_version) = self.get_project_info(&repo_path);

        let sbom_format = match format.to_lowercase().as_str() {
            "spdx" => SbomFormat::Spdx,
            "json" => SbomFormat::Json,
            _ => SbomFormat::CycloneDX,
        };

        match analyzer.generate_sbom(
            &repo_path,
            &project_name,
            &project_version,
            sbom_format,
            compact,
        ) {
            Ok(sbom) => {
                let mut output = String::new();
                output.push_str(&format!("# Software Bill of Materials: {}\n\n", repo_name));
                output.push_str(&format!("**Format**: {:?}\n", sbom_format));
                output.push_str(&format!(
                    "**Project**: {} v{}\n\n",
                    project_name, project_version
                ));
                if compact {
                    output.push_str("**Output**: Compact (minified)\n\n");
                }
                output.push_str("```json\n");
                output.push_str(&sbom);
                output.push_str("\n```\n");
                Ok(output)
            }
            Err(e) => Err(anyhow!("Failed to generate SBOM: {}", e)),
        }
    }

    /// Check dependencies for known vulnerabilities
    pub async fn check_dependencies(
        &self,
        repo_name: &str,
        severity_threshold: Option<&str>,
        include_dev: bool,
    ) -> Result<String> {
        use crate::supply_chain::{SupplyChainAnalyzer, VulnSeverity};

        let repo_path = self.get_repo_path(repo_name)?;
        let analyzer = SupplyChainAnalyzer::new();

        let min_severity = match severity_threshold {
            Some("critical") => VulnSeverity::Critical,
            Some("high") => VulnSeverity::High,
            Some("medium") => VulnSeverity::Medium,
            _ => VulnSeverity::Low,
        };

        let limits = self.limits;
        let inventory = tokio::task::spawn_blocking(move || {
            crate::supply_chain::osv::project_inventory(&repo_path, limits)
        })
        .await??;
        let deps = inventory.deps;

        // Filter dev dependencies if needed
        let deps: Vec<_> = if include_dev {
            deps
        } else {
            deps.into_iter().filter(|d| !d.dev_dependency).collect()
        };

        let mut scan = analyzer.check_advisories(&deps).await?;
        scan.skipped.extend(inventory.gaps);
        let queried = scan.queried;
        let coverage = scan.coverage();
        let vulns = scan.findings;

        // Filter by severity
        let vulns: Vec<_> = vulns
            .into_iter()
            .filter_map(|mut finding| {
                finding
                    .vulnerabilities
                    .retain(|v| v.severity >= min_severity || v.severity == VulnSeverity::Unknown);
                finding.risk_level = finding.vulnerabilities.iter().map(|v| v.severity).max()?;
                Some(finding)
            })
            .collect();

        let mut output = String::new();
        output.push_str(&format!(
            "# Dependency Vulnerability Scan: {}\n\n",
            repo_name
        ));
        output.push_str(&coverage);
        output.push_str(&format!("**Vulnerable Dependencies**: {}\n", vulns.len()));
        output.push_str(&format!("**Severity Threshold**: {:?}\n\n", min_severity));

        if queried == 0 {
            output.push_str("No exact package versions were checked.\n");
        } else if vulns.is_empty() {
            output.push_str(
                "No advisories at or above the severity threshold for the checked versions.\n",
            );
        } else {
            // Group by severity
            let critical: Vec<_> = vulns
                .iter()
                .filter(|v| v.risk_level == VulnSeverity::Critical)
                .collect();
            let high: Vec<_> = vulns
                .iter()
                .filter(|v| v.risk_level == VulnSeverity::High)
                .collect();
            let medium: Vec<_> = vulns
                .iter()
                .filter(|v| v.risk_level == VulnSeverity::Medium)
                .collect();
            let low: Vec<_> = vulns
                .iter()
                .filter(|v| v.risk_level == VulnSeverity::Low)
                .collect();

            for finding in vulns
                .iter()
                .filter(|v| v.risk_level == VulnSeverity::Unknown)
            {
                output.push_str("## Unrated advisory\n");
                output.push_str(&format_vuln_finding(finding));
            }
            if !critical.is_empty() {
                output.push_str(&format!("## 🔴 Critical ({})\n\n", critical.len()));
                for v in &critical {
                    output.push_str(&format_vuln_finding(v));
                }
            }

            if !high.is_empty() {
                output.push_str(&format!("## 🟠 High ({})\n\n", high.len()));
                for v in &high {
                    output.push_str(&format_vuln_finding(v));
                }
            }

            if !medium.is_empty() {
                output.push_str(&format!("## 🟡 Medium ({})\n\n", medium.len()));
                for v in &medium {
                    output.push_str(&format_vuln_finding(v));
                }
            }

            if !low.is_empty() {
                output.push_str(&format!("## 🔵 Low ({})\n\n", low.len()));
                for v in &low {
                    output.push_str(&format_vuln_finding(v));
                }
            }
        }

        Ok(output)
    }

    /// Check license compliance for dependencies
    pub async fn check_licenses(
        &self,
        repo_name: &str,
        project_license: Option<&str>,
        fail_on_copyleft: bool,
    ) -> Result<String> {
        use crate::supply_chain::SupplyChainAnalyzer;

        let repo_path = self.get_repo_path(repo_name)?;
        let analyzer = SupplyChainAnalyzer::new();

        let deps = match analyzer.parse_dependencies(&repo_path) {
            Ok(d) => d,
            Err(e) => return Err(anyhow!("Failed to parse dependencies: {}", e)),
        };

        let report = analyzer.check_licenses(&deps, project_license);

        let mut output = String::new();
        output.push_str(&format!("# License Compliance Report: {}\n\n", repo_name));

        if let Some(lic) = project_license {
            output.push_str(&format!("**Project License**: {}\n", lic));
        }
        output.push_str(&format!("**Dependencies Analyzed**: {}\n\n", deps.len()));
        output.push_str(&format!("{}\n\n", report.summary));

        // License distribution
        output.push_str("## License Distribution\n\n");
        output.push_str("| License | Count | Dependencies |\n");
        output.push_str("|---------|-------|-------------|\n");

        let mut sorted_licenses: Vec<_> = report.dependencies_by_license.iter().collect();
        sorted_licenses.sort_by_key(|(_, dep_list)| std::cmp::Reverse(dep_list.len()));

        for (license, dep_list) in sorted_licenses.iter().take(15) {
            let deps_preview: String = dep_list
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            let suffix = if dep_list.len() > 3 {
                format!(" +{} more", dep_list.len() - 3)
            } else {
                String::new()
            };
            output.push_str(&format!(
                "| {} | {} | {}{} |\n",
                license,
                dep_list.len(),
                deps_preview,
                suffix
            ));
        }
        output.push('\n');

        // Categorization
        output.push_str("## License Categories\n\n");
        output.push_str(&format!(
            "- **Permissive**: {} packages\n",
            report.permissive_deps.len()
        ));
        output.push_str(&format!(
            "- **Copyleft**: {} packages\n",
            report.copyleft_deps.len()
        ));
        output.push_str(&format!(
            "- **Unknown**: {} packages\n\n",
            report.unknown_license_deps.len()
        ));

        // Issues
        if !report.issues.is_empty() {
            output.push_str("## License Issues\n\n");

            let copyleft_issues: Vec<_> = report
                .issues
                .iter()
                .filter(|i| i.issue_type == crate::supply_chain::LicenseIssueType::Copyleft)
                .collect();
            let unknown_issues: Vec<_> = report
                .issues
                .iter()
                .filter(|i| {
                    i.issue_type == crate::supply_chain::LicenseIssueType::Unknown
                        || i.issue_type == crate::supply_chain::LicenseIssueType::NoLicense
                })
                .collect();

            if !copyleft_issues.is_empty() && fail_on_copyleft {
                output.push_str("### ⚠️ Copyleft License Warnings\n\n");
                for issue in &copyleft_issues {
                    output.push_str(&format!(
                        "- **{}**: {} ({})\n",
                        issue.dependency, issue.license, issue.message
                    ));
                    output.push_str(&format!("  - *Recommendation*: {}\n", issue.recommendation));
                }
                output.push('\n');
            }

            if !unknown_issues.is_empty() {
                output.push_str("### ⚠️ Unknown/Missing Licenses\n\n");
                for issue in &unknown_issues {
                    output.push_str(&format!("- **{}**: {}\n", issue.dependency, issue.message));
                }
                output.push('\n');
            }
        } else {
            output.push_str("No license compliance issues detected.\n");
        }

        // Copyleft dependencies list
        if !report.copyleft_deps.is_empty() {
            output.push_str("## Copyleft Dependencies\n\n");
            output.push_str("These dependencies may have viral licensing requirements:\n\n");
            for dep in &report.copyleft_deps {
                output.push_str(&format!("- {}\n", dep));
            }
            output.push('\n');
        }

        Ok(output)
    }

    /// Find safe upgrade paths for vulnerable dependencies
    pub async fn find_upgrade_path(
        &self,
        repo_name: &str,
        dependency: Option<&str>,
    ) -> Result<String> {
        use crate::supply_chain::SupplyChainAnalyzer;

        let repo_path = self.get_repo_path(repo_name)?;
        let analyzer = SupplyChainAnalyzer::new();

        let limits = self.limits;
        let inventory = tokio::task::spawn_blocking(move || {
            crate::supply_chain::osv::project_inventory(&repo_path, limits)
        })
        .await??;
        let deps = inventory.deps;

        // Filter to specific dependency if requested
        let deps: Vec<_> = if let Some(dep_name) = dependency {
            deps.into_iter().filter(|d| d.name == dep_name).collect()
        } else {
            deps
        };

        let mut scan = crate::supply_chain::osv::upgrades(&deps).await?;
        scan.skipped.extend(inventory.gaps);
        let summary = scan.upgrade_summary();
        let coverage = scan.coverage();
        let vulns: Vec<_> = scan
            .findings
            .into_iter()
            .filter(|finding| finding.upgrade_to.is_some())
            .collect();
        let upgrades = analyzer.find_upgrade_path(&vulns);

        let mut output = String::new();
        output.push_str(&format!("# Upgrade Recommendations: {}\n\n", repo_name));

        if let Some(dep) = dependency {
            output.push_str(&format!("**Dependency**: {}\n\n", dep));
        }

        output.push_str(&coverage);
        output.push_str(&summary);
        if !upgrades.is_empty() {
            output.push_str(&format!("**Upgrades Recommended**: {}\n\n", upgrades.len()));

            output.push_str(
                "| Dependency | Current | Recommended | Breaking | Vulnerabilities Fixed |\n",
            );
            output.push_str(
                "|------------|---------|-------------|----------|----------------------|\n",
            );

            for upgrade in &upgrades {
                let breaking = if upgrade.breaking_changes {
                    "⚠️ Yes"
                } else {
                    "No"
                };
                let fixed = upgrade.vulnerabilities_fixed.join(", ");
                output.push_str(&format!(
                    "| {} | {} | {} | {} | {} |\n",
                    upgrade.dependency,
                    upgrade.current_version,
                    upgrade.recommended_version,
                    breaking,
                    fixed
                ));
            }
            output.push('\n');

            // Detailed recommendations
            output.push_str("## Detailed Recommendations\n\n");
            for upgrade in &upgrades {
                output.push_str(&format!("### {}\n\n", upgrade.dependency));
                output.push_str(&format!("- **Current**: {}\n", upgrade.current_version));
                output.push_str(&format!(
                    "- **Recommended**: {}\n",
                    upgrade.recommended_version
                ));
                output.push_str(&format!("- **Reason**: {:?}\n", upgrade.reason));

                if upgrade.breaking_changes {
                    output.push_str(
                        "- **⚠️ Breaking Changes Expected**: Review changelog before upgrading\n",
                    );
                }

                if !upgrade.vulnerabilities_fixed.is_empty() {
                    output.push_str("- **Fixes**:\n");
                    for vuln_id in &upgrade.vulnerabilities_fixed {
                        output.push_str(&format!("  - {}\n", vuln_id));
                    }
                }
                output.push('\n');
            }
        }

        Ok(output)
    }

    /// Helper: Get project name and version from manifest files
    fn get_project_info(&self, repo_path: &std::path::Path) -> (String, String) {
        // Try Cargo.toml
        let cargo_toml = repo_path.join("Cargo.toml");
        if cargo_toml.exists() {
            if let Ok(content) = std::fs::read_to_string(&cargo_toml) {
                if let Ok(parsed) = toml::from_str::<toml::Value>(&content) {
                    let name = parsed
                        .get("package")
                        .and_then(|p| p.get("name"))
                        .and_then(|n| n.as_str())
                        .unwrap_or("unknown")
                        .to_string();
                    let version = parsed
                        .get("package")
                        .and_then(|p| p.get("version"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("0.0.0")
                        .to_string();
                    return (name, version);
                }
            }
        }

        // Try package.json
        let package_json = repo_path.join("package.json");
        if package_json.exists() {
            if let Ok(content) = std::fs::read_to_string(&package_json) {
                if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&content) {
                    let name = parsed
                        .get("name")
                        .and_then(|n| n.as_str())
                        .unwrap_or("unknown")
                        .to_string();
                    let version = parsed
                        .get("version")
                        .and_then(|v| v.as_str())
                        .unwrap_or("0.0.0")
                        .to_string();
                    return (name, version);
                }
            }
        }

        // Fallback to directory name
        let name = repo_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_string();
        (name, "0.0.0".to_string())
    }

    // =========================================================================
    // Phase 6: Advanced Features
    // =========================================================================

    /// Get import graph for a file or repository
    pub async fn get_import_graph(
        &self,
        repo_name: &str,
        file: Option<&str>,
        direction: &str,
    ) -> Result<String> {
        let repo_path = self.get_repo_path(repo_name)?;
        let resolver = self.import_resolver(&repo_path, false);
        let graph = resolver.build_import_graph(&repo_path);

        let mut output = String::new();
        output.push_str("# Import Graph\n\n");

        if let Some(target_file) = file {
            let target_path = repo_path.join(target_file);

            match direction {
                "imports" | "both" => {
                    output.push_str(&format!("## Files imported by `{}`\n\n", target_file));
                    let deps = graph.dependencies(&target_path);
                    if deps.is_empty() {
                        output.push_str("No imports found.\n\n");
                    } else {
                        for dep in deps {
                            let rel_path = dep
                                .strip_prefix(&repo_path)
                                .map(|p| p.to_string_lossy().to_string())
                                .unwrap_or_else(|_| dep.to_string_lossy().to_string());
                            output.push_str(&format!("- `{}`\n", rel_path));
                        }
                        output.push('\n');
                    }
                }
                _ => {}
            }

            match direction {
                "importers" | "both" => {
                    output.push_str(&format!("## Files that import `{}`\n\n", target_file));
                    let dependents = graph.dependents(&target_path);
                    if dependents.is_empty() {
                        output.push_str("No importers found.\n\n");
                    } else {
                        for dep in dependents {
                            let rel_path = dep
                                .strip_prefix(&repo_path)
                                .map(|p| p.to_string_lossy().to_string())
                                .unwrap_or_else(|_| dep.to_string_lossy().to_string());
                            output.push_str(&format!("- `{}`\n", rel_path));
                        }
                        output.push('\n');
                    }
                }
                _ => {}
            }

            let depth = graph.depth(&target_path);
            output.push_str(&format!("**Import depth**: {}\n", depth));
        } else {
            // Show summary for whole repo
            output.push_str("## Repository Import Summary\n\n");
            output.push_str("| File | Dependencies | Dependents |\n");
            output.push_str("|------|--------------|------------|\n");

            let mut file_stats: Vec<_> = resolver
                .get_imports()
                .keys()
                .map(|path| {
                    let relative = path
                        .strip_prefix(&repo_path)
                        .unwrap_or(path)
                        .display()
                        .to_string();
                    (
                        relative,
                        graph.dependencies(path).len(),
                        graph.dependents(path).len(),
                    )
                })
                .collect();

            file_stats.sort_by_key(|(_, deps, dependents)| std::cmp::Reverse(deps + dependents));
            file_stats.truncate(20);

            for (file, deps, dependents) in file_stats {
                output.push_str(&format!("| {} | {} | {} |\n", file, deps, dependents));
            }
        }

        Ok(output)
    }

    /// Find circular import dependencies
    pub async fn find_circular_imports(
        &self,
        repo_name: &str,
        exclude_tests: Option<bool>,
    ) -> Result<String> {
        let repo_path = self.get_repo_path(repo_name)?;
        let resolver = self.import_resolver(&repo_path, exclude_tests.unwrap_or(true));

        let graph = resolver.build_import_graph(&repo_path);
        let cycles = graph.find_cycles();

        let mut output = String::new();
        output.push_str("# Circular Import Analysis\n\n");

        if cycles.is_empty() {
            output.push_str("No circular imports detected.\n");
        } else {
            output.push_str(&format!(
                "**Found {} circular import chain(s)**\n\n",
                cycles.len()
            ));

            for (i, cycle) in cycles.iter().enumerate() {
                output.push_str(&format!("## Cycle {}\n\n", i + 1));
                output.push_str("```\n");
                for (j, path) in cycle.iter().enumerate() {
                    let rel_path = path
                        .strip_prefix(&repo_path)
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_else(|_| path.to_string_lossy().to_string());
                    output.push_str(&rel_path.to_string());
                    if j < cycle.len() - 1 {
                        output.push_str(" -> ");
                    }
                }
                output.push_str(&format!(
                    " -> {} (cycle)\n",
                    cycle
                        .first()
                        .map(|p| p
                            .strip_prefix(&repo_path)
                            .map(|p| p.to_string_lossy().to_string())
                            .unwrap_or_else(|_| p.to_string_lossy().to_string()))
                        .unwrap_or_default()
                ));
                output.push_str("```\n\n");
            }

            output.push_str("## Recommendations\n\n");
            output.push_str("- Extract shared code to a separate module\n");
            output.push_str("- Use dependency injection to break cycles\n");
            output.push_str("- Consider lazy imports or dynamic imports\n");
        }

        Ok(output)
    }

    /// Find exported symbols that are never imported by other files
    ///
    /// # Arguments
    /// * `repo_name` - Repository name
    /// * `exclude_entry_points` - Whether to exclude entry point files (lib.rs, main.rs, index.js, etc.)
    /// * `exclude_patterns` - Glob patterns for files to exclude from analysis
    ///
    /// # Returns
    /// Markdown report of unused exports
    ///
    /// # Errors
    /// Returns error if repository not found
    pub async fn find_unused_exports(
        &self,
        repo_name: &str,
        exclude_entry_points: bool,
        exclude_patterns: Vec<String>,
    ) -> Result<String> {
        use crate::dead_code::{find_unused_exports, UnusedExportConfig};
        use crate::incremental::ExportedSymbol;

        let repo_path = self.get_repo_path(repo_name)?;
        let owner = self.owning_root(&repo_path).context("Unknown project")?;
        let prefix = repo_path.strip_prefix(owner)?;
        let mut resolver = self.import_resolver(&repo_path, false);
        let mut exports: HashMap<_, Vec<_>> = resolver
            .get_imports()
            .keys()
            .map(|path| (path.clone(), Vec::new()))
            .collect();
        let symbols = self
            .symbols
            .get(&self.repo_key(owner))
            .ok_or_else(|| self.repo_not_found_error(repo_name))?;

        for symbol in symbols
            .iter()
            .filter(|s| Path::new(&s.file_path).starts_with(prefix))
        {
            if symbol.signature.as_deref().is_some_and(|signature| {
                signature.trim_start().starts_with("pub ") || signature.contains("export ")
            }) {
                exports
                    .entry(owner.join(&symbol.file_path))
                    .or_default()
                    .push(ExportedSymbol {
                        name: symbol.name.clone(),
                        symbol: symbol.clone(),
                        is_default: false,
                        is_public: true,
                    });
            }
        }
        drop(symbols);
        for (file, entries) in exports {
            resolver.index_file(&file, &[], entries);
        }

        // Configure analysis
        let config = UnusedExportConfig {
            exclude_entry_points,
            exclude_patterns,
            include_reexports: false,
        };

        // Run unused export detection
        let report = find_unused_exports(
            resolver.get_exports(),
            resolver.get_imports(),
            &repo_path,
            &config,
        );

        Ok(report.to_markdown())
    }

    /// Fuzzy workspace symbol search
    pub async fn workspace_symbol_search(
        &self,
        query: &str,
        kind: Option<&str>,
        limit: usize,
    ) -> Result<String> {
        let mut index = crate::incremental::WorkspaceSymbolIndex::new();

        // Index all symbols from all repos
        for entry in self.symbols.iter() {
            let repo_name = entry.key();
            for symbol in entry.value().iter() {
                let file_path =
                    std::path::PathBuf::from(format!("{}/{}", repo_name, symbol.file_path));
                index.add_symbol(symbol.clone(), file_path);
            }
        }

        // Filter by kind if specified
        let results = if let Some(kind_filter) = kind {
            if kind_filter == "all" {
                index.search(query, limit)
            } else {
                let target_kind = match kind_filter {
                    "function" => Some(crate::symbols::SymbolKind::Function),
                    "class" => Some(crate::symbols::SymbolKind::Class),
                    "struct" => Some(crate::symbols::SymbolKind::Struct),
                    "interface" => Some(crate::symbols::SymbolKind::Interface),
                    "enum" => Some(crate::symbols::SymbolKind::Enum),
                    "variable" => Some(crate::symbols::SymbolKind::Variable),
                    _ => None,
                };

                if let Some(kind) = target_kind {
                    index
                        .search(query, limit * 2)
                        .into_iter()
                        .filter(|r| r.symbol.kind == kind)
                        .take(limit)
                        .collect()
                } else {
                    index.search(query, limit)
                }
            }
        } else {
            index.search(query, limit)
        };

        let mut output = String::new();
        output.push_str(&format!("# Symbol Search: '{}'\n\n", query));

        if results.is_empty() {
            output.push_str("No symbols found.\n");
        } else {
            output.push_str(&format!("Found {} results:\n\n", results.len()));
            output.push_str("| Symbol | Kind | File | Line | Score |\n");
            output.push_str("|--------|------|------|------|-------|\n");

            for result in results {
                output.push_str(&format!(
                    "| `{}` | {:?} | {} | {} | {:.2} |\n",
                    result.symbol.name,
                    result.symbol.kind,
                    result.file_path.display(),
                    result.symbol.start_line,
                    result.score
                ));
            }
        }

        Ok(output)
    }

    /// Get incremental indexing status
    pub async fn get_incremental_status(&self, repo_name: &str) -> Result<String> {
        let repo_path = self.get_repo_path(repo_name)?;

        let repo_key = self.repo_key(self.owning_root(&repo_path).context("Unknown project")?);
        let repo_name = repo_key.as_str();

        let mut output = String::new();
        output.push_str(&format!("# Incremental Index Status: {}\n\n", repo_name));

        // Count files and symbols
        let symbol_count = self.symbols.get(repo_name).map(|s| s.len()).unwrap_or(0);

        let file_count = self.repos.get(repo_name).map_or(0, |meta| meta.file_count);

        output.push_str("## Index Statistics\n\n");
        output.push_str(&format!("- **Repository**: {}\n", repo_path.display()));
        output.push_str(&format!("- **Indexed Symbols**: {}\n", symbol_count));
        output.push_str(&format!("- **Cached Files**: {}\n", file_count));

        // Check for persisted index
        if let Some(ref store) = self.index_store {
            let index_file = store.index_path(&repo_path);
            if index_file.exists() {
                output.push_str(&format!("- **Index File**: {}\n", index_file.display()));
                if let Ok(metadata) = std::fs::metadata(&index_file) {
                    output.push_str(&format!(
                        "- **Index File Size**: {}\n",
                        format_size(metadata.len())
                    ));
                    if let Ok(modified) = metadata.modified() {
                        if let Ok(duration) = modified.elapsed() {
                            let mins = duration.as_secs() / 60;
                            output.push_str(&format!("- **Last Updated**: {} minutes ago\n", mins));
                        }
                    }
                }
            } else {
                output.push_str("- **Index File**: Not persisted\n");
            }
        }

        // Symbol breakdown by kind
        if let Some(symbols) = self.symbols.get(repo_name) {
            output.push_str("\n## Symbol Breakdown\n\n");
            let mut by_kind: std::collections::HashMap<crate::symbols::SymbolKind, usize> =
                std::collections::HashMap::new();
            for s in symbols.iter() {
                *by_kind.entry(s.kind.clone()).or_insert(0) += 1;
            }

            let mut counts: Vec<_> = by_kind.into_iter().collect();
            counts.sort_by_key(|(_, count)| std::cmp::Reverse(*count));

            for (kind, count) in counts {
                output.push_str(&format!("- {:?}: {}\n", kind, count));
            }
        }

        Ok(output)
    }

    /// Find all usages of a symbol
    pub async fn find_symbol_usages(
        &self,
        repo_name: &str,
        symbol_name: &str,
        include_imports: bool,
        exclude_tests: Option<bool>,
    ) -> Result<String> {
        use crate::security_rules::is_test_file;

        let repo_path = self.get_repo_path(repo_name)?;
        let owner = self.owning_root(&repo_path).context("Unknown project")?;
        let prefix = repo_path.strip_prefix(owner)?;
        let canonical_key = self.repo_key(owner);
        let repo_name = canonical_key.as_str();
        let exclude_tests = exclude_tests.unwrap_or(false); // Default false for symbol search
        let symbols = self
            .symbols
            .get(repo_name)
            .ok_or_else(|| self.repo_not_found_error(repo_name))?;

        let mut usages: Vec<(String, usize, String)> = Vec::new();
        let mut definitions: Vec<(String, usize, String)> = Vec::new();

        // Find definitions
        for symbol in symbols.iter() {
            let Ok(relative) = Path::new(&symbol.file_path).strip_prefix(prefix) else {
                continue;
            };
            if symbol.name == symbol_name {
                if exclude_tests && is_test_file(&symbol.file_path) {
                    continue;
                }
                definitions.push((
                    relative.to_string_lossy().into_owned(),
                    symbol.start_line,
                    format!("{:?} definition", symbol.kind),
                ));
            }
        }

        drop(symbols);

        // Search for usages in files
        self.for_each_indexed_file(&repo_path, |path, content| {
            let rel_path = path.to_string_lossy();
            if exclude_tests && is_test_file(&rel_path) {
                return;
            }

            for (line_num, line) in content.lines().enumerate() {
                let is_import = line.contains("import ")
                    || line.contains("use ")
                    || line.contains("from ")
                    || line.contains("require(");

                if !include_imports && is_import {
                    continue;
                }

                if line.contains(symbol_name) {
                    let context = if is_import { "import" } else { "usage" };
                    usages.push((rel_path.to_string(), line_num + 1, context.to_string()));
                }
            }
        });

        let mut output = String::new();
        output.push_str(&format!("# Symbol Usages: '{}'\n\n", symbol_name));

        if !definitions.is_empty() {
            output.push_str("## Definitions\n\n");
            for (file, line, kind) in &definitions {
                output.push_str(&format!("- `{}:{}` ({})\n", file, line, kind));
            }
            output.push('\n');
        }

        if usages.is_empty() {
            output.push_str("## Usages\n\nNo usages found.\n");
        } else {
            output.push_str(&format!("## Usages ({} found)\n\n", usages.len()));
            output.push_str("| File | Line | Context |\n");
            output.push_str("|------|------|--------|\n");

            for (file, line, context) in usages.iter().take(50) {
                output.push_str(&format!("| {} | {} | {} |\n", file, line, context));
            }

            if usages.len() > 50 {
                output.push_str(&format!("\n*... and {} more*\n", usages.len() - 50));
            }
        }

        Ok(output)
    }

    /// Get export map for a file
    pub async fn get_export_map(&self, repo_name: &str, path: &str) -> Result<String> {
        let repo_path = self.get_repo_path(repo_name)?;
        let file_path = validate_path(&repo_path, path)?;

        let content = std::fs::read_to_string(&file_path).context("Failed to read file")?;

        let owner = self.owning_root(&repo_path).context("Unknown project")?;
        let relative = file_path.strip_prefix(owner)?;
        let symbols = self
            .symbols
            .get(&self.repo_key(owner))
            .ok_or_else(|| self.repo_not_found_error(repo_name))?;

        // Find symbols defined in this file
        let file_symbols: Vec<_> = symbols
            .iter()
            .filter(|s| Path::new(&s.file_path) == relative)
            .collect();

        let mut output = String::new();
        output.push_str(&format!("# Export Map: {}\n\n", path));

        if file_symbols.is_empty() {
            output.push_str("No exported symbols found.\n");
        } else {
            // Get all symbols - we can't determine visibility without AST info
            let mut public_symbols: Vec<_> = file_symbols.iter().collect();
            public_symbols.sort_by_key(|symbol| symbol.start_line);

            output.push_str("## Exported Symbols\n\n");
            output.push_str("| Name | Kind | Line | Signature |\n");
            output.push_str("|------|------|------|----------|\n");

            for symbol in public_symbols {
                let sig = symbol.signature.as_deref().unwrap_or("-");
                output.push_str(&format!(
                    "| `{}` | {:?} | {} | {} |\n",
                    symbol.name,
                    symbol.kind,
                    symbol.start_line,
                    &sig[..sig.floor_char_boundary(50)]
                ));
            }

            // Detect export statements in the file
            let export_lines: Vec<_> = content
                .lines()
                .enumerate()
                .filter(|(_, line)| {
                    let trimmed = line.trim();
                    trimmed.starts_with("export ")
                        || trimmed.starts_with("pub ")
                        || trimmed.starts_with("module.exports")
                        || trimmed.starts_with("__all__")
                })
                .collect();

            if !export_lines.is_empty() {
                output.push_str("\n## Export Statements\n\n");
                for (line_num, line) in export_lines {
                    output.push_str(&format!(
                        "- Line {}: `{}`\n",
                        line_num + 1,
                        line.trim().chars().take(80).collect::<String>()
                    ));
                }
            }
        }

        Ok(output)
    }

    // === Neural Search Methods ===

    /// Perform neural semantic search
    pub async fn neural_search(
        &self,
        repo: Option<&str>,
        query: &str,
        max_results: usize,
    ) -> Result<String> {
        let neural = self.neural_engine.as_ref().ok_or_else(|| {
            anyhow!(
                "Neural search not available. Enable with --neural flag and set EMBEDDING_API_KEY."
            )
        })?;

        let scope = self.search_scope(repo)?;
        let filtered_results = neural
            .clone()
            .search_project_async(scope, query.to_owned(), max_results)
            .await?;

        let mut output = String::new();
        output.push_str(&format!("# Neural Search Results for: `{}`\n\n", query));

        if filtered_results.is_empty() {
            output.push_str("No results found.\n");
        } else {
            output.push_str(&format!(
                "Found {} semantically similar results:\n\n",
                filtered_results.len()
            ));

            for (i, result) in filtered_results.iter().enumerate() {
                output.push_str(&format!(
                    "## {}. {} (similarity: {:.3})\n",
                    i + 1,
                    result.document.file_path,
                    result.similarity
                ));
                output.push_str(&format!(
                    "Lines {}-{}\n\n",
                    result.document.start_line, result.document.end_line
                ));

                if let Some(ref symbol) = result.document.symbol_name {
                    output.push_str(&format!("**Symbol**: `{}`\n\n", symbol));
                }

                // Show snippet (truncated if long)
                let content = &result.document.content;
                let snippet = if content.len() > 500 {
                    format!("{}...", &content[..500])
                } else {
                    content.clone()
                };
                output.push_str("```\n");
                output.push_str(&snippet);
                output.push_str("\n```\n\n");
            }
        }

        Ok(output)
    }

    /// Find code semantically similar to a symbol
    pub async fn find_semantic_clones(
        &self,
        repo: &str,
        path: &str,
        function: &str,
        threshold: f32,
    ) -> Result<String> {
        let neural = self
            .neural_engine
            .as_ref()
            .ok_or_else(|| anyhow!("Neural search not available. Enable with --neural flag."))?;

        // Get the symbol's code
        let repo_path = self.get_repo_path(repo)?;
        let repo_key = self.repo_key(self.owning_root(&repo_path).context("Unknown project")?);
        let repo = repo_key.as_str();
        let file_path = validate_path(&repo_path, path)?;
        let root = self.owning_root(&repo_path).context("Unknown project")?;
        let relative = file_path.strip_prefix(root)?.to_string_lossy();
        let symbols = self
            .symbols
            .get(repo)
            .ok_or_else(|| anyhow!("Repository not indexed"))?;
        let (ordinal, symbol) = symbols
            .iter()
            .filter(|s| s.file_path == relative)
            .enumerate()
            .find(|(_, s)| s.name == function || s.qualified_name.as_deref() == Some(function))
            .ok_or_else(|| anyhow!("Symbol not found: {}", function))?;
        let symbol_id = NeuralEngine::document_id(repo, &symbol_document_id(symbol, ordinal));
        let start = symbol.start_line.saturating_sub(1);
        let lines = symbol.end_line.saturating_sub(start);
        drop(symbols);
        let symbol_code = self
            .search_indexes
            .get(repo)
            .and_then(|index| {
                index.inner.read().file_content(&relative).map(|content| {
                    content
                        .lines()
                        .skip(start)
                        .take(lines)
                        .collect::<Vec<_>>()
                        .join("\n")
                })
            })
            .context("Source file not indexed")?;
        let results = neural
            .clone()
            .search_project_async(Some(repo.to_owned()), symbol_code, 20)
            .await?;

        let mut output = String::new();
        output.push_str(&format!("# Semantic Clones of `{}`\n\n", function));
        output.push_str(&format!("Threshold: {:.2}\n\n", threshold));

        let filtered: Vec<_> = results
            .into_iter()
            .filter(|r| r.similarity >= threshold && r.document.id != symbol_id)
            .collect();

        if filtered.is_empty() {
            output.push_str("No semantic clones found above threshold.\n");
        } else {
            output.push_str(&format!("Found {} potential clones:\n\n", filtered.len()));

            for (i, result) in filtered.iter().enumerate() {
                output.push_str(&format!(
                    "## {}. {} (similarity: {:.3})\n",
                    i + 1,
                    result
                        .document
                        .symbol_name
                        .as_deref()
                        .unwrap_or(&result.document.file_path),
                    result.similarity
                ));
                output.push_str(&format!(
                    "File: {}:{}-{}\n\n",
                    result.document.file_path, result.document.start_line, result.document.end_line
                ));

                let content = &result.document.content;
                let snippet = if content.len() > 300 {
                    format!("{}...", &content[..300])
                } else {
                    content.clone()
                };
                output.push_str("```\n");
                output.push_str(&snippet);
                output.push_str("\n```\n\n");
            }
        }

        Ok(output)
    }

    /// Get neural engine statistics
    pub async fn get_neural_stats(&self) -> Result<String> {
        let neural = self
            .neural_engine
            .as_ref()
            .ok_or_else(|| anyhow!("Neural search not available. Enable with --neural flag."))?;

        let stats = neural.stats();

        let mut output = String::new();
        output.push_str("# Neural Embedding Statistics\n\n");
        output.push_str(&format!("**Backend**: {}\n", stats.backend));
        if let Some(model) = &stats.model {
            output.push_str(&format!("**Model**: {}\n", model));
        }
        output.push_str(&format!("**Dimension**: {}\n", stats.dimension));
        output.push_str(&format!("**Indexed Documents**: {}\n", stats.indexed_count));

        Ok(output)
    }

    /// Check if neural search is available
    pub fn is_neural_enabled(&self) -> bool {
        self.neural_engine.is_some()
    }

    // ========== Phase 8: Type Inference ==========

    /// Infer types for a Python/JavaScript function
    pub async fn infer_types(&self, repo: &str, path: &str, function: &str) -> Result<String> {
        let repo_path = self.get_repo_path(repo)?;
        let full_path = validate_path(&repo_path, path)?;
        let content = std::fs::read_to_string(&full_path).context("Failed to read file")?;
        let language = detect_language_from_path(path);

        // Check if it's a dynamic language
        if !matches!(language.as_str(), "python" | "javascript" | "typescript") {
            return Err(anyhow!(
                "Type inference is only available for Python and JavaScript/TypeScript. Found: {}",
                language
            ));
        }

        // Parse the file
        let parsed = self.parser.parse_file(&full_path, &content)?;
        let tree = parsed
            .tree
            .as_ref()
            .ok_or_else(|| anyhow!("Failed to parse file"))?;

        // Find the function
        let mut found_cfg = None;
        let cfgs = cfg::analyze_function(tree, &content, path)?;

        for cfg_item in cfgs {
            if cfg_item.function_name == function {
                found_cfg = Some(cfg_item);
                break;
            }
        }

        let cfg_ref = found_cfg.as_ref();

        // Create inferencer and run
        let mut inferencer = TypeInferencer::new(&content, cfg_ref, &language);
        let result = inferencer.infer_from_cfg(&[]);

        Ok(result.to_markdown())
    }

    /// Check for type errors in a file without running external type checkers
    pub async fn check_type_errors(
        &self,
        repo: &str,
        path: &str,
        exclude_tests: Option<bool>,
    ) -> Result<String> {
        use crate::security_rules::is_test_file;

        let exclude_tests = exclude_tests.unwrap_or(true);
        let repo_path = self.get_repo_path(repo)?;
        let full_path = validate_path(&repo_path, path)?;
        let owner = self.owning_root(&repo_path).context("Unknown project")?;
        if exclude_tests && is_test_file(&full_path.strip_prefix(owner)?.to_string_lossy()) {
            return Ok(format!("# Type Error Analysis: `{}`\n\nSkipped: test file (use exclude_tests=false to include)", path));
        }

        if full_path.is_dir() {
            let mut files = Vec::new();
            self.for_each_indexed_file(&repo_path, |relative, content| {
                let path = repo_path.join(relative);
                if !path.starts_with(&full_path) {
                    return;
                }
                if exclude_tests
                    && path
                        .strip_prefix(owner)
                        .is_ok_and(|file| is_test_file(&file.to_string_lossy()))
                {
                    return;
                }
                let display = relative.to_string_lossy().replace('\\', "/");
                let language = detect_language_from_path(&display);
                if is_type_checkable_language(&language) {
                    files.push((path, display, language, content.to_owned()));
                }
            });
            files.sort_by(|left, right| left.1.cmp(&right.1));

            let mut function_count = 0usize;
            let mut all_errors: Vec<(String, String, TypeError)> = Vec::new();

            for (file_path, display_path, language, content) in &files {
                let (file_function_count, errors) =
                    self.collect_type_errors_for_file(file_path, display_path, content, language)?;
                function_count += file_function_count;

                for (function_name, error) in errors {
                    all_errors.push((display_path.clone(), function_name, error));
                }
            }

            let mut output = String::new();
            output.push_str(&format!("# Type Check Results: `{}`\n\n", path));
            output.push_str(&format!("**Files analyzed**: {}\n", files.len()));
            output.push_str(&format!("**Functions analyzed**: {}\n\n", function_count));

            if files.is_empty() {
                output.push_str("No supported Python or JavaScript/TypeScript files found.\n");
            } else if all_errors.is_empty() {
                output.push_str("✅ No type errors found!\n");
            } else {
                output.push_str(&format!(
                    "⚠️ **{} potential issues found**\n\n",
                    all_errors.len()
                ));

                for (file_path, func_name, error) in &all_errors {
                    output.push_str(&format!(
                        "- **{}::{}** (line {}:{}): {:?} - {}\n",
                        file_path, func_name, error.line, error.column, error.kind, error.message
                    ));
                }
            }

            return Ok(output);
        }

        let content = std::fs::read_to_string(&full_path).context("Failed to read file")?;
        let language = detect_language_from_path(path);

        // Check if it's a dynamic language
        if !is_type_checkable_language(&language) {
            return Err(anyhow!(
                "Type checking is only available for Python and JavaScript/TypeScript. Found: {}",
                language
            ));
        }

        let (function_count, all_errors) =
            self.collect_type_errors_for_file(&full_path, path, &content, &language)?;

        // Format output
        let mut output = String::new();
        output.push_str(&format!("# Type Check Results: `{}`\n\n", path));
        output.push_str(&format!("**Functions analyzed**: {}\n\n", function_count));

        if all_errors.is_empty() {
            output.push_str("✅ No type errors found!\n");
        } else {
            output.push_str(&format!(
                "⚠️ **{} potential issues found**\n\n",
                all_errors.len()
            ));

            for (func_name, error) in &all_errors {
                output.push_str(&format!(
                    "- **{}** (line {}:{}): {:?} - {}\n",
                    func_name, error.line, error.column, error.kind, error.message
                ));
            }
        }

        Ok(output)
    }

    fn collect_type_errors_for_file(
        &self,
        full_path: &Path,
        display_path: &str,
        content: &str,
        language: &str,
    ) -> Result<(usize, Vec<(String, TypeError)>)> {
        let parsed = self.parser.parse_file(full_path, content)?;
        let tree = parsed
            .tree
            .as_ref()
            .ok_or_else(|| anyhow!("Failed to parse file"))?;
        let cfgs = cfg::analyze_function(tree, content, display_path)?;

        let mut all_errors: Vec<(String, TypeError)> = Vec::new();

        for cfg_item in &cfgs {
            let mut inferencer = TypeInferencer::new(content, Some(cfg_item), language);
            let result = inferencer.infer_from_cfg(&[]);

            for error in result.errors {
                all_errors.push((cfg_item.function_name.clone(), error));
            }

            let check_errors = inferencer.check_type_errors();
            for error in check_errors {
                all_errors.push((cfg_item.function_name.clone(), error));
            }
        }

        Ok((cfgs.len(), all_errors))
    }

    /// Enhanced taint analysis with type information
    pub async fn get_typed_taint_flow(
        &self,
        repo: &str,
        path: &str,
        source_line: usize,
    ) -> Result<String> {
        let repo_path = self.get_repo_path(repo)?;
        let full_path = validate_path(&repo_path, path)?;
        let content = std::fs::read_to_string(&full_path).context("Failed to read file")?;
        let language = detect_language_from_path(path);

        // Parse the file
        let parsed = self.parser.parse_file(&full_path, &content)?;
        let tree = parsed
            .tree
            .as_ref()
            .ok_or_else(|| anyhow!("Failed to parse file"))?;
        let cfgs = cfg::analyze_function(tree, &content, path)?;

        let mut output = String::new();
        output.push_str(&format!(
            "# Typed Taint Flow: `{}` (line {})\n\n",
            path, source_line
        ));

        // Find which function contains this line
        let mut containing_cfg = None;
        for cfg_item in &cfgs {
            for block in cfg_item.blocks.values() {
                if block.start_line <= source_line && source_line <= block.end_line {
                    containing_cfg = Some(cfg_item);
                    break;
                }
            }
            if containing_cfg.is_some() {
                break;
            }
        }

        if let Some(cfg_item) = containing_cfg {
            output.push_str(&format!("**Function**: `{}`\n\n", cfg_item.function_name));

            // Get type information
            let mut inferencer = TypeInferencer::new(&content, Some(cfg_item), &language);
            let types = inferencer.infer_from_cfg(&[]);

            // Get taint information using the existing analyzer
            let taint_result = crate::taint::analyze_code(&content, path);

            // Combine type and taint info
            output.push_str("## Type Information at Source\n\n");
            if let Some(line_types) = types.variable_types.get(&source_line) {
                for (var, ty) in line_types {
                    let ty_ref: &crate::type_inference::Type = ty;
                    output.push_str(&format!("- `{}`: `{}`\n", var, ty_ref.display_name()));
                }
            } else {
                output.push_str("*No type information available at this line*\n");
            }
            output.push('\n');

            output.push_str("## Taint Sources Near Line\n\n");
            let nearby_sources: Vec<_> = taint_result
                .sources
                .iter()
                .filter(|s| s.line >= source_line.saturating_sub(5) && s.line <= source_line + 5)
                .collect();

            if nearby_sources.is_empty() {
                output.push_str("*No taint sources near this line*\n");
            } else {
                for source in nearby_sources {
                    let type_info = types
                        .variable_types
                        .get(&source.line)
                        .and_then(|vars: &HashMap<String, crate::type_inference::Type>| {
                            vars.get(&source.variable)
                        })
                        .map(|t: &crate::type_inference::Type| t.display_name())
                        .unwrap_or_else(|| "unknown".to_string());

                    output.push_str(&format!(
                        "- Line {}: `{}` ({}) - type: `{}`\n",
                        source.line,
                        source.variable,
                        source.kind.display_name(),
                        type_info
                    ));
                }
            }
            output.push('\n');

            output.push_str("## Taint Flows\n\n");
            if taint_result.flows.is_empty() {
                output.push_str("*No complete taint flows detected*\n");
            } else {
                for flow in &taint_result.flows {
                    if !flow.is_sanitized {
                        output.push_str(&format!(
                            "⚠️ {} flow: {} -> {} ({:?})\n",
                            flow.vulnerability
                                .as_ref()
                                .map(|v| v.display_name())
                                .unwrap_or("Unknown"),
                            flow.source.variable,
                            flow.sink.function,
                            flow.severity.unwrap_or(crate::taint::Severity::Medium)
                        ));

                        // Add type info for flow steps
                        for step in &flow.path {
                            let type_info = types
                                .variable_types
                                .get(&step.line)
                                .and_then(|vars: &HashMap<String, crate::type_inference::Type>| {
                                    vars.get(&step.variable)
                                })
                                .map(|t: &crate::type_inference::Type| t.display_name())
                                .unwrap_or_else(|| "unknown".to_string());

                            output.push_str(&format!(
                                "  - Line {}: `{}` - type: `{}`\n",
                                step.line, step.variable, type_info
                            ));
                        }
                    }
                }
            }

            // Add security notes based on types
            output.push_str("\n## Security Notes\n\n");
            let mut has_notes = false;

            for line_types in types.variable_types.values() {
                for (var, ty) in line_types {
                    let ty_ref: &crate::type_inference::Type = ty;
                    let type_name = ty_ref.display_name();
                    if type_name.contains("str") || type_name.contains("String") {
                        // Check if this variable appears in any unsanitized flow
                        for flow in &taint_result.flows {
                            if !flow.is_sanitized && flow.source.variable == *var {
                                output.push_str(&format!(
                                    "⚠️ String variable `{}` may flow to dangerous sink\n",
                                    var
                                ));
                                has_notes = true;
                            }
                        }
                    }
                }
            }

            if !has_notes {
                output.push_str("*No immediate security concerns detected*\n");
            }
        } else {
            output.push_str(&format!(
                "*Line {} is not within a function body*\n",
                source_line
            ));
        }

        Ok(output)
    }

    // ========================================================================
    // Graph Visualization Helper Methods
    // ========================================================================

    /// Get call graph data for visualization
    /// Returns a reference to the call graph for the given repository
    pub fn get_call_graph_for_viz(
        &self,
        repo: &str,
    ) -> Result<dashmap::mapref::one::Ref<'_, String, CallGraph>> {
        if !self.options.call_graph_enabled {
            return Err(anyhow!(
                "Call graph not enabled. Start with --call-graph flag."
            ));
        }

        // Find the repo
        let repo_name = if repo.is_empty() {
            // Use first available repo
            self.call_graphs
                .iter()
                .next()
                .map(|e| e.key().clone())
                .ok_or_else(|| anyhow!("No repositories indexed with call graphs"))?
        } else {
            self.project_key(repo)?
        };

        self.call_graphs
            .get(&repo_name)
            .ok_or_else(|| anyhow!("Call graph not found for repository: {}", repo_name))
    }

    /// Get a code excerpt for visualization (simplified version for graph tooltips)
    pub async fn get_excerpt_for_viz(
        &self,
        repo: &str,
        path: &str,
        center_line: usize,
        context: usize,
    ) -> Result<String> {
        let repo_path = self.get_repo_path(repo)?;
        let file_path = validate_path(&repo_path, path)?;

        let content = std::fs::read_to_string(&file_path).context("Failed to read file")?;

        let lines: Vec<&str> = content.lines().collect();
        let start = center_line.saturating_sub(context + 1);
        let end = (center_line + context).min(lines.len());

        let excerpt: String = lines[start..end]
            .iter()
            .enumerate()
            .map(|(i, line)| format!("{:4} | {}", start + i + 1, line))
            .collect::<Vec<_>>()
            .join("\n");

        Ok(excerpt)
    }

    /// Get import graph data for visualization
    ///
    /// Uses the cached symbol and file data instead of re-walking the filesystem.
    ///
    /// # Arguments
    /// * `repo` - Repository name
    /// * `max_nodes` - Maximum number of file nodes to include (early exit)
    ///
    /// # Errors
    /// Returns an error if the repository is not indexed
    pub async fn get_import_graph_for_viz(
        &self,
        repo: &str,
        max_nodes: usize,
    ) -> Result<crate::tool_handlers::graph::ImportGraphData> {
        use std::collections::HashMap;

        let repo_path = self.get_repo_path(repo)?;

        let mut files = HashMap::new();
        let mut node_count = 0;
        self.for_each_indexed_file(&repo_path, |relative, content| {
            if node_count >= max_nodes {
                return;
            }
            let path = relative.to_string_lossy();
            let imports: Vec<_> = parse_imports_from_content(content, &path)
                .into_iter()
                .map(|import| import.import_path)
                .collect();
            if !imports.is_empty() {
                node_count += 1 + imports.len();
                files.insert(path.into_owned(), imports);
            }
        });

        let cycles: Vec<Vec<String>> = Vec::new();

        Ok(crate::tool_handlers::graph::ImportGraphData { files, cycles })
    }

    /// Get symbol graph data for visualization
    ///
    /// Reads the published file inventory to find references instead of round-tripping
    /// through the markdown-formatted `find_references` output.
    ///
    /// # Arguments
    /// * `repo` - Repository name
    /// * `symbol_name` - Symbol to find references for
    /// * `max_nodes` - Maximum number of reference nodes to include
    ///
    /// # Errors
    /// Returns an error if the repository is not indexed or the symbol is not found
    pub async fn get_symbol_graph_for_viz(
        &self,
        repo: &str,
        symbol_name: &str,
        max_nodes: usize,
    ) -> Result<crate::tool_handlers::graph::SymbolGraphData> {
        // Find the symbol definition
        let repo_path = self.get_repo_path(repo)?;
        let owner = self.owning_root(&repo_path).context("Unknown project")?;
        let prefix = repo_path.strip_prefix(owner)?;
        let symbols = self
            .symbols
            .get(&self.repo_key(owner))
            .ok_or_else(|| anyhow!("Repository not indexed: {}", repo))?;

        let target_symbol = symbols
            .iter()
            .filter(|s| Path::new(&s.file_path).starts_with(prefix))
            .find(|s| s.name == symbol_name || s.name.ends_with(&format!("::{}", symbol_name)))
            .ok_or_else(|| anyhow!("Symbol not found: {}", symbol_name))?;

        let definition = crate::tool_handlers::graph::SymbolDefinition {
            id: target_symbol.name.clone(),
            kind: format!("{:?}", target_symbol.kind).to_lowercase(),
            file_path: target_symbol.file_path.clone(),
            line: target_symbol.start_line,
        };

        // Read references from the same published source inventory as text search.
        let mut references = Vec::new();

        // Reserve one node for the definition itself
        let max_refs = max_nodes.saturating_sub(1);

        self.for_each_indexed_file(&repo_path, |path, content| {
            if references.len() >= max_refs {
                return;
            }
            for (line_num, line) in content.lines().enumerate() {
                if references.len() >= max_refs {
                    break;
                }
                if line.contains(symbol_name) {
                    references.push(crate::tool_handlers::graph::SymbolReference {
                        file_path: path.display().to_string(),
                        line: line_num + 1,
                    });
                }
            }
        });

        Ok(crate::tool_handlers::graph::SymbolGraphData {
            definition,
            references,
        })
    }

    /// Get control flow graph data for visualization
    ///
    /// Uses the real `cfg::analyze_function` builder to produce actual basic blocks
    /// and control flow edges instead of a single-block stub.
    ///
    /// # Arguments
    /// * `repo` - Repository name
    /// * `function` - Function name to analyze
    ///
    /// # Errors
    /// Returns an error if the repository, function, or file is not found, or if parsing fails
    pub async fn get_cfg_for_viz(
        &self,
        repo: &str,
        function: &str,
    ) -> Result<crate::tool_handlers::graph::CfgData> {
        let project = self.project_key(repo)?;
        let repo = project.as_str();
        let repo_meta = self
            .repos
            .get(repo)
            .ok_or_else(|| anyhow!("Repository '{}' not found", repo))?;

        // Find the function in symbols
        let symbols = self
            .symbols
            .get(repo)
            .ok_or_else(|| anyhow!("No symbols for repository: {}", repo))?;

        let func_symbol = symbols
            .iter()
            .find(|s| s.name == function || s.name.ends_with(&format!("::{}", function)))
            .ok_or_else(|| anyhow!("Function not found: {}", function))?;

        let full_path = validate_path(&repo_meta.path, &func_symbol.file_path)?;
        let content = std::fs::read_to_string(&full_path)?;

        // Parse the file with tree-sitter (same approach as get_control_flow)
        let parsed = self.parser.parse_file(&full_path, &content)?;
        let tree = parsed
            .tree
            .as_ref()
            .ok_or_else(|| anyhow!("Failed to parse file"))?;

        // Build CFGs for all functions in the file
        let cfgs = cfg::analyze_function(tree, &content, &func_symbol.file_path)?;

        // Find the requested function's CFG
        let cfg_result = cfgs
            .iter()
            .find(|c| c.function_name == function || c.function_name == func_symbol.name);

        let cfg_result = match cfg_result {
            Some(c) => c,
            None => {
                // Fallback: try partial match
                cfgs.iter()
                    .find(|c| {
                        c.function_name.ends_with(&format!("::{}", function))
                            || function.ends_with(&format!("::{}", c.function_name))
                            || c.function_name.contains(function)
                    })
                    .ok_or_else(|| {
                        let available: Vec<_> =
                            cfgs.iter().map(|c| c.function_name.as_str()).collect();
                        anyhow!(
                            "Function '{}' not found in CFG analysis. Available: {:?}",
                            function,
                            available
                        )
                    })?
            }
        };

        // Convert cfg::BasicBlock → graph::CfgBlock
        let source_lines: Vec<&str> = content.lines().collect();
        let mut blocks = Vec::new();
        for (id, block) in &cfg_result.blocks {
            let block_type = if block.is_entry {
                "entry"
            } else if block.is_exit {
                "exit"
            } else {
                match &block.terminator {
                    cfg::Terminator::Branch { .. } => "branch",
                    cfg::Terminator::Loop => "loop",
                    cfg::Terminator::Return => "return",
                    cfg::Terminator::Unreachable => "unreachable",
                    _ => "basic",
                }
            };

            // Extract code from source lines
            let start_idx = block.start_line.saturating_sub(1);
            let end_idx = block.end_line.min(source_lines.len());
            let code = if start_idx < end_idx {
                source_lines[start_idx..end_idx].join("\n")
            } else {
                block.label.clone()
            };

            blocks.push(crate::tool_handlers::graph::CfgBlock {
                id: format!("block_{}", id),
                label: block.label.clone(),
                block_type: block_type.to_string(),
                start_line: block.start_line,
                code,
            });
        }

        // Convert cfg::CfgEdge → graph::CfgEdge
        let mut edges = Vec::new();
        for edge in &cfg_result.edges {
            let (edge_type, condition, is_back_edge) = match &edge.kind {
                cfg::EdgeKind::TrueBranch => ("branch", Some("true".to_string()), None),
                cfg::EdgeKind::FalseBranch => ("branch", Some("false".to_string()), None),
                cfg::EdgeKind::LoopBack => ("loop_back", None, Some(true)),
                cfg::EdgeKind::LoopExit => ("loop_exit", None, None),
                cfg::EdgeKind::FallThrough => ("fallthrough", None, None),
                cfg::EdgeKind::Jump => ("jump", None, None),
                cfg::EdgeKind::Exception => ("exception", None, None),
            };

            edges.push(crate::tool_handlers::graph::CfgEdge {
                from: format!("block_{}", edge.from),
                to: format!("block_{}", edge.to),
                edge_type: edge_type.to_string(),
                condition,
                is_back_edge,
            });
        }

        Ok(crate::tool_handlers::graph::CfgData {
            file_path: func_symbol.file_path.clone(),
            blocks,
            edges,
        })
    }

    /// Get security data for visualization overlay
    /// Only scans the specified file paths (from graph nodes) for efficiency
    pub async fn get_security_for_viz(
        &self,
        repo: &str,
        file_paths: &[String],
    ) -> Result<crate::tool_handlers::graph::SecurityVizData> {
        let repo_path = self.get_repo_path(repo)?;

        let root = self.owning_root(&repo_path).context("Unknown project")?;
        let index = self
            .search_indexes
            .get(&self.repo_key(root))
            .context("Project not indexed")?;
        let generation = index.inner.read();
        let all_findings: Vec<_> = file_paths
            .par_iter()
            .filter_map(|file_path| {
                let path = repo_path.join(file_path);
                path.strip_prefix(&repo_path).ok()?;
                let key: PathBuf = path.strip_prefix(root).ok()?.components().collect();
                let relative = key.to_str()?;
                let content = generation.file_content(relative)?;
                Some(
                    self.security_engine
                        .scan(content, relative, self.security_language(relative)),
                )
            })
            .flatten()
            .collect();

        // Get taint sources and sinks
        let mut taint_sources = Vec::new();
        let mut taint_sinks = Vec::new();

        // Simplified: extract from findings
        for finding in &all_findings {
            if finding.message.to_lowercase().contains("source")
                || finding.message.to_lowercase().contains("input")
            {
                taint_sources.push(format!("{}:{}", finding.file_path, finding.line));
            }
            if finding.message.to_lowercase().contains("sink")
                || finding.message.to_lowercase().contains("dangerous")
            {
                taint_sinks.push(format!("{}:{}", finding.file_path, finding.line));
            }
        }

        // Convert findings to visualization format
        let vulnerabilities: Vec<crate::tool_handlers::graph::VulnInfo> = all_findings
            .iter()
            .map(|f| crate::tool_handlers::graph::VulnInfo {
                file_path: f.file_path.clone(),
                line: f.line,
                severity: format!("{:?}", f.severity).to_lowercase(),
                function: None, // Would need to resolve from symbols
            })
            .collect();

        Ok(crate::tool_handlers::graph::SecurityVizData {
            vulnerabilities,
            taint_sources,
            taint_sinks,
        })
    }

    // ========================================================================
    // SPARQL Query Methods
    // ========================================================================

    /// Execute a SPARQL query against the knowledge graph.
    ///
    /// # Arguments
    ///
    /// * `query` - The SPARQL query to execute
    /// * `timeout_ms` - Optional timeout in milliseconds (default: 30000)
    /// * `limit` - Optional maximum number of results (default: 1000)
    /// * `offset` - Optional offset for pagination (default: 0)
    /// * `format` - Output format: json, markdown, or csv (default: json)
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The graph feature is not enabled
    /// - No knowledge graph is available
    /// - The query is invalid
    /// - The query times out
    #[cfg(feature = "graph")]
    pub async fn sparql_query(
        &self,
        query: &str,
        timeout_ms: Option<u64>,
        limit: Option<usize>,
        offset: Option<usize>,
        format: Option<&str>,
    ) -> Result<String> {
        use crate::persistence::sparql::{OutputFormat, QueryOptions, SparqlEngine};
        use std::str::FromStr;

        let graph = self
            .knowledge_graph
            .as_ref()
            .ok_or_else(|| anyhow!("Knowledge graph not enabled. Start with --graph flag."))?;

        let output_format = format
            .map(OutputFormat::from_str)
            .transpose()?
            .unwrap_or_default();

        let options = QueryOptions::default()
            .with_timeout_ms(timeout_ms.unwrap_or(30_000))
            .with_limit(limit.unwrap_or(1000))
            .with_offset(offset.unwrap_or(0))
            .with_format(output_format);

        let engine = SparqlEngine::new(graph);

        // Determine query type and execute
        let query_trimmed = query.trim().to_uppercase();
        if query_trimmed.starts_with("ASK") {
            let result = engine.query_ask(query, &options)?;
            let output = format!(
                "# SPARQL ASK Query Result\n\n**Result**: {}\n\n*Executed in {}ms*",
                if result.result { "true" } else { "false" },
                result.execution_time_ms
            );
            Ok(output)
        } else {
            let result = engine.query_select(query, &options)?;
            SparqlEngine::format_result(&result, output_format)
        }
    }

    /// List available SPARQL query templates.
    ///
    /// # Errors
    ///
    /// Returns an error if the graph feature is not enabled.
    #[cfg(feature = "graph")]
    pub async fn list_sparql_templates(&self) -> Result<String> {
        use crate::persistence::sparql::templates;

        let all_templates = templates::all();

        let mut output = String::new();
        output.push_str("# SPARQL Query Templates\n\n");
        output.push_str(&format!(
            "**{} templates available**\n\n",
            all_templates.len()
        ));

        for template in all_templates {
            output.push_str(&format!("## `{}`\n\n", template.name));
            output.push_str(&format!("{}\n\n", template.description));

            if !template.parameters.is_empty() {
                output.push_str("**Parameters:**\n");
                for param in template.parameters {
                    output.push_str(&format!("- `${}`\n", param));
                }
                output.push('\n');
            } else {
                output.push_str("*No parameters required*\n\n");
            }
        }

        Ok(output)
    }

    /// Execute a SPARQL query template with parameters.
    ///
    /// # Arguments
    ///
    /// * `template_name` - Name of the template to execute
    /// * `params` - JSON object with parameter values
    /// * `timeout_ms` - Optional timeout in milliseconds
    /// * `limit` - Optional maximum number of results
    /// * `format` - Output format: json, markdown, or csv
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The template is not found
    /// - Required parameters are missing
    /// - The query fails
    #[cfg(feature = "graph")]
    pub async fn run_sparql_template(
        &self,
        template_name: &str,
        params: std::collections::HashMap<String, String>,
        timeout_ms: Option<u64>,
        limit: Option<usize>,
        format: Option<&str>,
    ) -> Result<String> {
        use crate::persistence::sparql::{templates, OutputFormat, QueryOptions, SparqlEngine};
        use std::str::FromStr;

        let graph = self
            .knowledge_graph
            .as_ref()
            .ok_or_else(|| anyhow!("Knowledge graph not enabled. Start with --graph flag."))?;

        let template = templates::get(template_name)
            .ok_or_else(|| anyhow!("Template not found: {}", template_name))?;

        let output_format = format
            .map(OutputFormat::from_str)
            .transpose()?
            .unwrap_or_default();

        let options = QueryOptions::default()
            .with_timeout_ms(timeout_ms.unwrap_or(30_000))
            .with_limit(limit.unwrap_or(1000))
            .with_format(output_format);

        let engine = SparqlEngine::new(graph);
        let result = engine.query_template(template, &params, &options)?;

        let mut output = String::new();
        output.push_str(&format!("# Template: `{}`\n\n", template_name));
        output.push_str(&format!("{}\n\n", template.description));
        output.push_str("---\n\n");
        output.push_str(&SparqlEngine::format_result(&result, output_format)?);

        Ok(output)
    }

    // ========================================================================
    // Code Context Graph (CCG) Methods
    // ========================================================================

    /// Get CCG manifest (Layer 0) for a repository.
    ///
    /// Returns a JSON-LD manifest with repository identity, symbol counts,
    /// security summary, and layer URIs.
    ///
    /// # Arguments
    ///
    /// * `repo` - Repository name
    /// * `include_security` - Whether to include security summary
    /// * `base_url` - Base URL for layer URIs
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The repository is not found
    /// - The graph feature is not enabled
    #[cfg(feature = "graph")]
    pub async fn get_ccg_manifest(
        &self,
        repo: &str,
        include_security: bool,
        base_url: Option<&str>,
    ) -> Result<String> {
        use crate::ccg::{CcgGenerator, CcgOptions, Layer};

        let input = self.build_ccg_input(repo).await?;

        let mut options = CcgOptions::default();
        if !include_security {
            options = options.without_security_summary();
        }
        if let Some(url) = base_url {
            options = options.with_base_url(url);
        }

        let generator = CcgGenerator::new();
        let output = generator.generate_layer(Layer::Manifest, &input, &options)?;

        Ok(output.content)
    }

    /// Export CCG manifest (Layer 0) to a file.
    ///
    /// # Arguments
    ///
    /// * `repo` - Repository name
    /// * `include_security` - Whether to include security summary
    /// * `base_url` - Base URL for layer URIs
    /// * `output_path` - Optional output file path
    ///
    /// # Errors
    ///
    /// Returns an error if file writing fails.
    #[cfg(feature = "graph")]
    pub async fn export_ccg_manifest(
        &self,
        repo: &str,
        include_security: bool,
        base_url: Option<&str>,
        output_path: Option<&str>,
    ) -> Result<String> {
        let content = self
            .get_ccg_manifest(repo, include_security, base_url)
            .await?;

        if let Some(path) = output_path {
            std::fs::write(path, &content)?;
            Ok(format!(
                "Manifest exported to: {}\nSize: {} bytes",
                path,
                content.len()
            ))
        } else {
            Ok(content)
        }
    }

    /// Export CCG architecture (Layer 1) for a repository.
    #[cfg(feature = "graph")]
    pub async fn export_ccg_architecture(
        &self,
        repo: &str,
        output_path: Option<&str>,
    ) -> Result<String> {
        use crate::ccg::{CcgGenerator, CcgOptions, Layer};

        let input = self.build_ccg_input(repo).await?;
        let options = CcgOptions::default();

        let generator = CcgGenerator::new();
        let output = generator.generate_layer(Layer::Architecture, &input, &options)?;

        if let Some(path) = output_path {
            std::fs::write(path, &output.content)?;
            Ok(format!(
                "Architecture exported to: {}\nSize: {} bytes",
                path, output.size_bytes
            ))
        } else {
            Ok(output.content)
        }
    }

    /// Export CCG symbol index (Layer 2) for a repository.
    #[cfg(feature = "graph")]
    pub async fn export_ccg_index(&self, repo: &str, output_path: Option<&str>) -> Result<String> {
        use crate::ccg::{CcgGenerator, CcgOptions, Layer};

        let input = self.build_ccg_input(repo).await?;
        let options = CcgOptions::default();

        let generator = CcgGenerator::new();
        let output = generator.generate_layer(Layer::SymbolIndex, &input, &options)?;

        if let Some(path) = output_path {
            // Write base64-encoded gzipped content
            std::fs::write(path, &output.content)?;
            Ok(format!(
                "Symbol index exported to: {}\nCompressed size: {} bytes\nSymbol count: {}",
                path,
                output.size_bytes,
                output
                    .metadata
                    .get("symbol_count")
                    .unwrap_or(&serde_json::json!(0))
            ))
        } else {
            // Return metadata summary since content is binary
            Ok(format!(
                "# CCG Symbol Index (Layer 2)\n\nCompressed size: {} bytes\nSymbol count: {}\nCall edges: {}\n\n*Content is gzip-compressed and base64-encoded*",
                output.size_bytes,
                output.metadata.get("symbol_count").unwrap_or(&serde_json::json!(0)),
                output.metadata.get("call_edge_count").unwrap_or(&serde_json::json!(0))
            ))
        }
    }

    /// Export CCG full detail (Layer 3) for a repository.
    #[cfg(feature = "graph")]
    pub async fn export_ccg_full(&self, repo: &str, output_path: Option<&str>) -> Result<String> {
        use crate::ccg::{CcgGenerator, CcgOptions, Layer};

        let input = self.build_ccg_input(repo).await?;
        let options = CcgOptions::default();

        let generator = CcgGenerator::new();
        let output = generator.generate_layer(Layer::FullDetail, &input, &options)?;

        if let Some(path) = output_path {
            std::fs::write(path, &output.content)?;
            Ok(format!(
                "Full detail exported to: {}\nCompressed size: {} bytes",
                path, output.size_bytes
            ))
        } else {
            Ok(format!(
                "# CCG Full Detail (Layer 3)\n\nCompressed size: {} bytes\nSymbol count: {}\nCall edges: {}\nImport edges: {}\nFindings: {}\n\n*Content is gzip-compressed and base64-encoded*",
                output.size_bytes,
                output.metadata.get("symbol_count").unwrap_or(&serde_json::json!(0)),
                output.metadata.get("call_edge_count").unwrap_or(&serde_json::json!(0)),
                output.metadata.get("import_edge_count").unwrap_or(&serde_json::json!(0)),
                output.metadata.get("finding_count").unwrap_or(&serde_json::json!(0))
            ))
        }
    }

    /// Export all CCG layers bundled to a directory.
    #[cfg(feature = "graph")]
    pub async fn export_ccg(
        &self,
        repo: &str,
        output_dir: Option<&str>,
        base_url: Option<&str>,
        include_security: bool,
    ) -> Result<String> {
        use crate::ccg::{CcgGenerator, CcgOptions};

        let input = self.build_ccg_input(repo).await?;

        let mut options = CcgOptions::default();
        if !include_security {
            options = options.without_security_summary();
        }
        if let Some(url) = base_url {
            options = options.with_base_url(url);
        }

        let generator = CcgGenerator::new();
        let bundle = generator.generate_bundle(&input, &options)?;

        if let Some(dir) = output_dir {
            std::fs::create_dir_all(dir)?;

            // Write each layer
            for (layer, output) in &bundle.layers {
                let filename = match layer {
                    crate::ccg::Layer::Manifest => "manifest.json",
                    crate::ccg::Layer::Architecture => "architecture.json",
                    crate::ccg::Layer::SymbolIndex => "symbol-index.nq.gz.b64",
                    crate::ccg::Layer::FullDetail => "full-detail.nq.gz.b64",
                };
                let path = format!("{}/{}", dir, filename);
                std::fs::write(&path, &output.content)?;
            }

            Ok(format!(
                "# CCG Bundle Exported\n\nDirectory: {}\nTotal size: {} bytes\nLayers: {}\nL0+L1 within budget: {}",
                dir,
                bundle.total_size_bytes,
                bundle.layers.len(),
                bundle.manifest_layers_within_budget()
            ))
        } else {
            Ok(format!(
                "# CCG Bundle Summary\n\nRepository: {}\nTotal size: {} bytes\nLayers: {}\nL0+L1 within budget: {}\nGenerated at: {}",
                bundle.repo,
                bundle.total_size_bytes,
                bundle.layers.len(),
                bundle.manifest_layers_within_budget(),
                bundle.generated_at
            ))
        }
    }

    /// Query CCG Layer 3 using SPARQL.
    ///
    /// # Arguments
    ///
    /// * `repo` - Repository name (reserved for repo-specific CCG querying)
    /// * `query` - SPARQL query string
    /// * `timeout_ms` - Optional query timeout in milliseconds
    /// * `limit` - Optional result limit
    ///
    /// # Errors
    ///
    /// Returns an error if the SPARQL query fails.
    #[cfg(feature = "graph")]
    pub async fn query_ccg(
        &self,
        _repo: &str,
        query: &str,
        timeout_ms: Option<u64>,
        limit: Option<usize>,
    ) -> Result<String> {
        // For now, delegate to sparql_query since L3 is stored in the knowledge graph.
        // The _repo parameter is reserved for repo-specific CCG querying in the future.
        self.sparql_query(query, timeout_ms, limit, None, Some("markdown"))
            .await
    }

    /// Build CCG input from repository data.
    #[cfg(feature = "graph")]
    async fn build_ccg_input(&self, repo: &str) -> Result<crate::ccg::CcgInput> {
        let project = self.project_key(repo)?;
        let repo = project.as_str();
        use crate::ccg::{
            CallEdgeInfo, CcgInput, FileInfo, ImportEdgeInfo, SecurityFindingInfo, SymbolInfo,
        };

        // Get repo metadata
        let repo_meta = self
            .repos
            .get(repo)
            .ok_or_else(|| anyhow!("Repository not found: {}", repo))?;

        let repo_path = repo_meta.path.clone();
        drop(repo_meta);
        let mut files = Vec::new();
        self.for_each_indexed_file(&repo_path, |relative, content| {
            let path = relative.to_string_lossy().into_owned();
            files.push(FileInfo {
                language: detect_language_from_path(&path),
                path,
                size_bytes: content.len(),
            });
        });

        // Build symbol info
        let symbols: Vec<SymbolInfo> = self
            .symbols
            .get(repo)
            .map(|s| {
                s.iter()
                    .map(|sym| SymbolInfo {
                        name: sym.name.clone(),
                        kind: format!("{:?}", sym.kind),
                        file: sym.file_path.clone(),
                        start_line: sym.start_line,
                        end_line: sym.end_line,
                        signature: sym.signature.clone(),
                        doc_comment: sym.doc_comment.clone(),
                        is_public: true, // Would need visibility analysis
                        complexity: None,
                    })
                    .collect()
            })
            .unwrap_or_default();

        // Build call edges from call graph (if available)
        let call_edges: Vec<CallEdgeInfo> = self
            .call_graphs
            .get(repo)
            .map(|cg| {
                cg.iter_nodes()
                    .flat_map(|node| {
                        let node = node.value();
                        node.calls
                            .iter()
                            .map(|edge| CallEdgeInfo {
                                caller: node.name.clone(),
                                caller_file: node.file_path.clone(),
                                callee: edge.target.clone(),
                                callee_file: edge.file_path.clone(),
                                line: edge.line,
                            })
                            .collect::<Vec<_>>()
                    })
                    .collect()
            })
            .unwrap_or_default();

        // Build import edges - for now empty, would need import graph
        let import_edges: Vec<ImportEdgeInfo> = Vec::new();

        // Get security findings
        let security_findings: Vec<SecurityFindingInfo> = Vec::new();
        // Would need to run security scan and cache results

        Ok(CcgInput {
            repo_name: repo.to_string(),
            repo_url: None,
            files,
            symbols,
            call_edges,
            import_edges,
            security_findings,
        })
    }
}

/// Parse imports from file content
fn parse_imports_from_content(content: &str, file_path: &str) -> Vec<crate::incremental::Import> {
    let mut imports = Vec::new();

    for (line_num, line) in content.lines().enumerate() {
        let trimmed = line.trim();

        // JavaScript/TypeScript ES imports
        if trimmed.starts_with("import ") {
            if let Some(from_idx) = trimmed.find(" from ") {
                let path_part = &trimmed[from_idx + 7..];
                let import_path = path_part
                    .trim_matches(|c| c == '\'' || c == '"' || c == ';')
                    .to_string();

                imports.push(crate::incremental::Import {
                    source_file: std::path::PathBuf::from(file_path),
                    import_path,
                    imported_symbols: vec![],
                    import_type: crate::incremental::ImportType::EsModule,
                    line: line_num + 1,
                });
            }
        }
        // CommonJS require
        else if trimmed.contains("require(") {
            if let Some(start) = trimmed.find("require(") {
                let after = &trimmed[start + 8..];
                if let Some(end) = after.find(')') {
                    let import_path = after[..end]
                        .trim_matches(|c| c == '\'' || c == '"')
                        .to_string();

                    imports.push(crate::incremental::Import {
                        source_file: std::path::PathBuf::from(file_path),
                        import_path,
                        imported_symbols: vec![],
                        import_type: crate::incremental::ImportType::CommonJs,
                        line: line_num + 1,
                    });
                }
            }
        }
        // Python imports
        else if let Some(stripped) = trimmed.strip_prefix("from ") {
            let import_path = stripped.split_whitespace().next().unwrap_or("").to_string();
            if !import_path.is_empty() {
                imports.push(crate::incremental::Import {
                    source_file: std::path::PathBuf::from(file_path),
                    import_path,
                    imported_symbols: vec![],
                    import_type: crate::incremental::ImportType::Python,
                    line: line_num + 1,
                });
            }
        } else if let Some(stripped) = trimmed.strip_prefix("import ") {
            // Handle Go imports separately from Python
            if file_path.ends_with(".go") {
                let import_path = stripped
                    .trim_matches(|c| c == '"' || c == '(' || c == ')')
                    .to_string();

                if !import_path.is_empty() {
                    imports.push(crate::incremental::Import {
                        source_file: std::path::PathBuf::from(file_path),
                        import_path,
                        imported_symbols: vec![],
                        import_type: crate::incremental::ImportType::Go,
                        line: line_num + 1,
                    });
                }
            } else {
                // Python import
                let import_path = stripped.split_whitespace().next().unwrap_or("").to_string();
                if !import_path.is_empty() {
                    imports.push(crate::incremental::Import {
                        source_file: std::path::PathBuf::from(file_path),
                        import_path,
                        imported_symbols: vec![],
                        import_type: crate::incremental::ImportType::Python,
                        line: line_num + 1,
                    });
                }
            }
        }
        // Rust use statements
        else if let Some(stripped) = trimmed.strip_prefix("use ") {
            // Extract the full module path, removing the item/group at the end
            // e.g., "use crate::api::client::Client;" → "crate::api::client"
            // e.g., "use crate::api::{foo, bar};" → "crate::api"
            let cleaned = stripped.trim_end_matches(';').trim();

            let import_path = if let Some(brace_idx) = cleaned.find('{') {
                // Group import: take everything before the brace
                cleaned[..brace_idx].trim_end_matches("::").to_string()
            } else {
                // Single import: take all segments (resolver will try
                // progressively shorter paths)
                cleaned.to_string()
            };

            if !import_path.is_empty() {
                imports.push(crate::incremental::Import {
                    source_file: std::path::PathBuf::from(file_path),
                    import_path,
                    imported_symbols: vec![],
                    import_type: crate::incremental::ImportType::Rust,
                    line: line_num + 1,
                });
            }
        }
        // C/C++ includes
        else if let Some(stripped) = trimmed.strip_prefix("#include") {
            let import_path = stripped
                .trim()
                .trim_matches(|c| c == '"' || c == '<' || c == '>')
                .to_string();

            imports.push(crate::incremental::Import {
                source_file: std::path::PathBuf::from(file_path),
                import_path,
                imported_symbols: vec![],
                import_type: crate::incremental::ImportType::CppInclude,
                line: line_num + 1,
            });
        }
    }

    imports
}

/// Format a vulnerability finding for output
fn format_vuln_finding(v: &crate::supply_chain::DependencyVuln) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "### {} @ {}\n\n",
        v.dependency.name, v.dependency.version
    ));
    s.push_str(&format!("**Ecosystem**: {:?}\n", v.dependency.ecosystem));

    if let Some(ref upgrade) = v.upgrade_to {
        s.push_str(&format!("**Upgrade to**: {}\n\n", upgrade));
    }

    s.push_str("**Vulnerabilities**:\n\n");
    for vuln in &v.vulnerabilities {
        s.push_str(&format!("- **{}**: {}\n", vuln.id, vuln.summary));
        if !vuln.aliases.is_empty() {
            s.push_str(&format!("  - Aliases: {}\n", vuln.aliases.join(", ")));
        }
        if let Some(score) = vuln.cvss_score {
            s.push_str(&format!("  - CVSS: {:.1}\n", score));
        }
        if !vuln.fixed_versions.is_empty() {
            s.push_str(&format!(
                "  - Fixed in: {}\n",
                vuln.fixed_versions.join(", ")
            ));
        }
    }
    s.push('\n');
    s
}

/// Format a security finding for output
fn format_finding(f: &crate::security_rules::SecurityFinding) -> String {
    let mut s = String::new();
    s.push_str(&format!("### {} - {}\n\n", f.rule_id, f.rule_name));
    s.push_str(&format!("**File**: {}:{}\n", f.file_path, f.line));
    s.push_str(&format!("**Message**: {}\n", f.message));
    if !f.cwe.is_empty() {
        s.push_str(&format!("**CWE**: {}\n", f.cwe.join(", ")));
    }
    s.push_str(&format!("**Remediation**: {}\n\n", f.remediation));
    if !f.snippet.is_empty() {
        s.push_str("```\n");
        s.push_str(&f.snippet);
        s.push_str("\n```\n\n");
    }
    s
}

/// Parse severity threshold from string
fn parse_severity_threshold(threshold: Option<&str>) -> crate::taint::Severity {
    use crate::taint::Severity;
    match threshold {
        Some("critical") => Severity::Critical,
        Some("high") => Severity::High,
        Some("medium") => Severity::Medium,
        Some("low") => Severity::Low,
        Some("info") => Severity::Info,
        _ => Severity::Low,
    }
}

fn is_taint_scannable(path: &str) -> bool {
    matches!(
        Path::new(path).extension().and_then(|e| e.to_str()),
        Some(
            "py" | "js"
                | "ts"
                | "tsx"
                | "go"
                | "rs"
                | "php"
                | "java"
                | "rb"
                | "c"
                | "cpp"
                | "cs"
                | "kt"
        )
    )
}

/// OWASP Top 10 2021 categories
const OWASP_TOP10_CATEGORIES: &[(&str, &str)] = &[
    ("A01:2021", "Broken Access Control"),
    ("A02:2021", "Cryptographic Failures"),
    ("A03:2021", "Injection"),
    ("A04:2021", "Insecure Design"),
    ("A05:2021", "Security Misconfiguration"),
    ("A06:2021", "Vulnerable Components"),
    ("A07:2021", "Authentication Failures"),
    ("A08:2021", "Software Integrity Failures"),
    ("A09:2021", "Logging Failures"),
    ("A10:2021", "SSRF"),
];

/// CWE Top 25 vulnerability types
const CWE_TOP25_TYPES: &[(&str, &str)] = &[
    ("CWE-787", "Out-of-bounds Write"),
    ("CWE-79", "Cross-site Scripting (XSS)"),
    ("CWE-89", "SQL Injection"),
    ("CWE-416", "Use After Free"),
    ("CWE-78", "OS Command Injection"),
    ("CWE-20", "Improper Input Validation"),
    ("CWE-125", "Out-of-bounds Read"),
    ("CWE-22", "Path Traversal"),
    ("CWE-352", "Cross-Site Request Forgery"),
    ("CWE-434", "Unrestricted File Upload"),
    ("CWE-862", "Missing Authorization"),
    ("CWE-476", "NULL Pointer Dereference"),
    ("CWE-287", "Improper Authentication"),
    ("CWE-190", "Integer Overflow"),
    ("CWE-502", "Insecure Deserialization"),
    ("CWE-798", "Hardcoded Credentials"),
    ("CWE-918", "Server-Side Request Forgery"),
];

/// Format findings grouped by category (OWASP or CWE)
fn format_findings_by_category<'a, F>(
    findings: &'a [crate::security_rules::SecurityFinding],
    categories: &[(&str, &str)],
    get_cats: F,
) -> String
where
    F: Fn(&'a crate::security_rules::SecurityFinding) -> &'a Vec<String>,
{
    use std::collections::HashMap;

    let mut by_category: HashMap<String, Vec<_>> = HashMap::new();
    for f in findings {
        for cat in get_cats(f) {
            by_category.entry(cat.clone()).or_default().push(f);
        }
    }

    let mut output = String::new();
    for (cat_id, cat_name) in categories {
        if let Some(cat_findings) = by_category.get(*cat_id) {
            output.push_str(&format!(
                "## {} - {} ({})\n\n",
                cat_id,
                cat_name,
                cat_findings.len()
            ));
            for f in cat_findings {
                output.push_str(&format_finding(f));
            }
        }
    }
    output
}

/// Format findings grouped by severity level
fn format_findings_by_severity(findings: &[crate::security_rules::SecurityFinding]) -> String {
    use crate::taint::Severity;

    let mut output = String::new();

    let severity_groups = [
        (Severity::Critical, "🔴 Critical"),
        (Severity::High, "🟠 High"),
        (Severity::Medium, "🟡 Medium"),
        (Severity::Low, "🔵 Low"),
    ];

    for (severity, label) in severity_groups {
        let group: Vec<_> = findings.iter().filter(|f| f.severity == severity).collect();
        if !group.is_empty() {
            output.push_str(&format!("## {} ({})\n\n", label, group.len()));
            for f in group {
                output.push_str(&format_finding(f));
            }
        }
    }

    output
}

/// Detect language from file path
fn detect_language_from_path(path: &str) -> String {
    if path.ends_with(".py") {
        "python".to_string()
    } else if path.ends_with(".js") {
        "javascript".to_string()
    } else if path.ends_with(".ts") || path.ends_with(".tsx") {
        "typescript".to_string()
    } else if path.ends_with(".rs") {
        "rust".to_string()
    } else if path.ends_with(".go") {
        "go".to_string()
    } else if path.ends_with(".c") || path.ends_with(".h") {
        "c".to_string()
    } else if path.ends_with(".cpp")
        || path.ends_with(".cc")
        || path.ends_with(".cxx")
        || path.ends_with(".hpp")
    {
        "cpp".to_string()
    } else if path.ends_with(".java") {
        "java".to_string()
    } else if path.ends_with(".rb") {
        "ruby".to_string()
    } else if path.ends_with(".php") {
        "php".to_string()
    } else if path.ends_with(".cs") {
        "csharp".to_string()
    } else if path.ends_with(".swift") {
        "swift".to_string()
    } else if path.ends_with(".v")
        || path.ends_with(".vh")
        || path.ends_with(".sv")
        || path.ends_with(".svh")
    {
        "verilog".to_string()
    } else {
        "unknown".to_string()
    }
}

fn is_type_checkable_language(language: &str) -> bool {
    matches!(language, "python" | "javascript" | "typescript")
}

// Helper functions

fn expand_path(path: &Path) -> Result<PathBuf> {
    let path_str = path.to_string_lossy();
    if let Some(stripped) = path_str.strip_prefix("~") {
        let home = dirs::home_dir().ok_or_else(|| anyhow!("Cannot find home directory"))?;
        Ok(home.join(path_str.strip_prefix("~/").unwrap_or(stripped)))
    } else {
        Ok(path.to_path_buf())
    }
}

fn symbol_document_id(symbol: &Symbol, ordinal: usize) -> String {
    format!("{}:{ordinal}:{}", symbol.file_path, symbol.name)
}

fn project_indexes<T>(indexes: &DashMap<String, Arc<T>>, repo: Option<&str>) -> Vec<Arc<T>> {
    match repo {
        Some(name) => indexes
            .get(name)
            .map(|entry| Arc::clone(entry.value()))
            .into_iter()
            .collect(),
        None => indexes
            .iter()
            .map(|entry| Arc::clone(entry.value()))
            .collect(),
    }
}

fn watch_path_in_root(path: &Path, root: &Path) -> Option<PathBuf> {
    if path.starts_with(root)
        && !path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Some(path.components().collect());
    }
    // Keep the final component lexical: a changed symlink is an ineligible entry,
    // and deleted files have no inode left to canonicalize.
    let mut ancestor = path.parent()?;
    while !ancestor.exists() {
        ancestor = ancestor.parent()?;
    }
    let missing = path.strip_prefix(ancestor).ok()?;
    // A missing component followed by ".." cannot be resolved from disk.
    if missing
        .components()
        .any(|c| c == std::path::Component::ParentDir)
    {
        return None;
    }
    let canonical = crate::persist::canonicalize_repository(ancestor)
        .ok()?
        .join(missing.components().collect::<PathBuf>());
    if canonical.starts_with(root) {
        return Some(canonical);
    }
    crate::persist::canonicalize_repository(path)
        .ok()
        .filter(|p| p == root)
}

/// Git commands interpret path arguments relative to their work tree. A selected
/// project or directory can begin below it.
fn git_file_argument(git: &GitRepo, scope: &Path, path: &str) -> Result<String> {
    let absolute = validate_path(scope, path)?;
    let relative = absolute.strip_prefix(git.worktree())?;
    let argument = relative.to_str().context("Git file path is not UTF-8")?;
    #[cfg(windows)]
    {
        Ok(argument.replace('\\', "/"))
    }
    #[cfg(not(windows))]
    {
        Ok(argument.to_owned())
    }
}

/// Validate that a requested path is within the repository root to prevent path traversal attacks
fn validate_path(repo_root: &Path, requested: &str) -> Result<PathBuf> {
    let requested = Path::new(requested);
    if requested.has_root()
        || matches!(
            requested.components().next(),
            Some(std::path::Component::Prefix(_))
        )
    {
        return Err(anyhow!("Absolute paths not allowed"));
    }

    // Build and canonicalize the full path
    let full_path = repo_root.join(requested);

    // Registered roots and directory scopes were canonicalized before this
    // operation. Resolving a replaced root again would change its boundary.
    let canonical_path = crate::persist::canonicalize_repository(&full_path)
        .context("Path does not exist or cannot be accessed")?;
    if !canonical_path.starts_with(repo_root) {
        return Err(anyhow!(
            "Path traversal attempt blocked: path is outside repository"
        ));
    }

    Ok(canonical_path)
}

fn format_size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;

    if bytes >= MB {
        format!("{:.1}MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1}KB", bytes as f64 / KB as f64)
    } else {
        format!("{}B", bytes)
    }
}

fn get_file_icon(name: &str) -> &'static str {
    match name.rsplit('.').next() {
        // Rust Crab (\u{1f980})
        Some("rs") => "\u{1f980}",
        // Python Snake (\u{1f40d})
        Some("py") => "\u{1f40d}",
        // Lua Moon (\u{1f319})
        Some("lua") => "\u{1f319}",
        // Scroll (\u{1f4dc})
        Some("js" | "jsx") => "\u{1f4dc}",
        // Blue Book (\u{1f4d8})
        Some("ts" | "tsx") => "\u{1f4d8}",
        // Hamster Face (\u{1f439})
        Some("go") => "\u{1f439}",
        // Hot Beverage (\u{2615})
        Some("java") => "\u{2615}",
        // Gear (\u{2699}\u{fe0f})
        Some("c" | "h" | "cpp" | "hpp" | "cc") => "\u{2699}\u{fe0f}",
        // Memo (\u{1f4dd})
        Some("md") => "\u{1f4dd}",
        // Clipboard (\u{1f4cb})
        Some("json") => "\u{1f4cb}",
        // Gear (\u{2699}\u{fe0f})
        Some("toml" | "yaml" | "yml") => "\u{2699}\u{fe0f}",
        // Globe with Meridians (\u{1f310})
        Some("html") => "\u{1f310}",
        // Artist Palette (\u{1f3a8})
        Some("css" | "scss") => "\u{1f3a8}",
        // Page Facing Up (\u{1f4c4})
        _ => "\u{1f4c4}",
    }
}

fn get_language_id(path: &str) -> &'static str {
    match path.rsplit('.').next() {
        Some("rs") => "rust",
        Some("py") => "python",
        Some("js") => "javascript",
        Some("jsx") => "jsx",
        Some("ts") => "typescript",
        Some("tsx") => "tsx",
        Some("go") => "go",
        Some("java") => "java",
        Some("c" | "h") => "c",
        Some("cpp" | "hpp" | "cc") => "cpp",
        Some("md") => "markdown",
        Some("json") => "json",
        Some("toml") => "toml",
        Some("yaml" | "yml") => "yaml",
        Some("html") => "html",
        Some("css") => "css",
        Some("scss") => "scss",
        Some("sh" | "bash") => "bash",
        _ => "",
    }
}

fn calculate_relevance(line: &str, query: &str) -> f32 {
    let mut score = 1.0;

    // Exact match bonus
    if line.contains(query) {
        score += 2.0;
    }

    // Word boundary bonus
    let words: Vec<&str> = line.split_whitespace().collect();
    for word in &words {
        if word.to_lowercase() == query {
            score += 3.0;
        }
    }

    // Definition-like patterns get bonus
    if line.contains("fn ")
        || line.contains("def ")
        || line.contains("func ")
        || line.contains("class ")
        || line.contains("struct ")
    {
        score += 1.5;
    }

    // Shorter lines with match are more relevant
    score += (100.0 / line.len() as f32).min(1.0);

    score
}

fn extract_imports(content: &str, _path: &str) -> Vec<String> {
    let mut imports = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();

        // Detect imports across languages:
        // - Rust: use
        // - Python: import, from
        // - JavaScript/TypeScript: import, require()
        // - Go: import
        // - C/C++: #include
        let is_import = trimmed.starts_with("use ")
            || trimmed.starts_with("import ")
            || trimmed.starts_with("from ")
            || trimmed.contains("require(")
            || trimmed.starts_with("#include");

        if is_import {
            imports.push(trimmed.to_string());
        }
    }

    imports
}

mod dirs {
    use std::path::PathBuf;

    pub fn home_dir() -> Option<PathBuf> {
        directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf())
    }
}

fn get_language_from_path(path: &str) -> String {
    match path.rsplit('.').next() {
        Some("rs") => "rust",
        Some("py") => "python",
        Some("js") | Some("jsx") => "javascript",
        Some("ts") | Some("tsx") => "typescript",
        Some("go") => "go",
        Some("java") => "java",
        Some("c") | Some("h") => "c",
        Some("cpp") | Some("hpp") | Some("cc") | Some("cxx") => "cpp",
        Some("cs") => "csharp",
        _ => "unknown",
    }
    .to_string()
}

#[cfg(test)]
mod project_content_tests {
    use super::*;

    #[tokio::test]
    async fn pending_lsp_queries_allow_an_edit_to_publish() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("project");
        std::fs::create_dir(&root)?;
        let source = root.join("lib.rs");
        std::fs::write(&source, "pub fn before() {}")?;
        let options = EngineOptions {
            lsp_config: LspConfig {
                enabled: true,
                enabled_languages: HashMap::from([("rust".to_owned(), true)]),
                server_paths: HashMap::from([(
                    "rust".to_owned(),
                    fixture.path().join("missing-server"),
                )]),
                ..LspConfig::default()
            },
            ..EngineOptions::default()
        };
        let engine =
            CodeIntelEngine::with_options(fixture.path().join("cache"), vec![root], options)
                .await?;
        engine.complete_initialization().await?;
        let paused = engine
            .lsp_manager
            .as_ref()
            .context("missing LSP manager")?
            .pause_requests()
            .await;
        let registry = crate::tool_handlers::ToolRegistry::new();
        let args =
            serde_json::json!({"repo": "project", "symbol": "before", "path": "lib.rs", "line": 1});
        let tools = [
            "get_symbol_definition",
            "find_references",
            "impact_of",
            "get_hover_info",
            "get_type_info",
            "go_to_definition",
        ];
        let mut pending = Vec::new();
        for tool in tools {
            let mut query = Box::pin(registry.dispatch(tool, &engine, args.clone()));
            tokio::select! {
                biased;
                result = &mut query => panic!("{tool} did not wait for LSP: {result:?}"),
                _ = std::future::ready(()) => {}
            }
            pending.push(query);
        }
        // The nonblocking probe also prevents a regression from deadlocking this runtime.
        assert!(
            engine.symbols.try_get_mut("project").is_present(),
            "LSP held the symbol shard"
        );
        std::fs::write(&source, "pub fn after() {}")?;
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            engine.reindex(Some("project")),
        )
        .await??;
        let symbols = engine
            .find_symbols("project", None, None, None, None)
            .await?;
        assert!(
            symbols.contains("after") && !symbols.contains("before"),
            "{symbols}"
        );
        drop(paused);
        for (tool, query) in tools.into_iter().zip(pending) {
            let result = query.await?;
            let expected = match tool {
                "get_type_info" => "No type information available",
                "get_hover_info" | "go_to_definition" => "after",
                _ => "pub fn before()",
            };
            assert!(result.contains(expected), "{tool}: {result}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn definition_handles_source_shortened_before_refresh_and_large_context() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("project");
        std::fs::create_dir(&root)?;
        let source = root.join("lib.rs");
        std::fs::write(&source, "\n\n\nfn before() {}")?;
        let engine = CodeIntelEngine::new(fixture.path().join("cache"), vec![root]).await?;
        engine.complete_initialization().await?;
        let definition = engine
            .get_symbol_definition("project", "before", usize::MAX)
            .await?;
        assert!(definition.contains("fn before()"), "{definition}");
        std::fs::write(source, "")?;
        let shortened = engine.get_symbol_definition("project", "before", 0).await?;
        assert!(!shortened.contains("fn before()"), "{shortened}");
        Ok(())
    }

    #[tokio::test]
    async fn reference_previews_preserve_utf8_boundaries() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("project");
        std::fs::create_dir(&root)?;
        let line = format!("// {}éapple", "a".repeat(76));
        std::fs::write(root.join("lib.rs"), line)?;
        let engine = CodeIntelEngine::new(fixture.path().join("cache"), vec![root]).await?;
        engine.complete_initialization().await?;
        let refs = engine
            .find_references("project", "apple", false, None)
            .await?;
        assert!(refs.contains(&format!("{}`", "a".repeat(76))), "{refs}");
        Ok(())
    }

    #[tokio::test]
    async fn type_error_filter_uses_project_relative_test_paths() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let project = fixture.path().join("project");
        let tests = project.join("tests");
        std::fs::create_dir_all(tests.join("nested"))?;
        std::fs::write(
            tests.join("nested/example.py"),
            "def example():\n    return 1\n",
        )?;
        let engine = CodeIntelEngine::new(fixture.path().join("cache"), vec![project]).await?;
        engine.complete_initialization().await?;
        let scope = tests.to_str().context("fixture path")?;
        let skipped = engine
            .check_type_errors(scope, "nested/example.py", None)
            .await?;
        assert!(skipped.contains("Skipped: test file"), "{skipped}");
        let skipped = engine.check_type_errors(scope, ".", None).await?;
        assert!(skipped.contains("**Files analyzed**: 0"), "{skipped}");
        let included = engine.check_type_errors(scope, ".", Some(false)).await?;
        assert!(included.contains("**Files analyzed**: 1"), "{included}");
        Ok(())
    }

    #[tokio::test]
    async fn security_subdirectory_reads_its_owners_coverage() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let project = fixture.path().join("project");
        let scope = project.join("nested");
        let other = fixture.path().join("nested");
        std::fs::create_dir_all(&scope)?;
        std::fs::create_dir(&other)?;
        std::fs::write(scope.join("source.py"), "print(1)")?;
        std::fs::write(scope.join("unread.py"), [0xff, 0xfe])?;
        std::fs::write(project.join("outside.py"), [0xff, 0xfe])?;
        std::fs::write(other.join("other.py"), [0xff, 0xfe])?;
        let engine =
            CodeIntelEngine::new(fixture.path().join("cache"), vec![project, other]).await?;
        engine.complete_initialization().await?;
        let mut files = Vec::new();
        let (count, coverage) = engine.visit_security_sources(
            scope.to_str().unwrap(),
            None,
            false,
            |_| true,
            |file, _| files.push(file.to_owned()),
        )?;
        assert_eq!(count, 1);
        assert_eq!(files, ["source.py"]);
        assert_eq!(
            coverage,
            "Coverage incomplete: could not index source `unread.py`.\n"
        );
        Ok(())
    }

    #[test]
    fn watch_normalizes_dotted_paths_and_preserves_deleted_file_names() -> Result<()> {
        let workspace = tempfile::tempdir()?;
        let root = crate::persist::canonicalize_repository(workspace.path())?;
        let file = root.join("nested").join("gone.rs");
        let event = root.join("nested").join(".").join("gone.rs");
        assert_eq!(
            watch_path_in_root(&event, &root).unwrap().as_os_str(),
            file.as_os_str()
        );
        assert!(watch_path_in_root(&root.join("absent/../../outside"), &root).is_none());
        Ok(())
    }

    #[tokio::test]
    async fn failed_startup_reports_the_cause_and_retries() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("project");
        std::fs::create_dir(&root)?;
        let engine = CodeIntelEngine::new(fixture.path().join("cache"), vec![root.clone()]).await?;
        std::fs::remove_dir(&root)?;
        assert!(engine.complete_initialization().await.is_err());
        assert!(engine
            .get_index_status(None)
            .await?
            .contains("Project root is unavailable"));
        std::fs::create_dir(&root)?;
        std::fs::write(root.join("lib.rs"), "pub fn recovered() {}")?;
        engine.reindex(Some("project")).await?;
        assert!(engine.is_fully_initialized());
        assert!(engine.indexing_progress_message().is_none());
        Ok(())
    }

    #[tokio::test]
    async fn full_inventory_tools_survive_limits_and_file_replacement() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("project");
        std::fs::create_dir(&root)?;
        for name in ["a", "b"] {
            std::fs::write(
                root.join(format!("{name}.rs")),
                format!("pub fn {name}() {{ let magpie = 1; }}"),
            )?;
        }
        std::fs::write(root.join("0.unsupported"), "auxiliary")?;
        let mut engine =
            CodeIntelEngine::new(fixture.path().join("cache"), vec![root.clone()]).await?;
        engine.limits.max_cached_files = 1;
        engine.limits.max_index_files = 2;
        engine.complete_initialization().await?;
        for mode in ["hybrid", "bm25"] {
            let result = engine
                .hybrid_search("magpie", Some("project"), 10, mode, None)
                .await?;
            assert!(
                result.contains("a.rs") && result.contains("b.rs"),
                "{result}"
            );
        }
        let result = engine
            .search_chunks("magpie", Some("project"), None, 10, None)
            .await?;
        assert!(
            result.contains("a.rs") && result.contains("b.rs"),
            "{result}"
        );
        let result = engine
            .find_references("project", "magpie", true, None)
            .await?;
        assert!(
            result.contains("a.rs") && result.contains("b.rs"),
            "{result}"
        );
        let result = engine.get_chunk_stats("project").await?;
        assert!(result.contains("**Files processed**: 2"), "{result}");
        let canonical = crate::persist::canonicalize_repository(&root)?;
        assert_eq!(
            engine.with_project_chunks(&canonical, |cache| cache.files_chunked)?,
            2
        );
        engine.reindex(Some("project")).await?;
        assert_eq!(
            engine.with_project_chunks(&canonical, |cache| cache.files_chunked)?,
            2
        );
        std::fs::remove_file(root.join("a.rs"))?;
        std::fs::write(root.join("b.rs"), "pub fn waxwing() {}")?;
        engine.reindex(Some("project")).await?;
        let result = engine
            .hybrid_search("magpie", Some("project"), 10, "bm25", None)
            .await?;
        assert!(result.contains("**Results**: 0"), "{result}");
        let result = engine
            .search_chunks("waxwing", Some("project"), None, 10, None)
            .await?;
        assert!(result.contains("b.rs"), "{result}");
        assert_eq!(
            engine.with_project_chunks(&canonical, |cache| cache.files_chunked)?,
            3
        );
        Ok(())
    }

    #[tokio::test]
    async fn text_search_covers_indexed_files_beyond_the_content_cache() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("project");
        std::fs::create_dir(&root)?;
        std::fs::write(root.join("a.rs"), "pub fn bluejay() {}")?;
        std::fs::write(root.join("b.rs"), "pub fn grebe() {}")?;
        let mut engine = CodeIntelEngine::new(fixture.path().join("cache"), vec![root]).await?;
        engine.limits.max_cached_files = 1;
        engine.complete_initialization().await?;
        for word in ["bluejay", "grebe"] {
            let result = engine
                .search_code(Some("project"), word, None, 1, None)
                .await?;
            assert!(result.contains(&format!("pub fn {word}")), "{result}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod refresh_tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stalled_neural_provider_keeps_the_published_generation_readable() -> Result<()> {
        // Fail the first refresh request after startup, then retry it with a
        // deliberately blocked provider to check both visibility and recovery.
        struct Backend {
            call: AtomicUsize,
            started: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
            resume: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        }
        impl crate::neural::EmbeddingBackend for Backend {
            fn dimension(&self) -> usize {
                2
            }
            fn embed(&self, _: &str) -> Result<Vec<f32>> {
                Ok(vec![1.0, 0.0])
            }
            fn embed_batch(&self, texts: &[String]) -> Result<Vec<Vec<f32>>> {
                match self.call.fetch_add(1, Ordering::Relaxed) {
                    1 => return Err(anyhow!("unavailable")),
                    2 => {
                        self.started
                            .lock()
                            .unwrap()
                            .take()
                            .unwrap()
                            .send(())
                            .unwrap();
                        self.resume
                            .lock()
                            .unwrap()
                            .recv_timeout(std::time::Duration::from_secs(5))?;
                    }
                    _ => {}
                }
                Ok(vec![vec![1.0, 0.0]; texts.len()])
            }
        }
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("project");
        std::fs::create_dir(&root)?;
        let path = root.join("api.py");
        std::fs::write(&path, "def old():\n    return 1")?;
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        let backend = Backend {
            call: AtomicUsize::new(0),
            started: std::sync::Mutex::new(Some(started_tx)),
            resume: std::sync::Mutex::new(resume_rx),
        };
        let mut engine = CodeIntelEngine::new(fixture.path().join("cache"), vec![root]).await?;
        engine.neural_engine = Some(Arc::new(NeuralEngine::with_test_backend(Arc::new(backend))));
        let engine = Arc::new(engine);
        engine.complete_initialization().await?;
        std::fs::write(path, "def new():\n    return 2")?;
        engine.reindex(Some("project")).await?;
        assert!(engine
            .neural_search(Some("project"), "new", 5)
            .await?
            .contains("No results"));
        let writer = {
            let engine = engine.clone();
            tokio::spawn(async move { engine.reindex(Some("project")).await })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), started_rx).await??;
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            engine.read_generations(Some("project")),
        )
        .await?;
        let symbols = engine
            .find_symbols("project", None, None, None, None)
            .await?;
        assert!(symbols.contains("new"), "{symbols}");
        drop(read);
        resume_tx.send(())?;
        writer.await??;
        assert!(engine
            .neural_search(Some("project"), "new", 5)
            .await?
            .contains("def new"));
        Ok(())
    }

    #[tokio::test]
    async fn refresh_requested_during_an_active_scan_validates_again() -> Result<()> {
        let workspace = tempfile::tempdir()?;
        let root = crate::persist::canonicalize_repository(workspace.path())?;
        let source = root.join("lib.rs");
        std::fs::write(&source, "pub fn old_name() {}")?;
        let cache = tempfile::tempdir()?;
        let engine = CodeIntelEngine::new(cache.path().into(), vec![root.clone()]).await?;
        engine.complete_initialization().await?;
        let project = &engine.projects[&root];
        let guard = project.state.lock().await;
        // A scan has already read the old bytes when the caller makes an edit.
        let in_flight = project.started_scan.fetch_add(1, Ordering::AcqRel) + 1;
        std::fs::write(&source, "pub fn new_name() {}")?;
        let trailing = engine.refresh_project(&root, None);
        tokio::pin!(trailing);
        tokio::select! { biased; _ = &mut trailing => panic!("writer lock was bypassed"), _ = std::future::ready(()) => () }
        project.completed_scan.store(in_flight, Ordering::Release);
        drop(guard);
        assert_eq!(trailing.await?, 1);
        assert_eq!(
            project.completed_scan.load(Ordering::Acquire),
            in_flight + 1
        );
        Ok(())
    }

    #[tokio::test]
    async fn overlapping_manual_refreshes_share_one_completed_scan() -> Result<()> {
        let workspace = tempfile::tempdir()?;
        let root = crate::persist::canonicalize_repository(workspace.path())?;
        let cache = tempfile::tempdir()?;
        let engine = CodeIntelEngine::new(cache.path().into(), vec![root.clone()]).await?;
        engine.complete_initialization().await?;
        let project = &engine.projects[&root];
        let before = project.completed_scan.load(Ordering::Acquire);
        let guard = project.state.lock().await;
        let a = engine.refresh_project(&root, None);
        let b = engine.refresh_project(&root, None);
        tokio::pin!(a, b);
        tokio::select! { biased; _ = &mut a => panic!("writer lock was bypassed"), _ = std::future::ready(()) => () }
        tokio::select! { biased; _ = &mut b => panic!("writer lock was bypassed"), _ = std::future::ready(()) => () }
        drop(guard);
        tokio::try_join!(a, b)?;
        assert_eq!(project.completed_scan.load(Ordering::Acquire), before + 1);
        Ok(())
    }
}
