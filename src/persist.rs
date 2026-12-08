//! Persistent index storage and watch mode for incremental updates
//!
//! Saves index to disk and watches for file changes to update incrementally.

use anyhow::{Context, Result};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::callgraph::CallNode;
use crate::search::SearchDocument;
use crate::symbols::Symbol;

/// Return the canonical identity used for project keys and persistent filenames.
///
/// # Errors
/// Returns the filesystem error if the project cannot be resolved.
pub fn canonicalize_repository(path: &Path) -> std::io::Result<PathBuf> {
    let canonical = path.canonicalize()?;
    #[cfg(windows)]
    {
        let portable = normalize_repository_path(canonical.clone());
        // Trailing dots and reserved device names can require verbatim mode.
        if portable != canonical && portable.canonicalize().ok().as_ref() == Some(&canonical) {
            return Ok(portable);
        }
    }
    Ok(canonical)
}

pub(crate) fn normalize_repository_path(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        use std::path::{Component, Prefix};
        if let Some(Component::Prefix(prefix)) = path.components().next() {
            let wide: Vec<_> = path.as_os_str().encode_wide().collect();
            let normalized = match prefix.kind() {
                Prefix::VerbatimDisk(_) => wide[4..].to_vec(),
                Prefix::VerbatimUNC(_, _) => [vec![92, 92], wide[8..].to_vec()].concat(),
                _ => return path,
            };
            return PathBuf::from(std::ffi::OsString::from_wide(&normalized));
        }
    }
    path
}

/// File metadata for change detection
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMetadata {
    pub path: PathBuf,
    pub content_hash: String,
    pub modified_time: u64,
    pub size: u64,
    pub symbols: Vec<Symbol>,
    /// Prepared BM25 input, bound to content_hash along with the symbols.
    pub document: Option<SearchDocument>,
    /// Unresolved file-local calls, linked after all project definitions are known.
    pub call_nodes: Option<Vec<CallNode>>,
}

/// Persisted index structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedIndex {
    pub version: u32,
    pub created_at: u64,
    pub updated_at: u64,
    pub repo_root: PathBuf,
    pub files: HashMap<PathBuf, FileMetadata>,
}

/// Serializes the single staging slot with every publisher and orphan recovery.
struct SnapshotPublication {
    _lock: std::fs::File,
    stage: PathBuf,
}

impl SnapshotPublication {
    fn begin(target: &Path) -> Result<Self> {
        let name = target
            .file_name()
            .context("Snapshot path has no filename")?;
        let sibling = |suffix: &str| {
            let mut filename = name.to_os_string();
            filename.push(suffix);
            target.with_file_name(filename)
        };
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options.open(sibling(".lock"))?;
        lock.lock()
            .context("Could not lock snapshot for publication")?;
        let stage = sibling(".stage");
        match std::fs::remove_file(&stage) {
            Ok(()) => debug!("Removed interrupted snapshot staging file {:?}", stage),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("Could not recover staged snapshot"),
        }
        Ok(Self { _lock: lock, stage })
    }
}

impl PersistedIndex {
    const CURRENT_VERSION: u32 = 3;
    const MAGIC: &'static [u8] = b"NARSILIDX";

    pub fn new(repo_root: PathBuf) -> Self {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        Self {
            version: Self::CURRENT_VERSION,
            created_at: now,
            updated_at: now,
            repo_root,
            files: HashMap::new(),
        }
    }

    /// Load index from disk
    pub fn load(path: &Path) -> Result<Self> {
        let data = std::fs::read(path).context("Failed to read index file")?;
        let encoded = data
            .strip_prefix(Self::MAGIC)
            .context("Unrecognized index snapshot format")?;
        let (digest, payload) = encoded
            .split_at_checked(32)
            .context("Truncated index snapshot")?;
        anyhow::ensure!(
            digest == &Sha256::digest(payload)[..],
            "Index snapshot checksum mismatch"
        );
        let index: Self = postcard::from_bytes(payload).context("Failed to deserialize index")?;

        if index.version != Self::CURRENT_VERSION {
            return Err(anyhow::anyhow!(
                "Index version mismatch: {} != {}",
                index.version,
                Self::CURRENT_VERSION
            ));
        }

        Ok(index)
    }

    /// Save index to disk
    pub fn save(&self, path: &Path) -> Result<()> {
        let data = postcard::to_stdvec(self).context("Failed to serialize index")?;

        use std::io::Write;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let publication = SnapshotPublication::begin(path)?;
        let mut staged = tempfile::Builder::new()
            .prefix(
                publication
                    .stage
                    .file_name()
                    .context("Invalid staging path")?,
            )
            .rand_bytes(0)
            .tempfile_in(parent)?;
        staged.write_all(Self::MAGIC)?;
        staged.write_all(&Sha256::digest(&data))?;
        staged
            .write_all(&data)
            .context("Failed to write staged index")?;
        staged
            .as_file()
            .sync_all()
            .context("Failed to sync staged index")?;
        staged.persist(path).context("Failed to publish index")?;
        #[cfg(unix)]
        std::fs::File::open(parent)?.sync_all()?;

        Ok(())
    }

    /// Check if a file needs re-indexing
    pub fn needs_reindex(&self, path: &Path) -> Result<bool> {
        let metadata = std::fs::metadata(path)?;
        let size = metadata.len();

        if let Some(cached) = self.files.get(path) {
            if cached.size != size {
                return Ok(true);
            }

            // Equal sizes and timestamps do not establish equal source bytes.
            let hash = hash_file(path)?;
            Ok(hash != cached.content_hash)
        } else {
            Ok(true)
        }
    }

    /// Update file in index
    pub fn update_file(&mut self, path: PathBuf, symbols: Vec<Symbol>) -> Result<()> {
        let metadata = std::fs::metadata(&path)?;
        let hash = hash_file(&path)?;

        self.files.insert(
            path.clone(),
            FileMetadata {
                path,
                content_hash: hash,
                modified_time: metadata
                    .modified()?
                    .duration_since(SystemTime::UNIX_EPOCH)?
                    .as_secs(),
                size: metadata.len(),
                symbols,
                document: None,
                call_nodes: None,
            },
        );

        self.updated_at = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        Ok(())
    }

    /// Remove file from index
    pub fn remove_file(&mut self, path: &Path) {
        self.files.remove(path);
        self.updated_at = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
    }

    /// Get all symbols across all files
    pub fn all_symbols(&self) -> Vec<&Symbol> {
        self.files.values().flat_map(|f| f.symbols.iter()).collect()
    }

    /// Get symbols for a specific file
    pub fn file_symbols(&self, path: &Path) -> Option<&[Symbol]> {
        self.files.get(path).map(|f| f.symbols.as_slice())
    }
}

/// Compute SHA256 hash of file content
fn hash_file(path: &Path) -> Result<String> {
    let content = std::fs::read(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&content);
    Ok(format!("{:x}", hasher.finalize()))
}

/// Index storage manager
pub struct IndexStore {
    index_dir: PathBuf,
    project_dirs: HashMap<PathBuf, PathBuf>,
}

impl IndexStore {
    pub fn new(index_dir: PathBuf) -> Result<Self> {
        Self::for_projects(index_dir, HashMap::new())
    }

    pub(crate) fn for_projects(
        index_dir: PathBuf,
        project_dirs: HashMap<PathBuf, PathBuf>,
    ) -> Result<Self> {
        std::fs::create_dir_all(&index_dir)?;
        Ok(Self {
            index_dir,
            project_dirs,
        })
    }

    pub(crate) fn resolve_directories(
        directories: HashMap<PathBuf, PathBuf>,
    ) -> Result<HashMap<PathBuf, PathBuf>> {
        let mut resolved = HashMap::new();
        for (root, directory) in directories {
            std::fs::create_dir_all(&directory)?;
            let key = canonicalize_repository(&root)?;
            let cache = canonicalize_repository(&directory)?;
            if let Some(previous) = resolved.insert(key, cache.clone()) {
                anyhow::ensure!(
                    previous == cache,
                    "Conflicting snapshot locations for {}",
                    root.display()
                );
            }
        }
        Ok(resolved)
    }

    /// Get the index file path for a repository
    pub fn index_path(&self, repo_root: &Path) -> PathBuf {
        let canonical = canonicalize_repository(repo_root)
            .unwrap_or_else(|_| normalize_repository_path(repo_root.to_owned()));
        let directory = self.project_dirs.get(&canonical).unwrap_or(&self.index_dir);
        Self::slot(directory, &canonical)
    }

    fn slot(directory: &Path, root: &Path) -> PathBuf {
        let hash = format!("{:x}", Sha256::digest(root.as_os_str().as_encoded_bytes()));
        directory.join(format!("{}.idx", &hash[..16]))
    }

    fn read_slot(slot: &Path, root: &Path) -> Result<Option<PersistedIndex>> {
        let _publication = SnapshotPublication::begin(slot)?;
        if !slot.exists() {
            return Ok(None);
        }
        Self::validate_slot(slot, root).map(Some)
    }

    fn validate_slot(slot: &Path, root: &Path) -> Result<PersistedIndex> {
        let mut index = PersistedIndex::load(slot)?;
        let source = index.repo_root.clone();
        anyhow::ensure!(
            canonicalize_repository(&source)? == root,
            "Snapshot belongs to a different project"
        );
        if source == root {
            anyhow::ensure!(
                index
                    .files
                    .iter()
                    .all(|(path, file)| path == &file.path && path.starts_with(root)),
                "Snapshot contains unexpected project paths"
            );
        } else {
            let mut files = HashMap::with_capacity(index.files.len());
            for (key, mut file) in index.files {
                anyhow::ensure!(
                    key == file.path,
                    "Snapshot contains inconsistent file paths"
                );
                file.path = root.join(key.strip_prefix(&source)?);
                files.insert(file.path.clone(), file);
            }
            index.repo_root = root.to_owned();
            index.files = files;
        }
        Ok(index)
    }

    /// Read the current snapshot and recover a previous Windows extended-path slot.
    #[must_use]
    pub fn load(&self, repo_root: &Path) -> Option<PersistedIndex> {
        let root = canonicalize_repository(repo_root).ok()?;
        let path = self.index_path(&root);
        let current = match Self::read_slot(&path, &root) {
            Ok(index) => index,
            Err(error) => {
                warn!("Cannot load index {}: {error:#}", path.display());
                None
            }
        };
        #[cfg(windows)]
        if let Err(error) = self.recover_windows_slot(&path, &root, current.is_some()) {
            warn!(
                "Cannot recover Windows snapshot for {}: {error:#}",
                root.display()
            );
        } else if current.is_none() && path.exists() {
            return Self::read_slot(&path, &root).ok().flatten();
        }
        current
    }

    // Older clients hashed the verbatim GetFinalPathNameByHandle path. Only
    // touch that exact slot, and only after verifying the embedded root.
    #[cfg(windows)]
    fn recover_windows_slot(&self, current: &Path, root: &Path, have_current: bool) -> Result<()> {
        let legacy = Self::slot(
            current.parent().context("Missing snapshot directory")?,
            &root.canonicalize()?,
        );
        if legacy == current || !legacy.exists() {
            return Ok(());
        }
        let _publication = SnapshotPublication::begin(&legacy)?;
        if !legacy.exists() {
            return Ok(());
        }
        if let Ok(index) = Self::validate_slot(&legacy, root) {
            if !have_current {
                index.save(current)?;
            }
        } else if have_current {
            // Version 2 did not persist search documents or a checksum. The
            // existing canonical slot has already been rebuilt from source.
            let bytes = std::fs::read(&legacy)?;
            let Ok(((2, _, _, original), _)) =
                postcard::take_from_bytes::<(u32, u64, u64, PathBuf)>(&bytes)
            else {
                return Ok(());
            };
            if canonicalize_repository(&original)? != root {
                return Ok(());
            }
        } else {
            return Ok(());
        }
        std::fs::remove_file(&legacy)?;
        Ok(())
    }

    /// Load or create index for a repository
    pub fn load_or_create(&self, repo_root: &Path) -> Result<PersistedIndex> {
        Ok(self
            .load(repo_root)
            .unwrap_or_else(|| PersistedIndex::new(repo_root.to_path_buf())))
    }

    /// Save index for a repository
    pub fn save(&self, index: &PersistedIndex) -> Result<()> {
        let index_path = self.index_path(&index.repo_root);
        index.save(&index_path)?;
        #[cfg(windows)]
        if let Err(error) = self.recover_windows_slot(
            &index_path,
            &canonicalize_repository(&index.repo_root)?,
            true,
        ) {
            warn!("Could not retire old Windows index: {error:#}");
        }
        info!("Saved index to {:?}", index_path);
        Ok(())
    }

    /// List all cached repositories
    pub fn list_cached(&self) -> Result<Vec<PathBuf>> {
        let mut repos = Vec::new();

        let directories: std::collections::HashSet<_> = std::iter::once(&self.index_dir)
            .chain(self.project_dirs.values())
            .collect();
        for directory in directories {
            for entry in std::fs::read_dir(directory)? {
                let path = entry?.path();
                if path.extension().is_some_and(|extension| extension == "idx") {
                    if let Ok(index) = PersistedIndex::load(&path) {
                        repos.push(index.repo_root);
                    }
                }
            }
        }
        Ok(repos)
    }
}

mod watch;
pub use watch::{AsyncFileWatcher, ChangeType, FileChange, FileWatcher};

/// Incremental indexer that combines persistence and watching
#[cfg(feature = "native")]
pub struct IncrementalIndexer {
    store: IndexStore,
    index: Arc<RwLock<PersistedIndex>>,
    watcher: Option<FileWatcher>,
}

#[cfg(feature = "native")]
impl IncrementalIndexer {
    pub fn new(index_dir: PathBuf, repo_root: &Path) -> Result<Self> {
        let store = IndexStore::new(index_dir)?;
        let index = store.load_or_create(repo_root)?;

        Ok(Self {
            store,
            index: Arc::new(RwLock::new(index)),
            watcher: None,
        })
    }

    /// Enable watch mode
    pub fn enable_watch(&mut self, repo_root: &Path) -> Result<()> {
        let mut watcher = FileWatcher::new()?;
        watcher.watch(repo_root)?;
        self.watcher = Some(watcher);
        Ok(())
    }

    /// Check for and process file changes
    pub fn process_changes<F>(&self, mut reindex_fn: F) -> Result<usize>
    where
        F: FnMut(&Path) -> Result<Vec<Symbol>>,
    {
        let mut changes = match &self.watcher {
            Some(w) => w.poll_changes(),
            None => return Ok(0),
        };

        if changes.is_empty() {
            return Ok(0);
        }

        let mut index = self.index.write();
        if changes
            .iter()
            .any(|change| change.change_type == ChangeType::Reconcile)
        {
            changes = watch::reconcile_files(&index)?;
        }
        let mut count = 0;

        for change in changes {
            match change.change_type {
                ChangeType::Created | ChangeType::Modified => {
                    debug!("Re-indexing: {:?}", change.path);
                    match reindex_fn(&change.path) {
                        Ok(symbols) => {
                            index.update_file(change.path, symbols)?;
                            count += 1;
                        }
                        Err(e) => {
                            warn!("Failed to index {:?}: {}", change.path, e);
                        }
                    }
                }
                ChangeType::Reconcile => continue,
                ChangeType::Deleted => {
                    debug!("Removing from index: {:?}", change.path);
                    index.remove_file(&change.path);
                    count += 1;
                }
            }
        }

        if count > 0 {
            self.store.save(&index)?;
        }

        Ok(count)
    }

    /// Get a read reference to the index
    pub fn index(&self) -> Arc<RwLock<PersistedIndex>> {
        Arc::clone(&self.index)
    }

    /// Force save the current index
    pub fn save(&self) -> Result<()> {
        let index = self.index.read();
        self.store.save(&index)
    }

    /// Get files that need re-indexing
    pub fn files_needing_reindex(&self) -> Result<Vec<PathBuf>> {
        let index = self.index.read();
        let mut needs_reindex = Vec::new();

        for path in index.files.keys() {
            if !path.exists() || index.needs_reindex(path)? {
                needs_reindex.push(path.clone());
            }
        }

        Ok(needs_reindex)
    }
}

/// Run the file watcher in background using an async event-driven loop.
///
/// The function exits cleanly when:
/// * The shutdown channel's only `Sender` is dropped (`recv()` returns
///   `Err(Closed)`), or
/// * A `()` value is sent on the shutdown channel.
///
/// **Bug history (issue #26):** the spawn site in `main.rs` used to drop the
/// shutdown sender immediately after creating it, so the receiver here saw
/// `Closed` on the first poll and the watcher exited milliseconds after
/// startup — silently disabling `--watch`. Use `spawn_watch_mode` (below)
/// from new call sites; it returns the sender so the caller cannot forget to
/// keep it alive.
pub async fn run_watch_mode(
    engine: Arc<crate::index::CodeIntelEngine>,
    shutdown: tokio::sync::broadcast::Receiver<()>,
) {
    info!("Starting async watch mode background task");

    if let Some(registration) = engine.create_async_file_watcher() {
        watch_registered(engine, registration, shutdown).await;
    }
}

/// Registered watcher and its bounded receiver of coalesced file changes.
pub type WatchRegistration = (AsyncFileWatcher, mpsc::Receiver<Vec<FileChange>>);

async fn watch_registered(
    engine: Arc<crate::index::CodeIntelEngine>,
    (watcher, mut rx): WatchRegistration,
    mut shutdown: tokio::sync::broadcast::Receiver<()>,
) {
    let mut retry_roots = std::collections::BTreeSet::new();
    let mut retry_at = tokio::time::Instant::now();
    let mut backoff = Duration::from_secs(1);
    loop {
        let changes = tokio::select! {
            _ = tokio::time::sleep_until(retry_at), if !retry_roots.is_empty() => {
                std::mem::take(&mut retry_roots).into_iter().map(|path| FileChange {
                    path, change_type: ChangeType::Reconcile,
                }).collect()
            },
            batch = rx.recv() => match batch {
                Some(changes) => changes,
                None => break,
            },
            _ = shutdown.recv() => break,
        };
        // The subscription precedes the initial scan. Edits that race that scan
        // stay queued until the first complete generation is available.
        while !engine.is_fully_initialized() {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(50)) => {},
                _ = shutdown.recv() => return,
            }
        }
        match engine.process_file_changes(&changes).await {
            Ok(count) => {
                debug!("Processed {count} watched files");
                if retry_roots.is_empty() {
                    backoff = Duration::from_secs(1);
                }
            }
            Err(error) => {
                warn!("Failed to refresh watched files, scheduling reconciliation: {error}");
                if retry_roots.is_empty() {
                    retry_at = tokio::time::Instant::now() + backoff;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
                for root in watcher.watched_paths() {
                    if changes.iter().any(|change| change.path.starts_with(root)) {
                        retry_roots.insert(root.clone());
                    }
                }
            }
        }
    }
}

/// Spawn the watch-mode background task and return the shutdown `Sender`.
///
/// **Callers must hold the returned `Sender` for as long as the watcher
/// should keep running.** Dropping it makes the watcher loop exit on its
/// next poll (this is the cause of issue #26 — the original wiring dropped
/// the sender immediately).
///
/// The spawned task is detached; the returned `Sender` is the only handle
/// needed to keep the watcher alive.
#[must_use = "the returned Sender must be held until the watcher should stop; \
              dropping it immediately exits the watcher (issue #26)"]
pub fn spawn_watch_mode(
    engine: Arc<crate::index::CodeIntelEngine>,
) -> tokio::sync::broadcast::Sender<()> {
    let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel(1);
    if let Some(registration) = engine.create_async_file_watcher() {
        tokio::spawn(watch_registered(engine, registration, shutdown_rx));
    }
    shutdown_tx
}

/// Start watching every configured project before advertising live updates.
///
/// # Errors
/// Returns the failed project or backend error when registration is incomplete.
/// Any subscriptions installed by this attempt are released.
///
/// # Examples
/// ```no_run
/// # async fn watch(engine: std::sync::Arc<narsil_mcp::index::CodeIntelEngine>) -> anyhow::Result<()> {
/// let shutdown = narsil_mcp::persist::try_spawn_watch_mode(engine)?;
/// drop(shutdown);
/// # Ok(())
/// # }
/// ```
pub fn try_spawn_watch_mode(
    engine: Arc<crate::index::CodeIntelEngine>,
) -> Result<tokio::sync::broadcast::Sender<()>> {
    let subscription = prepare_watch_mode(Arc::clone(&engine))?;
    engine.enable_watch();
    Ok(subscription)
}

/// Subscribe before validating a late attachment. The owner advertises watch
/// support only after both registration and reconciliation succeed.
///
/// # Errors
/// Returns the backend error if any project cannot be watched.
pub fn prepare_watch_mode(
    engine: Arc<crate::index::CodeIntelEngine>,
) -> Result<tokio::sync::broadcast::Sender<()>> {
    let registration = engine.register_async_file_watcher()?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel(1);
    tokio::spawn(watch_registered(engine, registration, shutdown_rx));
    Ok(shutdown_tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_hash_consistency() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("test.txt");
        std::fs::write(&file, "hello world").unwrap();

        let hash1 = hash_file(&file).unwrap();
        let hash2 = hash_file(&file).unwrap();
        assert_eq!(hash1, hash2);

        std::fs::write(&file, "hello world!").unwrap();
        let hash3 = hash_file(&file).unwrap();
        assert_ne!(hash1, hash3);
    }

    #[test]
    fn interrupted_snapshot_staging_is_reclaimed_without_touching_other_files() {
        let cache = tempdir().unwrap();
        let repo = tempdir().unwrap();
        let store = IndexStore::new(cache.path().to_path_buf()).unwrap();
        let root = repo.path().canonicalize().unwrap();
        let index = PersistedIndex::new(root.clone());
        store.save(&index).unwrap();
        let target = store.index_path(&root);
        let staged = target.with_extension("idx.stage");
        std::fs::write(&staged, b"unfinished").unwrap();
        let unrelated = cache.path().join("other.idx.stage");
        std::fs::write(&unrelated, b"other project").unwrap();
        assert!(store.load(&root).is_some());
        assert!(!staged.exists());
        assert_eq!(std::fs::read(unrelated).unwrap(), b"other project");
    }

    #[test]
    fn simultaneous_snapshot_writes_publish_a_complete_generation() {
        let cache = tempdir().unwrap();
        let repo = tempdir().unwrap();
        let target = cache.path().join("one.idx");
        let barrier = std::sync::Barrier::new(6);
        std::thread::scope(|scope| {
            for generation in 1..=6 {
                let (barrier, target, root) = (&barrier, &target, repo.path().to_owned());
                scope.spawn(move || {
                    let mut index = PersistedIndex::new(root);
                    index.updated_at = generation;
                    barrier.wait();
                    index.save(target).unwrap();
                });
            }
        });
        let snapshot = PersistedIndex::load(&target).unwrap();
        assert!((1..=6).contains(&snapshot.updated_at));
        assert!(!target.with_extension("idx.stage").exists());
    }

    #[test]
    fn test_index_store() {
        let dir = tempdir().unwrap();
        let store = IndexStore::new(dir.path().to_path_buf()).unwrap();

        let repo = tempdir().unwrap();
        let index = PersistedIndex::new(repo.path().to_path_buf());

        store.save(&index).unwrap();

        let loaded = store.load_or_create(repo.path()).unwrap();
        assert_eq!(loaded.version, PersistedIndex::CURRENT_VERSION);
    }
}
