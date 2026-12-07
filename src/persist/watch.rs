//! Project-scoped, coalesced filesystem notifications for the indexer.

use crate::ignore::{IgnoreService, IndexLimits};
use crate::parser::LanguageParser;
use crate::repo::RepoConfig;
use ::ignore::gitignore::{Gitignore, GitignoreBuilder};
use anyhow::{Context, Result};
use notify::event::{CreateKind, ModifyKind, RemoveKind};
use notify::{Event, EventKind};
#[cfg(not(target_os = "linux"))]
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, OnceLock};
use std::time::{Duration, SystemTime};
use tracing::warn;

/// A changed file or a project whose membership needs to be reconciled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChange {
    pub path: PathBuf,
    pub change_type: ChangeType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeType {
    Created,
    Modified,
    Deleted,
    /// A directory move, scope change, or overflow requires checking this project.
    Reconcile,
}

fn is_source_file(path: &Path) -> bool {
    static LANGUAGES: OnceLock<LanguageParser> = OnceLock::new();
    LANGUAGES
        .get_or_init(|| LanguageParser::new().expect("built-in language registry"))
        .language_for_path(path)
        .is_some()
}

fn changes_scope(root: &Path, path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|name| name.to_str()),
        Some(".gitignore" | ".ignore" | ".narsilignore")
    ) || path.strip_prefix(root).is_ok_and(|relative| {
        relative == Path::new("compile_commands.json")
            || relative == Path::new("build/compile_commands.json")
            || relative == Path::new(".git/info/exclude")
    })
}

fn hidden_path(relative: &Path) -> bool {
    relative.components().any(|part| {
        part.as_os_str()
            .to_str()
            .is_some_and(|name| name.starts_with('.') && name != ".")
    })
}

#[derive(Default)]
struct Pending {
    projects: HashMap<PathBuf, HashMap<PathBuf, ChangeType>>,
}

impl Pending {
    fn record(&mut self, root: &Path, path: &Path, kind: ChangeType, limit: usize) {
        let changes = self.projects.entry(root.to_owned()).or_default();
        if changes.contains_key(root) {
            return;
        }
        changes.insert(path.to_owned(), kind);
        if kind == ChangeType::Reconcile || changes.len() > limit {
            changes.clear();
            changes.insert(root.to_owned(), ChangeType::Reconcile);
        }
    }

    fn take(&mut self) -> Vec<FileChange> {
        self.projects
            .drain()
            .flat_map(|(_, changes)| changes)
            .map(|(path, change_type)| FileChange { path, change_type })
            .collect()
    }
}

/// Cache per-directory ignore rules on the native hot path. Scope-file
/// notifications discard this cache before processing subsequent events.
struct WatchRules {
    ignore: IgnoreService,
    directories: HashMap<PathBuf, Vec<Gitignore>>,
}

impl WatchRules {
    fn new(root: &Path) -> Self {
        Self {
            ignore: IgnoreService::for_repo(root)
                .with_extra_patterns(&RepoConfig::default().exclude_patterns),
            directories: HashMap::new(),
        }
    }

    fn skips(&mut self, root: &Path, path: &Path) -> bool {
        if self.ignore.should_skip_watch(path) {
            return true;
        }
        let is_dir = path.is_dir();
        let mut ignored = false;
        for directory in path
            .ancestors()
            .skip(1)
            .take_while(|dir| dir.starts_with(root))
        {
            let rules = self
                .directories
                .entry(directory.to_owned())
                .or_insert_with(|| {
                    let mut rules: Vec<_> = [".narsilignore", ".ignore", ".gitignore"]
                        .iter()
                        .map(|file| Gitignore::new(directory.join(file)).0)
                        .filter(|matcher| !matcher.is_empty())
                        .collect();
                    if directory == root {
                        let mut git_exclude = GitignoreBuilder::new(root);
                        git_exclude.add(root.join(".git/info/exclude"));
                        if let Ok(matcher) = git_exclude.build() {
                            rules.push(matcher);
                        }
                        if let (matcher, None) = GitignoreBuilder::new(root).build_global() {
                            rules.push(matcher);
                        }
                    }
                    rules
                });
            for rule in rules {
                let matched = rule.matched_path_or_any_parents(path, is_dir);
                // The project scanner applies all precedence rules when admitting
                // a new path. Forward ambiguous whitelist/ignore combinations.
                if matched.is_whitelist() {
                    return false;
                }
                ignored |= matched.is_ignore();
            }
        }
        ignored
    }
}

struct EventSink {
    root: PathBuf,
    rules: Mutex<WatchRules>,
    limit: usize,
    pending: Arc<Mutex<Pending>>,
    signal: Arc<dyn Fn() + Send + Sync>,
}

impl EventSink {
    fn record(&self, path: &Path, kind: ChangeType) {
        self.pending
            .lock()
            .record(&self.root, path, kind, self.limit);
        (self.signal)();
    }

    fn reconcile(&self) {
        // A directory move or OS overflow can conceal an ignore-file replacement.
        *self.rules.lock() = WatchRules::new(&self.root);
        self.record(&self.root, ChangeType::Reconcile);
    }

    fn notify(&self, result: notify::Result<Event>) {
        let event = match result {
            Ok(event) if !event.need_rescan() => event,
            _ => return self.reconcile(),
        };
        let kind = match event.kind {
            EventKind::Create(_) => ChangeType::Created,
            EventKind::Modify(_) => ChangeType::Modified,
            EventKind::Remove(_) => ChangeType::Deleted,
            _ => return,
        };
        for path in &event.paths {
            let Ok(relative) = path.strip_prefix(&self.root) else {
                continue;
            };
            if changes_scope(&self.root, path) {
                let parent = path.parent().unwrap_or(&self.root);
                let special = relative == Path::new("build/compile_commands.json")
                    || relative == Path::new(".git/info/exclude");
                let mut rules = self.rules.lock();
                if !special
                    && (hidden_path(relative.parent().unwrap_or(Path::new("")))
                        || rules.skips(&self.root, parent))
                {
                    continue;
                }
                drop(rules);
                self.reconcile();
                continue;
            }
            if hidden_path(relative) {
                continue;
            }
            if path.is_symlink() {
                // A source file or a whole directory may have just been replaced
                // by a link. Reconcile its former entries without following it.
                if !self
                    .rules
                    .lock()
                    .skips(&self.root, path.parent().unwrap_or(&self.root))
                {
                    self.reconcile();
                }
                continue;
            }
            if self.rules.lock().skips(&self.root, path) {
                continue;
            }
            if is_source_file(path) && !path.is_dir() {
                // A paired rename may report both paths as modified. Their current
                // existence distinguishes the old name from the new name.
                let current = match (kind, path.exists()) {
                    (_, false) => ChangeType::Deleted,
                    (ChangeType::Deleted, true) => ChangeType::Modified,
                    _ => kind,
                };
                self.record(path, current);
            } else if path.is_dir()
                || matches!(
                    event.kind,
                    EventKind::Create(CreateKind::Folder)
                        | EventKind::Remove(RemoveKind::Folder | RemoveKind::Any)
                        | EventKind::Modify(ModifyKind::Name(_))
                )
            {
                self.reconcile();
            }
        }
    }
}

#[derive(PartialEq, Eq)]
struct FileStamp {
    modified: SystemTime,
    size: u64,
    #[cfg(unix)]
    change_time: (i64, i64),
}

type FileStamps = HashMap<PathBuf, FileStamp>;

fn stamp_file(files: &mut FileStamps, path: PathBuf) -> Result<()> {
    let meta = match path.metadata() {
        Ok(meta) => meta,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(())
        }
        Err(error) => {
            return Err(error).with_context(|| format!("Cannot inspect {}", path.display()))
        }
    };
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    files.insert(
        path,
        FileStamp {
            modified: meta.modified()?,
            size: meta.len(),
            #[cfg(unix)]
            change_time: (meta.ctime(), meta.ctime_nsec()),
        },
    );
    Ok(())
}

/// The polling backend traverses only eligible directories. Each pass also
/// captures scope files whose contents may change which sources are eligible.
fn snapshot(root: &Path) -> Result<FileStamps> {
    anyhow::ensure!(
        root.symlink_metadata()?.is_dir(),
        "Polling root must remain a directory: {}",
        root.display()
    );
    let ignore =
        IgnoreService::for_repo(root).with_extra_patterns(&RepoConfig::default().exclude_patterns);
    let mut files = HashMap::new();
    let walker = ::ignore::WalkBuilder::new(root)
        .require_git(false)
        .follow_links(false)
        .add_custom_ignore_filename(".narsilignore")
        .filter_entry(move |entry| entry.depth() == 0 || !ignore.should_skip_watch(entry.path()))
        .build();
    for entry in walker {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type().is_some_and(|ty| ty.is_dir()) {
            for name in [".gitignore", ".ignore", ".narsilignore"] {
                stamp_file(&mut files, path.join(name))?;
            }
        } else if is_source_file(path) {
            stamp_file(&mut files, path.to_owned())?;
        }
    }
    for name in [
        "compile_commands.json",
        "build/compile_commands.json",
        ".git/info/exclude",
    ] {
        stamp_file(&mut files, root.join(name))?;
    }
    Ok(files)
}

fn poll_changes(sink: &EventSink, before: &FileStamps, after: &FileStamps) {
    for (path, stamp) in after {
        let kind = match before.get(path) {
            Some(old) if old == stamp => continue,
            Some(_) => ChangeType::Modified,
            None => ChangeType::Created,
        };
        if changes_scope(&sink.root, path) {
            return sink.record(&sink.root, ChangeType::Reconcile);
        }
        sink.record(path, kind);
    }
    for path in before.keys().filter(|path| !after.contains_key(*path)) {
        if changes_scope(&sink.root, path) {
            return sink.record(&sink.root, ChangeType::Reconcile);
        }
        sink.record(path, ChangeType::Deleted);
    }
}

/// Register each eligible directory before walking its children. Inotify's
/// recursive mode descends independently of project ignore rules.
#[cfg(any(target_os = "linux", test))]
fn visit_native_directories(root: &Path, mut visit: impl FnMut(&Path) -> Result<()>) -> Result<()> {
    let ignore =
        IgnoreService::for_repo(root).with_extra_patterns(&RepoConfig::default().exclude_patterns);
    let walker = ::ignore::WalkBuilder::new(root)
        .require_git(false)
        .follow_links(false)
        .add_custom_ignore_filename(".narsilignore")
        .filter_entry(move |entry| entry.depth() == 0 || !ignore.should_skip_watch(entry.path()))
        .build();
    let mut seen = std::collections::HashSet::new();
    for entry in walker {
        let entry = entry?;
        if entry.file_type().is_some_and(|ty| ty.is_dir()) {
            visit(entry.path())?;
            seen.insert(entry.into_path());
        }
    }
    // These excluded directories may contain project scope configuration. Only
    // their direct children matter, so never recurse through their contents.
    for special in [".git", ".git/info", "build"] {
        let path = root.join(special);
        if !seen.contains(&path)
            && !path
                .ancestors()
                .take_while(|dir| *dir != root)
                .any(Path::is_symlink)
            && path.is_dir()
        {
            visit(&path)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux::{start_native, NativeWatch};

#[cfg(not(target_os = "linux"))]
type NativeWatch = RecommendedWatcher;

#[cfg(not(target_os = "linux"))]
fn start_native(sink: Arc<EventSink>) -> Result<NativeWatch> {
    let root = sink.root.clone();
    let mut watcher = notify::recommended_watcher(move |event| sink.notify(event))?;
    watcher.watch(&root, RecursiveMode::Recursive)?;
    Ok(watcher)
}

fn start_poll(sink: Arc<EventSink>, interval: Duration) -> Result<mpsc::Sender<()>> {
    let (stop, shutdown) = mpsc::channel();
    let mut before = snapshot(&sink.root)?;
    std::thread::Builder::new()
        .name("narsil-watch-poll".into())
        .spawn(move || {
            let mut recovering = false;
            while shutdown.recv_timeout(interval) == Err(mpsc::RecvTimeoutError::Timeout) {
                match snapshot(&sink.root) {
                    Ok(after) => {
                        if recovering {
                            sink.reconcile();
                            recovering = false;
                        } else {
                            poll_changes(&sink, &before, &after);
                        }
                        before = after;
                    }
                    Err(error) if !recovering => {
                        warn!("Cannot poll {}: {error:#}", sink.root.display());
                        sink.reconcile();
                        recovering = true;
                    }
                    Err(_) => {}
                }
            }
        })?;
    Ok(stop)
}

enum Subscription {
    Native { _watcher: NativeWatch },
    Poll { _stop: mpsc::Sender<()> },
}

struct Subscriptions {
    active: HashMap<PathBuf, Subscription>,
    paths: Vec<PathBuf>,
    pending: Arc<Mutex<Pending>>,
    signal: Arc<dyn Fn() + Send + Sync>,
}

impl Subscriptions {
    fn new(signal: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            active: HashMap::new(),
            paths: Vec::new(),
            pending: Arc::default(),
            signal: Arc::new(signal),
        }
    }

    fn watch(&mut self, path: &Path) -> Result<()> {
        let root = crate::persist::canonicalize_repository(path).context("resolve watch root")?;
        anyhow::ensure!(
            root.is_dir(),
            "Watch root is not a directory: {}",
            root.display()
        );
        if self.active.contains_key(&root) {
            return Ok(());
        }
        let sink = Arc::new(EventSink {
            rules: Mutex::new(WatchRules::new(&root)),
            root: root.clone(),
            pending: Arc::clone(&self.pending),
            signal: Arc::clone(&self.signal),
            limit: IndexLimits::from_env().watch_burst_limit,
        });
        let poll_interval = std::env::var("NARSIL_WATCH_POLL_INTERVAL_MS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value > 0)
            .map(Duration::from_millis);
        if poll_interval.is_none() {
            match start_native(Arc::clone(&sink)) {
                Ok(watcher) => {
                    self.active
                        .insert(root.clone(), Subscription::Native { _watcher: watcher });
                    self.paths.push(root);
                    return Ok(());
                }
                Err(error) => warn!(
                    "Native watcher unavailable for {}: {}; using pruned polling",
                    root.display(),
                    error
                ),
            }
        }

        let interval = poll_interval.unwrap_or(Duration::from_secs(2));
        let stop = start_poll(sink, interval)?;
        self.active
            .insert(root.clone(), Subscription::Poll { _stop: stop });
        self.paths.push(root);
        Ok(())
    }

    fn unwatch(&mut self, path: &Path) -> Result<()> {
        let root =
            crate::persist::canonicalize_repository(path).unwrap_or_else(|_| path.to_owned());
        anyhow::ensure!(
            self.active.remove(&root).is_some(),
            "unregistered watch root {}",
            root.display()
        );
        self.paths.retain(|path| path != &root);
        self.pending.lock().projects.remove(&root);
        Ok(())
    }
}

/// Blocking file watcher with coalesced project changes.
pub struct FileWatcher {
    subscriptions: Subscriptions,
    signal: mpsc::Receiver<()>,
}

impl FileWatcher {
    /// Allocate the event queue. Register project roots with [Self::watch].
    ///
    /// # Errors
    /// Backend registration errors are reported by [Self::watch].
    pub fn new() -> Result<Self> {
        let (tx, signal) = mpsc::sync_channel(1);
        Ok(Self {
            subscriptions: Subscriptions::new(move || {
                let _ = tx.try_send(());
            }),
            signal,
        })
    }

    /// Register a canonical project root. Repeated registrations are idempotent.
    ///
    /// # Errors
    /// Returns an error for an inaccessible root or an unavailable polling thread.
    pub fn watch(&mut self, path: &Path) -> Result<()> {
        self.subscriptions.watch(path)
    }

    /// Release the subscription and pending events for this root.
    ///
    /// # Errors
    /// Returns an error when the root has no active subscription.
    pub fn unwatch(&mut self, path: &Path) -> Result<()> {
        self.subscriptions.unwatch(path)
    }

    /// Return all currently buffered changes without waiting.
    #[must_use]
    pub fn poll_changes(&self) -> Vec<FileChange> {
        let _ = self.signal.try_recv();
        self.subscriptions.pending.lock().take()
    }

    /// Wait up to the supplied duration for changes, then drain the queue.
    #[must_use]
    pub fn wait_for_changes(&self, timeout: Duration) -> Vec<FileChange> {
        let _ = self.signal.recv_timeout(timeout);
        self.poll_changes()
    }
}

/// Async file watcher. Idle projects have no timer on the native backend.
pub struct AsyncFileWatcher {
    subscriptions: Subscriptions,
}

impl AsyncFileWatcher {
    /// Allocate the watcher and its bounded receiver on the current Tokio runtime.
    ///
    /// # Errors
    /// Returns an error when called outside a Tokio runtime.
    pub fn new() -> Result<(Self, tokio::sync::mpsc::Receiver<Vec<FileChange>>)> {
        let runtime = tokio::runtime::Handle::try_current()?;
        let (signal, mut signals) = tokio::sync::mpsc::channel(1);
        let subscriptions = Subscriptions::new(move || {
            let _ = signal.try_send(());
        });
        let pending = Arc::clone(&subscriptions.pending);
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        runtime.spawn(async move {
            while signals.recv().await.is_some() {
                tokio::time::sleep(Duration::from_millis(300)).await;
                // Reserve capacity before draining so a slow consumer only queues
                // one bounded set of pending changes per registered project.
                let Ok(slot) = tx.reserve().await else { break };
                let changes = pending.lock().take();
                if !changes.is_empty() {
                    slot.send(changes);
                }
            }
        });
        Ok((Self { subscriptions }, rx))
    }

    /// Register a canonical project root. Repeated registrations are idempotent.
    ///
    /// # Errors
    /// Returns an error for an inaccessible root or an unavailable polling thread.
    pub fn watch(&mut self, path: &Path) -> Result<()> {
        self.subscriptions.watch(path)
    }

    /// Release the subscription and pending events for this root.
    ///
    /// # Errors
    /// Returns an error when the root has no active subscription.
    pub fn unwatch(&mut self, path: &Path) -> Result<()> {
        self.subscriptions.unwatch(path)
    }

    /// Canonical roots in registration order.
    #[must_use]
    pub fn watched_paths(&self) -> &[PathBuf] {
        &self.subscriptions.paths
    }
}

pub(super) fn reconcile_files(index: &super::PersistedIndex) -> Result<Vec<FileChange>> {
    let current = snapshot(&index.repo_root)?;
    let mut changes = Vec::new();
    for path in current.keys().filter(|path| is_source_file(path)) {
        if index.needs_reindex(path)? {
            changes.push(FileChange {
                path: path.clone(),
                change_type: ChangeType::Modified,
            });
        }
    }
    for path in index
        .files
        .keys()
        .filter(|path| !current.contains_key(*path))
    {
        changes.push(FileChange {
            path: path.clone(),
            change_type: ChangeType::Deleted,
        });
    }
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_directories_prune_nested_ignores_but_keep_scope_files() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        for dir in [
            "src/module",
            "src/generated/deep",
            "src/node_modules/deep",
            ".git/info",
            ".git/objects",
            "build/vendor",
        ] {
            std::fs::create_dir_all(root.join(dir))?;
        }
        std::fs::write(root.join("src/.gitignore"), "generated/\n")?;
        let mut watched = std::collections::HashSet::new();
        visit_native_directories(root, |path| {
            watched.insert(path.strip_prefix(root)?.to_owned());
            Ok(())
        })?;
        for name in ["", "src", "src/module", "build", ".git", ".git/info"] {
            assert!(watched.contains(Path::new(name)), "{name}: {watched:?}");
        }
        for name in [
            "src/generated",
            "src/node_modules",
            ".git/objects",
            "build/vendor",
        ] {
            assert!(!watched.contains(Path::new(name)), "{name}: {watched:?}");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn inotify_registration_survives_execute_only_parent_and_skips_vendor_inodes() -> Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let fixture = tempfile::tempdir()?;
        let parent = fixture.path().join("private");
        let root = parent.join("project");
        let source = root.join("src");
        let ignored = root.join("node_modules/packages");
        std::fs::create_dir_all(&source)?;
        std::fs::create_dir_all(&ignored)?;
        let source_inode = source.metadata()?.ino();
        let ignored_inode = ignored.metadata()?.ino();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o111))?;
        let sink = Arc::new(EventSink {
            root: root.clone(),
            rules: Mutex::new(WatchRules::new(&root)),
            limit: 8,
            pending: Arc::default(),
            signal: Arc::new(|| {}),
        });
        let watch = start_native(sink);
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700))?;
        let _live = watch?;
        let mut inodes = std::collections::HashSet::new();
        for fd in std::fs::read_dir("/proc/self/fdinfo")? {
            let Ok(info) = std::fs::read_to_string(fd?.path()) else {
                continue;
            };
            for line in info.lines().filter(|line| line.starts_with("inotify ")) {
                if let Some(ino) = line
                    .split_whitespace()
                    .find_map(|field| field.strip_prefix("ino:"))
                {
                    inodes.insert(u64::from_str_radix(ino, 16)?);
                }
            }
        }
        assert!(inodes.contains(&source_inode));
        assert!(!inodes.contains(&ignored_inode));
        Ok(())
    }

    #[test]
    fn watch_uses_all_parser_languages() {
        for path in [
            "foo.rs",
            "lib/plugin.rb",
            "src/program.cs",
            "src/interface.pyi",
        ] {
            assert!(is_source_file(Path::new(path)), "{path}");
        }
        assert!(!is_source_file(Path::new("README.md")));
    }

    #[test]
    fn watch_overflow_reconciles_only_the_affected_project() {
        let mut pending = Pending::default();
        let first = Path::new("first");
        let second = Path::new("second");
        for name in ["a.rs", "b.rs", "c.rs", "d.rs"] {
            pending.record(first, &first.join(name), ChangeType::Modified, 2);
        }
        pending.record(second, &second.join("lib.rs"), ChangeType::Deleted, 2);
        let changes = pending.take();
        assert_eq!(changes.len(), 2);
        assert!(changes.contains(&FileChange {
            path: first.into(),
            change_type: ChangeType::Reconcile
        }));
        assert!(changes.contains(&FileChange {
            path: second.join("lib.rs"),
            change_type: ChangeType::Deleted
        }));
    }

    #[test]
    fn ignore_edits_take_effect_without_restarting_the_watch() -> Result<()> {
        let repo = tempfile::tempdir()?;
        let root = repo.path().canonicalize()?;
        let scope = root.join(".gitignore");
        let source = root.join("generated/lib.rb");
        std::fs::create_dir(source.parent().unwrap())?;
        std::fs::write(&source, "module Sample; end")?;
        std::fs::write(&scope, "generated/\n")?;
        let sink = EventSink {
            root: root.clone(),
            rules: Mutex::new(WatchRules::new(&root)),
            limit: 5,
            pending: Arc::default(),
            signal: Arc::new(|| {}),
        };
        let changed = |path: &Path| {
            Ok(Event::new(EventKind::Modify(ModifyKind::Any)).add_path(path.to_owned()))
        };
        sink.notify(changed(&source));
        assert!(sink.pending.lock().take().is_empty());
        std::fs::write(&scope, "")?;
        sink.notify(changed(&scope));
        assert_eq!(
            sink.pending.lock().take(),
            vec![FileChange {
                path: root,
                change_type: ChangeType::Reconcile
            }]
        );
        sink.notify(changed(&source));
        assert_eq!(
            sink.pending.lock().take(),
            vec![FileChange {
                path: source,
                change_type: ChangeType::Modified
            }]
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn poll_detects_same_size_preserved_mtime_edits() -> Result<()> {
        let repo = tempfile::tempdir()?;
        let root = repo.path().canonicalize()?;
        let source = root.join("stable.rb");
        std::fs::write(&source, "module Old; end")?;
        let original_modified = source.metadata()?.modified()?;
        let before = snapshot(&root)?;
        std::thread::sleep(Duration::from_millis(5));
        std::fs::write(&source, "module New; end")?;
        std::fs::File::options()
            .write(true)
            .open(&source)?
            .set_times(std::fs::FileTimes::new().set_modified(original_modified))?;
        let sink = EventSink {
            root,
            rules: Mutex::new(WatchRules::new(repo.path())),
            limit: 5,
            pending: Arc::default(),
            signal: Arc::new(|| {}),
        };
        poll_changes(&sink, &before, &snapshot(&sink.root)?);
        assert_eq!(
            sink.pending.lock().take(),
            vec![FileChange {
                path: source,
                change_type: ChangeType::Modified
            }]
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn native_root_replacement_keeps_watching_later_edits() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().canonicalize()?.join("project");
        std::fs::create_dir(&root)?;
        std::fs::write(root.join("main.rs"), "fn original() {}")?;
        let (mut watcher, mut events) = AsyncFileWatcher::new()?;
        watcher.watch(&root)?;

        std::fs::rename(&root, fixture.path().join("moved"))?;
        #[cfg(target_os = "linux")]
        tokio::time::sleep(Duration::from_millis(650)).await;
        // Move in a fully populated tree. Its descendants have never been watched.
        let replacement = fixture.path().join("replacement");
        std::fs::create_dir_all(replacement.join("nested"))?;
        std::fs::write(replacement.join("nested/lib.rs"), "fn replaced() {}")?;
        std::fs::rename(&replacement, &root)?;
        tokio::time::timeout(Duration::from_secs(8), async {
            while let Some(batch) = events.recv().await {
                if batch.iter().any(|change| {
                    change.path == root && change.change_type == ChangeType::Reconcile
                }) {
                    return Ok(());
                }
            }
            anyhow::bail!("watcher stopped after root replacement")
        })
        .await
        .context("missing reconciliation for replacement root")??;

        // A reconciliation alone could mask an inotify watch on the moved inode.
        let later = root.join("nested/later.rs");
        std::fs::write(&later, "fn after_replacement() {}")?;
        tokio::time::timeout(Duration::from_secs(8), async {
            while let Some(batch) = events.recv().await {
                if batch.iter().any(|change| change.path == later) {
                    return Ok(());
                }
            }
            anyhow::bail!("watcher stopped after the subsequent edit")
        })
        .await
        .context("missing file event in replacement root")??;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn polling_rejects_a_symlink_replacing_the_root() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("project");
        let outside = fixture.path().join("outside");
        std::fs::create_dir(&outside)?;
        std::fs::write(outside.join("lib.rs"), "fn external() {}")?;
        std::os::unix::fs::symlink(&outside, &root)?;
        assert!(snapshot(&root).is_err());
        std::fs::remove_file(&root)?;
        std::fs::create_dir(&root)?;
        assert!(snapshot(&root)?.is_empty());
        Ok(())
    }

    #[test]
    fn missing_poll_root_reports_failure() -> Result<()> {
        let repo = tempfile::tempdir()?;
        assert!(snapshot(&repo.path().join("unavailable")).is_err());
        Ok(())
    }

    #[test]
    fn polling_snapshot_prunes_nested_vendor_and_gitignored_directories() -> Result<()> {
        let repo = tempfile::tempdir()?;
        for name in [
            "frontend/lib.rb",
            "frontend/node_modules/pkg/lib.rb",
            "frontend/generated/lib.rb",
        ] {
            let path = repo.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap())?;
            std::fs::write(path, "module Sample; end")?;
        }
        std::fs::write(repo.path().join("frontend/.gitignore"), "generated/\n")?;
        // Linked worktrees use a file for .git rather than a directory.
        std::fs::write(repo.path().join(".git"), "gitdir: ../worktrees/fixture")?;
        let files = snapshot(repo.path())?;
        assert!(files.contains_key(&repo.path().join("frontend/lib.rb")));
        assert!(files.contains_key(&repo.path().join("frontend/.gitignore")));
        assert!(!files.contains_key(&repo.path().join("frontend/node_modules/pkg/lib.rb")));
        assert!(!files.contains_key(&repo.path().join("frontend/generated/lib.rb")));
        Ok(())
    }
}
