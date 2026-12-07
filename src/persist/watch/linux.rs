//! Inotify follows inodes. A watch on the parent detects a new directory at
//! the configured path even after the original recursive watches have moved.

use super::EventSink;
use anyhow::{ensure, Context, Result};
use notify::event::{CreateKind, ModifyKind, RemoveKind};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::JoinHandle;
use std::time::Duration;
use tracing::warn;

fn identity(root: &Path) -> std::io::Result<(u64, u64)> {
    let meta = root.symlink_metadata()?;
    if !meta.is_dir() {
        return Err(std::io::ErrorKind::NotADirectory.into());
    }
    Ok((meta.dev(), meta.ino()))
}

fn arm(sink: &Arc<EventSink>, wake: &mpsc::SyncSender<()>) -> Result<RecommendedWatcher> {
    let root = &sink.root;
    let original = identity(root).context("open project directory for inotify")?;
    let directories = Arc::new(parking_lot::RwLock::new(std::collections::HashSet::new()));
    let subscribed = Arc::clone(&directories);
    let events = Arc::clone(sink);
    let lifecycle = wake.clone();
    let mut watcher = notify::recommended_watcher(move |result: notify::Result<Event>| {
        let rearm = match &result {
            Err(_) => true,
            Ok(event) if event.need_rescan() => true,
            Ok(event) => {
                let topology = matches!(
                    event.kind,
                    EventKind::Create(CreateKind::Folder)
                        | EventKind::Remove(RemoveKind::Folder)
                        | EventKind::Modify(ModifyKind::Name(_))
                );
                event.paths.iter().any(|path| {
                    if path == &events.root {
                        return topology || identity(path).ok() != Some(original);
                    }
                    let Ok(relative) = path.strip_prefix(&events.root) else {
                        return false;
                    };
                    if matches!(relative.to_str(), Some(".git" | ".git/info" | "build")) {
                        return topology;
                    }
                    if super::changes_scope(&events.root, path) {
                        let parent = path.parent().unwrap_or(&events.root);
                        return relative == Path::new(".git/info/exclude")
                            || relative == Path::new("build/compile_commands.json")
                            || (!super::hidden_path(relative.parent().unwrap_or(Path::new("")))
                                && !events.rules.lock().skips(&events.root, parent));
                    }
                    topology
                        && !super::hidden_path(relative)
                        && (subscribed.read().contains(path)
                            || (path.is_dir() && !events.rules.lock().skips(&events.root, path)))
                })
            }
        };
        if rearm {
            // Do not call watch/unwatch on notify's callback thread. It must
            // return before inotify can acknowledge new registrations.
            let _ = lifecycle.try_send(());
        } else {
            events.notify(result);
        }
    })?;
    super::visit_native_directories(root, |directory| {
        watcher.watch(directory, RecursiveMode::NonRecursive)?;
        directories.write().insert(directory.to_owned());
        Ok(())
    })?;
    if let Some(parent) = root.parent() {
        if let Err(error) = watcher.watch(parent, RecursiveMode::NonRecursive) {
            // Root watches still emit MOVE_SELF/DELETE_SELF. An execute-only
            // parent must not force a healthy project onto periodic polling.
            warn!("Cannot watch parent of {}: {error}", root.display());
        }
    }
    ensure!(
        identity(root)? == original,
        "Project directory changed while registering inotify"
    );
    Ok(watcher)
}

pub(super) struct NativeWatch {
    shutdown: Arc<AtomicBool>,
    wake: mpsc::SyncSender<()>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for NativeWatch {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = self.wake.try_send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub(super) fn start_native(sink: Arc<EventSink>) -> Result<NativeWatch> {
    let (wake, signals) = mpsc::sync_channel(1);
    // The first subscription must be installed before the caller starts indexing.
    let initial = arm(&sink, &wake)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(&shutdown);
    let lifecycle = wake.clone();
    let thread = std::thread::Builder::new()
        .name("narsil-watch-root".into())
        .spawn(move || {
            let mut active = Some(initial);
            let mut polling = None;
            let mut backoff = Duration::from_millis(250);
            loop {
                // Block indefinitely while healthy. Only a lost subscription
                // retries on a timer, including when the root is temporarily absent.
                if active.is_some() {
                    if signals.recv().is_err() {
                        return;
                    }
                } else if matches!(
                    signals.recv_timeout(backoff),
                    Err(mpsc::RecvTimeoutError::Disconnected)
                ) {
                    return;
                }
                if stop.load(Ordering::Acquire) {
                    return;
                }
                let previously_active = active.is_some();
                // Release stale descriptors before requesting the new watch set.
                // Otherwise large checkouts can exhaust the per-user watch limit.
                drop(active.take());
                match arm(&sink, &lifecycle) {
                    Ok(watcher) => {
                        active = Some(watcher);
                        drop(polling.take());
                        backoff = Duration::from_millis(250);
                        // Replay everything that occurred between subscriptions.
                        sink.reconcile();
                    }
                    Err(error) => {
                        if previously_active {
                            warn!("Rearming inotify for {}: {error:#}", sink.root.display());
                        }
                        // A replacement may exceed the native watch limit. Keep
                        // serving edits via the same pruned fallback used at
                        // startup, while retrying the native registration.
                        if polling.is_none() && sink.root.is_dir() {
                            if let Ok(stop) =
                                super::start_poll(Arc::clone(&sink), Duration::from_secs(2))
                            {
                                polling = Some(stop);
                                sink.reconcile();
                            }
                        }
                        let maximum = if polling.is_some() { 30 } else { 5 };
                        backoff = (backoff * 2).min(Duration::from_secs(maximum));
                    }
                }
            }
        })?;
    Ok(NativeWatch {
        shutdown,
        wake,
        thread: Some(thread),
    })
}
