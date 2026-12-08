//! Local clients share one engine and watcher under an OS-held lease for each checkout.
//! The connecting process keeps its own stdio lifetime, configuration and MCP session.

use super::ServerArgs;
use anyhow::{bail, ensure, Context, Result};
use narsil_mcp::{
    config::schema::ToolConfig,
    http_server::{HttpAccess, HttpServer},
    index::CodeIntelEngine,
    mcp::McpServer,
    persist,
};
use ring::hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{File, OpenOptions, TryLockError},
    io::{IsTerminal, Write},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Weak,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::Command,
    sync::{broadcast, Mutex},
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};
use uuid::Uuid;

pub(super) const OWNER_ARG: &str = "--internal-project-owner";
const BOOT_TIMEOUT: Duration = Duration::from_secs(60);
const IDLE_GRACE: Duration = Duration::from_millis(250);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONFIG: usize = 1024 * 1024;

pub(super) fn settings_key(args: &ServerArgs) -> String {
    // Secrets affect remote/neural behavior. Only their digest enters the descriptor.
    let mut digest = Sha256::new();
    let limits = narsil_mcp::ignore::IndexLimits::from_env();
    let dimension = args.neural_dimension.unwrap_or_else(|| {
        narsil_mcp::neural::default_dimension_for_model(args.neural_model.as_deref())
    });
    let graph = cfg!(feature = "graph") && args.graph;
    let options = serde_json::json!({
        "protocol": 3, "version": env!("CARGO_PKG_VERSION"),
        "build": [cfg!(feature = "graph"),cfg!(feature = "neural"),cfg!(feature = "frontend")],
        "git": args.git, "calls": args.call_graph, "persist": args.persist,
        "remote": args.remote, "streaming": args.streaming, "lsp": args.lsp,
        "neural": args.neural.then_some((&args.neural_backend, &args.neural_model, dimension)),
        "cache": (!args.no_cache).then_some(args.cache_ttl),
        "graph": graph,
        "limits": [limits.max_file_size, limits.max_index_files as u64, limits.watch_burst_limit as u64]
    });
    digest.update(options.to_string());
    if graph {
        if let Some(path) = &args.graph_path {
            let absolute = std::path::absolute(path).unwrap_or_else(|_| path.clone());
            digest.update(absolute.as_os_str().as_encoded_bytes());
        }
    }
    let mut keys = vec!["NARSIL_WATCH_POLL_INTERVAL_MS", "NARSIL_COMPILE_COMMANDS"];
    if args.remote {
        keys.push("GITHUB_TOKEN");
    }
    if args.neural {
        keys.extend([
            "EMBEDDING_API_KEY",
            "VOYAGE_API_KEY",
            "OPENAI_API_KEY",
            "EMBEDDING_SERVER_ENDPOINT",
        ]);
    }
    for key in keys {
        if let Some(value) = std::env::var_os(key) {
            digest.update(key);
            digest.update(value.as_encoded_bytes());
            digest.update([0]);
        }
    }
    format!("{:x}", digest.finalize())
}

#[derive(Serialize, Deserialize)]
struct Endpoint {
    group: Vec<String>,
    settings: String,
    port: u16,
    secret: Uuid,
}

enum ProjectOwner {
    Vacant,
    Starting,
    Active(Endpoint),
}

pub(super) struct Registry {
    dir: PathBuf,
    // Canonical paths need not be valid UTF-8.
    projects: Vec<(String, PathBuf)>,
}

impl Registry {
    pub(super) fn new(repos: &[PathBuf]) -> Result<Self> {
        let dir = narsil_mcp::config::private_data_directory("owners")?;
        let mut projects: Vec<_> = repos
            .iter()
            .map(|path| {
                let key = format!("{:x}", Sha256::digest(path.as_os_str().as_encoded_bytes()));
                (key, path.clone())
            })
            .collect();
        projects.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(Self { dir, projects })
    }

    fn group(&self) -> Vec<String> {
        self.projects.iter().map(|(key, _)| key.clone()).collect()
    }

    fn file(&self, key: &str, ext: &str) -> PathBuf {
        self.dir.join(key).with_extension(ext)
    }

    fn lock_transition(&self, key: &str) -> Result<File> {
        // Claiming the lifetime lease and clearing a crashed owner's address
        // must appear atomic to other processes, including direct owner starts.
        let transition = open_lock(&self.file(key, "state"))?;
        transition.lock()?;
        Ok(transition)
    }

    // Caller holds the transition lock until it has kept or dropped this lease.
    fn try_project_lease(&self, key: &str) -> Result<Option<File>> {
        let lease = open_lock(&self.file(key, "lock"))?;
        match lease.try_lock() {
            Ok(()) => {
                match std::fs::remove_file(self.file(key, "json")) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error).context("Clearing stale project owner"),
                }
                Ok(Some(lease))
            }
            Err(TryLockError::Error(error)) => Err(error.into()),
            Err(TryLockError::WouldBlock) => Ok(None),
        }
    }

    fn inspect_project(&self, key: &str) -> Result<ProjectOwner> {
        let _transition = self.lock_transition(key)?;
        if self.try_project_lease(key)?.is_some() {
            return Ok(ProjectOwner::Vacant);
        }
        match std::fs::read(self.file(key, "json")) {
            Ok(bytes) => Ok(ProjectOwner::Active(serde_json::from_slice(&bytes)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(ProjectOwner::Starting)
            }
            Err(error) => Err(error).context("Reading live project owner"),
        }
    }

    async fn find_owner(&self) -> Result<Option<Endpoint>> {
        for (key, _) in &self.projects {
            let deadline = tokio::time::Instant::now() + BOOT_TIMEOUT;
            loop {
                match self.inspect_project(key)? {
                    ProjectOwner::Vacant => break,
                    ProjectOwner::Active(endpoint) => return Ok(Some(endpoint)),
                    ProjectOwner::Starting => {
                        // Normal shutdown also removes the address before unlocking.
                        ensure!(
                            tokio::time::Instant::now() < deadline,
                            "Timed out waiting for the project owner descriptor"
                        );
                        sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        }
        Ok(None)
    }

    pub(super) async fn proxy(
        &self,
        settings: &str,
        config: ToolConfig,
        args: &ServerArgs,
    ) -> Result<()> {
        // Admission covers boot and attachment. Lifetime leases are held in the owner.
        // Lock in project-key order so disjoint groups start independently and
        // overlapping launchers never wait on each other in reverse order.
        let http = if args.http {
            let token_tag = std::env::var("NARSIL_HTTP_TOKEN")
                .ok()
                .map(|token| {
                    ensure!(
                        !token.trim().is_empty(),
                        "NARSIL_HTTP_TOKEN must contain a nonempty secret"
                    );
                    anyhow::Ok(HttpAccess::token_tag(&token))
                })
                .transpose()?;
            Some(HttpRequest {
                port: args.http_port,
                dev_origin: args.http_dev_origin,
                token_tag,
            })
        } else {
            None
        };
        let mut gates = Vec::with_capacity(self.projects.len());
        for (key, _) in &self.projects {
            let gate = open_lock(&self.file(key, "launch"))?;
            gate.lock()?;
            gates.push(gate);
        }
        let mut checked_idle_owner = false;

        let deadline = tokio::time::Instant::now() + BOOT_TIMEOUT;
        let stream = loop {
            let (endpoint, joining) = match self.find_owner().await? {
                Some(endpoint) => (endpoint, true),
                None => {
                    let diagnostics = if args.verbose && !std::io::stderr().is_terminal() {
                        let path = self.file(&self.projects[0].0, "log");
                        tracing::info!(path=%path.display(), "Writing shared index owner diagnostics");
                        Stdio::from(File::create(path)?)
                    } else if std::io::stderr().is_terminal() {
                        Stdio::inherit()
                    } else {
                        Stdio::null()
                    };
                    start_owner(diagnostics).await?;
                    let endpoint = self
                        .find_owner()
                        .await?
                        .context("The index owner exited during startup")?;
                    (endpoint, false)
                }
            };
            // A just-closed client may relaunch immediately with different
            // settings while its old owner is still in the idle grace period.
            if !checked_idle_owner
                && (endpoint.group != self.group() || endpoint.settings != settings)
            {
                sleep(IDLE_GRACE * 2).await;
                checked_idle_owner = true;
                continue;
            }
            ensure!(endpoint.group == self.group(),
                "A requested project is already open in a different repository group. Open the same set of repositories or close its current clients.");
            ensure!(endpoint.settings == settings,
                "This project already has an active index owner with different engine settings. Use matching feature flags or close its current clients.");
            match timeout(
                HANDSHAKE_TIMEOUT,
                connect(&endpoint, &config, joining, args.reindex, args.watch, http),
            )
            .await?
            {
                Ok(stream) => break stream,
                // The last client's exit can race our attachment. Probe the OS
                // lease again after in-flight index writes have drained.
                Err(error)
                    if error.downcast_ref::<std::io::Error>().is_some()
                        && tokio::time::Instant::now() < deadline =>
                {
                    sleep(Duration::from_millis(100)).await
                }
                Err(error) => return Err(error),
            }
        };
        drop(gates);
        if args.persist {
            for (key, project) in &self.projects {
                let route = std::fs::read(self.file(key, "cache"))
                    .map_err(anyhow::Error::from)
                    .and_then(|bytes| Ok(serde_json::from_slice::<PathBuf>(&bytes)?));
                match route {
                    Ok(dir) => {
                        tracing::info!(project=%project.display(),cache=%dir.display(),"Using project index directory")
                    }
                    Err(error) => {
                        tracing::warn!(project=%project.display(), "Cannot display the active cache route: {error}")
                    }
                }
            }
        }
        let (mut output, mut input) = stream.into_split();
        let outgoing = async {
            tokio::io::copy(&mut tokio::io::stdin(), &mut input).await?;
            input.shutdown().await
        };
        let incoming = async {
            let mut stdout = tokio::io::stdout();
            tokio::io::copy(&mut output, &mut stdout).await?;
            stdout.flush().await
        };
        // Drain replies even when the client signals EOF immediately after writing.
        tokio::pin!(incoming);
        tokio::select! {
            result = outgoing => { result?; incoming.await?; }
            result = &mut incoming => { result?; }
        }
        Ok(())
    }

    pub(super) async fn claim(&self, settings: &str) -> Result<Lease> {
        let mut locks = Vec::new();
        for (key, root) in &self.projects {
            let _transition = self.lock_transition(key)?;
            let lease = self.try_project_lease(key)?.with_context(|| {
                format!("Project already has an index owner: {}", root.display())
            })?;
            locks.push(lease);
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let endpoint = Endpoint {
            group: self.group(),
            settings: settings.to_owned(),
            port: listener.local_addr()?.port(),
            secret: Uuid::new_v4(),
        };
        let descriptor = serde_json::to_vec(&endpoint)?;
        let mut lease = Lease {
            listener: Some(listener),
            endpoint,
            descriptors: Vec::new(),
            _locks: locks,
        };
        for (key, _) in &self.projects {
            let path = self.file(key, "json");
            publish_private_file(&path, &descriptor)?;
            lease.descriptors.push(path);
        }
        Ok(lease)
    }

    // Only the owner holding these projects' leases chooses their durable storage.
    pub(super) fn cache_directories(&self, requested: &Path) -> Result<HashMap<PathBuf, PathBuf>> {
        let mut result = HashMap::new();
        for (key, root) in &self.projects {
            let route = self.file(key, "cache");
            let prior = match std::fs::read(&route) {
                Ok(bytes) => Some(serde_json::from_slice::<PathBuf>(&bytes)?),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            let dir = match prior.as_deref().filter(|path| path.is_dir()) {
                Some(existing) => persist::canonicalize_repository(existing)?,
                None => {
                    std::fs::create_dir_all(requested)?;
                    persist::canonicalize_repository(requested)?
                }
            };
            if prior.as_deref().map(Path::as_os_str) != Some(dir.as_os_str()) {
                publish_private_file(&route, &serde_json::to_vec(&dir)?)?;
            }
            tracing::info!(project=%root.display(),cache=%dir.display(),"Using project index directory");
            result.insert(root.clone(), dir);
        }
        Ok(result)
    }
}

fn open_lock(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?)
}

fn publish_private_file(path: &Path, data: &[u8]) -> Result<()> {
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().context("Missing registry directory")?)?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

async fn start_owner(diagnostics: Stdio) -> Result<()> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg(OWNER_ARG)
        .args(std::env::args_os().skip(1))
        .stdin(Stdio::null())
        .stdout(Stdio::piped());
    // Editor-owned pipes must close when their individual proxy exits.
    command.stderr(diagnostics);
    #[cfg(unix)]
    command.process_group(0);
    #[cfg(windows)]
    let child = {
        const DETACHED_GROUP: u32 = 0x08000000 | 0x00000200; // CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
        const BREAKAWAY_FROM_JOB: u32 = 0x01000000;
        // Some editors terminate their job object when their stdio proxy closes.
        // Restricted hosts can forbid breaking away, but still allow launching.
        match command
            .creation_flags(DETACHED_GROUP | BREAKAWAY_FROM_JOB)
            .spawn()
        {
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                command.creation_flags(DETACHED_GROUP).spawn()
            }
            result => result,
        }
    };
    #[cfg(not(windows))]
    let child = command.spawn();
    let mut child = child.context("Starting shared index owner")?;
    let mut startup = BufReader::new(child.stdout.take().context("Missing owner status pipe")?);
    let mut status = String::new();
    let result = timeout(BOOT_TIMEOUT, startup.read_line(&mut status)).await;
    if !matches!(result, Ok(Ok(_))) || status.trim() != "READY" {
        let failure = match result {
            Err(_) => "timed out waiting for the owner".to_owned(),
            Ok(Err(error)) => error.to_string(),
            Ok(Ok(0)) => match child.try_wait()? {
                Some(exit) => format!("owner exited with {exit} before reporting readiness"),
                None => "owner closed its startup pipe before reporting readiness".into(),
            },
            Ok(Ok(_)) => status.trim().to_owned(),
        };
        let _ = child.kill().await;
        bail!("Index owner failed to start: {failure}");
    }
    tracing::info!(owner_pid = child.id(), "Started shared project index owner");
    tokio::spawn(async move {
        let _ = child.wait().await;
    });
    Ok(())
}

pub(super) struct Lease {
    listener: Option<TcpListener>,
    endpoint: Endpoint,
    descriptors: Vec<PathBuf>,
    _locks: Vec<File>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        // Remove endpoint data while the owner still holds all its OS leases.
        for path in &self.descriptors {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct Service {
    engine: Arc<CodeIntelEngine>,
    watch: Mutex<Option<broadcast::Sender<()>>>,
    http: Mutex<Weak<HttpLease>>,
    initial_http: Mutex<Option<TcpListener>>,
}

struct HttpLease {
    port: u16,
    access: HttpAccess,
    validated: Arc<AtomicBool>,
    task: JoinHandle<()>,
    _shutdown: tokio::sync::oneshot::Sender<()>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct HttpRequest {
    port: u16,
    dev_origin: bool,
    token_tag: Option<[u8; 32]>,
}

impl Service {
    async fn attach_http(
        &self,
        request: HttpRequest,
        config: ToolConfig,
    ) -> Result<Arc<HttpLease>> {
        let access = HttpAccess::new(&self.engine, config, request.token_tag)
            .with_dev_origin(request.dev_origin);
        let mut slot = self.http.lock().await;
        if let Some(existing) = slot.upgrade().filter(|lease| !lease.task.is_finished()) {
            ensure!(existing.port == request.port && existing.access == access,
                "A visualization listener is active with different port or tool permissions; use matching HTTP settings or close its HTTP clients.");
            return Ok(existing);
        }
        let validated = Arc::new(AtomicBool::new(false));
        let server = HttpServer::with_access(
            Arc::clone(&self.engine),
            request.port,
            access.clone(),
            Arc::clone(&validated),
        );
        let initial = self.initial_http.lock().await.take();
        let listener = match initial {
            Some(listener)
                if request.port == 0 || listener.local_addr()?.port() == request.port =>
            {
                listener
            }
            _ => server.bind().await?,
        };
        let (shutdown, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            if let Err(error) = server
                .serve_until(listener, async {
                    let _ = stopped.await;
                })
                .await
            {
                tracing::error!("Visualization listener exited: {error:#}");
            }
        });
        let lease = Arc::new(HttpLease {
            port: request.port,
            access,
            validated,
            task,
            _shutdown: shutdown,
        });
        *slot = Arc::downgrade(&lease);
        Ok(lease)
    }

    async fn validate(&self, request_watch: bool, joining: bool, refresh: bool) -> Result<()> {
        let watch = self.watch.lock().await;
        let unwatched = watch
            .as_ref()
            .is_none_or(|handle| handle.receiver_count() == 0);
        let new_watch = if request_watch && unwatched {
            let subscription = persist::prepare_watch_mode(Arc::clone(&self.engine))?;
            Some((watch, subscription))
        } else {
            drop(watch);
            None
        };
        if joining && (unwatched || refresh) {
            self.engine.complete_initialization().await?;
            self.engine.reindex_all().await?;
        }
        if let Some((mut guard, subscription)) = new_watch {
            *guard = Some(subscription);
            self.engine.enable_watch();
        }
        Ok(())
    }
}

impl Lease {
    pub(super) async fn serve(
        &mut self,
        engine: Arc<CodeIntelEngine>,
        watch: Option<broadcast::Sender<()>>,
        initial_http: Option<TcpListener>,
    ) -> Result<()> {
        let listener = self
            .listener
            .take()
            .context("Index owner already started")?;
        let service = Arc::new(Service {
            engine,
            watch: Mutex::new(watch),
            http: Mutex::new(Weak::new()),
            initial_http: Mutex::new(initial_http),
        });
        writeln!(std::io::stdout().lock(), "READY")?;
        let mut sessions = JoinSet::new();
        let mut connected = false;
        loop {
            let idle = if connected { IDLE_GRACE } else { BOOT_TIMEOUT };
            tokio::select! {
                result = listener.accept() => {
                    let (socket, _) = result?;
                    let state = Arc::clone(&service);
                    let secret = self.endpoint.secret;
                    connected = true;
                    sessions.spawn(async move {
                        if let Err(error) = serve_client(socket, secret, state).await {
                            tracing::debug!("Local MCP connection closed: {error}");
                        }
                    });
                }
                Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
                _ = sleep(idle), if sessions.is_empty() => return Ok(()),
            }
        }
    }
}

// Bound the two directions to distinct keys, so each side authenticates the
// other before forwarding anything from the editor's stdio.
fn authentication_key(secret: Uuid, role: u8) -> hmac::Key {
    let mut key = [role; 17];
    key[..16].copy_from_slice(secret.as_bytes());
    hmac::Key::new(hmac::HMAC_SHA256, &key)
}

#[derive(Serialize, Deserialize)]
struct Session {
    config: ToolConfig,
    joining: bool,
    refresh: bool,
    watch: bool,
    http: Option<HttpRequest>,
}

async fn connect(
    endpoint: &Endpoint,
    config: &ToolConfig,
    joining: bool,
    refresh: bool,
    watch: bool,
    http: Option<HttpRequest>,
) -> Result<TcpStream> {
    let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, endpoint.port)).await?;
    socket.set_nodelay(true)?;
    let nonce = Uuid::new_v4();
    socket.write_all(nonce.as_bytes()).await?;
    let mut server_proof = [0; 32];
    socket.read_exact(&mut server_proof).await?;
    ensure!(
        hmac::verify(
            &authentication_key(endpoint.secret, 0),
            nonce.as_bytes(),
            &server_proof
        )
        .is_ok(),
        "Invalid project owner"
    );
    let mut challenge = [0; 16];
    socket.read_exact(&mut challenge).await?;
    socket
        .write_all(hmac::sign(&authentication_key(endpoint.secret, 1), &challenge).as_ref())
        .await?;
    let session = serde_json::to_vec(&Session {
        config: config.clone(),
        joining,
        refresh,
        watch,
        http,
    })?;
    ensure!(
        session.len() <= MAX_CONFIG,
        "Tool configuration exceeds the session limit"
    );
    socket.write_u32(session.len() as u32).await?;
    socket.write_all(&session).await?;
    if socket.read_u8().await? != 1 {
        let len = socket.read_u16().await? as usize;
        let mut message = vec![0; len];
        socket.read_exact(&mut message).await?;
        bail!(
            "Project owner rejected the connection: {}",
            String::from_utf8_lossy(&message)
        );
    }
    Ok(socket)
}

async fn serve_client(mut socket: TcpStream, secret: Uuid, state: Arc<Service>) -> Result<()> {
    socket.set_nodelay(true)?;
    let session: Session = timeout(HANDSHAKE_TIMEOUT, async {
        let mut challenge = [0; 16];
        socket.read_exact(&mut challenge).await?;
        socket
            .write_all(hmac::sign(&authentication_key(secret, 0), &challenge).as_ref())
            .await?;
        let nonce = Uuid::new_v4();
        socket.write_all(nonce.as_bytes()).await?;
        let mut response = [0; 32];
        socket.read_exact(&mut response).await?;
        ensure!(
            hmac::verify(&authentication_key(secret, 1), nonce.as_bytes(), &response).is_ok(),
            "Invalid local session"
        );
        let len = socket.read_u32().await? as usize;
        ensure!(
            len <= MAX_CONFIG,
            "Tool configuration exceeds the session limit"
        );
        let mut bytes = vec![0; len];
        socket.read_exact(&mut bytes).await?;
        anyhow::Ok(serde_json::from_slice(&bytes)?)
    })
    .await??;
    // Keep the endpoint bound for the lifetime of requesting sessions only.
    let http = match session.http {
        Some(http) => match state.attach_http(http, session.config.clone()).await {
            Ok(lease) => Some(lease),
            Err(error) => {
                let message = format!("{error:#}");
                let bytes = message.as_bytes();
                let len = bytes.len().min(u16::MAX as usize);
                socket.write_u8(0).await?;
                socket.write_u16(len as u16).await?;
                socket.write_all(&bytes[..len]).await?;
                return Ok(());
            }
        },
        None => None,
    };
    let validated = http.as_ref().map(|lease| Arc::clone(&lease.validated));
    socket.write_u8(1).await?;
    let server = McpServer::with_config(Arc::clone(&state.engine), session.config)
        .while_refreshing(move || {
            let state = Arc::clone(&state);
            let validated = validated.clone();
            async move {
                state
                    .validate(session.watch, session.joining, session.refresh)
                    .await?;
                if let Some(ready) = validated {
                    ready.store(true, Ordering::Release);
                }
                Ok(())
            }
        });
    let (input, output) = socket.into_split();
    server.run_stream(input, output).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn probing_an_unlocked_project_removes_its_stale_endpoint() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let registry = Registry {
            dir: dir.path().into(),
            projects: vec![("project".into(), dir.path().into())],
        };
        let stale = registry.file("project", "json");
        std::fs::write(&stale, "stale")?;
        assert!(registry.find_owner().await?.is_none());
        assert!(!stale.exists());
        let lease = registry.claim("settings").await?;
        assert_eq!(
            registry.find_owner().await?.unwrap().secret,
            lease.endpoint.secret
        );
        Ok(())
    }

    #[test]
    fn cache_routes_migrate_to_the_portable_canonical_directory() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let registry = Registry {
            dir: dir.path().into(),
            projects: vec![("project".into(), dir.path().into())],
        };
        let requested = dir.path().join("cache");
        std::fs::create_dir(&requested)?;
        let old = requested.canonicalize()?.join(".");
        let route = registry.file("project", "cache");
        std::fs::write(&route, serde_json::to_vec(&old)?)?;
        let directories = registry.cache_directories(&dir.path().join("unused"))?;
        let canonical = persist::canonicalize_repository(&requested)?;
        assert_eq!(directories[dir.path()].as_os_str(), canonical.as_os_str());
        let stored: PathBuf = serde_json::from_slice(&std::fs::read(route)?)?;
        assert_eq!(stored.as_os_str(), canonical.as_os_str());
        Ok(())
    }

    #[tokio::test]
    async fn failed_direct_claim_clears_only_the_stale_endpoint() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let first = ("first".to_owned(), dir.path().join("first"));
        let second = ("second".to_owned(), dir.path().join("second"));
        let active = Registry {
            dir: dir.path().into(),
            projects: vec![second.clone()],
        };
        let lease = active.claim("live").await?;
        let group = Registry {
            dir: dir.path().into(),
            projects: vec![first, second],
        };
        let stale = group.file("first", "json");
        std::fs::write(&stale, "abandoned descriptor")?;

        assert!(group.claim("replacement").await.is_err());
        assert!(!stale.exists());
        let registered = active.find_owner().await?.context("Missing live owner")?;
        assert_eq!(registered.secret, lease.endpoint.secret);
        Ok(())
    }
}
