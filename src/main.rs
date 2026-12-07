#![recursion_limit = "256"]

use anyhow::{bail, Context, Result};
use clap::{Parser as ClapParser, Subcommand};
use narsil_mcp::{config, index, lsp, neural, persist, repo, streaming};
mod shared_owner;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{info, warn, Level};
use tracing_subscriber::FmtSubscriber;

#[derive(ClapParser, Debug)]
#[command(name = "narsil-mcp")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "Blazingly fast MCP server for code intelligence")]
struct Args {
    #[command(subcommand)]
    command: Option<Commands>,

    #[command(flatten)]
    server: ServerArgs,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Configuration management commands
    #[command(subcommand)]
    Config(config::ConfigCommand),

    /// Tool listing and information commands
    #[command(subcommand)]
    Tools(config::ToolsCommand),
}

#[derive(ClapParser, Debug)]
struct ServerArgs {
    /// Paths to repositories or directories to index.
    /// Comma-separated when set via `NARSIL_REPOS`
    /// (e.g. `NARSIL_REPOS=/path/a,/path/b`).
    #[arg(short, long, env = "NARSIL_REPOS", value_delimiter = ',')]
    repos: Vec<PathBuf>,

    /// Named repository profile from config.yaml / .narsil.yaml
    #[arg(long, env = "NARSIL_PROFILE")]
    profile: Option<String>,

    /// Path to persistent index storage
    #[arg(
        short,
        long,
        env = "NARSIL_INDEX_PATH",
        default_value = "~/.cache/narsil-mcp"
    )]
    index_path: PathBuf,

    /// Enable verbose logging (to stderr)
    #[arg(short, long, env = "NARSIL_VERBOSE")]
    verbose: bool,

    /// Verify all files on startup and rebuild changed index entries
    #[arg(long, env = "NARSIL_REINDEX")]
    reindex: bool,

    /// Enable watch mode for incremental updates
    #[arg(short, long, env = "NARSIL_WATCH")]
    watch: bool,

    /// Enable call graph analysis (slower initial index)
    #[arg(long, env = "NARSIL_CALL_GRAPH")]
    call_graph: bool,

    /// Enable git integration
    #[arg(long, env = "NARSIL_GIT")]
    git: bool,

    /// Auto-discover repositories in a directory
    #[arg(long, env = "NARSIL_DISCOVER")]
    discover: Option<PathBuf>,

    /// Enable index persistence (save/load index to/from disk)
    #[arg(short, long, env = "NARSIL_PERSIST")]
    persist: bool,

    /// Enable LSP integration for enhanced code intelligence (requires language servers installed)
    #[arg(long, env = "NARSIL_LSP")]
    lsp: bool,

    /// Enable streaming responses for large result sets
    #[arg(long, env = "NARSIL_STREAMING")]
    streaming: bool,

    /// Enable remote GitHub repository support (uses GITHUB_TOKEN env var for auth)
    #[arg(long, env = "NARSIL_REMOTE")]
    remote: bool,

    /// Enable neural embeddings for semantic search (requires EMBEDDING_API_KEY, VOYAGE_API_KEY, or OPENAI_API_KEY)
    #[arg(long, env = "NARSIL_NEURAL")]
    neural: bool,

    /// Neural embedding backend: "api" (default) or "onnx"
    #[arg(long, env = "NARSIL_NEURAL_BACKEND", default_value = "api")]
    neural_backend: String,

    /// Neural embedding model name (e.g., "voyage-code-2", "text-embedding-3-small")
    #[arg(long, env = "NARSIL_NEURAL_MODEL")]
    neural_model: Option<String>,

    /// Neural embedding dimension (auto-detected from model if not specified)
    #[arg(long, env = "NARSIL_NEURAL_DIMENSION")]
    neural_dimension: Option<usize>,

    /// Serve the visualization on loopback. Set NARSIL_HTTP_TOKEN for bearer-authenticated tool access.
    #[arg(long, env = "NARSIL_HTTP")]
    http: bool,

    /// Allow the Vite development UI on loopback port 5173 to access the HTTP API.
    #[arg(long, requires = "http")]
    http_dev_origin: bool,

    /// HTTP server port (default: 3000)
    #[arg(long, env = "NARSIL_HTTP_PORT", default_value = "3000")]
    http_port: u16,

    /// Tool preset (minimal, balanced, full, security-focused)
    /// Overrides the preset from config file
    #[arg(long, env = "NARSIL_PRESET")]
    preset: Option<String>,

    /// Disable analysis caching (caching is enabled by default)
    #[arg(long, env = "NARSIL_NO_CACHE")]
    no_cache: bool,

    /// Cache TTL in seconds (default: 1800 = 30 minutes)
    #[arg(long, env = "NARSIL_CACHE_TTL", default_value = "1800")]
    cache_ttl: u64,

    /// Enable RDF knowledge graph storage for SPARQL queries and CCG export.
    /// NOTE: Binary must be built with --features graph for this to work.
    /// If unsure, check the startup log for warnings.
    #[arg(long, env = "NARSIL_GRAPH")]
    graph: bool,

    /// Path for knowledge graph storage (default: one directory per project under <project-cache>/graphs/).
    /// Only used when --graph is enabled and the graph feature is compiled in.
    #[arg(long, env = "NARSIL_GRAPH_PATH")]
    graph_path: Option<PathBuf>,
}

fn main() -> Result<()> {
    let owner = std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == shared_owner::OWNER_ARG);
    let mut runtime = if owner {
        tokio::runtime::Builder::new_multi_thread()
    } else {
        tokio::runtime::Builder::new_current_thread()
    };
    let runtime = runtime.enable_all().build()?;
    let mut lease = None;
    let result = runtime.block_on(run(owner, &mut lease));
    if owner {
        // Keep the leases while synchronous indexing work drains during shutdown.
        drop(runtime);
        drop(lease);
        if let Err(error) = &result {
            // The launching proxy reads this pipe before forwarding its stdio.
            let _ = writeln!(std::io::stdout().lock(), "ERROR: {error:#}");
        }
    } else {
        // Closing the owner socket must end a proxy even when Tokio's blocking
        // stdin thread is waiting on an editor that has kept its pipe open.
        runtime.shutdown_background();
    }
    result
}

async fn run(owner: bool, owner_lease: &mut Option<shared_owner::Lease>) -> Result<()> {
    let args = if owner {
        Args::parse_from(
            std::env::args_os()
                .take(1)
                .chain(std::env::args_os().skip(2)),
        )
    } else {
        Args::parse()
    };

    // Handle subcommands (config, tools)
    if let Some(command) = args.command {
        // For subcommands, we don't need logging to stderr
        return match command {
            Commands::Config(config_cmd) => config::handle_config_command(config_cmd).await,
            Commands::Tools(tools_cmd) => config::handle_tools_command(tools_cmd),
        };
    }

    // Default: run MCP server
    let mut server_args = args.server;

    // Initialize logging to stderr (stdout is for MCP protocol)
    let level = if server_args.verbose {
        Level::DEBUG
    } else {
        Level::INFO
    };
    let subscriber = FmtSubscriber::builder()
        .with_max_level(level)
        .with_writer(std::io::stderr)
        .finish();
    tracing::subscriber::set_global_default(subscriber)?;

    info!("Starting narsil-mcp v{}", env!("CARGO_PKG_VERSION"));

    apply_named_profile(&mut server_args)?;

    // Resolve the final list of repository paths from CLI args, env, and
    // discovery. Auto-falls back to cwd when nothing is specified.
    let repos = resolve_repo_paths(server_args.repos.clone(), server_args.discover.clone())?;

    let registry = shared_owner::Registry::new(&repos)?;
    let settings = shared_owner::settings_key(&server_args);
    if !owner {
        let loader = config::ConfigLoader::new();
        let mut session_config = loader.load().unwrap_or_else(|error| {
            warn!("Failed to load tool configuration: {error}. Using defaults.");
            loader.default_config
        });
        if let Some(preset) = server_args.preset.clone() {
            session_config.preset = Some(preset);
        }
        return registry
            .proxy(&settings, session_config, &server_args)
            .await;
    }
    // Secure every requested project before constructing any expensive engine state.
    let lease = owner_lease.insert(registry.claim(&settings).await?);
    let initial_http = if server_args.http {
        Some(narsil_mcp::http_server::HttpServer::bind_local(server_args.http_port).await?)
    } else {
        None
    };
    info!("Repos to index: {:?}", repos);

    // Check if --graph flag is used but feature isn't compiled
    #[cfg(not(feature = "graph"))]
    if server_args.graph {
        warn!(
            "--graph flag was passed but the binary was built without the 'graph' feature. \
             SPARQL and CCG tools will not be available. \
             Rebuild with: cargo build --release --features graph"
        );
    }

    // Determine actual graph availability
    #[cfg(feature = "graph")]
    let graph_available = server_args.graph;
    #[cfg(not(feature = "graph"))]
    let graph_available = false;

    info!(
        "Features: call_graph={}, git={}, watch={}, persist={}, lsp={}, streaming={}, remote={}, neural={}, cache={}, graph={}",
        server_args.call_graph, server_args.git, server_args.watch, server_args.persist, server_args.lsp, server_args.streaming, server_args.remote, server_args.neural, !server_args.no_cache, graph_available
    );

    // Build LSP config
    let mut lsp_config = lsp::LspConfig::default();
    if server_args.lsp {
        lsp_config.enabled = true;
        // Enable LSP for common languages
        for lang in [
            "rust",
            "python",
            "typescript",
            "javascript",
            "go",
            "c",
            "cpp",
            "java",
        ] {
            lsp_config.enabled_languages.insert(lang.to_string(), true);
        }
        info!(
            "LSP integration enabled for: {:?}",
            lsp_config.enabled_languages.keys().collect::<Vec<_>>()
        );
    }

    // Build streaming config
    let streaming_config = streaming::StreamingConfig {
        enabled: server_args.streaming,
        ..Default::default()
    };
    if server_args.streaming {
        info!(
            "Streaming responses enabled (threshold: {} items)",
            streaming_config.auto_stream_threshold
        );
    }

    // Build neural config
    let neural_dimension = server_args.neural_dimension.unwrap_or_else(|| {
        neural::default_dimension_for_model(server_args.neural_model.as_deref())
    });
    let neural_config = neural::NeuralConfig {
        enabled: server_args.neural,
        backend: server_args.neural_backend.clone(),
        model_name: server_args.neural_model.clone(),
        dimension: neural_dimension,
        ..Default::default()
    };
    if server_args.neural {
        info!(
            "Neural embeddings requested (backend={}, model={:?}, dimension={})",
            server_args.neural_backend, server_args.neural_model, neural_dimension
        );
    }

    // Initialize the code intelligence engine with options
    let options = index::EngineOptions {
        git_enabled: server_args.git,
        call_graph_enabled: server_args.call_graph,
        persist_enabled: server_args.persist,
        watch_enabled: server_args.watch,
        remote_enabled: server_args.remote,
        streaming_config,
        lsp_config,
        neural_config,
        cache_enabled: !server_args.no_cache,
        cache_ttl_seconds: server_args.cache_ttl,
        #[cfg(feature = "graph")]
        graph_enabled: server_args.graph,
        #[cfg(feature = "graph")]
        graph_path: server_args.graph_path,
    };

    // NOTE: Engine creation is now fast and returns immediately.
    // Indexing happens in background to allow quick MCP server startup.
    let mut storage = HashMap::new();
    let mut index_path = expand_tilde(&server_args.index_path)?;
    #[cfg(feature = "graph")]
    let needs_cache_route =
        server_args.persist || (options.graph_enabled && options.graph_path.is_none());
    #[cfg(not(feature = "graph"))]
    let needs_cache_route = server_args.persist;
    if needs_cache_route {
        storage = registry.cache_directories(&index_path)?;
        if let Some(dir) = repos.iter().min().and_then(|root| storage.get(root)) {
            index_path = dir.clone();
        }
    }
    let mut engine =
        index::CodeIntelEngine::with_options_and_directories(index_path, repos, options, storage)
            .await?;

    // Initialize remote repository support if enabled
    if server_args.remote {
        engine
            .init_remote_manager()
            .context("Initializing remote repository support")?;
        info!("Remote repository support enabled");
    }

    let engine = Arc::new(engine);

    // Subscribe before walking the tree, so changes during startup are replayed.
    let watch = server_args
        .watch
        .then(|| persist::try_spawn_watch_mode(Arc::clone(&engine)))
        .transpose()?;
    let init_engine = Arc::clone(&engine);
    tokio::spawn(async move {
        let mut delay = std::time::Duration::from_secs(1);
        loop {
            let runtime = tokio::runtime::Handle::current();
            let engine = Arc::clone(&init_engine);
            match tokio::task::spawn_blocking(move || {
                runtime.block_on(engine.complete_initialization())
            })
            .await
            {
                Ok(Ok(())) => break,
                Ok(Err(error)) => warn!("Initialization failed; retrying in {delay:?}: {error:#}"),
                Err(error) => {
                    warn!("Initialization task failed: {error}");
                    break;
                }
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(std::time::Duration::from_secs(60));
        }
    });

    let sessions = lease.serve(Arc::clone(&engine), watch, initial_http).await;
    engine.shutdown_language_servers().await?;
    sessions
}

/// Apply a named repository profile from the loaded configuration.
///
/// Explicit CLI/env values remain authoritative. Profiles provide defaults for
/// repos, discovery, preset, and feature booleans.
fn apply_named_profile(server_args: &mut ServerArgs) -> Result<()> {
    let Some(profile_name) = server_args.profile.as_deref() else {
        return Ok(());
    };

    let config = config::ConfigLoader::new()
        .load()
        .context("Failed to load configuration for --profile")?;
    let profile = config.profiles.get(profile_name).ok_or_else(|| {
        let mut names: Vec<_> = config.profiles.keys().cloned().collect();
        names.sort();
        anyhow::anyhow!(
            "Unknown profile '{}'. Available profiles: {}",
            profile_name,
            if names.is_empty() {
                "<none>".to_string()
            } else {
                names.join(", ")
            }
        )
    })?;

    if server_args.repos.is_empty() {
        server_args.repos = profile.repos.clone();
    }
    if server_args.discover.is_none() {
        server_args.discover = profile.discover.clone();
    }
    if server_args.preset.is_none() {
        server_args.preset = profile.preset.clone();
    }

    apply_bool_default(&mut server_args.git, profile.git);
    apply_bool_default(&mut server_args.call_graph, profile.call_graph);
    apply_bool_default(&mut server_args.persist, profile.persist);
    apply_bool_default(&mut server_args.watch, profile.watch);
    apply_bool_default(&mut server_args.lsp, profile.lsp);
    apply_bool_default(&mut server_args.remote, profile.remote);
    apply_bool_default(&mut server_args.neural, profile.neural);
    apply_bool_default(&mut server_args.graph, profile.graph);

    info!("Applied repository profile '{}'", profile_name);
    Ok(())
}

fn apply_bool_default(target: &mut bool, profile_value: Option<bool>) {
    if !*target {
        if let Some(value) = profile_value {
            *target = value;
        }
    }
}

/// Resolve the final set of repository paths to index from CLI input.
///
/// Order of operations:
/// 1. Start with `cli_repos` (populated from `--repos` or `NARSIL_REPOS`).
/// 2. If `discover` is set, walk that directory and append discovered repos.
/// 3. Expand `~`, relative paths, and symlinks into canonical absolute paths.
/// 4. For a bare invocation, select the enclosing Git worktree, falling back to cwd.
/// 5. Drop paths that do not exist on disk, logging each at WARN. If all
///    explicit paths were invalid, return a clear error.
fn resolve_repo_paths(cli_repos: Vec<PathBuf>, discover: Option<PathBuf>) -> Result<Vec<PathBuf>> {
    let mut repos = cli_repos;
    let had_explicit_input = !repos.is_empty() || discover.is_some();

    if let Some(discover_path) = discover {
        let discover_path = normalize_existing_path(&discover_path)
            .with_context(|| format!("Invalid --discover path: {}", discover_path.display()))?;
        info!("Discovering repositories in: {:?}", discover_path);
        let discovered = repo::discover_repos(&discover_path, 3)?;
        info!("Found {} repositories via discovery", discovered.len());
        repos.extend(discovered);
    }

    // A bare invocation from a subdirectory attaches to the enclosing checkout.
    if repos.is_empty() {
        let cwd = std::env::current_dir().context(
            "--repos was not specified and the current working directory is unavailable",
        )?;
        let root = if had_explicit_input {
            &cwd
        } else {
            default_project_root(&cwd)
        };
        info!("Using the current project at {}", root.display());
        repos.push(root.to_owned());
    }

    let mut validated = Vec::new();
    for path in repos {
        match normalize_existing_path(&path) {
            Ok(path) => {
                if !validated.contains(&path) {
                    validated.push(path);
                }
            }
            Err(_) => warn!("Repository path does not exist, skipping: {:?}", path),
        }
    }

    if validated.is_empty() {
        if had_explicit_input {
            bail!("No valid repository paths remain after validation");
        }
        bail!("Current working directory could not be resolved as a repository path");
    }

    Ok(validated)
}

fn default_project_root(cwd: &Path) -> &Path {
    cwd.ancestors()
        .find(|ancestor| ancestor.join(".git").exists())
        .unwrap_or(cwd)
}

fn normalize_existing_path(path: &Path) -> Result<PathBuf> {
    let expanded = expand_tilde(path)?;
    let absolute = if expanded.is_absolute() {
        expanded
    } else {
        std::env::current_dir()?.join(expanded)
    };

    persist::canonicalize_repository(&absolute)
        .with_context(|| format!("Path does not exist: {}", path.display()))
}

fn expand_tilde(path: &Path) -> Result<PathBuf> {
    let path_str = path.to_string_lossy();
    let Some(stripped) = path_str.strip_prefix('~') else {
        return Ok(path.to_path_buf());
    };

    let home = directories::BaseDirs::new()
        .map(|dirs| dirs.home_dir().to_path_buf())
        .context("Cannot expand '~': home directory not found")?;
    if stripped.is_empty() {
        Ok(home)
    } else if let Some(rest) = stripped.strip_prefix('/') {
        Ok(home.join(rest))
    } else {
        Ok(path.to_path_buf())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Tests that mutate `NARSIL_*` env vars share process-wide state and
    /// must run sequentially. Without this lock, parallel test execution
    /// races between `set_var` and `Args::try_parse_from`.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn parse_with_env<F: FnOnce()>(setup: F) -> Args {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Ensure no NARSIL_* leak in from outside the test:
        for var in [
            "NARSIL_REPOS",
            "NARSIL_PROFILE",
            "NARSIL_CONFIG_PATH",
            "NARSIL_INDEX_PATH",
            "NARSIL_VERBOSE",
            "NARSIL_REINDEX",
            "NARSIL_WATCH",
            "NARSIL_CALL_GRAPH",
            "NARSIL_GIT",
            "NARSIL_DISCOVER",
            "NARSIL_PERSIST",
            "NARSIL_LSP",
            "NARSIL_STREAMING",
            "NARSIL_REMOTE",
            "NARSIL_NEURAL",
            "NARSIL_NEURAL_BACKEND",
            "NARSIL_NEURAL_MODEL",
            "NARSIL_NEURAL_DIMENSION",
            "NARSIL_HTTP",
            "NARSIL_HTTP_PORT",
            "NARSIL_PRESET",
            "NARSIL_NO_CACHE",
            "NARSIL_CACHE_TTL",
            "NARSIL_GRAPH",
            "NARSIL_GRAPH_PATH",
        ] {
            std::env::remove_var(var);
        }
        setup();
        Args::try_parse_from(["narsil-mcp"]).expect("CLI parse should succeed")
    }

    #[test]
    fn neural_model_is_settable_via_env() {
        let args = parse_with_env(|| {
            std::env::set_var("NARSIL_NEURAL_MODEL", "voyage-code-2");
        });
        std::env::remove_var("NARSIL_NEURAL_MODEL");
        assert_eq!(args.server.neural_model.as_deref(), Some("voyage-code-2"));
    }

    #[test]
    fn neural_dimension_is_settable_via_env() {
        let args = parse_with_env(|| {
            std::env::set_var("NARSIL_NEURAL_DIMENSION", "1024");
        });
        std::env::remove_var("NARSIL_NEURAL_DIMENSION");
        assert_eq!(args.server.neural_dimension, Some(1024));
    }

    #[test]
    fn boolean_flags_are_settable_via_env() {
        let args = parse_with_env(|| {
            std::env::set_var("NARSIL_GIT", "true");
            std::env::set_var("NARSIL_CALL_GRAPH", "true");
            std::env::set_var("NARSIL_REMOTE", "true");
            std::env::set_var("NARSIL_NEURAL", "true");
        });
        for var in [
            "NARSIL_GIT",
            "NARSIL_CALL_GRAPH",
            "NARSIL_REMOTE",
            "NARSIL_NEURAL",
        ] {
            std::env::remove_var(var);
        }
        assert!(args.server.git);
        assert!(args.server.call_graph);
        assert!(args.server.remote);
        assert!(args.server.neural);
    }

    #[test]
    fn repos_are_settable_via_env_comma_separated() {
        let args = parse_with_env(|| {
            std::env::set_var("NARSIL_REPOS", "/tmp/a,/tmp/b,/tmp/c");
        });
        std::env::remove_var("NARSIL_REPOS");
        assert_eq!(
            args.server.repos,
            vec![
                PathBuf::from("/tmp/a"),
                PathBuf::from("/tmp/b"),
                PathBuf::from("/tmp/c"),
            ]
        );
    }

    #[test]
    fn http_port_is_settable_via_env() {
        let args = parse_with_env(|| {
            std::env::set_var("NARSIL_HTTP_PORT", "4444");
        });
        std::env::remove_var("NARSIL_HTTP_PORT");
        assert_eq!(args.server.http_port, 4444);
    }

    #[test]
    fn profile_and_reindex_are_settable_via_env() {
        let args = parse_with_env(|| {
            std::env::set_var("NARSIL_PROFILE", "work");
            std::env::set_var("NARSIL_REINDEX", "true");
        });
        std::env::remove_var("NARSIL_PROFILE");
        std::env::remove_var("NARSIL_REINDEX");
        assert_eq!(args.server.profile.as_deref(), Some("work"));
        assert!(args.server.reindex);
    }

    #[test]
    fn cli_args_override_env_vars() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("NARSIL_NEURAL_MODEL", "from-env");
        let args = Args::try_parse_from(["narsil-mcp", "--neural-model", "from-cli"]).unwrap();
        std::env::remove_var("NARSIL_NEURAL_MODEL");
        assert_eq!(args.server.neural_model.as_deref(), Some("from-cli"));
    }

    #[test]
    fn resolve_repo_paths_falls_back_to_cwd_when_empty() {
        let resolved = resolve_repo_paths(vec![], None).unwrap();
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(resolved, vec![cwd]);
    }

    #[test]
    fn bare_default_chooses_nearest_worktree_but_explicit_subdirectories_keep_their_scope() {
        let fixture = tempfile::tempdir().unwrap();
        let nested = fixture.path().join("worktree");
        let subdir = nested.join("src");
        std::fs::create_dir_all(&subdir).unwrap();
        assert_eq!(default_project_root(&subdir), subdir);
        std::fs::create_dir(fixture.path().join(".git")).unwrap();
        std::fs::write(nested.join(".git"), "gitdir: ../metadata").unwrap();
        assert_eq!(default_project_root(&subdir), nested);
        assert_eq!(
            resolve_repo_paths(vec![subdir.clone()], None).unwrap(),
            vec![normalize_existing_path(&subdir).unwrap()]
        );
    }

    #[test]
    fn resolve_repo_paths_filters_missing_paths() {
        let cwd = std::env::current_dir().unwrap();
        let nonexistent = PathBuf::from("/this/path/definitely/does/not/exist/narsil-test-zzz");
        assert!(!nonexistent.exists());

        let resolved = resolve_repo_paths(vec![cwd.clone(), nonexistent], None).unwrap();
        // The missing path is dropped; the existing one survives.
        assert_eq!(resolved, vec![cwd]);
    }

    #[test]
    fn resolve_repo_paths_errors_when_all_explicit_paths_are_missing() {
        let nonexistent = PathBuf::from("/this/path/definitely/does/not/exist/narsil-test-zzz");
        let err = resolve_repo_paths(vec![nonexistent], None).unwrap_err();
        assert!(err.to_string().contains("No valid repository paths"));
    }

    #[test]
    fn resolve_repo_paths_expands_dot_to_cwd() {
        let resolved = resolve_repo_paths(vec![PathBuf::from(".")], None).unwrap();
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(resolved, vec![cwd]);
    }

    #[test]
    fn resolve_repo_paths_keeps_explicit_paths() {
        let cwd = std::env::current_dir().unwrap();
        let resolved = resolve_repo_paths(vec![cwd.clone()], None).unwrap();
        assert_eq!(resolved, vec![cwd]);
    }

    #[test]
    fn named_profile_supplies_repos_and_flags() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir(&repo).unwrap();
        let config_path = dir.path().join("config.yaml");
        std::fs::write(
            &config_path,
            format!(
                r#"version: "1.0"
profiles:
  work:
    repos:
      - {}
    git: true
    call_graph: true
    preset: balanced
"#,
                repo.display()
            ),
        )
        .unwrap();

        std::env::set_var("NARSIL_CONFIG_PATH", &config_path);
        let mut args = Args::try_parse_from(["narsil-mcp", "--profile", "work"]).unwrap();
        apply_named_profile(&mut args.server).unwrap();
        std::env::remove_var("NARSIL_CONFIG_PATH");

        assert_eq!(args.server.repos, vec![repo]);
        assert!(args.server.git);
        assert!(args.server.call_graph);
        assert_eq!(args.server.preset.as_deref(), Some("balanced"));
    }
}
