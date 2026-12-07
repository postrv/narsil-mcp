//! Remote repository support via GitHub API
//!
//! This module provides functionality to:
//! - Clone/fetch remote GitHub repositories
//! - List files without cloning
//! - Fetch specific files via GitHub API
//! - Search code on GitHub
//! - Reuse durable, branch-specific local checkouts
//! - Handle rate limiting and authentication
//!
//! This is a Phase 3 feature - remote repository support.

use anyhow::{anyhow, ensure, Context, Result};
use octocrab::Octocrab;
use process_wrap::tokio::{ChildWrapper, CommandWrap, KillOnDrop};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tracing::{info, warn};

use crate::validation;

const GIT_TIMEOUT: Duration = Duration::from_secs(120);

/// Represents a remote GitHub repository
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteRepo {
    /// Owner/organization name
    pub owner: String,
    /// Repository name
    pub repo: String,
    /// Optional branch (defaults to main/master)
    pub branch: Option<String>,
    /// Full URL
    pub url: String,
}

impl RemoteRepo {
    /// Parse a GitHub URL into RemoteRepo
    /// Supports formats:
    /// - `github.com/owner/repo`
    /// - `https://github.com/owner/repo`
    /// - `https://github.com/owner/repo/tree/branch`
    pub fn from_url(url: &str) -> Result<Self> {
        let url = url.trim();

        // Remove protocol if present
        let url = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"))
            .unwrap_or(url);

        // Remove github.com prefix
        let url = url.strip_prefix("github.com/").unwrap_or(url);

        // Split by slashes
        let parts: Vec<&str> = url.trim_end_matches('/').split('/').collect();

        if parts.len() < 2 {
            return Err(anyhow!(
                "Invalid GitHub URL format. Expected: github.com/owner/repo"
            ));
        }

        let owner = parts[0].to_string();
        let repo = parts[1]
            .strip_suffix(".git")
            .unwrap_or(parts[1])
            .to_string();

        // Check for branch specification (tree/branch or refs/heads/branch)
        let branch = if parts.len() >= 4 && parts[2] == "tree" {
            Some(parts[3..].join("/"))
        } else {
            None
        };

        let remote = Self {
            url: format!("https://github.com/{owner}/{repo}"),
            owner,
            repo,
            branch,
        };
        remote.validate()?;
        Ok(remote)
    }

    fn validate(&self) -> Result<()> {
        for (label, value) in [("owner", &self.owner), ("repository", &self.repo)] {
            validation::validate_github_component(value)
                .map_err(|error| anyhow!("Invalid GitHub {label}: {error}"))?;
        }
        ensure!(
            self.url == format!("https://github.com/{}/{}", self.owner, self.repo),
            "Remote URL does not match the GitHub owner and repository"
        );
        if let Some(branch) = &self.branch {
            validation::validate_git_ref(branch)
                .map_err(|error| anyhow!("Invalid branch: {error}"))?;
            ensure!(
                !branch.contains([':', '*', '?', '[', '~', '^', ' ', '\\'])
                    && !branch.contains("@{")
                    && !branch.ends_with('.')
                    && branch.split('/').all(|part| !part.is_empty()
                        && !part.starts_with('.')
                        && !part.ends_with(".lock")),
                "Invalid branch name"
            );
        }
        Ok(())
    }

    /// Get the repository identifier (owner/repo)
    pub fn identifier(&self) -> String {
        format!("{}/{}", self.owner, self.repo)
    }

    /// Get the full clone URL
    pub fn clone_url(&self) -> String {
        format!("{}.git", self.url)
    }
}

/// Manager for remote repositories
pub struct RemoteRepoManager {
    /// GitHub API client
    octocrab: Arc<Octocrab>,
    /// Durable checkouts remain available to independently launched index owners.
    checkout_dir: PathBuf,
    /// Map of repo identifier to local path
    cloned_repos: HashMap<String, PathBuf>,
}

impl RemoteRepoManager {
    /// Create a new RemoteRepoManager
    /// Looks for GITHUB_TOKEN environment variable for authentication
    pub fn new() -> Result<Self> {
        let octocrab = if let Ok(token) = std::env::var("GITHUB_TOKEN") {
            info!("Using GITHUB_TOKEN for authentication");
            Octocrab::builder()
                .personal_token(token)
                .build()
                .context("Failed to create GitHub client with token")?
        } else {
            warn!("No GITHUB_TOKEN found - using unauthenticated access (lower rate limits)");
            Octocrab::builder()
                .build()
                .context("Failed to create GitHub client")?
        };

        Ok(Self {
            octocrab: Arc::new(octocrab),
            checkout_dir: crate::config::private_data_directory("remotes")?,
            cloned_repos: HashMap::new(),
        })
    }

    /// List files in a remote repository without cloning
    /// Returns a list of file paths
    /// Note: This only lists the immediate contents of the specified path
    pub async fn list_files(&self, remote: &RemoteRepo, path: Option<&str>) -> Result<Vec<String>> {
        remote.validate()?;
        let path = path.unwrap_or("");

        info!(
            "Listing files in {}/{} at path '{}'",
            remote.owner, remote.repo, path
        );

        let contents = self
            .octocrab
            .repos(&remote.owner, &remote.repo)
            .get_content()
            .path(path)
            .r#ref(remote.branch.as_deref().unwrap_or(""))
            .send()
            .await
            .context("Failed to fetch repository contents")?;

        let mut files = Vec::new();

        // The result is ContentItems which contains a Vec of Content
        // For now, only list immediate contents (non-recursive to avoid API rate limits)
        for item in contents.items {
            if item.r#type == "file" {
                files.push(item.path);
            }
        }

        Ok(files)
    }

    /// Fetch a specific file from a remote repository
    pub async fn get_file(&self, remote: &RemoteRepo, path: &str) -> Result<String> {
        remote.validate()?;
        info!(
            "Fetching file {} from {}/{}",
            path, remote.owner, remote.repo
        );

        let contents = self
            .octocrab
            .repos(&remote.owner, &remote.repo)
            .get_content()
            .path(path)
            .r#ref(remote.branch.as_deref().unwrap_or(""))
            .send()
            .await
            .context(format!("Failed to fetch file: {}", path))?;

        // The result is ContentItems with a single file
        if let Some(item) = contents.items.first() {
            if let Some(content) = &item.content {
                use base64::Engine;
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(content.replace('\n', ""))
                    .context("Failed to decode base64 content")?;
                String::from_utf8(decoded).context("File content is not valid UTF-8")
            } else {
                Err(anyhow!("File content not available for: {}", path))
            }
        } else {
            Err(anyhow!("File not found: {}", path))
        }
    }

    /// Search code in a remote repository via GitHub API
    pub async fn search_code(
        &self,
        remote: &RemoteRepo,
        query: &str,
        max_results: usize,
    ) -> Result<Vec<SearchResult>> {
        remote.validate()?;
        info!(
            "Searching code in {}/{} for: {}",
            remote.owner, remote.repo, query
        );

        // Construct search query with repo scope
        let search_query = format!("{} repo:{}/{}", query, remote.owner, remote.repo);

        let results = self
            .octocrab
            .search()
            .code(&search_query)
            .send()
            .await
            .context("GitHub code search failed")?;

        let mut search_results = Vec::new();

        for item in results.items.iter().take(max_results) {
            search_results.push(SearchResult {
                file_path: item.path.clone(),
                repository: format!("{}/{}", remote.owner, remote.repo),
                url: item.html_url.to_string(),
                score: 0.0, // GitHub doesn't provide scores in this format
            });
        }

        Ok(search_results)
    }

    /// Materialize the remote branch in a durable checkout.
    pub async fn clone_repo(&mut self, remote: &RemoteRepo) -> Result<PathBuf> {
        self.checkout(remote, &[]).await
    }

    /// Materialize only the selected sparse patterns in a separate checkout.
    pub async fn sparse_checkout(
        &mut self,
        remote: &RemoteRepo,
        paths: &[&str],
    ) -> Result<PathBuf> {
        ensure!(
            !paths.is_empty(),
            "Provide at least one sparse checkout path"
        );
        ensure!(
            paths
                .iter()
                .all(|path| !path.is_empty() && !path.contains(['\r', '\n', '\0'])),
            "Each sparse checkout pattern must be a single nonempty line"
        );
        self.checkout(remote, paths).await
    }

    async fn checkout(&mut self, remote: &RemoteRepo, patterns: &[&str]) -> Result<PathBuf> {
        remote.validate()?;
        let identity = serde_json::to_vec(&(
            remote.identifier().to_ascii_lowercase(),
            &remote.branch,
            patterns,
        ))?;
        let id = format!("{:x}", Sha256::digest(identity));
        let group = self.checkout_dir.join(&id);
        std::fs::create_dir_all(&group)?;
        let checkout = group.join(checkout_name(&remote.repo));
        let _lock = checkout_lock(&group.join("checkout.lock"), GIT_TIMEOUT).await?;

        if checkout.exists() {
            let reference = remote.branch.as_deref().unwrap_or("HEAD");
            git(
                &checkout,
                &["fetch", "--depth=1", "--", "origin", reference],
            )
            .await?;
            let head = git(&checkout, &["rev-parse", "HEAD"]).await?;
            let fetched = git(&checkout, &["rev-parse", "FETCH_HEAD"]).await?;
            if head != fetched {
                ensure!(
                    git(&checkout, &["status", "--porcelain"]).await?.is_empty(),
                    "Remote checkout has local changes; resolve them before refreshing {}",
                    checkout.display()
                );
                git(&checkout, &["checkout", "--detach", "FETCH_HEAD"]).await?;
            }
        } else {
            // Only a complete checkout becomes visible to an index owner.
            let staging = tempfile::tempdir_in(&group)?;
            let work = staging.path().join("tree");
            let url = remote.clone_url();
            let mut args = vec!["clone", "--depth=1", "--single-branch", "--no-checkout"];
            if !patterns.is_empty() {
                args.push("--filter=blob:none");
            }
            if let Some(branch) = remote.branch.as_deref() {
                args.extend(["--branch", branch]);
            }
            args.extend(["--", &url, "tree"]);
            git(staging.path(), &args).await?;
            if !patterns.is_empty() {
                git(&work, &["config", "core.sparseCheckout", "true"]).await?;
                std::fs::write(
                    work.join(".git/info/sparse-checkout"),
                    format!("{}\n", patterns.join("\n")),
                )?;
            }
            git(&work, &["checkout", "--detach", "HEAD"]).await?;
            std::fs::rename(&work, &checkout)?;
        }
        self.cloned_repos.insert(id, checkout.clone());
        Ok(checkout)
    }

    /// Get statistics about cloned repositories
    pub fn get_stats(&self) -> RemoteStats {
        let total_size: u64 = self
            .cloned_repos
            .values()
            .filter_map(|path| dir_size(path).ok())
            .sum();

        RemoteStats {
            cloned_count: self.cloned_repos.len(),
            total_size_bytes: total_size,
            temp_dir: self.checkout_dir.clone(),
        }
    }

    /// Release this manager's checkout inventory. Other project owners may still use the files.
    pub fn cleanup(&mut self) {
        info!(
            "Cleaning up {} cloned repositories",
            self.cloned_repos.len()
        );
        self.cloned_repos.clear();
    }
}

// Preserve existing project paths where the repository name is portable.
// Each identity has its own hash directory, including fallback names.
fn checkout_name(repo: &str) -> String {
    let name = repo.to_ascii_lowercase();
    let stem = name.split('.').next().unwrap_or_default();
    let device = matches!(stem, "con" | "prn" | "aux" | "nul")
        || stem
            .strip_prefix("com")
            .or_else(|| stem.strip_prefix("lpt"))
            .is_some_and(|suffix| matches!(suffix.as_bytes(), [b'1'..=b'9']));
    if device || name.ends_with('.') || matches!(name.as_str(), "checkout.lock" | ".git") {
        "repository".to_owned()
    } else {
        name
    }
}

async fn checkout_lock(path: &Path, limit: Duration) -> Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    tokio::time::timeout(limit, async {
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(std::fs::TryLockError::Error(error)) => return Err(error),
                Err(std::fs::TryLockError::WouldBlock) => {
                    tokio::time::sleep(Duration::from_millis(100)).await
                }
            }
        }
    })
    .await
    .context("Timed out waiting for the remote checkout lock")?
    .context("Locking the remote checkout")
}

/// Run git without using MCP stdout or waiting for interactive credentials.
async fn git(directory: &Path, args: &[&str]) -> Result<Vec<u8>> {
    git_until(directory, args, tokio::time::sleep(GIT_TIMEOUT)).await
}

async fn git_until(
    directory: &Path,
    args: &[&str],
    deadline: impl std::future::Future<Output = ()>,
) -> Result<Vec<u8>> {
    let mut command = CommandWrap::with_new("git", |cmd| {
        cmd.args(args)
            .current_dir(directory)
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
    });
    command.wrap(KillOnDrop);
    #[cfg(unix)]
    command.wrap(process_wrap::tokio::ProcessGroup::leader());
    #[cfg(windows)]
    command.wrap(process_wrap::tokio::JobObject);

    let mut process = GitProcess {
        child: command.spawn()?,
        finished: false,
    };
    let stdout = process
        .child
        .stdout()
        .take()
        .context("Missing git stdout")?;
    let stderr = process
        .child
        .stderr()
        .take()
        .context("Missing git stderr")?;
    let operation = args.first().unwrap_or(&"");
    let collect = async {
        let (out, err) = tokio::try_join!(read_git_output(stdout), read_git_output(stderr))?;
        let status = process.child.wait().await?;
        process.finished = true;
        ensure!(
            status.success(),
            "git {operation} failed: {}",
            String::from_utf8_lossy(&err).trim()
        );
        Ok(out)
    };
    tokio::select! {
        output = collect => output,
        () = deadline => {
            process
                .child
                .start_kill()
                .context("Stopping timed-out git transport")?;
            process
                .child
                .wait()
                .await
                .context("Reaping timed-out git transport")?;
            process.finished = true;
            anyhow::bail!("git {operation} timed out")
        }
    }
}

// The checkout owns every transport helper, including when the caller disconnects.
struct GitProcess {
    child: Box<dyn ChildWrapper>,
    finished: bool,
}

impl Drop for GitProcess {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.child.start_kill();
        }
    }
}

async fn read_git_output(mut pipe: impl AsyncRead + Unpin) -> std::io::Result<Vec<u8>> {
    // Only rev-parse, an empty/dirty status check and error diagnostics are consumed.
    let mut prefix = Vec::new();
    (&mut pipe).take(64 * 1024).read_to_end(&mut prefix).await?;
    tokio::io::copy(&mut pipe, &mut tokio::io::sink()).await?;
    Ok(prefix)
}

/// Search result from GitHub code search
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResult {
    pub file_path: String,
    pub repository: String,
    pub url: String,
    pub score: f32,
}

/// Statistics about remote repository usage
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteStats {
    pub cloned_count: usize,
    pub total_size_bytes: u64,
    pub temp_dir: PathBuf,
}

/// Calculate the size of a directory recursively
fn dir_size(path: &Path) -> Result<u64> {
    let mut total = 0;

    if path.is_dir() {
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            let metadata = entry.metadata()?;

            if metadata.is_dir() {
                total += dir_size(&entry.path())?;
            } else {
                total += metadata.len();
            }
        }
    } else {
        total = path.metadata()?.len();
    }

    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn checkout_validates_public_fields_before_creating_any_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut manager = RemoteRepoManager {
            checkout_dir: dir.path().to_owned(),
            octocrab: Arc::new(Octocrab::builder().build()?),
            cloned_repos: HashMap::new(),
        };
        let valid = RemoteRepo::from_url("github.com/example/project")?;
        for remote in [
            RemoteRepo {
                repo: "..".into(),
                ..valid.clone()
            },
            RemoteRepo {
                owner: "wrong/path".into(),
                ..valid.clone()
            },
            RemoteRepo {
                url: "https://example.invalid/project".into(),
                ..valid.clone()
            },
            RemoteRepo {
                branch: Some("-invalid".into()),
                ..valid.clone()
            },
            RemoteRepo {
                branch: Some("src:dst".into()),
                ..valid
            },
        ] {
            assert!(manager.clone_repo(&remote).await.is_err());
            assert_eq!(dir.path().read_dir()?.count(), 0);
        }
        Ok(())
    }

    #[test]
    fn checkout_names_are_portable_and_do_not_collide_with_the_lease() {
        for name in [
            "CON",
            "nul.txt",
            "COM1",
            "Lpt9.log",
            "end.",
            "Checkout.lock",
            ".git",
        ] {
            assert_eq!(checkout_name(name), "repository");
        }
        assert_eq!(checkout_name("GitHub.Tools"), "github.tools");
    }

    #[tokio::test]
    async fn checkout_lock_wait_is_bounded_and_recoverable() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let lock_path = dir.path().join("checkout.lock");
        let lease = checkout_lock(&lock_path, Duration::from_secs(1)).await?;
        assert!(checkout_lock(&lock_path, Duration::from_millis(20))
            .await
            .is_err());
        drop(lease);
        checkout_lock(&lock_path, Duration::from_secs(1)).await?;
        Ok(())
    }

    #[tokio::test]
    async fn git_deadline_cancels_the_operation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
        let url = format!("http://{}/fixture", listener.local_addr()?);
        let began = tokio::sync::Notify::new();
        let stalled = async {
            let (mut connection, _) = listener.accept().await?;
            let mut buf = [0; 1024];
            anyhow::ensure!(connection.read(&mut buf).await? > 0);
            began.notify_one();
            loop {
                match connection.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                        ) =>
                    {
                        break
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            anyhow::Ok(())
        };
        let args = ["-c", "http.proxy=", "ls-remote", &url];
        let (result, server) = tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(git_until(dir.path(), &args, began.notified()), stalled)
        })
        .await
        .context("git transport failed to connect or close after timeout")?;
        let error = result.unwrap_err();
        assert!(error.to_string().contains("timed out"), "{error:#}");
        server?;
        Ok(())
    }

    #[test]
    fn test_parse_github_url_simple() {
        let remote = RemoteRepo::from_url("github.com/rust-lang/rust").unwrap();
        assert_eq!(remote.owner, "rust-lang");
        assert_eq!(remote.repo, "rust");
        assert_eq!(remote.branch, None);
    }

    #[test]
    fn test_parse_github_url_https() {
        let remote = RemoteRepo::from_url("https://github.com/microsoft/vscode").unwrap();
        assert_eq!(remote.owner, "microsoft");
        assert_eq!(remote.repo, "vscode");
    }

    #[test]
    fn test_parse_github_url_with_branch() {
        let remote = RemoteRepo::from_url("https://github.com/torvalds/linux/tree/master").unwrap();
        assert_eq!(remote.owner, "torvalds");
        assert_eq!(remote.repo, "linux");
        assert_eq!(remote.branch, Some("master".to_string()));
    }

    #[test]
    fn test_parse_invalid_url() {
        assert!(RemoteRepo::from_url("not-a-url").is_err());
        assert!(RemoteRepo::from_url("github.com/").is_err());
    }

    #[test]
    fn test_remote_identifier() {
        let remote = RemoteRepo::from_url("github.com/owner/repo").unwrap();
        assert_eq!(remote.identifier(), "owner/repo");
    }

    #[test]
    fn test_clone_url() {
        let remote = RemoteRepo::from_url("github.com/owner/repo").unwrap();
        assert_eq!(remote.clone_url(), "https://github.com/owner/repo.git");
    }

    #[test]
    fn test_rejects_malicious_branch() {
        assert!(RemoteRepo::from_url("github.com/owner/repo/tree/;whoami").is_err());
        assert!(RemoteRepo::from_url("github.com/owner/repo/tree/--exec=evil").is_err());
        assert!(RemoteRepo::from_url("github.com/owner/repo/tree/`id`").is_err());
        assert!(RemoteRepo::from_url("github.com/owner/repo/tree/$(cat /etc/passwd)").is_err());
    }

    #[test]
    fn test_rejects_malicious_owner_repo() {
        assert!(RemoteRepo::from_url("github.com/;whoami/repo").is_err());
        assert!(RemoteRepo::from_url("github.com/owner/;whoami").is_err());
        assert!(RemoteRepo::from_url("github.com/../../etc").is_err());
    }

    #[test]
    fn test_accepts_valid_branches() {
        let remote = RemoteRepo::from_url("github.com/owner/repo/tree/feature-branch").unwrap();
        assert_eq!(remote.branch, Some("feature-branch".to_string()));
    }

    #[test]
    fn test_accepts_valid_owner_repo_names() {
        let remote = RemoteRepo::from_url("github.com/my-org/my-project.v2").unwrap();
        assert_eq!(remote.owner, "my-org");
        assert_eq!(remote.repo, "my-project.v2");
    }
}
