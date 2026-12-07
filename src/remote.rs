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
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{info, warn};

use crate::validation;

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

        // Validate owner and repo names to prevent command injection
        validation::validate_github_component(&owner)
            .map_err(|e| anyhow!("Invalid GitHub owner '{}': {}", owner, e))?;
        validation::validate_github_component(&repo)
            .map_err(|e| anyhow!("Invalid GitHub repo '{}': {}", repo, e))?;

        // Check for branch specification (tree/branch or refs/heads/branch)
        let branch = if parts.len() >= 4 && parts[2] == "tree" {
            let branch_name = parts[3..].join("/");
            // Validate branch name to prevent command injection in git operations
            validation::validate_git_ref(&branch_name)
                .map_err(|e| anyhow!("Invalid branch name '{}': {}", branch_name, e))?;
            Some(branch_name)
        } else {
            None
        };

        Ok(Self {
            owner: owner.clone(),
            repo: repo.clone(),
            branch,
            url: format!("https://github.com/{}/{}", owner, repo),
        })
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
        let identity = serde_json::to_vec(&(
            remote.identifier().to_ascii_lowercase(),
            &remote.branch,
            patterns,
        ))?;
        let id = format!("{:x}", Sha256::digest(identity));
        let group = self.checkout_dir.join(&id);
        std::fs::create_dir_all(&group)?;
        let checkout = group.join(remote.repo.to_ascii_lowercase());
        let lock_path = group.join("checkout.lock");
        let _lock = tokio::task::spawn_blocking(move || {
            let lock = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(lock_path)?;
            lock.lock()?;
            std::io::Result::Ok(lock)
        })
        .await??;

        if checkout.exists() {
            let reference = remote.branch.as_deref().unwrap_or("HEAD");
            git(&checkout, &["fetch", "--depth=1", "origin", reference]).await?;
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

/// Run git without using MCP stdout or waiting for interactive credentials.
async fn git(directory: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = tokio::process::Command::new("git")
        .args(args)
        .current_dir(directory)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output()
        .await?;
    ensure!(
        output.status.success(),
        "git {} failed: {}",
        args.first().unwrap_or(&""),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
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
