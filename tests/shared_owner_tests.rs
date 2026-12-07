//! Real stdio clients must observe the same working-tree index.

use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{path::Path, process::Stdio, time::Duration};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdin, ChildStdout, Command},
    time::{sleep, timeout},
};

struct Client {
    process: Child,
    stdin: ChildStdin,
    replies: Lines<BufReader<ChildStdout>>,
}

impl Client {
    fn start(repo: &Path, cache: &Path, flags: &[&str]) -> Result<Self> {
        Self::with_env(repo, cache, flags, &[])
    }

    fn with_env(repo: &Path, cache: &Path, flags: &[&str], env: &[(&str, &str)]) -> Result<Self> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_narsil-mcp"));
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("NARSIL_") {
                command.env_remove(key);
            }
        }
        let client_home = repo.parent().context("fixture directory")?.join("user");
        command
            .env("HOME", &client_home)
            .env("XDG_CONFIG_HOME", client_home.join("config"))
            .env("XDG_DATA_HOME", client_home.join("data"))
            .env("NARSIL_DATA_HOME", client_home.join("data"))
            .envs(env.iter().copied())
            .current_dir(repo);
        let mut process = command
            .arg("--repos")
            .arg(repo)
            .arg("--index-path")
            .arg(cache)
            .args(flags)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()?;
        Ok(Self {
            stdin: process.stdin.take().context("stdin")?,
            replies: BufReader::new(process.stdout.take().context("stdout")?).lines(),
            process,
        })
    }

    async fn tool(&mut self, name: &str, arguments: Value) -> Result<Value> {
        self.request("tools/call", json!({"name": name, "arguments": arguments}))
            .await
    }

    async fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        self.stdin.write_all(request.to_string().as_bytes()).await?;
        self.stdin.write_all(b"\n").await?;
        self.stdin.flush().await?;
        let line = timeout(Duration::from_secs(30), self.replies.next_line())
            .await??
            .context("server closed connection")?;
        Ok(serde_json::from_str(&line)?)
    }

    async fn expect_symbols(&mut self, present: &str, absent: &str) -> Result<()> {
        timeout(Duration::from_secs(20), async {
            loop {
                let reply = self
                    .tool("find_symbols", json!({"repo": "project"}))
                    .await?;
                if let Some(text) = reply["result"]["content"][0]["text"].as_str() {
                    if text.contains(present) && !text.contains(absent) {
                        return Ok(());
                    }
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await?
    }

    async fn metrics(&mut self) -> Result<Value> {
        let reply = self.tool("get_metrics", json!({"format": "json"})).await?;
        Ok(serde_json::from_str(
            reply["result"]["content"][0]["text"]
                .as_str()
                .context("metrics")?,
        )?)
    }

    async fn expect_search_hit(&mut self, marker: &str, present: bool) -> Result<()> {
        let reply = self
            .tool(
                "semantic_search",
                json!({"repo": "project", "query": marker}),
            )
            .await?;
        let text = reply["result"]["content"][0]["text"]
            .as_str()
            .context("semantic search")?;
        ensure!(
            text.contains(&format!("pub fn {marker}")) == present,
            "Unexpected search result for {marker}: {text}"
        );
        Ok(())
    }
}

#[tokio::test]
async fn two_clients_share_one_build_and_observe_edits_and_deletions() -> Result<()> {
    let fixture = TempDir::new()?;
    let repo = fixture.path().join("project");
    std::fs::create_dir(&repo)?;
    let source = repo.join("lib.rs");
    std::fs::write(&source, "pub fn before_edit() {}")?;
    std::fs::write(repo.join("keep.rs"), "pub fn retained() {}")?;

    let mut first = Client::start(&repo, &fixture.path().join("cache-one"), &[])?;
    first.expect_symbols("before_edit", "after_edit").await?;
    let initial = first.metrics().await?;
    let mut second = Client::start(&repo, &fixture.path().join("cache-two"), &["--watch"])?;
    second.expect_symbols("before_edit", "after_edit").await?;
    let joined = second.metrics().await?;
    ensure!(
        joined["tools"]["get_metrics"]["count"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "clients have different metrics"
    );
    ensure!(joined["process_id"] == initial["process_id"]);
    ensure!(joined["repository_indexing"] == initial["repository_indexing"]);
    ensure!(joined["file_parsing"]["count"] == initial["file_parsing"]["count"]);
    for client in [&mut first, &mut second] {
        client.expect_search_hit("before_edit", true).await?;
        client.expect_search_hit("after_edit", false).await?;
    }
    std::fs::write(&source, "pub fn after_edit() {}")?;
    first.expect_symbols("after_edit", "before_edit").await?;
    second.expect_symbols("after_edit", "before_edit").await?;
    for client in [&mut first, &mut second] {
        client.expect_search_hit("before_edit", false).await?;
        client.expect_search_hit("after_edit", true).await?;
    }
    std::fs::remove_file(&source)?;
    first.expect_symbols("retained", "after_edit").await?;
    second.expect_symbols("retained", "after_edit").await?;
    for client in [&mut first, &mut second] {
        client.expect_search_hit("after_edit", false).await?;
    }

    first.process.kill().await?;
    std::fs::write(&source, "pub fn survives_disconnect() {}")?;
    second
        .expect_symbols("survives_disconnect", "after_edit")
        .await?;
    Ok(())
}

#[tokio::test]
async fn forced_initialization_reaches_ready() -> Result<()> {
    let fixture = TempDir::new()?;
    let repo = fixture.path().join("project");
    std::fs::create_dir(&repo)?;
    std::fs::write(repo.join("lib.rs"), "pub fn ready_marker() {}")?;
    let mut client = Client::start(&repo, &fixture.path().join("cache"), &["--reindex"])?;
    client
        .expect_symbols("ready_marker", "missing_marker")
        .await
}

#[tokio::test]
async fn restart_with_another_cache_directory_reuses_the_project_snapshot() -> Result<()> {
    let fixture = TempDir::new()?;
    let repo = fixture.path().join("project");
    std::fs::create_dir(&repo)?;
    std::fs::write(repo.join("lib.rs"), "pub fn original_marker() {}")?;
    let first_dir = fixture.path().join("original-cache");
    let second_dir = fixture.path().join("another-cache");
    let mut first = Client::start(&repo, &first_dir, &["--persist", "--call-graph"])?;
    first
        .expect_symbols("original_marker", "absent_marker")
        .await?;
    let first_metrics = first.metrics().await?;
    ensure!(first_metrics["file_parsing"]["count"] == 1);
    let snapshot = std::fs::read_dir(&first_dir)?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .find(|file| file.extension().is_some_and(|ext| ext == "idx"))
        .context("No snapshot published in first cache")?;
    let modtime = std::fs::metadata(&snapshot)?.modified()?;
    drop(first.stdin);
    timeout(Duration::from_secs(10), first.process.wait()).await??;
    // Wait past the owner's idle grace period to exercise cold process startup.
    sleep(Duration::from_secs(2)).await;
    let mut reopened = Client::start(&repo, &second_dir, &["--persist", "--call-graph"])?;
    reopened
        .expect_symbols("original_marker", "absent_marker")
        .await?;
    let after = reopened.metrics().await?;
    ensure!(after["process_id"] != first_metrics["process_id"]);
    ensure!(
        after["tools"]["get_metrics"].is_null(),
        "previous owner is still serving"
    );
    ensure!(
        after["file_parsing"]["count"] == 0,
        "reparsed an unchanged project"
    );
    ensure!(
        modtime == std::fs::metadata(snapshot)?.modified()?,
        "rewrote an unchanged snapshot"
    );
    ensure!(!second_dir.exists() || std::fs::read_dir(second_dir)?.count() == 0);
    Ok(())
}

#[tokio::test]
async fn racing_launches_use_one_owner_with_independent_presets() -> Result<()> {
    let fixture = TempDir::new()?;
    let repo = fixture.path().join("project");
    std::fs::create_dir(&repo)?;
    std::fs::write(repo.join("lib.rs"), "pub fn initial_marker() {}")?;
    let cache = fixture.path().join("cache");
    let mut minimal = Client::start(&repo, &cache, &["--preset", "minimal"])?;
    let mut full = Client::start(&repo, &cache, &["--preset", "full"])?;
    let (a, b) = tokio::try_join!(minimal.metrics(), full.metrics())?;
    ensure!(a["process_id"] == b["process_id"]);
    let (small, large) = tokio::try_join!(
        minimal.request("tools/list", json!({})),
        full.request("tools/list", json!({}))
    )?;
    ensure!(
        small["result"]["tools"]
            .as_array()
            .context("minimal tools")?
            .len()
            < large["result"]["tools"]
                .as_array()
                .context("full tools")?
                .len()
    );

    full.expect_symbols("initial_marker", "changed_offline")
        .await?;
    std::fs::write(repo.join("lib.rs"), "pub fn changed_offline() {}")?;
    let mut late = Client::start(&repo, &cache, &[])?;
    late.expect_symbols("changed_offline", "initial_marker")
        .await?;
    full.expect_symbols("changed_offline", "initial_marker")
        .await?;
    Ok(())
}

#[tokio::test]
async fn a_crashed_owner_releases_its_lease_and_reopens_safely() -> Result<()> {
    let fixture = TempDir::new()?;
    let repo = fixture.path().join("project");
    std::fs::create_dir(&repo)?;
    std::fs::write(repo.join("lib.rs"), "pub fn before_crash() {}")?;
    let cache = fixture.path().join("cache");
    let mut old = Client::start(&repo, &cache, &["--persist"])?;
    old.expect_symbols("before_crash", "after_crash").await?;
    let pid = old.metrics().await?["process_id"]
        .as_u64()
        .context("Missing owner PID")?;
    // The active connection pins this fixture's private process until the test kills it.
    #[cfg(unix)]
    let status = Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status()
        .await?;
    #[cfg(windows)]
    let status = Command::new("taskkill")
        .args(["/F", "/PID", &pid.to_string()])
        .status()
        .await?;
    ensure!(status.success());
    timeout(Duration::from_secs(10), old.process.wait()).await??;
    std::fs::write(repo.join("lib.rs"), "pub fn after_crash() {}")?;
    let mut replacement = Client::start(&repo, &cache, &["--persist"])?;
    replacement
        .expect_symbols("after_crash", "before_crash")
        .await?;
    ensure!(replacement.metrics().await?["process_id"] != pid);
    Ok(())
}

#[tokio::test]
async fn stale_file_range_returns_an_error_and_keeps_both_clients_alive() -> Result<()> {
    let fixture = TempDir::new()?;
    let repo = fixture.path().join("project");
    std::fs::create_dir(&repo)?;
    std::fs::write(repo.join("lib.rs"), "pub fn keep_alive() {}\n")?;
    let cache = fixture.path().join("cache");
    let mut first = Client::start(&repo, &cache, &[])?;
    let mut second = Client::start(&repo, &cache, &[])?;
    first.expect_symbols("keep_alive", "absent").await?;
    second.expect_symbols("keep_alive", "absent").await?;
    let reply = first
        .tool(
            "get_file",
            json!({"repo":"project","path":"lib.rs","start_line":20}),
        )
        .await?;
    ensure!(reply.to_string().contains("line range"), "{reply}");
    second.expect_symbols("keep_alive", "absent").await?;
    first.expect_symbols("keep_alive", "absent").await
}

#[tokio::test]
async fn failed_watch_validation_recovers_in_the_same_session() -> Result<()> {
    let fixture = TempDir::new()?;
    let repo = fixture.path().join("project");
    let cache = fixture.path().join("cache");
    std::fs::create_dir(&repo)?;
    std::fs::write(repo.join("keep.rs"), "pub fn retained() {}")?;
    let file = repo.join("lib.rs");
    std::fs::write(&file, "pub fn first_version() {}")?;
    let mut first = Client::start(&repo, &cache, &["--persist"])?;
    first
        .expect_symbols("first_version", "second_version")
        .await?;
    let backup = fixture.path().join("backup");
    std::fs::rename(&cache, &backup)?;
    std::fs::write(&cache, "temporarily unavailable")?;
    std::fs::write(&file, "pub fn second_version() {}")?;
    let mut joining = Client::start(&repo, &cache, &["--persist", "--watch"])?;
    timeout(Duration::from_secs(10), async {
        loop {
            let reply = joining
                .tool("find_symbols", json!({"repo":"project"}))
                .await?;
            if reply["error"]["code"] == -32000 {
                break anyhow::Ok(());
            }
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await??;
    let status = first.tool("get_index_status", json!({})).await?;
    ensure!(status["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("**Watch mode**: disabled"));
    std::fs::remove_file(&cache)?;
    std::fs::rename(backup, &cache)?;
    let result = joining.tool("reindex", json!({})).await?;
    ensure!(result.get("result").is_some(), "{result}");
    joining
        .expect_symbols("second_version", "first_version")
        .await?;
    std::fs::write(&file, "pub fn watched_edit() {}")?;
    for client in [&mut first, &mut joining] {
        client
            .expect_symbols("watched_edit", "second_version")
            .await?;
        client.expect_search_hit("watched_edit", true).await?;
    }
    std::fs::remove_file(&file)?;
    for client in [&mut first, &mut joining] {
        client.expect_symbols("retained", "watched_edit").await?;
        client.expect_search_hit("watched_edit", false).await?;
    }
    Ok(())
}

#[tokio::test]
async fn http_attaches_to_existing_owner_and_releases_its_listener() -> Result<()> {
    let fixture = TempDir::new()?;
    let repo = fixture.path().join("project");
    std::fs::create_dir(&repo)?;
    let cache = fixture.path().join("cache");
    let mut editor = Client::start(&repo, &cache, &[])?;
    let owner = editor.metrics().await?["process_id"].clone();
    let reserved = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let port = reserved.local_addr()?.port();
    let port_arg = port.to_string();
    let mut occupied = Client::start(&repo, &cache, &["--http", "--http-port", &port_arg])?;
    ensure!(!timeout(Duration::from_secs(5), occupied.process.wait())
        .await??
        .success());
    drop(reserved);
    let mut viz = Client::start(&repo, &cache, &["--http", "--http-port", &port_arg])?;
    ensure!(viz.metrics().await?["process_id"] == owner);
    let client = reqwest::Client::builder().no_proxy().build()?;
    let url = format!("http://127.0.0.1:{port}");
    ensure!(client
        .get(format!("{url}/health"))
        .send()
        .await?
        .status()
        .is_success());
    ensure!(
        client
            .get(format!("{url}/health"))
            .header("Origin", "https://example.invalid")
            .send()
            .await?
            .status()
            == 403
    );
    ensure!(
        client
            .get(format!("{url}/health"))
            .header("Host", "example.invalid")
            .send()
            .await?
            .status()
            == 403
    );
    let dev_origin = client
        .get(format!("{url}/health"))
        .header("Origin", "http://localhost:5173")
        .send()
        .await?;
    ensure!(dev_origin.status() == 403);
    ensure!(client
        .get(format!("{url}/health"))
        .header("Origin", &url)
        .send()
        .await?
        .status()
        .is_success());
    let tools: Value = client
        .get(format!("{url}/tools"))
        .send()
        .await?
        .json()
        .await?;
    ensure!(!tools["tools"]
        .as_array()
        .context("tools")?
        .iter()
        .any(|t| t["name"] == "reindex"));
    ensure!(
        client
            .post(format!("{url}/tools/call"))
            .json(&json!({"tool":"reindex","args":{}}))
            .send()
            .await?
            .status()
            == 403
    );
    let mut peer = Client::start(&repo, &cache, &["--http", "--http-port", &port_arg])?;
    ensure!(peer.metrics().await?["process_id"] == owner);
    drop(viz.stdin);
    timeout(Duration::from_secs(10), viz.process.wait()).await??;
    ensure!(client
        .get(format!("{url}/health"))
        .send()
        .await?
        .status()
        .is_success());
    drop(peer.stdin);
    timeout(Duration::from_secs(10), peer.process.wait()).await??;
    timeout(Duration::from_secs(5), async {
        while tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    ensure!(editor.metrics().await?["process_id"] == owner);
    let mut dev = Client::start(
        &repo,
        &cache,
        &["--http", "--http-dev-origin", "--http-port", &port_arg],
    )?;
    ensure!(dev.metrics().await?["process_id"] == owner);
    let response = client
        .get(format!("{url}/health"))
        .header("Origin", "http://localhost:5173")
        .send()
        .await?;
    ensure!(response.status().is_success());
    ensure!(response.headers()["access-control-allow-origin"] == "http://localhost:5173");
    Ok(())
}

#[tokio::test]
async fn cold_http_bind_failure_reaches_the_launcher() -> Result<()> {
    let fixture = TempDir::new()?;
    let repo = fixture.path().join("project");
    std::fs::create_dir(&repo)?;
    let reserved = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let port_arg = reserved.local_addr()?.port().to_string();
    let mut viz = Client::start(&repo, fixture.path(), &["--http", "--http-port", &port_arg])?;
    ensure!(!timeout(Duration::from_secs(15), viz.process.wait())
        .await??
        .success());
    Ok(())
}

#[tokio::test]
async fn http_authorization_honors_the_requesting_session_tool_config() -> Result<()> {
    let fixture = TempDir::new()?;
    let repo = fixture.path().join("project");
    std::fs::create_dir(&repo)?;
    let reservation = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let port = reservation.local_addr()?.port();
    drop(reservation);
    let mut viz = Client::with_env(
        &repo,
        fixture.path(),
        &["--http", "--http-port", &port.to_string()],
        &[
            ("NARSIL_HTTP_TOKEN", "local-test-token"),
            ("NARSIL_DISABLED_TOOLS", "get_file"),
        ],
    )?;
    viz.metrics().await?;
    let url = format!("http://127.0.0.1:{port}/tools/call");
    let client = reqwest::Client::builder().no_proxy().build()?;
    for (tool, token, expected) in [
        ("get_metrics", "wrong", 403),
        ("get_metrics", "local-test-token", 200),
        ("get_file", "local-test-token", 403),
        ("get_index_status", "wrong", 200),
    ] {
        let response = client
            .post(&url)
            .bearer_auth(token)
            .json(&json!({"tool":tool,"args":{}}))
            .send()
            .await?;
        ensure!(
            response.status().as_u16() == expected,
            "unexpected status {} for {tool}",
            response.status()
        );
    }
    Ok(())
}

#[tokio::test]
async fn route_diagnostic_failure_does_not_disconnect_a_healthy_owner() -> Result<()> {
    let fixture = TempDir::new()?;
    let repo = fixture.path().join("project");
    let cache = fixture.path().join("cache");
    std::fs::create_dir(&repo)?;
    std::fs::write(repo.join("lib.rs"), "pub fn original() {}")?;
    let mut first = Client::start(&repo, &cache, &["--persist"])?;
    first.expect_symbols("original", "absent").await?;
    let registry = fixture.path().join("user/data/narsil-mcp/owners");
    let route = std::fs::read_dir(registry)?
        .filter_map(Result::ok)
        .map(|file| file.path())
        .find(|file| file.extension().is_some_and(|ext| ext == "cache"))
        .context("cache route")?;
    std::fs::remove_file(route)?;
    let mut second = Client::start(&repo, &cache, &["--persist"])?;
    ensure!(first.metrics().await?["process_id"] == second.metrics().await?["process_id"]);
    Ok(())
}

#[tokio::test]
async fn remote_branch_sparse_checkout_survives_cloner_and_opens_as_a_shared_project() -> Result<()>
{
    let fixture = TempDir::new()?;
    let origin = fixture.path().join("origin");
    let local = fixture.path().join("local");
    std::fs::create_dir(&origin)?;
    std::fs::create_dir(&local)?;
    let git = |args: &[&str]| -> Result<()> {
        let result = std::process::Command::new("git")
            .current_dir(&origin)
            .args([
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()?;
        ensure!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        Ok(())
    };
    git(&["init", "-b", "main"])?;
    std::fs::create_dir(origin.join("src"))?;
    std::fs::write(origin.join("src/lib.rs"), "pub fn main_branch_marker() {}")?;
    std::fs::write(origin.join("other.rs"), "pub fn omitted() {}")?;
    git(&["add", "."])?;
    git(&["commit", "-m", "base"])?;
    git(&["checkout", "-b", "feature/topic"])?;
    std::fs::write(origin.join("src/lib.rs"), "pub fn topic_branch_marker() {}")?;
    git(&["commit", "-am", "branch"])?;
    git(&["checkout", "main"])?;

    // Redirect this fixture's GitHub URL to a local Git transport without network access.
    let redirect = format!(
        "url.{}.insteadOf",
        reqwest::Url::from_directory_path(&origin).map_err(|()| anyhow::anyhow!("fixture URL"))?
    );
    let cache = fixture.path().join("cache");
    let data = fixture.path().join("data");
    let profile = data.to_str().context("fixture path")?;
    let mut cloner = Client::with_env(
        &local,
        &cache,
        &["--remote"],
        &[
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", &redirect),
            (
                "GIT_CONFIG_VALUE_0",
                "https://github.com/fixture/project.git",
            ),
            ("NARSIL_DATA_HOME", profile),
        ],
    )?;
    let args = json!({"url":"https://github.com/fixture/project/tree/feature/topic","sparse_paths":["/src/"]});
    let reply = timeout(Duration::from_secs(20), async {
        loop {
            let reply = cloner.tool("add_remote_repo", args.clone()).await?;
            if reply["error"]["code"] != -32001 {
                break anyhow::Ok(reply);
            }
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await??;
    let response = reply["result"]["content"][0]["text"]
        .as_str()
        .with_context(|| format!("{reply}"))?;
    let checkout = response
        .lines()
        .find_map(|line| line.strip_prefix("**Local Path**: `"))
        .and_then(|path| path.strip_suffix('`'))
        .context("checkout path")?;
    let checkout = std::path::PathBuf::from(checkout);
    ensure!(checkout.join("src/lib.rs").is_file() && !checkout.join("other.rs").exists());
    drop(cloner.stdin);
    timeout(Duration::from_secs(10), cloner.process.wait()).await??;
    sleep(Duration::from_secs(1)).await;
    ensure!(
        checkout.is_dir(),
        "Remote checkout disappeared with its original client"
    );
    let mut first = Client::with_env(&checkout, &cache, &[], &[("NARSIL_DATA_HOME", profile)])?;
    first
        .expect_symbols("topic_branch_marker", "main_branch_marker")
        .await?;
    let mut second = Client::with_env(&checkout, &cache, &[], &[("NARSIL_DATA_HOME", profile)])?;
    ensure!(first.metrics().await?["process_id"] == second.metrics().await?["process_id"]);
    Ok(())
}
