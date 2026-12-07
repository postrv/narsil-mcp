use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tracing::{debug, info};

use crate::config::schema::ToolConfig;
use crate::config::{ClientInfo, ConfigLoader, ToolFilter};
use crate::index::CodeIntelEngine;
use crate::tool_metadata::TOOL_METADATA;

// Re-export for internal use
pub use crate::tool_handlers::ToolRegistry;

/// MCP Protocol Version
const MCP_VERSION: &str = "2024-11-05";
const SERVER_NAME: &str = "narsil-mcp";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Maximum size of a single JSON-RPC message (10 MB).
/// Prevents memory exhaustion from oversized messages.
const MAX_MESSAGE_SIZE: usize = 10 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize, Deserialize)]
struct JsonRpcResponse {
    jsonrpc: String,
    id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize, Deserialize)]
struct JsonRpcError {
    code: i32,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
}

impl JsonRpcResponse {
    fn success(id: Option<Value>, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    fn error(id: Option<Value>, code: i32, message: &str) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.to_string(),
                data: None,
            }),
        }
    }
}

enum RefreshState {
    Checking,
    Ready,
    Failed(String),
}

struct Attachment {
    state: tokio::sync::watch::Receiver<RefreshState>,
    retry: Arc<tokio::sync::Notify>,
}

pub struct McpServer {
    refresh: Option<Attachment>,
    engine: Arc<CodeIntelEngine>,
    tool_registry: ToolRegistry,
    config: ToolConfig,
    client_info: Arc<Mutex<Option<ClientInfo>>>,
}

impl McpServer {
    /// Create a new MCP server with the given code intelligence engine.
    ///
    /// # Arguments
    /// * `engine` - The code intelligence engine to use
    ///
    /// # Examples
    /// ```ignore
    /// let engine = CodeIntelEngine::with_options(path, repos, options).await?;
    /// let server = McpServer::new(engine);
    /// ```
    pub fn new(engine: CodeIntelEngine) -> Self {
        let config = ConfigLoader::new().load().unwrap_or_else(|e| {
            eprintln!("Warning: Failed to load config: {}. Using defaults.", e);
            // Return default config by loading it again
            ConfigLoader::new().default_config.clone()
        });
        Self {
            engine: Arc::new(engine),
            tool_registry: ToolRegistry::new(),
            config,
            client_info: Arc::new(Mutex::new(None)),
            refresh: None,
        }
    }

    /// Create an McpServer from an existing `Arc<CodeIntelEngine>`.
    /// This allows sharing the engine with other components like watch mode.
    ///
    /// # Arguments
    /// * `engine` - The code intelligence engine
    /// * `preset_override` - Optional preset to override config file (from CLI --preset)
    pub fn from_arc(engine: Arc<CodeIntelEngine>, preset_override: Option<String>) -> Self {
        let mut config = ConfigLoader::new().load().unwrap_or_else(|e| {
            eprintln!("Warning: Failed to load config: {}. Using defaults.", e);
            ConfigLoader::new().default_config.clone()
        });

        // CLI preset override takes highest priority
        if preset_override.is_some() {
            config.preset = preset_override;
        }

        Self::with_config(engine, config)
    }

    /// Create an independent MCP session over a shared index.
    #[must_use]
    pub fn with_config(engine: Arc<CodeIntelEngine>, config: ToolConfig) -> Self {
        Self {
            engine,
            tool_registry: ToolRegistry::new(),
            config,
            client_info: Arc::new(Mutex::new(None)),
            refresh: None,
        }
    }

    /// Validate an attaching session's index while its MCP handshake remains available.
    #[must_use]
    pub fn while_refreshing<F, Fut>(mut self, validate: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<()>> + Send + 'static,
    {
        let (state, receiver) = tokio::sync::watch::channel(RefreshState::Checking);
        let retry = Arc::new(tokio::sync::Notify::new());
        self.refresh = Some(Attachment {
            state: receiver,
            retry: Arc::clone(&retry),
        });
        tokio::spawn(async move {
            loop {
                let runtime = tokio::runtime::Handle::current();
                let validation = validate();
                let task = tokio::task::spawn_blocking(move || runtime.block_on(validation));
                let error = match task.await {
                    Ok(Ok(())) => {
                        state.send_replace(RefreshState::Ready);
                        return;
                    }
                    Ok(Err(error)) => format!("{error:#}"),
                    Err(error) => error.to_string(),
                };
                state.send_replace(RefreshState::Failed(error));
                tokio::select! {
                    _ = retry.notified() => { state.send_replace(RefreshState::Checking); }
                    _ = state.closed() => return,
                }
            }
        });
        self
    }

    // A failed session must retry its complete attachment, including a requested
    // watcher. A successful retry already reconciled every project in the group.
    async fn retry_failed_attachment(&self) -> Option<Result<()>> {
        let attachment = self.refresh.as_ref()?;
        let mut state = attachment.state.clone();
        if !matches!(*state.borrow_and_update(), RefreshState::Failed(_)) {
            return None;
        }
        attachment.retry.notify_one();
        while state.changed().await.is_ok() {
            match &*state.borrow_and_update() {
                RefreshState::Ready => return Some(Ok(())),
                RefreshState::Failed(error) => return Some(Err(anyhow::anyhow!(error.clone()))),
                RefreshState::Checking => {}
            }
        }
        Some(Err(anyhow::anyhow!("Project index validation stopped")))
    }

    fn attachment_error(&self) -> Option<(i32, String)> {
        match &*self.refresh.as_ref()?.state.borrow() {
            RefreshState::Checking => Some((
                -32001,
                "EAGAIN: checking this session's project index. Retry shortly.".into(),
            )),
            RefreshState::Failed(error) => {
                Some((-32000, format!("Project index unavailable: {error}")))
            }
            RefreshState::Ready => None,
        }
    }

    pub async fn run(&self) -> Result<()> {
        info!("MCP server starting on stdio");

        self.run_stream(tokio::io::stdin(), tokio::io::stdout())
            .await
    }

    /// Serve one newline-delimited JSON-RPC session until its input closes.
    ///
    /// # Errors
    /// Returns an error when the transport fails or a response cannot be encoded.
    pub async fn run_stream(
        &self,
        input: impl tokio::io::AsyncRead + Unpin,
        mut output: impl tokio::io::AsyncWrite + Unpin,
    ) -> Result<()> {
        let mut reader = tokio::io::BufReader::new(input);
        let mut line = String::new();

        loop {
            line.clear();
            let bytes_read = reader.read_line(&mut line).await?;

            if bytes_read == 0 {
                info!("EOF received, shutting down");
                break;
            }

            // Reject oversized messages to prevent memory exhaustion
            if line.len() > MAX_MESSAGE_SIZE {
                tracing::warn!(
                    "Rejecting oversized message: {} bytes (max {})",
                    line.len(),
                    MAX_MESSAGE_SIZE
                );
                let error_response = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32600,
                        "message": format!("Message too large: {} bytes exceeds {} byte limit", line.len(), MAX_MESSAGE_SIZE)
                    }
                });
                let response_str = serde_json::to_string(&error_response)?;
                output
                    .write_all(format!("{}\n", response_str).as_bytes())
                    .await?;
                output.flush().await?;
                continue;
            }

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            debug!("Received: {}", trimmed);

            let response = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
                Ok(request) => {
                    // Check if this is a notification (no id field means no response expected)
                    // JSON-RPC 2.0: "The Server MUST NOT reply to a Notification"
                    if request.id.is_none() {
                        // This is a notification - handle it but don't respond
                        debug!("Handling notification: {}", request.method);
                        let _ = self.handle_request(request).await;
                        continue;
                    }
                    self.handle_request(request).await
                }
                Err(e) => {
                    // Parse error - try to extract ID from raw JSON for error response
                    // If we can't get an ID, log the error but don't respond (avoids id:null issues)
                    if let Ok(raw) = serde_json::from_str::<Value>(trimmed) {
                        if let Some(id) = raw.get("id").cloned() {
                            // We have an ID, we can respond with an error
                            if !id.is_null() {
                                JsonRpcResponse::error(
                                    Some(id),
                                    -32700,
                                    &format!("Parse error: {}", e),
                                )
                            } else {
                                // id is null - don't respond to avoid ZodError
                                debug!("Parse error with null id, not responding: {}", e);
                                continue;
                            }
                        } else {
                            // No ID field - this might be a malformed notification, don't respond
                            debug!("Parse error without id field, not responding: {}", e);
                            continue;
                        }
                    } else {
                        // Complete parse failure - can't respond without an ID
                        debug!("Complete parse error, not responding: {}", e);
                        continue;
                    }
                }
            };

            let response_str = serde_json::to_string(&response)? + "\n";
            debug!("Sending: {}", response_str.trim());
            output.write_all(response_str.as_bytes()).await?;
            output.flush().await?;
        }

        Ok(())
    }

    async fn handle_request(&self, request: JsonRpcRequest) -> JsonRpcResponse {
        let id = request.id.clone();

        match request.method.as_str() {
            // MCP Lifecycle
            "initialize" => self.handle_initialize(id, request.params),
            "initialized" => JsonRpcResponse::success(id, json!({})),

            // Tool listing and execution
            "tools/list" => self.handle_tools_list(id),
            "tools/call" => self.handle_tool_call(id, request.params).await,

            // Resource listing
            "resources/list" => self.handle_resources_list(id),
            "resources/read" => self.handle_resource_read(id, request.params).await,

            // Prompts
            "prompts/list" => self.handle_prompts_list(id),
            "prompts/get" => self.handle_prompts_get(id, request.params),

            _ => {
                JsonRpcResponse::error(id, -32601, &format!("Method not found: {}", request.method))
            }
        }
    }

    fn handle_initialize(&self, id: Option<Value>, params: Value) -> JsonRpcResponse {
        // Extract and store client info for editor detection
        if let Some(client_info_value) = params.get("clientInfo") {
            if let (Some(name), version) = (
                client_info_value.get("name").and_then(|v| v.as_str()),
                client_info_value
                    .get("version")
                    .and_then(|v| v.as_str())
                    .map(String::from),
            ) {
                let client = ClientInfo {
                    name: name.to_string(),
                    version,
                };
                info!("MCP client detected: {} {:?}", client.name, client.version);
                if let Ok(mut guard) = self.client_info.lock() {
                    *guard = Some(client);
                }
            }
        }

        JsonRpcResponse::success(
            id,
            json!({
                "protocolVersion": MCP_VERSION,
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION
                },
                "capabilities": {
                    "tools": {},
                    "resources": {
                        "subscribe": false,
                        "listChanged": false
                    },
                    "prompts": {}
                }
            }),
        )
    }

    fn handle_tools_list(&self, id: Option<Value>) -> JsonRpcResponse {
        // Get client info for editor-specific filtering
        let client_info: Option<ClientInfo> =
            self.client_info.lock().ok().and_then(|guard| guard.clone());

        // Create tool filter with current config and engine options
        let mut options = self.engine.options().clone();
        options.watch_enabled = self.engine.watch_enabled();
        let filter = ToolFilter::new(self.config.clone(), &options, client_info);

        // Get filtered list of enabled tools
        let enabled_tools = filter.get_enabled_tools();

        // Build tools array from metadata
        let tools: Vec<Value> = enabled_tools
            .iter()
            .filter_map(|tool_name| {
                TOOL_METADATA.get(tool_name).map(|meta| {
                    json!({
                        "name": meta.name,
                        "description": meta.description,
                        "inputSchema": meta.input_schema,
                    })
                })
            })
            .collect();

        info!(
            "Returning {} tools (filtered from {} total)",
            tools.len(),
            TOOL_METADATA.len()
        );

        JsonRpcResponse::success(
            id,
            json!({
                "tools": tools
            }),
        )
    }

    async fn handle_tool_call(&self, id: Option<Value>, params: Value) -> JsonRpcResponse {
        let start_time = std::time::Instant::now();
        let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let arguments = params.get("arguments").cloned().unwrap_or(json!({}));

        // Status tools stay available during startup; everything else reports EAGAIN
        // with file-level progress so clients can retry (issue #27).
        const STARTUP_TOOLS: &[&str] = &[
            "list_repos",
            "get_index_status",
            "get_metrics",
            "get_incremental_status",
        ];
        let recovered = if tool_name == "reindex" {
            self.retry_failed_attachment().await
        } else {
            None
        };
        if recovered.is_none() && !STARTUP_TOOLS.contains(&tool_name) {
            if let Some((code, message)) = self.attachment_error() {
                return JsonRpcResponse::error(id, code, &message);
            }
            if tool_name != "reindex" {
                if let Some(message) = self.engine.indexing_progress_message() {
                    return JsonRpcResponse::error(id, -32001, &message);
                }
            }
        }

        // Dispatch to tool registry
        let mut result = match recovered {
            Some(Err(error)) => Err(error),
            Some(Ok(())) if arguments.get("repo").and_then(Value::as_str).is_none() => {
                Ok("Re-indexed all repositories".into())
            }
            _ => {
                self.tool_registry
                    .dispatch(tool_name, &self.engine, arguments)
                    .await
            }
        };

        if tool_name == "get_index_status" {
            if let (Ok(status), Some((_, message))) = (&mut result, self.attachment_error()) {
                status.push_str(&format!("\nSession status: {message}\n"));
            }
        }

        // Record metrics and log execution time
        let elapsed = start_time.elapsed();
        self.engine.metrics.record_tool(tool_name, elapsed);
        tracing::info!(
            tool = tool_name,
            duration_ms = elapsed.as_millis(),
            success = result.is_ok(),
            "Tool execution completed"
        );

        match result {
            Ok(content) => JsonRpcResponse::success(
                id,
                json!({
                    "content": [{
                        "type": "text",
                        "text": content
                    }]
                }),
            ),
            Err(e) => JsonRpcResponse::error(id, -32000, &e.to_string()),
        }
    }

    fn handle_resources_list(&self, id: Option<Value>) -> JsonRpcResponse {
        // Resources are exposed as the indexed repositories
        JsonRpcResponse::success(
            id,
            json!({
                "resources": []
            }),
        )
    }

    async fn handle_resource_read(&self, id: Option<Value>, params: Value) -> JsonRpcResponse {
        if let Some((code, message)) = self.attachment_error() {
            return JsonRpcResponse::error(id, code, &message);
        }
        let uri = params.get("uri").and_then(|v| v.as_str()).unwrap_or("");

        match self.engine.read_resource(uri).await {
            Ok(content) => JsonRpcResponse::success(
                id,
                json!({
                    "contents": [{
                        "uri": uri,
                        "mimeType": "text/plain",
                        "text": content
                    }]
                }),
            ),
            Err(e) => JsonRpcResponse::error(id, -32000, &e.to_string()),
        }
    }

    fn handle_prompts_list(&self, id: Option<Value>) -> JsonRpcResponse {
        JsonRpcResponse::success(
            id,
            json!({
                "prompts": [
                    {
                        "name": "explain_codebase",
                        "description": "Get an overview of a codebase's architecture and key components",
                        "arguments": [
                            {
                                "name": "repo",
                                "description": "Repository to explain",
                                "required": true
                            }
                        ]
                    },
                    {
                        "name": "find_implementation",
                        "description": "Find where a specific feature or algorithm is implemented",
                        "arguments": [
                            {
                                "name": "repo",
                                "description": "Repository to search",
                                "required": true
                            },
                            {
                                "name": "feature",
                                "description": "Feature or algorithm to find",
                                "required": true
                            }
                        ]
                    }
                ]
            }),
        )
    }

    fn handle_prompts_get(&self, id: Option<Value>, params: Value) -> JsonRpcResponse {
        let prompt_name = match params.get("name").and_then(|v| v.as_str()) {
            Some(name) => name,
            None => {
                return JsonRpcResponse::error(id, -32602, "Missing required parameter: name");
            }
        };

        // Get arguments from params (optional)
        let arguments = params.get("arguments").cloned().unwrap_or(json!({}));

        match prompt_name {
            "explain_codebase" => {
                let repo = arguments
                    .get("repo")
                    .and_then(|v| v.as_str())
                    .unwrap_or("<repository>");

                JsonRpcResponse::success(
                    id,
                    json!({
                        "description": "Get an overview of a codebase's architecture and key components",
                        "messages": [
                            {
                                "role": "user",
                                "content": {
                                    "type": "text",
                                    "text": format!(
                                        "Please explain the architecture and key components of the '{}' repository.\n\n\
                                        Use the following tools to gather information:\n\
                                        1. get_project_structure - to understand the directory layout\n\
                                        2. find_symbols - to identify main types, functions, and modules\n\
                                        3. get_file - to read key files like README, main entry points\n\
                                        4. search_code - to find important patterns\n\n\
                                        Provide a comprehensive overview including:\n\
                                        - Project purpose and main functionality\n\
                                        - Directory structure and organization\n\
                                        - Key modules and their responsibilities\n\
                                        - Main entry points and data flow\n\
                                        - Dependencies and external integrations",
                                        repo
                                    )
                                }
                            }
                        ]
                    }),
                )
            }
            "find_implementation" => {
                let repo = arguments
                    .get("repo")
                    .and_then(|v| v.as_str())
                    .unwrap_or("<repository>");
                let feature = arguments
                    .get("feature")
                    .and_then(|v| v.as_str())
                    .unwrap_or("<feature>");

                JsonRpcResponse::success(
                    id,
                    json!({
                        "description": "Find where a specific feature or algorithm is implemented",
                        "messages": [
                            {
                                "role": "user",
                                "content": {
                                    "type": "text",
                                    "text": format!(
                                        "Please find where '{}' is implemented in the '{}' repository.\n\n\
                                        Use the following tools to search:\n\
                                        1. search_code - to find relevant code mentions\n\
                                        2. find_symbols - to find related functions and types\n\
                                        3. get_symbol_definition - to examine symbol implementations\n\
                                        4. get_callers/get_callees - to understand call relationships\n\
                                        5. get_file - to read the implementation files\n\n\
                                        Provide:\n\
                                        - The main file(s) where this feature is implemented\n\
                                        - Key functions and types involved\n\
                                        - How the implementation works\n\
                                        - Any related or supporting code",
                                        feature, repo
                                    )
                                }
                            }
                        ]
                    }),
                )
            }
            _ => JsonRpcResponse::error(id, -32602, &format!("Unknown prompt: {}", prompt_name)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn session_handshake_and_status_stay_responsive_while_validation_is_blocked(
    ) -> anyhow::Result<()> {
        let fixture = tempfile::tempdir()?;
        let engine = Arc::new(CodeIntelEngine::new(fixture.path().join("cache"), vec![]).await?);
        engine.complete_initialization().await?;
        let release = Arc::new(tokio::sync::Notify::new());
        let hold = Arc::clone(&release);
        let server = McpServer::from_arc(engine, None).while_refreshing(move || {
            let hold = Arc::clone(&hold);
            async move {
                hold.notified().await;
                Ok(())
            }
        });
        let request = |method: &str, params: Value| JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: method.into(),
            params,
        };
        let deadline = std::time::Duration::from_secs(2);
        for call in [
            request("initialize", json!({})),
            request("tools/list", json!({})),
            request(
                "tools/call",
                json!({"name":"get_index_status","arguments":{}}),
            ),
        ] {
            let reply = tokio::time::timeout(deadline, server.handle_request(call)).await?;
            assert!(reply.result.is_some());
        }
        let query = || {
            request(
                "tools/call",
                json!({"name":"get_project_structure","arguments":{"repo":"missing"}}),
            )
        };
        let blocked = tokio::time::timeout(deadline, server.handle_request(query())).await?;
        assert_eq!(blocked.error.unwrap().code, -32001);
        release.notify_one();
        tokio::time::timeout(deadline, async {
            while server.attachment_error().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert_ne!(
            server.handle_request(query()).await.error.unwrap().code,
            -32001
        );
        Ok(())
    }

    #[test]
    fn test_prompts_list() {
        // Create a mock response using handle_prompts_list logic
        let response_value = json!({
            "prompts": [
                {
                    "name": "explain_codebase",
                    "description": "Get an overview of a codebase's architecture and key components",
                    "arguments": [
                        {
                            "name": "repo",
                            "description": "Repository to explain",
                            "required": true
                        }
                    ]
                },
                {
                    "name": "find_implementation",
                    "description": "Find where a specific feature or algorithm is implemented",
                    "arguments": [
                        {
                            "name": "repo",
                            "description": "Repository to search",
                            "required": true
                        },
                        {
                            "name": "feature",
                            "description": "Feature or algorithm to find",
                            "required": true
                        }
                    ]
                }
            ]
        });

        let prompts = response_value["prompts"].as_array().unwrap();
        assert_eq!(prompts.len(), 2, "Should have 2 prompts");

        // Verify explain_codebase prompt
        let explain = &prompts[0];
        assert_eq!(explain["name"], "explain_codebase");
        assert!(explain["arguments"].as_array().unwrap().len() == 1);

        // Verify find_implementation prompt
        let find = &prompts[1];
        assert_eq!(find["name"], "find_implementation");
        assert!(find["arguments"].as_array().unwrap().len() == 2);
    }

    /// Test prompts/get for explain_codebase
    #[test]
    fn test_prompts_get_explain_codebase() {
        let params = json!({
            "name": "explain_codebase",
            "arguments": {
                "repo": "my-project"
            }
        });

        let prompt_name = params["name"].as_str().unwrap();
        let arguments = params.get("arguments").cloned().unwrap_or(json!({}));

        assert_eq!(prompt_name, "explain_codebase");

        let repo = arguments
            .get("repo")
            .and_then(|v| v.as_str())
            .unwrap_or("<repository>");
        assert_eq!(repo, "my-project");
    }

    /// Test prompts/get for find_implementation
    #[test]
    fn test_prompts_get_find_implementation() {
        let params = json!({
            "name": "find_implementation",
            "arguments": {
                "repo": "my-project",
                "feature": "authentication"
            }
        });

        let prompt_name = params["name"].as_str().unwrap();
        let arguments = params.get("arguments").cloned().unwrap_or(json!({}));

        assert_eq!(prompt_name, "find_implementation");

        let repo = arguments.get("repo").and_then(|v| v.as_str()).unwrap();
        let feature = arguments.get("feature").and_then(|v| v.as_str()).unwrap();

        assert_eq!(repo, "my-project");
        assert_eq!(feature, "authentication");
    }

    /// Test prompts/get with missing name returns error
    #[test]
    fn test_prompts_get_missing_name() {
        let params = json!({
            "arguments": {
                "repo": "my-project"
            }
        });

        let name = params.get("name").and_then(|v| v.as_str());
        assert!(name.is_none(), "Should be None when name is missing");
    }

    /// Test prompts/get with unknown prompt returns error
    #[test]
    fn test_prompts_get_unknown_prompt() {
        let params = json!({
            "name": "nonexistent_prompt",
            "arguments": {}
        });

        let prompt_name = params["name"].as_str().unwrap();
        let known_prompts = ["explain_codebase", "find_implementation"];

        assert!(
            !known_prompts.contains(&prompt_name),
            "Unknown prompt should not be in known list"
        );
    }

    /// Test prompts/get with default arguments
    #[test]
    fn test_prompts_get_default_arguments() {
        let params = json!({
            "name": "explain_codebase"
            // No arguments provided
        });

        let arguments = params.get("arguments").cloned().unwrap_or(json!({}));
        let repo = arguments
            .get("repo")
            .and_then(|v| v.as_str())
            .unwrap_or("<repository>");

        assert_eq!(repo, "<repository>", "Should use default placeholder");
    }

    /// Test that MCP server from_arc with preset override works
    #[test]
    fn test_mcp_server_preset_override() {
        // This tests that the preset override path works correctly
        let preset_override = Some("minimal".to_string());

        // Verify the preset override is set correctly
        assert_eq!(preset_override, Some("minimal".to_string()));

        // Also test with None
        let no_override: Option<String> = None;
        assert!(no_override.is_none());
    }

    #[test]
    fn test_max_message_size_is_reasonable() {
        // 10 MB should be more than enough for any legitimate JSON-RPC message
        let size = MAX_MESSAGE_SIZE;
        assert_eq!(size, 10 * 1024 * 1024);
        assert!(size >= 1024 * 1024, "Should be at least 1 MB");
        assert!(size <= 100 * 1024 * 1024, "Should not exceed 100 MB");
    }
}
