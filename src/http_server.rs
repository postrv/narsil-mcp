//! HTTP Server for narsil-mcp visualization frontend
//!
//! This module provides a REST API layer over the MCP tools,
//! enabling the web-based visualization frontend to communicate
//! with the narsil-mcp engine.
//!
//! When compiled with the `frontend` feature, the server also serves
//! the embedded visualization frontend at the root path.

use crate::config::{schema::ToolConfig, ToolFilter};
use anyhow::{Context, Result};
use axum::{
    extract::{DefaultBodyLimit, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use tokio::net::TcpListener;
use tower_http::cors::CorsLayer;
use tracing::info;

use crate::index::CodeIntelEngine;
use crate::tool_handlers::ToolRegistry;

/// Maximum HTTP request body size (2 MB).
const MAX_HTTP_BODY_SIZE: usize = 2 * 1024 * 1024;

// Embedded frontend assets (only when frontend feature is enabled)
#[cfg(feature = "frontend")]
use axum::{body::Body, http::Response};

#[cfg(feature = "frontend")]
use rust_embed::Embed;

#[cfg(feature = "frontend")]
#[derive(Embed)]
#[folder = "frontend/dist"]
struct FrontendAssets;

/// Tools required by the bundled visualization. Other enabled tools require a bearer token.
const VISUALIZATION_TOOLS: &[&str] = &[
    "list_repos",
    "get_project_structure",
    "get_file",
    "find_symbols",
    "get_index_status",
    "get_code_graph",
];

/// HTTP permissions belong to the session that requested the listener.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpAccess {
    dev_origin: bool,
    enabled: BTreeSet<&'static str>,
    token_tag: Option<[u8; 32]>,
}

impl HttpAccess {
    /// Build the HTTP filter from the requesting session's preset and tool overrides.
    #[must_use]
    pub fn new(engine: &CodeIntelEngine, config: ToolConfig, token_tag: Option<[u8; 32]>) -> Self {
        let mut options = engine.options().clone();
        options.watch_enabled = engine.watch_enabled();
        let graph_allowed =
            config.is_category_enabled("Graph") && config.is_tool_enabled("get_code_graph");
        let mut enabled: BTreeSet<_> = ToolFilter::new(config, &options, None)
            .get_enabled_tools()
            .into_iter()
            .collect();
        // get_code_graph is a visualization-specific tool outside the MCP metadata registry.
        if graph_allowed {
            enabled.insert("get_code_graph");
        }
        Self {
            enabled,
            token_tag,
            dev_origin: false,
        }
    }

    /// Allow requests from the Vite development server on loopback port 5173.
    #[must_use]
    pub fn with_dev_origin(mut self, enabled: bool) -> Self {
        self.dev_origin = enabled;
        self
    }

    /// A verifier can cross the private owner connection without sharing the bearer secret.
    #[must_use]
    pub fn token_tag(token: &str) -> [u8; 32] {
        let tag = hmac::sign(&Self::tag_key(), token.as_bytes());
        let mut bytes = [0; 32];
        bytes.copy_from_slice(tag.as_ref());
        bytes
    }

    fn tag_key() -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, b"narsil HTTP bearer token v1")
    }

    fn authenticated(&self, headers: &HeaderMap) -> bool {
        let Some(expected) = &self.token_tag else {
            return false;
        };
        let Some(token) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
        else {
            return false;
        };
        hmac::verify(&Self::tag_key(), token.as_bytes(), expected).is_ok()
    }

    fn allows(&self, tool: &str, authenticated: bool) -> bool {
        self.enabled.contains(tool) && (authenticated || VISUALIZATION_TOOLS.contains(&tool))
    }
}

/// HTTP Server for the visualization frontend
pub struct HttpServer {
    engine: Arc<CodeIntelEngine>,
    access: HttpAccess,
    validated: Arc<AtomicBool>,
    port: u16,
}

/// Shared application state
#[derive(Clone)]
pub struct AppState {
    engine: Arc<CodeIntelEngine>,
    tool_registry: Arc<ToolRegistry>,
    access: HttpAccess,
    validated: Arc<AtomicBool>,
}

/// Request body for tool calls
#[derive(Debug, Deserialize)]
pub struct ToolCallRequest {
    /// The tool name to execute
    tool: String,
    /// Arguments as JSON object
    #[serde(default)]
    args: Value,
}

/// Response from tool calls
#[derive(Debug, Serialize)]
pub struct ToolCallResponse {
    /// Whether the call succeeded
    success: bool,
    /// The result (if success)
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    /// Error message (if failure)
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// List tools response
#[derive(Debug, Serialize)]
pub struct ListToolsResponse {
    tools: Vec<ToolInfo>,
}

/// Tool information
#[derive(Debug, Serialize)]
pub struct ToolInfo {
    name: String,
}

impl HttpServer {
    /// Create a new HTTP server
    pub fn new(engine: Arc<CodeIntelEngine>, port: u16) -> Self {
        let access = HttpAccess::new(&engine, ToolConfig::default(), None);
        Self {
            engine,
            access,
            validated: Arc::new(AtomicBool::new(true)),
            port,
        }
    }

    /// Use the requesting editor's tool settings when serving the HTTP API.
    #[must_use]
    pub fn with_access(
        engine: Arc<CodeIntelEngine>,
        port: u16,
        access: HttpAccess,
        validated: Arc<AtomicBool>,
    ) -> Self {
        Self {
            engine,
            access,
            validated,
            port,
        }
    }

    /// Reserve the requested loopback port before acknowledging the HTTP session.
    ///
    /// # Errors
    /// Returns an error if the port cannot be bound.
    pub async fn bind(&self) -> Result<TcpListener> {
        Self::bind_local(self.port).await
    }

    /// Reserve a loopback HTTP port before starting the index.
    pub async fn bind_local(port: u16) -> Result<TcpListener> {
        TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .with_context(|| format!("Binding visualization HTTP port {port} on 127.0.0.1"))
    }

    /// Run the HTTP server.
    pub async fn run(self) -> Result<()> {
        let listener = self.bind().await?;
        self.serve(listener).await
    }

    /// Serve requests on the already reserved loopback listener.
    pub async fn serve(self, listener: TcpListener) -> Result<()> {
        self.serve_until(listener, std::future::pending()).await
    }

    /// Close the listener and keep-alive connections when the last HTTP client detaches.
    pub async fn serve_until(
        self,
        listener: TcpListener,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<()> {
        let addr = listener.local_addr()?;
        anyhow::ensure!(addr.ip().is_loopback(), "HTTP requires a loopback listener");
        let state = AppState {
            engine: self.engine,
            tool_registry: Arc::new(ToolRegistry::new()),
            access: self.access,
            validated: self.validated,
        };
        let port_suffix = if addr.port() == 80 {
            String::new()
        } else {
            format!(":{}", addr.port())
        };
        let authorities = [
            format!("localhost{port_suffix}"),
            format!("127.0.0.1{port_suffix}"),
        ];
        let mut origins = vec![
            HeaderValue::from_str(&format!("http://localhost{port_suffix}"))?,
            HeaderValue::from_str(&format!("http://127.0.0.1{port_suffix}"))?,
        ];
        if state.access.dev_origin {
            origins.extend([
                HeaderValue::from_static("http://localhost:5173"),
                HeaderValue::from_static("http://127.0.0.1:5173"),
            ]);
        }
        let cors = CorsLayer::new()
            .allow_origin(origins.clone())
            .allow_methods([Method::GET, Method::POST])
            .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION]);

        // Build router with API routes
        let app = Router::new()
            .route("/health", get(health_check))
            .route("/tools", get(list_tools))
            .route("/tools/call", post(call_tool))
            .route("/graph", get(get_graph));

        // Add embedded frontend routes when feature is enabled
        #[cfg(feature = "frontend")]
        let app = {
            info!("Frontend assets embedded - serving at /");
            app.route("/", get(serve_index))
                .fallback(serve_static_fallback)
        };

        #[cfg(not(feature = "frontend"))]
        {
            info!("Frontend not embedded - API-only mode");
            info!("For the Vite UI, launch with --http-dev-origin and run npm --prefix frontend run dev");
        }

        let app = app
            .layer(cors)
            // Check actual requests as well as CORS preflights. Enforce Host to
            // prevent another hostname resolving to the loopback address.
            .layer(middleware::from_fn(move |request: Request, next: Next| {
                let valid_host = request
                    .headers()
                    .get(header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|host| {
                        authorities
                            .iter()
                            .any(|allowed| host.eq_ignore_ascii_case(allowed))
                    });
                let valid_origin = request
                    .headers()
                    .get(header::ORIGIN)
                    .is_none_or(|origin| origins.contains(origin));
                async move {
                    if valid_host && valid_origin {
                        next.run(request).await
                    } else {
                        StatusCode::FORBIDDEN.into_response()
                    }
                }
            }))
            .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_SIZE))
            .with_state(state);

        info!(%addr, "Serving visualization on the loopback listener");
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown)
            .await?;

        Ok(())
    }
}

/// Health check endpoint
async fn health_check() -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

/// List available tools
async fn list_tools(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let authenticated = state.access.authenticated(&headers);
    let tools: Vec<ToolInfo> = state
        .tool_registry
        .tool_names()
        .iter()
        .filter(|name| state.access.allows(name, authenticated))
        .map(|name| ToolInfo {
            name: name.to_string(),
        })
        .collect();

    Json(ListToolsResponse { tools })
}

/// Call a tool
async fn call_tool(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ToolCallRequest>,
) -> impl IntoResponse {
    if !state
        .access
        .allows(&request.tool, state.access.authenticated(&headers))
    {
        return (
            StatusCode::FORBIDDEN,
            Json(ToolCallResponse {
                success: false,
                result: None,
                error: Some("Tool unavailable for this HTTP session".into()),
            }),
        );
    }
    if !matches!(
        request.tool.as_str(),
        "list_repos" | "get_index_status" | "get_metrics" | "get_incremental_status" | "reindex"
    ) && (!state.validated.load(Ordering::Acquire) || !state.engine.is_fully_initialized())
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ToolCallResponse {
                success: false,
                result: None,
                error: Some("Checking the project index. Retry shortly.".into()),
            }),
        );
    }
    let result = state
        .tool_registry
        .dispatch(&request.tool, &state.engine, request.args)
        .await;

    match result {
        Ok(output) => {
            // Try to parse as JSON, otherwise wrap as string
            let result_value =
                serde_json::from_str::<Value>(&output).unwrap_or(Value::String(output));

            (
                StatusCode::OK,
                Json(ToolCallResponse {
                    success: true,
                    result: Some(result_value),
                    error: None,
                }),
            )
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ToolCallResponse {
                success: false,
                result: None,
                error: Some(e.to_string()),
            }),
        ),
    }
}

/// Query parameters for graph endpoint
#[derive(Debug, Deserialize)]
pub struct GraphQuery {
    /// Repository name
    #[serde(default)]
    repo: String,
    /// View type (call, import, symbol, hybrid, flow)
    #[serde(default = "default_view")]
    view: String,
    /// Root function/symbol for focused view
    root: Option<String>,
    /// Maximum depth
    #[serde(default = "default_depth")]
    depth: usize,
    /// Direction (callers, callees, both)
    #[serde(default = "default_direction")]
    direction: String,
    /// Include complexity metrics
    #[serde(default = "default_true")]
    include_metrics: bool,
    /// Include security overlay
    #[serde(default)]
    include_security: bool,
    /// Include code excerpts
    #[serde(default)]
    include_excerpts: bool,
    /// Cluster nodes by file
    #[serde(default = "default_cluster")]
    cluster_by: String,
    /// Maximum number of nodes to return (default 200)
    max_nodes: Option<usize>,
}

fn default_view() -> String {
    "call".to_string()
}

fn default_depth() -> usize {
    3
}

fn default_direction() -> String {
    "both".to_string()
}

fn default_true() -> bool {
    true
}

fn default_cluster() -> String {
    "none".to_string()
}

// ============================================================================
// Embedded Frontend Handlers (only when frontend feature is enabled)
// ============================================================================

/// Serve the index.html file
#[cfg(feature = "frontend")]
async fn serve_index() -> impl IntoResponse {
    serve_file("index.html")
}

/// Fallback handler for static files from embedded assets
#[cfg(feature = "frontend")]
async fn serve_static_fallback(uri: axum::http::Uri) -> impl IntoResponse {
    let path = uri.path().trim_start_matches('/');
    serve_file(path)
}

/// Helper to serve a file from embedded assets
#[cfg(feature = "frontend")]
fn serve_file(path: &str) -> Response<Body> {
    // Try to get the file from embedded assets
    match FrontendAssets::get(path) {
        Some(content) => {
            // Determine MIME type from file extension
            let mime_type = mime_guess::from_path(path)
                .first_or_octet_stream()
                .to_string();

            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, mime_type)
                .header(header::CACHE_CONTROL, "public, max-age=31536000") // Cache for 1 year (hashed assets)
                .body(Body::from(content.data.into_owned()))
                .unwrap()
        }
        None => {
            // For SPA routing: serve index.html for non-asset paths
            if !path.contains('.') {
                if let Some(content) = FrontendAssets::get("index.html") {
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                        .header(header::CACHE_CONTROL, "no-cache") // Don't cache HTML
                        .body(Body::from(content.data.into_owned()))
                        .unwrap();
                }
            }

            // File not found
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Body::from("Not Found"))
                .unwrap()
        }
    }
}

/// Get graph data (convenience endpoint)
async fn get_graph(
    State(state): State<AppState>,
    Query(query): Query<GraphQuery>,
) -> impl IntoResponse {
    if !state.access.allows("get_code_graph", false) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "error": "Visualization tool is disabled"})),
        );
    }
    if !state.validated.load(Ordering::Acquire) || !state.engine.is_fully_initialized() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"success": false, "error":"Checking the project index. Retry shortly."})),
        );
    }
    // Clamp bounds to prevent excessive resource usage
    let depth = query.depth.min(20);
    let max_nodes = query.max_nodes.map(|n| n.min(5000));

    let mut args = json!({
        "repo": query.repo,
        "view": query.view,
        "root": query.root,
        "depth": depth,
        "direction": query.direction,
        "include_metrics": query.include_metrics,
        "include_security": query.include_security,
        "include_excerpts": query.include_excerpts,
        "cluster_by": query.cluster_by,
    });
    if let Some(max_nodes) = max_nodes {
        args["max_nodes"] = json!(max_nodes);
    }

    let result = state
        .tool_registry
        .dispatch("get_code_graph", &state.engine, args)
        .await;

    match result {
        Ok(output) => {
            // Parse as JSON
            let response_json = match serde_json::from_str::<Value>(&output) {
                Ok(graph) => json!({
                    "success": true,
                    "graph": graph,
                }),
                Err(_) => json!({
                    "success": true,
                    "graph": output,
                }),
            };
            (StatusCode::OK, Json(response_json))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": e.to_string(),
            })),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_values() {
        assert_eq!(default_view(), "call");
        assert_eq!(default_depth(), 3);
        assert_eq!(default_direction(), "both");
        assert!(default_true());
        assert_eq!(default_cluster(), "none");
    }

    #[test]
    fn test_tool_call_response_serialization() {
        let response = ToolCallResponse {
            success: true,
            result: Some(json!({"test": "value"})),
            error: None,
        };

        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"success\":true"));
        assert!(json.contains("\"test\":\"value\""));
        assert!(!json.contains("error"));
    }

    #[test]
    fn test_tool_call_error_response() {
        let response = ToolCallResponse {
            success: false,
            result: None,
            error: Some("Something went wrong".to_string()),
        };

        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"success\":false"));
        assert!(json.contains("Something went wrong"));
        assert!(!json.contains("result"));
    }

    #[tokio::test]
    async fn automatic_port_binds_only_to_loopback() -> Result<()> {
        let listener = HttpServer::bind_local(0).await?;
        let address = listener.local_addr()?;
        assert!(address.ip().is_loopback());
        assert_ne!(address.port(), 0);
        Ok(())
    }

    #[test]
    fn additional_enabled_tools_require_the_configured_bearer() {
        let access = HttpAccess {
            dev_origin: false,
            enabled: BTreeSet::from(["reindex", "list_repos"]),
            token_tag: Some(HttpAccess::token_tag("fixture-secret")),
        };
        let mut headers = HeaderMap::new();
        assert!(access.allows("list_repos", access.authenticated(&headers)));
        assert!(!access.allows("reindex", access.authenticated(&headers)));
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer fixture-secret"),
        );
        assert!(access.allows("reindex", access.authenticated(&headers)));
        assert!(!access.allows("get_file", access.authenticated(&headers)));
    }

    /// Test graph query default deserialization
    #[test]
    fn test_graph_query_defaults() {
        let query: GraphQuery = serde_json::from_str(r#"{"repo": "test"}"#).unwrap();

        assert_eq!(query.repo, "test");
        assert_eq!(query.view, "call");
        assert_eq!(query.depth, 3);
        assert_eq!(query.direction, "both");
        assert!(query.include_metrics);
        assert!(!query.include_security);
        assert!(!query.include_excerpts);
        assert_eq!(query.max_nodes, None);
    }

    /// Test graph query with explicit max_nodes
    #[test]
    fn test_graph_query_with_max_nodes() {
        let query: GraphQuery =
            serde_json::from_str(r#"{"repo": "test", "max_nodes": 50}"#).unwrap();
        assert_eq!(query.max_nodes, Some(50));
    }

    #[test]
    fn test_max_http_body_size_is_reasonable() {
        assert_eq!(MAX_HTTP_BODY_SIZE, 2 * 1024 * 1024);
    }

    #[test]
    fn test_graph_query_bounds_clamped() {
        // Verify excessive depth is clamped to 20
        let query: GraphQuery =
            serde_json::from_str(r#"{"repo": "test", "depth": 1000, "max_nodes": 99999}"#).unwrap();
        assert_eq!(query.depth.min(20), 20);
        assert_eq!(query.max_nodes.map(|n| n.min(5000)), Some(5000));
    }
}
