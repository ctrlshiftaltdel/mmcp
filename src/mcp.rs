use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::Result;
use axum::routing::get;
use axum::{Json, Router, middleware};
use rmcp::ErrorData as McpError;
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer, ServiceExt};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde::Deserialize;
use serde_json::{Value, json};
use tower_http::cors::CorsLayer;

use crate::auth::{AuthState, bearer_auth_middleware, extract_host_authority, oauth_router};
use crate::config::AppConfig;
use crate::db::Database;
use crate::plugins::custom::{CustomToolDef, load_custom_tools};
use crate::plugins::github::{GithubPlugin, build_github_tools, is_github_tool};
use crate::plugins::site::{build_site_tools, execute_site_tool, is_site_tool};
use crate::queue::TaskQueue;

#[derive(Clone)]
pub struct MmcpServer {
    queue: TaskQueue,
    custom_tools: Arc<BTreeMap<String, CustomToolDef>>,
    github: GithubPlugin,
}

impl MmcpServer {
    pub fn new(queue: TaskQueue) -> Result<Self> {
        Self::with_gh_bin(queue, None)
    }

    pub fn with_gh_bin(queue: TaskQueue, gh_bin: Option<String>) -> Result<Self> {
        let custom_enabled = queue
            .config()
            .plugins
            .enabled
            .iter()
            .any(|p| p == "custom");

        let custom_tools = if custom_enabled {
            if let Some(ref dir) = queue.config().plugins.custom_tools_dir {
                load_custom_tools(dir)?
            } else {
                BTreeMap::new()
            }
        } else {
            BTreeMap::new()
        };

        Ok(Self {
            queue,
            custom_tools: Arc::new(custom_tools),
            github: GithubPlugin::new(gh_bin),
        })
    }

    pub fn custom_tool_count(&self) -> usize {
        self.custom_tools.len()
    }

    fn plugin_enabled(&self, name: &str) -> bool {
        self.queue
            .config()
            .plugins
            .enabled
            .iter()
            .any(|p| p == name)
    }

    pub fn build_tools(&self) -> Vec<Tool> {
        let mut tools = Vec::new();

        if self.plugin_enabled("shell") && self.queue.policy().allow_raw_shell {
            tools.push(
                Tool::new(
                    "run_command",
                    "Execute a shell command synchronously on a configured target (fast path). Returns exit code, duration, and redacted/truncated stdout & stderr.",
                    json_schema(json!({
                        "type": "object",
                        "properties": {
                            "command": { "type": "string", "description": "Shell command to execute" },
                            "target": { "type": "string", "description": "Target name (defaults to policy.default_target)" },
                            "cwd": { "type": "string", "description": "Working directory" },
                            "read_only": { "type": "boolean", "description": "If true, bypasses per-(target, cwd) write serialization lock", "default": false },
                            "timeout_secs": { "type": "integer", "minimum": 1, "description": "Optional timeout in seconds" }
                        },
                        "required": ["command"]
                    })),
                )
                .with_annotations(ToolAnnotations::new().read_only(false).destructive(true)),
            );

            tools.push(
                Tool::new(
                    "enqueue_command",
                    "Enqueue a shell command into the SQLite-backed async task queue. Returns a task_id immediately for polling with task_status.",
                    json_schema(json!({
                        "type": "object",
                        "properties": {
                            "command": { "type": "string", "description": "Shell command to execute asynchronously" },
                            "target": { "type": "string", "description": "Target name (defaults to policy.default_target)" },
                            "cwd": { "type": "string", "description": "Working directory" },
                            "read_only": { "type": "boolean", "description": "If true, bypasses per-(target, cwd) write serialization lock", "default": false },
                            "timeout_secs": { "type": "integer", "minimum": 1, "description": "Optional timeout in seconds" }
                        },
                        "required": ["command"]
                    })),
                )
                .with_annotations(ToolAnnotations::new().read_only(false).destructive(true)),
            );
        }

        if self.plugin_enabled("core") {
            tools.push(
                Tool::new(
                    "task_status",
                    "Inspect the status and output of an async task by task_id.",
                    json_schema(json!({
                        "type": "object",
                        "properties": {
                            "task_id": { "type": "string", "description": "Task UUID returned by enqueue_command" },
                            "include_full_output": { "type": "boolean", "description": "Include untruncated (still secret-redacted) output", "default": false }
                        },
                        "required": ["task_id"]
                    })),
                )
                .with_annotations(ToolAnnotations::new().read_only(true).destructive(false)),
            );

            tools.push(
                Tool::new(
                    "task_list",
                    "List recent async tasks from the SQLite queue.",
                    json_schema(json!({
                        "type": "object",
                        "properties": {
                            "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 20, "description": "Maximum number of tasks to return" },
                            "status": { "type": "string", "description": "Optional status filter (queued, running, succeeded, failed, cancelled, timed_out)" }
                        }
                    })),
                )
                .with_annotations(ToolAnnotations::new().read_only(true).destructive(false)),
            );

            tools.push(
                Tool::new(
                    "task_cancel",
                    "Cancel a queued or running async task (sends killpg to running process group).",
                    json_schema(json!({
                        "type": "object",
                        "properties": {
                            "task_id": { "type": "string", "description": "Task UUID to cancel" }
                        },
                        "required": ["task_id"]
                    })),
                )
                .with_annotations(ToolAnnotations::new().read_only(false).destructive(true)),
            );
        }

        if self.queue.config().plugins.site {
            tools.extend(build_site_tools());
        }

        if self.queue.config().plugins.github {
            tools.extend(build_github_tools());
        }

        for def in self.custom_tools.values() {
            tools.push(def.to_mcp_tool());
        }

        tools
    }
}

fn json_schema(val: Value) -> Arc<JsonObject> {
    match val {
        Value::Object(map) => Arc::new(map),
        _ => Arc::new(JsonObject::new()),
    }
}

#[derive(Debug, Deserialize)]
struct CommandArgs {
    command: String,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    read_only: bool,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct TaskStatusArgs {
    task_id: String,
    #[serde(default)]
    include_full_output: bool,
}

#[derive(Debug, Deserialize)]
struct TaskListArgs {
    #[serde(default = "default_list_limit")]
    limit: usize,
    #[serde(default)]
    status: Option<String>,
}

fn default_list_limit() -> usize {
    20
}

#[derive(Debug, Deserialize)]
struct TaskCancelArgs {
    task_id: String,
}

fn parse_args<T: for<'de> Deserialize<'de>>(
    args: Option<JsonObject>,
) -> std::result::Result<T, CallToolResult> {
    let val = Value::Object(args.unwrap_or_default());
    serde_json::from_value(val).map_err(|e| {
        CallToolResult::error(vec![ContentBlock::text(format!("Invalid arguments: {e}"))])
    })
}

fn json_text_ok(val: &impl serde::Serialize) -> CallToolResponse {
    let text = serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".to_string());
    CallToolResponse::Complete(CallToolResult::success(vec![ContentBlock::text(text)]))
}

fn tool_err(msg: impl Into<String>) -> CallToolResponse {
    CallToolResponse::Complete(CallToolResult::error(vec![ContentBlock::text(msg.into())]))
}

impl ServerHandler for MmcpServer {
    fn get_info(&self) -> ServerConfig {
        let mut cfg = ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions(
                "mmcp (Multi-purpose MCP) gateway providing sync/async command execution and declarative YAML tools.",
            );
        cfg.server_info = Implementation::new("mmcp", env!("CARGO_PKG_VERSION"));
        cfg
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> std::result::Result<ListToolsResult, McpError> {
        Ok(ListToolsResult::with_all_items(self.build_tools()))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.build_tools().into_iter().find(|t| t.name == name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> std::result::Result<CallToolResponse, McpError> {
        let tool_name = request.name.as_ref();
        match tool_name {
            "run_command" => {
                if !self.queue.policy().allow_raw_shell {
                    return Ok(tool_err(
                        "raw shell execution is disabled by policy (policy.allow_raw_shell = false)",
                    ));
                }
                let args: CommandArgs = match parse_args(request.arguments) {
                    Ok(a) => a,
                    Err(e) => return Ok(CallToolResponse::Complete(e)),
                };
                match self
                    .queue
                    .run_sync(
                        "run_command",
                        "mcp",
                        &args.command,
                        args.target.as_deref(),
                        args.cwd.as_deref(),
                        args.read_only,
                        args.timeout_secs,
                        true,
                    )
                    .await
                {
                    Ok(res) => Ok(json_text_ok(&res)),
                    Err(e) => Ok(tool_err(format!("{e:#}"))),
                }
            }
            "enqueue_command" => {
                if !self.queue.policy().allow_raw_shell {
                    return Ok(tool_err(
                        "raw shell execution is disabled by policy (policy.allow_raw_shell = false)",
                    ));
                }
                let args: CommandArgs = match parse_args(request.arguments) {
                    Ok(a) => a,
                    Err(e) => return Ok(CallToolResponse::Complete(e)),
                };
                match self.queue.enqueue(
                    "enqueue_command",
                    "mcp",
                    &args.command,
                    args.target.as_deref(),
                    args.cwd.as_deref(),
                    args.read_only,
                    args.timeout_secs,
                    true,
                ) {
                    Ok(task) => Ok(json_text_ok(&json!({
                        "task_id": task.id,
                        "status": task.status,
                        "target": task.target,
                        "cwd": task.cwd,
                        "created_at": task.created_at
                    }))),
                    Err(e) => Ok(tool_err(format!("{e:#}"))),
                }
            }
            "task_status" => {
                let args: TaskStatusArgs = match parse_args(request.arguments) {
                    Ok(a) => a,
                    Err(e) => return Ok(CallToolResponse::Complete(e)),
                };
                match self.queue.get_task_status(&args.task_id) {
                    Ok(Some(mut task)) => {
                        if !args.include_full_output {
                            task.full_output = None;
                        }
                        Ok(json_text_ok(&task))
                    }
                    Ok(None) => Ok(tool_err(format!("Task '{}' not found", args.task_id))),
                    Err(e) => Ok(tool_err(format!("{e:#}"))),
                }
            }
            "task_list" => {
                let args: TaskListArgs = match parse_args(request.arguments) {
                    Ok(a) => a,
                    Err(e) => return Ok(CallToolResponse::Complete(e)),
                };
                match self.queue.list_tasks(args.limit, args.status.as_deref()) {
                    Ok(mut tasks) => {
                        for t in &mut tasks {
                            t.full_output = None;
                        }
                        Ok(json_text_ok(&json!({ "tasks": tasks })))
                    }
                    Err(e) => Ok(tool_err(format!("{e:#}"))),
                }
            }
            "task_cancel" => {
                let args: TaskCancelArgs = match parse_args(request.arguments) {
                    Ok(a) => a,
                    Err(e) => return Ok(CallToolResponse::Complete(e)),
                };
                match self.queue.cancel_task(&args.task_id) {
                    Ok(cancelled) => Ok(json_text_ok(&json!({
                        "task_id": args.task_id,
                        "cancelled": cancelled
                    }))),
                    Err(e) => Ok(tool_err(format!("{e:#}"))),
                }
            }
            other if is_site_tool(other) => {
                if !self.queue.config().plugins.site {
                    return Ok(tool_err("site plugin is disabled (plugins.site = false)"));
                }
                match execute_site_tool(&self.queue, other, request.arguments).await {
                    Ok(val) => Ok(json_text_ok(&val)),
                    Err(e) => Ok(tool_err(format!("{e:#}"))),
                }
            }
            other if is_github_tool(other) => {
                if !self.queue.config().plugins.github {
                    return Ok(tool_err("github plugin is disabled (plugins.github = false)"));
                }
                match self
                    .github
                    .execute_tool(&self.queue, other, request.arguments)
                    .await
                {
                    Ok(val) => Ok(json_text_ok(&val)),
                    Err(e) => Ok(tool_err(format!("{e:#}"))),
                }
            }
            other => {
                let Some(def) = self.custom_tools.get(other) else {
                    return Err(McpError::invalid_params(
                        format!("unknown tool '{other}'"),
                        None,
                    ));
                };
                let cmd = match def.render_command(request.arguments.as_ref()) {
                    Ok(c) => c,
                    Err(e) => return Ok(tool_err(format!("{e:#}"))),
                };

                if def.run_async {
                    match self.queue.enqueue_trusted(
                        &def.name,
                        "mcp",
                        &cmd,
                        def.target.as_deref(),
                        def.cwd.as_deref(),
                        def.read_only,
                        def.timeout_secs,
                    ) {
                        Ok(task) => Ok(json_text_ok(&json!({
                            "task_id": task.id,
                            "status": task.status,
                            "target": task.target,
                            "cwd": task.cwd,
                            "created_at": task.created_at
                        }))),
                        Err(e) => Ok(tool_err(format!("{e:#}"))),
                    }
                } else {
                    match self
                        .queue
                        .run_trusted_sync(
                            &def.name,
                            "mcp",
                            &cmd,
                            def.target.as_deref(),
                            def.cwd.as_deref(),
                            def.read_only,
                            def.timeout_secs,
                        )
                        .await
                    {
                        Ok(res) => Ok(json_text_ok(&res)),
                        Err(e) => Ok(tool_err(format!("{e:#}"))),
                    }
                }
            }
        }
    }
}

/// Runs the MCP server over stdio transport.
pub async fn serve_stdio(server: MmcpServer) -> Result<()> {
    let running = server.serve(rmcp::transport::stdio()).await?;
    running.waiting().await?;
    Ok(())
}

/// Builds the full Axum HTTP router with OAuth 2.1 routes, `/healthz`, and Bearer-protected `/mcp`.
pub fn build_http_router(config: Arc<AppConfig>, db: Database, server: MmcpServer) -> Router {
    let auth_state = AuthState {
        config: config.clone(),
        db,
    };

    let mut allowed_hosts = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    if let Some(pub_host) = extract_host_authority(&config.server.public_url)
        && !allowed_hosts.contains(&pub_host)
    {
        allowed_hosts.push(pub_host);
    }
    if !allowed_hosts.contains(&config.server.bind) {
        allowed_hosts.push(config.server.bind.clone());
    }
    for h in &config.server.allowed_hosts {
        if !allowed_hosts.contains(h) {
            allowed_hosts.push(h.clone());
        }
    }

    let mut http_cfg = StreamableHttpServerConfig::default().with_allowed_hosts(allowed_hosts);
    http_cfg.legacy_session_mode = false;
    http_cfg.json_response = true;
    http_cfg.sse_retry = None;
    let session_manager = Arc::new(LocalSessionManager::default());
    let mcp_service = StreamableHttpService::new(
        move || Ok(server.clone()),
        session_manager,
        http_cfg,
    );

    let protected_mcp = Router::new()
        .nest_service("/mcp", mcp_service)
        .layer(middleware::from_fn_with_state(
            auth_state.clone(),
            bearer_auth_middleware,
        ));

    Router::new()
        .route("/healthz", get(healthz))
        .merge(oauth_router(auth_state))
        .merge(protected_mcp)
        .layer(CorsLayer::permissive())
}

async fn healthz() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "name": "mmcp",
        "version": env!("CARGO_PKG_VERSION")
    }))
}
