use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use axum::extract::Request;
use axum::http::HeaderValue;
use axum::middleware::Next;
use axum::response::Response;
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
use tracing::Instrument;
use uuid::Uuid;

use crate::auth::{
    AuthState, AuthenticatedUser, bearer_auth_middleware, extract_host_authority, oauth_router,
};
use crate::config::{AppConfig, EffectiveUserPolicy};
use crate::db::Database;
use crate::plugins::custom::{CustomToolDef, load_custom_tools};
use crate::plugins::github::{GithubPlugin, build_github_tools, is_github_tool};
use crate::plugins::site::{build_site_tools, execute_site_tool_for_user, is_site_tool};
use crate::queue::{CURRENT_REQUEST_ID, TaskQueue};

#[derive(Debug, Clone)]
pub struct RequestId(pub String);

#[derive(Clone)]
pub struct MmcpServer {
    queue: TaskQueue,
    custom_tools: Arc<BTreeMap<String, CustomToolDef>>,
    github: GithubPlugin,
    default_user_id: String,
}

impl MmcpServer {
    pub fn new(queue: TaskQueue) -> Result<Self> {
        Self::with_options(queue, None, "default".to_string())
    }

    pub fn with_gh_bin(queue: TaskQueue, gh_bin: Option<String>) -> Result<Self> {
        Self::with_options(queue, gh_bin, "default".to_string())
    }

    pub fn with_options(
        queue: TaskQueue,
        gh_bin: Option<String>,
        default_user_id: String,
    ) -> Result<Self> {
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
            default_user_id,
        })
    }

    pub fn custom_tool_count(&self) -> usize {
        self.custom_tools.len()
    }

    fn resolve_user_policy(&self, context: &RequestContext<RoleServer>) -> EffectiveUserPolicy {
        let user_id = context
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<AuthenticatedUser>())
            .map(|u| u.user_id.as_str())
            .unwrap_or(&self.default_user_id);
        self.queue.config().effective_user_policy(user_id)
    }

    fn extract_request_id(&self, context: &RequestContext<RoleServer>) -> Option<String> {
        context
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<RequestId>())
            .map(|r| r.0.clone())
    }

    pub fn build_tools(&self) -> Vec<Tool> {
        let user_policy = self
            .queue
            .config()
            .effective_user_policy(&self.default_user_id);
        self.build_tools_for_user(&user_policy)
    }

    pub fn build_tools_for_user(&self, user_policy: &EffectiveUserPolicy) -> Vec<Tool> {
        let cfg = self.queue.config();
        let mut tools = Vec::new();

        if user_policy.plugin_allowed("shell", cfg) && user_policy.allow_raw_shell {
            tools.push(
                Tool::new(
                    "run_command",
                    "Execute a short shell command synchronously on a configured target (fast path). Set read_only=true for non-mutating commands to run concurrently without waiting on write locks. Call mmcp_whoami first to discover allowed targets and cwds.",
                    json_schema(json!({
                        "type": "object",
                        "properties": {
                            "command": { "type": "string", "description": "Shell command to execute" },
                            "target": { "type": "string", "description": "Target name from mmcp_whoami (defaults to policy.default_target)" },
                            "cwd": { "type": "string", "description": "Working directory (must satisfy allowed_cwds if configured)" },
                            "read_only": { "type": "boolean", "description": "If true, bypasses per-(target, cwd) write serialization lock for parallel execution", "default": false },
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
                    "Enqueue a long-running shell command (builds, deploys, scripts) into the SQLite-backed async task queue. Returns a task_id immediately for polling with task_status.",
                    json_schema(json!({
                        "type": "object",
                        "properties": {
                            "command": { "type": "string", "description": "Shell command to execute asynchronously" },
                            "target": { "type": "string", "description": "Target name from mmcp_whoami (defaults to policy.default_target)" },
                            "cwd": { "type": "string", "description": "Working directory (must satisfy allowed_cwds if configured)" },
                            "read_only": { "type": "boolean", "description": "If true, bypasses per-(target, cwd) write serialization lock", "default": false },
                            "timeout_secs": { "type": "integer", "minimum": 1, "description": "Optional timeout in seconds" }
                        },
                        "required": ["command"]
                    })),
                )
                .with_annotations(ToolAnnotations::new().read_only(false).destructive(true)),
            );
        }

        if user_policy.plugin_allowed("core", cfg) {
            tools.push(
                Tool::new(
                    "mmcp_whoami",
                    "Inspect your current authenticated identity (user_id, Linux os_user), permitted targets and allowed_cwds, permitted sites, enabled plugins, and execution limits. Call this first when connecting to discover your boundaries.",
                    json_schema(json!({
                        "type": "object",
                        "properties": {}
                    })),
                )
                .with_annotations(ToolAnnotations::new().read_only(true).destructive(false)),
            );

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

        if user_policy.plugin_allowed("site", cfg) {
            tools.extend(build_site_tools());
        }

        if user_policy.plugin_allowed("github", cfg) {
            tools.extend(build_github_tools());
        }

        if user_policy.plugin_allowed("custom", cfg) {
            for def in self.custom_tools.values() {
                tools.push(def.to_mcp_tool());
            }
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
                "mmcp (Multi-purpose MCP) gateway. Usage guide for AI agents:\n\
                 1. Call `mmcp_whoami` first to inspect your user_id, Linux os_user, permitted targets, allowed_cwds, and accessible sites.\n\
                 2. For service/site operations, prefer declarative `site_*` tools (`site_list` -> `site_status`, `site_logs`, `site_control`, `site_deploy`) over raw shell commands.\n\
                 3. Use `run_command` for quick commands and set `read_only: true` on non-mutating queries so they execute concurrently without waiting on per-(target, cwd) write locks.\n\
                 4. Use `enqueue_command` for long-running builds, deploys, or scripts, then poll `task_status` (or cancel with `task_cancel`).\n\
                 5. All outputs are secret-redacted and truncated; write operations on the same (target, cwd) are automatically serialized even across concurrent agents.",
            );
        cfg.server_info = Implementation::new("mmcp", env!("CARGO_PKG_VERSION"));
        cfg
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> std::result::Result<ListToolsResult, McpError> {
        let user_policy = self.resolve_user_policy(&context);
        Ok(ListToolsResult::with_all_items(
            self.build_tools_for_user(&user_policy),
        ))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.build_tools().into_iter().find(|t| t.name == name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> std::result::Result<CallToolResponse, McpError> {
        let started = Instant::now();
        let user_policy = self.resolve_user_policy(&context);
        let request_id = self.extract_request_id(&context);
        let tool_name = request.name.clone();
        let uid = user_policy.user_id.clone();
        let os_user_log = user_policy.os_user.clone().unwrap_or_default();
        let req_id_log = request_id.clone().unwrap_or_default();

        let res = CURRENT_REQUEST_ID
            .scope(
                request_id,
                self.dispatch_tool_call(request, &user_policy),
            )
            .await;

        let duration_ms = started.elapsed().as_millis() as i64;
        let is_ok = match &res {
            Ok(CallToolResponse::Complete(r)) => r.is_error != Some(true),
            Ok(_) => true,
            Err(_) => false,
        };
        tracing::info!(
            request_id = %req_id_log,
            user_id = %uid,
            os_user = %os_user_log,
            tool = %tool_name,
            duration_ms,
            ok = is_ok,
            "mcp tool call completed"
        );
        res
    }
}

impl MmcpServer {
    async fn dispatch_tool_call(
        &self,
        request: CallToolRequestParams,
        user_policy: &EffectiveUserPolicy,
    ) -> std::result::Result<CallToolResponse, McpError> {
        let cfg = self.queue.config();
        let uid = user_policy.user_id.as_str();
        let os_user = user_policy.os_user.as_deref();
        let user_cwds = user_policy.allowed_cwds.as_deref();
        let tool_name = request.name.as_ref();

        match tool_name {
            "mmcp_whoami" => {
                if !user_policy.plugin_allowed("core", cfg) {
                    tracing::warn!(user_id = uid, tool = tool_name, "rbac denied: core plugin disabled");
                    return Ok(tool_err(format!(
                        "user '{uid}' is not allowed to use core tools"
                    )));
                }
                let targets: Vec<Value> = cfg
                    .targets
                    .iter()
                    .filter(|(name, _)| user_policy.target_allowed(name))
                    .map(|(name, t)| {
                        json!({
                            "name": name,
                            "kind": t.kind,
                            "default_cwd": t.default_cwd,
                            "allowed_cwds": t.allowed_cwds,
                        })
                    })
                    .collect();
                let sites: Vec<&str> = cfg
                    .sites
                    .iter()
                    .filter(|(name, s)| {
                        user_policy.site_allowed(name) && user_policy.target_allowed(&s.target)
                    })
                    .map(|(name, _)| name.as_str())
                    .collect();
                let enabled_plugins: Vec<&str> = ["core", "shell", "site", "github", "custom"]
                    .into_iter()
                    .filter(|p| user_policy.plugin_allowed(p, cfg))
                    .filter(|p| *p != "shell" || user_policy.allow_raw_shell)
                    .collect();
                let custom_tools: Vec<&str> = if user_policy.plugin_allowed("custom", cfg) {
                    self.custom_tools.keys().map(String::as_str).collect()
                } else {
                    Vec::new()
                };
                Ok(json_text_ok(&json!({
                    "user_id": uid,
                    "os_user": os_user,
                    "allow_raw_shell": user_policy.allow_raw_shell,
                    "default_target": cfg.policy.default_target,
                    "default_timeout_secs": cfg.server.default_timeout_secs,
                    "max_output_chars": cfg.server.max_output_chars,
                    "allowed_cwds": user_policy.allowed_cwds,
                    "enabled_plugins": enabled_plugins,
                    "targets": targets,
                    "sites": sites,
                    "custom_tools": custom_tools,
                })))
            }
            "run_command" => {
                if !user_policy.plugin_allowed("shell", cfg) || !user_policy.allow_raw_shell {
                    tracing::warn!(user_id = uid, tool = tool_name, "rbac denied: raw shell disabled");
                    return Ok(tool_err(
                        "raw shell execution is disabled by policy (allow_raw_shell = false)",
                    ));
                }
                let args: CommandArgs = match parse_args(request.arguments) {
                    Ok(a) => a,
                    Err(e) => return Ok(CallToolResponse::Complete(e)),
                };
                let effective_target = args
                    .target
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&cfg.policy.default_target);
                if !user_policy.target_allowed(effective_target) {
                    tracing::warn!(
                        user_id = uid,
                        tool = tool_name,
                        target = effective_target,
                        "rbac denied: target not allowed"
                    );
                    return Ok(tool_err(format!(
                        "user '{uid}' is not allowed to access target '{effective_target}'"
                    )));
                }
                match self
                    .queue
                    .run_sync_as(
                        "run_command",
                        "mcp",
                        uid,
                        os_user,
                        user_cwds,
                        user_policy.allow_raw_shell,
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
                if !user_policy.plugin_allowed("shell", cfg) || !user_policy.allow_raw_shell {
                    tracing::warn!(user_id = uid, tool = tool_name, "rbac denied: raw shell disabled");
                    return Ok(tool_err(
                        "raw shell execution is disabled by policy (allow_raw_shell = false)",
                    ));
                }
                let args: CommandArgs = match parse_args(request.arguments) {
                    Ok(a) => a,
                    Err(e) => return Ok(CallToolResponse::Complete(e)),
                };
                let effective_target = args
                    .target
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&cfg.policy.default_target);
                if !user_policy.target_allowed(effective_target) {
                    tracing::warn!(
                        user_id = uid,
                        tool = tool_name,
                        target = effective_target,
                        "rbac denied: target not allowed"
                    );
                    return Ok(tool_err(format!(
                        "user '{uid}' is not allowed to access target '{effective_target}'"
                    )));
                }
                match self.queue.enqueue_as(
                    "enqueue_command",
                    "mcp",
                    uid,
                    os_user,
                    user_cwds,
                    user_policy.allow_raw_shell,
                    &args.command,
                    args.target.as_deref(),
                    args.cwd.as_deref(),
                    args.read_only,
                    args.timeout_secs,
                    true,
                ) {
                    Ok(task) => Ok(json_text_ok(&json!({
                        "task_id": task.id,
                        "user_id": task.user_id,
                        "status": task.status,
                        "target": task.target,
                        "cwd": task.cwd,
                        "created_at": task.created_at
                    }))),
                    Err(e) => Ok(tool_err(format!("{e:#}"))),
                }
            }
            "task_status" => {
                if !user_policy.plugin_allowed("core", cfg) {
                    tracing::warn!(user_id = uid, tool = tool_name, "rbac denied: core plugin disabled");
                    return Ok(tool_err(format!(
                        "user '{uid}' is not allowed to use core task tools"
                    )));
                }
                let args: TaskStatusArgs = match parse_args(request.arguments) {
                    Ok(a) => a,
                    Err(e) => return Ok(CallToolResponse::Complete(e)),
                };
                match self
                    .queue
                    .get_task_status_for_user(&args.task_id, Some(uid))
                {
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
                if !user_policy.plugin_allowed("core", cfg) {
                    tracing::warn!(user_id = uid, tool = tool_name, "rbac denied: core plugin disabled");
                    return Ok(tool_err(format!(
                        "user '{uid}' is not allowed to use core task tools"
                    )));
                }
                let args: TaskListArgs = match parse_args(request.arguments) {
                    Ok(a) => a,
                    Err(e) => return Ok(CallToolResponse::Complete(e)),
                };
                match self
                    .queue
                    .list_tasks_for_user(args.limit, args.status.as_deref(), Some(uid))
                {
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
                if !user_policy.plugin_allowed("core", cfg) {
                    tracing::warn!(user_id = uid, tool = tool_name, "rbac denied: core plugin disabled");
                    return Ok(tool_err(format!(
                        "user '{uid}' is not allowed to use core task tools"
                    )));
                }
                let args: TaskCancelArgs = match parse_args(request.arguments) {
                    Ok(a) => a,
                    Err(e) => return Ok(CallToolResponse::Complete(e)),
                };
                match self.queue.cancel_task_for_user(&args.task_id, Some(uid)) {
                    Ok(cancelled) => Ok(json_text_ok(&json!({
                        "task_id": args.task_id,
                        "cancelled": cancelled
                    }))),
                    Err(e) => Ok(tool_err(format!("{e:#}"))),
                }
            }
            other if is_site_tool(other) => {
                if !user_policy.plugin_allowed("site", cfg) {
                    tracing::warn!(user_id = uid, tool = other, "rbac denied: site plugin not permitted");
                    return Ok(tool_err(format!(
                        "site plugin is not permitted for user '{uid}'"
                    )));
                }
                match execute_site_tool_for_user(&self.queue, other, request.arguments, user_policy)
                    .await
                {
                    Ok(val) => Ok(json_text_ok(&val)),
                    Err(e) => Ok(tool_err(format!("{e:#}"))),
                }
            }
            other if is_github_tool(other) => {
                if !user_policy.plugin_allowed("github", cfg) {
                    tracing::warn!(user_id = uid, tool = other, "rbac denied: github plugin not permitted");
                    return Ok(tool_err(format!(
                        "github plugin is not permitted for user '{uid}'"
                    )));
                }
                match self
                    .github
                    .execute_tool_for_user(&self.queue, other, request.arguments, user_policy)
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
                if !user_policy.plugin_allowed("custom", cfg) {
                    tracing::warn!(user_id = uid, tool = other, "rbac denied: custom tools not permitted");
                    return Ok(tool_err(format!(
                        "custom tools are not permitted for user '{uid}'"
                    )));
                }
                let effective_target = def
                    .target
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&cfg.policy.default_target);
                if !user_policy.target_allowed(effective_target) {
                    tracing::warn!(
                        user_id = uid,
                        tool = other,
                        target = effective_target,
                        "rbac denied: target not allowed"
                    );
                    return Ok(tool_err(format!(
                        "user '{uid}' is not allowed to access target '{effective_target}'"
                    )));
                }
                let cmd = match def.render_command(request.arguments.as_ref()) {
                    Ok(c) => c,
                    Err(e) => return Ok(tool_err(format!("{e:#}"))),
                };

                if def.run_async {
                    match self.queue.enqueue_trusted_as(
                        &def.name,
                        "mcp",
                        uid,
                        os_user,
                        user_cwds,
                        &cmd,
                        def.target.as_deref(),
                        def.cwd.as_deref(),
                        def.read_only,
                        def.timeout_secs,
                    ) {
                        Ok(task) => Ok(json_text_ok(&json!({
                            "task_id": task.id,
                            "user_id": task.user_id,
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
                        .run_trusted_sync_as(
                            &def.name,
                            "mcp",
                            uid,
                            os_user,
                            user_cwds,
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
        .layer(middleware::from_fn(request_id_middleware))
        .layer(CorsLayer::permissive())
}

async fn request_id_middleware(mut req: Request, next: Next) -> Response {
    let req_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .map(ToString::to_string)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    req.extensions_mut().insert(RequestId(req_id.clone()));

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let span = tracing::info_span!(
        "http_request",
        request_id = %req_id,
        method = %method,
        path = %path
    );

    let mut resp = next.run(req).instrument(span).await;
    if let Ok(hv) = HeaderValue::from_str(&req_id) {
        resp.headers_mut().insert("x-request-id", hv);
    }
    resp
}

async fn healthz() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "name": "mmcp",
        "version": env!("CARGO_PKG_VERSION")
    }))
}
