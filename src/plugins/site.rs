use std::sync::Arc;

use anyhow::{Result, bail};
use rmcp::model::{JsonObject, Tool, ToolAnnotations};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::config::{EffectiveUserPolicy, SiteConfig, SiteKind};
use crate::queue::TaskQueue;
use crate::targets::shell_single_quote;

pub const SITE_TOOL_NAMES: &[&str] = &[
    "site_list",
    "site_status",
    "site_logs",
    "site_control",
    "site_deploy",
];

pub fn is_site_tool(name: &str) -> bool {
    SITE_TOOL_NAMES.contains(&name)
}

pub fn build_site_tools() -> Vec<Tool> {
    vec![
        Tool::new(
            "site_list",
            "List configured declarative sites with their target, kind, service, health URL, and deploy capability.",
            json_schema(json!({
                "type": "object",
                "properties": {}
            })),
        )
        .with_annotations(ToolAnnotations::new().read_only(true).destructive(false)),
        Tool::new(
            "site_status",
            "Check the service status of a configured site and optionally probe its health_url.",
            json_schema(json!({
                "type": "object",
                "properties": {
                    "site": { "type": "string", "description": "Configured site name" }
                },
                "required": ["site"]
            })),
        )
        .with_annotations(ToolAnnotations::new().read_only(true).destructive(false)),
        Tool::new(
            "site_logs",
            "Fetch recent logs for a configured site (journalctl, docker logs, docker compose logs, or custom logs_cmd).",
            json_schema(json!({
                "type": "object",
                "properties": {
                    "site": { "type": "string", "description": "Configured site name" },
                    "lines": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50, "description": "Number of log lines (1..=500)" },
                    "since": { "type": "string", "description": "Optional relative or timestamp filter (e.g. '10m', '1 hour ago', '2026-01-01 00:00:00')" }
                },
                "required": ["site"]
            })),
        )
        .with_annotations(ToolAnnotations::new().read_only(true).destructive(false)),
        Tool::new(
            "site_control",
            "Control a configured site service (start, stop, restart, reload). Runs validate_before_reload before reloading if configured.",
            json_schema(json!({
                "type": "object",
                "properties": {
                    "site": { "type": "string", "description": "Configured site name" },
                    "action": { "type": "string", "enum": ["start", "stop", "restart", "reload"], "description": "Service control action" }
                },
                "required": ["site", "action"]
            })),
        )
        .with_annotations(ToolAnnotations::new().read_only(false).destructive(true)),
        Tool::new(
            "site_deploy",
            "Run the configured deploy_cmd for a site (asynchronously via SQLite queue by default).",
            json_schema(json!({
                "type": "object",
                "properties": {
                    "site": { "type": "string", "description": "Configured site name" },
                    "async_mode": { "type": "boolean", "default": true, "description": "If true, enqueue in SQLite task queue and return task_id" }
                },
                "required": ["site"]
            })),
        )
        .with_annotations(ToolAnnotations::new().read_only(false).destructive(true)),
    ]
}

fn json_schema(val: Value) -> Arc<JsonObject> {
    match val {
        Value::Object(map) => Arc::new(map),
        _ => Arc::new(JsonObject::new()),
    }
}

// --- Strict Input Validators ---

pub fn validate_service_name(name: &str) -> Result<&str> {
    if name.is_empty() || name.len() > 128 {
        bail!("invalid service name '{name}': must be 1..=128 characters");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@' | b'-'))
    {
        bail!(
            "invalid service name '{name}': only [A-Za-z0-9_.@-] characters are allowed"
        );
    }
    Ok(name)
}

pub fn validate_lines(lines: Option<u32>) -> Result<u32> {
    let n = lines.unwrap_or(50);
    if !(1..=500).contains(&n) {
        bail!("invalid lines '{n}': must be between 1 and 500");
    }
    Ok(n)
}

pub fn validate_since(since: &str) -> Result<&str> {
    let trimmed = since.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        bail!("invalid since filter: must be 1..=64 characters");
    }
    if !trimmed.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'_' | b'.' | b':' | b'+' | b'-' | b' ' | b'T' | b'Z')
    }) {
        bail!("invalid since filter '{trimmed}': contains disallowed characters");
    }
    Ok(trimmed)
}

pub fn validate_action(action: &str) -> Result<&str> {
    match action {
        "start" | "stop" | "restart" | "reload" => Ok(action),
        other => bail!("invalid action '{other}': must be one of start, stop, restart, reload"),
    }
}

pub fn validate_health_url(url: &str) -> Result<&str> {
    let parsed = Url::parse(url).map_err(|e| anyhow::anyhow!("invalid health_url '{url}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!("invalid health_url '{url}': scheme must be http or https");
    }
    Ok(url)
}

fn sudo_prefix(use_sudo: bool) -> &'static str {
    if use_sudo { "sudo -n " } else { "" }
}

fn require_service(site: &SiteConfig) -> Result<&str> {
    let svc = site
        .service
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("site is missing required 'service' field"))?;
    validate_service_name(svc)
}

// --- Pure Command Builders ---

pub fn build_status_command(site: &SiteConfig) -> Result<String> {
    if let Some(ref cmd) = site.status_cmd
        && !cmd.trim().is_empty()
    {
        return Ok(cmd.clone());
    }

    match site.kind {
        SiteKind::Systemd => {
            let svc = require_service(site)?;
            let sudo = sudo_prefix(site.use_sudo);
            Ok(format!(
                "{sudo}systemctl is-active {svc} || true; {sudo}systemctl status {svc} --no-pager -n 5"
            ))
        }
        SiteKind::Docker => {
            let svc = require_service(site)?;
            Ok(format!(
                "docker inspect --format '{{{{.Name}}}} status={{{{.State.Status}}}} health={{{{if .State.Health}}}}{{{{.State.Health.Status}}}}{{{{else}}}}none{{{{end}}}}' {svc}"
            ))
        }
        SiteKind::DockerCompose => {
            if let Some(ref svc) = site.service {
                let svc = validate_service_name(svc)?;
                Ok(format!("docker compose ps {svc}"))
            } else {
                Ok("docker compose ps".to_string())
            }
        }
        SiteKind::Custom => {
            bail!("custom site requires 'status_cmd' to be configured")
        }
    }
}

pub fn build_health_command(health_url: &str) -> Result<String> {
    let url = validate_health_url(health_url)?;
    let quoted = shell_single_quote(url);
    Ok(format!(
        "curl -sS -o /dev/null -w \"http_code=%{{http_code}} time_total=%{{time_total}}s\" --max-time 10 {quoted}"
    ))
}

pub fn build_logs_command(site: &SiteConfig, lines: u32, since: Option<&str>) -> Result<String> {
    let lines = validate_lines(Some(lines))?;
    let safe_since = match since {
        Some(s) => Some(validate_since(s)?),
        None => None,
    };

    if let Some(ref cmd) = site.logs_cmd
        && !cmd.trim().is_empty()
    {
        return Ok(cmd.clone());
    }

    match site.kind {
        SiteKind::Systemd => {
            let svc = require_service(site)?;
            let sudo = sudo_prefix(site.use_sudo);
            let mut cmd = format!("{sudo}journalctl -u {svc} -n {lines} --no-pager");
            if let Some(s) = safe_since {
                cmd.push_str(&format!(" --since {}", shell_single_quote(s)));
            }
            Ok(cmd)
        }
        SiteKind::Docker => {
            let svc = require_service(site)?;
            let mut cmd = format!("docker logs --tail {lines}");
            if let Some(s) = safe_since {
                cmd.push_str(&format!(" --since {}", shell_single_quote(s)));
            }
            cmd.push_str(&format!(" {svc}"));
            Ok(cmd)
        }
        SiteKind::DockerCompose => {
            let mut cmd = format!("docker compose logs --tail {lines} --no-color");
            if let Some(s) = safe_since {
                cmd.push_str(&format!(" --since {}", shell_single_quote(s)));
            }
            if let Some(ref svc) = site.service {
                let svc = validate_service_name(svc)?;
                cmd.push_str(&format!(" {svc}"));
            }
            Ok(cmd)
        }
        SiteKind::Custom => {
            bail!("custom site requires 'logs_cmd' to be configured")
        }
    }
}

pub fn build_validate_before_reload_command(site: &SiteConfig) -> Option<String> {
    let raw = site.validate_before_reload.as_deref()?.trim();
    if raw.is_empty() {
        return None;
    }
    if site.use_sudo && !raw.starts_with("sudo ") && raw != "sudo" {
        Some(format!("sudo -n {raw}"))
    } else {
        Some(raw.to_string())
    }
}

pub fn build_control_command(site: &SiteConfig, action: &str) -> Result<String> {
    let action = validate_action(action)?;

    let custom_override = match action {
        "start" => site.start_cmd.as_deref(),
        "stop" => site.stop_cmd.as_deref(),
        "restart" => site.restart_cmd.as_deref(),
        "reload" => site.reload_cmd.as_deref(),
        _ => None,
    };
    if let Some(cmd) = custom_override
        && !cmd.trim().is_empty()
    {
        return Ok(cmd.to_string());
    }

    match site.kind {
        SiteKind::Systemd => {
            let svc = require_service(site)?;
            let sudo = sudo_prefix(site.use_sudo);
            Ok(format!("{sudo}systemctl {action} {svc}"))
        }
        SiteKind::Docker => {
            let svc = require_service(site)?;
            let docker_action = match action {
                "reload" => "restart",
                other => other,
            };
            Ok(format!("docker {docker_action} {svc}"))
        }
        SiteKind::DockerCompose => {
            let compose_action = match action {
                "start" => "up -d",
                "stop" => "stop",
                "restart" | "reload" => "restart",
                _ => "restart",
            };
            if let Some(ref svc) = site.service {
                let svc = validate_service_name(svc)?;
                Ok(format!("docker compose {compose_action} {svc}"))
            } else {
                Ok(format!("docker compose {compose_action}"))
            }
        }
        SiteKind::Custom => {
            bail!("custom site requires '{action}_cmd' to be configured")
        }
    }
}

// --- Tool Execution ---

#[derive(Debug, Serialize)]
struct SiteSummary {
    name: String,
    target: String,
    kind: SiteKind,
    service: Option<String>,
    health_url: Option<String>,
    has_deploy_cmd: bool,
}

#[derive(Debug, Deserialize)]
struct SiteNameArgs {
    site: String,
}

#[derive(Debug, Deserialize)]
struct SiteLogsArgs {
    site: String,
    #[serde(default)]
    lines: Option<u32>,
    #[serde(default)]
    since: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SiteControlArgs {
    site: String,
    action: String,
}

#[derive(Debug, Deserialize)]
struct SiteDeployArgs {
    site: String,
    #[serde(default = "default_true")]
    async_mode: bool,
}

fn default_true() -> bool {
    true
}

fn lookup_site<'a>(queue: &'a TaskQueue, name: &str) -> Result<&'a SiteConfig> {
    queue
        .config()
        .sites
        .get(name)
        .ok_or_else(|| anyhow::anyhow!("unknown site '{name}'"))
}

pub async fn execute_site_tool(
    queue: &TaskQueue,
    tool_name: &str,
    arguments: Option<JsonObject>,
) -> Result<Value> {
    let default_policy = queue.config().effective_user_policy("default");
    execute_site_tool_for_user(queue, tool_name, arguments, &default_policy).await
}

pub async fn execute_site_tool_for_user(
    queue: &TaskQueue,
    tool_name: &str,
    arguments: Option<JsonObject>,
    user_policy: &EffectiveUserPolicy,
) -> Result<Value> {
    let args_val = Value::Object(arguments.unwrap_or_default());
    let uid = &user_policy.user_id;
    let os_user = user_policy.os_user.as_deref();
    let user_cwds = user_policy.allowed_cwds.as_deref();

    match tool_name {
        "site_list" => {
            let sites: Vec<SiteSummary> = queue
                .config()
                .sites
                .iter()
                .filter(|(name, cfg)| {
                    user_policy.site_allowed(name) && user_policy.target_allowed(&cfg.target)
                })
                .map(|(name, cfg)| SiteSummary {
                    name: name.clone(),
                    target: cfg.target.clone(),
                    kind: cfg.kind.clone(),
                    service: cfg.service.clone(),
                    health_url: cfg.health_url.clone(),
                    has_deploy_cmd: cfg
                        .deploy_cmd
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty()),
                })
                .collect();
            Ok(json!({ "sites": sites }))
        }
        "site_status" => {
            let args: SiteNameArgs = serde_json::from_value(args_val)?;
            if !user_policy.site_allowed(&args.site) {
                bail!("user '{uid}' is not allowed to access site '{}'", args.site);
            }
            let site = lookup_site(queue, &args.site)?;
            if !user_policy.target_allowed(&site.target) {
                bail!(
                    "user '{uid}' is not allowed to access target '{}'",
                    site.target
                );
            }
            let status_cmd = build_status_command(site)?;
            let status_res = queue
                .run_trusted_sync_as(
                    "site_status",
                    "mcp",
                    uid,
                    os_user,
                    user_cwds,
                    &status_cmd,
                    Some(&site.target),
                    site.cwd.as_deref(),
                    true,
                    None,
                )
                .await?;

            let health = if let Some(ref url) = site.health_url {
                let health_cmd = build_health_command(url)?;
                let health_res = queue
                    .run_trusted_sync_as(
                        "site_status",
                        "mcp",
                        uid,
                        os_user,
                        user_cwds,
                        &health_cmd,
                        Some(&site.target),
                        site.cwd.as_deref(),
                        true,
                        Some(15),
                    )
                    .await?;
                Some(json!({
                    "url": url,
                    "exit_code": health_res.exit_code,
                    "output": health_res.stdout.trim(),
                    "stderr": health_res.stderr.trim(),
                    "duration_ms": health_res.duration_ms,
                }))
            } else {
                None
            };

            Ok(json!({
                "site": args.site,
                "target": status_res.target,
                "cwd": status_res.cwd,
                "exit_code": status_res.exit_code,
                "duration_ms": status_res.duration_ms,
                "stdout": status_res.stdout,
                "stderr": status_res.stderr,
                "health": health,
            }))
        }
        "site_logs" => {
            let args: SiteLogsArgs = serde_json::from_value(args_val)?;
            if !user_policy.site_allowed(&args.site) {
                bail!("user '{uid}' is not allowed to access site '{}'", args.site);
            }
            let site = lookup_site(queue, &args.site)?;
            if !user_policy.target_allowed(&site.target) {
                bail!(
                    "user '{uid}' is not allowed to access target '{}'",
                    site.target
                );
            }
            let lines = validate_lines(args.lines)?;
            let cmd = build_logs_command(site, lines, args.since.as_deref())?;
            let res = queue
                .run_trusted_sync_as(
                    "site_logs",
                    "mcp",
                    uid,
                    os_user,
                    user_cwds,
                    &cmd,
                    Some(&site.target),
                    site.cwd.as_deref(),
                    true,
                    None,
                )
                .await?;

            Ok(json!({
                "site": args.site,
                "lines": lines,
                "target": res.target,
                "exit_code": res.exit_code,
                "duration_ms": res.duration_ms,
                "stdout": res.stdout,
                "stderr": res.stderr,
            }))
        }
        "site_control" => {
            let args: SiteControlArgs = serde_json::from_value(args_val)?;
            if !user_policy.site_allowed(&args.site) {
                bail!("user '{uid}' is not allowed to access site '{}'", args.site);
            }
            let action = validate_action(&args.action)?;
            let site = lookup_site(queue, &args.site)?;
            if !user_policy.target_allowed(&site.target) {
                bail!(
                    "user '{uid}' is not allowed to access target '{}'",
                    site.target
                );
            }

            let mut validation_result = None;
            if action == "reload"
                && let Some(val_cmd) = build_validate_before_reload_command(site)
            {
                let vres = queue
                    .run_trusted_sync_as(
                        "site_control",
                        "mcp",
                        uid,
                        os_user,
                        user_cwds,
                        &val_cmd,
                        Some(&site.target),
                        site.cwd.as_deref(),
                        false,
                        None,
                    )
                    .await?;
                let passed = vres.exit_code == Some(0) && !vres.timed_out && !vres.cancelled;
                validation_result = Some(json!({
                    "command": val_cmd,
                    "passed": passed,
                    "exit_code": vres.exit_code,
                    "stdout": vres.stdout,
                    "stderr": vres.stderr,
                }));
                if !passed {
                    bail!(
                        "validate_before_reload failed (exit_code={:?}); reload aborted. stderr: {}",
                        vres.exit_code,
                        vres.stderr.trim()
                    );
                }
            }

            let cmd = build_control_command(site, action)?;
            let res = queue
                .run_trusted_sync_as(
                    "site_control",
                    "mcp",
                    uid,
                    os_user,
                    user_cwds,
                    &cmd,
                    Some(&site.target),
                    site.cwd.as_deref(),
                    false,
                    None,
                )
                .await?;

            Ok(json!({
                "site": args.site,
                "action": action,
                "target": res.target,
                "exit_code": res.exit_code,
                "duration_ms": res.duration_ms,
                "stdout": res.stdout,
                "stderr": res.stderr,
                "validation": validation_result,
            }))
        }
        "site_deploy" => {
            let args: SiteDeployArgs = serde_json::from_value(args_val)?;
            if !user_policy.site_allowed(&args.site) {
                bail!("user '{uid}' is not allowed to access site '{}'", args.site);
            }
            let site = lookup_site(queue, &args.site)?;
            if !user_policy.target_allowed(&site.target) {
                bail!(
                    "user '{uid}' is not allowed to access target '{}'",
                    site.target
                );
            }
            let deploy_cmd = site
                .deploy_cmd
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!("site '{}' does not have 'deploy_cmd' configured", args.site)
                })?;

            if args.async_mode {
                let task = queue.enqueue_trusted_as(
                    "site_deploy",
                    "mcp",
                    uid,
                    os_user,
                    user_cwds,
                    deploy_cmd,
                    Some(&site.target),
                    site.cwd.as_deref(),
                    false,
                    None,
                )?;
                Ok(json!({
                    "site": args.site,
                    "async_mode": true,
                    "task_id": task.id,
                    "status": task.status,
                    "target": task.target,
                    "cwd": task.cwd,
                    "created_at": task.created_at,
                }))
            } else {
                let res = queue
                    .run_trusted_sync_as(
                        "site_deploy",
                        "mcp",
                        uid,
                        os_user,
                        user_cwds,
                        deploy_cmd,
                        Some(&site.target),
                        site.cwd.as_deref(),
                        false,
                        None,
                    )
                    .await?;
                Ok(json!({
                    "site": args.site,
                    "async_mode": false,
                    "target": res.target,
                    "exit_code": res.exit_code,
                    "timed_out": res.timed_out,
                    "duration_ms": res.duration_ms,
                    "stdout": res.stdout,
                    "stderr": res.stderr,
                }))
            }
        }
        other => bail!("unknown site tool '{other}'"),
    }
}
