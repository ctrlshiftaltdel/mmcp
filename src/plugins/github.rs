use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use rmcp::model::{JsonObject, Tool, ToolAnnotations};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::config::{EffectiveUserPolicy, PolicyConfig, validate_os_user};
use crate::queue::TaskQueue;

pub const GITHUB_TOOL_NAMES: &[&str] = &[
    "gh_repo_info",
    "gh_pr_list",
    "gh_pr_ops",
    "gh_issue_ops",
    "gh_ci_status",
];

pub fn is_github_tool(name: &str) -> bool {
    GITHUB_TOOL_NAMES.contains(&name)
}

pub fn build_github_tools() -> Vec<Tool> {
    vec![
        Tool::new(
            "gh_repo_info",
            "Inspect repository metadata via GitHub CLI (`gh repo view`).",
            json_schema(json!({
                "type": "object",
                "properties": {
                    "repo": { "type": "string", "description": "Repository in owner/name format" }
                },
                "required": ["repo"]
            })),
        )
        .with_annotations(ToolAnnotations::new().read_only(true).destructive(false)),
        Tool::new(
            "gh_pr_list",
            "List pull requests for a repository via GitHub CLI (`gh pr list`).",
            json_schema(json!({
                "type": "object",
                "properties": {
                    "repo": { "type": "string", "description": "Repository in owner/name format" },
                    "state": { "type": "string", "enum": ["open", "closed", "merged", "all"], "default": "open", "description": "PR state filter" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 20, "description": "Maximum number of PRs (1..=100)" }
                },
                "required": ["repo"]
            })),
        )
        .with_annotations(ToolAnnotations::new().read_only(true).destructive(false)),
        Tool::new(
            "gh_pr_ops",
            "Perform pull request operations (view, comment, create, merge, close) via GitHub CLI.",
            json_schema(json!({
                "type": "object",
                "properties": {
                    "repo": { "type": "string", "description": "Repository in owner/name format" },
                    "action": { "type": "string", "enum": ["view", "comment", "create", "merge", "close"], "description": "PR operation" },
                    "number": { "type": "integer", "minimum": 1, "description": "PR number (required for view, comment, merge, close)" },
                    "title": { "type": "string", "description": "PR title (for create)" },
                    "body": { "type": "string", "description": "PR body or comment text" },
                    "base": { "type": "string", "description": "Base branch (for create)" },
                    "head": { "type": "string", "description": "Head branch (for create)" },
                    "merge_method": { "type": "string", "enum": ["merge", "squash", "rebase"], "description": "Merge strategy (for merge)" }
                },
                "required": ["repo", "action"]
            })),
        )
        .with_annotations(ToolAnnotations::new().read_only(false).destructive(true)),
        Tool::new(
            "gh_issue_ops",
            "Perform issue operations (list, view, create, comment, close) via GitHub CLI.",
            json_schema(json!({
                "type": "object",
                "properties": {
                    "repo": { "type": "string", "description": "Repository in owner/name format" },
                    "action": { "type": "string", "enum": ["list", "view", "create", "comment", "close"], "description": "Issue operation" },
                    "number": { "type": "integer", "minimum": 1, "description": "Issue number (required for view, comment, close)" },
                    "title": { "type": "string", "description": "Issue title (for create)" },
                    "body": { "type": "string", "description": "Issue body or comment text" },
                    "labels": { "type": "array", "items": { "type": "string" }, "description": "Labels to apply (for create or list)" },
                    "state": { "type": "string", "enum": ["open", "closed", "all"], "description": "Issue state filter (for list)" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 20, "description": "Maximum number of issues (for list)" }
                },
                "required": ["repo", "action"]
            })),
        )
        .with_annotations(ToolAnnotations::new().read_only(false).destructive(true)),
        Tool::new(
            "gh_ci_status",
            "Check GitHub Actions workflow runs or PR check statuses via GitHub CLI.",
            json_schema(json!({
                "type": "object",
                "properties": {
                    "repo": { "type": "string", "description": "Repository in owner/name format" },
                    "branch": { "type": "string", "description": "Optional branch filter for workflow runs" },
                    "pr_number": { "type": "integer", "minimum": 1, "description": "Optional PR number to inspect checks for" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 10, "description": "Maximum number of runs (default 10)" }
                },
                "required": ["repo"]
            })),
        )
        .with_annotations(ToolAnnotations::new().read_only(true).destructive(false)),
    ]
}

fn json_schema(val: Value) -> Arc<JsonObject> {
    match val {
        Value::Object(map) => Arc::new(map),
        _ => Arc::new(JsonObject::new()),
    }
}

/// Pure helper returning `(program, argv)` for running `gh`, wrapping with
/// `sudo -n -u <os_user> -H -- <gh_bin> <args...>` (no shell interpolation) when `os_user` is `Some`.
pub fn build_gh_invocation(
    gh_bin: &str,
    args: &[String],
    os_user: Option<&str>,
) -> Result<(String, Vec<String>)> {
    if let Some(u) = os_user {
        let safe_user = validate_os_user(u)?;
        let mut full = Vec::with_capacity(args.len() + 6);
        full.extend([
            "-n".to_string(),
            "-u".to_string(),
            safe_user.to_string(),
            "-H".to_string(),
            "--".to_string(),
            gh_bin.to_string(),
        ]);
        full.extend(args.iter().cloned());
        Ok(("sudo".to_string(), full))
    } else {
        Ok((gh_bin.to_string(), args.to_vec()))
    }
}

pub fn validate_repo_for_owners(
    repo: &str,
    allowed_owners: &[String],
    allowed_repos: &[String],
) -> Result<(String, String)> {
    let parts: Vec<&str> = repo.split('/').collect();
    if parts.len() != 2 {
        bail!("invalid repo '{repo}': expected 'owner/name' format");
    }
    let (owner, name) = (parts[0], parts[1]);
    let is_valid_seg = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    if !is_valid_seg(owner) || !is_valid_seg(name) {
        bail!(
            "invalid repo '{repo}': owner and name must match ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"
        );
    }

    if !allowed_owners.is_empty() {
        let allowed = allowed_owners
            .iter()
            .any(|o| o.eq_ignore_ascii_case(owner));
        if !allowed {
            bail!(
                "owner '{}' is not permitted by policy.github_allowed_owners ({:?})",
                owner,
                allowed_owners
            );
        }
    }

    if !allowed_repos.is_empty() {
        let allowed = allowed_repos.iter().any(|r| r.eq_ignore_ascii_case(repo));
        if !allowed {
            bail!(
                "repo '{}' is not permitted by policy.github_allowed_repos ({:?})",
                repo,
                allowed_repos
            );
        }
    }

    Ok((owner.to_string(), name.to_string()))
}

/// Validates `repo` matches `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$` and enforces
/// `policy.github_allowed_owners` (and `policy.github_allowed_repos` if set).
pub fn validate_repo(repo: &str, policy: &PolicyConfig) -> Result<(String, String)> {
    validate_repo_for_owners(repo, &policy.github_allowed_owners, &policy.github_allowed_repos)
}

#[derive(Debug, Deserialize)]
struct RepoInfoArgs {
    repo: String,
}

#[derive(Debug, Deserialize)]
struct PrListArgs {
    repo: String,
    #[serde(default = "default_open")]
    state: String,
    #[serde(default = "default_pr_limit")]
    limit: u32,
}

fn default_open() -> String {
    "open".to_string()
}

fn default_pr_limit() -> u32 {
    20
}

#[derive(Debug, Deserialize)]
struct PrOpsArgs {
    repo: String,
    action: String,
    #[serde(default)]
    number: Option<u64>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    base: Option<String>,
    #[serde(default)]
    head: Option<String>,
    #[serde(default)]
    merge_method: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IssueOpsArgs {
    repo: String,
    action: String,
    #[serde(default)]
    number: Option<u64>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    labels: Option<Vec<String>>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct CiStatusArgs {
    repo: String,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    pr_number: Option<u64>,
    #[serde(default = "default_ci_limit")]
    limit: u32,
}

fn default_ci_limit() -> u32 {
    10
}

#[derive(Debug, Clone)]
pub struct GithubPlugin {
    gh_bin: Option<String>,
}

impl Default for GithubPlugin {
    fn default() -> Self {
        Self::new(None)
    }
}

impl GithubPlugin {
    pub fn new(gh_bin: Option<String>) -> Self {
        Self { gh_bin }
    }

    fn resolve_bin(&self) -> String {
        if let Some(ref b) = self.gh_bin
            && !b.trim().is_empty()
        {
            return b.clone();
        }
        std::env::var("MMCP_GH_BIN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "gh".to_string())
    }

    pub async fn execute_tool(
        &self,
        queue: &TaskQueue,
        tool_name: &str,
        arguments: Option<JsonObject>,
    ) -> Result<Value> {
        let default_policy = queue.config().effective_user_policy("default");
        self.execute_tool_for_user(queue, tool_name, arguments, &default_policy)
            .await
    }

    pub async fn execute_tool_for_user(
        &self,
        queue: &TaskQueue,
        tool_name: &str,
        arguments: Option<JsonObject>,
        user_policy: &EffectiveUserPolicy,
    ) -> Result<Value> {
        let args_val = Value::Object(arguments.unwrap_or_default());
        let allowed_owners = &user_policy.github_allowed_owners;
        let allowed_repos = &queue.config().policy.github_allowed_repos;

        let (repo, gh_args): (String, Vec<String>) = match tool_name {
            "gh_repo_info" => {
                let a: RepoInfoArgs = serde_json::from_value(args_val)?;
                validate_repo_for_owners(&a.repo, allowed_owners, allowed_repos)?;
                let cmd_args = vec![
                    "repo".into(),
                    "view".into(),
                    a.repo.clone(),
                    "--json".into(),
                    "nameWithOwner,description,url,defaultBranchRef,isPrivate,stargazerCount,forkCount,updatedAt".into(),
                ];
                (a.repo, cmd_args)
            }
            "gh_pr_list" => {
                let a: PrListArgs = serde_json::from_value(args_val)?;
                validate_repo_for_owners(&a.repo, allowed_owners, allowed_repos)?;
                if !matches!(a.state.as_str(), "open" | "closed" | "merged" | "all") {
                    bail!(
                        "invalid state '{}': must be one of open, closed, merged, all",
                        a.state
                    );
                }
                let limit = a.limit.clamp(1, 100);
                let cmd_args = vec![
                    "pr".into(),
                    "list".into(),
                    "-R".into(),
                    a.repo.clone(),
                    "--state".into(),
                    a.state,
                    "--limit".into(),
                    limit.to_string(),
                    "--json".into(),
                    "number,title,state,author,headRefName,baseRefName,url,updatedAt".into(),
                ];
                (a.repo, cmd_args)
            }
            "gh_pr_ops" => {
                let a: PrOpsArgs = serde_json::from_value(args_val)?;
                validate_repo_for_owners(&a.repo, allowed_owners, allowed_repos)?;
                let mut cmd_args = vec!["pr".into()];
                match a.action.as_str() {
                    "view" => {
                        let num = a
                            .number
                            .ok_or_else(|| anyhow::anyhow!("'number' is required for pr view"))?;
                        cmd_args.extend([
                            "view".into(),
                            num.to_string(),
                            "-R".into(),
                            a.repo.clone(),
                            "--json".into(),
                            "number,title,body,state,author,headRefName,baseRefName,mergeable,url"
                                .into(),
                        ]);
                    }
                    "comment" => {
                        let num = a.number.ok_or_else(|| {
                            anyhow::anyhow!("'number' is required for pr comment")
                        })?;
                        let body = a.body.filter(|b| !b.is_empty()).ok_or_else(|| {
                            anyhow::anyhow!("'body' is required for pr comment")
                        })?;
                        cmd_args.extend([
                            "comment".into(),
                            num.to_string(),
                            "-R".into(),
                            a.repo.clone(),
                            "--body".into(),
                            body,
                        ]);
                    }
                    "create" => {
                        let title = a.title.filter(|t| !t.is_empty()).ok_or_else(|| {
                            anyhow::anyhow!("'title' is required for pr create")
                        })?;
                        cmd_args.extend([
                            "create".into(),
                            "-R".into(),
                            a.repo.clone(),
                            "--title".into(),
                            title,
                        ]);
                        if let Some(body) = a.body {
                            cmd_args.extend(["--body".into(), body]);
                        }
                        if let Some(base) = a.base {
                            cmd_args.extend(["--base".into(), base]);
                        }
                        if let Some(head) = a.head {
                            cmd_args.extend(["--head".into(), head]);
                        }
                    }
                    "merge" => {
                        let num = a
                            .number
                            .ok_or_else(|| anyhow::anyhow!("'number' is required for pr merge"))?;
                        cmd_args.extend([
                            "merge".into(),
                            num.to_string(),
                            "-R".into(),
                            a.repo.clone(),
                        ]);
                        match a.merge_method.as_deref().unwrap_or("merge") {
                            "merge" => cmd_args.push("--merge".into()),
                            "squash" => cmd_args.push("--squash".into()),
                            "rebase" => cmd_args.push("--rebase".into()),
                            other => bail!(
                                "invalid merge_method '{other}': must be merge, squash, or rebase"
                            ),
                        }
                    }
                    "close" => {
                        let num = a
                            .number
                            .ok_or_else(|| anyhow::anyhow!("'number' is required for pr close"))?;
                        cmd_args.extend([
                            "close".into(),
                            num.to_string(),
                            "-R".into(),
                            a.repo.clone(),
                        ]);
                        if let Some(body) = a.body
                            && !body.is_empty()
                        {
                            cmd_args.extend(["--comment".into(), body]);
                        }
                    }
                    other => bail!(
                        "invalid pr action '{other}': must be view, comment, create, merge, or close"
                    ),
                }
                (a.repo, cmd_args)
            }
            "gh_issue_ops" => {
                let a: IssueOpsArgs = serde_json::from_value(args_val)?;
                validate_repo_for_owners(&a.repo, allowed_owners, allowed_repos)?;
                let mut cmd_args = vec!["issue".into()];
                match a.action.as_str() {
                    "list" => {
                        let state = a.state.unwrap_or_else(|| "open".to_string());
                        if !matches!(state.as_str(), "open" | "closed" | "all") {
                            bail!("invalid issue state '{state}': must be open, closed, or all");
                        }
                        let limit = a.limit.unwrap_or(20).clamp(1, 100);
                        cmd_args.extend([
                            "list".into(),
                            "-R".into(),
                            a.repo.clone(),
                            "--state".into(),
                            state,
                            "--limit".into(),
                            limit.to_string(),
                            "--json".into(),
                            "number,title,state,author,labels,url,updatedAt".into(),
                        ]);
                        if let Some(labels) = a.labels {
                            for lbl in labels {
                                if !lbl.trim().is_empty() {
                                    cmd_args.extend(["--label".into(), lbl]);
                                }
                            }
                        }
                    }
                    "view" => {
                        let num = a.number.ok_or_else(|| {
                            anyhow::anyhow!("'number' is required for issue view")
                        })?;
                        cmd_args.extend([
                            "view".into(),
                            num.to_string(),
                            "-R".into(),
                            a.repo.clone(),
                            "--json".into(),
                            "number,title,body,state,author,labels,url,updatedAt".into(),
                        ]);
                    }
                    "create" => {
                        let title = a.title.filter(|t| !t.is_empty()).ok_or_else(|| {
                            anyhow::anyhow!("'title' is required for issue create")
                        })?;
                        cmd_args.extend([
                            "create".into(),
                            "-R".into(),
                            a.repo.clone(),
                            "--title".into(),
                            title,
                        ]);
                        if let Some(body) = a.body {
                            cmd_args.extend(["--body".into(), body]);
                        }
                        if let Some(labels) = a.labels {
                            for lbl in labels {
                                if !lbl.trim().is_empty() {
                                    cmd_args.extend(["--label".into(), lbl]);
                                }
                            }
                        }
                    }
                    "comment" => {
                        let num = a.number.ok_or_else(|| {
                            anyhow::anyhow!("'number' is required for issue comment")
                        })?;
                        let body = a.body.filter(|b| !b.is_empty()).ok_or_else(|| {
                            anyhow::anyhow!("'body' is required for issue comment")
                        })?;
                        cmd_args.extend([
                            "comment".into(),
                            num.to_string(),
                            "-R".into(),
                            a.repo.clone(),
                            "--body".into(),
                            body,
                        ]);
                    }
                    "close" => {
                        let num = a.number.ok_or_else(|| {
                            anyhow::anyhow!("'number' is required for issue close")
                        })?;
                        cmd_args.extend([
                            "close".into(),
                            num.to_string(),
                            "-R".into(),
                            a.repo.clone(),
                        ]);
                        if let Some(body) = a.body
                            && !body.is_empty()
                        {
                            cmd_args.extend(["--comment".into(), body]);
                        }
                    }
                    other => bail!(
                        "invalid issue action '{other}': must be list, view, create, comment, or close"
                    ),
                }
                (a.repo, cmd_args)
            }
            "gh_ci_status" => {
                let a: CiStatusArgs = serde_json::from_value(args_val)?;
                validate_repo_for_owners(&a.repo, allowed_owners, allowed_repos)?;
                let cmd_args = if let Some(pr_num) = a.pr_number {
                    vec![
                        "pr".into(),
                        "checks".into(),
                        pr_num.to_string(),
                        "-R".into(),
                        a.repo.clone(),
                    ]
                } else {
                    let limit = a.limit.clamp(1, 100);
                    let mut v = vec![
                        "run".into(),
                        "list".into(),
                        "-R".into(),
                        a.repo.clone(),
                        "--limit".into(),
                        limit.to_string(),
                        "--json".into(),
                        "databaseId,displayTitle,status,conclusion,headBranch,event,url,createdAt"
                            .into(),
                    ];
                    if let Some(branch) = a.branch
                        && !branch.trim().is_empty()
                    {
                        v.extend(["--branch".into(), branch]);
                    }
                    v
                };
                (a.repo, cmd_args)
            }
            other => bail!("unknown github tool '{other}'"),
        };

        self.run_gh(
            queue,
            tool_name,
            &user_policy.user_id,
            user_policy.os_user.as_deref(),
            &repo,
            &gh_args,
        )
        .await
    }

    async fn run_gh(
        &self,
        queue: &TaskQueue,
        tool_name: &str,
        user_id: &str,
        os_user: Option<&str>,
        repo: &str,
        args: &[String],
    ) -> Result<Value> {
        let gh_bin = self.resolve_bin();
        let (program, exec_args) = build_gh_invocation(&gh_bin, args, os_user)?;
        let timeout = Duration::from_secs(queue.config().server.default_timeout_secs.max(10));
        let started = Instant::now();

        let mut cmd = Command::new(&program);
        cmd.args(&exec_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn GitHub CLI '{program}'"))?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let stdout_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(mut out) = stdout_pipe {
                let _ = out.read_to_end(&mut buf).await;
            }
            String::from_utf8_lossy(&buf).into_owned()
        });

        let stderr_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(mut err) = stderr_pipe {
                let _ = err.read_to_end(&mut buf).await;
            }
            String::from_utf8_lossy(&buf).into_owned()
        });

        let (exit_code, timed_out) = match tokio::time::timeout(timeout, child.wait()).await {
            Ok(Ok(st)) => (st.code(), false),
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                (None, true)
            }
        };

        let raw_stdout = stdout_task.await.unwrap_or_default();
        let raw_stderr = stderr_task.await.unwrap_or_default();
        let duration_ms = started.elapsed().as_millis() as i64;

        let stdout = queue.policy().sanitize_and_truncate(&raw_stdout);
        let stderr = queue.policy().sanitize_and_truncate(&raw_stderr);

        let err_summary = if timed_out {
            Some("gh command timed out".to_string())
        } else if exit_code != Some(0) {
            let s = stderr.trim();
            if s.is_empty() {
                Some(format!("gh exited with code {exit_code:?}"))
            } else {
                Some(s.to_string())
            }
        } else {
            None
        };

        let args_str = serde_json::json!({
            "repo": repo,
            "args": args,
        })
        .to_string();
        let _ = queue.record_audit_detailed(
            "mcp",
            user_id,
            os_user,
            tool_name,
            &args_str,
            err_summary.as_deref(),
            None,
            "github",
            exit_code,
            duration_ms,
        );

        let data = serde_json::from_str::<Value>(&stdout).ok();

        Ok(json!({
            "repo": repo,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "duration_ms": duration_ms,
            "data": data,
            "stdout": stdout,
            "stderr": stderr,
        }))
    }
}
