use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use uuid::Uuid;

use crate::config::AppConfig;
use crate::db::{AuditLogEntry, Database, TaskRecord};
use crate::policy::{PolicyEngine, truncate_bytes_head_tail, truncate_head_tail};
use crate::targets::{resolve_target, run_target_command};

tokio::task_local! {
    pub static CURRENT_REQUEST_ID: Option<String>;
}

pub fn current_request_id() -> Option<String> {
    CURRENT_REQUEST_ID.try_with(Clone::clone).ok().flatten()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSyncResult {
    pub target: String,
    pub cwd: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub duration_ms: i64,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Clone)]
pub struct TaskQueue {
    db: Database,
    config: Arc<AppConfig>,
    policy: Arc<PolicyEngine>,
    /// Per-(target, cwd) write serialization locks.
    write_locks: Arc<Mutex<HashMap<(String, String), Arc<AsyncMutex<()>>>>>,
    /// Active task cancellation senders keyed by task_id.
    active_cancels: Arc<Mutex<HashMap<String, watch::Sender<bool>>>>,
    /// Wakeup signal for background worker loop.
    notify: Arc<Notify>,
}

impl TaskQueue {
    pub fn new(db: Database, config: Arc<AppConfig>, policy: Arc<PolicyEngine>) -> Self {
        Self {
            db,
            config,
            policy,
            write_locks: Arc::new(Mutex::new(HashMap::new())),
            active_cancels: Arc::new(Mutex::new(HashMap::new())),
            notify: Arc::new(Notify::new()),
        }
    }

    pub fn db(&self) -> &Database {
        &self.db
    }

    pub fn policy(&self) -> &PolicyEngine {
        &self.policy
    }

    pub fn config(&self) -> &AppConfig {
        &self.config
    }

    fn get_write_lock(&self, target: &str, cwd: &str) -> Arc<AsyncMutex<()>> {
        let mut locks = self.write_locks.lock().expect("write_locks mutex poisoned");
        locks
            .entry((target.to_string(), cwd.to_string()))
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    /// Executes a command synchronously with policy checks, secret redaction, truncation,
    /// per-`(target, cwd)` write lock (bypassed when `read_only = true`), and audit logging.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_sync(
        &self,
        tool: &str,
        client: &str,
        command: &str,
        target: Option<&str>,
        cwd: Option<&str>,
        read_only: bool,
        timeout_secs: Option<u64>,
        is_raw_shell: bool,
    ) -> Result<RunSyncResult> {
        self.run_sync_as(
            tool,
            client,
            "default",
            None,
            None,
            self.policy.allow_raw_shell,
            command,
            target,
            cwd,
            read_only,
            timeout_secs,
            is_raw_shell,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_sync_as(
        &self,
        tool: &str,
        client: &str,
        user_id: &str,
        os_user: Option<&str>,
        user_allowed_cwds: Option<&[String]>,
        allow_raw_shell: bool,
        command: &str,
        target: Option<&str>,
        cwd: Option<&str>,
        read_only: bool,
        timeout_secs: Option<u64>,
        is_raw_shell: bool,
    ) -> Result<RunSyncResult> {
        let (target_name, target_cfg, effective_cwd) = resolve_target(
            &self.config.targets,
            &self.config.policy.default_target,
            target,
            cwd,
        )?;

        self.policy.check_shell_command_with_overrides(
            command,
            &effective_cwd,
            target_cfg,
            is_raw_shell,
            allow_raw_shell,
            user_allowed_cwds,
        )?;

        let timeout = Duration::from_secs(
            timeout_secs
                .filter(|&t| t > 0)
                .unwrap_or(self.config.server.default_timeout_secs),
        );

        let _guard = if read_only {
            None
        } else {
            let lock = self.get_write_lock(&target_name, &effective_cwd);
            let wait_start = Instant::now();
            let guard = lock.lock_owned().await;
            let lock_wait_ms = wait_start.elapsed().as_millis() as i64;
            if lock_wait_ms >= 50 {
                tracing::info!(
                    target = %target_name,
                    cwd = %effective_cwd,
                    tool,
                    user_id,
                    lock_wait_ms,
                    "waited for per-(target, cwd) write lock"
                );
            } else {
                tracing::debug!(
                    target = %target_name,
                    cwd = %effective_cwd,
                    tool,
                    user_id,
                    lock_wait_ms,
                    "acquired per-(target, cwd) write lock"
                );
            }
            Some(guard)
        };

        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let output = run_target_command(
            target_cfg,
            command,
            &effective_cwd,
            timeout,
            cancel_rx,
            os_user,
            |_| {},
        )
        .await?;

        let stdout = self.policy.sanitize_and_truncate(&output.stdout);
        let stderr = self.policy.sanitize_and_truncate(&output.stderr);

        let err_summary = if output.timed_out {
            Some(format!("timed out after {}s", timeout.as_secs()))
        } else if output.cancelled {
            Some("cancelled".to_string())
        } else if output.exit_code != Some(0) {
            let s = stderr.trim();
            if s.is_empty() {
                Some(format!("exited with code {:?}", output.exit_code))
            } else {
                Some(s.to_string())
            }
        } else {
            None
        };

        let args_json = serde_json::json!({
            "command": command,
            "target": target_name,
            "cwd": effective_cwd,
            "read_only": read_only,
        });
        let _ = self.record_audit_detailed(
            client,
            user_id,
            os_user,
            tool,
            &args_json.to_string(),
            err_summary.as_deref(),
            None,
            &target_name,
            output.exit_code,
            output.duration_ms,
        );

        Ok(RunSyncResult {
            target: target_name,
            cwd: effective_cwd,
            exit_code: output.exit_code,
            timed_out: output.timed_out,
            cancelled: output.cancelled,
            duration_ms: output.duration_ms,
            stdout,
            stderr,
        })
    }

    /// Enqueues a command into SQLite for background execution.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &self,
        tool: &str,
        client: &str,
        command: &str,
        target: Option<&str>,
        cwd: Option<&str>,
        read_only: bool,
        timeout_secs: Option<u64>,
        is_raw_shell: bool,
    ) -> Result<TaskRecord> {
        self.enqueue_as(
            tool,
            client,
            "default",
            None,
            None,
            self.policy.allow_raw_shell,
            command,
            target,
            cwd,
            read_only,
            timeout_secs,
            is_raw_shell,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_as(
        &self,
        tool: &str,
        client: &str,
        user_id: &str,
        os_user: Option<&str>,
        user_allowed_cwds: Option<&[String]>,
        allow_raw_shell: bool,
        command: &str,
        target: Option<&str>,
        cwd: Option<&str>,
        read_only: bool,
        timeout_secs: Option<u64>,
        is_raw_shell: bool,
    ) -> Result<TaskRecord> {
        let (target_name, target_cfg, effective_cwd) = resolve_target(
            &self.config.targets,
            &self.config.policy.default_target,
            target,
            cwd,
        )?;

        self.policy.check_shell_command_with_overrides(
            command,
            &effective_cwd,
            target_cfg,
            is_raw_shell,
            allow_raw_shell,
            user_allowed_cwds,
        )?;

        let task_id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let effective_timeout = timeout_secs
            .filter(|&t| t > 0)
            .unwrap_or(self.config.server.default_timeout_secs);

        let task = TaskRecord {
            id: task_id,
            user_id: user_id.to_string(),
            os_user: os_user.map(ToString::to_string),
            tool: tool.to_string(),
            target: target_name.clone(),
            cwd: effective_cwd,
            read_only,
            timeout_secs: effective_timeout,
            status: "queued".to_string(),
            command: command.to_string(),
            stdout_tail: None,
            stderr_tail: None,
            full_output: None,
            exit_code: None,
            error_message: None,
            created_at: now,
            started_at: None,
            finished_at: None,
            pid: None,
        };

        self.db.insert_task(&task)?;

        let args_json = serde_json::json!({
            "task_id": task.id,
            "command": command,
            "target": target_name,
            "cwd": task.cwd,
            "read_only": read_only,
        });
        let _ = self.record_audit_detailed(
            client,
            user_id,
            os_user,
            tool,
            &args_json.to_string(),
            None,
            None,
            &target_name,
            None,
            0,
        );

        self.notify.notify_one();
        Ok(task)
    }

    /// Trusted internal sync execution for declarative plugins (`site_*`, `tools.d/*.yaml`).
    #[allow(clippy::too_many_arguments)]
    pub async fn run_trusted_sync(
        &self,
        tool: &str,
        client: &str,
        command: &str,
        target: Option<&str>,
        cwd: Option<&str>,
        read_only: bool,
        timeout_secs: Option<u64>,
    ) -> Result<RunSyncResult> {
        self.run_trusted_sync_as(
            tool,
            client,
            "default",
            None,
            None,
            command,
            target,
            cwd,
            read_only,
            timeout_secs,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_trusted_sync_as(
        &self,
        tool: &str,
        client: &str,
        user_id: &str,
        os_user: Option<&str>,
        user_allowed_cwds: Option<&[String]>,
        command: &str,
        target: Option<&str>,
        cwd: Option<&str>,
        read_only: bool,
        timeout_secs: Option<u64>,
    ) -> Result<RunSyncResult> {
        self.run_sync_as(
            tool,
            client,
            user_id,
            os_user,
            user_allowed_cwds,
            true,
            command,
            target,
            cwd,
            read_only,
            timeout_secs,
            false,
        )
        .await
    }

    /// Trusted internal async enqueue for declarative plugins (`site_deploy`, `tools.d/*.yaml`).
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_trusted(
        &self,
        tool: &str,
        client: &str,
        command: &str,
        target: Option<&str>,
        cwd: Option<&str>,
        read_only: bool,
        timeout_secs: Option<u64>,
    ) -> Result<TaskRecord> {
        self.enqueue_trusted_as(
            tool,
            client,
            "default",
            None,
            None,
            command,
            target,
            cwd,
            read_only,
            timeout_secs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_trusted_as(
        &self,
        tool: &str,
        client: &str,
        user_id: &str,
        os_user: Option<&str>,
        user_allowed_cwds: Option<&[String]>,
        command: &str,
        target: Option<&str>,
        cwd: Option<&str>,
        read_only: bool,
        timeout_secs: Option<u64>,
    ) -> Result<TaskRecord> {
        self.enqueue_as(
            tool,
            client,
            user_id,
            os_user,
            user_allowed_cwds,
            true,
            command,
            target,
            cwd,
            read_only,
            timeout_secs,
            false,
        )
    }

    pub fn get_task_status(&self, task_id: &str) -> Result<Option<TaskRecord>> {
        self.db.get_task(task_id)
    }

    pub fn get_task_status_for_user(
        &self,
        task_id: &str,
        user_id: Option<&str>,
    ) -> Result<Option<TaskRecord>> {
        self.db.get_task_for_user(task_id, user_id)
    }

    pub fn list_tasks(&self, limit: usize, status: Option<&str>) -> Result<Vec<TaskRecord>> {
        self.db.list_tasks(limit.clamp(1, 200), status)
    }

    pub fn list_tasks_for_user(
        &self,
        limit: usize,
        status: Option<&str>,
        user_id: Option<&str>,
    ) -> Result<Vec<TaskRecord>> {
        self.db
            .list_tasks_for_user(limit.clamp(1, 200), status, user_id)
    }

    pub fn cancel_task(&self, task_id: &str) -> Result<bool> {
        self.cancel_task_for_user(task_id, None)
    }

    pub fn cancel_task_for_user(&self, task_id: &str, user_id: Option<&str>) -> Result<bool> {
        let now = Utc::now().to_rfc3339();
        let updated = self.db.mark_task_cancelled_for_user(task_id, &now, user_id)?;
        if updated
            && let Some(tx) = self
                .active_cancels
                .lock()
                .expect("active_cancels mutex poisoned")
                .get(task_id)
                .cloned()
        {
            let _ = tx.send(true);
            return Ok(true);
        }
        Ok(updated)
    }

    pub fn record_audit(
        &self,
        client: &str,
        tool: &str,
        raw_args: &str,
        target: &str,
        exit_code: Option<i32>,
        duration_ms: i64,
    ) -> Result<()> {
        self.record_audit_for_user(client, "default", tool, raw_args, target, exit_code, duration_ms)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_audit_for_user(
        &self,
        client: &str,
        user_id: &str,
        tool: &str,
        raw_args: &str,
        target: &str,
        exit_code: Option<i32>,
        duration_ms: i64,
    ) -> Result<()> {
        self.record_audit_detailed(
            client,
            user_id,
            None,
            tool,
            raw_args,
            None,
            None,
            target,
            exit_code,
            duration_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_audit_detailed(
        &self,
        client: &str,
        user_id: &str,
        os_user: Option<&str>,
        tool: &str,
        raw_args: &str,
        error_summary: Option<&str>,
        request_id: Option<&str>,
        target: &str,
        exit_code: Option<i32>,
        duration_ms: i64,
    ) -> Result<()> {
        let mut hasher = Sha256::new();
        hasher.update(raw_args.as_bytes());
        let args_hash = hex::encode(hasher.finalize());

        let redacted_args = self.policy.redact_secrets(raw_args);
        let args_summary = Some(truncate_head_tail(&redacted_args, 256));

        let redacted_err = error_summary
            .filter(|s| !s.trim().is_empty())
            .map(|e| truncate_head_tail(&self.policy.redact_secrets(e), 256));

        let req_id = request_id
            .map(ToString::to_string)
            .or_else(current_request_id);

        let entry = AuditLogEntry {
            timestamp: Utc::now().to_rfc3339(),
            client: client.to_string(),
            user_id: user_id.to_string(),
            os_user: os_user.map(ToString::to_string),
            tool: tool.to_string(),
            args_hash,
            args_summary,
            error_summary: redacted_err,
            request_id: req_id,
            target: target.to_string(),
            exit_code,
            duration_ms,
        };
        self.db.insert_audit_log(&entry)
    }

    /// Drops idle per-`(target, cwd)` write locks that are not currently held by any task.
    pub fn cleanup_idle_write_locks(&self) -> usize {
        let mut locks = self.write_locks.lock().expect("write_locks mutex poisoned");
        let before = locks.len();
        locks.retain(|_, v| Arc::strong_count(v) > 1);
        before.saturating_sub(locks.len())
    }

    /// Spawns the background worker loop (plus startup orphan recovery & periodic SQLite cleanup).
    /// Sending `true` on `shutdown_rx` stops it cleanly.
    pub fn spawn_worker(&self, mut shutdown_rx: watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
        let queue = self.clone();
        tokio::spawn(async move {
            // Recover any orphaned `running` tasks left over from a previous crash/restart.
            {
                let db = queue.db.clone();
                let now_str = Utc::now().to_rfc3339();
                match tokio::task::spawn_blocking(move || {
                    db.recover_orphaned_running_tasks(&now_str)
                })
                .await
                {
                    Ok(Ok(count)) if count > 0 => {
                        tracing::warn!(
                            recovered_tasks = count,
                            "recovered orphaned running tasks from previous server restart"
                        );
                    }
                    Ok(Err(e)) => {
                        tracing::warn!(error = %format!("{e:#}"), "failed to recover orphaned tasks");
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "orphan recovery join error");
                    }
                    _ => {}
                }
            }

            let cleanup_interval_secs = queue.config.retention.cleanup_interval_secs;
            let mut next_cleanup = if cleanup_interval_secs > 0 {
                // Run once on startup
                queue.run_retention_prune().await;
                let effective = cleanup_interval_secs.max(60);
                Some(tokio::time::Instant::now() + Duration::from_secs(effective))
            } else {
                None
            };

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }

                if let Some(deadline) = next_cleanup
                    && tokio::time::Instant::now() >= deadline
                {
                    queue.run_retention_prune().await;
                    let removed_locks = queue.cleanup_idle_write_locks();
                    if removed_locks > 0 {
                        tracing::debug!(removed_locks, "cleaned up idle write locks");
                    }
                    let effective = cleanup_interval_secs.max(60);
                    next_cleanup =
                        Some(tokio::time::Instant::now() + Duration::from_secs(effective));
                }

                // Claim all immediately available queued tasks and dispatch them.
                let mut claimed_any = false;
                loop {
                    let now = Utc::now().to_rfc3339();
                    match queue.db.claim_next_queued_task(&now) {
                        Ok(Some(task)) => {
                            claimed_any = true;
                            let q = queue.clone();
                            tokio::spawn(async move {
                                q.execute_claimed_task(task).await;
                            });
                        }
                        Ok(None) => break,
                        Err(e) => {
                            tracing::error!("worker failed to claim task: {e:#}");
                            break;
                        }
                    }
                }

                if !claimed_any {
                    tokio::select! {
                        _ = queue.notify.notified() => {}
                        _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                    }
                }
            }
        })
    }

    async fn run_retention_prune(&self) {
        let db = self.db.clone();
        let retention = self.config.retention.clone();
        let now = Utc::now();
        let now_rfc = now.to_rfc3339();
        let now_unix = now.timestamp();

        match tokio::task::spawn_blocking(move || db.prune_expired(&retention, &now_rfc, now_unix))
            .await
        {
            Ok(Ok(stats)) => {
                if stats.total_deleted() > 0 {
                    tracing::info!(
                        tasks_deleted = stats.tasks_deleted,
                        audit_deleted = stats.audit_deleted,
                        oauth_codes_deleted = stats.oauth_codes_deleted,
                        oauth_tokens_deleted = stats.oauth_tokens_deleted,
                        oauth_clients_deleted = stats.oauth_clients_deleted,
                        "pruned expired sqlite records"
                    );
                }
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %format!("{e:#}"), "sqlite retention prune failed");
            }
            Err(e) => {
                tracing::warn!(error = %e, "sqlite retention prune join error");
            }
        }
    }

    async fn execute_claimed_task(&self, task: TaskRecord) {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        {
            let mut cancels = self
                .active_cancels
                .lock()
                .expect("active_cancels mutex poisoned");
            cancels.insert(task.id.clone(), cancel_tx);
        }

        let target_cfg = match self.config.targets.get(&task.target) {
            Some(cfg) => cfg.clone(),
            None => {
                let now = Utc::now().to_rfc3339();
                let _ = self.db.finish_task(
                    &task.id,
                    "failed",
                    None,
                    None,
                    None,
                    None,
                    Some(&format!("unknown target '{}'", task.target)),
                    &now,
                );
                self.remove_cancel_sender(&task.id);
                return;
            }
        };

        let _guard = if task.read_only {
            None
        } else {
            let lock = self.get_write_lock(&task.target, &task.cwd);
            let wait_start = Instant::now();
            let guard = lock.lock_owned().await;
            let lock_wait_ms = wait_start.elapsed().as_millis() as i64;
            if lock_wait_ms >= 50 {
                tracing::info!(
                    task_id = %task.id,
                    target = %task.target,
                    cwd = %task.cwd,
                    user_id = %task.user_id,
                    lock_wait_ms,
                    "worker waited for per-(target, cwd) write lock"
                );
            } else {
                tracing::debug!(
                    task_id = %task.id,
                    target = %task.target,
                    cwd = %task.cwd,
                    user_id = %task.user_id,
                    lock_wait_ms,
                    "worker acquired per-(target, cwd) write lock"
                );
            }
            Some(guard)
        };

        // Re-check if task was cancelled while waiting for the write lock
        if let Ok(Some(current)) = self.db.get_task(&task.id)
            && current.status == "cancelled"
        {
            self.remove_cancel_sender(&task.id);
            return;
        }

        let db_for_pid = self.db.clone();
        let task_id_for_pid = task.id.clone();
        let timeout = Duration::from_secs(task.timeout_secs.max(1));

        let res = run_target_command(
            &target_cfg,
            &task.command,
            &task.cwd,
            timeout,
            cancel_rx,
            task.os_user.as_deref(),
            move |pid| {
                let _ = db_for_pid.update_task_pid(&task_id_for_pid, pid as i64);
            },
        )
        .await;

        self.remove_cancel_sender(&task.id);

        let finished_at = Utc::now().to_rfc3339();
        match res {
            Ok(out) => {
                let redacted_stdout = self.policy.redact_secrets(&out.stdout);
                let redacted_stderr = self.policy.redact_secrets(&out.stderr);
                let stdout_tail = self.policy.truncate_output(&redacted_stdout);
                let stderr_tail = self.policy.truncate_output(&redacted_stderr);
                let combined_full = if redacted_stderr.is_empty() {
                    redacted_stdout
                } else if redacted_stdout.is_empty() {
                    format!("[stderr]\n{redacted_stderr}")
                } else {
                    format!("{redacted_stdout}\n[stderr]\n{redacted_stderr}")
                };
                let capped_full = truncate_bytes_head_tail(
                    &combined_full,
                    self.config.retention.max_full_output_bytes,
                );

                let (status, err_msg) = if out.cancelled {
                    ("cancelled", Some("cancelled by user".to_string()))
                } else if out.timed_out {
                    (
                        "timed_out",
                        Some(format!("timed out after {}s", task.timeout_secs)),
                    )
                } else if out.exit_code == Some(0) {
                    ("succeeded", None)
                } else {
                    ("failed", None)
                };

                let _ = self.db.finish_task(
                    &task.id,
                    status,
                    Some(&stdout_tail),
                    Some(&stderr_tail),
                    Some(&capped_full),
                    out.exit_code,
                    err_msg.as_deref(),
                    &finished_at,
                );

                let audit_err = err_msg.clone().or_else(|| {
                    if out.exit_code != Some(0) {
                        let s = stderr_tail.trim();
                        if s.is_empty() {
                            Some(format!("exited with code {:?}", out.exit_code))
                        } else {
                            Some(s.to_string())
                        }
                    } else {
                        None
                    }
                });

                let _ = self.record_audit_detailed(
                    "worker",
                    &task.user_id,
                    task.os_user.as_deref(),
                    &task.tool,
                    &task.command,
                    audit_err.as_deref(),
                    None,
                    &task.target,
                    out.exit_code,
                    out.duration_ms,
                );
            }
            Err(e) => {
                let msg = format!("{e:#}");
                let _ = self.db.finish_task(
                    &task.id,
                    "failed",
                    None,
                    None,
                    None,
                    None,
                    Some(&msg),
                    &finished_at,
                );
            }
        }
    }

    fn remove_cancel_sender(&self, task_id: &str) {
        let mut cancels = self
            .active_cancels
            .lock()
            .expect("active_cancels mutex poisoned");
        cancels.remove(task_id);
    }

    /// Helper to wait for a task to reach a terminal state (primarily useful in tests).
    pub async fn wait_for_terminal(&self, task_id: &str, max_wait: Duration) -> Result<TaskRecord> {
        let deadline = tokio::time::Instant::now() + max_wait;
        loop {
            if let Some(t) = self.db.get_task(task_id)?
                && matches!(
                    t.status.as_str(),
                    "succeeded" | "failed" | "cancelled" | "timed_out"
                )
            {
                return Ok(t);
            }
            if tokio::time::Instant::now() >= deadline {
                return self
                    .db
                    .get_task(task_id)?
                    .context("task disappeared before reaching terminal state");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}
