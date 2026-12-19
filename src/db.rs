use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::config::RetentionConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRecord {
    pub id: String,
    pub user_id: String,
    pub os_user: Option<String>,
    pub tool: String,
    pub target: String,
    pub cwd: String,
    pub read_only: bool,
    pub timeout_secs: u64,
    pub status: String,
    pub command: String,
    pub stdout_tail: Option<String>,
    pub stderr_tail: Option<String>,
    pub full_output: Option<String>,
    pub exit_code: Option<i32>,
    pub error_message: Option<String>,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub pid: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClient {
    pub client_id: String,
    pub client_secret_hash: Option<String>,
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct OAuthCode {
    pub code: String,
    pub client_id: String,
    pub user_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub expires_at: i64,
    pub used: bool,
}

#[derive(Debug, Clone)]
pub struct OAuthToken {
    pub access_token_hash: String,
    pub refresh_token_hash: String,
    pub client_id: String,
    pub user_id: String,
    pub scope: String,
    pub access_expires_at: i64,
    pub refresh_expires_at: i64,
    pub revoked: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub timestamp: String,
    pub client: String,
    pub user_id: String,
    pub os_user: Option<String>,
    pub tool: String,
    pub args_hash: String,
    pub args_summary: Option<String>,
    pub error_summary: Option<String>,
    pub request_id: Option<String>,
    pub target: String,
    pub exit_code: Option<i32>,
    pub duration_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PruneStats {
    pub tasks_deleted: usize,
    pub audit_deleted: usize,
    pub oauth_codes_deleted: usize,
    pub oauth_tokens_deleted: usize,
    pub oauth_clients_deleted: usize,
}

impl PruneStats {
    pub fn total_deleted(&self) -> usize {
        self.tasks_deleted
            + self.audit_deleted
            + self.oauth_codes_deleted
            + self.oauth_tokens_deleted
            + self.oauth_clients_deleted
    }
}

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create db parent dir {}", parent.display()))?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open sqlite db {}", path.display()))?;
        Self::init_connection(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().context("failed to open in-memory sqlite db")?;
        Self::init_connection(conn)
    }

    fn init_connection(conn: Connection) -> Result<Self> {
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS tasks (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL DEFAULT 'default',
                os_user TEXT,
                tool TEXT NOT NULL,
                target TEXT NOT NULL,
                cwd TEXT NOT NULL,
                read_only INTEGER NOT NULL DEFAULT 0,
                timeout_secs INTEGER NOT NULL DEFAULT 60,
                status TEXT NOT NULL,
                command TEXT NOT NULL,
                stdout_tail TEXT,
                stderr_tail TEXT,
                full_output TEXT,
                exit_code INTEGER,
                error_message TEXT,
                created_at TEXT NOT NULL,
                started_at TEXT,
                finished_at TEXT,
                pid INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_tasks_status_created
                ON tasks(status, created_at);

            CREATE TABLE IF NOT EXISTS oauth_clients (
                client_id TEXT PRIMARY KEY,
                client_secret_hash TEXT,
                client_name TEXT,
                redirect_uris_json TEXT NOT NULL,
                grant_types_json TEXT NOT NULL,
                response_types_json TEXT NOT NULL,
                token_endpoint_auth_method TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS oauth_codes (
                code TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                user_id TEXT NOT NULL DEFAULT 'default',
                redirect_uri TEXT NOT NULL,
                scope TEXT NOT NULL,
                code_challenge TEXT NOT NULL,
                code_challenge_method TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                used INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS oauth_tokens (
                access_token_hash TEXT PRIMARY KEY,
                refresh_token_hash TEXT NOT NULL UNIQUE,
                client_id TEXT NOT NULL,
                user_id TEXT NOT NULL DEFAULT 'default',
                scope TEXT NOT NULL,
                access_expires_at INTEGER NOT NULL,
                refresh_expires_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_oauth_tokens_refresh
                ON oauth_tokens(refresh_token_hash);

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                client TEXT NOT NULL,
                user_id TEXT NOT NULL DEFAULT 'default',
                os_user TEXT,
                tool TEXT NOT NULL,
                args_hash TEXT NOT NULL,
                args_summary TEXT,
                error_summary TEXT,
                request_id TEXT,
                target TEXT NOT NULL,
                exit_code INTEGER,
                duration_ms INTEGER NOT NULL
            );
            ",
        )
        .context("failed to initialize sqlite schema")?;

        Self::migrate_schema(&conn)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Idempotently adds columns and indexes introduced in later phases to existing SQLite databases.
    fn migrate_schema(conn: &Connection) -> Result<()> {
        let migrations = [
            ("tasks", "user_id", "TEXT NOT NULL DEFAULT 'default'"),
            ("tasks", "os_user", "TEXT"),
            ("oauth_codes", "user_id", "TEXT NOT NULL DEFAULT 'default'"),
            ("oauth_tokens", "user_id", "TEXT NOT NULL DEFAULT 'default'"),
            ("audit_logs", "user_id", "TEXT NOT NULL DEFAULT 'default'"),
            ("audit_logs", "os_user", "TEXT"),
            ("audit_logs", "args_summary", "TEXT"),
            ("audit_logs", "error_summary", "TEXT"),
            ("audit_logs", "request_id", "TEXT"),
        ];

        for (table, col, col_def) in migrations {
            if !Self::table_has_column(conn, table, col)? {
                let sql = format!("ALTER TABLE {table} ADD COLUMN {col} {col_def}");
                conn.execute(&sql, []).with_context(|| {
                    format!("failed to migrate table '{table}' adding column '{col}'")
                })?;
            }
        }

        conn.execute_batch(
            "
            CREATE INDEX IF NOT EXISTS idx_audit_logs_user_time
                ON audit_logs(user_id, timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_audit_logs_time
                ON audit_logs(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_tasks_user_created
                ON tasks(user_id, created_at DESC);
            ",
        )
        .context("failed to create sqlite indexes")?;

        Ok(())
    }

    fn table_has_column(conn: &Connection, table: &str, col_name: &str) -> Result<bool> {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
        for row in rows {
            if row? == col_name {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn insert_task(&self, task: &TaskRecord) -> Result<()> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO tasks (
                id, user_id, os_user, tool, target, cwd, read_only, timeout_secs, status, command,
                stdout_tail, stderr_tail, full_output, exit_code, error_message,
                created_at, started_at, finished_at, pid
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
            params![
                task.id,
                task.user_id,
                task.os_user,
                task.tool,
                task.target,
                task.cwd,
                if task.read_only { 1 } else { 0 },
                task.timeout_secs as i64,
                task.status,
                task.command,
                task.stdout_tail,
                task.stderr_tail,
                task.full_output,
                task.exit_code,
                task.error_message,
                task.created_at,
                task.started_at,
                task.finished_at,
                task.pid,
            ],
        )?;
        Ok(())
    }

    pub fn get_task(&self, id: &str) -> Result<Option<TaskRecord>> {
        self.get_task_for_user(id, None)
    }

    pub fn get_task_for_user(&self, id: &str, user_id: Option<&str>) -> Result<Option<TaskRecord>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let rec = if let Some(uid) = user_id {
            let mut stmt = conn.prepare(
                "SELECT id, user_id, os_user, tool, target, cwd, read_only, timeout_secs, status, command,
                        stdout_tail, stderr_tail, full_output, exit_code, error_message,
                        created_at, started_at, finished_at, pid
                 FROM tasks WHERE id = ?1 AND user_id = ?2",
            )?;
            stmt.query_row(params![id, uid], Self::row_to_task)
                .optional()?
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, user_id, os_user, tool, target, cwd, read_only, timeout_secs, status, command,
                        stdout_tail, stderr_tail, full_output, exit_code, error_message,
                        created_at, started_at, finished_at, pid
                 FROM tasks WHERE id = ?1",
            )?;
            stmt.query_row(params![id], Self::row_to_task).optional()?
        };
        Ok(rec)
    }

    pub fn list_tasks(&self, limit: usize, status: Option<&str>) -> Result<Vec<TaskRecord>> {
        self.list_tasks_for_user(limit, status, None)
    }

    pub fn list_tasks_for_user(
        &self,
        limit: usize,
        status: Option<&str>,
        user_id: Option<&str>,
    ) -> Result<Vec<TaskRecord>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let mut results = Vec::new();
        match (status, user_id) {
            (Some(st), Some(uid)) => {
                let mut stmt = conn.prepare(
                    "SELECT id, user_id, os_user, tool, target, cwd, read_only, timeout_secs, status, command,
                            stdout_tail, stderr_tail, full_output, exit_code, error_message,
                            created_at, started_at, finished_at, pid
                     FROM tasks WHERE status = ?1 AND user_id = ?2 ORDER BY created_at DESC LIMIT ?3",
                )?;
                let rows = stmt.query_map(params![st, uid, limit as i64], Self::row_to_task)?;
                for row in rows {
                    results.push(row?);
                }
            }
            (Some(st), None) => {
                let mut stmt = conn.prepare(
                    "SELECT id, user_id, os_user, tool, target, cwd, read_only, timeout_secs, status, command,
                            stdout_tail, stderr_tail, full_output, exit_code, error_message,
                            created_at, started_at, finished_at, pid
                     FROM tasks WHERE status = ?1 ORDER BY created_at DESC LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![st, limit as i64], Self::row_to_task)?;
                for row in rows {
                    results.push(row?);
                }
            }
            (None, Some(uid)) => {
                let mut stmt = conn.prepare(
                    "SELECT id, user_id, os_user, tool, target, cwd, read_only, timeout_secs, status, command,
                            stdout_tail, stderr_tail, full_output, exit_code, error_message,
                            created_at, started_at, finished_at, pid
                     FROM tasks WHERE user_id = ?1 ORDER BY created_at DESC LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![uid, limit as i64], Self::row_to_task)?;
                for row in rows {
                    results.push(row?);
                }
            }
            (None, None) => {
                let mut stmt = conn.prepare(
                    "SELECT id, user_id, os_user, tool, target, cwd, read_only, timeout_secs, status, command,
                            stdout_tail, stderr_tail, full_output, exit_code, error_message,
                            created_at, started_at, finished_at, pid
                     FROM tasks ORDER BY created_at DESC LIMIT ?1",
                )?;
                let rows = stmt.query_map(params![limit as i64], Self::row_to_task)?;
                for row in rows {
                    results.push(row?);
                }
            }
        }
        Ok(results)
    }

    pub fn claim_next_queued_task(&self, started_at: &str) -> Result<Option<TaskRecord>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, user_id, os_user, tool, target, cwd, read_only, timeout_secs, status, command,
                    stdout_tail, stderr_tail, full_output, exit_code, error_message,
                    created_at, started_at, finished_at, pid
             FROM tasks WHERE status = 'queued' ORDER BY created_at ASC LIMIT 1",
        )?;
        let maybe_task = stmt.query_row([], Self::row_to_task).optional()?;
        if let Some(mut task) = maybe_task {
            let updated = conn.execute(
                "UPDATE tasks SET status = 'running', started_at = ?1 WHERE id = ?2 AND status = 'queued'",
                params![started_at, task.id],
            )?;
            if updated == 1 {
                task.status = "running".to_string();
                task.started_at = Some(started_at.to_string());
                return Ok(Some(task));
            }
        }
        Ok(None)
    }

    pub fn update_task_pid(&self, id: &str, pid: i64) -> Result<()> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute("UPDATE tasks SET pid = ?1 WHERE id = ?2", params![pid, id])?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_task(
        &self,
        id: &str,
        status: &str,
        stdout_tail: Option<&str>,
        stderr_tail: Option<&str>,
        full_output: Option<&str>,
        exit_code: Option<i32>,
        error_message: Option<&str>,
        finished_at: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "UPDATE tasks
             SET status = ?1,
                 stdout_tail = ?2,
                 stderr_tail = ?3,
                 full_output = ?4,
                 exit_code = ?5,
                 error_message = ?6,
                 finished_at = ?7
             WHERE id = ?8",
            params![
                status,
                stdout_tail,
                stderr_tail,
                full_output,
                exit_code,
                error_message,
                finished_at,
                id
            ],
        )?;
        Ok(())
    }

    pub fn mark_task_cancelled(&self, id: &str, finished_at: &str) -> Result<bool> {
        self.mark_task_cancelled_for_user(id, finished_at, None)
    }

    /// Marks any tasks stuck in `running` from a previous server crash/restart as `failed`.
    pub fn recover_orphaned_running_tasks(&self, finished_at: &str) -> Result<usize> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let rows = conn.execute(
            "UPDATE tasks
             SET status = 'failed',
                 error_message = 'interrupted by server restart',
                 finished_at = ?1
             WHERE status = 'running'",
            params![finished_at],
        )?;
        Ok(rows)
    }

    pub fn mark_task_cancelled_for_user(
        &self,
        id: &str,
        finished_at: &str,
        user_id: Option<&str>,
    ) -> Result<bool> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let rows = if let Some(uid) = user_id {
            conn.execute(
                "UPDATE tasks
                 SET status = 'cancelled',
                     error_message = COALESCE(error_message, 'cancelled by user'),
                     finished_at = ?1
                 WHERE id = ?2 AND user_id = ?3 AND status IN ('queued', 'running')",
                params![finished_at, id, uid],
            )?
        } else {
            conn.execute(
                "UPDATE tasks
                 SET status = 'cancelled',
                     error_message = COALESCE(error_message, 'cancelled by user'),
                     finished_at = ?1
                 WHERE id = ?2 AND status IN ('queued', 'running')",
                params![finished_at, id],
            )?
        };
        Ok(rows > 0)
    }

    fn row_to_task(row: &rusqlite::Row<'_>) -> rusqlite::Result<TaskRecord> {
        Ok(TaskRecord {
            id: row.get(0)?,
            user_id: row.get(1)?,
            os_user: row.get(2)?,
            tool: row.get(3)?,
            target: row.get(4)?,
            cwd: row.get(5)?,
            read_only: row.get::<_, i64>(6)? != 0,
            timeout_secs: row.get::<_, i64>(7)? as u64,
            status: row.get(8)?,
            command: row.get(9)?,
            stdout_tail: row.get(10)?,
            stderr_tail: row.get(11)?,
            full_output: row.get(12)?,
            exit_code: row.get(13)?,
            error_message: row.get(14)?,
            created_at: row.get(15)?,
            started_at: row.get(16)?,
            finished_at: row.get(17)?,
            pid: row.get(18)?,
        })
    }

    // --- OAuth Clients ---

    pub fn count_oauth_clients(&self) -> Result<i64> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM oauth_clients", [], |r| r.get(0))?;
        Ok(count)
    }

    pub fn insert_oauth_client(&self, client: &OAuthClient) -> Result<()> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO oauth_clients (
                client_id, client_secret_hash, client_name,
                redirect_uris_json, grant_types_json, response_types_json,
                token_endpoint_auth_method, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                client.client_id,
                client.client_secret_hash,
                client.client_name,
                serde_json::to_string(&client.redirect_uris)?,
                serde_json::to_string(&client.grant_types)?,
                serde_json::to_string(&client.response_types)?,
                client.token_endpoint_auth_method,
                client.created_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_oauth_client(&self, client_id: &str) -> Result<Option<OAuthClient>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT client_id, client_secret_hash, client_name,
                    redirect_uris_json, grant_types_json, response_types_json,
                    token_endpoint_auth_method, created_at
             FROM oauth_clients WHERE client_id = ?1",
        )?;
        let row = stmt
            .query_row(params![client_id], |row| {
                let redirect_json: String = row.get(3)?;
                let grant_json: String = row.get(4)?;
                let resp_json: String = row.get(5)?;
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    redirect_json,
                    grant_json,
                    resp_json,
                    row.get::<_, String>(6)?,
                    row.get::<_, i64>(7)?,
                ))
            })
            .optional()?;

        match row {
            Some((
                client_id,
                client_secret_hash,
                client_name,
                redirect_json,
                grant_json,
                resp_json,
                token_endpoint_auth_method,
                created_at,
            )) => Ok(Some(OAuthClient {
                client_id,
                client_secret_hash,
                client_name,
                redirect_uris: serde_json::from_str(&redirect_json)?,
                grant_types: serde_json::from_str(&grant_json)?,
                response_types: serde_json::from_str(&resp_json)?,
                token_endpoint_auth_method,
                created_at,
            })),
            None => Ok(None),
        }
    }

    // --- OAuth Codes ---

    pub fn insert_oauth_code(&self, code: &OAuthCode) -> Result<()> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO oauth_codes (
                code, client_id, user_id, redirect_uri, scope,
                code_challenge, code_challenge_method, expires_at, used
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                code.code,
                code.client_id,
                code.user_id,
                code.redirect_uri,
                code.scope,
                code.code_challenge,
                code.code_challenge_method,
                code.expires_at,
                if code.used { 1 } else { 0 },
            ],
        )?;
        Ok(())
    }

    pub fn consume_oauth_code(&self, code: &str) -> Result<Option<OAuthCode>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT code, client_id, user_id, redirect_uri, scope,
                    code_challenge, code_challenge_method, expires_at, used
             FROM oauth_codes WHERE code = ?1",
        )?;
        let rec = stmt
            .query_row(params![code], |row| {
                Ok(OAuthCode {
                    code: row.get(0)?,
                    client_id: row.get(1)?,
                    user_id: row.get(2)?,
                    redirect_uri: row.get(3)?,
                    scope: row.get(4)?,
                    code_challenge: row.get(5)?,
                    code_challenge_method: row.get(6)?,
                    expires_at: row.get(7)?,
                    used: row.get::<_, i64>(8)? != 0,
                })
            })
            .optional()?;

        if let Some(ref c) = rec
            && !c.used
        {
            conn.execute(
                "UPDATE oauth_codes SET used = 1 WHERE code = ?1",
                params![code],
            )?;
        }
        Ok(rec)
    }

    // --- OAuth Tokens ---

    pub fn insert_oauth_token(&self, token: &OAuthToken) -> Result<()> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO oauth_tokens (
                access_token_hash, refresh_token_hash, client_id, user_id, scope,
                access_expires_at, refresh_expires_at, revoked, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                token.access_token_hash,
                token.refresh_token_hash,
                token.client_id,
                token.user_id,
                token.scope,
                token.access_expires_at,
                token.refresh_expires_at,
                if token.revoked { 1 } else { 0 },
                token.created_at,
                token.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn find_token_by_access_hash(&self, access_hash: &str) -> Result<Option<OAuthToken>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT access_token_hash, refresh_token_hash, client_id, user_id, scope,
                    access_expires_at, refresh_expires_at, revoked, created_at, updated_at
             FROM oauth_tokens WHERE access_token_hash = ?1",
        )?;
        let rec = stmt
            .query_row(params![access_hash], Self::row_to_token)
            .optional()?;
        Ok(rec)
    }

    pub fn find_token_by_refresh_hash(&self, refresh_hash: &str) -> Result<Option<OAuthToken>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT access_token_hash, refresh_token_hash, client_id, user_id, scope,
                    access_expires_at, refresh_expires_at, revoked, created_at, updated_at
             FROM oauth_tokens WHERE refresh_token_hash = ?1",
        )?;
        let rec = stmt
            .query_row(params![refresh_hash], Self::row_to_token)
            .optional()?;
        Ok(rec)
    }

    /// Replaces the access token hash and extends both access & refresh expiry while keeping
    /// the EXACT SAME refresh_token_hash and user_id (non-rotating persistent refresh token).
    pub fn refresh_oauth_token(
        &self,
        refresh_hash: &str,
        new_access_hash: &str,
        new_access_expires_at: i64,
        new_refresh_expires_at: i64,
        updated_at: i64,
    ) -> Result<bool> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let rows = conn.execute(
            "UPDATE oauth_tokens
             SET access_token_hash = ?1,
                 access_expires_at = ?2,
                 refresh_expires_at = ?3,
                 updated_at = ?4
             WHERE refresh_token_hash = ?5 AND revoked = 0",
            params![
                new_access_hash,
                new_access_expires_at,
                new_refresh_expires_at,
                updated_at,
                refresh_hash
            ],
        )?;
        Ok(rows > 0)
    }

    pub fn revoke_token_by_hash(&self, token_hash: &str, updated_at: i64) -> Result<bool> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let rows = conn.execute(
            "UPDATE oauth_tokens
             SET revoked = 1, updated_at = ?1
             WHERE access_token_hash = ?2 OR refresh_token_hash = ?2",
            params![updated_at, token_hash],
        )?;
        Ok(rows > 0)
    }

    fn row_to_token(row: &rusqlite::Row<'_>) -> rusqlite::Result<OAuthToken> {
        Ok(OAuthToken {
            access_token_hash: row.get(0)?,
            refresh_token_hash: row.get(1)?,
            client_id: row.get(2)?,
            user_id: row.get(3)?,
            scope: row.get(4)?,
            access_expires_at: row.get(5)?,
            refresh_expires_at: row.get(6)?,
            revoked: row.get::<_, i64>(7)? != 0,
            created_at: row.get(8)?,
            updated_at: row.get(9)?,
        })
    }

    // --- Audit Logs & Retention ---

    pub fn insert_audit_log(&self, entry: &AuditLogEntry) -> Result<()> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO audit_logs (
                timestamp, client, user_id, os_user, tool, args_hash,
                args_summary, error_summary, request_id, target, exit_code, duration_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                entry.timestamp,
                entry.client,
                entry.user_id,
                entry.os_user,
                entry.tool,
                entry.args_hash,
                entry.args_summary,
                entry.error_summary,
                entry.request_id,
                entry.target,
                entry.exit_code,
                entry.duration_ms,
            ],
        )?;
        Ok(())
    }

    pub fn count_tasks(&self) -> Result<i64> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM tasks", [], |r| r.get(0))?;
        Ok(count)
    }

    pub fn count_audit_logs(&self) -> Result<i64> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM audit_logs", [], |r| r.get(0))?;
        Ok(count)
    }

    pub fn list_audit_logs(&self, limit: usize) -> Result<Vec<AuditLogEntry>> {
        self.query_audit_logs(limit, None, None)
    }

    pub fn query_audit_logs(
        &self,
        limit: usize,
        user_id: Option<&str>,
        tool: Option<&str>,
    ) -> Result<Vec<AuditLogEntry>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let lim = limit.clamp(1, 1000) as i64;
        let mut out = Vec::new();
        match (user_id, tool) {
            (Some(uid), Some(t)) => {
                let mut stmt = conn.prepare(
                    "SELECT timestamp, client, user_id, os_user, tool, args_hash,
                            args_summary, error_summary, request_id, target, exit_code, duration_ms
                     FROM audit_logs
                     WHERE user_id = ?1 AND tool = ?2
                     ORDER BY timestamp DESC, id DESC LIMIT ?3",
                )?;
                let rows = stmt.query_map(params![uid, t, lim], Self::row_to_audit)?;
                for row in rows {
                    out.push(row?);
                }
            }
            (Some(uid), None) => {
                let mut stmt = conn.prepare(
                    "SELECT timestamp, client, user_id, os_user, tool, args_hash,
                            args_summary, error_summary, request_id, target, exit_code, duration_ms
                     FROM audit_logs
                     WHERE user_id = ?1
                     ORDER BY timestamp DESC, id DESC LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![uid, lim], Self::row_to_audit)?;
                for row in rows {
                    out.push(row?);
                }
            }
            (None, Some(t)) => {
                let mut stmt = conn.prepare(
                    "SELECT timestamp, client, user_id, os_user, tool, args_hash,
                            args_summary, error_summary, request_id, target, exit_code, duration_ms
                     FROM audit_logs
                     WHERE tool = ?1
                     ORDER BY timestamp DESC, id DESC LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![t, lim], Self::row_to_audit)?;
                for row in rows {
                    out.push(row?);
                }
            }
            (None, None) => {
                let mut stmt = conn.prepare(
                    "SELECT timestamp, client, user_id, os_user, tool, args_hash,
                            args_summary, error_summary, request_id, target, exit_code, duration_ms
                     FROM audit_logs
                     ORDER BY timestamp DESC, id DESC LIMIT ?1",
                )?;
                let rows = stmt.query_map(params![lim], Self::row_to_audit)?;
                for row in rows {
                    out.push(row?);
                }
            }
        }
        Ok(out)
    }

    fn row_to_audit(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditLogEntry> {
        Ok(AuditLogEntry {
            timestamp: row.get(0)?,
            client: row.get(1)?,
            user_id: row.get(2)?,
            os_user: row.get(3)?,
            tool: row.get(4)?,
            args_hash: row.get(5)?,
            args_summary: row.get(6)?,
            error_summary: row.get(7)?,
            request_id: row.get(8)?,
            target: row.get(9)?,
            exit_code: row.get(10)?,
            duration_ms: row.get(11)?,
        })
    }

    /// Prunes expired/excess terminal tasks, audit_logs, and expired/used/revoked OAuth records.
    /// Never deletes `queued` or `running` tasks.
    pub fn prune_expired(
        &self,
        retention: &RetentionConfig,
        now_rfc3339: &str,
        now_unix: i64,
    ) -> Result<PruneStats> {
        let now_dt: DateTime<Utc> = DateTime::parse_from_rfc3339(now_rfc3339)
            .map(|dt| dt.with_timezone(&Utc))
            .with_context(|| format!("invalid RFC3339 timestamp '{now_rfc3339}'"))?;

        let conn = self.conn.lock().expect("db mutex poisoned");
        let mut stats = PruneStats::default();

        // 1. Terminal tasks by age
        if retention.tasks_max_days > 0 {
            let cutoff = (now_dt - ChronoDuration::days(retention.tasks_max_days as i64))
                .to_rfc3339();
            stats.tasks_deleted += conn.execute(
                "DELETE FROM tasks
                 WHERE status IN ('succeeded', 'failed', 'cancelled', 'timed_out')
                   AND COALESCE(finished_at, created_at) < ?1",
                params![cutoff],
            )?;
        }

        // 2. Terminal tasks by max_rows
        if retention.tasks_max_rows > 0 {
            stats.tasks_deleted += conn.execute(
                "DELETE FROM tasks
                 WHERE status IN ('succeeded', 'failed', 'cancelled', 'timed_out')
                   AND id NOT IN (
                       SELECT id FROM tasks
                       WHERE status IN ('succeeded', 'failed', 'cancelled', 'timed_out')
                       ORDER BY COALESCE(finished_at, created_at) DESC, created_at DESC
                       LIMIT ?1
                   )",
                params![retention.tasks_max_rows as i64],
            )?;
        }

        // 3. Audit logs by age
        if retention.audit_max_days > 0 {
            let cutoff = (now_dt - ChronoDuration::days(retention.audit_max_days as i64))
                .to_rfc3339();
            stats.audit_deleted += conn.execute(
                "DELETE FROM audit_logs WHERE timestamp < ?1",
                params![cutoff],
            )?;
        }

        // 4. Audit logs by max_rows
        if retention.audit_max_rows > 0 {
            stats.audit_deleted += conn.execute(
                "DELETE FROM audit_logs
                 WHERE id NOT IN (
                     SELECT id FROM audit_logs
                     ORDER BY timestamp DESC, id DESC
                     LIMIT ?1
                 )",
                params![retention.audit_max_rows as i64],
            )?;
        }

        // 5. Expired or used OAuth authorization codes
        stats.oauth_codes_deleted += conn.execute(
            "DELETE FROM oauth_codes WHERE expires_at < ?1 OR used = 1",
            params![now_unix],
        )?;

        // 6. Expired or revoked OAuth tokens
        stats.oauth_tokens_deleted += conn.execute(
            "DELETE FROM oauth_tokens WHERE refresh_expires_at < ?1 OR revoked = 1",
            params![now_unix],
        )?;

        // 7. Stale OAuth clients older than 30 days with no active (non-revoked) tokens
        let client_cutoff = now_unix - 30 * 24 * 3600;
        stats.oauth_clients_deleted += conn.execute(
            "DELETE FROM oauth_clients
             WHERE created_at < ?1
               AND client_id NOT IN (
                   SELECT DISTINCT client_id FROM oauth_tokens WHERE revoked = 0
               )",
            params![client_cutoff],
        )?;

        if stats.total_deleted() > 0 {
            // Non-fatal on in-memory DBs
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA optimize;");
        }

        Ok(stats)
    }
}
