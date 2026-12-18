use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::{Duration as ChronoDuration, Utc};
use tempfile::TempDir;
use tokio::sync::watch;
use tower::ServiceExt;

use mmcp::config::{AppConfig, RetentionConfig, TargetConfig};
use mmcp::db::{AuditLogEntry, Database, OAuthCode, OAuthToken, TaskRecord};
use mmcp::mcp::{MmcpServer, build_http_router};
use mmcp::policy::{PolicyEngine, truncate_bytes_head_tail};
use mmcp::queue::TaskQueue;

#[test]
fn test_utf8_safe_full_output_byte_capping() {
    // 0 = unlimited
    let raw = "hello world";
    assert_eq!(truncate_bytes_head_tail(raw, 0), raw);

    // Multi-byte UTF-8 (CJK + emoji) must never panic or exceed max_bytes
    let head = "头🎉";
    let tail = "尾🚀";
    let body = "中".repeat(200); // 600 bytes
    let input = format!("{head}{body}{tail}");
    let capped = truncate_bytes_head_tail(&input, 120);
    assert!(
        capped.len() <= 120,
        "expected <= 120 bytes, got {}",
        capped.len()
    );
    assert!(capped.starts_with("头"));
    assert!(capped.ends_with("🚀"));
    assert!(capped.contains("[truncated "));
    assert!(capped.contains(" bytes]"));

    // Very small cap still respects char boundaries
    let tiny = truncate_bytes_head_tail("你好世界", 7);
    assert!(tiny.len() <= 7);
    assert_eq!(tiny, "你好");
}

#[tokio::test]
async fn test_async_task_full_output_is_capped_by_retention_config() {
    let dir = TempDir::new().unwrap();
    let mut cfg = AppConfig::default();
    cfg.server.db_path = dir.path().join("mmcp.db");
    cfg.retention.max_full_output_bytes = 128;
    cfg.retention.cleanup_interval_secs = 0;
    cfg.targets.insert(
        "local".to_string(),
        TargetConfig {
            default_cwd: Some(dir.path().to_string_lossy().into_owned()),
            ..TargetConfig::default_local()
        },
    );

    let config = Arc::new(cfg);
    let db = Database::open(&config.server.db_path).unwrap();
    let policy =
        Arc::new(PolicyEngine::new(&config.policy, config.server.max_output_chars).unwrap());
    let queue = TaskQueue::new(db, config, policy);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let worker = queue.spawn_worker(shutdown_rx);

    let task = queue
        .enqueue(
            "enqueue_command",
            "test",
            "printf 'START_'; head -c 500 /dev/zero | tr '\\0' 'A'; printf '_END'",
            None,
            None,
            true,
            Some(10),
            true,
        )
        .unwrap();

    let done = queue
        .wait_for_terminal(&task.id, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(done.status, "succeeded");
    let full = done.full_output.unwrap();
    assert!(full.len() <= 128, "full_output len {} > 128", full.len());
    assert!(full.contains("START_"));
    assert!(full.contains("_END"));
    assert!(full.contains("truncated"));

    let _ = shutdown_tx.send(true);
    let _ = worker.await;
}

#[test]
fn test_prune_expired_tasks_audit_and_oauth() {
    let db = Database::open_in_memory().unwrap();
    let now = Utc::now();
    let now_rfc = now.to_rfc3339();
    let now_unix = now.timestamp();

    let old_ts = (now - ChronoDuration::days(30)).to_rfc3339();
    let recent_1 = (now - ChronoDuration::days(3)).to_rfc3339();
    let recent_2 = (now - ChronoDuration::days(2)).to_rfc3339();
    let recent_3 = (now - ChronoDuration::days(1)).to_rfc3339();

    let make_task = |id: &str, status: &str, ts: &str| TaskRecord {
        id: id.to_string(),
        user_id: "default".to_string(),
        os_user: None,
        tool: "enqueue_command".to_string(),
        target: "local".to_string(),
        cwd: "/tmp".to_string(),
        read_only: true,
        timeout_secs: 60,
        status: status.to_string(),
        command: "echo hi".to_string(),
        stdout_tail: None,
        stderr_tail: None,
        full_output: None,
        exit_code: Some(0),
        error_message: None,
        created_at: ts.to_string(),
        started_at: Some(ts.to_string()),
        finished_at: if matches!(status, "queued" | "running") {
            None
        } else {
            Some(ts.to_string())
        },
        pid: None,
    };

    // Old queued & running tasks MUST NEVER be deleted!
    db.insert_task(&make_task("t-queued-old", "queued", &old_ts))
        .unwrap();
    db.insert_task(&make_task("t-running-old", "running", &old_ts))
        .unwrap();
    // Old terminal task (deleted by age)
    db.insert_task(&make_task("t-old-done", "succeeded", &old_ts))
        .unwrap();
    // 3 recent terminal tasks (with max_rows = 2, oldest recent_1 should be pruned)
    db.insert_task(&make_task("t-rec-1", "succeeded", &recent_1))
        .unwrap();
    db.insert_task(&make_task("t-rec-2", "failed", &recent_2))
        .unwrap();
    db.insert_task(&make_task("t-rec-3", "cancelled", &recent_3))
        .unwrap();

    // Audit logs: 1 old + 3 recent (max_rows = 2 -> keep 2 newest)
    let make_audit = |ts: &str, tool: &str| AuditLogEntry {
        timestamp: ts.to_string(),
        client: "mcp".to_string(),
        user_id: "elsa".to_string(),
        os_user: Some("elsa".to_string()),
        tool: tool.to_string(),
        args_hash: "h".to_string(),
        args_summary: Some("{}".to_string()),
        error_summary: None,
        request_id: Some("req-1".to_string()),
        target: "local".to_string(),
        exit_code: Some(0),
        duration_ms: 5,
    };
    db.insert_audit_log(&make_audit(&old_ts, "old_tool"))
        .unwrap();
    db.insert_audit_log(&make_audit(&recent_1, "rec_1"))
        .unwrap();
    db.insert_audit_log(&make_audit(&recent_2, "rec_2"))
        .unwrap();
    db.insert_audit_log(&make_audit(&recent_3, "rec_3"))
        .unwrap();

    // OAuth codes: 1 expired, 1 used, 1 valid active
    db.insert_oauth_code(&OAuthCode {
        code: "c-expired".into(),
        client_id: "cid".into(),
        user_id: "elsa".into(),
        redirect_uri: "http://localhost:8080/cb".into(),
        scope: "mcp".into(),
        code_challenge: "ch".into(),
        code_challenge_method: "S256".into(),
        expires_at: now_unix - 10,
        used: false,
    })
    .unwrap();
    db.insert_oauth_code(&OAuthCode {
        code: "c-used".into(),
        client_id: "cid".into(),
        user_id: "elsa".into(),
        redirect_uri: "http://localhost:8080/cb".into(),
        scope: "mcp".into(),
        code_challenge: "ch".into(),
        code_challenge_method: "S256".into(),
        expires_at: now_unix + 300,
        used: true,
    })
    .unwrap();
    db.insert_oauth_code(&OAuthCode {
        code: "c-active".into(),
        client_id: "cid".into(),
        user_id: "elsa".into(),
        redirect_uri: "http://localhost:8080/cb".into(),
        scope: "mcp".into(),
        code_challenge: "ch".into(),
        code_challenge_method: "S256".into(),
        expires_at: now_unix + 300,
        used: false,
    })
    .unwrap();

    // OAuth tokens: 1 expired, 1 revoked, 1 active
    db.insert_oauth_token(&OAuthToken {
        access_token_hash: "a-exp".into(),
        refresh_token_hash: "r-exp".into(),
        client_id: "cid".into(),
        user_id: "elsa".into(),
        scope: "mcp".into(),
        access_expires_at: now_unix - 100,
        refresh_expires_at: now_unix - 10,
        revoked: false,
        created_at: now_unix - 200,
        updated_at: now_unix - 200,
    })
    .unwrap();
    db.insert_oauth_token(&OAuthToken {
        access_token_hash: "a-rev".into(),
        refresh_token_hash: "r-rev".into(),
        client_id: "cid".into(),
        user_id: "elsa".into(),
        scope: "mcp".into(),
        access_expires_at: now_unix + 3600,
        refresh_expires_at: now_unix + 86400,
        revoked: true,
        created_at: now_unix - 200,
        updated_at: now_unix - 100,
    })
    .unwrap();
    db.insert_oauth_token(&OAuthToken {
        access_token_hash: "a-ok".into(),
        refresh_token_hash: "r-ok".into(),
        client_id: "cid".into(),
        user_id: "elsa".into(),
        scope: "mcp".into(),
        access_expires_at: now_unix + 3600,
        refresh_expires_at: now_unix + 86400,
        revoked: false,
        created_at: now_unix,
        updated_at: now_unix,
    })
    .unwrap();

    let retention = RetentionConfig {
        tasks_max_days: 14,
        tasks_max_rows: 2,
        audit_max_days: 14,
        audit_max_rows: 2,
        max_full_output_bytes: 524_288,
        cleanup_interval_secs: 3600,
    };

    let stats = db.prune_expired(&retention, &now_rfc, now_unix).unwrap();
    assert_eq!(stats.tasks_deleted, 2); // t-old-done + t-rec-1
    assert_eq!(stats.audit_deleted, 2); // old_tool + rec_1
    assert_eq!(stats.oauth_codes_deleted, 2); // c-expired + c-used
    assert_eq!(stats.oauth_tokens_deleted, 2); // a-exp + a-rev

    // Verify queued/running and 2 newest terminal tasks remain
    assert!(db.get_task("t-queued-old").unwrap().is_some());
    assert!(db.get_task("t-running-old").unwrap().is_some());
    assert!(db.get_task("t-old-done").unwrap().is_none());
    assert!(db.get_task("t-rec-1").unwrap().is_none());
    assert!(db.get_task("t-rec-2").unwrap().is_some());
    assert!(db.get_task("t-rec-3").unwrap().is_some());

    // Verify 2 newest audit logs remain
    let remaining_audits = db.list_audit_logs(10).unwrap();
    assert_eq!(remaining_audits.len(), 2);
    assert_eq!(remaining_audits[0].tool, "rec_3");
    assert_eq!(remaining_audits[1].tool, "rec_2");

    // Verify active OAuth code & token remain
    assert!(db.consume_oauth_code("c-active").unwrap().is_some());
    assert!(db.find_token_by_access_hash("a-ok").unwrap().is_some());
    assert!(db.find_token_by_access_hash("a-rev").unwrap().is_none());
}

#[test]
fn test_enhanced_audit_logs_redaction_and_filtering() {
    let dir = TempDir::new().unwrap();
    let mut cfg = AppConfig::default();
    cfg.server.db_path = dir.path().join("mmcp.db");
    let config = Arc::new(cfg);
    let db = Database::open(&config.server.db_path).unwrap();
    let policy =
        Arc::new(PolicyEngine::new(&config.policy, config.server.max_output_chars).unwrap());
    let queue = TaskQueue::new(db.clone(), config, policy);

    queue
        .record_audit_detailed(
            "mcp",
            "elsa",
            Some("elsa"),
            "run_command",
            "API_KEY=supersecret999 echo hello",
            Some("failed with GITHUB_TOKEN=ghp_123456789012345678901234567890"),
            Some("req-abc-123"),
            "local",
            Some(1),
            42,
        )
        .unwrap();

    queue
        .record_audit_detailed(
            "mcp",
            "agents",
            Some("agents"),
            "site_status",
            "{\"site\":\"staging\"}",
            None,
            Some("req-def-456"),
            "local",
            Some(0),
            15,
        )
        .unwrap();

    // Filter by user_id
    let elsa_logs = db.query_audit_logs(10, Some("elsa"), None).unwrap();
    assert_eq!(elsa_logs.len(), 1);
    let e = &elsa_logs[0];
    assert_eq!(e.os_user.as_deref(), Some("elsa"));
    assert_eq!(e.request_id.as_deref(), Some("req-abc-123"));
    assert!(e.args_summary.as_deref().unwrap().contains("API_KEY=[REDACTED]"));
    assert!(!e.args_summary.as_deref().unwrap().contains("supersecret999"));
    assert!(
        e.error_summary
            .as_deref()
            .unwrap()
            .contains("[REDACTED]")
    );
    assert!(
        !e.error_summary
            .as_deref()
            .unwrap()
            .contains("ghp_1234567890")
    );

    // Filter by tool
    let site_logs = db.query_audit_logs(10, None, Some("site_status")).unwrap();
    assert_eq!(site_logs.len(), 1);
    assert_eq!(site_logs[0].user_id, "agents");

    // Filter by both user_id and tool
    let empty = db
        .query_audit_logs(10, Some("elsa"), Some("site_status"))
        .unwrap();
    assert!(empty.is_empty());
}

#[test]
fn test_idempotent_migration_adds_phase4_audit_columns() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("legacy_phase3.db");

    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "
            CREATE TABLE audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                client TEXT NOT NULL,
                user_id TEXT NOT NULL DEFAULT 'default',
                tool TEXT NOT NULL,
                args_hash TEXT NOT NULL,
                target TEXT NOT NULL,
                exit_code INTEGER,
                duration_ms INTEGER NOT NULL
            );
            INSERT INTO audit_logs (timestamp, client, user_id, tool, args_hash, target, exit_code, duration_ms)
            VALUES ('2026-01-01T00:00:00Z', 'mcp', 'elsa', 'run_command', 'hash1', 'local', 0, 12);
            ",
        )
        .unwrap();
    }

    // Open twice to confirm idempotency
    let db = Database::open(&db_path).unwrap();
    drop(db);
    let db = Database::open(&db_path).unwrap();

    let rows = db.query_audit_logs(10, Some("elsa"), None).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].os_user.is_none());
    assert!(rows[0].args_summary.is_none());
    assert!(rows[0].error_summary.is_none());
    assert!(rows[0].request_id.is_none());
}

#[tokio::test]
async fn test_http_request_id_middleware_header() {
    let dir = TempDir::new().unwrap();
    let mut cfg = AppConfig::default();
    cfg.server.db_path = dir.path().join("mmcp.db");
    let config = Arc::new(cfg);
    let db = Database::open(&config.server.db_path).unwrap();
    let policy =
        Arc::new(PolicyEngine::new(&config.policy, config.server.max_output_chars).unwrap());
    let queue = TaskQueue::new(db.clone(), config.clone(), policy);
    let server = MmcpServer::new(queue).unwrap();
    let app = build_http_router(config, db, server);

    // 1. Provided x-request-id is echoed back
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .header("x-request-id", "trace-xyz-999")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("x-request-id").unwrap().to_str().unwrap(),
        "trace-xyz-999"
    );

    // 2. Missing x-request-id generates a UUID header
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let generated = resp
        .headers()
        .get("x-request-id")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(!generated.is_empty());
}

#[test]
fn test_mmcp_whoami_and_server_instructions() {
    use mmcp::config::{SiteConfig, SiteKind, UserConfig};
    use rmcp::handler::server::ServerHandler;

    let dir = TempDir::new().unwrap();
    let mut cfg = AppConfig::default();
    cfg.server.db_path = dir.path().join("mmcp.db");
    cfg.sites.insert(
        "nginx".to_string(),
        SiteConfig {
            target: "local".to_string(),
            kind: SiteKind::Systemd,
            service: Some("nginx".to_string()),
            ..SiteConfig::default()
        },
    );
    cfg.auth.users.insert(
        "agents".to_string(),
        UserConfig {
            password_hash: "dummy".to_string(),
            os_user: Some("agents".to_string()),
            allow_raw_shell: Some(true),
            allowed_cwds: Some(vec!["/home/agents".to_string(), "/tmp".to_string()]),
            allowed_plugins: Some(vec![
                "core".to_string(),
                "shell".to_string(),
                "site".to_string(),
            ]),
            allowed_sites: Some(vec!["*".to_string()]),
            allowed_targets: Some(vec!["local".to_string()]),
            ..UserConfig::default()
        },
    );

    let config = Arc::new(cfg);
    let db = Database::open(&config.server.db_path).unwrap();
    let policy =
        Arc::new(PolicyEngine::new(&config.policy, config.server.max_output_chars).unwrap());
    let queue = TaskQueue::new(db, config.clone(), policy);
    let server = MmcpServer::with_options(queue, None, "agents".to_string()).unwrap();

    // Server instructions guide agents to call mmcp_whoami and prefer site_*
    let info = server.get_info();
    let instructions = info.instructions.expect("server instructions should be set");
    assert!(instructions.contains("mmcp_whoami"));
    assert!(instructions.contains("site_list"));
    assert!(instructions.contains("read_only: true"));
    assert!(instructions.contains("enqueue_command"));

    // mmcp_whoami is exposed for the user
    let user_policy = config.effective_user_policy("agents");
    let tools = server.build_tools_for_user(&user_policy);
    assert!(tools.iter().any(|t| t.name == "mmcp_whoami"));
}
