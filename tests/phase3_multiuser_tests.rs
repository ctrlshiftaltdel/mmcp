use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;
use url::Url;

use mmcp::auth::{hash_password, pkce_s256_challenge, sha256_hex};
use mmcp::config::{AppConfig, SiteConfig, SiteKind, TargetConfig, UserConfig, validate_os_user};
use mmcp::db::Database;
use mmcp::mcp::{MmcpServer, build_http_router};
use mmcp::plugins::github::build_gh_invocation;
use mmcp::policy::PolicyEngine;
use mmcp::queue::TaskQueue;
use mmcp::targets::build_local_command_spec;

fn form_encode(pairs: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

async fn body_bytes(resp: axum::response::Response) -> Vec<u8> {
    resp.into_body().collect().await.unwrap().to_bytes().to_vec()
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = body_bytes(resp).await;
    serde_json::from_slice(&bytes).unwrap()
}

/// Parses an MCP Streamable HTTP response body (handles both `application/json` and SSE `data: ...`).
async fn parse_mcp_response(resp: axum::response::Response) -> Value {
    let bytes = body_bytes(resp).await;
    let text = String::from_utf8(bytes).unwrap();
    if let Ok(v) = serde_json::from_str::<Value>(&text) {
        return v;
    }
    for line in text.lines().rev() {
        if let Some(data) = line.strip_prefix("data:") {
            let trimmed = data.trim();
            if !trimmed.is_empty()
                && let Ok(v) = serde_json::from_str::<Value>(trimmed)
            {
                return v;
            }
        }
    }
    panic!("could not parse MCP response as JSON or SSE: {text}");
}

#[test]
fn test_os_user_validation_and_command_wrapping() {
    // Valid Linux usernames
    for ok in ["elsa", "agents", "_svc", "app-user_1", "machine$"] {
        assert!(validate_os_user(ok).is_ok(), "expected '{ok}' to be valid");
    }

    // Invalid usernames (injection attempts, uppercase, empty, bad chars)
    for bad in [
        "",
        "Root",
        "1user",
        "-dash",
        "elsa; id",
        "$(whoami)",
        "a/b",
        "a$b",
        "this_username_is_definitely_longer_than_32_characters",
    ] {
        assert!(
            validate_os_user(bad).is_err(),
            "expected '{bad}' to be rejected"
        );
    }

    // Local command wrapping with os_user
    let target = TargetConfig::default_local();
    let (prog, argv) = build_local_command_spec(&target, "echo hi && id", Some("agents")).unwrap();
    assert_eq!(prog, "sudo");
    assert_eq!(
        argv,
        vec!["-n", "-u", "agents", "-H", "--", "sh", "-c", "echo hi && id"]
    );

    // Local command without os_user
    let (prog, argv) = build_local_command_spec(&target, "echo hi", None).unwrap();
    assert_eq!(prog, "/bin/sh");
    assert_eq!(argv, vec!["-c", "echo hi"]);

    // Local command rejects invalid os_user
    assert!(build_local_command_spec(&target, "echo hi", Some("bad;user")).is_err());

    // GitHub CLI wrapping with os_user (no shell interpolation)
    let gh_args = vec!["repo".into(), "view".into(), "org/repo".into()];
    let (prog, argv) = build_gh_invocation("/usr/bin/gh", &gh_args, Some("elsa")).unwrap();
    assert_eq!(prog, "sudo");
    assert_eq!(
        argv,
        vec![
            "-n",
            "-u",
            "elsa",
            "-H",
            "--",
            "/usr/bin/gh",
            "repo",
            "view",
            "org/repo"
        ]
    );

    // Backward compatibility: empty auth.users -> default policy inherits globals
    let cfg = AppConfig::default();
    assert!(cfg.validate().is_ok());
    let eff = cfg.effective_user_policy("default");
    assert_eq!(eff.user_id, "default");
    assert!(eff.os_user.is_none());
    assert_eq!(eff.allow_raw_shell, cfg.policy.allow_raw_shell);
}

#[test]
fn test_idempotent_sqlite_migration_from_legacy_schema() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("legacy.db");

    // 1. Create a Phase 1/2 legacy DB WITHOUT `user_id` or `os_user` columns
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "
            CREATE TABLE tasks (
                id TEXT PRIMARY KEY,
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
            INSERT INTO tasks (id, tool, target, cwd, status, command, created_at)
            VALUES ('legacy-task-1', 'enqueue_command', 'local', '/tmp', 'succeeded', 'echo old', '2026-01-01T00:00:00Z');

            CREATE TABLE oauth_codes (
                code TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                scope TEXT NOT NULL,
                code_challenge TEXT NOT NULL,
                code_challenge_method TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                used INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO oauth_codes (code, client_id, redirect_uri, scope, code_challenge, code_challenge_method, expires_at)
            VALUES ('legacy-code', 'cid', 'http://localhost:9999/cb', 'mcp', 'ch', 'S256', 9999999999);

            CREATE TABLE oauth_tokens (
                access_token_hash TEXT PRIMARY KEY,
                refresh_token_hash TEXT NOT NULL UNIQUE,
                client_id TEXT NOT NULL,
                scope TEXT NOT NULL,
                access_expires_at INTEGER NOT NULL,
                refresh_expires_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            INSERT INTO oauth_tokens (access_token_hash, refresh_token_hash, client_id, scope, access_expires_at, refresh_expires_at, created_at, updated_at)
            VALUES ('acc-hash', 'ref-hash', 'cid', 'mcp', 9999999999, 9999999999, 100, 100);

            CREATE TABLE audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                client TEXT NOT NULL,
                tool TEXT NOT NULL,
                args_hash TEXT NOT NULL,
                target TEXT NOT NULL,
                exit_code INTEGER,
                duration_ms INTEGER NOT NULL
            );
            INSERT INTO audit_logs (timestamp, client, tool, args_hash, target, exit_code, duration_ms)
            VALUES ('2026-01-01T00:00:00Z', 'mcp', 'run_command', 'abc', 'local', 0, 10);
            ",
        )
        .unwrap();
    }

    // 2. Open via Database::open (triggers migration) and open a second time (idempotency)
    let db = Database::open(&db_path).unwrap();
    drop(db);
    let db = Database::open(&db_path).unwrap();

    // 3. Verify existing rows received `user_id = 'default'` and `os_user = None`
    let task = db.get_task("legacy-task-1").unwrap().unwrap();
    assert_eq!(task.user_id, "default");
    assert!(task.os_user.is_none());

    let code = db.consume_oauth_code("legacy-code").unwrap().unwrap();
    assert_eq!(code.user_id, "default");

    let tok = db.find_token_by_access_hash("acc-hash").unwrap().unwrap();
    assert_eq!(tok.user_id, "default");

    let audits = db.list_audit_logs(10).unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].user_id, "default");
}

async fn oauth_login_as(
    app: &Router,
    client_id: &str,
    redirect_uri: &str,
    username: &str,
    password: &str,
) -> (String, String) {
    let verifier = format!("verifier-for-{username}-0123456789abcdef0123456789abcdef");
    let challenge = pkce_s256_challenge(&verifier);

    let form = form_encode(&[
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("scope", "mcp"),
        ("state", "st1"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("username", username),
        ("password", password),
        ("action", "approve"),
    ]);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/authorize")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        resp.status().is_redirection(),
        "expected redirect for user {username}, got {}",
        resp.status()
    );
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let parsed = Url::parse(loc).unwrap();
    let qp: BTreeMap<String, String> = parsed.query_pairs().into_owned().collect();
    let code = qp.get("code").unwrap().clone();

    let tok_form = form_encode(&[
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("redirect_uri", redirect_uri),
        ("client_id", client_id),
        ("code_verifier", &verifier),
    ]);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(tok_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let tok = body_json(resp).await;
    (
        tok["access_token"].as_str().unwrap().to_string(),
        tok["refresh_token"].as_str().unwrap().to_string(),
    )
}

async fn mcp_init_session(app: &Router, access_token: &str) -> Option<String> {
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "rbac-test", "version": "1.0.0" }
        }
    })
    .to_string();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "localhost")
                .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .body(Body::from(init_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let session_id = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);

    if let Some(ref sid) = session_id {
        let notif_body = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })
        .to_string();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                    .header("mcp-session-id", sid)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ACCEPT, "application/json, text/event-stream")
                    .body(Body::from(notif_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(resp.status().is_success());
    }
    session_id
}

async fn mcp_rpc(
    app: &Router,
    access_token: &str,
    session_id: Option<&str>,
    payload: Value,
) -> Value {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::HOST, "localhost")
        .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(sid) = session_id {
        builder = builder.header("mcp-session-id", sid);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(Body::from(payload.to_string())).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    parse_mcp_response(resp).await
}

#[tokio::test]
async fn test_multiuser_oauth_and_mcp_rbac_end_to_end() {
    let dir = TempDir::new().unwrap();
    let mut cfg = AppConfig::default();
    cfg.server.db_path = dir.path().join("mmcp.db");
    cfg.server.public_url = "https://mcp.example.com".to_string();
    cfg.plugins.custom_tools_dir = Some(dir.path().join("tools.d"));
    cfg.targets.insert(
        "local".to_string(),
        TargetConfig {
            default_cwd: Some(dir.path().to_string_lossy().into_owned()),
            ..TargetConfig::default_local()
        },
    );

    // Configure two sites: staging-app (allowed for agents) and prod-secret (elsa only)
    cfg.sites.insert(
        "staging-app".to_string(),
        SiteConfig {
            target: "local".to_string(),
            kind: SiteKind::Custom,
            cwd: Some(dir.path().to_string_lossy().into_owned()),
            status_cmd: Some("echo staging_ok".to_string()),
            ..Default::default()
        },
    );
    cfg.sites.insert(
        "prod-secret".to_string(),
        SiteConfig {
            target: "local".to_string(),
            kind: SiteKind::Custom,
            cwd: Some(dir.path().to_string_lossy().into_owned()),
            status_cmd: Some("echo prod_ok".to_string()),
            ..Default::default()
        },
    );

    // Configure two users: elsa (full access, no os_user in test so no sudo needed) and agents (restricted)
    cfg.auth.mode = "oauth".to_string();
    cfg.auth.users.insert(
        "elsa".to_string(),
        UserConfig {
            password_hash: hash_password("elsa-pass").unwrap(),
            os_user: None,
            allow_raw_shell: Some(true),
            allowed_plugins: Some(vec![
                "core".into(),
                "shell".into(),
                "site".into(),
                "github".into(),
            ]),
            allowed_sites: Some(vec!["*".into()]),
            allowed_targets: Some(vec!["*".into()]),
            ..Default::default()
        },
    );
    cfg.auth.users.insert(
        "agents".to_string(),
        UserConfig {
            password_hash: hash_password("agents-pass").unwrap(),
            os_user: None,
            allow_raw_shell: Some(false),
            allowed_plugins: Some(vec!["core".into(), "site".into()]),
            allowed_sites: Some(vec!["staging-app".into()]),
            allowed_targets: Some(vec!["local".into()]),
            ..Default::default()
        },
    );

    let config = Arc::new(cfg);
    let db = Database::open(&config.server.db_path).unwrap();
    let policy =
        Arc::new(PolicyEngine::new(&config.policy, config.server.max_output_chars).unwrap());
    let queue = TaskQueue::new(db.clone(), config.clone(), policy);
    let server = MmcpServer::new(queue.clone()).unwrap();
    let app = build_http_router(config.clone(), db.clone(), server);

    // 1. Dynamic Client Registration
    let redirect_uri = "https://oauth-redirect.googleusercontent.com/r/multiuser-test";
    let reg_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "client_name": "Gemini Web",
                        "redirect_uris": [redirect_uri],
                        "token_endpoint_auth_method": "none"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), StatusCode::CREATED);
    let client_id = body_json(reg_resp).await["client_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. GET /oauth/authorize renders Username field in multi-user mode
    let challenge = pkce_s256_challenge("sample-verifier-12345678901234567890");
    let auth_q = Url::parse_with_params(
        "http://localhost/oauth/authorize",
        &[
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", redirect_uri),
            ("scope", "mcp"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ],
    )
    .unwrap();
    let get_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("{}?{}", auth_q.path(), auth_q.query().unwrap()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_auth.status(), StatusCode::OK);
    let html = String::from_utf8(body_bytes(get_auth).await).unwrap();
    assert!(html.contains("name=\"username\""));

    // 3. Wrong password & unknown user rejected with 401
    for (u, p) in [("elsa", "wrong"), ("ghost", "elsa-pass")] {
        let bad_form = form_encode(&[
            ("client_id", &client_id),
            ("redirect_uri", redirect_uri),
            ("scope", "mcp"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("username", u),
            ("password", p),
            ("action", "approve"),
        ]);
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/oauth/authorize")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(bad_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }

    // 4. Login as `elsa` and `agents`, verify token user_id & non-rotating refresh preserves user_id
    let (elsa_tok, elsa_ref) =
        oauth_login_as(&app, &client_id, redirect_uri, "elsa", "elsa-pass").await;
    let (agents_tok, _agents_ref) =
        oauth_login_as(&app, &client_id, redirect_uri, "agents", "agents-pass").await;

    let elsa_row = db
        .find_token_by_access_hash(&sha256_hex(&elsa_tok))
        .unwrap()
        .unwrap();
    assert_eq!(elsa_row.user_id, "elsa");

    // Non-rotating refresh for elsa preserves user_id == "elsa"
    let refresh_form = form_encode(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", &elsa_ref),
        ("client_id", &client_id),
    ]);
    let ref_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(refresh_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ref_resp.status(), StatusCode::OK);
    let ref_json = body_json(ref_resp).await;
    let elsa_tok_2 = ref_json["access_token"].as_str().unwrap().to_string();
    assert_eq!(ref_json["refresh_token"].as_str().unwrap(), elsa_ref);
    let elsa_row_2 = db
        .find_token_by_access_hash(&sha256_hex(&elsa_tok_2))
        .unwrap()
        .unwrap();
    assert_eq!(elsa_row_2.user_id, "elsa");

    // 5. MCP HTTP RBAC: initialize sessions for elsa and agents
    let elsa_sid = mcp_init_session(&app, &elsa_tok_2).await;
    let agents_sid = mcp_init_session(&app, &agents_tok).await;

    // 6. tools/list: agents sees core + site only (no shell, no github); elsa sees shell + github too
    let agents_tools_resp = mcp_rpc(
        &app,
        &agents_tok,
        agents_sid.as_deref(),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    )
    .await;
    let agents_tool_names: Vec<&str> = agents_tools_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(agents_tool_names.contains(&"site_list"));
    assert!(agents_tool_names.contains(&"task_list"));
    assert!(!agents_tool_names.contains(&"run_command"));
    assert!(!agents_tool_names.contains(&"enqueue_command"));
    assert!(!agents_tool_names.contains(&"gh_repo_info"));

    let elsa_tools_resp = mcp_rpc(
        &app,
        &elsa_tok_2,
        elsa_sid.as_deref(),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    )
    .await;
    let elsa_tool_names: Vec<&str> = elsa_tools_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(elsa_tool_names.contains(&"run_command"));
    assert!(elsa_tool_names.contains(&"enqueue_command"));
    assert!(elsa_tool_names.contains(&"gh_repo_info"));

    // 7. agents site_list only returns staging-app; site_status on prod-secret is rejected
    let agents_site_list = mcp_rpc(
        &app,
        &agents_tok,
        agents_sid.as_deref(),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "site_list", "arguments": {} }
        }),
    )
    .await;
    let site_list_text = agents_site_list["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(site_list_text.contains("staging-app"));
    assert!(!site_list_text.contains("prod-secret"));

    let agents_forbidden_site = mcp_rpc(
        &app,
        &agents_tok,
        agents_sid.as_deref(),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "site_status", "arguments": { "site": "prod-secret" } }
        }),
    )
    .await;
    assert_eq!(agents_forbidden_site["result"]["isError"], true);

    // agents CAN call site_status on staging-app (records audit log with user_id = "agents")
    let agents_ok_site = mcp_rpc(
        &app,
        &agents_tok,
        agents_sid.as_deref(),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "site_status", "arguments": { "site": "staging-app" } }
        }),
    )
    .await;
    assert_eq!(agents_ok_site["result"]["isError"], false);

    // 8. Task isolation: elsa enqueues a task; agents cannot list, view, or cancel it
    let elsa_enq = mcp_rpc(
        &app,
        &elsa_tok_2,
        elsa_sid.as_deref(),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "enqueue_command",
                "arguments": { "command": "echo elsa_task" }
            }
        }),
    )
    .await;
    assert_eq!(elsa_enq["result"]["isError"], false);
    let enq_payload: Value =
        serde_json::from_str(elsa_enq["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let elsa_task_id = enq_payload["task_id"].as_str().unwrap().to_string();
    assert_eq!(enq_payload["user_id"], "elsa");

    // agents task_list should NOT see elsa's task
    let agents_tasks = mcp_rpc(
        &app,
        &agents_tok,
        agents_sid.as_deref(),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": "task_list", "arguments": {} }
        }),
    )
    .await;
    assert!(!agents_tasks["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains(&elsa_task_id));

    // agents task_status on elsa's task -> error (not found)
    let agents_peek = mcp_rpc(
        &app,
        &agents_tok,
        agents_sid.as_deref(),
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": { "name": "task_status", "arguments": { "task_id": elsa_task_id } }
        }),
    )
    .await;
    assert_eq!(agents_peek["result"]["isError"], true);

    // agents task_cancel on elsa's task -> cancelled: false, task stays queued
    let agents_cancel = mcp_rpc(
        &app,
        &agents_tok,
        agents_sid.as_deref(),
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": { "name": "task_cancel", "arguments": { "task_id": elsa_task_id } }
        }),
    )
    .await;
    let cancel_payload: Value = serde_json::from_str(
        agents_cancel["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(cancel_payload["cancelled"], false);
    assert_eq!(db.get_task(&elsa_task_id).unwrap().unwrap().status, "queued");

    // 9. Verify audit_logs recorded accurate user_id for both users
    let audits = db.list_audit_logs(20).unwrap();
    assert!(
        audits
            .iter()
            .any(|a| a.user_id == "elsa" && a.tool == "enqueue_command")
    );
    assert!(
        audits
            .iter()
            .any(|a| a.user_id == "agents" && a.tool == "site_status")
    );
}
