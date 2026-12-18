use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::watch;
use tower::ServiceExt;
use url::Url;

use mmcp::auth::{hash_password, pkce_s256_challenge};
use mmcp::config::{AppConfig, PolicyConfig, TargetConfig};
use mmcp::db::Database;
use mmcp::mcp::{MmcpServer, build_http_router};
use mmcp::plugins::custom::load_custom_tools;
use mmcp::policy::{PolicyEngine, truncate_head_tail};
use mmcp::queue::TaskQueue;

fn test_config(dir: &TempDir) -> AppConfig {
    let mut cfg = AppConfig::default();
    cfg.server.db_path = dir.path().join("mmcp.db");
    cfg.server.public_url = "https://mcp.example.com".to_string();
    cfg.server.max_output_chars = 500;
    cfg.plugins.custom_tools_dir = Some(dir.path().join("tools.d"));
    cfg.targets.insert(
        "local".to_string(),
        TargetConfig {
            default_cwd: Some(dir.path().to_string_lossy().into_owned()),
            ..TargetConfig::default_local()
        },
    );
    cfg
}

#[test]
fn test_policy_cwd_deny_redaction_and_truncation() {
    let dir = TempDir::new().unwrap();
    let allowed = dir.path().join("allowed");
    let forbidden = dir.path().join("forbidden");
    std::fs::create_dir_all(&allowed).unwrap();
    std::fs::create_dir_all(&forbidden).unwrap();

    let mut target = TargetConfig::default_local();
    target.allowed_cwds = vec![allowed.to_string_lossy().into_owned()];

    let policy = PolicyEngine::new(&PolicyConfig::default(), 120).unwrap();

    // Allowed cwd + safe command
    assert!(
        policy
            .check_shell_command("echo hello", &allowed.to_string_lossy(), &target, true)
            .is_ok()
    );

    // Disallowed cwd
    assert!(
        policy
            .check_shell_command("echo hello", &forbidden.to_string_lossy(), &target, true)
            .is_err()
    );

    // Denied command pattern
    assert!(
        policy
            .check_shell_command("rm -rf /", &allowed.to_string_lossy(), &target, true)
            .is_err()
    );
    assert!(
        policy
            .check_shell_command("mkfs.ext4 /dev/sda", &allowed.to_string_lossy(), &target, true)
            .is_err()
    );

    // allow_raw_shell = false blocks raw shell but allows declarative (non-raw) commands
    let mut strict_cfg = PolicyConfig::default();
    strict_cfg.allow_raw_shell = false;
    let strict_policy = PolicyEngine::new(&strict_cfg, 120).unwrap();
    assert!(
        strict_policy
            .check_shell_command("echo hi", &allowed.to_string_lossy(), &target, true)
            .is_err()
    );
    assert!(
        strict_policy
            .check_shell_command("echo hi", &allowed.to_string_lossy(), &target, false)
            .is_ok()
    );

    // Secret redaction
    let raw = "OPENAI_API_KEY=sk-1234567890abcdefghijklmnop\n\
               Authorization: Bearer my.secret.jwt.token\n\
               GITHUB_TOKEN=ghp_123456789012345678901234567890\n\
               AWS=AKIA1234567890ABCDEF";
    let redacted = policy.redact_secrets(raw);
    assert!(!redacted.contains("sk-1234567890"));
    assert!(!redacted.contains("my.secret.jwt.token"));
    assert!(!redacted.contains("ghp_1234567890"));
    assert!(!redacted.contains("AKIA1234567890ABCDEF"));
    assert!(redacted.contains("[REDACTED]"));

    // Head + tail truncation
    let head = "HEAD_MARKER_";
    let tail = "_TAIL_MARKER";
    let long_text = format!("{head}{}{tail}", "x".repeat(500));
    let truncated = truncate_head_tail(&long_text, 120);
    assert!(truncated.chars().count() <= 120);
    assert!(truncated.starts_with(head));
    assert!(truncated.ends_with(tail));
    assert!(truncated.contains("truncated"));
}

#[tokio::test]
async fn test_queue_sync_async_cancel_and_read_only_fast_path() {
    let dir = TempDir::new().unwrap();
    let cfg = Arc::new(test_config(&dir));
    let db = Database::open(&cfg.server.db_path).unwrap();
    let policy = Arc::new(PolicyEngine::new(&cfg.policy, cfg.server.max_output_chars).unwrap());
    let queue = TaskQueue::new(db.clone(), cfg.clone(), policy);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let worker = queue.spawn_worker(shutdown_rx);

    // 1. run_sync + secret redaction + audit log
    let sync_res = queue
        .run_sync(
            "run_command",
            "test-client",
            "echo API_KEY=supersecretvalue123 && echo ok",
            None,
            None,
            true,
            Some(10),
            true,
        )
        .await
        .unwrap();
    assert_eq!(sync_res.exit_code, Some(0));
    assert!(sync_res.stdout.contains("API_KEY=[REDACTED]"));
    assert!(sync_res.stdout.contains("ok"));
    assert!(db.count_audit_logs().unwrap() >= 1);

    // 2. enqueue async task + worker completion + task_list
    let enqueued = queue
        .enqueue(
            "enqueue_command",
            "test-client",
            "echo async_done",
            None,
            None,
            false,
            Some(10),
            true,
        )
        .unwrap();
    let done = queue
        .wait_for_terminal(&enqueued.id, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(done.status, "succeeded");
    assert_eq!(done.exit_code, Some(0));
    assert!(done.stdout_tail.unwrap_or_default().contains("async_done"));

    let listed = queue.list_tasks(10, Some("succeeded")).unwrap();
    assert!(listed.iter().any(|t| t.id == enqueued.id));

    // 3. cancel a running task
    let sleeper = queue
        .enqueue(
            "enqueue_command",
            "test-client",
            "sleep 30",
            None,
            None,
            true,
            Some(60),
            true,
        )
        .unwrap();
    // Wait briefly for worker to pick it up
    tokio::time::sleep(Duration::from_millis(150)).await;
    let cancelled = queue.cancel_task(&sleeper.id).unwrap();
    assert!(cancelled);
    let after_cancel = queue
        .wait_for_terminal(&sleeper.id, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(after_cancel.status, "cancelled");

    // 4. read_only=true fast path does NOT block on an active write lock for the same (target, cwd)
    let q_write = queue.clone();
    let write_handle = tokio::spawn(async move {
        q_write
            .run_sync(
                "run_command",
                "test-client",
                "sleep 0.5 && echo write_done",
                None,
                None,
                false,
                Some(10),
                true,
            )
            .await
            .unwrap()
    });
    // Give the write task a moment to acquire the per-(target, cwd) lock
    tokio::time::sleep(Duration::from_millis(80)).await;

    let ro_start = Instant::now();
    let ro_res = queue
        .run_sync(
            "run_command",
            "test-client",
            "echo fast_read",
            None,
            None,
            true,
            Some(10),
            true,
        )
        .await
        .unwrap();
    let ro_elapsed = ro_start.elapsed();
    assert_eq!(ro_res.exit_code, Some(0));
    assert!(ro_res.stdout.contains("fast_read"));
    assert!(
        ro_elapsed < Duration::from_millis(400),
        "read_only=true took {:?}, expected to bypass active write lock",
        ro_elapsed
    );

    let write_res = write_handle.await.unwrap();
    assert_eq!(write_res.exit_code, Some(0));

    let _ = shutdown_tx.send(true);
    let _ = worker.await;
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn test_oauth21_pkce_dcr_non_rotating_refresh_and_mcp_bearer() {
    let dir = TempDir::new().unwrap();
    let mut cfg = test_config(&dir);
    let password = "correct-horse-battery-staple";
    cfg.auth.mode = "oauth".to_string();
    cfg.auth.password_hash = hash_password(password).unwrap();
    cfg.auth.static_tokens = vec!["static-secret-token-123".to_string()];

    let config = Arc::new(cfg);
    let db = Database::open(&config.server.db_path).unwrap();
    let policy = Arc::new(PolicyEngine::new(&config.policy, config.server.max_output_chars).unwrap());
    let queue = TaskQueue::new(db.clone(), config.clone(), policy);
    let server = MmcpServer::new(queue).unwrap();
    let app = build_http_router(config.clone(), db, server);

    // 1. /.well-known/oauth-authorization-server
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let meta = body_json(resp).await;
    assert_eq!(meta["issuer"], "https://mcp.example.com");
    assert_eq!(
        meta["authorization_endpoint"],
        "https://mcp.example.com/oauth/authorize"
    );
    assert_eq!(meta["token_endpoint"], "https://mcp.example.com/oauth/token");
    assert_eq!(
        meta["registration_endpoint"],
        "https://mcp.example.com/oauth/register"
    );
    assert_eq!(
        meta["revocation_endpoint"],
        "https://mcp.example.com/oauth/revoke"
    );
    assert_eq!(meta["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(
        meta["grant_types_supported"],
        json!(["authorization_code", "refresh_token"])
    );

    // 2. /.well-known/oauth-protected-resource
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-protected-resource")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let prm = body_json(resp).await;
    assert_eq!(prm["resource"], "https://mcp.example.com/mcp");
    assert_eq!(prm["authorization_servers"], json!(["https://mcp.example.com"]));

    // 3. DCR rejects disallowed redirect_uri
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "client_name": "Evil Client",
                        "redirect_uris": ["https://evil.example.org/cb"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 4. DCR accepts Google Gemini Web redirect_uri
    let redirect_uri = "https://oauth-redirect.googleusercontent.com/r/gemini-project-123";
    let resp = app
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
    assert_eq!(resp.status(), StatusCode::CREATED);
    let reg = body_json(resp).await;
    let client_id = reg["client_id"].as_str().unwrap().to_string();

    // 5. GET /oauth/authorize renders HTML login page
    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk_extra_entropy";
    let code_challenge = pkce_s256_challenge(code_verifier);
    let auth_url = Url::parse_with_params(
        "http://localhost/oauth/authorize",
        &[
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", redirect_uri),
            ("scope", "mcp"),
            ("state", "xyz-state"),
            ("code_challenge", &code_challenge),
            ("code_challenge_method", "S256"),
        ],
    )
    .unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("{}?{}", auth_url.path(), auth_url.query().unwrap()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 6. POST /oauth/authorize with wrong password -> 401
    let bad_form = form_encode(&[
        ("client_id", &client_id),
        ("redirect_uri", redirect_uri),
        ("scope", "mcp"),
        ("state", "xyz-state"),
        ("code_challenge", &code_challenge),
        ("code_challenge_method", "S256"),
        ("password", "wrong-password"),
        ("action", "approve"),
    ]);
    let resp = app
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
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 7. POST /oauth/authorize with valid password -> 302 redirect with code & state
    let good_form = form_encode(&[
        ("client_id", &client_id),
        ("redirect_uri", redirect_uri),
        ("scope", "mcp"),
        ("state", "xyz-state"),
        ("code_challenge", &code_challenge),
        ("code_challenge_method", "S256"),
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
                .body(Body::from(good_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(resp.status().is_redirection());
    let location = resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let redir_parsed = Url::parse(location).unwrap();
    let qp: BTreeMap<String, String> = redir_parsed.query_pairs().into_owned().collect();
    assert_eq!(qp.get("state").map(String::as_str), Some("xyz-state"));
    let auth_code = qp.get("code").unwrap().clone();

    // 8. POST /oauth/token with valid PKCE verifier
    let tok_form = form_encode(&[
        ("grant_type", "authorization_code"),
        ("code", &auth_code),
        ("redirect_uri", redirect_uri),
        ("client_id", &client_id),
        ("code_verifier", code_verifier),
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
    let access_token_1 = tok["access_token"].as_str().unwrap().to_string();
    let refresh_token_1 = tok["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(tok["token_type"], "Bearer");
    assert_eq!(tok["scope"], "mcp");

    // 9. /mcp without Bearer token -> 401 with WWW-Authenticate resource_metadata
    let init_payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "test-client", "version": "1.0.0" }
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
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .body(Body::from(init_payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let www_auth = resp
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(
        www_auth,
        "Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource\""
    );

    // 10. /mcp with OAuth access token -> 200 OK
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "localhost")
                .header(header::AUTHORIZATION, format!("Bearer {access_token_1}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .body(Body::from(init_payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 11. /mcp with static token -> 200 OK
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "localhost")
                .header(header::AUTHORIZATION, "Bearer static-secret-token-123")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .body(Body::from(init_payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 12. POST /oauth/token with refresh_token -> new access_token, EXACT SAME refresh_token
    let refresh_form = form_encode(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", &refresh_token_1),
        ("client_id", &client_id),
    ]);
    let resp = app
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
    assert_eq!(resp.status(), StatusCode::OK);
    let refreshed = body_json(resp).await;
    let access_token_2 = refreshed["access_token"].as_str().unwrap().to_string();
    let refresh_token_2 = refreshed["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(access_token_2, access_token_1);
    assert_eq!(
        refresh_token_2, refresh_token_1,
        "refresh_token must NOT rotate for Gemini Persistent Linking"
    );

    // 13. New access token works on /mcp
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "localhost")
                .header(header::AUTHORIZATION, format!("Bearer {access_token_2}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .body(Body::from(init_payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 14. POST /oauth/revoke revokes the token pair
    let revoke_form = form_encode(&[("token", &refresh_token_2)]);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/revoke")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(revoke_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Revoked access token is now rejected with 401
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "localhost")
                .header(header::AUTHORIZATION, format!("Bearer {access_token_2}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .body(Body::from(init_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_config_example_loads_and_auth_none_bypasses_mcp() {
    let example_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.yaml");
    let cfg = AppConfig::load(Some(&example_path)).unwrap();
    assert_eq!(cfg.auth.mode, "oauth");
    assert_eq!(cfg.server.max_output_chars, 4000);
    assert!(cfg.targets.contains_key("local"));

    // Verify auth.mode == "none" bypasses Bearer check on /mcp
    let dir = TempDir::new().unwrap();
    let mut no_auth_cfg = test_config(&dir);
    no_auth_cfg.auth.mode = "none".to_string();
    let config = Arc::new(no_auth_cfg);
    let db = Database::open(&config.server.db_path).unwrap();
    let policy =
        Arc::new(PolicyEngine::new(&config.policy, config.server.max_output_chars).unwrap());
    let queue = TaskQueue::new(db.clone(), config.clone(), policy);
    let server = MmcpServer::new(queue).unwrap();
    let app = build_http_router(config, db, server);

    let init_payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "test-client", "version": "1.0.0" }
        }
    })
    .to_string();

    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "localhost")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .body(Body::from(init_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_declarative_yaml_tool_loading_and_execution() {
    let dir = TempDir::new().unwrap();
    let tools_dir = dir.path().join("tools.d");
    std::fs::create_dir_all(&tools_dir).unwrap();

    std::fs::write(
        tools_dir.join("greet.yaml"),
        r#"
name: greet_user
description: "Safely greet a user"
read_only: true
command: "printf 'Hello, %s!' {{name}}"
args:
  - name: name
    description: "Name to greet"
    type: string
    required: true
"#,
    )
    .unwrap();

    let loaded = load_custom_tools(&tools_dir).unwrap();
    assert_eq!(loaded.len(), 1);
    let greet = loaded.get("greet_user").unwrap();

    // Check MCP tool annotations
    let mcp_tool = greet.to_mcp_tool();
    assert_eq!(mcp_tool.name, "greet_user");
    let ann = mcp_tool.annotations.unwrap();
    assert_eq!(ann.read_only_hint, Some(true));
    assert_eq!(ann.destructive_hint, Some(false));

    // Check shell-escaped rendering prevents injection
    let mut args = serde_json::Map::new();
    args.insert("name".to_string(), Value::String("World; rm -rf /".to_string()));
    let rendered = greet.render_command(Some(&args)).unwrap();
    assert_eq!(rendered, "printf 'Hello, %s!' 'World; rm -rf /'");

    // Verify MmcpServer registers both built-in tools and custom YAML tool
    let cfg = Arc::new(test_config(&dir));
    let db = Database::open(&cfg.server.db_path).unwrap();
    let policy = Arc::new(PolicyEngine::new(&cfg.policy, cfg.server.max_output_chars).unwrap());
    let queue = TaskQueue::new(db, cfg, policy);
    let server = MmcpServer::new(queue.clone()).unwrap();
    assert_eq!(server.custom_tool_count(), 1);

    let tool_names: Vec<String> = server
        .build_tools()
        .into_iter()
        .map(|t| t.name.into_owned())
        .collect();
    for expected in [
        "run_command",
        "enqueue_command",
        "task_status",
        "task_list",
        "task_cancel",
        "greet_user",
    ] {
        assert!(
            tool_names.iter().any(|n| n == expected),
            "missing expected tool '{expected}' in {tool_names:?}"
        );
    }

    // Execute the rendered custom command via TaskQueue
    let mut safe_args = serde_json::Map::new();
    safe_args.insert("name".to_string(), Value::String("Gemini".to_string()));
    let safe_cmd = greet.render_command(Some(&safe_args)).unwrap();
    let res = queue
        .run_sync(
            &greet.name,
            "test-client",
            &safe_cmd,
            greet.target.as_deref(),
            greet.cwd.as_deref(),
            greet.read_only,
            greet.timeout_secs,
            false,
        )
        .await
        .unwrap();
    assert_eq!(res.exit_code, Some(0));
    assert_eq!(res.stdout, "Hello, Gemini!");
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}
