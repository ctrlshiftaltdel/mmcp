use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use chrono::Utc;
use serde_json::json;
use tempfile::TempDir;
use tower::ServiceExt;
use url::Url;

use mmcp::auth::{
    constant_time_eq, hash_password, is_redirect_uri_allowed, pkce_s256_challenge,
};
use mmcp::config::{AppConfig, AuthConfig, RetentionConfig};
use mmcp::db::{Database, OAuthClient, OAuthToken, TaskRecord};
use mmcp::mcp::{MmcpServer, build_http_router};
use mmcp::policy::PolicyEngine;
use mmcp::queue::TaskQueue;
use mmcp::targets::{MAX_PIPE_CAPTURE_BYTES, read_pipe_bounded};

#[test]
fn test_redirect_uri_strict_host_boundary_validation() {
    let patterns = AuthConfig::default().allowed_redirect_uris;

    // Valid Google Gemini Web & localhost URIs
    for valid in [
        "https://oauth-redirect.googleusercontent.com/r/project-1",
        "https://oauth-redirect.googleusercontent.com/a/project-2",
        "https://oauth-redirect-sandbox.googleusercontent.com/r/test",
        "https://oauth-redirect-canary.googleusercontent.com/a/test",
        "http://localhost:8080/callback",
        "http://127.0.0.1:49152/cb",
        "http://localhost/cb",
    ] {
        assert!(
            is_redirect_uri_allowed(valid, &patterns),
            "expected valid redirect_uri to be allowed: {valid}"
        );
    }

    // Host boundary bypasses, extra subdomains, userinfo, fragments, wrong ports
    for invalid in [
        "https://oauth-redirect.evil.com/x.googleusercontent.com/r/a",
        "https://oauth-redirect.a.b.googleusercontent.com/r/a",
        "https://oauth-redirect.a.evil.com.googleusercontent.com/r/a",
        "https://user@oauth-redirect.googleusercontent.com/r/a",
        "https://user:pass@oauth-redirect.googleusercontent.com/r/a",
        "https://oauth-redirect.googleusercontent.com/r/a#frag",
        "https://oauth-redirect.googleusercontent.com:8443/r/a",
        "http://oauth-redirect.googleusercontent.com/r/a",
        "https://evil.example.com/r/a",
    ] {
        assert!(
            !is_redirect_uri_allowed(invalid, &patterns),
            "expected malicious/invalid redirect_uri to be rejected: {invalid}"
        );
    }
}

#[test]
fn test_constant_time_eq() {
    assert!(constant_time_eq(b"", b""));
    assert!(constant_time_eq(b"secret-token-123", b"secret-token-123"));
    assert!(!constant_time_eq(b"secret-token-123", b"secret-token-124"));
    assert!(!constant_time_eq(b"secret-token-123", b"secret-token-12"));
    assert!(!constant_time_eq(b"a", b""));
}

#[tokio::test]
async fn test_read_pipe_bounded_drains_large_output() {
    let total_len = 3 * 1024 * 1024 + 123; // > 3 MiB
    let payload = vec![b'A'; total_len];
    let expected_dropped = total_len - MAX_PIPE_CAPTURE_BYTES;

    let cursor = std::io::Cursor::new(payload);
    let captured = read_pipe_bounded(cursor, MAX_PIPE_CAPTURE_BYTES).await;

    assert!(captured.starts_with("AAAA"));
    assert!(captured.contains(&format!(
        "[output capture capped at {MAX_PIPE_CAPTURE_BYTES} bytes; {expected_dropped} bytes discarded]"
    )));
    // Captured string should be slightly larger than MAX_PIPE_CAPTURE_BYTES (just the marker)
    // and far smaller than the 3 MiB input.
    assert!(captured.len() < MAX_PIPE_CAPTURE_BYTES + 200);
}

#[test]
fn test_recover_orphaned_running_tasks_and_stale_oauth_clients() {
    let db = Database::open_in_memory().unwrap();
    let now = Utc::now();
    let now_rfc = now.to_rfc3339();
    let now_unix = now.timestamp();

    let make_task = |id: &str, status: &str| TaskRecord {
        id: id.to_string(),
        user_id: "default".to_string(),
        os_user: None,
        tool: "enqueue_command".to_string(),
        target: "local".to_string(),
        cwd: "/tmp".to_string(),
        read_only: false,
        timeout_secs: 60,
        status: status.to_string(),
        command: "sleep 10".to_string(),
        stdout_tail: None,
        stderr_tail: None,
        full_output: None,
        exit_code: None,
        error_message: None,
        created_at: now_rfc.clone(),
        started_at: Some(now_rfc.clone()),
        finished_at: None,
        pid: Some(12345),
    };

    db.insert_task(&make_task("t-run-1", "running")).unwrap();
    db.insert_task(&make_task("t-run-2", "running")).unwrap();
    db.insert_task(&make_task("t-queued", "queued")).unwrap();
    db.insert_task(&make_task("t-done", "succeeded")).unwrap();

    let recovered = db.recover_orphaned_running_tasks(&now_rfc).unwrap();
    assert_eq!(recovered, 2);

    let r1 = db.get_task("t-run-1").unwrap().unwrap();
    assert_eq!(r1.status, "failed");
    assert_eq!(
        r1.error_message.as_deref(),
        Some("interrupted by server restart")
    );
    assert!(r1.finished_at.is_some());

    assert_eq!(db.get_task("t-queued").unwrap().unwrap().status, "queued");
    assert_eq!(db.get_task("t-done").unwrap().unwrap().status, "succeeded");

    // Verify stale oauth_clients (>30d with no active tokens) are pruned, while active ones remain
    let old_ts = now_unix - 31 * 24 * 3600;
    db.insert_oauth_client(&OAuthClient {
        client_id: "stale-client".into(),
        client_secret_hash: None,
        client_name: Some("Stale".into()),
        redirect_uris: vec!["http://localhost:8080/cb".into()],
        grant_types: vec!["authorization_code".into()],
        response_types: vec!["code".into()],
        token_endpoint_auth_method: "none".into(),
        created_at: old_ts,
    })
    .unwrap();
    db.insert_oauth_client(&OAuthClient {
        client_id: "active-client".into(),
        client_secret_hash: None,
        client_name: Some("Active".into()),
        redirect_uris: vec!["http://localhost:8080/cb".into()],
        grant_types: vec!["authorization_code".into()],
        response_types: vec!["code".into()],
        token_endpoint_auth_method: "none".into(),
        created_at: old_ts,
    })
    .unwrap();
    db.insert_oauth_token(&OAuthToken {
        access_token_hash: "acc-1".into(),
        refresh_token_hash: "ref-1".into(),
        client_id: "active-client".into(),
        user_id: "default".into(),
        scope: "mcp".into(),
        access_expires_at: now_unix + 3600,
        refresh_expires_at: now_unix + 86400,
        revoked: false,
        created_at: now_unix,
        updated_at: now_unix,
    })
    .unwrap();

    assert_eq!(db.count_oauth_clients().unwrap(), 2);
    let stats = db
        .prune_expired(&RetentionConfig::default(), &now_rfc, now_unix)
        .unwrap();
    assert_eq!(stats.oauth_clients_deleted, 1);
    assert!(db.get_oauth_client("stale-client").unwrap().is_none());
    assert!(db.get_oauth_client("active-client").unwrap().is_some());
}

#[tokio::test]
async fn test_oauth_security_headers_and_register_rate_limit() {
    let dir = TempDir::new().unwrap();
    let mut cfg = AppConfig::default();
    cfg.server.db_path = dir.path().join("mmcp.db");
    cfg.auth.mode = "oauth".to_string();
    cfg.auth.password_hash = hash_password("test-pass").unwrap();

    let config = Arc::new(cfg);
    let db = Database::open(&config.server.db_path).unwrap();
    let policy =
        Arc::new(PolicyEngine::new(&config.policy, config.server.max_output_chars).unwrap());
    let queue = TaskQueue::new(db.clone(), config.clone(), policy);
    let server = MmcpServer::new(queue).unwrap();
    let app = build_http_router(config, db, server);

    let redirect_uri = "https://oauth-redirect.googleusercontent.com/r/sec-test";
    let mut first_client_id = String::new();

    // 1. Register 10 clients from the same IP -> all 201 Created
    for i in 0..10 {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/oauth/register")
                    .header("x-real-ip", "203.0.113.42")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "client_name": format!("Client {i}"),
                            "redirect_uris": [redirect_uri],
                            "token_endpoint_auth_method": "none"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED, "request {i} should succeed");
        if i == 0 {
            let bytes = http_body_util::BodyExt::collect(resp.into_body())
                .await
                .unwrap()
                .to_bytes();
            let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            first_client_id = v["client_id"].as_str().unwrap().to_string();
        }
    }

    // 2. 11th request from the same IP -> 429 Too Many Requests
    let resp_429 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/register")
                .header("x-real-ip", "203.0.113.42")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "client_name": "Client 11",
                        "redirect_uris": [redirect_uri],
                        "token_endpoint_auth_method": "none"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_429.status(), StatusCode::TOO_MANY_REQUESTS);

    // 3. GET /oauth/authorize includes X-Frame-Options: DENY, CSP, and Cache-Control: no-store
    let challenge = pkce_s256_challenge("verifier-123456789012345678901234567890");
    let auth_url = Url::parse_with_params(
        "http://localhost/oauth/authorize",
        &[
            ("response_type", "code"),
            ("client_id", &first_client_id),
            ("redirect_uri", redirect_uri),
            ("scope", "mcp"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ],
    )
    .unwrap();
    let get_resp = app
        .oneshot(
            Request::builder()
                .uri(format!("{}?{}", auth_url.path(), auth_url.query().unwrap()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    assert_eq!(
        get_resp
            .headers()
            .get("x-frame-options")
            .unwrap()
            .to_str()
            .unwrap(),
        "DENY"
    );
    let csp = get_resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("frame-ancestors 'none'"));
    assert_eq!(
        get_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap(),
        "no-store"
    );
}
