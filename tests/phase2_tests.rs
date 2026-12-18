use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value, json};
use tempfile::TempDir;
use tokio::sync::watch;

use mmcp::config::{AppConfig, PolicyConfig, SiteConfig, SiteKind, TargetConfig};
use mmcp::db::Database;
use mmcp::mcp::MmcpServer;
use mmcp::plugins::github::{GithubPlugin, validate_repo};
use mmcp::plugins::site::{
    build_control_command, build_health_command, build_logs_command, build_status_command,
    build_validate_before_reload_command, execute_site_tool, validate_action, validate_lines,
    validate_service_name, validate_since,
};
use mmcp::policy::PolicyEngine;
use mmcp::queue::TaskQueue;

fn base_config(dir: &TempDir) -> AppConfig {
    let mut cfg = AppConfig::default();
    cfg.server.db_path = dir.path().join("mmcp.db");
    cfg.server.max_output_chars = 4000;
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
fn test_site_command_generation_and_injection_rejection() {
    // 1. systemd with use_sudo + validate_before_reload
    let systemd_site = SiteConfig {
        target: "prod".to_string(),
        kind: SiteKind::Systemd,
        service: Some("nginx".to_string()),
        use_sudo: true,
        validate_before_reload: Some("nginx -t".to_string()),
        ..Default::default()
    };
    let status_cmd = build_status_command(&systemd_site).unwrap();
    assert!(status_cmd.contains("sudo -n systemctl is-active nginx"));
    assert!(status_cmd.contains("sudo -n systemctl status nginx --no-pager -n 5"));

    let logs_cmd = build_logs_command(&systemd_site, 100, Some("10m")).unwrap();
    assert_eq!(
        logs_cmd,
        "sudo -n journalctl -u nginx -n 100 --no-pager --since '10m'"
    );

    let reload_cmd = build_control_command(&systemd_site, "reload").unwrap();
    assert_eq!(reload_cmd, "sudo -n systemctl reload nginx");

    let val_cmd = build_validate_before_reload_command(&systemd_site).unwrap();
    assert_eq!(val_cmd, "sudo -n nginx -t");

    // Already prefixed with sudo -n should not double-prefix
    let already_sudo = SiteConfig {
        validate_before_reload: Some("sudo -n nginx -t".to_string()),
        ..systemd_site.clone()
    };
    assert_eq!(
        build_validate_before_reload_command(&already_sudo).unwrap(),
        "sudo -n nginx -t"
    );

    // 2. docker
    let docker_site = SiteConfig {
        kind: SiteKind::Docker,
        service: Some("my-api_1".to_string()),
        ..Default::default()
    };
    assert!(
        build_status_command(&docker_site)
            .unwrap()
            .starts_with("docker inspect ")
    );
    assert_eq!(
        build_logs_command(&docker_site, 25, Some("2026-01-01T00:00:00Z")).unwrap(),
        "docker logs --tail 25 --since '2026-01-01T00:00:00Z' my-api_1"
    );
    assert_eq!(
        build_control_command(&docker_site, "reload").unwrap(),
        "docker restart my-api_1"
    );

    // 3. docker_compose
    let compose_site = SiteConfig {
        kind: SiteKind::DockerCompose,
        service: Some("web".to_string()),
        ..Default::default()
    };
    assert_eq!(
        build_status_command(&compose_site).unwrap(),
        "docker compose ps web"
    );
    assert_eq!(
        build_logs_command(&compose_site, 50, None).unwrap(),
        "docker compose logs --tail 50 --no-color web"
    );
    assert_eq!(
        build_control_command(&compose_site, "start").unwrap(),
        "docker compose up -d web"
    );

    // 4. custom
    let custom_site = SiteConfig {
        kind: SiteKind::Custom,
        status_cmd: Some("echo ok".to_string()),
        logs_cmd: Some("echo logline".to_string()),
        restart_cmd: Some("echo restarted".to_string()),
        ..Default::default()
    };
    assert_eq!(build_status_command(&custom_site).unwrap(), "echo ok");
    assert_eq!(build_logs_command(&custom_site, 10, None).unwrap(), "echo logline");
    assert_eq!(
        build_control_command(&custom_site, "restart").unwrap(),
        "echo restarted"
    );

    // 5. health_url curl builder
    let health = build_health_command("https://example.com/healthz").unwrap();
    assert!(health.contains("curl -sS -o /dev/null"));
    assert!(health.contains("'https://example.com/healthz'"));
    assert!(build_health_command("file:///etc/passwd").is_err());

    // 6. Injection / validation rejections
    assert!(validate_service_name("nginx; rm -rf /").is_err());
    assert!(validate_service_name("$(whoami)").is_err());
    assert!(validate_service_name("").is_err());
    assert!(validate_service_name("app@prod.service").is_ok());

    assert!(validate_lines(Some(0)).is_err());
    assert!(validate_lines(Some(501)).is_err());
    assert_eq!(validate_lines(None).unwrap(), 50);

    assert!(validate_since("10m; id").is_err());
    assert!(validate_since("$(cat /etc/passwd)").is_err());
    assert!(validate_since("1 hour ago").is_ok());

    assert!(validate_action("destroy").is_err());
    assert!(validate_action("reload").is_ok());
}

#[tokio::test]
async fn test_site_tools_end_to_end_with_allow_raw_shell_false() {
    let dir = TempDir::new().unwrap();
    let marker_file = dir.path().join("reloaded.txt");
    let deploy_file = dir.path().join("deployed.txt");

    let mut cfg = base_config(&dir);
    cfg.policy.allow_raw_shell = false;

    // Site with passing validation
    cfg.sites.insert(
        "app-ok".to_string(),
        SiteConfig {
            target: "local".to_string(),
            kind: SiteKind::Custom,
            service: Some("app-ok".to_string()),
            cwd: Some(dir.path().to_string_lossy().into_owned()),
            validate_before_reload: Some("echo config_valid".to_string()),
            status_cmd: Some("echo status=running".to_string()),
            logs_cmd: Some("echo line1 && echo line2".to_string()),
            reload_cmd: Some(format!("echo reloaded > {}", marker_file.display())),
            deploy_cmd: Some(format!("echo deployed > {}", deploy_file.display())),
            ..Default::default()
        },
    );

    // Site with failing validate_before_reload
    let bad_marker = dir.path().join("should_not_exist.txt");
    cfg.sites.insert(
        "app-bad-config".to_string(),
        SiteConfig {
            target: "local".to_string(),
            kind: SiteKind::Custom,
            cwd: Some(dir.path().to_string_lossy().into_owned()),
            validate_before_reload: Some("echo syntax error >&2 && exit 1".to_string()),
            reload_cmd: Some(format!("echo bad_reload > {}", bad_marker.display())),
            ..Default::default()
        },
    );

    let config = Arc::new(cfg);
    let db = Database::open(&config.server.db_path).unwrap();
    let policy =
        Arc::new(PolicyEngine::new(&config.policy, config.server.max_output_chars).unwrap());
    let queue = TaskQueue::new(db.clone(), config.clone(), policy);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let worker = queue.spawn_worker(shutdown_rx);

    // Raw shell is rejected
    assert!(
        queue
            .run_sync("run_command", "test", "echo hi", None, None, true, Some(5), true)
            .await
            .is_err()
    );

    // 1. site_list
    let list_res = execute_site_tool(&queue, "site_list", None).await.unwrap();
    let sites = list_res["sites"].as_array().unwrap();
    assert_eq!(sites.len(), 2);
    assert!(sites.iter().any(|s| s["name"] == "app-ok" && s["has_deploy_cmd"] == true));

    // 2. site_status
    let mut args = Map::new();
    args.insert("site".into(), Value::String("app-ok".into()));
    let status_res = execute_site_tool(&queue, "site_status", Some(args))
        .await
        .unwrap();
    assert_eq!(status_res["exit_code"], 0);
    assert!(status_res["stdout"].as_str().unwrap().contains("status=running"));

    // 3. site_logs
    let mut args = Map::new();
    args.insert("site".into(), Value::String("app-ok".into()));
    args.insert("lines".into(), json!(20));
    let logs_res = execute_site_tool(&queue, "site_logs", Some(args))
        .await
        .unwrap();
    assert_eq!(logs_res["exit_code"], 0);
    assert!(logs_res["stdout"].as_str().unwrap().contains("line2"));

    // 4. site_control reload aborts when validate_before_reload fails
    let mut args = Map::new();
    args.insert("site".into(), Value::String("app-bad-config".into()));
    args.insert("action".into(), Value::String("reload".into()));
    let bad_reload = execute_site_tool(&queue, "site_control", Some(args)).await;
    assert!(bad_reload.is_err());
    assert!(
        !bad_marker.exists(),
        "reload_cmd must NOT execute when validate_before_reload fails"
    );

    // 5. site_control reload succeeds when validate_before_reload passes
    let mut args = Map::new();
    args.insert("site".into(), Value::String("app-ok".into()));
    args.insert("action".into(), Value::String("reload".into()));
    let ok_reload = execute_site_tool(&queue, "site_control", Some(args))
        .await
        .unwrap();
    assert_eq!(ok_reload["exit_code"], 0);
    assert_eq!(ok_reload["validation"]["passed"], true);
    assert!(marker_file.exists());

    // 6. site_deploy async_mode=true enqueues and runs to completion
    let mut args = Map::new();
    args.insert("site".into(), Value::String("app-ok".into()));
    args.insert("async_mode".into(), Value::Bool(true));
    let deploy_res = execute_site_tool(&queue, "site_deploy", Some(args))
        .await
        .unwrap();
    let task_id = deploy_res["task_id"].as_str().unwrap();
    let done = queue
        .wait_for_terminal(task_id, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(done.status, "succeeded");
    assert!(deploy_file.exists());
    assert!(db.count_audit_logs().unwrap() >= 4);

    let _ = shutdown_tx.send(true);
    let _ = worker.await;
}

#[tokio::test]
async fn test_github_plugin_validation_and_mock_gh_execution() {
    let dir = TempDir::new().unwrap();

    // 1. Validation & github_allowed_owners
    let mut pol = PolicyConfig::default();
    pol.github_allowed_owners = vec!["my-org".to_string()];

    assert!(validate_repo("my-org/mmcp", &pol).is_ok());
    assert!(validate_repo("MY-ORG/my.repo-1_2", &pol).is_ok());
    assert!(validate_repo("evil-org/mmcp", &pol).is_err());
    assert!(validate_repo("not-a-repo", &pol).is_err());
    assert!(validate_repo("my-org/bad;id", &pol).is_err());
    assert!(validate_repo("my-org/a/b", &pol).is_err());

    // 2. Create mock `gh` executable in temp dir
    let mock_gh = dir.path().join("mock-gh");
    std::fs::write(
        &mock_gh,
        r#"#!/bin/sh
# Echo received argv as JSON-safe output plus a fake secret to verify redaction
printf '{"mock":true,"argv":"%s"}\n' "$*"
"#,
    )
    .unwrap();
    let mut perms = std::fs::metadata(&mock_gh).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&mock_gh, perms).unwrap();

    let mut cfg = base_config(&dir);
    cfg.policy.allow_raw_shell = false;
    cfg.policy.github_allowed_owners = vec!["my-org".to_string()];

    let config = Arc::new(cfg);
    let db = Database::open(&config.server.db_path).unwrap();
    let policy =
        Arc::new(PolicyEngine::new(&config.policy, config.server.max_output_chars).unwrap());
    let queue = TaskQueue::new(db.clone(), config, policy);
    let gh = GithubPlugin::new(Some(mock_gh.to_string_lossy().into_owned()));

    // Disallowed owner rejected before spawning gh
    let mut bad_args = Map::new();
    bad_args.insert("repo".into(), json!("other-org/repo"));
    assert!(gh.execute_tool(&queue, "gh_repo_info", Some(bad_args)).await.is_err());

    // gh_repo_info
    let mut a = Map::new();
    a.insert("repo".into(), json!("my-org/mmcp"));
    let r = gh.execute_tool(&queue, "gh_repo_info", Some(a)).await.unwrap();
    assert_eq!(r["exit_code"], 0);
    assert!(
        r["data"]["argv"]
            .as_str()
            .unwrap()
            .contains("repo view my-org/mmcp --json")
    );

    // gh_pr_list
    let mut a = Map::new();
    a.insert("repo".into(), json!("my-org/mmcp"));
    a.insert("state".into(), json!("merged"));
    a.insert("limit".into(), json!(5));
    let r = gh.execute_tool(&queue, "gh_pr_list", Some(a)).await.unwrap();
    assert_eq!(r["exit_code"], 0);
    let argv = r["data"]["argv"].as_str().unwrap();
    assert!(argv.contains("pr list -R my-org/mmcp --state merged --limit 5"));

    // gh_pr_ops (merge squash)
    let mut a = Map::new();
    a.insert("repo".into(), json!("my-org/mmcp"));
    a.insert("action".into(), json!("merge"));
    a.insert("number".into(), json!(42));
    a.insert("merge_method".into(), json!("squash"));
    let r = gh.execute_tool(&queue, "gh_pr_ops", Some(a)).await.unwrap();
    assert_eq!(r["exit_code"], 0);
    assert!(
        r["data"]["argv"]
            .as_str()
            .unwrap()
            .contains("pr merge 42 -R my-org/mmcp --squash")
    );

    // gh_issue_ops (create with labels)
    let mut a = Map::new();
    a.insert("repo".into(), json!("my-org/mmcp"));
    a.insert("action".into(), json!("create"));
    a.insert("title".into(), json!("Bug report"));
    a.insert("body".into(), json!("Details here"));
    a.insert("labels".into(), json!(["bug", "p1"]));
    let r = gh.execute_tool(&queue, "gh_issue_ops", Some(a)).await.unwrap();
    assert_eq!(r["exit_code"], 0);
    let argv = r["data"]["argv"].as_str().unwrap();
    assert!(argv.contains("issue create -R my-org/mmcp --title Bug report"));
    assert!(argv.contains("--label bug --label p1"));

    // gh_ci_status (run list with branch)
    let mut a = Map::new();
    a.insert("repo".into(), json!("my-org/mmcp"));
    a.insert("branch".into(), json!("main"));
    a.insert("limit".into(), json!(3));
    let r = gh.execute_tool(&queue, "gh_ci_status", Some(a)).await.unwrap();
    assert_eq!(r["exit_code"], 0);
    assert!(
        r["data"]["argv"]
            .as_str()
            .unwrap()
            .contains("run list -R my-org/mmcp --limit 3")
    );
    assert!(r["data"]["argv"].as_str().unwrap().contains("--branch main"));

    // Audit logs recorded for all 5 gh invocations
    assert_eq!(db.count_audit_logs().unwrap(), 5);
}

#[test]
fn test_mcp_list_tools_phase2_annotations_and_raw_shell_hiding() {
    let dir = TempDir::new().unwrap();
    let tools_dir = dir.path().join("tools.d");
    std::fs::create_dir_all(&tools_dir).unwrap();
    std::fs::write(
        tools_dir.join("uptime.yaml"),
        r#"
name: host_uptime
description: "Check uptime"
read_only: true
command: "uptime"
"#,
    )
    .unwrap();

    let mut cfg = base_config(&dir);
    cfg.policy.allow_raw_shell = false;
    cfg.plugins.site = true;
    cfg.plugins.github = true;

    let config = Arc::new(cfg);
    let db = Database::open(&config.server.db_path).unwrap();
    let policy =
        Arc::new(PolicyEngine::new(&config.policy, config.server.max_output_chars).unwrap());
    let queue = TaskQueue::new(db, config, policy);
    let server = MmcpServer::new(queue).unwrap();
    let tools = server.build_tools();

    let find = |name: &str| tools.iter().find(|t| t.name == name);

    // Raw shell tools must be hidden when allow_raw_shell == false
    assert!(find("run_command").is_none());
    assert!(find("enqueue_command").is_none());

    // Core + custom tools still present
    assert!(find("task_status").is_some());
    assert!(find("task_list").is_some());
    assert!(find("task_cancel").is_some());
    assert!(find("host_uptime").is_some());

    // Phase 2 read-only tools
    for ro in [
        "site_list",
        "site_status",
        "site_logs",
        "gh_repo_info",
        "gh_pr_list",
        "gh_ci_status",
    ] {
        let t = find(ro).unwrap_or_else(|| panic!("missing tool {ro}"));
        let ann = t.annotations.as_ref().unwrap();
        assert_eq!(ann.read_only_hint, Some(true), "{ro} read_only_hint");
        assert_eq!(ann.destructive_hint, Some(false), "{ro} destructive_hint");
    }

    // Phase 2 mutating/destructive tools
    for rw in ["site_control", "site_deploy", "gh_pr_ops", "gh_issue_ops"] {
        let t = find(rw).unwrap_or_else(|| panic!("missing tool {rw}"));
        let ann = t.annotations.as_ref().unwrap();
        assert_eq!(ann.read_only_hint, Some(false), "{rw} read_only_hint");
        assert_eq!(ann.destructive_hint, Some(true), "{rw} destructive_hint");
    }

    // Disabling site/github plugins hides their tools
    let mut disabled_cfg = base_config(&dir);
    disabled_cfg.plugins.site = false;
    disabled_cfg.plugins.github = false;
    let d_config = Arc::new(disabled_cfg);
    let d_db = Database::open(&d_config.server.db_path).unwrap();
    let d_policy =
        Arc::new(PolicyEngine::new(&d_config.policy, d_config.server.max_output_chars).unwrap());
    let d_queue = TaskQueue::new(d_db, d_config, d_policy);
    let d_server = MmcpServer::new(d_queue).unwrap();
    let d_names: Vec<String> = d_server
        .build_tools()
        .into_iter()
        .map(|t| t.name.into_owned())
        .collect();
    assert!(!d_names.iter().any(|n| n.starts_with("site_")));
    assert!(!d_names.iter().any(|n| n.starts_with("gh_")));
}
