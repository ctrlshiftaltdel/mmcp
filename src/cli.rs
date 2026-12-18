use std::io::{self, Write};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

use crate::auth::{create_static_token, hash_password};
use crate::config::{AppConfig, LoggingConfig, TargetKind, validate_os_user};
use crate::db::Database;
use crate::mcp::{MmcpServer, build_http_router, serve_stdio};
use crate::plugins::custom::load_custom_tools;
use crate::policy::PolicyEngine;
use crate::queue::TaskQueue;

#[derive(Debug, Parser)]
#[command(
    name = "mmcp",
    version,
    about = "Multi-purpose MCP gateway for Gemini Web/App/Desktop/CLI"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Start the MCP server (stdio or Streamable HTTP)
    Serve(ServeArgs),
    /// Authentication helpers (password hashing, static tokens)
    Auth(AuthArgs),
    /// Verify configuration, SQLite DB, targets, and host tools
    Doctor(DoctorArgs),
    /// Inspect recent SQLite audit log entries
    Audit(AuditArgs),
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Run over stdio transport (for local Gemini Desktop / CLI / IDE)
    #[arg(long, conflicts_with = "http")]
    pub stdio: bool,

    /// Run over Streamable HTTP transport (for Gemini Web / remote clients)
    #[arg(long, conflicts_with = "stdio")]
    pub http: bool,

    /// Override HTTP bind address (e.g. 127.0.0.1:8787)
    #[arg(long)]
    pub bind: Option<String>,

    /// Path to YAML configuration file
    #[arg(long, short)]
    pub config: Option<PathBuf>,

    /// Optional configured user name to impersonate in --stdio mode (defaults to "default")
    #[arg(long)]
    pub user: Option<String>,
}

#[derive(Debug, Args)]
pub struct AuthArgs {
    #[command(subcommand)]
    pub command: AuthCommands,
}

#[derive(Debug, Subcommand)]
pub enum AuthCommands {
    /// Generate an Argon2id password hash for config.yaml `auth.password_hash`
    HashPassword {
        /// Plaintext password (if omitted, reads one line from stdin)
        #[arg(long)]
        password: Option<String>,
    },
    /// Generate a random static Bearer token for config.yaml `auth.static_tokens`
    CreateToken,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Path to YAML configuration file
    #[arg(long, short)]
    pub config: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct AuditArgs {
    /// Path to YAML configuration file
    #[arg(long, short)]
    pub config: Option<PathBuf>,

    /// Maximum number of audit entries to display
    #[arg(long, default_value_t = 50)]
    pub limit: usize,

    /// Filter by user_id
    #[arg(long)]
    pub user: Option<String>,

    /// Filter by tool name
    #[arg(long)]
    pub tool: Option<String>,

    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

/// Initializes `tracing_subscriber` writing strictly to `stderr` (never polluting stdio MCP stdout).
/// Level precedence: `RUST_LOG` > `MMCP_LOG_LEVEL` > `config.logging.level` > `"info"`.
/// Format precedence: `MMCP_LOG_FORMAT` > `config.logging.format` > `"text"`.
pub fn init_logging(logging: &LoggingConfig) {
    let level_spec = std::env::var("RUST_LOG")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("MMCP_LOG_LEVEL")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| {
            if logging.level.trim().is_empty() {
                "info".to_string()
            } else {
                logging.level.trim().to_string()
            }
        });

    let format = std::env::var("MMCP_LOG_FORMAT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| logging.format.clone())
        .to_ascii_lowercase();

    let filter = EnvFilter::try_new(&level_spec).unwrap_or_else(|_| EnvFilter::new("info"));

    match format.as_str() {
        "json" => {
            let _ = tracing_subscriber::fmt()
                .json()
                .with_env_filter(filter)
                .with_writer(std::io::stderr)
                .try_init();
        }
        "pretty" => {
            let _ = tracing_subscriber::fmt()
                .pretty()
                .with_env_filter(filter)
                .with_writer(std::io::stderr)
                .try_init();
        }
        _ => {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(std::io::stderr)
                .try_init();
        }
    }
}

pub async fn run_cli(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Serve(args) => run_serve(args).await,
        Commands::Auth(args) => {
            init_logging(&LoggingConfig::default());
            run_auth(args)
        }
        Commands::Doctor(args) => {
            init_logging(&LoggingConfig::default());
            run_doctor(args)
        }
        Commands::Audit(args) => {
            init_logging(&LoggingConfig::default());
            run_audit(args)
        }
    }
}

async fn run_serve(args: ServeArgs) -> Result<()> {
    if !args.stdio && !args.http {
        bail!("please specify either --stdio or --http");
    }

    let mut cfg = AppConfig::load(args.config.as_deref())?;
    if let Some(bind) = args.bind {
        cfg.server.bind = bind;
    }
    init_logging(&cfg.logging);
    let default_user_id = match args.user {
        Some(ref u) => {
            if !cfg.auth.users.is_empty() && !cfg.auth.users.contains_key(u) {
                bail!("unknown user '{u}' in auth.users");
            }
            u.clone()
        }
        None => "default".to_string(),
    };
    let config = Arc::new(cfg);
    let db = Database::open(&config.server.db_path)?;
    let policy = Arc::new(PolicyEngine::new(
        &config.policy,
        config.server.max_output_chars,
    )?);
    let queue = TaskQueue::new(db.clone(), config.clone(), policy);
    let server = MmcpServer::with_options(queue.clone(), None, default_user_id)?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let worker_handle = queue.spawn_worker(shutdown_rx);

    let res = if args.stdio {
        tracing::info!(
            custom_tools = server.custom_tool_count(),
            "starting mmcp over stdio"
        );
        serve_stdio(server).await
    } else {
        let bind_addr = config.server.bind.clone();
        let router = build_http_router(config.clone(), db, server);
        let listener = tokio::net::TcpListener::bind(&bind_addr)
            .await
            .with_context(|| format!("failed to bind HTTP listener on {bind_addr}"))?;
        tracing::info!(
            bind = %bind_addr,
            public_url = %config.public_url_trimmed(),
            auth_mode = %config.auth.mode,
            "starting mmcp Streamable HTTP server"
        );
        axum::serve(listener, router)
            .with_graceful_shutdown(shutdown_signal())
            .await
            .context("HTTP server error")
    };

    let _ = shutdown_tx.send(true);
    let _ = worker_handle.await;
    res
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("received shutdown signal");
}

fn run_auth(args: AuthArgs) -> Result<()> {
    match args.command {
        AuthCommands::HashPassword { password } => {
            let pwd = match password {
                Some(p) => p,
                None => {
                    eprint!("Enter password: ");
                    let _ = io::stderr().flush();
                    let mut buf = String::new();
                    io::stdin()
                        .read_line(&mut buf)
                        .context("failed to read password from stdin")?;
                    buf.trim_end_matches(&['\r', '\n'][..]).to_string()
                }
            };
            if pwd.is_empty() {
                bail!("password cannot be empty");
            }
            let hash = hash_password(&pwd)?;
            println!("{hash}");
            Ok(())
        }
        AuthCommands::CreateToken => {
            println!("{}", create_static_token());
            Ok(())
        }
    }
}

fn run_doctor(args: DoctorArgs) -> Result<()> {
    println!("mmcp doctor");
    println!("-----------");

    let cfg = AppConfig::load(args.config.as_deref())?;
    println!("[OK] Config loaded");
    println!("     bind       : {}", cfg.server.bind);
    println!("     public_url : {}", cfg.public_url_trimmed());
    println!("     db_path    : {}", cfg.server.db_path.display());
    println!("     auth.mode  : {}", cfg.auth.mode);
    println!(
        "     logging    : level={}, format={}",
        cfg.logging.level, cfg.logging.format
    );
    println!(
        "     retention  : tasks={}d/{}rows, audit={}d/{}rows, full_output_cap={}B, cleanup={}s",
        cfg.retention.tasks_max_days,
        cfg.retention.tasks_max_rows,
        cfg.retention.audit_max_days,
        cfg.retention.audit_max_rows,
        cfg.retention.max_full_output_bytes,
        cfg.retention.cleanup_interval_secs
    );

    if cfg.auth.users.is_empty() {
        if cfg.auth.mode == "oauth" && cfg.auth.password_hash.trim().is_empty() {
            println!(
                "[WARN] auth.mode is 'oauth' (single-user) but auth.password_hash is empty (run `mmcp auth hash-password`)"
            );
        } else {
            println!("[OK] Auth configuration looks valid (single-user mode)");
        }
    } else {
        let names: Vec<&str> = cfg.auth.users.keys().map(String::as_str).collect();
        println!(
            "[OK] Multi-user RBAC enabled: {} user(s) ({})",
            cfg.auth.users.len(),
            names.join(", ")
        );
        for (uname, ucfg) in &cfg.auth.users {
            if ucfg.password_hash.trim().is_empty() {
                println!("[WARN] user '{uname}' has an empty password_hash");
            }
            if let Some(ref os_user) = ucfg.os_user {
                match validate_os_user(os_user) {
                    Ok(_) => println!("     user '{uname}': os_user='{os_user}' [OK]"),
                    Err(e) => println!("[WARN] user '{uname}': invalid os_user: {e}"),
                }
            }
        }
    }

    match PolicyEngine::new(&cfg.policy, cfg.server.max_output_chars) {
        Ok(_) => println!(
            "[OK] Policy engine initialized (allow_raw_shell={}, max_output_chars={})",
            cfg.policy.allow_raw_shell, cfg.server.max_output_chars
        ),
        Err(e) => println!("[ERR] Policy configuration invalid: {e:#}"),
    }

    match Database::open(&cfg.server.db_path) {
        Ok(db) => {
            let tasks = db.count_tasks().unwrap_or(0);
            let audits = db.count_audit_logs().unwrap_or(0);
            let db_bytes = std::fs::metadata(&cfg.server.db_path)
                .map(|m| m.len())
                .unwrap_or(0);
            println!(
                "[OK] SQLite DB ready (tasks={tasks}, audit_logs={audits}, size={db_bytes} bytes)"
            );
        }
        Err(e) => println!("[ERR] SQLite DB error: {e:#}"),
    }

    for (name, target) in &cfg.targets {
        match target.kind {
            TargetKind::Local => println!(
                "[OK] Target '{name}': local (default_cwd={:?}, allowed_cwds={})",
                target.default_cwd,
                target.allowed_cwds.len()
            ),
            TargetKind::Ssh => println!(
                "[OK] Target '{name}': ssh (host={:?}, allowed_cwds={})",
                target.ssh_host,
                target.allowed_cwds.len()
            ),
        }
    }

    println!(
        "[OK] Sites configured: {} (plugins.site={})",
        cfg.sites.len(),
        cfg.plugins.site
    );
    for (name, site) in &cfg.sites {
        println!(
            "     site '{name}': target={}, kind={:?}, service={:?}, use_sudo={}, deploy={}",
            site.target,
            site.kind,
            site.service,
            site.use_sudo,
            site.deploy_cmd
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
        );
    }

    if cfg.policy.github_allowed_owners.is_empty() {
        println!(
            "[INFO] GitHub plugin (plugins.github={}): github_allowed_owners is empty (all owners allowed)",
            cfg.plugins.github
        );
    } else {
        println!(
            "[OK] GitHub plugin (plugins.github={}): allowed owners = {:?}",
            cfg.plugins.github, cfg.policy.github_allowed_owners
        );
    }

    if let Some(ref dir) = cfg.plugins.custom_tools_dir {
        match load_custom_tools(dir) {
            Ok(tools) => println!(
                "[OK] Custom YAML tools in {}: {} loaded",
                dir.display(),
                tools.len()
            ),
            Err(e) => println!("[ERR] Custom YAML tools error: {e:#}"),
        }
    }

    for bin in ["ssh", "gh"] {
        let found = Command::new("which")
            .arg(bin)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if found {
            println!("[OK] Binary '{bin}' found in PATH");
        } else {
            println!("[INFO] Binary '{bin}' not found in PATH");
        }
    }

    Ok(())
}

fn run_audit(args: AuditArgs) -> Result<()> {
    let cfg = AppConfig::load(args.config.as_deref())?;
    let db = Database::open(&cfg.server.db_path)?;
    let entries = db.query_audit_logs(args.limit, args.user.as_deref(), args.tool.as_deref())?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(());
    }

    if entries.is_empty() {
        println!("No audit log entries found.");
        return Ok(());
    }

    println!(
        "{:<24} {:<10} {:<10} {:<16} {:<8} {:<6} {:<8} SUMMARY",
        "TIMESTAMP", "USER", "OS_USER", "TOOL", "TARGET", "EXIT", "DUR_MS"
    );
    for e in entries {
        let ts = e.timestamp.chars().take(24).collect::<String>();
        let os_u = e.os_user.as_deref().unwrap_or("-");
        let exit = e
            .exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "-".to_string());
        let summary = e
            .error_summary
            .as_deref()
            .or(e.args_summary.as_deref())
            .unwrap_or("-");
        let compact: String = summary.replace('\n', " ").chars().take(80).collect();
        println!(
            "{:<24} {:<10} {:<10} {:<16} {:<8} {:<6} {:<8} {}",
            ts, e.user_id, os_u, e.tool, e.target, exit, e.duration_ms, compact
        );
    }

    Ok(())
}
