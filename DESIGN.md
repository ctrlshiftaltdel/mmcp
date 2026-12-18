# mmcp (Multi-purpose MCP) — Architecture & Design

## 1. Goal & Positioning
`mmcp` is a single-binary Rust MCP gateway inspired by `agy-bus` ("thin MCP layer + SQLite async task queue + deterministic host worker"), upgraded for:
- **Dual transport**: `stdio` (local Gemini Desktop / CLI / IDE) and **Streamable HTTP** (`/mcp`, remote Gemini Web / Mobile App / CLI).
- **Gemini Web OAuth 2.1 compatibility**: built-in single-user OAuth 2.1 + PKCE (`S256`) + Dynamic Client Registration (RFC 7591) + `/.well-known/oauth-authorization-server` + non-rotating persistent Refresh Token, plus optional external/proxy Bearer JWT mode.
- **Hybrid plugin system**: compiled core plugins (`core`, `shell`, `site`, `github`) + declarative YAML tools (`tools.d/*.yaml`) for zero-recompile extensions.
- **3-tier security & audit**: `readOnlyHint` / `destructiveHint` aligned with Gemini Web's `Always allow` / `Always ask`, target/cwd/repo allowlists, secret redaction, and SQLite audit logging.

## 2. Core Architecture
- **CLI (`src/cli.rs`)**:
  - `mmcp serve --stdio [--config config.yaml]`
  - `mmcp serve --http --bind 127.0.0.1:8787 [--config config.yaml]`
  - `mmcp auth init-password` / `mmcp auth create-token`
  - `mmcp doctor` (verifies config, SQLite DB, targets, `gh` / `ssh` availability)
- **Config (`src/config.rs`)**:
  - YAML config with `server`, `auth`, `policy`, `targets`, `sites`, `plugins`, and `custom_tools_dir`.
- **SQLite Engine (`src/db.rs`, `src/queue.rs`)**:
  - `rusqlite` (bundled, WAL mode) storing:
    - `tasks`: async task queue (`id`, `tool`, `target`, `cwd`, `status`, `command`, `stdout_tail`, `stderr_tail`, `exit_code`, `created_at`, `started_at`, `finished_at`, `pid`).
    - `oauth_clients`, `oauth_codes`, `oauth_tokens`: OAuth 2.1 + DCR + persistent refresh token state.
    - `audit_logs`: full tool invocation history (timestamp, client, tool, args_hash, target, exit_code, duration_ms).
  - Per-`(target, cwd)` write lock serialization + `read_only=true` concurrent fast path.
  - Background worker loop with graceful Unix process-group termination (`killpg`) on cancel/timeout.
  - Output truncation (`<= 4000` chars) with head+tail preservation to protect LLM context.
- **OAuth 2.1 Server (`src/auth.rs`)**:
  - `GET /.well-known/oauth-authorization-server` (HTTP 200 JSON)
  - `GET /.well-known/oauth-protected-resource` (RFC 9728 metadata)
  - `POST /oauth/register` (RFC 7591 Dynamic Client Registration)
  - `GET /oauth/authorize` & `POST /oauth/authorize` (consent + single-user password verification, validates PKCE `S256` + Google redirect URI allowlist)
  - `POST /oauth/token` (`authorization_code` with PKCE `code_verifier` verification, and `refresh_token` returning the **same** refresh token with extended expiry for Persistent Linking)
  - `POST /oauth/revoke`
  - Bearer middleware protecting `/mcp` (returns `401 Unauthorized` with `WWW-Authenticate: Bearer resource_metadata="..."`).
- **Policy & Redaction (`src/policy.rs`)**:
  - Allowed `cwd` prefixes per target, denied dangerous command patterns, GitHub owner/repo allowlist, secret env var redaction.
- **Targets (`src/targets.rs`)**:
  - `local`: `tokio::process::Command` in own process group.
  - `ssh`: invokes host `ssh` with `ControlMaster=auto` and configured alias (inherits `~/.ssh/config` & agent).
- **MCP Server & Plugins (`src/mcp.rs`, `src/plugins/`)**:
  - Built on official `rmcp` (v3.x) + `axum` (`StreamableHttpService` for HTTP, `(stdin(), stdout())` for stdio).
  - **Phase 1 (MVP)**:
    - `core`: `task_status`, `task_list`, `task_cancel`
    - `shell`: `run_command` (sync fast-path with `read_only` flag & timeout), `enqueue_command` (async SQLite queue)
    - `custom`: dynamic YAML tools loader (`tools.d/*.yaml`)
  - **Phase 2**:
    - `site`: `site_list`, `site_status`, `site_logs`, `site_control`, `site_deploy` (declarative `sites.yaml`)
    - `github`: `gh_repo_info`, `gh_pr_list`, `gh_pr_ops`, `gh_issue_ops`, `gh_ci_status`
  - **Phase 3**:
    - Docker + Caddy / Cloudflare Tunnel deployment templates, config hot-reload, additional plugins.
