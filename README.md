# mmcp (Multi-purpose MCP)

Single-binary Rust MCP gateway supporting both **stdio** (Gemini Desktop / CLI / IDE) and **Streamable HTTP** (`/mcp` with Gemini Web–compatible OAuth 2.1 + PKCE + DCR + Persistent Linking), backed by a SQLite async task queue and declarative YAML tools.

## Quickstart

### 1. Build
```bash
cargo build --release --offline
```

### 2. Local `stdio` Mode (Gemini CLI / Desktop / IDE)
Copy `config.example.yaml` to `config.yaml` (optional; defaults work out of the box), then register `mmcp`:
```json
{
  "mcpServers": {
    "mmcp": {
      "command": "/path/to/mmcp",
      "args": ["serve", "--stdio", "--config", "/path/to/config.yaml"]
    }
  }
}
```

### 3. Remote HTTP Mode (Gemini Web + OAuth 2.1)
1. Generate an Argon2id password hash and paste it into `auth.password_hash` in `config.yaml`:
   ```bash
   mmcp auth hash-password
   ```
   (Optional) Generate a static Bearer token for CLI/automation clients:
   ```bash
   mmcp auth create-token
   ```
2. Set `server.public_url` in `config.yaml` to your HTTPS URL (e.g. `https://mcp.example.com` behind Caddy or Cloudflare Tunnel).
3. Verify your setup:
   ```bash
   mmcp doctor --config config.yaml
   ```
4. Start the HTTP server:
   ```bash
   mmcp serve --http --bind 127.0.0.1:8787 --config config.yaml
   ```
5. In Gemini Web, add the remote MCP server URL `https://mcp.example.com/mcp` and complete the OAuth 2.1 login prompt.

### 4. Declarative YAML Tools (`tools.d/*.yaml`)
Drop YAML files into `plugins.custom_tools_dir` (`./tools.d` by default) to expose custom commands without recompiling:
```yaml
name: disk_usage
description: "Check disk usage for a path"
read_only: true
command: "df -h {{path}}"
args:
  - name: path
    type: string
    default: "."
```

## Built-in Tools

| Plugin | Tool | Read-Only | Destructive | Description |
| --- | --- | --- | --- | --- |
| `shell` | `run_command` | No | Yes | Sync shell execution (hidden when `policy.allow_raw_shell: false`) |
| `shell` | `enqueue_command` | No | Yes | Async SQLite-queued shell execution (hidden when `allow_raw_shell: false`) |
| `core` | `task_status` | Yes | No | Inspect async task status and output (`include_full_output` optional) |
| `core` | `task_list` | Yes | No | List recent tasks with optional status filter |
| `core` | `task_cancel` | No | Yes | Cancel queued or running tasks (Unix `killpg`) |
| `site` | `site_list` | Yes | No | List configured sites and capabilities |
| `site` | `site_status` | Yes | No | Check service status (`systemd`/`docker`/`docker_compose`/`custom`) + `health_url` |
| `site` | `site_logs` | Yes | No | Fetch service logs (`lines` 1..=500, optional `since`) |
| `site` | `site_control` | No | Yes | `start` / `stop` / `restart` / `reload` (runs `validate_before_reload` before reload) |
| `site` | `site_deploy` | No | Yes | Run `deploy_cmd` (async SQLite queue by default) |
| `github` | `gh_repo_info` | Yes | No | Repository metadata via `gh repo view` |
| `github` | `gh_pr_list` | Yes | No | List pull requests via `gh pr list` |
| `github` | `gh_pr_ops` | No | Yes | PR `view` / `comment` / `create` / `merge` / `close` |
| `github` | `gh_issue_ops` | No | Yes | Issue `list` / `view` / `create` / `comment` / `close` |
| `github` | `gh_ci_status` | Yes | No | GitHub Actions runs (`gh run list`) or PR checks (`gh pr checks`) |

## Debian/Ubuntu `systemd` + `nginx` Example
With `policy.allow_raw_shell: false`, raw shell tools are hidden while `site_*`, `gh_*`, `task_*`, and `tools.d/*.yaml` remain fully operational:
```yaml
policy:
  allow_raw_shell: false
  github_allowed_owners: ["my-org"]

targets:
  prod:
    kind: "ssh"
    ssh_host: "ubuntu-prod"
    allowed_cwds: ["/srv/app", "/etc/nginx"]

sites:
  web-nginx:
    target: "prod"
    kind: "systemd"
    service: "nginx"
    cwd: "/etc/nginx"
    use_sudo: true
    health_url: "https://example.com/healthz"
    validate_before_reload: "sudo -n nginx -t"
    deploy_cmd: "cd /srv/app && git pull --ff-only && sudo -n systemctl reload nginx"
```

## Multi-User RBAC & Per-User `os_user` Mapping
Define `auth.users` in `config.yaml` to enable multi-user OAuth login (Username + Password), per-user RBAC (`allow_raw_shell`, `allowed_plugins`, `allowed_sites`, `allowed_targets`, `allowed_cwds`, `github_allowed_owners`), task isolation, and OS-level execution via `sudo -n -u <os_user> -H -- ...`:
```yaml
auth:
  mode: "oauth"
  users:
    elsa:
      password_hash: "$argon2id$..."
      os_user: "elsa"
      allow_raw_shell: true
      allowed_plugins: ["core", "shell", "site", "github", "custom"]
      allowed_sites: ["*"]
      allowed_targets: ["*"]
    agents:
      password_hash: "$argon2id$..."
      os_user: "agents"
      allow_raw_shell: false
      allowed_cwds: ["/srv/agents-workspace"]
      allowed_plugins: ["core", "site", "github"]
      allowed_sites: ["staging-app"]
      allowed_targets: ["local"]
      github_allowed_owners: ["agents-sandbox"]
```
Grant the `mmcp` service account passwordless `sudo` for the target OS users in `/etc/sudoers.d/mmcp` (e.g., `mmcp ALL=(elsa,agents) NOPASSWD: ALL`). In `--stdio` mode, pass `--user <name>` to impersonate a configured user. Leave `auth.users` empty for single-user backward-compatible mode (`default`).
