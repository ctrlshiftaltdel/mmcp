use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::watch;

use crate::config::{TargetConfig, TargetKind, validate_os_user};

/// Maximum bytes captured in memory per subprocess stdout/stderr pipe (2 MiB).
pub const MAX_PIPE_CAPTURE_BYTES: usize = 2 * 1024 * 1024;

/// Reads from `reader` up to `max_bytes`, then drains any remaining bytes into a fixed 8 KiB
/// scratch buffer until EOF so the child process never blocks or gets SIGPIPE.
pub async fn read_pipe_bounded<R: AsyncRead + Unpin>(mut reader: R, max_bytes: usize) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut dropped: usize = 0;

    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < max_bytes {
                    let take = n.min(max_bytes - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                    dropped += n - take;
                } else {
                    dropped += n;
                }
            }
            Err(_) => break,
        }
    }

    let mut out = String::from_utf8_lossy(&buf).into_owned();
    if dropped > 0 {
        out.push_str(&format!(
            "\n... [output capture capped at {max_bytes} bytes; {dropped} bytes discarded] ...\n"
        ));
    }
    out
}

#[derive(Debug, Clone)]
pub struct CommandOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub duration_ms: i64,
}

/// Executes a command on either a `local` or `ssh` target.
///
/// On Unix, the spawned child runs in its own process group (`process_group(0)`),
/// so timeout or cancellation cleans up the entire process tree via `killpg`.
pub async fn run_target_command<F>(
    target: &TargetConfig,
    command: &str,
    cwd: &str,
    timeout: Duration,
    mut cancel_rx: watch::Receiver<bool>,
    os_user: Option<&str>,
    on_pid: F,
) -> Result<CommandOutput>
where
    F: FnOnce(u32),
{
    let started = Instant::now();
    let mut cmd = build_command(target, command, cwd, os_user)?;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().context("failed to spawn command process")?;
    let pid = child.id();
    if let Some(p) = pid {
        on_pid(p);
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_task = tokio::spawn(async move {
        match stdout_pipe {
            Some(out) => read_pipe_bounded(out, MAX_PIPE_CAPTURE_BYTES).await,
            None => String::new(),
        }
    });

    let stderr_task = tokio::spawn(async move {
        match stderr_pipe {
            Some(err) => read_pipe_bounded(err, MAX_PIPE_CAPTURE_BYTES).await,
            None => String::new(),
        }
    });

    let mut timed_out = false;
    let mut cancelled = false;
    let mut exit_code: Option<i32> = None;

    let sleep = tokio::time::sleep(timeout);
    tokio::pin!(sleep);

    if *cancel_rx.borrow() {
        cancelled = true;
        terminate_child(&mut child, pid).await;
    } else {
        tokio::select! {
            status = child.wait() => {
                match status {
                    Ok(st) => exit_code = st.code(),
                    Err(e) => return Err(e.into()),
                }
            }
            _ = &mut sleep => {
                timed_out = true;
                terminate_child(&mut child, pid).await;
            }
            changed = cancel_rx.changed() => {
                if changed.is_ok() && *cancel_rx.borrow() {
                    cancelled = true;
                    terminate_child(&mut child, pid).await;
                } else if let Ok(st) = child.wait().await {
                    exit_code = st.code();
                }
            }
        }
    }

    let stdout = stdout_task.await.unwrap_or_default();
    let stderr = stderr_task.await.unwrap_or_default();
    let duration_ms = started.elapsed().as_millis() as i64;

    Ok(CommandOutput {
        stdout,
        stderr,
        exit_code,
        timed_out,
        cancelled,
        duration_ms,
    })
}

/// Pure helper returning `(program, argv)` for local command execution,
/// wrapping with `sudo -n -u <os_user> -H -- sh -c <cmd>` when `os_user` is `Some`.
pub fn build_local_command_spec(
    target: &TargetConfig,
    command: &str,
    os_user: Option<&str>,
) -> Result<(String, Vec<String>)> {
    if let Some(u) = os_user {
        let safe_user = validate_os_user(u)?;
        let shell = match target.shell.as_deref() {
            None | Some("/bin/sh") | Some("") => "sh",
            Some(custom) => custom,
        };
        Ok((
            "sudo".to_string(),
            vec![
                "-n".to_string(),
                "-u".to_string(),
                safe_user.to_string(),
                "-H".to_string(),
                "--".to_string(),
                shell.to_string(),
                "-c".to_string(),
                command.to_string(),
            ],
        ))
    } else {
        let shell = target.shell.as_deref().unwrap_or("/bin/sh");
        Ok((
            shell.to_string(),
            vec!["-c".to_string(), command.to_string()],
        ))
    }
}

fn build_command(
    target: &TargetConfig,
    command: &str,
    cwd: &str,
    os_user: Option<&str>,
) -> Result<Command> {
    match target.kind {
        TargetKind::Local => {
            let (program, args) = build_local_command_spec(target, command, os_user)?;
            let mut cmd = Command::new(program);
            cmd.args(args);
            if !cwd.is_empty() {
                cmd.current_dir(cwd);
            }
            for (k, v) in &target.env {
                cmd.env(k, v);
            }
            Ok(cmd)
        }
        TargetKind::Ssh => {
            let ssh_host = target
                .ssh_host
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow::anyhow!("ssh target is missing 'ssh_host'"))?;

            let control_path = target
                .control_path
                .as_deref()
                .unwrap_or("/tmp/mmcp-ssh-%r@%h:%p");
            let control_persist = target.control_persist.as_deref().unwrap_or("5m");

            let mut cmd = Command::new("ssh");
            cmd.arg("-o")
                .arg("ControlMaster=auto")
                .arg("-o")
                .arg(format!("ControlPath={control_path}"))
                .arg("-o")
                .arg(format!("ControlPersist={control_persist}"))
                .arg("-o")
                .arg("BatchMode=yes")
                .arg("-o")
                .arg("ConnectTimeout=15")
                .arg(ssh_host);

            let remote_cmd = if !cwd.is_empty() && cwd != "." {
                format!("cd {} && {}", shell_single_quote(cwd), command)
            } else {
                command.to_string()
            };
            cmd.arg(remote_cmd);
            Ok(cmd)
        }
    }
}

pub fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

pub(crate) async fn terminate_child(child: &mut tokio::process::Child, pid: Option<u32>) {
    #[cfg(unix)]
    if let Some(p) = pid {
        let pgid = p as libc::pid_t;
        // Safety: sending SIGTERM to the child's own process group (created with process_group(0)).
        unsafe {
            libc::killpg(pgid, libc::SIGTERM);
        }
        let wait_res = tokio::time::timeout(Duration::from_millis(250), child.wait()).await;
        if wait_res.is_err() {
            unsafe {
                libc::killpg(pgid, libc::SIGKILL);
            }
            let _ = child.wait().await;
        }
        return;
    }

    let _ = child.kill().await;
    let _ = child.wait().await;
}

/// Resolves the target config and effective `cwd` for a request.
pub fn resolve_target<'a>(
    targets: &'a std::collections::BTreeMap<String, TargetConfig>,
    default_target: &str,
    requested_target: Option<&str>,
    requested_cwd: Option<&str>,
) -> Result<(String, &'a TargetConfig, String)> {
    let name = requested_target
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(default_target);
    let cfg = targets
        .get(name)
        .ok_or_else(|| anyhow::anyhow!("unknown target '{name}'"))?;

    let cwd = requested_cwd
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string)
        .or_else(|| cfg.default_cwd.clone())
        .unwrap_or_else(|| match cfg.kind {
            TargetKind::Local => std::env::current_dir()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| ".".to_string()),
            TargetKind::Ssh => ".".to_string(),
        });

    if name.is_empty() {
        bail!("target name cannot be empty");
    }

    Ok((name.to_string(), cfg, cwd))
}
