use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use regex::Regex;

use crate::config::{PolicyConfig, TargetConfig};

#[derive(Debug, Clone)]
pub struct PolicyEngine {
    pub allow_raw_shell: bool,
    pub max_output_chars: usize,
    denied_patterns: Vec<Regex>,
    redact_patterns: Vec<Regex>,
}

impl PolicyEngine {
    pub fn new(policy: &PolicyConfig, max_output_chars: usize) -> Result<Self> {
        let mut denied_patterns = Vec::with_capacity(policy.denied_command_patterns.len());
        for pat in &policy.denied_command_patterns {
            let re = Regex::new(pat)
                .with_context(|| format!("invalid denied_command_patterns regex: {pat}"))?;
            denied_patterns.push(re);
        }

        // Built-in secret redaction patterns
        let builtin_redact = [
            // KEY=value style secrets (AWS, OpenAI, GitHub, generic tokens/passwords/keys)
            r#"(?i)\b([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH)[A-Z0-9_]*)\s*=\s*([^\s'"]+)"#,
            // Authorization: Bearer <token>
            r"(?i)(Authorization\s*:\s*Bearer\s+)([A-Za-z0-9._\-~+/]+=*)",
            // GitHub PATs
            r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,})\b",
            // OpenAI / Anthropic / Stripe style sk- keys
            r"\b(sk-[A-Za-z0-9_\-]{20,})\b",
            // AWS Access Key IDs
            r"\b(AKIA[0-9A-Z]{16})\b",
            // PEM private key blocks
            r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        ];

        let mut redact_patterns = Vec::new();
        for pat in builtin_redact {
            redact_patterns.push(Regex::new(pat).expect("builtin redact regex must compile"));
        }
        for pat in &policy.extra_redact_patterns {
            let re = Regex::new(pat)
                .with_context(|| format!("invalid extra_redact_patterns regex: {pat}"))?;
            redact_patterns.push(re);
        }

        Ok(Self {
            allow_raw_shell: policy.allow_raw_shell,
            max_output_chars: max_output_chars.max(64),
            denied_patterns,
            redact_patterns,
        })
    }

    /// Validates that raw shell execution is enabled, command does not match any denied regex,
    /// and `cwd` is within the target's `allowed_cwds` (if configured).
    pub fn check_shell_command(
        &self,
        command: &str,
        cwd: &str,
        target: &TargetConfig,
        is_raw_shell: bool,
    ) -> Result<()> {
        self.check_shell_command_with_overrides(
            command,
            cwd,
            target,
            is_raw_shell,
            self.allow_raw_shell,
            None,
        )
    }

    pub fn check_shell_command_with_overrides(
        &self,
        command: &str,
        cwd: &str,
        target: &TargetConfig,
        is_raw_shell: bool,
        allow_raw_shell: bool,
        user_allowed_cwds: Option<&[String]>,
    ) -> Result<()> {
        if is_raw_shell && !allow_raw_shell {
            bail!("raw shell execution is disabled by policy (policy.allow_raw_shell = false)");
        }

        for re in &self.denied_patterns {
            if re.is_match(command) {
                bail!("command rejected by policy deny pattern: {}", re.as_str());
            }
        }

        self.check_cwd_with_override(cwd, target, user_allowed_cwds)?;
        Ok(())
    }

    pub fn check_cwd(&self, cwd: &str, target: &TargetConfig) -> Result<()> {
        self.check_cwd_with_override(cwd, target, None)
    }

    pub fn check_cwd_with_override(
        &self,
        cwd: &str,
        target: &TargetConfig,
        user_allowed_cwds: Option<&[String]>,
    ) -> Result<()> {
        let allowed_list: &[String] = match user_allowed_cwds {
            Some(list) => list,
            None => &target.allowed_cwds,
        };
        if allowed_list.is_empty() {
            return Ok(());
        }

        let candidate = normalize_path_for_check(Path::new(cwd));
        for allowed in allowed_list {
            let prefix = normalize_path_for_check(Path::new(allowed));
            if candidate.starts_with(&prefix) {
                return Ok(());
            }
        }

        bail!(
            "cwd '{}' is not permitted; allowed prefixes: {:?}",
            cwd,
            allowed_list
        );
    }

    /// Redacts known secret patterns from output or environment text.
    pub fn redact_secrets(&self, input: &str) -> String {
        let mut out = input.to_string();
        for (idx, re) in self.redact_patterns.iter().enumerate() {
            out = match idx {
                // KEY=value -> KEY=[REDACTED]
                0 => re.replace_all(&out, "$1=[REDACTED]").into_owned(),
                // Authorization: Bearer <tok> -> Authorization: Bearer [REDACTED]
                1 => re.replace_all(&out, "${1}[REDACTED]").into_owned(),
                _ => re.replace_all(&out, "[REDACTED]").into_owned(),
            };
        }
        out
    }

    /// Truncates output to at most `self.max_output_chars` characters, preserving head + tail.
    pub fn truncate_output(&self, input: &str) -> String {
        truncate_head_tail(input, self.max_output_chars)
    }

    /// Redacts secrets first, then truncates.
    pub fn sanitize_and_truncate(&self, input: &str) -> String {
        let redacted = self.redact_secrets(input);
        self.truncate_output(&redacted)
    }
}

/// Truncates `input` to `<= max_chars` Unicode scalar values, preserving both head and tail.
pub fn truncate_head_tail(input: &str, max_chars: usize) -> String {
    let total_chars = input.chars().count();
    if total_chars <= max_chars {
        return input.to_string();
    }

    let omitted = total_chars.saturating_sub(max_chars);
    let marker = format!("\n... [truncated {omitted} chars] ...\n");
    let marker_len = marker.chars().count();

    if max_chars <= marker_len + 4 {
        return input.chars().take(max_chars).collect();
    }

    let budget = max_chars - marker_len;
    let head_len = budget / 2;
    let tail_len = budget - head_len;

    let head: String = input.chars().take(head_len).collect();
    let tail: String = input
        .chars()
        .skip(total_chars.saturating_sub(tail_len))
        .collect();

    format!("{head}{marker}{tail}")
}

/// Truncates `input` to `<= max_bytes` UTF-8 bytes without splitting multi-byte characters,
/// preserving both head and tail with a `[truncated ... bytes]` marker.
/// When `max_bytes == 0`, returns `input` unchanged (unlimited).
pub fn truncate_bytes_head_tail(input: &str, max_bytes: usize) -> String {
    if max_bytes == 0 || input.len() <= max_bytes {
        return input.to_string();
    }

    // Reserve space for the marker using an upper-bound omitted byte count.
    let approx_omitted = input.len().saturating_sub(max_bytes);
    let marker = format!("\n... [truncated {approx_omitted} bytes] ...\n");

    if max_bytes <= marker.len() + 8 {
        let mut end = max_bytes.min(input.len());
        while end > 0 && !input.is_char_boundary(end) {
            end -= 1;
        }
        return input[..end].to_string();
    }

    let budget = max_bytes - marker.len();
    let head_budget = budget / 2;
    let tail_budget = budget - head_budget;

    let mut head_end = head_budget.min(input.len());
    while head_end > 0 && !input.is_char_boundary(head_end) {
        head_end -= 1;
    }

    let mut tail_start = input.len().saturating_sub(tail_budget);
    while tail_start < input.len() && !input.is_char_boundary(tail_start) {
        tail_start += 1;
    }

    if tail_start <= head_end {
        return input.to_string();
    }

    let actual_omitted = tail_start - head_end;
    let final_marker = format!("\n... [truncated {actual_omitted} bytes] ...\n");
    // Ensure final result never exceeds max_bytes even if actual_omitted has more digits
    let combined = format!("{}{final_marker}{}", &input[..head_end], &input[tail_start..]);
    if combined.len() <= max_bytes {
        return combined;
    }

    // Trim a few bytes from head if digit count grew
    let overflow = combined.len() - max_bytes;
    let mut adj_head = head_end.saturating_sub(overflow);
    while adj_head > 0 && !input.is_char_boundary(adj_head) {
        adj_head -= 1;
    }
    let adj_omitted = tail_start.saturating_sub(adj_head);
    let adj_marker = format!("\n... [truncated {adj_omitted} bytes] ...\n");
    format!("{}{adj_marker}{}", &input[..adj_head], &input[tail_start..])
}

fn normalize_path_for_check(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(curr) = std::env::current_dir() {
        curr.join(path)
    } else {
        path.to_path_buf()
    };

    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}
