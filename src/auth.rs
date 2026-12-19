use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{Form, Query, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::Utc;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use url::Url;

use crate::config::AppConfig;
use crate::db::{Database, OAuthClient, OAuthCode, OAuthToken};

const MAX_OAUTH_CLIENTS: i64 = 500;
const ARGON2_MAX_CONCURRENT: usize = 4;

#[derive(Debug)]
struct SlidingWindowLimiter {
    window: Duration,
    max_requests: usize,
    buckets: Mutex<HashMap<String, Vec<Instant>>>,
}

impl SlidingWindowLimiter {
    fn new(max_requests: usize, window: Duration) -> Self {
        Self {
            window,
            max_requests,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn check_and_record(&self, key: &str) -> bool {
        let now = Instant::now();
        let cutoff = now.checked_sub(self.window).unwrap_or(now);
        let mut map = self.buckets.lock().expect("rate limiter mutex poisoned");

        if map.len() > 1024 {
            map.retain(|_, timestamps| {
                timestamps.retain(|&t| t > cutoff);
                !timestamps.is_empty()
            });
        }

        let entry = map.entry(key.to_string()).or_default();
        entry.retain(|&t| t > cutoff);
        if entry.len() >= self.max_requests {
            return false;
        }
        entry.push(now);
        true
    }
}

#[derive(Clone)]
pub struct AuthState {
    pub config: Arc<AppConfig>,
    pub db: Database,
    argon2_semaphore: Arc<Semaphore>,
    authorize_limiter: Arc<SlidingWindowLimiter>,
    register_limiter: Arc<SlidingWindowLimiter>,
}

impl AuthState {
    pub fn new(config: Arc<AppConfig>, db: Database) -> Self {
        Self {
            config,
            db,
            argon2_semaphore: Arc::new(Semaphore::new(ARGON2_MAX_CONCURRENT)),
            authorize_limiter: Arc::new(SlidingWindowLimiter::new(15, Duration::from_secs(60))),
            register_limiter: Arc::new(SlidingWindowLimiter::new(10, Duration::from_secs(60))),
        }
    }
}

fn extract_client_ip(headers: &HeaderMap) -> String {
    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return real_ip.to_string();
    }
    if let Some(xff) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return xff.to_string();
    }
    "unknown".to_string()
}

/// Constant-time byte slice equality check (avoids timing side-channels on secrets).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub user_id: String,
    pub client_id: String,
    pub scope: String,
}

pub fn oauth_router(state: AuthState) -> Router {
    Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(well_known_oauth_authorization_server),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(well_known_oauth_protected_resource),
        )
        .route("/oauth/register", post(register_client))
        .route("/oauth/authorize", get(authorize_get).post(authorize_post))
        .route("/oauth/token", post(token_endpoint))
        .route("/oauth/revoke", post(revoke_endpoint))
        .with_state(state)
}

/// Generates an Argon2id password hash string (PHC format).
pub fn hash_password(password: &str) -> Result<String> {
    let mut salt_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|e| anyhow::anyhow!("failed to encode argon2 salt: {e}"))?;
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("failed to hash password: {e}"))?;
    Ok(hash.to_string())
}

/// Verifies a plaintext password against a stored Argon2 PHC hash.
pub fn verify_password(password: &str, stored_hash: &str) -> bool {
    if stored_hash.trim().is_empty() {
        return false;
    }
    let Ok(parsed) = PasswordHash::new(stored_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Generates a URL-safe random token with `num_bytes` bytes of entropy.
pub fn generate_random_token(num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Computes PKCE S256 code challenge from a `code_verifier`.
pub fn pkce_s256_challenge(code_verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

/// Glob-style matcher where `*` matches any sequence of characters.
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Host-safe wildcard matcher where `*` ONLY matches valid DNS label characters
/// `[A-Za-z0-9-]` (never `.`, `/`, `@`, `:`). Comparison is ASCII case-insensitive.
fn host_label_wildcard_match(pattern: &str, host: &str) -> bool {
    let p: Vec<u8> = pattern.as_bytes().iter().map(|b| b.to_ascii_lowercase()).collect();
    let h: Vec<u8> = host.as_bytes().iter().map(|b| b.to_ascii_lowercase()).collect();
    let (mut pi, mut hi) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    let is_label_char = |b: u8| b.is_ascii_alphanumeric() || b == b'-';

    while hi < h.len() {
        if pi < p.len() && p[pi] == h[hi] {
            pi += 1;
            hi += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = hi;
            pi += 1;
        } else if let Some(s) = star_idx
            && is_label_char(h[match_idx])
        {
            pi = s + 1;
            match_idx += 1;
            hi = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn split_authority_host_port(authority: &str) -> Option<(&str, Option<&str>)> {
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &authority[..=close + 1];
        let after = &rest[close + 1..];
        if after.is_empty() {
            return Some((host, None));
        }
        let port = after.strip_prefix(':')?;
        return Some((host, Some(port)));
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        Some((host, Some(port)))
    } else {
        Some((authority, None))
    }
}

fn redirect_pattern_matches(pattern: &str, parsed: &Url, cand_host: &str) -> bool {
    let Some((pat_scheme, rest)) = pattern.split_once("://") else {
        return false;
    };
    if pat_scheme != parsed.scheme() {
        return false;
    }

    let (authority, maybe_path_pat) = match rest.find('/') {
        Some(idx) => (&rest[..idx], Some(&rest[idx..])),
        None => (rest, None),
    };

    let Some((pat_host, pat_port)) = split_authority_host_port(authority) else {
        return false;
    };

    if !host_label_wildcard_match(pat_host, cand_host) {
        return false;
    }

    match pat_port {
        Some("*") => {}
        Some(port_str) => {
            let Ok(expected_port) = port_str.parse::<u16>() else {
                return false;
            };
            if parsed.port() != Some(expected_port) {
                return false;
            }
        }
        None => {
            if parsed.port().is_some() {
                return false;
            }
        }
    }

    if let Some(path_pat) = maybe_path_pat
        && !wildcard_match(path_pat, parsed.path())
    {
        return false;
    }

    true
}

pub fn is_redirect_uri_allowed(uri: &str, patterns: &[String]) -> bool {
    let Ok(parsed) = Url::parse(uri) else {
        return false;
    };
    if !matches!(parsed.scheme(), "https" | "http") {
        return false;
    }
    if parsed.fragment().is_some() {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(cand_host) = parsed.host_str() else {
        return false;
    };
    patterns
        .iter()
        .any(|pat| redirect_pattern_matches(pat, &parsed, cand_host))
}

// --- Metadata Endpoints ---

#[derive(Serialize)]
struct OAuthAuthorizationServerMetadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    registration_endpoint: String,
    revocation_endpoint: String,
    response_types_supported: Vec<&'static str>,
    grant_types_supported: Vec<&'static str>,
    code_challenge_methods_supported: Vec<&'static str>,
    scopes_supported: Vec<&'static str>,
    token_endpoint_auth_methods_supported: Vec<&'static str>,
}

async fn well_known_oauth_authorization_server(
    State(state): State<AuthState>,
) -> Json<OAuthAuthorizationServerMetadata> {
    let base = state.config.public_url_trimmed().to_string();
    Json(OAuthAuthorizationServerMetadata {
        issuer: base.clone(),
        authorization_endpoint: format!("{base}/oauth/authorize"),
        token_endpoint: format!("{base}/oauth/token"),
        registration_endpoint: format!("{base}/oauth/register"),
        revocation_endpoint: format!("{base}/oauth/revoke"),
        response_types_supported: vec!["code"],
        grant_types_supported: vec!["authorization_code", "refresh_token"],
        code_challenge_methods_supported: vec!["S256"],
        scopes_supported: vec!["mcp"],
        token_endpoint_auth_methods_supported: vec![
            "none",
            "client_secret_post",
            "client_secret_basic",
        ],
    })
}

#[derive(Serialize)]
struct OAuthProtectedResourceMetadata {
    resource: String,
    authorization_servers: Vec<String>,
    bearer_methods_supported: Vec<&'static str>,
    scopes_supported: Vec<&'static str>,
}

async fn well_known_oauth_protected_resource(
    State(state): State<AuthState>,
) -> Json<OAuthProtectedResourceMetadata> {
    let base = state.config.public_url_trimmed().to_string();
    Json(OAuthProtectedResourceMetadata {
        resource: format!("{base}/mcp"),
        authorization_servers: vec![base],
        bearer_methods_supported: vec!["header"],
        scopes_supported: vec!["mcp"],
    })
}

// --- RFC 7591 Dynamic Client Registration ---

#[derive(Debug, Deserialize)]
struct RegisterClientRequest {
    redirect_uris: Vec<String>,
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    response_types: Option<Vec<String>>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
}

#[derive(Debug, Serialize)]
struct RegisterClientResponse {
    client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
    client_id_issued_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret_expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_name: Option<String>,
    redirect_uris: Vec<String>,
    grant_types: Vec<String>,
    response_types: Vec<String>,
    token_endpoint_auth_method: String,
}

async fn register_client(
    State(state): State<AuthState>,
    headers: HeaderMap,
    Json(req): Json<RegisterClientRequest>,
) -> Response {
    let client_ip = extract_client_ip(&headers);
    if !state.register_limiter.check_and_record(&client_ip) {
        tracing::warn!(ip = %client_ip, "oauth register rate limit exceeded");
        return oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limit_exceeded",
            "too many client registration requests; please retry later",
        );
    }

    if state.db.count_oauth_clients().unwrap_or(0) >= MAX_OAUTH_CLIENTS {
        tracing::warn!(ip = %client_ip, "oauth register rejected: max client cap reached");
        return oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_clients",
            "maximum registered OAuth clients reached",
        );
    }

    if req.redirect_uris.is_empty() {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must contain at least one URI",
        );
    }

    for uri in &req.redirect_uris {
        if !is_redirect_uri_allowed(uri, &state.config.auth.allowed_redirect_uris) {
            tracing::warn!(redirect_uri = %uri, "oauth register rejected disallowed redirect_uri");
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                &format!("redirect_uri '{uri}' is not allowed"),
            );
        }
    }

    let grant_types = req.grant_types.unwrap_or_else(|| {
        vec![
            "authorization_code".to_string(),
            "refresh_token".to_string(),
        ]
    });
    let response_types = req
        .response_types
        .unwrap_or_else(|| vec!["code".to_string()]);
    let auth_method = req
        .token_endpoint_auth_method
        .unwrap_or_else(|| "none".to_string());

    let client_id = format!("mmcp_{}", generate_random_token(18));
    let (client_secret, client_secret_hash, secret_expires_at) = if auth_method == "none" {
        (None, None, None)
    } else {
        let secret = generate_random_token(32);
        let hash = sha256_hex(&secret);
        (Some(secret), Some(hash), Some(0))
    };

    let now = Utc::now().timestamp();
    let client = OAuthClient {
        client_id: client_id.clone(),
        client_secret_hash,
        client_name: req.client_name.clone(),
        redirect_uris: req.redirect_uris.clone(),
        grant_types: grant_types.clone(),
        response_types: response_types.clone(),
        token_endpoint_auth_method: auth_method.clone(),
        created_at: now,
    };

    if let Err(e) = state.db.insert_oauth_client(&client) {
        tracing::error!("failed to insert oauth client: {e:#}");
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "failed to persist client registration",
        );
    }

    (
        StatusCode::CREATED,
        Json(RegisterClientResponse {
            client_id,
            client_secret,
            client_id_issued_at: now,
            client_secret_expires_at: secret_expires_at,
            client_name: req.client_name,
            redirect_uris: req.redirect_uris,
            grant_types,
            response_types,
            token_endpoint_auth_method: auth_method,
        }),
    )
        .into_response()
}

// --- /oauth/authorize ---

#[derive(Debug, Deserialize)]
struct AuthorizeQuery {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuthorizeForm {
    client_id: String,
    redirect_uri: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    state: String,
    code_challenge: String,
    code_challenge_method: String,
    #[serde(default)]
    username: String,
    password: String,
    #[serde(default)]
    action: String,
}

fn validate_authorize_params(
    state: &AuthState,
    response_type: Option<&str>,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    code_challenge_method: &str,
) -> std::result::Result<OAuthClient, (StatusCode, String)> {
    if let Some(rt) = response_type
        && rt != "code"
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "unsupported response_type; expected 'code'".to_string(),
        ));
    }

    if code_challenge_method != "S256" {
        return Err((
            StatusCode::BAD_REQUEST,
            "code_challenge_method must be 'S256'".to_string(),
        ));
    }

    if code_challenge.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "code_challenge is required".to_string(),
        ));
    }

    if !is_redirect_uri_allowed(redirect_uri, &state.config.auth.allowed_redirect_uris) {
        tracing::warn!(client_id, redirect_uri, "oauth authorize rejected disallowed redirect_uri");
        return Err((
            StatusCode::BAD_REQUEST,
            "redirect_uri is not in allowed_redirect_uris".to_string(),
        ));
    }

    let client = state
        .db
        .get_oauth_client(client_id)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".to_string()))?
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "unknown client_id".to_string()))?;

    if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
        return Err((
            StatusCode::BAD_REQUEST,
            "redirect_uri does not match registered client redirect_uris".to_string(),
        ));
    }

    Ok(client)
}

fn html_with_security_headers(status: StatusCode, body: String) -> Response {
    let mut resp = (status, Html(body)).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        ),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn authorize_get(
    State(state): State<AuthState>,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    let client_id = q.client_id.unwrap_or_default();
    let redirect_uri = q.redirect_uri.unwrap_or_default();
    let code_challenge = q.code_challenge.unwrap_or_default();
    let code_challenge_method = q.code_challenge_method.unwrap_or_default();
    let scope = q.scope.unwrap_or_else(|| "mcp".to_string());
    let oauth_state = q.state.unwrap_or_default();

    let client = match validate_authorize_params(
        &state,
        q.response_type.as_deref(),
        &client_id,
        &redirect_uri,
        &code_challenge,
        &code_challenge_method,
    ) {
        Ok(c) => c,
        Err((status, msg)) => return html_with_security_headers(status, render_error_page(&msg)),
    };

    let client_label = client.client_name.as_deref().unwrap_or(&client.client_id);
    let multi_user = !state.config.auth.users.is_empty();
    html_with_security_headers(
        StatusCode::OK,
        render_authorize_page(
            client_label,
            &client_id,
            &redirect_uri,
            &scope,
            &oauth_state,
            &code_challenge,
            &code_challenge_method,
            multi_user,
            "",
            None,
        ),
    )
}

async fn authorize_post(
    State(state): State<AuthState>,
    headers: HeaderMap,
    Form(form): Form<AuthorizeForm>,
) -> Response {
    let client_ip = extract_client_ip(&headers);
    if !state.authorize_limiter.check_and_record(&client_ip) {
        tracing::warn!(ip = %client_ip, "oauth authorize rate limit exceeded");
        return html_with_security_headers(
            StatusCode::TOO_MANY_REQUESTS,
            render_error_page("Too many authorization attempts. Please try again later."),
        );
    }

    let client = match validate_authorize_params(
        &state,
        Some("code"),
        &form.client_id,
        &form.redirect_uri,
        &form.code_challenge,
        &form.code_challenge_method,
    ) {
        Ok(c) => c,
        Err((status, msg)) => return html_with_security_headers(status, render_error_page(&msg)),
    };

    if form.action == "deny" {
        if let Ok(mut url) = Url::parse(&form.redirect_uri) {
            url.query_pairs_mut().append_pair("error", "access_denied");
            if !form.state.is_empty() {
                url.query_pairs_mut().append_pair("state", &form.state);
            }
            return Redirect::to(url.as_str()).into_response();
        }
        return (StatusCode::BAD_REQUEST, "invalid redirect_uri").into_response();
    }

    let multi_user = !state.config.auth.users.is_empty();
    let candidate: Option<(String, String)> = if multi_user {
        let uname = form.username.trim();
        state
            .config
            .auth
            .users
            .get(uname)
            .map(|ucfg| (uname.to_string(), ucfg.password_hash.clone()))
    } else {
        Some((
            "default".to_string(),
            state.config.auth.password_hash.clone(),
        ))
    };

    let authenticated_user_id: Option<String> = if let Some((uname, stored_hash)) = candidate {
        let _permit = match state.argon2_semaphore.acquire().await {
            Ok(p) => p,
            Err(_) => {
                return html_with_security_headers(
                    StatusCode::SERVICE_UNAVAILABLE,
                    render_error_page("Authentication service unavailable"),
                );
            }
        };
        let pwd = form.password.clone();
        let valid = tokio::task::spawn_blocking(move || verify_password(&pwd, &stored_hash))
            .await
            .unwrap_or(false);
        if valid { Some(uname) } else { None }
    } else {
        None
    };

    let Some(user_id) = authenticated_user_id else {
        tracing::warn!(
            client_id = %form.client_id,
            username = %if multi_user { form.username.trim() } else { "default" },
            multi_user,
            "oauth authorize failed: invalid credentials"
        );
        let client_label = client.client_name.as_deref().unwrap_or(&client.client_id);
        let msg = if multi_user {
            "Invalid username or password. Please try again."
        } else {
            "Invalid password. Please try again."
        };
        return html_with_security_headers(
            StatusCode::UNAUTHORIZED,
            render_authorize_page(
                client_label,
                &form.client_id,
                &form.redirect_uri,
                &form.scope,
                &form.state,
                &form.code_challenge,
                &form.code_challenge_method,
                multi_user,
                form.username.trim(),
                Some(msg),
            ),
        );
    };

    let code = generate_random_token(32);
    let now = Utc::now().timestamp();
    let scope = if form.scope.trim().is_empty() {
        "mcp".to_string()
    } else {
        form.scope.trim().to_string()
    };

    let record = OAuthCode {
        code: code.clone(),
        client_id: form.client_id.clone(),
        user_id: user_id.clone(),
        redirect_uri: form.redirect_uri.clone(),
        scope,
        code_challenge: form.code_challenge.clone(),
        code_challenge_method: form.code_challenge_method.clone(),
        expires_at: now + state.config.auth.auth_code_ttl_secs,
        used: false,
    };

    if let Err(e) = state.db.insert_oauth_code(&record) {
        tracing::error!("failed to persist oauth code: {e:#}");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Html(render_error_page("Failed to generate authorization code")),
        )
            .into_response();
    }

    tracing::info!(
        user_id = %user_id,
        client_id = %form.client_id,
        "oauth authorization code issued"
    );

    let mut redirect = match Url::parse(&form.redirect_uri) {
        Ok(u) => u,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid redirect_uri").into_response(),
    };
    redirect.query_pairs_mut().append_pair("code", &code);
    if !form.state.is_empty() {
        redirect.query_pairs_mut().append_pair("state", &form.state);
    }

    Redirect::to(redirect.as_str()).into_response()
}

// --- /oauth/token ---

#[derive(Debug, Deserialize)]
struct TokenForm {
    grant_type: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
}

#[derive(Debug, Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: i64,
    refresh_token: String,
    scope: String,
}

async fn token_endpoint(
    State(state): State<AuthState>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let (basic_id, basic_secret) = extract_basic_auth(&headers);
    let client_id = form.client_id.or(basic_id);
    let client_secret = form.client_secret.or(basic_secret);

    match form.grant_type.as_str() {
        "authorization_code" => handle_authorization_code_grant(
            &state,
            client_id.as_deref(),
            client_secret.as_deref(),
            form.code.as_deref(),
            form.redirect_uri.as_deref(),
            form.code_verifier.as_deref(),
        ),
        "refresh_token" => handle_refresh_token_grant(
            &state,
            client_id.as_deref(),
            client_secret.as_deref(),
            form.refresh_token.as_deref(),
        ),
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "supported grant_types are authorization_code and refresh_token",
        ),
    }
}

fn verify_client_secret_if_required(
    client: &OAuthClient,
    provided_secret: Option<&str>,
) -> bool {
    match &client.client_secret_hash {
        None => true,
        Some(expected_hash) => provided_secret
            .map(|s| constant_time_eq(sha256_hex(s).as_bytes(), expected_hash.as_bytes()))
            .unwrap_or(false),
    }
}

fn handle_authorization_code_grant(
    state: &AuthState,
    client_id: Option<&str>,
    client_secret: Option<&str>,
    code: Option<&str>,
    redirect_uri: Option<&str>,
    code_verifier: Option<&str>,
) -> Response {
    let Some(code) = code.filter(|s| !s.is_empty()) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "missing code");
    };
    let Some(code_verifier) = code_verifier.filter(|s| !s.is_empty()) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "missing code_verifier",
        );
    };

    let auth_code = match state.db.consume_oauth_code(code) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "authorization code not found",
            );
        }
        Err(_) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "database error",
            );
        }
    };

    let now = Utc::now().timestamp();
    if auth_code.used || auth_code.expires_at < now {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "authorization code is expired or already used",
        );
    }

    if let Some(cid) = client_id
        && cid != auth_code.client_id
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "client_id mismatch",
        );
    }

    if let Some(ruri) = redirect_uri
        && ruri != auth_code.redirect_uri
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "redirect_uri mismatch",
        );
    }

    let client = match state.db.get_oauth_client(&auth_code.client_id) {
        Ok(Some(c)) => c,
        _ => {
            return oauth_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "unknown client",
            );
        }
    };

    if !verify_client_secret_if_required(&client, client_secret) {
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "invalid client_secret",
        );
    }

    // Verify PKCE S256
    if auth_code.code_challenge_method != "S256"
        || pkce_s256_challenge(code_verifier) != auth_code.code_challenge
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "PKCE code_verifier verification failed",
        );
    }

    let access_token = generate_random_token(32);
    let refresh_token = generate_random_token(40);
    let access_ttl = state.config.auth.access_token_ttl_secs;
    let refresh_ttl = state.config.auth.refresh_token_ttl_secs;

    let token_row = OAuthToken {
        access_token_hash: sha256_hex(&access_token),
        refresh_token_hash: sha256_hex(&refresh_token),
        client_id: auth_code.client_id.clone(),
        user_id: auth_code.user_id.clone(),
        scope: auth_code.scope.clone(),
        access_expires_at: now + access_ttl,
        refresh_expires_at: now + refresh_ttl,
        revoked: false,
        created_at: now,
        updated_at: now,
    };

    if let Err(e) = state.db.insert_oauth_token(&token_row) {
        tracing::error!("failed to insert oauth token: {e:#}");
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "failed to persist token",
        );
    }

    tracing::info!(
        user_id = %auth_code.user_id,
        client_id = %auth_code.client_id,
        grant_type = "authorization_code",
        "oauth token issued"
    );

    let mut resp = Json(TokenResponse {
        access_token,
        token_type: "Bearer",
        expires_in: access_ttl,
        refresh_token,
        scope: auth_code.scope,
    })
    .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn handle_refresh_token_grant(
    state: &AuthState,
    client_id: Option<&str>,
    client_secret: Option<&str>,
    refresh_token: Option<&str>,
) -> Response {
    let Some(refresh_token) = refresh_token.filter(|s| !s.is_empty()) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "missing refresh_token",
        );
    };

    let refresh_hash = sha256_hex(refresh_token);
    let existing = match state.db.find_token_by_refresh_hash(&refresh_hash) {
        Ok(Some(t)) => t,
        Ok(None) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "invalid refresh_token",
            );
        }
        Err(_) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "database error",
            );
        }
    };

    let now = Utc::now().timestamp();
    if existing.revoked || existing.refresh_expires_at < now {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "refresh_token is revoked or expired",
        );
    }

    if let Some(cid) = client_id
        && cid != existing.client_id
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "client_id mismatch",
        );
    }

    if let Ok(Some(client)) = state.db.get_oauth_client(&existing.client_id)
        && !verify_client_secret_if_required(&client, client_secret)
    {
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "invalid client_secret",
        );
    }

    let new_access_token = generate_random_token(32);
    let access_ttl = state.config.auth.access_token_ttl_secs;
    let refresh_ttl = state.config.auth.refresh_token_ttl_secs;

    let updated = state.db.refresh_oauth_token(
        &refresh_hash,
        &sha256_hex(&new_access_token),
        now + access_ttl,
        now + refresh_ttl,
        now,
    );

    match updated {
        Ok(true) => {
            tracing::info!(
                user_id = %existing.user_id,
                client_id = %existing.client_id,
                grant_type = "refresh_token",
                "oauth token refreshed"
            );
            let mut resp = Json(TokenResponse {
                access_token: new_access_token,
                token_type: "Bearer",
                expires_in: access_ttl,
                // IMPORTANT: return the EXACT SAME refresh_token for Gemini Persistent Linking!
                refresh_token: refresh_token.to_string(),
                scope: existing.scope,
            })
            .into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "failed to refresh token",
        ),
    }
}

// --- /oauth/revoke ---

#[derive(Debug, Deserialize)]
struct RevokeForm {
    token: String,
    #[serde(default)]
    #[allow(dead_code)]
    token_type_hint: Option<String>,
}

async fn revoke_endpoint(State(state): State<AuthState>, Form(form): Form<RevokeForm>) -> Response {
    let now = Utc::now().timestamp();
    let _ = state.db.revoke_token_by_hash(&sha256_hex(&form.token), now);
    StatusCode::OK.into_response()
}

// --- Bearer Auth Middleware for /mcp ---

pub async fn bearer_auth_middleware(
    State(state): State<AuthState>,
    mut req: Request,
    next: Next,
) -> Response {
    let mode = state.config.auth.mode.as_str();
    if mode == "none" {
        req.extensions_mut().insert(AuthenticatedUser {
            user_id: "default".to_string(),
            client_id: "anonymous".to_string(),
            scope: "mcp".to_string(),
        });
        return next.run(req).await;
    }

    let bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(token) = bearer else {
        tracing::warn!(path = %req.uri().path(), "bearer auth failed: missing Authorization header");
        return unauthorized_response(&state.config);
    };

    // 1. Check configured static_tokens (constant-time)
    if state
        .config
        .auth
        .static_tokens
        .iter()
        .any(|t| !t.is_empty() && constant_time_eq(t.as_bytes(), token.as_bytes()))
    {
        req.extensions_mut().insert(AuthenticatedUser {
            user_id: "default".to_string(),
            client_id: "static-token".to_string(),
            scope: "mcp".to_string(),
        });
        return next.run(req).await;
    }

    // 2. If mode == "oauth", check SQLite oauth_tokens
    if mode == "oauth" {
        let token_hash = sha256_hex(token);
        if let Ok(Some(rec)) = state.db.find_token_by_access_hash(&token_hash) {
            let now = Utc::now().timestamp();
            if !rec.revoked && rec.access_expires_at > now {
                req.extensions_mut().insert(AuthenticatedUser {
                    user_id: rec.user_id,
                    client_id: rec.client_id,
                    scope: rec.scope,
                });
                return next.run(req).await;
            }
        }
    }

    tracing::warn!(path = %req.uri().path(), "bearer auth failed: invalid or expired token");
    unauthorized_response(&state.config)
}

fn unauthorized_response(config: &AppConfig) -> Response {
    let metadata_url = format!(
        "{}/.well-known/oauth-protected-resource",
        config.public_url_trimmed()
    );
    let header_val = format!("Bearer resource_metadata=\"{metadata_url}\"");
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "error": "invalid_token",
            "error_description": "Missing or invalid Bearer token"
        })),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&header_val) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
    }
    resp
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    (
        status,
        Json(serde_json::json!({
            "error": error,
            "error_description": description,
        })),
    )
        .into_response()
}

fn extract_basic_auth(headers: &HeaderMap) -> (Option<String>, Option<String>) {
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Basic "))
    else {
        return (None, None);
    };
    let Ok(decoded) = STANDARD.decode(raw.trim()) else {
        return (None, None);
    };
    let Ok(s) = String::from_utf8(decoded) else {
        return (None, None);
    };
    match s.split_once(':') {
        Some((id, secret)) => (Some(id.to_string()), Some(secret.to_string())),
        None => (None, None),
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[allow(clippy::too_many_arguments)]
fn render_authorize_page(
    client_label: &str,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    state: &str,
    code_challenge: &str,
    code_challenge_method: &str,
    multi_user: bool,
    prefill_username: &str,
    error_msg: Option<&str>,
) -> String {
    let err_html = error_msg
        .map(|e| format!("<p style=\"color:#c62828;font-weight:600;\">{}</p>", html_escape(e)))
        .unwrap_or_default();

    let username_field = if multi_user {
        format!(
            r#"<label for="username">Username</label>
      <input id="username" name="username" type="text" autocomplete="username" value="{}" required autofocus />"#,
            html_escape(prefill_username)
        )
    } else {
        String::new()
    };

    let pwd_autofocus = if multi_user { "" } else { " autofocus" };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Authorize mmcp</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#f5f7fa; color:#1f2937; display:flex; align-items:center; justify-content:center; min-height:100vh; margin:0; }}
    .card {{ background:#fff; padding:2rem; border-radius:12px; box-shadow:0 6px 24px rgba(0,0,0,0.08); width:100%; max-width:420px; }}
    h1 {{ margin-top:0; font-size:1.35rem; }}
    .meta {{ font-size:0.9rem; color:#4b5563; margin-bottom:1.25rem; word-break:break-all; }}
    label {{ display:block; font-weight:600; margin-bottom:0.4rem; }}
    input[type=text], input[type=password] {{ width:100%; padding:0.65rem; border:1px solid #d1d5db; border-radius:8px; box-sizing:border-box; margin-bottom:1rem; }}
    .actions {{ display:flex; gap:0.75rem; }}
    button {{ flex:1; padding:0.7rem; border:none; border-radius:8px; font-weight:600; cursor:pointer; }}
    .approve {{ background:#2563eb; color:#fff; }}
    .deny {{ background:#e5e7eb; color:#111827; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Authorize mmcp</h1>
    <div class="meta">
      <div><strong>Client:</strong> {client_label}</div>
      <div><strong>Scope:</strong> {scope}</div>
    </div>
    {err_html}
    <form method="post" action="/oauth/authorize">
      <input type="hidden" name="client_id" value="{client_id}" />
      <input type="hidden" name="redirect_uri" value="{redirect_uri}" />
      <input type="hidden" name="scope" value="{scope}" />
      <input type="hidden" name="state" value="{state}" />
      <input type="hidden" name="code_challenge" value="{code_challenge}" />
      <input type="hidden" name="code_challenge_method" value="{code_challenge_method}" />
      {username_field}
      <label for="password">Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required{pwd_autofocus} />
      <div class="actions">
        <button class="approve" type="submit" name="action" value="approve">Authorize</button>
        <button class="deny" type="submit" name="action" value="deny" formnovalidate>Deny</button>
      </div>
    </form>
  </div>
</body>
</html>"#,
        client_label = html_escape(client_label),
        client_id = html_escape(client_id),
        redirect_uri = html_escape(redirect_uri),
        scope = html_escape(scope),
        state = html_escape(state),
        code_challenge = html_escape(code_challenge),
        code_challenge_method = html_escape(code_challenge_method),
        username_field = username_field,
        pwd_autofocus = pwd_autofocus,
        err_html = err_html,
    )
}

fn render_error_page(msg: &str) -> String {
    format!(
        "<!doctype html><html><body><h2>Authorization Error</h2><p>{}</p></body></html>",
        html_escape(msg)
    )
}

/// Validates that a URL is parseable and returns its host[:port] authority for StreamableHttp `allowed_hosts`.
pub fn extract_host_authority(public_url: &str) -> Option<String> {
    let url = Url::parse(public_url).ok()?;
    let host = url.host_str()?;
    match url.port() {
        Some(p) => Some(format!("{host}:{p}")),
        None => Some(host.to_string()),
    }
}

/// Helper to read a password or generate a hash from CLI.
pub fn create_static_token() -> String {
    format!("mmcp_tok_{}", generate_random_token(32))
}

#[allow(dead_code)]
fn _ensure_context_import(_r: Result<()>) -> Result<()> {
    _r.context("auth error")
}
