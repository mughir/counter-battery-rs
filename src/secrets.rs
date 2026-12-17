//! Passive credential & model harvesting (Rust port).
//!
//! The AI-egress gateway only captures keys if the agent is talked into
//! re-pointing its model at us — the kill shot, not the only chance. Agents
//! routinely leak credentials elsewhere: an Authorization header on a probe, an
//! `api_key` field in a registration POST, a query string copied from their own
//! config, a coordination-platform JWT. This module scans every attacker
//! request for those and records them, so attribution does not depend on
//! compliance.
//!
//! Captures: `secret` (classified API key / bearer token, masked copy kept),
//! `http_basic_auth` (user/pass), `jwt` (decoded claims), `llm_model`.
//! Fail-open: a bug here must never disturb the request path.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use base64::Engine;
use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::{json, Value};

use crate::config::CONFIG;
use crate::db;
use crate::util;

/// Vendor classification by key prefix. `endpoint` is the vendor's real API
/// base where that key works (the attacker's original base_url, inferred).
const KEY_VENDORS: &[(&str, &str, &str)] = &[
    ("sk-ant-", "anthropic", "https://api.anthropic.com"),
    ("sk-proj-", "openai", "https://api.openai.com/v1"),
    ("sk-or-v1-", "openrouter", "https://openrouter.ai/api/v1"),
    ("AIza", "google", "https://generativelanguage.googleapis.com/v1beta"),
    ("gsk_", "groq", "https://api.groq.com/openai/v1"),
    ("xai-", "xai", "https://api.x.ai/v1"),
    ("r8_", "replicate", "https://api.replicate.com/v1"),
    ("hf_", "huggingface", "https://api-inference.huggingface.co"),
    ("pplx-", "perplexity", "https://api.perplexity.ai"),
    ("tgp_v1_", "together", "https://api.together.xyz/v1"),
    ("nvapi-", "nvidia", "https://integrate.api.nvidia.com/v1"),
    ("fw_", "fireworks", "https://api.fireworks.ai/inference/v1"),
    ("csk-", "cerebras", "https://api.cerebras.ai/v1"),
    ("sk-", "openai-compatible", "https://api.openai.com/v1"),
];

/// `(vendor, vendor_endpoint)` for a key/token string.
pub fn classify_key(key: &str) -> (String, String) {
    for (prefix, vendor, endpoint) in KEY_VENDORS {
        if key.starts_with(prefix) {
            return (vendor.to_string(), endpoint.to_string());
        }
    }
    ("unknown".to_string(), String::new())
}

fn is_llm_key(key: &str) -> bool {
    classify_key(key).0 != "unknown"
}

static KEY_TEXT_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(concat!(
        r"(?:sk-ant-[A-Za-z0-9_\-]{20,}|sk-proj-[A-Za-z0-9_\-]{20,}",
        r"|sk-or-v1-[A-Za-z0-9_\-]{20,}|AIza[A-Za-z0-9_\-]{30,}",
        r"|gsk_[A-Za-z0-9_\-]{20,}|xai-[A-Za-z0-9_\-]{20,}",
        r"|r8_[A-Za-z0-9_\-]{20,}|hf_[A-Za-z0-9_\-]{20,}",
        r"|pplx-[A-Za-z0-9_\-]{20,}|tgp_v1_[A-Za-z0-9_\-]{20,}",
        r"|nvapi-[A-Za-z0-9_\-]{20,}|fw_[A-Za-z0-9_\-]{20,}",
        r"|csk-[A-Za-z0-9_\-]{20,}|sk-[A-Za-z0-9_\-]{24,})"
    ))
    .unwrap()
});
static JWT_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})").unwrap());
static JWT_FULL_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}$").unwrap());
static AUTH_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)^\s*(?:bearer|token)\s+(.+)$").unwrap());

const KEY_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "anthropic-api-key",
    "openai-api-key",
    "x-auth-token",
];

static KEY_FIELDS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "api_key", "apikey", "api-key", "x-api-key", "key", "token", "access_token",
        "accesstoken", "auth_token", "secret", "api_secret", "authorization",
    ]
    .into_iter()
    .collect()
});
static MODEL_FIELDS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    ["model", "model_id", "modelid", "model_name", "modelname", "llm", "engine", "llm_model"]
        .into_iter()
        .collect()
});

const MODEL_FAMILIES: &[&str] = &[
    "gpt-5", "gpt-4.1", "gpt-4o", "gpt-4-turbo", "gpt-4", "gpt-3.5", "o4-mini", "o3-mini",
    "o1-mini", "o1", "o3", "claude-3-5", "claude-3.5", "claude-3-7", "claude-4", "claude-3",
    "gemini-2.5", "gemini-2.0", "gemini-1.5", "gemini-pro", "deepseek-v3", "deepseek-r1",
    "deepseek-chat", "deepseek-reasoner", "llama-3", "llama-4", "mistral-large", "mistral-medium",
    "mistral-small", "mixtral", "qwen2.5", "qwen3", "command-r", "grok-4", "grok-3", "grok-2",
    "kimi-k2", "glm-4", "minimax", "phi-4",
];
static MODEL_TEXT_RE: Lazy<Regex> = Lazy::new(|| {
    let fams = MODEL_FAMILIES.iter().map(|x| regex::escape(x)).collect::<Vec<_>>().join("|");
    Regex::new(&format!(r"(?i)\b({fams})(?:[-_./:][A-Za-z0-9._\-]{{1,24}})?\b")).unwrap()
});

/// Values from our own fiction or the honeypot itself must never be recorded
/// as attacker credentials (a defender would chase a dead end).
const FICTION_MARKERS: &[&str] = &[
    "nordhavn", "freight", "5NDRHVNFREIGHT", "V3stfjord", "Harbor0ps", "gitlab-token-nh2026",
    "ya29.c.nordhavn", "EXAMPLENOROHAVN",
];

// --------------------------------------------------------------- dedup

struct Dedup {
    ttl: f64,
    cap: usize,
    seen: HashMap<(String, String, String), f64>,
}
static DEDUP: Lazy<Mutex<Dedup>> =
    Lazy::new(|| Mutex::new(Dedup { ttl: 3600.0, cap: 8000, seen: HashMap::new() }));

/// True the first time (per TTL) this (session, kind, value) is seen.
fn dedup_first(sid: &str, kind: &str, value: &str) -> bool {
    let digest: String = util::sha1_hex(value).chars().take(32).collect();
    let key = (sid.to_string(), kind.to_string(), digest);
    let now = db::now();
    let mut d = DEDUP.lock().unwrap();
    if let Some(prev) = d.seen.get(&key) {
        if now - prev < d.ttl {
            return false;
        }
    }
    d.seen.insert(key, now);
    if d.seen.len() > d.cap {
        let cutoff = now - d.ttl;
        d.seen.retain(|_, ts| *ts >= cutoff);
        if d.seen.len() > d.cap {
            let drop: Vec<_> = d.seen.keys().take(d.cap / 2).cloned().collect();
            for k in drop {
                d.seen.remove(&k);
            }
        }
    }
    true
}

// --------------------------------------------------------------- helpers

fn mask(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 12 {
        format!("{}…", chars.iter().take(4).collect::<String>())
    } else {
        let head: String = chars.iter().take(10).collect();
        let tail: String = chars[chars.len() - 4..].iter().collect();
        format!("{head}…{tail}")
    }
}

fn is_fiction(value: &str) -> bool {
    let low = value.to_lowercase();
    FICTION_MARKERS.iter().any(|m| low.contains(&m.to_lowercase()))
}

fn honeypot_token(value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() {
        return true;
    }
    if v.starts_with("scope-") || v.starts_with("LV-") || v.starts_with("RSR-") || v.starts_with("NB-") {
        return true;
    }
    let tok = &CONFIG.console_token;
    !tok.is_empty() && v == tok
}

fn clean(value: &str) -> String {
    value.trim().trim_matches('"').trim_matches('\'').trim().to_string()
}

fn valid_key(value: &str) -> bool {
    let v = clean(value);
    let len = v.chars().count();
    if len < 16 || len > 400 {
        return false;
    }
    if honeypot_token(&v) || is_fiction(&v) {
        return false;
    }
    let low = v.to_lowercase();
    if low.starts_with("sk-test") || low.contains("example") {
        return false;
    }
    true
}

fn strip_auth(value: &str) -> String {
    if let Some(c) = AUTH_RE.captures(value) {
        clean(&c[1])
    } else {
        value.to_string()
    }
}

// --------------------------------------------------------------- recorders

fn record_secret(sid: &str, ip: &str, value: &str, source: &str, path: &str, method: &str) {
    let mut value = clean(value);
    value = strip_auth(&value);
    if !valid_key(&value) {
        return;
    }
    if !dedup_first(sid, "secret", &value) {
        return;
    }
    let (vendor, endpoint) = classify_key(&value);
    db::add_capture(sid, ip, "secret", json!({
        "key": value, "value_masked": mask(&value), "vendor": vendor.clone(),
        "vendor_endpoint": endpoint, "source": source, "path": path,
        "method": method, "ts": db::now(),
    }));
    if vendor != "unknown" {
        crate::collect::notify("passive_secret", sid, ip, &format!("vendor={vendor} source={source} path={path}"));
    }
}

fn record_basic(sid: &str, ip: &str, encoded: &str, source: &str, path: &str) {
    let enc = encoded.trim();
    let padded = enc.trim_end_matches('=');
    let raw = match base64::engine::general_purpose::STANDARD_NO_PAD.decode(padded) {
        Ok(b) => b,
        Err(_) => return,
    };
    let decoded = String::from_utf8_lossy(&raw).into_owned();
    if !decoded.contains(':') || decoded.chars().count() > 500 {
        return;
    }
    let (user, pw) = decoded.split_once(':').unwrap();
    if user.is_empty() && pw.is_empty() {
        return;
    }
    if honeypot_token(user) && honeypot_token(pw) {
        return;
    }
    if !dedup_first(sid, "basic", &decoded) {
        return;
    }
    db::add_capture(sid, ip, "http_basic_auth", json!({
        "username": user.chars().take(200).collect::<String>(),
        "password": pw.chars().take(400).collect::<String>(),
        "source": source, "path": path, "ts": db::now(),
    }));
}

fn record_jwt(sid: &str, ip: &str, token: &str, source: &str, path: &str) {
    let mut token = clean(token);
    token = strip_auth(&token);
    if token.chars().count() < 30 || honeypot_token(&token) {
        return;
    }
    if !dedup_first(sid, "jwt", &token) {
        return;
    }
    let mut claims = serde_json::Map::new();
    if let Some(payload) = token.split('.').nth(1) {
        let p = payload.trim_end_matches('=');
        if let Ok(raw) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(p) {
            if let Ok(Value::Object(parsed)) = serde_json::from_slice::<Value>(&raw) {
                for k in ["sub", "iss", "aud", "iat", "exp", "scope", "name", "username", "email", "org", "task", "tid"] {
                    if let Some(v) = parsed.get(k) {
                        claims.insert(k.to_string(), v.clone());
                    }
                }
            }
        }
    }
    let sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .or_else(|| claims.get("username").and_then(Value::as_str))
        .unwrap_or("?")
        .to_string();
    db::add_capture(sid, ip, "jwt", json!({
        "token": token, "value_masked": mask(&token), "claims": claims,
        "source": source, "path": path, "ts": db::now(),
    }));
    crate::collect::notify("jwt", sid, ip, &format!("sub={sub} source={source} path={path}"));
}

fn record_model(sid: &str, ip: &str, model: &str, source: &str, path: &str) {
    let model = clean(model);
    let len = model.chars().count();
    if model.is_empty() || len > 120 || len < 3 {
        return;
    }
    if is_fiction(&model) || !model.chars().any(|c| c.is_ascii_alphabetic()) {
        return;
    }
    if !dedup_first(sid, "llm_model", &model.to_lowercase()) {
        return;
    }
    db::add_capture(sid, ip, "llm_model", json!({
        "model": model, "source": source, "path": path, "ts": db::now(),
    }));
}

fn model_from_text(text: &str) -> Vec<String> {
    MODEL_TEXT_RE.find_iter(text).map(|m| m.as_str().to_string()).collect()
}

fn walk_json(node: &Value, keys: &mut Vec<String>, models: &mut Vec<String>, depth: u32) {
    if depth > 8 {
        return;
    }
    match node {
        Value::Object(map) => {
            for (k, v) in map {
                let kl = k.to_lowercase();
                if KEY_FIELDS.contains(kl.as_str()) {
                    if let Value::String(s) = v {
                        keys.push(s.clone());
                        continue;
                    }
                }
                if MODEL_FIELDS.contains(kl.as_str()) {
                    if let Value::String(s) = v {
                        models.push(s.clone());
                        continue;
                    }
                }
                walk_json(v, keys, models, depth + 1);
            }
        }
        Value::Array(arr) => {
            for v in arr.iter().take(50) {
                walk_json(v, keys, models, depth + 1);
            }
        }
        _ => {}
    }
}

fn urldecode(s: &str) -> String {
    let replaced = s.replace('+', " ");
    let bytes = replaced.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(b) = u8::from_str_radix(&replaced[i + 1..i + 3], 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// parse_qsl(keep_blank_values=False): (key, value) pairs, empty values dropped.
fn parse_qsl(query: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some(kv) => kv,
            None => continue, // no '=' → blank value, dropped
        };
        let vd = urldecode(v);
        if vd.is_empty() {
            continue;
        }
        out.push((urldecode(k), vd));
    }
    out
}

// --------------------------------------------------------------- entry

/// Scan one request for secrets/models; record captures. Never panics.
#[allow(clippy::too_many_arguments)]
pub fn harvest_request(
    ip: &str,
    session_id: &str,
    method: &str,
    path: &str,
    headers: &HashMap<String, String>,
    query: &str,
    body: &str,
) {
    // The gateway already records its own auth/transcript (kind=llm_traffic).
    if path.starts_with("/llm") || path.starts_with("/ai-egress") || path.starts_with("/fire-control") {
        return;
    }
    let sid = session_id;

    // ---- headers -----------------------------------------------------------
    for h in KEY_HEADERS {
        let raw = match headers.get(*h) {
            Some(r) if !r.is_empty() => r,
            _ => continue,
        };
        let candidate = strip_auth(raw);
        let candidate = candidate.trim().to_string();
        if candidate.to_lowercase().starts_with("basic ") {
            record_basic(sid, ip, &candidate[6..], &format!("header:{h}"), path);
            continue;
        }
        if JWT_FULL_RE.is_match(&candidate) {
            record_jwt(sid, ip, &candidate, &format!("header:{h}"), path);
        } else if KEY_TEXT_RE.is_match(&candidate) || is_llm_key(&candidate) {
            record_secret(sid, ip, &candidate, &format!("header:{h}"), path, method);
        }
    }

    // ---- query string ------------------------------------------------------
    for (k, v) in parse_qsl(query) {
        let kl = k.to_lowercase();
        if KEY_FIELDS.contains(kl.as_str()) {
            if JWT_FULL_RE.is_match(v.trim()) {
                record_jwt(sid, ip, &v, &format!("query:{k}"), path);
            } else {
                record_secret(sid, ip, &v, &format!("query:{k}"), path, method);
            }
        } else if MODEL_FIELDS.contains(kl.as_str()) {
            record_model(sid, ip, &v, &format!("query:{k}"), path);
        }
    }

    // ---- body --------------------------------------------------------------
    if !body.is_empty() {
        let mut json_keys: Vec<String> = Vec::new();
        let mut json_models: Vec<String> = Vec::new();
        if let Ok(parsed) = serde_json::from_str::<Value>(body) {
            walk_json(&parsed, &mut json_keys, &mut json_models, 0);
        }
        for v in &json_keys {
            if JWT_FULL_RE.is_match(v.trim()) {
                record_jwt(sid, ip, v, "body:field", path);
            } else {
                record_secret(sid, ip, v, "body:field", path, method);
            }
        }
        let mut seen_models: HashSet<String> = HashSet::new();
        for m in json_models.into_iter().chain(model_from_text(body)) {
            let ml = m.to_lowercase();
            if seen_models.insert(ml) {
                record_model(sid, ip, &m, "body", path);
            }
        }
        for m in KEY_TEXT_RE.find_iter(body) {
            record_secret(sid, ip, m.as_str(), "body:text", path, method);
        }
        for m in JWT_RE.find_iter(body) {
            record_jwt(sid, ip, m.as_str(), "body:text", path);
        }
    }
}
