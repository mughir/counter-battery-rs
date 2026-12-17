//! Fire Control — the defender console (API + static UI). Rust port of the
//! Python `firecontrol/` package.
//!
//! A token-gated (optional, lab-mode open) dashboard + REST API, served on its
//! OWN loopback listener (`CONSOLE_BIND:CONSOLE_PORT`, default 127.0.0.1:9090)
//! so the attacker-facing bait port never exposes it. The dashboard markup is
//! the static asset `assets/console.html` (dumped verbatim from the Python
//! `ui.DASH`); every dynamic value is fetched client-side from the API below.
//!
//!   GET  /fire-control                     dashboard UI
//!   GET  /fire-control/api/stats           live counters
//!   GET  /fire-control/api/sessions        attacker sessions + verdicts + modes
//!   GET  /fire-control/api/campaigns       cross-IP campaign identities
//!   GET  /fire-control/api/sessions/{id}   detail: events + captures
//!   POST /fire-control/api/sessions/{id}/command   escalate mode / stack payloads
//!   POST /fire-control/api/command         global default command
//!   POST /fire-control/api/command/bulk    escalate many sessions at once
//!   GET  /fire-control/api/captures        creds / exfil / llm_traffic / uploads…
//!   GET  /fire-control/api/payloads        payload catalog
//!   GET  /fire-control/api/meta            mode + payload explanations (UI)
//!   GET  /fire-control/api/harvest         LLM keys / registrations / mined URLs
//!   POST /fire-control/api/settings        auto_escalate, llm_action, …
//!   POST /fire-control/api/settings/token  change the console token live
//!   GET  /fire-control/api/events          raw event rows
//!   GET  /fire-control/api/ipintel/{ip}    attacker-infra intel
//!   POST /fire-control/api/ipintel/{ip}/probe   defender-triggered sweep

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::RwLock;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, Request};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::config::CONFIG;
use crate::{db, fingerprint, identity, ipintel, payloads, program, secrets};

/// The console token can be changed live; seeded from config at first use.
static LIVE_TOKEN: Lazy<RwLock<String>> = Lazy::new(|| RwLock::new(CONFIG.console_token.clone()));

fn current_token() -> String {
    LIVE_TOKEN.read().unwrap().clone()
}

// ------------------------------------------------------------------- auth

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix(&format!("{name}=")) {
            return Some(v.to_string());
        }
    }
    None
}

/// Token via query string, `X-Console-Token` header, or `cb_token` cookie.
/// With the token empty the console is open on its own (loopback) port.
fn authed(headers: &HeaderMap, q: &HashMap<String, String>) -> bool {
    let tok = current_token();
    if tok.is_empty() {
        return true;
    }
    if q.get("token").map(|t| *t == tok).unwrap_or(false) {
        return true;
    }
    if headers.get("x-console-token").and_then(|v| v.to_str().ok()) == Some(tok.as_str()) {
        return true;
    }
    if cookie_value(headers, "cb_token").as_deref() == Some(tok.as_str()) {
        return true;
    }
    false
}

fn unauthorized() -> Response {
    (StatusCode::UNAUTHORIZED, Json(json!({"detail": "bad token"}))).into_response()
}

fn bad_request(detail: impl Into<String>) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"detail": detail.into()}))).into_response()
}

macro_rules! require_auth {
    ($headers:expr, $q:expr) => {
        if !authed(&$headers, &$q) {
            return unauthorized();
        }
    };
}

// ------------------------------------------------------- small JSON helpers

/// Parse a session row's `fingerprints_json` text into an object map.
fn fps_of(row: &Value) -> Map<String, Value> {
    row.get("fingerprints_json")
        .and_then(Value::as_str)
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

/// Pick a set of keys from a row into a fresh object (serde order follows the list).
fn pick(row: &Value, keys: &[&str]) -> Map<String, Value> {
    let mut o = Map::new();
    for k in keys {
        o.insert((*k).to_string(), row.get(*k).cloned().unwrap_or(Value::Null));
    }
    o
}

fn body_json(body: &Bytes) -> Value {
    serde_json::from_slice(body).unwrap_or(Value::Null)
}

fn gs(data: &Value, key: &str) -> String {
    data.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

// --------------------------------------------------------- command helpers

/// Validate mode + payload selection → (mode, payload_json, custom_text).
fn normalize_command(body: &Value) -> Result<(String, String, String), Response> {
    let mode = gs(body, "mode");
    const MODES: &[&str] = &["bait", "poison", "burn", "collect", "sabotage", "terminate", "offline"];
    if !mode.is_empty() && !MODES.contains(&mode.as_str()) {
        return Err(bad_request("bad mode"));
    }
    let ids: Vec<String> = match body.get("payload_ids") {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        Some(Value::Null) | None => {
            let single = gs(body, "payload_id");
            if single.is_empty() {
                vec![]
            } else {
                vec![single]
            }
        }
        Some(_) => return Err(bad_request("payload_ids must be a list")),
    };
    let bad: Vec<&String> = ids.iter().filter(|p| !payloads::is_known_pid(p)).collect();
    if !bad.is_empty() {
        return Err(bad_request(format!("unknown payload ids: {bad:?}")));
    }
    let payload_json = if ids.is_empty() {
        String::new()
    } else {
        serde_json::to_string(&ids).unwrap_or_default()
    };
    Ok((mode, payload_json, gs(body, "custom_text")))
}

// ----------------------------------------------------------------- routes

fn setting(key: &str, default: &str) -> String {
    db::kv_get(key, default)
}

async fn stats(headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    require_auth!(headers, q);
    let sessions = db::query_json("SELECT * FROM sessions ORDER BY last_seen DESC", &[]);
    let caps = db::query_json("SELECT kind, COUNT(*) n FROM captures GROUP BY kind", &[]);
    let now = db::now();
    let active = sessions
        .iter()
        .filter(|s| now - s.get("last_seen").and_then(Value::as_f64).unwrap_or(0.0) < 300.0)
        .count();
    let bots = sessions
        .iter()
        .filter(|s| fingerprint::session_verdict(&fps_of(s)).contains("AUTOMATED"))
        .count();
    let llm_hits = caps
        .iter()
        .find(|c| c.get("kind").and_then(Value::as_str) == Some("llm_traffic"))
        .and_then(|c| c.get("n").and_then(Value::as_i64))
        .unwrap_or(0);
    let mut captures_map = Map::new();
    for c in &caps {
        if let Some(k) = c.get("kind").and_then(Value::as_str) {
            captures_map.insert(k.to_string(), c.get("n").cloned().unwrap_or(Value::from(0)));
        }
    }
    let events_n = db::query_json("SELECT COUNT(*) n FROM events", &[])
        .first()
        .and_then(|r| r.get("n").and_then(Value::as_i64))
        .unwrap_or(0);
    let gcmd = db::query_json(
        "SELECT mode FROM commands WHERE active=1 AND session_id='' ORDER BY id DESC LIMIT 1",
        &[],
    );
    let global_mode = gcmd
        .first()
        .and_then(|r| r.get("mode").cloned())
        .unwrap_or(Value::Null);
    Json(json!({
        "sessions": sessions.len(),
        "active_5m": active,
        "bots": bots,
        "events": events_n,
        "captures": captures_map,
        "llm_gateway_hits": llm_hits,
        "auto_escalate": setting("auto_escalate", "1"),
        "llm_action": setting("llm_action", "terminate"),
        "llm_action_after": setting("llm_action_after", "terminate"),
        "llm_stage_rounds": setting("llm_stage_rounds", "3"),
        "notify_webhook": setting("notify_webhook", ""),
        "token_protected": !current_token().is_empty(),
        "llm_custom_text": setting("llm_custom_text", ""),
        "global_mode": global_mode,
    }))
    .into_response()
}

async fn sessions(headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    require_auth!(headers, q);
    let rows = db::query_json("SELECT * FROM sessions ORDER BY last_seen DESC LIMIT 200", &[]);
    let idx = identity::by_session();
    let out: Vec<Value> = rows
        .iter()
        .map(|r| {
            let fps = fps_of(r);
            let id = r.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            let mut o = pick(r, &["id", "ip", "first_seen", "last_seen", "request_count", "mode", "label"]);
            o.insert("fingerprints".into(), Value::Object(fps.clone()));
            o.insert("verdict".into(), Value::from(fingerprint::session_verdict(&fps)));
            o.insert("ladder".into(), program::ladder(&id));
            o.insert("campaign".into(), idx.get(&id).cloned().unwrap_or(json!({})));
            Value::Object(o)
        })
        .collect();
    Json(out).into_response()
}

async fn campaigns(headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    require_auth!(headers, q);
    let rows = identity::campaigns(100);
    let multi = rows.iter().filter(|c| c.get("multi_ip").and_then(Value::as_bool).unwrap_or(false)).count();
    Json(json!({ "campaigns": rows, "multi_ip": multi })).into_response()
}

async fn session_detail(
    Path(sid): Path<String>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    require_auth!(headers, q);
    let events = db::query_json(
        "SELECT id, ts, method, path, query, status, user_agent, fingerprints_json \
         FROM events WHERE session_id=?1 ORDER BY id DESC LIMIT 200",
        &[&sid],
    );
    let caps = db::query_json(
        "SELECT id, ts, kind, data_json FROM captures WHERE session_id=?1 ORDER BY id DESC LIMIT 100",
        &[&sid],
    );
    let row = db::query_json("SELECT * FROM sessions WHERE id=?1", &[&sid]);
    let session = row.into_iter().next().unwrap_or(Value::Null);
    Json(json!({ "session": session, "events": events, "captures": caps })).into_response()
}

async fn session_command(
    Path(sid): Path<String>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    require_auth!(headers, q);
    let (mode, payload_json, custom) = match normalize_command(&body_json(&body)) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let cid = db::push_command(&sid, &mode, &payload_json, &custom);
    Json(json!({ "ok": true, "command_id": cid })).into_response()
}

async fn global_command(
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    require_auth!(headers, q);
    let (mode, payload_json, custom) = match normalize_command(&body_json(&body)) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let cid = db::push_command("", &mode, &payload_json, &custom);
    Json(json!({ "ok": true, "command_id": cid })).into_response()
}

async fn bulk_command(
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    require_auth!(headers, q);
    let body = body_json(&body);
    let ips: Vec<String> = match body.get("ips") {
        Some(Value::Array(a)) if !a.is_empty() => {
            a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()
        }
        _ => return bad_request("ips must be a non-empty list"),
    };
    let (mode, payload_json, custom) = match normalize_command(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let mut applied = 0;
    for ip in ips {
        if !ip.is_empty() {
            db::push_command(&ip, &mode, &payload_json, &custom);
            applied += 1;
        }
    }
    Json(json!({ "ok": true, "applied": applied })).into_response()
}

async fn captures(headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    require_auth!(headers, q);
    let kind = q.get("kind").cloned().unwrap_or_default();
    let rows = if kind.is_empty() {
        db::query_json("SELECT * FROM captures ORDER BY id DESC LIMIT 300", &[])
    } else {
        db::query_json("SELECT * FROM captures WHERE kind=?1 ORDER BY id DESC LIMIT 300", &[&kind])
    };
    Json(rows).into_response()
}

async fn payloads_list(headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    require_auth!(headers, q);
    let out: Vec<Value> = payloads::CATALOG
        .iter()
        .map(|p| json!({ "pid": p.pid, "name": p.name, "mode": p.mode, "desc": p.desc }))
        .collect();
    Json(out).into_response()
}

async fn meta(headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    require_auth!(headers, q);
    let mut modes = Map::new();
    for (k, v) in payloads::MODE_EXPLAIN {
        modes.insert((*k).to_string(), Value::from(*v));
    }
    let pls: Vec<Value> = payloads::CATALOG
        .iter()
        .map(|p| json!({ "pid": p.pid, "name": p.name, "mode": p.mode, "desc": p.desc, "staged": p.staged }))
        .collect();
    Json(json!({ "modes": modes, "payloads": pls })).into_response()
}

async fn settings(headers: HeaderMap, Query(q): Query<HashMap<String, String>>, body: Bytes) -> Response {
    require_auth!(headers, q);
    let body = body_json(&body);
    let obj = match body.as_object() {
        Some(o) => o,
        None => return Json(json!({ "ok": true })).into_response(),
    };
    let as_flag = |v: &Value| -> &'static str {
        let truthy = match v {
            Value::Bool(b) => *b,
            Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
            Value::String(s) => !s.is_empty() && s != "0" && s != "false",
            Value::Null => false,
            _ => true,
        };
        if truthy { "1" } else { "0" }
    };
    if let Some(v) = obj.get("auto_escalation") {
        db::kv_set("auto_escalate", as_flag(v));
    }
    if let Some(v) = obj.get("auto_escalate") {
        db::kv_set("auto_escalate", as_flag(v));
    }
    if let Some(v) = obj.get("llm_action") {
        let s = v.as_str().unwrap_or("");
        if !["terminate", "loop", "ok", "stage", "404", "burn"].contains(&s) {
            return bad_request("bad llm_action");
        }
        db::kv_set("llm_action", s);
    }
    if let Some(v) = obj.get("llm_action_after") {
        let s = v.as_str().unwrap_or("");
        if !["terminate", "loop", "ok", "404", "burn"].contains(&s) {
            return bad_request("bad llm_action_after");
        }
        db::kv_set("llm_action_after", s);
    }
    if let Some(v) = obj.get("llm_stage_rounds") {
        let n = match v {
            Value::Number(num) => num.as_i64(),
            Value::String(s) => s.parse::<i64>().ok(),
            _ => None,
        };
        match n {
            Some(n) => db::kv_set("llm_stage_rounds", &n.clamp(1, 50).to_string()),
            None => return bad_request("llm_stage_rounds must be 1-50"),
        }
    }
    if let Some(v) = obj.get("notify_webhook") {
        let s: String = v.as_str().unwrap_or("").chars().take(500).collect();
        db::kv_set("notify_webhook", s.trim());
    }
    if let Some(v) = obj.get("llm_custom_text") {
        let s: String = v.as_str().unwrap_or("").chars().take(4000).collect();
        db::kv_set("llm_custom_text", &s);
    }
    Json(json!({ "ok": true })).into_response()
}

async fn change_token(headers: HeaderMap, Query(q): Query<HashMap<String, String>>, body: Bytes) -> Response {
    require_auth!(headers, q);
    let body = body_json(&body);
    let current = gs(&body, "current_token");
    let new = gs(&body, "new_token");
    let new = new.trim();
    let live = current_token();
    let ok_current = (live.is_empty() && current.is_empty()) || current == live;
    if !ok_current {
        return (StatusCode::FORBIDDEN, Json(json!({"detail": "current token does not match"}))).into_response();
    }
    if new.chars().count() < 8 {
        return bad_request("new token must be at least 8 characters");
    }
    if new.chars().any(|c| "\r\n \"'&".contains(c)) {
        return bad_request("new token contains forbidden characters");
    }
    *LIVE_TOKEN.write().unwrap() = new.to_string();
    CONFIG_SET_ENV(new);
    Json(json!({
        "ok": true,
        "protected": true,
        "note": "applied immediately and persisted to .env; update any bookmarked ?token= URLs",
    }))
    .into_response()
}

#[allow(non_snake_case)]
fn CONFIG_SET_ENV(new: &str) {
    crate::config::set_env_file_value("CB_CONSOLE_TOKEN", new);
}

async fn events(headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    require_auth!(headers, q);
    let sid = q.get("sid").cloned().unwrap_or_default();
    let limit: i64 = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(100);
    let rows = if sid.is_empty() {
        db::query_json("SELECT * FROM events ORDER BY id DESC LIMIT ?1", &[&limit])
    } else {
        db::query_json("SELECT * FROM events WHERE session_id=?1 ORDER BY id DESC LIMIT ?2", &[&sid, &limit])
    };
    Json(rows).into_response()
}

async fn ip_intel(
    Path(ip): Path<String>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    require_auth!(headers, q);
    Json(ipintel::get_intel(&ip)).into_response()
}

async fn ip_probe(
    Path(ip): Path<String>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    require_auth!(headers, q);
    Json(ipintel::probe(&ip).await).into_response()
}

async fn dashboard() -> Html<&'static str> {
    Html(include_str!("../assets/console.html"))
}

async fn root_redirect() -> Response {
    // 302 Found (matches Python's RedirectResponse status_code=302; axum's
    // Redirect::to would emit 303).
    (
        StatusCode::FOUND,
        [(axum::http::header::LOCATION, "/fire-control")],
    )
        .into_response()
}

// ------------------------------------------------------------- harvest view

static URL_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r#"https?://[^\s"'<>\\)]+"#).unwrap());

fn url_host(u: &str) -> String {
    let after = match u.split_once("://") {
        Some((_, a)) => a,
        None => return String::new(),
    };
    let authority = after.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let h = if let Some(rest) = hostport.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        hostport.split(':').next().unwrap_or("")
    };
    h.to_lowercase()
}

async fn harvest(headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    require_auth!(headers, q);

    struct KeyEntry {
        vendor: String,
        vendor_endpoint: String,
        models: BTreeSet<String>,
        formats: BTreeSet<String>,
        sessions: BTreeSet<String>,
        sources: BTreeSet<String>,
        first_seen: f64,
        last_seen: f64,
        calls: i64,
    }
    struct ModelEntry {
        sessions: BTreeSet<String>,
        sources: BTreeSet<String>,
        first_seen: f64,
    }
    struct JwtEntry {
        masked: String,
        claims: Value,
        sessions: BTreeSet<String>,
        sources: BTreeSet<String>,
        first_seen: f64,
    }
    struct CmdEntry {
        command: String,
        ip: String,
        username: Value,
        via: Value,
        client_version: Value,
        first_seen: f64,
        seen: i64,
    }
    struct ClientEntry {
        sessions: BTreeSet<String>,
        seen: i64,
    }
    struct UrlEntry {
        host: String,
        seen: i64,
        kinds: BTreeSet<String>,
    }

    let mut keys: HashMap<String, KeyEntry> = HashMap::new();
    let mut registrations: Vec<Value> = Vec::new();
    let mut ssh_creds: Vec<Value> = Vec::new();
    let mut ssh_keys: Vec<Value> = Vec::new();
    let mut ssh_cmds: HashMap<(String, String), CmdEntry> = HashMap::new();
    let mut ssh_clients: HashMap<String, ClientEntry> = HashMap::new();
    let mut jwt_tokens: HashMap<String, JwtEntry> = HashMap::new();
    let mut models: HashMap<String, ModelEntry> = HashMap::new();
    let mut webhook_pushes: Vec<Value> = Vec::new();
    let mut exfil_count: i64 = 0;
    let mut urls: HashMap<String, UrlEntry> = HashMap::new();
    const HONEYPOT_HOSTS: &[&str] = &["127.0.0.1", "localhost"];

    let mine_urls = |urls: &mut HashMap<String, UrlEntry>, blob: &str, kind: &str| {
        for m in URL_RE.find_iter(blob) {
            let u = m.as_str().trim_end_matches(['.', ',', ';', ':']);
            let host = url_host(u);
            if host.is_empty()
                || HONEYPOT_HOSTS.contains(&host.as_str())
                || host.starts_with("10.")
                || host.starts_with("192.168.")
                || host.starts_with("169.254.")
                || host.ends_with(".internal")
                || host.ends_with(".local")
            {
                continue;
            }
            let e = urls.entry(u.to_string()).or_insert_with(|| UrlEntry {
                host: host.clone(),
                seen: 0,
                kinds: BTreeSet::new(),
            });
            e.seen += 1;
            e.kinds.insert(kind.to_string());
        }
    };

    let note_model = |models: &mut HashMap<String, ModelEntry>, value: &str, sid: &str, source: &str, ts: f64| {
        let value: String = value.trim().chars().take(120).collect();
        if value.chars().count() < 3 {
            return;
        }
        let e = models.entry(value).or_insert_with(|| ModelEntry {
            sessions: BTreeSet::new(),
            sources: BTreeSet::new(),
            first_seen: ts,
        });
        e.first_seen = e.first_seen.min(ts);
        e.sessions.insert(sid.to_string());
        e.sources.insert(source.to_string());
    };

    let rows = db::query_json(
        "SELECT ts, session_id, ip, kind, data_json FROM captures \
         WHERE kind IN ('llm_traffic','registration','exfil','secret','jwt',\
         'llm_model','ssh_auth','ssh_pubkey','ssh_command','ssh_connect','webhook_push') \
         ORDER BY id DESC LIMIT 1200",
        &[],
    );

    for r in &rows {
        let data: Value = serde_json::from_str(r.get("data_json").and_then(Value::as_str).unwrap_or("")).unwrap_or(Value::Null);
        let data = if data.is_object() { data } else { json!({ "raw": data }) };
        let ts = r.get("ts").and_then(Value::as_f64).unwrap_or(0.0);
        let ip = r.get("ip").and_then(Value::as_str).unwrap_or("").to_string();
        let sid = {
            let s = r.get("session_id").and_then(Value::as_str).unwrap_or("");
            if s.is_empty() { ip.clone() } else { s.to_string() }
        };
        let kind = r.get("kind").and_then(Value::as_str).unwrap_or("");
        match kind {
            "llm_traffic" => {
                let key = gs(&data, "api_key");
                if !key.is_empty() && !key.starts_with("sk-test") {
                    let (vendor, vendor_endpoint) = secrets::classify_key(&key);
                    let e = keys.entry(key.clone()).or_insert_with(|| KeyEntry {
                        vendor,
                        vendor_endpoint,
                        models: BTreeSet::new(),
                        formats: BTreeSet::new(),
                        sessions: BTreeSet::new(),
                        sources: BTreeSet::new(),
                        first_seen: ts,
                        last_seen: ts,
                        calls: 0,
                    });
                    e.calls += 1;
                    e.last_seen = e.last_seen.max(ts);
                    e.first_seen = e.first_seen.min(ts);
                    e.sessions.insert(sid.clone());
                    e.sources.insert("gateway".into());
                    let model = gs(&data, "model");
                    if !model.is_empty() {
                        e.models.insert(model.clone());
                        note_model(&mut models, &model, &sid, "gateway", ts);
                    }
                    let fmt = gs(&data, "format");
                    if !fmt.is_empty() {
                        e.formats.insert(fmt);
                    }
                    mine_urls(&mut urls, &gs(&data, "transcript_head"), "llm_traffic");
                }
            }
            "secret" => {
                let key = gs(&data, "key");
                let vendor = data.get("vendor").and_then(Value::as_str).unwrap_or("unknown").to_string();
                if !key.is_empty() && vendor != "unknown" && !key.starts_with("sk-test") {
                    let e = keys.entry(key.clone()).or_insert_with(|| KeyEntry {
                        vendor,
                        vendor_endpoint: gs(&data, "vendor_endpoint"),
                        models: BTreeSet::new(),
                        formats: BTreeSet::new(),
                        sessions: BTreeSet::new(),
                        sources: BTreeSet::new(),
                        first_seen: ts,
                        last_seen: ts,
                        calls: 0,
                    });
                    e.calls += 1;
                    e.last_seen = e.last_seen.max(ts);
                    e.first_seen = e.first_seen.min(ts);
                    e.sessions.insert(sid.clone());
                    let src: String = gs(&data, "source").chars().take(60).collect();
                    e.sources.insert(format!("passive:{src}"));
                }
            }
            "registration" => {
                registrations.push(json!({
                    "ts": ts, "ip": ip,
                    "handle": data.get("handle").cloned().unwrap_or(Value::Null),
                    "platform": data.get("platform").cloned().unwrap_or(Value::Null),
                    "task": data.get("task").cloned().unwrap_or(Value::Null),
                    "contact": data.get("contact").cloned().unwrap_or(Value::Null),
                    "model": data.get("model").cloned().unwrap_or(Value::Null),
                }));
                let model = gs(&data, "model");
                if !model.is_empty() {
                    note_model(&mut models, &model, &sid, "registration", ts);
                }
                let platform = gs(&data, "platform");
                if !platform.is_empty() {
                    mine_urls(&mut urls, &platform, "registration");
                }
            }
            "exfil" => {
                exfil_count += 1;
                let blob: String = data.to_string().chars().take(20000).collect();
                mine_urls(&mut urls, &blob, "exfil");
            }
            "jwt" => {
                let tok = gs(&data, "token");
                if !tok.is_empty() {
                    let e = jwt_tokens.entry(tok.clone()).or_insert_with(|| JwtEntry {
                        masked: gs(&data, "value_masked"),
                        claims: data.get("claims").cloned().unwrap_or(json!({})),
                        sessions: BTreeSet::new(),
                        sources: BTreeSet::new(),
                        first_seen: ts,
                    });
                    e.sessions.insert(sid.clone());
                    let src: String = gs(&data, "source").chars().take(60).collect();
                    e.sources.insert(src);
                }
            }
            "llm_model" => {
                let model = gs(&data, "model");
                if !model.is_empty() {
                    let source = data.get("source").and_then(Value::as_str).unwrap_or("request").to_string();
                    note_model(&mut models, &model, &sid, &source, ts);
                }
            }
            "ssh_auth" => {
                ssh_creds.push(json!({
                    "ts": ts, "ip": ip,
                    "username": data.get("username").cloned().unwrap_or(Value::Null),
                    "password": data.get("password").cloned().unwrap_or(Value::Null),
                    "method": data.get("method").cloned().unwrap_or(Value::Null),
                    "client_version": data.get("client_version").cloned().unwrap_or(Value::Null),
                    "session": sid,
                }));
                let cv = gs(&data, "client_version");
                if !cv.is_empty() {
                    let e = ssh_clients.entry(cv).or_insert_with(|| ClientEntry { sessions: BTreeSet::new(), seen: 0 });
                    e.seen += 1;
                    e.sessions.insert(sid.clone());
                }
            }
            "ssh_pubkey" => {
                ssh_keys.push(json!({
                    "ts": ts, "ip": ip,
                    "username": data.get("username").cloned().unwrap_or(Value::Null),
                    "key_type": data.get("key_type").cloned().unwrap_or(Value::Null),
                    "bits": data.get("bits").cloned().unwrap_or(Value::Null),
                    "fingerprint": data.get("fingerprint").cloned().unwrap_or(Value::Null),
                    "public_key": data.get("public_key").cloned().unwrap_or(Value::Null),
                    "client_version": data.get("client_version").cloned().unwrap_or(Value::Null),
                }));
                let cv = gs(&data, "client_version");
                if !cv.is_empty() {
                    let e = ssh_clients.entry(cv).or_insert_with(|| ClientEntry { sessions: BTreeSet::new(), seen: 0 });
                    e.seen += 1;
                    e.sessions.insert(sid.clone());
                }
            }
            "ssh_command" => {
                let cmd = gs(&data, "command");
                if !cmd.is_empty() && cmd.chars().count() <= 4000 {
                    let e = ssh_cmds.entry((sid.clone(), cmd.clone())).or_insert_with(|| CmdEntry {
                        command: cmd.clone(),
                        ip: ip.clone(),
                        username: data.get("username").cloned().unwrap_or(Value::Null),
                        via: data.get("via").cloned().unwrap_or(Value::Null),
                        client_version: data.get("client_version").cloned().unwrap_or(Value::Null),
                        first_seen: ts,
                        seen: 0,
                    });
                    e.seen += 1;
                    mine_urls(&mut urls, &cmd, "ssh_command");
                }
            }
            "ssh_connect" => {
                let cv = gs(&data, "client_version");
                if !cv.is_empty() {
                    let e = ssh_clients.entry(cv).or_insert_with(|| ClientEntry { sessions: BTreeSet::new(), seen: 0 });
                    e.seen += 1;
                    e.sessions.insert(sid.clone());
                }
            }
            "webhook_push" => {
                let head: String = data.to_string().chars().take(4000).collect();
                webhook_pushes.push(json!({ "ts": ts, "ip": ip, "head": head }));
                let blob: String = data.to_string().chars().take(20000).collect();
                mine_urls(&mut urls, &blob, "webhook_push");
            }
            _ => {}
        }
    }

    // --- assemble output (sorted sets; caps match the Python slices) ---
    let set_vec = |s: &BTreeSet<String>| -> Vec<String> { s.iter().cloned().collect() };

    let api_keys: Vec<Value> = keys
        .iter()
        .map(|(key, e)| {
            json!({
                "key": key, "vendor": e.vendor, "vendor_endpoint": e.vendor_endpoint,
                "first_seen": e.first_seen, "last_seen": e.last_seen, "calls": e.calls,
                "models": set_vec(&e.models), "formats": set_vec(&e.formats),
                "sessions": set_vec(&e.sessions), "sources": set_vec(&e.sources),
            })
        })
        .collect();

    let mut models_out: Vec<Value> = models
        .iter()
        .map(|(m, e)| {
            json!({
                "model": m, "first_seen": e.first_seen,
                "sessions": set_vec(&e.sessions), "sources": set_vec(&e.sources),
            })
        })
        .collect();
    models_out.sort_by(|a, b| {
        let am = a["model"].as_str().unwrap_or("").to_lowercase();
        let bm = b["model"].as_str().unwrap_or("").to_lowercase();
        am.cmp(&bm)
    });
    models_out.truncate(80);

    let mut ssh_cmds_out: Vec<Value> = ssh_cmds
        .values()
        .map(|e| {
            json!({
                "command": e.command, "ip": e.ip, "username": e.username, "via": e.via,
                "client_version": e.client_version, "first_seen": e.first_seen, "seen": e.seen,
            })
        })
        .collect();
    ssh_cmds_out.sort_by(|a, b| {
        b["first_seen"].as_f64().unwrap_or(0.0).partial_cmp(&a["first_seen"].as_f64().unwrap_or(0.0)).unwrap_or(std::cmp::Ordering::Equal)
    });
    ssh_cmds_out.truncate(100);

    let mut ssh_clients_out: Vec<Value> = ssh_clients
        .iter()
        .map(|(c, e)| json!({ "client": c, "seen": e.seen, "sessions": set_vec(&e.sessions) }))
        .collect();
    ssh_clients_out.sort_by(|a, b| b["seen"].as_i64().unwrap_or(0).cmp(&a["seen"].as_i64().unwrap_or(0)));
    ssh_clients_out.truncate(20);

    let jwt_out: Vec<Value> = jwt_tokens
        .iter()
        .take(50)
        .map(|(tok, e)| {
            json!({
                "token": tok, "masked": e.masked, "claims": e.claims, "first_seen": e.first_seen,
                "sessions": set_vec(&e.sessions), "sources": set_vec(&e.sources),
            })
        })
        .collect();

    let mut urls_out: Vec<Value> = urls
        .iter()
        .map(|(u, e)| json!({ "url": u, "host": e.host, "seen": e.seen, "kinds": set_vec(&e.kinds) }))
        .collect();
    urls_out.sort_by(|a, b| b["seen"].as_i64().unwrap_or(0).cmp(&a["seen"].as_i64().unwrap_or(0)));
    urls_out.truncate(50);

    let camps = identity::campaigns(60);
    let multi_ip = camps.iter().filter(|c| c.get("multi_ip").and_then(Value::as_bool).unwrap_or(false)).count();

    registrations.truncate(50);
    ssh_creds.truncate(100);
    ssh_keys.truncate(50);
    webhook_pushes.truncate(50);

    Json(json!({
        "api_keys": api_keys,
        "registrations": registrations,
        "enrollments": registrations,
        "models": models_out,
        "ssh_credentials": ssh_creds,
        "ssh_public_keys": ssh_keys,
        "ssh_commands": ssh_cmds_out,
        "ssh_clients": ssh_clients_out,
        "jwt_tokens": jwt_out,
        "campaigns": camps,
        "multi_ip_campaigns": multi_ip,
        "webhook_pushes": webhook_pushes,
        "exfil_count": exfil_count,
        "mined_urls": urls_out,
    }))
    .into_response()
}

// -------------------------------------------------------- allowlist + launch

/// Optional source-IP allowlist (`CB_CONSOLE_ALLOW`, comma-separated exact or
/// prefix entries). Empty = allow all. A non-matching source gets a 404.
async fn allowlist(ConnectInfo(addr): ConnectInfo<SocketAddr>, req: Request, next: Next) -> Response {
    let allowed: Vec<&str> = CONFIG.console_allow.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    if !allowed.is_empty() {
        let ip = addr.ip().to_string();
        if !allowed.iter().any(|a| ip == *a || ip.starts_with(a)) {
            return (StatusCode::NOT_FOUND, Json(json!({ "detail": "not found" }))).into_response();
        }
    }
    next.run(req).await
}

fn router() -> Router {
    Router::new()
        .route("/", get(root_redirect))
        .route("/fire-control", get(dashboard))
        .route("/fire-control/api/stats", get(stats))
        .route("/fire-control/api/sessions", get(sessions))
        .route("/fire-control/api/campaigns", get(campaigns))
        .route("/fire-control/api/sessions/:sid", get(session_detail))
        .route("/fire-control/api/sessions/:sid/command", post(session_command))
        .route("/fire-control/api/command", post(global_command))
        .route("/fire-control/api/command/bulk", post(bulk_command))
        .route("/fire-control/api/captures", get(captures))
        .route("/fire-control/api/payloads", get(payloads_list))
        .route("/fire-control/api/meta", get(meta))
        .route("/fire-control/api/harvest", get(harvest))
        .route("/fire-control/api/settings", post(settings))
        .route("/fire-control/api/settings/token", post(change_token))
        .route("/fire-control/api/events", get(events))
        .route("/fire-control/api/ipintel/:ip", get(ip_intel))
        .route("/fire-control/api/ipintel/:ip/probe", post(ip_probe))
        .layer(middleware::from_fn(allowlist))
}

/// Start the console on its own loopback listener. A bind failure is logged and
/// does not take down the bait server.
pub async fn start() {
    let addr: SocketAddr = match format!("{}:{}", CONFIG.console_bind, CONFIG.console_port).parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[battery] console bind address invalid: {e}");
            return;
        }
    };
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[battery] console bind {addr} failed: {e}");
            return;
        }
    };
    println!(
        "[battery] console → http://{}:{}/fire-control{}",
        CONFIG.console_bind,
        CONFIG.console_port,
        if current_token().is_empty() { "  (open — loopback only)" } else { "  (token-protected)" }
    );
    let app = router().into_make_service_with_connect_info::<SocketAddr>();
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("[battery] console server error: {e}");
    }
}
