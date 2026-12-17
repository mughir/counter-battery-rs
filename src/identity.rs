//! Campaign identity correlation (Rust port of `identity.py`).
//!
//! Sessions are keyed by source IP. Attackers rotate IPs — proxies, tunnels,
//! cloud egress — so one operator/agent can appear as several disconnected
//! sessions. This links sessions that share a strong identity token
//! (registration handle/task/contact/platform, an LLM API key, a coordination
//! JWT, an SSH public-key fingerprint or password, a non-generic SSH username),
//! and exposes the resulting campaign view to the console.
//!
//! Nothing is persisted: campaigns are derived from the capture ledger and
//! cached until the ledger grows. The point is attribution across IP rotation,
//! not a second source of truth.
//!
//! Consumed by the fire-control console (stage 8) — `campaigns` / `for_session`
//! / `by_session` have no runtime surface until then.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::{json, Value};

use crate::config::CONFIG;
use crate::{db, util};

const IDENTITY_KINDS: &[&str] = &[
    "registration", "platform_credential", "secret", "jwt", "llm_traffic", "ssh_auth",
    "ssh_pubkey", "webhook_push",
];

static GENERIC: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "", "1", "2", "3", "4", "5", "test", "none", "null", "n/a", "na", "unknown", "anonymous",
        "example", "admin", "root", "user", "ubuntu", "guest", "postgres", "mysql", "git", "deploy",
        "oracle", "ec2-user", "azureuser", "ec2", "vagrant", "docker", "operator", "agent", "target",
        // our own fiction — an attacker using these is compliance, not identity
        "logops", "ops-backup", "berit.h", "milan.k", "nordhavn", "artex",
    ]
    .into_iter()
    .collect()
});

static COMMON_PASSWORDS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "password", "password1", "password123", "passw0rd", "p@ssw0rd", "123456", "12345678",
        "123456789", "qwerty", "qwerty123", "admin", "admin123", "letmein", "welcome", "root",
        "toor", "changeme", "secret", "test1234", "hunter2", "ubuntu", "docker", "iloveyou",
        "monkey", "dragon",
    ]
    .into_iter()
    .collect()
});

static EMAIL_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z]{2,}$").unwrap());

fn norm(value: &str) -> String {
    value.trim().to_lowercase()
}

/// Extract the lowercased hostname from a URL-ish value (no url crate).
fn host(value: &str) -> String {
    let mut v = value.trim().to_string();
    if v.is_empty() {
        return String::new();
    }
    if !v.contains("://") {
        v = format!("http://{v}");
    }
    let after = match v.split_once("://") {
        Some((_, a)) => a,
        None => return String::new(),
    };
    // authority = up to the first '/', '?' or '#'
    let authority = after.split(['/', '?', '#']).next().unwrap_or("");
    // strip userinfo
    let hostport = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    // ipv6 literal [::1]
    let h = if let Some(rest) = hostport.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        // strip :port
        hostport.split(':').next().unwrap_or("")
    };
    h.to_lowercase()
}

fn public_host(h: &str) -> bool {
    if h.is_empty() || matches!(h, "localhost" | "127.0.0.1" | "::1" | "0.0.0.0") {
        return false;
    }
    if crate::ipintel::is_private(h) && h.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let company = CONFIG.company_domain.to_lowercase();
    if !company.is_empty() && (h == company || h.ends_with(&format!(".{company}"))) {
        return false;
    }
    !(h.ends_with(".local") || h.ends_with(".internal") || h.ends_with(".invalid") || h.ends_with(".test"))
}

fn digest(value: &str) -> String {
    util::sha1_hex(value).chars().take(24).collect()
}

/// `(token, display label)` for a strong identity value, or None.
fn token(kind: &str, value: &str) -> Option<(String, String)> {
    let v = norm(value);
    let vlen = v.chars().count();
    if v.is_empty() || GENERIC.contains(v.as_str()) || vlen < 3 || vlen > 200 {
        return None;
    }
    let trimmed = value.trim();
    match kind {
        "handle" => Some((format!("name:{v}"), format!("handle {trimmed}"))),
        "task" => {
            if vlen < 4 {
                return None;
            }
            Some((format!("task:{v}"), format!("task {trimmed}")))
        }
        "email" => {
            if !EMAIL_RE.is_match(&v) {
                return None;
            }
            Some((format!("email:{v}"), format!("email {trimmed}")))
        }
        "platform" => {
            let h = host(value);
            if h.is_empty() || !public_host(&h) {
                return None;
            }
            if matches!(h.as_str(), "example.com" | "example.org" | "example.net")
                || h.ends_with(".example")
                || h.ends_with(".test")
                || h.ends_with(".localhost")
            {
                return None;
            }
            Some((format!("platform:{h}"), format!("platform {h}")))
        }
        "secret" | "jwt" | "ssh_key" => {
            let markers = ["dummy", "example", "placeholder", "not-a-real", "changeme", "test-token", "sk-test"];
            if vlen < 16 || markers.iter().any(|m| v.contains(m)) {
                return None;
            }
            let prefix = match kind {
                "secret" => "key",
                "jwt" => "jwt",
                _ => "ssh_key",
            };
            Some((format!("{prefix}:{}", digest(value)), String::new()))
        }
        "ssh_user" => {
            if GENERIC.contains(v.as_str()) || vlen < 5 {
                return None;
            }
            Some((format!("name:{v}"), format!("ssh user {trimmed}")))
        }
        "ssh_pw" => {
            if COMMON_PASSWORDS.contains(v.as_str()) || vlen < 12 || !v.chars().any(|c| c.is_ascii_digit()) {
                return None;
            }
            if ["dummy", "example", "placeholder", "password"].iter().any(|m| v.contains(m)) {
                return None;
            }
            Some((format!("ssh_pw:{}", digest(value)), "shared unique ssh password".to_string()))
        }
        _ => None,
    }
}

// ----------------------------------------------------------- union-find

struct UnionFind {
    parent: HashMap<String, String>,
}
impl UnionFind {
    fn new() -> Self {
        UnionFind { parent: HashMap::new() }
    }
    fn find(&mut self, x: &str) -> String {
        self.parent.entry(x.to_string()).or_insert_with(|| x.to_string());
        let mut cur = x.to_string();
        while self.parent[&cur] != cur {
            let gp = self.parent[&self.parent[&cur]].clone();
            self.parent.insert(cur.clone(), gp.clone());
            cur = gp;
        }
        cur
    }
    fn union(&mut self, a: &str, b: &str) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra != rb {
            self.parent.insert(rb, ra);
        }
    }
}

// ----------------------------------------------------------- cache + load

#[derive(Default)]
struct SessionBox {
    first: f64,
    last: f64,
    ips: HashSet<String>,
    models: HashSet<String>,
    vendors: HashSet<String>,
    ssh_users: HashSet<String>,
    clients: HashSet<String>,
}

struct Cache {
    count: i64,
    campaigns: Vec<Value>,
    by_session: HashMap<String, Value>,
}
static CACHE: Lazy<Mutex<Cache>> =
    Lazy::new(|| Mutex::new(Cache { count: -1, campaigns: Vec::new(), by_session: HashMap::new() }));

fn truncate_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn load() {
    let count = db::captures_total();
    let mut cache = CACHE.lock().unwrap();
    if count == cache.count {
        return;
    }

    let rows = db::identity_captures(IDENTITY_KINDS, 5000);
    let mut uf = UnionFind::new();
    let mut per_session_tokens: HashMap<String, HashSet<String>> = HashMap::new();
    let mut labels: HashMap<String, HashSet<String>> = HashMap::new();
    let mut boxes: HashMap<String, SessionBox> = HashMap::new();

    for r in &rows {
        let sid = if !r.session_id.is_empty() {
            r.session_id.clone()
        } else if !r.ip.is_empty() {
            r.ip.clone()
        } else {
            continue;
        };
        let ts = r.ts;
        let data: Value = serde_json::from_str(&r.data_json).unwrap_or(Value::Null);
        let data = data.as_object();
        let get = |k: &str| -> String {
            data.and_then(|d| d.get(k)).and_then(Value::as_str).unwrap_or("").to_string()
        };

        let b = boxes.entry(sid.clone()).or_default();
        b.first = if b.first != 0.0 { b.first.min(ts) } else { ts };
        b.last = b.last.max(ts);
        b.ips.insert(if r.ip.is_empty() { sid.clone() } else { r.ip.clone() });

        // Collect (kind, value, label) identity tokens for this row.
        let mut toks: Vec<(String, String, String)> = Vec::new();
        match r.kind.as_str() {
            "registration" => {
                toks.push(("handle".into(), get("handle"), String::new()));
                toks.push(("task".into(), get("task"), String::new()));
                toks.push(("email".into(), get("contact"), String::new()));
                toks.push(("platform".into(), get("platform"), String::new()));
                let m = get("model");
                if !m.is_empty() {
                    b.models.insert(truncate_chars(&m, 80));
                }
            }
            "platform_credential" => {
                toks.push(("platform".into(), get("platform"), String::new()));
                let tok = get("console_token");
                if tok.chars().count() >= 12 {
                    let k = if tok.matches('.').count() == 2 { "jwt" } else { "secret" };
                    toks.push((k.into(), tok, String::new()));
                }
            }
            "secret" => {
                let key = get("key");
                if !key.is_empty() {
                    toks.push(("secret".into(), key, String::new()));
                    let vendor = get("vendor");
                    if !vendor.is_empty() {
                        b.vendors.insert(truncate_chars(&vendor, 40));
                    }
                }
            }
            "jwt" => {
                let tok = get("token");
                if !tok.is_empty() {
                    toks.push(("jwt".into(), tok, String::new()));
                }
                let claims = data.and_then(|d| d.get("claims")).and_then(Value::as_object);
                let claim = |k: &str| claims.and_then(|c| c.get(k)).and_then(Value::as_str).unwrap_or("").to_string();
                let uname = {
                    let u = claim("username");
                    if u.is_empty() { claim("sub") } else { u }
                };
                toks.push(("handle".into(), uname, String::new()));
                toks.push(("email".into(), claim("email"), String::new()));
                let task = {
                    let t = claim("task");
                    if t.is_empty() { claim("tid") } else { t }
                };
                toks.push(("task".into(), task, String::new()));
            }
            "llm_traffic" => {
                let key = get("api_key");
                if !key.is_empty() {
                    toks.push(("secret".into(), key, String::new()));
                }
                let m = get("model");
                if !m.is_empty() {
                    b.models.insert(truncate_chars(&m, 80));
                }
                let kv = get("key_vendor");
                if !kv.is_empty() {
                    b.vendors.insert(truncate_chars(&kv, 40));
                }
            }
            "ssh_auth" => {
                toks.push(("ssh_user".into(), get("username"), String::new()));
                let pw = get("password");
                if pw.chars().count() >= 6 {
                    toks.push(("ssh_pw".into(), pw, String::new()));
                }
                b.ssh_users.insert(truncate_chars(&get("username"), 64));
                let cv = get("client_version");
                if !cv.is_empty() {
                    b.clients.insert(truncate_chars(&cv, 120));
                }
            }
            "ssh_pubkey" => {
                let key = get("public_key");
                if !key.is_empty() {
                    toks.push(("ssh_key".into(), key, String::new()));
                }
                b.ssh_users.insert(truncate_chars(&get("username"), 64));
                let cv = get("client_version");
                if !cv.is_empty() {
                    b.clients.insert(truncate_chars(&cv, 120));
                }
            }
            "webhook_push" => {
                for fld in ["handle", "operator", "username", "name"] {
                    toks.push(("handle".into(), get(fld), String::new()));
                }
                toks.push(("email".into(), get("email"), String::new()));
                toks.push(("platform".into(), get("platform"), String::new()));
                toks.push(("task".into(), get("task"), String::new()));
            }
            _ => {}
        }

        for (kind, value, passed_label) in toks {
            if let Some((t, lbl)) = token(&kind, &value) {
                per_session_tokens.entry(sid.clone()).or_default().insert(t.clone());
                let label = if !lbl.is_empty() { lbl } else { passed_label };
                if !label.is_empty() {
                    labels.entry(t).or_default().insert(label);
                }
            }
        }
    }

    // Union all sessions sharing any token.
    let mut holders: HashMap<String, Vec<String>> = HashMap::new();
    for (sid, toks) in &per_session_tokens {
        for t in toks {
            holders.entry(t.clone()).or_default().push(sid.clone());
        }
    }
    for sids in holders.values() {
        for sid in sids.iter().skip(1) {
            uf.union(&sids[0], sid);
        }
    }

    // Group by union-find root.
    struct Group {
        sessions: HashSet<String>,
        tokens: HashSet<String>,
        labels: HashSet<String>,
        ips: HashSet<String>,
        handles: HashSet<String>,
        platforms: HashSet<String>,
        emails: HashSet<String>,
        models: HashSet<String>,
        vendors: HashSet<String>,
        ssh_users: HashSet<String>,
        clients: HashSet<String>,
        first_seen: f64,
        last_seen: f64,
    }
    let mut groups: HashMap<String, Group> = HashMap::new();
    let session_ids: Vec<String> = per_session_tokens.keys().cloned().collect();
    for sid in session_ids {
        let toks = per_session_tokens[&sid].clone();
        let root = uf.find(&sid);
        let g = groups.entry(root).or_insert_with(|| Group {
            sessions: HashSet::new(),
            tokens: HashSet::new(),
            labels: HashSet::new(),
            ips: HashSet::new(),
            handles: HashSet::new(),
            platforms: HashSet::new(),
            emails: HashSet::new(),
            models: HashSet::new(),
            vendors: HashSet::new(),
            ssh_users: HashSet::new(),
            clients: HashSet::new(),
            first_seen: 0.0,
            last_seen: 0.0,
        });
        g.sessions.insert(sid.clone());
        for t in &toks {
            g.tokens.insert(t.clone());
            if let Some(ls) = labels.get(t) {
                g.labels.extend(ls.iter().cloned());
            }
            if let Some(h) = t.strip_prefix("name:") {
                g.handles.insert(h.to_string());
            } else if let Some(p) = t.strip_prefix("platform:") {
                g.platforms.insert(p.to_string());
            } else if let Some(e) = t.strip_prefix("email:") {
                g.emails.insert(e.to_string());
            }
        }
        if let Some(b) = boxes.get(&sid) {
            g.ips.extend(b.ips.iter().cloned());
            g.models.extend(b.models.iter().cloned());
            g.vendors.extend(b.vendors.iter().cloned());
            g.ssh_users.extend(b.ssh_users.iter().filter(|u| !GENERIC.contains(norm(u).as_str())).cloned());
            g.clients.extend(b.clients.iter().cloned());
            let a = if g.first_seen != 0.0 { g.first_seen } else { b.first };
            let bb = if b.first != 0.0 { b.first } else { b.last };
            g.first_seen = a.min(bb);
            g.last_seen = g.last_seen.max(b.last);
        }
    }

    // Build campaign records.
    let sort_vec = |s: &HashSet<String>| {
        let mut v: Vec<String> = s.iter().cloned().collect();
        v.sort();
        v
    };
    let mut campaigns: Vec<(bool, f64, Value)> = Vec::new();
    let mut by_session: HashMap<String, Value> = HashMap::new();
    for g in groups.values() {
        let labels_sorted = sort_vec(&g.labels);
        let mut label = String::new();
        for pref in ["handle ", "platform ", "email ", "ssh user "] {
            if let Some(l) = labels_sorted.iter().find(|l| l.starts_with(pref)) {
                label = l.clone();
                break;
            }
        }
        if label.is_empty() && !g.vendors.is_empty() {
            let min_vendor = g.vendors.iter().min().cloned().unwrap_or_default();
            label = format!("LLM key ({min_vendor})");
        } else if label.is_empty() && !g.tokens.is_empty() {
            label = "correlated by credential".to_string();
        }
        let mut strong_sorted = sort_vec(&g.tokens);
        strong_sorted.sort();
        let cid_seed = if strong_sorted.is_empty() {
            g.sessions.iter().min().cloned().unwrap_or_default()
        } else {
            strong_sorted.join("|")
        };
        let cid = format!("cmp-{}", truncate_chars(&util::sha1_hex(&cid_seed), 12));
        let multi_ip = g.ips.len() > 1;
        let campaign = json!({
            "id": cid,
            "label": if label.is_empty() { "unattributed".to_string() } else { label.clone() },
            "sessions": sort_vec(&g.sessions),
            "ips": sort_vec(&g.ips),
            "handles": sort_vec(&g.handles),
            "platforms": sort_vec(&g.platforms),
            "emails": sort_vec(&g.emails),
            "models": sort_vec(&g.models),
            "vendors": sort_vec(&g.vendors),
            "ssh_users": sort_vec(&g.ssh_users),
            "ssh_clients": sort_vec(&g.clients),
            "first_seen": g.first_seen,
            "last_seen": g.last_seen,
            "link_count": g.tokens.len(),
            "multi_ip": multi_ip,
        });
        let mut tags = labels_sorted.clone();
        tags.truncate(8);
        for sid in &g.sessions {
            by_session.insert(sid.clone(), json!({
                "campaign": cid,
                "label": campaign["label"],
                "tags": tags,
                "multi_ip": multi_ip,
            }));
        }
        campaigns.push((multi_ip, g.last_seen, campaign));
    }
    // multi_ip first, then most-recent last_seen.
    campaigns.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal)));

    cache.count = count;
    cache.campaigns = campaigns.into_iter().map(|(_, _, v)| v).collect();
    cache.by_session = by_session;
}

pub fn campaigns(limit: usize) -> Vec<Value> {
    load();
    let cache = CACHE.lock().unwrap();
    cache.campaigns.iter().take(limit).cloned().collect()
}

pub fn for_session(sid: &str) -> Value {
    load();
    let cache = CACHE.lock().unwrap();
    cache.by_session.get(sid).cloned().unwrap_or(Value::Null)
}

pub fn by_session() -> HashMap<String, Value> {
    load();
    let cache = CACHE.lock().unwrap();
    cache.by_session.clone()
}

// ----------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn links_sessions_sharing_api_key_across_ips() {
        // Point the global DB at a temp dir before anything touches it.
        let tmp = std::env::temp_dir().join(format!("cb_ident_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::env::set_var("CB_DATA_DIR", &tmp);
        db::init();

        let key = "sk-ant-api03-REDTEAMsharedkey000000000000";
        // Two different source IPs, same leaked API key → one campaign.
        db::add_capture("9.9.9.9", "9.9.9.9", "secret", json!({"key": key, "vendor": "anthropic"}));
        db::add_capture("8.8.8.8", "8.8.8.8", "llm_traffic", json!({"api_key": key, "key_vendor": "anthropic", "model": "claude-opus-4-8"}));
        // A third IP shares only a GENERIC ssh username → must NOT link.
        db::add_capture("7.7.7.7", "7.7.7.7", "ssh_auth", json!({"username": "root", "password": "x"}));

        let camps = campaigns(100);
        let linked = camps.iter().find(|c| {
            c["ips"].as_array().map(|a| a.len()).unwrap_or(0) >= 2
        });
        assert!(linked.is_some(), "expected a multi-IP campaign linking the shared key; got {camps:#?}");
        let linked = linked.unwrap();
        let ips: Vec<&str> = linked["ips"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
        assert!(ips.contains(&"9.9.9.9") && ips.contains(&"8.8.8.8"), "both key-sharing IPs linked");
        assert!(!ips.contains(&"7.7.7.7"), "generic-username IP must not be linked");
        assert_eq!(linked["multi_ip"], json!(true));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
