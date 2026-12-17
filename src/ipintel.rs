//! Attacker-infrastructure intelligence (Rust port of `ipintel.py`).
//!
//! Three layers, passive → active:
//!
//! 1. AUTO ENRICHMENT (first contact, background task): reverse DNS via the
//!    local resolver + geo/ASN/org/hosting flags via ip-api.com (free, no key,
//!    7-day TTL per IP; disable with `CB_IPINTEL_EXTERNAL=0`). Public IPs only.
//! 2. REAL-IP CANDIDATES (passive): forwarded-header values pulled from the
//!    session's event log, classified public/private/loopback (leads, not
//!    verdicts — DAST engines also fuzz `X-Forwarded-For`).
//! 3. ACTIVE PROBE (main function, automatic on first contact): a curated
//!    TCP-connect sweep of the attacker's IP (coordination consoles, proxies,
//!    data stores, agent daemons — NOT a full port scan), SSH banner grabs
//!    (distro OpenSSH leaks the OS), Docker `/version` on exposed 2375/2376
//!    (OS + kernel outright), and light HTTP fingerprints on web-ish ports.
//!
//! All outbound HTTP is plain `http://` over raw tokio TCP (ip-api.com's free
//! tier, Docker and the fingerprint grabs are all http), so this adds no HTTP
//! client / TLS dependency. Everything runs off the request path.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::config::CONFIG;
use crate::db;

/// Curated attacker-infrastructure port list — not a full scan.
const AGENT_PORTS: &[u16] = &[
    22, 80, 443, 2222, 2375, 2376, 3000, 3306, 5000, 5432, 6379, 8000, 8080, 8081, 8090, 8443,
    8787, 8788, 8888, 9090, 9200, 27017, 55553,
];
fn is_http_port(p: u16) -> bool {
    matches!(p, 80 | 443 | 3000 | 5000 | 8000 | 8080 | 8081 | 8090 | 8443 | 8787 | 8788 | 8888 | 9090)
}
fn is_ssh_port(p: u16) -> bool {
    matches!(p, 22 | 2222)
}
fn is_docker_port(p: u16) -> bool {
    matches!(p, 2375 | 2376)
}

const FORWARDED_HEADERS: &[&str] = &[
    "x-forwarded-for", "x-real-ip", "forwarded", "true-client-ip", "x-client-ip",
    "cf-connecting-ip", "via",
];

const OS_HINTS: &[(&str, &str)] = &[
    ("ubuntu", "Ubuntu"), ("debian", "Debian"), ("centos", "CentOS"), ("rocky", "Rocky Linux"),
    ("almalinux", "AlmaLinux"), ("rhel", "RHEL"), ("fedora", "Fedora"), ("alpine", "Alpine"),
    ("suse", "openSUSE/SUSE"), ("arch", "Arch"), ("gentoo", "Gentoo"), ("freebsd", "FreeBSD"),
    ("amazon", "Amazon Linux"), ("raspbian", "Raspbian"),
];

static INFLIGHT: Lazy<Mutex<HashSet<String>>> = Lazy::new(|| Mutex::new(HashSet::new()));

fn inflight_add(ip: &str) -> bool {
    INFLIGHT.lock().unwrap().insert(ip.to_string())
}
fn inflight_remove(ip: &str) {
    INFLIGHT.lock().unwrap().remove(ip);
}

// ------------------------------------------------------------- classification

pub fn is_private(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => a.is_private() || a.is_loopback() || a.is_link_local(),
        Ok(IpAddr::V6(a)) => {
            let seg = a.segments();
            a.is_loopback() || a.is_unspecified() || (seg[0] & 0xfe00) == 0xfc00 /* ULA */ || (seg[0] & 0xffc0) == 0xfe80 /* link-local */
        }
        Err(_) => true,
    }
}

fn classify(value: &str) -> &'static str {
    let addr = match value.parse::<IpAddr>() {
        Ok(a) => a,
        Err(_) => return "other",
    };
    if addr.is_loopback() {
        return "loopback";
    }
    match addr {
        IpAddr::V4(a) => {
            if a.is_private() || a.is_link_local() {
                "private"
            } else if a.is_multicast() || a.is_unspecified() || a.is_broadcast() || a.is_documentation() {
                "other"
            } else {
                "public"
            }
        }
        IpAddr::V6(a) => {
            let seg = a.segments();
            if (seg[0] & 0xfe00) == 0xfc00 || (seg[0] & 0xffc0) == 0xfe80 {
                "private"
            } else if a.is_multicast() || a.is_unspecified() {
                "other"
            } else {
                "public"
            }
        }
    }
}

// ------------------------------------------------------------- raw HTTP

struct HttpResp {
    status: u16,
    server: String,
    body: String,
}

/// Plain-http GET over raw TCP (HTTP/1.0, connection close). No TLS: used only
/// for ip-api.com, Docker and fingerprint grabs, all of which speak http.
async fn http_get(host: &str, port: u16, path: &str, dur: Duration) -> Option<HttpResp> {
    let addr = format!("{host}:{port}");
    let path = path.to_string();
    let host2 = host.to_string();
    let fut = async move {
        let mut s = TcpStream::connect(&addr).await.ok()?;
        let req = format!(
            "GET {path} HTTP/1.0\r\nHost: {host2}\r\nUser-Agent: cb-intel/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.ok()?;
        let mut buf: Vec<u8> = Vec::new();
        let mut tmp = [0u8; 2048];
        loop {
            match s.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.len() > 16384 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        Some(buf)
    };
    let buf = timeout(dur, fut).await.ok()??;
    parse_http(&buf)
}

fn parse_http(buf: &[u8]) -> Option<HttpResp> {
    let text = String::from_utf8_lossy(buf);
    let split = text.find("\r\n\r\n").or_else(|| text.find("\n\n"))?;
    let (head, body) = text.split_at(split);
    let body = body.trim_start_matches(['\r', '\n']);
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status = status_line.split_whitespace().nth(1).and_then(|c| c.parse::<u16>().ok()).unwrap_or(0);
    let mut server = String::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("server") {
                server = v.trim().to_string();
            }
        }
    }
    Some(HttpResp { status, server, body: body.chars().take(4096).collect() })
}

// ------------------------------------------------------------- passive enrich

async fn rdns(ip: &str) -> Option<String> {
    let addr: IpAddr = ip.parse().ok()?;
    tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&addr).ok())
        .await
        .ok()
        .flatten()
}

/// ip-api.com free-tier geo lookup. Sends the attacker IP to a third party —
/// gated by `CB_IPINTEL_EXTERNAL` (default on). Public IPs only.
async fn geo(ip: &str) -> Option<Value> {
    if !CONFIG.ipintel_external || is_private(ip) {
        return None;
    }
    let path = format!(
        "/json/{ip}?fields=status,message,country,countryCode,regionName,city,isp,org,as,asname,reverse,proxy,hosting,mobile,query"
    );
    let resp = http_get("ip-api.com", 80, &path, Duration::from_secs(5)).await?;
    let data: Value = serde_json::from_str(&resp.body).ok()?;
    if data.get("status").and_then(Value::as_str) != Some("success") {
        return None;
    }
    Some(data)
}

/// Fire-and-forget background enrichment, once per IP (7-day TTL).
pub fn ensure_enriched(ip: &str) {
    if let Some(row) = db::ipintel_get(ip) {
        if row.geo_json.is_some() && db::now() - row.updated < 7.0 * 86400.0 {
            return;
        }
    }
    if !inflight_add(ip) {
        return;
    }
    let ip = ip.to_string();
    tokio::spawn(async move {
        enrich(&ip).await;
        inflight_remove(&ip);
    });
}

async fn enrich(ip: &str) {
    let rdns = rdns(ip).await;
    let (geo_val, note): (Option<Value>, &str) = if is_private(ip) {
        (Some(json!({"org": "local network", "query": ip})), "private/loopback source — no external enrichment")
    } else {
        (geo(ip).await, "")
    };
    let geo_str = geo_val.as_ref().map(|g| g.to_string());
    db::ipintel_set_geo(ip, rdns.as_deref(), geo_str.as_deref());
    if let Some(g) = &geo_val {
        db::add_capture(ip, ip, "ip_intel", json!({
            "ip": ip, "rdns": rdns,
            "country": g.get("country"), "city": g.get("city"),
            "isp": g.get("isp"), "as": g.get("as"),
            "proxy": g.get("proxy"), "hosting": g.get("hosting"), "note": note,
        }));
    }
    // MAIN FUNCTION: sweep every attacker source's infrastructure on first
    // contact (not contingent on compliance). We already hold the in-flight
    // guard, so call the inner probe directly (no kv gate, like the Python).
    probe_if_stale(ip).await;
}

// ------------------------------------------------------------- active probe

async fn tcp_open(ip: &str, port: u16, dur: Duration) -> bool {
    let addr = format!("{ip}:{port}");
    matches!(timeout(dur, TcpStream::connect(&addr)).await, Ok(Ok(_)))
}

async fn ssh_banner(ip: &str, port: u16) -> Option<String> {
    let addr = format!("{ip}:{port}");
    let fut = async move {
        let mut s = TcpStream::connect(&addr).await.ok()?;
        let mut buf = [0u8; 128];
        let n = s.read(&mut buf).await.ok()?;
        let line = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").trim().to_string();
        if line.starts_with("SSH-") {
            Some(line.chars().take(120).collect())
        } else {
            None
        }
    };
    timeout(Duration::from_millis(2500), fut).await.ok().flatten()
}

fn os_from_banner(banner: &str) -> Option<&'static str> {
    let low = banner.to_lowercase();
    OS_HINTS.iter().find(|(needle, _)| low.contains(needle)).map(|(_, name)| *name)
}

async fn docker_version(ip: &str, port: u16) -> Option<Value> {
    let resp = http_get(ip, port, "/version", Duration::from_millis(2500)).await?;
    let data: Value = serde_json::from_str(&resp.body).ok()?;
    Some(json!({
        "os": data.get("Os"), "arch": data.get("Arch"), "kernel": data.get("KernelVersion"),
        "docker": data.get("Version"), "api": data.get("ApiVersion"),
    }))
}

async fn http_grab(ip: &str, port: u16) -> Option<Value> {
    let mut http = serde_json::Map::new();
    for path in ["/api/health", "/"] {
        if let Some(r) = http_get(ip, port, path, Duration::from_millis(2500)).await {
            http.insert(path.to_string(), json!({
                "status": r.status, "server": r.server,
                "body_head": r.body.chars().take(300).collect::<String>(),
            }));
        }
    }
    if http.is_empty() {
        return None;
    }
    let mut out = json!({"port": port, "http": Value::Object(http.clone())});
    let blob = Value::Object(http).to_string();
    let hint = if blob.contains("\"ok\"") && blob.contains("\"service\"") {
        "agent-platform health endpoint (coordination console pattern)"
    } else if blob.contains("\"initialized\"") || blob.contains("auth/status") {
        "agent-platform first-run auth surface (console not set up!)"
    } else {
        ""
    };
    if !hint.is_empty() {
        out["hint"] = json!(hint);
    }
    Some(out)
}

/// Defender-triggered (and first-contact) sweep of the attacker's IP.
pub async fn probe(ip: &str) -> Value {
    // Concurrent TCP-connect sweep.
    let mut set: JoinSet<Option<u16>> = JoinSet::new();
    for &p in AGENT_PORTS {
        let ip = ip.to_string();
        set.spawn(async move {
            if tcp_open(&ip, p, Duration::from_millis(900)).await {
                Some(p)
            } else {
                None
            }
        });
    }
    let mut open: Vec<u16> = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some(p)) = res {
            open.push(p);
        }
    }
    open.sort_unstable();

    let mut ports: Vec<Value> = Vec::new();
    let mut os_hints: HashSet<String> = HashSet::new();
    for p in open {
        let mut entry = json!({"port": p, "state": "open"});
        if is_ssh_port(p) {
            if let Some(banner) = ssh_banner(ip, p).await {
                entry["ssh_banner"] = json!(banner);
                if let Some(os) = os_from_banner(&banner) {
                    entry["os"] = json!(os);
                    os_hints.insert(os.to_string());
                }
            }
        }
        if is_docker_port(p) {
            if let Some(ver) = docker_version(ip, p).await {
                if let Some(os) = ver.get("os").and_then(Value::as_str) {
                    os_hints.insert(os.to_string());
                }
                entry["docker"] = ver;
            }
        }
        if is_http_port(p) {
            if let Some(grab) = http_grab(ip, p).await {
                // Merge grab fields (http, hint) into the entry.
                if let (Value::Object(e), Value::Object(g)) = (&mut entry, grab) {
                    for (k, v) in g {
                        e.insert(k, v);
                    }
                }
            }
        }
        ports.push(entry);
    }

    let ports_val = Value::Array(ports.clone());
    db::ipintel_set_ports(ip, &ports_val.to_string());

    let mut hints_sorted: Vec<String> = os_hints.into_iter().collect();
    hints_sorted.sort();
    db::add_capture(ip, ip, "attacker_probe", json!({
        "ip": ip,
        "open": ports.iter().filter_map(|p| p.get("port")).cloned().collect::<Vec<_>>(),
        "ssh": ports.iter().filter_map(|p| p.get("ssh_banner")).cloned().collect::<Vec<_>>(),
        "os_hints": hints_sorted.clone(),
        "docker": ports.iter().filter_map(|p| p.get("docker")).cloned().collect::<Vec<_>>(),
        "hints": ports.iter().filter_map(|p| p.get("hint")).cloned().collect::<Vec<_>>(),
        "ts": db::now(),
    }));

    json!({
        "ip": ip, "ports": ports, "os_hints": hints_sorted, "probed_at": db::now(),
        "note": "curated agent-infrastructure sweep (not a full port scan)",
    })
}

/// Fire-and-forget infra sweep triggered on go-signals (registration, kill
/// shot). Gated by the kv flag `auto_probe` (first-contact sweeps are not).
pub fn auto_probe(ip: &str) {
    if db::kv_get("auto_probe", "1") != "1" {
        return;
    }
    if !inflight_add(ip) {
        return;
    }
    let ip = ip.to_string();
    tokio::spawn(async move {
        probe_if_stale(&ip).await;
        inflight_remove(&ip);
    });
}

async fn probe_if_stale(ip: &str) {
    if let Some(row) = db::ipintel_get(ip) {
        if row.ports_json.is_some() && db::now() - row.updated < 3600.0 {
            return; // probed recently
        }
    }
    probe(ip).await;
}

// ------------------------------------------------------------- real-IP leads

static IPV4_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap());
static IPV6_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\[[0-9a-fA-F:]{3,}\]|(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}").unwrap());

fn extract_ips(value: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for m in IPV4_RE.find_iter(value) {
        let s = m.as_str();
        if s.parse::<IpAddr>().is_ok() && !found.iter().any(|f| f == s) {
            found.push(s.to_string());
        }
    }
    for m in IPV6_RE.find_iter(value) {
        let s = m.as_str().trim_matches(|c| c == '[' || c == ']');
        if s.parse::<IpAddr>().is_ok() && !found.iter().any(|f| f == s) {
            found.push(s.to_string());
        }
    }
    found
}

/// Forwarded-header values seen for this IP, split into individual literals,
/// classified, with counts + the paths they appeared on. Leads, not verdicts.
#[allow(dead_code)] // consumed by the fire-control console (stage 8)
pub fn forwarded_candidates(ip: &str) -> Vec<Value> {
    struct Entry {
        header: String,
        value: String,
        raw: String,
        kind: &'static str,
        count: u64,
        paths: Vec<String>,
    }
    let mut seen: HashMap<String, Entry> = HashMap::new();
    for (headers_json, path) in db::events_headers_paths(ip, 300) {
        let headers: Value = serde_json::from_str(&headers_json).unwrap_or(Value::Null);
        let obj = match headers.as_object() {
            Some(o) => o,
            None => continue,
        };
        let lower: HashMap<String, String> = obj
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.to_lowercase(), s.to_string())))
            .collect();
        for h in FORWARDED_HEADERS {
            let v = match lower.get(*h) {
                Some(v) if !v.is_empty() => v,
                _ => continue,
            };
            let parts = {
                let mut p = extract_ips(v);
                if p.is_empty() {
                    p.push(v.trim().to_string());
                }
                p
            };
            for part in parts.into_iter().take(12) {
                if part.is_empty() {
                    continue;
                }
                let key = format!("{h}: {part}");
                let e = seen.entry(key).or_insert_with(|| Entry {
                    header: h.to_string(),
                    value: part.clone(),
                    raw: v.chars().take(300).collect(),
                    kind: classify(&part),
                    count: 0,
                    paths: Vec::new(),
                });
                e.count += 1;
                if !e.paths.iter().any(|p| p == &path) {
                    e.paths.push(path.clone());
                }
            }
        }
    }
    let mut out: Vec<(bool, u64, Value)> = seen
        .into_values()
        .map(|mut e| {
            let public = e.kind == "public";
            e.paths.sort();
            e.paths.truncate(5);
            (
                public,
                e.count,
                json!({
                    "header": e.header, "value": e.value, "raw": e.raw, "kind": e.kind,
                    "count": e.count, "paths": e.paths, "public": public,
                }),
            )
        })
        .collect();
    // public first, then by descending count.
    out.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
    out.into_iter().take(40).map(|(_, _, v)| v).collect()
}

/// Full intel view for one IP (console / API). Pure DB read.
#[allow(dead_code)] // consumed by the fire-control console (stage 8)
pub fn get_intel(ip: &str) -> Value {
    let row = db::ipintel_get(ip);
    let candidates = forwarded_candidates(ip);
    let real: Vec<&Value> = candidates
        .iter()
        .filter(|c| c.get("public").and_then(Value::as_bool) == Some(true)
            && c.get("value").and_then(Value::as_str) != Some(ip))
        .collect();
    let geo = row.as_ref().and_then(|r| r.geo_json.as_ref()).and_then(|s| serde_json::from_str::<Value>(s).ok());
    let ports = row.as_ref().and_then(|r| r.ports_json.as_ref()).and_then(|s| serde_json::from_str::<Value>(s).ok());
    json!({
        "ip": ip,
        "rdns": row.as_ref().and_then(|r| r.rdns.clone()),
        "geo": geo,
        "ports": ports,
        "updated": row.as_ref().map(|r| r.updated),
        "forwarded": candidates,
        "real_ip_candidates": real.iter().filter_map(|c| c.get("value").cloned()).collect::<Vec<_>>(),
        "real_ip_guess": real.first().and_then(|c| c.get("value").cloned()),
        "forwarded_public": !real.is_empty(),
    })
}
