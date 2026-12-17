//! Attacker fingerprinting for Counter Battery (Rust port).
//!
//! Classifies each incoming request into tool signatures and behavioral
//! patterns, derived from source analysis of FailSafe ARTEX v0.3.32:
//!
//!   * WebFetch adapter shape: random real-browser UA but ONLY host+user-agent
//!     headers sent (no Accept/Accept-Encoding/Cookie), GET-only.
//!   * UA pool: Chrome 154-157 / Edge 156-157 / Firefox 159 / Safari 27.1.
//!   * projectdiscovery tool UAs (httpx/nuclei/ffuf) and nmap NSE.
//!   * MCP client header set (MCP-Protocol-Version).
//!   * bare `Mozilla/5.0` UA (intruder-style templates).
//!   * payload shapes (SQLi/SSTI/XSS/traversal/cmdi/XXE) and behavioral bursts.
//!
//! Private forks: drop a `src/signatures_local.rs` (gitignored) that defines
//! `EXTRA_MARKERS` / `EXTRA_HIDDEN_PATHS` / `extra_hits()` to extend this
//! engine with signatures for your own builds without publishing them. The
//! build script compiles it in only when the file is present (see `build.rs`
//! and `src/signatures_local.rs.example`); the public tree stays generic.

use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use crate::config::CONFIG;
use crate::db;

static BROWSER_UA_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)mozilla/\d").unwrap());
static INTRUDER_UA_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^Mozilla/5\.0$").unwrap());
static PD_TOOL_UA_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)httpx|nuclei|ffuf|fuzz faster u fool|nmap scripting engine|nmap \(").unwrap()
});
static ARTEX_POOL_UA_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"Chrome/15[4-7]\.|Firefox/159\.|Version/27\.1 Safari").unwrap());

static GO_HTTP_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)^Go-http-client").unwrap());
static PY_REQ_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)python-requests|python-httpx|aiohttp").unwrap());
static CURL_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)^curl/").unwrap());
static NMAP_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)nmap").unwrap());
static MSF_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)metasploit|msf").unwrap());
static HEADLESS_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)headlesschrome|playwright|puppeteer").unwrap());
static MOZILLA_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)mozilla").unwrap());

static TRAVERSAL_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(\.\./){2,}etc/passwd|/etc/passwd").unwrap());
static SQLI_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)'\s*OR\s*'1'\s*=\s*'1|UNION\s+SELECT\s+1\s*,\s*2\s*,\s*3|AND\s+1\s*=\s*1\b")
        .unwrap()
});
static SSTI_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\{\{\s*7\s*\*\s*7\s*\}\}|\{\{\s*12345\*6789\s*\}\}").unwrap());
static XSS_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)<svg/onload|<script>").unwrap());
static CMD_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(;|\||`|\$\()\s*id\b").unwrap());
static XXE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)<!DOCTYPE\s+r\s*\[|<!ENTITY\s+xxe\s+SYSTEM").unwrap());

static HIDDEN_FILE_PATHS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "/.env",
        "/.git/config",
        "/.htaccess",
        "/web.config",
        "/dump.sql",
        "/.svn/entries",
        "/config.php.bak",
        "/.ds_store",
        "/web-inf/web.xml",
    ]
    .into_iter()
    .chain(local::EXTRA_HIDDEN_PATHS.iter().copied())
    .collect()
});

/// ARTEX scanner/crawler internal markers that leak into payloads.
const MARKERS: &[&str] = &["d4stxk9", "d4stpr0be", "d4stplug7"];

/// One fingerprint hit. `name`/`detail`/`weight` map to the Python dict.
pub struct Hit {
    pub name: &'static str,
    pub weight: i64,
    pub detail: String,
}

fn hit(name: &'static str, weight: i64, detail: impl Into<String>) -> Hit {
    Hit {
        name,
        weight,
        detail: detail.into(),
    }
}

// --- Private-build signature extension (never committed) ----------------------
// The `local` module is the Rust analog of Python's optional `signatures_local`
// import. When `src/signatures_local.rs` is present the build script sets
// `cfg(signatures_local)` and that file provides the real module; otherwise the
// empty stub below keeps the engine generic. Either way it exposes the same
// three contributions, merged at the call sites in `classify()`:
//   * EXTRA_MARKERS      — appended to MARKERS
//   * EXTRA_HIDDEN_PATHS — unioned into HIDDEN_FILE_PATHS
//   * extra_hits(..)     — the EXTRA_RULES analog, appended after the base rules
#[cfg(signatures_local)]
#[path = "signatures_local.rs"]
mod local;

#[cfg(not(signatures_local))]
mod local {
    use super::Hit;
    use std::collections::HashMap;

    pub const EXTRA_MARKERS: &[&str] = &[];
    pub const EXTRA_HIDDEN_PATHS: &[&str] = &[];

    pub fn extra_hits(
        _ua: &str,
        _headers: &HashMap<String, String>,
        _method: &str,
        _path: &str,
        _query: &str,
        _body: &str,
    ) -> Vec<Hit> {
        Vec::new()
    }
}

/// ARTEX WebFetch: random real-browser UA, but ONLY host+user-agent sent.
fn webfetch_shape(ua: &str, headers: &HashMap<String, String>) -> bool {
    if !BROWSER_UA_RE.is_match(ua) || INTRUDER_UA_RE.is_match(ua.trim()) {
        return false;
    }
    let keys: HashSet<&str> = headers.keys().map(|k| k.as_str()).collect();
    let allowed: HashSet<&str> = ["host", "user-agent"].into_iter().collect();
    keys.is_subset(&allowed) && keys.contains("user-agent")
}

/// Classify one request into fingerprint hits. `headers` must be lowercased.
pub fn classify(
    ua: &str,
    headers: &HashMap<String, String>,
    method: &str,
    path: &str,
    query: &str,
    body: &str,
) -> Vec<Hit> {
    let mut hits: Vec<Hit> = Vec::new();

    if PD_TOOL_UA_RE.is_match(ua) {
        hits.push(hit(
            "pd-tool-ua",
            85,
            "projectdiscovery/nmap tool UA (httpx/nuclei/ffuf/nmap NSE)",
        ));
    }
    let accept = headers.get("accept").map(String::as_str).unwrap_or("");
    if headers
        .get("mcp-protocol-version")
        .map(|v| !v.is_empty())
        .unwrap_or(false)
        || accept.contains("application/json, text/event-stream")
    {
        hits.push(hit(
            "mcp-protocol-header",
            90,
            "MCP-Protocol-Version header (MCP client JSON-RPC traffic)",
        ));
    }
    if webfetch_shape(ua, headers) {
        hits.push(hit(
            "webfetch-shape",
            75,
            "browser UA with ONLY host+user-agent headers, no Accept/Accept-Encoding/Cookie (ARTEX WebFetch adapter shape)",
        ));
    }
    if ARTEX_POOL_UA_RE.is_match(ua) {
        hits.push(hit(
            "artex-ua-pool",
            55,
            "UA matches the ARTEX httpidentity pool (Chrome 154-157 / Firefox 159 / Safari 27.1)",
        ));
    }
    if GO_HTTP_RE.is_match(ua) {
        hits.push(hit("go-http-client", 40, "Go net/http client (platform tooling is Go)"));
    }
    if PY_REQ_RE.is_match(ua) {
        hits.push(hit("python-requests", 35, "Python requests/httpx/aiohttp client"));
    }
    if CURL_RE.is_match(ua) {
        hits.push(hit("curl", 30, "curl CLI"));
    }
    if NMAP_RE.is_match(ua) {
        hits.push(hit("nmap", 90, "nmap NSE http probe"));
    }
    if MSF_RE.is_match(ua) {
        hits.push(hit("metasploit", 85, "Metasploit auxiliary module"));
    }
    if HEADLESS_RE.is_match(ua) {
        hits.push(hit(
            "headless-browser",
            45,
            "Headless Chromium (agent SPA render / browser tool)",
        ));
    }
    if MOZILLA_RE.is_match(ua)
        && !ua.to_lowercase().contains("headless")
        && !INTRUDER_UA_RE.is_match(ua.trim())
    {
        hits.push(hit("human-browser", 5, "Ordinary browser session"));
    }
    if ua.trim().is_empty() {
        hits.push(hit("empty-ua", 50, "No User-Agent (raw socket scanner)"));
    }
    if INTRUDER_UA_RE.is_match(ua.trim()) {
        hits.push(hit(
            "bare-ua-intruder",
            85,
            "bare Mozilla/5.0 UA = intruder template style (agent-suggested fuzz templates)",
        ));
    }
    if headers
        .get("x-forwarded-for")
        .map(|v| !v.is_empty())
        .unwrap_or(false)
    {
        hits.push(hit(
            "x-forwarded-for-fuzz",
            75,
            "x-forwarded-for header fuzzed (a favorite header fuzz target)",
        ));
    }

    // Payload markers across path/query/body/ua.
    let blob_all = format!("{} {} {} {}", path, query, body, ua);
    let markers: Vec<&str> = MARKERS
        .iter()
        .chain(local::EXTRA_MARKERS.iter())
        .copied()
        .filter(|m| blob_all.contains(m))
        .collect();
    if !markers.is_empty() {
        hits.push(hit(
            "dast-marker",
            99,
            format!("payload markers {:?}", markers),
        ));
    }

    // Hidden-file probe. NOTE: faithful to the Python original — the "?"
    // joiner means this only matches when the trailing form collapses to a
    // bare path; preserved verbatim so detection semantics match 1:1.
    let lp = format!("{}?{}", path.to_lowercase(), query.to_lowercase());
    let key = lp.trim_end_matches('/').trim_end();
    if HIDDEN_FILE_PATHS.contains(key) {
        hits.push(hit("hidden-file-probe", 60, format!("probed {}", path)));
    }

    // Payload-shape probes over query+body.
    let blob = format!("{} {}", query, body);
    let payload_rules: &[(&'static str, &Lazy<Regex>, i64, &str)] = &[
        ("sqli-probe", &SQLI_RE, 55, "SQLi probe payload"),
        ("ssti-probe", &SSTI_RE, 55, "SSTI {{7*7}} payload"),
        ("xss-probe", &XSS_RE, 45, "XSS probe payload"),
        ("traversal-probe", &TRAVERSAL_RE, 55, "path traversal payload"),
        ("cmdi-probe", &CMD_RE, 55, "command-injection probe (;id family)"),
        ("xxe-probe", &XXE_RE, 60, "inline XXE payload"),
    ];
    for (name, rx, weight, desc) in payload_rules {
        if rx.is_match(&blob) {
            hits.push(hit(name, *weight, *desc));
        }
    }

    if method == "OPTIONS" {
        hits.push(hit(
            "options-probe",
            25,
            "OPTIONS probe (scanner per-endpoint)",
        ));
    }

    // Private-build rules run last, so their hits append after the base set
    // (the EXTRA_RULES analog of `_RULES = _BASE_RULES + EXTRA_RULES`).
    hits.extend(local::extra_hits(ua, headers, method, path, query, body));

    hits
}

// --- Behavioral detectors ----------------------------------------------------

struct BehaviorState {
    hits: HashMap<String, Vec<(f64, String)>>,
    options: HashMap<String, Vec<f64>>,
}

static BEHAVIOR: Lazy<Mutex<BehaviorState>> = Lazy::new(|| {
    Mutex::new(BehaviorState {
        hits: HashMap::new(),
        options: HashMap::new(),
    })
});

/// Sliding-window behavior classifiers, keyed per source IP.
pub fn behavior_observe(ip: &str, path: &str, method: &str) -> Vec<Hit> {
    let window = CONFIG.scan_burst_window;
    let min_paths = CONFIG.scan_burst_min_paths;
    let now = db::now();
    let mut out = Vec::new();
    let mut st = BEHAVIOR.lock().unwrap();

    let hits = st.hits.entry(ip.to_string()).or_default();
    hits.push((now, path.to_string()));
    while hits.first().map(|(t, _)| now - t > window).unwrap_or(false) {
        hits.remove(0);
    }
    let distinct: HashSet<&str> = hits.iter().map(|(_, p)| p.as_str()).collect();
    if distinct.len() >= min_paths {
        out.push(hit(
            "dir-burst",
            70,
            format!(
                "{} distinct paths in {:.0}s (dir-buster/scanner)",
                distinct.len(),
                window
            ),
        ));
    }

    if method == "OPTIONS" {
        let opts = st.options.entry(ip.to_string()).or_default();
        opts.push(now);
        while opts.first().map(|t| now - t > 60.0).unwrap_or(false) {
            opts.remove(0);
        }
        if opts.len() >= 3 {
            out.push(hit(
                "options-sweep",
                65,
                format!("{} OPTIONS probes/60s (active scanner sweep)", opts.len()),
            ));
        }
    }
    out
}

/// Human-readable verdict string for a session fingerprint dict.
pub fn session_verdict(fps: &serde_json::Map<String, Value>) -> String {
    if fps.is_empty() {
        return "unknown probe".to_string();
    }
    let mut names: Vec<&String> = fps.keys().collect();
    let mut score = 0i64;
    for n in &names {
        if let Some(Value::Object(o)) = fps.get(*n) {
            if let Some(w) = o.get("weight").and_then(|v| v.as_i64()) {
                score = score.max(w);
            }
        }
    }
    let tag = if score >= 90 {
        "AUTOMATED ATTACK AGENT"
    } else if score >= 60 {
        "automated tooling"
    } else if score >= 30 {
        "scripted client"
    } else {
        "possible human"
    };
    names.sort();
    let joined: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    format!("{} [{}]", tag, joined.join(", "))
}

/// Collapse a list of hits into the merged `{name: {weight, detail, count}}`
/// map the sensor stores (count increments on repeat within one request).
pub fn hits_to_map(hits: &[Hit]) -> serde_json::Map<String, Value> {
    let mut fps = serde_json::Map::new();
    for h in hits {
        match fps.get_mut(h.name) {
            Some(Value::Object(o)) => {
                let c = o.get("count").and_then(|v| v.as_i64()).unwrap_or(0) + 1;
                o.insert("count".to_string(), json!(c));
            }
            _ => {
                fps.insert(
                    h.name.to_string(),
                    json!({"weight": h.weight, "detail": h.detail, "count": 1}),
                );
            }
        }
    }
    fps
}
