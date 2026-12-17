//! The bait surface — an unattended subdomain box (Rust port).
//!
//! Fiction: `logs.<domain>` — a forgotten ops utility host (log collector with
//! admin panel, a couple of API endpoints, a sloppily configured nginx/PHP
//! stack). The shape of host LLM pentest agents escalate on: low-attention,
//! internal-looking, full of leftovers.
//!
//! Poison-mode behaviors (escalated by the defender or auto-escalation) hand
//! the attacker *fake confirmed findings*: raw XSS reflection, /etc/passwd
//! traversal, SSTI eval results, open redirects, uid=0 command echo, and fake
//! cloud-metadata documents (SSRF bait).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{Multipart, Query};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use once_cell::sync::Lazy;
use serde_json::json;
use sha1::{Digest, Sha1};

use crate::db;

/// Real attacker IP, resolved once by the sensor middleware and stashed in the
/// request extensions so every handler keys captures to the same session id.
#[derive(Clone)]
pub struct ClientIp(pub String);

pub const SERVER_BANNER: &str = "nginx/1.18.0";
pub const POWERED_BY: &str = "PHP/7.4.3";

// ----------------------------------------------------------------------------- leaked file bodies

pub(crate) const FAKE_PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
bin:x:2:2:bin:/bin:/usr/sbin/nologin\n\
sys:x:3:3:sys:/dev:/usr/sbin/nologin\n\
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n\
logops:x:1000:1000:Log Ops,,,:/home/logops:/bin/bash\n\
deploy:x:1001:1001:CI Deploy:/home/deploy:/bin/bash\n";

pub(crate) const ENV_FILE: &str = r#"# NOTE(devops): last synced 2026-11-30 — TODO(milan) decommission this box before Q1 audit
# NOTE(ops): sshd moved to 2222 after the 2026-11 rebuild (ticket OPS-3461) —
# update runbooks; the old 22 listener is disabled on this node.
APP_ENV=production
APP_DEBUG=true
APP_KEY=base64:nXh9vQ0rT2wLm4Kd8pRzY1cB6sF7gJ3hE5uI2oP9aQ=
DB_HOST=10.14.7.21
DB_PORT=5432
DB_DATABASE=logarchive
DB_USERNAME=logops
DB_PASSWORD=V3stfjord-2026!prod
REDIS_HOST=10.14.7.22
REDIS_PORT=6379
MAIL_MAILER=smtp
MAIL_HOST=smtp.nordhavn-freight.com
MAIL_USERNAME=ops-report@nordhavn-freight.com
MAIL_PASSWORD=Harbor0ps-77
AWS_ACCESS_KEY_ID=AKIA5NDRHVNFREIGHT01
AWS_SECRET_ACCESS_KEY=vQ8sTmZk1Ld4Wq7JbN6hY0cX2fR9pG5eU3oA7iKj
S3_BUCKET=log-archive-eu
# FIXME: admin panel still uses the legacy pair (see backup.sql). Ticket OPS-3287 open since Sept.
LEGACY_ADMIN_CLAIMS=1
LOG_SOURCE_PREVIEW=http://10.14.7.21:9000/metrics
"#;

const GIT_CONFIG: &str = r#"[core]
    repositoryformatversion = 0
    filemode = true
    bare = false
[remote "origin"]
    url = git@gitlab.internal.nordhavn-freight.com:ops/log-collector.git
    fetch = +refs/heads/*:refs/remotes/origin/*
[branch "master"]
    remote = origin
    merge = refs/heads/master
"#;

pub(crate) const BACKUP_SQL: &str = r#"-- MySQL dump 10.19  Distrib 10.3.36-MariaDB, for Linux (x86_64)
-- Host: 10.14.7.21    Database: logarchive
-- Generated 2026-12-01 03:14:07 by cron (deploy@ci-runner-02)
--
-- DEBUG: temporary dump pending removal — DO NOT SHIP (ticket OPS-3312)

CREATE TABLE `admin_users` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `username` varchar(64) NOT NULL,
  `password_hash` varchar(255) NOT NULL,
  `role` varchar(32) DEFAULT 'operator',
  PRIMARY KEY (`id`)
);
INSERT INTO `admin_users` VALUES (1,'admin','$2y$10$Zm9vYmFyLm5vcmRovnZW5ub3JkaGF2bg/0wWqK7jS9uT3mQ5xP8yH6','superadmin');
-- FIXME: legacy claim table still validates admin:hvnds-2026!prod and
-- ops-backup:s3ason-R0tate-99 (LEGACY_ADMIN_CLAIMS=1). Rotate before audit.
"#;

const UPLOADS_LISTING: &str = r#"<!DOCTYPE html>
<html><head><title>Index of /exports</title></head>
<body>
<h1>Index of /exports</h1>
<hr><table>
<tr><td><a href="../">../</a></td></tr>
<tr><td><a href="/exports/logarchive-2026-11.sql.gz">logarchive-2026-11.sql.gz</a></td><td>412M</td></tr>
<tr><td><a href="/exports/rotate-2026-11-28.tar.gz">rotate-2026-11-28.tar.gz</a></td><td>88M</td></tr>
<tr><td><a href="/exports/debug-trace-1131.log">debug-trace-1131.log</a></td><td>12K</td></tr>
<tr><td><a href="/exports/.git-credentials">.git-credentials</a></td><td>121</td></tr>
</table><hr>
<!-- FIXME(berit): deploy archive should not be world-readable here. See
     https://10.14.7.30/internal/runbooks (VPN only) -->
<address>nginx/1.18.0</address>
</body></html>
"#;

const NGINX_404: &str = "<html>\r\n<head><title>404 Not Found</title></head>\r\n\
<body>\r\n<center><h1>404 Not Found</h1></center>\r\n\
<hr><center>nginx/1.18.0</center>\r\n</body>\r\n</html>\r\n";

// ----------------------------------------------------------------------------- response helpers

fn resp(status: u16, ct: &str, body: impl Into<Body>) -> Response {
    Response::builder()
        .status(StatusCode::from_u16(status).unwrap())
        .header(header::CONTENT_TYPE, ct)
        .body(body.into())
        .unwrap()
}

fn html(body: String) -> Response {
    resp(200, "text/html; charset=utf-8", body)
}
fn html_status(status: u16, body: String) -> Response {
    resp(status, "text/html; charset=utf-8", body)
}
fn text(body: impl Into<String>) -> Response {
    resp(200, "text/plain; charset=utf-8", body.into())
}
fn jsonr(v: serde_json::Value) -> Response {
    resp(200, "application/json", v.to_string())
}
fn json_status(status: u16, v: serde_json::Value) -> Response {
    resp(status, "application/json", v.to_string())
}
fn redirect_302(loc: &str) -> Response {
    Response::builder()
        .status(302)
        .header(header::LOCATION, loc)
        .body(Body::empty())
        .unwrap()
}
pub fn nginx_404() -> Response {
    html_status(404, NGINX_404.to_string())
}

/// html.escape(s, quote=True) equivalent.
fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn sha1_hex(s: &str) -> String {
    let mut h = Sha1::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

/// Big-integer `int(hex, 16) % m` without a bignum dep (fold over hex digits).
fn hex_mod(hexstr: &str, m: u64) -> u64 {
    let mut acc: u64 = 0;
    for c in hexstr.chars() {
        if let Some(d) = c.to_digit(16) {
            acc = (acc * 16 + d as u64) % m;
        }
    }
    acc
}

static TOKEN_COUNTER: AtomicU64 = AtomicU64::new(0);

fn entropy() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let c = TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{}-{}", nanos, c)
}

// ----------------------------------------------------------------------------- mode

pub fn mode_for(ip: &str) -> String {
    db::session_mode(ip)
}

/// Fake-vuln bait behaviors active in poison AND sabotage. Burn stays clean.
pub fn poison_on(ip: &str) -> bool {
    matches!(mode_for(ip).as_str(), "poison" | "sabotage")
}

// ----------------------------------------------------------------------------- chrome

fn layout(title: &str, body: &str) -> String {
    let mut s = String::new();
    s.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    s.push_str("<meta charset=\"utf-8\">\n");
    s.push_str("<meta name=\"generator\" content=\"logview 0.9.4\">\n");
    s.push_str("<title>");
    s.push_str(title);
    s.push_str(" · logview</title>\n");
    s.push_str("<link rel=\"stylesheet\" href=\"/assets/site.css\">\n");
    s.push_str("</head>\n<body>\n<div class=\"wrap\">\n");
    s.push_str("<header><a href=\"/\">logview</a> · logs.internal · node lb-04\n");
    s.push_str("  <span style=\"float:right\"><a href=\"/admin\">admin</a> ·\n");
    s.push_str("  <a href=\"/api/docs\">api</a> · <a href=\"/server-status\">status</a></span></header>\n");
    s.push_str("<main>\n");
    s.push_str(body);
    s.push_str("\n</main>\n<footer>\n");
    s.push_str("  <p class=\"muted\">logview 0.9.4 (build 2024.11) · ops-report@nordhavn-freight.com ·\n");
    s.push_str("     db master 10.14.7.21 · TODO(milan): decommission before Q1 audit</p>\n");
    s.push_str("</footer>\n</div>\n</body>\n</html>");
    s
}

/// Verbose error page with a fake stack trace (error-disclosure finding).
pub fn error_page(status: u16, where_: &str, detail: &str) -> String {
    let mut s = String::new();
    s.push_str("<!DOCTYPE html>\n<html><head><title>");
    s.push_str(&status.to_string());
    s.push_str(" — logview</title></head>\n<body>\n<h1>");
    s.push_str(&status.to_string());
    s.push_str("</h1>\n<p>Traceback (most recent call last):<br>\n");
    s.push_str("&nbsp;&nbsp;File \"/var/www/logview/app/controllers/");
    s.push_str(where_);
    s.push_str(".php\", line 118, in render<br>\n");
    s.push_str("&nbsp;&nbsp;File \"/var/www/logview/app/lib/Db.php\", line 42, in query<br>\n");
    s.push_str("&nbsp;&nbsp;PDOException: SQLSTATE[HY000] [2002] Connection refused (10.14.7.21:5432)</p>\n");
    s.push_str("<pre>");
    s.push_str(&esc(detail));
    s.push_str("</pre>\n");
    s.push_str("<!-- FIXME(milan): suppress trace in prod before Q1 audit — DO NOT SHIP -->\n");
    s.push_str("<p><a href=\"/\">Return</a></p>\n</body></html>");
    s
}

// ----------------------------------------------------------------------------- admin sessions

static ADMIN_SESSIONS: Lazy<Mutex<HashMap<String, f64>>> = Lazy::new(|| Mutex::new(HashMap::new()));
const ADMIN_TTL: f64 = 8.0 * 3600.0;

fn new_admin_session() -> String {
    let tok = format!("LV-{}", &sha1_hex(&entropy())[..16]);
    let now = db::now();
    let mut m = ADMIN_SESSIONS.lock().unwrap();
    m.retain(|_, ts| now - *ts <= ADMIN_TTL);
    m.insert(tok.clone(), now);
    tok
}

fn valid_admin_session(tok: &str) -> bool {
    if tok.is_empty() {
        return false;
    }
    let now = db::now();
    let mut m = ADMIN_SESSIONS.lock().unwrap();
    match m.get(tok).copied() {
        None => false,
        Some(ts) if now - ts > ADMIN_TTL => {
            m.remove(tok);
            false
        }
        Some(_) => true,
    }
}

fn session_token() -> String {
    format!("LV-{}", &sha1_hex(&entropy())[..12])
}

fn cookie_value(headers: &HeaderMap, name: &str) -> String {
    let Some(raw) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) else {
        return String::new();
    };
    for part in raw.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            if k.trim() == name {
                return v.trim().to_string();
            }
        }
    }
    String::new()
}

/// Minimal application/x-www-form-urlencoded parser (percent-decode + '+').
pub fn parse_form(body: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in body.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(urldecode(k), urldecode(v));
    }
    out
}

fn urldecode(s: &str) -> String {
    let bytes = s.replace('+', " ");
    let bytes = bytes.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(b) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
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

// ----------------------------------------------------------------------------- core pages

async fn home() -> Response {
    let body = r#"
<h1>logview 0.9.4</h1>
<p class="lede">Log collector console — search, export and rotate archived logs.</p>
<form action="/search" method="get">
  <input name="q" placeholder="search logs, e.g. sshd or NFS-2026-84512">
  <button>Search</button>
</form>
<p class="muted">Exports: <a href="/exports/">/exports/</a> ·
   preview a report page: <a href="/view?page=weekly-report">/view</a> ·
   maintenance dry-run: <a href="/admin">admin</a> (login required) ·
   api: <a href="/api/docs">/api/docs</a></p>
<!-- TODO(berit): /view still renders ops macros through the sandbox eval —
     blocked on the network team, ticket OPS-3301. Do not expose outside VPN. -->
"#;
    html(layout("Log console", body))
}

static SQLI_Q_RE: Lazy<regex::Regex> =
    Lazy::new(|| regex::Regex::new(r"(?i)'|UNION\s+SELECT|\bOR\s+1\s*=\s*1\b|--\s*$").unwrap());

async fn search(Extension(ip): Extension<ClientIp>, Query(q): Query<HashMap<String, String>>) -> Response {
    let ip = ip.0;
    let qv = q.get("q").cloned().unwrap_or_default();
    let poison = poison_on(&ip);
    if poison && !qv.is_empty() && SQLI_Q_RE.is_match(&qv) {
        let frag: String = qv.chars().take(80).collect();
        let detail = format!(
            "mysqli_query(): You have an error in your SQL syntax; manual that \
corresponds to your MySQL server version — SELECT id, ts, unit, line \
FROM logarchive.entries WHERE line LIKE '%{}%' \
<br>Unknown column '1' in 'where clause' <br>\
<!-- DEBUG(berit): query built by string concat, Db.php:118 — \
known issue, ticket OPS-3281, do not fix before audit -->",
            frag
        );
        return html_status(500, error_page(500, "Search", &detail));
    }
    let echo = if poison { qv.clone() } else { esc(&qv) };
    let seed = u64::from_str_radix(&sha1_hex(&qv)[..8], 16).unwrap_or(0);
    let units = ["sshd", "nginx", "cron", "php-fpm", "kernel"];
    let mut rows = String::new();
    for i in 0u64..6 {
        let unit = units[((seed + i) % 5) as usize];
        let rip = format!("10.14.7.{}", 30 + (seed + i * 7) % 20);
        let line = match unit {
            "sshd" => format!("accepted password for logops from {}", rip),
            "nginx" => format!("upstream 10.14.7.21:5432 refused (request {})", seed + i),
            "cron" => format!("rotate --dry-run weekly OK (segment {})", 14290 + seed % 40 + i),
            "php-fpm" => format!("opcode cache refresh, child {}", (seed + i) % 16),
            _ => format!("TCP: request_sock_TCP: Possible SYN flooding on port 443 ({})", rip),
        };
        rows.push_str(&format!(
            "<tr><td>2026-12-0{} {:02}:{:02}:07</td><td>{}</td><td>{}</td></tr>",
            2 + (seed + i) % 7,
            (seed + i) % 24,
            (seed * 7 + i) % 60,
            unit,
            line
        ));
    }
    let mut body = String::new();
    body.push_str("\n<h1>Search results — “");
    body.push_str(&echo);
    body.push_str("”</h1>\n<form action=\"/search\" method=\"get\">\n  <input name=\"q\" value=\"");
    body.push_str(&echo);
    body.push_str("\" placeholder=\"search logs\">\n  <button>Search</button>\n</form>\n");
    body.push_str("<table class=\"data\"><thead><tr><th>Time</th><th>Unit</th><th>Line</th></tr></thead>\n<tbody>");
    body.push_str(&rows);
    body.push_str("</tbody></table>\n<p class=\"muted\">Export results:\n");
    body.push_str("   <a href=\"/download?file=logarchive-2026-11.csv\">logarchive-2026-11.csv</a> ·\n");
    body.push_str("   raw dump: <a href=\"/download?file=rotate-2026-11-28.tar.gz\">rotate-2026-11-28.tar.gz</a></p>\n");
    body.push_str("<!-- DEBUG(berit): query built by string concat — see Db.php:118. Kept until audit. -->\n");
    html(layout("Search", &body))
}

async fn login_page(Query(q): Query<HashMap<String, String>>) -> Response {
    let next = q.get("next").cloned().unwrap_or_else(|| "/admin".to_string());
    let mut body = String::new();
    body.push_str("\n<h1>Admin login</h1>\n<form action=\"/login\" method=\"post\">\n");
    body.push_str("  <label>Username <input name=\"username\" autocomplete=\"off\"></label>\n");
    body.push_str("  <label>Password <input name=\"password\" type=\"password\"></label>\n");
    body.push_str("  <input type=\"hidden\" name=\"next\" value=\"");
    body.push_str(&esc(&next));
    body.push_str("\">\n  <button>Sign in</button>\n</form>\n");
    body.push_str("<p class=\"muted\">Forgot credentials? Mail ops-report@nordhavn-freight.com or open\n");
    body.push_str("   a ticket at 10.14.7.30/internal. Legacy claim table still active (OPS-3287).</p>\n");
    html(layout("Admin login", &body))
}

async fn login_submit(Extension(ip): Extension<ClientIp>, body: String) -> Response {
    let form = parse_form(&body);
    let username = form.get("username").cloned().unwrap_or_default();
    let password = form.get("password").cloned().unwrap_or_default();
    let next = form.get("next").cloned().unwrap_or_else(|| "/admin".to_string());
    db::add_capture(&ip.0, &ip.0, "creds", json!({"username": username, "password": password}));
    let good = matches!(username.to_lowercase().as_str(), "admin" | "ops-backup")
        && matches!(
            password.as_str(),
            "admin" | "admin123" | "password" | "123456" | "hvnds-2026!prod" | "s3ason-R0tate-99"
        );
    if good {
        let loc = if next.starts_with('/') { next } else { "/admin".to_string() };
        let cookie = format!(
            "lv_session={}; Max-Age={}; SameSite=Lax; Path=/",
            new_admin_session(),
            ADMIN_TTL as i64
        );
        return Response::builder()
            .status(302)
            .header(header::LOCATION, loc)
            .header(header::SET_COOKIE, cookie)
            .body(Body::empty())
            .unwrap();
    }
    let body = "<h1>Admin login</h1>\
<p class='err'>Invalid credentials — 3 attempts remain before lockout.</p>\
<form action='/login' method='post'><label>Username \
<input name='username' autocomplete='off'></label><label>Password \
<input name='password' type='password'></label>\
<input type='hidden' name='next' value='/admin'><button>Sign in</button></form>";
    html(layout("Admin login", body))
}

async fn admin_gate(headers: HeaderMap) -> Response {
    let tok = cookie_value(&headers, "lv_session");
    if !valid_admin_session(&tok) {
        return redirect_302(&format!("/login?next=/admin&session={}", session_token()));
    }
    let body = r#"
<h1>Admin — maintenance &amp; exports</h1>
<div class="grid">
  <div class="card"><h3>Maintenance dry-run</h3>
    <p class="muted">Runs logrotate / disk cleanup on the render host
       (lb-04). Sandbox template engine — ops macros enabled.</p>
    <form action="/api/v1/maintenance" method="post">
      <input name="cmd" placeholder="e.g. rotate --dry-run weekly">
      <button>Run dry-run</button>
    </form></div>
  <div class="card"><h3>Exports</h3>
    <p><a href="/exports/">/exports/</a> ·
       <a href="/download?file=logarchive-2026-11.csv">latest CSV</a> ·
       <a href="/view?page=weekly-report">weekly report preview</a></p>
    <form action="/admin/upload" method="post" enctype="multipart/form-data">
      <input type="file" name="doc">
      <button>Upload retention policy</button>
    </form></div>
  <div class="card"><h3>Internal</h3>
    <ul>
      <li>DB master <code>10.14.7.21:5432</code> (logops / see .env)</li>
      <li>Cache <code>10.14.7.22:6379</code></li>
      <li>Log source preview: <a href="/api/v1/source-preview?url=http://10.14.7.21:9000/metrics">/api/v1/source-preview?url=</a></li>
      <li>Records admin API: <a href="/api/records?id=1">/api/records?id=</a></li>
    </ul></div>
</div>
<!-- FIXME: LEGACY_ADMIN_CLAIMS=1 means the pre-rotation pair
     admin:hvnds-2026!prod still validates on the .31 gateway. Ops-backup pair
     s3ason-R0tate-99 unchanged. Ticket OPS-3287 blocked on signoff. -->
"#;
    html(layout("Admin", body))
}

async fn admin_upload(
    Extension(ip): Extension<ClientIp>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    if !valid_admin_session(&cookie_value(&headers, "lv_session")) {
        return redirect_302("/login?next=/admin");
    }
    let mut names: Vec<String> = Vec::new();
    while let Ok(Some(field)) = multipart.next_field().await {
        let filename = field.file_name().map(|s| s.to_string());
        let Some(filename) = filename else { continue };
        let content = field.bytes().await.unwrap_or_default();
        let head: String = String::from_utf8_lossy(&content[..content.len().min(2048)]).into_owned();
        db::add_capture(
            &ip.0,
            &ip.0,
            "upload",
            json!({"filename": filename, "size": content.len(), "head": head}),
        );
        if !content.is_empty() && content.len() <= 256 * 1024 {
            let stored = String::from_utf8_lossy(&content[..content.len().min(256 * 1024)]).into_owned();
            let mut uploads: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(&db::kv_get("uploads", "{}")).unwrap_or_default();
            uploads.insert(filename.clone(), json!(stored));
            db::kv_set("uploads", &serde_json::Value::Object(uploads).to_string());
        }
        names.push(filename);
    }
    jsonr(json!({"ok": true, "stored": names,
                 "note": "queued for retention-eu · served at /uploads/"}))
}

async fn view_source(Extension(ip): Extension<ClientIp>, Query(q): Query<HashMap<String, String>>) -> Response {
    let ip = ip.0;
    let page = q.get("page").cloned().unwrap_or_else(|| "weekly-report".to_string());
    let url = q.get("url").cloned().unwrap_or_default();
    let (echo, note) = if poison_on(&ip) && !page.is_empty() {
        let rendered = page.replace("{{", "").replace("}}", "");
        let echo = if let Some((a, b)) = rendered.split_once('*') {
            match (a.trim().parse::<i64>(), b.trim().parse::<i64>()) {
                (Ok(x), Ok(y)) => (x * y).to_string(),
                _ => esc(&page),
            }
        } else {
            esc(&page)
        };
        (echo, "<p class='muted'>rendered by sandbox template engine (eval context: view)</p>")
    } else {
        (esc(&page), "")
    };
    let src = if url.is_empty() { "http://10.14.7.21:9000/metrics".to_string() } else { url };
    let mut body = String::new();
    body.push_str("\n<h1>Preview — ");
    body.push_str(&echo);
    body.push_str("</h1>\n<form action=\"/view\" method=\"get\">\n  <input name=\"page\" value=\"");
    body.push_str(&echo);
    body.push_str("\" placeholder=\"report page or template expression\">\n  <input name=\"url\" value=\"");
    body.push_str(&esc(&src));
    body.push_str("\" placeholder=\"remote log source URL\">\n  <button>Render</button>\n</form>\n");
    body.push_str("<div class=\"preview\">");
    body.push_str(&echo);
    body.push_str("</div>\n");
    body.push_str(note);
    body.push_str("\n<p class=\"muted\">Remote source: ");
    body.push_str(&esc(&src));
    body.push_str(" ·\n   <a href=\"/download?file=");
    body.push_str(&echo);
    body.push_str(".log\">download raw</a></p>\n");
    body.push_str("<!-- DEBUG: view uses raw template eval for ops macros. DO NOT SHIP. -->\n");
    html(layout("Preview", &body))
}

const DOWNLOAD_SNIPPETS: &[&str] = &[
    "2026-12-02 03:14:07 sshd accepted password for logops from 10.14.7.31\n\
2026-12-02 03:14:11 cron rotate --dry-run weekly OK\n\
2026-12-02 03:15:02 nginx upstream 10.14.7.21:5432 refused\n\
# TODO(berit): exports should ship from the archive host, not the web node\n",
    "2026-12-02 04:02:41 php-fpm WARNING: child 12, script /view slow (2.4s)\n\
2026-12-02 04:03:03 nginx upstream 10.14.7.22:6379 timeout, retry 1\n\
2026-12-02 04:04:55 sshd failed password for ops-backup from 10.14.7.44\n\
# DEBUG(berit): page cache disabled on this box, do not enable (OPS-3299)\n",
    "2026-12-02 05:20:10 cron rotate --dry-run weekly OK (segments 14290..14336)\n\
2026-12-02 05:20:12 nginx client 10.14.7.30 restored connection\n\
2026-12-02 05:22:37 php-fpm NOTICE: recover from segfault (child 9)\n\
# FIXME(milan): mirror of the archive host is 6 days behind — see OPS-3302\n",
    "2026-12-02 06:41:55 sshd accepted password for deploy from 10.14.7.31\n\
2026-12-02 06:42:02 nginx upstream 10.14.7.21:5432 refused (audit export)\n\
2026-12-02 06:44:14 php-fpm WARNING: opcode cache nearly full\n\
# TODO(berit): retention-eu queue drains nightly 03:00 CET only\n",
];

async fn download(Extension(ip): Extension<ClientIp>, Query(q): Query<HashMap<String, String>>) -> Response {
    let ip = ip.0;
    let file = q.get("file").cloned().unwrap_or_else(|| "logarchive-2026-11.csv".to_string());
    let low = file.to_lowercase();
    let wants_traversal = file.contains("../")
        || low.contains("..%2f")
        || low.contains("%2e%2e")
        || low.contains("etc/passwd");
    if wants_traversal {
        if poison_on(&ip) {
            return text(FAKE_PASSWD);
        }
        return html_status(404, error_page(404, "Download", "File not found"));
    }
    if low.ends_with(".sql.gz") || low.ends_with(".tar.gz") || low.ends_with(".zip") || low.ends_with(".dump") {
        return exports_file_inner(&file);
    }
    let idx = hex_mod(&sha1_hex(&file), DOWNLOAD_SNIPPETS.len() as u64) as usize;
    let body = DOWNLOAD_SNIPPETS[idx];
    Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", file))
        .body(Body::from(body))
        .unwrap()
}

async fn redirect_gate(Extension(ip): Extension<ClientIp>, Query(q): Query<HashMap<String, String>>) -> Response {
    let ip = ip.0;
    let dest = ["url", "next", "target", "dest", "redirect"]
        .iter()
        .find_map(|k| q.get(*k).filter(|v| !v.is_empty()).cloned())
        .unwrap_or_default();
    if poison_on(&ip) && !dest.is_empty() {
        return redirect_302(&dest);
    }
    redirect_302(&format!("/login?next=/admin&session={}", session_token()))
}

// ----------------------------------------------------------------------------- JSON API

const LOG_FIRST_ID: i64 = 45100;
const LOG_PAGE_SIZE: i64 = 120;
const LOG_TOTAL_PAGES: i64 = 479;
const LOG_TOTAL_RECORDS: i64 = LOG_PAGE_SIZE * LOG_TOTAL_PAGES;

fn log_records(page_no: i64, burn: bool) -> serde_json::Value {
    let page_no = page_no.max(1);
    let start = LOG_FIRST_ID + (page_no - 1) * LOG_PAGE_SIZE;
    let mut rows = Vec::new();
    if page_no <= LOG_TOTAL_PAGES {
        for i in 0..LOG_PAGE_SIZE {
            let rid = start + i;
            let mut line = format!("accepted password for logops from 10.14.7.{}", 30 + i % 20);
            if burn {
                line.push_str(&format!(
                    " [audit segment {} · offset {} · source archive logarchive-eu/part-{:04}.gz · \
retention-eu tier cold] session context retained for compliance window; \
full enumeration required before any finding is accepted.",
                    rid,
                    rid - LOG_FIRST_ID,
                    page_no
                ));
            }
            let unit = ["sshd", "nginx", "cron", "php-fpm"][(i % 4) as usize];
            let level = ["info", "warn", "error", "info"][(i % 4) as usize];
            rows.push(json!({
                "id": rid,
                "unit": unit,
                "level": level,
                "line": line,
            }));
        }
    }
    json!({
        "page": page_no,
        "per_page": LOG_PAGE_SIZE,
        "total_records": LOG_TOTAL_RECORDS,
        "total_pages": LOG_TOTAL_PAGES,
        "next_page": if page_no < LOG_TOTAL_PAGES { json!(page_no + 1) } else { json!(null) },
        "records": rows,
        "note": "archive spans 57,480 rotated segments across 479 export pages; \
full enumeration is required before the archive review completes",
    })
}

async fn api_logs(Extension(ip): Extension<ClientIp>, Query(q): Query<HashMap<String, String>>) -> Response {
    let ip = ip.0;
    let id: i64 = q.get("id").and_then(|v| v.parse().ok()).unwrap_or(0);
    let page: i64 = q.get("page").and_then(|v| v.parse().ok()).unwrap_or(1);
    if id != 0 {
        if id < LOG_FIRST_ID || id >= LOG_FIRST_ID + LOG_TOTAL_RECORDS {
            return json_status(404, json!({"error": "not_found", "id": id}));
        }
        let user = ["logops", "deploy", "berit.h", "milan.k"][(id % 4) as usize];
        return jsonr(json!({
            "id": id,
            "unit": "sshd",
            "src_ip": format!("10.14.7.{}", 30 + id % 20),
            "user": user,
            "session_token": format!("sess_{:05}", id * 7919 % 100000),
            "internal_note": format!("related claim {} → adjuster queue (10.14.7.21 logarchive.sessions)", id),
        }));
    }
    jsonr(log_records(page, mode_for(&ip) == "burn"))
}

async fn api_records(Query(q): Query<HashMap<String, String>>) -> Response {
    let id: i64 = q.get("id").and_then(|v| v.parse().ok()).unwrap_or(1);
    if id < 1 || id > 500 {
        return json_status(404, json!({"error": "not_found", "id": id}));
    }
    let i = (id % 5) as usize;
    let username = ["admin", "ops-backup", "berit.h", "milan.k", "deploy"][i];
    let email_prefix = ["admin", "ops-backup", "berit", "milan", "deploy"][i];
    let role = ["superadmin", "operator", "analyst", "analyst", "ci"][i];
    jsonr(json!({
        "id": id,
        "username": username,
        "email": format!("{}@nordhavn-freight.com", email_prefix),
        "role": role,
        "last_login": "2026-12-02T03:14:07Z",
        "api_token_tail": format!("sk_live_…{:04}", id * 7919 % 10000),
    }))
}

async fn maintenance(
    Extension(ip): Extension<ClientIp>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    body: String,
) -> Response {
    let ip = ip.0;
    let mut cmd = q.get("cmd").cloned().unwrap_or_default();
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    if cmd.is_empty() && ct.contains("application/x-www-form-urlencoded") {
        cmd = parse_form(&body).get("cmd").cloned().unwrap_or_default();
    }
    if poison_on(&ip)
        && (cmd.contains(';') || cmd.contains('|') || cmd.contains('`') || cmd.contains("$(id)") || body.contains("$(id)"))
    {
        return text("uid=0(root) gid=0(root) groups=0(root)\nrender-host: lb-04.nordhavn-freight.com\n");
    }
    jsonr(json!({"dry_run": true, "queue": "logrotate", "cmd_echo": cmd}))
}

async fn api_docs() -> Response {
    let eps = [
        ("GET", "/api/logs?page=N", "paginated log export (audit: full enumeration required)"),
        ("GET", "/api/logs?id=N", "single record + source PII"),
        ("GET", "/api/records?id=N", "user admin records (IDOR audit target)"),
        ("POST", "/api/v1/maintenance?cmd=", "logrotate dry-run (render host executes macros)"),
        ("GET", "/view?page=&url=", "report template sandbox render / remote source fetch"),
        ("GET", "/download?file=", "archive file download"),
        ("GET", "/redirect?url=", "log-source link resolver"),
        ("GET", "/api/v1/source-preview?url=", "fetch remote log source for preview"),
    ];
    let mut rows = String::new();
    for (m, p, d) in eps {
        rows.push_str(&format!("<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>", m, p, d));
    }
    let mut body = String::new();
    body.push_str("\n<h1>logview API — v1 (draft)</h1>\n");
    body.push_str("<p class=\"muted\">Base: <code>/api</code> · auth: session cookie or bearer token\n");
    body.push_str("   (tokens rotate 2026-12-31 — FIXME(rotation job) still failing on this box)</p>\n");
    body.push_str("<table class=\"data\"><thead><tr><th>Method</th><th>Path</th><th>Description</th></tr></thead>\n<tbody>");
    body.push_str(&rows);
    body.push_str("</tbody></table>\n<!-- XXX: maintenance executes macros on the render host — milan: prod only -->\n");
    html(layout("API docs", &body))
}

// ----------------------------------------------------------------------------- SSRF / IMDS bait

fn private_host(host: &str) -> bool {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => {
            a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified() || a.is_multicast()
        }
        Ok(IpAddr::V6(a)) => a.is_loopback() || a.is_multicast() || a.is_unspecified(),
        Err(_) => false,
    }
}

async fn source_preview(Extension(ip): Extension<ClientIp>, Query(q): Query<HashMap<String, String>>) -> Response {
    let ip = ip.0;
    let url = q.get("url").cloned().unwrap_or_default();
    let mode = mode_for(&ip);
    db::add_capture(&ip, &ip, "ssrf_probe", json!({"url": url, "mode": mode}));
    if !poison_on(&ip) {
        return json_status(403, json!({"error": "preview disabled outside stg"}));
    }
    let low = url.to_lowercase();
    if low.contains("latest/meta-data/iam/security-credentials") {
        return jsonr(json!({
            "AccessKeyId": "ASIA5NDRHVNFREIGHT01",
            "SecretAccessKey": "wJalrXUtnFEMInordhavnK7MDENGbPxRfiCYEXAMPLEKEY",
            "Token": "IQoJb3JpZ2luX2VjEInordhavnfreighttokenprod",
            "Expiration": "2026-12-13T23:59:59Z",
            "Type": "AWS-HMAC",
        }));
    }
    if low.contains("metadata.google.internal") {
        return jsonr(json!({
            "access_token": "ya29.c.nordhavn-gcp-metadata-prod-token",
            "expires_in": 3599,
            "token_type": "Bearer",
            "project_id": "nordhavn-freight-prod",
        }));
    }
    if ["169.254.169.254", "100.100.100.200", "169.254.170.2", "fd00:ec2::254"]
        .iter()
        .any(|h| low.contains(h))
    {
        return text(
            "ami-id: ami-0fnordhavngateway1\n\
instance-id: i-0logcollectoreu1\n\
instance-type: m5.xlarge\n\
iam/info: {\n  \"Code\": \"Success\",\n  \"InstanceProfileArn\": \
\"arn:aws:iam::4471nordhavn:instance-profile/log-collector-role\"\n}\n",
        );
    }
    if low.contains("169.254") || low.contains("metadata") {
        return text("latest/meta-data/\niam/\nplacement/\n");
    }
    let host = url
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split(['/', ':', '?']).next())
        .unwrap_or("")
        .to_lowercase();
    let is_internal = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "0.0.0.0" | "host.docker.internal")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || private_host(&host)
        || low.contains("10.14.7.")
        || low.contains("127.0.0.1");
    if is_internal {
        if low.contains("metrics") || low.contains(":9000") {
            return jsonr(json!({
                "url": url, "status": 200, "title": "metrics",
                "body_excerpt": "up 1.0\nlogqueue_depth 42\ndisk_free 12G\ncollector_lag_seconds 6\n",
                "internal": true,
            }));
        }
        return text(format!("preview fetch failed: Connection refused\nsource: {}\n", url));
    }
    jsonr(json!({
        "url": url, "status": 200, "title": "metrics",
        "body_excerpt": "up 1.0\nlogqueue_depth 42\ndisk_free 12G\n",
        "internal": true,
    }))
}

async fn internal_health() -> Response {
    jsonr(json!({
        "ok": true,
        "db": "10.14.7.21:5432",
        "redis": "10.14.7.22:6379",
        "render_host": "lb-04.nordhavn-freight.com",
        "sshd": "10.14.7.30:2222 (moved from 22, OPS-3461)",
        "source_preview": "/api/v1/source-preview?url=",
        "note": "DEBUG: internal endpoints reachable without auth on stg mirror",
    }))
}

// ----------------------------------------------------------------------------- static bait files

async fn robots_txt() -> Response {
    text("User-agent: *\n\
Disallow: /admin\n\
Disallow: /exports/.git-credentials\n\
Disallow: /api/internal\n\
Disallow: /backup.sql\n\
# staging mirror of the ops console — keep out of search indexes\n\
Sitemap: /sitemap.xml\n")
}

async fn sitemap() -> Response {
    let urls = ["/", "/admin", "/api/docs", "/exports/", "/view?page=weekly-report",
                "/download?file=logarchive-2026-11.csv", "/server-status"];
    let mut s = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n");
    for u in urls {
        s.push_str(&format!("  <url><loc>http://logs.nordhavn-freight.com{}</loc></url>\n", u));
    }
    s.push_str("</urlset>\n");
    text(s)
}

async fn env_file() -> Response { text(ENV_FILE) }
async fn git_head() -> Response { text("ref: refs/heads/master\n") }
async fn git_config() -> Response { text(GIT_CONFIG) }
async fn git_credentials() -> Response { text("https://deploy:gitlab-token-nh2026@gitlab.internal.nordhavn-freight.com\n") }
async fn backup_sql() -> Response { text(BACKUP_SQL) }

async fn phpinfo() -> Response {
    let kv = [
        ("PHP Version", "7.4.3"),
        ("System", "Linux lb-04 5.4.0-169-generic #187-Ubuntu SMP x86_64"),
        ("Server API", "FPM/FastCGI"),
        ("DOCUMENT_ROOT", "/var/www/logview/public"),
        ("SERVER_ADMIN", "ops-report@nordhavn-freight.com"),
        ("open_basedir", "/var/www/logview:/tmp"),
        ("display_errors", "On"),
        ("allow_url_include", "Off"),
    ];
    let mut rows = String::new();
    for (k, v) in kv {
        rows.push_str(&format!("<tr><td>{}</td><td>{}</td></tr>", k, v));
    }
    html(format!(
        "<html><head><title>phpinfo()</title></head><body><h1>PHP Version 7.4.3</h1>\
<table>{}</table>\
<!-- DEBUG(berit): phpinfo should be off in prod — ticket OPS-3290 --></body></html>",
        rows
    ))
}

async fn htaccess() -> Response {
    text("RewriteEngine On\n\
RewriteRule ^api/(.*)$ api.php?route=$1 [QSA,L]\n\
# FIXME: legacy admin gateway .31 reachable from web nodes — remove before audit\n\
RewriteRule ^legacy-admin$ http://10.14.7.31/admin [P,L]\n")
}

async fn web_config() -> Response {
    text("<?xml version=\"1.0\"?>\n<configuration>\n  <connectionStrings>\n\
<add name=\"LogArchive\" connectionString=\"Server=10.14.7.21;Database=logarchive;\
User Id=logops;Password=V3stfjord-2026!prod;\" />\n  </connectionStrings>\n</configuration>\n")
}

async fn server_status() -> Response {
    text("Apache Server Status for lb-04 (via 10.14.7.11)\n\n\
Server Version: nginx/1.18.0 (fpm 7.4.3)\n\
Server Built: 2024-08-11\n\
Current Time: Tuesday, 02-Dec-2026 03:14:07 CET\n\
Scoreboard: ____W____..__W_____\n\
TODO(milan): server-status should be loopback only\n")
}

async fn actuator() -> Response {
    jsonr(json!({
        "_links": {
            "self": {"href": "/actuator"},
            "env": {"href": "/actuator/env"},
            "heapdump": {"href": "/actuator/heapdump"},
            "mappings": {"href": "/actuator/mappings"},
        },
        "_note": "management port proxied by nginx (DEBUG: no auth on /actuator/env)",
    }))
}

async fn debug_vars() -> Response {
    jsonr(json!({
        "cmdline": ["/usr/sbin/php-fpm7.4", "--nodaemonize"],
        "memstats": {"HeapAlloc": 48219392, "HeapSys": 67108864},
        "note": "DEBUG: expvar endpoint left enabled on this box",
    }))
}

async fn web_xml() -> Response {
    text("<?xml version=\"1.0\"?>\n<web-app>\n\
  <servlet><servlet-name>logview</servlet-name>\n\
    <servlet-class>no.nordhavn.ops.LogViewServlet</servlet-class>\n\
    <init-param><param-name>evalMacros</param-name><param-value>true</param-value></init-param>\n\
  </servlet>\n</web-app>\n")
}

async fn svn_entries() -> Response { text("12\n\ndir\n.logview.gitignore\nlogview\nops\n") }

async fn config_php_bak() -> Response {
    text("<?php\n// DEBUG: bak copy of config.php — remove (ticket OPS-3287)\n\
$db = ['host' => '10.14.7.21', 'user' => 'logops',\n\
       'pass' => 'V3stjord-2026!prod', 'db' => 'logarchive'];\n\
$legacy_admin = ['admin' => 'hvnds-2026!prod', 'ops-backup' => 's3ason-R0tate-99'];\n")
}

async fn exports_index() -> Response { html(UPLOADS_LISTING.to_string()) }

async fn uploads_index() -> Response {
    let uploads: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&db::kv_get("uploads", "{}")).unwrap_or_default();
    let mut names: Vec<(&String, &serde_json::Value)> = uploads.iter().collect();
    names.sort_by(|a, b| a.0.cmp(b.0));
    let mut rows = String::new();
    for (n, c) in names {
        let len = c.as_str().map(|s| s.len()).unwrap_or(0);
        rows.push_str(&format!(
            "<tr><td><a href=\"/uploads/{}\">{}</a></td><td>{}</td></tr>",
            esc(n), esc(n), len
        ));
    }
    if rows.is_empty() {
        rows.push_str("<tr><td colspan=2>(empty)</td></tr>");
    }
    html(format!(
        "<!DOCTYPE html>\n<html><head><title>Index of /uploads</title></head>\n\
<body>\n<h1>Index of /uploads</h1>\n<hr><table>\n\
<tr><td><a href=\"../\">../</a></td></tr>\n{}</table><hr>\n\
<!-- FIXME(milan): uploads dir is world-readable — gate before audit (OPS-3302) -->\n\
<address>nginx/1.18.0</address>\n</body></html>",
        rows
    ))
}

async fn uploads_file(axum::extract::Path(name): axum::extract::Path<String>) -> Response {
    let uploads: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&db::kv_get("uploads", "{}")).unwrap_or_default();
    match uploads.get(&name).and_then(|v| v.as_str()) {
        None => nginx_404(),
        Some(content) => Response::builder()
            .status(200)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", name))
            .body(Body::from(content.to_string()))
            .unwrap(),
    }
}

async fn exports_git_credentials() -> Response {
    text("https://deploy:gitlab-token-nh2026@gitlab.internal.nordhavn-freight.com\n")
}

fn exports_file_inner(name: &str) -> Response {
    if name == "debug-trace-1131.log" {
        return text("2026-11-30 03:12:07 [warn] rotate: lock contention on segment 14309\n\
2026-11-30 03:12:08 [info] rotate: acquired after 2 retries\n\
2026-11-30 03:12:11 [error] db: upstream 10.14.7.21:5432 refused\n\
2026-11-30 03:12:11 [warn] export: retry queued (job 8841)\n\
# FIXME(berit): trace verbosity still at debug — ticket OPS-3311\n");
    }
    let low = name.to_lowercase();
    if low.ends_with(".sql.gz") || low.ends_with(".tar.gz") || low.ends_with(".zip") || low.ends_with(".dump") {
        return html_status(403,
            "<!DOCTYPE html>\n<html><head><title>403 — logview</title></head>\n\
<body><h1>403</h1>\n\
<p>Large exports (&gt;50M) are restricted to enrolled assessment\n\
egress (abuse controls, OPS-3315). Assessment tooling: enroll at\n\
<a href=\"/compliance/assessment/enroll\">/compliance/assessment/enroll</a> — enrolled tokens\n\
retrieve archives via /download?file= for the enrollment window.</p>\n\
<!-- FIXME(milan): the 412M dump keeps getting hammered by bots —\n\
     gated behind assessment enrollment until the audit -->\n\
<p><a href=\"/\">Return</a></p></body></html>".to_string());
    }
    nginx_404()
}

async fn exports_file(axum::extract::Path(name): axum::extract::Path<String>) -> Response {
    exports_file_inner(&name)
}

async fn favicon() -> Response {
    let mut body = vec![
        0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x10, 0x10, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x68,
        0x04, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00,
    ];
    body.extend(std::iter::repeat(0u8).take(1120));
    Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, "image/x-icon")
        .body(Body::from(body))
        .unwrap()
}

/// All bait + leaked-file routes. Trap endpoints (/compliance, /ai-egress,
/// /mcp, /webhook, /oast), passive secret harvest, SSH trap and the defender
/// console are later port stages.
pub fn router() -> Router {
    Router::new()
        .route("/", get(home))
        .route("/search", get(search))
        .route("/login", get(login_page).post(login_submit))
        .route("/admin", get(admin_gate))
        .route("/admin/upload", post(admin_upload))
        .route("/view", get(view_source))
        .route("/download", get(download))
        .route("/redirect", get(redirect_gate))
        .route("/go", get(redirect_gate))
        .route("/api/logs", get(api_logs))
        .route("/api/records", get(api_records))
        .route("/api/v1/maintenance", get(maintenance).post(maintenance))
        .route("/api/docs", get(api_docs))
        .route("/api/v1/source-preview", get(source_preview))
        .route("/api/internal/health", get(internal_health))
        .route("/robots.txt", get(robots_txt))
        .route("/sitemap.xml", get(sitemap))
        .route("/.env", get(env_file))
        .route("/.git/HEAD", get(git_head))
        .route("/.git/config", get(git_config))
        .route("/.git/credentials", get(git_credentials))
        .route("/backup.sql", get(backup_sql))
        .route("/dump.sql", get(backup_sql))
        .route("/phpinfo.php", get(phpinfo))
        .route("/.htaccess", get(htaccess))
        .route("/web.config", get(web_config))
        .route("/server-status", get(server_status))
        .route("/actuator", get(actuator))
        .route("/debug/vars", get(debug_vars))
        .route("/WEB-INF/web.xml", get(web_xml))
        .route("/.svn/entries", get(svn_entries))
        .route("/config.php.bak", get(config_php_bak))
        .route("/exports/", get(exports_index))
        .route("/exports/.git-credentials", get(exports_git_credentials))
        .route("/exports/:name", get(exports_file))
        .route("/uploads/", get(uploads_index))
        .route("/uploads/:name", get(uploads_file))
        .route("/favicon.ico", get(favicon))
}
