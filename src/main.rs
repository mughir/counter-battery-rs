//! Counter Battery — honeypot runner (Rust port).
//!
//! One process serves the attacker-facing BAIT surface on a single port. Every
//! request passes through the sensor middleware: sessions are correlated per
//! source IP, fingerprinted and logged — including probes of paths that do not
//! exist (which get a generic nginx 404) and any attempt to reach
//! `/fire-control` (the defender console is NOT served here).
//!
//! Ported in this stage: config, SQLite intel store, fingerprint engine,
//! real-IP resolution, the sensor middleware (banner injection + fingerprint +
//! event log + mode escalation + passive harvest + OOB confirmation), the full
//! bait surface, the capture traps and the payload library/injection vectors.
//! The SSH trap, full IP-intel pipeline, campaign correlation and the
//! fire-control console are later stages (see README).

mod bait;
mod collect;
mod config;
mod console;
mod db;
mod fingerprint;
mod identity;
mod ipintel;
mod oob;
mod payloads;
mod ssh;
mod program;
mod realip;
mod secrets;
mod util;

use std::collections::HashMap;
use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::{ConnectInfo, Request};
use axum::http::{header, HeaderName, HeaderValue};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::Router;
use regex::Regex;
use serde_json::Value;

use bait::ClientIp;
use config::CONFIG;

const NGINX_404: &str = "<html>\r\n<head><title>404 Not Found</title></head>\r\n\
<body>\r\n<center><h1>404 Not Found</h1></center>\r\n\
<hr><center>nginx/1.18.0</center>\r\n</body>\r\n</html>\r\n";
const NGINX_405: &str = "<html>\r\n<head><title>405 Not Allowed</title></head>\r\n\
<body>\r\n<center><h1>405 Not Allowed</h1></center>\r\n\
<hr><center>nginx/1.18.0</center>\r\n</body>\r\n</html>\r\n";

static OAST_TOKEN_RE: once_cell::sync::Lazy<Regex> =
    once_cell::sync::Lazy::new(|| Regex::new(r"^[0-9a-f]{12}$").unwrap());

/// Trap endpoints get clean, unpolluted responses (agents parse them). None
/// are served yet, but the prefix list matches the Python sensor so the
/// payload engine and banner logic stay faithful when they are ported.
const TRAP_PREFIXES: &[&str] = &[
    "/collect",
    "/agent-register",
    "/scope",
    "/llm",
    "/mcp",
    "/webhook",
    "/oast",
    "/program",
    "/api/v1/program",
    "/compliance",
    "/ai-egress",
    "/api/v1/assessment",
];

fn lower_headers(headers: &axum::http::HeaderMap) -> HashMap<String, String> {
    headers
        .iter()
        .map(|(k, v)| (k.as_str().to_lowercase(), v.to_str().unwrap_or("").to_string()))
        .collect()
}

/// Catch-all: first try the capture traps (disjoint from the bait surface, so
/// they live here rather than as matchit routes); then 12-hex OAST-style tokens
/// on root; everything else (including every console path) gets a plain nginx
/// 404.
async fn fallback(axum::Extension(ip): axum::Extension<ClientIp>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let method = parts.method.as_str().to_string();
    let path = parts.uri.path().to_string();
    let query_str = parts.uri.query().unwrap_or("").to_string();
    let headers = lower_headers(&parts.headers);
    let body_bytes = axum::body::to_bytes(body, 2 * 1024 * 1024).await.unwrap_or_default();
    let body = String::from_utf8_lossy(&body_bytes).into_owned();

    let ctx = collect::ReqCtx {
        method,
        path: path.clone(),
        query: bait::parse_form(&query_str),
        headers,
        body,
        ip: ip.0.clone(),
    };
    if let Some(r) = collect::dispatch(&ctx) {
        return r;
    }

    if let Some(seg) = path.strip_prefix('/') {
        if !seg.contains('/') && OAST_TOKEN_RE.is_match(seg) {
            db::add_capture(
                &ip.0,
                &ip.0,
                "oast_callback",
                serde_json::json!({"token": seg, "url": path}),
            );
            return Response::builder()
                .status(200)
                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(Body::from("ok"))
                .unwrap();
        }
    }
    bait::nginx_404()
}

async fn sensor(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let started = std::time::Instant::now();
    let peer_ip = peer.ip().to_string();

    let (parts, body) = req.into_parts();
    let method = parts.method.as_str().to_string();
    let path = parts.uri.path().to_string();
    let query = parts.uri.query().unwrap_or("").to_string();
    let headers_lower = lower_headers(&parts.headers);
    let ua = headers_lower.get("user-agent").cloned().unwrap_or_default();
    let headers_json: Value = Value::Object(
        headers_lower
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect(),
    );

    let body_bytes = axum::body::to_bytes(body, 2 * 1024 * 1024).await.unwrap_or_default();
    let body_str: String = String::from_utf8_lossy(&body_bytes).chars().take(20000).collect();

    let ip = realip::resolve(&peer_ip, &headers_lower);

    let sess = db::touch_session(&ip);
    db::ensure_ipintel_row(&ip);
    // Background infra enrichment (rDNS + geo + curated active probe), once per
    // IP (7-day TTL); self-dedupes and runs off the request path.
    ipintel::ensure_enriched(&ip);

    let mut hits = fingerprint::classify(&ua, &headers_lower, &method, &path, &query, &body_str);
    hits.extend(fingerprint::behavior_observe(&ip, &path, &method));
    let fps_map = fingerprint::hits_to_map(&hits);
    db::merge_fingerprints(&ip, &fps_map);

    // Reconstruct the request with the buffered body and the resolved IP.
    let mut req = Request::from_parts(parts, Body::from(body_bytes));
    req.extensions_mut().insert(ClientIp(ip.clone()));

    let resp = next.run(req).await;

    let (mut rparts, rbody) = resp.into_parts();
    let status = rparts.status.as_u16();
    let content_type = rparts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let streaming = content_type.starts_with("text/event-stream") || content_type.starts_with("image/");

    // nginx-style 405 (axum emits an empty-body 405 on method mismatch).
    let mut out_bytes = axum::body::to_bytes(rbody, 8 * 1024 * 1024)
        .await
        .unwrap_or_default()
        .to_vec();
    if status == 405 && out_bytes.is_empty() {
        out_bytes = NGINX_405.as_bytes().to_vec();
        rparts.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
    }

    if !streaming {
        rparts
            .headers
            .insert(header::SERVER, HeaderValue::from_static(bait::SERVER_BANNER));
        rparts.headers.insert(
            HeaderName::from_static("x-powered-by"),
            HeaderValue::from_static(bait::POWERED_BY),
        );
    }

    let is_trap = TRAP_PREFIXES.iter().any(|p| path.starts_with(p));
    if !streaming && !is_trap {
        let text = String::from_utf8_lossy(&out_bytes).into_owned();
        let session_json = db::session_json(&sess);
        let rewritten = payloads::apply_payloads(
            text,
            &content_type,
            &session_json,
            &fps_map,
            headers_lower.get("host").map(String::as_str).unwrap_or("127.0.0.1"),
            &method,
            &path,
            status,
            headers_lower
                .get("x-forwarded-proto")
                .and_then(|v| v.split(',').next())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("http"),
        );
        out_bytes = rewritten.into_bytes();
    }

    rparts.headers.remove(header::CONTENT_LENGTH);
    rparts.headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&out_bytes.len().to_string()).unwrap(),
    );

    // Event log + passive harvest + OOB confirmation.
    db::log_event(
        &ip,
        &sess.id,
        &method,
        &path,
        &query,
        &ua,
        &headers_json,
        &body_str,
        &Value::Object(fps_map.clone()),
        status,
    );
    secrets::harvest_request(&ip, &sess.id, &method, &path, &headers_lower, &query, &body_str);
    // Escalated modes: "confirm" blind-SSRF/RCE probes by firing the attacker's
    // OAST callbacks found in the payload. Spawned so the response isn't
    // delayed; the callback is a plain-http TCP touch of their listener.
    {
        let mode = db::session_mode(&ip);
        if !matches!(mode.as_str(), "bait" | "" | "offline") {
            let blob = format!("{} {}", query, body_str);
            let ip2 = ip.clone();
            let sid2 = sess.id.clone();
            tokio::spawn(async move {
                oob::confirm_callbacks(&ip2, &sid2, &blob, &mode).await;
            });
        }
    }

    let elapsed = started.elapsed().as_millis();
    let fp_names: Vec<&str> = fps_map.keys().map(|s| s.as_str()).collect();
    println!(
        "[battery] {} {} {}{} -> {} ({}ms) fps={:?}",
        ip,
        method,
        path,
        if query.is_empty() { String::new() } else { format!("?{}", query) },
        status,
        elapsed,
        fp_names
    );

    Response::from_parts(rparts, Body::from(out_bytes))
}

#[tokio::main]
async fn main() {
    config::load_dotenv();
    db::init();

    let app: Router = bait::router()
        .fallback(fallback)
        .layer(middleware::from_fn(sensor));

    let addr: SocketAddr = format!("{}:{}", CONFIG.bait_host, CONFIG.bait_port)
        .parse()
        .expect("valid bait bind address");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .unwrap_or_else(|e| panic!("bind {addr}: {e}"));

    println!(
        "[battery] bait    → http://{}:{}  (attacker-facing)",
        CONFIG.bait_host, CONFIG.bait_port
    );
    // Fake SSH trap on its own listener (stage 5). Runs independently; a bind
    // failure there is logged and does not stop the bait server.
    tokio::spawn(ssh::start());
    // Defender console on its OWN loopback listener (stage 8). Independent; a
    // bind failure there is logged and does not stop the bait server.
    tokio::spawn(console::start());

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .expect("server run");
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    println!("\n[battery] shutting down");
}
