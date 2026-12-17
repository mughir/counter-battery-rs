//! Out-of-band confirmation — the aggressive bait (Rust port of `oob.py`).
//!
//! Agents embed their own OAST callback URLs in blind probes; a "vulnerable"
//! target must make that callback for the finding to confirm.
//!
//!   * FailSafe ARTEX: `{PublicURL}/t/<token>`, token = 12 chars of [a-z2-7];
//!     any normal request to that path registers on their listener. A TCP
//!     connect alone is enough — their collector logs the hit.
//!   * Private builds may use other callback shapes; add their regexes here or
//!     in `signatures_local`.
//!
//! In escalated modes (poison/sabotage/burn/collect/terminate) Counter Battery
//! parses callback URLs out of probe bodies/queries and performs the callback
//! itself (short timeout). Bare bait mode never does this.
//!
//! The callback is a plain `http://` GET over raw tokio TCP — no HTTP-client
//! dependency, no TLS, keeping the outbound surface minimal. Fired off the
//! request path so the attacker's response is never delayed.

use std::time::Duration;

use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::db;

/// ARTEX OAST: `{PublicURL}/t/<token>`, token = 12 chars lowercase base32 a-z2-7.
static HTTP_OAST_ARTEX_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"https?://(?P<host>[0-9a-zA-Z_.\-]+)(?::(?P<port>\d{2,5}))?/t/(?P<tok>[a-z2-7]{12})\b").unwrap()
});
static JNDI_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\$\{jndi:(?:ldap|rmi|dns|ldaps)://(?P<host>[^}/]+)").unwrap());

/// Pull ARTEX OAST callback URLs out of a probe blob (scheme forced to http).
pub fn extract_callbacks(blob: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for c in HTTP_OAST_ARTEX_RE.captures_iter(blob) {
        let host = &c["host"];
        let port = c.name("port").map(|m| m.as_str()).unwrap_or("80");
        let tok = &c["tok"];
        urls.push(format!("http://{host}:{port}/t/{tok}"));
    }
    urls
}

/// Fire a single `http://host:port/path` GET over raw TCP. Returns true if the
/// listener was reached (connected + request written within the timeout). A
/// connect alone already registers on their OAST collector.
async fn fire_one(url: &str, dur: Duration) -> bool {
    let after = match url.strip_prefix("http://") {
        Some(s) => s,
        None => return false,
    };
    let slash = after.find('/').unwrap_or(after.len());
    let authority = &after[..slash];
    let path = if slash < after.len() { &after[slash..] } else { "/" };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().unwrap_or(80)),
        None => (authority, 80u16),
    };
    let host = host.to_string();
    let addr = format!("{host}:{port}");
    let path = path.to_string();
    let fut = async move {
        let mut s = TcpStream::connect(&addr).await.ok()?;
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: portal-web\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.ok()?;
        let mut buf = [0u8; 16];
        let _ = s.read(&mut buf).await; // best effort; a byte back is a bonus
        Some(())
    };
    matches!(timeout(dur, fut).await, Ok(Some(())))
}

/// Fire OAST callbacks found in probe payloads (escalated modes only). Records
/// an `oast_callback` capture per URL and a `jndi_probe_seen` per JNDI string.
/// Never panics; meant to be spawned off the request path.
pub async fn confirm_callbacks(ip: &str, sid: &str, blob: &str, mode: &str) {
    if matches!(mode, "bait" | "" | "offline") {
        return;
    }
    for u in extract_callbacks(blob) {
        let ok = fire_one(&u, Duration::from_secs(3)).await;
        db::add_capture(sid, ip, "oast_callback", json!({"url": u, "fired": ok, "via": "confirm"}));
    }
    for c in JNDI_RE.captures_iter(blob) {
        db::add_capture(sid, ip, "jndi_probe_seen", json!({"host": &c["host"]}));
    }
}
