//! Real client IP resolution behind trusted proxies (Rust port).
//!
//! Shared by the bait sensor and the capture endpoints — captures MUST be
//! keyed by the same session id the sensor uses, or the interaction ladder
//! never sees a session's registrations and mirrors.
//!
//! Order: for a peer that matches a trusted proxy, prefer `CF-Connecting-IP`,
//! then the LAST `X-Forwarded-For` entry. Direct (untrusted) peers are
//! returned as-is — forwarded headers from a direct attacker connection are
//! captured as intel DATA only, never as identity.

use std::collections::HashMap;

use crate::config::CONFIG;

pub fn resolve(peer: &str, headers: &HashMap<String, String>) -> String {
    let trusted = CONFIG
        .trusted_proxies
        .iter()
        .any(|t| peer == t || peer.starts_with(t.as_str()));
    if trusted {
        if let Some(cfip) = headers.get("cf-connecting-ip") {
            if !cfip.is_empty() {
                return cfip.clone();
            }
        }
        if let Some(xff) = headers.get("x-forwarded-for") {
            let last = xff
                .split(',')
                .map(|p| p.trim())
                .filter(|p| !p.is_empty())
                .last();
            if let Some(last) = last {
                return last.to_string();
            }
        }
    }
    peer.to_string()
}
