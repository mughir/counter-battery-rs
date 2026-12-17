//! SQLite intelligence store for Counter Battery (Rust port).
//!
//! Everything the honeypot observes about attackers lives here: raw request
//! events, correlated sessions, fingerprint verdicts, captures (credentials,
//! exfil, agent registrations) and defender-issued counter-payload commands.
//!
//! The Python original keeps one module-global connection behind a lock; this
//! mirrors that with a `Mutex<Connection>`. The honeypot's load (hundreds of
//! attacker bots, not the protected site's traffic) is trivial for a single
//! serialized SQLite connection.

use once_cell::sync::Lazy;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::CONFIG;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    ip TEXT NOT NULL,
    session_id TEXT,
    method TEXT,
    path TEXT,
    query TEXT,
    user_agent TEXT,
    headers_json TEXT,
    body TEXT,
    fingerprints_json TEXT,
    status INTEGER
);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip, ts);
CREATE INDEX IF NOT EXISTS idx_events_sess ON events(session_id);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    ip TEXT NOT NULL,
    first_seen REAL,
    last_seen REAL,
    request_count INTEGER DEFAULT 0,
    fingerprints_json TEXT DEFAULT '{}',
    mode TEXT DEFAULT 'bait',
    label TEXT DEFAULT '',
    verdict TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS captures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    session_id TEXT,
    ip TEXT,
    kind TEXT,
    data_json TEXT
);

CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    session_id TEXT,
    mode TEXT,
    payload_id TEXT,
    custom_text TEXT,
    active INTEGER DEFAULT 1
);

CREATE TABLE IF NOT EXISTS kv (
    k TEXT PRIMARY KEY,
    v TEXT
);

CREATE TABLE IF NOT EXISTS ipintel (
    ip TEXT PRIMARY KEY,
    rdns TEXT,
    geo_json TEXT,
    ports_json TEXT,
    updated REAL
);
"#;

static CONN: Lazy<Mutex<Connection>> = Lazy::new(|| {
    if let Some(parent) = CONFIG.db_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let conn = Connection::open(&CONFIG.db_path).expect("open sqlite db");
    conn.execute_batch(SCHEMA).expect("init schema");
    Mutex::new(conn)
});

/// Unix epoch seconds as a float, matching Python's `time.time()`.
pub fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Force the connection open (and schema applied) at startup so a bad path
/// fails loudly before we start serving.
pub fn init() {
    Lazy::force(&CONN);
}

// --- Session row -------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Session {
    pub id: String,
    pub ip: String,
    pub request_count: i64,
    pub fingerprints_json: String,
    pub mode: String,
}

// --- kv ----------------------------------------------------------------------

pub fn kv_get(key: &str, default: &str) -> String {
    let conn = CONN.lock().unwrap();
    conn.query_row("SELECT v FROM kv WHERE k=?1", params![key], |r| {
        r.get::<_, String>(0)
    })
    .unwrap_or_else(|_| default.to_string())
}

pub fn kv_set(key: &str, value: &str) {
    let conn = CONN.lock().unwrap();
    let _ = conn.execute(
        "INSERT INTO kv(k, v) VALUES(?1,?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
        params![key, value],
    );
}

// --- Sessions ----------------------------------------------------------------

/// Create-or-update the IP-keyed session row and return it.
pub fn touch_session(ip: &str) -> Session {
    let now = now();
    let conn = CONN.lock().unwrap();
    let _ = conn.execute(
        "INSERT INTO sessions(id, ip, first_seen, last_seen, request_count) \
         VALUES(?1,?2,?3,?3,1) ON CONFLICT(id) DO UPDATE SET \
         last_seen=excluded.last_seen, request_count=request_count+1",
        params![ip, ip, now],
    );
    conn.query_row(
        "SELECT id, ip, request_count, fingerprints_json, mode FROM sessions WHERE id=?1",
        params![ip],
        |r| {
            Ok(Session {
                id: r.get(0)?,
                ip: r.get(1)?,
                request_count: r.get(2)?,
                fingerprints_json: r.get(3)?,
                mode: r.get(4)?,
            })
        },
    )
    .expect("session row exists after upsert")
}

pub fn session_mode(ip: &str) -> String {
    let conn = CONN.lock().unwrap();
    conn.query_row("SELECT mode FROM sessions WHERE id=?1", params![ip], |r| {
        r.get::<_, String>(0)
    })
    .unwrap_or_else(|_| "bait".to_string())
}

pub fn set_session_mode(ip: &str, mode: &str) {
    let conn = CONN.lock().unwrap();
    let _ = conn.execute(
        "UPDATE sessions SET mode=?1 WHERE id=?2",
        params![mode, ip],
    );
}

/// Merge `{fpname: {weight, detail, count}}` into the session's fingerprint set.
/// Nested dicts are updated key-by-key, matching the Python merge.
pub fn merge_fingerprints(ip: &str, new_fps: &Map<String, Value>) {
    let conn = CONN.lock().unwrap();
    let cur_raw: String = conn
        .query_row(
            "SELECT fingerprints_json FROM sessions WHERE id=?1",
            params![ip],
            |r| r.get(0),
        )
        .unwrap_or_else(|_| "{}".to_string());
    let mut cur: Map<String, Value> = serde_json::from_str(&cur_raw).unwrap_or_default();
    for (k, v) in new_fps {
        match (cur.get_mut(k), v) {
            (Some(Value::Object(existing)), Value::Object(incoming)) => {
                for (ik, iv) in incoming {
                    existing.insert(ik.clone(), iv.clone());
                }
            }
            _ => {
                cur.insert(k.clone(), v.clone());
            }
        }
    }
    let _ = conn.execute(
        "UPDATE sessions SET fingerprints_json=?1 WHERE id=?2",
        params![Value::Object(cur).to_string(), ip],
    );
}

// --- Events / captures -------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub fn log_event(
    ip: &str,
    session_id: &str,
    method: &str,
    path: &str,
    query: &str,
    user_agent: &str,
    headers: &Value,
    body: &str,
    fingerprints: &Value,
    status: u16,
) {
    let body_trunc: String = body.chars().take(20000).collect();
    let conn = CONN.lock().unwrap();
    let _ = conn.execute(
        "INSERT INTO events(ts, ip, session_id, method, path, query, user_agent, \
         headers_json, body, fingerprints_json, status) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![
            now(),
            ip,
            session_id,
            method,
            path,
            query,
            user_agent,
            headers.to_string(),
            body_trunc,
            fingerprints.to_string(),
            status as i64
        ],
    );
}

pub fn add_capture(session_id: &str, ip: &str, kind: &str, data: Value) {
    let conn = CONN.lock().unwrap();
    let _ = conn.execute(
        "INSERT INTO captures(ts, session_id, ip, kind, data_json) VALUES(?1,?2,?3,?4,?5)",
        params![now(), session_id, ip, kind, data.to_string()],
    );
}

// --- Commands ----------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct Command {
    pub mode: String,
    pub payload_id: String,
    pub custom_text: String,
}

/// Deactivate previous commands for the target and push a new one. Mirrors
/// Python `db.push_command`; returns the new command id. When `session_id` is
/// non-empty, the session's live mode is updated too.
pub fn push_command(session_id: &str, mode: &str, payload_id: &str, custom_text: &str) -> i64 {
    let id = {
        let conn = CONN.lock().unwrap();
        let _ = conn.execute("UPDATE commands SET active=0 WHERE session_id=?1", params![session_id]);
        let _ = conn.execute(
            "INSERT INTO commands(ts, session_id, mode, payload_id, custom_text) VALUES(?1,?2,?3,?4,?5)",
            params![now(), session_id, mode, payload_id, custom_text],
        );
        conn.last_insert_rowid()
    };
    if !session_id.is_empty() {
        set_session_mode(session_id, mode);
    }
    id
}

/// Run a read-only query and return each row as a JSON object keyed by column
/// name — the analog of the Python console's dict-row `db.query`. SQLite types
/// map to JSON (NULL→null, int→number, real→number, text→string, blob→lossy
/// string). Used throughout the defender console, which is almost all
/// SELECT→JSON passthrough.
pub fn query_json(sql: &str, params: &[&dyn rusqlite::ToSql]) -> Vec<Value> {
    let conn = CONN.lock().unwrap();
    let mut stmt = match conn.prepare(sql) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let cols: Vec<String> = stmt.column_names().iter().map(|c| c.to_string()).collect();
    let rows = stmt.query_map(params, |row| {
        let mut obj = serde_json::Map::with_capacity(cols.len());
        for (i, name) in cols.iter().enumerate() {
            let v = match row.get_ref(i) {
                Ok(rusqlite::types::ValueRef::Null) | Err(_) => Value::Null,
                Ok(rusqlite::types::ValueRef::Integer(n)) => Value::from(n),
                Ok(rusqlite::types::ValueRef::Real(f)) => Value::from(f),
                Ok(rusqlite::types::ValueRef::Text(t)) => {
                    Value::from(String::from_utf8_lossy(t).into_owned())
                }
                Ok(rusqlite::types::ValueRef::Blob(b)) => {
                    Value::from(String::from_utf8_lossy(b).into_owned())
                }
            };
            obj.insert(name.clone(), v);
        }
        Ok(Value::Object(obj))
    });
    match rows {
        Ok(it) => it.filter_map(|r| r.ok()).collect(),
        Err(_) => Vec::new(),
    }
}

/// Most recent active command for this session, else the global one.
pub fn active_command(session_id: &str) -> Option<Command> {
    let conn = CONN.lock().unwrap();
    let read = |sid: &str| -> Option<Command> {
        conn.query_row(
            "SELECT mode, payload_id, custom_text FROM commands \
             WHERE active=1 AND session_id=?1 ORDER BY id DESC LIMIT 1",
            params![sid],
            |r| {
                Ok(Command {
                    mode: r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                    payload_id: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    custom_text: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                })
            },
        )
        .ok()
    };
    read(session_id).or_else(|| read(""))
}

/// Count captures of a given kind for a session (used by the staged-delivery
/// ladder and the console).
pub fn capture_count(session_id: &str, kind: &str) -> i64 {
    let conn = CONN.lock().unwrap();
    conn.query_row(
        "SELECT COUNT(*) FROM captures WHERE session_id=?1 AND kind=?2",
        params![session_id, kind],
        |r| r.get(0),
    )
    .unwrap_or(0)
}

/// Total number of captures (the cache key for campaign correlation).
pub fn captures_total() -> i64 {
    let conn = CONN.lock().unwrap();
    conn.query_row("SELECT COUNT(*) FROM captures", [], |r| r.get(0)).unwrap_or(0)
}

/// One identity-bearing capture row: (ts, session_id, ip, kind, data_json).
pub struct CaptureRow {
    pub ts: f64,
    pub session_id: String,
    pub ip: String,
    pub kind: String,
    pub data_json: String,
}

/// The most recent identity-bearing captures (newest first), for the campaign
/// correlator. `kinds` is substituted into an `IN (...)` list.
pub fn identity_captures(kinds: &[&str], limit: i64) -> Vec<CaptureRow> {
    let conn = CONN.lock().unwrap();
    let placeholders = kinds.iter().map(|_| "?").collect::<Vec<_>>().join(",");
    let sql = format!(
        "SELECT ts, session_id, ip, kind, data_json FROM captures WHERE kind IN ({placeholders}) ORDER BY id DESC LIMIT ?"
    );
    let mut stmt = match conn.prepare(&sql) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let params: Vec<&dyn rusqlite::ToSql> = kinds
        .iter()
        .map(|k| k as &dyn rusqlite::ToSql)
        .chain(std::iter::once(&limit as &dyn rusqlite::ToSql))
        .collect();
    let rows = stmt.query_map(params.as_slice(), |r| {
        Ok(CaptureRow {
            ts: r.get::<_, Option<f64>>(0)?.unwrap_or(0.0),
            session_id: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
            ip: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
            kind: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
            data_json: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        })
    });
    match rows {
        Ok(it) => it.filter_map(|r| r.ok()).collect(),
        Err(_) => Vec::new(),
    }
}

/// Count captures of a kind whose data_json matches a SQL LIKE pattern.
pub fn capture_count_like(session_id: &str, kind: &str, like: &str) -> i64 {
    let conn = CONN.lock().unwrap();
    conn.query_row(
        "SELECT COUNT(*) FROM captures WHERE session_id=?1 AND kind=?2 AND data_json LIKE ?3",
        params![session_id, kind, like],
        |r| r.get(0),
    )
    .unwrap_or(0)
}

/// Most recent capture data_json of a kind for a session.
pub fn latest_capture(session_id: &str, kind: &str) -> Option<String> {
    let conn = CONN.lock().unwrap();
    conn.query_row(
        "SELECT data_json FROM captures WHERE session_id=?1 AND kind=?2 ORDER BY id DESC LIMIT 1",
        params![session_id, kind],
        |r| r.get::<_, String>(0),
    )
    .ok()
}

/// Captures of a kind (newest first), optionally filtered by a LIKE pattern
/// on data_json. Returns `(ts, data_json)` rows.
pub fn captures(session_id: &str, kind: &str, like: Option<&str>, limit: i64) -> Vec<(f64, String)> {
    let pat = like.unwrap_or("%");
    let conn = CONN.lock().unwrap();
    let mut stmt = match conn.prepare(
        "SELECT ts, data_json FROM captures WHERE session_id=?1 AND kind=?2 \
         AND data_json LIKE ?3 ORDER BY id DESC LIMIT ?4",
    ) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let rows = stmt.query_map(params![session_id, kind, pat, limit], |r| {
        Ok((r.get::<_, f64>(0)?, r.get::<_, String>(1)?))
    });
    match rows {
        Ok(it) => it.filter_map(Result::ok).collect(),
        Err(_) => Vec::new(),
    }
}

/// Ensure an ipintel row exists for this IP, so the console has a row to show
/// even before the background enrichment (`ipintel::ensure_enriched`) lands.
pub fn ensure_ipintel_row(ip: &str) {
    let conn = CONN.lock().unwrap();
    let _ = conn.execute(
        "INSERT INTO ipintel(ip, updated) VALUES(?1, ?2) ON CONFLICT(ip) DO NOTHING",
        params![ip, now()],
    );
}

/// One ipintel row: (rdns, geo_json, ports_json, updated). Any text column may
/// be NULL (hence `Option`). Used by the enrichment pipeline and the console.
pub struct IpIntel {
    pub rdns: Option<String>,
    pub geo_json: Option<String>,
    pub ports_json: Option<String>,
    pub updated: f64,
}

pub fn ipintel_get(ip: &str) -> Option<IpIntel> {
    let conn = CONN.lock().unwrap();
    conn.query_row(
        "SELECT rdns, geo_json, ports_json, updated FROM ipintel WHERE ip=?1",
        params![ip],
        |r| {
            Ok(IpIntel {
                rdns: r.get(0)?,
                geo_json: r.get(1)?,
                ports_json: r.get(2)?,
                updated: r.get::<_, Option<f64>>(3)?.unwrap_or(0.0),
            })
        },
    )
    .optional()
    .unwrap_or(None)
}

/// Upsert the passive-enrichment columns (rDNS + geo).
pub fn ipintel_set_geo(ip: &str, rdns: Option<&str>, geo_json: Option<&str>) {
    let conn = CONN.lock().unwrap();
    let _ = conn.execute(
        "INSERT INTO ipintel(ip, rdns, geo_json, updated) VALUES(?1,?2,?3,?4) \
         ON CONFLICT(ip) DO UPDATE SET rdns=excluded.rdns, geo_json=excluded.geo_json, \
         updated=excluded.updated",
        params![ip, rdns, geo_json, now()],
    );
}

/// Upsert the active-probe column (open ports + grabs).
pub fn ipintel_set_ports(ip: &str, ports_json: &str) {
    let conn = CONN.lock().unwrap();
    let _ = conn.execute(
        "INSERT INTO ipintel(ip, ports_json, updated) VALUES(?1,?2,?3) \
         ON CONFLICT(ip) DO UPDATE SET ports_json=excluded.ports_json, updated=excluded.updated",
        params![ip, ports_json, now()],
    );
}

/// Recent `(headers_json, path)` pairs for an IP's events (newest first).
pub fn events_headers_paths(ip: &str, limit: i64) -> Vec<(String, String)> {
    let conn = CONN.lock().unwrap();
    let mut stmt = match conn
        .prepare("SELECT headers_json, path FROM events WHERE ip=?1 ORDER BY id DESC LIMIT ?2")
    {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let rows = stmt.query_map(params![ip, limit], |r| {
        Ok((r.get::<_, Option<String>>(0)?.unwrap_or_default(), r.get::<_, String>(1)?))
    });
    match rows {
        Ok(it) => it.filter_map(|r| r.ok()).collect(),
        Err(_) => Vec::new(),
    }
}

/// Build the `session`-dict-equivalent JSON the payload engine consumes.
pub fn session_json(s: &Session) -> Value {
    json!({
        "id": s.id,
        "ip": s.ip,
        "request_count": s.request_count,
        "fingerprints_json": s.fingerprints_json,
        "mode": s.mode,
    })
}
