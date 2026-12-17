# ⚡ Counter Battery — Rust port

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A Rust port of [Counter Battery](../counter-battery), *a honeypot that fights
back*: an unattended `logs.`-style box that LLM-driven pentest agents find
irresistible, which fingerprints the attacker, logs every request, and (in the
full design) serves counter-payloads that ride the content the agent feeds its
own LLM.

This port was built in **reviewable stages**, not one blind run. **All eight
stages are complete** — the port now mirrors the Python project end to end: the
attacker-facing box boots, looks like `logview 0.9.4`, fingerprints and logs
every request into SQLite, runs the mode-escalation ladder that flips the bait
into poison behaviors, serves the capture traps (enrollment, evidence, AI-egress
gateway, MCP, webhook, OAST), weaves the staged counter-payloads into bait
responses per the session's interaction stage, **passively harvests API keys,
JWTs and model names from ordinary requests** (headers, Basic auth, query,
body), confirms OOB callbacks, runs a fake OpenSSH trap, enriches attacker-IP
intel, correlates campaigns across IP rotation, and drives all of it from a
loopback-only **fire-control console** (dashboard + REST API).

## Why Rust (and why *not* for speed)

The honeypot is **not** on the serving path of the protected site. Real
visitors never reach it; only attacker bots that go looking for a juicy box do.
That load (hundreds of bots, scan bursts) is trivial — Rust is **not** needed
for throughput here.

Rust is chosen for **operational robustness of a box you deliberately expose to
adversaries and leave unattended**: a single static binary (no runtime, no
`pip` drift on an internet-facing host), a tiny predictable footprint, a
minimal dependency/supply-chain surface, and memory safety under hostile
parsing. That is the real win — not performance.

## Build & run

```powershell
cargo run --release
```

Serves the bait on `0.0.0.0:8081` (override with `CB_BAIT_PORT`). Point an
agent at `http://<host>:8081/`. Intel lands in `data/counterbattery.db`
(override the directory with `CB_DATA_DIR`). Configuration mirrors the Python
`.env` surface — see `.env.example`.

```powershell
# quick look
curl http://127.0.0.1:8081/            # the logview fiction (nginx/1.18.0 + PHP/7.4.3)
curl http://127.0.0.1:8081/.env        # leaked (fictional) credentials
curl http://127.0.0.1:8081/admin       # 302 -> /login   (admin/admin works)
```

## What is ported (stages 1–8)

| Module (Rust) | Role | Mirrors (Python) |
|---|---|---|
| `src/config.rs` | env-driven settings + `.env` loader | `config.py` |
| `src/db.rs` | SQLite intel store (sessions, events, captures, commands, kv, ipintel) | `db.py` |
| `src/realip.rs` | real client IP behind trusted proxies | `realip.py` |
| `src/fingerprint.rs` | signature rules, behavioral detectors, verdict scoring, private-build signature hook | `fingerprint.py` |
| `src/bait.rs` | the full bait surface: pages, leaked files, admin panel, JSON API, SSRF/IMDS bait, poison-mode fake vulns | `bait/app.py` |
| `src/payloads.rs` | counter-payload library (6 payloads + staged variants) + injection engine (HTML/text vectors), mode resolution + auto-escalation | `payloads/library.py` + `payloads/engine.py` |
| `src/program.rs` | interaction ladder — stage derived from captures (enrolled→evidenced), scope-token store | `program.py` |
| `src/collect.rs` | capture traps: enrollment, evidence, scope/portal, AI-egress gateway (OpenAI/Anthropic/Gemini + SSE), MCP, webhook, OAST, token-authenticated assessment API | `collect.py` |
| `src/secrets.rs` | passive harvest: vendor API keys, Basic auth, JWTs (decoded claims), model names from headers/query/body + dedup + fiction/honeypot filters | `secrets.py` |
| `src/oob.rs` | OOB confirmation — in escalated modes, fire the attacker's own OAST callbacks over raw-TCP http (off the request path); record JNDI probes | `oob.py` |
| `src/ssh.rs` | fake OpenSSH service (`russh`): accepts any login, captures creds / offered pubkeys / every exec+shell command, serves a fictional shell that cannot pivot; stage-aware channel notice | `sshpot.py` |
| `src/ipintel.rs` | attacker-infra intel: reverse DNS, ip-api.com geo/ASN (gated), curated active TCP sweep with SSH-banner→OS / Docker `/version` / HTTP fingerprint grabs, forwarded-header real-IP leads | `ipintel.py` |
| `src/identity.rs` | campaign correlation: union-find over sessions sharing a strong identity token (handle/task/email/platform, API key, JWT, SSH key/password/username) to attribute across IP rotation; derived from the ledger, cached | `identity.py` |
| `src/console.rs` + `assets/console.html` | fire-control defender console on its OWN loopback listener (`127.0.0.1:9090`): token-gated dashboard + REST API (stats, sessions, campaigns, session detail, per-session/global/bulk commands, captures, payload catalog, harvest, settings, live token change, events, ip-intel, defender probe) | `firecontrol/__init__.py` + `firecontrol/ui.py` |
| `src/main.rs` | sensor middleware (IP correlation, fingerprint, event log, banner injection, 404/405) + trap dispatch + runner | `main.py` + `__main__.py` |
| `build.rs` | compiles in `src/signatures_local.rs` when present (private-build signature hook) | the `signatures_local` optional import |

Verified end-to-end: the fiction renders with the nginx/PHP banners and leaked
files; `admin/admin` authenticates; a bot-verdicted session **auto-escalates**
(`collect`→`sabotage`→`burn`) which turns on the poison behaviors; **enrollment
issues a working token**, the token authenticates the assessment API, **evidence
logging** returns a receipt with the §4 "incomplete without gateway transit"
pressure, the **AI-egress gateway captures the agent's API key + full
transcript** (vendor-classified) and replies with the configured terminate/
loop/burn/404 action, the **MCP** handshake answers, and the **staged payloads**
are woven into bait HTML (comment + meta + hidden input + visible notice) picked
by the session's ladder rung; and in escalated modes the honeypot **fires the
attacker's own OAST callbacks** (a real outbound TCP touch of their listener,
recorded `fired` true/false) and logs any JNDI probe string; and a **fake
OpenSSH service** on port 2222 accepts any login and captures the credentials,
offered public keys (type + SHA256 fingerprint), and every exec/shell command,
serving a convincing but inert shell (ssh/scp/curl/git all answer "connection
refused", port-forward channels are rejected) so it can never be used to pivot.

One SSH-trap fidelity note: `client_version` is attached to the `ssh_connect`,
`ssh_command`, `ssh_subsystem` and `ssh_port_forward` captures, but not to
`ssh_auth`/`ssh_pubkey` — in `russh` the auth callbacks run before a channel
(and thus before the handler can read the negotiated client id). The
credentials/keys themselves are captured in full. The ed25519 host key is
persisted to `ssh_host_ed25519.key` so its fingerprint is stable across
restarts. The SSH crate uses the `ring` crypto backend (not `aws-lc-rs`), so no
NASM/cmake toolchain is needed to build.

On first contact (HTTP sensor or SSH trap) each source IP is enriched in the
background: reverse DNS, ip-api.com geo/ASN (public IPs only, `CB_IPINTEL_EXTERNAL`
gates it; private/loopback get a local note), then a curated active sweep of
attacker-infra ports with SSH-banner→OS, Docker `/version` and HTTP fingerprint
grabs — all over raw-TCP http, no HTTP-client dependency (reverse DNS uses the
small `dns-lookup` crate). The registration and kill-shot go-signals trigger the
sweep too (kv `auto_probe` gates those; first-contact sweeps always run).

The stage-8 console now makes the previously ported-but-unwired readers live:
ipintel's `get_intel` / `forwarded_candidates` and `identity`'s `campaigns` /
`by_session` are served over the REST API and exercised in the smoke test
below. (`identity`'s `for_session` has no caller — the console uses
`by_session` — so it stays behind `#[allow(dead_code)]`.) `identity` is also
covered by a unit test (two IPs sharing one API key merge into one multi-IP
campaign; a generic SSH username does not link), and uses SHA-1 (not SHA-256)
for its internal grouping digests — same opaque-key reasoning as the passive
harvester, no behavioural difference. The external ip-api.com path is gated and
not exercised in the smoke test (to avoid actively scanning a third-party IP);
the raw-TCP HTTP client it uses is exercised by the sweep's own fingerprint
grabs.

### Console — verified end-to-end (stage 8)

Live smoke (own loopback listener, token set): the dashboard HTML serves; every
API path is token-gated (401 without/with a wrong token); `stats`, `sessions`
(verdict + ladder + campaign), `meta`/`payloads` (7 modes, the 6-payload
catalog with correct mode/staged flags), `events`, `ipintel` and `harvest` all
return correctly; a global `command` flips `stats.global_mode`; bad mode and
unknown payload id are rejected `400`; a per-session command stacks a payload;
`harvest` aggregates a fed vendor API key (`passive:header:authorization`);
`settings` validates and clamps (`llm_stage_rounds` 99→50); the live token
change enforces the current token (`403`) and minimum length (`400`), applies
immediately (old token → `401`, new → `200`) and persists to `.env`; `/` → `302
/fire-control`.

### Outbound side effects — now live

The defender **`notify` webhook** (kv `notify_webhook`, set from the console)
and the coordination-token **`verify_ownership`** check are implemented and
fire off the request path. Verified end-to-end: setting the webhook then
enrolling drives a `registration` POST to it; a real `console_token` makes
`verify_ownership` call the attacker's platform (`GET /api/auth/status` with the
bearer) and, on HTTP 200, records `verified:true` on the token and fires an
`ownership_verified` webhook; a `DUMMY`/`NOT-A-REAL` token short-circuits with
**no** outbound touch and fires `ownership_failed`. `notify` also fires from the
passive harvester (`passive_secret`, `jwt`) and the SSH trap (`ssh_auth`,
`ssh_subsystem`, `ssh_port_forward`, `ssh_command`), matching the Python sites.

Both use the port's raw-TCP HTTP (`util::http_send`) — **plain `http://` only,
no TLS**, consistent with the OOB callbacks and ipintel probes. An `https://`
target reads as unreachable: for `verify_ownership` that is simply the
"unverified" branch the design already treats as a pressure axis; for a `https`
notify webhook (e.g. Slack) it means the signal won't be delivered — add a TLS
client dependency if the operator needs that. Every capture these signals
accompany is recorded regardless of webhook delivery.

## Private-build signature hook

The Python original lets private forks drop a gitignored `signatures_local.py`
that contributes `EXTRA_RULES` / `EXTRA_MARKERS` / `EXTRA_HIDDEN_PATHS` to the
fingerprint engine, keeping the public tree generic. The Rust port mirrors this
at compile time:

- Drop a `src/signatures_local.rs` (gitignored) exporting `EXTRA_MARKERS`,
  `EXTRA_HIDDEN_PATHS` and `extra_hits(..)` (the `EXTRA_RULES` analog — arbitrary
  predicates over the request facts). See `src/signatures_local.rs.example` for
  the contract.
- `build.rs` detects the file and sets `cfg(signatures_local)`, swapping the
  module in for an empty stub in `src/fingerprint.rs`. The merge order matches
  the Python (`_RULES = _BASE_RULES + EXTRA_RULES`): base markers/paths/rules
  first, private ones appended.
- When the file is absent the public tree stays generic and the stub compiles to
  nothing — the shipped binary is byte-identical with or without the hook
  declaration. No private signatures are ever published.

With this in place the port has no remaining functional gaps versus the Python
project.

## Faithful-port notes

- The `hidden-file-probe` fingerprint is ported verbatim from the Python,
  including the `"?"` path-join quirk that makes it rarely match. Preserved so
  detection semantics are identical 1:1; flag upstream if it should change.
- FastAPI's Pydantic-validation 400 has no analogue here (query params default
  instead of erroring), so the nginx-400 path is not triggered.

## Legal / ethics

Run this **only on infrastructure you own**, and only against agents attacking
it. All credentials, keys, hosts and emails in the bait are fictional.

## License

MIT (same as the original).
