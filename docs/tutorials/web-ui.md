# Beginner tutorial: the local web UI

Run honeypot-auditor from a browser with a Windows-XP-styled control panel
([XP.css](https://github.com/botoxparty/XP.css)). The UI is a small HTTP server
that runs **on your machine, bound to `127.0.0.1` only** — it is never reachable
from your network — and every audit it runs is saved to a local SQLite database
you can browse later.

**Time:** about 5 minutes · **Skill level:** beginner

> **Safety.** The UI can audit anything you type into it. Same rules as the
> CLI: only probe hosts and ports you own or have written permission to test.
> The server cannot be exposed to other machines — it has no option to bind a
> public interface.

![honeypot-auditor web UI (XP.css) — New audit form, result panel, and IP-grouped SQLite history](web-ui-overview.png)

---

## 1. Install

The web server ships inside the normal package — nothing extra to install:

```bash
python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install "honeypot-auditor[full]"

honeypot-auditor --version   # check which release is installed
```

To run this guide from a git checkout, switch to `v1.5.0` before installing.

```bash
git switch --detach v1.5.0
pip install -e ".[full]"
```

## 2. Start the server

```bash
honeypot-auditor serve
```

```
honeypot-auditor UI → http://127.0.0.1:8337  (localhost only, Ctrl+C to stop)
```

Open the printed address in any local browser. A different port:

```bash
honeypot-auditor serve --port 9000
```

Stop with **Ctrl+C**.

## 3. Run your first audit

The main window has three panels:

| Panel | What it does |
|-------|--------------|
| **New audit** | The form: target, preset, ports, timeout, deep mode, authorization |
| **Result** | Verdict, Honeyscore bar, and the list of triggered tells |
| **Audit history** | SQLite history grouped by IP — expand a host, browse audits newest-first, then **Open** |

Fill in the form and press **Run audit**:

1. **Target** — enter one IP address or hostname. Start with `127.0.0.1` for
   your own machine. Use the CLI for a subnet.
2. **Preset** — `both` (IANA + lab ports, the default), `iana`, or
   `docker-research`.
3. **Ports** — optional comma-separated list (`22,8081`). When set, only these
   port numbers are used. The protocol determines the transport (TCP, UDP, or both).
4. **Timeout** — seconds per socket probe (0.5–30, default 3).
5. **Deep probes** — enables the six extra detection axes (shell semantics, OS
   coherence, FSM fuzz, …). More intrusive: only on targets you are cleared to
   test.
6. **Safe mode** — handshake-only probes (no auth / writes). Disables deep when
   both are checked, matching CLI `--safe-mode`.
7. **Target is public & I am authorized** — required checkbox for public IPs.
   The server refuses public targets without it (HTTP 403), exactly like the
   CLI's `--confirm-authorized`.

While probing, the status line shows *Probing…* and the **Run audit** button is
disabled. A second submission returns HTTP 429 while the first is running. You can
still open history and download a report during that audit.

### Look up a protocol

Expand **Supported protocols and preset ports** under **Ports**. Each row shows
the IANA and Docker research ports from the installed engine. The default
`both` preset uses their union. The table remains available offline.

| Protocol | Transport | IANA | Docker research |
|---|---|---|---|
| BGP | TCP | 179 | 1179 |
| NFSv4+ | TCP | 2049 | 12049 |
| SNMP agent and notifications | UDP and TCP | 161, 162 | 1161, 1162 |
| Syslog | UDP and TCP | 514 | 10514 |

[Full protocol reference and online UI guide](https://mziqudhd92.github.io/honeypot-auditor/#web-ui)

## 4. Read the results

The verdict banner and the green score bar follow the same bands as the CLI:

| Honeyscore | Verdict |
|-----------|---------|
| < 30% (clean) | Likely Real Host |
| < 30% (anomalies) | Inconclusive |
| 30 – 59% | Suspected Honeypot |
| ≥ 60% | Confirmed Honeypot |

Below the bar, **Triggered tells** lists every fired indicator with its id and
evidence — the same ids documented in [`docs/strategies/`](../strategies/).

## 5. Audit history (SQLite)

Every finished audit is stored locally, before you see the result:

- **Database location:** `~/.honeypot-auditor/audits.db`
  (override with the `HONEYPOT_AUDITOR_DB` environment variable — useful for
  tests or a shared lab folder). Existing parent-directory permissions are preserved.
- **Audit history** groups saved rows by resolved IP. Expand a host to see its
  audits newest-first, then press **Open** for the full report (JSON/HTML/CSV/MD
  downloads included).
- The detail panel has **Download report** links — export the stored audit as
  `JSON`, `HTML`, `CSV`, or `Markdown` (`/api/audits/<id>/download/<fmt>`).

![Stored audit detail — Confirmed Honeypot at 100% with Cowrie tells and report downloads](readme-web-ui-result.png)

- To query it directly:

```bash
sqlite3 ~/.honeypot-auditor/audits.db \
  "SELECT id, created_at, target, score, threat_level FROM audits ORDER BY id DESC LIMIT 10;"
```

The CLI wizard (`honeypot-auditor wizard`) reads and writes the same database,
so terminal and browser runs appear in one history.

## Security model — why this is safe to run

| Control | Meaning |
|---------|---------|
| **Loopback bind** | The server socket is created on `127.0.0.1` — hardcoded, no option to change it. Other machines cannot connect. |
| **Host-header guard** | Requests with a non-local `Host` header (e.g. a DNS-rebinding attempt for `127.0.0.1.evil.com`) are rejected with 403. |
| **No HTML injection** | Report data (banners, evidence, probe output) is rendered in the browser with `textContent` only — never `innerHTML`. |
| **CSP + nosniff** | Responses carry `Content-Security-Policy: default-src 'self'` and `X-Content-Type-Options: nosniff`. |
| **Serialized audits** | The UI serves one audit at a time to limit simultaneous work. The engine isolates settings for every audit. |

The UI works offline using bundled assets. XP.css 0.2.6 is MIT-licensed, and its
fonts carry their own terms. [Stylesheet license](https://github.com/mziqudhd92/honeypot-auditor/blob/main/src/honeypot_auditor/data/xp/LICENSE-XP.css.txt) ·
[Font notices](https://github.com/mziqudhd92/honeypot-auditor/blob/main/src/honeypot_auditor/data/xp/FONT-NOTICES.md)

### Local API clients

The browser handles the session token automatically. For a local script, read
`token` from `GET /api/session` and send it in the `X-Audit-Token` header on
`POST /api/audit`. The token changes whenever the server restarts. Any local
process that can reach the listener can request it. Browser Origin and Referer
headers, when present, must match the page’s HTTP scheme, hostname and port.

This example uses only the Python standard library and audits one loopback port.

```python
import json
from urllib.request import Request, urlopen

base = "http://127.0.0.1:8337"
with urlopen(base + "/api/session") as session:
    token = json.load(session)["token"]
request = Request(
    base + "/api/audit",
    data=json.dumps({"target": "127.0.0.1", "ports": "9"}).encode(),
    headers={"Content-Type": "application/json", "X-Audit-Token": token},
)
with urlopen(request) as result:
    print(json.load(result)["audit_id"])
```

Send JSON booleans for `deep`, `safe_mode`, and `confirm_authorized`. All
default to `false`. HTTP 403 indicates a token, origin, or target authorization failure.
A request body larger than 64 KiB returns 413. An occupied audit slot returns
429. The local server accepts up to 16 connection handlers and returns 503
at capacity. Retry after the active work finishes.

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| `Address already in use` on startup | Something else owns the port — pick another: `honeypot-auditor serve --port 9000` |
| Page loads but looks unstyled | The XP.css asset failed to load — hard-refresh (Ctrl/Cmd+Shift+R); check `http://127.0.0.1:8337/static/XP.css` returns CSS |
| `Error: Public target requires …` on Run | Tick **Target is public & I am authorized** — or audit a private/loopback target |
| History shows old machine's audits | It is the same shared SQLite file — check which `HONEYPOT_AUDITOR_DB` is set in the shell that launched the server |
| Forgot to stop the server | Ctrl+C in its terminal; it never runs detached or as a service |

## Prefer the terminal?

The same flow exists as a step-by-step CLI: **`honeypot-auditor wizard`** — it
asks for target → preset → ports → deep → timeout, warns about public targets,
renders the same Rich tables, and saves to the identical SQLite database.
