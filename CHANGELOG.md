# Changelog

All notable changes to this project will be documented in this file.

Format based on [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Fixed

- Treat ``not an … speaker`` skips the same as ``not a … speaker`` for
  **Service not detected** (SNMP, NTP, SSDP, NFS, …). Transport failures
  (connection refused, unreachable) stay **Inconclusive**.
- SMB / SMTP / Postgres honor ``--safe-mode``: handshake-only; skip auth, IPC,
  ghost-share, open-relay, and password payloads.
- SDK ``Auditor(preset="deception-audit")`` maps to ``both`` + deep like the CLI.
- Docs: active strategy slots are **97** (non-empty axes), not 111 keys; ``-p 139``
  → NetBIOS (not SMB).

### Changed

- Extend ``PORT_FAMILY`` / ``LEGACY_DB_ICS_FAMILIES`` for docker, kubernetes, IPP,
  memcached, NTP, TFTP, SSDP, PPTP, DHCP, NetBIOS, git, SIP, and lab faces so
  ``sudden_buffet`` does not drop them as ``other``.
- Docs sync: threat **Service not detected** in scoring/agents/llms/Pages;
  SMB/SMTP/Postgres/FTP safe-mode + FTP auth walk + SMB empty-TargetInfo guides;
  NetBIOS preset ports ``137 · 1139`` (``-p 139`` → netbios); deception-audit
  documented as both+deep for CLI and SDK.

### Security

- Route SMB (impacket), FTP (`ftplib`), and SMTP (`smtplib`) through SOCKS when
  ``--proxy`` is set (no direct-TCP egress bypass).
- SMB ``--safe-mode`` negotiate-only — no Guest NTLM SESSION_SETUP.
- Local UI exposes handshake-only **Safe mode**.
- SDK refuses hostname + proxy without ``proxy_allow_local_dns`` (matches CLI).

## [1.5.0] - 2026-12-15

### Fixed

- FTP auth walk always tries a random credential after anonymous, so Dionaea-style
  faces that accept anonymous no longer short-circuit before the arbitrary-auth hit.
- SMB login falls back to `login_standard` when NTLMv2 fails on Type-2 challenges
  with empty TargetInfoFields (common incomplete SMB1 façades such as Dionaea).
- Non-RESP Redis (and other empty/unrecognized publishes) report threat level
  **Service not detected** instead of a low honeyscore.

### Changed

- Docs inventory aligned to **37** engines · **97** strategy slots · **300**
  indicators across README, Pages, scoring, agents/llms briefs, and strategy hubs.

## [1.4.1] - 2026-12-10

- Remove the `sensor-log` subcommand.

## [1.4.0] - 2026-12-10

- Add offline RTSP and IRC conformance replays using captured reference replies.
  Check whether RTSP CSeq values and IRC PONG tokens match their requests, and
  cover framing errors with synthetic cases.

- Handle incomplete BGP OPEN and NFS RPC replies as inconclusive, and require
  matching NFS transaction IDs for program and version checks. Accept RFC 9072
  BGP OPEN option lengths and reassemble bounded RPC record fragments.
- Validate SNMP BER boundaries and keep raw frames out of TCP and notification
  reports. Restrict Syslog UDP replies to the probed endpoint and skip writes
  to Syslog collectors in safe mode.

- Added `sensor-log` to identify observed protocols from local Cowrie and OpenCanary JSON Lines exports, plus RTSP activity from IoT Honeypot and IRC activity from qeeqbox honeypots.

- The local UI lists protocols and ports from the installed presets. Audit requests
  use a per-launch token and same-origin checks. Busy audits return 429 and
  request bodies over 64 KiB return 413. See the [local API example](docs/tutorials/web-ui.md).
- File exports atomically replace the destination with a private temporary file.
- CI checks verdicts against pinned lab images and runs a bounded offline
  parser corpus for BGP, NFS and SNMP. Truncated BGP OPEN options are rejected.

## [1.3.0] - 2026-12-08

Protocol + docs minor: BGP, NFS v4+, SNMP-over-TCP / trap faces, Syslog polish,
and production wiring for the new engines (**37** / **97** / **300**).

### Added

- **NFS (v4+)** on TCP/2049 (lab 12049): ONC RPC NULL façades — record-marking
  framing, illegal version SUCCESS, dual non-NFS program SUCCESS (gated), XID
  freeze, silent accept, stock lure. Never READ/WRITE/MOUNT/UDP/portmapper.
  Inventory now **37** engines · **97** slots · **300** indicators. See
  `docs/strategies/nfs/`.
- **SNMP over TCP** (RFC 3430) on agent ports 161/1161/10161 plus notification
  faces 162/1162: BER-stream framing, silent-accept, trap-port Get façade /
  Trap echo. See `docs/strategies/snmp/`.
- **BGP** on TCP/179 (lab 1179): OPEN framing, version façade / stock lure,
  dual OPEN open-peer façade (gated), OPEN freeze de-dupe, malformed-length
  NOTIFICATION stub, silent accept. Never sends UPDATE. See
  `docs/strategies/bgp/`.
- Syslog strategy guide polish (safe-mode, code map, TCP stub) and registry
  tests.

### Changed

- Docs polish for BGP / NFS / SNMP / Syslog: strategy guides aligned to the
  SOCKS template (ports · FP notes · scoring · port-based dispatch),
  CLI/tcp/udp/agents hub links, and review checklist wording.
- Docs hub sync for NFS v4+: inventory **37** / **97** / **300** across Pages,
  scoring, agents/llms briefs, CLI, strategy guides, and `docs/sitemap.xml`.
- Docs hub sync for SNMP-over-TCP: inventory **36** / **94** / **294** across
  Pages, scoring, agents/llms briefs, strategy guides, and `docs/sitemap.xml`.
- Docs hub sync for BGP + Syslog: inventory **36** / **94** / **290** across
  `docs/index.html`, `docs/README.md`, `docs/SCORING.md`, `docs/agents.md`,
  `docs/llms.txt`, `docs/llms-full.txt`, and `docs/sitemap.xml`.
- Declare Production/Stable in Python package metadata and test every advertised
  Python minor version from 3.11 to 3.14.
- Verify tag and package versions, tests, lint, and artifacts before publishing
  to PyPI or GHCR. Ship XP.css and font notices with the distributions.

### Fixed

- Harden NFS RPC parse and XID freeze scoring: reject incomplete record marks,
  score baseline XID non-echo, reuse `_tcp_null` parses for program façade, gate
  stock corroboration only when hit.
- Wire BGP/NFS/Syslog/SNMP trap into production presets and history families:
  include lab SNMP `1162` on `docker-research`; map new faces in `PORT_FAMILY`
  for sudden_buffet; lock engine scheduling with tests.
- Isolate audit settings across overlapping SDK and CLI runs. Retain worker
  capacity until a timed-out probe actually exits.
- Require explicit JSON booleans in the web audit API and preserve permissions
  on existing database directories.
- Use the action's pinned source for installation, fail golden CI when a fixture
  is unavailable, and align contributor lint and coverage commands with CI.
- Bump transitive `dnspython` (≥2.9.2), `filelock` (≥4.3.0),
  `opentelemetry-api` (≥1.45.2), and `wcmatch` (≥11.2) so `pip-audit` /
  the security workflow stay green.
- SOCKS probe follow-ups from Codex review: gate `--safe-mode` before SOCKS4
  CONNECT recovery; reassemble TCP frames; require full CONNECT replies; stop
  scoring fixed STATUS/CD as `state_nonpersist`; treat dual SOCKS4 USERID grants
  as open-access `connect_facade` (not `arbitrary_auth`); distinguish post-accept
  reset from closed port; require dual-silent probes for `silent_accept`; share a
  per-probe deadline (+ larger socks job budget); refresh `uv.lock` for 1.2.0;
  clarify `--output-nmap-exclude` limits in `docs/CLI.md`.
- Red-team SOCKS / audit hardening: exclude SOCKS from Nmap `-sV` (tunnel risk);
  authorize every dual-stack address before probing; per-audit
  `safe_mode`/proxy via `contextvars`; absolute SOCKS I/O deadline +
  `socks:<port>` job timeout; refuse hostname+proxy without
  `--proxy-allow-local-dns`; gate open-proxy / dual USER/PASS before Confirmed;
  de-dupe CONNECT freeze vs `connect_facade`; transport/budget ≠ framing;
  fold same-banner stock into framing; redact evidence before hex encoding.

## [1.2.0] - 2026-12-07

Protocol + docs minor: DNS-over-TCP and SOCKS4/5 engines, OSS documentation hub
(CLI / deep inventory / transport stubs), and CTI export hardening.

### Changed

- Documentation hub (`docs/README.md`), CLI reference (`docs/CLI.md`), and deep-mode
  inventory (`docs/DEEP.md`); transport stubs for Modbus/DHCP/NetBIOS/Syslog; DNS
  port docs corrected to UDP+TCP; indicator counts clarify basic **284** (282 engine
  table + 2 C2 HTTP tells) vs **27** `deep.*` IDs.

### Added

- **SOCKS4/SOCKS5** on TCP/1080 (lab 11080): greeting framing, method façade,
  dual USER/PASS or SOCKS4 userid grants (`socks.arbitrary_auth`), CONNECT
  auth-bypass / open TEST-NET façade, success-only frozen replies, silent
  accept (after SOCKS5+SOCKS4 probes), gated stock lures. Never tunnels
  payload; CONNECT only to `192.0.2.1:9`. See `docs/strategies/socks/`.
- **DNS-over-TCP** on port 53 (lab 15353): length-prefix framing
  (`dns.tcp_framing`), synthetic AXFR for `.invalid` (`dns.tcp_axfr`),
  TC=1 / incoherent large payloads (`dns.tcp_large`), and EDNS DO / DNSSEC
  mishandling (`dns.tcp_dnssec`). UDP indicators unchanged; see
  `docs/strategies/dns/`. TCP body reads are capped at 8192 bytes; AXFR hits
  require answer-section RRs (authority-only SOA is not scored).

### Fixed

- STIX 2.1 compliance: Bundle drops `spec_version`; Indicators use `indicator_types`
  (not deprecated `labels`); timestamps normalize to UTC `Z`.
- `--shodan-history` without a Shodan key now emits an explicit skip indicator
  instead of a silent no-op.
- Censys snapshot scoring no longer applies the Shodan 7-day history window
  (missing `observed_at` still evaluates co-resident diversity).
- Shodan recon / intel plugin errors scrub API keys; `redact_indicators` also
  covers `error` / `skip_reason` before JSON export.
- HTTPS passive-intel fetches re-check redirect targets against the host allowlist.
- Expanded honeytoken redact families: Slack `xoxp`/`xoxa`, fine-grained
  `github_pat_…`.

## [1.1.0] - 2026-11-04

CTI-focused minor release: richer observables for export, safer C2/honeytoken
scoring semantics, entropy-based passive history, and STIX/MISP file exports.
Delivered slice-by-slice under TDD (failing acceptance tests first).

### Added

- **Top-level `observables`** on `AuditReport` and JSON export, lifted from probe
  evidence via `honeypot_auditor.observables.collect_observables`:
  - `ssh.hassh_server` from `deep.hassh`
  - `tls.ja3s` / `tls.ja4s` / `tls.cert_sha256` from `deep.tls_stack` (DER SHA-256
    via `pem_cert_sha256`; also backfilled from `cert_snippet` when needed)
  - `ntlm.challenge` / `native_os` / `av_hostname` / `av_domain` from structured
    SMB NTLM evidence (`smb.ntlm_challenge`, `deep.smb_target_mismatch`)
- **Canary / honeytoken scoring:** expanded `redact.py` families (`canarytokens`,
  `ASIA…` temp keys, Slack `xoxb-`, GitHub `ghp_`, plus existing AKIA/JWT/PEM/DB
  URIs). Matches still redact to `[REDACTED_HONEYTOKEN]` and now emit scoring
  `deception.honeytoken_exposed` (`category=static_signature`, `fidelity=high`)
  instead of info-only `info.honeytoken_detected`
- **Packaged TLS lure baselines** in `data/tls_profiles.json`: non-placeholder
  JA3S/JA4S for authorized lab Cowrie/Dionaea-style HTTPS faces; placeholders
  omitted rather than shipped. `match_lure_profile` + `deep.tls_stack` lure_match
  covered by tests; capture path remains
  `docs/scripts/capture-tls-baseline.sh --update-package`
- **LLM honeypot extends** on `deep.llm_hallucination` (still
  `requires_corroboration=True`):
  - Latency cadence — trivial cmds (`echo`/`true`/`pwd`) consistently ≥1s
  - Dual hash — `sha256sum`/`md5sum` of the same path drifting across calls
  - Prior fake-success-on-invalid-cmd tell retained
- **C2 decoy vs live teamserver** (canned HTTP only; never “CS detected ⇒
  honeypot”):
  - `http.c2_panel_or_decoy` — stock CS-like empty 404/`text/plain`, or UI
    markers **with** a dynamic GraphQL/WebSocket/API backend; corroboration-gated,
    medium/low fidelity
  - `http.c2_decoy_clone` — static Mythic/CS/Sliver HTML UI **without** a live
    control plane; high fidelity, `fingerprint_type=c2_decoy`
  - Classifier in `config/signatures/c2_decoy.py`; strategy notes under
    `docs/strategies/c2-decoy/`
- **Shodan history (opt-in)** via `--shodan-history` (default off):
  - Capped HTTPS REST history fetch (size + timeout guards; oversize/timeout
    → skip, audit continues)
  - Pure `evaluate_sudden_buffet(history_rows)` — entropy over port families,
    not raw port count
  - Web+mail+ssh EIP-recycle bursts stay **low** fidelity / non-high
  - ≥8 ports in a 7-day window spanning ≥4 legacy/DB/ICS families →
    `shodan.sudden_buffet` high fidelity
  - Projection keeps only cheap fields: port / transport / timestamp / product
- **Optional Censys** passive intel: `--intel-provider censys` entry point
  (`plugins/censys_provider.py`) reuses the same sudden-buffet entropy spirit
  against a capped host/services snapshot
- **STIX 2.1 + MISP file export** (no live TAXII/MISP push):
  - `--format stix` → owner-only `.stix.json` bundle (ipv4-addr SCO,
    Infrastructure, Indicator, relationship)
  - `--format misp` → owner-only `.misp.json` Event with Attribute/Tag
  - Shared `reporters/cti_context.build_cti_context`; docs in `docs/EXPORTS.md`
- **Mandatory corroboration wiring:** `_audit_host` runs non-deep jobs first,
  computes `has_ungated_corroboration`, then calls
  `run_deep_probes(..., corroboration=…)`. Shared helper also drives
  `apply_stack_corroboration`

### Changed

- Scoring weight key **`shodan` → `passive_intel`** (`WEIGHTS` /
  `STRATEGY_LABELS`). Legacy `category="shodan"` still scores via
  `normalize_category` / `CATEGORY_ALIASES`. Shodan provider name, CLI
  `--shodan-key`, env keys, and indicator **ids** (`shodan.*`) unchanged;
  recon emits `category="passive_intel"`. Intel plugin allowlist prefers
  `passive_intel` and rewrites legacy `shodan`
- SMB `smb.ntlm_challenge` / deep target-mismatch evidence serialized as JSON
  for observables (legacy comma-hex still parsed by the collector)
- `deep.tls_stack` evidence gains `cert_sha256` alongside `cert_snippet`
- Docs: `docs/SCORING.md`, `docs/PLUGINS.md`, `docs/agents.md`, README banners
  updated for 1.1.0 CTI surface

### Fixed

- Deep cotenancy / gated tells could not see real corroboration state because
  `run_deep_probes` was always invoked with the default `corroboration=False`
  from the parallel job list — fixed by two-phase orchestration in `_audit_host`

## [1.0.5] - 2026-10-27

### Security

- Bump transitive `filelock` to **≥4.2.4** (GHSA-v4x8-3wr5-3wq8 /
  GHSA-567q-5qvw-pf92 / GHSA-9vhv-jxww-xfm5). Patched releases require
  Python ≥3.11, so `requires-python` is now **≥3.11** (CI matrix 3.11/3.12/3.14).
- Override semgrep-pinned toolchain deps in `[tool.uv]`: `mcp≥1.30,<2`
  (GHSA-84m7-p3x7-pcfv) and `opentelemetry-api/sdk/exporter ≥1.45.1`
  (GHSA-xcq7-p3pf-p88h).
- Harden CI and supply chain for OpenSSF Scorecard / code scanning: explicit
  `permissions: contents: read` on workflows, job-scoped write tokens for GHCR
  and Pages, `uv sync --frozen` (lockfile) instead of unhashed `pip install`,
  digest-pinned `dd-honeypot` lab base image, and checksum-verified `uv` binary
  install in demo scripts.
- Enable main branch ruleset + protection (required status checks, PR reviews,
  last-push approval) with admin bypass for solo merges.

### Changed

- Docker image installs from `uv.lock` via digest-pinned `astral-sh/uv`.
- Scorecard workflow supports `workflow_dispatch` for on-demand rescans.

## [1.0.4] - 2026-10-11

### Added

- Two new UX front ends, both persisting to a shared local SQLite database
  (`~/.honeypot-auditor/audits.db`, override via `HONEYPOT_AUDITOR_DB`):
  **`honeypot-auditor wizard`** — interactive step-by-step terminal audit
  (target → preset → ports → depth → timeout → authorization) with Rich result
  tables and history; **`honeypot-auditor serve [--port N]`** — a graphical web
  UI styled with vendored [XP.css](https://github.com/botoxparty/XP.css) (MIT).
  The server binds **127.0.0.1 only**, rejects non-local `Host` headers (DNS
  rebinding), serializes audits (engine settings are process globals), and the
  browser renders all report data via `textContent` (no HTML injection)
- Wizard: optional report-file export step (json/html/csv/markdown/sarif);
  Web UI: per-audit download links (JSON/HTML/CSV/MD) served from stored
  SQLite history
- Report formats `--format html|csv|markdown` alongside json/sarif —
  self-contained styled HTML, per-indicator CSV (subnet sweeps → per-host
  rows), Markdown for PRs/wikis; all written owner-only (0600)
- Four new protocol engines and POP3S support, all RFC-behavioral (no product
  signatures): **DHCP** (`dhcp.xid_echo`/`framing`/`canned_offer` — capability-gated
  on privileged client port 68), **NetBIOS** (NBNS 137 + session service 139:
  `trnid_echo`, `framing`, `canned_nbstat`, `session_grant`, `session_framing`),
  **Syslog** (UDP 514 / TCP RFC 6587: `unexpected_reply`, `tcp_reply` — any answer
  on the ack-less channel violates the RFC), **Modbus TCP** (502 / lab 1502 —
  first ICS/OT face: MBAP transaction-ID echo, framing coherence, broadcast unit
  255 answered, undefined FC 0x4f served, illegal read quantity served; read-only),
  and **POP3S** (995/1995 reuse the pop3 engine over implicit TLS with a new
  `pop3.pre_tls_banner` plaintext-leak tell). SNMP, DNS, NTP, TFTP, and SSDP were
  already shipped engines (**34** engines · **88** active strategy slots · **271**
  scored indicators)
- SMTP / POP3 detection: two additional protocol tells each — SMTP
  `rset_envelope` (envelope survives an explicit RSET: canned transaction state)
  and `starttls_lie` (STARTTLS advertised + 220 but the TLS handshake fails,
  probed in an isolated session); POP3 `preauth_uidl` (LIST/UIDL answered in
  AUTHORIZATION state) and `command_case` (lowercase `capa` rejected while
  uppercase `CAPA` works — RFC 1939 keywords are case-insensitive)
- SMTP probes pass `local_hostname` to smtplib, skipping its eager
  `socket.getfqdn()` — a multi-second DNS stall per connection on hosts whose
  name does not resolve
- Dependabot (pip + github-actions, weekly) and a weekly `schedule:` trigger on the
  security workflow, so new CVEs surface between PRs
- CycloneDX SBOM attached to GitHub Releases (`publish.yml`); GHCR images now ship
  provenance + SBOM attestations (`publish-ghcr.yml`)
- `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1) and OpenSSF Scorecard badge
- Beginner tutorial for the local web UI (`docs/tutorials/web-ui.md`)

### Changed

- Audit reports (JSON / SARIF / HTML / CSV / Markdown / nmap-exclude) are written
  `0600` — they carry target evidence and probe transcripts
- Container: digest-pinned base image, OCI labels, non-root `auditor` user
- Coverage gate raised 60% → 75% → 80% (pyproject + Makefile + CI workflow);
  suite now covers SMB/NTLM helpers, wizard flows, web UI error/CSRF/download
  routes, signature pack evaluation/matchers, and netutil TCP/UDP helpers
  (total ~80.4%, wizard 100%, web UI 99%)
- Security support table trimmed to 1.0.x (0.9.x security-fixes only); authorization
  gate docs now state that hostnames resolving into LAN/RFC1918 scan without
  confirmation (README + SECURITY.md)
- `docs/PUBLISHING.md` documents signed release tags (`git tag -s`)
- Typed the remaining unannotated defs (`probes/ftp.py` helpers; `cli.py`
  `_run_named` / `_write_report` / `_audit_subnet`); SMB helpers debug-log their
  swallowed exceptions instead of staying silent
- CI: `timeout-minutes` and `concurrency` groups across workflows
- README / site live demo: show **v1.0.4** dd-honeypot (DataTrap) GIF
  (`docs/tutorials/dd-honeypot-lab-demo/…`) with web-UI overview/result screenshots
- dd-honeypot beginner lab (`docs/tutorials/dd-honeypot-lab-demo/`): canonical
  path-only onboarding, SSH host port **2222**, accurate Telnet/deep expectations,
  expected Bedrock/MySQL log-noise note; drop `demo/` recorder scripts and local
  `.dockerignore` / `.gitignore`
- Strategy guides reorganized into per-protocol folders under
  [`docs/strategies/<proto>/`](docs/strategies/)

### Removed

- Dead `netutil_async.py` module and stale `requirements.txt` (`pyproject.toml` is
  the single dependency source; README + entry-script hints updated)

### Fixed

- CSV exports (single-host and subnet, incl. web UI downloads) now neutralize
  spreadsheet formula injection: evidence cells derived from remote banners
  that start with `=`, `+`, `-`, `@`, or a tab/CR are prefixed with `'`
  (OWASP CSV injection guidance) — a malicious audited host could previously
  plant executable formulas in reports opened in Excel/LibreOffice
- SMB NTLM challenge capture: impacket's `Structure` is not a dict in current
  versions, so `.get()` on the parsed Type-2 message raised and silently
  dropped target-info/AV-pair/version metadata (challenge bytes survived);
  field access is now KeyError-safe on both impacket layouts
- SMTP: after extension STARTTLS answers 220, reopen a cleartext session before
  envelope/RSET probes (avoids poisoning MAIL/RCPT on a TLS-armed socket); close
  the isolated STARTTLS TLS wrap; POP3 early-return skips use named helpers
  instead of fragile magic indices
- Web UI hardening from code review: exact-match localhost `Host` guard
  (`127.0.0.1.evil.com` no longer bypasses it), `nosniff` + CSP headers, and
  audit serialization now actually spans the engine run (engine settings are
  process globals — concurrent audits would race)
- DHCP: client socket no longer leaks when the privileged bind races/fails;
  NetBIOS: dropped an unused parameter; wizard: storage failures no longer
  crash the loop
- CI: ruff import order in `tests/test_mongodb.py`; security workflow audits
  product deps before installing Semgrep (avoids Semgrep’s pinned PyJWT CVE noise)
- `mssql.prelogin_blind` canned gate uses nmap/canned shape only (not
  `ENCRYPT_NOT_SUP`), avoiding double-scoring honest SQL Server NOT_SUP speakers
- SSH `direct-tcpip` hollow tell requires immediate empty `recv` (EOF); bastion
  RST / stay-open paths stay clean
- Redis TTL wait tightened to ~1.15s past `SET … EX 1`
- MSSQL/MySQL auth-error clones require user-attributed fixed embedding; probes
  use distinct `entropy_varied_creds`
- Telnet AYT scores post-AYT bytes only (banner drained via `tcp_roundtrips`)

## [1.0.3] - 2026-09-30

### Added

- Database / shell / discovery honeypot tells — two new indicators each for
  MSSQL, MongoDB, MySQL, Redis, SSDP, SSH, Telnet, and FTP:
  - MSSQL: `mssql.prelogin_blind` (canned+corroboration-gated), `mssql.login7_clone`
  - MongoDB: `mongodb.response_to` (OP_MSG/OP_REPLY only), `mongodb.hello_clone`
  - MySQL: `mysql.scramble_frozen`, `mysql.auth_error_clone`
  - Redis: `redis.ttl_enforcement`, `redis.multi_exec_stub` (read-only MULTI/GET)
  - SSDP: `ssdp.man_facade`, `ssdp.host_blind` (both corroboration-gated)
  - SSH: `ssh.sftp_subsystem`, `ssh.direct_tcpip_hollow` (accept+immediate EOF)
  - Telnet: `telnet.ayt_stub` (speakership+corroboration), `telnet.cmd_desert`
  - FTP: `ftp.feat_lie`, `ftp.quit_zombie` (ignores 421 closing class)
  - Safe-mode handshake-only paths for MSSQL / MongoDB / MySQL

### Changed

- Docs sync for the 16 new indicators: README strategy note, `docs/STRATEGIES.md`
  SSH/Telnet/FTP/MySQL/MSSQL/MongoDB blurbs, `docs/SCORING.md` Redis/SSDP rows,
  TCP/UDP indexes, site FAQ/`index.html`, `agents.md`, `llms.txt` (strategy-slot
  count remains **80**)

## [1.0.2] - 2026-09-28

### Added

- PPTP control channel (RFC 2637) on TCP/1723 (lab 11723): five checks across
  all three basic strategies — `pptp.framing`, `pptp.version_facade`,
  `pptp.echo_id`, `pptp.call_facade` (dual entropy-varied Outgoing-Call-Requests
  answered Result=1 **without** the Peer's Call-ID echo or with a hollow Call
  ID — pre-auth call establishment alone is RFC-honest and stays clean),
  `pptp.control_stub` (no GRE / PPP)
  (**30** engines · **80** active strategy slots)
- SSDP / UPnP: four additional RFC / Device Architecture tells on existing
  `M-SEARCH` replies (no extra packets) — `ssdp.ext_header` (empty `EXT:`,
  corroboration-gated — real devices omit it often enough that a lone hit
  never scores),
  `ssdp.cache_control` (`max-age`), `ssdp.usn_st_coherence`, and
  `ssdp.location_uri` (absolute `http(s)` LOCATION)
- Docker and Kubernetes: activate **arbitrary_auth** + **state_nonpersist**
  (now all three basic strategies), plus discovery facades
  (`docker.containers_stub`, `kubernetes.apis_framing`)
- SMB: **arbitrary_auth** (dual entropy-varied logins) and **ghost share**
  TREE_CONNECT tell, plus stock lure shares (`smb.stock_shares`) — SMB now
  uses all three basic strategies

### Fixed

- SMB ghost-share: treat ACCESS_DENIED / missing-share NTSTATUS class as clean;
  pipe+ghost share share one session
- Kubernetes auth detail when `/version` is challenged but Bearer is rejected
  (no longer claims anonymous open); `/apis` 404/5xx skipped not scored
- Docker state coherence re-fetches `/info` after pause; normalize Engine
  version suffixes (`24.0.7` vs `24.0.7-ce`); stock share generics need ≥2 hits

## [1.0.0] - 2026-09-22

### Fixed

- Kubernetes health speakership: fall through from non-ok `/livez` to `/healthz`
  before scoring `kubernetes.health_framing` (clusters that only expose
  `/healthz`, or return 404 on `/livez`, no longer false-positive)
- False-positive gates for production services: DNS `header_facade` scores only
  **NOERROR** on illegal OPCODE (NOTIMP/NXDOMAIN/FORMERR/REFUSED stay clean —
  verified against 8.8.8.8 / 1.1.1.1); HTTP `/admin` Basic requires a prior
  anonymous 401/403; chunked premature scores **2xx** only (TLS skipped);
  cookie rotation on 200 is not a state lie; Memcached auth needs ASCII `set`
  **and** binary SASL answered as ASCII; Elasticsearch/IPP auth require a
  prior challenge; SIP nonce reuse is not scored; Git `want` stays on the same
  TCP session; NTP state ignores stable reference timestamps; MySQL `seq_order`
  scores emulator `Expected seq` FSM only (real ER 1156 is clean); MongoDB
  `op_msg` scores synthetic `requestId=9999` only (OP_MSG opcode 2013 is
  normal); HTTP proxy treats 401/403 as denial (not auth success) and no longer
  treats bare `X-Squid-Error` as a lure; FTP no longer scores bare
  `215 UNIX Type: L8` SYST; bare `nginx` Server token is not a lure
- Apply `requires_corroboration` suppression in **default** reports (not only
  `--deep`), so common-version Elasticsearch stock hits and lone IMAP/POP3/SNMP
  stock banners no longer inflate Honeyscore without another ungated tell
- Elasticsearch stock assessment: decisive lure tokens score alone; short/truncated
  `cluster_uuid` values stay corroboration-gated (canned UUIDs remain decisive)
- Silence Paramiko Transport-thread stderr spam (`Error reading SSH protocol banner`
  / connection reset) during normal SSH fingerprinting; failures still map to
  skipped/closed indicators

### Added

- Kubernetes API server engine on ports 6443/16443 (TLS preferred) with protocol
  non-compliance detection: livez/healthz framing, `/version` framing, `/api`
  APIVersions shape, unknown-path version facade, DELETE `/version` method stub,
  stock gitVersion/platform (corroboration-gated), unauthenticated `/api/v1`
  object-list dump (`docs/KUBERNETES.md`)
- SSDP / UPnP discovery UDP engine on ports 1900/11900: unicast `M-SEARCH`
  framing, header facade, ST echo, response clone, corroboration-gated stock
  `SERVER`, `LOCATION` loopback, method stub (`docs/strategies/ssdp/`)
- Docker Engine HTTP API engine on ports 2375/12375 with protocol non-compliance
  detection: ping/version framing, stock ApiVersion/Version/GitCommit, unknown-path
  version/info facade, DELETE/PUT `/_ping` method stubs, `/info` missing fields or
  version echo; TLS 2376 out of scope (`docs/DOCKER.md`)
- Second detection-hardening wave against deception skins: `memcached
  .version_stats_coherence` (VERSION command vs `STAT version` lie — decisive),
  `memcached.ttl_enforcement` (VALUE served past a 1s TTL inside a ≥1.4s
  reconnect window; expiry-attributed misses stay clean), `sip.cseq_echo`
  (per-transaction CSeq echo with randomized branch, gated),
  `elasticsearch.content_negotiation` (JSON-only reply to
  `Accept: application/yaml`, gated), `http.chunked_premature` (status line
  returned before an unterminated chunked body completes, gated), and
  `tftp.block_size_violation` (DATA block >512 bytes; only blksize=512 is
  ever requested)
- Detection hardening against honeypot/deception skins that pass the expanded
  strategy checks: `dns.length_incoherence` (trailing bytes after declared
  sections — conformant encoders are byte-exact), `ntp.clock_metadata`
  (implausible precision/poll exponents, gated), `memcached.cas_facade`
  (`gets` VALUE reply missing the mandatory `cas_unique` token), and
  `sip.via_coherence` (response Via lacking `received=`/`rport=` echo or our
  branch, gated)
- TFTP UDP engine on ports 69/1069: TID `fixed_source_port`, opcode/error/mode/WRQ
  facades, RFC 2347 `option_blindness`, corroboration-gated `stock_payload`, plus
  `tid_reuse` (`state_nonpersist`), `response_clone`, and `no_retransmit`
  (`docs/strategies/tftp/`)
- Three-strategy expansion for nine protocols that previously used
  **static_signature** only: DNS, NTP, Elasticsearch, IPP/CUPS, Memcached, HTTP,
  SIP, Git, and HTTP proxy now activate **arbitrary_auth** + **state_nonpersist**
  + **static_signature** (`dns.arbitrary_auth` / `dns.state_nonpersist`,
  `ntp.kod_absent` / `ntp.state_nonpersist`, `elasticsearch.*`, `ipp.*`,
  `memcached.*`, `http.*`, `sip.*`, `git.*`, `httpproxy.*`; Memcached allows
  probe-key set/delete, never `flush_all`)
- Docs sync: surface NTP in README/BASIC banner, ports table, site index,
  agents/llms briefs, SCORING, and `docs/udp/README.md` (guide already at
  `docs/strategies/ntp/`)
- NTP UDP engine on ports 123/1123: framing, mode/VN facade, originate echo,
  stratum facade, response clone, and corroboration-gated zeroed clock metrics /
  epoch-zero / stock refid (`docs/strategies/ntp/`; never monlist/mode-7)
- Memcached ASCII engine on ports 11211/21211 with protocol non-compliance
  detection: VERSION/stats framing, unknown-command ERROR fidelity, get-miss END,
  bitwise-identical canned stats, stock VERSION lures (corroboration-gated for
  generic), bare-verbosity flush-stub stand-in, noreply façade
  (`docs/MEMCACHED.md`)
- IPP/CUPS engine on ports 631/1631 with protocol non-compliance detection: CUPS
  root framing, stock Server header, unknown-path facade, DELETE method stub,
  `/printers` stub, open `/admin`, frozen Date, IPP Content-Type framing,
  ghost-printer `successful-ok`, request-id echo, bitwise-identical IPP replies,
  illegal operation-id façade, stock HTML body lure; TLS fallback when cleartext
  yields a TLS record layer (`docs/IPP.md`)
- DNS (UDP/53, lab 15353) RFC non-compliance engine under `probes/udp/`: header
  framing, txid echo, illegal OPCODE facade, question echo, RCODE stub on
  `.invalid`, response clone, corroboration-gated 0x20 case mismatch, EDNS OPT
  facade, stock TXT/SOA lure (`docs/strategies/dns/`)
- UDP probe scaffold: `UdpExchange` / `udp_exchange` / `udp_exchange_to` in
  `netutil` (peer port + RTT; `udp_transact` remains a back-compat wrapper),
  `probes/udp/` package with `UDPEngine` discovery merged into
  `PROBE_BY_PROTOCOL`, and `docs/udp/README.md` (DNS/NTP/TFTP shipped)
- Elasticsearch HTTP API engine on ports 9200/19200 with protocol non-compliance
  detection: root framing, stock cluster/version/tagline/uuid, missing-index 200,
  unknown-path root facade, DELETE/PUT/HEAD method stubs, `/_cluster/health` and
  `/_cat/health` shape facades, non-JSON Content-Type, `X-Elastic-Product` mismatch
  (`docs/ELASTICSEARCH.md`)

## [0.9.5] - 2026-09-09

### Changed

- Redis detection strengthened for OpenCanary / Beehive-class RESP stubs:
  - Dual random `AUTH` (both `+OK` required; fidelity **decisive**)
  - State: reconnect key persistence + `DBSIZE` coherence (`FLUSHALL` still omitted)
  - Split static indicators: `ping_stub`, `command_stub`, `info_frozen`, `help_client`,
    `core_missing`, `eval_stub`, `config_stub`, `auth_wall`, `echo_mismatch`,
    `incr_stub`, `type_stub`, `arity_facade`, `quit_zombie`
  - `--safe-mode` limited to `PING` speakership / `ping_stub`
- New probe guide `docs/REDIS.md`; scoring blurbs, README, site/FAQ/JSON-LD,
  `llms.txt` / `llms-full.txt` / `agents.md` / `sitemap.xml` synced
- Expanded Redis unit tests (compliant path, dual-auth gate, matcher edge cases)

## [0.9.0] - 2026-09-08

### Added

- SNMP (UDP/161, lab 1161/10161) RFC non-compliance engine: arbitrary community
  acceptance, request-id echo, invalid version facade, noSuch success on missing OID,
  BER/PDU framing, stock sysDescr lures, GetNext stub, wrong MIB ASN.1 types
  (`sysObjectID` / `sysUpTime`), OID-name echo failures, bitwise-identical canned
  replies (`docs/strategies/snmp/`)
- Docs/site sync for SNMP + MQTT: protocol table / FAQ / JSON-LD on `docs/index.html`,
  `llms.txt` / `llms-full.txt` / `sitemap.xml`, scoring strategy blurbs

### Fixed

- `ProbeTransportManager` rebinds its semaphore to the current event loop so successive
  `asyncio.run()` calls (and the test suite) no longer skip deep probes after the first audit

## [0.8.0] - 2026-09-07

### Added

- IMAP engine on ports 143/1143 (993/1993 → IMAPS via implicit TLS): greeting framing
  (`* OK` / `* PREAUTH` / `* BYE`), pre-auth SELECT state, unknown-command conformance,
  repeated synthetic LOGIN with LOGOUT cleanup, `imap.auth_failed_blanket` (identical
  credential-lure NO/BAD including CAPABILITY), and corroboration-gated
  `imap.stock_banner` for stock Exchange lure greetings (pairs with POP3 for
  qeeqbox/OpenCanary-class mail stacks)
- `docs/IMAP.md` probe guide (policy, indicators, PREAUTH/BYE/IMAPS, safe-mode)
- Lab IMAPS alias port `1993` (pairs with cleartext lab `1143`); STARTTLS on 143 out of scope
- MQTT 3.1.1 engine on ports 1883/11883 (8883 / lab 18883 → MQTTS via implicit TLS) with
  behavioral (non-signature) detection:
  - `mqtt.arbitrary_auth` (only when anonymous CONNECT was rejected)
  - `mqtt.preconnect_subscribe`, `mqtt.message_bus` (two-client canary),
    `mqtt.session_resume` (hollow `session_present`), `mqtt.keepalive_zombie`
  - conformance: CONNACK framing, `mqtt.protocol_facade` (MXTT),
    `mqtt.empty_clientid`, `mqtt.qos1_packet_id`, `mqtt.ping_stub`
- `docs/MQTT.md` probe guide (policy, indicators, safe-mode, spec refs)
- `proxy_transport.create_tls_connection` / `wrap_tls` for implicit-TLS protocol ports

### Fixed

- IMAP: PREAUTH greetings no longer false-trigger `imap.preauth_state`; PREAUTH path
  still samples LIST for Exchange-style auth-failed blankets
- IMAP: BYE greetings are valid rejects (not framing tells)
- IMAP: auth-failed blanket requires CAPABILITY lure text (not “authenticate first”)
- MQTT: `mqtt.arbitrary_auth` skips when anonymous CONNECT already succeeded
- MQTT: empty/timeout PINGREQ replies are skipped, not stub tells
- MQTT: SUBACK failure (`0x80`) skips bus/resume tells instead of treating as subscribed
- MQTT: message-bus / session-resume poll for canary delivery across the timeout window
- MQTT: `keepalive_zombie` only triggers on PINGRESP after expiry; non-PINGRESP is skipped
- TLS: `create_tls_connection` closes the TCP socket if the handshake fails

## [0.7.3] - 2026-09-03

CTI-aligned scoring redesign (roadmap items formerly labeled 0.7.1 / 0.7.2 / 0.8.0).

### Changed

- Verdict: never emit `Likely Real Host` when any unsuppressed indicator triggered;
  below Suspected with hits → `Inconclusive (Low-confidence anomalies detected)`
- Intra-category corroboration: first hit awards full category weight; each extra hit
  in the same category adds +7.5% (cap +15%)
- First-class `Indicator.fidelity` (`low` / `medium` / `high` / `decisive`) replaces the
  hardcoded `HIGH_SIGNAL_TELL_IDS` set; `high`/`decisive` awards the +15% high-signal bonus
  (`ssh.kex_facade`, `pop3.auth_failed_blanket` set to `high`)
- Targeted single-port audits (`-p`): report **Scoped/Normalized Honeyscore** alongside
  global Honeyscore; threat level uses `max(global, scoped)` when scoped applies

### Added

- JSON/console/SARIF fields: `scoped_score`, `score_breakdown.scoped`, indicator `fidelity`
- Verbose (`-v`) console: hit counts, intra-category bonuses, global + scoped formulas,
  fidelity column, effective score on single-port audits
- Docs/site/README/agents briefs updated for the v0.7.3 scoring model
- Shodan OSINT is opt-in: only scheduled when `--shodan-key` / `SHODAN_API_KEY` /
  `HONEYPOT_AUDITOR_INTEL_SHODAN_KEY` is set, or `--intel-provider shodan` is passed
  (no more empty “Finished shodan” step on plain `-p` audits)

## [0.7.0] - 2026-09-03

Thanks to [@fusiontechstrategies](https://github.com/fusiontechstrategies) (Jeffrey Friedler /
Fusion Technology Strategies) for the substantial contribution in
[#1](https://github.com/mziqudhd92/honeypot-auditor/pull/1), which this release builds on.

### Added

- Non-destructive POP3 engine on ports 110/1110: greeting framing, pre-auth state,
  unknown-command conformance, and repeated synthetic authentication
- Explicitly selected passive-intel providers through `honeypot_auditor.intel` entry points,
  with namespaced indicators, scoped keys, validation, and error redaction
- Machine-readable `score_breakdown`, JSON `schema_version`, indicator status/provenance,
  and stable SARIF fingerprints
- Security CI for Semgrep, Bandit, dependency auditing, and current/history secret scans;
  native Windows CI coverage
- Maintained mypy gate with a clean source-tree baseline
- Immutable commit pins for every third-party GitHub Actions dependency
- Offline POP3 replay fixture and passive-intel URL allowlist tests
- POP3 `pop3.auth_failed_blanket` (primary): identical auth-themed `-ERR` across distinct
  pre-auth commands including RFC 2449 `CAPA` (catches qeeqbox/Twisted POP3 skins)
- POP3 `pop3.stock_banner` (corroboration-gated): stock Exchange lure greeting fingerprint
- `pop3.auth_failed_blanket` is a high-signal tell (+15% bonus, same band as `ssh.kex_facade`)
  so a single-protocol POP3 lure clears Suspected instead of stalling at 20% / Likely Real
- Richer offline socket replays: TLS ServerHello, FTP Dionaea banner, and SSH Cowrie KEXINIT
  fixtures (plus `makefile` / `source_address` support in the replay harness)
- `deep.kexinit_rigid` when SSH KEXINIT matches Paramiko/Twisted trap templates
- `--passive-first-confirm` to run a safe-mode active verify after high passive score or
  `--osint-only` (handshake-only; does not enable deep/shell probes)
- Packaged `cdn_tls_profiles.json` merged into TLS CDN edge matching; lab capture helpers
  (`capture_tls_baseline`, `merge_tls_profile_entry`) and merge-safe
  `scripts/capture-tls-baseline.sh` (`--name`, `--cdn`, `--update-package`; default output
  under `.lab-tls-capture/`)
- `actionlint` CI job for workflows and the composite GitHub Action
- Offline `check-sig` signature fixtures under `tests/fixtures/signatures/`

### Fixed

- Windows startup failure when `os.geteuid` is unavailable
- Passive Shodan/provider work executing twice during progress-enabled host audits
- Silent broad exception handling across optional probes and connection cleanup
- Passive REST fallback now rejects non-HTTPS URLs and hosts outside the Shodan API allowlist
- Named `--intel-provider` plugins now run independently of Shodan / dual-stack IPv6 gating
- `--intel-key` warns on stderr; environment variables override argv keys when both are set
- POP3 `pop3.preauth_state` requires pre-auth **STAT** `+OK` (NOOP alone no longer triggers)
- POP3 response reading uses a buffered CRLF reader instead of per-byte `recv(1)`
- `--passive-first-confirm` now aligns `args` + `settings` and builds notes/report after job
  planning so JSON no longer claims `deep=True` for handshake-only verify passes
- `deep.kexinit_rigid` no longer double-fires when `deep.hassh` already covers the same KEX
- TLS capture target parsing accepts `[IPv6]:PORT`; actionlint CI verifies release checksums
- Signature evaluation no longer crashes when indicator evidence is a JSON number (e.g. SMTP
  reply code `"250"`)

### Changed

- Passive-intel category labeling now covers Shodan and selected providers while retaining the
  stable `shodan` category key for report compatibility
- JSON and SARIF outputs distinguish triggered, clear, skipped, and suppressed results
- SARIF export uses `report.triggered()` (excludes suppressed indicators); fingerprints are
  stable across multi-host runs
- Composite GitHub Action pins `actions/setup-python` to an immutable commit SHA
- README, GitHub Pages, `SECURITY.md`, and `scripts/sync-public-docs.sh` document
  `--passive-first-confirm` and the safer TLS baseline capture workflow

## [0.6.0] - 2026-09-02

### Added

- Clock-drift tell (`deep.clock_drift`): HTTP Date skew/frozen samples; optional SMB SystemTime hook
- HTTP invalid chunked length + SSH pre-KEXINIT FSM fuzz; SSH drop/reconnect continuity (`fsm.stateless_trap_behavior`)
- CLI `--jitter` fraction (alongside `--jitter-ms`); TLS wildcard SNI tell (`tls.wildcard_sni`)
- Concurrent load latency tell (`deep.latency_under_load`): parallel banner RTTs vs serial baseline
- `docs/SIGNATURES.md` TLS JA3S/JA4S section; nginx service in benchmark compose; Docker golden integration job
- HTTP framework 404+session tell (`http.framework_404_session`); probes common admin paths after empty `/`
- SARIF always emits a summary result when no indicators triggered (CI-friendly)
- Pre-auth `ssh.kex_facade` tell for password-gated Cowrie (OpenSSH banner + Twisted host-key/AEAD/MAC suite)
- Pre-auth `ssh.password_only` tell when OpenSSH banner advertises password auth without publickey
- Telnet Cowrie preamble tell (`IAC DO NAWS` + bare `login:`) on `telnet.banner` / `telnet.iac_negotiate`
- HTTP silent-accept / tarpit tell (`http.silent_accept`) when TCP connects but no HTTP bytes return
- HTTP-proxy silent-accept tell (`httpproxy.silent_accept`) for the same tarpit pattern on proxy ports
- SMB silent-accept tell (`smb.silent_accept`) when TCP/445 accepts but NETBIOS/SMB session times out
- Analyzer cotenancy tell when ≥2 ports hit silent-accept (`cotenancy.silent_accept_cluster`)
- High-signal bonus for `ssh.kex_facade` (+15%) so password-gated Cowrie alone reaches Suspected / medium confidence
- Lab-tour demo GIF (`docs/demo/honeypot-auditor-lab-tour-demo.gif`) covering three hosts with `-v` / `--deep` / silent-accept options

### Fixed

- Wheel/package data: ship `signatures/core/*.json` and packaged `data/*.json`; TLS/HTTP2 loaders use package-relative paths
- GitHub composite action: validate `target`/`preset` via env (no shell injection); install from checkout when present
- Plugin/signature load failures log warnings instead of silent no-ops
- SECURITY.md supported versions updated for 0.5.x / 0.6.x
- PyPI publish workflow with wheel package-data verification; golden CI packaging smoke + docs sync
- SARIF golden shape assertions; config barrel-export regression test
- `--preset deception-audit` crashed before probes (alias applied after port map); now normalizes first and enables `--deep`
- Deep probe job used the same 5s budget as single probes; dedicated deep timeout (≥90s) and non-empty `deep.error` detail
- Declarative `exact_bytes` with empty needle always matched; reject empty needles and remove broken `mysql_ssl.json` pack rule
- Confidence stayed `low` on Confirmed 100% due to Shodan/closed-port skips; ignore never-applicable skips; multi-user any-password → `high` / `SKIP_TARGET`
- Tactical coverage skip-ratio now uses the same never-applicable filter as confidence
- Never-applicable skip matcher no longer treats bare "filtered" (e.g. WAF content-filtered) as closed-port
- Any-password bonus no longer zeroes other category contributions in the scoreboard
- Safe-mode telnet passed strings into IAC matchers expecting bytes
- `http.dynamic_headers` detail always claimed "missing Date"; now reflects actual Date presence
- HTTP admin-path follow-ups after bare `/` 404 are bounded/logged and covered by tests
- SSH KEXINIT parser skipped the identification string so HASSH/Cowrie facade tells never fired
- MySQL seq-order tell only matched classic ER 1156; also match modern emulator `Expected seq(N) got seq(M)` replies
- `--ports` help clarifies it remaps inside the preset; `-p/--port` is required to limit scan scope
- SSH/Telnet identity scoring for canned `Command not handled` / `Internal error. Please try again later` refusals
- Per-probe job budget was equal to socket timeout, so silent-accept/tarpit faces raced the outer deadline; jobs now get `2×timeout+2s` headroom
- Confidence treated post-auth skips (`no session`) as coverage failures on password-gated hosts; those skips are never-applicable for confidence

### Changed

- Version 0.6.0; README and GitHub Pages use the lab-tour demo GIF as the primary live demo

## [0.5.0] - 2026-09-01

### Added

- Declarative signature engine (`signatures/loader.py`, `signatures/core/*.json`) and `check-sig` linter subcommand
- Entry-point plugin API (`plugins/api.py`) and SARIF export (`--format sarif`)
- `--preset deception-audit`, ranked `deception_leaks` in JSON, GitHub Action (`.github/action/action.yml`)
- Golden/replay CI (`.github/workflows/golden.yml`), `scripts/sync-public-docs.sh`, `docs/PLUGINS.md`
- Experimental LLM hallucination probes (`deep.llm_hallucination`) behind `--deep`

### Changed

- Version 0.5.0; README and GitHub Pages updated for v0.3.1–v0.5.0 CLI flags

## [0.4.1] - 2026-09-01

### Added

- HTTP/2 SETTINGS fingerprinting (`http2_fingerprint.py`, packaged `data/http2_settings_profiles.json`)
- `ProbeTransportManager` with `--max-concurrent`, `--jitter-ms`, `--seed`; blend profile TLS/UA mimesis
- Deep behavioral probes: state continuity (`fsm.stateless_trap_behavior`), shell entropy, mtime uniformity
- GHCR Docker image (`Dockerfile`, `.github/workflows/publish-ghcr.yml`)

## [0.4.0] - 2026-09-01

### Added

- Fixed ClientHello TLS fingerprinting wired into `probe_tls_stack` with JA3S/JA4S and packaged `data/tls_profiles.json`
- Raw KEXINIT hex in HASSH probe evidence; TCP SYN-ACK option order tell (`deep.tcp_synack_options`)
- `--passive-first`, `--osint-only`, `--dual-stack`; formal `tactical_action` matrix
- Offline socket replay harness (`tests/fixtures/replays/`, `pytest -m replay`)
- `scripts/capture-tls-baseline.sh` for lab TLS profile capture

## [0.3.1] - 2026-09-01

### Added

- HTTP header-order tell, wildcard Host, tiered proxy detection, Confidence metric
- `--safe-mode`, SOCKS5h proxy (`--proxy`), honeytoken redaction, Python SDK (`Auditor` class)
- `--output-nmap-exclude`, capabilities degradation pipeline, TLS stack rename/stability

## [0.3.0] - 2026-08-31

### Added

- Deny-all FSM tells aimed at Trapster-class stacks: FTP **command desert** (FEAT/PWD/PASV/NOOP → uniform `500 Unknown Command`), MySQL **CLIENT_SSL silent drop**, MSSQL **TLS close after ENCRYPT_NOT_SUP**, and a new **Postgres** probe (`SSLRequest → N` + cleartext-only + frozen `auth.c:326`).
- `-p` / `--port` is nmap-style: **only** the listed TCP ports are scanned (e.g. `-p 22` or `-p22` is SSH 22 only). Omit `-p` to use the `--preset` map. `--ports proto=N` still overrides a protocol on top of that.
- Basic Cowrie checks: SSH `exec_command` fails after any-password login (fake shell only) → **state non-persistence**; default hostname `svr04`/`nas3` and stock Debian MOTD even with a modern OpenSSH banner
- SSH/Telnet CTI playbook on the basic path: second random login, `whoami`/prompt vs lure account, honeyfs (`cowrie.txt`), bash arithmetic, and a `/tmp` canary that a new session cannot read
- Telnet pre-auth CTI: Cisco-class `User Access Verification` / Microsoft Telnet banners, canned `Wrong password.` rejects, and IAC WILL/DO option spray then `Username:` (scored even when any-password login fails)
- FTP class-level CTI: stock default `220 ProFTPD 1.2.10` (and other EOL 220s); canned 530; stock decoy login (`test` + empty/`test`); PASV IP that does not match the control connection; QUIT 550
- SMTP class-level CTI: AUTH with random credentials (any-password), greeting/EHLO identity that is loopback/localhost, and MAIL FROM accepted then RCPT 503 need-sender (envelope not stored)
- Protocol table and console use the same three **strategies** on every service: **arbitrary auth**, **state non-persistence**, **static signature** (`PROTOCOL_STRATEGIES` in config)
- Nmap `-sV`: unrecognized fingerprint on **any** protocol (data but no product match), `-sV` vs banner **family mismatch** (e.g. vsftpd vs ProFTPD 220), ambiguous EOL FTP (`vsftpd … or WU-FTPD`), and lure banners — **static signature**. Version-scans every open preset port (`tcpwrapped` ignored; confident OpenSSH/nginx/etc. stay clean).
- Redis class-level CTI: AUTH with random credentials (any-password); FLUSHALL that does not clear keys; COMMAND `+OK` / frozen INFO / HELP returning redis-cli text / missing ECHO or SELECT
- CLI `-v` / `--verbose`: strategy contributions, per-protocol matrix, indicator table, why-this-score, and run notes. Default console is the score panel only (JSON is always written).
- Sixteen first-class probes: Postgres joins SSH/Telnet/FTP/SMTP/HTTP/SMB/SIP/VNC/Redis/MySQL/Git/RDP/HTTP proxy/MSSQL/MongoDB. Class-level tells only. UDP-mute faces (NTP/TFTP/SIP-no-reply) are not scored as standalone detectors.
- MySQL drop-after-1045, RDP canned negotiation-failure, VNC canned Authentication failure, and MongoDB ping-unauthorized-after-hello are **state non-persistence** (deny-all is not scored as arbitrary auth).

### Fixed

- JSON export crash on `--deep` when SMTP EHLO evidence was raw bytes (`TypeError: Object of type bytes is not JSON serializable`)
- Redis probe no longer sends `FLUSHALL` (destructive on mis-targeted real instances); reconnect `GET` covers in-memory stubs and COMMAND/INFO tells cover flush stubs.
- SMB NTLM challenge capture serializes the impacket hook with a lock so parallel `smb:445` / `smb:1445` jobs do not race.
- Multi-user any-password scoring sets `category_hits` to 100% for `arbitrary_auth` so JSON matches the Honeyscore.

### Changed

- Honeyscore adds a **multi-protocol corroboration bonus**: +5% for each protocol lure beyond the **first** when basic tells already fire (max +35%), so deny-all buffets and Trapster-class FSM stacks score without Shodan or any-password.
- FTP command desert is scored as **state non-persistence** (shallow FSM), so it stacks with static banner tells instead of colliding in one category.
- `state_nonpersist` corroborates co-tenancy / protocol-buffet bonuses (deny-all FSM stacks).
- **Nmap is opt-in** (`-n` / `--with-nmap`); default audits skip the slow `-sV`/NSE phase. Replaces `--skip-nmap`.
- Default port map is **`both`**: IANA well-known ports **and** docker/lab aliases (SSH 22 and 2222, HTTP 80/443 and 8081, VNC 5900 and 5000, HTTP proxy 3128 and 8080, …) so Cowrie on 22 is not missed when the old default was only 2222.
- Telnet IAC: send unknown option 99 + AUTH/NAWS subnegotiation (blind WILL/DO or reset). Shell CTI adds `tty`, piped `grep|awk`, `/dev` nodes, DMI product.
- SMTP VRFY/EXPN/STARTTLS/ETRN monotone replies; `--deep` RSET during DATA. FTP PORT bounce to an unrelated address, SIZE after STOR, FEAT/REST. VNC security type 0 still yielding a 16-byte challenge.
- `--deep`: banner vs TCP TTL, TLS stock certificate CN, idle-accept burst, Telnet FSM, hypervisor/veth/`/dev` coherence.
- Basic probes are one module per protocol (`probes/ssh.py`, `telnet.py`, `http.py`, …) instead of `core.py` / `extended.py` grab-bags. Those two names still re-export the same `probe_*` functions.

## [0.2.2] - 2026-08-30

### Added

- **IPv4 CIDR subnet scans** via `--target 192.168.1.0/24` (max `/24`, 254 hosts)
- `--scan-concurrency` for parallel host audits (default 8); subnet JSON with summary + per-host reports
- **CLI help UX:** `-h`, `--help`, `/help`, `/?` aliases; Rich-styled help; compact figlet **H-AUDITOR** ANSI header on run and help
- BBS-style GitHub Pages site (`docs/`) with `llms.txt`, `llms-full.txt`, `agents.md`, SEO/AEO/GEO files
- Animated Cowrie/Dionaea demo GIFs in README and `docs/demo/`
- Dionaea detection: FTP PASV private IP, STOR non-persistence, SMB framing fallback, HTTP/nginx tells, co-tenancy threshold tuning

### Changed

- Dependencies: `pyfiglet`, `rich-argparse` (figlet header + colored help)
- README greets link [UHBS lab rats](https://uhbs.github.io/uhbs-standard/) and [CyberHalluciNet](https://cyberhallucinet.org/); LICENSE section links [MIT](LICENSE)

## [0.2.1] - 2026-08-26

### Fixed

- FTP persist verify/login parity, banner on reconnect failure
- `normalize_uname` whitespace crash, VNC single-session handshake, SMTP RCPT 250 detection
- Public-target authorization note recorded in JSON when `--confirm-authorized` is used

### Security

- Expanded `SECURITY.md` (data handling, deep mode, Shodan keys, nmap trust)

## [0.2.0] - 2026-08-26

### Fixed

- FTP persist verify now uses the same login/CWD paths as upload (incl. `/` and anonymous)
- FTP banner indicator preserved when reconnect/LIST fails
- `normalize_uname` no longer crashes on whitespace-only output
- VNC probe uses one TCP session for the full RFB handshake
- SMTP deep FSM detects RCPT 250 success without relying on exceptions

### Added

- **`--deep` mode:** shell semantics, OS coherence, HASSH/TCP stack, protocol FSM fuzz, co-tenancy, latency/egress probes
- Nmap service-detection parsing for Cowrie/Dionaea product names (replaces missing `ssh-honeypot` NSE on Nmap 7.x)
- FTP welcome-banner tells (e.g. DiskStation / Dionaea)
- PyPI publish workflow (Trusted Publishing) and `docs/PUBLISHING.md`
- Expanded test suite with mocked recon/probes and Cowrie Docker integration job in CI
- Coverage gate raised to 60% (local suite ~73% with 96 tests)
- Coverage best practices: branch coverage, HTML/XML reports, dedicated CI job + artifacts, Makefile targets

### Changed

- Default deep co-tenancy requires corroboration from another emulator tell
- Nmap scans only open ports, prioritizes telnet/ssh for `-sV`

## [0.1.0] - 2026-08-26

### Added

- Initial release: multi-protocol honeypot fingerprint CLI
- Shodan Honeyscore + tag lookup
- Optional Nmap NSE integration
- Probes: SSH, Telnet, SMB, FTP, HTTP, Redis, SMTP, VNC, SIP
- Weighted Honeyscore with Rich console + JSON export
- Port presets: `iana`, `docker-research`
- Public-IP authorization gate (`--confirm-authorized`)
