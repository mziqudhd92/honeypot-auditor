```
.______________________________________________________________________________.
|  :: H-AUDITOR :: v1.4.1 :: "DIALING IN... CARRIER DETECTED" ::                |
|------------------------------------------------------------------------------|
|  "warez? nah. headers. we trade banners, not bins."                          |
|  "if it answers any password, it ain't production — it's a lure."            |
|  "respect the sysop. probe only what you own. leave no STOR behind."         |
|______________________________________________________________________________|
```

[![PyPI](https://img.shields.io/pypi/v/honeypot-auditor?style=flat-square)](https://pypi.org/project/honeypot-auditor/)
[![Python](https://img.shields.io/pypi/pyversions/honeypot-auditor?style=flat-square)](https://pypi.org/project/honeypot-auditor/)
[![tests](https://github.com/mziqudhd92/honeypot-auditor/actions/workflows/test.yml/badge.svg)](https://github.com/mziqudhd92/honeypot-auditor/actions/workflows/test.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/mziqudhd92/honeypot-auditor/badge)](https://scorecard.dev/viewer/?uri=github.com/mziqudhd92/honeypot-auditor)
[![License: MIT](https://img.shields.io/badge/license-MIT-green?style=flat-square)](LICENSE)
[![Pages](https://img.shields.io/badge/site-BBS%20Pages-33ff66?style=flat-square&labelColor=050805)](https://mziqudhd92.github.io/honeypot-auditor/)

**Does This Look Like An Honeypot? (DTLLAH)** — Multi-protocol CLI that fingerprints whether a target IP behaves like an honeypot, implement different strategies to identify honeypots.

**Site (BBS / NFO):** https://mziqudhd92.github.io/honeypot-auditor/  
**Agents / AEO:** [llms.txt](https://mziqudhd92.github.io/honeypot-auditor/llms.txt) · [agents.md](https://mziqudhd92.github.io/honeypot-auditor/agents.md)

```
  ▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄
  █  >>> LIVE DEMO · v1.4.1 · DD-HONEYPOT · 5 SERVICES · -v / --deep <<<   █
  ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀
```

Follow the [lab tutorial](docs/tutorials/dd-honeypot-lab-demo/TUTORIAL.md) with Honeypot Auditor v1.4.1. The GIF shows the original v1.0.3 recording.

![dd-honeypot (DataTrap) demo for v1.4.1 (original v1.0.3 recording) — SSH, Telnet, MySQL, Redis, PostgreSQL](docs/tutorials/dd-honeypot-lab-demo/honeypot-auditor-dd-honeypot-demo.gif)
```
  "five DataTrap faces on loopback: map the ports, run -v, then --deep.
   Honeyscore 100% — Confirmed Honeypot. same fingerprinter, new decoy."
                        — dd-honeypot lab · v1.4.1 · authorized only
```

```
.------------------------------------------------------------------------------.
|  NFO · READ BEFORE YOU DIAL                                                  |
|------------------------------------------------------------------------------|
|  Authorized targets ONLY. Lab boxes. Decoys you own. Sensors you run.        |
|  Permission on paper (or in ticket).                                         |
|                                                                              |
|  Scanning random /16 because Shodan said "interesting" = YOU are the bait.   |
|                                                                              |
|  TYPE ...... Multi-Protocol Decoy Fingerprinter / Lab Util                   |
|  PLATFORM .. Linux · macOS · Windows (Python 3.11+)                          |
|  LICENSE ... MIT · spread the sauce · keep the copyright                     |
|  PYPI ...... pypi.org/project/honeypot-auditor                               |
|  REPO ...... github.com/mziqudhd92/honeypot-auditor                          |
'------------------------------------------------------------------------------'
```

## -=[ WHAT IS THIS ]=-

**Honeypot Auditor** — a CLI that asks one rude question:

> *Does this IP behave like a low-interaction honeypot, or like something
> that might actually bill someone for downtime?*

Passive intel ([Shodan Honeyscore](https://honeyscore.shodan.io/)) plus active,
**non-destructive** probes across the usual decoy faces. Outputs a weighted
**Honeyscore (0–100%)**, Rich console table, versioned JSON report.

**Docs hub:** [docs/README.md](docs/README.md) · [CLI](docs/CLI.md) · [Deep mode](docs/DEEP.md) · [Strategies](docs/strategies/) · [Scoring](docs/SCORING.md) · [Exports](docs/EXPORTS.md)

Quickstart Tutorials: [AWS Spot honeypot lab](docs/tutorials/aws-spot-honeypot-lab.md) · [Local web UI](docs/tutorials/web-ui.md) (`serve`, XP.css) · [Online UI and protocol guide](https://mziqudhd92.github.io/honeypot-auditor/#web-ui)

<p align="center">
  <img src="docs/tutorials/readme-web-ui-overview.png" alt="Honeypot Auditor local web UI (XP.css): New audit form, result panel, and IP-grouped SQLite history with a Confirmed Honeypot row expanded." width="920">
</p>

```
  "localhost UI · IP-grouped history · Open a saved audit for the full tell tree."
                        — honeypot-auditor serve · XP.css · 127.0.0.1 only
```

```
  [ BASIC ]  passive intel · Nmap NSE · 37 protocol engines (TCP + UDP) · up to 3 strategies each
  [ DEEP  ]  shell semantics · OS coherence · HASSH · TCP stack · FSM fuzz
             · co-tenancy buffet detect · latency · latency-under-load · egress bait
             (flag: --deep · more intrusive · same authorization rules)
```

```
  "elite? nah. just consistent timeouts and a honest --confirm-authorized."
```

---

## -=[ INSTALLATION ]=-

```
  ┌─ USERS · PyPI (public index — no pip config voodoo) ─────────────────────┐
  │  python3 -m venv .venv && source .venv/bin/activate   # recommended      │
  │  pip install honeypot-auditor                                            │
  │  pip install "honeypot-auditor[full]"    # + nmap impacket shodan scapy   │
  │  honeypot-auditor --version                                              │
  └──────────────────────────────────────────────────────────────────────────┘
```

| Install | Unlocks |
|---------|---------|
| `pip install honeypot-auditor` | Core probes (Paramiko + Requests + Rich + figlet header) |
| `pip install "honeypot-auditor[full]"` | + Nmap integration · SMB/Impacket · Shodan SDK · Scapy · deep telnet |

`SHODAN_API_KEY` or `--shodan-key` enables Shodan OSINT (opt-in — not queried otherwise). `[full]` only installs the client lib.
The Nmap executable is a separate trusted system installation.

Windows PowerShell uses `py -m venv .venv` followed by `.\.venv\Scripts\Activate.ps1`.
Raw-socket probes can require Npcap and an elevated terminal; unavailable capabilities are reported and skipped.

**First dial-in:**

```bash
honeypot-auditor --help          # -h, --help, or /help (BBS figlet header)
honeypot-auditor --target 127.0.0.1
```

```
  ┌─ DEVELOPERS · from source ───────────────────────────────────────────────┐
  │  git clone https://github.com/mziqudhd92/honeypot-auditor.git            │
  │  cd honeypot-auditor && git switch --detach v1.4.1                       │
  │  python3 -m venv .venv && source .venv/bin/activate                      │
  │  pip install -e ".[full,dev,security]"                                   │
  │  make test-cov && make lint && make security                             │
  └──────────────────────────────────────────────────────────────────────────┘
```

**No pip install** (git checkout — install minimal deps once):

```bash
pip install rich paramiko requests    # pyproject.toml is the single source of truth
python3 honeypot-auditor.py --help
python3 honeypot-auditor.py --target 127.0.0.1
```

`pyfiglet` / `rich-argparse` are optional for the script path (plain header + stdlib help if missing). Full probes need `pip install -e ".[full]"`.

Release maintainers → [docs/PUBLISHING.md](docs/PUBLISHING.md)

---

## -=[ QUICKSTART / COMMANDS ]=-

```bash
# local lab · default probes IANA + docker/lab ports (22 and 2222, 80 and 8081, …)
honeypot-auditor --target 127.0.0.1

# go deep · six extra detection axes · still no exploits
honeypot-auditor --target 127.0.0.1 --deep

# internet-facing target · need explicit ack + Shodan key if you want intel
honeypot-auditor --target 203.0.113.10 --confirm-authorized

# SSH 22 only (does not scan the rest of the preset)
honeypot-auditor --target 203.0.113.10 -p 22 --confirm-authorized

# subnet sweep · IPv4 CIDR up to /24 (254 hosts) · parallel by default
honeypot-auditor --target 192.168.1.0/24 --scan-concurrency 16 \
  --confirm-authorized
# subnet JSON → honeypot-audit-subnet-192.168.1.0_24.json (summary + per-host reports)

# interactive wizard · step-by-step target/preset/depth, Rich tables, saves to SQLite
honeypot-auditor wizard

# local web UI (XP.css) · binds 127.0.0.1 ONLY · every audit saved to SQLite
honeypot-auditor serve            # → http://127.0.0.1:8337
honeypot-auditor serve --port 9000
```

To check activity on your own RTSP or IRC decoy, run
`honeypot-auditor sensor-log ./events.jsonl` on the sensor’s JSON Lines export.
It reports event counts for IoT Honeypot’s RTSP listener and qeeqbox’s IRC listener.
[Supported log formats and example output](docs/DECEPTION-AUDIT.md#rtsp-and-irc-example)

Both wizard and web UI persist every finished audit to a local SQLite database
(`~/.honeypot-auditor/audits.db`, override with `HONEYPOT_AUDITOR_DB`). The web
UI never listens on a public interface: the server binds `127.0.0.1`, rejects
non-local `Host` headers (DNS-rebinding guard) and foreign `Origin`/`Referer`
on POSTs (CSRF guard), and renders all report data without HTML injection. The
stylesheet is the vendored [XP.css](https://github.com/botoxparty/XP.css) (MIT).

<p align="center">
  <img src="docs/tutorials/readme-web-ui-result.png" alt="Honeypot Auditor stored-audit detail: Audit #3 Confirmed Honeypot at 100%, JSON/HTML/CSV/MD downloads, and ssh.kex_facade Cowrie tell expanded." width="920">
</p>

```
  "Audit #3 · 100% · Cowrie KEX facade in the tell tree — download JSON/HTML/CSV/MD."
                        — same SQLite row the wizard writes
```

---

## -=[ STRATEGIES ]=-

Honeyscore adds triggered **category weights**. **Different categories stack**
(e.g. static 20% + state 25% = 45%). Extra hits **inside the same category** add
**+7.5%** each (cap **+15%**). High-fidelity tells (`fidelity: high|decisive`, e.g.
`ssh.kex_facade`, `pop3.auth_failed_blanket`) award a **+15%** high-signal bonus.

**Multi-protocol corroboration** — when basic tells fire on more than one protocol, each
protocol beyond the first adds **+5%**, capped at **+35%**. Example: telnet static + ftp
state → 20 + 25 + 5 = **50% Suspected**. Deny-all buffets with ≥5 protocol lures can also
trigger **co-tenancy** (15%) once another tell corroborates.

**Scoped Honeyscore (`-p`)** — on a **single-port** audit, a normalized score is reported
alongside the global score:
`scoped = (category_total + bonuses) / (in-scope weights × 100) × 100`.
Threat level uses `max(global, scoped)`. Fired tells below 30% never read as
**Likely Real Host** — they surface as **Inconclusive (Low-confidence anomalies detected)**.

Pass `-v` / `--verbose` for the full calculation: hit counts, intra-category bonuses,
score/scoped formulas, fidelity, and the per-protocol matrix. See [`docs/SCORING.md`](docs/SCORING.md).

```
  ╭──────────────────────────┬────────╮
  │ CATEGORY                 │ WEIGHT │
  ├──────────────────────────┼────────┤
  │ Passive intel            │  25%   │
  │ Arbitrary auth           │  30%   │
  │ State non-persistence    │  25%   │
  │ Static signature         │  20%   │
  │ Co-tenancy               │  15%   │
  ╰──────────────────────────┴────────╯

  INTRA-CATEGORY: +7.5% per extra hit in the same category (cap +15%)
  HIGH-SIGNAL:    +15% when any triggered indicator has fidelity high|decisive
  CORROBORATION:  +5% per extra protocol with a basic-strategy hit (max +35%)

  --deep ADDS (on top of basic):
  ┌──────────────────────────┬────────┐
  │ behavior                 │  18%   │
  │ coherence                │  15%   │
  │ stack_fingerprint        │  12%   │
  │ proto_conformance        │  12%   │
  │ temporal                 │  10%   │
  └──────────────────────────┴────────┘

  VERDICT BANDS (effective = max(global, scoped) when scoped applies):
    [##########----------]  < 30% + hits   INCONCLUSIVE (anomalies)
    [##########----------]  < 30% + clean  LIKELY REAL HOST
    [################----]  30-59%         SUSPECTED HONEYPOT
    [####################]  >= 60%         CONFIRMED HONEYPOT
```

The protocol table’s **Strategies** column counts active basic axes per face (up to
**3**; **97** slots total). **Indicators** is the number of scored tells in that
engine (**300** basic protocol tells; `--deep` adds 27 `deep.*` — see [`docs/DEEP.md`](docs/DEEP.md)). Shodan and co-tenancy are host-level. Co-tenancy will not
fire alone on multi-lure research stacks.

---

## -=[ CLI FLAGS ]=-

```
  -h, --help, /help          show options (figlet H-AUDITOR header + Rich help)
  --version                  print version and exit
  --target HOST              IP, hostname, or IPv4 CIDR (max /24)
  --scan-concurrency N       parallel hosts for CIDR scans (default 8; Shodan skipped)
  --preset both              IANA + lab ports (default: SSH 22 and 2222, …)
  --preset iana              well-known ports only (22, 80, 445, …)
  --preset docker-research   lab ports only (2222, 8081, 1445, …)
  -p, --port 22              only these TCP ports (nmap-style; 22,2222 or -p 22 -p 80)
  --ports ssh=2222,http=8081 per-protocol override (map unused protos to =9)
  --shodan-key KEY           enable Shodan (or env SHODAN_API_KEY); opt-in only
  --intel-provider NAME      opt in to a named passive-intel plugin (repeatable)
  --intel-key NAME=KEY       provider key; prefer HONEYPOT_AUDITOR_INTEL_<NAME>_KEY
  --output report.json       JSON path (subnet default: honeypot-audit-subnet-<cidr>.json)
  --confirm-authorized       REQUIRED if any scanned IP is public (hostnames that
                             resolve to private/LAN space scan without it — see SECURITY.md)
  -v, --verbose              score formula, hits/intra, scoped math, matrix, indicators
  -n, --with-nmap            run Nmap -sV / NSE phase (slow; off by default)
  --deep                     advanced six-axis probes
  --safe-mode                handshake-only; disables deep shell/path probes
  --profile audit|blend       probe profile (default audit; blend=mimesis OPSEC)
  --proxy socks5h://host:port  SOCKS5 egress (remote DNS enforced)
  --passive-first            passive intel before active; skip active when score high
  --osint-only               passive intel only — no TCP probes
  --passive-first-confirm    after high passive / osint-only, run safe-mode active verify
  --dual-stack               resolve A+AAAA and compare IPv4 vs IPv6
  --jitter 0.3               fraction of timeout as max random delay (authorized OPSEC)
  --jitter-ms 50-500         random delay range in ms before each probe (authorized OPSEC)
  --max-concurrent 32        global socket concurrency budget
  --seed N                   RNG seed for blend profile
  --preset deception-audit   blue-team QA preset (both ports + --deep)
  --format json|sarif|html|csv|markdown  report format (default json; markdown → .md)
  --output-nmap-exclude path append IP when Honeyscore >= 60
  check-sig PATH             validate declarative signature pack offline
  sensor-log PATH            count protocol events in local honeypot logs
  --timeout SECS             socket timeout (default 3)
```

---

## -=[ SUPPORTED PROTOCOLS / PORTS ]=-

| Protocol | Transport | Default ports (iana · lab) | Strategies | Indicators | Guide |
|----------|-----------|---------------------------|:----------:|:----------:|-------|
| SSH | TCP | 22 · 2222 | 3 | 10 | [SSH](docs/strategies/ssh/) |
| Telnet | TCP | 23 · 2323 | 3 | 9 | [TELNET](docs/strategies/telnet/) |
| FTP | TCP | 21 · 2121 | 3 | 8 | [FTP](docs/strategies/ftp/) |
| SMTP | TCP | 25 · 2525 | 3 | 7 | [SMTP](docs/strategies/smtp/) |
| POP3 | TCP | 110 · 1110 | 3 | 9 | [POP3](docs/strategies/pop3/) |
| IMAP | TCP | 143 · 1143 | 3 | 6 | [IMAP](docs/strategies/imap/) |
| HTTP | TCP | 80 / 443 · 8081 | 3 | 12 | [HTTP](docs/strategies/http/) |
| HTTP proxy | TCP | 3128 · 8080 | 3 | 4 | [HTTPPROXY](docs/strategies/httpproxy/) |
| SMB | TCP | 445 · 1445 | 3 | 7 | [SMB](docs/strategies/smb/) |
| Redis | TCP | 6379 · 6379 | 3 | 18 | [REDIS](docs/strategies/redis/) |
| MQTT | TCP | 1883 · 11883 | 3 | 10 | [MQTT](docs/strategies/mqtt/) |
| MySQL | TCP | 3306 · 3306 | 2 | 7 | [MYSQL](docs/strategies/mysql/) |
| Postgres | TCP | 5432 · 5432 | 2 | 2 | [POSTGRES](docs/strategies/postgres/) |
| MSSQL | TCP | 1433 · 1433 | 2 | 6 | [MSSQL](docs/strategies/mssql/) |
| MongoDB | TCP | 27017 · 27017 | 2 | 5 | [MONGODB](docs/strategies/mongodb/) |
| VNC | TCP | 5900 · 5000 | 2 | 3 | [VNC](docs/strategies/vnc/) |
| RDP | TCP | 3389 · 3389 | 2 | 2 | [RDP](docs/strategies/rdp/) |
| Git | TCP | 9418 · 9418 | 3 | 3 | [GIT](docs/strategies/git/) |
| Elasticsearch | TCP | 9200 · 19200 | 3 | 12 | [ELASTICSEARCH](docs/strategies/elasticsearch/) |
| Docker | TCP | 2375 · 12375 | 3 | 10 | [DOCKER](docs/strategies/docker/) |
| Kubernetes | TCP | 6443 · 16443 | 3 | 10 | [KUBERNETES](docs/strategies/kubernetes/) |
| IPP / CUPS | TCP | 631 · 1631 | 3 | 15 | [IPP](docs/strategies/ipp/) |
| Memcached | TCP | 11211 · 21211 | 3 | 13 | [MEMCACHED](docs/strategies/memcached/) |
| SIP | UDP→TCP | 5060 · 5060 | 3 | 5 | [SIP](docs/strategies/sip/) |
| PPTP | TCP | 1723 · 11723 | 3 | 5 | [PPTP](docs/strategies/pptp/) |
| BGP | TCP | 179 · 1179 | 3 | 6 | [BGP](docs/strategies/bgp/) |
| NFS | TCP | 2049 · 12049 | 3 | 6 | [NFS](docs/strategies/nfs/) |
| SNMP | UDP+TCP | 161 · 1161 · 162 · 1162 | 2 | 14 | [SNMP](docs/strategies/snmp/) |
| DNS | UDP+TCP | 53 · 15353 | 3 | 16 | [DNS](docs/strategies/dns/) |
| NTP | UDP | 123 · 1123 | 3 | 11 | [NTP](docs/strategies/ntp/) |
| TFTP | UDP | 69 · 1069 | 2 | 12 | [TFTP](docs/strategies/tftp/) |
| SSDP | UDP | 1900 · 11900 | 1 | 13 | [SSDP](docs/strategies/ssdp/) |
| DHCP | UDP | 67 · 1067 | 2 | 3 | [DHCP](docs/strategies/dhcp/) |
| NetBIOS | UDP+TCP | 137,139 · 1139 | 3 | 5 | [NetBIOS](docs/strategies/netbios/) |
| Syslog | UDP+TCP | 514 · 10514 | 1 | 2 | [Syslog](docs/strategies/syslog/) |
| Modbus TCP | TCP | 502 · 1502 | 2 | 5 | [MODBUS](docs/strategies/modbus/) |
| SOCKS4/5 | TCP | 1080 · 11080 | 3 | 7 | [SOCKS](docs/strategies/socks/) |

Implicit-TLS faces reuse their cleartext engines over TLS: **IMAPS** 993 · 1993
(imap) and **POP3S** 995 · 1995 (pop3, incl. the pre-TLS plaintext-banner tell).
**NFS (v4+)** on TCP/2049, **SNMP over TCP** (RFC 3430; trap faces 162/1162), and **BGP** are new in this
release (**SOCKS4/5**, **DHCP**, **NetBIOS**, **Syslog**, and **Modbus TCP**
shipped earlier; SNMP-over-UDP / DNS / NTP / TFTP / SSDP before that).

See [`docs/strategies/`](docs/strategies/) for per-protocol strategy guides and
[`docs/SCORING.md`](docs/SCORING.md) for fidelity / corroboration. Recent
expansions: MSSQL / MongoDB / MySQL / Redis / SSDP / SSH / Telnet / FTP — two
additional tells each; SMTP (`rset_envelope`, `starttls_lie`) and POP3
(`preauth_uidl`, `command_case`, `pre_tls_banner`); plus report formats
`--format html|csv|markdown` and wizard/web-UI export downloads. Per-protocol
guides under [`docs/strategies/`](docs/strategies/) (transport notes:
[`docs/tcp/`](docs/tcp/), [`docs/udp/`](docs/udp/)).

---

## -=[ NOT THE SAME AS UHBS ]=-

This tool asks: **"Is that IP a honeypot?"** (attacker / CTI view)

[UHBS](https://github.com/uhbs/uhbs-standard) asks: **"How good is your decoy?"**
(builder / lab UHQS grade · Modules A–F · 37 protocols)

Same neighborhood. Different door. Use both if you build deception for a living.
Use this one if you just need a fast external fingerprint.

---

## -=[ GREETS / SHOUTS ]=-

<pre>
  Proper respect to:
    Cowrie · Dionaea · Conpot · the old Kippo crew
    <a href="https://uhbs.github.io/uhbs-standard/">UHBS lab rats</a> · <a href="https://cyberhallucinet.org/">CyberHalluciNet</a> purple-team night shift
    Shodan · Salesforce HASSH · everyone who ever typed USER anonymous
    BBS sysops who ran 9600 baud file areas for "utilz"
    and the three people who still read NFO files in 2026
    <a href="https://github.com/fusiontechstrategies">@fusiontechstrategies</a> — POP3, intel plugins, scoring/SARIF, Windows+security CI (v0.7.0)

  NO GREETS TO:
    script kiddies scanning /0
    vendors who call Cowrie "AI-powered threat intelligence"
    anyone who STORs malware on decoys then writes a LinkedIn post about it
</pre>

```
  "greetz to the elite · no greetz to the lame · hang up clean."
```

---

## -=[ RESPONSIBLE USE ]=-

Defensive research. Authorized testing. Lab sandboxes. Your sensors. Your tickets.

Do **not** point this at infrastructure you don't own or haven't been cleared to test.

Vuln reports → [SECURITY.md](SECURITY.md)

---

## -=[ LICENSE ]=-

<pre>
  <a href="LICENSE">MIT</a> · do what you want · keep the copyright · no warranty
  see <a href="LICENSE">LICENSE</a> for the lawyer-safe version (boring but binding)
</pre>

```
.------------------------------------------------------------------------------.
|  h0n3yp0t 4ud1t0r · v1.4.1 · spread headers not malware · EOF · NO CARRIER   |
'------------------------------------------------------------------------------'
```
