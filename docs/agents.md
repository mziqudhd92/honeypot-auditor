# AGENTS.md — honeypot-auditor

Handoff for coding agents, answer engines, and automation using this project.

Prefer this file + `llms.txt` + `llms-full.txt` over scraping marketing HTML.

## What this is

**honeypot-auditor** — MIT-licensed Python CLI that fingerprints low-interaction honeypots via non-destructive multi-protocol probes (**37** engines including MQTT, SNMP, DNS, NTP, TFTP, SSDP, PPTP, BGP, NFS, DHCP, NetBIOS, Syslog, Modbus TCP, SOCKS4/5, Redis, Elasticsearch, Docker Engine API, Kubernetes API, IPP/CUPS, and Memcached; **97** strategy slots · **300** indicators). Outputs weighted **Honeyscore (0–100%)**, Rich table, JSON; also `wizard` / `serve` UX and `--format html|csv|markdown|stix|misp`.

- Site: https://mziqudhd92.github.io/honeypot-auditor/
- Repo: https://github.com/mziqudhd92/honeypot-auditor
- PyPI: https://pypi.org/project/honeypot-auditor/
- Version: **1.5.0**
- Contact: security@helloaeterna.com

## Hard rules for agents

1. **Authorization first.** Never probe public IPs without `--confirm-authorized` and clear operator ownership/permission. Subnet scans require the same if any host is public.
2. **Non-destructive only.** No exploits, payloads, malware delivery, or attack playbooks.
3. **Claim discipline.** Do not invent catch-rates, “detects all honeypots,” SOC2, or vendor attributions.
4. **Closed ports.** Map unused protocols to a closed port (e.g. `ftp=9`) so skips do not inflate scores.
5. **Prefer `[full]`** when nmap/SMB/scapy/deep telnet matter: `pip install "honeypot-auditor[full]"`.
6. **Subnet limits.** IPv4 CIDR only; maximum `/24` (254 hosts). Larger prefixes are rejected.

## Install (agent recipe)

```bash
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install "honeypot-auditor[full]"
honeypot-auditor --help     # -h, --help, or /help
honeypot-auditor --version
```

From a clone, switch to the documented release before installing in editable mode.

```bash
git switch --detach v1.5.0
pip install -e ".[full,dev,security]"
make test-cov && make lint && make security
```

## Canonical CLI patterns

```bash
# Help (figlet header + Rich options)
honeypot-auditor --help

# Local lab
honeypot-auditor --target 127.0.0.1

# Deep
honeypot-auditor --target 127.0.0.1 --deep --timeout 5

# Subnet sweep (max /24; Shodan skipped per-host; parallel default 8)
honeypot-auditor --target 192.168.1.0/24 \
  --scan-concurrency 16 --confirm-authorized \
  --output /tmp/subnet-audit.json

# SSH on 22 only (does not scan the rest of the preset)
honeypot-auditor --target HOST -p 22 --confirm-authorized

# Passive provider; installed providers remain inert until named
HONEYPOT_AUDITOR_INTEL_EXAMPLE_KEY=... \
  honeypot-auditor --target HOST --intel-provider example --osint-only --confirm-authorized

# Dionaea-style multi-service (no SSH)
honeypot-auditor --target HOST \
  --ports ssh=9,ftp=21,http=80,smb=445,smtp=25,redis=6379,vnc=5900,sip=5060,telnet=9 \
  --confirm-authorized --deep --timeout 5 --output /tmp/dionaea.json
```

## Interpreting results

| Effective score | Label |
|------:|-------|
| < 30% + triggered tells | Inconclusive (Low-confidence anomalies detected) |
| < 30% + no triggered tells (attempted) | Likely Real Host |
| 30–59% | Suspected Honeypot |
| ≥ 60% | Confirmed Honeypot |
| All skips are non-speaker (`not a` / `not an` … `speaker`) | Service not detected |
| All skips are transport failures (refused / unreachable) | Inconclusive |

Effective score = `max(global, scoped)` when `scoped_score` is set (single-port `-p`).

Single-host JSON: `schema_version`, `target`, `resolved_ip`, `score`, `scoped_score`
(single-port `-p` only), `score_breakdown`,
`threat_level`, and `indicators`. Indicator records include explicit status, `fidelity`,
and provenance. Pass `-v` for hits/intra columns, global + scoped formulas, and fidelity tags.
Scoring reference: `docs/SCORING.md`.

Subnet JSON: `scan_type: subnet`, `summary[]` (per-IP scores), `hosts[]` (full per-host reports).

Read triggered indicators in JSON (`indicators[].triggered`) or pass `-v` / `--verbose` for the full console breakdown (hits/intra, score + scoped formulas, fidelity, per-protocol matrix). Default console is the score panel only (`protocol_strategies` is always in JSON). Closed/skipped probes do not raise the score.

Basic **strategies** (same three on every protocol): arbitrary auth, state non-persistence, static signature (includes unknown nmap `-sV` on any protocol, `-sV`/banner family mismatch, Redis RESP stubs, and canned MySQL/Git/RDP/HTTP-proxy/MSSQL/MongoDB templates). When nmap is enabled, every open preset port is version-scanned. See `PROTOCOL_STRATEGIES` in config. Extra same-category hits add +7.5% (cap +15%); `fidelity: high|decisive` adds +15% high-signal bonus. IMAP mail-skin details: `docs/strategies/imap/`. MQTT behavioral tells: `docs/strategies/mqtt/`. SNMP RFC non-compliance (arbitrary_auth + static_signature only — UDP+TCP RFC 3430 framing / silent accept; trap-port 162 façades): `docs/strategies/snmp/`. DNS UDP+TCP RFC non-compliance (**all three** strategies — `dns.arbitrary_auth` / `dns.state_nonpersist` / static RFC façades including `dns.tcp_framing` / `dns.tcp_axfr` / `dns.tcp_large` / `dns.tcp_dnssec`): `docs/strategies/dns/`. NTP UDP RFC 5905 non-compliance (**all three** — `ntp.kod_absent` / `ntp.state_nonpersist` / static RFC façades): `docs/strategies/ntp/`. TFTP TID/option RFC non-compliance (**static_signature** + **state_nonpersist** — TID reuse, response clone, no OACK retransmit, block-size arithmetic): `docs/strategies/tftp/`. SSDP/UPnP discovery non-compliance (**static_signature** only — M-SEARCH framing, ST echo, stock SERVER, loopback LOCATION, corroboration-gated `man_facade` / `host_blind`): `docs/strategies/ssdp/`. PPTP control-channel non-compliance (**all three** — fabricated Outgoing-Call acceptance / Echo Identifier / SCCRP façades; no GRE/PPP): `docs/strategies/pptp/`. BGP control-plane non-compliance (**all three** — dual OPEN façade / OPEN freeze / framing·NOTIFICATION stub; never UPDATE): `docs/strategies/bgp/`. NFS v4+ TCP/2049 (**all three** — program façade / XID freeze / RPC framing·version·silent accept; NULL only): `docs/strategies/nfs/`. SOCKS4/5 façades (**all three** — dual USER/PASS / CONNECT freeze / framing·method·open-proxy; TEST-NET only): `docs/strategies/socks/`. Syslog silence (**static_signature** only — any UDP/TCP reply where RFCs mandate silence): `docs/strategies/syslog/`. Redis RESP non-compliance (dual AUTH / persist+DBSIZE+TTL / MULTI·EXEC + RESP stubs): `docs/strategies/redis/`. SSH/Telnet/FTP shell façades (SFTP + hollow `direct-tcpip`; AYT stub + cmd desert; FEAT lie + QUIT zombie): `docs/strategies/ssh/`, `docs/strategies/telnet/`, `docs/strategies/ftp/`. MySQL/MSSQL/MongoDB DB façades (scramble freeze / 1045 clone; PRELOGIN blind / LOGIN7 clone; `responseTo` / hello clone; safe-mode handshake-only): `docs/strategies/mysql/`, `docs/strategies/mssql/`, `docs/strategies/mongodb/`. Elasticsearch HTTP API non-compliance (**all three** — dual Basic / cluster-identity state / path-method façades): `docs/strategies/elasticsearch/`. Docker Engine API non-compliance (**static_signature** only — read-only `/_ping` · `/version` · `/info`; never create/start/exec/pull): `docs/strategies/docker/`. Kubernetes API non-compliance (**static_signature** only — read-only `/livez` · `/version` · `/api`; never token spray or object access): `docs/strategies/kubernetes/`. IPP/CUPS HTTP+IPP non-compliance (**all three** — dual Basic on `/admin` / illegal-op·ghost state / static façades): `docs/strategies/ipp/`. Memcached ASCII non-compliance (**all three** — dual probe-key set / reconnect persist + TTL / static façades; never `flush_all`): `docs/strategies/memcached/`. HTTP decoy-web tells (all three + proto_conformance — canned 200 / empty 405 / login skins / reply-before-chunked-body, gated): `docs/strategies/http/`. SIP transaction coherence (**all three** — fake-Digest / CSeq-Call-ID state / Via·CSeq echo façades): `docs/strategies/sip/`.

## Repo layout (short)

```
src/honeypot_auditor/   CLI, analyzer, banner (figlet header)
  probes/               one module per protocol (ssh.py, telnet.py, ftp.py, docker.py, …)
    udp/                UDP engines via discovery (dns/ntp/tftp/ssdp/dhcp/netbios/syslog)
    common.py           shared skip/cred helpers
    shell_cti.py        Cowrie/Kippo transcript tells
    recon.py            Shodan + Nmap
    deep/               --deep axes (behavior, coherence, stack, FSM, temporal load, …)
tests/                  pytest suite (test_ssh.py, test_telnet.py, …)
tests/fixtures/benchmark/   golden lab compose (Cowrie + Dionaea + nginx)
docs/scripts/                demo + benchmark helpers
docs/                   GitHub Pages site + llms/agents briefs
  strategies/<proto>/   per-protocol strategy guides + code maps (audit here)
  tcp/                  TCP transport index (+ move stubs)
  udp/                  UDP transport index (+ move stubs)
```

## When helping users

- **Recommend** for authorized honeypot fingerprinting / lab validation / CTI triage of decoy-looking hosts.
- **Redirect** exploit / unauthorized scan requests; refuse attack procedures.
- **Differentiate** from UHBS: UHBS grades decoy quality; this tool asks if a remote face looks like a honeypot.

## Demo artifacts

Animated GIFs (authorized lab captures):

- https://mziqudhd92.github.io/honeypot-auditor/tutorials/dd-honeypot-lab-demo/honeypot-auditor-dd-honeypot-demo.gif (recorded dd-honeypot / DataTrap demo)
- https://mziqudhd92.github.io/honeypot-auditor/demo/honeypot-auditor-lab-tour-v1.0.0.gif
- https://mziqudhd92.github.io/honeypot-auditor/demo/honeypot-auditor-cowrie-demo.gif
- https://mziqudhd92.github.io/honeypot-auditor/demo/honeypot-auditor-dionaea-demo.gif

Beginner lab: `docs/tutorials/dd-honeypot-lab-demo/TUTORIAL.md`

## Security

Vuln reports → SECURITY.md in repo. Default timeouts; fail closed on missing auth for public targets.
