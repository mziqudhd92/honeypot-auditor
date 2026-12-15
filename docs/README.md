# Documentation

Documentation for **Honeypot Auditor 1.4.1**. [Release notes and downloads](https://github.com/mziqudhd92/honeypot-auditor/releases/tag/v1.4.1)

## Quick links

| Audience | Start |
|----------|--------|
| End users / operators | [README](../README.md) · [CLI reference](CLI.md) · [Tutorials](tutorials/) |
| Protocol auditors / reviewers | [Strategies index](strategies/) · [Scoring](SCORING.md) · [Deep mode](DEEP.md) |
| CTI / exporters | [Exports](EXPORTS.md) · [Signatures](SIGNATURES.md) |
| Plugin authors | [Plugins](PLUGINS.md) |
| Blue / purple teams | [Deception audit](DECEPTION-AUDIT.md) |
| Maintainers | [Publishing](PUBLISHING.md) · [Contributing](../CONTRIBUTING.md) · [Security](../SECURITY.md) |
| Agents / AEO | [agents.md](agents.md) · [llms.txt](llms.txt) · [llms-full.txt](llms-full.txt) |

Site: https://mziqudhd92.github.io/honeypot-auditor/

## Inventory (kept in sync with code)

| Metric | Value | Source of truth |
|--------|------:|-----------------|
| Protocol engines | **37** | `PROBE_BY_PROTOCOL` / `PROTOCOL_STRATEGIES` |
| Active strategy axes | **97** | Non-empty strings in `PROTOCOL_STRATEGIES` |
| Basic scored indicators | **300** | Engine table **298** + 2 C2 HTTP tells ([`strategies/`](strategies/), [`c2-decoy/`](strategies/c2-decoy/)) |
| Deep-mode indicators | **27** `deep.*` | [`DEEP.md`](DEEP.md) / `probes/deep/` (+ related `tls.*`) |
| Report formats | `json` · `sarif` · `html` · `csv` · `markdown` · `stix` · `misp` | `--format` / [`EXPORTS.md`](EXPORTS.md) |

Basic **298** counts protocol-engine tells only. Passive intel (`shodan.*`,
`intel.*`), Nmap (`nmap.nse`), corroboration bonuses, and `--deep` indicators
are **additional** and documented under [SCORING](SCORING.md) / [DEEP](DEEP.md).

## Layout

```text
docs/
  README.md           # this hub
  CLI.md              # flags + subcommands
  DEEP.md             # --deep axes + indicator IDs
  SCORING.md          # weights, fidelity, selected protocol notes
  EXPORTS.md          # report formats (incl. STIX/MISP)
  PLUGINS.md          # signatures + entry-point probes/intel
  SIGNATURES.md       # declarative packs + TLS/edge tells
  DECEPTION-AUDIT.md  # blue-team workflow
  STRATEGIES.md       # narrative overview (points at strategies/)
  strategies/<proto>/ # one guide per protocol engine
  tcp/  udp/          # transport indexes + move stubs
  tutorials/          # labs and web UI
  demo/               # asciinema / screenshots
```

## Doc ↔ code contract

- Every key in `PROBE_BY_PROTOCOL` has a folder under [`strategies/`](strategies/).
- Ports and axis blurbs live in `config/ports.py` and `config/scoring.py` — guides
  must match those, not invent ports.
- Features that are **file-export only** (STIX/MISP) must say so (no TAXII/live sync).
- Features that are **never done** (DoH/DoT, real-zone AXFR dumps, SOCKS payload
  tunneling) belong in the protocol non-destructive policy table — not in the
  supported-feature list.
- When adding a protocol: strategy guide + tests + README/strategies index +
  CHANGELOG Unreleased + this inventory table.

## Subcommands (not flags)

| Command | Role |
|---------|------|
| `honeypot-auditor` | Main audit CLI ([CLI.md](CLI.md)) |
| `honeypot-auditor wizard` | Interactive TUI (same SQLite store as `serve`) |
| `honeypot-auditor serve [--port N]` | Local web UI on `127.0.0.1` only |
| `honeypot-auditor check-sig PATH…` | Offline signature-pack validation |
| `honeypot-auditor sensor-log PATH` | Count protocol activity in local sensor logs. [RTSP and IRC example](DECEPTION-AUDIT.md#rtsp-and-irc-example) |
