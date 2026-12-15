# CLI reference

This reference covers [Honeypot Auditor 1.4.1](https://github.com/mziqudhd92/honeypot-auditor/releases/tag/v1.4.1).

The `honeypot-auditor` CLI provides the `wizard`, `serve`, and `check-sig` subcommands.

Inventory: **37** protocol engines · **97** strategy slots · **300** basic
indicators (including NFS v4+ on TCP/2049). Full matrix:
[README · Supported protocols](../README.md#--supported-protocols--ports--).

Authorization: any **public** target (single host or CIDR) requires
`--confirm-authorized`. Private/lab addresses do not.

## Flags

| Flag | Default | Notes |
|------|---------|-------|
| `--target` | (required for audit) | IP, hostname, or IPv4 CIDR (max `/24`) |
| `--output` | `honeypot-audit-<ip>.json` | Report path |
| `--format` | `json` | `json` · `sarif` · `html` · `csv` · `markdown` · `stix` · `misp` — see [EXPORTS.md](EXPORTS.md) |
| `--preset` | `both` | `both` · `iana` · `docker-research` · `deception-audit` (alias: both + deep) |
| `-p` / `--port` | (preset) | Scan **only** these TCP ports (nmap-style; repeatable or `22,2222`) |
| `--ports` | | Remap ports **inside** the preset (`ssh=2222,http=8081`); does not limit protocols |
| `--confirm-authorized` | off | Required for public IPs / public subnet hosts |
| `-n` / `--with-nmap` | off | Optional Nmap `-sV` / NSE phase |
| `-v` / `--verbose` | off | Strategy breakdown, matrix, indicator table, notes |
| `--deep` | off | Advanced axes — [DEEP.md](DEEP.md); disabled by `--safe-mode` |
| `--safe-mode` | off | Handshake-only probes; disables deep shell/path/auth |
| `--profile` | `audit` | `audit` · `blend` · `safe` |
| `--timeout` | `3.0` | Socket timeout (seconds) |
| `--scan-concurrency` | `8` | Parallel hosts for CIDR scans |
| `--max-concurrent` | `32` | Max concurrent socket probes |
| `--jitter` | | Random delay up to `FRACTION * timeout` before each probe |
| `--jitter-ms` | | Random delay range in ms (`50-500`) |
| `--seed` | | RNG seed for blend-profile TLS/UA rotation |
| `--proxy` | | SOCKS5 egress URL (prefer `socks5h://` for remote DNS). Hostname targets are refused unless `--proxy-allow-local-dns` |
| `--proxy-allow-local-dns` | off | Allow local DNS for hostname targets with `--proxy` (may leak the name to the local resolver) |
| `--shodan-key` | | Enable Shodan (`SHODAN_API_KEY` also works). Opt-in only |
| `--shodan-history` | off | Caped Shodan history → `shodan.sudden_buffet` (skips explicitly if no key) |
| `--intel-provider` | | Named passive-intel plugin (repeatable; explicit opt-in) |
| `--intel-key` | | Lab-only `NAME=KEY` (argv-visible). Prefer `HONEYPOT_AUDITOR_INTEL_<NAME>_KEY` |
| `--passive-first` | off | OSINT before active; may skip active when passive score is high |
| `--osint-only` | off | Passive only — no TCP/UDP protocol probes |
| `--passive-first-confirm` | off | After high passive / with `--osint-only`, run `--safe-mode` verify |
| `--dual-stack` | off | Resolve A+AAAA; compare IPv4 vs IPv6 |
| `--output-nmap-exclude` | | Append IP when **global** host Honeyscore ≥ 60 (single-host path only; scoped single-port scores and CIDR subnet scans do not write this file) |
| `--signature-pack` | | Declarative pack (`community` needs PyYAML) |
| `--version` | | Package version |

## Subcommands

```bash
honeypot-auditor wizard
honeypot-auditor serve [--port 8765]    # 127.0.0.1 only
honeypot-auditor check-sig path/to/pack.json
```

### Read RTSP or IRC sensor logs

```bash
honeypot-auditor sensor-log ./honeypot.log   # IoT Honeypot RTSP
honeypot-auditor sensor-log ./irc.jsonl      # qeeqbox IRC
```

Pass one native JSON Lines file and omit `--sensor` for these two formats.
Their records identify the listener but carry no sensor ID. The command reads
the file offline and prints JSON event counts. A single connection can produce
several events. [Example input and output](DECEPTION-AUDIT.md#rtsp-and-irc-example)

## Examples

```bash
# Lab loopback (no --confirm-authorized)
honeypot-auditor --target 127.0.0.1 -v --format html

# Authorized public decoy + deep
honeypot-auditor --target 203.0.113.10 --confirm-authorized --deep -v

# Passive-first with Shodan, then safe-mode confirm
export SHODAN_API_KEY=...
honeypot-auditor --target 203.0.113.10 --confirm-authorized \
  --passive-first --passive-first-confirm --shodan-history

# SOCKS egress (remote DNS)
honeypot-auditor --target 203.0.113.10 --confirm-authorized \
  --proxy socks5h://127.0.0.1:9050
```

## Related

- Port matrix: [README · Supported protocols](../README.md#--supported-protocols--ports--)
- Strategy guides: [strategies/](strategies/) · [NFS v4+](strategies/nfs/) · [SNMP](strategies/snmp/) · [BGP](strategies/bgp/) · [Syslog](strategies/syslog/)
- Scoring: [SCORING.md](SCORING.md)
