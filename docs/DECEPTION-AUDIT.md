# Deception audit workflow

Blue/purple team guide for validating deception deployments before attackers find leaks.

## Quick start

```bash
honeypot-auditor --target YOUR_DECOY --preset deception-audit --deep -v \
  --confirm-authorized
```

## Identify protocols from sensor logs

To check which services on your own decoy have recorded activity, run
`sensor-log` against its native UTF-8 JSON Lines export. The command reads
one file locally. It works with nonstandard ports because it uses the
protocol metadata recorded by the sensor.

```bash
honeypot-auditor sensor-log /var/log/opencanary.log --sensor lab-west
honeypot-auditor sensor-log ./cowrie.json
```

| Log source | Evidence counted |
| --- | --- |
| Cowrie | Each `cowrie.session.connect` with a sensor name, session ID, and explicit SSH or Telnet protocol counts once per record. [Cowrie event reference](https://docs.cowrie.org/en/stable/OUTPUT.html) |
| OpenCanary | Recognized service event IDs identify observed protocol activity, including FTP, HTTP, SSH, SMB, Telnet, HTTP proxy, MySQL, MSSQL, TFTP, NTP, VNC, SNMP, RDP, SIP, Git, Redis, and MongoDB. Generic TCP, port-scan and custom events are ignored. [OpenCanary event definitions](https://github.com/thinkst/opencanary/blob/master/opencanary/logger.py) |

The optional `--sensor` selects one exact Cowrie `sensor` or OpenCanary
`node_id` from a combined log. The JSON output contains product, protocol
and event counts, plus `ignored_records` for unrecognized or filtered records.
A connection can generate several OpenCanary events. Repeated input records
are counted each time. An empty observation list means the file contained
no matching service records. It gives no verdict about an unobserved host.

Use logs from a trusted sensor or collector. The command recognizes event
schemas and relies on the operator for provenance. It omits addresses, session
IDs, credentials and event payloads from its output. A malformed record or a
line over 1 MiB stops processing with exit code 2 and a line number. A valid
file returns 0, including when it has no matches.

## Honeyscore vs Confidence

- **Honeyscore (0–100%)**: weighted indicator sum — same engine as CTI use.
- **Confidence (low/medium/high)**: audit breadth — how many protocols and categories contributed.

## Output fields

- `deception_leaks`: ranked remediation list for blue teams
- `proxy_detected` / `proxy_context`: edge proxy awareness
- `suppressed`: edge tells masked by CDN (still listed for visibility)

## Temporal realism (deep)

Low-interaction decoys often answer every client in the same few milliseconds.
With `--deep`, the auditor checks:

1. **Serial** uniformity (`deep.latency`)
2. **Concurrent load** (`deep.latency_under_load`) — several parallel banner RTTs;
   traps that stay fast and flat (no stretch vs baseline) score as a temporal leak

Remediation: add connection limits / scheduling jitter so RTTs vary under parallel clients.

## Preset: deception-audit

Enables deep probes, verbose output, and deception-focused port map. Pair with `--signature-pack community` only after reviewing pack contents.

See [SCORING.md](SCORING.md) for weight tables.
