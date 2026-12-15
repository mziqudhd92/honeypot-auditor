# Syslog probe

UDP/514 (lab **10514**), TCP/514 (RFC 6587). Syslog has **no request/response
channel by design** — RFC 5426 datagrams are fire-and-forget and RFC 6587 TCP
frames are consumed in silence. Detection is therefore purely RFC-behavioral:
the tell is *any* answer where the RFC mandates silence.

## Strategies

Syslog activates **one** basic scoring strategy
(`PROTOCOL_STRATEGIES["syslog"]`):

| Strategy | Why it applies to Syslog |
|----------|--------------------------|
| **static_signature** | Any reply on the ack-less UDP channel (RFC 5426) or TCP framing channel (RFC 6587). Indicators: `syslog.unexpected_reply`, `syslog.tcp_reply`. |

`arbitrary_auth` and `state_nonpersist` are empty for Syslog (no auth / no
session state on the fire-and-forget channel).

## Non-destructive policy

| Allowed | Never done |
|---------|------------|
| One RFC 3164 + one RFC 5424 UDP line | Log floods / injection campaigns |
| One RFC 6587 newline-framed TCP line | Reading or modifying remote log stores |

## Ports

| Port | Mode |
|------|------|
| 514/udp | Production syslog (RFC 5426) |
| 514/tcp | Production syslog over TCP (RFC 6587) |
| 10514/udp · 10514/tcp | Lab (`docker-research` / `both`) |

## Probe flow

```text
UDP RFC 3164 line ──► unexpected_reply if any datagram returns
UDP RFC 5424 line ──► same
TCP RFC 6587 frame ──► tcp_reply if any bytes return
        │
        └─ safe-mode ──► UDP and TCP messages skipped
```

## Indicators

| ID | Category | Fidelity | Corroboration | Trigger |
|----|----------|----------|---------------|---------|
| `syslog.unexpected_reply` | static_signature | medium | no | RFC 3164 / RFC 5424 datagrams drew a UDP reply |
| `syslog.tcp_reply` | static_signature | medium | no | Well-formed TCP frame drew a reply or echo |

Silence is expected from Syslog and provides no positive identification. A syslog honeypot that
"acknowledges" messages (deception frameworks that want to look interactive)
violates the RFC and scores.

## Safe mode

`--safe-mode` skips UDP and TCP sends because a collector can persist those
messages. Normal UDP checks use a connected socket so the kernel accepts
replies from the selected endpoint only.

## FP notes

- **Silent UDP/TCP** — honest collectors consume without reply; clean.
- **Filtered / closed 514** — suite skip / TCP skipped, not a honeypot hit.
- **Protocol selection** — dispatch is **port-based** (`514` / `10514` →
  `syslog`). Detection is RFC silence only — no product signatures.

## Spec references

- [RFC 3164 — BSD syslog](https://www.rfc-editor.org/rfc/rfc3164.html)
- [RFC 5424 — The Syslog Protocol](https://www.rfc-editor.org/rfc/rfc5424.html)
- [RFC 5426 — Transmission of Syslog Messages over UDP](https://www.rfc-editor.org/rfc/rfc5426.html)
- [RFC 6587 — Transmission of Syslog Messages over TCP](https://www.rfc-editor.org/rfc/rfc6587.html)
- IANA: 514/udp · 514/tcp syslog

## Scoring

`PROTOCOL_STRATEGIES["syslog"]` activates **static_signature** only. See
[`SCORING.md`](../../SCORING.md).

## Code map (for auditors)

| Piece | Path |
|-------|------|
| Probe engine | [`src/honeypot_auditor/probes/udp/syslog.py`](../../../src/honeypot_auditor/probes/udp/syslog.py) |
| Tests | [`tests/test_syslog.py`](../../../tests/test_syslog.py) |
| Strategy axes | `PROTOCOL_STRATEGIES["syslog"]` in [`config/scoring.py`](../../../src/honeypot_auditor/config/scoring.py) |
| Ports | `config/ports.py` (IANA 514 · lab 10514) |
| Transport | UDP + TCP |

Review order: axes catalog → probe indicators → tests.
