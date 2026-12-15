# BGP probe

Honeypot-auditor’s BGP engine speaks **RFC 4271** on **TCP/179** (lab **1179**).
It never sends **UPDATE**, never injects or withdraws routes, and never
targets production ASNs.

It targets canned BGP façades: broken framing, wrong OPEN version / stock lure
tokens, dual OPEN acceptance for any peer AS, frozen OPEN bodies across
reconnects, and malformed messages answered with OPEN/KEEPALIVE instead of
NOTIFICATION.

## Strategies

BGP activates **all three** basic scoring strategies
(`PROTOCOL_STRATEGIES["bgp"]`):

| Strategy | Why it applies to BGP |
|----------|------------------------|
| **arbitrary_auth** | Dual entropy-varied OPEN (distinct AS + TEST-NET BGP Identifier) both answered with peer OPEN. Indicator: `bgp.open_facade` (gated). |
| **state_nonpersist** | Bitwise-identical peer OPEN bodies across reconnects. Folded into `open_facade` when dual OPEN already fired. Indicator: `bgp.open_freeze`. |
| **static_signature** | Framing · version ≠ 4 / stock lure · malformed length → OPEN/KEEPALIVE · silent TCP accept. |

## Non-destructive policy

| Allowed | Never done |
|---------|------------|
| OPEN (AS 64512/64513, BGP-ID `192.0.2.1` / `192.0.2.2`) | UPDATE / route injection / withdraw |
| KEEPALIVE | TCP-MD5 key guessing as an exploit |
| Malformed length probe (expect NOTIFICATION) | Multi-hop traffic / RIB dumps |
| Dual reconnect OPEN | Leaving ESTABLISHED to exchange routes |

## Ports

| Port | Mode |
|------|------|
| 179 | Production BGP |
| 1179 | Lab BGP |

## Probe flow

```text
OPEN (AS 64512, BGP-ID 192.0.2.1) ──► framing / silent_accept / version_facade
        │
        ├─ safe-mode ──► framing only
        │
        ├─ KEEPALIVE
        ├─ malformed length ──► NOTIFICATION expected (else notification_stub)
        │
        └─ reconnect OPEN (AS 64513, BGP-ID 192.0.2.2)
                both peer OPEN → open_facade (gated)
                identical OPEN body → open_freeze (or folded)
```

## Indicators

| ID | Category | Fidelity | Corroboration | Trigger |
|----|----------|----------|---------------|---------|
| `bgp.framing` | static_signature | high | no | Reply is not a valid BGP message stream. |
| `bgp.version_facade` | static_signature | high / medium | stock-only **yes** | OPEN version ≠ 4, or stock honeypot lure token. |
| `bgp.open_facade` | arbitrary_auth | medium | **yes** (gated) | Dual distinct OPEN peers both answered with peer OPEN. |
| `bgp.open_freeze` | state_nonpersist | high when hit | no | Identical peer OPEN bodies across reconnects (folded when dual OPEN already scored). |
| `bgp.notification_stub` | static_signature | high | no | Malformed length answered with OPEN/KEEPALIVE instead of NOTIFICATION. |
| `bgp.silent_accept` | static_signature | high | no | TCP accept; OPEN sent; no bytes before timeout. |

Incomplete OPEN replies or inconsistent OPEN option lengths leave the baseline
inconclusive. The decoder accepts both RFC 4271 and RFC 9072 option lengths.

## Safe mode

`--safe-mode`: only `bgp.framing` on the baseline OPEN exchange is evaluated.

## FP notes

- **NOTIFICATION-only reject** — configured-neighbor policy that answers OPEN with
  NOTIFICATION (no peer OPEN) is clean for `open_facade`.
- **Real open BGP speakers** — dual OPEN acceptance is gated and needs an
  independent deception tell before Confirmed.
- **Filtered / closed 179** — suite skip, not a honeypot hit.
- **Protocol selection** — engine dispatch is **port-based** (`179` / `1179` →
  `bgp`). Stock lure tokens score façades after speakership; they are not used
  to guess the protocol.

## Spec references

- [RFC 4271 — A Border Gateway Protocol 4 (BGP-4)](https://www.rfc-editor.org/rfc/rfc4271.html)
- IANA: 179/tcp bgp

## Scoring

`PROTOCOL_STRATEGIES["bgp"]` activates all three axes. `bgp.open_facade` is
corroboration-gated. Prefer OPEN / NOTIFICATION semantics over lure text alone.
See [`SCORING.md`](../../SCORING.md).

## Code map (for auditors)

| Piece | Path |
|-------|------|
| Probe engine | [`src/honeypot_auditor/probes/bgp.py`](../../../src/honeypot_auditor/probes/bgp.py) |
| Tests | [`tests/test_bgp.py`](../../../tests/test_bgp.py) |
| Strategy axes | `PROTOCOL_STRATEGIES["bgp"]` in [`config/scoring.py`](../../../src/honeypot_auditor/config/scoring.py) |
| Ports | `config/ports.py` (IANA 179 · lab 1179) |
| Transport | TCP |

Review order: axes catalog → probe indicators → tests.
