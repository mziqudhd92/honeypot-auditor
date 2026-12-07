# SOCKS probe

Honeypot-auditor’s SOCKS engine speaks **SOCKS5** ([RFC 1928](https://www.rfc-editor.org/rfc/rfc1928.html) /
[RFC 1929](https://www.rfc-editor.org/rfc/rfc1929.html)) and **SOCKS4** on
**TCP/1080** (lab **11080**).

It targets circuit-level proxy façades: broken greeting framing, method
selection that ignores the client's offer, dual synthetic USER/PASS or SOCKS4
userid grants, CONNECT granted without completing advertised authentication,
frozen canned replies across reconnects, silent TCP accepts, and stock lure
tokens. It never forwards tunneled client payload.

## Strategies

SOCKS activates **all three** basic scoring strategies
(`PROTOCOL_STRATEGIES["socks"]`):

| Strategy | Why it applies to SOCKS |
|----------|-------------------------|
| **arbitrary_auth** | Two entropy-varied SOCKS5 USERNAME/PASSWORD pairs both `STATUS=0`, or two SOCKS4 userids both granted CONNECT. Indicator: `socks.arbitrary_auth`. |
| **state_nonpersist** | Bitwise-identical **success** auth/CONNECT/SOCKS4 grant replies across reconnects with distinct client identity (identical rejects stay clean). Indicator: `socks.state_nonpersist`. |
| **static_signature** | Greeting framing · METHOD not in offered list · CONNECT without advertised auth · silent accept · stock lure (gated). |

## Non-destructive policy

| Allowed | Never done |
|---------|------------|
| SOCKS5 greeting with methods `0x00` / `0x02` | Tunneling real attacker traffic |
| RFC 1929 USER/PASS with synthetic creds | SOCKS5 UDP ASSOCIATE amplification |
| SOCKS5 CONNECT to `192.0.2.1:9` (TEST-NET / discard) | CONNECT to attacker-chosen hosts |
| SOCKS4 CONNECT with synthetic userid to TEST-NET | Relaying payload after grant |
| Inspect reply bytes already returned | |

Session budget: a handful of short TCP sessions (greeting, auth pairs, CONNECT
probes). The TCP session is closed after the reply — no tunnel bytes are sent.

## Ports

| Port | Mode |
|------|------|
| 1080 | Production SOCKS4/5 |
| 11080 | Lab SOCKS4/5 |

## Probe flow

```text
SOCKS5 greeting (methods 0x00, 0x02) ──► framing / silent_accept / method_facade
        │
        ├─ safe-mode ──► framing only
        │
        ├─ METHOD=0x02 ──► dual USER/PASS → arbitrary_auth
        │                 sneaky CONNECT without auth → connect_facade
        ├─ METHOD=0x00 ──► dual TEST-NET CONNECT → connect_facade / state
        │                 dual SOCKS4 userid CONNECT → arbitrary_auth
        └─ METHOD=0xFF ──► clean rejection
```

## Indicators

| ID | Category | Fidelity | Corroboration | Trigger |
|----|----------|----------|---------------|---------|
| `socks.arbitrary_auth` | arbitrary_auth | **decisive** when hit | no | Dual entropy USER/PASS both STATUS=0, or dual SOCKS4 userids both CD=0x5A. |
| `socks.state_nonpersist` | state_nonpersist | high when hit | no | Identical **success** auth/CONNECT/SOCKS4 grant blobs across distinct client identity. Identical rejects stay clean. |
| `socks.framing` | static_signature | high | no | Greeting reply is neither SOCKS5 method selection nor SOCKS4 VN=0 reply. |
| `socks.method_facade` | static_signature | high | no | Selected METHOD was not in the client's offered list (and is not 0xFF). |
| `socks.connect_facade` | static_signature | high when hit | no | CONNECT granted without completing advertised USER/PASS, or dual no-auth TEST-NET grants (open-proxy façade). Dual SOCKS4 userid grants score under `arbitrary_auth` only. |
| `socks.silent_accept` | static_signature | high | no | TCP accept; greeting sent; no bytes before timeout. |
| `socks.stock_payload` | static_signature | medium | **yes** (gated) | Reply bytes match stock lure tokens (`honeypot`, `dionaea`, `socks honeypot`, …). |

## Safe mode

`--safe-mode`: only `socks.framing` on the greeting reply is evaluated. Auth,
CONNECT, method façade, state, and stock probes are skipped.

## FP notes

- **Real open SOCKS proxies** — dual no-auth CONNECT grants to TEST-NET can fire
  `socks.connect_facade`. Treat as an open-proxy / decoy signal in authorized
  audits, not proof of malice alone.
- **METHOD=0xFF** — honest rejection of all methods is clean (including identical
  0xFF across offers).
- **Filtered port** — connect refused / timeout → suite skip.

## Spec references

- [RFC 1928](https://www.rfc-editor.org/rfc/rfc1928.html) — SOCKS Protocol Version 5
- [RFC 1929](https://www.rfc-editor.org/rfc/rfc1929.html) — Username/Password Authentication for SOCKS V5
- SOCKS4 / SOCKS4a original protocol notes
- IANA: 1080/tcp socks

## Code map (for auditors)

| Piece | Path |
|-------|------|
| Probe engine | [`src/honeypot_auditor/probes/socks.py`](../../../src/honeypot_auditor/probes/socks.py) |
| Tests | [`tests/test_socks.py`](../../../tests/test_socks.py) |
| Strategy axes | `PROTOCOL_STRATEGIES["socks"]` in [`config/scoring.py`](../../../src/honeypot_auditor/config/scoring.py) |
| Transport | TCP |

Review order: axes catalog → probe indicators → tests.
