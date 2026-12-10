# SNMP probe

Honeypot-auditor’s SNMP engine speaks **community-based SNMPv1 / SNMPv2c**
([RFC 1157](https://www.rfc-editor.org/rfc/rfc1157.html),
[RFC 3416](https://www.rfc-editor.org/rfc/rfc3416.html)) over **UDP and TCP**
([RFC 3430](https://www.rfc-editor.org/rfc/rfc3430.html)) on **161**
(lab **1161**, alternate lab **10161**), plus notification faces **162** /
lab **1162**.

It targets OpenCanary / Conpot-class SNMP stubs with **RFC non-compliance**
checks: agents that answer without parsing the request, accept any community,
or return canned MIB bytes. It does **not** rely on banner IOC lists alone.

## Strategies

SNMP activates two of the three basic scoring strategies
(`PROTOCOL_STRATEGIES["snmp"]`):

| Strategy | Why it applies to SNMP |
|----------|------------------------|
| **arbitrary_auth** | Community strings are the v1/v2c “credential”. Real agents drop or refuse unknown communities; decoys often answer every string with a successful GetResponse. |
| **static_signature** | Most SNMP honeypot tells are protocol-facade / MIB-stub failures: wrong PDU framing, ignored `request-id` / version / OID, GetNext that does not walk, wrong ASN.1 types, stock `sysDescr` lures, broken SNMP-over-TCP, trap-port façades. |
| **state_nonpersist** | **Not used.** Community Get/GetNext probes are request/response with no session to resume or mailbox/bus state to contradict. |

Detection philosophy:

1. **Baseline speakership** — `Get(sysDescr.0)` with community `public` (v2c, then v1 fallback). No parseable GetResponse → framing tell or suite skip.
2. **Auth dual-probe** — two independent random communities must *both* succeed before `arbitrary_auth` fires (`public` alone never scores).
3. **Request fidelity** — distinct `request-id`s, invalid version, missing OID, GetNext advance, OID name echo, and ASN.1 types must match the RFCs; canned identical UDP payloads are decisive.
4. **SNMP-over-TCP** — RFC 3430 BER-on-TCP Get on the agent face: invalid framing or accept-then-hang.
5. **Notification faces** — 162/1162 must not answer Get like an agent or echo one-way Traps.
6. **Lure text last** — stock `sysDescr` tokens corroborate; weak Linux strings need another hit.

## Non-destructive policy

| Allowed | Never done |
|---------|------------|
| GetRequest for `sysDescr.0` / `sysObjectID.0` / `sysUpTime.0` | SetRequest / write communities |
| Single GetNextRequest for `sysDescr.0` | Walk / BulkWalk / GetBulk of large trees |
| GetRequest for a nonexistent enterprise OID | SNMPv3 USM discovery or brute force |
| Random community probes (two) | Password / community spraying beyond two synthetics |
| One SNMPv2-Trap (coldStart) on notification ports | Trap floods / Inform storms |

## Ports

| Port | Mode | Preset notes |
|------|------|--------------|
| 161 | Production SNMP agent (UDP + TCP) | `iana` / `both` |
| 1161 | Lab SNMP agent (UDP + TCP) | `docker-research` / `both` |
| 10161 | Alternate lab SNMP agent (UDP + TCP) | `-p` / extras only |
| 162 | SNMP trap / notification receiver (UDP + TCP) | `iana` / `both` |
| 1162 | Lab trap / notification receiver (UDP + TCP) | `docker-research` / `both` |

Dispatch is **port-based**: 161/1161/10161 run the agent suite (UDP + TCP);
162/1162 run the trap suite. No product/banner signatures select the engine.

## Probe flow

```text
Agent ports (161 / 1161 / 10161)
  UDP Get(sysDescr.0) community=public  ──►  BER/GetResponse framing
        │
        ├─ safe-mode ──► stop (framing only; TCP suite skipped)
        │
        ├─ request-id echo check on baseline
        ├─ two random communities → arbitrary_auth
        ├─ version=99 Get → version_facade
        ├─ Get(garbage enterprise OID) → nosuch_success
        ├─ GetNext(sysDescr.0) → getnext_stub
        ├─ Get(sysObjectID.0) + Get(sysUpTime.0) → type_facade + oid_echo
        ├─ second Get(sysDescr.0) distinct request-id → response_clone
        └─ sysDescr lure tokens → stock_sysdescr (often corroboration-gated)

  TCP Get(sysDescr.0) (RFC 3430 BER stream)
        ├─ refuse / filtered → tcp_* skipped
        ├─ accept + no bytes → tcp_silent_accept
        └─ non-BER / non-GetResponse → tcp_framing

Notification ports (162 / 1162)
  Get(sysDescr.0) over UDP+TCP → trap_get_facade if successful GetResponse
  SNMPv2-Trap (coldStart) over UDP+TCP → trap_reply if any application bytes
```

## Indicators

### Arbitrary auth

| ID | Trigger |
|----|---------|
| `snmp.arbitrary_community` | Two independent random community strings both receive a successful GetResponse for `sysDescr.0`. Fidelity **decisive** when hit. |

Well-known `public` success alone is **not** scored (common on real gear).
Silent drop / timeout on bad communities is treated as compliant reject.

### Static / RFC conformance

| ID | Strategy role | Trigger |
|----|---------------|---------|
| `snmp.ber_framing` | Speakership | UDP reply is not a parseable SNMP BER message, or PDU is not GetResponse (`0xA2`). |
| `snmp.request_id` | Request fidelity | GetResponse `request-id` ≠ request (RFC 1157 §4.1 requires echo). |
| `snmp.version_facade` | Protocol facade | Message `version=99` still yields a successful GetResponse (unsupported versions should be dropped). |
| `snmp.nosuch_success` | MIB stub | Nonexistent OID returns `error-status=0` with a populated value (v1 → `noSuchName`; v2c → exception tags). |
| `snmp.getnext_stub` | MIB stub | `GetNext(sysDescr.0)` returns success without advancing (same/earlier OID) instead of the next leaf or `endOfMibView` (RFC 1157 §4.1.3 / RFC 3416 §4.2.2). |
| `snmp.type_facade` | ASN.1 facade | `sysObjectID.0` is not OBJECT IDENTIFIER (`0x06`) and/or `sysUpTime.0` is not TimeTicks (`0x43`) (RFC 1213). |
| `snmp.oid_echo` | Canned PDU | Successful GetResponse varbind **name** ≠ requested OID (stubs often reuse `sysDescr.0`). |
| `snmp.response_clone` | Canned datagram | Two `Get(sysDescr.0)` requests with distinct `request-id`s receive **bitwise-identical** UDP payloads. Fidelity **decisive** when hit. |
| `snmp.stock_sysdescr` | Lure banner | `sysDescr` matches stock lure tokens (`opencanary`, `conpot`, `fake snmp`, …). Generic Linux tokens (`linux #1 smp`, `debian gnu/linux`, `unknown`, `device description`) are **corroboration-gated**. |
| `snmp.tcp_framing` | TCP speakership | TCP/161 accepted a Get but the reply is not a BER GetResponse (RFC 3430 §2.1). |
| `snmp.tcp_silent_accept` | TCP facade | TCP accepted and Get was sent, but no SNMP message returned (real engines refuse TCP or answer). |
| `snmp.trap_get_facade` | Trap face | UDP/TCP 162 answers GetRequest with a successful GetResponse (notification receivers are not command responders). |
| `snmp.trap_reply` | Trap face | SNMPv2-Trap drew application reply bytes (Trap delivery is one-way). |

A TCP read timeout leaves the exchange inconclusive. The TCP and notification
checks report metadata without exporting raw frames or community strings.

## Safe mode

`--safe-mode` / `safe_mode`: only BER/PDU framing on the baseline UDP GetResponse is
evaluated. Community, version, noSuch, GetNext, type, OID-echo, clone, stock
`sysDescr`, TCP suite, and trap-port probes are skipped.

## Spec references

- [RFC 1157](https://www.rfc-editor.org/rfc/rfc1157.html) — SNMPv1 (Get / GetNext, `request-id`, `noSuchName`)
- [RFC 3416](https://www.rfc-editor.org/rfc/rfc3416.html) — SNMPv2c PDU (exception tags, GetNext, Trap)
- [RFC 3430](https://www.rfc-editor.org/rfc/rfc3430.html) — SNMP over TCP transport mapping
- [RFC 1213](https://www.rfc-editor.org/rfc/rfc1213.html) — MIB-II (`sysDescr`, `sysObjectID`, `sysUpTime`)
- IANA: 161/udp+tcp SNMP · 162/udp+tcp SNMP trap

## Scoring

`PROTOCOL_STRATEGIES["snmp"]` activates **arbitrary_auth** + **static_signature**
only. High-signal examples: `snmp.arbitrary_community` / `snmp.response_clone`
(`decisive` when hit); request-id, version, noSuch, GetNext, type, OID-echo,
TCP, and trap-port tells typically `high` when triggered. See [`SCORING.md`](../../SCORING.md).


## Code map (for auditors)

| Piece | Path |
|-------|------|
| Probe engine | [`src/honeypot_auditor/probes/snmp.py`](../../../src/honeypot_auditor/probes/snmp.py) |
| Stock lure tokens | Inline in the probe (`sysDescr` façade only — not protocol selection) |
| Tests | [`tests/test_snmp.py`](../../../tests/test_snmp.py) |
| Strategy axes | `PROTOCOL_STRATEGIES["snmp"]` in [`config/scoring.py`](../../../src/honeypot_auditor/config/scoring.py) |
| Ports | `config/ports.py` (161/162 · lab 1161/1162 · alt 10161) |
| Transport | UDP + TCP (RFC 3430 BER stream; no 4-byte length prefix) |

Review order: axes catalog → probe indicators → tests.
