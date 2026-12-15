# NFS probe (v4+)

Honeypot-auditor’s NFS engine speaks **ONC RPC v2** ([RFC 5531](https://www.rfc-editor.org/rfc/rfc5531.html))
over **TCP/2049** for **NFSv4+** ([RFC 7530](https://www.rfc-editor.org/rfc/rfc7530.html)).
Unlike NFSv2/v3 (UDP + portmapper/mountd), **NFSv4 runs strictly over TCP** on
2049 — this probe never uses UDP or port 111.

It targets canned NFS façades: broken RPC record marking, illegal program
versions accepted as SUCCESS, non-NFS programs (portmap/mountd) answered on
2049, frozen XID replies, silent TCP accept, and stock lure tokens.

## Strategies

NFS activates **all three** basic scoring strategies
(`PROTOCOL_STRATEGIES["nfs"]`):

| Strategy | Why it applies to NFS |
|----------|------------------------|
| **arbitrary_auth** | Dual NULL calls to non-NFS programs (100000 portmap + 100005 mountd) both `MSG_ACCEPTED` / `SUCCESS`. Real NFSv4 returns `PROG_UNAVAIL`. Indicator: `nfs.program_facade` (gated). |
| **state_nonpersist** | Bitwise-identical RPC bodies across distinct XIDs, or reply XID ≠ request. Indicator: `nfs.xid_freeze`. |
| **static_signature** | Record-marking / REPLY framing · illegal NFS `vers` accepted · silent TCP accept · stock lure. |

## Non-destructive policy

| Allowed | Never done |
|---------|------------|
| RPC NULL (proc 0) for NFS program 100003 / vers 4 | COMPOUND READ / WRITE / CREATE / REMOVE |
| NULL with illegal vers=99 (expect PROG_MISMATCH) | MOUNT protocol / portmapper GETPORT |
| NULL to portmap/mountd program numbers on 2049 | UDP/2049 or TCP/111 |
| Dual reconnect NULL | File-handle walks / lock storms |

## Ports

| Port | Mode |
|------|------|
| 2049 | Production NFSv4+ (TCP) |
| 12049 | Lab NFSv4+ (TCP) |

## Probe flow

```text
NULL (prog=100003 vers=4) ──► framing / silent_accept / stock
        │
        ├─ safe-mode ──► framing only
        │
        ├─ NULL vers=99 ──► version_facade if SUCCESS
        ├─ NULL prog=100000 + NULL prog=100005 ──► program_facade (gated)
        └─ reconnect NULL distinct XID ──► xid_freeze
```

## Indicators

| ID | Category | Fidelity | Corroboration | Trigger |
|----|----------|----------|---------------|---------|
| `nfs.framing` | static_signature | high | no | Reply is not a record-marked RPC REPLY. |
| `nfs.version_facade` | static_signature | high when hit | no | NULL with NFS `vers=99` returns `SUCCESS` (expect `PROG_MISMATCH`). |
| `nfs.program_facade` | arbitrary_auth | medium | **yes** (gated) | portmap + mountd NULL both `SUCCESS` on 2049. |
| `nfs.xid_freeze` | state_nonpersist | high when hit | no | Identical complete RPC bodies across XIDs, or reply XID ≠ request (including baseline non-echo). |
| `nfs.silent_accept` | static_signature | high | no | TCP accept; NULL sent; no bytes before timeout. |
| `nfs.stock_payload` | static_signature | medium | **yes** when hit | Reply bytes match stock lure tokens (corroboration flag only when triggered). |

## Safe mode

`--safe-mode`: only `nfs.framing` / non-silent on the baseline NULL exchange.

## FP notes

- **Real NFSv4** — NULL SUCCESS with `vers=4` is clean; `PROG_UNAVAIL` /
  `PROG_MISMATCH` for wrong program/version is clean.
- **RPC record boundaries** — complete fragments are reassembled within the reader limits. A truncated record makes the baseline inconclusive.
- **Transaction matching** — version and program checks require the reply XID to match the corresponding request. The XID finding records a mismatched reply separately.
- **Filtered / closed 2049** — suite skip, not a honeypot hit.
- **NFSv3-only hosts** — may answer `PROG_MISMATCH` for vers=4; that alone does
  not score (baseline framing still ok if it is a valid RPC REPLY).
- **Protocol selection** — dispatch is **port-based** (`2049` / `12049` → `nfs`).
  No product/banner signatures select the engine.

## Spec references

- [RFC 7530 — NFS Version 4 Protocol](https://www.rfc-editor.org/rfc/rfc7530.html)
- [RFC 5531 — RPC Version 2](https://www.rfc-editor.org/rfc/rfc5531.html)
- IANA: 2049/tcp nfs

## Scoring

`PROTOCOL_STRATEGIES["nfs"]` activates all three axes. `nfs.program_facade` and
`nfs.stock_payload` (when hit) are corroboration-gated. Prefer RPC façade
semantics over lure text alone. See [`SCORING.md`](../../SCORING.md).

## Code map (for auditors)

| Piece | Path |
|-------|------|
| Probe engine | [`src/honeypot_auditor/probes/nfs.py`](../../../src/honeypot_auditor/probes/nfs.py) |
| Tests | [`tests/test_nfs.py`](../../../tests/test_nfs.py) |
| Strategy axes | `PROTOCOL_STRATEGIES["nfs"]` in [`config/scoring.py`](../../../src/honeypot_auditor/config/scoring.py) |
| Ports | `config/ports.py` (IANA 2049 · lab 12049) |
| Transport | TCP only (RFC 5531 record marking) |

Review order: axes catalog → probe indicators → tests.
