# SMB probe

TCP/445 (lab **1445**). Fingerprints dual-credential façades, SMB1/EOL native
OS strings, static NTLM challenges (including empty TargetInfoFields on incomplete
SMB1 façades), stock lure shares, bogus-pipe / ghost-share NTSTATUS, and
silent-accept tarpits.

## Strategies

| Strategy | Axis |
|----------|------|
| **arbitrary_auth** | Two entropy-varied credentials both establish a session |
| **state_nonpersist** | Bogus pipe NTSTATUS · ghost share TREE_CONNECT |
| **static_signature** | SMB1/EOL `native_os` · static / empty-TargetInfo NTLM · stock lure shares · silent accept |

## Indicators

| ID | Category | Trigger |
|----|----------|---------|
| `smb.arbitrary_auth` | arbitrary_auth | Two entropy-varied username/password pairs both establish an SMB session. Fidelity **decisive** when hit. |
| `smb.dialect` | static_signature | Dialect / session-setup unpack or emulator anomaly (SMB1 / EOL native OS) |
| `smb.ntlm_challenge` | static_signature | Static / reused NTLM challenge across sessions, or Type-2 with empty TargetInfoFields (incomplete SMB1/NTLM façade). |
| `smb.stock_shares` | static_signature | Share list matches decisive lure names (`honey`, `honeypot`, …) or ≥2 generic lure names (`tmp`+`public`, …). Generics are corroboration-gated alone. |
| `smb.bogus_pipe` | state_nonpersist | Bogus named-pipe NTSTATUS facade |
| `smb.ghost_share` | state_nonpersist | Random share TREE_CONNECT **accepted**. Missing-share / access-denied NTSTATUS class (`BAD_NETWORK_NAME`, `OBJECT_NAME_NOT_FOUND`, `ACCESS_DENIED`, …) is clean. |
| `smb.silent_accept` | static_signature | TCP accept with no SMB bytes (tarpit) |

## Non-destructive policy

Session setup / pipe / share TREE_CONNECT probes only. Never writes shares or
drops payloads. Login falls back to SMB1 `login_standard` when NTLMv2 fails on
empty TargetInfo (Dionaea-class faces).

## Safe mode

`--safe-mode` / `safe_mode`: negotiate only (`smb.dialect`, silent-accept). No
SESSION_SETUP / Guest login / NTLM Type-2 capture. Skips `smb.ntlm_challenge`,
arbitrary auth, stock shares, bogus pipe, and ghost share.

## Ports

| Port | Mode |
|------|------|
| 445 | Production SMB |
| 1445 | Lab |

TCP/139 is NetBIOS session service — use `-p 139` (netbios engine), not SMB.

## Scoring

`PROTOCOL_STRATEGIES["smb"]` activates **all three** basic strategies.


## Code map (for auditors)

| Piece | Path |
|-------|------|
| Probe engine | [`src/honeypot_auditor/probes/smb.py`](../../../src/honeypot_auditor/probes/smb.py) |
| Signature matchers | [`src/honeypot_auditor/config/signatures/smb.py`](../../../src/honeypot_auditor/config/signatures/smb.py) |
| Tests | [`tests/test_smb.py`](../../../tests/test_smb.py) |
| Strategy axes | `PROTOCOL_STRATEGIES["smb"]` in [`config/scoring.py`](../../../src/honeypot_auditor/config/scoring.py) |
| Transport | TCP |

Review order: axes catalog → probe indicators → signature matchers → tests.
