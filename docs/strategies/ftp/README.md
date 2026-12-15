# FTP probe

TCP/21 (lab **2121**). Fingerprints decoy FTP: stock logins, PASV/PORT
mismatches, STOR/SIZE non-persist, FEAT capability lies, QUIT zombies, and
Synology/OpenCanary-class banners.

## Strategies

| Strategy | Axis |
|----------|------|
| **arbitrary_auth** | Stock decoy login · anonymous then random credential walk |
| **state_nonpersist** | PASV mismatch · canned 530 · STOR/SIZE · FEAT/PWD desert · QUIT zombie |
| **static_signature** | Stock 220 · SYST L8 · PORT bounce · FEAT capability lie |

## Indicators

| ID | Trigger |
|----|---------|
| `ftp.arbitrary_auth` | Stock decoy or random credentials accepted (after anonymous when offered) |
| `ftp.auth_lure` | Canned 331/530 auth dialogue |
| `ftp.persist` | Upload / SIZE does not persist across reconnect |
| `ftp.banner` | Stock 220 / SYST lure |
| `ftp.bounce` | PORT bounce / PASV advertises non-routable address |
| `ftp.desert` | FEAT/PWD empty or desert facade |
| `ftp.feat_lie` | FEAT advertises MLSD/UTF8 but follow-up is 5xx unknown |
| `ftp.quit_zombie` | After QUIT 221, same session still answers NOOP |

## Non-destructive policy

Ephemeral STOR of probe payloads only; never retains malware samples. Auth walk
always tries a random credential after anonymous so Dionaea-style faces that
accept anonymous still hit arbitrary-auth.

## Safe mode

`--safe-mode` / `safe_mode`: 220 banner only (`ftp.banner`). No USER/PASS or STOR.

## Ports

| Port | Mode |
|------|------|
| 21 | Production FTP |
| 2121 | Lab |


## Code map (for auditors)

| Piece | Path |
|-------|------|
| Probe engine | [`src/honeypot_auditor/probes/ftp.py`](../../../src/honeypot_auditor/probes/ftp.py) |
| Signature matchers | [`src/honeypot_auditor/config/signatures/ftp.py`](../../../src/honeypot_auditor/config/signatures/ftp.py) |
| Tests | [`tests/test_ftp.py`](../../../tests/test_ftp.py) |
| Strategy axes | `PROTOCOL_STRATEGIES["ftp"]` in [`config/scoring.py`](../../../src/honeypot_auditor/config/scoring.py) |
| Transport | TCP |

Review order: axes catalog → probe indicators → signature matchers → tests.
