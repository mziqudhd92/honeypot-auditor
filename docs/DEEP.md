# Deep mode (`--deep`)

Cross-protocol axes in `src/honeypot_auditor/probes/deep/`. More intrusive than
basic engines; still **non-destructive** (no exploit payloads). Disabled when
`--safe-mode` is set.

Weights: see [`DEEP_WEIGHTS` in SCORING.md](SCORING.md).

## Axes → modules

| Axis (weight key) | Module | Role |
|-------------------|--------|------|
| behavior | `behavior.py` | Shell semantics, auth curves, LLM-style hallucinations |
| coherence | `coherence.py` | OS / banner stack coherence |
| stack_fingerprint | `stack.py` (+ `smb.py`) | HASSH, TCP/TLS/HTTP2, SMB negotiate |
| proto_conformance | `fsm.py` | Protocol FSM fuzz (SSH/Telnet/FTP/HTTP/SMTP) |
| temporal | `temporal.py` | Latency, load, idle accept, clock, egress |
| (co-tenancy) | `cotenancy.py` | Multi-lure buffet on one host |

## Indicator inventory

**27** IDs use the `deep.*` prefix below. The stack path may also emit related
`tls.*` tells (`tls.wildcard_sni`, `tls.c2_panel_or_decoy`) — listed under Stack.

### Behavior

| ID | Notes |
|----|-------|
| `deep.shell_semantics` | Arithmetic / pipeline shell answers |
| `deep.telnet_shell_semantics` | Telnet-path shell semantics |
| `deep.auth_curve` | Repeated random creds accepted |
| `deep.shell_entropy` | Low-entropy / canned shell output |
| `deep.mtime_uniformity` | Uniform mtimes across decoy paths |
| `deep.llm_hallucination` | Latency cadence / dual-hash / fake success (corroboration-gated) |

### Coherence

| ID | Notes |
|----|-------|
| `deep.os_coherence` | OS claims disagree across protocols |
| `deep.banner_stack` | Banner family stack incoherence |

### Stack / fingerprint

| ID | Notes |
|----|-------|
| `deep.hassh` | SSH HASSH server fingerprint |
| `deep.kexinit_rigid` | Rigid KEXINIT |
| `deep.tcp_stack` | TCP stack fingerprint tells |
| `deep.tcp_synack_options` | SYN/ACK option quirks (edge-suppressed with CDN) |
| `deep.tls_stack` | JA3S/JA4S / cert lure match |
| `deep.http2_settings` | HTTP/2 SETTINGS ID order |
| `deep.smb_negotiate` | SMB negotiate façade |
| `deep.smb_target_mismatch` | SMB NTLM target mismatch |
| `tls.wildcard_sni` | Wildcard / incoherent SNI acceptance (deep stack path) |
| `tls.c2_panel_or_decoy` | Default Cobalt Strike teamserver TLS CN/serial — corroboration-gated; never alone Confirmed |

### FSM / conformance

| ID | Notes |
|----|-------|
| `deep.ssh_fsm` | SSH state-machine fuzz |
| `deep.telnet_fsm` | Telnet FSM fuzz |
| `deep.ftp_fsm` | FTP FSM fuzz |
| `deep.http_fsm` | HTTP FSM fuzz |
| `deep.smtp_fsm` | SMTP FSM fuzz |

### Temporal

| ID | Notes |
|----|-------|
| `deep.latency` | Serial banner RTT uniformity |
| `deep.latency_under_load` | Parallel RTT flatness (corroboration-gated; skipped in safe-mode) |
| `deep.idle_accept` | Many idle TCP accepts without backoff |
| `deep.clock_drift` | HTTP `Date` skew / frozen clock |
| `deep.egress` | Contained egress silence after bait DNS |

### Co-tenancy

| ID | Notes |
|----|-------|
| `deep.cotenancy` | Multiple responsive IT lures on one host |

## Host-level (not `--deep`, but related)

Documented here so operators do not confuse them with missing deep IDs:

| ID | Source |
|----|--------|
| `shodan.honeyscore` / `shodan.open_ports` / `shodan.tags` / `shodan.buffet` | `probes/recon.py` |
| `shodan.sudden_buffet` | `--shodan-history` / `history_intel.py` |
| `nmap.nse` | `--with-nmap` |
| `corroboration.*` / `cotenancy.*` / `deception.honeytoken_exposed` | `analyzer.py` |

## Code map

| Piece | Path |
|-------|------|
| Orchestration | `probes/deep/__init__.py` (`run_deep_probes`) |
| CLI flag | `--deep` in [CLI.md](CLI.md) |
| Weights | `DEEP_WEIGHTS` in `config/scoring.py` |
