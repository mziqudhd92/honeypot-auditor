# Scoring reference

## Honeyscore

Basic category weights (from `config.WEIGHTS`):

| Category | Weight |
|----------|--------|
| Passive intel (`passive_intel`; Shodan/Censys or selected providers; legacy `shodan` category aliases here) | 25% |
| Arbitrary auth | 30% |
| State non-persistence | 25% |
| Static signature | 20% |
| Co-tenancy | 15% |

Deep mode adds (`DEEP_WEIGHTS`): behavior 18%, coherence 15%, stack_fingerprint 12%, proto_conformance 12%, temporal 10%.

**Counts:** basic protocol engines ship **300** scored indicators (**298** in the
per-engine table + 2 C2-class HTTP tells; **97** active axes across **37**
protocols). `--deep` adds **27** `deep.*` IDs — full inventory in
[`DEEP.md`](DEEP.md). Passive intel / Nmap / corroboration / honeytoken tells are
separate (see host-level table in DEEP.md).

### Intra-category corroboration

Category weight is awarded on the first triggered tell. Each **additional** triggered
indicator in the **same** category adds **+7.5%** (cap **+15%**). Example: two
`static_signature` hits → 20% + 7.5% = 27.5% before other bonuses.

### Temporal indicators (`--deep`)

| ID | What it measures |
|----|------------------|
| `deep.latency` | Serial banner RTT mean + coefficient of variation (canned handlers) |
| `deep.latency_under_load` | Parallel connections: load CV + stretch vs serial baseline (LI traps stay flat) |
| `deep.idle_accept` | Many idle TCP accepts with no backoff |
| `deep.clock_drift` | HTTP `Date` skew / frozen clock (optional SMB SystemTime) |
| `deep.egress` | Contained egress silence after SSH bait DNS |

`deep.latency_under_load` is corroboration-gated and skipped in `--safe-mode`. It is a probe indicator (not a YAML signature primitive).

Complete `--deep` ID list (behavior, coherence, stack, FSM, co-tenancy): [`DEEP.md`](DEEP.md).

### IMAP / POP3 mail skins (basic probe)

IMAP and POP3 share the same three basic strategies for Exchange/qeeqbox-class lures.
IMAP details:

| ID | Category | Notes |
|----|----------|-------|
| `imap.arbitrary_auth` | arbitrary_auth | Decisive when hit; skipped on `* PREAUTH` |
| `imap.preauth_state` | state_nonpersist | `SELECT` OK before LOGIN; skipped on PREAUTH |
| `imap.auth_failed_blanket` | static_signature | High fidelity; requires CAPABILITY lure text |
| `imap.stock_banner` | static_signature | Corroboration-gated Exchange greeting |

Full indicator list, PREAUTH/BYE/IMAPS behavior, and non-destructive policy: [`strategies/imap/`](strategies/imap/).

### MQTT behavioral tells (basic probe)

MQTT uses the same three basic strategies. Prefer these over banner IOCs:

| ID | Category | Notes |
|----|----------|-------|
| `mqtt.arbitrary_auth` | arbitrary_auth | Decisive when hit; skipped if anonymous CONNECT already ok |
| `mqtt.message_bus` | state_nonpersist | Two-client canary (granted SUBACK + poll) — high fidelity |
| `mqtt.session_resume` | state_nonpersist | Hollow `session_present=1`; skipped on SUBACK deny |
| `mqtt.keepalive_zombie` | state_nonpersist | PINGRESP after 1.5× Keep Alive (lab-oriented) |
| `mqtt.empty_clientid` / `mqtt.protocol_facade` | static_signature | RFC conformance, high fidelity |

Full indicator list and non-destructive policy: [`strategies/mqtt/`](strategies/mqtt/).


### SNMP RFC non-compliance (basic probe)

SNMP uses **arbitrary_auth** + **static_signature** only (no session/state axis).
Prefer RFC facade / MIB-stub tells over banner IOCs alone — see [`strategies/snmp/`](strategies/snmp/).
UDP+TCP on 161 (lab 1161); notification faces 162 / 1162 (RFC 3430).

| ID | Category | Notes |
|----|----------|-------|
| `snmp.arbitrary_community` | arbitrary_auth | Decisive when hit; `public` alone never scores |
| `snmp.response_clone` | static_signature | Decisive when hit (canned identical UDP payloads) |
| `snmp.request_id` / `snmp.version_facade` / `snmp.nosuch_success` | static_signature | High fidelity RFC tells |
| `snmp.getnext_stub` / `snmp.type_facade` / `snmp.oid_echo` | static_signature | GetNext / ASN.1 / OID-name facade |
| `snmp.ber_framing` / `snmp.stock_sysdescr` | static_signature | Framing + lure banner (weak sysDescr tokens corroboration-gated) |
| `snmp.tcp_framing` / `snmp.tcp_silent_accept` | static_signature | RFC 3430 TCP GetResponse framing · accept-then-hang |
| `snmp.trap_get_facade` / `snmp.trap_reply` | static_signature | Notification port answers Get or echoes Trap |

Full strategy narrative, probe flow, and non-destructive policy: [`strategies/snmp/`](strategies/snmp/).

### TFTP RFC non-compliance (basic probe)

TFTP uses **static_signature** + **state_nonpersist** (RFC 1350 / light RFC 2347
over UDP; no auth axis). Prefer TID / opcode / option / retransmit facade tells
over lure strings alone — see [`strategies/tftp/`](strategies/tftp/).

| ID | Category | Notes |
|----|----------|-------|
| `tftp.fixed_source_port` | static_signature | High when reply `peer_port == dst_port` (no distinct server TID) |
| `tftp.tid_reuse` | state_nonpersist | High when independent RRQs reuse the same ephemeral server TID |
| `tftp.opcode_facade` / `tftp.error_stub` / `tftp.mode_facade` / `tftp.wrq_stub` | static_signature | Missing-file / illegal-mode / WRQ DATA facades |
| `tftp.option_blindness` | static_signature | RRQ+`blksize` choke (`ERROR 0` empty) instead of OACK / proper ERROR |
| `tftp.response_clone` | static_signature | Canned identical DATA/ACK (or stubby ERROR) for distinct RRQs |
| `tftp.no_retransmit` | static_signature | OACK/DATA never retransmitted while ACK withheld |
| `tftp.block_size_violation` | static_signature | DATA block over 512 bytes without a larger negotiated blksize |
| `tftp.stock_payload` | static_signature | Stock ERROR/DATA lure tokens (corroboration-gated) |
| `tftp.framing` | static_signature | Non-speaker / unparseable TFTP reply |

Full indicator list, ports, safe-mode, and non-destructive policy: [`strategies/tftp/`](strategies/tftp/).

### SSDP / UPnP discovery non-compliance (basic probe)

SSDP uses **static_signature** only (UDP discovery has no auth or session axis).

| ID | Category | Notes |
|----|----------|-------|
| `ssdp.framing` / `ssdp.header_facade` | static_signature | M-SEARCH reply framing · malformed HTTP/UPnP header handling |
| `ssdp.st_echo` | static_signature | `ST` search target not echoed in the response |
| `ssdp.response_clone` | static_signature | Bitwise-identical replies for distinct `M-SEARCH` transactions |
| `ssdp.stock_server` / `ssdp.location_loopback` | static_signature | Stock `SERVER` lure · `LOCATION` pointing at loopback (corroboration-gated) |
| `ssdp.method_stub` | static_signature | Illegal HTTP method answered like `M-SEARCH` |
| `ssdp.ext_header` / `ssdp.cache_control` | static_signature | Missing empty `EXT:` (corroboration-gated) · `CACHE-CONTROL` without `max-age` |
| `ssdp.usn_st_coherence` / `ssdp.location_uri` | static_signature | `USN` does not embed `ST` · non-absolute / non-http(s) `LOCATION` |
| `ssdp.man_facade` / `ssdp.host_blind` | static_signature | Answers without `MAN: "ssdp:discover"` · nonsense `HOST` still 200 (both corroboration-gated) |

Full indicator list, ports, safe-mode, and non-destructive policy: [`strategies/ssdp/`](strategies/ssdp/).

### PPTP control-channel non-compliance (basic probe)

PPTP uses **all three** basic strategies on TCP/1723 (lab 11723). Prefer
control-message semantics over stock hostname/vendor IOCs alone — see
[`strategies/pptp/`](strategies/pptp/). Never opens GRE or runs PPP.

| ID | Category | Notes |
|----|----------|-------|
| `pptp.call_facade` | arbitrary_auth | Dual OCRQ accepted with fabricated semantics — no Peer's Call-ID echo / hollow Call ID (pre-auth establishment alone is RFC-honest) |
| `pptp.echo_id` | state_nonpersist | Echo-Reply Identifier ≠ Echo-Request |
| `pptp.framing` / `pptp.version_facade` / `pptp.control_stub` | static_signature | SCCRP framing · version ≠ `0x0100` / stock hostname-vendor · unknown control type answered like successful SCCRP |

Full indicator list, ports, safe-mode, and non-destructive policy: [`strategies/pptp/`](strategies/pptp/).

### BGP (basic probe)

BGP uses **all three** basic strategies on TCP/179 (lab 1179). Prefer OPEN /
NOTIFICATION semantics over stock lure IOCs alone — see
[`strategies/bgp/`](strategies/bgp/). Never sends UPDATE or injects routes.

| ID | Category | Notes |
|----|----------|-------|
| `bgp.open_facade` | arbitrary_auth | Dual distinct OPEN (AS + TEST-NET BGP-ID) both answered with peer OPEN (gated) |
| `bgp.open_freeze` | state_nonpersist | Identical peer OPEN bodies across reconnects (folded when dual OPEN already scored) |
| `bgp.framing` / `bgp.version_facade` / `bgp.notification_stub` / `bgp.silent_accept` | static_signature | BGP framing · version ≠ 4 / stock lure · malformed → OPEN/KEEPALIVE · silent TCP accept |

Full indicator list, ports, safe-mode, and non-destructive policy: [`strategies/bgp/`](strategies/bgp/).

### NFS v4+ (basic probe)

NFS uses **all three** basic strategies on TCP/2049 (lab 12049). NULL-only ONC
RPC (RFC 5531 record marking) — never COMPOUND READ/WRITE or portmapper.
See [`strategies/nfs/`](strategies/nfs/).

| ID | Category | Notes |
|----|----------|-------|
| `nfs.program_facade` | arbitrary_auth | Dual non-NFS programs (portmap + mountd) both SUCCESS (gated) |
| `nfs.xid_freeze` | state_nonpersist | Identical RPC bodies across XIDs, or XID not echoed |
| `nfs.framing` / `nfs.version_facade` / `nfs.silent_accept` / `nfs.stock_payload` | static_signature | RPC framing (incl. incomplete RM) · illegal vers SUCCESS · silent accept · lure (gated when hit) |

Full strategy narrative and safe-mode: [`strategies/nfs/`](strategies/nfs/).

### Syslog (basic probe)

Syslog uses **static_signature** only (UDP/514 + TCP/514). The tell is *any*
reply where RFC 5426 / RFC 6587 mandate silence — see
[`strategies/syslog/`](strategies/syslog/).

| ID | Category | Notes |
|----|----------|-------|
| `syslog.unexpected_reply` | static_signature | UDP datagram drew a reply (RFC 5426 is fire-and-forget) |
| `syslog.tcp_reply` | static_signature | RFC 6587 TCP frame drew a reply/echo |

Full strategy narrative and safe-mode (TCP skipped; UDP still probed): [`strategies/syslog/`](strategies/syslog/).

### SOCKS4/5 (basic probe)

SOCKS uses **all three** basic strategies (TCP/1080). Prefer method/auth/CONNECT
façades over banner IOCs alone — see [`strategies/socks/`](strategies/socks/).

| ID | Category | Notes |
|----|----------|-------|
| `socks.arbitrary_auth` | arbitrary_auth | Decisive when hit; dual SOCKS5 USER/PASS only (SOCKS4 USERID ≠ auth) |
| `socks.state_nonpersist` | state_nonpersist | Identical **full** SOCKS5 CONNECT success replies only (fixed STATUS/CD stay clean) |
| `socks.framing` / `socks.method_facade` / `socks.connect_facade` | static_signature | Greeting · METHOD not offered · auth-bypass / open TEST-NET / dual SOCKS4 open-access |
| `socks.silent_accept` | static_signature | TCP accept with no SOCKS bytes after **both** SOCKS5+SOCKS4 probes |
| `socks.stock_payload` | static_signature | Corroboration-gated lure tokens |

Full strategy narrative and non-destructive policy: [`strategies/socks/`](strategies/socks/).

### DNS RFC non-compliance (basic probe)

DNS uses **all three** basic strategies (UDP/53 + TCP/53). Prefer RFC facade /
auth / state tells over banner IOCs alone — see [`strategies/dns/`](strategies/dns/).

| ID | Category | Notes |
|----|----------|-------|
| `dns.arbitrary_auth` | arbitrary_auth | Decisive when hit; two entropy-varied private-label queries both NOERROR |
| `dns.state_nonpersist` | state_nonpersist | Identical positive answer · answer-section SOA freeze · AA/TTL contradiction |
| `dns.response_clone` | static_signature | Decisive when hit (bitwise-identical replies across txids) |
| `dns.header_framing` / `dns.txid` / `dns.header_facade` / `dns.question_echo` | static_signature | High fidelity RFC tells |
| `dns.rcode_stub` / `dns.edns_facade` / `dns.length_incoherence` | static_signature | NXDOMAIN / EDNS OPT facade / trailing bytes after declared sections |
| `dns.case_encoding_mismatch` / `dns.stock_payload` | static_signature | Corroboration-gated (0x20 case + stock TXT/SOA lure) |
| `dns.tcp_framing` / `dns.tcp_large` / `dns.tcp_dnssec` | static_signature | TCP length prefix · TC=1 / incoherent >512 · EDNS DO mishandling |
| `dns.tcp_axfr` | static_signature | Decisive when hit; synthetic AXFR for `.invalid` returns NOERROR+answers |

Full strategy narrative, probe flow, and non-destructive policy: [`strategies/dns/`](strategies/dns/).

### NTP RFC 5905 non-compliance (basic probe)

NTP uses **all three** basic strategies (UDP/123). Prefer RFC facade / KoD / state
tells over banner IOCs alone — see [`strategies/ntp/`](strategies/ntp/).

| ID | Category | Notes |
|----|----------|-------|
| `ntp.kod_absent` | arbitrary_auth | High when hit; mode-3 burst served without KoD `RATE`/`DENY` |
| `ntp.state_nonpersist` | state_nonpersist | Transmit/receive timestamps frozen or move backwards |
| `ntp.response_clone` | static_signature | Decisive when hit (bitwise-identical replies across distinct xmt) |
| `ntp.framing` / `ntp.mode_facade` / `ntp.org_echo` / `ntp.stratum_facade` | static_signature | High fidelity RFC tells |
| `ntp.zeroed_clock_metrics` / `ntp.epoch_zero` / `ntp.stock_refid` / `ntp.clock_metadata` | static_signature | Corroboration-gated (sparse metrics · epoch stamps · lure refid · implausible precision/poll) |

Full strategy narrative, probe flow, and non-destructive policy: [`strategies/ntp/`](strategies/ntp/).

### Memcached ASCII non-compliance (basic probe)

Memcached uses **all three** basic strategies (TCP ASCII). Prefer framing / ERROR /
auth / state tells over banner IOCs alone — see [`strategies/memcached/`](strategies/memcached/).

| ID | Category | Notes |
|----|----------|-------|
| `memcached.arbitrary_auth` | arbitrary_auth | Decisive when hit; ASCII `set` accepted and binary SASL answered as ASCII |
| `memcached.state_nonpersist` | state_nonpersist | Probe-key set then reconnect get miss / stats ignore write |
| `memcached.stats_clone` | static_signature | Decisive when hit (bitwise-identical `stats` replies) |
| `memcached.version_framing` / `memcached.stats_framing` / `memcached.unknown_command` | static_signature | High fidelity ASCII tells |
| `memcached.get_miss` / `memcached.cas_facade` / `memcached.flush_stub` / `memcached.noreply_facade` | static_signature | Miss END · gets/CAS token · bare verbosity · noreply quiet |
| `memcached.version_stats_coherence` | static_signature | **Decisive** when hit — `version` token disagrees with `STAT version` |
| `memcached.ttl_enforcement` | state_nonpersist | `VALUE` served after the 1s TTL window (dict skins never expire keys) |
| `memcached.stock_version` | static_signature | Stock VERSION lure (generic tokens corroboration-gated) |

Probe-key `set`/`delete` allowed; **never** `flush_all`. Full strategy narrative,
probe flow, and non-destructive policy: [`strategies/memcached/`](strategies/memcached/).

### Redis RESP non-compliance (basic probe)

Redis uses all three basic strategies. Prefer RESP facade / state tells over banner
IOCs alone — see [`strategies/redis/`](strategies/redis/).

| ID | Category | Notes |
|----|----------|-------|
| `redis.arbitrary_auth` | arbitrary_auth | Decisive when hit; two random `AUTH` passwords both `+OK` |
| `redis.persist` / `redis.dbsize` | state_nonpersist | Key vanishes on reconnect; `DBSIZE` ignores successful `SET` |
| `redis.ttl_enforcement` | state_nonpersist | High when `SET … EX 1` value is still served past the TTL window |
| `redis.auth_wall` | static_signature | OpenCanary-class: always-invalid `AUTH` + `COMMAND` `NOAUTH` |
| `redis.command_stub` / `redis.info_frozen` / `redis.ping_stub` | static_signature | Catalog / clock / `PING` facades (high fidelity) |
| `redis.quit_zombie` / `redis.arity_facade` / `redis.echo_mismatch` | static_signature | Session + parser fidelity |
| `redis.eval_stub` / `redis.config_stub` / `redis.type_stub` / `redis.incr_stub` | static_signature | Command-shape stubs |
| `redis.multi_exec_stub` | static_signature | `MULTI` accepted but `EXEC` is not a reply array (read-only `GET` queued) |

Full indicator list, probe flow, safe-mode, and non-destructive policy: [`strategies/redis/`](strategies/redis/).

### Elasticsearch API non-compliance (basic probe)

Elasticsearch uses **all three** basic strategies (read-only HTTP JSON API plus dual
synthetic Basic and cluster-identity state checks). Prefer path/method/endpoint
facade and auth/state tells over banner IOCs alone — full strategy narrative and
probe flow: [`strategies/elasticsearch/`](strategies/elasticsearch/).

| ID | Category | Notes |
|----|----------|-------|
| `elasticsearch.arbitrary_auth` | arbitrary_auth | Decisive when hit; anonymous 401/403, then two Basic headers both return the root |
| `elasticsearch.state_nonpersist` | state_nonpersist | Root UUID/version mismatches `/_nodes` or `/_cluster/health` |
| `elasticsearch.missing_index_ok` / `path_facade` / `method_stub` | static_signature | High-fidelity API non-compliance |
| `elasticsearch.cluster_health_stub` / `cat_stub` | static_signature | Health/cat endpoints echo root instead of proper shapes |
| `elasticsearch.content_type` / `product_header` | static_signature | Wrong Content-Type; modern version without `X-Elastic-Product` |
| `elasticsearch.content_negotiation` | static_signature | JSON-only reply to `Accept: application/yaml` (gated) |
| `elasticsearch.stock_cluster` | static_signature | Stock cluster_name / version / tagline / uuid (may be corroboration-gated) |
| `elasticsearch.root_framing` | static_signature | Non-speaker / malformed root document |

Full indicator list, ports, safe-mode, and non-destructive policy: [`strategies/elasticsearch/`](strategies/elasticsearch/).

### IPP / CUPS non-compliance (basic probe)

IPP uses **all three** basic strategies (HTTP+IPP with TLS fallback). Prefer
CUPS/IPP facade and auth/state tells over banner IOCs alone — see [`strategies/ipp/`](strategies/ipp/).

| ID | Category | Notes |
|----|----------|-------|
| `ipp.arbitrary_auth` | arbitrary_auth | Decisive when hit; anonymous 401/403, then two Basic credentials both 200 on `/admin` |
| `ipp.state_nonpersist` | state_nonpersist | Illegal-op still successful-ok · ghost printer drifts across reconnect |
| `ipp.ipp_clone` | static_signature | Decisive when hit (bitwise-identical IPP bodies) |
| `ipp.root_framing` / `ipp_framing` / `ghost_printer` / `request_id` / `illegal_op` | static_signature | High fidelity HTTP/IPP tells |
| `ipp.path_facade` / `method_stub` / `printers_stub` / `admin_open` | static_signature | Path/method/admin façades |
| `ipp.server_header` / `frozen_date` / `stock_body` | static_signature | Lure / clock (often corroboration-gated) |

Full indicator list, ports, safe-mode, and non-destructive policy: [`strategies/ipp/`](strategies/ipp/).

### HTTP decoy-web non-compliance (basic probe)

HTTP uses **all three** basic strategies plus a `proto_conformance` slot. Prefer
body-reading, method, and skin tells over banner IOCs alone — see [`strategies/http/`](strategies/http/).

| ID | Category | Notes |
|----|----------|-------|
| `http.arbitrary_auth` | arbitrary_auth | Decisive when hit; anonymous 401/403, then two Basic pairs both 200 on `/admin` |
| `http.state_nonpersist` | state_nonpersist | Set-Cookie session not honored across reconnect / canned page after accepted POST |
| `http.chunked_premature` | static_signature | **2xx** before the terminal chunk of an unterminated chunked POST (gated; TLS skipped) |
| `http.malformed_200` / `http.method_stub` | static_signature | Canned 200 on malformed POST · empty 405 stub |
| `http.login_skin` / `http.proxy_lure` / `http.framework_404_session` | static_signature | index.html redirect · 407 lure phrases · session-on-404 |
| `http.header_order` | static_signature | Lure header ordering (needs another static hit; reverse-proxy aware) |
| `http.wildcard_host` | proto_conformance | Invalid `Host` served 200 |
| `http.silent_accept` | static_signature | TCP accept with no HTTP bytes (tarpit face) |

Full indicator list, ports, safe-mode, and non-destructive policy: [`strategies/http/`](strategies/http/).

### SIP transaction-coherence non-compliance (basic probe)

SIP uses **all three** basic strategies. Prefer transaction-echo and Digest
tells over banner IOCs alone — see [`strategies/sip/`](strategies/sip/).

| ID | Category | Notes |
|----|----------|-------|
| `sip.arbitrary_auth` | arbitrary_auth | Decisive when hit; two fake-Digest REGISTERs both 200. Nonce reuse is not scored |
| `sip.state_nonpersist` | state_nonpersist | Canned identical 200s across CSeq advance · binding appears/vanishes |
| `sip.via_coherence` | static_signature | Response Via lacks `received=`/`rport=`/branch echo (gated; sent-by is 0.0.0.0) |
| `sip.cseq_echo` | static_signature | Response CSeq does not echo its own transaction (requests use 7 then 9; gated) |
| `sip.user_agent` | static_signature | Default-template User-Agent/Server |

Full indicator list, ports, safe-mode, and non-destructive policy: [`strategies/sip/`](strategies/sip/).

### Kubernetes API non-compliance (basic probe)

Kubernetes uses **static_signature** only (read-only TLS discovery on **6443** /
lab **16443**; no token spraying, no object access). Prefer path/shape facade
tells over banner IOCs alone — see [`strategies/kubernetes/`](strategies/kubernetes/).

| ID | Category | Notes |
|----|----------|-------|
| `kubernetes.api_framing` / `kubernetes.version_framing` / `kubernetes.health_framing` | static_signature | `/api` APIVersions · `/version` shape · `/livez`/`/healthz` not `ok` |
| `kubernetes.path_facade` / `kubernetes.method_stub` | static_signature | Unknown path returns version-shaped 200 · `DELETE /version` ignored |
| `kubernetes.stock_version` | static_signature | Stock `gitVersion` / `platform` lure (often corroboration-gated) |
| `kubernetes.unauthenticated_ok` | static_signature | `/api/v1` without a token dumps object lists instead of discovery (gated) |

Full indicator list, ports, safe-mode, and non-destructive policy: [`strategies/kubernetes/`](strategies/kubernetes/).

### Docker Engine API non-compliance (basic probe)

Docker uses **static_signature** only (read-only Engine HTTP API on **2375** /
lab **12375**; no auth/state axis). Prefer path/method/info facade tells over
banner IOCs alone — full strategy narrative and probe flow: [`strategies/docker/`](strategies/docker/).

| ID | Category | Notes |
|----|----------|-------|
| `docker.ping_framing` | static_signature | Non-speaker / `/_ping` body is not plain-text `OK` |
| `docker.version_framing` | static_signature | Non-speaker / thin `/version` lacking Engine shape beyond `ApiVersion`+`Version` |
| `docker.path_facade` / `method_stub` / `info_stub` | static_signature | High-fidelity API non-compliance |
| `docker.stock_version` | static_signature | Stock `ApiVersion` / `Version` / `GitCommit` lure (`ApiVersion` `1.0` and other common values are corroboration-gated, not decisive alone) |
| `docker.tls_hint_mismatch` | static_signature | Deferred — TLS Engine API **2376** out of scope (always skipped) |

Full indicator list, ports, safe-mode, and non-destructive policy: [`strategies/docker/`](strategies/docker/).

**Corroboration bonus**: +5% per protocol beyond the first (max +35%).

**High-signal bonus**: +15% when any triggered indicator has `fidelity` of `high` or
`decisive` (set on the `Indicator`, not a hardcoded ID list). Examples:
`ssh.kex_facade`, `pop3.auth_failed_blanket`, `imap.auth_failed_blanket`,
`redis.arbitrary_auth`, `snmp.arbitrary_community`.

The calculation is additive and capped:

```text
min(category contributions (+ intra-category) + bonuses, 100)
```

Repeated arbitrary authentication for two independent synthetic users is a decisive override to 100%.
Suppressed, skipped, and non-triggered indicators contribute zero. Passive-intel plugins may only use
categories `passive_intel` (scores via the passive weight; legacy `shodan` is accepted as an alias)
or `info` (**never scores**). They cannot create higher-weight categories such as `arbitrary_auth`.

## Scoped / Normalized Honeyscore (`-p`)

On **targeted single-port** audits (exactly one TCP port in the scan surface), reports also
include a **scoped** score that normalizes global contributions against the sum of
*in-scope* category weights (basic strategies the probed protocol can exercise, plus any
other category that was actually attempted):

```text
scoped = (category_total + bonuses) / (Σ in_scope_weights × 100) × 100
```

Auth-gated skips (for example SSH state checks after failed login) remain in the
denominator so a single-port audit is not over-normalized.
Example: POP3-only `-p 110` with attempted weights 0.75 and raw contribution 42.5% →
scoped ≈ 56.7%. Console, JSON (`scoped_score`), and SARIF expose both global and scoped.
Threat level uses `max(global, scoped)` when scoped applies.

## Score explanation in reports

Every JSON host report has `schema_version: "1.0"` and a `score_breakdown` object containing:

- each active category's weight, attempted state, triggered state, hit count,
  intra-category bonus, and contribution;
- each applied bonus and its contribution;
- optional `scoped` block for single-port audits;
- totals before and after the 100% cap;
- whether the decisive repeated-auth override applied; and
- the final score.

Each serialized indicator also has a four-state `status` (`clear`, `triggered`, `skipped`, or
`suppressed`), its `skip_reason`, `fidelity`, and structured `provenance`. This prevents an
unavailable probe from being mistaken for a clean result.

### Verbose console (`-v`)

Default output is the score panel (global Honeyscore, scoped when `-p` is a single port,
confidence, tactical action, threat level). With `-v` / `--verbose` the console also prints:

1. **Strategy contributions** — weight, hit count, intra-category bonus, hit/skip mark, contribution
2. **Score formula** — `categories + bonuses = raw → global`, plus listed bonuses and intra lines
3. **Scoped formula** (single-port only) — `(numerator / in-scope denominator) × 100`
4. **Protocol strategies** — per-face HIT / clean / skip / —
5. **Indicators** — status, fidelity, protocol, finding, detail
6. **Why this score** — triggered tells with fidelity tags

**Verdict bands** (effective score = max(global, scoped) when scoped applies):

| Band | Condition |
|------|-----------|
| Confirmed Honeypot | ≥60% |
| Suspected Honeypot | 30–59% |
| Inconclusive (Low-confidence anomalies detected) | &lt;30% **and** ≥1 unsuppressed triggered tell |
| Likely Real Host | &lt;30% **and** zero triggered tells (at least one probe attempted) |
| Service not detected | Every indicator skipped as a wrong-protocol / non-speaker (`not a … speaker` / `not an … speaker`). Transport failures (connection refused, unreachable) stay **Inconclusive**. |
| Inconclusive | No attempted probes (and not a service-absence skip set) |

## Confidence

Orthogonal to Honeyscore — measures probe breadth:

| Level | Heuristic |
|-------|-----------|
| Low | &lt;3 protocols, single indicator, or &gt;50% skipped |
| Medium | 3+ protocols, 2+ categories |
| High | 5+ protocol hits, or deep with 3+ deep categories |

High-fidelity tells alone raise low → medium confidence.

## Tactical action (red team)

Priority matrix (Honeyscore × Confidence × proxy):

| Action | When |
|--------|------|
| `INCONCLUSIVE` | Proxy detected, &gt;50% skipped, or threat **Service not detected** |
| `SKIP_TARGET` | Score ≥60%, confidence medium/high, no proxy |
| `PROCEED_CAUTION` | Ambiguous, low-confidence high score, or anomalies below Suspected |
| `PIVOT_POSSIBLE` | Score &lt;30%, **no** triggered tells, confidence medium/high |

## Capability degradation

When raw sockets or Scapy are unavailable, SYN-ACK and fixed ClientHello probes degrade gracefully; warnings appear in `capability_warnings`.
