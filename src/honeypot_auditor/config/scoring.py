"""Honeyscore weights, threat levels, and per-protocol strategy metadata."""

from __future__ import annotations

WEIGHTS: dict[str, float] = {
    "passive_intel": 0.25,
    "arbitrary_auth": 0.30,
    "state_nonpersist": 0.25,
    "static_signature": 0.20,
    "cotenancy": 0.15,
}

# Legacy indicator/plugin category "shodan" maps into the passive_intel weight bucket.
CATEGORY_ALIASES: dict[str, str] = {
    "shodan": "passive_intel",
}


def normalize_category(category: str) -> str:
    """Map legacy category names onto the current WEIGHTS keys."""
    key = (category or "").strip().lower()
    return CATEGORY_ALIASES.get(key, key)


CORROBORATION_PROTOCOL_THRESHOLD = 1
CORROBORATION_PROTOCOL_STEP_PCT = 5.0
CORROBORATION_PROTOCOL_MAX_BONUS = 35.0

# Extra hits in the same category add diminishing corroboration (cap +15%).
INTRA_CATEGORY_STEP_PCT = 7.5
INTRA_CATEGORY_MAX_BONUS_PCT = 15.0

# Indicator.fidelity "high" / "decisive" awards this bonus once per audit.
HIGH_SIGNAL_BONUS_PCT = 15.0
HIGH_SIGNAL_FIDELITIES = frozenset({"high", "decisive"})

# Valid Indicator.fidelity values (default medium).
FIDELITY_LEVELS = frozenset({"low", "medium", "high", "decisive"})

BASIC_STRATEGIES: tuple[str, ...] = ("arbitrary_auth", "state_nonpersist", "static_signature")

STRATEGY_LABELS: dict[str, str] = {
    "passive_intel": "Passive intel (Shodan / Censys / plugins)",
    "arbitrary_auth": "Arbitrary auth",
    "state_nonpersist": "State non-persistence",
    "static_signature": "Static signature",
    "behavior": "Shell execution semantics",
    "coherence": "Cross-artifact OS coherence",
    "stack_fingerprint": "HASSH / TCP stack fingerprint",
    "proto_conformance": "Protocol FSM conformance",
    "cotenancy": "Multi-service honeypot buffet",
    "corroboration": "Multi-protocol corroboration bonus",
    "temporal": "Temporal / latency behavior",
}

PROTOCOL_STRATEGIES: dict[str, dict[str, str]] = {
    "ssh": {
        "arbitrary_auth": "any-password (2 random users)",
        "state_nonpersist": "exec vs fake PTY · sftp subsystem · /tmp canary",
        "static_signature": "banner · KEX facade · lure whoami · honeyfs · hollow direct-tcpip",
    },
    "telnet": {
        "arbitrary_auth": "any-password (2 random users)",
        "state_nonpersist": "canned reject · /tmp canary · identical command desert",
        "static_signature": "UAV / IAC spray · AYT stub · unknown-option WILL · lure whoami · fake tty/pipes",
    },
    "ftp": {
        "arbitrary_auth": "stock decoy · anonymous then random credential walk",
        "state_nonpersist": "PASV mismatch · canned 530 · STOR/SIZE · FEAT/PWD desert · QUIT zombie",
        "static_signature": "stock 220 · SYST L8 · PORT bounce · FEAT capability lie",
    },
    "smtp": {
        "arbitrary_auth": "AUTH any-password · open relay",
        "state_nonpersist": ("MAIL then RCPT 503 (lost envelope) · envelope survives RSET"),
        "static_signature": (
            "loopback identity · VRFY/EXPN/STARTTLS/ETRN monotone · STARTTLS capability lie"
        ),
    },
    "http": {
        "arbitrary_auth": (
            "two entropy-varied Basic pairs both 200 on a path that anonymously challenged 401/403"
        ),
        "state_nonpersist": "session cookie replay returns 401/403 · POST body not retained",
        "static_signature": (
            "empty PUT 405 · GET / → index.html login skin · 407 Via localhost · "
            "2xx before the terminal chunk of an unterminated chunked POST"
        ),
    },
    "pop3": {
        "arbitrary_auth": "two random USER/PASS pairs",
        "state_nonpersist": ("STAT/NOOP before authentication · LIST/UIDL before authentication"),
        "static_signature": (
            "+OK greeting framing · unknown-command rejection · "
            "auth-failed -ERR blanket (STAT/CAPA/HPAU) · stock lure banner · "
            "lowercase-verb rejection · plaintext before TLS ClientHello (POP3S)"
        ),
    },
    "imap": {
        "arbitrary_auth": "two random LOGIN pairs",
        "state_nonpersist": "SELECT/LIST before authentication",
        "static_signature": (
            "* OK greeting framing · unknown-command rejection · "
            "auth-failed NO/BAD blanket (CAPABILITY/LIST/XZPQ) · stock Exchange lure"
        ),
    },
    "smb": {
        "arbitrary_auth": "two entropy-varied credentials both establish a session",
        "state_nonpersist": "bogus pipe NTSTATUS · ghost share TREE_CONNECT",
        "static_signature": (
            "SMB1/EOL native_os · static/empty-TargetInfo NTLM · stock lure shares · silent accept"
        ),
    },
    "sip": {
        "arbitrary_auth": ("two entropy-varied Digest REGISTER both 200 without a valid response"),
        "state_nonpersist": "CSeq / Call-ID binding not monotonic after re-REGISTER",
        "static_signature": "default User-Agent template · Via received/rport coherence · CSeq echo",
    },
    "vnc": {
        "arbitrary_auth": "",
        "state_nonpersist": "RFB auth always canned failure (no desktop)",
        "static_signature": "RFB 3.8 VNC-auth only · canned Authentication failure · type-0 still challenges",
    },
    "redis": {
        "arbitrary_auth": "two random AUTH passwords both +OK",
        "state_nonpersist": "key vanishes after reconnect · DBSIZE ignores SET · EX TTL ignored",
        "static_signature": (
            "PING stub · COMMAND/EVAL/CONFIG stub · AUTH-invalid+COMMAND NOAUTH wall · "
            "frozen INFO · HELP redis-cli · missing/mismatched ECHO/SELECT · "
            "TYPE/INCR facade · GET arity facade · MULTI/EXEC stub · QUIT zombie"
        ),
    },
    "mqtt": {
        "arbitrary_auth": "two random CONNECT username/password pairs (when anon rejected)",
        "state_nonpersist": (
            "SUBSCRIBE without CONNECT · two-client pub/sub bus canary · "
            "hollow session_present resume · keep-alive zombie"
        ),
        "static_signature": (
            "CONNACK framing · invalid protocol-name facade (MXTT) · "
            "empty clientId+clean_session=0 · QoS1 PUBACK packet-id · PINGRESP stub"
        ),
    },
    "snmp": {
        "arbitrary_auth": "two random community strings both get successful GetResponse",
        "state_nonpersist": "",
        "static_signature": (
            "request-id echo · invalid version facade · noSuch success on missing OID · "
            "BER/PDU framing · stock sysDescr lure · GetNext stub · wrong MIB ASN.1 types · "
            "OID-name echo · bitwise-identical canned replies · SNMP-over-TCP framing / "
            "silent accept (RFC 3430) · trap-port Get façade / Trap echo"
        ),
    },
    "dns": {
        "arbitrary_auth": (
            "two entropy-varied private-label / bogus-TLD queries both NOERROR "
            "(open-resolver / static SOA façade)"
        ),
        "state_nonpersist": (
            "bitwise-identical positive answer · answer-section SOA serial frozen · "
            "AA/TTL contradiction"
        ),
        "static_signature": (
            "header framing · txid echo · illegal OPCODE facade · question echo · "
            "RCODE stub on .invalid · response clone · 0x20 case mismatch · "
            "EDNS OPT facade · message-length incoherence · stock TXT/SOA lure · "
            "TCP length framing · synthetic AXFR façade · TC=1 / incoherent large "
            "TCP payload · EDNS DO (DNSSEC) mishandling over TCP"
        ),
    },
    "ntp": {
        "arbitrary_auth": ("mode-3 burst still served with uniform mode-4 (missing KoD RATE/DENY)"),
        "state_nonpersist": (
            "transmit/receive timestamps frozen or move backwards across exchanges"
        ),
        "static_signature": (
            "framing · mode/VN facade · originate echo · stratum facade · "
            "bitwise-identical canned replies · zeroed clock metrics · epoch-zero · "
            "implausible precision/poll metadata · stock refid"
        ),
    },
    "elasticsearch": {
        "arbitrary_auth": (
            "anonymous GET / challenged 401/403, then two entropy-varied Basic "
            "headers both return the ES root"
        ),
        "state_nonpersist": "GET / cluster UUID/version mismatches /_nodes or /_cluster/health",
        "static_signature": (
            "root framing · stock cluster/version/tagline/uuid · missing-index 200 · "
            "unknown-path root facade · DELETE/PUT/HEAD method stubs · "
            "/_cluster/health and /_cat/health shape facades · non-JSON Content-Type · "
            "Accept: yaml negotiation ignored · X-Elastic-Product mismatch"
        ),
    },
    "docker": {
        "arbitrary_auth": (
            "anonymous GET /version challenged 401/403, then two entropy-varied "
            "Basic credentials both return Engine version JSON"
        ),
        "state_nonpersist": "GET /version Version mismatches /info ServerVersion after reconnect",
        "static_signature": (
            "ping/version framing · stock ApiVersion/Version/GitCommit · "
            "unknown-path version/info facade · DELETE/PUT /_ping method stubs · "
            "/info missing fields or version echo · /containers/json list facade · "
            "TLS hint deferred (2376)"
        ),
    },
    "ipp": {
        "arbitrary_auth": (
            "anonymous /admin challenged 401/403, then two entropy-varied Basic "
            "credentials both return 200"
        ),
        "state_nonpersist": (
            "unsupported IPP opcode still successful-ok · ghost printer identity fails across reconnect"
        ),
        "static_signature": (
            "CUPS root framing · stock Server header · unknown-path root facade · "
            "DELETE method stub · /printers stub · open /admin · frozen Date · "
            "IPP Content-Type framing · ghost-printer successful-ok · request-id "
            "echo · bitwise-identical IPP replies · illegal operation · stock HTML "
            "body lure"
        ),
    },
    "memcached": {
        "arbitrary_auth": ("ASCII set accepted while a binary SASL frame is answered as ASCII"),
        "state_nonpersist": (
            "probe-key set then get miss inside the TTL window / stats ignore the write"
        ),
        "static_signature": (
            "VERSION framing · STAT/END framing · unknown-command ERROR · "
            "get-miss END · gets/CAS token facade · canned stats clone · "
            "VERSION-vs-stats version lie · stock VERSION lure · "
            "bare verbosity flush-stub stand-in · noreply facade"
        ),
    },
    "ssdp": {
        "arbitrary_auth": "",
        "state_nonpersist": "",
        "static_signature": (
            "M-SEARCH framing · header facade · ST echo · response clone · "
            "stock SERVER lure · LOCATION loopback · method stub · "
            "empty EXT · CACHE-CONTROL max-age · USN↔ST coherence · "
            "absolute http(s) LOCATION URI · MAN facade · HOST blindness"
        ),
    },
    "kubernetes": {
        "arbitrary_auth": (
            "anonymous GET /version challenged 401/403, then two entropy-varied "
            "Bearer tokens both return a version document"
        ),
        "state_nonpersist": (
            "/version gitVersion/gitCommit drifts across reconnect or contradicts /apis"
        ),
        "static_signature": (
            "livez/healthz framing · /version framing · /api APIVersions shape · "
            "/apis APIGroupList shape · unknown-path version facade · "
            "DELETE /version method stub · stock gitVersion/platform · "
            "unauthenticated /api/v1 object-list dump"
        ),
    },
    "pptp": {
        "arbitrary_auth": (
            "dual entropy-varied Outgoing-Call-Requests accepted without the "
            "Peer's Call-ID echo (or with a hollow Call ID)"
        ),
        "state_nonpersist": ("Echo-Reply Identifier does not echo the Echo-Request"),
        "static_signature": (
            "SCCRP framing · protocol version facade / stock hostname-vendor · "
            "unknown control type answered like successful SCCRP"
        ),
    },
    "mysql": {
        "arbitrary_auth": "",
        "state_nonpersist": (
            "drop after 1045 · emulator Expected-seq FSM · SSL-request silent drop · "
            "identical 1045 across usernames"
        ),
        "static_signature": "EOL 5.5.x ubuntu greeting · stock handshake caps · frozen scramble",
    },
    "git": {
        "arbitrary_auth": "two entropy-varied HTTP Basic / pkt-line auth both accepted",
        "state_nonpersist": "advertised upload-pack capabilities fail on follow-up negotiation",
        "static_signature": "git-upload-pack always ERR no such repository",
    },
    "rdp": {
        "arbitrary_auth": "",
        "state_nonpersist": "second packet is canned negotiation failure",
        "static_signature": "canned NLA cookie 0x1234",
    },
    "httpproxy": {
        "arbitrary_auth": "two entropy-varied Proxy-Authorization Basic pairs both allow CONNECT/GET",
        "state_nonpersist": "prior proxy success becomes identical canned 407 on reconnect",
        "static_signature": "407 Via localhost · frozen squid 3.3.8 · ISA deny phrase",
    },
    "mssql": {
        "arbitrary_auth": "",
        "state_nonpersist": (
            "canned LOGIN7 18456 failure · LOGIN7 error clone across usernames · "
            "TLS close after ENCRYPT_NOT_SUP"
        ),
        "static_signature": "canned TDS prelogin · PRELOGIN encrypt NOT SUP · PRELOGIN option blindness",
    },
    "mongodb": {
        "arbitrary_auth": "",
        "state_nonpersist": "ping unauthorized after hello · identical hello across reconnects",
        "static_signature": (
            "hello connectionId frozen at 1 · OP_MSG synthetic reply · responseTo mismatch"
        ),
    },
    "postgres": {
        "arbitrary_auth": "",
        "state_nonpersist": "cleartext-only auth · frozen auth.c:326 fail blob",
        "static_signature": "SSLRequest → N then AuthenticationCleartextPassword only",
    },
    "tftp": {
        "arbitrary_auth": "",
        "state_nonpersist": "TID reuse across independent RRQs",
        "static_signature": (
            "TID fixed_source_port · opcode/error/mode/WRQ facades · "
            "RFC 2347 option blindness · response clone · no OACK/DATA retransmit · "
            "DATA block >512 without negotiated blksize · stock ERROR/DATA lure"
        ),
    },
    "dhcp": {
        "arbitrary_auth": "",
        "state_nonpersist": "xid not echoed across two DISCOVERs (RFC 2131 §4.1)",
        "static_signature": (
            "BOOTP framing (cookie/op/option 53 · ACK/NAK to DISCOVER) · "
            "canned OFFER clone for distinct xid/chaddr"
        ),
    },
    "netbios": {
        "arbitrary_auth": "session granted for a called name that cannot exist (0x82)",
        "state_nonpersist": "NBNS transaction ID not echoed across two queries",
        "static_signature": (
            "RFC 1002 header/RR framing · canned node-status clone for distinct names · "
            "session response type outside 0x82/0x83/0x8F"
        ),
    },
    "syslog": {
        "arbitrary_auth": "",
        "state_nonpersist": "",
        "static_signature": (
            "reply on the ack-less UDP channel (RFC 5426) · reply/echo on the "
            "RFC 6587 TCP framing channel"
        ),
    },
    "modbus": {
        "arbitrary_auth": "",
        "state_nonpersist": "MBAP transaction ID not echoed across two requests",
        "static_signature": (
            "MBAP framing (protocol ID / length coherence) · broadcast (unit 255) "
            "answered · undefined function code answered normally · illegal read "
            "quantity served"
        ),
    },
    "socks": {
        "arbitrary_auth": (
            "two entropy-varied SOCKS5 USER/PASS pairs both STATUS=0 "
            "(SOCKS4 USERID is not authentication)"
        ),
        "state_nonpersist": (
            "bitwise-identical full SOCKS5 CONNECT success replies across "
            "reconnects (fixed STATUS/CD codes alone are not scored)"
        ),
        "static_signature": (
            "greeting framing · METHOD not in offered list · CONNECT without "
            "advertised auth · dual SOCKS4 open-access grants · silent TCP "
            "accept · stock lure tokens"
        ),
    },
    "bgp": {
        "arbitrary_auth": (
            "dual entropy-varied OPEN (distinct AS + TEST-NET BGP Identifier) "
            "both answered with peer OPEN (open-peer façade; gated)"
        ),
        "state_nonpersist": (
            "bitwise-identical peer OPEN bodies across reconnects "
            "(folded into open_facade when dual OPEN already scored)"
        ),
        "static_signature": (
            "BGP framing · OPEN version ≠ 4 / stock lure · malformed length "
            "answered with OPEN/KEEPALIVE instead of NOTIFICATION · silent "
            "TCP accept"
        ),
    },
    "nfs": {
        "arbitrary_auth": (
            "dual non-NFS RPC programs (portmap + mountd) both MSG_ACCEPTED "
            "SUCCESS on TCP/2049 (program façade; gated)"
        ),
        "state_nonpersist": (
            "bitwise-identical RPC bodies across distinct XIDs, or reply XID not echoed"
        ),
        "static_signature": (
            "ONC RPC record-marking / REPLY framing · illegal NFS version "
            "accepted as SUCCESS · silent TCP accept · stock lure tokens"
        ),
    },
}

DEEP_WEIGHTS: dict[str, float] = {
    "behavior": 0.18,
    "coherence": 0.15,
    "stack_fingerprint": 0.12,
    "proto_conformance": 0.12,
    "temporal": 0.10,
}

EXTENDED_PROBE_PORTS: dict[str, int] = {
    "modbus": 1502,
    "snmp": 161,
}

COTENANCY_CORROBORATION_CATEGORIES = frozenset(
    {
        "arbitrary_auth",
        "behavior",
        "static_signature",
        "state_nonpersist",
        "coherence",
        "stack_fingerprint",
    }
)

THREAT_CONFIRMED = 60.0
THREAT_SUSPECTED = 30.0

THREAT_LEVELS = {
    "confirmed": "Confirmed Honeypot",
    "suspected": "Suspected Honeypot",
    "likely_real": "Likely Real Host",
    "inconclusive": "Inconclusive",
    # Fired tells below Suspected must never read as "Likely Real Host".
    "anomalies": "Inconclusive (Low-confidence anomalies detected)",
    # Every strategy skipped because the port never spoke the protocol (e.g. not RESP).
    "not_detected": "Service not detected",
}
