"""DNS fingerprint engine (RFC 1035 + light RFC 6891 EDNS0).

RFC non-compliance strategies:
  · arbitrary_auth — two entropy-varied private-label / bogus-TLD queries both NOERROR
  · state_nonpersist — bitwise-identical positive answer · answer-section SOA serial
    frozen · AA/TTL contradiction (authority SOA on NXDOMAIN is not a freeze)
  · static_signature — header framing, txid echo, OPCODE facade, question echo,
    RCODE stub on .invalid, response clone, 0x20 case mismatch (gated),
    EDNS FORMERR on valid OPT, stock TXT/SOA lure tokens (gated),
    DNS-over-TCP length framing · synthetic AXFR façade · TC=1 on TCP ·
    DO-bit EDNS mishandling

UDP/53 + TCP/53 (lab 15353). See docs/strategies/dns/.
Budget ≤8 UDP exchanges and ≤3 TCP sessions (never IXFR/ANY flood; one synthetic
AXFR for `.invalid` only — no real-zone dump).
"""

from __future__ import annotations

import re
import secrets
import struct
from contextlib import closing
from dataclasses import dataclass

from honeypot_auditor.models import Indicator, skipped_indicator
from honeypot_auditor.netutil import closed_reason, udp_exchange
from honeypot_auditor.probes.common import (
    entropy_varied_creds,
    is_safe_mode,
    jittered_reconnect_pause,
    rtt_evidence,
    skip_suite,
)
from honeypot_auditor.probes.udp._engine import UDPEngine
from honeypot_auditor.proxy_transport import create_connection
from honeypot_auditor.settings import settings

OPCODE_QUERY = 0
OPCODE_IQUERY = 1
OPCODE_STATUS = 2
OPCODE_ILLEGAL = 14  # reserved / unused — should not be answered as QUERY

TYPE_A = 1
TYPE_TXT = 16
TYPE_SOA = 6
TYPE_OPT = 41
TYPE_RRSIG = 46
TYPE_DNSKEY = 48
TYPE_AXFR = 252
CLASS_IN = 1

RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_NOTIMP = 4
RCODE_REFUSED = 5
RCODE_NOTAUTH = 9
RCODE_NOTZONE = 10

# Illegal/reserved OPCODE replies that real resolvers emit (RFC 1035 §4.1.1).
# Only NOERROR (answered as a normal QUERY) is a façade tell.
_CLEAN_ILLEGAL_OPCODE_RCODES = frozenset(
    {
        RCODE_FORMERR,
        RCODE_SERVFAIL,
        RCODE_NXDOMAIN,
        RCODE_NOTIMP,
        RCODE_REFUSED,
    }
)

_DNS_SKIP = (
    (
        "dns.arbitrary_auth",
        "DNS returns NOERROR for two entropy-varied private-label queries",
        "arbitrary_auth",
    ),
    (
        "dns.state_nonpersist",
        "DNS answer state is frozen or contradictory across re-query",
        "state_nonpersist",
    ),
    (
        "dns.header_framing",
        "DNS response header framing is invalid",
        "static_signature",
    ),
    (
        "dns.txid",
        "DNS response transaction ID does not echo the request",
        "static_signature",
    ),
    (
        "dns.header_facade",
        "DNS answers an illegal OPCODE as a normal QUERY response",
        "static_signature",
    ),
    (
        "dns.question_echo",
        "DNS response question section does not echo the request",
        "static_signature",
    ),
    (
        "dns.rcode_stub",
        "DNS returns NOERROR with answers for an NXDOMAIN name",
        "static_signature",
    ),
    (
        "dns.response_clone",
        "DNS returns bitwise-identical replies for distinct transaction IDs",
        "static_signature",
    ),
    (
        "dns.case_encoding_mismatch",
        "DNS question QNAME casing was rewritten (0x20 mismatch)",
        "static_signature",
    ),
    (
        "dns.edns_facade",
        "DNS mishandles a valid EDNS0 OPT pseudo-RR",
        "static_signature",
    ),
    (
        "dns.length_incoherence",
        "DNS message length disagrees with its declared sections",
        "static_signature",
    ),
    (
        "dns.stock_payload",
        "DNS answer/authority rdata matches a stock honeypot lure",
        "static_signature",
    ),
)

_DNS_TCP_SKIP = (
    (
        "dns.tcp_framing",
        "DNS-over-TCP length-prefix framing is invalid",
        "static_signature",
    ),
    (
        "dns.tcp_axfr",
        "DNS-over-TCP accepts AXFR for a synthetic nonexistent zone",
        "static_signature",
    ),
    (
        "dns.tcp_large",
        "DNS-over-TCP sets TC=1 or delivers an incoherent large message",
        "static_signature",
    ),
    (
        "dns.tcp_dnssec",
        "DNS-over-TCP mishandles a valid EDNS DO (DNSSEC OK) bit",
        "static_signature",
    ),
)

_CLEAN_AXFR_RCODES = frozenset(
    {
        RCODE_FORMERR,
        RCODE_SERVFAIL,
        RCODE_NXDOMAIN,
        RCODE_NOTIMP,
        RCODE_REFUSED,
        RCODE_NOTAUTH,
        RCODE_NOTZONE,
    }
)

_STOCK_TOKENS = (
    "dionaea",
    "opencanary",
    "conpot",
    "honeytrap",
    "dns honeypot",
    "honeypot dns",
    "fake dns",
    "honeypot",
)


@dataclass(frozen=True)
class DnsRR:
    name: str
    rtype: int
    rclass: int
    ttl: int
    rdata: bytes


@dataclass(frozen=True)
class DnsMessage:
    txid: int
    qr: int
    opcode: int
    aa: bool
    tc: bool
    rd: bool
    ra: bool
    rcode: int
    qdcount: int
    ancount: int
    nscount: int
    arcount: int
    question_name: str
    qtype: int
    qclass: int
    answers: tuple[DnsRR, ...]
    additionals: tuple[DnsRR, ...]
    has_opt: bool
    raw_question: bytes
    authority: tuple[DnsRR, ...] = ()
    end_pos: int = -1


def pack_header(
    txid: int,
    *,
    qr: int = 0,
    opcode: int = 0,
    aa: bool = False,
    tc: bool = False,
    rd: bool = False,
    ra: bool = False,
    rcode: int = 0,
    qdcount: int = 0,
    ancount: int = 0,
    nscount: int = 0,
    arcount: int = 0,
) -> bytes:
    flags = (
        ((qr & 1) << 15)
        | ((opcode & 0xF) << 11)
        | ((1 if aa else 0) << 10)
        | ((1 if tc else 0) << 9)
        | ((1 if rd else 0) << 8)
        | ((1 if ra else 0) << 7)
        | (rcode & 0xF)
    )
    return struct.pack(
        "!HHHHHH",
        txid & 0xFFFF,
        flags,
        qdcount & 0xFFFF,
        ancount & 0xFFFF,
        nscount & 0xFFFF,
        arcount & 0xFFFF,
    )


def encode_qname(name: str) -> bytes:
    """Encode a dotted name to wire labels, preserving character case."""
    name = name.rstrip(".")
    if not name:
        return b"\x00"
    out = bytearray()
    for label in name.split("."):
        raw = label.encode("ascii", "strict")
        if not raw or len(raw) > 63:
            raise ValueError(f"invalid DNS label {label!r}")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def _decode_name(data: bytes, pos: int, *, depth: int = 0) -> tuple[str, int, bytes]:
    """Return (dotted_name, next_pos, raw_bytes_consumed_without_compression_follow)."""
    if depth > 20 or pos >= len(data):
        return "", -1, b""
    labels: list[str] = []
    raw = bytearray()
    start = pos
    jumped = False
    end_pos = pos
    while pos < len(data):
        length = data[pos]
        if length == 0:
            raw.append(0)
            pos += 1
            if not jumped:
                end_pos = pos
            break
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                return "", -1, b""
            pointer = ((length & 0x3F) << 8) | data[pos + 1]
            if not jumped:
                raw.extend(data[pos : pos + 2])
                end_pos = pos + 2
                jumped = True
            suffix, _, _ = _decode_name(data, pointer, depth=depth + 1)
            if suffix:
                labels.append(suffix)
            break
        if length & 0xC0:
            return "", -1, b""
        pos += 1
        if pos + length > len(data):
            return "", -1, b""
        label = data[pos : pos + length]
        raw.append(length)
        raw.extend(label)
        labels.append(label.decode("ascii", "replace"))
        pos += length
        if not jumped:
            end_pos = pos
    else:
        return "", -1, b""
    # When compression jumps mid-name, join carefully.
    if labels and "." in labels[-1] and len(labels) > 1:
        head = ".".join(labels[:-1])
        name = f"{head}.{labels[-1]}" if head else labels[-1]
    else:
        name = ".".join(labels)
    return name, end_pos if end_pos > start else pos, bytes(raw)


def _parse_rrs(data: bytes, pos: int, count: int) -> tuple[tuple[DnsRR, ...], int, bool]:
    rrs: list[DnsRR] = []
    has_opt = False
    for _ in range(count):
        name, pos, _raw = _decode_name(data, pos)
        if pos < 0 or pos + 10 > len(data):
            return tuple(rrs), -1, has_opt
        rtype, rclass, ttl, rdlen = struct.unpack_from("!HHIH", data, pos)
        pos += 10
        if pos + rdlen > len(data):
            return tuple(rrs), -1, has_opt
        rdata = data[pos : pos + rdlen]
        pos += rdlen
        if rtype == TYPE_OPT:
            has_opt = True
        rrs.append(DnsRR(name=name, rtype=rtype, rclass=rclass, ttl=ttl, rdata=rdata))
    return tuple(rrs), pos, has_opt


def parse_dns_message(data: bytes) -> DnsMessage | None:
    if len(data) < 12:
        return None
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack_from("!HHHHHH", data, 0)
    qr = (flags >> 15) & 1
    opcode = (flags >> 11) & 0xF
    aa = bool((flags >> 10) & 1)
    tc = bool((flags >> 9) & 1)
    rd = bool((flags >> 8) & 1)
    ra = bool((flags >> 7) & 1)
    rcode = flags & 0xF
    pos = 12
    question_name = ""
    qtype = 0
    qclass = 0
    raw_question = b""
    if qdcount > 0:
        question_name, pos, _ = _decode_name(data, pos)
        if pos < 0 or pos + 4 > len(data):
            return None
        qtype, qclass = struct.unpack_from("!HH", data, pos)
        # Capture exact on-wire question bytes (labels + type/class).
        raw_question = data[12 : pos + 4]
        pos += 4
        # Only consume the first question for echo checks.
        for _ in range(qdcount - 1):
            _n, pos, _ = _decode_name(data, pos)
            if pos < 0 or pos + 4 > len(data):
                return None
            pos += 4
    answers, pos, _ = _parse_rrs(data, pos, ancount)
    if pos < 0:
        return None
    authority, pos, _ = _parse_rrs(data, pos, nscount)
    if pos < 0:
        return None
    additionals, pos, has_opt = _parse_rrs(data, pos, arcount)
    if pos < 0:
        return None
    if any(rr.rtype == TYPE_OPT for rr in additionals):
        has_opt = True
    return DnsMessage(
        txid=txid,
        qr=qr,
        opcode=opcode,
        aa=aa,
        tc=tc,
        rd=rd,
        ra=ra,
        rcode=rcode,
        qdcount=qdcount,
        ancount=ancount,
        nscount=nscount,
        arcount=arcount,
        question_name=question_name,
        qtype=qtype,
        qclass=qclass,
        answers=answers,
        authority=authority,
        additionals=additionals,
        has_opt=has_opt,
        raw_question=raw_question,
        end_pos=pos,
    )


def _encode_rr(rr: DnsRR) -> bytes:
    return encode_qname(rr.name) + struct.pack(
        "!HHIH", rr.rtype, rr.rclass, rr.ttl & 0xFFFFFFFF, len(rr.rdata)
    ) + rr.rdata


def build_opt_rr(
    *, udp_payload: int = 1232, version: int = 0, do: bool = False
) -> DnsRR:
    # OPT: NAME=root, TYPE=41, CLASS=UDP payload, TTL=ext-rcode|version|flags
    # DO (DNSSEC OK) is bit 15 of the flags field in the lower 16 bits of TTL.
    ttl = (version & 0xFF) << 16
    if do:
        ttl |= 0x8000
    return DnsRR(name="", rtype=TYPE_OPT, rclass=udp_payload & 0xFFFF, ttl=ttl, rdata=b"")


# Probe-safe ceiling for one framed DNS TCP body. Still above the classic
# 512-byte UDP limit (so tcp_large can fire) without allowing a peer to stall
# the auditor on a claimed 65535-byte read.
_MAX_TCP_DNS_MESSAGE = 8192


@dataclass(frozen=True)
class DnsTcpExchange:
    """One DNS-over-TCP session: length-prefixed messages (RFC 1035 §4.2.2)."""

    messages: tuple[bytes, ...]
    error: str
    raw: bytes = b""
    declared_length: int = 0


def pack_tcp_message(message: bytes) -> bytes:
    """Prefix a DNS message with the 2-byte TCP length field."""
    if len(message) > 0xFFFF:
        raise ValueError("DNS TCP message exceeds 65535 bytes")
    return struct.pack("!H", len(message)) + message


def _recv_exact(sock, count: int) -> bytes:
    """Read up to count bytes; a timeout keeps the partial read (framing evidence)."""
    buf = b""
    while len(buf) < count:
        try:
            chunk = sock.recv(count - len(buf))
        except TimeoutError:
            break
        if not chunk:
            break
        buf += chunk
    return buf


def dns_tcp_exchange(
    host: str,
    port: int,
    message: bytes,
    *,
    max_messages: int = 1,
    timeout: float | None = None,
) -> DnsTcpExchange:
    """Send one length-prefixed DNS message; read up to ``max_messages`` replies."""
    if timeout is None:
        timeout = settings.timeout_seconds
    max_messages = max(1, min(int(max_messages), 3))
    try:
        with closing(create_connection(host, port, timeout)) as sock:
            sock.settimeout(timeout)
            sock.sendall(pack_tcp_message(message))
            messages: list[bytes] = []
            raw = bytearray()
            for _ in range(max_messages):
                hdr = _recv_exact(sock, 2)
                raw.extend(hdr)
                if len(hdr) < 2:
                    if messages:
                        break
                    return DnsTcpExchange(
                        (),
                        "short TCP length prefix" if hdr else "timed out",
                        bytes(raw),
                    )
                length = int.from_bytes(hdr, "big")
                if length < 12:
                    body = _recv_exact(sock, min(max(length, 0), 512))
                    raw.extend(body)
                    return DnsTcpExchange(
                        (body,) if body else (),
                        f"TCP length {length} shorter than DNS header",
                        bytes(raw),
                        declared_length=length,
                    )
                if length > _MAX_TCP_DNS_MESSAGE:
                    # Do not attempt a full 64KiB read — sample evidence only.
                    body = _recv_exact(sock, _MAX_TCP_DNS_MESSAGE)
                    raw.extend(body)
                    return DnsTcpExchange(
                        (body,) if body else (),
                        (
                            f"TCP length {length} exceeds probe cap "
                            f"{_MAX_TCP_DNS_MESSAGE}"
                        ),
                        bytes(raw),
                        declared_length=length,
                    )
                body = _recv_exact(sock, length)
                raw.extend(body)
                if len(body) != length:
                    return DnsTcpExchange(
                        tuple(messages) + ((body,) if body else ()),
                        f"TCP length {length} delivered {len(body)}",
                        bytes(raw),
                        declared_length=length,
                    )
                messages.append(body)
                # Stop early on a definitive non-success AXFR reply.
                msg = parse_dns_message(body)
                if (
                    msg is not None
                    and msg.qtype == TYPE_AXFR
                    and msg.rcode != RCODE_NOERROR
                ):
                    break
            return DnsTcpExchange(tuple(messages), "", bytes(raw))
    except (OSError, ImportError) as exc:
        return DnsTcpExchange((), closed_reason(str(exc)), b"")


def build_query(
    qname: str,
    *,
    txid: int | None = None,
    rd: bool = True,
    qtype: int = TYPE_A,
    qclass: int = CLASS_IN,
    opcode: int = OPCODE_QUERY,
    opt: DnsRR | None = None,
) -> bytes:
    if txid is None:
        txid = secrets.randbelow(0x10000)
    question = encode_qname(qname) + struct.pack("!HH", qtype, qclass)
    arcount = 1 if opt is not None else 0
    header = pack_header(
        txid,
        qr=0,
        opcode=opcode,
        rd=rd,
        qdcount=1,
        arcount=arcount,
    )
    body = header + question
    if opt is not None:
        body += _encode_rr(opt)
    return body


def build_response(
    request: DnsMessage,
    *,
    rcode: int,
    aa: bool = False,
    ra: bool = True,
    answers: tuple[DnsRR, ...] = (),
    authority: tuple[DnsRR, ...] = (),
    txid_override: int | None = None,
    qr: int = 1,
    echo_question: bool = True,
) -> bytes:
    txid = request.txid if txid_override is None else (txid_override & 0xFFFF)
    if echo_question and request.question_name:
        qname = request.question_name
        qtype = request.qtype or TYPE_A
        qclass = request.qclass or CLASS_IN
        question = encode_qname(qname) + struct.pack("!HH", qtype, qclass)
        qdcount = 1
    else:
        question = b""
        qdcount = 0
    an_bytes = b"".join(_encode_rr(rr) for rr in answers)
    ns_bytes = b"".join(_encode_rr(rr) for rr in authority)
    header = pack_header(
        txid,
        qr=qr,
        opcode=OPCODE_QUERY,
        aa=aa,
        rd=request.rd,
        ra=ra,
        rcode=rcode,
        qdcount=qdcount,
        ancount=len(answers),
        nscount=len(authority),
    )
    return header + question + an_bytes + ns_bytes


def attach_additional(message: bytes, additionals: tuple[DnsRR, ...]) -> bytes:
    """Rewrite ARCOUNT and append additional RRs onto an existing message."""
    if len(message) < 12:
        return message
    txid, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", message, 0)
    ar = len(additionals)
    header = struct.pack("!HHHHHH", txid, flags, qd, an, ns, ar)
    return header + message[12:] + b"".join(_encode_rr(rr) for rr in additionals)


def _mixed_case_qname() -> str:
    """Synthetic .invalid name with mixed case for 0x20 checks."""
    nonce = secrets.token_hex(2)
    raw = f"hpaudit-{nonce}.invalid"
    out: list[str] = []
    flip = True
    for ch in raw:
        if ch.isalpha():
            out.append(ch.upper() if flip else ch.lower())
            flip = not flip
        else:
            out.append(ch)
    return "".join(out)


def _exchange(host: str, port: int, payload: bytes):
    ex = udp_exchange(host, port, payload, connected=False)
    return ex


def _stock_hit(text: str) -> str:
    low = text.lower()
    for token in _STOCK_TOKENS:
        if token in low:
            return token
    return ""


def _rr_text(rr: DnsRR) -> str:
    if rr.rtype == TYPE_TXT:
        # TXT: length-prefixed character-strings.
        parts: list[str] = []
        i = 0
        while i < len(rr.rdata):
            n = rr.rdata[i]
            i += 1
            parts.append(rr.rdata[i : i + n].decode("utf-8", "replace"))
            i += n
        return " ".join(parts)
    if rr.rtype == TYPE_SOA:
        return rr.rdata.decode("utf-8", "replace")
    return rr.rdata.decode("utf-8", "replace")


def _dns_label(token: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9-]", "", token.lower())[:20] or "hpa"
    return f"hpa-{safe}-{secrets.token_hex(2)}"


def _auth_qnames() -> tuple[str, str]:
    low, high = entropy_varied_creds()
    # Both names stay under .invalid. .test is a real internal zone in many labs.
    return f"{_dns_label(low[0])}.invalid", f"{_dns_label(high[0])}.invalid"


def _soa_serial(rr: DnsRR) -> int | None:
    """Extract SOA SERIAL from wire rdata (skip two domain names, then u32)."""
    if rr.rtype != TYPE_SOA or len(rr.rdata) < 22:
        return None
    pos = 0
    data = rr.rdata
    for _ in range(2):
        while pos < len(data):
            length = data[pos]
            if length == 0:
                pos += 1
                break
            if length & 0xC0 == 0xC0:
                pos += 2
                break
            pos += 1 + length
        else:
            return None
    if pos + 4 > len(data):
        return None
    return struct.unpack_from("!I", data, pos)[0]


def _has_static_answer(msg: DnsMessage) -> bool:
    """NOERROR with a positive answer section.

    Authority SOA on NOERROR is NODATA, and on NXDOMAIN it is the negative
    cache. Neither is a fabricated answer.
    """
    if msg.rcode != RCODE_NOERROR or msg.ancount <= 0:
        return False
    return any(rr.rtype != TYPE_OPT for rr in msg.answers)


def _payload_sans_txid(data: bytes) -> bytes:
    if len(data) < 2:
        return data
    return data[2:]


def _probe_dns_tcp(host: str, port: int) -> list[Indicator]:
    """DNS-over-TCP: length framing, synthetic AXFR, large/TC, DO-bit DNSSEC."""
    if is_safe_mode():
        return skip_suite(
            _DNS_TCP_SKIP, "safe-mode: handshake-only probe", protocol="dns"
        )

    qname = _mixed_case_qname()
    base_txid = secrets.randbelow(0x10000) or 1
    base_payload = build_query(qname, txid=base_txid, rd=True)
    base_ex = dns_tcp_exchange(host, port, base_payload, max_messages=1)

    if base_ex.error and not base_ex.messages:
        return skip_suite(
            _DNS_TCP_SKIP, closed_reason(base_ex.error), protocol="dns", error=base_ex.error
        )

    framing_hit = False
    framing_detail = "TCP length-prefix framing ok"
    large_hit = False
    large_detail = "TCP reply TC=0 with coherent length"
    base_msg: DnsMessage | None = None
    base_body = base_ex.messages[0] if base_ex.messages else b""

    if base_ex.error:
        framing_hit = True
        framing_detail = base_ex.error
        # tcp_large is reserved for claimed/oversized (>512) delivery faults —
        # a short truncated header is framing-only.
        claimed = base_ex.declared_length
        if claimed > 512 or "exceeds probe cap" in base_ex.error:
            large_hit = True
            large_detail = base_ex.error
    elif not base_body:
        framing_hit = True
        framing_detail = "empty TCP DNS body after length prefix"
    else:
        base_msg = parse_dns_message(base_body)
        declared = len(base_body)
        if base_msg is None or base_msg.qr != 1:
            framing_hit = True
            framing_detail = (
                f"TCP body was not a parseable DNS response ({declared} bytes)"
                if base_msg is None
                else f"QR={base_msg.qr} (expected 1)"
            )
        else:
            framing_detail = (
                f"TCP framed ok len={declared} txid={base_msg.txid} rcode={base_msg.rcode}"
            )
            if base_msg.tc:
                large_hit = True
                large_detail = "TC=1 on DNS-over-TCP (RFC 1035 §4.2.2 forbids truncation)"
            elif declared > 512 and (
                base_msg.end_pos < 0 or len(base_body) - base_msg.end_pos > 0
            ):
                large_hit = True
                slack = len(base_body) - (base_msg.end_pos if base_msg.end_pos >= 0 else 0)
                large_detail = (
                    f"TCP message len={declared} with {slack} trailing/unparsed byte(s) "
                    "(incoherent large payload)"
                )
            elif declared > 512:
                large_detail = f"TCP large reply len={declared} parsed exactly (ok)"
            else:
                large_detail = f"TCP reply len={declared} TC=0 (ok)"

    # --- synthetic AXFR for .invalid (one session, ≤3 messages) ---
    axfr_qname = f"hpa-axfr-{secrets.token_hex(2)}.invalid"
    axfr_txid = (base_txid + 11) % 0x10000 or 11
    axfr_payload = build_query(
        axfr_qname, txid=axfr_txid, rd=False, qtype=TYPE_AXFR
    )
    axfr_ex = dns_tcp_exchange(host, port, axfr_payload, max_messages=3)
    axfr_skipped = bool(axfr_ex.error) and not axfr_ex.messages
    axfr_hit = False
    axfr_detail = "AXFR refused or unimplemented (ok)"
    if axfr_ex.messages:
        first = parse_dns_message(axfr_ex.messages[0])
        if first is None:
            axfr_hit = True
            axfr_detail = "unparseable AXFR reply over TCP"
        elif first.rcode == RCODE_NOERROR and first.ancount > 0 and any(
            rr.rtype != TYPE_OPT for rr in first.answers
        ):
            # Answer-section RRs only. Authority SOA on NOERROR is NODATA-style
            # and must not score as an AXFR façade by itself.
            axfr_hit = True
            axfr_detail = (
                f"AXFR for {axfr_qname!r} returned NOERROR with "
                f"{first.ancount} answer RR(s) across {len(axfr_ex.messages)} message(s)"
            )
        elif first.rcode in _CLEAN_AXFR_RCODES:
            axfr_detail = f"AXFR rcode={first.rcode} (ok)"
        else:
            axfr_detail = f"AXFR rcode={first.rcode} ancount={first.ancount} (ok)"
    elif axfr_skipped:
        axfr_detail = axfr_ex.error or "no TCP reply to AXFR (skip)"

    # --- DNSSEC DO bit over TCP (also exercises >512-capable EDNS path) ---
    do_txid = (base_txid + 13) % 0x10000 or 13
    do_payload = build_query(
        qname,
        txid=do_txid,
        rd=True,
        opt=build_opt_rr(udp_payload=4096, do=True),
    )
    do_ex = dns_tcp_exchange(host, port, do_payload, max_messages=1)
    do_skipped = bool(do_ex.error) and not do_ex.messages
    do_hit = False
    do_detail = "EDNS DO accepted or ignored without FORMERR"
    if do_ex.messages:
        do_body = do_ex.messages[0]
        do_msg = parse_dns_message(do_body)
        if do_msg is None:
            do_hit = True
            do_detail = "unparseable reply to valid EDNS DO over TCP"
        elif do_msg.rcode == RCODE_FORMERR:
            do_hit = True
            do_detail = "FORMERR for a valid EDNS DO bit over TCP (RFC 6891)"
        elif any(rr.rtype in (TYPE_RRSIG, TYPE_DNSKEY) for rr in do_msg.answers) and any(
            len(rr.rdata) < 8 for rr in do_msg.answers if rr.rtype in (TYPE_RRSIG, TYPE_DNSKEY)
        ):
            do_hit = True
            do_detail = "truncated/bogus RRSIG/DNSKEY rdata in DO reply"
        else:
            do_detail = (
                f"DO reply rcode={do_msg.rcode} len={len(do_body)} "
                "(ok; RRSIG absence alone not scored)"
            )
        # Large incoherent DO reply also feeds tcp_large when baseline was small.
        if (
            not large_hit
            and do_msg is not None
            and do_msg.tc
        ):
            large_hit = True
            large_detail = "TC=1 on DNS-over-TCP DO reply"
        elif (
            not large_hit
            and len(do_body) > 512
            and do_msg is not None
            and do_msg.end_pos >= 0
            and len(do_body) - do_msg.end_pos > 0
        ):
            large_hit = True
            large_detail = (
                f"DO TCP message len={len(do_body)} with "
                f"{len(do_body) - do_msg.end_pos} trailing byte(s)"
            )
    elif do_skipped:
        do_detail = do_ex.error or "no TCP reply to EDNS DO (skip)"

    out: list[Indicator] = [
        Indicator(
            id="dns.tcp_framing",
            title="DNS-over-TCP length-prefix framing is invalid",
            category="static_signature",
            triggered=framing_hit,
            protocol="dns",
            detail=framing_detail,
            evidence=(base_ex.raw or base_body)[:256].hex(),
            remediation=(
                "Prefix each DNS message with a 2-byte length (RFC 1035 §4.2.2) "
                "and deliver exactly that many bytes"
            ),
            fidelity="high",
        ),
        (
            skipped_indicator(
                "dns.tcp_axfr",
                "DNS-over-TCP accepts AXFR for a synthetic nonexistent zone",
                "static_signature",
                axfr_detail,
                protocol="dns",
                error=axfr_ex.error,
            )
            if axfr_skipped
            else Indicator(
                id="dns.tcp_axfr",
                title="DNS-over-TCP accepts AXFR for a synthetic nonexistent zone",
                category="static_signature",
                triggered=axfr_hit,
                protocol="dns",
                detail=axfr_detail,
                evidence=(axfr_ex.raw or b"")[:256].hex(),
                remediation=(
                    "Refuse AXFR for zones you do not serve (REFUSED/NOTAUTH/NOTIMP); "
                    "never transfer a reserved .invalid name"
                ),
                fidelity="decisive" if axfr_hit else "high",
            )
        ),
        Indicator(
            id="dns.tcp_large",
            title="DNS-over-TCP sets TC=1 or delivers an incoherent large message",
            category="static_signature",
            triggered=large_hit,
            protocol="dns",
            detail=large_detail,
            evidence=f"base_len={len(base_body)}",
            remediation=(
                "Never set TC on TCP; emit byte-exact messages for payloads that "
                "exceed the classic 512-byte UDP limit (RFC 1035 §4.2.2)"
            ),
            fidelity="high" if large_hit else "medium",
        ),
        (
            skipped_indicator(
                "dns.tcp_dnssec",
                "DNS-over-TCP mishandles a valid EDNS DO (DNSSEC OK) bit",
                "static_signature",
                do_detail,
                protocol="dns",
                error=do_ex.error,
            )
            if do_skipped
            else Indicator(
                id="dns.tcp_dnssec",
                title="DNS-over-TCP mishandles a valid EDNS DO (DNSSEC OK) bit",
                category="static_signature",
                triggered=do_hit,
                protocol="dns",
                detail=do_detail,
                evidence=(do_ex.raw or b"")[:256].hex(),
                remediation=(
                    "Accept or ignore a valid OPT with DO set without FORMERR "
                    "(RFC 6891); do not emit truncated RRSIG/DNSKEY rdata"
                ),
                fidelity="high",
            )
        ),
    ]
    return out


def _probe_dns_udp(host: str, port: int) -> list[Indicator]:
    qname = _mixed_case_qname()
    base_txid = secrets.randbelow(0x10000) or 1
    base_payload = build_query(qname, txid=base_txid, rd=True)
    base_ex = _exchange(host, port, base_payload)

    if base_ex.error and not base_ex.data:
        return skip_suite(
            _DNS_SKIP, closed_reason(base_ex.error), protocol="dns", error=base_ex.error
        )

    base_msg = parse_dns_message(base_ex.data)
    if base_msg is None or base_msg.qr != 1:
        reason = "not a DNS QR=1 speaker"
        out: list[Indicator] = []
        for spec in _DNS_SKIP:
            if spec[0] == "dns.header_framing":
                detail = (
                    f"UDP reply was not a parseable DNS response ({len(base_ex.data)} bytes)"
                    if base_msg is None
                    else f"QR={base_msg.qr} (expected 1)"
                )
                out.append(
                    Indicator(
                        id="dns.header_framing",
                        title="DNS response header framing is invalid",
                        category="static_signature",
                        triggered=True,
                        protocol="dns",
                        detail=detail,
                        evidence=base_ex.data[:256].hex(),
                        remediation="Return a DNS header with QR=1 (RFC 1035 §4.1.1)",
                        fidelity="high",
                    )
                )
            else:
                out.append(skipped_indicator(*spec, reason, protocol="dns", error=base_ex.error))
        return out

    framing_hit = False
    framing_detail = (
        f"QR=1 ok txid={base_msg.txid} rcode={base_msg.rcode} qname={base_msg.question_name!r}"
    )

    if is_safe_mode():
        reason = "safe-mode: handshake-only probe"
        safe_out: list[Indicator] = []
        for spec in _DNS_SKIP:
            if spec[0] == "dns.header_framing":
                safe_out.append(
                    Indicator(
                        id="dns.header_framing",
                        title="DNS response header framing is invalid",
                        category="static_signature",
                        triggered=framing_hit,
                        protocol="dns",
                        detail=framing_detail,
                        evidence=base_ex.data[:256].hex(),
                        remediation="Return a DNS header with QR=1 (RFC 1035 §4.1.1)",
                    )
                )
            else:
                safe_out.append(skipped_indicator(*spec, reason, protocol="dns"))
        return safe_out

    # --- txid ---
    txid_hit = base_msg.txid != base_txid
    txid_detail = (
        f"response txid {base_msg.txid} != request {base_txid}"
        if txid_hit
        else f"txid echoed ({base_txid})"
    )

    # --- question echo ---
    question_hit = False
    question_detail = "question echoed"
    if base_msg.qdcount < 1 or not base_msg.question_name:
        question_hit = True
        question_detail = f"QDCOUNT={base_msg.qdcount} missing question echo"
    elif base_msg.qtype != TYPE_A or base_msg.qclass != CLASS_IN:
        question_hit = True
        question_detail = (
            f"question type/class {base_msg.qtype}/{base_msg.qclass} != {TYPE_A}/{CLASS_IN}"
        )
    elif base_msg.question_name.lower() != qname.lower():
        question_hit = True
        question_detail = (
            f"question name {base_msg.question_name!r} != request {qname!r} (case-insensitive)"
        )

    # --- 0x20 case encoding ---
    case_hit = False
    case_detail = "QNAME casing echoed"
    if (
        not question_hit
        and base_msg.question_name
        and base_msg.question_name != qname
        and base_msg.question_name.lower() == qname.lower()
    ):
        case_hit = True
        case_detail = (
            f"QNAME casing rewritten: sent {qname!r} got {base_msg.question_name!r}"
        )

    # --- rcode stub (.invalid → NXDOMAIN) ---
    rcode_hit = False
    rcode_detail = f"rcode={base_msg.rcode}"
    if base_msg.rcode == RCODE_NOERROR and base_msg.ancount > 0 and base_msg.answers:
        # Answers present for .invalid is the stub tell.
        if any(rr.rtype != TYPE_OPT for rr in base_msg.answers):
            rcode_hit = True
            rcode_detail = (
                f"NOERROR with {base_msg.ancount} answer RR(s) for .invalid "
                "(expected NXDOMAIN)"
            )
    elif base_msg.rcode == RCODE_NXDOMAIN:
        rcode_detail = "NXDOMAIN for .invalid (ok)"
    else:
        rcode_detail = f"rcode={base_msg.rcode} ancount={base_msg.ancount} (not stub-scored)"

    # --- stock lure in answers ---
    lure_match = ""
    for rr in (*base_msg.answers, *base_msg.authority):
        lure_match = _stock_hit(_rr_text(rr))
        if lure_match:
            break
    stock_hit = bool(lure_match)

    # --- illegal OPCODE facade ---
    # Conformant peers drop reserved OPCODEs (UDP timeout) or return FORMERR /
    # NOTIMP / REFUSED. Public resolvers may also NXDOMAIN the QNAME. Only a
    # NOERROR reply counts as "answered as a normal QUERY" — NOTIMP (8.8.8.8)
    # and NXDOMAIN (1.1.1.1) must stay clean.
    fac_txid = (base_txid + 1) % 0x10000 or 1
    fac_payload = build_query(qname, txid=fac_txid, rd=True, opcode=OPCODE_ILLEGAL)
    fac_ex = _exchange(host, port, fac_payload)
    facade_hit = False
    facade_detail = "illegal OPCODE unanswered (ok)"
    if fac_ex.data:
        fac_msg = parse_dns_message(fac_ex.data)
        if fac_msg is not None and fac_msg.qr == 1 and fac_msg.rcode == RCODE_NOERROR:
            facade_hit = True
            facade_detail = (
                f"illegal OPCODE={OPCODE_ILLEGAL} answered "
                f"rcode=0 (NOERROR) qr=1"
            )
        elif fac_msg is not None and fac_msg.rcode in _CLEAN_ILLEGAL_OPCODE_RCODES:
            facade_detail = (
                f"illegal OPCODE={OPCODE_ILLEGAL} answered "
                f"rcode={fac_msg.rcode} (ok; not a QUERY success)"
            )
        elif fac_msg is None:
            facade_detail = "unparseable reply to illegal OPCODE (inconclusive)"
        elif fac_msg is not None:
            facade_detail = (
                f"illegal OPCODE={OPCODE_ILLEGAL} answered "
                f"rcode={fac_msg.rcode} qr={fac_msg.qr} (ok)"
            )
    elif fac_ex.error:
        facade_detail = f"illegal OPCODE unanswered ({closed_reason(fac_ex.error)}; ok)"

    # --- response clone (distinct txid) ---
    clone_txid = (base_txid + 2) % 0x10000 or 2
    if clone_txid == base_txid:
        clone_txid = (base_txid + 3) % 0x10000 or 3
    clone_payload = build_query(qname, txid=clone_txid, rd=True)
    clone_ex = _exchange(host, port, clone_payload)
    clone_skipped = bool(clone_ex.error) and not clone_ex.data
    clone_hit = False
    clone_detail = "distinct replies"
    if clone_ex.data and base_ex.data and clone_ex.data == base_ex.data:
        clone_hit = True
        clone_detail = (
            f"bitwise-identical UDP payloads for txid {base_txid} and {clone_txid}"
        )
        # Identical bytes with distinct request IDs also imply txid mismatch on at least one.
        if not txid_hit:
            txid_hit = True
            txid_detail = "canned reply ignored distinct transaction IDs"
    elif clone_skipped:
        clone_detail = clone_ex.error or "no reply to clone probe"
    elif clone_ex.data:
        clone_detail = "distinct reply payloads (ok)"

    # --- EDNS OPT ---
    edns_txid = (base_txid + 4) % 0x10000 or 4
    edns_payload = build_query(
        qname, txid=edns_txid, rd=True, opt=build_opt_rr(udp_payload=1232)
    )
    edns_ex = _exchange(host, port, edns_payload)
    edns_skipped = bool(edns_ex.error) and not edns_ex.data
    edns_hit = False
    edns_detail = "EDNS OPT accepted or ignored without FORMERR"
    if edns_ex.data:
        edns_msg = parse_dns_message(edns_ex.data)
        if edns_msg is None:
            edns_hit = True
            edns_detail = "unparseable reply to valid OPT"
        elif edns_msg.rcode == RCODE_FORMERR:
            edns_hit = True
            edns_detail = "FORMERR for a valid EDNS0 OPT (RFC 6891)"
        else:
            edns_detail = f"OPT reply rcode={edns_msg.rcode} (ok; OPT absence alone not scored)"
    elif edns_skipped:
        edns_detail = edns_ex.error or "no reply to EDNS probe (skip)"

    # case_encoding is always corroboration-gated (FP: real forwarders lowercase).
    case_requires = True
    # stock always gated in v1 (weak lure tokens).
    stock_requires = True

    # --- message length vs declared sections (trailing slack) ---
    # A conformant encoder emits exactly header + question + declared sections;
    # trailing pad bytes or miscounted section lengths are canned-responder tells
    # (BIND/Unbound never pad unless an EDNS0 PAD option was requested).
    slack_notes: list[str] = []
    slack_hit = False
    for label, ex in (("base", base_ex), ("clone", clone_ex)):
        if not ex.data:
            continue
        m = parse_dns_message(ex.data)
        if m is None or m.end_pos < 0:
            continue
        slack = len(ex.data) - m.end_pos
        if slack > 0:
            slack_hit = True
            slack_notes.append(
                f"{label}: {slack} trailing byte(s) (len={len(ex.data)} parsed={m.end_pos})"
            )
        else:
            slack_notes.append(f"{label}: exact length")

    # --- arbitrary auth: two entropy-varied private-label / bogus-TLD queries ---
    # Exchanges so far: base, facade, clone, edns (=4). Auth + state add ≤3 → total ≤7.
    auth_q1, auth_q2 = _auth_qnames()
    auth_ok = 0
    auth_notes: list[str] = []
    auth_rtts: list[float] = []
    for aq in (auth_q1, auth_q2):
        atxid = secrets.randbelow(0x10000) or 1
        aex = _exchange(host, port, build_query(aq, txid=atxid, rd=True))
        auth_rtts.append(aex.rtt_ms)
        amsg = parse_dns_message(aex.data) if aex.data else None
        if amsg is not None and amsg.qr == 1 and _has_static_answer(amsg):
            auth_ok += 1
            auth_notes.append(f"{aq}: NOERROR answers/SOA")
        elif amsg is not None and amsg.rcode in (RCODE_NXDOMAIN, RCODE_REFUSED):
            auth_notes.append(f"{aq}: rcode={amsg.rcode}")
        elif amsg is not None:
            auth_notes.append(f"{aq}: rcode={amsg.rcode} ancount={amsg.ancount}")
        else:
            auth_notes.append(f"{aq}: unanswered/unparseable")
    auth_hit = auth_ok >= 2
    auth_detail = (
        "two entropy-varied private-label queries both returned NOERROR with answers/SOA"
        if auth_hit
        else "; ".join(auth_notes)
    )

    # --- state: re-query same baseline QNAME after jitter ---
    jittered_reconnect_pause()
    state_txid = (base_txid + 7) % 0x10000 or 7
    state_ex = _exchange(host, port, build_query(qname, txid=state_txid, rd=True))
    state_msg = parse_dns_message(state_ex.data) if state_ex.data else None
    state_hit = False
    state_detail = "re-query answer state looks dynamic"
    if state_msg is not None and state_msg.qr == 1 and state_ex.data:
        # Answer-section SOA only. Authority SOA on NXDOMAIN/NODATA is stable
        # on every conforming resolver and is not a frozen-clock tell.
        serials_a = [s for s in (_soa_serial(rr) for rr in base_msg.answers) if s is not None]
        serials_b = [s for s in (_soa_serial(rr) for rr in state_msg.answers) if s is not None]
        if serials_a and serials_b and serials_a[0] == serials_b[0]:
            state_hit = True
            state_detail = f"frozen SOA serial {serials_a[0]} across re-query"
        elif (
            (base_msg.ancount > 0 or bool(serials_a))
            and _payload_sans_txid(base_ex.data) == _payload_sans_txid(state_ex.data)
        ):
            state_hit = True
            state_detail = "bitwise-identical answer payload across re-query (ignoring txid)"
        else:
            # AA / TTL contradiction
            ttls_a = [rr.ttl for rr in base_msg.answers if rr.rtype != TYPE_OPT]
            ttls_b = [rr.ttl for rr in state_msg.answers if rr.rtype != TYPE_OPT]
            aa_flip = base_msg.aa != state_msg.aa
            ttl_up = bool(ttls_a and ttls_b and ttls_b[0] > ttls_a[0])
            if aa_flip or ttl_up:
                state_hit = True
                state_detail = (
                    f"AA/TTL contradiction: aa {base_msg.aa}->{state_msg.aa} "
                    f"ttl {ttls_a[:1]}->{ttls_b[:1]}"
                )
    elif state_ex.error and not state_ex.data:
        state_detail = f"re-query unanswered ({closed_reason(state_ex.error)})"

    rtt_note = rtt_evidence(base_ex.rtt_ms, *auth_rtts, state_ex.rtt_ms) or (
        f"baseline_rtt_ms={base_ex.rtt_ms:.2f}"
    )

    return [
        Indicator(
            id="dns.arbitrary_auth",
            title="DNS returns NOERROR for two entropy-varied private-label queries",
            category="arbitrary_auth",
            triggered=auth_hit,
            protocol="dns",
            detail=auth_detail,
            evidence=f"{auth_q1};{auth_q2}",
            remediation="Return NXDOMAIN/REFUSED for nonexistent private-label / reserved TLDs",
            fidelity="decisive" if auth_hit else "medium",
        ),
        Indicator(
            id="dns.state_nonpersist",
            title="DNS answer state is frozen or contradictory across re-query",
            category="state_nonpersist",
            triggered=state_hit,
            protocol="dns",
            detail=state_detail,
            evidence=rtt_note,
            remediation="Advance SOA serials and vary TTLs; do not replay identical answer blobs",
            fidelity="high" if state_hit else "medium",
        ),
        Indicator(
            id="dns.header_framing",
            title="DNS response header framing is invalid",
            category="static_signature",
            triggered=framing_hit,
            protocol="dns",
            detail=framing_detail,
            evidence=f"{rtt_note}; {base_ex.data[:128].hex()}",
            remediation="Return a DNS header with QR=1 (RFC 1035 §4.1.1)",
            fidelity="high",
        ),
        Indicator(
            id="dns.txid",
            title="DNS response transaction ID does not echo the request",
            category="static_signature",
            triggered=txid_hit,
            protocol="dns",
            detail=txid_detail,
            evidence=f"request={base_txid} response={base_msg.txid}",
            remediation="Echo the query transaction ID (RFC 1035 §4.1.1)",
            fidelity="high",
        ),
        Indicator(
            id="dns.header_facade",
            title="DNS answers an illegal OPCODE as a normal QUERY response",
            category="static_signature",
            triggered=facade_hit,
            protocol="dns",
            detail=facade_detail,
            evidence=fac_ex.data[:128].hex() if fac_ex.data else "",
            remediation="Drop, FORMERR, or NOTIMP reserved/illegal OPCODEs",
            fidelity="high",
        ),
        Indicator(
            id="dns.question_echo",
            title="DNS response question section does not echo the request",
            category="static_signature",
            triggered=question_hit,
            protocol="dns",
            detail=question_detail,
            evidence=f"qdcount={base_msg.qdcount} qname={base_msg.question_name!r}",
            remediation="Echo the question section (RFC 1035 §4.1.1)",
            fidelity="high",
        ),
        Indicator(
            id="dns.rcode_stub",
            title="DNS returns NOERROR with answers for an NXDOMAIN name",
            category="static_signature",
            triggered=rcode_hit,
            protocol="dns",
            detail=rcode_detail,
            evidence=f"rcode={base_msg.rcode} ancount={base_msg.ancount}",
            remediation="Return NXDOMAIN for nonexistent names (RFC 1035 / RFC 2606 .invalid)",
            fidelity="high",
        ),
        (
            skipped_indicator(
                "dns.response_clone",
                "DNS returns bitwise-identical replies for distinct transaction IDs",
                "static_signature",
                clone_detail,
                protocol="dns",
                error=clone_ex.error,
            )
            if clone_skipped
            else Indicator(
                id="dns.response_clone",
                title="DNS returns bitwise-identical replies for distinct transaction IDs",
                category="static_signature",
                triggered=clone_hit,
                protocol="dns",
                detail=clone_detail,
                evidence=(
                    f"len={len(base_ex.data)} match={clone_hit}"
                    if clone_ex.data
                    else clone_detail
                ),
                remediation="Build per-request responses that echo the query ID",
                fidelity="decisive",
            )
        ),
        Indicator(
            id="dns.case_encoding_mismatch",
            title="DNS question QNAME casing was rewritten (0x20 mismatch)",
            category="static_signature",
            triggered=case_hit,
            protocol="dns",
            detail=case_detail,
            evidence=f"sent={qname!r} got={base_msg.question_name!r}",
            remediation="Echo question QNAME bytes exactly (0x20 encoding)",
            fidelity="high",
            requires_corroboration=case_requires if case_hit else False,
        ),
        (
            skipped_indicator(
                "dns.edns_facade",
                "DNS mishandles a valid EDNS0 OPT pseudo-RR",
                "static_signature",
                edns_detail,
                protocol="dns",
                error=edns_ex.error,
            )
            if edns_skipped
            else Indicator(
                id="dns.edns_facade",
                title="DNS mishandles a valid EDNS0 OPT pseudo-RR",
                category="static_signature",
                triggered=edns_hit,
                protocol="dns",
                detail=edns_detail,
                evidence=edns_ex.data[:128].hex() if edns_ex.data else "",
                remediation="Accept or ignore a valid OPT without FORMERR (RFC 6891)",
                fidelity="high",
            )
        ),
        Indicator(
            id="dns.length_incoherence",
            title="DNS message length disagrees with its declared sections",
            category="static_signature",
            triggered=slack_hit,
            protocol="dns",
            detail="; ".join(slack_notes) if slack_notes else "message lengths not evaluated",
            evidence=f"base_len={len(base_ex.data)} clone_len={len(clone_ex.data or b'')}",
            remediation=(
                "Encode responses with byte-exact section lengths; never pad or "
                "miscount ANCOUNT/ARCOUNT payloads (RFC 1035 §4.1)"
            ),
            fidelity="high" if slack_hit else "medium",
        ),
        Indicator(
            id="dns.stock_payload",
            title="DNS answer/authority rdata matches a stock honeypot lure",
            category="static_signature",
            triggered=stock_hit,
            protocol="dns",
            detail=f"matched lure {lure_match!r}" if stock_hit else "no stock lure token",
            evidence=lure_match,
            remediation="Avoid canned honeypot lure strings in DNS rdata",
            fidelity="medium",
            requires_corroboration=stock_requires if stock_hit else False,
        ),
    ]


def probe_dns(host: str, port: int) -> list[Indicator]:
    """UDP RFC façade checks plus DNS-over-TCP framing / AXFR / large / DNSSEC."""
    return _probe_dns_udp(host, port) + _probe_dns_tcp(host, port)


UDP_ENGINE = UDPEngine(name="dns", probe=probe_dns)

__all__ = [
    "CLASS_IN",
    "DnsMessage",
    "DnsRR",
    "DnsTcpExchange",
    "OPCODE_ILLEGAL",
    "OPCODE_QUERY",
    "RCODE_FORMERR",
    "RCODE_NOERROR",
    "RCODE_NOTAUTH",
    "RCODE_NOTIMP",
    "RCODE_NOTZONE",
    "RCODE_NXDOMAIN",
    "RCODE_REFUSED",
    "RCODE_SERVFAIL",
    "TYPE_A",
    "TYPE_AXFR",
    "TYPE_DNSKEY",
    "TYPE_OPT",
    "TYPE_RRSIG",
    "TYPE_SOA",
    "TYPE_TXT",
    "UDP_ENGINE",
    "attach_additional",
    "build_opt_rr",
    "build_query",
    "build_response",
    "dns_tcp_exchange",
    "encode_qname",
    "pack_header",
    "pack_tcp_message",
    "parse_dns_message",
    "probe_dns",
]
