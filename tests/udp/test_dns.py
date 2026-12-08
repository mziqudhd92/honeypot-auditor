"""DNS RFC non-compliance probe tests (MockUDPTransceiver; no live network)."""

from __future__ import annotations

import struct
from unittest.mock import patch

import pytest

import honeypot_auditor.probes.udp.dns as dns
from honeypot_auditor.config import PROTOCOL_STRATEGIES
from honeypot_auditor.netutil import UdpExchange
from honeypot_auditor.probes import PROBE_BY_PROTOCOL
from honeypot_auditor.probes.udp import discover_udp_engines
from honeypot_auditor.settings import settings

_DNS_UDP_IDS = (
    "dns.arbitrary_auth",
    "dns.state_nonpersist",
    "dns.header_framing",
    "dns.txid",
    "dns.header_facade",
    "dns.question_echo",
    "dns.rcode_stub",
    "dns.response_clone",
    "dns.case_encoding_mismatch",
    "dns.edns_facade",
    "dns.length_incoherence",
    "dns.stock_payload",
)

_DNS_TCP_IDS = (
    "dns.tcp_framing",
    "dns.tcp_axfr",
    "dns.tcp_large",
    "dns.tcp_dnssec",
)

_DNS_IDS = _DNS_UDP_IDS + _DNS_TCP_IDS


@pytest.fixture(autouse=True)
def _default_tcp_closed():
    """UDP-focused tests must not open a real TCP/53 socket."""
    with patch.object(
        dns,
        "dns_tcp_exchange",
        return_value=dns.DnsTcpExchange((), "Connection refused", b""),
    ):
        yield


def _tcp_ok(*messages: bytes) -> dns.DnsTcpExchange:
    raw = b"".join(dns.pack_tcp_message(m) for m in messages)
    return dns.DnsTcpExchange(messages, "", raw)


def _tcp_err(error: str = "Connection refused") -> dns.DnsTcpExchange:
    return dns.DnsTcpExchange((), error, b"")


def _conformant_tcp_exchange(host, port, message, *, max_messages=1, **kwargs):
    """BIND-like TCP: length-framed NXDOMAIN; REFUSED for AXFR; accept DO OPT."""
    del host, port, max_messages, kwargs
    msg = dns.parse_dns_message(message)
    assert msg is not None
    if msg.qtype == dns.TYPE_AXFR:
        body = dns.build_response(msg, rcode=dns.RCODE_REFUSED, aa=False, ra=False, answers=())
        return _tcp_ok(body)
    body = dns.build_response(msg, rcode=dns.RCODE_NXDOMAIN, aa=False, ra=True, answers=())
    if msg.has_opt:
        body = dns.attach_additional(body, (dns.build_opt_rr(udp_payload=4096, do=True),))
    return _tcp_ok(body)


def _ok(data: bytes, port: int = 53, rtt: float = 1.0) -> UdpExchange:
    return UdpExchange(data=data, peer_host="127.0.0.1", peer_port=port, rtt_ms=rtt, error="")


def _err(error: str = "timed out") -> UdpExchange:
    return UdpExchange(data=b"", peer_host="", peer_port=0, rtt_ms=0.0, error=error)


def _nxdomain_reply(req: dns.DnsMessage) -> bytes:
    """Conformant NXDOMAIN for .invalid (RFC 2606); echo ID + question casing."""
    return dns.build_response(
        req,
        rcode=dns.RCODE_NXDOMAIN,
        aa=False,
        ra=True,
        answers=(),
    )


def _noerror_a_reply(req: dns.DnsMessage, *, rdata: bytes = b"\x7f\x00\x00\x01") -> bytes:
    return dns.build_response(
        req,
        rcode=dns.RCODE_NOERROR,
        aa=True,
        ra=True,
        answers=(
            dns.DnsRR(
                name=req.question_name,
                rtype=dns.TYPE_A,
                rclass=dns.CLASS_IN,
                ttl=60,
                rdata=rdata,
            ),
        ),
    )


def _conformant_exchange(host, port, payload, *, connected=False, **kwargs):
    """BIND/Unbound-like: echo ID/QNAME case, NXDOMAIN for .invalid, drop bad OPCODE, echo OPT."""
    del host, connected, kwargs
    msg = dns.parse_dns_message(payload)
    assert msg is not None
    if msg.opcode != dns.OPCODE_QUERY:
        return _err()
    if msg.qdcount < 1 or not msg.question_name:
        return _err()
    body = _nxdomain_reply(msg)
    if msg.has_opt:
        body = dns.attach_additional(body, (dns.build_opt_rr(udp_payload=1232),))
    return _ok(body, port=port, rtt=2.5)


def _patch_conformant():
    return patch.object(dns, "udp_exchange", side_effect=_conformant_exchange)


def test_dns_wire_round_trip():
    qname = "hPaUdIt-1.iNvAlId"
    req = dns.build_query(qname, txid=0xABCD, rd=True)
    parsed = dns.parse_dns_message(req)
    assert parsed is not None
    assert parsed.txid == 0xABCD
    assert parsed.qr == 0
    assert parsed.opcode == dns.OPCODE_QUERY
    assert parsed.question_name == qname
    assert parsed.qtype == dns.TYPE_A
    resp = _nxdomain_reply(parsed)
    rparsed = dns.parse_dns_message(resp)
    assert rparsed is not None
    assert rparsed.txid == 0xABCD
    assert rparsed.qr == 1
    assert rparsed.rcode == dns.RCODE_NXDOMAIN
    assert rparsed.question_name == qname


def test_dns_conformant_resolver_is_clean():
    with (
        _patch_conformant(),
        patch.object(dns, "dns_tcp_exchange", side_effect=_conformant_tcp_exchange),
    ):
        inds = dns.probe_dns("127.0.0.1", 53)
    assert len(inds) == len(_DNS_IDS)
    assert {i.id for i in inds} == set(_DNS_IDS)
    assert not any(i.triggered for i in inds)
    by_id = {i.id: i for i in inds}
    assert by_id["dns.header_framing"].skipped is False
    assert by_id["dns.header_facade"].skipped is False
    assert not by_id["dns.header_facade"].triggered
    assert by_id["dns.case_encoding_mismatch"].skipped is False
    assert not by_id["dns.case_encoding_mismatch"].triggered
    assert not by_id["dns.response_clone"].triggered
    assert not by_id["dns.edns_facade"].triggered
    assert not by_id["dns.tcp_framing"].skipped
    assert not by_id["dns.tcp_axfr"].triggered
    assert not by_id["dns.tcp_large"].triggered
    assert not by_id["dns.tcp_dnssec"].triggered


def test_dns_header_framing_on_garbage(mock_udp_cls):
    mock = mock_udp_cls([(b"not-dns-at-all", 53, 1.0, "")])
    mock.queue(*[(b"", 0, 0.0, "timed out")] * 7)
    with patch.object(dns, "udp_exchange", side_effect=mock.udp_exchange):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert len(inds) == len(_DNS_IDS)
    assert by_id["dns.header_framing"].triggered
    assert all(i.skipped or i.id == "dns.header_framing" for i in inds)


def test_dns_transport_error_skips_suite(mock_udp_cls):
    mock = mock_udp_cls([(b"", 0, 0.0, "timed out")])
    with patch.object(dns, "udp_exchange", side_effect=mock.udp_exchange):
        inds = dns.probe_dns("127.0.0.1", 53)
    assert len(inds) == len(_DNS_IDS)
    assert all(i.skipped for i in inds)
    assert not any(i.triggered for i in inds)


def test_dns_safe_mode_framing_only():
    old = settings.safe_mode
    settings.safe_mode = True
    try:
        with (
            _patch_conformant(),
            patch.object(dns, "dns_tcp_exchange", side_effect=_conformant_tcp_exchange),
        ):
            inds = dns.probe_dns("127.0.0.1", 53)
    finally:
        settings.safe_mode = old
    by_id = {i.id: i for i in inds}
    assert len(inds) == len(_DNS_IDS)
    assert not by_id["dns.header_framing"].skipped
    assert not by_id["dns.header_framing"].triggered
    for iid in _DNS_IDS:
        if iid == "dns.header_framing":
            continue
        assert by_id[iid].skipped
        assert "safe-mode" in by_id[iid].skip_reason.lower()


def test_dns_txid_isolated():
    """Response ID ignores request → only dns.txid (plus no clone/facade noise)."""

    def side_effect(host, port, payload, *, connected=False, **kwargs):
        del host, connected, kwargs
        msg = dns.parse_dns_message(payload)
        assert msg is not None
        if msg.opcode != dns.OPCODE_QUERY:
            return _err()
        wrong = dns.build_response(
            msg,
            rcode=dns.RCODE_NXDOMAIN,
            aa=False,
            ra=True,
            answers=(),
            txid_override=(msg.txid ^ 0x1111) & 0xFFFF,
        )
        return _ok(wrong, port=port)

    with patch.object(dns, "udp_exchange", side_effect=side_effect):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert by_id["dns.txid"].triggered
    assert by_id["dns.txid"].fidelity in {"high", "decisive"}
    assert not by_id["dns.header_framing"].triggered
    assert not by_id["dns.question_echo"].triggered
    assert not by_id["dns.header_facade"].triggered
    assert not by_id["dns.rcode_stub"].triggered


def test_dns_header_facade_on_illegal_opcode():
    """Illegal OPCODE answered with NOERROR is a normal-QUERY façade."""

    def side_effect(host, port, payload, *, connected=False, **kwargs):
        del host, connected, kwargs
        msg = dns.parse_dns_message(payload)
        assert msg is not None
        if msg.opcode != dns.OPCODE_QUERY:
            return _ok(_noerror_a_reply(msg), port=port)
        return _ok(_nxdomain_reply(msg), port=port)

    with patch.object(dns, "udp_exchange", side_effect=side_effect):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert by_id["dns.header_facade"].triggered
    assert "NOERROR" in by_id["dns.header_facade"].detail
    assert not by_id["dns.header_framing"].triggered
    assert not by_id["dns.txid"].triggered


def test_dns_illegal_opcode_notimp_is_clean():
    """RFC 1035 NOTIMP for an unimplemented OPCODE is not a façade."""

    def side_effect(host, port, payload, *, connected=False, **kwargs):
        del host, connected, kwargs
        msg = dns.parse_dns_message(payload)
        assert msg is not None
        if msg.opcode != dns.OPCODE_QUERY:
            return _ok(
                dns.build_response(msg, rcode=dns.RCODE_NOTIMP, aa=False, ra=True, answers=()),
                port=port,
            )
        return _ok(_nxdomain_reply(msg), port=port)

    with patch.object(dns, "udp_exchange", side_effect=side_effect):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert not by_id["dns.header_facade"].triggered
    assert "rcode=4" in by_id["dns.header_facade"].detail


def test_dns_illegal_opcode_nxdomain_is_clean():
    """NXDOMAIN on the QNAME for an illegal OPCODE (Cloudflare-class) is clean."""

    def side_effect(host, port, payload, *, connected=False, **kwargs):
        del host, connected, kwargs
        msg = dns.parse_dns_message(payload)
        assert msg is not None
        return _ok(_nxdomain_reply(msg), port=port)

    with patch.object(dns, "udp_exchange", side_effect=side_effect):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert not by_id["dns.header_facade"].triggered
    assert "rcode=3" in by_id["dns.header_facade"].detail


def test_dns_question_echo_isolated():
    """QDCOUNT=0 / missing question echo → dns.question_echo."""

    def side_effect(host, port, payload, *, connected=False, **kwargs):
        del host, connected, kwargs
        msg = dns.parse_dns_message(payload)
        assert msg is not None
        if msg.opcode != dns.OPCODE_QUERY:
            return _err()
        header = dns.pack_header(
            msg.txid,
            qr=1,
            opcode=0,
            aa=False,
            tc=False,
            rd=True,
            ra=True,
            rcode=dns.RCODE_NXDOMAIN,
            qdcount=0,
            ancount=0,
            nscount=0,
            arcount=0,
        )
        return _ok(header, port=port)

    with patch.object(dns, "udp_exchange", side_effect=side_effect):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert by_id["dns.question_echo"].triggered
    assert not by_id["dns.txid"].triggered
    assert not by_id["dns.header_framing"].triggered


def test_dns_rcode_stub_isolated():
    """NXDOMAIN name answered NOERROR with A record → dns.rcode_stub."""

    def side_effect(host, port, payload, *, connected=False, **kwargs):
        del host, connected, kwargs
        msg = dns.parse_dns_message(payload)
        assert msg is not None
        if msg.opcode != dns.OPCODE_QUERY:
            return _err()
        if msg.has_opt:
            body = dns.attach_additional(_nxdomain_reply(msg), (dns.build_opt_rr(),))
        else:
            body = _noerror_a_reply(msg)
        return _ok(body, port=port)

    with patch.object(dns, "udp_exchange", side_effect=side_effect):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert by_id["dns.rcode_stub"].triggered
    assert not by_id["dns.header_framing"].triggered
    assert not by_id["dns.txid"].triggered


def test_dns_response_clone():
    """Distinct txids, bitwise-identical payloads → dns.response_clone (decisive)."""
    canned_holder: dict[str, bytes] = {}

    def side_effect(host, port, payload, *, connected=False, **kwargs):
        del host, connected, kwargs
        msg = dns.parse_dns_message(payload)
        assert msg is not None
        if msg.opcode != dns.OPCODE_QUERY:
            return _err()
        if "canned" not in canned_holder:
            canned_holder["canned"] = dns.build_response(
                msg,
                rcode=dns.RCODE_NXDOMAIN,
                aa=False,
                ra=True,
                answers=(),
                txid_override=1,
            )
        return _ok(canned_holder["canned"], port=port)

    with patch.object(dns, "udp_exchange", side_effect=side_effect):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert by_id["dns.response_clone"].triggered
    assert by_id["dns.response_clone"].fidelity == "decisive"
    assert by_id["dns.txid"].triggered


def test_dns_case_encoding_mismatch_gated():
    """Lowercased QNAME echo alone → triggered with requires_corroboration."""

    def side_effect(host, port, payload, *, connected=False, **kwargs):
        del host, connected, kwargs
        msg = dns.parse_dns_message(payload)
        assert msg is not None
        if msg.opcode != dns.OPCODE_QUERY:
            return _err()
        lowered = dns.DnsMessage(
            txid=msg.txid,
            qr=0,
            opcode=msg.opcode,
            aa=False,
            tc=False,
            rd=msg.rd,
            ra=False,
            rcode=0,
            qdcount=1,
            ancount=0,
            nscount=0,
            arcount=0,
            question_name=(msg.question_name or "").lower(),
            qtype=msg.qtype,
            qclass=msg.qclass,
            answers=(),
            additionals=(),
            has_opt=False,
            raw_question=b"",
        )
        body = _nxdomain_reply(lowered)
        if msg.has_opt:
            body = dns.attach_additional(body, (dns.build_opt_rr(),))
        return _ok(body, port=port)

    with patch.object(dns, "udp_exchange", side_effect=side_effect):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert by_id["dns.case_encoding_mismatch"].triggered
    assert by_id["dns.case_encoding_mismatch"].requires_corroboration is True
    assert not by_id["dns.txid"].triggered
    assert not by_id["dns.rcode_stub"].triggered
    assert not by_id["dns.state_nonpersist"].triggered


def test_dns_edns_facade_on_formerr():
    """Valid OPT in additional → FORMERR / garbage is dns.edns_facade."""

    def side_effect(host, port, payload, *, connected=False, **kwargs):
        del host, connected, kwargs
        msg = dns.parse_dns_message(payload)
        assert msg is not None
        if msg.opcode != dns.OPCODE_QUERY:
            return _err()
        if msg.has_opt:
            body = dns.build_response(
                msg,
                rcode=dns.RCODE_FORMERR,
                aa=False,
                ra=True,
                answers=(),
            )
            return _ok(body, port=port)
        return _ok(_nxdomain_reply(msg), port=port)

    with patch.object(dns, "udp_exchange", side_effect=side_effect):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert by_id["dns.edns_facade"].triggered
    assert not by_id["dns.header_framing"].triggered
    assert not by_id["dns.rcode_stub"].triggered


def test_dns_stock_payload_gated():
    """TXT lure token → dns.stock_payload with requires_corroboration."""

    def side_effect(host, port, payload, *, connected=False, **kwargs):
        del host, connected, kwargs
        msg = dns.parse_dns_message(payload)
        assert msg is not None
        if msg.opcode != dns.OPCODE_QUERY:
            return _err()
        txt = b"\x18dionaea dns honeypot lure"
        answers = (
            dns.DnsRR(
                name=msg.question_name,
                rtype=dns.TYPE_TXT,
                rclass=dns.CLASS_IN,
                ttl=60,
                rdata=txt,
            ),
        )
        body = dns.build_response(
            msg,
            rcode=dns.RCODE_NXDOMAIN,
            aa=True,
            ra=True,
            answers=answers,
        )
        if msg.has_opt:
            body = dns.attach_additional(body, (dns.build_opt_rr(),))
        return _ok(body, port=port)

    with patch.object(dns, "udp_exchange", side_effect=side_effect):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert by_id["dns.stock_payload"].triggered
    assert by_id["dns.stock_payload"].requires_corroboration is True


def test_dns_registry_and_discovery():
    assert "dns" in PROBE_BY_PROTOCOL
    assert PROBE_BY_PROTOCOL["dns"] is dns.probe_dns
    assert "dns" in PROTOCOL_STRATEGIES
    row = PROTOCOL_STRATEGIES["dns"]
    assert "NOERROR" in row["arbitrary_auth"] or "private-label" in row["arbitrary_auth"]
    assert "SOA" in row["state_nonpersist"] or "TTL" in row["state_nonpersist"]
    assert "txid" in row["static_signature"].lower() or "header" in row["static_signature"].lower()
    assert "tcp" in row["static_signature"].lower() or "axfr" in row["static_signature"].lower()
    engines = discover_udp_engines()
    names = {e.name for e in engines}
    assert "dns" in names
    assert dns.UDP_ENGINE.name == "dns"
    assert dns.UDP_ENGINE.probe is dns.probe_dns


def test_dns_tcp_pack_and_axfr_hit():
    """Synthetic AXFR NOERROR+SOA over TCP is a decisive façade tell."""

    def tcp_side_effect(host, port, message, *, max_messages=1, **kwargs):
        del host, port, kwargs
        msg = dns.parse_dns_message(message)
        assert msg is not None
        if msg.qtype == dns.TYPE_AXFR:
            soa = dns.DnsRR(
                name=msg.question_name,
                rtype=dns.TYPE_SOA,
                rclass=dns.CLASS_IN,
                ttl=60,
                rdata=(
                    dns.encode_qname("ns.invalid")
                    + dns.encode_qname("hostmaster.invalid")
                    + struct.pack("!IIIII", 1, 7200, 1800, 1209600, 300)
                ),
            )
            body = dns.build_response(
                msg, rcode=dns.RCODE_NOERROR, aa=True, ra=False, answers=(soa, soa)
            )
            return _tcp_ok(body)
        body = dns.build_response(msg, rcode=dns.RCODE_NXDOMAIN, aa=False, ra=True, answers=())
        return _tcp_ok(body)

    with (
        _patch_conformant(),
        patch.object(dns, "dns_tcp_exchange", side_effect=tcp_side_effect),
    ):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert by_id["dns.tcp_axfr"].triggered
    assert by_id["dns.tcp_axfr"].fidelity == "decisive"
    assert not by_id["dns.tcp_framing"].triggered
    assert not by_id["dns.tcp_dnssec"].triggered


def test_dns_tcp_framing_and_tc_large():
    """Bad length delivery + TC=1 on TCP score framing/large tells."""

    def tcp_side_effect(host, port, message, *, max_messages=1, **kwargs):
        del host, port, max_messages, kwargs
        msg = dns.parse_dns_message(message)
        assert msg is not None
        if msg.qtype == dns.TYPE_AXFR:
            body = dns.build_response(msg, rcode=dns.RCODE_REFUSED, answers=())
            return _tcp_ok(body)
        if msg.has_opt:
            body = dns.build_response(msg, rcode=dns.RCODE_NXDOMAIN, answers=())
            return _tcp_ok(body)
        # First baseline: claim TC=1 over TCP.
        body = dns.build_response(msg, rcode=dns.RCODE_NXDOMAIN, answers=())
        # Force TC bit in flags.
        txid, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", body, 0)
        flags |= 1 << 9
        body = struct.pack("!HHHHHH", txid, flags, qd, an, ns, ar) + body[12:]
        return _tcp_ok(body)

    with (
        _patch_conformant(),
        patch.object(dns, "dns_tcp_exchange", side_effect=tcp_side_effect),
    ):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert by_id["dns.tcp_large"].triggered
    assert "TC=1" in by_id["dns.tcp_large"].detail
    assert not by_id["dns.tcp_framing"].triggered


def test_dns_tcp_dnssec_formerr():
    """FORMERR on a valid EDNS DO bit over TCP is a DNSSEC façade tell."""

    def tcp_side_effect(host, port, message, *, max_messages=1, **kwargs):
        del host, port, max_messages, kwargs
        msg = dns.parse_dns_message(message)
        assert msg is not None
        if msg.qtype == dns.TYPE_AXFR:
            return _tcp_ok(dns.build_response(msg, rcode=dns.RCODE_NOTIMP, answers=()))
        if msg.has_opt:
            return _tcp_ok(dns.build_response(msg, rcode=dns.RCODE_FORMERR, answers=()))
        return _tcp_ok(dns.build_response(msg, rcode=dns.RCODE_NXDOMAIN, answers=()))

    with (
        _patch_conformant(),
        patch.object(dns, "dns_tcp_exchange", side_effect=tcp_side_effect),
    ):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert by_id["dns.tcp_dnssec"].triggered
    assert "FORMERR" in by_id["dns.tcp_dnssec"].detail
    assert not by_id["dns.tcp_axfr"].triggered


def test_dns_tcp_pack_round_trip():
    msg = dns.build_query("example.invalid", txid=7)
    framed = dns.pack_tcp_message(msg)
    assert framed[:2] == struct.pack("!H", len(msg))
    assert framed[2:] == msg


def test_dns_tcp_framing_on_length_mismatch():
    """Declared TCP length > delivered body → framing; short claim is not tcp_large."""

    def tcp_side_effect(host, port, message, *, max_messages=1, **kwargs):
        del host, port, max_messages, kwargs
        msg = dns.parse_dns_message(message)
        assert msg is not None
        if msg.qtype == dns.TYPE_AXFR:
            return _tcp_ok(dns.build_response(msg, rcode=dns.RCODE_REFUSED, answers=()))
        if msg.has_opt:
            return _tcp_ok(dns.build_response(msg, rcode=dns.RCODE_NXDOMAIN, answers=()))
        # Claim 200 bytes but only deliver a short stub (framing, not large).
        stub = dns.build_response(msg, rcode=dns.RCODE_NXDOMAIN, answers=())[:20]
        return dns.DnsTcpExchange(
            (stub,),
            "TCP length 200 delivered 20",
            dns.pack_tcp_message(stub),
            declared_length=200,
        )

    with (
        _patch_conformant(),
        patch.object(dns, "dns_tcp_exchange", side_effect=tcp_side_effect),
    ):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert by_id["dns.tcp_framing"].triggered
    assert not by_id["dns.tcp_large"].triggered


def test_dns_tcp_oversized_length_is_framing_and_large():
    """Claimed length above probe cap scores framing + tcp_large."""

    def tcp_side_effect(host, port, message, *, max_messages=1, **kwargs):
        del host, port, max_messages, kwargs
        msg = dns.parse_dns_message(message)
        assert msg is not None
        if msg.qtype == dns.TYPE_AXFR:
            return _tcp_ok(dns.build_response(msg, rcode=dns.RCODE_NOTAUTH, answers=()))
        if msg.has_opt:
            return _tcp_ok(dns.build_response(msg, rcode=dns.RCODE_NXDOMAIN, answers=()))
        return dns.DnsTcpExchange(
            (b"\x00" * 64,),
            f"TCP length 60000 exceeds probe cap {dns._MAX_TCP_DNS_MESSAGE}",
            b"\xea\x60" + b"\x00" * 64,
            declared_length=60000,
        )

    with (
        _patch_conformant(),
        patch.object(dns, "dns_tcp_exchange", side_effect=tcp_side_effect),
    ):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert by_id["dns.tcp_framing"].triggered
    assert by_id["dns.tcp_large"].triggered
    assert "exceeds probe cap" in by_id["dns.tcp_large"].detail


def test_dns_tcp_axfr_authority_soa_only_is_clean():
    """NOERROR + authority SOA without answers is NODATA-style, not an AXFR hit."""

    def tcp_side_effect(host, port, message, *, max_messages=1, **kwargs):
        del host, port, max_messages, kwargs
        msg = dns.parse_dns_message(message)
        assert msg is not None
        if msg.qtype == dns.TYPE_AXFR:
            soa = dns.DnsRR(
                name="invalid",
                rtype=dns.TYPE_SOA,
                rclass=dns.CLASS_IN,
                ttl=60,
                rdata=(
                    dns.encode_qname("ns.invalid")
                    + dns.encode_qname("hostmaster.invalid")
                    + struct.pack("!IIIII", 1, 7200, 1800, 1209600, 300)
                ),
            )
            body = dns.build_response(
                msg, rcode=dns.RCODE_NOERROR, aa=False, ra=False, answers=(), authority=(soa,)
            )
            return _tcp_ok(body)
        body = dns.build_response(msg, rcode=dns.RCODE_NXDOMAIN, answers=())
        if msg.has_opt:
            body = dns.attach_additional(body, (dns.build_opt_rr(udp_payload=4096, do=True),))
        return _tcp_ok(body)

    with (
        _patch_conformant(),
        patch.object(dns, "dns_tcp_exchange", side_effect=tcp_side_effect),
    ):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert not by_id["dns.tcp_axfr"].triggered
    assert "ancount=0" in by_id["dns.tcp_axfr"].detail


def test_dns_arbitrary_auth_and_state_hits():
    """Private-label NOERROR façade + frozen identical answers across re-query."""

    def side_effect(host, port, payload, *, connected=False, **kwargs):
        del host, connected, kwargs
        msg = dns.parse_dns_message(payload)
        assert msg is not None
        if msg.opcode != dns.OPCODE_QUERY:
            return _err()
        q = (msg.question_name or "").lower()
        # Auth probes use entropy-varied names under .invalid — serve static A.
        if q.endswith(".invalid") and "hpa-" in q:
            body = _noerror_a_reply(msg, rdata=b"\x0a\x00\x00\x01")
            return _ok(body, port=port, rtt=1.0)
        # Baseline / clone / state: also serve identical NOERROR A (frozen façade).
        body = _noerror_a_reply(msg, rdata=b"\x0a\x00\x00\x01")
        if msg.has_opt:
            body = dns.attach_additional(body, (dns.build_opt_rr(udp_payload=1232),))
        return _ok(body, port=port, rtt=1.0)

    with (
        patch.object(dns, "udp_exchange", side_effect=side_effect),
        patch.object(dns, "jittered_reconnect_pause", return_value=0.0),
        patch.object(
            dns,
            "entropy_varied_creds",
            return_value=(
                ("user_low", "pass_low"),
                ("user_HIGH_entropy_xx", "pass_HIGH_entropy_yy"),
            ),
        ),
    ):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert by_id["dns.arbitrary_auth"].triggered
    assert "," not in (by_id["dns.arbitrary_auth"].evidence or "")
    assert by_id["dns.state_nonpersist"].triggered


def test_dns_nxdomain_authority_soa_is_not_a_state_lie():
    """A stable SOA in the authority section of NXDOMAIN is negative caching."""

    def side_effect(host, port, payload, *, connected=False, **kwargs):
        del host, connected, kwargs
        msg = dns.parse_dns_message(payload)
        assert msg is not None
        if msg.opcode != dns.OPCODE_QUERY:
            return _err()
        soa = dns.DnsRR(
            name="invalid",
            rtype=dns.TYPE_SOA,
            rclass=dns.CLASS_IN,
            ttl=1800,
            rdata=(
                dns.encode_qname("a.invalid")
                + dns.encode_qname("ns.invalid")
                + struct.pack("!IIIII", 2024010101, 7200, 1800, 1209600, 300)
            ),
        )
        body = dns.build_response(
            msg,
            rcode=dns.RCODE_NXDOMAIN,
            aa=False,
            ra=True,
            answers=(),
            authority=(soa,),
        )
        if msg.has_opt:
            body = dns.attach_additional(body, (dns.build_opt_rr(udp_payload=1232),))
        return _ok(body, port=port)

    with patch.object(dns, "udp_exchange", side_effect=side_effect):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    assert not by_id["dns.state_nonpersist"].triggered
    assert not by_id["dns.arbitrary_auth"].triggered


def test_dns_length_incoherence_on_trailing_pad():
    """Conformant-shaped replies with trailing pad bytes → length_incoherence."""

    def side_effect(host, port, payload, *, connected=False, **kwargs):
        del host, connected, kwargs
        msg = dns.parse_dns_message(payload)
        assert msg is not None
        if msg.opcode != dns.OPCODE_QUERY:
            return _err()
        body = _nxdomain_reply(msg)
        if msg.has_opt:
            body = dns.attach_additional(body, (dns.build_opt_rr(udp_payload=1232),))
        # Canned-responder tell: declared sections end before the payload does.
        return _ok(body + b"\x00\x00\x00\x00", port=port)

    with patch.object(dns, "udp_exchange", side_effect=side_effect):
        inds = dns.probe_dns("127.0.0.1", 53)
    by_id = {i.id: i for i in inds}
    slack = by_id["dns.length_incoherence"]
    assert slack.triggered
    assert not slack.skipped
    assert slack.fidelity == "high"
    assert not slack.requires_corroboration
    # Isolation: padding alone does not fire the other static tells.
    assert not by_id["dns.txid"].triggered
    assert not by_id["dns.question_echo"].triggered
    assert not by_id["dns.rcode_stub"].triggered
    assert "trailing byte" in slack.detail
