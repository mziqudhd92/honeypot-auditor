"""BGP control-plane non-compliance probe tests (RFC 4271)."""

from __future__ import annotations

import struct
from unittest.mock import patch

import honeypot_auditor.probes.bgp as bgp
from honeypot_auditor.config import PORT_PRESET_IANA, PROTOCOL_STRATEGIES
from honeypot_auditor.probes import PROBE_BY_PROTOCOL


def _open_msg(
    *,
    version: int = 4,
    my_as: int = 65000,
    hold: int = 90,
    bgp_id: bytes = bytes((203, 0, 113, 1)),
    opts: bytes = b"",
) -> bytes:
    body = bytes([version]) + struct.pack("!HH", my_as, hold) + bgp_id + bytes([len(opts)]) + opts
    return bgp.BGP_MARKER + struct.pack("!HB", 19 + len(body), bgp.TYPE_OPEN) + body


def _keepalive() -> bytes:
    return bgp.build_keepalive()


def _notification() -> bytes:
    # Error code 1 (Message Header Error), subcode 2 (Bad Message Length)
    body = bytes([1, 2])
    return bgp.BGP_MARKER + struct.pack("!HB", 19 + len(body), bgp.TYPE_NOTIFICATION) + body


class _ScriptedTCP:
    def __init__(self, replies: list[bytes | None]):
        self.replies = list(replies)
        self.calls: list[tuple] = []

    def transact(self, host, port, payload=b"", **kwargs):
        self.calls.append(("transact", payload))
        if not self.replies:
            return b"", "timed out"
        item = self.replies.pop(0)
        if item is None:
            return b"", "timed out"
        return item, ""

    def roundtrips(self, host, port, payloads, **kwargs):
        self.calls.append(("roundtrips", list(payloads)))
        out: list[bytes] = []
        for _ in payloads:
            if not self.replies:
                out.append(b"")
                continue
            item = self.replies.pop(0)
            out.append(b"" if item is None else item)
        return out, ""


def _run(replies: list[bytes | None]):
    script = _ScriptedTCP(replies)
    with (
        patch("honeypot_auditor.probes.bgp.tcp_transact", script.transact),
        patch("honeypot_auditor.probes.bgp.tcp_roundtrips", script.roundtrips),
        patch("honeypot_auditor.probes.bgp.jittered_reconnect_pause", lambda: 0.0),
    ):
        return bgp.probe_bgp("127.0.0.1", 179), script


def test_bgp_builders_and_parse():
    open_msg = bgp.build_open()
    assert open_msg[:16] == bgp.BGP_MARKER
    assert open_msg[18] == bgp.TYPE_OPEN
    msgs = bgp.iter_bgp_messages(open_msg)
    assert len(msgs) == 1 and msgs[0]["valid_header"]
    parsed = bgp.parse_open(msgs[0]["body"])
    assert parsed is not None
    assert parsed["version"] == 4
    assert parsed["my_as"] == 64512
    assert parsed["bgp_id"] == bytes((192, 0, 2, 1))
    assert len(bgp.build_keepalive()) == 19
    assert bgp.build_malformed_length()[16:18] == struct.pack("!H", 20)


def test_bgp_registry_and_ports():
    from honeypot_auditor.config import (
        PORT_PRESET_DOCKER_RESEARCH,
        probe_port_map,
        protocol_for_port,
    )

    assert "bgp" in PROBE_BY_PROTOCOL
    assert PROBE_BY_PROTOCOL["bgp"] is bgp.probe_bgp
    assert "bgp" in PROTOCOL_STRATEGIES
    assert PORT_PRESET_IANA["bgp"] == 179
    assert PORT_PRESET_DOCKER_RESEARCH["bgp"] == 1179
    assert protocol_for_port(179) == "bgp"
    assert protocol_for_port(1179) == "bgp"
    assert probe_port_map("both")["bgp"] == [179, 1179]
    assert probe_port_map("docker-research")["bgp"] == [1179]
    row = PROTOCOL_STRATEGIES["bgp"]
    assert row["arbitrary_auth"]
    assert row["state_nonpersist"]
    assert row["static_signature"]


def test_bgp_closed_port_skips_suite():
    inds, _ = _run([None])
    assert all(i.skipped for i in inds)


def test_bgp_silent_accept():
    inds, _ = _run([b""])
    by_id = {i.id: i for i in inds}
    assert by_id["bgp.silent_accept"].triggered
    assert not by_id["bgp.framing"].triggered


def test_bgp_framing_on_garbage():
    inds, _ = _run([b"HTTP/1.1 400\r\n"])
    by_id = {i.id: i for i in inds}
    assert by_id["bgp.framing"].triggered
    assert by_id["bgp.open_facade"].skipped


def test_bgp_safe_mode_framing_only():
    peer = _open_msg()
    with patch("honeypot_auditor.probes.bgp.is_safe_mode", return_value=True):
        inds, script = _run([peer])
    by_id = {i.id: i for i in inds}
    assert not by_id["bgp.framing"].triggered
    assert by_id["bgp.open_facade"].skipped
    assert len(script.calls) == 1  # baseline only


def test_bgp_conformant_notification_only_is_clean():
    """Policy reject with NOTIFICATION (no OPEN) is still a BGP speaker — clean."""
    note = _notification()
    # baseline NOTIFICATION; session: NOTIFICATION, empty KA, NOTIFICATION on malformed;
    # reconnect NOTIFICATION
    inds, _ = _run([note, note, b"", note, note])
    by_id = {i.id: i for i in inds}
    assert not by_id["bgp.framing"].triggered
    assert not by_id["bgp.open_facade"].triggered
    assert not by_id["bgp.notification_stub"].triggered
    assert not by_id["bgp.silent_accept"].triggered


def test_bgp_dual_open_facade_gated():
    peer_a = _open_msg(my_as=65001, bgp_id=bytes((198, 51, 100, 1)))
    peer_b = _open_msg(my_as=65002, bgp_id=bytes((198, 51, 100, 2)))
    # baseline OPEN
    # session: OPEN, KA empty, NOTIFICATION on malformed
    # reconnect OPEN (different body → no freeze double-count)
    inds, _ = _run([peer_a, peer_a, b"", _notification(), peer_b])
    by_id = {i.id: i for i in inds}
    assert by_id["bgp.open_facade"].triggered
    assert by_id["bgp.open_facade"].requires_corroboration is True
    assert not by_id["bgp.open_freeze"].triggered  # distinct bodies
    assert not by_id["bgp.notification_stub"].triggered


def test_bgp_identical_open_freeze_folded_into_facade():
    peer = _open_msg()
    inds, _ = _run([peer, peer, b"", _notification(), peer])
    by_id = {i.id: i for i in inds}
    assert by_id["bgp.open_facade"].triggered
    assert not by_id["bgp.open_freeze"].triggered
    assert "folded" in by_id["bgp.open_freeze"].detail


def test_bgp_version_facade():
    peer = _open_msg(version=5)
    inds, _ = _run([peer, peer, b"", _notification(), peer])
    by_id = {i.id: i for i in inds}
    assert by_id["bgp.version_facade"].triggered
    assert "version 5" in by_id["bgp.version_facade"].detail


def test_bgp_notification_stub_on_malformed():
    peer = _open_msg()
    # Answer malformed length with KEEPALIVE instead of NOTIFICATION.
    inds, _ = _run([peer, peer, b"", _keepalive(), peer])
    by_id = {i.id: i for i in inds}
    assert by_id["bgp.notification_stub"].triggered


def test_bgp_stock_lure_gated():
    peer = _open_msg(opts=b"honeypot")
    # Stock alone with version 4 → corroboration-gated version_facade
    inds, _ = _run([peer, peer, b"", _notification(), _open_msg(opts=b"x")])
    by_id = {i.id: i for i in inds}
    assert by_id["bgp.version_facade"].triggered
    assert by_id["bgp.version_facade"].requires_corroboration is True


def test_bgp_extended_optional_parameters_and_inconsistent_lengths():
    body = bgp.build_open()[bgp.BGP_HEADER_LEN : -1]
    options = b"\x02\x00\x02\x01\x00"
    extended = body + bytes((1, 255)) + struct.pack("!H", len(options)) + options
    parsed = bgp.parse_open(extended)
    assert parsed is not None and parsed["opt_params"] == options
    assert bgp.parse_open(extended[:-1]) is None
    assert bgp.parse_open(extended + b"\x00") is None


def test_bgp_incomplete_open_does_not_produce_a_verdict():
    peer = _open_msg()
    for partial in (peer[:8], peer[:-1]):
        indicators, script = _run([partial])
        assert all(i.skipped and not i.triggered for i in indicators)
        assert len(script.calls) == 1
