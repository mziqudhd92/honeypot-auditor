"""Syslog RFC-behavioral probe tests (no request/response channel by design)."""

from __future__ import annotations

from unittest.mock import patch

import honeypot_auditor.probes.udp.syslog as syslog
from honeypot_auditor.config import PORT_PRESET_IANA, PROTOCOL_STRATEGIES
from honeypot_auditor.netutil import UdpExchange
from honeypot_auditor.probes import PROBE_BY_PROTOCOL
from honeypot_auditor.probes.udp import discover_udp_engines


class _FakeTcpSock:
    def __init__(self, recv_behavior) -> None:
        self._recv_behavior = recv_behavior
        self.sent: list[bytes] = []

    def settimeout(self, value) -> None:
        return None

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)

    def recv(self, size: int) -> bytes:
        return self._recv_behavior(size)

    def close(self) -> None:
        return None


def _exchange(data: bytes = b"", error: str = "") -> UdpExchange:
    return UdpExchange(data=data, peer_host="127.0.0.1", peer_port=514, rtt_ms=0.5, error=error)


def test_syslog_registry_and_ports():
    from honeypot_auditor.config import (
        PORT_PRESET_DOCKER_RESEARCH,
        probe_port_map,
        protocol_for_port,
    )

    assert "syslog" in PROBE_BY_PROTOCOL
    assert PROBE_BY_PROTOCOL["syslog"] is syslog.probe_syslog
    assert "syslog" in PROTOCOL_STRATEGIES
    assert PORT_PRESET_IANA["syslog"] == 514
    assert PORT_PRESET_DOCKER_RESEARCH["syslog"] == 10514
    assert protocol_for_port(514) == "syslog"
    assert protocol_for_port(10514) == "syslog"
    assert probe_port_map("both")["syslog"] == [514, 10514]
    assert probe_port_map("docker-research")["syslog"] == [10514]
    assert any(e.name == "syslog" for e in discover_udp_engines())
    row = PROTOCOL_STRATEGIES["syslog"]
    assert row["static_signature"]
    assert not row["arbitrary_auth"]
    assert not row["state_nonpersist"]


def test_syslog_silent_channel_is_clean():
    with patch.object(syslog, "udp_exchange", return_value=_exchange()):
        inds = syslog.probe_syslog("127.0.0.1", 514)
    by_id = {i.id: i for i in inds}
    assert not any(i.triggered for i in inds)
    assert "no observable reply" in by_id["syslog.unexpected_reply"].detail
    assert not by_id["syslog.tcp_reply"].triggered


def test_syslog_safe_mode_does_not_send_messages():
    with (
        patch.object(syslog, "udp_exchange") as exchange,
        patch.object(syslog, "create_connection") as connect,
        patch.object(syslog, "is_safe_mode", return_value=True),
    ):
        inds = syslog.probe_syslog("127.0.0.1", 514)
    assert all(i.skipped and not i.triggered for i in inds)
    exchange.assert_not_called()
    connect.assert_not_called()


def test_syslog_udp_reply_is_a_tell():
    with patch.object(syslog, "udp_exchange", return_value=_exchange(data=b"ack?")) as exchange:
        inds = syslog.probe_syslog("127.0.0.1", 514)
    by_id = {i.id: i for i in inds}
    assert by_id["syslog.unexpected_reply"].triggered
    assert "never acknowledges" in by_id["syslog.unexpected_reply"].detail
    assert all(call.kwargs["connected"] for call in exchange.call_args_list)


def test_syslog_udp_errors_skip_udp_tell():
    with patch.object(syslog, "udp_exchange", return_value=_exchange(error="port unreachable")):
        inds = syslog.probe_syslog("127.0.0.1", 514)
    by_id = {i.id: i for i in inds}
    assert by_id["syslog.unexpected_reply"].skipped
    assert not by_id["syslog.unexpected_reply"].triggered


def test_syslog_tcp_echo_is_a_tell():
    sock = _FakeTcpSock(lambda size: b"<13> echo of your frame")
    with patch.object(syslog, "create_connection", return_value=sock):
        inds = syslog.probe_syslog("127.0.0.1", 514)
    by_id = {i.id: i for i in inds}
    assert by_id["syslog.tcp_reply"].triggered
    assert "consumes in silence" in by_id["syslog.tcp_reply"].detail
    assert sock.sent, "TCP frame was not sent"


def test_syslog_tcp_silent_is_clean():
    def silent(size: int) -> bytes:
        raise TimeoutError()

    sock = _FakeTcpSock(silent)
    with patch.object(syslog, "create_connection", return_value=sock):
        inds = syslog.probe_syslog("127.0.0.1", 514)
    by_id = {i.id: i for i in inds}
    assert not by_id["syslog.tcp_reply"].triggered
    assert not by_id["syslog.tcp_reply"].skipped
