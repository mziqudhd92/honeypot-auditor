"""SOCKS4/5 probe tests (mocked TCP sessions; no live network)."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import honeypot_auditor.probes.socks as socks
from honeypot_auditor.config import PORT_PRESET_IANA, PROTOCOL_STRATEGIES
from honeypot_auditor.probes import PROBE_BY_PROTOCOL

_CREDS = (("user_low", "pass_low"), ("user_HIGH_entropy_xx", "pass_HIGH_entropy_yy"))

_SOCKS_IDS = {
    "socks.arbitrary_auth",
    "socks.state_nonpersist",
    "socks.framing",
    "socks.method_facade",
    "socks.connect_facade",
    "socks.silent_accept",
    "socks.stock_payload",
}


def _method_reply(method: int = socks.METHOD_NO_AUTH) -> bytes:
    return bytes([socks.SOCKS5_VER, method & 0xFF])


def _auth_status(status: int = socks.AUTH_SUCCESS) -> bytes:
    return bytes([socks.AUTH_VER, status & 0xFF])


def _connect_rep(rep: int = socks.REP_SUCCEEDED) -> bytes:
    # VER REP RSV ATYP BND.ADDR BND.PORT
    return bytes([socks.SOCKS5_VER, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])


def _socks4_rep(cd: int = socks.SOCKS4_REJECTED) -> bytes:
    return bytes([0x00, cd, 0, 9, 192, 0, 2, 1])


def _ok(replies: list[bytes]) -> tuple[list[bytes], str, bool]:
    return (replies, "", True)


def test_socks_wire_builders():
    g = socks.build_socks5_greeting((socks.METHOD_NO_AUTH, socks.METHOD_USER_PASS))
    assert g[0] == 5 and g[1] == 2
    auth = socks.build_socks5_userpass("u", "p")
    assert auth[0] == 1 and auth[1] == 1
    c = socks.build_socks5_connect()
    assert c[0] == 5 and c[1] == 1 and c[3] == 1
    assert c[4:8] == bytes((192, 0, 2, 1))
    assert int.from_bytes(c[8:10], "big") == 9
    s4 = socks.build_socks4_connect(userid="alice")
    assert s4[0] == 4 and s4.endswith(b"alice\x00")
    assert s4[2:4] == (9).to_bytes(2, "big")
    assert s4[4:8] == bytes((192, 0, 2, 1))


def test_socks_registry_and_ports():
    assert "socks" in PROBE_BY_PROTOCOL
    assert PROBE_BY_PROTOCOL["socks"] is socks.probe_socks
    assert "socks" in PROTOCOL_STRATEGIES
    assert PORT_PRESET_IANA["socks"] == 1080
    row = PROTOCOL_STRATEGIES["socks"]
    assert "USER/PASS" in row["arbitrary_auth"] or "userid" in row["arbitrary_auth"]


def test_socks5_connect_granted_requires_full_reply():
    assert not socks._socks5_connect_granted(_method_reply(socks.METHOD_NO_AUTH))
    assert not socks._socks5_connect_granted(bytes([5, 0]))  # short
    assert socks._socks5_connect_granted(_connect_rep(socks.REP_SUCCEEDED))
    assert not socks._socks5_connect_granted(_connect_rep(0x02))


def test_socks5_method_reply_is_exactly_two_bytes():
    assert socks._is_socks5_method_reply(_method_reply(0))
    assert not socks._is_socks5_method_reply(_connect_rep(0))  # longer CONNECT shape


@patch.object(socks, "_socks_session")
def test_socks_closed_port(mock_sess):
    mock_sess.return_value = ([], "Connection refused", False)
    inds = socks.probe_socks("127.0.0.1", 1080)
    assert {i.id for i in inds} == _SOCKS_IDS
    assert all(i.skipped for i in inds)


@patch.object(socks, "_socks_session")
def test_socks_silent_accept(mock_sess):
    # Greeting silent, then SOCKS4 recovery also silent (both connected).
    mock_sess.side_effect = [
        _ok([b""]),
        _ok([b""]),
    ]
    inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert by_id["socks.silent_accept"].triggered
    assert not by_id["socks.framing"].triggered
    assert mock_sess.call_count == 2


@patch.object(socks, "_socks_session")
def test_socks_safe_mode_skips_socks4_recovery_on_silent(mock_sess):
    mock_sess.return_value = _ok([b""])
    with patch.object(socks, "is_safe_mode", return_value=True):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert mock_sess.call_count == 1  # no SOCKS4 CONNECT recovery
    assert not by_id["socks.silent_accept"].triggered
    assert by_id["socks.silent_accept"].skipped or not by_id["socks.silent_accept"].triggered
    assert by_id["socks.arbitrary_auth"].skipped


@patch.object(socks, "_socks_session")
def test_socks_silent_socks5_then_garbage_is_framing_not_silent(mock_sess):
    mock_sess.side_effect = [
        _ok([b""]),
        _ok([b"HTTP/1.0 400\r\n"]),
    ]
    with patch.object(socks, "is_safe_mode", return_value=False):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert by_id["socks.framing"].triggered
    assert not by_id["socks.silent_accept"].triggered


@patch.object(socks, "_socks_session")
def test_socks_post_accept_reset_recovers_via_socks4(mock_sess):
    """SOCKS5 greeting reset after TCP accept should not skip the whole suite."""

    def side_effect(host, port, payloads, **kwargs):
        del host, port, kwargs
        if payloads and payloads[0][0] == socks.SOCKS5_VER:
            return ([], "connection reset", True)
        return _ok([_socks4_rep(socks.SOCKS4_GRANTED)])

    mock_sess.side_effect = side_effect
    with (
        patch.object(socks, "entropy_varied_creds", return_value=_CREDS),
        patch.object(socks, "jittered_reconnect_pause", return_value=0.0),
        patch.object(socks, "is_safe_mode", return_value=False),
    ):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert not all(i.skipped for i in inds)
    assert by_id["socks.connect_facade"].triggered  # dual SOCKS4 open-access
    assert not by_id["socks.arbitrary_auth"].triggered


@patch.object(socks, "_socks_session")
def test_socks_framing_on_garbage(mock_sess):
    mock_sess.return_value = _ok([b"HTTP/1.1 400 Bad Request\r\n"])
    inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert by_id["socks.framing"].triggered
    assert by_id["socks.arbitrary_auth"].skipped


@patch.object(socks, "_socks_session")
def test_socks5_method_facade(mock_sess):
    mock_sess.return_value = _ok([_method_reply(0x01)])
    with patch.object(socks, "is_safe_mode", return_value=False):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert by_id["socks.method_facade"].triggered
    assert not by_id["socks.framing"].triggered


@patch.object(socks, "_socks_session")
def test_socks5_userpass_arbitrary_auth(mock_sess):
    def side_effect(host, port, payloads, **kwargs):
        del host, port, kwargs
        if len(payloads) == 1:
            return _ok([_method_reply(socks.METHOD_USER_PASS)])
        if len(payloads) == 2 and payloads[1][0] == socks.AUTH_VER:
            return _ok([_method_reply(socks.METHOD_USER_PASS), _auth_status(0)])
        return _ok([_method_reply(socks.METHOD_USER_PASS), _connect_rep(0x02)])

    mock_sess.side_effect = side_effect
    with (
        patch.object(socks, "entropy_varied_creds", return_value=_CREDS),
        patch.object(socks, "jittered_reconnect_pause", return_value=0.0),
        patch.object(socks, "is_safe_mode", return_value=False),
    ):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert by_id["socks.arbitrary_auth"].triggered
    assert by_id["socks.arbitrary_auth"].fidelity == "high"
    assert by_id["socks.arbitrary_auth"].requires_corroboration is True
    # Fixed STATUS=0 must not inflate state_nonpersist.
    assert not by_id["socks.state_nonpersist"].triggered


@patch.object(socks, "_socks_session")
def test_socks5_connect_without_auth_facade(mock_sess):
    def side_effect(host, port, payloads, **kwargs):
        del host, port, kwargs
        if len(payloads) == 1:
            return _ok([_method_reply(socks.METHOD_USER_PASS)])
        if len(payloads) == 2 and payloads[1][0] == socks.AUTH_VER:
            return _ok([_method_reply(socks.METHOD_USER_PASS), _auth_status(0x01)])
        return _ok([_method_reply(socks.METHOD_USER_PASS), _connect_rep(socks.REP_SUCCEEDED)])

    mock_sess.side_effect = side_effect
    with (
        patch.object(socks, "entropy_varied_creds", return_value=_CREDS),
        patch.object(socks, "jittered_reconnect_pause", return_value=0.0),
        patch.object(socks, "is_safe_mode", return_value=False),
    ):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert by_id["socks.connect_facade"].triggered
    assert by_id["socks.connect_facade"].requires_corroboration is False  # auth-bypass
    assert by_id["socks.connect_facade"].fidelity == "high"
    assert not by_id["socks.arbitrary_auth"].triggered


@patch.object(socks, "_socks_session")
def test_socks5_noauth_dual_connect_facade(mock_sess):
    def side_effect(host, port, payloads, **kwargs):
        del host, port, kwargs
        if len(payloads) == 1 and payloads[0][0] == socks.SOCKS5_VER:
            return _ok([_method_reply(socks.METHOD_NO_AUTH)])
        if len(payloads) == 2 and payloads[0][0] == socks.SOCKS5_VER:
            return _ok([_method_reply(socks.METHOD_NO_AUTH), _connect_rep(socks.REP_SUCCEEDED)])
        return _ok([_socks4_rep(socks.SOCKS4_REJECTED)])

    mock_sess.side_effect = side_effect
    with (
        patch.object(socks, "entropy_varied_creds", return_value=_CREDS),
        patch.object(socks, "jittered_reconnect_pause", return_value=0.0),
        patch.object(socks, "is_safe_mode", return_value=False),
    ):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert by_id["socks.connect_facade"].triggered
    assert by_id["socks.connect_facade"].requires_corroboration is True  # open-proxy
    assert by_id["socks.connect_facade"].fidelity == "medium"
    # Identical CONNECT freeze folded into connect_facade (no Confirmed from de-dupe).
    assert not by_id["socks.state_nonpersist"].triggered
    assert not by_id["socks.arbitrary_auth"].triggered


@patch.object(socks, "_socks_session")
def test_socks5_noauth_rejects_short_connect_as_grant(mock_sess):
    """A repeated 2-byte method reply must not count as CONNECT success."""

    def side_effect(host, port, payloads, **kwargs):
        del host, port, kwargs
        if len(payloads) == 1:
            return _ok([_method_reply(socks.METHOD_NO_AUTH)])
        # Listener echoes method selection instead of a CONNECT reply.
        return _ok([_method_reply(socks.METHOD_NO_AUTH), _method_reply(socks.METHOD_NO_AUTH)])

    mock_sess.side_effect = side_effect
    with (
        patch.object(socks, "entropy_varied_creds", return_value=_CREDS),
        patch.object(socks, "jittered_reconnect_pause", return_value=0.0),
        patch.object(socks, "is_safe_mode", return_value=False),
    ):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert not by_id["socks.connect_facade"].triggered
    assert not by_id["socks.state_nonpersist"].triggered


@patch.object(socks, "_socks_session")
def test_socks4_dual_userid_is_connect_facade_not_auth(mock_sess):
    """SOCKS4 USERID is not authentication — dual grants are open-access."""

    def side_effect(host, port, payloads, **kwargs):
        del host, port, kwargs
        if len(payloads) == 1 and payloads[0][0] == socks.SOCKS5_VER:
            return _ok([_socks4_rep(socks.SOCKS4_GRANTED)])
        return _ok([_socks4_rep(socks.SOCKS4_GRANTED)])

    mock_sess.side_effect = side_effect
    with (
        patch.object(socks, "entropy_varied_creds", return_value=_CREDS),
        patch.object(socks, "jittered_reconnect_pause", return_value=0.0),
        patch.object(socks, "is_safe_mode", return_value=False),
    ):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert by_id["socks.connect_facade"].triggered
    assert by_id["socks.connect_facade"].requires_corroboration is True
    assert not by_id["socks.arbitrary_auth"].triggered
    assert not by_id["socks.state_nonpersist"].triggered


@patch.object(socks, "_socks_session")
def test_socks_safe_mode_framing_only(mock_sess):
    mock_sess.return_value = _ok([_method_reply(socks.METHOD_NO_AUTH)])
    with patch.object(socks, "is_safe_mode", return_value=True):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert not by_id["socks.framing"].skipped
    assert not by_id["socks.framing"].triggered
    for iid in _SOCKS_IDS:
        if iid in {"socks.framing", "socks.silent_accept"}:
            continue
        assert by_id[iid].skipped


@patch.object(socks, "_socks_session")
def test_socks_stock_lure_folded_into_framing(mock_sess):
    """Same-banner framing+stock must not self-corroborate."""
    mock_sess.return_value = _ok([b"not-socks dionaea"])
    with patch.object(socks, "is_safe_mode", return_value=False):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert by_id["socks.framing"].triggered
    assert "dionaea" in by_id["socks.framing"].detail
    assert not by_id["socks.stock_payload"].triggered
    assert "folded" in by_id["socks.stock_payload"].detail


@patch.object(socks, "_socks_session")
def test_socks_transport_error_is_not_framing(mock_sess):
    """Proxy deny / reset with zero bytes must not score high-fidelity framing."""
    mock_sess.return_value = ([], "budget exhausted", True)
    with patch.object(socks, "is_safe_mode", return_value=False):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert not by_id["socks.framing"].triggered
    assert not by_id["socks.silent_accept"].triggered


def test_evidence_hex_redacts_before_encoding():
    # Use a canary hostname (not an AWS key shape — detect-secrets scans tests/).
    raw = b"probe hit canarytokens.com not-socks"
    hexed = socks._evidence_hex(raw)
    decoded = bytes.fromhex(hexed).decode("latin-1", "replace")
    assert "canarytokens.com" not in decoded.lower()
    assert "REDACTED" in decoded


@patch.object(socks, "_socks_session")
def test_socks5_reject_all_is_clean(mock_sess):
    mock_sess.side_effect = lambda *a, **k: _ok([_method_reply(socks.METHOD_NONE_ACCEPTABLE)])
    with (
        patch.object(socks, "jittered_reconnect_pause", return_value=0.0),
        patch.object(socks, "is_safe_mode", return_value=False),
    ):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert not by_id["socks.framing"].triggered
    assert not by_id["socks.method_facade"].triggered
    assert not by_id["socks.arbitrary_auth"].triggered
    assert not by_id["socks.connect_facade"].triggered
    assert not by_id["socks.state_nonpersist"].triggered


@patch.object(socks, "_socks_session")
def test_socks5_identical_auth_reject_is_not_state(mock_sess):
    def side_effect(host, port, payloads, **kwargs):
        del host, port, kwargs
        if len(payloads) == 1:
            return _ok([_method_reply(socks.METHOD_USER_PASS)])
        if len(payloads) == 2 and payloads[1][0] == socks.AUTH_VER:
            return _ok([_method_reply(socks.METHOD_USER_PASS), _auth_status(0x01)])
        return _ok([_method_reply(socks.METHOD_USER_PASS), _connect_rep(0x02)])

    mock_sess.side_effect = side_effect
    with (
        patch.object(socks, "entropy_varied_creds", return_value=_CREDS),
        patch.object(socks, "jittered_reconnect_pause", return_value=0.0),
        patch.object(socks, "is_safe_mode", return_value=False),
    ):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert not by_id["socks.arbitrary_auth"].triggered
    assert not by_id["socks.state_nonpersist"].triggered
    assert not by_id["socks.connect_facade"].triggered


@patch.object(socks, "_socks_session")
def test_socks4_only_recovers_from_silent_socks5(mock_sess):
    def side_effect(host, port, payloads, **kwargs):
        del host, port, kwargs
        if payloads and payloads[0][0] == socks.SOCKS5_VER:
            return _ok([b""])
        return _ok([_socks4_rep(socks.SOCKS4_GRANTED)])

    mock_sess.side_effect = side_effect
    with (
        patch.object(socks, "entropy_varied_creds", return_value=_CREDS),
        patch.object(socks, "jittered_reconnect_pause", return_value=0.0),
        patch.object(socks, "is_safe_mode", return_value=False),
    ):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert not by_id["socks.silent_accept"].triggered
    assert not by_id["socks.framing"].triggered
    assert by_id["socks.connect_facade"].triggered
    assert not by_id["socks.arbitrary_auth"].triggered


def test_recv_socks_frame_reassembles_method_reply():
    sock = MagicMock()
    # method bytes + empty drain (no leftover)
    sock.recv.side_effect = [b"\x05", b"\x00", b""]
    assert socks._recv_socks_frame(sock, "method") == b"\x05\x00"


def test_recv_socks_frame_rejects_overlong_method_as_non_exact():
    sock = MagicMock()
    sock.recv.side_effect = [b"\x05", b"\x00", b"\xff\xff"]
    frame = socks._recv_socks_frame(sock, "method")
    assert frame == b"\x05\x00\xff\xff"
    assert not socks._is_socks5_method_reply(frame)


def test_recv_socks_frame_reassembles_connect_ipv4():
    sock = MagicMock()
    # first byte, then REP RSV ATYP, then addr+port
    sock.recv.side_effect = [
        b"\x05",
        bytes([0x00, 0x00, 0x01]),
        bytes([192, 0, 2, 1, 0, 9]),
    ]
    frame = socks._recv_socks_frame(sock, "connect5")
    assert socks._socks5_connect_granted(frame)


def test_socks_lab_port_preset():
    from honeypot_auditor.config import PORT_PRESET_DOCKER_RESEARCH, probe_port_map

    assert PORT_PRESET_DOCKER_RESEARCH["socks"] == 11080
    assert probe_port_map("both")["socks"] == [1080, 11080]
