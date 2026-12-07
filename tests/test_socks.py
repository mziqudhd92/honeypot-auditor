"""SOCKS4/5 probe tests (mocked TCP sessions; no live network)."""

from __future__ import annotations

from unittest.mock import patch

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


def test_socks_wire_builders():
    g = socks.build_socks5_greeting((socks.METHOD_NO_AUTH, socks.METHOD_USER_PASS))
    assert g[0] == 5 and g[1] == 2
    auth = socks.build_socks5_userpass("u", "p")
    assert auth[0] == 1 and auth[1] == 1
    c = socks.build_socks5_connect()
    assert c[0] == 5 and c[1] == 1 and c[3] == 1
    s4 = socks.build_socks4_connect(userid="alice")
    assert s4[0] == 4 and s4.endswith(b"alice\x00")


def test_socks_registry_and_ports():
    assert "socks" in PROBE_BY_PROTOCOL
    assert PROBE_BY_PROTOCOL["socks"] is socks.probe_socks
    assert "socks" in PROTOCOL_STRATEGIES
    assert PORT_PRESET_IANA["socks"] == 1080
    row = PROTOCOL_STRATEGIES["socks"]
    assert "USER/PASS" in row["arbitrary_auth"] or "userid" in row["arbitrary_auth"]


@patch.object(socks, "_socks_session")
def test_socks_closed_port(mock_sess):
    mock_sess.return_value = ([], "Connection refused")
    inds = socks.probe_socks("127.0.0.1", 1080)
    assert {i.id for i in inds} == _SOCKS_IDS
    assert all(i.skipped for i in inds)


@patch.object(socks, "_socks_session")
def test_socks_silent_accept(mock_sess):
    mock_sess.return_value = ([b""], "")
    inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert by_id["socks.silent_accept"].triggered
    assert not by_id["socks.framing"].triggered


@patch.object(socks, "_socks_session")
def test_socks_framing_on_garbage(mock_sess):
    mock_sess.return_value = ([b"HTTP/1.1 400 Bad Request\r\n"], "")
    inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert by_id["socks.framing"].triggered
    assert by_id["socks.arbitrary_auth"].skipped


@patch.object(socks, "_socks_session")
def test_socks5_method_facade(mock_sess):
    # Offer 0x00/0x02 but server returns METHOD=0x01 (GSSAPI) — not offered.
    mock_sess.return_value = ([_method_reply(0x01)], "")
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
            return ([_method_reply(socks.METHOD_USER_PASS)], "")
        if len(payloads) == 2 and payloads[1][0] == socks.AUTH_VER:
            return ([_method_reply(socks.METHOD_USER_PASS), _auth_status(0)], "")
        # sneaky CONNECT-without-auth: method then reject connect
        return (
            [_method_reply(socks.METHOD_USER_PASS), _connect_rep(0x02)],
            "",
        )

    mock_sess.side_effect = side_effect
    with (
        patch.object(socks, "entropy_varied_creds", return_value=_CREDS),
        patch.object(socks, "jittered_reconnect_pause", return_value=0.0),
        patch.object(socks, "is_safe_mode", return_value=False),
    ):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert by_id["socks.arbitrary_auth"].triggered
    assert by_id["socks.arbitrary_auth"].fidelity == "decisive"
    assert by_id["socks.state_nonpersist"].triggered  # identical STATUS=0 blobs


@patch.object(socks, "_socks_session")
def test_socks5_connect_without_auth_facade(mock_sess):
    def side_effect(host, port, payloads, **kwargs):
        del host, port, kwargs
        if len(payloads) == 1:
            return ([_method_reply(socks.METHOD_USER_PASS)], "")
        if len(payloads) == 2 and payloads[1][0] == socks.AUTH_VER:
            return ([_method_reply(socks.METHOD_USER_PASS), _auth_status(0x01)], "")
        # CONNECT granted without completing USER/PASS
        return (
            [_method_reply(socks.METHOD_USER_PASS), _connect_rep(socks.REP_SUCCEEDED)],
            "",
        )

    mock_sess.side_effect = side_effect
    with (
        patch.object(socks, "entropy_varied_creds", return_value=_CREDS),
        patch.object(socks, "jittered_reconnect_pause", return_value=0.0),
        patch.object(socks, "is_safe_mode", return_value=False),
    ):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert by_id["socks.connect_facade"].triggered
    assert not by_id["socks.arbitrary_auth"].triggered


@patch.object(socks, "_socks_session")
def test_socks5_noauth_dual_connect_facade(mock_sess):
    def side_effect(host, port, payloads, **kwargs):
        del host, port, kwargs
        if len(payloads) == 1 and payloads[0][0] == socks.SOCKS5_VER:
            return ([_method_reply(socks.METHOD_NO_AUTH)], "")
        if len(payloads) == 2 and payloads[0][0] == socks.SOCKS5_VER:
            return (
                [_method_reply(socks.METHOD_NO_AUTH), _connect_rep(socks.REP_SUCCEEDED)],
                "",
            )
        # SOCKS4 userid probes — reject
        return ([_socks4_rep(socks.SOCKS4_REJECTED)], "")

    mock_sess.side_effect = side_effect
    with (
        patch.object(socks, "entropy_varied_creds", return_value=_CREDS),
        patch.object(socks, "jittered_reconnect_pause", return_value=0.0),
        patch.object(socks, "is_safe_mode", return_value=False),
    ):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert by_id["socks.connect_facade"].triggered
    assert by_id["socks.state_nonpersist"].triggered
    assert not by_id["socks.arbitrary_auth"].triggered


@patch.object(socks, "_socks_session")
def test_socks4_dual_userid_auth(mock_sess):
    """When greeting is SOCKS4-shaped, dual CD=0x5A is arbitrary_auth."""

    def side_effect(host, port, payloads, **kwargs):
        del host, port, kwargs
        if len(payloads) == 1 and payloads[0][0] == socks.SOCKS5_VER:
            return ([_socks4_rep(socks.SOCKS4_GRANTED)], "")
        return ([_socks4_rep(socks.SOCKS4_GRANTED)], "")

    mock_sess.side_effect = side_effect
    with (
        patch.object(socks, "entropy_varied_creds", return_value=_CREDS),
        patch.object(socks, "jittered_reconnect_pause", return_value=0.0),
        patch.object(socks, "is_safe_mode", return_value=False),
    ):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert by_id["socks.arbitrary_auth"].triggered
    assert by_id["socks.state_nonpersist"].triggered  # identical CD=0x5A
    assert not by_id["socks.connect_facade"].triggered  # auth-only, no double-count


@patch.object(socks, "_socks_session")
def test_socks_safe_mode_framing_only(mock_sess):
    mock_sess.return_value = ([_method_reply(socks.METHOD_NO_AUTH)], "")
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
def test_socks_stock_lure_gated(mock_sess):
    mock_sess.return_value = ([b"not-socks dionaea"], "")
    with patch.object(socks, "is_safe_mode", return_value=False):
        inds = socks.probe_socks("127.0.0.1", 1080)
    by_id = {i.id: i for i in inds}
    assert by_id["socks.framing"].triggered
    assert by_id["socks.stock_payload"].triggered
    assert by_id["socks.stock_payload"].requires_corroboration is True


@patch.object(socks, "_socks_session")
def test_socks5_reject_all_is_clean(mock_sess):
    def side_effect(host, port, payloads, **kwargs):
        del host, port, kwargs
        return ([_method_reply(socks.METHOD_NONE_ACCEPTABLE)], "")

    mock_sess.side_effect = side_effect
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
    """Honest servers replay the same STATUS=1 reject — not a freeze tell."""

    def side_effect(host, port, payloads, **kwargs):
        del host, port, kwargs
        if len(payloads) == 1:
            return ([_method_reply(socks.METHOD_USER_PASS)], "")
        if len(payloads) == 2 and payloads[1][0] == socks.AUTH_VER:
            return ([_method_reply(socks.METHOD_USER_PASS), _auth_status(0x01)], "")
        return (
            [_method_reply(socks.METHOD_USER_PASS), _connect_rep(0x02)],
            "",
        )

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
    """SOCKS4-only: mute SOCKS5 greeting, answer SOCKS4 CONNECT."""

    def side_effect(host, port, payloads, **kwargs):
        del host, port, kwargs
        if payloads and payloads[0][0] == socks.SOCKS5_VER:
            return ([b""], "")
        return ([_socks4_rep(socks.SOCKS4_GRANTED)], "")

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
    assert by_id["socks.arbitrary_auth"].triggered


def test_socks_lab_port_preset():
    from honeypot_auditor.config import PORT_PRESET_DOCKER_RESEARCH, probe_port_map

    assert PORT_PRESET_DOCKER_RESEARCH["socks"] == 11080
    assert probe_port_map("both")["socks"] == [1080, 11080]
