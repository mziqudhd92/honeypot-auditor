"""Proxy transport tests."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from honeypot_auditor.proxy_transport import create_connection, normalize_proxy_url
from honeypot_auditor.settings import bind_audit_settings


def test_socks5_hostname_rejected():
    with pytest.raises(ValueError, match="socks5h"):
        normalize_proxy_url("socks5://proxy.example:1080", "target.example.com")


def test_socks5h_hostname_ok():
    url = normalize_proxy_url("socks5h://127.0.0.1:9050", "target.example.com")
    assert url.startswith("socks5h://")


def test_ip_target_allows_socks5():
    url = normalize_proxy_url("socks5://127.0.0.1:1080", "203.0.113.1")
    assert "127.0.0.1:1080" in url


def test_ftp_open_uses_proxy_create_connection():
    import honeypot_auditor.probes.ftp as ftp

    sock = MagicMock()
    sock.family = 2
    sock.makefile.return_value = MagicMock()
    fake_ftp = MagicMock()
    fake_ftp.encoding = "utf-8"
    fake_ftp.getresp.return_value = "220 ok"
    lib = MagicMock()
    lib.FTP.return_value = fake_ftp

    with (
        bind_audit_settings(proxy_url="socks5h://127.0.0.1:9050"),
        patch.object(ftp, "create_connection", return_value=sock) as mock_conn,
    ):
        out = ftp._ftp_connect(lib, "203.0.113.10", 21)
    mock_conn.assert_called_once()
    assert out is fake_ftp
    assert fake_ftp.sock is sock
    fake_ftp.connect.assert_not_called()


def test_ftp_connect_without_proxy_uses_ftplib_connect():
    import honeypot_auditor.probes.ftp as ftp

    fake_ftp = MagicMock()
    lib = MagicMock()
    lib.FTP.return_value = fake_ftp
    with bind_audit_settings(proxy_url=""):
        out = ftp._ftp_connect(lib, "127.0.0.1", 21)
    assert out is fake_ftp
    fake_ftp.connect.assert_called_once()


def test_smtp_open_binds_proxy_socket():
    import honeypot_auditor.probes.smtp as smtp_mod

    session = MagicMock()
    session.connect.return_value = (220, b"mail")
    session.ehlo.return_value = (250, b"ehlo")
    lib = MagicMock()
    lib.SMTP.return_value = session

    with (
        bind_audit_settings(proxy_url="socks5h://127.0.0.1:9050"),
        patch.object(smtp_mod, "create_connection", return_value=MagicMock()) as mock_conn,
    ):
        smtp_mod._smtp_open(lib, "203.0.113.10", 25)
        session._get_socket("203.0.113.10", 25, 3.0)
    mock_conn.assert_called()


def test_create_connection_without_proxy_uses_socket(monkeypatch):
    class _Sock:
        def settimeout(self, _timeout):
            return None

    sentinel = _Sock()

    def fake_cc(address, timeout=None, source_address=None):
        return sentinel

    monkeypatch.setattr("honeypot_auditor.proxy_transport.socket.create_connection", fake_cc)
    with bind_audit_settings(proxy_url=""):
        assert create_connection("127.0.0.1", 9, 1.0) is sentinel
