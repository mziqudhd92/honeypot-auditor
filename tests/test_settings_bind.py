"""Per-audit settings isolation (contextvars)."""

from __future__ import annotations

from honeypot_auditor.probes.common import is_safe_mode
from honeypot_auditor.proxy_transport import resolve_proxy_url
from honeypot_auditor.settings import bind_audit_settings, settings


def test_bind_audit_settings_isolates_safe_mode_and_proxy(monkeypatch):
    monkeypatch.setattr(settings, "safe_mode", False)
    monkeypatch.setattr(settings, "proxy_url", "")
    monkeypatch.setattr(settings, "proxy_allow_local_dns", False)

    assert is_safe_mode() is False
    assert resolve_proxy_url("203.0.113.1") == ""

    with bind_audit_settings(
        safe_mode=True,
        proxy_url="socks5h://127.0.0.1:9050",
        proxy_allow_local_dns=False,
    ):
        assert is_safe_mode() is True
        assert "9050" in resolve_proxy_url("203.0.113.1")

    assert is_safe_mode() is False
    assert resolve_proxy_url("203.0.113.1") == ""
