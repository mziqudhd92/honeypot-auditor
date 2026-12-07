"""Censys passive_intel provider — snapshot must not emit high sudden_buffet."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

from honeypot_auditor.plugins.censys_provider import censys_provider


def _ts(days_ago: float = 0.5) -> str:
    return (datetime.now(UTC) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%S")


def test_censys_error_scrubs_api_key_halves():
    with patch(
        "honeypot_auditor.allowlist_http.allowlisted_urlopen",
        side_effect=OSError("401 unauthorized for user=censys-id token=censys-secret-value"),
    ):
        inds = censys_provider("203.0.113.10", "censys-id:censys-secret-value")
    assert len(inds) == 1
    assert inds[0].skipped is True
    assert "censys-secret-value" not in (inds[0].detail or "")
    assert "censys-secret-value" not in (inds[0].error or "")
    assert "[REDACTED]" in (inds[0].detail or "")


def test_censys_diverse_snapshot_is_medium_not_high_sudden():
    ports = [23, 445, 3306, 6379, 21, 1433, 5432, 502]
    services = [
        {
            "port": p,
            "transport_protocol": "tcp",
            "service_name": "",
            "observed_at": _ts(0.5),
        }
        for p in ports
    ]
    payload = json.dumps({"result": {"services": services}}).encode()

    resp = MagicMock()
    resp.read.return_value = payload
    resp.__enter__ = lambda s: s
    resp.__exit__ = MagicMock(return_value=False)

    with patch("honeypot_auditor.allowlist_http.allowlisted_urlopen", return_value=resp):
        inds = censys_provider("203.0.113.10", "id:secret")

    assert len(inds) == 1
    assert inds[0].triggered is True
    assert inds[0].id == "multi_family_services"
    assert inds[0].fidelity == "medium"
    assert inds[0].requires_corroboration is True
    assert "sudden_buffet" not in inds[0].id


def test_censys_snapshot_without_timestamps_still_scores():
    """windowed=False: missing observed_at must not silently drop co-resident diversity."""
    ports = [23, 445, 3306, 6379, 21, 1433, 5432, 502]
    services = [{"port": p, "transport_protocol": "tcp", "service_name": ""} for p in ports]
    payload = json.dumps({"result": {"services": services}}).encode()
    resp = MagicMock()
    resp.read.return_value = payload
    resp.__enter__ = lambda s: s
    resp.__exit__ = MagicMock(return_value=False)

    with patch("honeypot_auditor.allowlist_http.allowlisted_urlopen", return_value=resp):
        inds = censys_provider("203.0.113.10", "id:secret")

    assert inds[0].triggered is True
    assert inds[0].id == "multi_family_services"
