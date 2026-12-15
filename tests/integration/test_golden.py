"""Live Docker golden fixtures (cowrie / dionaea / nginx).

Requires: docker compose -f tests/fixtures/benchmark/docker-compose.yml up -d
Local runs skip unreachable services unless HPA_REQUIRE_GOLDEN_FIXTURES=1.
"""

from __future__ import annotations

import os
import socket
import time
from datetime import UTC, datetime

import pytest

from honeypot_auditor.analyzer import build_report
from honeypot_auditor.models import AuditReport, Indicator
from honeypot_auditor.probes.http import probe_http
from honeypot_auditor.probes.ssh import probe_ssh

pytestmark = pytest.mark.integration


def _port_open(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _require(host: str, port: int) -> None:
    message = f"{host}:{port} not reachable (start tests/fixtures/benchmark/docker-compose.yml)"
    if os.environ.get("HPA_REQUIRE_GOLDEN_FIXTURES") == "1":
        deadline = time.monotonic() + 60
        while not _port_open(host, port):
            if time.monotonic() >= deadline:
                pytest.fail(message)
            time.sleep(1)
    elif not _port_open(host, port):
        pytest.skip(message)


def _report(host: str, indicators: list[Indicator], *, protocol: str, port: int) -> AuditReport:
    now = datetime.now(UTC).isoformat()
    return build_report(
        target=host,
        resolved_ip=host,
        ports={protocol: port},
        indicators=indicators,
        notes=[],
        started_at=now,
        finished_at=now,
    )


def test_nginx_baseline_clean():
    """Production-like nginx should not look like a stock HTTP lure."""
    _require("127.0.0.1", 8088)
    inds = probe_http("127.0.0.1", 8088)
    report = _report("127.0.0.1", inds, protocol="http", port=8088)
    assert report.threat_level == "Likely Real Host"
    control = next(i for i in inds if i.id == "http.wildcard_host")
    assert not control.skip_reason and not control.error and not control.triggered


def test_cowrie_ssh_verdict():
    """The pinned SSH decoy presents a recognizable key exchange."""
    _require("127.0.0.1", 8022)
    inds = probe_ssh("127.0.0.1", 8022)
    report = _report("127.0.0.1", inds, protocol="ssh", port=8022)
    assert report.threat_level == "Confirmed Honeypot"
    assert "ssh.kex_facade" in {i.id for i in report.triggered()}


def test_dionaea_http_verdict():
    """The HTTP listener accepts a connection but supplies too little evidence to confirm."""
    _require("127.0.0.1", 8024)
    inds = probe_http("127.0.0.1", 8024)
    report = _report("127.0.0.1", inds, protocol="http", port=8024)
    assert report.threat_level == "Inconclusive (Low-confidence anomalies detected)"
    assert "http.silent_accept" in {i.id for i in report.triggered()}
