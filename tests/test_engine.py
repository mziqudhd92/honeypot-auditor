"""Engine SDK tests."""

from __future__ import annotations

import asyncio
from threading import Event
from unittest.mock import AsyncMock, patch

import pytest

from honeypot_auditor.engine import Auditor
from honeypot_auditor.models import AuditReport
from honeypot_auditor.settings import ProbeProfile, get_settings


def test_auditor_run_async_mock():
    mock_report = AuditReport(
        target="127.0.0.1",
        resolved_ip="127.0.0.1",
        score=75.0,
        threat_level="Confirmed Honeypot",
        category_hits={},
        tactical_action="SKIP_TARGET",
    )

    async def _run():
        with patch("honeypot_auditor.engine._audit_host", new=AsyncMock(return_value=mock_report)):
            auditor = Auditor(
                target="127.0.0.1",
                safe_mode=True,
                profile=ProbeProfile.SAFE,
                shodan_history=False,
                output_format="json",
            )
            return await auditor.run_async()

    report = asyncio.run(_run())
    assert report.tactical_action == "SKIP_TARGET"


def test_auditor_resolves_shodan_key_from_env(monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "env-shodan-key")
    auditor = Auditor(target="127.0.0.1", shodan_history=True)
    assert auditor._resolve_shodan_key() == "env-shodan-key"
    args = auditor._args_namespace()
    assert args.shodan_key == "env-shodan-key"
    assert args.shodan_history is True


def test_auditor_explicit_shodan_key_beats_env(monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "env-shodan-key")
    auditor = Auditor(target="127.0.0.1", shodan_key="explicit-key")
    assert auditor._resolve_shodan_key() == "explicit-key"


def test_auditor_requires_auth_for_public():
    auditor = Auditor(target="8.8.8.8", confirm_authorized=False)
    with pytest.raises(PermissionError):
        auditor.run()


def test_auditor_refuses_hostname_with_proxy_without_local_dns_allow():
    auditor = Auditor(
        target="example.com",
        proxy="socks5h://127.0.0.1:9050",
        proxy_allow_local_dns=False,
        confirm_authorized=True,
    )
    with pytest.raises(ValueError, match="local DNS leak"):
        auditor.run()


def test_auditor_allows_hostname_with_proxy_when_local_dns_ok(monkeypatch):
    mock_report = AuditReport(
        target="example.com",
        resolved_ip="203.0.113.10",
        score=0.0,
        threat_level="Inconclusive",
        category_hits={},
    )

    async def _run():
        with (
            patch(
                "honeypot_auditor.engine.expand_scan_targets",
                return_value=("host", ["203.0.113.10"]),
            ),
            patch("honeypot_auditor.engine._audit_host", new=AsyncMock(return_value=mock_report)),
        ):
            return await Auditor(
                target="example.com",
                proxy="socks5h://127.0.0.1:9050",
                proxy_allow_local_dns=True,
                confirm_authorized=True,
            ).run_async()

    assert asyncio.run(_run()).resolved_ip == "203.0.113.10"


def test_auditor_deception_audit_preset_maps_to_both_and_deep():
    mock_report = AuditReport(
        target="127.0.0.1",
        resolved_ip="127.0.0.1",
        score=0.0,
        threat_level="Inconclusive",
        category_hits={},
    )
    captured: dict[str, object] = {}

    async def _fake_audit(ip, args, ports, **_kwargs):
        captured["preset"] = args.preset
        captured["deep"] = args.deep
        captured["ports"] = ports
        return mock_report

    async def _run():
        with patch("honeypot_auditor.engine._audit_host", new=AsyncMock(side_effect=_fake_audit)):
            auditor = Auditor(target="127.0.0.1", preset="deception-audit")
            return await auditor.run_async()

    asyncio.run(_run())
    assert captured["preset"] == "both"
    assert captured["deep"] is True
    assert "ssh" in captured["ports"]  # type: ignore[operator]


def test_overlapping_auditors_keep_settings_in_probe_workers():
    async def run():
        loop = asyncio.get_running_loop()
        first_started = asyncio.Event()
        second_finished = Event()
        seen = {}

        def probe(host, port):
            if host == "127.0.0.1":
                loop.call_soon_threadsafe(first_started.set)
                assert second_finished.wait(5)
            options = get_settings()
            seen[host] = (options.timeout_seconds, options.deep, options.profile, options.safe_mode)
            if host == "127.0.0.2":
                second_finished.set()
            return []

        with (
            patch.dict("honeypot_auditor.engine.PROBE_BY_PROTOCOL", {"ssh": probe}, clear=True),
            patch("honeypot_auditor.engine.run_deep_probes", return_value=[]),
        ):
            first = asyncio.create_task(
                Auditor("127.0.0.1", extra_ports=["22"], timeout=1, deep=True).run_async()
            )
            await asyncio.wait_for(first_started.wait(), timeout=5)
            second = await Auditor(
                "127.0.0.2", extra_ports=["22"], timeout=4, safe_mode=True
            ).run_async()
            first_report = await first

        assert seen == {
            "127.0.0.1": (1, True, ProbeProfile.AUDIT, False),
            "127.0.0.2": (4, False, ProbeProfile.SAFE, True),
        }
        assert any("deep=True" in note for note in first_report.notes)
        assert any("deep=False" in note for note in second.notes)

    asyncio.run(run())


@pytest.mark.parametrize(
    ("fmt", "suffix"),
    [
        ("json", ".json"),
        ("sarif", ".sarif"),
        ("html", ".html"),
        ("csv", ".csv"),
        ("markdown", ".md"),
        ("stix", ".stix.json"),
        ("misp", ".misp.json"),
    ],
)
def test_auditor_exports_selected_format(tmp_path, fmt, suffix):
    report = AuditReport(
        target="127.0.0.1",
        resolved_ip="127.0.0.1",
        score=0,
        threat_level="Inconclusive",
        category_hits={},
    )
    with patch("honeypot_auditor.engine._audit_host", new=AsyncMock(return_value=report)):
        Auditor("127.0.0.1", output=str(tmp_path / "report.json"), output_format=fmt).run()
    assert (tmp_path / f"report{suffix}").read_text(encoding="utf-8").strip()
