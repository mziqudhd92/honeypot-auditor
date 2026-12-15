"""Programmatic audit engine (Python SDK)."""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from honeypot_auditor.analyzer import build_report, has_ungated_corroboration
from honeypot_auditor.config import (
    DEFAULT_PORT_PRESET,
    DEFAULT_TIMEOUT_SECONDS,
    PROTOCOL_STRATEGIES,
    expand_scan_targets,
    is_private_or_loopback,
    parse_port_numbers,
    parse_port_overrides,
    probe_port_map,
)
from honeypot_auditor.models import AuditReport, Indicator
from honeypot_auditor.plugins.intel import run_intel_provider, validate_intel_provider_name
from honeypot_auditor.probes import PROBE_BY_PROTOCOL
from honeypot_auditor.probes.deep import run_deep_probes
from honeypot_auditor.probes.history_intel import shodan_history_indicators
from honeypot_auditor.probes.recon import nmap_scan, shodan_lookup
from honeypot_auditor.reporters.export_report import export_report
from honeypot_auditor.reporters.json_export import export_nmap_exclude
from honeypot_auditor.settings import ProbeProfile, Settings, bind_audit_settings, get_settings
from honeypot_auditor.signatures.evaluate import evaluate_signatures
from honeypot_auditor.transport import get_transport_manager

if TYPE_CHECKING:
    from rich.progress import Progress, TaskID


@dataclass
class Auditor:
    target: str
    preset: str = DEFAULT_PORT_PRESET
    port_overrides: str = ""
    extra_ports: list[str] = field(default_factory=list)
    timeout: float = DEFAULT_TIMEOUT_SECONDS
    deep: bool = False
    profile: ProbeProfile = ProbeProfile.AUDIT
    safe_mode: bool = False
    proxy: str = ""
    proxy_allow_local_dns: bool = False
    confirm_authorized: bool = False
    output: str = ""
    output_nmap_exclude: str = ""
    output_format: str = "json"
    shodan_history: bool = False
    shodan_key: str = ""
    intel_providers: list[str] = field(default_factory=list)
    intel_keys: dict[str, str] = field(default_factory=dict, repr=False)

    def _settings(self) -> Settings:
        return Settings(
            timeout_seconds=float(self.timeout),
            deep=bool(self.deep) and not self.safe_mode,
            profile=ProbeProfile.SAFE if self.safe_mode else self.profile,
            safe_mode=self.safe_mode,
            proxy_url=self.proxy,
            proxy_allow_local_dns=bool(self.proxy_allow_local_dns),
            output_format=self.output_format,
        )

    def _refuse_hostname_proxy_dns_leak(self) -> None:
        """Match CLI: refuse hostname targets with proxy before local DNS resolve."""
        proxy_raw = (self.proxy or "").strip() or (
            os.environ.get("HONEYPOT_AUDITOR_PROXY") or ""
        ).strip()
        if not proxy_raw or self.proxy_allow_local_dns:
            return
        raw_target = (self.target or "").strip()
        if not raw_target or "/" in raw_target:
            return
        try:
            ipaddress.ip_address(raw_target)
        except ValueError as exc:
            raise ValueError(
                "Refusing hostname target with proxy without proxy_allow_local_dns "
                "(local DNS leak). Pass a numeric IP or proxy_allow_local_dns=True."
            ) from exc

    def _resolve_shodan_key(self) -> str:
        """Match CLI resolution: explicit key, else SHODAN_API_KEY, else intel_keys/env."""
        if (self.shodan_key or "").strip():
            return self.shodan_key.strip()
        env = (os.environ.get("SHODAN_API_KEY") or "").strip()
        if env:
            return env
        intel_env = (os.environ.get("HONEYPOT_AUDITOR_INTEL_SHODAN_KEY") or "").strip()
        if intel_env:
            return intel_env
        return (self.intel_keys.get("shodan") or "").strip()

    def _args_namespace(self) -> argparse.Namespace:
        return argparse.Namespace(
            target=self.target,
            preset=self.preset,
            ports=self.port_overrides,
            extra_ports=self.extra_ports,
            timeout=self.timeout,
            deep=bool(self.deep) and not self.safe_mode,
            with_nmap=False,
            shodan_key=self._resolve_shodan_key(),
            shodan_history=bool(self.shodan_history),
            intel_provider=list(self.intel_providers),
            intel_key=[f"{name}={key}" for name, key in self.intel_keys.items()],
            confirm_authorized=self.confirm_authorized,
            output=self.output,
            scan_concurrency=8,
            safe_mode=self.safe_mode,
            profile=self.profile.value,
            format=self.output_format,
            proxy=self.proxy,
            proxy_allow_local_dns=bool(self.proxy_allow_local_dns),
        )

    def _normalize_preset_alias(self) -> None:
        """Map SDK/CLI workflow aliases before port resolution.

        ``deception-audit`` is both + deep (unless safe_mode), not a separate port map.
        """
        if self.preset != "deception-audit":
            return
        self.preset = DEFAULT_PORT_PRESET
        if not self.safe_mode:
            self.deep = True

    async def run_async(self) -> AuditReport:
        self._normalize_preset_alias()
        self._refuse_hostname_proxy_dns_leak()
        options = self._settings()
        caps = options.capabilities
        _, hosts = expand_scan_targets(self.target)
        ip = hosts[0]
        if not is_private_or_loopback(ip) and self.confirm_authorized is not True:
            raise PermissionError("Public target requires confirm_authorized=True")
        extra = _flatten_extra_ports(self.extra_ports)
        ports = probe_port_map(self.preset, parse_port_overrides(self.port_overrides), extra)
        args = self._args_namespace()
        with bind_audit_settings(options):
            report = await _audit_host(
                ip,
                args,
                ports,
                include_shodan=True,
                capabilities=caps.as_dict(),
                capability_warnings=caps.warnings,
            )
        if self.output:
            export_report(report, self.output, self.output_format or "json")
        if self.output_nmap_exclude and report.score >= 60:
            export_nmap_exclude(report.resolved_ip, self.output_nmap_exclude)
        return report

    def run(self) -> AuditReport:
        return asyncio.run(self.run_async())


def _flatten_extra_ports(raw: list[str]) -> list[int]:
    extra: list[int] = []
    for spec in raw:
        extra.extend(parse_port_numbers(spec))
    return extra


def _stamp_port(indicators: list[Indicator], proto: str, port: int) -> list[Indicator]:
    label = f"{proto}:{port}"
    for ind in indicators:
        current = ind.protocol or proto
        if ":" not in current:
            ind.protocol = f"{current}:{port}" if current else label
        elif current == proto:
            ind.protocol = label
    return indicators


def _constant_indicators(indicators: list[Indicator]) -> Callable[[], list[Indicator]]:
    def result() -> list[Indicator]:
        return indicators

    return result


def _port_probe_job(
    probe: Callable[[str, int], list[Indicator]],
    host: str,
    port: int,
    protocol: str,
) -> Callable[[], list[Indicator]]:
    def run() -> list[Indicator]:
        return _stamp_port(probe(host, port), protocol, port)

    return run


def _port_note(ports: dict[str, list[int]]) -> str:
    bits = []
    for proto in PROTOCOL_STRATEGIES:
        nums = ports.get(proto) or []
        if nums:
            bits.append(f"{proto}:{','.join(str(n) for n in nums)}")
    return " ".join(bits)


def _job_timeout_seconds(name: str) -> float:
    """Per-job budget. Deep runs many probes; give it a dedicated ceiling.

    Non-deep jobs need headroom over a single ``tcp_transact`` (connect + full
    recv timeout); otherwise silent-accept / tarpit faces race the outer budget.
    Job names are ``proto`` or ``proto:port`` (e.g. ``socks:1080``).
    """
    base = max(5.0, float(get_settings().timeout_seconds))
    proto = (name or "").split(":", 1)[0]
    if proto == "deep":
        return max(90.0, base * 4.0, float(get_settings().deep_timeout_seconds))
    # SOCKS may open several reconnect sessions (auth pairs + CONNECT + SOCKS4).
    if proto == "socks":
        return max(22.0, base * 4.0 + 2.0)
    return base * 2.0 + 2.0


def _format_job_error(exc: BaseException, *, timeout: float) -> str:
    if isinstance(exc, TimeoutError):
        return f"timed out after {timeout:.0f}s"
    msg = str(exc).strip()
    name = type(exc).__name__
    return f"{name}: {msg}" if msg else name


async def _run_named(
    name: str,
    fn: Callable[[], list[Indicator]],
    progress: Progress | None,
    task_id: TaskID | None,
) -> list[Indicator]:
    mgr = get_transport_manager()
    timeout = _job_timeout_seconds(name)
    try:
        result = await mgr.run_sync(fn, timeout=timeout)
        return result if isinstance(result, list) else []
    except Exception as exc:
        detail = _format_job_error(exc, timeout=timeout)
        return [
            Indicator(
                id=f"{name}.error",
                title=f"{name} probe error",
                category="static_signature",
                skipped=True,
                skip_reason=detail,
                error=detail,
                protocol=name,
                detail=detail,
            )
        ]
    finally:
        if progress is not None and task_id is not None:
            progress.update(task_id, advance=1, description=f"Finished {name}")


def _build_notes(
    args: argparse.Namespace,
    *,
    subnet: bool,
    public_target: bool,
    ports: dict[str, list[int]] | None = None,
) -> list[str]:
    options = get_settings()
    deep = options.deep
    safe = options.safe_mode
    notes = [
        f"preset={args.preset} timeout={args.timeout}s deep={deep}",
        "Closed ports are skipped and do not raise the score.",
    ]
    if safe:
        notes.append("Safe mode: handshake-only probes (no deep shell/path/auth attempts).")
    if options.passive_first_confirm and safe:
        notes.append("--passive-first-confirm: active verify after passive skip (safe-mode only).")
    if args.extra_ports:
        notes.append("-p/--port selects only the listed ports (preset not applied)")
    elif getattr(args, "ports", ""):
        notes.append(
            "--ports remaps protocol ports inside the preset; "
            "use -p/--port to scan only selected TCP ports"
        )
    if ports:
        notes.append(f"ports {_port_note(ports)}")
    if public_target and args.confirm_authorized:
        notes.append("Public target: operator asserted authorization via --confirm-authorized.")
    if not args.with_nmap:
        notes.append("Nmap omitted by default; pass --with-nmap / -n for -sV/NSE tells.")
    providers = list(dict.fromkeys(getattr(args, "intel_provider", []) or []))
    if providers:
        notes.append(f"Opt-in passive intelligence providers: {', '.join(providers)}")
    if deep:
        notes.append("Deep mode: co-tenancy requires corroboration from another emulator tell.")
    if subnet:
        notes.append(
            f"Subnet scan: {args.scan_concurrency} concurrent host(s); Shodan skipped per-host."
        )
    return notes


_PASSIVE_HIGH_IDS = frozenset(
    {
        "shodan.honeyscore",
        "shodan.tags",
        "shodan.open_ports",
        "shodan.buffet",
        # Opt-in --shodan-history entropy tell (high fidelity when triggered).
        "shodan.sudden_buffet",
    }
)


def _passive_score_high(indicators: list[Indicator]) -> bool:
    open_protocols = 0
    for ind in indicators:
        if ind.id in _PASSIVE_HIGH_IDS and ind.triggered:
            return True
    for ind in indicators:
        if ind.protocol and ind.triggered and not ind.skipped:
            open_protocols += 1
    return open_protocols >= 8


def _parse_intel_keys(values: list[str]) -> dict[str, str]:
    keys: dict[str, str] = {}
    for value in values:
        name, separator, key = value.partition("=")
        if not separator or not key:
            raise ValueError("--intel-key expects NAME=KEY")
        keys[validate_intel_provider_name(name)] = key
    return keys


def _intel_env_name(provider: str) -> str:
    return "HONEYPOT_AUDITOR_INTEL_" + re.sub(r"[^A-Z0-9]", "_", provider.upper()) + "_KEY"


def _intel_key(provider: str, keys: dict[str, str]) -> str:
    """Resolve a provider key: environment wins over --intel-key."""
    env_val = os.environ.get(_intel_env_name(provider), "")
    if env_val:
        return env_val
    return keys.get(provider, "")


def _resolve_shodan_key(args: argparse.Namespace, intel_keys: dict[str, str]) -> str:
    """CLI --shodan-key / SHODAN_API_KEY, else HONEYPOT_AUDITOR_INTEL_SHODAN_KEY / --intel-key."""
    return (getattr(args, "shodan_key", "") or "").strip() or _intel_key("shodan", intel_keys)


def _shodan_requested(args: argparse.Namespace, intel_keys: dict[str, str]) -> bool:
    """Shodan is opt-in: only run when a key is present or --intel-provider shodan."""
    providers = getattr(args, "intel_provider", []) or []
    if "shodan" in providers:
        return True
    return bool(_resolve_shodan_key(args, intel_keys))


def _probe_jobs(
    ip: str,
    ports: dict[str, list[int]],
    args: argparse.Namespace,
    *,
    include_shodan: bool,
) -> tuple[list[tuple[str, Callable[[], list[Indicator]]]], bool]:
    jobs: list[tuple[str, Callable[[], list[Indicator]]]] = []
    passive_inds: list[Indicator] = []
    intel_keys = _parse_intel_keys(getattr(args, "intel_key", []) or [])
    providers = list(dict.fromkeys(getattr(args, "intel_provider", []) or []))

    # Named intel providers are independent of Shodan / address-family gating.
    for provider in providers:
        if provider == "shodan":
            continue
        provider_inds = run_intel_provider(
            provider,
            ip,
            _intel_key(provider, intel_keys) or None,
        )
        passive_inds.extend(provider_inds)
        jobs.append((f"intel:{provider}", _constant_indicators(provider_inds)))

    want_history = bool(getattr(args, "shodan_history", False))
    want_shodan = include_shodan and _shodan_requested(args, intel_keys)
    # --shodan-history must never be a silent no-op: always schedule history (skip if no key).
    if want_shodan or want_history:
        shodan_key = _resolve_shodan_key(args, intel_keys)
        shodan_inds: list[Indicator] = []
        if want_shodan:
            shodan_inds.extend(shodan_lookup(ip, shodan_key or None))
        if want_history:
            shodan_inds.extend(shodan_history_indicators(ip, shodan_key or None))
        passive_inds.extend(shodan_inds)
        jobs.append(("shodan", _constant_indicators(shodan_inds)))

    options = get_settings()
    skip_active = options.osint_only or (
        options.passive_first and _passive_score_high(passive_inds)
    )
    if skip_active and not options.passive_first_confirm:
        return jobs, False

    safe = options.safe_mode or skip_active
    if args.with_nmap and not safe:
        jobs.append(("nmap", lambda: nmap_scan(ip, ports)))
    for proto, fn in PROBE_BY_PROTOCOL.items():
        for port in ports.get(proto, []):
            jobs.append((f"{proto}:{port}", _port_probe_job(fn, ip, port, proto)))
    if (options.deep or bool(getattr(args, "deep", False))) and not safe:
        # Run after the basic jobs so deep probes receive their corroboration state.
        jobs.append(("deep", lambda: []))
    return jobs, skip_active


async def _audit_host(
    ip: str,
    args: argparse.Namespace,
    ports: dict[str, list[int]],
    *,
    include_shodan: bool,
    progress: Progress | None = None,
    capabilities: dict | None = None,
    capability_warnings: list | None = None,
    target: str | None = None,
) -> AuditReport:
    options = get_settings()
    safe = options.safe_mode or bool(getattr(args, "safe_mode", False))
    options = replace(
        options,
        safe_mode=safe,
        deep=(options.deep or bool(getattr(args, "deep", False))) and not safe,
        profile=ProbeProfile.SAFE if safe else options.profile,
        proxy_url=str(getattr(args, "proxy", "") or options.proxy_url),
        proxy_allow_local_dns=bool(
            getattr(args, "proxy_allow_local_dns", options.proxy_allow_local_dns)
        ),
    )
    started = datetime.now(UTC).isoformat()
    with bind_audit_settings(options):
        jobs, safe_verify = _probe_jobs(ip, ports, args, include_shodan=include_shodan)
    if safe_verify:
        options = replace(options, safe_mode=True, deep=False, profile=ProbeProfile.SAFE)
    with bind_audit_settings(options):
        return await _audit_plan(
            ip,
            args,
            ports,
            jobs,
            progress=progress,
            capabilities=capabilities,
            capability_warnings=capability_warnings,
            target=target,
            started=started,
        )


async def _audit_plan(
    ip: str,
    args: argparse.Namespace,
    ports: dict[str, list[int]],
    jobs: list[tuple[str, Callable[[], list[Indicator]]]],
    *,
    progress: Progress | None,
    capabilities: dict | None,
    capability_warnings: list | None,
    target: str | None,
    started: str,
) -> AuditReport:
    task_id = progress.add_task("Auditing target…", total=len(jobs)) if progress else None
    notes = _build_notes(
        args, subnet=False, public_target=not is_private_or_loopback(ip), ports=ports
    )

    # Run non-deep jobs first so deep probes can receive real corroboration state.
    deep_requested = any(name == "deep" for name, _ in jobs)
    jobs = [(name, fn) for name, fn in jobs if name != "deep"]

    indicators: list[Indicator] = []
    if progress is not None and task_id is not None:
        batches = await asyncio.gather(
            *[_run_named(name, fn, progress, task_id) for name, fn in jobs]
        )
        for batch in batches:
            indicators.extend(batch)
    else:
        for name, fn in jobs:
            indicators.extend(await _run_named(name, fn, None, None))

    if deep_requested:
        corr = has_ungated_corroboration(indicators)
        deep_batch = await _run_named(
            "deep", lambda: run_deep_probes(ip, ports, corroboration=corr), progress, task_id
        )
        indicators.extend(deep_batch)

    indicators.extend(evaluate_signatures(indicators))
    finished = datetime.now(UTC).isoformat()
    options = get_settings()
    return build_report(
        target=target or ip,
        resolved_ip=ip,
        ports=ports,
        indicators=indicators,
        notes=notes,
        started_at=started,
        finished_at=finished,
        deep=options.deep,
        safe_mode=options.safe_mode,
        capabilities=capabilities,
        capability_warnings=capability_warnings,
    )
