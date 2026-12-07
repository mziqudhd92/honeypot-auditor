"""CLI entry point and async probe orchestration."""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import os
import re
import socket
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from honeypot_auditor import __version__
from honeypot_auditor.analyzer import build_report
from honeypot_auditor.banner import TAGLINE, print_cli_header
from honeypot_auditor.capabilities import probe_capabilities
from honeypot_auditor.config import (
    DEFAULT_PORT_PRESET,
    DEFAULT_SCAN_CONCURRENCY,
    DEFAULT_TIMEOUT_SECONDS,
    PORT_PRESET_CHOICES,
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
from honeypot_auditor.reporters.console import render, render_subnet_summary
from honeypot_auditor.reporters.json_export import export, export_nmap_exclude, export_subnet
from honeypot_auditor.reporters.sarif import export_sarif, export_sarif_many
from honeypot_auditor.settings import ProbeProfile, bind_audit_settings, settings
from honeypot_auditor.signatures.evaluate import evaluate_signatures

if TYPE_CHECKING:
    from rich.console import Console
    from rich.progress import Progress, TaskID
from honeypot_auditor.transport import _apply_jitter, get_transport_manager

try:
    from rich_argparse import RichHelpFormatter as HelpFormatter
except ImportError:  # pragma: no cover - dependency should always be installed
    HelpFormatter = argparse.HelpFormatter  # type: ignore[misc,assignment]
BANNER = (
    "Multi-protocol decoy fingerprinter for authorized lab and CTI use. "
    "Probes are banner/state checks (no exploits, no SMTP DATA, cleanup of probe artifacts)."
)

CLI_EPILOG = """
examples:
  honeypot-auditor --target 127.0.0.1 --format html        # report.html / .csv / .md too
  honeypot-auditor --target 127.0.0.1 --format json
  honeypot-auditor --target 203.0.113.10 --confirm-authorized --deep
  honeypot-auditor --target 35.171.9.193 -p 22 --confirm-authorized -n
  honeypot-auditor --target 192.168.1.0/24 --scan-concurrency 16

subcommands:
  wizard               interactive step-by-step audit (saves to local SQLite)
  serve [--port N]     local web UI on 127.0.0.1 only (XP.css, saves to SQLite)
  check-sig PATH       validate a declarative signature pack offline

help:
  -h, --help, /help    show this message and exit (H-AUDITOR figlet header)
"""


def _normalize_argv(argv: list[str] | None) -> list[str]:
    raw = list(argv) if argv is not None else sys.argv[1:]
    out: list[str] = []
    for arg in raw:
        if arg in ("/help", "/?"):
            out.append("--help")
        else:
            out.append(arg)
    return out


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


def _wants_help(argv: list[str]) -> bool:
    return any(arg in ("-h", "--help") for arg in argv)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="honeypot-auditor",
        description=BANNER,
        formatter_class=HelpFormatter,
        epilog=CLI_EPILOG,
        add_help=True,
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument(
        "--target",
        required=True,
        help="IP, hostname, or IPv4 CIDR (max /24, e.g. 192.168.1.0/24)",
    )
    p.add_argument(
        "--shodan-key",
        default=os.environ.get("SHODAN_API_KEY", ""),
        help=(
            "Enable Shodan OSINT with this API key (or set SHODAN_API_KEY). "
            "Shodan is not queried unless a key is set or --intel-provider shodan is used"
        ),
    )
    p.add_argument(
        "--intel-provider",
        action="append",
        default=[],
        type=validate_intel_provider_name,
        metavar="NAME",
        help="Run a named passive-intel plugin (explicit opt-in; repeatable)",
    )
    p.add_argument(
        "--intel-key",
        action="append",
        default=[],
        metavar="NAME=KEY",
        help=(
            "Lab-only provider API key (argv is visible in process lists). "
            "Prefer HONEYPOT_AUDITOR_INTEL_<NAME>_KEY; env wins when both are set"
        ),
    )
    p.add_argument("--output", default="", help="Report path (default: honeypot-audit-<ip>.json)")
    p.add_argument(
        "--preset",
        default=DEFAULT_PORT_PRESET,
        choices=[*PORT_PRESET_CHOICES, "deception-audit"],
        help="Port map: both=IANA+lab (default), deception-audit=both+deep QA",
    )
    p.add_argument(
        "-p",
        "--port",
        action="append",
        default=[],
        metavar="PORT",
        dest="extra_ports",
        help="Only these TCP ports (nmap-style; repeatable or 22,2222). 22->ssh, 80->http; unknown numbers probed as SSH. Omit to use --preset",
    )
    p.add_argument(
        "--ports",
        default="",
        help="Remap protocol ports inside the preset (e.g. ssh=2222,http=8081). "
        "Does not limit which protocols are scanned — use -p/--port for that",
    )
    p.add_argument(
        "--confirm-authorized",
        action="store_true",
        help="Required when any scanned IP is public (single host or subnet)",
    )
    p.add_argument(
        "-n",
        "--with-nmap",
        action="store_true",
        help="Run Nmap -sV / NSE phase (slow; off by default)",
    )
    p.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Print strategy breakdown, per-protocol matrix, indicator table, why-this-score, and run notes",
    )
    p.add_argument(
        "--deep",
        action="store_true",
        help="Run advanced probes: shell semantics, OS coherence, HASSH/TCP stack, FSM fuzz, co-tenancy, latency under load",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Socket timeout in seconds (default {DEFAULT_TIMEOUT_SECONDS})",
    )
    p.add_argument(
        "--scan-concurrency",
        type=int,
        default=DEFAULT_SCAN_CONCURRENCY,
        help=f"Parallel hosts when scanning a CIDR subnet (default {DEFAULT_SCAN_CONCURRENCY})",
    )
    p.add_argument(
        "--safe-mode",
        action="store_true",
        help="Handshake-only probes; disables --deep shell/path/auth attempts",
    )
    p.add_argument(
        "--profile",
        choices=[p.value for p in ProbeProfile],
        default=ProbeProfile.AUDIT.value,
        help="Probe profile: audit (default), blend (browser mimesis), safe",
    )
    p.add_argument(
        "--proxy",
        default=os.environ.get("HONEYPOT_AUDITOR_PROXY", ""),
        help="SOCKS5 proxy URL (prefer socks5h:// for remote DNS)",
    )
    p.add_argument(
        "--proxy-allow-local-dns",
        action="store_true",
        help="Allow socks5:// with hostname targets (may leak DNS)",
    )
    p.add_argument(
        "--output-nmap-exclude",
        default="",
        help="Append IP to this file when Honeyscore >= 60",
    )
    p.add_argument(
        "--passive-first",
        action="store_true",
        help="Run Shodan OSINT before active probes; skip active when passive score high",
    )
    p.add_argument(
        "--osint-only",
        action="store_true",
        help="Shodan OSINT only — no TCP probes (alias strict passive mode)",
    )
    p.add_argument(
        "--passive-first-confirm",
        action="store_true",
        help="After high passive score (or with --osint-only), run --safe-mode active verify",
    )
    p.add_argument(
        "--dual-stack",
        action="store_true",
        help="Resolve A+AAAA and compare IPv4 vs IPv6 probe results",
    )
    p.add_argument(
        "--jitter",
        type=float,
        default=0.0,
        metavar="FRACTION",
        help="Random delay up to FRACTION * timeout before each probe (e.g. 0.3)",
    )
    p.add_argument(
        "--jitter-ms",
        default="",
        metavar="MIN-MAX",
        help="Random delay range in ms before each probe (e.g. 50-500)",
    )
    p.add_argument(
        "--max-concurrent",
        type=int,
        default=32,
        help="Max concurrent socket probes (default 32)",
    )
    p.add_argument(
        "--seed",
        type=int,
        default=None,
        help="RNG seed for blend profile TLS/UA rotation",
    )
    p.add_argument(
        "--shodan-history",
        action="store_true",
        help="Opt-in: fetch capped Shodan host history for sudden_buffet entropy scoring",
    )
    p.add_argument(
        "--format",
        choices=("json", "sarif", "html", "csv", "markdown", "stix", "misp"),
        default="json",
        help="Primary report format (default json; stix/misp write CTI file exports)",
    )
    p.add_argument(
        "--signature-pack",
        default="core",
        choices=("core", "community"),
        help="Declarative signature pack (community requires pyyaml)",
    )
    return p


def run_check_sig(argv: list[str]) -> int:
    """Validate a signature pack file offline."""
    if not argv or argv[0] in ("-h", "--help"):
        print("usage: honeypot-auditor check-sig PATH [PATH ...]")
        return 0 if argv and argv[0] in ("-h", "--help") else 2
    import json

    from honeypot_auditor.signatures.loader import load_signature_file, validate_signature_doc

    ok = True
    for path_str in argv:
        path = Path(path_str)
        if not path.is_file():
            print(f"error: {path}: not found", file=sys.stderr)
            ok = False
            continue
        try:
            if path.suffix == ".json":
                doc = json.loads(path.read_text(encoding="utf-8"))
                errors = validate_signature_doc(doc)
                if errors:
                    print(f"FAIL {path}:")
                    for err in errors:
                        print(f"  - {err}")
                    ok = False
                else:
                    print(f"OK {path}")
            else:
                pack = load_signature_file(path)
                print(f"OK {path} ({len(pack.rules)} rules)")
        except Exception as exc:
            print(f"FAIL {path}: {exc}", file=sys.stderr)
            ok = False
    return 0 if ok else 1


def _job_timeout_seconds(name: str) -> float:
    """Per-job budget. Deep runs many probes; give it a dedicated ceiling.

    Non-deep jobs need headroom over a single ``tcp_transact`` (connect + full
    recv timeout); otherwise silent-accept / tarpit faces race the outer budget.
    Job names are ``proto`` or ``proto:port`` (e.g. ``socks:1080``).
    """
    base = max(5.0, float(settings.timeout_seconds))
    proto = (name or "").split(":", 1)[0]
    if proto == "deep":
        return max(90.0, base * 4.0, float(settings.deep_timeout_seconds))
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
    _apply_jitter()
    mgr = get_transport_manager()
    timeout = _job_timeout_seconds(name)
    try:
        result = await mgr.run_sync(fn, timeout=timeout, jitter=False)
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


def _apply_passive_confirm(args: argparse.Namespace) -> None:
    """Engage safe-mode active verify; keep args and settings aligned."""
    args.safe_mode = True
    args.deep = False
    settings.safe_mode = True
    settings.deep = False
    settings.profile = ProbeProfile.SAFE


def _build_notes(
    args: argparse.Namespace,
    *,
    subnet: bool,
    public_target: bool,
    ports: dict[str, list[int]] | None = None,
) -> list[str]:
    deep = bool(settings.deep)
    safe = bool(settings.safe_mode)
    notes = [
        f"preset={args.preset} timeout={args.timeout}s deep={deep}",
        "Closed ports are skipped and do not raise the score.",
    ]
    if safe:
        notes.append("Safe mode: handshake-only probes (no deep shell/path/auth attempts).")
    if getattr(args, "passive_first_confirm", False) and safe:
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


def _resolve_dual_stack(target: str) -> tuple[list[str], list[str]]:
    ipv4: list[str] = []
    ipv6: list[str] = []
    try:
        for info in socket.getaddrinfo(target, None, socket.AF_INET):
            ipv4.append(str(info[4][0]))
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(target, None, socket.AF_INET6):
            ipv6.append(str(info[4][0]))
    except OSError:
        pass
    return list(dict.fromkeys(ipv4)), list(dict.fromkeys(ipv6))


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


def _warn_intel_argv_keys(args: argparse.Namespace) -> None:
    raw = getattr(args, "intel_key", []) or []
    if not raw:
        return
    import sys

    print(
        "warning: --intel-key places secrets in argv/process lists; "
        "prefer HONEYPOT_AUDITOR_INTEL_<NAME>_KEY (env overrides CLI when both are set)",
        file=sys.stderr,
    )


def _probe_jobs(
    ip: str,
    ports: dict[str, list[int]],
    args: argparse.Namespace,
    *,
    include_shodan: bool,
) -> list[tuple[str, Callable[[], list[Indicator]]]]:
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

    confirm = settings.passive_first_confirm
    skip_active = False
    if settings.osint_only:
        skip_active = True
    elif (
        settings.passive_first and (passive_inds or providers) and _passive_score_high(passive_inds)
    ):
        skip_active = True
    if skip_active and not confirm:
        return jobs
    if skip_active and confirm:
        _apply_passive_confirm(args)
    if args.with_nmap and not settings.osint_only and not settings.safe_mode:
        jobs.append(("nmap", lambda: nmap_scan(ip, ports)))
    for proto, fn in PROBE_BY_PROTOCOL.items():
        for port in ports.get(proto, []):
            jobs.append((f"{proto}:{port}", _port_probe_job(fn, ip, port, proto)))
    if (settings.deep or bool(getattr(args, "deep", False))) and not settings.safe_mode:
        # Placeholder only — `_audit_host` runs `run_deep_probes(..., corroboration=)`
        # after non-deep jobs so gated tells see real ungated hits.
        jobs.append(("deep", lambda: []))
    return jobs


def _parse_jitter_ms(raw: str) -> tuple[int, int] | None:
    if not raw:
        return None
    parts = raw.split("-")
    if len(parts) != 2:
        raise ValueError("--jitter-ms expects MIN-MAX (e.g. 50-500)")
    return int(parts[0]), int(parts[1])


def _normalize_preset_alias(args: argparse.Namespace) -> None:
    """Map CLI-only aliases before port resolution.

    ``deception-audit`` is a workflow preset (both + deep), not a separate port map.
    """
    if getattr(args, "preset", "") == "deception-audit":
        args.preset = DEFAULT_PORT_PRESET
        if not bool(getattr(args, "safe_mode", False)):
            args.deep = True


def _apply_cli_settings(args: argparse.Namespace) -> None:
    settings.timeout_seconds = float(args.timeout)
    safe = bool(getattr(args, "safe_mode", False))
    _normalize_preset_alias(args)
    settings.deep = bool(args.deep) and not safe
    settings.safe_mode = safe
    settings.profile = (
        ProbeProfile.SAFE if safe else ProbeProfile(getattr(args, "profile", "audit"))
    )
    settings.proxy_url = getattr(args, "proxy", "") or ""
    settings.proxy_allow_local_dns = bool(getattr(args, "proxy_allow_local_dns", False))
    settings.passive_first = bool(getattr(args, "passive_first", False))
    settings.osint_only = bool(getattr(args, "osint_only", False))
    settings.passive_first_confirm = bool(getattr(args, "passive_first_confirm", False))
    settings.dual_stack = bool(getattr(args, "dual_stack", False))
    settings.max_concurrent = max(1, int(getattr(args, "max_concurrent", 32)))
    settings.seed = getattr(args, "seed", None)
    settings.signature_pack = getattr(args, "signature_pack", "core")
    settings.output_format = getattr(args, "format", "json")
    _parse_intel_keys(getattr(args, "intel_key", []) or [])
    _warn_intel_argv_keys(args)
    # Deep suite runs many probes; keep a floor so --timeout 3 does not kill it at 5s.
    settings.deep_timeout_seconds = max(90.0, float(args.timeout) * 4.0)
    jitter = float(getattr(args, "jitter", 0.0) or 0.0)
    if jitter < 0:
        raise ValueError("--jitter must be >= 0")
    settings.jitter_fraction = jitter
    jitter_ms = getattr(args, "jitter_ms", "") or ""
    if jitter_ms:
        settings.jitter_ms_range = _parse_jitter_ms(jitter_ms)
    caps = probe_capabilities()
    settings.capabilities = caps


_EXPORT_SUFFIXES = (
    ".stix.json",
    ".misp.json",
    ".sarif",
    ".html",
    ".csv",
    ".md",
    ".markdown",
    ".json",
)


def _with_export_suffix(path: str | Path, suffix: str) -> Path:
    """Apply an export suffix without doubling compound endings (e.g. .stix.json)."""
    p = Path(path)
    s = suffix if suffix.startswith(".") else f".{suffix}"
    name = p.name
    if name.endswith(s):
        return p
    for known in _EXPORT_SUFFIXES:
        if name.endswith(known):
            return p.with_name(name[: -len(known)] + s)
    return p.with_name(name + s)


def _export_report(report: AuditReport, out: str, fmt: str) -> Path:
    """Dispatch one finished report to the chosen file format."""
    from honeypot_auditor.reporters.misp_export import export_misp
    from honeypot_auditor.reporters.stix_export import export_stix
    from honeypot_auditor.reporters.text_export import (
        export_csv,
        export_html,
        export_markdown,
    )

    if fmt == "sarif":
        return export_sarif(report, str(_with_export_suffix(out, ".sarif")))
    if fmt == "html":
        return export_html(_report_payload_for(report), str(_with_export_suffix(out, ".html")))
    if fmt == "csv":
        return export_csv(_report_payload_for(report), str(_with_export_suffix(out, ".csv")))
    if fmt == "markdown":
        return export_markdown(_report_payload_for(report), str(_with_export_suffix(out, ".md")))
    if fmt == "stix":
        return export_stix(report, _with_export_suffix(out, ".stix.json"))
    if fmt == "misp":
        return export_misp(report, _with_export_suffix(out, ".misp.json"))
    return export(report, out)


def _report_payload_for(report: AuditReport) -> dict:
    from honeypot_auditor.reporters.json_export import _report_payload

    return _report_payload(report)


def _write_report(report: AuditReport, args: argparse.Namespace, ip: str, console: Console) -> Path:
    out = args.output or f"honeypot-audit-{ip.replace(':', '_')}.json"
    dest = _export_report(report, out, args.format)
    nmap_exclude = getattr(args, "output_nmap_exclude", "")
    if nmap_exclude and report.score >= 60:
        export_nmap_exclude(report.resolved_ip, nmap_exclude)
    if args.verbose:
        console.print(f"[dim]Report written to {dest}[/dim]")
    return dest


async def _audit_dual_stack(
    target: str,
    args: argparse.Namespace,
    ports: dict[str, list[int]],
    *,
    capabilities: dict | None = None,
    capability_warnings: list | None = None,
    ipv4_addrs: list[str] | None = None,
    ipv6_addrs: list[str] | None = None,
) -> AuditReport:
    if ipv4_addrs is None or ipv6_addrs is None:
        resolved_v4, resolved_v6 = _resolve_dual_stack(target)
        ipv4_addrs = resolved_v4 if ipv4_addrs is None else ipv4_addrs
        ipv6_addrs = resolved_v6 if ipv6_addrs is None else ipv6_addrs
    v4 = ipv4_addrs[0] if ipv4_addrs else ""
    v6 = ipv6_addrs[0] if ipv6_addrs else ""
    if not v4 and not v6:
        raise ValueError(f"could not resolve A/AAAA for {target!r}")
    reports: dict[str, AuditReport] = {}
    if v4:
        reports["ipv4"] = await _audit_host(
            v4,
            args,
            ports,
            include_shodan=True,
            capabilities=capabilities,
            capability_warnings=capability_warnings,
        )
    if v6:
        reports["ipv6"] = await _audit_host(
            v6,
            args,
            ports,
            include_shodan=False,
            capabilities=capabilities,
            capability_warnings=capability_warnings,
        )
    primary = reports.get("ipv4") or reports.get("ipv6")
    if primary is None:
        raise RuntimeError("dual-stack audit produced no address-family report")
    dual: dict = {}
    for key, rep in reports.items():
        dual[key] = {
            "resolved_ip": rep.resolved_ip,
            "score": rep.score,
            "scoped_score": rep.scoped_score,
            "threat_level": rep.threat_level,
            "triggered_count": len(rep.triggered()),
        }
    if len(reports) == 2:
        r4, r6 = reports["ipv4"], reports["ipv6"]
        score_delta = abs(r4.score - r6.score)
        if score_delta >= 30:
            primary = build_report(
                target=target,
                resolved_ip=primary.resolved_ip,
                ports=ports,
                indicators=[
                    *primary.indicators,
                    Indicator(
                        id="info.ip_version_mismatch",
                        title="IPv4 vs IPv6 probe divergence",
                        category="coherence",
                        triggered=True,
                        protocol="info",
                        detail=f"ipv4_score={r4.score} ipv6_score={r6.score} delta={score_delta:.1f}",
                        tell_tier="origin",
                    ),
                ],
                notes=primary.notes,
                started_at=primary.started_at,
                finished_at=primary.finished_at,
                deep=bool(settings.deep),
                capabilities=capabilities,
                capability_warnings=capability_warnings,
            )
    primary.dual_stack = dual
    primary.target = target
    return primary


async def _audit_host(
    ip: str,
    args: argparse.Namespace,
    ports: dict[str, list[int]],
    *,
    include_shodan: bool,
    progress=None,
    task_id=None,
    capabilities: dict | None = None,
    capability_warnings: list | None = None,
    target: str | None = None,
    jobs: list[tuple[str, Callable[[], list[Indicator]]]] | None = None,
) -> AuditReport:
    with bind_audit_settings(
        safe_mode=bool(getattr(args, "safe_mode", settings.safe_mode)),
        proxy_url=str(getattr(args, "proxy", settings.proxy_url) or settings.proxy_url),
        proxy_allow_local_dns=bool(
            getattr(args, "proxy_allow_local_dns", settings.proxy_allow_local_dns)
        ),
    ):
        return await _audit_host_bound(
            ip,
            args,
            ports,
            include_shodan=include_shodan,
            progress=progress,
            task_id=task_id,
            capabilities=capabilities,
            capability_warnings=capability_warnings,
            target=target,
            jobs=jobs,
        )


async def _audit_host_bound(
    ip: str,
    args: argparse.Namespace,
    ports: dict[str, list[int]],
    *,
    include_shodan: bool,
    progress=None,
    task_id=None,
    capabilities: dict | None = None,
    capability_warnings: list | None = None,
    target: str | None = None,
    jobs: list[tuple[str, Callable[[], list[Indicator]]]] | None = None,
) -> AuditReport:
    started = datetime.now(UTC).isoformat()
    # Build jobs first so --passive-first-confirm can align args/settings before notes/report.
    jobs = jobs if jobs is not None else _probe_jobs(ip, ports, args, include_shodan=include_shodan)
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
        from honeypot_auditor.analyzer import has_ungated_corroboration

        corr = has_ungated_corroboration(indicators)
        if progress is not None and task_id is not None:
            deep_batch = await _run_named(
                "deep",
                lambda: run_deep_probes(ip, ports, corroboration=corr),
                progress,
                task_id,
            )
        else:
            deep_batch = await _run_named(
                "deep",
                lambda: run_deep_probes(ip, ports, corroboration=corr),
                None,
                None,
            )
        indicators.extend(deep_batch)

    indicators.extend(evaluate_signatures(indicators))
    finished = datetime.now(UTC).isoformat()
    return build_report(
        target=target or ip,
        resolved_ip=ip,
        ports=ports,
        indicators=indicators,
        notes=notes,
        started_at=started,
        finished_at=finished,
        deep=bool(settings.deep),
        capabilities=capabilities,
        capability_warnings=capability_warnings,
    )


def _subnet_output_path(target: str, output: str) -> str:
    if output:
        return output
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", target)
    return f"honeypot-audit-subnet-{slug}.json"


async def _audit_subnet(
    target: str,
    hosts: list[str],
    args: argparse.Namespace,
    ports: dict[str, list[int]],
    console: Console,
) -> list[AuditReport]:
    from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

    sem = asyncio.Semaphore(max(1, args.scan_concurrency))
    reports: list[AuditReport] = []

    async def _one(ip: str) -> AuditReport:
        async with sem:
            return await _audit_host(ip, args, ports, include_shodan=False)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task_id = progress.add_task(f"Scanning {len(hosts)} host(s)…", total=len(hosts))

        async def _tracked(ip: str) -> AuditReport:
            report = await _one(ip)
            progress.update(task_id, advance=1, description=f"Finished {ip}")
            return report

        reports = await asyncio.gather(*[_tracked(ip) for ip in hosts])
    return list(reports)


async def run_audit(args: argparse.Namespace) -> int:
    from rich.console import Console
    from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

    console = Console()
    print_cli_header(console)
    console.print(f"[dim]{TAGLINE}[/dim]\n")

    # Refuse hostname+proxy before any local DNS resolution (auth or expand).
    proxy_raw = (getattr(args, "proxy", "") or "").strip() or (
        os.environ.get("HONEYPOT_AUDITOR_PROXY") or ""
    ).strip()
    if proxy_raw and not bool(getattr(args, "proxy_allow_local_dns", False)):
        raw_target = (args.target or "").strip()
        if raw_target and "/" not in raw_target:
            try:
                ipaddress.ip_address(raw_target)
            except ValueError:
                console.print(
                    "[red]Refusing hostname target with --proxy without "
                    "--proxy-allow-local-dns (local DNS leak). "
                    "Pass a numeric IP or --proxy-allow-local-dns.[/red]"
                )
                return 2

    try:
        _normalize_preset_alias(args)
        scan_kind, hosts = expand_scan_targets(args.target)
        extra = _flatten_extra_ports(args.extra_ports)
        ports = probe_port_map(args.preset, parse_port_overrides(args.ports), extra)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        return 2

    if args.timeout <= 0:
        console.print("[red]--timeout must be positive[/red]")
        return 2

    if args.scan_concurrency <= 0:
        console.print("[red]--scan-concurrency must be positive[/red]")
        return 2

    public_hosts = [ip for ip in hosts if not is_private_or_loopback(ip)]
    if public_hosts and not args.confirm_authorized:
        if scan_kind == "subnet":
            console.print(
                "[red]Refusing subnet with public addresses without --confirm-authorized. "
                "Probe only networks you own or have explicit permission to test.[/red]"
            )
        else:
            console.print(
                "[red]Refusing public IP without --confirm-authorized. "
                "Probe only systems you own or have explicit permission to test.[/red]"
            )
        return 2

    try:
        _apply_cli_settings(args)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        return 2

    safe = settings.safe_mode
    if safe and args.deep:
        console.print("[yellow]--safe-mode disables --deep shell/path probes[/yellow]")
    caps = settings.capabilities
    cap_dict = caps.as_dict()
    cap_warnings = caps.warnings
    started = datetime.now(UTC).isoformat()
    console.print(f"[dim]ports {_port_note(ports) or '(none)'}[/dim]\n")

    if scan_kind == "host":
        if settings.dual_stack and not re.match(r"^\d+\.\d+\.\d+\.\d+$", args.target):
            ipv4_addrs, ipv6_addrs = _resolve_dual_stack(args.target)
            dual_addrs = list(dict.fromkeys([*ipv4_addrs, *ipv6_addrs]))
            if not dual_addrs:
                console.print(f"[red]could not resolve A/AAAA for {args.target!r}[/red]")
                return 2
            public_dual = [a for a in dual_addrs if not is_private_or_loopback(a)]
            if public_dual and not args.confirm_authorized:
                console.print(
                    "[red]Refusing dual-stack target with public address(es) "
                    f"({', '.join(public_dual[:4])}) without --confirm-authorized. "
                    "Probe only systems you own or have explicit permission to test.[/red]"
                )
                return 2
            report = await _audit_dual_stack(
                args.target,
                args,
                ports,
                capabilities=cap_dict,
                capability_warnings=cap_warnings,
                ipv4_addrs=ipv4_addrs,
                ipv6_addrs=ipv6_addrs,
            )
            render(report, console=console, verbose=args.verbose)
            _write_report(report, args, report.resolved_ip, console)
            return 0

        ip = hosts[0]
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            jobs = _probe_jobs(ip, ports, args, include_shodan=True)
            task_id = progress.add_task("Auditing target…", total=len(jobs))
            report = await _audit_host(
                ip,
                args,
                ports,
                include_shodan=True,
                progress=progress,
                task_id=task_id,
                capabilities=cap_dict,
                capability_warnings=cap_warnings,
                target=args.target,
                jobs=jobs,
            )
        render(report, console=console, verbose=args.verbose)
        _write_report(report, args, ip, console)
        return 0

    reports = await _audit_subnet(args.target, hosts, args, ports, console)
    finished = datetime.now(UTC).isoformat()
    notes = _build_notes(args, subnet=True, public_target=bool(public_hosts), ports=ports)
    render_subnet_summary(args.target, reports, console=console)
    if args.verbose:
        for note in notes:
            console.print(f"[dim]{note}[/dim]")
    out = _subnet_output_path(args.target, args.output)
    if args.format == "sarif":
        dest = export_sarif_many(reports, _with_export_suffix(out, ".sarif"))
    elif args.format == "stix":
        from honeypot_auditor.reporters.stix_export import export_stix_many

        dest = export_stix_many(reports, _with_export_suffix(out, ".stix.json"))
    elif args.format == "misp":
        from honeypot_auditor.reporters.misp_export import export_misp_many

        dest = export_misp_many(reports, _with_export_suffix(out, ".misp.json"))
    elif args.format in ("html", "csv", "markdown"):
        from honeypot_auditor.reporters.json_export import write_owner_only
        from honeypot_auditor.reporters.text_export import (
            build_html_subnet,
            build_markdown_subnet,
            export_csv_subnet,
        )

        payload = {
            "target": args.target,
            "host_count": len(reports),
            "started_at": started,
            "finished_at": finished,
            "notes": notes,
            "hosts": [_report_payload_for(r) for r in reports],
        }
        suffix = {"html": ".html", "csv": ".csv", "markdown": ".md"}[args.format]
        dest = _with_export_suffix(out, suffix)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if args.format == "csv":
            dest = export_csv_subnet(payload, dest)
        else:
            text = (
                build_html_subnet(payload)
                if args.format == "html"
                else build_markdown_subnet(payload)
            )
            write_owner_only(dest, text)
    else:
        dest = export_subnet(
            target=args.target,
            reports=reports,
            path=out,
            notes=notes,
            started_at=started,
            finished_at=finished,
        )
    if args.verbose:
        console.print(f"[dim]{args.format.upper()} written to {dest}[/dim]")
    return 0


def main(argv: list[str] | None = None) -> int:
    # Paramiko Transport threads otherwise dump banner-reset tracebacks to stderr
    # during normal SSH fingerprinting of closed/reset peers.
    from honeypot_auditor.sshutil import configure_paramiko_logging

    configure_paramiko_logging()
    argv = _normalize_argv(argv)
    if argv and argv[0] == "check-sig":
        return run_check_sig(argv[1:])
    if argv and argv[0] == "serve":
        from honeypot_auditor.webserver import run_webserver

        return run_webserver(argv[1:])
    if argv and argv[0] == "wizard":
        from honeypot_auditor.wizard import run_wizard

        return run_wizard()
    parser = build_parser()
    if _wants_help(argv):
        print_cli_header()
        parser.print_help()
        return 0
    args = parser.parse_args(argv)
    try:
        return asyncio.run(run_audit(args))
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
