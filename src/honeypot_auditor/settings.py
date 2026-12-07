"""Runtime settings (set once per CLI invocation).

Per-audit overrides for ``safe_mode`` / proxy ride on :mod:`contextvars` so
concurrent SDK audits cannot race process-global flags mid-probe.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from enum import StrEnum

from honeypot_auditor.capabilities import Capabilities, probe_capabilities


class ProbeProfile(StrEnum):
    AUDIT = "audit"
    BLEND = "blend"
    SAFE = "safe"


@dataclass
class Settings:
    timeout_seconds: float = 3.0
    deep_timeout_seconds: float = 90.0
    deep: bool = False
    profile: ProbeProfile = ProbeProfile.AUDIT
    safe_mode: bool = False
    proxy_url: str = ""
    proxy_allow_local_dns: bool = False
    passive_first: bool = False
    osint_only: bool = False
    passive_first_confirm: bool = False
    dual_stack: bool = False
    jitter_fraction: float = 0.0
    jitter_ms_range: tuple[int, int] | None = None
    max_concurrent: int = 32
    seed: int | None = None
    output_nmap_exclude: str = ""
    signature_pack: str = "core"
    output_format: str = "json"
    capabilities: Capabilities = field(default_factory=probe_capabilities)


settings = Settings()

_ctx_safe_mode: ContextVar[bool | None] = ContextVar("hpa_safe_mode", default=None)
_ctx_proxy_url: ContextVar[str | None] = ContextVar("hpa_proxy_url", default=None)
_ctx_proxy_allow_local_dns: ContextVar[bool | None] = ContextVar(
    "hpa_proxy_allow_local_dns", default=None
)


def effective_safe_mode() -> bool:
    override = _ctx_safe_mode.get()
    return bool(settings.safe_mode if override is None else override)


def effective_proxy_url() -> str:
    override = _ctx_proxy_url.get()
    return settings.proxy_url if override is None else override


def effective_proxy_allow_local_dns() -> bool:
    override = _ctx_proxy_allow_local_dns.get()
    return bool(settings.proxy_allow_local_dns if override is None else override)


@contextmanager
def bind_audit_settings(
    *,
    safe_mode: bool | None = None,
    proxy_url: str | None = None,
    proxy_allow_local_dns: bool | None = None,
) -> Iterator[None]:
    """Bind per-audit safe/proxy settings for the current context (and worker threads)."""
    tokens: list[Token] = []
    if safe_mode is not None:
        tokens.append(_ctx_safe_mode.set(bool(safe_mode)))
    if proxy_url is not None:
        tokens.append(_ctx_proxy_url.set(str(proxy_url)))
    if proxy_allow_local_dns is not None:
        tokens.append(_ctx_proxy_allow_local_dns.set(bool(proxy_allow_local_dns)))
    try:
        yield
    finally:
        # Reset in reverse bind order; vars are known.
        if proxy_allow_local_dns is not None:
            _ctx_proxy_allow_local_dns.reset(tokens.pop())
        if proxy_url is not None:
            _ctx_proxy_url.reset(tokens.pop())
        if safe_mode is not None:
            _ctx_safe_mode.reset(tokens.pop())
