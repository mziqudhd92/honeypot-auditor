"""Runtime configuration scoped to an audit and its workers."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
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


# Defaults for low-level probe calls made outside an audit.
settings = Settings()
_audit_settings: ContextVar[Settings | None] = ContextVar("audit_settings", default=None)


def get_settings() -> Settings:
    return _audit_settings.get() or settings


def effective_safe_mode() -> bool:
    return get_settings().safe_mode


def effective_proxy_url() -> str:
    return get_settings().proxy_url


def effective_proxy_allow_local_dns() -> bool:
    return get_settings().proxy_allow_local_dns


@contextmanager
def bind_audit_settings(
    options: Settings | None = None,
    *,
    safe_mode: bool | None = None,
    proxy_url: str | None = None,
    proxy_allow_local_dns: bool | None = None,
) -> Iterator[None]:
    """Bind a configuration snapshot for this task and its worker context."""
    base = options or get_settings()
    token = _audit_settings.set(
        replace(
            base,
            safe_mode=base.safe_mode if safe_mode is None else safe_mode,
            proxy_url=base.proxy_url if proxy_url is None else proxy_url,
            proxy_allow_local_dns=(
                base.proxy_allow_local_dns
                if proxy_allow_local_dns is None
                else proxy_allow_local_dns
            ),
        )
    )
    try:
        yield
    finally:
        _audit_settings.reset(token)
