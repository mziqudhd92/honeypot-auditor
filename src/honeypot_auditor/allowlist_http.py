"""HTTPS GET helpers that refuse redirects off a fixed hostname allowlist."""

from __future__ import annotations

from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen


class AllowlistRedirectHandler(HTTPRedirectHandler):
    """Re-check redirect targets against the same HTTPS host allowlist."""

    def __init__(self, allowed_hosts: frozenset[str]) -> None:
        super().__init__()
        self.allowed_hosts = allowed_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        parsed = urlsplit(newurl)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or host not in self.allowed_hosts:
            raise URLError(f"refusing redirect outside HTTPS allowlist: {host or newurl!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def allowlisted_urlopen(
    req: Request,
    *,
    allowed_hosts: frozenset[str],
    timeout: float,
):
    """urlopen that blocks redirects to hosts outside ``allowed_hosts``."""
    opener = build_opener(AllowlistRedirectHandler(allowed_hosts))
    return opener.open(req, timeout=timeout)


# Keep a default urlopen import usable by callers that still need the stock name.
__all__ = ["AllowlistRedirectHandler", "allowlisted_urlopen", "urlopen"]
