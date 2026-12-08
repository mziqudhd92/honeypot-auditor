"""SSDP / UPnP discovery fingerprint engine.

UPnP Device Architecture discovery strategies (non-destructive unicast M-SEARCH
only — never NOTIFY spam, multicast floods, or LOCATION HTTP fetch in v1):
  · static_signature — framing, header facade, ST echo, response clone,
    stock SERVER lure tokens (gated), LOCATION loopback, method stub,
    EXT / CACHE-CONTROL RFC headers, USN↔ST coherence, absolute LOCATION URI,
    MAN facade, HOST blindness

UDP/1900 (lab 11900). See docs/strategies/ssdp/.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from urllib.parse import urlparse

from honeypot_auditor.models import Indicator, skipped_indicator
from honeypot_auditor.netutil import closed_reason, udp_exchange
from honeypot_auditor.probes.common import is_safe_mode
from honeypot_auditor.probes.udp._engine import UDPEngine

# Full indicator registry (the ``_SKIP`` suffix matches the other probes'
# convention): drives the closed/safe-mode skip suites, the framing-fail
# suite, and ``_spec()`` lookups — not just skips.
_SSDP_SKIP = (
    (
        "ssdp.framing",
        "SSDP response framing is invalid",
        "static_signature",
    ),
    (
        "ssdp.header_facade",
        "SSDP 200 OK is missing required discovery headers",
        "static_signature",
    ),
    (
        "ssdp.st_echo",
        "SSDP response ST does not echo the search target",
        "static_signature",
    ),
    (
        "ssdp.response_clone",
        "SSDP returns identical payloads for distinct M-SEARCH requests",
        "static_signature",
    ),
    (
        "ssdp.stock_server",
        "SSDP SERVER header matches a stock honeypot lure",
        "static_signature",
    ),
    (
        "ssdp.location_loopback",
        "SSDP LOCATION points at loopback / localhost",
        "static_signature",
    ),
    (
        "ssdp.method_stub",
        "SSDP answers non-M-SEARCH garbage with 200 OK",
        "static_signature",
    ),
    (
        "ssdp.ext_header",
        "SSDP 200 OK is missing the required empty EXT header",
        "static_signature",
    ),
    (
        "ssdp.cache_control",
        "SSDP 200 OK CACHE-CONTROL is missing or not max-age",
        "static_signature",
    ),
    (
        "ssdp.usn_st_coherence",
        "SSDP USN does not embed the response ST",
        "static_signature",
    ),
    (
        "ssdp.location_uri",
        "SSDP LOCATION is not an absolute http(s) URI",
        "static_signature",
    ),
    (
        "ssdp.man_facade",
        "SSDP answers M-SEARCH without required MAN ssdp:discover",
        "static_signature",
    ),
    (
        "ssdp.host_blind",
        "SSDP answers M-SEARCH with a nonsense HOST header",
        "static_signature",
    ),
)

_REQUIRED_200_HEADERS = ("server", "st", "usn", "location")

_STOCK_TOKENS = (
    "honeypot",
    "upnp honeypot",
    "fake upnp",
    "ssdp stub",
    "fake ssdp",
    "dionaea",
    "opencanary",
    "conpot",
    "honeytrap",
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

_MAX_AGE_RE = re.compile(r"(?:^|[,\s])max-age\s*=\s*(\d+)\b", re.IGNORECASE)


@dataclass(frozen=True)
class SsdpMessage:
    """Parsed SSDP / HTTP-like discovery datagram."""

    raw: bytes
    start_line: str
    headers: dict[str, str]  # lower-cased keys
    is_response: bool
    status_code: int | None


def build_msearch(
    host: str,
    port: int,
    *,
    st: str,
    mx: int = 1,
    include_man: bool = True,
    host_header: str | None = None,
) -> bytes:
    """Build a unicast M-SEARCH discovery request."""
    host_line = host_header if host_header is not None else f"{host}:{port}"
    lines = [
        "M-SEARCH * HTTP/1.1",
        f"HOST: {host_line}",
    ]
    if include_man:
        lines.append('MAN: "ssdp:discover"')
    lines.extend(
        [
            f"MX: {int(mx)}",
            f"ST: {st}",
            "",
            "",
        ]
    )
    return "\r\n".join(lines).encode("ascii")


def build_ssdp_response(*, status: str = "HTTP/1.1 200 OK", headers: dict[str, str]) -> bytes:
    """Build an SSDP-shaped HTTP response (tests + helpers)."""
    lines = [status]
    for key, value in headers.items():
        if value == "":
            lines.append(f"{key}:")
        else:
            lines.append(f"{key}: {value}")
    lines.append("")
    lines.append("")
    return "\r\n".join(lines).encode("utf-8")


def parse_ssdp_message(data: bytes) -> SsdpMessage | None:
    """Parse an HTTP/1.x-shaped SSDP datagram; ``None`` if not SSDP-framed."""
    if not data:
        return None
    try:
        text = data.decode("utf-8", "replace")
    except Exception:
        return None
    # Normalize rare LF-only stacks for header splitting; keep raw for clone checks.
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if "\n" not in normalized:
        return None
    start, rest = normalized.split("\n", 1)
    start = start.strip()
    if not start.upper().startswith("HTTP/"):
        # Requests are not scored as responses; still not a valid SSDP reply shape.
        if start.upper().startswith("M-SEARCH") or start.upper().startswith("NOTIFY"):
            return None
        return None
    headers: dict[str, str] = {}
    for line in rest.split("\n"):
        if line == "":
            break
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    status_code: int | None = None
    parts = start.split()
    if len(parts) >= 2 and parts[1].isdigit():
        status_code = int(parts[1])
    return SsdpMessage(
        raw=data,
        start_line=start,
        headers=headers,
        is_response=True,
        status_code=status_code,
    )


def _stock_hit(text: str) -> str:
    lowered = text.lower()
    for token in _STOCK_TOKENS:
        if token in lowered:
            return token
    return ""


def _location_is_loopback(location: str) -> bool:
    if not location:
        return False
    try:
        parsed = urlparse(location)
    except Exception:
        return False
    host = (parsed.hostname or "").lower().strip("[]")
    return host in _LOOPBACK_HOSTS


def _location_uri_ok(location: str) -> bool:
    """UPnP LOCATION must be an absolute http(s) URI with a host."""
    if not location or not location.strip():
        return False
    try:
        parsed = urlparse(location.strip())
    except Exception:
        return False
    if parsed.scheme.lower() not in {"http", "https"}:
        return False
    host = (parsed.hostname or "").strip()
    return bool(host)


def _cache_control_ok(value: str) -> bool:
    """M-SEARCH responses must carry CACHE-CONTROL with max-age=<seconds>."""
    if not value or not value.strip():
        return False
    return _MAX_AGE_RE.search(value) is not None


def _usn_embeds_st(usn: str, st: str) -> bool:
    """USN for a matched search embeds the ST (typically uuid:…::ST)."""
    if not usn or not st:
        return False
    return st.lower() in usn.lower()


def _ind(
    spec: tuple[str, str, str],
    *,
    triggered: bool,
    detail: str,
    evidence: str = "",
    fidelity: str = "high",
    requires_corroboration: bool = False,
) -> Indicator:
    ind_id, title, category = spec
    return Indicator(
        id=ind_id,
        title=title,
        category=category,
        triggered=triggered,
        protocol="ssdp",
        detail=detail,
        evidence=evidence,
        fidelity=fidelity,
        requires_corroboration=requires_corroboration,
        remediation=(
            "Speak UPnP discovery honestly: echo ST, advertise a reachable LOCATION, "
            "and ignore non-M-SEARCH datagrams"
        ),
    )


def _spec(ind_id: str) -> tuple[str, str, str]:
    for row in _SSDP_SKIP:
        if row[0] == ind_id:
            return row
    raise KeyError(ind_id)


def _framing_fail_suite(data: bytes, detail: str) -> list[Indicator]:
    out: list[Indicator] = []
    reason = "not an SSDP speaker"
    for spec in _SSDP_SKIP:
        if spec[0] == "ssdp.framing":
            out.append(
                _ind(
                    spec,
                    triggered=True,
                    detail=detail,
                    evidence=data[:256].hex(),
                    fidelity="high",
                )
            )
        else:
            out.append(skipped_indicator(*spec, reason, protocol="ssdp"))
    return out


def probe_ssdp(host: str, port: int) -> list[Indicator]:
    nonce = secrets.token_hex(4)
    st_primary = "upnp:rootdevice"
    st_secondary = f"urn:schemas-upnp-org:device:Hpaudit-{nonce}:1"

    # 1) Baseline M-SEARCH — speakership + header/ST/stock/location.
    baseline = udp_exchange(
        host,
        port,
        build_msearch(host, port, st=st_primary, mx=1),
        connected=False,
    )
    if baseline.error and not baseline.data:
        return [
            skipped_indicator(
                *spec, closed_reason(baseline.error), protocol="ssdp", error=baseline.error
            )
            for spec in _SSDP_SKIP
        ]

    base_msg = parse_ssdp_message(baseline.data)
    if base_msg is None or not base_msg.is_response:
        return _framing_fail_suite(
            baseline.data,
            f"UDP reply was not an HTTP/1.x SSDP response ({len(baseline.data)} bytes)",
        )

    framing_detail = f"SSDP {base_msg.start_line} peer_port={baseline.peer_port}"

    if is_safe_mode():
        reason = "safe-mode: handshake-only probe"
        safe_out: list[Indicator] = []
        for spec in _SSDP_SKIP:
            if spec[0] == "ssdp.framing":
                safe_out.append(
                    _ind(
                        spec,
                        triggered=False,
                        detail=framing_detail,
                        evidence=baseline.data[:256].decode("latin-1", "replace"),
                    )
                )
            else:
                safe_out.append(skipped_indicator(*spec, reason, protocol="ssdp"))
        return safe_out

    # --- header_facade: 200 OK must carry SERVER/ST/USN/LOCATION ---
    missing = [name for name in _REQUIRED_200_HEADERS if name not in base_msg.headers]
    is_200 = base_msg.status_code == 200
    header_hit = is_200 and bool(missing)
    header_detail = (
        f"200 OK missing headers: {', '.join(missing)}"
        if header_hit
        else (
            f"status={base_msg.status_code} headers_present="
            f"{sorted(h for h in _REQUIRED_200_HEADERS if h in base_msg.headers)}"
        )
    )

    # --- st_echo on baseline ---
    resp_st = base_msg.headers.get("st", "")
    st_hit = False
    st_detail = f"request ST={st_primary!r} response ST={resp_st!r}"
    if is_200:
        if not resp_st:
            st_hit = True
            st_detail = f"200 OK missing ST (requested {st_primary!r})"
        elif resp_st.lower() != st_primary.lower():
            st_hit = True
            st_detail = f"ST mismatch: requested {st_primary!r}, got {resp_st!r}"

    # --- stock SERVER + LOCATION loopback (baseline) ---
    server = base_msg.headers.get("server", "")
    stock_token = _stock_hit(server)
    stock_hit = bool(stock_token)
    stock_detail = (
        f"stock lure token {stock_token!r} in SERVER"
        if stock_hit
        else f"SERVER={server!r}"
        if server
        else "no SERVER header"
    )

    location = base_msg.headers.get("location", "")
    loop_hit = _location_is_loopback(location)
    loop_detail = (
        f"LOCATION host is loopback ({location!r})"
        if loop_hit
        else f"LOCATION={location!r}"
        if location
        else "no LOCATION header"
    )

    # --- RFC / DA header honesty on baseline 200 OK (no extra packets) ---
    # EXT (empty) and CACHE-CONTROL: max-age=N are required on M-SEARCH replies.
    # USN must embed ST; LOCATION must be an absolute http(s) URI.
    def _rfc_from_msg(msg: SsdpMessage) -> tuple[bool, str, bool, str, bool, str, bool, str]:
        if msg.status_code != 200:
            return (
                False,
                f"status={msg.status_code} (EXT not scored)",
                False,
                f"status={msg.status_code} (CACHE-CONTROL not scored)",
                False,
                f"status={msg.status_code} (USN coherence not scored)",
                False,
                f"status={msg.status_code} (LOCATION URI not scored)",
            )
        has_ext = "ext" in msg.headers
        ext_hit = not has_ext
        ext_detail = (
            "200 OK missing EXT: (UPnP requires empty EXT on M-SEARCH replies)"
            if ext_hit
            else f"EXT={msg.headers.get('ext', '')!r}"
        )

        cc = msg.headers.get("cache-control", "")
        cc_ok = _cache_control_ok(cc)
        cc_hit = not cc_ok
        cc_detail = (
            "200 OK missing CACHE-CONTROL max-age"
            if not cc
            else (
                f"CACHE-CONTROL={cc!r} lacks max-age=<seconds>"
                if cc_hit
                else f"CACHE-CONTROL={cc!r}"
            )
        )

        usn = msg.headers.get("usn", "")
        st_val = msg.headers.get("st", "")
        usn_ok = _usn_embeds_st(usn, st_val) if st_val else False
        # Missing ST is already ssdp.st_echo / header_facade; only score when ST present.
        usn_hit = bool(st_val) and not usn_ok
        usn_detail = (
            f"USN={usn!r} does not embed ST={st_val!r}"
            if usn_hit
            else (f"USN={usn!r} embeds ST={st_val!r}" if st_val else "no ST to compare against USN")
        )

        loc = msg.headers.get("location", "")
        loc_ok = _location_uri_ok(loc)
        # Empty LOCATION is already header_facade when required; score malformed URIs.
        loc_uri_hit = bool(loc) and not loc_ok
        loc_uri_detail = (
            f"LOCATION={loc!r} is not an absolute http(s) URI"
            if loc_uri_hit
            else (f"LOCATION={loc!r}" if loc else "no LOCATION header")
        )
        return (
            ext_hit,
            ext_detail,
            cc_hit,
            cc_detail,
            usn_hit,
            usn_detail,
            loc_uri_hit,
            loc_uri_detail,
        )

    (
        ext_hit,
        ext_detail,
        cc_hit,
        cc_detail,
        usn_hit,
        usn_detail,
        loc_uri_hit,
        loc_uri_detail,
    ) = _rfc_from_msg(base_msg)

    # 2) Distinct M-SEARCH — clone + additional ST check.
    second = udp_exchange(
        host,
        port,
        build_msearch(host, port, st=st_secondary, mx=1),
        connected=False,
    )
    clone_hit = False
    clone_detail = "second M-SEARCH not compared"
    if second.data and not second.error:
        if second.data == baseline.data:
            clone_hit = True
            clone_detail = "bitwise-identical SSDP body for two distinct ST values"
        else:
            clone_detail = f"distinct replies ({len(baseline.data)} vs {len(second.data)} bytes)"
        second_msg = parse_ssdp_message(second.data)
        if second_msg is not None and second_msg.status_code == 200:
            second_st = second_msg.headers.get("st", "")
            if second_st.lower() != st_secondary.lower():
                st_hit = True
                st_detail = (
                    f"ST mismatch on secondary search: requested {st_secondary!r}, "
                    f"got {second_st!r}"
                )
            # Refresh stock/location from second reply if baseline was thin.
            if not stock_hit:
                stock_token = _stock_hit(second_msg.headers.get("server", ""))
                stock_hit = bool(stock_token)
                if stock_hit:
                    stock_detail = f"stock lure token {stock_token!r} in SERVER"
            if not loop_hit:
                loc2 = second_msg.headers.get("location", "")
                if _location_is_loopback(loc2):
                    loop_hit = True
                    loop_detail = f"LOCATION host is loopback ({loc2!r})"
                    location = loc2
            # Prefer secondary RFC hits only when baseline was clean/thin.
            (
                ext2,
                ext2_d,
                cc2,
                cc2_d,
                usn2,
                usn2_d,
                loc2_hit,
                loc2_d,
            ) = _rfc_from_msg(second_msg)
            if not ext_hit and ext2:
                ext_hit, ext_detail = True, ext2_d
            if not cc_hit and cc2:
                cc_hit, cc_detail = True, cc2_d
            if not usn_hit and usn2:
                usn_hit, usn_detail = True, usn2_d
            if not loc_uri_hit and loc2_hit:
                loc_uri_hit, loc_uri_detail = True, loc2_d
                if second_msg.headers.get("location"):
                    location = second_msg.headers["location"]
    elif second.error and not second.data:
        clone_detail = f"no reply to secondary ST ({closed_reason(second.error)}; ok)"

    # 3) Method stub — garbage non-M-SEARCH must not earn 200 OK SSDP.
    garbage = (f"HPAUDIT * HTTP/1.1\r\nHOST: {host}:{port}\r\nContent-Length: 0\r\n\r\n").encode(
        "ascii"
    )
    stub_ex = udp_exchange(host, port, garbage, connected=False)
    stub_hit = False
    stub_detail = "non-M-SEARCH unanswered (ok)"
    if stub_ex.data and not stub_ex.error:
        stub_msg = parse_ssdp_message(stub_ex.data)
        if stub_msg is not None and stub_msg.status_code == 200:
            stub_hit = True
            stub_detail = f"garbage method answered with {stub_msg.start_line}"
        else:
            stub_detail = (
                f"non-SSDP reply to garbage ({len(stub_ex.data)} bytes)"
                if stub_msg is None
                else f"garbage reply {stub_msg.start_line}"
            )
    elif stub_ex.error:
        stub_detail = f"non-M-SEARCH unanswered ({closed_reason(stub_ex.error)}; ok)"

    # 4) MAN facade — M-SEARCH without required MAN: "ssdp:discover".
    man_ex = udp_exchange(
        host,
        port,
        build_msearch(host, port, st=st_primary, mx=1, include_man=False),
        connected=False,
    )
    man_hit = False
    man_detail = "M-SEARCH without MAN unanswered (ok)"
    if man_ex.data and not man_ex.error:
        man_msg = parse_ssdp_message(man_ex.data)
        if man_msg is not None and man_msg.status_code == 200:
            man_hit = True
            man_detail = f"M-SEARCH without MAN answered with {man_msg.start_line}"
        else:
            man_detail = (
                f"non-SSDP reply without MAN ({len(man_ex.data)} bytes)"
                if man_msg is None
                else f"without-MAN reply {man_msg.start_line}"
            )
    elif man_ex.error:
        man_detail = f"M-SEARCH without MAN unanswered ({closed_reason(man_ex.error)}; ok)"

    # 5) HOST blindness — nonsense HOST should not earn a 200 OK discovery reply.
    host_ex = udp_exchange(
        host,
        port,
        build_msearch(
            host,
            port,
            st=st_primary,
            mx=1,
            host_header=f"hpaudit-invalid-{nonce}.invalid:9",
        ),
        connected=False,
    )
    host_hit = False
    host_detail = "M-SEARCH with nonsense HOST unanswered (ok)"
    if host_ex.data and not host_ex.error:
        host_msg = parse_ssdp_message(host_ex.data)
        if host_msg is not None and host_msg.status_code == 200:
            host_hit = True
            host_detail = f"nonsense HOST answered with {host_msg.start_line}"
        else:
            host_detail = (
                f"non-SSDP reply for nonsense HOST ({len(host_ex.data)} bytes)"
                if host_msg is None
                else f"nonsense-HOST reply {host_msg.start_line}"
            )
    elif host_ex.error:
        host_detail = f"M-SEARCH with nonsense HOST unanswered ({closed_reason(host_ex.error)}; ok)"

    evidence = baseline.data[:600].decode("latin-1", "replace")

    return [
        _ind(
            _spec("ssdp.framing"),
            triggered=False,
            detail=framing_detail,
            evidence=evidence,
            fidelity="high",
        ),
        _ind(
            _spec("ssdp.header_facade"),
            triggered=header_hit,
            detail=header_detail,
            evidence=evidence,
            fidelity="high",
        ),
        _ind(
            _spec("ssdp.st_echo"),
            triggered=st_hit,
            detail=st_detail,
            evidence=evidence,
            fidelity="high",
        ),
        _ind(
            _spec("ssdp.response_clone"),
            triggered=clone_hit,
            detail=clone_detail,
            evidence=evidence,
            fidelity="high",
        ),
        _ind(
            _spec("ssdp.stock_server"),
            triggered=stock_hit,
            detail=stock_detail,
            evidence=server[:200],
            fidelity="medium",
            requires_corroboration=True,
        ),
        _ind(
            _spec("ssdp.location_loopback"),
            triggered=loop_hit,
            detail=loop_detail,
            evidence=location[:200],
            fidelity="high",
        ),
        _ind(
            _spec("ssdp.method_stub"),
            triggered=stub_hit,
            detail=stub_detail,
            evidence=(stub_ex.data[:200].decode("latin-1", "replace") if stub_ex.data else ""),
            fidelity="high",
        ),
        _ind(
            _spec("ssdp.ext_header"),
            triggered=ext_hit,
            detail=ext_detail,
            evidence=evidence,
            fidelity="high",
            # Spec-required in UDA 1.0/1.1, but enough real devices omit it that
            # a lone missing-EXT must not score without another tell alongside.
            requires_corroboration=True,
        ),
        _ind(
            _spec("ssdp.cache_control"),
            triggered=cc_hit,
            detail=cc_detail,
            evidence=evidence,
            fidelity="high",
        ),
        _ind(
            _spec("ssdp.usn_st_coherence"),
            triggered=usn_hit,
            detail=usn_detail,
            evidence=evidence,
            fidelity="high",
        ),
        _ind(
            _spec("ssdp.location_uri"),
            triggered=loc_uri_hit,
            detail=loc_uri_detail,
            evidence=location[:200],
            fidelity="high",
        ),
        _ind(
            _spec("ssdp.man_facade"),
            triggered=man_hit,
            detail=man_detail,
            evidence=(man_ex.data[:200].decode("latin-1", "replace") if man_ex.data else ""),
            fidelity="medium",
            # Real unicast stacks often ignore MAN; alone this must not score.
            requires_corroboration=True,
        ),
        _ind(
            _spec("ssdp.host_blind"),
            triggered=host_hit,
            detail=host_detail,
            evidence=(host_ex.data[:200].decode("latin-1", "replace") if host_ex.data else ""),
            fidelity="medium",
            # Unicast stacks often ignore HOST; alone this must not score.
            requires_corroboration=True,
        ),
    ]


UDP_ENGINE = UDPEngine(name="ssdp", probe=probe_ssdp)

__all__ = [
    "UDP_ENGINE",
    "SsdpMessage",
    "build_msearch",
    "build_ssdp_response",
    "parse_ssdp_message",
    "probe_ssdp",
    "_SSDP_SKIP",
]
