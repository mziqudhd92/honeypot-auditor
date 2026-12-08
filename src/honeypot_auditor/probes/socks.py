"""SOCKS4 / SOCKS5 fingerprint engine (RFC 1928 / 1929 / SOCKS4).

RFC-behavioral strategies (circuit-level proxy façade — never tunnels payload):
  · arbitrary_auth — two entropy-varied USERNAME/PASSWORD pairs both STATUS=0
    (SOCKS5 method 0x02 only; SOCKS4 USERID is not authentication)
  · state_nonpersist — bitwise-identical *variable* success replies across
    reconnects (full SOCKS5 CONNECT grants with BND.*); fixed STATUS/CD codes alone
    are not scored
  · static_signature — greeting framing · method not in offered list ·
    CONNECT granted to TEST-NET without completing advertised auth ·
    dual SOCKS4 open-access grants · silent TCP accept · stock lure tokens (gated)

TCP/1080 (lab 11080). CONNECT targets 192.0.2.1:9 (TEST-NET / discard) only;
never forwards client bytes through the tunnel. See docs/strategies/socks/.
"""

from __future__ import annotations

import struct
import time
from contextlib import closing
from typing import Literal

from honeypot_auditor.models import Indicator, skipped_indicator
from honeypot_auditor.netutil import closed_reason
from honeypot_auditor.probes.common import (
    entropy_varied_creds,
    is_safe_mode,
    jittered_reconnect_pause,
    skip_suite,
)
from honeypot_auditor.proxy_transport import create_connection
from honeypot_auditor.redact import redact
from honeypot_auditor.settings import get_settings


def _evidence_hex(data: bytes, limit: int = 128) -> str:
    """Hex-encode reply bytes after honeytoken redaction on the text form."""
    text_form, _ = redact(data.decode("latin-1", "replace"))
    return text_form.encode("latin-1", "replace")[:limit].hex()


SOCKS5_VER = 0x05
SOCKS4_VER = 0x04
METHOD_NO_AUTH = 0x00
METHOD_USER_PASS = 0x02
METHOD_NONE_ACCEPTABLE = 0xFF
AUTH_VER = 0x01
AUTH_SUCCESS = 0x00
CMD_CONNECT = 0x01
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04
REP_SUCCEEDED = 0x00
SOCKS4_GRANTED = 0x5A
SOCKS4_REJECTED = 0x5B

# Documentation TEST-NET-1 + discard port — never a live service we intend to use.
_PROBE_DST_IP = bytes((192, 0, 2, 1))
_PROBE_DST_PORT = 9

# Outer job budget headroom (see cli._job_timeout_seconds("socks")).
_PROBE_BUDGET_SECONDS = 20.0

ExpectKind = Literal["method", "auth", "connect5", "socks4", "greeting"]

_SOCKS_SKIP = (
    (
        "socks.arbitrary_auth",
        "SOCKS accepts two entropy-varied credentials or userids",
        "arbitrary_auth",
    ),
    (
        "socks.state_nonpersist",
        "SOCKS replies are frozen across reconnects",
        "state_nonpersist",
    ),
    (
        "socks.framing",
        "SOCKS greeting reply framing is invalid",
        "static_signature",
    ),
    (
        "socks.method_facade",
        "SOCKS5 method selection ignores the client's offered methods",
        "static_signature",
    ),
    (
        "socks.connect_facade",
        "SOCKS grants CONNECT as an open-proxy or auth-bypass façade",
        "static_signature",
    ),
    (
        "socks.silent_accept",
        "SOCKS port TCP accepts then returns no response",
        "static_signature",
    ),
    (
        "socks.stock_payload",
        "SOCKS reply matches a stock honeypot lure",
        "static_signature",
    ),
)

_STOCK_TOKENS = (
    "honeypot",
    "socks honeypot",
    "fake socks",
    "dionaea",
    "opencanary",
    "conpot",
    "honeytrap",
    "cowrie",
)


def build_socks5_greeting(methods: tuple[int, ...] = (METHOD_NO_AUTH, METHOD_USER_PASS)) -> bytes:
    methods = tuple(m & 0xFF for m in methods) or (METHOD_NO_AUTH,)
    return bytes([SOCKS5_VER, len(methods), *methods])


def build_socks5_userpass(username: str, password: str) -> bytes:
    user = username.encode("utf-8", "replace")[:255]
    pwd = password.encode("utf-8", "replace")[:255]
    return bytes([AUTH_VER, len(user)]) + user + bytes([len(pwd)]) + pwd


def build_socks5_connect(
    *, dst_ip: bytes = _PROBE_DST_IP, dst_port: int = _PROBE_DST_PORT
) -> bytes:
    if len(dst_ip) != 4:
        raise ValueError("SOCKS5 CONNECT probe requires IPv4 dst_ip")
    return (
        bytes([SOCKS5_VER, CMD_CONNECT, 0x00, ATYP_IPV4])
        + dst_ip
        + struct.pack("!H", dst_port & 0xFFFF)
    )


def build_socks4_connect(
    *,
    userid: str = "hpaudit",
    dst_ip: bytes = _PROBE_DST_IP,
    dst_port: int = _PROBE_DST_PORT,
) -> bytes:
    if len(dst_ip) != 4:
        raise ValueError("SOCKS4 CONNECT probe requires IPv4 dst_ip")
    user = userid.encode("ascii", "replace").split(b"\x00", 1)[0][:255]
    return (
        bytes([SOCKS4_VER, CMD_CONNECT])
        + struct.pack("!H", dst_port & 0xFFFF)
        + dst_ip
        + user
        + b"\x00"
    )


def _recv_exact(sock, count: int, *, deadline: float | None = None) -> bytes:
    """Read up to count bytes; timeout keeps the partial read (framing evidence)."""
    buf = b""
    while len(buf) < count:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                sock.settimeout(max(0.05, remaining))
            except OSError:
                pass
        try:
            chunk = sock.recv(count - len(buf))
        except TimeoutError:
            break
        if not chunk:
            break
        buf += chunk
    return buf


def _drain_unexpected(sock, already: bytes, *, deadline: float | None = None) -> bytes:
    """Append any immediately available trailing bytes (overlong frame detection)."""
    if deadline is not None and deadline - time.monotonic() <= 0:
        return already
    try:
        sock.settimeout(0.05)
        extra = sock.recv(512)
    except TimeoutError:
        return already
    except OSError:
        return already
    finally:
        if deadline is not None:
            try:
                sock.settimeout(max(0.05, deadline - time.monotonic()))
            except OSError:
                pass
    if not isinstance(extra, (bytes, bytearray)) or not extra:
        return already
    return already + bytes(extra)


def _socks5_connect_needed(atyp: int, domain_len: int = 0) -> int:
    if atyp == ATYP_IPV4:
        return 10
    if atyp == ATYP_DOMAIN:
        return 5 + domain_len + 2
    if atyp == ATYP_IPV6:
        return 22
    return 4


def _recv_socks_frame(sock, expect: ExpectKind, *, deadline: float | None = None) -> bytes:
    """Reassemble one SOCKS reply frame for the expected exchange."""
    first = _recv_exact(sock, 1, deadline=deadline)
    if not first:
        return b""

    if expect == "method":
        if first[0] != SOCKS5_VER:
            return first + _recv_exact(sock, 511, deadline=deadline)
        frame = first + _recv_exact(sock, 1, deadline=deadline)
        # Overlong method replies leave bytes that poison the next exchange.
        return _drain_unexpected(sock, frame, deadline=deadline)

    if expect == "auth":
        if first[0] != AUTH_VER:
            return first + _recv_exact(sock, 511, deadline=deadline)
        frame = first + _recv_exact(sock, 1, deadline=deadline)
        return _drain_unexpected(sock, frame, deadline=deadline)

    if expect == "connect5":
        if first[0] != SOCKS5_VER:
            return first + _recv_exact(sock, 511, deadline=deadline)
        hdr = first + _recv_exact(sock, 3, deadline=deadline)  # REP RSV ATYP
        if len(hdr) < 4:
            return hdr
        atyp = hdr[3]
        if atyp == ATYP_DOMAIN:
            dlen_b = _recv_exact(sock, 1, deadline=deadline)
            if not dlen_b:
                return hdr
            need = _socks5_connect_needed(atyp, dlen_b[0]) - 5
            return hdr + dlen_b + _recv_exact(sock, max(0, need), deadline=deadline)
        need = _socks5_connect_needed(atyp) - 4
        return hdr + _recv_exact(sock, max(0, need), deadline=deadline)

    if expect == "socks4":
        # SOCKS4 replies use VN=0x00; read full 8-byte reply when possible.
        return first + _recv_exact(sock, 7, deadline=deadline)

    # greeting: SOCKS5 method (2) or SOCKS4 reply (8) or garbage evidence
    if first[0] == SOCKS5_VER:
        frame = first + _recv_exact(sock, 1, deadline=deadline)
        return _drain_unexpected(sock, frame, deadline=deadline)
    if first[0] == 0x00:
        return first + _recv_exact(sock, 7, deadline=deadline)
    return first + _recv_exact(sock, 511, deadline=deadline)


def _expect_for_payload(payload: bytes, index: int, previous: list[bytes]) -> ExpectKind:
    if not payload:
        return "greeting"
    if payload[0] == SOCKS4_VER:
        return "socks4"
    if payload[0] == AUTH_VER:
        return "auth"
    if payload[0] == SOCKS5_VER and len(payload) >= 2 and payload[1] == CMD_CONNECT:
        return "connect5"
    if payload[0] == SOCKS5_VER and len(payload) >= 2 and index == 0:
        return "method"
    # Second+ SOCKS5 payload after a method selection that chose USER/PASS.
    if (
        payload[0] == SOCKS5_VER
        and previous
        and _is_socks5_method_reply(previous[0])
        and previous[0][1] == METHOD_USER_PASS
        and len(payload) >= 2
        and payload[1] == CMD_CONNECT
    ):
        return "connect5"
    if payload[0] == SOCKS5_VER:
        return "method"
    return "greeting"


def _socks_session(
    host: str,
    port: int,
    payloads: list[bytes],
    *,
    timeout: float | None = None,
    deadline: float | None = None,
) -> tuple[list[bytes], str, bool]:
    """One TCP session: send each payload and collect one reassembled reply each.

    Returns ``(replies, error, connected)``. ``connected`` is True once TCP
    establishment succeeded (so a later reset is not a closed-port skip).
    """
    if timeout is None:
        timeout = get_settings().timeout_seconds
    if deadline is None:
        deadline = time.monotonic() + max(0.05, float(timeout))
    remaining = max(0.05, deadline - time.monotonic())
    timeout = max(0.05, min(float(timeout), remaining))
    replies: list[bytes] = []
    connected = False
    try:
        with closing(create_connection(host, port, timeout)) as sock:
            connected = True
            for idx, payload in enumerate(payloads):
                left = deadline - time.monotonic()
                if left <= 0:
                    return replies, "budget exhausted", connected
                sock.settimeout(max(0.05, left))
                if payload:
                    sock.sendall(payload)
                expect = _expect_for_payload(payload, idx, replies)
                # Do not continue after an invalid method selection in-session.
                frame = _recv_socks_frame(sock, expect, deadline=deadline)
                replies.append(frame)
                if (
                    expect in {"method", "greeting"}
                    and payload
                    and payload[0] == SOCKS5_VER
                    and len(payloads) > idx + 1
                    and not _is_socks5_method_reply(frame)
                ):
                    break
            return replies, "", connected
    except (OSError, ImportError) as exc:
        return replies, closed_reason(str(exc)), connected


def _stock_hit(data: bytes) -> str:
    low = data.decode("latin-1", "replace").lower()
    for token in _STOCK_TOKENS:
        if token in low:
            return token
    return ""


def _is_socks5_method_reply(data: bytes) -> bool:
    """RFC 1928 method selection is exactly VER + METHOD (2 bytes)."""
    return len(data) == 2 and data[0] == SOCKS5_VER


def _is_socks4_reply(data: bytes) -> bool:
    # SOCKS4 replies use VN=0x00 (not 0x04) per the original spec.
    return (
        len(data) >= 8
        and data[0] == 0x00
        and data[1]
        in (
            SOCKS4_GRANTED,
            SOCKS4_REJECTED,
            0x5C,
            0x5D,
        )
    )


def _method_in_offer(method: int, offered: tuple[int, ...]) -> bool:
    return method in offered or method == METHOD_NONE_ACCEPTABLE


def _socks5_connect_reply_complete(data: bytes) -> bool:
    if len(data) < 4 or data[0] != SOCKS5_VER:
        return False
    atyp = data[3]
    if atyp == ATYP_IPV4:
        return len(data) >= 10
    if atyp == ATYP_DOMAIN:
        if len(data) < 5:
            return False
        return len(data) >= 5 + data[4] + 2
    if atyp == ATYP_IPV6:
        return len(data) >= 22
    return False


def _socks5_connect_granted(data: bytes) -> bool:
    return _socks5_connect_reply_complete(data) and data[1] == REP_SUCCEEDED and data[2] == 0x00


def _socks4_granted(data: bytes) -> bool:
    return _is_socks4_reply(data) and data[1] == SOCKS4_GRANTED


def _auth_status_success(data: bytes) -> bool:
    return len(data) >= 2 and data[0] == AUTH_VER and data[1] == AUTH_SUCCESS


def _identical_connect_freeze(a: bytes, b: bytes) -> bool:
    """Identical full CONNECT success replies — not fixed STATUS/CD codes alone."""
    return bool(
        a and b and a == b and _socks5_connect_granted(a) and _socks5_connect_reply_complete(a)
    )


def _connect_establishment_failure(err: str, *, connected: bool) -> bool:
    """True when the TCP port never came up (suite skip), not a post-accept reset."""
    if connected:
        return False
    low = err.lower()
    return "refused" in low or "timeout" in low or "timed out" in low or not err


class _Budget:
    def __init__(self, seconds: float) -> None:
        self._deadline = time.monotonic() + max(0.5, seconds)

    def remaining(self) -> float:
        return max(0.0, self._deadline - time.monotonic())

    def exhausted(self) -> bool:
        return self.remaining() <= 0.05

    def session_timeout(self) -> float:
        return max(0.05, min(float(get_settings().timeout_seconds), self.remaining()))


def _session(
    host: str,
    port: int,
    payloads: list[bytes],
    budget: _Budget,
) -> tuple[list[bytes], str, bool]:
    if budget.exhausted():
        return [], "budget exhausted", False
    return _socks_session(
        host,
        port,
        payloads,
        timeout=budget.session_timeout(),
        deadline=budget._deadline,
    )


def probe_socks(host: str, port: int) -> list[Indicator]:
    budget = _Budget(_PROBE_BUDGET_SECONDS)
    offered = (METHOD_NO_AUTH, METHOD_USER_PASS)
    greet = build_socks5_greeting(offered)
    replies, err, connected = _session(host, port, [greet], budget)
    raw = replies[0] if replies else b""
    safe = is_safe_mode()

    if err and not raw and _connect_establishment_failure(err, connected=connected):
        return skip_suite(_SOCKS_SKIP, closed_reason(err), protocol="socks", error=err)

    # Post-accept reset / I/O error with no bytes: treat as silent SOCKS5 face and
    # try SOCKS4 recovery (unless safe-mode forbids the second request).
    silent_socks5 = (not err and not raw) or (bool(err) and not raw and connected)
    socks5 = _is_socks5_method_reply(raw) if raw else False
    socks4_shaped = _is_socks4_reply(raw) if raw else False
    s4_recovery_sent = False
    s4_recovery_empty = False
    s4_recovery_err = ""

    needs_recovery = silent_socks5 or (bool(raw) and not (socks5 or socks4_shaped))
    if needs_recovery and not safe and not budget.exhausted():
        s4_try, s4err, s4_connected = _session(
            host, port, [build_socks4_connect(userid="hpaudit")], budget
        )
        s4_recovery_sent = True
        s4_rep = s4_try[0] if s4_try else b""
        s4_recovery_err = s4err
        if _is_socks4_reply(s4_rep):
            silent_socks5 = False
            socks4_shaped = True
            socks5 = False
            raw = s4_rep
            err = ""
        elif silent_socks5 and not s4_rep and not s4err and s4_connected:
            s4_recovery_empty = True
        elif silent_socks5 and s4_rep:
            # Non-SOCKS bytes on recovery → framing, not silence.
            silent_socks5 = False
            socks5 = False
            socks4_shaped = False
            raw = s4_rep
            err = ""
        elif silent_socks5 and s4err and not s4_rep:
            # Recovery failed — not dual-silent; closed-port only if TCP never rose.
            silent_socks5 = False
            if not s4_connected and _connect_establishment_failure(s4err, connected=s4_connected):
                return skip_suite(_SOCKS_SKIP, closed_reason(s4err), protocol="socks", error=s4err)
            reason = f"SOCKS5 silent; SOCKS4 recovery failed ({s4err})"
            return [
                skipped_indicator(*_SOCKS_SKIP[0], reason, protocol="socks"),
                skipped_indicator(*_SOCKS_SKIP[1], reason, protocol="socks"),
                Indicator(
                    id="socks.framing",
                    title="SOCKS greeting reply framing is invalid",
                    category="static_signature",
                    triggered=False,
                    protocol="socks",
                    detail=reason,
                ),
                skipped_indicator(*_SOCKS_SKIP[3], reason, protocol="socks"),
                skipped_indicator(*_SOCKS_SKIP[4], reason, protocol="socks"),
                Indicator(
                    id="socks.silent_accept",
                    title="SOCKS port TCP accepts then returns no response",
                    category="static_signature",
                    triggered=False,
                    protocol="socks",
                    detail=reason,
                ),
                skipped_indicator(*_SOCKS_SKIP[6], reason, protocol="socks"),
            ]

    if silent_socks5 and s4_recovery_sent and s4_recovery_empty:
        return [
            Indicator(
                id="socks.arbitrary_auth",
                title="SOCKS accepts two entropy-varied credentials or userids",
                category="arbitrary_auth",
                triggered=False,
                protocol="socks",
                detail="no SOCKS response (silent TCP accept)",
            ),
            Indicator(
                id="socks.state_nonpersist",
                title="SOCKS replies are frozen across reconnects",
                category="state_nonpersist",
                triggered=False,
                protocol="socks",
                detail="no SOCKS response (silent TCP accept)",
            ),
            Indicator(
                id="socks.framing",
                title="SOCKS greeting reply framing is invalid",
                category="static_signature",
                triggered=False,
                protocol="socks",
                detail="no SOCKS response (silent TCP accept)",
            ),
            Indicator(
                id="socks.method_facade",
                title="SOCKS5 method selection ignores the client's offered methods",
                category="static_signature",
                triggered=False,
                protocol="socks",
                detail="no SOCKS response (silent TCP accept)",
            ),
            Indicator(
                id="socks.connect_facade",
                title="SOCKS grants CONNECT as an open-proxy or auth-bypass façade",
                category="static_signature",
                triggered=False,
                protocol="socks",
                detail="no SOCKS response (silent TCP accept)",
            ),
            Indicator(
                id="socks.silent_accept",
                title="SOCKS port TCP accepts then returns no response",
                category="static_signature",
                triggered=True,
                protocol="socks",
                detail=(
                    "TCP accept; SOCKS5 greeting + SOCKS4 CONNECT sent; "
                    "no bytes before timeout" + (f" ({s4_recovery_err})" if s4_recovery_err else "")
                ),
                remediation="Speak SOCKS4/5 or refuse the TCP connection; silent accepts look like tarpits",
                fidelity="high",
            ),
            Indicator(
                id="socks.stock_payload",
                title="SOCKS reply matches a stock honeypot lure",
                category="static_signature",
                triggered=False,
                protocol="socks",
                detail="no SOCKS response (silent TCP accept)",
            ),
        ]

    if silent_socks5 and safe:
        # Handshake-only: do not send SOCKS4 CONNECT; do not score silent_accept.
        out_safe: list[Indicator] = []
        for iid, title, cat in _SOCKS_SKIP:
            if iid == "socks.framing":
                out_safe.append(
                    Indicator(
                        id=iid,
                        title=title,
                        category=cat,
                        triggered=False,
                        protocol="socks",
                        detail="safe-mode: silent greeting (SOCKS4 recovery not attempted)",
                    )
                )
            else:
                out_safe.append(
                    skipped_indicator(
                        iid, title, cat, "safe-mode: handshake-only probe", protocol="socks"
                    )
                )
        return out_safe

    # Transport / budget / EOF never become framing — need observed bytes.
    if not raw:
        reason = err or (
            "budget exhausted before SOCKS4 recovery"
            if budget.exhausted()
            else "empty SOCKS reply (transport/timeout)"
        )
        return [
            skipped_indicator(*_SOCKS_SKIP[0], reason, protocol="socks"),
            skipped_indicator(*_SOCKS_SKIP[1], reason, protocol="socks"),
            Indicator(
                id="socks.framing",
                title="SOCKS greeting reply framing is invalid",
                category="static_signature",
                triggered=False,
                protocol="socks",
                detail=reason,
            ),
            skipped_indicator(*_SOCKS_SKIP[3], reason, protocol="socks"),
            skipped_indicator(*_SOCKS_SKIP[4], reason, protocol="socks"),
            Indicator(
                id="socks.silent_accept",
                title="SOCKS port TCP accepts then returns no response",
                category="static_signature",
                triggered=False,
                protocol="socks",
                detail="incomplete silent probe (SOCKS4 recovery not dual-completed)",
            ),
            skipped_indicator(*_SOCKS_SKIP[6], reason, protocol="socks"),
        ]

    framing_hit = not (socks5 or socks4_shaped)
    framing_detail = (
        f"unrecognized greeting reply ({len(raw)} bytes)"
        if framing_hit
        else (
            f"SOCKS5 method reply VER=5 METHOD={raw[1]}"
            if socks5
            else f"SOCKS4-shaped reply CD=0x{raw[1]:02x}"
        )
    )

    lure = _stock_hit(raw)
    stock_hit = bool(lure)
    # Same-banner framing+stock must not self-corroborate — fold lure into framing.
    if framing_hit and stock_hit:
        framing_detail = f"{framing_detail}; stock lure {lure!r}"
        stock_hit = False

    if safe:
        out: list[Indicator] = []
        for iid, title, cat in _SOCKS_SKIP:
            if iid == "socks.framing":
                out.append(
                    Indicator(
                        id=iid,
                        title=title,
                        category=cat,
                        triggered=framing_hit,
                        protocol="socks",
                        detail=framing_detail,
                        evidence=_evidence_hex(raw),
                        remediation="Reply with a SOCKS5 method selection (VER=5) or SOCKS4 VN=0 reply",
                        fidelity="high",
                    )
                )
            elif iid == "socks.silent_accept":
                out.append(
                    Indicator(
                        id=iid,
                        title=title,
                        category=cat,
                        triggered=False,
                        protocol="socks",
                        detail="safe-mode: handshake-only probe",
                    )
                )
            else:
                out.append(
                    skipped_indicator(
                        iid, title, cat, "safe-mode: handshake-only probe", protocol="socks"
                    )
                )
        return out

    if framing_hit:
        reason = "not a SOCKS4/5 speaker"
        return [
            skipped_indicator(*_SOCKS_SKIP[0], reason, protocol="socks"),
            skipped_indicator(*_SOCKS_SKIP[1], reason, protocol="socks"),
            Indicator(
                id="socks.framing",
                title="SOCKS greeting reply framing is invalid",
                category="static_signature",
                triggered=True,
                protocol="socks",
                detail=framing_detail,
                evidence=_evidence_hex(raw),
                remediation="Reply with a SOCKS5 method selection (VER=5) or SOCKS4 VN=0 reply",
                fidelity="high",
            ),
            skipped_indicator(*_SOCKS_SKIP[3], reason, protocol="socks"),
            skipped_indicator(*_SOCKS_SKIP[4], reason, protocol="socks"),
            Indicator(
                id="socks.silent_accept",
                title="SOCKS port TCP accepts then returns no response",
                category="static_signature",
                triggered=False,
                protocol="socks",
                detail="bytes received (not silent)",
            ),
            Indicator(
                id="socks.stock_payload",
                title="SOCKS reply matches a stock honeypot lure",
                category="static_signature",
                triggered=False,
                protocol="socks",
                detail=(
                    f"lure {lure!r} folded into socks.framing (same banner)"
                    if lure
                    else "no stock lure token"
                ),
                evidence=lure,
                remediation="Avoid canned honeypot lure strings in SOCKS replies",
                fidelity="medium",
            ),
        ]

    method = raw[1] if socks5 and len(raw) >= 2 else -1
    method_hit = False
    method_detail = "method selection ok"
    if socks5:
        if not _method_in_offer(method, offered):
            method_hit = True
            method_detail = f"METHOD=0x{method:02x} was not in offered {[hex(m) for m in offered]}"
        elif method == METHOD_NONE_ACCEPTABLE:
            method_detail = "METHOD=0xFF no acceptable methods (ok)"
        else:
            method_detail = f"METHOD=0x{method:02x} selected from offer"

    auth_hit = False
    auth_detail = "auth not evaluated"
    connect_hit = False
    connect_detail = "CONNECT façade not evaluated"
    connect_kind = ""  # "auth_bypass" | "open_proxy" | ""
    state_hit = False
    state_detail = "state not evaluated"
    evidence_bits: list[str] = [_evidence_hex(raw, 64)]

    if socks5 and method == METHOD_USER_PASS:
        low, high = entropy_varied_creds()
        ok_count = 0
        auth_notes: list[str] = []
        for label, creds in (("low", low), ("high", high)):
            if budget.exhausted():
                auth_notes.append(f"{label}: budget exhausted")
                break
            user, pwd = creds
            seq = [greet, build_socks5_userpass(user, pwd)]
            reps, aerr, _ = _session(host, port, seq, budget)
            greply = reps[0] if reps else b""
            areply = reps[1] if len(reps) > 1 else b""
            if aerr and not greply and not areply:
                auth_notes.append(f"{label}: {aerr}")
                continue
            # Gate AUTH on a validated method selection (no leftover/malformed).
            if not _is_socks5_method_reply(greply) or greply[1] != METHOD_USER_PASS:
                auth_notes.append(f"{label}: method not 0x02 on reconnect")
                continue
            if len(areply) > 2:
                auth_notes.append(f"{label}: overlong auth reply ({len(areply)} bytes)")
                continue
            if _auth_status_success(areply):
                ok_count += 1
                auth_notes.append(f"{label}: STATUS=0")
            elif len(areply) >= 2:
                auth_notes.append(f"{label}: STATUS={areply[1]}")
            else:
                auth_notes.append(f"{label}: short/empty auth reply")
        auth_hit = ok_count >= 2
        auth_detail = (
            "two entropy-varied USERNAME/PASSWORD pairs both STATUS=0"
            if auth_hit
            else "; ".join(auth_notes)
        )
        # Fixed RFC 1929 STATUS=0 is always \\x01\\x00 — not a state tell.
        state_detail = "RFC 1929 STATUS bytes are fixed-width; not scored as state"
        evidence_bits.append(f"auth_ok={ok_count}")

        if not budget.exhausted():
            # Deliberate unauthenticated CONNECT only after explicit USER/PASS selection.
            sneaky = [greet, build_socks5_connect()]
            sreps, _serr, _ = _session(host, port, sneaky, budget)
            if (
                len(sreps) >= 2
                and _is_socks5_method_reply(sreps[0])
                and sreps[0][1] == METHOD_USER_PASS
                and _socks5_connect_granted(sreps[1])
            ):
                connect_hit = True
                connect_kind = "auth_bypass"
                connect_detail = (
                    "CONNECT succeeded after METHOD=0x02 without USER/PASS (RFC 1929 skipped)"
                )
            else:
                connect_detail = "CONNECT without USER/PASS not granted (ok)"

    elif socks5 and method == METHOD_NO_AUTH:
        c1 = [greet, build_socks5_connect()]
        r1, _e1, _ = _session(host, port, c1, budget)
        jittered_reconnect_pause()
        c2 = [build_socks5_greeting((METHOD_NO_AUTH,)), build_socks5_connect()]
        r2, _e2, _ = _session(host, port, c2, budget)
        m1 = r1[0] if r1 else b""
        m2 = r2[0] if r2 else b""
        body1 = r1[1] if len(r1) >= 2 else b""
        body2 = r2[1] if len(r2) >= 2 else b""
        grant1 = (
            _is_socks5_method_reply(m1)
            and m1[1] == METHOD_NO_AUTH
            and _socks5_connect_granted(body1)
        )
        grant2 = (
            _is_socks5_method_reply(m2)
            and m2[1] == METHOD_NO_AUTH
            and _socks5_connect_granted(body2)
        )
        if grant1 and grant2:
            connect_hit = True
            connect_kind = "open_proxy"
            connect_detail = (
                "dual SOCKS5 CONNECT to 192.0.2.1:9 granted with METHOD=0x00 (open-proxy façade)"
            )
        elif grant1 or grant2:
            connect_detail = "single TEST-NET CONNECT grant (inconclusive alone)"
        else:
            connect_detail = "TEST-NET CONNECT not granted (ok)"
        if _identical_connect_freeze(body1, body2):
            # Same dual grants also fire connect_facade — count once (de-dupe).
            if connect_hit and connect_kind == "open_proxy":
                state_hit = False
                state_detail = (
                    "identical CONNECT freeze folded into connect_facade (not double-counted)"
                )
            else:
                state_hit = True
                state_detail = "bitwise-identical CONNECT success replies across reconnects"
        else:
            state_detail = "CONNECT success replies not frozen (or incomplete)"

        # Dual SOCKS4 userid grants are open-access / connect_facade — USERID is
        # not authentication (source-policy proxies can grant both).
        low, high = entropy_varied_creds()
        s4_ok = 0
        s4_notes: list[str] = []
        for label, creds in (("low", low), ("high", high)):
            if budget.exhausted():
                s4_notes.append(f"{label}: budget exhausted")
                break
            body, s4err, _ = _session(host, port, [build_socks4_connect(userid=creds[0])], budget)
            rep = body[0] if body else b""
            if s4err and not rep:
                s4_notes.append(f"{label}: {s4err}")
                continue
            if _socks4_granted(rep):
                s4_ok += 1
                s4_notes.append(f"{label}: CD=0x5A")
            elif _is_socks4_reply(rep):
                s4_notes.append(f"{label}: CD=0x{rep[1]:02x}")
            else:
                s4_notes.append(f"{label}: non-SOCKS4 reply")
        if s4_ok >= 2 and not connect_hit:
            connect_hit = True
            connect_kind = "open_proxy"
            connect_detail = (
                "two entropy-varied SOCKS4 userids both granted CONNECT to TEST-NET "
                "(open-access façade; USERID is not auth)"
            )
        auth_detail = (
            "SOCKS5 METHOD=0x00 — USER/PASS not selected; SOCKS4 dual grants "
            "score under connect_facade when present"
            if s4_ok >= 2
            else ("; ".join(s4_notes) if s4_notes else "SOCKS4 path not dual-granted (ok)")
        )

    elif socks5 and method == METHOD_NONE_ACCEPTABLE:
        auth_detail = "METHOD=0xFF — auth not offered (ok)"
        connect_detail = "no CONNECT after 0xFF (ok)"
        state_detail = "METHOD=0xFF rejection (ok)"

    elif socks4_shaped:
        low, high = entropy_varied_creds()
        s4_ok = 0
        userid_notes: list[str] = []
        for label, creds in (("low", low), ("high", high)):
            if budget.exhausted():
                userid_notes.append(f"{label}: budget exhausted")
                break
            body, s4err, _ = _session(host, port, [build_socks4_connect(userid=creds[0])], budget)
            rep = body[0] if body else b""
            if _socks4_granted(rep):
                s4_ok += 1
                userid_notes.append(f"{label}: CD=0x5A")
            elif _is_socks4_reply(rep):
                userid_notes.append(f"{label}: CD=0x{rep[1]:02x}")
            else:
                userid_notes.append(f"{label}: {s4err or 'bad reply'}")
        # SOCKS4 USERID is identifying, not authenticating — dual grants are
        # open-access (connect_facade), not arbitrary_auth.
        connect_hit = s4_ok >= 2
        if connect_hit:
            connect_kind = "open_proxy"
        connect_detail = (
            "two entropy-varied SOCKS4 userids both granted CONNECT "
            "(open-access façade; USERID is not auth)"
            if connect_hit
            else "; ".join(userid_notes)
        )
        auth_detail = "SOCKS4 has no USER/PASS auth; dual grants scored under connect_facade"
        state_detail = "SOCKS4 CD success codes are not scored as state freezes"

    elif socks5:
        auth_detail = f"METHOD=0x{method:02x} not probed for auth"
        connect_detail = f"METHOD=0x{method:02x} not probed for CONNECT"
        state_detail = "no state probe for unsupported METHOD"

    open_proxy = connect_kind == "open_proxy"
    auth_bypass = connect_kind == "auth_bypass"
    connect_fidelity = "high" if auth_bypass else ("medium" if open_proxy else "medium")

    return [
        Indicator(
            id="socks.arbitrary_auth",
            title="SOCKS accepts two entropy-varied credentials or userids",
            category="arbitrary_auth",
            triggered=auth_hit,
            protocol="socks",
            detail=auth_detail,
            evidence=";".join(evidence_bits)[:256],
            remediation=(
                "Reject synthetic USER/PASS pairs; do not grant CONNECT for decoy credentials"
            ),
            # Alone can Confirm via scoped renormalization — gate for independent tell.
            fidelity="high" if auth_hit else "medium",
            requires_corroboration=True if auth_hit else False,
        ),
        Indicator(
            id="socks.state_nonpersist",
            title="SOCKS replies are frozen across reconnects",
            category="state_nonpersist",
            triggered=state_hit,
            protocol="socks",
            detail=state_detail,
            evidence=";".join(evidence_bits)[:256],
            remediation="Build per-request SOCKS CONNECT replies; do not replay identical canned BND blobs",
            fidelity="high" if state_hit else "medium",
        ),
        Indicator(
            id="socks.framing",
            title="SOCKS greeting reply framing is invalid",
            category="static_signature",
            triggered=framing_hit,
            protocol="socks",
            detail=framing_detail,
            evidence=_evidence_hex(raw),
            remediation="Reply with a SOCKS5 method selection (VER=5) or SOCKS4 VN=0 reply",
            fidelity="high",
        ),
        Indicator(
            id="socks.method_facade",
            title="SOCKS5 method selection ignores the client's offered methods",
            category="static_signature",
            triggered=method_hit,
            protocol="socks",
            detail=method_detail,
            evidence=_evidence_hex(raw, 32),
            remediation="Select a METHOD from the client's offered list, or return 0xFF (RFC 1928)",
            fidelity="high",
        ),
        Indicator(
            id="socks.connect_facade",
            title="SOCKS grants CONNECT as an open-proxy or auth-bypass façade",
            category="static_signature",
            triggered=connect_hit,
            protocol="socks",
            detail=connect_detail,
            evidence=";".join(evidence_bits)[:256],
            remediation=(
                "Complete RFC 1929 when METHOD=0x02 is selected; refuse CONNECT to "
                "unauthenticated clients; avoid open TEST-NET grants on decoys"
            ),
            fidelity=connect_fidelity if connect_hit else "medium",
            # Open-proxy grants need an independent deception tell before Confirm.
            requires_corroboration=True if open_proxy else False,
        ),
        Indicator(
            id="socks.silent_accept",
            title="SOCKS port TCP accepts then returns no response",
            category="static_signature",
            triggered=False,
            protocol="socks",
            detail="bytes received (not silent)",
            fidelity="high",
        ),
        Indicator(
            id="socks.stock_payload",
            title="SOCKS reply matches a stock honeypot lure",
            category="static_signature",
            triggered=stock_hit,
            protocol="socks",
            detail=f"matched lure {lure!r}" if stock_hit else "no stock lure token",
            evidence=lure,
            remediation="Avoid canned honeypot lure strings in SOCKS replies",
            fidelity="medium",
            requires_corroboration=True if stock_hit else False,
        ),
    ]


__all__ = [
    "AUTH_SUCCESS",
    "AUTH_VER",
    "METHOD_NO_AUTH",
    "METHOD_NONE_ACCEPTABLE",
    "METHOD_USER_PASS",
    "REP_SUCCEEDED",
    "SOCKS4_GRANTED",
    "SOCKS4_REJECTED",
    "SOCKS4_VER",
    "SOCKS5_VER",
    "build_socks4_connect",
    "build_socks5_connect",
    "build_socks5_greeting",
    "build_socks5_userpass",
    "probe_socks",
]
