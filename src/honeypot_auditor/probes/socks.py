"""SOCKS4 / SOCKS5 fingerprint engine (RFC 1928 / 1929 / SOCKS4).

RFC-behavioral strategies (circuit-level proxy façade — never tunnels payload):
  · arbitrary_auth — two entropy-varied USERNAME/PASSWORD pairs both STATUS=0
    (SOCKS5 method 0x02), or two SOCKS4 userids both granted CONNECT
  · state_nonpersist — bitwise-identical method-selection / grant replies across
    reconnects with distinct client identity
  · static_signature — greeting framing · method not in offered list ·
    CONNECT granted to TEST-NET without completing advertised auth ·
    silent TCP accept · stock lure tokens (gated)

TCP/1080 (lab 11080). CONNECT targets 192.0.2.1:9 (TEST-NET / discard) only;
never forwards client bytes through the tunnel. See docs/strategies/socks/.
"""

from __future__ import annotations

import struct
from contextlib import closing

from honeypot_auditor.models import Indicator, skipped_indicator
from honeypot_auditor.netutil import closed_reason
from honeypot_auditor.probes.common import (
    entropy_varied_creds,
    is_safe_mode,
    jittered_reconnect_pause,
    skip_suite,
)
from honeypot_auditor.proxy_transport import create_connection
from honeypot_auditor.settings import settings

SOCKS5_VER = 0x05
SOCKS4_VER = 0x04
METHOD_NO_AUTH = 0x00
METHOD_USER_PASS = 0x02
METHOD_NONE_ACCEPTABLE = 0xFF
AUTH_VER = 0x01
AUTH_SUCCESS = 0x00
CMD_CONNECT = 0x01
ATYP_IPV4 = 0x01
REP_SUCCEEDED = 0x00
SOCKS4_GRANTED = 0x5A
SOCKS4_REJECTED = 0x5B

# Documentation TEST-NET-1 + discard port — never a live service we intend to use.
_PROBE_DST_IP = bytes((192, 0, 2, 1))
_PROBE_DST_PORT = 9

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
    return bytes([SOCKS5_VER, CMD_CONNECT, 0x00, ATYP_IPV4]) + dst_ip + struct.pack(
        "!H", dst_port & 0xFFFF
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


def _recv_some(sock, max_bytes: int = 512) -> bytes:
    try:
        return sock.recv(max_bytes)
    except TimeoutError:
        return b""


def _socks_session(
    host: str,
    port: int,
    payloads: list[bytes],
    *,
    timeout: float | None = None,
) -> tuple[list[bytes], str]:
    """One TCP session: send each payload and collect one reply chunk each."""
    if timeout is None:
        timeout = settings.timeout_seconds
    replies: list[bytes] = []
    try:
        with closing(create_connection(host, port, timeout)) as sock:
            sock.settimeout(timeout)
            for payload in payloads:
                if payload:
                    sock.sendall(payload)
                replies.append(_recv_some(sock))
            return replies, ""
    except (OSError, ImportError) as exc:
        return replies, closed_reason(str(exc))


def _stock_hit(data: bytes) -> str:
    low = data.decode("latin-1", "replace").lower()
    for token in _STOCK_TOKENS:
        if token in low:
            return token
    return ""


def _is_socks5_method_reply(data: bytes) -> bool:
    return len(data) >= 2 and data[0] == SOCKS5_VER


def _is_socks4_reply(data: bytes) -> bool:
    # SOCKS4 replies use VN=0x00 (not 0x04) per the original spec.
    return len(data) >= 8 and data[0] == 0x00 and data[1] in (
        SOCKS4_GRANTED,
        SOCKS4_REJECTED,
        0x5C,
        0x5D,
    )


def _method_in_offer(method: int, offered: tuple[int, ...]) -> bool:
    return method in offered or method == METHOD_NONE_ACCEPTABLE


def _socks5_connect_granted(data: bytes) -> bool:
    return len(data) >= 2 and data[0] == SOCKS5_VER and data[1] == REP_SUCCEEDED


def _socks4_granted(data: bytes) -> bool:
    return _is_socks4_reply(data) and data[1] == SOCKS4_GRANTED


def _auth_status_success(data: bytes) -> bool:
    return len(data) >= 2 and data[0] == AUTH_VER and data[1] == AUTH_SUCCESS


def _identical_success_freeze(a: bytes, b: bytes, *, success: bool) -> bool:
    """Identical canned blobs are a state tell only when they are success grants.

    Honest servers often return the same reject STATUS/REP/CD for every decoy
    identity — that must stay clean.
    """
    return bool(a and b and a == b and success)


def probe_socks(host: str, port: int) -> list[Indicator]:
    offered = (METHOD_NO_AUTH, METHOD_USER_PASS)
    greet = build_socks5_greeting(offered)
    replies, err = _socks_session(host, port, [greet])
    raw = replies[0] if replies else b""

    if err and not raw:
        return skip_suite(_SOCKS_SKIP, closed_reason(err), protocol="socks", error=err)

    silent_socks5 = not err and not raw
    socks5 = _is_socks5_method_reply(raw) if raw else False
    socks4_shaped = _is_socks4_reply(raw) if raw else False

    # SOCKS4-only listeners often mute a SOCKS5 greeting — recover via CONNECT.
    if silent_socks5 or (raw and not (socks5 or socks4_shaped)):
        s4_try, s4err = _socks_session(host, port, [build_socks4_connect(userid="hpaudit")])
        s4_rep = s4_try[0] if s4_try else b""
        if _is_socks4_reply(s4_rep):
            silent_socks5 = False
            socks4_shaped = True
            socks5 = False
            raw = s4_rep
            err = ""
        elif silent_socks5:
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
                        f"no bytes before timeout"
                        + (f" ({s4err})" if s4err else "")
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

    if is_safe_mode():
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
                        evidence=raw[:128].hex(),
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
                out.append(skipped_indicator(iid, title, cat, "safe-mode: handshake-only probe", protocol="socks"))
        return out

    if framing_hit:
        # SOCKS4 recovery already attempted above; still not a speaker.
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
                evidence=raw[:128].hex(),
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
                triggered=stock_hit,
                protocol="socks",
                detail=f"matched lure {lure!r}" if stock_hit else "no stock lure token",
                evidence=lure,
                remediation="Avoid canned honeypot lure strings in SOCKS replies",
                fidelity="medium",
                requires_corroboration=True if stock_hit else False,
            ),
        ]

    method = raw[1] if socks5 and len(raw) >= 2 else -1
    method_hit = False
    method_detail = "method selection ok"
    if socks5:
        if not _method_in_offer(method, offered):
            method_hit = True
            method_detail = (
                f"METHOD=0x{method:02x} was not in offered {[hex(m) for m in offered]}"
            )
        elif method == METHOD_NONE_ACCEPTABLE:
            method_detail = "METHOD=0xFF no acceptable methods (ok)"
        else:
            method_detail = f"METHOD=0x{method:02x} selected from offer"

    # --- arbitrary auth / connect façade ---
    auth_hit = False
    auth_detail = "auth not evaluated"
    connect_hit = False
    connect_detail = "CONNECT façade not evaluated"
    state_hit = False
    state_detail = "state not evaluated"
    evidence_bits: list[str] = [raw[:64].hex()]

    if socks5 and method == METHOD_USER_PASS:
        low, high = entropy_varied_creds()
        ok_count = 0
        notes: list[str] = []
        auth_replies: list[bytes] = []
        for label, creds in (("low", low), ("high", high)):
            user, pwd = creds
            seq = [greet, build_socks5_userpass(user, pwd)]
            reps, aerr = _socks_session(host, port, seq)
            greply = reps[0] if reps else b""
            areply = reps[1] if len(reps) > 1 else b""
            auth_replies.append(areply)
            if aerr and not greply and not areply:
                notes.append(f"{label}: {aerr}")
                continue
            if _auth_status_success(areply):
                ok_count += 1
                notes.append(f"{label}: STATUS=0")
            elif len(areply) >= 2:
                notes.append(f"{label}: STATUS={areply[1]}")
            else:
                notes.append(f"{label}: short/empty auth reply")
        auth_hit = ok_count >= 2
        auth_detail = (
            "two entropy-varied USERNAME/PASSWORD pairs both STATUS=0"
            if auth_hit
            else "; ".join(notes)
        )
        # Identical STATUS=0 blobs are a freeze; identical rejects are honest.
        if len(auth_replies) >= 2 and _identical_success_freeze(
            auth_replies[0],
            auth_replies[1],
            success=_auth_status_success(auth_replies[0]),
        ):
            state_hit = True
            state_detail = "bitwise-identical USER/PASS STATUS=0 replies for distinct credentials"
        evidence_bits.append(f"auth_ok={ok_count}")

        # METHOD=0x02 selected, then CONNECT without RFC 1929 → auth-bypass façade.
        sneaky = [greet, build_socks5_connect()]
        sreps, _serr = _socks_session(host, port, sneaky)
        if (
            len(sreps) >= 2
            and _is_socks5_method_reply(sreps[0])
            and sreps[0][1] == METHOD_USER_PASS
            and _socks5_connect_granted(sreps[1])
        ):
            connect_hit = True
            connect_detail = (
                "CONNECT succeeded after METHOD=0x02 without USER/PASS (RFC 1929 skipped)"
            )
        else:
            connect_detail = "CONNECT without USER/PASS not granted (ok)"

    elif socks5 and method == METHOD_NO_AUTH:
        # Dual SOCKS5 CONNECT grants → open-proxy façade; SOCKS4 dual userid → auth.
        c1 = [greet, build_socks5_connect()]
        r1, _e1 = _socks_session(host, port, c1)
        jittered_reconnect_pause()
        c2 = [build_socks5_greeting((METHOD_NO_AUTH,)), build_socks5_connect()]
        r2, _e2 = _socks_session(host, port, c2)
        body1 = r1[1] if len(r1) >= 2 else b""
        body2 = r2[1] if len(r2) >= 2 else b""
        grant1 = _socks5_connect_granted(body1)
        grant2 = _socks5_connect_granted(body2)
        if grant1 and grant2:
            connect_hit = True
            connect_detail = (
                "dual SOCKS5 CONNECT to 192.0.2.1:9 granted with METHOD=0x00 "
                "(open-proxy façade)"
            )
        elif grant1 or grant2:
            connect_detail = "single TEST-NET CONNECT grant (inconclusive alone)"
        else:
            connect_detail = "TEST-NET CONNECT not granted (ok)"
        if _identical_success_freeze(body1, body2, success=grant1):
            state_hit = True
            state_detail = "bitwise-identical CONNECT success replies across reconnects"
        low, high = entropy_varied_creds()
        s4_ok = 0
        s4_notes: list[str] = []
        s4_bodies: list[bytes] = []
        for label, creds in (("low", low), ("high", high)):
            body, s4err = _socks_session(host, port, [build_socks4_connect(userid=creds[0])])
            rep = body[0] if body else b""
            s4_bodies.append(rep)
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
        auth_hit = s4_ok >= 2
        auth_detail = (
            "two entropy-varied SOCKS4 userids both granted CONNECT to TEST-NET"
            if auth_hit
            else "; ".join(s4_notes) if s4_notes else "SOCKS4 path not granted"
        )
        if not state_hit and len(s4_bodies) >= 2 and _identical_success_freeze(
            s4_bodies[0], s4_bodies[1], success=_socks4_granted(s4_bodies[0])
        ):
            state_hit = True
            state_detail = "bitwise-identical SOCKS4 CD=0x5A replies for distinct userids"

    elif socks5 and method == METHOD_NONE_ACCEPTABLE:
        auth_detail = "METHOD=0xFF — auth not offered (ok)"
        connect_detail = "no CONNECT after 0xFF (ok)"
        state_detail = "METHOD=0xFF rejection (ok)"

    elif socks4_shaped:
        # SOCKS4 speaker (direct or recovered after SOCKS5 miss).
        low, high = entropy_varied_creds()
        s4_ok = 0
        notes: list[str] = []
        bodies: list[bytes] = []
        for label, creds in (("low", low), ("high", high)):
            body, s4err = _socks_session(host, port, [build_socks4_connect(userid=creds[0])])
            rep = body[0] if body else b""
            bodies.append(rep)
            if _socks4_granted(rep):
                s4_ok += 1
                notes.append(f"{label}: CD=0x5A")
            elif _is_socks4_reply(rep):
                notes.append(f"{label}: CD=0x{rep[1]:02x}")
            else:
                notes.append(f"{label}: {s4err or 'bad reply'}")
        auth_hit = s4_ok >= 2
        auth_detail = (
            "two entropy-varied SOCKS4 userids both granted CONNECT"
            if auth_hit
            else "; ".join(notes)
        )
        if len(bodies) >= 2 and _identical_success_freeze(
            bodies[0], bodies[1], success=_socks4_granted(bodies[0])
        ):
            state_hit = True
            state_detail = "bitwise-identical SOCKS4 CD=0x5A replies for distinct userids"
        # Dual SOCKS4 grants are arbitrary_auth only — not connect_facade.
        connect_detail = (
            "SOCKS4 dual CONNECT scored under arbitrary_auth"
            if auth_hit
            else "SOCKS4 CONNECT not dual-granted (ok)"
        )

    elif socks5:
        auth_detail = f"METHOD=0x{method:02x} not probed for auth"
        connect_detail = f"METHOD=0x{method:02x} not probed for CONNECT"
        state_detail = "no state probe for unsupported METHOD"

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
                "Reject synthetic USER/PASS pairs and unknown SOCKS4 userids; "
                "do not grant CONNECT for decoy credentials"
            ),
            fidelity="decisive" if auth_hit else "medium",
        ),
        Indicator(
            id="socks.state_nonpersist",
            title="SOCKS replies are frozen across reconnects",
            category="state_nonpersist",
            triggered=state_hit,
            protocol="socks",
            detail=state_detail,
            evidence=";".join(evidence_bits)[:256],
            remediation="Build per-request SOCKS replies; do not replay identical canned blobs",
            fidelity="high" if state_hit else "medium",
        ),
        Indicator(
            id="socks.framing",
            title="SOCKS greeting reply framing is invalid",
            category="static_signature",
            triggered=framing_hit,
            protocol="socks",
            detail=framing_detail,
            evidence=raw[:128].hex(),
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
            evidence=raw[:32].hex(),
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
            fidelity="high" if connect_hit else "medium",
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
