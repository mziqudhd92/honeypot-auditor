"""BGP fingerprint engine (RFC 4271).

Control-plane only on TCP/179 — never injects routes:

  · arbitrary_auth — dual entropy-varied OPEN (distinct AS + BGP Identifier)
    both answered with peer OPEN (open-peer façade; gated)
  · state_nonpersist — bitwise-identical peer OPEN across reconnects
  · static_signature — framing · version ≠ 4 / stock lure · malformed
    length answered with OPEN/KEEPALIVE instead of NOTIFICATION · silent accept

TCP/179 (lab 1179). OPEN uses documentation AS 64512/64513 and BGP Identifier
192.0.2.1 / 192.0.2.2 (TEST-NET-1). Never sends UPDATE. See docs/strategies/bgp/.
"""

from __future__ import annotations

import struct
from typing import Any

from honeypot_auditor.models import Indicator, skipped_indicator
from honeypot_auditor.netutil import closed_reason, tcp_roundtrips, tcp_transact
from honeypot_auditor.probes.common import is_safe_mode, jittered_reconnect_pause, skip_suite

BGP_MARKER = b"\xff" * 16
BGP_HEADER_LEN = 19
TYPE_OPEN = 1
TYPE_UPDATE = 2
TYPE_NOTIFICATION = 3
TYPE_KEEPALIVE = 4
BGP_VERSION = 4

# Private/documentation ASNs + TEST-NET-1 identifiers — never production peers.
_PROBE_AS_A = 64512
_PROBE_AS_B = 64513
_PROBE_BGP_ID_A = bytes((192, 0, 2, 1))
_PROBE_BGP_ID_B = bytes((192, 0, 2, 2))
_PROBE_HOLD_TIME = 90

_BGP_SKIP = (
    (
        "bgp.framing",
        "BGP reply framing is invalid",
        "static_signature",
    ),
    (
        "bgp.version_facade",
        "BGP OPEN version is not RFC 4271 version 4",
        "static_signature",
    ),
    (
        "bgp.open_facade",
        "BGP accepts dual entropy-varied OPEN peers",
        "arbitrary_auth",
    ),
    (
        "bgp.open_freeze",
        "BGP OPEN replies are frozen across reconnects",
        "state_nonpersist",
    ),
    (
        "bgp.notification_stub",
        "BGP answers malformed messages with OPEN/KEEPALIVE instead of NOTIFICATION",
        "static_signature",
    ),
    (
        "bgp.silent_accept",
        "BGP port TCP accepts then returns no response",
        "static_signature",
    ),
)

_STOCK_TOKENS = (
    "honeypot",
    "bgp honeypot",
    "fake bgp",
    "dionaea",
    "opencanary",
    "conpot",
    "honeytrap",
    "exabgp honeypot",
)


def _header(msg_type: int, body: bytes = b"") -> bytes:
    length = BGP_HEADER_LEN + len(body)
    return BGP_MARKER + struct.pack("!HB", length, msg_type & 0xFF) + body


def build_open(
    *,
    my_as: int = _PROBE_AS_A,
    hold_time: int = _PROBE_HOLD_TIME,
    bgp_id: bytes = _PROBE_BGP_ID_A,
    version: int = BGP_VERSION,
    opt_params: bytes = b"",
) -> bytes:
    """BGP OPEN (RFC 4271 §4.2). ``bgp_id`` must be 4 bytes (IPv4)."""
    if len(bgp_id) != 4:
        raise ValueError("BGP Identifier must be 4 bytes")
    body = (
        bytes([version & 0xFF])
        + struct.pack("!HH", my_as & 0xFFFF, hold_time & 0xFFFF)
        + bgp_id
        + bytes([len(opt_params) & 0xFF])
        + opt_params
    )
    return _header(TYPE_OPEN, body)


def build_keepalive() -> bytes:
    return _header(TYPE_KEEPALIVE)


def build_malformed_length() -> bytes:
    """Length field claims 20 bytes but body is truncated — should draw NOTIFICATION."""
    return BGP_MARKER + struct.pack("!HB", 20, TYPE_OPEN) + b"\x04"


def iter_bgp_messages(data: bytes) -> list[dict[str, Any]]:
    """Split a TCP byte stream into BGP messages (best-effort)."""
    out: list[dict[str, Any]] = []
    offset = 0
    while offset + BGP_HEADER_LEN <= len(data):
        if data[offset : offset + 16] != BGP_MARKER:
            # Skip until next candidate marker.
            nxt = data.find(BGP_MARKER, offset + 1)
            if nxt < 0:
                break
            offset = nxt
            continue
        length, msg_type = struct.unpack_from("!HB", data, offset + 16)
        if length < BGP_HEADER_LEN or length > 4096:
            out.append(
                {
                    "type": msg_type,
                    "length": length,
                    "raw": data[offset : offset + BGP_HEADER_LEN],
                    "body": b"",
                    "valid_header": False,
                }
            )
            break
        if offset + length > len(data):
            # Truncated — keep partial for framing evidence.
            chunk = data[offset:]
            out.append(
                {
                    "type": msg_type,
                    "length": length,
                    "raw": chunk,
                    "body": chunk[BGP_HEADER_LEN:],
                    "valid_header": False,
                }
            )
            break
        chunk = data[offset : offset + length]
        out.append(
            {
                "type": msg_type,
                "length": length,
                "raw": chunk,
                "body": chunk[BGP_HEADER_LEN:],
                "valid_header": True,
            }
        )
        offset += length
    return out


def parse_open(body: bytes) -> dict[str, Any] | None:
    if len(body) < 10:
        return None
    version = body[0]
    my_as, hold = struct.unpack_from("!HH", body, 1)
    bgp_id = body[5:9]
    opt_len = body[9]
    start = 10
    if opt_len and body[10:11] == b"\xff":
        if len(body) < 13:
            return None
        opt_len = int.from_bytes(body[11:13], "big")
        start = 13
    if len(body) != start + opt_len:
        return None
    opts = body[start:]
    return {
        "version": version,
        "my_as": my_as,
        "hold_time": hold,
        "bgp_id": bgp_id,
        "opt_params": opts,
    }


def _stock_hit(data: bytes) -> str:
    low = data.decode("latin-1", "replace").lower()
    for token in _STOCK_TOKENS:
        if token in low:
            return token
    return ""


def _first_of_type(messages: list[dict[str, Any]], msg_type: int) -> dict[str, Any] | None:
    for msg in messages:
        if msg.get("valid_header") and msg.get("type") == msg_type:
            return msg
    return None


def _has_type(messages: list[dict[str, Any]], msg_type: int) -> bool:
    return _first_of_type(messages, msg_type) is not None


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
        protocol="bgp",
        detail=detail,
        evidence=evidence,
        fidelity=fidelity,
        requires_corroboration=requires_corroboration,
        remediation=(
            "Speak RFC 4271 BGP honestly: version 4 OPEN, NOTIFICATION on "
            "malformed messages, per-session OPEN fields, and configured-neighbor "
            "policy — never inject routes from this probe"
        ),
    )


def _spec(ind_id: str) -> tuple[str, str, str]:
    for row in _BGP_SKIP:
        if row[0] == ind_id:
            return row
    raise KeyError(ind_id)


def _framing_fail_suite(data: bytes, detail: str) -> list[Indicator]:
    out: list[Indicator] = []
    reason = "not a BGP speaker"
    for spec in _BGP_SKIP:
        if spec[0] == "bgp.framing":
            out.append(
                _ind(
                    spec,
                    triggered=True,
                    detail=detail,
                    evidence=data[:64].hex(),
                    fidelity="high",
                )
            )
        elif spec[0] == "bgp.silent_accept":
            out.append(
                _ind(
                    spec,
                    triggered=False,
                    detail="bytes received (not silent)",
                )
            )
        else:
            out.append(skipped_indicator(*spec, reason, protocol="bgp"))
    return out


def probe_bgp(host: str, port: int) -> list[Indicator]:
    open_a = build_open(my_as=_PROBE_AS_A, bgp_id=_PROBE_BGP_ID_A)
    baseline, err = tcp_transact(host, port, open_a)
    if err and not baseline:
        return [
            skipped_indicator(*spec, closed_reason(err), protocol="bgp", error=err)
            for spec in _BGP_SKIP
        ]

    if not baseline:
        # TCP accept with no BGP bytes — silent façade.
        return [
            _ind(
                _spec("bgp.framing"),
                triggered=False,
                detail="no BGP bytes after OPEN (silent TCP accept)",
            ),
            skipped_indicator(
                *_spec("bgp.version_facade"),
                "silent TCP accept",
                protocol="bgp",
            ),
            skipped_indicator(
                *_spec("bgp.open_facade"),
                "silent TCP accept",
                protocol="bgp",
            ),
            skipped_indicator(
                *_spec("bgp.open_freeze"),
                "silent TCP accept",
                protocol="bgp",
            ),
            skipped_indicator(
                *_spec("bgp.notification_stub"),
                "silent TCP accept",
                protocol="bgp",
            ),
            _ind(
                _spec("bgp.silent_accept"),
                triggered=True,
                detail="TCP accept; BGP OPEN sent; no bytes before timeout",
                fidelity="high",
            ),
        ]

    messages = iter_bgp_messages(baseline)
    peer_open = _first_of_type(messages, TYPE_OPEN)
    if peer_open is None and (
        (len(baseline) < BGP_HEADER_LEN and BGP_MARKER.startswith(baseline[:16]))
        or any(
            m["type"] == TYPE_OPEN
            and BGP_HEADER_LEN <= m["length"] <= 4096
            and len(m["raw"]) < m["length"]
            for m in messages
        )
    ):
        return skip_suite(_BGP_SKIP, "incomplete BGP OPEN reply", protocol="bgp")
    if peer_open is None and not any(m.get("valid_header") for m in messages):
        return _framing_fail_suite(
            baseline,
            f"unrecognized BGP reply ({len(baseline)} bytes)",
        )

    # Peer may answer NOTIFICATION-only (policy reject) — still a BGP speaker.
    if peer_open is None:
        if _has_type(messages, TYPE_NOTIFICATION) or _has_type(messages, TYPE_KEEPALIVE):
            framing_detail = (
                "BGP speaker replied without OPEN "
                f"(types={[m.get('type') for m in messages if m.get('valid_header')]})"
            )
        else:
            return _framing_fail_suite(
                baseline,
                f"no valid BGP OPEN in reply ({len(baseline)} bytes)",
            )
        open_body = b""
        parsed: dict[str, Any] | None = None
    else:
        framing_detail = f"BGP OPEN length={peer_open['length']}"
        open_body = bytes(peer_open["body"])
        parsed = parse_open(open_body)
        if parsed is None:
            return skip_suite(_BGP_SKIP, "invalid BGP OPEN body", protocol="bgp")

    evidence = baseline[:80].hex()

    if is_safe_mode():
        reason = "safe-mode: handshake-only probe"
        out: list[Indicator] = []
        for spec in _BGP_SKIP:
            if spec[0] == "bgp.framing":
                out.append(
                    _ind(
                        spec,
                        triggered=False,
                        detail=framing_detail,
                        evidence=evidence,
                    )
                )
            elif spec[0] == "bgp.silent_accept":
                out.append(
                    _ind(
                        spec,
                        triggered=False,
                        detail="safe-mode: handshake-only probe",
                    )
                )
            else:
                out.append(skipped_indicator(*spec, reason, protocol="bgp"))
        return out

    version_hit = False
    version_detail = "OPEN not present (NOTIFICATION/KEEPALIVE-only reply)"
    version_requires = False
    stock = _stock_hit(baseline)
    if parsed is not None:
        version = int(parsed["version"])
        version_hit = version != BGP_VERSION
        version_detail = (
            f"OPEN version {version} (expected {BGP_VERSION})"
            if version_hit
            else f"OPEN version {version}"
        )
        if stock:
            if not version_hit:
                version_hit = True
                version_detail = f"stock lure token {stock!r} in BGP reply"
                version_requires = True
            else:
                version_detail = f"{version_detail}; stock lure token {stock!r}"
    elif stock:
        version_hit = True
        version_detail = f"stock lure token {stock!r} in BGP reply"
        version_requires = True

    # Session: OPEN + KEEPALIVE + malformed length.
    replies, _sess_err = tcp_roundtrips(
        host,
        port,
        [open_a, build_keepalive(), build_malformed_length()],
    )
    open_raw = replies[0] if replies else b""
    # keepalive reply unused for scoring beyond stub path
    mal_raw = replies[2] if len(replies) > 2 else b""

    open_msgs = iter_bgp_messages(open_raw)
    open_msg = _first_of_type(open_msgs, TYPE_OPEN)
    open_body_a = bytes(open_msg["body"]) if open_msg else b""
    open_accepted_a = parse_open(open_body_a) is not None

    stub_hit = False
    stub_detail = "malformed length unanswered or NOTIFICATION (ok)"
    mal_msgs = iter_bgp_messages(mal_raw)
    if mal_raw:
        if _has_type(mal_msgs, TYPE_NOTIFICATION):
            stub_detail = "malformed length drew NOTIFICATION (ok)"
        elif _has_type(mal_msgs, TYPE_OPEN) or _has_type(mal_msgs, TYPE_KEEPALIVE):
            stub_hit = True
            stub_detail = "malformed length answered with OPEN/KEEPALIVE (not NOTIFICATION)"
        elif any(m.get("valid_header") for m in mal_msgs):
            stub_detail = (
                f"malformed length reply types="
                f"{[m.get('type') for m in mal_msgs if m.get('valid_header')]}"
            )
        else:
            stub_detail = f"malformed length drew non-BGP bytes ({len(mal_raw)})"

    # Reconnect with distinct AS + BGP Identifier.
    jittered_reconnect_pause()
    open_b = build_open(my_as=_PROBE_AS_B, bgp_id=_PROBE_BGP_ID_B)
    raw_b, _err_b = tcp_transact(host, port, open_b)
    msgs_b = iter_bgp_messages(raw_b)
    open_msg_b = _first_of_type(msgs_b, TYPE_OPEN)
    open_body_b = bytes(open_msg_b["body"]) if open_msg_b else b""
    open_accepted_b = parse_open(open_body_b) is not None

    open_hit = bool(open_accepted_a and open_accepted_b)
    open_detail = (
        (
            f"OPEN peers AS {_PROBE_AS_A}/{_PROBE_AS_B} with TEST-NET BGP-IDs "
            "both answered with peer OPEN (open-peer façade)"
        )
        if open_hit
        else (
            f"open_a={'OPEN' if open_accepted_a else 'no-OPEN'}; "
            f"open_b={'OPEN' if open_accepted_b else 'no-OPEN'}"
        )
    )

    freeze_hit = bool(open_body_a and open_body_b and open_body_a == open_body_b and open_hit)
    # Same dual OPEN façade already scored — fold freeze into open_facade.
    if freeze_hit and open_hit:
        freeze_hit = False
        freeze_detail = "identical OPEN freeze folded into open_facade (not double-counted)"
    elif open_body_a and open_body_b and open_body_a == open_body_b:
        freeze_hit = True
        freeze_detail = "bitwise-identical peer OPEN bodies across reconnects"
    else:
        freeze_detail = "OPEN bodies not frozen (or incomplete)"

    return [
        _ind(
            _spec("bgp.framing"),
            triggered=False,
            detail=framing_detail,
            evidence=evidence,
            fidelity="high",
        ),
        _ind(
            _spec("bgp.version_facade"),
            triggered=version_hit,
            detail=version_detail,
            evidence=evidence,
            fidelity="medium" if version_requires else "high",
            requires_corroboration=version_requires,
        ),
        _ind(
            _spec("bgp.open_facade"),
            triggered=open_hit,
            detail=open_detail,
            evidence=(open_body_a[:24] + open_body_b[:24]).hex(),
            fidelity="medium",
            requires_corroboration=True if open_hit else False,
        ),
        _ind(
            _spec("bgp.open_freeze"),
            triggered=freeze_hit,
            detail=freeze_detail,
            evidence=(open_body_a[:32] + open_body_b[:32]).hex(),
            fidelity="high" if freeze_hit else "medium",
        ),
        _ind(
            _spec("bgp.notification_stub"),
            triggered=stub_hit,
            detail=stub_detail,
            evidence=(mal_raw[:40].hex() if mal_raw else ""),
            fidelity="high",
        ),
        _ind(
            _spec("bgp.silent_accept"),
            triggered=False,
            detail="bytes received (not silent)",
            fidelity="high",
        ),
    ]


__all__ = [
    "BGP_MARKER",
    "BGP_VERSION",
    "TYPE_KEEPALIVE",
    "TYPE_NOTIFICATION",
    "TYPE_OPEN",
    "TYPE_UPDATE",
    "_BGP_SKIP",
    "build_keepalive",
    "build_malformed_length",
    "build_open",
    "iter_bgp_messages",
    "parse_open",
    "probe_bgp",
]
