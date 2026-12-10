"""NFSv4+ fingerprint engine (RFC 7530 / RFC 5531).

TCP/2049 only — never UDP, never portmapper (111) / mountd:

  · arbitrary_auth — dual entropy-varied non-NFS program numbers both
    MSG_ACCEPTED SUCCESS (program façade; gated)
  · state_nonpersist — bitwise-identical RPC replies across distinct XIDs
  · static_signature — RPC record-marking / reply framing · illegal NFS
    version accepted · silent TCP accept · stock lure tokens

NULL procedure only (never COMPOUND READ/WRITE/CREATE/REMOVE). Lab 12049.
See docs/strategies/nfs/.
"""

from __future__ import annotations

import secrets
import struct
from dataclasses import dataclass

from honeypot_auditor.models import Indicator, skipped_indicator
from honeypot_auditor.netutil import closed_reason, tcp_transact
from honeypot_auditor.probes.common import is_safe_mode, jittered_reconnect_pause, skip_suite

NFS_PROGRAM = 100003
PORTMAP_PROGRAM = 100000
MOUNT_PROGRAM = 100005
RPC_VERSION = 2
NFS_V4 = 4
PROC_NULL = 0

MSG_CALL = 0
MSG_REPLY = 1
MSG_ACCEPTED = 0
ACCEPT_SUCCESS = 0
ACCEPT_PROG_UNAVAIL = 1
ACCEPT_PROG_MISMATCH = 2

AUTH_NULL = 0

_NFS_SKIP = (
    (
        "nfs.framing",
        "NFS RPC reply framing is invalid",
        "static_signature",
    ),
    (
        "nfs.version_facade",
        "NFS accepts an illegal program version on NULL",
        "static_signature",
    ),
    (
        "nfs.program_facade",
        "NFS accepts dual non-NFS RPC programs as SUCCESS",
        "arbitrary_auth",
    ),
    (
        "nfs.xid_freeze",
        "NFS RPC replies are frozen across distinct XIDs",
        "state_nonpersist",
    ),
    (
        "nfs.silent_accept",
        "NFS port TCP accepts then returns no response",
        "static_signature",
    ),
    (
        "nfs.stock_payload",
        "NFS reply matches a stock honeypot lure",
        "static_signature",
    ),
)

_STOCK_TOKENS = (
    "honeypot",
    "nfs honeypot",
    "fake nfs",
    "opencanary",
    "dionaea",
    "conpot",
    "honeytrap",
    "cowrie",
)


@dataclass(frozen=True)
class RpcReply:
    xid: int
    reply_stat: int
    accept_stat: int | None
    raw_body: bytes


def _u32(n: int) -> bytes:
    return struct.pack("!I", n & 0xFFFFFFFF)


def _opaque_auth_null() -> bytes:
    return _u32(AUTH_NULL) + _u32(0)


def pack_record(message: bytes) -> bytes:
    """ONC RPC TCP record marking: last-fragment bit + 31-bit length (RFC 5531 §11)."""
    if len(message) > 0x7FFFFFFF:
        raise ValueError("RPC message too large for record marking")
    return struct.pack("!I", 0x80000000 | len(message)) + message


def unpack_record(data: bytes) -> tuple[bytes, str]:
    """Return ``(message, error)``. Empty message with error describes the fault."""
    fragments: list[bytes] = []
    offset = total = 0
    for _ in range(64):
        if len(data) - offset < 4:
            return b"", "incomplete RPC record header"
        header = struct.unpack_from("!I", data, offset)[0]
        length = header & 0x7FFFFFFF
        total += length
        offset += 4
        if total > 65535:
            return b"", "RPC record exceeds probe byte limit"
        if len(data) - offset < length:
            return b"", "incomplete RPC fragment"
        fragments.append(data[offset : offset + length])
        offset += length
        if header & 0x80000000:
            return b"".join(fragments), ""
    return b"", "RPC record exceeds probe fragment limit"


def build_null_call(
    *,
    xid: int | None = None,
    prog: int = NFS_PROGRAM,
    vers: int = NFS_V4,
    proc: int = PROC_NULL,
) -> bytes:
    """Build a record-marked RPC CALL for procedure 0 (NULL)."""
    rid = secrets.randbelow(0xFFFFFFFF) if xid is None else int(xid) & 0xFFFFFFFF
    message = (
        _u32(rid)
        + _u32(MSG_CALL)
        + _u32(RPC_VERSION)
        + _u32(prog)
        + _u32(vers)
        + _u32(proc)
        + _opaque_auth_null()
        + _opaque_auth_null()
    )
    return pack_record(message)


def build_null_success_reply(*, xid: int) -> bytes:
    """Test helper: MSG_ACCEPTED SUCCESS reply for NULL."""
    message = (
        _u32(xid)
        + _u32(MSG_REPLY)
        + _u32(MSG_ACCEPTED)
        + _opaque_auth_null()
        + _u32(ACCEPT_SUCCESS)
    )
    return pack_record(message)


def build_prog_unavail_reply(*, xid: int) -> bytes:
    message = (
        _u32(xid)
        + _u32(MSG_REPLY)
        + _u32(MSG_ACCEPTED)
        + _opaque_auth_null()
        + _u32(ACCEPT_PROG_UNAVAIL)
    )
    return pack_record(message)


def build_prog_mismatch_reply(*, xid: int, low: int = NFS_V4, high: int = NFS_V4) -> bytes:
    message = (
        _u32(xid)
        + _u32(MSG_REPLY)
        + _u32(MSG_ACCEPTED)
        + _opaque_auth_null()
        + _u32(ACCEPT_PROG_MISMATCH)
        + _u32(low)
        + _u32(high)
    )
    return pack_record(message)


def parse_rpc_reply(data: bytes) -> RpcReply | None:
    """Parse a record-marked RPC REPLY; return None if framing is invalid."""
    body, err = unpack_record(data)
    if err or not body:
        return None
    if len(body) < 12:
        return None
    xid, msg_type, reply_stat = struct.unpack("!III", body[:12])
    if msg_type != MSG_REPLY or reply_stat not in (0, 1):
        return None
    if reply_stat != MSG_ACCEPTED:
        if len(body) < 16:
            return None
        reject_stat = struct.unpack_from("!I", body, 12)[0]
        required = {0: 24, 1: 20}.get(reject_stat)
        if required is None or len(body) < required:
            return None
        return RpcReply(xid=xid, reply_stat=reply_stat, accept_stat=None, raw_body=body)
    # verf + accept_stat
    if len(body) < 20:
        return None
    _flavor, verf_len = struct.unpack("!II", body[12:20])
    if verf_len > 400:
        return None
    pad = (4 - (verf_len % 4)) % 4
    pos = 20 + verf_len + pad
    if pos + 4 > len(body):
        return None
    accept_stat = struct.unpack("!I", body[pos : pos + 4])[0]
    if accept_stat > 5 or (accept_stat == ACCEPT_PROG_MISMATCH and pos + 12 > len(body)):
        return None
    return RpcReply(xid=xid, reply_stat=reply_stat, accept_stat=accept_stat, raw_body=body)


def _stock_hit(data: bytes) -> str | None:
    low = data.decode("utf-8", "replace").lower()
    for tok in _STOCK_TOKENS:
        if tok in low:
            return tok
    return None


def _spec(ind_id: str) -> tuple[str, str, str]:
    for row in _NFS_SKIP:
        if row[0] == ind_id:
            return row
    raise KeyError(ind_id)


def _ind(
    spec: tuple[str, str, str],
    *,
    triggered: bool,
    detail: str,
    evidence: str = "",
    fidelity: str = "medium",
    requires_corroboration: bool = False,
    skipped: bool = False,
    skip_reason: str = "",
) -> Indicator:
    return Indicator(
        id=spec[0],
        title=spec[1],
        category=spec[2],
        triggered=triggered,
        skipped=skipped,
        skip_reason=skip_reason,
        protocol="nfs",
        detail=detail,
        evidence=evidence,
        remediation=(
            "Speak RFC 5531 RPC over TCP record marking on 2049; reject non-NFS "
            "programs with PROG_UNAVAIL; echo XID; never answer illegal NFS versions "
            "with SUCCESS"
        ),
        fidelity=fidelity,
        requires_corroboration=requires_corroboration,
    )


def _tcp_null(
    host: str,
    port: int,
    *,
    xid: int | None = None,
    prog: int = NFS_PROGRAM,
    vers: int = NFS_V4,
) -> tuple[bytes, RpcReply | None, str, int]:
    rid = secrets.randbelow(0xFFFFFFFF) if xid is None else int(xid) & 0xFFFFFFFF
    payload = build_null_call(xid=rid, prog=prog, vers=vers)
    raw, err = tcp_transact(host, port, payload)
    if err:
        return raw, None, closed_reason(err), rid
    if not raw:
        return b"", None, "", rid
    return raw, parse_rpc_reply(raw), "", rid


def probe_nfs(host: str, port: int) -> list[Indicator]:
    """NFSv4+ TCP/2049 — NULL-only ONC RPC façade checks."""
    base_raw, base_msg, base_err, base_xid = _tcp_null(host, port)
    if base_err:
        return skip_suite(_NFS_SKIP, base_err, protocol="nfs", error=base_err)

    if not base_raw:
        return [
            _ind(
                _spec("nfs.framing"),
                triggered=False,
                detail="no RPC bytes after NULL (silent TCP accept)",
            ),
            skipped_indicator(*_spec("nfs.version_facade"), "silent TCP accept", protocol="nfs"),
            skipped_indicator(*_spec("nfs.program_facade"), "silent TCP accept", protocol="nfs"),
            skipped_indicator(*_spec("nfs.xid_freeze"), "silent TCP accept", protocol="nfs"),
            _ind(
                _spec("nfs.silent_accept"),
                triggered=True,
                detail="TCP accept; NFSv4 NULL sent; no bytes before timeout",
                fidelity="high",
            ),
            skipped_indicator(*_spec("nfs.stock_payload"), "silent TCP accept", protocol="nfs"),
        ]

    evidence = base_raw[:80].hex()
    if base_msg is None:
        _, record_error = unpack_record(base_raw)
        if record_error.startswith("incomplete"):
            return skip_suite(_NFS_SKIP, record_error, protocol="nfs")
        framing_detail = f"unrecognized RPC reply ({len(base_raw)} bytes)"
        out: list[Indicator] = []
        for spec in _NFS_SKIP:
            if spec[0] == "nfs.framing":
                out.append(
                    _ind(
                        spec,
                        triggered=True,
                        detail=framing_detail,
                        evidence=evidence,
                        fidelity="high",
                    )
                )
            elif spec[0] == "nfs.silent_accept":
                out.append(
                    _ind(
                        spec,
                        triggered=False,
                        detail="bytes received (not silent)",
                        evidence=evidence,
                    )
                )
            elif spec[0] == "nfs.stock_payload":
                stock = _stock_hit(base_raw)
                stock_hit = bool(stock)
                out.append(
                    _ind(
                        spec,
                        triggered=stock_hit,
                        detail=(
                            f"stock lure token {stock!r} in non-RPC reply"
                            if stock_hit
                            else "no stock lure token"
                        ),
                        evidence=evidence,
                        requires_corroboration=stock_hit,
                        fidelity="medium",
                    )
                )
            else:
                out.append(skipped_indicator(*spec, "not an RPC REPLY speaker", protocol="nfs"))
        return out

    framing_detail = (
        f"RPC REPLY xid={base_msg.xid} reply_stat={base_msg.reply_stat} "
        f"accept_stat={base_msg.accept_stat}"
    )
    if is_safe_mode():
        reason = "safe-mode: handshake-only probe"
        safe_out: list[Indicator] = []
        for spec in _NFS_SKIP:
            if spec[0] == "nfs.framing":
                safe_out.append(
                    _ind(
                        spec,
                        triggered=False,
                        detail=framing_detail,
                        evidence=evidence,
                    )
                )
            elif spec[0] == "nfs.silent_accept":
                safe_out.append(
                    _ind(
                        spec,
                        triggered=False,
                        detail="safe-mode: handshake-only probe",
                    )
                )
            else:
                safe_out.append(skipped_indicator(*spec, reason, protocol="nfs"))
        return safe_out

    # --- illegal NFS version still SUCCESS ---
    bad_vers = 99
    ver_raw, ver_msg, ver_err, ver_xid = _tcp_null(host, port, vers=bad_vers)
    version_skipped = ver_msg is None or ver_msg.xid != ver_xid
    version_hit = False
    if ver_msg is None or ver_msg.xid != ver_xid:
        version_detail = ver_err or "no matching RPC reply"
    elif ver_msg.reply_stat == MSG_ACCEPTED and ver_msg.accept_stat == ACCEPT_SUCCESS:
        version_hit = True
        version_detail = f"NULL with NFS vers={bad_vers} returned SUCCESS (expected PROG_MISMATCH)"
    else:
        version_detail = f"illegal vers rejected (accept_stat={ver_msg.accept_stat})"

    # --- dual non-NFS programs both SUCCESS (gated) ---
    prog_a_raw, parsed_a, err_a, xid_a = _tcp_null(host, port, prog=PORTMAP_PROGRAM)
    jittered_reconnect_pause()
    prog_b_raw, parsed_b, err_b, xid_b = _tcp_null(host, port, prog=MOUNT_PROGRAM)
    prog_skipped = True
    prog_success = False
    prog_detail = "no matching pair of RPC replies"
    if (
        parsed_a is not None
        and parsed_a.xid == xid_a
        and parsed_b is not None
        and parsed_b.xid == xid_b
    ):
        prog_skipped = False
        prog_success = (
            parsed_a.reply_stat == parsed_b.reply_stat == MSG_ACCEPTED
            and parsed_a.accept_stat == parsed_b.accept_stat == ACCEPT_SUCCESS
        )
        prog_detail = (
            "portmap(100000) and mountd(100005) NULL both returned SUCCESS on 2049"
            if prog_success
            else "non-NFS programs were not both accepted as SUCCESS"
        )

    # --- XID freeze / reply clone (also catch baseline non-echo) ---
    freeze_hit = False
    freeze_detail = "XID freeze not evaluated"
    freeze_skipped = False
    if base_msg.xid != base_xid:
        freeze_hit = True
        freeze_detail = f"baseline reply XID {base_msg.xid} did not echo request XID {base_xid}"

    xid_b = (base_xid + 0x11111111) & 0xFFFFFFFF
    jittered_reconnect_pause()
    clone_raw, clone_msg, clone_err, sent_xid = _tcp_null(host, port, xid=xid_b)
    if not freeze_hit:
        if clone_msg is None:
            freeze_skipped = True
            freeze_detail = clone_err or "no valid second NULL reply (inconclusive)"
        elif clone_msg.xid != sent_xid:
            freeze_hit = True
            freeze_detail = f"reply XID {clone_msg.xid} did not echo request XID {sent_xid}"
        else:
            freeze_detail = "distinct XIDs produced distinct RPC replies (ok)"

    stock = _stock_hit(base_raw)
    stock_hit = bool(stock)

    return [
        _ind(
            _spec("nfs.framing"),
            triggered=False,
            detail=framing_detail,
            evidence=evidence,
        ),
        _ind(
            _spec("nfs.version_facade"),
            triggered=version_hit,
            detail=version_detail,
            evidence=(ver_raw[:80].hex() if ver_raw else evidence),
            skipped=version_skipped,
            skip_reason=version_detail if version_skipped else "",
            fidelity="high" if version_hit else "medium",
        ),
        _ind(
            _spec("nfs.program_facade"),
            triggered=prog_success,
            detail=prog_detail,
            evidence=f"a={prog_a_raw[:40].hex()} b={prog_b_raw[:40].hex()}",
            skipped=prog_skipped,
            skip_reason=("; ".join(x for x in (err_a, err_b) if x) or prog_detail)
            if prog_skipped
            else "",
            fidelity="medium",
            requires_corroboration=True,
        ),
        _ind(
            _spec("nfs.xid_freeze"),
            triggered=freeze_hit,
            detail=freeze_detail,
            evidence=(
                f"base={base_raw[:40].hex()} clone={clone_raw[:40].hex()}"
                if clone_raw
                else evidence
            ),
            skipped=freeze_skipped and not freeze_hit,
            skip_reason=freeze_detail if (freeze_skipped and not freeze_hit) else "",
            fidelity="high" if freeze_hit else "medium",
        ),
        _ind(
            _spec("nfs.silent_accept"),
            triggered=False,
            detail=f"TCP returned {len(base_raw)} bytes after NULL",
            evidence=evidence,
        ),
        _ind(
            _spec("nfs.stock_payload"),
            triggered=stock_hit,
            detail=(f"matched lure {stock!r}" if stock_hit else "no stock lure token"),
            evidence=stock or evidence,
            # lure text alone is weak on binary RPC — gate only when hit
            requires_corroboration=stock_hit,
            fidelity="medium",
        ),
    ]


__all__ = [
    "NFS_PROGRAM",
    "build_null_call",
    "build_null_success_reply",
    "build_prog_mismatch_reply",
    "build_prog_unavail_reply",
    "pack_record",
    "parse_rpc_reply",
    "probe_nfs",
    "unpack_record",
]
