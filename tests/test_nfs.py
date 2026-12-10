"""NFSv4+ ONC RPC non-compliance probe tests (RFC 7530 / RFC 5531)."""

from __future__ import annotations

import struct
from unittest.mock import patch

import honeypot_auditor.probes.nfs as nfs
from honeypot_auditor.config import (
    PORT_PRESET_DOCKER_RESEARCH,
    PORT_PRESET_IANA,
    PROTOCOL_STRATEGIES,
)
from honeypot_auditor.probes import PROBE_BY_PROTOCOL
from honeypot_auditor.settings import settings


def _success(xid: int) -> bytes:
    return nfs.build_null_success_reply(xid=xid)


def _prog_unavail(xid: int) -> bytes:
    return nfs.build_prog_unavail_reply(xid=xid)


def _prog_mismatch(xid: int) -> bytes:
    return nfs.build_prog_mismatch_reply(xid=xid)


def _extract_xid(payload: bytes) -> int:
    body, err = nfs.unpack_record(payload)
    assert not err and len(body) >= 4
    return struct.unpack("!I", body[:4])[0]


def _extract_prog(payload: bytes) -> int:
    body, err = nfs.unpack_record(payload)
    assert not err and len(body) >= 24
    return struct.unpack("!I", body[12:16])[0]


def _extract_vers(payload: bytes) -> int:
    body, err = nfs.unpack_record(payload)
    assert not err and len(body) >= 24
    return struct.unpack("!I", body[16:20])[0]


class _ScriptedTCP:
    def __init__(self, handler):
        self.handler = handler
        self.calls: list[bytes] = []

    def __call__(self, host, port, payload=b"", **kwargs):
        self.calls.append(payload)
        return self.handler(payload)


def _conformant(payload: bytes) -> tuple[bytes, str]:
    xid = _extract_xid(payload)
    prog = _extract_prog(payload)
    vers = _extract_vers(payload)
    if prog != nfs.NFS_PROGRAM:
        return _prog_unavail(xid), ""
    if vers != nfs.NFS_V4:
        return _prog_mismatch(xid), ""
    return _success(xid), ""


def _honeypot(payload: bytes) -> tuple[bytes, str]:
    # Canned SUCCESS body that ignores XID / program / version.
    return _success(1), ""


def test_nfs_builders_and_parse():
    call = nfs.build_null_call(xid=0xAABBCCDD)
    body, err = nfs.unpack_record(call)
    assert not err
    assert body[:4] == b"\xaa\xbb\xcc\xdd"
    reply = _success(0xAABBCCDD)
    parsed = nfs.parse_rpc_reply(reply)
    assert parsed is not None
    assert parsed.xid == 0xAABBCCDD
    assert parsed.accept_stat == nfs.ACCEPT_SUCCESS
    assert nfs.parse_rpc_reply(b"not-rpc") is None


def test_nfs_registry_and_ports():
    assert "nfs" in PROBE_BY_PROTOCOL
    assert PROBE_BY_PROTOCOL["nfs"] is nfs.probe_nfs
    assert PORT_PRESET_IANA["nfs"] == 2049
    assert PORT_PRESET_DOCKER_RESEARCH["nfs"] == 12049
    row = PROTOCOL_STRATEGIES["nfs"]
    assert row["arbitrary_auth"]
    assert row["state_nonpersist"]
    assert row["static_signature"]


def test_nfs_closed_port_skips_suite():
    with patch.object(nfs, "tcp_transact", return_value=(b"", "connection refused")):
        inds = nfs.probe_nfs("127.0.0.1", 2049)
    assert len(inds) == 6
    assert all(i.skipped for i in inds)


def test_nfs_silent_accept():
    with patch.object(nfs, "tcp_transact", return_value=(b"", "")):
        inds = nfs.probe_nfs("127.0.0.1", 2049)
    by_id = {i.id: i for i in inds}
    assert by_id["nfs.silent_accept"].triggered
    assert not by_id["nfs.framing"].triggered


def test_nfs_framing_on_garbage():
    with patch.object(nfs, "tcp_transact", return_value=(b"honeypot nfs", "")):
        inds = nfs.probe_nfs("127.0.0.1", 2049)
    by_id = {i.id: i for i in inds}
    assert by_id["nfs.framing"].triggered
    assert by_id["nfs.stock_payload"].triggered
    assert by_id["nfs.program_facade"].skipped


def test_nfs_conformant_clean():
    script = _ScriptedTCP(_conformant)
    with (
        patch.object(nfs, "tcp_transact", script),
        patch.object(nfs, "jittered_reconnect_pause", return_value=0.0),
    ):
        inds = nfs.probe_nfs("127.0.0.1", 2049)
    assert not any(i.triggered for i in inds)
    assert len(inds) == 6


def test_nfs_replayed_success_only_scores_xid_mismatch():
    script = _ScriptedTCP(_honeypot)
    with (
        patch.object(nfs, "tcp_transact", script),
        patch.object(nfs, "jittered_reconnect_pause", return_value=0.0),
    ):
        inds = nfs.probe_nfs("127.0.0.1", 2049)
    by_id = {i.id: i for i in inds}
    assert by_id["nfs.version_facade"].skipped
    assert by_id["nfs.program_facade"].skipped
    assert by_id["nfs.xid_freeze"].triggered
    assert not by_id["nfs.framing"].triggered
    assert not by_id["nfs.silent_accept"].triggered


def test_nfs_safe_mode_framing_only():
    old = settings.safe_mode
    settings.safe_mode = True
    try:
        script = _ScriptedTCP(_honeypot)
        with patch.object(nfs, "tcp_transact", script):
            inds = nfs.probe_nfs("127.0.0.1", 2049)
    finally:
        settings.safe_mode = old
    by_id = {i.id: i for i in inds}
    assert not by_id["nfs.framing"].skipped
    assert by_id["nfs.program_facade"].skipped
    assert by_id["nfs.xid_freeze"].skipped
    assert by_id["nfs.version_facade"].skipped


def test_nfs_incomplete_record_is_inconclusive():
    """Truncated RM fragment must not parse as a valid REPLY (FP guard)."""
    full = _success(0xAABBCCDD)
    truncated = full[:-1]
    assert nfs.unpack_record(truncated)[1]
    assert nfs.parse_rpc_reply(truncated) is None
    with patch.object(nfs, "tcp_transact", return_value=(truncated, "")):
        inds = nfs.probe_nfs("127.0.0.1", 2049)
    by_id = {i.id: i for i in inds}
    assert all(i.skipped and not i.triggered for i in by_id.values())


def test_nfs_baseline_xid_mismatch():
    """Reply XID that never echoes the request must fire xid_freeze."""

    def _xor_xid(payload: bytes) -> tuple[bytes, str]:
        xid = _extract_xid(payload)
        return _success(xid ^ 0xFFFFFFFF), ""

    script = _ScriptedTCP(_xor_xid)
    with (
        patch.object(nfs, "tcp_transact", script),
        patch.object(nfs, "jittered_reconnect_pause", return_value=0.0),
    ):
        inds = nfs.probe_nfs("127.0.0.1", 2049)
    by_id = {i.id: i for i in inds}
    assert by_id["nfs.xid_freeze"].triggered
    assert "baseline reply XID" in by_id["nfs.xid_freeze"].detail
    assert not by_id["nfs.xid_freeze"].skipped


def test_nfs_stock_corroboration_only_on_hit():
    with patch.object(nfs, "tcp_transact", return_value=(b"random binary junk", "")):
        inds = nfs.probe_nfs("127.0.0.1", 2049)
    by_id = {i.id: i for i in inds}
    assert by_id["nfs.framing"].triggered
    assert not by_id["nfs.stock_payload"].triggered
    assert not by_id["nfs.stock_payload"].requires_corroboration


def test_nfs_ports_in_both_preset():
    from honeypot_auditor.config import probe_port_map, protocol_for_port

    assert protocol_for_port(2049) == "nfs"
    assert protocol_for_port(12049) == "nfs"
    both = probe_port_map("both")
    assert both["nfs"] == [2049, 12049]
    assert probe_port_map("docker-research")["nfs"] == [12049]
    assert probe_port_map("iana")["nfs"] == [2049]


def test_nfs_reassembles_fragmented_record():
    body, _ = nfs.unpack_record(_success(42))
    first = body[:7]
    reply = struct.pack("!I", len(first)) + first + nfs.pack_record(body[7:])
    parsed = nfs.parse_rpc_reply(reply)
    assert parsed is not None and parsed.xid == 42
    assert parsed.raw_body == body
    assert nfs.unpack_record(bytes(4 * 64) + reply)[1]
    assert nfs.parse_rpc_reply(reply[:-1]) is None


def test_nfs_rejects_incomplete_or_unknown_rpc_reply_unions():
    header = struct.pack("!II", 42, nfs.MSG_REPLY)
    assert nfs.parse_rpc_reply(nfs.pack_record(header + struct.pack("!I", 2))) is None
    assert nfs.parse_rpc_reply(nfs.pack_record(header + struct.pack("!II", 1, 1))) is None
    denied = nfs.parse_rpc_reply(nfs.pack_record(header + struct.pack("!III", 1, 1, 1)))
    assert denied is not None and denied.accept_stat is None
    assert nfs.parse_rpc_reply(_prog_mismatch(42)[:-8]) is None
