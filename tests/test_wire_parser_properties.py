"""Bounded, offline wire-parser properties for the binary protocol readers."""

from __future__ import annotations

import random
import struct
import subprocess
import sys
import tracemalloc
from pathlib import Path

from honeypot_auditor.probes import bgp, nfs, snmp


def _exercise_corpus():
    rng = random.Random(1792049)
    for size in (0, 1, 2, 8, 31, 126, 127, 128, 240):
        options = rng.randbytes(size)
        frame = bgp.build_open(opt_params=options)
        for cut in range(len(frame)):
            assert all(not msg["valid_header"] for msg in bgp.iter_bgp_messages(frame[:cut]))
        (message,) = bgp.iter_bgp_messages(frame)
        body = message["body"]
        assert bgp.parse_open(body)["opt_params"] == options
        for cut in range(len(body)):
            assert bgp.parse_open(body[:cut]) is None

        xid = rng.getrandbits(32)
        record = nfs.build_null_success_reply(xid=xid)
        assert nfs.parse_rpc_reply(record).xid == xid
        for cut in range(len(record)):
            assert nfs.parse_rpc_reply(record[:cut]) is None
        length = len(record) - 4
        for declared in (length - 1, length + 1, 65536, 0x7FFFFFFF):
            assert (
                nfs.parse_rpc_reply(struct.pack("!I", 0x80000000 | declared) + record[4:]) is None
            )

        response = snmp.build_get_response("test", snmp._OID_SYSDESCR, "x" * size, request_id=size)
        assert snmp.parse_snmp_message(response).request_id == size
        for cut in range(len(response)):
            assert snmp.parse_snmp_message(response[:cut]) is None
        for declared in (len(response) + 1, 65535):
            assert (
                snmp.parse_snmp_message(b"\x30\x82" + declared.to_bytes(2) + response[2:]) is None
            )

    for size in (*range(64), 128, 256, 1024, 4096, 8192):
        data = rng.randbytes(size)
        for parser in (
            bgp.iter_bgp_messages,
            bgp.parse_open,
            nfs.parse_rpc_reply,
            snmp.parse_snmp_message,
        ):
            assert parser(data) == parser(data)


def test_offline_parser_corpus_stays_within_budget():
    subprocess.run([sys.executable, str(Path(__file__).resolve())], check=True, timeout=30)


if __name__ == "__main__":
    tracemalloc.start()
    _exercise_corpus()
    _, peak = tracemalloc.get_traced_memory()
    assert peak < 8 * 1024 * 1024, f"parser corpus used {peak} traced bytes"
