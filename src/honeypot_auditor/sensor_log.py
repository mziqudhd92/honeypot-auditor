"""Offline protocol evidence from an operator's Cowrie or OpenCanary JSONL logs."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import BinaryIO

# Service-specific event IDs from OpenCanary's LoggerBase. Generic TCP and
# port-scan events cannot identify an application protocol.
_OPENCANARY_PROTOCOLS = {
    2000: "ftp",
    2001: "ftp",
    3000: "http",
    3001: "http",
    3002: "http",
    3003: "http",
    4000: "ssh",
    4001: "ssh",
    4002: "ssh",
    5000: "smb",
    6001: "telnet",
    6002: "telnet",
    7001: "httpproxy",
    8001: "mysql",
    9001: "mssql",
    9002: "mssql",
    9003: "mysql",
    10001: "tftp",
    11001: "ntp",
    12001: "vnc",
    13001: "snmp",
    14001: "rdp",
    15001: "sip",
    16001: "git",
    17001: "redis",
    20001: "mongodb",
}

_MAX_LINE_BYTES = 1024 * 1024


def _sensor_matches(value: object, sensor: str | None) -> bool:
    return isinstance(value, str) and bool(value.strip()) and (sensor is None or value == sensor)


def _observation(record: Mapping, sensor: str | None) -> tuple[str, str] | None:
    if record.get("eventid") == "cowrie.session.connect":
        protocol = record.get("protocol")
        if (
            protocol in ("ssh", "telnet")
            and _sensor_matches(record.get("sensor"), sensor)
            and isinstance(record.get("session"), str)
            and record["session"].strip()
        ):
            return "cowrie", protocol
    logtype = record.get("logtype")
    if (
        type(logtype) is int
        and logtype in _OPENCANARY_PROTOCOLS
        and _sensor_matches(record.get("node_id"), sensor)
        and isinstance(record.get("logdata"), dict)
        and isinstance(record.get("local_time"), str)
        and record["local_time"].strip()
    ):
        return "opencanary", _OPENCANARY_PROTOCOLS[logtype]
    return None


def summarize(stream: BinaryIO, *, sensor: str | None = None) -> dict:
    counts: Counter[tuple[str, str]] = Counter()
    ignored = 0
    for number, raw in enumerate(iter(lambda: stream.readline(_MAX_LINE_BYTES + 1), b""), start=1):
        if len(raw) > _MAX_LINE_BYTES:
            raise ValueError(f"line {number} exceeds 1 MiB")
        if not raw.strip():
            continue
        try:
            record = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"line {number} contains invalid UTF-8 JSON") from exc
        if not isinstance(record, dict):
            raise ValueError(f"line {number} must contain a JSON object")
        observation = _observation(record, sensor)
        if observation is None:
            ignored += 1
        else:
            counts[observation] += 1
    return {
        "observations": [
            {"product": product, "protocol": protocol, "events": count}
            for (product, protocol), count in sorted(counts.items())
        ],
        "ignored_records": ignored,
    }


def run_sensor_log(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="honeypot-auditor sensor-log",
        description="Summarize protocol evidence in a local Cowrie or OpenCanary JSONL file.",
    )
    parser.add_argument("path", type=Path, help="UTF-8 JSON Lines exported by your sensor")
    parser.add_argument("--sensor", help="select an exact Cowrie sensor or OpenCanary node_id")
    args = parser.parse_args(argv)
    try:
        with args.path.open("rb") as stream:
            result = summarize(stream, sensor=args.sensor)
    except (OSError, ValueError) as exc:
        print(f"sensor-log: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0
