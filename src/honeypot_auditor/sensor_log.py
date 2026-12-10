"""Offline protocol evidence from an operator's honeypot JSONL logs."""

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


def _valid_log_port(value: object) -> bool:
    # qeeqbox's JSON formatter serializes integer fields as decimal strings.
    if isinstance(value, str) and 1 <= len(value) <= 5 and value.isascii() and value.isdecimal():
        value = int(value)
    return type(value) is int and 1 <= value <= 65535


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
    # These native formats carry no sensor ID. Never attribute an anonymous
    # record to a named sensor in a mixed export.
    if (
        sensor is not None
        or not isinstance(record.get("timestamp"), str)
        or not record["timestamp"].strip()
    ):
        return None
    if (
        record.get("service") == "RTSP"
        and record.get("event_type") in ("connection", "login_attempt", "scan", "disconnect")
        and _valid_log_port(record.get("port"))
        and isinstance(record.get("remote_addr"), str)
        and record["remote_addr"].strip()
        and isinstance(record.get("details"), dict)
    ):
        return "iot-honeypot", "rtsp"
    if (
        record.get("server") in ("irc_server", "irc")
        and record.get("action") in ("connection", "command", "login")
        and _valid_log_port(record.get("src_port"))
        and _valid_log_port(record.get("dest_port"))
        and isinstance(record.get("src_ip"), str)
        and record["src_ip"].strip()
        and isinstance(record.get("dest_ip"), str)
        and record["dest_ip"].strip()
    ):
        return "qeeqbox-honeypots", "irc"
    return None


def _reject_nonfinite(value: str) -> None:
    raise ValueError(f"{value} is not a JSON number")


def summarize(stream: BinaryIO, *, sensor: str | None = None) -> dict:
    counts: Counter[tuple[str, str]] = Counter()
    ignored = 0
    for number, raw in enumerate(iter(lambda: stream.readline(_MAX_LINE_BYTES + 1), b""), start=1):
        if len(raw) > _MAX_LINE_BYTES:
            raise ValueError(f"line {number} exceeds 1 MiB")
        if not raw.strip(b" \t\r\n"):
            continue
        try:
            record = json.loads(raw.decode("utf-8"), parse_constant=_reject_nonfinite)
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
        description="Summarize protocol evidence in local Cowrie, OpenCanary, IoT Honeypot (RTSP), or qeeqbox (IRC) JSONL logs.",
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
