import io
import json

import pytest

from honeypot_auditor.cli import main
from honeypot_auditor.config.ports import PORT_PRESET_IANA
from honeypot_auditor.sensor_log import _OPENCANARY_PROTOCOLS, summarize


def cowrie(protocol="ssh", sensor="lab"):
    return {
        "eventid": "cowrie.session.connect",
        "sensor": sensor,
        "session": "abc",
        "protocol": protocol,
        "dst_port": 56789,
    }


def canary(logtype=2000, node="lab"):
    return {
        "node_id": node,
        "local_time": "2015-07-20 13:38:21.281259",
        "logtype": logtype,
        "dst_port": 42,
        "logdata": {"USERNAME": "private-example"},
    }


def lines(*events):
    return io.BytesIO(b"\n".join(json.dumps(event).encode() for event in events))


def test_cli_counts_protocol_metadata_without_disclosing_event_contents(tmp_path, capsys):
    path = tmp_path / "events.jsonl"
    path.write_bytes(
        lines(
            cowrie(),
            cowrie("telnet"),
            canary(),
            canary(),
            canary(9003),
            canary(9001, "other"),
            canary(5001),
        ).read()
    )
    assert main(["sensor-log", str(path), "--sensor", "lab"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "observations": [
            {"product": "cowrie", "protocol": "ssh", "events": 1},
            {"product": "cowrie", "protocol": "telnet", "events": 1},
            {"product": "opencanary", "protocol": "ftp", "events": 2},
            {"product": "opencanary", "protocol": "mysql", "events": 1},
        ],
        "ignored_records": 2,
    }


def test_only_recognized_structured_records_count():
    invalid = [
        {"message": json.dumps(cowrie())},
        {"logtype": 4000},
        canary(True),
        canary("2000"),
        canary(99000),
        canary(18001),
        {**canary(), "logdata": "ftp"},
        {**cowrie(), "session": ""},
        cowrie([]),
        cowrie("http"),
        cowrie(sensor=""),
        {**cowrie(), "eventid": "cowrie.session.closed"},
    ]
    assert summarize(lines(*invalid)) == {"observations": [], "ignored_records": len(invalid)}
    assert summarize(io.BytesIO(b"\n  \n")) == {"observations": [], "ignored_records": 0}


def test_all_mapped_protocols_exist_in_engine():
    assert set(_OPENCANARY_PROTOCOLS.values()) <= PORT_PRESET_IANA.keys()
    events = [canary(code) for code in _OPENCANARY_PROTOCOLS]
    summary = summarize(lines(*events))
    assert sum(row["events"] for row in summary["observations"]) == len(events)


@pytest.mark.parametrize("bad", [b'{"sensitive_data":', b"\xff", b"[]", b"x" * 1048577])
def test_bad_line_fails_without_partial_or_sensitive_output(tmp_path, capsys, bad):
    path = tmp_path / "events.jsonl"
    path.write_bytes(lines(canary()).read() + b"\n" + bad)
    assert main(["sensor-log", str(path)]) == 2
    output = capsys.readouterr()
    assert output.out == "" and "line 2" in output.err and "sensitive_data" not in output.err


def test_unreadable_input_is_an_error(tmp_path, capsys):
    assert main(["sensor-log", str(tmp_path / "absent.jsonl")]) == 2
    output = capsys.readouterr()
    assert not output.out and "sensor-log:" in output.err
