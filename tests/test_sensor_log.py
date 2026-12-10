import io
import json
import re
import shutil
import subprocess
import sysconfig
from pathlib import Path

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


@pytest.mark.parametrize(
    "bad",
    [
        b'{"sensitive_data":',
        b"\xff",
        b"[]",
        b'{"v":NaN}',
        b'{"v":Infinity}',
        b'{"v":-Infinity}',
        b"\v",
        b"x" * 1048577,
    ],
)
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


def rtsp(event_type="connection"):
    return {
        "timestamp": "2026-01-01T12:00:00Z",
        "service": "RTSP",
        "port": 8554,
        "remote_addr": "192.0.2.10:55555",
        "event_type": event_type,
        "details": {},
    }


def irc(action="connection"):
    return {
        "timestamp": "2026-01-01T12:00:00",
        "server": "irc_server",
        "action": action,
        "src_ip": "192.0.2.10",
        "src_port": "55555",
        "dest_ip": "127.0.0.1",
        "dest_port": "16667",
    }


def test_cli_recognizes_rtsp_and_irc_on_nonstandard_ports(tmp_path, capsys):
    events = [
        rtsp("connection"),
        {**rtsp("login_attempt"), "details": {"authorization": "private-example"}},
        rtsp("scan"),
        rtsp("disconnect"),
        irc("connection"),
        {
            **irc("command"),
            "data": {"command": "PRIVMSG", "params": ["someone", "private message"]},
        },
        {
            **irc("login"),
            "username": "example-user",
            # Synthetic credential used to verify that the summary omits it.
            "password": "example-password",  # pragma: allowlist secret
        },
    ]
    path = tmp_path / "honeypots.jsonl"
    path.write_bytes(lines(*events).read())
    assert main(["sensor-log", str(path)]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert json.loads(captured.out) == {
        "observations": [
            {"product": "iot-honeypot", "protocol": "rtsp", "events": 4},
            {"product": "qeeqbox-honeypots", "protocol": "irc", "events": 3},
        ],
        "ignored_records": 0,
    }


def test_rtsp_and_irc_require_sensor_event_metadata():
    records = [
        {"port": 554, "protocol": "rtsp"},
        {"port": 6667, "protocol": "irc"},
        {**rtsp(), "service": "HTTP"},
        {**irc(), "server": "ssh_server"},
        rtsp("startup"),
        irc("process"),
        {**rtsp(), "timestamp": None},
        {**rtsp(), "port": True},
        {**irc(), "dest_port": "99999"},
        {**irc(), "src_ip": None},
        {**rtsp(), "details": []},
    ]
    assert summarize(lines(*records)) == {"observations": [], "ignored_records": len(records)}


def test_named_sensor_filter_excludes_unattributable_protocols():
    result = summarize(
        lines({**rtsp(), "sensor": "lab"}, {**irc(), "node_id": "lab"}, cowrie()), sensor="lab"
    )
    assert result == {
        "observations": [{"product": "cowrie", "protocol": "ssh", "events": 1}],
        "ignored_records": 2,
    }


@pytest.mark.parametrize("low, high", [(1, 65535), ("1", "65535")])
def test_port_boundaries_in_mixed_log(low, high):
    records = [
        {**rtsp(), "port": low},
        {**rtsp(), "port": 0},
        {**irc(), "src_port": "65536"},
        {**irc(), "src_port": high, "dest_port": low},
        {**irc(), "dest_port": False},
        {**rtsp(), "port": high},
    ]
    assert summarize(lines(*records)) == {
        "observations": [
            {"product": "iot-honeypot", "protocol": "rtsp", "events": 2},
            {"product": "qeeqbox-honeypots", "protocol": "irc", "events": 1},
        ],
        "ignored_records": 3,
    }


def test_payload_fields_cannot_supply_missing_sensor_metadata():
    camera = rtsp()
    camera["details"] = {"service": camera.pop("service")}
    chat = irc()
    chat["data"] = {"server": chat.pop("server")}
    assert summarize(lines(camera, chat)) == {"observations": [], "ignored_records": 2}


def test_irc_json_with_remove_word_server_option():
    record = {**irc("connection"), "server": "irc"}
    assert summarize(lines(record)) == {
        "observations": [{"product": "qeeqbox-honeypots", "protocol": "irc", "events": 1}],
        "ignored_records": 0,
    }


def test_sensor_name_can_equal_help_alias(tmp_path, capsys):
    path = tmp_path / "events.jsonl"
    path.write_bytes(lines(cowrie(sensor="/help"), cowrie(sensor="other")).read())
    assert main(["sensor-log", str(path), "--sensor", "/help"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "observations": [{"product": "cowrie", "protocol": "ssh", "events": 1}],
        "ignored_records": 1,
    }


def test_documented_rtsp_irc_example_runs_through_cli(tmp_path):
    guide = Path(__file__).resolve().parents[1] / "docs" / "DECEPTION-AUDIT.md"
    example = guide.read_text(encoding="utf-8").split("### RTSP and IRC example\n", 1)[1]
    example = example.split("\n## ", 1)[0]
    records, expected = re.findall(r"^```(?:jsonl|json)\n(.*?)\n```$", example, re.M | re.S)
    path = tmp_path / "events.jsonl"
    path.write_text(records + "\n", encoding="utf-8")
    executable = shutil.which("honeypot-auditor", path=sysconfig.get_path("scripts"))
    assert executable, "installed honeypot-auditor console script is missing"
    completed = subprocess.run(
        [executable, "sensor-log", path.name],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    assert completed.stderr == ""
    assert json.loads(completed.stdout) == json.loads(expected)
