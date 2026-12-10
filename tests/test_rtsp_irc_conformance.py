"""Offline conformance checks for recorded RTSP and IRC exchanges."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.replay
_REPLAYS = Path(__file__).parent / "fixtures" / "replays"


def _capture(name: str) -> list[dict[str, str]]:
    return json.loads((_REPLAYS / f"{name}.json").read_text(encoding="utf-8"))["exchanges"]


def _rtsp_message(wire: str) -> tuple[bytes, bytes]:
    headers, separator, body = wire.encode("utf-8").partition(b"\r\n\r\n")
    if not separator:
        raise ValueError("missing RTSP header terminator")
    start, *lines = headers.split(b"\r\n")
    fields: dict[bytes, list[bytes]] = {}
    for line in lines:
        name, colon, value = line.partition(b":")
        if not colon or not name or b"\r" in line or b"\n" in line:
            raise ValueError("invalid RTSP header")
        fields.setdefault(name.lower(), []).append(value.strip(b" \t"))
    sequences = fields.get(b"cseq", [])
    if len(sequences) != 1 or not sequences[0].isdigit():
        raise ValueError("expected a single decimal CSeq")
    lengths = fields.get(b"content-length", [b"0"])
    if len(lengths) != 1 or not lengths[0].isdigit() or int(lengths[0]) != len(body):
        raise ValueError("RTSP Content-Length does not match body octets")
    return start, sequences[0].lstrip(b"0") or b"0"


def _check_rtsp_exchange(request: str, reply: str) -> int:
    _, request_cseq = _rtsp_message(request)
    status, reply_cseq = _rtsp_message(reply)
    match = re.fullmatch(rb"RTSP/(?:1\.0|2\.0) ([1-5][0-9]{2}) [^\r\n]*", status)
    if match is None:
        raise ValueError("invalid RTSP status line")
    if request_cseq != reply_cseq:
        raise ValueError("RTSP response CSeq differs from request CSeq")
    return int(match[1])


def _irc_message(wire: str) -> tuple[str, list[str]]:
    if not wire.endswith("\r\n") or len(wire.encode("utf-8")) > 512:
        raise ValueError("IRC line must end in CRLF and fit in 512 octets")
    line = wire[:-2]
    if any(char in line for char in "\x00\r\n"):
        raise ValueError("invalid character in IRC line")
    if line.startswith(":"):
        prefix, separator, line = line.partition(" ")
        if len(prefix) == 1 or not separator:
            raise ValueError("invalid IRC prefix")
    middle, separator, trailing = line.partition(" :")
    command, _, arguments = middle.partition(" ")
    parameters = [part for part in arguments.split(" ") if part]
    if not re.fullmatch(r"[A-Za-z]+|[0-9]{3}", command):
        raise ValueError("invalid IRC command")
    if separator:
        parameters.append(trailing)
    return command.upper(), parameters


def _check_irc_exchange(request: str, reply: str) -> None:
    command, tokens = _irc_message(request)
    answer, parameters = _irc_message(reply)
    if command != "PING" or len(tokens) != 1 or answer != "PONG" or len(parameters) not in (1, 2):
        raise ValueError("expected a PING and PONG pair")
    if tokens[0] != parameters[-1]:
        raise ValueError("IRC PONG token differs from PING token")


def test_rtsp_capture_matches_cseq_across_repeated_options():
    exchanges = _capture("rtsp_mediamtx_options")
    assert len({_rtsp_message(pair["request"])[1] for pair in exchanges}) == len(exchanges)
    assert [_check_rtsp_exchange(**pair) for pair in exchanges] == [200, 200]


def test_rtsp_2_message_body_length_counts_octets():
    request = "DESCRIBE rtsp://example.test/stream RTSP/2.0\r\nCSeq: 15\r\n\r\n"
    response = "RTSP/2.0 200 OK\r\ncseq: 15\r\nContent-Length: 2\r\n\r\né"
    assert _check_rtsp_exchange(request, response) == 200


def test_rtsp_rejects_reply_reused_for_a_different_cseq():
    first, second = _capture("rtsp_mediamtx_options")
    with pytest.raises(ValueError, match="CSeq differs"):
        _check_rtsp_exchange(second["request"], first["reply"])


@pytest.mark.parametrize(
    "invalid", ["missing-cseq", "duplicate-cseq", "missing-crlf", "short-body"]
)
def test_rtsp_rejects_malformed_capture(invalid):
    pair = _capture("rtsp_mediamtx_options")[0]
    request = pair["request"]
    start, seq, _ = request.split("\r\n", 2)
    assert start.startswith("OPTIONS ")
    replies = {
        "missing-cseq": "RTSP/1.0 200 OK\r\n\r\n",
        "duplicate-cseq": f"RTSP/1.0 200 OK\r\n{seq}\r\n{seq}\r\n\r\n",
        "missing-crlf": f"RTSP/1.0 200 OK\n{seq}\n\n",
        "short-body": f"RTSP/1.0 200 OK\r\n{seq}\r\nContent-Length: 2\r\n\r\nx",
    }
    with pytest.raises(ValueError):
        _check_rtsp_exchange(request, replies[invalid])


def test_irc_capture_matches_tokens_and_allows_the_same_pong_for_the_same_ping():
    first, second, repeated = _capture("irc_ergo_ping")
    assert first["request"] != second["request"]
    assert repeated == first
    for pair in (first, second, repeated):
        _check_irc_exchange(**pair)


def test_irc_rejects_reply_reused_for_a_different_token():
    first, second, _ = _capture("irc_ergo_ping")
    with pytest.raises(ValueError, match="token differs"):
        _check_irc_exchange(second["request"], first["reply"])


@pytest.mark.parametrize("suffix", ["\n", "\r\n"])
def test_irc_framing_and_octet_limit(suffix):
    prefix = ":irc.example PONG irc.example :"
    token = "a" * (510 - len(prefix))
    line = prefix + token + suffix
    if suffix == "\r\n":
        _check_irc_exchange(f"PING :{token}\r\n", line)
        line = line.replace("a\r\n", "é\r\n")
    with pytest.raises(ValueError, match="CRLF.*512 octets"):
        _irc_message(line)
