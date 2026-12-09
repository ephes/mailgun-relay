"""The parity harness itself (rust/parity, rust/PLAN.md 7.4): the fake SMTP
server records what a client sends, the comparison catches every kind of
difference the contract cares about, and the corpus has the cases S6
requires. The harness run against both implementations is the CI job
``parity``."""

from __future__ import annotations

import argparse
import copy
import json
import os
import re
import smtplib
import socket
import ssl
import sys
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rust" / "parity"))
import cases as corpus
import run_parity
import semantic
from smtp_fake import ScriptedSmtp, make_certificates, server_contexts, session_from_json

PLAN = Path(__file__).resolve().parents[1] / "rust" / "PLAN.md"


@pytest.fixture(scope="module")
def pki(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    return make_certificates(tmp_path_factory.mktemp("pki"))


@pytest.fixture
def smtp(pki: dict[str, str]) -> Iterator[ScriptedSmtp]:
    server = ScriptedSmtp(server_contexts(pki))
    yield server
    server.close()


def _message(text: str) -> EmailMessage:
    message = EmailMessage()
    message["From"] = "a@example.org"
    message["To"] = "b@example.org"
    message["Subject"] = "s"
    message["Message-ID"] = "<1@x.test>"
    message["Date"] = "Thu, 15 Oct 2026 12:00:00 +0000"
    message.set_content(text)
    return message


def test_fake_records_the_session(smtp: ScriptedSmtp, pki: dict[str, str]) -> None:
    sink = smtp.start({"rcpt": {"gone": 550}})
    context = ssl.create_default_context(cafile=f"{pki['ca']}.pem")
    with smtplib.SMTP("localhost", sink.port, timeout=5) as client:
        client.starttls(context=context)
        client.login("relay", "secret")
        refused = client.send_message(
            _message(".leading dot\n"),
            from_addr="relay@example.org",
            to_addrs=["b@example.org", "gone@example.org"],
        )
    assert refused == {"gone@example.org": (550, b"rcpt result")}
    sink.settle()
    [session] = sink.take()
    smtp.stop(sink)
    assert session["tls"] and session["auth_user"] == "relay"
    assert session["mail_from"] == "relay@example.org"
    assert session["rcpt"] == [["b@example.org", 250], ["gone@example.org", 550]]
    assert session["data_for"] == ["b@example.org"]
    # Dot-stuffing undone; the final CRLF is the client's, no extra line.
    assert session["message"].endswith(b"\r\n\r\n.leading dot\r\n")


def test_recording_sink_keeps_nothing_and_numbers_on(
    smtp: ScriptedSmtp, pki: dict[str, str], tmp_path: Path
) -> None:
    context = ssl.create_default_context(cafile=f"{pki['ca']}.pem")
    for run in range(2):  # the second sink is a restarted one
        sink = smtp.start(record_dir=tmp_path)
        with smtplib.SMTP("localhost", sink.port, timeout=5) as client:
            client.starttls(context=context)
            client.login("relay", "secret")
            client.send_message(_message(f"run {run}\n"))
        sink.settle()
        smtp.stop(sink)
        assert sink.sessions == [] and sink.tasks == set()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["000001.json", "000002.json"]
    first = session_from_json(json.loads((tmp_path / "000001.json").read_text()))
    assert first["message"].endswith(b"run 0\r\n") and first["data_for"] == ["b@example.org"]


def _response(status: int, body: str, **headers: str) -> run_parity.Response:
    headers.setdefault("content-type", "application/json")
    return run_parity.Response(status, headers, body.encode())


def _outcome() -> run_parity.Outcome:
    raw = _message("Hallo Welt\n").as_bytes(policy=_message("").policy.clone(linesep="\r\n"))
    session = {
        "state": "closed",
        "tls": True,
        "commands": [],
        "auth_user": corpus.SMTP_FIXTURE_USER,
        "mail_from": "relay@example.org",
        "rcpt": [["b@example.org", 250]],
        "data_for": ["b@example.org"],
        "message": raw,
    }
    record = {
        "event": "request",
        "token_label": "homepage-production",
        "result": "ok",
        "status_code": 200,
        "recipient_count": 1,
        "refused_count": 0,
        "message_id": "<1@x.test>",
    }
    response = _response(200, '{"id":"<1@x.test>","message":"Queued. Thank you."}')
    return run_parity.Outcome(response, [session], [record])


def _differences(change: Any, case: corpus.Case | None = None) -> list[str]:
    case = case or corpus.Case("c", corpus.Request(), 200)
    rust = copy.deepcopy(_outcome())
    change(rust)
    diffs, _ = run_parity.compare(case, _outcome(), rust)
    return diffs


def _set_message(outcome: run_parity.Outcome, old: bytes, new: bytes) -> None:
    outcome.sessions[0]["message"] = outcome.sessions[0]["message"].replace(old, new)


def test_identical_outcomes_pass() -> None:
    assert _differences(lambda rust: None) == []


@pytest.mark.parametrize(
    ("py_user", "rs_user", "expected"),
    [
        ("synthetic-python", "synthetic-rust", ["SMTP login: identities differ"]),
        ("synthetic-same", "synthetic-same", ["SMTP login: unexpected fixture identity"]),
        (corpus.SMTP_FIXTURE_USER, corpus.SMTP_FIXTURE_USER, []),
        (None, None, []),
    ],
)
def test_compares_synthetic_smtp_login_identities(
    py_user: str | None, rs_user: str | None, expected: list[str]
) -> None:
    case = corpus.Case("login", corpus.Request(), 200)
    py, rs = _outcome(), _outcome()
    py.sessions[0]["auth_user"] = py_user
    rs.sessions[0]["auth_user"] = rs_user

    diffs, divergence = run_parity.compare(case, py, rs)

    assert diffs == expected
    assert divergence is None


def test_mime_comparison_catches_content_type_filename_without_disposition() -> None:
    def named_part(filename: str) -> bytes:
        part = EmailMessage()
        part.set_content(b"same bytes", maintype="application", subtype="octet-stream")
        part.set_param("name", filename)
        return part.as_bytes()

    first = semantic.semantic_message(named_part("first.bin"))
    assert first != semantic.semantic_message(named_part("second.bin"))
    assert first == semantic.semantic_message(named_part("first.bin"))
    assert first["body"]["filename"] == "first.bin"
    assert "disposition" not in first["body"]


@pytest.mark.parametrize("invalid_first", [False, True])
def test_mime_defects_include_each_duplicate_header_value(invalid_first: bool) -> None:
    headers = [b"Content-Type: text/plain", b"cOnTeNt-TyPe: invalid"]
    if invalid_first:
        headers.reverse()
    raw = b"\r\n".join([*headers, b"", b"body", b""])
    defects = semantic.defects(semantic.parse(raw))
    assert "InvalidHeaderDefect" in defects
    assert "DuplicateSingletonHeader: content-type" in defects


def test_mime_defects_distinguish_singleton_and_repeatable_headers() -> None:
    raw = (
        b"Received: by relay.example.test; Thu, 15 Oct 2026 12:00:00 +0000\r\n"
        b"received: by sender.example.test; Thu, 15 Oct 2026 11:59:00 +0000\r\n"
        b"X-Tag: first\r\n"
        b"x-tag: second\r\n"
        b"Content-Type: multipart/mixed; boundary=test\r\n"
        b"\r\n--test\r\n"
        b"Content-ID: <part@example.test>\r\n"
        b"content-id: <part@example.test>\r\n"
        b"\r\nbody\r\n--test--\r\n"
    )
    assert semantic.defects(semantic.parse(raw)) == ["DuplicateSingletonHeader: content-id"]
    single_id = raw.replace(b"content-id: <part@example.test>\r\n", b"")
    assert semantic.defects(semantic.parse(single_id)) == []


@pytest.mark.parametrize(
    ("header", "replacement"),
    [
        (b"Content-ID: <container@example.test>\r\n", b""),
        (b"Content-Disposition: attachment;", b"Content-Disposition: inline;"),
        (b"filename=bundle.mime", b"filename=renamed.mime"),
    ],
    ids=["content-id", "disposition", "filename"],
)
def test_mime_comparison_catches_nested_multipart_metadata(
    header: bytes, replacement: bytes
) -> None:
    raw = (
        b"Content-Type: multipart/mixed; boundary=outer\r\n"
        b"\r\n--outer\r\n"
        b"Content-Type: multipart/mixed; boundary=inner\r\n"
        b"Content-ID: <container@example.test>\r\n"
        b"Content-Disposition: attachment; filename=bundle.mime\r\n"
        b"\r\n--inner\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\nbody\r\n--inner--\r\n"
        b"--outer--\r\n"
    )
    expected = semantic.semantic_message(raw)
    changed = semantic.semantic_message(raw.replace(header, replacement))
    assert expected != changed
    [container] = expected["body"]["parts"]
    [changed_container] = changed["body"]["parts"]
    assert container["parts"] == changed_container["parts"]
    assert container["content_id"] == "<container@example.test>"
    assert container["disposition"] == "attachment"
    assert container["filename"] == "bundle.mime"


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (lambda o: setattr(o.response, "status", 503), "status"),
        (lambda o: o.response.headers.update({"www-authenticate": "x"}), "www-authenticate"),
        (lambda o: setattr(o.response, "body", b'{"id":"<1@x.test>","message":"Ok"}'), "message"),
        (lambda o: o.sessions.clear(), "SMTP sessions"),
        (lambda o: o.sessions[0].update(mail_from="other@x.test"), "mail_from"),
        (lambda o: o.sessions[0].update(rcpt=[]), "rcpt"),
        (lambda o: o.sessions[0].update(auth_user=None), "login"),
        (lambda o: _set_message(o, b"Subject: s", b"Subject: t"), "message differs"),
        (lambda o: _set_message(o, b"Hallo Welt\r\n", b"Hallo Welt\r\n\r\n"), "message differs"),
        (lambda o: _set_message(o, b"Subject: s", b"Bcc: x@y.z\r\nSubject: s"), "Bcc"),
        (lambda o: _set_message(o, b"<1@x.test>", b"<2@x.test>"), "not the response id"),
        (lambda o: _set_message(o, b"Hallo Welt\r\n", b"Hallo\nWelt\r\n"), "bare CR or LF"),
        (lambda o: o.records.clear(), "request records"),
        (lambda o: o.records[0].update(token_label="-"), "token_label"),
        (lambda o: o.records[0].update(result="smtp_temporary"), "result"),
    ],
)
def test_every_contract_difference_is_caught(change: Any, expected: str) -> None:
    diffs = _differences(change)
    assert any(expected in diff for diff in diffs), diffs


def test_health_body_and_queued_messages_are_checked() -> None:
    case = corpus.Case("health", corpus.Request(method="GET", path="/health"), 200)
    health = run_parity.Outcome(_response(200, '{"status":"ok"}'), [], None)
    for body in ('{"status":"failed"}', '{"status":null}', "[]", '{"status":"ok","version":"1"}'):
        rust = run_parity.Outcome(_response(200, body), [], None)
        diffs, _ = run_parity.compare(case, health, rust)
        assert diffs, body
    missing = _outcome()
    missing.sessions.clear()
    diffs, _ = run_parity.compare(corpus.Case("c", corpus.Request(), 200), missing, missing)
    assert any("queued, but 0 SMTP sessions" in d for d in diffs), diffs
    divergent = corpus.Case("c", corpus.Request(), 200, divergence="D-21", rust_status=400)
    rust = run_parity.Outcome(_response(400, '{"message":"x"}'), [], None)
    diffs, _ = run_parity.compare(divergent, missing, rust)
    assert any("python: queued, but 0" in d for d in diffs), diffs


def _prepend_headers(outcome: run_parity.Outcome, *lines: bytes) -> None:
    session = outcome.sessions[0]
    session["message"] = b"".join(line + b"\r\n" for line in lines) + session["message"]


ONE_CLICK = {
    "list-unsubscribe": ["<https://news.example.test/u/token/?a=1&b=2>"],
    "list-unsubscribe-post": ["List-Unsubscribe=One-Click"],
}


def test_received_headers_compare_decoded_values_in_both_relays() -> None:
    case = corpus.Case("newsletter", corpus.Request(), 200, received=ONE_CLICK)
    py, rs = _outcome(), _outcome()
    _prepend_headers(
        py,
        b"List-Unsubscribe: <https://news.example.test/u/token/?a=1&b=2>",
        b"List-Unsubscribe-Post: List-Unsubscribe=One-Click",
    )
    # Folded at whitespace: the same literal value on the wire.
    _prepend_headers(
        rs,
        b"List-Unsubscribe:\r\n <https://news.example.test/u/token/?a=1&b=2>",
        b"List-Unsubscribe-Post:\r\n List-Unsubscribe=One-Click",
    )
    assert run_parity._received(case, py, rs) == []
    assert run_parity._received(corpus.Case("c", corpus.Request(), 200), _outcome(), rs) == []


def test_received_headers_must_be_literal_on_the_wire() -> None:
    # A parser decodes the encoded words, but RFC 2369 receivers read the URI literally.
    case = corpus.Case("newsletter", corpus.Request(), 200, received=ONE_CLICK)
    py, rs = _outcome(), _outcome()
    pair = b"List-Unsubscribe-Post: List-Unsubscribe=One-Click"
    _prepend_headers(py, b"List-Unsubscribe: <https://news.example.test/u/token/?a=1&b=2>", pair)
    _prepend_headers(
        rs,
        b"List-Unsubscribe: =?utf-8?q?=3Chttps=3A//news=2Eexample=2Etest/u/token/?=\r\n"
        b" =?utf-8?q?=3Fa=3D1=26b=3D2=3E?=",
        pair,
    )
    [diff] = run_parity._received(case, py, rs)
    assert diff.startswith("rust: list-unsubscribe on the wire ['=?utf-8?q?") and diff.endswith(
        "is not the literal value"
    )


def test_compare_checks_received_also_for_a_status_divergence() -> None:
    case = corpus.Case(
        "refused", corpus.Request(), 403, divergence="D-10", rust_status=400, received={}
    )
    rust = run_parity.Outcome(_response(400, '{"message":"x"}'), [], None)
    python = _outcome()
    python.response = _response(403, '{"message":"x"}')
    diffs, _ = run_parity.compare(case, python, rust)
    assert "python: sent 1 message(s), the case expects none" in diffs


def test_received_headers_catch_missing_duplicated_and_changed_values() -> None:
    case = corpus.Case("newsletter", corpus.Request(), 200, received=ONE_CLICK)
    py, rs = _outcome(), _outcome()
    _prepend_headers(
        py,
        b"List-Unsubscribe: <https://news.example.test/u/token/?a=1&amp;b=2>",
        b"List-Unsubscribe-Post: List-Unsubscribe=One-Click",
        b"List-Unsubscribe-Post: List-Unsubscribe=One-Click",
    )
    diffs = run_parity._received(case, py, rs)
    assert diffs == [
        "python: received list-unsubscribe ['<https://news.example.test/u/token/?a=1&amp;b=2>'],"
        " the case expects ['<https://news.example.test/u/token/?a=1&b=2>']",
        "python: received list-unsubscribe-post ['List-Unsubscribe=One-Click',"
        " 'List-Unsubscribe=One-Click'], the case expects ['List-Unsubscribe=One-Click']",
        "rust: received list-unsubscribe [], the case expects"
        " ['<https://news.example.test/u/token/?a=1&b=2>']",
        "rust: received list-unsubscribe-post [], the case expects ['List-Unsubscribe=One-Click']",
    ]
    rs.sessions.append(copy.deepcopy(rs.sessions[0]))
    assert "rust: sent 2 messages, the case expects one" in run_parity._received(case, py, rs)


def test_received_nothing_means_no_message_from_either_relay() -> None:
    case = corpus.Case("refused", corpus.Request(), 403, received={})
    silent = run_parity.Outcome(_response(403, '{"message":"x"}'), [], None)
    assert run_parity._received(case, silent, silent) == []
    # A session that never reached DATA carries no message.
    rcpt_only = copy.deepcopy(_outcome())
    rcpt_only.sessions[0]["message"] = None
    assert run_parity._received(case, rcpt_only, silent) == []
    assert run_parity._received(case, silent, _outcome()) == [
        "rust: sent 1 message(s), the case expects none"
    ]


def test_newsletter_cases_expect_one_pair_or_nothing() -> None:
    cases = {c.name: c for c in corpus.newsletter_cases()}
    assert {c.name for c in corpus.request_cases()} >= set(cases)
    for case in cases.values():
        assert case.received is not None
        if case.name in {"newsletter longest literal link", "newsletter link with =? in its query"}:
            assert len(case.received) == 1
            assert len(f"List-Unsubscribe: {corpus.LONGEST_LITERAL}") == 998
        elif case.status == 200:
            assert case.received == {
                "list-unsubscribe": [f"<{corpus.UNSUBSCRIBE_URL}>"],
                "list-unsubscribe-post": ["List-Unsubscribe=One-Click"],
            }
        else:
            assert case.status == 403 and case.received == {}
    assert len(f"List-Unsubscribe: <{corpus.UNSUBSCRIBE_URL}>") > 78


def test_free_details_are_not_differences() -> None:
    def change(rust: run_parity.Outcome) -> None:
        rust.response.headers["server"] = "hyper"
        rust.response.body = b'{"id":"<1@x.test>","message":"Queued. Thank you."}'
        assert rust.records is not None
        rust.records[0].update(ts="2026-10-15T12:00:00Z", error_class="Rust")
        _set_message(rust, b"Subject: s", b"Subject:  s")
        _set_message(rust, b"Message-ID: <1@x.test>", b"Message-ID:\r\n <1@x.test>")

    assert _differences(change) == []
    error = _response(400, '{"message":"free text"}')
    case = corpus.Case("c", corpus.Request(), 400)
    py = run_parity.Outcome(error, [], [])
    rs = run_parity.Outcome(_response(400, '{"message":"other text"}'), [], [])
    assert run_parity.compare(case, py, rs) == ([], None)


def test_divergences_pin_the_rust_status_and_must_show() -> None:
    case = corpus.Case("c", corpus.Request(), 200, divergence="D-21", rust_status=400)
    py = _outcome()
    rs = run_parity.Outcome(_response(400, '{"message":"x"}'), [], None)
    assert run_parity.compare(case, py, rs) == ([], "D-21")
    stale, _ = run_parity.compare(case, py, _outcome())
    assert any("no longer shows" in d for d in stale), stale
    oracle, _ = run_parity.compare(corpus.Case("c", corpus.Request(), 400), _outcome(), _outcome())
    assert any("the case expects 400" in d for d in oracle), oracle


def _unknown_outcome(message: str, result: str) -> run_parity.Outcome:
    outcome = _outcome()
    body = json.dumps({"message": message})
    outcome.response = _response(503, body)
    assert outcome.records is not None
    outcome.records[0].update(result=result, status_code=503, message_id="-")
    return outcome


def test_value_divergences_pin_both_values_and_compare_the_rest() -> None:
    py_message, rs_message = "Internal Server Error", "rust message"
    py_result, rs_result = "python_result", "rust_result"
    case = corpus.Case(
        "c",
        corpus.Request(),
        503,
        value_divergence="D-23",
        rust_values={"message": (py_message, rs_message), "result": (py_result, rs_result)},
    )
    py = _unknown_outcome(py_message, py_result)
    rs = _unknown_outcome(rs_message, rs_result)
    assert run_parity.compare(case, py, rs) == ([], "D-23")
    # Without the decision, both values are differences.
    plain = corpus.Case("c", corpus.Request(), 503)
    diffs, _ = run_parity.compare(plain, py, rs)
    assert any("JSON message" in d for d in diffs) and any("result" in d for d in diffs), diffs
    # A divergence that no longer shows (either side) is stale.
    for stale_rs in (py, _unknown_outcome(rs_message, py_result)):
        stale, _ = run_parity.compare(case, py, copy.deepcopy(stale_rs))
        assert any("expected" in d for d in stale), stale
    # Every other field is still compared.
    other = copy.deepcopy(rs)
    assert other.records is not None
    other.records[0]["refused_count"] = 1
    diffs, _ = run_parity.compare(case, py, other)
    assert any("refused_count" in d for d in diffs), diffs


def test_request_framing() -> None:
    request = corpus.Request(headers=[("X-A", "1")], body=b"abc")
    [raw] = run_parity.request_pieces(request)
    assert raw.endswith(b"\r\nX-A: 1\r\nConnection: close\r\nContent-Length: 3\r\n\r\nabc")
    chunked = corpus.Request(length=None, chunks=[b"ab", b"c"], split=7)
    head, rest = run_parity.request_pieces(chunked)
    assert (head + rest).endswith(
        b"Transfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\n\r\n"
    )
    assert rest == b"1\r\nc\r\n0\r\n\r\n"
    assert run_parity._dechunk(b"2\r\nab\r\n1\r\nc\r\n0\r\n\r\n") == b"abc"


def test_dechunk_many_small_chunks_without_copying_the_unread_suffix() -> None:
    class MeasuredBody(bytes):
        copied = 0

        def partition(self, sep: Any, /) -> tuple[bytes, bytes, bytes]:
            parts = super().partition(sep)
            self.copied += sum(map(len, parts))
            return parts

        def __getitem__(self, key: Any, /) -> Any:
            value = super().__getitem__(key)
            if isinstance(value, bytes):
                self.copied += len(value)
            return value

    body = MeasuredBody(b"1;test=on\r\nx\r\n" * 8192 + b"0\r\nX-Trailer: end\r\n\r\n")
    assert run_parity._dechunk(body) == b"x" * 8192
    assert body.copied < len(body) // 2


def test_log_tail_splits_records_at_markers() -> None:
    tail = run_parity.LogTail()
    tail.expect_marker(1)
    for line in ['{"event":"request","n":1}', "not json", '{"path_domain":"marker-1.parity"}']:
        tail.feed(line)
    tail.feed('{"event":"request","n":2}')
    assert tail.until_marker(1) == [{"event": "request", "n": 1}]
    tail.expect_marker(2)
    tail.feed('{"path_domain":"marker-2.parity"}')
    assert tail.until_marker(2) == [{"event": "request", "n": 2}]
    tail.expect_marker(3)
    assert tail.until_marker(3, timeout=0.05) is None


def test_log_tail_retires_only_consumed_records_and_bounds_diagnostics() -> None:
    tail = run_parity.LogTail()
    for n in range(1001):
        tail.feed(json.dumps({"event": "first", "n": n}))
        tail.expect_marker(n)
        tail.feed(json.dumps({"event": "second", "n": n}))
        tail.feed(json.dumps({"path_domain": run_parity.marker_domain(n)}))
        assert tail.until_marker(n, timeout=0) == [
            {"event": "first", "n": n},
            {"event": "second", "n": n},
        ]
        assert tail.records == []
    for line in ("older", "startup details", "another diagnostic", "most recent"):
        tail.feed(line)
    assert len(tail.lines) == 3
    err = run_parity.StartError("rust", 1, tail.recent_lines())
    assert "older" not in str(err)
    assert "['startup details', 'another diagnostic', 'most recent']" in str(err)


@pytest.mark.parametrize(
    ("noise", "expected"),
    [
        (b"x" * (64 * 1024 + 1) + b"\n", "line exceeds"),
        (b'{"event":"unrelated"}\n' * 257, "window exceeds"),
        (b'{"event":"request"}\n  {"event":\n', "malformed JSON log line"),
        (b'{"event":"request"}\n[]\n', "log record is not a JSON object"),
    ],
    ids=["split-line", "record-count", "truncated-json", "non-object"],
)
def test_log_capture_loss_recovers_at_expected_marker(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, noise: bytes, expected: str
) -> None:
    path = tmp_path / "relay.log"
    path.touch()
    tail = run_parity.LogTail()
    target = run_parity.Target("synthetic", ("127.0.0.1", 1), log=tail)
    case = corpus.request_cases()[0]

    def exchange(address: tuple[str, int], pieces: list[bytes]) -> run_parity.Response:
        with path.open("ab") as stream:
            if pieces == [run_parity.marker_request(1)]:
                stream.write(noise)
                stream.write(b'{"path_domain":"marker-999.parity"}\n')
                stream.write(b'{"event":"discarded"}\n')
                stream.write(b'{"path_domain":"marker-1.parity"}\n')
                stream.write(b'{"event":"first"}\n')
            elif pieces == [run_parity.marker_request(2)]:
                stream.write(b'{"event":"second"}\n')
                stream.write(b'{"path_domain":"marker-2.parity"}\n')
        return run_parity.Response(401, {}, b"")

    monkeypatch.setattr(run_parity, "exchange", exchange)
    with tail.follow_file(path):
        with pytest.raises(RuntimeError, match=rf"synthetic:.*{expected}"):
            run_parity.run_case(target, case, 1)
        assert run_parity.run_case(target, case, 2).records == [
            {"event": "first"},
            {"event": "second"},
        ]


def test_log_capture_reports_overflow_when_marker_is_missing() -> None:
    tail = run_parity.LogTail()
    tail.expect_marker(1)
    for _ in range(300):
        tail.feed('{"event":"unrelated"}')
    with pytest.raises(RuntimeError, match="window exceeds"):
        tail.until_marker(1, timeout=0)
    assert len(tail.records) <= 256


@pytest.mark.parametrize("kind", ["startup", "marker"])
def test_log_pipe_eof_wakes_waiter(monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    tail = run_parity.LogTail()
    waiting = threading.Event()
    original_wait = tail.cond.wait

    def signal_wait(timeout: float | None = None) -> bool:
        waiting.set()
        return original_wait(timeout)

    monkeypatch.setattr(tail.cond, "wait", signal_wait)

    def capture() -> None:
        if kind == "startup":
            with pytest.raises(EOFError, match="log pipe reached end of stream"):
                tail.wait(lambda record: record.get("event") == "startup", timeout=5)
        else:
            tail.expect_marker(1)
            with pytest.raises(RuntimeError, match="marker 1: log pipe reached end of stream"):
                tail.until_marker(1, timeout=5)

    read_fd, write_fd = os.pipe()
    with os.fdopen(read_fd, "rb") as reader, ThreadPoolExecutor() as pool:
        tail.follow_pipe(reader)
        with os.fdopen(write_fd, "wb"):
            result = pool.submit(capture)
            assert waiting.wait(2)
        result.result(timeout=2)


def test_log_pipe_eof_preserves_completed_observations() -> None:
    tail = run_parity.LogTail()
    tail.expect_marker(1)
    tail._pump(
        BytesIO(b'{"event":"startup"}\n{"path_domain":"marker-1.parity"}\n{"event":"request"}\n')
    )
    assert tail.wait(lambda record: record.get("event") == "request", timeout=0) == {
        "event": "request"
    }
    assert tail.until_marker(1, timeout=0) == [{"event": "startup"}]
    tail.expect_marker(2)
    with pytest.raises(RuntimeError, match="marker 2: log pipe reached end of stream"):
        tail.until_marker(2, timeout=0)


@pytest.mark.parametrize("kind", ["startup", "marker"])
@pytest.mark.parametrize("mode", ["pipe", "file"])
def test_log_read_failure_wakes_waiter(
    monkeypatch: pytest.MonkeyPatch, mode: str, kind: str
) -> None:
    tail = run_parity.LogTail()
    waiting = threading.Event()
    original_wait = tail.cond.wait

    def signal_wait(timeout: float | None = None) -> bool:
        waiting.set()
        assert original_wait(timeout), "log waiter was not notified"
        return True

    class BrokenStream(BytesIO):
        def readline(self, size: int | None = -1, /) -> bytes:
            assert waiting.wait(2)
            raise OSError("synthetic read failure")

    monkeypatch.setattr(tail.cond, "wait", signal_wait)

    def capture() -> None:
        with pytest.raises(RuntimeError, match="log capture read failed"):
            if kind == "startup":
                tail.wait(lambda record: record.get("event") == "startup", timeout=1)
            else:
                tail.expect_marker(1)
                tail.until_marker(1, timeout=1)

    with BrokenStream() as stream, ThreadPoolExecutor() as pool:
        if mode == "pipe":
            tail.follow_pipe(stream)
            pool.submit(capture).result(timeout=2)
        else:
            monkeypatch.setattr(Path, "open", lambda *args: stream)
            with tail.follow_file(Path("synthetic.log")):
                pool.submit(capture).result(timeout=2)


def test_corpus_covers_the_s6_requirements() -> None:
    cases = corpus.request_cases()
    names = [c.name for c in cases]
    assert len(cases) >= 150 and len(set(names)) == len(names)
    assert set(corpus.PROFILES) >= {c.profile for c in cases}
    decided = set(re.findall(r"^\| (D-\d+) \|", PLAN.read_text(encoding="utf-8"), re.MULTILINE))
    for case in cases:
        if case.divergence is not None:
            assert case.divergence in decided and case.rust_status is not None, case.name
        if case.value_divergence is not None:
            assert case.value_divergence in decided and case.rust_values, case.name
            assert case.divergence is None, case.name
    shown = {c.divergence for c in cases} | {c.divergence for c in corpus.STARTUP_CASES}
    assert shown >= {"D-3", "D-4", "D-9", "D-10", "D-11", "D-20", "D-21", "D-22"}
    for required in ("D-1", "D-12", "D-16", "D-19", "D-2"):
        assert any(f"({required})" in name for name in names), required
    for label in corpus.PRODUCTION_LABELS:
        assert f"policy {label} allowed" in names and f"policy {label} foreign path" in names
    assert len(corpus.PRODUCTION_LABELS) == 12
    assert sum(name.startswith("recorder multipart") for name in names) >= 8
    assert sum(name.startswith("anymail") for name in names) >= 40
    assert any(name.startswith("smtp strict partial") for name in names)


@pytest.mark.parametrize(
    ("wire", "termination", "case_names"),
    [
        (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nx", b"", ["complete"]),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nx",
            ConnectionResetError(),
            ["complete"],
        ),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 0", b"", ["complete"]),
        (b"HTTP/1.1 200 OK\r\n\r\npartial", ConnectionResetError(), ["complete"]),
        (b"HTTP/1.1 100 Continue\r\n\r\n", b"", ["complete"]),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n", b"", ["complete"]),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: y\r\n", b"", ["complete"]),
        (b"HTTP/1.1 200 OK\r\n\r\nEOF body", b"", ["first", "complete"]),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx",
            ConnectionResetError(),
            ["first", "complete"],
        ),
        (
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx",
            b"",
            ["first", "complete"],
        ),
    ],
)
def test_http_observation_requires_complete_framing(
    monkeypatch: pytest.MonkeyPatch,
    wire: bytes,
    termination: bytes | ConnectionResetError,
    case_names: list[str],
) -> None:
    class Peer:
        def __init__(self, chunks: list[bytes | ConnectionResetError]) -> None:
            self.chunks = iter(chunks)

        def __enter__(self) -> Peer:
            return self

        def __exit__(self, *args: object) -> None:
            pass

        def settimeout(self, seconds: float) -> None:
            pass

        def sendall(self, data: bytes) -> None:
            pass

        def recv(self, size: int) -> bytes:
            chunk = next(self.chunks)
            if isinstance(chunk, ConnectionResetError):
                raise chunk
            return chunk

    complete = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    peers = iter([[wire, termination]] * 2)
    monkeypatch.setattr(socket, "create_connection", lambda *args, **kwargs: Peer(next(peers)))
    cases = [corpus.Case(name, corpus.Request(), 200) for name in ("first", "complete")]
    target = run_parity.Target("test", ("127.0.0.1", 1))
    report = run_parity.Report()
    run_parity.run_cases(target, target, cases[:1], report, [0], False)
    peers = iter([[complete, b""]] * 2)
    run_parity.run_cases(target, target, cases[1:], report, [1], False)
    assert [case["name"] for case in report.cases] == case_names
    if case_names == ["complete"]:
        assert report.failures[0][0] == "first"
        assert report.failures[0][1][0].startswith("harness error: ")
    else:
        assert report.failures == []


@pytest.mark.parametrize("limit", ["deadline", "header", "body"])
def test_exchange_bounds_real_loopback_response(
    monkeypatch: pytest.MonkeyPatch, limit: str
) -> None:
    monkeypatch.setattr(run_parity, "MAX_RESPONSE_HEADER_BYTES", 128, raising=False)
    monkeypatch.setattr(run_parity, "MAX_RESPONSE_BODY_BYTES", 128, raising=False)
    closed = threading.Event()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        address = listener.getsockname()

        def respond() -> None:
            with listener.accept()[0] as peer:
                peer.settimeout(2)
                peer.recv(4096)
                try:
                    if limit == "deadline":
                        peer.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                        for _ in range(20):
                            peer.sendall(b"x")
                            time.sleep(0.02)
                    elif limit == "header":
                        peer.sendall(b"HTTP/1.1 200 OK\r\nX-Pad: " + b"x" * 256 + b"\r\n\r\n")
                    else:
                        peer.sendall(b"HTTP/1.1 200 OK\r\n\r\n" + b"x" * 256)
                    peer.shutdown(socket.SHUT_WR)
                    assert peer.recv(1) == b""
                except BrokenPipeError, ConnectionResetError:
                    pass
                finally:
                    closed.set()

        worker = threading.Thread(target=respond)
        worker.start()
        try:
            expected = TimeoutError if limit == "deadline" else RuntimeError
            with pytest.raises(expected, match=r"deadline|header|body"):
                run_parity.exchange(address, [b"GET / HTTP/1.1\r\n\r\n"], timeout=0.12)
        finally:
            worker.join(3)
        assert closed.is_set()


@pytest.mark.parametrize("name", ["python", "rust"])
def test_start_rejects_competing_listener(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    import io
    import subprocess
    from unittest.mock import Mock, call

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        children: list[subprocess.Popen[bytes]] = []

        def spawn(command: list[str], env: dict[str, str]) -> subprocess.Popen[bytes]:
            assert env["MAILGUN_RELAY_BIND_PORT"] == str(port)
            # Python emits the structured startup record before binding.
            # A Rust startup record for a different port also proves nothing.
            startup = {"event": "startup", "bind": f"127.0.0.1:{port}"}
            if name == "rust":
                startup.update(impl="rust", bind="127.0.0.1:0")
            process = Mock(spec=subprocess.Popen, returncode=1)
            process.stdout = io.BytesIO(json.dumps(startup).encode() + b"\n")
            process.stderr = io.BytesIO()
            process.poll.side_effect = [None, 1, 1]
            children.append(process)
            return process

        monkeypatch.setattr(run_parity, "free_port", lambda: port)
        monkeypatch.setattr(run_parity, "spawn", spawn)
        stop = Mock(wraps=run_parity.stop)
        monkeypatch.setattr(run_parity, "stop", stop)
        probe = Mock(wraps=socket.create_connection)
        monkeypatch.setattr(socket, "create_connection", probe)
        with pytest.raises(run_parity.StartError):
            run_parity.start(name, [], {}, None)  # type: ignore[arg-type]

    probe.assert_not_called()
    assert len(children) == 5
    assert stop.call_args_list == [call(child) for child in children]


@pytest.mark.parametrize("failure", [RuntimeError("probe failed"), KeyboardInterrupt()])
def test_start_unwinds_probe_failure(
    monkeypatch: pytest.MonkeyPatch, failure: BaseException
) -> None:
    import subprocess

    processes: list[subprocess.Popen[bytes]] = []
    original_spawn = run_parity.spawn

    def spawn(command: list[str], env: dict[str, str]) -> subprocess.Popen[bytes]:
        process = original_spawn(command, env)
        processes.append(process)
        return process

    def probe(*args: Any, **kwargs: Any) -> None:
        raise failure

    monkeypatch.setattr(run_parity, "spawn", spawn)
    monkeypatch.setattr(run_parity, "free_port", lambda: 12345)
    monkeypatch.setattr(socket, "create_connection", probe)
    try:
        with pytest.raises(type(failure)) as caught:
            run_parity.start(
                "python",
                [
                    sys.executable,
                    "-c",
                    "import os, sys, time; port = os.environ['MAILGUN_RELAY_BIND_PORT']; "
                    "print(f'INFO: Uvicorn running on http://127.0.0.1:{port} "
                    "(Press CTRL+C to quit)', file=sys.stderr, flush=True); time.sleep(60)",
                ],
                {},
                None,  # type: ignore[arg-type]
            )
        assert caught.value is failure
        assert processes and all(p.poll() is not None for p in processes)
        assert all(p.stdout is not None and p.stdout.closed for p in processes)
        assert all(p.stderr is not None and p.stderr.closed for p in processes)
    finally:
        for process in processes:
            run_parity.stop(process)
            assert process.stdout is not None
            process.stdout.close()


def test_local_retires_both_log_pipes_before_next_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess
    from unittest.mock import Mock

    pipes: list[BytesIO] = []
    port = 12345
    bind = f"127.0.0.1:{port}"

    def spawn(command: list[str], env: dict[str, str]) -> subprocess.Popen[bytes]:
        if len(pipes) == 4:
            assert all(pipe.closed for pipe in pipes)
        process = Mock(spec=subprocess.Popen, returncode=None)
        process.stdout = BytesIO(
            json.dumps({"event": "startup", "impl": "rust", "bind": bind}).encode() + b"\n"
        )
        process.stderr = BytesIO(
            f"INFO: Uvicorn running on http://{bind} (Press CTRL+C to quit)\n".encode()
        )
        process.poll.side_effect = lambda: process.returncode
        process.wait.side_effect = lambda _: setattr(process, "returncode", 0)
        pipes.extend((process.stdout, process.stderr))
        return process

    smtp = Mock()
    smtp.start.return_value.port = 2525

    def run_cases(py: run_parity.Target, rs: run_parity.Target, *args: Any) -> None:
        for target in (py, rs):
            assert target.process is not None
            assert target.process.poll() is None

    monkeypatch.setattr(run_parity, "make_certificates", lambda _: {"ca": "unused"})
    monkeypatch.setattr(run_parity, "server_contexts", lambda _: {})
    monkeypatch.setattr(run_parity, "ScriptedSmtp", lambda _: smtp)
    monkeypatch.setattr(run_parity, "run_cases", run_cases)
    monkeypatch.setattr(run_parity, "run_startup_cases", Mock())
    monkeypatch.setattr(run_parity, "free_port", lambda: port)
    monkeypatch.setattr(run_parity, "spawn", spawn)
    monkeypatch.setattr(socket, "create_connection", Mock())
    monkeypatch.setattr(corpus, "PROFILES", {"default": {}, "other": {}})
    cases = [
        corpus.Case("first", corpus.Request(), 200),
        corpus.Case("second", corpus.Request(), 200, profile="other"),
    ]
    args = argparse.Namespace(python=[], binary="unused", verbose=False, filter=None)
    run_parity.run_local(args, cases, run_parity.Report())
    assert len(pipes) == 8
    assert all(pipe.closed for pipe in pipes)


@pytest.mark.parametrize("failed_test", [False, True])
def test_target_reader_timeout_preserves_primary_error(
    monkeypatch: pytest.MonkeyPatch, failed_test: bool
) -> None:
    import subprocess
    from unittest.mock import Mock

    process = Mock(spec=subprocess.Popen, returncode=0, stdout=None, stderr=None)
    process.poll.return_value = 0
    stdout = Mock(spec=threading.Thread)
    stdout.is_alive.return_value = True
    stderr = Mock(spec=threading.Thread)
    stderr.is_alive.return_value = False
    target = run_parity.Target(
        "rust", ("127.0.0.1", 1), process=process, pipe_readers={"stdout": stdout, "stderr": stderr}
    )
    monkeypatch.setattr(run_parity, "READER_JOIN_TIMEOUT", 0)
    first_error = RuntimeError("test failed")
    expected = "test failed" if failed_test else "rust log readers did not retire: stdout"
    with pytest.raises(RuntimeError, match=expected) as caught, run_parity._own_target(target):
        if failed_test:
            raise first_error

    if failed_test:
        assert caught.value is first_error
        assert "log readers did not retire: stdout" in first_error.__notes__[0]
    stdout.join.assert_called_once_with(0)
    stderr.join.assert_called_once_with(0)


@pytest.mark.parametrize("failure", [RuntimeError("second start failed"), KeyboardInterrupt()])
def test_local_unwinds_partial_startup(
    monkeypatch: pytest.MonkeyPatch, pki: dict[str, str], failure: BaseException
) -> None:
    import argparse
    import subprocess

    smtp = ScriptedSmtp(server_contexts(pki))

    processes: list[subprocess.Popen[bytes]] = []
    sinks: list[Any] = []
    stopped: list[Any] = []
    original_start = smtp.start
    original_stop = smtp.stop

    def sink_start() -> Any:
        sink = original_start()
        sinks.append(sink)
        return sink

    def sink_stop(sink: Any) -> None:
        stopped.append(sink)
        original_stop(sink)

    def start(name: str, command: list[str], env: dict[str, str], sink: Any) -> Any:
        if processes:
            raise failure
        process = run_parity.spawn([sys.executable, "-c", "import time; time.sleep(60)"], {})
        processes.append(process)
        return run_parity.Target(name, ("127.0.0.1", 1), sink=sink, process=process)

    monkeypatch.setattr(smtp, "start", sink_start)
    monkeypatch.setattr(smtp, "stop", sink_stop)
    monkeypatch.setattr(run_parity, "ScriptedSmtp", lambda _: smtp)
    monkeypatch.setattr(run_parity, "start", start)
    args = argparse.Namespace(python=[], binary="unused", verbose=False, filter=None)
    try:
        with pytest.raises(type(failure)) as caught:
            run_parity.run_local(
                args, [corpus.Case("test", corpus.Request(), 200)], run_parity.Report()
            )
        assert caught.value is failure
        assert processes[0].poll() is not None
        assert stopped == list(reversed(sinks))
        assert all(run_parity._port_free(sink.port) for sink in sinks)
    finally:
        for process in processes:
            run_parity.stop(process)
            assert process.stdout is not None
            process.stdout.close()


@pytest.mark.parametrize("failure", [RuntimeError("probe failed"), KeyboardInterrupt()])
def test_startup_cases_unwind_probe_failure(
    monkeypatch: pytest.MonkeyPatch, smtp: ScriptedSmtp, failure: BaseException
) -> None:
    import argparse

    target = run_parity.Target("python", ("127.0.0.1", 1))
    process = run_parity.spawn([sys.executable, "-c", "import time; time.sleep(60)"], {})
    target.process = process
    stopped: list[Any] = []
    original_stop = smtp.stop

    def stop(sink: Any) -> None:
        stopped.append(sink)
        original_stop(sink)

    def probe(*args: Any) -> None:
        raise failure

    monkeypatch.setattr(run_parity, "start", lambda *args: target)
    monkeypatch.setattr(run_parity, "exchange", probe)
    monkeypatch.setattr(smtp, "stop", stop)
    monkeypatch.setattr(corpus, "STARTUP_CASES", corpus.STARTUP_CASES[:1])
    args = argparse.Namespace(python=[], binary="unused", verbose=False, filter=None)
    try:
        with pytest.raises(type(failure)) as caught:
            run_parity.run_startup_cases(args, {}, run_parity.Report(), smtp)
        assert caught.value is failure
        assert process.poll() is not None
        assert len(stopped) == 1
    finally:
        run_parity.stop(process)
        assert process.stdout is not None
        process.stdout.close()


@pytest.mark.parametrize("mode", ["local", "targets"])
def test_empty_selection_fails_before_running(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, mode: str
) -> None:
    def unexpected(*args: Any) -> None:
        pytest.fail("empty selection reached target startup")

    monkeypatch.setattr(run_parity, "run_local", unexpected)
    monkeypatch.setattr(run_parity, "run_targets", unexpected)
    argv = ["--filter", "no-such-parity-case"]
    if mode == "targets":
        argv += ["--targets", "http://127.0.0.1:1,http://127.0.0.1:2", "--sinks", "a,b"]
    with pytest.raises(SystemExit, match="no runnable request cases"):
        run_parity.main(argv)
    assert run_parity.main([*argv, "--write-secrets", str(tmp_path / "secrets.yml")]) == 0


def test_all_skipped_targets_fail_before_capture_access(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = corpus.Case("unsupported", corpus.Request(), 200, profile="strict")
    monkeypatch.setattr(corpus, "request_cases", lambda: [case])
    with pytest.raises(SystemExit, match="no runnable request cases"):
        run_parity.main(
            ["--targets", "http://127.0.0.1:1,http://127.0.0.1:2", "--sinks", "missing,missing"]
        )


def test_target_subset_counts_exercised_cases(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    selected = [
        corpus.Case("health", corpus.Request(method="GET", path="/health"), 200),
        corpus.Case("unsupported", corpus.Request(), 200, profile="strict"),
    ]
    calls: list[str] = []
    monkeypatch.setattr(corpus, "request_cases", lambda: selected)

    def run_case(target: run_parity.Target, case: corpus.Case, n: int) -> run_parity.Outcome:
        calls.append(target.name)
        return run_parity.Outcome(_response(200, '{"status":"ok"}'), [], None)

    monkeypatch.setattr(run_parity, "run_case", run_case)
    report = tmp_path / "report.json"
    assert (
        run_parity.main(
            [
                "--targets",
                "http://127.0.0.1:1,http://127.0.0.1:2",
                "--sinks",
                f"{tmp_path},{tmp_path}",
                "--report",
                str(report),
            ]
        )
        == 0
    )
    receipt = json.loads(report.read_text())
    assert receipt["request_cases"] == 1
    assert receipt["selected_request_cases"] == 2
    assert receipt["skipped"] == 1
    assert [c["name"] for c in receipt["cases"]] == ["health"]
    assert calls == ["python", "rust"]


def test_report_retains_case_when_smtp_message_cannot_decode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cases = [corpus.Case(name, corpus.Request(), 200) for name in ("bad-charset", "valid")]
    monkeypatch.setattr(corpus, "request_cases", lambda: cases)

    def run_case(target: run_parity.Target, case: corpus.Case, n: int) -> run_parity.Outcome:
        outcome = _outcome()
        if target.name == "rust" and case.name == "bad-charset":
            _set_message(outcome, b'charset="utf-8"', b'charset="synthetic-unknown-charset"')
        return outcome

    monkeypatch.setattr(run_parity, "run_case", run_case)
    report = tmp_path / "report.json"
    assert (
        run_parity.main(
            [
                "--targets",
                "http://127.0.0.1:1,http://127.0.0.1:2",
                "--sinks",
                f"{tmp_path},{tmp_path}",
                "--report",
                str(report),
            ]
        )
        == 1
    )
    receipt = json.loads(report.read_text())
    assert receipt["passed_checks"] == receipt["failed"] == 1
    assert receipt["failures"] == [["bad-charset", ["SMTP MIME comparison failed: LookupError"]]]
    assert [c["name"] for c in receipt["cases"]] == ["bad-charset", "valid"]
    bad, _ = receipt["cases"]
    assert bad["python"] == bad["rust"] == 200
    assert bad["smtp_sessions"] == bad["messages"] == bad["request_records"] == 1


@pytest.mark.parametrize(
    ("bad_target", "body"),
    [
        ("rust", "{"),
        ("rust", "[]"),
        ("rust", '{"message":"Queued. Thank you."}'),
        ("rust", '{"id":42,"message":"Queued. Thank you."}'),
        ("python", '{"message":[]}'),
        ("python", "[" * 20_000 + "]" * 20_000),
    ],
    ids=["syntax", "array", "missing-id", "numeric-id", "non-text-message", "deep-nesting"],
)
def test_report_retains_case_with_invalid_queue_receipt(
    monkeypatch: pytest.MonkeyPatch, bad_target: str, body: str
) -> None:
    def run_case(target: run_parity.Target, case: corpus.Case, n: int) -> run_parity.Outcome:
        outcome = _outcome()
        if target.name == bad_target and case.name == "bad-receipt":
            outcome.response = _response(200, body)
        return outcome

    monkeypatch.setattr(run_parity, "run_case", run_case)
    cases = [corpus.Case(name, corpus.Request(), 200) for name in ("bad-receipt", "valid")]
    py = run_parity.Target("python", ("127.0.0.1", 1))
    rs = run_parity.Target("rust", ("127.0.0.1", 2))
    report = run_parity.Report()
    run_parity.run_cases(py, rs, cases, report, [0], False)

    assert [case["name"] for case in report.cases] == ["bad-receipt", "valid"]
    assert report.cases[0]["messages"] == 1
    assert report.passed == 1 and report.skipped == []
    [(name, diffs)] = report.failures
    assert name == "bad-receipt"
    assert f"{bad_target}: invalid queue receipt (expected a JSON object with a string id)" in diffs


def _record_one_case(args: Any, cases: list[corpus.Case], report: run_parity.Report) -> None:
    report.observe(cases[0], _outcome(), _outcome())
    report.record(cases[0].name, [], None, False)


@pytest.mark.parametrize(
    "fault", ["short-write", "write", "write-and-close", "interrupt", "flush", "fsync", "replace"]
)
def test_report_publication_failure_preserves_previous_json(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], fault: str
) -> None:
    import io
    import os

    report = tmp_path / "report.json"
    previous = '{"previous":"complete"}\n'
    report.write_text(previous)
    monkeypatch.setattr(run_parity, "run_local", _record_one_case)
    original_open = io.open

    class FaultyFile:
        def __init__(self, stream: Any) -> None:
            self.stream = stream

        def __enter__(self) -> Any:
            return self

        def __exit__(self, *args: Any) -> None:
            self.close()

        def close(self) -> None:
            if not self.stream.closed:
                self.stream.close()
                if fault == "write-and-close":
                    raise OSError("injected stage close failure")

        def __getattr__(self, name: str) -> Any:
            return getattr(self.stream, name)

        def write(self, data: str) -> int:
            if fault in ("short-write", "write", "write-and-close", "interrupt"):
                written: int = self.stream.write(data[: len(data) // 2])
                if fault == "interrupt":
                    raise KeyboardInterrupt
                if fault in ("write", "write-and-close"):
                    raise OSError("injected write failure")
                return written
            result: int = self.stream.write(data)
            return result

        def flush(self) -> None:
            if fault == "flush":
                raise OSError("injected flush failure")
            self.stream.flush()

    def open_file(*args: Any, **kwargs: Any) -> Any:
        stream = original_open(*args, **kwargs)
        return FaultyFile(stream) if kwargs.get("opener") is not None else stream

    def fail(*args: Any, **kwargs: Any) -> None:
        raise OSError(f"injected {fault} failure")

    with monkeypatch.context() as patch:
        patch.setattr(io, "open", open_file)
        if fault in ("fsync", "replace"):
            patch.setattr(os, fault, fail)
        if fault == "interrupt":
            with pytest.raises(KeyboardInterrupt):
                run_parity.main(["--report", str(report)])
        else:
            assert run_parity.main(["--report", str(report)]) == 1
    assert report.read_text() == previous
    assert list(tmp_path.iterdir()) == [report]
    if fault != "interrupt":
        diagnostic = capsys.readouterr().err.splitlines()
        assert "report publication failed" in diagnostic[0]
        if fault == "write-and-close":
            assert "injected write failure" in diagnostic[0]
            assert "report stage close also failed" in "\n".join(diagnostic[1:])


def test_report_directory_sync_failure_preserves_published_receipt(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import os
    import stat

    report = tmp_path / "report.json"
    report.write_text('{"previous":true}\n')
    original_fsync = os.fsync

    def fsync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            assert json.loads(report.read_text())["failed"] == 0
            raise OSError("injected directory sync failure")
        original_fsync(fd)

    monkeypatch.setattr(run_parity, "run_local", _record_one_case)
    monkeypatch.setattr(os, "fsync", fsync)
    assert run_parity.main(["--report", str(report)]) == 1
    assert "report published with durability uncertain" in capsys.readouterr().err
    assert json.loads(report.read_text())["failed"] == 0
    assert list(tmp_path.iterdir()) == [report]


def test_report_replace_failure_survives_failed_stage_retirement(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import os

    report = tmp_path / "report.json"
    report.write_text('{"previous":true}\n')
    stages: list[Path] = []

    def replace(source: Path, destination: Path) -> None:
        assert destination == report
        stages.append(source)
        raise OSError("injected replace failure")

    def unlink(path: Path, missing_ok: bool = False) -> None:
        assert path == stages[0]
        assert missing_ok
        raise OSError("injected unlink failure")

    monkeypatch.setattr(run_parity, "run_local", _record_one_case)
    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", replace)
        patch.setattr(Path, "unlink", unlink)
        assert run_parity.main(["--report", str(report)]) == 1

    diagnostic = capsys.readouterr().err.splitlines()
    assert "report publication failed" in diagnostic[0]
    assert "injected replace failure" in diagnostic[0]
    assert str(stages[0]) in "\n".join(diagnostic[1:])
    assert '"failed"' not in "\n".join(diagnostic)
    assert json.loads(report.read_text()) == {"previous": True}
    assert json.loads(stages[0].read_text())["failed"] == 0


@pytest.mark.parametrize("sync_fails", [True, False])
def test_report_directory_close_preserves_publication_status(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    sync_fails: bool,
) -> None:
    import os
    import stat

    report = tmp_path / "report.json"
    directory: int | None = None
    original_fsync, original_close = os.fsync, os.close

    def fsync(fd: int) -> None:
        nonlocal directory
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            directory = fd
            if sync_fails:
                raise OSError("injected directory sync failure")
        original_fsync(fd)

    def close(fd: int) -> None:
        original_close(fd)
        if fd == directory:
            raise OSError("injected directory close failure")

    monkeypatch.setattr(run_parity, "run_local", _record_one_case)
    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fsync)
        patch.setattr(os, "close", close)
        assert run_parity.main(["--report", str(report)]) == 1

    diagnostic = capsys.readouterr().err.splitlines()
    if sync_fails:
        assert "report published with durability uncertain" in diagnostic[0]
        assert "injected directory sync failure" in diagnostic[0]
        assert "directory close also failed" in "\n".join(diagnostic[1:])
    else:
        assert "report published and synced" in diagnostic[0]
        assert "injected directory close failure" in diagnostic[0]
    assert json.loads(report.read_text())["failed"] == 0
    assert list(tmp_path.iterdir()) == [report]


@pytest.mark.parametrize("failed", [False, True])
def test_complete_report_is_published_after_sync(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, failed: bool
) -> None:
    import os
    import stat

    report = tmp_path / "report.json"
    report.write_text('{"previous":true}\n')
    events: list[str] = []
    original_fsync, original_replace = os.fsync, os.replace

    def record(args: Any, cases: list[corpus.Case], receipt: run_parity.Report) -> None:
        _record_one_case(args, cases, receipt)
        if failed:
            receipt.record("synthetic failure", ["mismatch"], None, False)

    def fsync(fd: int) -> None:
        events.append("sync directory" if stat.S_ISDIR(os.fstat(fd).st_mode) else "sync file")
        original_fsync(fd)

    def replace(source: Any, destination: Any) -> None:
        assert Path(source).parent == report.parent
        assert json.loads(Path(source).read_text())["failed"] == int(failed)
        assert json.loads(report.read_text()) == {"previous": True}
        events.append("replace")
        original_replace(source, destination)

    monkeypatch.setattr(run_parity, "run_local", record)
    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    assert run_parity.main(["--report", str(report)]) == int(failed)
    assert events == ["sync file", "replace", "sync directory"]
    assert json.loads(report.read_text())["failed"] == int(failed)
    assert list(tmp_path.iterdir()) == [report]


@pytest.mark.parametrize("existing_mode", [None, 0o644, 0o640])
def test_published_report_keeps_previous_or_umask_mode(
    tmp_path: Path, existing_mode: int | None
) -> None:
    import os
    import stat

    report = tmp_path / "report.json"
    if existing_mode is not None:
        report.write_text('{"previous":true}\n')
        report.chmod(existing_mode)
    previous_umask = os.umask(0o022)
    try:
        run_parity.publish_report(report, {"failed": 0})
    finally:
        os.umask(previous_umask)
    expected = 0o644 if existing_mode is None else existing_mode
    assert stat.S_IMODE(report.stat().st_mode) == expected
    assert json.loads(report.read_text()) == {"failed": 0}
    assert list(tmp_path.iterdir()) == [report]


def test_target_mode_baselines_capture_names_without_reading_payloads(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    py_dir, rs_dir = tmp_path / "py", tmp_path / "rs"
    for directory in (py_dir, rs_dir):
        directory.mkdir()
        (directory / "1.json").write_text("invalid historic JSON")
    reads: list[Path] = []
    read_text = Path.read_text

    def track_reads(path: Path, *args: Any, **kwargs: Any) -> str:
        reads.append(path)
        return read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", track_reads)

    def run_cases(
        py: run_parity.Target,
        rs: run_parity.Target,
        cases: list[corpus.Case],
        report: run_parity.Report,
        counter: list[int],
        verbose: bool,
    ) -> None:
        assert reads == []
        fresh = py_dir / "2.json"
        fresh.write_text(json.dumps({"message": None, "id": "fresh"}))
        assert [session["id"] for session in py.sessions()] == ["fresh"]
        assert py.sessions() == rs.sessions() == []
        assert reads == [fresh]

    monkeypatch.setattr(run_parity, "run_cases", run_cases)
    args = argparse.Namespace(
        targets="http://127.0.0.1:1,http://127.0.0.1:2",
        sinks=f"{py_dir},{rs_dir}",
        logs=None,
        verbose=False,
    )
    run_parity.run_targets(args, [], run_parity.Report())


def test_directory_target_ignores_retained_incomplete_attempts(tmp_path: Path) -> None:
    (tmp_path / "3.active").write_text("{}")
    target = run_parity.Target("rust", ("127.0.0.1", 1), sink_dir=tmp_path, startup_settle=0.1)
    started = time.monotonic()
    assert target.sessions() == []
    assert time.monotonic() - started < 1
    (tmp_path / "4.active").write_text("{}")
    assert target.in_flight()
    (tmp_path / "4.active").unlink()
    assert not target.in_flight()


def test_directory_target_waits_for_a_capture_in_progress_at_startup(tmp_path: Path) -> None:
    (tmp_path / "5.active").write_text("{}")

    def finish() -> None:
        (tmp_path / "5.json").write_text(json.dumps({"message": None, "id": "startup"}))
        (tmp_path / "5.active").unlink()

    timer = threading.Timer(0.2, finish)
    timer.start()
    try:
        target = run_parity.Target("rust", ("127.0.0.1", 1), sink_dir=tmp_path, startup_settle=5)
    finally:
        timer.join()
    assert target.stale_active == set()
    assert target.seen_sessions == {"5.json"}
    assert target.sessions() == []


def test_unsettled_capture_retires_target_pair(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    py_dir, rs_dir = tmp_path / "py", tmp_path / "rs"
    for directory in (py_dir, rs_dir):
        directory.mkdir()
    active = rs_dir / "1.active"
    late = rs_dir / "1.json"
    cases = [
        corpus.Case(name, corpus.Request(method="GET", path=f"/{name}"), 200)
        for name in ("done", "held", "next")
    ]
    requests: list[tuple[int, bytes]] = []
    clock = 0.0

    def sleep(delay: float) -> None:
        nonlocal clock
        clock += delay

    def exchange(address: tuple[str, int], pieces: list[bytes]) -> run_parity.Response:
        path = pieces[0].split()[1]
        requests.append((address[1], path))
        if (address[1], path) == (2, b"/held"):
            active.touch()
        if path == b"/next":
            late.write_text(json.dumps({"message": None, "id": "late"}))
            active.unlink(missing_ok=True)
        return _response(200, '{"status":"ok"}')

    monkeypatch.setattr(time, "monotonic", lambda: clock)
    monkeypatch.setattr(time, "sleep", sleep)
    monkeypatch.setattr(run_parity, "exchange", exchange)
    args = argparse.Namespace(
        targets="http://127.0.0.1:1,http://127.0.0.1:2",
        sinks=f"{py_dir},{rs_dir}",
        logs=None,
        verbose=False,
    )
    report = run_parity.Report()
    run_parity.run_targets(args, cases, report)
    late.write_text(json.dumps({"message": None, "id": "late"}))
    active.unlink(missing_ok=True)

    assert requests == [(1, b"/done"), (2, b"/done"), (1, b"/held"), (2, b"/held")]
    assert [case["name"] for case in report.cases] == ["done"]
    assert report.passed == 1
    assert report.failures == [
        ("held", ["harness error: rust: SMTP captures did not settle within 5 seconds"])
    ]
    assert report.skipped == ["next"]


def test_target_log_offset_is_set_before_follower_runs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    logs = [tmp_path / name for name in ("py.log", "rs.log")]
    for path in logs:
        path.write_text('{"event":"previous"}\n')
    release = threading.Event()
    thread = threading.Thread

    def delayed_thread(**kwargs: Any) -> threading.Thread:
        pump = kwargs.pop("target")

        def delayed_pump(*args: Any) -> None:
            if release.wait(2):
                pump(*args)

        return thread(target=delayed_pump, **kwargs)

    monkeypatch.setattr(threading, "Thread", delayed_thread)

    def run_cases(
        py: run_parity.Target,
        rs: run_parity.Target,
        cases: list[corpus.Case],
        report: run_parity.Report,
        counter: list[int],
        verbose: bool,
    ) -> None:
        marker = run_parity.marker_domain(counter[0])
        for target in (py, rs):
            assert target.log is not None
            target.log.expect_marker(counter[0])
        for path in logs:
            with path.open("a") as stream:
                stream.write('{"event":"request"}\n')
                stream.write(json.dumps({"path_domain": marker}) + "\n")
        release.set()
        for target in (py, rs):
            assert target.log is not None
            assert target.log.until_marker(counter[0], timeout=0.5) == [{"event": "request"}]

    monkeypatch.setattr(run_parity, "run_cases", run_cases)
    args = argparse.Namespace(
        targets="http://127.0.0.1:1,http://127.0.0.1:2",
        sinks=f"{tmp_path},{tmp_path}",
        logs=",".join(map(str, logs)),
        verbose=False,
    )
    run_parity.run_targets(args, [], run_parity.Report())


def test_target_log_open_failure_stops_setup(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = tmp_path / "relay.log"
    path.touch()

    def denied(*args: Any, **kwargs: Any) -> Any:
        raise PermissionError("synthetic denial")

    monkeypatch.setattr(Path, "open", denied)
    monkeypatch.setattr(threading.Thread, "start", lambda self: None)
    monkeypatch.setattr(run_parity, "run_cases", lambda *args: pytest.fail("unexpected cases"))
    args = argparse.Namespace(
        targets="http://127.0.0.1:1,http://127.0.0.1:2",
        sinks=f"{tmp_path},{tmp_path}",
        logs=f"{path},{path}",
        verbose=False,
    )
    with pytest.raises(
        SystemExit, match=r"python: cannot initialize log capture.*synthetic denial"
    ):
        run_parity.run_targets(args, [], run_parity.Report())
