from __future__ import annotations

import json
import logging
import sys
from collections.abc import Iterator
from dataclasses import replace
from io import StringIO

import pytest
from fastapi.testclient import TestClient

from mailgun_relay.app import log_startup
from mailgun_relay.config import Secrets, Settings
from mailgun_relay.logging_setup import access_logger, configure_logging
from mailgun_relay.smtp_client import FailureCategory, SmtpSubmitError
from mailgun_relay.version import __version__
from tests.conftest import RecordingSubmitter


class _FlushCountingStream(StringIO):
    """A stdout stand-in that counts how often it is flushed."""

    def __init__(self) -> None:
        super().__init__()
        self.flush_count = 0

    def flush(self) -> None:
        self.flush_count += 1
        super().flush()


@pytest.fixture(autouse=True)
def restore_root_logger() -> Iterator[None]:
    """Keep `configure_logging`'s global mutation from leaking into other tests."""
    root = logging.getLogger()
    previous_handlers = list(root.handlers)
    previous_level = root.level
    try:
        yield
    finally:
        root.handlers = previous_handlers
        root.setLevel(previous_level)


def _configure_logging_to_stream(
    monkeypatch: pytest.MonkeyPatch, level: str
) -> _FlushCountingStream:
    """Run the real `configure_logging` against a capturable stdout.

    It binds the handler to whatever `sys.stdout` is at call time, so patching
    stdout first exercises the production handler and formatter rather than a
    test double. This must happen inside the test body: pytest's own capture
    reassigns `sys.stdout` between the fixture-setup and call phases, so a
    patch applied during setup would be overwritten.
    """
    stream = _FlushCountingStream()
    monkeypatch.setattr(sys, "stdout", stream)
    configure_logging(level)
    return stream


def test_each_record_is_flushed_to_stdout_immediately(monkeypatch: pytest.MonkeyPatch) -> None:
    """Records must not sit in a userspace buffer waiting for the process to exit.

    Under systemd, stdout is a pipe to journald and therefore block-buffered.
    `logging.StreamHandler.emit` flushes after every record, which is what makes
    the relay's log lines show up in the journal in real time. This test pins
    that guarantee: if it ever regresses, the relay silently goes dark instead
    of only looking that way.
    """
    stream = _configure_logging_to_stream(monkeypatch, "INFO")
    access_logger().info("request", extra={"event": "request", "result": "ok"})

    assert stream.flush_count >= 1
    assert json.loads(stream.getvalue().strip())["event"] == "request"


def test_startup_line_records_effective_configuration(
    monkeypatch: pytest.MonkeyPatch,
    test_settings: Settings,
    test_secrets: Secrets,
) -> None:
    stream = _configure_logging_to_stream(monkeypatch, test_settings.log_level)
    log_startup(test_settings, test_secrets)

    payload = json.loads(stream.getvalue().strip())
    assert payload["event"] == "startup"
    assert payload["level"] == "INFO"
    assert payload["logger"] == "mailgun_relay.service"
    assert payload["version"] == __version__
    assert payload["bind"] == f"{test_settings.bind_host}:{test_settings.bind_port}"
    assert payload["smtp_host"] == test_settings.smtp_host
    assert payload["smtp_port"] == test_settings.smtp_port
    assert payload["smtp_starttls"] is test_settings.smtp_starttls
    assert payload["smtp_custom_ca"] is False
    assert payload["smtp_max_concurrency"] == test_settings.smtp_max_concurrency
    assert payload["fail_on_partial_refusal"] is False
    assert payload["token_labels"] == ["homepage-staging", "python-podcast-staging"]


def test_startup_warns_about_tokens_without_address_list(
    monkeypatch: pytest.MonkeyPatch,
    test_settings: Settings,
    test_secrets: Secrets,
) -> None:
    domain_only = replace(
        test_secrets.tokens[0], label="zz-domain-only", allowed_from_addresses=None
    )
    other = replace(test_secrets.tokens[1], label="aa-domain-only", allowed_from_addresses=None)
    secrets = replace(test_secrets, tokens=(*test_secrets.tokens, domain_only, other))
    stream = _configure_logging_to_stream(monkeypatch, test_settings.log_level)
    log_startup(test_settings, secrets)

    records = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert [record["event"] for record in records] == ["token_without_address_list", "startup"]
    assert records[0]["token_labels"] == ["aa-domain-only", "zz-domain-only"]
    assert records[0]["token_count"] == 2
    assert records[0]["token_labels_truncated"] is False
    assert records[0]["level"] == "WARNING"
    assert domain_only.token_sha256 not in stream.getvalue()

    stream = _configure_logging_to_stream(monkeypatch, "ERROR")
    log_startup(test_settings, secrets)
    records = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert [record["level"] for record in records] == ["ERROR", "ERROR"]


def test_startup_warning_lists_labels_up_to_a_byte_budget(
    monkeypatch: pytest.MonkeyPatch,
    test_settings: Settings,
    test_secrets: Secrets,
) -> None:
    tokens = tuple(
        replace(test_secrets.tokens[0], label=f"{i:03}" + "x" * 337, allowed_from_addresses=None)
        for i in range(200)
    )
    stream = _configure_logging_to_stream(monkeypatch, test_settings.log_level)
    log_startup(test_settings, replace(test_secrets, tokens=tokens))

    warning = json.loads(stream.getvalue().splitlines()[0])
    assert warning["token_count"] == 200
    assert warning["token_labels_truncated"] is True
    assert len(warning["token_labels"]) == 32_768 // 343
    assert warning["token_labels"][0].startswith("000")


def test_startup_warning_survives_escaped_and_unencodable_labels(
    monkeypatch: pytest.MonkeyPatch,
    test_settings: Settings,
    test_secrets: Secrets,
) -> None:
    tokens = tuple(
        replace(test_secrets.tokens[0], label=label, allowed_from_addresses=None)
        for label in ("a\ud800", "b" + '"' * 32_768)
    )
    stream = _configure_logging_to_stream(monkeypatch, test_settings.log_level)
    log_startup(test_settings, replace(test_secrets, tokens=tokens))

    lines = stream.getvalue().splitlines()
    assert [json.loads(line)["event"] for line in lines] == [
        "token_without_address_list",
        "startup",
    ]
    warning = json.loads(lines[0])
    assert warning["token_count"] == 2
    assert warning["token_labels"] == ["a\ud800"]
    assert warning["token_labels_truncated"] is True
    assert len(lines[0]) < 65_536


def test_startup_line_survives_a_raised_log_level(
    monkeypatch: pytest.MonkeyPatch,
    test_settings: Settings,
    test_secrets: Secrets,
) -> None:
    """Quietening the access log must not remove the "is logging alive" anchor."""
    stream = _configure_logging_to_stream(monkeypatch, "WARNING")
    access_logger().info("request", extra={"event": "request", "result": "ok"})
    log_startup(test_settings, test_secrets)

    lines = stream.getvalue().splitlines()
    assert len(lines) == 1, "the INFO access record should have been filtered out"
    payload = json.loads(lines[0])
    assert payload["event"] == "startup"
    assert payload["level"] == "WARNING"


def test_startup_line_never_leaks_credentials(
    monkeypatch: pytest.MonkeyPatch,
    test_settings: Settings,
    test_secrets: Secrets,
) -> None:
    stream = _configure_logging_to_stream(monkeypatch, test_settings.log_level)
    log_startup(test_settings, test_secrets)

    line = stream.getvalue()
    assert test_secrets.smtp.password not in line
    assert test_secrets.smtp.username not in line
    for policy in test_secrets.tokens:
        assert policy.token_sha256 not in line


@pytest.mark.parametrize("status", [200, 500, 502, 503])
@pytest.mark.parametrize("threshold", ["INFO", "WARNING"])
def test_request_severity_follows_final_status(
    monkeypatch: pytest.MonkeyPatch,
    client: TestClient,
    recording_smtp: RecordingSubmitter,
    homepage_token: str,
    test_secrets: Secrets,
    status: int,
    threshold: str,
) -> None:
    marker = "synthetic-private-message"
    recipient = "synthetic-private-recipient@example.test"
    if status == 500:
        recording_smtp.raise_with = RuntimeError(marker)
    elif status in {502, 503}:
        category = FailureCategory.PERMANENT if status == 502 else FailureCategory.TEMPORARY
        recording_smtp.raise_with = SmtpSubmitError(category, reason=marker)
    stream = _configure_logging_to_stream(monkeypatch, threshold)
    response = client.post(
        "/v3/mg.wersdoerfer.de/messages",
        auth=("api", homepage_token),
        data={
            "from": "jochen-homepage@wersdoerfer.de",
            "to": recipient,
            "subject": marker,
            "text": marker,
        },
    )
    assert response.status_code == status
    assert len(recording_smtp.calls) == 1
    records = [json.loads(line) for line in stream.getvalue().splitlines()]
    requests = [record for record in records if record["event"] == "request"]
    if status == 200 and threshold == "WARNING":
        assert requests == []
    else:
        assert len(requests) == 1
        assert requests[0]["level"] == ("INFO" if status == 200 else "ERROR")
        assert requests[0]["status_code"] == status
        assert requests[0]["token_label"] == "homepage-staging"
    shown = stream.getvalue()
    for secret in [marker, recipient, homepage_token, test_secrets.smtp.password]:
        assert secret not in shown
    for policy in test_secrets.tokens:
        assert policy.token_sha256 not in shown


class _NeverFormat:
    def __str__(self) -> str:
        raise AssertionError("raw log object must not be formatted")


def test_explicit_event_never_formats_raw_message_or_args(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stream = _configure_logging_to_stream(monkeypatch, "INFO")
    # Exercise both message coercion and %-argument interpolation through the
    # real handler, plus the reserved exception fields.
    for msg in [_NeverFormat(), "raw %s"]:
        access_logger().info(
            msg,
            _NeverFormat(),
            extra={"event": "request", "result": "ok", "status_code": 200},
            exc_info=(RuntimeError, RuntimeError("synthetic-private-exception"), None),
        )
    records = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert len(records) == 2
    for record in records:
        assert record["event"] == "request"
        assert record["result"] == "ok"
        assert record["status_code"] == 200
        assert {"msg", "args", "exc_info", "exc_text", "stack_info"}.isdisjoint(record)
    assert "synthetic-private-exception" not in stream.getvalue()


def test_unstructured_record_retains_formatted_event_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stream = _configure_logging_to_stream(monkeypatch, "INFO")
    access_logger().info("fallback %s", "event")
    assert json.loads(stream.getvalue())["event"] == "fallback event"


def test_oversized_unauthenticated_path_domain_is_capped_in_the_request_record(
    monkeypatch: pytest.MonkeyPatch, client: TestClient
) -> None:
    stream = _configure_logging_to_stream(monkeypatch, "INFO")
    response = client.post("/v3/" + "%01" * 20_000 + "/messages", data={"from": "x@example.test"})
    assert response.status_code == 401
    records = [json.loads(line) for line in stream.getvalue().splitlines()]
    requests = [record for record in records if record["event"] == "request"]
    assert len(requests) == 1
    # Capped like `from` (and the Rust runtime), so the record stays small.
    assert len(requests[0]["path_domain"]) == 320
