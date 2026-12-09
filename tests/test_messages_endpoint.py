from __future__ import annotations

import base64
import io
import json
import logging
import tomllib
from collections.abc import Iterator
from dataclasses import replace
from email.message import EmailMessage
from pathlib import Path
from typing import cast

import pytest
from fastapi.testclient import TestClient
from httpx import Response

from mailgun_relay.app import create_app
from mailgun_relay.logging_setup import _JsonFormatter, access_logger
from mailgun_relay.routes import AppState
from mailgun_relay.smtp_client import FailureCategory, SmtpSubmitError
from tests.conftest import RecordingSubmitter


def basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode("ascii")


@pytest.fixture
def auth(homepage_token: str) -> dict[str, str]:
    return {"Authorization": basic("api", homepage_token)}


@pytest.fixture
def podcast_auth(podcast_token: str) -> dict[str, str]:
    return {"Authorization": basic("api", podcast_token)}


def _minimum_form() -> dict[str, list[str]]:
    return {
        "from": ["Jochen <jochen-homepage@wersdoerfer.de>"],
        "to": ["admin@wersdoerfer.de"],
        "subject": ["hi"],
        "text": ["hello"],
    }


def _with(extra: dict[str, list[str]]) -> dict[str, list[str]]:
    f = _minimum_form()
    for k, vs in extra.items():
        f.setdefault(k, []).extend(vs)
    return f


_ENCODINGS = ["urlencoded", "multipart"]


def _post_form(
    client: TestClient,
    headers: dict[str, str],
    form: dict[str, list[str]],
    *,
    encoding: str,
    domain: str = "mg.wersdoerfer.de",
) -> Response:
    """POST ``form`` as Anymail would, in either form encoding.

    httpx only switches to multipart when files are attached, so the multipart
    body is built by hand (UTF-8, no charset parameter, as Anymail sends it).
    """
    url = f"/v3/{domain}/messages"
    if encoding == "urlencoded":
        return cast(Response, client.post(url, headers=headers, data=form))
    boundary = "s0py-test-boundary"
    parts = [
        f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'
        for name, values in form.items()
        for value in values
    ]
    body = ("".join(parts) + f"--{boundary}--\r\n").encode("utf-8")
    return cast(
        Response,
        client.post(
            url,
            headers={**headers, "Content-Type": f"multipart/form-data; boundary={boundary}"},
            content=body,
        ),
    )


def test_happy_path_returns_queued(
    client: TestClient, auth: dict[str, str], recording_smtp: RecordingSubmitter
) -> None:
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=_minimum_form())
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["message"] == "Queued. Thank you."
    assert body["id"].startswith("<") and body["id"].endswith("@mailgun.home.xn--wersdrfer-47a.de>")
    assert len(recording_smtp.calls) == 1
    sent = recording_smtp.calls[0]
    assert sent.envelope_sender == "mailgun-relay@xn--wersdrfer-47a.de"
    assert sent.recipients == ["admin@wersdoerfer.de"]
    assert sent.message["Message-Id"] == body["id"]


def test_auth_missing_returns_401_with_realm(client: TestClient) -> None:
    r = client.post("/v3/mg.wersdoerfer.de/messages", data=_minimum_form())
    assert r.status_code == 401
    assert r.headers.get("WWW-Authenticate") == 'Basic realm="MG API"'


def test_auth_wrong_password_returns_401(client: TestClient) -> None:
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages",
        headers={"Authorization": basic("api", "nope")},
        data=_minimum_form(),
    )
    assert r.status_code == 401


def test_auth_wrong_username_returns_401(client: TestClient, homepage_token: str) -> None:
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages",
        headers={"Authorization": basic("notapi", homepage_token)},
        data=_minimum_form(),
    )
    assert r.status_code == 401


def test_path_domain_not_allowed_returns_403(client: TestClient, auth: dict[str, str]) -> None:
    r = client.post("/v3/evil.test/messages", headers=auth, data=_minimum_form())
    assert r.status_code == 403


def test_homepage_uses_cross_domain_path_and_from(
    client: TestClient, auth: dict[str, str], recording_smtp: RecordingSubmitter
) -> None:
    """Production homepage uses cross-domain policy: path subdomain != from domain.

    This pins the shipped shape so a future refactor that conflates the two
    domains (or that copy-pastes a same-domain example into SOPS) fails fast.
    """
    # Path subdomain: mg.wersdoerfer.de (Mailgun sender domain).
    # From-domain: wersdoerfer.de (the parent — Mailgun lets you send from
    # the parent through a sender subdomain).
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=_minimum_form())
    assert r.status_code == 200, r.text
    sent = recording_smtp.calls[0]
    assert str(sent.message["From"]).endswith("@wersdoerfer.de>")


def test_homepage_parent_domain_as_path_returns_403(
    client: TestClient, auth: dict[str, str]
) -> None:
    """Regression guard: POST to /v3/wersdoerfer.de/messages must 403.

    The pre-deploy plan-doc value used `wersdoerfer.de` as path subdomain.
    The shipped token policy is strict: only `mg.wersdoerfer.de` is in
    `mailgun_domains`. Any operator who copies the old example into SOPS
    will see this 403 — the test exists so the production policy shape
    cannot quietly regress to that wrong value.
    """
    r = client.post("/v3/wersdoerfer.de/messages", headers=auth, data=_minimum_form())
    assert r.status_code == 403


def test_from_address_outside_allowlist_returns_403(
    client: TestClient, auth: dict[str, str]
) -> None:
    form = {
        "from": ["Someone Else <someone-else@wersdoerfer.de>"],
        "to": ["admin@wersdoerfer.de"],
        "subject": ["hi"],
        "text": ["hello"],
    }
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=form)
    assert r.status_code == 403


def test_from_domain_outside_allowlist_returns_403(
    client: TestClient, auth: dict[str, str]
) -> None:
    form = {
        "from": ["Someone <someone@other.test>"],
        "to": ["admin@wersdoerfer.de"],
        "subject": ["hi"],
        "text": ["hello"],
    }
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=form)
    assert r.status_code == 403


def test_unsupported_o_field_returns_400(client: TestClient, auth: dict[str, str]) -> None:
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages",
        headers=auth,
        data=_with({"o:tag": ["foo"]}),
    )
    assert r.status_code == 400


def test_unsupported_v_field_returns_400(client: TestClient, auth: dict[str, str]) -> None:
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages",
        headers=auth,
        data=_with({"v:userid": ["xyz"]}),
    )
    assert r.status_code == 400


def test_template_field_returns_400(client: TestClient, auth: dict[str, str]) -> None:
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages",
        headers=auth,
        data=_with({"template": ["welcome"]}),
    )
    assert r.status_code == 400


def test_recipient_variables_returns_400(client: TestClient, auth: dict[str, str]) -> None:
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages",
        headers=auth,
        data=_with({"recipient-variables": ["{}"]}),
    )
    assert r.status_code == 400


def test_subject_crlf_returns_400(client: TestClient, auth: dict[str, str]) -> None:
    form = {
        "from": ["Jochen <jochen-homepage@wersdoerfer.de>"],
        "to": ["admin@wersdoerfer.de"],
        "subject": ["hi\nBcc: evil@x.com"],
        "text": ["hello"],
    }
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=form)
    assert r.status_code == 400


def test_dangerous_h_bcc_returns_400(client: TestClient, auth: dict[str, str]) -> None:
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages",
        headers=auth,
        data=_with({"h:Bcc": ["evil@x.com"]}),
    )
    assert r.status_code == 400


@pytest.mark.parametrize("name", ["h:DKIM-Signature", "h:ARC-Seal", "h:Authentication-Results"])
def test_authentication_headers_return_400_before_smtp(
    client: TestClient,
    auth: dict[str, str],
    recording_smtp: RecordingSubmitter,
    name: str,
) -> None:
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages",
        headers=auth,
        data=_with({name: ["v=1; a=rsa-sha256; d=evil.test"]}),
    )
    assert r.status_code == 400
    assert recording_smtp.calls == []


def test_non_ascii_references_is_400_before_smtp(
    client: TestClient, auth: dict[str, str], recording_smtp: RecordingSubmitter
) -> None:
    # smtplib could not serialise it and answered 502 after the SMTP login.
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages",
        headers=auth,
        data=_with({"h:References": ["<jörg@wersdoerfer.de>"]}),
    )
    assert r.status_code == 400
    assert recording_smtp.calls == []


def test_reply_to_header_propagates(
    client: TestClient, auth: dict[str, str], recording_smtp: RecordingSubmitter
) -> None:
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages",
        headers=auth,
        data=_with({"h:Reply-To": ["support@wersdoerfer.de"]}),
    )
    assert r.status_code == 200, r.text
    assert recording_smtp.calls[0].message["Reply-To"] == "support@wersdoerfer.de"


def test_reply_to_with_quoted_comma_in_display_name(
    client: TestClient, auth: dict[str, str], recording_smtp: RecordingSubmitter
) -> None:
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages",
        headers=auth,
        data=_with({"h:Reply-To": ['"Doe, Jane" <support@wersdoerfer.de>']}),
    )
    assert r.status_code == 200, r.text
    assert "support@wersdoerfer.de" in str(recording_smtp.calls[0].message["Reply-To"])


def test_reply_to_with_multiple_addresses(
    client: TestClient, auth: dict[str, str], recording_smtp: RecordingSubmitter
) -> None:
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages",
        headers=auth,
        data=_with({"h:Reply-To": ["a@wersdoerfer.de, b@wersdoerfer.de"]}),
    )
    assert r.status_code == 200, r.text
    rt = str(recording_smtp.calls[0].message["Reply-To"])
    assert "a@wersdoerfer.de" in rt
    assert "b@wersdoerfer.de" in rt


def test_bcc_only_envelope_not_in_headers(
    client: TestClient, auth: dict[str, str], recording_smtp: RecordingSubmitter
) -> None:
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages",
        headers=auth,
        data=_with({"bcc": ["secret@wersdoerfer.de"]}),
    )
    assert r.status_code == 200, r.text
    sent = recording_smtp.calls[0]
    assert set(sent.recipients) == {"admin@wersdoerfer.de", "secret@wersdoerfer.de"}
    assert sent.message.get("Bcc") is None
    serialized = bytes(sent.message)
    assert b"secret@wersdoerfer.de" not in serialized


def test_cc_in_headers_and_envelope(
    client: TestClient, auth: dict[str, str], recording_smtp: RecordingSubmitter
) -> None:
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages",
        headers=auth,
        data=_with({"cc": ["copied@wersdoerfer.de"]}),
    )
    assert r.status_code == 200, r.text
    sent = recording_smtp.calls[0]
    assert "copied@wersdoerfer.de" in str(sent.message["Cc"])
    assert "copied@wersdoerfer.de" in sent.recipients


def test_smtp_temporary_returns_503(
    client: TestClient, auth: dict[str, str], recording_smtp: RecordingSubmitter
) -> None:
    recording_smtp.raise_with = SmtpSubmitError(FailureCategory.TEMPORARY, reason="busy")
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=_minimum_form())
    assert r.status_code == 503


def test_smtp_permanent_returns_502(
    client: TestClient, auth: dict[str, str], recording_smtp: RecordingSubmitter
) -> None:
    recording_smtp.raise_with = SmtpSubmitError(FailureCategory.PERMANENT, reason="rejected")
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=_minimum_form())
    assert r.status_code == 502


def test_smtp_auth_returns_502(
    client: TestClient, auth: dict[str, str], recording_smtp: RecordingSubmitter
) -> None:
    recording_smtp.raise_with = SmtpSubmitError(FailureCategory.AUTH, reason="bad creds")
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=_minimum_form())
    assert r.status_code == 502


def test_attachment_accepted(
    client: TestClient, auth: dict[str, str], recording_smtp: RecordingSubmitter
) -> None:
    files = [("attachment", ("hello.txt", b"hello attachment", "text/plain"))]
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages", headers=auth, data=_minimum_form(), files=files
    )
    assert r.status_code == 200, r.text
    sent = recording_smtp.calls[0]
    serialized = bytes(sent.message)
    assert b"hello.txt" in serialized


def test_attachment_too_big_returns_413(client: TestClient, auth: dict[str, str]) -> None:
    too_big = b"x" * 600_000
    files = [("attachment", ("big.bin", too_big, "application/octet-stream"))]
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages", headers=auth, data=_minimum_form(), files=files
    )
    assert r.status_code == 413


def test_too_many_attachments_returns_413(client: TestClient, auth: dict[str, str]) -> None:
    files = [("attachment", (f"f{i}.txt", b"x", "text/plain")) for i in range(4)]
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages", headers=auth, data=_minimum_form(), files=files
    )
    assert r.status_code == 413


def test_far_too_many_attachments_still_returns_413(
    client: TestClient, auth: dict[str, str]
) -> None:
    """A flood well past max_files hits starlette's cap; must still be 413, not 400."""
    files = [("attachment", (f"f{i}.txt", b"x", "text/plain")) for i in range(20)]
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages", headers=auth, data=_minimum_form(), files=files
    )
    assert r.status_code == 413, r.text


def test_python_podcast_token_uses_its_own_path(
    client: TestClient, podcast_auth: dict[str, str], recording_smtp: RecordingSubmitter
) -> None:
    form = {
        "from": ["Python Podcast <noreply@mg.python-podcast.de>"],
        "to": ["jochen-pythonpodcast@wersdoerfer.de"],
        "subject": ["ack"],
        "text": ["body"],
    }
    r = client.post("/v3/mg.python-podcast.de/messages", headers=podcast_auth, data=form)
    assert r.status_code == 200, r.text
    sent = recording_smtp.calls[0]
    assert sent.envelope_sender == "mailgun-relay@xn--wersdrfer-47a.de"
    assert sent.message["From"] == "Python Podcast <noreply@mg.python-podcast.de>"


def test_homepage_token_cannot_use_podcast_domain(client: TestClient, auth: dict[str, str]) -> None:
    form = {
        "from": ["Python Podcast <noreply@mg.python-podcast.de>"],
        "to": ["anyone@wersdoerfer.de"],
        "subject": ["hi"],
        "text": ["hi"],
    }
    r = client.post("/v3/mg.python-podcast.de/messages", headers=auth, data=form)
    assert r.status_code == 403


def test_no_recipients_returns_400(client: TestClient, auth: dict[str, str]) -> None:
    form = {
        "from": ["Jochen <jochen-homepage@wersdoerfer.de>"],
        "subject": ["hi"],
        "text": ["hello"],
    }
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=form)
    assert r.status_code == 400


def test_no_body_returns_400(client: TestClient, auth: dict[str, str]) -> None:
    form = {
        "from": ["Jochen <jochen-homepage@wersdoerfer.de>"],
        "to": ["admin@wersdoerfer.de"],
        "subject": ["hi"],
    }
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=form)
    assert r.status_code == 400


def test_huge_text_returns_413(client: TestClient, auth: dict[str, str], app_state: object) -> None:
    # tests/conftest.py sets max_body_bytes=1_048_576; exceed it with text.
    form = {
        "from": ["Jochen <jochen-homepage@wersdoerfer.de>"],
        "to": ["admin@wersdoerfer.de"],
        "subject": ["x"],
        "text": ["A" * 2_000_000],
    }
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=form)
    assert r.status_code == 413


@pytest.mark.parametrize("encoding", _ENCODINGS)
def test_amp_markup_utf8_byte_limit(
    client: TestClient,
    auth: dict[str, str],
    recording_smtp: RecordingSubmitter,
    encoding: str,
) -> None:
    prefix, suffix = "<html amp4email><body>", "</body></html>"
    padding = "a" * (200_000 - len(prefix) - len(suffix) - 1)
    ordinary_body = "b" * 200_001
    form = _with({"amp-html": [f"{prefix}{padding}a{suffix}"], "html": [ordinary_body]})
    form["text"] = [ordinary_body]
    accepted = _post_form(client, auth, form, encoding=encoding)
    assert accepted.status_code == 200, accepted.text
    assert len(recording_smtp.calls) == 1

    # Replace one ASCII character with a two-byte character.
    form["amp-html"] = [f"{prefix}{padding}é{suffix}"]
    rejected = _post_form(client, auth, form, encoding=encoding)
    assert rejected.status_code == 413, rejected.text
    assert rejected.json() == {"message": "amp-html exceeds 200000 UTF-8 bytes"}
    assert len(recording_smtp.calls) == 1


def test_inline_counts_toward_max_attachments_returns_413(
    client: TestClient, auth: dict[str, str]
) -> None:
    # max_attachments=3 in the test settings.
    files = [("inline", (f"f{i}.txt", b"x", "text/plain")) for i in range(4)]
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages", headers=auth, data=_minimum_form(), files=files
    )
    assert r.status_code == 413


def test_mixed_attachment_inline_counts_toward_max_attachments(
    client: TestClient, auth: dict[str, str]
) -> None:
    # 2 attachments + 2 inlines = 4 > max_attachments(3)
    files = [("attachment", (f"a{i}.txt", b"x", "text/plain")) for i in range(2)] + [
        ("inline", (f"i{i}.txt", b"x", "text/plain")) for i in range(2)
    ]
    r = client.post(
        "/v3/mg.wersdoerfer.de/messages", headers=auth, data=_minimum_form(), files=files
    )
    assert r.status_code == 413


@pytest.mark.parametrize("bad_from", ["not-an-email", "bad@bad domain"])
def test_malformed_from_address_returns_400(
    client: TestClient, auth: dict[str, str], bad_from: str
) -> None:
    """A malformed sender is a bad request (400), not an authorization failure (403)."""
    form = {"from": [bad_from], "to": ["admin@wersdoerfer.de"], "subject": ["x"], "text": ["y"]}
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=form)
    assert r.status_code == 400, r.text


def test_injected_from_crlf_returns_400(client: TestClient, auth: dict[str, str]) -> None:
    """CRLF in `from` is header injection → 400, not silently reinterpreted to 403."""
    form = {
        "from": ["jochen-homepage@wersdoerfer.de\nBcc: evil@wersdoerfer.de"],
        "to": ["admin@wersdoerfer.de"],
        "subject": ["x"],
        "text": ["y"],
    }
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=form)
    assert r.status_code == 400, r.text


def test_malformed_to_address_returns_400(client: TestClient, auth: dict[str, str]) -> None:
    form = {
        "from": ["Jochen <jochen-homepage@wersdoerfer.de>"],
        "to": ["bad@bad domain"],
        "subject": ["x"],
        "text": ["body"],
    }
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=form)
    assert r.status_code == 400


def test_malformed_reply_to_returns_400(client: TestClient, auth: dict[str, str]) -> None:
    form = _with({"h:Reply-To": ["bad@bad domain"]})
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=form)
    assert r.status_code == 400


def test_path_domain_logged_as_punycode(
    client: TestClient,
    auth: dict[str, str],
    homepage_token: str,
) -> None:
    """A request whose path uses a U-label should still log the A-label."""
    import io as _io
    import logging as _logging

    buf = _io.StringIO()
    handler = _logging.StreamHandler(buf)
    handler.setFormatter(_JsonFormatter())
    log = access_logger()
    saved = list(log.handlers)
    saved_prop = log.propagate
    log.handlers = [handler]
    log.setLevel(_logging.INFO)
    log.propagate = False
    try:
        # Path uses U-label for an unrelated domain; we only assert on the log,
        # not on the response status (policy will reject 403).
        r = client.post(
            "/v3/wersdörfer.de/messages",
            headers=auth,
            data=_minimum_form(),
        )
        assert r.status_code in (200, 403)
    finally:
        handler.flush()
        log.handlers = saved
        log.propagate = saved_prop
    rec = next(json.loads(line) for line in buf.getvalue().splitlines() if line.strip())
    assert rec["path_domain"] == "xn--wersdrfer-47a.de"


def test_log_redacts_token_and_smtp_password(
    client: TestClient,
    auth: dict[str, str],
    homepage_token: str,
) -> None:
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.setFormatter(_JsonFormatter())
    log = access_logger()
    saved_handlers = list(log.handlers)
    saved_propagate = log.propagate
    log.handlers = [handler]
    log.setLevel(logging.INFO)
    log.propagate = False
    try:
        r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=_minimum_form())
        assert r.status_code == 200, r.text
    finally:
        handler.flush()
        log.handlers = saved_handlers
        log.propagate = saved_propagate
    out = buf.getvalue()
    assert homepage_token not in out
    assert "not-a-real-password" not in out
    parsed = [json.loads(line) for line in out.splitlines() if line.strip()]
    rec = next(r for r in parsed if r.get("event") == "request")
    assert rec["token_label"] == "homepage-staging"
    assert rec["recipient_count"] == 1
    assert rec["status_code"] == 200
    assert rec["message_id"].startswith("<")
    assert rec["from"] == "Jochen <jochen-homepage@wersdoerfer.de>"


# --- Partial recipient refusal ------------------------------------------------


def _partial_form() -> dict[str, list[str]]:
    form = _minimum_form()
    form["to"] = ["admin@wersdoerfer.de", "gone-user@Example.org"]
    form["bcc"] = ["hidden-user@example.net"]
    return form


@pytest.fixture
def access_log_lines() -> Iterator[io.StringIO]:
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.setFormatter(_JsonFormatter())
    log = access_logger()
    saved_handlers = list(log.handlers)
    saved_propagate = log.propagate
    saved_level = log.level
    log.handlers = [handler]
    log.setLevel(logging.INFO)
    log.propagate = False
    try:
        yield buf
    finally:
        handler.flush()
        log.handlers = saved_handlers
        log.propagate = saved_propagate
        log.setLevel(saved_level)


def _records(buf: io.StringIO) -> list[dict[str, object]]:
    return [json.loads(line) for line in buf.getvalue().splitlines() if line.strip()]


@pytest.mark.parametrize(("name_length", "expected"), [(76, 200), (77, 400)])
def test_custom_header_name_limit_precedes_mime(
    client: TestClient,
    auth: dict[str, str],
    recording_smtp: RecordingSubmitter,
    access_log_lines: io.StringIO,
    name_length: int,
    expected: int,
) -> None:
    name = "X-" + "a" * (name_length - 2)
    response = client.post(
        "/v3/mg.wersdoerfer.de/messages", headers=auth, data=_with({f"h:{name}": ["tag"]})
    )
    assert response.status_code == expected
    if expected == 400:
        assert _records(access_log_lines)[0]["error_class"] == "HeaderTooLongError"
        assert name not in response.text
        assert not recording_smtp.calls
    else:
        assert len(recording_smtp.calls) == 1
        assert recording_smtp.calls[0].message[name] == "tag"


def test_partial_refusal_answers_200_and_reports_refusals_in_logs(
    client: TestClient,
    auth: dict[str, str],
    recording_smtp: RecordingSubmitter,
    access_log_lines: io.StringIO,
) -> None:
    recording_smtp.refused = {
        "gone-user@Example.org": (550, b"5.1.1 <gone-user@Example.org>: no such user"),
        "hidden-user@example.net": (450, b"4.2.0 <hidden-user@example.net>: greylisted"),
    }
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=_partial_form())

    # Mailgun-compatible: the message was accepted for the other recipient, so
    # the body keeps the exact shape Anymail parses, and a retry would only
    # duplicate it.
    assert r.status_code == 200, r.text
    assert r.json()["message"] == "Queued. Thank you."

    out = access_log_lines.getvalue()
    # Local parts of refused recipients are personal data and never logged,
    # neither directly nor through the SMTP reply text that echoes them.
    assert "gone-user" not in out
    assert "hidden-user" not in out
    assert "no such user" not in out

    records = _records(access_log_lines)
    warning = next(rec for rec in records if rec.get("event") == "recipients_refused")
    request = next(rec for rec in records if rec.get("event") == "request")
    assert warning["level"] == "WARNING"
    assert warning["refused_count"] == 2
    assert warning["recipient_count"] == 3
    assert warning["refused"] == [
        {"domain": "example.net", "code": 450},
        {"domain": "example.org", "code": 550},
    ]
    assert warning["request_id"] == request["request_id"]
    assert warning["message_id"] == request["message_id"] == r.json()["id"]
    assert request["refused_count"] == 2
    assert request["recipient_count"] == 3
    assert request["result"] == "partial_refusal"
    assert request["status_code"] == 200


def test_full_acceptance_logs_zero_refusals(
    client: TestClient,
    auth: dict[str, str],
    access_log_lines: io.StringIO,
) -> None:
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=_minimum_form())
    assert r.status_code == 200, r.text
    records = _records(access_log_lines)
    assert not any(rec.get("event") == "recipients_refused" for rec in records)
    request = next(rec for rec in records if rec.get("event") == "request")
    assert request["refused_count"] == 0
    assert request["result"] == "ok"


@pytest.fixture
def strict_client(app_state: AppState) -> Iterator[TestClient]:
    settings = app_state.settings.model_copy(update={"fail_on_partial_refusal": True})
    app = create_app(app_state=replace(app_state, settings=settings))
    with TestClient(app) as tc:
        yield tc


def test_partial_refusal_answers_502_when_configured(
    strict_client: TestClient,
    auth: dict[str, str],
    recording_smtp: RecordingSubmitter,
    access_log_lines: io.StringIO,
) -> None:
    recording_smtp.refused = {"gone-user@example.org": (550, b"no")}
    r = strict_client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=_partial_form())
    assert r.status_code == 502
    body = r.json()
    assert set(body) == {"message"}
    assert "1 of 3" in body["message"]
    assert "gone-user" not in body["message"]
    # The message was still handed to SMTP once; the relay does not retry.
    assert len(recording_smtp.calls) == 1

    records = _records(access_log_lines)
    assert any(rec.get("event") == "recipients_refused" for rec in records)
    request = next(rec for rec in records if rec.get("event") == "request")
    assert request["status_code"] == 502
    assert request["result"] == "partial_refusal"
    assert request["refused_count"] == 1


def test_strict_mode_full_acceptance_still_200(
    strict_client: TestClient,
    auth: dict[str, str],
) -> None:
    r = strict_client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=_minimum_form())
    assert r.status_code == 200, r.text


def test_mypy_without_arguments_checks_the_tests() -> None:
    """`uv run mypy` (README, CI) relies on pyproject's `files` list."""
    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    config = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    files = config["tool"]["mypy"]["files"]
    assert "tests" in files
    assert "src/mailgun_relay" in files


def test_inline_upload_is_related_to_html_with_bracketed_content_id(
    client: TestClient, auth: dict[str, str], recording_smtp: RecordingSubmitter
) -> None:
    files = [
        ("inline", ("logo.png", b"\x89PNG\r\n", "image/png")),
        ("attachment", ("a.bin", b"payload", "multipart/mixed")),
    ]
    form = _with({"html": ['<img src="cid:logo.png">']})
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=form, files=files)
    assert r.status_code == 200, r.text
    sent = recording_smtp.calls[0].message
    related = [p for p in sent.walk() if p.get_content_type() == "multipart/related"]
    assert len(related) == 1
    html, image = list(related[0].iter_parts())
    assert html.get_content_type() == "text/html"
    assert image["Content-ID"] == "<logo.png>"
    types = [p.get_content_type() for p in sent.walk()]
    assert "multipart/mixed" in types  # top level only
    assert types.count("multipart/mixed") == 1
    assert "application/octet-stream" in types


_MIME_UPLOAD_FORM = {
    "from": "sender@example.com",
    "to": "recipient@example.com",
    "subject": "test",
    "html": "<p>test</p>",
}


@pytest.fixture
def mime_upload_client(app_state: AppState) -> Iterator[TestClient]:
    policy = replace(
        app_state.secrets.tokens[0],
        mailgun_domains=frozenset({"mg.example.com"}),
        allowed_from_domains=frozenset({"example.com"}),
        allowed_from_addresses=frozenset({"sender@example.com"}),
    )
    state = replace(app_state, secrets=replace(app_state.secrets, tokens=(policy,)))
    with TestClient(create_app(app_state=state)) as client:
        yield client


# Control characters are covered in test_mime_build; the multipart client and
# parser strip a leading tab before it reaches the route.
@pytest.mark.parametrize(
    "filename", ["<synthetic-private.png>", "<synthetic-private.png", "synthetic-private.png>"]
)
def test_malformed_inline_filename_returns_400(
    mime_upload_client: TestClient,
    auth: dict[str, str],
    recording_smtp: RecordingSubmitter,
    caplog: pytest.LogCaptureFixture,
    filename: str,
) -> None:
    caplog.set_level(logging.INFO, logger=access_logger().name)
    files = [("inline", (filename, b"\x89PNG\r\n", "image/png"))]
    r = mime_upload_client.post(
        "/v3/mg.example.com/messages", headers=auth, data=_MIME_UPLOAD_FORM, files=files
    )
    assert r.status_code == 400, r.text
    assert "synthetic-private" not in r.text + caplog.text
    assert r.json() == {"message": "invalid inline filename"}
    [record] = [record for record in caplog.records if getattr(record, "event", None) == "request"]
    assert getattr(record, "error_class", None) == "HeaderInjectionError"
    assert recording_smtp.calls == []


@pytest.mark.parametrize(
    ("field", "method", "message"),
    [
        ("inline", "add_related", "invalid inline file"),
        ("attachment", "add_attachment", "invalid attachment"),
    ],
)
def test_mime_upload_library_errors_are_private(
    mime_upload_client: TestClient,
    auth: dict[str, str],
    recording_smtp: RecordingSubmitter,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    field: str,
    method: str,
    message: str,
) -> None:
    def reject_upload(_message: EmailMessage, _data: bytes, **_kwargs: object) -> None:
        raise ValueError("synthetic-private-library-detail")

    caplog.set_level(logging.INFO, logger=access_logger().name)
    monkeypatch.setattr(EmailMessage, method, reject_upload)
    response = mime_upload_client.post(
        "/v3/mg.example.com/messages",
        headers=auth,
        data=_MIME_UPLOAD_FORM,
        files=[(field, ("synthetic-private.png", b"synthetic", "image/png"))],
    )
    assert response.status_code == 400
    assert "synthetic-private" not in response.text + caplog.text
    assert response.json() == {"message": message}
    [record] = [record for record in caplog.records if getattr(record, "event", None) == "request"]
    assert getattr(record, "error_class", None) == "HeaderInjectionError"
    assert recording_smtp.calls == []


# An empty body field passes the form layer (the field is present) and used to
# raise a bare ValueError in build_message, i.e. a 500. Anymail sends `text=""`
# for a Django message with an empty body.
@pytest.mark.parametrize("encoding", _ENCODINGS)
@pytest.mark.parametrize(
    "bodies",
    [
        {"text": [""]},
        {"html": [""]},
        {"text": [""], "html": [""]},
        {"text": [""], "amp-html": ["<p>amp</p>"]},
    ],
)
def test_empty_body_without_other_body_returns_400(
    client: TestClient,
    auth: dict[str, str],
    recording_smtp: RecordingSubmitter,
    bodies: dict[str, list[str]],
    encoding: str,
) -> None:
    form = {k: v for k, v in _minimum_form().items() if k != "text"} | bodies
    r = _post_form(client, auth, form, encoding=encoding)
    assert r.status_code == 400, r.text
    assert set(r.json()) == {"message"}
    assert recording_smtp.calls == []


@pytest.mark.parametrize("encoding", _ENCODINGS)
def test_empty_text_with_html_sends_html_only(
    client: TestClient, auth: dict[str, str], recording_smtp: RecordingSubmitter, encoding: str
) -> None:
    form = _minimum_form() | {"text": [""], "html": ["<p>hi</p>"]}
    r = _post_form(client, auth, form, encoding=encoding)
    assert r.status_code == 200, r.text
    sent = recording_smtp.calls[0].message
    assert sent.get_content_type() == "text/html"


@pytest.mark.parametrize("encoding", _ENCODINGS)
def test_empty_html_with_text_sends_text_only(
    client: TestClient, auth: dict[str, str], recording_smtp: RecordingSubmitter, encoding: str
) -> None:
    form = _minimum_form() | {"html": [""]}
    r = _post_form(client, auth, form, encoding=encoding)
    assert r.status_code == 200, r.text
    assert recording_smtp.calls[0].message.get_content_type() == "text/plain"


@pytest.mark.parametrize(
    "extra,status",
    [
        # Policy (step 5) runs before message construction.
        ({"from": ["intruder@example.org"]}, 403),
        # Recipient count (step 8) runs before message construction.
        ({"to": [f"r{i}@wersdoerfer.de" for i in range(11)]}, 413),
        ({"to": []}, 400),
        # Subject validation (step 6) is a 400 either way.
        ({"subject": ["a\nb"]}, 400),
    ],
)
def test_empty_text_keeps_decision_order(
    client: TestClient,
    auth: dict[str, str],
    recording_smtp: RecordingSubmitter,
    extra: dict[str, list[str]],
    status: int,
) -> None:
    form = _minimum_form() | {"text": [""]} | extra
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=form)
    assert r.status_code == status, r.text
    assert recording_smtp.calls == []


# Display names that decode (RFC 2047) to CR and/or LF. The raw value carries
# no control character, so the early checks pass; the email package refuses
# the decoded name when the To/Cc header is assigned. That used to be a 500.
_CRLF_DISPLAY_NAMES = [
    "=?utf-8?B?YQ0KYg==?=",  # a\r\nb
    "=?utf-8?B?YQpi?=",  # a\nb
    "=?utf-8?B?YQ1i?=",  # a\rb
    "=?utf-8?q?a=0D=0Ab?=",  # a\r\nb, Q encoding
]


@pytest.mark.parametrize("encoding", _ENCODINGS)
@pytest.mark.parametrize("field", ["to", "cc"])
@pytest.mark.parametrize("display_name", _CRLF_DISPLAY_NAMES)
def test_recipient_display_name_decoding_to_crlf_returns_400(
    client: TestClient,
    auth: dict[str, str],
    recording_smtp: RecordingSubmitter,
    field: str,
    display_name: str,
    encoding: str,
) -> None:
    form = _with({field: [f"{display_name} <victim@wersdoerfer.de>"]})
    r = _post_form(client, auth, form, encoding=encoding)
    assert r.status_code == 400, r.text
    assert set(r.json()) == {"message"}
    assert recording_smtp.calls == []


def test_to_display_name_crlf_plus_invalid_cc_returns_400(
    client: TestClient, auth: dict[str, str], recording_smtp: RecordingSubmitter
) -> None:
    form = _with({"to": ["=?utf-8?B?YQ0KYg==?= <victim@wersdoerfer.de>"], "cc": ["bad@bad domain"]})
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=form)
    assert r.status_code == 400, r.text
    assert recording_smtp.calls == []


@pytest.mark.parametrize("field", ["from", "bcc"])
def test_crlf_display_name_in_from_and_bcc_is_unchanged(
    client: TestClient, auth: dict[str, str], recording_smtp: RecordingSubmitter, field: str
) -> None:
    """Only To/Cc changed: From encodes the decoded text, Bcc never reaches a header."""
    address = "jochen-homepage@wersdoerfer.de" if field == "from" else "hidden@wersdoerfer.de"
    form = _minimum_form() | {field: [f"=?utf-8?B?YQ0KYg==?= <{address}>"]}
    r = client.post("/v3/mg.wersdoerfer.de/messages", headers=auth, data=form)
    assert r.status_code == 200, r.text
    assert b"\r\nb" not in bytes(recording_smtp.calls[0].message)


@pytest.mark.parametrize("encoding", _ENCODINGS)
@pytest.mark.parametrize("name", ["X-Foo\n", "Bcc\n"])
def test_header_name_with_final_newline_returns_400(
    client: TestClient,
    auth: dict[str, str],
    recording_smtp: RecordingSubmitter,
    encoding: str,
    name: str,
) -> None:
    """`h:X-Foo%0A` was 200 with an encoded-word header name (rust/PLAN.md D-19)."""
    r = _post_form(client, auth, _with({f"h:{name}": ["x"]}), encoding=encoding)
    assert r.status_code == 400, r.text
    assert recording_smtp.calls == []


def test_duplicate_inline_ids_never_submit(
    client: TestClient, auth: dict[str, str], recording_smtp: RecordingSubmitter
) -> None:
    response = client.post(
        "/v3/mg.wersdoerfer.de/messages",
        headers=auth,
        data=_minimum_form(),
        files=[
            ("inline", ("logo.png", b"first", "image/png")),
            ("inline", ("logo.png", b"second", "image/png")),
        ],
    )
    assert response.status_code == 400
    assert recording_smtp.calls == []
    assert "logo.png" not in response.text


@pytest.mark.parametrize("field", ["attachment", "inline"])
@pytest.mark.parametrize("metadata", ["filename", "content_type"])
@pytest.mark.parametrize("length", [40, 41])
def test_upload_metadata_header_limit(
    app_state: AppState,
    auth: dict[str, str],
    recording_smtp: RecordingSubmitter,
    monkeypatch: pytest.MonkeyPatch,
    field: str,
    metadata: str,
    length: int,
) -> None:
    from email import policy
    from email.parser import BytesParser

    app_state = replace(
        app_state, settings=app_state.settings.model_copy(update={"max_header_value_length": 40})
    )
    filename = "ä" * length if metadata == "filename" else "ok.png"
    content_type = (
        "image/png; x=" + "a" * (length - 13) if metadata == "content_type" else "image/png"
    )
    if length > 40:

        def unexpected_build(*args: object, **kwargs: object) -> None:
            pytest.fail("oversized metadata reached MIME construction")

        monkeypatch.setattr("mailgun_relay.routes.build_message", unexpected_build)
    with TestClient(create_app(app_state=app_state)) as client:
        response = client.post(
            "/v3/mg.wersdoerfer.de/messages",
            headers=auth,
            data=_minimum_form(),
            files=[(field, (filename, b"synthetic", content_type))],
        )
    assert response.status_code == (200 if length == 40 else 400), response.text
    if length > 40:
        assert recording_smtp.calls == []
        assert filename not in response.text and content_type not in response.text
    else:
        parsed = BytesParser(policy=policy.default).parsebytes(
            recording_smtp.calls[0].message.as_bytes()
        )
        [upload] = list(parsed.iter_attachments())
        assert upload.get_filename() == filename
        assert upload.get_content_type() == "image/png"
        assert upload.get_payload(decode=True) == b"synthetic"
        assert all(not part.defects for part in parsed.walk())


@pytest.mark.parametrize("encoding", _ENCODINGS)
@pytest.mark.parametrize("field", ["subject", "text", "html", "amp-html", "h:X-Tag", "h:Reply-To"])
@pytest.mark.parametrize("value", ["", "bob@example.org"])
def test_duplicate_singletons_rejected(
    client: TestClient,
    auth: dict[str, str],
    recording_smtp: RecordingSubmitter,
    encoding: str,
    field: str,
    value: str,
) -> None:
    form = _minimum_form()
    form[field] = [value, value]
    response = _post_form(client, auth, form, encoding=encoding)
    assert response.status_code == 400
    assert recording_smtp.calls == []


@pytest.mark.parametrize("encoding", _ENCODINGS)
@pytest.mark.parametrize("names", [("h:Reply-To", "h:reply-to"), ("h:X-Tag", "h:x-tag")])
def test_case_variant_headers_rejected(
    client: TestClient,
    auth: dict[str, str],
    recording_smtp: RecordingSubmitter,
    encoding: str,
    names: tuple[str, str],
) -> None:
    form = _minimum_form() | {name: ["bob@example.org"] for name in names}
    response = _post_form(client, auth, form, encoding=encoding)
    assert response.status_code == 400
    assert recording_smtp.calls == []


@pytest.mark.parametrize(
    "raw", [b"api:" + b"a" * 4093, b"api:private-sentinel-\xff"], ids=["oversize", "invalid-utf8"]
)
def test_invalid_credential_bytes_keep_401_contract(
    client: TestClient, recording_smtp: RecordingSubmitter, raw: bytes
) -> None:
    response = client.post(
        "/v3/mg.wersdoerfer.de/messages",
        headers={"Authorization": "Basic " + base64.b64encode(raw).decode("ascii")},
        data=_minimum_form(),
    )
    assert response.status_code == 401
    assert response.json() == {"message": "Unauthorized"}
    assert response.headers["WWW-Authenticate"] == 'Basic realm="MG API"'
    assert not recording_smtp.calls


@pytest.mark.parametrize("encoding", _ENCODINGS)
@pytest.mark.parametrize("prefix", ["", "v:", "o:", "t:"])
@pytest.mark.parametrize("shape", ["large", "long", "control"])
def test_unrecognized_form_names_have_fixed_refusals(
    client: TestClient,
    auth: dict[str, str],
    recording_smtp: RecordingSubmitter,
    caplog: pytest.LogCaptureFixture,
    encoding: str,
    prefix: str,
    shape: str,
) -> None:
    sentinel = "synthetic-private-field"
    suffix = {
        "large": "x" * 900_000,
        "long": "x" * 4000,
        "control": "\x00\x1b[31m\u2028forged-event",
    }[shape]
    key = prefix + sentinel + suffix
    response = _post_form(client, auth, _with({key: ["value"]}), encoding=encoding)
    assert response.status_code == 400
    # Huge multipart headers already hit the decoder's fixed preflight refusal.
    category = (
        "malformed form"
        if encoding == "multipart" and shape == "large"
        else "unsupported field"
        if prefix
        else "unknown field"
    )
    assert response.json() == {"message": category}
    assert len(response.content) < 64
    assert sentinel not in response.text + caplog.text
    assert not recording_smtp.calls
