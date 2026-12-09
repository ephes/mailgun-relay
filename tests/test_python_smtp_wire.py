"""Retained Python transport, exercised against the synthetic parity SMTP peer."""

from __future__ import annotations

import base64
import dataclasses
import sys
from collections.abc import Iterator
from email import policy
from email.parser import BytesParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from mailgun_relay.app import create_app
from mailgun_relay.routes import AppState
from mailgun_relay.smtp_client import SmtpSubmitError, SmtpTransport, submit
from tests.test_smtp_submission import _msg

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rust" / "parity"))
from smtp_fake import ScriptedSmtp, make_certificates, server_contexts


@pytest.fixture(scope="module")
def python_pki(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    return make_certificates(tmp_path_factory.mktemp("python-smtp-pki"))


@pytest.fixture
def python_smtp(python_pki: dict[str, str]) -> Iterator[ScriptedSmtp]:
    server = ScriptedSmtp(server_contexts(python_pki))
    try:
        yield server
    finally:
        server.close()
        assert not server.thread.is_alive()


def _transport(port: int, pki: dict[str, str]) -> SmtpTransport:
    return SmtpTransport(
        "127.0.0.1",
        port,
        "invented-user",
        "invented-password",
        True,
        5.0,
        ca_file=f"{pki['ca']}.pem",
    )


@pytest.mark.parametrize("bcc_only", [False, True])
def test_http_bcc_reaches_envelope_but_not_data(
    python_smtp: ScriptedSmtp,
    python_pki: dict[str, str],
    app_state: AppState,
    homepage_token: str,
    bcc_only: bool,
) -> None:
    sink = python_smtp.start()
    state = dataclasses.replace(
        app_state,
        transport=_transport(sink.port, python_pki),
        smtp_submit=submit,
    )
    form = {
        "from": "jochen-homepage@wersdoerfer.de",
        "bcc": "hidden@example.test",
        "subject": "synthetic BCC",
        "text": "invented body",
    }
    if not bcc_only:
        form.update(to="visible@example.test", cc="copied@example.test")
    try:
        with TestClient(create_app(app_state=state)) as client:
            response = client.post(
                "/v3/mg.wersdoerfer.de/messages",
                data=form,
                headers={
                    "Authorization": "Basic "
                    + base64.b64encode(f"api:{homepage_token}".encode()).decode()
                },
            )
        assert response.status_code == 200, response.text
        sink.settle()
        [session] = sink.take()
        assert session["state"] == "closed"
        expected = {"hidden@example.test"}
        if not bcc_only:
            expected.update({"visible@example.test", "copied@example.test"})
        assert {address for address, code in session["rcpt"] if code == 250} == expected
        assert set(session["data_for"]) == expected
        assert session["mail_from"] == app_state.settings.envelope_sender
        message = BytesParser(policy=policy.default).parsebytes(session["message"])
        assert message.get_all("Bcc") is None
        assert b"hidden@example.test" not in session["message"]
        assert message["To"] == (None if bcc_only else "visible@example.test")
        assert message["Cc"] == (None if bcc_only else "copied@example.test")
        assert message["Message-ID"] == response.json()["id"]
    finally:
        python_smtp.stop(sink)


@pytest.mark.parametrize("variant", ["good", "wrongname", "selfsigned", "no_starttls"])
def test_python_starttls_handshake_before_auth_and_data(
    python_smtp: ScriptedSmtp,
    python_pki: dict[str, str],
    variant: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    sink = python_smtp.start(
        {"offer_starttls": variant != "no_starttls"},
        cert=variant if variant in {"wrongname", "selfsigned"} else "good",
    )
    transport = _transport(sink.port, python_pki)
    assert transport.password is not None
    try:
        if variant == "good":
            assert (
                submit(
                    _msg(),
                    envelope_sender="relay@example.test",
                    recipients=["bob@example.test"],
                    transport=transport,
                )
                == {}
            )
        else:
            with pytest.raises(SmtpSubmitError) as exc:
                submit(
                    _msg(),
                    envelope_sender="relay@example.test",
                    recipients=["bob@example.test"],
                    transport=transport,
                )
            assert transport.password not in str(exc.value)
        sink.settle()
        [session] = sink.take()
        assert session["state"] == "closed"
        if variant == "good":
            assert session["commands"] == [
                "EHLO",
                "STARTTLS",
                "EHLO",
                "AUTH",
                "MAIL",
                "RCPT",
                "DATA",
                "QUIT",
            ]
            assert session["tls"] is True
            assert session["auth_user"] == transport.username
            assert session["message"] is not None
        else:
            expected = ["EHLO", "QUIT"] if variant == "no_starttls" else ["EHLO", "STARTTLS"]
            assert session["commands"] == expected
            assert session["auth_user"] is None
            assert session["mail_from"] is None
            assert session["rcpt"] == []
            assert session["message"] is None
        assert transport.password not in caplog.text
    finally:
        python_smtp.stop(sink)


@pytest.mark.parametrize(
    ("phase", "fault", "result", "message"),
    [
        ("data", "close", "smtp_temporary", "Upstream SMTP temporarily unavailable"),
        (
            "data_end",
            "close",
            "smtp_outcome_unknown",
            "Upstream SMTP delivery outcome unknown; verify delivery before retrying",
        ),
        (
            "data_end",
            "garbage",
            "smtp_outcome_unknown",
            "Upstream SMTP delivery outcome unknown; verify delivery before retrying",
        ),
    ],
)
def test_http_distinguishes_lost_data_acknowledgement(
    python_smtp: ScriptedSmtp,
    python_pki: dict[str, str],
    app_state: AppState,
    homepage_token: str,
    caplog: pytest.LogCaptureFixture,
    phase: str,
    fault: str,
    result: str,
    message: str,
) -> None:
    sink = python_smtp.start({"fault": {phase: fault}})
    state = dataclasses.replace(
        app_state, transport=_transport(sink.port, python_pki), smtp_submit=submit
    )
    try:
        with TestClient(create_app(app_state=state)) as client:
            response = client.post(
                "/v3/mg.wersdoerfer.de/messages",
                data={
                    "from": "jochen-homepage@wersdoerfer.de",
                    "to": "recipient@example.test",
                    "subject": "SMTP acknowledgement",
                    "text": "synthetic delivery probe",
                },
                auth=("api", homepage_token),
            )
        assert response.status_code == 503
        assert response.json() == {"message": message}
        [record] = [r for r in caplog.records if getattr(r, "event", None) == "request"]
        assert vars(record)["result"] == result
        sink.settle()
        [session] = sink.take()
        assert session["commands"].count("DATA") == 1
        assert session["commands"][-1] == "DATA"
        if phase == "data_end":
            assert b"synthetic delivery probe" in session["message"]
        else:
            assert session["message"] is None
    finally:
        python_smtp.stop(sink)


UNSUBSCRIBE = (
    "<https://news.example.test/newsletter/unsubscribe/"
    "6f1c0e5a9b8d4f2e7a3c1b0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f/?list=episodes&source=mail>"
)


@pytest.mark.parametrize(
    ("sender", "status"),
    [
        ("News <jochen-homepage@wersdoerfer.de>", 200),
        # Same from domain, but not an address the token lists.
        ("News <newsletter@wersdoerfer.de>", 403),
    ],
)
def test_http_one_click_pair_reaches_smtp_once_or_nothing_is_sent(
    python_smtp: ScriptedSmtp,
    python_pki: dict[str, str],
    app_state: AppState,
    homepage_token: str,
    sender: str,
    status: int,
) -> None:
    sink = python_smtp.start()
    state = dataclasses.replace(
        app_state, transport=_transport(sink.port, python_pki), smtp_submit=submit
    )
    form = {
        "from": sender,
        "to": "reader@example.test",
        "subject": "synthetic newsletter",
        "text": "invented body",
        "h:List-Unsubscribe": UNSUBSCRIBE,
        "h:List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
    }
    try:
        with TestClient(create_app(app_state=state)) as client:
            response = client.post(
                "/v3/mg.wersdoerfer.de/messages",
                data=form,
                headers={
                    "Authorization": "Basic "
                    + base64.b64encode(f"api:{homepage_token}".encode()).decode()
                },
            )
        assert response.status_code == status, response.text
        sink.settle()
        sessions = sink.take()
        if status != 200:
            assert sessions == []
            return
        [session] = sessions
        message = BytesParser(policy=policy.default).parsebytes(session["message"])
        assert [str(v) for v in message.get_all("List-Unsubscribe", [])] == [UNSUBSCRIBE]
        assert [str(v) for v in message.get_all("List-Unsubscribe-Post", [])] == [
            "List-Unsubscribe=One-Click"
        ]
    finally:
        python_smtp.stop(sink)
