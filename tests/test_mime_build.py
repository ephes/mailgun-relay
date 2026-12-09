from __future__ import annotations

from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from unittest.mock import call, patch

import pytest

from mailgun_relay import mime_build
from mailgun_relay.errors import BadRequestError
from mailgun_relay.headers import HeaderInjectionError, parse_address_list
from mailgun_relay.mime_build import Attachment, MessageInput, build_message


def _base_input(**overrides: object) -> MessageInput:
    defaults: dict[str, object] = {
        "from_address": "Alice <alice@example.test>",
        "to": ["bob@example.test"],
        "cc": [],
        "bcc": [],
        "subject": "hi",
        "text": "hello",
        "html": None,
        "amp_html": None,
        "custom_headers": {},
        "attachments": [],
        "inline": [],
        "public_host": "mailgun.home.xn--wersdrfer-47a.de",
    }
    defaults.update(overrides)
    return MessageInput(**defaults)  # type: ignore[arg-type]


def test_text_only_message() -> None:
    msg, message_id, recipients = build_message(_base_input())
    assert message_id.startswith("<") and message_id.endswith("@mailgun.home.xn--wersdrfer-47a.de>")
    assert msg["Message-Id"] == message_id
    assert msg["From"] == "Alice <alice@example.test>"
    assert msg["To"] == "bob@example.test"
    assert msg["Subject"] == "hi"
    assert msg.get_content_type() == "text/plain"
    assert msg.get_content().strip() == "hello"
    assert recipients == ["bob@example.test"]


def test_html_only_message() -> None:
    msg, _, _ = build_message(_base_input(text=None, html="<p>hi</p>"))
    assert msg.get_content_type() == "text/html"
    assert "<p>hi</p>" in msg.get_content()


def test_multipart_alternative_text_html() -> None:
    msg, _, _ = build_message(_base_input(html="<p>hi</p>"))
    assert msg.get_content_type() == "multipart/alternative"
    parts = list(msg.iter_parts())
    types = [p.get_content_type() for p in parts]
    assert "text/plain" in types
    assert "text/html" in types


def test_cc_in_headers_and_envelope() -> None:
    msg, _, recipients = build_message(_base_input(cc=["c@example.test"], to=["a@example.test"]))
    assert msg["Cc"] == "c@example.test"
    assert "a@example.test" in recipients and "c@example.test" in recipients


def test_bcc_in_envelope_not_headers() -> None:
    msg, _, recipients = build_message(
        _base_input(
            to=["a@example.test"],
            bcc=["secret@example.test", "secret2@example.test"],
        )
    )
    assert msg.get("Bcc") is None
    serialized = bytes(msg)
    assert b"secret@example.test" not in serialized
    assert b"secret2@example.test" not in serialized
    assert set(recipients) == {"a@example.test", "secret@example.test", "secret2@example.test"}


def test_recipient_fields_are_parsed_once_for_headers_and_envelope() -> None:
    payload = _base_input(
        to=["Primary <First@bü.test>"],
        cc=["Copy <First@xn--b-eha.test>", "first@bü.test"],
        bcc=["First@bü.test", "hidden@example.test"],
    )
    with patch.object(mime_build, "parse_address_list", wraps=parse_address_list) as parse:
        msg, _, recipients = build_message(payload)

    assert msg["To"] == "Primary <First@xn--b-eha.test>"
    assert msg["Cc"] == "Copy <First@xn--b-eha.test>, first@xn--b-eha.test"
    assert msg.get("Bcc") is None
    assert recipients == ["First@xn--b-eha.test", "first@xn--b-eha.test", "hidden@example.test"]
    assert parse.call_args_list == [
        call([payload.from_address]),
        call(payload.to),
        call(payload.cc),
        call(payload.bcc),
    ]


def test_reply_to_via_custom_header() -> None:
    msg, _, _ = build_message(_base_input(custom_headers={"Reply-To": "ops@example.test"}))
    assert msg["Reply-To"] == "ops@example.test"


def test_attachment_included() -> None:
    attachment = Attachment(
        filename="hello.txt",
        content_type="text/plain",
        data=b"hello attachment",
    )
    msg, _, _ = build_message(_base_input(attachments=[attachment]))
    parts = list(msg.walk())
    types = [p.get_content_type() for p in parts]
    assert "text/plain" in types
    found_attachment = False
    for part in parts:
        disp = part.get_content_disposition()
        if disp == "attachment":
            assert part.get_filename() == "hello.txt"
            assert part.get_payload(decode=True) == b"hello attachment"
            found_attachment = True
    assert found_attachment


def test_message_id_matches_response_id() -> None:
    msg, message_id, _ = build_message(_base_input())
    assert msg["Message-Id"] == message_id
    assert "@" in message_id and message_id.startswith("<") and message_id.endswith(">")


def test_display_name_in_from_preserved() -> None:
    msg, _, _ = build_message(
        _base_input(from_address="Python Podcast <noreply@mg.python-podcast.de>")
    )
    assert "noreply@mg.python-podcast.de" in str(msg["From"])
    assert "Python Podcast" in str(msg["From"])


def _png(name: str = "logo.png", content_id: str | None = None) -> Attachment:
    return Attachment(
        filename=name, content_type="image/png", data=b"\x89PNG\r\n", content_id=content_id
    )


def _parts_by_type(msg: EmailMessage) -> dict[str, list[EmailMessage]]:
    found: dict[str, list[EmailMessage]] = {}
    for part in msg.walk():
        assert isinstance(part, EmailMessage)
        found.setdefault(part.get_content_type(), []).append(part)
    return found


def test_inline_content_id_has_angle_brackets() -> None:
    msg, _, _ = build_message(_base_input(html='<img src="cid:logo.png">', inline=[_png()]))
    [image] = _parts_by_type(msg)["image/png"]
    assert image["Content-ID"] == "<logo.png>"
    assert image.get_content_disposition() == "inline"
    assert image.get_filename() == "logo.png"
    # The serialized header uses the RFC 2392 bracketed form too.
    assert "Content-ID: <logo.png>" in msg.as_string()


@pytest.mark.parametrize("content_id", ["logo.png", "<logo.png>", " <logo.png> "])
def test_inline_explicit_content_id_has_one_pair_of_brackets(content_id: str) -> None:
    msg, _, _ = build_message(
        _base_input(html='<img src="cid:logo.png">', inline=[_png("upload.png", content_id)])
    )
    [image] = _parts_by_type(msg)["image/png"]
    assert image["Content-ID"] == "<logo.png>"
    assert image.get_filename() == "upload.png"
    assert b"Content-ID: <logo.png>" in bytes(msg)


# Same asymmetric spellings as the shared malformed inline filename fixtures.
@pytest.mark.parametrize("content_id", ["<logo.png", "logo.png>"])
def test_inline_explicit_content_id_rejects_unpaired_brackets(content_id: str) -> None:
    with pytest.raises(HeaderInjectionError, match=r"^invalid inline filename$"):
        build_message(_base_input(html="<p>x</p>", inline=[_png("upload.png", content_id)]))


def test_inline_part_grouped_with_html_in_multipart_related() -> None:
    msg, _, _ = build_message(
        _base_input(
            html='<img src="cid:logo.png">',
            inline=[_png()],
            attachments=[Attachment("a.pdf", "application/pdf", b"%PDF")],
        )
    )
    assert msg.get_content_type() == "multipart/mixed"
    alternative, attachment = list(msg.iter_parts())
    assert alternative.get_content_type() == "multipart/alternative"
    assert attachment.get_content_type() == "application/pdf"
    plain, related = list(alternative.iter_parts())
    assert plain.get_content_type() == "text/plain"
    assert related.get_content_type() == "multipart/related"
    html, image = list(related.iter_parts())
    assert html.get_content_type() == "text/html"
    assert image.get_content_type() == "image/png"
    assert image["Content-ID"] == "<logo.png>"


def test_inline_with_html_only_body_builds_related_root() -> None:
    msg, _, _ = build_message(
        _base_input(text=None, html='<img src="cid:logo.png">', inline=[_png()])
    )
    assert msg.get_content_type() == "multipart/related"
    assert msg["Subject"] == "hi"
    html, image = list(msg.iter_parts())
    assert html.get_content_type() == "text/html"
    assert image["Content-ID"] == "<logo.png>"


@pytest.mark.parametrize("with_inline", [False, True])
@pytest.mark.parametrize("text", [None, "hello"])
def test_amp_precedes_html_fallback(with_inline: bool, text: str | None) -> None:
    msg, _, _ = build_message(
        _base_input(
            text=text,
            html='<img src="cid:logo.png">',
            amp_html="<html amp4email></html>",
            inline=[_png()] if with_inline else [],
        )
    )
    parsed = BytesParser(policy=policy.default).parsebytes(bytes(msg))
    assert parsed.get_content_type() == "multipart/alternative"
    alternatives = list(parsed.iter_parts())
    expected = ["text/plain"] if text else []
    expected += ["text/x-amp-html", "multipart/related" if with_inline else "text/html"]
    assert [part.get_content_type() for part in alternatives] == expected
    if with_inline:
        html, image = alternatives[-1].iter_parts()
        assert html.get_content_type() == "text/html"
        assert image.get_content_type() == "image/png"
        assert image["Content-ID"] == "<logo.png>"


def test_inline_with_text_only_message_still_builds() -> None:
    msg, _, _ = build_message(_base_input(inline=[_png()]))
    assert msg.get_content_type() == "multipart/mixed"
    plain, image = list(msg.iter_parts())
    assert plain.get_content_type() == "text/plain"
    assert image["Content-ID"] == "<logo.png>"
    assert image.get_content_disposition() == "inline"


@pytest.mark.parametrize(
    "filename",
    ["a\r\nb.png", "<logo.png>", "<logo.png", "logo.png>", "\tlogo.png", " logo.png", "a\x7f.png"],
)
def test_malformed_inline_filename_rejected(filename: str) -> None:
    with pytest.raises(HeaderInjectionError):
        build_message(_base_input(html="<p>x</p>", inline=[_png(filename)]))


@pytest.mark.parametrize("content_type", ["multipart/mixed", "message/rfc822", "Multipart/Related"])
def test_container_upload_types_become_octet_stream(content_type: str) -> None:
    msg, _, _ = build_message(
        _base_input(attachments=[Attachment("a.bin", content_type, b"payload")])
    )
    _, attachment = list(msg.iter_parts())
    assert attachment.get_content_type() == "application/octet-stream"
    assert attachment.get_content() == b"payload"
    assert attachment.get_filename() == "a.bin"


def test_container_inline_type_becomes_octet_stream() -> None:
    msg, _, _ = build_message(
        _base_input(html="<p>x</p>", inline=[Attachment("x.eml", "message/rfc822", b"hi")])
    )
    parts = _parts_by_type(msg)
    assert "message/rfc822" not in parts
    [inline] = parts["application/octet-stream"]
    assert inline["Content-ID"] == "<x.eml>"


@pytest.mark.parametrize(
    "bodies",
    [
        {"text": ""},
        {"text": None, "html": ""},
        {"text": "", "html": ""},
        {"text": "", "amp_html": "a"},
    ],
)
def test_empty_body_is_a_bad_request(bodies: dict[str, object]) -> None:
    with pytest.raises(BadRequestError):
        build_message(_base_input(**bodies))


def test_empty_text_with_html_builds_html_only() -> None:
    msg, _, _ = build_message(_base_input(text="", html="<p>hi</p>"))
    assert msg.get_content_type() == "text/html"


@pytest.mark.parametrize("field", ["to", "cc"])
def test_recipient_display_name_decoding_to_crlf_is_rejected(field: str) -> None:
    with pytest.raises(HeaderInjectionError):
        build_message(_base_input(**{field: ["=?utf-8?B?YQ0KYg==?= <x@example.test>"]}))


def test_idn_addresses_are_a_labels_in_headers_and_envelope() -> None:
    msg, _, recipients = build_message(
        _base_input(
            from_address="Jörg <sender@wersdörfer.de>",
            to=["to@wersdörfer.de"],
            cc=["Cc <cc@bü.test>"],
            bcc=["bcc@wersdörfer.de"],
            custom_headers={"Reply-To": "reply@wersdörfer.de"},
        )
    )
    assert "sender@xn--wersdrfer-47a.de" in str(msg["From"])
    assert str(msg["To"]) == "to@xn--wersdrfer-47a.de"
    assert "cc@xn--b-eha.test" in str(msg["Cc"])
    assert str(msg["Reply-To"]) == "reply@xn--wersdrfer-47a.de"
    assert recipients == [
        "to@xn--wersdrfer-47a.de",
        "cc@xn--b-eha.test",
        "bcc@xn--wersdrfer-47a.de",
    ]
    assert bytes(msg).isascii()


@pytest.mark.parametrize(
    "overrides",
    [
        {"from_address": "jörg@example.test"},
        {"to": ["jörg@example.test"]},
        {"cc": ["jörg@example.test"]},
        {"bcc": ["jörg@example.test"]},
        {"custom_headers": {"Reply-To": "jörg@example.test"}},
    ],
)
def test_non_ascii_local_part_is_rejected_in_every_address_field(
    overrides: dict[str, object],
) -> None:
    with pytest.raises(HeaderInjectionError):
        build_message(_base_input(**overrides))


@pytest.mark.parametrize("name", ["In-Reply-To", "references"])
@pytest.mark.parametrize("value", ["<jörg@example.test>", "Grüße", "=?utf-8?q?J=C3=B6rg?="])
def test_non_ascii_message_id_header_is_rejected(name: str, value: str) -> None:
    # smtplib could not serialise the decoded value and the request failed
    # with 502 after the SMTP login; it is a client error.
    with pytest.raises(HeaderInjectionError):
        build_message(_base_input(custom_headers={name: value}))


def test_ascii_message_id_headers_are_kept() -> None:
    msg, _, _ = build_message(
        _base_input(custom_headers={"In-Reply-To": "<a@b.test>", "References": "<a@b> <c@d>"})
    )
    assert msg["In-Reply-To"] == "<a@b.test>"
    assert msg["References"] == "<a@b> <c@d>"
    assert bytes(msg).isascii()


@pytest.mark.parametrize("ids", [(None, None), ("logo", "<logo>"), (None, "<logo.png>")])
def test_duplicate_final_inline_ids_rejected(ids: tuple[str | None, str | None]) -> None:
    with pytest.raises(BadRequestError, match="duplicate inline Content-ID"):
        build_message(_base_input(inline=[_png(content_id=cid) for cid in ids]))


@pytest.mark.parametrize("field", ["attachments", "inline"])
@pytest.mark.parametrize(
    "content_type", ["text/plain/extra", "a b/c", "tëxt/plain", "x/" + "a" * 128, "a" * 128 + "/b"]
)
def test_malformed_leaf_media_type_is_opaque(field: str, content_type: str) -> None:
    from email import policy
    from email.parser import BytesParser

    message, _, _ = build_message(
        _base_input(**{field: [Attachment("x.bin", content_type, b"synthetic")]})
    )
    parsed = BytesParser(policy=policy.default).parsebytes(message.as_bytes())
    [upload] = list(parsed.iter_attachments())
    assert upload.get_content_type() == "application/octet-stream"
    assert upload.get_payload(decode=True) == b"synthetic"
    assert all(not part.defects for part in parsed.walk())


def _wire_header(name: str, value: str) -> tuple[str, str]:
    """The raw header block line(s) of ``name`` and the value a parser decodes."""
    msg, _, _ = build_message(_base_input(custom_headers={name: value}))
    raw = msg.as_bytes(policy=msg.policy.clone(linesep="\r\n")).split(b"\r\n\r\n")[0]
    lines = raw.decode("ascii").split("\r\n")
    start = next(i for i, line in enumerate(lines) if line.startswith(f"{name}:"))
    end = start + 1
    while end < len(lines) and lines[end][:1] in (" ", "\t"):
        end += 1
    parsed = BytesParser(policy=policy.default).parsebytes(raw + b"\r\n\r\nx")
    assert max(len(line) for line in lines) <= 998
    return "\r\n".join(lines[start:end]), str(parsed[name])


@pytest.mark.parametrize(
    "value",
    [
        # Longer than the 78-character fold width, one word.
        "<https://news.example.test/newsletter/unsubscribe/" + "a" * 64 + "/?list=episodes>",
        # "=?" in a query is not an encoded word.
        "<https://news.example.test/u/t/?next=?source=mail&x=" + "y" * 120 + ">",
        # The longest single word the Rust relay writes as it is (18 + 980 = 998).
        "<https://news.example.test/u?a=" + "a" * (980 - 32) + ">",
        # Two long URIs: folded at the space only.
        "<https://a.example.test/" + "y" * 900 + ">, <mailto:u@b.example.test>",
        # A later run counts its leading space: 18 + 1 + 979 = 998.
        "<mailto:a@b.co>, <" + "a" * 977 + ">",
    ],
)
def test_plain_list_unsubscribe_is_written_literally(value: str) -> None:
    header, decoded = _wire_header("List-Unsubscribe", value)
    assert decoded == value
    assert header.replace("\r\n", "") == f"List-Unsubscribe: {value}"


@pytest.mark.parametrize(
    "value",
    [
        # One octet past Rust's is_plain: both relays encode it.
        "<https://news.example.test/u?a=" + "a" * (981 - 32) + ">",
        # The same limit for a later run: 18 + 1 + 980 = 999.
        "<mailto:a@b.co>, <" + "a" * 978 + ">",
        "Grüße <https://news.example.test/u>",
    ],
)
def test_list_field_that_is_not_plain_keeps_the_default_fold(value: str) -> None:
    header, decoded = _wire_header("List-Unsubscribe", value)
    assert decoded == value
    assert "?utf-8?" in header


def test_list_field_with_an_encoded_word_is_not_written_raw() -> None:
    # Python decodes the word on input; the decoded text must not leak out raw.
    header, decoded = _wire_header("List-Id", "=?utf-8?q?News?= <news.example.test>")
    assert decoded == "News <news.example.test>"
    assert header == "List-Id: News <news.example.test>"


def test_list_field_with_an_encoded_word_keeps_the_default_fold() -> None:
    # An encoded word followed by a word too long for the 78-character fold:
    # not plain, so Python's default policy folds it (here: encodes the word).
    value = "=?utf-8?q?News?= <https://news.example.test/" + "a" * 90 + ">"
    header, decoded = _wire_header("List-Id", value)
    default = policy.default.header_factory("List-Id", value)
    assert decoded == str(default)
    assert header + "\r\n" == default.fold(policy=policy.SMTP)
    assert "?utf-8?" in header
