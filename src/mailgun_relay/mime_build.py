from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from email import policy as email_policy
from email.headerregistry import BaseHeader, HeaderRegistry, UnstructuredHeader
from email.message import EmailMessage
from email.policy import Policy
from email.utils import formatdate
from typing import Any

from mailgun_relay.errors import BadRequestError
from mailgun_relay.headers import (
    HeaderInjectionError,
    parse_address_list,
    parse_header_address_list,
)

# RFC 2369/2919/8058 list fields carry angle-bracketed URIs, which a receiver
# reads literally: an RFC 2047 encoded word there hides the one-click link.
LIST_HEADERS = (
    "list-id",
    "list-help",
    "list-unsubscribe",
    "list-unsubscribe-post",
    "list-subscribe",
    "list-post",
    "list-owner",
    "list-archive",
)
_MAX_LINE = 998


def _plain(name: str, value: str) -> bool:
    """The Rust relay's ``is_plain``: printable ASCII (and tab) whose every
    run, split at a space after a word and counted with its leading spaces and
    the width of ``Name: ``, fits a 998-octet line."""
    if not re.fullmatch(r"[\t\x20-\x7e]*", value):
        return False
    reserve, run, in_word = len(name) + 2, 0, False
    for char in value:
        if char == " " and in_word:
            run, in_word = 0, False
        in_word |= char != " "
        run += 1
        if reserve + run > _MAX_LINE:
            return False
    return True


class _ListHeader(UnstructuredHeader, BaseHeader):
    """A list field written as it is when plain, folded only at its spaces.

    Only a value Python's own parser left unchanged (no encoded word it
    decoded) is written literally; any other value keeps the default fold."""

    @classmethod
    def parse(cls, value: str, kwds: dict[str, Any]) -> None:
        super().parse(value, kwds)
        kwds["unchanged"] = kwds["decoded"] == value

    def init(self, *args: Any, **kw: Any) -> None:
        unchanged = kw.pop("unchanged")
        super().init(*args, **kw)
        self._literal = unchanged and _plain(self.name, str(self))

    def fold(self, *, policy: Policy) -> str:
        if not self._literal:
            return super().fold(policy=policy)
        lines, line = [], f"{self.name}:"
        for word in str(self).split(" "):
            if line != f"{self.name}:" and len(line) + 1 + len(word) > _MAX_LINE:
                lines.append(line)
                line = ""
            line += " " + word
        lines.append(line)
        return policy.linesep.join(lines) + policy.linesep


def _message_policy() -> Policy:
    registry = HeaderRegistry()
    for name in LIST_HEADERS:
        registry.map_to_type(name, _ListHeader)
    return email_policy.default.clone(header_factory=registry)


MESSAGE_POLICY = _message_policy()


@dataclass(frozen=True)
class Attachment:
    filename: str
    content_type: str
    data: bytes
    content_id: str | None = None


@dataclass(frozen=True)
class MessageInput:
    from_address: str
    to: list[str]
    cc: list[str]
    bcc: list[str]
    subject: str
    text: str | None
    html: str | None
    amp_html: str | None
    custom_headers: dict[str, str]
    attachments: list[Attachment]
    inline: list[Attachment]
    public_host: str
    date: str | None = field(default=None)


_OCTET_STREAM = ("application", "octet-stream")

# Message-id headers the header registry parses (``ReferencesHeader``). It
# decodes encoded words in them but cannot write a non-ASCII result back
# without SMTPUTF8, so smtplib failed while serialising (502).
_MESSAGE_ID_HEADERS = frozenset({"in-reply-to", "references"})

# Uploaded bytes are always wrapped as a single leaf part. A declared
# ``multipart/*`` or ``message/*`` type would produce a part with no boundary
# or embedded message, which recipients cannot parse, so those are downgraded
# to an opaque binary part.
_CONTAINER_MAINTYPES = frozenset({"multipart", "message"})


def _split_ct(content_type: str) -> tuple[str, str]:
    main, _, sub = content_type.partition("/")
    main = main.strip().lower()
    sub = sub.split(";", 1)[0].strip().lower()

    # Match Rust's leaf admission: RFC 7230 ASCII tokens, RFC 6838 length.
    def token(value: str) -> bool:
        return 0 < len(value) <= 127 and all(
            ch.isascii() and (ch.isalnum() or ch in "!#$%&'*+-.^_`|~") for ch in value
        )

    if not token(main) or not token(sub) or main in _CONTAINER_MAINTYPES:
        return _OCTET_STREAM
    return main, sub


def _content_id(inline_att: Attachment) -> str:
    """Return an RFC 2392 ``Content-ID`` (``<id>``) for an inline upload.

    Mailgun names inline parts after the uploaded filename, so HTML refers to
    them as ``cid:<filename>``. The header value must carry angle brackets for
    clients to match that reference.
    """
    if inline_att.content_id is not None:
        name = inline_att.content_id.strip()
        if name.startswith("<") and name.endswith(">"):
            name = name[1:-1]
    else:
        # The uploaded filename is used as-is; it is never normalized, so a
        # malformed name is rejected rather than silently rewritten.
        name = inline_att.filename
    if (
        not name
        or name != name.strip()
        or any(ch in name for ch in "<>")
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name)
    ):
        raise HeaderInjectionError("invalid inline filename")
    return f"<{name}>"


def _find_html_part(msg: EmailMessage) -> EmailMessage | None:
    if msg.get_content_type() == "text/html":
        return msg
    if msg.get_content_type() == "multipart/alternative":
        for part in msg.iter_parts():
            if part.get_content_type() == "text/html":
                assert isinstance(part, EmailMessage)
                return part
    return None


def build_message(payload: MessageInput) -> tuple[EmailMessage, str, list[str]]:
    """Construct an EmailMessage from validated form fields.

    Returns (message, message_id, envelope_recipients).
    BCC recipients are returned in envelope_recipients but NEVER added to the message headers.
    """
    if not payload.text and not payload.html:
        # The form layer only checks that a field is present; an empty
        # ``text=""`` (what Anymail sends for an empty Django body) without a
        # non-empty ``html`` is still a client error.
        raise BadRequestError("at least one of 'text' or 'html' must be non-empty")

    inline_ids = [_content_id(att) for att in payload.inline]
    if len(set(inline_ids)) != len(inline_ids):
        raise BadRequestError("duplicate inline Content-ID")

    msg = EmailMessage(policy=MESSAGE_POLICY)
    [from_addr] = parse_address_list([payload.from_address])
    msg["From"] = from_addr
    to_list = parse_address_list(payload.to) if payload.to else []
    cc_list = parse_address_list(payload.cc) if payload.cc else []
    try:
        if to_list:
            msg["To"] = ", ".join(str(a) for a in to_list)
        if cc_list:
            msg["Cc"] = ", ".join(str(a) for a in cc_list)
    except ValueError as exc:
        # The header registry decodes RFC 2047 words in display names and
        # refuses one that decodes to CR/LF; that is a bad request, as for
        # Reply-To below.
        raise HeaderInjectionError(f"invalid recipient header: {exc}") from exc
    msg["Subject"] = payload.subject

    message_id = f"<{uuid.uuid4().hex}@{payload.public_host}>"
    msg["Message-Id"] = message_id
    msg["Date"] = payload.date or formatdate(localtime=False, usegmt=True)

    if payload.text:
        msg.set_content(payload.text)
    if payload.amp_html:
        msg.add_alternative(payload.amp_html, subtype="x-amp-html")
    if payload.html:
        if payload.text or payload.amp_html:
            msg.add_alternative(payload.html, subtype="html")
        else:
            msg.set_content(payload.html, subtype="html")

    for name, value in payload.custom_headers.items():
        try:
            if name.lower() == "reply-to":
                # Reply-To may be a single address or a comma-separated list; use
                # the RFC 5322 list parser so quoted commas inside display names
                # ('"Doe, Jane" <jane@example>') are not shattered.
                reply_to = parse_header_address_list(value)
                msg["Reply-To"] = ", ".join(str(a) for a in reply_to)
            else:
                msg[name] = value
                if name.lower() in _MESSAGE_ID_HEADERS and not str(msg[name]).isascii():
                    raise HeaderInjectionError(f"invalid header {name!r}: non-ASCII message id")
        except HeaderInjectionError:
            raise
        except ValueError as exc:
            # Map any residual email-package rejection (e.g. a duplicate
            # structural header) to a clean 400 instead of a 500.
            raise HeaderInjectionError(f"invalid header {name!r}: {exc}") from exc

    # Inline parts are grouped with the HTML body in multipart/related (the
    # structure Mailgun sends), so ``cid:`` references resolve. Without an HTML
    # body there is nothing to relate them to; they are then added to the
    # top-level multipart/mixed with ``Content-Disposition: inline``.
    html_part = _find_html_part(msg)
    for inline_att, cid in zip(payload.inline, inline_ids, strict=True):
        main, sub = _split_ct(inline_att.content_type)
        try:
            if html_part is not None:
                html_part.add_related(
                    inline_att.data,
                    maintype=main,
                    subtype=sub,
                    filename=inline_att.filename,
                    disposition="inline",
                    cid=cid,
                )
            else:
                msg.add_attachment(
                    inline_att.data,
                    maintype=main,
                    subtype=sub,
                    filename=inline_att.filename,
                    disposition="inline",
                    cid=cid,
                )
        except ValueError:
            raise HeaderInjectionError("invalid inline file") from None

    for att in payload.attachments:
        main, sub = _split_ct(att.content_type)
        try:
            msg.add_attachment(att.data, maintype=main, subtype=sub, filename=att.filename)
        except ValueError:
            raise HeaderInjectionError("invalid attachment") from None

    bcc_list = parse_address_list(payload.bcc) if payload.bcc else []
    unique_envelope = list(
        dict.fromkeys(
            address.addr_spec for group in (to_list, cc_list, bcc_list) for address in group
        )
    )

    return msg, message_id, unique_envelope


__all__ = ["Attachment", "MessageInput", "build_message"]
