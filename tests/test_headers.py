from __future__ import annotations

import pytest

from mailgun_relay.headers import (
    DangerousHeaderError,
    HeaderInjectionError,
    HeaderTooLongError,
    parse_address_list,
    parse_header_address_list,
    validate_custom_headers,
    validate_subject,
)


def test_validate_subject_ok() -> None:
    assert validate_subject("Hello there", max_length=998) == "Hello there"


def test_validate_subject_strips_whitespace() -> None:
    assert validate_subject("  Hello  ", max_length=998) == "Hello"


def test_validate_subject_rejects_lf() -> None:
    with pytest.raises(HeaderInjectionError):
        validate_subject("Hi\nBcc: evil@x.com", max_length=998)


def test_validate_subject_rejects_cr() -> None:
    with pytest.raises(HeaderInjectionError):
        validate_subject("Hi\rEvil", max_length=998)


def test_validate_subject_too_long() -> None:
    with pytest.raises(HeaderTooLongError):
        validate_subject("a" * 1000, max_length=998)


@pytest.mark.parametrize(
    "payload",
    [
        "Hi\x00World",  # NUL truncation
        "Hi\x0bWorld",  # vertical tab
        "Hi\x0cWorld",  # form feed
        "Hi\x85World",  # NEL (C1)
        "Hi\u2028World",  # line separator
        "Hi\u2029World",  # paragraph separator
    ],
)
def test_validate_subject_rejects_control_and_unicode_separators(payload: str) -> None:
    with pytest.raises(HeaderInjectionError):
        validate_subject(payload, max_length=998)


def test_validate_subject_allows_tab() -> None:
    assert validate_subject("Hello\tthere", max_length=998) == "Hello\tthere"


@pytest.mark.parametrize(
    "name",
    [
        "Sender",
        "MIME-Version",
        "Content-Type",
        "Content-Transfer-Encoding",
        "Content-Disposition",
        "Content-ID",
        "Disposition-Notification-To",
        "Return-Receipt-To",
        "DKIM-Signature",
        "dkim-signature",
        "Authentication-Results",
        "ARC-Seal",
        "arc-message-signature",
        "ARC-Authentication-Results",
    ],
)
def test_custom_headers_reject_structural_and_spoof_headers(name: str) -> None:
    with pytest.raises(DangerousHeaderError):
        validate_custom_headers({name: "x@example.test"}, max_value_length=998)


def test_custom_headers_reject_nul_in_value() -> None:
    with pytest.raises(HeaderInjectionError):
        validate_custom_headers({"X-Thing": "a\x00b"}, max_value_length=998)


def test_custom_headers_accept_reply_to() -> None:
    out = validate_custom_headers({"Reply-To": "support@example.test"}, max_value_length=998)
    assert out == {"Reply-To": "support@example.test"}


def test_custom_headers_reject_bcc() -> None:
    with pytest.raises(DangerousHeaderError):
        validate_custom_headers({"Bcc": "evil@x.com"}, max_value_length=998)


def test_custom_headers_reject_bcc_mixed_case() -> None:
    with pytest.raises(DangerousHeaderError):
        validate_custom_headers({"bCc": "evil@x.com"}, max_value_length=998)


def test_custom_headers_reject_received() -> None:
    with pytest.raises(DangerousHeaderError):
        validate_custom_headers({"Received": "from spoofed"}, max_value_length=998)


def test_custom_headers_reject_return_path() -> None:
    with pytest.raises(DangerousHeaderError):
        validate_custom_headers({"Return-Path": "<evil@x.com>"}, max_value_length=998)


@pytest.mark.parametrize(
    "name", ["ARC", "Arcx", "X-ARC-Seal", "DKIM-Signature-X", "X-Authentication-Results"]
)
def test_custom_headers_allow_names_only_resembling_authentication_headers(name: str) -> None:
    assert validate_custom_headers({name: "x"}, max_value_length=998) == {name: "x"}


def test_custom_headers_reject_resent_from() -> None:
    with pytest.raises(DangerousHeaderError):
        validate_custom_headers({"Resent-From": "<evil@x.com>"}, max_value_length=998)


def test_custom_headers_reject_message_id() -> None:
    with pytest.raises(DangerousHeaderError):
        validate_custom_headers({"Message-Id": "<spoof@x>"}, max_value_length=998)


@pytest.mark.parametrize(
    "name",
    ["From", "To", "Cc", "Subject", "Date"],
)
def test_custom_headers_reject_relay_managed(name: str) -> None:
    with pytest.raises(DangerousHeaderError):
        validate_custom_headers({name: "spoofed"}, max_value_length=998)


def test_custom_headers_reject_crlf_in_value() -> None:
    with pytest.raises(HeaderInjectionError):
        validate_custom_headers({"X-Custom": "ok\nBcc: evil@x.com"}, max_value_length=998)


def test_custom_headers_reject_too_long_value() -> None:
    with pytest.raises(HeaderTooLongError):
        validate_custom_headers({"X-Long": "x" * 1000}, max_value_length=998)


def test_custom_headers_reject_bad_name() -> None:
    with pytest.raises(HeaderInjectionError):
        validate_custom_headers({"X Bad Name": "ok"}, max_value_length=998)


@pytest.mark.parametrize("name", ["X-Foo\n", "Bcc\n", "Resent-From\n", "X-Foo\n\n", "X-Foo\r"])
def test_custom_headers_reject_name_with_final_line_break(name: str) -> None:
    # `$` in `re.match` also matches before a final newline; the name must
    # match in full (rust/PLAN.md D-19).
    with pytest.raises(HeaderInjectionError):
        validate_custom_headers({name: "ok"}, max_value_length=998)


def test_parse_address_list_basic() -> None:
    out = parse_address_list(["a@x.test", "b@y.test"])
    assert [str(a) for a in out] == ["a@x.test", "b@y.test"]


def test_parse_address_list_display_name() -> None:
    out = parse_address_list(["Alice <alice@x.test>"])
    assert out[0].display_name == "Alice"
    assert out[0].addr_spec == "alice@x.test"


def test_parse_address_list_rejects_crlf() -> None:
    with pytest.raises(HeaderInjectionError):
        parse_address_list(["alice@x.test\nBcc: evil@y.test"])


def test_parse_address_list_rejects_invalid() -> None:
    with pytest.raises(HeaderInjectionError):
        parse_address_list(["not an address"])


@pytest.mark.parametrize(
    "bad",
    [
        "bad@bad domain",
        "a@x..test",
        "foo@",
        "@bar.com",
        "user@-.example.com",
        "no-at-sign",
    ],
)
def test_parse_address_list_rejects_malformed_domains(bad: str) -> None:
    with pytest.raises(HeaderInjectionError):
        parse_address_list([bad])


def test_header_address_list_quoted_comma_in_display_name() -> None:
    """Quoted comma inside the display name must not split the address."""
    out = parse_header_address_list('"Doe, Jane" <jane@example.test>')
    assert len(out) == 1
    assert out[0].addr_spec == "jane@example.test"
    assert "Doe, Jane" in out[0].display_name


def test_header_address_list_multiple_addresses() -> None:
    out = parse_header_address_list("a@x.test, b@y.test, Carol <c@z.test>")
    assert [str(addr.addr_spec) for addr in out] == ["a@x.test", "b@y.test", "c@z.test"]


def test_header_address_list_rejects_crlf() -> None:
    with pytest.raises(HeaderInjectionError):
        parse_header_address_list("a@x.test,\nb@y.test")


def test_header_address_list_rejects_invalid_in_middle() -> None:
    with pytest.raises(HeaderInjectionError):
        parse_header_address_list("a@x.test, bad@bad domain")


@pytest.mark.parametrize(
    "value",
    [
        "foo@wersdörfer.de",
        "foo@WERSDÖRFER.de",
        "foo@xn--wersdrfer-47a.de",
        "Jörg <foo@wersdörfer.de>",
    ],
)
def test_idn_domain_becomes_a_label(value: str) -> None:
    [single] = parse_address_list([value])
    assert single.addr_spec == "foo@xn--wersdrfer-47a.de"
    [listed] = parse_header_address_list(value)
    assert listed.addr_spec == "foo@xn--wersdrfer-47a.de"


def test_ascii_address_is_unchanged() -> None:
    [addr] = parse_address_list(["Some.User@Example.TEST"])
    assert addr.addr_spec == "Some.User@example.test"


@pytest.mark.parametrize("value", ["jörg@example.test", "Jörg <jörg@wersdörfer.de>", "ü@x.test"])
def test_non_ascii_local_part_is_rejected(value: str) -> None:
    with pytest.raises(HeaderInjectionError):
        parse_address_list([value])
    with pytest.raises(HeaderInjectionError):
        parse_header_address_list(f"ok@example.test, {value}")


# Mailbox decisions the Rust port reproduces (rust/fixtures/address.json).


@pytest.mark.parametrize(
    ("value", "display", "addr_spec"),
    [
        ("a@x.test (Kommentar)", "Kommentar", "a@x.test"),
        ("(c1) a@x.test (c2)", "c1 c2", "a@x.test"),
        ("Jane (c) <a@x.test> (dropped)", "Jane (c)", "a@x.test"),
        ('Jane "Q" Doe <a@x.test>', "Jane Q Doe", "a@x.test"),
        ('"Jane \\"Q\\"" <a@x.test>', 'Jane "Q"', "a@x.test"),
        ("Dr.  Jane <a@x.test>", "Dr. Jane", "a@x.test"),
        ("< a@x.test >", "", "a@x.test"),
        ("Info <INFO@X.TEST>", "Info", "info@x.test"),  # RFC 2142 role names
        ("Sales.Team@X.TEST", "", "Sales.Team@x.test"),
        ("a" * 65 + "@x.test", "", "a" * 65 + "@x.test"),  # no 64 limit
        ("a@test", "", "a@test"),
    ],
)
def test_mailbox_forms(value: str, display: str, addr_spec: str) -> None:
    [address] = parse_address_list([value])
    assert (address.display_name, address.addr_spec) == (display, addr_spec)


@pytest.mark.parametrize(
    "value",
    [
        "a@x.local",
        "a@x.localhost",
        "a@x.invalid",
        "a@x.onion",
        "a@home.arpa",
        "a@x",  # a dot is required
        "a@x.123",  # the last character must be a letter
        "a@x.de.",
        "a@xn--abc.de",
        "a@ab--c.de",
        "a@x_y.de",
        "a@\u034fx.test",  # a leading combining mark (UTS46 would drop U+034F)
        '"a b"@x.test',
        "a@[192.0.2.1]",
        "a" * 240 + "@" + "x" * 11 + ".de",  # 255 characters
        "a@x.test (Doe, Jane)",  # a comma in a comment counts as a separator
    ],
)
def test_refused_mailboxes(value: str) -> None:
    with pytest.raises(HeaderInjectionError):
        parse_address_list([value])


def test_longest_address_is_accepted() -> None:
    value = "a" * 240 + "@" + "x" * 10 + ".de"  # 254 characters
    assert parse_address_list([value])[0].addr_spec == value


def test_header_address_list_refuses_empty_elements() -> None:
    for value in ["a@x.test,", "a@x.test,,b@x.test", ",a@x.test"]:
        with pytest.raises(HeaderInjectionError):
            parse_header_address_list(value)
