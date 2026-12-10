# Security: threat model and runbook

This document is the threat model of the Rust relay (`rust/`), the
implementation in production. The retained Python implementation (`src/`)
enforces the same boundary: the Rust port is pinned to it by the fixtures and
the parity harness (`rust/TESTMAP.md`) for request policy. Startup numeric
bounds differ as documented in `rust/PLAN.md` D-18.
The bypass tests below run against the Rust relay only.

It covers the risks of the backlog item *Phase 2 → Security review*. Each
threat names the code that enforces the boundary and the tests that try to
cross it. Test names are Rust test paths under `rust/src`; the bypass
attempts written for this review live in `rust/src/security_tests.rs`
(module `pipeline::tests::security`).

## Assets and trust boundaries

- **Mail reputation of the home domains.** The relay submits mail with an
  authenticated SMTP login to the home Postfix, which DKIM-signs it. Whoever
  can make the relay send can send as the allowed `From:` addresses.
- **Relay tokens.** One per application and environment. The application
  holds the raw token (in its own SOPS file as `django_mailgun_api_key`); the
  relay holds only its SHA-256 (`token_sha256` in
  `ops-control/secrets/prod/mailgun-relay.yml`).
- **SMTP credentials** of the relay mailbox (`smtp_username`,
  `smtp_password`), in the same secrets file.
- **Message content and recipients** of the applications' mail.

Trust boundaries:

1. Client → Traefik (HTTPS, public certificate) → relay on `127.0.0.1:8085`
   (`MAILGUN_RELAY_BIND_HOST` defaults to loopback). Since 2026-12-09 both
   Traefik routers of the relay also require an allowed source address: the
   home network, the tailnet and the fixed addresses of the application
   servers. Other sources get `404` over HTTPS before the relay sees the
   request. This filter is only the first layer and narrows who can try a
   token; it is not an authentication. The token remains the actual boundary:
   every request that reaches the relay is untrusted until the token is
   verified. The concrete networks live in the private controller
   configuration, not here.
2. Relay → SMTP backend: STARTTLS with chain and hostname verification, then
   AUTH. The backend is trusted to enforce its own sender/login binding.
3. Secrets file on the host → relay process at startup.

## Threats

| # | Threat | Enforced in | Covered by |
| --- | --- | --- | --- |
| T1 | Open relay | `pipeline::decide` step 2, `http::router` | `authentication_failures_are_401_with_realm`, `security::credential_variants_are_401`, `http::tests::health_and_fallbacks`, `route_matching` |
| T2 | Authentication bypass, token guessing | `auth::authenticate` | `auth::tests::*` (fixture `auth.json`), `security::credential_variants_are_401`, `security::repeated_authorization_is_refused` |
| T3 | Token leakage, a token used outside its scope | `policy::enforce_policy`, `secrets::load_policy`, startup warning `token_without_address_list` | `policy_decisions`, `policy::tests::*`, `security::tokens_stay_inside_their_scope`, `binary.rs::warns_about_tokens_without_address_list_before_startup` |
| T4 | Sender spoofing (`From:`) | `policy::enforce_policy`, `address::parse_mailbox`, `domain::address_domain` | `policy::tests::policy_fixture` (fixture `policy.json`), `address::tests::address_fixture`, `security::sender_spoofing_attempts_are_refused`, `security::sender_case_variants_match_the_allowed_address` |
| T5 | SMTP sender/login binding, envelope `MAIL FROM` | `smtp::SmtpConfig::load`, `config::envelope_sender`, `mime::build` | `smtp::tests::python_smtp_submission_tests`, `::envelope_and_reply_codes`, `security::the_envelope_comes_from_the_configuration_and_the_recipient_fields` |
| T6 | Header injection | `headers::*`, `address::*`, `mime::build`, `mime::upload_part` | `headers::tests::headers_fixture`, `mime::tests::*`, `field_rules_are_400`, `inline_filenames`, `security::identity_and_structure_headers_are_refused`, `security::line_breaks_in_header_fields_are_refused`, `security::upload_metadata_cannot_inject_headers` |
| T7 | SSRF through attachments or remote content | `pipeline::read_upload`, no HTTP client in the crate | `security::remote_content_is_never_fetched` |
| T8 | Log leakage | `pipeline::Record`, `log_partial_refusal`, `secrets` `Debug` | `records_follow_the_information_boundary`, `secrets::tests::debug_redacts_password_and_token_hash`, `binary.rs::serves_health_logs_startup_and_stops_on_sigterm`, `security::records_never_carry_message_content_or_recipients` |
| T9 | Secret file leakage | `secrets::load` (mode check), `secrets::from_yaml` | `secrets::tests::config_secrets_fixture` (mode bits), `::errors_never_echo_values`, `binary.rs::check_config_exit_codes` |
| T10 | Replay | none in the relay (see below) | `security::a_replayed_request_is_a_new_message` |
| T11 | Volume abuse with a valid token | size and count limits; `ratelimit::RateLimiter` (off by default, Rust only) | `limits_are_413`, `body_reading`, `rate_limits_are_per_token_with_a_global_cap`, `ratelimit::tests::*` |

### T1 Open relay

An open relay would send for anyone. The only route that sends is
`POST /v3/{domain}/messages`, and its first decision is authentication: no
`Authorization` header, a wrong scheme, user or token is a `401` before the
body is read (`decide`, step 2). Every other path is `404`/`405`/`307`, and
`/health` never touches SMTP.

The relay does not restrict **recipients**: an authenticated application may
send to any address, as with Mailgun. The relay is therefore exactly as open
as its tokens are secret and narrow (T3), and as its volume limits (T11).

The source-address filter at the ingress (trust boundary 1, since
2026-12-09) means a leaked token is no longer usable from an arbitrary
Internet address. It does not replace the token check: a sender on an allowed
network, or a request that reaches the loopback port on the relay host, still
needs a valid token, and the relay itself does not look at source addresses.

### T2 Authentication bypass and token guessing

`auth::authenticate` accepts only `Authorization: Basic <base64>` of
`api:<token>`: the scheme and the user are case-sensitive, the base64 must be
canonical, and nothing inside the credentials is trimmed. The token's SHA-256
is compared in constant time with **every** configured hash (no early exit),
and the user check runs after the comparison, so timing does not reveal which
part failed. Repeated `Authorization` or `Content-Type` fields are refused
with 400 before authentication, body reads or SMTP admission, including identical
values and case variants of field names. Every authentication failure is
the same `401` with `WWW-Authenticate: Basic realm="MG API"`.

Both helpers admit at most 5,470 Authorization wire bytes (including scheme
and whitespace), 5,464 Base64 bytes and 4,096 decoded credential UTF-8 bytes,
inclusive. Length checks precede Base64 allocation and token hashing, independent
of body/server header limits. In-limit credentials retain all-policy comparisons.
See the authentication byte-boundary fixtures and helper tests in both runtimes.
Python malformed-credential refusals are raised outside the decoder exception
handler, so AuthError retains neither a decoder cause nor a decoder context.
Ordinary formatted exception chains cannot expose those decoder credential bytes;
local-variable capture by external debuggers is outside this guarantee.

The hashes are unsalted SHA-256, which is sound only for high-entropy tokens.
Generate tokens with at least 256 random bits (see the runbook); never use a
memorable value. The stored hash is not a credential: sending it as the
password is a `401`.

Covered: an empty user, `API`, users with whitespace, an empty password, no
`:` separator, the token with whitespace, a prefix or a suffix, the stored
hash, `basic`/`BASIC`/`Basic` without a space, the token unencoded or as a
bearer token, the token in the query string or another header, and a valid
second `Authorization` header after a wrong first one.

### T3 Token leakage and scope

A leaked token lets its holder send as that token's senders. The damage is
bounded by the token's policy (`secrets.yml`):

- `mailgun_domains`: the path domains it may use (exact match after IDNA
  normalisation; no parent, child, suffix or trailing-dot match).
- `allowed_from_domains`: the `From:` domains (exact match).
- `allowed_from_addresses`: when set, the exact `From:` addresses
  (local part compared lowercased). When absent the token may use **any**
  local part of its from domains; prefer an address list for every token.
  Both relays log one record `event=token_without_address_list` at startup,
  before the startup record, at WARNING or the configured level if that is
  higher (so `LOG_LEVEL=ERROR` does not hide it): `token_count`, the sorted
  `token_labels` up to 32 KiB of JSON-escaped label text, and
  `token_labels_truncated` (true when labels were left out).
  The load does not fail.

Failures are `403` with the decisive value in the message. Tokens never
appear in logs, error messages, `--check-config` output or the startup
record (T8). Rotation and revocation are in the runbook below.

### T4 Sender spoofing

The `from` field is parsed once (`address::parse_mailbox`), and the same
parsed mailbox is both checked by the policy and written as the `From:`
header, so the checked address is the sent address. The parser is a strict
subset of what Python's `email` package and `email_validator` accept; exotic
forms (groups, unclosed `<`, comments inside the address, quoted or non-ASCII
local parts, IP literals) are `400`. Address domains are restricted to a Latin
character set before IDNA mapping (D-10, D-11), so fullwidth letters,
Cyrillic lookalikes and zero-width characters are `400`; a real IDN such as
`wersdörfer.de` is its own A-label (`xn--wersdrfer-47a.de`) and must be
configured as such.

A display name or comment holding an allowed address does not make the
sender allowed: the policy reads only the addr-spec. Case variants of an
allowed address are the same address and are accepted. `Sender:`,
`Resent-*` and `From:` cannot be added through `h:*` (T6).

Not bound by the policy: `h:Reply-To` may name any valid address. Replies
can be redirected by an application, which is a normal feature; it does not
change the authenticated sender.

### T5 SMTP sender/login binding and envelope `MAIL FROM`

The envelope sender is configuration, never request data:
`MAILGUN_RELAY_ENVELOPE_SENDER` (validated at startup, D-15) is the
`MAIL FROM` of every submission; empty is the null sender. The production
value is the relay mailbox `mailgun-relay@xn--wersdrfer-47a.de`, which is
also the SMTP login, because the backend enforces `smtpd_sender_login_maps`
(login and envelope sender must match). Bounces go to that mailbox. The
envelope recipients are exactly the parsed `to`, `cc` and `bcc`, de-duplicated;
`bcc` never appears in the message.

The relay always authenticates and refuses to send credentials without TLS:
STARTTLS is required (with `SMTP_STARTTLS` off and credentials set, the
submission fails closed), the certificate chain and the host name are
verified, and an unusable `SMTP_CA_FILE` stops the process at startup (D-22).

The backend's binding is a second line of defence: it prevents the relay
login from using another envelope sender, but it does not check the `From:`
header. The `From:` boundary is the relay's token policy (T4); DKIM signing
on the backend then signs whatever `From:` the relay allowed.

### T6 Header injection

Duplicate singleton body fields and case-insensitive duplicate `h:*` names are
400 at form admission. Inline Content-IDs must be unique per message (exact
comparison); ambiguity is refused before SMTP. Upload filenames and raw content
types, including parameters after empty-value defaults, each obey the configured
header-value character limit before MIME assembly. Oversize errors carry no
uploaded value. Unicode filenames at the limit remain supported. Rust stops
traversing each metadata field at the first code point past the limit. The
Rust regressions `duplicate_singletons_rejected`, `duplicate_inline_ids_never_submit`,
`upload_metadata_header_limit` and `upload_metadata_count_stops_after_limit`
cover these checks. Python has corresponding route tests and rejects
unpaired brackets in explicit MIME helper IDs. Shared MIME fixtures
cover malformed inline filenames, unique inline parts and same-name ordinary
attachments.

- The subject, every `h:*` value and every address field refuse C0 and C1
  controls (TAB excepted), DEL, U+2028 and U+2029 (`contains_forbidden_control_chars`).
- `h:*` names must match `^[A-Za-z][A-Za-z0-9-]*$`; a denylist refuses,
  case-insensitively, the headers the relay sets and the identity and
  structure headers: `Bcc`, `Received`, `Return-Path`, `Message-Id`, `Date`,
  `From`, `To`, `Cc`, `Subject`, `Sender`, `MIME-Version`, `Content-Type`,
  `Content-Transfer-Encoding`, `Content-Disposition`, `Content-ID`,
  `Disposition-Notification-To`, `Return-Receipt-To`, the authentication
  headers of the signing and receiving MTAs `DKIM-Signature` and
  `Authentication-Results`, every `Resent-*` and every `ARC-*`. None of the
  applications sends these through Anymail (checked 2026-12-09); a caller
  copy is a `400` (`DangerousHeaderError`) in both relays.
- Both runtimes cap custom header names at 76 ASCII bytes excluding `h:`,
  matching the Rust encoder's limit. The HTTP 400 length error omits the name
  and value and is returned before MIME assembly or SMTP.
- Rust retains exact copies only of lowercase names within the 76-byte ASCII
  limit for duplicate tracking; any other name (denied, non-ASCII or over-long)
  is retained as a fixed-size keyed hash, so repeats are refused as in Python
  without retaining the name. A hash collision can only turn a name-policy
  refusal into a duplicate refusal. Parsed-header storage requires
  name-policy admission. A file used as a custom header with an inadmissible
  name gets a fixed diagnostic without the name.
- RFC 2047 encoded words in `to`/`cc` display names that decode to a line
  break are refused (D-16).
- Upload filenames with a line break are refused: CR and LF already by the
  multipart parser (they end the part header line), the other line
  boundaries (VT, FF, FS, GS, RS) when the message is built; non-ASCII
  filenames are RFC 2231-encoded. Inline filenames, which become the `Content-ID`, refuse
  `<`, `>`, controls and surrounding whitespace. Upload content types are
  reduced to `main/sub` tokens; parameters are dropped and `multipart/*` or
  `message/*` become `application/octet-stream`. Both runtimes also use that
  opaque fallback for anything other than two ASCII RFC 7230 tokens of 1–127
  characters each, preserving bytes and filenames without defective type headers.
- `v:*`, `o:*`, `t:*`, `template`, `recipient-variables` and unknown fields
  are `400`.

Unknown and unsupported form keys have fixed, value-free HTTP 400 categories
(`unknown field` / `unsupported field`). Key length and control characters cannot
expand or forge these diagnostics; both encodings are covered with near-limit
synthetic keys and the shared process parity corpus. Refusals never submit SMTP.

Residual: other headers outside the denylist pass unchanged, for example
`List-Unsubscribe`, `Auto-Submitted` or `X-*` names.

### T7 SSRF through attachments or remote content

The relay never makes an outbound request other than its SMTP submission.
Attachments and inline parts must be uploaded files; an `attachment` or
`inline` given as text (for example a URL) is a `400`. URLs inside `html` or
`amp-html` are message content and are passed on unchanged, never fetched.
The crate has no HTTP client dependency (`rust/Cargo.toml`); adding one
needs a review of this section.

### T8 Log leakage

The `event=request` record holds the request id, token label, path domain and
the `from` value (each capped at 320 characters, so an oversized URL path
cannot make the record too large to log), counts, the Message-Id, the
result, the status and the duration. It never holds the token, the
`Authorization` header, the SMTP password, recipients, the subject, bodies,
custom header values, upload names or content. A partial refusal logs the
refused **domains** and reply codes only. SMTP failures log error classes and
codes, never reply texts. The startup record names the effective configuration and the
token labels, never secrets; `Debug` of the secrets redacts the password and
the hashes.

The Python rollback adapter isolates exceptions from request, partial-refusal
and cleanup log handlers, filters and formatters, including formatter and
stdout write failures inside the configured stdout handler (its `handleError`
is replaced so no stdlib traceback is printed). Its fallback writes only the
fixed line `{"event":"diagnostic_logging_failed"}` directly to stderr: no
record fields, exception text, credentials or message content, and no recursive
call into the failed sink. The formatter rejects nonfinite numbers, including
nested diagnostic values, and uses this same fallback. An unavailable fallback
is ignored. Upload-close warnings include only the exception class (at most
80 characters), with no
filename/content/reply text. Close failures preserve the decided HTTP/SMTP
outcome and do not stop remaining upload close attempts under the cancellation
shield. This avoids duplicate-send incentives from diagnostic/cleanup failures;
it cannot guarantee release of a resource whose close operation fails.
Synthetic `tests/test_diagnostic_isolation.py` regressions cover these paths,
including released admission capacity, QUIT/close errors and broken stderr;
`tests/test_nonblocking_submit.py` covers cancellation with a failing upload close.

Before accepting a complete secrets document, both loaders reject labels equal
to the SMTP password or any token digest (digest comparison strips whitespace
and ignores case), including later policies and YAML aliases. Errors identify
only the token position. This protects successful-load startup/access/Debug
output as well as failure diagnostics. Ordinary labels/aliases remain valid;
operators must still avoid embedding secrets in public metadata.

Each request ending in HTTP 5xx logs once at ERROR; other request outcomes stay
at INFO. At LOG_LEVEL=WARNING, successful traffic stays quiet and internal/SMTP
failures remain visible with the same safe fields. Partial refusals retain their
separate WARNING; strict partial-refusal HTTP 502 also has an ERROR request record.
Python `test_request_severity_follows_final_status` and Rust's same-named route
test cover quiet-mode 500/502/503 visibility and privacy; config privacy tests,
`credential_valued_labels_refused`, shared config fixtures and
`credential_valued_labels_stop_before_startup` cover the label guard.

The logged `from` is personal data of the sender role address; it is
needed to diagnose policy failures and is not a secret.

### T9 Secret file leakage

The relay refuses to start when the secrets file is group-writable or
accessible by others (`mode & 0o037 != 0`); the deploy renders it
`0640 root:mailgun-relay`. Load errors name the field, never its value (also
through YAML aliases), and placeholder values (`changeme`, `CHANGEME`,
`replace-me`, empty) are refused. The file holds only token hashes; the raw
tokens live in the applications' secrets. The SMTP password is the one
plaintext secret on the relay host.

### T10 Replay

The relay keeps no request state: a captured request replayed within the
token's lifetime is sent again, with a new Message-Id. This matches Mailgun's
API, which has no idempotency key either. Mitigations: HTTPS to Traefik
(capture needs a TLS break or a compromised client or proxy host), the
token's narrow scope (T3) and revocation (runbook). A replay window or
idempotency key would need client support that Anymail does not offer;
none is planned.

### T11 Volume abuse

Request size, attachment count and size, recipient count and header length
are limited (`MAX_*` settings, `413`). Both runtimes also reject decoded AMP
markup above 200,000 UTF-8 bytes at form admission with HTTP 413 before SMTP.

The Rust relay has request rate limits, **off by default**:

- `MAILGUN_RELAY_RATE_LIMIT_TOKEN_PER_MINUTE`: requests per minute for each
  token label (a token bucket: a burst of that many, then that many per
  minute).
- `MAILGUN_RELAY_RATE_LIMIT_GLOBAL_PER_MINUTE`: the same over all tokens
  together, a cap above the per-token buckets.

`0` (the default) disables a limit; values are integers up to 2^32−1. The
refill interval of one request is 60 s divided by the rate, rounded up to
whole nanoseconds, so a bucket never refills faster than configured. Every
authenticated request counts, whatever its later outcome; a refused request
takes nothing from either bucket. A refusal is Mailgun's
`429` with `{"message":"Too many requests"}` and `Retry-After` (whole
seconds until both buckets have room), logged as `result=rate_limited`,
`error_class=RateLimitError`, before admission, body reading or SMTP. The
startup record shows both values. Buckets are in memory and start full at
each start. The Python rollback has no rate limit (divergence D-25 in
`rust/PLAN.md`) and ignores the two variables. The values are an owner
decision; until then the limits stay off and the proxy enforces none.

## Runbook: rotation and revocation

The relay reads the secrets file only at startup. Every change below takes
effect when the deploy restarts the service, which the ordinary deployment
does when a rendered input (the secrets file included) changes. Run deploys
from `ops-control` with `just deploy-one mailgun_relay` (see
`docs/ops-integration.md`); the application side is that application's
ordinary deploy. Never paste raw tokens or passwords into tickets, logs,
commits or shell history that is kept.

### Generate a token

```bash
python3 -c "import secrets,hashlib; t=secrets.token_urlsafe(32); print('token', t); print('sha256', hashlib.sha256(t.encode()).hexdigest())"
```

The raw token goes into the application's SOPS file
(`django_mailgun_api_key`), the hash into the relay's
`ops-control/secrets/prod/mailgun-relay.yml` (`token_sha256`, 64 lowercase
hex characters). Do not reuse a token across applications or environments.

### Rotate a token without downtime

1. Add a second entry to `tokens:` with a new `label` (labels must be
   unique, for example `homepage-production-2026-11`), the new hash and the
   **same** `mailgun_domains`, `allowed_from_domains` and
   `allowed_from_addresses` as the old entry. Deploy the relay.
2. Put the new raw token into the application's SOPS file and deploy the
   application.
3. Check the relay's `event=request` records: the application's sends now
   carry the new `token_label`, and none the old one.
4. Remove the old entry and deploy the relay. The old token is now a `401`.

### Revoke a token

Remove the token's entry from `tokens:` (or replace its `token_sha256`) and
deploy the relay. From the restart on, the token is a `401` with
`result=auth_error`. The application keeps failing until it gets a new token
(rotation steps 1–2). If a token leaked, revoke first, then rotate, then
review the records for sends with that `token_label` before the revocation.

### Rotate the SMTP credentials

1. Set a new password for the relay mailbox in PostfixAdmin.
2. Put it into `smtp_password` in the relay's SOPS file and deploy the
   relay.

Between the two steps submissions fail with `502` (`smtp_permanent`, backend
AUTH refused), and Anymail raises; do both steps together in a quiet period.
If the mailbox itself changes, `smtp_username` and `envelope_sender` change
together, because the backend binds the login to the envelope sender (T5).

### Verify after any change

Run these checks from an allowed source network (macmini or an application
server); from anywhere else the ingress answers `404` before the relay sees
the request (trust boundary 1).

- `curl -fsS https://mailgun.home.xn--wersdrfer-47a.de/health` returns
  `{"status":"ok"}`.
- A request with a wrong token is `401`, one with a foreign `from` is `403`.
- One controlled send per affected application succeeds and its record shows
  the expected `token_label`.

## Open points

- Done (2026-12-09): the review finding RL-1 asked for a source-address
  restriction at the ingress; both Traefik routers now admit only the
  sender networks (trust boundary 1). Its second part, a volume limit per
  token, is the rate-limiting point below.
- Rate limiting (T11): the Rust relay can enforce per-token and global
  limits, but the values need an owner decision; they are off until then.
- Domain-only tokens (T3): any token without `allowed_from_addresses` may use
  every local part of its domains. Startup warns per token; consider
  requiring an address list.

## Rust acquisition deadlines

Rust refuses supported form bodies with a known lower size bound above the
request byte limit before polling. Per-frame checks enforce the same limit for
streams with unknown sizes.

Rust bounds form-body acquisition to 30 seconds total after admission, including
stalled and trickling uploads and streams that are continuously ready. Empty
data frames and trailers count toward cooperative scheduling. A full 25 MiB
upload needs roughly 7 Mbit/s sustained throughput. Expiry returns HTTP 408
(`BodyTimeoutError`), drops the body and releases admission before MIME or SMTP. Overload still returns 503
before reading the body. Python rollback has no application body deadline.
Both relays use one `MAILGUN_RELAY_SMTP_TIMEOUT_S` budget for DNS resolution and
all TCP connection attempts together. It tries each distinct socket address in
first resolver order and divides the remaining time equally among untried
addresses, so a stalled address permits fallback. Expiry returns retryable
HTTP 503. Each later SMTP socket operation has its own timeout. STARTTLS
verifies the configured SMTP hostname. In addition,
`MAILGUN_RELAY_SMTP_SESSION_TIMEOUT_S` (default 120 seconds, finite and
`0 < value <= 1e9`) bounds DNS, connect, banner, EHLO, STARTTLS, AUTH and DATA
through the delivery outcome together. Expiry closes the connection, returns
HTTP 503, and releases admission. A transport failure or timeout before DATA
354 is a temporary failure (`smtp_temporary`). After DATA 354, loss of the
connection or expiry without a complete final reply leaves the outcome unknown
(`smtp_outcome_unknown`). So does any other failure without a parsable final
reply code after DATA 354, such as an unparsable reply or exhausting the
inbound wire-byte cap. A final reply with a code retains its normal status.
Verify upstream delivery before retrying an unknown outcome to avoid duplicate
mail. The relay never retries automatically.

QUIT has a separate total budget of `min(SMTP_TIMEOUT_S, 5 seconds)` and never
changes an already determined outcome, including accepted DATA. Rust also caps
inbound wire bytes at 16 MiB per connection, counted before TLS decryption and
including the handshake, TLS overhead, replies and cleanup. This conservative
ceiling bounds lettre's allocation even for a reply without a newline; it can
refuse unusually verbose sessions (including those with raised recipient limits).
Exhaustion follows the same phase-dependent transport classification (503
before the outcome, cleanup warning only after acceptance), without logging
reply contents. OS socket
buffers and TLS's bounded internal buffers are separate from this wire-read cap.
Python rollback now also validates and applies `SMTP_SESSION_TIMEOUT_S` (the
same default and bounds) through the SMTP outcome, including TCP attempts,
trickling replies, STARTTLS and recipient/DATA operations. A failed TCP attempt
closes its candidate socket. If close raises an OS error, the relay still tries
the next address within the connect deadline and preserves the final connect error
if all attempts fail. Cancellation still propagates after the close attempt.
A session-owned socket shutdown interrupts blocking reads and TLS. Cleanup
fences the timer before joining it and closes the duplicate socket once, even
if the join is interrupted. QUIT has its own
`min(SMTP_TIMEOUT_S, 5 seconds)` total budget. Confirmed DATA acceptance survives
a later deadline check or cleanup failure once the complete final 250 reply
has been read. Both relays return `smtp_outcome_unknown` after DATA 354 if
a transport failure or malformed reply prevents a final verdict. Before DATA
354, a transport failure remains `smtp_temporary`. Verify delivery before
retrying an unknown outcome. Neither runtime retries it automatically.
Python's blocking libc DNS calls (remote resolution and local EHLO hostname
lookup) cannot be interrupted by socket shutdown. Their elapsed time consumes
the budget and late results are refused before further SMTP work; admission stays
owned until resolution actually returns. Python has no Rust wire-byte ceiling.
These source changes require an explicit runtime update; no deployment is performed.

Tokio's system resolver may keep a blocking `getaddrinfo` call alive after its
waiting future expires. The deadline releases request admission but cannot
cancel that OS call; repeated resolver stalls can pressure the blocking pool.

## Secret file identity and bounds

Both runtimes open secrets once with nonblocking and no-follow flags, validate
that descriptor is a regular file with mode 0640 or stricter, and read at most
1 MiB (1,048,576 bytes). Oversize/invalid UTF-8 documents fail startup with
value-free errors. A final-component symlink is refused; operator-controlled
parent directories may contain symlinks. Path replacement after open cannot
substitute unchecked file bytes. This interface targets the supported POSIX
relay environments; it performs no real secret or host access in tests.

Each token digest must be unique after trimming and lowercase normalization,
even across labels with different scopes. Use one credential per policy identity;
rotation must use a new digest. Rust indexes exact labels and normalized digests
as it admits each policy in source order. A duplicate fails startup with a
value-free diagnostic at the first duplicate entry. This intentionally rejects
previously ambiguous configurations. Adoption requires a runtime update/restart;
these source changes do not deploy anything.

## Fail-closed secret schema and diagnostics

Startup accepts only these string keys: root `smtp`, `tokens`; SMTP `username`,
`password`; each token `label`, `token_sha256`, `mailgun_domains`,
`allowed_from_domains`, `allowed_from_addresses`. Unknown or non-string keys
fail startup with positional, value-free diagnostics. Optional sender addresses
may still be omitted, null or empty (domain-only authority); a misspelling now
fails instead of silently broadening that authority.

Both YAML loaders refuse duplicate mapping keys before schema lookup, including
root sections, SMTP passwords and policy restrictions. Anchors and ordinary
aliases remain supported. Python also refuses conflicting keys introduced by
YAML merges; Rust retains its existing merge-key refusal (PLAN D-6). Previously
ignored fields and ambiguous duplicate-key documents must be corrected before
updating/restarting either runtime.

Python parser and schema errors now use fixed messages or trusted field/index
positions, suppressing parser snippets and chained value-bearing exceptions.
Aliases cannot turn a password/hash into an error field name. Exceptions and
ordinary startup stdout/stderr are tested with invented secret markers; Rust
retains the same value-free diagnostic boundary. Adoption needs a runtime
update/restart; no deployment is part of this change.

Policy list expansion is bounded cumulatively across all tokens and all three
scope lists: at most 16,384 entries and 1,048,576 UTF-8 bytes. Each occurrence
counts, including duplicates and each alias use, before normalization/storage;
bytes charge the larger of the input and normalized spelling. Limits fail with
only the field/index position. Ordinary shared lists remain supported. Python
also checks public YAML events before construction, allowing at most 64 nested
collections (matching Rust), refusing aliases to unfinished collections, and
normalizing residual recursion/memory parse failures to value-free
`InvalidPolicyError`. These bounds apply to startup, not a deployed runtime
until it is updated and restarted.

Runtime isolation: form parsing and MIME retain their owned admission permit
inside bounded blocking jobs, including caller cancellation. Rust logging uses
256 queued records of at most 64 KiB, nonblocking drop-newest overflow and a
one-second shutdown drain. A blocked stdout sink owns only its dedicated OS
thread; it cannot stall health or induce a resend. See architecture for the
best-effort logging limits and the synthetic blocked-sink regressions.

## Multipart completion

Rust rejects missing, empty or oversized multipart boundaries from the
Content-Type header before polling the body.
Within the admitted body, Rust bounds colon and carriage return searches by
the 4,224-byte budget for each part header line, with one byte of lookahead
for a carriage return at the limit.

Both runtimes require the multipart parser to reach the complete closing
boundary before accepting a send request. Truncation within the applicable
limits returns HTTP 400 with `{"message":"malformed form"}`, without SMTP
submission. Python closes all already-spooled uploads, including an unfinished
last upload. Complete multipart bodies with epilogues remain supported. HTTP
Content-Length completeness alone does not establish MIME completeness.
A file or field limit reached earlier in the body than a framing error keeps
its 413 in both runtimes, independent of how the body is split into chunks.

## HTTP singleton headers

`Authorization` and `Content-Type` may each occur at most once on a send
request. Both runtimes reject repeated fields with HTTP 400 and
`{"message":"duplicate singleton HTTP header"}` before authentication, body
reads or SMTP admission. Header names are compared case-insensitively; identical
repeated values are also refused. Single-header Anymail requests remain supported.
