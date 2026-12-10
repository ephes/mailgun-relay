# Architecture

<style>
.mermaid,
.mermaid svg {
  background: transparent !important;
  background-color: transparent !important;
}
</style>

`mailgun-relay` is a narrow HTTP-to-SMTP adapter. It accepts the subset of Mailgun's send API that Django Anymail needs, validates the caller and sender policy, constructs an email message, and submits it to the existing authenticated SMTP backend.

## Components

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'primaryColor': '#f3ecd4', 'secondaryColor': '#f3ecd4', 'tertiaryColor': '#f3ecd4', 'primaryTextColor': '#111111', 'secondaryTextColor': '#111111', 'tertiaryTextColor': '#111111', 'textColor': '#111111', 'lineColor': '#111111', 'primaryBorderColor': '#111111', 'edgeLabelBackground': '#f3ecd4'}, 'flowchart': {'htmlLabels': true}}}%%
flowchart LR
    app["<span style='color:#111111'>Django application<br/>django-anymail Mailgun backend<br/>MAILGUN_API_URL points to relay</span>"]
    http["<span style='color:#111111'>POST /v3/{domain}/messages<br/>Basic auth api:token</span>"]
    relay["<span style='color:#111111'>mailgun-relay<br/>FastAPI adapter<br/>auth, policy validation, MIME construction</span>"]
    secrets[("<span style='color:#111111'>SOPS-rendered service secrets<br/>token policy + SMTP credentials</span>")]
    secret_file["<span style='color:#111111'>restricted local secret file</span>"]
    smtp_submit["<span style='color:#111111'>SMTP envelope sender: relay mailbox<br/>message From: validated app sender</span>"]
    smtp["<span style='color:#111111'>SMTP submission backend<br/>smtp.home.xn--wersdrfer-47a.de:587<br/>STARTTLS + SMTP AUTH</span>"]
    stack["<span style='color:#111111'>Existing self-hosted mail stack<br/>Postfix / Dovecot / PostgreSQL / OpenDKIM<br/>DKIM signing, queueing, outbound relay</span>"]
    edge["<span style='color:#111111'>Edge relay<br/>Postfix edge behavior</span>"]
    recipient["<span style='color:#111111'>Recipient mail system</span>"]

    app --> http
    http --> relay
    secrets --> secret_file
    secret_file --> relay
    relay --> smtp_submit
    smtp_submit --> smtp
    smtp --> stack
    stack --> edge
    edge --> recipient
```

## Data Flow

1. Django creates a message through Anymail's Mailgun backend.
2. Anymail sends a Mailgun-style request to `https://mailgun.home.xn--wersdrfer-47a.de/v3/{domain}/messages`.
3. `mailgun-relay` authenticates Basic auth username `api` and token password.
4. The service validates that the token is allowed to use `{domain}` and the requested `from` address.
5. The service parses form fields and attachments.
6. The service constructs MIME and calculates SMTP envelope recipients from `to`, `cc`, and `bcc`.
7. The service submits the message using authenticated SMTP submission to `smtp.home.xn--wersdrfer-47a.de:587`.
8. The existing mail stack signs, queues, relays, and delivers the message.
9. The service returns Mailgun-like JSON success or a documented error.

## Trust Boundaries

### Application network to mailgun-relay

This is the main exposed API boundary. The reverse proxy terminates TLS, and since 2026-12-09 its routers admit only requests from allowed source networks (the home network, the tailnet and the fixed addresses of the application servers); every other source gets `404` over HTTPS. The networks themselves are private controller configuration. Behind the proxy the relay applies request size limits, Basic auth and token validation, and rate limits (Rust only, off until values are configured).

The source filter only narrows who can reach the service; it is not an authentication, and the relay does not rely on it. The token is the actual boundary: the service must treat every request as untrusted until token, domain, and sender policy validation succeeds.

### mailgun-relay to SMTP backend

This boundary uses authenticated SMTP submission over STARTTLS with full
certificate **and hostname verification** (`ssl.create_default_context()`).
Verification cannot be disabled; a private-CA backend is supported by pointing
`MAILGUN_RELAY_SMTP_CA_FILE` at its bundle. The service refuses to send SMTP
credentials over a connection that is not TLS-protected, so a misconfiguration
fails closed rather than leaking the credentials in cleartext.

SMTP submission is blocking `smtplib` I/O, bounded per step by
`MAILGUN_RELAY_SMTP_TIMEOUT_S` (default 30 s), with a shared pre-outcome budget
`MAILGUN_RELAY_SMTP_SESSION_TIMEOUT_S` (default 120 s). TCP attempts, greeting,
TLS, AUTH and all recipients/DATA share that budget. DNS and TCP attempts also
share one `SMTP_TIMEOUT_S` deadline, with remaining time divided among distinct
untried addresses in resolver order. QUIT has a separate total
budget of `min(SMTP_TIMEOUT_S, 5 seconds)` and preserves confirmed acceptance.
Blocking libc DNS cannot be interrupted: late results are refused and admission
is retained until the call returns. After DATA 354, a missing or malformed
final reply returns HTTP 503 and logs `smtp_outcome_unknown`. Verify delivery
before retrying. The relay performs no automatic replay. The route runs SMTP in a worker
thread so a slow or unreachable backend never blocks the event loop: `/health`
and other requests keep answering while a send is in flight. At most
`MAILGUN_RELAY_SMTP_MAX_CONCURRENCY` (default 8) requests are admitted at once, from body parsing through SMTP completion.
After authentication, excess requests receive `503` with
`{"message":"Relay busy; retry later"}` before their bodies are read or MIME
is built. Admission has no wait queue (zero waiting time); validation failures
and all submission outcomes return the permit. Accepted SMTP submissions are
not abandoned on client disconnect. This bounds retained application message
bodies by the concurrency cap and per-request size limits in both implementations.
Callers may retry this overload response with backoff: no SMTP send was attempted.
Do not blindly retry a disconnected or timed-out accepted request, whose delivery
may already have occurred.

Python rollback form interpretation, upload reads and MIME construction run in a
bounded AnyIO worker after admission. Cancellation waits for that worker before
form cleanup and admission release; errors keep their existing HTTP mapping.

In the Python rollback implementation, every successfully parsed multipart form
is cleaned up after validation, MIME construction and submission, including error
paths. Every uploaded temporary file gets an independent close attempt, even
when an earlier field or close fails. Cleanup remains cancellation-shielded,
and admission is released afterwards. A failed close cannot replace the primary
validation/SMTP outcome and is not retried; release of a failing resource is
best effort.

When the backend refuses some recipients but accepts the message for the
others, the relay still answers `200` (a retry would duplicate the message for
the accepted recipients, and Mailgun itself reports per-recipient failures only
asynchronously) and logs a `recipients_refused` WARNING with the refused
domains and SMTP codes. `MAILGUN_RELAY_FAIL_ON_PARTIAL_REFUSAL=true` turns this
into a `502`. Details: `docs/api-compatibility.md`, *Partial recipient refusal*.

The service should have dedicated SMTP credentials with the smallest practical
sender permissions.

SMTP credentials are deployment secrets. They must not be stored in this repo.

The backend uses a PostfixAdmin-style schema and exposes sender/login binding through `mail_sender_login_view`. The implementation must verify how `smtpd_sender_login_maps` is configured before live SMTP submission. If sender/login binding is enforced, the SMTP envelope sender must be an address the relay's authenticated SMTP identity is allowed to use, or ops must add an explicit backend-side allowance for the relay service account.

### mailgun-relay to local secret storage

Deployment secrets are expected to be rendered by `ops-control` to a root/service-readable file or equivalent secret mechanism. The service host must protect token verifiers and SMTP credentials at rest with restrictive owner and mode settings. This is **enforced at load**: the service refuses to read a secrets file that is world-accessible or group-writable, requiring `0640` (the deployment's `root:mailgun-relay` layout) or stricter. Startup and validation errors must not print secret values or full decrypted secret content (descriptor errors contain only fixed context and OS error codes/kinds).

### mailgun-relay logs and monitoring

Logs are an information boundary. They may contain request ids, token labels, domains, senders, recipient counts, refused-recipient counts with the refused recipients' *domains* and SMTP codes (never their local parts or the SMTP reply text), generated message ids, and failure categories. They must not contain token values, SMTP passwords, message bodies, or attachment content.

The service emits these record types, each as one JSON object per line on stdout (journald under systemd):

- `event=startup`, once per process start, carrying the effective configuration (version, bind address, public host, SMTP host/port/STARTTLS, custom-CA flag, log level, configured token labels, body and recipient caps).
- `event=request`, once per `POST /v3/{domain}/messages`, including `refused_count`.
- `event=recipients_refused` (WARNING), only when the backend refused some but not all recipients.
- `event=smtp_cleanup_failed` (WARNING), when QUIT setup, QUIT or close fails; contains only the exception class, without reply text or request identifiers. Already closed connections skip QUIT. If the Python QUIT timer cannot start, QUIT is skipped and the connection is still closed. Cleanup failures preserve the submission outcome.
- `event=upload_cleanup_failed` (WARNING, Python rollback), when an upload close
  fails; only the exception class, capped at 80 characters, without file names,
  content or exception text.

Python request, partial-refusal and cleanup log calls isolate sink exceptions
from delivery decisions. They attempt a fixed payload-free
`{"event":"diagnostic_logging_failed"}` line directly on stderr, without
recursively logging through the failed sink; the configured stdout handler routes
its own formatter/stream errors to the same line instead of the stdlib traceback.
An unavailable stderr is ignored.
Normal structured records and severity rules remain unchanged; diagnostic
delivery is best effort. Rust uses a bounded nonblocking stdout queue
(details below).

`GET /health` deliberately logs nothing, so the deploy-time health probe does not pollute the access log.

The `startup` record exists because a relay with no traffic would otherwise be indistinguishable from a relay whose logging is broken. Do not assume silence means a buffering problem: `logging.StreamHandler` flushes after every record, so records reach journald as they are emitted without `PYTHONUNBUFFERED`. If history is missing rather than current records, check journald retention on the host, not the service.

## Token Model

The token model is policy based:

```yaml
tokens:
  - label: homepage-production
    token_sha256: "<lowercase hex sha256 of the raw token; 64 chars>"
    mailgun_domains:
      - "mg.wersdoerfer.de"
    allowed_from_domains:
      - "wersdoerfer.de"
    allowed_from_addresses:
      - "jochen-homepage@wersdoerfer.de"
```

The exact secret representation is an implementation decision, but the service should prefer hashed or otherwise non-reversible token verification where practical.

Rules:

- Basic auth username must be `api`.
- Token comparison must be constant time.
- Token labels may be logged; token values must never be logged.
- A token authorizes only its configured Mailgun path domains and sender identities.
- A token should be revocable without redeploying application code.

## Domain and Sender Validation

Validation must happen before SMTP submission.

Rules:

- Normalize the `{domain}` path parameter before comparing with token policy.
- Use punycode for IDN domains in config and docs.
- Validate the parsed `from` address, not just raw text.
- Reject malformed addresses and header injection attempts.
- Require the path domain to be in the token's allowed `mailgun_domains`.
- Require the `from` address domain to be in the token's allowed sender policy.
- If exact sender addresses are configured, require an exact match after normalization.
- Include all `to`, `cc`, and `bcc` recipients in the SMTP envelope.
- Do not include `bcc` recipients in generated message headers.
- Write IDN domains as A-labels in headers and envelope and never submit with SMTPUTF8; reject non-ASCII (EAI) local parts in every address field with `400`.

Domain aliases in the existing mail backend do not automatically imply relay authorization. Token policy should state allowed domains explicitly.

## SMTP Envelope and Sender/Login Binding

The service must distinguish the message headers from the SMTP envelope:

- Message `From:` is the application-provided Mailgun `from` field after token policy validation.
- SMTP envelope recipients are derived from `to`, `cc`, and `bcc`.
  Python builds the envelope from the same validated addresses used for `To`
  and `Cc`, plus the validated `bcc` addresses. It keeps the first occurrence
  of each normalized address in `to`, `cc`, `bcc` order.
- `bcc` recipients are never written to message headers.
- SMTP envelope sender is an explicit configuration choice, not an accidental copy of the `From:` header. `MAILGUN_RELAY_ENVELOPE_SENDER` is made ASCII at startup (IDN domain to A-label; a non-ASCII local part stops the process; empty is the null sender).

MVP default strategy:

- Use a dedicated relay-controlled mailbox as SMTP envelope `MAIL FROM`.
- Preserve the validated application `From:` header in the MIME message.
- Route bounces to the relay-controlled mailbox or a documented bounce alias.
- Verify the backend accepts this envelope sender for the relay SMTP login.
- Verify DKIM/DMARC alignment for representative `From:` domains before app migration.

Alternative strategy:

- Use the application `From:` address as SMTP envelope `MAIL FROM` only if the backend sender/login policy explicitly permits the relay SMTP login to send for every allowed sender address.

The implementation must test and document the chosen behavior. Generated success ids should be correlated with the SMTP `Message-Id:` header where practical.

## Message Parsing and MIME Construction

The service should parse Mailgun form fields using structured framework primitives, not ad hoc raw body parsing.

MVP supported message content:

- `from`
- Repeated `to`, `cc`, and `bcc`
- `subject`
- `text`
- `html`
- Selected `h:*` headers such as `h:Reply-To` and safe custom headers
- `attachment` files if required by current app usage
- `inline` files only if verified as required

MIME construction should use Python's standard `email` package or a mature library. It should handle:

- Text-only messages.
- HTML-only messages.
- Multipart alternative text/html messages.
- Attachments with filenames and content types.
- Header encoding for display names.
- BCC as envelope-only recipients.
- A generated `Message-Id:` header that can also be returned as the Mailgun-like response `id`, preferably in message-id form for log correlation.

The service should reject:

- Header injection in addresses, subject, or accepted header fields. The
  control-character check covers CR, LF, NUL, all other C0/C1 controls (tab
  excepted), and the Unicode line/paragraph separators — not just CR/LF.
- Attachments over configured size limits (checked against the spooled size
  before the file is read into memory).
- Request bodies over `max_body_bytes`, rejected at the ASGI layer (via
  `Content-Length` and a streamed byte count) before the body is buffered.
- Forbidden or dangerous custom headers. The denylist covers relay-managed and
  addressing headers (`Bcc`, `Received`, `Return-Path`, `Message-Id`, `Date`,
  `From`, `To`, `Cc`, `Subject`, `Resent-*`), the identity header `Sender`,
  structural MIME headers (`MIME-Version`, `Content-Type`,
  `Content-Transfer-Encoding`, `Content-Disposition`, `Content-ID`), and
  receipt headers (`Disposition-Notification-To`, `Return-Receipt-To`), and
  the authentication headers of the signing and receiving MTAs
  (`DKIM-Signature`, `Authentication-Results`, `ARC-*`).
- Custom header values over configured length limits.
- Unsupported Mailgun fields according to the explicit namespace policy below.

## Unsupported Mailgun Field Policy

The MVP policy is:

- Accept core message fields needed for ordinary Anymail sends.
- Accept and ignore only a documented allowlist of Mailgun option fields that are verified as harmless compatibility no-ops for the two target apps.
- Reject unknown fields and behavior-affecting unsupported fields with `400`.
- Reject `v:*`, `recipient-variables`, `template`, and `t:*` fields in MVP because they imply metadata, batch personalization, or template behavior the service does not provide.

The allowlist must be based on a Phase 0 audit of actual Anymail output for `homepage` and `python-podcast`. Fields such as tracking, tags, scheduled delivery, TLS delivery requirements, DKIM toggles, or test mode must not be silently ignored unless the docs explain why ignoring them cannot mislead the caller.

## Delivery Success and Failure

Success means the existing SMTP backend accepted the message for submission. It does not mean the final recipient accepted or read the message.

Successful response:

```json
{"id": "generated-message-id", "message": "Queued. Thank you."}
```

Failure categories (verified against `django-anymail` 15.x behavior; full
table in `docs/api-compatibility.md`):

- `400 Bad Request`: malformed form data, missing required fields, invalid sender, unsupported field, header injection, dangerous custom header.
- `401 Unauthorized`: missing auth, wrong username, invalid token. `WWW-Authenticate: Basic realm="MG API"` set on the response.
- `403 Forbidden`: authenticated token is not allowed to use the requested path domain, from-domain, or from-address.
- `413 Payload Too Large`: body, attachment, or recipient count limit exceeded.
- `429 Too Many Requests`: Rust only, when `MAILGUN_RELAY_RATE_LIMIT_TOKEN_PER_MINUTE` or `MAILGUN_RELAY_RATE_LIMIT_GLOBAL_PER_MINUTE` is set (both off by default); `{"message":"Too many requests"}` with `Retry-After`, before admission and SMTP (`docs/security.md` T11).
- `502 Bad Gateway`: SMTP permanent failure (5xx response, all recipients refused without any 4xx reply, backend auth failure), and a partial recipient refusal when `MAILGUN_RELAY_FAIL_ON_PARTIAL_REFUSAL=true` (by default a partial refusal is a logged `200`).
- `503 Service Unavailable`: SMTP temporary failure (4xx sender/HELO/DATA response, any 4xx reply when all recipients are refused including mixed 4xx/5xx replies, connection refused, timeout, OSError), or an unknown delivery outcome after DATA 354.

All non-2xx responses use the body shape `{"message": "<human readable>"}`.
`django-anymail` makes no transient/permanent distinction internally (every
non-2xx raises the same `AnymailRequestsAPIError` with `.status_code` set),
so the 502 vs. 503 split is informational for callers that inspect the
status code, not a contract the Anymail client enforces.

## Mailgun-Compatible Enough for Anymail

Compatible enough means:

- Anymail can keep `EMAIL_BACKEND = "anymail.backends.mailgun.EmailBackend"`.
- Django settings can add `MAILGUN_API_URL = "https://mailgun.home.xn--wersdrfer-47a.de/v3"`.
- Anymail's Mailgun backend can send ordinary transactional messages without code changes in the calling app.
- The adapter returns the Mailgun-like success JSON Anymail expects.
- Unsupported Mailgun features fail clearly or are documented as ignored only when harmless.

It does not mean:

- Full Mailgun API compatibility.
- Mailgun webhooks or event status.
- Mailgun templates, tracking, suppressions, inbound routing, analytics, domains API, message search, or account management.

## Alternative: Postal

Postal remains the primary off-the-shelf alternative if the requirement changes
from a narrow compatibility adapter to a self-hosted email service provider.
That would shift the architecture toward Postal's own HTTP API, delivery
queues, logs, webhooks, suppressions, domain management, and Anymail Postal
backend support.

The MVP deliberately does not use Postal. The current target is to keep existing
Django applications on Anymail's Mailgun backend, add only a `MAILGUN_API_URL`
override, validate trusted application sends, and submit through the existing
authenticated SMTP backend. Postal should be reconsidered if this service needs
platform features such as event tracking, delivery history, inbound routing,
suppression management, or multi-tenant sending operations.

## Existing Infrastructure Context

The current backend deployment hosts mail domains including:

- `xn--wersdrfer-47a.de`
- `wersdoerfer.de`
- `wersdoerfer.com`
- `opaq.de`

The current edge relay accepts those domains and rewrites the Unicode U-label form of the IDN as envelope recipients to `@xn--wersdrfer-47a.de`. This service should prefer punycode in configuration and should not infer sender authorization from relay recipient rewrites.

Rust buffers form bodies under the existing admission limit, then moves form
parsing and MIME construction onto the bounded Tokio blocking pool (two worker
threads). The owned admission permit travels into each blocking job and returns
with its result. Cancellation cannot free a slot while that job is still running;
tracked requests still drain before shutdown. Authentication, content-type/body
limits and validation order are unchanged.

Rust stdout logging uses a dedicated OS writer thread and the standard library's
bounded `sync_channel` with nonblocking `try_send`: 256 queued records, each at
most 65,536 serialized bytes including the newline (at most 16 MiB queued
payload, plus one writing record and queue metadata). The encoder stops when
the next write would exceed that limit and drops the record before enqueueing.
The newest record is dropped on saturation. Write and flush errors also drop
records. The shared logger counts encoding failures, full or unavailable queues,
and write or flush failures separately. Filtered records do not count. After
its bounded drain, the Rust process attempts one stderr summary when any
counter is nonzero or the drain remains unconfirmed. The summary counts
observed losses and distinguishes an expired drain deadline from a writer
panic. The writer attempts to flush each successfully written record. After
a failed write, it restores the line boundary with a newline before the next
record. A failed separator write drops that next record and counts as a sink
failure. After requests drain, shutdown closes the queue under the same guard
used for enqueueing and counting queue refusals. The shutdown summary therefore
includes refusals decided before closure. At queue disconnection, the writer
attempts any pending newline and flushes it before reporting drain completion.
A failure of that final write or flush also counts as a sink failure.
Sink writes and the one-second drain wait occur outside the guard. Drain
completion or abnormal writer exit is shared, with an independent wait
budget per caller. A stalled sink may lose the tail when the process exits.
After the drain, the relay attempts any final service error before the log
summary, within a single 100 ms stderr reporting budget. Listener failures
still exit 1 if stderr stalls. Health, SMTP outcomes and capacity release do
not depend on stdout progress. If the log writer thread cannot start, the
relay reports a fixed startup failure on stderr and exits 1 before creating
listeners. The startup log record is best effort.
Python's retained logging path keeps its documented exception-isolation behavior.

A completed DATA whose final 250 is lost remains uncertain: HTTP 503 cannot
prove non-delivery. There is no internal retry or persisted replay after restart;
caller retry can duplicate mail. After a confirmed 250, QUIT failure retains
success. See API compatibility for this retry boundary and the TLS EHLO oracle.
