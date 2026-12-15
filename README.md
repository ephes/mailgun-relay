# mailgun-relay

`mailgun-relay` is a small Mailgun send API adapter for existing Django projects that already use `django-anymail` with `anymail.backends.mailgun.EmailBackend`.

The goal is compatibility with the Mailgun send API surface Anymail needs, not a full Mailgun clone. Django projects keep their current email backend and point Anymail at this service with `MAILGUN_API_URL`, while using a scoped service-issued token as `MAILGUN_API_KEY`.

## Status

The current published release is [`rs-v0.2.7`](https://github.com/ephes/mailgun-relay/releases/tag/rs-v0.2.7),
published on 2026-12-01 from `c01f0329b9d85d9b4bc93168b7ed4739caf6f638`
(previous: `rs-v0.2.6`, 2026-11-25, `750a3dadccada6f277a9a63532e8c944f66ad65d`).
Publication is separate from controller selection and running-process verification.

Rust **0.2.1** (`rs-v0.2.1`) was switched into production on macmini on
2026-10-17. The HTTP contract, token/domain/sender policy, environment and
secrets interfaces remain compatible with the Python service; MIME is
compared semantically, not byte for byte. The Python 0.1.0 implementation
remains available as the rollback path for at least 30 days after cutover
(until at least 2026-11-16 15:51:36 UTC).

The cutover and rollback checks passed on 2026-10-17. A review on
2026-10-19, about 40 hours after the final Rust return, found stable
resources, no restarts and no unexplained relay or probe errors. One
controlled Homepage production test traversed Django/Anymail, relay
acceptance, Postfix delivery and IMAP exactly once. This establishes the
stability and application transport path; it was not natural user traffic.

**The technical stability, application transport and DKIM criteria are
fulfilled and were accepted by the owner on 2026-10-19. S10 is complete.**
Normal, unmodified
`opendkim-testmsg` verified the same original Homepage mail successfully
on 2026-10-19 at 11:28:49 UTC. Earlier key-retrieval failures remain part
of the verification history. No new mail or relay restart was needed.
There is no mandatory seven-day wait. Normal 15-minute monitoring
continues; no review scheduler is configured. See
[`rust/PLAN.md`](rust/PLAN.md#106-soak-and-abort-criteria) for the current
S10 state and follow-up checks, and [`rust/README.md`](rust/README.md) for
Rust build and release instructions.

Ordinary deployment starts in `ops-control` with
`just deploy-one mailgun_relay` (`mailgun-relay` is an alias), which runs the
pyinfra deployment in `ops_deploy.services.mailgun_relay`. The host inventory
selects the implementation and Rust release/checksum. The Ansible playbook was
deleted from ops-control in November 2026, and ops-library, which held the
original Ansible roles, is archived; there is no Ansible deployment path any
more. The operator runbook
is `ops-control/docs/MAILGUN_RELAY_RUST.md`.

When pyinfra is selected, the existing macmini installation uses
`python_deploy="preserve"`: its Python source, interpreter, venv, dependencies
and trust configuration stay in place, including beyond the minimum retention
deadline above until explicit retirement. There is no automatic removal or
source/runtime refresh. A Python implementation rollback sets
`mailgun_relay_impl: python` in the ops-control host inventory and runs
`just deploy-one mailgun_relay`; it uses that retained installation even when
the pinned Rust candidate is unavailable. Explicit fresh-host Python
installation/update remains a controller choice.
Existing Django projects keep their Anymail backend and scoped relay tokens.

See [`CHANGELOG.md`](./CHANGELOG.md) for changes and the earlier per-app
migration and rollback evidence.

## Quickstart (Python development)

```bash
uv sync --frozen
uv run --frozen python scripts/audit_python.py
uv run pytest -q
uv run ruff check .
uv run ruff format --check .
uv run mypy
```

GitHub Actions (`.github/workflows/ci.yml`) runs the same checks when started
manually (`workflow_dispatch`; it does not run on push or pull request) on Python 3.14.10 and 3.15.2, with mypy targeting each minor
version. It needs no secrets. For the newer local type check, run
`uv run --frozen --python 3.15.2 mypy --python-version 3.15` (the default mypy
configuration targets 3.14).
CI explicitly installs the canonical Python in the Rust and parity jobs, too;
it does not rely on the pinned uv release's embedded interpreter downloads.
The shared Rust fixture oracle uses **CPython 3.14.10** for committed writes;
consumer checks regenerate observations in memory on both interpreters and
compare the semantic contract, including explicit version-specific outcomes.
Use `uv run --frozen --python 3.14.10 python rust/fixtures/generate.py` to rewrite
fixtures, and `uv run --frozen --python 3.15.2 python rust/fixtures/generate.py --check`
to check the newer consumer. Other interpreter versions cannot rewrite the corpus.
A patch update that changes observations still fails the drift guard and needs
an inspected fixture/contract update. See [the fixture contract](rust/README.md#fixtures).

Python rollback transport tests use only synthetic inputs and local SMTP peers.
`tests/test_python_smtp_wire.py` drives HTTP BCC forms through MIME construction
and the real Python submitter, checking RCPT envelopes independently from DATA.
It also exercises real STARTTLS handshakes with a throwaway CA and matching,
wrong-host and untrusted certificates, plus a peer omitting STARTTLS. These tests
reuse the parity server and require `openssl` on PATH; no SMTP account or host
trust-store changes are needed. Failed TLS sends no AUTH, MAIL or DATA.
The AUTH regression injects rejection at login and checks the complete call order.
Admitted form interpretation, upload reads, address validation and MIME assembly
run in the same bounded AnyIO worker pool as SMTP. Cancellation holds admission
and form ownership until the active worker and form cleanup finish, while health
remains responsive. Cancellation before submission does not start SMTP. The
request closes each parsed attachment spool once in shielded form cleanup
after its active worker finishes. If Uvicorn cancels the request task during
cleanup, the request waits for every upload close attempt before propagating
the cancellation. Cancellation cannot resubmit the message.
These checks cover the retained Python source, not a deployed rollback runtime.

Python entrypoint contracts are covered without starting a server:
`uv run --frozen pytest -q tests/test_entrypoint.py tests/test_logging.py`.
The entrypoint selects `mailgun_relay.app:create_app` in Uvicorn factory mode,
normalizes the log level, and disables Uvicorn access logs to avoid raw request
metadata outside the structured logging policy. A noninteger bind port fails
before Uvicorn is invoked.

For a local Python rollback smoke run, generate synthetic secrets with the
existing parity helper and bind to loopback (stop with Ctrl-C):

```bash
relay_smoke_dir="$(mktemp -d)"
uv run --frozen python rust/parity/run_parity.py --write-secrets "$relay_smoke_dir/secrets.yml"
MAILGUN_RELAY_BIND_HOST=127.0.0.1 MAILGUN_RELAY_BIND_PORT=8085 \
MAILGUN_RELAY_SMTP_HOST=localhost MAILGUN_RELAY_SMTP_PORT=2525 \
MAILGUN_RELAY_SECRETS_PATH="$relay_smoke_dir/secrets.yml" \
uv run --frozen python -m mailgun_relay
# In another terminal:
curl --fail http://127.0.0.1:8085/health
```

The health probe opens no SMTP session. This checks the local checkout, not the
retained runtime on a deployed host.

The Python audit exports the frozen
`uv.lock` runtime and development groups, excluding the project itself, and
runs `pip-audit==2.9.0` against those exact pins with dependency resolution and
package installation disabled. Only the top-level auditor version is pinned;
its isolated tool dependencies are resolved by `uvx` independently of `uv.lock`.
Strict dependency collection, export failures, auditor failures and known
vulnerabilities fail the check. The audit queries public PyPI advisory data
and evaluates platform markers for the current interpreter/platform (Linux and
Python 3.14/3.15 in CI); it does not audit separately installed tools or retained
host environments. Rust keeps its separate `cargo deny --locked check` gate.

The Python lockfile constrains email-validator's dnspython dependency to 2.9.0
or newer for [CVE-2026-114605](https://github.com/rthalley/dnspython/security/advisories/GHSA-45c3-73f7-pv4m).
Sender and recipient validation disable DNS deliverability checks; the affected
DNS wire parser is not used by those paths. The floor still protects Python
runtime consumers when their environment is refreshed. The Rust implementation
and any already retained Python installation are unaffected by this source change.

The service starts with `uv run python -m mailgun_relay` and reads runtime
config from environment variables prefixed `MAILGUN_RELAY_` (see
`src/mailgun_relay/config.py::Settings`). Python startup rejects ports outside 1–65535 and SMTP timeouts that are not
finite or outside `(0, 1e9]` seconds. Body and recipient limits must be positive;
attachment count/size and header length limits must be nonnegative. Zero
attachments disables uploads; a zero attachment byte limit permits only empty
files, and a zero header length permits only empty subject/header values.
Python rollback uses `MAILGUN_RELAY_SMTP_SESSION_TIMEOUT_S` (default 120 s,
with the same finite `(0, 1e9]` validation) for the complete SMTP outcome,
including TCP attempts, banner, TLS, AUTH and recipients/DATA.
`MAILGUN_RELAY_SMTP_TIMEOUT_S` also caps SMTP DNS resolution and all TCP attempts
together. Python tries distinct addresses in resolver order, dividing the
remaining budget among untried addresses. STARTTLS verifies the configured
SMTP hostname. QUIT gets a separate
`min(SMTP_TIMEOUT_S, 5 seconds)` budget. A complete final DATA 250 reply
preserves acceptance even if the session deadline passes before the result
returns. After DATA 354, a missing or malformed final reply returns HTTP 503
with instructions to verify delivery before retrying. A transport failure before
DATA 354 remains temporary. The service never automatically replays a send.
A complete SMTP rejection whose failure surfaces after the session timer fired
is still reported as temporary (HTTP 503); a retry normally gets the same rejection.
Socket shutdown cannot interrupt Python's libc DNS calls; their elapsed time
is charged, late results are refused and admission stays occupied until they
return. See [the deadline contract](docs/security.md#rust-acquisition-deadlines).
Rust retains its separately documented parser bounds.
Token policy and SMTP credentials
load from the YAML file at `MAILGUN_RELAY_SECRETS_PATH`.

## Authentication admission

Both runtimes cap Basic credentials at 4,096 decoded UTF-8 bytes, 5,464 Base64
bytes and 5,470 total Authorization wire bytes, including scheme and whitespace.
Excess returns the normal 401 before decoding/hashing. Python malformed-decoder
errors retain no credential-bearing cause/context. See the
[authentication contract](docs/api-compatibility.md#authentication).

## Form and upload admission

At field admission, unknown and unsupported keys return fixed `unknown field` / `unsupported field`
400 messages without reflecting caller-supplied names, including large or
control-bearing names. Earlier multipart parser limits retain their fixed
`malformed form` refusal. These refusals never submit SMTP.

Both implementations reject duplicate inline Content-IDs with HTTP 400 before
SMTP. HTTP inline IDs come from filenames. The Python MIME helper accepts
explicit IDs as `id` or `<id>` and rejects unpaired brackets. IDs are compared
exactly after normalization. Ordinary attachments may share filenames. Upload
filenames and raw content types (including parameters, after empty-value
defaults) must each fit `MAX_HEADER_VALUE_LENGTH` Unicode code points,
inclusive. Oversize metadata returns a fixed, value-free 400 before MIME
assembly. Unicode filenames within the limit remain supported. Rust stops
counting each metadata field as soon as it exceeds the character limit.

`from` must occur exactly once. `subject`, `text`, `html` and `amp-html` may each
occur at most once, even for identical or empty values. Every `h:*` name is unique
case-insensitively, including extension headers such as `X-Tag`; duplicates return
400 at form admission. Repeated `to`, `cc`, `bcc`, `attachment` and `inline` fields
remain supported subject to existing limits and inline-ID uniqueness.

Both runtimes cap custom header names at 76 ASCII bytes excluding `h:`.
Longer names return HTTP 400 before MIME assembly or SMTP.
The duplicate check runs before this limit and before name policy, so a
repeated denied, non-ASCII or over-long name returns `duplicate custom header`
in both runtimes.

Uploaded leaf media types in both runtimes use two ASCII RFC 7230 tokens of
1–127 characters each. Parameters are stripped; malformed types and container
`multipart/*` or `message/*` types become `application/octet-stream`, preserving
the filename and bytes. The raw metadata length limit applies before stripping.

## Intended Flow

```text
Django app using django-anymail
  -> POST https://mailgun.home.xn--wersdrfer-47a.de/v3/{domain}/messages
  -> mailgun-relay validates token, domain, and sender policy
  -> authenticated SMTP submission to smtp.home.xn--wersdrfer-47a.de:587
  -> existing self-hosted mail stack
  -> recipient mail system
```

The existing mail stack remains responsible for SMTP delivery, DKIM signing, SPF/DMARC alignment, queueing, and downstream relay behavior. This service is the HTTP compatibility boundary for trusted applications.

## Observability

The service writes one JSON object per line to stdout. Under systemd that is
journald, so `journalctl -u mailgun-relay -f` is the live view.

- `event=startup` — one record per process start, with the effective
  configuration: version, bind address, public host, SMTP host/port/STARTTLS,
  whether a custom CA bundle is in use, the SMTP concurrency cap, log level,
  the configured token *labels*, the body/recipient caps, and
  `fail_on_partial_refusal`. Raising `MAILGUN_RELAY_LOG_LEVEL`
  above `INFO` quietens ordinary request records but never this one.
- `event=request` — one record per `POST /v3/{domain}/messages`, with
  `request_id`, `token_label`, `path_domain`, `from`, `recipient_count`,
  `refused_count`, `message_id`, `result`, `status_code`, `error_class`,
  `duration_ms`.
  Requests ending in HTTP 5xx (including internal errors) log at `ERROR`;
  other outcomes log at `INFO`. Thus `WARNING` keeps failure records visible
  while suppressing normal traffic. The request record is still emitted once.
  Both relays log `smtp_outcome_unknown` when transfer has started after
  DATA 354 and a transport failure, timeout or unparsable reply prevents a final
  reply code.
  Include this result alongside `smtp_temporary` in SMTP failure filters.
- `event=recipients_refused` — a `WARNING` emitted when the SMTP server
  accepted the message for some recipients and refused others. It carries the
  same `request_id`/`message_id` as the request record, `refused_count`, and a
  `refused` list of `{domain, code}` pairs. Local parts and the SMTP reply text
  are never logged. See `docs/api-compatibility.md` for the HTTP behaviour.

- `event=smtp_cleanup_failed` — a `WARNING` with only the exception class when
  QUIT setup, QUIT or close fails operationally. A failed QUIT timer start
  skips QUIT and still closes the owned socket. The send result is preserved.
  Python supervisor/control-flow exceptions propagate after owned socket
  cleanup, including interrupts, process exit and asyncio cancellation.
  An interrupted timer join still releases the deadline's duplicate socket.
- `event=upload_cleanup_failed` — a Python rollback `WARNING` with only the
  exception class (at most 80 characters) when an upload close fails. Remaining
  uploads still get a close attempt under the cancellation shield; the HTTP
  result is preserved.

Python request, partial-refusal and cleanup records are best effort: a failing
logging sink cannot change delivery outcomes. The fallback attempts only the
fixed line `{"event":"diagnostic_logging_failed"}` on stderr, without request
fields or exception details. A failed fallback is ignored. Rust uses a bounded
nonblocking stdout queue (details below). No diagnostic failure retries a send.

Python structured records select their explicit `event` without formatting the
raw message or its arguments; exception/stack objects remain excluded. Records
without an explicit event retain the formatted-message fallback.
Nonfinite numbers in structured fields trigger the fixed stderr fallback so
every emitted record stays valid JSON.

These records contain no token values or hashes, the `Authorization` header,
SMTP credentials, message bodies, or attachment content.

A relay nobody has asked to send anything logs nothing between restarts — that
is normal, not a fault. A received `startup` record confirms startup logging
reached the sink. Log records are flushed per record, so `PYTHONUNBUFFERED`
is not needed; if recent records are present but older history is gone, the
cause is journald retention on the host, not the service.

`GET /health` returns `{"status":"ok"}`, touches no SMTP, and writes no log
line. It deliberately omits the service version: the ingress router has no path
restriction, so the endpoint is reachable by unauthenticated callers.

## Boundaries

In scope:

- Mailgun-like `POST /v3/{domain}/messages` for Anymail sends.
- Basic auth with username `api` and a service-issued token as password.
- Strict token, sender domain, and `from` address validation so the service cannot become an open relay.
- MIME construction from accepted form fields, including selected `h:*` headers and attachments.
- Authenticated SMTP submission to the existing home mail backend.

Out of scope:

- `POST /v3/{domain}/messages.mime` (raw MIME submission) — verified unused by current Anymail callers.
- Mailgun domains API, events API, webhooks, tracking, templates, suppressions, inbound routing, analytics, message search, or account management.
- Deployment implementation, inventory, secrets, DNS, TLS, or Django app settings changes in this repository. Reusable pyinfra deployment lives in `ops_deploy.services.mailgun_relay`, and `ops-control` owns the controller adapter, inventory and secrets.
- Adding new sender domains to the live mail stack.

## Alternatives Considered

Postal is the closest open source alternative if this service grows into a
self-hosted ESP with queues, delivery logs, webhooks, suppressions, and domain
management. It is not used for the current MVP because the requirement is a
narrow Mailgun send API compatibility shim for existing django-anymail Mailgun
callers, backed by the existing SMTP stack. Revisit Postal if requirements
expand beyond simple trusted transactional sends.

## Documentation

- [Backlog](docs/backlog.md) defines phased, actionable work with acceptance criteria.
- [Implementation Plan](docs/implementation-plan.md) orders the work from empty repo to production rollout.
- [Architecture](docs/architecture.md) describes data flow, trust boundaries, validation, SMTP submission, and failure handling.
- [API Compatibility](docs/api-compatibility.md) documents the planned Mailgun/Anymail subset and unsupported features.
- [Ops Integration](docs/ops-integration.md) describes the `ops-deploy` and `ops-control` integration, rollback and ingress reachability.
- [Security](docs/security.md) is the threat model (each risk mapped to its enforcing code and tests) and the token/SMTP credential rotation and revocation runbook.
- [Rust port](rust/README.md) is the re-implementation as a small binary that has served production since 2026-10-17; the Python service is its retained rollback. [`rust/PLAN.md`](rust/PLAN.md) is its contract.

## Upstream References

Future implementers must verify behavior against current upstream docs before coding:

- Anymail Mailgun docs: https://anymail.dev/en/stable/esps/mailgun/
- Mailgun Messages API docs: https://documentation.mailgun.com/docs/mailgun/api-reference/send/mailgun/messages
- FastAPI file upload docs, if FastAPI is used: https://fastapi.tiangolo.com/tutorial/request-files/

## Secret file identity and bounds

Both runtimes open secrets once with nonblocking and no-follow flags, validate
that descriptor is a regular file with mode 0640 or stricter, and read at most
1 MiB (1,048,576 bytes). Oversize/invalid UTF-8 documents fail startup with
value-free errors. A final-component symlink is refused; operator-controlled
parent directories may contain symlinks. Path replacement after open cannot
substitute unchecked file bytes. This interface targets the supported POSIX
relay environments; it performs no real secret or host access in tests.
On Python rollback, a descriptor close failure preserves any earlier file
permission or read error. A close failure on its own stops startup with a
fixed diagnostic that includes only the errno.

Each token digest must be unique after trimming and lowercase normalization,
even across labels with different scopes. Use one credential per policy identity;
rotation must use a new digest. Duplicate digests fail startup with positional, value-free diagnostics;
this check never prints a digest. This intentionally rejects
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

Labels are public metadata: both loaders reject a label equal to the loaded
SMTP password or any loaded token digest, including another policy's digest.
Digest comparisons trim whitespace and ignore case. Rejection happens before
startup/access logging or secrets Debug output, with only the token position
in the error. Ordinary labels and aliases remain supported. This is an equality
guard, not detection of embedded secrets; operators must keep labels nonsecret.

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

Rust parsing runs in the bounded blocking pool while retaining admission.
Rust stdout has a dedicated writer thread with a 256-record queue and 64 KiB
cap on JSON encoding, including the trailing newline. Oversized records drop
during encoding, and queue saturation drops the newest record. Shutdown drains
for at most one second after requests finish, so a stalled sink may lose records,
including startup. The relay attempts to report an unconfirmed log drain when
the deadline expires or the writer exits unexpectedly, with a distinct
diagnostic for each. The relay attempts any final service error before the log
summary. Both share a 100 ms stderr reporting budget. Health and delivery never
wait for stdout. See [architecture](docs/architecture.md) for ownership and
drain details.

## Multipart completion

Both runtimes require the multipart parser to reach the complete closing
boundary before accepting a send request. Truncation within the applicable
limits returns HTTP 400 with `{"message":"malformed form"}`, without SMTP
submission. Python closes all already-spooled uploads, including an unfinished
last upload. Complete multipart bodies with epilogues remain supported. HTTP
Content-Length completeness alone does not establish MIME completeness.

## HTTP singleton headers

`Authorization` and `Content-Type` may each occur at most once on a send
request. Both runtimes reject repeated fields with HTTP 400 and
`{"message":"duplicate singleton HTTP header"}` before authentication, body
reads or SMTP admission. Header names are compared case-insensitively; identical
repeated values are also refused. Single-header Anymail requests remain supported.
