# Ops Integration Plan

This repo defines the service contract and runtime expectations. Deployment implementation lives in the ops repositories:

- `ops-deploy`: public typed pyinfra relay and ingress implementation, `ops_deploy.services.mailgun_relay`, documented in `ops-deploy/docs/services/mailgun_relay.md`.
- `ops-control`: private pyinfra adapter, inventory, host configuration and SOPS secrets. `secrets/prod/mailgun-relay.yml` and the macmini host inventory provide the token policy and the implementation pins.

History: the relay was first deployed with the Ansible roles `mailgun_relay_deploy` and `mailgun_relay_ingress_deploy` from `ops-library` and an `ops-control` playbook. pyinfra took over on 2026-10-27, ops-control deleted the Ansible playbook in November 2026 (`49e0853`), and `ops-library` is archived and no longer deployed. Older entries in `CHANGELOG.md` and `rust/PLAN.md` that cite the roles describe that history.

## Ordinary Deployment and Python Retention

Run from the selected `ops-control` workspace:

```bash
just deploy-one mailgun_relay
# Equivalent alias: just deploy-one mailgun-relay
```

There is no application-local deploy wrapper. The dispatcher runs the
pyinfra adapter; there is no Ansible path any more. The host inventory remains
the authority for `mailgun_relay_impl` and the Rust version/archive checksum;
this application repository does not choose or upgrade the deployed
implementation.

Rollback to Python: set `mailgun_relay_impl: python` in the macmini host
inventory of `ops-control` and run `just deploy-one mailgun_relay`. That works
even when the pinned Rust release is broken; with `python`, Rust install and
validation failures are only warnings.

The existing macmini pyinfra adapter selects `python_deploy="preserve"`. It
retains Python source, interpreter, venv, dependencies and trust configuration
through at least 2026-11-16 15:51:36 UTC and beyond until explicit retirement,
with no automatic expiry or refresh. Changing inventory to Python and using
the same dispatcher starts the preserved rollback installation independently
of a failed Rust release. A bad shared environment/policy still needs correction
and redeployment; changing implementations alone cannot repair it.

Public pyinfra supports explicit fresh-host Python installation/update via
`rsync` or `git`; the macmini adapter does not select either. The deployment
and rollback steps in `rust/PLAN.md` §11 describe the original Ansible path,
including its per-deploy venv build, and are history; the pyinfra
preservation contract above governs the installation today. Operator details
and deployment receipts belong in
`ops-control/docs/MAILGUN_RELAY_RUST.md`, and the typed public API is documented
in the [ops-deploy repository](https://github.com/ephes/ops-deploy).

## Existing Mail Stack Context

The current backend mail deployment runs on `macmini` and includes Postfix, Dovecot, PostgreSQL, and OpenDKIM. It exposes authenticated client submission on ports 587 and 465 and signs outbound mail.

The current edge relay accepts inbound mail for configured domains and relays to the backend at `smtp.home.xn--wersdrfer-47a.de`.

Known backend-hosted domains from current playbooks:

- `xn--wersdrfer-47a.de`
- `wersdoerfer.de`
- `wersdoerfer.com`
- `opaq.de`

The service should not assume every hosted domain is valid for every application token.

## Public Endpoint

Hostname:

```text
mailgun.home.xn--wersdrfer-47a.de
```

API base URL for Django Anymail:

```text
https://mailgun.home.xn--wersdrfer-47a.de/v3
```

Docs and configs should use the punycode domain.

## SMTP Submission Target

Target:

```text
smtp.home.xn--wersdrfer-47a.de:587
```

Behavior:

- STARTTLS required, with full certificate **and hostname verification** (it
  cannot be disabled). If the backend presents a certificate from a private CA,
  set `MAILGUN_RELAY_SMTP_CA_FILE` to the CA bundle path so verification
  succeeds; do not work around it by disabling STARTTLS.
- Authenticated SMTP submission. The service refuses to send credentials over a
  non-TLS connection, so leaving `smtp_starttls` off with credentials set fails
  closed instead of leaking them.
- Dedicated SMTP credentials for this service, not a personal mailbox password if avoidable.
- Sender permissions should be as narrow as the backend supports.
- Backend sender/login binding must be verified. If enforced, the service's SMTP envelope sender must be allowed for the relay login, or ops must add an explicit backend-side allowance.
- The default plan is to use a relay-controlled mailbox as SMTP envelope sender while preserving the validated application `From:` header.
- Ops must provision a dedicated PostfixAdmin mailbox or equivalent SMTP identity for the relay service account and document its envelope sender address and bounce destination.

The backend mail role documents client submission on port 587/465 and DKIM signing in the backend. The adapter should rely on that path rather than trying to sign mail itself.

## `ops-deploy` Service Shape

`ops_deploy.services.mailgun_relay` (`MailgunRelayConfig` and
`deploy_mailgun_relay`) deploys the relay and, optionally, its Traefik
dynamic config. It ported the former `ops-library` roles one to one.

Responsibilities:

- Keep the retained Python installation (`python_deploy="preserve"`) or
  install it explicitly (`rsync`, `git`); install a pinned, checksummed Rust
  release and select it with the `impl.conf` drop-in.
- Create the service user and directories.
- Install the systemd unit.
- Render the non-secret environment file and the policy/secrets file.
- Run the health check after a deploy.
- Render the Traefik router, including the optional source-address
  restriction (`ingress_allowed_ip_ranges`).

Key settings with their defaults (full list in
`ops-deploy/docs/services/mailgun_relay.md`):

```python
public_host = "mailgun.home.xn--wersdrfer-47a.de"
bind_host = "127.0.0.1"
bind_port = 8085
smtp_host = "smtp.home.xn--wersdrfer-47a.de"
smtp_port = 587
smtp_starttls = True
env_dir = "/etc/mailgun-relay"  # mailgun-relay.env and secrets.yml
impl = "python"                 # the controller pins "rust" and a release
ingress_enabled = False
ingress_allowed_ip_ranges = None  # None: host-only router rule
# Optional: CA bundle for a private-CA SMTP backend. None = system trust store.
smtp_ca_file = None
```

The secrets file must be `0640` or stricter (ops-deploy renders
`0640 root:mailgun-relay`). The service refuses to start if the file is
world-accessible or group-writable.

The loopback bind assumes a local reverse proxy (Traefik) terminates TLS and
forwards to the service. Binding to a non-loopback interface requires an
explicit ops decision with firewall and TLS implications documented.

## `ops-control` Adapter and Secrets Shape

Responsibilities (the private pyinfra adapter
`pyinfra_support/mailgun_relay.py` and the macmini host inventory):

- Select target host.
- Provide hostname and reverse proxy/TLS settings.
- Provide token policies and SMTP credentials via SOPS.
- Configure allowed sender domains per application.
- Provide the allowed source networks of the ingress router.
- Deploy and verify the service using the ops workflow.

SOPS-backed secret shape (matches `ops-control/secrets/prod/mailgun-relay.yml`
and what the pyinfra adapter consumes — top-level keys, no
outer `mailgun_relay:` wrapper):

```yaml
smtp_username: "mailgun-relay@xn--wersdrfer-47a.de"
smtp_password: "REDACTED"
envelope_sender: "mailgun-relay@xn--wersdrfer-47a.de"
tokens:
  - label: "homepage-production"
    token_sha256: "REDACTED"  # lowercase hex sha256(raw_token); 64 chars
    mailgun_domains:
      - "mg.wersdoerfer.de"
    allowed_from_domains:
      - "wersdoerfer.de"
    allowed_from_addresses:
      - "jochen-homepage@wersdoerfer.de"
```

`jochen-homepage@wersdoerfer.de` is a real, deliverable address, not a
placeholder: the home mail backend runs Postfix and Dovecot with
`recipient_delimiter = -`, so `jochen-<tag>@wersdoerfer.de` is a tagged form of
the `jochen@` mailbox and the tag records which application sent the message.
The delimiter is `-`, not the `+` most providers use.

This example is structural only. Do not commit real tokens, SMTP passwords,
private keys, or decrypted secret output. The raw token is never stored on
the relay host — only its `token_sha256` lives in SOPS; the raw value goes
into the consuming Django app's SOPS file as `django_mailgun_api_key`.

## DNS, TLS and Reachability

- DNS: `mailgun.home.xn--wersdrfer-47a.de` resolves publicly through the
  `home` namespace; the application servers resolve it over tailnet split DNS.
- TLS: Traefik on macmini terminates TLS with a public certificate and
  forwards to the loopback-bound service.
- Reachability (decided and live since 2026-12-09): the name is public, but
  both Traefik routers admit only the sender networks: the home network, the
  tailnet and the fixed addresses of the application servers. Every other
  source gets `404` over HTTPS. The concrete networks are private
  configuration in `ops-control` and are not listed in this public
  repository. The filter is a first layer only; the token, domain and sender
  checks remain the security boundary (`docs/security.md`, trust boundary 1).
  The operator procedure, checks and rollback of the filter are in
  `ops-control/docs/MAILGUN_RELAY_RUST.md`.

No DNS or TLS changes are part of this repository.

## Monitoring Topics

Production monitoring should cover:

- HTTP availability and health endpoint.
- Request latency.
- Successful submissions.
- Auth failures by token label if known, without token values.
- Sender/domain validation failures.
- SMTP connection, auth, timeout, temporary failure, and permanent rejection counts.
- Rate-limit events.
- Process restarts.

Metrics should avoid message body, attachment content, or recipient address cardinality explosion. Logs may include recipient count rather than full recipient lists by default.

## Runbook Topics to Add Later

Operational docs should explain:

- How to deploy and roll back.
- How to check the service status.
- How to inspect logs safely.
- How to test SMTP connectivity from the service host.
- How to send a controlled test message without leaking tokens.
- How to rotate or revoke a token (done: `docs/security.md`, runbook).
- How to rotate SMTP submission credentials (done: `docs/security.md`, runbook).
- How to distinguish adapter errors from backend Postfix queue or relay errors.
- How to temporarily point a Django app back to real Mailgun.

## Deploy Readiness Checklist

Before production migration:

- Service tests, lint, and type checks pass.
- Ops deployment tests and docs are complete.
- SOPS secrets are reviewed and scoped.
- TLS and DNS are in place.
- Health check is wired into deployment.
- Controlled test send succeeds.
- Bad-token, bad-domain, and bad-sender tests fail as expected.
- Rollback path is documented for each migrated Django app.
