# Repository Guidance

## Scope

This repository owns the `mailgun-relay` application code and local project documentation.

Reusable deployment logic belongs in `ops-deploy` (pyinfra); the former `ops-library` Ansible roles are archived. Inventory, the controller adapter and secrets belong in `ops-control`. Do not add deployment automation, SOPS files, private credentials, or live host configuration here unless explicitly requested.

## Documentation

Service behavior, API compatibility, security rules, deployment expectations, or user-facing workflow changes require matching documentation updates in this repo.

Keep docs clear about MVP, production hardening, and non-goals. This service is a Mailgun send API adapter for Anymail, not a general Mailgun replacement.

## Security

Never commit real API tokens, SMTP passwords, private keys, SOPS secrets, or raw production secret output.

The core safety boundary is token, domain, and sender validation. Any implementation change that could allow untrusted relay behavior needs tests and documentation before it is considered complete.

## Form and MIME parity

Keep Python and Rust form admission aligned: reject duplicate body singletons,
case-insensitive duplicate custom headers, duplicate inline IDs, and upload
metadata exceeding the configured header limit. Preserve repeatable recipients
and ordinary attachments. Leaf media-type token admission and opaque fallback
are shared behavior. Update the synthetic fixtures and API/security docs together;
regenerate with canonical Python 3.14.10
(`uv run --frozen --python 3.14.10 python rust/fixtures/generate.py`) and check
the 3.15.2 consumer (same command with `--python 3.15.2` and `--check`). See
`rust/README.md#fixtures`.

## Checks

There is no justfile. Python checks (as in the README quickstart):

```bash
uv run --frozen python scripts/audit_python.py
uv run pytest -q
uv run ruff check .
uv run ruff format --check .
uv run mypy
```

The Rust port in `rust/` has its own gates (run in `rust/`: `cargo fmt --check`, `cargo clippy
--all-targets --locked -- -D warnings`, `cargo test --locked`, `cargo deny --locked check`); see
`rust/README.md`. `.github/workflows/ci.yml` runs both sets, but only on manual
dispatch (`workflow_dispatch`), so run the checks locally.
