# Security Policy

This file is the public reporting policy for Ardur.

## Supported versions

Security fixes go to the default branch (`dev`) and the latest release.
Older releases do not receive backported fixes.

## Reporting a vulnerability

Do not open a public issue for an active vulnerability.

Report security issues privately via one of:

- **Preferred:** [GitHub Security Advisory](https://github.com/ArdurAI/ardur-evidence/security/advisories/new) — creates a private advisory thread that the maintainer will triage.
- **Fallback:** email `gnani.nutakki@gmail.com` if the advisory path is not available or not working for you.

Both channels land in the same inbox; the advisory path is preferred because it carries better history and coordination tooling for the fix.

Include:

- affected version or commit
- reproduction steps
- expected impact
- whether the issue can cause out-of-scope action, forged evidence, or unsafe
  overclaiming

## What to expect

Ardur is maintained by a small team, so these are aims, not guarantees:

- **Acknowledgement:** we aim to acknowledge a report within 7 days.
- **Updates:** we will tell you whether we can reproduce it, and keep you
  informed while a fix is prepared.
- **Coordinated disclosure:** please give us up to 90 days from your report
  before publishing details. We may ask for more time for a complex fix, or
  agree to publish sooner once a fix has shipped.
- **Credit:** with your permission, we credit you in the advisory and the
  changelog.

## Safe harbour

We will not pursue legal action against anyone who researches and reports a
vulnerability in good faith under this policy. Good faith means: you test only
against your own installation or data, avoid privacy violations and service
disruption, do not access or keep other people's data beyond what is needed to
show the problem, and give us reasonable time to fix it before disclosure.

## What counts as a security issue

Examples include:

- out-of-scope tool or resource execution
- delegation scope widening
- forged, replayed, stripped, or tampered receipts
- verifier bypasses that turn missing evidence into false success
- downgrade attacks on governance tiers
- secret leakage through official artifacts or evidence bundles

## Scope reminders

Ardur is a runtime governance and evidence layer. Some gaps are documented
openly in `docs/known-limitations.md`. Those documented boundaries may still be
important product risks even when they are not implementation bugs.

## Security posture

For the actual product security model, see:

- `docs/security-model.md`
- `docs/known-limitations.md`
