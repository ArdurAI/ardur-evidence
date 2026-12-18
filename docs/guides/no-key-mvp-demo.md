# No-Key MVP Demo

Run this from a source checkout when you want to see the core governance loop
without a provider account, API key, Docker, or manual bearer-token setup. It
starts a temporary proxy on loopback, shows one `PERMIT` and one `DENY`, and
verifies the resulting signed attestation with the temporary public key.

This is a local demonstration, not a production launch mode. The driver binds
only to `127.0.0.1`, disables TLS and bearer authentication only for its child
process, and removes its temporary keys, session state, and audit log when it
exits.

## Run it

```bash
./scripts/setup-dev.sh --skip-go
source python/.venv/bin/activate
python scripts/run-no-key-mvp-demo.py
```

For a manual install instead, use Python 3.10 or newer, run
`python -m pip install --upgrade pip`, then `python -m pip install -e python/`.
macOS system Python 3.9 and its bundled pip are too old for the editable install.

Expected output includes:

```text
PASS  read_file returned PERMIT
PASS  delete_file returned DENY
PASS  signed attestation verified with the temporary public key
```

Install and demo duration depends on dependency downloads, host load, and the local environment. Measure it on the intended host before making a first-run timing claim.

## Next no-key paths

- Run [`scripts/run-rwt-phase1-fresh-user.py`](../../scripts/run-rwt-phase1-fresh-user.py)
  for the broader redacted fresh-user evidence bundle.
- Follow the [Claude Code MVP quickstart](claude-code-mvp-quickstart.md) for
  the no-key hook evidence path, or its optional live-Claude section if the
  local `claude` CLI is already authenticated.

The demo proves local proxy decisions and a locally verified signature. It does
not claim provider-side reasoning visibility, subprocess/kernel/network capture,
or production deployment readiness. For the documented production-authenticated
path, use the evaluator guide after its API examples are refreshed.
