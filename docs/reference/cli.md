# `ardur` CLI Reference

The `ardur` console entry point ships with the Python package. After installing
from a source checkout (`./scripts/setup-dev.sh --skip-go`), run `ardur --help`
to see this list at runtime.

The CLI splits into two groups:

- **Protocol path** — `start`, `issue`, `recover-public-key`, `verify`, `evidence correlate`, `telemetry export`, `anchor`, `attest`. Used by builders
  who want to issue Mission Passports and run a governance proxy directly.
- **Personal path** — `hub`, `setup`, `status`, `doctor`, `doctor-claude-code`,
  `uninstall`, `run`, `desktop-observe`, `personal-native-host`,
  `personal-native-manifest`, `profile init`, `protect claude-code`,
  `claude-code-hook`, `claude-code-report`, `gemini-cli-hook`,
  `gemini-cli-fixture`, `gemini-cli-report`, `codex-app-server-event`,
  `codex-app-server-fixture`, `codex-app-server-report`, `posture scan`,
  `posture report`, `preflight tool-server`. Used by the local Ardur Personal
  product shape.

Source: [`python/vibap/cli.py`](../../python/vibap/cli.py).

## Protocol Path

### `ardur start`

Start the local governance proxy HTTP service. Optionally issue a Mission
Passport from a JSON mission file and start a session immediately.

The file's `ttl_s` sets the passport lifetime. If omitted, the issuer uses
`expires_at` minus `issued_at` (or the current time), then falls back to
`max_duration_s` when neither expiry nor TTL is set. A lifetime over 30 days
(2,592,000 seconds) returns `passport_lifetime_exceeded` and exits 1 before
key setup or proxy startup.

```text
ardur start [--host HOST] [--port PORT] [--mission FILE]
            [--keys-dir DIR] [--state-dir DIR] [--log-path FILE]
            [--spiffe-endpoint-socket SOCKET]
            [--biscuit-peer-trust-bundle FILE]
            [--biscuit-peer-trust-domain DOMAIN]
            [--biscuit-issuer-public-key FILE]
            [--biscuit-svid-audience AUDIENCE]
            [--api-token TOKEN] [--require-auth | --no-require-auth]
            [--tls-cert FILE] [--tls-key FILE] [--no-tls]
```

Defaults: bind `127.0.0.1:8080`. Auth required by default. When auth is
required and `--api-token` is omitted, Ardur generates a random bearer token
at startup.

`--spiffe-endpoint-socket` (or `SPIFFE_ENDPOINT_SOCKET`) enables startup
X.509-SVID acquisition. It is off when neither setting is present; the shipped
Compose deployment configures `unix:///run/spire/sockets/agent.sock`. A
configured socket that is missing, inaccessible, or cannot attest the workload
fails closed with `spiffe_svid_fetch_failed` before the server starts. The
fetched SVID bundle, including private-key bytes, is retained in memory and is
not written to the configured state, key, or log paths.

Inbound Biscuit peer JWT-SVID verification is also off by default. Enable it
with a paired `--biscuit-peer-trust-bundle` and
`--biscuit-issuer-public-key`; the equivalent environment variables are
`ARDUR_BISCUIT_PEER_TRUST_BUNDLE` and
`ARDUR_BISCUIT_ISSUER_PUBLIC_KEY`. A raw SPIRE JWKS additionally needs
`--biscuit-peer-trust-domain` or `ARDUR_BISCUIT_PEER_TRUST_DOMAIN`; a wrapped
Ardur bundle already carries its domain. The expected audience comes from
`--biscuit-svid-audience` or `ARDUR_BISCUIT_SVID_AUDIENCE` and defaults to
`ardur-proxy`. Partial, malformed, empty-audience, or X.509-only configuration
fails startup with `biscuit_peer_verification_config_invalid`. See
[SPIFFE Workload Identity (S0–S2)](spiffe-workload-identity.md) for accepted
bundle shapes and the assurance boundary.

Empty or whitespace-only directory path arguments (`--keys-dir`, `--state-dir`,
`--log-path`, `--tls-cert`, `--tls-key`) fail closed before port, host, TLS,
key, state, audit-log, session, or proxy startup work begins. They exit
non-zero and write parseable stdout JSON with `ok: false`, stable
`condition`/`error`/`error_code` values of `path_arg_invalid`, a message, a
detail, and placeholder-only `next_steps` such as
`ardur <command> --keys-dir <keys-dir>` and
`ardur <command> --keys-dir .`. The failure path keeps stderr empty, emits no
traceback, does not echo raw local paths or secrets, and leaves no key, state,
log, or session artifacts behind. An explicit `--keys-dir .` (current working
directory) is still accepted.

`--mission` on `ardur start` is a mission JSON file path, not a directory. An
empty or whitespace-only `--mission` value on `start` returns
`start_mission_path_invalid` (not `path_arg_invalid`) with placeholder-only
`next_steps` pointing at `ardur start --mission <mission.json> ...`; it never
suggests `--mission .` because that would fail with an `IsADirectoryError`.
The failure path keeps stderr empty, emits no traceback, does not echo raw
local paths or secrets, and leaves no key, state, log, or session artifacts
behind.

TLS setup is local loopback proxy configuration. By default Ardur can create
local self-signed TLS material; `--tls-cert` and `--tls-key` select explicit
certificate and private-key PEM files, and `--no-tls` disables TLS only for
plain-HTTP loopback development. This is not a production TLS, release, or
hosted-website visibility claim.

Newly generated material uses a DNS SAN for a DNS bind name and an IP SAN for
a concrete IPv4 or IPv6 bind address. Because an unspecified wildcard bind
such as `0.0.0.0` or `::` is not a client-verifiable identity, newly generated
local material uses `localhost` in that case. Supply an explicit certificate
and key whose SAN matches the client-facing identity for any non-loopback
deployment.

Invalid explicit TLS material fails closed before keys, state files, audit logs,
sessions, or the proxy startup path are created. If either `--tls-cert` or
`--tls-key` is provided, both values must point to existing files unless TLS is
disabled for loopback development with `--no-tls`. Missing paths, one-sided
cert/key inputs, or directory inputs exit non-zero and write parseable stdout
JSON with `ok: false`, stable `condition`/`error`/`error_code` values of
`start_tls_material_invalid`, a message, a detail, and placeholder-only
`next_steps`. The failure path keeps stderr empty, emits no traceback, does not
echo raw local paths, JWTs, private keys, or certificate material, and leaves no
key, state, log, or session artifacts behind.

Invalid `--port` values outside the TCP range `0..65535` fail closed before
keys, state files, audit logs, sessions, or the proxy startup path are created.
They exit non-zero and write parseable stdout JSON with `ok: false`, stable
`condition`/`error`/`error_code` values of `start_port_invalid`, a message, a
detail, and placeholder-only `next_steps`. The failure path keeps stderr empty,
emits no traceback, does not echo raw local paths or secrets, and leaves no
key, state, log, or session artifacts behind. Valid `--port 0` remains the
ephemeral-port path, where the operating system chooses an available local port;
it is not a standalone server-readiness claim.

If the configured `--port` is valid but already occupied by another process at
bind time, the command exits non-zero and writes parseable stdout JSON with
`ok: false`, stable `condition`/`error`/`error_code` values of
`start_port_in_use`, a message, a detail, and placeholder-only `next_steps`.
The failure path keeps stderr empty, emits no traceback, does not echo raw local
paths, and leaves no key, state, log, or session artifacts behind. Valid
`--port 0` avoids this condition by letting the operating system choose an
available local port.

Invalid `--host` values fail closed after port range validation and before TLS,
key, state, audit log, session, or proxy startup work begins. Host values must
be plain bindable host names or IP addresses; empty or whitespace-only values,
URL-shaped values, values with schemes, ports, paths, queries, fragments, or
hosts that cannot be bound locally return parseable stdout JSON with `ok: false`
and stable `condition`/`error`/`error_code` values of `start_host_invalid`. The
failure path keeps stderr empty, emits no traceback, does not echo raw local
paths, malformed URLs, socket errors, or secrets, and leaves no key, state, log,
or session artifacts behind. If `--port` and `--host` are both invalid, the
existing `start_port_invalid` contract remains the first failure.

State directory security: `--state-dir` is local secret state. Persisted
sessions and passport state can contain bearer credentials, including parent
`passport_token` values and delegated child replay tokens. The proxy creates or
hardens the state and `sessions/` directories to `0700` and writes JSON state
files as `0600`; do not point this option at a shared or world-readable
location.

Mission-file input failures fail closed after port, host, and TLS material
validation but before key, state, audit log, session, or proxy startup work
begins. A missing mission file returns `start_mission_file_missing`; malformed
JSON or invalid UTF-8 JSON returns `start_mission_file_malformed_json`;
unreadable files return `start_mission_file_unreadable`; and directories or
mission JSON that does not match the schema return `start_mission_file_invalid`.
These failures exit non-zero and write stdout JSON with `ok: false`, stable
`condition`/`error`/`error_code` values, a message, a detail, and
placeholder-only `next_steps`. The failure path keeps stderr empty, emits no
traceback, does not echo raw local paths or file contents, and leaves no key,
state, log, or session artifacts behind. Valid mission-file session-start
behavior remains unchanged.

Invalid start write targets fail closed after port, host, TLS material, and
mission-file validation but before key generation, state initialization, audit
log creation, session creation, or proxy startup. An existing non-directory
`--state-dir` returns `state_dir_not_directory`; an existing non-file
`--log-path` returns `log_path_not_file`. These failures keep stdout parseable
as JSON with `ok: false`, stable `condition`/`error`/`error_code` values, and
placeholder-only `next_steps`, keep stderr empty, emit no traceback, do not echo
raw local paths or secrets, and leave no Mission Passport signing keys, state,
log, or session artifacts behind.

A whitespace-only `--api-token` fails closed after port, host, TLS material,
mission-file, and write-target validation but before key generation, state
initialization, audit log creation, session creation, or proxy startup. The
token is trimmed internally; a whitespace-only value is truthy before trimming
but resolves to an empty bearer after, so it is rejected explicitly rather than
silently enabling auth-on with an empty token. The failure exits non-zero and
writes parseable stdout JSON with `ok: false`, stable
`condition`/`error`/`error_code` values of `start_api_token_invalid`, a
message, a detail, and placeholder-only `next_steps` such as
`ardur start --api-token <api-token>` (supply an explicit token) and
`ardur start` (omit `--api-token` so Ardur generates a random one). The failure
path keeps stderr empty, emits no traceback, does not echo raw tokens or local
paths, and leaves no key, state, log, or session artifacts behind. An unset
`--api-token` (omitted) and an empty-string `--api-token ""` remain valid: in
both cases Ardur generates a random bearer token at startup when auth is
required.

### `ardur kill-switch`

Activate or deactivate the emergency kill switch on a running governance proxy.

```text
ardur kill-switch [--deactivate] [--proxy-url URL] [--api-token TOKEN]
```

A whitespace-only `--api-token` fails closed after `--proxy-url` validation
but before any network call. The token is sent verbatim as the bearer token
for the loopback governance proxy admin endpoint; a whitespace-only value is
truthy in the `args.api_token or os.environ.get("ARDUR_API_TOKEN", "")` chain
and therefore shadows any configured `ARDUR_API_TOKEN`, but it resolves to an
empty bearer after the proxy strips whitespace, yielding a confusing
401/`Connection refused` instead of a clear rejection. It is therefore
rejected explicitly before the network call. The failure exits non-zero and
writes parseable stdout JSON with `ok: false`, stable
`condition`/`error`/`error_code` values of `kill_switch_api_token_invalid`, a
message, a detail, and placeholder-only `next_steps` such as
`ardur kill-switch --proxy-url <proxy-url> --api-token <api-token>` (supply an
explicit token) and `ARDUR_API_TOKEN=<api-token> ardur kill-switch` (omit
`--api-token` so Ardur reads the environment). The failure path keeps stderr
empty, emits no traceback, and does not echo raw tokens or local paths. An
unset `--api-token` (omitted) and an empty-string `--api-token ""` remain
valid: in both cases Ardur falls through to `ARDUR_API_TOKEN`.

If the local proxy cannot be reached, TLS/scheme setup looks wrong, or the
proxy rejects the bearer token, the JSON output preserves `ok: false` and adds
deterministic `next_steps`. The failure responses use structured
`error_code`/`message`/`detail` fields — never raw Python exception strings.
The possible `error`/`error_code`/`condition` values are:

| Error code | Meaning |
|---|---|
| `proxy_url_invalid` | Proxy URL could not be parsed as a complete HTTP(S) endpoint. |
| `proxy_unavailable` | Governance proxy did not respond. Ensure it is running on the configured loopback endpoint. |
| `proxy_tls_error` | TLS handshake failed. Check certificate validity or use matching `--tls-cert`/`--tls-key` options. |
| `proxy_auth_error` | Proxy rejected the API token. Supply a valid `--api-token` or `ARDUR_API_TOKEN`. |
| `proxy_endpoint_error` | Proxy responded, but the kill-switch admin endpoint returned an error status. |
| `kill_switch_request_failed` | Generic fallback for unrecognised request failures. |

The hints are local/no-key recovery guidance only:
start the loopback governance proxy, match the `<proxy-url>` scheme/host/port,
supply or rotate `<api-token>`, then rerun `ardur kill-switch`. They use
placeholders such as `<proxy-url>`, `<proxy-port>`, and `<api-token>` rather
than copying raw tokens, URL credentials, or private paths. Successful
activate/deactivate responses preserve the proxy response shape and omit
remediation noise.

### Mission Passport key setup and recovery

Use a private directory you own (mode `0700`). Select it with `--keys-dir DIR`
on commands that accept that flag. Keep a secure backup of both files and
an independently trusted copy of the public key for old evidence.

| Files in the signing directory | What happens on signing startup |
| --- | --- |
| Neither | Ardur creates a new pair. The private file has mode `0600` and the public file has mode `0644`. |
| Only `passport_private.pem` | Ardur derives the missing public file from the same private key. The key ID stays the same. |
| Only `passport_public.pem` | Verification still works. To sign, restore the matching private key from a trusted backup. |
| Both | Ardur checks that they match before signing. An unreadable or mismatched public key stops signing. |

A command that requires existing keys, such as Rekor anchoring, never creates
either file. A matching public file can still have unsafe write permissions
removed during signing.

Ardur can read `passport_private.pem` through a symlink, including a Kubernetes
Secret volume's `..data` link. The final target must be a readable regular file
with no group or other permissions (`0600` or stricter). Dangling links, loops
and directory targets stop signing. Ardur never creates, writes, repairs or
changes permissions through a symlink at either key filename. Rotation refuses
either link. On a read-only volume, mount both halves of the matching pair.

#### Kubernetes Secrets and non-root pods

Kubernetes Secret volume files are owned by root. Setting `fsGroup` adds
group read permission, which Ardur rejects on a private key symlink target.
With mode `0600`, a non-root process cannot read the root-owned file.

Have an init container running as the signing user copy `passport_private.pem`
from the readable Secret into a private directory on a shared `emptyDir`.
Use `umask 077` before copying and check that the copy belongs to the signing
user and has mode `0600`. Copy the matching `passport_public.pem` alongside it.
Point `--keys-dir` at the copies. Recreate the pod after rotating the Secret
so the init container copies the new pair.

#### Interrupted first start

Ardur syncs each new key before publishing its filename. If hard links are
unavailable, it uses an atomic rename that refuses to overwrite an existing
file. If neither operation is supported, use a filesystem that supports one
of them or provision a trusted pair before startup.

If an interrupted setup left a partial private key, Ardur refuses to use
or replace it automatically.

1. Stop every signer using that directory.
2. Confirm this was the first start in an empty directory, the private file
   is incomplete and there is no `passport_public.pem`. If unsure, preserve
   the files and restore a trusted pair. A valid private key alone is enough
   to recover the original identity.
3. Delete only the incomplete `passport_private.pem` and start Ardur again
   with the same directory. Ardur creates a fresh pair.

If Ardur warns that it could not sync the directory, the key file itself
was synced. Startup continues, but a system crash could lose the new
directory entry. Back up the pair.

**Restart the proxy, Hub and any signing daemon after any key-file change.**
Long-running signers keep the key they loaded at startup. They do not recheck
the files for every signature.

If the signing identity changed, reissue active passports before resuming
traffic. For a protected hook, rerun the original `ardur protect` command
with the intended profile and key directory. The hook rejects passports
signed by the previous key. Restoring the original public key does not
require reissuing otherwise valid passports.

For hook diagnostics, pass the same `--keys-dir` override as the hook.
Without it, the hook doctor checks `VIBAP_KEYS_DIR` first, then the
`keys` directory under the selected home.

The proxy's `--revoke JTI` command initializes the proxy before updating
revocation state. A mismatched pair blocks the command and leaves the
revocation list unchanged. Keep traffic stopped, restore the trusted pair,
then retry with the same state directory and confirm the revocation before
resuming traffic.

#### `ardur recover-public-key`

If the files disagree, stop signers and preserve both files securely.
Check the intended identity against an independent backup or trusted key ID.
If you cannot establish which private key is correct, restore a known good
pair before continuing. Never copy an unverified key into a signing directory.

If you trust the current private key, move the disputed public file to a
separate backup location. Then run

```text
ardur recover-public-key --keys-dir DIR
```

This creates only a missing `passport_public.pem`. It requires an existing
private file with mode `0600` or stricter and refuses to replace either file.
Compare the printed `spki_fingerprint` with the independently trusted key ID
before restarting signers. It is the same `sha256:<hex>` digest of the public
key's DER SubjectPublicKeyInfo used for receipt `kid` and offline verification
reports. If it differs, keep signers stopped and restore the trusted pair.
A lost private key cannot be reconstructed from
a public key. Keep the old public key for verification and use a separate
empty directory if you deliberately start a new identity.

### `ardur issue`

Issue an ES256-signed Mission Passport JWT.

The maximum lifetime is **30 days (2,592,000 seconds)**. The verifier
rejects older passports even if their expiry lies in the future. A passport
issued for exactly 30 days expires at that boundary.

`--ttl-s` sets the passport lifetime. Without it, the lifetime comes from
`--max-duration-s` (default 600 seconds). A shorter explicit TTL can
accompany a longer mission budget. If the selected lifetime exceeds the
limit, the command exits 1 before key creation and prints
`passport_lifetime_exceeded` in both `error` and `condition`. The `detail`
field names the flag and explains the limit.

```text
ardur issue --agent-id ID --mission TEXT
            [--allowed-tools NAME ...] [--forbidden-tools NAME ...]
            [--resource-scope PATTERN ...]
            [--max-tool-calls N] [--max-duration-s N]
            [--delegation-allowed] [--max-delegation-depth N]
            [--ttl-s N] [--keys-dir DIR]
            [--output FILE] [--redact-paths]
```

Prints `{"token": "...", "claims": {...}}` to stdout. An absent or empty
`resource_scope` grants no resource authority: calls with resource-bearing
arguments fail closed, while calls with no resource candidate remain eligible
for the other policy gates. To intentionally permit every resource, pass the
sole pattern `--resource-scope '**'`. The signed claim is
`"resource_scope": ["**"]`, and the success JSON includes a `warnings` array
because this is an explicit unrestricted grant. The `"**"` sentinel cannot be
combined with another scope pattern.

Empty or whitespace-only `--keys-dir` fails closed before key generation,
identity validation, or signing. It exits non-zero and writes parseable stdout
JSON with `ok: false`, stable `condition`/`error`/`error_code` values of
`path_arg_invalid`, a message, a detail, and placeholder-only `next_steps`
such as `ardur <command> --keys-dir <keys-dir>` and
`ardur <command> --keys-dir .`. The failure path keeps stderr empty, emits no
traceback, does not create or print a token or private key, and does not copy
local paths or secret material. An explicit `--keys-dir .` is still accepted.

Invalid budget flags fail closed before key generation or signing:
`--max-duration-s` and `--ttl-s` must be positive integers,
`--max-tool-calls` must be zero or a positive integer, and
`--max-delegation-depth` must be zero or a positive integer. Non-integer budget
values and invalid numeric ranges such as `--max-duration-s <= 0`,
`--ttl-s <= 0`, `--max-tool-calls < 0`, or `--max-delegation-depth < 0` exit
non-zero and write stdout JSON with `ok: false`, stable `condition`/`error`
values, a message, a detail, and placeholder-only `next_steps`. The stable
conditions are `issue_budget_max_duration_invalid`,
`issue_budget_max_tool_calls_invalid`, `issue_budget_max_delegation_depth_invalid`,
and `issue_budget_ttl_invalid`. The failure path keeps stderr empty, emits no
traceback, does not create or print a token or private key, and does not copy
local paths or secret material. `--max-tool-calls 0` remains valid.

### `ardur verify`

For a Passport or attestation, point `--keys-dir` at the trusted issuer's
`passport_public.pem` directory. Verification needs no private key and
creates no keys. Use separate verification directories for different issuers.

Verify a full offline receipt evidence bundle, an explicitly downgraded receipt
journal, a Mission Passport, a portable receipt transparency anchor, or a
receiver attestation envelope.

```text
ardur verify EVIDENCE.json
             --receipt-public-key FILE
             --transparency-log-key FILE
             --receiver-public-key FILE
             [--max-bundle-age-s SECONDS]
             [--freshness-clock-skew-s SECONDS]
             [--seal FILE]
             [--html-report FILE] [--output FILE] [--json]
             [--redact-paths] [--unsafe-show-sensitive]

ardur verify RECEIPTS.jsonl --receipt-public-key FILE --chain-only
             [--seal FILE]

ardur verify --token JWT [--keys-dir DIR]

ardur verify --anchor-bundle FILE --keys-dir DIR
             --transparency-log-key FILE
             [--max-registration-delay-s SECONDS]

ardur verify --receiver-envelope FILE --keys-dir DIR
             [--receiver-public-key FILE]
             [--mcp-request FILE --mcp-response FILE]
             [--max-attestation-delay-s SECONDS]
             [--receiver-clock-skew-s SECONDS]

ardur verify --attestation-token JWT [--keys-dir DIR]
             [--output FILE] [--redact-paths]
```

Full-bundle mode performs no network request and requires three separate
public-key inputs: receipt issuer, transparency log, and receiver. The verifier
rejects a bundle that reuses one key for two roles; it cannot check that the
keys are held by different parties. It verifies the ordered
receipt chain and every inclusion proof. Compliant receipts require a receiver
co-signature; denied or insufficient-evidence receipts require an explicit
self-attested envelope because successful enforcement prevented receiver
dispatch. Output states `verification_mode: offline` and
`revocation_checked: false`, fingerprints all trust roots, and discloses stale-
revocation and completeness limits.

The default is retrospective audit verification: signed receipt age and
one-time replay are not checked. `--max-bundle-age-s SECONDS` opts into an
inclusive verifier-clock age limit over the latest signed receipt `iat`.
`--freshness-clock-skew-s SECONDS` controls the allowed future skew and
defaults to 60 when the age limit is enabled. Both values must be non-negative,
and supplying the skew option without the age option fails closed. Reports
always state whether age was checked and that one-time replay was not checked.
An age limit narrows replay exposure but does not prevent repeated presentation
inside the accepted window; use a verifier-issued nonce or persistent replay
cache when one-time authorization is required.

Raw JSONL receipt journals require `--chain-only`. The result is
`verified_chain_only`; removing sidecars cannot silently produce a full
`verified` result. `--verify-expiry` optionally enforces short runtime expiry
windows during archival review.

`--seal FILE` supplies the signed session attestation that closed the session.
Its `receipt_chain_head` must name the journal's final receipt: the same
receipt id and the SHA-256 of that receipt's compact JWS. Otherwise
verification fails with `receipt_chain_head_mismatch`, which exposes receipts
removed from, or added to, the end of the journal; the hash-linked chain alone
already exposes removals from its start or middle. The seal is verified under
the receipt issuer key without an issuance-time window, and its expiry is
enforced only with `--verify-expiry`. Without `--seal`, the report lists that
the end of the journal was not checked.

Reports are redacted by default. `--unsafe-show-sensitive` is an explicit
local-only opt-in. `--html-report` writes an atomic mode-`0600`, no-JavaScript
static report whose evidence-derived values are HTML-escaped. `--output`
atomically writes the JSON explorer report to an owner-only file and prints a
confirmation JSON with `report_sha256` to stdout, matching the `--output`
contract on `evidence correlate`, `posture scan`/`report`, `preflight
tool-server`, and `telemetry export`. The dedicated `ardur-verify` console
entry point is an alias for `ardur verify` and ships in the same wheel/sdist
without requiring a running Ardur service.

Anchor mode performs no network request. It verifies the receipt JWS, exact
receipt-digest binding, RFC 6962 inclusion path, signed checkpoint, and any
backend-specific material such as a Rekor Signed Entry Timestamp. A `pending`
bundle exits non-zero; it is an honest absence of accepted inclusion evidence,
not a partial success. The receipt issuer key and transparency-log key are
separate trust inputs.

Receiver-attestation mode also performs no network request. It always verifies
the action receipt under the receipt issuer key. A `receiver-attested` envelope
additionally requires a separately trusted P-256 receiver public key and
verifies the receiver JWS, exact receipt/action/authority bindings, and the
receipt-relative time window. A `self-attested` envelope has a literal null
receiver signature and is reported at that lower tier. When exact MCP request
and response JSON files are supplied, the verifier compares both receiver-
signed digests and reports the two content bindings explicitly. A response file
without its request fails closed.

Attestation mode verifies a behavioral attestation JWT signed by the Ardur
governance proxy. It confirms the token's cryptographic integrity using the
session signing key, then returns all signed claims including the verdict
breakdown (`unknowns`, `insufficient_evidence`, `violations`, `denied_tools`)
when present. This allows an auditor to independently verify an attestation
after issuance — previously attestation JWTs could only be inspected from the
`ardur attest` output at issuance time. Supports `--output` for file-writing
and `--redact-paths` for path-safe output.

Attestation-token verification failures use attestation-specific error codes
so that auditors see attestation-oriented messages rather than passport-oriented
ones. A malformed, expired, or wrong-key token yields `ok: false` with
`condition`/`error` `invalid_attestation_token` (no `error_code` field on this
path) and `next_steps` pointing to `ardur verify --attestation-token` and
`ardur attest`. A missing public key in the key directory yields
`condition`/`error`/`error_code` `attestation_public_key_missing` with a
message about the Behavioral Attestation public key. An unparseable or
wrong-curve public key yields `attestation_public_key_invalid` (also with an
`error_code` field). All failure paths keep stderr clean, emit no traceback,
do not echo raw token material, and do not create keys. The passport-token
failure path uses the analogous `invalid_passport_token` (no `error_code`),
`passport_public_key_missing` (with `error_code`), and
`passport_public_key_invalid` (with `error_code`) codes with `next_steps`
pointing to `ardur verify --token` and `ardur issue`.

Empty or whitespace-only `--keys-dir` fails closed before public-key loading,
token verification, or any filesystem work. It exits non-zero and writes
parseable stdout JSON with `ok: false`, stable `condition`/`error`/`error_code`
values of `path_arg_invalid`, a message, a detail, and placeholder-only
`next_steps` such as `ardur <command> --keys-dir <keys-dir>` and
`ardur <command> --keys-dir .`. The failure path keeps stderr empty, emits no
traceback, does not echo raw local paths or secrets, and leaves no artifacts.
An explicit `--keys-dir .` is still accepted.

The same `path_arg_invalid` guard also rejects empty or whitespace-only values
for the remaining verify path arguments — the positional `journal` and the
`--anchor-bundle`, `--receiver-envelope`, `--receipt-public-key`,
`--transparency-log-key`, `--receiver-public-key`, `--mcp-request`,
`--mcp-response`, and `--html-report` options — before any receipt, key,
transparency-log, envelope, MCP-digest, or HTML-report work begins. They exit
non-zero and write parseable stdout JSON with `ok: false`, stable
`condition`/`error`/`error_code` values of `path_arg_invalid`, a message, a
detail, and placeholder-only `next_steps` (for example
`ardur verify --anchor-bundle <anchor-bundle>` and
`ardur verify --receipt-public-key <receipt-public-key>`). The failure path
keeps stderr empty, emits no traceback, does not echo raw local paths or
secrets, and leaves no key, receipt, transparency-log, envelope, or
HTML-report artifacts behind. The guard fires before any key material or
configured endpoint is required, and valid values pass through to the existing
mode-specific verification path unchanged.

### `ardur evidence correlate`

Verify a signed receipt journal, import one explicit runtime-sensor JSONL
format, and emit a detached redacted correlation report:

```text
ardur evidence correlate RECEIPTS.jsonl EVENTS.jsonl
                        --source-format normalized|tetragon|falco
                        (--receipt-public-key FILE | --keys-dir DIR)
                        [--correlation-window-s SECONDS]
                        [--verify-expiry]
                        [--format json|text]
                        [--output FILE] [--json] [--redact-paths]
```

Receipt verification happens before event parsing. A bad receipt signature or
hash chain therefore fails before an invalid sensor file is considered. The
command performs no network requests and never rewrites the receipt journal.

The report keeps three dimensions separate:

- source assurance is `imported_unverified` because v0.1 does not verify a
  sensor signature or host attestation;
- coverage is the source declaration, with Tetragon defaulting to `unknown`
  and Falco forced to `alert_only`; and
- match confidence describes association strength only. High confidence is
  still `corroborating_unverified`, not independently proven causation.

Weak PID-only inheritance, out-of-window hints, and score ties remain
`non_proof`. Raw commands, paths, destinations, workspaces, credentials,
event/exec/container identifiers, trace/session hints, actors, and local paths
are absent from JSON and text reports. `--output` uses atomic owner-only mode
`0600` and prints a safe digest/count completion object instead of the local
path.

Out-of-range `--correlation-window-s` fails closed before receipt verification,
public-key loading, or event parsing. The valid range is `0..3600` seconds;
values outside that range exit non-zero and write parseable stdout JSON with
`ok: false`, `valid: false`, an `error` of `correlation_window_invalid`, a
message, and empty stderr. The guard keeps stderr empty, emits no traceback,
does not echo raw local paths or secrets, and leaves no artifacts, so no key
material is required to reproduce. Valid values pass through to the existing
verification/correlation path unchanged.

Empty or whitespace-only path arguments — the positional `journal`, the
positional `evidence_events` (EVENTS), `--receipt-public-key`, and `--output`
— fail closed before receipt verification, event parsing, public-key loading,
or atomic report writing. They exit non-zero and write parseable stdout JSON
with `ok: false`, stable `condition`/`error`/`error_code` values of
`path_arg_invalid`, a message, a detail, and placeholder-only `next_steps`
(for example `ardur evidence correlate <journal> <events>` and
`ardur evidence correlate ... --output <output>`). The failure path keeps
stderr empty, emits no traceback, does not echo raw local paths or secrets,
and leaves no key, receipt, event, or report artifacts behind. The guard
fires before any key material or sensor-file loading is required, and valid
values pass through to the existing verification/correlation path unchanged.

See the [Runtime Evidence Correlation Profile v0.1](../specs/runtime-evidence-correlation-v0.1.md)
and [public no-network fixtures](../specs/conformance/runtime-evidence-v0.1/README.md).

### `ardur telemetry export`

Verify a signed receipt journal, emit conservative local telemetry, and
optionally send both OTLP/HTTP JSON signals:

```text
ardur telemetry export RECEIPTS.jsonl
                       (--receipt-public-key FILE | --keys-dir DIR)
                       [--format jsonl|otlp-json]
                       [--output FILE]
                       [--otlp-endpoint URL]
                       [--timeout-s 10]
                       [--verify-expiry] [--json] [--redact-paths]
```

The command verifies every signature, parent hash, trace/run lineage, and
receipt ordering before export. JSONL is the default local format. The
`otlp-json` local format is an inspection bundle containing separate
`ExportTraceServiceRequest` and `ExportLogsServiceRequest` objects.
`--otlp-endpoint` posts those objects to `/v1/traces` and `/v1/logs`.

Remote collectors require HTTPS; plain HTTP is limited to loopback. Supply
collector headers through standard `OTEL_EXPORTER_OTLP_HEADERS`,
`OTEL_EXPORTER_OTLP_TRACES_HEADERS`, or
`OTEL_EXPORTER_OTLP_LOGS_HEADERS` environment variables so credentials do
not appear in process arguments. Unsafe framing headers and CR/LF injection are
rejected. The command does not retry, and any OTLP partial rejection fails.

Raw prompts, tool arguments, targets, paths, policy-reason prose, tokens, and
model input/output are never exported. Signed digests, receipt/parent IDs,
actor/verifier/grant IDs, tri-state outcomes, rule/source labels, reason codes,
budget state, and risk classifications remain. `--output` uses atomic mode
`0600` writes and rejects symlink targets.

The actor and verifier IDs are signed receipt claims, not independently
authenticated SPIFFE workloads. Every event and OTLP projection reports that
the identity strings are signature-covered and that SPIFFE workload identity
was not verified. A `spiffe://` prefix alone does not upgrade that assurance.

Out-of-range `--timeout-s` fails closed before receipt verification,
public-key loading, or any network call. The valid range is `1..60` seconds;
values outside that range exit non-zero and write parseable stdout JSON with
`ok: false`, an `error` of `otlp_timeout_invalid`, a message, and empty
stderr. The guard keeps stderr empty, emits no traceback, does not echo raw
local paths or secrets, and leaves no artifacts, so no key material or
configured `--otlp-endpoint` is required to reproduce. Valid values pass
through to the existing export path unchanged.

Empty or whitespace-only path arguments — the positional `journal`,
`--receipt-public-key`, and `--output` — fail closed before receipt
verification, public-key loading, or telemetry export (local write or OTLP
post). They exit non-zero and write parseable stdout JSON with `ok: false`,
stable `condition`/`error`/`error_code` values of `path_arg_invalid`, a
message, a detail, and placeholder-only `next_steps` (for example
`ardur telemetry export <journal>` and
`ardur telemetry export ... --output <output>`). The failure path keeps
stderr empty, emits no traceback, does not echo raw local paths or secrets,
and leaves no key, receipt, or telemetry artifacts behind. The guard fires
before any key material or configured `--otlp-endpoint` is required, and
valid values pass through to the existing export path unchanged.

See [Governance Telemetry v0.1](../specs/governance-telemetry-v0.1.md) and its
[golden event](../specs/conformance/governance-telemetry-v0.1/events.jsonl).

### `ardur anchor`

Drain pending receipt sidecars outside the governance decision path.

```text
ardur anchor --receipt-log FILE --backend c2sp-local-v1
             --local-log FILE --log-private-key FILE --origin NAME
             [--keys-dir DIR] [--max-registration-delay-s SECONDS]
             [--allow-stale-receipts] [--json] [--output FILE] [--redact-paths]

ardur anchor --receipt-log FILE --backend rekor-v1
             --keys-dir DIR [--rekor-url HTTPS_URL]
             [--max-registration-delay-s SECONDS] [--allow-stale-receipts]
             [--json] [--output FILE] [--redact-paths]
```

Receipt sinks persist an idempotent pending sidecar next to each receipt log.
This command submits those sidecars and atomically moves successful proofs into
the sibling `anchored/` directory. Backend failures leave the source bundle in
`pending/`, return a non-zero exit code, and report a bounded error string for
retry. They never alter the already-recorded PERMIT/DENY receipt.

Before each submission, `anchor` compares the current time with the receipt's
`iat`. The queue timestamp does not count. `--max-registration-delay-s` takes
a non-negative integer and defaults to 86,400 seconds, as in `verify`. An age
equal to the limit is allowed. The log integrates the entry later, so passing
this check does not guarantee verification.

- An older receipt stays pending with status `refused` and reason
  `registration_delay_exceeded`. Other eligible receipts still proceed.
- If `iat` is more than 300 seconds ahead of the local clock, the bundle stays
  pending with status `held` and reason `receipt_issued_in_future`, even with
  `--allow-stale-receipts`. Exactly 300 seconds ahead is within the verifier's
  default clock skew. Check the clocks before retrying.
- If the age cannot be evaluated, including a missing or invalid `iat`, the
  bundle stays pending with status `held` and reason `receipt_age_unavailable`.
  Even `--allow-stale-receipts` cannot submit it.
- Use `--allow-stale-receipts` only to deliberately submit older receipts to
  the append-only log. The report marks each such submission with
  `submitted_past_limit: true`. Default verification rejects anchors integrated
  more than 86,400 seconds after issuance, regardless of this override.

The command exits non-zero if any bundle remains pending. JSON reports
`refused` and `held` as subsets of `pending`, the oldest evaluable age
(`oldest_age_s`, or `null`), `max_registration_delay_s` and `override_flag`.
If all evaluable receipts are future-dated, `oldest_age_s` is negative.
Each evaluated age has an `age_source`. Local anchoring without `--keys-dir`
checks receipt structure only and reports `unverified_receipt`. With the
receipt key, a successful signature check yields `signature_verified_receipt`.
Standard output remains JSON. A summary appears on stderr only if at least
one bundle is refused, held, or submitted past the limit. Use `--json` to
suppress the summary and its warnings.

If `--receipt-log` points to a directory, a dangling symlink, or a nonexistent
path, the command returns `ok: false` with stable
`condition`/`error`/`error_code` values of `receipt_log_not_file`, a message, a
detail, and placeholder-only `next_steps`, keep exit code non-zero, and leave
stderr free of tracebacks. This check fires before the anchor store is computed
so invalid paths never produce a misleading `processed: 0` success.

The self-hosted backend requires a separately administered Ed25519 log key and
emits C2SP signed checkpoints. The Rekor backend submits only the receipt digest,
a detached digest signature, and the receipt issuer public key as
`hashedrekord` v0.0.1; it does not upload the full JWT. Rekor URLs require HTTPS.
See the [Transparency Anchor v0.1 specification](../specs/transparency-anchor-v0.1.md)
for trust, privacy, freshness, and split-view limitations.

### `ardur receiver-attestation-fixture`

Generate a synthetic MCP `tools/call` receiver co-signature bundle:

```text
ardur receiver-attestation-fixture --output DIR
```

The fixture performs the complete local flow and independently verifies the
action and receiver signatures plus exact request/response digests. It persists
only public keys and synthetic evidence; both private keys exist in memory only.
It is not proof of integration with a live third-party MCP server. See the
[Receiver Attestation v0.1 specification](../specs/receiver-attestation-v0.1.md)
for operator integration and trust limitations.

### `ardur drp-profile-fixture`

Generate a synthetic root/child/grandchild DRP draft-10 profile chain and
immediately reload and verify it:

```text
ardur drp-profile-fixture --output DIR
```

`DIR` may be empty or contain only a prior copy of the six declared fixture
artifacts. Unexpected entries cause a fail-closed error before any write.

The output contains the receipt chain, finite tool universe, explicitly
preverified context facts, three public signer keys, and a verification report.
The concrete action context includes the resource, arguments, side-effect
class, and cwd required to enforce the signed critical bounds.
Private keys exist only in memory. The fixture demonstrates Ardur's
RFC 8785/P-256 profile emitter and full-chain verifier; it is not raw RFC 3161
proof, independent implementation interoperability, IETF conformance, or
current revocation evidence. See the
[Ardur DRP Profile v0.1 specification](../specs/ardur-drp-profile-v0.1.md).

### `ardur-drp-fixtures`

Run the exact portable DRP draft-10 implementation fixture bundle and write a
deterministic machine-readable report:

```text
ardur-drp-fixtures --bundle FILE [--output FILE]
```

The runner reads only the local bundle. It performs no network requests and
needs no private keys or API credentials. Exit code `0` means every actual
decision, reason code, and receipt ID matched; `1` means a scenario mismatch;
and `2` means malformed input, invalid trust context, or an unsafe output path.

Both input and output are schema-closed. DENY rows label a surfaced receipt ID
as `untrusted-input` (or `absent`) rather than treating it as verified
evidence. The report is an Ardur implementation self-test, not IETF conformance
or independent interoperability. See the
[implementation and interoperability note](../specs/ardur-drp-implementation-interop-v0.1.md).

### `ardur offline-verification-fixture`

Generate a synthetic full-evidence receipt chain and immediately verify it:

```text
ardur offline-verification-fixture --output DIR
```

The output contains one bundle, three public trust-root PEMs, and redacted
JSON/HTML reports. Receipt, log, and receiver private keys exist only in memory.
The three-step fixture demonstrates receiver-attested PERMITs and an explicitly
blocked/self-attested DENY; it is not proof of online revocation freshness,
action-set completeness, or a live third-party MCP deployment. See the
[Offline Verification Bundle v0.1 specification](../specs/offline-verification-bundle-v0.1.md).

### `ardur attest`

Issue a behavioral attestation for a saved session, summarising the receipt
chain.

```text
ardur attest --session SESSION_ID
             [--keys-dir DIR] [--state-dir DIR] [--log-path FILE]
             [--output FILE] [--redact-paths]
```

Empty or whitespace-only path arguments (`--keys-dir`, `--state-dir`,
`--log-path`) fail closed before state, session, audit-log, key, or
attestation-token work begins. They exit non-zero and write parseable stdout
JSON with `ok: false`, stable `condition`/`error`/`error_code` values of
`path_arg_invalid`, a message, a detail, and placeholder-only `next_steps`
such as `ardur <command> --keys-dir <keys-dir>` and
`ardur <command> --keys-dir .`. The failure path keeps stderr empty, emits no
traceback, does not echo raw local paths or secrets, and leaves no artifacts.
An explicit `--keys-dir .` is still accepted.

Invalid attest state and audit-log write targets fail closed before Mission
Passport key generation, state/session or log artifacts, and attestation token
issuance. An existing non-directory `--state-dir` returns
`state_dir_not_directory`; a `--state-dir` whose parent is an existing
non-directory, including a dangling symlink, returns
`state_dir_parent_not_directory`. An existing non-file `--log-path` returns
`log_path_not_file`; a `--log-path` whose parent is an existing non-directory,
including a dangling symlink, returns `log_path_parent_not_directory`. These
local/no-key CLI failures keep stdout parseable as JSON with `ok: false`, stable
`condition`/`error`/`error_code` values, and placeholder-only `next_steps`, keep
stderr empty, emit no traceback, do not echo raw local paths or secrets, and
leave no Mission Passport signing keys, state, session, audit-log, or
attestation artifacts behind.

Session validation failures are a separate local/no-key `ardur attest` contract.
An invalid UUID input fails as `invalid_session_id`; a valid UUID with no
persisted session fails as `session_not_found`; and an existing persisted session
file that is malformed JSON, empty, non-object JSON, or schema-invalid fails as
`session_invalid`. These failures write parseable stdout JSON with `ok: false`
and `valid: false` where applicable, stable `condition`/`error` values, and
placeholder-only `next_steps`; stderr stays empty, no traceback is emitted, and
the output does not echo raw local paths, session contents, tokens, private keys,
or other secrets. They fail before Mission Passport key generation,
state/session locks, replay, revocation, lineage, audit-log, receipt-log,
attestation-token, or other new artifacts are created. This documents the local
CLI contract on `origin/dev` only; it is not a release, package,
public-readiness, live-provider/API, hosted-service, or universal-capture claim.

## Personal Path

### `ardur hub`

Start the local Ardur Personal Hub HTTP service.

```text
ardur hub [--host HOST] [--port PORT] [--home DIR]
          [--spiffe-endpoint-socket SOCKET]
          [--tls-cert FILE] [--tls-key FILE] [--no-tls]
```

`--spiffe-endpoint-socket` and `SPIFFE_ENDPOINT_SOCKET` have the same optional,
fail-closed startup semantics as `ardur start`. The fetched SVID is retained by
the Hub's internal proxy in memory; the startup path does not write its private
key to Personal Hub state. The shipped Compose deployment configures the
default agent socket and a Hub-specific Unix selector.

If `--home` points to an existing file instead of a directory, `ardur hub`
fails closed before starting a server. The command exits `1` and writes
parseable stdout JSON with `ok: false`, stable `condition`/`error` values, and
`error_code: path_not_directory`; stderr stays empty, no traceback is
emitted, `next_steps` uses placeholders such as `<ardur-dir>`, and the failure
does not copy raw local paths or tokens into the output.

Invalid Hub bind inputs fail closed before starting or exposing the Personal
Hub service. `--port` must be an integer in the TCP range `0..65535`; invalid
values return `hub_port_invalid`, while `--port 0` remains the ephemeral local
bind path. `--host` must be a plain bindable host name or IP address, not a URL,
empty value, value with a scheme/path/port, or otherwise unbindable host;
invalid values return `hub_host_invalid`. These failures exit non-zero and write
parseable stdout JSON with `ok: false`, stable `condition`/`error`/`error_code`
values, a message, a detail, and placeholder-only `next_steps`; stderr stays
empty, no traceback is emitted, no raw local paths or malformed hosts are echoed,
and no Personal Hub state or service artifacts are created.

If the configured Hub `--port` is valid but already occupied by another process
at bind time, the command exits non-zero and writes parseable stdout JSON with
`ok: false`, stable `condition`/`error`/`error_code` values of
`hub_port_in_use`, a message, a detail, and placeholder-only `next_steps`. The
failure path keeps stderr empty, emits no traceback, does not echo raw local
paths, and leaves no Personal Hub state or service artifacts behind.

The Hub serves HTTPS by default. Without explicit TLS paths, it resolves or
creates its managed local certificate and private key. `--tls-cert` and
`--tls-key` select an explicit PEM pair and must be supplied together as
existing files. Missing, incomplete, or invalid TLS material fails closed
before the Hub binds a listening socket; the command exits `1` with
`condition: hub_tls_material_invalid`, placeholder-only recovery steps, empty
stderr, and no raw path, file-name, certificate, or private-key disclosure.
Port, host, and Personal home validation retain their existing precedence.

Newly generated managed local material uses a DNS SAN for a DNS bind name and
an IP SAN for a concrete IPv4 or IPv6 bind address. An unspecified wildcard
bind uses `localhost` as the generated certificate identity; operators
exposing the Hub beyond loopback must provide a certificate whose SAN matches
the identity used by clients.

`--no-tls` is the only intentional plaintext Hub mode and is intended for
explicit local development. Environment configuration such as
`ARDUR_NO_TLS=1` does not silently downgrade `ardur hub`; without `--no-tls`,
the command still requires a usable TLS context before binding.

See [Personal Hub HTTP API](personal-hub-api.md) for the endpoints exposed.

### `ardur setup`

Setup checks an existing Mission Passport pair in the Personal home's
`keys` directory before writing configuration. The Hub creates the keys
on first startup if both are absent. Rotating the Hub token leaves the
signing identity alone. See [key setup and recovery](#mission-passport-key-setup-and-recovery).

Configure Ardur Personal on this machine. Generates a Hub token (or reuses an
existing one), writes the local config, prints the token once for setup, and
on macOS installs a per-user LaunchAgent plist at
`~/Library/LaunchAgents/dev.ardur.personal-hub.plist` so the Hub can be
managed via `launchctl` or `brew services`. Run `ardur uninstall` to remove
the plist.

```text
ardur setup [--host HOST] [--port PORT] [--home DIR]
            [--rotate-token] [--extension-path DIR]
            [--json] [--redact-paths] [--output FILE]
```

`--rotate-token` forces a new token even if one already exists.
`--extension-path` selects which browser-extension directory the setup output
points users to (default: `examples/ardur-personal-extension`).

`--redact-paths` replaces local absolute paths in the JSON output (notably the
`home`, `config`, and `launch_agent` fields) with stable placeholders (`<home>`,
`<config>`, `<launch-agent>`) so the result is safe to share in CI artifacts or
bug reports.

`--output` atomically writes the JSON response to an owner-only file instead of
printing it to stdout, matching every other JSON-producing command.

If `--home` points to an existing file instead of a directory, `ardur setup`
fails closed before writing setup state, generating or printing a token, or
installing launch files. The command exits `1` and writes parseable stdout JSON
with `ok: false`, stable `condition`/`error` values, and
`error_code: path_not_directory`; stderr stays empty, no traceback is
emitted, `next_steps` uses placeholders such as `<ardur-dir>`, and the failure
does not copy raw local paths or tokens into the output.

If `--home` is empty or whitespace-only, `ardur setup` and all Personal
commands (`hub`, `doctor`, `status`, `uninstall`, `desktop-observe`) fail
closed before writing setup state, generating or printing a token, creating
keys, installing launch files, or starting a service. The command exits `1`
and writes parseable stdout JSON with `ok: false`, stable `condition`/`error`
values, and `error_code: setup_home_invalid`; stderr stays empty, no traceback
is emitted, `next_steps` uses placeholders such as `<ardur-home>`, and no
config, token, LaunchAgent, key, session, log, or state artifacts are created.

If `--extension-path` is empty or whitespace-only, `ardur setup` fails closed
before writing config, generating or printing a Hub token, installing launch
files, or creating setup state. The command exits `1` and writes parseable
stdout JSON with `ok: false`, stable `condition`/`error`/`error_code` values
of `path_arg_invalid` (distinct from the `setup_home_invalid` condition used
for an empty `--home`), a message, a detail, and placeholder-only
`next_steps` such as `ardur setup --extension-path <extension-path>`. The
failure path keeps stderr empty, emits no traceback, does not echo raw local
paths or tokens, and leaves no `browser_extension_path` entry in `config.json`.

Invalid setup bind inputs fail closed before writing config, generating or
printing a Hub token, installing the LaunchAgent plist, creating setup state, or
starting a service. `--port` must be an integer stable TCP port from `1` through
`65535`; invalid values return stable `condition`/`error`/`error_code` values of
`setup_port_invalid`. `--host` must be a plain bindable host name or IP address,
not an empty value, URL, host with a scheme/path/port, or otherwise unbindable
host; invalid values return stable `condition`/`error`/`error_code` values of
`setup_host_invalid`. These local/no-key failures exit non-zero and write
parseable stdout JSON with `ok: false`, a message, a detail, and
placeholder-only `next_steps`; stderr stays empty, no traceback is emitted, no
raw local paths, tokens, or malformed host inputs are echoed, and no config,
token, LaunchAgent, key, session, log, state, or service artifacts are created.

### `ardur status`

Show Hub status — current sessions, latest receipt, adapter availability.

```text
ardur status [--hub-url URL] [--hub-token TOKEN] [--home DIR] [--redact-paths] [--output FILE]
```

When the local Hub cannot be reached, returns a local token/auth setup error, or
the supplied `--hub-url` is malformed/unsupported, the JSON output keeps the
failing status response and adds a deterministic `next_steps` array. These hints
are local-only setup guidance: correct the `<hub-url>` when the condition is
`hub_url_invalid`, run setup if needed, start the loopback Hub, supply or rotate
the Hub token, then re-run `ardur status` or `ardur doctor`. They use
placeholders such as `<ardur-home>`, `<hub-url>`, and `<hub-token>` and do not
copy raw invalid file URLs, local paths, tokens, or provider data into shared
logs. Healthy Hub responses preserve the existing response shape and omit
actionable remediation.

`--redact-paths` replaces local absolute paths in the JSON output (notably the
`home` field returned by a healthy Hub) with stable placeholders (`<tmp>`,
`<home>`, `<var-folders>`) so the output is safe to share in CI artifacts or
bug reports without leaking the filesystem layout.

A whitespace-only `--hub-token` (for example `--hub-token "   "`) is rejected
before any network call. The token is trimmed internally; a whitespace-only
value is truthy before trimming but resolves to an empty bearer after, so it is
rejected explicitly rather than silently sending a whitespace bearer to the Hub.
`ardur status` exits non-zero and writes parseable stdout JSON with `ok: false`,
stable `condition`/`error`/`error_code` values of `hub_token_invalid`, a
message, a detail, and placeholder-only `next_steps` such as
`ardur status --hub-token <hub-token>` (supply an explicit token) and
`ardur status` (omit `--hub-token` so Ardur resolves it from `ARDUR_HUB_TOKEN`
or Personal Hub config). The failure path keeps stderr empty, emits no
traceback, and does not echo raw token values or local paths. An unset
`--hub-token` (omitted) and an empty-string `--hub-token ""` remain valid: in
both cases Ardur falls through to `ARDUR_HUB_TOKEN` or the Personal Hub config.

### `ardur doctor`

Health-check the local Ardur Personal setup: config presence, Hub
reachability, key material, write permissions.

```text
ardur doctor [--home DIR] [--hub-url URL] [--hub-token TOKEN] [--redact-paths] [--output FILE]
```

The JSON output preserves the `ok` and `checks` fields and includes a
machine-readable `next_steps` array when core setup checks fail. These local
remediation hints cover missing setup/config/token state, malformed or
unsupported `--hub-url` values reported as `hub_url_invalid`, starting or
checking the loopback Hub, and re-running `ardur doctor`; they use placeholders
such as `<ardur-home>`, `<hub-url>`, and `<hub-token>` rather than copying raw
local paths, invalid file URLs, or tokens. When the core setup is healthy,
`next_steps` is an empty array.

`--redact-paths` replaces local absolute paths in the JSON output with stable
placeholders so the output is safe to share in CI artifacts or bug reports.

A whitespace-only `--hub-token` (for example `--hub-token "   "`) is rejected
before any network call. The token is trimmed internally; a whitespace-only
value is truthy before trimming but resolves to an empty bearer after, so it is
rejected explicitly rather than silently sending a whitespace bearer to the Hub.
`ardur doctor` exits non-zero and writes parseable stdout JSON with `ok: false`,
stable `condition`/`error`/`error_code` values of `hub_token_invalid`, a
message, a detail, and placeholder-only `next_steps` such as
`ardur doctor --hub-token <hub-token>` (supply an explicit token) and
`ardur doctor` (omit `--hub-token` so Ardur resolves it from `ARDUR_HUB_TOKEN`
or Personal Hub config). The failure path keeps stderr empty, emits no
traceback, and does not echo raw token values or local paths. An unset
`--hub-token` (omitted) and an empty-string `--hub-token ""` remain valid: in
both cases Ardur falls through to `ARDUR_HUB_TOKEN` or the Personal Hub config.

### `ardur doctor-claude-code`

Verify the Claude Code plugin and active passport setup. Reports missing
plugin files, missing `claude` binary, missing or stale `active_mission.jwt`,
and machine-readable `next_steps` remediation hints when a check fails.

```text
ardur doctor-claude-code [--home DIR] [--plugin-dir DIR] [--redact-paths] [--output FILE]
```

The command is local-only: it inspects files, PATH, and Claude Code plugin
validation state, but does not run a live Claude prompt or call a provider API.
Use failed `next_steps` entries to recover the setup, then re-run the doctor
before claiming the local Claude Code path is ready.

`--redact-paths` replaces local absolute paths in the JSON output with stable
placeholders so the output is safe to share in CI artifacts or bug reports.

If `--home` or `--plugin-dir` is supplied as an empty or whitespace-only string,
`ardur doctor-claude-code` exits `1` before running any diagnostic check. The
response is structured JSON with `ok: false`, a stable `condition`
(`doctor_claude_code_home_empty` or `doctor_claude_code_plugin_dir_empty`), a
human-readable `message`, an explanatory `detail`, and placeholder-only
`next_steps` such as `ardur doctor-claude-code --home <home>` or
`ardur doctor-claude-code --plugin-dir <plugin-directory>`. The remediation
text never echoes the raw input value or local paths. Omitting either option
uses the default Ardur home / default Claude Code plugin directory and is not
rejected; an explicit `--home .` (the current directory) remains valid.

### `ardur uninstall`

Remove Ardur Personal launch files (the macOS LaunchAgent plist installed by
`ardur setup`) without deleting the home directory by default.

```text
ardur uninstall [--home DIR] [--remove-data] [--dry-run]
                [--json] [--redact-paths]
```

`--remove-data` also deletes the local Ardur Personal evidence and key
material under the home directory.

Use `--dry-run` to print deterministic JSON showing the local LaunchAgent and,
when `--remove-data` is also set, the Ardur Personal home directory that would
be removed. Dry-run mode does not delete launch files or data.

`--redact-paths` replaces local absolute paths in the JSON output (notably the
`would_remove` and `removed` path lists) with stable placeholders (`<home>`,
`<launch-agent>`, `<ardur-home>`) so the result is safe to share in CI
artifacts or bug reports.

Dry-run JSON also includes a placeholder-safe `next_steps` array so users can
interpret the preview before running a destructive command. The hints point to
reviewing `would_remove`, unloading only the local Ardur Personal LaunchAgent if
it is running, backing up/exporting `<ardur-home>` to `<backup-location>` before
`--remove-data`, and rerunning `ardur uninstall` intentionally without
`--dry-run` only after the preview matches intent. The guidance uses placeholders
instead of raw local homes, temp paths, Hub tokens, evidence files, or key
material.

### `ardur run -- COMMAND ...`

Run a non-interactive CLI command through one of two local Ardur paths.

Legacy Hub streaming remains the default when no governance selector is supplied:

```text
ardur run [--hub-url URL] [--hub-token TOKEN] [--home DIR] -- <command>
```

The zero-setup governance bridge is selected when any governance option is
supplied, including the mission/tool flags, kernel flags, or resource-scope
flags below. It issues a temporary Mission Passport, starts an embedded
loopback governance proxy, launches the command, then prints a governance
summary to stderr when the command exits:

```text
ardur run [--home DIR]
          [--mission TEXT]
          [--allowed-tools NAME[,NAME] ...]
          [--forbidden-tools NAME[,NAME] ...]
          [--max-tool-calls N]
          [--max-duration-s N]
          [--via auto|claude-code|env|intercept]
          [--no-kernel-correlation]
          [--enforce]
          [--resource-scope PATH ... | --no-resource-scope]
          [--json] [--redact-paths] [--output FILE]
          -- <command>
```

`--allowed-tools` and `--forbidden-tools` are repeatable and each value may be a
comma-separated list. `--max-tool-calls` sets the governed tool-call budget
(default `250` when governing), while `--max-duration-s` sets the wall-clock run
budget and the passport lifetime. A duration over 30 days (2,592,000 seconds)
returns `passport_lifetime_exceeded` as JSON on stderr and exits 2 before
launch. Invalid budget flags (non-positive `--max-duration-s`, negative
`--max-tool-calls`) are rejected with structured JSON before key generation,
consistent with `ardur issue`. `--via auto` chooses the adapter automatically,
`--via claude-code` uses
the Claude Code hook path, `--via env` exposes governance details to a
cooperating command through environment variables, and `--via intercept` is only
a scaffolded transparent-intercept path today; it fails closed rather than
claiming universal CLI capture. `--no-kernel-correlation` disables the
best-effort kernel/cgroup correlation attempt that may be available on suitable
Linux hosts. `--enforce` aborts instead of degrading when kernel policy cannot
be installed. `--json` emits the governance result as machine-readable JSON to
stderr (session id, permits/denials, attestation digest, receipt paths) so
programmatic consumers can parse governance outcomes without scraping the
human-readable summary. stdout is reserved for the child process output so pipe
chains like `ardur run --json -- pytest 2>governance.json` work cleanly. The
JWT-like attestation token is omitted from JSON output; use `attestation_digest`
instead. `--redact-paths` replaces local absolute paths in the JSON output
(`home`, `passport_path`, `receipts_path`, `correlation.daemon_socket`,
`correlation.cgroup_path`) with stable placeholders (`<tmp>`, `<home>`,
`<var-folders>`, `<run-ardur>`, `<cgroup>`) so the result is safe to share in
CI artifacts or bug reports without leaking the filesystem layout. It has no
effect without `--json`; a warning is printed to stderr in that case. `--output`
writes the governance result JSON to the given file path using the same atomic
owner-only writer as other report-producing commands. It works with or without
`--json`: without `--json`, the human-readable summary is shown on stderr and
the JSON is written to the file; with `--json`, both stderr and the file receive
JSON. When combined with `--redact-paths`, the file content has local paths
replaced with stable placeholders. This completes the `--output` contract across
ALL report-producing commands. If `--output` is supplied as an empty or
whitespace-only string, `ardur run` exits non-zero without generating keys,
creating a Mission Passport, or launching the governed command. Stdout receives
parseable JSON with `ok: false`, stable `condition`/`error`/`error_code` values
of `path_arg_invalid`, a message, a detail, and placeholder-only `next_steps`
such as `ardur run --output <output> -- <command>`. Omitting `--output` is
valid and writes no file.

By default, a governed run scopes file access to the complete governed working
directory tree. Repeat `--resource-scope PATH` to narrow that scope to one or
more roots inside the working directory. Relative roots resolve against the
governed working directory; symlinks are resolved before the inside-directory
check. Each canonical root produces exact and subtree proxy patterns and is
also passed to BPF path lowering; the existing kernel-tier and bounded path
depth limits still apply. Glob patterns and roots outside the working directory
are rejected before keys or a passport are created. `--no-resource-scope` is
mutually exclusive with `--resource-scope`. It is an explicit unrestricted
resource grant at the user-space policy boundary: the signed passport records
`resource_scope: ["**"]`, and the run summary warns about that authority. The
flag still omits file operations from kernel-policy lowering so a genuinely
network-only mission can rely on the seccomp fallback. It must not be described
as filesystem confinement; use the default or bounded `--resource-scope` roots
when the mission should be file-scoped.

Safe local example:

```bash
ardur run \
  --mission "Demonstrate a local governed command without writes" \
  --allowed-tools Read,Glob,Grep \
  --forbidden-tools Bash,Write \
  --max-tool-calls 25 \
  --max-duration-s 60 \
  --via env \
  --no-kernel-correlation \
  -- python3 -c 'print("hello from an Ardur-governed command")'
```

If no command is supplied after `--`, `ardur run` exits `2`, leaves stdout empty,
does not execute a child process, and prints placeholder-safe `Next steps:`
guidance showing the `ardur run -- <command>` form. On the legacy Hub path, if
the local Hub cannot be reached, or session start/policy setup fails before
`<command>` runs because local Hub auth/token state is missing or invalid,
`ardur run` preserves the existing setup-failure exit code (`127`) and prints a
placeholder-safe `Next steps:` section to stderr. The remediation text points to
local setup, Hub startup, Hub token supply/rotation, and `ardur doctor` using
`<ardur-home>`, `<hub-url>`, `<hub-token>`, and `<command>` placeholders rather
than copying raw temp homes or tokens. Blocked legacy commands still exit `126`
with a receipt when policy evaluation succeeds; successful commands preserve
stdout, stderr, and child exit-code streaming without remediation noise.

On the legacy Hub path, a whitespace-only `--hub-token` (for example
`--hub-token "   "`) is rejected before any network call. The token is trimmed
internally; a whitespace-only value is truthy before trimming but resolves to an
empty bearer after, so it is rejected explicitly rather than silently sending a
whitespace bearer to the Hub. `ardur run` exits non-zero and writes parseable
stdout JSON with `ok: false`, stable `condition`/`error`/`error_code` values of
`hub_token_invalid`, a message, a detail, and placeholder-only `next_steps`
such as `ardur run --hub-token <hub-token> -- <command>` (supply an explicit
token) and `ardur run -- <command>` (omit `--hub-token` so Ardur resolves it
from `ARDUR_HUB_TOKEN` or Personal Hub config). The failure path keeps stderr
empty, emits no traceback, and does not echo raw token values or local paths.
An unset `--hub-token` (omitted) and an empty-string `--hub-token ""` remain
valid: in both cases Ardur falls through to `ARDUR_HUB_TOKEN` or the Personal
Hub config. The zero-setup governance bridge path does not take a `--hub-token`.

If `--mission` is supplied as an empty or whitespace-only string, `ardur run`
exits `2` without generating keys, creating a Mission Passport, or launching the
governed command. Stderr prints a message, a usage line, and placeholder-only
`Next steps:` guidance such as
`ardur run --mission <mission> --allowed-tools <tools> -- <command>` and
`ardur run -- <command>`; the remediation text never echoes the raw `--mission`
value or local paths. Omitting `--mission` uses the built-in default mission
text and is not rejected.

If `--home` is supplied as an empty or whitespace-only string, `ardur run`
exits `2` without generating keys, creating a Mission Passport, or launching the
governed command. Stderr prints a message, a usage line, and placeholder-only
`Next steps:` guidance such as
`ardur run --home <ardur-home> --mission <mission> -- <command>` and
`ardur run -- <command>`; the remediation text never echoes the raw `--home`
value or local paths. Omitting `--home` uses an ephemeral Ardur home that is
created and cleaned up automatically.

If `--home` points to an existing non-directory (file, socket, symlink-to-file,
etc.), `ardur run` exits `2` without generating keys, creating a Mission
Passport, or launching the governed command. Stderr prints a message, a usage
line, and placeholder-only `Next steps:` guidance (condition
`run_home_not_directory`) such as
`ardur run --home <ardur-home> --mission <mission> -- <command>` (point
`--home` at a directory) and `ardur run -- <command>` (omit `--home` so Ardur
creates an ephemeral home); the remediation text never echoes the raw `--home`
value or local paths. Omitting `--home` uses an ephemeral Ardur home that is
created and cleaned up automatically.

If `--home` points to a dangling symlink (a symlink whose target does not
exist), `ardur run` exits `2` without generating keys, creating a Mission
Passport, or launching the governed command, and does not materialize the
symlink's missing target as a directory. Stderr prints a message, a usage line,
and placeholder-only `Next steps:` guidance (condition
`run_home_dangling_symlink`) such as
`ardur run --home <ardur-home> --mission <mission> -- <command>` (pass an
existing directory or a nonexistent path that Ardur will create) and
`ardur run -- <command>` (omit `--home` for an ephemeral home); the remediation
text never echoes the raw `--home` value or local paths. The check runs before
`Path.resolve()` follows the link, because `exists()` would otherwise return
`False` for a missing target and let `resolve_keys_dir` silently create the
directory. A nonexistent path that is not a symlink is still accepted (the
directory is created during the run); a symlink whose target exists is accepted
too.

The governance bridge is still local and bounded: the embedded proxy listens on
loopback only for the launched run, kernel correlation is best effort and may be
disabled with `--no-kernel-correlation`, and this CLI reference does not claim
production eBPF/daemon enforcement, service-management readiness, universal CLI
capture, or provider-hidden action visibility.

### `ardur desktop-observe`

Record a desktop observation against the Hub. On macOS, autodetects the
foreground app and window title via the Accessibility API when `--app` and
`--title` are omitted.

```text
ardur desktop-observe [--hub-url URL] [--hub-token TOKEN] [--home DIR]
                      [--session-id ID] [--app NAME] [--title TEXT]
                      [--text EXCERPT]
```

`--text` is an explicit-consent visible text excerpt to include in the
session review; omit it to record an app/title-only observation.

When the local Hub cannot be reached or returns a local token/auth setup error,
`desktop-observe` preserves the failing `ok: false` / `error_code` JSON response
and adds deterministic `next_steps`. The hints are local/no-key recovery
guidance only: run setup if needed, start the loopback Hub, supply or rotate the
Hub token, run `ardur doctor`, then re-run `ardur desktop-observe --app
<app-name> --title <window-title> --home <ardur-home> --hub-url <hub-url>
--hub-token <hub-token>`. They use placeholders such as `<ardur-home>`,
`<hub-url>`, `<hub-token>`, `<app-name>`, and `<window-title>` rather than
copying raw local paths, temp homes, URL credentials, or tokens. This does not
claim live provider/API behavior, provider-hidden action visibility, browser
store/native-host installation proof, release readiness, or public metadata
readiness; successful observations preserve the Hub response shape without
remediation noise.

A whitespace-only `--hub-token` (for example `--hub-token "   "`) is rejected
before any network call. The token is trimmed internally; a whitespace-only
value is truthy before trimming but resolves to an empty bearer after, so it is
rejected explicitly rather than silently sending a whitespace bearer to the Hub.
`ardur desktop-observe` exits non-zero and writes parseable stdout JSON with
`ok: false`, stable `condition`/`error`/`error_code` values of
`hub_token_invalid`, a message, a detail, and placeholder-only `next_steps`
such as `ardur desktop-observe --hub-token <hub-token>` (supply an explicit
token) and `ardur desktop-observe` (omit `--hub-token` so Ardur resolves it
from `ARDUR_HUB_TOKEN` or Personal Hub config). The failure path keeps stderr
empty, emits no traceback, and does not echo raw token values or local paths.
An unset `--hub-token` (omitted) and an empty-string `--hub-token ""` remain
valid: in both cases Ardur falls through to `ARDUR_HUB_TOKEN` or the Personal
Hub config.

### `ardur personal-native-host`

Run the browser native-messaging host that bridges the browser extension to
the local Hub. Invoked by Chrome/Firefox via the manifest, not by users
directly.

```text
ardur personal-native-host [--hub-url URL] [--hub-token TOKEN] [--home DIR]
                           [--once-json FILE]
```

`--once-json` is the development/smoke path: process one JSON message file and
exit with the native-host JSON response. Browsers do not pass this flag; they
use Native Messaging length-prefix framing, but Hub setup/auth failures carry
the same JSON response payload inside that framing.

Malformed Native Messaging framed input is also answered inside the same
length-prefix framing with `ok: false`, a stable `condition`, concise
non-secret detail, and placeholder-only `next_steps` guidance. The response does
not echo raw malformed payload bytes, raw Hub tokens, or local filesystem paths.

Malformed or unsupported Hub URL setup inputs supplied with `--hub-url` fail
closed before any Hub forwarding with parseable JSON for `--once-json` and the
same payload inside Native Messaging framing: `ok: false`, `error_code` /
`condition: "hub_url_invalid"`, deterministic placeholder-only `next_steps`, a
non-zero exit, and empty stderr without Python/urllib traceback text. This
validation does not echo raw invalid URL strings, URL credentials, local paths,
Hub tokens, or native-message payloads. It is distinct from syntactically valid
HTTP(S) Hub URLs where the loopback Hub is unavailable or rejects local auth;
those remain `hub_unavailable` or Hub token/setup responses with their own local
recovery guidance. This is local/no-key setup validation only and does not prove
browser-store deployment, native-host installation, live provider/API behavior,
provider-hidden action visibility, release readiness, package publishing, main
promotion, or public metadata/social readiness.

When the local Hub cannot be reached or returns a local token/auth setup error,
`personal-native-host` preserves the failing `ok: false` / `error_code` response
and adds a deterministic `next_steps` array. The hints are local/no-key recovery
guidance only: run setup if needed, start the loopback Hub, supply or rotate the
Hub token, run `ardur doctor`, then re-run `ardur personal-native-host
--once-json <native-message.json> --home <ardur-home> --hub-url <hub-url>
--hub-token <hub-token>`. They use placeholders such as `<ardur-home>`,
`<hub-url>`, `<hub-token>`, and `<native-message.json>` and do not claim browser
store deployment proof, live provider/API behavior, provider-hidden action
visibility, native-host installation proof, release readiness, or public
metadata readiness.

A whitespace-only `--hub-token` (for example `--hub-token "   "`) is rejected
before any network call. The token is trimmed internally; a whitespace-only
value is truthy before trimming but resolves to an empty bearer after, so it is
rejected explicitly rather than silently sending a whitespace bearer to the Hub.
`ardur personal-native-host` exits non-zero and writes parseable stdout JSON
with `ok: false`, stable `condition`/`error`/`error_code` values of
`hub_token_invalid`, a message, a detail, and placeholder-only `next_steps`
such as `ardur personal-native-host --hub-token <hub-token>` (supply an explicit
token) and `ardur personal-native-host` (omit `--hub-token` so Ardur resolves it
from `ARDUR_HUB_TOKEN` or Personal Hub config). The rejection is emitted before
native-host framing begins, so the JSON is written to stdout regardless of
whether the command is invoked by a browser or under `--once-json`. The failure
path keeps stderr empty, emits no traceback, and does not echo raw token values
or local paths. An unset `--hub-token` (omitted) and an empty-string
`--hub-token ""` remain valid: in both cases Ardur falls through to
`ARDUR_HUB_TOKEN` or the Personal Hub config.

### `ardur personal-native-manifest`

Emit a browser native-messaging manifest JSON for installation under the
browser's `NativeMessagingHosts/` directory.

```text
ardur personal-native-manifest --host-path PATH --extension-id ID
                               [--browser chrome|chrome-for-testing|chromium|edge|firefox]
```

`--host-path` must identify an existing executable Native Messaging host file.
Empty values, whitespace-only values, directories, missing files, and
non-executable files fail closed before a manifest is emitted with parseable JSON
on stdout: `ok: false`, `error`/`condition:
"personal_native_manifest_host_path_invalid"`, concise non-secret
`message`/`detail`, placeholder-only `next_steps`, a non-zero exit, and empty
stderr. For Chrome-family browsers (`chrome`, `chrome-for-testing`, `chromium`,
and `edge`), `--extension-id` must be exactly 32 lowercase characters using only
letters `a` through `p`. For Firefox, the add-on id must be non-empty; Ardur does
not otherwise constrain legitimate non-empty Firefox ids. Invalid ids fail closed
before a manifest is emitted with the same output shape and `error`/`condition:
"personal_native_manifest_extension_id_invalid"`. This is local/no-key setup
validation only; it does not prove browser-store deployment, Native Messaging
installation, live provider/API behavior, or release readiness.

### `ardur personal-firewall demo`

Run a provider-free local proof of the conservative personal action firewall.

```text
ardur personal-firewall demo [--timeout-s SECONDS]
                             [--temp-parent DIR] [--json]
```

The command creates only temporary local profile, key, project, and receipt
state. It proves four pre-action decisions: a workspace read remains subject to
the agent's native permission flow (`ASK`), while an outside-workspace write, a
secret-like argument, and external network access are denied. It then verifies
the four signed receipts as one hash-linked chain and removes temporary state.

For absolute local scope roots, the pre-dispatch resource check canonicalizes
the candidate and scope root before permitting the action. This rejects an
in-workspace symbolic-link path that resolves outside the protected folder,
including a symbolic-link parent of a not-yet-created output. The hook does not
perform the eventual filesystem operation, so hard-link aliases and a path
component changed after the check remain outside this evidence boundary.

The JSON result includes readable decisions, receipt counts, verification
guidance, and an explicit cost boundary. The enforced session budget is measured
in governed tool calls. `monetary_cost` is
`unavailable_without_signed_adapter_data`; the command does not contact a
provider or claim a dollar-denominated cap, universal secret detection, kernel
enforcement, or visibility into provider-hidden behavior.

### `ardur profile init`

Write a starter `ARDUR.md` profile from a built-in template.

```text
ardur profile init --template TEMPLATE
                   [--path PATH] [--force] [--json]
```

Templates: `personal-firewall`, `read-only`, `safe-coding`. Default path:
`./ARDUR.md`.

Empty, whitespace-only, or traversal-escaping paths are rejected **before any
filesystem operation**. `ardur profile init` rejects paths that are empty,
whitespace-only, have leading or trailing whitespace on a path component, or
contain `..` traversal that escapes the current working directory. The command
returns JSON with `ok: false`, `error: "profile_path_invalid"`,
`condition: "profile_path_invalid"`, the message `Profile path is not a valid
Markdown file path.`, a `detail` naming the specific reason (empty,
whitespace-only, leading or trailing whitespace, or traversal escape), and
placeholder-only `next_steps` guiding you to a non-empty Markdown file path
with no leading or trailing whitespace and no `..` traversal components. Human
output prints the same guidance under "Next steps". This is local/no-key setup
validation only; it does not prove universal filesystem safety, live provider
behavior, or release readiness.

Directory targets, including symlinks to directories, are never treated as
existing profiles to replace. With or without `--force`, `ardur profile init`
fails closed before overwrite or existing-file recovery logic and returns JSON
with `ok: false`, `error: "profile_path_invalid"`,
`condition: "profile_path_invalid"`, and the message `Profile path is not a
writable Markdown file.` Human output prints the same guidance under "Next
steps". The local recovery commands use placeholders only: choose a writable
Markdown profile path such as `<profile-file>`, then run
`ardur protect claude-code --profile <profile-file>` to use that profile.

Non-regular files (device files, FIFOs, sockets, and other special files) are
also rejected as `profile_path_invalid` before the existing-file recovery
logic, so `--force` is never suggested for system files. The command returns
JSON with `ok: false`, `error: "profile_path_invalid"`,
`condition: "profile_path_invalid"`, and placeholder-only `next_steps` guiding
you to a writable Markdown file path.

If the target profile is an existing regular file and `--force` is omitted, the
command fails closed instead of overwriting local guardrails. JSON output
includes `ok: false`, `error: "profile_exists"`,
`condition: "profile_exists"`, and deterministic `next_steps`; human output
prints the same recovery guidance under "Next steps". The placeholder-only
local recovery commands are `ardur profile init --path ARDUR.md --force` when
you intend to replace the regular file profile, or
`ardur protect claude-code --profile ARDUR.md` to use the existing profile.

If `--force` is supplied for an existing regular file profile, Ardur replaces it
with the selected starter template. Other protected or unwritable file targets
still fail closed before writing a profile and use placeholder-only recovery
guidance with a path-write failure condition. This is local/no-key setup
recovery guidance; it does not prove live Claude/provider behavior, release
readiness, or universal filesystem validation.

### `ardur protect claude-code`

Compile a Mission Passport (from an `ARDUR.md` profile or from CLI flags) and
write `active_mission.jwt` for the Claude Code plugin to read. Prints the
exact `claude` invocation that pairs the plugin with the active passport.

```text
ardur protect claude-code [--scope DIR] [--profile PATH]
                          [--mode personal-firewall|read-only|safe-coding]
                          [--json] [--home DIR] [--plugin-dir DIR]
                          [--keys-dir DIR] [--agent-id ID]
                          [--mission TEXT]
                          [--max-tool-calls N] [--max-duration-s N]
                          [--ttl-s N]
                          [--child-policy-file FILE]
                          [--forbid-rules FILE]
                          [--cedar-policy FILE]
                          [--cedar-entities FILE]
                          [--output FILE]
```

Profile mode and CLI mode set the same Mission Passport — the Markdown
profile is a friendly layer over the same capability set.

Child delegation is disabled by default. `--child-policy-file` accepts a
private mode-0600 regular JSON registry keyed by exact Claude agent type. A
valid registry enables one delegation level, adds `Agent` to the parent
allowlist when necessary, and prints a launch command containing
`ARDUR_CC_CHILD_POLICY_FILE`. Symlinks, insecure modes, malformed or empty
registries, nested `Agent`/`Task` child authority, parent/child policy
conflicts over `Agent`, wildcard child tools, and child budgets that leave no
room for the parent dispatch fail closed before key or passport creation. Other
tool, scope, and TTL widening attempts fail closed when the blockable `Agent`
pre-hook derives the child grant, before child execution. Runtime binding
and its correlation limits are specified in
[ADR-028](../decisions/ADR-028-claude-code-child-authority-binding.md).

If neither `--scope` nor a profile `Protect folder:` value is available, the
command exits nonzero without configuring Claude Code. JSON output includes
`ok: false`, `error: "missing_scope"`, `condition: "missing_scope"`, and
local `next_steps`; human output prints the same recovery guidance under a
"Next steps" section with placeholders such as `<your-project>`.

If `--scope` is supplied but is empty, whitespace-only, points to a dangling
symlink (a symbolic link whose target does not exist), or points to an
existing regular file, the command exits nonzero without configuring Claude
Code, generating keys, or writing `active_mission.jwt`. JSON output includes
`ok: false`, `error: "protect_scope_invalid"`,
`condition: "protect_scope_invalid"`, and placeholder-only `next_steps` such
as `ardur protect claude-code --scope <your-project>` and
`ardur protect claude-code --scope .`; human output prints the same recovery
guidance. An explicit `--scope .` is still accepted and protects the current
working directory. A nonexistent path that is not a symlink is also accepted
(the directory will be created during protection); only dangling symlinks are
rejected because they appear to point somewhere but resolve to a missing
target.

If `--agent-id` is supplied but is empty or whitespace-only, the command exits
nonzero without configuring Claude Code, generating keys, or writing
`active_mission.jwt`. JSON output includes `ok: false`,
`error: "protect_agent_id_invalid"`, `condition: "protect_agent_id_invalid"`,
and placeholder-only `next_steps` such as
`ardur protect claude-code --scope <your-project> --agent-id <agent-id>` and
`ardur protect claude-code --scope <your-project>`; human output prints the same
recovery guidance. Omitting `--agent-id` uses the default subject and is not
rejected.

If `--mission` is supplied as an empty string (`""`) or a whitespace-only
string, the command exits nonzero without configuring Claude Code, generating
keys, or writing `active_mission.jwt`. JSON output includes `ok: false`,
`error: "protect_mission_invalid"`, `condition: "protect_mission_invalid"`,
and placeholder-only `next_steps` such as
`ardur protect claude-code --scope <your-project> --mission <mission>` and
`ardur protect claude-code --scope <your-project>`; human output prints the same
recovery guidance. An empty-string `--mission ""` is also rejected with the
same `protect_mission_invalid` structured JSON before key generation, matching
the pattern for `--agent-id`, `--max-tool-calls`, `--max-duration-s`, and
`--ttl-s`.

If `--home` is supplied but is empty, whitespace-only, points to a dangling
symlink (a symbolic link whose target does not exist), or points to an
existing regular file, the command exits nonzero without configuring Claude
Code, generating keys, or writing `active_mission.jwt`. JSON output includes
`ok: false`, `error: "protect_home_invalid"`,
`error_code: "protect_home_invalid"`, `condition: "protect_home_invalid"`, and
placeholder-only `next_steps` such as
`ardur protect claude-code --home <ardur-home> --scope <your-project>`,
`ardur protect claude-code --scope <your-project>` (omit `--home` to use the
default), and `ardur protect claude-code --home . --scope <your-project>` (use
`.` explicitly for the current working directory); human output prints the same
recovery guidance. Empty strings, whitespace-only values, and unquoted empty
environment variables resolve to the current working directory and are rejected.
A regular file cannot serve as an Ardur home directory and is rejected before
any key generation or directory creation. A dangling symlink looks like it
points somewhere but resolves to a missing target; Ardur would otherwise
generate real signing keys and write `active_mission.jwt` against a directory
that does not exist, so it is rejected before any key generation or artifact
write. Omitting `--home` entirely uses the default Ardur home directory and is
not rejected. A nonexistent path that is not a symlink is also accepted (the
directory will be created during protection); a symlink whose target exists is
accepted too. An explicit `--home .` is still accepted.

If `--keys-dir` is supplied but is empty, whitespace-only, points to a dangling
symlink (a symbolic link whose target does not exist), or is an existing
regular file, the command exits nonzero without generating keys, configuring
Claude Code, or writing `active_mission.jwt`. JSON output includes `ok: false`,
`error: "protect_keys_dir_invalid"`, `error_code: "protect_keys_dir_invalid"`,
`condition: "protect_keys_dir_invalid"`, and placeholder-only `next_steps` such
as `ardur protect claude-code --keys-dir <keys-dir> --scope <your-project>`,
`ardur protect claude-code --scope <your-project>` (omit `--keys-dir` to use the
default keys directory under the Ardur home), and
`ardur protect claude-code --keys-dir . --scope <your-project>` (use `.`
explicitly for the current working directory); human output prints the same
recovery guidance. Empty strings, whitespace-only values, and unquoted empty
environment variables resolve to the current working directory and are rejected,
because they silently create real signing keys in unintended locations. An
existing regular file cannot serve as a signing keys directory and is rejected
before any key generation. A dangling symlink looks like it points somewhere but
resolves to a missing target; Ardur would otherwise generate real signing keys
against a directory that does not exist, so it is rejected before any key
generation or artifact write. Omitting `--keys-dir` entirely uses the default
keys directory under the Ardur home and is not rejected. A nonexistent path that
is not a symlink is also accepted (the directory will be created during
protection); a symlink whose target exists is accepted too. An explicit
`--keys-dir .` is still accepted.

If `--max-tool-calls` is supplied with a negative value, the command exits
nonzero without generating keys, configuring Claude Code, or writing
`active_mission.jwt`. JSON output includes `ok: false`,
`error: "protect_budget_max_tool_calls_invalid"`,
`condition: "protect_budget_max_tool_calls_invalid"`, and placeholder-only
`next_steps` such as
`ardur protect claude-code --scope <your-project> --max-tool-calls <non-negative-integer>`
and `ardur protect claude-code --scope <your-project>` (omit `--max-tool-calls`
to use the default of 250); human output prints the same recovery guidance.
A negative budget would silently produce a Mission Passport with a negative
`max_tool_calls` claim, which is semantically invalid. Omitting
`--max-tool-calls` entirely uses the default of 250 and is not rejected.

If `--max-duration-s` is supplied with a non-positive value (zero or negative),
the command exits nonzero without generating keys, configuring Claude Code, or
writing `active_mission.jwt`. JSON output includes `ok: false`,
`error: "protect_budget_max_duration_invalid"`,
`condition: "protect_budget_max_duration_invalid"`, and placeholder-only
`next_steps` such as
`ardur protect claude-code --scope <your-project> --max-duration-s <positive-integer>`
and `ardur protect claude-code --scope <your-project>` (omit `--max-duration-s`
to use the default of 86400, 24 hours); human output prints the same recovery
guidance. A non-positive budget would silently produce a Mission Passport with a
non-positive `max_duration_s` claim, which is semantically invalid. With no
profile duration or `--max-duration-s`, the budget defaults to 86400 seconds.

If `--ttl-s` is supplied with a non-positive value (zero or negative), the
command exits nonzero without generating keys, configuring Claude Code, or
writing `active_mission.jwt`. JSON output includes `ok: false`,
`error: "protect_budget_ttl_invalid"`,
`condition: "protect_budget_ttl_invalid"`, and placeholder-only `next_steps`
such as
`ardur protect claude-code --scope <your-project> --ttl-s <positive-integer>`
and `ardur protect claude-code --scope <your-project>` (omit `--ttl-s` to use
the mission budget as the token TTL). Human output prints the same recovery
guidance.

Without `--ttl-s`, the passport lifetime comes from the profile's `Duration`
when present, otherwise from `--max-duration-s`. An explicit `--ttl-s`
overrides both for the passport only. A lifetime over 30 days (2,592,000
seconds) fails before setup with exit 1 and the JSON condition
`passport_lifetime_exceeded`.

If `--profile` is supplied but is empty, whitespace-only, or a directory path,
the command exits nonzero without loading a profile, generating keys, or writing
`active_mission.jwt`. JSON output includes `ok: false`,
`error: "protect_profile_invalid"`, `condition: "protect_profile_invalid"`, and
placeholder-only `next_steps` such as
`ardur profile init --template safe-coding --path <profile-file>`,
`ardur protect claude-code --profile <profile-file>`, and
`ardur protect claude-code --scope <your-project>` (configure protection
directly without a profile); human output prints the same recovery guidance.
Empty strings and whitespace-only values previously normalized to the current
working directory and caused a directory-read traceback; they are now rejected
before any profile load or key generation. An explicit `--profile .` (or any
directory) is also rejected. Omitting `--profile` entirely uses the selected
mode's defaults and is not rejected.

If the selected Claude Code plugin directory is missing or incomplete, the
command also exits nonzero without writing `active_mission.jwt`. JSON output
includes `ok: false`, `error: "claude_code_plugin_incomplete"`,
`condition: "claude_code_plugin_incomplete"`, stable `missing_checks`, and
placeholder-only `next_steps` such as
`ardur doctor-claude-code --plugin-dir <claude-code-plugin> --home <ardur-home>`;
human output prints the same recovery guidance without a Python traceback or raw
local temp paths.

If the selected plugin directory is present but local plugin-content validation
fails, the command exits nonzero before writing `active_mission.jwt`, keys, or
hook artifacts. JSON output includes `ok: false`,
`error: "claude_code_plugin_invalid"`,
`condition: "claude_code_plugin_invalid"`, stable `invalid_checks` such as
`plugin_manifest`, and placeholder-only `next_steps`; human output prints the
same recovery guidance without a traceback or raw local temp paths. This is
local/no-key validation of the supplied plugin directory only; it does not prove
live Claude provider behavior or complete plugin schema parity.

Policy input flags are local setup inputs for additional policy backends:
`--forbid-rules FILE` loads forbid-rules JSON, `--cedar-policy FILE` loads a
Cedar policy, and `--cedar-entities FILE` optionally loads Cedar entities JSON.
If any policy input is missing, unreadable, or invalid, `ardur protect
claude-code` fails closed before generating or writing an active passport. JSON
output uses `ok: false`, `error: "protect_policy_input_invalid"`, stable
`condition` and `policy_input` fields, and placeholder-only `next_steps`; human
output prints the same recovery guidance under "Next steps". stderr stays empty
with no traceback, and Ardur does not echo raw temp paths, local homes, tokens,
or policy contents. This validates local/no-key setup only; it is not live
Claude or provider proof.

### `ardur claude-code-hook`

**Upgrading a running hook daemon**
Pause hook traffic and restart the daemon with the upgraded installation
before resuming. Both clients can reach an older process that still writes
the previous nonce format. Verify the journal with `ardur verify` before
reusing the trace. If verification reports mixed run nonces, preserve the
old journal and use a fresh passport and trace. Restarting cannot repair
previous receipts.

Implements the Claude Code hook executable invoked by
`plugins/claude-code/hooks/`. Not intended for human invocation; called by
Claude Code with hook-specific stdin payloads (`pre`, `post`, `subagent-start`,
`subagent-stop`).

```text
ardur claude-code-hook pre --keys-dir <keys-dir> < <claude-code-hook-event-json-file>
```

If stdin is malformed JSON or parses to a non-object JSON value, the command
fails closed with exit code `1` and prints a JSON response with `ok: false`,
matching `error` and `condition` fields, a concise `detail`, and
placeholder-only `next_steps`. The recovery hints point to local commands such
as `ardur protect claude-code --scope <your-project> --home <ardur-home>` and
`ardur claude-code-hook pre --keys-dir <keys-dir> < <claude-code-hook-event-json-file>`.
They do not call Claude, contact a provider, claim visibility into
provider-hidden actions, or require copying sensitive values or local private paths
into shared logs.

If `--keys-dir` is empty or whitespace-only, the command fails closed with exit
code `1` and prints a JSON response with `ok: false`, matching
`error`/`error_code`/`condition` values of `path_arg_invalid`, a concise
`message`, a `detail`, and placeholder-only `next_steps` such as
`ardur claude-code-hook pre --keys-dir <keys-dir>`. The failure path keeps
stderr empty, emits no traceback, does not echo raw local paths or secrets, and
writes no receipt or chain artifact. Omit `--keys-dir` to use the default local
Ardur signing-keys location; pass `.` explicitly when the current working
directory is intended.

When a C compiler is available, the hook automatically compiles and installs a
small native client binary that dispatches `pre` requests to the optional
Claude Code hook daemon over a local Unix socket for sub-millisecond latency.
This native client is a performance optimization; if the daemon is unavailable
or the native binary is absent, the hook falls back to the Python path
described above (exit code `1`, stdout JSON, empty stderr). The native client
binary uses a separate exit-code range (`2`–`21`) because it is a standalone
program, not an `ardur` CLI subcommand. Key codes: `2` = missing socket-path
argument, `3`–`5` = stdin payload read errors, `6`–`12` = socket/connect/
write/read/empty-response transport errors (`11` specifically = response-read
error), `13`–`18` = malformed daemon protocol envelope, `19`–`20` = stdout
write errors, and `21` = `setsockopt(SO_RCVTIMEO)` failure. On recoverable
transport errors the client retries `EINTR` within the configured response
timeout; `EAGAIN`, `EWOULDBLOCK`, `ETIMEDOUT`, and persistent errors are
terminal. Exit codes `11` and `21` emit a sanitized diagnostic line on stderr
in the form `ardur-native: stage=<stage> errno=<N> name=<SYMBOL>
desc=<strerror>` containing only the operation stage, the numeric errno, a
portable symbolic name, and the `strerror` text. The diagnostics never include
request bodies, hook payloads, tokens, local file paths, host data, or secrets
(verified by a dedicated test). The native client and daemon paths are enabled
by default. To bypass both and force the local Python hook path, set
`ARDUR_CC_HOOK_DAEMON=0`. Setting `ARDUR_CC_HOOK_STRICT_NATIVE=1` does the
opposite — it `exec`s the native client with no Python fallback, for
environments that want native-only behavior or want the hook to fail loudly if
the native client is unavailable.

### `ardur claude-code-report`

Read a Claude Code receipt chain and emit a human or JSON summary of allow,
deny, and chain-verification outcomes.

```text
ardur claude-code-report [--home DIR] [--chain-dir DIR] [--keys-dir DIR]
                         [--verify-expiry] [--json] [--output FILE]
                         [--redact-paths]
```

`--verify-expiry` also enforces short receipt expiry windows during chain
verification (off by default so reports work on archived chains).

Each chain includes a redacted `actions` list with the requested tool/action
class, allow or deny verdict, policy backends, stable rule identifiers, signed
tool-call budget delta, and remaining action budget. Human output prints the
latest 20 summaries and a placeholder-only verification command. The report
does not expose raw policy-reason prose or tool arguments, and it does not claim
a monetary cost when the adapter supplied no trusted signed cost data.

When no local Claude Code hook receipts are present, the JSON report includes a
`next_steps` array and the human output prints a concise "Next steps" section:
configure `ardur protect claude-code`, run the printed
`claude --plugin-dir ...` command, then rerun `ardur claude-code-report`. These
hints use placeholders such as `<your-project>`, `<ardur-home>`, and
`<claude-code-plugin>`; they do not call Claude, contact a provider, or imply
visibility into provider-hidden actions.

If `--home`, `--chain-dir`, or `--keys-dir` is empty or whitespace-only, the
command fails closed with exit code `1` and prints a JSON response with
`ok: false`, matching `error`, `error_code`, and `condition` fields, a concise
`message`, a `detail`, and placeholder-only `next_steps`. The `condition` is one
of `claude_code_report_home_empty`, `claude_code_report_chain_dir_empty`, or
`claude_code_report_keys_dir_empty` depending on which argument failed. Omit the
optional argument to use the default local Ardur location; pass `.` explicitly
when the current working directory is intended.

If `--home` or `--keys-dir` points at an existing regular file, the command
fails closed with exit code `1` and prints a JSON response with `ok: false`,
matching `error` and `condition` fields set to `keys_dir_not_directory`, a
concise `message`, a `detail`, and placeholder-only `next_steps`. Validation
runs before any receipt file is read, so a rejected input leaves no artifacts
behind.

### `ardur gemini-cli-fixture`

Write a local-only Gemini CLI settings/context fixture and print a redacted
shareable context document with digests for the generated files.

```text
ardur gemini-cli-fixture [--home DIR] --project-dir DIR
                         [--chain-dir DIR] [--keys-dir DIR]
```

The fixture writes `settings.json`, `extensions/ardur-local/gemini-extension.json`,
and `GEMINI.md` under the selected local directories. It is a proof harness for
visible Gemini CLI hook/tool-boundary events; it is not a live-provider or
server-side enforcement claim. `--project-dir` is required because `GEMINI.md`
is project-specific and has no sensible isolated default; `--home`, `--chain-dir`,
and `--keys-dir` default to isolated Ardur local state when omitted.

If `--home`, `--chain-dir`, `--keys-dir`, or `--project-dir` points at an
existing regular file (or `--project-dir` is a dangling symlink whose target
does not exist), or any of `--home`, `--chain-dir`, `--keys-dir`, or
`--project-dir` is empty or whitespace-only, the command fails closed with
exit code `1` and prints a JSON response with `ok: false`, matching `error`
and `condition` fields, a concise `message`, a `detail`, and placeholder-only
`next_steps`. The `condition` is one of
`gemini_cli_fixture_home_empty`,
`gemini_cli_fixture_home_not_directory`,
`gemini_cli_fixture_chain_dir_empty`,
`gemini_cli_fixture_chain_dir_not_directory`,
`gemini_cli_fixture_keys_dir_empty`,
`gemini_cli_fixture_keys_dir_not_directory`,
`gemini_cli_fixture_project_dir_empty`, or
`gemini_cli_fixture_project_dir_not_directory` depending on which argument
failed. Validation runs before any fixture file is written, so a rejected input
leaves no fixture artifacts behind. Valid directory inputs are created or reused
as-is.

Additionally, `--home` and `--chain-dir` are validated for dangling-symlink or
non-directory parent components before `Path.resolve()` follows the link. A
`--home` or `--chain-dir` value whose parent chain crosses a dangling symlink
(a symlink whose target does not exist) returns
`gemini_cli_fixture_home_dangling_symlink_parent` or
`gemini_cli_fixture_chain_dir_dangling_symlink_parent` respectively. A
`--home` or `--chain-dir` value whose parent chain crosses an existing
non-directory returns `gemini_cli_fixture_home_parent_not_directory` or
`gemini_cli_fixture_chain_dir_parent_not_directory` respectively. The check
walks each parent of the un-resolved expanded path before `resolve()` or
`mkdir(parents=True)` can silently materialise the missing target. A valid
nonexistent path whose parents are all directories or symlinks to existing
directories is still accepted.

### `ardur gemini-cli-hook`

Run the local-only Gemini CLI pre-tool-call hook adapter. The hook reads one
JSON object from stdin, evaluates the active Mission Passport from
`ARDUR_MISSION_PASSPORT`, appends a signed receipt under
`ARDUR_GEMINI_HOOK_DIR` (or the default Ardur home), and prints a JSON result.

```text
ardur gemini-cli-hook [pre|--phase pre] [--keys-dir DIR]
```

If stdin is malformed JSON or parses to a non-object JSON value, the command
fails closed with exit code `2` and prints `block: true`, `ok: false`,
matching `error` and `condition` fields, a concise `detail`, and
placeholder-only `next_steps`. The recovery hints point to local commands such
as `ardur gemini-cli-fixture --project-dir <your-project>` and
`ardur gemini-cli-hook pre --keys-dir <keys-dir> < <gemini-hook-event-json-file>`.
They do not call Gemini, contact a provider, claim visibility into
provider-hidden actions, or require copying raw tokens or local private paths
into shared logs.

If stdin is a valid JSON object but no active Mission Passport is available,
the command also fails closed with exit code `2` and stdout JSON containing
`status: "deny"`, `block: true`, matching `condition`/`error` fields set to
`gemini_cli_hook_missing_active_passport`, and a `claim_boundary` stating that
no receipt was emitted because no valid Mission Passport was available. The
response emits no receipt before a valid passport exists, keeps stderr empty,
emits no traceback, and includes placeholder-only `next_steps` for issuing a
local Mission Passport, setting `ARDUR_MISSION_PASSPORT`, and rerunning
`ardur gemini-cli-hook pre --keys-dir <keys-dir> < <gemini-hook-event-json-file>`.
This missing-passport recovery path is local/no-key guidance only; it does not
call Gemini, contact a provider, or claim provider-hidden visibility.

`status=allow` means Ardur recorded evidence and left Gemini/user permission
flow authoritative. `status=deny` and `status=unknown` return a blocking result
for wrappers that fail closed. Unknown results are used for unmapped Gemini tool
schemas or other coverage gaps instead of silently treating insufficient
evidence as safe success.

If `--keys-dir` is empty or whitespace-only, the command fails closed with exit
code `2` and prints a JSON response with `block: true`, `ok: false`, matching
`error`/`error_code`/`condition` values of `path_arg_invalid`, a concise
`message`, a `detail`, and placeholder-only `next_steps` such as
`ardur gemini-cli-hook pre --keys-dir <keys-dir>`. The failure path keeps
stderr empty, emits no traceback, does not echo raw local paths or secrets, and
writes no receipt or chain artifact. Omit `--keys-dir` to use the default local
Ardur signing-keys location; pass `.` explicitly when the current working
directory is intended.

### `ardur gemini-cli-report`

Verify Gemini CLI hook receipt chains and emit a redacted local observability
report with allow/deny/unknown counts, chain verification status, coverage gaps,
and the explicit non-claims for provider-hidden reasoning/server-side tool calls.

```text
ardur gemini-cli-report [--home DIR] [--chain-dir DIR] [--keys-dir DIR]
                        [--verify-expiry] [--json] [--output FILE]
                        [--redact-paths]
```

When no local Gemini CLI hook receipts are present, the JSON report includes a
`next_steps` array and the human output prints a concise "Next steps" section:
create a local fixture with `ardur gemini-cli-fixture --project-dir <your-project>`,
configure Gemini CLI to use the generated local hook/settings, run a local
Gemini CLI command that triggers a hook, then rerun `ardur gemini-cli-report`.
These hints use placeholders such as `<your-project>`, `<ardur-home>`, and
`<chain-dir>`; they do not call Gemini, contact a provider, or imply visibility
into provider-hidden actions.

If `--home`, `--chain-dir`, or `--keys-dir` is empty or whitespace-only, the
command fails closed with exit code `1` and prints a JSON response with
`ok: false`, matching `error`, `error_code`, and `condition` fields, a concise
`message`, a `detail`, and placeholder-only `next_steps`. The `condition` is one
of `gemini_cli_report_home_empty`, `gemini_cli_report_chain_dir_empty`, or
`gemini_cli_report_keys_dir_empty` depending on which argument failed. Omit the
optional argument to use the default local Ardur location; pass `.` explicitly
when the current working directory is intended.

### `ardur codex-app-server-fixture`

Write a local-only Codex app-server config/schema/context fixture and print a
redacted shareable context document with digests for the generated files.

```text
ardur codex-app-server-fixture [--home DIR] --project-dir DIR
                               [--chain-dir DIR] [--keys-dir DIR]
```

By default the fixture writes under isolated Ardur local state, not the caller's
real `~/.codex`. It writes `config.json`, `ardur-host-event.schema.json`, and
`CODEX.md` under the selected local directories. This is an adoption/proof
harness for visible local Codex app-server or host-event-style fields only.
`--project-dir` is required because `CODEX.md` is project-specific and has no
sensible isolated default; `--home`, `--chain-dir`, and `--keys-dir` default to
isolated Ardur local state when omitted.

If `--home`, `--chain-dir`, `--keys-dir`, or `--project-dir` points at an
existing regular file (or `--project-dir` is a dangling symlink whose target
does not exist), or any of `--home`, `--chain-dir`, `--keys-dir`, or
`--project-dir` is empty or whitespace-only, the command fails closed with
exit code `1` and prints a JSON response with `ok: false`, matching `error`
and `condition` fields, a concise `message`, a `detail`, and placeholder-only
`next_steps`. The `condition` is one of
`codex_app_server_fixture_home_empty`,
`codex_app_server_fixture_home_not_directory`,
`codex_app_server_fixture_chain_dir_empty`,
`codex_app_server_fixture_chain_dir_not_directory`,
`codex_app_server_fixture_keys_dir_empty`,
`codex_app_server_fixture_keys_dir_not_directory`,
`codex_app_server_fixture_project_dir_empty`, or
`codex_app_server_fixture_project_dir_not_directory` depending on which argument
failed. Validation runs before any fixture file is written, so a rejected input
leaves no fixture artifacts behind. Valid directory inputs are created or reused
as-is.

Additionally, `--home` and `--chain-dir` are validated for dangling-symlink or
non-directory parent components before `Path.resolve()` follows the link. A
`--home` or `--chain-dir` value whose parent chain crosses a dangling symlink
(a symlink whose target does not exist) returns
`codex_app_server_fixture_home_dangling_symlink_parent` or
`codex_app_server_fixture_chain_dir_dangling_symlink_parent` respectively. A
`--home` or `--chain-dir` value whose parent chain crosses an existing
non-directory returns
`codex_app_server_fixture_home_parent_not_directory` or
`codex_app_server_fixture_chain_dir_parent_not_directory` respectively. The
check walks each parent of the un-resolved expanded path before `resolve()` or
`mkdir(parents=True)` can silently materialise the missing target. A valid
nonexistent path whose parents are all directories or symlinks to existing
directories is still accepted.

### `ardur codex-app-server-event`

Read one representative Codex app-server/host-event JSON object from stdin,
evaluate the active Mission Passport from `ARDUR_MISSION_PASSPORT`, append a
signed receipt under `ARDUR_CODEX_APP_SERVER_DIR` (or the default Ardur home),
and print a JSON result.

```text
ardur codex-app-server-event [--keys-dir DIR]
```

Malformed or non-object input returns `block: true` and exit code `2`.

If stdin is a valid JSON object but no active Mission Passport is available,
the command fails closed with exit code `2` and stdout JSON containing
`status: "deny"`, `block: true`, matching `condition`/`error` fields set to
`codex_app_server_event_missing_active_passport`, and a `claim_boundary` stating
that no receipt was emitted because no valid Mission Passport was available. The
response emits no receipt before a valid passport exists, keeps stderr empty,
emits no traceback, and includes placeholder-only `next_steps` for issuing a
local Mission Passport, setting `ARDUR_MISSION_PASSPORT`, and rerunning
`ardur codex-app-server-event --keys-dir <keys-dir> < <event-json-file>`. This
missing-passport recovery path is local/no-key guidance only; it does not call
Codex, contact a provider, prove live Codex cloud behavior, or claim
provider-hidden visibility.

`status=allow` means Ardur recorded local evidence and left Codex/user
permission flow authoritative. `status=deny` and `status=unknown` return a
blocking result for wrappers that fail closed. Unknown results are used for
unmapped Codex host-event schemas or other coverage gaps instead of treating
insufficient evidence as safe success.

If `--keys-dir` is empty or whitespace-only, the command fails closed with exit
code `2` and prints a JSON response with `block: true`, `ok: false`, matching
`error`/`error_code`/`condition` values of `path_arg_invalid`, a concise
`message`, a `detail`, and placeholder-only `next_steps` such as
`ardur codex-app-server-event --keys-dir <keys-dir>`. The failure path keeps
stderr empty, emits no traceback, does not echo raw local paths or secrets, and
writes no receipt or chain artifact. Omit `--keys-dir` to use the default local
Ardur signing-keys location; pass `.` explicitly when the current working
directory is intended.

### `ardur codex-app-server-report`

Verify Codex app-server receipt chains and emit a redacted local observability
report with allow/deny/unknown counts, chain verification status, coverage gaps,
and the explicit non-claims for live Codex cloud enforcement, provider-hidden
reasoning, sandbox isolation, universal CLI/eBPF/kernel capture, or production
enforcement.

```text
ardur codex-app-server-report [--home DIR] [--chain-dir DIR] [--keys-dir DIR]
                              [--verify-expiry] [--json] [--output FILE]
                              [--redact-paths]
```

When no local Codex app-server receipts are present, the JSON report includes a
`next_steps` array and the human output prints a concise "Next steps" section:
create a local fixture with `ardur codex-app-server-fixture --project-dir <your-project>`,
feed a local Codex app-server host-event JSON object through
`ardur codex-app-server-event --keys-dir <keys-dir> < <event-json-file>`, then
rerun `ardur codex-app-server-report`. These hints use placeholders such as
`<your-project>`, `<ardur-home>`, `<keys-dir>`, and `<event-json-file>`; they do
not call Codex, contact a provider, prove live Codex cloud behavior, or imply
visibility into provider-hidden actions.

If `--home`, `--chain-dir`, or `--keys-dir` is empty or whitespace-only, the
command fails closed with exit code `1` and prints a JSON response with
`ok: false`, matching `error`, `error_code`, and `condition` fields, a concise
`message`, a `detail`, and placeholder-only `next_steps`. The `condition` is one
of `codex_app_server_report_home_empty`,
`codex_app_server_report_chain_dir_empty`, or
`codex_app_server_report_keys_dir_empty` depending on which argument failed.
Omit the optional argument to use the default local Ardur location; pass `.`
explicitly when the current working directory is intended.

### `ardur preflight tool-server`

Inspect a strict JSON MCP/tool-server configuration before granting it
authority. The scanner is static and non-executing: it does not start commands,
import server code, resolve packages, read environment values or `envFile`
contents, or contact configured endpoints.

```text
ardur preflight tool-server --config FILE
    [--format json|markdown]
    [--output FILE]
    [--fail-on critical|high|medium|low|none]
    [--json] [--redact-paths]
```

The default JSON report is deterministic and conforms to
[`tool-server-preflight-report-v0.1.schema.json`](../specs/tool-server-preflight-report-v0.1.schema.json).
It includes a verdict, severity counts, redacted evidence, remediation, and a
deny-oriented capability-token/policy skeleton. Markdown contains the same
operator-facing findings. Reports never include the input path, literal
environment values, raw descriptions, full command arguments, or endpoint
URLs. `TS010` checks tool-level descriptions plus inline JSON Schema
description annotations under `inputSchema` and legacy `parameters`; unsafe
schema-member names in evidence paths are replaced by their SHA-256.

CI can select the lowest failing severity. Exit `0` means analysis completed
without reaching that threshold, exit `2` means analysis completed and reached
the threshold, and exit `1` means the input/output operation failed. The
default `--fail-on none` reports findings without failing a pipeline.

```bash
ardur preflight tool-server \
  --config examples/tool-server-preflight/risky-gemini.json \
  --format json \
  --fail-on high > preflight.json
```

`--output` uses an atomic owner-only file writer and prints a compact JSON
status envelope instead of the report. Input failures return stable conditions
such as `config_missing`, `config_malformed`, `config_duplicate_key`, and
`server_collection_missing` without echoing local paths or file contents. A
non-string inline schema description fails with
`tool_schema_description_invalid`.

Empty or whitespace-only path arguments (`--config`, `--output`) fail closed
before any file inspection or report writing. They exit non-zero and write
parseable stdout JSON with `ok: false`, stable `condition`/`error`/`error_code`
values of `path_arg_invalid`, a message, a detail, and placeholder-only
`next_steps` such as `ardur <command> --config <config>` and
`ardur <command> --output <output>`. The failure path keeps stderr empty,
emits no traceback, does not echo raw local paths or secrets, and writes no
report or status artifact to the current working directory. Valid non-empty
paths pass through to the existing `config_missing`/`config_malformed`/
`config_duplicate_key`/`server_collection_missing` input-failure checks; only
the empty/whitespace case is rejected before file inspection.

Supported v0.1 shapes are top-level `mcpServers`, VS Code-style `servers`, and
static `{name, tools}` manifests. A per-server `includeTools` list can seed a
closed tool catalog. Missing tool metadata is reported rather than discovered
dynamically. See the full
[`Tool-Server Preflight v0.1`](../specs/tool-server-preflight-v0.1.md)
contract and the
[`examples/tool-server-preflight/`](../../examples/tool-server-preflight/)
fixtures.

A clean report is not proof that a server is safe or behaves as declared.
Runtime Ardur policy, resolved-argument authorization, receipts, dependency
provenance, and external observation remain separate controls.

### `ardur posture scan`

Derive a local posture-index document from receipt chains, an optional
`ARDUR.md` profile, and an optional redacted no-key evidence bundle. The scan is
read-only: it does not write receipts, rotate keys, mutate profiles, or create
missing signing material. It reports only what local Ardur artifacts can support.

```text
ardur posture scan --receipts DIR_OR_JSONL
                    [--keys-dir DIR] [--profile ARDUR.md]
                    [--evidence-bundle bundle.redacted.json]
                    [--verify-expiry]
                    [--format json|markdown]
                    [--output FILE] [--json] [--redact-paths]
```

The JSON output uses `positioning=derived_local_evidence`. This is an honest
boundary label: the posture index summarizes signed local tool-call evidence,
chain status, policy verdict counts, unknown boundaries such as Bash subprocess
effects, profile digests, and redacted bundle metadata. It is not live
enterprise-wide discovery, provider-hidden visibility, kernel/process capture,
or proof of effects outside the captured tool-call boundary.

Credential-like values are emitted as `[REDACTED]`; local absolute paths are
replaced with stable `<PATH:...>` placeholders so reports can be shared without
leaking private workstation paths.

If `--receipts` is empty or whitespace-only, the command fails closed with exit
code `1` and prints a JSON response with `ok: false`, matching `error` and
`condition` fields (`posture_receipts_empty`), a concise `message`, a `detail`,
and placeholder-only `next_steps`. This prevents a silent fallback to scanning
the current working directory when the argument is accidentally left blank.
Existing receipt-chain directories and `receipts.jsonl` files remain valid
inputs; only the empty/whitespace case is rejected before scanning.

If `--keys-dir`, `--profile`, or `--evidence-bundle` is empty or
whitespace-only, the command fails closed with exit code `1` and prints a JSON
response with `ok: false`, matching `error` and `condition` fields
(`posture_keys_dir_empty`, `posture_profile_empty`, or
`posture_evidence_bundle_empty`), a concise `message`, a `detail`, and
placeholder-only `next_steps`. These optional arguments are read-only, so an
existing regular file remains a valid input; only the empty/whitespace case is
rejected to prevent silently scanning the current working directory.

When receipt evidence is missing, unverified because public keys are unavailable,
or broken by failed chain verification, the JSON output includes a `next_steps`
array and Markdown output prints a concise `## Next steps` section. These hints
use placeholders such as `<ardur-home>`, `<chain-dir>`, `<keys-dir>`, and
`<your-project>` to guide local recovery without leaking workstation paths. The
hints point users at local receipt production, key selection, and posture-scan
reruns; they do not call live providers, prove provider-hidden actions, repair or
reconstruct missing evidence, perform asset inventory, or claim kernel/process
capture.

When `--output FILE` is given, the scan result is written atomically to the
file instead of stdout. Empty or whitespace-only output paths fail closed with
`path_arg_invalid`, and directory paths are rejected before writing. The JSON
status summary includes `report_sha256` for integrity verification. The `--json`
flag is accepted as a no-op for CLI consistency.

### `ardur posture report`

Render a posture JSON document from `ardur posture scan --format json` as a
concise Markdown report, or re-emit it as formatted JSON.

```text
ardur posture report --input posture.json [--format markdown|json]
                     [--output FILE] [--json] [--redact-paths]
```

If `--input` is empty or whitespace-only, the command fails closed before path
conversion with exit code `1` and prints a JSON response with `ok: false`,
matching `error`, `error_code`, and `condition` fields
(`posture_report_input_empty`), a human-readable `message` and `detail`, and
placeholder-only `next_steps`. This prevents an accidental blank input from
being normalized to the current working directory.

If `--input` is missing, unreadable, a directory, malformed JSON, or JSON that
is not an object, the command fails closed with exit code `1`. JSON output
returns `ok: false`, matching `error` and `condition` fields, a human-readable
`message` and `detail`, and a `next_steps` array. Markdown output prints
`Error:`, `Detail:`, and a concise `Next steps:` section.

The recovery hints are local-only and placeholder-only. They tell the user to
create a posture JSON document with
`ardur posture scan --receipts <chain-dir> --keys-dir <keys-dir> --format json > <posture-json>`,
then rerun `ardur posture report --input <posture-json> --format json`. The
placeholders (`<chain-dir>`, `<keys-dir>`, and `<posture-json>`) are deliberate:
the report path does not print local absolute paths, raw tokens, private keys, or
provider credentials, and the hints do not call live providers, create missing
evidence, reconstruct private keys, prove provider-hidden behavior, or claim
kernel/process capture.

When `--output FILE` is given, the report is written atomically to the file
instead of stdout. Empty or whitespace-only output paths fail closed with
`path_arg_invalid`, and directory paths are rejected before writing. The JSON
status summary includes `report_sha256` for integrity verification. The `--json`
flag is accepted as a no-op for CLI consistency.

### `ardur latency-gate evaluate`

Load latency report JSON files from a directory, evaluate them against the
deterministic multi-report gate (ADR-027), and emit a structured verdict.

```text
ardur latency-gate evaluate --reports <reports-dir>
    [--threshold-ms 10.0] [--min-runs 3] [--percentile 95]
    [--format json|text]
```

The `--format` flag controls output format. `--output-format` is accepted as a
backward-compatible alias for `--format`.

The command reads every `*.json` file in `--reports`, parses each as a
machine-readable latency report (produced by the benchmark harness), and runs
the `GateProtocol` evaluator. The verdict is one of `pass`, `fail`, or
`inconclusive`. A `fail` is always emitted when any report has a functional
failure (the hook command exited non-zero or timed out), regardless of
latency. An `inconclusive` verdict is returned when fewer than `--min-runs`
valid reports are available.

**JSON output** (`--format json`, default) prints a top-level envelope
with `ok`, `verdict`, `decision` (the canonical gate output including
per-report results and aggregate p95), and `invalid_files` (files the loader
rejected, with reasons). Exit code is `0` on pass, `1` on fail, and `2` on
inconclusive.

**Text output** (`--format text`) prints a human-readable summary with
the verdict, aggregate p95, per-report one-liners, and the rationale.

If `--reports` is empty or whitespace-only, `--threshold-ms` is not a positive
finite number, `--min-runs` is less than 1, or `--percentile` is outside
1..100, the command fails closed with exit code `1` and prints a JSON response
with `ok: false`, `error_code`, `condition`, `message`, `detail`, and
placeholder-only `next_steps` (`latency_gate_reports_empty`,
`latency_gate_threshold_ms_invalid`, `latency_gate_min_runs_invalid`,
`latency_gate_percentile_invalid`).

If `--reports` does not exist, is not a directory, or report loading fails,
the command fails closed with exit code `1`
(`latency_gate_reports_dir_not_found`,
`latency_gate_reports_not_directory`, `latency_gate_load_failed`).

If gate evaluation or output formatting fails, the command fails closed with
exit code `1` (`latency_gate_protocol_invalid`,
`latency_gate_output_format_invalid`).

The `next_steps` hints are placeholder-only — they do not print local
absolute paths, raw tokens, private keys, or provider credentials.

## Where to look next

- [`../guides/ardur-personal-hub.md`](../guides/ardur-personal-hub.md) — the
  end-to-end Personal Hub walkthrough.
- [`../../python/README.md`](../../python/README.md) — install + protocol
  quickstart.
- [`../../plugins/claude-code/README.md`](../../plugins/claude-code/README.md) —
  the Claude Code plugin's own README, including receipt verification.
