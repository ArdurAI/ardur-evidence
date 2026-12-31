# Changelog

All notable changes to Ardur will be documented in this file.

## [Unreleased]

## [0.3.3] — 2026-12-31

### Security
- The Claude Code hook now checks more paths in Bash commands and complete
  path values in MCP input against the project folder. It refuses some
  ambiguous search patterns whose location it cannot verify, checks the
  project folder literally and keeps checking folder grants when a mission
  includes other kinds of resources. These added checks run on POSIX systems.
  Commands or tool input that name a top-level folder such as /tmp or /home
  may now be refused.
  The text check cannot reliably identify paths in here-documents or
  embedded programs, paths that depend on variables, substitutions or a
  change of directory, paths mentioned inside longer text, and program
  settings such as PATH or EDITOR. It does not provide a shell sandbox.

## [0.3.2] — 2026-12-28

### Security
- The hook now refuses built-in tools that Ardur has no description for,
  even when the mission allows every tool or names the tool explicitly.
  This includes `PowerShell` and `Monitor` for now. With a Protect section,
  the hook refuses these calls where it previously asked for approval.
  It also refuses misspelt built-in names that it used to treat as external
  tools. MCP tools are unchanged.
  Ardur now describes `AskUserQuestion`, `EnterPlanMode`, `ExitPlanMode`,
  `TaskCreate`, `TaskGet`, `TaskList` and `TaskUpdate` as having no side effect.
  Missions now allow these helpers and `TodoWrite` if the only thing blocking
  them was a limit to actions with no side effect, a zero limit on network reads,
  a forbid rule matching the old `<mcp>` target (alone or with `invoke`),
  or a Cedar rule blocking network reads or external tools.
  A forbid rule on `invoke` alone still blocks them.
  **Upgrade note.** Restart any long-running Ardur hook helper process after
  upgrading.
- Claude Code receipts for `MultiEdit` now record the edited file as the target
  and classify the call as a filesystem write. Forbid rules, Cedar policies,
  side-effect allowlists and per-class limits that are written about file writes
  or file paths now apply to `MultiEdit`; before this fix they did not match it.
  Rules written about external-tool calls or network reads no longer match it.
  The older built-in tools `NotebookRead` and `LS` are now described as file reads
  with their real path, so path rules apply to them; `BashOutput` and `KillShell`
  are now described as shell actions and `TodoWrite` as an action with no side
  effect, where before all three were described as network reads.
  A forbid rule on the `invoke` action class alone used to block `MultiEdit`,
  `LS`, `NotebookRead` and `BashOutput`. It no longer matches them because
  `MultiEdit` now uses `write` and the other three use `read`.
  Missions can now allow `LS`, `NotebookRead`, `BashOutput` and `KillShell`
  if only their old description as external tools making network reads
  blocked them. `KillShell` still uses `invoke` and now counts as a state change.
- The Claude Code hook now gives `MultiEdit`, `NotebookRead` and `LS` the same
  project folder check as `Read` and `Edit`. It previously allowed some paths
  in a neighbouring folder whose name begins with the project folder's name.
- The Claude Code hook now refuses file tool calls when the exact folder check
  cannot read the path, for example one containing a tab, a newline or a
  backslash. Such paths previously went through a looser text scan. This
  applies when the limit covers only existing folders whose names contain no
  `*`, `?` or square brackets, as `ardur protect` normally sets up.
- `ardur protect claude-code` now warns about names in Allow and Block that
  Ardur does not describe. Calls to those names are refused, but a misspelled
  Block entry can leave the intended tool allowed. Setup also warns about
  patterns with `*` in either list, except for `*` alone in Allow, and about
  MCP server names in either list that omit the tool name, with or without
  a trailing `__`. Setup still succeeds
  and reports the warnings in `loaded_policy` JSON. The Allow wildcard now reads
  “every tool Ardur describes”.

### Changed
- Deferring `jsonschema` saved 19–39 ms per cold hook call without schema validation in Python 3.10 and 3.13 containers (median paired savings across three entry points, 10 pairs per decision and entry point on each version). (#535)
- The Python issuer now refuses Mission Passport lifetimes over 30 days
  (2,592,000 seconds) at issue time. The verifier never honoured longer
  lifetimes past day 30. (#528)
- The allowed Python `spiffe` range now includes 0.4.x (`>=0.2,<0.5`).

### Fixed
- `POST /session/start` and `POST /sessions` now return HTTP 401 with
  `invalid_token` for Biscuit verification failures that previously returned
  HTTP 500, matching JWT passport rejections. (#541)
- The Go Cedar engine rejects malformed entity types in requests, entities and their parents before authorization. (#527)
- Ardur rejects SPIFFE IDs containing whitespace or control characters
  across supported Python `spiffe` versions. The `spiffe://` scheme remains
  case-insensitive. JWT-SVID verification returns the library's normalized
  SPIFFE ID and escapes non-printable characters in validation errors.
  Ardur also rejects IDs over 2048 bytes including `spiffe://`, or trust domains over 255 bytes. (#526)

## [0.3.1] — 2026-12-26

### Security
- `ARDUR.md` used to silently ignore section content below an unrecognized
  `#` line. This included rules activated as the old `safe-coding` template
  instructed. A note above the bullets in Allow or Block could leave the
  mode's default list in effect. Setup now stops and reports the line number
  of the `#` line when section content follows it. The template now uses
  one-line HTML comments. If you created a profile from the `safe-coding`
  template, re-run setup and follow the message.
  Setup now prints the policy it loaded so you can compare it with your profile.
  The summary cleans and shortens tool names and warns when the Cedar
  engine is missing or a Cedar policy cannot be parsed.
- `ARDUR.md`: a comment spanning several lines is now refused with its line
  number. Previously only its first line was skipped and the remaining lines
  were read as settings, contrary to the reference. One-line comments still
  work. Re-run `ardur protect claude-code --profile ...` after upgrading.

### Fixed
- `SPIREClient.WatchRotation` returns `ErrClosed` when a pending wait ends after `Close`, even if context cancellation woke it.
- `ardur anchor` reports receipts older than `--max-registration-delay-s`
  (default 86,400 seconds) as `refused` unless `--allow-stale-receipts` is set.
  Receipts with unknown age or issued more than 300 seconds ahead are `held`
  even with the override. JSON `pending` counts all bundles left in the queue,
  including both new result statuses. (#429)

### Changed
- `ARDUR.md` parsing is stricter. A profile is refused at setup, with the
  line number, if it has a comment spanning several lines, a comment on
  the same line as a setting or list item, or a line starting with `-->`.
  A trailing `-->` without `<!--` on that line is also refused, except
  inside a Cedar string or `//` comment.
  A one-line comment is also refused if it is indented with a tab or four
  or more spaces, or if text follows it.
  A leading byte order mark no longer hides the first line. Form feed,
  vertical tab and similar characters no longer split lines; only line
  endings do (LF, CRLF or CR). Edit the profile and re-run
  `ardur protect claude-code --profile ...`.
- Reduced per-call receipt verification cost in both host adapters. With
  1,000 receipts, median call time fell by 41% and 44% in a Python 3.13
  container (five calls per version on identical histories). Each call
  still verifies the full grant history. Issue #497 remains open.
- CI: the informational real-model showcase job now runs only on a manual
  run of the test workflow. It no longer runs on pushes to main.

## [0.3.0] — 2026-12-23

### Changed
- Security policy: state response aims (acknowledgement within 7 days), a
  90-day coordinated disclosure window, credit for reporters, and a
  good-faith safe harbour; security fixes target `dev` and the latest
  release.

### Fixed
- Keep enforced targets gated through session policy installation. The
  network fallback requires a confirmed listener before target execution.
- Gemini CLI and the Codex app-server fixture each enforce total and
  per-class call limits per passport (`jti`) across sessions and traces.
  Each adapter reads and locks only the active grant's traces. Old keys,
  expired grants and damaged journals from other grants no longer block
  calls. Reusing a session with a new passport starts a separate chain.
  Reissue active passports on upgrade because earlier flat journals are
  retained for offline verification only.
- Hooks defer the SPIFFE dependency until workload identity is requested.
  Its DSA import warning no longer reaches hook stderr with cryptography 51.

### Changed
- `--enforce` now aborts before launching the target if the mission has
  no policy dimensions the kernel can enforce. Previously it continued.
- In permissive seccomp mode, the run now fails if policy installation
  takes longer than the shim's ready timeout. Previously it continued.
- First use in a new project now defaults to `$HOME/.vibap`. Projects
  using that default share one signing identity. Fresh CI checkouts now
  use the runner's home keys instead of per-checkout keys. An existing
  project `.vibap` still wins over the home default, and `protect` still
  creates it. `VIBAP_HOME` takes precedence over `ARDUR_HOME`, which
  overrides even an existing project `.vibap`. To keep per-project keys,
  set `export VIBAP_HOME="$PWD/.vibap"` from the project root. Key creation
  reports the path and SPKI fingerprint. Both doctors warn about multiple
  signing directories.

### Added
- Add optional `## Protect` rules to local hook profiles. Protect files
  and folders, block common deletion, transfer and publishing commands,
  and record requests for confirmation in signed receipts. Local adapters
  without prompt support deny uncertain calls.

### Fixed
- Reduce unnecessary Protect prompts for local copies, moves, links,
  read-only searches and filters, formatter globs and conventional project
  scripts. Check forwarded write flags against the current tree and named
  paths. Resolve missing folder steps while retaining checks on real links.
- The CLI pre-call hook and app-server adapter now evaluate declared
  forbid rules and Cedar policies alongside native checks, with or without
  Protect. Previously both skipped additional policies. A matching veto
  can now block a call that previously passed.
- Check individual paths and URLs in text on explicitly listed MCP tools.
  Only Never send data out blocks a visible remote URL. Transfers and
  publishing inside the server remain outside visibility.
- In the personal-firewall template, replace the argument-wide
  `personal_secret_like_argument` rule with `personal_secret_like_content`.
  It checks new text, including patch additions, so removing a credential
  can pass. It catches more dotted and slash-containing tokens. Secrets
  under innocent names, split keys, encoded headers and short passwords
  can still pass. Update existing template rules and reissue the grant
  to adopt the change.
- Keep the Mission Passport signing identity when the public file is missing.
  Signing now stops if the private key is missing from a public-only directory
  or the files disagree. Verification still works with the public key alone.
  Ardur can read a private-key symlink if it resolves to a readable regular
  file with no group or other permissions (`0600` or stricter). It never
  writes through either key symlink or changes the target's permissions.
  Kubernetes Secret files are root-owned and `fsGroup` adds group permissions
  that Ardur refuses on a private key link. In non-root pods, use an init
  container to make a `0600` copy owned by the signing user.
  First use publishes only synced files. Without hard links it requires
  an atomic rename that refuses to overwrite an existing file.
  If a crash leaves a partial private key, Ardur refuses it. Stop signers,
  confirm this was first use with no public key, delete only the incomplete
  `passport_private.pem` and restart. A directory sync failure after publication
  now warns once and lets startup continue. File sync failures still stop it.
  Use `ardur recover-public-key --keys-dir DIR` to restore a missing public
  file and compare the printed fingerprint with a trusted key ID. Restart
  long-running signers after any key-file change. See [recovery steps](docs/reference/cli.md#mission-passport-key-setup-and-recovery).
- Refresh the proxy and demo images to Python 3.13.18. The proxy also
  updates Debian security packages, PyJWT, pyasn1 and SPIFFE, and removes
  pip and its bundled dependencies after checking the installation.
- Across the proxy, expand leading home references in paths and scope
  patterns alike. Text fields keep the ordinary resource scan. Unknown
  account names stay literal and `["**"]` skips home resolution.
- Respect host-specific path whitespace and preserve the reported working
  directory. Check implicit search roots by directory identity when spellings
  differ. Scan shell operands such as `~`, `~user`, `$HOME` and `"${HOME}"`
  while allowing simple `echo` and `printf` output. Check shell commands once
  without treating their generated display target as a file path.
- Check recognised forms of `cd` followed by `cat` or `head`.
  Glob directory-link checks are best effort. Listing a final link is allowed.
- For recognised forms the generic scan skips generated `target`, Write
  `content`, Edit `old_string` and `new_string`, NotebookEdit `new_source`,
  Grep `pattern`, literal `echo` and `printf` output, and, after their own
  selector checks, Glob `pattern` and Grep `glob`. Signed targets are unchanged.
- Publish passport public keys atomically with mode `0644` and create key
  directories with mode `0700` even under restrictive umasks. Loading,
  reporting and verification accept public-key symlinks to regular files,
  including Kubernetes Secret volumes. Warn about unsafe key directories
  and resolved target directories. Signing tries to remove group and other
  write access from directly opened public keys you own. A failed repair
  warns once per cached path and leaves private signing available. New key writes
  refuse public-key symlinks and leave their targets untouched.
- **Upgrade step.** Restart the Claude Code hook daemon before the next
  call. An older process can still append incompatible receipts. Start a
  fresh trace if a journal already contains mixed run nonces.
- Offline reports bound display labels after verification and redaction,
  including tool names, targets, denial reasons and policy outcomes.
  Shortened labels show the character count and SHA-256 of the original,
  omitting the digest when redaction changed the value or its display
  contains `[REDACTED]`. Verification errors identify failed checks without
  quoting evidence. Runtime correlation distinguishes markers from paths.
- Claude Code blocks unnamed pre-tool calls. The Claude Code, Gemini CLI
  and Codex app-server adapters request mode `0600` for new receipt journals
  and refuse symlinks and special files at the journal filename. Existing
  file permissions are unchanged. They refuse appends beyond 2 MiB per
  token, 8,192 entries or 64 MiB per journal. A blocked append records
  no receipt. Local wrappers must honor block responses.
- The proxy denies calls if the receipt fails schema validation, contains
  more than 1,024 policy outcomes or exceeds 2 MiB when signed. A refused
  receipt grants no authority. Retry a rejected delegation with a fresh
  request ID after correcting the cause.
- Gemini CLI and Codex app-server event commands exit 2 for every
  `block: true` response, including invalid input and path failures.
- Hook journals warn on stderr at 90% of either limit. The Claude Code pre
  hook also warns in `systemMessage` on a cached trace. Claude Code keeps
  the last 32 slots and 2 MiB plus one newline for observations. Start a
  new passport or trace when pre calls stop. Its state reader now accepts
  64 MiB. Update offline readers and v0.1 schemas before sharing journals
  above the previous 2,048-entry limit.
- Resource denials identify the blocked resource and show up to three
  allowed patterns. Each preview is redacted and limited to 120 characters.
  Filesystem exception text stays out of the reason.
- The native Linux hook client includes the C declaration for `time()`
  so strict C99 builds can install it.
- Hook receipts reuse the trace journal's run nonce across parallel calls,
  child activity and daemon requests. By default Claude Code uses the
  passport ID. Gemini CLI and the Codex app-server fixture prefer a
  session ID when provided. Use a distinct trace for each independent run.
- Hook timestamps record observation under the trace lock. Parent hashes
  cover the complete preceding compact token, including tokens over 16 KiB.
- Provider fixture journals now use a fresh nonce per invocation.
- The personal-firewall demo now requires the offline journal verifier to pass.
- The Go module and build workflows use Go 1.26.12. Updated the networking
  and JOSE dependencies.
- Clone instructions use the repository's actual `ardur-evidence` folder.
- The sensor descriptor-failure test restores shared OS functions before
  pytest output capture runs.

### Added
- Support levels (Supported, Preview, Lab) for retained repository parts, with
  source-linked limits and a source-derived inventory completeness test.
- `ardur verify --seal FILE` checks a signed session attestation against the
  journal: its `receipt_chain_head` must name the final receipt, so a journal
  with receipts removed from, or added to, its end fails with
  `receipt_chain_head_mismatch`. The report gains an optional `session_seal`
  section, and a report without a seal now lists that the end of the journal
  was not checked. `verify_attestation` accepts archival-replay options
  (`verify_expiry`, issuance-time skews) with unchanged defaults.
- Execution Receipts now carry a `kid` in the JWS protected header, closing a
  gap where the implementation did not meet its own published spec
  (`docs/specs/execution-receipt-v0.1.md` §9.1 has always said the header
  SHOULD include one). The value is content-addressed — the `sha256:<hex>`
  SPKI fingerprint of the signing key — so a verifier recomputes it from the
  public key it already holds, with no registry lookup and no network access.
  It reuses the same derivation that produces `spki_fingerprint` in offline
  verification reports, now shared via `vibap.key_fingerprint`.
  `verify_receipt` compares the header against the verifying key **only when
  `kid` is present**: receipts issued before this change carry none and verify
  exactly as they did before, with no format migration. A present-but-mismatched
  `kid` fails closed with `receipt_kid_mismatch`. The claim set is untouched —
  `kid` is header-only, so the v0.2 payload schema and its pinned JCS digest
  are unchanged. Scope is receipts only; passports and attestations are
  unchanged.
- `--output` flag added to `doctor`, `status`, `setup`, `doctor-claude-code`,
  and `protect claude-code` for atomically writing the JSON response to an
  owner-only file. Every other JSON-producing command (`verify`, `posture`,
  `preflight`, `telemetry`, `evidence correlate`, `run`, adapter reports)
  already had `--output`; these five personal/diagnostic commands were the
  last gap. The flag uses the same atomic owner-only writer as all other
  commands and returns a confirmation with `report_sha256`.
- `ardur latency-gate evaluate` now supports `--output` and `--redact-paths`,
  making it consistent with every other JSON-producing CLI command.

### Changed
- The repository was renamed from `ArdurAI/ardur` to `ArdurAI/ardur-evidence`
  on 2026-09-29, and the project is now called Ardur Evidence. Repository
  links, package URLs and the GitHub Pages address
  (`https://ardurai.github.io/ardur-evidence/`) point at the new name.
  Protocol identifiers (`ardur.*` schema names, `application/ardur.er+jwt`)
  and the Go module path are unchanged.

### Fixed
- Non-`EADDRINUSE` `OSError` from `ardur start` and `ardur hub` now produces
  structured JSON (`start_oserror` / `hub_oserror`) with `error_code`,
  `condition`, `detail`, and `next_steps` instead of a bare Python traceback.
  The `EADDRINUSE` case still uses the dedicated `start_port_in_use` /
  `hub_port_in_use` response.
- `ardur uninstall` now returns exit code 1 when the response `ok` field is
  `False`, instead of always returning 0.
- `ardur personal-firewall demo` now returns exit code 1 when the result `ok`
  field is `False` on the non-exception path, instead of always returning 0.
- `--output` write-failure error responses now include `condition`,
  `error_code`, `message`, and `next_steps` across **all** CLI commands that
  support `--output`. The 5 inline `verify` handlers, 3 adapter report
  handlers (`claude-code-report`, `gemini-cli-report`,
  `codex-app-server-report`), and `_handle_output_and_redact` (used by
  `issue`, `anchor`, `attest`, `setup`, `status`, `doctor`, `uninstall`,
  `protect claude-code`, `doctor-claude-code`, `latency-gate evaluate`) now
  share a single `_output_write_error_response` helper, completing full
  structured-error parity. Previously the verify handlers returned a minimal
  `error`/`detail` response and the report handlers had inconsistent
  `next_steps` shapes.
- `ardur evidence correlate` error responses now show the actual domain error
  message (e.g. `"runtime evidence input is empty"`, `"runtime evidence line 5
  is malformed JSON at column 10"`) instead of the raw Python class name
  (`"RuntimeEvidenceError"`). `_safe_exception_message()` now recognises
  `RuntimeEvidenceError` as a domain exception type with intentional user-safe
  messages, matching the treatment already given to `OfflineVerificationError`,
  `TelemetryExportError`, `TransparencyError`, and `KeyDirectoryError`.
- `ardur verify`, `ardur evidence correlate`, and `ardur telemetry export`
  now produce enriched structured JSON error responses (`error_code`,
  `condition`, `detail`, `next_steps`) for domain exceptions
  (`OfflineVerificationError`, `RuntimeEvidenceError`, `TelemetryExportError`,
  `KeyDirectoryError`, `FileNotFoundError`, `PermissionError`, `OSError`,
  `TypeError`, `ValueError`), matching the pattern used by all other CLI
  commands. Previously these three commands returned legacy minimal responses
  (`error` + `message` only), making programmatic error handling inconsistent
  across the CLI surface. The existing `error` and `message` fields are
  preserved for backward compatibility. The `next_steps` are tailored to the
  specific error code (e.g. `input_missing` → check journal path,
  `input_not_file` → use a regular file, `malformed_json` → validate JSON).
- `ardur run --json` input-validation errors from inside `run_governed`
  (e.g. invalid `--resource-scope`, unknown `--via` mode, or path-root
  validation failure) now produce structured JSON on stderr (`ok`, `error`,
  `error_code`, `condition`, `message`, `detail`, `next_steps`) matching the
  existing `FileNotFoundError` and `PermissionError` handlers. Previously
  these errors always printed a human-readable stderr line even with
  `--json`, making programmatic error handling impossible. The same fix
  applies to `NotImplementedError` (platform-unsupported features) and
  `KernelPolicyEnforcementError` (`--enforce` without kernel support).
- `ardur run --output` write failures now produce structured JSON error
  responses when `--json` is set (matching `issue`, `verify`, and all other
  sibling commands with `--output`). Previously the error was a terse
  `ardur run --output: <code>` string on stderr with no JSON structure,
  no `next_steps`, and no `error_code` — inconsistent with every other
  `--output`-bearing command. Without `--json`, the non-JSON path now also
  includes remediation guidance (`Next steps:`).
- fix(cli): reject empty/whitespace-only `--output` on `ardur run` before execution, preventing CWD pollution and late post-execution errors
- `ardur run` now rejects empty or whitespace-only command arguments (e.g.
  `ardur run -- ""` or `ardur run --mission "..." -- "   "`) with a clear
  error message and remediation hints instead of an unhandled
  `PermissionError` traceback (governance path) or a misleading
  "Hub unavailable" error (legacy Hub path). The guard now checks
  `not command[0].strip()` in both `run_governed_cli`,
  `run_governed`, and `run_under_hub`.
- `telemetry export` key-loading errors now show the actual cause (e.g.
  `"passport_public.pem is missing from the Mission Passport key directory"`
  or `"receipt public key was not found"`) instead of a generic
  `"The trusted receipt public key could not be loaded."` message. The
  `error` code remains `receipt_public_key_invalid`, but the `message` field
  now carries the real diagnostic via `_safe_exception_message(exc)`, matching
  the pattern already used by sibling commands `verify` and `evidence
  correlate`.
- `verify --token` and `verify --attestation-token` error responses now show
  the actual JWT error message (e.g. `"Signature has expired"`) instead of the
  raw PyJWT class name (`"ExpiredSignatureError"`) in the `detail` field.
  `_safe_exception_message()` now recognises `jwt.InvalidTokenError` subclasses
  as domain exception types with intentional user-safe messages, matching the
  treatment already given to `TransparencyError`, `KeyDirectoryError`,
  `OfflineVerificationError`, and `TelemetryExportError`. `InvalidKeyError` and
  other non-token `PyJWTError` subclasses are intentionally NOT included because
  they can surface key material or endpoint details.
- `verify <journal>` and `telemetry export <journal>` error responses now show
  the actual domain error message (e.g. "offline verification input was not
  found") instead of the raw Python class name (`"OfflineVerificationError"`).
  `_safe_exception_message()` now recognises `OfflineVerificationError` and
  `TelemetryExportError` as domain exception types with intentional user-safe
  messages, matching the treatment already given to `TransparencyError` and
  `KeyDirectoryError`. Previously, a user who passed a missing, empty, or
  malformed journal to `verify` or `telemetry export` got a `message` field
  containing only `"OfflineVerificationError"` with zero diagnostic value,
  while the `--token` / `--attestation-token` paths had rich, actionable error
  responses.
- `verify --attestation-token` error responses now use attestation-specific
  error codes (`invalid_attestation_token`, `attestation_public_key_missing`,
  `attestation_public_key_invalid`) and attestation-oriented `next_steps`
  pointing to `ardur verify --attestation-token` and `ardur attest`. Previously
  these error paths reused the passport error code
  (`invalid_passport_token`), passport-oriented messages ("Mission Passport
  public key"), and next_steps pointing to `ardur verify --token` / `ardur
  issue`, which was confusing for an auditor verifying a behavioral attestation.

### Added
- Add `--output` and `--redact-paths` flags to `issue`, `anchor`, and
  `attest` — the last three JSON-producing CLI commands that lacked them.
  Now every JSON-producing command supports writing the response to an
  owner-only file and replacing local absolute paths with stable
  placeholders. The flags share a `_handle_output_and_redact` terminal
  helper for consistent semantics across all protocol-path commands.
- Add `--attestation-token` flag to `verify` for independently verifying a
  behavioral attestation JWT and inspecting its signed claims. Previously,
  attestation JWTs could only be inspected from the `ardur attest` output at
  issuance time — there was no CLI path to verify a token after the fact. Now
  an auditor can run `ardur verify --attestation-token <jwt>` to confirm
  cryptographic integrity and see all signed claims including the verdict
  breakdown (`unknowns`, `insufficient_evidence`, `violations`,
  `denied_tools`). Supports `--output` for file-writing and `--redact-paths`
  for path-safe output, matching the established `verify --token` pattern.
- Sign the verdict breakdown (`unknowns`, `insufficient_evidence`,
  `violations`, `denied_tools`) into the attestation JWT itself. Previously
  these fields existed only in the unsigned governance summary dict — an
  auditor verifying only the signed JWT could not see *why* a session was
  non-compliant or which tools were blocked. Now the full honest-abstention
  verdict breakdown is independently verifiable from the signed token alone.
- Add `--redact-paths` flag to `verify`, `evidence correlate`,
  `telemetry export`, `posture scan`, `posture report`, and
  `preflight tool-server` for replacing local absolute paths in the
  JSON/file output with stable placeholders. This matches the
  established pattern from `claude-code-report`, `gemini-cli-report`,
  `codex-app-server-report`, and `run`. The flag affects both `--json`
  stdout output and `--output` file content. A warning is emitted on
  stderr when `--redact-paths` is used without `--json` or `--output`.
- Add `--redact-paths` flag to `claude-code-report`, `gemini-cli-report`,
  and `codex-app-server-report` for replacing local absolute paths in the
  JSON/file output with stable placeholders. This matches the established
  pattern from `run`, `status`, `doctor`, and `protect claude-code`. The
  flag affects both `--json` stdout output and `--output` file content.
- Add `--output` flag to `claude-code-report`, `gemini-cli-report`, and
  `codex-app-server-report` for writing the adapter report JSON to a file.
  This matches the established pattern from `verify`, `posture`, `preflight`,
  `telemetry`, `evidence correlate`, and `run`. The flag uses the same
  atomic owner-only writer and returns a success JSON with `output` path and
  `report_sha256` digest. Now every report-producing CLI command has
  `--output`.
- Add `--output` flag to `ardur run` for writing the governance result JSON
  to a file. Works with or without `--json`: without `--json`, the
  human-readable summary is shown on stderr and the JSON is written to the
  file; with `--json`, both stderr and file receive JSON. When `--redact-paths`
  is also given, the file content has local paths replaced with stable
  placeholders. This completes the `--output` contract across ALL
  report-producing commands (`verify`, `posture`, `preflight`, `telemetry`,
  `evidence correlate`, `run`).
- Include `exit_signal` and `exit_hint` in `ardur run --json` output. The
  top-level JSON result now includes `exit_signal` (POSIX signal name, e.g.
  `"SIGKILL"`, or `null`) and `exit_hint` (human-readable string, e.g.
  `"killed by SIGKILL"`) so programmatic consumers can detect signal kills
  without reimplementing the detection logic or digging into
  `process_lifecycle`. Previously these were only in the human-readable text
  summary.
- Surface denied tool names in the human-readable governance summary. When
  a session has denials, the summary now shows `denied   Tool1, Tool2`
  (up to 5 unique tools, with a `(+N more)` suffix) so the user can see
  *which* tools were blocked without opening receipts. The full list is
  also available in `--json` output as `summary.denied_tools`.
- Annotate non-zero exit codes with a human-readable hint in the governance
  summary. Signal-killed processes show `agent exit  137 (killed by SIGKILL)`
  instead of bare `137`; other non-zero exits show `(non-zero exit)`.

### Fixed
- Parameterize the malformed-token error message in `ardur verify` so
  `--attestation-token` failures say "Behavioral attestation token could
  not be verified" instead of the misleading "Mission Passport token could
  not be verified." The `--token` (passport) path is unchanged.
- Include `denied_tools` in `--json` output (`summary.denied_tools`). The
  previous release added the field to the human-readable summary but the
  JSON consumer path (`_summary_for_json`) was not updated, leaving the
  CHANGELOG claim unfilled for programmatic consumers.
- Normalize signal-killed exit codes to POSIX convention (`128 + signal`).
  Previously, when a governed child was killed by a signal (SIGKILL from a
  duration-budget timeout, SIGTERM, etc.), the wrapper returned the raw
  negative value from `proc.wait()`, which `sys.exit()` wrapped to an
  unexpected code (e.g. `-9` → `247` instead of `137`). This broke shell
  `$?` and `&&` / `||` patterns.
- Surface aggregate child resource usage in the human-readable governance
  summary. When descendant processes have per-child CPU/RSS metrics, the
  summary now shows `child cpu N.NNNs (user Xs / sys Ys)` (summed across
  children) and `child max rss N MB` (maximum child RSS). Children without
  metrics are skipped gracefully.
- Capture per-child CPU time and RSS in host-observer descendant snapshots.
  Each child process entry in `process_lifecycle.children` now includes
  `cpu_user_s`, `cpu_system_s` (cumulative CPU time from psutil), and
  `rss_bytes` (current resident set size) — zero-privilege, point-in-time at
  snapshot. Fields are omitted gracefully when psutil cannot read them (zombie,
  permission denied).
- Include aggregate governance `summary` block in `ardur run --json` output.
  Programmatic consumers (CI pipelines, scripts) using `--json` now see
  `scope_compliance`, `elapsed_s`, `unknowns`, `insufficient_evidence`,
  `violations`, `delegation_count`, and `children_spawned` — the same
  aggregate verdict breakdown that `format_summary` renders in the
  human-readable text output. Previously these fields required iterating
  every receipt and re-deriving the totals.
- Capture CPU time and peak memory usage in host-observer lifecycle
  evidence. `cpu_user_s`, `cpu_system_s`, and `peak_rss_bytes` are now
  recorded via POSIX `getrusage(RUSAGE_CHILDREN)` delta around the
  launched process — zero-privilege, no polling. The human-readable
  summary now shows `cpu   N.NNNs (user Xs / sys Ys)` and
  `peak rss   N.N MB` lines.
- Show scope compliance status in the `ardur run` human-readable
  summary. A `scope   full` or `scope   violated` line now appears
  right after the tool-call counts, surfacing the session-level
  compliance verdict that was previously visible only in JSON output.
- Show governance session elapsed time in the `ardur run`
  human-readable summary. An `elapsed   N.NNNs` line now appears
  before notes, giving users the session wall-clock duration at a
  glance.
- Show honest-abstention verdict breakdown in the `ardur run`
  human-readable summary. When the governance session has non-zero
  `unknowns`, `insufficient_evidence`, or `violations` counts, the summary
  now includes a `verdicts   N violation, M unknown, K insufficient` line
  so users can immediately see honest-abstention categories without parsing
  JSON output.
- Show delegation count and child sessions in the `ardur run`
  human-readable summary. When the governance session includes
  subagent delegations (`delegation_count > 0`), the summary now
  includes a `delegations   N requested (M child sessions)` line so
  users get immediate visibility into multi-agent runs without parsing
  JSON output.
- Show duration budget usage in the `ardur run` human-readable summary.
  When lifecycle evidence includes `duration_budget_s`, the process line
  now appends `budget Xs/Ys (Z%)` or `budget exceeded` so CI/automation
  consumers can detect runaway processes without parsing JSON output.
- Show descendant process count and max depth in the `ardur run`
  human-readable summary. When host-observer lifecycle evidence includes
  captured descendants (direct children, grandchildren, etc.), the summary
  now includes a `descendants   N captured (max depth D)` line so users
  get immediate visibility without parsing JSON output.

### Changed
- Suppress `kernel link` and `kernel policy` lines in the `ardur run`
  human-readable summary when no kernel daemon correlation is active.
  These lines previously always appeared with "kernel correlation disabled
  by caller" noise even when no daemon was configured. They now show only
  when kernel correlation is available or a kernel policy tier was applied.

### Fixed
- Replace bare `except ... pass` blocks in child-process snapshot with
  `contextlib.suppress` for clearer intent. Remove unused `import pytest`
  and unused local variable in `test_child_resource_attribution.py`.
  Resolves CodeQL #377–#380 (all quality-only, no security severity).
- Fix `test_real_child_process_produces_nonzero_cpu` assertion: `ru_maxrss`
  is a high-water mark (not cumulative), so its delta can legitimately be 0
  when prior test-subprocesses already set a higher mark. Relaxed to
  non-negative; CPU-time assertions remain strict-positive.

### Security
- Redact local paths in `_build_process_lifecycle_evidence` at the source
  via a new `_redact_process_lifecycle` helper that layers
  `_redact_local_path_embedded` with `redact_local_path_text`, before the
  evidence is signed into the ES256 attestation token. Previously
  the `command`, `run_command`, `cwd`, and `children[*].command` fields
  carried unredacted absolute paths that were cryptographically signed
  into the attestation JWT, permanently embedding the user's home dir,
  project layout, temp paths, and child argv in shareable evidence.
- Add `violations` count to `_build_summary` and `_child_lifecycle_summary`
  so VIOLATION decisions (credential compromise, chain tampering) are
  distinguishable from routine DENY verdicts in session summaries and
  child-lifecycle rollups. Previously VIOLATION was silently folded into
  the aggregate `denials` count with no separate audit trail.
- Ensure `_child_lifecycle_summary` default dict includes
  `unknowns`, `insufficient_evidence`, and `violations` keys on all
  error paths (missing child_jti, child session unavailable) so
  downstream consumers do not encounter `KeyError`.
- Sanitize child-lifecycle exception messages to use `type(exc).__name__`
  instead of raw `str(exc)`, preventing internal state from being signed
  into attestation evidence on error paths.
- Unify `_redact_local_path_string` with `redact_local_path_text` so
  `--redact-paths` also catches `file://` URIs, percent-encoded
  separators, and arbitrary local absolute paths under unknown roots
  (e.g. `/opt/…`). The previous hand-rolled regex pass only covered a
  fixed list of known roots and leaked the broader path class.
- Propagate `unknowns` and `insufficient_evidence` verdict counts from
  child session summaries in `_child_lifecycle_summary`, closing a
  verdict-taxonomy sibling-sweep gap after the `UNKNOWN` Decision enum
  was added.
- Bump `cryptography` upper bound from `<50` to `<51` to pull in
  `50.0.0`, which fixes CVE-2026-69247 (PKCS#7 EnvelopedData
  decryption Bleichenbacher oracle via distinguishable errors). The
  previous `<50` cap pinned Ardur to the vulnerable `49.0.0` release.
- Close catch-all `str(exc)` leak paths in the Personal Hub HTTP handler,
  the VIBAP proxy GET handler (which had no exception guard at all), the
  native messaging host, and `hub_request()` so unhandled exceptions
  return generic safe messages (`internal server error`, `hub_error`)
  instead of leaking raw Python internals, filesystem paths, or crypto
  library details to API consumers. Full exceptions are now logged for
  operator triage via `logger.exception()`.
- Route CLI error paths (`_verify_failure_response`,
  `cmd_evidence_correlate`, `_cmd_verify_receiver_attestation`,
  `cmd_telemetry_export`) through `_safe_exception_message()` so generic
  built-in exceptions (`OSError`, `TypeError`, `ValueError`) are
  sanitized to class name only while domain exceptions with safe
  messages are preserved.
- Detect PKCS#8 private keys in the root-level protect artifact scanner so
  leaked private-key material is flagged alongside existing PEM detection
- Cover hook-lifecycle runtime artifacts in `.gitignore` (receipt chains,
  governance log, state directory, daemon socket, seccomp markers)
- Harden daemon filesystem paths with `O_NOFOLLOW`, restrictive umask, and
  tighter socket directories so symlink-based attacks and world-readable
  artifacts are blocked before the daemon accepts connections
- Platform-abstract the daemon umask setter for Windows portability so the
  security-hardened path builds across OS targets
- Use validated (trimmed) socket and seccomp-socket paths consistently in
  `ardur-kernelcaptured` and `ardur-exec-shim` and guard non-positive
  `--prune-interval` / negative `--guard-ready-timeout` before daemon
  startup so raw flag pointers cannot bypass validation at bind/log/mkdir
  sites
- Reject whitespace-only `--api-token` on `proxy start` before the auth
  header is constructed, mirroring the existing `start --api-token` and
  `kill-switch --api-token` whitespace guards
- Bump `google.golang.org/grpc` v1.82.0 → v1.82.1 for GO-2026-6061 (xDS
  RBAC and HTTP/2 transport server vulnerabilities)
- Reject dangling-parent-symlink path confusion on `run`, `setup`, and
  `protect claude-code --home` so a symlinked parent cannot silently
  materialize Ed25519 keys, mission JWTs, state, and the governance log
  at an unintended resolved target
- Sanitize SPIFFE library internals (e.g. segment-parse errors) and AAT
  decoder text from proxy HTTP error responses so `PermissionError`
  messages that reach 403 bodies use fixed codes
  (`peer_jwt_svid_verification_failed`, `parent_token_aat_validation_failed`,
  `aat_mission_resolution_failed`) instead of leaking library stack text
- Sanitize cryptography library internals (e.g. `Could not deserialize
  key data`, `asn1` errors) from proxy HTTP 400 error responses so
  `holder_public_key_pem` validation failures use the fixed code
  `holder_public_key_pem_invalid` instead of leaking PEM-decoder text
- Fix KeyError crash in offline verification (`_verdict_label`) and
  telemetry export severity map when a receipt chain contains an
  `unknown` verdict. The `unknown` verdict was added as a first-class
  outcome for honest observation-gap abstention, but the verdict label
  dict and OTel severity map were not updated, causing crashes that
  broke post-hoc verification and telemetry export. This was a
  denial-of-audit vector: an attacker who could trigger `unknown`
  verdicts could crash post-hoc verification paths.

### Added
- Add `UNKNOWN` as a first-class `Decision` enum value in the governance
  proxy, representing a genuine observation gap where the verifier
  observed the call but the evidence is structurally outside the capture
  boundary. This is the honest-abstention outcome — distinct from
  `INSUFFICIENT_EVIDENCE` (transient operational failure). Unknown
  decisions are fail-closed DENY with
  `metadata.x-ardur.verdict=unknown` and counted as denials in the
  session summary.
  fixture-module `_status_from_verdict` to map `unknown` verdicts to
  `"unknown"` status, and updates receipt v0.2 schema description from
  "Tri-state" to "Four-state verifier result."
- Capture zero-privilege host-observer process-lifecycle evidence for
  every `ardur run -- <cli>` launch. The launched root process's PID,
  command, started-at timestamp, wall-clock duration, exit code, and
  exit signal are now recorded in the governance result's
  `process_lifecycle` field and surfaced in both `--json` output and
  the human-readable summary. The `capture_tier` field honestly marks
  this as `"host-observer"` — root-process lifecycle only — so
  consumers never mistake it for full process-tree capture (which
  requires eBPF daemon correlation). This works with any CLI on
  macOS/Linux without any host plugin API dependency.
- When adapter wrapping transforms the argv before launch (Claude Code
  `--plugin-dir` injection, seccomp shim, launch-gate wrapping), the
  actual argv is now captured in the lifecycle evidence's `run_command`
  field alongside the original `command` field. This lets consumers
  distinguish "what the user asked to run" from "what the OS was told
  to execute." `run_command` is omitted when identical to `command`
  (the common `via=env` case). Both fields are redacted under
  `--redact-paths`.
- Capture the absolute working directory (`cwd`) the launched process
  was started in as part of the host-observer lifecycle evidence. This
  lets consumers reproduce the filesystem context of the run. The `cwd`
  field is redacted under `--redact-paths`.
- Host-observer process-lifecycle evidence now enumerates descendant
  processes recursively (direct children, grandchildren, etc.) instead
  of only direct children. Each descendant entry includes `depth` (0 =
  direct child) and `parent_pid` so consumers can reconstruct the full
  process-tree structure from the flat snapshot list. Depth is capped at
  16 and total count at 500 to prevent runaway recursion. The
  `capture_boundary` string honestly describes this as a point-in-time
  snapshot, not a real-time exec/fork event stream.
- Sign host-observer lifecycle evidence into the session-final attestation
  token. The `process_lifecycle` object (root_pid, command, run_command,
  cwd, duration_budget_s, started_at, wall_clock_s, exit_code, exit_signal,
  capture_tier) is now injected as a `process_lifecycle` claim in the
  ES256-signed attestation JWT, making the lifecycle evidence
  cryptographically verifiable in the attestation chain. The claim is
  omitted when no lifecycle evidence is available (backward-compatible).
- Add `SyntheticKernelReceiptVerdictUnknown` constant in the Go
  kernelcapture correlator and wire daemon-restart-gap and
  coverage-unknown events to emit verdict `"unknown"` instead of
  `"insufficient_evidence"`. This mirrors the Python receipt's
  first-class `"unknown"` verdict for honest observation-gap
  abstention, completing the cross-language consistency of the
  five-state Decision taxonomy (compliant, denied, blocked,
  insufficient_evidence, unknown) across both Python and Go receipt
  surfaces.
- Update v0.1 protocol specifications (verifier-contract,
  execution-receipt, conformance-profiles, EAT-profile,
  governance-telemetry, idm-extension, offline-verification-bundle,
  auditbench-evaluation-protocol) to include `unknown` in the verifier
  codomain alongside `compliant`, `violation`, and
  `insufficient_evidence`. Updates the DRP decision-projection mapping
  to include `unknown → DENY with metadata.x-ardur.verdict=unknown`.
  Historical "tri-state" references are preserved in the v0.2 extension
  note and precursor citation. This completes end-to-end alignment of
  the honest-abstention `unknown` verdict across the receipt schema,
  governance enforcement, security model, Go correlator, coverage map,
  and protocol specifications.
- Add `--output` flag to `ardur verify` so the JSON explorer report can be
  atomically written to an owner-only file instead of printing to stdout,
  matching the `--output` contract on `evidence correlate`, `posture scan`/
  `report`, `preflight tool-server`, and `telemetry export`. Works on all
  verify sub-paths (token, offline journal, anchor bundle, receiver
  attestation). Prints a confirmation JSON with `report_sha256` to stdout.
- Add `--json` flag to `ardur run` governance path that emits the result as
  machine-readable JSON to stderr (session id, permits/denials, attestation
  digest, receipt paths). stdout is reserved for the child process output so
  pipe chains like `ardur run --json -- pytest 2>governance.json` work cleanly.
  The JWT-like attestation token is omitted; use `attestation_digest` instead
- Add `--redact-paths` flag to `ardur run --json` that replaces local absolute
  paths (`home`, `passport_path`, `receipts_path`, `correlation.daemon_socket`,
  `correlation.cgroup_path`) with stable placeholders (`<tmp>`, `<home>`,
  `<var-folders>`, `<run-ardur>`, `<cgroup>`) so JSON output is safe to share
  in CI artifacts or bug reports without leaking the filesystem layout
- Add `--redact-paths` flag to `ardur status`, `ardur doctor`, and
  `ardur doctor-claude-code` so the hub status `home` field and any local
  paths in the JSON output are replaced with stable placeholders before
  sharing in CI artifacts or bug reports
- Add `--redact-paths` flag to `ardur protect claude-code --json` so the
  10+ path-bearing fields in the success response (`home`,
  `active_passport`, `plugin_dir`, `run_command`, `claims.resource_scope`,
  `claims.cwd`, etc.) are replaced with stable placeholders before
  sharing in CI artifacts or bug reports
- Add `--redact-paths` flag to `ardur setup` and `ardur uninstall` so
  local paths (`home`, `config`, `launch_agent`, `would_remove`,
  `removed`) are replaced with stable placeholders before sharing in
  CI artifacts or bug reports
- Accept `--json` as a no-op flag on always-JSON personal-path commands
  (`status`, `doctor`, `doctor-claude-code`, `setup`, `kill-switch`,
  `uninstall`) so users who expect `--json` (present on `run` and `verify`)
  do not get `unrecognized arguments: --json`. Output is identical with
  and without the flag.
- Accept `--json` as a no-op flag on always-JSON protocol-path commands
  (`issue`, `attest`, `anchor`) for the same CLI consistency reason.
- Accept `--json` as a no-op/override flag on the remaining JSON-emitting
  commands (`telemetry export`, `preflight tool-server`, `posture scan`,
  `posture report`) so the full CLI accepts `--json` uniformly. For
  `posture scan` and `posture report`, `--json` is equivalent to
  `--format json`.
- Emit machine-readable JSON latency reports with raw sample distributions,
  recomputable percentiles (median/p95/p99), functional outcome classification
  (stage + native exit/errno), separate functional-failure and threshold-
  violation fields, and runner metadata from an explicit allowlist only.
  Reports are written as atomic 0600 files and uploaded as CI artifacts with
  `if: always()` and bounded retention.
- Add `ardur latency-gate evaluate` CLI command that loads latency report
  JSON files from a directory, runs the deterministic multi-report gate
  evaluator (ADR-027), and emits a structured pass/fail/inconclusive verdict
  with per-report detail. Supports `--threshold-ms`, `--min-runs`,
  `--percentile`, and `--output-format json|text` for CI integration.
- Accept the `--json` flag on `ardur evidence correlate` and
  `ardur latency-gate evaluate` for consistency with all other
  JSON-emitting commands. These commands already emit JSON by default;
  the flag is a no-op accepted for DX consistency so users are not
  surprised by argparse rejections.
- Add help text to `personal-firewall demo --json` so the flag is
  documented in `--help` output like all other `--json` flags.
- Rename `latency-gate evaluate --output-format` to `--format` for
  consistency with every other `--format`-bearing command
  (`evidence correlate`, `telemetry export`, `posture scan/report`,
  `preflight tool-server`). `--output-format` is retained as a
  backward-compatible alias.
- Add `--max-retries 3` and `--retry-wait-time 5` to the lychee
  link-check CI workflow so transient network timeouts and rate-limit
  responses do not produce spurious exit-2 failures on otherwise
  clean link-check runs.
- Add retry logic to the ``test_http.py`` HTTP test helpers so
  ``TimeoutError`` from the local proxy thread under CI parallel-matrix
  load does not cause spurious test failures. Timeout increased from
  5s to 10s with up to 3 retries on transient connection errors.
- Add `--output` flag to `posture scan` and `posture report` for
  consistency with `evidence correlate`, `telemetry export`, and
  `preflight tool-server`, which all support atomic file output via
  the shared `write_report()` helper (rejects symlinks, directories,
  and nonexistent parent directories).
- Extend `preflight tool-server --fail-on` exit-2 semantics to cover
  config parse errors (malformed JSON, empty server collections), so
  CI pipelines using `--fail-on` catch broken configs at the same
  threshold as security findings. When `--fail-on` is `none` (default),
  config errors preserve the exit-1 behavior.
- Add `unknown` as a first-class receipt verdict for honest abstention when
  evidence is structurally absent (observation gaps, unobserved side effects).
  Distinct from `insufficient_evidence` (verifier tried but couldn't evaluate)
  — `unknown` means the verifier observed the call but cannot determine
  compliance because evidence is structurally outside the capture boundary.

### Docs
- Update `STATUS.md` and `docs/coverage-map.md` to document the direct-child
  process enumeration added to the host-observer lifecycle tier. The capture
  boundary is now accurately described as "root-process + direct children only
  — not the full recursive process tree."
- Add Decision taxonomy section to `docs/security-model.md` documenting the
  five-state governance decision model (`PERMIT`, `DENY`, `VIOLATION`,
  `INSUFFICIENT_EVIDENCE`, `UNKNOWN`) and the distinction between
  `INSUFFICIENT_EVIDENCE` (transient operational failure, retryable) and
  `UNKNOWN` (structural observation gap, not retryable). Both fail-closed.
- Add five-state Decision taxonomy summary to `STATUS.md` so the top-level
  status document reflects the `unknown` verdict alongside
  `insufficient_evidence` as first-class receipt outcomes.
- Update `README.md` AuditBench scoring description from "tri-state" to
  "four-state" (`compliant`, `violation`, `insufficient_evidence`,
  `unknown`) to match the updated v0.1 protocol spec codomain.

### Changed
- Exclude `worktrees/` from Hugo source-mirror sync so generated documentation
  cannot accidentally absorb worktree-local build state
- Add a Python minimum-version check to `conductor-bootstrap.sh`,
  `check-local.sh`, and `setup-dev.sh` so fresh macOS users with system
  Python 3.9 get a clear error message before confusing tracebacks
- Make the Claude Code latency benchmark CI-environment-aware so shared
  GitHub Actions runners do not report false failures for thresholds that
  assume Apple Silicon local performance

### Fixed
- Fix `_build_summary` in the governance proxy to count `Decision.UNKNOWN`
  as a denial. When the `UNKNOWN` verdict was added to the five-state
  Decision taxonomy, the summary's denials tuple was not updated — an
  `UNKNOWN` event would silently pass uncounted, understating the aggregate
  denial count and incorrectly reporting `scope_compliance: full`. The
  summary now also breaks out `unknowns` and `insufficient_evidence` as
  separate count fields for audit clarity.
- Standardise JSON-mode exit codes: all `--json` error paths now exit 1
  (argparse errors, `ardur run` legacy hub errors, handler validation
  errors). Previously argparse errors exited 0 and `run` legacy hub errors
  exited 2/126/127 depending on the failure class. Non-JSON exit codes are
  unchanged. A JSON consumer can now reliably check `$?` for success/failure.
- Fix argparse missing-required-argument errors so they honour the `--json`
  contract. When `--json` is set, `attest`, `anchor`, `issue`,
  `evidence correlate`, `telemetry export`, `preflight tool-server`,
  `posture scan`, and the top-level command selector now emit a structured
  JSON error (`{"ok": false, "error": "argument_error", ...}`) to stderr
  instead of the raw argparse usage block with exit code 2.
  Non-JSON behaviour is byte-identical (usage text + exit 2).
- Fix `ardur run --json` legacy hub-streaming error paths: when `--json` is
  set without `--mission` (the legacy hub path), structured JSON errors
  are now emitted to **stderr** instead of human-readable text, keeping the
  stdout=child / stderr=governance JSON contract consistent across both
  paths (missing command, empty `--home`, session-start failure,
  policy-check failure, and policy-blocked)
- Fix `ardur run --json` pre-execution error output streams: budget
  validation errors (`--max-tool-calls`/`--max-duration-s`) now emit
  structured JSON to **stderr** (not stdout) and command-not-found /
  command-not-executable errors emit structured JSON when `--json` is set,
  keeping stdout reserved for child process output as documented
- Remove unused imports and dead monkey-patch scaffolding flagged by
  CodeQL (`py/unused-import`, `py/unused-local-variable`) in
  `test_protect_scope_parent_symlink.py` and `test_proxy_api_token_ws.py`
  so the static-analysis surface stays clean
- Reject empty or whitespace-only `type=Path` arguments in sibling CLI
  entry-point modules (`receiver_attestation_fixture`,
  `provider_adapter_fixture`, `drp_conformance`, `policy_conformance`)
  so they fail closed before file IO instead of silently resolving to the
  working directory
- Reject empty or whitespace-only `-out` in `benchcheck` and the path
  argument in `enforce-verify` before file operations
- Reject whitespace-only `--signing-key` in the operator reconciler so
  `loadSigningKey` is not called with a blank path
- Resolve cross-package `conftest` imports so `pytest` collection works from
  the repository root, not only from `python/`
- Eliminate `InsecureKeyLengthWarning` from the forged-JWT test fixture by
  using a 53-byte wrong secret (still fails verification, no warning)
- Preserve MIC conformance claims across delegation: `derive_child_passport`
  now inherits and validates the closed MIC policy bundle
  (`conformance_profile`, `receipt_policy`, `tool_manifest_digest`) on
  supported child derivation, enforcing exact parent-aware verification.
  Incomplete or partial MIC bundles now raise `PermissionError` during
  delegation, matching the fail-closed rule in
  `docs/specs/ardur-drp-mapping-v0.1.md` §3.3.
- Resolve CodeQL `py/unused-local-variable` in `proxy.py` by hoisting
  `tracker`/`operator_id` initialization before the `if`/`else` block and
  removing the redundant `else` branch.
- Restore full local lint hygiene: resolve all pre-existing Ruff and
  ShellCheck findings and add a regression guard for the selected-Python
  graph compile path.
- Harden the MIC showcase test suite: issue signed MIC-State and
  MIC-Evidence passports, assert exact fail-closed outcomes, and reflect
  annotated failures in the test footer.
- Preserve each original assistant turn around its ordered tool calls in
  multi-tool transcript tests, emit current Ollama tool-result fields, and
  fail honestly on rejected follow-up turns.
- Enforce fail-closed evaluation semantics in tests: only explicit
  `PERMIT` produces success; `DENY` is denied; missing or unusable
  evidence is unknown.
- Convert showcase class-scoped fixtures to `@classmethod` form so
  class-wide setup is preserved after pytest 10 removes instance-method
  fixture support.
- Normalize Ollama tool-call transcript formats in the test harness.
- Preserve `errno` across cleanup in the compiled Claude Code native client
  binary so receive timeouts, EINTR, connection resets, and I/O failures
  are distinguishable via sanitized stderr diagnostics (exit codes 11 and
  21 now emit `stage`/`errno`/symbolic name/`strerror`; EINTR is retried
  with a bounded deadline; `setsockopt` return is checked).
- Reject empty or whitespace-only `type=Path` arguments in
  `claude-code-daemon` and `claude-code-hook` so they fail closed before
  file IO.
- Guard the `python/pyproject.toml` grep in `conductor-bootstrap.sh` and
  `check-local.sh` with a `-f` existence check so fixture-repo contract
  tests that run in temp directories without `pyproject.toml` do not fail
  under `set -e`.
- Validate `--webhook-port` range (1–65535) before server start.
- Reject empty or whitespace-only path arguments in `proxy` startup
  (`--keys-dir`, `--state-dir`, `--log-path`) before key/state/log
  materialization.
- Reject non-positive `--max-requests` before daemon startup.
- Reject out-of-range `--port` with a structured error before bind.
- Validate empty or whitespace-only `nargs` list elements on
  `ardur issue --allowed-tools`, `--forbidden-tools`, and
  `--resource-scope` so blank entries cannot silently widen scope.
- Reject whitespace-only `flag.String` values in remaining Go daemon and
  command binaries (`ardur-agent-recognition-benchmark`,
  `ardur-agent-recognition-eval`, `ardur-exec-shim`,
  `auditbench-oracle`, `auditbench-label`, `ardur-seccomp-smoke`).
- Reject whitespace-only `--budget` in
  `ardur-agent-recognition-benchmark`.
- Reject whitespace-only `--signing-key` in the operator reconciler.
- Trust the Personal Hub's pinned self-signed TLS certificate in
  `status`/`doctor` clients so HTTPS loopback works without manual
  `--hub-url` overrides or certificate warnings.
- Resolve `hub_url` from the Personal Hub config (mirroring `hub_token`
  resolution) so `status` and `doctor` connect over HTTPS when the Hub
  serves TLS, without requiring an explicit `--hub-url` flag.
- Display the resolved `hub_url` in `doctor` hub check detail instead of
  the argparse default, so diagnostic output reflects the actual endpoint
  being queried.
- Reject whitespace-only `--api-token` on `kill-switch` before the network
  call, mirroring the existing `start --api-token` and
  `status`/`doctor`/`desktop-observe --hub-token` whitespace guards.
- Reject empty or whitespace-only `--home` on `ardur run` before the
  working directory is polluted with signing keys, governance log, and
  state files.
- Reject `--receipt-log` pointing to a directory or nonexistent file on
  `ardur anchor` before transparency-log processing.
- Document the `receipt_log_not_file` error code in the `ardur anchor`
  CLI reference.
- Align `ardur run` receipts path with the canonical `receipts.jsonl`
  filename so the governance summary no longer prints a `receipts_log.jsonl`
  path that never exists.
- Emit a structured error when a governed command cannot launch on
  `ardur run` instead of a bare traceback.
- Use `contextlib.suppress` for the `doctor` hub-URL display fallback so
  a transient display-resolution failure does not trigger a CodeQL
  `py/empty-except` alert.
- Reject `--home` and `--chain-dir` dangling-parent-symlink on
  `gemini-cli-fixture` and `codex-app-server-fixture` before fixture
  artifacts are written at a symlink-resolved target.
- Reject `--keys-dir` dangling-parent-symlink on `protect claude-code`
  before Ed25519 key generation.
- Reject `--scope` dangling-parent-symlink on `protect claude-code`
  before JWT issuance.
- Document `--home` and `--chain-dir` dangling-parent-symlink conditions
  in the fixture CLI reference.
- Emit a structured `start_port_in_use` / `hub_port_in_use` JSON error when
  `ardur start` or `ardur hub` cannot bind the configured port instead of
  leaking a raw `OSError: [Errno 48] Address already in use` traceback.
- Emit a structured JSON error with `error_code` / `message` / `detail`
  when `ardur kill-switch` cannot reach the proxy instead of leaking raw
  urllib internals (`<urlopen error [Errno 61] Connection refused>`).
- Classify Rekor transparency-log transport errors into structured
  `error_code` / `message` / `detail` triples instead of leaking raw
  urllib exception strings from `ardur anchor`.
- Sanitize `str(exc)` interpolation in conformance, daemon, run-bridge,
  transparency, and CLI output paths so raw exception messages
  (including filesystem paths) cannot leak into JSON error responses.
- Sanitize `str(exc)` in `receiver_attestation` envelope and MCP document
  loaders (`load_receiver_envelope`, `load_json_document`) so
  `FileNotFoundError` paths and parser internals are replaced with the
  exception class name in structured error output.
- Warn when `--redact-paths` is passed to `ardur run` without `--json`
  instead of silently ignoring it, so users do not believe local paths
  were redacted from the human-readable summary (they are not — path
  redaction applies only to the `--json` governance output).
- Catch `OSError` (e.g. read-only filesystem, permission denied) during
  key-directory creation in `ardur issue --keys-dir` so it returns a
  structured JSON error (`keys_dir_unreachable`) instead of leaking a
  raw Python traceback with filesystem paths.

## [0.2.0] — 2026-07-22

### Security
- Fail closed on every Claude Code `PreToolUse` processing error instead of
  allowing an action to continue after governance fails
- Update `golang.org/x/text` to the reviewed CVE-fixed release
- Constrain the published Python `dev` extra to `pyasn1>=0.6.4,<0.7`, excluding
  versions affected by CVE-2026-59884, CVE-2026-59885, and CVE-2026-59886;
  primary-source links, reproducible checks, and the live-metadata limitation
  are recorded in `docs/release-evidence-v0.2.0.md`
- Reject empty or whitespace-only path and flag values across Python verifier,
  evidence, telemetry, hook, fixture, Hub, profile, and Go command boundaries
- Scope Biscuit authority-baseline queries explicitly to the issuer-signed
  authority block and reject duplicate required or optional scalar facts
  instead of selecting a row by dependency-defined ordering; verified by
  `test_verify_preserves_special_authority_values_with_explicit_scope` and
  `test_verify_rejects_duplicate_authority_scalar`
- Reject holder-authored Biscuit blocks that widen tool, deny-list, resource,
  side-effect, budget, time, delegation, lineage-parent, or working-directory
  authority while preserving valid transitive attenuation
- Label exported actor/verifier identity as signed receipt claims while
  explicitly reporting that the detached exporter did not verify SPIFFE
  workload identity
- Add an opt-in verifier-clock maximum-age policy for offline evidence bundles,
  bound future-dated receipts by explicit skew, and report that age checks do
  not provide one-time replay protection
- Revoke path and network allowlist entries dropped by a BPF-LSM policy update
  before publishing its managed-generation gate, and abort the update if a
  stale entry cannot be removed
- Scan inline tool `inputSchema` and legacy `parameters` description annotations
  for instruction injection without treating instance defaults/examples as
  schemas or exposing unsafe schema-member names
- Bind each seccomp listener handoff to the registered root process's
  daemon-observed PID/start-time identity instead of accepting any peer on the
  daemon-wide UID/GID allowlist
- Serialize the Linux daemon's BPF policy-map handle lifetime so startup,
  health, in-flight mutations, tier withdrawal, and close cannot race
- Make the Linux cgroup-ownership verifier independently fail closed when a
  non-root handshake has no resolvable peer PID, preserving the upstream
  `SO_PEERCRED` identity gate as defense in depth
- Pin Biscuit holder verification to a server-owned issuer key, JWT-SVID trust
  bundle, and audience; require configured binding on every presentation; and
  reject caller-supplied roots plus non-`jwt-svid` bundle keys
- Require RFC 8785 canonical payload bytes for versioned Execution Receipt v0.2 JWTs while preserving explicit legacy v0.1 verification
- Keep the upstream RFC 8785 package as a declared dependency with an attributed Apache-2.0 fallback for dependency-less source-checkout runners
- Bind the final action-receipt JWT hash and kernel loss/kill-switch rollup in the signed behavioral attestation
- Redact kernel-capture daemon, MCP gateway, OPA backend, content safety scanner
- Strip hardcoded provider version pins from Gemini/Claude hooks
- Remove internal fixture/hashing helpers in favor of stdlib

### Added
- Kernel-bound script-launcher fingerprinting for opt-in Linux agent
  recognition: an optional non-enforcing BPF-LSM observer captures bounded
  original-object identity, mutable cmdline is confined to locator duty behind
  `openat2` plus `statx` equality, launcher digests bind to allowlisted final
  interpreter profiles, and unsupported shapes return explicit fail-low labels
- Real-Linux paired agent-recognition overhead and loss benchmarking with
  deterministic CI/release profiles, authenticated daemon health counters,
  raw AB/BA observations, privacy-bounded digested reports, and reviewed-budget
  enforcement
- Bounded native Linux executable fingerprint matching for opt-in agent
  recognition, with a daemon-owned versioned registry, pidfd plus
  `/proc/<pid>/exe` resolution, fixed asynchronous workers, explicit health
  counters, and privacy-safe observe-only results
- Add a versioned sanitized agent-recognition corpus, deterministic evaluator,
  95% Wilson intervals, stable error IDs, exact corpus/registry digests, and a
  maintained-corpus CI gate without making population-accuracy claims
- Opt-in, observe-only Linux AI-agent launch recognition with a versioned
  exact-name registry, separate in-kernel `comm` and successful-exec basename
  prefilters, operator class overrides, script-launcher smoke coverage, and
  explicit low-confidence identity boundaries
- Personal action-firewall profile and one-command provider-free ASK/DENY proof
- Readable Claude Code action summaries with signed action-budget evidence
- Execution Receipt v0.2 schema, embedded package copy, and canonical golden fixture
- Comprehensive E2E showcase test suite (28 tests, 7 layers)
- Live adversarial scoreboard and continuous harness
- Multi-backend policy evaluation (Native, Cedar, OPA)
- Deny-wins semantics with tri-state verifier
- Session end with attestation token issuance
- Concurrent session evaluation proof
- Phase 2 daemon custody scaffold
- Claude Code and Gemini CLI hook integrations
- Posture detector for agent behavioral profiling

### Changed
- Make root `AGENTS.md` the canonical public agent contract and add a staleness
  gate for derived guidance
- Complete the documented CLI surface across operator and evidence workflows
- Route source-install quickstarts through the supported `setup-dev.sh` path
  instead of fragile ad-hoc virtual-environment commands
- Complete the bounded Linux agent-recognition evidence contract with separate
  name-only and synthetic content-fingerprint corpus strata, fail-closed
  match/mismatch transition gates, independently supplied launcher-interpreter
  inputs, and exclusive same-worker post-panic terminal-accounting proofs
- Claude Code hook rewired to stdlib hashlib/datetime
- Gemini CLI hook generalized beyond hardcoded version contracts
- Proxy kernel capture integration removed
- check-local.sh made resilient to missing knowledge-graph script
- Removed stale adversarial test-results directory from tracking

### Fixed
- Keep the fresh-user evidence harness out of gitignored virtual-environment
  symlink trees and resolve the tested Ardur version from the harness environment
- Tolerate non-object Claude Code tool input and response payloads without
  crashing the hook
- Require explicit fixture project directories and remove unused locals and
  imports reported by the release CodeQL quality scan
- Keep the reference-paired agent-recognition benchmark active during release
  promotion by falling back to the reviewed v0.3 same-VM reference used to
  calibrate v0.4 evidence when the `main` target predates the daemon
- Replace the yanked Python `build` 1.5.1 release-tool pin with the non-yanked
  1.5.0 predecessor; `docs/release-evidence-v0.2.0.md` records the auditable
  PyPI metadata check and its revalidation boundary
- Keep ignored Python package `build/` and `dist/` output out of generated Hugo
  source pages so release builds cannot make source-sync checks order-dependent
- Replace the nonexistent `make reproduce` testing instruction with runnable
  repository, protocol, and maintained-corpus release gates
- Keep seccomp listener ownership in one goroutine and wake cancellation through
  a dedicated eventfd, preventing listener teardown from closing a reused
  control-connection descriptor
- Prevent torn `PolicyMaps` reads and use-after-close during BPF-LSM guard
  startup, degradation, and shutdown; reject late guards after seccomp fallback
- Reject attacker-signed JWT-SVIDs even when their SPIFFE ID matches the
  Biscuit holder claim; `svid_bound=true` now requires pinned-root verification
- Enforce cumulative direct-hook tool-call budgets from verified receipt chains
- Compose mission-declared policy backends in the direct Claude Code hook
- Canonicalize persisted forbid-rule hashes and key them by actual mission ID
- CI baseline repair after AskUserQuestion landing
- Claude AskUserQuestion hash handling
- Gemini hook contract aligned with CLI 0.44.1

## [0.1.0] — 2026-05-01

### Initial Public Release
- Tri-state verifier: Allow, Deny, InsufficientEvidence
- Signed receipt-chain evidence (JWT-based)
- Claim-bounded evidence bundles for observed AI-agent action boundaries
- Policy evaluation with mission declarations and delegation grants
- Execution receipts with verifiable audit trail
- Lineage budget enforcement
- Rate limiting and kill-switch
- SPIRE/SPIFFE-based workload identity
- Biscuit-based capability tokens
- Cedar policy language backend
- Native policy backend
- Prometheus metrics
- Helm chart skeleton
