# Known Limitations

This page distinguishes documented product boundaries from implementation bugs.

## Launch behavior and signing keys

With `--enforce`, a mission with no kernel-enforceable policy dimensions
now aborts before the target starts. Earlier versions continued. Even in
permissive seccomp mode, policy installation must finish before the shim's
ready timeout. A slower installation now fails the run instead of continuing.

On first use in a new project, commands using the default key home now
use `$HOME/.vibap`. This shares a signing identity across projects. Fresh
CI checkouts use the runner's home keys instead of creating per-checkout
keys. Jobs sharing a persistent runner home can therefore reuse an identity.

The lookup order is `VIBAP_HOME`, then `ARDUR_HOME`, then an existing
`$PWD/.vibap`, then `$HOME/.vibap`. In particular, `ARDUR_HOME` overrides
an existing project directory. Without an override, `protect` still creates
the project's `.vibap`. To keep separate keys, run
`export VIBAP_HOME="$PWD/.vibap"` at the project root before first use
and set it again for each new shell or CI job.

## Research and foundation surfaces not yet broad runtime claims

- semantic judging and behavioral fingerprinting are library-only prototypes:
  neither is wired into `python/vibap/proxy.py`, so their outputs are not
  authoritative governance verdicts
- the semantic judge returns `UNSURE` on exceptions; behavioral fingerprinting
  defaults to `policy="fail_open"`, where a definite `FAIL` rejects but
  `UNSURE` proceeds. A custom enforcement integration must deliberately choose
  `policy="fail_closed"` and accept its provider-availability trade-off
- behavioral templates are the intended deterministic direction, but broad
  marketing claims still require template coverage and L5 evidence
- streaming reconciliation and active revocation primitives exist, but broader
  framework-live proof remains a follow-on for some surfaces
- manual reconciliation is implemented at an API-first foundation layer; richer
  operator UX is follow-on work
- TEE support is not yet a general hardware-rooted production claim until real
  vendor quote verification and proof-of-possession artifacts exist
- nested attestation primitives exist, but framework-level end-to-end evidence
  still needs expansion
- fast HMAC is intentionally not a cross-organization non-repudiation tier

## Local hook resource checks

For simple absolute POSIX project scopes, the hook resolves named paths
before dispatch. A hard link inside a project can share file contents with
a name outside it. The original scan still applies to multiply linked files.
A permit establishes neither inode ownership nor protection against a later
path swap.

For a missing folder, the hook checks the remaining names lexically.
For example, `missing/../report` is checked as `report`. Existing links
still need to resolve, including links encountered after that parent step.
There is a race between the check and the operation. Another process could
create the missing folder as a link and redirect the operation. Use
filesystem isolation when another writer can change the tree.

The CLI pre-call hook and app-server adapter previously ran native checks
and optional Protect rules only. Both now use the same policy evaluator
as the pre-use hook for mapped calls, even without Protect. Declared
forbid rules and Cedar policies can veto a call. A nonmatching policy
leaves the native decision in place. Cedar requires the optional
`cedarpy` dependency. An unavailable backend or failed policy integrity
check blocks the call.

Gemini CLI and the Codex app-server fixture each count permitted calls
for the active passport (`jti`) across all sessions and traces in that
adapter's receipt directory. Starting another session preserves both the
total and per-class limits. The adapter stores each signed trace under
`<adapter directory>/<sha256(jti)>/<trace directory>/receipts.jsonl`.
It locks the grant before the trace and holds both locks through verification,
the budget check and the receipt append. Each call verifies every receipt
already recorded for the active grant again, so calls take longer as the
grant's history grows. A new passport starts from an empty history. An
unreadable or invalid journal blocks that grant alone. A new passport starts
a new chain even if the session ID stays the same.

Reissue active passports when upgrading from the flat directory layout.
Earlier journals remain available for offline verification and do not
contribute to the new counters. Separate adapters and receipt directories
do not share counts. Local accounting cannot detect deletion or rollback.

Policies see each host's own tool names, such as `write_file` or
`apply_patch`. A Cedar or forbid rule written against Claude Code names
such as `Write` or `Bash` does not match Gemini CLI or Codex calls.

The personal-firewall template replaces the argument-wide
`personal_secret_like_argument` rule with `personal_secret_like_content`.
This **defense-in-depth** check examines new file and notebook content,
replacement text and added patch lines. A credential present only in an
old string, patch context or removed line no longer triggers it.
The rule also recognizes private-key headers and token shapes in shell
commands, and examines nested MCP payload strings when those tools are
separately allowed. The template itself blocks shell and network tools.

The check looks for private-key headers (including PGP and PuTTY), paired
JWK `kty` and `d` members, case-sensitive token shapes and explicit
credential markers. Short assignments to `password`, `api_key`, `api-key`
and `access_token` require a quoted literal after `=`. For other
assignments, including YAML and JSON, it requires a secret-like name
and at least 20 token characters with Shannon
entropy of at least 3.5 bits per character. It skips likely paths, dotted
identifiers, UUIDs, recognized prefixed digests and integrity hashes for
this test. Shell commands never get the entropy test.

A sample key header, unrelated `kty` and `d` fields, or a random identifier
under a secret-like name can still trigger a denial. Secrets under innocent
names, split keys, encoded headers, short passwords and credentials that
look like paths or identifiers can pass. The rule does not reconstruct
the resulting file or inspect what a command generates. Replace the old
template rules and reissue the grant to adopt this behavior. Custom `arg_contains` rules
still search the entire serialized argument object.

For restricted scopes, the Claude Code hook trims path and selector inputs
using ECMAScript whitespace and line terminators, including U+FEFF. The
Gemini and Codex adapters deny ambiguous padding on file paths. Leading
format characters that remain after trimming are rejected. The working
directory retains its exact spelling. An implicit search needs an existing
in-scope directory. A symlinked parent can be checked by its resolved path.

Home expansion applies across the proxy, including direct callers. Path
fields, standalone path-shaped tokens and scope patterns recognise `~`,
`~/...`, `~name/...` (letters A–Z or a–z, digits, dot, underscore or
hyphen), and a leading `$HOME` or `${HOME}` component. An unknown account
stays a relative name subject to the same scope and link checks. The
local account database and home must agree with the host. When `HOME` is
unset and a scope pattern uses `~` for the current home, every call is denied,
even if it has no path or matches another grant. The sole grant `["**"]` skips
home resolution and the implicit directory check. Other input checks still apply.

Prose and data fields keep their existing resource scan without home
expansion. This can still reject embedded paths. Other environment variables
and embedded dollar signs remain literal.

Glob and Grep selector checks are best effort. The hook checks the fixed
prefix, then walks up to 4,096 directory entries. It treats a directory
segment containing `[` or `{` as matching every name and folds case on
macOS. This can reject a selector the host would match more narrowly.
A final name can be listed even when its link points outside.

Recursive `**` descends real directories and checks explicit directory
steps at each depth. For `**/name` with a literal leaf, `**/*` or a terminal
`**`, an outside directory link encountered during descent causes denial.
For filtered searches such as `**/*.ts`, unrelated links do not veto the
whole project. The check does not enumerate linked trees to find matches.
A host following such links may reach a match the hook missed.

An outside directory link detected before the cap still denies. If the walk
runs out of entries or cannot finish, the original scan decides. This avoids
denying a project just because a dependency tree is large. That scan can
miss links beyond the cap or reject harmless inputs. A permit does not
establish that every match was checked.

The shell check recognizes literal output and a narrow single-file read,
optionally after one successful directory change. It assumes ordinary shell
builtins and the host's reported working directory. It cannot observe shell
startup changes, aliases, later expansion or subprocess effects. Other commands
retain the generic resource scan. It checks unquoted `~` and `~name`, plus
unquoted or double-quoted `$HOME` and `${HOME}`, with or without a path
suffix. Simple `echo` and `printf` output can print these names. Assignment
words such as `dd if=~/x`, complex quoting and substitutions can escape this
check. The scan can block harmless text and cannot
prove shell confinement. Generic proxy calls, including those made through
`ardur run`, cannot establish a built-in tool schema from a name alone.

## Protect rules

In Cedar policy text, the profile parser skips complete one-line comments,
refuses an opener at the start of a line without a closer, and keeps comment
markers later in a line as text. It refuses a trailing `-->` without
`<!--` on the same line unless the marker is inside a Cedar string or
`//` comment. A rendered Markdown view may hide lines
that Ardur still reads, so do not use HTML comments to disable part of a
Cedar policy.

The [optional profile rules](reference/ardur-md-profile.md#protect) check
visible inputs before a local tool runs. They rely on the reported working
directory and filesystem at that instant. Case and Unicode comparisons
err on the side of blocking aliases. Ambiguous paths and multiply linked
file operands can be blocked even when harmless. With a Never read rule,
a search checks linked directories too. Dangling links expose no contents.
The hook asks if a link reaches a protected path or a directory that could
contain one, or if it cannot safely resolve the target. It also asks for
ambiguous hard links or when a search would need to inspect more than
4,096 entries per root, including entries in linked directories. A file or
link can still change between checking and use.

Shell checks recognize common spellings of deletion, redirection, copying,
editing, reading, network transfer and publishing commands. They do not
interpret a full shell language. Unknown scripts, substitutions and pipelines
into a shell can require review. Aliases, option syntax, wrappers, expansion,
environment settings and executable substitutions can hide effects.

- **Copies and moves.** A copy checks visible sources and destinations,
  including the source name under an existing destination folder. A move
  also changes the source name, so Never delete files requests confirmation
  even within one folder. A link can expose a new name for the same data.
  Future changes to its target remain outside the check.
- **Search and printing.** Simple read-only `find` expressions check each
  search root and any `-newer` reference. Only a limited set of printing
  and substitution forms in `sed` and printing forms in `awk` are recognized.
  Script files, execution and output commands can require review.
- **Project scripts.** The names `test`, `lint` and `typecheck` assume a
  trusted project, just like `npm test`. Forwarding `--fix`, `--fix-only`,
  `--write`, `-w` or `--fix-dry-run=false` checks the current tree for
  possible writes as well as any named paths.
  A project can define any command behind those names, including uploads
  or deletion.
- **MCP tools.** Listing an exact `mcp__server__tool` name under
  `## Allowed tools` trusts that server and its reported tool name.
  The hook checks path-shaped mapping keys and values at every depth.
  In prose it checks individual path-like words and remote URLs. This can
  miss filenames containing spaces, a bare protected name in prose such as
  `rm -rf release`, a path wrapped in markdown emphasis or typographic
  quotes, and Windows-style separators. It can also mistake an example path
  for a target.
  It checks Never read for local read names and both Never read and
  Never change for other names, including mixed verbs. A bare name that
  does not exist can be missed. A wildcard grant supplies no such trust.
  **Never send data out and Never publish cannot be enforced on listed
  MCP tools.** Ardur cannot see what the server does. Never send data out
  blocks visible remote URLs, but the server can send or publish data
  without a URL, ignore a path or resolve it elsewhere.
- **Working directory.** The hook tracks simple `cd` steps within a command.
  If a command ends with `cd` and the shell keeps the new directory, the
  host must report that directory as `cwd` on the next call. The hook
  cannot recover a missing or stale working directory from earlier calls.
- **Project settings.** Check mode can still write files. The hook looks
  for Ruff fix settings, but does not inspect mypy `cache_dir`, flake8
  `output-file`, golangci-lint `issues.fix` or TypeScript `tsBuildInfoFile`
  with `incremental` enabled. A project can redirect caches, reports or
  build state into a restricted folder, or enable source edits.
  A Cargo `--config` file is checked as a read. Its contents can select
  programs that the hook cannot see.
- **Formatters.** The hook checks visible targets for `black`, `ruff format`,
  `prettier --write`, `gofmt -w`, `cargo fmt`, `eslint --fix`, `rustfmt` and
  `clang-format -i`. It assumes the current folder for a write with no
  target. A simple star glob checks the entire folder before the first
  wildcard. This can require review even if the suffix would exclude a
  protected file. Configuration, plugins and workspace discovery can change which
  files a tool touches.
- **Git history.** With Never read, unbounded content requests like
  `git show`, `git diff`, `git log -p`, `git log -L`, `git grep`, `git blame`,
  `git cat-file` and `git archive` can require review. The hook looks up
  the nearest `.git` directory or file for repository-relative `REV:path`
  arguments. A missing root requires review. Checking visible paths cannot trace
  earlier names, object contents or copies of protected data.
- **Repository configuration.** Even `git status` can run a command via
  `core.fsmonitor`. A diff can run `diff.external` or textconv filters.
- **Transfers.** Never send data out blocks `curl`, `wget`, `ssh`, `scp`,
  `sftp`, `nc`, `ncat`, `socat`, `telnet`, `ftp`, `git push` and `rsync` with a
  colon in an argument. It also blocks a visible `://` argument on `aws`,
  `gsutil`, `rclone`, `az`, `http`, `httpie`, `git`, `gh`, `docker`, `npm`, `pnpm`,
  `yarn`, `twine`, `poetry`, `cargo` and `gem`. Other clients, implicit
  endpoints and subprocess traffic have no general transfer check.
- **Install and fetch.** Never read or Never send data out requests review
  for `git fetch`, `git pull`, npm, pnpm and yarn `install` or `ci`, pip and
  Poetry installs, `uv sync`, `uv pip install`, `uv pip sync`, `cargo fetch`
  and `go mod download`. Explicit denials still win. Package installation
  can execute third-party code. Even local builds, tests, linters and Git
  hooks can read or change files and contact remotes outside the visible
  command. Block shell access when these effects are unacceptable.

Only the interactive pre-hook requests confirmation. The host can handle
the request without asking a person. Use `- If unsure: block` under
`## Protect` for unattended work. The other local
adapters deny an uncertain call and explain why. The app-server fixture
reports a blocking decision to its caller. Enforcement depends on the caller
honoring that decision. The signed prompt outcome records uncertainty at
request time and says nothing about the eventual answer or execution.

## Evidence limits

If a delegated tool or gateway can hide all relevant side effects and emits no
evidence, Ardur must classify the result as `insufficient_evidence` (resulting
in an `unknown` verdict at the session/verifier level) rather than safe. See
[`coverage-map.md`](coverage-map.md) for the receipt-level evidence taxonomy.

Ardur's current first-run proof is a configured tool-boundary proof. It can
verify the issuer signature and hash linkage on receipts for calls observed by
the adapter or proxy. It does not prove that every host or provider action was
observed. Optional transparency anchors can add independently keyed inclusion
evidence, and the Receiver Attestation v0.1 MCP shim can add a separately keyed
called-service signature for an exact receipt and request/response digests.
Both remain opt-in configured-path evidence: neither proves action-set
completeness, detects a fully suppressed call, proves receiver correctness, or
turns an uninstrumented provider path into an observed one.

The Offline Verification Bundle v0.1 verifies the evidence it is given; it
cannot prove that a presenter supplied every action or an honest receiver. The
hash-linked chain exposes receipts removed from its start or middle; receipts
removed from its end are exposed only when the verifier is also given the
session seal (`--seal`), the signed session attestation whose
`receipt_chain_head` names the final receipt. The seal is signed by the same
issuer as the receipts, so it proves the journal is the whole sealed chain, not
that the issuer recorded every action. Trust roots are external inputs and their
SPKI fingerprints must be checked against an independent inventory or channel.
Raw JSONL verification is an explicit lower-assurance `--chain-only` mode.
Offline verification reports `revocation_checked: false`, so a receipt revoked
after bundle assembly may still verify cryptographically. Static JSON/HTML
reports are derived views, not new signed evidence; retain the source bundle,
trust-root fingerprints, and verifier command for reproduction.

## DRP draft-profile proof boundary

Ardur implements the `ardur.drp.v0.1` Authorization Object emitter and
full-transitive-chain verifier pinned to DRP draft-10. The draft is an
individual Internet-Draft with no formal IETF standing.

The verifier consumes `DRPVerifiedLogEvidence` only after a separately trusted
backend has validated raw inclusion/TSA proof. Ardur does not yet ship a raw
RFC 3161 token parser/verifier for this profile. Supplying that object from
receipt claims without external proof validation violates the contract.
Existing action-receipt transparency anchors are not automatically DRP
pre-action delegation-log evidence.

Likewise, `receiptChainAnchor.state = "present"` is accepted only with a
matching `DRPVerifiedReceiptChainEvidence` value produced by a separately
trusted action-chain verifier. The profile does not turn a signed reference
into proof of the referenced action chain. Concrete verification requests must
also carry trusted operation/resource arguments, side-effect classification,
and cwd context; model-supplied labels are not a sufficient enforcement input.

The public root/child/grandchild fixture contains synthetic preverified context
facts so the runtime API can be reproduced offline. It is not raw RFC 3161
proof, independent implementation interoperability, IETF conformance, or
current revocation evidence. Those evidence obligations remain issue #180.

The AuditBench evaluation protocol can create a local content-integrity seal
over captures, blind bundles, annotations, splits, and results, but no real
annotation study has been run. Annotator and adjudicator IDs are self-asserted
identity strings: the pipeline does not authenticate annotators and does not
demonstrate evaluator independence. It also cannot verify an external
registration service or replace the gated privacy and consent review for
real-agent traces. Current in-repo benchmark scenarios remain deterministic
harness fixtures.

Governance telemetry export is a detached, verified projection of the receipt
journal. It does not prove the journal is complete, re-check revocation by
default, guarantee end-to-end delivery, authenticate or operate a collector,
configure retention/access control, or make a telemetry backend part of the
signed evidence chain. OTLP retry is deliberately left to operator-controlled
collection; reruns can duplicate records, so sinks should deduplicate on
`ardur.receipt.id`. Vendor-specific SIEM, LLM-observability, and EDR
connectors remain separate work.

The projected `actor` and `verifier_id` values are signed receipt claims. The
detached exporter does not validate an SVID or bind the receipt signing key to
a SPIFFE workload identity, even when either string begins with `spiffe://`.
Machine-readable JSONL and OTLP fields report this assurance boundary.

## Product limits

Ardur is not:

- a sandbox by itself
- a universal discovery layer for calls that bypass its configured adapter
- a universal semantic-safety engine
- a replacement for identity, workload isolation, or network controls

Those controls still matter around Ardur.

## Verifier-contract conformance (reference proxy, 2026-05-19)

The reference Python proxy in `python/vibap/` implements all three
conformance profiles of `verifier-contract-v0.1`: **Delegation-Core**,
**MIC-State**, and **MIC-Evidence**. The four design-only gaps identified
in the 2026-04-28 hostile audit are closed by task t_dcbf560b:

- `observed_manifest_digest == MD.tool_manifest_digest` (Section 6.3 #6)
  — enforced after mission policy resolution
- per-grant `last_seen_receipts` tracking (Section 5.7) — replayed from
  durable receipt log across proxy restarts
- MIC-Evidence visible-receipt-linkage / hidden-hop detection
  (Section 6.3 #7) — child receipts carry `parent_receipt_id` linking to
  the parent grant's latest receipt
- explicit invocation-envelope signature (Section 6.3 #5) — verified via
  `envelope_signature_valid` telemetry field

The MIC conformance suite in `python/tests/test_mic_conformance.py`
exercises the supported profiles. See
`docs/specs/verifier-contract-v0.1.md` Section 13 for the full conformance
map.

## Mission Declaration schema enforcement (2026-04-28 hardening)

After the round-3 hostile re-audit, the MD loader unconditionally
enforces FIVE of the seven audit-flagged v0.1 spec members
(`receipt_policy`, `conformance_profile`, `tool_manifest_digest`,
`revocation_ref`, `governed_memory_stores`). The two omitted members
are intentional, not oversights:

- **`approval_policy`** — absence is treated by the proxy as "no
  approval gate", which is a visible operator choice. Including it in
  the always-required list would force every tool call in deployments
  that don't use approvals to carry an `operator_id`.
- **`probing_rate_limit`** — round-2 audit flagged validate-but-don't-
  enforce theater. The runtime currently has no rate-limiter consuming
  the value, so requiring it without downstream effect is accuracy debt.
  It returns to the always-required list once a per-mission rate-limiter
  actually consumes it.

Both members ARE required under `strict_schema=True`. Full v0.1 schema
validation (including `additionalProperties: false` at the root) is
opt-in via `strict_schema=True` on `load_mission_declaration` /
`fetch_mission_declaration`. Existing producers that mix legacy fields
(`allowed_tools` etc.) with v0.1 MDs will fail strict validation; clean
v0.1 producers should set the flag.

The canonical schema doc at `docs/specs/mission-declaration-v0.1.schema.json`
is mirrored to `python/vibap/_specs/mission_declaration_v01.schema.json`
so the runtime can validate without depending on the docs tree on disk.
The two files are kept byte-identical by the
`spec-schema-sync` job in `.github/workflows/validate-formats.yml`,
which fails the build on drift (FIX-R3-B from round-3 re-audit).

## Bounded JWT iat skew at every verifier (2026-04-28 round-3 + round-4 + round-5)

Round-2 hostile re-audit flagged that FIX-6's bounded-iat-skew gate
only protected receipts; AAT, Mission Declaration, status-list, and
passport JWT loaders all still accepted `iat=year_3000`. Round-3 lifted
the gate into a shared `vibap.passport.assert_iat_in_window` helper
applied at every JWT decode call site. Round-4 and round-5 extended the
gate to the parallel-format and Go verifiers the round-3 prompt missed.

The full set of bounded-iat surfaces is now:

**Python JWT verifiers (assert_iat_in_window helper):**
- `vibap.passport._decode_passport`
- `vibap.aat_adapter.decode_aat_claims`
- `vibap.mission.load_mission_declaration`
- `vibap.mission.mission_is_revoked` (status list)
- `vibap.receipt.verify_receipt`
- `vibap.attestation.verify_attestation` (round-4 FIX-R4-3)
- `vibap.spiffe_identity.verify_jwt_svid` (round-4 FIX-R4-4)
- `vibap.memory.GovernedMemoryStore.read` (round-5 FIX-R5-M3)
- `vibap.tool_response_provenance.verify_envelope` (round-5 FIX-R5-M4; uses tighter ±60s future window for short-lived tokens)

**Python parallel-format / non-JWT verifiers:**
- `vibap.biscuit_passport.verify_biscuit_passport` (round-4 FIX-R4-1; round-5 FIX-R5-H5 walks every block, not just leaf)
- `vibap.training_attestation.verify_bundle` (round-5 FIX-R5-H6; future-skew now unconditional, was gated on `max_age_s`)

**Go verifiers (mirrored fail-closed pattern):**
- `go/pkg/credential/verify.go::Verify` (SD-JWT-VC; round-3 FIX-R4-2)
- `go/pkg/credential/delegation.go::VerifyPassport` (round-5 FIX-R5-H3)
- `go/pkg/credential/status.go::ParseStatusListToken` (round-5 FIX-R5-H4)

Default Python window is ±300s future / 30 days past. Each call site
disables PyJWT's stock `verify_iat` (which uses zero leeway and clashes
with cross-node clock drift) in favor of the explicit window. Archival
re-verification can pass `future_skew_s=None`/`past_skew_s=None` per
call. Go uses a tighter 30s default consistent with the SD-JWT-VC
profile's clock-drift tolerance.

The Python Mission Passport issuer refuses lifetimes over 30 days
(2,592,000 seconds) because the verifier rejects older passports even
before expiry. `issue_passport` uses `ttl_s` when supplied and otherwise
uses `mission.max_duration_s`. Delegation first limits the child lifetime
to the parent's remaining time, then applies the same ceiling. Earlier
expiry and mission budgets still apply. Issuing a new passport does not
change the age checks on historical receipts.

If the AAT grant's remaining lifetime and the Mission Declaration's
`max_duration_s` both exceed 30 days, the proxy refuses session start
with the passport lifetime error instead of shortening the lifetime.
The separate Biscuit issuer has no 30-day ceiling at issuance, but its
verifier applies the same 30-day window to block issue times by default
(#528).

## Biscuit JWT-SVID holder binding is server-pinned but still bearer evidence

The Python proxy accepts a Biscuit peer JWT-SVID only when its verifier has a
server-owned Biscuit issuer key, trust bundle, and expected audience. Request
payloads cannot supply or override the JWKS, trust domain, or audience, and a
per-call issuer key cannot replace the configured issuer. Configured binding is
fail-closed: omitting the SVID, presenting a matching SPIFFE ID under an
untrusted key, using a different trust domain, or relying on a bundle key not
eligible for JWT-SVID verification rejects the session. Workload API JWT JWKS
keys commonly omit the optional `use` member and are eligible; federation keys
must use `use=jwt-svid`, while explicit `x509-svid` and other labels are
excluded. `svid_bound=true` is recorded only after all checks pass.

This closes presenter-owned-root forgery; it does not turn JWT-SVID into proof
of a live channel or one-time possession. JWT-SVID is a bearer credential and
can be replayed during its validity window if both the Biscuit and SVID are
stolen. Deployments needing channel-bound workload identity should prefer the
X.509-SVID mTLS pattern in ADR-022.

Configured `ardur start` and `ardur hub` processes can now fetch and retain
their own X.509-SVID before serving, and the shipped proxy can load the
server-owned inputs above from flags or environment variables. These S0–S2
paths do not resolve identity at issuance, bind the receipt signer to the
fetched SVID, or upgrade caller-provided credential `spiffe_id` values beyond
self-asserted attribution.

The local Compose demo joins the proxy and Hub to the SPIRE agent PID namespace
so the Unix workload attestor can inspect callers. This reduces process
isolation among those local containers and is not a production deployment
recommendation.

## BPF policy-map teardown is serialized, but mid-run failover is not automatic

The Linux daemon publishes the complete BPF policy-map handle set and the
`bpf_lsm` tier under one lifecycle mutex. Health reads and every map operation
participate in that same boundary. On guard exit, the daemon waits for in-flight
map users, withdraws the tier and all shared map references, and only then
closes the underlying BPF handles. Startup fallback selection is serialized as
well, so a BPF load completing after the readiness timeout cannot replace an
already selected seccomp tier.

If a live BPF-LSM guard exits mid-run, the daemon records degradation and
reports enforcement tier `none`. It does not automatically start or migrate
the workload to seccomp user-notify after that failure; seccomp supervision is
currently selected only during startup. Operators must treat the degradation
event as an availability incident rather than assuming transparent failover.

## Operator + webhook /metrics endpoints (deployment hardening required)

The `cmd/operator` and `cmd/webhook` binaries expose Prometheus metrics
on `:8080/metrics` via controller-runtime's default `metricsserver`,
without an `AuthorizeFunc` or `FilterProvider`. This is a deliberate
controller-runtime convention: production operators are expected to
gate metrics at the deploy layer with one of:

- a `kube-rbac-proxy` sidecar that requires a Kubernetes `ServiceAccount`
  bearer token with the `metrics.k8s.io` API group,
- a `NetworkPolicy` that limits the metrics port to the cluster's
  Prometheus operator pod, or
- a service-mesh `AuthorizationPolicy` (Istio/Linkerd).

The reference `deploy/k8s/spire/` manifests do NOT ship a metrics-auth
sidecar today. Production deployments MUST configure one. This is
documented here as a known limitation rather than a code-level fix
because the right answer is deployment-environment-specific.

## Python proxy bearer authentication is a shared-secret boundary

The public tree does not ship the Go Authority or Governor HTTP services
described by earlier audit-round documentation. The shipped HTTP control plane
is `vibap.proxy.serve_proxy`. It requires authentication by default on every
endpoint except `/health`, `/healthz`, and `/.well-known/jwks.json`.

`VIBAP_API_TOKEN` takes precedence over the `--api-token` argument. When neither
is supplied, the proxy generates a random 32-byte token. Expected and presented
tokens are stripped at their entry points, the bearer scheme is accepted
case-insensitively, and `vibap.proxy._api_token_compare_material` converts both
values to equal-length material before `hmac.compare_digest` compares them. An
explicit `--no-require-auth` remains available only for trusted local
development.

This is one process-wide bearer secret, not per-client identity or delegated
authorization. The proxy does not assign client-specific scopes or expiry, and
rotation requires restarting it with a new token. Any party holding the token
can call every protected endpoint. Protect it in storage and in transit: bearer
possession alone grants access, as defined by
[RFC 6750](https://www.rfc-editor.org/rfc/rfc6750.html#section-1.2), and the RFC
requires transport confidentiality. Ardur enables TLS by default; do not use
`--no-tls` across an untrusted network. Python also documents that different
input lengths can expose length information even when using
[`hmac.compare_digest`](https://docs.python.org/3/library/hmac.html#hmac.compare_digest),
which is why Ardur compares fixed-width material.

## `_pinned_urlopen` semantics (2026-04-28 round-3)

The pinned-IP fetch path used by the SSRF-resistant Mission Declaration
and status-list fetchers (`vibap.mission._pinned_urlopen`) explicitly
**rejects HTTP redirects** (any 3xx → `URLError`) instead of following.
Following would re-resolve DNS at each hop and bypass the pinned-IP
guard. Producers that need redirects must reconfigure their server to
serve the final URL directly. Non-2xx response status codes (4xx/5xx)
also raise `HTTPError`, matching the contract `urllib.request.urlopen`
provides — without this, a 500 body would be passed to the JWT decoder
downstream and fail with a noisy parse error rather than a clean fetch
error.

## AAT proof-of-possession default (2026-04-28 hardening)

`vibap.aat_adapter.material_from_aat_grant` and
`vibap.proxy.GovernanceProxy.start_session_from_aat`
default to `require_pop=True`. A `cnf`-bearing AAT presented without
`holder_public_key` + `kb_jwt` fails closed. AATs without `cnf` are also
rejected by default; temporary bearer compatibility requires constructing the
proxy with `allow_aat_without_cnf=True`. For a present `cnf`, callers that need
to bypass PoP verification must still opt out explicitly with
`require_pop=False` so the security choice is visible at the call site.

The HTTP `/sessions` endpoint plumbs `require_pop`,
`holder_public_key_pem`, and `kb_jwt` through the request body, with
the same fail-closed default.

## Revocation fail-closed (2026-04-28 hardening, FIX-1)

`go/pkg/credential.Verify` no longer fail-opens when a credential
carries a status claim and no `StatusClient` is configured. Callers
must either provide a `StatusClient` or set `opts.SkipStatusCheck=true`
explicitly. The Python loader has always fetched the status list when
present; this fix brings the Go path to the same posture.
