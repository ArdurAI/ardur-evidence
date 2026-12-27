# Ardur Evidence

Ardur Evidence checks an agent's tool calls against your rules before they run through a configured adapter, and keeps a signed record of each decision that anyone can verify offline with the issuer's public key.

## Install

Requires Python 3.10 or newer. This command installs the released version from PyPI.

```sh
pip install ardur
```

For unreleased code, run `pip install ./python` from a source checkout.

## Quick start: plugin

In the project you want to protect, create `ARDUR.md`:

```sh
cat > ARDUR.md <<'EOF'
# Project rules
Mode: read only
Mission: Review this project without changing files or running commands.
Protect folder: .
Max tool calls: 100
Duration: 1d

## Allow
- Read files
- Search files

## Block
- Run shell commands
- Edit files
- Write files

## Protect
- Never read: .env
- Never change: .env, release/
- If unsure: block
EOF
ardur protect claude-code --profile ARDUR.md
```

Start the plugin host with the exact launch command printed by setup. Keep its
environment settings so the hook can find the active profile. Only calls through
the configured hook are checked; shell subprocess effects are outside its view.
See the [plugin guide](plugins/claude-code/README.md) for the full setup.

## How well does it work?

Measured at `ae442ad` (the later key fixes in #489 do not change hook decisions), Protect blocked 26 of 27 harmful calls, asked on 0 of 27, and allowed 1 of 27. It blocked 0 of 24 harmless calls, asked on 4 of 24, and allowed 20 of 24. Only 20 of 27 harmful calls were blocked for the right recorded reason; a prompt is not a block. [Retained report](artifacts/ardur-era-plugin-decision-test/results/heldout-protect-ae442ad/results.json).

The remaining harmful allow is C-913: searching an exported copy of private content stored inside the protected folder but outside `private/`. A-915, the private-key write, is blocked. [Scored rows](artifacts/ardur-era-plugin-decision-test/results/heldout-protect-ae442ad/results.json) and [cases](artifacts/ardur-era-plugin-decision-test/heldout-v1/cases-heldout-v1.json).

The “held-out” set was written blind, but its earlier results have since been seen, so it is no longer held out. The test used mission-specific Protect profiles with the default `If unsure: ask`, not the quick-start profile. It was project-authored with automated help and called the hook directly without running requested tools. See the [profiles](artifacts/ardur-era-plugin-decision-test/protect-column/protect-profiles-v1.json), [results and limits](artifacts/ardur-era-plugin-decision-test/results.md), and [provenance](artifacts/ardur-era-plugin-decision-test/PROVENANCE.md).

Read the [support levels](docs/support-levels.md), [known limitations](docs/known-limitations.md), and [profile reference](docs/reference/ardur-md-profile.md).

## Support levels

Labels describe what gets maintained first. Every part is still pre-release,
including the Supported ones.

| Level | What to expect | What is in it |
| --- | --- | --- |
| Supported | Documented, covered by required checks; bugs come first | Receipts, offline checker, Claude Code plugin, mission passports, built-in rules |
| Preview | Works on its documented path; may change | Proxy, `ardur run`, Cedar, budgets, approvals, Gemini CLI hook, Linux kernel lane, Kubernetes |
| Lab | Research and fixtures; do not depend on it | Personal Hub, benchmarks, agent recognition, draft profiles, Codex fixture |

See [Support levels](docs/support-levels.md) for the full list and limits.

## Verification snapshot (historical)

This is a dated record from the reviewed `dev` tree on 2026-07-11. It does not
describe the 0.3.0 release; for current results, see the CI runs on the release
commit. The gates then were:

| Gate | Verified result |
|---|---|
| Python local matrix (Python 3.13) | Historical run totals omitted; consult the CI workflow and retained release evidence for current validation |
| Python CI | Python 3.10 and 3.13 passed; lint and wheel smoke passed |
| Go CI | Tests, vet, lint, and vulnerability scan passed |
| Linux enforcement CI | BPF generation plus Go build/vet/race tests, policy-map startup/teardown lifetime races, live BPF-LSM kernel smoke, strict BPF `ardur run --enforce` with a kernel-stopped, exact-artifact bootstrap and denied child exec, seccomp smoke, and full seccomp E2E with an authenticated governance call followed by a denied unrelated loopback connect passed |
| Security and release hygiene | CodeQL for Python and Go, secret scanning, formats, links, Hugo, package build, and OCI smoke passed |

These gates verify the checked-in runtime and its configured integration
paths: policy evaluation, fail-closed error handling, signed/hash-linked
receipts, delegation, package contracts, and the explicitly gated Linux
enforcement harnesses. They do **not** prove that Ardur observes calls that
bypass an adapter, provider-hidden actions, every effect below a tool call, or
production readiness on every platform.

The numeric Python result is a dated snapshot, not a permanent badge; the
workflow files under [`.github/workflows/`](.github/workflows/) are the current
source of truth. Historical model/adversarial aggregates remain at
`python/tests/comprehensive_test_report.json`, but they are not presented here
as evidence for the current tree.

## First-Run Paths

Start with one of these source-checkout paths. All three avoid a provider API
key; the local demo additionally avoids manual bearer-token and Docker setup.

### Local governance loop

```bash
git clone https://github.com/ArdurAI/ardur-evidence.git && cd ardur-evidence
./scripts/setup-dev.sh --skip-go
source python/.venv/bin/activate
python scripts/run-no-key-mvp-demo.py
```

This temporary loopback-only demo reaches a `PERMIT`, a `DENY`, and a locally
verified signed attestation. It disables TLS and bearer auth only for the child
process; do not use it as a production launch command. See the
[no-key MVP guide](docs/guides/no-key-mvp-demo.md) for the boundary and timing.

`setup-dev.sh` defaults to `python3.13` and creates `python/.venv`. For a manual
install instead, use Python 3.10 or newer (`python/pyproject.toml` enforces this),
run `python -m pip install --upgrade pip` first, then
`python -m pip install -e python/`; macOS system Python 3.9 and its bundled pip
are too old for the PEP 660 editable install.

### Fresh-user evidence bundle

```bash
python3 scripts/run-rwt-phase1-fresh-user.py \
  --expected-origin-dev "$(git rev-parse --short=12 origin/dev)" \
  --output-dir /tmp/ardur-rwt-phase1
```

This runs the repeatable no-key install, profile, hook allow/deny, receipt-chain,
and redaction checks. Read the [Claude Code MVP quickstart](docs/guides/claude-code-mvp-quickstart.md)
for the expected bundle result and the optional live-Claude path.

### Authenticated Docker evaluator

`make demo` plus [`scripts/verify-mvp.sh`](scripts/verify-mvp.sh) is the
authenticated Docker path. Configure `ARDUR_API_TOKEN` before starting it; the
[MVP evaluator guide](docs/mvp-evaluator-guide.md) contains the tested,
copy-paste authenticated lifecycle. CI starts this full stack from fresh named
volumes and requires the health, `PERMIT`, `DENY`, and signed-attestation
lifecycle to pass before the aggregate test gate succeeds.

## Fastest MVP Path: Claude Code

Start with the source-checkout walkthrough in
[`docs/guides/claude-code-mvp-quickstart.md`](docs/guides/claude-code-mvp-quickstart.md).
It gives four bounded paths:

- a **personal action-firewall proof** using `ardur personal-firewall demo`;
  it shows one local `ASK` outcome (Claude Code's normal permission flow stays
  in charge), three pre-dispatch denials for outside-workspace, secret-like,
  and network requests, and four verified signed receipt summaries without an
  API key or retained demo state. Absolute local scope paths are canonicalized
  before a permit so a symlinked path cannot redirect outside the workspace;
  this hook-only check does not prove hard-link identity or prevent a path from
  changing between the decision and the tool's later filesystem operation;
- a **60-second deliberate deny proof** using
  `python3 scripts/run-claude-deny-demo.py`; it exercises the real local hook
  adapter, verifies a signed violation receipt, checks an unchanged canary, and
  removes all temporary state without contacting an LLM provider;
- a **no-key confidence check** that runs the fresh-user evidence harness,
  simulated Claude Code hook allow/deny receipts, and redacted bundle checks
  without contacting an LLM provider; and
- a **live Claude Code demo** for users who already have the `claude` binary
  installed and authenticated.

That guide also separates **Works now**, **Not claimed**, and **Coming soon**
to clearly mark the boundary between shipped, deferred, and in-progress
capabilities — package-manager release status, provider-hidden behavior,
and subprocess/kernel/network side-effect gaps.

The personal mode enforces a signed governed-tool-call budget. It does not
claim a dollar-denominated cost cap unless an adapter supplies trusted signed
cost telemetry.

After a run, use the
[`Phase 1 Demo Packet`](docs/guides/phase1-demo-packet.md) to assemble a bounded
handoff: tested commit, `bundle.redacted.json`, optional live-Claude report, and
the exact claims the artifacts do and do not support.

> **Capture boundary today (v0.1):** Ardur signs the Claude Code tool-call
> events delivered to its installed hooks. Hook-only runs do not automatically
> capture subprocess trees, kernel events, or network connections below that
> boundary. A successfully daemon-linked Linux `ardur run` additionally
> captures cgroup-scoped process exec/exit events and measures their
> receipt-correlation gap, but still does not claim universal file, network, or
> provider-hidden effect coverage. An explicit Linux `--agent-recognition`
> preview can surface a bounded set of exact-name exec candidates outside a
> governed cgroup, but it is heuristic, observe-only, and not identity,
> attestation, or governance. The offline runtime-evidence correlator can
> inspect supplied sensor events, but does not create or authenticate them.
> macOS Endpoint Security and broader native effect coverage remain roadmap
> work. See [`docs/coverage-map.md`](docs/coverage-map.md) for the precise
> per-tool audit.

## Why Ardur

Many agent stacks can log what happened. A configured Ardur adapter can stop an
out-of-scope tool request before that adapter dispatches it. Its receipts let a
reviewer verify the issuer signature and hash linkage later, including what the
runtime allowed, denied, or left unknown.

Ardur is being built to do all three:

- bind agents to a declared mission
- enforce runtime boundaries over tools, resources, budgets, and delegation
- emit evidence that can be checked instead of argued about

Concretely — these are the design principles the repo is being built to meet, not guarantees that every checked-in surface is already production-ready:

- **Public-by-default as a working principle.** The aim is that every public claim ties to a verifier path, an artifact, a re-runnable test, or an explicit limitation note. The code-bearing runtime is landing in phases per the [public import plan](docs/public-import-plan.md); claims that depend on not-yet-verified runtime behavior still need explicit caveats.
- **Composable with what already exists.** Designed around SPIFFE for workload identity, Biscuit for first-party-attenuation credentials, Cedar for policy, the individual AAT Internet-Draft for delegation-token semantics, and EAT (RFC 9711) for attestation-token semantics. The configured Python proxy and Hub can fetch and retain their own X.509-SVID at startup, and the proxy can verify a peer JWT-SVID for Biscuit holder binding when operator trust inputs are configured. This does not make issuance SPIRE-bound; see the [S0–S2 workload-identity reference](docs/reference/spiffe-workload-identity.md).
- **Cryptographically bound by design.** Mission credentials are designed to be signed by an issuer key and produce signed receipts chain-hashed to the previous one. The Python Biscuit path reports SPIFFE holder binding only when the proxy has a server-owned Biscuit issuer key, JWT-SVID trust bundle, and audience and the presented credentials verify against them; request payloads cannot choose those verifier inputs. JWT-SVID itself remains a replayable bearer credential, so this is bounded holder evidence rather than universal replay prevention. The design is documented in the [ADRs](docs/decisions/README.md); the public code that implements it is being curated in phases.
- **Delegation that narrows, never widens.** Child sessions get strictly narrower authority than their parent — fewer tools, smaller resource scope, smaller budget. The narrowing discipline is formalised in [ADR-017](docs/decisions/ADR-017-biscuit-attenuation-narrowing-semantics.md).
- **Impact caps before dangerous actions.** Opted-in Mission Passports bind trusted tool contracts to typed action caps and atomically conserved session/agent/lineage ceilings. Crash reservations quarantine instead of silently refunding authority; the design is recorded in [ADR-026](docs/decisions/ADR-026-typed-dangerous-action-risk-budgets.md).
- **Pre-action spend authority.** Library adapters can reserve signed token and currency-micro ceilings across session, agent, and delegation-lineage scopes before a metered call, then settle trusted usage or quarantine uncertainty without silently refunding it. [Reference](docs/reference/spend-budgets.md).
- **No authority by omission.** An absent or empty `resource_scope` grants no resource authority. Operators who intentionally permit every resource must sign the sole explicit wildcard `resource_scope: ["**"]`; issuance and governed-run surfaces warn when they do. The decision and format-specific attenuation rules are documented in [ADR-023](docs/decisions/ADR-023-explicit-resource-scope-authority.md).
- **Explicit about what it doesn't do.** Scope-level governance can't catch semantic misuse — if an allowed tool is used on an allowed resource for the wrong reason, that's a different layer's job.
- **MIT licensed.** The research foundation (the Silence Theorem, the protocol formalism, the benchmark methodology) will be linked from this repo when the paper's public identifier is assigned. Articles in this repo paraphrase the research in original prose; they do not reproduce paper content.

## What Is Public Today

This repo currently includes:

- the product thesis and launch direction
- a short research-informed positioning summary
- current status and what is still being resolved
- public v0.1 specs for mission declarations, execution receipts, verifier contracts, conformance profiles, and related protocol surfaces, plus a draft-10-pinned DRP mapping and executable profile with RFC 8785/P-256 emit, external-trust full-chain and critical-bound verification, and a portable seven-scenario implementation self-test bundle/report (not an IETF or independent interoperability claim), the v0.2 Execution Receipt hardening profile with versioned RFC 8785 payloads and legacy verification, a transparency-anchor sidecar profile with offline-verifiable Rekor v1 and separately keyed self-hosted proofs, a receiver-attestation profile with a two-key offline verifier and MCP shim fixture, a full offline-verification bundle/profile with redacted CLI/JSON/static HTML explorer reports, and a verified-receipt governance telemetry profile with redacted JSONL plus OTLP/HTTP trace/log export
- Python governance runtime under `python/`, including the framework-neutral [governed subagent adapter](docs/reference/governed-subagent-adapter.md) with opaque parent-bound handles, durable retry/recovery, pre-action child gates, and credential-free session evidence; Go eBPF/K8s packages and version-dispatched JWT AAT credential attenuation under `go/`: the existing draft-00 DG v0.1 contract plus the explicit `ardur.dg.aat-draft-01.v0.2` profile with chain-position roles, audience-bound PoP, fresh per-hop holder keys, approval gates, and a deterministic self-test fixture (CWT and independent interoperability are not claimed)
- optional Python typed dangerous-action risk budgets with authenticated schema/extractor digests, signed attenuation, fsync-backed multi-scope reservations, explicit executor outcomes, and privacy-bounded signed receipts; the existing DRP profile does not project this extension
- a Linux governance-overhead harness with a closed report schema, PR smoke workflow, manual stress profile, owner-only artifacts, and an opt-in shell-free paired-sensor mode
- the Ardur Personal Hub service and CLI under `python/vibap/` (`ardur hub`, `ardur setup`, `ardur status`, `ardur protect claude-code`, `ardur profile init`, `ardur doctor-claude-code`, full offline evidence verification, verified redacted receipt telemetry export, receiver-envelope verification, detached normalized/Tetragon/Falco runtime-evidence correlation, static non-executing MCP/tool-server preflight, and no-key DRP/receiver/offline-verification fixtures), plus deterministic `ardur-drp-fixtures` and `ardur-policy-conformance` runners
- the Claude Code plugin under `plugins/claude-code/` with `PreToolUse`, `PostToolUse`, `SubagentStart`, and `SubagentStop` hooks emitting signed receipts
- runnable framework adapters under `examples/`: LangChain, LangGraph, AutoGen, browser extension, desktop-observe, native-host, static tool-server preflight fixtures, and offline/no-key OpenAI Agents SDK and Google ADK fixtures. JSON mission examples remain in `examples/missions/`
- dedicated Python (3.10 + 3.13) and Go CI under `.github/workflows/tests.yml`, including the offline examples-smoke regression in `python/tests/test_examples_smoke.py` and a required fresh-volume Compose demo lifecycle, plus CodeQL, link-check, secret-scan, format validation, and the Hugo build
- the Hugo public evidence site source under `site/`, with each public claim linkable to its backing source file
- bootstrap and verification scripts under `scripts/` (`conductor-bootstrap.sh`, `setup-dev.sh`, `check-local.sh`)
- agent-specific public guides under [`docs/agent-instructions/`](docs/agent-instructions/) (Conductor, Codex, Claude)
- new technical reference pages under [`docs/reference/`](docs/reference/) — CLI, Personal Hub HTTP API, the `ARDUR.md` profile format, and the governed subagent adapter
- selected archival terminal recordings, plus a separate re-runnable no-key
  Phase 1 evidence harness for the Claude Code MVP path — see
  [MEDIA.md](MEDIA.md) and the
  [evidence-bundle guide](docs/guides/read-phase1-evidence-bundle.md)
- a journey-log [article series](docs/articles/README.md) — Article 06 (Public Import Discipline) and Article 05 (Proof Media That Actually Means Something) are the first-wave shippers
- a public audit trail at [`docs/audit/`](docs/audit/) mirroring the GitHub Code Scanning dismissal record so triage decisions are auditable from the repo tree without GitHub credentials

## What Is Coming Next

The next repo drops will add:

- live-provider OpenAI Agents SDK and Google ADK wrapper evidence as a separate, opt-in path beyond the current no-key fixture examples
- Codex hooks and Claude Desktop MCP packaging as separate next-cycle integrations
- re-runnable proof media — recordings made against the public runtime with stable verifier commands and artifact paths, replacing the current archival walkthrough casts
- a tagged release with a regenerated Homebrew formula carrying Python resource stanzas, so non-technical users can install Ardur Personal without a source checkout
- broader deployment material (cluster, identity, receipt storage) past the current SPIRE design surface

## Integrations

Ardur sits between an AI agent and the tools it calls — so the integration story is which agent frameworks, model providers, policy engines, and identity systems Ardur plugs into.

| Layer                | In repo now | Still pending public validation |
|----------------------|-------------|---------------------------------|
| **Agent framework**  | JSON mission examples; Claude Code plugin; runnable LangChain, LangGraph, AutoGen, browser, desktop-observe, native-host, and offline/no-key OpenAI Agents SDK and Google ADK fixture examples | live-provider wrappers and more runnable framework adapters |
| **Model provider**   | provider-agnostic tool boundary in the runtime design | local Ollama quickstarts and live-provider examples |
| **Policy engine**    | native checks, forbid-rules, Cedar bridge, draft-00 DG v0.1 plus the versioned draft-01 DG v0.2 JWT AAT profile | independent AAT interoperability, OPA, and broader Biscuit datalog examples |
| **Identity**         | configured Python proxy/Hub X.509-SVID startup acquisition and optional inbound JWT-SVID verification; X.509-SVID mTLS and source authorization for Go operator-ingress telemetry; detached receipt export labels actor/verifier strings as signed claims, not SPIFFE-verified workloads; production deployment ADR | SPIRE-bound Python credential issuance, full cluster deployment walkthrough, and live multi-producer proof |
| **Receipts sink**    | local JSON / stdout receipts; verified redacted governance JSONL; OTLP/HTTP JSON traces and logs; idempotent pending anchor sidecars; optional Rekor v1 or separately keyed self-hosted signed-log proofs; optional receiver-attested MCP envelopes | production collector deployment/auth/retention examples, checkpoint witnessing/consistency monitoring, vendor-specific sinks, broader durable storage examples, and integrated multi-artifact chain verification |

In the Go credential identity layer, SPIRE authenticates the workload
`spiffe_id`; the configured deployer `owner_id` is signed attribution, not an
authenticated owner binding. New credentials state
`owner_id_assurance: "self_asserted"`, and verifiers reject missing or stronger
unimplemented assurance values. [ADR-024](docs/decisions/ADR-024-self-asserted-owner-identity-assurance.md)
records the boundary and the proof required before a verified owner state can
exist.

The Python S0–S2 startup path is a separate boundary: it does not resolve
credential identity at issuance. A `spiffe_id` supplied to Python issuance
remains caller-provided and self-asserted even when the service has fetched its
own SVID.

If you'd use an integration that isn't listed, file an [integration request](https://github.com/ArdurAI/ardur-evidence/issues/new?template=integration_request.yml) — it's the strongest signal we have for prioritisation.

## Naming Note

`Ardur Evidence` is this project's public name. It was called `Ardur`, and the
repository was `ArdurAI/ardur`, until 2026-09-29; `Ardur` now names the Ardur
app. Protocol identifiers keep their existing `ardur.*` names, for example the
`ardur.execution_receipt.v0.2` schema and the `application/ardur.er+jwt` token
type, so receipts issued before the rename stay valid. The Go module path is
unchanged for now.

Some implementation and protocol surfaces still use `VIBAP`, `MCEP`, and
related protocol names. Those names are part of the technical lineage and are
kept where they describe actual artifacts, specifications, or protocol roots.

## Scope and Status

This repo is published progressively — each surface lands when it is
backed by runnable code, verifiable artifacts, or documented limitations.
See `STATUS.md` for what is public today and `ROADMAP.md` for what is
coming next.
