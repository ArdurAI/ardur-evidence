# Support levels

Every part of this repository stays. Each one has a single label, so readers
can find the small core that is maintained first and see where they are trying
unfinished work. These are maintenance priorities, not security
certifications, production-readiness claims, or paid support promises.

The project is still pre-release. The package metadata says Alpha
([source](../python/pyproject.toml)). Use the source-checkout instructions in the
[quickstart](guides/claude-code-mvp-quickstart.md). A version in package metadata
does not establish a published package or a tagged release.

## Supported

The core: documented and covered by required checks. Breaking changes are
announced in the [CHANGELOG](../CHANGELOG.md). Bugs here come first. Supported
still means pre-release. The required test jobs are defined in
[the test workflow](../.github/workflows/tests.yml); this label does not assert
that a particular run passed or that every platform was tested.

| Part | What it does | Command or source path | Main limit |
| --- | --- | --- | --- |
| Execution receipts and hash-linked journal | Records signed decisions in order; writes v0.2 and reads v0.1. | [Format](specs/execution-receipt-v0.2.md), [legacy format](specs/execution-receipt-v0.1.md), [implementation](../python/vibap/receipt.py) | Only records observed calls; a seal is needed to detect a missing tail. [Evidence limits](known-limitations.md#evidence-limits). |
| Offline checker and CLI entry | Checks journals and bundles, including `--seal`; writes JSON and HTML reports. The entry dispatches commands with their own labels below. | `ardur`, `ardur verify`, `ardur-verify`; [checker](../python/vibap/offline_verification.py), [CLI](../python/vibap/cli.py) | Checks supplied evidence and external trust roots, not action completeness or current revocation. Reports are derived views. [Limits](known-limitations.md#evidence-limits). |
| Claude Code plugin, hook and report | Checks configured tool calls and reports their signed receipts. | `plugins/claude-code/`, `examples/claude-code-hook/`, `ardur claude-code-hook`, `ardur claude-code-report`; [plugin](../plugins/claude-code/README.md), [CLI](../python/vibap/cli.py) | Calls that bypass the hook and shell side effects are unseen. [Capture boundary](../STATUS.md#capture-boundary). |
| Local protection and profile | Sets up the Claude Code protection path, checks its setup, and supplies a local profile and firewall demo. | `ardur protect`, `ardur doctor-claude-code`, `ardur personal-firewall`, `ardur profile`; [CLI](../python/vibap/cli.py), [profile](reference/ardur-md-profile.md) | `protect` currently targets `claude-code`; this is configured-hook protection, not host isolation. [Quickstart](guides/claude-code-mvp-quickstart.md). |
| Mission passports | Issues and verifies signed mission constraints. Restores a missing public key from a trusted private key. | `ardur issue`, `ardur recover-public-key`, `examples/missions/`, [passport](../python/vibap/passport.py), [missions](../examples/missions/) | An issuer signature does not prove that every action used the passport. [Security model](security-model.md). |
| Built-in rules | Checks native constraints and explicit forbid patterns. | `python/vibap/backends/native.py`, `python/vibap/backends/forbid_rules.py` | Pattern checks do not infer semantic safety. [Security model](security-model.md). |
| Session attestation | Signs the saved session summary. | `ardur attest`; [implementation](../python/vibap/attestation.py) | Issuer-signed evidence is not an independent witness. [Evidence limits](known-limitations.md#evidence-limits). |

## Preview

Works on its documented path and is worth trying. It may change or have gaps.
Read its limits before using it. A Preview extension does not inherit Supported
status just because the core checker can read its evidence.

| Part | What it does | Command or source path | Main limit |
| --- | --- | --- | --- |
| Governance proxy and stop control | Gates routed calls and offers a kill switch. The old entry name remains an alias. | `ardur start`, `ardur kill-switch`, `ardur-proxy`; [proxy](../python/vibap/proxy.py), [CLI](reference/cli.md) | Only routed calls are governed. The alias does not promote every subcommand. [Limits](known-limitations.md). |
| Governed launch | Launches a command with the configured governance path. | `ardur run`; [CLI](../python/vibap/cli.py) | Host observation is a snapshot, not full effect capture. [Capture boundary](../STATUS.md#capture-boundary). |
| Biscuit delegation and governed subagents | Narrows child authority under a parent mission. | [Biscuit](../python/vibap/biscuit_passport.py), [adapter](reference/governed-subagent-adapter.md) | Requires the configured adapter; no universal child capture. [Adapter limits](reference/governed-subagent-adapter.md). |
| Cedar policy | Evaluates Cedar policies as an optional backend. | `python/vibap/backends/cedar.py` | Requires its optional dependency and configured policy inputs. [Backend source](../python/vibap/backends/cedar.py). |
| Spend and risk budgets | Reserves and accounts for bounded spending and typed action impact. | [Spend](reference/spend-budgets.md), [risk](reference/risk-budgets.md) | Executors must close reservations; hidden effects and semantic risk are not inferred. [Risk limits](reference/risk-budgets.md). |
| Approvals | Requests approval for configured decisions. | [implementation](../python/vibap/approvals.py) | Depends on the configured approver and availability. [Security model](security-model.md). |
| Transparency anchors | Adds optional log inclusion evidence. | `ardur anchor`; [implementation](../python/vibap/transparency.py) | Needs an independently trusted log key; does not prove all calls were captured. [Limits](known-limitations.md#evidence-limits). |
| Receiver attestation | Adds a separately keyed receiver signature. | [implementation](../python/vibap/receiver_attestation.py), [spec](specs/receiver-attestation-v0.1.md) | Does not prove receiver correctness or reveal suppressed calls. [Limits](known-limitations.md#evidence-limits). |
| Telemetry | Exports verified receipt projections. | `ardur telemetry`; [implementation](../python/vibap/receipt_telemetry.py) | No delivery guarantee or collector operation. [Limits](known-limitations.md). |
| Evidence correlation | Compares receipts with imported runtime evidence. | `ardur evidence`; [spec](specs/runtime-evidence-correlation-v0.1.md) | `evidence correlate` does not authenticate or deploy sensors. [Spec limits](specs/runtime-evidence-correlation-v0.1.md). |
| Tool-server preflight | Scans configuration without running the server. | `ardur preflight`, `examples/tool-server-preflight/`; [spec](specs/tool-server-preflight-v0.1.md) | Static checks do not establish runtime safety or dependency provenance. [Spec limits](specs/tool-server-preflight-v0.1.md). |
| Policy conformance pack | Checks the implementation against published policy vectors. | `ardur-policy-conformance`; [implementation](../python/vibap/policy_conformance.py), [pack](specs/conformance/policy-v0.1/README.md) | Implementation self-tests are not independent certification. [Pack boundary](specs/agentic-policy-conformance-v0.1.md). |
| Gemini CLI hook and report | Records and reports events delivered through the configured hook. | `ardur gemini-cli-hook`, `ardur gemini-cli-report`; [hook](../python/vibap/gemini_cli_hook.py) | Local hook coverage only; its fixture generator is Lab. [CLI limits](reference/cli.md). |
| Framework examples | Shows governed LangChain, LangGraph and AutoGen paths. | `examples/langchain-quickstart/`, `examples/langgraph-quickstart/`, `examples/autogen-quickstart/`; [guide](reference/governed-subagent-adapter.md) | Examples do not establish capture for every framework path. [Limits](known-limitations.md). |
| SPIFFE/SPIRE identity | Connects workload identity to credentials. | [identity guide](reference/spiffe-workload-identity.md), [deployment](../deploy/k8s/spire/) | Owner identity can be self-asserted; JWT-SVID is replayable. [Limits](../STATUS.md). |
| Linux kernel capture and enforcement | Captures scoped process events and supplies tier-dependent guards, installation and smoke tools. | `go/cmd/ardur-kernelcaptured/`, `go/cmd/ardur-exec-shim/`, `go/cmd/ardur-sensor/`, `go/cmd/ardur-guard-smoke/`, `go/cmd/ardur-seccomp-smoke/`, `go/cmd/enforce-verify/`; [daemon guide](reference/kernel-capture-daemon.md) | Linux only; guard loss degrades to tier `none`. Capture alone is not enforcement. [Limits](../STATUS.md). |
| Kubernetes components | Supplies an operator, webhook, Helm chart and manifests. | `go/cmd/operator/`, `go/cmd/webhook/`; [chart](../deploy/helm/ardur/), [manifests](../deploy/k8s/) | Reference manifests lack a metrics-auth sidecar. [Deployment limits](known-limitations.md). |
| Container images | Packages the proxy and hub runtime paths. | [Proxy image](reference/proxy-oci-image.md), [proxy build](../Dockerfile.proxy), [hub build](../Dockerfile.hub) | Packaging does not promote the Lab hub or establish production readiness. [Image limits](reference/proxy-oci-image.md). |

## Lab

Research, fixtures and experiments. There is no stability promise. Do not depend
on these parts. Synthetic fixtures show a reproducible test path, not a live
integration or independent interoperability.

| Part | What it does | Command or source path | Main limit |
| --- | --- | --- | --- |
| Codex app-server fixture, event and report | Exercises local event ingestion and evidence reports. | `ardur codex-app-server-fixture`, `ardur codex-app-server-event`, `ardur codex-app-server-report`; [implementation](../python/vibap/codex_app_server_fixture.py) | No live Codex integration is established. [CLI boundary](reference/cli.md). |
| No-key SDK fixtures | Exercises OpenAI Agents SDK and Google ADK shapes without provider credentials. | `examples/openai-agents-sdk/`, `examples/google-adk/`; [SDK fixture](../examples/openai-agents-sdk/), [ADK fixture](../examples/google-adk/) | No live provider-path proof. [Roadmap](../ROADMAP.md#runtime-verification). |
| AAT and DRP draft profiles | Implements draft delegation profiles and synthetic conformance evidence. | `go/cmd/aat-draft01-fixture/`, `ardur-drp-fixtures`; [AAT](../go/pkg/aat/), [DRP](specs/conformance/drp-v0.1/README.md) | No independent interoperability or IETF conformance claim. [DRP limits](known-limitations.md#drp-draft-profile-proof-boundary). |
| Personal Hub and companion tools | Offers a local hub, setup and diagnostic commands, browser extension, desktop observer and native messaging bridge. | `ardur hub`, `ardur setup`, `ardur status`, `ardur doctor`, `ardur uninstall`, `ardur desktop-observe`, `ardur personal-native-host`, `ardur personal-native-manifest`, `examples/ardur-personal-extension/`, `examples/ardur-personal-desktop/`, `examples/ardur-personal-native-host/`; [hub guide](guides/ardur-personal-hub.md) | Local observation does not establish full host capture. [Hub API boundary](reference/personal-hub-api.md). |
| Agent recognition and fingerprints | Finds candidate processes and compares selected executable fingerprints. | `go/cmd/ardur-agent-recognition-eval/`, `go/cmd/ardur-agent-recognition-workload/`, `go/cmd/ardur-agent-recognition-benchmark/`; [evaluation](reference/agent-recognition-evaluation.md) | Heuristics do not prove identity or provenance. Older “preview” wording describes an opt-in feature, not this support label. [Status](../STATUS.md). |
| Posture index | Scans and reports a local posture view. | `ardur posture`; [CLI](../python/vibap/cli.py) | A posture report does not establish semantic safety. [Limits](known-limitations.md). |
| Semantic judge and behavioural fingerprinting | Experiments with semantic and behavioural signals. | [Judge](../python/vibap/semantic_judge.py), [fingerprinting](../python/vibap/behavioral_fingerprint.py) | Library prototypes are not wired into proxy verdicts. [Limits](known-limitations.md#research-and-foundation-surfaces-not-yet-broad-runtime-claims). |
| AuditBench and all benchmarks | Replays fixtures, labels and scores local experiments; evaluates latency reports. | `go/cmd/auditbench-label/`, `go/cmd/auditbench-oracle/`, `go/cmd/auditbench-score/`, `go/cmd/benchcheck/`, `ardur latency-gate`, `examples/_shared/`; [protocol](specs/auditbench-evaluation-protocol-v0.1.md), [benchmarks](../go/benchmark/) | Synthetic results are not population accuracy or a completed annotation study. [Limits](known-limitations.md). |
| Fixture generators | Writes synthetic receiver, DRP, offline-checker and Gemini CLI inputs. All fixture generator commands and scripts are Lab, even for higher-label consumers. | `ardur receiver-attestation-fixture`, `ardur drp-profile-fixture`, `ardur offline-verification-fixture`, `ardur gemini-cli-fixture`; [CLI](../python/vibap/cli.py), [scripts](../scripts/) | Fixture success is not live integration evidence. [Testing boundaries](TESTING.md). |
| macOS Endpoint Security and Windows work | Tracks future platform capture work. | [Coverage map](coverage-map.md), [roadmap](../ROADMAP.md) | No cross-platform kernel-enforcement claim. [Capture boundary](../STATUS.md#capture-boundary). |

## Moving a part up or down

A move up needs tests in required checks, clear docs, a real user path that can
be followed from setup to a checked result, and known limits written down.
Review the evidence for that path, including failures, before changing its row.
A passing fixture alone is not enough. Required checks and platform limits must
stay explicit; see [Testing](TESTING.md) and [the workflows](../.github/workflows/).

Move a part down when its path breaks, required coverage is lost, or its claims
outgrow its evidence. Update this page, its linked limits and the CHANGELOG in
the same change. Announce breaking changes to Supported parts there. A label
change does not remove code, rename a protocol, or change receipt validity.

## What no label covers

No label covers calls that bypass the configured adapter, provider-hidden
behavior, unseen shell side effects, universal semantic safety, or universal
host capture. Labels do not certify security or replace identity, isolation or
network controls. See [the security model](security-model.md) and
[known limitations](known-limitations.md). Historical reports, articles and
recordings are dated evidence, not current support promises. Internal build
helpers are not a supported user interface merely because checks use them.

## Keeping the inventory complete

[The completeness test](../python/tests/test_support_levels.py) reads the tables
above. In the command or source path column, exact code spans identify CLI
commands, console scripts, example folders, plugins, Go binaries and policy
backend files. Keep each discovered item in exactly one row. Spell out folder
and file names; wildcards would hide new unreviewed parts. Other source links
explain claims but do not assign labels. The test checks inventory coverage,
not runtime correctness or whether a part has earned its label.
