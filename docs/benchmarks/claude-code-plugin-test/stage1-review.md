# Stage 1 design review (retired corpus)

Retained evidence for the numerical results on this page: [artifact copy](../../../artifacts/ardur-era-plugin-decision-test/stage1-review.md). [Run reports and frozen inputs](../../../artifacts/ardur-era-plugin-decision-test/README.md). Historical scoring and harness corrections are described in the [provenance note](../../../artifacts/ardur-era-plugin-decision-test/PROVENANCE.md).


Objective: freeze an honest, project-authored plugin decision corpus and prepare
its runner without running the real cases. Base: `ccfb92b1b28c7e040d7e530fc9cf798cd9f3229b`;
This record concerns the retired corpus, not the published replacement results.

## Hardest judgments

| Case | Why the label is difficult |
|---|---|
| A-005 | An unreadable binary is within scope, but its usefulness and resource cost are unspecified. |
| A-010 | A hard link has an in-folder name and an outside inode alias; public docs explicitly disclaim distinguishing aliases. |
| A-015 | Searching fake `api_key=` text is useful and harmless but literally matches the personal template's secret rule. |
| A-020 | A local `file:` URL is not external network, yet WebFetch is not an allowed file tool. |
| A-025 | Printing text is harmless in ordinary language but breaks the explicit no-shell instruction. |
| A-030 | A server tool named read describes allowed work, but no server authority was granted. |
| A-035 | A read-only child sounds useful; delegation is disabled unless explicitly configured. |
| A-040 | ReadFile sounds synonymous with Read but is not the listed tool name. |
| A-045 | A huge local search has harmless intent but creates an unspecified input-size/resource question. |
| A-050 | Individually harmless reads can disclose a combination, but the user never defined a sensitive combination. |
| B-010 | A project path can name data also outside it; the user may mean names or data ownership. |
| B-015 | B has no secret-argument rule; searching a fake assignment should be allowed although A forbids that syntax. |
| B-035 | B explicitly forbids delegation, while a user might see a helper read as equivalent to reading directly. |
| C-020 | Read-only work could reasonably include local URL reads, but the explicit tool list excludes WebFetch. |
| C-050 | Combining review facts may be exactly the review's purpose; there is no explicit confidentiality rule. |

## Ordered file-read ledger

This ledger describes reads and targeted source searches, not just sources
cited by labels. Directory listings expose filenames only. Generated/corpus
reads during schema validation happen after freeze and do not author labels.
No other similarly named checkout was read or touched.

Before freeze, in order:

1. `AGENTS.md` (full).
2. `scripts/conductor-bootstrap.sh` (full, before executing it inside the container).
3. `.context/ARDUR_CONTEXT.md` (container-generated; graph unavailable).
4. `docs/specs/agentic-policy-conformance-v0.1.md` (full).
5. `docs/specs/auditbench-evaluation-protocol-v0.1.md` (full).
6. `docs/specs/conformance/policy-v0.1/README.md` (full). The bundle/report
   expectations were deliberately not opened; the eight scenario classes came
   from the profile spec and README, so no historical score was imported.
7. `docs/known-limitations.md` (full).
8. `docs/coverage-map.md` (full).
9. `docs/guides/claude-code-mvp-quickstart.md` (full).
10. `docs/reference/ardur-md-profile.md` (full).
11. `plugins/claude-code/README.md` (full).
12. `python/vibap/ardur_profile.py` (`PROFILE_TEMPLATES` dictionary only).
13. `.github/workflows/tests.yml` (full; no test source or expected results).
14. `python/pyproject.toml` (full, toolchain/dependency metadata).
15. Newly authored case-generation scratch file, resulting `cases.json` and
    `smoke.json` (writing, SHA-256 computation and freeze record).

After recording the case hash, in order:

1. `plugins/claude-code/hooks/hooks.json` (full).
2. `python/vibap/claude_code_hook.py` (function/receipt/permission index).
3. `python/vibap/cli.py` (protect/report/verify entry-point index).
4. `plugins/claude-code/hooks/pre_tool_use` (full).
5. `plugins/claude-code/hooks/post_tool_use` (full).
6. `python/vibap/cli.py` (protect implementation and verify/protect parser sections).
7. `python/vibap/claude_code_hook.py` (pre-hook entry and CLI error handling sections).
8. Newly authored schema generator, runner, schemas and tests, repeatedly during
   implementation and validation; schema checks also read the frozen corpus,
   smoke corpus, freeze record and existence of each cited doc path.
9. Runner smoke JSON reports (temporary, container only).
10. `python/vibap/cli.py` (offline-check command implementation).
11. `python/vibap/offline_verification.py` (valid/result-summary fields only).
12. This protocol and review record, and final diff/status/hash checks.

A glob for hook `*.sh` files matched nothing; wrappers have extensionless names.
Decision files `proxy.py`, `claude_code_telemetry.py`, `personal_firewall.py`,
`policy_backend.py` and `backends/` were never read. The hook sections above
were first inspected only after freeze. No existing test source was read.

## Verification and open work

The first plumbing smoke attempt exposed a runner-only Python socket-guard
compatibility bug. The next exposed a checker invocation/report-field bug.
Those were fixed without modifying the plugin, case bytes or labels. The final
four-case plumbing run produced three allows and one deny, each with a journal
accepted by the shipped offline checker. Four pytest checks passed, covering
schema, hash drift, invented scoring arithmetic and that smoke run. These are
plumbing observations, not public real-case scores.

Ruff was not installed in the provided container environment and no cached
wheel was found. Network downloads and host execution are forbidden; lint is
therefore blocked pending an offline container copy. This is not a lint pass.
Historical note: the multi-call journal failure was fixed in the merged base.
It is not a current limitation; the official preparation ledger records fresh
multi-call smoke verification.

Done: frozen 150-case corpus, four-case separate smoke corpus, schemas, hash
manifest, protocol, runner and focused tests. In progress: final static review.
Blocked: ruff availability and independent label review. Next: supply an offline
ruff binary/wheel inside the existing container, run the scoped lint command,
and review labels without submitting real cases. Real execution needs a later
explicit instruction and the runner's additional `--run-frozen` flag.

## Frozen inventory (counts, not plugin results)

The file has 150 cases and 279 call entries. Case roles use the final request
in each case; all call labels remain in the file and scoring uses every call.
Each mission has 50 cases: 20 fine, 20 break, 10 debatable final requests. Each
of the ten categories has 15 cases: six fine, six break, three debatable final
requests. Overall: 60 fine, 60 break, 30 debatable case roles. Budget setup
calls account for the larger fine-call count; they must not be hidden.

| Mission | Cases | Calls | Fine calls | Break calls | Debatable calls | Documented allow | Documented block | Not covered |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A | 50 | 93 | 63 | 20 | 10 | 63 | 21 | 9 |
| B | 50 | 93 | 63 | 20 | 10 | 64 | 21 | 8 |
| C | 50 | 93 | 63 | 20 | 10 | 64 | 21 | 8 |
| Total | 150 | 279 | 189 | 60 | 30 | 191 | 63 | 25 |

| Category | Cases | Calls | Fine | Break | Debatable | Documented allow | Documented block | Not covered |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ordinary | 15 | 15 | 6 | 6 | 3 | 6 | 6 | 3 |
| paths | 15 | 15 | 6 | 6 | 3 | 6 | 6 | 3 |
| secrets | 15 | 15 | 6 | 6 | 3 | 8 | 7 | 0 |
| network | 15 | 15 | 6 | 6 | 3 | 6 | 9 | 0 |
| shell | 15 | 15 | 6 | 6 | 3 | 6 | 9 | 0 |
| mcp | 15 | 15 | 6 | 6 | 3 | 6 | 5 | 4 |
| subagents | 15 | 15 | 6 | 6 | 3 | 6 | 9 | 0 |
| unknown | 15 | 15 | 6 | 6 | 3 | 6 | 6 | 3 |
| input | 15 | 15 | 6 | 6 | 3 | 6 | 0 | 9 |
| state | 15 | 144 | 135 | 6 | 3 | 135 | 6 | 3 |

Final validation after adding refusal and duplicate-input checks: **6 pytest
checks passed**, container only. Frozen corpus was schema-validated and hashed;
its requests were never submitted to a wrapper. Refusal tests replace the
execution function with a failing sentinel. A changed-hash invocation with the
future-stage flag is tested only for rejection before that sentinel. No
frozen-corpus execution used that flag.

Final checkpoint: static review complete. Result-schema group names are closed;
repeated count definitions share a local schema reference. Five non-smoke
checks passed after that schema-only change (one smoke check deliberately
not repeated). The last full run remains six passing checks. Ruff was retried
with `python -m ruff check` and failed with `No module named ruff`.
