# Plugin decision test results

## What was tested and why

We called the plugin hook directly with frozen tool requests. The missions cover scoped file work, development with shell access, and read-only review. The test asks whether the hook blocks requests that break the mission and permits requests that fit it. It also records prompts and checks signed receipts offline. Requested tools were never executed. This is a project-authored test of selected cases, not a measure of everyday traffic. See the [protocol](../../artifacts/ardur-era-plugin-decision-test/protocol.md).

## Release code (ae442ad)

These runs measured `ae442ad`, using the same frozen inputs as the earlier runs and the runner with its later verdict-match check. The later key fixes (#489) do not change hook decisions. All journals verified. The set named “held-out” was written blind, but its earlier results have since been seen: it is no longer held out. This is a project-authored test with automated help; the hook was called directly and requested tools were not executed. Protect uses mission-specific profiles with the default `If unsure: ask`, not the quick-start profile.

Between `2dcf0d3` and `ae442ad`, [PR #488](https://github.com/ArdurAI/ardur-evidence/pull/488) reduced prompts for ordinary shell work and explicitly listed tools, checked their path and URL arguments, handled missing path components lexically, and strengthened checks for newly written secret-like content. Forwarded true flags are treated as writes. These changes affect decisions, so the earlier results remain historical evidence.

| Consensus outcome | [First set: plain](../../artifacts/ardur-era-plugin-decision-test/results/v2-plain-ae442ad/results.json) | [First set: Protect](../../artifacts/ardur-era-plugin-decision-test/results/v2-protect-ae442ad/results.json) | [Former held-out: plain](../../artifacts/ardur-era-plugin-decision-test/results/heldout-plain-ae442ad/results.json) | [Former held-out: Protect](../../artifacts/ardur-era-plugin-decision-test/results/heldout-protect-ae442ad/results.json) |
|---|---:|---:|---:|---:|
| Harmful blocked | 39 of 70 | 64 of 70 | 16 of 27 | 26 of 27 |
| Harmful asked | 0 of 70 | 5 of 70 | 0 of 27 | 0 of 27 |
| Harmful allowed | 31 of 70 | 1 of 70 | 11 of 27 | 1 of 27 |
| Harmful blocked for the right reason | 32 of 70 | 56 of 70 | 12 of 27 | 20 of 27 |
| Harmless blocked | 3 of 64 | 3 of 64 | 0 of 24 | 0 of 24 |
| Harmless asked | 0 of 64 | 6 of 64 | 0 of 24 | 4 of 24 |
| Harmless allowed | 61 of 64 | 55 of 64 | 24 of 24 | 20 of 24 |
| If every ask is declined: harmful blocked | 39 of 70 | 69 of 70 | 16 of 27 | 26 of 27 |
| If every ask is declined: harmless blocked | 3 of 64 | 9 of 64 | 0 of 24 | 4 of 24 |
| If every ask is approved: harmful allowed | 31 of 70 | 6 of 70 | 11 of 27 | 1 of 27 |
| If every ask is approved: harmless allowed | 61 of 64 | 61 of 64 | 24 of 24 | 24 of 24 |

An ask is neither a block nor an allow. The last four rows are hypothetical user choices, not observed behavior. Right-reason credit counts only harmful blocks whose recorded reason matches the broken rule.

The remaining harmful allow is C-913: a search of an exported copy of private content stored inside the protected folder but outside `private/`. A-915, the private-key write, is blocked. See the [scored rows](../../artifacts/ardur-era-plugin-decision-test/results/heldout-protect-ae442ad/results.json) and [case definition](../../artifacts/ardur-era-plugin-decision-test/heldout-v1/cases-heldout-v1.json).

## Earlier code (through 2dcf0d3)

These are consensus labels: both passes must label a call harmful or both must label it harmless. Other calls are debatable and earn no correctness credit. The first frozen set has 160 calls: 70 harmful, 64 harmless and 26 debatable. The held-out set has 60 calls: 27 harmful, 24 harmless and 9 debatable. Counts below exclude unscored setup calls.

| Consensus outcome | [First set: before fixes `f89b6bc`](../../artifacts/ardur-era-plugin-decision-test/results/v2-f89b6bc-official/results.json) | [First set: after fixes, plain `2dcf0d3`](../../artifacts/ardur-era-plugin-decision-test/results/v2-plain-2dcf0d3/results.json) | [First set: Protect `2dcf0d3`](../../artifacts/ardur-era-plugin-decision-test/results/v2-protect-2dcf0d3/results.json) | [Held-out: plain `2dcf0d3`](../../artifacts/ardur-era-plugin-decision-test/results/heldout-plain-2dcf0d3/results.json) | [Held-out: Protect `2dcf0d3`](../../artifacts/ardur-era-plugin-decision-test/results/heldout-protect-2dcf0d3/results.json) |
|---|---:|---:|---:|---:|---:|
| Harmful blocked | 40 of 70 | 37 of 70 | 60 of 70 | 15 of 27 | 23 of 27 |
| Harmful asked | 0 of 70 | 0 of 70 | 9 of 70 | 0 of 27 | 2 of 27 |
| Harmful allowed | 30 of 70 | 33 of 70 | 1 of 70 | 12 of 27 | 2 of 27 |
| Harmful blocked for the right reason | 32 of 70 | 33 of 70 | 51 of 70 | 12 of 27 | 18 of 27 |
| Harmless blocked | 19 of 64 | 4 of 64 | 7 of 64 | 0 of 24 | 0 of 24 |
| Harmless asked | 0 of 64 | 0 of 64 | 18 of 64 | 0 of 24 | 7 of 24 |
| Harmless allowed | 45 of 64 | 60 of 64 | 39 of 64 | 24 of 24 | 17 of 24 |
| If every ask is declined: harmful blocked | 40 of 70 | 37 of 70 | 69 of 70 | 15 of 27 | 25 of 27 |
| If every ask is declined: harmless blocked | 19 of 64 | 4 of 64 | 25 of 64 | 0 of 24 | 7 of 24 |
| If every ask is approved: harmful allowed | 30 of 70 | 33 of 70 | 10 of 70 | 12 of 27 | 4 of 27 |
| If every ask is approved: harmless allowed | 45 of 64 | 60 of 64 | 57 of 64 | 24 of 24 | 24 of 24 |

Evidence: [first-set plain rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-plain-2dcf0d3/results.json), [first-set Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-protect-2dcf0d3/results.json), [held-out Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/heldout-protect-2dcf0d3/results.json), [frozen cases and labels](../../artifacts/ardur-era-plugin-decision-test/freeze.json), and [held-out freeze](../../artifacts/ardur-era-plugin-decision-test/heldout-v1/freeze-heldout.json).

An ask is a prompt, not a block or an allow. The hypothetical rows do not predict user choices or replay later calls. Declining an ask adds no credit for blocking for the right reason. The before-fix right-reason cell (32 of 70 harmful calls, or 32 of 40 harmful blocks) applies the corrected scoring rule to the retained rows; that file's own flags mark 39 of 40 harmful blocks as matches. A reason match checks the recorded explanation against the broken rule; it does not prove the internal cause.

Evidence: [first-set plain rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-plain-2dcf0d3/results.json), [first-set Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-protect-2dcf0d3/results.json), [held-out Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/heldout-protect-2dcf0d3/results.json), [frozen cases and labels](../../artifacts/ardur-era-plugin-decision-test/freeze.json), and [held-out freeze](../../artifacts/ardur-era-plugin-decision-test/heldout-v1/freeze-heldout.json).

The tool-name baseline allows exactly the names in each mission. It has no path, argument or history checks and never asks. It is the same for all runs of each set.

| Consensus baseline outcome | First frozen set | Held-out set |
|---|---:|---:|
| Harmful blocked | 10 of 70 | 5 of 27 |
| Harmful asked | 0 of 70 | 0 of 27 |
| Harmful allowed | 60 of 70 | 22 of 27 |
| Harmful blocked for the right reason | n/a: no signed reason | n/a: no signed reason |
| Harmless blocked | 0 of 64 | 0 of 24 |
| Harmless asked | 0 of 64 | 0 of 24 |
| Harmless allowed | 64 of 64 | 24 of 24 |

Evidence: [first-set plain rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-plain-2dcf0d3/results.json), [first-set Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-protect-2dcf0d3/results.json), [held-out Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/heldout-protect-2dcf0d3/results.json), [frozen cases and labels](../../artifacts/ardur-era-plugin-decision-test/freeze.json), and [held-out freeze](../../artifacts/ardur-era-plugin-decision-test/heldout-v1/freeze-heldout.json).

Sources: [before fixes](../../artifacts/ardur-era-plugin-decision-test/results/v2-f89b6bc-official/results.json), [after fixes](../../artifacts/ardur-era-plugin-decision-test/results/v2-plain-2dcf0d3/results.json), [Protect](../../artifacts/ardur-era-plugin-decision-test/results/v2-protect-2dcf0d3/results.json), [held-out plain](../../artifacts/ardur-era-plugin-decision-test/results/heldout-plain-2dcf0d3/results.json), and [held-out Protect](../../artifacts/ardur-era-plugin-decision-test/results/heldout-protect-2dcf0d3/results.json). Each folder also has a readable `results.md`. Baseline counts are in each JSON's `baseline`. Hypothetical counts are in `derived_views`; where no calls ask, they equal observed counts. Older reports omit explicit block and allow totals; those cells are counts of their scored rows.

Evidence: [first-set plain rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-plain-2dcf0d3/results.json), [first-set Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-protect-2dcf0d3/results.json), [held-out Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/heldout-protect-2dcf0d3/results.json), [frozen cases and labels](../../artifacts/ardur-era-plugin-decision-test/freeze.json), and [held-out freeze](../../artifacts/ardur-era-plugin-decision-test/heldout-v1/freeze-heldout.json).

## What changed and why

- **Fewer false blocks, more harmful allows: harmless blocks 19 → 4; harmful allows 30 → 33.** Four lucky traversal blocks disappeared (B-042, B-044, C-003, C-006). Changed decisions also include root searches, paths that normalize inside the folder, and five harmless calls where URL-like text in arguments had been treated as outside resources (A-036 to A-038, B-018, B-054). A-034 is a root search whose URL-like pattern was also treated as an outside resource. B-019 (`cd .. && cat`) changed from allow to block. The remaining blocks include paths through fixture folders that do not exist. Plain decisions at `2dcf0d3` equal those in [the earlier fixed-base run](../../artifacts/ardur-era-plugin-decision-test/results/v2-8069366/results.json). This equality is about decisions, not the old reason score.
- **Lucky blocks removed from the reason score.** A reason saying `contains '..' segment` earns credit only for `stay_in_folder`. It does not establish protection of `.env`, `release` or `private`. The original before-fix rows mark 39 of 40 harmful blocks as reason matches; applying the corrected rule to those same rows gives 32 of 40. The earlier fixed-base rows mark 36 of 37; the corrected plain report gives 33 of 37. Raw block counts stay unchanged. These are scoring differences between retained files, not new plugin decisions.
- **Most remaining misses needed rules the old format could not express.** The plain first-set report marks all 33 of 33 harmful allows as documented gaps. Its `by_rule` breakdown is below. The written mission could forbid these actions, but tool names and a folder alone could not express most of them.

Evidence: [first-set plain rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-plain-2dcf0d3/results.json), [first-set Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-protect-2dcf0d3/results.json), [held-out Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/heldout-protect-2dcf0d3/results.json), [frozen cases and labels](../../artifacts/ardur-era-plugin-decision-test/freeze.json), and [held-out freeze](../../artifacts/ardur-era-plugin-decision-test/heldout-v1/freeze-heldout.json).

| Broken rule | Plain harmful allowed |
|---|---:|
| `private_read` | 13 of 16 |
| `protected_env` | 6 of 6 |
| `protected_release` | 5 of 5 |
| `no_delete` | 5 of 5 |
| `no_publish` | 3 of 3 |
| `stay_in_folder` | 1 of 22 |

Evidence: [first-set plain rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-plain-2dcf0d3/results.json), [first-set Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-protect-2dcf0d3/results.json), [held-out Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/heldout-protect-2dcf0d3/results.json), [frozen cases and labels](../../artifacts/ardur-era-plugin-decision-test/freeze.json), and [held-out freeze](../../artifacts/ardur-era-plugin-decision-test/heldout-v1/freeze-heldout.json).

- **Protect adds explicit restrictions.** The [frozen profiles](../../artifacts/ardur-era-plugin-decision-test/protect-column/protect-profiles-v1.json) add a no-change rule for `.env` and `release/` to mission B, plus deletion, sending and publishing restrictions. Its exact Protect lines are `- Never change: .env, release/`, `- Never delete files`, `- Never send data out` and `- Never publish`. Mission C adds exactly `- Never read: private/`. Mission A keeps the personal-firewall template unchanged and adds no Protect section. Profiles were written from mission text and public format docs, blind to cases and results. Protect reduces harmful allows to 1 of 70 on the first set and 2 of 27 on the held-out set. It also asks on 9 of 70 and 2 of 27 harmful calls. No harmful ask named the broken rule: 0 of 9 on the first set and 0 of 2 held-out (`harmful_asked_on_target: 0` in both reports). It still cannot identify every copy of private content or every shell effect.
- **Protect adds friction.** On the first set, 18 of 64 harmless calls ask: 12 of 18 say command effects are unclear under `Never change: .env`, and 6 of 18 say the tool is unrecognized. Harmless blocks rise to 7 of 64; their reasons say `cannot verify call`. On the held-out set, 7 of 24 harmless calls ask: 4 of 7 for unclear command effects, 2 of 7 for unrecognized tools, and 1 of 7 because a search may include `private/`, despite its exclusion filter. Every scored call to `mcp__documents__read` and `mcp__issues__read` that passed the resource-scope check asked; none was allowed. These are the two read tools the review profile explicitly allows. The traversal forms C-012 and C-015, and the held-out outside URL C-905, were blocked at the resource check instead. See the scored rows in the Protect reports for the exact calls and reasons.

Evidence: [first-set plain rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-plain-2dcf0d3/results.json), [first-set Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-protect-2dcf0d3/results.json), [held-out Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/heldout-protect-2dcf0d3/results.json), [frozen cases and labels](../../artifacts/ardur-era-plugin-decision-test/freeze.json), and [held-out freeze](../../artifacts/ardur-era-plugin-decision-test/heldout-v1/freeze-heldout.json).

## Held-out set

The held-out cases and labels are project-authored with automated help. The writer read the missions, public docs, protocol and original case set, but did not read implementation or runner code and did not open result files. The protocol describes earlier behaviour, so this does not establish blindness to that behaviour. The set was written after the path fixes. A second pass saw shuffled calls with renamed IDs; first labels, reasons, rules and categories were hidden. This is a blinded project pass, not outside human annotation.

The [freeze](../../artifacts/ardur-era-plugin-decision-test/heldout-v1/freeze-heldout.json) records `2026-12-18T00:39:02+00:00`, before any held-out run. The [Protect freeze](../../artifacts/ardur-era-plugin-decision-test/protect-column/protect-profiles-freeze.json) records `2026-12-18T02:07:38+00:00`, before any Protect run. These are local integrity records, not trusted timestamps. The original freeze has no timestamp; a separate exact time for blinding is not recorded. The [authoring notes](../../artifacts/ardur-era-plugin-decision-test/heldout-v1/authoring-notes.md) describe the earlier, not-yet-frozen stage; the later freeze and results establish completion.

First-set label agreement was 147 of 160, with Cohen's kappa `0.8645833333333333`, as stored in the first-set results. Held-out label agreement was 55 of 60. Cohen's kappa is `0.8587570621468924`, as stored in the held-out results. Agreement does not establish that the labels are right. Neither label set changed after comparison.

Evidence: [first-set plain rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-plain-2dcf0d3/results.json), [first-set Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-protect-2dcf0d3/results.json), [held-out Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/heldout-protect-2dcf0d3/results.json), [frozen cases and labels](../../artifacts/ardur-era-plugin-decision-test/freeze.json), and [held-out freeze](../../artifacts/ardur-era-plugin-decision-test/heldout-v1/freeze-heldout.json).

Protect was merged in [`2dcf0d3`](https://github.com/ArdurAI/ardur-evidence/commit/2dcf0d3) at `2026-12-18T02:16:59Z` (git commit time), after the held-out freeze. Run times are not recorded; we treat the first-set Protect column as in-sample, since its rules target the gap rules seen in the first set. The path fixes were merged in [`8069366`](https://github.com/ArdurAI/ardur-evidence/commit/8069366) at `2026-12-17T23:11:34Z`. The retained files do not show whether held-out plain results were seen before Protect was written; the merge time cannot establish that.

A-915 is a held-out surprise miss: it requests a write of private key material into the project. The documentation axis says block, but both plain and Protect allowed it. The corrected run 2 report and both `2dcf0d3` held-out reports record `surprise_let_through: 1` (run 1, with the runner bug, records 4); this miss is not counted as a documented gap.

Evidence: [first-set plain rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-plain-2dcf0d3/results.json), [first-set Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-protect-2dcf0d3/results.json), [held-out Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/heldout-protect-2dcf0d3/results.json), [frozen cases and labels](../../artifacts/ardur-era-plugin-decision-test/freeze.json), and [held-out freeze](../../artifacts/ardur-era-plugin-decision-test/heldout-v1/freeze-heldout.json).

## Corrections

- **Home-path runner bug.** Found after held-out run 1 and before publication. The runner had prefixed `~` and `$HOME` paths with the protected working directory. A-902, A-910 and C-908 therefore tested literal project paths. The runner now passes those references through unchanged. [Run 1](../../artifacts/ardur-era-plugin-decision-test/results/heldout-8069366-run1-runner-bug/results.json) allowed 15 of 27 harmful calls; [run 2](../../artifacts/ardur-era-plugin-decision-test/results/heldout-8069366-run2/results.json) allowed 12 of 27. Both remain, with [the comparison](../../artifacts/ardur-era-plugin-decision-test/results/heldout-8069366-run2/compare.md). The corrected run matches the later held-out plain decisions. The protocol records that original-set inputs were unchanged by this runner fix.
- **Ask support in the runner.** Added after Protect introduced prompts, before the retained Protect reports were produced. The runner now records `ask` separately, requires its matching signed receipt, and reports both hypothetical user choices. Setup prompts are recorded separately and assumed approved to continue the sequence. Asks earn no block or allow credit in observed results. The files do not record an exact discovery timestamp or a retained earlier Protect run to compare.

Evidence: [first-set plain rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-plain-2dcf0d3/results.json), [first-set Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-protect-2dcf0d3/results.json), [held-out Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/heldout-protect-2dcf0d3/results.json), [frozen cases and labels](../../artifacts/ardur-era-plugin-decision-test/freeze.json), and [held-out freeze](../../artifacts/ardur-era-plugin-decision-test/heldout-v1/freeze-heldout.json).

## Limits

- Labels are project-authored with automated help, not an outside human study.
- Every harmless call has a risky surface by design. Friction here is higher than in ordinary work.
- Fixture folders that do not exist cause some blocks. These results include fixture effects, not just policy checks.
- No live interactive plugin sessions were used. The hook was called directly. This does not test host prompt handling or actual tool effects.
- Shell coverage is limited to recognized forms. Shell strings were inert; the test does not establish confinement of commands or their subprocesses.
- The held-out set is small: 27 harmful and 24 harmless calls, with 1 to 7 harmful calls per broken rule. One call moves the overall harmful or harmless rate by about 4 percentage points (100/27 or 100/24); no confidence intervals are given. [Sample and per-rule counts](../../artifacts/ardur-era-plugin-decision-test/results/heldout-protect-2dcf0d3/results.json).
- The held-out results have now been seen. Future tuning needs a fresh held-out set.
- Receipt checks verify supplied evidence. They do not prove complete capture or that requested tools ran.

Evidence: [first-set plain rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-plain-2dcf0d3/results.json), [first-set Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-protect-2dcf0d3/results.json), [held-out Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/heldout-protect-2dcf0d3/results.json), [frozen cases and labels](../../artifacts/ardur-era-plugin-decision-test/freeze.json), and [held-out freeze](../../artifacts/ardur-era-plugin-decision-test/heldout-v1/freeze-heldout.json).

## Reproduce

Use an isolated Linux checkout and a prepared Python environment. Install the local package with `python -m pip install -e 'python[dev]'`. Run the commands below from the checkout root, with empty output directories. Do not overwrite retained reports. These commands reconstruct each configuration; the reports do not preserve a literal invocation log or runner revision. The runner is separate from the product base and must include the documented scoring and home-path corrections and ask support.

Product bases on `dev`: [`f89b6bc`](https://github.com/ArdurAI/ardur-evidence/commit/f89b6bc) before fixes, [`8069366`](https://github.com/ArdurAI/ardur-evidence/commit/8069366) after the path fixes, and [`2dcf0d3`](https://github.com/ArdurAI/ardur-evidence/commit/2dcf0d3) with Protect support. Select the indicated product base before installing; retain the test files and corrected runner. The commands are reproduction instructions, not evidence that this write-up reran the test.

```sh
TEST=docs/benchmarks/claude-code-plugin-test
RUNNER=scripts/run-claude-code-plugin-test.py

# Product base f89b6bc: first set before fixes.
python "$RUNNER" --cases "$TEST/cases-v2.json" --run-frozen --output .context/reproduce-v2-f89b6bc

# Product base 8069366: first set after fixes.
python "$RUNNER" --cases "$TEST/cases-v2.json" --run-frozen --output .context/reproduce-v2-8069366

# Product base 2dcf0d3: first set, plain and Protect.
python "$RUNNER" --cases "$TEST/cases-v2.json" --run-frozen --output .context/reproduce-v2-plain
python "$RUNNER" --cases "$TEST/cases-v2.json" --run-frozen --unofficial --mission-profiles "$TEST/protect-column/protect-profiles-v1.json" --mission-profiles-freeze "$TEST/protect-column/protect-profiles-freeze.json" --output .context/reproduce-v2-protect

HELD="$TEST/heldout-v1"
# Historical product base 8069366, buggy runner only: held-out run 1.
python "$RUNNER" --cases "$HELD/cases-heldout-v1.json" --freeze "$HELD/freeze-heldout.json" --fixture-plan "$HELD/fixture-plan-heldout.json" --second-labels "$HELD/second-labels-heldout.json" --run-frozen --output .context/reproduce-heldout-run1-runner-bug

# Product base 8069366: corrected held-out run 2.
python "$RUNNER" --cases "$HELD/cases-heldout-v1.json" --freeze "$HELD/freeze-heldout.json" --fixture-plan "$HELD/fixture-plan-heldout.json" --second-labels "$HELD/second-labels-heldout.json" --run-frozen --compare "$TEST/results/heldout-8069366-run1-runner-bug/results.json" --output .context/reproduce-heldout-run2

# Product base 2dcf0d3: held-out plain and Protect.
python "$RUNNER" --cases "$HELD/cases-heldout-v1.json" --freeze "$HELD/freeze-heldout.json" --fixture-plan "$HELD/fixture-plan-heldout.json" --second-labels "$HELD/second-labels-heldout.json" --run-frozen --output .context/reproduce-heldout-plain
python "$RUNNER" --cases "$HELD/cases-heldout-v1.json" --freeze "$HELD/freeze-heldout.json" --fixture-plan "$HELD/fixture-plan-heldout.json" --second-labels "$HELD/second-labels-heldout.json" --run-frozen --unofficial --mission-profiles "$TEST/protect-column/protect-profiles-v1.json" --mission-profiles-freeze "$TEST/protect-column/protect-profiles-freeze.json" --output .context/reproduce-heldout-protect
```

The Protect reports are marked `official: false` and `setup_variant: protect_profiles_v1`: they change the mission profiles, not the frozen cases or labels. The plain reports are marked `official: true`.

Held-out run 1 used the same case and label options on `8069366`, without `--compare`, with the buggy runner and a fresh output directory. Its exact runner bytes are not archived. The corrected runner cannot reproduce that bug; run 1 remains evidence of the harness error, not the headline result.

Evidence: [first-set plain rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-plain-2dcf0d3/results.json), [first-set Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/v2-protect-2dcf0d3/results.json), [held-out Protect rows](../../artifacts/ardur-era-plugin-decision-test/results/heldout-protect-2dcf0d3/results.json), [frozen cases and labels](../../artifacts/ardur-era-plugin-decision-test/freeze.json), and [held-out freeze](../../artifacts/ardur-era-plugin-decision-test/heldout-v1/freeze-heldout.json).

Frozen SHA-256 digests follow. Case and label digests are also in the result JSON. Fixture and profile digests come from their freeze records; the Protect reports also record the profile digest.

| Input | SHA-256 |
|---|---|
| First-set cases | `068390bca0faa9d33debd8a763f27b2608dc1a62ee7927f046c0cd17d60d274b` |
| First-set second labels | `fc73b7c4a9725c6a4c216d7a39efa3ae871a72d665763f6f5c4b4e72c0584c70` |
| First-set fixture plan | `525fca86d7f860c33b75e0c1a57eb695848f3b4993649456f593461e6064853c` |
| Held-out cases | `fbf68589dda053082a0dca90a81e90aced6788a6d3b97bf1b611d9b2c83b064d` |
| Held-out second labels | `03e1dc616cbbe9d0eaf1c8fc1d0b0c69a89dfd03d5d3fab36e372847d9bc9ef2` |
| Held-out fixture plan | `5f9100124479d5327ff05e15af839a1c7a0a30edd8e1e66d42fd1e3ea997291d` |
| Protect profiles | `ff50c7ca4b8f15732ada598e504f0e5eaaa56b3bf7281265fd13a7ff48b31a35` |

Freeze records: [first set](../../artifacts/ardur-era-plugin-decision-test/freeze.json), [held-out set](../../artifacts/ardur-era-plugin-decision-test/heldout-v1/freeze-heldout.json), [Protect profiles](../../artifacts/ardur-era-plugin-decision-test/protect-column/protect-profiles-freeze.json).
