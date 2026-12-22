# Provenance

The corpus and earlier runs were copied from `ae442ad109cbadd604cd79e24f4f476b42cb212e`, not remeasured; the four `ae442ad` runs were added in the release-prep commit. No invocation log or exact runner revision was retained by the original experiment.

## Product commits per run

| Run | Product commit | Qualification |
|---|---|---|
| `v2-f89b6bc-official` | `f89b6bc` | Before path fixes; historical reason flags need corrected interpretation. |
| `v2-8069366` | `8069366` | Path fixes; historical reason flags need corrected interpretation. |
| `heldout-8069366-run1-runner-bug` | `8069366` | Home-path harness bug; excluded from headline. |
| `heldout-8069366-run2` | `8069366` | Corrected home-path handling. |
| `v2-plain-2dcf0d3`, `heldout-plain-2dcf0d3` | `2dcf0d3` | Plain configuration. |
| `v2-protect-2dcf0d3`, `heldout-protect-2dcf0d3` | `2dcf0d3` | Frozen Protect profiles; marked unofficial because profiles differ. |

See the [run map](README.md#run-map) for every retained report. Smoke and baseline files are preparation evidence, not headline product results; a separate product commit for them is not recorded.

## Release code (ae442ad)

The four `ae442ad` run folders retain release-code results: first-set plain and Protect, and former held-out plain and Protect. They use the same frozen inputs, and the runner with its later verdict-match check; every recorded journal verified. PR #488 reduced friction and strengthened secret checks. Protect uses mission-specific profiles and the default `If unsure: ask`, not the quick-start profile. Earlier results have been seen, so the formerly held-out set is no longer held out. Outcomes were recounted from scored rows after consensus labeling, including hypothetical approve/decline totals. No new test run was made during bundling.

## Freeze and blinding

The [first-set freeze](freeze.json) has no timestamp. The [held-out freeze](heldout-v1/freeze-heldout.json) records `2026-12-18T00:39:02+00:00`; the [Protect freeze](protect-column/protect-profiles-freeze.json) records `2026-12-18T02:07:38+00:00`. These are integrity records, not trusted timestamps. Run times and a separate exact blinding time are not recorded.

Cases were authored from missions and public documentation before runner/wrapper inspection, as qualified in the [protocol](protocol.md). The held-out author saw the original case set and protocol but did not open implementation, runner or result files. The protocol disclosed earlier behavior. A second label pass saw shuffled calls with renamed identifiers while first labels, reasons, categories and rules were hidden. This is a project-authored blinded pass, not outside human annotation. Protect profiles were written from mission text and format documentation, blind to cases and results; first-set Protect remains in-sample. The retained records do not establish whether held-out plain results were seen before Protect authoring.

## Corrections

- Home references were incorrectly prefixed with the working directory in the first held-out run. The corrected runner passes them through. Both runs and their comparison are retained.
- A traversal explanation earns right-reason credit only for the folder rule. Historical flags that gave private-content or protected-file credit are not authoritative corrected scores. The [results page](results.md) explains the rescoring without rewriting raw rows.
- The runner gained separate prompt outcomes and matching receipt checks before retained Protect runs. Hypothetical approve/decline totals are derived views, not observed user choices. Setup prompts are separate.

No frozen inputs, labels, freeze records or raw reports were edited during bundling. See [SHA256SUMS](SHA256SUMS). Method: copy retained files byte-for-byte, recount consensus outcomes from scored JSON rows, and hash every bundle file except the checksum manifest itself.
