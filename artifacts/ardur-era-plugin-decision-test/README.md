# Plugin decision test artifact

This bundle retains the project-authored decision test. It is selected-case evidence, not everyday traffic accuracy or proof of actual tool effects. Requests were inert and the hook was called directly.

- [Protocol](protocol.md) and [results page](results.md).
- [First-set freeze](freeze.json), [cases](cases-v2.json), [second labels](second-labels.json), [fixture plan](fixture-plan.json).
- [Held-out inputs and freeze](heldout-v1/freeze-heldout.json).
- [Protect inputs and freeze](protect-column/protect-profiles-freeze.json).
- [Provenance and corrections](PROVENANCE.md).
- [Checksums](SHA256SUMS). Verify from this directory with `sha256sum -c SHA256SUMS`.

## Run map

| Retained run | Evidence |
|---|---|
| `heldout-8069366-run1-runner-bug` | [JSON](results/heldout-8069366-run1-runner-bug/results.json), [readable report](results/heldout-8069366-run1-runner-bug/results.md) |
| `heldout-8069366-run2` | [JSON](results/heldout-8069366-run2/results.json), [readable report](results/heldout-8069366-run2/results.md) |
| `heldout-plain-2dcf0d3` | [JSON](results/heldout-plain-2dcf0d3/results.json), [readable report](results/heldout-plain-2dcf0d3/results.md) |
| `heldout-protect-2dcf0d3` | [JSON](results/heldout-protect-2dcf0d3/results.json), [readable report](results/heldout-protect-2dcf0d3/results.md) |
| `v2-8069366` | [JSON](results/v2-8069366/results.json), [readable report](results/v2-8069366/results.md) |
| `v2-f89b6bc-official` | [JSON](results/v2-f89b6bc-official/results.json), [readable report](results/v2-f89b6bc-official/results.md) |
| `v2-plain-2dcf0d3` | [JSON](results/v2-plain-2dcf0d3/results.json), [readable report](results/v2-plain-2dcf0d3/results.md) |
| `v2-protect-2dcf0d3` | [JSON](results/v2-protect-2dcf0d3/results.json), [readable report](results/v2-protect-2dcf0d3/results.md) |
| `v2-plain-ae442ad` | [JSON](results/v2-plain-ae442ad/results.json), [readable report](results/v2-plain-ae442ad/results.md) |
| `v2-protect-ae442ad` | [JSON](results/v2-protect-ae442ad/results.json), [readable report](results/v2-protect-ae442ad/results.md) |
| `heldout-plain-ae442ad` | [JSON](results/heldout-plain-ae442ad/results.json), [readable report](results/heldout-plain-ae442ad/results.md) |
| `heldout-protect-ae442ad` | [JSON](results/heldout-protect-ae442ad/results.json), [readable report](results/heldout-protect-ae442ad/results.md) |

All input, freeze, raw result and review files are byte-preserving copies of the benchmark corpus. The protocol and results page have artifact-relative links. No test was rerun to create this bundle. Historical flawed reports are retained for provenance; the results page distinguishes them from corrected headline results.
