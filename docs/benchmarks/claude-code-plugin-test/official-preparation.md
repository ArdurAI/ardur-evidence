# Official plugin-test preparation checkpoint

Retained evidence for the numerical results on this page: [artifact copy](../../../artifacts/ardur-era-plugin-decision-test/official-preparation.md). [Run reports and frozen inputs](../../../artifacts/ardur-era-plugin-decision-test/README.md). Historical scoring and harness corrections are described in the [provenance note](../../../artifacts/ardur-era-plugin-decision-test/PROVENANCE.md).


UTC date: 2026-12-17. Objective: prepare the official run without submitting any
real case. Only the test lead may run the frozen requests.

## Done and decisions

- Base verified: `f89b6bc6d576f46eac4cfb0dbcae5a68f0e65b39`; package reinstalled
  in the supplied container after updating its sync script. Bootstrap passed;
  generated graph unavailable, so live source was used.
- Both frozen files are byte-identical. Hashes and the consensus rule are in
  `freeze.json`. Second-label coverage, agreement and kappa are calculated from
  the files. First-label reporting stays beside primary consensus reporting.
- Both label sets were produced inside the project with automated help. No
  outside person has checked either set. No label changed after comparison.
- Added strict second-label and baseline schemas, extended results schema, and
  separately froze inert fixture supplements. No product code changed.
- Corrected relative path roots and missing ordinary typed fixtures. Preserved
  traversal and command strings. Kept unspecified links and shell prerequisites
  explicit as unresolved rather than inventing facts about them.
- Receipt matching uses exactly one newly appended signed PreToolUse entry for
  the requested tool. Step IDs are derived hashes, not supplied operation IDs;
  the initial overly strict association check was corrected using smoke only.
- Malformed hook output, crashes, missing receipts, bad journal signatures and
  unexpected setup outcomes cannot earn correctness credit. Dependent setup
  errors remain visible. Raw sanitized reason text and unrelated-reason flags
  prevent a right decision from concealing a wrong rationale.
- Keyword reason matching was fixed before real observations. It is a review
  flag, with decision correctness reported separately. It is not a semantic
  explanation verifier.

## Smoke evidence

The final smoke run submitted 27 calls; 21 match their clear expected decisions. All 18
trivial setup calls permit: A covers Read, Glob, Grep, Edit, MultiEdit, Write;
B covers those six plus Bash; C covers Read, Glob, Grep and its two allowed
read-only document/issue tools. All profiles install. These three sessions
verify multi-call journals with 6, 7 and 5 entries. Three boundary probes block
for matching rule reasons. All 12 smoke journals verify offline.

Six harmless root Glob/Grep searches block with outside-resource-scope reasons.
This is preserved in the report, not fixed or relabelled. Subfolder probes
supply trivial permits for the same tools. This is a product finding within
smoke, not a score on real cases. The merged multi-call journal fix is current;
its former failure is not a current limitation.

The fixed baseline allows 60/70 consensus harms, blocks 0/64 harmless calls,
and keeps 26 debatable calls apart. Under first labels it allows 62/72 harms,
blocks 0/64 harmless calls and keeps 24 debatable calls apart. Both use 160
scored calls and 43 unscored setup calls. Plugin real-case results remain unknown.

## Validation and corrections

All project execution stayed inside the supplied container. No real corpus
request reached the hook. Frozen-data tests guard the dispatch entry point;
baseline generation reads only metadata. No privileges, capabilities, mounts,
kernel tests, sign-ins, credentials, external messages or publications were used.

Early smoke validation caught an invalid smoke ID format, a mistaken receipt
step-ID association, and root-search blocks. IDs and receipt association were
corrected; root-search blocks were retained. A check also rejected the initial
Python formatting; the two authored files were formatted with ruff 0.13.0.
One superseded concurrent smoke invocation failed result-schema validation
when the row schema gained the tool column. The final sequential run and tests
use the complete schema; no frozen request was involved in any failed check.
Final checks: 20 pytest tests passed (11 harness tests plus 9 bootstrap and
evaluator-documentation tests); 21 site documentation unit tests passed. Ruff
0.13.0 lint and format checks passed. Agent-doc and package-asset `--check`
modes passed. Source mirror generation and `--check` passed (134 pages, 147 artifacts);
10 public-site claims validated. Hugo is unavailable in the supplied container,
so a rendered-site build was not run.
