# Linux Agent-Recognition Overhead And Loss Harness

Ardur ships a real-Linux reference-paired benchmark for the opt-in
`ardur-kernelcaptured --agent-recognition` path. It measures the same
deterministic native exec corpus with recognition disabled, with the exact
target-branch daemon enabled, and with the candidate daemon enabled. It records
all three raw arms and fails closed when lifecycle or fingerprint work is not
completely accounted in either enabled arm.

This is host-specific engineering evidence. It is not a universal overhead
number, an accuracy study, identity attestation, or proof that the observed
process is governed.

## Measurement contract

Each run uses one copied native workload whose basename is `codex`, one
generated owner-only fingerprint registry, and the production daemon's fixed
non-blocking fingerprint queue and worker count. The harness copies and hashes
both daemon executables into its private workspace before measurement. It
performs one or more discarded warm-up groups followed by at least 20 measured
groups. The baseline-off, exact-reference-on, and candidate-on arm order rotates
deterministically through all six permutations so one arm does not always pay
the same thermal or scheduling position.

Every group records:

- the baseline, exact-reference-enabled, and candidate-enabled observations,
  including both daemon binary SHA-256 digests and exact source SHAs;
- the baseline and candidate workload elapsed time, including the signed
  overhead numerator, baseline denominator, and percentage;
- daemon CPU runtime summed across `/proc/<pid>/task/*/schedstat` and daemon
  peak RSS from procfs;
- workload completions and authenticated daemon health responsiveness;
- lifecycle delivered, producer-ringbuf-dropped, malformed, and unexplained
  counts;
- recognition candidate, recognized, rejected, and unexplained counts; and
- fingerprint success, mismatch, saturation, resolution-denied,
  process-exited, unsupported, size-exceeded, deadline-exceeded, in-flight,
  and unexplained counts.

The report recomputes p50, p95, minimum, maximum, and mean from the raw groups.
It carries both exact source SHAs, both executed daemon digests,
kernel/architecture/Go metadata, workload and registry digests, sample counts,
profile settings, gate result, and a SHA-256 artifact digest. It also records a
sanitized CPU model, cgroup `cpu.max`, effective CPU set, hosted-runner image
OS/version, and three bounded process-CPU calibration samples. Validation
recomputes every ledger, summary, overhead value, reference ratio, calibration
distribution, and artifact digest before the file is published.

The calibration hashes the exact copied workload bytes enough times to process
at least 256 MiB per sample and measures the controller process with
`CLOCK_PROCESS_CPUTIME_ID`. Workload size, iteration count, total bytes, sample
count, and digest are bounded and checked. The synthetic calibration is
diagnostic in v0.4. The hard CPU decision instead divides candidate daemon CPU
by exact-reference daemon CPU for the same profile and VM, then evaluates the
p50 of those pairwise ratios. Pair-ratio p95 remains diagnostic. Raw
current/reference daemon CPU, the legacy calibration ratio, and all calibration
samples remain in the artifact.

## Bounded profiles

| Profile set | Low | Sustained | Storm | Intended use |
|---|---:|---:|---:|---|
| `ci` | 4 events, concurrency 1 | 20 events, concurrency 4 | 80 events, concurrency 16 | Required pull-request and `dev` evidence |
| `release` | 20 events, concurrency 1 | 200 events, concurrency 16 | 800 events, concurrency 64 | Manual, longer release evidence |

Each process remains alive for 300 ms so the production asynchronous resolver
can open and hash the executable before exit. The required CI profile uses one
warm-up and 20 measured groups. The release profile is only available through
explicit workflow dispatch or `--profile release`; it is not scheduled.

## Budget lifecycle

The v0.4 workflow compares the candidate daemon with an exact target-branch
reference on the same VM. Pull requests use the event's exact base SHA; `dev`
pushes use the exact pre-push SHA; manual evidence runs use the candidate
branch's merge-base with `dev`. Both source SHAs and both executed binary
digests are part of the artifact.

Automatic pull-request and `dev` CI must load
`agent-recognition-benchmark-budget-v0.4.json`. Its reviewed evidence is bound
to retained reports, including the predecessor gate failure and subsequent
revision evidence. A missing budget fails at a preflight step before spending benchmark
time. An explicit
`workflow_dispatch` with profile `ci` is the only hosted evidence-only path for
collecting a replacement evidence set; reviewers must inspect at least three
independent exact-head artifacts before replacing both those reports and the
budget bound to their artifact digests. Manual `release` runs remain
budget-independent experiments.

`not_evaluated` applies only to performance. Even without a budget, any drop,
malformed or unexplained capture, recognition rejection, fingerprint mismatch,
saturation, unavailable/in-flight work, partial reference accounting, or an
unexplained fingerprint outcome in either enabled arm produces a failing
artifact and exit 1. Evidence collection cannot turn a correctness failure into
a green calibration run.

The v0.4 budget records every evidence artifact digest and per-profile wall p50
and p95, candidate/reference daemon CPU p50 and p95 ratios, peak RSS, explicit
tolerances, and supported runner classes. Hard wall and CPU decisions use p50;
p95 remains visible diagnostic evidence because one upper-tail pair controls a
20-sample nearest-rank p95. The required budget currently supports only
`linux/amd64`, four logical CPUs, unlimited cgroup CPU bandwidth (`max 100000`),
effective CPU set `0-3`, and the GitHub `ubuntu24` image class. The CPU model is
not allowlisted because the standard hosted-runner label does not promise a
particular processor model. A report outside that class fails with
`runner.unsupported`. A missing, renamed, schema-mixed, non-finite,
overflowing, or invalid budget fails closed instead of falling back to
`not_evaluated`. The command exits 1 when a budget or correctness gate is
exceeded and exits 2 for invalid input, unavailable measurement, schema drift,
digest mismatch, or report-publication failure.

After the capture, recognition, and fingerprint ledgers reach their terminal
state, each arm also waits for the exact cumulative number of synchronous
fingerprint-observation records in the daemon's private JSONL log. That record
is written inside the observer on both the reference and candidate revisions,
so it is a common publication barrier even when an older reference daemon
increments its terminal counter first. The runner then re-reads and fully
validates the ledgers before taking the final CPU sample. A missing, extra,
malformed, oversized, unreadable, or late observation log, any wrapping capture,
recognition, or fingerprint counter aggregate, or any duration or CPU operand
that cannot be represented by the report's signed delta fields fails closed
during collection, summary construction, and strict report loading instead of
producing or accepting a partial ratio.

Budget evaluation always fails on a missing profile, too few samples, producer
drops, malformed records, unexplained capture, rejection, fingerprint queue
mismatch, saturation, unavailable fingerprint work, in-flight work, or
unexplained fingerprint outcomes. Tolerances cover runner variance; they never
convert loss or incorrect fingerprinting into a pass.

The historical v0.1, v0.2, and v0.3 reports and budgets remain strictly
loadable and digest-verifiable. They retain their original absolute,
synthetic-calibrated, or same-VM p95 CPU rules and are not silently
reinterpreted as the v0.4 median decision.

### Reviewed v0.4 evidence

Historical measurements from the linked raw reports; these are not release-code measurements or a cross-host capacity guarantee.

| Report | Calibration p50 | CI upload digest (not the linked file's SHA-256) |
|---|---:|---|
| [evidence-3bd8d0d-run29699641719.json](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-3bd8d0d-run29699641719.json) | [169.743 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-3bd8d0d-run29699641719.json) | [0e418115253b098345aee755ad916bd6a67df2ab0972e74081967a26abc076d0](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-3bd8d0d-run29699641719.json) |
| [evidence-3bd8d0d-run29699878928.json](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-3bd8d0d-run29699878928.json) | [191.753 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-3bd8d0d-run29699878928.json) | [ae744812e4a1e13f119dbabf9ce4bd095721af9e8de540bbfab4d3a7ae6d89f5](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-3bd8d0d-run29699878928.json) |
| [evidence-3bd8d0d-run29700082923.json](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-3bd8d0d-run29700082923.json) | [179.727 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-3bd8d0d-run29700082923.json) | [b1e810482693b77a09cb8a049edc4f65c1f8a8cf12484848136f7a1508521c9b](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-3bd8d0d-run29700082923.json) |
| [evidence-604f618-run29628939552.json](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-604f618-run29628939552.json) | [163.245 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-604f618-run29628939552.json) | [fb338e1fa2bc0b2657a603d1d424f3a71691efa22a58aa0f0f288dbe0649a176](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-604f618-run29628939552.json) |
| [evidence-86e4807-run29629137197.json](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-86e4807-run29629137197.json) | [133.040 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-86e4807-run29629137197.json) | [1f8c8d764ec87dd4094e7d249f4c78849116688218013ebf348698eb220d8284](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-86e4807-run29629137197.json) |
| [evidence-9c5f16b-run29580498313.json](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580498313.json) | [170.023 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580498313.json) | [a656f3ff388e67251bfc3848632cc03714fb455fe5ab5a4cb4a9d60a9cf57ba4](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580498313.json) |
| [evidence-9c5f16b-run29580918057.json](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580918057.json) | [191.558 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580918057.json) | [b3682ba292fa1288300c429ed1c39599acfc125afc9227f855bf82107f97be7e](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580918057.json) |
| [evidence-9c5f16b-run29581341003.json](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29581341003.json) | [169.963 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29581341003.json) | [32f3cc0c7f5811f4f72297310c1cbd11580130e1773b67e21f9da769c2fa2317](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29581341003.json) |

| Profile | Wall p50 range | Diagnostic wall p95 max | CPU p50 range | Diagnostic CPU p95 max | Max RSS |
|---|---:|---:|---:|---:|---:|
| low | [0.0052%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-86e4807-run29629137197.json)–[0.0708%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-3bd8d0d-run29700082923.json) | [0.1586%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-3bd8d0d-run29700082923.json) | [0.99282](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580498313.json)–[1.00847](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-3bd8d0d-run29700082923.json) | [1.16720](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-86e4807-run29629137197.json) | [13,572 KiB](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-3bd8d0d-run29700082923.json) |
| sustained | [0.0271%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-86e4807-run29629137197.json)–[0.1162%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29581341003.json) | [0.2453%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29581341003.json) | [0.98719](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-3bd8d0d-run29700082923.json)–[1.00840](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580498313.json) | [1.04282](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-604f618-run29628939552.json) | [13,604 KiB](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-604f618-run29628939552.json) |
| storm | [0.4927%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-86e4807-run29629137197.json)–[0.6806%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-3bd8d0d-run29699878928.json) | [1.2119%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-3bd8d0d-run29699878928.json) | [0.98969](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580498313.json)–[1.01750](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-86e4807-run29629137197.json) | [1.16693](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-86e4807-run29629137197.json) | [13,684 KiB](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-604f618-run29628939552.json) |

### Reviewed v0.3 predecessor evidence

Historical measurements from the linked raw reports; these are not release-code measurements or a cross-host capacity guarantee.

| Report | Calibration p50 | CI upload digest (not the linked file's SHA-256) |
|---|---:|---|
| [evidence-9c5f16b-run29580498313.json](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580498313.json) | [170.023 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580498313.json) | [a656f3ff388e67251bfc3848632cc03714fb455fe5ab5a4cb4a9d60a9cf57ba4](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580498313.json) |
| [evidence-9c5f16b-run29580918057.json](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580918057.json) | [191.558 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580918057.json) | [b3682ba292fa1288300c429ed1c39599acfc125afc9227f855bf82107f97be7e](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580918057.json) |
| [evidence-9c5f16b-run29581341003.json](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29581341003.json) | [169.963 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29581341003.json) | [32f3cc0c7f5811f4f72297310c1cbd11580130e1773b67e21f9da769c2fa2317](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29581341003.json) |

| Profile | Wall p50 range | Diagnostic wall p95 max | Candidate/reference CPU p95 range | Max RSS |
|---|---:|---:|---:|---:|
| low | [0.0082%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29581341003.json)–[0.0564%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580498313.json) | [0.0978%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580498313.json) | [1.03667](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29581341003.json)–[1.08923](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580918057.json) | [13,452 KiB](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29581341003.json) |
| sustained | [0.0931%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580918057.json)–[0.1162%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29581341003.json) | [0.2453%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29581341003.json) | [1.02637](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580498313.json)–[1.03465](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29581341003.json) | [13,496 KiB](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580918057.json) |
| storm | [0.6041%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580918057.json)–[0.6660%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29581341003.json) | [0.9916%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580498313.json) | [1.01344](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29580918057.json)–[1.05941](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29581341003.json) | [13,632 KiB](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-9c5f16b-run29581341003.json) |


### Retired v0.2 synthetic-calibration evidence

Historical measurements from the linked raw reports; these are not release-code measurements or a cross-host capacity guarantee.

| Report | Calibration p50 | CI upload digest (not the linked file's SHA-256) |
|---|---:|---|
| [evidence-a0bdcd9-run29575721818-attempt1.json](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt1.json) | [191.873 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt1.json) | [02b15844718be0ec716397b8b1d17b4efcfe9e6ecb19a40c8e424e1a7f658b06](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt1.json) |
| [evidence-a0bdcd9-run29575721818-attempt2.json](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt2.json) | [155.492 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt2.json) | [3150fd7e1a66fa8f9f958df9efcf64a550a1bac2d03061c724154aed7a385d5b](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt2.json) |
| [evidence-a0bdcd9-run29575721818-attempt3.json](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt3.json) | [191.909 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt3.json) | [6989c8b13c3f4bd68968be576c4adc708401e436c21afc6c30a3dfc2384b97e7](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt3.json) |

| Profile | Wall p50 range | Diagnostic wall p95 max | Normalized CPU p95 range | Budget evidence normalized CPU p95 | Max RSS |
|---|---:|---:|---:|---:|---:|
| low | [0.0299%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt2.json)–[0.0461%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt3.json) | [0.1033%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt2.json) | [0.06153](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt3.json)–[0.06499](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt2.json) | [0.06499](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt2.json) | [13,568 KiB](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt2.json) |
| sustained | [0.0321%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt2.json)–[0.0651%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt3.json) | [0.2045%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt2.json) | [0.24197](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt3.json)–[0.27459](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt2.json) | [0.27459](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt2.json) | [13,592 KiB](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt2.json) |
| storm | [0.5798%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt1.json)–[0.6100%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt2.json) | [1.1457%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt1.json) | [0.86626](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt1.json)–[0.98490](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt2.json) | [0.98490](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt2.json) | [15,532 KiB](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-a0bdcd9-run29575721818-attempt1.json) |

### Historical v0.1 initial evidence

Historical measurements from the linked raw reports; these are not release-code measurements or a cross-host capacity guarantee.

| Report | Calibration p50 | CI upload digest (not the linked file's SHA-256) |
|---|---:|---|
| [baseline-967ba670.json](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-baseline-967ba670.json) | not recorded | [60ec1e25e89375e323d6b564a91b74283aae3b2995a6878665e1ecdc3a399530](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-baseline-967ba670.json) |

| Profile | Wall p50 range | Diagnostic wall p95 max | Enabled daemon CPU p95 | Max RSS |
|---|---:|---:|---:|---:|
| low | [0.0541%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-baseline-967ba670.json) | [0.1328%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-baseline-967ba670.json) | [13.45 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-baseline-967ba670.json) | [13,520 KiB](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-baseline-967ba670.json) |
| sustained | [0.0947%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-baseline-967ba670.json) | [0.1849%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-baseline-967ba670.json) | [63.49 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-baseline-967ba670.json) | [13,552 KiB](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-baseline-967ba670.json) |
| storm | [0.5420%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-baseline-967ba670.json) | [0.7791%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-baseline-967ba670.json) | [208.44 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-baseline-967ba670.json) | [13,672 KiB](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-baseline-967ba670.json) |

### Historical v0.1 corrected evidence

Historical measurements from the linked raw reports; these are not release-code measurements or a cross-host capacity guarantee.

| Report | Calibration p50 | CI upload digest (not the linked file's SHA-256) |
|---|---:|---|
| [evidence-203c101.json](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-203c101.json) | not recorded | [cd0a5e68b45757886e67d6f546de9e2be4bbf0f48f7fdaa1b9a0acbd279c9d23](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-203c101.json) |

| Profile | Wall p50 range | Diagnostic wall p95 max | Enabled daemon CPU p95 | Max RSS |
|---|---:|---:|---:|---:|
| low | [0.0619%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-203c101.json) | [0.0852%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-203c101.json) | [10.72 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-203c101.json) | [13,372 KiB](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-203c101.json) |
| sustained | [0.0419%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-203c101.json) | [0.1257%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-203c101.json) | [44.24 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-203c101.json) | [13,432 KiB](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-203c101.json) |
| storm | [0.5646%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-203c101.json) | [0.8334%](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-203c101.json) | [158.63 ms](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-203c101.json) | [13,464 KiB](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-203c101.json) |

The v0.3 report for run `29629137197` remains a failed historical report; aggregation does not turn it into a pass. The v0.2 calibration method was later falsified; its [failed report](../../go/pkg/kernelcapture/testdata/agent-recognition-benchmark-evidence-aaac953-run29577544792.json) remains retained. Run-duration and billing estimates without matching retained fields are omitted.

## Local real-Linux run

Build the candidate controller, workload, and daemon from the candidate
checkout, then build the reference daemon from a separate exact checkout:

```bash
cd go
go build -trimpath -o /tmp/ardur-kernelcaptured ./cmd/ardur-kernelcaptured
go build -trimpath -o /tmp/ardur-agent-recognition-benchmark ./cmd/ardur-agent-recognition-benchmark
go build -trimpath -o /tmp/ardur-agent-recognition-workload ./cmd/ardur-agent-recognition-workload
(cd /path/to/reference-checkout/go && \
  go build -trimpath -o /tmp/ardur-kernelcaptured-reference ./cmd/ardur-kernelcaptured)
```

Run only on an isolated disposable Linux host with BTF, bpffs, tracefs, root,
and no production Ardur daemon. The daemon uses a host-global bpffs namespace,
so a shared production host would make the evidence invalid and create a pin
collision risk.

```bash
sudo /tmp/ardur-agent-recognition-benchmark \
  --daemon-bin /tmp/ardur-kernelcaptured \
  --reference-daemon-bin /tmp/ardur-kernelcaptured-reference \
  --workload-bin /tmp/ardur-agent-recognition-workload \
  --source-sha "$(git rev-parse HEAD)" \
  --reference-source-sha "$(git -C /path/to/reference-checkout rev-parse HEAD)" \
  --output-dir /tmp/ardur-agent-recognition-report \
  --profile ci \
  --runner-image-os local \
  --runner-image-version unknown \
  --warmup-pairs 1 \
  --measured-pairs 20
```

The output directory is `0700`; the JSON report is written atomically as
`0600`. The report contains no full host path, argv, arbitrary environment,
process identifier, arbitrary host-executable digest, or payload. It does
include both copied daemon digests, the copied deterministic workload digest,
the canonical registry digest, and the bounded scheduling identity described
above. Runner image arguments are sanitized to printable, single-line,
128-byte values; local runs may use `unknown`.

## CI, privilege, and cost boundary

The dedicated workflow uses a fresh `ubuntu-24.04` GitHub-hosted VM, read-only
repository permission, commit-pinned actions, non-persistent checkout
credentials, and no secrets. It checks out and builds the exact current and
reference commits, verifies both checkout HEADs, and disables Go workspace
auto-discovery so candidate-controlled parent files cannot alter the reference
module build. Candidate tests and builds finish before the fresh reference
checkout; that tree must be clean and its daemon is built immediately with new
private module and build caches plus `go mod verify`. It mounts bpffs or tracefs
only when absent, runs the copied
artifacts with `sudo`, then uploads the owner-readable JSON report for 14 days.
The official checkout action supports exact refs and multiple side-by-side
checkouts: [actions/checkout](https://github.com/actions/checkout). GitHub
documents standard
hosted runners as fresh VMs and Linux runners as providing passwordless sudo:
[GitHub-hosted runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).
The official runner-image build records `ImageOS` and `ImageVersion` in the
runner environment; the workflow passes only those two bounded values:
[Ubuntu runner-image environment configuration](https://github.com/actions/runner-images/blob/main/images/ubuntu/scripts/build/configure-environment.sh).

The required profile consumes several CI minutes and performs 6,240 measured
workload execs plus warm-up across all three arms. That is roughly 50% more
measurement work than v0.2. Calibration adds exactly three
bounded 256-MiB-class hashing samples on the same VM; automatic CI does not
retry or launch multiple VMs to obtain a passing vote. The longer profile
increases CPU and runner time substantially and is manual. Public-repository
hosted-runner minutes are currently not billed, but self-hosted/private
execution still has real compute, queueing, energy, and possible per-minute
cost. Do not schedule the release profile without a longitudinal experiment
design.

## Primary-source basis

- Linux documents that a BPF ring-buffer reservation fails without blocking
  when no space remains. A separate monotonic producer-drop counter is therefore
  required to distinguish shedding from delivery:
  [BPF ring buffer](https://docs.kernel.org/bpf/ringbuf.html).
- Linux documents the first schedstat field as CPU runtime in nanoseconds. The
  harness sums it over the daemon's thread group because Go work is not confined
  to the process leader:
  [Scheduler statistics](https://docs.kernel.org/scheduler/sched-stats.html#proc-pid-schedstat).
- Linux documents `VmHWM` as peak resident set size and writing `5` to
  `/proc/PID/clear_refs` as resetting that watermark to current RSS. The
  harness resets it immediately before each profile so per-profile peaks do
  not inherit an earlier profile's high-water mark:
  [proc filesystem](https://docs.kernel.org/next/filesystems/proc.html).
- Linux documents `CLOCK_PROCESS_CPUTIME_ID` as process-wide CPU time and cgroup
  v2 `cpu.max` as the CPU bandwidth limit. The calibration and runner context
  use those kernel interfaces rather than elapsed wall time or an inferred
  runner class:
  [clock_gettime(2)](https://man7.org/linux/man-pages/man2/clock_gettime.2.html),
  [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html).
- NIST documents the sample median as robust against a small fraction of
  extreme observations. The hard wall decision therefore uses the already
  recorded p50 while retaining p95, maximum, and raw groups for diagnosis:
  [Measures of location](https://www.itl.nist.gov/div898/handbook/eda/section3/eda351.htm).
- Linux documents that `poll(2)` may return `EINTR` when a signal arrives
  before an event. The pidfd exit check retries that transient interruption
  instead of misclassifying it as an unsupported fingerprint target:
  [poll(2)](https://man7.org/linux/man-pages/man2/poll.2.html).

## Targeted verification

```bash
cd go
go test -race -count=1 \
  ./pkg/kernelcapture \
  ./cmd/ardur-kernelcaptured \
  ./cmd/ardur-agent-recognition-benchmark \
  ./cmd/ardur-agent-recognition-workload
```
