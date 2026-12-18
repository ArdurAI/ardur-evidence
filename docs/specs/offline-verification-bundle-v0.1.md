# Offline Verification Bundle v0.1

Status: implemented public profile for independently runnable Ardur receipt
verification.

## 1. Scope

This profile composes an ordered Ardur Execution Receipt journal with the
portable evidence defined by:

- [Execution Receipt v0.2](./execution-receipt-v0.2.md);
- [Transparency Anchor v0.1](./transparency-anchor-v0.1.md); and
- [Receiver Attestation v0.1](./receiver-attestation-v0.1.md).

The result is a single evidence JSON file that can be checked without a running
Ardur service and without network access. Receipt-issuer, transparency-log, and
receiver public keys are separate verifier inputs. A bundle MUST NOT establish
trust in a key merely by carrying that key alongside the evidence.

The companion JSON Schema is
[`offline-verification-bundle-v0.1.schema.json`](./offline-verification-bundle-v0.1.schema.json).

## 2. Artifact Shape

The top-level object is:

```json
{
  "schema_version": "ardur.offline_verification_bundle.v0.1",
  "profile": "full-evidence",
  "journal": [
    {
      "receipt_jwt": "<compact JWS>",
      "transparency_anchor": { "...": "Transparency Anchor v0.1" },
      "receiver_attestation": { "...": "Receiver Attestation v0.1" }
    }
  ]
}
```

`journal` is the signed chain order. A verifier MUST NOT sort entries by
timestamp, receipt id, or evidence metadata before checking parent linkage.

Each `transparency_anchor.receipt_jwt` and
`receiver_attestation.receipt_jwt` MUST equal the journal entry's compact JWS
byte for byte. Matching decoded claims is insufficient because the sidecars
commit to the exact signed artifact.

The bundle contains no trusted-key field. Unknown top-level or journal-entry
members fail schema validation.

### Capacity and v0.1 compatibility

The input limit is 64 MiB, including any bundled evidence. Each compact
receipt is limited to 2 MiB and 1,024 policy outcomes. The proxy refuses
schema-invalid receipts and receipts exceeding either limit. A refused
receipt cannot authorize the call or advance the chain. Journals, report
timelines, correlation summaries and lists of authority narrowing steps
each allow up to 8,192 entries. These independent
limits apply together. Adding sidecars can put a bundle over the byte limit
even when the raw journal fits.

This revision raises the previous 2,048-entry resource bound in v0.1.
The wire format, signed values and verification rules are unchanged.
Previously valid inputs remain valid, so the schema identifiers stay the
same. Older readers can reject larger arrays. Update the checker and
both schemas before exchanging larger journals or reports.

Hook writers warn on stderr from 90% of either journal limit. The Claude
Code pre hook includes the warning in `systemMessage`; it can
repeat on later calls.
A fresh process rechecks the chain on each pre call. The hook daemon reuses
verified state only while no other process has appended to the journal, so
start a new trace as the journal grows. Sessions
using the same trace share that capacity. Claude Code stops admitting new
pre calls after 8,160 entries or when the proposed append would leave less
than 2 MiB plus one newline. Post, failure and subagent events can use the
remaining space until either hard limit. This reserve cannot guarantee room
for arbitrarily many concurrent results. Start a new passport or trace for
new work and let pending results finish on the original trace.

## 3. Verification Profiles

### 3.1 Full evidence

The default `full-evidence` profile requires:

1. a valid ES256 signature and supported receipt schema for every journal
   entry;
2. one root receipt followed by exact SHA-256 parent links;
3. unique receipt ids and JTIs in one trace/run-nonce lineage;
4. monotonic signed issuance and observation times;
5. a valid Transparency Anchor v0.1 inclusion proof for every receipt;
6. a valid `receiver-attested` envelope for every `compliant` receipt; and
7. a valid explicit `self-attested` envelope for every `violation` or
   `insufficient_evidence` receipt.

The conditional receiver rule is intentional. A compliant action reached the
receiver and can be co-signed. A denied action MUST be blocked before dispatch,
so requiring a receiver signature would contradict successful enforcement.
The self-attested envelope records that lower tier explicitly instead of
pretending the receiver participated.

### 3.2 Chain only

Legacy receipt JSONL can be checked only with explicit `--chain-only`. This
profile verifies receipt signatures and parent linkage but does not claim
transparency inclusion or receiver participation. Its result is
`verified_chain_only`, not `verified`.

The explicit option prevents an attacker from deleting external sidecars and
silently obtaining the same assurance label from a weaker input.

## 4. Offline Algorithm

An implementation conforming to this profile MUST:

1. read a bounded regular UTF-8 file and reject symlinks;
2. reject duplicate JSON object keys before schema validation;
3. cap full input size, compact-JWS size, and journal cardinality;
4. validate the outer bundle and every nested sidecar under its versioned
   schema;
5. verify all receipt signatures before trusting timeline fields;
6. check root shape, parent hash, parent id, uniqueness, lineage, and time
   ordering;
7. verify each transparency proof and signed checkpoint using the separately
   supplied log key;
8. verify each receiver state and signature using the separately supplied
   receiver key where required;
9. when the verifier supplies a maximum bundle age, reject a latest signed
   receipt `iat` outside that age or the configured future-clock-skew
   allowance;
10. when the verifier supplies a session seal, verify it under the receipt
    issuer key and require its `receipt_chain_head` to name the final receipt:
    the same `receipt_id` and the SHA-256 of that receipt's compact JWS;
11. fail the complete operation on the first invalid or missing required item;
    and
12. report `verification_mode: offline`, `revocation_checked: false`, whether
    signed receipt age was checked, and that one-time replay was not checked.

Archival verification does not reject a receipt merely because its short
runtime `exp` window elapsed. `--verify-expiry` opts into that additional
runtime-time check. Signatures, schemas, parent linkage, registration delay,
receiver delay, and signed chronology remain enforced in either mode.

By default, offline verification is retrospective audit verification: it does
not enforce receipt age or one-time presentation. A verifier consuming a
bundle near authorization time can supply `--max-bundle-age-s`. The verifier
then compares its current clock with the latest signed receipt `iat` and allows
at most `--freshness-clock-skew-s` seconds of future clock skew (default 60).
Both bounds are inclusive and non-negative. This is an age-bound freshness
anchor, not a nonce or replay cache: the same bundle can still be presented
more than once inside the accepted window. A consumer requiring one-time use
MUST add verifier-issued nonce binding or a persistent replay cache outside
this profile.

No verification step in this profile performs a network request. This is an
implementation property, not a claim that the host process is sandboxed from
all networking by the operating system.

## 5. Trust Roots

The verifier accepts these three public inputs as separate parameters:

| Role | Accepted key |
|---|---|
| Receipt issuer | ES256 / P-256 public key |
| Transparency log | Ed25519 or ECDSA key accepted by the anchor profile |
| Receiver | ES256 / P-256 public key distinct from the receipt issuer |

The verifier checks only that the three keys are distinct
(`trust_roots_not_distinct`). Distinctness is necessary for independence and is
not sufficient: it does not establish that the keys are held or administered by
different parties. A single operator holding all three private keys passes
every check this profile performs.

Reports include SHA-256 fingerprints of each SubjectPublicKeyInfo value. The
operator or auditor must compare those fingerprints with an independently
trusted inventory, certificate, policy, or communication channel. A valid
signature under an attacker-selected key proves internal consistency, not the
claimed signer identity.

## 6. Explorer Report

The verifier emits a chronological timeline with:

- `PERMIT`, `DENY`, `ERROR`, or `UNKNOWN` derived from the signed verdict
  (`compliant` / `violation` / `insufficient_evidence` / `unknown`);
- actor, grant, tool, action class, target, resource family, and side-effect
  class;
- signed policy-engine decisions and reasons;
- budget deltas, remaining budgets, and selected numeric cost measurements;
- receipt/chain, transparency, and receiver evidence status plus display
  references for anchors, logs and receiver attestations;
- `session_seal` with `checked` and `chain_head_matches`, present only when a
  session seal was supplied and named the final receipt; without a seal, the
  limitations state that receipts removed from the end of the journal cannot be
  detected; and
- a final verifier result and explicit limitations.

Authority narrowing is reported only when signed budget evidence proves a
decrease or a consuming/reserving delta, with no contradictory budget increase.
A rejected action alone does not narrow future authority. A changed grant id is
visible, but the report does not infer parent-scope containment without the
signed grant artifacts.

## 7. Redaction and Static HTML

Human, JSON, and HTML projections redact credential-shaped strings by default.
`--unsafe-show-sensitive` is an explicit local opt-in to the unredacted
projection. It does not weaken cryptographic checks.

Resource-scope denials preview the resource and up to three allowed
patterns, with a count of any others. Each preview is redacted before
clipping to 120 characters in the reason. The signed target is separate.
Report redaction still applies to both fields.

The explorer verifies the original signed values before formatting them.
Timeline labels, including targets, reasons, policy outcomes and evidence
references, have a 4,096 Unicode code point limit. The explorer uses
2,048 for timestamps, receipt, verifier, grant and trace IDs, actors, tools,
action and side-effect classes, resource families, sensitivity, policy
backends and decisions. Rule IDs use 256 and budget explanations use 512.
An empty optional policy reason is displayed as null. Budget and cost keys
outside the report's key syntax or starting with `ardur:field:` receive
distinct report-local aliases in that namespace. Comparisons and counts
use original values.

If either the original or its display exceeds the limit, the display is
`[ardur:shortened chars=N sha256=HEX]`. The count and lowercase SHA-256
refer to the original string and its UTF-8 bytes. No preview is shown.
When redaction changes the value or its display contains `[REDACTED]`,
the digest reads `omitted-redacted`. Unredacted output can expose digests.

The prefix `[ardur:` is reserved at the start of a label. Literals that
would start this way after whitespace, control and Unicode format character
cleanup receive one leading `[ardur:literal] `. Escaping counts toward the
display limit. Runtime correlation compares a complete event path with a
shortened target's digest. An omitted digest, a lone surrogate or the
marker text alone cannot establish an exact path match.

These display rules leave the signed bytes and the execution receipt
schema unchanged. Passing the reference offline checks alone does not
establish conformance to every length constraint in that separate schema.

Static HTML reports:

- contain no JavaScript;
- HTML-escape every evidence-derived value at the final rendering sink;
- carry a restrictive Content Security Policy;
- neutralize control and bidirectional formatting characters in displayed
  values; and
- are written atomically with mode `0600`.

The HTML and JSON reports are derived views. The original bundle, trust-root
fingerprints, and verifier command remain the authoritative reproducibility
inputs.

The JSON report's shape is fixed by
[`offline-verification-report-v0.1.schema.json`](./offline-verification-report-v0.1.schema.json),
which the verifier validates against before returning. Two properties of that
report are easy to misread: `result` has no failure value, because a failed
verification raises instead of producing a report, so the existence of a report
means verification succeeded rather than that nothing was wrong; and a receipt
verdict of `insufficient_evidence` appears in the timeline as the decision
`ERROR`, which is a governance verdict about missing evidence, not a verifier
fault.

Each anchored timeline entry also reports the anchor's `backend` verbatim and
an `anchor_class` derived from it: `self-hosted-log` for `c2sp-local-v1` and
`public-log-protocol` for `rekor-v1`. A valid anchor MUST carry both fields.
The summary reports `anchored_count` (valid anchors of any class) and
`public_log_protocol_anchored_count`.

The two classes are not symmetric, and a consumer must not treat them as
mirror images. `self-hosted-log` is a checked property: that backend writes a
local log, so the anchor is operator-administered by construction and MUST NOT
satisfy an externally-anchored gate. `public-log-protocol` is weaker than its
name may suggest — it records only that the public-log submission protocol was
used and that its evidence verified under the pinned transparency-log key. The
backend kind is supplied by the presenter and selects a verification branch; it
is not a signed statement about where the log ran. The Rekor URL accepts any
HTTPS host, including one inside the operator's deployment, and unlike the
self-hosted branch the checkpoint origin is not pinned.

A consumer gating on externally-bounded evidence therefore MUST NOT use
`anchored_count` alone, and MUST NOT treat
`public_log_protocol_anchored_count` as sufficient. That count is necessary but
not sufficient: the consumer MUST additionally confirm out of band that the
pinned transparency-log key belongs to a log administered outside the
operator's authority, comparing `trust_roots[transparency-log].spki_fingerprint`
and the entry's `log_id` against an independently trusted inventory.
Independence remains an operational property the verifier cannot check (see the
transparency anchor profile, section 5.2). Note that because a bundle pins a
single transparency-log key, a `self-hosted-log` anchor anywhere in the bundle
is evidence that the pinned key is operator-held.

## 8. CLI and Package

Full verification:

```text
ardur verify evidence.json \
  --receipt-public-key receipt-public.pem \
  --transparency-log-key log-public.pem \
  --receiver-public-key receiver-public.pem \
  --max-bundle-age-s 300 \
  --freshness-clock-skew-s 60 \
  --html-report report.html
```

Omit the two freshness options for retrospective audit verification. Supplying
`--freshness-clock-skew-s` without `--max-bundle-age-s` fails closed rather
than silently claiming a freshness check.

Explicit legacy downgrade:

```text
ardur verify receipts.jsonl \
  --receipt-public-key receipt-public.pem \
  --chain-only
```

`ardur-verify` is a dedicated console alias for `ardur verify`. Both ship in
the wheel and source distribution. Neither requires a running proxy, Hub,
database, or Ardur service.

The synthetic fixture command writes no private keys:

```text
ardur offline-verification-fixture --output ./offline-fixture
```

## 9. Failure Boundary

Stable failure categories include malformed/oversized input, duplicate JSON
keys, unsupported schema, invalid receipt chain, missing or substituted
sidecars, invalid inclusion proof, invalid receiver signature, missing trust
root, timestamp regression, invalid freshness policy, a stale or excessively
future-dated latest receipt, and unsafe output path.

Verification of a presented chain does not prove that the presenter supplied
every action, an unsuppressed chain tail, or an honest receiver. One valid
signed checkpoint does not prove log consistency across views. Offline mode
cannot discover revocation published after the evidence was assembled. An
accepted maximum age does not prove one-time presentation inside that window.

## 10. Primary References

- [Sigstore bundle protobuf v0.3](https://github.com/sigstore/protobuf-specs/blob/main/protos/sigstore_bundle.proto)
- [Sigstore verification documentation](https://docs.sigstore.dev/cosign/verifying/verify/)
- [Delegation Receipt Protocol draft-10, offline verification](https://datatracker.ietf.org/doc/draft-nelson-agent-delegation-receipts/10/)
- [OWASP Cross Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [RFC 8785: JSON Canonicalization Scheme](https://www.rfc-editor.org/rfc/rfc8785.html)
- [RFC 7519: JSON Web Token `iat` and `jti` claims](https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.6)
- [RFC 9683: Remote Attestation Procedures Architecture, freshness](https://www.rfc-editor.org/rfc/rfc9683.html#section-10.2)
- [NIST SP 800-63C-4: assertion replay protection](https://pages.nist.gov/800-63-4/sp800-63c.html#replay)
