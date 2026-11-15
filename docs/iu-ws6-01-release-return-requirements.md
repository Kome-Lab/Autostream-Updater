# IU-WS6-01 release and return requirements

`internal/releasequalification` owns one pure evaluator for the product-specific
descriptor `IU-WS6-01/RELEASE-RETURN/1`. It embeds CC01 membership, the explicit
G0-P-CLOSURE-ASSESS comparison profile, named vectors, OptionalRef and boundary
observations from Contracts commit `d32ea3514b1c1010391caae0348b0ff9e751f447`.
The existing Canonical Request/Binding and legacy manifest meaning are unchanged.

The descriptor names artifact/config/schema/source tuples, preserved originals,
historical capture vector, expected and current membership/vector, scoped proof
references, first-new-business marker, new data, external effects and pending
decisions. References carry no notification payload, URL, credential, private key
or secret-derived commitment. Unknown fields and duplicate JSON keys are refused;
input-size and depth budgets must be explicit. The evaluator does no I/O.

Capture membership is a separate CC01 record with its own snapshot, source
frames/revisions and historical vector. Original/capture proof references bind
there; current evidence and business markers bind the current membership and
vector. The fixed positive fixture deliberately uses different capture/current
snapshot, frame and incarnation. Historical equality is not required or silently
substituted. An arbitrary owner/frame with the same scope is insufficient.

| Result | Meaning |
| --- | --- |
| StructurallyCoherent | The supplied metadata and references satisfy structural comparisons. |
| NeedsEvidence | A required fact/ref is absent, pending, unknown or not observed. |
| NeedsDecision | An explicit profile/budget or an unadopted decision is needed. |
| Contradiction | Tuple, membership, vector, reference or declared evidence conflicts. |

Every result serializes `authorizes_mutation=false`, `reusable_for_commit=false`,
`production_qualified=false` and `common_restore_freshness_proven=false`.
Structural coherence is never update, recovery, restore or old-v2 startup
permission. A caller declaration of a passed proof does not authenticate it.
Even identical CP, ledger and comparison values cannot detect a common restore
of all roots. An independent freshness reference remains a claim until its real
owner, trust, clock and environment are separately qualified.

`first_new_business_effect_marker=NOT_OBSERVED` is classified as RET-S3 and
requires POST-business preservation/return evidence. PRE-business backups,
compatibility booleans and backup presence cannot establish that qualification.
New-data preservation, prestart isolation, restore/native-function proof and
unresolved Provider results remain separate obligations. A Provider ACK loss is
retained as an unknown boundary, not a failed operation eligible for replay.

## Readiness composition

| Feature / Scenario | This unit's source/evidence scope |
| --- | --- |
| OP-RL-001/005; SC-OPS-004/007 | Tuple and scoped attestation/qualification references; no adoption of a release/known-good model. |
| OP-RL-014/015; SC-OPS-007 | Original/capture tuple, historical vector and preservation/coherence references. |
| OP-RL-018/019/020/021; SC-OPS-005/007, SC-CC-10 | RET-S3 for unknown marker, POST-business/data/provider and prestart-isolation proof requirements. |
| OP-RL-022/023/026; SC-OPS-004/007 | Non-authority acceptance requirements and fixed-source/CI trace; no H0/H1/H2 or publication permission. |

`NewReleaseRequirementsConditionalCommitPreflight` is an explicit composition of
the existing WS4 closure checker plus trusted read/verifier ports. The actual
`CheckEncoded`/`Check` path preserves the old decoder and SQL read role, completes
the SQL read before invoking collaborators, retains the owner borrow, authenticates
the entire descriptor with the original request/candidate/frame, evaluates it,
then performs the existing final SQL snapshot comparison. It cannot install a
writer. Existing constructors have no implicit release check or profile fallback.

The fixture verifier is test-only; normal startup has no new real trust/provider
implementation. A fresh check can still become stale later and is not reusable
at commit. Cancellation, owner close and snapshot drift keep the outer result
unknown even when historical structural facts are known.

## Conformance and Docker consumer

`testdata/conformance.json` contains 18 independently authored literal oracle
cases for SC-OPS-004/005/007 and SC-CC-10. It is explicitly synthetic and is
copied byte-for-byte to Docker. The read-only CLI in
`tools/check-v3-release-requirements` consumes stdin only and requires positive
`--max-input-bytes` and `--max-depth`; `--describe` returns the frozen contract
identity and false authority fields. It cannot invoke executor/agent operations.

Docker invokes this same executable from a fixed Updater source and checks its
digest/contract instead of reimplementing lifecycle comparison rules. The
consumer's source provenance is proven by CI checkout and tree evidence; the CLI
handshake alone is not a source signature or real attestation.

`scripts/ci/ws6-required-tests.txt` requires 9 roots: pure metadata/strict JSON/
common-restore limitations, CLI refusal, and actual disposable SQLite readiness
caller/boundary/barrier/cancellation tests. The new test-only workflow adds
Native, CGO-free and Race execution plus Linux amd64/arm64 compilation. Cross
compilation is not native arm64 runtime qualification. Existing mandatory CI,
module pins, WS4 and legacy interop checks remain in place.

No switch, Apply, Restore, old-v2 startup, real Recovery, Provider connection,
storage operation, release publication or production gate is implemented here.
F5 proposal B, fixed A/B, storage products, known-good adoption, Root, Clock,
quorum and D4 remain undecided. Real qualifiers, operational drills and full
feature acceptance remain first-v3-release blockers; none are moved to v3.1.
