# IU-WS4-01: Completion to C10 read-only preflight

This unit adds an explicit shared-contract collaborator to the existing SQLite
preflight caller. It does not enable a production gate or issue mutation,
recovery, admission, consumption, fence, receipt or seal authority.

## Product caller and ownership

`NewClosureConditionalCommitPreflight` is the explicit integration entry.
The old constructor, immutable request decoder, Canonical Request/Binding,
SQLite schema and stored record bytes retain their behavior.

1. `CheckEncoded` uses the old `DecodeRequest` and old query authorization.
2. The existing SQLite lifecycle owner acquires its counted outer Read borrow.
3. The existing owner takes and releases the SQL read snapshot/transaction.
4. Existing Guard and independent Continuity verification run unchanged.
5. `ClosureReadPort.ObserveClosure` supplies a detached observation bound to
   the exact old Request and BackendReadFrame. No SQL transaction is held.
6. `ClosureVerifier.VerifyClosure` must authenticate the complete payload,
   affected process/writer roster, physical duties, provenance and freshness.
7. Shared validators and the product joins below assess the closure.
8. The existing SQL snapshot recheck and cancellation/Close overrides still run.
9. The outer borrow releases once. Historical ELIGIBLE cannot authorize commit.

The callback has no raw DB, SQL, pool, descriptor or Close capability. The
retained SQLite header descriptor and outer Read borrow remain owned by the
existing owner. They must not be relabeled as released to manufacture a
host-wide Drain proof. Real host exclusion and nonparticipant coverage are not
established by this process-local adapter.

## Explicit shared inputs

The module is pinned to Contracts commit
`d32ea3514b1c1010391caae0348b0ff9e751f447`. All new contract DTOs and generic
validation are imported from `github.com/Kome-Lab/Autostream-Contracts/v3lifecycle`.
There is no copied DTO/schema, default profile/limit, environment fallback,
automatic legacy projection or independently selected Root/Clock/storage.

`ClosurePreflightConfig` requires its exact version, full old Scope, explicit
ClosureAssess ComparisonProfile/limits, frozen CC01 Membership, frozen CC03
Admission, expected RevisionVector, read collaborator and verifier. Frozen
values are deep-copied at construction. The ordinary startup path does not
install this collaborator implicitly.

| Shared input | Consumer check |
| --- | --- |
| CC01 Membership | Shared ValidateRecord and CompareImmutable against the complete frozen roster; members omitted by another process do not qualify. |
| CC02 RevisionVector | Shared ValidateVector/CompareVectors; owner/resource/incarnation, boot, policy and other required axes remain explicit. |
| CC03 Admission | Shared ValidateRecord/CompareImmutable; frozen cut namespaces must have matching CC01 process members. |
| CC04 Completion | Shared ValidateRecord/AssessCompletion; exact CC03 cut namespace coverage, frontier, reservation and admission epoch joins. Holes, unclosed registration, unknown physical release and pending work prevent eligibility. |
| CC05 READY claim | Shared ValidateSealAgainstCompletion; exact domain, correlation, proof, source vector and frozen module. Future work is refused. This consumer never constructs a seal. |
| Boundary ObservationSet | Shared ValidateObservationSet preserves UNKNOWN, HELD and remaining duties; product joins additionally require resources/scopes to belong to the frozen domain. |
| Old Request/BackendReadFrame | Exact equality plus mandatory complete-payload authentication; nonempty proof references alone are insufficient. |

The same Request correlation is required on CC03/CC04/CC05. A well-formed
known CP/reference commit does not resolve a provider or projection UNKNOWN.
No operation is automatically reissued, retried, consumed or released. No
Recovery authority is inferred from ordinary authorization.

## Result boundary

A provider-free, fully observed synthetic closure can produce
`ELIGIBLE / closure_conditions_observed`. Both
`PreflightResult.AuthorizesMutation()` and `ReusableForCommit()` remain false,
including forged results. There is no Writer admission, mutation or reusable
capability. A later commit must repeat its checks inside the actual enforcement
boundary; this detached preflight does not provide distributed atomicity.

The frozen Contracts validators keep CC04 records with nonempty external
Effects pending. This unit preserves that boundary rather than treating a
local send, queue-empty claim or invented terminal fact as provider success.
Production ClosureReadPort/ClosureVerifier, real provider result qualification,
Root/Clock/storage decisions, host-wide enforcement, P-A consumption, reference
mutation, receipt writing, UDS root service, Host Fence, ServiceApply and Recovery
remain unconnected or outside this unit. No fixture qualifies production.

## Required synthetic test inventory

| Root | Evidence |
| --- | --- |
| TestIUWS4ClosureRequiresExplicitContract | Missing/unknown version, profile, limits, scope, roster, admission, vector or collaborator; foreign resource; no silent completion. |
| TestIUWS4ClosureAssessment | Shared typed positive and explicit refusal/unknown/held cases; missing members/partitions, holes, future proof, stale seal, boot/policy/epoch drift, incomplete child registration, provider/projection UNKNOWN and physical duties. |
| TestIUWS4ClosureConfigIsDetached | Frozen config is isolated from caller mutation. |
| TestIUWS4ClosureSQLiteCaller | Actual temporary SQLite owner, old CheckEncoded caller, complete-payload verifier, borrow/transaction position, unchanged DB bytes, no writer, old constructor/decoder compatibility. |
| TestIUWS4ClosureSQLiteBoundaries | The same adversarial table through actual CheckEncoded/SQLite, plus missing proof, wrong frame and post-attestation payload changes. |
| TestIUWS4ClosureCancelCloseBorrow | Barriers prove Close waits for the real outer borrow and cancellation cannot retain a positive result. |
| TestIUWS4ClosurePartialRestore | A separate synthetic connection changes the temporary DB frame after observation; final recheck reports UNKNOWN. |
| TestIUWS4ClosureProcessCoverage | Independent OS child transports shared CC01 JSON with missing process coverage; the consumer refuses it. |

Scenario coverage: SC-CC-01/04/05/06/08/09/10 and the WS4 read-only subset of
SC-OPS-003. This does not certify unimplemented final mutation/fence/provider
success paths. No test contains a Skip. Expected counts must be verified from
the final CI JSON events, not inferred as executed from this source inventory.

## Execution evidence boundary

A meaningful initial RED was observed before implementation: the first required
root failed because the explicit closure config/validator did not exist.
Native Windows Go 1.26.5 then completed the three platform-independent roots
successfully on the intermediate revision, including well-formed HELD and
provider/projection UNKNOWN cases. Subsequent domain/resource join additions
require final CI verification; their pre-fix invocation outcome was not observed.

The five actual SQLite/process roots are Linux-only because the unchanged
trusted path profile intentionally rejects Windows drive-colon/backslash paths.
They are NOT_RUN on the local Windows host. Final Linux native, Race, full-test,
vet/build, gofmt, pin/source-boundary and cross-build evidence belongs to the
additive required CI job and final task report. Linux amd64/arm64 cross-build is
not native execution. No Build/Test/CI or production qualification is claimed
from source inspection alone.
