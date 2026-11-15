package registry

import (
	"context"
	"encoding/json"

	lifecycle "github.com/Kome-Lab/Autostream-Contracts/v3lifecycle"
)

const ClosurePreflightVersion = "IU-WS4-01/CLOSURE-ASSESS/1"
const ClosureContractsCommit = "d32ea3514b1c1010391caae0348b0ff9e751f447"

// ClosurePreflightConfig is explicit, trusted installation input for one frozen
// scope and admission. It supplies no authority or production qualification.
// No default profile, limit, roster, current vector or environment fallback is
// selected. Membership and Admission are non-authority shared contract records.
type ClosurePreflightConfig struct {
	Version        string
	Scope          Scope
	Profile        lifecycle.ComparisonProfile
	Membership     lifecycle.Record
	Admission      lifecycle.Record
	ExpectedVector lifecycle.RevisionVector
	ReadPort       ClosureReadPort
	Verifier       ClosureVerifier
}

// ClosureObservation is a detached read observation, not a Seal constructor.
// Records and boundary meanings are owned by the pinned Contracts module.
// ObserveClosure must return immutable data with complete process/writer and
// physical-duty coverage, including known absence. A queue length is not proof.
type ClosureObservation struct {
	Knowledge     Knowledge
	Request       Request
	Frame         BackendReadFrame
	Membership    lifecycle.Record
	Admission     lifecycle.Record
	Completion    lifecycle.Record
	Seal          lifecycle.Record
	CurrentVector lifecycle.RevisionVector
	Boundaries    lifecycle.ObservationSet
	Proof         ID
}

// ClosureReadPort is read-only. SQL transactions are released before this call;
// the existing outer owner borrow continues to prevent a concurrent Close from
// silently dropping the managed read duty. This interface grants no writer
// access and cannot establish host-wide exclusion of other processes.
type ClosureReadPort interface {
	ObserveClosure(context.Context, Request, BackendReadFrame) (ClosureObservation, error)
}

// ClosureVerifier must authenticate the COMPLETE detached payload, exact old
// immutable Request, frozen membership/admission, owner frames and coverage of
// every process/physical duty. Nonempty IDs and structurally coherent records
// alone are insufficient. No production implementation/root/clock is selected.
type ClosureVerifier interface {
	VerifyClosure(context.Context, Request, PreflightSnapshot, ClosureObservation) error
}

type closureReadAdapter struct{ config ClosurePreflightConfig }

// NewClosureConditionalCommitPreflight enables the additional shared-contract
// assessment only through explicit collaborators. The legacy constructor and
// request bytes retain their behavior. Its result is never reusable at commit.
func NewClosureConditionalCommitPreflight(port *SQLiteReadPort, authorizer QueryAuthorizer, verifier PreflightVerifier, guard PreflightGuardReadPort, config ClosurePreflightConfig) (*ConditionalCommitPreflight, error) {
	adapter, err := validateClosureConfig(config)
	if err != nil {
		return nil, err
	}
	p, err := NewConditionalCommitPreflight(port, authorizer, verifier, guard)
	if err != nil {
		return nil, err
	}
	p.closure = adapter
	return p, nil
}

// A JSON round trip deep-copies only these typed, non-secret DTOs. It does not
// define another wire schema, interpret arbitrary JSON or persist a record.
func cloneClosureValue[T any](value T) (T, error) {
	var out T
	data, err := json.Marshal(value)
	if err == nil {
		err = json.Unmarshal(data, &out)
	}
	return out, err
}
