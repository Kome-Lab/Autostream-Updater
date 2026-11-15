package registry

import (
	"context"

	lifecycle "github.com/Kome-Lab/Autostream-Contracts/v3lifecycle"
	"github.com/Kome-Lab/Autostream-Updater/internal/releasequalification"
)

type ReleaseRequirementsResult = releasequalification.Result

// The trusted reader/verifier authenticate the complete descriptor, old
// immutable request, candidate mapping and exact SQLite read frame. No provider
// I/O, credential, v2 runtime or mutation endpoint is part of this interface.
type ReleaseRequirementsObservation struct {
	Request    Request
	Frame      BackendReadFrame
	Descriptor releasequalification.Descriptor
	Proof      ID
}

type ReleaseRequirementsReadPort interface {
	ObserveReleaseRequirements(context.Context, Request, BackendReadFrame) (ReleaseRequirementsObservation, error)
}

type ReleaseRequirementsVerifier interface {
	VerifyReleaseRequirements(context.Context, Request, PreflightSnapshot, ReleaseRequirementsObservation) error
}

type ReleaseRequirementsConfig struct {
	Version  string
	Scope    Scope
	ReadPort ReleaseRequirementsReadPort
	Verifier ReleaseRequirementsVerifier
}

type releaseRequirementsAdapter struct{ config ReleaseRequirementsConfig }

// The old constructor is untouched; this explicit composition adds only a
// non-authority requirements read to the already configured WS4 closure path.
// No default profile, currentness source or production verifier is selected.
func NewReleaseRequirementsConditionalCommitPreflight(port *SQLiteReadPort, authorizer QueryAuthorizer, verifier PreflightVerifier, guard PreflightGuardReadPort, closure ClosurePreflightConfig, release ReleaseRequirementsConfig) (*ConditionalCommitPreflight, error) {
	if release.Version != releasequalification.Profile || release.Scope != closure.Scope || readNilPort(release.ReadPort) || readNilPort(release.Verifier) {
		return nil, invalid("release_requirements.dependencies")
	}
	p, err := NewClosureConditionalCommitPreflight(port, authorizer, verifier, guard, closure)
	if err != nil {
		return nil, err
	}
	p.releaseRequirements = &releaseRequirementsAdapter{config: release}
	return p, nil
}

func (p *ConditionalCommitPreflight) checkReleaseRequirements(ctx context.Context, request Request, raw PreflightSnapshot) (ReleaseRequirementsResult, PreflightStatus, string) {
	unknown := ReleaseRequirementsResult{Status: releasequalification.NeedsEvidence, ContractResult: lifecycle.Result{Kind: lifecycle.NeedsEvidence}, Reasons: []string{"REQUIREMENTS_NOT_OBSERVED"}}
	a := p.releaseRequirements
	if a == nil || p.closure == nil || a.config.Scope != request.Command.Scope || readNilPort(a.config.ReadPort) || readNilPort(a.config.Verifier) {
		return unknown, PreflightUnknown, "release_requirements_missing"
	}
	frame := sqliteFrameFromEvidence(raw.Snapshot.Evidence)
	observation, err := a.config.ReadPort.ObserveReleaseRequirements(ctx, request, frame)
	if err != nil {
		return unknown, PreflightUnknown, "release_requirements_unavailable"
	}
	observation, err = cloneClosureValue(observation)
	if err != nil || observation.Request != request || observation.Frame != frame || validateID(observation.Proof, "release_requirements.proof") != nil {
		return unknown, PreflightUnknown, "release_requirements_binding_unverified"
	}
	if a.config.Verifier.VerifyReleaseRequirements(ctx, request, clonePreflightSnapshot(raw), observation) != nil {
		return unknown, PreflightUnknown, "release_requirements_payload_unverified"
	}
	d := observation.Descriptor
	if d.CandidateRevision != lifecycle.ID(request.Command.CandidateRevision) || lifecycle.CompareImmutable(p.closure.config.Membership, d.Membership, p.closure.config.Profile).Kind != lifecycle.StructurallyCoherent || lifecycle.CompareVectors(p.closure.config.ExpectedVector, d.ExpectedVector, p.closure.config.Profile).Kind != lifecycle.StructurallyCoherent {
		return unknown, PreflightConflict, "release_requirements_scope_conflict"
	}
	r := releasequalification.EvaluateWithProfile(d, p.closure.config.Profile)
	switch r.Status {
	case releasequalification.StructurallyCoherent:
		return r, PreflightEligible, "release_requirements_structural"
	case releasequalification.Contradiction:
		return r, PreflightConflict, "release_requirements_contradiction"
	case releasequalification.NeedsDecision:
		return r, PreflightRejected, "release_requirements_decision_required"
	default:
		return r, PreflightUnknown, "release_requirements_evidence_required"
	}
}
