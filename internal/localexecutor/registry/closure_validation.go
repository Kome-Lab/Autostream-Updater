package registry

import (
	"context"
	"reflect"
	"strings"

	lifecycle "github.com/Kome-Lab/Autostream-Contracts/v3lifecycle"
)

func validateClosureConfig(config ClosurePreflightConfig) (*closureReadAdapter, error) {
	if config.Version != ClosurePreflightVersion || ValidateScope(config.Scope) != nil ||
		readNilPort(config.ReadPort) || readNilPort(config.Verifier) ||
		config.Profile.Ref.ProfileID != lifecycle.ClosureAssess ||
		lifecycle.ValidateProfile(config.Profile).Kind != lifecycle.StructurallyCoherent ||
		config.Membership.Membership == nil || config.Admission.Admission == nil {
		return nil, invalid("preflight.closure_config")
	}
	for _, record := range []lifecycle.Record{config.Membership, config.Admission} {
		if record.Header.ContractRef.ModuleCommitRef != ClosureContractsCommit ||
			lifecycle.ValidateRecord(record, config.Profile).Kind != lifecycle.StructurallyCoherent {
			return nil, invalid("preflight.closure_config")
		}
	}
	if !reflect.DeepEqual(config.Membership.Header.DomainRef, config.Admission.Header.DomainRef) ||
		config.Membership.Header.DomainRef.Realm != lifecycle.ID(config.Scope.Realm) ||
		lifecycle.ValidateVector(config.ExpectedVector, config.Profile).Kind != lifecycle.StructurallyCoherent {
		return nil, invalid("preflight.closure_config")
	}
	for _, entry := range config.ExpectedVector {
		if !closureDomainResource(config.Membership.Header.DomainRef, entry.Key.Resource) {
			return nil, invalid("preflight.closure_config")
		}
	}
	for _, boundary := range config.Profile.RequiredBoundaries {
		if !closureDomainResource(config.Membership.Header.DomainRef, boundary.Resource) {
			return nil, invalid("preflight.closure_config")
		}
	}
	// Freeze the complete writer/process namespace roster before observation.
	// Non-sequenced members (for example Host/FD owners) remain in CC01 and must
	// still be authenticated by the read collaborator/verifier.
	for _, cut := range config.Admission.Admission.Cut {
		if !closureNamespaceMember(cut.Namespace, *config.Membership.Membership) {
			return nil, invalid("preflight.closure_config")
		}
	}
	profile, err := cloneClosureValue(config.Profile)
	if err != nil {
		return nil, invalid("preflight.closure_config")
	}
	membership, err := cloneClosureValue(config.Membership)
	if err != nil {
		return nil, invalid("preflight.closure_config")
	}
	admission, err := cloneClosureValue(config.Admission)
	if err != nil {
		return nil, invalid("preflight.closure_config")
	}
	vector, err := cloneClosureValue(config.ExpectedVector)
	if err != nil {
		return nil, invalid("preflight.closure_config")
	}
	config.Profile, config.Membership, config.Admission, config.ExpectedVector = profile, membership, admission, vector
	return &closureReadAdapter{config: config}, nil
}

func closureNamespaceMember(namespace lifecycle.Namespace, membership lifecycle.MembershipRecord) bool {
	for _, member := range membership.Members {
		if namespace.OwnerID == member.Resource.OwnerID && namespace.Resource == member.Resource &&
			namespace.ProducerIncarnation == member.Producer.ProcessIncarnation {
			return true
		}
	}
	return false
}

func closureDomainResource(domain lifecycle.DomainRef, resource lifecycle.ResourceRef) bool {
	for _, member := range domain.Resources {
		if member == resource {
			return true
		}
	}
	return false
}

func closurePhysicalScope(domain lifecycle.DomainRef, obligations []lifecycle.PhysicalObligation) bool {
	for _, obligation := range obligations {
		if !closureDomainResource(domain, obligation.Resource) ||
			obligation.Terminal.Observation != nil && obligation.Terminal.Observation.Scope != domain.DomainID {
			return false
		}
	}
	return true
}

func closureCorrelation(request Request) lifecycle.Correlation {
	e := request.Command.Execution
	return lifecycle.Correlation{RequestID: lifecycle.ID(e.RequestID), OperationID: lifecycle.ID(e.OperationID),
		AttemptID: lifecycle.ID(e.AttemptID), StepID: lifecycle.ID(e.StepID), ExecutionKey: lifecycle.ID(e.ExecutionKey)}
}

func closureResult(result lifecycle.Result) (PreflightStatus, string) {
	if result.Kind == lifecycle.StructurallyCoherent {
		return PreflightEligible, ""
	}
	status := PreflightUnknown
	switch result.Kind {
	case lifecycle.Conflict:
		status = PreflightConflict
	case lifecycle.RefusedUnchanged, lifecycle.Stale, lifecycle.PendingObligation:
		status = PreflightRejected
	}
	return status, "closure_" + strings.ToLower(string(result.Kind))
}

func (p *ConditionalCommitPreflight) checkClosure(ctx context.Context, request Request, snapshot PreflightSnapshot) (PreflightStatus, string) {
	config := p.closure.config
	if request.Command.Scope != config.Scope {
		return PreflightConflict, "closure_scope_conflict"
	}
	frame := sqliteFrameFromEvidence(snapshot.Snapshot.Evidence)
	observed, err := config.ReadPort.ObserveClosure(ctx, request, frame)
	if err != nil {
		return PreflightUnknown, "closure_unavailable"
	}
	observed, err = cloneClosureValue(observed)
	if err != nil {
		return PreflightUnknown, "closure_unavailable"
	}
	if observed.Knowledge == Conflict {
		return PreflightConflict, "closure_knowledge_conflict"
	}
	if observed.Knowledge != Known {
		return PreflightUnknown, "closure_knowledge_unknown"
	}
	if observed.Request != request {
		return PreflightConflict, "closure_request_conflict"
	}
	if observed.Frame != frame || validateID(observed.Proof, "preflight.closure_proof") != nil {
		return PreflightUnknown, "closure_frame_unknown"
	}
	verified, err := cloneClosureValue(observed)
	if err != nil || config.Verifier.VerifyClosure(ctx, request, clonePreflightSnapshot(snapshot), verified) != nil {
		return PreflightUnknown, "closure_unverified"
	}
	return assessClosure(config, request, observed)
}

// assessClosure joins producer-owned records using shared types/validators. It
// never creates a seal, consumes admission, releases HELD or issues authority.
func assessClosure(config ClosurePreflightConfig, request Request, observed ClosureObservation) (PreflightStatus, string) {
	profile := config.Profile
	for _, record := range []lifecycle.Record{observed.Membership, observed.Admission, observed.Completion, observed.Seal} {
		if record.Header.ContractRef.ModuleCommitRef != ClosureContractsCommit {
			return PreflightRejected, "closure_module_mismatch"
		}
		if status, reason := closureResult(lifecycle.ValidateRecord(record, profile)); status != PreflightEligible {
			return status, reason
		}
		if !reflect.DeepEqual(record.Header.DomainRef, config.Membership.Header.DomainRef) {
			return PreflightConflict, "closure_domain_conflict"
		}
	}
	if observed.Membership.Membership == nil || observed.Admission.Admission == nil ||
		observed.Completion.Completion == nil || observed.Seal.Seal == nil {
		return PreflightRejected, "closure_record_kind_mismatch"
	}
	for _, pair := range [][2]lifecycle.Record{{config.Membership, observed.Membership}, {config.Admission, observed.Admission}} {
		if status, reason := closureResult(lifecycle.CompareImmutable(pair[0], pair[1], profile)); status != PreflightEligible {
			return status, reason
		}
	}
	correlation := closureCorrelation(request)
	if observed.Admission.Header.Correlation != correlation || observed.Completion.Header.Correlation != correlation || observed.Seal.Header.Correlation != correlation {
		return PreflightConflict, "closure_correlation_conflict"
	}
	completion, admission := observed.Completion.Completion, observed.Admission.Admission
	if !reflect.DeepEqual(completion.ReservationRefs, admission.ReservationRefs) ||
		len(completion.Partitions) != len(admission.Cut) {
		return PreflightConflict, "closure_admission_coverage_conflict"
	}
	for _, cut := range admission.Cut {
		matched := false
		for _, partition := range completion.Partitions {
			if partition.Namespace == cut.Namespace {
				matched = reflect.DeepEqual(partition.CutFrontier, cut) &&
					partition.RegistrationClosed.AdmissionEpoch == admission.AdmissionEpoch &&
					closureNamespaceMember(partition.Namespace, *observed.Membership.Membership)
			}
		}
		if !matched {
			return PreflightConflict, "closure_namespace_coverage_conflict"
		}
	}
	for _, vector := range []lifecycle.RevisionVector{observed.CurrentVector, completion.SourceVector} {
		if status, reason := closureResult(lifecycle.CompareVectors(config.ExpectedVector, vector, profile)); status != PreflightEligible {
			return status, reason
		}
	}
	for _, assessment := range []lifecycle.Result{
		lifecycle.AssessCompletion(*completion, profile.Limits),
		lifecycle.ValidateSealAgainstCompletion(observed.Seal, observed.Completion, profile),
		lifecycle.ValidateObservationSet(observed.Boundaries, profile),
	} {
		if status, reason := closureResult(assessment); status != PreflightEligible {
			return status, reason
		}
	}
	// Shared validation preserves each boundary's knowledge. The product join
	// additionally binds those facts to this frozen affected domain: a valid
	// observation from another scope cannot fill a required local closure duty.
	domain := config.Membership.Header.DomainRef
	for _, boundary := range observed.Boundaries.Observations {
		if !closureDomainResource(domain, boundary.Address.Resource) ||
			boundary.Outcome.Observation != nil && boundary.Outcome.Observation.Scope != domain.DomainID {
			return PreflightConflict, "closure_boundary_scope_conflict"
		}
	}
	if !closurePhysicalScope(domain, completion.PhysicalObligations) || !closurePhysicalScope(domain, observed.Boundaries.PhysicalObligations) {
		return PreflightConflict, "closure_physical_scope_conflict"
	}
	return PreflightEligible, "closure_conditions_observed"
}
