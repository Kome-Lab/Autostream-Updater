package releasequalification

import (
	"strings"
	"unicode/utf8"

	lifecycle "github.com/Kome-Lab/Autostream-Contracts/v3lifecycle"
)

// EvaluateWithProfile keeps a trusted caller's explicit comparison requirements.
// Both declared profiles are validated by Contracts. Set ordering is not used
// as identity and no consumer profile-set comparison is invented. The trusted
// verifier owns the complete declared profile's provenance; every assessment
// below uses the configured profile, so a declaration cannot remove obligations.
func EvaluateWithProfile(d Descriptor, configured lifecycle.ComparisonProfile) Result {
	if lifecycle.ValidateProfile(configured).Kind != lifecycle.StructurallyCoherent || lifecycle.ValidateProfile(d.ComparisonProfile).Kind != lifecycle.StructurallyCoherent {
		return finish(Result{Status: NeedsDecision, ReturnScenario: d.RequestedReturnScenario, Reasons: []string{"SHARED_PROFILE_INVALID"}})
	}
	declared := d.ComparisonProfile
	if declared.Ref != configured.Ref || declared.TerminalPolicyRef != configured.TerminalPolicyRef || declared.LimitsRef != configured.LimitsRef || declared.Limits != configured.Limits {
		return finish(Result{Status: Contradiction, ReturnScenario: d.RequestedReturnScenario, Reasons: []string{"CONFIGURED_PROFILE_REFERENCE_MISMATCH"}})
	}
	d.ComparisonProfile = configured
	return Evaluate(d)
}

// Evaluate is a pure comparison of explicit inputs. It performs no I/O and has
// no authority constructor, environment fallback or automatic retry.
func Evaluate(d Descriptor) Result {
	r := Result{Status: StructurallyCoherent, ReturnScenario: d.RequestedReturnScenario,
		ContractResult: lifecycle.Result{Kind: lifecycle.StructurallyCoherent}, Reasons: []string{}}
	add := func(status Status, code string) {
		for _, existing := range r.Reasons {
			if existing == code {
				return
			}
		}
		r.Reasons = append(r.Reasons, code)
		if rank(status) > rank(r.Status) {
			r.Status = status
		}
	}
	if d.Profile != Profile || d.ContractsCommit != ContractsCommit {
		add(NeedsDecision, "EXPLICIT_FROZEN_PROFILE_REQUIRED")
		return finish(r)
	}
	p := d.ComparisonProfile
	if q := lifecycle.ValidateProfile(p); q.Kind != lifecycle.StructurallyCoherent {
		add(NeedsDecision, "SHARED_PROFILE_INVALID")
		return finish(r)
	}
	if p.Ref.ProfileID != lifecycle.ClosureAssess {
		add(Contradiction, "SHARED_PROFILE_PURPOSE_MISMATCH")
	}
	if !safeRef(d.CandidateRevision, p.Limits.MaxIDBytes) {
		add(NeedsEvidence, "CANDIDATE_REVISION_REQUIRED")
	}
	for _, record := range []lifecycle.Record{d.Membership, d.CurrentMembership, d.CaptureMembership} {
		if record.Header.ContractRef.ContractID != lifecycle.CC01 || record.Header.ContractRef.ModuleCommitRef != ContractsCommit {
			add(Contradiction, "MEMBERSHIP_CONTRACT_MISMATCH")
		}
		if q := lifecycle.ValidateRecord(record, p); q.Kind != lifecycle.StructurallyCoherent {
			addShared(add, q, "MEMBERSHIP_INVALID")
		}
	}
	if q := lifecycle.CompareImmutable(d.Membership, d.CurrentMembership, p); q.Kind != lifecycle.StructurallyCoherent {
		addShared(add, q, "MEMBERSHIP_CHANGED")
	}
	currentDomain, captureDomain := d.Membership.Header.DomainRef, d.CaptureMembership.Header.DomainRef
	if currentDomain.DeploymentID != captureDomain.DeploymentID || currentDomain.Realm != captureDomain.Realm || currentDomain.DomainID != captureDomain.DomainID {
		add(Contradiction, "CAPTURE_DOMAIN_MISMATCH")
	}
	for _, vector := range []lifecycle.RevisionVector{d.ExpectedVector, d.CurrentVector, d.CaptureVector} {
		if q := lifecycle.ValidateVector(vector, p); q.Kind != lifecycle.StructurallyCoherent {
			addShared(add, q, "VECTOR_INVALID")
		}
	}
	if q := lifecycle.CompareVectors(d.ExpectedVector, d.CurrentVector, p); q.Kind != lifecycle.StructurallyCoherent {
		addShared(add, q, "CURRENT_VECTOR_CHANGED")
	}
	for _, tuple := range []Tuple{d.ExpectedTuple, d.ObservedTuple, d.OriginalTuple, d.CapturedOriginalTuple} {
		if !validTuple(tuple, p.Limits.MaxIDBytes) {
			add(NeedsEvidence, "COMPLETE_TUPLE_REQUIRED")
		}
	}
	if d.ExpectedTuple != d.ObservedTuple {
		add(Contradiction, "ARTIFACT_CONFIG_SCHEMA_SOURCE_MISMATCH")
	}
	if d.OriginalTuple != d.CapturedOriginalTuple {
		add(Contradiction, "ORIGINAL_CAPTURE_TUPLE_MISMATCH")
	}
	if !safeRef(d.OriginalRef, p.Limits.MaxIDBytes) || !safeRef(d.CaptureRef, p.Limits.MaxIDBytes) {
		add(NeedsEvidence, "ORIGINAL_CAPTURE_REFERENCE_REQUIRED")
	}
	if !oneOf(d.RequestedReturnScenario, "RET-S1", "RET-S2", "RET-S3", "RET-S4", "RET-S5") {
		add(Contradiction, "UNKNOWN_RETURN_SCENARIO")
	}
	post := markerState(d.FirstNewBusinessEffectMarker, p.Limits, add, "BUSINESS_MARKER")
	for _, marker := range []lifecycle.OptionalRef{d.FirstNewBusinessEffectMarker, d.NewBusinessData} {
		if marker.Observation != nil && !boundObservation(marker.Observation, d.Membership, d.CurrentVector) {
			add(Contradiction, "MARKER_OWNER_FRAME_SCOPE_MISMATCH")
		}
	}
	if post != lifecycle.Absent {
		r.ReturnScenario = "RET-S3"
		if post == lifecycle.NotObserved {
			add(NeedsEvidence, "MARKER_UNKNOWN_POST_BUSINESS")
		}
	}
	newData := markerState(d.NewBusinessData, p.Limits, add, "NEW_BUSINESS_DATA")
	if newData == lifecycle.NotObserved {
		add(NeedsEvidence, "NEW_DATA_COVERAGE_UNKNOWN")
	}
	if newData == lifecycle.Present && post == lifecycle.Absent {
		add(Contradiction, "BUSINESS_DATA_WITHOUT_MARKER")
	}
	if q := lifecycle.ValidateObservationSet(d.ProviderResults, p); q.Kind != lifecycle.StructurallyCoherent {
		addShared(add, q, "BOUNDARY_RESULTS_INCOMPLETE")
	}
	for _, o := range d.ProviderResults.Observations {
		if !resourceIn(d.Membership.Header.DomainRef.Resources, o.Address.Resource) || o.Outcome.Observation != nil && o.Outcome.Observation.Scope != d.Membership.Header.DomainRef.DomainID {
			add(Contradiction, "BOUNDARY_SCOPE_MISMATCH")
		}
		if o.Knowledge != lifecycle.Known || o.Outcome.Value == nil || *o.Outcome.Value == lifecycle.Pending || *o.Outcome.Value == lifecycle.OutcomeUnknown {
			add(NeedsEvidence, "EXTERNAL_EFFECT_UNRESOLVED")
		}
	}
	required := map[string]bool{"ATTESTATION": true, "QUALIFICATION": true, "ORIGINAL_PRESERVATION": true, "CAPTURE_COHERENCE": true, "PRESTART_ISOLATION": true, "RESTORE_FUNCTION": true, "INDEPENDENT_FRESHNESS": true}
	if post != lifecycle.Absent || r.ReturnScenario == "RET-S3" {
		required["POST_BUSINESS_RETURN"] = true
		required["NEW_DATA_PRESERVATION"] = true
		required["PROVIDER_RECONCILIATION"] = true
	}
	if len(d.Evidence) > p.Limits.MaxRefs {
		add(Contradiction, "EXCESS_EVIDENCE")
		return finish(r)
	}
	seen := map[string]bool{}
	refs := map[lifecycle.ID]bool{}
	for _, e := range d.Evidence {
		if !oneOf(e.Kind, "ATTESTATION", "QUALIFICATION", "ORIGINAL_PRESERVATION", "CAPTURE_COHERENCE", "PRESTART_ISOLATION", "RESTORE_FUNCTION", "INDEPENDENT_FRESHNESS", "POST_BUSINESS_RETURN", "NEW_DATA_PRESERVATION", "PROVIDER_RECONCILIATION") || seen[e.Kind] {
			add(Contradiction, "UNKNOWN_OR_DUPLICATE_EVIDENCE_KIND")
		}
		seen[e.Kind] = true
		if e.Reference == "" {
			add(NeedsEvidence, "EVIDENCE_REFERENCE_MISSING")
		} else if !safeRef(e.Reference, p.Limits.MaxIDBytes) || refs[e.Reference] {
			add(Contradiction, "INVALID_OR_REUSED_EVIDENCE_REFERENCE")
		}
		refs[e.Reference] = true
		if q := lifecycle.ValidateFact(e.Result, p.Limits); q.Kind != lifecycle.StructurallyCoherent {
			addShared(add, q, "EVIDENCE_RESULT_INVALID")
		}
		if e.Result.State != lifecycle.Observed || e.Result.Value == nil {
			add(NeedsEvidence, "EVIDENCE_NOT_OBSERVED")
		} else if *e.Result.Value == lifecycle.FailureAtBoundary || *e.Result.Value == lifecycle.NoEffectProven {
			add(Contradiction, "EVIDENCE_FAILED")
		} else if *e.Result.Value != lifecycle.SuccessAtBoundary {
			add(NeedsEvidence, "EVIDENCE_NOT_SUCCESSFUL")
		}
		tuple := d.ExpectedTuple
		if e.Kind == "ORIGINAL_PRESERVATION" || e.Kind == "CAPTURE_COHERENCE" {
			tuple = d.OriginalTuple
		}
		capture := e.Kind == "ORIGINAL_PRESERVATION" || e.Kind == "CAPTURE_COHERENCE"
		evidenceMembership := d.Membership
		if capture {
			evidenceMembership = d.CaptureMembership
		}
		if e.Tuple != tuple || e.CaptureRef != d.CaptureRef || e.MembershipRef != evidenceMembership.Header.DomainRef.SnapshotRef {
			add(Contradiction, "EVIDENCE_BINDING_MISMATCH")
		}
		evidenceVector := d.ExpectedVector
		if e.Kind == "ORIGINAL_PRESERVATION" || e.Kind == "CAPTURE_COHERENCE" {
			evidenceVector = d.CaptureVector
		}
		if q := lifecycle.CompareVectors(evidenceVector, e.Vector, p); q.Kind != lifecycle.StructurallyCoherent {
			addShared(add, q, "EVIDENCE_VECTOR_MISMATCH")
		}
		if e.Result.Observation != nil && !boundObservation(e.Result.Observation, evidenceMembership, evidenceVector) {
			add(Contradiction, "EVIDENCE_OWNER_FRAME_SCOPE_MISMATCH")
		}
	}
	for _, kind := range []string{"ATTESTATION", "QUALIFICATION", "ORIGINAL_PRESERVATION", "CAPTURE_COHERENCE", "PRESTART_ISOLATION", "RESTORE_FUNCTION", "INDEPENDENT_FRESHNESS", "POST_BUSINESS_RETURN", "NEW_DATA_PRESERVATION", "PROVIDER_RECONCILIATION"} {
		if required[kind] && !seen[kind] {
			add(NeedsEvidence, "MISSING_"+kind)
		}
	}
	if len(d.PendingDecisions) > p.Limits.MaxRefs {
		add(Contradiction, "EXCESS_PENDING_DECISIONS")
	}
	for _, id := range d.PendingDecisions {
		if !safeRef(id, p.Limits.MaxIDBytes) {
			add(Contradiction, "INVALID_DECISION_REFERENCE")
		}
		add(NeedsDecision, "UNADOPTED_DECISION_REQUIRED")
	}
	return finish(r)
}

func markerState(f lifecycle.OptionalRef, limits lifecycle.Limits, add func(Status, string), code string) lifecycle.Presence {
	if q := lifecycle.ValidateOptionalRef(f, limits); q.Kind != lifecycle.StructurallyCoherent {
		addShared(add, q, code+"_INVALID")
		return lifecycle.NotObserved
	}
	if f.State == lifecycle.NotObserved {
		add(NeedsEvidence, code+"_UNKNOWN")
		return lifecycle.NotObserved
	}
	if !oneOf(string(f.State), string(lifecycle.Present), string(lifecycle.Absent)) {
		add(Contradiction, code+"_ENUM_INVALID")
		return lifecycle.NotObserved
	}
	return f.State
}

func rank(s Status) int {
	switch s {
	case Contradiction:
		return 3
	case NeedsDecision:
		return 2
	case NeedsEvidence:
		return 1
	}
	return 0
}
func addShared(add func(Status, string), q lifecycle.Result, code string) {
	s := NeedsEvidence
	if q.Kind == lifecycle.NeedsDecision {
		s = NeedsDecision
	}
	if oneOf(string(q.Kind), string(lifecycle.Conflict), string(lifecycle.Stale), string(lifecycle.RefusedUnchanged)) {
		s = Contradiction
	}
	add(s, code)
}
func finish(r Result) Result {
	kind := lifecycle.StructurallyCoherent
	switch r.Status {
	case NeedsEvidence:
		kind = lifecycle.NeedsEvidence
	case NeedsDecision:
		kind = lifecycle.NeedsDecision
	case Contradiction:
		kind = lifecycle.Conflict
	}
	r.ContractResult = lifecycle.Result{Kind: kind, Issues: []lifecycle.Issue{}}
	for _, code := range r.Reasons {
		r.ContractResult.Issues = append(r.ContractResult.Issues, lifecycle.Issue{Code: code, Path: "ReleaseRequirements"})
	}
	return r
}
func oneOf(v string, options ...string) bool {
	for _, x := range options {
		if v == x {
			return true
		}
	}
	return false
}
func resourceIn(resources []lifecycle.ResourceRef, target lifecycle.ResourceRef) bool {
	for _, r := range resources {
		if r == target {
			return true
		}
	}
	return false
}

func boundObservation(observation *lifecycle.ObservationContext, membership lifecycle.Record, vector lifecycle.RevisionVector) bool {
	if observation == nil || membership.Membership == nil || observation.Scope != membership.Header.DomainRef.DomainID {
		return false
	}
	ownerFrame := false
	for _, entry := range vector {
		if entry.Key.OwnerID == observation.OwnerID && entry.SourceFrameRef == observation.FrameRef {
			ownerFrame = true
		}
	}
	if !ownerFrame {
		return false
	}
	for _, frame := range membership.Membership.SourceFrames {
		if frame.OwnerID == observation.OwnerID && frame.FrameRef == observation.FrameRef && frame.Scope == observation.Scope && frame.SourceRevision == observation.SourceRevision {
			return true
		}
	}
	return false
}
func validTuple(t Tuple, max int) bool {
	return safeRef(t.ArtifactRef, max) && safeRef(t.ConfigRef, max) && safeRef(t.SchemaRef, max) && safeRef(t.SourceCommitRef, max)
}
func safeRef(v lifecycle.ID, max int) bool {
	s := string(v)
	if len(s) == 0 || len(s) > max || !utf8.ValidString(s) || strings.Contains(s, "://") || strings.Contains(s, "-----") {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == ':') {
			return false
		}
	}
	return true
}
