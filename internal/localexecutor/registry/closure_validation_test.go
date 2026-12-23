package registry

import (
	"context"
	"errors"
	"reflect"
	"testing"

	lifecycle "github.com/Kome-Lab/Autostream-Contracts/v3lifecycle"
)

// All fixture claims are authored test inputs. They qualify no deployment,
// provider, host, secret state or production authority.
func iuWS4Clone[T any](t *testing.T, value T) T {
	t.Helper()
	copy, err := cloneClosureValue(value)
	if err != nil {
		t.Fatal(err)
	}
	return copy
}

func iuWS4Fact[T any](value T) lifecycle.Fact[T] {
	return lifecycle.Fact[T]{State: lifecycle.Observed, Value: &value,
		Observation: &lifecycle.ObservationContext{OwnerID: "closure-owner", FrameRef: "closure-frame", Scope: "closure-domain", SourceRevision: 1}}
}

func iuWS4Resource(kind lifecycle.ResourceKind, id lifecycle.ID) lifecycle.ResourceRef {
	return lifecycle.ResourceRef{Kind: kind, OwnerID: "closure-owner", ResourceID: id}
}

func iuWS4Fixture(request Request) (ClosurePreflightConfig, ClosureObservation) {
	run := iuWS4Resource(lifecycle.Run, "closure-run")
	host := iuWS4Resource(lifecycle.Host, lifecycle.ID(request.Command.Scope.Host))
	parts := []lifecycle.ResourceRef{iuWS4Resource(lifecycle.Partition, "media-a"), iuWS4Resource(lifecycle.Partition, "media-b")}
	resources := append([]lifecycle.ResourceRef{run, host}, parts...)
	domain := lifecycle.DomainRef{DeploymentID: "isolated-test", Realm: lifecycle.ID(request.Command.Scope.Realm), DomainID: "closure-domain", MembershipRevision: 7, SnapshotRef: "membership-snapshot-7", Resources: resources}
	producer := lifecycle.ProducerRef{ComponentID: "C10", ServiceID: "closure-owner", HostID: lifecycle.ID(request.Command.Scope.Host), BootID: lifecycle.ID(request.Command.RequiredGuard.BootID), ProcessIncarnation: lifecycle.ID(request.Command.RequiredGuard.ProcessIncarnation), WriterID: "preflight-reader"}
	profile := lifecycle.ComparisonProfile{
		Ref:               lifecycle.ProfileRef{ProfileID: lifecycle.ClosureAssess, Revision: 1},
		ResourceKinds:     []lifecycle.ResourceKind{lifecycle.Run, lifecycle.Host, lifecycle.Partition},
		Purposes:          []lifecycle.Purpose{lifecycle.PurposeClosure},
		TerminalPolicyRef: "test-terminal-policy", LimitsRef: "test-closure-limits",
		Limits:             lifecycle.Limits{MaxIDBytes: 192, MaxMembers: 16, MaxAxes: 32, MaxRefs: 64, MaxObligations: 32, MaxPartitions: 8, MaxRanges: 8, MaxDepth: 32},
		RequiredBoundaries: []lifecycle.BoundaryAddress{{Kind: lifecycle.CPLifecycle, OwnerID: "closure-owner", Resource: run, SubBoundary: lifecycle.LocalParticipantACK}},
	}
	vector := lifecycle.RevisionVector{}
	for _, axis := range []lifecycle.Axis{lifecycle.Membership, lifecycle.Admission, lifecycle.Boot, lifecycle.Process, lifecycle.Writer, lifecycle.Policy, lifecycle.Trust, lifecycle.ReleaseAxis, lifecycle.ConfigAxis} {
		key := lifecycle.AxisKey{Axis: axis, OwnerID: "closure-owner", Resource: run}
		kind := lifecycle.PresentLiteral
		var value lifecycle.VersionedValue
		if axis == lifecycle.Membership || axis == lifecycle.Writer {
			kind = lifecycle.PresentUint64
			n := uint64(7)
			value = lifecycle.VersionedValue{Kind: kind, Uint64: &n}
		} else {
			literal := lifecycle.ID("test-" + string(axis))
			switch axis {
			case lifecycle.Admission:
				literal = "admission-epoch-7"
			case lifecycle.Boot:
				literal = lifecycle.ID(request.Command.RequiredGuard.BootID)
			case lifecycle.Process:
				literal = lifecycle.ID(request.Command.RequiredGuard.ProcessIncarnation)
			case lifecycle.Policy:
				literal = lifecycle.ID(request.Command.RequiredGuard.Policy)
			case lifecycle.Trust:
				literal = lifecycle.ID(request.Command.RequiredGuard.Trust)
			}
			value = lifecycle.VersionedValue{Kind: kind, Literal: &literal}
		}
		profile.AxisRules = append(profile.AxisRules, lifecycle.AxisRule{Key: key, OwnerRole: "C10", ValueKind: kind, Required: true, Comparison: "EXACT"})
		vector = append(vector, lifecycle.RevisionEntry{Key: key, Incarnation: "scope-incarnation-7", Value: value, SourceFrameRef: "closure-frame"})
	}
	header := func(contract lifecycle.ContractID) lifecycle.Header {
		ref := lifecycle.ContractRef{ContractID: contract, LogicalRevision: 1, SpecRef: lifecycle.SpecRef, ModuleCommitRef: ClosureContractsCommit}
		return lifecycle.Header{ContractRef: ref, RecordKey: lifecycle.RecordKey{ContractRef: ref, OwnerID: "closure-owner", RecordID: lifecycle.ID("test-record-" + string(contract))}, Correlation: closureCorrelation(request), DomainRef: domain, ProducerRef: producer, RecordRevision: 1, ProfileRef: profile.Ref}
	}
	previousID := lifecycle.ID("membership-snapshot-6")
	previous := lifecycle.OptionalRef{State: lifecycle.Present, Ref: &previousID, Observation: iuWS4Fact(lifecycle.ID("unused")).Observation}
	membership := lifecycle.Record{Header: header(lifecycle.CC01), Membership: &lifecycle.MembershipRecord{
		DomainKind: "MEDIA_RUN", OwnerID: "closure-owner", Revision: 7, PreviousSnapshot: previous, CoverageKind: "COMPLETE_ROSTER", Coverage: iuWS4Fact(lifecycle.ID("all-test-processes-observed")),
		SourceFrames: []lifecycle.SourceFrame{{FrameRef: "closure-frame", OwnerID: "closure-owner", Scope: "closure-domain", SourceRevision: 1}}, AffectedRuns: []lifecycle.ResourceRef{run},
	}}
	membership.Header.ProducerRef.ComponentID = "C01"
	for i, resource := range resources {
		memberProducer := producer
		if i >= 2 {
			memberProducer.ComponentID = "C04"
			memberProducer.ProcessIncarnation = lifecycle.ID("media-process-" + string(rune('a'+i-2)))
			memberProducer.WriterID = lifecycle.ID("media-writer-" + string(rune('a'+i-2)))
		}
		membership.Membership.Members = append(membership.Membership.Members, lifecycle.Member{Producer: memberProducer, Resource: resource, SourceFrameRef: "closure-frame"})
	}
	reservationID := lifecycle.ID("synthetic-cp-reservation")
	reservations := lifecycle.ReservationRefs{DomainClosureRef: "test-domain-closure", CPReservation: lifecycle.OptionalRef{State: lifecycle.Present, Ref: &reservationID, Observation: iuWS4Fact(lifecycle.ID("unused")).Observation}}
	admission := lifecycle.Record{Header: header(lifecycle.CC03), Admission: &lifecycle.AdmissionRecord{ReservationRefs: reservations, MembershipSnapshot: domain.SnapshotRef, AdmissionEpoch: "admission-epoch-7", ActorGuardRefs: []lifecycle.ID{"test-guard-observed"}, TerminalPolicyRef: profile.TerminalPolicyRef}}
	completion := lifecycle.Record{Header: header(lifecycle.CC04), Completion: &lifecycle.CompletionRecord{ClosureID: "test-closure", ReservationRefs: reservations, SourceVector: vector, TerminalPolicyRef: profile.TerminalPolicyRef, ProofRefs: []lifecycle.ID{"prior-proof"}}}
	for i, part := range parts {
		namespace := lifecycle.Namespace{OwnerID: "closure-owner", Resource: part, WorkKind: "MEDIA", ProducerIncarnation: lifecycle.ID("media-process-" + string(rune('a'+i))), SequenceEpoch: "test-sequence-7"}
		cutSequence, finalSequence, terminalSequence := uint64(1), uint64(2), uint64(2)
		cut := lifecycle.Frontier{Kind: "THROUGH", Namespace: namespace, LastSequence: &cutSequence}
		registration := lifecycle.RegistrationClosure{MembershipSnapshot: domain.SnapshotRef, AdmissionEpoch: admission.Admission.AdmissionEpoch, Namespace: namespace, RegistrationEpoch: "test-registration-7", OwnerID: "closure-owner", DurableFactRef: lifecycle.ID("registration-closed-" + string(rune('a'+i)))}
		admission.Admission.Cut = append(admission.Admission.Cut, cut)
		completion.Completion.Partitions = append(completion.Completion.Partitions, lifecycle.PartitionProof{Namespace: namespace, CutFrontier: cut, FinalAcceptedFrontier: lifecycle.Frontier{Kind: "THROUGH", Namespace: namespace, LastSequence: &finalSequence}, TerminalFrontier: lifecycle.Frontier{Kind: "THROUGH", Namespace: namespace, LastSequence: &terminalSequence}, RegistrationClosed: registration})
		completion.Completion.LineageClosureFacts = append(completion.Completion.LineageClosureFacts, registration)
	}
	seal := lifecycle.Record{Header: header(lifecycle.CC05), Seal: &lifecycle.SealRecord{SealID: "test-seal", ClosureID: completion.Completion.ClosureID, ReservationRefs: reservations, SourceVector: vector, ProofSet: []lifecycle.ProofRef{{Ref: "prior-proof", ClosureID: completion.Completion.ClosureID, MembershipSnapshot: domain.SnapshotRef, WorkPhase: "PRIOR"}}}}
	for _, entry := range vector {
		if entry.Value.Literal == nil {
			continue
		}
		switch entry.Key.Axis {
		case lifecycle.ReleaseAxis:
			seal.Seal.ReleaseRef, seal.Seal.ReleaseAxisKey = *entry.Value.Literal, entry.Key
		case lifecycle.ConfigAxis:
			seal.Seal.ConfigRef, seal.Seal.ConfigAxisKey = *entry.Value.Literal, entry.Key
		case lifecycle.Policy:
			seal.Seal.PolicyRef, seal.Seal.PolicyAxisKey = *entry.Value.Literal, entry.Key
		case lifecycle.Trust:
			seal.Seal.TrustRef, seal.Seal.TrustAxisKey = *entry.Value.Literal, entry.Key
		}
	}
	boundary := lifecycle.BoundaryObservation{Address: profile.RequiredBoundaries[0], Knowledge: lifecycle.Known, Presence: lifecycle.Present, Outcome: iuWS4Fact(lifecycle.SuccessAtBoundary)}
	observation := ClosureObservation{Knowledge: Known, Request: request, Membership: membership, Admission: admission, Completion: completion, Seal: seal, CurrentVector: vector, Boundaries: lifecycle.ObservationSet{Gate: lifecycle.VerifiedForProfile, Observations: []lifecycle.BoundaryObservation{boundary}}}
	port := &iuWS4ClosurePort{observation: observation}
	config := ClosurePreflightConfig{Version: ClosurePreflightVersion, Scope: request.Command.Scope, Profile: profile, Membership: membership, Admission: admission, ExpectedVector: vector, ReadPort: port, Verifier: &iuWS4ClosureVerifier{}}
	return config, observation
}

type iuWS4ClosurePort struct {
	observation  ClosureObservation
	attestations *sqlitePreflightAttestations
	onObserve    func(context.Context, Request, BackendReadFrame) error
	change       func(*ClosureObservation)
	afterAttest  func(*ClosureObservation)
	calls        int
}

func (port *iuWS4ClosurePort) ObserveClosure(ctx context.Context, request Request, frame BackendReadFrame) (ClosureObservation, error) {
	port.calls++
	if port.onObserve != nil {
		if err := port.onObserve(ctx, request, frame); err != nil {
			return ClosureObservation{}, err
		}
	}
	observation, err := cloneClosureValue(port.observation)
	if err != nil {
		return ClosureObservation{}, err
	}
	observation.Request, observation.Frame = request, frame
	if port.change != nil {
		port.change(&observation)
	}
	if port.attestations != nil {
		observation.Proof = port.attestations.attest(iuWS4ClosurePayload(observation))
	}
	if port.afterAttest != nil {
		port.afterAttest(&observation)
	}
	return observation, nil
}

func iuWS4ClosurePayload(observation ClosureObservation) ClosureObservation {
	observation.Proof = ""
	return observation
}

type iuWS4ClosureVerifier struct {
	attestations *sqlitePreflightAttestations
	calls        int
}

func (verifier *iuWS4ClosureVerifier) VerifyClosure(_ context.Context, request Request, snapshot PreflightSnapshot, observation ClosureObservation) error {
	verifier.calls++
	if verifier.attestations == nil || observation.Request != request || observation.Frame != sqliteFrameFromEvidence(snapshot.Snapshot.Evidence) || !verifier.attestations.verifies(observation.Proof, iuWS4ClosurePayload(observation)) {
		return errors.New("synthetic closure payload not authenticated")
	}
	return nil
}

func TestIUWS4ClosureRequiresExplicitContract(t *testing.T) {
	if _, err := validateClosureConfig(ClosurePreflightConfig{}); err == nil {
		t.Fatal("missing profile, limits, roster, frame collaborators became a usable closure configuration")
	}
	request := validationValidRequest(t)
	valid, _ := iuWS4Fixture(request)
	if _, err := validateClosureConfig(valid); err != nil {
		t.Fatalf("explicit synthetic config invalid: %v; profile=%+v; membership=%+v; admission=%+v", err, lifecycle.ValidateProfile(valid.Profile), lifecycle.ValidateRecord(valid.Membership, valid.Profile), lifecycle.ValidateRecord(valid.Admission, valid.Profile))
	}
	cases := []struct {
		name   string
		change func(*ClosurePreflightConfig)
	}{
		{"version", func(c *ClosurePreflightConfig) { c.Version = "" }},
		{"scope", func(c *ClosurePreflightConfig) { c.Scope.Host = "" }},
		{"profile", func(c *ClosurePreflightConfig) { c.Profile.Ref.ProfileID = "" }},
		{"limit", func(c *ClosurePreflightConfig) { c.Profile.Limits.MaxPartitions = 0 }},
		{"axis", func(c *ClosurePreflightConfig) { c.Profile.AxisRules = nil }},
		{"boundary", func(c *ClosurePreflightConfig) { c.Profile.RequiredBoundaries = nil }},
		{"boundary-outside-domain", func(c *ClosurePreflightConfig) {
			c.Profile.RequiredBoundaries[0].Resource = iuWS4Resource(lifecycle.Run, "unrelated-run")
		}},
		{"membership", func(c *ClosurePreflightConfig) { c.Membership.Membership = nil }},
		{"admission", func(c *ClosurePreflightConfig) { c.Admission.Admission = nil }},
		{"module", func(c *ClosurePreflightConfig) {
			c.Admission.Header.ContractRef.ModuleCommitRef = "1111111111111111111111111111111111111111"
		}},
		{"domain", func(c *ClosurePreflightConfig) { c.Admission.Header.DomainRef.SnapshotRef = "other-snapshot" }},
		{"vector", func(c *ClosurePreflightConfig) { c.ExpectedVector = nil }},
		{"port", func(c *ClosurePreflightConfig) { c.ReadPort = nil }},
		{"verifier", func(c *ClosurePreflightConfig) { c.Verifier = nil }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			config, _ := iuWS4Fixture(request)
			test.change(&config)
			if _, err := validateClosureConfig(config); err == nil {
				t.Fatal("incomplete or incompatible config was silently completed")
			}
		})
	}
}

type iuWS4ClosureCase struct {
	name   string
	change func(*ClosureObservation)
	want   PreflightStatus
}

func iuWS4ClosureCases() []iuWS4ClosureCase {
	cases := []iuWS4ClosureCase{
		{"coherent", func(*ClosureObservation) {}, PreflightEligible},
		{"missing-member", func(o *ClosureObservation) { o.Membership.Membership.Members = o.Membership.Membership.Members[:3] }, PreflightRejected},
		{"missing-partition", func(o *ClosureObservation) {
			o.Completion.Completion.Partitions = o.Completion.Completion.Partitions[:1]
		}, PreflightConflict},
		{"queue-zero-holes", func(o *ClosureObservation) {
			n := uint64(1)
			o.Completion.Completion.Partitions[0].TerminalFrontier.LastSequence = &n
			o.Completion.Completion.Partitions[0].Holes = []lifecycle.SequenceRange{{First: 2, Last: 2}}
		}, PreflightRejected},
		{"future-proof", func(o *ClosureObservation) { o.Seal.Seal.ProofSet[0].WorkPhase = "FUTURE" }, PreflightRejected},
		{"stale-seal", func(o *ClosureObservation) {
			for i := range o.Seal.Seal.SourceVector {
				e := &o.Seal.Seal.SourceVector[i]
				if e.Key.Axis == lifecycle.Writer {
					n := uint64(6)
					e.Value.Uint64 = &n
				}
			}
		}, PreflightRejected},
		{"boot-drift", func(o *ClosureObservation) {
			for i := range o.CurrentVector {
				e := &o.CurrentVector[i]
				if e.Key.Axis == lifecycle.Boot {
					v := lifecycle.ID("other-boot")
					e.Value.Literal = &v
				}
			}
		}, PreflightRejected},
		{"policy-drift", func(o *ClosureObservation) {
			for i := range o.CurrentVector {
				e := &o.CurrentVector[i]
				if e.Key.Axis == lifecycle.Policy {
					v := lifecycle.ID("other-policy")
					e.Value.Literal = &v
				}
			}
		}, PreflightRejected},
		{"other-process", func(o *ClosureObservation) {
			o.Membership.Membership.Members[3].Producer.ProcessIncarnation = "process-unobserved"
		}, PreflightConflict},
		{"admission-drift", func(o *ClosureObservation) { o.Admission.Admission.AdmissionEpoch = "other-epoch" }, PreflightConflict},
		{"registration-open", func(o *ClosureObservation) {
			o.Completion.Completion.Partitions[0].PendingRegistrationRefs = []lifecycle.ID{"child-registration"}
		}, PreflightRejected},
		{"child-fact-missing", func(o *ClosureObservation) { o.Completion.Completion.LineageClosureFacts = nil }, PreflightUnknown},
		{"held", func(o *ClosureObservation) { o.Boundaries.Gate = lifecycle.Held }, PreflightRejected},
		{"unqualified", func(o *ClosureObservation) { o.Boundaries.Gate = lifecycle.NotQualified }, PreflightUnknown},
		{"boundary-coverage", func(o *ClosureObservation) { o.Boundaries.Observations = nil }, PreflightUnknown},
		{"boundary-scope-conflict", func(o *ClosureObservation) {
			o.Boundaries.Observations[0].Outcome.Observation.Scope = "unrelated-domain"
		}, PreflightConflict},
		{"extra-boundary-resource", func(o *ClosureObservation) {
			extra := o.Boundaries.Observations[0]
			extra.Address.Resource = iuWS4Resource(lifecycle.Run, "unrelated-run")
			o.Boundaries.Observations = append(o.Boundaries.Observations, extra)
		}, PreflightConflict},
		{"remote-unknown", func(o *ClosureObservation) {
			address := lifecycle.BoundaryAddress{Kind: lifecycle.Provider, OwnerID: "closure-owner", Resource: iuWS4Resource(lifecycle.Run, "closure-run"), SubBoundary: lifecycle.RemoteTerminal}
			o.Boundaries.Observations = append(o.Boundaries.Observations, lifecycle.BoundaryObservation{Address: address, Knowledge: lifecycle.KnowledgeUnknown, Presence: lifecycle.NotObserved, Outcome: lifecycle.Fact[lifecycle.Outcome]{State: lifecycle.Unavailable, Unavailable: &lifecycle.UnavailableReason{Code: "ack-lost"}}})
		}, PreflightUnknown},
		{"commit-known-provider-unknown", func(o *ClosureObservation) {
			iuWS4KnownCommitUnknown(o, lifecycle.Provider, lifecycle.RemoteTerminal)
		}, PreflightUnknown},
		{"commit-known-projection-unknown", func(o *ClosureObservation) {
			iuWS4KnownCommitUnknown(o, lifecycle.ProjectionBoundary, lifecycle.CPOutcome)
		}, PreflightUnknown},
		{"different-attempt", func(o *ClosureObservation) { o.Completion.Header.Correlation.AttemptID = "other-attempt" }, PreflightConflict},
		{"different-owner", func(o *ClosureObservation) { o.Seal.Header.RecordKey.OwnerID = "other-owner" }, PreflightConflict},
		{"different-closure", func(o *ClosureObservation) {
			o.Seal.Seal.ClosureID = "other-closure"
			o.Seal.Seal.ProofSet[0].ClosureID = "other-closure"
		}, PreflightConflict},
		{"effect-pending", func(o *ClosureObservation) {
			o.Completion.Completion.Effects = []lifecycle.ID{"effect-1"}
			o.Completion.Completion.RequiredEffects = []lifecycle.EffectRequirement{{EffectID: "effect-1", Target: iuWS4Resource(lifecycle.Run, "closure-run"), Correlation: o.Completion.Header.Correlation}}
		}, PreflightRejected},
	}
	for _, kind := range []lifecycle.ObligationKind{lifecycle.FD, lifecycle.Child, lifecycle.Callback, lifecycle.WriterBorrow, lifecycle.DBConnection} {
		cases = append(cases, iuWS4ClosureCase{"queue-zero-" + string(kind), func(o *ClosureObservation) {
			o.Completion.Completion.PhysicalObligations = []lifecycle.PhysicalObligation{{ObligationID: "live-duty", Kind: kind, OwnerID: "closure-owner", Resource: iuWS4Resource(lifecycle.Run, "closure-run"), WorkRef: "prior-work", Knowledge: lifecycle.KnowledgeUnknown, Terminal: lifecycle.Fact[lifecycle.ID]{State: lifecycle.Unavailable, Unavailable: &lifecycle.UnavailableReason{Code: "release-not-observed"}}}}
		}, PreflightUnknown})
	}
	return cases
}

func iuWS4KnownCommitUnknown(o *ClosureObservation, kind lifecycle.BoundaryKind, sub lifecycle.SubBoundary) {
	resource := iuWS4Resource(lifecycle.Run, "closure-run")
	known := lifecycle.BoundaryObservation{Address: lifecycle.BoundaryAddress{Kind: lifecycle.BackendMutation, OwnerID: "closure-owner", Resource: resource, SubBoundary: lifecycle.ReferenceCommit}, Knowledge: lifecycle.Known, Presence: lifecycle.Present, Outcome: iuWS4Fact(lifecycle.SuccessAtBoundary)}
	unknown := lifecycle.BoundaryObservation{Address: lifecycle.BoundaryAddress{Kind: kind, OwnerID: "closure-owner", Resource: resource, SubBoundary: sub}, Knowledge: lifecycle.KnowledgeUnknown, Presence: lifecycle.NotObserved, Outcome: lifecycle.Fact[lifecycle.Outcome]{State: lifecycle.Unavailable, Unavailable: &lifecycle.UnavailableReason{Code: "result-not-observed"}}}
	o.Boundaries.Observations = append(o.Boundaries.Observations, known, unknown)
}

func TestIUWS4ClosureAssessment(t *testing.T) {
	request := validationValidRequest(t)
	for _, test := range iuWS4ClosureCases() {
		t.Run(test.name, func(t *testing.T) {
			config, observation := iuWS4Fixture(request)
			adapter, err := validateClosureConfig(config)
			if err != nil {
				t.Fatal(err)
			}
			observation = iuWS4Clone(t, observation)
			test.change(&observation)
			status, reason := assessClosure(adapter.config, request, observation)
			if status != test.want {
				t.Fatalf("got %s (%s), want %s", status, reason, test.want)
			}
			if (PreflightResult{Status: status}).AuthorizesMutation() || (PreflightResult{Status: status}).ReusableForCommit() {
				t.Fatal("structural assessment issued authority")
			}
		})
	}
}

func TestIUWS4ClosureConfigIsDetached(t *testing.T) {
	request := validationValidRequest(t)
	config, observation := iuWS4Fixture(request)
	observation = iuWS4Clone(t, observation)
	adapter, err := validateClosureConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	before := iuWS4Clone(t, adapter.config.Membership)
	config.Membership.Membership.Members[0].Producer.WriterID = "changed-after-construction"
	config.Profile.AxisRules[0].Required = false
	config.ExpectedVector[0].Value.Uint64 = new(uint64)
	if !reflect.DeepEqual(before, adapter.config.Membership) {
		t.Fatal("caller changed frozen membership after construction")
	}
	if status, reason := assessClosure(adapter.config, request, iuWS4Clone(t, observation)); status != PreflightEligible {
		t.Fatalf("detached config changed: %s (%s)", status, reason)
	}
}
