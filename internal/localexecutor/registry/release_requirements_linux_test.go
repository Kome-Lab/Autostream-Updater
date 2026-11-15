package registry

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	lifecycle "github.com/Kome-Lab/Autostream-Contracts/v3lifecycle"
	"github.com/Kome-Lab/Autostream-Updater/internal/releasequalification"
)

type iuWS6Port struct {
	descriptor   releasequalification.Descriptor
	attestations *sqlitePreflightAttestations
	onObserve    func(context.Context, Request, BackendReadFrame) error
	afterAttest  func(*ReleaseRequirementsObservation)
	calls        int
}

func (p *iuWS6Port) ObserveReleaseRequirements(ctx context.Context, request Request, frame BackendReadFrame) (ReleaseRequirementsObservation, error) {
	p.calls++
	if p.onObserve != nil {
		if err := p.onObserve(ctx, request, frame); err != nil {
			return ReleaseRequirementsObservation{}, err
		}
	}
	o := ReleaseRequirementsObservation{Request: request, Frame: frame, Descriptor: iuWS4CloneValue(p.descriptor)}
	o.Proof = p.attestations.attest(iuWS6Payload(o))
	if p.afterAttest != nil {
		p.afterAttest(&o)
	}
	return o, nil
}

func iuWS4CloneValue[T any](v T) T {
	out, err := cloneClosureValue(v)
	if err != nil {
		panic(err)
	}
	return out
}
func iuWS6Payload(o ReleaseRequirementsObservation) ReleaseRequirementsObservation {
	o.Proof = ""
	return o
}

type iuWS6Verifier struct{ attestations *sqlitePreflightAttestations }

func (v iuWS6Verifier) VerifyReleaseRequirements(_ context.Context, r Request, s PreflightSnapshot, o ReleaseRequirementsObservation) error {
	if o.Request != r || o.Frame != sqliteFrameFromEvidence(s.Snapshot.Evidence) || !v.attestations.verifies(o.Proof, iuWS6Payload(o)) {
		return errors.New("synthetic requirements payload not authenticated")
	}
	return nil
}

func iuWS6Descriptor(t *testing.T, request Request, closure ClosurePreflightConfig, observation ClosureObservation) releasequalification.Descriptor {
	t.Helper()
	data, err := os.ReadFile("../../releasequalification/testdata/conformance.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Base releasequalification.Descriptor `json:"base"`
	}
	if json.Unmarshal(data, &fixture) != nil {
		t.Fatal("descriptor fixture unavailable")
	}
	d := fixture.Base
	d.CandidateRevision = lifecycle.ID(request.Command.CandidateRevision)
	d.ComparisonProfile = closure.Profile
	d.Membership = iuWS4Clone(t, closure.Membership)
	d.CurrentMembership = iuWS4Clone(t, closure.Membership)
	d.CaptureMembership = iuWS4Clone(t, closure.Membership)
	d.CaptureMembership.Header.RecordKey.RecordID = "captured-membership-record"
	d.CaptureMembership.Header.DomainRef.SnapshotRef = "captured-membership-snapshot"
	d.ExpectedVector = iuWS4Clone(t, closure.ExpectedVector)
	d.CurrentVector = iuWS4Clone(t, closure.ExpectedVector)
	d.CaptureVector = iuWS4Clone(t, closure.ExpectedVector)
	d.FirstNewBusinessEffectMarker.Observation = iuWS4Fact(lifecycle.ID("unused")).Observation
	d.NewBusinessData.Observation = iuWS4Fact(lifecycle.ID("unused")).Observation
	d.ProviderResults = iuWS4Clone(t, observation.Boundaries)
	for i := range d.Evidence {
		d.Evidence[i].MembershipRef = closure.Membership.Header.DomainRef.SnapshotRef
		if d.Evidence[i].Kind == "ORIGINAL_PRESERVATION" || d.Evidence[i].Kind == "CAPTURE_COHERENCE" {
			d.Evidence[i].MembershipRef = d.CaptureMembership.Header.DomainRef.SnapshotRef
		}
		d.Evidence[i].Vector = iuWS4Clone(t, closure.ExpectedVector)
		d.Evidence[i].Result.Observation = iuWS4Fact(lifecycle.ID("unused")).Observation
	}
	if r := releasequalification.Evaluate(d); r.Status != releasequalification.StructurallyCoherent {
		t.Fatalf("explicit synthetic descriptor invalid: %+v", r)
	}
	return d
}

func iuWS6Open(t *testing.T) (*sqlitePreflightFixture, *SQLiteReadPort, *ConditionalCommitPreflight, *iuWS6Port) {
	t.Helper()
	f := sqlitePreflightNew(t)
	port, _ := f.open(t)
	closure, observation := iuWS4Fixture(f.request)
	closure.ReadPort.(*iuWS4ClosurePort).attestations = f.attestations
	closure.Verifier = &iuWS4ClosureVerifier{attestations: f.attestations}
	reader := &iuWS6Port{descriptor: iuWS6Descriptor(t, f.request, closure, observation), attestations: f.attestations}
	checker, err := NewReleaseRequirementsConditionalCommitPreflight(port, f.authorizer, f.verifier, f.guard, closure, ReleaseRequirementsConfig{Version: releasequalification.Profile, Scope: f.request.Command.Scope, ReadPort: reader, Verifier: iuWS6Verifier{f.attestations}})
	if err != nil {
		t.Fatal(err)
	}
	return f, port, checker, reader
}

func TestIUWS6ReleaseReadinessCaller(t *testing.T) {
	f, port, checker, reader := iuWS6Open(t)
	before, err := os.ReadFile(f.fixture.path)
	if err != nil {
		t.Fatal(err)
	}
	reader.onObserve = func(_ context.Context, r Request, frame BackendReadFrame) error {
		iuWS4AssertBorrow(t, port)
		if r != f.request || sqliteValidateFrame(frame) != nil {
			t.Fatal("immutable request/frame lost")
		}
		return nil
	}
	r, err := checker.CheckEncoded(context.Background(), readTestCall(), iuWS4Encoded(t, f.request))
	if err != nil || r.Status != PreflightEligible || r.Reason != "release_requirements_observed" || r.ReleaseRequirements == nil || r.ReleaseRequirements.Status != releasequalification.StructurallyCoherent || reader.calls != 1 {
		t.Fatalf("actual CheckEncoded caller did not consume evaluator: %+v %v", r, err)
	}
	if r.AuthorizesMutation() || r.ReusableForCommit() || r.ReleaseRequirements.AuthorizesMutation() || r.ReleaseRequirements.ProductionQualified() || port.owner.writerConfigured || port.owner.writePool != nil {
		t.Fatal("requirements minted authority/writer")
	}
	after, err := os.ReadFile(f.fixture.path)
	if err != nil || sha256.Sum256(before) != sha256.Sum256(after) {
		t.Fatal("requirements read modified SQLite bytes")
	}
	if _, err := checker.CheckEncoded(context.Background(), readTestCall(), []byte(`{"ReleaseRequirements":{"Status":"StructurallyCoherent"}}`)); err == nil || reader.calls != 1 {
		t.Fatal("descriptor slipped into old Canonical envelope")
	}
}

func TestIUWS6ReleaseReadinessBoundaries(t *testing.T) {
	for _, test := range []struct {
		name    string
		change  func(*iuWS6Port)
		want    PreflightStatus
		release releasequalification.Status
	}{
		{"missing-attestation", func(p *iuWS6Port) { p.descriptor.Evidence = p.descriptor.Evidence[1:] }, PreflightUnknown, releasequalification.NeedsEvidence},
		{"reordered-profile-set", func(p *iuWS6Port) {
			a := p.descriptor.ComparisonProfile.AxisRules
			for i, j := 0, len(a)-1; i < j; i, j = i+1, j-1 {
				a[i], a[j] = a[j], a[i]
			}
		}, PreflightEligible, releasequalification.StructurallyCoherent},
		{"tuple-conflict", func(p *iuWS6Port) { p.descriptor.ObservedTuple.SchemaRef = "other-schema" }, PreflightConflict, releasequalification.Contradiction},
		{"unknown-marker", func(p *iuWS6Port) {
			p.descriptor.FirstNewBusinessEffectMarker = lifecycle.OptionalRef{State: lifecycle.NotObserved, Unavailable: &lifecycle.UnavailableReason{Code: "marker-unavailable"}}
		}, PreflightUnknown, releasequalification.NeedsEvidence},
		{"pending-model", func(p *iuWS6Port) { p.descriptor.PendingDecisions = []lifecycle.ID{"F6-DP-01.release_recovery_model"} }, PreflightRejected, releasequalification.NeedsDecision},
		{"wrong-candidate", func(p *iuWS6Port) { p.descriptor.CandidateRevision = "another-candidate" }, PreflightConflict, releasequalification.NeedsEvidence},
		{"tampered-after-attest", func(p *iuWS6Port) {
			p.afterAttest = func(o *ReleaseRequirementsObservation) { o.Descriptor.Evidence = nil }
		}, PreflightUnknown, releasequalification.NeedsEvidence},
		{"stale-membership", func(p *iuWS6Port) { p.descriptor.CurrentMembership.Header.DomainRef.SnapshotRef = "old-membership" }, PreflightConflict, releasequalification.Contradiction},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, _, checker, reader := iuWS6Open(t)
			test.change(reader)
			r, err := checker.CheckEncoded(context.Background(), readTestCall(), iuWS4Encoded(t, f.request))
			if err != nil || r.Status != test.want || r.ReleaseRequirements == nil || r.ReleaseRequirements.Status != test.release || r.AuthorizesMutation() || r.ReusableForCommit() {
				t.Fatalf("unexpected boundary result: %+v %v", r, err)
			}
			if test.name == "unknown-marker" && r.ReleaseRequirements.ReturnScenario != "RET-S3" {
				t.Fatal("unknown marker escaped POST-business classification")
			}
		})
	}
}

func TestIUWS6ReleaseCurrentnessBarrier(t *testing.T) {
	f, port, checker, reader := iuWS6Open(t)
	entered, release := make(chan struct{}), make(chan struct{})
	reader.onObserve = func(ctx context.Context, _ Request, _ BackendReadFrame) error {
		iuWS4AssertBorrow(t, port)
		close(entered)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
			return nil
		}
	}
	finished := make(chan PreflightResult, 1)
	go func() {
		r, _ := checker.CheckEncoded(context.Background(), readTestCall(), iuWS4Encoded(t, f.request))
		finished <- r
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("requirements callback missing")
	}
	db, err := sql.Open("sqlite", f.fixture.path)
	if err != nil {
		t.Fatal(err)
	}
	frame := sqliteFrameFromEvidence(f.fixture.snapshot.Evidence)
	frame.SnapshotID = "restored-during-requirements"
	args := append([]any{sqliteTestJSON(t, frame)}, sqliteScopeArgs(f.request.Command.Scope)...)
	_, err = db.Exec("UPDATE resources SET backend_frame_json=? WHERE realm=? AND host=? AND resource=? AND backend=?", args...)
	if closeErr := db.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatal(err)
	}
	close(release)
	select {
	case r := <-finished:
		if r.Status != PreflightUnknown || r.Reason != "observation_changed" || r.AuthorizesMutation() || r.ReusableForCommit() {
			t.Fatalf("currentness race promoted requirements: %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("requirements barrier did not finish")
	}
}

func TestIUWS6ReleaseCancelBorrow(t *testing.T) {
	f, port, checker, reader := iuWS6Open(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{})
	reader.onObserve = func(ctx context.Context, _ Request, _ BackendReadFrame) error {
		iuWS4AssertBorrow(t, port)
		close(entered)
		<-ctx.Done()
		return ctx.Err()
	}
	type outcome struct {
		r   PreflightResult
		err error
	}
	finished := make(chan outcome, 1)
	go func() {
		r, err := checker.CheckEncoded(ctx, readTestCall(), iuWS4Encoded(t, f.request))
		finished <- outcome{r, err}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("requirements callback missing")
	}
	cancel()
	select {
	case got := <-finished:
		if got.r.Status != PreflightUnknown || !errors.Is(got.err, context.Canceled) || got.r.AuthorizesMutation() {
			t.Fatalf("cancel became success: %+v %v", got.r, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancel did not release borrow")
	}
}
