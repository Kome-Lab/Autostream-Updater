//go:build linux

package releasecapture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	lifecycle "github.com/Kome-Lab/Autostream-Contracts/v3lifecycle"
	"github.com/Kome-Lab/Autostream-Updater/internal/releasequalification"
)

const frameBudget = 256 * 1024

func fixture(t *testing.T) (releasequalification.Descriptor, Frame, Frame) {
	t.Helper()
	raw, err := os.ReadFile("../releasequalification/testdata/conformance.json")
	if err != nil {
		t.Fatal("fixed fixture unavailable")
	}
	var input struct {
		Base json.RawMessage `json:"base"`
	}
	if json.Unmarshal(raw, &input) != nil {
		t.Fatal("fixed fixture invalid")
	}
	d, err := releasequalification.Decode(input.Base, 2*1024*1024, 64)
	if err != nil {
		t.Fatal("fixed descriptor invalid")
	}
	mk := func(role Role, tuple releasequalification.Tuple, record lifecycle.Record, vector lifecycle.RevisionVector) Frame {
		entry := vector[0]
		frame := record.Membership.SourceFrames[0]
		return Frame{Profile: Profile, Role: role, Tuple: tuple, Membership: record, Vector: vector,
			OwnerRef: entry.Key.OwnerID, Incarnation: entry.Incarnation, FrameRef: frame.FrameRef,
			SourceRevision: frame.SourceRevision}
	}
	h := mk(Historical, d.CapturedOriginalTuple, d.CaptureMembership, d.CaptureVector)
	h.OriginalRef, h.CaptureRef = d.OriginalRef, d.CaptureRef
	c := mk(Current, d.ObservedTuple, d.CurrentMembership, d.CurrentVector)
	c.CandidateRevision = d.CandidateRevision
	return d, h, c
}

func encoded(t *testing.T, f Frame) []byte {
	t.Helper()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal("fixture frame encode failed")
	}
	return raw
}

func writeFixture(t *testing.T, root, name string, data []byte) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal("synthetic fixture write failed")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal("synthetic fixture mode setup failed")
	}
}

func fixturePort(t *testing.T, h, c Frame) (string, *FilePort) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal("synthetic root mode setup failed")
	}
	writeFixture(t, root, "historical-capture.json", encoded(t, h))
	writeFixture(t, root, "current-observation.json", encoded(t, c))
	port, err := OpenProjectionRoot(root)
	if err != nil {
		t.Fatal("synthetic root unavailable")
	}
	t.Cleanup(func() {
		if port.Close() != nil {
			t.Error("synthetic root close failed")
		}
	})
	return root, port
}

func requireFalseFlags(t *testing.T, result Result) {
	t.Helper()
	if result.AuthorizesMutation() || result.ReusableForCommit() || result.ProductionQualified() {
		t.Fatal("observation became authority")
	}
	raw, err := json.Marshal(result)
	var decoded map[string]any
	if err != nil || json.Unmarshal(raw, &decoded) != nil {
		t.Fatal("result encode failed")
	}
	for _, field := range []string{"authorizes_mutation", "reusable_for_commit", "production_qualified", "common_restore_freshness_proven"} {
		if decoded[field] != false {
			t.Fatal("unsafe output flag")
		}
	}
	if result.Requirements != nil && (result.Requirements.AuthorizesMutation() || result.Requirements.ReusableForCommit() || result.Requirements.ProductionQualified()) {
		t.Fatal("evaluator became authority")
	}
}

func hasReason(result *releasequalification.Result, reason string) bool {
	if result == nil {
		return false
	}
	for _, r := range result.Reasons {
		if r == reason {
			return true
		}
	}
	return false
}

// SC-OPS-004: actual file observations, not the caller's prior observed fields.
func TestWS602CaptureActualProjectionTuple(t *testing.T) {
	d, h, c := fixture(t)
	root, port := fixturePort(t, h, c)
	hRaw, cRaw := encoded(t, h), encoded(t, c)
	d.ObservedTuple, d.CapturedOriginalTuple = releasequalification.Tuple{}, releasequalification.Tuple{}
	d.CurrentMembership, d.CurrentVector = lifecycle.Record{}, nil
	out, err := Produce(context.Background(), d, port, frameBudget, 64)
	if err != nil || out.Historical != Observed || out.Current != Observed ||
		out.Status != releasequalification.StructurallyCoherent || out.Requirements == nil {
		t.Fatal("actual projections did not reach the existing evaluator")
	}
	requireFalseFlags(t, out)
	for name, want := range map[string][]byte{"historical-capture.json": hRaw, "current-observation.json": cRaw} {
		got, err := os.ReadFile(filepath.Join(root, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("producer changed synthetic original")
		}
	}
	c.Tuple.ArtifactRef = "different-artifact"
	writeFixture(t, root, "current-observation.json", encoded(t, c))
	out, err = Produce(context.Background(), d, port, frameBudget, 64)
	if err != nil || out.Status != releasequalification.Contradiction ||
		!hasReason(out.Requirements, "ARTIFACT_CONFIG_SCHEMA_SOURCE_MISMATCH") {
		t.Fatal("observed tuple mismatch not evaluated")
	}
	requireFalseFlags(t, out)
}

// SC-OPS-007: no manufactured preservation or POST-business evidence.
func TestWS602CaptureMissingAndPostBusiness(t *testing.T) {
	d, h, c := fixture(t)
	root, port := fixturePort(t, h, c)
	d.Evidence = nil
	d.FirstNewBusinessEffectMarker = lifecycle.OptionalRef{
		State: lifecycle.NotObserved, Unavailable: &lifecycle.UnavailableReason{Code: "not-observed"},
	}
	out, err := Produce(context.Background(), d, port, frameBudget, 64)
	if err != nil || out.Status != releasequalification.NeedsEvidence || out.Requirements == nil ||
		out.Requirements.ReturnScenario != "RET-S3" || !hasReason(out.Requirements, "MARKER_UNKNOWN_POST_BUSINESS") ||
		!hasReason(out.Requirements, "MISSING_ORIGINAL_PRESERVATION") || !hasReason(out.Requirements, "MISSING_POST_BUSINESS_RETURN") {
		t.Fatal("projection supplemented missing evidence")
	}
	if err := os.Remove(filepath.Join(root, "current-observation.json")); err != nil {
		t.Fatal("synthetic absence fixture failed")
	}
	out, err = Produce(context.Background(), d, port, frameBudget, 64)
	if err != nil || out.Historical != Observed || out.Current != NotObserved || out.Requirements != nil ||
		out.Status != releasequalification.NeedsEvidence {
		t.Fatal("partial observation became complete")
	}
	requireFalseFlags(t, out)
}

// SC-CC-02: exact owner/incarnation/frame/source revision and reference binding.
func TestWS602CaptureFrameBindingRefused(t *testing.T) {
	d, h, c := fixture(t)
	root, port := fixturePort(t, h, c)
	for _, mutate := range []func(*Frame){
		func(f *Frame) { f.OwnerRef = "foreign-owner" },
		func(f *Frame) { f.Incarnation = "foreign-incarnation" },
		func(f *Frame) { f.FrameRef = "foreign-frame" },
		func(f *Frame) { f.SourceRevision++ },
		func(f *Frame) { f.OriginalRef = "foreign-original" },
		func(f *Frame) { f.CaptureRef = "foreign-capture" },
	} {
		bad := h
		mutate(&bad)
		writeFixture(t, root, "historical-capture.json", encoded(t, bad))
		out, err := Produce(context.Background(), d, port, frameBudget, 64)
		if err != nil || out.Historical != Conflict || out.Requirements != nil ||
			out.Status != releasequalification.Contradiction {
			t.Fatal("foreign historical binding accepted")
		}
		requireFalseFlags(t, out)
	}
	bad := h
	coverage := *bad.Membership.Membership
	bad.Membership.Membership = &coverage
	observation := *coverage.Coverage.Observation
	observation.FrameRef = "foreign-coverage-frame"
	coverage.Coverage.Observation = &observation
	writeFixture(t, root, "historical-capture.json", encoded(t, bad))
	out, err := Produce(context.Background(), d, port, frameBudget, 64)
	if err != nil || out.Historical != Conflict || out.Requirements != nil {
		t.Fatal("wrong coverage frame accepted")
	}
	// An independently legal second source frame must not replace the frozen
	// key's original SourceFrameRef merely because the vector values agree.
	alternate := h
	roster := *h.Membership.Membership
	alternate.Membership.Membership = &roster
	frame := roster.SourceFrames[0]
	frame.FrameRef = "alternate-capture-frame"
	roster.SourceFrames = append(append([]lifecycle.SourceFrame(nil), roster.SourceFrames...), frame)
	fixed := d
	fixed.CaptureMembership = alternate.Membership
	alternate.Vector = append(lifecycle.RevisionVector(nil), h.Vector...)
	alternate.Vector[0].SourceFrameRef = frame.FrameRef
	if validateFrame(&alternate, Historical, d.ComparisonProfile) != Observed ||
		lifecycle.CompareVectors(fixed.CaptureVector, alternate.Vector, d.ComparisonProfile).Kind != lifecycle.StructurallyCoherent {
		t.Fatal("unqualified keyed-source contrast")
	}
	writeFixture(t, root, "historical-capture.json", encoded(t, alternate))
	out, err = Produce(context.Background(), fixed, port, frameBudget, 64)
	if err != nil || out.Historical != Conflict || out.Requirements != nil {
		t.Fatal("different keyed source frame accepted")
	}
	missing := h
	missingRoster := *h.Membership.Membership
	missing.Membership.Membership = &missingRoster
	missingRoster.Coverage = lifecycle.Fact[lifecycle.ID]{
		State: lifecycle.Unavailable, Unavailable: &lifecycle.UnavailableReason{Code: "coverage-not-observed"},
	}
	writeFixture(t, root, "historical-capture.json", encoded(t, missing))
	out, err = Produce(context.Background(), d, port, frameBudget, 64)
	if err != nil || out.Historical != NotObserved || out.Current != Observed ||
		out.Status != releasequalification.NeedsEvidence || out.Requirements != nil {
		t.Fatal("unavailable coverage promoted")
	}
	writeFixture(t, root, "historical-capture.json", encoded(t, h))
	c.CandidateRevision = "wrong-candidate"
	writeFixture(t, root, "current-observation.json", encoded(t, c))
	out, err = Produce(context.Background(), d, port, frameBudget, 64)
	if err != nil || out.Current != Conflict || out.Requirements != nil {
		t.Fatal("foreign current candidate accepted")
	}
}

type changingPort struct {
	h, h2, c []byte
	hReads   int
	fail     bool
}

func (p *changingPort) ReadFrame(_ context.Context, role Role, _ int) ([]byte, error) {
	if role == Historical {
		p.hReads++
		if p.hReads == 2 {
			return p.h2, nil
		}
		return p.h, nil
	}
	if p.fail {
		return nil, errors.New("synthetic-unavailable")
	}
	return p.c, nil
}

// SC-CC-08: deterministic change/failure and strict closed projections.
func TestWS602CaptureObservationChangeAndUnknown(t *testing.T) {
	d, h, c := fixture(t)
	original := encoded(t, h)
	h.Tuple.ConfigRef = "later-config"
	p := &changingPort{h: original, h2: encoded(t, h), c: encoded(t, c)}
	out, err := Produce(context.Background(), d, p, frameBudget, 64)
	if err != nil || out.Historical != Conflict || out.Current != Observed || out.Requirements != nil {
		t.Fatal("changed observation accepted")
	}
	p = &changingPort{h: original, h2: original, fail: true}
	out, err = Produce(context.Background(), d, p, frameBudget, 64)
	if err != nil || out.Historical != Observed || out.Current != NotObserved || out.Requirements != nil {
		t.Fatal("unavailable current observation replaced")
	}
	for _, raw := range [][]byte{
		[]byte(`{"profile":"a","PROFILE":"b"}`),
		[]byte(`{"raw_payload":"synthetic-only"}`),
		[]byte(`{} {}`),
	} {
		p = &changingPort{h: raw, h2: raw, c: encoded(t, c)}
		out, err = Produce(context.Background(), d, p, frameBudget, 64)
		if err != nil || out.Historical != NotObserved || out.Requirements != nil {
			t.Fatal("ambiguous projection reached evaluator")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if out, err := Produce(ctx, d, p, frameBudget, 64); err == nil || out.Requirements != nil {
		t.Fatal("canceled read produced an evaluation")
	}
}

// SC-CC-10: historical/current alias is not a new observation; stable matching
// independent projections still cannot prove a common restore's freshness.
func TestWS602CaptureHistoricalCurrentSeparation(t *testing.T) {
	d, h, c := fixture(t)
	root, port := fixturePort(t, h, c)
	old := h
	old.Role, old.OriginalRef, old.CaptureRef, old.CandidateRevision = Current, "", "", d.CandidateRevision
	writeFixture(t, root, "current-observation.json", encoded(t, old))
	out, err := Produce(context.Background(), d, port, frameBudget, 64)
	if err != nil || out.Historical != Observed || out.Current != NotObserved || out.Requirements != nil ||
		out.Reason != "INDEPENDENT_CURRENT_FRAME_REQUIRED" {
		t.Fatal("same historical frame reused as current")
	}
	// A changed incarnation alone cannot make the same owner/frame independent.
	old.Incarnation = "different-incarnation"
	old.Vector = append(lifecycle.RevisionVector(nil), old.Vector...)
	for i := range old.Vector {
		old.Vector[i].Incarnation = old.Incarnation
	}
	writeFixture(t, root, "current-observation.json", encoded(t, old))
	out, err = Produce(context.Background(), d, port, frameBudget, 64)
	if err != nil || out.Historical != Observed || out.Current != NotObserved || out.Reason != "INDEPENDENT_CURRENT_FRAME_REQUIRED" {
		t.Fatal("same frame with new asserted incarnation accepted")
	}
	writeFixture(t, root, "current-observation.json", encoded(t, c))
	out, err = Produce(context.Background(), d, port, frameBudget, 64)
	if err != nil || out.Requirements == nil || out.Status != releasequalification.StructurallyCoherent {
		t.Fatal("stable separate metadata was not evaluated")
	}
	requireFalseFlags(t, out)
}

// Actual fixed-name file boundary, no real sources or protected payloads.
func TestWS602CaptureFileBoundary(t *testing.T) {
	d, h, c := fixture(t)
	root, port := fixturePort(t, h, c)
	if os.Chmod(root, 0755) != nil {
		t.Fatal("synthetic root mode contrast unavailable")
	}
	if badPort, err := OpenProjectionRoot(root); err == nil {
		_ = badPort.Close()
		t.Fatal("nonprivate root accepted")
	}
	if data, err := port.ReadFrame(context.Background(), Current, frameBudget); err == nil || data != nil {
		t.Fatal("existing port accepted nonprivate root")
	}
	if os.Chmod(root, 0700) != nil {
		t.Fatal("synthetic root mode restoration failed")
	}
	path := filepath.Join(root, "current-observation.json")
	alias := filepath.Join(root, "alias.json")
	writeFixture(t, root, "alias.json", encoded(t, c))
	for _, link := range []func(string, string) error{os.Symlink, os.Link} {
		if os.Remove(path) != nil || link(alias, path) != nil {
			t.Fatal("synthetic link fixture unavailable")
		}
		out, err := Produce(context.Background(), d, port, frameBudget, 64)
		if err != nil || out.Current != NotObserved || out.Requirements != nil {
			t.Fatal("linked metadata accepted")
		}
	}
	if os.Remove(path) != nil {
		t.Fatal("synthetic link cleanup failed")
	}
	writeFixture(t, root, "current-observation.json", encoded(t, c))
	if os.Chmod(path, 0644) != nil {
		t.Fatal("synthetic mode fixture unavailable")
	}
	if data, err := port.ReadFrame(context.Background(), Current, frameBudget); err == nil || data != nil {
		t.Fatal("nonprivate metadata accepted")
	}
	if os.Chmod(path, 0600) != nil {
		t.Fatal("synthetic mode restoration failed")
	}
	if data, err := port.ReadFrame(context.Background(), Current, 1); err == nil || data != nil {
		t.Fatal("byte budget ignored")
	}
	if data, err := port.ReadFrame(context.Background(), Role("../alias.json"), frameBudget); err == nil || data != nil {
		t.Fatal("arbitrary path accepted")
	}
}
