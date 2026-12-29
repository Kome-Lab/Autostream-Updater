// Package releasecapture reads bounded, owner-supplied metadata projections and
// connects the observed facts to the existing non-authority evaluator.
package releasecapture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"

	lifecycle "github.com/Kome-Lab/Autostream-Contracts/v3lifecycle"
	"github.com/Kome-Lab/Autostream-Updater/internal/releasequalification"
)

const Profile = "IU-WS6-02/READ-ONLY-PROJECTION/1"

type Role string

const (
	Historical Role = "HISTORICAL_CAPTURE"
	Current    Role = "CURRENT_OBSERVATION"
)

type State string

const (
	NotObserved State = "NOT_OBSERVED"
	Observed    State = "OBSERVED_METADATA"
	Conflict    State = "CONFLICT"
)

// Frame is an explicit non-secret metadata projection, not an authenticity,
// storage, freshness or authority receipt. Incarnation is the existing vector
// generation binding; source revision is the existing membership-frame revision.
type Frame struct {
	Profile           string                     `json:"profile"`
	Role              Role                       `json:"role"`
	Tuple             releasequalification.Tuple `json:"tuple"`
	OriginalRef       lifecycle.ID               `json:"original_ref"`
	CaptureRef        lifecycle.ID               `json:"capture_ref"`
	CandidateRevision lifecycle.ID               `json:"candidate_revision"`
	Membership        lifecycle.Record           `json:"membership"`
	Vector            lifecycle.RevisionVector   `json:"vector"`
	OwnerRef          lifecycle.ID               `json:"owner_ref"`
	Incarnation       lifecycle.ID               `json:"incarnation"`
	FrameRef          lifecycle.ID               `json:"frame_ref"`
	SourceRevision    uint64                     `json:"source_revision"`
}

// ReadPort is supplied explicitly by a metadata owner; no default source,
// storage path, provider, credential or authority constructor exists.
type ReadPort interface {
	ReadFrame(context.Context, Role, int) ([]byte, error)
}

type Result struct {
	Profile      string                       `json:"profile"`
	Historical   State                        `json:"historical"`
	Current      State                        `json:"current"`
	Status       releasequalification.Status  `json:"status"`
	Reason       string                       `json:"reason"`
	Requirements *releasequalification.Result `json:"requirements,omitempty"`
}

func (Result) AuthorizesMutation() bool  { return false }
func (Result) ReusableForCommit() bool   { return false }
func (Result) ProductionQualified() bool { return false }

func (r Result) MarshalJSON() ([]byte, error) {
	type body Result
	return json.Marshal(struct {
		body
		AuthorizesMutation           bool `json:"authorizes_mutation"`
		ReusableForCommit            bool `json:"reusable_for_commit"`
		ProductionQualified          bool `json:"production_qualified"`
		CommonRestoreFreshnessProven bool `json:"common_restore_freshness_proven"`
	}{body: body(r)})
}

// Produce reads both independently identified frames twice, without asserting
// an atomic cut. It uses only observed tuples and vectors. Existing Evidence is
// retained as caller-supplied claims, never populated by this producer.
func Produce(ctx context.Context, d releasequalification.Descriptor, port ReadPort, maxFrameBytes, maxDepth int) (Result, error) {
	out := Result{Profile: Profile, Historical: NotObserved, Current: NotObserved, Status: releasequalification.NeedsEvidence, Reason: "PROJECTION_UNAVAILABLE"}
	if ctx == nil || port == nil || maxFrameBytes <= 0 || maxFrameBytes > 256*1024 || maxDepth <= 0 || maxDepth > 64 {
		return out, errors.New("capture_explicit_inputs_required")
	}
	v := reflect.ValueOf(port)
	switch v.Kind() {
	case reflect.Ptr, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.Interface:
		if v.IsNil() {
			return out, errors.New("capture_explicit_inputs_required")
		}
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	p := d.ComparisonProfile
	if d.Profile != releasequalification.Profile || d.ContractsCommit != releasequalification.ContractsCommit || lifecycle.ValidateProfile(p).Kind != lifecycle.StructurallyCoherent {
		out.Status, out.Reason = releasequalification.NeedsDecision, "FROZEN_PROFILE_REQUIRED"
		return out, nil
	}
	h1 := read(ctx, port, Historical, maxFrameBytes, maxDepth)
	c1 := read(ctx, port, Current, maxFrameBytes, maxDepth)
	h2 := read(ctx, port, Historical, maxFrameBytes, maxDepth)
	c2 := read(ctx, port, Current, maxFrameBytes, maxDepth)
	if err := ctx.Err(); err != nil {
		return out, err
	}
	out.Historical = stable(h1, h2, Historical, p)
	out.Current = stable(c1, c2, Current, p)
	if out.Historical == Observed {
		out.Historical = historicalBinding(h2.frame, d, p)
	}
	if out.Current == Observed && c2.frame.CandidateRevision != d.CandidateRevision {
		out.Current = Conflict
	}
	if out.Historical == Conflict || out.Current == Conflict {
		out.Status, out.Reason = releasequalification.Contradiction, "PROJECTION_CHANGED_OR_BINDING_MISMATCH"
		return out, nil
	}
	if out.Historical != Observed || out.Current != Observed {
		out.Reason = "PROJECTION_PARTIAL_OR_UNKNOWN"
		return out, nil
	}
	h, c := h2.frame, c2.frame
	// A historical frame cannot also stand in for a current observation.
	if h.OwnerRef == c.OwnerRef && h.FrameRef == c.FrameRef {
		out.Current, out.Reason = NotObserved, "INDEPENDENT_CURRENT_FRAME_REQUIRED"
		return out, nil
	}
	d.CapturedOriginalTuple = h.Tuple
	d.CaptureMembership, d.CaptureVector = h.Membership, h.Vector
	d.ObservedTuple = c.Tuple
	d.CurrentMembership, d.CurrentVector = c.Membership, c.Vector
	evaluated := releasequalification.Evaluate(d)
	if err := ctx.Err(); err != nil {
		return out, err
	}
	// The existing evaluator can echo an invalid requested scenario; this
	// read-only output never echoes unrecognized caller values.
	switch evaluated.ReturnScenario {
	case "RET-S1", "RET-S2", "RET-S3", "RET-S4", "RET-S5":
	default:
		evaluated.ReturnScenario = ""
	}
	out.Status, out.Reason, out.Requirements = evaluated.Status, "OBSERVED_PROJECTIONS_EVALUATED", &evaluated
	return out, nil
}

type reading struct {
	raw   []byte
	frame *Frame
}

func read(ctx context.Context, port ReadPort, role Role, maxBytes, maxDepth int) reading {
	if ctx.Err() != nil {
		return reading{}
	}
	data, err := port.ReadFrame(ctx, role, maxBytes)
	if err != nil || len(data) == 0 || len(data) > maxBytes {
		return reading{}
	}
	// Own the returned bytes; a port may reuse its working buffer.
	data = bytes.Clone(data)
	frame, err := decodeFrame(data, maxDepth)
	if err != nil {
		return reading{}
	}
	return reading{raw: data, frame: frame}
}

func stable(a, b reading, role Role, p lifecycle.ComparisonProfile) State {
	if a.frame == nil || b.frame == nil {
		return NotObserved
	}
	if !bytes.Equal(a.raw, b.raw) {
		return Conflict
	}
	return validateFrame(b.frame, role, p)
}

func historicalBinding(f *Frame, d releasequalification.Descriptor, p lifecycle.ComparisonProfile) State {
	if f.OriginalRef != d.OriginalRef || f.CaptureRef != d.CaptureRef {
		return Conflict
	}
	if d.CapturedOriginalTuple != (releasequalification.Tuple{}) && d.CapturedOriginalTuple != f.Tuple {
		return Conflict
	}
	for _, result := range []lifecycle.Result{
		lifecycle.CompareImmutable(d.CaptureMembership, f.Membership, p),
		lifecycle.CompareVectors(d.CaptureVector, f.Vector, p),
	} {
		if status := comparisonState(result); status != Observed {
			return status
		}
	}
	// Vector comparison checks value semantics; separately retain exact source-frame lineage.
	for _, expected := range d.CaptureVector {
		bound := false
		for _, observed := range f.Vector {
			if observed.Key == expected.Key && observed.SourceFrameRef == expected.SourceFrameRef {
				bound = true
			}
		}
		if !bound {
			return Conflict
		}
	}
	return Observed
}

func comparisonState(result lifecycle.Result) State {
	switch result.Kind {
	case lifecycle.StructurallyCoherent:
		return Observed
	case lifecycle.Conflict, lifecycle.Stale, lifecycle.RefusedUnchanged:
		return Conflict
	default:
		return NotObserved
	}
}

func validateFrame(f *Frame, role Role, p lifecycle.ComparisonProfile) State {
	if f.Role != role || f.Profile != Profile {
		return Conflict
	}
	max := p.Limits.MaxIDBytes
	for _, id := range []lifecycle.ID{f.Tuple.ArtifactRef, f.Tuple.ConfigRef, f.Tuple.SchemaRef, f.Tuple.SourceCommitRef,
		f.OwnerRef, f.Incarnation, f.FrameRef} {
		if !safeRef(id, max) {
			return NotObserved
		}
	}
	if f.SourceRevision == 0 {
		return NotObserved
	}
	if role == Historical {
		if !safeRef(f.OriginalRef, max) || !safeRef(f.CaptureRef, max) {
			return NotObserved
		}
		if f.CandidateRevision != "" {
			return Conflict
		}
	} else {
		if !safeRef(f.CandidateRevision, max) {
			return NotObserved
		}
		if f.OriginalRef != "" || f.CaptureRef != "" {
			return Conflict
		}
	}
	if f.Membership.Header.ContractRef.ContractID != lifecycle.CC01 || f.Membership.Header.ContractRef.ModuleCommitRef != releasequalification.ContractsCommit {
		return Conflict
	}
	for _, result := range []lifecycle.Result{
		lifecycle.ValidateRecord(f.Membership, p),
		lifecycle.ValidateVector(f.Vector, p),
	} {
		if status := comparisonState(result); status != Observed {
			return status
		}
	}
	if f.Membership.Membership == nil {
		return NotObserved
	}
	coverage := f.Membership.Membership.Coverage
	if coverage.State != lifecycle.Observed || coverage.Value == nil || coverage.Observation == nil || !safeRef(*coverage.Value, max) {
		return NotObserved
	}
	observation := coverage.Observation
	if observation.OwnerID != f.OwnerRef || observation.FrameRef != f.FrameRef ||
		observation.Scope != f.Membership.Header.DomainRef.DomainID || observation.SourceRevision != f.SourceRevision {
		return Conflict
	}
	ownerFrame := false
	for _, frame := range f.Membership.Membership.SourceFrames {
		if frame.OwnerID == f.OwnerRef && frame.FrameRef == f.FrameRef &&
			frame.Scope == f.Membership.Header.DomainRef.DomainID && frame.SourceRevision == f.SourceRevision {
			ownerFrame = true
		}
	}
	if !ownerFrame {
		return Conflict
	}
	ownerVector := false
	for _, entry := range f.Vector {
		if entry.Key.OwnerID == f.OwnerRef && entry.SourceFrameRef == f.FrameRef && entry.Incarnation == f.Incarnation {
			ownerVector = true
		}
		bound := false
		for _, frame := range f.Membership.Membership.SourceFrames {
			if frame.OwnerID == entry.Key.OwnerID && frame.FrameRef == entry.SourceFrameRef &&
				frame.Scope == f.Membership.Header.DomainRef.DomainID {
				bound = true
			}
		}
		if !bound {
			return Conflict
		}
	}
	if !ownerVector {
		return Conflict
	}
	return Observed
}

func safeRef(value lifecycle.ID, max int) bool {
	if len(value) == 0 || len(value) > max || strings.Contains(string(value), "-----") {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == ':') {
			return false
		}
	}
	return true
}
