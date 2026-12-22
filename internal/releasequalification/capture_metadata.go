package releasequalification

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"

	lifecycle "github.com/Kome-Lab/Autostream-Contracts/v3lifecycle"
)

const CaptureProfile = "IU-WS6-02/PRESERVATION-METADATA/1"

// CaptureFrame contains only opaque metadata. It is a submitted observation,
// not proof of file contents, ownership, transaction atomicity or freshness.
type CaptureFrame struct {
	Tuple         Tuple        `json:"tuple"`
	CaptureRef    lifecycle.ID `json:"capture_ref"`
	MembershipRef lifecycle.ID `json:"membership_ref"`
	OwnerRef      lifecycle.ID `json:"owner_ref"`
	GenerationRef lifecycle.ID `json:"generation_ref"`
	FrameRef      lifecycle.ID `json:"frame_ref"`
	CoverageRef   lifecycle.ID `json:"coverage_ref"`
}

type CaptureInput struct {
	Descriptor json.RawMessage `json:"descriptor"`
	Before     *CaptureFrame   `json:"before"`
	After      *CaptureFrame   `json:"after"`
}

type CaptureResult struct {
	Profile                string  `json:"profile"`
	State                  string  `json:"state"`
	Reason                 string  `json:"reason"`
	Requirements           *Result `json:"requirements,omitempty"`
	AuthorizesMutation     bool    `json:"authorizes_mutation"`
	ReusableForCommit      bool    `json:"reusable_for_commit"`
	ProductionQualified    bool    `json:"production_qualified"`
	RestoreFreshnessProven bool    `json:"common_restore_freshness_proven"`
}

// GenerateCapture selects the observed tuple solely from a complete stable
// capture frame and calls the single existing evaluator. Nothing in this
// producer may populate authoritative Evidence or certify common restore.
func GenerateCapture(ctx context.Context, data []byte, maxBytes, maxDepth int) (CaptureResult, error) {
	out := CaptureResult{Profile: CaptureProfile, State: "NOT_OBSERVED", Reason: "CAPTURE_UNAVAILABLE"}
	if ctx == nil {
		return out, errors.New("capture_context_required")
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if maxBytes <= 0 || maxDepth <= 0 || len(data) > maxBytes {
		return out, errors.New("capture_budget_invalid")
	}
	scan := json.NewDecoder(bytes.NewReader(data))
	if err := scanJSON(scan, 0, maxDepth); err != nil {
		return out, errors.New("capture_json_invalid")
	}
	if _, err := scan.Token(); err != io.EOF {
		return out, errors.New("capture_trailing_value")
	}
	var request *CaptureInput
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || request == nil {
		return out, errors.New("capture_schema_invalid")
	}
	d, err := Decode(request.Descriptor, maxBytes, maxDepth)
	if err != nil {
		return out, err
	}
	if d.Profile != Profile || d.ContractsCommit != ContractsCommit ||
		lifecycle.ValidateProfile(d.ComparisonProfile).Kind != lifecycle.StructurallyCoherent {
		out.Reason = "CAPTURE_PROFILE_UNVERIFIED"
		return out, nil
	}
	max := d.ComparisonProfile.Limits.MaxIDBytes
	if !validCaptureFrame(request.Before, max) || !validCaptureFrame(request.After, max) {
		out.Reason = "CAPTURE_FIELDS_MISSING_OR_INVALID"
		return out, nil
	}
	if *request.Before != *request.After {
		out.State, out.Reason = "CONFLICT", "CAPTURE_FRAME_CHANGED"
		return out, nil
	}
	f := request.After
	if f.CaptureRef != d.CaptureRef || f.MembershipRef != d.CaptureMembership.Header.DomainRef.SnapshotRef ||
		!captureOwnerGenerationInVector(f, d.CaptureVector) || !captureOwnerFrameInMembership(f, d.CaptureMembership) {
		out.State, out.Reason = "CONFLICT", "CAPTURE_BINDING_MISMATCH"
		return out, nil
	}
	if d.CapturedOriginalTuple != (Tuple{}) && d.CapturedOriginalTuple != f.Tuple {
		out.State, out.Reason = "CONFLICT", "EXISTING_CAPTURE_TUPLE_MISMATCH"
		return out, nil
	}
	// The historical capture is not the current candidate observation.
	d.CapturedOriginalTuple = f.Tuple
	evaluated := Evaluate(d)
	if err := ctx.Err(); err != nil {
		return out, err
	}
	out.State, out.Reason, out.Requirements = "OBSERVED_METADATA", "SUBMITTED_CAPTURE_FRAME_STABLE", &evaluated
	return out, nil
}

func validCaptureFrame(f *CaptureFrame, max int) bool {
	return f != nil && validTuple(f.Tuple, max) && safeRef(f.CaptureRef, max) &&
		safeRef(f.MembershipRef, max) && safeRef(f.OwnerRef, max) &&
		safeRef(f.GenerationRef, max) && safeRef(f.FrameRef, max) && safeRef(f.CoverageRef, max)
}

func captureOwnerGenerationInVector(f *CaptureFrame, v lifecycle.RevisionVector) bool {
	for _, entry := range v {
		if entry.Key.OwnerID == f.OwnerRef && entry.Incarnation == f.GenerationRef && entry.SourceFrameRef == f.FrameRef {
			return true
		}
	}
	return false
}

func captureOwnerFrameInMembership(f *CaptureFrame, record lifecycle.Record) bool {
	if record.Membership == nil {
		return false
	}
	for _, frame := range record.Membership.SourceFrames {
		if frame.OwnerID == f.OwnerRef && frame.FrameRef == f.FrameRef && frame.Scope == record.Header.DomainRef.DomainID {
			return true
		}
	}
	return false
}
