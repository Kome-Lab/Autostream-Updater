package releasequalification

import (
	"context"
	"encoding/json"
	"testing"
)

func TestIUWS602CaptureMetadata(t *testing.T) {
	d, err := Decode(conformanceFile(t).Base, 2*1024*1024, 64)
	if err != nil || len(d.CaptureVector) == 0 {
		t.Fatal("fixed fixture unavailable")
	}
	entry := d.CaptureVector[0]
	frame := CaptureFrame{
		Tuple: d.CapturedOriginalTuple, CaptureRef: d.CaptureRef,
		MembershipRef: d.CaptureMembership.Header.DomainRef.SnapshotRef,
		OwnerRef:      entry.Key.OwnerID, GenerationRef: entry.Incarnation,
		FrameRef: entry.SourceFrameRef, CoverageRef: "synthetic-coverage",
	}
	for _, test := range []struct {
		name          string
		change        func(*Descriptor, *CaptureInput)
		state, reason string
	}{
		{"stable", func(d *Descriptor, _ *CaptureInput) { d.CapturedOriginalTuple = Tuple{} }, "OBSERVED_METADATA", "SUBMITTED_CAPTURE_FRAME_STABLE"},
		{"missing", func(_ *Descriptor, r *CaptureInput) { r.After = nil }, "NOT_OBSERVED", "CAPTURE_FIELDS_MISSING_OR_INVALID"},
		{"changed", func(_ *Descriptor, r *CaptureInput) { r.After.Tuple.ConfigRef = "changed-config" }, "CONFLICT", "CAPTURE_FRAME_CHANGED"},
		{"different_membership", func(_ *Descriptor, r *CaptureInput) {
			r.Before.MembershipRef, r.After.MembershipRef = "unrelated", "unrelated"
		}, "CONFLICT", "CAPTURE_BINDING_MISMATCH"},
		{"same_stale_tuple_cannot_prove_freshness", func(d *Descriptor, _ *CaptureInput) { d.Evidence = nil }, "OBSERVED_METADATA", "SUBMITTED_CAPTURE_FRAME_STABLE"},
		{"old_tuple_disagreement", func(d *Descriptor, _ *CaptureInput) { d.CapturedOriginalTuple.ConfigRef = "old-other-config" }, "CONFLICT", "EXISTING_CAPTURE_TUPLE_MISMATCH"},
	} {
		t.Run(test.name, func(t *testing.T) {
			x, y, descriptor := frame, frame, d
			input := CaptureInput{Before: &x, After: &y}
			test.change(&descriptor, &input)
			input.Descriptor, err = json.Marshal(descriptor)
			if err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			got, err := GenerateCapture(context.Background(), data, 2*1024*1024, 64)
			if err != nil || got.State != test.state || got.Reason != test.reason ||
				got.AuthorizesMutation || got.ReusableForCommit || got.ProductionQualified || got.RestoreFreshnessProven {
				t.Fatalf("unexpected capture result %+v: %v", got, err)
			}
			if test.state == "OBSERVED_METADATA" {
				if got.Requirements == nil || got.Requirements.AuthorizesMutation() || got.Requirements.ProductionQualified() {
					t.Fatal("existing evaluator was not applied read-only")
				}
				if test.name == "same_stale_tuple_cannot_prove_freshness" && got.Requirements.Status != NeedsEvidence {
					t.Fatalf("equal snapshots manufactured freshness: %+v", got.Requirements)
				}
			} else if got.Requirements != nil {
				t.Fatal("incomplete/conflicting submitted data reached evaluator")
			}
		})
	}
}

func TestIUWS602CaptureCanceledAndStrict(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := GenerateCapture(ctx, nil, 256, 5); err == nil || got.Requirements != nil {
		t.Fatal("canceled producer manufactured output")
	}
	for _, raw := range []string{`{"before":null,"BEFORE":null}`, `{"config_body":"content"}`, `{} {}`} {
		got, err := GenerateCapture(context.Background(), []byte(raw), 256, 5)
		if err == nil || got.Requirements != nil {
			t.Fatal("unrecognized or ambiguous transport accepted")
		}
	}
}
