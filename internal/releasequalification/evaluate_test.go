package releasequalification

import (
	lifecycle "github.com/Kome-Lab/Autostream-Contracts/v3lifecycle"
	"testing"
)

func TestIUWS6NoImplicitQualification(t *testing.T) {
	r := Evaluate(Descriptor{})
	if r.Status != NeedsDecision || r.AuthorizesMutation() || r.ReusableForCommit() || r.ProductionQualified() {
		t.Fatalf("missing explicit descriptor/profile produced authority or coherence: %+v", r)
	}
	t.Run("configured-profile-set-order", func(t *testing.T) {
		fixture := conformanceFile(t)
		d, err := Decode(fixture.Base, 2*1024*1024, 64)
		if err != nil {
			t.Fatal(err)
		}
		configured := d.ComparisonProfile
		configured.AxisRules = append([]lifecycle.AxisRule(nil), configured.AxisRules...)
		configured.ResourceKinds = append([]lifecycle.ResourceKind(nil), configured.ResourceKinds...)
		for i, j := 0, len(configured.AxisRules)-1; i < j; i, j = i+1, j-1 {
			configured.AxisRules[i], configured.AxisRules[j] = configured.AxisRules[j], configured.AxisRules[i]
		}
		for i, j := 0, len(configured.ResourceKinds)-1; i < j; i, j = i+1, j-1 {
			configured.ResourceKinds[i], configured.ResourceKinds[j] = configured.ResourceKinds[j], configured.ResourceKinds[i]
		}
		if r := EvaluateWithProfile(d, configured); r.Status != StructurallyCoherent {
			t.Fatalf("set ordering became distinct profile semantics: %+v", r)
		}
		configured.Limits.MaxRefs++
		if r := EvaluateWithProfile(d, configured); r.Status != Contradiction {
			t.Fatal("different explicit input budget silently substituted")
		}
	})
	t.Run("marker-owner-frame", func(t *testing.T) {
		d, err := Decode(conformanceFile(t).Base, 2*1024*1024, 64)
		if err != nil {
			t.Fatal(err)
		}
		d.FirstNewBusinessEffectMarker.Observation.OwnerID = "unrelated-owner"
		if r := Evaluate(d); r.Status != Contradiction || !contains(r.Reasons, "MARKER_OWNER_FRAME_SCOPE_MISMATCH") {
			t.Fatal("same-scope arbitrary marker owner accepted")
		}
	})
	t.Run("evidence-owner-frame", func(t *testing.T) {
		d, err := Decode(conformanceFile(t).Base, 2*1024*1024, 64)
		if err != nil {
			t.Fatal(err)
		}
		d.Evidence[0].Result.Observation.FrameRef = "unrelated-frame"
		if r := Evaluate(d); r.Status != Contradiction || !contains(r.Reasons, "EVIDENCE_OWNER_FRAME_SCOPE_MISMATCH") {
			t.Fatal("same-scope arbitrary evidence frame accepted")
		}
	})
	t.Run("capture-owner-frame", func(t *testing.T) {
		d, err := Decode(conformanceFile(t).Base, 2*1024*1024, 64)
		if err != nil {
			t.Fatal(err)
		}
		d.Evidence[2].Result.Observation.FrameRef = "current-frame-is-not-capture-frame"
		if r := Evaluate(d); r.Status != Contradiction || !contains(r.Reasons, "EVIDENCE_OWNER_FRAME_SCOPE_MISMATCH") {
			t.Fatal("historical proof borrowed current/unrelated owner frame")
		}
	})
}
