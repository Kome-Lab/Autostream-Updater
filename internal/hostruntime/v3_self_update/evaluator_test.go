package v3_self_update

import (
	"strings"
	"testing"
)

func fixture() Input {
	old := PairDescriptor{
		ManifestDigest: strings.Repeat("a", 64),
		ReleaseID:      "old",
		Agent:          Artifact{strings.Repeat("1", 64), strings.Repeat("a", 40), "1.0", "p1", "m1", "r1"},
		Executor:       Artifact{strings.Repeat("2", 64), strings.Repeat("b", 40), "1.0", "p1", "m1", "r1"},
	}
	next := PairDescriptor{
		ManifestDigest: strings.Repeat("b", 64),
		ReleaseID:      "new",
		Agent:          Artifact{strings.Repeat("3", 64), strings.Repeat("c", 40), "2.0", "p2", "m2", "r2"},
		Executor:       Artifact{strings.Repeat("4", 64), strings.Repeat("d", 40), "2.1", "p2", "m2", "r2"},
	}
	b := Binding{"host", "boot", "owner", "operation", "attempt", 7, 8, 9, 10, 21, 22, "cut", next.ManifestDigest}
	a := ProcessObservation{true, 11, "agent", "host", "boot", 7, next.Agent}
	e := ProcessObservation{true, 12, "executor", "host", "boot", 7, next.Executor}
	return Input{
		Expected: b,
		Current:  b,
		OldPair:  old,
		NewPair:  next,
		Observed: PairObservation{
			Agent:     a,
			Executor:  e,
			Heartbeat: ProcessEvidence{Proof{"heartbeat", b, true}, a},
			Probe:     ProcessEvidence{Proof{"probe", b, true}, e},
		},
		Phase:              TerminalObservation,
		AuthorityAvailable: true,
		CurrentAuthority:   &Proof{"authority", b, true},
		FinalFence:         &Proof{"fence", b, true},
		OldManifest:        &DescriptorProof{Proof{"old-manifest", b, true}, old},
		NewManifest:        &DescriptorProof{Proof{"new-manifest", b, true}, next},
		PreRecord:          &Receipt{Reference: "pre", Kind: PreEffectReceipt, Binding: b, Sequence: 1, Qualified: true, Durable: true, Pair: next},
		TerminalReceipt:    &Receipt{Reference: "terminal", Kind: PairTerminalReceipt, Binding: b, Sequence: 2, Qualified: true, Durable: true, Pair: next, Agent: a, Executor: e},
	}
}

func assertDecision(t *testing.T, in Input, want Decision) {
	t.Helper()
	if got := Evaluate(in); got != want {
		t.Fatalf("decision = %#v; want %#v", got, want)
	}
}

func TestD01NewNewPairLogicalCoherence(t *testing.T) {
	in := fixture()
	assertDecision(t, in, Decision{"PAIR_RECONCILED_CANDIDATE", "logical_pair_and_receipt_match", "operation", "attempt"})
}

func TestD02OldOldPairObservation(t *testing.T) {
	in := fixture()
	in.Phase = BeforeEffect
	in.Observed.Agent.Loaded = in.OldPair.Agent
	in.Observed.Executor.Loaded = in.OldPair.Executor
	in.Observed.Heartbeat.Process, in.Observed.Probe.Process = in.Observed.Agent, in.Observed.Executor
	in.OldPairReceipt = &Receipt{Reference: "old-observation", Kind: OldPairObservationReceipt, Binding: in.Expected, Sequence: 1, Qualified: true, Durable: true, Pair: in.OldPair, Agent: in.Observed.Agent, Executor: in.Observed.Executor}
	assertDecision(t, in, Decision{"OLD_PAIR_OBSERVED", "old_pair_observed_only", "", ""})
	in.OldPairReceipt.Qualified = false
	assertDecision(t, in, Decision{"HELD", "old_pair_not_terminal", "", ""})
}

func TestD03OldAgentNewExecutor(t *testing.T) {
	in := fixture()
	in.Observed.Agent.Loaded = in.OldPair.Agent
	in.Observed.Heartbeat.Process = in.Observed.Agent
	assertDecision(t, in, Decision{"MIXED_HELD", "mixed_pair", "operation", "attempt"})
}

func TestD04NewAgentOldExecutor(t *testing.T) {
	in := fixture()
	in.Observed.Executor.Loaded = in.OldPair.Executor
	in.Observed.Probe.Process = in.Observed.Executor
	assertDecision(t, in, Decision{"MIXED_HELD", "mixed_pair", "operation", "attempt"})
}

func TestD05ManifestDigestIdentityMismatch(t *testing.T) {
	in := fixture()
	in.NewPair.ManifestDigest = strings.Repeat("c", 64)
	assertDecision(t, in, Decision{"UNKNOWN", "pair_descriptor", "operation", "attempt"})
	in = fixture()
	in.NewManifest.Proof.Qualified = false
	assertDecision(t, in, Decision{"UNKNOWN", "pair_descriptor", "operation", "attempt"})
	in = fixture()
	in.Observed.Agent.Loaded.Digest = strings.Repeat("f", 64)
	in.Observed.Heartbeat.Process = in.Observed.Agent
	assertDecision(t, in, Decision{"UNKNOWN", "loaded_artifact_mismatch", "operation", "attempt"})
	in = fixture()
	in.Observed.Agent.HostID = "other"
	in.Observed.Heartbeat.Process = in.Observed.Agent
	assertDecision(t, in, Decision{"UNKNOWN", "actual_process_observation", "operation", "attempt"})
}

func TestD06AuthorityUnavailable(t *testing.T) {
	in := fixture()
	in.Phase = BeforeEffect
	in.AuthorityAvailable = false
	assertDecision(t, in, Decision{"HELD", "authority_unqualified", "", ""})
	in.Phase = TerminalObservation
	assertDecision(t, in, Decision{"UNKNOWN", "authority_unqualified", "operation", "attempt"})
	in = fixture()
	in.CurrentAuthority.Binding.Generation--
	assertDecision(t, in, Decision{"UNKNOWN", "authority_unqualified", "operation", "attempt"})
}

func TestD07GenerationFenceChanged(t *testing.T) {
	in := fixture()
	in.Current.Generation++
	assertDecision(t, in, Decision{"UNKNOWN", "binding_or_fence", "operation", "attempt"})
	in = fixture()
	in.Current.Fence++
	assertDecision(t, in, Decision{"UNKNOWN", "binding_or_fence", "operation", "attempt"})
	in = fixture()
	in.FinalFence.Qualified = false
	assertDecision(t, in, Decision{"UNKNOWN", "binding_or_fence", "operation", "attempt"})
	in = fixture()
	in.FinalFence.Binding.CutID = "previous"
	assertDecision(t, in, Decision{"UNKNOWN", "binding_or_fence", "operation", "attempt"})
	in = fixture()
	in.Current.OwnerEpoch++
	assertDecision(t, in, Decision{"UNKNOWN", "binding_or_fence", "operation", "attempt"})
	in.Phase = BeforeEffect
	assertDecision(t, in, Decision{"HELD", "binding_or_fence", "", ""})
	in = fixture()
	in.Current.MembershipRevision++
	assertDecision(t, in, Decision{"UNKNOWN", "binding_or_fence", "operation", "attempt"})
	in.Phase = BeforeEffect
	assertDecision(t, in, Decision{"HELD", "binding_or_fence", "", ""})
}

func TestD08PreEffectRecordUnavailable(t *testing.T) {
	in := fixture()
	in.Phase = BeforeEffect
	in.PreRecord = nil
	assertDecision(t, in, Decision{"HELD", "pre_effect_record_unqualified", "", ""})
	in = fixture()
	in.Phase = BeforeEffect
	in.PreRecord.Durable = false
	assertDecision(t, in, Decision{"HELD", "pre_effect_record_unqualified", "", ""})
}

func TestD09EffectOutcomeUnknown(t *testing.T) {
	in := fixture()
	in.Phase = EffectMayHaveOccurred
	in.EffectOutcomeUnknown = true
	assertDecision(t, in, Decision{"UNKNOWN", "original_outcome_unresolved", "operation", "attempt"})
}

func TestD10MissingProcessObservation(t *testing.T) {
	in := fixture()
	in.Observed.Agent.Running = false
	assertDecision(t, in, Decision{"UNKNOWN", "actual_process_observation", "operation", "attempt"})
	in = fixture()
	in.Observed.Probe = ProcessEvidence{}
	assertDecision(t, in, Decision{"UNKNOWN", "actual_process_observation", "operation", "attempt"})
	in = fixture()
	in.Observed.Heartbeat.Process.Incarnation = "old"
	assertDecision(t, in, Decision{"UNKNOWN", "actual_process_observation", "operation", "attempt"})
	in = fixture()
	in.Observed.Probe.Proof.Binding.CutID = "prior"
	assertDecision(t, in, Decision{"UNKNOWN", "actual_process_observation", "operation", "attempt"})
	in = fixture()
	in.Observed.Probe.Proof.Reference = in.Observed.Heartbeat.Proof.Reference
	assertDecision(t, in, Decision{"UNKNOWN", "evidence_reference_alias", "operation", "attempt"})
}

func TestD11StaleWatchdogGeneration(t *testing.T) {
	in := fixture()
	w := in.Current
	w.Generation--
	in.Watchdog = &w
	assertDecision(t, in, Decision{"UNKNOWN", "stale_watchdog", "operation", "attempt"})
}
