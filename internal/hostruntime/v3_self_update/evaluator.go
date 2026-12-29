package v3_self_update

type State string

const (
	Held                    State = "HELD"
	Unknown                 State = "UNKNOWN"
	OldPairObserved         State = "OLD_PAIR_OBSERVED"
	MixedHeld               State = "MIXED_HELD"
	PairReconciledCandidate State = "PAIR_RECONCILED_CANDIDATE"
)

// Decision contains only a logical classification and an optional identity for
// pure query of the original attempt. It is never an execution permit.
type Decision struct {
	State                                State
	Reason                               string
	InspectOperationID, InspectAttemptID string
}

func decision(in Input, state State, reason string) Decision {
	d := Decision{State: state, Reason: reason}
	if (in.Phase != BeforeEffect || state == Unknown) && bindingValid(in.Expected) {
		d.InspectOperationID = in.Expected.OperationID
		d.InspectAttemptID = in.Expected.AttemptID
	}
	return d
}

func unresolved(in Input, reason string) Decision {
	if in.Phase != BeforeEffect {
		return decision(in, Unknown, reason)
	}
	return decision(in, Held, reason)
}

// Evaluate is a pure comparison of independently supplied evidence. No result,
// even PairReconciledCandidate, is a Grant, terminal commitment, or permission
// to restart, retry, release a fence, or recover a slot.
func Evaluate(in Input) Decision {
	if in.Phase < BeforeEffect || in.Phase > TerminalObservation {
		return unresolved(in, "phase_unqualified")
	}
	if !bindingValid(in.Expected) || !bindingValid(in.Current) ||
		in.Expected != in.Current || !proofMatches(in.FinalFence, in.Current) {
		return unresolved(in, "binding_or_fence")
	}
	if !pairValid(in.OldPair) || !pairValid(in.NewPair) ||
		in.OldPair.ManifestDigest == in.NewPair.ManifestDigest ||
		in.OldPair.ReleaseID == in.NewPair.ReleaseID ||
		in.OldPair.Agent == in.NewPair.Agent || in.OldPair.Executor == in.NewPair.Executor ||
		in.Expected.ManifestDigest != in.NewPair.ManifestDigest ||
		!descriptorProofMatches(in.OldManifest, in.Current, in.OldPair) ||
		!descriptorProofMatches(in.NewManifest, in.Current, in.NewPair) {
		return unresolved(in, "pair_descriptor")
	}
	if in.Watchdog != nil && *in.Watchdog != in.Current {
		return unresolved(in, "stale_watchdog")
	}
	if in.EffectOutcomeUnknown || in.TerminalACKLost {
		return decision(in, Unknown, "original_outcome_unresolved")
	}
	if !in.AuthorityAvailable || !proofMatches(in.CurrentAuthority, in.Current) {
		return unresolved(in, "authority_unqualified")
	}
	if in.OldSlotOnly {
		return unresolved(in, "slot_is_not_pair_proof")
	}
	a, e := in.Observed.Agent, in.Observed.Executor
	if !processValid(a, in.Current) || !processValid(e, in.Current) ||
		a.PID == e.PID || a.Incarnation == e.Incarnation ||
		!processEvidenceMatches(in.Observed.Heartbeat, a, in.Current) ||
		!processEvidenceMatches(in.Observed.Probe, e, in.Current) {
		return unresolved(in, "actual_process_observation")
	}
	refs := []string{in.FinalFence.Reference, in.CurrentAuthority.Reference,
		in.OldManifest.Proof.Reference, in.NewManifest.Proof.Reference,
		in.Observed.Heartbeat.Proof.Reference, in.Observed.Probe.Proof.Reference}
	if !distinctReferences(refs...) {
		return unresolved(in, "evidence_reference_alias")
	}
	ao, an := a.Loaded == in.OldPair.Agent, a.Loaded == in.NewPair.Agent
	eo, en := e.Loaded == in.OldPair.Executor, e.Loaded == in.NewPair.Executor
	if (!ao && !an) || (!eo && !en) {
		return unresolved(in, "loaded_artifact_mismatch")
	}
	if (ao && en) || (an && eo) {
		return decision(in, MixedHeld, "mixed_pair")
	}
	if ao && eo {
		if in.Phase != BeforeEffect || !oldPairMatches(in.OldPairReceipt, in) ||
			!distinctReferences(append(refs, in.OldPairReceipt.Reference)...) {
			return unresolved(in, "old_pair_not_terminal")
		}
		return decision(in, OldPairObserved, "old_pair_observed_only")
	}
	if !receiptMatches(in.PreRecord, PreEffectReceipt, in.Expected, in.NewPair) ||
		!distinctReferences(append(refs, in.PreRecord.Reference)...) {
		return unresolved(in, "pre_effect_record_unqualified")
	}
	if in.Phase != TerminalObservation {
		return unresolved(in, "terminal_not_observed")
	}
	if !terminalMatches(in.TerminalReceipt, in) ||
		!distinctReferences(append(refs, in.PreRecord.Reference, in.TerminalReceipt.Reference)...) ||
		in.PreRecord.Sequence >= in.TerminalReceipt.Sequence {
		return unresolved(in, "independent_terminal_receipt_unqualified")
	}
	return decision(in, PairReconciledCandidate, "logical_pair_and_receipt_match")
}
