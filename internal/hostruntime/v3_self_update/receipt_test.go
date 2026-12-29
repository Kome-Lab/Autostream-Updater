package v3_self_update

import "testing"

func TestD12HandoffTerminalUnknown(t *testing.T) {
	in := fixture()
	in.Phase = EffectMayHaveOccurred
	assertDecision(t, in, Decision{"UNKNOWN", "terminal_not_observed", "operation", "attempt"})
}

func TestD13TerminalACKLost(t *testing.T) {
	in := fixture()
	in.TerminalACKLost = true
	assertDecision(t, in, Decision{"UNKNOWN", "original_outcome_unresolved", "operation", "attempt"})
	in = fixture()
	in.Current.AttemptID = "replacement"
	assertDecision(t, in, Decision{"UNKNOWN", "binding_or_fence", "operation", "attempt"})
}

func TestD14IndependentReceiptMissing(t *testing.T) {
	in := fixture()
	in.TerminalReceipt = nil
	assertDecision(t, in, Decision{"UNKNOWN", "independent_terminal_receipt_unqualified", "operation", "attempt"})
	in = fixture()
	in.TerminalReceipt.Qualified = false
	assertDecision(t, in, Decision{"UNKNOWN", "independent_terminal_receipt_unqualified", "operation", "attempt"})
	in = fixture()
	in.TerminalReceipt.Binding.AttemptID = "other"
	assertDecision(t, in, Decision{"UNKNOWN", "independent_terminal_receipt_unqualified", "operation", "attempt"})
	in = fixture()
	in.TerminalReceipt.Binding.RecordRevision--
	assertDecision(t, in, Decision{"UNKNOWN", "independent_terminal_receipt_unqualified", "operation", "attempt"})
	in = fixture()
	in.TerminalReceipt.Agent.Incarnation = "old"
	assertDecision(t, in, Decision{"UNKNOWN", "independent_terminal_receipt_unqualified", "operation", "attempt"})
	in = fixture()
	in.TerminalReceipt.Reference = in.PreRecord.Reference
	assertDecision(t, in, Decision{"UNKNOWN", "independent_terminal_receipt_unqualified", "operation", "attempt"})
	in = fixture()
	in.TerminalReceipt.Sequence = 1
	assertDecision(t, in, Decision{"UNKNOWN", "independent_terminal_receipt_unqualified", "operation", "attempt"})
}

func TestD15OldSlotOnlyObserved(t *testing.T) {
	in := fixture()
	in.OldSlotOnly = true
	assertDecision(t, in, Decision{"UNKNOWN", "slot_is_not_pair_proof", "operation", "attempt"})
}
