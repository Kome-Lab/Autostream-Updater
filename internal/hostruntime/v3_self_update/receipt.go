package v3_self_update

type ReceiptKind uint8

const (
	PreEffectReceipt ReceiptKind = iota + 1
	PairTerminalReceipt
	OldPairObservationReceipt
)

// Receipt is a supplied independent-record observation, not a persisted record
// or an authority token. Qualified must be established outside this package.
type Receipt struct {
	Reference          string
	Kind               ReceiptKind
	Binding            Binding
	Sequence           uint64
	Qualified, Durable bool
	Pair               PairDescriptor
	// A terminal receipt binds the exact actual process identities observed.
	Agent, Executor ProcessObservation
}

func receiptMatches(r *Receipt, kind ReceiptKind, b Binding, p PairDescriptor) bool {
	return r != nil && r.Reference != "" && r.Kind == kind &&
		r.Qualified && r.Durable && r.Sequence != 0 && bindingValid(r.Binding) &&
		r.Binding == b && r.Pair == p
}

func oldPairMatches(r *Receipt, in Input) bool {
	return receiptMatches(r, OldPairObservationReceipt, in.Expected, in.OldPair) &&
		r.Agent == in.Observed.Agent && r.Executor == in.Observed.Executor &&
		processValid(r.Agent, in.Expected) && processValid(r.Executor, in.Expected)
}

func terminalMatches(r *Receipt, in Input) bool {
	return receiptMatches(r, PairTerminalReceipt, in.Expected, in.NewPair) &&
		r.Agent == in.Observed.Agent && r.Executor == in.Observed.Executor &&
		processValid(r.Agent, in.Expected) && processValid(r.Executor, in.Expected)
}
