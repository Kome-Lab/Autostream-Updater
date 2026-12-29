// Package v3_self_update evaluates supplied, independently qualified pair
// observations. It does not obtain authority, issue receipts, or execute updates.
package v3_self_update

import (
	"encoding/hex"
	"strings"
)

type Artifact struct {
	Digest, Commit, Version      string
	Protocol, Mutation, Recovery string
}

type PairDescriptor struct {
	ManifestDigest, ReleaseID string
	Agent, Executor           Artifact
}

type Binding struct {
	HostID, BootID, OwnerID, OperationID, AttemptID   string
	Generation, Fence, PolicyRevision, RecordRevision uint64
	OwnerEpoch, MembershipRevision                    uint64
	CutID, ManifestDigest                             string
}

type ProcessObservation struct {
	Running                     bool
	PID                         uint64
	Incarnation, HostID, BootID string
	Generation                  uint64
	Loaded                      Artifact
}

type Proof struct {
	Reference string
	Binding   Binding
	Qualified bool
}

type DescriptorProof struct {
	Proof Proof
	Pair  PairDescriptor
}

type ProcessEvidence struct {
	Proof   Proof
	Process ProcessObservation
}

type PairObservation struct {
	Agent, Executor ProcessObservation
	// Independently qualified observations of the actual loaded pair.
	Heartbeat, Probe ProcessEvidence
}

type Phase uint8

const (
	BeforeEffect Phase = iota + 1
	EffectMayHaveOccurred
	TerminalObservation
)

type Input struct {
	Expected, Current            Binding
	OldPair, NewPair             PairDescriptor
	Observed                     PairObservation
	Phase                        Phase
	AuthorityAvailable           bool
	CurrentAuthority, FinalFence *Proof
	OldManifest, NewManifest     *DescriptorProof
	// A non-nil watchdog must hold the same current binding; never authorize it.
	Watchdog                                           *Binding
	PreRecord, TerminalReceipt, OldPairReceipt         *Receipt
	EffectOutcomeUnknown, TerminalACKLost, OldSlotOnly bool
}

func validHex(s string, n int) bool {
	if len(s) != n || strings.ToLower(s) != s || strings.Trim(s, "0") == "" {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func proofMatches(p *Proof, b Binding) bool {
	return p != nil && p.Reference != "" && p.Qualified && p.Binding == b && bindingValid(p.Binding)
}

func descriptorProofMatches(p *DescriptorProof, b Binding, d PairDescriptor) bool {
	return p != nil && proofMatches(&p.Proof, b) && p.Pair == d
}

func distinctReferences(refs ...string) bool {
	seen := make(map[string]struct{}, len(refs))
	for _, ref := range refs {
		if ref == "" {
			return false
		}
		if _, exists := seen[ref]; exists {
			return false
		}
		seen[ref] = struct{}{}
	}
	return true
}

func processEvidenceMatches(e ProcessEvidence, p ProcessObservation, b Binding) bool {
	return proofMatches(&e.Proof, b) && e.Process == p
}

func artifactValid(a Artifact) bool {
	return validHex(a.Digest, 64) && validHex(a.Commit, 40) &&
		a.Version != "" && a.Protocol != "" && a.Mutation != "" && a.Recovery != ""
}

func pairValid(p PairDescriptor) bool {
	return validHex(p.ManifestDigest, 64) && p.ReleaseID != "" &&
		artifactValid(p.Agent) && artifactValid(p.Executor) &&
		p.Agent.Protocol == p.Executor.Protocol &&
		p.Agent.Mutation == p.Executor.Mutation &&
		p.Agent.Recovery == p.Executor.Recovery
}

func bindingValid(b Binding) bool {
	return b.HostID != "" && b.BootID != "" && b.OwnerID != "" &&
		b.OperationID != "" && b.AttemptID != "" && b.Generation != 0 &&
		b.Fence != 0 && b.PolicyRevision != 0 && b.RecordRevision != 0 &&
		b.OwnerEpoch != 0 && b.MembershipRevision != 0 &&
		b.CutID != "" && validHex(b.ManifestDigest, 64)
}

func processValid(p ProcessObservation, b Binding) bool {
	return p.Running && p.PID != 0 && p.Incarnation != "" &&
		p.HostID == b.HostID && p.BootID == b.BootID &&
		p.Generation == b.Generation && artifactValid(p.Loaded)
}
