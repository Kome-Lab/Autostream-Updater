// Package releasequalification evaluates non-authority release/return metadata.
// It neither selects a recovery/storage model nor verifies real qualifications.
package releasequalification

import (
	"encoding/json"

	lifecycle "github.com/Kome-Lab/Autostream-Contracts/v3lifecycle"
)

const Profile = "IU-WS6-01/RELEASE-RETURN/1"
const ContractsCommit = "d32ea3514b1c1010391caae0348b0ff9e751f447"

type Status string

const (
	StructurallyCoherent Status = "StructurallyCoherent"
	NeedsEvidence        Status = "NeedsEvidence"
	NeedsDecision        Status = "NeedsDecision"
	Contradiction        Status = "Contradiction"
)

// Tuple contains opaque, non-secret references, not an image URL or config body.
type Tuple struct {
	ArtifactRef     lifecycle.ID `json:"artifact_ref"`
	ConfigRef       lifecycle.ID `json:"config_ref"`
	SchemaRef       lifecycle.ID `json:"schema_ref"`
	SourceCommitRef lifecycle.ID `json:"source_commit_ref"`
}

// Evidence is a claim to be structurally correlated. Real authenticity,
// durability, freshness, native-v2 function and operational acceptance remain
// separate qualifications. A passed boolean cannot represent this structure.
type Evidence struct {
	Kind          string                            `json:"kind"`
	Result        lifecycle.Fact[lifecycle.Outcome] `json:"result"`
	Reference     lifecycle.ID                      `json:"reference"`
	Tuple         Tuple                             `json:"tuple"`
	CaptureRef    lifecycle.ID                      `json:"capture_ref"`
	MembershipRef lifecycle.ID                      `json:"membership_ref"`
	Vector        lifecycle.RevisionVector          `json:"vector"`
}

// Descriptor embeds the frozen shared types unchanged. CaptureVector is a
// historical acquisition frame; CurrentVector is independently supplied current
// owner data. Equality cannot detect a simultaneous restore of all those roots.
type Descriptor struct {
	CandidateRevision            lifecycle.ID                `json:"candidate_revision"`
	Profile                      string                      `json:"profile"`
	ContractsCommit              string                      `json:"contracts_commit"`
	ComparisonProfile            lifecycle.ComparisonProfile `json:"comparison_profile"`
	Membership                   lifecycle.Record            `json:"membership"`
	CurrentMembership            lifecycle.Record            `json:"current_membership"`
	CaptureMembership            lifecycle.Record            `json:"capture_membership"`
	ExpectedVector               lifecycle.RevisionVector    `json:"expected_vector"`
	CurrentVector                lifecycle.RevisionVector    `json:"current_vector"`
	CaptureVector                lifecycle.RevisionVector    `json:"capture_vector"`
	ExpectedTuple                Tuple                       `json:"expected_tuple"`
	ObservedTuple                Tuple                       `json:"observed_tuple"`
	OriginalTuple                Tuple                       `json:"original_tuple"`
	CapturedOriginalTuple        Tuple                       `json:"captured_original_tuple"`
	OriginalRef                  lifecycle.ID                `json:"original_ref"`
	CaptureRef                   lifecycle.ID                `json:"capture_ref"`
	RequestedReturnScenario      string                      `json:"requested_return_scenario"`
	FirstNewBusinessEffectMarker lifecycle.OptionalRef       `json:"first_new_business_effect_marker"`
	NewBusinessData              lifecycle.OptionalRef       `json:"new_business_data"`
	ProviderResults              lifecycle.ObservationSet    `json:"provider_results"`
	Evidence                     []Evidence                  `json:"evidence"`
	PendingDecisions             []lifecycle.ID              `json:"pending_decisions"`
}

type Result struct {
	Status         Status           `json:"status"`
	ReturnScenario string           `json:"return_scenario"`
	ContractResult lifecycle.Result `json:"contract_result"`
	Reasons        []string         `json:"reasons"`
}

func (Result) AuthorizesMutation() bool  { return false }
func (Result) ReusableForCommit() bool   { return false }
func (Result) ProductionQualified() bool { return false }

// Computed false fields cannot become authority through caller-mutable DTOs.
func (r Result) MarshalJSON() ([]byte, error) {
	type body Result
	return json.Marshal(struct {
		body
		Profile                      string `json:"profile"`
		ContractsCommit              string `json:"contracts_commit"`
		AuthorizesMutation           bool   `json:"authorizes_mutation"`
		ReusableForCommit            bool   `json:"reusable_for_commit"`
		ProductionQualified          bool   `json:"production_qualified"`
		CommonRestoreFreshnessProven bool   `json:"common_restore_freshness_proven"`
	}{body: body(r), Profile: Profile, ContractsCommit: ContractsCommit})
}
