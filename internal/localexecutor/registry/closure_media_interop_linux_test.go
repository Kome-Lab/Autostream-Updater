//go:build linux && iu_crossrepo

package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	lifecycle "github.com/Kome-Lab/Autostream-Contracts/v3lifecycle"
)

// Test-only transport: each contract field is the original shared DTO. There is
// no copied lifecycle schema, production provider, authority or seal constructor.
type iuWS4MediaSnapshot struct {
	Profile             lifecycle.ComparisonProfile
	Membership          lifecycle.Record
	Admission           lifecycle.Record
	Completion          lifecycle.Record
	CurrentVector       lifecycle.RevisionVector
	Boundaries          lifecycle.ObservationSet
	Result              lifecycle.Result
	ProductionQualified *bool
}

type iuWS4MediaState struct {
	Posts, Inspections, RawLines int64
	QueuePending                 int
	ProductionQualified          *bool
}

type iuWS4MediaInputs struct {
	ClosureProfile lifecycle.ComparisonProfile
	Membership     lifecycle.Record
	Admission      lifecycle.Record
	ClosureVector  lifecycle.RevisionVector
	Namespace      lifecycle.Namespace
	OwnerProducer  lifecycle.ProducerRef
}

type iuWS4MediaProcess struct {
	ctx      context.Context
	client   *http.Client
	endpoint string
	inputs   iuWS4MediaInputs
}

func iuWS4StartMediaProcess(t *testing.T) *iuWS4MediaProcess {
	t.Helper()
	binary, source := os.Getenv("IU_WS3_ER_BINARY"), os.Getenv("IU_WS3_ER_SOURCE")
	if !filepath.IsAbs(binary) || !filepath.IsAbs(source) {
		t.Fatal("explicit fixed-source Encoder test binary required")
	}
	data, err := os.ReadFile(filepath.Join(source, "internal/lifecycleparticipant/testdata/owner.json"))
	var inputs iuWS4MediaInputs
	if err != nil || json.Unmarshal(data, &inputs) != nil ||
		lifecycle.ValidateRecord(inputs.Membership, inputs.ClosureProfile).Kind != lifecycle.StructurallyCoherent ||
		lifecycle.ValidateRecord(inputs.Admission, inputs.ClosureProfile).Kind != lifecycle.StructurallyCoherent ||
		lifecycle.ValidateVector(inputs.ClosureVector, inputs.ClosureProfile).Kind != lifecycle.StructurallyCoherent {
		t.Fatal("independent fixed shared input fixture unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	dir := t.TempDir()
	command := exec.CommandContext(ctx, binary, "-test.run=^TestIUWS3CrossRepositoryEncoderProcess$", "-test.v")
	command.Dir = source
	// Only isolated fixture configuration is passed to this independent process.
	command.Env = []string{"IU_WS3_FIXTURE_DIR=" + dir, "IU_WS3_ER_SOURCE=" + source}
	var logs bytes.Buffer
	command.Stdout, command.Stderr = &logs, &logs
	if err := command.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- command.Wait() }()
	process := &iuWS4MediaProcess{ctx: ctx, client: &http.Client{Timeout: 5 * time.Second}, inputs: inputs}
	t.Cleanup(func() {
		if process.endpoint != "" {
			request, _ := http.NewRequest(http.MethodPost, process.endpoint+"/fixture/finish", nil)
			response, err := process.client.Do(request)
			if err == nil {
				_ = response.Body.Close()
			}
		}
		select {
		case err := <-exited:
			if err != nil {
				t.Errorf("isolated Encoder process failed: %v; %s", err, logs.String())
			}
		case <-time.After(10 * time.Second):
			cancel()
			t.Error("isolated Encoder process did not exit")
		}
		cancel()
	})
	for process.endpoint == "" {
		data, err := os.ReadFile(filepath.Join(dir, "server.url"))
		if err == nil && len(data) != 0 {
			endpoint, parseErr := url.Parse(string(data))
			if parseErr != nil || endpoint.Scheme != "http" || endpoint.User != nil || endpoint.RawQuery != "" {
				t.Fatal("invalid isolated fixture endpoint")
			}
			ip := net.ParseIP(endpoint.Hostname())
			if ip == nil || !ip.IsLoopback() {
				t.Fatal("fixture endpoint must be loopback")
			}
			process.endpoint = endpoint.String()
			break
		}
		select {
		case err := <-exited:
			// Keep the terminal result available for the cleanup's single owner.
			exited <- err
			t.Fatalf("Encoder fixture exited before readiness: %v; %s", err, logs.String())
		case <-ctx.Done():
			t.Fatal("Encoder fixture readiness unavailable")
		case <-time.After(20 * time.Millisecond):
		}
	}
	return process
}

func (process *iuWS4MediaProcess) post(t *testing.T, path string) {
	t.Helper()
	request, err := http.NewRequestWithContext(process.ctx, http.MethodPost, process.endpoint+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := process.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		t.Fatalf("isolated fixture action %s refused with HTTP %d", path, response.StatusCode)
	}
}

func (process *iuWS4MediaProcess) read(t *testing.T, path string, out any) {
	t.Helper()
	request, err := http.NewRequestWithContext(process.ctx, http.MethodGet, process.endpoint+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := process.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("isolated fixture observation refused with HTTP %d", response.StatusCode)
	}
	const maxBytes = 1 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	if err != nil || len(data) > maxBytes {
		t.Fatal("bounded shared fixture observation unavailable")
	}
	if err = json.Unmarshal(data, out); err != nil {
		t.Fatal(err)
	}
}

func iuWS4CheckActualMedia(t *testing.T, inputs iuWS4MediaInputs, media iuWS4MediaSnapshot, change func(*ClosureObservation), expected PreflightStatus) {
	t.Helper()
	f := sqlitePreflightNew(t)
	correlation := media.Admission.Header.Correlation
	f.request.Command.Scope.Realm = ID(media.Membership.Header.DomainRef.Realm)
	f.request.Command.Scope.Host = ID(inputs.OwnerProducer.HostID)
	f.request.Command.Scope.Resource = "media-preflight"
	f.request.Command.Execution = Execution{
		RequestID: ID(correlation.RequestID), OperationID: ID(correlation.OperationID),
		AttemptID: ID(correlation.AttemptID), StepID: ID(correlation.StepID), ExecutionKey: ID(correlation.ExecutionKey),
	}
	sqlitePreflightRebind(t, &f.request)
	// Add one new scope only in this test's temporary registry. The existing
	// fixture history stays intact in its original unrelated scope.
	sqliteTestResource(t, f.fixture.writer, f.request.Command.Scope, Known, &f.request.Command.Expected, f.fixture.snapshot.Evidence)
	f.continuity.baseline = f.request.Command.Expected
	port, _ := f.open(t)
	observation := ClosureObservation{
		Knowledge: Known, Membership: media.Membership, Admission: media.Admission,
		Completion: media.Completion, CurrentVector: media.CurrentVector, Boundaries: media.Boundaries,
		// A producer's CompletionSnapshot is not a CC05 seal. Leave it absent.
	}
	closure := &iuWS4ClosurePort{observation: observation, attestations: f.attestations, change: change}
	verifier := &iuWS4ClosureVerifier{attestations: f.attestations}
	checker, err := NewClosureConditionalCommitPreflight(port, f.authorizer, f.verifier, f.guard, ClosurePreflightConfig{
		Version: ClosurePreflightVersion, Scope: f.request.Command.Scope,
		Profile: inputs.ClosureProfile, Membership: inputs.Membership, Admission: media.Admission,
		ExpectedVector: inputs.ClosureVector, ReadPort: closure, Verifier: verifier,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := checker.CheckEncoded(context.Background(), readTestCall(), iuWS4Encoded(t, f.request))
	if err != nil || result.Status != expected || closure.calls != 1 || verifier.calls != 1 {
		t.Fatalf("actual media/SQLite boundary = %s (%s), %v; want %s", result.Status, result.Reason, err, expected)
	}
	if result.AuthorizesMutation() || result.ReusableForCommit() || port.owner.writerConfigured || port.owner.writePool != nil {
		t.Fatal("media observation created mutation/commit/writer authority")
	}
}

func iuWS4AssertActualMedia(t *testing.T, inputs iuWS4MediaInputs, media iuWS4MediaSnapshot, kind lifecycle.ResultKind, terminal bool) {
	t.Helper()
	if media.ProductionQualified == nil || *media.ProductionQualified || media.Result.ProductionQualified() || media.Result.AuthorizesMutation() {
		t.Fatal("missing synthetic qualification boundary or issued production authority")
	}
	if media.Result.Kind != kind || lifecycle.ValidateRecord(media.Completion, media.Profile).Kind != kind {
		t.Fatalf("media completion result must remain literal %s, got %s", kind, media.Result.Kind)
	}
	if media.Profile.Ref.ProfileID != lifecycle.ClosureAssess ||
		media.Completion.Header.ContractRef.ModuleCommitRef != ClosureContractsCommit ||
		media.Admission.Admission == nil || media.Membership.Membership == nil || media.Completion.Completion == nil {
		t.Fatal("shared frozen profile/module/payload missing")
	}
	// These comparison inputs are read independently from fixed owner.json,
	// never manufactured from the candidate's completion/result output.
	if !reflect.DeepEqual(media.Profile, inputs.ClosureProfile) ||
		lifecycle.CompareImmutable(inputs.Membership, media.Membership, inputs.ClosureProfile).Kind != lifecycle.StructurallyCoherent ||
		lifecycle.CompareVectors(inputs.ClosureVector, media.CurrentVector, inputs.ClosureProfile).Kind != lifecycle.StructurallyCoherent ||
		!reflect.DeepEqual(media.Admission.Header.DomainRef, inputs.Admission.Header.DomainRef) ||
		media.Admission.Header.Correlation != inputs.Admission.Header.Correlation ||
		!reflect.DeepEqual(media.Admission.Admission.ReservationRefs, inputs.Admission.Admission.ReservationRefs) ||
		media.Admission.Admission.MembershipSnapshot != inputs.Admission.Admission.MembershipSnapshot ||
		media.Admission.Admission.AdmissionEpoch != inputs.Admission.Admission.AdmissionEpoch ||
		media.Admission.Admission.TerminalPolicyRef != inputs.Admission.Admission.TerminalPolicyRef ||
		media.Admission.Header.RecordKey == inputs.Admission.Header.RecordKey {
		t.Fatal("actual cut output changed frozen inputs or reused the immutable original admission ID")
	}
	completion, admission := media.Completion.Completion, media.Admission.Admission
	if len(admission.Cut) != 1 || len(completion.Partitions) != 1 || len(completion.Effects) != 0 {
		t.Fatal("expected one provider-free actual audio writer partition")
	}
	part := completion.Partitions[0]
	if part.Namespace != inputs.Namespace || !closureNamespaceMember(part.Namespace, *media.Membership.Membership) ||
		!reflect.DeepEqual(part.CutFrontier, admission.Cut[0]) ||
		media.Completion.Header.Correlation != media.Admission.Header.Correlation ||
		!reflect.DeepEqual(media.Completion.Header.DomainRef, media.Membership.Header.DomainRef) {
		t.Fatal("actual producer membership, cut, domain or attempt binding changed")
	}
	// One actual raw action and its registered queue child are accepted before
	// the cut. These literal expectations come from G0 lineage semantics.
	for _, frontier := range []lifecycle.Frontier{part.CutFrontier, part.FinalAcceptedFrontier} {
		if frontier.Kind != "THROUGH" || frontier.LastSequence == nil || *frontier.LastSequence != 2 {
			t.Fatal("actual raw/queue cut or final accepted frontier was lost")
		}
	}
	if media.Boundaries.Gate != lifecycle.Held {
		t.Fatal("producer released HELD while exporting a non-authority snapshot")
	}
	if terminal {
		if part.TerminalFrontier.Kind != "THROUGH" || part.TerminalFrontier.LastSequence == nil || *part.TerminalFrontier.LastSequence != 2 ||
			len(part.Holes) != 0 || len(media.Boundaries.RemainingObligations) != 0 ||
			lifecycle.ValidateObservationSet(media.Boundaries, media.Profile).Kind != lifecycle.PendingObligation {
			t.Fatal("terminal local facts erased HELD or retained incomplete frontier")
		}
	} else {
		if part.TerminalFrontier.Kind != "EMPTY" || len(part.Holes) != 1 || part.Holes[0].First != 1 || part.Holes[0].Last != 2 ||
			len(media.Boundaries.RemainingObligations) == 0 {
			t.Fatal("pending raw/queue lineage was treated as complete")
		}
	}
	queueDuty := false
	for _, obligation := range completion.PhysicalObligations {
		if obligation.Kind != lifecycle.QueueObligation {
			continue
		}
		queueDuty = true
		if terminal && (obligation.Knowledge != lifecycle.Known || obligation.Terminal.State != lifecycle.Observed) ||
			!terminal && (obligation.Knowledge != lifecycle.KnowledgeUnknown || obligation.Terminal.State != lifecycle.Unavailable) {
			t.Fatal("queue physical release knowledge was changed")
		}
	}
	if !queueDuty {
		t.Fatal("actual queue physical duty disappeared")
	}
}

// The producer runs in another OS process and owns the actual temp archive,
// queue and callback. This consumer uses its shared output through the existing
// strict decoder and actual temporary SQLite preflight. No CC05 is fabricated.
func TestIUWS4MediaCompletionCrossRepository(t *testing.T) {
	process := iuWS4StartMediaProcess(t)
	process.post(t, "/fixture/closure/feed")
	process.post(t, "/fixture/closure/close")
	var pending iuWS4MediaSnapshot
	process.read(t, "/fixture/closure/completion", &pending)
	t.Run("actual_pending_media_reaches_sqlite_preflight", func(t *testing.T) {
		iuWS4AssertActualMedia(t, process.inputs, pending, lifecycle.Unknown, false)
		iuWS4CheckActualMedia(t, process.inputs, pending, nil, PreflightUnknown)
	})
	t.Run("empty_queue_retains_physical_liability", func(t *testing.T) {
		process.post(t, "/fixture/closure/dequeue")
		var state iuWS4MediaState
		process.read(t, "/fixture/state", &state)
		if state.ProductionQualified == nil || *state.ProductionQualified || state.RawLines != 1 || state.QueuePending != 0 {
			t.Fatalf("actual queue was not empty with one raw append: %+v", state)
		}
		var empty iuWS4MediaSnapshot
		process.read(t, "/fixture/closure/completion", &empty)
		iuWS4AssertActualMedia(t, process.inputs, empty, lifecycle.Unknown, false)
		iuWS4CheckActualMedia(t, process.inputs, empty, nil, PreflightUnknown)
	})
	t.Run("completed_media_is_not_a_seal", func(t *testing.T) {
		process.post(t, "/fixture/closure/terminal")
		var completed iuWS4MediaSnapshot
		process.read(t, "/fixture/closure/completion", &completed)
		iuWS4AssertActualMedia(t, process.inputs, completed, lifecycle.StructurallyCoherent, true)
		iuWS4CheckActualMedia(t, process.inputs, completed, nil, PreflightRejected)
	})
	t.Run("missing_actual_media_member_refused", func(t *testing.T) {
		iuWS4CheckActualMedia(t, process.inputs, pending, func(observation *ClosureObservation) {
			members := observation.Membership.Membership.Members
			resource := observation.Admission.Admission.Cut[0].Namespace.Resource
			remaining := []lifecycle.Member{}
			for _, member := range members {
				if member.Resource != resource {
					remaining = append(remaining, member)
				}
			}
			if len(remaining) == len(members) {
				t.Fatal("actual sequenced writer member was absent")
			}
			observation.Membership.Membership.Members = remaining
		}, PreflightRejected)
	})
}
