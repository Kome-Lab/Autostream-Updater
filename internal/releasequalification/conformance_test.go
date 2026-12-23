package releasequalification

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

type vectorFile struct {
	Profile             string          `json:"profile"`
	ContractsCommit     string          `json:"contracts_commit"`
	TestOnly            bool            `json:"test_only"`
	ProductionQualified bool            `json:"production_qualified"`
	Base                json.RawMessage `json:"base"`
	Cases               []struct {
		ID       string `json:"id"`
		Scenario string `json:"scenario"`
		Changes  []struct {
			Path  []any `json:"path"`
			Value any   `json:"value"`
		} `json:"changes"`
		Expected struct {
			Status         Status  `json:"status"`
			ReturnScenario string  `json:"return_scenario"`
			Reason         *string `json:"reason"`
		} `json:"expected"`
	} `json:"cases"`
}

func conformanceFile(t *testing.T) vectorFile {
	t.Helper()
	data, err := os.ReadFile("testdata/conformance.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if json.Unmarshal(data, &v) != nil || v.Profile != Profile || v.ContractsCommit != ContractsCommit || !v.TestOnly || v.ProductionQualified || len(v.Cases) != 18 {
		t.Fatal("conformance identity/count drifted")
	}
	return v
}

func TestIUWS6Conformance(t *testing.T) {
	v := conformanceFile(t)
	for _, test := range v.Cases {
		t.Run(test.ID, func(t *testing.T) {
			var input any
			if err := json.Unmarshal(v.Base, &input); err != nil {
				t.Fatal(err)
			}
			for _, change := range test.Changes {
				cursor := input
				for _, key := range change.Path[:len(change.Path)-1] {
					switch key := key.(type) {
					case string:
						cursor = cursor.(map[string]any)[key]
					case float64:
						cursor = cursor.([]any)[int(key)]
					default:
						t.Fatal("unknown test mutation")
					}
				}
				switch key := change.Path[len(change.Path)-1].(type) {
				case string:
					cursor.(map[string]any)[key] = change.Value
				case float64:
					cursor.([]any)[int(key)] = change.Value
				default:
					t.Fatal("unknown test target")
				}
			}
			data, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			descriptor, err := Decode(data, 2*1024*1024, 64)
			if err != nil {
				t.Fatal(err)
			}
			before, _ := json.Marshal(descriptor)
			result := Evaluate(descriptor)
			after, _ := json.Marshal(descriptor)
			if !bytes.Equal(before, after) {
				t.Fatal("pure evaluator mutated source facts")
			}
			if result.Status != test.Expected.Status || result.ReturnScenario != test.Expected.ReturnScenario {
				t.Fatalf("%s: got %+v, want %s/%s", test.Scenario, result, test.Expected.Status, test.Expected.ReturnScenario)
			}
			if test.Expected.Reason != nil && !contains(result.Reasons, *test.Expected.Reason) {
				t.Fatalf("missing literal oracle reason %s: %+v", *test.Expected.Reason, result)
			}
			if result.AuthorizesMutation() || result.ReusableForCommit() || result.ProductionQualified() {
				t.Fatal("metadata result became authority")
			}
			var wire map[string]any
			encoded, _ := json.Marshal(result)
			if json.Unmarshal(encoded, &wire) != nil {
				t.Fatal("result did not encode")
			}
			for _, field := range []string{"authorizes_mutation", "reusable_for_commit", "production_qualified", "common_restore_freshness_proven"} {
				if wire[field] != false {
					t.Fatalf("unsafe derived field %s", field)
				}
			}
		})
	}
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

func TestIUWS6StrictDescriptor(t *testing.T) {
	v := conformanceFile(t)
	valid := string(v.Base)
	for _, test := range []struct {
		name, input  string
		bytes, depth int
	}{
		{"compatibility-boolean-only", `{"rollback_compatible":true,"backup_available":true}`, 1024, 32},
		{"raw-payload", strings.TrimSuffix(valid, "}") + `,"raw_payload":"synthetic-only"}`, 2 * 1024 * 1024, 64},
		{"duplicate-key", `{"profile":"one","profile":"two"}`, 1024, 32},
		{"case-duplicate-key", `{"profile":"one","PROFILE":"two"}`, 1024, 32},
		{"trailing-object", valid + `{}`, 2 * 1024 * 1024, 64},
		{"bytes-budget", valid, 10, 64},
		{"depth-budget", valid, 2 * 1024 * 1024, 1},
		{"missing-byte-budget", valid, 0, 64},
		{"missing-depth-budget", valid, 2 * 1024 * 1024, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := Decode([]byte(test.input), test.bytes, test.depth)
			if err == nil {
				t.Fatal("ambiguous, secret/raw or unbounded descriptor accepted")
			}
			if strings.Contains(err.Error(), "synthetic-only") || strings.Contains(err.Error(), "backup_available") {
				t.Fatal("diagnostic reflected input")
			}
		})
	}
}

func TestIUWS6CommonRestoreLimit(t *testing.T) {
	v := conformanceFile(t)
	d, err := Decode(v.Base, 2*1024*1024, 64)
	if err != nil {
		t.Fatal(err)
	}
	r := Evaluate(d)
	if d.CaptureMembership.Header.DomainRef.SnapshotRef == d.CurrentMembership.Header.DomainRef.SnapshotRef || d.CaptureVector[0].Incarnation == d.CurrentVector[0].Incarnation {
		t.Fatal("fixture failed to separate historical capture from current frame")
	}
	if r.Status != StructurallyCoherent {
		t.Fatalf("matching declared fixture not structurally coherent: %+v", r)
	}
	// The same saved descriptor can represent a simultaneous rollback of every
	// comparison root. Neither equality nor a claimed freshness reference proves
	// real freshness: production qualification and execution always stay false.
	encoded, _ := json.Marshal(r)
	var second Result
	if json.Unmarshal(encoded, &second) != nil || !reflect.DeepEqual(second, r) || second.ProductionQualified() || second.AuthorizesMutation() {
		t.Fatal("serialization promoted common-restore claims")
	}
}
