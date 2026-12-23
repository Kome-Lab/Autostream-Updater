package registry

import (
	"context"
	"testing"
)

func TestIUWS402ProductReadClosedByDefault(t *testing.T) {
	if q, err := NewProductReadQuery(nil); q != nil || err == nil {
		t.Fatal("unconfigured product read must not open")
	}
	var absent *ProductReadQuery
	for _, mode := range []string{"", "legacy", ProductReadModeV3} {
		got := absent.Query(context.Background(), mode, Call{}, nil)
		if got.Status != PreflightRejected || got.AuthorizesMutation() || got.ReusableForCommit() {
			t.Fatalf("misclassified unconfigured read: %+v", got)
		}
	}
}

func TestIUWS402ProductReadDoesNotRevealRequest(t *testing.T) {
	q := &ProductReadQuery{preflight: &ConditionalCommitPreflight{}}
	for _, test := range []struct {
		name  string
		mode  string
		input []byte
	}{
		{"wrong_mode", "legacy", []byte("{}")},
		{"malformed_request", ProductReadModeV3, []byte("{")},
		{"no_qualified_context", ProductReadModeV3, []byte("{}")},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := q.Query(context.Background(), test.mode, Call{}, test.input)
			if got.Status != PreflightRejected || got.AuthorizesMutation() || got.ReusableForCommit() {
				t.Fatalf("unexpected status: %+v", got)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := q.Query(ctx, ProductReadModeV3, Call{}, nil); got.Status != PreflightUnknown {
		t.Fatalf("canceled read became a terminal decision: %+v", got)
	}
}
