package registry

import (
	"context"
	"os"
	"testing"
)

func TestIUWS402ProductReadSQLite(t *testing.T) {
	f, port, preflight, closure, _ := iuWS4OpenSQLite(t)
	q, err := NewProductReadQuery(preflight)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(f.fixture.path)
	if err != nil {
		t.Fatal(err)
	}
	request := iuWS4Encoded(t, f.request)
	if got := q.Query(context.Background(), ProductReadModeV3, Call{}, request); got.Status != PreflightRejected || closure.calls != 0 {
		t.Fatalf("invalid call accessed SQLite completion: %+v", got)
	}
	if got := q.Query(context.Background(), ProductReadModeV3, readTestCall(), request); got.Status != PreflightEligible || closure.calls != 1 || got.AuthorizesMutation() || got.ReusableForCommit() {
		t.Fatalf("qualified synthetic SQLite read did not stay read-only: %+v", got)
	}
	if err := port.Close(); err != nil {
		t.Fatal(err)
	}
	if got := q.Query(context.Background(), ProductReadModeV3, readTestCall(), request); got.Status == PreflightEligible {
		t.Fatalf("closed read owner produced positive observation: %+v", got)
	}
	after, err := os.ReadFile(f.fixture.path)
	if err != nil || string(after) != string(before) {
		t.Fatal("read-only candidate changed fixture DB")
	}
}
