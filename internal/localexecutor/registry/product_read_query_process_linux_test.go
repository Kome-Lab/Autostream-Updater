package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"testing"
	"time"
)

type ws402ProcessResult struct {
	PID                                         int
	Eligible, Denied, Unknown, Closed, Reopened PreflightStatus
}

// Test-only helper. No credential, database path, capability, request or target
// is accepted from the environment, stdin or command line. The child owns its
// disposable SQLite fixture from initialization through reopen and cleanup.
func TestIUWS402ProductReadIndependentProcess(t *testing.T) {
	const childFlag = "AUTOSTREAM_WS402_PRODUCT_QUERY_FIXTURE_CHILD"
	if os.Getenv(childFlag) == "1" {
		ctx := context.Background()
		f, port, preflight, closure, verifier := iuWS4OpenSQLite(t)
		before := sqliteTestFiles(t, f.fixture.directory)
		request := iuWS4Encoded(t, f.request)
		call := readTestCall()
		expected := f.request.Command.Scope
		// Only this known synthetic identity, exact target and operation bind
		// the fixture. Nothing here composes a product principal.
		preflight.authorizer = ws402FixtureAuthorize(func(_ context.Context, got Call, target QueryTarget) error {
			if !reflect.DeepEqual(got, call) || target.Action != PreflightCommitAction ||
				target.Scope != expected || target.Binding != f.request.Binding ||
				target.Execution == nil || *target.Execution != f.request.Command.Execution {
				return errors.New("synthetic query denied")
			}
			return nil
		})
		q, err := NewProductReadQuery(preflight)
		if err != nil {
			t.Fatal(err)
		}
		result := ws402ProcessResult{PID: os.Getpid()}
		run := func(q *ProductReadQuery) PreflightStatus {
			got := q.Query(ctx, ProductReadModeV3, call, request)
			if got.AuthorizesMutation() || got.ReusableForCommit() {
				t.Fatal("read yielded authority")
			}
			return got.Status
		}
		result.Eligible = run(q)
		beforeDenied := closure.calls
		expected.Resource = "different-approved-fixture-target"
		result.Denied = run(q)
		if closure.calls != beforeDenied {
			t.Fatal("denied target reached completion")
		}
		expected = f.request.Command.Scope
		closure.onObserve = func(context.Context, Request, BackendReadFrame) error {
			return errors.New("synthetic continuity unavailable")
		}
		result.Unknown = run(q)
		closure.onObserve = nil
		if err := port.Close(); err != nil {
			t.Fatal(err)
		}
		result.Closed = run(q)
		reopened, err := OpenSQLiteReadPort(ctx, SQLiteReadConfig{Directory: f.fixture.directory, DatabaseName: RegistryDatabaseName, Continuity: f.continuity})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = reopened.Close() })
		config, _ := iuWS4Fixture(f.request)
		config.ReadPort, config.Verifier = closure, verifier
		p, err := NewClosureConditionalCommitPreflight(reopened, preflight.authorizer, f.verifier, f.guard, config)
		if err != nil {
			t.Fatal(err)
		}
		q, err = NewProductReadQuery(p)
		if err != nil {
			t.Fatal(err)
		}
		result.Reopened = run(q)
		if err := reopened.Close(); err != nil {
			t.Fatal(err)
		}
		after := sqliteTestFiles(t, f.fixture.directory)
		if !reflect.DeepEqual(before, after) {
			t.Fatal("read changed disposable SQLite")
		}
		b, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("WS402_PROCESS_RECEIPT %s", b)
		return
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, executable, "-test.run=^TestIUWS402ProductReadIndependentProcess$", "-test.v", "-test.count=1")
	command.Env = []string{childFlag + "=1"}
	out, err := command.Output()
	if err != nil || command.ProcessState == nil || ctx.Err() != nil {
		t.Fatal("synthetic subprocess failed")
	}
	var receipt ws402ProcessResult
	const label = "WS402_PROCESS_RECEIPT "
	lines := 0
	for _, line := range bytes.Split(out, []byte{10}) {
		if at := bytes.Index(line, []byte(label)); at >= 0 {
			lines++
			if json.Unmarshal(line[at+len(label):], &receipt) != nil {
				t.Fatal("invalid synthetic status receipt")
			}
		}
	}
	if lines != 1 || receipt.PID != command.ProcessState.Pid() || receipt.PID == os.Getpid() ||
		receipt.Eligible != PreflightEligible || receipt.Denied != PreflightRejected ||
		receipt.Unknown != PreflightUnknown || (receipt.Closed != PreflightRejected && receipt.Closed != PreflightUnknown) ||
		receipt.Reopened != PreflightEligible {
		t.Fatal("independent query assertions failed")
	}
}

type ws402FixtureAuthorize func(context.Context, Call, QueryTarget) error

func (a ws402FixtureAuthorize) Authorize(c context.Context, call Call, target QueryTarget) error {
	return a(c, call, target)
}
