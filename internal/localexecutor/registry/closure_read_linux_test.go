package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	lifecycle "github.com/Kome-Lab/Autostream-Contracts/v3lifecycle"
)

// These roots run against an actual temporary SQLite owner on Linux. Native
// Windows execution is not claimed: the existing trusted path profile excludes
// drive-colon/backslash locations. No path validation is weakened for fixtures.
func iuWS4OpenSQLite(t *testing.T) (*sqlitePreflightFixture, *SQLiteReadPort, *ConditionalCommitPreflight, *iuWS4ClosurePort, *iuWS4ClosureVerifier) {
	t.Helper()
	f := sqlitePreflightNew(t)
	port, _ := f.open(t)
	config, _ := iuWS4Fixture(f.request)
	closure := config.ReadPort.(*iuWS4ClosurePort)
	closure.attestations = f.attestations
	verifier := &iuWS4ClosureVerifier{attestations: f.attestations}
	config.Verifier = verifier
	checker, err := NewClosureConditionalCommitPreflight(port, f.authorizer, f.verifier, f.guard, config)
	if err != nil {
		t.Fatal(err)
	}
	return f, port, checker, closure, verifier
}

func iuWS4Encoded(t *testing.T, request Request) []byte {
	t.Helper()
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func iuWS4AssertBorrow(t *testing.T, port *SQLiteReadPort) {
	t.Helper()
	port.owner.gate.Lock()
	defer port.owner.gate.Unlock()
	if port.owner.readOperations != 1 || port.owner.readConnections != 0 || port.owner.readTransactions != 0 || port.owner.headerReleased || port.owner.leaseReleased {
		t.Fatal("closure callback escaped the outer read borrow or held an SQL connection/transaction")
	}
}

func TestIUWS4ClosureSQLiteCaller(t *testing.T) {
	f, port, checker, closure, verifier := iuWS4OpenSQLite(t)
	before, err := os.ReadFile(f.fixture.path)
	if err != nil {
		t.Fatal(err)
	}
	closure.onObserve = func(_ context.Context, request Request, frame BackendReadFrame) error {
		iuWS4AssertBorrow(t, port)
		if request != f.request || sqliteValidateFrame(frame) != nil {
			t.Fatal("canonical immutable request/SQLite frame did not reach closure collaborator")
		}
		return nil
	}
	result, err := checker.CheckEncoded(context.Background(), readTestCall(), iuWS4Encoded(t, f.request))
	if err != nil || result.Status != PreflightEligible || result.Reason != "closure_conditions_observed" {
		t.Fatalf("CheckEncoded did not observe closure: %+v, %v", result, err)
	}
	if closure.calls != 1 || verifier.calls != 1 || result.AuthorizesMutation() || result.ReusableForCommit() ||
		port.owner.writerConfigured || port.owner.writePool != nil {
		t.Fatal("closure was bypassed, became authority or installed a writer")
	}
	after, err := os.ReadFile(f.fixture.path)
	if err != nil || sha256.Sum256(before) != sha256.Sum256(after) {
		t.Fatal("read assessment changed registry DB bytes")
	}
	beforeCalls := closure.calls
	if result, err := checker.CheckEncoded(context.Background(), readTestCall(), []byte(`{"Closure":{"Status":"ELIGIBLE"}}`)); err == nil || result.Status == PreflightEligible || closure.calls != beforeCalls {
		t.Fatal("new lifecycle fields bypassed the old immutable decoder")
	}
	legacy, err := NewConditionalCommitPreflight(port, f.authorizer, f.verifier, f.guard)
	if err != nil {
		t.Fatal(err)
	}
	legacyResult, err := legacy.CheckEncoded(context.Background(), readTestCall(), iuWS4Encoded(t, f.request))
	if err != nil || legacyResult.Status != PreflightEligible || legacyResult.Reason != "conditions_observed" || closure.calls != beforeCalls {
		t.Fatal("legacy constructor acquired implicit lifecycle/profile behavior")
	}
}

func TestIUWS4ClosureSQLiteBoundaries(t *testing.T) {
	for _, test := range iuWS4ClosureCases() {
		t.Run(test.name, func(t *testing.T) {
			f, _, checker, closure, _ := iuWS4OpenSQLite(t)
			closure.change = test.change
			result, err := checker.CheckEncoded(context.Background(), readTestCall(), iuWS4Encoded(t, f.request))
			if err != nil || result.Status != test.want {
				t.Fatalf("got %s (%s), error %v; want %s", result.Status, result.Reason, err, test.want)
			}
			if closure.calls != 1 || result.AuthorizesMutation() || result.ReusableForCommit() {
				t.Fatal("closure boundary was bypassed or issued authority")
			}
		})
	}
	for _, test := range []struct {
		name   string
		change func(*ClosureObservation)
	}{
		{"proof-missing", func(o *ClosureObservation) { o.Proof = "" }},
		{"frame-mismatch", func(o *ClosureObservation) { o.Frame.SnapshotID = "other-snapshot" }},
		{"tampered-complete-payload", func(o *ClosureObservation) { o.CurrentVector = nil }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, _, checker, closure, _ := iuWS4OpenSQLite(t)
			closure.afterAttest = test.change
			result, err := checker.CheckEncoded(context.Background(), readTestCall(), iuWS4Encoded(t, f.request))
			if err != nil || result.Status != PreflightUnknown {
				t.Fatalf("unverified payload became %s (%s), %v", result.Status, result.Reason, err)
			}
		})
	}
}

func TestIUWS4ClosureCancelCloseBorrow(t *testing.T) {
	for _, cancellation := range []bool{false, true} {
		name := "close"
		if cancellation {
			name = "cancel"
		}
		t.Run(name, func(t *testing.T) {
			f, port, checker, closure, _ := iuWS4OpenSQLite(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			entered, release := make(chan struct{}), make(chan struct{})
			closure.onObserve = func(ctx context.Context, _ Request, _ BackendReadFrame) error {
				iuWS4AssertBorrow(t, port)
				close(entered)
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-release:
					return nil
				}
			}
			type outcome struct {
				result PreflightResult
				err    error
			}
			finished := make(chan outcome, 1)
			go func() {
				result, err := checker.CheckEncoded(ctx, readTestCall(), iuWS4Encoded(t, f.request))
				finished <- outcome{result, err}
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("closure callback did not enter")
			}
			var closed chan error
			if cancellation {
				cancel()
			} else {
				closed = make(chan error, 1)
				go func() { closed <- port.Close() }()
				select {
				case <-port.owner.closingStarted:
				case <-time.After(5 * time.Second):
					t.Fatal("Close did not begin")
				}
				select {
				case <-closed:
					t.Fatal("Close passed a live closure read borrow")
				default:
				}
				close(release)
			}
			select {
			case got := <-finished:
				if got.result.Status != PreflightUnknown || got.result.AuthorizesMutation() || got.result.ReusableForCommit() || cancellation && !errors.Is(got.err, context.Canceled) {
					t.Fatalf("cancel/Close produced stale success: %+v, %v", got.result, got.err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("read borrow did not release")
			}
			if closed != nil {
				select {
				case err := <-closed:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("Close did not finish after borrow release")
				}
			}
		})
	}
}

func TestIUWS4ClosurePartialRestore(t *testing.T) {
	f, _, checker, closure, _ := iuWS4OpenSQLite(t)
	closure.onObserve = func(ctx context.Context, _ Request, frame BackendReadFrame) error {
		// Synthetic fault injection into this test's temporary registry only.
		// Read SQL has ended; an unrelated actor restores a different local frame.
		db, err := sql.Open("sqlite", f.fixture.path)
		if err != nil {
			return err
		}
		defer db.Close()
		frame.SnapshotID = "restored-old-local-snapshot"
		args := append([]any{sqliteTestJSON(t, frame)}, sqliteScopeArgs(f.request.Command.Scope)...)
		_, err = db.ExecContext(ctx, "UPDATE resources SET backend_frame_json=? WHERE realm=? AND host=? AND resource=? AND backend=?", args...)
		return err
	}
	result, err := checker.CheckEncoded(context.Background(), readTestCall(), iuWS4Encoded(t, f.request))
	if err != nil || result.Status != PreflightUnknown || result.Reason != "observation_changed" || result.AuthorizesMutation() || result.ReusableForCommit() {
		t.Fatalf("partial restore disappeared: %+v, %v", result, err)
	}
}

func TestIUWS4ClosureProcessCoverage(t *testing.T) {
	if os.Getenv("AUTOSTREAM_WS4_TEST_CHILD") == "1" {
		var membership lifecycle.Record
		if json.NewDecoder(os.Stdin).Decode(&membership) != nil || membership.Membership == nil || len(membership.Membership.Members) < 2 {
			os.Exit(2)
		}
		membership.Membership.Members = membership.Membership.Members[:len(membership.Membership.Members)-1]
		if json.NewEncoder(os.Stdout).Encode(membership) != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
	f, _, checker, closure, _ := iuWS4OpenSQLite(t)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	input, err := json.Marshal(closure.observation.Membership)
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(executable, "-test.run=^TestIUWS4ClosureProcessCoverage$")
	command.Env = []string{"AUTOSTREAM_WS4_TEST_CHILD=1"}
	command.Stdin = bytes.NewReader(input)
	output, err := command.Output()
	if err != nil || command.ProcessState.Pid() == os.Getpid() {
		t.Fatal("independent synthetic process did not run")
	}
	var missing lifecycle.Record
	if err := json.Unmarshal(output, &missing); err != nil {
		t.Fatal(err)
	}
	closure.change = func(o *ClosureObservation) { o.Membership = missing }
	result, err := checker.CheckEncoded(context.Background(), readTestCall(), iuWS4Encoded(t, f.request))
	if err != nil || result.Status == PreflightEligible || result.AuthorizesMutation() || result.ReusableForCommit() {
		t.Fatalf("other-process coverage loss became success: %+v, %v", result, err)
	}
}
