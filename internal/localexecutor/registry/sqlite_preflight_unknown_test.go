package registry

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSQLitePreflightExistingExecutionNeverBecomesNewPermission(t *testing.T) {
	t.Run("receipt-absent-not-unstarted", func(t *testing.T) {
		f := sqlitePreflightNew(t)
		sqliteTestInsertExecution(t, f.fixture.writer, f.request, nil)
		_, checker := f.open(t)
		sqlitePreflightCheck(t, checker, f.request, PreflightUnknown)
	})
	for _, unauthenticated := range []bool{false, true} {
		t.Run(fmt.Sprintf("negative-terminal-unverified-%t", unauthenticated), func(t *testing.T) {
			f := sqlitePreflightNew(t)
			receipt := sqlitePreflightReceipt(t, f.request, Negative)
			f.verifier.receipts[receipt.ReceiptID] = receipt
			sqliteTestInsertExecution(t, f.fixture.writer, f.request, &receipt)
			if unauthenticated {
				f.verifier.receiptErr = errors.New("unverified terminal")
			}
			_, checker := f.open(t)
			status := PreflightRejected
			if unauthenticated {
				status = PreflightUnknown
			}
			sqlitePreflightCheck(t, checker, f.request, status)
		})
	}
}

func TestSQLitePreflightOwnerUncertainOrClosing(t *testing.T) {
	t.Run("uncertain", func(t *testing.T) {
		f := sqlitePreflightNew(t)
		port, checker := f.open(t)
		sqliteLifecycleSyntheticCleanup(t, port.owner, port.owner.pool.(*sql.DB), port.owner.header)
		port.owner.markUncertain()
		sqlitePreflightCheck(t, checker, f.request, PreflightUnknown)
		if f.guard.calls != 0 || !sqliteLifecycleLeaseHeld(port.owner) {
			t.Fatal("uncertain owner performed external checks or dropped ownership")
		}
	})
	t.Run("closing", func(t *testing.T) {
		f := sqlitePreflightNew(t)
		port, checker := f.open(t)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		operation, err := port.owner.acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer operation.release()
		done := make(chan error, 1)
		go func() { done <- port.Close() }()
		sqliteLifecycleAwait(t, ctx, port.owner.closingStarted)
		sqlitePreflightCheck(t, checker, f.request, PreflightRejected)
		if f.guard.calls != 0 {
			t.Fatal("closing owner started external verification")
		}
		operation.release()
		if err := sqliteLifecycleCloseResult(t, ctx, done); err != nil {
			t.Fatal(err)
		}
	})
}

func TestSQLitePreflightContextCancellation(t *testing.T) {
	t.Run("before-admission", func(t *testing.T) {
		f := sqlitePreflightNew(t)
		_, checker := f.open(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		result, err := checker.Check(ctx, LookupRequest{Call: readTestCall(), Request: f.request})
		if result.Status != PreflightUnknown || !errors.Is(err, context.Canceled) || f.guard.calls != 0 {
			t.Fatal("pre-canceled Preflight was not rejected before external work")
		}
	})
	t.Run("during-guard", func(t *testing.T) {
		f := sqlitePreflightNew(t)
		port, checker := f.open(t)
		entered := make(chan struct{})
		f.guard.onObserve = func(ctx context.Context) error { close(entered); <-ctx.Done(); return ctx.Err() }
		deadline, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		ctx, cancel := context.WithCancel(deadline)
		defer cancel()
		done := make(chan PreflightResult, 1)
		go func() {
			result, _ := checker.Check(ctx, LookupRequest{Call: readTestCall(), Request: f.request})
			done <- result
		}()
		sqliteLifecycleAwait(t, deadline, entered)
		cancel()
		select {
		case result := <-done:
			if result.Status != PreflightUnknown {
				t.Fatal("canceled observation became eligible")
			}
		case <-deadline.Done():
			t.Fatal("canceled Preflight did not release its borrow")
		}
		d := port.InspectLifecycle()
		sqliteInspectionCount(t, d.ActiveOperations, 0)
		if d.State != LifecycleOpen || port.owner.pool.Stats().InUse != 0 {
			t.Fatal("read cancellation leaked or poisoned resources")
		}
	})
}

func TestSQLitePreflightBorrowBlocksWriterAndDrainsClose(t *testing.T) {
	f := sqlitePreflightNew(t)
	port, checker := f.open(t)
	if err := port.owner.prepareWriterProfile(context.Background()); err != nil {
		t.Fatal(err)
	}
	entered, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(resume) }) }
	defer release()
	f.guard.onObserve = func(context.Context) error { close(entered); <-resume; return nil }
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := make(chan PreflightResult, 1)
	go func() {
		observed, _ := checker.Check(ctx, LookupRequest{Call: readTestCall(), Request: f.request})
		result <- observed
	}()
	sqliteLifecycleAwait(t, ctx, entered)
	d := port.InspectLifecycle()
	sqliteInspectionCount(t, d.Roles.Read.Operations, 1)
	sqliteInspectionCount(t, d.Roles.Read.Transactions, 0)
	if port.owner.pool.Stats().InUse != 0 {
		t.Fatal("external verification retained a SQL transaction")
	}
	if tx, err := port.owner.beginWrite(ctx); tx != nil || err == nil {
		if tx != nil {
			_ = tx.Rollback()
		}
		t.Fatal("Writer bypassed live Preflight observation borrow")
	}
	if port.owner.writePool != nil {
		t.Fatal("Preflight contention opened a Writer pool")
	}
	closed := make(chan error, 1)
	go func() { closed <- port.Close() }()
	sqliteLifecycleAwait(t, ctx, port.owner.closingStarted)
	sqliteLifecycleCheckBlocked(t, closed)
	release()
	select {
	case observed := <-result:
		if observed.Status != PreflightUnknown {
			t.Fatal("Close race preserved obsolete eligibility")
		}
	case <-ctx.Done():
		t.Fatal("Preflight did not settle for Close")
	}
	if err := sqliteLifecycleCloseResult(t, ctx, closed); err != nil {
		t.Fatal(err)
	}
	sqliteInspectionClosed(t, port.InspectLifecycle())
}

func TestSQLitePreflightEligibleCannotBeReused(t *testing.T) {
	f := sqlitePreflightNew(t)
	_, checker := f.open(t)
	previous := sqlitePreflightCheck(t, checker, f.request, PreflightEligible)
	f.guard.change = func(o *PreflightGuardObservation) { o.Current.FenceEpoch = "new-fence" }
	sqlitePreflightCheck(t, checker, f.request, PreflightRejected)
	if previous.Status != PreflightEligible || previous.AuthorizesMutation() || previous.ReusableForCommit() {
		t.Fatal("historical result acquired reusable authority")
	}
	raw, err := json.Marshal(previous)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := checker.CheckEncoded(context.Background(), readTestCall(), raw)
	if err == nil || observed.Status == PreflightEligible {
		t.Fatal("old result was accepted as a new immutable request")
	}
	resultType := reflect.TypeOf(PreflightResult{})
	for i := 0; i < reflect.TypeOf(checker).NumMethod(); i++ {
		method := reflect.TypeOf(checker).Method(i)
		for j := 1; j < method.Type.NumIn(); j++ {
			if method.Type.In(j) == resultType {
				t.Fatal("Preflight API accepts an old result as authority")
			}
		}
	}
}

func TestSQLitePreflightReferenceChangeRequiresNewObservation(t *testing.T) {
	f := sqlitePreflightNew(t)
	port, checker := f.open(t)
	previous := sqlitePreflightCheck(t, checker, f.request, PreflightEligible)
	if err := port.Close(); err != nil {
		t.Fatal(err)
	}
	writer, err := sql.Open("sqlite", f.fixture.path)
	if err != nil {
		t.Fatal(err)
	}
	f.fixture.writer = writer
	sqlitePreflightSetCurrent(t, f.fixture, Reference{Revision: "revision-later", StateVersion: 99})
	newPort, newChecker := f.open(t)
	_ = newPort
	sqlitePreflightCheck(t, newChecker, f.request, PreflightRejected)
	if previous.AuthorizesMutation() || previous.ReusableForCommit() {
		t.Fatal("old eligibility bypassed changed reference")
	}
}

func TestSQLitePreflightAuthenticatesCompletePayloads(t *testing.T) {
	t.Run("guard-tamper", func(t *testing.T) {
		f := sqlitePreflightNew(t)
		f.guard.afterAttest = func(o *PreflightGuardObservation) { o.Current.Policy = "tampered-policy" }
		_, checker := f.open(t)
		sqlitePreflightCheck(t, checker, f.request, PreflightUnknown)
	})
	t.Run("continuity-tamper", func(t *testing.T) {
		f := sqlitePreflightNew(t)
		f.continuity.afterAttest = func(o *PreflightContinuityObservation) { o.HistoryBaseline.Revision = "tampered-baseline" }
		_, checker := f.open(t)
		sqlitePreflightCheck(t, checker, f.request, PreflightUnknown)
	})
	t.Run("historical-receipt-tamper", func(t *testing.T) {
		f := sqlitePreflightNew(t)
		receipt := readCloneReceipt(*f.fixture.snapshot.Backend.Receipt)
		receipt.Proof = "unknown-receipt-proof"
		sqliteTestExec(t, f.fixture.writer, "UPDATE executions SET receipt_json=?", sqliteTestJSON(t, receipt))
		_, checker := f.open(t)
		sqlitePreflightCheck(t, checker, f.request, PreflightUnknown)
	})
}

func TestSQLitePreflightExternalChangeAfterSnapshotIsUnknown(t *testing.T) {
	f := sqlitePreflightNew(t)
	port, checker := f.open(t)
	changed := false
	f.guard.onObserve = func(context.Context) error {
		// Deliberate synthetic Actor outside the Owner boundary; no raw Header
		// FD is opened/closed and no SQL read transaction is alive here.
		writer, err := sql.Open("sqlite", f.fixture.path)
		if err != nil {
			return err
		}
		defer writer.Close()
		reference := Reference{Revision: "external-revision", StateVersion: 99}
		args := []any{string(reference.Revision), fmt.Sprintf("%020d", reference.StateVersion), sqliteTestJSON(t, reference)}
		args = append(args, sqliteTestScope(f.request.Command.Scope)...)
		_, err = writer.ExecContext(context.Background(), "UPDATE resources SET reference_revision=?,reference_state_version=?,reference_json=? WHERE realm=? AND host=? AND resource=? AND backend=?", args...)
		changed = err == nil
		return err
	}
	observed := sqlitePreflightCheck(t, checker, f.request, PreflightUnknown)
	if !changed || observed.Reason != "observation_changed" {
		t.Fatal("late external data change was not detected by read-only re-observation")
	}
	active, err := port.ReadActiveReference(context.Background(), f.request.Command.Scope)
	if err != nil || active.Reference == nil || active.Reference.Revision != "external-revision" {
		t.Fatal("synthetic external change was not independently visible")
	}
}

func TestSQLitePreflightNoReferenceReceiptHistoryWritesOrPrivateErrors(t *testing.T) {
	f := sqlitePreflightNew(t)
	if err := f.fixture.writer.Close(); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(f.fixture.path)
	if err != nil {
		t.Fatal(err)
	}
	before := sha256.Sum256(original)
	port, checker := f.open(t)
	sqlitePreflightCheck(t, checker, f.request, PreflightEligible)
	f.guard.err = errors.New("private-database-path SQL-UPDATE synthetic-token")
	result, err := checker.Check(context.Background(), LookupRequest{Call: readTestCall(), Request: f.request})
	encoded, _ := json.Marshal(result)
	if result.Status != PreflightUnknown || strings.Contains(string(encoded), "synthetic-token") ||
		strings.Contains(string(encoded), f.fixture.path) || (err != nil && strings.Contains(err.Error(), "SQL-UPDATE")) {
		t.Fatal("private error/path/payload leaked from Preflight")
	}
	if port.owner.writerConfigured || port.owner.writePool != nil {
		t.Fatal("Preflight installed Mutation resources")
	}
	if err := port.Close(); err != nil {
		t.Fatal(err)
	}
	final, err := os.ReadFile(f.fixture.path)
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(final) != before {
		t.Fatal("Preflight changed preserved Reference/Receipt/History/database bytes")
	}
}

func TestSQLitePreflightLocalUnknownOldKeyBlocksEmptyIndependentList(t *testing.T) {
	f := sqlitePreflightNew(t)
	older := f.request
	older.Command.Execution = Execution{RequestID: "older-request", ExecutionKey: "older-key", OperationID: "older-operation", AttemptID: "older-attempt", StepID: "older-step"}
	sqlitePreflightRebind(t, &older)
	sqliteTestInsertExecution(t, f.fixture.writer, older, nil)
	args := sqliteTestExecution(older)
	sqliteTestExec(t, f.fixture.writer, "UPDATE executions SET backend_knowledge='UNKNOWN' WHERE realm=? AND host=? AND resource=? AND backend=? AND execution_key=?", args...)
	_, checker := f.open(t)
	sqlitePreflightCheck(t, checker, f.request, PreflightUnknown)
	another := f.request
	another.Command.Execution = Execution{RequestID: "later-request", ExecutionKey: "later-key", OperationID: "later-operation", AttemptID: "later-attempt", StepID: "later-step"}
	sqlitePreflightRebind(t, &another)
	sqlitePreflightCheck(t, checker, another, PreflightUnknown)
}

func TestSQLitePreflightCurrentQueryAuthorityPrecedesObservation(t *testing.T) {
	f := sqlitePreflightNew(t)
	port, checker := f.open(t)
	f.authorizer.err = errors.New("synthetic-token private-query-authority SQL-UPDATE")
	before := sqliteInspectionStamp(port.owner)
	result, err := checker.Check(context.Background(), LookupRequest{Call: readTestCall(), Request: f.request})
	if result.Status != PreflightRejected || !IsCode(err, CodeUnauthorized) || f.guard.calls != 0 || f.continuity.calls != 0 ||
		!reflect.DeepEqual(before, sqliteInspectionStamp(port.owner)) || strings.Contains(err.Error(), "synthetic-token") {
		t.Fatal("query authority was bypassed, changed resources or leaked its private error")
	}
}

func TestSQLitePreflightOldKeyOrphanProjectionIsUnknown(t *testing.T) {
	f := sqlitePreflightNew(t)
	// Deliberate synthetic integrity gap, created offline. No production
	// repair, FK configuration or source Schema mutation is performed.
	sqliteTestExec(t, f.fixture.writer, "PRAGMA foreign_keys=OFF")
	args := append(sqliteTestScope(f.request.Command.Scope), "orphan-old-key", string(ExecutorLedger), string(Unknown), nil)
	sqliteTestExec(t, f.fixture.writer, "INSERT INTO projections(realm,host,resource,backend,execution_key,boundary,knowledge,record_json) VALUES(?,?,?,?,?,?,?,?)", args...)
	_, checker := f.open(t)
	result := sqlitePreflightCheck(t, checker, f.request, PreflightUnknown)
	if result.AuthorizesMutation() || f.continuity.calls != 0 {
		t.Fatal("local orphan liability was hidden by an empty independent set")
	}
}
