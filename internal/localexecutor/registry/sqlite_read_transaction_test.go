package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestSQLiteD02ReconciliationReadsOnlyAndPreservesFiles(t *testing.T) {
	for _, kind := range []ReceiptKind{Positive, Negative} {
		t.Run(string(kind), func(t *testing.T) {
			fixture := sqliteTestNew(t, kind)
			before := sqliteTestFiles(t, fixture.directory)
			port := sqliteTestOpen(t, fixture)
			reader, err := NewReader(port, &readTestAuthorizer{}, &readTestVerifier{})
			if err != nil {
				t.Fatal(err)
			}
			query := LookupRequest{Call: readTestCall(), Request: fixture.request}
			result, err := reader.LookupExecution(context.Background(), query)
			if err != nil || result.Backend.Knowledge != Known {
				t.Fatalf("lookup: %#v %v", result, err)
			}
			plan, err := reader.ReconcilePartialRestore(context.Background(), query)
			if err != nil || plan.Knowledge != Known || len(plan.Steps) != 3 || plan.OriginalMutationAuthorized {
				t.Fatalf("read-only repair plan: %#v %v", plan, err)
			}
			for _, step := range plan.Steps {
				if step.Outcome.Execution != fixture.request.Command.Execution || step.Outcome.Binding != fixture.request.Binding {
					t.Fatal("repair generated another execution")
				}
			}
			if err := port.Close(); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before, sqliteTestFiles(t, fixture.directory)) {
				t.Fatal("lookup/reconciliation altered bytes, mtimes or sidecar set")
			}
		})
	}
}

func TestSQLiteExecutionSnapshotDoesNotMixConcurrentWriterGenerations(t *testing.T) {
	fixture := sqliteTestNew(t, Positive)
	projection := readTestRecord(fixture.request, *fixture.snapshot.Backend.Receipt, ExecutorLedger)
	projection.Record.RecordedBy = "generation-0"
	fixture.snapshot.Evidence.Generation = "generation-0"
	sqliteTestExec(t, fixture.writer, "UPDATE resources SET backend_frame_json=?", sqliteTestJSON(t, sqliteTestFrame(fixture.snapshot.Evidence)))
	sqliteTestProjection(t, fixture, ExecutorLedger, projection)
	port := sqliteTestOpen(t, fixture)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	child := sqliteTestStartWriter(t, ctx, fixture.path, "stress")
	child.next(t, "ready")
	child.send(t, "run")
	successful := 0
	for attempt := 0; attempt < 256; attempt++ {
		snapshot, err := port.ReadExecution(ctx, fixture.request)
		if err == nil {
			if snapshot.Ledger.Knowledge != Known || snapshot.Ledger.Record == nil ||
				snapshot.Evidence.Generation != snapshot.Ledger.Record.RecordedBy {
				t.Fatal("ReadExecution mixed separate transaction generations")
			}
			successful++
		}
		select {
		case event, ok := <-child.events:
			child.last = event
			if !ok || event.Event != "done" || event.Count != 32 {
				t.Fatalf("synthetic writer failed: %#v", event)
			}
			attempt = 256
		default:
		}
	}
	if child.last.Event != "done" {
		event := child.next(t, "done")
		if event.Count != 32 {
			t.Fatal("synthetic writer did not commit all generations")
		}
	}
	snapshot, err := port.ReadExecution(ctx, fixture.request)
	if err != nil || snapshot.Ledger.Record == nil ||
		snapshot.Evidence.Generation != snapshot.Ledger.Record.RecordedBy ||
		snapshot.Evidence.Generation != "generation-32" {
		t.Fatalf("final qualified snapshot: %#v %v", snapshot, err)
	}
	successful++
	if successful == 0 {
		t.Fatal("no qualified snapshot observed")
	}
	child.stop(t)
}

func TestSQLiteContextCancellationAndPoolWait(t *testing.T) {
	fixture := sqliteTestNew(t, Positive)
	if err := fixture.writer.Close(); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	port, err := OpenSQLiteReadPort(canceled, SQLiteReadConfig{Directory: fixture.directory, DatabaseName: RegistryDatabaseName})
	if port != nil {
		_ = port.Close()
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled open: %v", err)
	}
	port = sqliteTestOpen(t, fixture)
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		wrapped := fmt.Errorf("synthetic private path %s SELECT: %w", fixture.path, cause)
		got := port.readError(context.Background(), wrapped, "sqlite.connection")
		if !errors.Is(got, cause) || got.Error() != cause.Error() {
			t.Fatal("wrapped context error leaked private driver details")
		}
	}
	if _, err := port.ReadActiveReference(canceled, fixture.request.Command.Scope); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled read: %v", err)
	}
	if _, err := port.ReadExecution(canceled, fixture.request); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled execution read: %v", err)
	}
	sqliteOwnerDB(port).SetMaxOpenConns(1)
	held, err := sqliteOwnerDB(port).Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	timeout, stop := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer stop()
	if _, err := port.ReadExecution(timeout, fixture.request); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("pool wait did not honor context: %v", err)
	}
}

func TestSQLiteReadTransactionPinsSnapshotUntilReaderFinishes(t *testing.T) {
	fixture := sqliteTestNew(t, Positive)
	oldEvidence := fixture.snapshot.Evidence
	oldEvidence.Generation = "generation-old"
	projection := readTestRecord(fixture.request, *fixture.snapshot.Backend.Receipt, ExecutorLedger)
	projection.Record.RecordedBy = oldEvidence.Generation
	sqliteTestExec(t, fixture.writer, "UPDATE resources SET backend_frame_json=?", sqliteTestJSON(t, sqliteTestFrame(oldEvidence)))
	sqliteTestProjection(t, fixture, ExecutorLedger, projection)
	port := sqliteTestOpen(t, fixture)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	readTx, err := port.beginRead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer readTx.Rollback()
	var rawEvidence string
	if err := readTx.QueryRowContext(ctx, "SELECT backend_frame_json FROM resources").Scan(&rawEvidence); err != nil {
		t.Fatal(err)
	}
	// Exercise a second successful pooled read while the first transaction is
	// pinned. Any per-read raw descriptor Close would drop its POSIX lock.
	active, err := port.ReadActiveReference(ctx, fixture.request.Command.Scope)
	if err != nil || active.Knowledge != Known {
		t.Fatalf("second pooled read failed: %#v %v", active, err)
	}
	child := sqliteTestStartWriter(t, ctx, fixture.path, "pin")
	child.next(t, "ready")
	child.send(t, "begin")
	child.next(t, "staged")
	child.send(t, "try_commit")
	child.next(t, "busy")
	var rawRecord string
	if err := readTx.QueryRowContext(ctx, "SELECT record_json FROM projections").Scan(&rawRecord); err != nil {
		t.Fatal(err)
	}
	var before BackendReadFrame
	var observed OutcomeRecord
	if err := json.Unmarshal([]byte(rawEvidence), &before); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(rawRecord), &observed); err != nil {
		t.Fatal(err)
	}
	if before.Generation != oldEvidence.Generation || observed.RecordedBy != oldEvidence.Generation {
		t.Fatal("adapter transaction mixed the child writer's pending state")
	}
	if err := readTx.Rollback(); err != nil {
		t.Fatal(err)
	}
	child.send(t, "commit")
	child.next(t, "committed")
	snapshot, err := port.ReadExecution(ctx, fixture.request)
	if err != nil || snapshot.Evidence.Generation != "generation-new" ||
		snapshot.Ledger.Record == nil || snapshot.Ledger.Record.RecordedBy != "generation-new" {
		t.Fatalf("new snapshot not visible after external commit: %#v %v", snapshot, err)
	}
	child.stop(t)
}

func TestSQLiteDuplicateAndHardlinkOpenCannotDropAnotherReadLock(t *testing.T) {
	for _, alias := range []bool{false, true} {
		t.Run(fmt.Sprintf("hardlink-%t", alias), func(t *testing.T) {
			fixture := sqliteTestNew(t, Positive)
			projection := readTestRecord(fixture.request, *fixture.snapshot.Backend.Receipt, ExecutorLedger)
			sqliteTestProjection(t, fixture, ExecutorLedger, projection)
			port := sqliteTestOpen(t, fixture)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			readTx, err := port.beginRead(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer readTx.Rollback()
			var value string
			if err := readTx.QueryRowContext(ctx, "SELECT backend_frame_json FROM resources").Scan(&value); err != nil {
				t.Fatal(err)
			}
			directory := fixture.directory
			if alias {
				directory = t.TempDir()
				if err := os.Link(fixture.path, filepath.Join(directory, RegistryDatabaseName)); err != nil {
					t.Fatal(err)
				}
			}
			other, err := OpenSQLiteReadPort(ctx, SQLiteReadConfig{Directory: directory, DatabaseName: RegistryDatabaseName})
			if other != nil {
				_ = other.Close()
			}
			if err == nil {
				t.Fatal("second owner of same database inode admitted")
			}
			// No child writer or journal exists until after this rejection, so
			// only the ownership path can reject without dropping the first lock.
			child := sqliteTestStartWriter(t, ctx, fixture.path, "pin")
			child.next(t, "ready")
			child.send(t, "begin")
			child.next(t, "staged")
			child.send(t, "try_commit")
			child.next(t, "busy")
			if err := readTx.Rollback(); err != nil {
				t.Fatal(err)
			}
			child.send(t, "commit")
			child.next(t, "committed")
			child.stop(t)
		})
	}
}
