package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
)

// terminateSession ends the given backend from another connection. It is what a
// SIGKILLed or rebooted worker looks like to Postgres: the session goes, and a
// session-level advisory lock goes with it. No lock-table surgery, which is
// what the reclaim assertions below are about.
//
// pg_terminate_backend only signals the backend unless given a timeout; without
// one, the next statement can still see the dying session's lock. With a
// timeout (Postgres 14+) it waits until the backend has exited.
func terminateSession(ctx context.Context, pool *pgxpool.Pool, pid int) error {
	var ended bool
	if err := pool.QueryRow(ctx, "SELECT pg_terminate_backend($1, 5000)", pid).Scan(&ended); err != nil {
		return err
	}
	if !ended {
		return fmt.Errorf("backend %d still running 5s after termination", pid)
	}
	return nil
}

func holderPID(ctx context.Context, l *WriterLock) (int, error) {
	var pid int
	err := l.conn.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid)
	return pid, err
}

// TestWriterLeaseReclaimedAfterHolderDies proves a crashed holder's lease is
// reclaimable by the next worker with no operator SQL, and that the dead holder
// can no longer claim to hold it.
func TestWriterLeaseReclaimedAfterHolderDies(t *testing.T) {
	_, pool := migrated(t)
	ctx := context.Background()

	holder, err := AcquireWriter(ctx, pool, entity.Testnet)
	if err != nil {
		t.Fatal(err)
	}
	// Cleanups run before freshDB's pool.Close, which would otherwise wait
	// forever on a connection a failed assertion left checked out.
	t.Cleanup(func() { holder.Release(ctx) })
	pid, err := holderPID(ctx, holder)
	if err != nil {
		t.Fatalf("holder pid: %v", err)
	}
	if err := terminateSession(ctx, pool, pid); err != nil {
		t.Fatalf("terminate holder session: %v", err)
	}

	// The holder is still a running process but holds nothing.
	if err := holder.Ping(ctx); err == nil {
		t.Error("ping on a dead holder session succeeded")
	}
	next, err := AcquireWriter(ctx, pool, entity.Testnet)
	if err != nil {
		t.Fatalf("stale lease was not reclaimable: %v", err)
	}
	t.Cleanup(func() { next.Release(ctx) })
	if err := next.Ping(ctx); err != nil {
		t.Errorf("new holder cannot confirm its lease: %v", err)
	}
}

// TestWriterLeaseLossIsReportedToWatch is the path cmd/intel-worker selects on
// to stop publishing: Watch must notice the dropped session by itself.
func TestWriterLeaseLossIsReportedToWatch(t *testing.T) {
	_, pool := migrated(t)
	ctx := context.Background()

	holder, err := AcquireWriter(ctx, pool, entity.Testnet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { holder.Release(ctx) })
	pid, err := holderPID(ctx, holder)
	if err != nil {
		t.Fatalf("holder pid: %v", err)
	}
	holder.Watch(200 * time.Millisecond)
	if err := terminateSession(ctx, pool, pid); err != nil {
		t.Fatalf("terminate holder session: %v", err)
	}
	select {
	case <-holder.Lost():
	case <-time.After(10 * time.Second):
		t.Fatal("Watch never reported the lost lease")
	}
	// A process that lost its lease must not keep writing.
	if err := holder.Ping(ctx); err == nil {
		t.Error("ping succeeded after Lost fired")
	}
}

func TestCheckpointNetworkIsolation(t *testing.T) {
	_, pool := migrated(t)
	cp := NewCheckpoint(pool)
	ctx := t.Context()
	for _, n := range []entity.Network{entity.Testnet, entity.Public} {
		if err := cp.Set(ctx, n, 100); err != nil {
			t.Fatal(err)
		}
	}
	if err := cp.Set(ctx, entity.Testnet, 101); err != nil {
		t.Fatal(err)
	}
	for n, want := range map[entity.Network]uint32{entity.Testnet: 101, entity.Public: 100} {
		if got, ok, err := cp.Last(ctx, n); err != nil || !ok || got != want {
			t.Errorf("%s: got %d,%t,%v want %d", n, got, ok, err, want)
		}
	}
}
