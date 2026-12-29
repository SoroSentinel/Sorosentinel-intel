package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/pipeline"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/snapshot"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/store"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/verdict"
)

type fakeStore struct{ published atomic.Int64 }

func (*fakeStore) ListFlagged(context.Context, entity.Network) ([]snapshot.Entity, error) {
	return nil, nil
}

func (s *fakeStore) NextSnapshotVersion(context.Context, entity.Network) (uint64, error) {
	return uint64(s.published.Load()) + 1, nil
}

func (s *fakeStore) RecordSnapshot(context.Context, store.SnapshotRecord) error {
	s.published.Add(1)
	return nil
}

// A worker that starts far behind must sign nothing until it has caught up, and
// then not wait for a whole interval.
func TestPublishLoopWaitsForCurrentData(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := snapshot.NewEd25519Signer("test-only-key", key)
	if err != nil {
		t.Fatal(err)
	}
	var closed atomic.Pointer[time.Time]
	set := func(at time.Time) { closed.Store(&at) }
	set(time.Now().Add(-time.Hour))
	st, dir := &fakeStore{}, t.TempDir()
	pub := &pipeline.Publisher{Network: entity.Testnet, Dir: dir, RulesetVersion: verdict.V1.Version, Signer: signer, Store: st,
		IngestedThrough: func() time.Time { return *closed.Load() }}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- publishLoop(ctx, pub, time.Hour, time.Millisecond, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	time.Sleep(50 * time.Millisecond)
	if files, _ := os.ReadDir(dir); st.published.Load() != 0 || len(files) != 0 {
		t.Errorf("published %d snapshots of hour-old data", st.published.Load())
	}
	set(time.Now())
	for end := time.Now().Add(5 * time.Second); st.published.Load() == 0 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // the interval is an hour: there must be no second one
	if n := st.published.Load(); n != 1 {
		t.Errorf("published %d snapshots after catching up, want 1", n)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("loop ended with %v", err)
	}
}
