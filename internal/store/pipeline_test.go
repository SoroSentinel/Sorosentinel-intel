package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/evidence"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/signal"
)

func TestCheckpointAdvancesByOne(t *testing.T) {
	_, pool := migrated(t)
	ctx := context.Background()
	cp := NewCheckpoint(pool)
	if _, ok, err := cp.Last(ctx, entity.Testnet); ok || err != nil {
		t.Fatalf("fresh checkpoint: ok=%v err=%v", ok, err)
	}
	if err := cp.Set(ctx, entity.Testnet, 100); err != nil {
		t.Fatal(err)
	}
	if err := cp.Set(ctx, entity.Testnet, 101); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []uint32{101, 100, 103, 0} {
		if err := cp.Set(ctx, entity.Testnet, bad); err == nil {
			t.Errorf("Set(%d) after 101 accepted", bad)
		}
	}
	if last, ok, err := cp.Last(ctx, entity.Testnet); last != 101 || !ok || err != nil {
		t.Errorf("Last = %d, %v, %v", last, ok, err)
	}
	if _, ok, _ := cp.Last(ctx, entity.Public); ok {
		t.Error("networks share a checkpoint")
	}
	if err := cp.Set(ctx, "futurenet", 1); err == nil {
		t.Error("unknown network accepted")
	}
	if err := cp.Set(ctx, entity.Testnet, 105); !errors.Is(err, ingest.ErrGap) {
		t.Errorf("skip ahead: err = %v, want ErrGap", err)
	}
}

func TestWriterLockIsExclusivePerNetwork(t *testing.T) {
	_, pool := migrated(t)
	ctx := context.Background()
	l, err := AcquireWriter(ctx, pool, entity.Testnet)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Ping(ctx); err != nil {
		t.Fatalf("ping: %v", err)
	}
	if _, err := AcquireWriter(ctx, pool, entity.Testnet); !errors.Is(err, ingest.ErrWriterActive) {
		t.Fatalf("second writer: err = %v", err)
	}
	pub, err := AcquireWriter(ctx, pool, entity.Public)
	if err != nil {
		t.Fatalf("other network blocked: %v", err)
	}
	pub.Release(ctx)
	l.Release(ctx)
	l.Release(ctx) // idempotent
	if err := l.Ping(ctx); err == nil {
		t.Error("ping after release succeeded")
	}
	again, err := AcquireWriter(ctx, pool, entity.Testnet)
	if err != nil {
		t.Fatalf("lock not released: %v", err)
	}
	again.Release(ctx)
}

func TestHasEvidenceAndAssetsOfIssuers(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	payload := json.RawMessage(`{"a": 1, "b": [2]}`)
	_, err := f.s.AppendEvidence(ctx, evidence.New{EntityID: f.asset, SourceID: f.heuristic,
		Detector: evidence.DetectorAssetLookalike, Class: evidence.ClassOnchainPattern, Category: "asset_code_lookalike",
		Payload: payload, ObservedAt: at(0), LedgerSeq: 77})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		q    EvidenceQuery
		want bool
	}{
		{EvidenceQuery{EntityID: f.asset, Detector: evidence.DetectorAssetLookalike}, true},
		{EvidenceQuery{EntityID: f.asset, Detector: evidence.DetectorAssetLookalike, LedgerSeq: 77}, true},
		{EvidenceQuery{EntityID: f.asset, Detector: evidence.DetectorAssetLookalike, LedgerSeq: 78}, false},
		{EvidenceQuery{EntityID: f.asset, Detector: evidence.DetectorAssetLookalike, Payload: json.RawMessage(`{"b":[2],"a":1}`)}, true},
		{EvidenceQuery{EntityID: f.asset, Detector: evidence.DetectorAssetLookalike, Payload: json.RawMessage(`{"a":2}`)}, false},
		{EvidenceQuery{EntityID: f.asset, Detector: evidence.DetectorHomeDomain}, false},
	} {
		got, err := f.s.HasEvidence(ctx, c.q)
		if err != nil || got != c.want {
			t.Errorf("HasEvidence(%+v) = %v, %v; want %v", c.q, got, err, c.want)
		}
	}
	if _, err := f.s.HasEvidence(ctx, EvidenceQuery{}); err == nil {
		t.Error("empty query accepted")
	}

	if _, err := f.s.UpsertEntity(ctx, entity.Testnet, entity.Asset, "EURC:"+issuer, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.UpsertEntity(ctx, entity.Testnet, entity.Asset, "USDC:"+other, nil); err != nil {
		t.Fatal(err)
	}
	keys := func(network entity.Network, limit int, issuers ...string) (out []string) {
		t.Helper()
		assets, err := f.s.AssetsOfIssuers(ctx, network, issuers, limit)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range assets {
			if id, err := f.s.UpsertEntity(ctx, network, entity.Asset, a.Key, nil); err != nil || id != a.EntityID {
				t.Errorf("%s has id %d, AssetsOfIssuers says %d (%v)", a.Key, id, a.EntityID, err)
			}
			out = append(out, a.Key)
		}
		return out
	}
	if got := keys(entity.Testnet, 10, issuer); !slices.Equal(got, []string{"EURC:" + issuer, "USDC:" + issuer}) {
		t.Errorf("AssetsOfIssuers = %v", got)
	}
	// Listing an issuer twice (two changes in one ledger) does not double its assets.
	if got := keys(entity.Testnet, 10, issuer, issuer); len(got) != 2 {
		t.Errorf("repeated issuer: %v", got)
	}
	if got := keys(entity.Public, 10, issuer, other); len(got) != 0 {
		t.Errorf("other network leaked: %v", got)
	}
	if got := keys(entity.Testnet, 10); len(got) != 0 {
		t.Errorf("no issuers gave %v", got)
	}
	if _, err := f.s.AssetsOfIssuers(ctx, entity.Testnet, []string{"%"}, 10); err == nil {
		t.Error("pattern issuer accepted")
	}

	// An issuer with thousands of assets is cut off, not an error, and does not
	// crowd out an issuer that sorts after it.
	if _, err := f.pool.Exec(ctx, `INSERT INTO entity (network, type, key)
		SELECT 'testnet', 'asset', 'AAAA' || g || ':' || $1 FROM generate_series(1, 5000) g`, issuer); err != nil {
		t.Fatal(err)
	}
	got := keys(entity.Testnet, 100, issuer, other)
	if len(got) != 100 || !slices.Contains(got[:2], "USDC:"+other) {
		t.Errorf("%d assets, starting with %v; want 100 with the other issuer's in front", len(got), got[:min(2, len(got))])
	}
}

func TestRecentEvidence(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	recent := func(detector string, since time.Time) bool {
		t.Helper()
		ok, err := f.s.RecentEvidence(ctx, f.asset, detector, since)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	f.lookalike(t, f.asset, at(5), nil)
	if !recent(evidence.DetectorAssetLookalike, at(4)) || recent(evidence.DetectorAssetLookalike, at(5)) || recent(evidence.DetectorHomeDomain, at(0)) {
		t.Error("RecentEvidence must match the detector and only rows after the given time")
	}
	curated := func(level signal.Internal, by string, when time.Time) {
		if _, err := f.s.AppendEvidence(ctx, evidence.New{EntityID: f.asset, SourceID: f.curated, Detector: evidence.DetectorCurated,
			Class: evidence.ClassHuman, Category: "analyst", Payload: json.RawMessage(`{"note": "x"}`), ObservedAt: when,
			ConfirmedLevel: level, ConfirmedBy: by}); err != nil {
			t.Fatal(err)
		}
	}
	curated(signal.Benign, "analyst-1", at(3)) // before the row
	curated("", "", at(6))                     // a note decides nothing
	if !recent(evidence.DetectorAssetLookalike, at(4)) {
		t.Error("an older confirmation or a note must not hide the row")
	}
	curated(signal.Benign, "analyst-1", at(6))
	if recent(evidence.DetectorAssetLookalike, at(4)) {
		t.Error("a confirmation after the row must make room for a new one")
	}
	f.lookalike(t, f.asset, at(7), nil)
	if !recent(evidence.DetectorAssetLookalike, at(4)) {
		t.Error("a row after the confirmation counts again")
	}
	if _, err := f.s.RecentEvidence(ctx, 0, "", time.Time{}); err == nil {
		t.Error("empty query accepted")
	}
}

// Two workers discovering evidence for the same new entity at the same time
// must upsert cleanly: the unique (network, type, key) conflict resolves to
// the existing row instead of failing the batch. Every caller gets the same
// entity ID back and exactly one row exists afterwards.
func TestStoreConcurrentLazyEntityUpsert(t *testing.T) {
	s, pool := migrated(t)
	ctx := context.Background()

	const workers = 16
	key := "USDC:" + issuer
	start := make(chan struct{})
	ids := make([]int64, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start // release all goroutines together so they really contend
			ids[i], errs[i] = s.UpsertEntity(ctx, entity.Testnet, entity.Asset, key,
				json.RawMessage(fmt.Sprintf(`{"worker_%d": true}`, i)))
		}()
	}
	close(start)
	wg.Wait()

	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d: %v", i, errs[i])
		}
		if ids[i] != ids[0] {
			t.Fatalf("worker %d got entity %d, worker 0 got %d", i, ids[i], ids[0])
		}
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM entity
		WHERE network = 'testnet' AND type = 'asset' AND key = $1`, key).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("%d rows for %q, want 1", n, key)
	}
	// Conflicting upserts merge attrs rather than lose them.
	var attrs map[string]bool
	if err := pool.QueryRow(ctx, `SELECT attrs FROM entity WHERE id = $1`, ids[0]).Scan(&attrs); err != nil {
		t.Fatal(err)
	}
	for i := range workers {
		if !attrs[fmt.Sprintf("worker_%d", i)] {
			t.Errorf("attrs lost worker %d's contribution: %v", i, attrs)
		}
	}
}

func TestStoreConcurrentEnsureEntity(t *testing.T) {
	s, pool := migrated(t)
	ctx := context.Background()
	const workers = 16
	key := "EURC:" + issuer
	ids := make([]int64, workers)
	errs := make([]error, workers)
	start := make(chan struct{})
	var done sync.WaitGroup
	for i := 0; i < workers; i++ {
		done.Add(1)
		go func(i int) {
			defer done.Done()
			<-start
			ids[i], errs[i] = s.EnsureEntity(ctx, entity.Testnet, entity.Asset, key)
		}(i)
	}
	close(start)
	done.Wait()
	for i := range ids {
		if errs[i] != nil {
			t.Fatalf("worker %d: %v", i, errs[i])
		}
		if ids[i] != ids[0] {
			t.Fatalf("worker %d got entity %d, want %d", i, ids[i], ids[0])
		}
	}
	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM entity
		WHERE network = $1 AND type = $2 AND key = $3`,
		string(entity.Testnet), string(entity.Asset), key).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("entity rows = %d, want 1", rows)
	}
}

func TestSnapshotRecords(t *testing.T) {
	s, _ := migrated(t)
	ctx := context.Background()
	if v, err := s.NextSnapshotVersion(ctx, entity.Testnet); v != 1 || err != nil {
		t.Fatalf("first version = %d, %v", v, err)
	}
	rec := SnapshotRecord{Network: entity.Testnet, Version: 1, GeneratedAt: t0, RulesetVersion: "2026.10.1",
		EntryCount: 0, ObjectKey: "snapshot-testnet-1.json", SigningKeyID: "k", Signature: []byte{1}}
	if err := s.RecordSnapshot(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordSnapshot(ctx, rec); err == nil {
		t.Error("version recorded twice")
	}
	if v, _ := s.NextSnapshotVersion(ctx, entity.Testnet); v != 2 {
		t.Errorf("next version = %d", v)
	}
	if v, _ := s.NextSnapshotVersion(ctx, entity.Public); v != 1 {
		t.Errorf("public next version = %d", v)
	}
	rec.Signature = nil
	rec.Version = 2
	if err := s.RecordSnapshot(ctx, rec); err == nil {
		t.Error("incomplete record accepted")
	}
}
