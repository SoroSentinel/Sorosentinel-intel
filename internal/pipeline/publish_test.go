package pipeline

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/snapshot"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/verdict"
)

func testSigner(t *testing.T) (*snapshot.Ed25519Signer, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := snapshot.NewEd25519Signer("test-only-key", priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, pub
}

func readSnapshot(t *testing.T, path string) snapshot.Snapshot {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var s snapshot.Snapshot
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func closedAt(t time.Time) func() time.Time { return func() time.Time { return t } }

func TestPublishWritesSignedVersionedAndLatest(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if err := h.p.Ledger(ctx, facts(100, usdc(lookIssuer))); err != nil {
		t.Fatal(err)
	}
	signer, pub := testSigner(t)
	dir := t.TempDir()
	gen := time.Date(2026, 10, 28, 12, 5, 0, 999, time.UTC)
	p := &Publisher{Network: entity.Testnet, Dir: dir, RulesetVersion: verdict.V1.Version, Signer: signer, Store: h.st, IngestedThrough: closedAt(gen)}

	s, err := p.Publish(ctx, gen)
	if err != nil {
		t.Fatal(err)
	}
	want := entity.SnapshotHash("testnet|asset|USDC:" + lookIssuer)
	if s.Version != 1 || len(s.Entries) != 1 || s.Entries[0] != want || s.GeneratedAt != "2026-10-28T12:05:00Z" {
		t.Fatalf("snapshot = %+v", s)
	}
	for _, name := range []string{"snapshot-testnet-1.json", "snapshot-testnet-latest.json"} {
		got := readSnapshot(t, filepath.Join(dir, name))
		if err := snapshot.Verify(got, pub); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if got.Signature != s.Signature {
			t.Errorf("%s differs from the published snapshot", name)
		}
	}
	rec := h.st.snapshots[0]
	if rec.Version != 1 || rec.EntryCount != 1 || rec.ObjectKey != "snapshot-testnet-1.json" ||
		rec.SigningKeyID != "test-only-key" || len(rec.Signature) != ed25519.SignatureSize || !rec.GeneratedAt.Equal(gen.Truncate(time.Second)) {
		t.Errorf("record = %+v", rec)
	}

	s2, err := p.Publish(ctx, gen.Add(5*time.Minute))
	if err != nil || s2.Version != 2 {
		t.Fatalf("second publish: %+v, %v", s2, err)
	}
	if got := readSnapshot(t, filepath.Join(dir, "snapshot-testnet-latest.json")); got.Version != 2 {
		t.Errorf("latest is version %d", got.Version)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*tmp*")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

func TestPublishEmptySnapshot(t *testing.T) {
	signer, pub := testSigner(t)
	p := &Publisher{Network: entity.Testnet, Dir: t.TempDir(), RulesetVersion: verdict.V1.Version, Signer: signer, Store: newMemStore(), IngestedThrough: closedAt(t0)}
	s, err := p.Publish(context.Background(), t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Entries) != 0 || snapshot.Verify(s, pub) != nil {
		t.Errorf("empty snapshot = %+v", s)
	}
}

// TestPublishZeroEntryVersionsIncrease runs the worker's publish step
// repeatedly against a store with nothing flagged (intel #232): every tick
// writes a verifiable 0-entry file and the version keeps going up.
func TestPublishZeroEntryVersionsIncrease(t *testing.T) {
	signer, pub := testSigner(t)
	dir := t.TempDir()
	st := newMemStore()
	p := &Publisher{Network: entity.Testnet, Dir: dir, RulesetVersion: verdict.V1.Version, Signer: signer, Store: st, IngestedThrough: closedAt(t0)}
	for want := uint64(1); want <= 3; want++ {
		s, err := p.Publish(context.Background(), t0.Add(time.Duration(want)*time.Minute))
		if err != nil {
			t.Fatalf("publish %d: %v", want, err)
		}
		if s.Version != want || len(s.Entries) != 0 {
			t.Fatalf("publish %d: version %d with %d entries", want, s.Version, len(s.Entries))
		}
		for _, name := range []string{VersionedName(entity.Testnet, want), LatestName(entity.Testnet)} {
			got := readSnapshot(t, filepath.Join(dir, name))
			if err := snapshot.Verify(got, pub); err != nil {
				t.Fatalf("%s does not verify: %v", name, err)
			}
			if got.Version != want || len(got.Entries) != 0 {
				t.Fatalf("%s: version %d with %d entries", name, got.Version, len(got.Entries))
			}
		}
	}
	if n := len(st.snapshots); n != 3 {
		t.Fatalf("recorded %d snapshots, want 3", n)
	}
	for _, r := range st.snapshots {
		if r.EntryCount != 0 {
			t.Fatalf("version %d recorded %d entries", r.Version, r.EntryCount)
		}
	}
}

func TestPublishRecordFailureKeepsLatest(t *testing.T) {
	st := newMemStore()
	signer, _ := testSigner(t)
	dir := t.TempDir()
	p := &Publisher{Network: entity.Testnet, Dir: dir, RulesetVersion: verdict.V1.Version, Signer: signer, Store: st, IngestedThrough: closedAt(t0)}
	if _, err := p.Publish(context.Background(), t0); err != nil {
		t.Fatal(err)
	}
	st.recordErr = errors.New("db down")
	if _, err := p.Publish(context.Background(), t0.Add(time.Minute)); err == nil {
		t.Fatal("record failure was swallowed")
	}
	if got := readSnapshot(t, filepath.Join(dir, LatestName(entity.Testnet))); got.Version != 1 {
		t.Errorf("latest moved to unrecorded version %d", got.Version)
	}
}

// A snapshot is signed with the current time, and Guard takes that for the age
// of what it says. Data that stopped following the network must not get one.
func TestPublishRefusesDataThatIsNotCurrent(t *testing.T) {
	st := newMemStore()
	signer, _ := testSigner(t)
	dir := t.TempDir()
	var closed time.Time
	p := &Publisher{Network: entity.Testnet, Dir: dir, RulesetVersion: verdict.V1.Version, Signer: signer, Store: st,
		IngestedThrough: func() time.Time { return closed }}
	publish := func() error {
		_, err := p.Publish(context.Background(), t0)
		return err
	}
	for name, c := range map[string]time.Time{
		"nothing ingested":  {},
		"just over the lag": t0.Add(-MaxDataLag - time.Second),
		"a day behind":      t0.Add(-24 * time.Hour),
	} {
		if closed = c; !errors.Is(publish(), ErrNotCurrent) {
			t.Errorf("%s: published, want ErrNotCurrent", name)
		}
	}
	if files, _ := os.ReadDir(dir); len(files) != 0 || len(st.snapshots) != 0 {
		t.Fatalf("a refused snapshot left %d files and %d rows", len(files), len(st.snapshots))
	}
	for name, c := range map[string]time.Time{
		"at the lag":               t0.Add(-MaxDataLag),
		"current":                  t0.Add(-5 * time.Second),
		"worker's clock is behind": t0.Add(time.Minute),
	} {
		if closed = c; publish() != nil {
			t.Errorf("%s: refused", name)
		}
	}
}

func TestIngestedThroughFollowsCompletedLedgers(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if got := h.p.IngestedThrough(); !got.IsZero() {
		t.Errorf("before any ledger: %v", got)
	}
	first := ledgerAt(100, nil)
	if err := h.p.Ledger(ctx, first); err != nil {
		t.Fatal(err)
	}
	h.dom.err = errors.New("rpc down")
	if err := h.p.Ledger(ctx, ledgerAt(101, usdc(lookIssuer))); err == nil {
		t.Fatal("ledger 101 should fail")
	}
	if got := h.p.IngestedThrough(); got.Unix() != first.CloseTime {
		t.Errorf("a failed ledger moved it to %v, want ledger 100's close time", got)
	}
}

func TestPublishRejectsMissingConfig(t *testing.T) {
	if _, err := (&Publisher{Network: entity.Testnet}).Publish(context.Background(), t0); err == nil {
		t.Error("accepted a publisher without dir, signer and store")
	}
	signer, _ := testSigner(t)
	p := &Publisher{Network: entity.Testnet, Dir: filepath.Join(t.TempDir(), "missing"), RulesetVersion: verdict.V1.Version, Signer: signer, Store: newMemStore(), IngestedThrough: closedAt(t0)}
	if _, err := p.Publish(context.Background(), t0); err == nil {
		t.Error("wrote into a directory that does not exist")
	}
}

func TestLoadReference(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "ref.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ref, err := LoadReference(write(`{"USDC": ["` + refIssuer + `"], "XLM": []}`))
	if err != nil {
		t.Fatal(err)
	}
	if evs, _ := ref.Detect(entity.Testnet, "USDC:"+lookIssuer, t0); len(evs) != 1 {
		t.Errorf("loaded reference does not flag a look-alike")
	}
	for _, bad := range []string{
		``,
		`[]`,
		`{"USDC": "` + refIssuer + `"}`,
		`{"USDC": [1]}`,
		`{"USDC": [], "USDC": []}`,
		`{"USDC": ["not-an-issuer"]}`,
		`{"US DC": []}`,
		`{}`,
		`{"XLM": []} {}`,
		`{"XLM": [], }`,
	} {
		if _, err := LoadReference(write(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := LoadReference(write(`{"XLM": [` + strings.Repeat(`"`+refIssuer+`",`, 20000) + `"` + refIssuer + `"]}`)); err == nil {
		t.Error("accepted an oversized file")
	}
}

// The reviewed testnet reference file in config/ must load.
func TestCommittedTestnetReferenceLoads(t *testing.T) {
	if _, err := LoadReference(filepath.Join("..", "..", "config", "reference-assets.testnet.json")); err != nil {
		t.Fatal(err)
	}
}
