package pipeline

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/snapshot"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/store"
)

// PublishStore is what the publisher needs from internal/store.
type PublishStore interface {
	ListFlagged(ctx context.Context, network entity.Network) ([]snapshot.Entity, error)
	NextSnapshotVersion(ctx context.Context, network entity.Network) (uint64, error)
	RecordSnapshot(ctx context.Context, r store.SnapshotRecord) error
}

// MaxDataLag is how old the newest ingested ledger may be when a snapshot is
// signed. A snapshot carries the time it was signed, and Guard clients judge its
// age by that, so what it says must be about as current. It leaves room for the
// minute home-domain checks can hold ingestion up.
const MaxDataLag = 5 * time.Minute

// ErrNotCurrent means ingestion has not reached the present, so nothing was
// published. It is normal while the worker starts or catches up.
var ErrNotCurrent = errors.New("pipeline: ingested data is not current")

// Publisher builds, signs and writes the network's snapshot. It must run
// under the network's writer lock so versions are assigned by one process.
type Publisher struct {
	Network        entity.Network
	Dir            string
	RulesetVersion string
	Signer         snapshot.Signer
	Store          PublishStore
	// IngestedThrough is the close time of the newest ledger in Store, zero when
	// unknown (Pipeline.IngestedThrough).
	IngestedThrough func() time.Time
}

// VersionedName is the file name of one snapshot version.
func VersionedName(n entity.Network, version uint64) string {
	return fmt.Sprintf("snapshot-%s-%d.json", n, version)
}

// LatestName is the file name that always holds the newest snapshot.
func LatestName(n entity.Network) string {
	return fmt.Sprintf("snapshot-%s-latest.json", n)
}

// Publish writes the next snapshot version. generatedAt is passed in (the
// worker's clock) and truncated to seconds, the precision of the signed field.
// It returns ErrNotCurrent, and writes nothing, when the data is older than
// MaxDataLag at that time: clients then see the last snapshot go stale.
//
// Order: the versioned file is written first, then the snapshot row is
// recorded, then -latest is replaced. If recording fails, -latest still points
// at the previous version and the orphaned file is overwritten by the next
// attempt with the same version number.
func (p *Publisher) Publish(ctx context.Context, generatedAt time.Time) (snapshot.Snapshot, error) {
	if p.Dir == "" || p.Signer == nil || p.Store == nil || p.IngestedThrough == nil {
		return snapshot.Snapshot{}, errors.New("pipeline: publisher needs a directory, signer, store and the time data is ingested through")
	}
	generatedAt = generatedAt.UTC().Truncate(time.Second)
	// Read before the store is, so the data is at least as new as this says.
	closed := p.IngestedThrough()
	if closed.IsZero() {
		return snapshot.Snapshot{}, fmt.Errorf("%w: no ledger ingested yet", ErrNotCurrent)
	}
	if lag := generatedAt.Sub(closed); lag > MaxDataLag {
		return snapshot.Snapshot{}, fmt.Errorf("%w: the newest ledger closed %v ago", ErrNotCurrent, lag.Round(time.Second))
	}
	flagged, err := p.Store.ListFlagged(ctx, p.Network)
	if err != nil {
		return snapshot.Snapshot{}, fmt.Errorf("pipeline: list flagged: %w", err)
	}
	version, err := p.Store.NextSnapshotVersion(ctx, p.Network)
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	s, err := snapshot.Build(snapshot.Input{
		Network: p.Network, Version: version, GeneratedAt: generatedAt,
		RulesetVersion: p.RulesetVersion, Entities: flagged,
	}, p.Signer)
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	body, err := json.Marshal(s)
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	body = append(body, '\n')
	name := VersionedName(p.Network, version)
	if err := snapshot.WriteFileAtomic(p.Dir, name, body); err != nil {
		return snapshot.Snapshot{}, err
	}
	if err := p.Store.RecordSnapshot(ctx, store.SnapshotRecord{
		Network: p.Network, Version: version, GeneratedAt: generatedAt,
		RulesetVersion: p.RulesetVersion, EntryCount: len(s.Entries),
		ObjectKey: name, SigningKeyID: s.KeyID, Signature: sig,
	}); err != nil {
		return snapshot.Snapshot{}, fmt.Errorf("pipeline: record snapshot: %w", err)
	}
	if err := snapshot.WriteFileAtomic(p.Dir, LatestName(p.Network), body); err != nil {
		return snapshot.Snapshot{}, err
	}
	return s, nil
}
